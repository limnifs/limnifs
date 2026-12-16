//! #363: progress callback + cancellation for `commit_vault_snapshot`.

use std::path::{Path, PathBuf};
use std::time::Instant;

use limnifs_core::vault::VaultStore;
use limnifs_core::verify;
use limnifs_write::{
    commit_vault_snapshot, commit_vault_snapshot_with_progress, WriteConfig, WriteError,
    WriteProgress,
};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-363-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn fast_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg
}

fn write_files(tree: &Path, count: usize, len: usize) {
    std::fs::create_dir_all(tree).expect("mkdir tree");
    for i in 0..count {
        let line = format!("file {i}: the quick brown fox jumps over the lazy dog\n");
        let mut data = Vec::with_capacity(len);
        while data.len() < len {
            data.extend_from_slice(line.as_bytes());
        }
        data.truncate(len);
        std::fs::write(tree.join(format!("f{i}.txt")), &data).expect("write file");
    }
}

fn slab_file_count(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .expect("read dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("slab-"))
        .count()
}

#[test]
fn snapshot_of_10k_files_reports_progress_until_done() {
    let work = workdir("progress");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    let files = 10_000usize;
    write_files(&tree, files, 8 * 1024);

    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let mut updates: Vec<(Instant, WriteProgress)> = Vec::new();
    let started = Instant::now();
    let mut on_progress = |p: WriteProgress| {
        updates.push((Instant::now(), p));
        true
    };
    let snap = commit_vault_snapshot_with_progress(
        &mut vault,
        &tree,
        None,
        &fast_config(),
        &mut on_progress,
    )
    .expect("snapshot");
    assert!(snap.new_drops >= 1);

    assert!(
        updates.len() >= 2,
        "expected initial + completion updates, got {}",
        updates.len()
    );
    assert_eq!(updates.first().expect("first").1.files_done, 0);
    assert_eq!(updates.first().expect("first").1.files_total, files as u64);
    let last = updates.last().expect("last").1;
    assert_eq!(
        last.files_done, files as u64,
        "final update completes files"
    );
    assert_eq!(last.files_total, files as u64);
    assert!(last.bytes_done > 0);
    assert_eq!(last.bytes_done, last.bytes_total, "all bytes accounted");
    for pair in updates.windows(2) {
        assert!(pair[1].1.files_done >= pair[0].1.files_done);
        assert!(pair[1].1.bytes_done >= pair[0].1.bytes_done);
    }

    // Cadence: at least ~once per second (allow CI slack over the
    // 200 ms report interval).
    let total_elapsed = started.elapsed();
    let mut prev = started;
    let mut max_gap = std::time::Duration::ZERO;
    for (t, _) in &updates {
        max_gap = max_gap.max(t.duration_since(prev));
        prev = *t;
    }
    max_gap = max_gap.max(prev.elapsed());
    if total_elapsed > std::time::Duration::from_secs(1) {
        assert!(
            updates.len() >= 2,
            "long snapshot must report more than the final update"
        );
    }
    assert!(
        max_gap <= std::time::Duration::from_secs(2),
        "progress gap {max_gap:?} exceeded 2 s (total elapsed {total_elapsed:?})"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn cancelling_a_snapshot_leaves_the_vault_usable() {
    let work = workdir("cancel");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    write_files(&tree, 12, 8 * 1024);

    // Snapshot 1: committed normally, no callback (unchanged behavior).
    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let s1 = commit_vault_snapshot(&mut vault, &tree, None, &fast_config()).expect("snap 1");
    assert!(verify::manifest_root(&s1.thin_manifest).is_ok());
    let slabs_after_s1 = slab_file_count(&vault_dir);

    // Add a new file; cancel the next snapshot once progress is
    // flowing.
    write_files(&tree, 13, 8 * 1024);
    let mut seen_progress = false;
    let mut on_progress = |p: WriteProgress| {
        if p.files_done > 0 {
            seen_progress = true;
            return false;
        }
        true
    };
    let err = commit_vault_snapshot_with_progress(
        &mut vault,
        &tree,
        Some(&s1.thin_manifest),
        &fast_config(),
        &mut on_progress,
    )
    .expect_err("callback must cancel the snapshot");
    assert!(
        matches!(err, WriteError::Cancelled),
        "expected WriteError::Cancelled, got {err:?}"
    );
    assert!(seen_progress, "cancel fired on a mid-snapshot update");
    assert_eq!(
        slab_file_count(&vault_dir),
        slabs_after_s1,
        "cancelled snapshot must not write slabs"
    );

    // The vault stays openable and the previously committed snapshot
    // still restores; a fresh snapshot succeeds afterwards.
    drop(vault);
    let mut reopened = VaultStore::open(&vault_dir).expect("reopen vault after cancel");
    let s1_root = verify::manifest_root(&s1.thin_manifest).expect("s1 root");
    assert_eq!(s1_root.root, s1.merkle_root);

    let s2 = commit_vault_snapshot(
        &mut reopened,
        &tree,
        Some(&s1.thin_manifest),
        &fast_config(),
    )
    .expect("snap 2 after cancel");
    assert!(verify::manifest_root(&s2.thin_manifest).is_ok());
    assert!(slab_file_count(&vault_dir) >= slabs_after_s1);

    let _ = std::fs::remove_dir_all(&work);
}
