//! Whole-file categorizer drops (ELF executables → BCJ) dedupe against a
//! base image / vault registry exactly like chunk drops (#466).
//!
//! Before the fix, `process_whole_file_drop` never consulted
//! `base_drop_index`, so layer and vault writes re-emitted unchanged
//! whole-file drops into new slabs — the real-workload OCI benchmark
//! showed 63 MiB of duplicated ELF drops per image version.

use std::path::{Path, PathBuf};

use limnifs_core::vault::VaultStore;
use limnifs_write::{
    commit_vault_snapshot, profile, write_directory_with_config, write_layer, WriteConfig,
};

fn make_workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-wholefile-base-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Minimal x86-64 ELF header + deterministic pseudo-random payload: the
/// `ExecutableCategorizer` claims it as a whole-file BCJ drop.
fn elf_blob(len: usize, seed: u32) -> Vec<u8> {
    let mut out = vec![0u8; len];
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // little-endian
    out[18] = 0x3e; // EM_X86_64
    out[19] = 0x00;
    let mut x = seed;
    for byte in out.iter_mut().skip(20) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *byte = (x >> 24) as u8;
    }
    out
}

fn write_artifact_to(artifact: &limnifs_write::WriteArtifact, manifest_path: &Path) {
    let dir = manifest_path.parent().expect("parent");
    std::fs::write(manifest_path, &artifact.bytes).expect("write manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("name");
        std::fs::write(dir.join(name), &slab.bytes).expect("write slab");
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar.locator.rsplit(['/', ':']).next().expect("name");
        std::fs::write(dir.join(name), &sidecar.bytes).expect("write sidecar");
    }
}

fn slab_bytes(artifact: &limnifs_write::WriteArtifact) -> usize {
    artifact.slabs.iter().map(|s| s.bytes.len()).sum()
}

#[test]
fn unchanged_whole_file_drop_is_referenced_not_re_emitted() {
    let work = make_workdir("layer");
    let tree = work.join("tree");
    std::fs::create_dir_all(tree.join("bin")).expect("tree");
    std::fs::write(tree.join("bin/tool"), elf_blob(120_000, 0x1234)).expect("elf");
    let cfg: WriteConfig = profile::balanced();

    let base = write_directory_with_config(&tree, &cfg).expect("base write");
    // The categorizer must have claimed the ELF: one whole-file drop, not
    // per-chunk drops.
    assert!(
        base.drop_count <= 2,
        "expected whole-file claim, got {} drops",
        base.drop_count
    );
    assert!(slab_bytes(&base) > 10_000, "base must carry slab bytes");
    let base_path = work.join("base.lim");
    write_artifact_to(&base, &base_path);

    // Unchanged tree → layer references the whole-file drop, zero slab bytes.
    let layer = write_layer(&base_path, &tree, &cfg).expect("layer write");
    assert_eq!(
        slab_bytes(&layer),
        0,
        "unchanged whole-file drop must not be re-emitted (got {} slab bytes, {} drops)",
        slab_bytes(&layer),
        layer.drop_count
    );

    // A changed ELF file is a new whole-file drop and lands in the layer.
    std::fs::write(tree.join("bin/tool"), elf_blob(120_000, 0x5678)).expect("elf 2");
    let layer2 = write_layer(&base_path, &tree, &cfg).expect("layer write 2");
    assert!(
        slab_bytes(&layer2) > 10_000,
        "changed whole-file drop must be stored in the layer"
    );
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn vault_snapshot_dedupes_whole_file_drops() {
    let work = make_workdir("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("tool"), elf_blob(150_000, 0x9abc)).expect("elf");
    let cfg = profile::balanced();
    assert!(
        !cfg.categorizers.is_empty(),
        "balanced profile must ship categorizers"
    );

    let vault_dir = work.join("vault");
    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let s1 = commit_vault_snapshot(&mut vault, &tree, None, &cfg).expect("snap 1");
    assert!(s1.new_drops >= 1);
    // Same tree, carry_forward off → pure drop-id dedupe path.
    let s2 = commit_vault_snapshot(&mut vault, &tree, None, &cfg).expect("snap 2");
    assert_eq!(s2.new_drops, 0, "unchanged whole-file drop must dedupe");
    assert_eq!(s2.new_slabs, 0, "no new slab for a fully-deduped snapshot");
    let _ = std::fs::remove_dir_all(&work);
}
