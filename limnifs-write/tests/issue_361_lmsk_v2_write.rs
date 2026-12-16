//! #361: the writer emits LMSK v2 seekable containers with per-frame
//! BLAKE3 commitments, so vault drops written through
//! `commit_vault_snapshot` are frame-auditable (PoR-lite).

use std::path::PathBuf;

use limnifs_core::seekable::{parse_seek_footer, DROP_FLAG_SEEKABLE, SEEKABLE_VERSION_V2};
use limnifs_core::vault::VaultStore;
use limnifs_core::verify;
use limnifs_write::{commit_vault_snapshot, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-361-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn text_payload(len: usize) -> Vec<u8> {
    let mut out = String::with_capacity(len);
    let mut line = 0usize;
    while out.len() < len {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "2026-12-16 service=api line={line} status={} bytes={}",
            200 + (line % 3) * 100,
            (line * 997) % 50_000
        );
        line += 1;
    }
    out.truncate(len);
    out.into_bytes()
}

/// Find a seekable drop in the vault's slab files and return its
/// `(codec, container bytes)`.
fn find_seekable_container(vault_dir: &std::path::Path) -> Option<(u8, Vec<u8>)> {
    for entry in std::fs::read_dir(vault_dir)
        .expect("read vault dir")
        .flatten()
    {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(view) = limnifs_core::parse_slab(&bytes) else {
            continue;
        };
        for rec in view.drop_records() {
            if rec.flags & DROP_FLAG_SEEKABLE == 0 {
                continue;
            }
            let start = view.solid_window_offset() + rec.offset_in_window as usize;
            let end = start + rec.len_in_window as usize;
            return Some((rec.representation.codec, bytes[start..end].to_vec()));
        }
    }
    None
}

#[test]
fn vault_snapshot_seekable_drop_is_lmsk_v2_and_frame_auditable() {
    let work = workdir("v2");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("large.bin"), text_payload(3 * 1024 * 1024)).expect("write");

    let mut cfg = WriteConfig::default_v0_1();
    assert!(
        cfg.defaults.seekable_drops,
        "default must emit seekable drops"
    );
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();

    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let snap = commit_vault_snapshot(&mut vault, &tree, None, &cfg).expect("snapshot");
    assert!(snap.new_drops >= 1, "snapshot must register drops");

    let (codec, container) =
        find_seekable_container(&vault_dir).expect("snapshot must emit a seekable drop");
    let footer = parse_seek_footer(&container).expect("footer parses");
    assert_eq!(
        footer.version, SEEKABLE_VERSION_V2,
        "writer must emit LMSK v2 containers"
    );

    // PoR-lite: a frame audit succeeds, and flipping one byte inside a
    // frame body is reported in `failed_frames`.
    let frame_count = footer.frame_count();
    let report =
        verify::verify_sampled_frames(codec, &container, 7, frame_count).expect("sample plan runs");
    assert!(report.is_ok(), "untampered container must pass: {report:?}");
    assert_eq!(report.verified, frame_count);

    let tampered_idx = frame_count / 2;
    let body_offset: usize = footer.comp_lens[..tampered_idx]
        .iter()
        .map(|l| *l as usize)
        .sum();
    let mut tampered = container.clone();
    let pos = body_offset + footer.comp_lens[tampered_idx] as usize / 2;
    tampered[pos] ^= 0xFF;
    let report =
        verify::verify_sampled_frames(codec, &tampered, 7, frame_count).expect("sample plan runs");
    assert!(
        report.failed_frames.contains(&tampered_idx),
        "tampered frame {tampered_idx} must be reported: {:?}",
        report.failed_frames
    );
    assert!(!report.is_ok());

    let _ = std::fs::remove_dir_all(&work);
}
