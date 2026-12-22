//! #457: LMSK v1 is the default seekable container (readable by every
//! reader); LMSK v2 (per-frame BLAKE3 commitments) is opt-in via
//! `WriteConfig::defaults.seekable_v2`, and vault snapshots keep v2
//! (frame-auditable, #361).

use std::path::PathBuf;

use limnifs_core::seekable::SEEKABLE_VERSION_V2;
use limnifs_core::seekable::{parse_seek_footer, DROP_FLAG_SEEKABLE, SEEKABLE_VERSION};
use limnifs_write::{write_directory_with_config, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-457-{name}-{}-{seq}", std::process::id()));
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
            "2026-12-22 service=api line={line} status={} bytes={}",
            200 + (line % 3) * 100,
            (line * 997) % 50_000
        );
        line += 1;
    }
    out.truncate(len);
    out.into_bytes()
}

fn test_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg
}

fn write_tree(work: &std::path::Path) -> PathBuf {
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("large.bin"), text_payload(3 * 1024 * 1024)).expect("write");
    tree
}

/// Find a seekable drop in a `WriteArtifact`'s slabs and return its
/// `(codec, container bytes)`.
fn find_seekable_container(art: &limnifs_write::WriteArtifact) -> Option<(u8, Vec<u8>)> {
    for slab in &art.slabs {
        let Ok(view) = limnifs_core::parse_slab(&slab.bytes) else {
            continue;
        };
        for rec in view.drop_records() {
            if rec.flags & DROP_FLAG_SEEKABLE == 0 {
                continue;
            }
            let start = view.solid_window_offset() + rec.offset_in_window as usize;
            let end = start + rec.len_in_window as usize;
            return Some((rec.representation.codec, slab.bytes[start..end].to_vec()));
        }
    }
    None
}

#[test]
fn default_writer_emits_lmsk_v1_seekable_containers() {
    let work = workdir("v1");
    let tree = write_tree(&work);
    assert!(
        !test_config().defaults.seekable_v2,
        "seekable_v2 must default to off"
    );

    let art = write_directory_with_config(&tree, &test_config()).expect("write");
    let (_codec, container) =
        find_seekable_container(&art).expect("default writer must emit a seekable drop");
    let footer = parse_seek_footer(&container).expect("footer parses");
    assert_eq!(
        footer.version, SEEKABLE_VERSION,
        "default writer must emit LMSK v1 (readable by readers ≤ 0.3.66)"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn seekable_v2_option_emits_lmsk_v2() {
    let work = workdir("v2");
    let tree = write_tree(&work);
    let mut cfg = test_config();
    cfg.defaults.seekable_v2 = true;

    let art = write_directory_with_config(&tree, &cfg).expect("write");
    let (codec, container) =
        find_seekable_container(&art).expect("opt-in v2 writer must emit a seekable drop");
    let footer = parse_seek_footer(&container).expect("footer parses");
    assert_eq!(
        footer.version, SEEKABLE_VERSION_V2,
        "seekable_v2 = true must emit LMSK v2"
    );
    assert!(
        limnifs_core::verify::verify_frame(codec, &container, 0).is_ok(),
        "v2 frame audit must pass on the opt-in container"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn vault_snapshot_keeps_lmsk_v2_by_default() {
    use limnifs_core::vault::VaultStore;
    use limnifs_write::commit_vault_snapshot;

    let work = workdir("vault");
    let tree = write_tree(&work);
    let vault_dir = work.join("vault");

    let cfg = test_config();
    assert!(!cfg.defaults.seekable_v2, "caller config defaults to v1");
    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let snap = commit_vault_snapshot(&mut vault, &tree, None, &cfg).expect("snapshot");
    assert!(snap.new_drops >= 1);

    // Find the seekable drop in the vault's slab files.
    let mut found: Option<(u8, Vec<u8>)> = None;
    for entry in std::fs::read_dir(&vault_dir).expect("vault dir").flatten() {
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
            found = Some((rec.representation.codec, bytes[start..end].to_vec()));
            break;
        }
        if found.is_some() {
            break;
        }
    }
    let (_codec, container) = found.expect("vault snapshot must emit a seekable drop");
    let footer = parse_seek_footer(&container).expect("footer parses");
    assert_eq!(
        footer.version, SEEKABLE_VERSION_V2,
        "vault snapshots stay LMSK v2 (frame-auditable, #361)"
    );

    let _ = std::fs::remove_dir_all(&work);
}
