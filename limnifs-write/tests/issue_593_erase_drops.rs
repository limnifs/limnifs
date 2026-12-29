//! #593: `erase_drops` — per-drop key destruction by drop id with the
//! hash-chained erasure audit log.
#![cfg(feature = "key-wrap")]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::erasure::{erase_drops, read_erasure_log, verify_erasure_log, ERASURE_LOG_FILE};
use limnifs_core::key_wrap::KeyPair;
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore};
use limnifs_core::vault_crypto::{drop_key_path, load_drop_keyring_with_identity, DROP_KEYS_DIR};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, query, ManifestCursor, MetadataBlob,
};
use limnifs_write::{commit_vault_snapshot_with_drop_keys, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-593-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn payload(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push(((x >> 24) & 0xFF) as u8);
    }
    out
}

fn parse_blob(manifest: &[u8]) -> (MetadataBlob, u64) {
    let mut c = ManifestCursor::new(manifest);
    parse_manifest_header(&mut c).expect("header");
    parse_feature_flags_section(&mut c).expect("flags");
    let mr = parse_metadata_reference(&mut c).expect("meta ref");
    let raw = mr.inline_metadata.expect("inline");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw)).expect("blob");
    let root = blob.root_inode_number().expect("root");
    (blob, root)
}

fn index_arc(vault: &VaultStore) -> Arc<VaultIndex> {
    Arc::new(VaultIndex::deserialize(&vault.index.serialize()).expect("index clone"))
}

fn fast_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg
}

fn pubkey(kp: &KeyPair) -> [u8; 32] {
    kp.public().to_bytes()
}

fn drops_of(blob: &MetadataBlob, root: u64, path: &str) -> Vec<[u8; 32]> {
    let paths = query::path_map(blob, root).expect("paths");
    let ino = paths.get(Path::new(path)).expect("path").inode_number;
    let inode = blob.inode_by_number(ino).expect("inode");
    query::file_drops(inode)
        .iter()
        .map(|d| *d.as_bytes())
        .collect()
}

fn try_file_bytes(
    source: &VaultSlabSource,
    blob: &MetadataBlob,
    root: u64,
    path: &str,
) -> Result<Vec<u8>, limnifs_core::CoreError> {
    let paths = query::path_map(blob, root).expect("paths");
    let ino = paths.get(Path::new(path)).expect("path").inode_number;
    let inode = blob.inode_by_number(ino).expect("inode");
    limnifs_core::live_tree::file_plaintext(inode, Some(source))
}

struct Fixture {
    vault_dir: PathBuf,
    vault: VaultStore,
    blob: MetadataBlob,
    root: u64,
    secret: Vec<u8>,
    public: Vec<u8>,
    secret_drops: Vec<[u8; 32]>,
    public_drops: Vec<[u8; 32]>,
    alice: KeyPair,
}

fn sealed_vault(name: &str) -> Fixture {
    let work = workdir(name);
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let secret = payload(42, 20_000);
    let public = payload(99, 24_000);
    std::fs::write(tree.join("secret.bin"), &secret).expect("write secret");
    std::fs::write(tree.join("public.bin"), &public).expect("write public");
    let alice = KeyPair::from_secret_bytes([0x11; 32]);
    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let snap = commit_vault_snapshot_with_drop_keys(
        &mut vault,
        &tree,
        None,
        &fast_config(),
        &[pubkey(&alice)],
    )
    .expect("sealed snapshot");
    std::fs::write(vault_dir.join("snap.lim"), &snap.thin_manifest).expect("write manifest");
    let (blob, root) = parse_blob(&snap.thin_manifest);
    let secret_drops = drops_of(&blob, root, "secret.bin");
    let public_drops = drops_of(&blob, root, "public.bin");
    assert_ne!(secret_drops, [] as [[u8; 32]; 0]);
    assert_ne!(public_drops, [] as [[u8; 32]; 0]);
    Fixture {
        vault_dir,
        vault,
        blob,
        root,
        secret,
        public,
        secret_drops,
        public_drops,
        alice,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn erase_drops_destroys_named_drops_and_keeps_others_readable() {
    let f = sealed_vault("erase");
    let ts = 1_700_000_000u64;
    let report = erase_drops(&f.vault_dir, &f.secret_drops, ts).expect("erase_drops");

    let mut sorted = f.secret_drops.clone();
    sorted.sort_unstable();
    assert_eq!(
        report.record.path, "",
        "drop-id erasure records an empty path"
    );
    assert_eq!(report.record.drops, sorted);
    assert_eq!(report.record.removed as usize, sorted.len());
    assert_eq!(report.record.already_erased, 0);
    assert_eq!(report.record.timestamp_unix, ts);
    assert_eq!(report.record.prev_hash, [0u8; 32]);
    assert_eq!(report.erased, sorted);
    assert_eq!(report.already_erased, [] as [[u8; 32]; 0]);

    // Envelopes destroyed for the named drops only; slabs untouched.
    for id in &f.secret_drops {
        assert!(!drop_key_path(&f.vault_dir, id).exists());
    }
    for id in &f.public_drops {
        assert!(drop_key_path(&f.vault_dir, id).is_file());
    }

    // The audit log verifies clean and records the erased drops.
    assert!(f.vault_dir.join(ERASURE_LOG_FILE).is_file());
    let records = read_erasure_log(&f.vault_dir).expect("read log");
    assert_eq!(records, vec![report.record.clone()]);
    let audit = verify_erasure_log(&f.vault_dir).expect("verify log");
    assert_eq!(audit.records, 1);
    assert_eq!(audit.erased_drops, sorted.len());
    assert!(audit.is_clean());

    // secret.bin fails closed; public.bin still opens.
    let ring = load_drop_keyring_with_identity(&f.vault_dir, &f.alice).expect("alice ring");
    let source = VaultSlabSource::new(index_arc(&f.vault), &f.vault_dir).with_drop_keyring(ring);
    assert!(try_file_bytes(&source, &f.blob, f.root, "secret.bin").is_err());
    assert_eq!(
        try_file_bytes(&source, &f.blob, f.root, "public.bin").expect("public opens"),
        f.public
    );
    let _ = f.secret;
    let _ = std::fs::remove_dir_all(f.vault_dir.parent().expect("parent"));
}

#[test]
fn erase_drops_is_idempotent_and_handles_unknown_and_duplicate_ids() {
    let f = sealed_vault("idempotent");
    let ts = 1_700_000_000u64;
    let first = erase_drops(&f.vault_dir, &f.secret_drops, ts).expect("first erase");
    assert_eq!(first.erased.len(), f.secret_drops.len());

    // Re-erasing the same ids: idempotent, nothing removed, recorded.
    let repeat = erase_drops(&f.vault_dir, &f.secret_drops, ts + 1).expect("repeat erase");
    assert_eq!(repeat.erased.len(), 0);
    assert_eq!(repeat.already_erased.len(), f.secret_drops.len());
    assert_eq!(repeat.record.removed, 0);
    assert_eq!(repeat.record.already_erased as usize, f.secret_drops.len());
    assert_eq!(repeat.record.prev_hash, first.record.hash);

    // An unknown drop id is not an error: counted as already erased.
    let unknown = [0xEEu8; 32];
    let unk = erase_drops(&f.vault_dir, &[unknown], ts + 2).expect("unknown id");
    assert_eq!(unk.erased, [] as [[u8; 32]; 0]);
    assert_eq!(unk.already_erased, vec![unknown]);
    assert_eq!(unk.record.already_erased, 1);

    // Duplicate ids collapse; ids are recorded ascending.
    let mut dupes = f.public_drops.clone();
    dupes.extend_from_slice(&f.public_drops);
    dupes.push(f.public_drops[0]);
    let dedup = erase_drops(&f.vault_dir, &dupes, ts + 3).expect("dupes");
    let mut sorted_public = f.public_drops.clone();
    sorted_public.sort_unstable();
    assert_eq!(dedup.record.drops, sorted_public);
    assert_eq!(dedup.erased.len(), sorted_public.len());

    // Chain valid, every recorded drop has no envelope.
    let audit = verify_erasure_log(&f.vault_dir).expect("verify");
    assert!(audit.is_clean());
    assert_eq!(audit.records, 4);
    let _ = std::fs::remove_dir_all(f.vault_dir.parent().expect("parent"));
}

#[test]
fn erase_drops_requires_a_per_drop_key_vault() {
    let dir = workdir("plain");
    let err = erase_drops(&dir, &[[0xAB; 32]], 1).expect_err("no drop-keys dir");
    assert!(matches!(
        err,
        limnifs_core::CoreError::UnsupportedFeature { .. }
    ));
    let _ = std::fs::remove_dir_all(&dir);
    // drop-keys helper constant is part of the fixture surface.
    assert_eq!(DROP_KEYS_DIR, "drop-keys");
}
