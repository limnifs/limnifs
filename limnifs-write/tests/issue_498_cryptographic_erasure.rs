//! #498: cryptographic erasure — per-drop key envelopes, erasing one
//! file's key envelopes, other files stay readable, hash-chained audit
//! record, idempotent re-erase.
#![cfg(feature = "key-wrap")]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::erasure::{erase_path, read_erasure_log, verify_erasure_log, ERASURE_LOG_FILE};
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
    let p = std::env::temp_dir().join(format!("limnifs-498-{name}-{}-{seq}", std::process::id()));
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

#[test]
#[allow(clippy::too_many_lines)]
fn erase_one_files_keys_other_files_stay_readable_and_audit_records() {
    let work = workdir("erase");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");

    let secret = payload(42, 20_000);
    let public = payload(99, 24_000);
    std::fs::write(tree.join("secret.bin"), &secret).expect("write secret");
    std::fs::write(tree.join("public.bin"), &public).expect("write public");
    std::fs::write(tree.join("tiny.txt"), b"inline").expect("write tiny");

    let alice = KeyPair::from_secret_bytes([0x11; 32]);
    let mallory = KeyPair::from_secret_bytes([0x22; 32]);

    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let snap = commit_vault_snapshot_with_drop_keys(
        &mut vault,
        &tree,
        None,
        &fast_config(),
        &[pubkey(&alice)],
    )
    .expect("per-drop-key sealed snapshot");
    let manifest_path = vault_dir.join("snap.lim");
    std::fs::write(&manifest_path, &snap.thin_manifest).expect("write snapshot manifest");

    let (blob, root) = parse_blob(&snap.thin_manifest);
    let secret_drops = drops_of(&blob, root, "secret.bin");
    let public_drops = drops_of(&blob, root, "public.bin");
    assert!(!secret_drops.is_empty(), "secret drops sealed");
    assert!(!public_drops.is_empty(), "public drops present");
    assert!(
        secret_drops.iter().all(|d| !public_drops.contains(d)),
        "distinct files must have distinct drops for this test"
    );

    // Every new drop got its own key envelope file.
    for drop_id in secret_drops.iter().chain(public_drops.iter()) {
        assert!(
            drop_key_path(&vault_dir, drop_id).is_file(),
            "drop key envelope must exist before erasure"
        );
    }
    assert!(vault_dir.join(DROP_KEYS_DIR).is_dir());

    // Ciphertext: slab bytes do not contain the plaintext.
    let slab_bytes: Vec<u8> = std::fs::read_dir(&vault_dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("slab-"))
        })
        .flat_map(|p| std::fs::read(p).expect("slab"))
        .collect();
    let marker = &secret[..64];
    assert!(
        !slab_bytes.windows(marker.len()).any(|w| w == marker),
        "plaintext marker leaked into the slab"
    );

    // Before erasure: both files decrypt through the per-drop keyring.
    let ring = load_drop_keyring_with_identity(&vault_dir, &alice).expect("alice ring");
    assert_eq!(ring.len(), secret_drops.len() + public_drops.len());
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_drop_keyring(ring);
    assert_eq!(
        try_file_bytes(&source, &blob, root, "secret.bin").expect("secret opens"),
        secret
    );
    assert_eq!(
        try_file_bytes(&source, &blob, root, "public.bin").expect("public opens"),
        public
    );
    drop(source);

    // Wrong identity cannot unwrap the per-drop envelopes.
    assert!(load_drop_keyring_with_identity(&vault_dir, &mallory).is_err());

    // Erase secret.bin's key material.
    let ts = 1_700_000_000u64;
    let record = erase_path(
        &vault_dir,
        &snap.thin_manifest,
        &manifest_path,
        "secret.bin",
        ts,
    )
    .expect("erase secret.bin");
    assert_eq!(record.path, "secret.bin");
    assert_eq!(record.drops, secret_drops);
    assert_eq!(record.removed as usize, secret_drops.len());
    assert_eq!(record.already_erased, 0);
    assert_eq!(record.timestamp_unix, ts);
    assert_eq!(record.prev_hash, [0u8; 32], "first record links to genesis");

    // Key envelopes for secret.bin's drops are gone; public.bin's remain.
    for drop_id in &secret_drops {
        assert!(
            !drop_key_path(&vault_dir, drop_id).exists(),
            "erased drop key envelope must be destroyed"
        );
    }
    for drop_id in &public_drops {
        assert!(
            drop_key_path(&vault_dir, drop_id).is_file(),
            "other files' key envelopes must be untouched"
        );
    }

    // The ciphertext stays behind (slabs untouched).
    let slab_after: Vec<u8> = std::fs::read_dir(&vault_dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("slab-"))
        })
        .flat_map(|p| std::fs::read(p).expect("slab"))
        .collect();
    assert_eq!(slab_bytes, slab_after, "erasure must not rewrite slabs");

    // Audit log exists and is verifiable.
    assert!(vault_dir.join(ERASURE_LOG_FILE).is_file());
    let records = read_erasure_log(&vault_dir).expect("read log");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0], record);
    let report = verify_erasure_log(&vault_dir).expect("verify log");
    assert_eq!(report.records, 1);
    assert_eq!(report.erased_drops, secret_drops.len());
    assert!(report.is_clean());

    // After erasure: secret.bin fails closed; public.bin still opens.
    let ring_after = load_drop_keyring_with_identity(&vault_dir, &alice).expect("alice ring 2");
    assert_eq!(ring_after.len(), public_drops.len());
    let source_after =
        VaultSlabSource::new(index_arc(&vault), &vault_dir).with_drop_keyring(ring_after);
    let err = try_file_bytes(&source_after, &blob, root, "secret.bin")
        .expect_err("erased file must not decrypt");
    let msg = err.to_string();
    assert!(
        msg.contains("key envelope") || msg.contains("erased"),
        "error must explain the missing key: {msg}"
    );
    assert_eq!(
        try_file_bytes(&source_after, &blob, root, "public.bin").expect("public still opens"),
        public
    );
    drop(source_after);

    // Idempotent re-erase: succeeds, removes nothing, records the repeat.
    let repeat_record = erase_path(
        &vault_dir,
        &snap.thin_manifest,
        &manifest_path,
        "secret.bin",
        ts + 1,
    )
    .expect("re-erase is idempotent");
    assert_eq!(repeat_record.removed, 0);
    assert_eq!(repeat_record.already_erased as usize, secret_drops.len());
    assert_eq!(
        repeat_record.prev_hash, record.hash,
        "chain links to prior record"
    );
    let records = read_erasure_log(&vault_dir).expect("read log 2");
    assert_eq!(records.len(), 2);
    assert_eq!(records[1], repeat_record);
    let report = verify_erasure_log(&vault_dir).expect("verify log 2");
    assert_eq!(report.records, 2);
    assert_eq!(report.erased_drops, secret_drops.len());
    assert!(report.is_clean());

    // Inline file has no drops to erase: explicit error, no tampering.
    let inline_err = erase_path(
        &vault_dir,
        &snap.thin_manifest,
        &manifest_path,
        "tiny.txt",
        ts + 2,
    )
    .expect_err("inline file cannot be erased via drop keys");
    assert!(inline_err.to_string().contains("inline"), "{inline_err}");
    // Missing path errors too.
    assert!(erase_path(
        &vault_dir,
        &snap.thin_manifest,
        &manifest_path,
        "does-not-exist.bin",
        ts + 2,
    )
    .is_err());
    assert_eq!(
        read_erasure_log(&vault_dir).expect("log unchanged").len(),
        2
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn erasure_refuses_vault_without_per_drop_keys() {
    let work = workdir("plain");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("mkdir");
    // A manifest is not even needed: the vault lacks drop-keys/.
    let err = erase_path(
        &vault_dir,
        &[],
        &vault_dir.join("snap.lim"),
        "secret.bin",
        1,
    )
    .expect_err("plain vault must refuse erasure");
    assert!(
        err.to_string().contains(DROP_KEYS_DIR),
        "error names the missing directory: {err}"
    );
    let _ = std::fs::remove_dir_all(&work);
}
