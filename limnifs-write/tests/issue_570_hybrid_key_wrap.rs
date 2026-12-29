//! #570: hybrid X25519 + ML-KEM-768 (FIPS 203) vault key envelopes —
//! vault-level and per-drop round trips, envelope version 2, and the
//! clean version error a previous-version (v1-only) reader reports.

#![cfg(feature = "key-wrap-pq")]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use limnifs_core::key_wrap::KeyPair;
use limnifs_core::key_wrap_pq::{
    unwrap_key_hybrid, wrap_key_hybrid, HybridKeyPair, HybridPublicKey,
};
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore};
use limnifs_core::vault_crypto::{
    drop_envelope_file_size_hybrid, envelope_file_size_hybrid,
    load_drop_keyring_with_hybrid_identity, load_drop_keyring_with_identity,
    load_vault_key_with_hybrid_identity, load_vault_key_with_identity,
    rewrap_vault_key_envelopes_hybrid, vault_key_envelope_version,
    write_vault_key_envelopes_hybrid, VaultKey, DROP_KEYS_DIR,
};
use limnifs_core::verify;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, query, CoreError, ManifestCursor, MetadataBlob,
};
use limnifs_write::{
    commit_vault_snapshot_with_hybrid_drop_keys, commit_vault_snapshot_with_key, WriteConfig,
};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-570-{name}-{}-{seq}", std::process::id()));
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

fn file_bytes(source: &VaultSlabSource, blob: &MetadataBlob, root: u64, path: &str) -> Vec<u8> {
    let paths = query::path_map(blob, root).expect("paths");
    let ino = paths.get(Path::new(path)).expect("path").inode_number;
    let inode = blob.inode_by_number(ino).expect("inode");
    limnifs_core::live_tree::file_plaintext(inode, Some(source)).expect("read back")
}

fn fast_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg
}

fn hybrid_keypair(seed: u8) -> HybridKeyPair {
    HybridKeyPair::from_seed(&[seed; 32]).expect("hybrid keypair")
}

fn collect_lkey_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("lkey") {
                out.push(path);
            }
        }
    }
    out
}

#[test]
fn hybrid_key_wrap_round_trip_and_tamper() {
    let alice = hybrid_keypair(0x11);
    let dave = hybrid_keypair(0x22);
    let master = b"32-byte master key for AEAD12345";
    let envelope = wrap_key_hybrid(&alice.public_key(), master).expect("wrap");
    assert_eq!(
        unwrap_key_hybrid(&alice, &envelope).expect("unwrap"),
        master
    );
    assert!(unwrap_key_hybrid(&dave, &envelope).is_err());
    let mut tampered = envelope.clone();
    tampered.kem_ciphertext[7] ^= 0x01;
    assert!(unwrap_key_hybrid(&alice, &tampered).is_err());
}

#[test]
fn hybrid_vault_envelopes_round_trip_and_classic_reader_rejects_with_version_error() {
    let work = workdir("vault");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let data = payload(11, 30_000);
    std::fs::write(tree.join("top-secret.bin"), &data).expect("write");

    let alice = hybrid_keypair(0x11);
    let dave = hybrid_keypair(0x22);
    let key = VaultKey::from_master([0x5A; 32], AEAD_XCHACHA20_POLY1305).expect("key");
    let size = write_vault_key_envelopes_hybrid(&vault_dir, &key, &[alice.public_key()])
        .expect("hybrid envelopes");
    assert_eq!(size, envelope_file_size_hybrid(1));
    assert_eq!(vault_key_envelope_version(&vault_dir).expect("version"), 2);

    // The hybrid identity unwraps the master key.
    let loaded = load_vault_key_with_hybrid_identity(&vault_dir, &alice).expect("alice");
    assert_eq!(loaded, key);

    // A classic (v1-only path) reader rejects the version-2 envelope
    // file cleanly with a version error, not a silent failure.
    let classic = KeyPair::from_secret_bytes([0x11; 32]);
    match load_vault_key_with_identity(&vault_dir, &classic) {
        Err(CoreError::UnsupportedFeature { feature }) => {
            assert!(feature.contains("version 2"), "{feature}");
        }
        other => panic!("expected UnsupportedFeature version 2, got {other:?}"),
    }

    // A vault snapshot sealed with the unwrapped key restores only for
    // an identity that can unwrap the hybrid envelope.
    let mut vault = VaultStore::open(&vault_dir).expect("open");
    let snap = commit_vault_snapshot_with_key(&mut vault, &tree, None, &fast_config(), &loaded)
        .expect("sealed snapshot");
    assert!(verify::manifest_root(&snap.thin_manifest).is_ok());
    let (blob, root) = parse_blob(&snap.thin_manifest);
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(loaded);
    assert_eq!(file_bytes(&source, &blob, root, "top-secret.bin"), data);
    drop(source);

    // Rotation rewraps the tiny envelope file only; the old identity
    // stops unwrapping, the new one restores the same snapshot.
    let rotated = rewrap_vault_key_envelopes_hybrid(&vault_dir, &alice, &[dave.public_key()])
        .expect("rotate");
    assert_eq!(rotated, envelope_file_size_hybrid(1));
    assert!(load_vault_key_with_hybrid_identity(&vault_dir, &alice).is_err());
    let dave_key = load_vault_key_with_hybrid_identity(&vault_dir, &dave).expect("dave");
    assert_eq!(dave_key, key);
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(dave_key);
    assert_eq!(file_bytes(&source, &blob, root, "top-secret.bin"), data);

    // Mixed recipient file: dave + carol both unwrap.
    let carol = hybrid_keypair(0x33);
    let rotated = rewrap_vault_key_envelopes_hybrid(
        &vault_dir,
        &dave,
        &[dave.public_key(), carol.public_key()],
    )
    .expect("rotate two");
    assert_eq!(rotated, envelope_file_size_hybrid(2));
    assert_eq!(
        load_vault_key_with_hybrid_identity(&vault_dir, &dave).expect("dave"),
        key
    );
    assert_eq!(
        load_vault_key_with_hybrid_identity(&vault_dir, &carol).expect("carol"),
        key
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn hybrid_per_drop_envelopes_round_trip_and_classic_reader_rejects_with_version_error() {
    let work = workdir("dropkeys");
    let vault_dir = work.join("vault");
    std::fs::create_dir_all(&vault_dir).expect("vault dir");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let data = payload(19, 28_000);
    std::fs::write(tree.join("secret.bin"), &data).expect("write");

    let alice = hybrid_keypair(0x44);
    let mut vault = VaultStore::open(&vault_dir).expect("open");
    let snap = commit_vault_snapshot_with_hybrid_drop_keys(
        &mut vault,
        &tree,
        None,
        &fast_config(),
        &[alice.public_key()],
    )
    .expect("hybrid drop-key snapshot");
    let (blob, root) = parse_blob(&snap.thin_manifest);

    // Every drop key envelope is version 2 with hybrid-sized records.
    let lkey_files = collect_lkey_files(&vault_dir.join(DROP_KEYS_DIR));
    assert_ne!(lkey_files.len(), 0);
    for path in &lkey_files {
        let raw = std::fs::read(path).expect("lkey");
        assert_eq!(&raw[..5], b"LDKE\x02");
        assert_eq!(raw.len(), drop_envelope_file_size_hybrid(1));
    }

    // The hybrid identity reads the whole ring and restores the file.
    let ring = load_drop_keyring_with_hybrid_identity(&vault_dir, &alice).expect("ring");
    assert_eq!(ring.len(), lkey_files.len());
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_drop_keyring(ring);
    assert_eq!(file_bytes(&source, &blob, root, "secret.bin"), data);
    drop(source);

    // A classic reader rejects the version-2 `.lkey` files cleanly.
    let classic = KeyPair::from_secret_bytes([0x44; 32]);
    match load_drop_keyring_with_identity(&vault_dir, &classic) {
        Err(CoreError::UnsupportedFeature { feature }) => {
            assert!(feature.contains("version 2"), "{feature}");
        }
        other => panic!("expected UnsupportedFeature version 2, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn hybrid_public_key_parsing_rejects_bad_lengths_and_keys() {
    let alice = hybrid_keypair(0x55);
    let bytes = alice.public_key().to_bytes();
    assert_eq!(bytes.len(), 1216);
    let parsed = HybridPublicKey::from_bytes(&bytes).expect("parse");
    assert_eq!(parsed.x25519_public(), alice.x25519_public_key());
    assert!(HybridPublicKey::from_bytes(&bytes[..1215]).is_err());
    let mut bad = bytes;
    // Set a coefficient in the ML-KEM encapsulation key out of range:
    // 12-bit coefficients are 0..q-1 (q = 3329 = 0xD01); 0xFFF fails.
    bad[0] = 0xFF;
    bad[1] = 0xFF;
    assert!(HybridPublicKey::from_bytes(&bad).is_err());
}
