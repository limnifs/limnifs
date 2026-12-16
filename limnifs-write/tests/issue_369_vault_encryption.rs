//! #369: vault-level client-side encryption — sealed drops, key hook,
//! tamper naming the slab, HPKE envelopes + envelope-only rotation.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::slab_source::SlabSource;
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore};
use limnifs_core::vault_crypto::VaultKey;
use limnifs_core::verify;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, query, ManifestCursor, MetadataBlob,
};
use limnifs_write::{commit_vault_snapshot, commit_vault_snapshot_with_key, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-369-{name}-{}-{seq}", std::process::id()));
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

fn slab_files(vault_dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(vault_dir)
        .expect("read dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("slab-"))
        })
        .collect()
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

#[test]
fn sealed_vault_round_trips_and_hides_plaintext() {
    let work = workdir("sealed");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let data = payload(42, 20_000);
    std::fs::write(tree.join("secret.bin"), &data).expect("write");
    let key = VaultKey::from_master([0x42; 32], AEAD_XCHACHA20_POLY1305).expect("key");

    let mut vault = VaultStore::open(&vault_dir).expect("open");
    let snap = commit_vault_snapshot_with_key(&mut vault, &tree, None, &fast_config(), &key)
        .expect("sealed snapshot");
    assert!(verify::manifest_root(&snap.thin_manifest).is_ok());
    assert_eq!(vault.index.drop_count(), 1);
    let (blob, root) = parse_blob(&snap.thin_manifest);
    let paths = query::path_map(&blob, root).expect("paths");
    let ino = paths
        .get(Path::new("secret.bin"))
        .expect("path")
        .inode_number;
    let inode = blob.inode_by_number(ino).expect("inode");
    let drop_id = match &inode.content_handle {
        limnifs_core::ContentHandle::SliceMap(slices) => slices[0].drop_id,
        other => panic!("expected slice map, got {other:?}"),
    };

    // Slab bytes carry ciphertext: header crypto_hint + record aead set,
    // and the plaintext marker is absent from the slab file.
    let slabs = slab_files(&vault_dir);
    assert_eq!(slabs.len(), 1);
    let slab_bytes = std::fs::read(&slabs[0]).expect("slab");
    let view = limnifs_core::parse_slab(&slab_bytes).expect("slab parses");
    assert_eq!(view.header().crypto_hint, AEAD_XCHACHA20_POLY1305);
    assert!(view
        .drop_records()
        .iter()
        .all(|r| r.representation.aead == AEAD_XCHACHA20_POLY1305));
    let marker = &data[..64];
    assert!(
        !slab_bytes.windows(marker.len()).any(|w| w == marker),
        "plaintext marker leaked into the slab"
    );

    // Without a key the reader sees no plaintext.
    let plain_source = VaultSlabSource::new(index_arc(&vault), &vault_dir);
    let no_key = plain_source.plaintext_for(drop_id.as_bytes());
    assert!(
        matches!(no_key, Some(Err(_))),
        "sealed drop must fail closed without a key"
    );

    // With the key the snapshot restores byte-exact through the vault.
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(key.clone());
    assert_eq!(file_bytes(&source, &blob, root, "secret.bin"), data);
    assert!(verify::verify_drop(&source, &drop_id).is_ok());

    // Wrong key fails closed.
    let wrong = VaultKey::from_master([0x99; 32], AEAD_XCHACHA20_POLY1305).expect("wrong key");
    let wrong_source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(wrong);
    assert!(wrong_source
        .plaintext_for(drop_id.as_bytes())
        .unwrap()
        .is_err());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn tampered_slab_fails_verify_naming_the_slab_id() {
    let work = workdir("tamper");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("data.bin"), payload(7, 20_000)).expect("write");
    let key = VaultKey::from_master([0x24; 32], AEAD_XCHACHA20_POLY1305).expect("key");

    let mut vault = VaultStore::open(&vault_dir).expect("open");
    let snap = commit_vault_snapshot_with_key(&mut vault, &tree, None, &fast_config(), &key)
        .expect("snapshot");
    let (blob, root) = parse_blob(&snap.thin_manifest);
    let paths = query::path_map(&blob, root).expect("paths");
    let ino = paths.get(Path::new("data.bin")).expect("path").inode_number;
    let inode = blob.inode_by_number(ino).expect("inode");
    let drop_id = match &inode.content_handle {
        limnifs_core::ContentHandle::SliceMap(slices) => slices[0].drop_id,
        other => panic!("expected slice map, got {other:?}"),
    };
    let slab_ids = vault.index.slab_ids();
    assert_eq!(slab_ids.len(), 1);
    let slab_id = slab_ids[0];

    // Sanity: untampered verifies through the keyed source.
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(key.clone());
    assert!(verify::verify_drop(&source, &drop_id).is_ok());
    drop(source);

    // Flip one byte in the slab's payload window (last byte of the file).
    let slabs = slab_files(&vault_dir);
    let mut bytes = std::fs::read(&slabs[0]).expect("slab");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&slabs[0], &bytes).expect("write tampered");

    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(key);
    let err = verify::verify_drop(&source, &drop_id)
        .expect_err("tampered ciphertext must fail verification");
    let msg = err.to_string();
    assert!(
        msg.contains("slab") && msg.contains("SlabId"),
        "error must name the offending slab id: {msg}"
    );
    assert!(
        msg.contains(&format!("ordinal: {}", slab_id.ordinal)),
        "error must carry the slab ordinal: {msg}"
    );
    let report = verify::verify_drops(&source, &[drop_id]);
    assert_eq!(report.failed.len(), 1);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn unencrypted_vaults_stay_readable() {
    let work = workdir("plain");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let data = payload(9, 20_000);
    std::fs::write(tree.join("plain.bin"), &data).expect("write");
    let mut vault = VaultStore::open(&vault_dir).expect("open");
    let snap = commit_vault_snapshot(&mut vault, &tree, None, &fast_config()).expect("snap");
    let (blob, root) = parse_blob(&snap.thin_manifest);
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir);
    assert_eq!(file_bytes(&source, &blob, root, "plain.bin"), data);
    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(feature = "key-wrap")]
mod envelope_tests {
    use super::*;
    use limnifs_core::key_wrap::KeyPair;
    use limnifs_core::vault_crypto::{
        envelope_file_size, load_vault_key_with_identity, rewrap_vault_key_envelopes,
        write_vault_key_envelopes,
    };

    fn pubkey(kp: &KeyPair) -> [u8; 32] {
        let public = kp.public();
        let mut out = [0u8; 32];
        out.copy_from_slice(public.as_bytes());
        out
    }

    #[test]
    fn zero_knowledge_round_trip_with_recipient_identity_and_rotation() {
        let work = workdir("envelope");
        let vault_dir = work.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("vault dir");
        let tree = work.join("tree");
        std::fs::create_dir_all(&tree).expect("tree");
        let data = payload(11, 30_000);
        std::fs::write(tree.join("top-secret.bin"), &data).expect("write");

        let alice = KeyPair::from_secret_bytes([0x11; 32]);
        let bob_keypair = KeyPair::from_secret_bytes([0x22; 32]);
        let carol = KeyPair::from_secret_bytes([0x33; 32]);
        let written_key = VaultKey::from_master([0x5A; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        write_vault_key_envelopes(&vault_dir, &written_key, &[pubkey(&alice)]).expect("envelopes");

        // Writer loads the key only through Alice's identity envelope.
        let key_for_write =
            load_vault_key_with_identity(&vault_dir, &alice).expect("alice unwraps");
        assert_eq!(key_for_write, written_key);
        let mut vault = VaultStore::open(&vault_dir).expect("open");
        let snap =
            commit_vault_snapshot_with_key(&mut vault, &tree, None, &fast_config(), &key_for_write)
                .expect("sealed snapshot");
        let (blob, root) = parse_blob(&snap.thin_manifest);

        // Restore with ONLY Alice's identity: reload the key from the
        // envelopes and read the snapshot back.
        let key_for_read =
            load_vault_key_with_identity(&vault_dir, &alice).expect("alice unwraps again");
        let source =
            VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(key_for_read);
        assert_eq!(file_bytes(&source, &blob, root, "top-secret.bin"), data);
        drop(source);
        // Bob is not a recipient yet.
        assert!(load_vault_key_with_identity(&vault_dir, &bob_keypair).is_err());

        // Rotation: rewraps only the envelope file (< 1 MB regardless of
        // vault size); slabs are untouched and still restore.
        let before_slab: Vec<u8> = slab_files(&vault_dir)
            .iter()
            .map(|p| std::fs::read(p).expect("slab"))
            .collect::<Vec<_>>()
            .concat();
        let rotated_size =
            rewrap_vault_key_envelopes(&vault_dir, &alice, &[pubkey(&bob_keypair), pubkey(&carol)])
                .expect("rewrap");
        assert_eq!(rotated_size, envelope_file_size(2));
        assert!(rotated_size < 1024 * 1024, "rotation must stay tiny");
        let after_slab: Vec<u8> = slab_files(&vault_dir)
            .iter()
            .map(|p| std::fs::read(p).expect("slab"))
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(before_slab, after_slab, "rotation touches no slab bytes");
        assert!(load_vault_key_with_identity(&vault_dir, &alice).is_err());
        let key_after_rotation =
            load_vault_key_with_identity(&vault_dir, &bob_keypair).expect("bob_keypair unwraps");
        assert_eq!(key_after_rotation, written_key);
        let source =
            VaultSlabSource::new(index_arc(&vault), &vault_dir).with_master_key(key_after_rotation);
        assert_eq!(file_bytes(&source, &blob, root, "top-secret.bin"), data);

        let _ = std::fs::remove_dir_all(&work);
    }
}
