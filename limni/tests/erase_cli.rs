//! Integration test for `limni erase` / `limni verify-erasure` (#498).
//!
//! Builds a per-drop-key sealed vault, erases one file's key envelopes
//! through the CLI, and confirms the erased file fails to decrypt while
//! the other file still opens and the audit log verifies.
use std::path::{Path, PathBuf};
use std::process::Command;

use limnifs_core::erasure::{read_erasure_log, verify_erasure_log};
use limnifs_core::key_wrap::KeyPair;
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore};
use limnifs_core::vault_crypto::{drop_key_path, load_drop_keyring_with_identity};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, query, ManifestCursor, MetadataBlob,
};
use limnifs_write::{commit_vault_snapshot_with_drop_keys, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limni-erase-cli-{name}-{}-{seq}",
        std::process::id()
    ));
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

fn index_arc(vault: &VaultStore) -> std::sync::Arc<VaultIndex> {
    std::sync::Arc::new(VaultIndex::deserialize(&vault.index.serialize()).expect("index clone"))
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

fn drops_of(blob: &MetadataBlob, root: u64, path: &str) -> Vec<[u8; 32]> {
    let paths = query::path_map(blob, root).expect("paths");
    let ino = paths.get(Path::new(path)).expect("path").inode_number;
    let inode = blob.inode_by_number(ino).expect("inode");
    query::file_drops(inode)
        .iter()
        .map(|d| *d.as_bytes())
        .collect()
}

fn limni(args: &[&str]) -> std::process::Output {
    Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("bin"))
        .args(args)
        .output()
        .expect("spawn limni")
}

#[test]
#[allow(clippy::too_many_lines)]
fn erase_cli_workflow() {
    let work = workdir("workflow");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let secret = payload(7, 30_000);
    let public = payload(8, 28_000);
    std::fs::write(tree.join("secret.bin"), &secret).expect("write");
    std::fs::write(tree.join("public.bin"), &public).expect("write");

    let alice = KeyPair::from_secret_bytes([0x44; 32]);
    let pubkey = alice.public().to_bytes();
    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    let snap = commit_vault_snapshot_with_drop_keys(&mut vault, &tree, None, &cfg, &[pubkey])
        .expect("sealed snapshot");
    let manifest_path = vault_dir.join("snap.lim");
    std::fs::write(&manifest_path, &snap.thin_manifest).expect("write manifest");

    let (blob, root) = parse_blob(&snap.thin_manifest);
    let secret_drops = drops_of(&blob, root, "secret.bin");
    let public_drops = drops_of(&blob, root, "public.bin");
    assert!(!secret_drops.is_empty() && !public_drops.is_empty());
    for d in &secret_drops {
        assert!(drop_key_path(&vault_dir, d).is_file());
    }

    // Erase secret.bin via a manifest path target.
    let out = limni(&[
        "erase",
        manifest_path.to_str().expect("utf8"),
        "--path",
        "secret.bin",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "erase failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("erase --json");
    assert_eq!(v["path"], "secret.bin");
    assert_eq!(
        v["removed"].as_u64().unwrap(),
        u64::try_from(secret_drops.len()).expect("fits u64")
    );
    assert_eq!(v["already_erased"], 0);

    // Key envelopes: secret's gone, public's present; audit log recorded.
    for d in &secret_drops {
        assert!(!drop_key_path(&vault_dir, d).exists());
    }
    for d in &public_drops {
        assert!(drop_key_path(&vault_dir, d).is_file());
    }
    let records = read_erasure_log(&vault_dir).expect("log");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].path, "secret.bin");

    // Re-read: secret.bin fails, public.bin opens.
    let ring = load_drop_keyring_with_identity(&vault_dir, &alice).expect("ring");
    let source = VaultSlabSource::new(index_arc(&vault), &vault_dir).with_drop_keyring(ring);
    assert!(try_file_bytes(&source, &blob, root, "secret.bin").is_err());
    assert_eq!(
        try_file_bytes(&source, &blob, root, "public.bin").expect("public opens"),
        public
    );
    drop(source);

    // Idempotent re-erase via the vault-directory + --manifest form.
    let out = limni(&[
        "erase",
        vault_dir.to_str().expect("utf8"),
        "--manifest",
        manifest_path.to_str().expect("utf8"),
        "--path",
        "secret.bin",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "re-erase failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("re-erase --json");
    assert_eq!(v["removed"], 0);
    assert_eq!(
        v["already_erased"].as_u64().unwrap(),
        u64::try_from(secret_drops.len()).expect("fits u64")
    );

    // verify-erasure: clean, two records.
    let out = limni(&[
        "verify-erasure",
        vault_dir.to_str().expect("utf8"),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "verify-erasure failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verify json");
    assert_eq!(v["records"], 2);
    assert_eq!(v["clean"], true);
    let report = verify_erasure_log(&vault_dir).expect("verify");
    assert!(report.is_clean());
    assert_eq!(report.records, 2);
    assert_eq!(report.erased_drops, secret_drops.len());

    // Unknown path: non-zero exit, no new log record.
    let out = limni(&[
        "erase",
        manifest_path.to_str().expect("utf8"),
        "--path",
        "missing.bin",
    ]);
    assert!(!out.status.success());
    assert_eq!(read_erasure_log(&vault_dir).expect("log").len(), 2);

    let _ = std::fs::remove_dir_all(&work);
}
