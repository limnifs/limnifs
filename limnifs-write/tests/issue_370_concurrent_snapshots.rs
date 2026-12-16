//! #370: cross-host dedup registry + concurrent snapshot commits.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, query, ManifestCursor, MetadataBlob,
};
use limnifs_write::{commit_vault_snapshot, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-370-{name}-{}-{seq}", std::process::id()));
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

fn drop_ids(blob: &MetadataBlob) -> BTreeSet<[u8; 32]> {
    let mut out = BTreeSet::new();
    for inode in &blob.inodes {
        if let limnifs_core::ContentHandle::SliceMap(slices) = &inode.content_handle {
            for slice in slices {
                out.insert(*slice.drop_id.as_bytes());
            }
        }
    }
    out
}

fn read_file(source: &VaultSlabSource, blob: &MetadataBlob, root: u64, path: &str) -> Vec<u8> {
    let paths = query::path_map(blob, root).expect("paths");
    let ino = paths.get(Path::new(path)).expect("path").inode_number;
    let inode = blob.inode_by_number(ino).expect("inode");
    limnifs_core::live_tree::file_plaintext(inode, Some(source)).expect("read back")
}

#[test]
fn two_hosts_concurrent_snapshots_succeed_and_share_drops() {
    let work = workdir("concurrent");
    let vault_dir = work.join("vault");
    // Disjoint trees with 30% shared content.
    let shared = payload(1, 300_000);
    let a_only = payload(2, 400_000);
    let b_only = payload(3, 400_000);
    let tree_a = work.join("tree_a");
    let tree_b = work.join("tree_b");
    std::fs::create_dir_all(&tree_a).expect("tree a");
    std::fs::create_dir_all(&tree_b).expect("tree b");
    std::fs::write(tree_a.join("shared.bin"), &shared).expect("write");
    std::fs::write(tree_a.join("a.bin"), &a_only).expect("write");
    std::fs::write(tree_b.join("shared.bin"), &shared).expect("write");
    std::fs::write(tree_b.join("b.bin"), &b_only).expect("write");

    let mut host_a = VaultStore::open(&vault_dir).expect("open a");
    let mut host_b = VaultStore::open(&vault_dir).expect("open b");
    assert_eq!(
        host_a.index.vault_id(),
        host_b.index.vault_id(),
        "both hosts open one vault identity"
    );
    let cfg = WriteConfig::default_v0_1();

    let (res_a, res_b) = std::thread::scope(|scope| {
        let ta = scope.spawn(|| commit_vault_snapshot(&mut host_a, &tree_a, None, &cfg));
        let tb = scope.spawn(|| commit_vault_snapshot(&mut host_b, &tree_b, None, &cfg));
        (ta.join().expect("join a"), tb.join().expect("join b"))
    });
    let snap_a = res_a.expect("host a snapshot succeeds");
    let snap_b = res_b.expect("host b snapshot succeeds");
    assert!(limnifs_core::verify::manifest_root(&snap_a.thin_manifest).is_ok());
    assert!(limnifs_core::verify::manifest_root(&snap_b.thin_manifest).is_ok());
    drop(host_a);
    drop(host_b);

    // Reopen from disk: both snapshot manifests resolve through the
    // merged vault index and every file reads back byte-exact.
    let reopened = VaultStore::open(&vault_dir).expect("reopen");
    let (blob_a, root_a) = parse_blob(&snap_a.thin_manifest);
    let (blob_b, root_b) = parse_blob(&snap_b.thin_manifest);
    let drops_a = drop_ids(&blob_a);
    let drops_b = drop_ids(&blob_b);
    let union: BTreeSet<[u8; 32]> = drops_a.union(&drops_b).copied().collect();
    let shared_drops: Vec<[u8; 32]> = drops_a.intersection(&drops_b).copied().collect();
    assert!(
        !shared_drops.is_empty(),
        "fixture must share drop ids across the two trees"
    );
    for id in &union {
        assert!(
            reopened.index.contains(id),
            "union drop missing from the merged vault index"
        );
    }
    assert_eq!(
        reopened.index.drop_count(),
        union.len(),
        "shared drops are registered once in the index"
    );
    assert!(
        reopened.index.generation() >= 2,
        "two commits advanced the generation"
    );

    let source = VaultSlabSource::new(
        Arc::new(VaultIndex::deserialize(&reopened.index.serialize()).expect("index clone")),
        &vault_dir,
    );
    assert_eq!(read_file(&source, &blob_a, root_a, "shared.bin"), shared);
    assert_eq!(read_file(&source, &blob_a, root_a, "a.bin"), a_only);
    assert_eq!(read_file(&source, &blob_b, root_b, "shared.bin"), shared);
    assert_eq!(read_file(&source, &blob_b, root_b, "b.bin"), b_only);

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn second_snapshot_consults_the_refreshed_registry() {
    // Sequential hosts: B sees A's committed drops through `refresh`
    // and dedups against them instead of registering them again.
    let work = workdir("dedup");
    let vault_dir = work.join("vault");
    let shared = payload(7, 300_000);
    let tree_a = work.join("tree_a");
    let tree_b = work.join("tree_b");
    std::fs::create_dir_all(&tree_a).expect("tree a");
    std::fs::create_dir_all(&tree_b).expect("tree b");
    std::fs::write(tree_a.join("shared.bin"), &shared).expect("write");
    std::fs::write(tree_b.join("shared.bin"), &shared).expect("write");
    std::fs::write(tree_b.join("b.bin"), payload(8, 100_000)).expect("write");

    let mut host_a = VaultStore::open(&vault_dir).expect("open a");
    let mut host_b = VaultStore::open(&vault_dir).expect("open b");
    let cfg = WriteConfig::default_v0_1();
    let snap_a = commit_vault_snapshot(&mut host_a, &tree_a, None, &cfg).expect("snap a");
    let snap_b = commit_vault_snapshot(&mut host_b, &tree_b, None, &cfg).expect("snap b");
    let (blob_a, _) = parse_blob(&snap_a.thin_manifest);
    let (blob_b, _) = parse_blob(&snap_b.thin_manifest);
    let drops_a = drop_ids(&blob_a);
    let drops_b = drop_ids(&blob_b);
    assert!(
        !drops_a.is_disjoint(&drops_b),
        "shared drop ids are referenced by both snapshots"
    );
    assert_eq!(
        host_b.index.drop_count(),
        drops_a.union(&drops_b).count(),
        "index holds the union of drop ids once"
    );
    assert_eq!(
        snap_b.new_drops,
        drops_b.difference(&drops_a).count(),
        "B's refreshed registry reused A's shared drops"
    );
    let _ = std::fs::remove_dir_all(&work);
}
