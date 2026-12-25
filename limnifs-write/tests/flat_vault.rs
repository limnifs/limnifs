//! Flat-vault end-to-end (#316): commit snapshots against one shared
//! vault namespace, carry unchanged files forward without new slabs,
//! read any snapshot through `VaultSlabSource` in O(1), checkpoint +
//! reopen across crash, and refcount-prune without touching slabs.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::vault::{
    vault_ref_from_manifest, VaultReverseIndex, VaultSlabSource, VaultStore,
};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, parse_slab_index, query, verify, ManifestCursor, MetadataBlob,
};
use limnifs_write::{
    commit_vault_snapshot, commit_vault_snapshot_with_slab_uri_prefix, WriteConfig,
};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-flat-vault-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn pseudorandom(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x >> 24) as u8);
    }
    out
}

fn parse_blob(manifest: &[u8]) -> (MetadataBlob, u64) {
    let mut c = ManifestCursor::new(manifest);
    parse_manifest_header(&mut c).expect("header");
    parse_feature_flags_section(&mut c).expect("flags");
    let mr = parse_metadata_reference(&mut c).expect("meta ref");
    let slab_index = parse_slab_index(&mut c).expect("slab index");
    assert!(
        slab_index.is_empty(),
        "thin manifest must carry an empty slab index"
    );
    let raw = mr.inline_metadata.expect("inline");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw)).expect("blob");
    let root = blob.root_inode_number().expect("root");
    (blob, root)
}

#[test]
fn vault_commits_dedup_carries_forward_and_prunes_end_to_end() {
    let work = workdir("e2e");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");

    let mut cfg = WriteConfig::default_v0_1();
    cfg.carry_forward = true;

    let f1 = pseudorandom(101, 150_000);
    let f2 = pseudorandom(202, 150_000);
    let f3 = pseudorandom(303, 150_000);
    std::fs::write(tree.join("shared.bin"), &f1).expect("f1");
    std::fs::write(tree.join("snap1_only.bin"), &f2).expect("f2");

    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    // Snapshot 1: initial population.
    let s1 = commit_vault_snapshot(&mut vault, &tree, None, &cfg).expect("snap 1");
    assert!(s1.new_slabs >= 1);
    assert!(s1.new_drops >= 2);
    let r1 = verify::manifest_root(&s1.thin_manifest).expect("verify s1");
    assert_eq!(r1.root, s1.merkle_root);
    assert_eq!(r1.extra_bytes_remaining, 0);
    assert_eq!(
        vault_ref_from_manifest(&s1.thin_manifest).expect("vref1"),
        Some(s1.vault_ref)
    );

    // Snapshot 2: identical tree with carry-forward → ZERO new slabs, ZERO new drops.
    let s2 =
        commit_vault_snapshot(&mut vault, &tree, Some(&s1.thin_manifest), &cfg).expect("snap 2");
    assert_eq!(s2.new_slabs, 0, "unchanged snapshot must add zero slabs");
    assert_eq!(s2.new_drops, 0, "unchanged snapshot must add zero drops");

    // Snapshot 3: remove snap1_only.bin, add snap3_only.bin, keep shared.bin.
    std::fs::remove_file(tree.join("snap1_only.bin")).expect("rm");
    std::fs::write(tree.join("snap3_only.bin"), &f3).expect("f3");
    let s3 =
        commit_vault_snapshot(&mut vault, &tree, Some(&s2.thin_manifest), &cfg).expect("snap 3");
    assert_eq!(s3.new_slabs, 1);
    assert!(s3.new_drops >= 1);
    vault.checkpoint().expect("checkpoint");
    drop(vault);

    // Reopen from disk and read BOTH snap1 and snap3 through ONE VaultSlabSource.
    let mut reopened = VaultStore::open(&vault_dir).expect("reopen");
    let (blob1, root1) = parse_blob(&s1.thin_manifest);
    let (blob3, root3) = parse_blob(&s3.thin_manifest);
    let source = VaultSlabSource::new(
        Arc::new(
            limnifs_core::vault::VaultIndex::deserialize(&reopened.index.serialize())
                .expect("round-trip index"),
        ),
        &vault_dir,
    );

    for (blob, root, file, expected) in [
        (&blob1, root1, "shared.bin", &f1),
        (&blob1, root1, "snap1_only.bin", &f2),
        (&blob3, root3, "shared.bin", &f1),
        (&blob3, root3, "snap3_only.bin", &f3),
    ] {
        let map = query::path_map(blob, root).expect("map");
        let ino = map.get(Path::new(file)).expect("path").inode_number;
        let inode = blob.inode_by_number(ino).expect("inode");
        let got = limnifs_core::live_tree::file_plaintext(inode, Some(&source)).expect("read");
        assert_eq!(&got, expected, "content mismatch at {file}");
    }

    // Reverse index + refcount prune keeping ONLY snap3: snap1_only.bin's drops die,
    // shared.bin's and snap3_only.bin's drops survive.
    let mut rev = VaultReverseIndex::default();
    rev.add_snapshot(*s1.merkle_root.as_bytes(), &blob1, root1)
        .expect("rev 1");
    rev.add_snapshot(*s3.merkle_root.as_bytes(), &blob3, root3)
        .expect("rev 3");

    let snap1_only_drop = *rev
        .file_drops(0, Path::new("snap1_only.bin"))
        .expect("s1 only")[0]
        .as_bytes();
    let shared_drop = *rev.file_drops(0, Path::new("shared.bin")).expect("shared")[0].as_bytes();
    assert_eq!(rev.snapshots_with_drop(&shared_drop).len(), 2);
    assert_eq!(rev.snapshots_with_drop(&snap1_only_drop).len(), 1);

    let plan = rev.prune_plan(&reopened.index, &[*s3.merkle_root.as_bytes()]);
    assert!(plan.dead_drops.contains(&snap1_only_drop));
    assert!(!plan.dead_drops.contains(&shared_drop));

    reopened
        .apply_prune(&plan.dead_drops, &plan.dead_slabs)
        .expect("wal prune");
    assert!(!reopened.index.contains(&snap1_only_drop));
    assert!(!reopened.index.filter_contains(&snap1_only_drop));
    assert!(reopened.index.contains(&shared_drop));

    // Reopen again (WAL replay of the prune frame!) — prune persists.
    drop(reopened);
    let after_wal = VaultStore::open(&vault_dir).expect("reopen after prune");
    assert!(!after_wal.index.contains(&snap1_only_drop));
    assert!(after_wal.index.contains(&shared_drop));
}

/// Remote slab locators on the vault snapshot commit path (#523): the
/// prefix lands in the vault record's existing locator list (after the
/// local `file:` locator), the thin manifest's `VaultRef`/root reflect
/// it, local reads are unchanged, and an invalid prefix is rejected
/// before the vault is touched.
#[test]
fn vault_snapshot_with_slab_uri_prefix_records_remote_locators() {
    let work = workdir("uri-prefix");
    let vault_dir = work.join("vault");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");

    let cfg = WriteConfig::default_v0_1();
    let f1 = pseudorandom(404, 150_000);
    let f2 = pseudorandom(505, 150_000);
    std::fs::write(tree.join("first.bin"), &f1).expect("f1");

    let mut vault = VaultStore::open(&vault_dir).expect("open vault");
    // Trailing slash is normalized away.
    let s1 = commit_vault_snapshot_with_slab_uri_prefix(
        &mut vault,
        &tree,
        None,
        &cfg,
        "http://host:8080/slabs/",
    )
    .expect("snapshot with prefix");

    // The thin manifest still verifies and carries the updated vault
    // reference (the index root hashes the slab locators).
    let report = verify::manifest_root(&s1.thin_manifest).expect("verify s1");
    assert_eq!(report.root, s1.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);
    assert_eq!(
        vault_ref_from_manifest(&s1.thin_manifest).expect("vref1"),
        Some(s1.vault_ref)
    );
    assert_eq!(s1.vault_ref.index_root, vault.index.index_root());

    // Every slab the snapshot registered carries the local `file:`
    // locator first and the remote locator second, and the sidecar sits
    // in the vault directory under the name the remote locator ends with.
    let snap1_slabs = vault.index.slab_ids();
    assert_eq!(snap1_slabs.len(), s1.new_slabs);
    for slab_id in &snap1_slabs {
        let record = vault.index.slab_record(slab_id).expect("record");
        assert_eq!(record.locators.len(), 2, "{record:?}");
        let name = local_sidecar_name(&record.locators[0]).expect("local locator first");
        assert_eq!(record.locators[1], format!("http://host:8080/slabs/{name}"));
        assert!(
            vault.dir().join(name).is_file(),
            "the local sidecar must still be written into the vault"
        );
    }

    // Local reads through the vault are unchanged (they resolve
    // `locators.first()`, the `file:` locator).
    std::fs::write(tree.join("second.bin"), &f2).expect("f2");
    let s2 = commit_vault_snapshot_with_slab_uri_prefix(
        &mut vault,
        &tree,
        Some(&s1.thin_manifest),
        &cfg,
        "s3://bucket/slabs",
    )
    .expect("snapshot 2 with a different prefix");
    let report = verify::manifest_root(&s2.thin_manifest).expect("verify s2");
    assert_eq!(report.root, s2.merkle_root);
    assert_eq!(s2.vault_ref.index_root, vault.index.index_root());

    // First registration wins: snapshot 1's slab keeps its `http://`
    // remote locator, only snapshot 2's new slabs carry the `s3:` one.
    for slab_id in &snap1_slabs {
        let record = vault.index.slab_record(slab_id).expect("record");
        assert_eq!(record.locators.len(), 2, "{record:?}");
        assert!(
            record.locators[1].starts_with("http://host:8080/slabs/"),
            "an already-registered slab keeps its first record: {record:?}"
        );
    }
    let mut s3_slabs = 0usize;
    for slab_id in vault.index.slab_ids() {
        let record = vault.index.slab_record(&slab_id).expect("record");
        assert_eq!(record.locators.len(), 2, "{record:?}");
        if record.locators[1].starts_with("s3://bucket/slabs/") {
            s3_slabs += 1;
        }
    }
    assert_eq!(s3_slabs, s2.new_slabs, "only snapshot 2's new slabs");

    let (blob2, root2) = parse_blob(&s2.thin_manifest);
    let source = VaultSlabSource::new(
        Arc::new(
            limnifs_core::vault::VaultIndex::deserialize(&vault.index.serialize())
                .expect("round-trip index"),
        ),
        &vault_dir,
    );
    for (file, expected) in [("first.bin", &f1), ("second.bin", &f2)] {
        let map = query::path_map(&blob2, root2).expect("map");
        let ino = map.get(Path::new(file)).expect("path").inode_number;
        let inode = blob2.inode_by_number(ino).expect("inode");
        let got = limnifs_core::live_tree::file_plaintext(inode, Some(&source)).expect("read");
        assert_eq!(&got, expected, "content mismatch at {file}");
    }

    // A malformed prefix is rejected before anything is written: the
    // vault keeps its slab count and generation.
    let slabs_before = vault.index.slab_count();
    let generation_before = vault.index.generation();
    std::fs::write(tree.join("third.bin"), pseudorandom(606, 150_000)).expect("f3");
    let err = commit_vault_snapshot_with_slab_uri_prefix(
        &mut vault,
        &tree,
        Some(&s2.thin_manifest),
        &cfg,
        "no-scheme",
    )
    .expect_err("malformed prefix must be rejected");
    assert!(err.to_string().contains("invalid slab URI prefix"), "{err}");
    assert_eq!(vault.index.slab_count(), slabs_before);
    assert_eq!(vault.index.generation(), generation_before);
}
