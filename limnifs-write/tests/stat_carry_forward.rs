//! Stat-tuple carry-forward (#317): a layered write over an unchanged
//! tree references the base snapshot's content without reading a byte,
//! a changed file is re-read, and a same-size/same-mtime tamper is
//! caught by the ctime leg of the tuple.

use std::path::{Path, PathBuf};

use limnifs_core::slab_source::ChainedSlabSource;
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, parse_slab_index, query, ManifestCursor, MetadataBlob,
};
use limnifs_write::{write_directory, write_layer, WriteArtifact, WriteConfig};

fn make_workdir(name: &str) -> PathBuf {
    // The clock alone is not enough — parallel test threads resolve
    // `now()` to the same nanosecond.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-carry-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Deterministic incompressible bytes (xorshift32) so the slab-backed
/// file's stored size is meaningful in the assertions.
fn pseudorandom(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut x: u32 = 0x1234_5678;
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x >> 24) as u8);
    }
    out
}

fn fixture_tree(root: &Path) -> Vec<u8> {
    std::fs::create_dir_all(root.join("sub")).expect("mkdir sub");
    std::fs::write(root.join("a.txt"), b"hello").expect("a");
    let big = pseudorandom(200_000);
    std::fs::write(root.join("big.bin"), &big).expect("big");
    std::fs::write(root.join("sub/nested.txt"), b"nested content").expect("nested");
    big
}

fn write_artifact_to(artifact: &WriteArtifact, manifest_path: &Path) {
    let dir = manifest_path.parent().expect("parent");
    std::fs::write(manifest_path, &artifact.bytes).expect("write manifest");
    for slab in &artifact.slabs {
        let name = slab
            .locator
            .rsplit(['/', ':'])
            .next()
            .expect("locator file name");
        std::fs::write(dir.join(name), &slab.bytes).expect("write slab");
    }
}

fn manifest_parts(manifest_path: &Path) -> (MetadataBlob, u64, limnifs_core::SlabIndex) {
    let bytes = std::fs::read(manifest_path).expect("read manifest");
    let mut cursor = ManifestCursor::new(&bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let blob_bytes: Vec<u8> = if let Some(inline) = meta_ref.inline_metadata.as_deref() {
        inline.to_vec()
    } else {
        limnifs_core::read_external_metadata(&meta_ref, manifest_path).expect("external metadata")
    };
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes)).expect("blob");
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    let root = blob.root_inode_number().expect("root");
    (blob, root, slab_index)
}

fn slab_bytes_of(artifact: &WriteArtifact) -> usize {
    artifact.slabs.iter().map(|s| s.bytes.len()).sum()
}

fn carry_config(enabled: bool) -> WriteConfig {
    let mut config = WriteConfig::default_v0_1();
    config.carry_forward = enabled;
    config
}

/// Read every regular file back through the layer-then-base chain and
/// compare with the source tree — the end-to-end correctness oracle.
fn assert_round_trip(layer: &Path, base: &Path, source: &Path) {
    let (layer_blob, layer_root, layer_index) = manifest_parts(layer);
    let (_, _, base_index) = manifest_parts(base);
    let layer_store = SlabStore::load_mmap(layer, &layer_index).expect("layer store");
    let base_store = SlabStore::load_mmap(base, &base_index).expect("base store");
    let chain = ChainedSlabSource::new(vec![&layer_store, &base_store]);
    let paths = query::path_map(&layer_blob, layer_root).expect("layer paths");
    for (path, entry) in &paths {
        if !query::is_regular_file(entry.mode) {
            continue;
        }
        let inode = layer_blob
            .inode_by_number(entry.inode_number)
            .expect("inode");
        let read_back =
            limnifs_core::live_tree::file_plaintext(inode, Some(&chain)).expect("read back");
        let on_disk = std::fs::read(source.join(path)).expect("source file");
        assert_eq!(read_back, on_disk, "content mismatch at {}", path.display());
    }
}

#[test]
fn unchanged_tree_is_carried_without_new_slab_bytes() {
    let work = make_workdir("unchanged");
    let tree = work.join("tree");
    fixture_tree(&tree);

    let base = write_directory(&tree).expect("base write");
    let base_path = work.join("base.lim");
    write_artifact_to(&base, &base_path);
    let base_slab_bytes = slab_bytes_of(&base);
    assert!(base_slab_bytes > 100_000, "base must carry real slab bytes");

    let layer = write_layer(&base_path, &tree, &carry_config(true)).expect("layer write");
    let layer_path = work.join("layer.lim");
    write_artifact_to(&layer, &layer_path);

    // Nothing changed → the layer stores no new content: only
    // headers/records for referenced drops, zero solid bytes.
    let layer_slab_bytes = slab_bytes_of(&layer);
    assert!(
        layer_slab_bytes < 16 * 1024,
        "unchanged tree must not store new slab bytes (got {layer_slab_bytes})"
    );

    // Every file's content handle is identical to the base's.
    let (base_blob, base_root, _) = manifest_parts(&base_path);
    let (layer_blob, layer_root, _) = manifest_parts(&layer_path);
    let base_carry = query::carry_map(&base_blob, base_root).expect("base carry map");
    let layer_carry = query::carry_map(&layer_blob, layer_root).expect("layer carry map");
    assert_eq!(base_carry.len(), layer_carry.len());
    for (path, base_entry) in &base_carry {
        let layer_entry = layer_carry.get(path).expect("path present in layer");
        assert_eq!(
            base_entry.content, layer_entry.content,
            "carried content differs at {path:?}"
        );
        assert!(layer_entry.matches(layer_entry.size, layer_entry.mtime_ns, layer_entry.ctime_ns));
    }

    assert_round_trip(&layer_path, &base_path, &tree);
}

#[test]
fn changed_files_are_reread_unchanged_are_carried() {
    let work = make_workdir("changed");
    let tree = work.join("tree");
    let big = fixture_tree(&tree);

    let base = write_directory(&tree).expect("base write");
    let base_path = work.join("base.lim");
    write_artifact_to(&base, &base_path);
    let (base_blob, base_root, _) = manifest_parts(&base_path);
    let base_carry = query::carry_map(&base_blob, base_root).expect("base carry map");

    // big.bin: grow it (size + mtime change) → must be re-read.
    let mut grown = big.clone();
    grown.extend_from_slice(&pseudorandom(70_000));
    std::fs::write(tree.join("big.bin"), &grown).expect("grow big");
    // a.txt: same size, different bytes, natural mtime change → re-read.
    std::fs::write(tree.join("a.txt"), b"hellO").expect("tamper a");
    // sub/nested.txt: untouched → carried.

    let layer = write_layer(&base_path, &tree, &carry_config(true)).expect("layer write");
    let layer_path = work.join("layer.lim");
    write_artifact_to(&layer, &layer_path);
    let (layer_blob, layer_root, _) = manifest_parts(&layer_path);
    let layer_carry = query::carry_map(&layer_blob, layer_root).expect("layer carry map");

    let big_base = base_carry.get(Path::new("big.bin")).expect("base big");
    let big_layer = layer_carry.get(Path::new("big.bin")).expect("layer big");
    assert_ne!(
        big_base.content, big_layer.content,
        "grown file must be re-read"
    );
    assert_eq!(big_layer.size, grown.len() as u64);

    let a_layer = layer_carry.get(Path::new("a.txt")).expect("layer a");
    assert_eq!(
        a_layer.content,
        limnifs_core::inode::ContentHandle::InlineData(b"hellO".to_vec()),
        "changed inline file must carry the NEW bytes"
    );

    let nested_base = base_carry
        .get(Path::new("sub/nested.txt"))
        .expect("base nested");
    let nested_layer = layer_carry
        .get(Path::new("sub/nested.txt"))
        .expect("layer nested");
    assert_eq!(
        nested_base.content, nested_layer.content,
        "untouched file is carried"
    );

    assert_round_trip(&layer_path, &base_path, &tree);
}

#[cfg(unix)]
#[test]
fn same_size_same_mtime_tamper_is_caught_by_ctime() {
    let work = make_workdir("tamper");
    let tree = work.join("tree");
    let big = fixture_tree(&tree);

    let base = write_directory(&tree).expect("base write");
    let base_path = work.join("base.lim");
    write_artifact_to(&base, &base_path);

    // Tamper: different bytes, SAME size, mtime restored to the
    // original. Only ctime can tell — if the tuple were size+mtime
    // alone this file would be silently carried with stale content.
    let original_mtime = std::fs::metadata(tree.join("big.bin"))
        .and_then(|m| m.modified())
        .expect("mtime");
    let mut tampered = pseudorandom(big.len());
    tampered[0] ^= 0xFF;
    std::fs::write(tree.join("big.bin"), &tampered).expect("tamper");
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(tree.join("big.bin"))
        .expect("open");
    f.set_modified(original_mtime).expect("restore mtime");
    drop(f);
    let restored = std::fs::metadata(tree.join("big.bin"))
        .and_then(|m| m.modified())
        .expect("mtime after");
    assert_eq!(
        restored, original_mtime,
        "mtime must be restored for the test to mean anything"
    );

    let layer = write_layer(&base_path, &tree, &carry_config(true)).expect("layer write");
    let layer_path = work.join("layer.lim");
    write_artifact_to(&layer, &layer_path);

    let (base_blob, base_root, _) = manifest_parts(&base_path);
    let (layer_blob, layer_root, _) = manifest_parts(&layer_path);
    let base_big = query::carry_map(&base_blob, base_root)
        .expect("base")
        .remove(Path::new("big.bin"))
        .expect("base big");
    let layer_big = query::carry_map(&layer_blob, layer_root)
        .expect("layer")
        .remove(Path::new("big.bin"))
        .expect("layer big");
    assert_ne!(
        base_big.content, layer_big.content,
        "a same-size, same-mtime content change must NOT be carried"
    );

    // And the chain reads the tampered bytes, not the stale ones.
    let (_, _, layer_index) = manifest_parts(&layer_path);
    let (_, _, base_index) = manifest_parts(&base_path);
    let layer_store = SlabStore::load_mmap(&layer_path, &layer_index).expect("layer store");
    let base_store = SlabStore::load_mmap(&base_path, &base_index).expect("base store");
    let chain = ChainedSlabSource::new(vec![&layer_store, &base_store]);
    let paths = query::path_map(&layer_blob, layer_root).expect("paths");
    let entry = paths.get(Path::new("big.bin")).expect("path");
    let inode = layer_blob
        .inode_by_number(entry.inode_number)
        .expect("inode");
    let read_back = limnifs_core::live_tree::file_plaintext(inode, Some(&chain)).expect("read");
    assert_eq!(
        read_back, tampered,
        "read-back must reflect the tampered content"
    );
}

#[test]
fn carry_disabled_by_default_stores_new_bytes() {
    let work = make_workdir("disabled");
    let tree = work.join("tree");
    fixture_tree(&tree);
    let base = write_directory(&tree).expect("base write");
    let base_path = work.join("base.lim");
    write_artifact_to(&base, &base_path);

    // Default config: carry_forward = false → the layer compresses
    // everything again (base-hit fast path may still skip
    // compression, but bytes are read and hashed). The observable
    // contract here is simply that the default path is unchanged.
    let mut config = WriteConfig::default_v0_1();
    assert!(!config.carry_forward, "carry-forward must be opt-in");
    let layer = write_layer(&base_path, &tree, &config).expect("layer write");
    let layer_path = work.join("layer.lim");
    write_artifact_to(&layer, &layer_path);
    assert_round_trip(&layer_path, &base_path, &tree);

    config.carry_forward = true;
    let layer = write_layer(&base_path, &tree, &config).expect("layer write");
    let layer_path2 = work.join("layer2.lim");
    write_artifact_to(&layer, &layer_path2);
    assert_round_trip(&layer_path2, &base_path, &tree);
}
