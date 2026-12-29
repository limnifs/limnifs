//! Issue #596: EROFS writer → `read_erofs` / `verify_erofs` round trip
//! from a real manifest-built image, corruption detection, and kernel
//! `fsck.erofs` conformance where the tool is installed.

#![cfg(unix)]

use std::path::PathBuf;

use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    hash_section, parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, ManifestCursor, MetadataBlob,
};
use limnifs_write::erofs::{
    read_erofs, verify_erofs, write_erofs, ErofsEntry, ErofsError, ErofsFileType, ErofsListing,
};
use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

fn make_workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnifs-issue596-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn parse_blob(artifact: &WriteArtifact) -> MetadataBlob {
    let mut cursor = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let meta_ref = parse_metadata_reference(&mut cursor).expect("metadata reference");
    let inline = meta_ref
        .inline_metadata
        .as_ref()
        .expect("test tree stays inline");
    parse_metadata_blob(&mut ManifestCursor::new(inline)).expect("blob")
}

fn slab_store(artifact: &WriteArtifact) -> SlabStore {
    let slabs: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.clone()).collect();
    SlabStore::from_bytes(slabs).expect("slab store")
}

fn big_file_bytes() -> Vec<u8> {
    (0..9000u32).map(|i| (i % 251) as u8).collect()
}

/// Build a nested source tree, pack it into a manifest, then write the
/// EROFS image from the parsed metadata blob + slab store.
fn write_from_manifest(tag: &str) -> (MetadataBlob, SlabStore, u64, Vec<u8>) {
    let dir = make_workdir(tag);
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("sub/deep")).expect("mkdir tree");
    std::fs::write(src.join("hello.txt"), b"hello erofs\n").expect("write hello");
    std::fs::write(src.join("empty.bin"), b"").expect("write empty");
    std::fs::write(src.join("big.bin"), big_file_bytes()).expect("write big");
    std::fs::write(src.join("sub/nested.bin"), vec![0xABu8; 5000]).expect("write nested");
    std::fs::write(src.join("sub/deep/leaf.txt"), b"leaf\n").expect("write leaf");
    std::os::unix::fs::symlink("../hello.txt", src.join("sub/link")).expect("symlink file");
    std::os::unix::fs::symlink("sub", src.join("dir-link")).expect("symlink dir");
    std::fs::hard_link(src.join("hello.txt"), src.join("alias.txt")).expect("hard link");

    let artifact = write_directory_with_config(&src, &WriteConfig::default_v0_1()).expect("pack");
    let blob = parse_blob(&artifact);
    let root = blob.root_inode_number().expect("root inode");
    let store = slab_store(&artifact);

    let mut image = Vec::new();
    let stats = write_erofs(&blob, root, Some(&store), &mut image).expect("write erofs");
    assert_eq!(stats.bytes, image.len() as u64);
    assert_eq!(u64::from(stats.blocks) * 4096, stats.bytes);

    let _ = std::fs::remove_dir_all(&dir);
    (blob, store, root, image)
}

fn find_entry<'a>(listing: &'a ErofsListing, path: &str) -> &'a ErofsEntry {
    listing
        .entries
        .iter()
        .find(|e| e.path == path)
        .unwrap_or_else(|| panic!("missing entry {path:?}"))
}

#[test]
fn manifest_to_erofs_read_and_verify_round_trip() {
    let (blob, store, root, image) = write_from_manifest("roundtrip");

    let listing = read_erofs(&image).expect("image parses");
    let paths: Vec<&str> = listing.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "",
            "alias.txt",
            "big.bin",
            "dir-link",
            "empty.bin",
            "hello.txt",
            "sub",
            "sub/deep",
            "sub/deep/leaf.txt",
            "sub/link",
            "sub/nested.bin",
        ]
    );

    let hello = find_entry(&listing, "hello.txt");
    assert_eq!(hello.file_type, ErofsFileType::Regular);
    assert_eq!(hello.size, 12);
    assert_eq!(hello.content_hash, Some(hash_section(b"hello erofs\n")));

    let alias = find_entry(&listing, "alias.txt");
    assert_eq!(alias.nid, hello.nid, "hard link shares the hello.txt NID");
    assert_eq!(alias.content_hash, hello.content_hash);

    let big = find_entry(&listing, "big.bin");
    let want_big = big_file_bytes();
    assert_eq!(big.size, 9000);
    assert_eq!(big.content_hash, Some(hash_section(&want_big)));

    let empty = find_entry(&listing, "empty.bin");
    assert_eq!(empty.size, 0);
    assert_eq!(empty.content_hash, Some(hash_section(b"")));

    let link = find_entry(&listing, "sub/link");
    assert_eq!(link.file_type, ErofsFileType::Symlink);
    assert_eq!(link.symlink_target.as_deref(), Some(&b"../hello.txt"[..]));

    let dir_link = find_entry(&listing, "dir-link");
    assert_eq!(dir_link.file_type, ErofsFileType::Symlink);
    assert_eq!(dir_link.symlink_target.as_deref(), Some(&b"sub"[..]));

    let nested = find_entry(&listing, "sub/nested.bin");
    assert_eq!(nested.size, 5000);
    assert_eq!(nested.content_hash, Some(hash_section(&[0xABu8; 5000])));

    // verify_erofs re-reads and compares every entry with the source tree.
    let verified = verify_erofs(&image, &blob, root, Some(&store)).expect("verify");
    assert_eq!(verified, listing);

    // Determinism: rewriting the same blob + store is byte-identical, and
    // the deterministic bytes still verify.
    let mut again = Vec::new();
    write_erofs(&blob, root, Some(&store), &mut again).expect("rewrite");
    assert_eq!(again, image, "EROFS output is deterministic");
}

#[test]
fn corruption_in_superblock_or_file_block_is_detected() {
    let (blob, store, root, image) = write_from_manifest("corrupt");

    // Superblock magic.
    let mut bad = image.clone();
    bad[1024] ^= 0xFF;
    assert!(matches!(
        read_erofs(&bad),
        Err(ErofsError::Invalid(reason)) if reason.contains("magic")
    ));

    // Superblock field tamper breaks the CRC32-C checksum.
    let mut bad = image.clone();
    bad[1024 + 0x24] ^= 0x01;
    assert!(matches!(
        read_erofs(&bad),
        Err(ErofsError::Invalid(reason)) if reason.contains("checksum")
    ));

    // File block corruption: locate big.bin's inode (size 9000) in the
    // metadata zone and flip one byte of its first data block.
    let meta_start = 4096usize;
    let inos = u64::from_le_bytes(image[1024 + 0x10..1024 + 0x18].try_into().expect("inos"));
    let mut data_start = None;
    for i in 1..=inos {
        let off = meta_start + usize::try_from(2 * i * 32).expect("offset");
        let size = u64::from_le_bytes(image[off + 8..off + 16].try_into().expect("size"));
        if size == 9000 {
            let start = u32::from_le_bytes(image[off + 16..off + 20].try_into().expect("start"));
            data_start = Some(start as usize * 4096);
            break;
        }
    }
    let data_start = data_start.expect("big.bin inode present");
    let mut bad = image.clone();
    bad[data_start + 10] ^= 0xFF;

    // EROFS stores no per-file checksum: structure still parses, with a
    // different BLAKE3 content hash.
    let listing = read_erofs(&bad).expect("still structurally valid");
    assert_ne!(
        find_entry(&listing, "big.bin").content_hash,
        Some(hash_section(&big_file_bytes()))
    );

    // verify_erofs against the source rejects the corrupted image.
    match verify_erofs(&bad, &blob, root, Some(&store)) {
        Err(ErofsError::Invalid(reason)) => {
            assert!(reason.contains("big.bin"), "reason: {reason}");
            assert!(reason.contains("content hash"), "reason: {reason}");
        }
        other => panic!("expected content-hash mismatch, got {other:?}"),
    }
}

#[test]
fn fsck_erofs_accepts_manifest_image_when_available() {
    let (blob, store, root, image) = write_from_manifest("fsck");
    verify_erofs(&image, &blob, root, Some(&store)).expect("verify before fsck");

    let path = std::env::temp_dir().join(format!(
        "limnifs-issue596-fsck-{}-{}.erofs",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&path, &image).expect("write temp image");
    match std::process::Command::new("fsck.erofs").arg(&path).output() {
        Ok(out) => assert!(
            out.status.success(),
            "fsck.erofs rejected the image: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("fsck.erofs not installed; skipping kernel-format check");
        }
        Err(e) => panic!("failed to run fsck.erofs: {e}"),
    }
    let _ = std::fs::remove_file(&path);
}
