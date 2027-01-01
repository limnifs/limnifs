//! Issue #664: pure-Rust composefs writer — EROFS metadata + fs-verity
//! object store. Covers a manifest-built tree round trip (objects,
//! determinism, `fsck.erofs` when installed) and a synthetic tree with
//! overlay-whiteout escaping, xattr escaping, ACL flag, and the 256
//! root whiteout stubs.

#![cfg(unix)]

use std::path::PathBuf;

use limnifs_core::directory_node::{entry_type, DirEntry, DirectoryNode};
use limnifs_core::inode::{ContentHandle, Inode, XAttr, S_IFCHR, S_IFDIR, S_IFREG};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, ManifestCursor, MetadataBlob,
};
use limnifs_write::composefs::{
    digest_to_path, fsverity_sha256_digest, write_composefs, ComposefsError,
};
use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

fn make_workdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnifs-issue664-{tag}-{}-{}",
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

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Encoded EROFS xattr entry: 4-byte header (suffix len, prefix index,
/// value size) + suffix + value, padded to 4 bytes.
fn xattr_entry(prefix_index: u8, suffix: &str, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(u8::try_from(suffix.len()).expect("suffix fits u8"));
    out.push(prefix_index);
    out.extend_from_slice(
        &u16::try_from(value.len())
            .expect("value fits u16")
            .to_le_bytes(),
    );
    out.extend_from_slice(suffix.as_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}

#[test]
fn write_composefs_from_manifest_matches_the_object_store_layout() {
    let dir = make_workdir("manifest");
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("sub")).expect("mkdir");
    let big: Vec<u8> = (0..500u32).map(|i| (i * 7 % 251) as u8).collect();
    std::fs::write(src.join("big.bin"), &big).expect("write big");
    std::fs::write(src.join("tiny.txt"), b"tiny\n").expect("write tiny");
    std::fs::write(src.join("empty.txt"), b"").expect("write empty");
    std::fs::write(src.join("sub").join("note.txt"), b"nested\n").expect("write note");
    std::os::unix::fs::symlink("big.bin", src.join("link")).expect("symlink");
    std::fs::hard_link(src.join("big.bin"), src.join("alias.bin")).expect("hardlink");

    let artifact = write_directory_with_config(&src, &WriteConfig::default_v0_1()).expect("pack");
    let blob = parse_blob(&artifact);
    let root = blob.root_inode_number().expect("root");
    let store = slab_store(&artifact);

    let objects = dir.join("objects");
    let mut image = Vec::new();
    let stats = write_composefs(&blob, root, Some(&store), &mut image, Some(&objects))
        .expect("write composefs");
    assert_eq!(stats.bytes, image.len() as u64);
    assert_eq!(u64::from(stats.blocks) * 4096, stats.bytes);
    assert_eq!(image.len() % 4096, 0);
    // One external file (big.bin, referenced by alias.bin too).
    assert_eq!(stats.objects, 1, "one distinct object");
    assert_eq!(stats.object_bytes, big.len() as u64);

    // The object lives at objects/xx/<62 hex>, content-addressed by the
    // fs-verity SHA-256 digest.
    let digest = fsverity_sha256_digest(&big);
    let rel = digest_to_path(&digest);
    let object_path = objects.join(&rel);
    assert_eq!(std::fs::read(&object_path).expect("object"), big);

    // Composefs header + EROFS superblock.
    assert_eq!(&image[0..4], &0xd078_629au32.to_le_bytes());
    assert_eq!(&image[4..8], &1u32.to_le_bytes());
    assert_eq!(&image[12..16], &1u32.to_le_bytes(), "composefs_version 1");
    assert_eq!(&image[1024..1028], &0xE0F5_E1E2u32.to_le_bytes());
    assert_eq!(image[1024 + 12], 12, "blkszbits 12");
    assert_eq!(
        &image[1024 + 8..1024 + 12],
        &6u32.to_le_bytes(),
        "feature_compat MTIME | XATTR_FILTER"
    );
    assert_eq!(
        &image[1024 + 40..1024 + 44],
        &0u32.to_le_bytes(),
        "meta_blkaddr 0"
    );
    let blocks = u32::from_le_bytes(image[1024 + 36..1024 + 40].try_into().unwrap());
    assert_eq!(blocks as usize * 4096, image.len());

    // The big.bin inode carries trusted.overlay.metacopy with the
    // fs-verity digest and trusted.overlay.redirect with "/xx/<62hex>".
    let metacopy_value: Vec<u8> = [&[0u8, 36, 0, 1][..], &digest].concat();
    let metacopy = xattr_entry(4, "overlay.metacopy", &metacopy_value);
    assert!(
        contains(&image, &metacopy),
        "metacopy entry (digest) present in image"
    );
    let redirect = format!("/{rel}");
    let redirect_entry = xattr_entry(4, "overlay.redirect", redirect.as_bytes());
    assert!(
        contains(&image, &redirect_entry),
        "redirect entry present in image"
    );

    // The tiny file (<= 64 bytes) is inline: its content appears in the
    // metadata and no object was written for it.
    assert!(contains(&image, b"tiny\n"));
    assert!(contains(&image, b"nested\n"));
    assert!(!contains(&image, b"nope-this-is-not-present"));

    // Deterministic: a second write produces identical bytes and leaves
    // the object store untouched.
    let mut again = Vec::new();
    let stats2 = write_composefs(&blob, root, Some(&store), &mut again, Some(&objects))
        .expect("write composefs again");
    assert_eq!(again, image, "deterministic image");
    assert_eq!(stats2, stats);

    // fsck.erofs conformance when the tool is installed (skipped on
    // hosts without erofs-utils).
    let cfs_path = dir.join("image.cfs");
    std::fs::write(&cfs_path, &image).expect("write cfs");
    match std::process::Command::new("fsck.erofs")
        .arg(&cfs_path)
        .output()
    {
        Ok(probe) => assert!(
            probe.status.success(),
            "fsck.erofs rejected the composefs image: {}{}",
            String::from_utf8_lossy(&probe.stdout),
            String::from_utf8_lossy(&probe.stderr)
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("fsck.erofs not installed; skipping conformance check");
        }
        Err(e) => panic!("failed to run fsck.erofs: {e}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn dir_inode(number: u64, entries: &[DirEntry]) -> Inode {
    let hash = limnifs_core::dir_node_hash(entries);
    Inode {
        number,
        mode: S_IFDIR | 0o755,
        uid: 0,
        gid: 0,
        mtime_ns: 1_700_000_000_000_000_000,
        ctime_ns: 0,
        nlink: 2,
        atime_ns: None,
        xattrs: Vec::new(),
        content_handle: ContentHandle::Directory(hash),
    }
}

fn leaf_inode(number: u64, mode: u32, content: ContentHandle, xattrs: Vec<XAttr>) -> Inode {
    Inode {
        number,
        mode,
        uid: 1000,
        gid: 1000,
        mtime_ns: 1_700_000_000_500_000_000,
        ctime_ns: 0,
        nlink: 1,
        atime_ns: None,
        xattrs,
        content_handle: content,
    }
}

/// Read the directory entry names of an EROFS directory inode from a
/// composefs image (enough to inspect the root listing).
fn root_dir_names(image: &[u8]) -> Vec<(String, u8)> {
    let root_nid = u16::from_le_bytes([image[1024 + 14], image[1024 + 15]]) as usize;
    let inode_off = root_nid * 32; // meta_blkaddr = 0
    let size = u64::from_le_bytes(image[inode_off + 8..inode_off + 16].try_into().unwrap());
    let start_block = u32::from_le_bytes(image[inode_off + 16..inode_off + 20].try_into().unwrap());
    let mut out = Vec::new();
    let start = usize::try_from(start_block).expect("start block fits usize");
    let mut block = start * 4096;
    while block < start * 4096 + usize::try_from(size).expect("size fits usize") {
        let b = &image[block..block + 4096];
        let first = u16::from_le_bytes([b[8], b[9]]) as usize;
        let n = first / 12;
        for i in 0..n {
            let rec = i * 12;
            let nameoff = u16::from_le_bytes([b[rec + 8], b[rec + 9]]) as usize;
            let ft = b[rec + 10];
            let end = if i + 1 < n {
                u16::from_le_bytes([b[rec + 12 + 8], b[rec + 12 + 9]]) as usize
            } else {
                let mut e = nameoff;
                while e < 4096 && b[e] != 0 {
                    e += 1;
                }
                e
            };
            out.push((
                String::from_utf8(b[nameoff..end].to_vec()).expect("name"),
                ft,
            ));
        }
        block += 4096;
    }
    out
}

#[test]
#[allow(clippy::too_many_lines)]
fn write_composefs_escapes_whiteouts_xattrs_and_marks_acl() {
    // root/ holds:
    //   - "w": char device 0/0 → escaped overlay whiteout marker
    //   - "f": 100-byte regular file → external, metacopy + redirect,
    //          with an existing trusted.overlay.* xattr (escaped) and a
    //          POSIX ACL xattr (sets the header HAS_ACL flag).
    let root_entries = vec![
        DirEntry {
            name: "w".into(),
            inode_number: 2,
            entry_type: entry_type::SPECIAL,
        },
        DirEntry {
            name: "f".into(),
            inode_number: 3,
            entry_type: entry_type::FILE,
        },
    ];
    let acl = XAttr {
        namespace: 2,
        key: "system.posix_acl_access".into(),
        value: vec![2, 0, 0, 0],
    };
    let overlay = XAttr {
        namespace: 1,
        key: "trusted.overlay.custom".into(),
        value: b"v".to_vec(),
    };
    let blob = MetadataBlob {
        inodes: vec![
            dir_inode(1, &root_entries),
            leaf_inode(2, S_IFCHR | 0o644, ContentHandle::Device(0), Vec::new()),
            leaf_inode(
                3,
                S_IFREG | 0o644,
                ContentHandle::InlineData(vec![7u8; 100]),
                vec![acl.clone(), overlay],
            ),
        ],
        dir_nodes: vec![DirectoryNode {
            version: 1,
            entries: root_entries,
        }],
    };

    let mut image = Vec::new();
    let stats = write_composefs::<dyn limnifs_core::slab_source::SlabSource>(
        &blob, 1, None, &mut image, None,
    )
    .expect("write composefs");
    // root + whiteout + file + 256 root whiteout stubs.
    assert_eq!(stats.inodes, 259);
    assert_eq!(stats.bytes, image.len() as u64);

    // Header flags: bit 0 (HAS_ACL) set because of the POSIX ACL xattr.
    assert_eq!(&image[8..12], &1u32.to_le_bytes(), "HAS_ACL flag");
    assert_eq!(&image[12..16], &1u32.to_le_bytes(), "composefs_version 1");

    // The existing trusted.overlay.custom xattr is escaped to
    // trusted.overlay.overlay.custom (prefix index 4, suffix...).
    let escaped = xattr_entry(4, "overlay.overlay.custom", b"v");
    assert!(contains(&image, &escaped), "escaped overlay xattr present");
    // Unescaped names are not emitted as-is: the suffix for the
    // unescaped entry would be "overlay.custom" (21 bytes), which the
    // escaped suffix does not contain as a standalone entry header.
    assert!(!contains(&image, &xattr_entry(4, "overlay.custom", b"v")));

    // ACL xattr uses prefix index 2 with an empty suffix.
    let acl_entry = xattr_entry(2, "", &[2, 0, 0, 0]);
    assert!(contains(&image, &acl_entry), "ACL xattr entry present");

    // The whiteout node became a regular file with the escaped
    // whiteout xattrs.
    assert!(contains(
        &image,
        &xattr_entry(4, "overlay.overlay.whiteout", b"")
    ));
    assert!(contains(&image, &xattr_entry(1, "overlay.whiteout", b"")));
    // Its parent (root) got the whiteouts + opaque=x markers, on top of
    // the root's own opaque=y.
    assert!(contains(
        &image,
        &xattr_entry(4, "overlay.overlay.whiteouts", b"")
    ));
    assert!(contains(&image, &xattr_entry(1, "overlay.whiteouts", b"")));
    assert!(contains(
        &image,
        &xattr_entry(4, "overlay.overlay.opaque", b"x")
    ));
    assert!(contains(&image, &xattr_entry(1, "overlay.opaque", b"x")));
    assert!(contains(&image, &xattr_entry(4, "overlay.opaque", b"y")));

    // Root directory listing: `.`, `..`, "f", "w" (escaped whiteout,
    // file_type 1) and the 256 two-hex-digit whiteout stubs (char
    // devices, file_type 3). None of the real entries are named 00..ff.
    let names = root_dir_names(&image);
    let map: std::collections::HashMap<&str, u8> =
        names.iter().map(|(n, ft)| (n.as_str(), *ft)).collect();
    assert_eq!(map.get("."), Some(&2));
    assert_eq!(map.get(".."), Some(&2));
    assert_eq!(map.get("f"), Some(&1));
    assert_eq!(map.get("w"), Some(&1), "whiteout escaped to a regular file");
    assert_eq!(names.len(), 2 + 2 + 256, "dir entries incl. 256 stubs");
    for i in 0..=255u8 {
        let name = format!("{i:02x}");
        assert_eq!(
            map.get(name.as_str()),
            Some(&3),
            "stub {name} is a char device"
        );
    }

    // No object store directory was passed: no files written, and the
    // external file still carries its digest + redirect.
    let digest = fsverity_sha256_digest(&[7u8; 100]);
    let metacopy_value: Vec<u8> = [&[0u8, 36, 0, 1][..], &digest].concat();
    assert!(contains(
        &image,
        &xattr_entry(4, "overlay.metacopy", &metacopy_value)
    ));
    let redirect = format!("/{}", digest_to_path(&digest));
    assert!(contains(
        &image,
        &xattr_entry(4, "overlay.redirect", redirect.as_bytes())
    ));

    // Deterministic.
    let mut again = Vec::new();
    write_composefs::<dyn limnifs_core::slab_source::SlabSource>(&blob, 1, None, &mut again, None)
        .expect("write again");
    assert_eq!(again, image);

    // Missing root → Invalid, not a panic.
    let empty = MetadataBlob {
        inodes: Vec::new(),
        dir_nodes: Vec::new(),
    };
    let err = write_composefs::<dyn limnifs_core::slab_source::SlabSource>(
        &empty,
        1,
        None,
        &mut Vec::new(),
        None,
    )
    .expect_err("empty blob refused");
    assert!(matches!(err, ComposefsError::Core(_)));
}
