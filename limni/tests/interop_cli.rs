//! Integration tests for the interop work (#664):
//!
//! - `limni convert` on pinned real `SquashFS` and `DwarFS` images
//!   (pure-Rust readers) — extraction matches the fixture source tree
//!   path-for-path;
//! - `limni export-composefs` — pure-Rust composefs EROFS image + object
//!   store, deterministic, no external tool.
//!
//! The pinned fixtures live in `tests/fixtures/interop/` and were built
//! from one source tree (see the README there). The expected tree is
//! reconstructed below from the same bytes and metadata.
#![allow(dead_code, unused_imports)]
#![cfg(feature = "tar")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, query, ManifestCursor, MetadataBlob,
};
use limnifs_write::composefs::{digest_to_path, fsverity_sha256_digest};

fn limni() -> Command {
    Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("CARGO_BIN_EXE_limni"))
}

fn scratch(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("limni-interop-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    dir
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("interop")
        .join(name)
}

fn run(args: &[&str]) -> std::process::Output {
    limni()
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn limni {args:?}: {e}"))
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

// ---------------------------------------------------------------------------
// The fixture source tree (see tests/fixtures/interop/README.md)
// ---------------------------------------------------------------------------

const FIXTURE_MTIME_SECS: u64 = 1_700_000_000;
const FIXTURE_MTIME_NS: u64 = FIXTURE_MTIME_SECS * 1_000_000_000;
const FIXTURE_UID: u32 = 502;
const FIXTURE_GID: u32 = 20;

fn fixture_readme() -> Vec<u8> {
    b"LimniFS interop fixture: pure-Rust SquashFS and DwarFS readers, composefs writer.\n".repeat(4)
}

fn fixture_tiny() -> Vec<u8> {
    b"tiny\n".to_vec()
}

fn fixture_data() -> Vec<u8> {
    let mut s: u64 = 0x1234_5678;
    let mut out = Vec::with_capacity(9000);
    for _ in 0..9000 {
        s = s
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push(((s >> 56) & 0xFF) as u8);
    }
    out
}

fn fixture_note() -> Vec<u8> {
    b"nested note that compresses well. ".repeat(20)
}

fn fixture_leaf() -> Vec<u8> {
    b"leaf content\n".to_vec()
}

/// Path → (kind, expected bytes for regular files, symlink target).
enum Expected {
    Dir,
    File(Vec<u8>),
    Symlink(&'static str),
}

/// The full expected path set of the fixture tree, keyed by image path
/// (`""` is the root).
fn expected_tree() -> BTreeMap<&'static str, Expected> {
    let mut m = BTreeMap::new();
    m.insert("", Expected::Dir);
    m.insert("README.txt", Expected::File(fixture_readme()));
    m.insert("copy.txt", Expected::File(fixture_readme()));
    m.insert("data.bin", Expected::File(fixture_data()));
    m.insert("dirlink", Expected::Symlink("sub"));
    m.insert("empty.txt", Expected::File(Vec::new()));
    m.insert("empty_dir", Expected::Dir);
    m.insert("hard.txt", Expected::File(fixture_readme()));
    m.insert("link", Expected::Symlink("README.txt"));
    m.insert("sub", Expected::Dir);
    m.insert("sub/deep", Expected::Dir);
    m.insert("sub/deep/leaf.txt", Expected::File(fixture_leaf()));
    m.insert("sub/note.txt", Expected::File(fixture_note()));
    m.insert("tiny.txt", Expected::File(fixture_tiny()));
    m
}

fn parse_blob(manifest: &[u8]) -> (MetadataBlob, u64) {
    let mut c = ManifestCursor::new(manifest);
    parse_manifest_header(&mut c).expect("header");
    parse_feature_flags_section(&mut c).expect("flags");
    let mr = parse_metadata_reference(&mut c).expect("meta ref");
    let raw = mr.inline_metadata.expect("inline metadata");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw)).expect("blob");
    let root = blob.root_inode_number().expect("root");
    (blob, root)
}

fn read_lim_file(image: &Path, path: &str) -> Vec<u8> {
    let reader =
        limnifs_core::read::ImageReader::open(image, limnifs_core::read::ReadConfig::default())
            .expect("open image reader");
    let file = reader.file(path).expect("file handle");
    let mut buf = vec![0u8; usize::try_from(file.size()).expect("size")];
    let mut done = 0usize;
    while done < buf.len() {
        let n = file
            .read_at(done as u64, &mut buf[done..])
            .expect("read_at");
        assert!(n > 0, "short read at {done} of {path}");
        done += n;
    }
    buf
}

/// Verify a converted `.lim` image against the fixture tree: path set,
/// contents, modes, owner, mtime, nlink, symlinks, hardlinks, and (for
/// `SquashFS`) xattrs.
fn verify_converted(image: &Path, expect_xattrs: bool) {
    let out = run(&["verify", image.to_str().unwrap(), "--deep"]);
    assert!(out.status.success(), "verify --deep: {}", stderr(&out));

    let manifest = std::fs::read(image).expect("manifest");
    let (blob, root) = parse_blob(&manifest);
    let map = query::path_map(&blob, root).expect("path_map");
    let expected = expected_tree();

    let got: Vec<String> = map
        .keys()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    let want: Vec<String> = expected.keys().map(|s| (*s).to_owned()).collect();
    assert_eq!(got, want, "path set");

    let mut inode_paths: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for (path, entry) in &map {
        let key = path.to_string_lossy().replace('\\', "/");
        let inode = blob
            .inode_by_number(entry.inode_number)
            .expect("inode present");
        assert_eq!(entry.mtime_ns, FIXTURE_MTIME_NS, "mtime of {key:?}");
        assert_eq!(inode.uid, FIXTURE_UID, "uid of {key:?}");
        assert_eq!(inode.gid, FIXTURE_GID, "gid of {key:?}");
        inode_paths
            .entry(entry.inode_number)
            .or_default()
            .push(key.clone());
        let exp = expected.get(key.as_str()).expect("expected entry");
        match exp {
            Expected::Dir => {
                assert!(inode.is_directory(), "{key:?} must be a directory");
                assert_eq!(entry.mode & 0o7777, 0o755, "dir mode of {key:?}");
                assert_eq!(entry.size, 0, "directory {key:?} has no content");
            }
            Expected::File(bytes) => {
                assert!(
                    inode.is_regular(),
                    "{key:?} must be a regular file (mode {:o})",
                    inode.mode
                );
                assert_eq!(entry.mode & 0o7777, 0o644, "file mode of {key:?}");
                assert_eq!(entry.size, bytes.len() as u64, "size of {key:?}");
                assert_eq!(read_lim_file(image, &key), *bytes, "content of {key:?}");
            }
            Expected::Symlink(target) => match &inode.content_handle {
                limnifs_core::ContentHandle::Symlink(t) => {
                    assert_eq!(t, target, "symlink target of {key:?}");
                }
                other => panic!("{key:?}: expected symlink, got {other:?}"),
            },
        }
        if expect_xattrs {
            if key == "README.txt" || key == "hard.txt" {
                assert_eq!(
                    inode.xattrs.len(),
                    1,
                    "README.txt carries user.test (got {:?})",
                    inode.xattrs
                );
                assert_eq!(inode.xattrs[0].key, "user.test");
                assert_eq!(inode.xattrs[0].value, b"hello");
            } else if key == "sub" {
                assert_eq!(inode.xattrs.len(), 1, "sub carries user.dir");
                assert_eq!(inode.xattrs[0].key, "user.dir");
                assert_eq!(inode.xattrs[0].value, b"dirval");
            } else if !key.is_empty() {
                assert!(
                    inode.xattrs.is_empty(),
                    "{key:?} should carry no xattrs: {:?}",
                    inode.xattrs
                );
            }
        } else if !key.is_empty() {
            assert!(
                inode.xattrs.is_empty(),
                "{key:?} should carry no xattrs: {:?}",
                inode.xattrs
            );
        }
    }

    // Hard links: README.txt and hard.txt share one inode (nlink 2);
    // copy.txt is a distinct inode with the same content.
    let readme_ino = map[Path::new("README.txt")].inode_number;
    let hard_ino = map[Path::new("hard.txt")].inode_number;
    let copy_ino = map[Path::new("copy.txt")].inode_number;
    assert_eq!(
        readme_ino, hard_ino,
        "README.txt and hard.txt share an inode"
    );
    assert_ne!(readme_ino, copy_ino, "copy.txt is its own inode");
    let readme = blob.inode_by_number(readme_ino).expect("inode");
    assert_eq!(readme.nlink, 2, "hard-linked inode reports nlink 2");
    let copy = blob.inode_by_number(copy_ino).expect("inode");
    assert_eq!(copy.nlink, 1, "copy.txt reports nlink 1");
    let data = blob
        .inode_by_number(map[Path::new("data.bin")].inode_number)
        .expect("inode");
    assert_eq!(data.nlink, 1);
}

/// Run the conversion twice and assert byte-identical output artifacts.
fn convert_twice_and_compare(fixture_name: &str) -> PathBuf {
    let dir = scratch(&fixture_name.replace('.', "-"));
    let input = fixture(fixture_name);
    let input_str = input.to_str().unwrap();

    let mut outputs = Vec::new();
    for tag in ["a", "b"] {
        let out_dir = dir.join(tag);
        std::fs::create_dir_all(&out_dir).expect("mkdir");
        let image = out_dir.join("out.lim");
        let out = run(&["convert", input_str, image.to_str().unwrap()]);
        assert!(
            out.status.success(),
            "convert {fixture_name}: {}",
            stderr(&out)
        );
        outputs.push((out_dir, image));
    }
    let (dir_a, image_a) = &outputs[0];
    let (dir_b, image_b) = &outputs[1];
    assert_eq!(
        std::fs::read(image_a).expect("manifest a"),
        std::fs::read(image_b).expect("manifest b"),
        "convert {fixture_name} must be deterministic"
    );
    let files_a = list_files(dir_a);
    let files_b = list_files(dir_b);
    assert_eq!(files_a, files_b, "sidecars must be deterministic");
    image_a.clone()
}

fn list_files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "out.lim" || name == "b" || name == "a" {
            continue;
        }
        out.push((name, std::fs::read(entry.path()).expect("read sidecar")));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

// ---------------------------------------------------------------------------
// SquashFS
// ---------------------------------------------------------------------------

#[test]
fn convert_squashfs_fixtures_match_the_source_tree() {
    for name in [
        "squashfs-gzip.squashfs",
        "squashfs-zstd.squashfs",
        "squashfs-lz4.squashfs",
        "squashfs-xz.squashfs",
    ] {
        let image = convert_twice_and_compare(name);
        verify_converted(&image, true);
    }
}

#[test]
fn convert_squashfs_extracts_to_the_same_tree() {
    for name in ["squashfs-gzip.squashfs", "squashfs-zstd.squashfs"] {
        let image = convert_twice_and_compare(name);
        let dir = scratch("sq-extract");
        let dest = dir.join("out");
        let out = run(&["extract", image.to_str().unwrap(), dest.to_str().unwrap()]);
        assert!(out.status.success(), "extract {name}: {}", stderr(&out));

        for (rel, exp) in expected_tree() {
            if rel.is_empty() {
                continue;
            }
            let p = dest.join(rel);
            let meta = std::fs::symlink_metadata(&p)
                .unwrap_or_else(|e| panic!("{name}: {rel:?} missing after extract: {e}"));
            match exp {
                Expected::Dir => {
                    assert!(meta.is_dir(), "{name}: {rel:?} must be a directory");
                    // Windows keeps directory now() (no std surface to open a
                    // directory for FILE_FLAG_BACKUP_SEMANTICS); only Unix
                    // preserves directory mtimes on extract.
                    #[cfg(unix)]
                    {
                        let mtime = meta
                            .modified()
                            .unwrap()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_secs();
                        assert_eq!(mtime, FIXTURE_MTIME_SECS, "{name}: dir mtime {rel:?}");
                    }
                }
                Expected::File(bytes) => {
                    assert!(meta.is_file(), "{name}: {rel:?} must be a file");
                    assert_eq!(std::fs::read(&p).unwrap(), bytes, "{name}: content {rel:?}");
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        assert_eq!(meta.mode() & 0o7777, 0o644, "{name}: mode {rel:?}");
                        assert_eq!(
                            meta.modified()
                                .unwrap()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap()
                                .as_secs(),
                            FIXTURE_MTIME_SECS,
                            "{name}: mtime {rel:?}"
                        );
                    }
                }
                Expected::Symlink(target) => {
                    assert!(
                        meta.file_type().is_symlink(),
                        "{name}: {rel:?} must be a symlink"
                    );
                    assert_eq!(
                        std::fs::read_link(&p).unwrap(),
                        Path::new(target),
                        "{name}: symlink target {rel:?}"
                    );
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let readme = std::fs::metadata(dest.join("README.txt")).unwrap();
            let hard = std::fs::metadata(dest.join("hard.txt")).unwrap();
            assert_eq!(readme.ino(), hard.ino(), "{name}: hard link shares inode");
            assert_eq!(readme.nlink(), 2, "{name}: nlink");
            let copy = std::fs::metadata(dest.join("copy.txt")).unwrap();
            assert_ne!(readme.ino(), copy.ino(), "{name}: copy is not a hardlink");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

// ---------------------------------------------------------------------------
// DwarFS
// ---------------------------------------------------------------------------

#[test]
fn convert_dwarfs_fixtures_match_the_source_tree() {
    for name in [
        "dwarfs-zstd.dwarfs",
        "dwarfs-lzma.dwarfs",
        "dwarfs-lz4.dwarfs",
    ] {
        let image = convert_twice_and_compare(name);
        verify_converted(&image, false);
    }
}

#[test]
fn convert_dwarfs_extracts_to_the_same_tree() {
    let image = convert_twice_and_compare("dwarfs-zstd.dwarfs");
    let dir = scratch("dw-extract");
    let dest = dir.join("out");
    let out = run(&["extract", image.to_str().unwrap(), dest.to_str().unwrap()]);
    assert!(out.status.success(), "extract: {}", stderr(&out));
    for (rel, exp) in expected_tree() {
        if rel.is_empty() {
            continue;
        }
        let p = dest.join(rel);
        let meta = std::fs::symlink_metadata(&p)
            .unwrap_or_else(|e| panic!("{rel:?} missing after extract: {e}"));
        match exp {
            Expected::Dir => assert!(meta.is_dir(), "{rel:?}"),
            Expected::File(bytes) => {
                assert_eq!(std::fs::read(&p).unwrap(), bytes, "content {rel:?}");
            }
            Expected::Symlink(target) => {
                assert_eq!(
                    std::fs::read_link(&p).unwrap(),
                    Path::new(target),
                    "{rel:?}"
                );
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let readme = std::fs::metadata(dest.join("README.txt")).unwrap();
        let hard = std::fs::metadata(dest.join("hard.txt")).unwrap();
        assert_eq!(readme.ino(), hard.ino(), "hard link shares inode");
        assert_eq!(readme.nlink(), 2);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// convert rejections
// ---------------------------------------------------------------------------

#[test]
fn convert_rejects_malformed_images_and_unknown_inputs() {
    let dir = scratch("convert-reject");
    let cases: [(&str, &[u8], &str); 3] = [
        ("bad.squashfs", b"hsqs\0\0\0\0\0\0\0\0", "squashfs"),
        ("bad.dwarfs", b"DWARFS\0\0\0\0\0\0\0\0", "dwarfs"),
        (
            "notes.txt",
            b"just text, not an archive at all",
            "unrecognized archive format",
        ),
    ];
    for (name, bytes, needle) in cases {
        let input = dir.join(name);
        std::fs::write(&input, bytes).expect("write");
        let image = dir.join("never.lim");
        let out = run(&["convert", input.to_str().unwrap(), image.to_str().unwrap()]);
        assert!(!out.status.success(), "{name} must be rejected");
        let err = stderr(&out);
        assert!(
            err.contains(needle),
            "{name}: {needle:?} missing from: {err}"
        );
        assert!(!image.exists(), "{name}: no output for rejected input");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// `SquashFS` images compressed with an unsupported algorithm (lzo) are
/// refused by name rather than misread. Needs `mksquashfs`; skipped
/// when unavailable.
#[test]
fn convert_refuses_unsupported_squashfs_compressor() {
    let probe = Command::new("mksquashfs").arg("-version").output();
    if probe.is_err() {
        eprintln!("mksquashfs not installed; skipping");
        return;
    }
    let dir = scratch("sq-lzo");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).expect("mkdir");
    std::fs::write(src.join("a.txt"), b"data").expect("write");
    let image_input = dir.join("lzo.squashfs");
    let status = Command::new("mksquashfs")
        .args([
            src.to_str().unwrap(),
            image_input.to_str().unwrap(),
            "-comp",
            "lzo",
            "-noappend",
        ])
        .output()
        .expect("run mksquashfs");
    if !status.status.success() {
        eprintln!("mksquashfs lzo unavailable; skipping");
        return;
    }
    let image = dir.join("out.lim");
    let out = run(&[
        "convert",
        image_input.to_str().unwrap(),
        image.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "lzo image must be refused");
    let err = stderr(&out);
    assert!(err.contains("lzo"), "error names lzo: {err}");
    assert!(!image.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// composefs writer
// ---------------------------------------------------------------------------

/// Minimal EROFS reader used to inspect a composefs image from the
/// outside: parses the superblock, inodes (with xattr bodies), and
/// directory entries — enough to verify the writer's output against the
/// composefs on-disk contract without trusting the writer's own code.
mod erofs {
    use std::collections::HashMap;

    pub const BLOCK: usize = 4096;

    pub struct Image<'a> {
        pub data: &'a [u8],
        pub meta_blkaddr: u32,
        pub xattr_blkaddr: u32,
        pub root_nid: u16,
        pub blocks: u32,
    }

    pub struct Inode {
        pub nid: u64,
        pub offset: usize,
        pub layout: u16,
        pub mode: u16,
        pub size: u64,
        pub i_u: u32,
        pub nlink: u32,
        pub uid: u32,
        pub gid: u32,
        pub mtime: u64,
        pub mtime_nsec: u32,
        pub xattrs: Vec<(String, Vec<u8>)>,
    }

    fn le16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([b[off], b[off + 1]])
    }
    fn le32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }
    fn le64(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    }

    pub fn open(data: &[u8]) -> Image<'_> {
        assert_eq!(le32(data, 0), 0xD078_629A, "composefs header magic");
        assert_eq!(le32(data, 4), 1, "composefs header version");
        assert_eq!(le32(data, 12), 1, "composefs format version");
        assert_eq!(le32(data, 1024), 0xE0F5_E1E2, "EROFS magic");
        assert_eq!(data[1024 + 12], 12, "blkszbits");
        let feature_compat = le32(data, 1024 + 8);
        assert_eq!(feature_compat & 0x2, 0x2, "MTIME compat");
        assert_eq!(feature_compat & 0x4, 0x4, "XATTR_FILTER compat");
        let blocks = le32(data, 1024 + 36);
        assert_eq!(
            data.len(),
            blocks as usize * BLOCK,
            "image size = blocks * 4096"
        );
        Image {
            data,
            meta_blkaddr: le32(data, 1024 + 40),
            xattr_blkaddr: le32(data, 1024 + 44),
            root_nid: le16(data, 1024 + 14),
            blocks,
        }
    }

    fn xattr_prefix(index: u8) -> &'static str {
        match index {
            0 => "",
            1 => "user.",
            2 => "system.posix_acl_access",
            3 => "system.posix_acl_default",
            4 => "trusted.",
            6 => "security.",
            other => panic!("unexpected xattr prefix index {other}"),
        }
    }

    fn parse_xattr_entry(data: &[u8], off: usize) -> (String, Vec<u8>, usize) {
        let name_len = data[off] as usize;
        let name_index = data[off + 1];
        let value_size = le16(data, off + 2) as usize;
        let name = String::from_utf8(data[off + 4..off + 4 + name_len].to_vec()).expect("name");
        let value = data[off + 4 + name_len..off + 4 + name_len + value_size].to_vec();
        let raw = 4 + name_len + value_size;
        let total = raw.div_ceil(4) * 4;
        (
            format!("{}{}", xattr_prefix(name_index), name),
            value,
            total,
        )
    }

    impl Image<'_> {
        pub fn inode(&self, nid: u64) -> Inode {
            let offset = self.meta_blkaddr as usize * BLOCK
                + usize::try_from(nid).expect("nid fits usize") * 32;
            let b = &self.data[offset..];
            let i_format = le16(b, 0);
            assert_eq!(i_format & 1, 1, "extended inode (nid {nid})");
            let layout = (i_format >> 1) & 7;
            let icount = le16(b, 2);
            let mode = le16(b, 4);
            let size = le64(b, 8);
            let i_u = le32(b, 16);
            let uid = le32(b, 24);
            let gid = le32(b, 28);
            let mtime = le64(b, 32);
            let mtime_nsec = le32(b, 40);
            let nlink = le32(b, 44);
            let mut xattrs = Vec::new();
            if icount > 0 {
                let xattr_size = 12 + (icount as usize - 1) * 4;
                let xstart = offset + 64;
                let shared_count = b[64 + 4] as usize;
                let mut pos = xstart + 12;
                for i in 0..shared_count {
                    let word = le32(self.data, pos + i * 4);
                    let at = self.xattr_blkaddr as usize * BLOCK + word as usize * 4;
                    let (name, value, _) = parse_xattr_entry(self.data, at);
                    xattrs.push((name, value));
                }
                pos += shared_count * 4;
                let end = xstart + xattr_size;
                while pos < end {
                    let (name, value, used) = parse_xattr_entry(self.data, pos);
                    xattrs.push((name, value));
                    pos += used;
                }
                assert_eq!(pos, end, "xattr body ends at i_xattr_icount size");
            }
            Inode {
                nid,
                offset,
                layout,
                mode,
                size,
                i_u,
                nlink,
                uid,
                gid,
                mtime,
                mtime_nsec,
                xattrs,
            }
        }

        #[allow(clippy::unused_self)]
        pub fn xattr<'a>(&self, inode: &'a Inode, name: &str) -> Option<&'a [u8]> {
            inode
                .xattrs
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.as_slice())
        }

        /// Parse a `FlatPlain` directory's entries: name → (`nid`, `file_type`).
        pub fn dir_entries(&self, inode: &Inode) -> HashMap<String, (u64, u8)> {
            assert_eq!(inode.layout, 0, "directory is FlatPlain");
            let start = inode.i_u as usize * BLOCK;
            let mut out = HashMap::new();
            let mut block = start;
            while block < start + usize::try_from(inode.size).expect("inode size fits usize") {
                let b = &self.data[block..block + BLOCK];
                let first_nameoff = le16(b, 8) as usize;
                let n = first_nameoff / 12;
                for i in 0..n {
                    let rec = i * 12;
                    let nid = le64(b, rec);
                    let nameoff = le16(b, rec + 8) as usize;
                    let ft = b[rec + 10];
                    let end = if i + 1 < n {
                        le16(b, rec + 12 + 8) as usize
                    } else {
                        let mut e = nameoff;
                        while e < BLOCK && b[e] != 0 {
                            e += 1;
                        }
                        e
                    };
                    let name = String::from_utf8(b[nameoff..end].to_vec()).expect("name");
                    out.insert(name, (nid, ft));
                }
                block += BLOCK;
            }
            out
        }

        /// Read a `FlatInline` or `FlatPlain` inode's data.
        pub fn read_data(&self, inode: &Inode) -> Vec<u8> {
            let size = usize::try_from(inode.size).expect("inode size fits usize");
            match inode.layout {
                0 => {
                    let start = inode.i_u as usize * BLOCK;
                    self.data[start..start + size].to_vec()
                }
                2 => {
                    // Tail-packed: data follows inode + xattr body. The
                    // xattr size is recovered by scanning icount.
                    let xattr_size = self.xattr_size(inode);
                    let start = inode.offset + 64 + xattr_size;
                    self.data[start..start + size].to_vec()
                }
                other => panic!("unexpected layout {other}"),
            }
        }

        fn xattr_size(&self, inode: &Inode) -> usize {
            let icount = le16(&self.data[inode.offset..], 2) as usize;
            if icount == 0 {
                0
            } else {
                12 + (icount - 1) * 4
            }
        }
    }
}

/// Build a small source tree for the composefs round-trip.
#[cfg(unix)]
fn composefs_source(root: &Path) -> Vec<u8> {
    let big = b"the quick brown fox jumps over the lazy dog\n".repeat(20);
    std::fs::create_dir_all(root.join("sub")).expect("mkdir sub");
    std::fs::write(root.join("hello.txt"), b"hello composefs\n").expect("write");
    std::fs::write(root.join("big.txt"), &big).expect("write");
    // Same content as big.txt: a distinct inode sharing the metacopy
    // and redirect xattrs (and one object file).
    std::fs::write(root.join("copy_big.txt"), &big).expect("write");
    std::fs::write(root.join("empty.bin"), b"").expect("write");
    std::fs::write(root.join("sub").join("nested.txt"), b"nested\n").expect("write");
    std::os::unix::fs::symlink("hello.txt", root.join("link")).expect("symlink");
    std::fs::hard_link(root.join("big.txt"), root.join("hard.txt")).expect("hardlink");
    let mut exec = std::fs::File::create(root.join("tool.sh")).expect("create");
    std::io::Write::write_all(&mut exec, b"#!/bin/sh\necho hi\n").expect("write");
    drop(exec);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.join("tool.sh"), std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
    }
    big
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn export_composefs_writes_pure_rust_image_and_objects() {
    let dir = scratch("composefs");
    let src = dir.join("src");
    std::fs::create_dir_all(&src).expect("mkdir");
    let big = composefs_source(&src);
    let image = dir.join("image.lim");
    let out = run(&["limn", src.to_str().unwrap(), image.to_str().unwrap()]);
    assert!(out.status.success(), "limn: {}", stderr(&out));

    // Run with an empty PATH: the writer must not shell out to anything.
    let out_dir = dir.join("cfs");
    let out = Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("bin"))
        .env("PATH", "")
        .args([
            "export-composefs",
            image.to_str().unwrap(),
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn limni");
    assert!(
        out.status.success(),
        "export-composefs (PATH empty): {}",
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(
        text.contains("mount.composefs"),
        "prints mount hint: {text}"
    );

    let cfs_path = out_dir.join("image.cfs");
    let bytes = std::fs::read(&cfs_path).expect("image.cfs");
    let img = erofs::open(&bytes);
    assert_eq!(img.blocks as usize * erofs::BLOCK, bytes.len());
    let big_meta = std::fs::metadata(src.join("big.txt")).expect("big.txt metadata");

    // Root directory: opaque marker, `.` `..`, real children, and the
    // 256 two-hex-digit whiteout stubs.
    let root = img.inode(u64::from(img.root_nid));
    assert_eq!(root.mode & 0o170_000, 0o040_000, "root is a directory");
    assert_eq!(
        img.xattr(&root, "trusted.overlay.opaque"),
        Some(&b"y"[..]),
        "root opaque xattr"
    );
    let root_entries = img.dir_entries(&root);
    assert!(root_entries.contains_key("."));
    assert!(root_entries.contains_key(".."));
    for name in [
        "hello.txt",
        "big.txt",
        "copy_big.txt",
        "empty.bin",
        "sub",
        "link",
        "hard.txt",
        "tool.sh",
    ] {
        assert!(root_entries.contains_key(name), "root has {name}");
    }
    let mut stubs = 0usize;
    for i in 0..=255u8 {
        let name = format!("{i:02x}");
        if let Some(&(nid, ft)) = root_entries.get(&name) {
            stubs += 1;
            assert_eq!(ft, 3, "whiteout stub {name} is a char device");
            let inode = img.inode(nid);
            assert_eq!(
                inode.mode & 0o170_000,
                0o020_000,
                "stub {name} is a chardev"
            );
            assert_eq!(inode.i_u, 0, "stub {name} is rdev 0/0");
        }
    }
    assert_eq!(stubs, 256, "all 256 whiteout stubs present");

    // big.txt: chunk-based, metacopy + redirect pointing at the object.
    let (big_nid, big_ft) = root_entries["big.txt"];
    assert_eq!(big_ft, 1, "big.txt dirent type");
    let big_inode = img.inode(big_nid);
    assert_eq!(big_inode.mode & 0o170_000, 0o100_000, "big.txt is regular");
    assert_eq!(big_inode.size, big.len() as u64);
    assert_eq!(big_inode.layout, 4, "big.txt is chunk-based");
    assert_eq!(
        img.xattr(&big_inode, "trusted.overlay.metacopy")
            .expect("metacopy"),
        [&[0u8, 36, 0, 1][..], &fsverity_sha256_digest(&big)[..]]
            .concat()
            .as_slice()
    );
    let digest = fsverity_sha256_digest(&big);
    let hex = digest_to_path(&digest).replace('/', "");
    let redirect = format!("/{}/{}", &hex[..2], &hex[2..]);
    assert_eq!(
        img.xattr(&big_inode, "trusted.overlay.redirect")
            .expect("redirect"),
        redirect.as_bytes()
    );
    // The object exists at objects/xx/rest with the exact content.
    let object_path = out_dir.join("objects").join(&hex[..2]).join(&hex[2..]);
    assert_eq!(
        std::fs::read(&object_path).expect("object file"),
        big,
        "object content matches"
    );

    // Identity carried through: owner, mtime, nlink 2 on the shared inode.
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(big_inode.uid, big_meta.uid(), "big.txt uid");
        assert_eq!(big_inode.gid, big_meta.gid(), "big.txt gid");
        assert_eq!(
            big_inode.mtime,
            u64::try_from(big_meta.mtime()).expect("mtime non-negative"),
            "big.txt mtime"
        );
        assert_eq!(
            big_inode.mtime_nsec,
            u32::try_from(big_meta.mtime_nsec()).expect("mtime_nsec fits u32"),
            "big.txt mtime nsec"
        );
        assert_eq!(big_inode.nlink, 2, "big.txt/hard.txt nlink");
    }

    // hard.txt shares big.txt's inode.
    assert_eq!(root_entries["hard.txt"].0, big_nid, "hardlink shares nid");

    // copy_big.txt is a distinct inode with the same content: same
    // metacopy digest + redirect (shared xattr table entries), one object.
    let (copy_nid, _) = root_entries["copy_big.txt"];
    assert_ne!(copy_nid, big_nid, "copy_big.txt is a distinct inode");
    let copy_inode = img.inode(copy_nid);
    assert_eq!(
        img.xattr(&copy_inode, "trusted.overlay.metacopy")
            .expect("metacopy"),
        [&[0u8, 36, 0, 1][..], &fsverity_sha256_digest(&big)[..]]
            .concat()
            .as_slice()
    );
    assert_eq!(
        img.xattr(&copy_inode, "trusted.overlay.redirect")
            .expect("redirect"),
        redirect.as_bytes()
    );
    let object_dirs: Vec<_> = std::fs::read_dir(out_dir.join("objects"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(object_dirs, vec![hex[..2].to_owned()], "one object dir");
    let object_files: Vec<_> = std::fs::read_dir(out_dir.join("objects").join(&hex[..2]))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(object_files, vec![hex[2..].to_owned()], "one object file");

    // hello.txt: inline content (<= 64 bytes), no metacopy.
    let (hello_nid, _) = root_entries["hello.txt"];
    let hello = img.inode(hello_nid);
    assert_eq!(hello.layout, 2, "hello.txt is tail-packed inline");
    assert_eq!(hello.size, 16);
    assert_eq!(img.read_data(&hello), b"hello composefs\n");
    assert!(img.xattr(&hello, "trusted.overlay.metacopy").is_none());

    // empty.bin: zero-size FlatPlain regular file.
    let (empty_nid, _) = root_entries["empty.bin"];
    let empty = img.inode(empty_nid);
    assert_eq!(empty.size, 0);
    assert!(img.xattr(&empty, "trusted.overlay.metacopy").is_none());

    // tool.sh: executable bit preserved.
    let (tool_nid, _) = root_entries["tool.sh"];
    let tool = img.inode(tool_nid);
    assert_eq!(tool.mode & 0o777, 0o755, "tool.sh mode");

    // sub/: directory with nested.txt and parent entries.
    let (sub_nid, sub_ft) = root_entries["sub"];
    assert_eq!(sub_ft, 2, "sub dirent is a directory");
    let sub = img.inode(sub_nid);
    let sub_entries = img.dir_entries(&sub);
    assert!(sub_entries.contains_key("nested.txt"));
    assert_eq!(sub_entries["."].0, sub_nid, "sub `.` points to sub");
    assert_eq!(sub_entries[".."].0, root.nid, "sub `..` points to the root");
    let (nested_nid, _) = sub_entries["nested.txt"];
    let nested = img.inode(nested_nid);
    assert_eq!(img.read_data(&nested), b"nested\n");

    // link: symlink to hello.txt.
    let (link_nid, link_ft) = root_entries["link"];
    assert_eq!(link_ft, 7, "link dirent is a symlink");
    let link = img.inode(link_nid);
    assert_eq!(link.mode & 0o170_000, 0o120_000, "link is a symlink");
    assert_eq!(img.read_data(&link), b"hello.txt");

    // Determinism: a second export is byte-identical (image + objects).
    let out_dir2 = dir.join("cfs2");
    let out = Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("bin"))
        .env("PATH", "")
        .args([
            "export-composefs",
            image.to_str().unwrap(),
            out_dir2.to_str().unwrap(),
        ])
        .output()
        .expect("spawn limni");
    assert!(out.status.success(), "second export: {}", stderr(&out));
    assert_eq!(
        std::fs::read(out_dir2.join("image.cfs")).unwrap(),
        bytes,
        "composefs image is deterministic"
    );
    assert_eq!(
        std::fs::read(out_dir2.join("objects").join(&hex[..2]).join(&hex[2..])).unwrap(),
        big,
        "objects are deterministic"
    );

    // `fsck.erofs` (erofs-utils) accepts the metadata image when present.
    match Command::new("fsck.erofs").arg(&cfs_path).output() {
        Ok(probe) => {
            assert!(
                probe.status.success(),
                "fsck.erofs rejected the composefs image: {}{}",
                String::from_utf8_lossy(&probe.stdout),
                String::from_utf8_lossy(&probe.stderr)
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("fsck.erofs not installed; skipping conformance check");
        }
        Err(e) => panic!("failed to run fsck.erofs: {e}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}
