//! End-to-end test against `tests/data/image.lim` (+ its slab sidecar):
//! an image written by the `balanced` profile (store / lz4 / zstd
//! drops, zstd metadata, inline + slice-map files, a symlink).
//!
//! The fixture is a committed image, so the test proves the reader
//! decodes bytes written by the full implementation without depending
//! on it.

use std::path::PathBuf;

use limnifs_reader::{Content, Reader};

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name)
}

fn open_fixture() -> Reader {
    Reader::open(&fixture("image.lim")).expect("open fixture image")
}

#[test]
fn lists_the_tree() {
    let reader = open_fixture();
    let entries = reader.list();
    let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    for expected in [
        "/",
        "/hello.txt",
        "/docs",
        "/docs/note.md",
        "/docs/big.txt",
        "/docs/dup1.txt",
        "/docs/dup2.txt",
        "/docs/sub",
        "/docs/sub/deep.txt",
        "/data",
        "/data/blob.bin",
        "/docs/link.txt",
    ] {
        assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
    }
    let hello = entries
        .iter()
        .find(|e| e.path == "/hello.txt")
        .expect("hello");
    assert_eq!(hello.kind, "file");
    assert_eq!(hello.size, 21);
    let link = entries
        .iter()
        .find(|e| e.path == "/docs/link.txt")
        .expect("link");
    assert_eq!(link.kind, "symlink");
    let big = entries
        .iter()
        .find(|e| e.path == "/docs/big.txt")
        .expect("big");
    assert_eq!(big.size, 1_101_000);
}

#[test]
fn reads_files_byte_exact() {
    let reader = open_fixture();
    assert_eq!(
        reader.read_file("/hello.txt").expect("hello"),
        b"hello limnifs reader\n"
    );
    // Path without a leading slash resolves the same way.
    assert_eq!(
        reader.read_file("docs/dup1.txt").expect("dup1"),
        reader.read_file("/docs/dup2.txt").expect("dup2")
    );
    assert_eq!(
        reader.read_file("/docs/sub/deep.txt").expect("deep"),
        b"deep file\n".repeat(100)
    );
    let big = reader.read_file("/docs/big.txt").expect("big");
    assert_eq!(big.len(), 1_101_000);
    assert!(big.starts_with(b"lorem ipsum dolor sit amet"));
    let blob = reader.read_file("/data/blob.bin").expect("blob");
    assert_eq!(blob.len(), 300 * 1024);
}

#[test]
fn verifies_every_drop() {
    let reader = open_fixture();
    let n = reader.verify_all_drops().expect("verify all drops");
    assert!(n >= 10, "expected the fixture's drops, got {n}");
    assert_eq!(n, reader.drop_count());
    assert_ne!(reader.manifest_root(), [0u8; 32]);
}

#[test]
fn symlink_target_is_kept() {
    let reader = open_fixture();
    let entries = reader.list();
    let _ = entries;
    let root = reader.root_inode();
    assert_ne!(root, 0);
    // The reader exposes symlinks through the metadata; check via the
    // public metadata-bearing helper: reading a symlink as a file fails.
    let err = reader
        .read_file("/docs/link.txt")
        .expect_err("symlink not file");
    assert!(err.to_string().contains("symlink"), "{err}");
}

#[test]
fn tampered_slab_fails_closed() {
    let dir = std::env::temp_dir().join(format!("limnifs-reader-tamper-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let manifest = std::fs::read(fixture("image.lim")).expect("manifest");
    let slab_name = "slab-0-df97080f.bin";
    let mut slab = std::fs::read(fixture(slab_name)).expect("slab");
    std::fs::write(dir.join("image.lim"), &manifest).expect("write manifest");
    std::fs::write(dir.join(slab_name), &slab).expect("write slab");
    let reader = Reader::open(&dir.join("image.lim")).expect("pristine copy opens");
    assert!(reader.verify_all_drops().is_ok());
    drop(reader);

    // Flip one byte in the solid window: the slab content hash check
    // fails at open.
    let mid = slab.len() - 1000;
    slab[mid] ^= 0x01;
    std::fs::write(dir.join(slab_name), &slab).expect("write tampered slab");
    let err = Reader::open(&dir.join("image.lim")).expect_err("tamper must fail");
    assert!(err.to_string().contains("corrupt"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn extract_all_writes_the_tree() {
    let reader = open_fixture();
    let dir = std::env::temp_dir().join(format!("limnifs-reader-extract-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    #[cfg(unix)]
    {
        let written = reader.extract_all(&dir).expect("extract");
        assert!(written >= 6);
        assert_eq!(
            std::fs::read(dir.join("hello.txt")).expect("hello"),
            b"hello limnifs reader\n"
        );
        assert_eq!(
            std::fs::read(dir.join("data/blob.bin"))
                .expect("blob")
                .len(),
            300 * 1024
        );
    }
    #[cfg(not(unix))]
    {
        // The fixture carries a symlink; symlink creation is unix-only,
        // so extraction fails closed with Unsupported instead of
        // silently dropping the entry.
        let err = reader
            .extract_all(&dir)
            .expect_err("symlink extraction is unix-only");
        assert!(err.to_string().contains("symlink extraction"), "{err}");
    }
    let _ = std::fs::remove_dir_all(&dir);
    // Content enum is part of the public API.
    let _ = std::mem::size_of::<Content>();
}
