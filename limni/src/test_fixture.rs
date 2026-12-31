//! Shared test fixture for the mount modules (`mount_core`,
//! `projfs_core`, `webdav`). Test-only; never compiled into the
//! binary.
//!
//! Builds a small `.lim` image with the streaming writer so every
//! inode type the mount adapters care about is present:
//!
//! - `a.txt` — inline file (`hello`) with two xattrs
//! - `bad:name.txt` — inline file whose name is not representable on
//!   Windows (colon); exercises per-backend name filtering
//! - `sub/b.txt` — inline file in a subdirectory (`world`)
//! - `emptydir/` — empty directory
//! - `big.bin` — 1.5 MiB pseudo-random, slab-backed (multi-drop)
//! - `link` — symlink to `a.txt`
//!
//! The streaming writer allocates file inodes before directory inodes,
//! so the root inode is not `1` here — a useful stress for the mount
//! adapter's host-inode remapping.

#![cfg(test)]
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use limnifs_write::stream::{EntryMeta, StreamWriter};
use limnifs_write::WriteConfig;

/// Length of `big.bin` in bytes.
pub const BIG_LEN: usize = 1_500_000;

/// Inline file content.
pub const A_TEXT: &[u8] = b"hello";
/// Content of the Windows-unrepresentable name fixture.
pub const COLON_TEXT: &[u8] = b"colon";
/// The Windows-unrepresentable name in the fixture root.
pub const COLON_NAME: &str = "bad:name.txt";
/// Nested file content.
pub const B_TEXT: &[u8] = b"world";
/// Symlink target.
pub const LINK_TARGET: &str = "a.txt";
/// Mtime stamped on every fixture entry (2023-11-14T22:13:20Z).
pub const MTIME_NS: u64 = 1_700_000_000_000_000_000;

static FIXTURE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Pseudo-random bytes (xorshift) so the slab-backed file does not
/// compress to a single inline drop.
pub fn xorshift(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Content of the fixture's `big.bin`.
pub fn big_bytes() -> Vec<u8> {
    xorshift(BIG_LEN, 0x5EED_5EED_5EED_5EED)
}

/// An on-disk image fixture; the backing directory is removed on drop.
pub struct Fixture {
    pub image: PathBuf,
    pub dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Build the fixture image under a fresh temp directory.
pub fn build_fixture(tag: &str) -> Fixture {
    let id = FIXTURE_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("limnifs-mount-{tag}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create fixture dir");

    let big = big_bytes();
    let config = WriteConfig::default_v0_1();
    let artifact = {
        let mut writer = StreamWriter::new(&config).expect("stream writer");
        writer
            .stage_file(
                "a.txt",
                EntryMeta::new(MTIME_NS, 0o644),
                &[
                    ("user.comment".to_owned(), b"hello xattr".to_vec()),
                    ("user.other".to_owned(), b"second".to_vec()),
                ],
                A_TEXT,
            )
            .expect("stage a.txt");
        writer
            .stage_file(COLON_NAME, EntryMeta::new(MTIME_NS, 0o644), &[], COLON_TEXT)
            .expect("stage bad:name.txt");
        writer
            .stage_file("sub/b.txt", EntryMeta::new(MTIME_NS, 0o644), &[], B_TEXT)
            .expect("stage sub/b.txt");
        writer
            .add_dir("emptydir", EntryMeta::new(MTIME_NS, 0o755))
            .expect("add emptydir");
        writer
            .stage_file("big.bin", EntryMeta::new(MTIME_NS, 0o644), &[], &big)
            .expect("stage big.bin");
        writer
            .add_symlink("link", LINK_TARGET, EntryMeta::new(MTIME_NS, 0o777))
            .expect("add link");
        writer.finish().expect("finish fixture")
    };
    assert!(
        artifact.drop_count > 1,
        "fixture big.bin must be multi-drop and slab-backed"
    );
    assert!(
        artifact.metadata_sidecar.is_none(),
        "fixture metadata must be inlined for Vfs::open"
    );

    let image = dir.join("image.lim");
    std::fs::write(&image, &artifact.bytes).expect("write manifest");
    for slab in &artifact.slabs {
        let name =
            limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab locator");
        std::fs::write(dir.join(name), &slab.bytes).expect("write slab");
    }
    if let Some(side) = &artifact.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator)
            .expect("flat metadata locator");
        std::fs::write(dir.join(name), &side.bytes).expect("write metadata sidecar");
    }
    Fixture { image, dir }
}
