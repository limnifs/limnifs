//! Virtual filesystem layer — translates `LimniFS` metadata to VFS
//! operations (lookup, getattr, readdir, read).
//!
//! This module is the bridge between the `LimniFS` reader (metadata
//! blob + slab reader) and any filesystem frontend (`FUSE`, `WebDAV`,
//! etc.). It is pure-functional and has no system dependencies, so
//! it can be unit-tested without `FUSE` kernel support.
//!
//! ## Inode mapping
//!
//! `LimniFS` inode numbers are used directly as VFS inode numbers. The
//! root directory inode is identified by [`MetadataBlob::root_inode_number`].
//! `FUSE` frontends MUST remap the root to `FUSE_ROOT_ID = 1` if the
//! `LimniFS` root inode is not already 1.

#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

use std::collections::HashMap;
use std::path::Path;

use limnifs_core::{
    parse_manifest_header, parse_metadata_blob, parse_metadata_reference, parse_slab_index,
    ContentHandle, CoreError, Inode, ManifestCursor, MetadataBlob, SlabIndex,
};

/// A virtual filesystem backed by a `.lim` image. Owns the parsed
/// manifest bytes and slab data so all lookups are in-memory after
/// construction.
pub struct Vfs {
    metadata_blob: MetadataBlob,
    slab_index: SlabIndex,
    /// Image directory (for resolving `file:` slab locators).
    image_dir: std::path::PathBuf,
    /// All slabs behind a SIEVE-evicted, byte-bounded decoded-drop
    /// cache. Windowed reads borrow `Arc<[u8]>` handles — a read
    /// never re-decompresses a drop the cache already holds, and a
    /// drop larger than the byte budget streams through without
    /// evicting the working set (limnifs#192).
    store: limnifs_core::slab_cache::CachedSlabStore,
    root_inode_number: u64,
}

/// VFS file type.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VfsType {
    Regular,
    Directory,
    Symlink,
    Other,
}

/// Attributes returned by `getattr`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VfsAttr {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub kind: VfsType,
    pub nlink: u32,
    pub mtime_ns: u64,
}

/// Error from VFS operations.
#[derive(Debug)]
pub enum VfsError {
    Core(CoreError),
    Io(std::io::Error),
    NotFound,
}

impl std::fmt::Display for VfsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "I/O: {e}"),
            Self::NotFound => write!(f, "not found"),
        }
    }
}

impl std::error::Error for VfsError {}

impl From<CoreError> for VfsError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<std::io::Error> for VfsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl Vfs {
    /// Open a `.lim` image file and construct a VFS. Parses the
    /// manifest, extracts the inlined metadata blob, and mmaps all
    /// referenced slabs (only accessed pages enter RSS).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if the image fails to parse or any slab
    /// file cannot be opened or mapped.
    pub fn open(image_path: &Path) -> Result<Self, VfsError> {
        let bytes = std::fs::read(image_path)?;
        let image_dir = image_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        Self::from_bytes(&bytes, &image_dir)
    }

    /// Construct a VFS from raw manifest bytes and a base directory
    /// for resolving slab locators.
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if the manifest fails to parse or any
    /// slab file cannot be opened or mapped.
    pub fn from_bytes(bytes: &[u8], image_dir: &Path) -> Result<Self, VfsError> {
        let mut cursor = ManifestCursor::new(bytes);
        let _ = parse_manifest_header(&mut cursor)?;
        let _ = limnifs_core::parse_feature_flags_section(&mut cursor)?;
        let meta_ref = parse_metadata_reference(&mut cursor)?;
        let blob_bytes = meta_ref.inline_metadata.as_deref().ok_or_else(|| {
            VfsError::Core(CoreError::Corrupt {
                reason: "VFS requires inlined metadata".into(),
            })
        })?;
        let mut blob_cursor = ManifestCursor::new(blob_bytes);
        let metadata_blob = parse_metadata_blob(&mut blob_cursor)?;
        let slab_index = parse_slab_index(&mut cursor)?;

        let root_inode_number = metadata_blob.root_inode_number().ok_or_else(|| {
            VfsError::Core(CoreError::Corrupt {
                reason: "no unique root directory inode".into(),
            })
        })?;

        // mmap the slabs: a mount must not be peak-RSS-bound by
        // total slab bytes. Missing sidecars fail the mount here —
        // every read through them would fail anyway.
        let mut slab_store =
            limnifs_core::slab_store::SlabStore::load_mmap_in(image_dir, &slab_index)
                .map_err(VfsError::Core)?;
        // Install the dictionary section (v1 inline or v2 drop ids,
        // resolved through the loaded store and DropId-verified) so a
        // mount can decode dict-aided drops.
        if let Some(section) =
            limnifs_core::verify::dictionary_section_from_manifest(bytes).map_err(VfsError::Core)?
        {
            limnifs_core::dictionary_section::install_dictionaries(&mut slab_store, &section)
                .map_err(VfsError::Core)?;
        }

        Ok(Self {
            metadata_blob,
            slab_index,
            image_dir: image_dir.to_path_buf(),
            store: limnifs_core::slab_cache::CachedSlabStore::with_default_capacity(slab_store),
            root_inode_number,
        })
    }

    /// The root directory's inode number.
    #[must_use]
    pub const fn root_inode(&self) -> u64 {
        self.root_inode_number
    }

    /// Every inode number in the image. The mount adapter uses this to
    /// build a collision-free host inode map for images whose root is
    /// not inode `1` (the streaming writer allocates file inodes
    /// before directory inodes, so the root number varies there).
    pub fn inode_numbers(&self) -> impl Iterator<Item = u64> + '_ {
        self.metadata_blob.inodes.iter().map(|inode| inode.number)
    }

    /// Look up `name` in the directory identified by `parent_ino`.
    /// Returns the child's inode number, or `None` if not found.
    #[must_use]
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Option<u64> {
        let parent = self.metadata_blob.inode_by_number(parent_ino)?;
        let hash = match &parent.content_handle {
            ContentHandle::Directory(h) => *h,
            _ => return None,
        };
        let node = self.metadata_blob.dir_node_by_hash(&hash)?;
        node.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.inode_number)
    }

    /// Get the attributes of `ino`.
    #[must_use]
    pub fn getattr(&self, ino: u64) -> Option<VfsAttr> {
        let inode = self.metadata_blob.inode_by_number(ino)?;
        Some(vfs_attr(ino, inode))
    }

    /// List the entries in directory `ino`. Returns an empty vec for
    /// non-directory inodes.
    #[must_use]
    pub fn readdir(&self, ino: u64) -> Vec<(u64, String, VfsType)> {
        let mut out = Vec::new();
        self.readdir_at(ino, 0, &mut |_, child_ino, name, kind| {
            out.push((child_ino, name.to_owned(), kind));
            true
        });
        out
    }

    /// Offer directory entries to `add` starting at entry index
    /// `start_idx`, WITHOUT cloning: each callback receives the
    /// entry's absolute index (stable — entries are name-sorted at
    /// parse) and borrowed `(child_ino, name, kind)`. Return `false`
    /// from `add` to stop (caller buffer full); the walk resumes at
    /// any later `start_idx`. This is the FUSE getdents path:
    /// cloning an N-entry list per ~4 KiB buffer made listings
    /// O(N²) in allocations.
    pub fn readdir_at(
        &self,
        ino: u64,
        start_idx: usize,
        add: &mut dyn FnMut(usize, u64, &str, VfsType) -> bool,
    ) {
        let Some(inode) = self.metadata_blob.inode_by_number(ino) else {
            return;
        };
        let hash = match &inode.content_handle {
            ContentHandle::Directory(h) => *h,
            _ => return,
        };
        let Some(node) = self.metadata_blob.dir_node_by_hash(&hash) else {
            return;
        };
        for (i, entry) in node.entries.iter().enumerate().skip(start_idx) {
            if !add(
                i,
                entry.inode_number,
                &entry.name,
                entry_vfs_type(entry.entry_type),
            ) {
                return;
            }
        }
    }

    /// The symlink target of `ino`, borrowed, or `None` if `ino` is not
    /// a symlink (or does not exist).
    #[must_use]
    pub fn readlink(&self, ino: u64) -> Option<&str> {
        match &self.metadata_blob.inode_by_number(ino)?.content_handle {
            ContentHandle::Symlink(target) => Some(target.as_str()),
            _ => None,
        }
    }

    /// The xattr names carried by `ino`, borrowed from the parsed
    /// inode. Keys are served verbatim — writer-side keys already
    /// carry their namespace prefix (`user.comment`). Empty for
    /// missing inodes or attribute-free entries.
    #[must_use]
    pub fn xattr_names(&self, ino: u64) -> Vec<&str> {
        self.metadata_blob
            .inode_by_number(ino)
            .map_or_else(Vec::new, |inode| {
                inode.xattrs.iter().map(|x| x.key.as_str()).collect()
            })
    }

    /// The value of `name` on `ino`, borrowed. Keys match exactly;
    /// a name that was never stored (including every non-UTF-8 name
    /// a caller could pose) answers `None`.
    #[must_use]
    pub fn xattr(&self, ino: u64, name: &str) -> Option<&[u8]> {
        self.metadata_blob
            .inode_by_number(ino)?
            .xattrs
            .iter()
            .find(|x| x.key == name)
            .map(|x| x.value.as_slice())
    }

    /// Read `len` bytes starting at `offset` from the file identified
    /// by `ino`. For inline-data files, reads directly from the inode.
    /// For slab-backed files, loads the slab and decompresses the drop.
    ///
    /// Returns the bytes read (may be shorter than `len` if the read
    /// crosses the file boundary).
    ///
    /// # Errors
    ///
    /// Returns [`VfsError`] if the slab cannot be loaded or the drop
    /// cannot be found/decompressed.
    pub fn read(&self, ino: u64, offset: u64, len: usize) -> Result<Vec<u8>, VfsError> {
        let inode = self
            .metadata_blob
            .inode_by_number(ino)
            .ok_or(VfsError::NotFound)?;
        if !matches!(
            inode.content_handle,
            ContentHandle::InlineData(_) | ContentHandle::SliceMap(_)
        ) {
            return Err(VfsError::NotFound);
        }
        let mut buf = vec![0u8; len];
        let n = limnifs_core::read::read_window_into(inode, Some(&self.store), offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Snapshot of the decoded-drop cache counters.
    #[must_use]
    pub fn cache_stats(&self) -> limnifs_core::slab_cache::CacheStats {
        self.store.cache_stats()
    }
}

fn vfs_attr(ino: u64, inode: &Inode) -> VfsAttr {
    let kind = if inode.is_directory() {
        VfsType::Directory
    } else if inode.is_regular() {
        VfsType::Regular
    } else if matches!(inode.file_type(), limnifs_core::S_IFLNK) {
        VfsType::Symlink
    } else {
        VfsType::Other
    };
    let size = match &inode.content_handle {
        ContentHandle::InlineData(d) => d.len() as u64,
        ContentHandle::SliceMap(slices) => slices.last().map_or(0, |s| s.file_byte_end),
        _ => 0,
    };
    VfsAttr {
        ino,
        size,
        mode: inode.mode & 0o7777,
        kind,
        nlink: inode.nlink,
        mtime_ns: inode.mtime_ns,
    }
}

fn entry_vfs_type(entry_type: u8) -> VfsType {
    match entry_type {
        0x01 => VfsType::Regular,
        0x02 => VfsType::Directory,
        0x03 => VfsType::Symlink,
        _ => VfsType::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static VFS_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_image(dir: &Path) -> Vec<u8> {
        let artifact = limnifs_write::write_directory(dir).expect("write succeeds");
        artifact.bytes
    }

    fn make_source_tree() -> std::path::PathBuf {
        let id = VFS_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("limnifs-vfs-test-{id}"));
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::create_dir_all(dir.join("sub")).expect("create sub");
        std::fs::write(dir.join("a.txt"), b"hello").expect("write a");
        std::fs::write(dir.join("sub").join("b.txt"), b"world").expect("write b");
        dir
    }

    #[test]
    fn vfs_opens_and_reads_root() {
        let source = make_source_tree();
        let bytes = make_image(&source);
        std::fs::remove_dir_all(&source).ok();

        let vfs = Vfs::from_bytes(&bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();
        let entries = vfs.readdir(root);
        assert!(entries.iter().any(|(_, name, _)| name == "a.txt"));
        assert!(entries.iter().any(|(_, name, _)| name == "sub"));
    }

    #[test]
    fn vfs_lookup_finds_child() {
        let source = make_source_tree();
        let bytes = make_image(&source);
        std::fs::remove_dir_all(&source).ok();

        let vfs = Vfs::from_bytes(&bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();
        let child_ino = vfs.lookup(root, "a.txt").expect("found");
        assert!(child_ino > 0);
    }

    #[test]
    fn vfs_read_inline_file() {
        let source = make_source_tree();
        let bytes = make_image(&source);
        std::fs::remove_dir_all(&source).ok();

        let vfs = Vfs::from_bytes(&bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();
        let file_ino = vfs.lookup(root, "a.txt").expect("found");
        let data = vfs.read(file_ino, 0, 100).expect("read succeeds");
        assert_eq!(data, b"hello");
    }

    #[test]
    fn vfs_read_with_offset() {
        let source = make_source_tree();
        let bytes = make_image(&source);
        std::fs::remove_dir_all(&source).ok();

        let vfs = Vfs::from_bytes(&bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();
        let file_ino = vfs.lookup(root, "a.txt").expect("found");
        let data = vfs.read(file_ino, 1, 3).expect("read succeeds");
        assert_eq!(data, b"ell");
    }

    #[test]
    fn vfs_getattr_returns_correct_type() {
        let source = make_source_tree();
        let bytes = make_image(&source);
        std::fs::remove_dir_all(&source).ok();

        let vfs = Vfs::from_bytes(&bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();
        let attr = vfs.getattr(root).expect("attr");
        assert_eq!(attr.kind, VfsType::Directory);

        let file_ino = vfs.lookup(root, "a.txt").expect("found");
        let attr = vfs.getattr(file_ino).expect("attr");
        assert_eq!(attr.kind, VfsType::Regular);
        assert_eq!(attr.size, 5);
    }

    /// limnifs#192: windowed reads must equal a sequential read of the
    /// whole file, across arbitrary (offset, len) patterns, for a
    /// slab-backed multi-chunk file. Also asserts the hot window
    /// path is actually cached (second identical read is a hit).
    #[test]
    fn vfs_windowed_reads_match_sequential_on_slab_backed_file() {
        let id = VFS_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("limnifs-vfs-win-{id}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        // ~1.5 MiB pseudo-random content -> chunked into many drops.
        let mut data = Vec::with_capacity(1_500_000);
        let mut state = 0x5EED_5EED_5EED_5EEDu64;
        for _ in 0..1_500_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state >> 56) as u8);
        }
        std::fs::write(dir.join("big.bin"), &data).expect("write big");

        let artifact = limnifs_write::write_directory(&dir).expect("write");
        assert!(artifact.drop_count > 1, "fixture must be multi-drop");
        // Write slabs next to a manifest copy so from_bytes can load
        // them from the "image directory".
        let img_dir = std::env::temp_dir().join(format!("limnifs-vfs-win-img-{id}"));
        std::fs::create_dir_all(&img_dir).expect("mkdir img");
        std::fs::write(img_dir.join("img.lim"), &artifact.bytes).expect("manifest");
        for slab in &artifact.slabs {
            let name = slab.locator.strip_prefix("file:").unwrap_or(&slab.locator);
            std::fs::write(img_dir.join(name), &slab.bytes).expect("slab");
        }
        if let Some(side) = &artifact.metadata_sidecar {
            let name = side.locator.strip_prefix("file:").unwrap_or(&side.locator);
            std::fs::write(img_dir.join(name), &side.bytes).expect("sidecar");
        }
        let _ = std::fs::remove_dir_all(&dir);

        let vfs = Vfs::open(&img_dir.join("img.lim")).expect("open");
        let root = vfs.root_inode();
        let ino = vfs.lookup(root, "big.bin").expect("found");

        let mut rng_state = 0xABCD_ef01_1234_5678u64;
        let mut next = || {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 7;
            rng_state ^= rng_state << 17;
            rng_state
        };
        for _ in 0..200 {
            let off = (next() % (data.len() as u64 + 1)) as usize;
            let len = (next() % 32_768) as usize;
            let got = vfs.read(ino, off as u64, len).expect("windowed read");
            let end = off.saturating_add(len).min(data.len());
            let want = if off >= data.len() {
                Vec::new()
            } else {
                data[off..end].to_vec()
            };
            assert_eq!(got, want, "window off={off} len={len}");
        }

        // Cache effectiveness: after warmup, stats must show hits.
        let stats = vfs.cache_stats();
        assert!(stats.hits > 0, "expected cache hits, got {stats:?}");
    }

    #[test]
    fn vfs_traverses_subdirectory() {
        let source = make_source_tree();
        let bytes = make_image(&source);
        std::fs::remove_dir_all(&source).ok();

        let vfs = Vfs::from_bytes(&bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();
        let sub_ino = vfs.lookup(root, "sub").expect("found sub");
        let entries = vfs.readdir(sub_ino);
        assert!(entries.iter().any(|(_, name, _)| name == "b.txt"));

        let b_ino = vfs.lookup(sub_ino, "b.txt").expect("found b");
        let data = vfs.read(b_ino, 0, 100).expect("read");
        assert_eq!(data, b"world");
    }

    /// v0.3.47: xattrs stored on the inode are listable and
    /// fetchable by exact name — the FUSE getxattr/listxattr contract.
    #[test]
    fn xattrs_list_and_fetch_by_exact_name() {
        let config: &'static limnifs_write::WriteConfig =
            Box::leak(Box::new(limnifs_write::WriteConfig::default_v0_1()));
        let mut writer = limnifs_write::stream::StreamWriter::new(config).expect("writer");
        writer
            .stage_file(
                "f.bin",
                limnifs_write::stream::EntryMeta::new(1, 0o644),
                &[
                    ("user.comment".to_owned(), b"hello xattr".to_vec()),
                    ("user.other".to_owned(), b"second".to_vec()),
                ],
                b"body",
            )
            .expect("stage");
        let artifact = writer.finish().expect("finish");
        let vfs = Vfs::from_bytes(&artifact.bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();
        let f_ino = vfs.lookup(root, "f.bin").expect("file");

        let names = vfs.xattr_names(f_ino);
        assert_eq!(names, vec!["user.comment", "user.other"]);
        assert_eq!(vfs.xattr(f_ino, "user.comment"), Some(&b"hello xattr"[..]));
        assert_eq!(vfs.xattr(f_ino, "user.other"), Some(&b"second"[..]));
        // Misses — including the kernel's routine ACL/security
        // probes — answer None (the handler maps this to NO_XATTR).
        assert!(vfs.xattr(f_ino, "system.posix_acl_access").is_none());
        assert!(vfs.xattr(f_ino, "security.capability").is_none());
        assert!(vfs.xattr(f_ino, "user.missing").is_none());
        // Attribute-free entries list empty; missing inodes too.
        assert!(vfs.xattr_names(root).is_empty());
        assert!(vfs.xattr_names(999_999).is_empty());
        assert!(vfs.xattr(999_999, "user.comment").is_none());
    }

    /// v0.3.46: readdir_at must serve a paginated walk (small
    /// page sizes, arbitrary resume points) that reproduces the
    /// full readdir listing exactly — the FUSE getdents contract.
    #[test]
    fn readdir_at_pages_reproduce_full_listing() {
        let source = make_source_tree();
        let bytes = make_image(&source);
        std::fs::remove_dir_all(&source).ok();
        let vfs = Vfs::from_bytes(&bytes, std::path::Path::new(".")).expect("opens");
        let root = vfs.root_inode();

        let full = vfs.readdir(root);
        assert!(!full.is_empty(), "fixture root must have entries");

        // Walk with page size 1 (every entry its own reply buffer)
        // and page size 2, resuming from the returned next index —
        // exactly what the kernel does with our cookies.
        for page in [1usize, 2, 3] {
            let mut walked: Vec<(u64, String, VfsType)> = Vec::new();
            let mut idx = 0usize;
            loop {
                let mut taken = 0usize;
                let mut stop = false;
                vfs.readdir_at(root, idx, &mut |i, child_ino, name, kind| {
                    taken += 1;
                    idx = i + 1;
                    walked.push((child_ino, name.to_owned(), kind));
                    if taken == page {
                        stop = true;
                    }
                    !stop
                });
                if taken < page {
                    break;
                }
            }
            assert_eq!(walked, full, "page={page}");
        }
    }

    /// Slabs are mmapped at open: a missing sidecar must fail the
    /// mount outright rather than defer broken reads to lookup time.
    #[test]
    fn vfs_open_fails_fast_on_missing_slab() {
        let id = VFS_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("limnifs-vfs-miss-{id}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("big.bin"), [0u8; 600 * 1024]).expect("write big");
        let artifact = limnifs_write::write_directory(&dir).expect("write");
        assert!(artifact.drop_count > 0, "fixture must reference slabs");
        // Manifest only — no slab sidecars beside it.
        let img_dir = std::env::temp_dir().join(format!("limnifs-vfs-miss-img-{id}"));
        std::fs::create_dir_all(&img_dir).expect("mkdir img");
        std::fs::write(img_dir.join("img.lim"), &artifact.bytes).expect("manifest");

        let result = Vfs::open(&img_dir.join("img.lim"));
        assert!(
            result.is_err(),
            "mount over a missing slab sidecar must fail fast"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&img_dir);
    }
}
