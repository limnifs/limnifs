//! Platform-neutral read-only mount adapter — the single definition
//! of the VFS-to-OS contract shared by every mount frontend.
//!
//! Unix `FUSE` (`fuse_vfs`), Windows ProjFS (`projfs` / `projfs_core`)
//! and the built-in WebDAV server (`webdav`) all answer the same
//! read-only operation set through [`MountFs`]. Lookup, attribute
//! normalization, paginated `readdir`, `read` clamping, `xattr` and
//! error classification therefore live here once and are unit-tested
//! on every host, instead of being re-derived per backend.
//!
//! ## Inode mapping
//!
//! Every backend presents the root directory as inode `1` (the FUSE
//! root id, the ProjFS root, the WebDAV root). [`MountFs`] maps that
//! to [`Vfs::root_inode`] and maps every other inode verbatim. The
//! writer allocates the root inode first (`next_inode = 1`), so for
//! stock images the mapping is the identity.
//!
//! ## Read-only contract
//!
//! There is no mutating operation here at all: backends reject writes,
//! creates, deletes and renames in their own transport layer (FUSE
//! `ENOSYS`, ProjFS notification handling, WebDAV `405`).

#![forbid(unsafe_code)]

use std::collections::HashMap;

use crate::vfs::{Vfs, VfsError, VfsType};

/// Longest single path component (bytes) every backend accepts.
pub const NAME_MAX: usize = 255;

/// Portable error categories from mount operations. Each backend maps
/// these onto its own wire error (POSIX errno, Windows HRESULT, HTTP
/// status).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountError {
    /// No such inode or directory entry.
    NotFound,
    /// A path component that must be a directory is not one.
    NotDirectory,
    /// A directory was used where a regular-file read was requested.
    IsDirectory,
    /// Malformed name or path (NUL, separator inside a component,
    /// `..` traversal).
    InvalidInput,
    /// A single component exceeds [`NAME_MAX`].
    NameTooLong,
    /// Extended attribute not present on the inode.
    NoXattr,
    /// Underlying image/slab read failure.
    Io(String),
}

impl std::fmt::Display for MountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => write!(f, "not found"),
            Self::NotDirectory => write!(f, "not a directory"),
            Self::IsDirectory => write!(f, "is a directory"),
            Self::InvalidInput => write!(f, "invalid name or path"),
            Self::NameTooLong => write!(f, "name too long"),
            Self::NoXattr => write!(f, "no such attribute"),
            Self::Io(reason) => write!(f, "I/O: {reason}"),
        }
    }
}

impl std::error::Error for MountError {}

fn map_vfs_error(error: VfsError) -> MountError {
    match error {
        VfsError::NotFound => MountError::NotFound,
        VfsError::Io(io) => MountError::Io(io.to_string()),
        VfsError::Core(core) => MountError::Io(core.to_string()),
    }
}

/// Normalized attributes for one inode. `size` is always the number of
/// bytes [`MountFs::read`] can serve: file content length for regular
/// files and the target length for symlinks.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MountAttr {
    pub ino: u64,
    pub size: u64,
    pub mode: u32,
    pub kind: VfsType,
    pub nlink: u32,
    pub mtime_ns: u64,
}

impl MountAttr {
    /// Whether this inode is a directory.
    #[must_use]
    pub fn is_dir(&self) -> bool {
        self.kind == VfsType::Directory
    }

    /// 512-byte block count (POSIX `st_blocks`, FUSE `FileAttr::blocks`).
    #[must_use]
    pub fn blocks(&self) -> u64 {
        self.size.div_ceil(512)
    }
}

/// One directory entry as returned by [`MountFs::readdir`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirEntry {
    pub ino: u64,
    pub name: String,
    pub kind: VfsType,
}

/// Host ↔ VFS inode translation. Identity for the common case where
/// the image's root inode is already `1`; otherwise a full bijection
/// that keeps the root at host inode `1` and moves any non-root VFS
/// inode that occupies number `1` onto a synthetic id above the
/// image's highest inode number.
enum InodeMap {
    Identity,
    Remapped {
        to_vfs: HashMap<u64, u64>,
        to_platform: HashMap<u64, u64>,
    },
}

impl InodeMap {
    fn build(vfs: &Vfs) -> Self {
        let root = vfs.root_inode();
        if root == 1 {
            return Self::Identity;
        }
        let mut to_vfs: HashMap<u64, u64> = HashMap::new();
        let mut to_platform: HashMap<u64, u64> = HashMap::new();
        to_vfs.insert(1, root);
        to_platform.insert(root, 1);
        let mut next_synthetic = vfs.inode_numbers().max().unwrap_or(0).saturating_add(1);
        for ino in vfs.inode_numbers() {
            if ino == root {
                continue;
            }
            let platform = if ino == 1 {
                let synthetic = next_synthetic;
                next_synthetic = next_synthetic.saturating_add(1);
                synthetic
            } else {
                ino
            };
            to_vfs.insert(platform, ino);
            to_platform.insert(ino, platform);
        }
        Self::Remapped {
            to_vfs,
            to_platform,
        }
    }
}

/// A read-only filesystem view over a [`Vfs`] with platform inode ids.
pub struct MountFs {
    vfs: Vfs,
    inodes: InodeMap,
}

impl MountFs {
    /// Wrap an opened [`Vfs`].
    #[must_use]
    pub fn new(vfs: Vfs) -> Self {
        let inodes = InodeMap::build(&vfs);
        Self { vfs, inodes }
    }

    /// Borrow the underlying [`Vfs`] (cache stats, direct reads).
    #[must_use]
    pub const fn vfs(&self) -> &Vfs {
        &self.vfs
    }

    /// Consume the adapter and return the underlying [`Vfs`].
    #[must_use]
    pub fn into_vfs(self) -> Vfs {
        self.vfs
    }

    /// The platform root inode (always `1`).
    #[must_use]
    pub const fn root(&self) -> u64 {
        1
    }

    /// Translate a platform inode to a VFS inode number. Unknown host
    /// ids map to `u64::MAX`, which names no inode.
    #[must_use]
    pub fn to_vfs_ino(&self, platform_ino: u64) -> u64 {
        match &self.inodes {
            InodeMap::Identity => platform_ino,
            InodeMap::Remapped { to_vfs, .. } => {
                to_vfs.get(&platform_ino).copied().unwrap_or(u64::MAX)
            }
        }
    }

    /// Translate a VFS inode number to a platform inode. Unknown VFS
    /// ids are returned unchanged (they name no platform inode).
    #[must_use]
    pub fn to_platform_ino(&self, vfs_ino: u64) -> u64 {
        match &self.inodes {
            InodeMap::Identity => vfs_ino,
            InodeMap::Remapped { to_platform, .. } => {
                to_platform.get(&vfs_ino).copied().unwrap_or(vfs_ino)
            }
        }
    }

    fn attr_of_vfs_ino(&self, vfs_ino: u64) -> Option<MountAttr> {
        let attr = self.vfs.getattr(vfs_ino)?;
        let size = if attr.kind == VfsType::Symlink {
            self.vfs
                .readlink(vfs_ino)
                .map_or(attr.size, |t| t.len() as u64)
        } else {
            attr.size
        };
        Some(MountAttr {
            ino: self.to_platform_ino(vfs_ino),
            size,
            mode: attr.mode,
            kind: attr.kind,
            nlink: attr.nlink,
            mtime_ns: attr.mtime_ns,
        })
    }

    /// Attributes of `ino`.
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] if the inode does not exist.
    pub fn getattr(&self, ino: u64) -> Result<MountAttr, MountError> {
        self.attr_of_vfs_ino(self.to_vfs_ino(ino))
            .ok_or(MountError::NotFound)
    }

    /// Look up `name` in the directory `parent`, returning the child's
    /// normalized attributes.
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] for a missing child or parent,
    /// [`MountError::NotDirectory`] when `parent` is not a directory,
    /// [`MountError::InvalidInput`] / [`MountError::NameTooLong`] for
    /// a malformed name.
    pub fn lookup(&self, parent: u64, name: &str) -> Result<MountAttr, MountError> {
        validate_component(name)?;
        let parent_vfs = self.to_vfs_ino(parent);
        let parent_attr = self
            .attr_of_vfs_ino(parent_vfs)
            .ok_or(MountError::NotFound)?;
        if !parent_attr.is_dir() {
            return Err(MountError::NotDirectory);
        }
        let child = self
            .vfs
            .lookup(parent_vfs, name)
            .ok_or(MountError::NotFound)?;
        self.attr_of_vfs_ino(child).ok_or(MountError::NotFound)
    }

    /// List the children of directory `ino` in stored (name-sorted)
    /// order. `.` and `..` are supplied by the backend, not here.
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] for a missing inode,
    /// [`MountError::NotDirectory`] when `ino` is not a directory.
    pub fn readdir(&self, ino: u64) -> Result<Vec<DirEntry>, MountError> {
        let vfs_ino = self.to_vfs_ino(ino);
        let attr = self.attr_of_vfs_ino(vfs_ino).ok_or(MountError::NotFound)?;
        if !attr.is_dir() {
            return Err(MountError::NotDirectory);
        }
        Ok(self
            .vfs
            .readdir(vfs_ino)
            .into_iter()
            .map(|(child_ino, name, kind)| DirEntry {
                ino: self.to_platform_ino(child_ino),
                name,
                kind,
            })
            .collect())
    }

    /// Stream directory entries of `ino` starting at entry index
    /// `start_idx` without cloning. Return `false` from `add` to stop
    /// early; the walk resumes at any later `start_idx` (the FUSE
    /// getdents contract). The callback receives the entry's absolute
    /// index, the child's platform inode, its name and its type.
    pub fn readdir_at(
        &self,
        ino: u64,
        start_idx: usize,
        add: &mut dyn FnMut(usize, u64, &str, VfsType) -> bool,
    ) {
        let vfs_ino = self.to_vfs_ino(ino);
        self.vfs
            .readdir_at(vfs_ino, start_idx, &mut |i, child, name, kind| {
                add(i, self.to_platform_ino(child), name, kind)
            });
    }

    /// Read up to `size` bytes at `offset` from regular-file inode
    /// `ino`, clamped to the file's size.
    ///
    /// Symlinks read as their target bytes so path-based backends
    /// (WebDAV, ProjFS) can expose them as small files; backends with
    /// native symlink support should use [`MountFs::readlink`] instead.
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] for a missing inode,
    /// [`MountError::IsDirectory`] for a directory,
    /// [`MountError::InvalidInput`] for device/FIFO/socket inodes,
    /// [`MountError::Io`] when the slab read fails.
    pub fn read(&self, ino: u64, offset: u64, size: usize) -> Result<Vec<u8>, MountError> {
        let attr = self.getattr(ino)?;
        match attr.kind {
            VfsType::Directory => return Err(MountError::IsDirectory),
            VfsType::Other => return Err(MountError::InvalidInput),
            VfsType::Symlink => {
                let vfs_ino = self.to_vfs_ino(ino);
                let target = self
                    .vfs
                    .readlink(vfs_ino)
                    .ok_or(MountError::NotFound)?
                    .as_bytes();
                let start = usize::try_from(offset)
                    .unwrap_or(usize::MAX)
                    .min(target.len());
                let end = start.saturating_add(size).min(target.len());
                return Ok(target[start..end].to_vec());
            }
            VfsType::Regular => {}
        }
        if size == 0 || offset >= attr.size {
            return Ok(Vec::new());
        }
        let remaining = usize::try_from(attr.size - offset).unwrap_or(usize::MAX);
        let want = remaining.min(size);
        let vfs_ino = self.to_vfs_ino(ino);
        self.vfs.read(vfs_ino, offset, want).map_err(map_vfs_error)
    }

    /// The symlink target of `ino`.
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] for a missing inode,
    /// [`MountError::InvalidInput`] when `ino` is not a symlink.
    pub fn readlink(&self, ino: u64) -> Result<&str, MountError> {
        let vfs_ino = self.to_vfs_ino(ino);
        let attr = self.attr_of_vfs_ino(vfs_ino).ok_or(MountError::NotFound)?;
        if attr.kind != VfsType::Symlink {
            return Err(MountError::InvalidInput);
        }
        self.vfs.readlink(vfs_ino).ok_or(MountError::NotFound)
    }

    /// The value of extended attribute `name` on `ino`.
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] for a missing inode,
    /// [`MountError::NoXattr`] when the attribute is absent.
    pub fn xattr(&self, ino: u64, name: &str) -> Result<Vec<u8>, MountError> {
        let vfs_ino = self.to_vfs_ino(ino);
        if self.attr_of_vfs_ino(vfs_ino).is_none() {
            return Err(MountError::NotFound);
        }
        self.vfs
            .xattr(vfs_ino, name)
            .map(<[u8]>::to_vec)
            .ok_or(MountError::NoXattr)
    }

    /// The extended attribute names carried by `ino` (stored order).
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] for a missing inode.
    pub fn list_xattrs(&self, ino: u64) -> Result<Vec<String>, MountError> {
        let vfs_ino = self.to_vfs_ino(ino);
        if self.attr_of_vfs_ino(vfs_ino).is_none() {
            return Err(MountError::NotFound);
        }
        Ok(self
            .vfs
            .xattr_names(vfs_ino)
            .into_iter()
            .map(str::to_owned)
            .collect())
    }

    /// Resolve a POSIX-style slash-separated path from the root.
    /// Empty components and `.` are skipped; `..` is rejected so no
    /// path can escape the image.
    ///
    /// # Errors
    ///
    /// [`MountError::NotFound`] for a missing component,
    /// [`MountError::NotDirectory`] when an intermediate component is
    /// not a directory, [`MountError::InvalidInput`] /
    /// [`MountError::NameTooLong`] for a malformed path.
    pub fn resolve_path(&self, path: &str) -> Result<MountAttr, MountError> {
        if path.contains('\0') {
            return Err(MountError::InvalidInput);
        }
        let mut current = self.root();
        let mut components = path
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .peekable();
        while let Some(component) = components.next() {
            if component == ".." {
                return Err(MountError::InvalidInput);
            }
            let attr = self.lookup(current, component)?;
            if components.peek().is_some() && !attr.is_dir() {
                return Err(MountError::NotDirectory);
            }
            current = attr.ino;
        }
        self.getattr(current)
    }
}

/// Validate one path component against the shared backend rules:
/// empty → not found, NUL or `/` → invalid, over-long → name too long.
///
/// # Errors
///
/// Returns the [`MountError`] category for the offending name.
pub fn validate_component(name: &str) -> Result<(), MountError> {
    if name.is_empty() {
        return Err(MountError::NotFound);
    }
    if name.contains('\0') || name.contains('/') {
        return Err(MountError::InvalidInput);
    }
    if name.len() > NAME_MAX {
        return Err(MountError::NameTooLong);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::{big_bytes, build_fixture, BIG_LEN};

    fn open() -> (MountFs, crate::test_fixture::Fixture) {
        let fixture = build_fixture("core");
        let vfs = Vfs::open(&fixture.image).expect("open image");
        (MountFs::new(vfs), fixture)
    }

    #[test]
    fn root_is_inode_1_and_maps_to_the_vfs_root() {
        let (fs, _fixture) = open();
        assert_eq!(fs.root(), 1);
        let root = fs.getattr(1).expect("root attr");
        assert_eq!(root.ino, 1);
        assert_eq!(root.kind, VfsType::Directory);
        assert_eq!(root.mode, 0o755);
        assert_eq!(fs.to_vfs_ino(1), fs.vfs().root_inode());
    }

    #[test]
    fn lookup_and_getattr_agree() {
        let (fs, _fixture) = open();
        let a = fs.lookup(1, "a.txt").expect("a.txt");
        assert_eq!(a.kind, VfsType::Regular);
        assert_eq!(a.size, 5);
        assert_eq!(a.mode, 0o644);
        assert_eq!(a.nlink, 1);
        assert_eq!(a.mtime_ns, 1_700_000_000_000_000_000);
        assert!(a.ino > 1);
        assert_eq!(fs.getattr(a.ino).expect("attr"), a);
        // directory lookup returns the directory attributes
        let sub = fs.lookup(1, "sub").expect("sub");
        assert!(sub.is_dir());
        let b = fs.lookup(sub.ino, "b.txt").expect("sub/b.txt");
        assert_eq!(b.kind, VfsType::Regular);
        // missing child
        assert_eq!(fs.lookup(1, "nope").unwrap_err(), MountError::NotFound);
        // missing parent
        assert_eq!(
            fs.lookup(424_242, "a.txt").unwrap_err(),
            MountError::NotFound
        );
    }

    #[test]
    fn lookup_rejects_malformed_names() {
        let (fs, _fixture) = open();
        assert_eq!(fs.lookup(1, "").unwrap_err(), MountError::NotFound);
        assert_eq!(fs.lookup(1, "a/b").unwrap_err(), MountError::InvalidInput);
        assert_eq!(fs.lookup(1, "a\0b").unwrap_err(), MountError::InvalidInput);
        let long = "x".repeat(NAME_MAX + 1);
        assert_eq!(fs.lookup(1, &long).unwrap_err(), MountError::NameTooLong);
        // A file is not a directory.
        let a = fs.lookup(1, "a.txt").expect("a.txt");
        assert_eq!(fs.lookup(a.ino, "b").unwrap_err(), MountError::NotDirectory);
    }

    #[test]
    fn read_regular_files_inline_and_slab_backed() {
        let (fs, _fixture) = open();
        let a = fs.lookup(1, "a.txt").expect("a.txt");
        assert_eq!(fs.read(a.ino, 0, 100).expect("read"), b"hello");
        assert_eq!(fs.read(a.ino, 1, 3).expect("read"), b"ell");
        // Clamped at EOF, and out-of-range offsets are empty.
        assert_eq!(fs.read(a.ino, 3, 100).expect("read"), b"lo");
        assert_eq!(fs.read(a.ino, 5, 10).expect("read"), b"");
        assert_eq!(fs.read(a.ino, 99, 10).expect("read"), b"");
        assert_eq!(fs.read(a.ino, 0, 0).expect("read"), b"");

        let big = fs.lookup(1, "big.bin").expect("big.bin");
        let expected = big_bytes();
        assert_eq!(big.size, BIG_LEN as u64);
        assert_eq!(big.size, expected.len() as u64);
        // In-bounds window, tail clamp, and random windows must match.
        assert_eq!(fs.read(big.ino, 0, 16).expect("read"), &expected[..16]);
        assert_eq!(
            fs.read(big.ino, big.size - 7, 64).expect("read"),
            &expected[BIG_LEN - 7..]
        );
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        for _ in 0..24 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let offset = (state % (big.size + 32)) as usize;
            let len = (state % 4096) as usize;
            let got = fs.read(big.ino, offset as u64, len).expect("read");
            let start = offset.min(BIG_LEN);
            let end = start.saturating_add(len).min(BIG_LEN);
            assert_eq!(got, &expected[start..end], "offset={offset} len={len}");
        }
    }

    #[test]
    fn read_errors_classify_by_inode_type() {
        let (fs, _fixture) = open();
        assert_eq!(fs.read(999_999, 0, 10).unwrap_err(), MountError::NotFound);
        assert_eq!(fs.read(1, 0, 10).unwrap_err(), MountError::IsDirectory);
        let sub = fs.lookup(1, "sub").expect("sub");
        assert_eq!(
            fs.read(sub.ino, 0, 10).unwrap_err(),
            MountError::IsDirectory
        );
    }

    #[test]
    fn readdir_lists_sorted_children_without_dot_entries() {
        let (fs, _fixture) = open();
        let entries = fs.readdir(1).expect("readdir root");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        // Entries are name-sorted at parse; no . / .. synthesized here.
        assert_eq!(
            names,
            vec![
                "a.txt",
                "bad:name.txt",
                "big.bin",
                "emptydir",
                "link",
                "sub"
            ]
        );
        for entry in &entries {
            let attr = fs.getattr(entry.ino).expect("attr");
            assert_eq!(attr.kind, entry.kind);
        }
        let sub = fs.lookup(1, "sub").expect("sub");
        let sub_entries = fs.readdir(sub.ino).expect("readdir sub");
        assert_eq!(sub_entries.len(), 1);
        assert_eq!(sub_entries[0].name, "b.txt");
        let empty = fs.lookup(1, "emptydir").expect("emptydir");
        assert!(fs.readdir(empty.ino).expect("readdir empty").is_empty());
        assert_eq!(fs.readdir(99_999).unwrap_err(), MountError::NotFound);
        let a = fs.lookup(1, "a.txt").expect("a.txt");
        assert_eq!(fs.readdir(a.ino).unwrap_err(), MountError::NotDirectory);
    }

    #[test]
    fn readdir_at_pages_reproduce_the_full_listing() {
        let (fs, _fixture) = open();
        let full = fs.readdir(1).expect("readdir");
        for page in [1usize, 2, 3] {
            let mut walked: Vec<u64> = Vec::new();
            let mut idx = 0usize;
            loop {
                let mut taken = 0usize;
                let mut stop = false;
                fs.readdir_at(1, idx, &mut |i, child_ino, _name, _kind| {
                    taken += 1;
                    idx = i + 1;
                    walked.push(child_ino);
                    if taken == page {
                        stop = true;
                    }
                    !stop
                });
                if taken < page {
                    break;
                }
            }
            let want: Vec<u64> = full.iter().map(|e| e.ino).collect();
            assert_eq!(walked, want, "page={page}");
        }
    }

    #[test]
    fn xattr_get_list_and_misses() {
        let (fs, _fixture) = open();
        let a = fs.lookup(1, "a.txt").expect("a.txt");
        let names = fs.list_xattrs(a.ino).expect("list");
        assert_eq!(names, vec!["user.comment", "user.other"]);
        assert_eq!(
            fs.xattr(a.ino, "user.comment").expect("comment"),
            b"hello xattr"
        );
        assert_eq!(fs.xattr(a.ino, "user.other").expect("other"), b"second");
        // Kernel ACL/security probes and missing attributes are NoXattr.
        assert_eq!(
            fs.xattr(a.ino, "system.posix_acl_access").unwrap_err(),
            MountError::NoXattr
        );
        assert_eq!(
            fs.xattr(a.ino, "user.missing").unwrap_err(),
            MountError::NoXattr
        );
        // Missing inode is NotFound; attribute-free inode lists empty.
        assert_eq!(
            fs.xattr(999_999, "user.comment").unwrap_err(),
            MountError::NotFound
        );
        assert_eq!(fs.list_xattrs(999_999).unwrap_err(), MountError::NotFound);
        assert!(fs.list_xattrs(1).expect("root").is_empty());
    }

    #[test]
    fn symlinks_expose_their_target() {
        let (fs, _fixture) = open();
        let link = fs.lookup(1, "link").expect("link");
        assert_eq!(link.kind, VfsType::Symlink);
        // The normalized size is the target length, not the stored 0.
        assert_eq!(link.size, "a.txt".len() as u64);
        assert_eq!(fs.readlink(link.ino).expect("readlink"), "a.txt");
        // Path-based backends can read the target as content.
        assert_eq!(fs.read(link.ino, 0, 64).expect("read"), b"a.txt");
        assert_eq!(fs.read(link.ino, 1, 3).expect("read"), b".tx");
        assert_eq!(fs.read(link.ino, 64, 8).expect("read"), b"");
        // non-symlink and missing inodes
        let a = fs.lookup(1, "a.txt").expect("a.txt");
        assert_eq!(fs.readlink(a.ino).unwrap_err(), MountError::InvalidInput);
        assert_eq!(fs.readlink(9_999).unwrap_err(), MountError::NotFound);
    }

    #[test]
    fn resolve_path_walks_the_tree_and_rejects_traversal() {
        let (fs, _fixture) = open();
        let root = fs.resolve_path("/").expect("root");
        assert_eq!(root.ino, 1);
        assert!(fs.resolve_path("").expect("empty root").ino == 1);
        assert_eq!(fs.resolve_path("/a.txt").expect("a").size, 5);
        assert_eq!(fs.resolve_path("a.txt").expect("relative a").size, 5);
        assert_eq!(
            fs.resolve_path("/sub").expect("sub").kind,
            VfsType::Directory
        );
        assert_eq!(
            fs.resolve_path("/sub/b.txt").expect("b").size,
            "world".len() as u64
        );
        assert_eq!(fs.resolve_path("/sub/./b.txt").expect("dot").size, 5);
        assert_eq!(
            fs.resolve_path("/sub/").expect("trailing slash").kind,
            VfsType::Directory
        );
        assert_eq!(
            fs.resolve_path("/missing").unwrap_err(),
            MountError::NotFound
        );
        assert_eq!(
            fs.resolve_path("/a.txt/child").unwrap_err(),
            MountError::NotDirectory
        );
        assert_eq!(
            fs.resolve_path("/../a.txt").unwrap_err(),
            MountError::InvalidInput
        );
        assert_eq!(
            fs.resolve_path("/sub/../a.txt").unwrap_err(),
            MountError::InvalidInput
        );
        assert_eq!(
            fs.resolve_path("/a\0b").unwrap_err(),
            MountError::InvalidInput
        );
    }

    /// The streaming writer allocates file inodes before directory
    /// inodes, so the fixture's root inode is not `1` and one file
    /// occupies VFS inode `1`. The adapter must still present the root
    /// as host inode `1` and every other inode as a distinct id.
    #[test]
    fn host_inode_map_is_a_bijection_when_root_is_not_inode_1() {
        let (fs, _fixture) = open();
        let vfs_root = fs.vfs().root_inode();
        assert_ne!(
            vfs_root, 1,
            "fixture must exercise the non-identity inode mapping"
        );
        assert_eq!(fs.root(), 1);
        assert_eq!(fs.to_vfs_ino(1), vfs_root);
        assert_eq!(fs.to_platform_ino(vfs_root), 1);

        let mut host_inos = std::collections::HashSet::new();
        host_inos.insert(1u64);
        for entry in fs.readdir(1).expect("root entries") {
            assert_ne!(
                entry.ino, 1,
                "child {} collides with the root id",
                entry.name
            );
            assert!(
                host_inos.insert(entry.ino),
                "duplicate host inode {}",
                entry.ino
            );
            let attr = fs.getattr(entry.ino).expect("attr by host id");
            assert_eq!(attr.ino, entry.ino);
            // Round-trips back to a real VFS inode with the same attrs.
            let vfs_ino = fs.to_vfs_ino(entry.ino);
            assert_ne!(vfs_ino, u64::MAX);
            assert_eq!(fs.vfs().getattr(vfs_ino).map(|a| a.kind), Some(entry.kind));
            // The host id is what lookups and path resolution return.
            let by_lookup = fs.lookup(1, &entry.name).expect("lookup");
            assert_eq!(by_lookup.ino, entry.ino);
            let by_path = fs.resolve_path(&format!("/{}", entry.name)).expect("path");
            assert_eq!(by_path.ino, entry.ino);
        }
        // Unknown host ids never alias a real inode.
        assert_eq!(fs.getattr(987_654_321).unwrap_err(), MountError::NotFound);
    }

    #[test]
    fn blocks_round_up_to_512_byte_units() {
        let (fs, _fixture) = open();
        let a = fs.lookup(1, "a.txt").expect("a.txt");
        assert_eq!(a.blocks(), 1);
        assert_eq!(MountAttr { size: 0, ..a }.blocks(), 0);
        assert_eq!(MountAttr { size: 513, ..a }.blocks(), 2);
    }
}
