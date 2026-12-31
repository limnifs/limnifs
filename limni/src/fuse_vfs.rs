//! `FUSE` filesystem frontend — bridges [`crate::mount_core::MountFs`]
//! to the kernel via the `fuser` crate.
//!
//! Only available when the `fuse` feature is enabled:
//!
//! ```sh
//! cargo build --release --features fuse
//! ```
//!
//! Implements a read-only filesystem. All mutating operations
//! (`create`, `write`, `unlink`, etc.) return `ENOSYS`. Lookup,
//! attributes, pagination, xattrs and error classification all go
//! through [`crate::mount_core::MountFs`], the same adapter the
//! Windows ProjFS and WebDAV frontends use.

#![cfg(all(feature = "fuse", unix))]

use std::ffi::OsStr;
use std::time::Duration;

use fuser::{
    Config, Errno, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, LockOwner,
    OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyWrite,
    Request, WriteFlags,
};

use crate::mount_core::{MountAttr, MountError, MountFs};
use crate::vfs::{Vfs, VfsType};

/// A read-only `FUSE` filesystem backed by a [`MountFs`].
pub struct FuseVfs {
    mount: MountFs,
}

impl FuseVfs {
    /// Create a new `FUSE` filesystem from an opened [`Vfs`].
    #[must_use]
    pub fn new(vfs: Vfs) -> Self {
        Self {
            mount: MountFs::new(vfs),
        }
    }

    fn vfs_type_to_ftype(kind: VfsType) -> FileType {
        match kind {
            VfsType::Directory => FileType::Directory,
            VfsType::Symlink => FileType::Symlink,
            VfsType::Regular | VfsType::Other => FileType::RegularFile,
        }
    }

    fn make_attr(attr: &MountAttr) -> fuser::FileAttr {
        fuser::FileAttr {
            ino: INodeNo(attr.ino),
            size: attr.size,
            blocks: attr.blocks(),
            atime: epoch_to_time(attr.mtime_ns),
            mtime: epoch_to_time(attr.mtime_ns),
            ctime: epoch_to_time(attr.mtime_ns),
            crtime: epoch_to_time(attr.mtime_ns),
            kind: Self::vfs_type_to_ftype(attr.kind),
            perm: (attr.mode & 0o7777) as u16,
            nlink: attr.nlink,
            uid: 0,
            gid: 0,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }
}

fn epoch_to_time(ns: u64) -> std::time::SystemTime {
    let secs = ns / 1_000_000_000;
    let nanos = u32::try_from(ns % 1_000_000_000).unwrap_or(0);
    std::time::UNIX_EPOCH + Duration::new(secs, nanos)
}

impl Filesystem for FuseVfs {
    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name_str) = name.to_str() else {
            reply.error(Errno::ENOENT);
            return;
        };
        match self.mount.lookup(parent.0, name_str) {
            Ok(attr) => {
                let fattr = Self::make_attr(&attr);
                reply.entry(&Duration::from_secs(1), &fattr, Generation(0));
            }
            Err(_) => {
                reply.error(Errno::ENOENT);
            }
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.mount.getattr(ino.0) {
            Ok(attr) => {
                let fattr = Self::make_attr(&attr);
                reply.attr(&Duration::from_secs(1), &fattr);
            }
            Err(_) => {
                reply.error(Errno::ENOENT);
            }
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        // Kernel offset = the entry index to START from: 0 = ".",
        // 1 = "..", 2+i = the i-th child (cookies are next-index).
        // Entries stream borrowed from the dir node straight into
        // the reply buffer — no per-call list clone.
        if offset == 0 && reply.add(ino, 1, FileType::Directory, ".") {
            return;
        }
        if offset <= 1 && reply.add(ino, 2, FileType::Directory, "..") {
            return;
        }

        let start_idx = offset.saturating_sub(2) as usize;
        let base = start_idx as u64 + 2;
        self.mount
            .readdir_at(ino.0, start_idx, &mut |i, child_ino, name, kind| {
                let entry_idx = base + i as u64;
                let ftype = Self::vfs_type_to_ftype(kind);
                !reply.add(INodeNo(child_ino), entry_idx + 1, ftype, name)
            });
        reply.ok();
    }

    /// Get one extended attribute. The kernel probes names like
    /// `system.posix_acl_access` routinely — a stored-key miss is
    /// ENODATA (the contract), never ENOSYS (which would disable
    /// xattr queries for the whole mount).
    fn getxattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        name: &OsStr,
        size: u32,
        reply: fuser::ReplyXattr,
    ) {
        let Some(name) = name.to_str() else {
            // Stored keys are UTF-8; a non-UTF-8 probe can never hit.
            reply.error(Errno::NO_XATTR);
            return;
        };
        let value = match self.mount.xattr(ino.0, name) {
            Ok(value) => value,
            Err(MountError::NotFound | MountError::NoXattr) => {
                reply.error(Errno::NO_XATTR);
                return;
            }
            Err(_) => {
                reply.error(Errno::EIO);
                return;
            }
        };
        let len = u32::try_from(value.len()).unwrap_or(u32::MAX);
        if size == 0 {
            reply.size(len);
        } else if (len as usize) > size as usize {
            reply.error(Errno::ERANGE);
        } else {
            reply.data(&value);
        }
    }

    /// List xattr names: NUL-terminated concatenation, same size
    /// protocol as getxattr (size 0 asks for the total length).
    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: fuser::ReplyXattr) {
        let names = self.mount.list_xattrs(ino.0).unwrap_or_default();
        let total: usize = names.iter().map(|n| n.len() + 1).sum();
        let len = u32::try_from(total).unwrap_or(u32::MAX);
        if size == 0 {
            reply.size(len);
            return;
        }
        if total > size as usize {
            reply.error(Errno::ERANGE);
            return;
        }
        let mut buf = Vec::with_capacity(total);
        for name in names {
            buf.extend_from_slice(name.as_bytes());
            buf.push(0);
        }
        reply.data(&buf);
    }

    fn open(&self, _req: &Request, _ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        reply.opened(FileHandle(0), FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        match self
            .mount
            .read(ino.0, offset, usize::try_from(size).unwrap_or(usize::MAX))
        {
            Ok(data) => reply.data(&data),
            Err(_) => reply.error(Errno::EIO),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _offset: u64,
        _data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        reply.error(Errno::ENOSYS);
    }
}

/// Mount the `FUSE` filesystem at `mountpoint`. Blocks until the
/// filesystem is unmounted.
///
/// # Errors
///
/// Returns `std::io::Error` if the mount fails (e.g. the mountpoint
/// does not exist, or `FUSE` kernel support is unavailable).
pub fn mount(vfs: Vfs, mountpoint: &std::path::Path) -> std::io::Result<()> {
    let fs = FuseVfs::new(vfs);
    fuser::mount(fs, mountpoint, &Config::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_to_time_zero_is_unix_epoch() {
        let t = epoch_to_time(0);
        assert_eq!(t, std::time::UNIX_EPOCH);
    }

    #[test]
    fn epoch_to_time_round_trips() {
        let ns: u64 = 1_700_000_000_000_000_000;
        let t = epoch_to_time(ns);
        let dur = t.duration_since(std::time::UNIX_EPOCH).unwrap();
        assert_eq!(dur.as_nanos(), u128::from(ns));
    }
}
