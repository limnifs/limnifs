//! macOS bulk directory enumeration via `getattrlistbulk(2)`.
//!
//! The survey needs a `lstat`-equivalent for every directory entry. On
//! macOS the `std::fs` path issues one `fstatat` syscall per entry;
//! `getattrlistbulk` returns the same data for a batch of entries in a
//! single call and needs no per-entry path lookup. This module parses
//! the attribute buffer into the same [`SurveyMeta`] the `read_dir`
//! path builds, so the emitted image is byte-identical (fields are
//! checked against `std::fs::symlink_metadata` in the unit tests).
//!
//! Any anomaly (unsupported filesystem, unexpected attribute layout, a
//! missing returned attribute, a short buffer) returns `Ok(None)` so
//! the caller falls back to the `std::fs::read_dir` path unchanged.

use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::io::AsRawFd as _;
use std::path::Path;

use super::{MetadataPolicy, SurveyMeta, WriteError};

/// Size of the `getattrlistbulk` output buffer. 128 KiB holds ~1,000
/// entries of the shape requested below; the call loops until the
/// kernel reports no more entries.
const BULK_BUF_BYTES: usize = 128 * 1024;

/// `ATTR_BIT_MAP_COUNT` from `<sys/attr.h>`: the fixed bitmapcount a
/// valid `attrlist` must carry (getattrlistbulk returns EINVAL
/// otherwise).
const ATTR_BIT_MAP_COUNT: u16 = libc::ATTR_BIT_MAP_COUNT;

/// Common attributes requested for every entry: everything
/// `survey_meta_of` reads from a `stat`, plus the mandatory
/// `ATTR_CMN_RETURNED_ATTRS`. `ATTR_CMN_FILEID` (not `OBJID`) is the
/// field equal to `st_ino`: on APFS the two differ for hard links,
/// where `OBJID` is per directory entry and `FILEID` is the shared
/// inode number.
const REQUESTED_COMMON: u32 = libc::ATTR_CMN_NAME
    | libc::ATTR_CMN_DEVID
    | libc::ATTR_CMN_MODTIME
    | libc::ATTR_CMN_CHGTIME
    | libc::ATTR_CMN_OWNERID
    | libc::ATTR_CMN_GRPID
    | libc::ATTR_CMN_ACCESSMASK
    | libc::ATTR_CMN_FILEID
    | libc::ATTR_CMN_RETURNED_ATTRS;

/// File attributes requested for every entry (size, in the "file"
/// group). Directories and symlinks may not vend it; only regular
/// files require it.
const REQUESTED_FILE: u32 = libc::ATTR_FILE_DATALENGTH;

/// One directory entry returned by [`read_dir_bulk`].
pub(super) struct BulkEntry {
    /// Lossy UTF-8 name, identical to what `DirEntry::file_name()
    /// .to_string_lossy().into_owned()` produces (it is the key of the
    /// emitted directory node, and the sort key).
    pub(super) name: String,
    /// The exact on-disk name bytes, for filesystem operations
    /// (`openat`, `read_link`, path joins) so a non-UTF-8 name still
    /// resolves.
    pub(super) raw_name: OsString,
    /// Stat data with the metadata policy already applied.
    pub(super) meta: SurveyMeta,
}

/// Open `dir` and enumerate its entries with `getattrlistbulk`.
///
/// Returns the still-open directory handle (used for `openat` reads
/// of the inline payloads) and the entries sorted by lossy name, or
/// `Ok(None)` when the bulk path cannot be used and the caller should
/// fall back to `std::fs::read_dir`. A failure to open the directory
/// itself is returned as the same I/O error `read_dir` would raise.
pub(super) fn read_dir_bulk(
    dir: &Path,
    policy: &MetadataPolicy,
) -> Result<Option<(File, Vec<BulkEntry>)>, WriteError> {
    let handle = File::open(dir).map_err(WriteError::Io)?;
    let dir_fd = handle.as_raw_fd();
    let mut attrlist = libc::attrlist {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: REQUESTED_COMMON,
        volattr: 0,
        dirattr: 0,
        fileattr: REQUESTED_FILE,
        forkattr: 0,
    };
    // `Vec<u64>` gives the 8-byte-aligned buffer the attribute groups
    // are laid out for; the byte view below is the same allocation.
    let mut buf = vec![0u64; BULK_BUF_BYTES / 8];
    let mut entries: Vec<BulkEntry> = Vec::new();
    loop {
        // SAFETY: `dir_fd` is an open directory descriptor owned by
        // `handle`, alive for the whole loop. `attrlist` is a valid
        // `struct attrlist` and `buf` is a writable, 8-byte-aligned
        // buffer of exactly `BULK_BUF_BYTES` bytes, valid for the
        // duration of the call. The kernel writes at most
        // `BULK_BUF_BYTES` bytes into `buf`; parsing below is
        // bounds-checked against that length.
        #[allow(unsafe_code)]
        let count = unsafe {
            libc::getattrlistbulk(
                dir_fd,
                (&mut attrlist as *mut libc::attrlist).cast::<c_void>(),
                buf.as_mut_ptr().cast::<c_void>(),
                BULK_BUF_BYTES,
                0,
            )
        };
        if count < 0 {
            // ENOTSUP / EINVAL and friends: let the std path handle it.
            return Ok(None);
        }
        if count == 0 {
            break;
        }
        // SAFETY: `buf` is a contiguous, initialized slice of u64 and
        // every bit pattern is valid for u8; its byte length is
        // `BULK_BUF_BYTES`.
        #[allow(unsafe_code)]
        let bytes =
            unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), BULK_BUF_BYTES) };
        let mut off = 0usize;
        for _ in 0..count {
            let Some(entry_len) = u32_at(bytes, off).map(|v| v as usize) else {
                return Ok(None);
            };
            // Smallest possible group: length + returned attribute set
            // + name reference.
            if entry_len < 28
                || off
                    .checked_add(entry_len)
                    .is_none_or(|end| end > BULK_BUF_BYTES)
            {
                return Ok(None);
            }
            let Some(entry) = parse_entry(&bytes[off..off + entry_len]) else {
                return Ok(None);
            };
            let mut meta = entry.meta;
            policy.apply(&mut meta);
            entries.push(BulkEntry {
                name: entry.name,
                raw_name: entry.raw_name,
                meta,
            });
            off += entry_len;
        }
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Some((handle, entries)))
}

struct Parsed {
    name: String,
    raw_name: OsString,
    meta: SurveyMeta,
}

/// Parse one `getattrlistbulk` group. The layout is the `getattrlist(2)`
/// attribute packing: a leading `u32` group length, the
/// `attribute_set_t` (five `u32` bitmaps, present because
/// `ATTR_CMN_RETURNED_ATTRS` was requested), then each returned
/// attribute in ascending bit order, sequential and 4-byte aligned
/// (all attribute sizes here are multiples of four bytes).
fn parse_entry(entry: &[u8]) -> Option<Parsed> {
    let returned_common = u32_at(entry, 4)?;
    let returned_file = u32_at(entry, 16)?;
    // The value stream is packed in ascending bit order for exactly
    // the returned attributes; an attribute outside the requested set
    // would shift every field after it, so refuse to parse it.
    if returned_common & !REQUESTED_COMMON != 0 || returned_file & !REQUESTED_FILE != 0 {
        return None;
    }
    let mut pos = 24usize;

    if returned_common & libc::ATTR_CMN_NAME == 0 {
        return None;
    }
    // ATTR_CMN_NAME: attrreference_t; the offset is relative to the
    // reference itself and the length includes the trailing NUL.
    let name_ref = pos;
    let name_off = i32_at(entry, pos)?;
    let name_len = u32_at(entry, pos + 4)? as usize;
    pos += 8;
    let name_start = usize::try_from(i64::try_from(name_ref).ok()? + i64::from(name_off)).ok()?;
    let name_end = name_start.checked_add(name_len)?;
    let name_bytes = entry.get(name_start..name_end)?;
    let name_bytes = name_bytes.strip_suffix(b"\0").unwrap_or(name_bytes);
    let name = String::from_utf8_lossy(name_bytes).into_owned();
    let raw_name = OsString::from_vec(name_bytes.to_vec());

    if returned_common & libc::ATTR_CMN_DEVID == 0 {
        return None;
    }
    let dev = i32_at(entry, pos)?;
    pos += 4;

    if returned_common & libc::ATTR_CMN_MODTIME == 0 {
        return None;
    }
    let mtime_sec = i64_at(entry, pos)?;
    let mtime_nsec = i64_at(entry, pos + 8)?;
    pos += 16;

    if returned_common & libc::ATTR_CMN_CHGTIME == 0 {
        return None;
    }
    let ctime_sec = i64_at(entry, pos)?;
    pos += 16;

    if returned_common & libc::ATTR_CMN_OWNERID == 0 {
        return None;
    }
    let uid = u32_at(entry, pos)?;
    pos += 4;

    if returned_common & libc::ATTR_CMN_GRPID == 0 {
        return None;
    }
    let gid = u32_at(entry, pos)?;
    pos += 4;

    if returned_common & libc::ATTR_CMN_ACCESSMASK == 0 {
        return None;
    }
    let mode = u32_at(entry, pos)?;
    pos += 4;

    if returned_common & libc::ATTR_CMN_FILEID == 0 {
        return None;
    }
    let ino = u64_at(entry, pos)?;
    pos += 8;

    let size = if returned_file & libc::ATTR_FILE_DATALENGTH != 0 {
        let v = i64_at(entry, pos)?;
        Some(v as u64)
    } else {
        None
    };

    use limnifs_core::inode::{
        S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
    };
    let ty = mode & S_IFMT;
    let is_file = ty == S_IFREG;
    if is_file && size.is_none() {
        // A regular file without its length cannot be surveyed.
        return None;
    }
    let meta = SurveyMeta {
        is_dir: ty == S_IFDIR,
        is_file,
        is_symlink: ty == S_IFLNK,
        is_fifo: ty == S_IFIFO,
        is_socket: ty == S_IFSOCK,
        is_block_device: ty == S_IFBLK,
        is_char_device: ty == S_IFCHR,
        len: size.unwrap_or(0),
        mtime_ns: timespec_ns(mtime_sec, mtime_nsec),
        ctime_ns: u64::try_from(ctime_sec).unwrap_or(0),
        mode,
        uid,
        gid,
        dev: dev as u64,
        ino,
        xattrs: Vec::new(),
    };
    Some(Parsed {
        name,
        raw_name,
        meta,
    })
}

/// `sec`/`nsec` as nanoseconds since the epoch, matching
/// `std::fs::Metadata::modified()` + `duration_since(UNIX_EPOCH)`
/// (pre-epoch or out-of-range times become 0).
fn timespec_ns(sec: i64, nsec: i64) -> u64 {
    if sec < 0 || nsec < 0 {
        return 0;
    }
    let total = (sec as u128) * 1_000_000_000 + nsec as u128;
    u64::try_from(total).unwrap_or(0)
}

fn u32_at(bytes: &[u8], off: usize) -> Option<u32> {
    bytes
        .get(off..off.checked_add(4)?)?
        .try_into()
        .ok()
        .map(u32::from_ne_bytes)
}

fn i32_at(bytes: &[u8], off: usize) -> Option<i32> {
    bytes
        .get(off..off.checked_add(4)?)?
        .try_into()
        .ok()
        .map(i32::from_ne_bytes)
}

fn u64_at(bytes: &[u8], off: usize) -> Option<u64> {
    bytes
        .get(off..off.checked_add(8)?)?
        .try_into()
        .ok()
        .map(u64::from_ne_bytes)
}

fn i64_at(bytes: &[u8], off: usize) -> Option<i64> {
    bytes
        .get(off..off.checked_add(8)?)?
        .try_into()
        .ok()
        .map(i64::from_ne_bytes)
}

/// Encode `name` as a NUL-terminated C string in `buf`, returning the
/// buffer prefix to pass to `openat`. `None` when the name cannot fit.
fn c_name<'a>(buf: &'a mut [u8], name: &OsStr) -> Option<&'a [u8]> {
    let bytes = name.as_bytes();
    // Reserve one byte for the trailing NUL; reject embedded NULs
    // (impossible in a directory entry, but do not truncate them).
    if bytes.len() >= buf.len() || bytes.contains(&0) {
        return None;
    }
    buf[..bytes.len()].copy_from_slice(bytes);
    buf[bytes.len()] = 0;
    Some(&buf[..=bytes.len()])
}

/// Open `name` relative to `dir_fd` with `openat`, returning the file.
///
/// # Errors
///
/// Propagates the `openat` error; the caller treats any failure as a
/// prefetch miss exactly like `read_small_file`.
pub(super) fn open_at(dir_fd: std::os::unix::io::RawFd, name: &OsStr) -> std::io::Result<File> {
    let mut buf = [0u8; 256]; // macOS NAME_MAX is 255 bytes
    let Some(cname) = c_name(&mut buf, name) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "name does not fit the openat buffer",
        ));
    };
    // SAFETY: `dir_fd` is an open directory descriptor owned by the
    // survey's directory handle; `cname` is NUL-terminated and lives
    // for the duration of the call. On success `openat` returns a new
    // descriptor that `File::from_raw_fd` takes ownership of (closed
    // on drop).
    #[allow(unsafe_code)]
    let fd = unsafe {
        libc::openat(
            dir_fd,
            cname.as_ptr().cast::<libc::c_char>(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened descriptor we exclusively own.
    #[allow(unsafe_code)]
    let file = unsafe { <File as std::os::unix::io::FromRawFd>::from_raw_fd(fd) };
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    fn fixture_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "limnifs-attrlist-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Walk `dir` with `read_dir_bulk` and compare every entry against
    /// the std `read_dir` + `symlink_metadata` path — names, count,
    /// order, and every `SurveyMeta` field — recursing into
    /// subdirectories. Returns the number of entries checked.
    fn check_bulk_tree(dir: &Path, policy: &MetadataPolicy) -> usize {
        let (_, bulk) = read_dir_bulk(dir, policy)
            .expect("bulk read")
            .expect("bulk path available on this filesystem");
        let mut std_names: Vec<String> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        std_names.sort();
        let bulk_names: Vec<String> = bulk.iter().map(|e| e.name.clone()).collect();
        assert_eq!(bulk_names, std_names, "entry names in {}", dir.display());
        let mut checked = bulk.len();
        for entry in &bulk {
            let path = dir.join(&entry.raw_name);
            let meta = std::fs::symlink_metadata(&path).unwrap();
            let sm = &entry.meta;
            assert_eq!(sm.dev, meta.dev(), "dev {}", entry.name);
            assert_eq!(sm.ino, meta.ino(), "ino {}", entry.name);
            assert_eq!(sm.mode, meta.mode(), "mode {}", entry.name);
            assert_eq!(sm.uid, meta.uid(), "uid {}", entry.name);
            assert_eq!(sm.gid, meta.gid(), "gid {}", entry.name);
            assert_eq!(sm.is_dir, meta.is_dir(), "is_dir {}", entry.name);
            assert_eq!(sm.is_file, meta.is_file(), "is_file {}", entry.name);
            assert_eq!(
                sm.is_symlink,
                meta.is_symlink(),
                "is_symlink {}",
                entry.name
            );
            assert_eq!(
                sm.ctime_ns,
                u64::try_from(meta.ctime()).unwrap_or(0),
                "ctime {}",
                entry.name
            );
            if sm.is_file {
                // Directories and symlinks do not vend DATALENGTH; the
                // writer only reads `len` for regular files.
                assert_eq!(sm.len, meta.len(), "len {}", entry.name);
            }
            let mtime_ns: u64 = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(0));
            assert_eq!(sm.mtime_ns, mtime_ns, "mtime {}", entry.name);
            if sm.is_dir {
                checked += check_bulk_tree(&path, policy);
            }
        }
        checked
    }

    /// Every field of the bulk-parsed `SurveyMeta` must equal what the
    /// std `symlink_metadata` path derives — including hard links
    /// (where `ATTR_CMN_FILEID` is the `st_ino`-matching field), a
    /// symlink, nested directories, and names with spaces.
    #[test]
    fn bulk_metadata_matches_symlink_metadata() {
        let root = fixture_root("fields");
        std::fs::create_dir_all(root.join("sub dir").join("deeper")).unwrap();
        std::fs::create_dir_all(root.join("empty")).unwrap();
        std::fs::write(root.join("plain.txt"), b"hello").unwrap();
        std::fs::write(root.join("sub dir").join("nested.bin"), vec![7u8; 5000]).unwrap();
        std::fs::write(root.join("sub dir").join("deeper").join("z"), b"").unwrap();
        std::fs::hard_link(root.join("plain.txt"), root.join("linked.txt")).unwrap();
        std::os::unix::fs::symlink("plain.txt", root.join("link")).unwrap();

        let policy = MetadataPolicy::default();
        let (handle, entries) = read_dir_bulk(&root, &policy)
            .expect("bulk read")
            .expect("bulk path available on this filesystem");
        assert_eq!(entries.len(), 5, "empty, link, linked, plain, sub dir");
        // Sorted by name the same way the read_dir path sorts.
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            ["empty", "link", "linked.txt", "plain.txt", "sub dir"]
        );

        // Hard links share the inode; the symlink is not followed.
        let linked = entries.iter().find(|e| e.name == "linked.txt").unwrap();
        let plain = entries.iter().find(|e| e.name == "plain.txt").unwrap();
        assert_eq!(linked.meta.ino, plain.meta.ino);
        let link = entries.iter().find(|e| e.name == "link").unwrap();
        assert!(link.meta.is_symlink && !link.meta.is_file);
        assert!(handle.as_raw_fd() >= 0);

        // An empty directory enumerates to no entries.
        let (_, empty) = read_dir_bulk(&root.join("empty"), &policy)
            .expect("bulk read empty")
            .expect("bulk path available");
        assert!(empty.is_empty());

        // Full recursive field-by-field comparison (8 entries total).
        assert_eq!(check_bulk_tree(&root, &policy), 8);

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Undo a single policy pin on a tiny tree: the bulk path applies
    /// the same policy as the std path.
    #[test]
    fn bulk_applies_metadata_policy() {
        let root = fixture_root("policy");
        std::fs::write(root.join("f"), b"x").unwrap();
        let policy = MetadataPolicy {
            pin_mtime_ns: Some(1_700_000_000_000_000_000),
            ..MetadataPolicy::default()
        };
        let (_, entries) = read_dir_bulk(&root, &policy)
            .expect("bulk read")
            .expect("bulk path available");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].meta.mtime_ns, 1_700_000_000_000_000_000);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `open_at` resolves through the directory fd and round-trips a
    /// name containing spaces.
    #[test]
    fn open_at_reads_entry_relative_to_dir_fd() {
        let root = fixture_root("openat");
        std::fs::write(root.join("a file.txt"), b"payload").unwrap();
        let handle = File::open(&root).unwrap();
        let file = open_at(handle.as_raw_fd(), OsStr::new("a file.txt")).unwrap();
        let mut buf = Vec::new();
        use std::io::Read as _;
        let mut file = file;
        file.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"payload");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn timespec_matches_epoch_math() {
        assert_eq!(timespec_ns(1, 500), 1_000_000_500);
        assert_eq!(timespec_ns(0, 0), 0);
        assert_eq!(timespec_ns(-1, 0), 0);
    }

    #[test]
    fn parse_entry_rejects_malformed_or_unexpected_buffers() {
        // Truncated / empty entries fail closed (caller falls back to
        // std::fs::read_dir) instead of panicking or misparsing.
        assert!(parse_entry(&[]).is_none());
        let mut entry = vec![0u8; 32];
        entry[0..4].copy_from_slice(&32u32.to_ne_bytes());
        assert!(parse_entry(&entry).is_none());
        // An attribute bit outside the requested set would shift the
        // packed value stream — refuse it.
        let mut entry = vec![0u8; 64];
        entry[0..4].copy_from_slice(&64u32.to_ne_bytes());
        entry[4..8].copy_from_slice(&(REQUESTED_COMMON | 0x8).to_ne_bytes());
        assert!(parse_entry(&entry).is_none());
    }
}
