//! EROFS reader and verifier for the plain profile written by
//! [`super::write_erofs`].
//!
//! [`read_erofs`] parses an image from a byte slice without mounting and
//! validates every structural invariant the kernel EROFS reader relies on:
//! the superblock (magic and CRC32-C checksum), the extended-inode table,
//! directory blocks (`.`/`..` entries, strictly sorted names, consistent
//! file types), each inode's FLAT_PLAIN data range (bounds, reserved-zone
//! disjointness, zero padding) and the superblock's inode accounting.
//!
//! [`verify_erofs`] additionally checks the parsed tree and file contents
//! against the source [`MetadataBlob`] (and slab store) the image was
//! written from: every path, inode attribute, BLAKE3 content hash, symlink
//! target, device number and hard-link NID mapping must match.
//!
//! See `docs/erofs.md` for the full list of guarantees and limits.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use limnifs_core::inode::{
    ContentHandle, Inode, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
use limnifs_core::live_tree::{file_plaintext, walk_live_tree, LiveTreeSink};
use limnifs_core::slab_source::SlabSource;
use limnifs_core::{hash_section, CoreError, MetadataBlob};

use super::{
    crc32c, encode_dev, ErofsError, BLOCK_BITS, BLOCK_SIZE, EROFS_MAGIC, FEATURE_COMPAT_SB_CHKSUM,
    FT_BLKDEV, FT_CHRDEV, FT_DIR, FT_FIFO, FT_REG_FILE, FT_SOCK, FT_SYMLINK, IFORMAT_EXTENDED,
    IFORMAT_FLAT_PLAIN, INODE_EXTENDED_LEN, SB_CHKSUM_SEED, SUPERBLOCK_LEN, SUPERBLOCK_OFFSET,
};

/// File type of an EROFS inode, decoded from its POSIX `i_mode`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ErofsFileType {
    /// Directory (`S_IFDIR`).
    Directory,
    /// Regular file (`S_IFREG`).
    Regular,
    /// Symbolic link (`S_IFLNK`); the target lives in the inode's data blocks.
    Symlink,
    /// Character device (`S_IFCHR`).
    CharDevice,
    /// Block device (`S_IFBLK`).
    BlockDevice,
    /// Named pipe (`S_IFIFO`).
    Fifo,
    /// Unix domain socket (`S_IFSOCK`).
    Socket,
}

impl ErofsFileType {
    fn from_mode(mode: u16) -> Option<Self> {
        match u32::from(mode) & S_IFMT {
            S_IFDIR => Some(Self::Directory),
            S_IFREG => Some(Self::Regular),
            S_IFLNK => Some(Self::Symlink),
            S_IFCHR => Some(Self::CharDevice),
            S_IFBLK => Some(Self::BlockDevice),
            S_IFIFO => Some(Self::Fifo),
            S_IFSOCK => Some(Self::Socket),
            _ => None,
        }
    }

    fn from_dirent_type(ft: u8) -> Option<Self> {
        match ft {
            FT_REG_FILE => Some(Self::Regular),
            FT_DIR => Some(Self::Directory),
            FT_CHRDEV => Some(Self::CharDevice),
            FT_BLKDEV => Some(Self::BlockDevice),
            FT_FIFO => Some(Self::Fifo),
            FT_SOCK => Some(Self::Socket),
            FT_SYMLINK => Some(Self::Symlink),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::Regular => "regular file",
            Self::Symlink => "symlink",
            Self::CharDevice => "char device",
            Self::BlockDevice => "block device",
            Self::Fifo => "fifo",
            Self::Socket => "socket",
        }
    }
}

/// One validated entry of an EROFS image, keyed by its tree path.
///
/// Directory metadata is the on-disk inode record; regular-file content is
/// identified by its BLAKE3 digest (the `DropId` identity bytes), since the
/// EROFS format stores no per-file checksum of its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErofsEntry {
    /// Path relative to the image root, components joined by `/`. The root
    /// directory itself is the empty string.
    pub path: String,
    /// Inode NID (the 32-byte slot index from `meta_blkaddr`). Hard links
    /// share one NID.
    pub nid: u64,
    /// Type decoded from the inode's `i_mode`.
    pub file_type: ErofsFileType,
    /// Full 16-bit POSIX mode (file type bits + permission bits).
    pub mode: u16,
    /// Owner user id.
    pub uid: u32,
    /// Owner group id.
    pub gid: u32,
    /// Modification time, whole seconds since the Unix epoch (superblock
    /// epoch is 0 for images written by [`super::write_erofs`]).
    pub mtime_secs: u64,
    /// Modification time sub-second part (always `< 1_000_000_000`).
    pub mtime_nsec: u32,
    /// Link count from the inode (at least 1).
    pub nlink: u32,
    /// On-disk `i_size`: regular-file byte length, symlink target length,
    /// or directory data length (layout-derived blocks × 4096).
    pub size: u64,
    /// BLAKE3 digest of the file content — regular files only.
    pub content_hash: Option<[u8; 32]>,
    /// Symlink target bytes — symlinks only.
    pub symlink_target: Option<Vec<u8>>,
    /// Encoded device number (Linux `new_encode_dev` form) — character and
    /// block devices only.
    pub device: Option<u32>,
}

/// A structurally validated EROFS image listing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErofsListing {
    /// Root directory NID from the superblock.
    pub root_nid: u64,
    /// Total inode count declared by the superblock (`inos`); equals the
    /// number of distinct inodes reachable from the root.
    pub inodes: u64,
    /// Total block count declared by the superblock; the image length is
    /// exactly `blocks × 4096` bytes.
    pub blocks: u32,
    /// Every reachable entry: the root first, then depth-first in stored
    /// (sorted) directory-entry order. `.` and `..` are validated but not
    /// listed.
    pub entries: Vec<ErofsEntry>,
}

/// Parse and structurally validate an EROFS image without mounting it.
///
/// Validates the superblock (magic, CRC32-C checksum, plain-profile feature
/// bits, block size, inode/block counts), the extended-inode table, every
/// directory block (`.`/`..` targets, strictly ascending names, dirent
/// file types against the target inode), data block ranges (in bounds,
/// disjoint from block 0, the metadata zone and each other, zero-padded to
/// the block boundary) and that the tree reaches exactly the inode count
/// the superblock declares.
///
/// Returns the listing with per-file BLAKE3 content hashes for the caller
/// to compare against a source. EROFS stores no per-file checksums, so
/// binding the image back to a source tree is [`verify_erofs`].
///
/// # Errors
///
/// Returns [`ErofsError::Invalid`] with the reason the image is malformed
/// or outside the plain profile this writer emits.
pub fn read_erofs(image: &[u8]) -> Result<ErofsListing, ErofsError> {
    let sb = parse_superblock(image)?;
    let mut parser = Parser::new(image, sb);
    let mut entries: Vec<ErofsEntry> = Vec::new();
    let mut visited_dirs: HashSet<u64> = HashSet::new();
    let mut stack: Vec<WorkItem> = vec![WorkItem::EnterDir {
        nid: sb.root_nid,
        parent_nid: sb.root_nid,
        path: String::new(),
    }];

    while let Some(item) = stack.pop() {
        match item {
            WorkItem::EnterDir {
                nid,
                parent_nid,
                path,
            } => {
                if !visited_dirs.insert(nid) {
                    return Err(invalid(format!(
                        "directory nid {nid} was reached more than once (cycle or directory hard link at {path:?})"
                    )));
                }
                let inode = parser.inode(nid)?;
                if inode.file_type != ErofsFileType::Directory {
                    return Err(invalid(format!(
                        "nid {nid} at {path:?} is a {} where a directory is required",
                        inode.file_type.name()
                    )));
                }
                let children = parse_directory(image, nid, &inode, parent_nid)?;
                entries.push(entry_from(path.clone(), nid, &inode));
                // Push in reverse so the stack pops children in stored
                // (sorted) order: depth-first pre-order listing.
                for child in children.into_iter().rev() {
                    let child_path = if path.is_empty() {
                        child.name
                    } else {
                        format!("{path}/{}", child.name)
                    };
                    let child_inode = parser.inode(child.nid)?;
                    if child_inode.file_type != child.file_type {
                        return Err(invalid(format!(
                            "directory entry {child_path:?}: file type {} does not match inode nid {} ({})",
                            child.file_type.name(),
                            child.nid,
                            child_inode.file_type.name()
                        )));
                    }
                    if child.file_type == ErofsFileType::Directory {
                        stack.push(WorkItem::EnterDir {
                            nid: child.nid,
                            parent_nid: nid,
                            path: child_path,
                        });
                    } else {
                        stack.push(WorkItem::Leaf {
                            nid: child.nid,
                            path: child_path,
                        });
                    }
                }
            }
            WorkItem::Leaf { nid, path } => {
                let inode = parser.inode(nid)?;
                if inode.file_type == ErofsFileType::Directory {
                    return Err(invalid(format!(
                        "directory entry {path:?} points at a directory inode with a non-directory file type"
                    )));
                }
                entries.push(entry_from(path, nid, &inode));
            }
        }
    }

    let reached = u64::try_from(parser.inodes.len())
        .map_err(|_| invalid("reachable inode count exceeds u64"))?;
    if reached != sb.inos {
        return Err(invalid(format!(
            "superblock declares {} inodes but the tree from root nid {} reaches {reached}",
            sb.inos, sb.root_nid
        )));
    }

    let mut ranges = parser.data_ranges;
    ranges.sort_unstable_by_key(|&(start, _, _)| start);
    for pair in ranges.windows(2) {
        if let [(s1, e1, n1), (s2, e2, n2)] = pair {
            if s2 < e1 {
                return Err(invalid(format!(
                    "data blocks of nid {n1} [{s1}, {e1}) and nid {n2} [{s2}, {e2}) overlap"
                )));
            }
        }
    }

    Ok(ErofsListing {
        root_nid: sb.root_nid,
        inodes: sb.inos,
        blocks: sb.blocks,
        entries,
    })
}

/// Verify an EROFS image against the source tree it was written from.
///
/// Runs [`read_erofs`] (structural validation) and then compares the parsed
/// listing with the live tree reachable from `root_inode_number` in `blob`
/// (decoding slice-backed files through `store`): every path must appear
/// exactly once, with identical file type, mode, uid, gid, mtime, nlink,
/// size, BLAKE3 content hash, symlink target and device number; hard-linked
/// source inodes must share one NID and distinct source inodes must not
/// share a NID.
///
/// Directory sizes are layout-derived and not compared; directory identity
/// is checked through its entries.
///
/// # Errors
///
/// Returns [`ErofsError::Invalid`] when the image is malformed or any entry
/// differs from the source tree, and [`ErofsError::Core`] when the source
/// walk or content decode fails.
pub fn verify_erofs<S: SlabSource + ?Sized>(
    image: &[u8],
    blob: &MetadataBlob,
    root_inode_number: u64,
    store: Option<&S>,
) -> Result<ErofsListing, ErofsError> {
    let listing = read_erofs(image)?;
    let mut collector = ExpectedCollector {
        store,
        entries: Vec::new(),
    };
    walk_live_tree(blob, root_inode_number, &mut collector)?;

    // BTreeMap: deterministic mismatch reporting.
    let mut expected: BTreeMap<&str, &ExpectedEntry> = BTreeMap::new();
    for entry in &collector.entries {
        if expected.insert(entry.path.as_str(), entry).is_some() {
            return Err(invalid(format!(
                "source tree contains duplicate path {:?}",
                entry.path
            )));
        }
    }
    let mut listed: BTreeMap<&str, &ErofsEntry> = BTreeMap::new();
    for entry in &listing.entries {
        if listed.insert(entry.path.as_str(), entry).is_some() {
            return Err(invalid(format!(
                "EROFS image contains duplicate path {:?}",
                entry.path
            )));
        }
    }

    for (path, want) in &expected {
        let Some(got) = listed.get(path) else {
            return Err(invalid(format!("EROFS image is missing entry {path:?}")));
        };
        compare_entry(path, want, got)?;
    }
    for path in listed.keys() {
        if !expected.contains_key(path) {
            return Err(invalid(format!(
                "EROFS image has unexpected entry {path:?}"
            )));
        }
    }

    // Hard links: one source inode <-> one NID, both ways.
    let mut ino_to_nid: HashMap<u64, u64> = HashMap::new();
    let mut nid_to_ino: HashMap<u64, u64> = HashMap::new();
    for (path, want) in &expected {
        let got = listed.get(path).expect("presence checked above");
        match ino_to_nid.get(&want.inode_number) {
            Some(&prev) if prev != got.nid => {
                return Err(invalid(format!(
                    "hard-linked source inode {} at {path:?} maps to nid {}, but another path maps to nid {prev}",
                    want.inode_number, got.nid
                )));
            }
            Some(_) => {}
            None => {
                ino_to_nid.insert(want.inode_number, got.nid);
            }
        }
        match nid_to_ino.get(&got.nid) {
            Some(&prev) if prev != want.inode_number => {
                return Err(invalid(format!(
                    "EROFS nid {} at {path:?} is shared by distinct source inodes {prev} and {}",
                    got.nid, want.inode_number
                )));
            }
            Some(_) => {}
            None => {
                nid_to_ino.insert(got.nid, want.inode_number);
            }
        }
    }

    Ok(listing)
}

enum WorkItem {
    EnterDir {
        nid: u64,
        parent_nid: u64,
        path: String,
    },
    Leaf {
        nid: u64,
        path: String,
    },
}

#[derive(Clone, Copy)]
struct Superblock {
    root_nid: u64,
    inos: u64,
    blocks: u32,
    meta_blkaddr: u32,
    /// One past the last block of the metadata zone
    /// (`meta_blkaddr + ceil(64 * (inos + 1) / 4096)`).
    meta_end_block: u64,
}

#[derive(Clone)]
struct ParsedInode {
    file_type: ErofsFileType,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime_secs: u64,
    mtime_nsec: u32,
    nlink: u32,
    size: u64,
    serial: u32,
    content_hash: Option<[u8; 32]>,
    symlink_target: Option<Vec<u8>>,
    device: Option<u32>,
    /// `(first block, block count)` of data blocks, when the inode has any.
    data_blocks: Option<(u32, u32)>,
}

struct DirChild {
    name: String,
    nid: u64,
    file_type: ErofsFileType,
}

struct Parser<'a> {
    image: &'a [u8],
    sb: Superblock,
    inodes: HashMap<u64, ParsedInode>,
    serials: HashSet<u32>,
    data_ranges: Vec<(u64, u64, u64)>,
}

impl<'a> Parser<'a> {
    fn new(image: &'a [u8], sb: Superblock) -> Self {
        Self {
            image,
            sb,
            inodes: HashMap::new(),
            serials: HashSet::new(),
            data_ranges: Vec::new(),
        }
    }

    fn inode(&mut self, nid: u64) -> Result<ParsedInode, ErofsError> {
        if let Some(parsed) = self.inodes.get(&nid) {
            return Ok(parsed.clone());
        }
        let parsed = parse_inode(self.image, &self.sb, nid)?;
        if parsed.serial == 0 || u64::from(parsed.serial) > self.sb.inos {
            return Err(invalid(format!(
                "inode nid {nid}: serial {} is outside 1..={}",
                parsed.serial, self.sb.inos
            )));
        }
        if !self.serials.insert(parsed.serial) {
            return Err(invalid(format!(
                "inode nid {nid}: serial {} is used by more than one inode",
                parsed.serial
            )));
        }
        if let Some((start, count)) = parsed.data_blocks {
            let end = u64::from(start)
                .checked_add(u64::from(count))
                .ok_or_else(|| invalid(format!("inode nid {nid}: data block range overflows")))?;
            self.data_ranges.push((u64::from(start), end, nid));
        }
        self.inodes.insert(nid, parsed.clone());
        Ok(parsed)
    }
}

fn invalid(reason: impl Into<String>) -> ErofsError {
    ErofsError::Invalid(reason.into())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn parse_superblock(image: &[u8]) -> Result<Superblock, ErofsError> {
    if image.len() < BLOCK_SIZE {
        return Err(invalid(format!(
            "image is {} bytes, smaller than one {BLOCK_SIZE}-byte block",
            image.len()
        )));
    }
    if image[..SUPERBLOCK_OFFSET].iter().any(|&b| b != 0) {
        return Err(invalid(
            "non-zero bytes in the reserved head of block 0 (before the superblock)",
        ));
    }
    let sb = &image[SUPERBLOCK_OFFSET..SUPERBLOCK_OFFSET + SUPERBLOCK_LEN];
    let magic = read_u32(sb, 0);
    if magic != EROFS_MAGIC {
        return Err(invalid(format!(
            "bad superblock magic 0x{magic:08X} at offset {SUPERBLOCK_OFFSET} (expected 0x{EROFS_MAGIC:08X})"
        )));
    }
    let stored_crc = read_u32(sb, 4);
    let feature_compat = read_u32(sb, 8);
    if feature_compat & FEATURE_COMPAT_SB_CHKSUM == 0 {
        return Err(invalid(
            "superblock does not declare SB_CHKSUM (feature_compat bit 0); refusing an image whose integrity cannot be checked",
        ));
    }
    // The kernel's superblock checksum covers block 0 from the byte after
    // the checksum field to the end of the block.
    let computed = crc32c(SB_CHKSUM_SEED, &image[SUPERBLOCK_OFFSET + 8..BLOCK_SIZE]);
    if computed != stored_crc {
        return Err(invalid(format!(
            "superblock checksum mismatch: stored 0x{stored_crc:08X}, computed 0x{computed:08X}"
        )));
    }
    if sb[12] != BLOCK_BITS {
        return Err(invalid(format!(
            "unsupported blkszbits {} (only {BLOCK_BITS}, {BLOCK_SIZE}-byte blocks are supported)",
            sb[12]
        )));
    }
    if sb[13] != 0 {
        return Err(invalid(format!(
            "unsupported superblock extension slots (sb_extslots = {})",
            sb[13]
        )));
    }
    let root_nid = u64::from(read_u16(sb, 14));
    let inos = read_u64(sb, 16);
    let blocks = read_u32(sb, 0x24);
    let meta_blkaddr = read_u32(sb, 0x28);
    let xattr_blkaddr = read_u32(sb, 0x2C);
    let feature_incompat = read_u32(sb, 0x50);
    let is_compressed = sb[0x54];
    let dirblkbits = sb[0x5A];

    if xattr_blkaddr != 0 {
        return Err(invalid(format!(
            "xattr_blkaddr = {xattr_blkaddr} (the plain profile carries no xattrs; expected 0)"
        )));
    }
    if feature_incompat != 0 {
        return Err(invalid(format!(
            "unsupported feature_incompat bits 0x{feature_incompat:08X} (compression, 48-bit layout, chunk data and multi-device images are not part of the plain profile)"
        )));
    }
    if is_compressed != 0 {
        return Err(invalid(
            "superblock marks a compressed image; only the plain profile is supported",
        ));
    }
    if dirblkbits != 0 {
        return Err(invalid(format!(
            "unsupported dirblkbits {dirblkbits} (directory blocks must use the image block size)"
        )));
    }
    let image_len =
        u64::try_from(image.len()).map_err(|_| invalid("image length does not fit in u64"))?;
    let expected_len = u64::from(blocks) * BLOCK_SIZE as u64;
    if image_len != expected_len {
        return Err(invalid(format!(
            "image is {image_len} bytes but the superblock declares {blocks} blocks ({expected_len} bytes)"
        )));
    }
    if blocks < 2 {
        return Err(invalid(format!(
            "superblock declares {blocks} blocks; a superblock block and a metadata block are required"
        )));
    }
    if inos == 0 {
        return Err(invalid("superblock declares zero inodes"));
    }
    if inos > u64::from(u32::MAX) {
        return Err(invalid(format!(
            "superblock declares {inos} inodes; only u32 inode serials are supported"
        )));
    }
    if meta_blkaddr == 0 {
        return Err(invalid(
            "meta_blkaddr = 0 overlaps the superblock block (block 0)",
        ));
    }
    // The writer lays out `inos` extended inodes after one unused 64-byte
    // slot pair: `64 * (inos + 1)` metadata bytes from `meta_blkaddr`.
    let meta_bytes = INODE_EXTENDED_LEN as u64 * (inos + 1);
    let meta_blocks = meta_bytes.div_ceil(BLOCK_SIZE as u64);
    let meta_end_block = u64::from(meta_blkaddr)
        .checked_add(meta_blocks)
        .ok_or_else(|| invalid("metadata zone overflows the block address space"))?;
    if meta_end_block > u64::from(blocks) {
        return Err(invalid(format!(
            "metadata zone [{meta_blkaddr}, {meta_end_block}) exceeds the image's {blocks} blocks"
        )));
    }
    Ok(Superblock {
        root_nid,
        inos,
        blocks,
        meta_blkaddr,
        meta_end_block,
    })
}

fn parse_inode(image: &[u8], sb: &Superblock, nid: u64) -> Result<ParsedInode, ErofsError> {
    let meta_bytes = INODE_EXTENDED_LEN as u64 * (sb.inos + 1);
    let slot_off = nid
        .checked_mul(32)
        .ok_or_else(|| invalid(format!("nid {nid} overflows the metadata address space")))?;
    let slot_end = slot_off
        .checked_add(INODE_EXTENDED_LEN as u64)
        .ok_or_else(|| invalid(format!("nid {nid} overflows the metadata address space")))?;
    if slot_end > meta_bytes {
        return Err(invalid(format!(
            "nid {nid} lies outside the metadata zone ({meta_bytes} bytes for {} inodes)",
            sb.inos
        )));
    }
    if slot_off % BLOCK_SIZE as u64 + INODE_EXTENDED_LEN as u64 > BLOCK_SIZE as u64 {
        return Err(invalid(format!(
            "inode at nid {nid} crosses a {BLOCK_SIZE}-byte block boundary"
        )));
    }
    let abs = u64::from(sb.meta_blkaddr) * BLOCK_SIZE as u64 + slot_off;
    let off =
        usize::try_from(abs).map_err(|_| invalid(format!("nid {nid} offset exceeds usize")))?;
    let rec = &image[off..off + INODE_EXTENDED_LEN];

    let i_format = read_u16(rec, 0);
    if i_format & 1 != IFORMAT_EXTENDED {
        return Err(invalid(format!(
            "inode nid {nid}: compact (32-byte) inodes are not supported (i_format 0x{i_format:04X})"
        )));
    }
    if i_format & !0x000F != 0 {
        return Err(invalid(format!(
            "inode nid {nid}: reserved i_format bits set (0x{i_format:04X})"
        )));
    }
    let layout = (i_format >> 1) & 0x7;
    if layout != IFORMAT_FLAT_PLAIN {
        return Err(invalid(format!(
            "inode nid {nid}: unsupported data layout {layout} (only FLAT_PLAIN is written)"
        )));
    }
    let xattr_icount = read_u16(rec, 2);
    if xattr_icount != 0 {
        return Err(invalid(format!(
            "inode nid {nid}: xattr_icount {xattr_icount} (xattrs are not supported)"
        )));
    }
    let mode = read_u16(rec, 4);
    let file_type = ErofsFileType::from_mode(mode).ok_or_else(|| {
        invalid(format!(
            "inode nid {nid}: unknown file type in mode 0x{mode:04X}"
        ))
    })?;
    if read_u16(rec, 6) != 0 {
        return Err(invalid(format!("inode nid {nid}: non-zero reserved field")));
    }
    let size = read_u64(rec, 8);
    let i_u = read_u32(rec, 16);
    let serial = read_u32(rec, 20);
    let uid = read_u32(rec, 24);
    let gid = read_u32(rec, 28);
    let mtime_secs = read_u64(rec, 32);
    let mtime_nsec = read_u32(rec, 40);
    if mtime_nsec >= 1_000_000_000 {
        return Err(invalid(format!(
            "inode nid {nid}: mtime_nsec {mtime_nsec} is out of range"
        )));
    }
    let nlink = read_u32(rec, 44);
    if nlink == 0 {
        return Err(invalid(format!("inode nid {nid}: nlink is zero")));
    }
    if rec[48..INODE_EXTENDED_LEN].iter().any(|&b| b != 0) {
        return Err(invalid(format!("inode nid {nid}: non-zero reserved bytes")));
    }

    let mut content_hash = None;
    let mut symlink_target = None;
    let mut device = None;
    let mut data_blocks = None;

    match file_type {
        ErofsFileType::Directory => {
            if size == 0 || size % BLOCK_SIZE as u64 != 0 {
                return Err(invalid(format!(
                    "directory nid {nid}: size {size} is not a positive multiple of {BLOCK_SIZE}"
                )));
            }
            let blocks = size / BLOCK_SIZE as u64;
            let range = validate_data_range(sb, nid, i_u, blocks, "directory")?;
            data_blocks = range;
        }
        ErofsFileType::Regular => {
            if size == 0 {
                validate_data_range(sb, nid, i_u, 0, "file")?;
                content_hash = Some(hash_section(&[]));
            } else {
                let blocks = size.div_ceil(BLOCK_SIZE as u64);
                let range = validate_data_range(sb, nid, i_u, blocks, "file")?;
                let (data, _) = payload_slice(image, nid, i_u, blocks, size, "file")?;
                content_hash = Some(hash_section(data));
                data_blocks = range;
            }
        }
        ErofsFileType::Symlink => {
            if size == 0 {
                validate_data_range(sb, nid, i_u, 0, "symlink")?;
                symlink_target = Some(Vec::new());
            } else {
                let blocks = size.div_ceil(BLOCK_SIZE as u64);
                let range = validate_data_range(sb, nid, i_u, blocks, "symlink")?;
                let (data, _) = payload_slice(image, nid, i_u, blocks, size, "symlink")?;
                symlink_target = Some(data.to_vec());
                data_blocks = range;
            }
        }
        ErofsFileType::CharDevice | ErofsFileType::BlockDevice => {
            if size != 0 {
                return Err(invalid(format!(
                    "device nid {nid}: size {size} must be zero"
                )));
            }
            device = Some(i_u);
        }
        ErofsFileType::Fifo | ErofsFileType::Socket => {
            if size != 0 {
                return Err(invalid(format!(
                    "{} nid {nid}: size {size} must be zero",
                    file_type.name()
                )));
            }
            if i_u != 0 {
                return Err(invalid(format!(
                    "{} nid {nid}: block address {i_u} must be zero",
                    file_type.name()
                )));
            }
        }
    }

    Ok(ParsedInode {
        file_type,
        mode,
        uid,
        gid,
        mtime_secs,
        mtime_nsec,
        nlink,
        size,
        serial,
        content_hash,
        symlink_target,
        device,
        data_blocks,
    })
}

/// Validate the data block range `[i_u, i_u + blocks)` of one inode.
///
/// `blocks` is already derived from `size` by the caller (`ceil(size / 4096)`
/// for files and symlinks, `size / 4096` for directories). Returns `None`
/// for zero-block inodes (the block address must then be zero).
fn validate_data_range(
    sb: &Superblock,
    nid: u64,
    i_u: u32,
    blocks: u64,
    what: &str,
) -> Result<Option<(u32, u32)>, ErofsError> {
    if blocks == 0 {
        if i_u != 0 {
            return Err(invalid(format!(
                "{what} nid {nid}: zero-size inode has non-zero block address {i_u}"
            )));
        }
        return Ok(None);
    }
    let start = u64::from(i_u);
    if start == 0 {
        return Err(invalid(format!(
            "{what} nid {nid}: data must not start at block 0 (the superblock block)"
        )));
    }
    let end = start
        .checked_add(blocks)
        .ok_or_else(|| invalid(format!("{what} nid {nid}: data block range overflows")))?;
    if end > u64::from(sb.blocks) {
        return Err(invalid(format!(
            "{what} nid {nid}: data blocks [{start}, {end}) exceed the image's {} blocks",
            sb.blocks
        )));
    }
    if start < sb.meta_end_block && end > u64::from(sb.meta_blkaddr) {
        return Err(invalid(format!(
            "{what} nid {nid}: data blocks [{start}, {end}) overlap the metadata zone"
        )));
    }
    let blocks_u32 = u32::try_from(blocks).map_err(|_| {
        invalid(format!(
            "{what} nid {nid}: block count {blocks} exceeds u32"
        ))
    })?;
    Ok(Some((i_u, blocks_u32)))
}

/// Return the `size`-byte payload at `[i_u, i_u + blocks)` and verify its
/// block-boundary padding is zero, matching the writer's zero fill.
fn payload_slice<'a>(
    image: &'a [u8],
    nid: u64,
    i_u: u32,
    blocks: u64,
    size: u64,
    what: &str,
) -> Result<(&'a [u8], &'a [u8]), ErofsError> {
    let byte_start = u64::from(i_u) * BLOCK_SIZE as u64;
    let byte_end = byte_start
        .checked_add(blocks * BLOCK_SIZE as u64)
        .ok_or_else(|| invalid(format!("{what} nid {nid}: byte range overflows")))?;
    let start = usize::try_from(byte_start)
        .map_err(|_| invalid(format!("{what} nid {nid}: byte offset exceeds usize")))?;
    let end = usize::try_from(byte_end)
        .map_err(|_| invalid(format!("{what} nid {nid}: byte offset exceeds usize")))?;
    let padded = &image[start..end];
    let payload_len = usize::try_from(size)
        .map_err(|_| invalid(format!("{what} nid {nid}: size exceeds usize")))?;
    let (data, pad) = padded.split_at(payload_len);
    if pad.iter().any(|&b| b != 0) {
        return Err(invalid(format!(
            "{what} nid {nid}: non-zero padding after the {size}-byte payload"
        )));
    }
    Ok((data, pad))
}

fn parse_directory(
    image: &[u8],
    nid: u64,
    inode: &ParsedInode,
    parent_nid: u64,
) -> Result<Vec<DirChild>, ErofsError> {
    let (start_block, _count) = inode
        .data_blocks
        .ok_or_else(|| invalid(format!("directory nid {nid}: no data blocks recorded")))?;
    let block_total = usize::try_from(inode.size / BLOCK_SIZE as u64)
        .map_err(|_| invalid(format!("directory nid {nid}: block count exceeds usize")))?;
    let dir_start = usize::try_from(u64::from(start_block) * BLOCK_SIZE as u64)
        .map_err(|_| invalid(format!("directory nid {nid}: byte offset exceeds usize")))?;
    let dir_end = dir_start
        .checked_add(block_total * BLOCK_SIZE)
        .ok_or_else(|| invalid(format!("directory nid {nid}: byte range overflows")))?;
    let data = &image[dir_start..dir_end];

    let mut children = Vec::new();
    let mut prev_name: Option<Vec<u8>> = None;
    let mut dot: Option<u64> = None;
    let mut dotdot: Option<u64> = None;

    for blk in 0..block_total {
        let block = &data[blk * BLOCK_SIZE..(blk + 1) * BLOCK_SIZE];
        let first_nameoff = usize::from(read_u16(block, 8));
        if first_nameoff < 12 || first_nameoff > BLOCK_SIZE || first_nameoff % 12 != 0 {
            return Err(invalid(format!(
                "directory nid {nid} block {blk}: invalid first nameoff {first_nameoff}"
            )));
        }
        let count = first_nameoff / 12;
        if count == 0 {
            return Err(invalid(format!(
                "directory nid {nid} block {blk}: empty directory block"
            )));
        }
        let mut nameoffs = Vec::with_capacity(count);
        for i in 0..count {
            let rec = &block[i * 12..i * 12 + 12];
            if rec[11] != 0 {
                return Err(invalid(format!(
                    "directory nid {nid} block {blk}: non-zero reserved dirent byte"
                )));
            }
            nameoffs.push(usize::from(read_u16(rec, 8)));
        }
        for i in 0..count {
            let off = nameoffs[i];
            if off >= BLOCK_SIZE {
                return Err(invalid(format!(
                    "directory nid {nid} block {blk}: nameoff {off} is out of range"
                )));
            }
            if i == 0 {
                if off != first_nameoff {
                    return Err(invalid(format!(
                        "directory nid {nid} block {blk}: first entry nameoff {off} disagrees with entry count"
                    )));
                }
            } else if off <= nameoffs[i - 1] {
                return Err(invalid(format!(
                    "directory nid {nid} block {blk}: nameoff {off} is not strictly increasing"
                )));
            }
        }
        for i in 0..count {
            let rec = &block[i * 12..i * 12 + 12];
            let child_nid = read_u64(rec, 0);
            let ft_byte = rec[10];
            let start_off = nameoffs[i];
            let end_off = if i + 1 < count {
                nameoffs[i + 1]
            } else {
                match block[start_off..].iter().position(|&b| b == 0) {
                    Some(pos) => start_off + pos,
                    None => {
                        return Err(invalid(format!(
                            "directory nid {nid} block {blk}: last entry name is not NUL-terminated before the block end"
                        )));
                    }
                }
            };
            if end_off <= start_off {
                return Err(invalid(format!(
                    "directory nid {nid} block {blk}: empty entry name"
                )));
            }
            if i + 1 == count && block[end_off..].iter().any(|&b| b != 0) {
                return Err(invalid(format!(
                    "directory nid {nid} block {blk}: non-zero bytes after the last entry name"
                )));
            }
            let name_bytes = &block[start_off..end_off];
            if name_bytes.contains(&0) {
                return Err(invalid(format!(
                    "directory nid {nid} block {blk}: entry name contains a NUL byte"
                )));
            }
            if let Some(prev) = &prev_name {
                if name_bytes <= prev.as_slice() {
                    return Err(invalid(format!(
                        "directory nid {nid}: entries are not in strictly ascending name order ({:?} after {:?})",
                        String::from_utf8_lossy(name_bytes),
                        String::from_utf8_lossy(prev)
                    )));
                }
            }
            prev_name = Some(name_bytes.to_vec());
            let name = std::str::from_utf8(name_bytes).map_err(|_| {
                invalid(format!(
                    "directory nid {nid}: entry name ({} bytes) is not valid UTF-8",
                    name_bytes.len()
                ))
            })?;
            let child_type = ErofsFileType::from_dirent_type(ft_byte).ok_or_else(|| {
                invalid(format!(
                    "directory nid {nid}: entry {name:?} has unknown file_type {ft_byte}"
                ))
            })?;
            if name == "." {
                if child_type != ErofsFileType::Directory {
                    return Err(invalid(format!(
                        "directory nid {nid}: '.' entry is not typed as a directory"
                    )));
                }
                if dot.replace(child_nid).is_some() {
                    return Err(invalid(format!("directory nid {nid}: duplicate '.' entry")));
                }
            } else if name == ".." {
                if child_type != ErofsFileType::Directory {
                    return Err(invalid(format!(
                        "directory nid {nid}: '..' entry is not typed as a directory"
                    )));
                }
                if dotdot.replace(child_nid).is_some() {
                    return Err(invalid(format!(
                        "directory nid {nid}: duplicate '..' entry"
                    )));
                }
            } else {
                if name.contains('/') {
                    return Err(invalid(format!(
                        "directory nid {nid}: entry name contains a '/' separator"
                    )));
                }
                children.push(DirChild {
                    name: name.to_owned(),
                    nid: child_nid,
                    file_type: child_type,
                });
            }
        }
    }

    let dot = dot.ok_or_else(|| invalid(format!("directory nid {nid}: missing '.' entry")))?;
    if dot != nid {
        return Err(invalid(format!(
            "directory nid {nid}: '.' entry points to nid {dot}"
        )));
    }
    let dotdot =
        dotdot.ok_or_else(|| invalid(format!("directory nid {nid}: missing '..' entry")))?;
    if dotdot != parent_nid {
        return Err(invalid(format!(
            "directory nid {nid}: '..' entry points to nid {dotdot}, expected parent nid {parent_nid}"
        )));
    }
    Ok(children)
}

fn entry_from(path: String, nid: u64, parsed: &ParsedInode) -> ErofsEntry {
    ErofsEntry {
        path,
        nid,
        file_type: parsed.file_type,
        mode: parsed.mode,
        uid: parsed.uid,
        gid: parsed.gid,
        mtime_secs: parsed.mtime_secs,
        mtime_nsec: parsed.mtime_nsec,
        nlink: parsed.nlink,
        size: parsed.size,
        content_hash: parsed.content_hash,
        symlink_target: parsed.symlink_target.clone(),
        device: parsed.device,
    }
}

struct ExpectedEntry {
    path: String,
    inode_number: u64,
    file_type: ErofsFileType,
    mode: u16,
    uid: u32,
    gid: u32,
    mtime_secs: u64,
    mtime_nsec: u32,
    nlink: u32,
    size: Option<u64>,
    content_hash: Option<[u8; 32]>,
    symlink_target: Option<Vec<u8>>,
    device: Option<u32>,
}

struct ExpectedCollector<'a, S: SlabSource + ?Sized> {
    store: Option<&'a S>,
    entries: Vec<ExpectedEntry>,
}

impl<S: SlabSource + ?Sized> ExpectedCollector<'_, S> {
    fn push(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        file_type: ErofsFileType,
        size: Option<u64>,
        content_hash: Option<[u8; 32]>,
        symlink_target: Option<Vec<u8>>,
        device: Option<u32>,
    ) -> Result<(), CoreError> {
        let path = relative_path_string(abs_path)?;
        self.entries.push(ExpectedEntry {
            path,
            inode_number: inode.number,
            file_type,
            mode: (inode.mode & 0xFFFF) as u16,
            uid: inode.uid,
            gid: inode.gid,
            mtime_secs: inode.mtime_ns / 1_000_000_000,
            mtime_nsec: (inode.mtime_ns % 1_000_000_000) as u32,
            nlink: inode.nlink.max(1),
            size,
            content_hash,
            symlink_target,
            device,
        });
        Ok(())
    }
}

impl<S: SlabSource + ?Sized> LiveTreeSink for ExpectedCollector<'_, S> {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_directory_inode(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.push(
            abs_path,
            inode,
            ErofsFileType::Directory,
            None,
            None,
            None,
            None,
        )
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let data = file_plaintext(inode, self.store)?;
        let size = u64::try_from(data.len()).map_err(|_| CoreError::Corrupt {
            reason: "erofs verifier: file size exceeds u64".into(),
        })?;
        let hash = hash_section(&data);
        self.push(
            abs_path,
            inode,
            ErofsFileType::Regular,
            Some(size),
            Some(hash),
            None,
            None,
        )
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_symlink_inode(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        target: &str,
    ) -> Result<(), CoreError> {
        let bytes = target.as_bytes().to_vec();
        let size = u64::try_from(bytes.len()).map_err(|_| CoreError::Corrupt {
            reason: "erofs verifier: symlink target exceeds u64".into(),
        })?;
        self.push(
            abs_path,
            inode,
            ErofsFileType::Symlink,
            Some(size),
            None,
            Some(bytes),
            None,
        )
    }

    fn on_other(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let (file_type, device) = match &inode.content_handle {
            ContentHandle::Device(dev) => match inode.mode & S_IFMT {
                S_IFCHR => (ErofsFileType::CharDevice, Some(encode_dev(*dev))),
                S_IFBLK => (ErofsFileType::BlockDevice, Some(encode_dev(*dev))),
                other => {
                    let reason = format!(
                        "erofs verifier: device inode {abs_path:?} has non-device mode 0x{other:x}"
                    );
                    return Err(CoreError::Corrupt { reason });
                }
            },
            ContentHandle::Pipe(_) => match inode.mode & S_IFMT {
                S_IFSOCK => (ErofsFileType::Socket, None),
                _ => (ErofsFileType::Fifo, None),
            },
            other => {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "erofs verifier: inode {abs_path:?} has unexpected content handle {other:?}"
                    ),
                })
            }
        };
        self.push(abs_path, inode, file_type, Some(0), None, None, device)
    }
}

fn relative_path_string(abs_path: &Path) -> Result<String, CoreError> {
    let mut out = String::new();
    for component in abs_path.components() {
        let part = component
            .as_os_str()
            .to_str()
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("erofs verifier: non-UTF-8 path component {abs_path:?}"),
            })?;
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(part);
    }
    Ok(out)
}

fn mismatch(
    path: &str,
    what: &str,
    expected: impl std::fmt::Display,
    found: impl std::fmt::Display,
) -> ErofsError {
    invalid(format!(
        "entry {path:?}: {what} mismatch (source {expected}, image {found})"
    ))
}

fn compare_entry(path: &str, want: &ExpectedEntry, got: &ErofsEntry) -> Result<(), ErofsError> {
    if got.file_type != want.file_type {
        return Err(mismatch(
            path,
            "file type",
            want.file_type.name(),
            got.file_type.name(),
        ));
    }
    if got.mode != want.mode {
        return Err(mismatch(
            path,
            "mode",
            format!("0x{:04X}", want.mode),
            format!("0x{:04X}", got.mode),
        ));
    }
    if got.uid != want.uid {
        return Err(mismatch(path, "uid", want.uid, got.uid));
    }
    if got.gid != want.gid {
        return Err(mismatch(path, "gid", want.gid, got.gid));
    }
    if got.mtime_secs != want.mtime_secs || got.mtime_nsec != want.mtime_nsec {
        return Err(mismatch(
            path,
            "mtime",
            format!("{}.{:09}", want.mtime_secs, want.mtime_nsec),
            format!("{}.{:09}", got.mtime_secs, got.mtime_nsec),
        ));
    }
    if got.nlink != want.nlink {
        return Err(mismatch(path, "nlink", want.nlink, got.nlink));
    }
    if let Some(size) = want.size {
        if got.size != size {
            return Err(mismatch(path, "size", size, got.size));
        }
    }
    match (&want.content_hash, &got.content_hash) {
        (Some(want_hash), Some(got_hash)) if want_hash == got_hash => {}
        (Some(want_hash), Some(got_hash)) => {
            return Err(mismatch(
                path,
                "content hash (BLAKE3)",
                hex(want_hash),
                hex(got_hash),
            ));
        }
        (Some(_), None) => {
            return Err(mismatch(path, "content hash", "present", "absent"));
        }
        (None, Some(_)) => {
            return Err(mismatch(path, "content hash", "absent", "present"));
        }
        (None, None) => {}
    }
    if want.symlink_target != got.symlink_target {
        let show = |t: &Option<Vec<u8>>| match t {
            Some(bytes) => format!("{:?}", String::from_utf8_lossy(bytes)),
            None => "<none>".to_owned(),
        };
        return Err(mismatch(
            path,
            "symlink target",
            show(&want.symlink_target),
            show(&got.symlink_target),
        ));
    }
    if want.device != got.device {
        return Err(mismatch(
            path,
            "device",
            format!("{:?}", want.device),
            format!("{:?}", got.device),
        ));
    }
    Ok(())
}
