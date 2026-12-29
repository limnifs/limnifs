//! Clean-room pure-Rust EROFS image writer and reader/verifier — plain
//! (uncompressed) profile.
//!
//! Implements the EROFS core on-disk format from the published
//! specification (erofs/docs → ondisk/core_ondisk.md):
//!
//! - a 128-byte superblock at byte offset 1024 (block size 4096,
//!   `blkszbits = 12`), CRC32-C checksummed;
//! - 64-byte extended inodes addressed by NID:
//!   `inode_offset = meta_blkaddr * block_size + 32 * nid`, laid out in
//!   the metadata zone starting at block 1, each 32-byte-slot aligned
//!   and never block-crossing;
//! - `EROFS_INODE_FLAT_PLAIN` data layout: file / directory content in
//!   consecutive blocks from `i_u.startblk`;
//! - directory blocks: 12-byte `erofs_dirent` records followed by the
//!   names, all entries (including `.` and `..`) in strict
//!   lexicographic byte order.
//!
//! The writer is deterministic: the same metadata blob + content
//! store always produces byte-identical output (fixed epoch/uuid,
//! node order = walk order, children sorted by name bytes).
//!
//! Scope: plain profile only — no compression, no xattrs, no inline
//! data, no 48-bit layout. Images are static (not incremental).
//!
//! [`read_erofs`] parses and structurally validates an image without
//! mounting; [`verify_erofs`] checks it against the source metadata blob
//! and store. Stability guarantees and limits are documented in
//! `docs/erofs.md`.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};

mod verify;
pub use verify::{read_erofs, verify_erofs, ErofsEntry, ErofsFileType, ErofsListing};

use limnifs_core::inode::{
    ContentHandle, Inode, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
use limnifs_core::live_tree::{file_plaintext, walk_live_tree, LiveTreeSink};
use limnifs_core::slab_source::SlabSource;
use limnifs_core::{CoreError, MetadataBlob};

/// EROFS block size (2^BLOCK_BITS) — the on-disk block unit.
const BLOCK_SIZE: usize = 4096;
const BLOCK_BITS: u8 = 12;
/// Absolute offset of the superblock inside block 0.
const SUPERBLOCK_OFFSET: usize = 1024;
const SUPERBLOCK_LEN: usize = 128;
/// EROFS superblock magic, little-endian.
const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
const FEATURE_COMPAT_SB_CHKSUM: u32 = 0x0000_0001;
const FEATURE_COMPAT_MTIME: u32 = 0x0000_0002;
/// CRC32-C seed the kernel uses for the superblock checksum
/// (`erofs_superblock_csum_verify`: seed 0x5045B54A over the
/// superblock bytes from offset 8 to the end of block 0).
const SB_CHKSUM_SEED: u32 = 0x5045_B54A;
/// Metadata zone starts at block 1 (`inode_offset = meta_blkaddr *
/// block_size + 32 * nid`).
const META_BLKADDR: u32 = 1;
const INODE_EXTENDED_LEN: usize = 64;

// `i_format`: bit0 = inode version (1 = extended), bits 1–3 = data layout.
const IFORMAT_EXTENDED: u16 = 0x0001;
const IFORMAT_FLAT_PLAIN: u16 = 0;

// `erofs_dirent.file_type`
const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const FT_CHRDEV: u8 = 3;
const FT_BLKDEV: u8 = 4;
const FT_FIFO: u8 = 5;
const FT_SOCK: u8 = 6;
const FT_SYMLINK: u8 = 7;

/// Error during EROFS image export.
#[derive(Debug)]
pub enum ErofsError {
    /// A `limnifs-core` error (tree walk, content decode).
    Core(CoreError),
    /// An I/O error writing the output image.
    Io(std::io::Error),
    /// The tree cannot be represented in the EROFS core format, or an
    /// image handed to [`read_erofs`] / [`verify_erofs`] is malformed or
    /// does not match its source tree.
    Invalid(String),
}

impl std::fmt::Display for ErofsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(e) => write!(f, "erofs: {e}"),
            Self::Io(e) => write!(f, "erofs: I/O error: {e}"),
            Self::Invalid(reason) => write!(f, "erofs: {reason}"),
        }
    }
}

impl std::error::Error for ErofsError {}

impl From<CoreError> for ErofsError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<std::io::Error> for ErofsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Summary of a written EROFS image.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErofsStats {
    /// Number of inodes written.
    pub inodes: u64,
    /// Total blocks (image size = `blocks * 4096` bytes).
    pub blocks: u32,
    /// Image size in bytes.
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NodeKind {
    Dir,
    File,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

struct Node {
    inode: Inode,
    kind: NodeKind,
    /// Parent node index (directories only).
    parent: Option<usize>,
    /// Directory children: (name, node index).
    children: Vec<(String, usize)>,
    /// Assigned NID (32-byte slot index from `meta_blkaddr`).
    nid: u64,
    /// Byte size of the inode's data (dir bytes / file length / target).
    size: u64,
    /// First data block (0 when the node has no data blocks).
    start_block: u32,
    blocks: u32,
    /// Packed directory blocks (directories only).
    dir_data: Vec<u8>,
}

impl Node {
    fn new(inode: Inode, kind: NodeKind) -> Self {
        Self {
            inode,
            kind,
            parent: None,
            children: Vec::new(),
            nid: 0,
            size: 0,
            start_block: 0,
            blocks: 0,
            dir_data: Vec::new(),
        }
    }
}

fn dirent_type(kind: NodeKind) -> u8 {
    match kind {
        NodeKind::Dir => FT_DIR,
        NodeKind::File => FT_REG_FILE,
        NodeKind::Symlink => FT_SYMLINK,
        NodeKind::CharDevice => FT_CHRDEV,
        NodeKind::BlockDevice => FT_BLKDEV,
        NodeKind::Fifo => FT_FIFO,
        NodeKind::Socket => FT_SOCK,
    }
}

#[derive(Default)]
struct Collector {
    nodes: Vec<Node>,
    by_inode_number: HashMap<u64, usize>,
    dir_paths: HashMap<PathBuf, usize>,
    root: Option<usize>,
}

impl Collector {
    fn parent_entry(&self, abs_path: &Path) -> Result<(usize, String), CoreError> {
        let parent_path = abs_path.parent().unwrap_or_else(|| Path::new(""));
        let name = abs_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("erofs writer: non-UTF-8 path component {abs_path:?}"),
            })?;
        let parent_idx = *self
            .dir_paths
            .get(parent_path)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("erofs writer: parent directory of {abs_path:?} missing"),
            })?;
        Ok((parent_idx, name.to_owned()))
    }

    fn link_child(&mut self, abs_path: &Path, child: usize) -> Result<(), CoreError> {
        let (parent_idx, name) = self.parent_entry(abs_path)?;
        self.nodes[parent_idx].children.push((name, child));
        Ok(())
    }

    fn add_leaf(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        kind: NodeKind,
    ) -> Result<(), CoreError> {
        if let Some(&idx) = self.by_inode_number.get(&inode.number) {
            // Hard link: another directory entry for the same inode.
            return self.link_child(abs_path, idx);
        }
        let idx = self.nodes.len();
        self.nodes.push(Node::new(inode.clone(), kind));
        self.by_inode_number.insert(inode.number, idx);
        self.link_child(abs_path, idx)
    }
}

impl LiveTreeSink for Collector {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        // Superseded by on_directory_inode, which the walker calls.
        Ok(())
    }

    fn on_directory_inode(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let idx = self.nodes.len();
        self.nodes.push(Node::new(inode.clone(), NodeKind::Dir));
        self.by_inode_number.insert(inode.number, idx);
        self.dir_paths.insert(abs_path.to_path_buf(), idx);
        if abs_path.as_os_str().is_empty() {
            self.root = Some(idx);
        } else {
            let (parent_idx, name) = self.parent_entry(abs_path)?;
            self.nodes[parent_idx].children.push((name, idx));
            self.nodes[idx].parent = Some(parent_idx);
        }
        Ok(())
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.add_leaf(abs_path, inode, NodeKind::File)
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        // Superseded by on_symlink_inode.
        Ok(())
    }

    fn on_symlink_inode(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        _target: &str,
    ) -> Result<(), CoreError> {
        self.add_leaf(abs_path, inode, NodeKind::Symlink)
    }

    fn on_other(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let kind = match &inode.content_handle {
            ContentHandle::Device(_) => match inode.mode & S_IFMT {
                S_IFCHR => NodeKind::CharDevice,
                S_IFBLK => NodeKind::BlockDevice,
                other => {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "erofs writer: device inode {:?} with non-device mode 0x{other:x}",
                            abs_path
                        ),
                    })
                }
            },
            ContentHandle::Pipe(_) => match inode.mode & S_IFMT {
                S_IFSOCK => NodeKind::Socket,
                _ => NodeKind::Fifo,
            },
            other => {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "erofs writer: inode {:?} has unexpected content handle {other:?}",
                        abs_path
                    ),
                })
            }
        };
        self.add_leaf(abs_path, inode, kind)
    }
}

/// CRC32-C (Castagnoli, reflected 0x82F63B78) in the raw
/// seed-in/result-out form the kernel's `crc32c(seed, data, len)` uses
/// (no final inversion).
fn crc32c(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Linux `new_encode_dev` from a glibc-encoded Unix `dev_t`.
fn encode_dev(dev: u64) -> u32 {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    let enc = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    u32::try_from(enc & u64::from(u32::MAX)).expect("masked to 32 bits")
}

/// Pack sorted directory entries into EROFS directory blocks.
///
/// Entry format: 12-byte `erofs_dirent` records (nid u64, nameoff u16,
/// file_type u8, reserved u8) followed by the names. `nameoff` is the
/// byte offset of the name from the start of the block; the first
/// entry's `nameoff` equals `12 * entry_count`.
fn pack_dir_entries(entries: &[(Vec<u8>, u64, u8)]) -> Result<Vec<u8>, ErofsError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < entries.len() {
        let mut k = 0usize;
        let mut names_len = 0usize;
        while i + k < entries.len() {
            let name_len = entries[i + k].0.len();
            if (k + 1) * 12 + names_len + name_len > BLOCK_SIZE {
                break;
            }
            names_len += name_len;
            k += 1;
        }
        if k == 0 {
            return Err(ErofsError::Invalid(format!(
                "directory entry name too long ({} bytes) for a {BLOCK_SIZE}-byte block",
                entries[i].0.len()
            )));
        }
        let block_start = out.len();
        let mut nameoff = k * 12;
        for (name, nid, ft) in &entries[i..i + k] {
            out.extend_from_slice(&nid.to_le_bytes());
            let noff = u16::try_from(nameoff).expect("nameoff < block size");
            out.extend_from_slice(&noff.to_le_bytes());
            out.push(*ft);
            out.push(0);
            nameoff += name.len();
        }
        for (name, _, _) in &entries[i..i + k] {
            out.extend_from_slice(name);
        }
        out.resize(block_start + BLOCK_SIZE, 0);
        i += k;
    }
    Ok(out)
}

/// Build the directory data blocks for `nodes[dir_idx]`.
fn build_dir_data(nodes: &[Node], dir_idx: usize, root_idx: usize) -> Result<Vec<u8>, ErofsError> {
    let dir = &nodes[dir_idx];
    let parent_nid = if dir_idx == root_idx {
        dir.nid
    } else {
        dir.parent.map_or(dir.nid, |p| nodes[p].nid)
    };
    let mut entries: Vec<(Vec<u8>, u64, u8)> = Vec::with_capacity(dir.children.len() + 2);
    entries.push((b".".to_vec(), dir.nid, FT_DIR));
    entries.push((b"..".to_vec(), parent_nid, FT_DIR));
    for (name, child) in &dir.children {
        let child_node = &nodes[*child];
        entries.push((
            name.clone().into_bytes(),
            child_node.nid,
            dirent_type(child_node.kind),
        ));
    }
    // Strict lexicographic (byte-value ascending) order — includes `.`
    // and `..`.
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    pack_dir_entries(&entries)
}

/// Serialize one 64-byte extended inode.
fn encode_inode(node: &Node, seq: u32) -> [u8; INODE_EXTENDED_LEN] {
    let mut b = [0u8; INODE_EXTENDED_LEN];
    let i_format = IFORMAT_EXTENDED | (IFORMAT_FLAT_PLAIN << 1);
    b[0..2].copy_from_slice(&i_format.to_le_bytes());
    let mode = u16::try_from(node.inode.mode & 0xFFFF).expect("mode masked to 16 bits");
    b[4..6].copy_from_slice(&mode.to_le_bytes());
    b[8..16].copy_from_slice(&node.size.to_le_bytes());
    let i_u: u32 = match node.kind {
        NodeKind::CharDevice | NodeKind::BlockDevice => match &node.inode.content_handle {
            ContentHandle::Device(dev) => encode_dev(*dev),
            _ => 0,
        },
        _ => node.start_block,
    };
    b[16..20].copy_from_slice(&i_u.to_le_bytes());
    b[20..24].copy_from_slice(&seq.to_le_bytes());
    b[24..28].copy_from_slice(&node.inode.uid.to_le_bytes());
    b[28..32].copy_from_slice(&node.inode.gid.to_le_bytes());
    let secs = node.inode.mtime_ns / 1_000_000_000;
    let nsec = u32::try_from(node.inode.mtime_ns % 1_000_000_000).expect("nsec < 1e9");
    b[32..40].copy_from_slice(&secs.to_le_bytes());
    b[40..44].copy_from_slice(&nsec.to_le_bytes());
    b[44..48].copy_from_slice(&node.inode.nlink.max(1).to_le_bytes());
    b
}

/// Build the 128-byte superblock (checksum field left zero).
fn encode_superblock(root_nid: u16, inos: u64, blocks: u32) -> [u8; SUPERBLOCK_LEN] {
    let mut sb = [0u8; SUPERBLOCK_LEN];
    sb[0x00..0x04].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
    sb[0x08..0x0C]
        .copy_from_slice(&(FEATURE_COMPAT_SB_CHKSUM | FEATURE_COMPAT_MTIME).to_le_bytes());
    sb[0x0C] = BLOCK_BITS;
    sb[0x0D] = 0; // sb_extslots
    sb[0x0E..0x10].copy_from_slice(&root_nid.to_le_bytes());
    sb[0x10..0x18].copy_from_slice(&inos.to_le_bytes());
    // 0x18 epoch = 0 (deterministic), 0x20 fixed_nsec = 0.
    sb[0x24..0x28].copy_from_slice(&blocks.to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&META_BLKADDR.to_le_bytes());
    // xattr_blkaddr (0x2C), uuid (0x30), volume_name (0x40),
    // feature_incompat (0x50), is_compressed (0x54), dirblkbits (0x5A)
    // all stay zero.
    sb
}

fn write_zeros(out: &mut dyn Write, mut n: usize) -> std::io::Result<()> {
    const ZEROS: [u8; 4096] = [0u8; 4096];
    while n > 0 {
        let chunk = n.min(ZEROS.len());
        out.write_all(&ZEROS[..chunk])?;
        n -= chunk;
    }
    Ok(())
}

/// Write an EROFS filesystem image (plain profile) for the image
/// described by `blob` + `store` to `out`.
///
/// # Errors
///
/// Returns [`ErofsError::Core`] if the tree walk or content decode
/// fails, [`ErofsError::Io`] on output write errors, and
/// [`ErofsError::Invalid`] when the tree cannot be represented (an
/// over-long directory entry name, a size overflow).
pub fn write_erofs<S: SlabSource + ?Sized>(
    blob: &MetadataBlob,
    root_inode_number: u64,
    store: Option<&S>,
    out: &mut dyn Write,
) -> Result<ErofsStats, ErofsError> {
    let mut collector = Collector::default();
    walk_live_tree(blob, root_inode_number, &mut collector)?;
    let root_idx = collector
        .root
        .ok_or_else(|| ErofsError::Invalid("root directory was not visited".into()))?;
    let mut nodes = collector.nodes;

    // EROFS requires children lexicographically ordered by name bytes.
    for node in &mut nodes {
        node.children
            .sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    }

    // NID assignment: extended inodes (64 bytes = two 32-byte slots),
    // laid out sequentially from `meta_blkaddr` block 1. The first
    // 64-byte slot pair is left unused so the root NID is never 0.
    for (i, node) in nodes.iter_mut().enumerate() {
        node.nid = 2 * (u64::try_from(i).expect("node index fits u64") + 1);
    }

    // Directory contents (need NIDs).
    for i in 0..nodes.len() {
        if nodes[i].kind == NodeKind::Dir {
            nodes[i].dir_data = build_dir_data(&nodes, i, root_idx)?;
        }
    }

    // Sizes.
    for node in &mut nodes {
        node.size = match node.kind {
            NodeKind::Dir => u64::try_from(node.dir_data.len()).expect("dir size fits u64"),
            NodeKind::File => match &node.inode.content_handle {
                ContentHandle::InlineData(d) => u64::try_from(d.len()).expect("len fits u64"),
                ContentHandle::SliceMap(slices) => slices.last().map_or(0, |s| s.file_byte_end),
                _ => 0,
            },
            NodeKind::Symlink => match &node.inode.content_handle {
                ContentHandle::Symlink(target) => {
                    u64::try_from(target.len()).expect("len fits u64")
                }
                _ => 0,
            },
            _ => 0,
        };
    }

    // Block layout: block 0 = superblock block; block 1.. = metadata
    // zone (inode table); then each node's data blocks in node order.
    let meta_bytes = INODE_EXTENDED_LEN
        .checked_mul(nodes.len() + 1)
        .ok_or_else(|| ErofsError::Invalid("inode table size overflow".into()))?;
    let meta_blocks = meta_bytes.div_ceil(BLOCK_SIZE);
    let mut next_block = 1u32
        .checked_add(
            u32::try_from(meta_blocks).map_err(|_| {
                ErofsError::Invalid("inode table exceeds u32 block addressing".into())
            })?,
        )
        .ok_or_else(|| ErofsError::Invalid("block count overflow".into()))?;
    for node in &mut nodes {
        if node.size == 0 {
            node.blocks = 0;
            node.start_block = 0;
            continue;
        }
        let blocks = node
            .size
            .div_ceil(u64::try_from(BLOCK_SIZE).expect("block size"));
        node.blocks = u32::try_from(blocks)
            .map_err(|_| ErofsError::Invalid("node data exceeds u32 block count".into()))?;
        node.start_block = next_block;
        next_block = next_block
            .checked_add(node.blocks)
            .ok_or_else(|| ErofsError::Invalid("block count overflow".into()))?;
    }
    let total_blocks = next_block;

    // Block 0: superblock block (superblock at 1024, CRC32-C over the
    // block from the byte after its checksum field to the block end).
    let mut block0 = vec![0u8; BLOCK_SIZE];
    let root_nid = u16::try_from(nodes[root_idx].nid)
        .map_err(|_| ErofsError::Invalid("root NID does not fit rootnid_2b (u16)".into()))?;
    let inos = u64::try_from(nodes.len()).expect("inode count fits u64");
    let sb = encode_superblock(root_nid, inos, total_blocks);
    block0[SUPERBLOCK_OFFSET..SUPERBLOCK_OFFSET + SUPERBLOCK_LEN].copy_from_slice(&sb);
    let crc = crc32c(SB_CHKSUM_SEED, &block0[SUPERBLOCK_OFFSET + 8..]);
    block0[SUPERBLOCK_OFFSET + 4..SUPERBLOCK_OFFSET + 8].copy_from_slice(&crc.to_le_bytes());
    out.write_all(&block0)?;

    // Metadata zone: inode table.
    let mut meta = vec![0u8; meta_blocks * BLOCK_SIZE];
    for (i, node) in nodes.iter().enumerate() {
        let off = INODE_EXTENDED_LEN * (i + 1);
        let seq = u32::try_from(i + 1)
            .map_err(|_| ErofsError::Invalid("inode serial number exceeds u32".into()))?;
        let rec = encode_inode(node, seq);
        meta[off..off + INODE_EXTENDED_LEN].copy_from_slice(&rec);
    }
    out.write_all(&meta)?;

    // Data blocks, in the same order as `start_block` assignment.
    for node in &nodes {
        if node.blocks == 0 {
            continue;
        }
        match node.kind {
            NodeKind::Dir => out.write_all(&node.dir_data)?,
            NodeKind::File => {
                let data = file_plaintext(&node.inode, store)?;
                if u64::try_from(data.len()).expect("len fits u64") != node.size {
                    return Err(ErofsError::Invalid(format!(
                        "file inode {}: decoded {} bytes, expected {}",
                        node.inode.number,
                        data.len(),
                        node.size
                    )));
                }
                out.write_all(&data)?;
                let pad = node.blocks as usize * BLOCK_SIZE - data.len();
                write_zeros(out, pad)?;
            }
            NodeKind::Symlink => {
                let target = match &node.inode.content_handle {
                    ContentHandle::Symlink(t) => t.as_bytes(),
                    _ => {
                        return Err(ErofsError::Invalid(
                            "symlink node without a symlink content handle".into(),
                        ))
                    }
                };
                out.write_all(target)?;
                let pad = node.blocks as usize * BLOCK_SIZE - target.len();
                write_zeros(out, pad)?;
            }
            NodeKind::CharDevice | NodeKind::BlockDevice | NodeKind::Fifo | NodeKind::Socket => {}
        }
    }

    Ok(ErofsStats {
        inodes: inos,
        blocks: total_blocks,
        bytes: u64::from(total_blocks) * u64::try_from(BLOCK_SIZE).expect("block size"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::directory_node::{entry_type, DirEntry, DirectoryNode};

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

    fn file_inode(number: u64, data: &[u8]) -> Inode {
        Inode {
            number,
            mode: S_IFREG | 0o644,
            uid: 1000,
            gid: 1000,
            mtime_ns: 1_700_000_001_000_000_000,
            ctime_ns: 0,
            nlink: 1,
            atime_ns: None,
            xattrs: Vec::new(),
            content_handle: ContentHandle::InlineData(data.to_vec()),
        }
    }

    /// Root (1) with a.txt (2), sub/ (3) containing b.bin (5), link (4).
    fn sample_blob() -> MetadataBlob {
        let root_entries = vec![
            DirEntry {
                name: "a.txt".into(),
                inode_number: 2,
                entry_type: entry_type::FILE,
            },
            DirEntry {
                name: "sub".into(),
                inode_number: 3,
                entry_type: entry_type::DIRECTORY,
            },
            DirEntry {
                name: "zlink".into(),
                inode_number: 4,
                entry_type: entry_type::SYMLINK,
            },
        ];
        let sub_entries = vec![DirEntry {
            name: "b.bin".into(),
            inode_number: 5,
            entry_type: entry_type::FILE,
        }];
        let mut link = file_inode(4, b"");
        link.mode = S_IFLNK | 0o777;
        link.content_handle = ContentHandle::Symlink("a.txt".into());
        MetadataBlob {
            inodes: vec![
                dir_inode(1, &root_entries),
                file_inode(2, b"hello erofs\n"),
                dir_inode(3, &sub_entries),
                link,
                file_inode(5, &[7u8; 5000]),
            ],
            dir_nodes: vec![
                DirectoryNode {
                    version: 1,
                    entries: root_entries,
                },
                DirectoryNode {
                    version: 1,
                    entries: sub_entries,
                },
            ],
        }
    }

    fn export(blob: &MetadataBlob) -> Vec<u8> {
        let mut out = Vec::new();
        write_erofs::<dyn SlabSource>(blob, 1, None, &mut out).expect("export");
        out
    }

    fn le16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
    }
    fn le32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
    }
    fn le64(b: &[u8], off: usize) -> u64 {
        u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
    }

    #[test]
    fn superblock_and_layout_are_well_formed() {
        let blob = sample_blob();
        let img = export(&blob);
        assert_eq!(img.len() % BLOCK_SIZE, 0);
        assert_eq!(le32(&img, 1024), EROFS_MAGIC);
        assert_eq!(img[1024 + 12], BLOCK_BITS);
        let root_nid = le16(&img, 1024 + 0x0E);
        assert_eq!(root_nid, 2, "root nid is the first inode slot");
        assert_eq!(le64(&img, 1024 + 0x10), 5, "inos");
        assert_eq!(le32(&img, 1024 + 0x28), META_BLKADDR, "meta_blkaddr = 1");
        let blocks = le32(&img, 1024 + 0x24);
        assert_eq!(u64::from(blocks) * 4096, img.len() as u64);
        // Checksum verifies over superblock + the rest of block 0.
        let stored = le32(&img, 1024 + 4);
        let mut blk = img.clone();
        blk[1024 + 4..1024 + 8].fill(0);
        assert_eq!(crc32c(SB_CHKSUM_SEED, &blk[1024 + 8..BLOCK_SIZE]), stored);
        // Root inode at nid 2: extended, FLAT_PLAIN, mode has S_IFDIR.
        let root_off = META_BLKADDR as usize * BLOCK_SIZE + 2 * 32;
        assert_eq!(le16(&img, root_off), IFORMAT_EXTENDED);
        assert_eq!(
            le16(&img, root_off + 4) & 0xF000,
            u16::try_from(S_IFDIR).unwrap()
        );
    }

    #[test]
    fn directory_bytes_round_trip_names() {
        let blob = sample_blob();
        let img = export(&blob);
        let root_off = META_BLKADDR as usize * BLOCK_SIZE + 2 * 32;
        let root_start = le32(&img, root_off + 16) as usize * BLOCK_SIZE;
        let root_size = le64(&img, root_off + 8) as usize;
        assert!(root_size >= BLOCK_SIZE);
        let count = le16(&img, root_start + 8) as usize / 12;
        let mut names = Vec::new();
        for i in 0..count {
            let rec = root_start + i * 12;
            let nameoff = le16(&img, rec + 8) as usize;
            let next = if i + 1 < count {
                le16(&img, root_start + (i + 1) * 12 + 8) as usize
            } else {
                let block_end = root_start + BLOCK_SIZE;
                let mut end = root_start + nameoff;
                while end < block_end && img[end] != 0 {
                    end += 1;
                }
                end - root_start
            };
            names.push(
                String::from_utf8(img[root_start + nameoff..root_start + next].to_vec()).unwrap(),
            );
        }
        assert_eq!(names, vec![".", "..", "a.txt", "sub", "zlink"]);
    }

    #[test]
    fn deterministic_export() {
        let blob = sample_blob();
        assert_eq!(export(&blob), export(&blob));
    }

    #[test]
    fn large_file_is_block_padded() {
        let blob = sample_blob();
        let img = export(&blob);
        // Find b.bin's inode (number 5 -> check via sub dir is overkill):
        // locate the inode whose size is 5000.
        let meta_start = META_BLKADDR as usize * BLOCK_SIZE;
        let mut found = None;
        for i in 1..=5 {
            let off = meta_start + i * 64;
            if le64(&img, off + 8) == 5000 {
                found = Some(le32(&img, off + 16) as usize * BLOCK_SIZE);
            }
        }
        let start = found.expect("b.bin inode present");
        assert!(img[start..start + 5000].iter().all(|&b| b == 7));
        assert!(img[start + 5000..start + 8192].iter().all(|&b| b == 0));
    }

    #[test]
    fn fsck_erofs_accepts_exported_image_when_available() {
        let blob = sample_blob();
        let img = export(&blob);
        let path = std::env::temp_dir().join(format!(
            "limnifs-erofs-fsck-{}-{}.erofs",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, &img).expect("write temp image");
        match std::process::Command::new("fsck.erofs").arg(&path).output() {
            Ok(out) => {
                assert!(
                    out.status.success(),
                    "fsck.erofs rejected the image: {}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("fsck.erofs not installed; skipping conformance check");
            }
            Err(e) => panic!("failed to run fsck.erofs: {e}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    fn special_inode(number: u64, mode: u32, handle: ContentHandle) -> Inode {
        Inode {
            number,
            mode,
            uid: 0,
            gid: 0,
            mtime_ns: 1_700_000_002_000_000_000,
            ctime_ns: 0,
            nlink: 1,
            atime_ns: None,
            xattrs: Vec::new(),
            content_handle: handle,
        }
    }

    /// Nested tree covering every supported node kind: a hard-linked
    /// regular file, a multi-block file, a symlink, a subdirectory, and
    /// char/block device, FIFO and socket nodes.
    fn full_blob() -> MetadataBlob {
        let root_entries = vec![
            DirEntry {
                name: "a.txt".into(),
                inode_number: 2,
                entry_type: entry_type::FILE,
            },
            DirEntry {
                name: "chardev".into(),
                inode_number: 6,
                entry_type: entry_type::SPECIAL,
            },
            DirEntry {
                name: "fifo".into(),
                inode_number: 7,
                entry_type: entry_type::SPECIAL,
            },
            DirEntry {
                name: "sub".into(),
                inode_number: 3,
                entry_type: entry_type::DIRECTORY,
            },
            DirEntry {
                name: "zlink".into(),
                inode_number: 4,
                entry_type: entry_type::SYMLINK,
            },
        ];
        let sub_entries = vec![
            DirEntry {
                name: "alias.txt".into(),
                inode_number: 2,
                entry_type: entry_type::FILE,
            },
            DirEntry {
                name: "b.bin".into(),
                inode_number: 5,
                entry_type: entry_type::FILE,
            },
            DirEntry {
                name: "blockdev".into(),
                inode_number: 8,
                entry_type: entry_type::SPECIAL,
            },
            DirEntry {
                name: "socket".into(),
                inode_number: 9,
                entry_type: entry_type::SPECIAL,
            },
        ];
        let mut a = file_inode(2, b"hello erofs\n");
        a.nlink = 2;
        let mut link = file_inode(4, b"");
        link.mode = S_IFLNK | 0o777;
        link.content_handle = ContentHandle::Symlink("a.txt".into());
        MetadataBlob {
            inodes: vec![
                dir_inode(1, &root_entries),
                a,
                dir_inode(3, &sub_entries),
                link,
                file_inode(5, &[7u8; 5000]),
                special_inode(6, S_IFCHR | 0o600, ContentHandle::Device(0x0103)),
                special_inode(7, S_IFIFO | 0o644, ContentHandle::Pipe(0)),
                special_inode(8, S_IFBLK | 0o660, ContentHandle::Device(0x0801)),
                special_inode(9, S_IFSOCK | 0o755, ContentHandle::Pipe(0)),
            ],
            dir_nodes: vec![
                DirectoryNode {
                    version: 1,
                    entries: root_entries,
                },
                DirectoryNode {
                    version: 1,
                    entries: sub_entries,
                },
            ],
        }
    }

    fn assert_invalid(result: &Result<ErofsListing, ErofsError>, needle: &str) {
        match result {
            Err(ErofsError::Invalid(reason)) => {
                assert!(
                    reason.contains(needle),
                    "expected {needle:?} in error reason, got {reason:?}"
                );
            }
            other => panic!("expected ErofsError::Invalid containing {needle:?}, got {other:?}"),
        }
    }

    /// Locate the inode whose `i_size` is `size`; returns
    /// `(nid, byte offset of its first data block)`.
    fn locate_inode_by_size(img: &[u8], size: u64) -> (u64, usize) {
        let meta_start = META_BLKADDR as usize * BLOCK_SIZE;
        let inos = le64(img, SUPERBLOCK_OFFSET + 0x10);
        for i in 1..=inos {
            let nid = 2 * i;
            let off = meta_start + usize::try_from(nid * 32).expect("offset fits");
            if le64(img, off + 8) == size {
                let start_block = le32(img, off + 16) as usize;
                return (nid, start_block * BLOCK_SIZE);
            }
        }
        panic!("no inode with size {size}");
    }

    fn root_dir_data_offset(img: &[u8]) -> usize {
        let root_off = META_BLKADDR as usize * BLOCK_SIZE + 2 * 32;
        le32(img, root_off + 16) as usize * BLOCK_SIZE
    }

    #[test]
    fn read_erofs_lists_nested_tree_with_all_node_kinds() {
        let blob = full_blob();
        let img = export(&blob);
        let listing = read_erofs(&img).expect("image parses");
        assert_eq!(
            u64::from(listing.blocks) * 4096,
            img.len() as u64,
            "block count matches image size"
        );
        assert_eq!(listing.inodes, 9, "nine distinct inodes for ten paths");
        assert_eq!(listing.root_nid, 2);

        let paths: Vec<&str> = listing.entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "",
                "a.txt",
                "chardev",
                "fifo",
                "sub",
                "sub/alias.txt",
                "sub/b.bin",
                "sub/blockdev",
                "sub/socket",
                "zlink",
            ],
            "root first, then depth-first in sorted name order"
        );

        let get = |path: &str| -> &ErofsEntry {
            listing
                .entries
                .iter()
                .find(|e| e.path == path)
                .unwrap_or_else(|| panic!("entry {path:?}"))
        };

        let root = get("");
        assert_eq!(root.file_type, ErofsFileType::Directory);
        assert_eq!(root.nid, listing.root_nid);
        assert_eq!(root.mode, (S_IFDIR | 0o755) as u16);
        assert_eq!(root.nlink, 2);
        assert_eq!(root.mtime_secs, 1_700_000_000);
        assert_eq!(root.mtime_nsec, 0);
        assert!(root.content_hash.is_none());

        let a = get("a.txt");
        assert_eq!(a.file_type, ErofsFileType::Regular);
        assert_eq!(a.mode, (S_IFREG | 0o644) as u16);
        assert_eq!(a.uid, 1000);
        assert_eq!(a.gid, 1000);
        assert_eq!(a.nlink, 2);
        assert_eq!(a.size, 12);
        assert_eq!(a.mtime_secs, 1_700_000_001);
        assert_eq!(
            a.content_hash,
            Some(limnifs_core::hash_section(b"hello erofs\n"))
        );

        let alias = get("sub/alias.txt");
        assert_eq!(alias.file_type, ErofsFileType::Regular);
        assert_eq!(alias.nid, a.nid, "hard link shares one NID");
        assert_eq!(alias.content_hash, a.content_hash);

        let b = get("sub/b.bin");
        assert_eq!(b.file_type, ErofsFileType::Regular);
        assert_eq!(b.size, 5000);
        assert_eq!(
            b.content_hash,
            Some(limnifs_core::hash_section(&[7u8; 5000]))
        );
        assert_ne!(b.nid, a.nid);

        let zlink = get("zlink");
        assert_eq!(zlink.file_type, ErofsFileType::Symlink);
        assert_eq!(zlink.symlink_target.as_deref(), Some(&b"a.txt"[..]));
        assert_eq!(zlink.size, 5);
        assert_eq!(zlink.mode, (S_IFLNK | 0o777) as u16);

        let chardev = get("chardev");
        assert_eq!(chardev.file_type, ErofsFileType::CharDevice);
        assert_eq!(chardev.device, Some(0x0103));
        assert_eq!(chardev.size, 0);
        assert_eq!(chardev.mode, (S_IFCHR | 0o600) as u16);

        let blockdev = get("sub/blockdev");
        assert_eq!(blockdev.file_type, ErofsFileType::BlockDevice);
        assert_eq!(blockdev.device, Some(0x0801));

        let fifo = get("fifo");
        assert_eq!(fifo.file_type, ErofsFileType::Fifo);
        assert!(fifo.device.is_none());

        let socket = get("sub/socket");
        assert_eq!(socket.file_type, ErofsFileType::Socket);
        assert!(socket.device.is_none());

        let sub = get("sub");
        assert_eq!(sub.file_type, ErofsFileType::Directory);
        assert_ne!(sub.nid, root.nid);
    }

    #[test]
    fn verify_erofs_round_trips_written_image() {
        let blob = full_blob();
        let img = export(&blob);
        let listing = verify_erofs::<dyn SlabSource>(&img, &blob, 1, None)
            .expect("image matches the source tree");
        assert_eq!(listing, read_erofs(&img).expect("read"));

        // A different source tree (sample_blob has no hard links or
        // special files) is rejected.
        let other = export(&sample_blob());
        let result = verify_erofs::<dyn SlabSource>(&other, &blob, 1, None);
        assert_invalid(&result, "a.txt");
    }

    #[test]
    fn superblock_corruption_is_detected() {
        let blob = full_blob();
        let img = export(&blob);

        let mut bad = img.clone();
        bad[SUPERBLOCK_OFFSET] ^= 0xFF;
        assert_invalid(&read_erofs(&bad), "magic");

        // Any superblock field flip breaks the CRC32-C checksum.
        let mut bad = img.clone();
        bad[SUPERBLOCK_OFFSET + 0x24] ^= 0x01;
        assert_invalid(&read_erofs(&bad), "checksum");

        let mut bad = img.clone();
        bad[SUPERBLOCK_OFFSET + 4] ^= 0x01;
        assert_invalid(&read_erofs(&bad), "checksum");

        // The reserved head of block 0 must stay zero.
        let mut bad = img.clone();
        bad[0] = 1;
        assert_invalid(&read_erofs(&bad), "reserved head");

        // Truncation: image length no longer matches the declared blocks.
        let truncated = img[..img.len() - BLOCK_SIZE].to_vec();
        assert_invalid(&read_erofs(&truncated), "blocks");

        // A head too short for a block.
        assert_invalid(&read_erofs(&img[..16]), "smaller than one");
    }

    #[test]
    fn file_block_corruption_is_detected() {
        let blob = full_blob();
        let img = export(&blob);
        let (_nid, data_start) = locate_inode_by_size(&img, 5000);

        let mut bad = img.clone();
        bad[data_start + 100] ^= 0xFF;

        // EROFS has no per-file checksum: the image still parses, but the
        // BLAKE3 content hash changes.
        let listing = read_erofs(&bad).expect("structurally valid");
        let b = listing
            .entries
            .iter()
            .find(|e| e.path == "sub/b.bin")
            .expect("sub/b.bin listed");
        assert_ne!(
            b.content_hash,
            Some(limnifs_core::hash_section(&[7u8; 5000]))
        );

        // verify_erofs against the source tree rejects the corruption.
        match verify_erofs::<dyn SlabSource>(&bad, &blob, 1, None) {
            Err(ErofsError::Invalid(reason)) => {
                assert!(reason.contains("sub/b.bin"), "reason: {reason}");
                assert!(reason.contains("content hash"), "reason: {reason}");
            }
            other => panic!("expected content-hash mismatch, got {other:?}"),
        }
    }

    #[test]
    fn file_padding_corruption_is_detected() {
        let blob = full_blob();
        let img = export(&blob);
        let (_nid, data_start) = locate_inode_by_size(&img, 5000);
        let mut bad = img.clone();
        // Byte 5000 lies in the zero padding after the 5000-byte payload.
        bad[data_start + 5000] = 0xAA;
        assert_invalid(&read_erofs(&bad), "padding");
    }

    #[test]
    fn directory_corruption_is_detected() {
        let blob = full_blob();
        let img = export(&blob);
        let root_dir = root_dir_data_offset(&img);

        // Break the entry-array bound: first dirent's nameoff (bytes 8..10).
        let mut bad = img.clone();
        bad[root_dir + 8] = 0;
        bad[root_dir + 9] = 0;
        assert_invalid(&read_erofs(&bad), "first nameoff");

        // Break sorted order: reuse the previous entry's nameoff for the
        // third entry (`.`, `..`, `a.txt`, ...).
        let mut bad = img.clone();
        let prev_nameoff = &bad[root_dir + 12 + 8..root_dir + 12 + 10];
        let duplicate = [prev_nameoff[0], prev_nameoff[1]];
        bad[root_dir + 24 + 8..root_dir + 24 + 10].copy_from_slice(&duplicate);
        assert_invalid(&read_erofs(&bad), "strictly increasing");

        // Point `.` at the wrong NID.
        let mut bad = img.clone();
        bad[root_dir..root_dir + 8].fill(0);
        assert_invalid(&read_erofs(&bad), "'.' entry points to nid 0");

        // A flipped byte in a directory entry name changes the listed names
        // but still parses unless ordering breaks; verify catches it by path.
        let mut bad = img.clone();
        // `a.txt`'s name bytes: find the ASCII name in the root block and
        // flip 'a' -> 'b' (keeps order between ".." and "chardev").
        let pos = bad[root_dir..root_dir + BLOCK_SIZE]
            .windows(5)
            .position(|w| w == b"a.txt")
            .expect("a.txt name present");
        bad[root_dir + pos] = b'b';
        let listing = read_erofs(&bad).expect("still sorted: b.txt between .. and chardev");
        assert!(listing.entries.iter().any(|e| e.path == "b.txt"));
        assert_invalid(
            &verify_erofs::<dyn SlabSource>(&bad, &blob, 1, None),
            "missing entry",
        );
    }
}
