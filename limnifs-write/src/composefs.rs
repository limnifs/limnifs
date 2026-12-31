//! Pure-Rust composefs image writer — EROFS metadata + fs-verity objects.
//!
//! A composefs image is an EROFS filesystem whose `/` tree carries
//! metadata only: non-empty regular files are *metacopy* entries with
//! `trusted.overlay.metacopy` (the file's fs-verity SHA-256 digest)
//! and `trusted.overlay.redirect` (its content-addressed path in the
//! object store, `xx/<62 hex>`); the actual bytes live in the
//! `objects/` directory named after the same digest. The image is
//! mounted read-only through overlayfs by `mount.composefs`.
//!
//! Layout matches the composefs "epoch 1" / `composefs_version = 1`
//! on-disk format written by `mkcomposefs` (C) and composefs-rs:
//!
//! - bytes 0..32: composefs header (`magic = 0xd078629a`, `version =
//!   1`, `flags` bit 0 = has POSIX ACL, `composefs_version = 1`);
//!   zero padding to 1024;
//! - byte 1024: the 128-byte EROFS superblock (`feature_compat =
//!   MTIME | XATTR_FILTER`, `meta_blkaddr = 0`, metadata starts
//!   directly after the superblock at offset 1152);
//! - 64-byte extended inodes laid out on 32-byte slots, each with its
//!   inline xattr body (shared xattr references, then unshared
//!   entries with the EROFS name-prefix index and the xxh32
//!   name-filter);
//! - after the inode table: the shared xattr area (referenced from
//!   inodes as 4-byte units from `xattr_blkaddr * 4096`);
//! - then full 4 KiB data blocks: directory entries (sorted,
//!   including `.` and `..`), symlink targets, promoted inline
//!   files, and the all-null chunk index block for external files;
//! - the root directory has 256 two-hex-digit whiteout stub entries
//!   (`00`..`ff`, char devices 0/0) and a `trusted.overlay.opaque=y`
//!   xattr, matching `mkcomposefs`.
//!
//! Fidelity rules (same as `mkcomposefs --digest-store`): regular
//! files of 64 bytes or less are inlined in their inode; larger files
//! are stored in the object store and referenced by digest; existing
//! `trusted.overlay.*` xattrs are escaped to
//! `trusted.overlay.overlay.*`; a character device 0/0 is escaped to
//! an overlay whiteout marker. LimniFS's reserved `limnifs.meta.*`
//! metadata xattrs are not exported as host xattrs.
//!
//! Everything is deterministic: node order is the live-tree walk
//! order, children are sorted by name bytes, xattrs by full key, and
//! the shared xattr table is sorted.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

use limnifs_core::inode::{
    ContentHandle, Inode, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};
use limnifs_core::live_tree::{file_plaintext, walk_live_tree, LiveTreeSink};
use limnifs_core::slab_source::SlabSource;
use limnifs_core::{CoreError, MetadataBlob};
use sha2::{Digest, Sha256};

/// EROFS block size (5 KiB? no: 4 KiB) — `blkszbits = 12`.
const BLOCK_SIZE: usize = 4096;
const BLOCK_BITS: u8 = 12;
/// Superblock offset and length inside block 0.
const SUPERBLOCK_OFFSET: usize = 1024;
const SUPERBLOCK_LEN: usize = 128;
/// Metadata starts right after the superblock (`meta_blkaddr = 0`).
const META_START: u64 = (SUPERBLOCK_OFFSET + SUPERBLOCK_LEN) as u64;
/// composefs header magic (`LCFS_EROFS_MAGIC`).
const COMPOSEFS_MAGIC: u32 = 0xD078_629A;
/// composefs header version (`LCFS_EROFS_VERSION`).
const COMPOSEFS_HEADER_VERSION: u32 = 1;
/// composefs format version written in the header (v1: escaped
/// whiteouts + the 256 root whiteout stubs).
const COMPOSEFS_FORMAT_VERSION: u32 = 1;
/// composefs header flag: the image carries POSIX ACL xattrs.
const COMPOSEFS_FLAG_HAS_ACL: u32 = 1 << 0;
/// EROFS superblock magic.
const EROFS_MAGIC: u32 = 0xE0F5_E1E2;
/// EROFS compat features: inode mtime + xattr name filter.
const FEATURE_COMPAT_MTIME: u32 = 0x0000_0002;
const FEATURE_COMPAT_XATTR_FILTER: u32 = 0x0000_0004;
/// Inode format: extended (64-byte) inode, version bit 0.
const IFORMAT_EXTENDED: u16 = 0x0001;
/// Data layouts (pre-shift values; the field stores `layout << 1`).
const LAYOUT_FLAT_PLAIN: u16 = 0;
const LAYOUT_FLAT_INLINE: u16 = 2;
const LAYOUT_CHUNK_BASED: u16 = 4;
/// Extended inode length.
const INODE_LEN: usize = 64;
/// EROFS null chunk address (`0xFFFFFFFF`).
const EROFS_NULL_ADDR: u32 = 0xFFFF_FFFF;
/// Maximum number of chunks a promoted chunk-index block can hold
/// (`mkcomposefs`'s `LCFS_MAX_NONINLINE_CHUNKS`).
const MAX_NONINLINE_CHUNKS: u64 = 1024;
/// Largest regular file stored inline in its inode
/// (`LCFS_RECOMMENDED_INLINE_CONTENT_MAX`).
const INLINE_CONTENT_MAX: u64 = 64;
/// `erofs_dirent.file_type` values.
const FT_REG_FILE: u8 = 1;
const FT_DIR: u8 = 2;
const FT_CHRDEV: u8 = 3;
const FT_BLKDEV: u8 = 4;
const FT_FIFO: u8 = 5;
const FT_SOCK: u8 = 6;
const FT_SYMLINK: u8 = 7;

/// Error during composefs export.
#[derive(Debug)]
pub enum ComposefsError {
    /// A `limnifs-core` error (tree walk, content decode).
    Core(CoreError),
    /// An I/O error writing the image or object store.
    Io(std::io::Error),
    /// The tree cannot be represented in the composefs image, or an
    /// image operation was given invalid input.
    Invalid(String),
}

impl std::fmt::Display for ComposefsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(e) => write!(f, "composefs: {e}"),
            Self::Io(e) => write!(f, "composefs: I/O error: {e}"),
            Self::Invalid(reason) => write!(f, "composefs: {reason}"),
        }
    }
}

impl std::error::Error for ComposefsError {}

impl From<CoreError> for ComposefsError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<std::io::Error> for ComposefsError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Summary of a written composefs image.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComposefsStats {
    /// Number of EROFS inodes written.
    pub inodes: u64,
    /// Total blocks (image size = `blocks * 4096` bytes).
    pub blocks: u32,
    /// Image size in bytes.
    pub bytes: u64,
    /// Number of object files written (external regular files, deduped
    /// by digest).
    pub objects: usize,
    /// Total bytes of the object files written.
    pub object_bytes: u64,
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

impl NodeKind {
    fn dirent_type(self) -> u8 {
        match self {
            Self::Dir => FT_DIR,
            Self::File => FT_REG_FILE,
            Self::Symlink => FT_SYMLINK,
            Self::CharDevice => FT_CHRDEV,
            Self::BlockDevice => FT_BLKDEV,
            Self::Fifo => FT_FIFO,
            Self::Socket => FT_SOCK,
        }
    }
}

/// One inode/tree node before layout.
struct Node {
    inode: Inode,
    kind: NodeKind,
    /// Effective mode (may differ from `inode.mode` for escaped
    /// whiteouts).
    mode: u32,
    parent: Option<usize>,
    children: Vec<(String, usize)>,
    /// Escaped + generated xattrs, sorted by (name, value).
    xattrs: Vec<(String, Vec<u8>)>,
    /// True for a converted overlay whiteout (char 0/0).
    whiteout: bool,
    /// fs-verity SHA-256 digest for external regular files.
    digest: Option<[u8; 32]>,
    /// True when the regular file's content is inline (<= 64 bytes).
    inline_content: bool,
    /// Effective file size (regular files).
    size: u64,
    /// Assigned NID.
    nid: u64,
    /// Data layout (`LAYOUT_*`).
    layout: u16,
    /// Chunk format (chunkbits - 12) for chunk-based files.
    chunk_format: u16,
    /// Data block index within the data area (0-based).
    start_block: u32,
    /// Number of data blocks.
    data_blocks: u32,
    /// xattr body size in bytes (0 = no xattrs).
    xattr_size: usize,
    /// Inline xattr body: shared refs (to be patched with offsets)
    /// and encoded unshared entries.
    shared_refs: Vec<usize>,
    unshared_encoded: Vec<u8>,
    /// xattr name filter word (`h_name_filter`, bits set = absent).
    name_filter: u32,
    /// Chunk index array was promoted to a data block.
    chunk_promoted: bool,
    /// Inline content was promoted to a FlatPlain data block.
    promoted_inline: bool,
    /// Bytes inlined after inode + xattrs:
    /// - inline regular file content,
    /// - chunk index array (all `EROFS_NULL_ADDR`) for chunk-based.
    tail: Vec<u8>,
    /// Full data blocks (dir entries, symlink target, promoted file
    /// content, promoted chunk index block).
    data_block_bytes: Vec<u8>,
}

impl Node {
    fn new(inode: Inode, kind: NodeKind) -> Self {
        let mode = inode.mode;
        Self {
            inode,
            kind,
            mode,
            parent: None,
            children: Vec::new(),
            xattrs: Vec::new(),
            whiteout: false,
            digest: None,
            inline_content: false,
            size: 0,
            nid: 0,
            layout: LAYOUT_FLAT_PLAIN,
            chunk_format: 0,
            start_block: 0,
            data_blocks: 0,
            xattr_size: 0,
            shared_refs: Vec::new(),
            unshared_encoded: Vec::new(),
            name_filter: !0u32,
            chunk_promoted: false,
            promoted_inline: false,
            tail: Vec::new(),
            data_block_bytes: Vec::new(),
        }
    }
}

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
                reason: format!("composefs writer: non-UTF-8 path component {abs_path:?}"),
            })?;
        let parent_idx = *self
            .dir_paths
            .get(parent_path)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("composefs writer: parent directory of {abs_path:?} missing"),
            })?;
        Ok((parent_idx, name.to_owned()))
    }

    fn link_child(&mut self, abs_path: &Path, child: usize) -> Result<(), CoreError> {
        let (parent_idx, name) = self.parent_entry(abs_path)?;
        self.nodes[parent_idx].children.push((name, child));
        if self.nodes[child].parent.is_none() {
            self.nodes[child].parent = Some(parent_idx);
        }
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
        Ok(())
    }

    fn on_directory_inode(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let idx = self.nodes.len();
        let mut node = Node::new(inode.clone(), NodeKind::Dir);
        node.size = 0;
        self.nodes.push(node);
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
                            "composefs writer: device inode {:?} with non-device mode 0x{other:x}",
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
                        "composefs writer: inode {:?} has unexpected content handle {other:?}",
                        abs_path
                    ),
                })
            }
        };
        self.add_leaf(abs_path, inode, kind)
    }
}

// ---------------------------------------------------------------------------
// CRC-free checksums: xxh32 (xattr name filter) and SHA-256 (fs-verity)
// ---------------------------------------------------------------------------

const XXH32_PRIME1: u32 = 2_654_435_761;
const XXH32_PRIME2: u32 = 2_246_822_519;
const XXH32_PRIME3: u32 = 3_266_489_917;
const XXH32_PRIME4: u32 = 668_265_263;
const XXH32_PRIME5: u32 = 374_761_393;

fn xxh32_round(seed: u32, input: u32) -> u32 {
    seed.wrapping_add(input.wrapping_mul(XXH32_PRIME2))
        .rotate_left(13)
        .wrapping_mul(XXH32_PRIME1)
}

/// xxHash32 with seed, the EROFS xattr name-filter hash
/// (`EROFS_XATTR_FILTER_SEED = 0x25BBE08F`).
fn xxh32(input: &[u8], seed: u32) -> u32 {
    let len = input.len();
    let mut p = 0usize;
    let h32 = if len >= 16 {
        let limit = len - 16;
        let mut v1 = seed.wrapping_add(XXH32_PRIME1).wrapping_add(XXH32_PRIME2);
        let mut v2 = seed.wrapping_add(XXH32_PRIME2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH32_PRIME1);
        while p <= limit {
            v1 = xxh32_round(v1, u32::from_le_bytes(input[p..p + 4].try_into().unwrap()));
            v2 = xxh32_round(
                v2,
                u32::from_le_bytes(input[p + 4..p + 8].try_into().unwrap()),
            );
            v3 = xxh32_round(
                v3,
                u32::from_le_bytes(input[p + 8..p + 12].try_into().unwrap()),
            );
            v4 = xxh32_round(
                v4,
                u32::from_le_bytes(input[p + 12..p + 16].try_into().unwrap()),
            );
            p += 16;
        }
        v1.rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18))
    } else {
        seed.wrapping_add(XXH32_PRIME5)
    };
    let mut h32 = h32.wrapping_add(len as u32);
    while p + 4 <= len {
        h32 = h32.wrapping_add(
            u32::from_le_bytes(input[p..p + 4].try_into().unwrap()).wrapping_mul(XXH32_PRIME3),
        );
        h32 = h32.rotate_left(17).wrapping_mul(XXH32_PRIME4);
        p += 4;
    }
    while p < len {
        h32 = h32.wrapping_add(u32::from(input[p]).wrapping_mul(XXH32_PRIME5));
        h32 = h32.rotate_left(11).wrapping_mul(XXH32_PRIME1);
        p += 1;
    }
    h32 ^= h32 >> 15;
    h32 = h32.wrapping_mul(XXH32_PRIME2);
    h32 ^= h32 >> 13;
    h32 = h32.wrapping_mul(XXH32_PRIME3);
    h32 ^= h32 >> 16;
    h32
}

/// EROFS xattr name-filter seed (`EROFS_XATTR_FILTER_SEED`).
const XATTR_FILTER_SEED: u32 = 0x25BB_E08F;

/// Compute the EROFS `h_name_filter` word for an inode's xattrs: bit
/// set = name *absent* (`!` of the hashed name bits).
fn xattr_name_filter(xattrs: &[(String, Vec<u8>)]) -> u32 {
    let mut filter = 0u32;
    for (name, _) in xattrs {
        let (index, suffix) = xattr_prefix_index(name);
        let bit = xxh32(suffix.as_bytes(), XATTR_FILTER_SEED + u32::from(index)) & 31;
        filter |= 1u32 << bit;
    }
    !filter
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// fs-verity SHA-256 Merkle-tree root over `data` (all-zero for the
/// empty file, per the fs-verity on-disk format).
fn fsverity_merkle_root(data: &[u8]) -> [u8; 32] {
    if data.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<u8> = data.to_vec();
    loop {
        let blocks = level.len().div_ceil(BLOCK_SIZE);
        if blocks == 1 {
            let mut padded = vec![0u8; BLOCK_SIZE];
            padded[..level.len()].copy_from_slice(&level);
            return sha256(&padded);
        }
        let mut next = Vec::with_capacity(blocks * 32);
        for chunk in level.chunks(BLOCK_SIZE) {
            let mut padded = vec![0u8; BLOCK_SIZE];
            padded[..chunk.len()].copy_from_slice(chunk);
            next.extend_from_slice(&sha256(&padded));
        }
        level = next;
    }
}

/// The fs-verity SHA-256 digest (`fsverity_digest`) of `data`: the
/// SHA-256 over the 256-byte fs-verity descriptor carrying the Merkle
/// root and data size — the value composefs stores in
/// `trusted.overlay.metacopy` and names objects after.
#[must_use]
pub fn fsverity_sha256_digest(data: &[u8]) -> [u8; 32] {
    let root = fsverity_merkle_root(data);
    let mut descriptor = [0u8; 256];
    descriptor[0] = 1; // descriptor version
    descriptor[1] = 1; // hash_algorithm: SHA-256
    descriptor[2] = 12; // log_blocksize: 4096
    descriptor[3] = 0; // salt_size
    descriptor[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
    descriptor[16..48].copy_from_slice(&root);
    sha256(&descriptor)
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0F)]));
    }
    out
}

/// The composefs object path for a digest: the 64 hex chars split as
/// `xx/<remaining 62>` (a redirect xattr prefixes it with `/`).
#[must_use]
pub fn digest_to_path(digest: &[u8; 32]) -> String {
    let hex = hex_lower(digest);
    format!("{}/{}", &hex[..2], &hex[2..])
}

// ---------------------------------------------------------------------------
// EROFS xattr encoding
// ---------------------------------------------------------------------------

/// Map a full xattr name to its EROFS prefix index and suffix (the
/// same prefix table `mkcomposefs` uses: no `lustre.` index).
fn xattr_prefix_index(name: &str) -> (u8, &str) {
    if let Some(s) = name.strip_prefix("user.") {
        (1, s)
    } else if let Some(s) = name.strip_prefix("system.posix_acl_access") {
        (2, s)
    } else if let Some(s) = name.strip_prefix("system.posix_acl_default") {
        (3, s)
    } else if let Some(s) = name.strip_prefix("trusted.") {
        (4, s)
    } else if let Some(s) = name.strip_prefix("security.") {
        (6, s)
    } else {
        (0, name)
    }
}

/// Encoded size of one xattr entry, 4-byte aligned.
fn xattr_entry_len(name: &str, value: &[u8]) -> usize {
    let (_, suffix) = xattr_prefix_index(name);
    (4 + suffix.len() + value.len()).next_multiple_of(4)
}

fn encode_xattr_entry(out: &mut Vec<u8>, name: &str, value: &[u8]) -> Result<(), ComposefsError> {
    let (index, suffix) = xattr_prefix_index(name);
    let name_len = u8::try_from(suffix.len()).map_err(|_| {
        ComposefsError::Invalid(format!("xattr name {name:?} suffix exceeds 255 bytes"))
    })?;
    let value_len = u16::try_from(value.len()).map_err(|_| {
        ComposefsError::Invalid(format!("xattr {name:?} value exceeds 65535 bytes"))
    })?;
    out.push(name_len);
    out.push(index);
    out.extend_from_slice(&value_len.to_le_bytes());
    out.extend_from_slice(suffix.as_bytes());
    out.extend_from_slice(value);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tree → node preparation
// ---------------------------------------------------------------------------

fn is_acl_xattr(name: &str) -> bool {
    name == "system.posix_acl_access" || name == "system.posix_acl_default"
}

/// Escape `trusted.overlay.*` to `trusted.overlay.overlay.*` (the
/// composefs overlayfs escape rule).
fn escape_overlay_name(name: &str) -> String {
    match name.strip_prefix("trusted.overlay.") {
        Some(rest) => format!("trusted.overlay.overlay.{rest}"),
        None => name.to_owned(),
    }
}

/// `new_encode_dev` from a glibc-encoded Unix `dev_t` (identical to
/// `limnifs_write::erofs`'s encoder).
fn encode_dev(dev: u64) -> u32 {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000);
    let minor = (dev & 0xff) | ((dev >> 12) & 0xffff_ff00);
    let enc = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    u32::try_from(enc & u64::from(u32::MAX)).expect("masked to 32 bits")
}

/// `chunk_bits` for an EROFS chunk-based inode (same formula as
/// `mkcomposefs`: `ilog2(size-1)+1`, clamped to `[12, 43]`).
fn chunk_bits(file_size: u64) -> u32 {
    let mut bits = if file_size <= 1 {
        1
    } else {
        64 - (file_size - 1).leading_zeros()
    };
    if bits < u32::from(BLOCK_BITS) {
        bits = u32::from(BLOCK_BITS);
    }
    if bits > 31 + u32::from(BLOCK_BITS) {
        bits = 31 + u32::from(BLOCK_BITS);
    }
    bits
}

/// Ensure a directory to write object files into: `<objects>/xx`.
fn write_object_file(
    objects_dir: &Path,
    digest: &[u8; 32],
    content: &[u8],
    written: &mut HashSet<[u8; 32]>,
) -> Result<(), ComposefsError> {
    if !written.insert(*digest) {
        return Ok(());
    }
    let rel = digest_to_path(digest);
    let path = objects_dir.join(rel);
    if path.exists() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// Prepare xattrs and content-derived fields for every node, then
/// return the object-store stats. `objects_dir` receives one file per
/// distinct external regular file content.
fn prepare_nodes<S: SlabSource + ?Sized>(
    nodes: &mut Vec<Node>,
    store: Option<&S>,
    objects_dir: Option<&Path>,
    root_idx: usize,
) -> Result<(usize, u64), ComposefsError> {
    let mut objects = 0usize;
    let mut object_bytes = 0u64;
    let mut written: HashSet<[u8; 32]> = HashSet::new();

    // Pass 1: source xattrs (escaped), whiteout conversion, inline vs
    // external file content.
    for node in nodes.iter_mut() {
        let mut xattrs: Vec<(String, Vec<u8>)> = node
            .inode
            .xattrs
            .iter()
            .filter(|x| !limnifs_core::metadata_ext::is_reserved_meta_xattr(x))
            .map(|x| (escape_overlay_name(&x.key), x.value.clone()))
            .collect();

        if node.kind == NodeKind::CharDevice {
            if let ContentHandle::Device(dev) = &node.inode.content_handle {
                if *dev == 0 {
                    // Overlay whiteout: char 0/0 becomes a regular file
                    // carrying the escaped-whiteout xattrs.
                    node.kind = NodeKind::File;
                    node.mode = S_IFREG | (node.inode.mode & 0o7777);
                    node.size = 0;
                    node.whiteout = true;
                    xattrs.push(("trusted.overlay.overlay.whiteout".to_owned(), Vec::new()));
                    xattrs.push(("user.overlay.whiteout".to_owned(), Vec::new()));
                }
            }
        }

        match node.kind {
            NodeKind::File if !node.whiteout => {
                node.size = node.inode.file_len();
                if node.size == 0 {
                    // Empty regular file: no content, no metacopy.
                } else if node.size <= INLINE_CONTENT_MAX {
                    let content = file_plaintext(&node.inode, store)?;
                    if content.len() as u64 != node.size {
                        return Err(ComposefsError::Invalid(format!(
                            "file inode {}: decoded {} bytes, expected {}",
                            node.inode.number,
                            content.len(),
                            node.size
                        )));
                    }
                    node.inline_content = true;
                    node.tail = content;
                } else {
                    let content = file_plaintext(&node.inode, store)?;
                    if content.len() as u64 != node.size {
                        return Err(ComposefsError::Invalid(format!(
                            "file inode {}: decoded {} bytes, expected {}",
                            node.inode.number,
                            content.len(),
                            node.size
                        )));
                    }
                    let digest = fsverity_sha256_digest(&content);
                    node.digest = Some(digest);
                    // trusted.overlay.metacopy: version(1) | size(1) |
                    // flags(1) | hash_algorithm(1) | digest(32).
                    let mut metacopy = Vec::with_capacity(36);
                    metacopy.extend_from_slice(&[0, 36, 0, 1]);
                    metacopy.extend_from_slice(&digest);
                    xattrs.push(("trusted.overlay.metacopy".to_owned(), metacopy));
                    xattrs.push((
                        "trusted.overlay.redirect".to_owned(),
                        format!("/{}", digest_to_path(&digest)).into_bytes(),
                    ));
                    if let Some(dir) = objects_dir {
                        let before = written.len();
                        write_object_file(dir, &digest, &content, &mut written)?;
                        if written.len() != before {
                            objects += 1;
                            object_bytes += content.len() as u64;
                        }
                    }
                }
                // Chunk format is fixed by the file size for external
                // files.
                if !node.inline_content {
                    node.chunk_format = (chunk_bits(node.size) - u32::from(BLOCK_BITS)) as u16;
                }
            }
            NodeKind::Symlink => {
                if let ContentHandle::Symlink(target) = &node.inode.content_handle {
                    node.size = target.len() as u64;
                }
            }
            _ => {}
        }
        xattrs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        node.xattrs = xattrs;
    }

    // Pass 2: whiteout parents get the marker xattrs; the root gets
    // `trusted.overlay.opaque=y`.
    let whiteouts: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, n)| n.whiteout.then_some(i))
        .collect();
    for idx in whiteouts {
        let Some(parent) = nodes[idx].parent else {
            continue;
        };
        let parent = &mut nodes[parent];
        for (name, value) in [
            ("trusted.overlay.overlay.whiteouts", &b""[..]),
            ("user.overlay.whiteouts", &b""[..]),
            ("trusted.overlay.overlay.opaque", &b"x"[..]),
            ("user.overlay.opaque", &b"x"[..]),
        ] {
            let entry = (name.to_owned(), value.to_vec());
            if !parent.xattrs.contains(&entry) {
                parent.xattrs.push(entry);
            }
        }
        parent
            .xattrs
            .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    }
    {
        let root = &mut nodes[root_idx];
        let opaque = ("trusted.overlay.opaque".to_owned(), b"y".to_vec());
        if !root.xattrs.contains(&opaque) {
            root.xattrs.push(opaque);
            root.xattrs
                .sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        }
    }

    // Pass 3: the 256 two-hex-digit whiteout stubs in the root
    // directory, added after escaping so they stay char devices
    // (`mkcomposefs`'s add_overlay_whiteouts).
    let root_uid = nodes[root_idx].inode.uid;
    let root_gid = nodes[root_idx].inode.gid;
    let root_mtime = nodes[root_idx].inode.mtime_ns;
    let root_nlink = nodes[root_idx].inode.nlink.max(1);
    let root_selinux = nodes[root_idx]
        .inode
        .xattrs
        .iter()
        .find(|x| x.key == "security.selinux")
        .map(|x| x.value.clone());
    let existing: HashSet<String> = nodes[root_idx]
        .children
        .iter()
        .map(|(name, _)| name.clone())
        .collect();
    for i in 0..=255u8 {
        let name = format!("{i:02x}");
        if existing.contains(&name) {
            continue;
        }
        let mut stub = Node::new(
            Inode {
                number: u64::MAX - u64::from(i),
                mode: S_IFCHR | 0o644,
                uid: root_uid,
                gid: root_gid,
                mtime_ns: root_mtime,
                ctime_ns: root_mtime,
                nlink: root_nlink,
                atime_ns: None,
                xattrs: Vec::new(),
                content_handle: ContentHandle::Device(0),
            },
            NodeKind::CharDevice,
        );
        stub.mode = S_IFCHR | 0o644;
        if let Some(value) = &root_selinux {
            stub.xattrs
                .push(("security.selinux".to_owned(), value.clone()));
        }
        let idx = nodes.len();
        nodes.push(stub);
        nodes[root_idx].children.push((name, idx));
    }
    Ok((objects, object_bytes))
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

fn round_up(value: u64, align: u64) -> u64 {
    value.div_ceil(align) * align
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

/// Pack sorted directory entries into full EROFS directory blocks.
/// Entry format: 12-byte `erofs_dirent` (nid u64, nameoff u16,
/// file_type u8, reserved u8) followed by the names in the same
/// block; blocks are zero-padded to 4096 bytes.
fn pack_dir_blocks(entries: &[(Vec<u8>, u64, u8)]) -> Result<Vec<u8>, ComposefsError> {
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
            return Err(ComposefsError::Invalid(format!(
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

/// Build the directory data blocks for node `dir_idx` using the
/// already-assigned NIDs.
fn build_dir_blocks(
    nodes: &[Node],
    dir_idx: usize,
    root_idx: usize,
) -> Result<Vec<u8>, ComposefsError> {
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
            child_node.kind.dirent_type(),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    pack_dir_blocks(&entries)
}

/// Serialize one 64-byte extended inode.
fn encode_inode(node: &Node, seq: u32) -> [u8; INODE_LEN] {
    let mut b = [0u8; INODE_LEN];
    let i_format = IFORMAT_EXTENDED | (node.layout << 1);
    b[0..2].copy_from_slice(&i_format.to_le_bytes());
    let icount = if node.xattr_size == 0 {
        0u16
    } else {
        u16::try_from((node.xattr_size - 12) / 4 + 1).expect("xattr icount fits u16")
    };
    b[2..4].copy_from_slice(&icount.to_le_bytes());
    let mode = u16::try_from(node.mode & 0xFFFF).expect("mode masked to 16 bits");
    b[4..6].copy_from_slice(&mode.to_le_bytes());
    b[8..16].copy_from_slice(&node.size.to_le_bytes());
    let i_u: u32 = match node.kind {
        NodeKind::CharDevice | NodeKind::BlockDevice => match &node.inode.content_handle {
            ContentHandle::Device(dev) => encode_dev(*dev),
            _ => 0,
        },
        NodeKind::Dir | NodeKind::Symlink => node.start_block,
        NodeKind::File => {
            if node.digest.is_some() {
                // Chunk-based: low 16 bits = chunk format; when the
                // chunk index array lives in a block the high 16 bits
                // hold its block address.
                if node.chunk_promoted {
                    (node.start_block << 16) | u32::from(node.chunk_format & 0x1F)
                } else {
                    u32::from(node.chunk_format & 0x1F)
                }
            } else if node.inline_content && !node.promoted_inline {
                0 // FlatInline: data in the tail
            } else {
                node.start_block
            }
        }
        NodeKind::Fifo | NodeKind::Socket => 0,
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

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

/// Write a composefs image for the tree described by `blob` + `store`
/// to `out`. When `objects_dir` is `Some`, external regular-file
/// content is also materialised there under its content-addressed
/// fs-verity digest path (`xx/<62 hex>`, mode 0644), once per digest.
///
/// # Errors
///
/// Returns [`ComposefsError::Core`] if the tree walk or content decode
/// fails, [`ComposefsError::Io`] on output or object writes, and
/// [`ComposefsError::Invalid`] when the tree cannot be represented.
pub fn write_composefs<S: SlabSource + ?Sized>(
    blob: &MetadataBlob,
    root_inode_number: u64,
    store: Option<&S>,
    out: &mut dyn Write,
    objects_dir: Option<&Path>,
) -> Result<ComposefsStats, ComposefsError> {
    let mut collector = Collector {
        nodes: Vec::new(),
        by_inode_number: HashMap::new(),
        dir_paths: HashMap::new(),
        root: None,
    };
    walk_live_tree(blob, root_inode_number, &mut collector)?;
    let root_idx = collector
        .root
        .ok_or_else(|| ComposefsError::Invalid("root directory was not visited".into()))?;
    let mut nodes = collector.nodes;

    let (objects, object_bytes) = prepare_nodes(&mut nodes, store, objects_dir, root_idx)?;

    for node in &mut nodes {
        node.children
            .sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    }

    // --- xattr sharing: xattrs used by more than one inode live once
    // in the shared area after the inode table ---
    let mut counts: HashMap<(String, Vec<u8>), usize> = HashMap::new();
    for node in &nodes {
        for x in &node.xattrs {
            *counts.entry(x.clone()).or_insert(0) += 1;
        }
    }
    let mut shared: Vec<(String, Vec<u8>)> = counts
        .into_iter()
        .filter_map(|(k, v)| (v > 1).then_some(k))
        .collect();
    shared.sort();
    let shared_index: HashMap<(String, Vec<u8>), usize> = shared
        .iter()
        .enumerate()
        .map(|(i, k)| (k.clone(), i))
        .collect();
    let shared_area_size: usize = shared
        .iter()
        .map(|(name, value)| xattr_entry_len(name, value))
        .sum();

    for node in &mut nodes {
        node.shared_refs.clear();
        node.unshared_encoded.clear();
        for x in &node.xattrs {
            if let Some(&idx) = shared_index.get(x) {
                if node.shared_refs.len() < 255 {
                    node.shared_refs.push(idx);
                    continue;
                }
            }
            encode_xattr_entry(&mut node.unshared_encoded, &x.0, &x.1)?;
        }
        let raw = 12 + node.shared_refs.len() * 4 + node.unshared_encoded.len();
        node.xattr_size = if node.shared_refs.is_empty() && node.unshared_encoded.is_empty() {
            0
        } else {
            raw.next_multiple_of(4)
        };
        node.name_filter = xattr_name_filter(&node.xattrs);
    }

    // --- inline tails and initial data layouts ---
    for node in &mut nodes {
        match node.kind {
            NodeKind::Dir => {
                node.tail.clear();
                node.layout = LAYOUT_FLAT_PLAIN;
            }
            NodeKind::Symlink => {
                node.tail.clear();
                node.layout = LAYOUT_FLAT_PLAIN;
            }
            NodeKind::File => {
                if let Some(digest) = node.digest {
                    let _ = digest;
                    // Chunk-based external file: one null chunk index
                    // per chunk (normally a single chunk).
                    let chunksize = 1u64 << chunk_bits(node.size);
                    let chunk_count = node.size.div_ceil(chunksize);
                    if chunk_count > MAX_NONINLINE_CHUNKS {
                        return Err(ComposefsError::Invalid(format!(
                            "file inode {}: {chunk_count} chunks exceed the single-block \
                             chunk index limit",
                            node.inode.number
                        )));
                    }
                    node.tail = vec![0xFFu8; (chunk_count as usize) * 4];
                    node.layout = LAYOUT_CHUNK_BASED;
                } else if node.inline_content {
                    // Content already sits in `node.tail`.
                    node.layout = LAYOUT_FLAT_INLINE;
                } else {
                    node.tail.clear();
                    node.layout = LAYOUT_FLAT_PLAIN;
                }
            }
            _ => {
                node.tail.clear();
                node.layout = LAYOUT_FLAT_PLAIN;
            }
        }
    }

    // --- inode table layout: slot-align, place tails without crossing
    // a block boundary, assign NIDs (byte offset / 32) ---
    let mut pos: u64 = META_START;
    for i in 0..nodes.len() {
        pos = round_up(pos, 32);
        let xattr_size = nodes[i].xattr_size as u64;
        let non_tail = INODE_LEN as u64 + xattr_size;
        let tail_len = nodes[i].tail.len() as u64;
        if tail_len > 0 {
            let rem = BLOCK_SIZE as u64 - ((pos + non_tail) % BLOCK_SIZE as u64);
            if rem < tail_len {
                let padded = round_up(pos, BLOCK_SIZE as u64);
                let rem2 = BLOCK_SIZE as u64 - ((padded + non_tail) % BLOCK_SIZE as u64);
                if rem2 >= tail_len {
                    pos = padded;
                } else if nodes[i].digest.is_some() {
                    // The chunk index array cannot sit inline: promote
                    // it to a full data block of null chunk addresses.
                    nodes[i].tail.clear();
                    node_set_chunk_promoted(&mut nodes[i]);
                } else if nodes[i].inline_content {
                    // The inline content cannot sit in the inode: move
                    // it to a FlatPlain data block.
                    nodes[i].tail.clear();
                    nodes[i].layout = LAYOUT_FLAT_PLAIN;
                    nodes[i].promoted_inline = true;
                } else {
                    return Err(ComposefsError::Invalid(format!(
                        "inode {}: inline tail cannot be placed without crossing a \
                         block boundary",
                        nodes[i].inode.number
                    )));
                }
            }
        }
        nodes[i].nid = pos / 32;
        let tail_len = nodes[i].tail.len() as u64;
        pos += INODE_LEN as u64 + xattr_size + tail_len;
    }
    pos = round_up(pos, 32);
    let inodes_end = pos;
    let xattr_blkaddr = u32::try_from(inodes_end / BLOCK_SIZE as u64)
        .map_err(|_| ComposefsError::Invalid("xattr block address exceeds u32".into()))?;

    // Shared xattr references: 4-byte word offsets from
    // `xattr_blkaddr * 4096`.
    let mut shared_offsets: Vec<u32> = Vec::with_capacity(shared.len());
    {
        let within_block = inodes_end % BLOCK_SIZE as u64;
        let mut off = 0usize;
        for (name, value) in &shared {
            // The reference is in 4-byte units from
            // `xattr_blkaddr * 4096`, which is the block floor of
            // `inodes_end` (matching mkcomposefs).
            let word = u32::try_from((within_block + off as u64) / 4)
                .map_err(|_| ComposefsError::Invalid("shared xattr offset exceeds u32".into()))?;
            shared_offsets.push(word);
            off += xattr_entry_len(name, value);
        }
    }

    // --- build data-block payloads now that all NIDs are known ---
    for i in 0..nodes.len() {
        match nodes[i].kind {
            NodeKind::Dir => {
                let data = build_dir_blocks(&nodes, i, root_idx)?;
                nodes[i].size = data.len() as u64;
                nodes[i].data_block_bytes = data;
            }
            NodeKind::Symlink => {
                let target = match &nodes[i].inode.content_handle {
                    ContentHandle::Symlink(t) => t.as_bytes(),
                    _ => {
                        return Err(ComposefsError::Invalid(
                            "symlink node without a symlink content handle".into(),
                        ))
                    }
                };
                let padded = round_up(target.len() as u64, BLOCK_SIZE as u64) as usize;
                let mut data = target.to_vec();
                data.resize(padded, 0);
                nodes[i].size = target.len() as u64;
                nodes[i].data_block_bytes = data;
            }
            NodeKind::File => {
                if nodes[i].digest.is_some() && nodes[i].chunk_promoted {
                    nodes[i].data_block_bytes = vec![0xFFu8; BLOCK_SIZE];
                } else if nodes[i].promoted_inline {
                    let content = file_plaintext(&nodes[i].inode, store)?;
                    let padded = round_up(content.len() as u64, BLOCK_SIZE as u64) as usize;
                    let mut data = content;
                    data.resize(padded, 0);
                    nodes[i].data_block_bytes = data;
                }
            }
            _ => {}
        }
    }

    // --- assign data block addresses in node order ---
    let mut next_block = u32::try_from(
        round_up(inodes_end + shared_area_size as u64, BLOCK_SIZE as u64) / BLOCK_SIZE as u64,
    )
    .map_err(|_| ComposefsError::Invalid("data block address exceeds u32".into()))?;
    let data_block_start = u64::from(next_block) * BLOCK_SIZE as u64;
    for node in &mut nodes {
        let blocks = node.data_block_bytes.len() / BLOCK_SIZE;
        node.data_blocks = u32::try_from(blocks)
            .map_err(|_| ComposefsError::Invalid("node data exceeds u32 block count".into()))?;
        if node.data_blocks == 0 {
            node.start_block = 0;
            continue;
        }
        node.start_block = next_block;
        next_block = next_block
            .checked_add(node.data_blocks)
            .ok_or_else(|| ComposefsError::Invalid("block count overflow".into()))?;
    }
    let total_blocks = next_block;
    let bytes = u64::from(total_blocks) * BLOCK_SIZE as u64;

    // --- composefs header ---
    let has_acl = nodes
        .iter()
        .any(|n| n.xattrs.iter().any(|(name, _)| is_acl_xattr(name)));
    let mut header = [0u8; 32];
    header[0..4].copy_from_slice(&COMPOSEFS_MAGIC.to_le_bytes());
    header[4..8].copy_from_slice(&COMPOSEFS_HEADER_VERSION.to_le_bytes());
    header[8..12]
        .copy_from_slice(&(if has_acl { COMPOSEFS_FLAG_HAS_ACL } else { 0 }).to_le_bytes());
    header[12..16].copy_from_slice(&COMPOSEFS_FORMAT_VERSION.to_le_bytes());
    out.write_all(&header)?;
    write_zeros(out, SUPERBLOCK_OFFSET - header.len())?;

    // --- EROFS superblock ---
    let min_mtime = nodes.iter().map(|n| n.inode.mtime_ns).min().unwrap_or(0);
    let mut sb = [0u8; SUPERBLOCK_LEN];
    sb[0..4].copy_from_slice(&EROFS_MAGIC.to_le_bytes());
    // checksum (4..8) stays 0: SB_CHKSUM is not declared.
    sb[8..12].copy_from_slice(&(FEATURE_COMPAT_MTIME | FEATURE_COMPAT_XATTR_FILTER).to_le_bytes());
    sb[12] = BLOCK_BITS;
    sb[13] = 0; // sb_extslots
    let root_nid = u16::try_from(nodes[root_idx].nid)
        .map_err(|_| ComposefsError::Invalid("root NID does not fit rootnid_2b (u16)".into()))?;
    sb[14..16].copy_from_slice(&root_nid.to_le_bytes());
    sb[16..24].copy_from_slice(&(nodes.len() as u64).to_le_bytes());
    sb[24..32].copy_from_slice(&(min_mtime / 1_000_000_000).to_le_bytes());
    sb[32..36].copy_from_slice(
        &u32::try_from(min_mtime % 1_000_000_000)
            .expect("nsec < 1e9")
            .to_le_bytes(),
    );
    sb[36..40].copy_from_slice(&total_blocks.to_le_bytes());
    sb[40..44].copy_from_slice(&0u32.to_le_bytes()); // meta_blkaddr = 0
    sb[44..48].copy_from_slice(&xattr_blkaddr.to_le_bytes());
    out.write_all(&sb)?;

    // --- inode table (inodes, xattr bodies, inline tails) ---
    let mut written_pos = META_START;
    for (i, node) in nodes.iter().enumerate() {
        let target_pos = node.nid * 32;
        write_zeros(out, (target_pos - written_pos) as usize)?;
        let seq = u32::try_from(i + 1)
            .map_err(|_| ComposefsError::Invalid("inode serial number exceeds u32".into()))?;
        let rec = encode_inode(node, seq);
        out.write_all(&rec)?;
        written_pos = target_pos + rec.len() as u64;
        if node.xattr_size > 0 {
            let mut head = [0u8; 12];
            head[0..4].copy_from_slice(&node.name_filter.to_le_bytes());
            head[4] = u8::try_from(node.shared_refs.len())
                .map_err(|_| ComposefsError::Invalid("shared xattr count exceeds 255".into()))?;
            out.write_all(&head)?;
            for &idx in &node.shared_refs {
                out.write_all(&shared_offsets[idx].to_le_bytes())?;
            }
            out.write_all(&node.unshared_encoded)?;
            let body = 12 + node.shared_refs.len() * 4 + node.unshared_encoded.len();
            write_zeros(out, node.xattr_size - body)?;
            written_pos += node.xattr_size as u64;
        }
        if !node.tail.is_empty() {
            out.write_all(&node.tail)?;
            written_pos += node.tail.len() as u64;
        }
    }
    write_zeros(out, (inodes_end - written_pos) as usize)?;

    // --- shared xattr area ---
    let mut shared_written = 0usize;
    for (name, value) in &shared {
        let mut buf = Vec::with_capacity(xattr_entry_len(name, value));
        encode_xattr_entry(&mut buf, name, value)?;
        out.write_all(&buf)?;
        shared_written += buf.len();
    }
    debug_assert_eq!(shared_written, shared_area_size);
    write_zeros(
        out,
        (data_block_start - (inodes_end + shared_area_size as u64)) as usize,
    )?;

    // --- data blocks ---
    for node in &nodes {
        if node.data_blocks == 0 {
            continue;
        }
        out.write_all(&node.data_block_bytes)?;
    }

    Ok(ComposefsStats {
        inodes: nodes.len() as u64,
        blocks: total_blocks,
        bytes,
        objects,
        object_bytes,
    })
}

fn node_set_chunk_promoted(node: &mut Node) {
    node.chunk_promoted = true;
    node.layout = LAYOUT_CHUNK_BASED;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh32_known_vectors() {
        // Reference values from the xxhash reference implementation.
        assert_eq!(xxh32(b"", 0), 0x02CC_5D05);
        assert_eq!(xxh32(b"a", 0), 0x550D_7456);
        assert_eq!(xxh32(b"abc", 0), 0x32D1_53FF);
        assert_eq!(xxh32(b"abcd", 0), 0xA364_3705);
        assert_eq!(xxh32(b"0123456789abcdef", 0), 0xC2C4_5B69);
        assert_eq!(
            xxh32(b"the quick brown fox jumps over the lazy dog", 0),
            0x6671_6377
        );
        let data: Vec<u8> = (0..100u32).map(|i| ((i * 37 + 11) % 256) as u8).collect();
        assert_eq!(xxh32(&data, 0), 0xEDE8_E390);
        assert_eq!(
            xxh32(
                b"hello world, this is a longer xxhash32 test input for the composefs name filter!!",
                0x25BB_E08F
            ),
            0x1F91_6030
        );
        assert_eq!(
            xxh32(b"", XATTR_FILTER_SEED + 3) & 31,
            21,
            "ACL default filter bit matches the kernel's erofs_inode_has_noacl"
        );
        assert_eq!(
            xxh32(b"", XATTR_FILTER_SEED + 2) & 31,
            30,
            "ACL access filter bit matches the kernel's erofs_inode_has_noacl"
        );
    }

    #[test]
    fn fsverity_digest_matches_merkle_layout() {
        // Single block: root = SHA-256(padded data block).
        let data = b"hello composefs\n";
        let mut block = vec![0u8; 4096];
        block[..data.len()].copy_from_slice(data);
        let mut descriptor = [0u8; 256];
        descriptor[0] = 1;
        descriptor[1] = 1;
        descriptor[2] = 12;
        descriptor[8..16].copy_from_slice(&(data.len() as u64).to_le_bytes());
        descriptor[16..48].copy_from_slice(&sha256(&block));
        assert_eq!(fsverity_sha256_digest(data), sha256(&descriptor));

        // Two blocks: root = SHA-256(padded SHA-256(block0) || SHA-256(block1)).
        let big: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let mut l0 = vec![0u8; 4096];
        l0.copy_from_slice(&big[..4096]);
        let mut l1 = vec![0u8; 4096];
        l1[..big.len() - 4096].copy_from_slice(&big[4096..]);
        let mut level1 = vec![0u8; 4096];
        level1[..32].copy_from_slice(&sha256(&l0));
        level1[32..64].copy_from_slice(&sha256(&l1));
        let mut descriptor = [0u8; 256];
        descriptor[0] = 1;
        descriptor[1] = 1;
        descriptor[2] = 12;
        descriptor[8..16].copy_from_slice(&(big.len() as u64).to_le_bytes());
        descriptor[16..48].copy_from_slice(&sha256(&level1));
        assert_eq!(fsverity_sha256_digest(&big), sha256(&descriptor));
    }

    #[test]
    fn digest_path_layout() {
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = i as u8;
        }
        let p = digest_to_path(&d);
        assert_eq!(p.len(), 64 + 1);
        assert_eq!(&p[..2], "00");
        assert_eq!(p.as_bytes()[2], b'/');
        assert_eq!(&p[3..5], "01");
    }

    #[test]
    fn xattr_prefix_and_filter() {
        assert_eq!(xattr_prefix_index("user.foo"), (1, "foo"));
        assert_eq!(
            xattr_prefix_index("trusted.overlay.metacopy"),
            (4, "overlay.metacopy")
        );
        assert_eq!(xattr_prefix_index("system.posix_acl_access"), (2, ""));
        assert_eq!(xattr_prefix_index("security.selinux"), (6, "selinux"));
        assert_eq!(xattr_prefix_index("other.name"), (0, "other.name"));
        // The kernel's ACL shortcut expects these filter bits.
        let filter = xattr_name_filter(&[
            ("system.posix_acl_default".to_owned(), Vec::new()),
            ("system.posix_acl_access".to_owned(), Vec::new()),
        ]);
        let bitmask: u32 = (1 << 21) | (1 << 30);
        assert_eq!(!filter & bitmask, bitmask);
    }
}
