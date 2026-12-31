//! Pure-Rust SquashFS 4.0 reader for `limni convert`.
//!
//! Reads the little-endian SquashFS 4.0 format as written by
//! `mksquashfs` (squashfs-tools): the 96-byte superblock, compressed
//! metadata blocks (inode / directory / fragment / id / xattr tables),
//! regular-file data blocks and fragments, symlinks, hardlinks
//! (multiple directory entries naming one inode), devices / FIFOs /
//! sockets, and extended attributes.
//!
//! Supported block compressors: zlib (gzip), xz, lz4, zstd. LZMA and
//! LZO images are refused with a named error instead of being
//! misread. Big-endian images (`sqsh` magic) are refused.
//!
//! The reader never writes: [`SquashFs::entries`] walks the tree in
//! deterministic (sorted) name order and returns one [`Entry`] per
//! path; file contents stream through [`SquashFs::file_reader`].
//!
//! Format reference: Linux `fs/squashfs` (`squashfs_fs.h` and the
//! reader sources) and the squashfs-tools on-disk layout.

use std::cell::{OnceCell, RefCell};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::rc::Rc;

/// SquashFS superblock length in bytes.
const SUPERBLOCK_LEN: usize = 96;
/// Uncompressed metadata block size (`SQUASHFS_METADATA_SIZE`).
const METADATA_SIZE: usize = 8192;
/// Bit 15 of a metadata block header: block is stored uncompressed.
const METADATA_UNCOMPRESSED_BIT: u16 = 1 << 15;
/// Bit 24 of a data / fragment block size: block is stored uncompressed.
const DATA_UNCOMPRESSED_BIT: u32 = 1 << 24;
/// Maximum size of a SquashFS data block (`SQUASHFS_FILE_MAX_SIZE`).
const MAX_BLOCK_SIZE: u32 = 1 << 20;
/// Maximum length of a directory entry name (`SQUASHFS_DISK_NAME_LEN`).
const MAX_NAME_LEN: usize = 255;
/// Maximum filename length accepted by the reader (`SQUASHFS_NAME_LEN`).
const MAX_SYMLINK_LEN: usize = 4096;
/// Sentinel: inode has no fragment.
const INVALID_FRAG: u32 = 0xFFFF_FFFF;
/// Sentinel: inode has no xattrs.
const INVALID_XATTR: u32 = 0xFFFF_FFFF;
/// Sentinel: table not present.
const INVALID_TABLE: u64 = u64::MAX;
/// Little-endian magic (`"hsqs"`).
const MAGIC_LE: u32 = 0x7371_7368;
/// Big-endian magic (`"sqsh"`).
const MAGIC_BE: u32 = 0x6873_7173;

/// SquashFS inode types (the extended variants are +7).
const TYPE_DIR: u16 = 1;
const TYPE_REG: u16 = 2;
const TYPE_SYMLINK: u16 = 3;
const TYPE_BLKDEV: u16 = 4;
const TYPE_CHRDEV: u16 = 5;
const TYPE_FIFO: u16 = 6;
const TYPE_SOCKET: u16 = 7;
const TYPE_LDIR: u16 = 8;
const TYPE_LREG: u16 = 9;
const TYPE_LSYMLINK: u16 = 10;
const TYPE_LBLKDEV: u16 = 11;
const TYPE_LCHRDEV: u16 = 12;
const TYPE_LFIFO: u16 = 13;
const TYPE_LSOCKET: u16 = 14;

/// Reader error: a human-readable description of the malformed or
/// unsupported image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquashFsError(String);

impl SquashFsError {
    fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

impl fmt::Display for SquashFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SquashFsError {}

type Result<T> = std::result::Result<T, SquashFsError>;

fn corrupt(what: &str, reason: impl Into<String>) -> SquashFsError {
    SquashFsError::new(format!("squashfs: {what}: {}", reason.into()))
}

/// Block compression algorithm recorded in the superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    /// zlib DEFLATE (RFC 1950) — `mksquashfs -comp gzip`.
    Zlib,
    /// LZMA (not supported by this reader).
    Lzma,
    /// LZO (not supported by this reader).
    Lzo,
    /// XZ container (LZMA2).
    Xz,
    /// Raw LZ4 block format.
    Lz4,
    /// Zstandard frame.
    Zstd,
}

impl Compression {
    fn from_id(id: u16) -> Result<Self> {
        match id {
            1 => Ok(Self::Zlib),
            2 => Ok(Self::Lzma),
            3 => Ok(Self::Lzo),
            4 => Ok(Self::Xz),
            5 => Ok(Self::Lz4),
            6 => Ok(Self::Zstd),
            other => Err(SquashFsError::new(format!(
                "squashfs: unknown compression id {other}"
            ))),
        }
    }

    /// Human name of the compressor.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Zlib => "gzip",
            Self::Lzma => "lzma",
            Self::Lzo => "lzo",
            Self::Xz => "xz",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }

    /// Whether this build can decode blocks compressed with this
    /// algorithm (zlib, xz, lz4, zstd).
    #[must_use]
    pub const fn supported(self) -> bool {
        matches!(self, Self::Zlib | Self::Xz | Self::Lz4 | Self::Zstd)
    }
}

/// Parsed SquashFS 4.0 superblock.
#[derive(Clone, Copy, Debug)]
pub struct Superblock {
    /// Total inode count.
    pub inodes: u32,
    /// Image creation time (Unix seconds).
    pub mkfs_time: u32,
    /// Data block size in bytes (4096..=1 MiB, power of two).
    pub block_size: u32,
    /// log2 of `block_size`.
    pub block_log: u16,
    /// Fragment count.
    pub fragments: u32,
    /// Compression algorithm.
    pub compression: Compression,
    /// Filesystem flags.
    pub flags: u16,
    /// Number of uid/gid table entries.
    pub no_ids: u16,
    /// Major version (must be 4).
    pub major: u16,
    /// Minor version (must be 0).
    pub minor: u16,
    /// Root inode reference.
    pub root_inode: u64,
    /// Bytes of the image actually used.
    pub bytes_used: u64,
    /// Start of the id index table.
    pub id_table_start: u64,
    /// Start of the xattr id table (`u64::MAX` when absent).
    pub xattr_id_table_start: u64,
    /// Start of the inode table.
    pub inode_table_start: u64,
    /// Start of the directory table.
    pub directory_table_start: u64,
    /// Start of the fragment table.
    pub fragment_table_start: u64,
    /// Start of the export lookup table.
    pub lookup_table_start: u64,
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le64(b: &[u8], off: usize) -> u64 {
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

fn parse_superblock(data: &[u8]) -> Result<Superblock> {
    if data.len() < SUPERBLOCK_LEN {
        return Err(corrupt(
            "superblock",
            format!(
                "image is {} bytes, need at least {SUPERBLOCK_LEN}",
                data.len()
            ),
        ));
    }
    let magic = le32(data, 0);
    if magic == MAGIC_BE {
        return Err(SquashFsError::new(
            "squashfs: big-endian SquashFS images are not supported",
        ));
    }
    if magic != MAGIC_LE {
        return Err(SquashFsError::new("squashfs: bad superblock magic"));
    }
    let compression = Compression::from_id(le16(data, 20))?;
    let major = le16(data, 28);
    let minor = le16(data, 30);
    if major != 4 || minor != 0 {
        return Err(SquashFsError::new(format!(
            "squashfs: unsupported version {major}.{minor} (only 4.0 is supported)"
        )));
    }
    let block_size = le32(data, 12);
    let block_log = le16(data, 22);
    if block_size == 0
        || block_size > MAX_BLOCK_SIZE
        || !block_size.is_power_of_two()
        || block_size != 1u32.checked_shl(u32::from(block_log)).unwrap_or(0)
    {
        return Err(corrupt(
            "superblock",
            format!("inconsistent block size {block_size} / block_log {block_log}"),
        ));
    }
    let sb = Superblock {
        inodes: le32(data, 4),
        mkfs_time: le32(data, 8),
        block_size,
        block_log,
        fragments: le32(data, 16),
        compression,
        flags: le16(data, 24),
        no_ids: le16(data, 26),
        major,
        minor,
        root_inode: le64(data, 32),
        bytes_used: le64(data, 40),
        id_table_start: le64(data, 48),
        xattr_id_table_start: le64(data, 56),
        inode_table_start: le64(data, 64),
        directory_table_start: le64(data, 72),
        fragment_table_start: le64(data, 80),
        lookup_table_start: le64(data, 88),
    };
    if sb.bytes_used < SUPERBLOCK_LEN as u64 || sb.bytes_used > data.len() as u64 {
        return Err(corrupt(
            "superblock",
            format!(
                "bytes_used {} is outside the image ({} bytes)",
                sb.bytes_used,
                data.len()
            ),
        ));
    }
    if sb.inode_table_start >= sb.bytes_used
        || sb.directory_table_start >= sb.bytes_used
        || sb.inode_table_start > sb.directory_table_start
    {
        return Err(corrupt("superblock", "table offsets are out of order"));
    }
    if (sb.root_inode & 0xFFFF) as usize >= METADATA_SIZE {
        return Err(corrupt(
            "superblock",
            "root inode offset lies outside a metadata block",
        ));
    }
    if sb.no_ids == 0 {
        return Err(corrupt("superblock", "id table is empty (no_ids = 0)"));
    }
    Ok(sb)
}

fn decompress_block(compression: Compression, input: &[u8]) -> Result<Vec<u8>> {
    let result = match compression {
        Compression::Zlib => omnizip::libdeflate::decompress_zlib_unknown_len(input),
        Compression::Xz => omnizip::lzma::xz_decompress(input).map_err(|e| {
            omnizip::codecs::OmnizipError::Corrupt {
                codec: omnizip::codecs::CodecId::LZMA,
                reason: e.to_string(),
            }
        }),
        Compression::Lz4 => {
            // SquashFS stores a raw LZ4 block; the caller checks the
            // decoded length against what the format demands.
            omnizip::lz4::block::decompress_block(input, 0).map_err(|e| {
                omnizip::codecs::OmnizipError::Corrupt {
                    codec: omnizip::codecs::CodecId::LZ4,
                    reason: e.to_string(),
                }
            })
        }
        Compression::Zstd => omnizip::zstd::decompress(input, 0).map_err(|e| {
            omnizip::codecs::OmnizipError::Corrupt {
                codec: omnizip::codecs::CodecId::ZSTD,
                reason: e.to_string(),
            }
        }),
        other => {
            return Err(SquashFsError::new(format!(
                "squashfs: {} compression is not supported by the built-in reader",
                other.name()
            )))
        }
    };
    result.map_err(|e| {
        SquashFsError::new(format!(
            "squashfs: {} block decompression failed: {e}",
            compression.name()
        ))
    })
}

/// One decompressed metadata block plus the on-disk offset of the next
/// block in the same metadata stream.
#[derive(Clone)]
struct MetaBlock {
    data: Rc<Vec<u8>>,
    next: u64,
}

/// Cursor over a SquashFS metadata stream (inode table, directory
/// table, fragment / id / xattr tables). `block` is the absolute
/// on-disk offset of the current compressed metadata block; `offset`
/// is the position inside its decompressed bytes.
struct MetaCursor<'a, 'b> {
    fs: &'b SquashFs<'a>,
    block: u64,
    offset: usize,
    current: Option<MetaBlock>,
}

impl<'a, 'b> MetaCursor<'a, 'b> {
    fn new(fs: &'b SquashFs<'a>, block: u64, offset: usize) -> Self {
        Self {
            fs,
            block,
            offset,
            current: None,
        }
    }

    fn read_exact(&mut self, n: usize, what: &str) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n.min(4096));
        while out.len() < n {
            let mb = match &self.current {
                Some(mb) => mb.clone(),
                None => {
                    let mb = self.fs.meta_block(self.block)?;
                    self.current = Some(mb.clone());
                    mb
                }
            };
            if self.offset >= mb.data.len() {
                return Err(corrupt(what, "metadata offset past end of block"));
            }
            let take = (mb.data.len() - self.offset).min(n - out.len());
            out.extend_from_slice(&mb.data[self.offset..self.offset + take]);
            self.offset += take;
            if self.offset == mb.data.len() {
                self.block = mb.next;
                self.offset = 0;
                self.current = None;
            }
        }
        Ok(out)
    }

    fn read_u16(&mut self, what: &str) -> Result<u16> {
        let b = self.read_exact(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self, what: &str) -> Result<u32> {
        let b = self.read_exact(4, what)?;
        Ok(le32(&b, 0))
    }

    fn read_u64(&mut self, what: &str) -> Result<u64> {
        let b = self.read_exact(8, what)?;
        Ok(le64(&b, 0))
    }
}

/// Xattr id table header plus the uncompressed index array locating
/// the metadata blocks that hold the xattr id records.
#[derive(Clone, Debug)]
struct XattrTables {
    /// Byte offset of the first xattr metadata block ("xattr_table").
    table_start: u64,
    /// Number of xattr ids.
    ids: u32,
    /// Absolute on-disk offsets of the metadata blocks holding the
    /// xattr id records.
    index: Vec<u64>,
}

/// Parsed inode body.
#[derive(Clone, Debug)]
enum InodeBody {
    Dir {
        start_block: u32,
        offset: u16,
        file_size: u32,
    },
    Reg(FileData),
    Symlink {
        target: Vec<u8>,
    },
    Device {
        rdev: u32,
    },
    Ipc,
}

/// Parsed inode.
#[derive(Clone, Debug)]
struct Inode {
    inode_type: u16,
    mode: u16,
    uid_idx: u16,
    gid_idx: u16,
    mtime: u32,
    inode_number: u32,
    nlink: u32,
    xattr_index: Option<u32>,
    body: InodeBody,
}

/// File content location: the block list and optional fragment tail.
#[derive(Clone, Debug)]
pub struct FileData {
    start_block: u64,
    file_size: u64,
    fragment: u32,
    fragment_offset: u32,
    /// Per-block on-disk size entries (bit 24 = uncompressed, 0 =
    /// sparse hole).
    block_sizes: Vec<u32>,
    block_size: u32,
}

impl FileData {
    /// File size in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.file_size
    }
}

/// What a directory entry names.
#[derive(Clone, Debug)]
pub enum EntryType {
    /// A directory.
    Dir,
    /// A regular file whose content streams through
    /// [`SquashFs::file_reader`].
    File(FileData),
    /// A symbolic link target (stored raw, as bytes in the image).
    Symlink {
        /// Raw symlink target bytes.
        target: Vec<u8>,
    },
    /// A later name for an inode already seen at `target` (SquashFS
    /// hard links are multiple directory entries naming one inode).
    Hardlink {
        /// Path of the first occurrence in the walk.
        target: String,
    },
    /// A block or character device.
    Device {
        /// True for a character device, false for a block device.
        character: bool,
        /// Device number as stored (Linux `new_encode_dev` form).
        rdev: u32,
    },
    /// A named pipe (FIFO).
    Fifo,
    /// A Unix domain socket.
    Socket,
}

/// One filesystem entry in walk order (parents before children,
/// directory children sorted by name bytes).
#[derive(Clone, Debug)]
pub struct Entry {
    /// `/`-separated path relative to the image root; empty for the
    /// root directory.
    pub path: String,
    /// What the entry is.
    pub entry_type: EntryType,
    /// Unix mode (type bits + permission bits, as stored).
    pub mode: u16,
    /// Resolved owner uid.
    pub uid: u32,
    /// Resolved owner gid.
    pub gid: u32,
    /// Modification time (Unix seconds; SquashFS has no sub-second
    /// timestamps).
    pub mtime: u32,
    /// Hard-link count.
    pub nlink: u32,
    /// Extended attributes: full names (`user.*`, `trusted.*`,
    /// `security.*`) and raw values.
    pub xattrs: Vec<(String, Vec<u8>)>,
}

/// SquashFS image reader over an in-memory (typically mmap'd) image.
pub struct SquashFs<'a> {
    data: &'a [u8],
    sb: Superblock,
    meta_cache: RefCell<HashMap<u64, MetaBlock>>,
    id_index: OnceCell<Vec<u64>>,
    fragment_index: OnceCell<Vec<u64>>,
    fragment_blocks: RefCell<HashMap<u32, Rc<Vec<u8>>>>,
    xattr_tables: OnceCell<Option<XattrTables>>,
}

impl<'a> SquashFs<'a> {
    /// Parse and validate the superblock and open the image for
    /// reading. Refuses unsupported compressors, versions, and
    /// big-endian images.
    ///
    /// # Errors
    ///
    /// Returns [`SquashFsError`] when the superblock is malformed or
    /// names an unsupported format feature.
    pub fn open(data: &'a [u8]) -> Result<Self> {
        let sb = parse_superblock(data)?;
        if !sb.compression.supported() {
            return Err(SquashFsError::new(format!(
                "squashfs: {} compression is not supported by the built-in reader \
                 (supported: gzip, xz, lz4, zstd)",
                sb.compression.name()
            )));
        }
        Ok(Self {
            data,
            sb,
            meta_cache: RefCell::new(HashMap::new()),
            id_index: OnceCell::new(),
            fragment_index: OnceCell::new(),
            fragment_blocks: RefCell::new(HashMap::new()),
            xattr_tables: OnceCell::new(),
        })
    }

    /// The parsed superblock.
    #[must_use]
    pub const fn superblock(&self) -> &Superblock {
        &self.sb
    }

    fn slice(&self, off: u64, len: usize) -> Result<&'a [u8]> {
        let off_usize = usize::try_from(off)
            .map_err(|_| corrupt("image", format!("offset {off} exceeds address space")))?;
        let end = off_usize
            .checked_add(len)
            .ok_or_else(|| corrupt("image", "offset + length overflows"))?;
        self.data
            .get(off_usize..end)
            .ok_or_else(|| corrupt("image", format!("range {off}..{end} is out of bounds")))
    }

    /// Read and decompress (or fetch from cache) the metadata block at
    /// absolute offset `abs`. Metadata blocks are at most 8192 bytes
    /// uncompressed; the on-disk format is a 2-byte little-endian
    /// length (bit 15 = uncompressed) followed by the payload.
    fn meta_block(&self, abs: u64) -> Result<MetaBlock> {
        if let Some(mb) = self.meta_cache.borrow().get(&abs) {
            return Ok(mb.clone());
        }
        let header = self.slice(abs, 2)?;
        let raw = le16(header, 0);
        let uncompressed = raw & METADATA_UNCOMPRESSED_BIT != 0;
        let len = usize::from(raw & !METADATA_UNCOMPRESSED_BIT);
        if len == 0 {
            return Err(corrupt("metadata block", format!("zero length at {abs}")));
        }
        let payload = self.slice(abs + 2, len)?;
        let data = if uncompressed {
            payload.to_vec()
        } else {
            decompress_block(self.sb.compression, payload)?
        };
        if data.len() > METADATA_SIZE {
            return Err(corrupt(
                "metadata block",
                format!(
                    "decompressed to {} bytes (limit {METADATA_SIZE})",
                    data.len()
                ),
            ));
        }
        let mb = MetaBlock {
            data: Rc::new(data),
            next: abs + 2 + len as u64,
        };
        self.meta_cache.borrow_mut().insert(abs, mb.clone());
        Ok(mb)
    }

    /// Read `count` little-endian u64 table indexes at `start`.
    fn read_u64_array(&self, start: u64, count: usize, what: &str) -> Result<Vec<u64>> {
        let bytes = self.slice(start, count * 8)?;
        Ok((0..count).map(|i| le64(bytes, i * 8)).collect())
    }

    fn id_index(&self) -> Result<&[u64]> {
        if let Some(v) = self.id_index.get() {
            return Ok(v);
        }
        // id table index: ceil(no_ids * 4 / 8192) metadata blocks, one
        // u64 per block, starting at id_table_start.
        let blocks = (usize::from(self.sb.no_ids) * 4).div_ceil(METADATA_SIZE);
        let array = self.read_u64_array(self.sb.id_table_start, blocks, "id table")?;
        // OnceCell::get_or_init can't return Result; build outside the
        // closure and ignore a lost race (same value).
        let _ = self.id_index.set(array);
        Ok(self.id_index.get().expect("set above"))
    }

    fn resolve_id(&self, idx: u16) -> Result<u32> {
        if idx >= self.sb.no_ids {
            return Err(corrupt(
                "id table",
                format!("id index {idx} out of range (no_ids {})", self.sb.no_ids),
            ));
        }
        let bytes = usize::from(idx) * 4;
        let blocks = self.id_index()?;
        let block = blocks
            .get(bytes / METADATA_SIZE)
            .ok_or_else(|| corrupt("id table", "index array too short"))?;
        let offset = bytes % METADATA_SIZE;
        let mut cur = MetaCursor::new(self, *block, offset);
        cur.read_u32("id table")
    }

    fn fragment_index(&self) -> Result<&[u64]> {
        if let Some(v) = self.fragment_index.get() {
            return Ok(v);
        }
        if self.sb.fragments == 0 {
            let _ = self.fragment_index.set(Vec::new());
            return Ok(self.fragment_index.get().expect("set above"));
        }
        let records = usize::try_from(self.sb.fragments)
            .map_err(|_| corrupt("fragment table", "fragment count exceeds usize"))?;
        let blocks = (records * 16).div_ceil(METADATA_SIZE);
        let array = self.read_u64_array(self.sb.fragment_table_start, blocks, "fragment table")?;
        let _ = self.fragment_index.set(array);
        Ok(self.fragment_index.get().expect("set above"))
    }

    /// Look up a fragment entry: the on-disk block offset and the
    /// size word (bit 24 = uncompressed).
    fn fragment_entry(&self, fragment: u32) -> Result<(u64, u32)> {
        if fragment >= self.sb.fragments {
            return Err(corrupt(
                "fragment table",
                format!("fragment {fragment} out of range ({})", self.sb.fragments),
            ));
        }
        let bytes = fragment as usize * 16;
        let index = self.fragment_index()?;
        let block = *index
            .get(bytes / METADATA_SIZE)
            .ok_or_else(|| corrupt("fragment table", "index array too short"))?;
        let offset = bytes % METADATA_SIZE;
        let mut cur = MetaCursor::new(self, block, offset);
        let hdr = cur.read_exact(16, "fragment table")?;
        Ok((le64(&hdr, 0), le32(&hdr, 8)))
    }

    /// Decode (and cache) the fragment block holding `fragment`'s tail
    /// data.
    fn fragment_block(&self, fragment: u32) -> Result<Rc<Vec<u8>>> {
        let (start_block, size_word) = self.fragment_entry(fragment)?;
        if let Some(cached) = self.fragment_blocks.borrow().get(&fragment) {
            return Ok(Rc::clone(cached));
        }
        let uncompressed = size_word & DATA_UNCOMPRESSED_BIT != 0;
        let len = usize::try_from(size_word & !DATA_UNCOMPRESSED_BIT)
            .map_err(|_| corrupt("fragment", "size exceeds usize"))?;
        if len == 0 || len > self.sb.block_size as usize {
            return Err(corrupt(
                "fragment",
                format!(
                    "invalid compressed size {len} (block size {})",
                    self.sb.block_size
                ),
            ));
        }
        if start_block >= self.sb.inode_table_start {
            return Err(corrupt("fragment", "data block overlaps metadata tables"));
        }
        let payload = self.slice(start_block, len)?;
        let decoded = if uncompressed {
            payload.to_vec()
        } else {
            decompress_block(self.sb.compression, payload)?
        };
        if decoded.len() > self.sb.block_size as usize {
            return Err(corrupt(
                "fragment",
                format!(
                    "decompressed to {} bytes (block size {})",
                    decoded.len(),
                    self.sb.block_size
                ),
            ));
        }
        let rc = Rc::new(decoded);
        self.fragment_blocks
            .borrow_mut()
            .insert(fragment, Rc::clone(&rc));
        Ok(rc)
    }

    /// Lazily parse the xattr id table (`None` when the image has no
    /// xattrs).
    fn xattr_tables(&self) -> Result<Option<&XattrTables>> {
        if let Some(v) = self.xattr_tables.get() {
            return Ok(v.as_ref());
        }
        let table = if self.sb.xattr_id_table_start == INVALID_TABLE {
            None
        } else {
            let start = self.sb.xattr_id_table_start;
            let hdr = self.slice(start, 16)?;
            let table_start = le64(hdr, 0);
            let ids = le32(hdr, 8);
            if ids == 0 {
                return Err(corrupt("xattr id table", "zero xattr ids"));
            }
            let index_start = start + 16;
            let blocks = (ids as usize * 16).div_ceil(METADATA_SIZE);
            let index = self.read_u64_array(index_start, blocks, "xattr id table")?;
            // The kernel requires the index array to run exactly to
            // bytes_used; mksquashfs puts it last.
            if index_start + blocks as u64 * 8 != self.sb.bytes_used {
                return Err(corrupt(
                    "xattr id table",
                    "index array does not end at bytes_used",
                ));
            }
            Some(XattrTables {
                table_start,
                ids,
                index,
            })
        };
        let _ = self.xattr_tables.set(table);
        Ok(self.xattr_tables.get().expect("set above").as_ref())
    }

    /// Read the xattr list of an inode with xattr id `index`.
    fn read_xattrs(&self, index: u32) -> Result<Vec<(String, Vec<u8>)>> {
        if index == INVALID_XATTR {
            return Ok(Vec::new());
        }
        let tables = self.xattr_tables()?.ok_or_else(|| {
            corrupt(
                "xattr",
                "inode references xattrs but the image has no xattr table",
            )
        })?;
        if index >= tables.ids {
            return Err(corrupt(
                "xattr id table",
                format!("xattr id {index} out of range ({})", tables.ids),
            ));
        }
        let bytes = index as usize * 16;
        let block = *tables
            .index
            .get(bytes / METADATA_SIZE)
            .ok_or_else(|| corrupt("xattr id table", "index array too short"))?;
        let offset = bytes % METADATA_SIZE;
        let mut cur = MetaCursor::new(self, block, offset);
        let rec = cur.read_exact(16, "xattr id table")?;
        let xattr_ref = le64(&rec, 0);
        let count = le32(&rec, 8);
        // A value count cannot exceed the byte size of the xattr block.
        let size = le32(&rec, 12);
        if count == 0 || count > size {
            return Err(corrupt(
                "xattr id table",
                format!("invalid xattr count {count} / size {size}"),
            ));
        }
        let mut cur = MetaCursor::new(
            self,
            tables.table_start + (xattr_ref >> 16),
            (xattr_ref & 0xFFFF) as usize,
        );
        let mut out = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let hdr = cur.read_exact(4, "xattr entry")?;
            let xattr_type = le16(&hdr, 0);
            let name_len = usize::from(le16(&hdr, 2));
            if xattr_type & !0x01FF != 0 {
                return Err(corrupt(
                    "xattr entry",
                    format!("unknown xattr type 0x{xattr_type:04x}"),
                ));
            }
            let name = cur.read_exact(name_len, "xattr name")?;
            let name = String::from_utf8(name)
                .map_err(|_| corrupt("xattr entry", "xattr name is not UTF-8"))?;
            let prefix = match xattr_type & 0xFF {
                0 => "user.",
                1 => "trusted.",
                2 => "security.",
                other => {
                    return Err(corrupt(
                        "xattr entry",
                        format!("unknown xattr prefix {other}"),
                    ))
                }
            };
            let value = if xattr_type & 0x0100 != 0 {
                // Out-of-line value: the value bytes are stored at
                // another xattr-metadata location referenced by a
                // 64-bit pointer.
                let val_ref_bytes = cur.read_exact(12, "xattr value reference")?;
                let val_ref = le64(&val_ref_bytes[4..], 0);
                let mut vcur = MetaCursor::new(
                    self,
                    tables.table_start + (val_ref >> 16),
                    (val_ref & 0xFFFF) as usize,
                );
                let vsize = vcur.read_u32("xattr value")? as usize;
                vcur.read_exact(vsize, "xattr value")?
            } else {
                let vsize = cur.read_u32("xattr value")? as usize;
                cur.read_exact(vsize, "xattr value")?
            };
            out.push((format!("{prefix}{name}"), value));
        }
        Ok(out)
    }

    fn parse_inode(&self, inode_ref: u64) -> Result<Inode> {
        let block = self.sb.inode_table_start + (inode_ref >> 16);
        let offset = (inode_ref & 0xFFFF) as usize;
        let mut cur = MetaCursor::new(self, block, offset);
        let base = cur.read_exact(16, "inode header")?;
        let inode_type = le16(&base, 0);
        let mode = le16(&base, 2);
        let uid_idx = le16(&base, 4);
        let gid_idx = le16(&base, 6);
        let mtime = le32(&base, 8);
        let inode_number = le32(&base, 12);
        let mut nlink: u32 = 1;
        let mut xattr_index = None;
        let body = match inode_type {
            TYPE_DIR => {
                let b = cur.read_exact(16, "dir inode")?;
                let start_block = le32(&b, 0);
                nlink = le32(&b, 4);
                let file_size = u32::from(le16(&b, 8));
                let dir_offset = le16(&b, 10);
                if file_size < 3 {
                    return Err(corrupt("dir inode", "directory size below 3"));
                }
                InodeBody::Dir {
                    start_block,
                    offset: dir_offset,
                    file_size,
                }
            }
            TYPE_LDIR => {
                let b = cur.read_exact(24, "long dir inode")?;
                nlink = le32(&b, 0);
                let file_size = le32(&b, 4);
                let start_block = le32(&b, 8);
                let _parent = le32(&b, 12);
                let _index_count = le16(&b, 16);
                let dir_offset = le16(&b, 18);
                xattr_index = Some(le32(&b, 20));
                if file_size < 3 {
                    return Err(corrupt("long dir inode", "directory size below 3"));
                }
                InodeBody::Dir {
                    start_block,
                    offset: dir_offset,
                    file_size,
                }
            }
            TYPE_REG => {
                let b = cur.read_exact(16, "file inode")?;
                let start_block = u64::from(le32(&b, 0));
                let fragment = le32(&b, 4);
                let fragment_offset = le32(&b, 8);
                let file_size = u64::from(le32(&b, 12));
                let block_sizes = self.read_block_sizes(&mut cur, file_size, fragment)?;
                InodeBody::Reg(FileData {
                    start_block,
                    file_size,
                    fragment,
                    fragment_offset,
                    block_sizes,
                    block_size: self.sb.block_size,
                })
            }
            TYPE_LREG => {
                let b = cur.read_exact(40, "long file inode")?;
                let start_block = le64(&b, 0);
                let file_size = le64(&b, 8);
                let _sparse = le64(&b, 16);
                nlink = le32(&b, 24);
                let fragment = le32(&b, 28);
                let fragment_offset = le32(&b, 32);
                xattr_index = Some(le32(&b, 36));
                let block_sizes = self.read_block_sizes(&mut cur, file_size, fragment)?;
                InodeBody::Reg(FileData {
                    start_block,
                    file_size,
                    fragment,
                    fragment_offset,
                    block_sizes,
                    block_size: self.sb.block_size,
                })
            }
            TYPE_SYMLINK | TYPE_LSYMLINK => {
                let b = cur.read_exact(8, "symlink inode")?;
                nlink = le32(&b, 0);
                let size = le32(&b, 4) as usize;
                if size > MAX_SYMLINK_LEN {
                    return Err(corrupt("symlink inode", "symlink target is too long"));
                }
                let target = cur.read_exact(size, "symlink target")?;
                if inode_type == TYPE_LSYMLINK {
                    xattr_index = Some(cur.read_u32("symlink inode")?);
                }
                InodeBody::Symlink { target }
            }
            TYPE_BLKDEV | TYPE_CHRDEV => {
                let b = cur.read_exact(8, "device inode")?;
                nlink = le32(&b, 0);
                InodeBody::Device { rdev: le32(&b, 4) }
            }
            TYPE_LBLKDEV | TYPE_LCHRDEV => {
                let b = cur.read_exact(12, "long device inode")?;
                nlink = le32(&b, 0);
                let rdev = le32(&b, 4);
                xattr_index = Some(le32(&b, 8));
                InodeBody::Device { rdev }
            }
            TYPE_FIFO | TYPE_SOCKET => {
                nlink = cur.read_u32("ipc inode")?;
                InodeBody::Ipc
            }
            TYPE_LFIFO | TYPE_LSOCKET => {
                nlink = cur.read_u32("long ipc inode")?;
                xattr_index = Some(cur.read_u32("long ipc inode")?);
                InodeBody::Ipc
            }
            other => return Err(corrupt("inode", format!("unknown inode type {other}"))),
        };
        Ok(Inode {
            inode_type,
            mode,
            uid_idx,
            gid_idx,
            mtime,
            inode_number,
            nlink,
            xattr_index,
            body,
        })
    }

    fn read_block_sizes(
        &self,
        cur: &mut MetaCursor<'a, '_>,
        file_size: u64,
        fragment: u32,
    ) -> Result<Vec<u32>> {
        let bs = u64::from(self.sb.block_size);
        let blocks = if fragment == INVALID_FRAG {
            file_size.div_ceil(bs)
        } else {
            file_size / bs
        };
        if blocks > 1 << 22 {
            return Err(corrupt("file inode", "block list is implausibly long"));
        }
        let blocks = usize::try_from(blocks)
            .map_err(|_| corrupt("file inode", "block count exceeds usize"))?;
        let raw = cur.read_exact(blocks * 4, "block list")?;
        let mut out = Vec::with_capacity(blocks);
        for i in 0..blocks {
            let size = le32(&raw, i * 4);
            // Kernel `squashfs_block_size`: the size without the
            // uncompressed bit must fit a block, and a block may not
            // be "zero bytes compressed".
            if (size & !DATA_UNCOMPRESSED_BIT) > self.sb.block_size || size == DATA_UNCOMPRESSED_BIT
            {
                return Err(corrupt(
                    "block list",
                    format!("invalid block size word 0x{size:08x}"),
                ));
            }
            out.push(size);
        }
        Ok(out)
    }

    /// Read the entries of a directory inode.
    fn read_dir(&self, inode: &Inode) -> Result<Vec<(String, u64)>> {
        let (start_block, offset, file_size) = match &inode.body {
            InodeBody::Dir {
                start_block,
                offset,
                file_size,
            } => (*start_block, *offset, *file_size),
            _ => return Err(corrupt("directory", "inode is not a directory")),
        };
        let total = usize::try_from(file_size)
            .map_err(|_| corrupt("directory", "size exceeds usize"))?
            .checked_sub(3)
            .ok_or_else(|| corrupt("directory", "directory size below 3"))?;
        let mut cur = MetaCursor::new(
            self,
            self.sb.directory_table_start + u64::from(start_block),
            usize::from(offset),
        );
        let mut out = Vec::new();
        let mut consumed = 0usize;
        while consumed < total {
            if total - consumed < 12 {
                return Err(corrupt("directory", "truncated directory header"));
            }
            let hdr = cur.read_exact(12, "directory")?;
            consumed += 12;
            let count = le32(&hdr, 0)
                .checked_add(1)
                .ok_or_else(|| corrupt("directory", "entry count overflow"))?;
            if count > 256 {
                return Err(corrupt(
                    "directory",
                    format!("directory header count {count} exceeds 256"),
                ));
            }
            let start_block = le32(&hdr, 4);
            for _ in 0..count {
                if total - consumed < 8 {
                    return Err(corrupt("directory", "truncated directory entry"));
                }
                let e = cur.read_exact(8, "directory")?;
                consumed += 8;
                let inode_offset = le16(&e, 0);
                let name_size = usize::from(le16(&e, 6))
                    .checked_add(1)
                    .ok_or_else(|| corrupt("directory", "name length overflow"))?;
                if name_size > MAX_NAME_LEN + 1 || total - consumed < name_size {
                    return Err(corrupt("directory", "invalid name length"));
                }
                let name_bytes = cur.read_exact(name_size, "directory name")?;
                consumed += name_size;
                if name_bytes.contains(&0) || name_bytes.contains(&b'/') {
                    return Err(corrupt("directory", "entry name contains NUL or '/'"));
                }
                let name = String::from_utf8(name_bytes)
                    .map_err(|_| corrupt("directory", "entry name is not UTF-8"))?;
                let inode_ref = (u64::from(start_block) << 16) | u64::from(inode_offset);
                out.push((name, inode_ref));
            }
        }
        if consumed != total {
            return Err(corrupt(
                "directory",
                "directory size disagrees with its records",
            ));
        }
        Ok(out)
    }

    fn entry_from_inode(&self, path: String, inode_ref: u64, inode: &Inode) -> Result<EntryType> {
        let _ = (path, inode_ref);
        Ok(match &inode.body {
            InodeBody::Dir { .. } => EntryType::Dir,
            InodeBody::Reg(data) => EntryType::File(data.clone()),
            InodeBody::Symlink { target } => EntryType::Symlink {
                target: target.clone(),
            },
            InodeBody::Device { rdev } => EntryType::Device {
                character: inode.inode_type == TYPE_CHRDEV || inode.inode_type == TYPE_LCHRDEV,
                rdev: *rdev,
            },
            InodeBody::Ipc => {
                if inode.inode_type == TYPE_FIFO || inode.inode_type == TYPE_LFIFO {
                    EntryType::Fifo
                } else {
                    EntryType::Socket
                }
            }
        })
    }

    /// Walk the tree from the root, returning one [`Entry`] per path in
    /// pre-order with directory children sorted by name. The root
    /// directory is the first entry (empty `path`).
    ///
    /// # Errors
    ///
    /// Returns [`SquashFsError`] on malformed metadata or unsupported
    /// features (e.g. non-UTF-8 entry names).
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut seen: HashMap<u64, String> = HashMap::new();
        self.walk_dir("", self.sb.root_inode, &mut out, &mut seen)?;
        Ok(out)
    }

    fn walk_dir(
        &self,
        path: &str,
        inode_ref: u64,
        out: &mut Vec<Entry>,
        seen: &mut HashMap<u64, String>,
    ) -> Result<()> {
        let inode = self.parse_inode(inode_ref)?;
        if !matches!(inode.body, InodeBody::Dir { .. }) {
            return Err(corrupt(
                "tree",
                format!("{path:?} does not name a directory"),
            ));
        }
        let uid = self.resolve_id(inode.uid_idx)?;
        let gid = self.resolve_id(inode.gid_idx)?;
        let xattrs = self.read_xattrs(inode.xattr_index.unwrap_or(INVALID_XATTR))?;
        out.push(Entry {
            path: path.to_owned(),
            entry_type: EntryType::Dir,
            mode: inode.mode,
            uid,
            gid,
            mtime: inode.mtime,
            nlink: inode.nlink,
            xattrs,
        });
        let mut children = self.read_dir(&inode)?;
        children.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        for (name, child_ref) in children {
            let child_path = if path.is_empty() {
                name
            } else {
                format!("{path}/{name}")
            };
            let child = self.parse_inode(child_ref)?;
            let uid = self.resolve_id(child.uid_idx)?;
            let gid = self.resolve_id(child.gid_idx)?;
            if matches!(child.body, InodeBody::Dir { .. }) {
                if seen.contains_key(&child_ref) {
                    return Err(corrupt(
                        "tree",
                        format!("directory {child_path:?} is hard-linked"),
                    ));
                }
                seen.insert(child_ref, child_path.clone());
                self.walk_dir(&child_path, child_ref, out, seen)?;
                continue;
            }
            if let Some(first) = seen.get(&child_ref) {
                out.push(Entry {
                    path: child_path,
                    entry_type: EntryType::Hardlink {
                        target: first.clone(),
                    },
                    mode: child.mode,
                    uid,
                    gid,
                    mtime: child.mtime,
                    nlink: child.nlink,
                    xattrs: Vec::new(),
                });
                continue;
            }
            seen.insert(child_ref, child_path.clone());
            let entry_type = self.entry_from_inode(child_path.clone(), child_ref, &child)?;
            let xattrs = self.read_xattrs(child.xattr_index.unwrap_or(INVALID_XATTR))?;
            out.push(Entry {
                path: child_path,
                entry_type,
                mode: child.mode,
                uid,
                gid,
                mtime: child.mtime,
                nlink: child.nlink,
                xattrs,
            });
        }
        Ok(())
    }

    /// Open a streaming reader over a regular file's decoded bytes.
    #[must_use]
    pub fn file_reader(&'a self, data: &FileData) -> FileReader<'a> {
        let block_size = data.block_size as usize;
        let bs = data.block_size as u64;
        let tail_len = if data.fragment != INVALID_FRAG {
            (data.file_size % bs) as usize
        } else {
            0
        };
        FileReader {
            fs: self,
            data: data.clone(),
            block_size,
            next_block: 0,
            tail_len,
            tail_emitted: false,
            cur: Vec::new(),
            cur_pos: 0,
            block_prefix: 0,
        }
    }
}

/// Streaming reader over one SquashFS regular file: concatenates the
/// decoded data blocks (or zero-fills sparse blocks) and the fragment
/// tail.
pub struct FileReader<'a> {
    fs: &'a SquashFs<'a>,
    data: FileData,
    block_size: usize,
    next_block: usize,
    tail_len: usize,
    tail_emitted: bool,
    cur: Vec<u8>,
    cur_pos: usize,
    /// On-disk offset of the next data block.
    block_prefix: u64,
}

impl FileReader<'_> {
    /// Load the next chunk (data block or fragment tail) into `cur`.
    /// Returns false at end of file.
    fn refill(&mut self) -> Result<bool> {
        self.cur.clear();
        self.cur_pos = 0;
        if self.next_block < self.data.block_sizes.len() {
            let i = self.next_block;
            self.next_block += 1;
            let size_word = self.data.block_sizes[i];
            let bs = u64::from(self.data.block_size);
            let block_len = usize::try_from((self.data.file_size - i as u64 * bs).min(bs))
                .expect("bounded by block size");
            let compressed_size = (size_word & !DATA_UNCOMPRESSED_BIT) as usize;
            let uncompressed = size_word & DATA_UNCOMPRESSED_BIT != 0;
            if size_word == 0 {
                // Sparse hole: zeros without any on-disk bytes.
                self.cur.resize(block_len, 0);
                return Ok(true);
            }
            let off = self.data.start_block + self.block_prefix;
            if off >= self.fs.sb.inode_table_start {
                return Err(corrupt("file data", "data block overlaps metadata tables"));
            }
            let payload = self.fs.slice(off, compressed_size)?;
            self.block_prefix += compressed_size as u64;
            let decoded = if uncompressed {
                payload.to_vec()
            } else {
                decompress_block(self.fs.sb.compression, payload)?
            };
            if decoded.len() != block_len {
                return Err(corrupt(
                    "file data",
                    format!(
                        "block {i} decompressed to {} bytes, expected {block_len}",
                        decoded.len()
                    ),
                ));
            }
            self.cur = decoded;
            return Ok(true);
        }
        if self.tail_len > 0 && !self.tail_emitted {
            self.tail_emitted = true;
            let fragment = self.fs.fragment_block(self.data.fragment)?;
            let start = self.data.fragment_offset as usize;
            let end = start
                .checked_add(self.tail_len)
                .ok_or_else(|| corrupt("fragment", "fragment offset overflow"))?;
            let bytes = fragment
                .get(start..end)
                .ok_or_else(|| corrupt("fragment", "fragment tail lies outside its block"))?;
            self.cur = bytes.to_vec();
            return Ok(true);
        }
        Ok(false)
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.cur_pos >= self.cur.len() {
            let more = self
                .refill()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if !more {
                return Ok(0);
            }
        }
        let n = (self.cur.len() - self.cur_pos).min(buf.len());
        buf[..n].copy_from_slice(&self.cur[self.cur_pos..self.cur_pos + n]);
        self.cur_pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a small valid SquashFS 4.0 image in memory (uncompressed
    /// metadata and data blocks; one id, no fragments, no xattrs):
    /// root directory holding `hello.txt`, a hard link `hard` to it,
    /// and a symlink `link` -> `hello.x`.
    fn test_image() -> Vec<u8> {
        const DATA_OFF: usize = 96;
        let probe = b"hello squashfs\n";
        let inode_table_start = DATA_OFF + probe.len();

        // --- inode metadata payload ---
        // Root directory inode (DIR, 32 bytes) at offset 0.
        let mut dir_bytes = Vec::new();
        dir_bytes.extend_from_slice(&2u32.to_le_bytes()); // count - 1
        dir_bytes.extend_from_slice(&0u32.to_le_bytes()); // start_block (inode table block 0)
        dir_bytes.extend_from_slice(&1u32.to_le_bytes()); // base inode number
        let entries = [
            ("hard", 32u16, 0i16, 1u16),
            ("hello.txt", 32u16, 0i16, 1u16),
            ("link", 92u16, 1i16, 3u16),
        ];
        for (name, off, delta, etype) in entries {
            dir_bytes.extend_from_slice(&off.to_le_bytes());
            dir_bytes.extend_from_slice(&delta.to_le_bytes());
            dir_bytes.extend_from_slice(&etype.to_le_bytes());
            dir_bytes.extend_from_slice(&((name.len() - 1) as u16).to_le_bytes());
            // SquashFS dir entries carry their name inline.
            dir_bytes.extend_from_slice(name.as_bytes());
        }
        assert_eq!(dir_bytes.len(), 53);

        let mut root_inode = Vec::new();
        root_inode.extend_from_slice(&TYPE_DIR.to_le_bytes());
        root_inode.extend_from_slice(&0o040755u16.to_le_bytes());
        root_inode.extend_from_slice(&0u16.to_le_bytes());
        root_inode.extend_from_slice(&0u16.to_le_bytes());
        root_inode.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        root_inode.extend_from_slice(&1u32.to_le_bytes());
        root_inode.extend_from_slice(&0u32.to_le_bytes()); // dir start_block
        root_inode.extend_from_slice(&3u32.to_le_bytes()); // nlink
        root_inode.extend_from_slice(&((dir_bytes.len() + 3) as u16).to_le_bytes());
        root_inode.extend_from_slice(&0u16.to_le_bytes()); // dir offset
        root_inode.extend_from_slice(&0u32.to_le_bytes()); // parent
        assert_eq!(root_inode.len(), 32);

        // Long regular file inode (LREG, 56 bytes) at offset 32.
        let mut file_inode = Vec::new();
        file_inode.extend_from_slice(&TYPE_LREG.to_le_bytes());
        file_inode.extend_from_slice(&0o100644u16.to_le_bytes());
        file_inode.extend_from_slice(&0u16.to_le_bytes());
        file_inode.extend_from_slice(&0u16.to_le_bytes());
        file_inode.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        file_inode.extend_from_slice(&1u32.to_le_bytes());
        file_inode.extend_from_slice(&(DATA_OFF as u64).to_le_bytes());
        file_inode.extend_from_slice(&(probe.len() as u64).to_le_bytes());
        file_inode.extend_from_slice(&0u64.to_le_bytes()); // sparse
        file_inode.extend_from_slice(&2u32.to_le_bytes()); // nlink
        file_inode.extend_from_slice(&INVALID_FRAG.to_le_bytes());
        file_inode.extend_from_slice(&0u32.to_le_bytes()); // fragment offset
        file_inode.extend_from_slice(&INVALID_XATTR.to_le_bytes());
        // Block list: one uncompressed data block of probe.len() bytes.
        file_inode.extend_from_slice(&((probe.len() as u32) | DATA_UNCOMPRESSED_BIT).to_le_bytes());
        assert_eq!(file_inode.len(), 60);

        // Symlink inode at offset 92.
        let mut link_inode = Vec::new();
        link_inode.extend_from_slice(&TYPE_SYMLINK.to_le_bytes());
        link_inode.extend_from_slice(&0o120777u16.to_le_bytes());
        link_inode.extend_from_slice(&0u16.to_le_bytes());
        link_inode.extend_from_slice(&0u16.to_le_bytes());
        link_inode.extend_from_slice(&1_700_000_001u32.to_le_bytes());
        link_inode.extend_from_slice(&2u32.to_le_bytes());
        link_inode.extend_from_slice(&1u32.to_le_bytes()); // nlink
        link_inode.extend_from_slice(&7u32.to_le_bytes()); // symlink size
        link_inode.extend_from_slice(b"hello.x");

        let mut inode_payload = Vec::new();
        inode_payload.extend_from_slice(&root_inode);
        inode_payload.extend_from_slice(&file_inode);
        inode_payload.extend_from_slice(&link_inode);

        // --- assemble ---
        let mut image = vec![0u8; 96];
        image.extend_from_slice(probe); // data block at DATA_OFF
        assert_eq!(image.len(), inode_table_start);

        let inode_block = |payload: &[u8]| -> Vec<u8> {
            let mut block = Vec::with_capacity(payload.len() + 2);
            block.extend_from_slice(
                &((payload.len() as u16) | METADATA_UNCOMPRESSED_BIT).to_le_bytes(),
            );
            block.extend_from_slice(payload);
            block
        };
        image.extend_from_slice(&inode_block(&inode_payload));
        let directory_table_start = image.len();
        image.extend_from_slice(&inode_block(&dir_bytes));
        let id_block_abs = image.len() as u64;
        image.extend_from_slice(&inode_block(&0u32.to_le_bytes()));
        let id_index_abs = image.len() as u64;
        image.extend_from_slice(&id_block_abs.to_le_bytes());
        let bytes_used = image.len() as u64;

        // --- superblock ---
        let mut sb = [0u8; 96];
        sb[0..4].copy_from_slice(&MAGIC_LE.to_le_bytes());
        sb[4..8].copy_from_slice(&3u32.to_le_bytes());
        sb[8..12].copy_from_slice(&1_700_000_000u32.to_le_bytes());
        sb[12..16].copy_from_slice(&4096u32.to_le_bytes());
        sb[20..22].copy_from_slice(&1u16.to_le_bytes());
        sb[22..24].copy_from_slice(&12u16.to_le_bytes());
        sb[26..28].copy_from_slice(&1u16.to_le_bytes());
        sb[28..30].copy_from_slice(&4u16.to_le_bytes());
        sb[32..40].copy_from_slice(&0u64.to_le_bytes());
        sb[40..48].copy_from_slice(&bytes_used.to_le_bytes());
        sb[48..56].copy_from_slice(&id_index_abs.to_le_bytes());
        sb[56..64].copy_from_slice(&INVALID_TABLE.to_le_bytes());
        sb[64..72].copy_from_slice(&(inode_table_start as u64).to_le_bytes());
        sb[72..80].copy_from_slice(&(directory_table_start as u64).to_le_bytes());
        sb[88..96].copy_from_slice(&INVALID_TABLE.to_le_bytes());
        image[0..96].copy_from_slice(&sb);
        image
    }

    #[test]
    fn opens_and_lists_a_tiny_image() {
        let img = test_image();
        let fs = SquashFs::open(&img).expect("open");
        assert_eq!(fs.superblock().inodes, 3);
        let entries = fs.entries().expect("entries");
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, vec!["", "hard", "hello.txt", "link"]);
        assert!(matches!(entries[0].entry_type, EntryType::Dir));
        // `hard` sorts before `hello.txt`; both name the same inode, so
        // the first occurrence is the file and the second a hardlink.
        let hello = match &entries[1].entry_type {
            EntryType::File(data) => data.clone(),
            other => panic!("expected file: {other:?}"),
        };
        assert!(
            matches!(entries[2].entry_type, EntryType::Hardlink { ref target } if target == "hard")
        );
        assert_eq!(hello.size(), 15);
        let mut content = Vec::new();
        fs.file_reader(&hello)
            .read_to_end(&mut content)
            .expect("read");
        assert_eq!(content, b"hello squashfs\n");
        assert!(
            matches!(&entries[3].entry_type, EntryType::Symlink { target } if target == b"hello.x")
        );
        assert_eq!(entries[0].mtime, 1_700_000_000);
        assert_eq!(entries[1].mtime, 1_700_000_000);
        assert_eq!(entries[1].mode & 0o7777, 0o644);
        assert_eq!(entries[1].nlink, 2);
        assert_eq!(entries[1].uid, 0);
        assert_eq!(entries[1].gid, 0);
        assert!(entries[0].xattrs.is_empty());
    }

    #[test]
    fn truncation_is_an_error_not_a_panic() {
        let img = test_image();
        for cut in [0, 4, 40, 96, 120, img.len() / 2, img.len() - 1] {
            let part = &img[..cut];
            let opened = SquashFs::open(part).and_then(|fs| fs.entries());
            assert!(opened.is_err(), "cut at {cut} must fail");
        }
    }

    #[test]
    fn rejects_bad_magic_and_unsupported_compression() {
        let mut img = test_image();
        img[0] = b'X';
        assert!(SquashFs::open(&img).is_err());
        let mut img = test_image();
        img[20..22].copy_from_slice(&3u16.to_le_bytes()); // lzo
        let err = SquashFs::open(&img).err().expect("lzo refused");
        assert!(err.to_string().contains("lzo"), "{err}");
        let mut img = test_image();
        img[20..22].copy_from_slice(&9u16.to_le_bytes());
        assert!(SquashFs::open(&img).is_err());
        let mut img = test_image();
        img[0..4].copy_from_slice(&MAGIC_BE.to_le_bytes());
        assert!(SquashFs::open(&img).is_err());
    }
}
