//! `limnifs-reader` — a minimal, independent, read-only reader for the
//! LimniFS **v1** wire format.
//!
//! This crate exists to prove the format is implementable from the
//! specification alone (#571): it has **no dependency** on
//! `limnifs-core`, `limnifs-format`, `limnifs-write`, `limni` or any
//! other LimniFS crate. It reads a standalone `.lim` image — a
//! manifest plus its `file:` slab sidecars — recomputes the
//! `ManifestRoot` from the manifest sections, verifies every drop's
//! `BLAKE3` identity and extracts files.
//!
//! ## Supported subset
//!
//! * Manifest: v1 header, feature flags, metadata reference v1/v2
//!   (inline or `file:` sidecar), slab index, optional EC params / DMS
//!   policy (skipped: the image's root is still recomputed), history.
//!   Standalone images only: a delta image (history op `0x02`) is
//!   rejected as unsupported.
//! * Metadata blob: inodes (all content handles: inline data, shared
//!   inline table, slice maps, directories, symlinks, devices, pipes),
//!   directory nodes (leaf v1), the shared inline table.
//! * Slabs: 56-byte `LIM1` header, 50-byte drop records, codec decode
//!   for store (`0x00`), lz4 (`0x01`), zstd (`0x02`) and xz (`0x03`),
//!   and the `LMSK` seekable container (v1 and v2 — v2 frame
//!   commitments are verified). Drops carrying a `dict_id`, an AEAD,
//!   erasure coding or another codec are rejected as unsupported.
//!
//! The wire-format references are the normative spec files
//! (`limnifs/spec`: `bit-level/30`–`39`, `bit-level/46`–`48`).

#![deny(unsafe_code)]
#![allow(clippy::doc_markdown)]

mod codec;
mod manifest;
mod metadata;
mod slabs;

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

pub use manifest::{Manifest, SlabIndexEntry};
pub use metadata::{Content, DirEntry, DirNode, Inode, Metadata, SliceRef};
pub use slabs::{DropRecord, Slab};

/// Errors from parsing, verifying or reading an image.
#[derive(Debug)]
pub enum Error {
    /// A structural or integrity violation (fail closed).
    Corrupt(String),
    /// A well-formed feature this minimal reader does not implement.
    Unsupported(String),
    /// A filesystem error.
    Io(std::io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt(reason) => write!(f, "limnifs-reader: corrupt image: {reason}"),
            Self::Unsupported(feature) => {
                write!(f, "limnifs-reader: unsupported feature: {feature}")
            }
            Self::Io(e) => write!(f, "limnifs-reader: I/O error: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Result alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn corrupt(reason: impl Into<String>) -> Error {
    Error::Corrupt(reason.into())
}

pub(crate) fn unsupported(feature: impl Into<String>) -> Error {
    Error::Unsupported(feature.into())
}

/// A byte cursor over a wire buffer.
pub(crate) struct Cur<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| corrupt(format!("truncated: need {n} bytes at {}", self.pos)))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }

    pub(crate) fn arr32(&mut self) -> Result<[u8; 32]> {
        let b = self.take(32)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(b);
        Ok(a)
    }
}

/// `BLAKE3(bytes)` — the hash every identity and section slot uses.
pub(crate) fn b3(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// A verified view of one `.lim` image.
#[derive(Debug)]
pub struct Reader {
    manifest: Manifest,
    metadata: Metadata,
    root_inode: u64,
    slabs: Vec<Slab>,
    /// `DropId` → (slab index, drop-record index).
    drop_index: HashMap<[u8; 32], (usize, usize)>,
    /// Canonical path (`/a/b`) → inode number.
    paths: BTreeMap<String, u64>,
}

/// One entry of [`Reader::list`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Canonical path (`/dir/file`).
    pub path: String,
    /// `file`, `dir`, `symlink` or `special`.
    pub kind: &'static str,
    /// File size in bytes (0 for non-regular files).
    pub size: u64,
}

impl Reader {
    /// Open an image: `manifest_path` is the `.lim` manifest; slab
    /// sidecars are expected next to it (their `file:` locators name
    /// files in the same directory).
    ///
    /// # Errors
    /// [`Error::Corrupt`] on any structural or hash violation,
    /// [`Error::Unsupported`] for a feature outside the minimal
    /// subset, [`Error::Io`] for filesystem failures.
    pub fn open(manifest_path: &Path) -> Result<Self> {
        let manifest_bytes = std::fs::read(manifest_path)?;
        let dir = manifest_path
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let manifest = manifest::parse_manifest(&manifest_bytes)?;
        let metadata = load_metadata(&manifest, &dir)?;
        let mut slabs = Vec::with_capacity(manifest.slab_index.len());
        for entry in &manifest.slab_index {
            let file = sidecar_path(&dir, &entry.locators)?;
            let bytes = std::fs::read(&file)?;
            slabs.push(slabs::parse_slab(&bytes)?);
        }
        Self::finish(manifest, metadata, slabs)
    }

    /// Open an image from in-memory parts: the manifest bytes plus the
    /// slab sidecars in slab-index order. The metadata blob must be
    /// inline (an image with an external metadata sidecar cannot be
    /// opened from memory).
    ///
    /// # Errors
    /// As [`Reader::open`].
    pub fn from_parts(manifest_bytes: &[u8], slab_bytes: &[Vec<u8>]) -> Result<Self> {
        let manifest = manifest::parse_manifest(manifest_bytes)?;
        if manifest.inline_metadata.is_empty() {
            return Err(unsupported(
                "from_parts requires inline metadata (external sidecar not in memory)",
            ));
        }
        let metadata = decode_metadata(&manifest)?;
        if slab_bytes.len() != manifest.slab_index.len() {
            return Err(corrupt(format!(
                "{} slabs supplied, manifest indexes {}",
                slab_bytes.len(),
                manifest.slab_index.len()
            )));
        }
        let mut slabs = Vec::with_capacity(slab_bytes.len());
        for (i, bytes) in slab_bytes.iter().enumerate() {
            let slab = slabs::parse_slab(bytes)?;
            if slab.ordinal != manifest.slab_index[i].ordinal {
                return Err(corrupt(format!(
                    "slab {i}: header ordinal {} != slab index ordinal {}",
                    slab.ordinal, manifest.slab_index[i].ordinal
                )));
            }
            slabs.push(slab);
        }
        Self::finish(manifest, metadata, slabs)
    }

    fn finish(manifest: Manifest, metadata: Metadata, slabs: Vec<Slab>) -> Result<Self> {
        if slabs.len() != manifest.slab_index.len() {
            return Err(corrupt(format!(
                "{} slabs loaded, manifest indexes {}",
                slabs.len(),
                manifest.slab_index.len()
            )));
        }
        for (i, slab) in slabs.iter().enumerate() {
            let entry = &manifest.slab_index[i];
            if slab.ordinal != entry.ordinal {
                return Err(corrupt(format!(
                    "slab {i}: header ordinal {} != slab index ordinal {}",
                    slab.ordinal, entry.ordinal
                )));
            }
            if slab.hash != entry.hash {
                return Err(corrupt(format!(
                    "slab {i}: header hash does not match the slab index hash"
                )));
            }
            if slabs::slab_content_hash(slab) != slab.hash {
                return Err(corrupt(format!(
                    "slab {i}: content does not hash to the slab id hash"
                )));
            }
        }
        let mut drop_index = HashMap::new();
        for (si, slab) in slabs.iter().enumerate() {
            for (ri, record) in slab.records.iter().enumerate() {
                if drop_index.insert(record.drop_id, (si, ri)).is_some() {
                    return Err(corrupt(format!(
                        "drop {} appears in more than one slab record",
                        hex(&record.drop_id)
                    )));
                }
            }
        }
        let root_inode = metadata
            .root_inode_number()
            .ok_or_else(|| corrupt("metadata has no unique root directory inode"))?;
        let paths = metadata.path_map(root_inode)?;
        Ok(Self {
            manifest,
            metadata,
            root_inode,
            slabs,
            drop_index,
            paths,
        })
    }

    /// The `ManifestRoot` recomputed from the manifest sections.
    #[must_use]
    pub fn manifest_root(&self) -> [u8; 32] {
        self.manifest.root
    }

    /// The raw manifest bytes and every record the reader indexed.
    #[must_use]
    pub fn drop_count(&self) -> usize {
        self.drop_index.len()
    }

    /// Every path in the image, sorted.
    #[must_use]
    pub fn list(&self) -> Vec<Entry> {
        let mut out = Vec::new();
        for (path, &num) in &self.paths {
            let Some(inode) = self.metadata.inode(num) else {
                continue;
            };
            let (kind, size) = match &inode.content {
                Content::Directory(_) => ("dir", 0),
                Content::Inline(data) => ("file", data.len() as u64),
                Content::SharedInline(_) => ("file", 0),
                Content::Slices(slices) => ("file", slices.last().map_or(0, |s| s.file_byte_end)),
                Content::Symlink(_) => ("symlink", 0),
                Content::Special => ("special", 0),
            };
            out.push(Entry {
                path: path.clone(),
                kind,
                size,
            });
        }
        out
    }

    /// Read a regular file by canonical path (`/a/b.txt`).
    ///
    /// Every slice's drop is decoded and verified against its `DropId`
    /// (`BLAKE3(plaintext) == drop_id`) before its bytes are copied.
    ///
    /// # Errors
    /// [`Error::Corrupt`] on an unknown path, a non-regular file, a
    /// gap/mismatch in the slice map or a failed drop identity check.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let canonical = canonical_path(path);
        if canonical == "/" {
            return Err(corrupt("cannot read the root directory as a file"));
        }
        let num = *self
            .paths
            .get(&canonical)
            .ok_or_else(|| corrupt(format!("no such file: {canonical}")))?;
        let inode = self
            .metadata
            .inode(num)
            .ok_or_else(|| corrupt(format!("inode {num} missing")))?;
        match &inode.content {
            Content::Inline(data) => Ok(data.clone()),
            Content::SharedInline(_) => Err(corrupt(format!(
                "{canonical}: unresolved shared inline reference"
            ))),
            Content::Slices(slices) => {
                let total = slices.last().map_or(0, |s| s.file_byte_end);
                let total_us =
                    usize::try_from(total).map_err(|_| corrupt("file size exceeds usize"))?;
                let mut out = Vec::with_capacity(total_us);
                let mut expected_start = 0u64;
                for slice in slices {
                    if slice.file_byte_start != expected_start {
                        return Err(corrupt(format!(
                            "slice map gap at {expected_start} (next slice starts {})",
                            slice.file_byte_start
                        )));
                    }
                    expected_start = slice.file_byte_end;
                    let plain = self.drop_plaintext(&slice.drop_id)?;
                    let start = usize::try_from(slice.drop_byte_start)
                        .map_err(|_| corrupt("slice drop_byte_start exceeds usize"))?;
                    let len = usize::try_from(slice.drop_byte_len)
                        .map_err(|_| corrupt("slice drop_byte_len exceeds usize"))?;
                    let end = start
                        .checked_add(len)
                        .ok_or_else(|| corrupt("slice range overflow"))?;
                    if end > plain.len() {
                        return Err(corrupt(format!(
                            "slice [{start}, {end}) extends past drop plaintext {}",
                            plain.len()
                        )));
                    }
                    out.extend_from_slice(&plain[start..end]);
                }
                if out.len() as u64 != total {
                    return Err(corrupt(format!(
                        "slice map produced {} bytes, expected {total}",
                        out.len()
                    )));
                }
                Ok(out)
            }
            Content::Directory(_) => Err(corrupt(format!("{canonical} is a directory"))),
            Content::Symlink(_) => Err(corrupt(format!("{canonical} is a symlink"))),
            Content::Special => Err(corrupt(format!("{canonical} is a special file"))),
        }
    }

    /// Decode a drop by id and verify `BLAKE3(plaintext) == drop_id`.
    ///
    /// # Errors
    /// [`Error::Corrupt`] if the drop is absent, fails to decode or
    /// does not hash to its id; [`Error::Unsupported`] for a drop
    /// representation outside the minimal subset.
    pub fn drop_plaintext(&self, drop_id: &[u8; 32]) -> Result<Vec<u8>> {
        let &(si, ri) = self
            .drop_index
            .get(drop_id)
            .ok_or_else(|| corrupt(format!("drop {} not in any slab", hex(drop_id))))?;
        let slab = &self.slabs[si];
        let record = &slab.records[ri];
        let start = slab
            .window_start
            .checked_add(record.offset_in_window as usize)
            .ok_or_else(|| corrupt("drop offset overflow"))?;
        let end = start
            .checked_add(record.len_in_window as usize)
            .filter(|&e| e <= slab.bytes.len())
            .ok_or_else(|| corrupt("drop range extends past slab end"))?;
        let raw = &slab.bytes[start..end];
        let plain = if record.flags & 0x01 != 0 {
            if record.dict_id != 0xFF {
                return Err(unsupported("seekable drop with a dictionary"));
            }
            codec::decode_seekable(record.codec, raw, record.plaintext_len)?
        } else {
            if record.dict_id != 0xFF {
                return Err(unsupported(format!(
                    "drop {} references dictionary id 0x{:02X}",
                    hex(drop_id),
                    record.dict_id
                )));
            }
            codec::decode(record.codec, raw, record.plaintext_len)?
        };
        if plain.len() != record.plaintext_len as usize {
            return Err(corrupt(format!(
                "drop {}: decoded {} bytes, record says {}",
                hex(drop_id),
                plain.len(),
                record.plaintext_len
            )));
        }
        if b3(&plain) != *drop_id {
            return Err(corrupt(format!(
                "drop {} plaintext does not hash to its id",
                hex(drop_id)
            )));
        }
        Ok(plain)
    }

    /// Decode every drop in the image and check its `BLAKE3` identity.
    /// Returns the number of drops verified.
    ///
    /// # Errors
    /// The first drop that fails to decode or verify.
    pub fn verify_all_drops(&self) -> Result<usize> {
        for slab in &self.slabs {
            for record in &slab.records {
                self.drop_plaintext(&record.drop_id)?;
            }
        }
        Ok(self.drop_index.len())
    }

    /// Extract every regular file and symlink to `dest` (directories are
    /// created as needed). Returns the number of files written.
    ///
    /// # Errors
    /// [`Error::Corrupt`] on a read failure; [`Error::Io`] on write
    /// failure.
    pub fn extract_all(&self, dest: &Path) -> Result<usize> {
        std::fs::create_dir_all(dest)?;
        let mut written = 0usize;
        for (path, &num) in &self.paths {
            let Some(inode) = self.metadata.inode(num) else {
                continue;
            };
            let rel = path.trim_start_matches('/');
            if rel.is_empty() {
                continue;
            }
            let target = dest.join(rel);
            match &inode.content {
                Content::Directory(_) => {
                    std::fs::create_dir_all(&target)?;
                }
                Content::SharedInline(_) => {
                    return Err(corrupt(format!(
                        "{path}: unresolved shared inline reference"
                    )));
                }
                Content::Inline(_) | Content::Slices(_) => {
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    let data = self.read_file(path)?;
                    std::fs::write(&target, data)?;
                    written += 1;
                }
                Content::Symlink(link) => {
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    write_symlink(link, &target)?;
                    written += 1;
                }
                Content::Special => {}
            }
        }
        Ok(written)
    }

    /// The root directory inode number.
    #[must_use]
    pub fn root_inode(&self) -> u64 {
        self.root_inode
    }
}

#[cfg(unix)]
fn write_symlink(link: &str, target: &Path) -> Result<()> {
    std::os::unix::fs::symlink(link, target)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_symlink(_link: &str, _target: &Path) -> Result<()> {
    Err(unsupported("symlink extraction on non-unix targets"))
}

fn load_metadata(manifest: &Manifest, dir: &Path) -> Result<Metadata> {
    if !manifest.inline_metadata.is_empty() {
        return decode_metadata(manifest);
    }
    // External metadata sidecar: the first `file:` locator.
    let sidecar = sidecar_path(dir, &manifest.metadata_locators)?;
    let bytes = std::fs::read(&sidecar)?;
    decode_metadata_bytes(manifest, &bytes)
}

fn decode_metadata(manifest: &Manifest) -> Result<Metadata> {
    decode_metadata_bytes(manifest, &manifest.inline_metadata)
}

fn decode_metadata_bytes(manifest: &Manifest, on_wire: &[u8]) -> Result<Metadata> {
    let blob = codec::decode(
        manifest.metadata_codec,
        on_wire,
        manifest.metadata_uncompressed_len,
    )?;
    if blob.len() != manifest.metadata_uncompressed_len as usize {
        return Err(corrupt(format!(
            "metadata blob decompressed to {} bytes, reference says {}",
            blob.len(),
            manifest.metadata_uncompressed_len
        )));
    }
    if b3(&blob) != manifest.metadata_hash {
        return Err(corrupt("metadata blob does not hash to metadata_hash"));
    }
    Metadata::parse(&blob)
}

/// Resolve the first `file:` locator to a path in `dir` (a plain file
/// name in the same directory; path separators are rejected).
fn sidecar_path(dir: &Path, locators: &[String]) -> Result<PathBuf> {
    for uri in locators {
        if let Some(name) = uri.strip_prefix("file:") {
            if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." {
                return Err(corrupt(format!("unsafe file locator {uri:?}")));
            }
            return Ok(dir.join(name));
        }
    }
    Err(unsupported(format!(
        "no file: locator among {locators:?} (remote locators are out of scope)"
    )))
}

/// Canonicalise a user path to `/seg/seg` form.
fn canonical_path(path: &str) -> String {
    let trimmed = path.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        format!("/{trimmed}")
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}
