//! Lazy-pull TOC: the per-file → slab-byte-range index over an image
//! (#561).
//!
//! A TOC is a small JSON sidecar that names, for every slice-backed
//! regular file, exactly which compressed slab byte ranges a client
//! must fetch to reconstruct that file — the lazy-pull contract that
//! OCI snapshotters like eStargz and zstd:chunked expose. The client
//! needs the TOC and the slab sidecars (over HTTP range requests); it
//! does not fetch the slab record tables or the metadata blob.
//!
//! ## What the TOC binds
//!
//! The TOC carries the image's `ManifestRoot` (informative: a client
//! that knows the root checks [`Toc::root`] against it) and, per
//! image, a drop table `(drop_id, slab, offset, length, codec, flags,
//! plaintext_len)` plus the file table `path → slices`. Every fetched
//! drop window is **verified before use**: it is decoded by its codec
//! and `BLAKE3(plaintext)` must equal the drop's `DropId` — the same
//! content identity the manifest commits, so a tampered slab byte,
//! range, codec id, or drop id fails closed.
//!
//! Inline files (content stored in the metadata blob) have no slab
//! ranges; they are listed with `inline: true` and the TOC reader
//! refuses them — read those through the image reader.
//!
//! ## API
//!
//! - [`build_toc`] — build a [`Toc`] from a manifest, its parsed
//!   metadata blob, the root inode, and the slab sidecar bytes (in
//!   slab-ordinal order).
//! - [`read_file`] — reconstruct a file from a TOC, fetching drop
//!   windows through a caller-supplied closure.
//! - [`read_file_via_locator`] — the same over a [`crate::fetch::Locator`]
//!   (e.g. `HttpLocator`): one range request per covering drop,
//!   exactly `[offset, offset + length)` of the slab sidecar.
//! - [`read_file_via_locator_or_image`] — TOC first, and when no TOC
//!   is supplied the manifest-only [`crate::read::ImageReader`] path
//!   (record tables + paged drop windows), so callers have a fallback
//!   when the TOC is absent.

use std::collections::HashMap;
use std::path::Path;

use limnifs_format::DropId;
use serde::{Deserialize, Serialize};

use crate::cursor::ManifestCursor;
use crate::error::CoreError;
use crate::feature_flags::parse_feature_flags_section;
use crate::fetch::Locator;
use crate::header::parse_manifest_header;
use crate::inode::{ContentHandle, Inode};
use crate::live_tree::{walk_live_tree, LiveTreeSink};
use crate::locator::local_sidecar_name;
use crate::merkle::{compute_merkle_root, hash_section};
use crate::metadata::MetadataBlob;
use crate::metadata_reference::parse_metadata_reference;
use crate::seekable::{decode_seekable, DROP_FLAG_SEEKABLE};
use crate::slab_index::parse_slab_index;
use crate::slab_reader::parse_slab;

/// TOC JSON format tag.
pub const TOC_FORMAT: &str = "limnifs-toc-v1";

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// The lazy-pull table of contents for one image.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct Toc {
    /// [`TOC_FORMAT`].
    pub format: String,
    /// The image's `ManifestRoot` (64-char hex).
    pub root: String,
    /// Slab sidecars in slab-ordinal order.
    pub slabs: Vec<TocSlab>,
    /// The drop table: only drops referenced by at least one file.
    pub drops: Vec<TocDrop>,
    /// Regular files, in tree-walk order.
    pub files: Vec<TocFile>,
}

impl Toc {
    /// Parse a TOC from JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Corrupt`] when the JSON is malformed or
    /// the format tag is not [`TOC_FORMAT`].
    pub fn from_json(text: &str) -> Result<Self, CoreError> {
        let toc: Self =
            serde_json::from_str(text).map_err(|e| corrupt(format!("invalid TOC JSON: {e}")))?;
        if toc.format != TOC_FORMAT {
            return Err(CoreError::UnsupportedFeature {
                feature: format!("TOC format {:?}", toc.format),
            });
        }
        Ok(toc)
    }

    /// Serialize the TOC as compact JSON (the sidecar form sized for
    /// lazy-pull transfer: one line, no pretty-print whitespace).
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Corrupt`] if serialization fails.
    pub fn to_json(&self) -> Result<String, CoreError> {
        serde_json::to_string(self)
            .map_err(|e| corrupt(format!("TOC JSON serialization failed: {e}")))
    }

    /// Look up a regular file by path (a leading `/` is optional).
    #[must_use]
    pub fn file(&self, path: &str) -> Option<&TocFile> {
        let canonical = canonical_toc_path(path);
        self.files.iter().find(|f| f.path == canonical)
    }
}

/// One slab sidecar.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct TocSlab {
    /// Sidecar file name (e.g. `slab-0-b3e071b1.bin`), the path the
    /// slab is served under relative to a slab URI prefix.
    pub name: String,
}

/// One drop's stored window inside a slab.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct TocDrop {
    /// Drop identity in multihash text form (`b3:<base32>`).
    pub drop_id: String,
    /// Index into [`Toc::slabs`].
    pub slab: u32,
    /// Absolute byte offset of the stored window in the slab file.
    pub offset: u64,
    /// Stored window length in bytes.
    pub length: u64,
    /// Codec id (`Representation.codec`).
    pub codec: u8,
    /// Drop record flags (`DROP_FLAG_SEEKABLE` = LMSK container).
    #[serde(default)]
    pub flags: u8,
    /// Plaintext byte length of the drop.
    pub plaintext_len: u32,
    /// Non-zero when the stored window is AEAD-sealed: the TOC reader
    /// cannot open it without a key and fails closed.
    #[serde(default)]
    pub aead: u8,
}

/// One regular file in the TOC.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct TocFile {
    /// Canonical absolute path (`/a/b.txt`).
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// True when the content lives inline in the metadata blob (no
    /// slab ranges; not readable through the TOC path).
    #[serde(default)]
    pub inline: bool,
    /// Slice map (empty for inline files), in file order.
    pub slices: Vec<TocSlice>,
}

/// One slice mapping a file byte range to a drop's plaintext range.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct TocSlice {
    pub file_byte_start: u64,
    pub file_byte_end: u64,
    /// Index into [`Toc::drops`].
    pub drop: u32,
    pub drop_byte_start: u32,
    pub drop_byte_len: u32,
}

fn canonical_toc_path(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

fn path_from_walk(abs_path: &Path) -> String {
    let joined = abs_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    if joined.is_empty() {
        "/".to_owned()
    } else {
        format!("/{joined}")
    }
}

/// Raw file entry collected during the tree walk (drops still keyed
/// by their 32-byte id).
struct RawFile {
    path: String,
    size: u64,
    inline: bool,
    slices: Vec<RawSlice>,
}

struct RawSlice {
    file_byte_start: u64,
    file_byte_end: u64,
    drop_id: [u8; 32],
    drop_byte_start: u32,
    drop_byte_len: u32,
}

struct RawWalk {
    files: Vec<RawFile>,
    referenced: HashMap<[u8; 32], ()>,
}

impl LiveTreeSink for RawWalk {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let path = path_from_walk(abs_path);
        match &inode.content_handle {
            ContentHandle::SliceMap(slices) => {
                let mut raw = Vec::with_capacity(slices.len());
                for slice in slices {
                    let id = *slice.drop_id.as_bytes();
                    self.referenced.insert(id, ());
                    raw.push(RawSlice {
                        file_byte_start: slice.file_byte_start,
                        file_byte_end: slice.file_byte_end,
                        drop_id: id,
                        drop_byte_start: slice.drop_byte_start,
                        drop_byte_len: slice.drop_byte_len,
                    });
                }
                self.files.push(RawFile {
                    path,
                    size: inode.file_len(),
                    inline: false,
                    slices: raw,
                });
            }
            ContentHandle::InlineData(data) => {
                self.files.push(RawFile {
                    path,
                    size: data.len() as u64,
                    inline: true,
                    slices: Vec::new(),
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        Ok(())
    }
}

/// The slab sidecar name for one slab-index entry: the `file:` locator
/// when present, else the last path segment of the first locator.
fn slab_name(entry: &crate::slab_index::SlabIndexEntry) -> Result<String, CoreError> {
    for locator in &entry.locators {
        if let Ok(name) = local_sidecar_name(&locator.uri) {
            return Ok(name.to_owned());
        }
    }
    entry
        .locators
        .first()
        .and_then(|l| l.uri.rsplit('/').next())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| corrupt("slab index entry carries no usable locator"))
}

/// Build the lazy-pull [`Toc`] for an image.
///
/// `manifest` is the `.lim` manifest bytes; `blob` its parsed metadata
/// blob; `root_inode` the root directory inode number; `slabs` the
/// slab sidecar bytes in slab-ordinal order. Files whose slices
/// reference a drop that is not in `slabs` (a layer image's base
/// drops) fail closed: a TOC is a single-image index.
///
/// # Errors
///
/// Returns [`CoreError`] if the manifest or a slab fails to parse, the
/// slab count disagrees with the slab index, or a slice references a
/// drop missing from the slabs.
pub fn build_toc(
    manifest: &[u8],
    blob: &MetadataBlob,
    root_inode: u64,
    slabs: &[&[u8]],
) -> Result<Toc, CoreError> {
    let hashes = crate::verify::section_hashes(manifest)?;
    let root = compute_merkle_root(&hashes);

    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor)?;
    parse_feature_flags_section(&mut cursor)?;
    let _meta_ref = parse_metadata_reference(&mut cursor)?;
    let slab_index = parse_slab_index(&mut cursor)?;
    if slab_index.entries.len() != slabs.len() {
        return Err(corrupt(format!(
            "slab index has {} entries but {} slab byte buffers were given",
            slab_index.entries.len(),
            slabs.len()
        )));
    }
    let mut toc_slabs = Vec::with_capacity(slabs.len());
    for entry in &slab_index.entries {
        toc_slabs.push(TocSlab {
            name: slab_name(entry)?,
        });
    }

    let mut walk = RawWalk {
        files: Vec::new(),
        referenced: HashMap::new(),
    };
    walk_live_tree(blob, root_inode, &mut walk)?;

    let mut drops: Vec<TocDrop> = Vec::new();
    let mut drop_index: HashMap<[u8; 32], u32> = HashMap::new();
    for (ordinal, slab) in slabs.iter().enumerate() {
        let view = parse_slab(slab)?;
        let window_start = view.solid_window_offset() as u64;
        for record in view.drop_records() {
            let id = *record.drop_id.as_bytes();
            if !walk.referenced.contains_key(&id) || drop_index.contains_key(&id) {
                continue;
            }
            let idx =
                u32::try_from(drops.len()).map_err(|_| corrupt("TOC drop table exceeds u32"))?;
            drop_index.insert(id, idx);
            drops.push(TocDrop {
                drop_id: record.drop_id.to_text(),
                slab: u32::try_from(ordinal).map_err(|_| corrupt("TOC slab index exceeds u32"))?,
                offset: window_start + u64::from(record.offset_in_window),
                length: u64::from(record.len_in_window),
                codec: record.representation.codec,
                flags: record.flags,
                plaintext_len: record.plaintext_len,
                aead: record.representation.aead,
            });
        }
    }

    let mut files = Vec::with_capacity(walk.files.len());
    for raw in walk.files {
        let mut slices = Vec::with_capacity(raw.slices.len());
        for slice in raw.slices {
            let drop = *drop_index.get(&slice.drop_id).ok_or_else(|| {
                corrupt(format!(
                    "{}: slice references drop {} which is not in this image's slabs",
                    raw.path,
                    DropId::from_bytes(slice.drop_id).to_text()
                ))
            })?;
            slices.push(TocSlice {
                file_byte_start: slice.file_byte_start,
                file_byte_end: slice.file_byte_end,
                drop,
                drop_byte_start: slice.drop_byte_start,
                drop_byte_len: slice.drop_byte_len,
            });
        }
        files.push(TocFile {
            path: raw.path,
            size: raw.size,
            inline: raw.inline,
            slices,
        });
    }

    Ok(Toc {
        format: TOC_FORMAT.to_owned(),
        root: hex_encode(root.as_bytes()),
        slabs: toc_slabs,
        drops,
        files,
    })
}

/// Decode one TOC drop's stored window to its plaintext and verify its
/// identity (`BLAKE3(plaintext) == drop_id`).
fn decode_toc_drop(drop: &TocDrop, raw: &[u8]) -> Result<Vec<u8>, CoreError> {
    if raw.len() as u64 != drop.length {
        return Err(corrupt(format!(
            "drop {}: fetched {} window bytes, TOC declares {}",
            drop.drop_id,
            raw.len(),
            drop.length
        )));
    }
    if drop.aead != 0 {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "drop {} is AEAD-sealed (aead 0x{:02x}); the TOC reader has no key",
                drop.drop_id, drop.aead
            ),
        });
    }
    let drop_id = DropId::parse_text(&drop.drop_id).ok_or_else(|| {
        corrupt(format!(
            "TOC drop carries an invalid drop id {:?}",
            drop.drop_id
        ))
    })?;
    let plaintext = if drop.flags & DROP_FLAG_SEEKABLE != 0 {
        decode_seekable(drop.codec, raw, drop.plaintext_len)?
    } else {
        crate::codec::decompress(drop.codec, raw, drop.plaintext_len)?
    };
    if hash_section(&plaintext) != *drop_id.as_bytes() {
        return Err(corrupt(format!(
            "drop {} decodes to plaintext that does not hash to its drop id",
            drop.drop_id
        )));
    }
    Ok(plaintext)
}

/// Reconstruct the regular file at `path` from a TOC.
///
/// `fetch` returns the stored window bytes of one TOC drop (exactly
/// `drop.length` bytes: `[drop.offset, drop.offset + drop.length)` of
/// slab `drop.slab`). Each referenced drop is fetched once per call;
/// every window is decoded and verified against its `DropId` before
/// any byte is returned.
///
/// # Errors
///
/// Returns [`CoreError`] if the path is not in the TOC, the file is
/// inline, a fetched window fails to decode or does not hash to its
/// drop id, or the slice map does not reconstruct `size` bytes.
pub fn read_file(
    toc: &Toc,
    path: &str,
    fetch: &mut dyn FnMut(&Toc, &TocDrop) -> Result<Vec<u8>, CoreError>,
) -> Result<Vec<u8>, CoreError> {
    if toc.format != TOC_FORMAT {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("TOC format {:?}", toc.format),
        });
    }
    let canonical = canonical_toc_path(path);
    let file = toc
        .files
        .iter()
        .find(|f| f.path == canonical)
        .ok_or_else(|| corrupt(format!("path {canonical:?} is not in the TOC")))?;
    if file.inline {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("{canonical} is stored inline in the metadata blob, not in a slab"),
        });
    }
    let mut cache: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut out: Vec<u8> = Vec::with_capacity(usize::try_from(file.size).unwrap_or(0));
    for slice in &file.slices {
        let drop = toc.drops.get(slice.drop as usize).ok_or_else(|| {
            corrupt(format!(
                "slice references unknown drop index {}",
                slice.drop
            ))
        })?;
        if !cache.contains_key(&slice.drop) {
            let raw = fetch(toc, drop)?;
            cache.insert(slice.drop, decode_toc_drop(drop, &raw)?);
        }
        let plaintext = &cache[&slice.drop];
        let start = usize::try_from(slice.drop_byte_start)
            .map_err(|_| corrupt("slice drop offset exceeds usize"))?;
        let len = usize::try_from(slice.drop_byte_len)
            .map_err(|_| corrupt("slice drop length exceeds usize"))?;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= plaintext.len())
            .ok_or_else(|| {
                corrupt(format!(
                    "slice range [{start}, {}) exceeds drop {} plaintext length {}",
                    start.saturating_add(len),
                    drop.drop_id,
                    plaintext.len()
                ))
            })?;
        if slice.file_byte_end.saturating_sub(slice.file_byte_start)
            != u64::from(slice.drop_byte_len)
        {
            return Err(corrupt(format!(
                "slice file range [{}..{}) length disagrees with its drop range length {}",
                slice.file_byte_start, slice.file_byte_end, slice.drop_byte_len
            )));
        }
        if slice.file_byte_start != out.len() as u64 {
            return Err(corrupt(format!(
                "slice at file offset {} is not contiguous (expected {})",
                slice.file_byte_start,
                out.len()
            )));
        }
        out.extend_from_slice(&plaintext[start..end]);
    }
    if out.len() as u64 != file.size {
        return Err(corrupt(format!(
            "slice map reconstructs {} bytes for {canonical}, TOC declares {}",
            out.len(),
            file.size
        )));
    }
    Ok(out)
}

/// [`read_file`] over a [`Locator`]: one `fetch_range` per covering
/// drop, requesting exactly `[offset, offset + length)` of
/// `<uri_prefix>/<slab name>`.
///
/// # Errors
///
/// Returns [`CoreError`] if the locator fails, or any [`read_file`]
/// error.
pub fn read_file_via_locator(
    toc: &Toc,
    path: &str,
    locator: &dyn Locator,
    slab_uri_prefix: &str,
) -> Result<Vec<u8>, CoreError> {
    let mut fetch = |toc: &Toc, drop: &TocDrop| -> Result<Vec<u8>, CoreError> {
        let slab = toc.slabs.get(drop.slab as usize).ok_or_else(|| {
            corrupt(format!(
                "drop {} names unknown slab {}",
                drop.drop_id, drop.slab
            ))
        })?;
        let uri = slab_uri(slab_uri_prefix, &slab.name);
        locator
            .fetch_range(&uri, drop.offset, drop.length)
            .map_err(|e| {
                corrupt(format!(
                    "toc fetch {uri} [{}..+{}]: {e}",
                    drop.offset, drop.length
                ))
            })
    };
    read_file(toc, path, &mut fetch)
}

/// Join a slab URI prefix and a sidecar name: `/` between them unless
/// the prefix already ends with `/` or with its scheme's `:` (`file:`
/// sidecars are flat names with no leading slash).
fn slab_uri(prefix: &str, name: &str) -> String {
    if prefix.ends_with('/') || prefix.ends_with(':') {
        format!("{prefix}{name}")
    } else {
        format!("{prefix}/{name}")
    }
}

/// Read a file through a TOC when one is supplied, falling back to the
/// manifest-only [`crate::read::ImageReader`] path when it is absent.
///
/// The fallback opens the image from `manifest_path` with the remote
/// slab locators the manifest carries (see
/// [`crate::read::ImageReader::open_manifest_only`]) and reads the
/// whole file: the record tables and paged drop windows are fetched
/// over the network instead of the TOC's exact ranges.
///
/// # Errors
///
/// Returns [`CoreError`] from the TOC path (when `toc` is `Some`) or
/// from the image reader.
#[cfg(feature = "http")]
pub fn read_file_via_locator_or_image(
    toc: Option<&Toc>,
    manifest_path: &Path,
    path: &str,
    locator: &dyn Locator,
    slab_uri_prefix: &str,
    config: crate::read::ReadConfig,
    budget: crate::read::RemoteFetchBudget,
) -> Result<Vec<u8>, CoreError> {
    if let Some(toc) = toc {
        return read_file_via_locator(toc, path, locator, slab_uri_prefix);
    }
    let reader = crate::read::ImageReader::open_manifest_only(manifest_path, config, budget)?;
    let file = reader.file(path)?;
    let mut out = Vec::new();
    use std::io::Read;
    let mut file = file;
    file.read_to_end(&mut out)
        .map_err(|e| corrupt(format!("read {path:?}: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toc_paths_normalize_leading_slash() {
        assert_eq!(canonical_toc_path("/a/b"), "/a/b");
        assert_eq!(canonical_toc_path("a/b"), "/a/b");
        assert_eq!(canonical_toc_path("/"), "/");
        assert_eq!(path_from_walk(Path::new("")), "/");
        assert_eq!(path_from_walk(Path::new("a/b")), "/a/b");
    }

    #[test]
    fn toc_format_tag_is_checked_on_parse() {
        let toc = Toc {
            format: "other".into(),
            root: String::new(),
            slabs: Vec::new(),
            drops: Vec::new(),
            files: Vec::new(),
        };
        let json = serde_json::to_string(&toc).unwrap();
        assert!(Toc::from_json(&json).is_err());
    }
}
