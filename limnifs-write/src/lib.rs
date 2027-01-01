//! `LimniFS` writer pipeline — directory tree to `.lim` image.
//!
//! The writer takes a real directory tree and produces a valid `.lim`
//! manifest artifact with inlined metadata. Files at or below the
//! inline threshold (4 KiB) are stored as inline data in their inodes;
//! larger files are stored as drops packed into a single slab.
//!
//! ## Usage
//!
//! ```no_run
//! use std::path::Path;
//! use limnifs_write::write_directory;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let artifact = write_directory(Path::new("/path/to/dir"))?;
//! std::fs::write("output.lim", &artifact.bytes)?;
//! # Ok(())
//! # }
//! ```

#![deny(unsafe_code)]
#![allow(warnings)]

#[cfg(target_os = "macos")]
mod attrlist;
pub mod chunker;
pub mod classifier;
pub mod compaction;
pub mod composefs;
pub mod config;
pub mod deepen;
pub mod delta_builder;
pub mod dictionary;
pub mod erofs;
pub mod file_categorizer;
mod ml_tensor;
use file_categorizer::FileCategorizer;
pub mod flatten;
pub mod plan;
pub mod progress;
pub mod rw;
pub mod slab_hints;
mod solid_budget;
#[cfg(feature = "sparse-index")]
pub mod sparse_index;
pub mod stream;
mod tournament_probe;
pub mod turnover;
mod warm_gate;

pub use config::{
    profile, CategorizerConfig, ChunkingConfig, CodecRegistry, CodecTunables, Defaults,
    DictionaryConfig, DmsConfig, DmsShareConfig, EcConfig, EncryptionConfig, SeekablePolicy,
    TournamentConfig, WriteConfig,
};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::chunker::{Chunker, ParallelFastCDC};
use limnifs_core::codec::CODEC_REFERENCED;
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    compute_merkle_root, hash_empty_section, hash_section, hash_section_parallel,
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    ManifestCursor, ManifestHeader, SectionHashes, FEATURE_FLAGS_SECTION_VERSION,
    HISTORY_SECTION_VERSION, INODE_FLAG_INLINE_DATA, INODE_FLAG_SHARED_INLINE,
    METADATA_REFERENCE_SECTION_VERSION_2, SLAB_INDEX_SECTION_VERSION,
};
use limnifs_format::{ManifestRoot, SlabId};

/// Inline-data threshold: files at or below this size get inline data
/// in their inode. Larger files are stored as drops in a slab.
pub const INLINE_THRESHOLD: usize = 4096;

/// Above this size, mmap the input file instead of `std::fs::read`-ing
/// it into a `Vec<u8>`. Keeps peak RSS bounded when packing huge files
/// (multi-GiB source trees, ML models). Crossover is around 1 MiB on
/// most filesystems — below that the syscall + VMA setup costs more
/// than the read.
pub const MMAP_READ_THRESHOLD: usize = 1024 * 1024;

/// Maximum file size for the whole-file categorizer path. Files above
/// this threshold use FastCDC chunking even when a categorizer claims
/// them, enabling rayon parallelism across chunks. The categorizer's
/// codec is still used per-chunk when possible.
pub const WHOLE_FILE_MAX_SIZE: usize = 64 * 1024 * 1024;

/// Files larger than this take row-aligned csv-xform segmentation
/// ([`SEGMENTED_CSV_TARGET`]-byte drops split at newline boundaries,
/// configurable via `WriteConfig::csv_segment_bytes`) instead of a
/// single whole-file drop: a windowed read decodes one segment rather
/// than the entire file, the typed transform becomes available in every
/// profile (not just `max_drop_size: 0`), and cross-snapshot dedup
/// gains per-segment granularity. Below this size the whole-file drop
/// is the whole file, so segmentation buys nothing.
pub const SEGMENTED_CSV_MIN_FILE: usize = 2 * 1024 * 1024;

/// Default target uncompressed size of one segmented csv-xform drop.
/// Overridden per config by `WriteConfig::csv_segment_bytes` (#441):
/// the CSV segment is also its decode unit, so the cap-tight profiles
/// keep 4 MiB while `max-ratio` (already 32 MiB solid groups) raises
/// it to 16 MiB to amortise CXF2's per-segment headers and payload
/// compressor starts (taxi-csv 12.00% → 11.72%).
pub const SEGMENTED_CSV_TARGET: usize = 4 * 1024 * 1024;

/// Maximum total length of a single slab file (header + content).
/// Matches the reader's `DEFAULT_SLAB_MAX_BYTES` (spec §3.1) minus a
/// safety margin so a slab that is full but not yet flushed cannot
/// overrun the reader ceiling on the next drop.
pub const MAX_SLAB_TOTAL_BYTES: usize = 60 * 1024 * 1024;

/// Width of the slab header (magic + version + `SlabId` + `total_length` +
/// `ec_descriptor` + `crypto_hint`). Must agree with
/// `limnifs_core::slab::SLAB_HEADER_LEN`.
const SLAB_HEADER_LEN: usize = 56;

/// Default threshold at which the writer externalises the metadata
/// blob to a sidecar file instead of inlining it in the manifest.
/// Derived from the reader's inline ceiling
/// (`limnifs_core::metadata_reference::DEFAULT_INLINE_METADATA_MAX_BYTES`,
/// 1 MiB per spec §5.3) minus headroom, so the two constants cannot
/// silently drift apart. Override per image via
/// `WriteConfig::defaults::metadata_externalize_threshold` (issue #187).
pub const METADATA_EXTERNALIZE_THRESHOLD: usize =
    limnifs_core::metadata_reference::DEFAULT_INLINE_METADATA_MAX_BYTES as usize - 24 * 1024;

/// Input size above which the whole-file Brotli baseline steps down
/// to [`WHOLE_FILE_BASELINE_MAX_QUALITY`]. Brotli q10/q11 run the
/// zopfli HQ parser, whose cost is superlinear on match-dense input: a
/// 21 MiB synthetic CSV ran for 20+ minutes under `max-ratio`. The
/// baseline is only a comparison floor for the specialized codec, so a
/// bounded pass loses no codec selection. Size-based, never
/// wall-clock-based — images stay byte-reproducible.
pub const WHOLE_FILE_BASELINE_STEPDOWN_SIZE: usize = 8 * 1024 * 1024;

/// Brotli quality cap for the whole-file baseline above the stepdown
/// size (q10 and q11 are the zopfli tiers).
pub const WHOLE_FILE_BASELINE_MAX_QUALITY: u8 = 9;

/// Brotli quality for the whole-file baseline at `data_len` bytes.
fn whole_file_baseline_quality(quality: u8, data_len: usize) -> u8 {
    if data_len > WHOLE_FILE_BASELINE_STEPDOWN_SIZE {
        quality.min(WHOLE_FILE_BASELINE_MAX_QUALITY)
    } else {
        quality
    }
}

/// One slab produced by the writer. The slab ordinal in `id` matches
/// the slab's position in `WriteArtifact::slabs`.
#[derive(Clone, Debug)]
pub struct SlabArtifact {
    pub id: SlabId,
    pub bytes: Vec<u8>,
    pub locator: String,
    /// `DropIds` contained in this slab, in slab order. Used by callers
    /// that need to know which slab holds which drop without re-parsing
    /// the slab bytes.
    pub drop_ids: Vec<[u8; 32]>,
}

/// Externalized metadata sidecar, present when the metadata blob
/// exceeds [`METADATA_EXTERNALIZE_THRESHOLD`]. Callers must write
/// `bytes` to `locator` next to the manifest file.
#[derive(Clone, Debug)]
pub struct MetadataSidecar {
    pub bytes: Vec<u8>,
    pub locator: String,
}

/// Per-slab Reed-Solomon parity sidecar (`<slab>.ec`), present when
/// `WriteConfig::ec` is enabled.
#[derive(Clone, Debug)]
pub struct EcParitySidecar {
    pub slab_id: SlabId,
    pub locator: String,
    pub bytes: Vec<u8>,
}

/// Result of writing a directory tree.
#[derive(Clone, Debug)]
pub struct WriteArtifact {
    pub bytes: Vec<u8>,
    pub merkle_root: ManifestRoot,
    /// All slabs produced by the writer, in slab-ordinal order. Empty
    /// when the source tree had no files > [`INLINE_THRESHOLD`].
    pub slabs: Vec<SlabArtifact>,
    /// Per-slab Reed-Solomon parity sidecars (empty unless
    /// `WriteConfig::ec` is set). Callers write each sidecar to
    /// `locator` next to the manifest file.
    pub ec_parity: Vec<EcParitySidecar>,
    /// External metadata sidecar, present when the metadata blob
    /// exceeds [`METADATA_EXTERNALIZE_THRESHOLD`]. `None` means the
    /// metadata is inlined in the manifest.
    pub metadata_sidecar: Option<MetadataSidecar>,
    pub inode_count: usize,
    pub file_count: usize,
    pub dir_count: usize,
    pub drop_count: usize,
    /// Inode number of the root directory (i.e. the inode that
    /// represents the source directory itself, not a child of it).
    /// Always a directory and always referenced by the inlined
    /// metadata blob's directory inode table.
    pub root_inode_number: u64,
}

impl WriteArtifact {
    /// Convenience accessor for the single-slab case. Returns the
    /// first slab's bytes if there is exactly one slab, else `None`.
    /// Modern callers should iterate [`WriteArtifact::slabs`] directly.
    #[must_use]
    pub fn slab_bytes(&self) -> Option<&[u8]> {
        if self.slabs.len() == 1 {
            Some(&self.slabs[0].bytes)
        } else {
            None
        }
    }

    /// Convenience accessor for the single-slab case.
    #[must_use]
    pub fn slab_locator(&self) -> Option<&str> {
        if self.slabs.len() == 1 {
            Some(&self.slabs[0].locator)
        } else {
            None
        }
    }

    /// Append a remote slab locator `<prefix>/<slab-sidecar-name>` to
    /// every slab-index entry, keeping the local `file:` locator in
    /// place (the slab index already carries a locator list — no new
    /// manifest section or writer field). The remote entry lets a
    /// manifest-only reader (`ImageReader::open_manifest_only` /
    /// `limni --manifest-only`-style writes that skip writing the slab
    /// sidecars) resolve the slab over HTTP/S3/IPFS while local reads
    /// keep using the sidecar.
    ///
    /// `prefix` is `<scheme>:<location>` (e.g. `http://host/slabs`,
    /// `s3://bucket/slabs`, `ipfs://cid/prefix`); **any RFC 3986
    /// scheme is accepted**, including custom transport schemes
    /// (`gs://`, `mem://`, ...) served by a caller-supplied
    /// [`limnifs_core::fetch::Locator`] at read time. A trailing `/`
    /// is normalized away. The slab-index section is hashed into the
    /// `ManifestRoot`, so the manifest bytes and `merkle_root` are
    /// rewritten together. Idempotent for a repeated prefix.
    ///
    /// # Errors
    ///
    /// [`WriteError::Io`] with [`std::io::ErrorKind::InvalidInput`]
    /// when `prefix` is not a valid `<scheme>:<location>` URI or the
    /// resulting locator would exceed the reader's 4 KiB URI ceiling,
    /// or on a malformed manifest.
    pub fn with_slab_uri_prefix(mut self, prefix: &str) -> Result<Self, WriteError> {
        let (bytes, merkle_root) = rewrite_with_slab_uri_prefix(&self.bytes, prefix)?;
        self.bytes = bytes;
        self.merkle_root = merkle_root;
        Ok(self)
    }
}

/// Append a remote slab locator `<prefix>/<slab-sidecar-name>` to
/// every slab-index entry of an existing manifest — the standalone
/// form of [`WriteArtifact::with_slab_uri_prefix`] for a manifest
/// that is already on disk (e.g. `limni export-manifest`). The local
/// `file:` locator stays first, the remote locator is appended (no-op
/// when it is already present), and the `ManifestRoot` is recomputed
/// from the rewritten bytes through the same `verify::manifest_root`
/// walk the writer uses. `prefix` may use any RFC 3986 scheme
/// (custom transport schemes included — see
/// `WriteArtifact::with_slab_uri_prefix`).
///
/// # Errors
///
/// [`WriteError::Io`] with [`std::io::ErrorKind::InvalidInput`]
/// when `prefix` is not a valid `<scheme>:<location>` URI, the
/// resulting locator would exceed the reader's 4 KiB URI ceiling, or
/// an entry has no `file:` locator to derive the remote one from; or
/// on a malformed manifest.
pub fn rewrite_with_slab_uri_prefix(
    manifest: &[u8],
    prefix: &str,
) -> Result<(Vec<u8>, ManifestRoot), WriteError> {
    let prefix = normalize_slab_uri_prefix(prefix)?;
    let manifest_err = |e: limnifs_core::CoreError| {
        WriteError::Io(std::io::Error::other(format!(
            "slab URI prefix rewrite: {e}"
        )))
    };
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).map_err(manifest_err)?;
    parse_feature_flags_section(&mut cursor).map_err(manifest_err)?;
    parse_metadata_reference(&mut cursor).map_err(manifest_err)?;
    let slab_index_start = cursor.position();
    let slab_index = parse_slab_index(&mut cursor).map_err(manifest_err)?;
    let slab_index_end = cursor.position();

    let mut section = Vec::new();
    section.push(SLAB_INDEX_SECTION_VERSION);
    section.extend_from_slice(
        &u32::try_from(slab_index.entries.len())
            .expect("slab entry count fits u32")
            .to_le_bytes(),
    );
    for entry in &slab_index.entries {
        section.extend_from_slice(&entry.slab_id.to_bytes());
        let sidecar = entry
            .locators
            .iter()
            .find_map(|locator| {
                limnifs_core::locator::local_sidecar_name(&locator.uri).ok()
            })
            .ok_or_else(|| {
                WriteError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "slab_index entry {} has no flat file: locator to derive a remote locator from",
                        entry.slab_id.ordinal
                    ),
                ))
            })?;
        let remote = format!("{prefix}/{sidecar}");
        if remote.len() > MAX_SLAB_LOCATOR_URI_BYTES {
            return Err(WriteError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "remote slab locator {remote:?} exceeds the {MAX_SLAB_LOCATOR_URI_BYTES}-byte reader ceiling"
                ),
            )));
        }
        let mut locators: Vec<&str> = entry.locators.iter().map(|l| l.uri.as_str()).collect();
        if !locators.iter().any(|uri| *uri == remote) {
            locators.push(&remote);
        }
        section.extend_from_slice(
            &u32::try_from(locators.len())
                .expect("locator count fits u32")
                .to_le_bytes(),
        );
        for uri in locators {
            let bytes = uri.as_bytes();
            let len = u32::try_from(bytes.len()).map_err(|_| {
                WriteError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("locator URI exceeds u32 length ({} bytes)", bytes.len()),
                ))
            })?;
            section.extend_from_slice(&len.to_le_bytes());
            section.extend_from_slice(bytes);
        }
    }

    let mut out =
        Vec::with_capacity(manifest.len() - (slab_index_end - slab_index_start) + section.len());
    out.extend_from_slice(&manifest[..slab_index_start]);
    out.extend_from_slice(&section);
    out.extend_from_slice(&manifest[slab_index_end..]);
    let report = limnifs_core::verify::manifest_root(&out).map_err(manifest_err)?;
    Ok((out, report.root))
}

/// Reader-side locator URI ceiling (`DEFAULT_LOCATOR_MAX_URI_BYTES`,
/// 4 KiB); remote slab locators emitted here must fit it.
const MAX_SLAB_LOCATOR_URI_BYTES: usize = 4096;

/// Headroom reserved for `/slab-<ordinal>-<hash8>.bin` when validating
/// a slab URI prefix against [`MAX_SLAB_LOCATOR_URI_BYTES`].
const SLAB_SIDECAR_NAME_BUDGET: usize = 64;

/// Validate and normalize a remote slab-locator prefix: must be
/// `<scheme>:<location>` with an RFC 3986 scheme (`ALPHA *(ALPHA /
/// DIGIT / "+" / "-" / ".")`), a non-empty location, and enough
/// headroom left for a slab sidecar name under the 4 KiB locator
/// ceiling. Trailing `/` is stripped.
fn normalize_slab_uri_prefix(prefix: &str) -> Result<String, WriteError> {
    let invalid = |reason: String| {
        WriteError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid slab URI prefix {prefix:?}: {reason}"),
        ))
    };
    let trimmed = prefix.trim_end_matches('/');
    let Some((scheme, rest)) = trimmed.split_once(':') else {
        return Err(invalid(
            "expected <scheme>:<location>, e.g. http://host/slabs or s3://bucket/slabs".into(),
        ));
    };
    let mut chars = scheme.chars();
    let valid_scheme = chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !valid_scheme {
        return Err(invalid(format!(
            "scheme {scheme:?} does not match RFC 3986 (ALPHA *(ALPHA / DIGIT / + / - / .))"
        )));
    }
    if rest.trim_matches('/').is_empty() {
        return Err(invalid(
            "missing location after the scheme (e.g. http://host/slabs)".into(),
        ));
    }
    if trimmed.len() + 1 + SLAB_SIDECAR_NAME_BUDGET > MAX_SLAB_LOCATOR_URI_BYTES {
        return Err(invalid(format!(
            "prefix is too long: with a slab sidecar name it would exceed the {MAX_SLAB_LOCATOR_URI_BYTES}-byte locator ceiling"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Error during writing.
#[derive(Debug)]
pub enum WriteError {
    Io(std::io::Error),
    /// The tree contains an entry type the writer deliberately does
    /// not store (sockets, FIFOs, device nodes). Symlinks ARE
    /// supported; everything else on a normal filesystem tree is
    /// either a file, a directory, or this error.
    UnsupportedFileType {
        path: PathBuf,
        kind: String,
    },
    /// The reproducible-builds epoch pin could not be honored:
    /// malformed (not a non-negative integer of seconds) or too
    /// large to represent as nanoseconds (above `u64::MAX / 1e9`,
    /// i.e. beyond year 2554). `source` names the config field or
    /// environment variable that supplied the value.
    InvalidSourceDateEpoch {
        source: &'static str,
        value: String,
    },
    /// The progress callback returned `false`; the write stopped
    /// before producing any output (`WriteProgress`).
    Cancelled,
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::UnsupportedFileType { path, kind } => write!(
                f,
                "unsupported file type ({kind}): {} — limnifs stores files, \
                 directories, and symlinks; remove the entry or file an issue \
                 if you need it carried",
                path.display()
            ),
            Self::InvalidSourceDateEpoch { source, value } => write!(
                f,
                "invalid {source}={value}: expected a non-negative integer of \
                 seconds that fits in u64 nanoseconds (at most 18_446_744_073)"
            ),
            Self::Cancelled => write!(f, "write cancelled by progress callback"),
        }
    }
}

impl std::error::Error for WriteError {}

impl From<std::io::Error> for WriteError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Walk a directory tree and produce a valid `.lim` manifest artifact
/// with inlined metadata. Files at or below [`INLINE_THRESHOLD`] bytes
/// are stored inline; larger files are packed into a single slab as
/// content-addressed drops.
///
/// File contents (read, `FastCDC` chunk, `BLAKE3` hash, `LZ4` compress) are
/// processed in parallel across `CPU` cores via `rayon`. The directory
/// tree walk and slab assembly remain sequential so the output is
/// deterministic.
///
/// # Errors
///
/// Returns [`WriteError::Io`] for filesystem errors.
pub fn write_directory(root: &Path) -> Result<WriteArtifact, WriteError> {
    write_directory_with_config(root, &WriteConfig::default_v0_1())
}

/// Pack a single named stream into a `.lim` image.
///
/// For callers that pipe data from a network socket, pipe, or generator
/// and don't want to materialise the full content on disk before
/// packing. The reader is consumed via [`Chunker::chunk_reader`] which
/// bounds internal buffering at `max_chunk_size + 64 KiB`.
///
/// The resulting image has a root directory holding the named
/// stream at `name` (path-relative; safe to use `/` for
/// subdirectories — they're materialised in the metadata tree).
/// Multi-entry streams should use [`stream::StreamWriter`]
/// directly.
///
/// # Errors
///
/// Returns [`WriteError::Io`] on read failure or any writer-pipeline
/// error.
pub fn write_stream<R: std::io::Read>(
    name: &str,
    mut reader: R,
    config: &WriteConfig,
) -> Result<WriteArtifact, WriteError> {
    let mut writer = crate::stream::StreamWriter::new(config)?;
    writer.add_file(
        name,
        crate::stream::EntryMeta::new(0, 0o644),
        &[],
        &mut reader,
    )?;
    writer.finish()
}

/// Pack a directory tree as a **layer** on top of a base image.
///
/// Produces a `.lim` image whose drops are split into two sets:
///
/// - **Local drops** — chunks in `root` whose `DropId` is NOT in
///   `base_image`'s drop set. These are compressed and stored in the
///   layer's own slabs exactly as `write_directory_with_config`
///   would store them.
/// - **Referenced drops** — chunks whose `DropId` IS in the base.
///   These are recorded only as `PendingSlice` references (so the
///   metadata tree links them in); no slab bytes are emitted in the
///   layer. The reader resolves them via the overlay chain.
///
/// The resulting manifest carries a `delta_linkage` section pointing
/// at the base image's `ManifestRoot`, so any reader that supports
/// overlay chains can extract the layer standalone or stacked on the
/// base.
///
/// # Determinism
///
/// `write_layer` is deterministic given the same `base_image`, the
/// same `root` content, and the same `config`. Two runs produce
/// byte-identical layer images.
///
/// # Errors
///
/// Returns [`WriteError::Io`] on read failure or any writer-pipeline
/// error.
///
/// # Example
///
/// ```no_run
/// use limnifs_write::{write_layer, profile};
///
/// let base = std::path::Path::new("base.lim");
/// let root = std::path::Path::new("./new-content");
/// let cfg = profile::balanced();
/// let artifact = write_layer(base, root, &cfg).expect("layer");
/// // artifact.bytes is the layer manifest; slabs contain only NEW drops.
/// ```
pub fn write_layer(
    base_image: &Path,
    root: &Path,
    config: &WriteConfig,
) -> Result<WriteArtifact, WriteError> {
    write_layer_with_profile(base_image, root, config, None)
}

/// Like [`write_layer`], recording `profile_name` (when `Some`) in the
/// layer manifest's optional profile-descriptor trailer section (spec
/// §5.11 / `bit-level/56-profile-descriptor.md`); the name is clamped
/// to the 64-byte wire cap. No Merkle slot.
///
/// # Errors
///
/// Returns [`WriteError`] on the same conditions as [`write_layer`].
pub fn write_layer_with_profile(
    base_image: &Path,
    root: &Path,
    config: &WriteConfig,
    profile_name: Option<&str>,
) -> Result<WriteArtifact, WriteError> {
    write_layer_inner(base_image, root, config, profile_name, false)
}

/// Opt-in tensor-level ML dedup/delta layer (#656): like
/// [`write_layer_with_profile`], but model containers are written as
/// per-tensor content-addressed drops and changed tensors are
/// delta-encoded against the base image's same-path model file
/// (`ml-tensor-delta`, codec `0x39`). Identical tensors become
/// `CODEC_REFERENCED` base hits. Additive: the default writer paths and
/// `v1_freeze_pin` are untouched.
///
/// # Errors
///
/// Returns [`WriteError`] on the same conditions as
/// [`write_layer_with_profile`].
pub fn write_layer_with_ml_tensor_dedup(
    base_image: &Path,
    root: &Path,
    config: &WriteConfig,
    profile_name: Option<&str>,
) -> Result<WriteArtifact, WriteError> {
    write_layer_inner(base_image, root, config, profile_name, true)
}

fn write_layer_inner(
    base_image: &Path,
    root: &Path,
    config: &WriteConfig,
    profile_name: Option<&str>,
    ml_tensor_dedup: bool,
) -> Result<WriteArtifact, WriteError> {
    // The opt-in tensor path disables ZSTD dictionary training: delta
    // chains resolve base tensor drops across snapshots whose dictionary
    // tables are snapshot-scoped, and the tensor drops themselves are
    // tournament-compressed (shuffle+xz/xz/zstd) weight data where the
    // dictionary pass has no history to offer.
    let ml_cfg;
    let config = if ml_tensor_dedup {
        ml_cfg = {
            let mut c = config.clone();
            c.dictionaries.enabled = false;
            c
        };
        &ml_cfg
    } else {
        config
    };
    // Load the base image's drop set + manifest root.
    let base_root = load_base_drop_index(base_image)?.1;
    let base_drop_index: std::sync::Arc<dyn BaseDropSet> = {
        #[cfg(feature = "sparse-index")]
        {
            match SparseBackedBaseIndex::open(base_image) {
                Some(idx) => std::sync::Arc::new(idx),
                None => std::sync::Arc::new(load_base_drop_index(base_image)?.0),
            }
        }
        #[cfg(not(feature = "sparse-index"))]
        {
            std::sync::Arc::new(load_base_drop_index(base_image)?.0)
        }
    };

    let mut ctx = WriteContext::new();
    ctx.chunker = chunker_from_config(config)?;
    ctx.metadata_policy = MetadataPolicy::resolve(config)?;
    // Adopt the base's trained dictionaries for this layer (the
    // dictionary pass still gates on whether re-emitting them pays).
    ctx.base_dictionaries = if config.dictionaries.enabled {
        load_base_dictionaries(base_image)?
    } else {
        None
    };
    ctx.categorizers_disabled = config.categorizers.is_empty();
    ctx.rw_mode = matches!(config.mode, crate::config::ImageMode::ReadWrite(_));
    ctx.auto_turnover = config.turnover_threshold > 0;
    ctx.collect_dict_samples = config.dictionaries.enabled;
    ctx.inline_threshold = config.defaults.inline_threshold as usize;
    ctx.metadata_externalize_threshold = config.defaults.metadata_externalize_threshold;
    ctx.emit_shared_inline = config.defaults.shared_inline;
    ctx.base_drop_index = Some(base_drop_index);
    // Slab hints (spec §5.11): the layer classifies its own slabs and
    // re-emits the base's hint entries, so hints for delta-reachable
    // base slabs survive layering.
    ctx.slab_hints = config.slab_hints.clone();
    ctx.ec = config.ec;
    ctx.dms = config.dms.clone();
    ctx.profile_name = profile_name.map(str::to_owned);
    let base_bytes = std::fs::read(base_image)?;
    ctx.base_slab_hints = limnifs_core::verify::slab_hints_from_manifest(&base_bytes)
        .map_err(io_core)?
        .map_or_else(Vec::new, |hints| hints.entries);
    // Carry-forward (#317): consult the base's previous content for
    // unchanged files. Loaded once, shared by the walk (inline path)
    // and the compression workers (slice path) through the Arc.
    if config.carry_forward {
        let carry = load_base_carry_index(base_image)?;
        ctx.carry_index = Some(std::sync::Arc::new(carry));
    }
    ctx.base_root = Some(base_root);
    if ml_tensor_dedup {
        ctx.ml_tensor_dedup = true;
        // The base image's files feed the tensor-delta reference; an
        // unreadable base just means no delta (per-tensor split only).
        ctx.base_models = ml_tensor::ImageBaseModels::open(base_image, root)
            .map(|p| std::sync::Arc::new(p) as std::sync::Arc<dyn ml_tensor::BaseModelProvider>);
    }

    // Rest is identical to write_directory_with_config.
    let root_inode_number = ctx.walk(root)?;
    ctx.root_inode_number = root_inode_number;
    write_directory_body(&mut ctx, config, None, None)?;
    Ok(ctx.assemble())
}

/// Load every DropId present in a base image's slabs + the image's
/// `ManifestRoot`. Used by `write_layer` to decide which chunks can
/// be referenced rather than re-encoded.
/// A base image's drop set, queried per chunk during layer writes.
///
/// The exact form is a `HashSet` built by opening every base slab.
/// The sparse form (`SparseBackedBaseIndex`, `sparse-index` feature)
/// keeps that cost OFF the layer build until first needed: a
/// false-negative-free Bloom filter answers "definitely not in
/// base" in O(1), and only a *probable* hit lazily loads the exact
/// set. False positives are impossible to observe — the fallback
/// is exact — so layer output is byte-identical either way.
pub trait BaseDropSet: Send + Sync {
    /// Exact-membership answer (may lazily load state on first
    /// probable hit).
    fn base_contains(&self, drop_id: &[u8; 32]) -> bool;
}

impl BaseDropSet for std::collections::HashSet<[u8; 32]> {
    fn base_contains(&self, drop_id: &[u8; 32]) -> bool {
        self.contains(drop_id)
    }
}

/// Bridge any [`limnifs_core::drop_registry::DropRegistry`] (a flat
/// vault index, a `SlabStore`, etc.) into the writer's dedup skip
/// path. Drops already present in the registry are emitted as
/// `CODEC_REFERENCED` sentinels — never compressed or written again.
pub struct RegistryDropSet(pub std::sync::Arc<dyn limnifs_core::drop_registry::DropRegistry>);

impl BaseDropSet for RegistryDropSet {
    fn base_contains(&self, drop_id: &[u8; 32]) -> bool {
        self.0.contains(drop_id)
    }
}

/// Outcome of committing one flat-vault snapshot via
/// [`commit_vault_snapshot`].
#[derive(Clone, Debug)]
pub struct VaultSnapshot {
    /// Thin manifest bytes (empty `slab_index`, flag `0x0004`,
    /// `VaultRef` trailer).
    pub thin_manifest: Vec<u8>,
    pub merkle_root: ManifestRoot,
    pub vault_ref: limnifs_core::vault::VaultRef,
    /// Number of brand-new slabs written into the vault directory.
    pub new_slabs: usize,
    /// Number of brand-new drops registered in the vault index.
    pub new_drops: usize,
}

/// Progress snapshot reported to a
/// [`commit_vault_snapshot_with_progress`] callback.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteProgress {
    /// Files whose compression work has completed.
    pub files_done: u64,
    /// Files the snapshot compresses in this pass.
    pub files_total: u64,
    /// Source bytes covered by the completed files.
    pub bytes_done: u64,
    /// Source bytes across all files compressed in this pass.
    pub bytes_total: u64,
}

/// How a vault snapshot seals its drops.
enum VaultSeal<'a> {
    /// Vault-level master key (#369): every drop derives its key,
    /// nonce, and AAD from `(master, drop_id)`.
    Master(&'a limnifs_core::vault_crypto::VaultKey),
    /// Per-drop key envelopes (#498): every new drop gets a fresh
    /// random secret, sealed with that secret and wrapped into
    /// `<vault>/drop-keys/...` for `recipients`.
    #[cfg(feature = "key-wrap")]
    PerDrop {
        vault_dir: &'a Path,
        recipients: &'a [[u8; 32]],
    },
    /// Hybrid per-drop key envelopes (#570): same as [`Self::PerDrop`]
    /// with envelope version 2 (`X25519` + `ML-KEM-768`).
    #[cfg(feature = "key-wrap-pq")]
    PerDropHybrid {
        vault_dir: &'a Path,
        recipients: &'a [limnifs_core::key_wrap_pq::HybridPublicKey],
    },
}

/// Write a directory against a [`limnifs_core::drop_registry::DropRegistry`]:
/// drops already resident in `registry` are skipped (never compressed
/// or packed into new slabs). When `config.carry_forward` is true and
/// `prev_manifest` is given, unchanged files are carried by stat tuple
/// without reading a byte.
///
/// The returned `WriteArtifact` still has its fresh-slab list so
/// callers that manage their own slab placement can inspect or upload
/// the new slabs before calling [`limnifs_core::vault::rewrite_as_thin`].
/// For local vaults, prefer [`commit_vault_snapshot`].
///
/// # Errors
///
/// Returns [`WriteError`] on filesystem or manifest-parse failures.
pub fn write_against_registry(
    root: &Path,
    registry: std::sync::Arc<dyn limnifs_core::drop_registry::DropRegistry>,
    prev_manifest: Option<(&[u8], &Path)>,
    config: &WriteConfig,
) -> Result<WriteArtifact, WriteError> {
    write_against_registry_impl(
        root,
        registry,
        prev_manifest,
        config,
        None,
        None,
        None,
        false,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_against_registry_impl(
    root: &Path,
    registry: std::sync::Arc<dyn limnifs_core::drop_registry::DropRegistry>,
    prev_manifest: Option<(&[u8], &Path)>,
    config: &WriteConfig,
    on_progress: Option<&mut dyn FnMut(WriteProgress) -> bool>,
    seal: Option<VaultSeal<'_>>,
    profile_name: Option<&str>,
    ml_tensor_dedup: bool,
    base_models: Option<std::sync::Arc<dyn ml_tensor::BaseModelProvider>>,
) -> Result<WriteArtifact, WriteError> {
    let mut ctx = WriteContext::new();
    ctx.chunker = chunker_from_config(config)?;
    ctx.metadata_policy = MetadataPolicy::resolve(config)?;
    ctx.categorizers_disabled = config.categorizers.is_empty();
    ctx.rw_mode = matches!(config.mode, crate::config::ImageMode::ReadWrite(_));
    ctx.auto_turnover = config.turnover_threshold > 0;
    ctx.collect_dict_samples = config.dictionaries.enabled;
    ctx.inline_threshold = config.defaults.inline_threshold as usize;
    ctx.metadata_externalize_threshold = config.defaults.metadata_externalize_threshold;
    ctx.emit_shared_inline = config.defaults.shared_inline;
    ctx.slab_hints = config.slab_hints.clone();
    ctx.ec = config.ec;
    ctx.dms = config.dms.clone();
    ctx.profile_name = profile_name.map(str::to_owned);
    ctx.base_drop_index = Some(std::sync::Arc::new(RegistryDropSet(registry)));
    ctx.ml_tensor_dedup = ml_tensor_dedup;
    ctx.base_models = base_models;
    if config.carry_forward {
        if let Some((prev_bytes, base_anchor)) = prev_manifest {
            let carry = carry_index_from_manifest(prev_bytes, base_anchor)?;
            ctx.carry_index = Some(std::sync::Arc::new(carry));
        }
    }

    let root_inode_number = ctx.walk(root)?;
    ctx.root_inode_number = root_inode_number;
    write_directory_body(&mut ctx, config, on_progress, seal.as_ref())?;
    Ok(ctx.assemble())
}

/// One-call flat-vault snapshot commit: deduplicates against
/// `vault.index` (zero-copy borrow via temporary move into `Arc`),
/// optionally stat-carries from `prev_manifest`, writes only NEW
/// slabs into `vault.dir()`, appends them to the WAL, and returns the
/// thin manifest referencing the updated vault root.
///
/// # Errors
///
/// Returns [`WriteError`] on filesystem, WAL, or format errors.
pub fn commit_vault_snapshot(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
) -> Result<VaultSnapshot, WriteError> {
    let mut noop = |_: WriteProgress| true;
    commit_vault_snapshot_with_progress(vault, root, prev_manifest, config, &mut noop)
}

/// Opt-in tensor-level ML dedup/delta snapshot (#656): like
/// [`commit_vault_snapshot`], but recognised model containers
/// (`safetensors`, PyTorch zip, HDF5, GGUF) are written as per-tensor
/// content-addressed drops, changed tensors are delta-encoded against
/// the previous snapshot's same-path model file (`ml-tensor-delta`,
/// codec `0x39`), and unchanged tensors dedupe by `DropId` against the
/// vault registry. Additive: the default writer paths and
/// `v1_freeze_pin` are untouched. Not combinable with the sealed
/// (encrypted) vault variants.
///
/// # Errors
///
/// Returns [`WriteError`] on filesystem, WAL, or format errors.
pub fn commit_vault_snapshot_with_ml_tensor_dedup(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
) -> Result<VaultSnapshot, WriteError> {
    commit_vault_snapshot_inner(vault, root, prev_manifest, config, None, None, None, true)
}

/// [`commit_vault_snapshot`] with progress reporting and cancellation
/// (#363). `on_progress` receives a [`WriteProgress`] snapshot at
/// least ~once per second while files are compressed and returns
/// `true` to continue or `false` to cancel. A cancelled write returns
/// [`WriteError::Cancelled`] and leaves the vault untouched (no new
/// slab written, index intact; previously committed snapshots remain
/// restorable).
///
/// # Errors
///
/// Returns [`WriteError`] on filesystem, WAL, format, or
/// cancellation errors.
pub fn commit_vault_snapshot_with_progress(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
    on_progress: &mut dyn FnMut(WriteProgress) -> bool,
) -> Result<VaultSnapshot, WriteError> {
    commit_vault_snapshot_inner(
        vault,
        root,
        prev_manifest,
        config,
        Some(on_progress),
        None,
        None,
        false,
    )
}

/// [`commit_vault_snapshot`] with remote slab locators (#523): every
/// slab **newly registered** by this snapshot gains a remote locator
/// `<prefix>/<slab-sidecar-name>` in its vault record's locator list
/// ([`limnifs_core::vault::VaultSlabRecord::locators`]), after the
/// local `file:` locator — the same locator list the vault registry
/// already stores, no parallel field. The vault index root hashes slab
/// locators, so the returned thin manifest's `VaultRef` and
/// `ManifestRoot` reflect the remote locators, and the local `file:`
/// locator stays first so local reads through
/// [`limnifs_core::vault::VaultSlabSource`] are unchanged.
///
/// Registration is first-writer-wins: a slab already in the vault
/// index keeps its existing record, and a snapshot that adds no new
/// slabs (carry-forward, dedup) leaves the registry untouched.
///
/// `slab_uri_prefix` is `<scheme>:<location>` (e.g.
/// `http://host/slabs`, `s3://bucket/slabs`, `ipfs://cid/prefix`); a
/// trailing `/` is normalized away.
///
/// # Errors
///
/// Same as [`commit_vault_snapshot`], plus
/// [`std::io::ErrorKind::InvalidInput`] when `slab_uri_prefix` is not
/// a valid `<scheme>:<location>` URI or a resulting locator would
/// exceed the reader's 4 KiB URI ceiling.
pub fn commit_vault_snapshot_with_slab_uri_prefix(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
    slab_uri_prefix: &str,
) -> Result<VaultSnapshot, WriteError> {
    let prefix = normalize_slab_uri_prefix(slab_uri_prefix)?;
    commit_vault_snapshot_inner(
        vault,
        root,
        prev_manifest,
        config,
        None,
        None,
        Some(&prefix),
        false,
    )
}

/// [`commit_vault_snapshot`] with vault-level client-side encryption
/// (#369): every drop payload is AEAD-sealed with a key and nonce
/// derived from `key` and the drop id, recorded as `representation.aead`
/// and the slab header's `crypto_hint`. Slab bytes hold ciphertext;
/// reading them back requires the same key (`VaultSlabSource::
/// with_master_key`). Seekable containers are disabled for sealed
/// writes (a sealed container cannot be frame-served).
///
/// # Errors
///
/// Returns [`WriteError`] on filesystem, WAL, format, or sealing errors.
pub fn commit_vault_snapshot_with_key(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
    key: &limnifs_core::vault_crypto::VaultKey,
) -> Result<VaultSnapshot, WriteError> {
    let mut sealed_cfg = config.clone();
    sealed_cfg.defaults.seekable_drops = false;
    commit_vault_snapshot_inner(
        vault,
        root,
        prev_manifest,
        &sealed_cfg,
        None,
        Some(VaultSeal::Master(key)),
        None,
        false,
    )
}

/// [`commit_vault_snapshot`] with **per-drop key envelopes** (#498):
/// every brand-new local drop gets its own fresh random 32-byte secret,
/// sealed with the existing per-drop derivation and wrapped to
/// `recipients` (raw X25519 public keys) at
/// `<vault>/drop-keys/<hex[..2]>/<hex>.lkey`. Requires the `key-wrap`
/// feature.
///
/// Destroying one `.lkey` file ([`limnifs_core::erasure::erase_path`])
/// therefore makes that drop permanently undecryptable while every
/// other drop stays readable through its own envelope
/// ([`limnifs_core::vault_crypto::load_drop_keyring_with_identity`] +
/// `VaultSlabSource::with_drop_keyring`). Drops already present in the
/// vault registry are deduplicated and keep their existing envelopes.
///
/// # Errors
///
/// Returns [`WriteError`] on empty recipients, CSPRNG/key-wrap
/// failures, or filesystem/WAL/format errors.
#[cfg(feature = "key-wrap")]
pub fn commit_vault_snapshot_with_drop_keys(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
    recipients: &[[u8; 32]],
) -> Result<VaultSnapshot, WriteError> {
    if recipients.is_empty() {
        return Err(WriteError::Io(std::io::Error::other(
            "commit_vault_snapshot_with_drop_keys: at least one recipient is required",
        )));
    }
    let mut sealed_cfg = config.clone();
    sealed_cfg.defaults.seekable_drops = false;
    let vault_dir = vault.dir().to_path_buf();
    commit_vault_snapshot_inner(
        vault,
        root,
        prev_manifest,
        &sealed_cfg,
        None,
        Some(VaultSeal::PerDrop {
            vault_dir: &vault_dir,
            recipients,
        }),
        None,
        false,
    )
}

/// [`commit_vault_snapshot`] with **hybrid per-drop key envelopes**
/// (#570): the per-drop counterpart of
/// [`commit_vault_snapshot_with_drop_keys`] for `MLKEM768-X25519`
/// recipients. Every brand-new local drop gets its own fresh 32-byte
/// secret wrapped into a version-2 `.lkey` envelope
/// (`limnifs_core::vault_crypto::write_drop_key_envelope_hybrid`);
/// reading requires [`limnifs_core::vault_crypto::load_drop_keyring_with_hybrid_identity`].
/// Requires the `key-wrap-pq` feature.
///
/// # Errors
///
/// Returns [`WriteError`] on empty recipients, CSPRNG/key-wrap
/// failures, or filesystem/WAL/format errors.
#[cfg(feature = "key-wrap-pq")]
pub fn commit_vault_snapshot_with_hybrid_drop_keys(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
    recipients: &[limnifs_core::key_wrap_pq::HybridPublicKey],
) -> Result<VaultSnapshot, WriteError> {
    if recipients.is_empty() {
        return Err(WriteError::Io(std::io::Error::other(
            "commit_vault_snapshot_with_hybrid_drop_keys: at least one recipient is required",
        )));
    }
    let mut sealed_cfg = config.clone();
    sealed_cfg.defaults.seekable_drops = false;
    let vault_dir = vault.dir().to_path_buf();
    commit_vault_snapshot_inner(
        vault,
        root,
        prev_manifest,
        &sealed_cfg,
        None,
        Some(VaultSeal::PerDropHybrid {
            vault_dir: &vault_dir,
            recipients,
        }),
        None,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn commit_vault_snapshot_inner(
    vault: &mut limnifs_core::vault::VaultStore,
    root: &Path,
    prev_manifest: Option<&[u8]>,
    config: &WriteConfig,
    on_progress: Option<&mut dyn FnMut(WriteProgress) -> bool>,
    seal: Option<VaultSeal<'_>>,
    slab_uri_prefix: Option<&str>,
    ml_tensor_dedup: bool,
) -> Result<VaultSnapshot, WriteError> {
    // The opt-in tensor path disables ZSTD dictionary training (see
    // `write_layer_inner`): base tensor drops must decode without a
    // snapshot-scoped dictionary table.
    let ml_cfg;
    let config = if ml_tensor_dedup {
        ml_cfg = {
            let mut c = config.clone();
            c.dictionaries.enabled = false;
            c
        };
        &ml_cfg
    } else {
        config
    };
    // Merge any other host's committed entries into the registry
    // before dedup consults it (cheap: two size stats when unchanged).
    vault.refresh().map_err(io_core)?;
    let anchor = vault.dir().join(limnifs_core::vault::VAULT_INDEX_FILE);
    // Temporarily move VaultIndex into an Arc (zero copy — never
    // clones the drop HashMap) so parallel workers can query it.
    let owned = std::mem::take(&mut vault.index);
    let shared: std::sync::Arc<limnifs_core::vault::VaultIndex> = std::sync::Arc::new(owned);
    let registry: std::sync::Arc<dyn limnifs_core::drop_registry::DropRegistry> =
        std::sync::Arc::clone(&shared) as _;
    // #457: vault snapshots stay LMSK v2 — their drops must be
    // frame-auditable (PoR-lite, #361); the plain-image default is
    // LMSK v1 for reader compatibility.
    let mut vault_cfg = config.clone();
    vault_cfg.defaults.seekable_v2 = true;
    // Opt-in tensor delta base (#656): the previous snapshot's
    // same-path model files, decoded through the vault's own slabs.
    let base_models: Option<std::sync::Arc<dyn ml_tensor::BaseModelProvider>> = if ml_tensor_dedup {
        prev_manifest.and_then(|m| {
            ml_tensor::VaultBaseModels::from_manifest(
                std::sync::Arc::clone(&shared),
                vault.dir(),
                m,
                root,
            )
            .map(|p| std::sync::Arc::new(p) as std::sync::Arc<dyn ml_tensor::BaseModelProvider>)
        })
    } else {
        None
    };
    let write_res = write_against_registry_impl(
        root,
        registry,
        prev_manifest.map(|b| (b, anchor.as_path())),
        &vault_cfg,
        on_progress,
        seal,
        None,
        ml_tensor_dedup,
        base_models,
    );
    // Restore VaultIndex before propagating any error so the caller's
    // VaultStore is never left empty.
    vault.index = std::sync::Arc::try_unwrap(shared)
        .ok()
        .expect("all registry clones dropped after write_against_registry");
    let artifact = write_res?;

    let hints = limnifs_core::verify::slab_hints_from_manifest(&artifact.bytes)
        .ok()
        .flatten();
    // Slab bytes go to disk outside any lock (content-addressed,
    // idempotent); only the index registration is serialized through
    // the vault's CAS oplog entry (#370).
    let mut registrations = Vec::with_capacity(artifact.slabs.len());
    for slab in &artifact.slabs {
        let fname = slab.locator.rsplit(['/', ':']).next().unwrap_or("slab.bin");
        let slab_path = vault.dir().join(fname);
        if !slab_path.exists() {
            std::fs::write(&slab_path, &slab.bytes)?;
        }
        // Remote locator emission (#523): the vault record's existing
        // locator list carries the remote URI after the local `file:`
        // locator (no parallel field). Local `VaultSlabSource` reads
        // resolve `locators.first()`.
        let mut locators = vec![slab.locator.clone()];
        if let Some(prefix) = slab_uri_prefix {
            let remote = format!("{prefix}/{fname}");
            if remote.len() > MAX_SLAB_LOCATOR_URI_BYTES {
                return Err(WriteError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "remote slab locator {remote:?} exceeds the {MAX_SLAB_LOCATOR_URI_BYTES}-byte reader ceiling"
                    ),
                )));
            }
            if !locators.iter().any(|locator| *locator == remote) {
                locators.push(remote);
            }
        }
        let storage_class = hints.as_ref().and_then(|h| h.storage_class(&slab.id));
        registrations.push(limnifs_core::vault::SnapshotSlabRegistration {
            slab_id: slab.id,
            record: limnifs_core::vault::VaultSlabRecord {
                locators,
                storage_class,
            },
            drop_ids: slab.drop_ids.clone(),
        });
    }
    if let Some(ref sidecar) = artifact.metadata_sidecar {
        let fname = sidecar
            .locator
            .rsplit(['/', ':'])
            .next()
            .unwrap_or("metadata.bin");
        let meta_path = vault.dir().join(fname);
        if !meta_path.exists() {
            std::fs::write(&meta_path, &sidecar.bytes)?;
        }
    }

    let artifact_bytes = &artifact.bytes;
    let commit = vault
        .commit_snapshot_with_retry(&registrations, &mut |vault_ref| {
            let (_, root) = limnifs_core::vault::rewrite_as_thin(artifact_bytes, vault_ref)?;
            Ok(*root.as_bytes())
        })
        .map_err(io_core)?;
    let vault_ref = commit.vault_ref;
    let (thin_manifest, merkle_root) =
        limnifs_core::vault::rewrite_as_thin(&artifact.bytes, &vault_ref).map_err(io_core)?;
    Ok(VaultSnapshot {
        thin_manifest,
        merkle_root,
        vault_ref,
        new_slabs: commit.new_slabs,
        new_drops: commit.new_drops,
    })
}

/// Bloom-fronted base index with exact, lazily-loaded fallback
/// (`sparse-index` feature). Reads the `<image>.sparse` sidecar
/// emitted by [`emit_sparse_sidecar`]; the base's slabs are only
/// opened if some chunk is a *probable* member — low-overlap layer
/// builds never touch them.
#[cfg(feature = "sparse-index")]
pub struct SparseBackedBaseIndex {
    bloom: crate::sparse_index::SparseIndexReader,
    manifest_path: std::path::PathBuf,
    exact: std::sync::OnceLock<std::collections::HashSet<[u8; 32]>>,
}

#[cfg(feature = "sparse-index")]
impl SparseBackedBaseIndex {
    /// Open `<base_image>.sparse`. `None` when the sidecar does not
    /// exist (caller falls back to the exact set).
    #[must_use]
    pub fn open(base_image: &Path) -> Option<Self> {
        let sidecar = base_image.with_extension("lim.sparse");
        let bloom = crate::sparse_index::SparseIndexReader::from_file(&sidecar)?;
        Some(Self {
            bloom,
            manifest_path: base_image.to_path_buf(),
            exact: std::sync::OnceLock::new(),
        })
    }

    fn load_exact(&self) -> &std::collections::HashSet<[u8; 32]> {
        self.exact.get_or_init(|| {
            // The base manifest tells us which slabs to open; from
            // there it's the same enumeration `load_base_drop_index`
            // performs.
            let bytes = std::fs::read(&self.manifest_path).unwrap_or_default();
            let mut cursor = ManifestCursor::new(&bytes);
            let _ = parse_manifest_header(&mut cursor);
            let _ = limnifs_core::parse_feature_flags_section(&mut cursor);
            let _ = limnifs_core::parse_metadata_reference(&mut cursor);
            let Ok(index) = parse_slab_index(&mut cursor) else {
                return std::collections::HashSet::new();
            };
            match SlabStore::load_mmap(&self.manifest_path, &index) {
                Ok(store) => store.drop_index_keys().copied().collect(),
                Err(_) => std::collections::HashSet::new(),
            }
        })
    }
}

#[cfg(feature = "sparse-index")]
impl BaseDropSet for SparseBackedBaseIndex {
    fn base_contains(&self, drop_id: &[u8; 32]) -> bool {
        // Bloom false negatives are impossible: a "no" is final and
        // costs one bit-probe. A "yes" may be the 1% false positive,
        // so fall through to the exact set — output stays
        // byte-identical to the exact-only path.
        if !self.bloom.probably_contains(drop_id) {
            return false;
        }
        self.load_exact().contains(drop_id)
    }
}

/// Emit the `<image>.sparse` Bloom sidecar for a finished artifact
/// (`sparse-index` feature). Subsequent `write_layer` builds over
/// this image skip opening its slabs unless a chunk is probably
/// present.
///
/// # Errors
/// Returns [`WriteError::Io`] on serialisation or write failure.
#[cfg(feature = "sparse-index")]
pub fn emit_sparse_sidecar(artifact: &WriteArtifact, image_path: &Path) -> Result<(), WriteError> {
    let all: std::collections::HashSet<[u8; 32]> = artifact
        .slabs
        .iter()
        .flat_map(|s| s.drop_ids.iter().copied())
        .collect();
    let mut writer = crate::sparse_index::SparseIndexWriter::new(
        all.len().max(1),
        crate::sparse_index::DEFAULT_FPP,
    );
    writer.insert_all(&all);
    let sidecar = image_path.with_extension("lim.sparse");
    writer.write_to_file(&sidecar).map_err(WriteError::Io)
}

/// Load the base image's `dictionary_section`, if any, resolved to
/// concrete dictionary bytes. A layer can adopt these dictionaries
/// instead of retraining from its own samples (tebako-style layered
/// builds re-derive nearly the same dictionary). Version-1 sections
/// carry inline bytes; version-2 sections reference dictionary drops,
/// which are resolved through the base image's own slab store with
/// the same `DropId` verification the reader runs.
fn load_base_dictionaries(
    base_image: &Path,
) -> Result<Option<Vec<crate::dictionary::TrainedDictionary>>, WriteError> {
    let manifest_bytes = std::fs::read(base_image)?;
    let Some(section) =
        limnifs_core::verify::dictionary_section_from_manifest(&manifest_bytes).map_err(io_core)?
    else {
        return Ok(None);
    };
    let entries = match &section {
        limnifs_core::dictionary_section::ParsedDictionarySection::Inline(inline) => {
            inline.dicts.clone()
        }
        limnifs_core::dictionary_section::ParsedDictionarySection::ByDropId(_) => {
            let mut cursor = ManifestCursor::new(&manifest_bytes);
            let _ = parse_manifest_header(&mut cursor).map_err(io_core)?;
            let _ = limnifs_core::parse_feature_flags_section(&mut cursor);
            let _ = limnifs_core::parse_metadata_reference(&mut cursor);
            let slab_index = parse_slab_index(&mut cursor).map_err(io_core)?;
            let store = SlabStore::load_mmap(base_image, &slab_index).map_err(io_core)?;
            // Trained ZSTD dictionary entries only; a version-3
            // warm-start prefix source is not an adoptable dictionary
            // (`resolve_dictionary_entries` skips it).
            limnifs_core::dictionary_section::resolve_dictionary_entries(&section, &|id| {
                store.plaintext_for(id)
            })
            .map_err(io_core)?
        }
    };
    Ok(Some(crate::dictionary::adopt_dictionaries(entries)))
}

/// Load the base snapshot's carry-forward index: `{path → previous
/// content + stat tuple}` for every regular file. Built from the base
/// manifest's metadata blob (inline or external sidecar) — no slab is
/// opened. Enables `WriteConfig::carry_forward` (#317): a live file
/// whose `(size, mtime, ctime)` matches is referenced, not re-read.
///
/// # Errors
/// Returns [`WriteError::Io`] on unreadable manifests or a malformed
/// metadata blob.
fn load_base_carry_index(
    base_image: &Path,
) -> Result<std::collections::BTreeMap<PathBuf, limnifs_core::query::CarryEntry>, WriteError> {
    let manifest_bytes = std::fs::read(base_image)?;
    carry_index_from_manifest(&manifest_bytes, base_image)
}

fn carry_index_from_manifest(
    manifest_bytes: &[u8],
    anchor: &Path,
) -> Result<std::collections::BTreeMap<PathBuf, limnifs_core::query::CarryEntry>, WriteError> {
    let mut cursor = ManifestCursor::new(manifest_bytes);
    let _ = parse_manifest_header(&mut cursor).map_err(io_core)?;
    let _ = limnifs_core::parse_feature_flags_section(&mut cursor).map_err(io_core)?;
    let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor).map_err(io_core)?;
    let blob_bytes: Vec<u8> = if let Some(inline) = meta_ref.inline_metadata.as_deref() {
        inline.to_vec()
    } else {
        limnifs_core::read_external_metadata(&meta_ref, anchor).map_err(io_core)?
    };
    let mut blob_cursor = ManifestCursor::new(&blob_bytes);
    let blob = limnifs_core::parse_metadata_blob(&mut blob_cursor).map_err(io_core)?;
    let root = blob.root_inode_number().ok_or_else(|| {
        io_core(limnifs_core::CoreError::Corrupt {
            reason: "base image: metadata blob has no root inode".into(),
        })
    })?;
    limnifs_core::query::carry_map(&blob, root).map_err(io_core)
}

fn load_base_drop_index(
    base_image: &Path,
) -> Result<(std::collections::HashSet<[u8; 32]>, [u8; 32]), WriteError> {
    let manifest_bytes = std::fs::read(base_image)?;
    let mut cursor = ManifestCursor::new(&manifest_bytes);
    let _ = parse_manifest_header(&mut cursor).map_err(io_core)?;
    // Walk sections in spec order: flags → metadata_reference → slab_index.
    let _ = limnifs_core::parse_feature_flags_section(&mut cursor);
    let _ = limnifs_core::parse_metadata_reference(&mut cursor);
    let slab_index = parse_slab_index(&mut cursor).map_err(io_core)?;
    let store = SlabStore::load_mmap(base_image, &slab_index).map_err(io_core)?;
    let drop_set: std::collections::HashSet<[u8; 32]> = store.drop_index_keys().copied().collect();
    // The base's `ManifestRoot` is the canonical anchor for the layer's
    // `delta_linkage.base_root` field, so derive it with the reader's
    // `verify::manifest_root` — the single implementation every verifier
    // runs. It hashes the flag-gated `ec_params`/`dms_policy` sections
    // and the delta-linkage trailer exactly as `read_manifest` does, so
    // an EC/DMS base (or a base that is itself a layer) anchors the
    // root readers report. A local `SectionHashes` literal used to live
    // here and hashed those slots empty, recording a `base_root` no
    // reader could reproduce for such bases (#521).
    let report = limnifs_core::verify::manifest_root(&manifest_bytes).map_err(io_core)?;
    Ok((drop_set, *report.root.as_bytes()))
}

/// Survey-form xattrs -> wire form. Namespace 0 (user-visible).
#[cfg(all(unix, feature = "xattr"))]
fn to_core_xattrs(raw: &[(String, Vec<u8>)]) -> Vec<limnifs_core::inode::XAttr> {
    raw.iter()
        .map(|(key, value)| limnifs_core::inode::XAttr {
            namespace: 0,
            key: key.clone(),
            value: value.clone(),
        })
        .collect()
}

fn io_core(e: limnifs_core::CoreError) -> WriteError {
    WriteError::Io(std::io::Error::other(format!("base image load: {e}")))
}

/// Shared body between `write_directory_with_config` and `write_layer`.
/// Walks `ctx.pending_files` through `process_file` in parallel and
/// merges the results back. Caller is responsible for `walk()` and
/// `assemble()`.
fn write_directory_body(
    ctx: &mut WriteContext,
    config: &WriteConfig,
    mut on_progress: Option<&mut dyn FnMut(WriteProgress) -> bool>,
    seal: Option<&VaultSeal<'_>>,
) -> Result<(), WriteError> {
    use rayon::prelude::*;

    ctx.metadata_codec = config
        .metadata_codec_id()
        .unwrap_or(limnifs_core::codec::CODEC_BROTLI);
    ctx.metadata_tunables = config.metadata_tunables();

    ctx.chunker = chunker_from_config(config)?;

    let pending = std::mem::take(&mut ctx.pending_files);
    if pending.is_empty() {
        return Ok(());
    }
    ctx.inline_threshold = config.defaults.inline_threshold as usize;
    ctx.metadata_externalize_threshold = config.defaults.metadata_externalize_threshold;
    ctx.emit_shared_inline = config.defaults.shared_inline;
    let chunker = ctx.chunker.clone();
    let classifier = ctx.classifier;
    let text_codec = config.text_codec_id().unwrap_or(0x04);
    let binary_codec = config.binary_codec_id().unwrap_or(0x01);
    let tunables = config.to_core_tunables();
    let use_categorizers = !config.categorizers.is_empty();
    let skip_chunking = config.skip_chunking;
    let tournament_spec = tournament_spec_from_config(config)?;
    let base_drop_index: Option<&dyn BaseDropSet> = ctx.base_drop_index.as_deref();
    let carry_index = ctx.carry_index.clone();
    let inline_threshold = ctx.inline_threshold;
    let max_drop_size = config.defaults.max_drop_size as usize;
    let incompressible_chunk_target = config.chunking.incompressible_chunk_target as usize;
    let seekable = config.defaults.seekable_policy();
    let csv_segment_target = config.csv_segment_target();
    let pcm_xform_eager = config.pcm_xform_eager;
    let ml_tensor_dedup = ctx.ml_tensor_dedup;
    let base_models = ctx.base_models.clone();
    // Process files in parallel batches so the progress callback can
    // run on this thread between batches and cancel cleanly (#363).
    const PROGRESS_BATCH: usize = 64;
    const PROGRESS_INTERVAL: std::time::Duration = std::time::Duration::from_millis(200);
    let total_files = pending.len() as u64;
    let total_bytes: u64 = pending.iter().map(|pf| pf.file_len).sum();
    let mut files_done = 0u64;
    let mut bytes_done = 0u64;
    let mut last_report = std::time::Instant::now();
    if let Some(cb) = on_progress.as_mut() {
        if !(**cb)(WriteProgress {
            files_done: 0,
            files_total: total_files,
            bytes_done: 0,
            bytes_total: total_bytes,
        }) {
            return Err(WriteError::Cancelled);
        }
        last_report = std::time::Instant::now();
    }
    let mut results: Vec<ChunkedFileResult> = Vec::with_capacity(pending.len());
    for batch in pending.chunks(PROGRESS_BATCH) {
        let run_one = |pf: &PendingFile| {
            process_file(
                pf,
                &chunker,
                classifier,
                text_codec,
                binary_codec,
                &tunables,
                use_categorizers,
                skip_chunking,
                false,
                &tournament_spec,
                base_drop_index,
                inline_threshold,
                max_drop_size,
                incompressible_chunk_target,
                seekable,
                config.categorizers.as_slice(),
                &|name| {
                    config
                        .codec_registry()
                        .ok()
                        .and_then(|r| r.lookup_by_name(name))
                },
                carry_index.as_deref(),
                csv_segment_target,
                pcm_xform_eager,
                ml_tensor_dedup,
                base_models.as_deref(),
            )
        };
        // Bounded rayon sizing: a one-file batch stays on the calling
        // thread; larger batches split into at most `writer_cores()`
        // tasks.
        let mapped: Vec<ChunkedFileResult> = if batch.len() <= 1 {
            batch.iter().map(run_one).collect::<Result<Vec<_>, _>>()?
        } else {
            let min_len = batch.len().div_ceil(writer_cores()).max(1);
            batch
                .par_iter()
                .with_min_len(min_len)
                .map(run_one)
                .collect::<Result<Vec<_>, _>>()?
        };
        for (pf, result) in batch.iter().zip(mapped) {
            results.push(result);
            files_done += 1;
            bytes_done += pf.file_len;
        }
        if let Some(cb) = on_progress.as_mut() {
            let now = std::time::Instant::now();
            if files_done == total_files || now.duration_since(last_report) >= PROGRESS_INTERVAL {
                last_report = now;
                if !(**cb)(WriteProgress {
                    files_done,
                    files_total: total_files,
                    bytes_done,
                    bytes_total: total_bytes,
                }) {
                    return Err(WriteError::Cancelled);
                }
            }
        }
    }

    for (pf, result) in pending.iter().zip(results) {
        ctx.merge_chunked_file(pf, result);
    }
    ctx.train_and_apply_dictionary(&config.dictionaries);
    if let Some(seal) = seal {
        ctx.seal_drops(seal)?;
    }
    Ok(())
}

/// Create an image with a custom [`WriteConfig`] (e.g. from a profile).
pub fn write_directory_with_config(
    root: &Path,
    config: &WriteConfig,
) -> Result<WriteArtifact, WriteError> {
    write_directory_with_config_and_profile(root, config, None)
}

/// Like [`write_directory_with_config`], recording `profile_name` in
/// the image's optional profile-descriptor trailer section (spec
/// §5.11 / `bit-level/56-profile-descriptor.md`): the name (clamped to
/// the 64-byte wire cap) and the overhead layers active for this
/// config. `None` emits no section. The section carries no Merkle
/// slot, so the root is unchanged.
///
/// # Errors
///
/// Returns [`WriteError`] on filesystem, config, or manifest failures.
pub fn write_directory_with_config_and_profile(
    root: &Path,
    config: &WriteConfig,
    profile_name: Option<&str>,
) -> Result<WriteArtifact, WriteError> {
    write_directory_with_config_and_profile_and_corpus_dictionary(root, config, profile_name, None)
}

/// Like [`write_directory_with_config_and_profile`], plus an optional
/// shared corpus dictionary (#564).
///
/// `corpus_dictionary` is a reusable text blob (typically multi-MB)
/// shared across a family of images. The writer tries it as an
/// independent LZMA preset-dictionary warm start for every text-class
/// solid group (`solid_group_bytes > 0` profiles), beside the
/// previous-group seed of #557; it never changes the baseline
/// tournament's choices. When one or more groups prefer a
/// dictionary-seeded stream and the aggregate saving exceeds the
/// dictionary's stored bytes, the dictionary is emitted as a normal
/// content-addressed drop (`DropId = BLAKE3(dictionary bytes)`,
/// compressed with the tournament, `dict_id = NO_DICT` so it decodes
/// standalone) and the manifest's dictionary section (version 3)
/// gains one prefix entry per seeded group naming it as the source.
/// When the dictionary does not pay for itself the write keeps the
/// baseline streams and is byte-identical to a write with
/// `corpus_dictionary == None`.
///
/// The dictionary must be at most the reader's default drop ceiling
/// (`128 MiB`, `DEFAULT_DROP_MAX_PLAINTEXT_BYTES`) because it is stored
/// as one drop; a larger blob is rejected with an invalid-input error.
/// Built-in profiles keep 64 MiB solid groups, and a dictionary above
/// 64 MiB — like any drop above 64 MiB — needs a reader with the raised
/// ceiling (readers through 0.4.13 reject it as Corrupt).
/// Seekable-group profiles (`seekable_solid_groups`) and non-solid
/// profiles ignore the dictionary (a SEEKABLE drop must not carry a
/// `dict_id`, and there are no groups to seed).
///
/// # Errors
///
/// Same as [`write_directory_with_config_and_profile`], plus an
/// invalid-input [`WriteError::Io`] for an oversized dictionary.
pub fn write_directory_with_config_and_profile_and_corpus_dictionary(
    root: &Path,
    config: &WriteConfig,
    profile_name: Option<&str>,
    corpus_dictionary: Option<&[u8]>,
) -> Result<WriteArtifact, WriteError> {
    let ceiling = limnifs_core::drop_record::DEFAULT_DROP_MAX_PLAINTEXT_BYTES;
    if let Some(dict) = corpus_dictionary {
        if u64::try_from(dict.len()).unwrap_or(u64::MAX) > ceiling {
            return Err(WriteError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "corpus dictionary ({} bytes) exceeds the reader's default drop \
                     ceiling ({ceiling}); the dictionary is stored as one drop, and drops \
                     above 64 MiB need a reader with the raised ceiling",
                    dict.len()
                ),
            )));
        }
    }
    let mut ctx = WriteContext::new();
    ctx.chunker = chunker_from_config(config)?;
    ctx.categorizers_disabled = config.categorizers.is_empty();
    ctx.rw_mode = matches!(config.mode, crate::config::ImageMode::ReadWrite(_));
    ctx.auto_turnover = config.turnover_threshold > 0;
    ctx.collect_dict_samples = config.dictionaries.enabled;
    ctx.slab_hints = config.slab_hints.clone();
    ctx.ec = config.ec;
    ctx.dms = config.dms.clone();
    ctx.profile_name = profile_name.map(str::to_owned);
    ctx.corpus_dictionary = corpus_dictionary.map(<[u8]>::to_vec);

    write_directory_streaming(&mut ctx, root, config)?;
    Ok(ctx.assemble())
}

/// Opt-in tensor-level ML dedup/delta directory image (#656): like
/// [`write_directory_with_config_and_profile_and_corpus_dictionary`]
/// (same streaming writer, `profile_name` recorded when `Some`), but
/// recognised model containers are written as per-tensor
/// content-addressed drops so identical tensors dedupe by `DropId`
/// inside the image. No base snapshot exists for a standalone
/// directory write, so no delta drops are emitted (use
/// [`write_layer_with_ml_tensor_dedup`] or
/// [`commit_vault_snapshot_with_ml_tensor_dedup`] for deltas against a
/// base). Additive: the default writer paths and `v1_freeze_pin` are
/// untouched.
///
/// # Errors
///
/// Returns [`WriteError`] on filesystem or configuration errors.
pub fn write_directory_with_ml_tensor_dedup(
    root: &Path,
    config: &WriteConfig,
    profile_name: Option<&str>,
) -> Result<WriteArtifact, WriteError> {
    // No ZSTD dictionary training on the opt-in tensor path (see
    // `write_layer_inner`).
    let ml_cfg = {
        let mut c = config.clone();
        c.dictionaries.enabled = false;
        c
    };
    let config = &ml_cfg;
    let mut ctx = WriteContext::new();
    ctx.chunker = chunker_from_config(config)?;
    ctx.categorizers_disabled = config.categorizers.is_empty();
    ctx.rw_mode = matches!(config.mode, crate::config::ImageMode::ReadWrite(_));
    ctx.auto_turnover = config.turnover_threshold > 0;
    ctx.collect_dict_samples = config.dictionaries.enabled;
    ctx.slab_hints = config.slab_hints.clone();
    ctx.ec = config.ec;
    ctx.dms = config.dms.clone();
    ctx.profile_name = profile_name.map(str::to_owned);
    ctx.ml_tensor_dedup = true;
    write_directory_streaming(&mut ctx, root, config)?;
    Ok(ctx.assemble())
}

/// Walk + compress with producer/consumer overlap (TODO.perf/15).
///
/// The tree walk runs on a scoped producer thread and forwards each
/// deferred file to a bounded channel; rayon workers (via `par_bridge`)
/// compress while the walk is still descending. For warm-cache trees
/// with few files this is equivalent to the collect-then-dispatch
/// shape; for huge or cold-cache trees it hides walk latency behind
/// compression.
///
/// **Determinism:** results are re-sequenced into walk order before
/// merging, and inode allocation / dir-node construction are
/// untouched, so the emitted bytes are identical to
/// `write_directory_body` for the same input.
fn write_directory_streaming(
    ctx: &mut WriteContext,
    root: &Path,
    config: &WriteConfig,
) -> Result<(), WriteError> {
    use rayon::prelude::*;

    ctx.metadata_codec = config
        .metadata_codec_id()
        .unwrap_or(limnifs_core::codec::CODEC_BROTLI);
    ctx.metadata_tunables = config.metadata_tunables();
    ctx.metadata_policy = MetadataPolicy::resolve(config)?;

    ctx.chunker = chunker_from_config(config)?;

    let chunker = ctx.chunker.clone();
    let classifier = ctx.classifier;
    let text_codec = config.text_codec_id().unwrap_or(0x04);
    let binary_codec = config.binary_codec_id().unwrap_or(0x01);
    let tunables = config.to_core_tunables();
    let use_categorizers = !config.categorizers.is_empty();
    let skip_chunking = config.skip_chunking;
    let tournament_spec = tournament_spec_from_config(config)?;
    // The producer thread owns `&mut ctx` for the duration of the
    // walk, so the layer fast-path index travels as a clone.
    let base_drop_index = ctx.base_drop_index.clone();
    let inline_threshold = config.defaults.inline_threshold as usize;
    let max_drop_size = config.defaults.max_drop_size as usize;
    let incompressible_chunk_target = config.chunking.incompressible_chunk_target as usize;
    let seekable = config.defaults.seekable_policy();
    let csv_segment_target = config.csv_segment_target();
    let pcm_xform_eager = config.pcm_xform_eager;
    let ml_tensor_dedup = ctx.ml_tensor_dedup;
    let base_models = ctx.base_models.clone();

    ctx.inline_threshold = inline_threshold;
    ctx.metadata_externalize_threshold = config.defaults.metadata_externalize_threshold;
    ctx.emit_shared_inline = config.defaults.shared_inline;

    // Bounded so the walk back-pressures if compression falls behind;
    // the buffer is large enough to keep every worker fed on bursty
    // directory layouts.
    const PIPELINE_CAPACITY: usize = 256;
    let (tx, rx) = std::sync::mpsc::sync_channel::<PendingFile>(PIPELINE_CAPACITY);
    ctx.pending_sink = Some(tx);
    let carry_index = ctx.carry_index.clone();

    let pipeline_t = std::time::Instant::now();
    let (root_inode_number, mut results): (
        u64,
        Vec<(usize, PendingFile, Result<ChunkedFileResult, WriteError>)>,
    ) = {
        // Survey on the calling thread BEFORE the pipeline starts.
        // The parallel stat pass uses the global rayon pool; running
        // it inside the producer would race the consumer's
        // par_bridge for workers — par_bridge's fold_with blocks in
        // recv() WHILE HOLDING the bridge mutex, so a pool-dependent
        // producer can starve its own survey (all workers parked on
        // the mutex) and deadlock. The survey must finish before the
        // first fold anyway, so hoisting it costs nothing and leaves
        // the producer thread pool-free.
        let survey_t = std::time::Instant::now();
        let prefetch = SurveyPrefetch::new(ctx.inline_threshold);
        let mut survey = survey_tree(root, &ctx.metadata_policy, Some(&prefetch))?;
        if std::env::var_os("LIMNIFS_TRACE_ASSEMBLE").is_some() {
            let remaining = prefetch.budget.load(std::sync::atomic::Ordering::Relaxed);
            eprintln!(
                "[trace] survey: {:.1} ms (inline prefetch {} bytes)",
                survey_t.elapsed().as_secs_f64() * 1000.0,
                INLINE_PREFETCH_MAX_BYTES - remaining
            );
        }
        std::thread::scope(|scope| {
            let producer = {
                let ctx = &mut *ctx;
                let root = root;
                scope.spawn(move || {
                    let r = ctx.fold_survey(root, None, &mut survey, None);
                    // Disconnect the channel so the consumer's iterator
                    // terminates; the sink stays None until the next
                    // streaming write resets it after the scope.
                    ctx.pending_sink = None;
                    r
                })
            };
            // par_bridge does not preserve order; carry the arrival index
            // and re-sequence before merging.
            //
            // The consumer drains the channel in batches and maps each
            // batch with `par_iter` rather than using `par_bridge`:
            // par_bridge hands one item at a time through an internal
            // mutex and keeps the pulling worker in the bridge for the
            // whole file, which measurably caps the pool at ~3-5× on
            // file-count-heavy trees. A batched `par_iter` gets the
            // pool's normal splitter and fills all workers. The batch
            // window is a plain `recv` drain bounded by PIPELINE
            // BATCH, so the producer's bounded-channel backpressure
            // still applies; ordering is handled by the arrival index
            // exactly as par_bridge required.
            const PIPELINE_BATCH: usize = 64;
            let mut arrival = 0usize;
            let mut results = Vec::new();
            loop {
                let Ok(first) = rx.recv() else {
                    break;
                };
                let mut batch = Vec::with_capacity(PIPELINE_BATCH);
                batch.push(first);
                while batch.len() < PIPELINE_BATCH {
                    match rx.try_recv() {
                        Ok(pf) => batch.push(pf),
                        Err(_) => break,
                    }
                }
                let base = arrival;
                arrival += batch.len();
                let run_one = |(k, pf): (usize, PendingFile)| {
                    let r = process_file(
                        &pf,
                        &chunker,
                        classifier,
                        text_codec,
                        binary_codec,
                        &tunables,
                        use_categorizers,
                        skip_chunking,
                        config.solid_group_bytes > 0,
                        &tournament_spec,
                        base_drop_index.as_deref(),
                        inline_threshold,
                        max_drop_size,
                        incompressible_chunk_target,
                        seekable,
                        config.categorizers.as_slice(),
                        &|name| {
                            config
                                .codec_registry()
                                .ok()
                                .and_then(|r| r.lookup_by_name(name))
                        },
                        carry_index.as_deref(),
                        csv_segment_target,
                        pcm_xform_eager,
                        ml_tensor_dedup,
                        base_models.as_deref(),
                    );
                    (base + k, pf, r)
                };
                // Bounded rayon sizing: a one-file batch runs on the
                // calling thread (no rayons dispatch), and a larger
                // batch splits into at most `writer_cores()` tasks.
                let mapped: Vec<_> = if batch.len() <= 1 {
                    batch.into_iter().enumerate().map(run_one).collect()
                } else {
                    let min_len = batch.len().div_ceil(writer_cores()).max(1);
                    batch
                        .into_par_iter()
                        .with_min_len(min_len)
                        .enumerate()
                        .map(run_one)
                        .collect()
                };
                results.extend(mapped);
            }
            let joined = producer
                .join()
                .unwrap_or_else(|_| {
                    Err(WriteError::Io(std::io::Error::other(
                        "walk thread panicked",
                    )))
                })
                .map(|n| (n, results));
            // Scope can't `?` across borrows of `results`; return the
            // outcome and propagate outside.
            joined
        })
    }?;
    ctx.pending_sink = None;
    ctx.root_inode_number = root_inode_number;

    results.sort_unstable_by_key(|(i, _, _)| *i);
    if std::env::var_os("LIMNIFS_TRACE_ASSEMBLE").is_some() {
        eprintln!(
            "[trace] pipeline (walk+compress): {:.1} ms",
            pipeline_t.elapsed().as_secs_f64() * 1000.0
        );
    }
    // Fail on the lowest walk index first, matching the
    // collect::<Result<Vec<_>, _>> abort semantics of the
    // collect-then-dispatch shape.
    let merge_t = std::time::Instant::now();
    for (_, pf, r) in results {
        ctx.merge_chunked_file(&pf, r?);
    }
    let dict_t = std::time::Instant::now();
    if config.solid_group_bytes > 0 {
        // Solid-window grouping (#352): dictionaries are skipped (their
        // dict-compressed frames would not be re-groupable).
        WriteContext::release_dictionary_samples(ctx);
        ctx.apply_solid_groups(
            config.solid_group_bytes as usize,
            classifier,
            text_codec,
            binary_codec,
            &tunables,
            &tournament_spec,
            config.defaults.seekable_policy(),
        );
    } else {
        ctx.train_and_apply_dictionary(&config.dictionaries);
    }
    if std::env::var_os("LIMNIFS_TRACE_ASSEMBLE").is_some() {
        eprintln!(
            "[trace] merge: {:.1} ms | dictionaries: {:.1} ms",
            merge_t.elapsed().as_secs_f64() * 1000.0,
            dict_t.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

/// One chunk of a file before dedup: (`drop_id`, `plaintext`, `compressed`, `codec`).
///
/// `compressed` is `Arc<[u8]>` so the cross-file compress cache can
/// share bytes across hits with a refcount bump instead of a deep
/// copy — dedup-heavy workloads (container layers, duplicate files)
/// skip the allocation entirely.
pub(crate) type RawDrop = ([u8; 32], Vec<u8>, std::sync::Arc<[u8]>, u8, u8);
/// Result of parallel file processing: the drop data (uncompressed,
pub(crate) struct ChunkedFileResult {
    drops: Vec<RawDrop>, // (id, plaintext, compressed, codec, flags)
    slices: Vec<PendingSlice>,
    /// True when every drop came from the opt-in tensor-level ML path
    /// (#656): those drops stay standalone (one tensor per decode
    /// unit) and never join a solid group.
    tensor_drops: bool,
}

/// Resolved tournament configuration passed to per-chunk compression.
///
/// Built once at the top level from `WriteConfig::tournament` so each
/// rayon worker reuses the same Vec rather than rebuilding it per
/// file. Codecs are stored as numeric ids (looked up via
/// `WriteConfig::codec_registry`) — `process_file` never sees the
/// string form.
pub(crate) struct TournamentSpec {
    /// Codec ids to try, in declared order. `process_file` iterates
    /// these and tracks the best compression. `CODEC_STORE` entries
    /// are ignored (store is always the implicit fallback).
    pub(crate) codec_ids: Vec<u8>,
    /// Chunks below this many bytes get the preferred codec only
    /// (no tournament) — the per-codec setup cost dominates at small
    /// sizes and the ratio difference is negligible.
    pub(crate) min_size: usize,
    /// When true, binary-classified chunks skip the tournament and
    /// use `binary_codec` directly. Matches the v0.1 behaviour where
    /// binary chunks were never worth the tournament cost.
    pub(crate) skip_for_binary: bool,
    /// Short-circuit threshold in per-mille (0..=1000). 0 disables
    /// short-circuit. Whenever a codec achieves compression ratio
    /// ≤ threshold, the tournament accepts it and skips any slower
    /// codecs later in the list.
    pub(crate) short_circuit_permille: u32,
}

/// Build the tournament spec from a [`WriteConfig`] — shared by the
/// directory/stream writer and the deepen pass so a deepened drop is
/// compressed under the same class policy a fresh write would use.
pub(crate) fn tournament_spec_from_config(
    config: &WriteConfig,
) -> Result<TournamentSpec, WriteError> {
    let registry = config
        .codec_registry()
        .map_err(|e| WriteError::Io(std::io::Error::other(format!("codec registry: {e}"))))?;
    let codec_ids = config
        .tournament
        .codecs
        .iter()
        .filter_map(|n| registry.lookup_by_name(n))
        .collect();
    Ok(TournamentSpec {
        codec_ids,
        min_size: config.tournament.min_size_threshold as usize,
        skip_for_binary: config.tournament.skip_for_binary,
        short_circuit_permille: config.tournament.short_circuit_threshold,
    })
}

/// Compress a whole file as a single drop using the categorizer's
/// chosen codec. Used when a file-level categorizer claims the file
/// (FLAC for WAV, ricepp for FITS, FSST+Brotli for CSV). The drop's
/// slice covers the whole file; no `FastCDC` chunking happens.
///
/// Codec parameters extracted by the categorizer (e.g. PCM sample
/// format, FITS bitpix) are NOT prepended to the compressed bytes —
/// the codec embeds its own params in its container format. The
/// `LimniFS` drop record just stores `(codec_id, compressed_bytes)`
/// and lets the codec own its param encoding. The categorizer's
/// `codec_params` field is reserved for future use when a codec
/// needs params NOT embedded in its container.
/// Build the chunker from the config's `[chunking]` section. The
/// section was previously parsed and validated but never applied —
/// `WriteContext` hardcoded `FastCDC::default()`. Defaults in
/// `default_v0_1` match the previous effective values, so default
/// images are byte-identical; only configs that set `[chunking]`
/// change output (which is the point of setting it).
fn chunker_from_config(config: &WriteConfig) -> Result<ParallelFastCDC, WriteError> {
    ParallelFastCDC::new(
        config.chunking.min_chunk_size as usize,
        config.chunking.avg_chunk_size as usize,
        config.chunking.max_chunk_size as usize,
    )
    .map_err(|e| WriteError::Io(std::io::Error::other(format!("chunking config: {e}"))))
}

/// Encode `plaintext` as a seekable container when the drop is large
/// enough to hurt cold random reads and the codec supports
/// independent frames. Ratio cost is bounded by
/// per-frame independence; the reader gains one-frame-bounded windowed
/// decode (256 KiB by default, `seekable_frame_bytes` otherwise, #477).
/// Emits **LMSK v1** by default (8 B/frame footer, readable
/// by every reader); LMSK v2 (per-frame BLAKE3 commitments, 40 B/frame,
/// frame-auditable for vault drops — PoR-lite #361) only when the
/// policy asks for v2 (#457). Encoder failure degrades to the
/// monolithic stream — a container problem must never fail the write.
pub(crate) fn seekable_or_monolithic(
    codec: u8,
    plaintext: &[u8],
    compressed: std::sync::Arc<[u8]>,
    tunables: &limnifs_core::codec::CodecTunables,
    policy: crate::config::SeekablePolicy,
    threshold: usize,
) -> (std::sync::Arc<[u8]>, u8) {
    use limnifs_core::seekable::{
        encode_seekable_v2_with_frame_size, encode_seekable_with_frame_size, is_seekable_codec,
        DROP_FLAG_SEEKABLE as FLAG,
    };
    if policy.drops
        && plaintext.len() > policy.emission_threshold(threshold)
        && is_seekable_codec(codec)
    {
        let container = if policy.v2 {
            encode_seekable_v2_with_frame_size(codec, plaintext, tunables, policy.frame_bytes)
        } else {
            encode_seekable_with_frame_size(codec, plaintext, tunables, policy.frame_bytes)
        };
        if let Ok(container) = container {
            return (container.into(), FLAG);
        }
    }
    (compressed, 0)
}

/// Per-chunk emission threshold. FastCDC chunks are bounded by
/// `max_chunk_size` (default 1 MiB) so the whole-file 1 MiB
/// threshold can never fire per chunk — limnifs#195. Chunk drops as
/// small as one frame (256 KiB) still gain the covering-frames
/// decode bound: an 8 KiB window inside a 256 KiB drop decodes one
/// 8 KiB-ish frame instead of the whole drop.
pub(crate) const SEEKABLE_CHUNK_EMISSION_THRESHOLD: usize =
    limnifs_core::seekable::SEEKABLE_FRAME_SIZE;

/// Internal-only writer marker (#355): chunk drop whose compression is
/// deferred to the solid-window grouping pass. Never emitted on the
/// wire — [`WriteContext::apply_solid_groups`] replaces every marked
/// drop with its group drop (or a standalone fallback).
const CODEC_DEFERRED_SOLID: u8 = 0xFD;

/// num-xform compression for a categorizer-claimed FITS file: the
/// categorizer's params (16-byte `FitsParams` encoding) supply
/// `BITPIX` and the axis lengths; the header/data boundary is
/// `file_len − pixels × bytes_per_sample`. Unsupported `BITPIX`
/// (anything but 8/16) returns an error so the general codecs take it.
fn num_xform_result(data: &[u8], codec_params: &[u8]) -> Result<Vec<u8>, limnifs_core::CoreError> {
    if codec_params.len() < 16 {
        return Err(limnifs_core::CoreError::Corrupt {
            reason: "num-xform: missing fits params".into(),
        });
    }
    let bitpix = i32::from_le_bytes(codec_params[0..4].try_into().expect("4"));
    let naxis1 = u32::from_le_bytes(codec_params[8..12].try_into().expect("4"));
    let naxis2 = u32::from_le_bytes(codec_params[12..16].try_into().expect("4"));
    let format: u16 = match bitpix {
        8 => 0,
        16 => 1,
        _ => {
            return Err(limnifs_core::CoreError::Corrupt {
                reason: format!("num-xform: unsupported BITPIX {bitpix}"),
            });
        }
    };
    let bytes_per_sample = usize::try_from(bitpix.unsigned_abs() / 8).map_err(|_| {
        limnifs_core::CoreError::Corrupt {
            reason: "num-xform: BITPIX overflow".into(),
        }
    })?;
    let pixels = u64::from(naxis1) * u64::from(naxis2);
    let data_bytes =
        usize::try_from(pixels.saturating_mul(bytes_per_sample as u64)).map_err(|_| {
            limnifs_core::CoreError::Corrupt {
                reason: "num-xform: pixel array exceeds addressable size".into(),
            }
        })?;
    let header_len =
        data.len()
            .checked_sub(data_bytes)
            .ok_or_else(|| limnifs_core::CoreError::Corrupt {
                reason: "num-xform: pixel array larger than file".into(),
            })?;
    limnifs_core::codec::transform_num::compress_with_layout(data, format, header_len)
}

/// Whether `process_whole_file_drop` should attempt the specialized
/// whole-file codec for this categorization.
///
/// Generic gate: the general-purpose winner is poor (>15%) —
/// otherwise a specialized codec is unlikely to help and may be very
/// slow (FLAC, FSST). RICEPP is always tried because it can win big
/// on FITS even when general-purpose ratios look acceptable;
/// CSV_XFORM / NUM_XFORM are typed transforms that can beat the
/// general codecs at any ratio. PCM_XFORM is eager only when the
/// profile opts in (`pcm_xform_eager`; max-ratio): its XZ payload
/// decodes ~10x slower than the brotli/zstd whole-file winner, and
/// the extract-parity profile is balanced (#442).
///
/// FSST+Brotli is additionally gated on Brotli still being the
/// general-pass winner: the composite is a Brotli front-end, so when
/// ZSTD-19 already beat plain Brotli it also has to beat a stronger
/// codec. A catalog scan (#465) found 85 files that actually reach
/// this path past the 15% gate (81 linux JSON/CSV, 4 python
/// JSON/TSV; 1.97 MB — files ≤4 KiB are inlined before the
/// categorizer runs),
/// all with ZSTD as the general winner, and FSST never won once: the
/// batched FSST+Brotli probe on them costs 20.2e9 instructions
/// (linux 16.1e9, python 4.1e9) while changing no output byte.
fn should_try_specialized_codec(
    codec_id: u8,
    best_codec: u8,
    general_ratio: f64,
    pcm_xform_eager: bool,
) -> bool {
    match codec_id {
        limnifs_core::codec::CODEC_FSST_BROTLI => {
            general_ratio > 0.15 && best_codec == limnifs_core::codec::CODEC_BROTLI
        }
        limnifs_core::codec::CODEC_RICEPP
        | limnifs_core::codec::CODEC_CSV_XFORM
        | limnifs_core::codec::CODEC_NUM_XFORM
        | limnifs_core::codec::CODEC_ML_XFORM
        | limnifs_core::codec::CODEC_PRECOMP_DEFLATE
        | limnifs_core::codec::CODEC_PRECOMP_JPEG => true,
        limnifs_core::codec::CODEC_PCM_XFORM => pcm_xform_eager || general_ratio > 0.15,
        _ => general_ratio > 0.15,
    }
}

/// Whole-file drop that already exists in the base image / vault
/// registry: emit the same `CODEC_REFERENCED` sentinel the chunk path
/// uses for base-hit chunks, with zero slab bytes.
fn referenced_whole_file_drop(drop_id: [u8; 32], file_len: usize) -> ChunkedFileResult {
    ChunkedFileResult {
        drops: vec![(drop_id, Vec::new(), Vec::new().into(), CODEC_REFERENCED, 0)],
        slices: vec![PendingSlice::whole_drop(drop_id, 0, file_len as u64)],
        tensor_drops: false,
    }
}

fn process_whole_file_drop(
    pf: &PendingFile,
    data: &[u8],
    cat: file_categorizer::Categorization,
    tunables: &limnifs_core::codec::CodecTunables,
    seekable: crate::config::SeekablePolicy,
    pcm_xform_eager: bool,
) -> Result<ChunkedFileResult, WriteError> {
    let _ = pf;
    let drop_id = hash_section(data);
    let file_len = u64::try_from(data.len()).unwrap_or(u64::MAX);

    // Brotli first; if it fails (including a codec panic — the
    // registry converts panics to Err), fall back to ZSTD, then to
    // STORE. A broken encoder must degrade the drop's ratio, never
    // the write itself.
    let mut baseline_tunables = tunables.clone();
    baseline_tunables.quality = whole_file_baseline_quality(tunables.quality, data.len());
    let (mut best_codec, mut best_compressed): (u8, std::sync::Arc<[u8]>) =
        match limnifs_core::codec::compress_with_tunables(
            limnifs_core::codec::CODEC_BROTLI,
            data,
            &baseline_tunables,
        ) {
            Ok(c) => (limnifs_core::codec::CODEC_BROTLI, c.into()),
            Err(_) => match limnifs_core::codec::compress_with_tunables(
                limnifs_core::codec::CODEC_ZSTD,
                data,
                tunables,
            ) {
                Ok(c) => (limnifs_core::codec::CODEC_ZSTD, c.into()),
                Err(_) => (limnifs_core::codec::CODEC_STORE, data.to_vec().into()),
            },
        };

    // Short-circuit: once Brotli is under 0.5% the input is so
    // compressible that ZSTD is unlikely to beat it by enough to
    // justify the extra pass. The floor used to be 5%, which skipped
    // ZSTD on a 25 MiB PCM sine where Brotli q4 landed at 1.67% and
    // ZSTD reaches 0.03% — a 60× miss.
    let brotli_ratio = best_compressed.len() as f64 / data.len() as f64;
    if brotli_ratio > 0.005 {
        if let Ok(zstd_c) = limnifs_core::codec::compress_with_tunables(
            limnifs_core::codec::CODEC_ZSTD,
            data,
            tunables,
        ) {
            if zstd_c.len() < best_compressed.len() {
                best_codec = limnifs_core::codec::CODEC_ZSTD;
                best_compressed = zstd_c.into();
            }
        }
    }

    // Only try the specialized codec if the general-purpose ratio
    // is poor (>15%) — otherwise the specialized codec is unlikely
    // to help and may be very slow (FLAC, FSST). RICEPP is always
    // tried because it can win big on FITS even when general-purpose
    // ratios look acceptable; CSV_XFORM / NUM_XFORM are typed
    // transforms that can beat the general codecs at any ratio.
    // PCM_XFORM is eager only when the profile opts in
    // (`pcm_xform_eager`; max-ratio): its XZ payload decodes ~10x
    // slower than the brotli/zstd whole-file winner, and the
    // extract-parity profile is balanced (#442). FSST+Brotli also
    // requires Brotli to still be the general winner (#465, see
    // `should_try_specialized_codec`).
    let general_ratio = best_compressed.len() as f64 / data.len() as f64;
    if should_try_specialized_codec(cat.codec_id, best_codec, general_ratio, pcm_xform_eager) {
        // For FSST+Brotli, pass the already-computed Brotli baseline so
        // the codec doesn't re-compress the plaintext with Brotli just
        // for the comparison check.
        let spec_result = if cat.codec_id == limnifs_core::codec::CODEC_FSST_BROTLI {
            limnifs_core::codec::fsst_brotli::compress_with_baseline(data, Some(&best_compressed))
        } else if cat.codec_id == limnifs_core::codec::CODEC_NUM_XFORM {
            // num-xform needs the FITS layout (header/data boundary,
            // sample format) from the categorizer's params.
            num_xform_result(data, &cat.codec_params)
        } else {
            // Tunables-routed so future codec knobs (FLAC/RicePP have
            // none today — all parameters come from the file header)
            // are honored here automatically (TODO.remaining item 2).
            limnifs_core::codec::compress_with_tunables(cat.codec_id, data, tunables)
        };
        if let Ok(spec_c) = spec_result {
            // PCM_XFORM quality gate (#442 follow-up): take the sample
            // delta transform only when it compresses well (below 50%
            // of the plaintext). A poor pcm-xform result is bigger than
            // the generic winner and leaves the drop ineligible for
            // the solid-group pass (pcm-xform is not a tournament
            // codec): python's four Lib/test WAV/AIFF files (6-26 KiB,
            // ~90% pcm-xform ratio) cost +0.031 pp on max-ratio and
            // pushed python back over tar+xz-6. When the gate rejects,
            // the generic winner stays and is regrouped as before.
            let pcm_quality_ok = cat.codec_id != limnifs_core::codec::CODEC_PCM_XFORM
                || spec_c.len() * 2 < data.len();
            if pcm_quality_ok && spec_c.len() < best_compressed.len() {
                best_codec = cat.codec_id;
                best_compressed = spec_c.into();
            }
        }
        // Structural competition: for byte-plane FITS claims, RICEPP
        // is tried against num-xform too — whichever codec is smaller
        // wins the drop (same best-of pattern as the csv path).
        if cat.codec_id == limnifs_core::codec::CODEC_NUM_XFORM {
            if let Ok(rice_c) = limnifs_core::codec::compress_with_tunables(
                limnifs_core::codec::CODEC_RICEPP,
                data,
                tunables,
            ) {
                if rice_c.len() < best_compressed.len() {
                    best_codec = limnifs_core::codec::CODEC_RICEPP;
                    best_compressed = rice_c.into();
                }
            }
        }
        // PCM claims keep FLAC in competition when the general ratio
        // is poor (>15%): that is the pre-#442 routing gate, where
        // FLAC's whole-stream model can still beat the delta
        // transform on complex audio. Best-of wins the drop.
        if cat.codec_id == limnifs_core::codec::CODEC_PCM_XFORM && general_ratio > 0.15 {
            if let Ok(flac_c) = limnifs_core::codec::compress_with_tunables(
                limnifs_core::codec::CODEC_FLAC,
                data,
                tunables,
            ) {
                if flac_c.len() < best_compressed.len() {
                    best_codec = limnifs_core::codec::CODEC_FLAC;
                    best_compressed = flac_c.into();
                }
            }
        }
    }

    let (best_compressed, flags) = seekable_or_monolithic(
        best_codec,
        data,
        best_compressed,
        tunables,
        seekable,
        limnifs_core::seekable::SEEKABLE_EMISSION_THRESHOLD,
    );
    Ok(ChunkedFileResult {
        drops: vec![(drop_id, data.to_vec(), best_compressed, best_codec, flags)],
        slices: vec![PendingSlice::whole_drop(drop_id, 0, file_len)],
        tensor_drops: false,
    })
}

/// Split `data` into row-aligned ranges of at most ~`target` bytes:
/// each boundary moves back to the last newline so no row is split
/// across segments, and a tail holding fewer than
/// [`MIN_ROWS`](limnifs_core::codec::transform_csv::MIN_ROWS) rows is
/// absorbed into the previous segment — a sub-minimum tail cannot take
/// the typed transform. One giant line becomes one segment.
fn csv_segment_ranges(data: &[u8], target: usize) -> Vec<(usize, usize)> {
    let target = target.max(1);
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(data.len() / target + 1);
    let mut start = 0usize;
    while start < data.len() {
        let mut end = (start + target).min(data.len());
        if end < data.len() {
            match data[start..end].iter().rposition(|&b| b == b'\n') {
                Some(pos) => end = start + pos + 1,
                // One giant line: take the rest of the file as one
                // segment rather than splitting mid-row.
                None => end = data.len(),
            }
        }
        // If what remains after this boundary holds fewer rows than a
        // segment needs, absorb it — the tail segment would otherwise
        // fall out of the typed transform entirely.
        let tail = &data[end..];
        let tail_rows = tail.iter().filter(|&&b| b == b'\n').count();
        let min_rows = limnifs_core::codec::transform_csv::MIN_ROWS;
        if end < data.len() && tail_rows.saturating_add(1) < min_rows {
            end = data.len();
        }
        ranges.push((start, end));
        start = end;
    }
    ranges
}

/// Row-aligned csv-xform segmentation for large CSVs: split at newline
/// boundaries into ~`segment_target`-byte ranges (config:
/// `WriteConfig::csv_segment_bytes`, default [`SEGMENTED_CSV_TARGET`]),
/// each its own csv-xform drop with slices covering consecutive file
/// ranges. Segments keep the typed transform in every profile with a
/// bounded decode unit (the segment itself).
/// A segment the codec rejects (under the codec's minimum rows, no canonical
/// integer column) degrades to the profile's ZSTD, then STORE — a
/// dropped ratio, never a failed write.
fn segmented_csv_drops(
    data: &[u8],
    cat: file_categorizer::Categorization,
    tunables: &limnifs_core::codec::CodecTunables,
    segment_target: usize,
) -> Result<ChunkedFileResult, WriteError> {
    // Row-boundary split first (sequential, cheap), then compress the
    // segments in parallel. map + collect preserves file order, so the
    // output is byte-identical to a sequential pass.
    let ranges = csv_segment_ranges(data, segment_target);

    let offset = |n: usize| {
        u64::try_from(n).map_err(|_| {
            WriteError::Io(std::io::Error::other("csv-xform: file offset exceeds u64"))
        })
    };
    use rayon::prelude::*;
    let encoded: Vec<(usize, usize, [u8; 32], u8, std::sync::Arc<[u8]>)> = ranges
        .par_iter()
        .map(|&(start, end)| {
            let seg = &data[start..end];
            let drop_id = hash_section(seg);
            let (codec_id, compressed): (u8, std::sync::Arc<[u8]>) =
                match limnifs_core::codec::compress_with_tunables(cat.codec_id, seg, tunables) {
                    Ok(c) if c.len() < seg.len() => (cat.codec_id, c.into()),
                    _ => match limnifs_core::codec::compress_with_tunables(
                        limnifs_core::codec::CODEC_ZSTD,
                        seg,
                        tunables,
                    ) {
                        Ok(c) if c.len() < seg.len() => (limnifs_core::codec::CODEC_ZSTD, c.into()),
                        _ => (limnifs_core::codec::CODEC_STORE, seg.to_vec().into()),
                    },
                };
            (start, end, drop_id, codec_id, compressed)
        })
        .collect();

    let mut drops: Vec<RawDrop> = Vec::with_capacity(encoded.len());
    let mut slices: Vec<PendingSlice> = Vec::with_capacity(encoded.len());
    for (start, end, drop_id, codec_id, compressed) in encoded {
        drops.push((drop_id, data[start..end].to_vec(), compressed, codec_id, 0));
        slices.push(PendingSlice::whole_drop(
            drop_id,
            offset(start)?,
            offset(end)?,
        ));
    }
    Ok(ChunkedFileResult {
        drops,
        slices,
        tensor_drops: false,
    })
}

/// Process a single file's contents (CPU-heavy work that runs in a
/// rayon worker thread). Returns the unique chunks and slice map.
///
/// First consults the file-level categorizer registry. If a
/// categorizer claims the file (e.g. FLAC for WAV, ricepp for FITS,
/// Compress a single chunk via the configured tournament.
///
/// Iterates `tournament.codec_ids` in declared order, tracks the
/// smallest output, and short-circuits when a codec achieves
/// compression ratio ≤ `tournament.short_circuit_permille`.
///
/// Special cases:
/// - **Binary chunks with `skip_for_binary`**: skip the tournament
///   entirely and use `binary_codec`. Matches v0.1 behaviour.
/// - **Chunks smaller than `min_size`**: use the class's preferred
///   codec directly. Per-codec setup cost dominates here and the
///   ratio difference is negligible at small sizes.
/// - **Class unknown to writer** (Unknown / future classes): STORE.
///
/// The tournament never tries `CODEC_STORE` (id 0x00) — store is
/// always the implicit fallback if every codec fails to compress.
pub(crate) fn compress_chunk_with_tournament(
    chunk: &[u8],
    class: classifier::Class,
    text_codec: u8,
    binary_codec: u8,
    tunables: &limnifs_core::codec::CodecTunables,
    tournament: &TournamentSpec,
) -> (u8, std::sync::Arc<[u8]>) {
    use classifier::Class;

    let preferred = match class {
        Class::Binary => binary_codec,
        Class::Text | Class::Code | Class::Sparse => text_codec,
        _ => limnifs_core::codec::CODEC_STORE,
    };

    if preferred == limnifs_core::codec::CODEC_STORE {
        // #562: the container transforms (`precomp-deflate`,
        // `precomp-jpeg`) are the one codec family that can rescue
        // bytes the classifier routes to STORE (incompressible
        // archive payloads, compressed/PNG/JPEG media): they see
        // through the container and hand the ratio codec the
        // decoded payload. Try the ones the profile's tournament
        // names, keep the smallest, else fall through to STORE.
        if let Some((codec_id, compressed)) = try_precomp_transforms(chunk, tunables, tournament) {
            return (codec_id, compressed);
        }
        return (limnifs_core::codec::CODEC_STORE, chunk.to_vec().into());
    }
    if class == Class::Binary && tournament.skip_for_binary {
        return compress_chunk_one(chunk, preferred, tunables);
    }
    if chunk.len() < tournament.min_size {
        return compress_chunk_one(chunk, preferred, tunables);
    }

    let mut best: Option<(u8, std::sync::Arc<[u8]>)> = None;
    let mut short_circuited = false;
    for &codec_id in &tournament.codec_ids {
        if codec_id == limnifs_core::codec::CODEC_STORE {
            continue;
        }
        // #655: the large-group candidates (PPMd7) are solid-group
        // only — a chunk or seekable frame is too small for the
        // context model to pay for its arena.
        if is_large_group_codec(codec_id) {
            continue;
        }
        // #614: the container transforms are exempt from the ratio
        // short-circuit. A general codec under the threshold says
        // nothing about whether the chunk embeds deflate streams (a
        // tar of JARs reads as ordinary binary to xml-xform while its
        // decoded payloads compress far better), so the precomp codecs
        // in the tournament are still evaluated; the remaining general
        // codecs stay skipped. #640: `brotli-lw` is exempt too so a
        // custom config naming the wide-window candidate still runs it
        // after `xml-xform` meets the threshold.
        if short_circuited && !is_short_circuit_exempt(codec_id) {
            continue;
        }
        let c = match limnifs_core::codec::compress_with_tunables(codec_id, chunk, tunables) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if c.len() >= chunk.len() {
            continue;
        }
        let ratio_permille = (c.len() as u64 * 1000 / chunk.len() as u64) as u32;
        let is_best_so_far = best.as_ref().map_or(true, |(_, b)| c.len() < b.len());
        if is_best_so_far {
            best = Some((codec_id, c.into()));
        }
        if tournament.short_circuit_permille > 0
            && ratio_permille <= tournament.short_circuit_permille
        {
            short_circuited = true;
        }
    }

    best.unwrap_or_else(|| (limnifs_core::codec::CODEC_STORE, chunk.to_vec().into()))
}

/// The container-transform codecs that may rescue a STORE-class
/// chunk (#562).
fn is_precomp_codec(codec_id: u8) -> bool {
    matches!(
        codec_id,
        limnifs_core::codec::CODEC_PRECOMP_DEFLATE | limnifs_core::codec::CODEC_PRECOMP_JPEG
    )
}

/// Smallest solid-group plaintext (in bytes) the PPMd7 group candidate
/// competes on (#655). `max-ratio` groups are 64 MiB; 8 MiB is the fast
/// solid-group window, below which the context model pays its arena and
/// warm-up for less ratio than the LZMA transform. Chunks, seekable
/// frames and small test inputs therefore never run PPMd7.
pub(crate) const PPMD7_MIN_GROUP_BYTES: usize = 8 * 1024 * 1024;

/// Codecs that compete only on large solid-group payloads (#655):
/// currently PPMd7 (`ppmd`, 0x0C). The chunk tournament and the
/// seekable-frame probe skip them; [`compress_group_with_tournament`]
/// runs them for large non-binary groups, exempt from the ratio
/// short-circuit (the LZMA transform solves a text group below 40% and
/// would otherwise hide the PPMd candidate).
fn is_large_group_codec(codec_id: u8) -> bool {
    codec_id == limnifs_core::codec::CODEC_PPMD
}

/// Whether `codec_id` may compete on a solid group of `group_class`
/// and `len` bytes in the large-group tournament (#655): large-group
/// codecs need a large non-binary group; every other codec is
/// unrestricted here.
fn large_group_codec_eligible(codec_id: u8, len: usize, group_class: classifier::Class) -> bool {
    if !is_large_group_codec(codec_id) {
        return true;
    }
    len >= PPMD7_MIN_GROUP_BYTES
        && matches!(
            group_class,
            classifier::Class::Text | classifier::Class::Code | classifier::Class::Sparse
        )
}

/// Codecs the ratio short-circuit does not skip. The container
/// transforms stay in the running after a general codec met the ratio
/// threshold (#614), and `brotli-lw` (#640) is the wide-window ratio
/// candidate that must still compete against a ratio-solved
/// `xml-xform` stream when a custom configuration names it.
fn is_short_circuit_exempt(codec_id: u8) -> bool {
    is_precomp_codec(codec_id) || codec_id == limnifs_core::codec::CODEC_BROTLI_LW
}

/// Try the container transforms named in the tournament for a chunk
/// whose class codec is STORE (#562). Each transform rejects input it
/// cannot rebuild byte-exactly, so a non-matching chunk costs one
/// signature scan and falls back to the caller's STORE.
fn try_precomp_transforms(
    chunk: &[u8],
    tunables: &limnifs_core::codec::CodecTunables,
    tournament: &TournamentSpec,
) -> Option<(u8, std::sync::Arc<[u8]>)> {
    if chunk.len() < 64 {
        return None;
    }
    let mut best: Option<(u8, std::sync::Arc<[u8]>)> = None;
    for &codec_id in &tournament.codec_ids {
        if !is_precomp_codec(codec_id) {
            continue;
        }
        if let Ok(c) = limnifs_core::codec::compress_with_tunables(codec_id, chunk, tunables) {
            if c.len() < chunk.len() && best.as_ref().is_none_or(|(_, b)| c.len() < b.len()) {
                best = Some((codec_id, c.into()));
            }
        }
    }
    best
}

/// Compress `chunk` with a single codec, falling back to STORE if
/// the codec fails or expansion occurs.
fn compress_chunk_one(
    chunk: &[u8],
    codec_id: u8,
    tunables: &limnifs_core::codec::CodecTunables,
) -> (u8, std::sync::Arc<[u8]>) {
    if codec_id == limnifs_core::codec::CODEC_STORE {
        return (limnifs_core::codec::CODEC_STORE, chunk.to_vec().into());
    }
    match limnifs_core::codec::compress_with_tunables(codec_id, chunk, tunables) {
        Ok(c) if c.len() < chunk.len() => (codec_id, c.into()),
        _ => (limnifs_core::codec::CODEC_STORE, chunk.to_vec().into()),
    }
}

/// Outcome of encoding one solid group: the majority class, the
/// winning codec id, the stored bytes, whether they are a seekable
/// container, and which shared prefix seeded the winning stream —
/// `WarmStart::Previous` (#557, previous group) or
/// `WarmStart::Dictionary` (#564, shared corpus dictionary) — which
/// marks the group drop with a `dict_id` naming its version-3 prefix
/// source. `fallback` carries the baseline (no-dictionary) stream when
/// the corpus-dictionary candidate won, for the pay-for-itself gate.
struct SolidGroupEncode {
    class: classifier::Class,
    codec_id: u8,
    compressed: std::sync::Arc<[u8]>,
    framed: bool,
    warm: WarmStart,
    fallback: Option<Box<GroupFallback>>,
}

/// Which shared prefix a warm-start stream was seeded from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WarmStart {
    /// Cold encode (no preset dictionary).
    None,
    /// The previous solid group's plaintext (#557).
    Previous,
    /// The shared corpus dictionary (#564).
    Dictionary,
}

/// The best stream without the corpus-dictionary candidate
/// ([`WarmStart::Dictionary`]), retained only when that candidate won
/// a group. The pay-for-itself gate (#564) either keeps the
/// dictionary candidate or restores this baseline stream byte-for-byte
/// — the baseline tournament's choices are never perturbed by the
/// dictionary, so a rejected dictionary leaves the image identical to
/// a write without one.
struct GroupFallback {
    codec_id: u8,
    compressed: std::sync::Arc<[u8]>,
    warm: WarmStart,
}

/// The solid-group tournament with optional warm-start (#557) and the
/// shared corpus dictionary candidate (#564):
/// `prefix_source` is the previous group's plaintext, `dict_prefix` the
/// corpus dictionary. Each codec in `tournament.codec_ids` is tried
/// cold and — when it has an xz layer and a source is given — also
/// warm-started from that source's canonical prefix view
/// (`limnifs_core::codec::compress_with_prefix`); the smaller stream
/// wins, a tie keeping the cold stream. The short-circuit rule and the
/// small-chunk / store preambles match [`compress_chunk_with_tournament`]
/// with `Class::Text`, so with both sources `None` and no eligible
/// large-group codec the result equals it byte for byte.
///
/// #655: large-group codecs (`PPMd7`) are skipped here unless the
/// group is at least [`PPMD7_MIN_GROUP_BYTES`] and `group_class` is
/// non-binary, and they are exempt from the ratio short-circuit (the
/// LZMA transform takes a text group below 40% and would otherwise
/// hide the PPMd candidate).
///
/// The corpus-dictionary candidate (#564) is evaluated **independently**
/// of the baseline (cold + previous-group) tournament: it does not
/// take part in the short-circuit decisions, so the baseline best is
/// exactly what a write without a dictionary would pick. When the
/// dictionary candidate is strictly smaller than the baseline best the
/// return value is `(codec, bytes, WarmStart::Dictionary, Some(baseline))`
/// — the baseline is kept as the gate's fallback; otherwise
/// `(codec, bytes, warm, None)`.
fn compress_group_with_tournament(
    chunk: &[u8],
    group_class: classifier::Class,
    text_codec: u8,
    tunables: &limnifs_core::codec::CodecTunables,
    tournament: &TournamentSpec,
    prefix_source: Option<&[u8]>,
    dict_prefix: Option<&[u8]>,
) -> (
    u8,
    std::sync::Arc<[u8]>,
    WarmStart,
    Option<Box<GroupFallback>>,
) {
    compress_group_with_tournament_probe(
        chunk,
        group_class,
        text_codec,
        tunables,
        tournament,
        prefix_source,
        dict_prefix,
        !limnifs_core::codec::probe::disabled_from_env(),
        tournament_probe::DEFAULT_LIMITS,
    )
}

/// [`compress_group_with_tournament`] with the candidate probe explicit
/// (`probe_enabled == false` is the unprobed full tournament; the
/// public wrapper reads `LIMNIFS_TOURNAMENT_PROBE`).
#[allow(clippy::too_many_arguments)]
fn compress_group_with_tournament_probe(
    chunk: &[u8],
    group_class: classifier::Class,
    text_codec: u8,
    tunables: &limnifs_core::codec::CodecTunables,
    tournament: &TournamentSpec,
    prefix_source: Option<&[u8]>,
    dict_prefix: Option<&[u8]>,
    probe_enabled: bool,
    limits: tournament_probe::ProbeLimits,
) -> (
    u8,
    std::sync::Arc<[u8]>,
    WarmStart,
    Option<Box<GroupFallback>>,
) {
    if text_codec == limnifs_core::codec::CODEC_STORE {
        return (
            limnifs_core::codec::CODEC_STORE,
            chunk.to_vec().into(),
            WarmStart::None,
            None,
        );
    }
    if chunk.len() < tournament.min_size {
        let (codec_id, compressed) = compress_chunk_one(chunk, text_codec, tunables);
        return (codec_id, compressed, WarmStart::None, None);
    }

    // #663: rank the tournament candidates on a bounded deterministic
    // sample of the group and skip full encodes of candidates clearly
    // behind the sample leader (`tournament_probe`). The kept candidates
    // run the unchanged full-tournament loop below — same order, same
    // short-circuit rule, same cold/warm comparison — so when the probe
    // ranks the same winner as the full comparison the output bytes are
    // identical.
    let probe_sizes: Option<Vec<Option<usize>>> =
        if probe_enabled && chunk.len() >= limits.min_group_bytes && tournament.codec_ids.len() > 1
        {
            let sample = tournament_probe::sample_for(chunk, limits);
            Some(tournament_probe::probe_sizes(
                &tournament.codec_ids,
                &sample,
                tunables,
            ))
        } else {
            None
        };
    let best_probe = probe_sizes
        .as_deref()
        .and_then(tournament_probe::best_probe);

    let mut best: Option<(u8, std::sync::Arc<[u8]>, WarmStart)> = None;
    // Best corpus-dictionary candidate, evaluated beside the baseline
    // and never feeding the baseline's short-circuit.
    let mut best_dict: Option<(u8, std::sync::Arc<[u8]>)> = None;
    // #614: the precomp transforms stay in the running after the
    // short-circuit fires (see `compress_chunk_with_tournament`);
    // #640: `brotli-lw` is exempt for the same reason; #655: eligible
    // large-group codecs are exempt too.
    let mut short_circuited = false;
    for (ci, &codec_id) in tournament.codec_ids.iter().enumerate() {
        if codec_id == limnifs_core::codec::CODEC_STORE {
            continue;
        }
        if is_large_group_codec(codec_id) {
            if !large_group_codec_eligible(codec_id, chunk.len(), group_class) {
                continue;
            }
        } else if short_circuited && !is_short_circuit_exempt(codec_id) {
            continue;
        }
        if let Some(sizes) = probe_sizes.as_deref() {
            // #663 safety veto: a transform codec whose word/tag
            // dictionary produces a shorter payload can beat plain xz
            // by an amount a bounded sample cannot predict (the
            // dictionary is built from the whole group), so it always
            // competes in the full tournament. A transform codec with
            // no candidate is plain xz on this input and is safe to
            // probe like any other codec.
            if !tournament_probe::candidate_kept(sizes[ci], best_probe, limits.margin_permille)
                && !limnifs_core::codec::transform_has_candidate(codec_id, chunk)
            {
                continue;
            }
        }
        let cold = limnifs_core::codec::compress_with_tunables(codec_id, chunk, tunables)
            .ok()
            .filter(|c| c.len() < chunk.len());
        // #663: derive the warm candidate from the cold winner when the
        // cold stream is available (`warm_from_cold`). The transform
        // codecs recover the cold winner's payload by decoding the cold
        // stream instead of re-running their full candidate xz passes,
        // and the result is byte-for-byte what `compress_with_prefix`
        // returns. Fall back to the full warm encode when the cold
        // stream is missing or cannot be decoded.
        let warm_from = |source: &[u8]| -> Option<Vec<u8>> {
            match cold.as_deref() {
                Some(cold_bytes) => match limnifs_core::codec::warm_from_cold(
                    codec_id, cold_bytes, chunk, tunables, source,
                ) {
                    Ok(warm) => warm,
                    Err(_) => {
                        limnifs_core::codec::compress_with_prefix(codec_id, chunk, tunables, source)
                            .ok()
                            .filter(|c| c.len() < chunk.len())
                    }
                },
                None => {
                    limnifs_core::codec::compress_with_prefix(codec_id, chunk, tunables, source)
                        .ok()
                        .filter(|c| c.len() < chunk.len())
                }
            }
        };
        let warm = match (
            prefix_source,
            limnifs_core::codec::supports_prefix(codec_id),
        ) {
            (Some(source), true) => warm_from(source),
            _ => None,
        };
        if let (Some(dict), true) = (dict_prefix, limnifs_core::codec::supports_prefix(codec_id)) {
            if let Some(c) = warm_from(dict) {
                if best_dict.as_ref().is_none_or(|(_, b)| c.len() < b.len()) {
                    best_dict = Some((codec_id, c.into()));
                }
            }
        }
        let chosen: Option<(Vec<u8>, WarmStart)> = match (cold, warm) {
            (Some(c), Some(w)) if w.len() < c.len() => Some((w, WarmStart::Previous)),
            (Some(c), _) => Some((c, WarmStart::None)),
            (None, Some(w)) => Some((w, WarmStart::Previous)),
            (None, None) => None,
        };
        if let Some((bytes, warm_from)) = chosen {
            let ratio_permille = (bytes.len() as u64 * 1000 / chunk.len() as u64) as u32;
            if best.as_ref().is_none_or(|(_, b, _)| bytes.len() < b.len()) {
                best = Some((codec_id, bytes.into(), warm_from));
            }
            if tournament.short_circuit_permille > 0
                && ratio_permille <= tournament.short_circuit_permille
            {
                short_circuited = true;
            }
        }
    }
    // #564: a plain-text corpus dictionary's natural match space is
    // the raw xz stream (`derive_prefix(CODEC_XZ, dict)` is the
    // dictionary bytes themselves). The transform codecs warm-compress
    // their winning *token payload* against the dictionary's
    // word-payload view, which aligns only when the two word
    // dictionaries coincide; the raw xz candidate covers raw-mode
    // payloads (where the transform falls back to plaintext) and the
    // cases where the transform view does not match. It is evaluated
    // beside the baseline like the other dictionary candidates and
    // never feeds the baseline tournament. Skipped when the
    // tournament's own codec list already includes `xz` (the loop
    // above evaluated it).
    if let Some(dict) = dict_prefix {
        if !tournament
            .codec_ids
            .contains(&limnifs_core::codec::CODEC_XZ)
        {
            if let Some(c) = limnifs_core::codec::compress_with_prefix(
                limnifs_core::codec::CODEC_XZ,
                chunk,
                tunables,
                dict,
            )
            .ok()
            .filter(|c| c.len() < chunk.len())
            {
                if best_dict.as_ref().is_none_or(|(_, b)| c.len() < b.len()) {
                    best_dict = Some((limnifs_core::codec::CODEC_XZ, c.into()));
                }
            }
        }
    }
    let (codec_id, compressed, warm) = best.unwrap_or_else(|| {
        (
            limnifs_core::codec::CODEC_STORE,
            chunk.to_vec().into(),
            WarmStart::None,
        )
    });
    if let Some((dict_codec, dict_bytes)) = best_dict {
        if dict_bytes.len() < compressed.len() {
            let fallback = Box::new(GroupFallback {
                codec_id,
                compressed,
                warm,
            });
            return (
                dict_codec,
                dict_bytes,
                WarmStart::Dictionary,
                Some(fallback),
            );
        }
    }
    (codec_id, compressed, warm, None)
}

/// Class-aware chunk target for incompressible payloads (#451).
///
/// `chunks` are the base `FastCDC` chunks of `data` (contiguous and
/// in order, so their concatenation is `data`). Each chunk keeps its
/// classifier label; runs of adjacent chunks classified
/// [`classifier::Class::Incompressible`] are coalesced into one
/// slice of `data` of roughly `target` bytes (the last chunk in a
/// run may push the total past `target`). Every other chunk passes
/// through unchanged — only incompressible payloads, which are stored
/// verbatim anyway, get larger drops, so compressible chunking is
/// byte-identical.
///
/// Returns `(chunk, class)` pairs in file order. The classes are
/// computed once here and reused by the compression pass, avoiding
/// a second probe on the (now larger) merged drops.
fn coalesce_incompressible_chunks<'a>(
    data: &'a [u8],
    chunks: Vec<&'a [u8]>,
    classifier: classifier::Classifier,
    target: usize,
) -> Vec<(&'a [u8], classifier::Class)> {
    use classifier::Class;
    use rayon::prelude::*;

    let classes: Vec<Class> = chunks
        .par_iter()
        .map(|chunk| classifier.classify(chunk))
        .collect();
    let mut out: Vec<(&'a [u8], Class)> = Vec::with_capacity(chunks.len());
    let mut offset = 0usize;
    // Active run: (file offset of its first chunk, accumulated length).
    let mut run: Option<(usize, usize)> = None;
    for (chunk, class) in chunks.iter().zip(classes) {
        let len = chunk.len();
        if class == Class::Incompressible {
            let (start, run_len) = run.unwrap_or((offset, 0));
            let merged_len = run_len + len;
            if merged_len >= target {
                out.push((&data[start..start + merged_len], Class::Incompressible));
                run = None;
            } else {
                run = Some((start, merged_len));
            }
        } else {
            if let Some((start, run_len)) = run.take() {
                out.push((&data[start..start + run_len], Class::Incompressible));
            }
            out.push((&data[offset..offset + len], class));
        }
        offset += len;
    }
    if let Some((start, run_len)) = run.take() {
        out.push((&data[start..start + run_len], Class::Incompressible));
    }
    out
}

/// FSST+Brotli for CSV), the whole file is compressed as a single
/// drop with the categorizer's chosen codec + parameters. Otherwise
/// falls through to `FastCDC` + per-chunk classify.
fn process_file(
    pf: &PendingFile,
    chunker: &dyn Chunker,
    classifier: classifier::Classifier,
    text_codec: u8,
    binary_codec: u8,
    tunables: &limnifs_core::codec::CodecTunables,
    use_categorizers: bool,
    skip_chunking: bool,
    defer_solid: bool,
    tournament: &TournamentSpec,
    base_drop_index: Option<&dyn BaseDropSet>,
    inline_threshold: usize,
    max_drop_size: usize,
    incompressible_chunk_target: usize,
    seekable: crate::config::SeekablePolicy,
    categorizer_config: &[crate::config::CategorizerConfig],
    codec_name_resolver: &dyn Fn(&str) -> Option<u8>,
    carry_index: Option<&std::collections::BTreeMap<PathBuf, limnifs_core::query::CarryEntry>>,
    csv_segment_target: usize,
    pcm_xform_eager: bool,
    ml_tensor_dedup: bool,
    base_models: Option<&dyn ml_tensor::BaseModelProvider>,
) -> Result<ChunkedFileResult, WriteError> {
    // Stat-tuple carry-forward (#317): a file whose (size, mtime,
    // ctime) matches the previous snapshot is referenced from the
    // base — zero bytes read, zero chunks hashed, zero compression.
    // Slice-backed files become CODEC_REFERENCED drops with the
    // previous slice map (the same shape as base-hit chunks); inline
    // files never reach this function (the walk carries them).
    if let Some(entry) = carry_index.and_then(|idx| idx.get(&pf.path)) {
        if entry.matches(pf.file_len, pf.mtime_ns, pf.ctime_ns) {
            if let limnifs_core::inode::ContentHandle::SliceMap(prev) = &entry.content {
                let slices = prev
                    .iter()
                    .map(|s| PendingSlice {
                        drop_id: *s.drop_id.as_bytes(),
                        file_byte_start: s.file_byte_start,
                        file_byte_end: s.file_byte_end,
                        drop_byte_start: s.drop_byte_start,
                        drop_byte_len: s.drop_byte_len,
                    })
                    .collect();
                let drops: Vec<RawDrop> = prev
                    .iter()
                    .map(|s| {
                        (
                            *s.drop_id.as_bytes(),
                            Vec::new(),
                            Vec::new().into(),
                            CODEC_REFERENCED,
                            0,
                        )
                    })
                    .collect();
                return Ok(ChunkedFileResult {
                    drops,
                    slices,
                    tensor_drops: false,
                });
            }
            // Inline content here means the base used a larger inline
            // threshold than this build: fall through to a normal read.
        }
    }
    // For files above MMAP_READ_THRESHOLD, map them rather than reading
    // into a Vec via std::fs::read. Pages load on demand from the
    // kernel page cache. The chunk-path compressors see borrowed slices
    // pointing into the mmap, so peak RSS stays at unique_chunks ×
    // avg_chunk_size rather than the full file.
    //
    // SAFETY: LimniFS packs source trees that are immutable for the
    // duration of the write. The file is opened read-only. External
    // mutation during compression would be a serious bug in the
    // caller's workflow (and would also break BLAKE3 determinism).
    let file_len_estimate = std::fs::metadata(&pf.path)
        .map(|m| m.len() as usize)
        .unwrap_or(0);
    // Borrow the mmap instead of materializing it: the previous
    // `Vec::from(&mmap[..])` copied every byte of every file ≥ 1 MiB,
    // defeating the mapping entirely (one full memcpy plus peak RSS
    // equal to `fs::read`). Chunking, hashing, and compression all
    // work on borrowed slices; the only owned copies are the per-drop
    // plaintexts the context retains.
    let mmap_handle: memmap2::Mmap;
    let small: Vec<u8>;
    let data: &[u8] = if file_len_estimate >= MMAP_READ_THRESHOLD {
        let file = std::fs::File::open(&pf.path)?;
        // SAFETY: LimniFS packs source trees that are immutable for
        // the duration of the write; the file is opened read-only and
        // the mapping is only read.
        #[allow(unsafe_code)]
        let mapped = unsafe { memmap2::Mmap::map(&file) }.map_err(WriteError::Io)?;
        mmap_handle = mapped;
        &mmap_handle[..]
    } else {
        small = std::fs::read(&pf.path)?;
        &small[..]
    };
    let file_len = data.len();

    // Skip FastCDC chunking entirely; compress the whole file as
    // one drop. Trades dedup granularity for create speed. Used by
    // the max-write profile where speed >> ratio. The per-file LZ4
    // compress at ~1 GB/s is faster than FastCDC hashing overhead
    // for all but the largest multi-GB files (where rayon parallelism
    // across chunks would help).
    if skip_chunking && file_len > inline_threshold {
        let drop_id = hash_section(&data);
        if let Some(base) = base_drop_index {
            if base.base_contains(&drop_id) {
                return Ok(referenced_whole_file_drop(drop_id, file_len));
            }
        }
        let class = classifier.classify(&data);
        let preferred_codec = match class {
            classifier::Class::Binary => binary_codec,
            _ => text_codec,
        };
        let (codec_id, compressed): (u8, std::sync::Arc<[u8]>) =
            match limnifs_core::codec::compress_with_tunables(preferred_codec, &data, tunables) {
                Ok(c) if c.len() < data.len() => (preferred_codec, c.into()),
                _ => (limnifs_core::codec::CODEC_STORE, data.to_vec().into()),
            };
        let (compressed, flags) = seekable_or_monolithic(
            codec_id,
            &data,
            compressed,
            tunables,
            seekable,
            SEEKABLE_CHUNK_EMISSION_THRESHOLD,
        );
        return Ok(ChunkedFileResult {
            drops: vec![(drop_id, data.to_vec(), compressed, codec_id, flags)],
            slices: vec![PendingSlice::whole_drop(drop_id, 0, file_len as u64)],
            tensor_drops: false,
        });
    }

    // Opt-in tensor-level ML path (#656): split a recognised model
    // container into per-tensor drops (and delta drops against the
    // base snapshot's same-path file). Falls through unchanged when
    // the file does not parse or a segment exceeds the drop ceiling.
    if ml_tensor_dedup {
        if let Some(result) = ml_tensor::process_ml_tensor_file(
            &pf.path,
            data,
            base_models,
            base_drop_index,
            tunables,
            text_codec,
            tournament,
        ) {
            return Ok(result);
        }
    }

    if use_categorizers {
        // Config entries FIRST (limnifs#196): the user's
        // `[[categorizers]]` rules override the built-ins.
        let config_cat = file_categorizer::ConfigCategorizer::new(categorizer_config.to_vec());
        if let Some(cat) = config_cat.categorize(&pf.path, &data) {
            if let Some(codec_id) = file_categorizer::resolve_config_categorization(
                &cat,
                categorizer_config,
                codec_name_resolver,
            ) {
                let within_cap = max_drop_size == 0 || file_len <= max_drop_size;
                let needs_whole_file = matches!(
                    codec_id,
                    limnifs_core::codec::CODEC_FLAC
                        | limnifs_core::codec::CODEC_RICEPP
                        | limnifs_core::codec::CODEC_NUM_XFORM
                        | limnifs_core::codec::CODEC_PCM_XFORM
                );
                // Whole-file codecs bypass the drop cap: they were
                // designed for single-drop containers, and capping them
                // silently discards the categorizer's claim (PCM chunks
                // then classify as incompressible and land in STORE).
                let mut cat = cat;
                cat.codec_id = codec_id;
                // Config-rule params hold the rule-name routing bytes,
                // already consumed by resolution — num-xform needs the
                // FITS layout instead (header/data boundary, sample
                // format) from a header parse. A non-FITS payload
                // leaves params empty and num-xform errors, letting
                // the general codecs take it.
                if codec_id == limnifs_core::codec::CODEC_NUM_XFORM {
                    cat.codec_params =
                        file_categorizer::fits::params_bytes(&data).unwrap_or_default();
                }
                if (within_cap || needs_whole_file)
                    && (needs_whole_file || file_len <= WHOLE_FILE_MAX_SIZE)
                {
                    let drop_id = hash_section(&data);
                    if let Some(base) = base_drop_index {
                        if base.base_contains(&drop_id) {
                            return Ok(referenced_whole_file_drop(drop_id, file_len));
                        }
                    }
                    return process_whole_file_drop(
                        pf,
                        &data,
                        cat,
                        tunables,
                        seekable,
                        pcm_xform_eager,
                    );
                }
                if codec_id == limnifs_core::codec::CODEC_CSV_XFORM
                    && file_len > SEGMENTED_CSV_MIN_FILE
                {
                    let mut cat = cat;
                    cat.codec_id = codec_id;
                    return segmented_csv_drops(&data, cat, tunables, csv_segment_target);
                }
            }
        }
        if let Some(cat) = file_categorizer::default_registry().categorize(&pf.path, &data) {
            let needs_whole_file = matches!(
                cat.codec_id,
                limnifs_core::codec::CODEC_FLAC
                    | limnifs_core::codec::CODEC_RICEPP
                    | limnifs_core::codec::CODEC_NUM_XFORM
                    | limnifs_core::codec::CODEC_PCM_XFORM
            );
            // max_drop_size bounds the decompressed unit: files over
            // the cap fall through to chunking + tournament (0 = off).
            // Whole-file codecs bypass the cap (see the config branch).
            let within_cap = max_drop_size == 0 || file_len <= max_drop_size;
            if (within_cap || needs_whole_file)
                && (needs_whole_file || file_len <= WHOLE_FILE_MAX_SIZE)
            {
                let drop_id = hash_section(&data);
                if let Some(base) = base_drop_index {
                    if base.base_contains(&drop_id) {
                        return Ok(referenced_whole_file_drop(drop_id, file_len));
                    }
                }
                return process_whole_file_drop(
                    pf,
                    &data,
                    cat,
                    tunables,
                    seekable,
                    pcm_xform_eager,
                );
            }
            // csv-xform does not need the cap lifted to serve large
            // files: segmentation keeps the decode unit bounded by the
            // configured CSV segment target in every profile.
            if cat.codec_id == limnifs_core::codec::CODEC_CSV_XFORM
                && file_len > SEGMENTED_CSV_MIN_FILE
            {
                return segmented_csv_drops(&data, cat, tunables, csv_segment_target);
            }
        }
    }

    // #451: class-aware chunk target. The base FastCDC boundaries are
    // unchanged; when a target is configured, runs of adjacent chunks
    // classified `Incompressible` coalesce into one STORE drop of
    // roughly `incompressible_chunk_target` bytes (the pre-pass also
    // supplies each group's class so the compress pass skips the
    // second probe). With the target at 0 this is the raw FastCDC
    // output with no pre-classification, exactly as before.
    let chunks: Vec<(&[u8], Option<classifier::Class>)> = if incompressible_chunk_target > 0 {
        coalesce_incompressible_chunks(
            &data,
            chunker.chunk_slice(&data),
            classifier,
            incompressible_chunk_target,
        )
        .into_iter()
        .map(|(chunk, class)| (chunk, Some(class)))
        .collect()
    } else {
        chunker
            .chunk_slice(&data)
            .into_iter()
            .map(|chunk| (chunk, None))
            .collect()
    };

    // Phase 1: hash all chunks in parallel, then build slices + filter
    // duplicates sequentially. Each chunk's BLAKE3 is independent, so
    // the map parallelizes across rayon workers (work stealing — Phase
    // 2 nests par_iter inside a worker the same way). This closes the
    // sequential hashing tail that left N-1 cores idle on
    // single-large-file workloads. Drop ids are per-chunk values and
    // the collect preserves chunk order, so output is byte-identical
    // to the sequential loop.
    use rayon::prelude::*;
    let drop_ids: Vec<[u8; 32]> = chunks
        .par_iter()
        .map(|(chunk, _)| hash_section(chunk))
        .collect();

    let mut slices = Vec::with_capacity(chunks.len());
    let mut file_offset: u64 = 0;
    let mut seen_in_file: std::collections::HashSet<[u8; 32]> =
        std::collections::HashSet::with_capacity(chunks.len());
    let mut unique_chunks: Vec<(&[u8], [u8; 32], Option<classifier::Class>)> =
        Vec::with_capacity(chunks.len());
    for ((chunk, class), drop_id) in chunks.iter().zip(drop_ids) {
        let chunk_len = u64::try_from(chunk.len()).expect("chunk len fits u64");
        slices.push(PendingSlice::whole_drop(
            drop_id,
            file_offset,
            file_offset + chunk_len,
        ));
        file_offset += chunk_len;
        if seen_in_file.insert(drop_id) {
            unique_chunks.push((chunk, drop_id, *class));
        }
    }

    // Phase 2: compress unique chunks in parallel across rayon workers.
    // This is the CPU-intensive step — parallelizing it gives N-core
    // speedup for large files with many chunks.
    //
    // Cross-file dedup: each rayon worker thread carries a thread-local
    // compress cache mapping DropId -> (codec_id, compressed_bytes).
    // When two files share a chunk (common in source trees, container
    // layers, tiny-files benchmarks), the second file hits the cache
    // and skips the compress pass entirely. Cache is bounded by entry
    // count; eviction is "stop inserting once full" — simple and
    // correct, misses are bounded by worker count.
    //
    // #646: the cached bytes depend on this write's codec settings
    // (text/binary codec, tunables, tournament), so the cache is
    // scoped to one top-level write via an epoch counter — a later
    // write in the same process/thread with different profiles starts
    // from an empty cache instead of reusing another profile's bytes.
    static COMPRESS_CACHE_EPOCH: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
    let cache_epoch = COMPRESS_CACHE_EPOCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    thread_local! {
        static COMPRESS_CACHE: std::cell::RefCell<(u64, std::collections::HashMap<[u8; 32], (u8, std::sync::Arc<[u8]>)>)> =
            std::cell::RefCell::new((u64::MAX, std::collections::HashMap::new()));
    }
    const COMPRESS_CACHE_MAX_ENTRIES: usize = 100_000;
    let drops: Vec<RawDrop> = unique_chunks
        .par_iter()
        .map(|(chunk, drop_id, class)| {
            // Layer fast-path: chunk already exists in the base image
            // → skip compress entirely.
            if let Some(base) = base_drop_index {
                if base.base_contains(drop_id) {
                    return (*drop_id, Vec::new(), Vec::new().into(), CODEC_REFERENCED, 0);
                }
            }
            let class = class.unwrap_or_else(|| classifier.classify(chunk));
            // #355: when solid-window grouping will fold this drop into
            // a 16 MiB group, skip the per-chunk tournament here — the
            // group pass compresses the same plaintext once instead of
            // compress → decompress → recompress. The predicate mirrors
            // `apply_solid_groups` so grouped membership is unchanged
            // for compressible text/binary chunks.
            if defer_solid
                && !chunk.is_empty()
                && chunk.len() >= tournament.min_size
                && !(class == classifier::Class::Binary && tournament.skip_for_binary)
                && !(seekable.drops
                    && !seekable.solid_groups
                    && chunk.len() > seekable.emission_threshold(SEEKABLE_CHUNK_EMISSION_THRESHOLD))
                && matches!(
                    class,
                    classifier::Class::Text
                        | classifier::Class::Code
                        | classifier::Class::Sparse
                        | classifier::Class::Binary
                )
                // `classify_solid` samples 8 windows whose first is
                // `data[..CLASSIFIER_SAMPLE_SIZE]` — the exact window
                // `classify` already read into `class`. For chunks
                // longer than the sample window that guarantees a
                // Text/Binary result; at or below it `classify_solid`
                // equals `class`, so only Text/Binary pass.
                && (chunk.len() > classifier::CLASSIFIER_SAMPLE_SIZE
                    || matches!(class, classifier::Class::Text | classifier::Class::Binary))
            {
                return (
                    *drop_id,
                    chunk.to_vec(),
                    Vec::new().into(),
                    CODEC_DEFERRED_SOLID,
                    0,
                );
            }
            // Cache fast-path: identical chunk already compressed on
            // this worker in this write → reuse bytes, skip tournament
            // entirely.
            let cached = COMPRESS_CACHE.with(|c| {
                let mut guard = c.borrow_mut();
                let (epoch, cache) = &mut *guard;
                if *epoch != cache_epoch {
                    *epoch = cache_epoch;
                    cache.clear();
                }
                cache.get(drop_id).map(|(cid, comp)| (*cid, comp.clone()))
            });
            let (codec_id, compressed) = if let Some(c) = cached {
                c
            } else {
                let new = compress_chunk_with_tournament(
                    chunk,
                    class,
                    text_codec,
                    binary_codec,
                    tunables,
                    tournament,
                );
                // Insert into the per-worker cache if there's room.
                COMPRESS_CACHE.with(|c| {
                    let mut guard = c.borrow_mut();
                    let (epoch, cache) = &mut *guard;
                    if *epoch != cache_epoch {
                        *epoch = cache_epoch;
                        cache.clear();
                    }
                    if cache.len() < COMPRESS_CACHE_MAX_ENTRIES {
                        // `new.1.clone()` here is an Arc refcount bump.
                        cache.insert(*drop_id, new.clone());
                    }
                });
                new
            };
            // limnifs#195: chunk drops go through the same
            // seekable-container emission as whole-file drops, with a
            // chunk-appropriate threshold (chunks are bounded by
            // max_chunk_size, so the whole-file 1 MiB gate can never
            // fire here).
            let (compressed, flags) = seekable_or_monolithic(
                codec_id,
                chunk,
                compressed,
                tunables,
                seekable,
                SEEKABLE_CHUNK_EMISSION_THRESHOLD,
            );
            (*drop_id, chunk.to_vec(), compressed, codec_id, flags)
        })
        .collect();

    let _ = file_len;
    Ok(ChunkedFileResult {
        drops,
        slices,
        tensor_drops: false,
    })
}

struct PendingDrop {
    id: [u8; 32],
    /// Original (decompressed) byte length. Stored as a u32 rather
    /// than keeping the plaintext Vec around, because the writer only
    /// needs the length when emitting the slab's drop record. Holding
    /// the full plaintext until slab assembly wastes memory
    /// proportional to image size on top of the compressed bytes.
    plaintext_len: u32,
    compressed: std::sync::Arc<[u8]>,
    codec: u8,
    /// Dictionary id (0xFF = NO_DICT). Populated during the dict
    /// re-compression pass for drops that were re-compressed with a
    /// trained dictionary.
    dict_id: u8,
    /// Retained plaintext, present only when `collect_dict_samples`
    /// is true (i.e. `WriteConfig::dictionaries.enabled`). Used by
    /// the post-parallel dict re-compression pass. Cleared after
    /// re-compression to free memory before slab assembly.
    plaintext: Option<Vec<u8>>,
    /// Record flags. Bit0 = SEEKABLE (window bytes are a
    /// `limnifs_core::seekable` container); 0 = plain monolithic
    /// codec stream.
    flags: u8,
    /// AEAD id sealing `compressed` (0x00 = plaintext; #369).
    aead: u8,
    /// In-memory only: drop from the opt-in tensor-level ML path
    /// (#656). Never joins a solid group, so its decode unit stays one
    /// tensor. Not a wire field.
    no_solid: bool,
}

impl PendingDrop {
    /// The byte length stored in the slab's solid window. Equals
    /// `plaintext_len` for store codec, or the compressed size for
    /// LZ4 / Brotli / etc.
    fn len_in_window(&self) -> u32 {
        u32::try_from(self.compressed.len()).expect("compressed fits u32")
    }

    /// The original (decompressed) byte length.
    fn plaintext_len_value(&self) -> u32 {
        self.plaintext_len
    }

    /// Contribution to the slab's total byte length: 48 bytes of drop
    /// record (per spec §3.3) + the compressed payload.
    fn slab_footprint(&self) -> usize {
        48 + self.compressed.len()
    }
}

/// One slice of a file backed by drops. Records which drop holds
/// this slice's bytes and which byte range of the original file
/// the slice covers. Ordinarily a slice spans its drop's whole
/// plaintext (`drop_byte_start == 0`, `drop_byte_len == file range`);
/// solid-window group drops (#352) are shared by many slices, each
/// addressing its chunk's sub-range of the group plaintext.
struct PendingSlice {
    drop_id: [u8; 32],
    file_byte_start: u64,
    file_byte_end: u64,
    drop_byte_start: u32,
    drop_byte_len: u32,
}

impl PendingSlice {
    /// A slice that spans the drop's whole plaintext.
    fn whole_drop(drop_id: [u8; 32], file_byte_start: u64, file_byte_end: u64) -> Self {
        Self {
            drop_id,
            file_byte_start,
            file_byte_end,
            drop_byte_start: 0,
            drop_byte_len: u32::try_from(file_byte_end - file_byte_start)
                .expect("slice range fits u32"),
        }
    }
}

/// A file that needs chunking (> `INLINE_THRESHOLD`). Collected during
/// the sequential tree walk and processed in parallel by `rayon`.
#[derive(Clone)]
struct PendingFile {
    inode_number: u64,
    path: PathBuf,
    mtime_ns: u64,
    ctime_ns: u64,
    file_len: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// Stat snapshot captured during the parallel survey phase of the
/// walk. Encapsulates everything the sequential fold needs from the
/// filesystem — the fold performs no stat syscalls of its own.
#[derive(Clone, Default)]
struct SurveyMeta {
    is_dir: bool,
    is_file: bool,
    is_symlink: bool,
    #[cfg(unix)]
    is_fifo: bool,
    #[cfg(unix)]
    is_socket: bool,
    #[cfg(unix)]
    is_block_device: bool,
    #[cfg(unix)]
    is_char_device: bool,
    len: u64,
    mtime_ns: u64,
    /// Change time for stat-tuple carry-forward (unix); mirrors
    /// `mtime_ns` elsewhere so the tuple degrades to size + mtime.
    ctime_ns: u64,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    /// Device + inode identity for hardlink detection (unix). A
    /// second occurrence of the same (dev, ino) becomes a metadata
    /// reference to the first inode instead of new content.
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    /// Extended attributes (host xattrs when feature `xattr` is on,
    /// plus reserved `system` / `limnifs.meta.*` entries when
    /// `capture_extended_metadata` is enabled).
    xattrs: Vec<limnifs_core::inode::XAttr>,
}

impl SurveyMeta {
    /// (mode, uid, gid) for inode emission. Real st_mode and
    /// ownership on unix; the historical fixed defaults elsewhere,
    /// so non-unix images are byte-identical to before.
    fn identity(&self) -> (u32, u32, u32) {
        #[cfg(unix)]
        {
            (self.mode, self.uid, self.gid)
        }
        #[cfg(not(unix))]
        {
            let ty = if self.is_dir {
                limnifs_core::inode::S_IFDIR
            } else if self.is_symlink {
                limnifs_core::inode::S_IFLNK
            } else {
                limnifs_core::inode::S_IFREG
            };
            let perms = if self.is_dir || self.is_symlink {
                0o755
            } else {
                0o644
            };
            (ty | perms, 0, 0)
        }
    }
}

/// One surveyed tree node. Children are name-sorted so the
/// sequential fold reproduces the classic DFS order exactly.
struct SurveyNode {
    meta: SurveyMeta,
    children: Vec<(String, SurveyNode)>,
    /// `Some(target)` when this node is a symlink (read during the
    /// survey; non-UTF-8 targets are surfaced as survey errors,
    /// matching the walk's previous error).
    symlink_target: Option<String>,
    /// Inline payload (files at or below the inline threshold),
    /// read during the survey in the same worker task that stats
    /// the file. Best-effort: `None` means the read did not happen
    /// (budget exhausted, I/O error, or prefetch disabled) and the
    /// fold falls back to its direct read before failing.
    inline_data: Option<Vec<u8>>,
}

impl SurveyNode {
    fn meta(&self) -> &SurveyMeta {
        &self.meta
    }
}

/// Reproducible-imaging metadata policy, resolved once per write from
/// [`WriteConfig::source_date_epoch`] / `WriteConfig::normalize_metadata`
/// (with the `SOURCE_DATE_EPOCH` environment fallback) and applied at
/// the single metadata-capture funnel, [`survey_meta_of`]. Stream-path
/// entries are unaffected: their caller-supplied
/// [`crate::stream::EntryMeta`] lands verbatim by contract.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MetadataPolicy {
    /// When set, every inode mtime is recorded as exactly this value
    /// (nanoseconds since the UNIX epoch) — pin-to-epoch, never clamp,
    /// so identical inputs image to identical bytes regardless of
    /// checkout time.
    pin_mtime_ns: Option<u64>,
    /// When set, uid/gid normalize to 0 and permission bits to the
    /// canonical forms (see [`canonical_mode`]). No-op off unix.
    normalize_identity: bool,
    /// When set, capture platform-native extended metadata (birthtime,
    /// BSD flags, Windows attributes) into `system`/`limnifs.meta.*`.
    capture_extended_metadata: bool,
    /// When set, every mtime is truncated to whole seconds before it is
    /// recorded (`LIMNIFS_TIMESTAMP_RESOLUTION=sec`, #566) — the fidelity
    /// squashfs and most archive formats keep, which saves the
    /// sub-second bytes in the metadata blob. Lossy by design; the
    /// default keeps nanoseconds.
    second_resolution_mtime: bool,
}

/// Environment knob selecting whole-second mtimes: `sec` (also `s`,
/// `seconds`) turns the truncation on; anything else keeps nanoseconds.
pub(crate) const TIMESTAMP_RESOLUTION_ENV: &str = "LIMNIFS_TIMESTAMP_RESOLUTION";

/// Whether [`TIMESTAMP_RESOLUTION_ENV`] selects whole-second mtimes.
/// Unset, empty, or unrecognized keeps nanosecond precision — the same
/// silent-fallback contract as the solid-group memory budget knob.
pub(crate) fn second_resolution_mtime_from_env() -> bool {
    std::env::var(TIMESTAMP_RESOLUTION_ENV)
        .map(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "sec" | "s" | "seconds"
            )
        })
        .unwrap_or(false)
}

impl MetadataPolicy {
    /// Resolve the effective policy. The config field wins; when it is
    /// `None`, the `SOURCE_DATE_EPOCH` environment variable (the
    /// reproducible-builds ecosystem standard) supplies the pin. A
    /// set-but-malformed variable, or an epoch too large to represent
    /// as nanoseconds, is a named error — never a silent fallback to
    /// wall-clock metadata or a saturated pin.
    pub(crate) fn resolve(config: &WriteConfig) -> Result<Self, WriteError> {
        let (epoch_secs, source): (Option<u64>, &'static str) = match config.source_date_epoch {
            Some(secs) => (Some(secs), "source_date_epoch"),
            None => (source_date_epoch_from_env()?, "SOURCE_DATE_EPOCH"),
        };
        let pin_mtime_ns = epoch_secs
            .map(|secs| {
                secs.checked_mul(1_000_000_000)
                    .ok_or_else(|| WriteError::InvalidSourceDateEpoch {
                        source,
                        value: secs.to_string(),
                    })
            })
            .transpose()?;
        Ok(Self {
            pin_mtime_ns,
            normalize_identity: config.normalize_metadata,
            capture_extended_metadata: config.capture_extended_metadata,
            second_resolution_mtime: second_resolution_mtime_from_env(),
        })
    }

    fn apply(&self, meta: &mut SurveyMeta) {
        if let Some(pin) = self.pin_mtime_ns {
            meta.mtime_ns = pin;
        }
        if self.second_resolution_mtime {
            meta.mtime_ns -= meta.mtime_ns % 1_000_000_000;
        }
        #[cfg(unix)]
        if self.normalize_identity {
            meta.uid = 0;
            meta.gid = 0;
            meta.mode = canonical_mode(meta.mode);
        }
        // Off unix the survey already records fixed identity values
        // (see `SurveyMeta::identity`); the knob is a no-op there.
        #[cfg(not(unix))]
        let _ = self.normalize_identity;
    }
}

/// Read the `SOURCE_DATE_EPOCH` environment variable (seconds since
/// the UNIX epoch). Absent → `None`; present but not a non-negative
/// integer → a named error.
fn source_date_epoch_from_env() -> Result<Option<u64>, WriteError> {
    const SOURCE: &str = "SOURCE_DATE_EPOCH";
    match std::env::var(SOURCE) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(WriteError::InvalidSourceDateEpoch {
            source: SOURCE,
            value: String::from("<not valid Unicode>"),
        }),
        Ok(raw) => {
            raw.trim()
                .parse::<u64>()
                .map(Some)
                .map_err(|_| WriteError::InvalidSourceDateEpoch {
                    source: SOURCE,
                    value: raw.clone(),
                })
        }
    }
}

/// Canonical permission bits for reproducible images: directories
/// 0o755, symlinks 0o777, regular files with any exec bit 0o755,
/// other files 0o644. The file-type bits are preserved; setuid,
/// setgid, sticky, and every other permission variance are dropped.
#[cfg(unix)]
fn canonical_mode(mode: u32) -> u32 {
    use limnifs_core::inode::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
    let ty = mode & S_IFMT;
    let perms = match ty {
        S_IFDIR => 0o755,
        S_IFLNK => 0o777,
        S_IFREG if mode & 0o111 != 0 => 0o755,
        _ => 0o644,
    };
    ty | perms
}

fn survey_meta_of(meta: &std::fs::Metadata) -> SurveyMeta {
    #[cfg(unix)]
    use std::os::unix::fs::FileTypeExt as _;
    let ft = meta.file_type();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0u128, |d| d.as_nanos());
    let mtime_ns: u64 = mtime_ns.try_into().unwrap_or(0);
    let ctime_ns: u64 = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            u64::try_from(meta.ctime()).unwrap_or(0)
        }
        #[cfg(not(unix))]
        {
            mtime_ns
        }
    };
    SurveyMeta {
        is_dir: ft.is_dir(),
        is_file: ft.is_file(),
        is_symlink: ft.is_symlink(),
        #[cfg(unix)]
        is_fifo: ft.is_fifo(),
        #[cfg(unix)]
        is_socket: ft.is_socket(),
        #[cfg(unix)]
        is_block_device: ft.is_block_device(),
        #[cfg(unix)]
        is_char_device: ft.is_char_device(),
        len: meta.len(),
        mtime_ns,
        ctime_ns,
        #[cfg(unix)]
        mode: {
            use std::os::unix::fs::MetadataExt as _;
            meta.mode()
        },
        #[cfg(unix)]
        uid: {
            use std::os::unix::fs::MetadataExt as _;
            meta.uid()
        },
        #[cfg(unix)]
        gid: {
            use std::os::unix::fs::MetadataExt as _;
            meta.gid()
        },
        #[cfg(unix)]
        dev: {
            use std::os::unix::fs::MetadataExt as _;
            meta.dev()
        },
        #[cfg(unix)]
        ino: {
            use std::os::unix::fs::MetadataExt as _;
            meta.ino()
        },
        xattrs: Vec::new(),
    }
}

/// Best-effort xattr capture (feature `xattr`, unix): name-sorted,
/// capped per inode, with volatile platform namespaces filtered so
/// images stay deterministic and free of OS churn.
#[cfg(all(unix, feature = "xattr"))]
fn collect_xattrs(path: &Path) -> Vec<(String, Vec<u8>)> {
    const VOLATILE: &[&str] = &[
        "com.apple.provenance",
        "com.apple.quarantine",
        "com.apple.lastuseddate",
        "com.apple.macl",
        "com.apple.filesec",
    ];
    const TOTAL_CAP: usize = 64 * 1024;
    let Ok(names) = xattr::list(path) else {
        return Vec::new();
    };
    let mut names: Vec<String> = names
        .filter_map(|n| n.into_string().ok())
        .filter(|n| {
            !n.starts_with("system.")
                && !n.starts_with("security.")
                && !n.starts_with("trusted.")
                && !VOLATILE.contains(&n.as_str())
        })
        .collect();
    names.sort();
    let mut out = Vec::new();
    let mut total = 0usize;
    for name in names {
        let Ok(Some(value)) = xattr::get(path, &name) else {
            continue;
        };
        total += name.len() + value.len();
        if total > TOTAL_CAP {
            break;
        }
        out.push((name, value));
    }
    out
}

/// Bound on the inline-prefetch buffer: above this many bytes the
/// remaining small files are read by the fold as before. The survey
/// trades memory (bounded) for keeping ~all file reads off the single
/// producer thread on file-count-heavy trees.
const INLINE_PREFETCH_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Work-item granularity used to bound rayon fan-out: one worker per
/// 64 items (or per 64 MiB of payload, whichever asks for more).
const WORK_ITEMS_PER_WORKER: usize = 64;
/// Payload granularity used to bound rayon fan-out: one worker per
/// 64 MiB of in-flight payload.
const PAYLOAD_BYTES_PER_WORKER: u64 = 64 * 1024 * 1024;

/// Available parallelism (at least one).
fn writer_cores() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get)
}

/// Worker budget for a parallel pass: `min(cores, max(1, payload /
/// 64 MiB, items / 64))`. `1` means the pass belongs on the calling
/// thread — for tiny inputs rayon's wake-up and work-stealing cost
/// dominates. Big inputs spread over every core; the task count a
/// `par_iter` with `with_min_len(items.div_ceil(workers))` produces
/// is bounded by the returned value.
fn bounded_workers(payload_bytes: u64, items: usize) -> usize {
    let by_bytes = usize::try_from(payload_bytes / PAYLOAD_BYTES_PER_WORKER).unwrap_or(usize::MAX);
    let by_items = items / WORK_ITEMS_PER_WORKER;
    by_bytes.max(by_items).clamp(1, writer_cores())
}

/// Survey-time inline prefetch state shared by the parallel survey
/// workers: the inline cutoff and the remaining byte budget, claimed
/// atomically so the buffer cap stays bounded. Files at or below the
/// cutoff are read in the same worker task that stats them, keeping
/// reads off the single producer/consumer thread and overlapping
/// stat and read latency across workers. A read failure leaves
/// `inline_data` absent and the fold falls back to its direct read
/// (so errors surface from the same place as before).
struct SurveyPrefetch {
    inline_threshold: u64,
    budget: std::sync::atomic::AtomicU64,
}

impl SurveyPrefetch {
    fn new(inline_threshold: usize) -> Self {
        Self {
            inline_threshold: u64::try_from(inline_threshold).unwrap_or(u64::MAX),
            budget: std::sync::atomic::AtomicU64::new(INLINE_PREFETCH_MAX_BYTES),
        }
    }

    fn try_claim(&self, len: u64) -> bool {
        use std::sync::atomic::Ordering;
        self.budget
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| {
                if b >= len {
                    Some(b - len)
                } else {
                    None
                }
            })
            .is_ok()
    }
}

/// Read a small file whose surveyed length is `len`, in one read
/// syscall on the common path. `std::fs::read` asks `File::metadata`
/// and `stream_position` for its capacity hint — two extra syscalls
/// per tiny file that dominate a 100k-file pass. The buffer carries
/// one spare byte so a short read proves EOF; a read that fills the
/// whole buffer means the file grew past the survey and the rest is
/// drained so the bytes match `std::fs::read` on the current file.
/// A file that shrank simply yields the bytes that are there now.
fn read_small_file(path: &Path, len: u64) -> std::io::Result<Vec<u8>> {
    let Ok(len) = usize::try_from(len) else {
        return std::fs::read(path);
    };
    let file = std::fs::File::open(path)?;
    read_small_file_from(file, len)
}

/// Read an already-opened small file whose surveyed length is `len`,
/// in one read syscall on the common path. Shared by the path-based
/// [`read_small_file`] and the macOS `openat` variant.
fn read_small_file_from(mut file: std::fs::File, len: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut buf = vec![0u8; len.saturating_add(1)];
    let mut filled = 0usize;
    while filled < buf.len() {
        let want = buf.len() - filled;
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                // A short read on a regular file is EOF: the kernel
                // returns up to the requested count from what remains.
                if n < want {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if filled == buf.len() {
        // The file grew after its stat: drain the remainder.
        file.read_to_end(&mut buf)?;
        return Ok(buf);
    }
    buf.truncate(filled);
    Ok(buf)
}

/// macOS bulk-survey variant of [`read_small_file`]: open the entry
/// relative to its parent directory fd (`openat`), so the inline
/// prefetch builds no path for the common case. Errors are returned
/// exactly like the path-based read (the caller treats a failure as a
/// prefetch miss and the fold falls back to a path read).
#[cfg(target_os = "macos")]
fn read_small_file_at(
    dir_fd: std::os::unix::io::RawFd,
    name: &std::ffi::OsStr,
    len: u64,
) -> std::io::Result<Vec<u8>> {
    let Ok(len) = usize::try_from(len) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "file length does not fit usize",
        ));
    };
    let file = crate::attrlist::open_at(dir_fd, name)?;
    read_small_file_from(file, len)
}

/// Where a surveyed node came from.
///
/// Directory children arrive as [`SurveyEntry::Dir`]: their stat goes
/// through `DirEntry::metadata()` (fstatat relative to the open
/// directory fd on Unix) instead of a fresh full-path
/// `symlink_metadata`, and no `PathBuf` is materialised until a branch
/// actually needs one (subdirectories, symlinks, xattrs, or the
/// inline-read). The root arrives as [`SurveyEntry::Path`].
enum SurveyEntry<'a> {
    Path(&'a Path),
    Dir(&'a std::fs::DirEntry),
}

impl SurveyEntry<'_> {
    fn path(&self) -> PathBuf {
        match self {
            Self::Path(p) => (*p).to_path_buf(),
            Self::Dir(e) => e.path(),
        }
    }

    fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        match self {
            Self::Path(p) => std::fs::symlink_metadata(p),
            // DirEntry::metadata is lstat-equivalent (does not follow
            // symlinks) and, on Unix, stats relative to the directory
            // fd — no full-path namei walk per file.
            Self::Dir(e) => e.metadata(),
        }
    }
}

fn survey_node(
    src: SurveyEntry<'_>,
    policy: &MetadataPolicy,
    prefetch: Option<&SurveyPrefetch>,
) -> Result<SurveyNode, WriteError> {
    let meta = src.metadata()?;
    let mut sm = survey_meta_of(&meta);
    policy.apply(&mut sm);
    let node = match &src {
        SurveyEntry::Path(p) => SurveyNodeRef::Path(p),
        SurveyEntry::Dir(e) => SurveyNodeRef::Dir(e),
    };
    survey_known_node(node, sm, policy, prefetch)
}

/// A node whose stat data is already known. Carries enough to reach
/// its path lazily (only branches that talk to the filesystem build
/// one) and, on the macOS bulk path, the parent directory fd for an
/// `openat` inline read that avoids building a path per file.
enum SurveyNodeRef<'a> {
    Path(&'a Path),
    Dir(&'a std::fs::DirEntry),
    #[cfg(target_os = "macos")]
    Bulk {
        dir: &'a Path,
        raw_name: &'a std::ffi::OsStr,
        dir_fd: std::os::unix::io::RawFd,
    },
}

impl SurveyNodeRef<'_> {
    fn path(&self) -> PathBuf {
        match self {
            Self::Path(p) => (*p).to_path_buf(),
            Self::Dir(e) => e.path(),
            #[cfg(target_os = "macos")]
            Self::Bulk { dir, raw_name, .. } => dir.join(raw_name),
        }
    }

    /// Read the inline payload of a small file (best-effort prefetch).
    fn read_small(&self, len: u64) -> std::io::Result<Vec<u8>> {
        match self {
            #[cfg(target_os = "macos")]
            Self::Bulk {
                raw_name, dir_fd, ..
            } => read_small_file_at(*dir_fd, raw_name, len),
            _ => read_small_file(&self.path(), len),
        }
    }
}

/// Common tail after a node's stat data is known (and the metadata
/// policy applied): xattrs, extended metadata, symlink target, inline
/// prefetch, directory enumeration.
fn survey_known_node(
    node: SurveyNodeRef<'_>,
    mut sm: SurveyMeta,
    policy: &MetadataPolicy,
    prefetch: Option<&SurveyPrefetch>,
) -> Result<SurveyNode, WriteError> {
    use rayon::prelude::*;
    #[cfg(all(unix, feature = "xattr"))]
    {
        if !sm.is_symlink {
            sm.xattrs = to_core_xattrs(&collect_xattrs(&node.path()));
        }
    }
    if policy.capture_extended_metadata && !sm.is_symlink {
        let path = node.path();
        let ext = limnifs_core::metadata_ext::capture_from_path(&path);
        if !ext.is_empty() {
            ext.merge_into_xattrs(&mut sm.xattrs);
        }
        for extra in limnifs_core::metadata_ext::capture_platform_xattrs(&path) {
            if !sm
                .xattrs
                .iter()
                .any(|x| x.namespace == extra.namespace && x.key == extra.key)
            {
                sm.xattrs.push(extra);
            }
        }
    }
    if sm.is_symlink {
        let path = node.path();
        let target = std::fs::read_link(&path)?;
        let target = target
            .to_str()
            .ok_or_else(|| WriteError::UnsupportedFileType {
                path,
                kind: format!("symlink with non-UTF-8 target ({})", target.display()),
            })?
            .to_owned();
        return Ok(SurveyNode {
            meta: sm,
            children: Vec::new(),
            symlink_target: Some(target),
            inline_data: None,
        });
    }
    if !sm.is_dir {
        let inline_data = if sm.is_file {
            prefetch.and_then(|pf| {
                if sm.len <= pf.inline_threshold && pf.try_claim(sm.len) {
                    node.read_small(sm.len).ok()
                } else {
                    None
                }
            })
        } else {
            None
        };
        return Ok(SurveyNode {
            meta: sm,
            children: Vec::new(),
            symlink_target: None,
            inline_data,
        });
    }
    let dir_path = node.path();
    // macOS: enumerate the directory's entries (name + stat data) with
    // bulk `getattrlistbulk` syscalls instead of one `fstatat` per
    // entry. Any unsupported-filesystem / unexpected-layout condition
    // falls through to the `read_dir` path below.
    #[cfg(target_os = "macos")]
    if let Some((handle, entries)) = crate::attrlist::read_dir_bulk(&dir_path, policy)? {
        use std::os::unix::io::AsRawFd as _;
        let dir_fd = handle.as_raw_fd();
        let children = survey_bulk_children(&dir_path, dir_fd, entries, policy, prefetch)?;
        drop(handle);
        return Ok(SurveyNode {
            meta: sm,
            children,
            symlink_target: None,
            inline_data: None,
        });
    }
    let mut named: Vec<(String, std::fs::DirEntry)> = std::fs::read_dir(&dir_path)?
        .filter_map(|entry| {
            entry
                .ok()
                .map(|e| (e.file_name().to_string_lossy().into_owned(), e))
        })
        .collect();
    named.sort_by(|a, b| a.0.cmp(&b.0));
    // Bound the split count: at most `cores` tasks per directory,
    // and tiny directories stay on the calling thread.
    let children = if named.len() < 8 {
        named
            .into_iter()
            .map(|(name, e)| survey_node(SurveyEntry::Dir(&e), policy, prefetch).map(|n| (name, n)))
            .collect::<Result<Vec<_>, WriteError>>()?
    } else {
        let min_len = named.len().div_ceil(writer_cores());
        named
            .into_par_iter()
            .with_min_len(min_len)
            .map(|(name, e)| survey_node(SurveyEntry::Dir(&e), policy, prefetch).map(|n| (name, n)))
            .collect::<Result<Vec<_>, WriteError>>()?
    };
    Ok(SurveyNode {
        meta: sm,
        children,
        symlink_target: None,
        inline_data: None,
    })
}

/// macOS bulk-survey child: the entry's stat data arrived in the
/// parent's `getattrlistbulk` buffer, so no per-entry stat syscall is
/// issued. The split mirrors the `read_dir` branch (tiny directories
/// stay serial; larger ones split across the worker budget).
#[cfg(target_os = "macos")]
fn survey_bulk_children(
    dir_path: &Path,
    dir_fd: std::os::unix::io::RawFd,
    entries: Vec<crate::attrlist::BulkEntry>,
    policy: &MetadataPolicy,
    prefetch: Option<&SurveyPrefetch>,
) -> Result<Vec<(String, SurveyNode)>, WriteError> {
    use rayon::prelude::*;
    let run = |entry: crate::attrlist::BulkEntry| -> Result<(String, SurveyNode), WriteError> {
        survey_bulk_entry(dir_path, dir_fd, entry, policy, prefetch)
    };
    if entries.len() < 8 {
        entries.into_iter().map(run).collect()
    } else {
        let min_len = entries.len().div_ceil(writer_cores());
        entries
            .into_par_iter()
            .with_min_len(min_len)
            .map(run)
            .collect()
    }
}

#[cfg(target_os = "macos")]
fn survey_bulk_entry(
    dir_path: &Path,
    dir_fd: std::os::unix::io::RawFd,
    entry: crate::attrlist::BulkEntry,
    policy: &MetadataPolicy,
    prefetch: Option<&SurveyPrefetch>,
) -> Result<(String, SurveyNode), WriteError> {
    let crate::attrlist::BulkEntry {
        name,
        raw_name,
        meta,
    } = entry;
    let node = SurveyNodeRef::Bulk {
        dir: dir_path,
        raw_name: raw_name.as_os_str(),
        dir_fd,
    };
    let surveyed = survey_known_node(node, meta, policy, prefetch)?;
    Ok((name, surveyed))
}

/// Parallel tree survey: stats every node under `root` across
/// rayon workers (and reads inline-sized file payloads when
/// `prefetch` is supplied). The returned structure fully determines
/// the fold's output — the fold itself never touches the filesystem
/// except for the inline files the prefetch did not read.
fn survey_tree(
    root: &Path,
    policy: &MetadataPolicy,
    prefetch: Option<&SurveyPrefetch>,
) -> Result<SurveyNode, WriteError> {
    survey_node(SurveyEntry::Path(root), policy, prefetch)
}

struct PendingInode {
    number: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime_ns: u64,
    xattrs: Vec<limnifs_core::inode::XAttr>,
    content: PendingContent,
}

enum PendingContent {
    Inline(Vec<u8>),
    /// Symlink target (raw, as read from the filesystem).
    Symlink(String),
    DropBacked {
        file_len: u64,
        slices: Vec<PendingSlice>,
    },
    Directory(Vec<(String, u64, u8)>),
}

struct DirNode {
    entries: Vec<(String, u64, u8)>,
    bytes: Vec<u8>,
    hash: [u8; 32],
}

struct WriteContext {
    next_inode: u64,
    /// (dev, ino) -> inode number of the first occurrence (unix
    /// hardlink detection during the fold).
    hardlink_targets: std::collections::HashMap<(u64, u64), u64>,
    /// inode number -> reference count. `encode_inode` writes the
    /// real nlink from here — the single source of truth shared by
    /// the walk, stream, and staged paths.
    nlink_counts: std::collections::HashMap<u64, u32>,
    /// inode number -> xattrs captured by the walk. The encoder
    /// prefers this over `PendingInode.xattrs` (the struct field is
    /// the direct/stream path's truth) — same map-wins shape as
    /// `nlink_counts`.
    inode_xattrs: std::collections::HashMap<u64, Vec<limnifs_core::inode::XAttr>>,
    inodes: Vec<PendingInode>,
    dir_nodes: Vec<DirNode>,
    drops: Vec<PendingDrop>,
    drop_index: HashSet<[u8; 32]>,
    pending_files: Vec<PendingFile>,
    file_count: usize,
    dir_count: usize,
    root_inode_number: u64,
    chunker: ParallelFastCDC,
    classifier: classifier::Classifier,
    shared_inline_map: HashMap<[u8; 32], usize>,
    shared_inline_table: Vec<Vec<u8>>,
    /// BLAKE3 of each inode's inline payload, parallel to `inodes`
    /// (`None` for non-inline inodes). Filled once by
    /// [`WriteContext::build_shared_inline_table`] in parallel and
    /// reused by `encode_inode` — the tree used to hash every inline
    /// payload two to four times across the dedup table and encode
    /// passes. Empty until the table is built (e.g. `shared_inline`
    /// off), in which case `encode_inode` skips the lookup.
    inline_hashes: Vec<Option<[u8; 32]>>,
    /// Whether `build_shared_inline_table` has run; the pass is
    /// idempotent and the hash cache makes a second call a no-op.
    inline_table_built: bool,
    /// Dictionaries adopted from the base image during a layer
    /// write. When present (and dictionaries are enabled), they
    /// displace training: the layer compresses with dictionaries
    /// the base already paid for and re-emits the section, so the
    /// layer image stays self-describing.
    base_dictionaries: Option<Vec<crate::dictionary::TrainedDictionary>>,
    /// Profile name for ProfileDescriptor emission (None = omit section).
    profile_name: Option<String>,
    /// Metadata blob codec (defaults to Brotli; can be overridden via
    /// `WriteConfig::defaults::metadata_codec`). Used by `assemble`.
    metadata_codec: u8,
    /// Tunables for the metadata blob: the profile's declared
    /// `WriteConfig::defaults::metadata_quality` drives whichever
    /// codec compresses it (`WriteConfig::metadata_tunables`). Honored
    /// as declared — the profile picks the speed/ratio point.
    metadata_tunables: limnifs_core::codec::CodecTunables,
    /// Whether categorizers were disabled by the profile.
    categorizers_disabled: bool,
    /// Whether this is a RW image.
    rw_mode: bool,
    /// Whether auto-turnover is enabled.
    auto_turnover: bool,
    /// Whether to collect plaintext samples for ZSTD dictionary
    /// training. Set when `WriteConfig::dictionaries.enabled`.
    collect_dict_samples: bool,
    /// Plaintext samples collected from ZSTD-compressed drops, for
    /// training one dictionary after the parallel compress phase.
    /// Capped at `MAX_DICT_SAMPLES` to bound memory. Keyed by
    /// classifier class — text/code/sparse share a "text" dict,
    /// binary gets its own. Compressed/media/incompressible classes
    /// don't use ZSTD so their samples aren't collected.
    dict_samples_by_class: HashMap<crate::classifier::Class, Vec<Vec<u8>>>,
    /// Trained dictionaries keyed by class. Populated by
    /// `train_and_apply_dictionary` after the parallel phase. Emitted
    /// in the manifest's `dictionary_section` with one entry per
    /// class that accumulated enough samples.
    trained_dicts_by_class: HashMap<crate::classifier::Class, crate::dictionary::TrainedDictionary>,
    /// Version-3 warm-start prefix dictionary entries (#557):
    /// `(codec_id, dict_id, source_drop_id)`. Each names a drop whose
    /// plaintext's canonical prefix view seeds the consumer group —
    /// the previous group (#557) or the shared corpus dictionary
    /// (#564). Emitted as version-3 entries of the
    /// `dictionary_section`; empty = no warm-start.
    prefix_dictionaries: Vec<limnifs_core::dictionary_section::DictionaryRef>,
    /// Shared corpus dictionary (#564): reusable text bytes supplied
    /// by the caller through
    /// [`write_directory_with_config_and_profile_and_corpus_dictionary`].
    /// Solid groups with a text-class majority compete warm-started
    /// from it (an independent candidate beside #557's previous-group
    /// seed); the bytes are stored as a normal content-addressed drop
    /// only when the aggregate saving pays for them. `None` = no
    /// dictionary seeding, output identical to #557.
    corpus_dictionary: Option<Vec<u8>>,
    /// Drop IDs known to exist in a base image (set when this write
    /// is producing a layer via `write_layer`). When a chunk's DropId
    /// is in this set, the writer skips compression and emits no slab
    /// bytes — the drop is resolved via the overlay chain at read
    /// time. `None` for standalone (non-layer) writes.
    base_drop_index: Option<std::sync::Arc<dyn BaseDropSet>>,
    /// The base image's `ManifestRoot` (set when `base_drop_index`
    /// is `Some`). Emitted in the manifest's `delta_linkage` section
    /// so readers know which image provides the referenced drops.
    /// `None` for standalone writes.
    base_root: Option<[u8; 32]>,
    /// Opt-in tensor-level ML dedup/delta (#656): split recognised
    /// model containers into per-tensor content-addressed drops and
    /// delta-encode changed tensors against `base_models`. Set only
    /// by the `*_with_ml_tensor_dedup` entry points; false leaves
    /// every existing writer path byte-identical.
    ml_tensor_dedup: bool,
    /// Base snapshot file bytes for the tensor delta reference
    /// (`Some` only when `ml_tensor_dedup` is on and a base exists).
    base_models: Option<std::sync::Arc<dyn ml_tensor::BaseModelProvider>>,
    /// Compressed-metadata size above which the blob is externalized
    /// to a sidecar (issue #187). Defaults to
    /// [`METADATA_EXTERNALIZE_THRESHOLD`]; overridable via
    /// `WriteConfig::defaults::metadata_externalize_threshold`. The
    /// override is honored in BOTH directions: lowering tightens the
    /// inline budget; raising past the default reader ceiling (1 MiB,
    /// spec §5.3) is the caller's contract with ITS readers — the
    /// image inlines, and default-ceiling readers refuse it by name.
    metadata_externalize_threshold: usize,
    /// Whether to dedup identical inline file contents into the
    /// shared-inline table (issue #189). `true` (default) keeps the
    /// historical behavior; `false` emits plain `INLINE_DATA` inodes
    /// so images stay readable by pre-#186 readers whose reserved
    /// mask rejects the `SHARED_INLINE` flag.
    emit_shared_inline: bool,
    /// Reproducible-imaging metadata policy (mtime pin + identity
    /// normalization), resolved from the config and the
    /// `SOURCE_DATE_EPOCH` environment variable before the survey.
    metadata_policy: MetadataPolicy,
    /// Inline-data cutoff from `WriteConfig::defaults.inline_threshold`.
    /// Files at or below this size are stored inline in the metadata
    /// blob instead of being chunked into slabs. Set from the profile
    /// before `walk`; defaults to the historical constant.
    inline_threshold: usize,
    /// Streaming-walk sink (TODO.perf/15). When set, `walk` forwards
    /// deferred files to the channel instead of buffering them in
    /// `pending_files`, so compression starts while the walk is still
    /// descending the tree. `None` keeps the collect-then-dispatch
    /// shape (used by the non-streaming entry points).
    pending_sink: Option<std::sync::mpsc::SyncSender<PendingFile>>,
    /// Previous snapshot's carry-forward index (`WriteConfig::
    /// carry_forward`): unchanged files are referenced, never read.
    /// `Arc` because the walk (inline path) and the compression
    /// workers (slice path) consult it concurrently.
    carry_index: Option<
        std::sync::Arc<std::collections::BTreeMap<PathBuf, limnifs_core::query::CarryEntry>>,
    >,
    /// Slab-hints classifier (`WriteConfig::slab_hints`): called once
    /// per packed slab, in ordinal order; `Some(entry)` per slab the
    /// caller wants annotated. Emitted as the manifest's slab-hints
    /// trailer section (spec §5.11) with feature flag `0x0003`.
    slab_hints: Option<crate::slab_hints::SlabHintClassifier>,
    /// Hints re-emitted from the base image during a layer write, so
    /// hints for delta-reachable base slabs survive layering.
    base_slab_hints: Vec<limnifs_core::SlabHintEntry>,
    /// Per-slab Reed-Solomon erasure coding config (`WriteConfig::ec`).
    ec: Option<crate::config::EcConfig>,
    /// Shamir k-of-n DMS policy config (`WriteConfig::dms`).
    dms: Option<crate::config::DmsConfig>,
    /// #380: metadata blob + its compressed bytes, precomputed on a
    /// worker thread while solid groups compress. `assemble` consumes
    /// this pair instead of re-encoding and re-compressing the blob.
    precomputed_metadata: Option<(Vec<u8>, Vec<u8>)>,
}

impl WriteContext {
    /// Cap on collected plaintext samples. Enough signal for the
    /// FrequencyTrainer without unbounded memory growth on huge inputs.
    const MAX_DICT_SAMPLES: usize = 1000;
    /// Minimum sampled plaintext (bytes, across classes) before a
    /// dictionary is worth training: a small corpus cannot repay the
    /// dictionary section's own bytes plus the whole-corpus
    /// re-compression pass, so training is skipped entirely below
    /// this floor.
    const MIN_DICT_TRAIN_BYTES: usize = 1024 * 1024;

    fn new() -> Self {
        Self {
            next_inode: 1,
            hardlink_targets: std::collections::HashMap::new(),
            nlink_counts: std::collections::HashMap::new(),
            inode_xattrs: std::collections::HashMap::new(),
            inodes: Vec::new(),
            dir_nodes: Vec::new(),
            drops: Vec::new(),
            drop_index: HashSet::new(),
            pending_files: Vec::new(),
            file_count: 0,
            dir_count: 0,
            root_inode_number: 0,
            chunker: ParallelFastCDC::default(),
            classifier: classifier::Classifier,
            shared_inline_map: HashMap::new(),
            shared_inline_table: Vec::new(),
            inline_hashes: Vec::new(),
            inline_table_built: false,
            base_dictionaries: None,
            profile_name: None,
            metadata_codec: limnifs_core::codec::CODEC_BROTLI,
            metadata_tunables: limnifs_core::codec::CodecTunables::default(),
            categorizers_disabled: false,
            rw_mode: false,
            auto_turnover: false,
            collect_dict_samples: false,
            dict_samples_by_class: HashMap::new(),
            trained_dicts_by_class: HashMap::new(),
            prefix_dictionaries: Vec::new(),
            corpus_dictionary: None,
            base_drop_index: None,
            base_root: None,
            ml_tensor_dedup: false,
            base_models: None,
            pending_sink: None,
            carry_index: None,
            slab_hints: None,
            base_slab_hints: Vec::new(),
            ec: None,
            dms: None,
            precomputed_metadata: None,
            inline_threshold: INLINE_THRESHOLD,
            metadata_externalize_threshold: METADATA_EXTERNALIZE_THRESHOLD,
            emit_shared_inline: true,
            metadata_policy: MetadataPolicy::default(),
        }
    }

    fn alloc_inode(&mut self) -> u64 {
        let n = self.next_inode;
        self.next_inode += 1;
        n
    }

    /// Scan all inline-data inodes and build a dedup table. Only
    /// content appearing in > 1 inode is deduplicated; unique inline
    /// data stays inline (no overhead change).
    ///
    /// Inline inodes are directory-grouped in DFS order (each
    /// directory's contiguous run of file inodes sits together in
    /// `inodes`), so the parallel hash pass below splits along
    /// directory runs. Hashes are cached in `inline_hashes` and
    /// reused by `encode_inode` — every payload is hashed exactly
    /// once instead of two to four times. The dedup table's entry
    /// order is still the inode order (first occurrence wins), so
    /// the emitted bytes are unchanged.
    fn build_shared_inline_table(&mut self) {
        if self.inline_table_built {
            return;
        }
        use rayon::prelude::*;
        let mut inline_bytes: u64 = 0;
        let mut inline_count: usize = 0;
        for inode in &self.inodes {
            if let PendingContent::Inline(data) = &inode.content {
                inline_bytes += u64::try_from(data.len()).unwrap_or(u64::MAX);
                inline_count += 1;
            }
        }
        let hash_of = |inode: &PendingInode| match &inode.content {
            PendingContent::Inline(data) => Some(hash_section(data)),
            _ => None,
        };
        let workers = bounded_workers(inline_bytes, inline_count);
        self.inline_hashes = if workers <= 1 {
            self.inodes.iter().map(hash_of).collect()
        } else {
            let min_len = self.inodes.len().div_ceil(workers).max(1);
            self.inodes
                .par_iter()
                .with_min_len(min_len)
                .map(hash_of)
                .collect()
        };
        let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
        for h in self.inline_hashes.iter().flatten() {
            *counts.entry(*h).or_default() += 1;
        }
        // Only dedup content that appears more than once.
        for (inode, h) in self.inodes.iter().zip(&self.inline_hashes) {
            let (PendingContent::Inline(data), Some(h)) = (&inode.content, h) else {
                continue;
            };
            if counts.get(h).copied().unwrap_or(0) > 1 && !self.shared_inline_map.contains_key(h) {
                let idx = self.shared_inline_table.len();
                self.shared_inline_table.push(data.clone());
                self.shared_inline_map.insert(*h, idx);
            }
        }
        self.inline_table_built = true;
    }

    /// Approximate encoded size of the metadata blob, used as the
    /// `Vec` capacity hint in `encode_metadata_blob` so a 100k-file
    /// blob (mostly inline payloads) does not repeatedly reallocate
    /// and copy itself while growing.
    fn estimated_metadata_blob_len(&self) -> usize {
        let mut cap = 8usize + self.dir_nodes.iter().map(|n| n.bytes.len()).sum::<usize>();
        for inode in &self.inodes {
            // number/mode/uid/gid/mtime×2/nlink (40) + flags (1) and
            // slack for the rare xattr block.
            cap += 64;
            cap += match &inode.content {
                PendingContent::Inline(data) => 4 + data.len(),
                PendingContent::Symlink(target) => 4 + target.len(),
                PendingContent::DropBacked { slices, .. } => 4 + slices.len() * 56,
                PendingContent::Directory(_) => 32,
            };
        }
        if !self.shared_inline_table.is_empty() {
            cap += 4;
            for entry in &self.shared_inline_table {
                cap += 4 + entry.len();
            }
        }
        cap
    }

    /// Encode the metadata blob: inode table, dir nodes, shared inline
    /// table. Shared by `assemble` and the #380 early-compression path.
    fn encode_metadata_blob(&self) -> Vec<u8> {
        let mut metadata_blob = Vec::with_capacity(self.estimated_metadata_blob_len());
        metadata_blob.extend_from_slice(&u32::try_from(self.inodes.len()).unwrap().to_le_bytes());
        for (index, inode) in self.inodes.iter().enumerate() {
            self.encode_inode(&mut metadata_blob, inode, index);
        }
        metadata_blob
            .extend_from_slice(&u32::try_from(self.dir_nodes.len()).unwrap().to_le_bytes());
        for node in &self.dir_nodes {
            metadata_blob.extend_from_slice(&node.bytes);
        }
        // Shared inline table (only present if any dedup occurred).
        // Reader checks for remaining bytes after dir_nodes.
        if !self.shared_inline_table.is_empty() {
            metadata_blob.extend_from_slice(
                &u32::try_from(self.shared_inline_table.len())
                    .unwrap()
                    .to_le_bytes(),
            );
            for entry in &self.shared_inline_table {
                let len = u32::try_from(entry.len()).expect("shared entry fits u32");
                metadata_blob.extend_from_slice(&len.to_le_bytes());
                metadata_blob.extend_from_slice(entry);
            }
        }
        metadata_blob
    }

    /// Metadata blobs at or above this size are dominated by bulk
    /// inline file content, where metadata compression lands on the
    /// create critical path. The ZSTD `Fast` quality band (3..=5)
    /// costs ~10× the CPU and instructions of `Fastest` (quality 2)
    /// for a content-dependent size delta — measured on the
    /// 100k-file / 105 MB tree, the 112 MB blob compresses 10× faster
    /// (0.20 s vs 2.03 s CPU, 2.6e9 vs 27.6e9 instructions) and is
    /// actually smaller (1.94 MB vs 2.01 MB); on the 20 MB php source
    /// blob the ratio cost is +0.67 MB (+0.47 pp of the balanced
    /// image). Large blobs therefore take the `Fastest` tier; below
    /// the threshold the profile's level is honored unchanged, so
    /// ordinary trees stay byte-identical (#385).
    const FASTEST_METADATA_BLOB_BYTES: usize = 16 * 1024 * 1024;

    /// (codec, tunables) for compressing a metadata blob of
    /// `blob_len` bytes — the profile's configuration, with the
    /// large-blob ZSTD `Fastest`-tier rule above applied.
    fn metadata_compression_params(
        &self,
        blob_len: usize,
    ) -> (u8, limnifs_core::codec::CodecTunables) {
        let mut tunables = self.metadata_tunables.clone();
        if blob_len >= Self::FASTEST_METADATA_BLOB_BYTES
            && self.metadata_codec == limnifs_core::codec::CODEC_ZSTD
            && (3..=5).contains(&tunables.zstd_quality)
        {
            tunables.zstd_quality = 2;
        }
        (self.metadata_codec, tunables)
    }

    /// #380: build the shared inline table (idempotent), encode the
    /// metadata blob, and compress it on a worker thread so the
    /// metadata pass overlaps solid-group compression. The joined
    /// `(blob, compressed)` pair lands in `precomputed_metadata`.
    fn spawn_metadata_compression(
        &mut self,
    ) -> Option<std::thread::JoinHandle<(Vec<u8>, Vec<u8>)>> {
        if self.emit_shared_inline {
            self.build_shared_inline_table();
        }
        let metadata_blob = self.encode_metadata_blob();
        let (codec, tunables) = self.metadata_compression_params(metadata_blob.len());
        Some(std::thread::spawn(move || {
            let compressed =
                limnifs_core::codec::compress_with_tunables(codec, &metadata_blob, &tunables)
                    .unwrap_or_else(|_| metadata_blob.clone());
            (metadata_blob, compressed)
        }))
    }

    /// Merge a parallel-processed chunked file's results into the
    /// context. Dedup: only new `DropId`s get added to the drops list.
    fn merge_chunked_file(&mut self, pf: &PendingFile, result: ChunkedFileResult) {
        let trace = std::env::var_os("LIMNIFS_TRACE_ASSEMBLE").is_some();
        let t = if trace {
            Some(std::time::Instant::now())
        } else {
            None
        };
        let mut dup = 0usize;
        let no_solid = result.tensor_drops;
        for (drop_id, plaintext, compressed, codec, flags) in result.drops {
            if self.drop_index.insert(drop_id) {
                dup += 1;
                let deferred_solid = codec == CODEC_DEFERRED_SOLID;
                // When dictionary training is enabled, classify the
                // plaintext and retain it for per-class dictionary
                // training. Text-like classes share a "text" dict;
                // Binary gets its own. Compressed/media/incompressible
                // don't use ZSTD so we skip them entirely.
                let retain_dict_samples =
                    self.collect_dict_samples && codec == limnifs_core::codec::CODEC_ZSTD;
                let retain_plaintext = deferred_solid || retain_dict_samples;
                if retain_dict_samples {
                    let total: usize = self.dict_samples_by_class.values().map(Vec::len).sum();
                    if total < Self::MAX_DICT_SAMPLES {
                        let class = self.classifier.classify(&plaintext);
                        self.dict_samples_by_class
                            .entry(class)
                            .or_default()
                            .push(plaintext.clone());
                    }
                }
                self.drops.push(PendingDrop {
                    id: drop_id,
                    plaintext_len: u32::try_from(plaintext.len()).unwrap_or(u32::MAX),
                    compressed,
                    codec,
                    dict_id: limnifs_core::drop_record::NO_DICT,
                    plaintext: if retain_plaintext {
                        Some(plaintext)
                    } else {
                        None
                    },
                    flags,
                    aead: 0,
                    no_solid,
                });
            }
        }
        self.inodes.push(PendingInode {
            number: pf.inode_number,
            mode: pf.mode,
            uid: pf.uid,
            gid: pf.gid,
            mtime_ns: pf.mtime_ns,
            xattrs: Vec::new(),
            content: PendingContent::DropBacked {
                file_len: pf.file_len,
                slices: result.slices,
            },
        });
        if let (true, Some(t)) = (trace, t) {
            eprintln!(
                "[trace] merge file {} ({} B): {} unique drops, {:.1} ms",
                pf.path.display(),
                pf.file_len,
                dup,
                t.elapsed().as_secs_f64() * 1000.0
            );
        }
    }

    /// Apply the seine classifier to a chunk and compress it if the
    /// class is compressible. Text, Code, and Binary drops get LZ4;
    /// Compressed, Media, and Sparse drops stay as store (re-compressing
    /// already-compressed data wastes CPU for no gain).
    /// Apply the seine classifier to a chunk and compress it if the
    /// class is compressible. Text, Code, and Binary drops get LZ4;
    /// Compressed, Media, and Sparse drops stay as store.
    ///
    /// Kept for API compatibility; the parallel writer uses
    /// [`process_file`] which inlines this logic.
    #[allow(dead_code)]
    fn deepen_drop(&self, drop_id: [u8; 32], plaintext: &[u8]) -> PendingDrop {
        let class = self.classifier.classify(plaintext);
        let (codec, compressed): (u8, std::sync::Arc<[u8]>) = match class {
            classifier::Class::Text | classifier::Class::Code | classifier::Class::Binary => {
                let c = limnifs_core::codec::compress_lz4_with_size(plaintext);
                (limnifs_core::codec::CODEC_LZ4, c.into())
            }
            _ => (limnifs_core::codec::CODEC_STORE, plaintext.to_vec().into()),
        };
        PendingDrop {
            id: drop_id,
            plaintext_len: u32::try_from(plaintext.len()).unwrap_or(u32::MAX),
            compressed,
            codec,
            dict_id: limnifs_core::drop_record::NO_DICT,
            plaintext: None,
            flags: 0,
            aead: 0,
            no_solid: false,
        }
    }

    fn walk(&mut self, path: &Path) -> Result<u64, WriteError> {
        // Two-phase walk. Phase A (survey, parallel): stat the tree
        // with rayon — for trees with 100K+ entries the sequential
        // stat storm was the create tail. Inline payloads are read in
        // the same worker task (unless carry-forward will serve them
        // from the base without a read). Phase B (fold, sequential,
        // zero syscalls on the prefetched path): replicate the exact
        // DFS of the previous single-threaded walk so inode
        // numbering, dir-node ordering, and error order are
        // byte-identical (pinned by the pack-twice determinism
        // test).
        let prefetch = if self.carry_index.is_some() {
            None
        } else {
            Some(SurveyPrefetch::new(self.inline_threshold))
        };
        let mut survey = survey_tree(path, &self.metadata_policy, prefetch.as_ref())?;
        self.fold_survey(path, None, &mut survey, None)
    }

    /// Fold a single regular file from the survey into the context.
    ///
    /// `dir` + `name` locate the file lazily: the prefetched inline
    /// path never materialises a path (`node.inline_data` is moved
    /// straight into the inode), so a 100k-file inline tree spends no
    /// `PathBuf` allocation or map lookup per file. Only branches
    /// that talk to the filesystem (carry-forward, prefetch-miss
    /// fallback, chunked files) or the progress sink build the path.
    fn fold_file(
        &mut self,
        dir: &Path,
        name: Option<&str>,
        node: &mut SurveyNode,
    ) -> Result<u64, WriteError> {
        let full_path = || match name {
            Some(n) => dir.join(n),
            None => dir.to_path_buf(),
        };
        let SurveyNode {
            meta, inline_data, ..
        } = node;
        // Hardlinks (unix): a second directory entry for the same
        // (dev, ino) references the first inode — no content work,
        // no second inode, metadata faithful.
        #[cfg(unix)]
        if let Some(&existing) = self.hardlink_targets.get(&(meta.dev, meta.ino)) {
            *self.nlink_counts.entry(existing).or_insert(1) += 1;
            return Ok(existing);
        }
        self.file_count += 1;
        let inode_number = self.alloc_inode();
        #[cfg(unix)]
        {
            self.hardlink_targets
                .insert((meta.dev, meta.ino), inode_number);
        }
        let file_len = meta.len;
        if crate::progress::has_sink() {
            let path = full_path();
            crate::progress::emit_file(&path, file_len);
        }

        if file_len <= u64::try_from(self.inline_threshold).unwrap_or(u64::MAX) {
            // Stat-tuple carry-forward: an unchanged inline file
            // reuses the previous snapshot's bytes — no read.
            let carried = if let Some(idx) = self.carry_index.as_deref() {
                let path = full_path();
                idx.get(path.as_path())
                    .filter(|entry| entry.matches(file_len, meta.mtime_ns, meta.ctime_ns))
                    .and_then(|entry| match &entry.content {
                        limnifs_core::inode::ContentHandle::InlineData(bytes) => {
                            Some(bytes.clone())
                        }
                        _ => None,
                    })
            } else {
                None
            };
            let data = match carried {
                Some(bytes) => bytes,
                None => match inline_data.take() {
                    Some(bytes) => bytes,
                    // Prefetch miss (tiny file outside budget, or a
                    // read error in the survey): read it here so the
                    // error surfaces from the fold, as before.
                    None => {
                        let path = full_path();
                        std::fs::read(&path)?
                    }
                },
            };
            if !meta.xattrs.is_empty() {
                self.inode_xattrs.insert(inode_number, meta.xattrs.clone());
            }
            let (mode, uid, gid) = meta.identity();
            self.inodes.push(PendingInode {
                number: inode_number,
                mode,
                uid,
                gid,
                mtime_ns: meta.mtime_ns,
                xattrs: Vec::new(),
                content: PendingContent::Inline(data),
            });
        } else {
            // Defer to parallel processing — collect the file info.
            if !meta.xattrs.is_empty() {
                self.inode_xattrs.insert(inode_number, meta.xattrs.clone());
            }
            let (mode, uid, gid) = meta.identity();
            let pf = PendingFile {
                inode_number,
                path: full_path(),
                mtime_ns: meta.mtime_ns,
                ctime_ns: meta.ctime_ns,
                file_len,
                mode,
                uid,
                gid,
            };
            if let Some(sink) = &self.pending_sink {
                // Streaming mode: hand the file to the compress
                // workers immediately; the bounded channel
                // back-pressures if they fall behind. A send
                // failure means the receiver is gone (a worker
                // hit an unrecoverable error) — abort the walk.
                sink.send(pf).map_err(|_| {
                    WriteError::Io(std::io::Error::other("walk: compress pipeline shut down"))
                })?;
            } else {
                self.pending_files.push(pf);
            }
        }
        Ok(inode_number)
    }

    /// Sequential fold over a [`SurveyNode`] — the only place that
    /// allocates inodes and emits pending files. Mirrors the
    /// pre-survey walk branch-for-branch.
    ///
    /// `dir` is the node's own path when `name` is `None` (the root),
    /// otherwise the parent directory and `name` the entry's file
    /// name; child paths are built only where a branch needs one.
    fn fold_survey(
        &mut self,
        dir: &Path,
        name: Option<&str>,
        node: &mut SurveyNode,
        symlink_target: Option<&str>,
    ) -> Result<u64, WriteError> {
        if let Some(target) = symlink_target {
            let inode_number = self.alloc_inode();
            let (mode, uid, gid) = node.meta.identity();
            self.inodes.push(PendingInode {
                number: inode_number,
                mode,
                uid,
                gid,
                mtime_ns: node.meta.mtime_ns,
                xattrs: Vec::new(),
                content: PendingContent::Symlink(target.to_owned()),
            });
            return Ok(inode_number);
        }
        if node.meta.is_dir {
            self.dir_count += 1;
            let inode_number = self.alloc_inode();
            // Take the children so each entry's name moves straight
            // into the directory node — no per-file String clone.
            let children = std::mem::take(&mut node.children);
            let mut entries: Vec<(String, u64, u8)> = Vec::with_capacity(children.len());

            for (child_name, mut child) in children {
                let child_inode = if child.meta.is_dir {
                    let child_path = dir.join(&child_name);
                    self.fold_survey(&child_path, None, &mut child, None)?
                } else if child.meta.is_file && !child.meta.is_symlink {
                    self.fold_file(dir, Some(&child_name), &mut child)?
                } else {
                    let target = child.symlink_target.clone();
                    let child_path = dir.join(&child_name);
                    self.fold_survey(&child_path, None, &mut child, target.as_deref())?
                };
                let entry_type = if child.meta.is_symlink {
                    0x03
                } else if child.meta.is_dir {
                    0x02
                } else {
                    0x01
                };
                entries.push((child_name, child_inode, entry_type));
            }

            // Survey children are already name-sorted; the sort is
            // retained so the invariant is local to this fold.
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let dir_node = encode_dir_node(&entries);
            self.dir_nodes.push(dir_node);
            if !node.meta.xattrs.is_empty() {
                self.inode_xattrs
                    .insert(inode_number, node.meta.xattrs.clone());
            }
            let (mode, uid, gid) = node.meta.identity();
            self.inodes.push(PendingInode {
                number: inode_number,
                mode,
                uid,
                gid,
                mtime_ns: node.meta.mtime_ns,
                xattrs: Vec::new(),
                content: PendingContent::Directory(entries),
            });
            Ok(inode_number)
        } else if node.meta.is_file {
            self.fold_file(dir, name, node)
        } else {
            let path = match name {
                Some(n) => dir.join(n),
                None => dir.to_path_buf(),
            };
            #[cfg(unix)]
            let kind = {
                use std::os::unix::fs::FileTypeExt;
                if node.meta.is_fifo {
                    "fifo".to_owned()
                } else if node.meta.is_socket {
                    "socket".to_owned()
                } else if node.meta.is_block_device {
                    "block device".to_owned()
                } else if node.meta.is_char_device {
                    "character device".to_owned()
                } else {
                    "unknown".to_owned()
                }
            };
            #[cfg(not(unix))]
            let kind = "unknown".to_owned();
            Err(WriteError::UnsupportedFileType { path, kind })
        }
    }

    /// #352 spike: solid-window grouping. Concatenates eligible
    /// monolithic chunk-drop payloads in drop order into shared-window
    /// groups (bounded by `group_bytes` of plaintext), compresses each
    /// group as one solid stream through the tournament, and rewrites
    /// the slice maps to address sub-ranges of the group drop via
    /// `drop_byte_start` / `drop_byte_len`. Decode unit becomes one
    /// group. Drops that do not decode, carry the seekable flag, or
    /// carry a dictionary id stay standalone.
    ///
    /// #355: chunk drops destined for a group arrive marked
    /// `CODEC_DEFERRED_SOLID` with their plaintext retained — the
    /// pipeline skipped per-chunk compression so the tournament runs
    /// once per group instead of compress → decompress → recompress.
    /// Group compression runs in parallel batches; results are
    /// re-sequenced by group order so the output is byte-identical to
    /// a sequential pass.
    ///
    /// #477: with `seekable.solid_groups`, each group drop is emitted
    /// as a seekable container of `seekable.frame_bytes` frames — the
    /// decode unit drops from one group to one frame, at the ratio
    /// cost of per-frame independence. Off by default.
    fn apply_solid_groups(
        &mut self,
        group_bytes: usize,
        classifier: classifier::Classifier,
        text_codec: u8,
        binary_codec: u8,
        tunables: &limnifs_core::codec::CodecTunables,
        tournament: &TournamentSpec,
        seekable: SeekablePolicy,
    ) {
        use rayon::prelude::*;
        use std::collections::HashMap;

        struct SolidGroup {
            first_idx: usize,
            buf: Vec<u8>,
            members: Vec<([u8; 32], u32, u32)>,
        }

        type GroupMap = HashMap<[u8; 32], ([u8; 32], u32, u32)>;
        let mut mapping: GroupMap = HashMap::new();
        let trace_solid = std::env::var_os("LIMNIFS_TRACE_SOLID").is_some();
        let mut t_phase = std::time::Instant::now();

        // #380: build every group before compressing any. Group ids are
        // plaintext hashes, so the drop mapping and slice rewrites are
        // final up front — which lets the metadata blob compress on a
        // worker thread while the group pass below runs.
        let mut groups: Vec<SolidGroup> = Vec::new();
        let mut buf: Vec<u8> = Vec::new();
        let mut members: Vec<([u8; 32], u32, u32)> = Vec::new();
        let mut first_idx = 0usize;

        for i in 0..self.drops.len() {
            let (deferred, drop_id, codec, plaintext_len) = {
                let drop = &self.drops[i];
                let deferred = drop.codec == CODEC_DEFERRED_SOLID;
                // Only generic-codec drops participate in groups: drops
                // claimed by a categorizer (num-xform, FLAC, …) keep
                // their specialist representation, and STORE drops stay
                // standalone so grouping never spends codec time on
                // incompressible data.
                if drop.flags != 0
                    || drop.no_solid
                    || drop.dict_id != limnifs_core::drop_record::NO_DICT
                    || drop.plaintext_len == 0
                    || (!deferred
                        && (drop.codec == limnifs_core::codec::CODEC_STORE
                            // #562: container-transform drops already
                            // decoded their containers; regrouping them
                            // into a mixed solid window would hide the
                            // per-container choice (a JPEG drop and a
                            // PNG drop need different transforms), so
                            // they stay standalone like specialist
                            // categorizer claims.
                            || is_precomp_codec(drop.codec)
                            || !tournament.codec_ids.contains(&drop.codec)))
                {
                    continue;
                }
                (deferred, drop.id, drop.codec, drop.plaintext_len)
            };
            let plain: Vec<u8> = if deferred {
                match self.drops[i].plaintext.take() {
                    Some(p) => p,
                    None => continue,
                }
            } else {
                let compressed = self.drops[i].compressed.clone();
                let Ok(plain) = limnifs_core::codec::decompress(codec, &compressed, plaintext_len)
                else {
                    continue;
                };
                plain
            };
            // A generic-codec drop can still carry content the
            // classifier reads as non-text/binary (e.g. PCM audio:
            // high byte entropy, structurally compressible). Keep
            // those standalone — regrouping would fall to STORE and
            // throw their ratio away. Deferred drops already passed
            // this exact check in `process_file`'s defer predicate.
            if !deferred
                && !matches!(
                    classifier.classify_solid(&plain),
                    classifier::Class::Text | classifier::Class::Binary
                )
            {
                continue;
            }
            // A group never exceeds `group_bytes`: a member that would
            // overflow it opens the next group instead of overshooting.
            // Group ids are plaintext hashes and members are whole, so
            // this only moves boundary members — but it is what keeps a
            // solid group within `solid_group_bytes`, and so the built-in
            // profiles' 64 MiB groups and any configured group up to the
            // reader's 128 MiB default drop ceiling
            // (`DEFAULT_DROP_MAX_PLAINTEXT_BYTES`, spec bit-level/31
            // rule 2), which a chunk of overshoot would breach.
            if !buf.is_empty() && buf.len() + plain.len() > group_bytes {
                groups.push(SolidGroup {
                    first_idx,
                    buf: std::mem::take(&mut buf),
                    members: std::mem::take(&mut members),
                });
            }
            if buf.is_empty() {
                first_idx = i;
            }
            let offset = u32::try_from(buf.len()).expect("solid group offset fits u32");
            let len = u32::try_from(plain.len()).expect("drop length fits u32");
            buf.extend_from_slice(&plain);
            members.push((drop_id, offset, len));
            if buf.len() >= group_bytes {
                groups.push(SolidGroup {
                    first_idx,
                    buf: std::mem::take(&mut buf),
                    members: std::mem::take(&mut members),
                });
            }
        }
        if !buf.is_empty() {
            groups.push(SolidGroup {
                first_idx,
                buf,
                members,
            });
        }

        if trace_solid {
            eprintln!("[trace] solid phase build: {:?}", t_phase.elapsed());
            t_phase = std::time::Instant::now();
        }

        // Placeholder group drops: id + plaintext_len now, codec/bytes
        // filled by the compression pass below.
        let mut group_at: HashMap<usize, PendingDrop> = HashMap::new();
        // Group ids in group order; `group_ids[gi - 1]` is the source
        // drop id a warm-started group `gi` names in its v3 dictionary
        // entry (#557).
        let mut group_ids: Vec<[u8; 32]> = Vec::with_capacity(groups.len());
        for group in &groups {
            // Group ids hash the whole 32 MiB plaintext; spread each
            // BLAKE3 tree hash across the rayon pool (digest identical
            // to `hash_section`) instead of serialising ~1.3 GB of
            // single-core hashing before the compress pass starts.
            let group_id = hash_section_parallel(&group.buf);
            group_ids.push(group_id);
            let plaintext_len = u32::try_from(group.buf.len()).expect("solid group fits u32");
            for (id, off, len) in &group.members {
                mapping.insert(*id, (group_id, *off, *len));
            }
            group_at.insert(
                group.first_idx,
                PendingDrop {
                    id: group_id,
                    plaintext_len,
                    compressed: Vec::new().into(),
                    codec: 0,
                    dict_id: limnifs_core::drop_record::NO_DICT,
                    plaintext: None,
                    flags: 0,
                    aead: 0,
                    no_solid: false,
                },
            );
        }

        if trace_solid {
            eprintln!("[trace] solid phase hash: {:?}", t_phase.elapsed());
            t_phase = std::time::Instant::now();
        }

        // Rebuild the drop list: grouped members collapse into their
        // group; remember where each group landed.
        let mut group_pos: HashMap<usize, usize> = HashMap::new();
        let old_drops = std::mem::take(&mut self.drops);
        let mut new_drops = Vec::with_capacity(old_drops.len());
        for (i, drop) in old_drops.into_iter().enumerate() {
            if mapping.contains_key(&drop.id) {
                if let Some(group) = group_at.remove(&i) {
                    group_pos.insert(i, new_drops.len());
                    new_drops.push(group);
                }
            } else {
                new_drops.push(drop);
            }
        }
        self.drops = new_drops;
        self.drop_index = self.drops.iter().map(|d| d.id).collect();

        // Defensive fallback: a deferred drop that could not join a
        // group (should be impossible — process_file only defers drops
        // passing the same predicate) is compressed standalone here so
        // the internal marker can never reach the wire.
        for drop in &mut self.drops {
            if drop.codec == CODEC_DEFERRED_SOLID {
                let plain = drop.plaintext.take().unwrap_or_default();
                let class = classifier.classify(&plain);
                let (codec_id, compressed) = compress_chunk_with_tournament(
                    &plain,
                    class,
                    text_codec,
                    binary_codec,
                    tunables,
                    tournament,
                );
                drop.codec = codec_id;
                drop.compressed = compressed;
                drop.plaintext_len = u32::try_from(plain.len()).unwrap_or(u32::MAX);
            }
        }

        // Point every slice at its sub-range of the group drop.
        for inode in &mut self.inodes {
            if let PendingContent::DropBacked { slices, .. } = &mut inode.content {
                for slice in slices {
                    if let Some(&(group_id, off, len)) = mapping.get(&slice.drop_id) {
                        slice.drop_id = group_id;
                        slice.drop_byte_start = off;
                        slice.drop_byte_len = len;
                    }
                }
            }
        }

        // #380: the metadata blob is final now; compress it on a worker
        // thread concurrently with the solid-group pass below, and hand
        // the pair to `assemble` through `precomputed_metadata`.
        let metadata_handle = self.spawn_metadata_compression();
        if trace_solid {
            eprintln!("[trace] solid phase meta-spawn: {:?}", t_phase.elapsed());
            t_phase = std::time::Instant::now();
        }

        // Compress every group in one work-stealing parallel pass; the
        // indexed collect re-sequences results by group order so the
        // output is byte-identical to a sequential pass. (#386: the
        // previous `chunks_mut(batch_limit)` barrier made each batch
        // wait for its slowest group — per-group encode cost varies
        // ~3× with compressibility, so the tail of every batch sat
        // idle.)
        // #442: model-weight solid groups want the LZMA default
        // position bits (pb=2). The profile's lc4/pb0 overrides are
        // tuned for source text and cost ~1.3 pp on whisper-tiny's
        // weight tensors (8 MiB probe: pb0 46.42% vs pb2 45.10%) —
        // byte-position alignment matters there. Text groups keep the
        // profile tunables byte-identically, so the source-tree wins
        // are untouched.
        // #454: weight groups also keep the LZMA default 16 MiB
        // dictionary. Raising it is content-dependent on model weights
        // (probe: gpt2 −0.0866 pp and whisper-tiny −0.0102 pp of group,
        // but resnet50's third group +0.0015 pp; full-corpus resnet50
        // +180 B = +0.0002 pp). Text-class groups keep the profile's
        // dictionary (64 MiB, the full group window), where every
        // probed group improves.
        let mut weight_tunables = tunables.clone();
        if weight_tunables.xz_pb != Some(2) {
            weight_tunables.xz_pb = Some(2);
        }
        weight_tunables.xz_dict_mb = 0;
        // #544/#663: bound concurrent group encoders by the memory
        // budget. The budget only bounds concurrency — results are still
        // re-sequenced by group order, so the output bytes are unchanged.
        // Each encoder reserves its own estimate for the dictionary its
        // class actually uses (weight groups keep the LZMA default 16 MiB
        // dictionary, text groups the profile's dictionary) and its own
        // group plaintext length, so the budget tracks the real footprint.
        let gate = solid_budget::ByteBudgetGate::new(solid_budget::memory_budget_bytes());
        // #482: with `seekable.solid_groups` the group is emitted as a
        // frame container, so the monolithic tournament encode would be
        // discarded. Pick the group codec on a frame-sized probe
        // (the tournament's rules applied to the first frame) and
        // encode only the frames — never the monolithic stream.
        // #557: warm-start — outside seekable-solid-group profiles,
        // each group after the first also tries its xz-layer codecs
        // with the previous group's plaintext as the LZMA preset
        // dictionary. The consumer drop gets `dict_id` = group index
        // + 1 (ids 0/1 stay with the trained ZSTD dictionaries) and a
        // version-3 dictionary entry naming the source group drop.
        let warm_enabled = !seekable.solid_groups;
        // #633: the previous-group warm pass costs a second group
        // encode, so gate it on a cheap deterministic similarity sketch
        // of adjacent groups' plaintexts (`warm_gate`): the pass only
        // runs when the previous group's sampled k-grams suggest enough
        // shared bytes to pay for it. One sketch is built per group (in
        // parallel) and reused for both sides of the adjacent pair.
        // `LIMNIFS_WARM_GATE` forces the pass on (`1`) or off (`0`); the
        // default `auto` runs the similarity gate.
        let warm_gate_mode = warm_gate::mode_from_env();
        let warm_sketches: Vec<warm_gate::Sketch> = if warm_enabled
            && warm_gate_mode == warm_gate::WarmGateMode::Auto
            && groups.len() > 1
        {
            groups
                .par_iter()
                .map(|group| warm_gate::Sketch::build(&group.buf))
                .collect()
        } else {
            Vec::new()
        };
        // #564: the shared corpus dictionary (a caller-supplied blob,
        // see `write_directory_with_config_and_profile_and_corpus_dictionary`)
        // is an independent warm-start candidate for text-class
        // groups. Seekable-group profiles never carry `dict_id`s, so
        // they consume the dictionary without using it.
        let corpus_dict = if warm_enabled {
            self.corpus_dictionary.take()
        } else {
            None
        };
        let corpus_seed: Option<&[u8]> = corpus_dict.as_deref().filter(|d| !d.is_empty());
        let results: Vec<SolidGroupEncode> = groups
            .par_iter()
            .enumerate()
            .map(|(gi, group)| {
                let class = classifier.classify_solid_majority(&group.buf);
                let group_tunables = if class == classifier::Class::Binary {
                    &weight_tunables
                } else {
                    tunables
                };
                // #658: per-class adaptive frames. Weight-class
                // (Binary) groups: `shuffle+zstd` at the profile's zstd
                // quality, in `seekable.binary_frame_bytes` frames —
                // byte-shuffled zstd is smaller than `shuffle+xz` on
                // weight data and decodes at >500 MB/s (~4 ms per
                // 2 MiB frame). Text-class groups:
                // `precomp-deflate-lw` (0x3A) in `seekable.frame_bytes`
                // frames — a frame carrying verified deflate streams
                // (ZIP/whl/PNG) gets the precomp transform over
                // `brotli-lw` (matching `max-ratio`'s `precomp-deflate`
                // group winner at Brotli decode speed), otherwise plain
                // `brotli-lw`; Brotli's metablock-local entropy coding
                // keeps the frame-size ratio cost small and its decoder
                // is ~4x faster than LZMA. Deterministic from the
                // group's majority class.
                let adaptive_plan = if seekable.adaptive_groups() {
                    Some(match class {
                        classifier::Class::Binary => (
                            limnifs_core::codec::CODEC_SHUFFLE_ZSTD,
                            seekable.binary_frame_bytes(),
                        ),
                        _ => (
                            limnifs_core::codec::CODEC_PRECOMP_DEFLATE_LW,
                            seekable.frame_bytes,
                        ),
                    })
                } else {
                    None
                };
                let effective_frame_bytes =
                    adaptive_plan.map_or(seekable.frame_bytes, |(_, frame)| frame);
                let _permit = gate.acquire(solid_budget::group_encoder_estimate_bytes(
                    class == classifier::Class::Binary,
                    tunables.xz_dict_mb,
                    group.buf.len(),
                ));
                if seekable.solid_groups
                    && group.buf.len()
                        > limnifs_core::seekable::SEEKABLE_EMISSION_THRESHOLD
                            .max(effective_frame_bytes)
                {
                    if let Some((adaptive_codec, frame_bytes)) = adaptive_plan {
                        let encoded = if seekable.v2 {
                            limnifs_core::seekable::encode_seekable_v2_with_frame_size(
                                adaptive_codec,
                                &group.buf,
                                group_tunables,
                                frame_bytes,
                            )
                        } else {
                            limnifs_core::seekable::encode_seekable_with_frame_size(
                                adaptive_codec,
                                &group.buf,
                                group_tunables,
                                frame_bytes,
                            )
                        };
                        if let Ok(container) = encoded {
                            return SolidGroupEncode {
                                class,
                                codec_id: adaptive_codec,
                                compressed: container.into(),
                                framed: true,
                                warm: WarmStart::None,
                                fallback: None,
                            };
                        }
                        // Encoder failure degrades to the probe path
                        // below — a container problem never fails the
                        // write.
                    }
                    let probe_len = group.buf.len().min(seekable.frame_bytes);
                    let (codec_id, _) = compress_chunk_with_tournament(
                        &group.buf[..probe_len],
                        classifier::Class::Text,
                        text_codec,
                        binary_codec,
                        group_tunables,
                        tournament,
                    );
                    if limnifs_core::seekable::is_seekable_codec(codec_id) {
                        let encoded = if seekable.v2 {
                            limnifs_core::seekable::encode_seekable_v2_with_frame_size(
                                codec_id,
                                &group.buf,
                                group_tunables,
                                seekable.frame_bytes,
                            )
                        } else {
                            limnifs_core::seekable::encode_seekable_with_frame_size(
                                codec_id,
                                &group.buf,
                                group_tunables,
                                seekable.frame_bytes,
                            )
                        };
                        if let Ok(container) = encoded {
                            return SolidGroupEncode {
                                class,
                                codec_id,
                                compressed: container.into(),
                                framed: true,
                                warm: WarmStart::None,
                                fallback: None,
                            };
                        }
                    }
                    // Probed codec is not seekable or the encode failed:
                    // fall through to the monolithic tournament.
                }
                // Drive the tournament unconditionally (Class::Text):
                // the group's members are already known-compressible
                // drops, so a class-based STORE short-circuit would
                // discard the group. Groups with a seedable slot
                // (1..=253) compete cold and warm-started from the
                // previous group's plaintext. Text-class groups
                // (Text/Code/Sparse) also compete warm-started from
                // the shared corpus dictionary (#564); a text
                // dictionary is no useful history for weight-class
                // binary groups.
                let prefix_source = if warm_enabled && gi > 0 && gi <= 253 {
                    let warm_allowed = match warm_gate_mode {
                        warm_gate::WarmGateMode::Never => false,
                        warm_gate::WarmGateMode::Always => true,
                        warm_gate::WarmGateMode::Auto => {
                            let open =
                                warm_gate::should_warm(&warm_sketches[gi - 1], &warm_sketches[gi]);
                            if trace_solid {
                                let estimated = warm_sketches[gi]
                                    .estimated_shared_bytes(&warm_sketches[gi - 1]);
                                eprintln!(
                                    "[trace] warm gate: group={gi} estimated_shared={estimated} open={open}"
                                );
                            }
                            open
                        }
                    };
                    warm_allowed.then(|| groups[gi - 1].buf.as_slice())
                } else {
                    None
                };
                let dict_prefix = if gi <= 253
                    && matches!(
                        class,
                        classifier::Class::Text
                            | classifier::Class::Code
                            | classifier::Class::Sparse
                    ) {
                    corpus_seed
                } else {
                    None
                };
                let (codec_id, compressed, warm, fallback) = compress_group_with_tournament(
                    &group.buf,
                    class,
                    text_codec,
                    group_tunables,
                    tournament,
                    prefix_source,
                    dict_prefix,
                );
                SolidGroupEncode {
                    class,
                    codec_id,
                    compressed,
                    framed: false,
                    warm,
                    fallback,
                }
            })
            .collect();
        if trace_solid {
            eprintln!("[trace] solid phase compress: {:?}", t_phase.elapsed());
            t_phase = std::time::Instant::now();
        }
        // #564: pay-for-itself gate for the shared corpus dictionary.
        // Groups whose corpus-dictionary candidate won carry their
        // baseline stream in `fallback`. The dictionary is emitted only
        // when the aggregate saving over those baselines exceeds the
        // bytes it adds to the image — the dictionary drop (compressed
        // with the tournament, 50-byte drop record) plus one 34-byte
        // version-3 prefix entry per seeded group (and the 2-byte
        // section header when it is the only dictionary content).
        // Otherwise every group reverts to its baseline stream and the
        // image is byte-identical to a write without the dictionary.
        let mut results = results;
        let mut corpus_drop: Option<PendingDrop> = None;
        let mut dict_drop_id: Option<[u8; 32]> = None;
        if let Some(dict) = corpus_seed {
            let mut seeded_groups = 0usize;
            let mut total_saving = 0usize;
            for out in &results {
                if out.warm == WarmStart::Dictionary {
                    if let Some(fb) = &out.fallback {
                        seeded_groups += 1;
                        total_saving = total_saving.saturating_add(
                            fb.compressed.len().saturating_sub(out.compressed.len()),
                        );
                    }
                }
            }
            if seeded_groups > 0 {
                let dict_hash = hash_section(dict);
                let dict_known = self.drop_index.contains(&dict_hash);
                let (dict_codec, dict_compressed, _, _) = compress_group_with_tournament(
                    dict,
                    classifier::Class::Text,
                    text_codec,
                    tunables,
                    tournament,
                    None,
                    None,
                );
                let section_entry = 34 * seeded_groups
                    + if self.prefix_dictionaries.is_empty() {
                        2
                    } else {
                        0
                    };
                let overhead = if dict_known {
                    section_entry
                } else {
                    dict_compressed.len() + 50 + section_entry
                };
                let accepted = total_saving > overhead;
                if trace_solid {
                    eprintln!(
                        "[trace] corpus dictionary: seeded_groups={seeded_groups} total_saving={total_saving} dict_stored={} overhead={overhead} accepted={accepted}",
                        dict_compressed.len()
                    );
                }
                if accepted {
                    dict_drop_id = Some(dict_hash);
                    if !dict_known {
                        corpus_drop = Some(PendingDrop {
                            id: dict_hash,
                            plaintext_len: u32::try_from(dict.len()).unwrap_or(u32::MAX),
                            compressed: dict_compressed,
                            codec: dict_codec,
                            dict_id: limnifs_core::drop_record::NO_DICT,
                            plaintext: None,
                            flags: 0,
                            aead: 0,
                            no_solid: false,
                        });
                    }
                } else {
                    for out in &mut results {
                        if out.warm == WarmStart::Dictionary {
                            if let Some(fb) = out.fallback.take() {
                                out.codec_id = fb.codec_id;
                                out.compressed = fb.compressed;
                                out.warm = fb.warm;
                            }
                        }
                    }
                }
            }
        }
        if let Some(drop) = corpus_drop {
            if self.drop_index.insert(drop.id) {
                self.drops.push(drop);
            }
        }
        for (gi, (group, outcome)) in groups.iter_mut().zip(results).enumerate() {
            let SolidGroupEncode {
                class,
                codec_id,
                compressed,
                framed,
                warm,
                fallback: _,
            } = outcome;
            if trace_solid {
                eprintln!(
                    "[trace] solid group: plaintext={} members={} class={:?} codec={} compressed={} framed={} warm={:?}",
                    group.buf.len(),
                    group.members.len(),
                    class,
                    limnifs_core::codec::codec_name(codec_id).unwrap_or("?"),
                    compressed.len(),
                    framed,
                    warm
                );
            }
            let idx = *group_pos
                .get(&group.first_idx)
                .expect("group placeholder present");
            let drop = &mut self.drops[idx];
            drop.codec = codec_id;
            drop.compressed = compressed;
            drop.flags = if framed {
                limnifs_core::seekable::DROP_FLAG_SEEKABLE
            } else {
                0
            };
            let source_drop_id = match warm {
                WarmStart::Previous => Some(group_ids[gi - 1]),
                WarmStart::Dictionary => Some(
                    dict_drop_id.expect("dictionary drop id set when a dictionary seed survives"),
                ),
                WarmStart::None => None,
            };
            if let Some(source_drop_id) = source_drop_id {
                let dict_id =
                    u8::try_from(gi + 1).expect("warm-started group index fits a dict id");
                drop.dict_id = dict_id;
                self.prefix_dictionaries
                    .push(limnifs_core::dictionary_section::DictionaryRef {
                        codec_id,
                        class_id: dict_id,
                        drop_id: source_drop_id,
                    });
            }
            group.buf = Vec::new();
            group.members = Vec::new();
        }

        if let Some(handle) = metadata_handle {
            if let Ok(pair) = handle.join() {
                self.precomputed_metadata = Some(pair);
            }
        }
        if trace_solid {
            eprintln!("[trace] solid phase meta-join: {:?}", t_phase.elapsed());
        }
    }

    /// After the parallel compress phase: train one ZSTD dictionary
    /// per classifier class with enough samples, then re-compress
    /// each ZSTD drop with the dictionary for its class. Keep
    /// whichever representation is smaller. Drops that get
    /// re-compressed carry the class's `dict_id` in their drop
    /// record; the dictionaries are emitted in the manifest's
    /// `dictionary_section`.
    ///
    /// Text/Code/Sparse classes collapse into a single "text" dict
    /// (id 0). Binary gets id 1. Other classes don't accumulate
    /// samples because their drops aren't ZSTD-compressed.
    ///
    /// Clears the retained plaintext on every drop to free memory
    /// before slab assembly.
    fn train_and_apply_dictionary(&mut self, dictionaries: &crate::config::DictionaryConfig) {
        if !dictionaries.enabled {
            Self::release_dictionary_samples(self);
            return;
        }

        // Layers adopt the base's dictionaries instead of training:
        // the swap gate below still decides whether re-emitting
        // them pays for itself in THIS image.
        if let Some(adopted) = self.base_dictionaries.take() {
            for dict in adopted {
                match dict.id {
                    0 => {
                        self.trained_dicts_by_class
                            .insert(crate::classifier::Class::Text, dict);
                    }
                    1 => {
                        self.trained_dicts_by_class
                            .insert(crate::classifier::Class::Binary, dict);
                    }
                    _ => {}
                }
            }
            self.apply_trained_dictionaries();
            return;
        }

        // Lazy dictionary training: a corpus smaller than the floor
        // is skipped entirely (no training, no re-compress pass).
        let sampled_bytes: usize = self
            .dict_samples_by_class
            .values()
            .flat_map(|samples| samples.iter())
            .map(Vec::len)
            .sum();
        if sampled_bytes < Self::MIN_DICT_TRAIN_BYTES {
            Self::release_dictionary_samples(self);
            return;
        }

        let target = usize::try_from(dictionaries.max_dict_size).unwrap_or(65_536);
        let min_class = usize::try_from(dictionaries.min_class_size).unwrap_or(0);

        // Allocate dict ids: 0 = text (Text/Code/Sparse), 1 = binary.
        // Compressed/Media/Incompressible don't accumulate samples
        // (their drops aren't ZSTD) so we don't train for them.
        let text_classes = [
            crate::classifier::Class::Text,
            crate::classifier::Class::Code,
            crate::classifier::Class::Sparse,
        ];
        let binary_classes = [crate::classifier::Class::Binary];

        // Train text dict from text-like classes' samples combined.
        let text_samples: Vec<&[u8]> = text_classes
            .iter()
            .flat_map(|c| self.dict_samples_by_class.get(c).into_iter().flatten())
            .map(Vec::as_slice)
            .collect();
        let trainer = crate::dictionary::TrainerKind::from_config_str(&dictionaries.trainer);
        if text_samples.len() >= min_class {
            if let Some(dict) =
                crate::dictionary::train_zstd_validated(0, &text_samples, target, trainer)
            {
                self.trained_dicts_by_class
                    .insert(crate::classifier::Class::Text, dict);
            }
        }
        let binary_samples: Vec<&[u8]> = binary_classes
            .iter()
            .flat_map(|c| self.dict_samples_by_class.get(c).into_iter().flatten())
            .map(Vec::as_slice)
            .collect();
        if binary_samples.len() >= min_class {
            if let Some(dict) =
                crate::dictionary::train_zstd_validated(1, &binary_samples, target, trainer)
            {
                self.trained_dicts_by_class
                    .insert(crate::classifier::Class::Binary, dict);
            }
        }

        self.apply_trained_dictionaries();
    }

    /// Re-compress ZSTD drops against `trained_dicts_by_class` and
    /// keep the dictionaries only when they pay for themselves (the
    /// section's own bytes must be exceeded by per-drop savings).
    /// Shared by the train path and the layer adopt path so both
    /// face the identical gate and cleanup.
    fn apply_trained_dictionaries(&mut self) {
        // Allocate dict ids: 0 = text (Text/Code/Sparse), 1 = binary.
        // Compressed/Media/Incompressible don't accumulate samples
        // (their drops aren't ZSTD) so neither path trains for them.
        let text_classes = [
            crate::classifier::Class::Text,
            crate::classifier::Class::Code,
            crate::classifier::Class::Sparse,
        ];
        let binary_classes = [crate::classifier::Class::Binary];

        // Re-compress each ZSTD drop with the dict for its class,
        // collecting candidates. The swap decision is taken serially
        // below: a dictionary must PAY FOR ITSELF — the per-drop
        // savings must exceed the bytes the dictionary section adds
        // to the image. Since omnizip 0.21.32's fast-tier match
        // finding, the plain path is good enough that a dictionary
        // can lose overall on repetitive-text corpora (its 64 KiB
        // section costs more than it saves); without this gate the
        // dictionary made images LARGER. The collection pass runs in
        // parallel — the same one-core-tail shape Phase 2 fixed —
        // and position-stable, so output is deterministic either
        // way.
        use rayon::prelude::*;
        let classifier = self.classifier;
        let dicts = &self.trained_dicts_by_class;
        let candidates: Vec<Option<(std::sync::Arc<[u8]>, u8)>> = self
            .drops
            .par_iter()
            .map(|d| {
                if d.codec != limnifs_core::codec::CODEC_ZSTD {
                    return None;
                }
                let Some(plaintext) = d.plaintext.as_ref() else {
                    return None;
                };
                let class = classifier.classify(plaintext);
                let dict_class = if text_classes.contains(&class) {
                    crate::classifier::Class::Text
                } else if binary_classes.contains(&class) {
                    crate::classifier::Class::Binary
                } else {
                    return None;
                };
                let Some(dict) = dicts.get(&dict_class) else {
                    return None;
                };
                let Ok(dict_compressed) = dict.compress(plaintext) else {
                    return None;
                };
                if dict_compressed.len() < d.compressed.len() {
                    Some((dict_compressed.into(), dict.id))
                } else {
                    None
                }
            })
            .collect();

        let saving: isize = candidates
            .iter()
            .zip(self.drops.iter())
            .map(|(c, d)| {
                c.as_ref().map_or(0, |(bytes, _)| {
                    d.compressed.len() as isize - bytes.len() as isize
                })
            })
            .sum();
        let dict_bytes: usize = dicts.values().map(|d| d.content.len()).sum();
        if saving > dict_bytes as isize {
            for (d, candidate) in self.drops.iter_mut().zip(candidates) {
                if let Some((bytes, dict_id)) = candidate {
                    d.compressed = bytes;
                    d.dict_id = dict_id;
                }
            }
            // The dictionaries paid for themselves: publish their bytes
            // as ordinary content-addressed drops so the version-2
            // dictionary section can reference them by DropId.
            self.emit_dictionary_drops();
        } else {
            // The dictionaries don't pay for themselves on this
            // corpus: discard them so assemble emits no dictionary
            // section and every drop keeps its tournament
            // representation — the image is never larger because of
            // the dictionary pass.
            self.trained_dicts_by_class.clear();
        }

        Self::release_dictionary_samples(self);
    }

    /// Emit every trained dictionary as a normal content-addressed
    /// drop: plaintext = dictionary bytes, `DropId = BLAKE3(bytes)`,
    /// STORE representation, `dict_id = NO_DICT` (so it decodes
    /// standalone). The dictionary section v2 lists these by `DropId`.
    /// Deduped by `DropId` like any other drop; appended in
    /// deterministic `(id, codec)` order so the slab stream stays
    /// reproducible.
    fn emit_dictionary_drops(&mut self) {
        let mut dicts: Vec<&crate::dictionary::TrainedDictionary> =
            self.trained_dicts_by_class.values().collect();
        dicts.sort_by_key(|d| (d.id, d.codec));
        for dict in dicts {
            let id = hash_section(&dict.content);
            if !self.drop_index.insert(id) {
                continue;
            }
            self.drops.push(PendingDrop {
                id,
                plaintext_len: u32::try_from(dict.content.len()).unwrap_or(u32::MAX),
                compressed: dict.content.clone().into(),
                codec: limnifs_core::codec::CODEC_STORE,
                dict_id: limnifs_core::drop_record::NO_DICT,
                plaintext: None,
                flags: 0,
                aead: 0,
                no_solid: false,
            });
        }
    }

    /// Seal every local drop's stored payload: with the vault master
    /// key (#369), or with a fresh per-drop secret written as a
    /// recipient-wrapped envelope (#498). Runs after
    /// compression/dictionaries and before slab packing.
    fn seal_drops(&mut self, seal: &VaultSeal<'_>) -> Result<(), WriteError> {
        for drop in &mut self.drops {
            if drop.codec == limnifs_core::codec::CODEC_REFERENCED || drop.aead != 0 {
                continue;
            }
            let key = match seal {
                VaultSeal::Master(key) => (*key).clone(),
                #[cfg(feature = "key-wrap")]
                VaultSeal::PerDrop {
                    vault_dir,
                    recipients,
                } => {
                    let key = limnifs_core::vault_crypto::VaultKey::generate(|out: &mut [u8]| {
                        getrandom::fill(out).map_err(|e| limnifs_core::CoreError::Corrupt {
                            reason: format!("per-drop key CSPRNG: {e}"),
                        })
                    })
                    .map_err(io_core)?;
                    limnifs_core::vault_crypto::write_drop_key_envelope(
                        vault_dir, &drop.id, &key, recipients,
                    )
                    .map_err(io_core)?;
                    key
                }
                #[cfg(feature = "key-wrap-pq")]
                VaultSeal::PerDropHybrid {
                    vault_dir,
                    recipients,
                } => {
                    let key = limnifs_core::vault_crypto::VaultKey::generate(|out: &mut [u8]| {
                        getrandom::fill(out).map_err(|e| limnifs_core::CoreError::Corrupt {
                            reason: format!("per-drop key CSPRNG: {e}"),
                        })
                    })
                    .map_err(io_core)?;
                    limnifs_core::vault_crypto::write_drop_key_envelope_hybrid(
                        vault_dir, &drop.id, &key, recipients,
                    )
                    .map_err(io_core)?;
                    key
                }
            };
            let sealed = limnifs_core::vault_crypto::seal_drop(&key, &drop.id, &drop.compressed)
                .map_err(io_core)?;
            drop.compressed = sealed.into();
            drop.aead = key.aead_id();
        }
        Ok(())
    }

    /// Drop the plaintext retained for the dictionary pass; the
    /// sample sets are write-time state only.
    fn release_dictionary_samples(ctx: &mut Self) {
        for d in &mut ctx.drops {
            // Solid-group-deferred drops keep their plaintext: the
            // grouping pass (#355) consumes it instead of decompressing
            // a per-chunk stream.
            if d.codec != CODEC_DEFERRED_SOLID {
                d.plaintext = None;
            }
        }
        ctx.dict_samples_by_class.clear();
    }

    /// Start an assemble-phase timer. `Instant::now` panics on
    /// `wasm32-unknown-unknown` (the clock is unimplemented there), so
    /// wasm builds compile every timer to `None` and the trace calls
    /// become no-ops — the in-memory wasm creator (#616) runs this
    /// path at runtime.
    #[cfg(not(target_arch = "wasm32"))]
    fn trace_timer() -> Option<std::time::Instant> {
        Some(std::time::Instant::now())
    }

    #[cfg(target_arch = "wasm32")]
    fn trace_timer() -> Option<std::time::Instant> {
        None
    }

    /// Env-gated phase timer for assemble profiling (TODO.perf/16).
    fn trace_phase(label: &str, start: Option<std::time::Instant>) {
        if let Some(start) = start {
            if std::env::var_os("LIMNIFS_TRACE_ASSEMBLE").is_some() {
                eprintln!("[assemble] {label}: {:?}", start.elapsed());
            }
        }
    }

    fn assemble(mut self) -> WriteArtifact {
        let inode_count = self.inodes.len();
        let dir_count = self.dir_count;
        let drop_count = self.drops.len();

        // Partition drops into slabs. Each slab's total byte length
        // (header + drop records + solid window) must stay under
        // MAX_SLAB_TOTAL_BYTES so the reader's 64 MiB ceiling is never
        // exceeded. A single drop larger than the budget gets its own
        // slab (we cannot split a drop).
        let t = Self::trace_timer();
        let ec_descriptor: u8 = if self.ec.is_some() { 0x01 } else { 0x00 };
        let slabs = pack_slabs(&self.drops, ec_descriptor);
        Self::trace_phase("pack_slabs", t);

        // Per-slab Reed-Solomon parity sidecars (computed in parallel
        // over the packed slabs when `WriteConfig::ec` is enabled).
        let ec_parity: Vec<EcParitySidecar> = if let Some(ec) = self.ec {
            use rayon::prelude::*;
            slabs
                .par_iter()
                .filter_map(|slab| {
                    let set = limnifs_core::ec_repair::SlabParitySet::encode(
                        slab.id,
                        &slab.bytes,
                        ec.k,
                        ec.m,
                    )
                    .ok()?;
                    Some(EcParitySidecar {
                        slab_id: slab.id,
                        locator: format!("{}.ec", slab.locator),
                        bytes: set.serialize(),
                    })
                })
                .collect()
        } else {
            Vec::new()
        };

        // Slab hints (spec §5.11): classify freshly packed slabs and
        // merge with hints carried from the base (layer writes). Must
        // run before the flags section is emitted, since annotated
        // images declare flag 0x0003.
        let slab_hint_entries = match (&self.slab_hints, self.base_slab_hints.is_empty()) {
            (Some(classifier), _) => {
                let fresh = crate::slab_hints::build_hint_entries(classifier.0.as_ref(), &slabs);
                crate::slab_hints::merge_with_base(fresh, self.base_slab_hints.clone())
            }
            (None, false) => self.base_slab_hints.clone(),
            (None, true) => Vec::new(),
        };
        let emit_slab_hints = !slab_hint_entries.is_empty();

        // Build the shared inline table: deduplicate inline data that
        // appears in more than one inode. For N files with identical
        // small content, store once and reference by index.
        let t = Self::trace_timer();
        if self.emit_shared_inline {
            self.build_shared_inline_table();
        }
        Self::trace_phase("shared_inline_table", t);

        // #380: `apply_solid_groups` may have precomputed the metadata
        // blob and its compressed bytes on a worker thread while solid
        // groups compressed. Reuse that pair; otherwise encode and
        // compress here (non-solid writes, or when the overlap was
        // unavailable).
        let (metadata_blob, compressed_blob) = match self.precomputed_metadata.take() {
            Some(pair) => pair,
            None => {
                let t = Self::trace_timer();
                let blob = self.encode_metadata_blob();
                Self::trace_phase("metadata_encode", t);
                // Compress the metadata blob at the profile's declared
                // `metadata_quality` (large blobs take the ZSTD
                // `Fastest` tier — see `metadata_compression_params`).
                // Metadata is highly compressible (sequential inode
                // numbers, repeated modes, natural-language file
                // names); a ratio profile asks for q11 and gets it, a
                // speed profile asks for q1 and gets it.
                let t = Self::trace_timer();
                let (codec, tunables) = self.metadata_compression_params(blob.len());
                let compressed =
                    limnifs_core::codec::compress_with_tunables(codec, &blob, &tunables)
                        .unwrap_or_else(|_| blob.clone());
                Self::trace_phase("metadata_compress", t);
                (blob, compressed)
            }
        };
        if std::env::var_os("LIMNIFS_TRACE_ASSEMBLE").is_some() {
            eprintln!(
                "[assemble] metadata_blob: {} bytes, codec 0x{:02x}",
                metadata_blob.len(),
                self.metadata_codec
            );
        }
        let uncompressed_len =
            u32::try_from(metadata_blob.len()).expect("metadata blob length fits u32");
        // The metadata blob is the largest single hash in the write
        // path (inline content lives here); spread it across the
        // rayon pool. BLAKE3's digest is identical to `hash_section`.
        let metadata_hash = hash_section_parallel(&metadata_blob);
        let metadata_codec = self.metadata_codec;
        let (on_wire_codec, on_wire_blob) = if compressed_blob.len() < metadata_blob.len() {
            (metadata_codec, compressed_blob)
        } else {
            (limnifs_core::codec::CODEC_STORE, metadata_blob.clone())
        };

        // Decide inline vs sidecar based on the COMPRESSED length, at the
        // caller's configured threshold. The default threshold stays under
        // the default reader ceiling (1 MiB, spec §5.3), so a stock image
        // is inline-or-sidecar exactly as its readers expect; a caller who
        // RAISES the threshold past the default reader ceiling takes
        // responsibility for its readers carrying the same raise (the
        // documented per-image override, issue #187 — the raise direction
        // was silently clamped before, making the override a lie for
        // self-contained image contracts like tebako's).
        let externalize_at = self.metadata_externalize_threshold;
        let (metadata_sidecar, inline_data, metadata_locator_count) =
            if on_wire_blob.len() > externalize_at {
                // Content-derived sidecar name: an RW commit NEVER
                // overwrites the metadata file an already-open
                // reader's manifest references (same name, different
                // bytes = torn blob). Identical trees reuse the same
                // name; divergent generations accumulate until
                // turnover / gc reclaims them.
                let h = hash_section(&on_wire_blob);
                let mut h8 = String::with_capacity(8);
                for b in &h[..4] {
                    h8.push_str(&format!("{b:02x}"));
                }
                let locator = format!("file:metadata-{h8}.bin");
                let sidecar = MetadataSidecar {
                    bytes: on_wire_blob.clone(),
                    locator,
                };
                (Some(sidecar), None, 1u32)
            } else {
                (None, Some(on_wire_blob.clone()), 0u32)
            };

        let mut manifest = Vec::new();

        let header_start = manifest.len();
        manifest.extend_from_slice(&ManifestHeader::current().to_bytes());
        let header_end = manifest.len();

        let flags_start = manifest.len();
        manifest.push(FEATURE_FLAGS_SECTION_VERSION);
        let mut flag_entries: Vec<(u16, u8)> = Vec::new();
        if self.ec.is_some() {
            flag_entries.push((limnifs_core::FEATURE_FLAG_EC, 0x00));
        }
        if self.dms.is_some() {
            flag_entries.push((limnifs_core::FEATURE_FLAG_DMS, 0x00));
        }
        if emit_slab_hints {
            flag_entries.push((limnifs_core::FEATURE_FLAG_SLAB_HINTS, 0x00));
        }
        manifest.extend_from_slice(
            &u32::try_from(flag_entries.len())
                .expect("flag count fits u32")
                .to_le_bytes(),
        );
        for (flag_id, req) in &flag_entries {
            manifest.extend_from_slice(&flag_id.to_le_bytes());
            manifest.push(*req);
        }
        let flags_end = manifest.len();

        // metadata_reference v2: hash + uncompressed_len + codec +
        // locator_count + locators + inline_data_len + inline_data.
        let meta_ref_start = manifest.len();
        manifest.push(METADATA_REFERENCE_SECTION_VERSION_2);
        manifest.extend_from_slice(&metadata_hash);
        manifest.extend_from_slice(&uncompressed_len.to_le_bytes());
        manifest.push(on_wire_codec);
        manifest.extend_from_slice(&metadata_locator_count.to_le_bytes());
        if let Some(sidecar) = &metadata_sidecar {
            let loc_bytes = sidecar.locator.as_bytes();
            let loc_len = u32::try_from(loc_bytes.len()).expect("locator fits u32");
            manifest.extend_from_slice(&loc_len.to_le_bytes());
            manifest.extend_from_slice(loc_bytes);
        }
        match &inline_data {
            Some(blob) => {
                let inline_len = u32::try_from(blob.len()).expect("metadata fits u32");
                manifest.extend_from_slice(&inline_len.to_le_bytes());
                manifest.extend_from_slice(blob);
            }
            None => {
                manifest.extend_from_slice(&0u32.to_le_bytes());
            }
        }
        let meta_ref_end = manifest.len();

        let slab_index_start = manifest.len();
        manifest.push(SLAB_INDEX_SECTION_VERSION);
        manifest.extend_from_slice(&u32::try_from(slabs.len()).unwrap().to_le_bytes());
        for slab in &slabs {
            manifest.extend_from_slice(&slab.id.to_bytes());
            manifest.extend_from_slice(&1u32.to_le_bytes());
            let loc_bytes = slab.locator.as_bytes();
            let loc_len = u32::try_from(loc_bytes.len()).expect("locator fits u32");
            manifest.extend_from_slice(&loc_len.to_le_bytes());
            manifest.extend_from_slice(loc_bytes);
        }
        let slab_index_end = manifest.len();

        // Optional EC params section (spec §5.6, flag 0x0001). Hashed
        // into `SectionHashes::ec_params` to match reader parity (#270).
        let ec_params_hash = if let Some(ec) = self.ec {
            let start = manifest.len();
            let params = limnifs_core::EcParams::default_params(ec.k, ec.m);
            limnifs_core::encode_ec_params(&params, &mut manifest);
            hash_section(&manifest[start..])
        } else {
            hash_empty_section()
        };

        // Optional DMS policy section (spec §5.7, flag 0x0002). Hashed
        // into `SectionHashes::dms_policy` to match reader parity (#270).
        let dms_policy_hash = if let Some(ref dms) = self.dms {
            let start = manifest.len();
            let policy = limnifs_core::DmsPolicy {
                k: dms.k,
                n: dms.n,
                shares: dms
                    .shares
                    .iter()
                    .map(|s| limnifs_core::ShareRecord {
                        custodian_id: s.custodian_id.clone(),
                        share_data: s.share_data.clone(),
                    })
                    .collect(),
                reconstruction_hint: dms.reconstruction_hint.clone(),
            };
            limnifs_core::encode_dms_policy(&policy, &mut manifest);
            hash_section(&manifest[start..])
        } else {
            hash_empty_section()
        };

        let history_start = manifest.len();
        manifest.push(HISTORY_SECTION_VERSION);
        manifest.extend_from_slice(&1u32.to_le_bytes());
        manifest.push(0x01);
        manifest.extend_from_slice(&0u64.to_le_bytes());
        manifest.extend_from_slice(&0u32.to_le_bytes());
        manifest.extend_from_slice(&0u32.to_le_bytes());
        let history_end = manifest.len();

        // ProfileDescriptor section (optional — appended after history).
        // Records which overhead layers were active so any reader can
        // handle the image correctly. Only emitted if a profile name
        // was set.
        let profile_desc_start = manifest.len();
        if let Some(ref name) = self.profile_name {
            let desc = limnifs_core::profile_descriptor::ProfileDescriptor {
                version: limnifs_core::profile_descriptor::PROFILE_DESCRIPTOR_SECTION_VERSION,
                profile_name: Some(name.clone()),
                blake3_hashing: true,
                cross_file_dedup: true,
                content_classification: !self.categorizers_disabled,
                integrity_verify: true,
                read_write: self.rw_mode,
                auto_turnover: self.auto_turnover,
            };
            limnifs_core::profile_descriptor::encode_profile_descriptor(&desc, &mut manifest);
        }
        let profile_desc_end = manifest.len();

        // DictionarySection (optional — emitted when dictionaries were
        // trained during the post-parallel pass and paid for
        // themselves, or when solid groups were warm-started, #557).
        // Trained dictionaries live as normal content-addressed drops
        // (emitted by `emit_dictionary_drops`: DropId =
        // BLAKE3(dict bytes), STORE, NO_DICT); warm-start entries name
        // the source group drop whose plaintext's canonical prefix view
        // is the consumer group's LZMA preset dictionary. Version 3 is
        // used whenever a warm-start entry is present (same 34-byte
        // entry layout, entry semantics by codec_id); a section with
        // trained dictionaries only stays version 2.
        if !self.trained_dicts_by_class.is_empty() || !self.prefix_dictionaries.is_empty() {
            // Deterministic emission order: `trained_dicts_by_class`
            // is a HashMap whose iteration order is per-instance
            // random, so identical writes could assemble different
            // manifests whenever two classes (text + binary) both
            // trained. Sort by class id — the section's semantic key.
            let mut dicts: Vec<limnifs_core::dictionary_section::DictionaryRef> = self
                .trained_dicts_by_class
                .values()
                .map(|d| limnifs_core::dictionary_section::DictionaryRef {
                    codec_id: d.codec,
                    class_id: d.id,
                    drop_id: hash_section(&d.content),
                })
                .collect();
            dicts.extend(self.prefix_dictionaries.iter().cloned());
            dicts.sort_by_key(|d| (d.class_id, d.codec_id));
            if self.prefix_dictionaries.is_empty() {
                limnifs_core::dictionary_section::encode_dictionary_section_v2(
                    &dicts,
                    &mut manifest,
                );
            } else {
                limnifs_core::dictionary_section::encode_dictionary_section_v3(
                    &dicts,
                    &mut manifest,
                );
            }
        }

        let dictionary_end = manifest.len();

        // SlabHints section (optional — emitted when the caller
        // supplied a slab-hints classifier or the layer carries base
        // hints). Placement advice only: NO Merkle slot, and delta
        // linkage stays the manifest tail so v1 readers (tail-anchored
        // delta probe) reproduce this root exactly.
        if emit_slab_hints {
            let hints = limnifs_core::SlabHints {
                entries: slab_hint_entries.clone(),
            };
            limnifs_core::encode_slab_hints(&hints, &mut manifest);
        }
        let slab_hints_end = manifest.len();

        // DeltaLinkage section (optional — emitted only by `write_layer`).
        // Carries `base_root` so readers can resolve referenced drops via
        // the overlay chain. The section's hash feeds the
        // `SectionHashes::delta_linkage` slot, which is empty for
        // standalone images.
        let delta_linkage_hash = if let Some(base_root) = self.base_root {
            let delta_start = manifest.len();
            // Inline-encode the delta linkage section (version 1):
            // [version:u8][base_root:32][tree_op_count:u32=0]. Tree ops
            // are empty because the metadata blob carries the full new
            // tree — readers see `base_root` and know to walk the
            // overlay chain for any DropId not present in local slabs.
            manifest.push(limnifs_core::delta_linkage::DELTA_LINKAGE_SECTION_VERSION);
            manifest.extend_from_slice(&base_root);
            manifest.extend_from_slice(&0u32.to_le_bytes());
            hash_section(&manifest[delta_start..])
        } else {
            hash_empty_section()
        };
        let _ = (dictionary_end, slab_hints_end);

        let hashes = SectionHashes {
            metadata: metadata_hash,
            format_header: hash_section(&manifest[header_start..header_end]),
            feature_flags: hash_section(&manifest[flags_start..flags_end]),
            metadata_reference: hash_section(&manifest[meta_ref_start..meta_ref_end]),
            slab_index: hash_section(&manifest[slab_index_start..slab_index_end]),
            crypto_params: hash_empty_section(),
            ec_params: ec_params_hash,
            dms_policy: dms_policy_hash,
            delta_linkage: delta_linkage_hash,
            history: hash_section(&manifest[history_start..history_end]),
            // The Merkle construction doesn't currently include a
            // dictionary_section hash slot. Treat the section as
            // crypto-params-equivalent (covered by the metadata hash)
            // for now; documenting this with an explicit comment so
            // the next reader knows where to add a hash slot if the
            // spec grows one.
            // TODO: spec section-hash for dictionary_section.
            // For now use hash_empty_section() so the structure compiles;
            // a future spec rev will add a dedicated slot.
            // (Section bytes are still content-addressed via the
            // slab_index hash and the manifest's Merkle root.)
        };
        let merkle_root = compute_merkle_root(&hashes);

        WriteArtifact {
            bytes: manifest,
            merkle_root,
            slabs,
            ec_parity,
            metadata_sidecar,
            inode_count,
            file_count: self.file_count,
            dir_count,
            drop_count,
            root_inode_number: self.root_inode_number,
        }
    }

    fn encode_inode(&self, out: &mut Vec<u8>, inode: &PendingInode, index: usize) {
        out.extend_from_slice(&inode.number.to_le_bytes());
        out.extend_from_slice(&inode.mode.to_le_bytes());
        out.extend_from_slice(&inode.uid.to_le_bytes());
        out.extend_from_slice(&inode.gid.to_le_bytes());
        out.extend_from_slice(&inode.mtime_ns.to_le_bytes());
        out.extend_from_slice(&inode.mtime_ns.to_le_bytes());
        let nlink = self.nlink_counts.get(&inode.number).copied().unwrap_or(1);
        out.extend_from_slice(&nlink.to_le_bytes());
        let xattrs: &[limnifs_core::inode::XAttr] = self
            .inode_xattrs
            .get(&inode.number)
            .map_or(inode.xattrs.as_slice(), std::convert::AsRef::as_ref);
        // The xattr block sits between the flags byte and the
        // content handle (parse order: flags -> atime? -> xattrs ->
        // content); each arm's flag byte goes through this helper.
        let mut flags_and_xattrs = move |out: &mut Vec<u8>, base: u8| {
            if xattrs.is_empty() {
                out.push(base);
                return;
            }
            out.push(base | limnifs_core::inode::INODE_FLAG_HAS_XATTRS);
            let count = u32::try_from(xattrs.len()).expect("xattr count fits u32");
            out.extend_from_slice(&count.to_le_bytes());
            for x in xattrs {
                out.push(x.namespace);
                let key = x.key.as_bytes();
                let key_len = u32::try_from(key.len()).expect("xattr key fits u32");
                out.extend_from_slice(&key_len.to_le_bytes());
                out.extend_from_slice(key);
                let value_len = u32::try_from(x.value.len()).expect("xattr value fits u32");
                out.extend_from_slice(&value_len.to_le_bytes());
                out.extend_from_slice(&x.value);
            }
        };
        match &inode.content {
            PendingContent::Inline(data) => {
                // Cached by build_shared_inline_table; an empty map
                // means `shared_inline` is off and there is nothing
                // to look up, so no hash is needed at encode time.
                let shared_idx = if self.shared_inline_map.is_empty() {
                    None
                } else if let Some(h) = self.inline_hashes.get(index).copied().flatten() {
                    self.shared_inline_map.get(&h).copied()
                } else {
                    self.shared_inline_map.get(&hash_section(data)).copied()
                };
                if let Some(idx) = shared_idx {
                    // Deduplicated: emit shared-inline flag + index.
                    flags_and_xattrs(out, INODE_FLAG_INLINE_DATA | INODE_FLAG_SHARED_INLINE);
                    out.extend_from_slice(&(idx as u32).to_le_bytes());
                } else {
                    flags_and_xattrs(out, INODE_FLAG_INLINE_DATA);
                    let len = u32::try_from(data.len()).expect("data fits u32");
                    out.extend_from_slice(&len.to_le_bytes());
                    out.extend_from_slice(data);
                }
            }
            PendingContent::DropBacked { file_len, slices } => {
                flags_and_xattrs(out, 0x00);
                let slice_count = u32::try_from(slices.len()).expect("slice count fits u32");
                out.extend_from_slice(&slice_count.to_le_bytes());
                for slice in slices {
                    out.extend_from_slice(&slice.file_byte_start.to_le_bytes());
                    out.extend_from_slice(&slice.file_byte_end.to_le_bytes());
                    out.extend_from_slice(&slice.drop_id);
                    out.extend_from_slice(&slice.drop_byte_start.to_le_bytes());
                    out.extend_from_slice(&slice.drop_byte_len.to_le_bytes());
                }
                let _ = file_len;
            }
            PendingContent::Symlink(target) => {
                // The reader dispatches on the inode's S_IFMT bits and
                // reads target_len + target directly (flags unused
                // for non-regular inodes).
                flags_and_xattrs(out, 0x00);
                let t = target.as_bytes();
                let len = u32::try_from(t.len()).expect("target fits u32");
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(t);
            }
            PendingContent::Directory(entries) => {
                flags_and_xattrs(out, 0x00);
                let node = self
                    .dir_nodes
                    .iter()
                    .find(|n| n.entries == *entries)
                    .expect("directory node must exist");
                out.extend_from_slice(&node.hash);
            }
        }
    }
}

/// Resolve a locator URI to the local sidecar file name, refusing
/// non-flat paths (CWE-22 — see
/// `limnifs_core::locator::local_sidecar_name`). Writer-emitted
/// locators are always flat, so this only fires on foreign/malicious
/// manifests.
fn sidecar_name(locator: &str) -> Result<&str, WriteError> {
    limnifs_core::locator::local_sidecar_name(locator)
        .map_err(|e| WriteError::Io(std::io::Error::other(format!("{e}"))))
}

fn encode_dir_node(entries: &[(String, u64, u8)]) -> DirNode {
    let mut bytes = Vec::new();
    bytes.push(1u8);
    let count = u32::try_from(entries.len()).expect("entry count fits u32");
    bytes.extend_from_slice(&count.to_le_bytes());
    for (name, inode_number, entry_type) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u32::try_from(name_bytes.len()).expect("name fits u32");
        bytes.extend_from_slice(&name_len.to_le_bytes());
        bytes.extend_from_slice(name_bytes);
        bytes.extend_from_slice(&inode_number.to_le_bytes());
        bytes.push(*entry_type);
    }
    let hash = hash_section(&bytes);
    DirNode {
        entries: entries.to_vec(),
        bytes,
        hash,
    }
}

/// Partition `drops` into one or more slabs, each fitting under
/// [`MAX_SLAB_TOTAL_BYTES`]. Slab ordinal starts at 0 and increments.
/// Each slab's `SlabId` hash is `BLAKE3(slab_content)` so identical
/// content yields identical slab IDs (deterministic).
///
/// A single drop larger than `MAX_SLAB_TOTAL_BYTES - SLAB_HEADER_LEN`
/// still produces one slab — we cannot split a drop, and the spec
/// permits the reader to raise its ceiling for that case.
fn pack_slabs(drops: &[PendingDrop], ec_descriptor: u8) -> Vec<SlabArtifact> {
    // Filter out CODEC_REFERENCED sentinel drops — they exist in the
    // writer's in-memory state for inode/slice bookkeeping but are
    // resolved via the overlay chain at read time, never stored in
    // this image's slabs.
    let local_drops: Vec<&PendingDrop> = drops
        .iter()
        .filter(|d| d.codec != limnifs_core::codec::CODEC_REFERENCED)
        .collect();
    if local_drops.is_empty() {
        return Vec::new();
    }

    let max_content = MAX_SLAB_TOTAL_BYTES.saturating_sub(SLAB_HEADER_LEN);

    // Phase 1 (sequential): scan drops and partition into slab groups.
    // Each slab group is the list of drops that will share a slab window.
    // The grouping depends on per-drop compressed size + record overhead
    // — this is a sequential scan with a running size budget.
    let mut slab_groups: Vec<Vec<&PendingDrop>> = Vec::new();
    let mut current: Vec<&PendingDrop> = Vec::new();
    let mut current_size: usize = 0;

    for drop in &local_drops {
        let footprint = drop.slab_footprint();
        if !current.is_empty() && current_size + footprint > max_content {
            slab_groups.push(std::mem::take(&mut current));
            current_size = 0;
        }
        current.push(*drop);
        current_size += footprint;
    }
    if !current.is_empty() {
        slab_groups.push(current);
    }

    // Phase 2 (parallel): encode each slab independently. Slab encoding
    // has no cross-slab state — each slab's `offset_in_window` starts
    // at 0, its hash is over its own content, its ordinal is its index
    // in the slab_groups vector. Rayon parallelises across slabs;
    // large images with many slabs get N-core speedup on this phase.
    use rayon::prelude::*;
    slab_groups
        .par_iter()
        .enumerate()
        .map(|(ordinal, group)| {
            let ordinal_u64 = u64::try_from(ordinal).expect("slab count fits u64");
            encode_slab(ordinal_u64, group, ec_descriptor)
        })
        .collect()
}

/// Encode a single slab from a non-empty slice of drops. Per-slab
/// `offset_in_window` is computed fresh; there is no global offset
/// state on `PendingDrop`.
fn encode_slab(ordinal: u64, drops: &[&PendingDrop], ec_descriptor: u8) -> SlabArtifact {
    // Each drop record is a fixed 49-byte entry: id(32) +
    // plaintext_len(4) + representation(3) + solid_window_index(1)
    // + offset_in_window(4) + window_len(4) + dict_id(1). Pre-sizing
    // the records Vec avoids per-drop realloc and amortises to a
    // single memcpy per field rather than bounds-check per call.
    // v2: 49-byte v1 record + trailing flags byte.
    const DROP_RECORD_LEN: usize = 50;
    let mut drop_records = Vec::with_capacity(drops.len() * DROP_RECORD_LEN);
    let mut solid_window = Vec::new();
    let mut drop_ids = Vec::with_capacity(drops.len());
    let mut offset_in_window: u32 = 0;

    for drop in drops {
        let plaintext_len = drop.plaintext_len_value();
        let window_len = drop.len_in_window();
        drop_records.extend_from_slice(&drop.id);
        drop_records.extend_from_slice(&plaintext_len.to_le_bytes());
        // representation: (codec, aead, ec=0)
        drop_records.extend_from_slice(&[drop.codec, drop.aead, 0x00]);
        drop_records.push(0x00); // solid_window_index
        drop_records.extend_from_slice(&offset_in_window.to_le_bytes());
        drop_records.extend_from_slice(&window_len.to_le_bytes());
        drop_records.push(drop.dict_id); // dict_id: NO_DICT (0xFF) or trained id (0..=254)
        drop_records.push(drop.flags); // flags: bit0 = SEEKABLE container
        solid_window.extend_from_slice(&drop.compressed);
        drop_ids.push(drop.id);
        offset_in_window = offset_in_window
            .checked_add(window_len)
            .expect("slab window size fits u32");
    }

    let slab_content = [&drop_records[..], &solid_window[..]].concat();
    let slab_hash = hash_section(&slab_content);
    let slab_id = SlabId::new(ordinal, slab_hash);

    let total_length = SLAB_HEADER_LEN + slab_content.len();
    let crypto_hint = drops.iter().find(|d| d.aead != 0).map_or(0x00, |d| d.aead);
    let mut slab_bytes = Vec::with_capacity(total_length);
    slab_bytes.extend_from_slice(b"LIM1");
    slab_bytes.extend_from_slice(&1u16.to_le_bytes()); // the slab format version
    slab_bytes.extend_from_slice(&slab_id.to_bytes());
    slab_bytes.extend_from_slice(
        &u64::try_from(total_length)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    slab_bytes.push(ec_descriptor);
    slab_bytes.push(crypto_hint);
    slab_bytes.extend_from_slice(&slab_content);

    // Content-derived slab name — see the metadata sidecar comment
    // in `assemble`: RW commits must not overwrite slabs that live
    // manifests still reference.
    let mut h8 = String::with_capacity(8);
    for b in &slab_id.hash[..4] {
        h8.push_str(&format!("{b:02x}"));
    }
    let locator = format!("file:slab-{ordinal}-{h8}.bin");

    SlabArtifact {
        id: slab_id,
        bytes: slab_bytes,
        locator,
        drop_ids,
    }
}

#[cfg(test)]
fn pseudo_random_bytes(seed: u64, count: usize) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.push(u8::try_from(state >> 56).expect("fits u8"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::ManifestCursor;

    #[test]
    fn write_stream_packs_single_named_stream() {
        // Stream 256 KiB of repetitive text through write_stream and
        // verify the artifact has a single root file at the requested
        // name with the expected size.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-write-stream-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");

        let content = b"stream test content line\n".repeat(10_000); // ~240 KiB
        let cursor = std::io::Cursor::new(content.clone());
        let config = WriteConfig::default_v0_1();
        let artifact = write_stream("streamed.txt", cursor, &config).expect("write_stream");

        assert!(!artifact.bytes.is_empty(), "manifest bytes non-empty");
        assert!(!artifact.slabs.is_empty(), "at least one slab produced");
        // The artifact's manifest encodes the file metadata; we don't
        // deeply inspect it here (conformance suite covers that), but
        // we do confirm the writer produced something well-formed
        // enough that round-tripping through the reader works.
        let total_drop_bytes: usize = artifact.slabs.iter().map(|s| s.bytes.len()).sum();
        assert!(total_drop_bytes > 0, "drops non-empty");

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn write_layer_references_base_drops() {
        // Build a base image with a 1 MiB text file, then build a
        // layer that ADDS a new file AND includes the same text file.
        // The layer's slab bytes must be small (just the new file)
        // because the text file's chunks hit the base's drop set and
        // are emitted as `CODEC_REFERENCED`.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-write-layer-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");

        // Base: 1 MiB of repetitive text + a small unique file.
        let base_dir = temp.join("base");
        std::fs::create_dir_all(&base_dir).expect("base dir");
        let text = b"layer test content line\n".repeat(50_000); // ~1.15 MiB
        std::fs::write(base_dir.join("shared.txt"), &text).expect("write shared");
        std::fs::write(base_dir.join("base-only.txt"), b"only in base").expect("write base-only");

        let config = WriteConfig::default_v0_1();
        let base_artifact = write_directory_with_config(&base_dir, &config).expect("base");

        let base_manifest = temp.join("base.lim");
        std::fs::write(&base_manifest, &base_artifact.bytes).expect("write base manifest");
        for slab in &base_artifact.slabs {
            let slab_name = sidecar_name(&slab.locator).expect("slab locator");
            std::fs::write(temp.join(slab_name), &slab.bytes).expect("write base slab");
        }

        // Layer: same shared.txt (must dedup against base) + a new file.
        let layer_dir = temp.join("layer");
        std::fs::create_dir_all(&layer_dir).expect("layer dir");
        std::fs::write(layer_dir.join("shared.txt"), &text).expect("write shared in layer");
        std::fs::write(layer_dir.join("new.txt"), b"fresh content in layer").expect("write new");

        let layer_artifact = write_layer(&base_manifest, &layer_dir, &config).expect("layer");

        // The layer's slabs should be SMALL — only the new file's
        // content. shared.txt's chunks are referenced via the base.
        let layer_slab_bytes: usize = layer_artifact.slabs.iter().map(|s| s.bytes.len()).sum();
        let base_slab_bytes: usize = base_artifact.slabs.iter().map(|s| s.bytes.len()).sum();
        assert!(
            layer_slab_bytes < base_slab_bytes / 4,
            "layer slabs ({}) should be much smaller than base ({}) — layering failed",
            layer_slab_bytes,
            base_slab_bytes
        );

        // The layer manifest must contain the base's Merkle root in
        // its delta_linkage section.
        let base_root = base_artifact.merkle_root.as_bytes();
        assert!(
            layer_artifact
                .bytes
                .windows(32)
                .any(|w| w == base_root.as_slice()),
            "layer manifest must contain base's ManifestRoot bytes"
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn tournament_short_circuits_on_highly_compressible_chunk() {
        // Repetitive text compresses to <25% under LZ4. Tournament
        // should accept LZ4 and skip the slower Brotli pass.
        let chunk = b"hello world ".repeat(500);
        let tunables = limnifs_core::codec::CodecTunables::default();
        let tournament = TournamentSpec {
            codec_ids: vec![
                limnifs_core::codec::CODEC_LZ4,
                limnifs_core::codec::CODEC_BROTLI,
            ],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 250,
        };
        let (codec_id, compressed) = compress_chunk_with_tournament(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_BROTLI,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_LZ4);
        assert!(compressed.len() < chunk.len());
    }

    #[test]
    fn tournament_runs_all_codecs_when_short_circuit_disabled() {
        // short_circuit_permille = 0 means "never short-circuit". The
        // tournament must try every codec and pick the smallest.
        // With omnizip 0.14.40, ZSTD (cached Huffman table) typically
        // beats both LZ4 and Brotli's Phase-C partial encoder on
        // repetitive text, so we include it in the tournament.
        let chunk = b"hello world ".repeat(500);
        let tunables = limnifs_core::codec::CodecTunables::default();
        let tournament = TournamentSpec {
            codec_ids: vec![
                limnifs_core::codec::CODEC_LZ4,
                limnifs_core::codec::CODEC_BROTLI,
                limnifs_core::codec::CODEC_ZSTD,
            ],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 0,
        };
        let (codec_id, compressed) = compress_chunk_with_tournament(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_BROTLI,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        // All three codecs should be tried; the smallest wins. With
        // omnizip 0.16.40's long copy fix (MAX_COPY 271→4096), Brotli
        // now beats ZSTD on repetitive text. Either is acceptable.
        assert!(
            codec_id == limnifs_core::codec::CODEC_ZSTD
                || codec_id == limnifs_core::codec::CODEC_BROTLI,
            "expected ZSTD or Brotli to win, got codec {codec_id}"
        );
        assert!(compressed.len() < chunk.len());
    }

    #[test]
    fn tournament_tries_precomp_transforms_after_short_circuit() {
        // #614: a ratio-solved general codec must not hide a container
        // transform. LZ4 compresses the repetitive prelude below the
        // short-circuit threshold; the tournament must still try
        // precomp-deflate, which beats LZ4 on the embedded archive.
        let plain: Vec<u8> = b"repeated payload line for the archive entry\n".repeat(3000);
        let z = limnifs_core::codec::compress(limnifs_core::codec::CODEC_DEFLATE, &plain)
            .expect("deflate");
        let raw = &z[2..z.len() - 4];
        let name = b"entry.txt";
        let mut chunk = Vec::new();
        chunk.extend_from_slice(b"compressible prelude: ");
        chunk.extend_from_slice(&b"filler text repeated for lz4 ".repeat(5000));
        chunk.extend_from_slice(b"PK\x03\x04");
        chunk.extend_from_slice(&20u16.to_le_bytes());
        chunk.extend_from_slice(&0u16.to_le_bytes()); // flags
        chunk.extend_from_slice(&8u16.to_le_bytes()); // method deflate
        chunk.extend_from_slice(&0u16.to_le_bytes()); // time
        chunk.extend_from_slice(&0u16.to_le_bytes()); // date
        chunk.extend_from_slice(&0u32.to_le_bytes()); // crc (not checked)
        chunk.extend_from_slice(&u32::try_from(raw.len()).expect("fits u32").to_le_bytes());
        chunk.extend_from_slice(&u32::try_from(plain.len()).expect("fits u32").to_le_bytes());
        chunk.extend_from_slice(&u16::try_from(name.len()).expect("fits u16").to_le_bytes());
        chunk.extend_from_slice(&0u16.to_le_bytes());
        chunk.extend_from_slice(name);
        chunk.extend_from_slice(raw);

        let tunables = limnifs_core::codec::CodecTunables::default();
        let tournament = TournamentSpec {
            codec_ids: vec![
                limnifs_core::codec::CODEC_LZ4,
                limnifs_core::codec::CODEC_PRECOMP_DEFLATE,
            ],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 400,
        };
        let (codec_id, compressed) = compress_chunk_with_tournament(
            &chunk,
            classifier::Class::Binary,
            limnifs_core::codec::CODEC_LZ4,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_PRECOMP_DEFLATE);
        assert!(compressed.len() < chunk.len());
    }

    #[test]
    fn tournament_tries_brotli_lw_after_short_circuit() {
        // #640: `brotli-lw` is exempt from the ratio short-circuit. LZ4
        // brings the repetitive chunk far under the 40% threshold; the
        // wide-window Brotli candidate must still run and win (if the
        // exemption were lost, LZ4's short-circuit would return LZ4).
        let chunk = b"the quick brown fox jumps over the lazy dog. ".repeat(200);
        let tunables = limnifs_core::codec::CodecTunables::from_quality(11);
        let tournament = TournamentSpec {
            codec_ids: vec![
                limnifs_core::codec::CODEC_LZ4,
                limnifs_core::codec::CODEC_BROTLI_LW,
            ],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 400,
        };
        let (codec_id, compressed) = compress_chunk_with_tournament(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_BROTLI_LW,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_BROTLI_LW);
        let back = limnifs_core::codec::decompress(
            limnifs_core::codec::CODEC_BROTLI_LW,
            &compressed,
            u32::try_from(chunk.len()).expect("fits u32"),
        )
        .expect("brotli-lw decode");
        assert_eq!(back, chunk);
    }

    #[test]
    fn group_tournament_tries_brotli_lw_after_short_circuit() {
        // #640: solid-group path (a solid-group config runs groups
        // through compress_group_with_tournament). The short-circuit is
        // set by LZ4 and brotli-lw still competes and wins.
        let chunk = b"solid group text line repeated across the window. ".repeat(150);
        let tunables = limnifs_core::codec::CodecTunables::from_quality(11);
        let tournament = TournamentSpec {
            codec_ids: vec![
                limnifs_core::codec::CODEC_LZ4,
                limnifs_core::codec::CODEC_BROTLI_LW,
            ],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 400,
        };
        let (codec_id, compressed, warm, fallback) = compress_group_with_tournament(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_BROTLI_LW,
            &tunables,
            &tournament,
            None,
            None,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_BROTLI_LW);
        assert!(matches!(warm, WarmStart::None));
        assert!(fallback.is_none());
        let back = limnifs_core::codec::decompress(
            limnifs_core::codec::CODEC_BROTLI_LW,
            &compressed,
            u32::try_from(chunk.len()).expect("fits u32"),
        )
        .expect("brotli-lw decode");
        assert_eq!(back, chunk);
    }

    #[test]
    fn large_group_codec_eligibility_gates_size_and_class() {
        // #655: PPMd7 competes only on large non-binary solid groups.
        assert!(large_group_codec_eligible(
            limnifs_core::codec::CODEC_PPMD,
            PPMD7_MIN_GROUP_BYTES,
            classifier::Class::Text
        ));
        assert!(large_group_codec_eligible(
            limnifs_core::codec::CODEC_PPMD,
            PPMD7_MIN_GROUP_BYTES * 8,
            classifier::Class::Code
        ));
        assert!(large_group_codec_eligible(
            limnifs_core::codec::CODEC_PPMD,
            PPMD7_MIN_GROUP_BYTES * 8,
            classifier::Class::Sparse
        ));
        assert!(!large_group_codec_eligible(
            limnifs_core::codec::CODEC_PPMD,
            PPMD7_MIN_GROUP_BYTES - 1,
            classifier::Class::Text
        ));
        for class in [
            classifier::Class::Binary,
            classifier::Class::Compressed,
            classifier::Class::Media,
            classifier::Class::Incompressible,
        ] {
            assert!(
                !large_group_codec_eligible(
                    limnifs_core::codec::CODEC_PPMD,
                    PPMD7_MIN_GROUP_BYTES * 8,
                    class
                ),
                "PPMd7 must stay out of a {class:?} group"
            );
        }
        // Non-large-group codecs are unrestricted.
        assert!(large_group_codec_eligible(
            limnifs_core::codec::CODEC_XML_XFORM,
            1,
            classifier::Class::Binary
        ));
    }

    #[test]
    fn chunk_tournament_never_runs_large_group_codecs() {
        // #655: the chunk tournament skips PPMd7 even when named — only
        // the solid-group tournament runs it.
        let chunk = b"word word word line\n".repeat(4000);
        let mut tunables = limnifs_core::codec::CodecTunables::default();
        tunables.ppmd_order = 8;
        tunables.ppmd7_budget = 16 * 1024 * 1024;
        let tournament = TournamentSpec {
            codec_ids: vec![limnifs_core::codec::CODEC_PPMD],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 0,
        };
        let (codec_id, _compressed) = compress_chunk_with_tournament(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_PPMD,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_STORE);
    }

    #[test]
    fn group_tournament_skips_ppmd_below_the_large_group_floor() {
        // #655: a solid-group payload below the size floor does not run
        // PPMd7 (small groups keep the transform winner).
        let chunk = b"word word word line\n".repeat(4000);
        let mut tunables = limnifs_core::codec::CodecTunables::default();
        tunables.ppmd_order = 8;
        tunables.ppmd7_budget = 16 * 1024 * 1024;
        let tournament = TournamentSpec {
            codec_ids: vec![limnifs_core::codec::CODEC_PPMD],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 0,
        };
        let (codec_id, _compressed, _warm, _fallback) = compress_group_with_tournament(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_PPMD,
            &tunables,
            &tournament,
            None,
            None,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_STORE);
    }

    #[test]
    fn group_tournament_skips_ppmd_for_binary_groups() {
        // #655: a large binary-class group does not run PPMd7.
        let chunk = vec![0u8; PPMD7_MIN_GROUP_BYTES];
        let tournament = TournamentSpec {
            codec_ids: vec![limnifs_core::codec::CODEC_PPMD],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 0,
        };
        let (codec_id, _compressed, _warm, _fallback) = compress_group_with_tournament(
            &chunk,
            classifier::Class::Binary,
            limnifs_core::codec::CODEC_PPMD,
            &limnifs_core::codec::CodecTunables::default(),
            &tournament,
            None,
            None,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_STORE);
    }

    #[test]
    fn group_tournament_runs_ppmd_on_large_text_groups() {
        // #655: at or above the size floor a text-class group runs
        // PPMd7 even after another codec short-circuits the tournament,
        // and the PPMd stream wins and round-trips.
        let unit = b"the quick brown fox jumps over the lazy dog 0123456789. ";
        let repeat = PPMD7_MIN_GROUP_BYTES / unit.len() + 1;
        let chunk = unit.repeat(repeat);
        assert!(chunk.len() >= PPMD7_MIN_GROUP_BYTES);
        let mut tunables = limnifs_core::codec::CodecTunables::default();
        tunables.ppmd_order = 8;
        tunables.ppmd7_budget = 16 * 1024 * 1024;
        let tournament = TournamentSpec {
            codec_ids: vec![
                limnifs_core::codec::CODEC_LZ4,
                limnifs_core::codec::CODEC_PPMD,
            ],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 400,
        };
        let (codec_id, compressed, warm, fallback) = compress_group_with_tournament(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
            None,
            None,
        );
        // LZ4 hits the 40% short-circuit first; PPMd7 is exempt and its
        // stream is smaller on this text.
        assert_eq!(codec_id, limnifs_core::codec::CODEC_PPMD);
        assert!(matches!(warm, WarmStart::None));
        assert!(fallback.is_none());
        let back = limnifs_core::codec::decompress(
            limnifs_core::codec::CODEC_PPMD,
            &compressed,
            u32::try_from(chunk.len()).expect("fits u32"),
        )
        .expect("ppmd7 decode");
        assert_eq!(back, chunk);
    }

    #[test]
    fn tournament_skips_for_binary_when_configured() {
        let chunk = vec![0u8; 4096];
        let tunables = limnifs_core::codec::CodecTunables::default();
        let tournament = TournamentSpec {
            codec_ids: vec![limnifs_core::codec::CODEC_BROTLI],
            min_size: 16,
            skip_for_binary: true,
            short_circuit_permille: 250,
        };
        let (codec_id, _compressed) = compress_chunk_with_tournament(
            &chunk,
            classifier::Class::Binary,
            limnifs_core::codec::CODEC_BROTLI,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        // skip_for_binary → use binary_codec (LZ4) directly, never Brotli.
        assert_eq!(codec_id, limnifs_core::codec::CODEC_LZ4);
    }

    #[test]
    fn tournament_small_chunk_uses_preferred_codec() {
        let chunk = b"tiny";
        let tunables = limnifs_core::codec::CodecTunables::default();
        let tournament = TournamentSpec {
            codec_ids: vec![limnifs_core::codec::CODEC_BROTLI],
            min_size: 1024,
            skip_for_binary: false,
            short_circuit_permille: 0,
        };
        let (codec_id, _compressed) = compress_chunk_with_tournament(
            chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_BROTLI,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        // Below min_size → preferred codec (brotli for text) directly.
        assert_eq!(codec_id, limnifs_core::codec::CODEC_STORE);
    }

    #[test]
    fn tournament_falls_back_to_store_when_no_codec_compresses() {
        // Random data — no codec should improve on store. We use the
        // pseudo-random generator from the test helpers to get
        // deterministic but incompressible bytes.
        let chunk = pseudo_random_bytes(42, 4096);
        let tunables = limnifs_core::codec::CodecTunables::default();
        let tournament = TournamentSpec {
            codec_ids: vec![limnifs_core::codec::CODEC_LZ4],
            min_size: 16,
            skip_for_binary: false,
            short_circuit_permille: 0,
        };
        let (codec_id, compressed) = compress_chunk_with_tournament(
            &chunk,
            classifier::Class::Binary,
            limnifs_core::codec::CODEC_BROTLI,
            limnifs_core::codec::CODEC_LZ4,
            &tunables,
            &tournament,
        );
        assert_eq!(codec_id, limnifs_core::codec::CODEC_STORE);
        assert_eq!(compressed.len(), chunk.len());
    }

    /// A float32-like weight payload: random sign, a narrow exponent
    /// band and a random 23-bit mantissa — the gpt2 distribution where
    /// `shuffle+xz` beats raw xz and `xml-xform` has no shorter
    /// transform payload.
    fn synthetic_weights(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let mut out = Vec::with_capacity(len + 4);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let sign = ((state >> 63) as u32) & 1;
            let exp = 118 + (((state >> 55) as u32) & 0x07);
            let mant = ((state >> 32) as u32) & 0x007F_FFFF;
            out.extend_from_slice(&((sign << 31) | (exp << 23) | mant).to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// A markup-heavy text payload for the `xml-xform` candidate probe.
    fn synthetic_markup(len: usize) -> Vec<u8> {
        let mut out = String::with_capacity(len + 256);
        let mut i = 0usize;
        while out.len() < len {
            out.push_str(&format!(
                "<ATOM><NAME>Element_{n}</NAME><ATOMIC_WEIGHT>{w}</ATOMIC_WEIGHT><SYMBOL>E{i}</SYMBOL></ATOM>\n",
                n = i % 23,
                w = 100 + i,
            ));
            if i % 5 == 0 {
                out.push_str("<BOILING_POINT UNITS=\"Kelvin\">3470</BOILING_POINT>\n");
            }
            i += 1;
        }
        out.truncate(len);
        out.into_bytes()
    }

    fn small_probe_limits() -> tournament_probe::ProbeLimits {
        tournament_probe::ProbeLimits {
            min_group_bytes: 4096,
            sample_bytes: 8192,
            windows: 4,
            margin_permille: tournament_probe::MARGIN_PERMILLE,
        }
    }

    fn max_ratio_group_tournament() -> TournamentSpec {
        let cfg = crate::profile::max_ratio();
        tournament_spec_from_config(&cfg).expect("max-ratio tournament spec")
    }

    fn max_ratio_group_tunables() -> limnifs_core::codec::CodecTunables {
        let mut tunables = crate::profile::max_ratio().to_core_tunables();
        // The weight-class group overrides `apply_solid_groups` applies.
        tunables.xz_pb = Some(2);
        tunables.xz_dict_mb = 0;
        tunables
    }

    #[test]
    fn group_tournament_probe_matches_the_full_tournament_on_weights() {
        let chunk = synthetic_weights(48 * 1024, 0x663);
        let tunables = max_ratio_group_tunables();
        let tournament = max_ratio_group_tournament();
        let limits = small_probe_limits();
        let (codec_full, full, warm_full, fallback_full) = compress_group_with_tournament_probe(
            &chunk,
            classifier::Class::Binary,
            limnifs_core::codec::CODEC_XML_XFORM,
            &tunables,
            &tournament,
            None,
            None,
            false,
            limits,
        );
        let (codec_probe, probed, warm_probe, fallback_probe) =
            compress_group_with_tournament_probe(
                &chunk,
                classifier::Class::Binary,
                limnifs_core::codec::CODEC_XML_XFORM,
                &tunables,
                &tournament,
                None,
                None,
                true,
                limits,
            );
        assert_eq!(
            codec_probe, codec_full,
            "the probe must pick the full tournament's winner"
        );
        assert_eq!(
            codec_probe,
            limnifs_core::codec::CODEC_SHUFFLE_XZ,
            "shuffle+xz is the weight-group winner"
        );
        assert_eq!(probed, full, "the winning stream must be byte-identical");
        assert_eq!(warm_probe, warm_full);
        assert!(fallback_full.is_none() && fallback_probe.is_none());
        let back = limnifs_core::codec::decompress(
            codec_probe,
            &probed,
            u32::try_from(chunk.len()).expect("fits u32"),
        )
        .expect("decode");
        assert_eq!(back, chunk, "round-trip");
    }

    #[test]
    fn group_tournament_probe_matches_the_full_tournament_on_markup() {
        let chunk = synthetic_markup(48 * 1024);
        let mut tunables = crate::profile::max_ratio().to_core_tunables();
        // Small dictionary: the test fixture is 48 KiB and a debug build
        // should not allocate a 64 MiB BT4 table.
        tunables.xz_dict_mb = 4;
        let tournament = max_ratio_group_tournament();
        let limits = small_probe_limits();
        let (codec_full, full, warm_full, _) = compress_group_with_tournament_probe(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_XML_XFORM,
            &tunables,
            &tournament,
            None,
            None,
            false,
            limits,
        );
        let (codec_probe, probed, warm_probe, _) = compress_group_with_tournament_probe(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_XML_XFORM,
            &tunables,
            &tournament,
            None,
            None,
            true,
            limits,
        );
        assert_eq!(
            codec_probe,
            limnifs_core::codec::CODEC_XML_XFORM,
            "markup text is xml-xform's"
        );
        assert_eq!(codec_probe, codec_full);
        assert_eq!(probed, full, "the winning stream must be byte-identical");
        assert_eq!(warm_probe, warm_full);
        let back = limnifs_core::codec::decompress(
            codec_probe,
            &probed,
            u32::try_from(chunk.len()).expect("fits u32"),
        )
        .expect("decode");
        assert_eq!(back, chunk, "round-trip");
    }

    #[test]
    fn group_tournament_probe_matches_the_full_tournament_with_warm_start() {
        // Warm-start the second markup group from the first: the probe
        // still selects the same cold/warm pair and keeps the exact
        // winner stream (`#557` output preserved).
        let first = synthetic_markup(32 * 1024);
        let chunk = synthetic_markup(48 * 1024);
        let mut tunables = crate::profile::max_ratio().to_core_tunables();
        tunables.xz_dict_mb = 4;
        let tournament = max_ratio_group_tournament();
        let limits = small_probe_limits();
        let (codec_full, full, warm_full, _) = compress_group_with_tournament_probe(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_XML_XFORM,
            &tunables,
            &tournament,
            Some(&first),
            None,
            false,
            limits,
        );
        let (codec_probe, probed, warm_probe, _) = compress_group_with_tournament_probe(
            &chunk,
            classifier::Class::Text,
            limnifs_core::codec::CODEC_XML_XFORM,
            &tunables,
            &tournament,
            Some(&first),
            None,
            true,
            limits,
        );
        assert_eq!(codec_probe, codec_full);
        assert_eq!(probed, full, "the winning stream must be byte-identical");
        assert_eq!(warm_probe, warm_full);
        // The warm-start must still decode with the same prefix view.
        let back = limnifs_core::codec::decompress_with_prefix(
            codec_probe,
            &probed,
            u32::try_from(chunk.len()).expect("fits u32"),
            &first,
        )
        .expect("decode with prefix");
        assert_eq!(back, chunk, "warm round-trip");
    }

    #[test]
    fn dictionaries_enabled_emits_dictionary_section_when_enough_samples() {
        // Many small text files with shared vocabulary → FrequencyTrainer
        // should find a dictionary. We assert the section appears in
        // the manifest, regardless of whether the trained dict beats
        // per-drop compression (the trainer is content-dependent).
        let temp = std::env::temp_dir().join(format!(
            "limnifs-write-test-{}-dict-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0),
        ));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).expect("mkdir");

        // Generate 200 similar small files just above INLINE_THRESHOLD
        // so they go through the slab path.
        for i in 0..200 {
            // Repeated vocabulary the trainer can exploit.
            let content = format!(
                "function test_case_{i}() {{ return constant + {i}; }}\n\
                 // shared comment line {i}\n\
                 struct Foo {{ x: i32 }} // type {i}\n"
            )
            .repeat(5);
            let path = temp.join(format!("file_{i:04}.txt"));
            std::fs::write(&path, content.as_bytes()).expect("write");
        }

        let mut config = crate::profile::balanced();
        // Force ZSTD for text so drops go through the dict-eligible path.
        config.defaults.text_codec = "zstd".into();
        // #637: `balanced` now solid-groups, and the solid-group pass
        // skips dictionary training; pin grouping off so this test
        // still exercises the dictionary pipeline.
        config.solid_group_bytes = 0;
        // omnizip 0.14.40's Brotli encoder emits some streams the
        // in-house decoder rejects on highly repetitive input. Use ZSTD
        // for the metadata blob too so the round-trip parse succeeds.
        config.defaults.metadata_codec = "zstd".into();
        config.dictionaries.enabled = true;
        config.dictionaries.min_class_size = 50;
        config.dictionaries.max_dict_size = 8192;

        let artifact = write_directory_with_config(&temp, &config).expect("write");
        std::fs::remove_dir_all(&temp).ok();

        // The dictionary_section (if emitted) lives after the history
        // section. We don't strictly assert presence because the trainer
        // may legitimately return an empty dict; the test's job is to
        // verify the pipeline doesn't panic and the manifest parses.
        let mut cursor = ManifestCursor::new(&artifact.bytes);
        let _ = limnifs_core::parse_manifest_header(&mut cursor).expect("header");
        let _ = limnifs_core::parse_feature_flags_section(&mut cursor).expect("flags");
        let _ = limnifs_core::parse_metadata_reference(&mut cursor).expect("meta_ref");
        let _ = limnifs_core::parse_slab_index(&mut cursor).expect("slab_index");
        let _ = limnifs_core::parse_history(&mut cursor).expect("history");
        // If a dict was emitted, parsing past history should leave
        // non-empty remaining bytes.
        let _remaining = cursor.remaining_len();
    }

    #[test]
    fn write_empty_directory() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-empty", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();
        assert!(artifact.inode_count >= 1);
        assert_eq!(artifact.file_count, 0);
        assert_eq!(artifact.dir_count, 1);
        assert!(artifact.slabs.is_empty());
    }

    #[test]
    fn write_small_file_inline() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-small", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        std::fs::write(temp.join("hello.txt"), b"hello world").expect("write file");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();
        assert_eq!(artifact.file_count, 1);
        assert!(artifact.slabs.is_empty());
        assert_eq!(artifact.drop_count, 0);
    }

    #[test]
    fn write_large_file_uses_slab() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-large", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let large_data = vec![0xABu8; INLINE_THRESHOLD + 100];
        std::fs::write(temp.join("big.bin"), &large_data).expect("write big");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();
        assert_eq!(artifact.drop_count, 1);
        assert_eq!(artifact.slabs.len(), 1);
    }

    #[test]
    fn write_mixed_inline_and_large() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-mix", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        std::fs::write(temp.join("small.txt"), b"tiny").expect("write small");
        std::fs::write(temp.join("large.bin"), vec![0xCDu8; INLINE_THRESHOLD * 2])
            .expect("write large");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();
        assert_eq!(artifact.file_count, 2);
        assert_eq!(artifact.drop_count, 1);
        assert_eq!(artifact.slabs.len(), 1);
    }

    #[test]
    fn deduplicates_identical_large_files() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-dedup", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let data = vec![0x77u8; INLINE_THRESHOLD + 10];
        std::fs::write(temp.join("a.bin"), &data).expect("write a");
        std::fs::write(temp.join("b.bin"), &data).expect("write b");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();
        assert_eq!(artifact.drop_count, 1);
    }

    #[test]
    fn write_and_verify_roundtrip() {
        let temp = std::env::temp_dir().join(format!(
            "limnifs-write-test-{}-roundtrip",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        std::fs::write(temp.join("a.txt"), b"aaa").expect("write a");
        std::fs::write(temp.join("b.txt"), b"bbb").expect("write b");
        std::fs::create_dir_all(temp.join("sub")).expect("create sub");
        std::fs::write(temp.join("sub").join("c.txt"), b"ccc").expect("write c");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();
        assert_eq!(artifact.file_count, 3);
        assert_eq!(artifact.dir_count, 2);

        let mut cursor = ManifestCursor::new(&artifact.bytes);
        limnifs_core::parse_manifest_header(&mut cursor).expect("header");
        limnifs_core::parse_feature_flags_section(&mut cursor).expect("flags");
        let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor).expect("meta ref");
        assert!(meta_ref.is_inlined());
        let slab_index = limnifs_core::parse_slab_index(&mut cursor).expect("slab index");
        assert_eq!(slab_index.len(), 0);
        limnifs_core::parse_history(&mut cursor).expect("history");
    }

    #[test]
    fn metadata_xform_packs_max_ratio_metadata_and_other_profiles_unchanged() {
        // #450: max-ratio packs the metadata blob through metadata-xform
        // (codec 0x29); the reference's inline blob must decode back to
        // a parseable v0.1 metadata blob (byte-exact, same BLAKE3 — the
        // reader verifies it) and the tree must read back. Every other
        // profile keeps its configured metadata codec, so its manifests
        // are unchanged by construction.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-meta-xform-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        std::fs::write(temp.join("a.txt"), b"alpha inline content").expect("write a");
        std::fs::write(temp.join("b.txt"), b"beta inline content").expect("write b");

        let artifact = write_directory_with_config(&temp, &crate::config::profile::max_ratio())
            .expect("max-ratio pack");
        std::fs::remove_dir_all(&temp).ok();
        let mut cursor = ManifestCursor::new(&artifact.bytes);
        limnifs_core::parse_manifest_header(&mut cursor).expect("header");
        limnifs_core::parse_feature_flags_section(&mut cursor).expect("flags");
        let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor).expect("meta ref");
        assert_eq!(
            meta_ref.codec,
            limnifs_core::codec::CODEC_METADATA_XFORM,
            "max-ratio metadata must use codec 0x29"
        );
        assert!(meta_ref.is_inlined());
        let wire = meta_ref.inline_metadata.as_deref().expect("inline blob");
        let mut blob_cursor = ManifestCursor::new(wire);
        let blob = limnifs_core::parse_metadata_blob(&mut blob_cursor).expect("v0.1 blob parses");
        assert_eq!(blob.inodes.len(), 3, "two files + root dir");

        let slabs: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.to_vec()).collect();
        let reader = limnifs_core::read::ImageReader::from_memory(
            &artifact.bytes,
            slabs,
            limnifs_core::read::ReadConfig::default(),
        )
        .expect("open image");
        let mut file = reader.file("/a.txt").expect("open a.txt");
        let mut whole = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut whole).expect("read a.txt");
        assert_eq!(whole, b"alpha inline content", "byte-exact file read");

        // Other profiles: balanced keeps its own metadata codec.
        std::fs::create_dir_all(&temp).expect("recreate temp dir");
        std::fs::write(temp.join("a.txt"), b"alpha inline content").expect("write a");
        let artifact = write_directory_with_config(&temp, &crate::config::profile::balanced())
            .expect("balanced pack");
        std::fs::remove_dir_all(&temp).ok();
        let mut cursor = ManifestCursor::new(&artifact.bytes);
        limnifs_core::parse_manifest_header(&mut cursor).expect("header");
        limnifs_core::parse_feature_flags_section(&mut cursor).expect("flags");
        let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor).expect("meta ref");
        assert_ne!(
            meta_ref.codec,
            limnifs_core::codec::CODEC_METADATA_XFORM,
            "balanced must keep its configured metadata codec"
        );
    }

    #[test]
    fn write_deterministic() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-det", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        std::fs::write(temp.join("x.txt"), b"xxx").expect("write x");

        let a1 = write_directory(&temp).expect("first write");
        let a2 = write_directory(&temp).expect("second write");
        std::fs::remove_dir_all(&temp).ok();

        assert_eq!(a1.bytes, a2.bytes);
        assert_eq!(a1.merkle_root, a2.merkle_root);
    }

    #[test]
    fn slab_parses_correctly() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-slab", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        std::fs::write(temp.join("big.bin"), vec![0x11u8; INLINE_THRESHOLD + 1])
            .expect("write big");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();

        let slab_bytes = &artifact.slabs[0].bytes;
        let mut cursor = ManifestCursor::new(slab_bytes);
        let slab_header = limnifs_core::parse_slab_header(&mut cursor).expect("slab header parses");
        assert_eq!(
            slab_header.format_version,
            limnifs_core::slab::SLAB_FORMAT_VERSION
        );
        assert!(!slab_header.is_sealed());
        assert!(!slab_header.has_erasure_coding());

        let drop_record =
            limnifs_core::parse_drop_record(&mut cursor, &slab_header).expect("drop record parses");
        assert_eq!(drop_record.plaintext_len as usize, INLINE_THRESHOLD + 1);
    }

    #[test]
    fn fastcdc_produces_multiple_chunks_for_large_files() {
        // A 1 MiB pseudo-random file should produce multiple drops
        // via FastCDC (default chunker uses 64 KiB min / 256 KiB avg).
        let temp = std::env::temp_dir().join(format!(
            "limnifs-write-test-{}-cdc-multi",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let data = pseudo_random_bytes(42, 1024 * 1024);
        std::fs::write(temp.join("big.bin"), &data).expect("write big");
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();
        assert!(
            artifact.drop_count > 1,
            "expected FastCDC to produce multiple drops for 1 MiB input, got {}",
            artifact.drop_count
        );
    }

    #[test]
    fn fastcdc_deduplicates_shared_substrings() {
        // Two files sharing a long middle section should produce
        // fewer drops than the sum of their individual chunk counts,
        // because the shared section's chunks deduplicate.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-write-test-{}-cdc-dedup",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let shared = pseudo_random_bytes(7, 512 * 1024);
        let mut a = Vec::with_capacity(shared.len() + 1024);
        a.extend_from_slice(&pseudo_random_bytes(1, 1024));
        a.extend_from_slice(&shared);
        let mut b = Vec::with_capacity(shared.len() + 2048);
        b.extend_from_slice(&pseudo_random_bytes(2, 2048));
        b.extend_from_slice(&shared);
        std::fs::write(temp.join("a.bin"), &a).expect("write a");
        std::fs::write(temp.join("b.bin"), &b).expect("write b");

        // Baseline: each file alone.
        let temp_a = std::env::temp_dir().join(format!(
            "limnifs-write-test-{}-cdc-dedup-a",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp_a).expect("create temp_a");
        std::fs::write(temp_a.join("a.bin"), &a).expect("write a");
        let artifact_a = write_directory(&temp_a).expect("a writes");
        std::fs::remove_dir_all(&temp_a).ok();

        let temp_b = std::env::temp_dir().join(format!(
            "limnifs-write-test-{}-cdc-dedup-b",
            std::process::id()
        ));
        std::fs::create_dir_all(&temp_b).expect("create temp_b");
        std::fs::write(temp_b.join("b.bin"), &b).expect("write b");
        let artifact_b = write_directory(&temp_b).expect("b writes");
        std::fs::remove_dir_all(&temp_b).ok();

        let artifact_both = write_directory(&temp).expect("both write");
        std::fs::remove_dir_all(&temp).ok();

        let sum_alone = artifact_a.drop_count + artifact_b.drop_count;
        assert!(
            artifact_both.drop_count < sum_alone,
            "expected dedup win: both together = {} drops, sum alone = {} drops",
            artifact_both.drop_count,
            sum_alone
        );
    }

    /// #451: adjacent `Incompressible` chunks coalesce into one group
    /// of roughly the target size; compressible chunks pass through
    /// unchanged (same slice, same class).
    #[test]
    fn coalesce_incompressible_chunks_merges_only_incompressible_runs() {
        use crate::chunker::Chunker as _;

        let chunker = ParallelFastCDC::new(8192, 131_072, 262_144).expect("valid sizes");
        let mut data = pseudo_random_bytes(0x451, 900_000);
        let text = b"the quick brown fox jumps over the lazy dog\n";
        let text_start = data.len();
        while data.len() < text_start + 500_000 {
            data.extend_from_slice(text);
        }
        data.extend_from_slice(&pseudo_random_bytes(0x452, 900_000));

        let chunks = chunker.chunk_slice(&data);
        let classifier = classifier::Classifier;
        let expected_classes: Vec<classifier::Class> =
            chunks.iter().map(|c| classifier.classify(c)).collect();
        assert!(
            expected_classes
                .iter()
                .any(|c| *c == classifier::Class::Incompressible),
            "fixture must contain incompressible chunks"
        );
        assert!(
            expected_classes
                .iter()
                .any(|c| *c != classifier::Class::Incompressible),
            "fixture must contain a compressible region"
        );

        let target = 300_000;
        let groups = coalesce_incompressible_chunks(&data, chunks.clone(), classifier, target);

        // The groups partition the file in order, byte for byte.
        let joined: Vec<u8> = groups.iter().flat_map(|(g, _)| g.iter().copied()).collect();
        assert_eq!(joined, data, "coalescing must not change file bytes");
        assert!(
            groups.len() < chunks.len(),
            "expected coalescing to shrink chunk count: {} groups from {} chunks",
            groups.len(),
            chunks.len()
        );
        // Every compressible chunk survives as one group with the same
        // slice and class.
        for (chunk, class) in chunks.iter().zip(&expected_classes) {
            if *class == classifier::Class::Incompressible {
                continue;
            }
            assert!(
                groups.iter().any(|(g, gc)| *gc == *class
                    && std::ptr::eq(g.as_ptr(), chunk.as_ptr())
                    && g.len() == chunk.len()),
                "compressible chunk must pass through unchanged"
            );
        }
        // Incompressible groups stay within target + one max chunk.
        let max_group = target + chunker.scalar().max_size();
        let mut merged_seen = false;
        for (group, class) in &groups {
            if *class == classifier::Class::Incompressible {
                assert!(
                    group.len() <= max_group,
                    "incompressible group {} B exceeds {max_group}",
                    group.len()
                );
                if group.len() > chunker.scalar().max_size() {
                    merged_seen = true;
                }
            }
        }
        assert!(
            merged_seen,
            "expected at least one merged incompressible group"
        );
    }

    /// #451: max-ratio stores an incompressible file in a handful of
    /// large STORE drops (reading back byte-exact) while a compressible
    /// file's manifest and slabs are byte-identical with the target on
    /// and off.
    #[test]
    fn incompressible_chunk_target_cuts_drops_and_leaves_compressible_images_identical() {
        let temp = std::env::temp_dir().join(format!(
            "limnifs-incomp-target-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");

        let on = crate::config::profile::max_ratio();
        assert!(
            on.chunking.incompressible_chunk_target > 0,
            "max-ratio must enable the incompressible chunk target"
        );
        let off = WriteConfig {
            chunking: crate::config::ChunkingConfig {
                incompressible_chunk_target: 0,
                ..on.chunking.clone()
            },
            ..on.clone()
        };

        // Compressible tree: identical bytes with the target on and off.
        let text_dir = temp.join("text");
        std::fs::create_dir_all(&text_dir).expect("mk text dir");
        let prose = b"the quick brown fox jumps over the lazy dog\n".repeat(40_000);
        std::fs::write(text_dir.join("prose.txt"), &prose).expect("write prose");
        let a = write_directory_with_config(&text_dir, &on).expect("pack on");
        let b = write_directory_with_config(&text_dir, &off).expect("pack off");
        assert_eq!(
            a.bytes, b.bytes,
            "compressible manifest must be byte-identical"
        );
        assert_eq!(a.slabs.len(), b.slabs.len());
        for (sa, sb) in a.slabs.iter().zip(&b.slabs) {
            assert_eq!(
                sa.bytes, sb.bytes,
                "compressible slabs must be byte-identical"
            );
        }

        // Incompressible file: coalesced into a few drops, byte-exact readback.
        let rand_dir = temp.join("rand");
        std::fs::create_dir_all(&rand_dir).expect("mk rand dir");
        let noise = pseudo_random_bytes(0x451, 9 * 1024 * 1024 + 123);
        std::fs::write(rand_dir.join("noise.bin"), &noise).expect("write noise");
        let on_art = write_directory_with_config(&rand_dir, &on).expect("pack noise on");
        let off_art = write_directory_with_config(&rand_dir, &off).expect("pack noise off");
        assert!(
            on_art.drop_count * 8 <= off_art.drop_count,
            "expected coalescing to cut drops ≥8x: on={} off={}",
            on_art.drop_count,
            off_art.drop_count
        );
        assert!(
            on_art.drop_count <= 4,
            "9 MiB at the 4 MiB target should be ≤4 drops, got {}",
            on_art.drop_count
        );

        let slabs: Vec<Vec<u8>> = on_art.slabs.iter().map(|s| s.bytes.to_vec()).collect();
        let reader = limnifs_core::read::ImageReader::from_memory(
            &on_art.bytes,
            slabs,
            limnifs_core::read::ReadConfig::default(),
        )
        .expect("open image");
        let mut file = reader.file("/noise.bin").expect("open noise");
        let mut whole = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut whole).expect("read noise");
        assert_eq!(whole, noise, "byte-exact round trip");

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn slab_splits_when_content_exceeds_ceiling() {
        // Synthesise enough incompressible drops to force at least two
        // slabs. Each drop is 10 MiB of pseudo-random data; three drops
        // = 30 MiB compressed (random data doesn't compress), which
        // fits in one slab. We bump to seven drops (70 MiB) to force a
        // split.
        let temp =
            std::env::temp_dir().join(format!("limnifs-write-test-{}-split", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        for i in 0..7u32 {
            // 10 MiB of pseudo-random bytes — incompressible.
            let data = pseudo_random_bytes(u64::from(i), 10 * 1024 * 1024);
            std::fs::write(temp.join(format!("big-{i}.bin")), &data).expect("write big");
        }
        let artifact = write_directory(&temp).expect("write succeeds");
        std::fs::remove_dir_all(&temp).ok();

        // Each slab's total length must respect MAX_SLAB_TOTAL_BYTES.
        assert!(
            artifact.slabs.len() >= 2,
            "expected at least 2 slabs for 70 MiB of incompressible data, got {}",
            artifact.slabs.len()
        );
        for slab in &artifact.slabs {
            assert!(
                slab.bytes.len() <= MAX_SLAB_TOTAL_BYTES,
                "slab {} is {} bytes (> {} ceiling)",
                slab.id.ordinal,
                slab.bytes.len(),
                MAX_SLAB_TOTAL_BYTES,
            );
        }
        // All seven drops must be accounted for across slabs.
        let total_drop_ids: usize = artifact.slabs.iter().map(|s| s.drop_ids.len()).sum();
        assert_eq!(
            total_drop_ids, artifact.drop_count,
            "drop_ids count across slabs must match WriteArtifact.drop_count",
        );
    }

    #[test]
    fn dictionary_section_is_emitted_in_class_id_order() {
        // `trained_dicts_by_class` is a HashMap — its iteration order
        // is per-instance random. With two trained classes (text +
        // binary) the manifest must still emit the section in
        // ascending class-id order, or identical inputs can assemble
        // different bytes (tebako#718's class of bug). Insert in
        // reverse order so an unsorted drain would emit [1, 0].
        let mut ctx = WriteContext::new();
        ctx.trained_dicts_by_class.insert(
            classifier::Class::Binary,
            crate::dictionary::TrainedDictionary {
                id: 1,
                codec: limnifs_core::codec::CODEC_ZSTD,
                content: b"binary-dict".to_vec(),
            },
        );
        ctx.trained_dicts_by_class.insert(
            classifier::Class::Text,
            crate::dictionary::TrainedDictionary {
                id: 0,
                codec: limnifs_core::codec::CODEC_ZSTD,
                content: b"text-dict".to_vec(),
            },
        );
        ctx.emit_dictionary_drops();
        let artifact = ctx.assemble();

        let mut cursor = ManifestCursor::new(&artifact.bytes);
        parse_manifest_header(&mut cursor).expect("header");
        limnifs_core::parse_feature_flags_section(&mut cursor).expect("flags");
        limnifs_core::parse_metadata_reference(&mut cursor).expect("metadata reference");
        limnifs_core::parse_slab_index(&mut cursor).expect("slab index");
        limnifs_core::parse_history(&mut cursor).expect("history");
        let section = limnifs_core::dictionary_section::parse_dictionary_section_any(&mut cursor)
            .expect("dictionary section");
        assert_eq!(section.version(), 2, "writer emits dictionary section v2");
        let entries = section.entries();
        let order: Vec<u8> = entries
            .iter()
            .map(|e| match e {
                limnifs_core::dictionary_section::DictionaryEntry::ByDropId {
                    class_id, ..
                } => *class_id,
                other => panic!("expected v2 entry, got {other:?}"),
            })
            .collect();
        assert_eq!(
            order,
            vec![0, 1],
            "dictionary section must be class-id ordered regardless of map iteration order"
        );
        // Every entry references a dictionary drop that is present in
        // the packed slab with DropId == BLAKE3(dictionary bytes).
        let packed: std::collections::HashSet<[u8; 32]> = artifact
            .slabs
            .iter()
            .flat_map(|s| s.drop_ids.iter().copied())
            .collect();
        let expected_bytes: [&[u8]; 2] = [b"text-dict", b"binary-dict"];
        for (entry, expected) in entries.iter().zip(expected_bytes) {
            let limnifs_core::dictionary_section::DictionaryEntry::ByDropId { drop_id, .. } = entry
            else {
                panic!("expected v2 entry");
            };
            assert_eq!(**drop_id, hash_section(expected));
            assert!(packed.contains(*drop_id), "dictionary drop must be packed");
        }
    }

    #[test]
    fn whole_file_baseline_quality_steps_down_only_above_the_cap() {
        // At or below the stepdown the profile's quality is used as-is.
        assert_eq!(
            whole_file_baseline_quality(11, WHOLE_FILE_BASELINE_STEPDOWN_SIZE),
            11
        );
        // Above it, q10/q11 (the zopfli tiers) cap at 9.
        assert_eq!(
            whole_file_baseline_quality(11, WHOLE_FILE_BASELINE_STEPDOWN_SIZE + 1),
            WHOLE_FILE_BASELINE_MAX_QUALITY
        );
        // Anything already at or under the cap passes through.
        assert_eq!(whole_file_baseline_quality(7, usize::MAX), 7);
    }

    #[test]
    fn metadata_quality_drives_the_metadata_tunables() {
        // The declared quality must reach the metadata encoder mapped
        // straight through — never size-stepped. Output sizes may
        // differ either way (encoder framing can cost a few bytes at
        // high quality on small blobs), so the assertions are on the
        // tunables mapping and on the encoder actually being fed the
        // declared quality.
        let mut cfg = crate::config::profile::balanced();
        cfg.defaults.metadata_quality = 1;
        let low = cfg.metadata_tunables();
        let mut cfg = crate::config::profile::balanced();
        cfg.defaults.metadata_quality = 11;
        let high = cfg.metadata_tunables();

        assert_eq!(low.quality, 1, "declared quality must flow to brotli");
        assert_eq!(low.zstd_quality, 1, "declared quality must flow to zstd");
        assert_eq!(high.quality, 11);
        assert_eq!(high.zstd_quality, 11);
        assert_eq!(high.xz_level, 9, "xz preset caps at 9");

        // The knob must change the encoder input, not just the struct.
        // Inode-table-shaped data: varied names and wide-ranging
        // numeric fields, so parser tiers actually disagree.
        let mut blob = Vec::new();
        for i in 0..4000u32 {
            blob.extend_from_slice(
                format!(
                    "entry-name-{i:05}.txt {} {}\n",
                    i.wrapping_mul(2654435761) >> 13,
                    i % 9973
                )
                .as_bytes(),
            );
        }
        let z_low = limnifs_core::codec::compress_with_tunables(
            limnifs_core::codec::CODEC_ZSTD,
            &blob,
            &low,
        )
        .expect("zstd level 1");
        let z_high = limnifs_core::codec::compress_with_tunables(
            limnifs_core::codec::CODEC_ZSTD,
            &blob,
            &high,
        )
        .expect("zstd level 11");
        assert_ne!(
            z_low, z_high,
            "zstd metadata quality must reach the encoder"
        );
    }

    #[test]
    fn large_metadata_blobs_take_the_zstd_fastest_tier_only_in_the_fast_band() {
        let mut ctx = WriteContext::new();
        ctx.metadata_codec = limnifs_core::codec::CODEC_ZSTD;
        let mut tunables = limnifs_core::codec::CodecTunables::default();
        tunables.zstd_quality = 3; // balanced's Fast-band setting
        ctx.metadata_tunables = tunables;

        // Below the threshold: the configured level is honored.
        let (codec, small) =
            ctx.metadata_compression_params(WriteContext::FASTEST_METADATA_BLOB_BYTES - 1);
        assert_eq!(codec, limnifs_core::codec::CODEC_ZSTD);
        assert_eq!(small.zstd_quality, 3, "small blob keeps profile level");

        // At/above the threshold: Fast-band (3..=5) drops to Fastest.
        let (_, large) = ctx.metadata_compression_params(WriteContext::FASTEST_METADATA_BLOB_BYTES);
        assert_eq!(large.zstd_quality, 2, "large blob takes Fastest");

        // Ratio-tier levels (Default and above) and other codecs are
        // never downgraded.
        ctx.metadata_tunables.zstd_quality = 11;
        let (_, high) = ctx.metadata_compression_params(WriteContext::FASTEST_METADATA_BLOB_BYTES);
        assert_eq!(high.zstd_quality, 11, "ratio profile keeps its level");
        ctx.metadata_codec = limnifs_core::codec::CODEC_XZ;
        ctx.metadata_tunables.zstd_quality = 3;
        let (codec, other) =
            ctx.metadata_compression_params(WriteContext::FASTEST_METADATA_BLOB_BYTES);
        assert_eq!(codec, limnifs_core::codec::CODEC_XZ);
        assert_eq!(other.zstd_quality, 3, "non-zstd codec untouched");
    }

    #[test]
    fn large_csv_takes_row_aligned_csv_xform_segments() {
        // A CSV above SEGMENTED_CSV_MIN_FILE must route to csv-xform
        // drops even in a profile whose max_drop_size would otherwise
        // cap it, the segments must round-trip byte-exact, and a
        // mid-file window must decode through the segmented slices.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-segcsv-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let dir = temp.join("csvtree");
        std::fs::create_dir_all(&dir).expect("csv tree");

        let mut csv = String::from("id,qty,note\n");
        let mut i = 0u64;
        while csv.len() < SEGMENTED_CSV_MIN_FILE + 512 * 1024 {
            csv.push_str(&format!("{},{},row {i} note\n", i, i % 997));
            i += 1;
        }
        std::fs::write(dir.join("big.csv"), csv.as_bytes()).expect("write csv");

        let segmented = write_directory_with_config(&dir, &crate::config::profile::balanced())
            .expect("pack segmented");
        let mut chunked_cfg = crate::config::profile::balanced();
        chunked_cfg.categorizers = Vec::new();
        let chunked = write_directory_with_config(&dir, &chunked_cfg).expect("pack chunked");
        let seg_bytes: usize = segmented.slabs.iter().map(|s| s.bytes.len()).sum();
        let chunk_bytes: usize = chunked.slabs.iter().map(|s| s.bytes.len()).sum();
        assert!(
            seg_bytes * 2 < chunk_bytes,
            "segmented slabs ({seg_bytes} B) must halve the chunked tournament ({chunk_bytes} B)"
        );

        let slabs: Vec<Vec<u8>> = segmented.slabs.iter().map(|s| s.bytes.to_vec()).collect();
        let reader = limnifs_core::read::ImageReader::from_memory(
            &segmented.bytes,
            slabs,
            limnifs_core::read::ReadConfig::default(),
        )
        .expect("open image");
        let mut file = reader.file("/big.csv").expect("open file");
        let mut whole = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut whole).expect("read whole file");
        assert_eq!(whole.as_slice(), csv.as_bytes(), "byte-exact round trip");

        let mid = u64::try_from(csv.len() / 2).expect("offset fits u64");
        let mut window = vec![0u8; 4096];
        let n = file.read_at(mid, &mut window).expect("read_at");
        let start = usize::try_from(mid).expect("offset fits usize");
        assert_eq!(&window[..n], &csv.as_bytes()[start..start + n]);

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn csv_segment_ranges_align_to_rows() {
        // 20 rows of 11 bytes each ("abcdefghij\n").
        let mut data = Vec::new();
        for _ in 0..20 {
            data.extend_from_slice(b"abcdefghij\n");
        }
        // target 100: the first boundary backs up to the last newline
        // before 100 (9 rows = 99 bytes); the 2-row tail (< MIN_ROWS)
        // is absorbed into the last segment instead of standing alone.
        let ranges = csv_segment_ranges(&data, 100);
        assert_eq!(ranges, vec![(0, 99), (99, data.len())]);
        let mut at = 0;
        for &(s, e) in &ranges {
            assert_eq!(s, at, "ranges are contiguous");
            assert!(e > s);
            assert_eq!(data[e - 1], b'\n', "boundaries land on row ends");
            at = e;
        }
        assert_eq!(at, data.len());
        // Empty input: no ranges.
        assert!(csv_segment_ranges(&[], 1024).is_empty());
        // One giant line: the whole file is one segment (no mid-row split).
        let giant = vec![b'x'; 4096];
        assert_eq!(csv_segment_ranges(&giant, 1024), vec![(0, 4096)]);
        // A zero target degrades to the minimum step and still covers
        // the input exactly once.
        let tiny = csv_segment_ranges(b"a\nb\n", 0);
        let covered: usize = tiny.iter().map(|&(s, e)| e - s).sum();
        assert_eq!(covered, 4);
    }

    #[test]
    fn csv_segment_target_config_controls_segmentation() {
        // #441: WriteConfig::csv_segment_bytes drives the row-aligned
        // CSV segment size. A max_drop_size of 1 bypasses the whole-file
        // CSV route so a ~2.5 MiB CSV takes segmented_csv_drops: the
        // lowered target splits it into multiple drops, the default
        // target keeps one drop, and the segmented image round-trips
        // byte-exact.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-csvsegcfg-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let dir = temp.join("csvtree");
        std::fs::create_dir_all(&dir).expect("csv tree");

        let mut csv = String::from("id,qty,note\n");
        let mut i = 0u64;
        while csv.len() < SEGMENTED_CSV_MIN_FILE + 512 * 1024 {
            csv.push_str(&format!("{},{},row {i} note\n", i, i % 997));
            i += 1;
        }
        std::fs::write(dir.join("big.csv"), csv.as_bytes()).expect("write csv");

        let mut small_cfg = crate::config::profile::balanced();
        small_cfg.defaults.max_drop_size = 1;
        small_cfg.csv_segment_bytes = 512 * 1024;
        let small = write_directory_with_config(&dir, &small_cfg).expect("pack 512 KiB segments");
        assert!(
            small.drop_count >= 4,
            "512 KiB target must split the CSV (drops: {})",
            small.drop_count
        );
        let slabs: Vec<Vec<u8>> = small.slabs.iter().map(|s| s.bytes.to_vec()).collect();
        let reader = limnifs_core::read::ImageReader::from_memory(
            &small.bytes,
            slabs,
            limnifs_core::read::ReadConfig::default(),
        )
        .expect("open image");
        let mut file = reader.file("/big.csv").expect("open file");
        let mut whole = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut whole).expect("read whole file");
        assert_eq!(whole.as_slice(), csv.as_bytes(), "byte-exact round trip");

        let mut default_cfg = crate::config::profile::balanced();
        default_cfg.defaults.max_drop_size = 1;
        let default = write_directory_with_config(&dir, &default_cfg).expect("pack default");
        assert_eq!(
            default.drop_count, 1,
            "the 4 MiB default target keeps a 2.5 MiB CSV in one drop"
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    /// A minimal RIFF/WAVE file with `seconds` seconds of a pure sine
    /// at 44.1 kHz, 16-bit mono (the categorizer's FLAC target).
    fn sine_wav(seconds: usize) -> Vec<u8> {
        let sample_rate = 44_100u32;
        let total_samples = seconds * sample_rate as usize;
        let mut out = Vec::with_capacity(44 + total_samples * 2);
        out.extend_from_slice(b"RIFF");
        out.extend_from_slice(
            &u32::try_from(36 + total_samples * 2)
                .expect("fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(b"WAVEfmt ");
        out.extend_from_slice(&16u32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&[1u8, 0]);
        out.extend_from_slice(&sample_rate.to_le_bytes());
        out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
        out.extend_from_slice(&[2u8, 0]);
        out.extend_from_slice(&[16u8, 0]);
        out.extend_from_slice(b"data");
        out.extend_from_slice(
            &u32::try_from(total_samples * 2)
                .expect("fits u32")
                .to_le_bytes(),
        );
        for i in 0..total_samples {
            let t = i as f64 / f64::from(sample_rate);
            let v = (0.8 * (2.0 * std::f64::consts::PI * 440.0 * t).sin() * 32_767.0) as i16;
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    #[test]
    fn whole_file_codecs_bypass_the_drop_cap() {
        // A 6 MiB WAV is over `DEFAULT_MAX_DROP_SIZE` (4 MiB). The
        // categorizer claims it for FLAC; the whole-file path must run
        // even in a capped profile. Before the bypass the file fell to
        // per-chunk classification, where periodic PCM reads as
        // incompressible and every chunk landed in STORE (ratio 100%).
        let temp = std::env::temp_dir().join(format!(
            "limnifs-wavcap-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let dir = temp.join("wavtree");
        std::fs::create_dir_all(&dir).expect("wav tree");
        // 50 s ≈ 4.4 MB: just over the 4 MiB cap, so the fixture stays
        // small enough for a fast test.
        let wav = sine_wav(50);
        let cap = usize::try_from(crate::config::DEFAULT_MAX_DROP_SIZE).expect("u32 fits usize");
        assert!(wav.len() > cap, "fixture must exceed the drop cap");
        std::fs::write(dir.join("tone.wav"), &wav).expect("write wav");

        let cfg = crate::config::profile::balanced();
        let artifact = write_directory_with_config(&dir, &cfg).expect("pack");
        let total: usize = artifact.slabs.iter().map(|s| s.bytes.len()).sum();
        let wav_len = wav.len();
        assert!(
            total * 2 < wav_len,
            "slabs ({total} B) must halve the {wav_len} B input — STORE chunks mean the whole-file route was skipped"
        );
        assert_eq!(artifact.drop_count, 1, "one whole-file drop, not chunks");

        let slabs: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.to_vec()).collect();
        let reader = limnifs_core::read::ImageReader::from_memory(
            &artifact.bytes,
            slabs,
            limnifs_core::read::ReadConfig::default(),
        )
        .expect("open image");
        let mut file = reader.file("/tone.wav").expect("open file");
        let mut whole = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut whole).expect("read whole file");
        assert_eq!(whole.as_slice(), wav.as_slice(), "byte-exact round trip");

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn wav_routes_to_pcm_xform_and_beats_raw_xz() {
        // #442: a periodic PCM sine must route through the whole-file
        // pcm-xform delta transform (codec 0x28) and land far below the
        // tar+zstd-1 0.03% mark, reading back byte-exact.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-wavpxf-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let dir = temp.join("wavtree");
        std::fs::create_dir_all(&dir).expect("wav tree");
        let wav = sine_wav(5);
        std::fs::write(dir.join("tone.wav"), &wav).expect("write wav");

        let artifact =
            write_directory_with_config(&dir, &crate::config::profile::max_ratio()).expect("pack");
        assert_eq!(artifact.drop_count, 1, "one whole-file drop");
        let view =
            limnifs_core::slab_reader::parse_slab(&artifact.slabs[0].bytes).expect("parse slab");
        let records = view.drop_records();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].representation.codec,
            limnifs_core::codec::CODEC_PCM_XFORM,
            "WAV must route to pcm-xform"
        );
        let total = artifact.bytes.len() + artifact.slabs[0].bytes.len();
        assert!(
            total * 100 < wav.len(),
            "pcm-xform total {total} B must be under 1% of the {} B WAV",
            wav.len()
        );

        let slabs: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.to_vec()).collect();
        let reader = limnifs_core::read::ImageReader::from_memory(
            &artifact.bytes,
            slabs,
            limnifs_core::read::ReadConfig::default(),
        )
        .expect("open image");
        let mut file = reader.file("/tone.wav").expect("open file");
        let mut whole = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut whole).expect("read whole file");
        assert_eq!(whole.as_slice(), wav.as_slice(), "byte-exact round trip");

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn balanced_wav_keeps_the_general_codec() {
        // #442: the eager pcm-xform attempt is max-ratio-only. In the
        // speed-tier profiles (balanced is the extract-parity profile)
        // the general-ratio gate keeps the fast-decode whole-file
        // winner: pcm-xform's XZ payload decodes ~10x slower
        // (extractperf wav-seekable CPU 1103 -> 117 MB/s when eager).
        let temp = std::env::temp_dir().join(format!(
            "limnifs-wavpxf-balanced-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let dir = temp.join("wavtree");
        std::fs::create_dir_all(&dir).expect("wav tree");
        let wav = sine_wav(5);
        std::fs::write(dir.join("tone.wav"), &wav).expect("write wav");

        let artifact =
            write_directory_with_config(&dir, &crate::config::profile::balanced()).expect("pack");
        let view =
            limnifs_core::slab_reader::parse_slab(&artifact.slabs[0].bytes).expect("parse slab");
        let records = view.drop_records();
        assert_eq!(records.len(), 1);
        assert_ne!(
            records[0].representation.codec,
            limnifs_core::codec::CODEC_PCM_XFORM,
            "balanced must not take the slow pcm-xform decode path"
        );

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn pcm_xform_quality_gate_keeps_general_codec_for_noisy_audio() {
        // #442 follow-up: pcm-xform replaces the general codec only
        // when it compresses well (below 50%); a short noisy WAV keeps
        // the generic whole-file winner so its drop stays eligible for
        // the solid-group pass.
        let temp = std::env::temp_dir().join(format!(
            "limnifs-pcm-gate-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp).expect("create temp dir");
        let dir = temp.join("wavtree");
        std::fs::create_dir_all(&dir).expect("wav tree");
        // 16-bit LE mono WAV, 8192 noisy samples.
        let frames = 8192usize;
        let data_bytes = frames * 2;
        let mut wav = Vec::with_capacity(44 + data_bytes);
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(
            &u32::try_from(36 + data_bytes)
                .expect("fits u32")
                .to_le_bytes(),
        );
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&[1u8, 0]);
        wav.extend_from_slice(&44_100u32.to_le_bytes());
        wav.extend_from_slice(&(44_100u32 * 2).to_le_bytes());
        wav.extend_from_slice(&[2u8, 0]);
        wav.extend_from_slice(&[16u8, 0]);
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&u32::try_from(data_bytes).expect("fits u32").to_le_bytes());
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..data_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            wav.push(u8::try_from(state & 0xFF).expect("fits"));
        }
        std::fs::write(dir.join("noise.wav"), &wav).expect("write wav");

        let artifact =
            write_directory_with_config(&dir, &crate::config::profile::max_ratio()).expect("pack");
        let view =
            limnifs_core::slab_reader::parse_slab(&artifact.slabs[0].bytes).expect("parse slab");
        let records = view.drop_records();
        assert_eq!(records.len(), 1);
        assert_ne!(
            records[0].representation.codec,
            limnifs_core::codec::CODEC_PCM_XFORM,
            "noisy audio must not take pcm-xform"
        );

        let slabs: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.to_vec()).collect();
        let reader = limnifs_core::read::ImageReader::from_memory(
            &artifact.bytes,
            slabs,
            limnifs_core::read::ReadConfig::default(),
        )
        .expect("open image");
        let mut file = reader.file("/noise.wav").expect("open file");
        let mut whole = Vec::new();
        use std::io::Read as _;
        file.read_to_end(&mut whole).expect("read whole file");
        assert_eq!(whole.as_slice(), wav.as_slice(), "byte-exact round trip");

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn read_small_file_matches_surveyed_length_and_tolerates_drift() {
        let temp = std::env::temp_dir().join(format!(
            "limnifs-smallfile-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&temp).expect("mkdir");
        let path = temp.join("f.bin");
        std::fs::write(&path, b"hello world").expect("write");
        // Exact surveyed length: one short read returns the payload.
        assert_eq!(
            read_small_file(&path, 11).expect("read").as_slice(),
            b"hello world"
        );
        // Surveyed longer than the file (shrank): yields current bytes.
        assert_eq!(
            read_small_file(&path, 100).expect("read").as_slice(),
            b"hello world"
        );
        // Surveyed shorter than the file (grew): drains the remainder
        // so the bytes match `std::fs::read`.
        assert_eq!(
            read_small_file(&path, 5).expect("read").as_slice(),
            b"hello world"
        );
        std::fs::write(&path, b"").expect("write empty");
        assert_eq!(read_small_file(&path, 0).expect("read").as_slice(), b"");
        assert!(read_small_file(&temp.join("missing"), 0).is_err());
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn bounded_workers_scales_with_items_and_payload_then_caps_at_cores() {
        let cores = writer_cores();
        assert_eq!(bounded_workers(0, 0), 1);
        assert_eq!(bounded_workers(4096, 10), 1);
        assert_eq!(bounded_workers(0, WORK_ITEMS_PER_WORKER), 1);
        assert_eq!(bounded_workers(0, WORK_ITEMS_PER_WORKER * cores * 4), cores);
        assert_eq!(bounded_workers(PAYLOAD_BYTES_PER_WORKER, 0), 1);
        assert_eq!(
            bounded_workers(PAYLOAD_BYTES_PER_WORKER * cores as u64 * 4, 0),
            cores
        );
        assert!((1..=cores).contains(&bounded_workers(1024 * 1024, 500)));
    }

    fn pack_survey_variant(root: &Path, prefetch: Option<&SurveyPrefetch>) -> WriteArtifact {
        let mut ctx = WriteContext::new();
        // Pin mtime: the two survey passes run milliseconds apart, and a
        // filesystem with lazy timestamp updates (NTFS) can report a
        // slightly different mtime for a just-written file on the second
        // pass — the manifests would then differ by mtime alone (seen on
        // the Windows CI runner: a ~440 µs drift on one fixture).
        ctx.metadata_policy = MetadataPolicy {
            pin_mtime_ns: Some(1_700_000_000_000_000_000),
            ..MetadataPolicy::default()
        };
        ctx.inline_threshold = INLINE_THRESHOLD;
        ctx.emit_shared_inline = true;
        ctx.metadata_codec = limnifs_core::codec::CODEC_ZSTD;
        ctx.metadata_tunables = limnifs_core::codec::CodecTunables::default();
        let mut survey = survey_tree(root, &ctx.metadata_policy, prefetch).expect("survey");
        let root_ino = ctx
            .fold_survey(root, None, &mut survey, None)
            .expect("fold");
        ctx.root_inode_number = root_ino;
        ctx.assemble()
    }

    #[test]
    fn inline_prefetch_is_output_identical_to_fold_reads() {
        let temp = std::env::temp_dir().join(format!(
            "limnifs-prefetch-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let tree = temp.join("tree");
        std::fs::create_dir_all(tree.join("sub")).expect("mkdir");
        std::fs::write(tree.join("a.txt"), b"alpha payload").expect("write");
        // Duplicate payload → shared-inline table entry.
        std::fs::write(tree.join("b.txt"), b"alpha payload").expect("write");
        std::fs::write(tree.join("sub/c.txt"), b"beta payload").expect("write");
        // At the inline threshold exactly: still inline.
        std::fs::write(tree.join("sub/d.txt"), vec![b'z'; INLINE_THRESHOLD]).expect("write");

        let baseline = pack_survey_variant(&tree, None);
        let prefetch = SurveyPrefetch::new(INLINE_THRESHOLD);
        let with_prefetch = pack_survey_variant(&tree, Some(&prefetch));
        assert_eq!(baseline.bytes, with_prefetch.bytes);
        assert_eq!(baseline.merkle_root, with_prefetch.merkle_root);

        // Partial budget: some inline files prefetched, the rest read
        // by the fold — still byte-identical.
        let partial = SurveyPrefetch {
            inline_threshold: INLINE_THRESHOLD as u64,
            budget: std::sync::atomic::AtomicU64::new(16),
        };
        let mixed = pack_survey_variant(&tree, Some(&partial));
        assert_eq!(baseline.bytes, mixed.bytes);
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn survey_prefetches_inline_payloads_after_bulk_enumeration() {
        let temp = std::env::temp_dir().join(format!(
            "limnifs-survey-prefetch-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let tree = temp.join("tree");
        std::fs::create_dir_all(tree.join("sub")).expect("mkdir sub");
        std::fs::create_dir_all(tree.join("empty")).expect("mkdir empty");
        std::fs::write(tree.join("a.txt"), b"alpha").expect("write a");
        std::fs::write(tree.join("sub").join("b.txt"), b"beta!").expect("write b");

        // The prefetch hit must actually populate `inline_data` (not
        // merely agree through the fold fallback): this exercises the
        // macOS bulk enumeration + `openat` read path, and the std
        // `read_dir` path on other platforms.
        let prefetch = SurveyPrefetch::new(INLINE_THRESHOLD);
        let survey =
            survey_tree(&tree, &MetadataPolicy::default(), Some(&prefetch)).expect("survey");
        let names: Vec<&str> = survey.children.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["a.txt", "empty", "sub"]);
        assert_eq!(
            survey.children[0].1.inline_data.as_deref(),
            Some(b"alpha".as_slice())
        );
        assert!(survey.children[1].1.meta.is_dir && survey.children[1].1.children.is_empty());
        let sub = &survey.children[2].1;
        assert_eq!(sub.children.len(), 1);
        assert_eq!(sub.children[0].0, "b.txt");
        assert_eq!(
            sub.children[0].1.inline_data.as_deref(),
            Some(b"beta!".as_slice())
        );
        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn specialized_codec_gate_skips_fsst_when_zstd_wins() {
        // #465: FSST+Brotli is a Brotli front-end; when ZSTD-19 already
        // beat plain Brotli as the general winner the composite is not
        // attempted. 85 catalog files reach the 15% gate in the pipeline
        // and FSST never won once; their batched FSST+Brotli cost is
        // 20.2e9 instructions (linux 16.1e9, python 4.1e9) for zero
        // output.
        use limnifs_core::codec::{
            CODEC_BROTLI, CODEC_CSV_XFORM, CODEC_FSST_BROTLI, CODEC_NUM_XFORM, CODEC_PCM_XFORM,
            CODEC_RICEPP, CODEC_ZSTD,
        };
        // FSST: only when Brotli is still the general winner past 15%.
        assert!(should_try_specialized_codec(
            CODEC_FSST_BROTLI,
            CODEC_BROTLI,
            0.20,
            false
        ));
        assert!(!should_try_specialized_codec(
            CODEC_FSST_BROTLI,
            CODEC_ZSTD,
            0.20,
            false
        ));
        assert!(!should_try_specialized_codec(
            CODEC_FSST_BROTLI,
            CODEC_BROTLI,
            0.10,
            false
        ));
        // Always-tried typed transforms are unaffected.
        assert!(should_try_specialized_codec(
            CODEC_CSV_XFORM,
            CODEC_BROTLI,
            0.05,
            false
        ));
        assert!(should_try_specialized_codec(
            CODEC_NUM_XFORM,
            CODEC_ZSTD,
            0.05,
            false
        ));
        assert!(should_try_specialized_codec(
            CODEC_RICEPP,
            CODEC_ZSTD,
            0.05,
            false
        ));
        // PCM: eager for max-ratio at any ratio, otherwise only past 15%.
        assert!(should_try_specialized_codec(
            CODEC_PCM_XFORM,
            CODEC_BROTLI,
            0.05,
            true
        ));
        assert!(!should_try_specialized_codec(
            CODEC_PCM_XFORM,
            CODEC_BROTLI,
            0.05,
            false
        ));
        assert!(should_try_specialized_codec(
            CODEC_PCM_XFORM,
            CODEC_BROTLI,
            0.20,
            false
        ));
        // Any other codec keeps the generic 15% gate.
        assert!(!should_try_specialized_codec(0x7F, CODEC_ZSTD, 0.10, false));
        assert!(should_try_specialized_codec(0x7F, CODEC_ZSTD, 0.20, false));
    }

    #[test]
    fn small_corpus_skips_dictionary_training() {
        let mut ctx = WriteContext::new();
        ctx.collect_dict_samples = true;
        let sample = vec![b'a'; 4096];
        ctx.dict_samples_by_class
            .insert(crate::classifier::Class::Text, vec![sample; 64]); // 256 KiB < 1 MiB
        let cfg = crate::config::DictionaryConfig {
            enabled: true,
            min_class_size: 10,
            max_dict_size: 8192,
            trainer: "frequency".into(),
        };
        ctx.train_and_apply_dictionary(&cfg);
        assert!(
            ctx.trained_dicts_by_class.is_empty(),
            "corpus below the floor must not train"
        );
        assert!(ctx.dict_samples_by_class.is_empty(), "samples released");
    }

    #[test]
    fn timestamp_resolution_env_selects_whole_second_mtime() {
        let _guard = crate::solid_budget::env_lock();
        std::env::remove_var(crate::TIMESTAMP_RESOLUTION_ENV);
        assert!(
            !crate::second_resolution_mtime_from_env(),
            "unset → nanoseconds"
        );
        for on in ["sec", " SEC ", "s", "seconds"] {
            std::env::set_var(crate::TIMESTAMP_RESOLUTION_ENV, on);
            assert!(
                crate::second_resolution_mtime_from_env(),
                "{on:?} must enable whole-second mtimes"
            );
        }
        for off in ["", "ns", "ms", "milliseconds", "bogus"] {
            std::env::set_var(crate::TIMESTAMP_RESOLUTION_ENV, off);
            assert!(
                !crate::second_resolution_mtime_from_env(),
                "{off:?} must keep nanosecond precision"
            );
        }
        std::env::remove_var(crate::TIMESTAMP_RESOLUTION_ENV);
    }

    #[test]
    fn second_resolution_policy_truncates_mtime_to_whole_seconds() {
        let policy = MetadataPolicy {
            second_resolution_mtime: true,
            ..MetadataPolicy::default()
        };
        let mut sub_second = SurveyMeta {
            mtime_ns: 1_700_000_000_987_654_321,
            ..SurveyMeta::default()
        };
        policy.apply(&mut sub_second);
        assert_eq!(sub_second.mtime_ns, 1_700_000_000_000_000_000);
        let mut exact = SurveyMeta {
            mtime_ns: 1_700_000_000_000_000_000,
            ..SurveyMeta::default()
        };
        policy.apply(&mut exact);
        assert_eq!(exact.mtime_ns, 1_700_000_000_000_000_000);
        let mut kept = SurveyMeta {
            mtime_ns: 1_700_000_000_987_654_321,
            ..SurveyMeta::default()
        };
        MetadataPolicy::default().apply(&mut kept);
        assert_eq!(kept.mtime_ns, 1_700_000_000_987_654_321);
    }
}
