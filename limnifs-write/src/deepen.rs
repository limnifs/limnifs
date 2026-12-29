//! Deepen — staged-compression re-encode pass.
//!
//! Staged compression is a headline format property: write fast
//! (LZ4 / balanced), deepen later (zstd / xz / brotli). Deepening
//! decodes every drop in the image's slabs, recompresses the
//! plaintext under a target profile's per-class policy, and re-emits
//! the slabs with the same `DropId`s. Identity is unchanged, so the
//! metadata blob and every slice map stay byte-identical; readers
//! remain tier-agnostic and never wait for deepening.
//!
//! ## What changes and what does not
//!
//! - **Identity (`DropId`)**: never changes — the id is the BLAKE3 of
//!   the drop's plaintext, which the pass verifies before re-encoding.
//! - **Metadata reference**: copied verbatim. Slice maps address the
//!   same drop ids and the same plaintext sub-ranges.
//! - **Slab representation**: each drop's stored bytes and codec are
//!   replaced only when the target policy produces a strictly smaller
//!   representation (the stored-bytes total is monotonically
//!   non-increasing). A drop whose target encoding does not shrink
//!   keeps its existing bytes, codec, dictionary id, and flags.
//! - **Slabs**: re-encoded per input slab, in record order, with new
//!   content-derived locators (`slab-<ordinal>-<hash8>.bin`). The slab
//!   index is rebuilt; the manifest root is recomputed exactly as
//!   [`limnifs_core::verify::manifest_root`] derives it.
//! - **History**: the existing history entries are preserved and a
//!   [`HistoryOp::Deepen`] entry is appended with the source manifest
//!   root as its input and the profile name as its params (timestamp
//!   0, matching the writer's deterministic build entry).
//! - **Trailer**: profile descriptor, vault ref, delta linkage, and
//!   unknown trailing bytes are preserved. Slab hints are remapped to
//!   the new slab ids and lengths. The dictionary section is kept only
//!   when a kept (not recompressed) drop still references it;
//!   recompressed drops never use a dictionary.
//!
//! ## Out of scope (fail closed)
//!
//! Erasure-coded images (feature flag `0x0001`, per-slab parity
//! sidecars) and AEAD-sealed slabs cannot be re-encoded without
//! their parity/key material; deepening rejects them with
//! [`DeepenError::Unsupported`] rather than emit an invalid image.
//!
//! See issue #467.

use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use limnifs_core::dictionary_section::{parse_dictionary_section_any, ParsedDictionarySection};
use limnifs_core::drop_record::NO_DICT;
use limnifs_core::verify::WRITER_DELTA_LINKAGE_LEN;
use limnifs_core::{
    encode_feature_flags, encode_history, encode_slab_hints, hash_section, parse_dms_policy,
    parse_feature_flags_section, parse_history, parse_manifest_header, parse_metadata_reference,
    parse_slab, parse_slab_index, CoreError, FeatureFlags, HistoryEntry, HistoryOp, ManifestCursor,
    SlabHints, SlabIndex, FEATURE_FLAG_DMS, FEATURE_FLAG_EC, SLAB_INDEX_SECTION_VERSION,
};
use limnifs_format::{ManifestRoot, SlabId};

use crate::classifier::Classifier;
use crate::config::WriteConfig;
use crate::SlabArtifact;

/// Resolves a `dict_id` while deepening: installed dictionary bytes
/// (v1 inline / v2-v3 ZSTD drops) or a version-3 warm-start prefix
/// view derived from the source drop's plaintext (looked up through
/// the parsed slab views; chains recurse depth-bounded).
struct DictResolver<'a> {
    dicts: HashMap<u8, Vec<u8>>,
    prefixes: HashMap<u8, limnifs_core::dictionary_section::PrefixSource>,
    views: &'a [limnifs_core::SlabView<'a>],
}

impl DictResolver<'_> {
    fn lookup(&self, id: u8, depth: usize) -> Option<Vec<u8>> {
        if let Some(bytes) = self.dicts.get(&id) {
            return Some(bytes.clone());
        }
        if depth > 64 {
            return None;
        }
        let entry = *self.prefixes.get(&id)?;
        let plain = self.plaintext(&entry.source_drop_id, depth + 1)?;
        if hash_section(&plain) != entry.source_drop_id {
            return None;
        }
        limnifs_core::codec::derive_prefix(entry.codec_id, &plain)
    }

    fn plaintext(&self, drop_id: &[u8; 32], depth: usize) -> Option<Vec<u8>> {
        for view in self.views {
            if let Some(decoded) =
                view.plaintext_for_with_dict_lookup(drop_id, &|id| self.lookup(id, depth))
            {
                return decoded.ok();
            }
        }
        None
    }
}

/// Error during a deepen pass.
#[derive(Debug)]
pub enum DeepenError {
    /// A manifest section or slab failed to parse / decompress.
    Core(CoreError),
    /// The target [`WriteConfig`] is invalid (unknown codec name, ...).
    Config(String),
    /// The image uses a feature the deepen pass cannot re-encode
    /// safely (erasure coding, sealed slabs, ...).
    Unsupported(String),
    /// Number of slab buffers does not match the manifest's slab index.
    SlabCountMismatch { manifest: usize, provided: usize },
    /// The slab bytes passed for an index entry do not carry the
    /// `SlabId` the manifest declares.
    SlabMismatch {
        index: usize,
        expected: SlabId,
        found: Option<SlabId>,
    },
    /// A decoded drop's plaintext does not hash to its declared id —
    /// the source image is corrupt and must not be deepened.
    DropHashMismatch { drop_id: [u8; 32] },
}

impl std::fmt::Display for DeepenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(e) => write!(f, "{e}"),
            Self::Config(msg) => write!(f, "config: {msg}"),
            Self::Unsupported(msg) => write!(f, "unsupported: {msg}"),
            Self::SlabCountMismatch { manifest, provided } => write!(
                f,
                "manifest slab index has {manifest} entries but {provided} slab buffers were provided"
            ),
            Self::SlabMismatch {
                index,
                expected,
                found,
            } => write!(
                f,
                "slab {index}: manifest declares slab_id {expected:?}, bytes carry {found:?}"
            ),
            Self::DropHashMismatch { drop_id } => write!(
                f,
                "drop {:02x?} plaintext does not hash to its declared DropId",
                &drop_id[..4]
            ),
        }
    }
}

impl std::error::Error for DeepenError {}

impl From<CoreError> for DeepenError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

/// Result of a deepen pass.
#[derive(Clone, Debug)]
pub struct DeepenResult {
    /// Replacement manifest bytes (same header / metadata reference,
    /// rebuilt slab index and history, root committed by the writer's
    /// Merkle layout).
    pub manifest_bytes: Vec<u8>,
    /// New manifest root.
    pub merkle_root: ManifestRoot,
    /// Source manifest root (recorded as the `Deepen` history input).
    pub previous_root: ManifestRoot,
    /// Replacement slabs, in manifest slab-index order. Callers write
    /// each `bytes` to its `locator` next to the manifest.
    pub slabs: Vec<SlabArtifact>,
    /// Drop records seen across the input slabs.
    pub drop_count: usize,
    /// Drops whose stored representation was replaced by the target
    /// policy's encoding.
    pub recompressed_drops: usize,
    /// Sum of `len_in_window` (stored payload bytes) before / after.
    pub stored_bytes_before: u64,
    pub stored_bytes_after: u64,
    /// Per-codec drop counts before / after, sorted by codec id.
    pub codecs_before: Vec<(u8, u32)>,
    pub codecs_after: Vec<(u8, u32)>,
}

/// A drop ready for slab re-encoding.
struct DeepenDrop {
    id: [u8; 32],
    plaintext_len: u32,
    codec: u8,
    payload: Vec<u8>,
    dict_id: u8,
    flags: u8,
}

/// Per-record output of the parallel decode / recompress pass.
struct ReencodedDrop {
    id: [u8; 32],
    plaintext_len: u32,
    codec: u8,
    payload: Vec<u8>,
    dict_id: u8,
    flags: u8,
    recompressed: bool,
    codec_before: u8,
    stored_before: u64,
    stored_after: u64,
}

/// Optional manifest trailer sections, parsed with the same probe
/// chain [`limnifs_core::verify::manifest_root`] uses. Raw bytes are
/// kept so untouched sections are re-emitted verbatim.
#[derive(Default)]
struct TrailerParts {
    profile: Option<Vec<u8>>,
    dictionary: Option<ParsedDictionarySection>,
    dictionary_raw: Option<Vec<u8>>,
    hints: Option<SlabHints>,
    vault: Option<Vec<u8>>,
    delta: Option<Vec<u8>>,
    /// Unexplained trailer bytes (none for writer-produced images);
    /// preserved verbatim before the delta linkage tail.
    other: Vec<u8>,
}

/// Strict slab-hints probe: every hint's `slab_id` must resolve in
/// the (old) slab index. Mirrors `verify::probe_hints_strict` so a
/// misparse of the profile / dictionary / delta bytes is rejected.
fn probe_hints_strict(
    trailer: &[u8],
    offset: usize,
    slab_index: &SlabIndex,
) -> Option<(SlabHints, usize)> {
    if offset >= trailer.len() {
        return None;
    }
    let mut probe = ManifestCursor::new(&trailer[offset..]);
    let hints = limnifs_core::parse_slab_hints(&mut probe).ok()?;
    if hints
        .entries
        .iter()
        .any(|entry| slab_index.find(&entry.slab_id).is_none())
    {
        return None;
    }
    Some((hints, offset + probe.position()))
}

/// Split the optional trailer into its sections (see module docs).
fn parse_trailer(trailer: &[u8], flags: &FeatureFlags, slab_index: &SlabIndex) -> TrailerParts {
    let mut parts = TrailerParts::default();
    let has_vault_ref = flags
        .get(limnifs_core::vault::FEATURE_FLAG_VAULT_REF)
        .is_some();
    let mut offset = 0usize;

    // Flag-gated VaultRef exact-tail case (thin manifests).
    if has_vault_ref
        && trailer.len().saturating_sub(offset) == limnifs_core::vault::VAULT_REF_SECTION_LEN
    {
        let mut probe = ManifestCursor::new(&trailer[offset..]);
        if limnifs_core::vault::parse_vault_ref(&mut probe).is_ok() {
            let end = offset + probe.position();
            parts.vault = Some(trailer[offset..end].to_vec());
            offset = end;
        }
    }
    // Slab hints first (strict), then profile, dictionary, hints,
    // vault, delta — the verify::manifest_root probe order.
    if let Some((hints, end)) = probe_hints_strict(trailer, offset, slab_index) {
        push_hints(&mut parts, hints);
        offset = end;
    }
    if offset < trailer.len() {
        let mut probe = ManifestCursor::new(&trailer[offset..]);
        if limnifs_core::profile_descriptor::parse_profile_descriptor(&mut probe).is_ok() {
            let end = offset + probe.position();
            parts.profile = Some(trailer[offset..end].to_vec());
            offset = end;
        }
    }
    if offset < trailer.len() {
        let mut probe = ManifestCursor::new(&trailer[offset..]);
        if let Ok(dict) = parse_dictionary_section_any(&mut probe) {
            let end = offset + probe.position();
            parts.dictionary_raw = Some(trailer[offset..end].to_vec());
            parts.dictionary = Some(dict);
            offset = end;
        }
    }
    if let Some((hints, end)) = probe_hints_strict(trailer, offset, slab_index) {
        push_hints(&mut parts, hints);
        offset = end;
    }
    if has_vault_ref && offset < trailer.len() {
        let mut probe = ManifestCursor::new(&trailer[offset..]);
        if limnifs_core::vault::parse_vault_ref(&mut probe).is_ok() {
            let end = offset + probe.position();
            parts.vault = Some(trailer[offset..end].to_vec());
            offset = end;
        }
    }
    let mut delta_range: Option<Range<usize>> = None;
    if offset < trailer.len() {
        let mut probe = ManifestCursor::new(&trailer[offset..]);
        if limnifs_core::delta_linkage::parse_delta_linkage(&mut probe).is_ok()
            && offset + probe.position() == trailer.len()
        {
            delta_range = Some(offset..trailer.len());
        }
    }
    if delta_range.is_none() && offset < trailer.len() && trailer.len() >= WRITER_DELTA_LINKAGE_LEN
    {
        let tail = trailer.len() - WRITER_DELTA_LINKAGE_LEN;
        let mut probe = ManifestCursor::new(&trailer[tail..]);
        if limnifs_core::delta_linkage::parse_delta_linkage(&mut probe).is_ok()
            && probe.position() == WRITER_DELTA_LINKAGE_LEN
        {
            delta_range = Some(tail..trailer.len());
        }
    }
    match delta_range {
        Some(range) => {
            if range.start > offset {
                parts.other = trailer[offset..range.start].to_vec();
            }
            parts.delta = Some(trailer[range].to_vec());
        }
        None => {
            if offset < trailer.len() {
                parts.other = trailer[offset..].to_vec();
            }
        }
    }
    parts
}

fn push_hints(parts: &mut TrailerParts, hints: SlabHints) {
    match &mut parts.hints {
        Some(existing) => existing.entries.extend(hints.entries),
        None => parts.hints = Some(hints),
    }
}

/// Encode one replacement slab from re-encoded drops, using the
/// writer's on-wire slab layout (50-byte drop records + solid window +
/// content-derived `SlabId` and locator).
fn encode_deepened_slab(ordinal: u64, drops: &[DeepenDrop]) -> SlabArtifact {
    let mut drop_records = Vec::with_capacity(drops.len() * limnifs_core::DROP_RECORD_LEN);
    let mut solid_window = Vec::new();
    let mut drop_ids = Vec::with_capacity(drops.len());

    for drop in drops {
        let window_len = u32::try_from(drop.payload.len()).unwrap_or(u32::MAX);
        let offset = u32::try_from(solid_window.len()).unwrap_or(u32::MAX);
        drop_records.extend_from_slice(&drop.id);
        drop_records.extend_from_slice(&drop.plaintext_len.to_le_bytes());
        drop_records.extend_from_slice(&[drop.codec, 0x00, 0x00]); // (codec, aead=0, ec=0)
        drop_records.push(0x00); // solid_window_index
        drop_records.extend_from_slice(&offset.to_le_bytes());
        drop_records.extend_from_slice(&window_len.to_le_bytes());
        drop_records.push(drop.dict_id);
        drop_records.push(drop.flags);
        solid_window.extend_from_slice(&drop.payload);
        drop_ids.push(drop.id);
    }

    let slab_content = [&drop_records[..], &solid_window[..]].concat();
    let slab_hash = hash_section(&slab_content);
    let slab_id = SlabId::new(ordinal, slab_hash);

    let total_length = limnifs_core::SLAB_HEADER_LEN + slab_content.len();
    let mut slab_bytes = Vec::with_capacity(total_length);
    slab_bytes.extend_from_slice(b"LIM1");
    slab_bytes.extend_from_slice(&1u16.to_le_bytes()); // slab format version
    slab_bytes.extend_from_slice(&slab_id.to_bytes());
    slab_bytes.extend_from_slice(
        &u64::try_from(total_length)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    slab_bytes.push(0x00); // ec_descriptor
    slab_bytes.push(0x00); // crypto_hint
    slab_bytes.extend_from_slice(&slab_content);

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

/// Deepen an image: recompress every drop in its slabs under the
/// target profile's per-class codec policy.
///
/// `slab_bytes` must carry one slab buffer per entry of the manifest's
/// slab index, in index order (a slab header whose [`SlabId`] does
/// not match its index entry is rejected). `profile_name` is recorded
/// verbatim in the appended [`HistoryOp::Deepen`] params blob.
///
/// # Errors
///
/// - [`DeepenError::Core`] if a manifest section or slab fails to
///   parse or decompress.
/// - [`DeepenError::Config`] if `config` names an unknown codec.
/// - [`DeepenError::Unsupported`] for erasure-coded / sealed images.
/// - [`DeepenError::SlabMismatch`] when the slab buffers do not match
///   the manifest's slab index.
/// - [`DeepenError::DropHashMismatch`] when a decoded drop does not
///   hash to its declared `DropId`.
pub fn deepen_image(
    manifest_bytes: &[u8],
    slab_bytes: &[&[u8]],
    config: &WriteConfig,
    profile_name: Option<&str>,
) -> Result<DeepenResult, DeepenError> {
    // 1. Parse the manifest's required sections.
    let mut cursor = ManifestCursor::new(manifest_bytes);
    let _header = parse_manifest_header(&mut cursor)?;
    let header_end = cursor.position();

    let flags = parse_feature_flags_section(&mut cursor)?;

    let meta_start = cursor.position();
    let _meta_ref = parse_metadata_reference(&mut cursor)?;
    let meta_end = cursor.position();

    let _slab_index_start = cursor.position();
    let slab_index = parse_slab_index(&mut cursor)?;

    if flags.get(FEATURE_FLAG_EC).is_some() {
        return Err(DeepenError::Unsupported(
            "erasure-coded images (feature flag 0x0001) cannot be deepened: \
             parity sidecars would need re-encoding"
                .into(),
        ));
    }
    let mid_start = cursor.position();
    if flags.get(FEATURE_FLAG_DMS).is_some() {
        let _ = parse_dms_policy(&mut cursor)?;
    }
    let mid_end = cursor.position();

    let _history_start = cursor.position();
    let history = parse_history(&mut cursor)?;
    let history_end = cursor.position();

    let trailer = &manifest_bytes[history_end..];
    let parts = parse_trailer(trailer, &flags, &slab_index);

    let previous_root = limnifs_core::verify::manifest_root(manifest_bytes)?.root;

    if slab_index.len() != slab_bytes.len() {
        return Err(DeepenError::SlabCountMismatch {
            manifest: slab_index.len(),
            provided: slab_bytes.len(),
        });
    }

    // 2. Build the target profile's class policy.
    let classifier = Classifier;
    let text_codec = config
        .text_codec_id()
        .map_err(|e| DeepenError::Config(e.to_string()))?;
    let binary_codec = config
        .binary_codec_id()
        .map_err(|e| DeepenError::Config(e.to_string()))?;
    let tunables = config.to_core_tunables();
    let tournament = crate::tournament_spec_from_config(config)
        .map_err(|e| DeepenError::Config(e.to_string()))?;
    let seekable = config.defaults.seekable_policy();

    // Dictionary resolution for decoding dict-aided drops in the
    // source slabs: version-1 inline bytes, version-2/3 dictionary
    // drops (resolved through the source slabs with the same DropId
    // verification the reader runs), and version-3 warm-start prefix
    // sources (#557), whose canonical prefix views are derived from
    // the source drop's plaintext on lookup.
    let views: Vec<limnifs_core::SlabView<'_>> = slab_bytes
        .iter()
        .map(|bytes| parse_slab(bytes))
        .collect::<Result<Vec<_>, _>>()?;
    let (dict_entries, prefix_sources) = match &parts.dictionary {
        None => (Vec::new(), Vec::new()),
        Some(section) => {
            let resolved = limnifs_core::dictionary_section::resolve_dictionary_section(
                section,
                &|drop_id| {
                    for view in &views {
                        if let Some(decoded) = view.plaintext_for(drop_id) {
                            return Some(decoded);
                        }
                    }
                    None
                },
            )?;
            (resolved.dictionaries, resolved.prefix_sources)
        }
    };
    let resolver = DictResolver {
        dicts: dict_entries
            .into_iter()
            .map(|d| (d.class_id, d.data))
            .collect(),
        prefixes: prefix_sources
            .into_iter()
            .map(|p| (p.class_id, p))
            .collect(),
        views: &views,
    };

    // 3. Decode + recompress every drop of every slab.
    let mut new_slabs: Vec<SlabArtifact> = Vec::with_capacity(slab_index.len());
    let mut old_to_new: Vec<(SlabId, SlabId, u64)> = Vec::with_capacity(slab_index.len());
    let mut drop_count = 0usize;
    let mut recompressed_drops = 0usize;
    let mut stored_bytes_before = 0u64;
    let mut stored_bytes_after = 0u64;
    let mut codecs_before: BTreeMap<u8, u32> = BTreeMap::new();
    let mut codecs_after: BTreeMap<u8, u32> = BTreeMap::new();
    let mut any_dict_kept = false;

    for (index, entry) in slab_index.entries.iter().enumerate() {
        let bytes = slab_bytes[index];
        let view = parse_slab(bytes)?;
        if view.header().slab_id != entry.slab_id {
            return Err(DeepenError::SlabMismatch {
                index,
                expected: entry.slab_id,
                found: Some(view.header().slab_id),
            });
        }
        if view.header().is_sealed() {
            return Err(DeepenError::Unsupported(format!(
                "slab {index} is AEAD-sealed (crypto_hint 0x{:02X}); deepening requires plaintext slabs",
                view.header().crypto_hint
            )));
        }
        if view.header().has_erasure_coding() {
            return Err(DeepenError::Unsupported(format!(
                "slab {index} carries erasure-coding parity (ec_descriptor 0x{:02X})",
                view.header().ec_descriptor
            )));
        }

        use rayon::prelude::*;
        let reencoded: Vec<ReencodedDrop> = view
            .drop_records()
            .par_iter()
            .map(|record| -> Result<ReencodedDrop, DeepenError> {
                if record.representation.aead != 0 {
                    return Err(DeepenError::Unsupported(format!(
                        "drop aead 0x{:02X} (only plaintext drops can be deepened)",
                        record.representation.aead
                    )));
                }
                if record.representation.ec != 0 {
                    return Err(DeepenError::Unsupported(format!(
                        "drop ec 0x{:02X} (erasure-coded drops cannot be deepened)",
                        record.representation.ec
                    )));
                }
                if record.solid_window_index != 0 {
                    return Err(DeepenError::Unsupported(format!(
                        "solid_window_index {} (only single-window slabs are supported)",
                        record.solid_window_index
                    )));
                }
                let Some(decoded) = view
                    .plaintext_for_with_dict_lookup(record.drop_id.as_bytes(), &|id| {
                        resolver.lookup(id, 0)
                    })
                else {
                    return Err(DeepenError::Core(CoreError::Corrupt {
                        reason: "drop record vanished from its own slab".into(),
                    }));
                };
                let plaintext = decoded?;
                if hash_section(&plaintext) != *record.drop_id.as_bytes() {
                    return Err(DeepenError::DropHashMismatch {
                        drop_id: *record.drop_id.as_bytes(),
                    });
                }

                let class = classifier.classify_solid(&plaintext);
                let (codec, compressed) = crate::compress_chunk_with_tournament(
                    &plaintext,
                    class,
                    text_codec,
                    binary_codec,
                    &tunables,
                    &tournament,
                );
                let was_seekable = record.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE != 0;
                let threshold = if was_seekable {
                    0
                } else {
                    crate::SEEKABLE_CHUNK_EMISSION_THRESHOLD
                };
                let (candidate, flags) = crate::seekable_or_monolithic(
                    codec, &plaintext, compressed, &tunables, seekable, threshold,
                );

                let current_len = usize::try_from(record.len_in_window).unwrap_or(usize::MAX);
                let stored_before = u64::from(record.len_in_window);
                let adopt = candidate.len() < current_len;
                if adopt {
                    let stored_after = u64::try_from(candidate.len()).unwrap_or(u64::MAX);
                    Ok(ReencodedDrop {
                        id: *record.drop_id.as_bytes(),
                        plaintext_len: record.plaintext_len,
                        codec,
                        payload: candidate.to_vec(),
                        dict_id: NO_DICT,
                        flags,
                        recompressed: true,
                        codec_before: record.representation.codec,
                        stored_before,
                        stored_after,
                    })
                } else {
                    let start = view.solid_window_offset()
                        + usize::try_from(record.offset_in_window).unwrap_or(0);
                    let end = start.saturating_add(current_len);
                    let Some(original) = bytes.get(start..end) else {
                        return Err(DeepenError::Core(CoreError::Corrupt {
                            reason: "drop range extends past slab length".into(),
                        }));
                    };
                    Ok(ReencodedDrop {
                        id: *record.drop_id.as_bytes(),
                        plaintext_len: record.plaintext_len,
                        codec: record.representation.codec,
                        payload: original.to_vec(),
                        dict_id: record.dict_id,
                        flags: record.flags,
                        recompressed: false,
                        codec_before: record.representation.codec,
                        stored_before,
                        stored_after: stored_before,
                    })
                }
            })
            .collect::<Result<Vec<_>, DeepenError>>()?;

        for drop in &reencoded {
            drop_count += 1;
            if drop.recompressed {
                recompressed_drops += 1;
            }
            if drop.dict_id != NO_DICT {
                any_dict_kept = true;
            }
            stored_bytes_before += drop.stored_before;
            stored_bytes_after += drop.stored_after;
            *codecs_before.entry(drop.codec_before).or_insert(0) += 1;
            *codecs_after.entry(drop.codec).or_insert(0) += 1;
        }

        let drops: Vec<DeepenDrop> = reencoded
            .into_iter()
            .map(|d| DeepenDrop {
                id: d.id,
                plaintext_len: d.plaintext_len,
                codec: d.codec,
                payload: d.payload,
                dict_id: d.dict_id,
                flags: d.flags,
            })
            .collect();
        let ordinal = u64::try_from(index).unwrap_or(u64::MAX);
        let artifact = encode_deepened_slab(ordinal, &drops);
        old_to_new.push((
            entry.slab_id,
            artifact.id,
            u64::try_from(artifact.bytes.len()).unwrap_or(u64::MAX),
        ));
        new_slabs.push(artifact);
    }

    // 4. Remap slab hints to the new slab ids and lengths.
    let had_hints = parts.hints.is_some();
    let rebuilt_hints = parts
        .hints
        .map(|hints| {
            let entries = hints
                .entries
                .into_iter()
                .filter_map(|mut entry| {
                    let pos = slab_index
                        .entries
                        .iter()
                        .position(|e| e.slab_id == entry.slab_id)?;
                    let (_, new_id, new_len) = *old_to_new.get(pos)?;
                    entry.slab_id = new_id;
                    entry.slab_len = new_len;
                    Some(entry)
                })
                .collect::<Vec<_>>();
            SlabHints { entries }
        })
        .filter(|hints| !hints.entries.is_empty());

    // If the hints section could not be carried over, clear its
    // feature flag so the header does not advertise a missing section.
    let mut out_flags = flags.clone();
    if had_hints && rebuilt_hints.is_none() {
        out_flags
            .entries
            .retain(|f| f.flag_id != limnifs_core::FEATURE_FLAG_SLAB_HINTS);
    }

    // 5. Assemble the replacement manifest. Header + metadata
    //    reference are byte-identical (identity and slice maps are
    //    unchanged); the slab index, history, and remapped trailer are
    //    re-emitted.
    let mut manifest = Vec::with_capacity(manifest_bytes.len() + 64);
    manifest.extend_from_slice(&manifest_bytes[..header_end]);
    encode_feature_flags(&out_flags, &mut manifest);
    manifest.extend_from_slice(&manifest_bytes[meta_start..meta_end]);

    manifest.push(SLAB_INDEX_SECTION_VERSION);
    manifest.extend_from_slice(
        &u32::try_from(new_slabs.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for slab in &new_slabs {
        manifest.extend_from_slice(&slab.id.to_bytes());
        manifest.extend_from_slice(&1u32.to_le_bytes());
        let loc = slab.locator.as_bytes();
        manifest.extend_from_slice(&u32::try_from(loc.len()).unwrap_or(0).to_le_bytes());
        manifest.extend_from_slice(loc);
    }

    // Optional EC/DMS sections: EC was rejected above, so this is the
    // DMS policy (if any) copied verbatim.
    manifest.extend_from_slice(&manifest_bytes[mid_start..mid_end]);

    // History: preserve existing entries + append Deepen.
    let mut new_history = history;
    let params = profile_name.unwrap_or("").as_bytes().to_vec();
    new_history.entries.push(HistoryEntry {
        op: HistoryOp::Deepen,
        timestamp_ns: 0,
        inputs: vec![previous_root],
        params,
    });
    encode_history(&new_history, &mut manifest);

    // Trailer in writer order (profile → dictionary → hints → vault →
    // unexplained → delta linkage last so tail-anchored delta probes
    // still find it).
    if let Some(profile) = &parts.profile {
        manifest.extend_from_slice(profile);
    }
    if any_dict_kept {
        if let Some(dict_raw) = &parts.dictionary_raw {
            manifest.extend_from_slice(dict_raw);
        }
    }
    if let Some(hints) = &rebuilt_hints {
        encode_slab_hints(hints, &mut manifest);
    }
    if let Some(vault) = &parts.vault {
        manifest.extend_from_slice(vault);
    }
    if !parts.other.is_empty() {
        manifest.extend_from_slice(&parts.other);
    }
    if let Some(delta) = &parts.delta {
        manifest.extend_from_slice(delta);
    }

    let report = limnifs_core::verify::manifest_root(&manifest)?;

    Ok(DeepenResult {
        manifest_bytes: manifest,
        merkle_root: report.root,
        previous_root,
        slabs: new_slabs,
        drop_count,
        recompressed_drops,
        stored_bytes_before,
        stored_bytes_after,
        codecs_before: codecs_before.into_iter().collect(),
        codecs_after: codecs_after.into_iter().collect(),
    })
}
