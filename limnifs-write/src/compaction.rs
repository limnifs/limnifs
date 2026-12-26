//! Slab compaction — removes unreferenced drops from a slab without
//! re-reading file contents. Preserves codecs, drop identities, and
//! metadata; only the slab and manifest's slab index / history change.
//!
//! ## Algorithm
//!
//! 1. Parse the source manifest's prefix (header, flags, metadata
//!    reference — these are copied verbatim).
//! 2. Walk the metadata blob to find all referenced `DropId`s, plus the
//!    dictionary drops a version-2 dictionary section names.
//! 3. Load the source slab, extract referenced drops with their
//!    compressed bytes, codec and `dict_id` (no decompression needed).
//! 4. Build a new slab containing only the referenced drops.
//! 5. Re-encode the slab index + history; carry the `dms_policy` and
//!    dictionary sections verbatim.
//! 6. Recompute the Merkle root.
//!
//! ## Dictionaries (#536)
//!
//! A dictionary-aided drop is undecodable without its dictionary, so
//! compaction keeps both halves of the pair: every record's `dict_id`
//! is carried into the rebuilt slab, the dictionary section (either
//! wire version) is copied verbatim into the output trailer, and the
//! dictionary drops a version-2 section names count as referenced
//! exactly like the inode-referenced drops. Compacting a
//! dictionary-bearing image therefore yields another
//! dictionary-bearing image that verifies and extracts identically.

use std::collections::HashSet;

use limnifs_core::{
    compute_merkle_root, encode_feature_flags, hash_empty_section, hash_section, parse_dms_policy,
    parse_ec_params, parse_feature_flags_section, parse_history, parse_manifest_header,
    parse_metadata_blob, parse_metadata_reference, parse_slab_index, ContentHandle, CoreError,
    ManifestCursor, SectionHashes, FEATURE_FLAG_DMS, FEATURE_FLAG_EC, HISTORY_SECTION_VERSION,
    SLAB_INDEX_SECTION_VERSION,
};
use limnifs_format::{ManifestRoot, SlabId};

/// Result of compacting an image.
#[derive(Clone, Debug)]
pub struct CompactionResult {
    pub manifest_bytes: Vec<u8>,
    pub merkle_root: ManifestRoot,
    pub slab_bytes: Option<Vec<u8>>,
    pub original_drop_count: usize,
    pub compacted_drop_count: usize,
    pub reclaimed_drops: usize,
}

/// Error during compaction.
#[derive(Debug)]
pub enum CompactionError {
    Core(CoreError),
    Io(std::io::Error),
}

impl std::fmt::Display for CompactionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "I/O: {e}"),
        }
    }
}

impl std::error::Error for CompactionError {}

impl From<CoreError> for CompactionError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl From<std::io::Error> for CompactionError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// One drop extracted from the source slab, ready for re-packing.
struct ExtractedDrop {
    id: [u8; 32],
    compressed: Vec<u8>,
    codec: u8,
    plaintext_len: u32,
    /// Record flags carried through from the source slab (bit0 =
    /// SEEKABLE container).
    flags: u8,
    /// `dict_id` carried through from the source record (#536): a
    /// dictionary-aided drop stays bound to the dictionary the carried
    /// dictionary section names. Re-labelling it `NO_DICT` would make
    /// the drop decode against no dictionary and fail its own `DropId`.
    dict_id: u8,
}

/// Compact an image by removing unreferenced drops from its slab.
/// The manifest's metadata and header are preserved verbatim, and so
/// is every feature flag except EC (`0x0001`): the compacted slab is
/// re-encoded without parity, so the output declares no `ec_params`
/// section. The `dms_policy` section (if any) is carried verbatim, and
/// so is the dictionary section (either version) together with every
/// record's `dict_id` and the dictionary drops a version-2 section
/// names (#536). Only the slab and the slab index / history sections
/// are rebuilt.
///
/// # Errors
///
/// Returns [`CompactionError`] if the image or slab cannot be parsed.
pub fn compact_image(
    manifest_bytes: &[u8],
    slab_bytes: &[u8],
) -> Result<CompactionResult, CompactionError> {
    // 1. Parse the manifest prefix to find referenced drops.
    let mut cursor = ManifestCursor::new(manifest_bytes);
    let _header = parse_manifest_header(&mut cursor)?;

    // Capture the raw prefix bytes (header + flags + metadata ref)
    // for verbatim re-encoding.
    let referenced = {
        let flags_start = cursor.position();
        let _ = parse_feature_flags_section(&mut cursor)?;
        let flags_end = cursor.position();
        let meta_ref_start = cursor.position();
        let meta_ref = parse_metadata_reference(&mut cursor)?;
        let _meta_ref_end = cursor.position();
        let _ = (flags_start, flags_end, meta_ref_start);

        // Walk inodes (plus the dictionary section) for referenced
        // drops.
        let referenced = find_referenced_drops(&meta_ref, manifest_bytes)?;

        // Parse slab index to capture its section bytes.
        let slab_index_start = cursor.position();
        let slab_index = parse_slab_index(&mut cursor)?;
        let slab_index_end = cursor.position();
        let _ = (slab_index_start, slab_index_end, &slab_index);

        referenced
    };

    // 2. Parse and compact the slab using parse_slab (correctly
    //    handles the record-then-window layout).
    let view = limnifs_core::parse_slab(slab_bytes)?;
    let original_count = view.drop_records().len();
    let win_start = view.solid_window_offset();
    let mut kept_drops: Vec<ExtractedDrop> = Vec::new();

    for record in view.drop_records() {
        if referenced.contains(record.drop_id.as_bytes()) {
            let offset = usize::try_from(record.offset_in_window).unwrap_or(0);
            let len = usize::try_from(record.len_in_window).unwrap_or(0);
            let start = win_start + offset;
            let end = start + len;
            if end > slab_bytes.len() {
                continue;
            }
            kept_drops.push(ExtractedDrop {
                id: *record.drop_id.as_bytes(),
                compressed: slab_bytes[start..end].to_vec(),
                codec: record.representation.codec,
                plaintext_len: record.plaintext_len,
                flags: record.flags,
                dict_id: record.dict_id,
            });
        }
    }

    let compacted_count = kept_drops.len();
    let reclaimed = original_count.saturating_sub(compacted_count);

    // 3. Build the compacted slab.
    let (new_slab_bytes, new_slab_id) = encode_compacted_slab(&kept_drops);

    // 4. Re-assemble the manifest.
    let new_manifest = reassemble_manifest(manifest_bytes, &new_slab_bytes, &new_slab_id)?;

    Ok(CompactionResult {
        manifest_bytes: new_manifest.bytes,
        merkle_root: new_manifest.merkle_root,
        slab_bytes: Some(new_slab_bytes),
        original_drop_count: original_count,
        compacted_drop_count: compacted_count,
        reclaimed_drops: reclaimed,
    })
}

/// Walk the metadata blob to find all referenced `DropIds`.
///
/// Intentionally defensive: this is NOT a full `walk_live_tree` call
/// because compaction only needs the set of referenced `DropId`s —
/// the per-path Sink structure would be pure overhead. We iterate
/// inodes directly and pull `DropId`s from each `SliceMap` content
/// handle. Doc-noted per IMPL-5 (TODO.remaining).
///
/// The dictionary drops a **version-2** dictionary section names are
/// referenced too (#536): no inode slice points at them, but the
/// carried section does, and every `dict_id`-bearing drop depends on
/// them. Probed through the shared reader walk
/// (`verify::dictionary_section_from_manifest`) so compaction and the
/// reader agree on what the trailer says.
fn find_referenced_drops(
    meta_ref: &limnifs_core::MetadataReference,
    manifest_bytes: &[u8],
) -> Result<HashSet<[u8; 32]>, CompactionError> {
    let mut referenced = HashSet::new();
    if let Some(blob_bytes) = &meta_ref.inline_metadata {
        let mut blob_cursor = ManifestCursor::new(blob_bytes);
        let blob = parse_metadata_blob(&mut blob_cursor)?;
        for inode in &blob.inodes {
            if let ContentHandle::SliceMap(slices) = &inode.content_handle {
                for slice in slices {
                    referenced.insert(*slice.drop_id.as_bytes());
                }
            }
        }
    }
    if let Some(section) = limnifs_core::verify::dictionary_section_from_manifest(manifest_bytes)? {
        for entry in section.entries() {
            if let limnifs_core::dictionary_section::DictionaryEntry::ByDropId { drop_id, .. } =
                entry
            {
                referenced.insert(*drop_id);
            }
        }
    }
    Ok(referenced)
}

/// Encode a compacted slab from extracted drops.
fn encode_compacted_slab(drops: &[ExtractedDrop]) -> (Vec<u8>, SlabId) {
    let mut drop_records = Vec::new();
    let mut solid_window = Vec::new();

    for drop in drops {
        let win_len = u32::try_from(drop.compressed.len()).unwrap_or(0);
        let offset = u32::try_from(solid_window.len()).unwrap_or(0);
        drop_records.extend_from_slice(&drop.id);
        drop_records.extend_from_slice(&drop.plaintext_len.to_le_bytes());
        drop_records.extend_from_slice(&[drop.codec, 0x00, 0x00]); // (codec, aead=0, ec=0)
        drop_records.push(0x00); // solid_window_index
        drop_records.extend_from_slice(&offset.to_le_bytes());
        drop_records.extend_from_slice(&win_len.to_le_bytes());
        drop_records.push(drop.dict_id); // dict_id: carried from the source record (#536)
        drop_records.push(drop.flags); // flags: bit0 = SEEKABLE container
        solid_window.extend_from_slice(&drop.compressed);
    }

    let slab_content = [&drop_records[..], &solid_window[..]].concat();
    let slab_hash = hash_section(&slab_content);
    let slab_id = SlabId::new(0, slab_hash);

    let total_length = 56 + slab_content.len();
    let mut slab_bytes = Vec::with_capacity(total_length);
    slab_bytes.extend_from_slice(b"LIM1");
    slab_bytes.extend_from_slice(&1u16.to_le_bytes()); // the slab format version
    slab_bytes.extend_from_slice(&slab_id.to_bytes());
    slab_bytes.extend_from_slice(&(total_length as u64).to_le_bytes());
    slab_bytes.push(0x00); // ec_descriptor
    slab_bytes.push(0x00); // crypto_hint
    slab_bytes.extend_from_slice(&slab_content);

    (slab_bytes, slab_id)
}

struct ReassembledManifest {
    bytes: Vec<u8>,
    merkle_root: ManifestRoot,
}

/// Byte range of the source manifest's dictionary section (either wire
/// version) in the optional trailer that starts at `history_end`, or
/// `None` when the image carries none.
///
/// Mirrors the reader's probe (`verify::dictionary_section_from_manifest`):
/// the section sits either directly after history (layout A) or behind an
/// optional profile descriptor (layout B), and when both offsets parse the
/// interpretation consuming more bytes wins — trailer sections are not
/// self-describing, so parity with the reader is what makes the carried
/// bytes the ones a reader would have found.
fn dictionary_section_range(source: &[u8], history_end: usize) -> Option<(usize, usize)> {
    fn probe(source: &[u8], offset: usize) -> Option<usize> {
        if offset >= source.len() {
            return None;
        }
        let mut cursor = ManifestCursor::new(&source[offset..]);
        limnifs_core::dictionary_section::parse_dictionary_section_any(&mut cursor)
            .ok()
            .map(|_| cursor.position())
    }

    let direct = probe(source, history_end).map(|len| (history_end, history_end + len));
    let via_profile = {
        let mut cursor = ManifestCursor::new(&source[history_end..]);
        limnifs_core::profile_descriptor::parse_profile_descriptor(&mut cursor)
            .ok()
            .and_then(|_| {
                let offset = history_end + cursor.position();
                probe(source, offset).map(|len| (offset, offset + len))
            })
    };
    match (direct, via_profile) {
        (Some(a), Some(b)) => Some(if b.1 > a.1 { b } else { a }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Re-assemble the manifest with updated slab index.
///
/// The compacted slab is re-encoded from drop bytes with
/// `ec_descriptor = 0x00` and no `.ec` parity sidecar accompanies it,
/// so the output manifest:
///
/// - drops the EC feature flag and never emits an `ec_params`
///   section — the `ec_params` Merkle slot is `hash_empty_section()`
///   on both sides, because the reader only hashes that section when
///   flag `0x0001` is declared;
/// - carries the `dms_policy` section (image-level key-escrow
///   metadata, independent of slabs) verbatim and hashes it into the
///   `dms_policy` slot exactly as the reader does;
/// - carries the dictionary section (either version) verbatim after
///   history (#536) — it has no Merkle slot (#533), so the root is
///   unaffected; the slab it indexes keeps every `dict_id`, so the
///   section stays load-bearing;
/// - is standalone (no delta-linkage/trailer), so `delta_linkage`
///   stays the empty slot.
fn reassemble_manifest(
    source: &[u8],
    _slab_bytes: &[u8],
    slab_id: &SlabId,
) -> Result<ReassembledManifest, CompactionError> {
    let mut cursor = ManifestCursor::new(source);

    // Re-parse and capture each section's raw bytes.
    let header_start = cursor.position();
    let _ = parse_manifest_header(&mut cursor)?;
    let header_end = cursor.position();

    let flags = parse_feature_flags_section(&mut cursor)?;

    let meta_ref_start = cursor.position();
    let meta_ref = parse_metadata_reference(&mut cursor)?;
    let meta_ref_end = cursor.position();

    // Skip old slab index.
    let _ = parse_slab_index(&mut cursor)?;

    // Flag-gated optional sections in the reader's spec order (§5.6
    // EC, §5.7 DMS): walk them so `parse_history` starts at the right
    // offset. (A source that declares them cannot be parsed otherwise:
    // the reader-order walk is what makes EC/DMS-bearing images
    // compactable at all.)
    if flags.is_required(FEATURE_FLAG_EC) || flags.get(FEATURE_FLAG_EC).is_some() {
        let _ = parse_ec_params(&mut cursor)?;
    }
    let dms_start = cursor.position();
    let has_dms = flags.is_required(FEATURE_FLAG_DMS) || flags.get(FEATURE_FLAG_DMS).is_some();
    if has_dms {
        let _ = parse_dms_policy(&mut cursor)?;
    }
    let dms_end = cursor.position();

    // Skip old history.
    let _ = parse_history(&mut cursor)?;
    let history_end = cursor.position();

    // Dictionary section (optional trailer member): keep its raw bytes.
    // Probed with the reader's own two-layout rule so compaction and
    // `verify::dictionary_section_from_manifest` agree on where it is.
    let dictionary = dictionary_section_range(source, history_end);

    // Build new manifest.
    let mut manifest = Vec::new();

    // Copy header verbatim.
    manifest.extend_from_slice(&source[header_start..header_end]);

    // Feature flags: keep every entry except EC. The compacted slab is
    // re-encoded without parity (`ec_descriptor = 0x00`) and no `.ec`
    // sidecar is produced, so the output must not declare erasure
    // coding — a reader would try to parse an `ec_params` section the
    // output never emits (and reject the manifest). The `dms_policy`
    // section is carried verbatim below, so the DMS flag stays.
    let mut out_flags = flags.clone();
    out_flags
        .entries
        .retain(|flag| flag.flag_id != FEATURE_FLAG_EC);
    let flags_start_new = manifest.len();
    encode_feature_flags(&out_flags, &mut manifest);
    let flags_end_new = manifest.len();

    // Metadata reference verbatim.
    manifest.extend_from_slice(&source[meta_ref_start..meta_ref_end]);

    // New slab index.
    let slab_index_start_new = manifest.len();
    manifest.push(SLAB_INDEX_SECTION_VERSION);
    manifest.extend_from_slice(&1u32.to_le_bytes());
    manifest.extend_from_slice(&slab_id.to_bytes());
    manifest.extend_from_slice(&1u32.to_le_bytes());
    let locator = "file:slab-0.bin";
    manifest.extend_from_slice(&u32::try_from(locator.len()).unwrap_or(0).to_le_bytes());
    manifest.extend_from_slice(locator.as_bytes());
    let slab_index_end_new = manifest.len();

    // DMS policy verbatim (image-level key-escrow record; slabs carry
    // no per-slab DMS data). Hashed exactly like the reader:
    // `hash_section` of the emitted bytes when the section is present.
    let dms_policy_hash = if has_dms {
        let dms_start_new = manifest.len();
        manifest.extend_from_slice(&source[dms_start..dms_end]);
        hash_section(&manifest[dms_start_new..])
    } else {
        hash_empty_section()
    };

    // History.
    let history_start_new = manifest.len();
    manifest.push(HISTORY_SECTION_VERSION);
    manifest.extend_from_slice(&1u32.to_le_bytes());
    manifest.push(0x04); // turnover
    manifest.extend_from_slice(&0u64.to_le_bytes());
    manifest.extend_from_slice(&0u32.to_le_bytes());
    manifest.extend_from_slice(&0u32.to_le_bytes());
    let history_end_new = manifest.len();

    // Dictionary section verbatim, emitted directly after history (the
    // reader's layout A). No Merkle slot exists for it (#533): the
    // commitment is transitive through the slab index, and the section
    // is copied byte-for-byte, so the root is unaffected.
    if let Some((start, end)) = dictionary {
        manifest.extend_from_slice(&source[start..end]);
    }

    let hashes = SectionHashes {
        metadata: meta_ref.metadata_hash,
        format_header: hash_section(&source[header_start..header_end]),
        feature_flags: hash_section(&manifest[flags_start_new..flags_end_new]),
        metadata_reference: hash_section(&source[meta_ref_start..meta_ref_end]),
        slab_index: hash_section(&manifest[slab_index_start_new..slab_index_end_new]),
        crypto_params: hash_empty_section(),
        ec_params: hash_empty_section(),
        dms_policy: dms_policy_hash,
        delta_linkage: hash_empty_section(),
        history: hash_section(&manifest[history_start_new..history_end_new]),
    };
    let merkle_root = compute_merkle_root(&hashes);

    Ok(ReassembledManifest {
        bytes: manifest,
        merkle_root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_preserves_referenced_drops() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-compaction-test-{}", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp");
        // Use large enough data to trigger slab-backed storage.
        let data = vec![0xABu8; crate::INLINE_THRESHOLD + 100];
        std::fs::write(temp.join("big.bin"), &data).expect("write big");

        let artifact = crate::write_directory(&temp).expect("write");
        std::fs::remove_dir_all(&temp).ok();

        let slab_bytes = artifact.slab_bytes().map(Vec::from).unwrap_or_default();
        if slab_bytes.is_empty() {
            return;
        }

        let result = compact_image(&artifact.bytes, &slab_bytes).expect("compact");
        assert_eq!(result.original_drop_count, result.compacted_drop_count);
        assert_eq!(result.reclaimed_drops, 0);

        // Verify the compacted slab parses correctly.
        let new_slab = result.slab_bytes.as_ref().expect("slab exists");
        let view = limnifs_core::parse_slab(new_slab).expect("compacted slab parses");
        assert_eq!(view.drop_records().len(), result.compacted_drop_count);
    }

    #[test]
    fn compact_preserves_drop_plaintext() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-compaction-pt-{}", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp");
        let data = vec![0xCDu8; crate::INLINE_THRESHOLD + 200];
        std::fs::write(temp.join("data.bin"), &data).expect("write");

        let artifact = crate::write_directory(&temp).expect("write");
        std::fs::remove_dir_all(&temp).ok();

        let slab_bytes = artifact.slab_bytes().map(Vec::from).unwrap_or_default();
        if slab_bytes.is_empty() {
            return;
        }

        let result = compact_image(&artifact.bytes, &slab_bytes).expect("compact");
        let new_slab = result.slab_bytes.as_ref().expect("slab");

        // Parse old slab and get plaintext.
        let old_view = limnifs_core::parse_slab(&slab_bytes).expect("old slab parses");
        let new_view = limnifs_core::parse_slab(new_slab).expect("new slab parses");

        for old_record in old_view.drop_records() {
            let old_pt = old_view
                .plaintext_for(old_record.drop_id.as_bytes())
                .expect("old drop exists")
                .expect("decompress ok");
            let new_pt = new_view
                .plaintext_for(old_record.drop_id.as_bytes())
                .expect("new drop exists")
                .expect("decompress ok");
            assert_eq!(old_pt, new_pt, "plaintext must match after compaction");
        }
    }

    #[test]
    fn compact_manifest_parses_correctly() {
        let temp =
            std::env::temp_dir().join(format!("limnifs-compaction-mp-{}", std::process::id()));
        std::fs::create_dir_all(&temp).expect("create temp");
        let data = vec![0xEFu8; crate::INLINE_THRESHOLD + 50];
        std::fs::write(temp.join("file.bin"), &data).expect("write");

        let artifact = crate::write_directory(&temp).expect("write");
        std::fs::remove_dir_all(&temp).ok();

        let slab_bytes = artifact.slab_bytes().map(Vec::from).unwrap_or_default();
        if slab_bytes.is_empty() {
            return;
        }

        let result = compact_image(&artifact.bytes, &slab_bytes).expect("compact");

        // Verify the compacted manifest parses end-to-end.
        let mut cursor = limnifs_core::ManifestCursor::new(&result.manifest_bytes);
        limnifs_core::parse_manifest_header(&mut cursor).expect("header parses");
        limnifs_core::parse_feature_flags_section(&mut cursor).expect("flags parse");
        let meta_ref =
            limnifs_core::parse_metadata_reference(&mut cursor).expect("metadata ref parses");
        assert!(meta_ref.is_inlined());
        limnifs_core::parse_slab_index(&mut cursor).expect("slab index parses");
        limnifs_core::parse_history(&mut cursor).expect("history parses");
    }
}
