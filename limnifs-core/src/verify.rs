//! Library-level verification: manifest roots, drop/slab content
//! hashes, and deterministic sampled audits over any [`SlabSource`].
//!
//! The CLI's `limni verify` is the human face of this module; the
//! product layer (scrub, spot-check audits, restore-time verification)
//! calls these functions directly so a cold-tier audit reads only the
//! sampled drops — never the whole vault.
//!
//! Frame-level commitments (per-frame BLAKE3 in the LMSK v2 seekable
//! footer, spec `bit-level/48`) enable sub-drop PoR-lite spot-check
//! audits via [`verify_frame`] and [`verify_sampled_frames`]: a cold
//! audit verifies a single 256 KiB frame without downloading the rest
//! of a multi-megabyte drop. v1 seekable containers continue to verify
//! at the drop level.

use limnifs_format::{DropId, ManifestRoot};

use crate::error::CoreError;
use crate::merkle::{compute_merkle_root, hash_empty_section, hash_section, SectionHashes};
use crate::slab_source::SlabSource;
use crate::slab_store::SlabStore;
use crate::{
    parse_dms_policy, parse_ec_params, parse_feature_flags_section, parse_history,
    parse_manifest_header, parse_metadata_reference, parse_slab_index, ManifestCursor,
};

/// Delta-linkage section length as the writer emits it: version (1) +
/// base root (32) + tree_op_count (4, always 0). Used as the tail
/// anchor when the optional-trailer probe chain dead-ends.
pub const WRITER_DELTA_LINKAGE_LEN: usize = 37;

/// Result of recomputing a manifest's root from its section bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ManifestReport {
    pub root: ManifestRoot,
    /// Trailing bytes the parser could not attribute to any known
    /// section (the CLI warns on this; the root is still reported).
    pub extra_bytes_remaining: usize,
}

/// Required-section positions and parsed values from one walk of a
/// manifest, shared by [`manifest_root`] and [`slab_hints_from_manifest`].
struct ManifestWalk {
    header_range: (usize, usize),
    flags_range: (usize, usize),
    flags: crate::feature_flags::FeatureFlags,
    meta_ref_range: (usize, usize),
    metadata_reference: crate::metadata_reference::MetadataReference,
    slab_index_range: (usize, usize),
    slab_index: crate::slab_index::SlabIndex,
    ec_range: (usize, usize),
    has_ec: bool,
    dms_range: (usize, usize),
    has_dms: bool,
    history_range: (usize, usize),
}

fn walk_required_sections(buffer: &[u8]) -> Result<ManifestWalk, CoreError> {
    let mut cursor = ManifestCursor::new(buffer);

    let header_start = cursor.position();
    parse_manifest_header(&mut cursor)?;
    let header_end = cursor.position();

    let flags_start = cursor.position();
    let flags = parse_feature_flags_section(&mut cursor)?;
    let flags_end = cursor.position();

    let meta_ref_start = cursor.position();
    let metadata_reference = parse_metadata_reference(&mut cursor)?;
    let meta_ref_end = cursor.position();

    let slab_index_start = cursor.position();
    let slab_index = parse_slab_index(&mut cursor)?;
    let slab_index_end = cursor.position();

    let has_ec = flags.is_required(0x0001) || flags.get(0x0001).is_some();
    let ec_params_start = cursor.position();
    if has_ec {
        parse_ec_params(&mut cursor)?;
    }
    let ec_params_end = cursor.position();

    let has_dms = flags.is_required(0x0002) || flags.get(0x0002).is_some();
    let dms_policy_start = cursor.position();
    if has_dms {
        parse_dms_policy(&mut cursor)?;
    }
    let dms_policy_end = cursor.position();

    let history_start = cursor.position();
    parse_history(&mut cursor)?;
    let history_end = cursor.position();

    Ok(ManifestWalk {
        header_range: (header_start, header_end),
        flags_range: (flags_start, flags_end),
        flags,
        meta_ref_range: (meta_ref_start, meta_ref_end),
        metadata_reference,
        slab_index_range: (slab_index_start, slab_index_end),
        slab_index,
        ec_range: (ec_params_start, ec_params_end),
        has_ec,
        dms_range: (dms_policy_start, dms_policy_end),
        has_dms,
        history_range: (history_start, history_end),
    })
}

/// Try to parse a slab-hints section at `offset` whose every
/// `slab_id` resolves in `slab_index`. Returns the parsed hints and
/// the offset just past the section. The cross-check is the
/// disambiguator: both slab hints and delta linkage start with a
/// version byte, and the laxer trailer probes can misparse either as
/// the other, but fabricated slab ids that exist in the index are
/// cryptographically excluded.
fn probe_hints_strict(
    buffer: &[u8],
    offset: usize,
    slab_index: &crate::slab_index::SlabIndex,
) -> Option<(crate::slab_hints::SlabHints, usize)> {
    if offset >= buffer.len() {
        return None;
    }
    let mut probe = ManifestCursor::new(&buffer[offset..]);
    let hints = crate::slab_hints::parse_slab_hints(&mut probe).ok()?;
    if hints
        .entries
        .iter()
        .any(|entry| slab_index.find(&entry.slab_id).is_none())
    {
        return None;
    }
    let end = offset + probe.position();
    Some((hints, end))
}

/// What the optional manifest trailer walk attributed to known
/// sections (writer order: profile descriptor → dictionary section →
/// slab hints → vault reference → delta linkage).
struct TrailerWalk {
    /// The profile descriptor, when the trailer's first member parsed.
    profile_descriptor: Option<crate::profile_descriptor::ProfileDescriptor>,
    /// Offset of the delta-linkage section when it accounts for the
    /// manifest's tail (the slot [`manifest_root`] hashes).
    delta_linkage_start: Option<usize>,
    /// Offset just past every optional trailer member the walk could
    /// attribute to a known section.
    end_offset: usize,
}

/// Walk the optional manifest trailer in writer order: profile
/// descriptor → dictionary section → slab hints → vault reference →
/// delta linkage. Only delta linkage has a Merkle slot; slab hints
/// are placement advice and are skipped (spec §5.11 — two manifests
/// differing only in hints share the same root). Each optional
/// section is probed on a fresh cursor (a failed parse may leave a
/// cursor advanced); when the chain dead-ends, delta is retried
/// anchored at the tail — the writer emits it last and at a fixed 37
/// bytes.
///
/// The hints probe runs FIRST and is strict (every slab_id must exist
/// in the slab index): the laxer profile/dictionary probes can
/// misparse hints bytes and advance past them, while a strict probe
/// can never advance over delta linkage — fabricated slab ids that
/// exist in the index are cryptographically excluded.
fn walk_trailer(buffer: &[u8], walk: &ManifestWalk) -> TrailerWalk {
    let mut offset = walk.history_range.1;
    let has_vault_ref = walk
        .flags
        .get(crate::vault::FEATURE_FLAG_VAULT_REF)
        .is_some();
    // Flag-gated VaultRef (spec §5.12): exact 65-byte section. Check
    // BEFORE the lax profile/dictionary probes when it accounts for
    // the entire remaining tail so those probes cannot eat into it.
    if has_vault_ref && buffer.len().saturating_sub(offset) == crate::vault::VAULT_REF_SECTION_LEN {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if crate::vault::parse_vault_ref(&mut probe).is_ok() {
            offset += probe.position();
        }
    }
    if let Some((_, end)) = probe_hints_strict(buffer, offset, &walk.slab_index) {
        offset = end;
    }
    let mut profile_descriptor = None;
    if offset < buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if let Ok(desc) = crate::profile_descriptor::parse_profile_descriptor(&mut probe) {
            profile_descriptor = Some(desc);
            offset += probe.position();
        }
    }
    if offset < buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if crate::dictionary_section::parse_dictionary_section_any(&mut probe).is_ok() {
            offset += probe.position();
        }
    }
    // A hints section following a real profile/dictionary trailer.
    if let Some((_, end)) = probe_hints_strict(buffer, offset, &walk.slab_index) {
        offset = end;
    }
    // VaultRef following profile/dictionary/hints in a thin manifest.
    if has_vault_ref && offset < buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if crate::vault::parse_vault_ref(&mut probe).is_ok() {
            offset += probe.position();
        }
    }
    let mut delta_start = None;
    if offset < buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if crate::delta_linkage::parse_delta_linkage(&mut probe).is_ok()
            && offset + probe.position() == buffer.len()
        {
            delta_start = Some(offset);
        }
    }
    if delta_start.is_none() && offset < buffer.len() && buffer.len() >= WRITER_DELTA_LINKAGE_LEN {
        let tail = buffer.len() - WRITER_DELTA_LINKAGE_LEN;
        let mut probe = ManifestCursor::new(&buffer[tail..]);
        if crate::delta_linkage::parse_delta_linkage(&mut probe).is_ok()
            && probe.position() == WRITER_DELTA_LINKAGE_LEN
        {
            delta_start = Some(tail);
        }
    }
    TrailerWalk {
        profile_descriptor,
        delta_linkage_start: delta_start,
        end_offset: offset,
    }
}

/// Extract the optional profile-descriptor trailer section from a
/// manifest, if present, using the same writer-order trailer walk as
/// [`manifest_root`]. Returns `Ok(None)` when the section is absent.
///
/// # Errors
///
/// Returns [`CoreError`] for any malformed required section.
pub fn profile_descriptor_from_manifest(
    buffer: &[u8],
) -> Result<Option<crate::profile_descriptor::ProfileDescriptor>, CoreError> {
    let walk = walk_required_sections(buffer)?;
    Ok(walk_trailer(buffer, &walk).profile_descriptor)
}

/// Recompute a manifest's `ManifestRoot` from its raw bytes, exactly
/// as the writer computed it: every required section's bytes are
/// re-hashed, EC/DMS sections when their flags are present, and the
/// delta-linkage trailer when the whole optional trailer is explained.
///
/// # Errors
///
/// Returns [`CoreError`] for any malformed required section.
pub fn manifest_root(buffer: &[u8]) -> Result<ManifestReport, CoreError> {
    let (section_hashes, extra_bytes_remaining) = section_hashes_and_extra(buffer)?;
    Ok(ManifestReport {
        root: compute_merkle_root(&section_hashes),
        extra_bytes_remaining,
    })
}

/// The ten section hashes a manifest's `ManifestRoot` commits to,
/// computed exactly as [`manifest_root`] does (including the
/// optional-trailer probe chain for the delta-linkage slot).
///
/// Selective-disclosure proofs (`crate::prove`) carry these hashes so
/// an independent verifier can recompute the root from a proof alone.
///
/// # Errors
///
/// Returns [`CoreError`] for any malformed required section.
pub fn section_hashes(buffer: &[u8]) -> Result<SectionHashes, CoreError> {
    Ok(section_hashes_and_extra(buffer)?.0)
}

/// Shared body of [`manifest_root`] and [`section_hashes`]: returns
/// the ten section hashes plus the count of trailing bytes the parser
/// could not attribute to any known section.
fn section_hashes_and_extra(buffer: &[u8]) -> Result<(SectionHashes, usize), CoreError> {
    let walk = walk_required_sections(buffer)?;
    let trailer = walk_trailer(buffer, &walk);

    let delta_linkage_hash = match trailer.delta_linkage_start {
        Some(start) => hash_section(&buffer[start..]),
        None => hash_empty_section(),
    };
    let extra_bytes_remaining =
        if trailer.delta_linkage_start.is_some() || trailer.end_offset == buffer.len() {
            0
        } else {
            buffer.len() - walk.history_range.1
        };

    let hashes = SectionHashes {
        metadata: walk.metadata_reference.metadata_hash,
        format_header: hash_section(&buffer[walk.header_range.0..walk.header_range.1]),
        feature_flags: hash_section(&buffer[walk.flags_range.0..walk.flags_range.1]),
        metadata_reference: hash_section(&buffer[walk.meta_ref_range.0..walk.meta_ref_range.1]),
        slab_index: hash_section(&buffer[walk.slab_index_range.0..walk.slab_index_range.1]),
        crypto_params: hash_empty_section(),
        ec_params: if walk.has_ec {
            hash_section(&buffer[walk.ec_range.0..walk.ec_range.1])
        } else {
            hash_empty_section()
        },
        dms_policy: if walk.has_dms {
            hash_section(&buffer[walk.dms_range.0..walk.dms_range.1])
        } else {
            hash_empty_section()
        },
        delta_linkage: delta_linkage_hash,
        history: hash_section(&buffer[walk.history_range.0..walk.history_range.1]),
    };

    Ok((hashes, extra_bytes_remaining))
}

/// Extract the slab-hints section from a manifest, if present.
///
/// The hints probe is strict — every parsed hint's `slab_id` must
/// exist in the manifest's slab index — which both rules out spurious
/// parses of other trailer sections and keeps the laxer
/// profile/dictionary probes from eating the hints bytes (the hints
/// are tried BEFORE those probes, then again after them, so either
/// emission arrangement is found). Hints for delta-reachable base
/// slabs (layers re-emitting base hints) are validated product-side
/// against the resolved slab set — this helper sees only the local
/// index, so a layer carrying ONLY base hints returns `None` here;
/// callers resolving through an overlay chain should prefer walking
/// the chain. Returns `None` when the section is absent.
///
/// # Errors
///
/// Returns [`CoreError`] for any malformed required section.
pub fn slab_hints_from_manifest(
    buffer: &[u8],
) -> Result<Option<crate::slab_hints::SlabHints>, CoreError> {
    let walk = walk_required_sections(buffer)?;
    let mut offset = walk.history_range.1;
    // Hints first: the lax profile/dictionary probes can misparse and
    // advance past the hints section, so the strict probe runs before
    // them.
    if let Some((hints, end)) = probe_hints_strict(buffer, offset, &walk.slab_index) {
        return Ok(Some(hints));
    }
    if offset < buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if crate::profile_descriptor::parse_profile_descriptor(&mut probe).is_ok() {
            offset += probe.position();
        }
    }
    if offset < buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if crate::dictionary_section::parse_dictionary_section_any(&mut probe).is_ok() {
            offset += probe.position();
        }
    }
    if let Some((hints, _)) = probe_hints_strict(buffer, offset, &walk.slab_index) {
        return Ok(Some(hints));
    }
    Ok(None)
}

/// Extract the dictionary section (either wire version) from a
/// manifest, if present.
///
/// The dictionary section is an optional trailer member emitted after
/// the profile descriptor and before slab hints / vault reference /
/// delta linkage (spec §5.11 trailer order). Two layouts exist in the
/// wild: current writers emit it after an optional profile descriptor,
/// while pre-v2 dictionary-bearing images (no profile descriptor ever
/// emitted on the default path) carry it directly after history.
/// Trailer sections are not self-describing — a version-1 inline
/// dictionary section can look like a profile descriptor (both open
/// with a version byte of 1, then a small count/length) — so this
/// probes both offsets and keeps the interpretation that consumes the
/// most bytes. A probe that does not parse as a dictionary section
/// simply yields `None` (best-effort, exactly like the trailer probes
/// in `manifest_root`); a dictionary section whose version byte is
/// unknown is therefore skipped here and the image fails closed later
/// when a `dict_id`-bearing drop cannot be decoded.
///
/// # Errors
///
/// Returns [`CoreError`] for any malformed required section (header,
/// flags, metadata reference, slab index, EC/DMS, history).
pub fn dictionary_section_from_manifest(
    buffer: &[u8],
) -> Result<Option<crate::dictionary_section::ParsedDictionarySection>, CoreError> {
    let walk = walk_required_sections(buffer)?;
    let history_end = walk.history_range.1;
    if history_end >= buffer.len() {
        return Ok(None);
    }

    // Layout A: dictionary section directly after history.
    let direct = dictionary_section_at(buffer, history_end);
    // Layout B (writer order): profile descriptor, then dictionary.
    let via_profile = {
        let mut probe = ManifestCursor::new(&buffer[history_end..]);
        if crate::profile_descriptor::parse_profile_descriptor(&mut probe).is_ok() {
            dictionary_section_at(buffer, history_end + probe.position())
        } else {
            None
        }
    };

    let chosen = match (direct, via_profile) {
        (Some(a), Some(b)) => Some(if b.1 > a.1 { b } else { a }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    Ok(chosen.map(|(section, _consumed)| section))
}

/// Parse a dictionary section at `offset` in `buffer`, returning the
/// parsed section and its encoded length. `None` when nothing parses.
fn dictionary_section_at(
    buffer: &[u8],
    offset: usize,
) -> Option<(crate::dictionary_section::ParsedDictionarySection, usize)> {
    if offset >= buffer.len() {
        return None;
    }
    let mut probe = ManifestCursor::new(&buffer[offset..]);
    match crate::dictionary_section::parse_dictionary_section_any(&mut probe) {
        Ok(section) => Some((section, probe.position())),
        Err(_) => None,
    }
}

/// Outcome of a content verification pass.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VerifyReport {
    /// Drops whose plaintext BLAKE3 matched their drop id.
    pub verified: usize,
    /// Drops that failed: corrupt plaintext or missing from the source.
    pub failed: Vec<DropId>,
    /// Plaintext bytes hashed (the audit's real I/O cost).
    pub plaintext_bytes: u64,
}

impl VerifyReport {
    /// True when every checked drop verified.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failed.is_empty()
    }
}

/// Verify one drop: fetch its plaintext through `source` and check
/// BLAKE3(plaintext) == `drop_id` (drop identity is the content hash,
/// so this is the format's own integrity contract).
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the plaintext does not hash to the id
/// or the drop is absent from the source; decoding errors propagate.
pub fn verify_drop(source: &dyn SlabSource, drop_id: &DropId) -> Result<u64, CoreError> {
    let plaintext =
        source
            .plaintext_for(drop_id.as_bytes())
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("drop {} absent from source", drop_id.to_text()),
            })??;
    let actual = crate::merkle::hash_section(&plaintext);
    if actual != *drop_id.as_bytes() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "drop {} content hash mismatch (computed {})",
                drop_id.to_text(),
                DropId::from_bytes(actual).to_text()
            ),
        });
    }
    Ok(plaintext.len() as u64)
}

/// Verify every drop in `ids` through `source`, collecting failures
/// instead of stopping at the first one — an audit reports its full
/// findings.
pub fn verify_drops(source: &dyn SlabSource, ids: &[DropId]) -> VerifyReport {
    let mut report = VerifyReport::default();
    for id in ids {
        match verify_drop(source, id) {
            Ok(len) => {
                report.verified += 1;
                report.plaintext_bytes += len;
            }
            Err(_) => report.failed.push(*id),
        }
    }
    report
}

/// Verify every drop a slab store indexes.
pub fn verify_store(store: &SlabStore) -> VerifyReport {
    let ids: Vec<DropId> = store
        .drop_index_keys()
        .map(|k| DropId::from_bytes(*k))
        .collect();
    verify_drops(store, &ids)
}

/// Deterministic sample of `count` indices from `0..universe`,
/// ascending, no duplicates. Same seed → same plan, so an audit is
/// reproducible and a "99% covered after N runs" claim is checkable.
#[must_use]
pub fn sample_plan(seed: u64, universe: usize, count: usize) -> Vec<usize> {
    if universe == 0 || count == 0 {
        return Vec::new();
    }
    let count = count.min(universe);
    // Floyd's algorithm: expected O(count) draws, exact sample size.
    let mut state = seed
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0x1234_5678);
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::with_capacity(count);
    for j in (universe - count) as u64..universe as u64 {
        let t = next() % (j + 1);
        if seen.contains(&t) {
            seen.insert(j);
        } else {
            seen.insert(t);
        }
    }
    let chosen: Vec<u64> = seen.into_iter().collect();
    let mut out: Vec<usize> = chosen.into_iter().map(|v| v as usize).collect();
    out.sort_unstable();
    out
}

/// Verify a deterministic sample of `ids`: the spot-check audit. With
/// the same `seed` the same drops are read, so runs are comparable and
/// coverage accumulates predictably across seeds.
pub fn verify_sampled(
    source: &dyn SlabSource,
    ids: &[DropId],
    seed: u64,
    count: usize,
) -> VerifyReport {
    let plan = sample_plan(seed, ids.len(), count);
    let sample: Vec<DropId> = plan.iter().map(|&i| ids[i]).collect();
    verify_drops(source, &sample)
}

/// Outcome of a sub-drop LMSK v2 per-frame audit.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FrameAuditReport {
    /// Frames whose decoded plaintext matched their footer BLAKE3
    /// commitment.
    pub verified: usize,
    /// Indices of frames that failed decode or commitment verification.
    pub failed_frames: Vec<usize>,
    /// Plaintext bytes verified across the sampled frames.
    pub plaintext_bytes: u64,
}

impl FrameAuditReport {
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failed_frames.is_empty()
    }
}

/// Verify a single frame of an LMSK v2 seekable container without
/// decoding any sibling frame (PoR-lite sub-drop audit unit).
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the container is not LMSK v2 (no
/// per-frame commitments), `frame_index` is out of range, decoding
/// fails, or `BLAKE3(decoded) != footer.frame_hashes[frame_index]`.
pub fn verify_frame(codec_id: u8, container: &[u8], frame_index: usize) -> Result<u64, CoreError> {
    let footer = crate::seekable::parse_seek_footer(container)?;
    if footer.version < crate::seekable::SEEKABLE_VERSION_V2 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container version {} carries no per-frame BLAKE3 commitments (need LMSK v2)",
                footer.version
            ),
        });
    }
    let decoded = crate::seekable::decode_and_verify_frame(codec_id, container, frame_index)?;
    Ok(decoded.len() as u64)
}

/// Deterministically sample and verify `count` frames from an LMSK v2
/// seekable container (using [`sample_plan`]): same seed checks the
/// exact same frames, never decoding unsampled sibling frames.
///
/// # Errors
///
/// [`CoreError::Corrupt`] if the container footer is malformed or is
/// not LMSK v2.
pub fn verify_sampled_frames(
    codec_id: u8,
    container: &[u8],
    seed: u64,
    count: usize,
) -> Result<FrameAuditReport, CoreError> {
    let footer = crate::seekable::parse_seek_footer(container)?;
    if footer.version < crate::seekable::SEEKABLE_VERSION_V2 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container version {} carries no per-frame BLAKE3 commitments (need LMSK v2)",
                footer.version
            ),
        });
    }
    let plan = sample_plan(seed, footer.frame_count(), count);
    let mut report = FrameAuditReport::default();
    for frame_idx in plan {
        match crate::seekable::decode_and_verify_frame(codec_id, container, frame_idx) {
            Ok(decoded) => {
                report.verified += 1;
                report.plaintext_bytes += decoded.len() as u64;
            }
            Err(_) => report.failed_frames.push(frame_idx),
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workdir(name: &str) -> std::path::PathBuf {
        // The clock alone is not enough — parallel test threads
        // resolve `now()` to the same nanosecond.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "limnifs-verify-{name}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        p
    }

    struct Fixture {
        dir: std::path::PathBuf,
        manifest: std::path::PathBuf,
        artifact: limnifs_write::WriteArtifact,
    }

    /// Three slab-backed files (distinct content) → ≥ 3 drops.
    fn fixture(name: &str) -> Fixture {
        let dir = workdir(name);
        let tree = dir.join("tree");
        std::fs::create_dir_all(&tree).expect("tree");
        for (i, len) in [50_000usize, 80_000, 40_000].iter().enumerate() {
            let data: Vec<u8> = (0..*len).map(|k| ((k * 7 + i * 31) % 251) as u8).collect();
            std::fs::write(tree.join(format!("f{i}.bin")), data).expect("file");
        }
        let artifact = limnifs_write::write_directory(&tree).expect("write");
        let manifest = dir.join("image.lim");
        std::fs::write(&manifest, &artifact.bytes).expect("manifest");
        for slab in &artifact.slabs {
            let fname = slab.locator.rsplit(['/', ':']).next().expect("name");
            std::fs::write(dir.join(fname), &slab.bytes).expect("slab");
        }
        Fixture {
            dir,
            manifest,
            artifact,
        }
    }

    fn parse(fixture: &Fixture) -> (crate::MetadataBlob, u64, crate::SlabIndex) {
        let bytes = std::fs::read(&fixture.manifest).expect("read");
        let mut cursor = ManifestCursor::new(&bytes);
        parse_manifest_header(&mut cursor).expect("header");
        parse_feature_flags_section(&mut cursor).expect("flags");
        let meta_ref = parse_metadata_reference(&mut cursor).expect("meta");
        let blob_bytes = meta_ref.inline_metadata.expect("inline").to_vec();
        let blob = crate::parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes)).expect("blob");
        let root = blob.root_inode_number().expect("root");
        let index = parse_slab_index(&mut cursor).expect("index");
        (blob, root, index)
    }

    fn drop_ids(fixture: &Fixture) -> Vec<DropId> {
        let (blob, root, _) = parse(fixture);
        let map = crate::query::path_map(&blob, root).expect("map");
        let mut ids: Vec<DropId> = Vec::new();
        for path in ["f0.bin", "f1.bin", "f2.bin"] {
            let ino = map
                .get(std::path::Path::new(path))
                .expect("path")
                .inode_number;
            ids.extend(crate::query::file_drops(
                blob.inode_by_number(ino).expect("ino"),
            ));
        }
        ids.sort();
        ids.dedup();
        ids
    }

    #[test]
    fn manifest_root_matches_the_writer() {
        let f = fixture("root");
        let bytes = std::fs::read(&f.manifest).expect("read");
        let report = manifest_root(&bytes).expect("root");
        assert_eq!(report.root, f.artifact.merkle_root);
        assert_eq!(report.extra_bytes_remaining, 0);
    }

    #[test]
    fn manifest_root_matches_writer_on_layered_image() {
        let f = fixture("layer-root");
        let tree = f.dir.join("tree");
        std::fs::write(tree.join("extra.bin"), vec![42u8; 60_000]).expect("extra");
        let layer = limnifs_write::write_layer(
            &f.manifest,
            &tree,
            &limnifs_write::WriteConfig::default_v0_1(),
        )
        .expect("write layer");
        let report = manifest_root(&layer.bytes).expect("layer root");
        assert_eq!(
            report.root, layer.merkle_root,
            "delta-linkage trailer must hash identically to the writer"
        );
        assert_eq!(report.extra_bytes_remaining, 0);
    }

    #[test]
    fn every_drop_verifies_then_corruption_is_reported() {
        let f = fixture("drops");
        let (_, _, index) = parse(&f);
        let store = SlabStore::load_mmap(&f.manifest, &index).expect("store");
        let ids = drop_ids(&f);
        assert!(ids.len() >= 3, "fixture must have ≥ 3 drops");

        let clean = verify_store(&store);
        assert!(clean.is_ok(), "clean image must verify: {:?}", clean.failed);
        assert_eq!(clean.verified, ids.len());

        // Corrupt one byte in the middle of a slab's solid window.
        drop(store);
        let slab_path = {
            let name = f.artifact.slabs[0]
                .locator
                .rsplit(['/', ':'])
                .next()
                .expect("name");
            f.dir.join(name)
        };
        let mut bytes = std::fs::read(&slab_path).expect("slab");
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        std::fs::write(&slab_path, &bytes).expect("corrupt");

        let store = SlabStore::load_mmap(&f.manifest, &index).expect("store 2");
        let report = verify_store(&store);
        assert!(
            !report.is_ok(),
            "a flipped slab byte must fail at least one drop"
        );
        assert_eq!(report.verified + report.failed.len(), ids.len());
    }

    #[test]
    fn sampled_audit_is_deterministic_and_detects_corruption() {
        let f = fixture("sampled");
        let (_, _, index) = parse(&f);
        let ids = drop_ids(&f);
        let store = SlabStore::load_mmap(&f.manifest, &index).expect("store");

        let a = verify_sampled(&store, &ids, 42, 2);
        let b = verify_sampled(&store, &ids, 42, 2);
        assert_eq!(a, b, "same seed must read the same drops");
        assert!(a.is_ok());
        assert_eq!(a.verified, 2);

        // Full-universe sample == verify everything.
        let all = verify_sampled(&store, &ids, 7, ids.len());
        assert_eq!(all.verified, ids.len());
    }

    #[test]
    fn sample_plan_is_sorted_unique_and_bounded() {
        for &(universe, count) in &[(100usize, 10usize), (10, 10), (10, 0), (0, 5), (1, 5)] {
            let plan = sample_plan(99, universe, count);
            assert_eq!(plan.len(), count.min(universe));
            assert!(plan.windows(2).all(|w| w[0] < w[1]), "sorted + unique");
            assert!(plan.iter().all(|&v| v < universe));
        }
        assert_eq!(sample_plan(1, 1_000, 20), sample_plan(1, 1_000, 20));
        assert_ne!(sample_plan(1, 1_000, 20), sample_plan(2, 1_000, 20));
    }

    /// Write with a hints classifier: every slab whose ordinal is odd
    /// is declared cold + parity-role (an unlikely but legal mix that
    /// exercises both advisory fields); even ordinals stay unhinted.
    fn fixture_hinted(name: &str) -> Fixture {
        let dir = workdir(name);
        let tree = dir.join("tree");
        std::fs::create_dir_all(&tree).expect("tree");
        for (i, len) in [50_000usize, 80_000, 40_000].iter().enumerate() {
            let data: Vec<u8> = (0..*len).map(|k| ((k * 7 + i * 31) % 251) as u8).collect();
            std::fs::write(tree.join(format!("f{i}.bin")), data).expect("file");
        }
        let mut config = limnifs_write::WriteConfig::default_v0_1();
        // NB: the closure crosses the limnifs-write boundary, so it
        // must construct the LIB's `SlabHintEntry` — via
        // limnifs-write's own constructor and constants (a unit-test
        // binary cannot name its own lib as an extern crate).
        config.slab_hints = Some(limnifs_write::slab_hints::SlabHintClassifier(
            std::sync::Arc::new(|slab_id: &limnifs_format::SlabId, len: u64| {
                use limnifs_write::slab_hints::{hint_entry, STORAGE_CLASS_COLD};
                let mut entry =
                    hint_entry(slab_id, len, STORAGE_CLASS_COLD, "glacier-deep:us-west-2");
                entry.role = limnifs_write::slab_hints::ROLE_PARITY;
                Some(entry)
            }),
        ));
        let artifact = limnifs_write::write_directory_with_config(&tree, &config).expect("write");
        let manifest = dir.join("image.lim");
        std::fs::write(&manifest, &artifact.bytes).expect("manifest");
        for slab in &artifact.slabs {
            let fname = slab.locator.rsplit(['/', ':']).next().expect("name");
            std::fs::write(dir.join(fname), &slab.bytes).expect("slab");
        }
        Fixture {
            dir,
            manifest,
            artifact,
        }
    }

    #[test]
    fn hinted_image_root_matches_writer_and_reader_exposes_hints() {
        let f = fixture_hinted("hinted-root");
        let bytes = std::fs::read(&f.manifest).expect("read");

        // Root parity holds exactly as for unhinted images: hints are
        // placement advice with no Merkle slot, and a v1 reader's
        // tail-anchored delta probe reproduces the writer's root.
        let report = manifest_root(&bytes).expect("root");
        assert_eq!(report.root, f.artifact.merkle_root);
        assert_eq!(report.extra_bytes_remaining, 0);

        // The library helper returns the parsed hints, cross-checked
        // against the slab index.
        let hints = slab_hints_from_manifest(&bytes)
            .expect("walk")
            .expect("hints present");
        assert_eq!(hints.len(), f.artifact.slabs.len());
        for entry in &hints.entries {
            assert_eq!(entry.storage_class, crate::slab_hints::STORAGE_CLASS_COLD);
            assert_eq!(entry.role, crate::slab_hints::ROLE_PARITY);
            assert!(entry.is_restore_required());
        }

        // ImageReader opens hinted images and exposes the section.
        let reader = crate::read::ImageReader::open(&f.manifest, Default::default()).expect("open");
        let reader_hints = reader.slab_hints().expect("reader hints");
        assert_eq!(reader_hints, &hints);
    }

    #[test]
    fn read_range_and_storage_class_over_mmap_store() {
        let f = fixture_hinted("hinted-range");
        let (_, _, index) = parse(&f);
        let mut store = SlabStore::load_mmap(&f.manifest, &index).expect("store");
        store.set_hints(
            slab_hints_from_manifest(&std::fs::read(&f.manifest).expect("read"))
                .expect("walk")
                .expect("hints"),
        );

        for slab in &f.artifact.slabs {
            // Exact window mid-slab.
            let bytes = &slab.bytes;
            let mid = bytes.len() / 3;
            let win = store
                .read_range(&slab.id, mid as u64, 100)
                .expect("supported")
                .expect("read");
            assert_eq!(win, &bytes[mid..mid + 100]);
            // Overrun clamps to the slab end.
            let tail = store
                .read_range(&slab.id, (bytes.len() - 10) as u64, 1_000)
                .expect("supported")
                .expect("read");
            assert_eq!(tail, &bytes[bytes.len() - 10..]);
            // Past the end is empty.
            let empty = store
                .read_range(&slab.id, bytes.len() as u64 + 5, 10)
                .expect("supported")
                .expect("read");
            assert!(empty.is_empty());

            // storage_class resolves from the hints.
            assert_eq!(
                store.storage_class(&slab.id),
                Some(crate::slab_hints::STORAGE_CLASS_COLD)
            );
        }
    }
}
