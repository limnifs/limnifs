//! Deep verification and self-healing repair (#592).
//!
//! One public orchestrator over the verification and parity primitives:
//! [`deep_verify_and_repair`] walks a standalone image's slab sidecars,
//! classifies every slab (missing / truncated / corrupt / drop
//! corruption), decodes the drops (all of them, or a deterministic
//! sample) and verifies their `BLAKE3` identity — plus every LMSK v2
//! frame commitment on seekable drops — and, when repair is explicitly
//! enabled, rebuilds damaged slabs from their `.ec` Reed-Solomon parity
//! sidecars ([`crate::ec_repair::repair_slab_bytes`]) and re-verifies
//! them.
//!
//! **Read-only by default.** With [`DeepVerifyOptions::repair`] false the
//! pass writes nothing: it returns the same deterministic,
//! serde-serializable [`DeepRepairReport`] with each issue marked
//! [`RepairStatus::Planned`].
//!
//! The report's JSON encoding follows the #591 contract: a `version`
//! field ([`DEEP_REPAIR_JSON_VERSION`]), lowercase-hex hashes and drop
//! ids, and a deterministic issue order (slab ordinal).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use limnifs_format::{DropId, SlabId};
use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::slab_index::{parse_slab_index, SlabIndexEntry};
use crate::slab_reader::parse_slab;
use crate::slab_store::SlabStore;
use crate::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, verify,
    ManifestCursor,
};

/// Version of the [`DeepRepairReport`] JSON document.
pub const DEEP_REPAIR_JSON_VERSION: u8 = 1;

/// What the verification found wrong with a slab.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlabProblem {
    /// The slab sidecar file is absent (or has no `file:` locator).
    Missing,
    /// The slab file is shorter than the length its header declares.
    Truncated,
    /// The slab bytes fail to parse, or do not hash to the slab id.
    Corrupt,
    /// The slab parses and hashes correctly, but some drops fail
    /// verification.
    DropCorrupt,
}

/// What was done about a slab problem.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairStatus {
    /// Detected in read-only mode (`repair = false`); no writes were
    /// made. Parity repair would be attempted in repair mode.
    Planned,
    /// Repaired from parity and re-verified.
    Repaired,
    /// Not repairable: no parity sidecar, damage beyond the
    /// Reed-Solomon capacity, or a drop failure parity cannot address.
    Unrepairable,
}

/// One slab affected by a verification issue.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SlabIssue {
    /// Slab ordinal (`SlabId.ordinal`).
    pub ordinal: u64,
    /// `SlabId.hash` (hex in JSON).
    #[serde(with = "crate::serde_hex::hex_array32")]
    pub slab_hash: [u8; 32],
    /// What was wrong.
    pub problem: SlabProblem,
    /// What was (or would be) done about it.
    pub status: RepairStatus,
    /// Shard indices reconstructed (`0..k` data, `k..k+m` parity).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reconstructed: Vec<usize>,
    /// Drop ids in this slab that failed verification (hex in JSON).
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "crate::serde_hex::hex_vec32"
    )]
    pub failed_drops: Vec<[u8; 32]>,
    /// Human-readable detail (e.g. why the slab is unrepairable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Deterministic report of one [`deep_verify_and_repair`] pass.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeepRepairReport {
    /// Document version ([`DEEP_REPAIR_JSON_VERSION`]).
    pub version: u8,
    /// `"full"` (every drop) or `"sampled"` (a deterministic sample).
    pub mode: String,
    /// Sample seed (sampled mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_seed: Option<u64>,
    /// Sample size in drops (sampled mode only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_count: Option<usize>,
    /// True when repair was disabled — the pass wrote nothing.
    pub read_only: bool,
    /// Slabs indexed by the manifest.
    pub slabs_total: usize,
    /// Slabs that verified (after any repair).
    pub slabs_ok: usize,
    /// Drops verified (`BLAKE3(plaintext) == drop_id`).
    pub drops_verified: usize,
    /// LMSK v2 frames verified across the verified seekable drops.
    pub frames_verified: usize,
    /// Slabs repaired from parity during this pass.
    pub slabs_repaired: usize,
    /// Slabs left unrepairable.
    pub slabs_unrepairable: usize,
    /// One entry per slab with an issue, in slab-ordinal order.
    pub issues: Vec<SlabIssue>,
}

impl DeepRepairReport {
    /// True when no issue was found at all.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.issues.is_empty()
    }

    /// True when the image is healthy after the pass: no issue, or
    /// every issue was repaired.
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.issues
            .iter()
            .all(|i| i.status == RepairStatus::Repaired)
    }
}

/// Options for [`deep_verify_and_repair`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DeepVerifyOptions {
    /// `None` verifies every drop in the image (full mode).
    /// `Some((seed, count))` verifies `count` drops drawn
    /// deterministically from the image's drop list (slab ordinal, then
    /// record order) with [`crate::verify::sample_plan`].
    pub sample: Option<(u64, usize)>,
    /// When true, damaged slabs are rebuilt from their `.ec` parity
    /// sidecars and rewritten (atomic replace). When false the pass is
    /// strictly read-only.
    pub repair: bool,
}

enum SlabClass {
    Ok,
    Problem(SlabProblem, Option<String>),
}

fn classify_slab(raw: Option<&[u8]>, expected: &SlabId) -> SlabClass {
    let Some(bytes) = raw else {
        return SlabClass::Problem(SlabProblem::Missing, None);
    };
    match parse_slab(bytes) {
        Ok(view) => {
            if view.header().slab_id != *expected {
                return SlabClass::Problem(
                    SlabProblem::Corrupt,
                    Some("slab header id does not match the slab index".into()),
                );
            }
            if crate::merkle::hash_section(&bytes[crate::slab::SLAB_HEADER_LEN..]) != expected.hash
            {
                return SlabClass::Problem(
                    SlabProblem::Corrupt,
                    Some("slab content does not hash to its slab id".into()),
                );
            }
            SlabClass::Ok
        }
        Err(e) => {
            // The header declares total_length at bytes 46..54: a file
            // shorter than that is truncated; anything else is corrupt.
            let truncated = bytes.len() >= 54 && {
                let mut a = [0u8; 8];
                a.copy_from_slice(&bytes[46..54]);
                u64::from_le_bytes(a) > bytes.len() as u64
            };
            if truncated {
                SlabClass::Problem(SlabProblem::Truncated, Some(e.to_string()))
            } else {
                SlabClass::Problem(SlabProblem::Corrupt, Some(e.to_string()))
            }
        }
    }
}

fn sidecar_path(dir: &Path, entry: &SlabIndexEntry) -> Option<PathBuf> {
    for locator in &entry.locators {
        if let Ok(name) = crate::locator::local_sidecar_name(&locator.uri) {
            return Some(dir.join(name));
        }
    }
    None
}

/// Atomically replace a sidecar: write a sibling temp file then rename,
/// so an interrupted repair never leaves a half-written file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let tmp = path.with_file_name(format!(
        "{}.repair.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("slab")
    ));
    std::fs::write(&tmp, bytes).map_err(|e| CoreError::Corrupt {
        reason: format!("deep repair: write {}: {e}", tmp.display()),
    })?;
    std::fs::rename(&tmp, path).map_err(|e| CoreError::Corrupt {
        reason: format!("deep repair: rename {}: {e}", path.display()),
    })
}

/// Attempt parity repair of one slab: read `<slab>.ec`, reconstruct up
/// to `m` damaged shards, rewrite the slab (and parity sidecar when
/// it changed). Returns the reconstructed shard indices and the healthy
/// slab bytes.
fn attempt_repair(slab_path: &Path, raw: Option<&[u8]>) -> Result<(Vec<usize>, Vec<u8>), String> {
    let ec_path = PathBuf::from(format!("{}.ec", slab_path.display()));
    let ec_bytes =
        std::fs::read(&ec_path).map_err(|_| "no parity sidecar (.ec) for this slab".to_string())?;
    let parity = crate::ec_repair::SlabParitySet::deserialize(&ec_bytes)
        .map_err(|e| format!("parity sidecar unreadable: {e}"))?;
    let outcome = crate::ec_repair::repair_slab_bytes(raw, &parity)
        .map_err(|e| format!("parity repair failed: {e}"))?;
    if outcome.reconstructed.is_empty() {
        return Err("parity check reports no damaged shards".to_string());
    }
    write_atomic(slab_path, &outcome.slab_bytes).map_err(|e| e.to_string())?;
    write_atomic(&ec_path, &outcome.parity.serialize()).map_err(|e| e.to_string())?;
    Ok((outcome.reconstructed, outcome.slab_bytes))
}

/// Deep-verify a standalone image and (optionally) repair damaged slabs
/// from their `.ec` parity sidecars.
///
/// Slab-level issues (missing / truncated / corrupt sidecar) are
/// detected on every slab. Drops are verified in the `sample` mode
/// (`None` = every drop), and every LMSK v2 frame commitment of a
/// verified seekable drop is counted. With `repair` false the pass is
/// read-only; with `repair` true a damaged slab is rebuilt from its
/// parity sidecar, rewritten atomically and re-verified.
///
/// # Errors
/// [`CoreError`] when the manifest itself cannot be read or parsed.
/// Per-slab and per-drop problems are reported in the report, not as
/// errors.
#[allow(clippy::too_many_lines)]
pub fn deep_verify_and_repair(
    manifest_path: &Path,
    options: &DeepVerifyOptions,
) -> Result<DeepRepairReport, CoreError> {
    let manifest_bytes = std::fs::read(manifest_path).map_err(|e| CoreError::Corrupt {
        reason: format!(
            "deep verify: cannot read manifest {}: {e}",
            manifest_path.display()
        ),
    })?;
    let dir = manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut cursor = ManifestCursor::new(&manifest_bytes);
    parse_manifest_header(&mut cursor)?;
    let _ = parse_feature_flags_section(&mut cursor)?;
    let _ = parse_metadata_reference(&mut cursor)?;
    let slab_index = parse_slab_index(&mut cursor)?;
    let dict_section = verify::dictionary_section_from_manifest(&manifest_bytes)?;

    let total = slab_index.entries.len();
    let mut issues: Vec<SlabIssue> = Vec::new();
    // Final healthy slab bytes per slab-index position (None = still bad).
    let mut healthy: Vec<Option<Vec<u8>>> = Vec::with_capacity(total);

    for entry in &slab_index.entries {
        let path = sidecar_path(dir, entry);
        let raw = match &path {
            Some(p) => match std::fs::read(p) {
                Ok(b) => Some(b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    return Err(CoreError::Corrupt {
                        reason: format!("deep verify: read {}: {e}", p.display()),
                    });
                }
            },
            None => None,
        };
        match classify_slab(raw.as_deref(), &entry.slab_id) {
            SlabClass::Ok => healthy.push(raw),
            SlabClass::Problem(problem, detail) => {
                let mut issue = SlabIssue {
                    ordinal: entry.slab_id.ordinal,
                    slab_hash: entry.slab_id.hash,
                    problem,
                    status: RepairStatus::Planned,
                    reconstructed: Vec::new(),
                    failed_drops: Vec::new(),
                    detail,
                };
                let mut repaired_bytes: Option<Vec<u8>> = None;
                if options.repair {
                    match (path.as_deref(), problem) {
                        (
                            Some(p),
                            SlabProblem::Missing | SlabProblem::Truncated | SlabProblem::Corrupt,
                        ) => {
                            match attempt_repair(p, raw.as_deref()) {
                                Ok((reconstructed, bytes)) => {
                                    // Re-verify the rebuilt slab before trusting it.
                                    match classify_slab(Some(&bytes), &entry.slab_id) {
                                        SlabClass::Ok => {
                                            issue.status = RepairStatus::Repaired;
                                            issue.reconstructed = reconstructed;
                                            repaired_bytes = Some(bytes);
                                        }
                                        SlabClass::Problem(_, why) => {
                                            issue.status = RepairStatus::Unrepairable;
                                            issue.detail = why;
                                        }
                                    }
                                }
                                Err(why) => {
                                    issue.status = RepairStatus::Unrepairable;
                                    issue.detail = Some(why);
                                }
                            }
                        }
                        (None, _) => {
                            issue.status = RepairStatus::Unrepairable;
                            issue.detail = Some("no local file: locator for the slab".into());
                        }
                        (Some(_), _) => {
                            issue.status = RepairStatus::Unrepairable;
                            issue.detail = Some("drop corruption inside a hash-valid slab".into());
                        }
                    }
                }
                healthy.push(repaired_bytes);
                issues.push(issue);
            }
        }
    }

    // Verify drops over the healthy slabs, in deterministic order
    // (slab ordinal, then record order).
    let healthy_bytes: Vec<Vec<u8>> = healthy.iter().filter_map(|b| b.clone()).collect();
    let mut store = SlabStore::from_bytes(healthy_bytes)?;
    if let Some(section) = &dict_section {
        // A dictionary drop living in a damaged slab fails resolution
        // here; dictionary-aided drops then fail verification and are
        // reported, rather than aborting the whole pass.
        let _ = crate::dictionary_section::install_dictionaries(&mut store, section);
    }

    // (slab-index position, drop id, is LMSK container) in slab order.
    let mut drops: Vec<(usize, [u8; 32], bool)> = Vec::new();
    for (i, bytes) in healthy.iter().enumerate() {
        let Some(bytes) = bytes else { continue };
        let Ok(view) = parse_slab(bytes) else {
            continue;
        };
        for record in view.drop_records() {
            drops.push((
                i,
                *record.drop_id.as_bytes(),
                record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0,
            ));
        }
    }
    let selected: Vec<usize> = match options.sample {
        None => (0..drops.len()).collect(),
        Some((seed, count)) => verify::sample_plan(seed, drops.len(), count),
    };

    let mut drops_verified = 0usize;
    let mut frames_verified = 0usize;
    let mut failed_by_slab: BTreeMap<u64, Vec<[u8; 32]>> = BTreeMap::new();
    for &di in &selected {
        let (slot, drop_id, seekable) = drops[di];
        let verified = verify::verify_drop(
            &store as &dyn crate::slab_source::SlabSource,
            &DropId::from_bytes(drop_id),
        );
        if verified.is_ok() {
            drops_verified += 1;
            if seekable {
                if let Some((raw, _)) = store.raw_window(&drop_id) {
                    if let Ok(footer) = crate::seekable::parse_seek_footer(raw) {
                        if footer.version >= crate::seekable::SEEKABLE_VERSION_V2 {
                            frames_verified += footer.frame_count();
                        }
                    }
                }
            }
        } else {
            let ordinal = slab_index.entries[slot].slab_id.ordinal;
            failed_by_slab.entry(ordinal).or_default().push(drop_id);
        }
    }
    // Merge drop failures into the issue list (unrepairable: parity
    // cannot rebuild a hash-valid slab whose drops fail to verify).
    for (ordinal, failed) in failed_by_slab {
        let slot = slab_index
            .entries
            .iter()
            .position(|e| e.slab_id.ordinal == ordinal)
            .expect("failure ordinal comes from the slab index");
        let entry = &slab_index.entries[slot];
        if let Some(issue) = issues.iter_mut().find(|i| i.ordinal == ordinal) {
            issue.failed_drops = failed;
        } else {
            issues.push(SlabIssue {
                ordinal,
                slab_hash: entry.slab_id.hash,
                problem: SlabProblem::DropCorrupt,
                status: RepairStatus::Unrepairable,
                reconstructed: Vec::new(),
                failed_drops: failed,
                detail: Some("drops in a hash-valid slab failed verification".into()),
            });
        }
    }
    issues.sort_by_key(|i| i.ordinal);

    let slabs_repaired = issues
        .iter()
        .filter(|i| i.status == RepairStatus::Repaired)
        .count();
    let slabs_unrepairable = issues
        .iter()
        .filter(|i| i.status == RepairStatus::Unrepairable)
        .count();
    let slabs_ok = total - issues.len() + slabs_repaired;

    let (mode, sample_seed, sample_count) = match options.sample {
        None => ("full".to_string(), None, None),
        Some((seed, count)) => ("sampled".to_string(), Some(seed), Some(count)),
    };
    Ok(DeepRepairReport {
        version: DEEP_REPAIR_JSON_VERSION,
        mode,
        sample_seed,
        sample_count,
        read_only: !options.repair,
        slabs_total: total,
        slabs_ok,
        drops_verified,
        frames_verified,
        slabs_repaired,
        slabs_unrepairable,
        issues,
    })
}
