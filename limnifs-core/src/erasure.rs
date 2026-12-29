//! Cryptographic erasure (#498) — destroy the ability to decrypt one
//! file by destroying the per-drop key envelopes that protect its
//! drops, and record the destruction in a verifiable, hash-chained
//! audit log.
//!
//! ## Model
//!
//! A vault sealed with per-drop key envelopes
//! ([`crate::vault_crypto::write_drop_key_envelope`]) gives every drop
//! its own random 32-byte secret, wrapped to the vault's recipients with
//! the existing HPKE X25519 envelope construction and stored at
//! `<vault>/drop-keys/<hex[..2]>/<hex>.lkey`. The drop's ciphertext in
//! the slabs is sealed with the same `seal_drop` derivation as
//! vault-level encryption, using that per-drop secret in place of a
//! master key.
//!
//! Erasing a path:
//!
//! 1. resolves the path through the snapshot's metadata to its drop ids
//!    ([`drops_for_path`]),
//! 2. removes each drop's `.lkey` envelope file
//!    ([`crate::vault_crypto::remove_drop_key_envelope`]), and
//! 3. appends a hash-chained record to `<vault>/erasure.log`
//!    ([`erase_path`]).
//!
//! The slab bytes are never rewritten: they stay in place as ciphertext
//! that no longer has a key anywhere in the vault. Other files keep
//! their own envelopes and stay readable. Erasing again is idempotent
//! and records `removed = 0` with every drop counted as
//! `already_erased`.
//!
//! ## Audit log (`erasure.log`)
//!
//! ```text
//! magic "LERS" (4) || version 1 (1) || record*
//! record body = prev_hash(32) || timestamp_unix(8 LE)
//!             || path_len(4 LE) || path(utf8)
//!             || drop_count(4 LE) || drop_id(32)*
//!             || removed(4 LE) || already_erased(4 LE)
//! record hash = BLAKE3-derive-key("limnifs erasure record v1", body)
//! record      = body || hash
//! ```
//!
//! Each record links to the previous record's hash (genesis = 32 zero
//! bytes), so rewriting or deleting an entry breaks the chain.
//! [`verify_erasure_log`] walks the chain and additionally checks that
//! no recorded drop still has a key envelope in the vault.
//!
//! ## Threat-model limits
//!
//! Cryptographic erasure destroys the *vault's* copy of the key. It is
//! only as complete as key custody: backups, replicas, snapshots of the
//! vault directory, or an already-unwrapped keyring in memory/on tape
//! can still decrypt the ciphertext. If a key may have been copied or
//! exposed, the data must be treated as compromised — rotate/re-encrypt,
//! not merely erase. Drop ids and metadata (file names, sizes, tree
//! structure) remain readable; only the content loses its key. Because
//! drops are content-addressed and deduplicated across files and
//! snapshots, erasing a path also destroys any other path/snapshot that
//! shares one of its drops.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::vault_crypto;

/// Audit log file name inside a vault directory.
pub const ERASURE_LOG_FILE: &str = "erasure.log";

/// Audit log magic bytes (`LERS`).
pub const ERASURE_LOG_MAGIC: &[u8; 4] = b"LERS";

/// Audit log format version.
pub const ERASURE_LOG_VERSION: u8 = 1;

/// Domain-separation context for one record's hash.
const RECORD_HASH_CONTEXT: &str = "limnifs erasure record v1";

/// Previous-hash value for the first record.
const GENESIS_HASH: [u8; 32] = [0u8; 32];

/// Fixed record prefix: `prev_hash(32) + timestamp(8)`.
const RECORD_PREFIX_LEN: usize = 32 + 8;

/// One entry in `<vault>/erasure.log`.
///
/// JSON (`serde_json`): hashes and drop ids are lowercase hex strings
/// (`drops`: array of 64-char hex strings).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ErasureRecord {
    /// Unix timestamp (seconds) supplied by the caller.
    pub timestamp_unix: u64,
    /// Slash-separated path inside the snapshot that was erased.
    pub path: String,
    /// Drop ids whose key envelopes were destroyed (hex in JSON).
    #[serde(with = "crate::serde_hex::hex_vec32")]
    pub drops: Vec<[u8; 32]>,
    /// Number of key envelopes removed by this call.
    pub removed: u32,
    /// Number of drops whose key envelope was already absent.
    pub already_erased: u32,
    /// Hash of the previous record (`[0; 32]` for the first; hex in JSON).
    #[serde(with = "crate::serde_hex::hex_array32")]
    pub prev_hash: [u8; 32],
    /// Hash of this record's body (hex in JSON).
    #[serde(with = "crate::serde_hex::hex_array32")]
    pub hash: [u8; 32],
}

/// Result of verifying `<vault>/erasure.log`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ErasureAuditReport {
    /// Number of records in the log.
    pub records: usize,
    /// Number of unique drop ids recorded as erased.
    pub erased_drops: usize,
    /// Recorded erased drops that still have a key envelope in the
    /// vault (should always be empty for a clean erasure; hex in JSON).
    #[serde(with = "crate::serde_hex::hex_vec32")]
    pub remaining_key_envelopes: Vec<[u8; 32]>,
}

impl ErasureAuditReport {
    /// True when the chain is valid and every recorded drop's key
    /// envelope is absent.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.remaining_key_envelopes.is_empty()
    }
}

fn erasure_io(e: std::io::Error) -> CoreError {
    CoreError::Corrupt {
        reason: format!("erasure: I/O: {e}"),
    }
}

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// Resolve the drop ids backing regular file `path` in `manifest`.
///
/// Accepts a standalone or thin snapshot manifest: the metadata blob is
/// read from the manifest (inline) or its external sidecar (resolved
/// relative to `manifest_path`). The path may omit or include a leading
/// `/`. Inline (metadata-resident) files have no drops and are rejected
/// — they are not covered by per-drop key erasure.
///
/// # Errors
///
/// [`CoreError`] if the manifest/metadata is malformed, the path does
/// not exist, is not a regular file, is stored inline, or has no drops.
pub fn drops_for_path(
    manifest: &[u8],
    manifest_path: &Path,
    path: &str,
) -> Result<Vec<[u8; 32]>, CoreError> {
    use crate::{parse_feature_flags_section, parse_metadata_blob, parse_metadata_reference};
    let mut cursor = crate::ManifestCursor::new(manifest);
    crate::parse_manifest_header(&mut cursor)?;
    parse_feature_flags_section(&mut cursor)?;
    let meta_ref = parse_metadata_reference(&mut cursor)?;
    let blob_wire: Vec<u8> = match meta_ref.inline_metadata.as_deref() {
        Some(inline) => inline.to_vec(),
        None => crate::metadata_reference::read_external_metadata(&meta_ref, manifest_path)?,
    };
    let blob = parse_metadata_blob(&mut crate::ManifestCursor::new(&blob_wire))?;
    let root = blob
        .root_inode_number()
        .ok_or_else(|| corrupt("erase: metadata has no unique root inode"))?;
    let paths = crate::query::path_map(&blob, root)?;
    let rel = Path::new(path.trim_start_matches('/'));
    if let Some(entry) = paths.get(rel) {
        let inode = blob
            .inode_by_number(entry.inode_number)
            .ok_or_else(|| corrupt(format!("erase: inode for path {path:?} is missing")))?;
        if !inode.is_regular() {
            return Err(corrupt(format!(
                "erase: path {path:?} is not a regular file"
            )));
        }
        return match &inode.content_handle {
            crate::ContentHandle::SliceMap(_) => {
                let drops: Vec<[u8; 32]> = crate::query::file_drops(inode)
                    .iter()
                    .map(|d| *d.as_bytes())
                    .collect();
                if drops.is_empty() {
                    return Err(corrupt(format!(
                        "erase: path {path:?} has no drops to erase"
                    )));
                }
                Ok(drops)
            }
            crate::ContentHandle::InlineData(_) | crate::ContentHandle::SharedInline(_) => {
                Err(CoreError::UnsupportedFeature {
                    feature: format!(
                        "erase: path {path:?} is stored inline in the metadata blob and has no drop key envelope"
                    ),
                })
            }
            _ => Err(corrupt(format!(
                "erase: path {path:?} is not a regular file"
            ))),
        };
    }
    // A directory path is a common mistake; say so explicitly.
    let dir_prefix = PathBuf::from(rel);
    let is_known_dir = paths
        .keys()
        .any(|p| p.starts_with(&dir_prefix) && p != &dir_prefix);
    if is_known_dir {
        return Err(corrupt(format!(
            "erase: path {path:?} is a directory; pass a regular file path"
        )));
    }
    Err(corrupt(format!(
        "erase: path {path:?} not found in manifest"
    )))
}

fn read_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, CoreError> {
    if *pos + 4 > bytes.len() {
        return Err(corrupt("erasure.log: truncated record"));
    }
    let v = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().expect("4 bytes"));
    *pos += 4;
    Ok(v)
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Result<u64, CoreError> {
    if *pos + 8 > bytes.len() {
        return Err(corrupt("erasure.log: truncated record"));
    }
    let v = u64::from_le_bytes(bytes[*pos..*pos + 8].try_into().expect("8 bytes"));
    *pos += 8;
    Ok(v)
}

fn read_hash32(bytes: &[u8], pos: &mut usize) -> Result<[u8; 32], CoreError> {
    if *pos + 32 > bytes.len() {
        return Err(corrupt("erasure.log: truncated record"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[*pos..*pos + 32]);
    *pos += 32;
    Ok(out)
}

/// Parse and hash-chain-verify `erasure.log` bytes. An empty byte slice
/// (no log yet) parses to zero records.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on bad magic, truncation, broken hash chain,
/// or invalid UTF-8 path; [`CoreError::UnsupportedFeature`] for an
/// unknown log version.
pub fn parse_erasure_log(bytes: &[u8]) -> Result<Vec<ErasureRecord>, CoreError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.len() < 5 || &bytes[..4] != ERASURE_LOG_MAGIC {
        return Err(corrupt("erasure.log: bad magic"));
    }
    if bytes[4] != ERASURE_LOG_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("erasure.log version {}", bytes[4]),
        });
    }
    let mut pos = 5usize;
    let mut prev = GENESIS_HASH;
    let mut records = Vec::new();
    while pos < bytes.len() {
        let record_start = pos;
        if pos + RECORD_PREFIX_LEN > bytes.len() {
            return Err(corrupt("erasure.log: truncated record header"));
        }
        let prev_hash = read_hash32(bytes, &mut pos)?;
        if prev_hash != prev {
            return Err(corrupt("erasure.log: hash chain broken"));
        }
        let timestamp_unix = read_u64(bytes, &mut pos)?;
        let path_len = read_u32(bytes, &mut pos)? as usize;
        if pos
            .checked_add(path_len)
            .is_none_or(|end| end > bytes.len())
        {
            return Err(corrupt("erasure.log: truncated path"));
        }
        let path = std::str::from_utf8(&bytes[pos..pos + path_len])
            .map_err(|_| corrupt("erasure.log: path is not valid UTF-8"))?
            .to_string();
        pos += path_len;
        let drop_count = read_u32(bytes, &mut pos)? as usize;
        let drops_bytes = drop_count
            .checked_mul(32)
            .ok_or_else(|| corrupt("erasure.log: drop count overflow"))?;
        if pos
            .checked_add(drops_bytes)
            .and_then(|p| p.checked_add(8 + 32))
            .is_none_or(|end| end > bytes.len())
        {
            return Err(corrupt("erasure.log: truncated drop list"));
        }
        let mut drops = Vec::with_capacity(drop_count);
        for _ in 0..drop_count {
            drops.push(read_hash32(bytes, &mut pos)?);
        }
        let removed = read_u32(bytes, &mut pos)?;
        let already_erased = read_u32(bytes, &mut pos)?;
        let body_end = pos;
        let hash = read_hash32(bytes, &mut pos)?;
        let expected = blake3::derive_key(RECORD_HASH_CONTEXT, &bytes[record_start..body_end]);
        if hash != expected {
            return Err(corrupt("erasure.log: record hash mismatch"));
        }
        prev = hash;
        records.push(ErasureRecord {
            timestamp_unix,
            path,
            drops,
            removed,
            already_erased,
            prev_hash,
            hash,
        });
    }
    Ok(records)
}

/// Read and verify `<vault_dir>/erasure.log`. A missing log yields an
/// empty list.
///
/// # Errors
///
/// [`CoreError`] on I/O or any chain/corruption error from
/// [`parse_erasure_log`].
pub fn read_erasure_log(vault_dir: &Path) -> Result<Vec<ErasureRecord>, CoreError> {
    let path = vault_dir.join(ERASURE_LOG_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => parse_erasure_log(&bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(erasure_io(e)),
    }
}

/// Encode one record body (everything the hash covers).
fn encode_record_body(
    prev_hash: &[u8; 32],
    timestamp_unix: u64,
    path: &str,
    drops: &[[u8; 32]],
    removed: u32,
    already_erased: u32,
) -> Result<Vec<u8>, CoreError> {
    let path_len =
        u32::try_from(path.len()).map_err(|_| corrupt("erasure.log: path too long to encode"))?;
    let drop_count =
        u32::try_from(drops.len()).map_err(|_| corrupt("erasure.log: too many drops to encode"))?;
    let mut out = Vec::with_capacity(RECORD_PREFIX_LEN + 4 + path.len() + 4 + drops.len() * 32 + 8);
    out.extend_from_slice(prev_hash);
    out.extend_from_slice(&timestamp_unix.to_le_bytes());
    out.extend_from_slice(&path_len.to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&drop_count.to_le_bytes());
    for drop_id in drops {
        out.extend_from_slice(drop_id);
    }
    out.extend_from_slice(&removed.to_le_bytes());
    out.extend_from_slice(&already_erased.to_le_bytes());
    Ok(out)
}

/// Validate that `vault_dir` is a per-drop-key sealed vault directory.
fn ensure_per_drop_vault(vault_dir: &Path) -> Result<(), CoreError> {
    if !vault_dir.is_dir() {
        return Err(corrupt(format!(
            "erase: vault directory {} does not exist",
            vault_dir.display()
        )));
    }
    if !vault_dir.join(vault_crypto::DROP_KEYS_DIR).is_dir() {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "erase: {} has no {}/ directory; only per-drop-key sealed vaults support cryptographic erasure",
                vault_dir.display(),
                vault_crypto::DROP_KEYS_DIR
            ),
        });
    }
    Ok(())
}

/// Destroy the key envelopes for `drops` and append one hash-chained
/// audit record to `<vault_dir>/erasure.log` (record `path` = `path`).
/// Returns the record and the ids whose envelope was actually removed.
///
/// Shared by [`erase_path`] and [`erase_drops`], so both paths produce
/// identical log records.
fn record_erasure(
    vault_dir: &Path,
    path: &str,
    drops: &[[u8; 32]],
    timestamp_unix: u64,
) -> Result<(ErasureRecord, Vec<[u8; 32]>), CoreError> {
    // Validate the existing log chain BEFORE destroying any key.
    let log_path = vault_dir.join(ERASURE_LOG_FILE);
    let existing = match std::fs::read(&log_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(erasure_io(e)),
    };
    let existing_records = parse_erasure_log(&existing)?;
    let prev_hash = existing_records
        .last()
        .map_or(GENESIS_HASH, |record| record.hash);

    // Open (and length-check) the audit log BEFORE destroying any key,
    // so a log permission/creation failure cannot leave key destruction
    // unrecorded.
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(erasure_io)?;
    let on_disk_len = file.metadata().map_err(erasure_io)?.len() as usize;
    if on_disk_len != existing.len() {
        return Err(corrupt(
            "erase: erasure.log changed while erasing (concurrent writer?)",
        ));
    }

    let mut removed = 0u32;
    let mut already_erased = 0u32;
    let mut erased_ids: Vec<[u8; 32]> = Vec::new();
    for drop_id in drops {
        match vault_crypto::remove_drop_key_envelope(vault_dir, drop_id)? {
            Some(_) => {
                removed += 1;
                erased_ids.push(*drop_id);
            }
            None => already_erased += 1,
        }
    }

    let body = encode_record_body(
        &prev_hash,
        timestamp_unix,
        path,
        drops,
        removed,
        already_erased,
    )?;
    let hash = blake3::derive_key(RECORD_HASH_CONTEXT, &body);
    let mut record_bytes = Vec::with_capacity(body.len() + 32);
    record_bytes.extend_from_slice(&body);
    record_bytes.extend_from_slice(&hash);

    // Re-check the log did not grow while keys were being removed.
    if file.metadata().map_err(erasure_io)?.len() as usize != on_disk_len {
        return Err(corrupt(
            "erase: erasure.log changed while erasing (concurrent writer?)",
        ));
    }
    let mut out = Vec::with_capacity(5 + record_bytes.len());
    if existing.is_empty() {
        out.extend_from_slice(ERASURE_LOG_MAGIC);
        out.push(ERASURE_LOG_VERSION);
    }
    out.extend_from_slice(&record_bytes);
    std::io::Write::write_all(&mut file, &out).map_err(erasure_io)?;
    file.sync_data().map_err(erasure_io)?;

    Ok((
        ErasureRecord {
            timestamp_unix,
            path: path.to_string(),
            drops: drops.to_vec(),
            removed,
            already_erased,
            prev_hash,
            hash,
        },
        erased_ids,
    ))
}

/// Erase `path` in the snapshot manifest: destroy the key envelopes for
/// every drop the path references and append a hash-chained audit
/// record to `<vault_dir>/erasure.log`.
///
/// Idempotent: when a drop's envelope is already absent it is counted
/// in `already_erased` (and a fresh audit record records the repeat).
///
/// # Errors
///
/// - [`CoreError::UnsupportedFeature`] if `vault_dir` has no
///   `drop-keys/` directory (not a per-drop-key sealed vault).
/// - [`CoreError`] from [`drops_for_path`] (bad path, inline file,
///   malformed manifest) or from key removal / log I/O.
pub fn erase_path(
    vault_dir: &Path,
    manifest: &[u8],
    manifest_path: &Path,
    path: &str,
    timestamp_unix: u64,
) -> Result<ErasureRecord, CoreError> {
    ensure_per_drop_vault(vault_dir)?;
    let drops = drops_for_path(manifest, manifest_path, path)?;
    let (record, _erased) = record_erasure(vault_dir, path, &drops, timestamp_unix)?;
    Ok(record)
}

/// Report of an [`erase_drops`] call.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct EraseDropsReport {
    /// The audit record appended for this call.
    pub record: ErasureRecord,
    /// Drop ids whose key envelope existed and was removed by this call.
    #[serde(with = "crate::serde_hex::hex_vec32")]
    pub erased: Vec<[u8; 32]>,
    /// Drop ids that had no key envelope (already erased, or never
    /// sealed with a per-drop key).
    #[serde(with = "crate::serde_hex::hex_vec32")]
    pub already_erased: Vec<[u8; 32]>,
}

/// Erase explicit drop ids from a per-drop-key sealed vault
/// (`limni erase --drops <ids>` in a product): destroy each drop's key
/// envelope and append one hash-chained audit record.
///
/// Semantics:
///
/// - **The crypto-shred boundary is key destruction only** — matching
///   [`erase_path`] (#498): the slab bytes stay in place as ciphertext
///   no key can open; the vault index and snapshot manifests are
///   untouched, and [`verify_erasure_log`] checks the chain plus that no
///   recorded drop still has an envelope.
/// - **Idempotent**: an id whose envelope is already absent is counted
///   in `already_erased` (a fresh audit record still records the
///   repeat), exactly like [`erase_path`].
/// - **Unknown ids**: an id that was never sealed with a per-drop key
///   (or is not a drop of this vault) is indistinguishable from an
///   already-erased id without the vault index, so it follows the same
///   path — counted in `already_erased` and recorded, never an error.
///   Callers that need to reject ids not present in a snapshot resolve
///   them from the snapshot's metadata first.
/// - **Shared drops**: content-addressed drops share a single envelope
///   (`<vault>/drop-keys/<hex[..2]>/<hex>.lkey`), so erasing a drop id
///   destroys its key for every snapshot and file that references that
///   id.
/// - **Duplicates** in `drop_ids` are collapsed; the record lists the
///   ids ascending.
/// - The audit record carries an empty `path` (`""`): the erasure is by
///   drop id, not by a snapshot path.
///
/// # Errors
///
/// Same as [`erase_path`] minus path resolution: bad vault directory,
/// missing `drop-keys/`, a broken existing log chain, or key
/// removal / log I/O failure.
pub fn erase_drops(
    vault_dir: &Path,
    drop_ids: &[[u8; 32]],
    timestamp_unix: u64,
) -> Result<EraseDropsReport, CoreError> {
    ensure_per_drop_vault(vault_dir)?;
    let mut drops: Vec<[u8; 32]> = drop_ids.to_vec();
    drops.sort_unstable();
    drops.dedup();
    let (record, erased) = record_erasure(vault_dir, "", &drops, timestamp_unix)?;
    let already_erased = drops
        .iter()
        .filter(|id| !erased.contains(id))
        .copied()
        .collect();
    Ok(EraseDropsReport {
        record,
        erased,
        already_erased,
    })
}

/// Verify `<vault_dir>/erasure.log`: every record's hash and link is
/// valid, and no drop recorded as erased still has a key envelope in
/// the vault.
///
/// # Errors
///
/// [`CoreError`] on I/O or any chain/corruption error.
pub fn verify_erasure_log(vault_dir: &Path) -> Result<ErasureAuditReport, CoreError> {
    let records = read_erasure_log(vault_dir)?;
    let mut seen = std::collections::BTreeSet::new();
    for record in &records {
        for drop_id in &record.drops {
            seen.insert(*drop_id);
        }
    }
    let mut remaining_key_envelopes = Vec::new();
    for drop_id in &seen {
        if vault_crypto::drop_key_path(vault_dir, drop_id).exists() {
            remaining_key_envelopes.push(*drop_id);
        }
    }
    Ok(ErasureAuditReport {
        records: records.len(),
        erased_drops: seen.len(),
        remaining_key_envelopes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "limnifs-erasure-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    fn sample_record(prev: [u8; 32], path: &str, drops: &[[u8; 32]]) -> ErasureRecord {
        let body = encode_record_body(&prev, 1000, path, drops, 1, 0).expect("body");
        let hash = blake3::derive_key(RECORD_HASH_CONTEXT, &body);
        ErasureRecord {
            timestamp_unix: 1000,
            path: path.to_string(),
            drops: drops.to_vec(),
            removed: 1,
            already_erased: 0,
            prev_hash: prev,
            hash,
        }
    }

    #[test]
    fn erasure_log_round_trips_and_chains() {
        let d = [0xAAu8; 32];
        let r1 = sample_record(GENESIS_HASH, "secret.bin", &[d]);
        let body1 = encode_record_body(
            &r1.prev_hash,
            r1.timestamp_unix,
            &r1.path,
            &r1.drops,
            r1.removed,
            r1.already_erased,
        )
        .expect("body1");
        let mut log = Vec::new();
        log.extend_from_slice(ERASURE_LOG_MAGIC);
        log.push(ERASURE_LOG_VERSION);
        log.extend_from_slice(&body1);
        log.extend_from_slice(&r1.hash);

        let parsed = parse_erasure_log(&log).expect("parse");
        assert_eq!(parsed, vec![r1.clone()]);

        // Append a second record linked to the first.
        let r2 = sample_record(r1.hash, "other.bin", &[[0xBBu8; 32]]);
        let body2 = encode_record_body(
            &r2.prev_hash,
            r2.timestamp_unix,
            &r2.path,
            &r2.drops,
            r2.removed,
            r2.already_erased,
        )
        .expect("body2");
        log.extend_from_slice(&body2);
        log.extend_from_slice(&r2.hash);
        let parsed = parse_erasure_log(&log).expect("parse two");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], r1);
        assert_eq!(parsed[1], r2);

        // Tampering a body byte breaks the record hash.
        let mut tampered = log.clone();
        let offset = 5 + 32 + 8;
        tampered[offset] ^= 0x01;
        assert!(parse_erasure_log(&tampered).is_err());
    }

    #[test]
    fn erasure_log_rejects_broken_chain_and_bad_header() {
        let r1 = sample_record(GENESIS_HASH, "a", &[[7u8; 32]]);
        let body1 = encode_record_body(
            &r1.prev_hash,
            r1.timestamp_unix,
            &r1.path,
            &r1.drops,
            r1.removed,
            r1.already_erased,
        )
        .expect("body1");
        let mut log = Vec::new();
        log.extend_from_slice(ERASURE_LOG_MAGIC);
        log.push(ERASURE_LOG_VERSION);
        log.extend_from_slice(&body1);
        log.extend_from_slice(&r1.hash);

        // Second record claiming the wrong prev hash.
        let wrong_prev = sample_record([0xEEu8; 32], "b", &[[8u8; 32]]);
        let body2 = encode_record_body(
            &wrong_prev.prev_hash,
            wrong_prev.timestamp_unix,
            &wrong_prev.path,
            &wrong_prev.drops,
            wrong_prev.removed,
            wrong_prev.already_erased,
        )
        .expect("body2");
        let mut broken = log.clone();
        broken.extend_from_slice(&body2);
        broken.extend_from_slice(&wrong_prev.hash);
        assert!(parse_erasure_log(&broken).is_err());

        assert!(parse_erasure_log(b"XXXX").is_err());
        assert!(parse_erasure_log(b"LERS").is_err());
        assert!(parse_erasure_log(b"LERS\x02junk").is_err());
        assert!(parse_erasure_log(&[]).expect("empty").is_empty());
    }

    #[test]
    fn verify_reports_dangling_key_envelopes() {
        let vault = tempdir("verify");
        let drop_id = [0x33u8; 32];
        // Create a fake envelope file at the drop-key path to simulate a
        // key that was restored/copied back.
        let path = vault_crypto::drop_key_path(&vault, &drop_id);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdirs");
        std::fs::write(&path, b"LDKE-not-really").expect("write");

        // Empty log: clean, nothing recorded.
        let report = verify_erasure_log(&vault).expect("verify empty");
        assert_eq!(report.records, 0);
        assert!(report.is_clean());

        // Hand-write a record claiming the drop was erased.
        let body = encode_record_body(&GENESIS_HASH, 42, "x.bin", &[drop_id], 1, 0).expect("body");
        let hash = blake3::derive_key(RECORD_HASH_CONTEXT, &body);
        let mut log = Vec::new();
        log.extend_from_slice(ERASURE_LOG_MAGIC);
        log.push(ERASURE_LOG_VERSION);
        log.extend_from_slice(&body);
        log.extend_from_slice(&hash);
        std::fs::write(vault.join(ERASURE_LOG_FILE), &log).expect("log");

        let report = verify_erasure_log(&vault).expect("verify");
        assert_eq!(report.records, 1);
        assert_eq!(report.erased_drops, 1);
        assert_eq!(report.remaining_key_envelopes, vec![drop_id]);
        assert!(!report.is_clean());

        // Remove the envelope; the report becomes clean.
        std::fs::remove_file(&path).expect("rm");
        let report = verify_erasure_log(&vault).expect("verify clean");
        assert!(report.is_clean());
        let _ = std::fs::remove_dir_all(&vault);
    }

    #[test]
    fn json_round_trips_erasure_types() {
        let record = ErasureRecord {
            timestamp_unix: 1_700_000_000,
            path: "/secret.txt".into(),
            drops: vec![[1u8; 32], [2u8; 32]],
            removed: 2,
            already_erased: 1,
            prev_hash: [0u8; 32],
            hash: [9u8; 32],
        };
        let text = serde_json::to_string(&record).expect("serialize record");
        assert!(text.contains("\"prev_hash\":\"0000"), "{text}");
        assert!(text.contains("\"hash\":\"0909"), "{text}");
        assert_eq!(
            serde_json::from_str::<ErasureRecord>(&text).expect("deserialize record"),
            record
        );
        let report = ErasureAuditReport {
            records: 3,
            erased_drops: 5,
            remaining_key_envelopes: vec![[0xEE; 32]],
        };
        let text = serde_json::to_string(&report).expect("serialize report");
        assert_eq!(
            serde_json::from_str::<ErasureAuditReport>(&text).expect("deserialize report"),
            report
        );

        // erase_drops report (#593): hex drop ids, versioned record.
        let erase_report = EraseDropsReport {
            record: record.clone(),
            erased: vec![[0x11; 32]],
            already_erased: vec![[0x22; 32]],
        };
        let text = serde_json::to_string(&erase_report).expect("serialize erase report");
        assert!(text.contains("\"erased\":[\"1111"), "{text}");
        assert_eq!(
            serde_json::from_str::<EraseDropsReport>(&text).expect("deserialize erase report"),
            erase_report
        );
    }
}
