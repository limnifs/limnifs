//! Flat-vault primitives (#316, spec §5.12) — the substrate for a
//! backup product that accumulates thousands of snapshots over ONE
//! shared slab namespace.
//!
//! A standalone `.lim` manifest inlines its own slab list and layers
//! chain to exactly one base (`write_layer`): deep chains cost
//! O(depth) per lookup and prune forces repack. A flat vault instead
//! keeps:
//!
//! - **`VaultIndex`** — one content-addressed slab table + exact
//!   `drop_id → SlabId` map + a deletable [`CuckooFilter`] front for
//!   O(1) negative answers, implementing [`DropRegistry`].
//! - **Thin manifests** — snapshot manifests whose `slab_index` is
//!   empty and whose trailer carries a 65-byte [`VaultRef`]
//!   `(vault_id, index_root)` (spec §5.12, flag `0x0004`, optional).
//! - **`VaultStore`** — crash-safe persistence: an atomically renamed
//!   checkpoint (`vault.idx`) plus an append-only, framed,
//!   checksummed WAL (`vault.wal`) replayed on open; a torn tail
//!   frame (crash mid-append) is truncated cleanly, never fatal.
//! - **`VaultSlabSource`** — a [`crate::slab_source::SlabSource`]
//!   resolving drops through the registry in O(1) with a lazy
//!   per-slab mmap cache, so opening a 10,000-snapshot vault touches
//!   zero slabs until a drop is read. Dictionary-aware (#536): a
//!   snapshot's dictionary section resolves into the source's
//!   `dict_id → bytes` table (`VaultSlabSource::for_manifest`), with
//!   version-2 dictionary drops read out of the vault's own slabs.
//! - **`VaultReverseIndex` / `PrunePlan`** — refcount walks over
//!   snapshot manifests ONLY (no slab bytes touched), emitting dead
//!   drops/slabs; committing a prune deletes dead drops from BOTH
//!   the exact map and the cuckoo filter. A kept snapshot's
//!   dictionary drops are referenced content, never pruned.
//! - **Adoption** — `adopt_manifest` / `adopt_chain` register an
//!   existing standalone image or layer chain into the vault and
//!   rewrite its manifest into a thin manifest; NO slab bytes move.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use limnifs_format::{DropId, ManifestRoot, SlabId};

use crate::cuckoo::{CuckooFilter, FingerprintWidth};
use crate::cursor::ManifestCursor;
use crate::drop_registry::DropRegistry;
use crate::error::CoreError;
use crate::locator::LocatorEntry;
use crate::slab_source::SlabSource;
use crate::slab_store::SlabStore;
use crate::{
    parse_dms_policy, parse_ec_params, parse_feature_flags_section, parse_history,
    parse_manifest_header, parse_metadata_reference, parse_slab_index,
};

/// Feature-flag id declaring a thin manifest (spec §5.12 / §14).
pub const FEATURE_FLAG_VAULT_REF: u16 = 0x0004;

/// Fixed width of the `VaultRef` trailer section (v1).
pub const VAULT_REF_SECTION_LEN: usize = 1 + 32 + 32;

/// Current `VaultRef` layout version.
pub const VAULT_REF_SECTION_VERSION: u8 = 1;

/// Checkpoint file name inside a vault directory.
pub const VAULT_INDEX_FILE: &str = "vault.idx";
/// Write-ahead log file name inside a vault directory.
pub const VAULT_WAL_FILE: &str = "vault.wal";

/// The thin-manifest trailer section: `(vault_id, index_root)`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultRef {
    pub vault_id: [u8; 32],
    pub index_root: [u8; 32],
}

/// Encode a `VaultRef` section (65 bytes).
pub fn encode_vault_ref(reference: &VaultRef, out: &mut Vec<u8>) {
    out.push(VAULT_REF_SECTION_VERSION);
    out.extend_from_slice(&reference.vault_id);
    out.extend_from_slice(&reference.index_root);
}

/// Parse a `VaultRef` section from the cursor's current position.
///
/// # Errors
///
/// [`CoreError::UnsupportedFeature`] for unknown versions;
/// [`CoreError::TooShort`] when fewer than 65 bytes remain.
pub fn parse_vault_ref(cursor: &mut ManifestCursor<'_>) -> Result<VaultRef, CoreError> {
    let version = cursor.read_u8()?;
    if version != VAULT_REF_SECTION_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "vault_ref section version {version} (supported: {VAULT_REF_SECTION_VERSION})"
            ),
        });
    }
    let mut vault_id = [0u8; 32];
    vault_id.copy_from_slice(cursor.read_n(32)?);
    let mut index_root = [0u8; 32];
    index_root.copy_from_slice(cursor.read_n(32)?);
    Ok(VaultRef {
        vault_id,
        index_root,
    })
}

/// Extract the `VaultRef` section from a thin manifest, if present.
/// Flag-gated on `0x0004` (`FEATURE_FLAG_VAULT_REF`) so ordinary
/// standalone/layer manifests return `Ok(None)` immediately without
/// ambiguity.
///
/// # Errors
///
/// [`CoreError`] for any malformed required section.
pub fn vault_ref_from_manifest(buffer: &[u8]) -> Result<Option<VaultRef>, CoreError> {
    let mut cursor = ManifestCursor::new(buffer);
    parse_manifest_header(&mut cursor)?;
    let flags = parse_feature_flags_section(&mut cursor)?;
    parse_metadata_reference(&mut cursor)?;
    parse_slab_index(&mut cursor)?;
    if flags.get(FEATURE_FLAG_VAULT_REF).is_none() {
        return Ok(None);
    }
    if flags.is_required(0x0001) || flags.get(0x0001).is_some() {
        parse_ec_params(&mut cursor)?;
    }
    if flags.is_required(0x0002) || flags.get(0x0002).is_some() {
        parse_dms_policy(&mut cursor)?;
    }
    parse_history(&mut cursor)?;

    // Thin manifests emit VaultRef at the end of the optional trailer
    // (or directly before a 37-byte delta linkage if one is present).
    // Check the exact tail first (the common case — flat snapshots
    // carry no delta linkage), then the trailer walk.
    let history_end = cursor.position();
    if buffer.len() >= history_end + VAULT_REF_SECTION_LEN {
        let tail = buffer.len() - VAULT_REF_SECTION_LEN;
        let mut probe = ManifestCursor::new(&buffer[tail..]);
        if let Ok(reference) = parse_vault_ref(&mut probe) {
            if probe.position() == VAULT_REF_SECTION_LEN {
                return Ok(Some(reference));
            }
        }
    }
    let mut offset = history_end;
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
    if offset < buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if crate::slab_hints::parse_slab_hints(&mut probe).is_ok() {
            offset += probe.position();
        }
    }
    if offset + VAULT_REF_SECTION_LEN <= buffer.len() {
        let mut probe = ManifestCursor::new(&buffer[offset..]);
        if let Ok(reference) = parse_vault_ref(&mut probe) {
            return Ok(Some(reference));
        }
    }
    Ok(None)
}

/// One slab's registry record inside a vault.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultSlabRecord {
    /// Locators able to fetch the slab bytes (at least one).
    pub locators: Vec<String>,
    /// Advisory storage class (spec §5.11 constants), when tiered.
    pub storage_class: Option<u8>,
}

/// Content-addressed vault index: the shared slab namespace and the
/// exact drop map behind every thin snapshot manifest.
pub struct VaultIndex {
    vault_id: [u8; 32],
    slabs: BTreeMap<SlabId, VaultSlabRecord>,
    drops: HashMap<[u8; 32], SlabId>,
    filter: Mutex<CuckooFilter>,
    /// Monotonic commit generation: bumped on every accepted WAL
    /// entry (register / prune / snapshot). Multi-writer CAS token
    /// (#370); persisted in checkpoint v2 and replayed identically.
    generation: u64,
}

/// Result of merging one [`VaultIndex`] into another (cross-host
/// registry refresh, #370).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IndexMergeReport {
    pub new_slabs: usize,
    pub new_drops: usize,
    pub duplicate_slabs: usize,
    pub duplicate_drops: usize,
}

/// One slab registration carried by a snapshot oplog entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotSlabRegistration {
    pub slab_id: SlabId,
    pub record: VaultSlabRecord,
    pub drop_ids: Vec<[u8; 32]>,
}

/// Outcome of a completed snapshot oplog commit (#370).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotCommit {
    pub generation: u64,
    pub vault_ref: VaultRef,
    pub new_slabs: usize,
    pub new_drops: usize,
    pub duplicate_slabs: usize,
    pub duplicate_drops: usize,
}

/// Result of a single CAS-protected snapshot oplog attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotCommitAttempt {
    Committed(SnapshotCommit),
    StaleBase { actual_generation: u64 },
}

fn index_root_of(
    vault_id: &[u8; 32],
    slabs: &BTreeMap<SlabId, VaultSlabRecord>,
    drops: &HashMap<[u8; 32], SlabId>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"limnifs/vault-index/v1");
    hasher.update(vault_id);
    hasher.update(&(slabs.len() as u64).to_le_bytes());
    for (slab_id, record) in slabs {
        hasher.update(&slab_id.to_bytes());
        hasher.update(&(record.locators.len() as u32).to_le_bytes());
        for locator in &record.locators {
            hasher.update(&(locator.len() as u32).to_le_bytes());
            hasher.update(locator.as_bytes());
        }
        hasher.update(&[record.storage_class.unwrap_or(0)]);
    }
    let mut sorted: Vec<(&[u8; 32], &SlabId)> = drops.iter().collect();
    sorted.sort_unstable();
    hasher.update(&(sorted.len() as u64).to_le_bytes());
    for (drop_id, slab_id) in sorted {
        hasher.update(drop_id);
        hasher.update(&slab_id.to_bytes());
    }
    *hasher.finalize().as_bytes()
}

impl Default for VaultIndex {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultIndex {
    /// Create an empty vault with a fresh identity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_id(random_id())
    }

    /// Create an empty vault with a caller-supplied identity.
    #[must_use]
    pub fn with_id(vault_id: [u8; 32]) -> Self {
        Self {
            vault_id,
            slabs: BTreeMap::new(),
            drops: HashMap::new(),
            filter: Mutex::new(CuckooFilter::with_capacity(
                1 << 12,
                FingerprintWidth::Compact,
            )),
            generation: 0,
        }
    }

    /// The vault identity.
    #[must_use]
    pub const fn vault_id(&self) -> [u8; 32] {
        self.vault_id
    }

    /// Monotonic commit generation (CAS token for concurrent
    /// snapshot writers; #370).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    fn set_generation(&mut self, generation: u64) {
        if generation > self.generation {
            self.generation = generation;
        }
    }

    /// Number of slabs in the shared namespace.
    #[must_use]
    pub fn slab_count(&self) -> usize {
        self.slabs.len()
    }

    /// A slab's registry record, if present.
    #[must_use]
    pub fn slab_record(&self, slab_id: &SlabId) -> Option<&VaultSlabRecord> {
        self.slabs.get(slab_id)
    }

    /// Every slab id, ascending (deterministic iteration).
    #[must_use]
    pub fn slab_ids(&self) -> Vec<SlabId> {
        self.slabs.keys().copied().collect()
    }

    /// Current `VaultRef` snapshot of `(vault_id, index_root)`.
    #[must_use]
    pub fn vault_ref(&self) -> VaultRef {
        VaultRef {
            vault_id: self.vault_id,
            index_root: self.index_root(),
        }
    }

    /// Content-addressed root of the current index state: BLAKE3 over
    /// the vault id, sorted slab table, and sorted drop map.
    #[must_use]
    pub fn index_root(&self) -> [u8; 32] {
        index_root_of(&self.vault_id, &self.slabs, &self.drops)
    }

    /// Register a slab and its drops. Idempotent per slab id and per
    /// drop id: an already-registered slab keeps its first record and
    /// an already-mapped drop keeps its first slab (no double-count,
    /// no reassignment on duplicate cross-host registration). Returns
    /// how many drops were newly registered.
    pub fn register_slab(
        &mut self,
        slab_id: SlabId,
        record: VaultSlabRecord,
        drop_ids: &[[u8; 32]],
    ) -> usize {
        self.slabs.entry(slab_id).or_insert(record);
        let mut fresh = 0usize;
        let mut filter = self.filter.lock().expect("filter lock");
        for drop_id in drop_ids {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.drops.entry(*drop_id) {
                slot.insert(slab_id);
                if !filter.insert(drop_id) {
                    let mut bigger = CuckooFilter::with_capacity(
                        (self.drops.len() * 2).max(1 << 12),
                        FingerprintWidth::Compact,
                    );
                    for key in self.drops.keys() {
                        let _ = bigger.insert(key);
                    }
                    *filter = bigger;
                }
                fresh += 1;
            }
        }
        fresh
    }

    /// Merge another writer's index state into this one (#370).
    /// Additive and idempotent: slabs/drops already present are kept
    /// (first registration wins) and counted as duplicates; the
    /// generation advances to the newer value.
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] if the two indexes belong to different
    /// vaults.
    pub fn merge(&mut self, newer: &VaultIndex) -> Result<IndexMergeReport, CoreError> {
        if newer.vault_id != self.vault_id {
            return Err(CoreError::Corrupt {
                reason: "vault index merge: vault_id mismatch".into(),
            });
        }
        let mut report = IndexMergeReport::default();
        for (slab_id, record) in &newer.slabs {
            match self.slabs.entry(*slab_id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(record.clone());
                    report.new_slabs += 1;
                }
                std::collections::btree_map::Entry::Occupied(_) => {
                    report.duplicate_slabs += 1;
                }
            }
        }
        let fresh = self.register_slab_drops(newer);
        report.new_drops = fresh;
        report.duplicate_drops = newer.drops.len() - fresh;
        self.set_generation(newer.generation);
        Ok(report)
    }

    /// Insert every drop mapping from `newer` whose drop is absent;
    /// returns the number inserted.
    fn register_slab_drops(&mut self, newer: &VaultIndex) -> usize {
        let mut fresh = 0usize;
        let mut filter = self.filter.lock().expect("filter lock");
        for (drop_id, slab_id) in &newer.drops {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.drops.entry(*drop_id) {
                slot.insert(*slab_id);
                if !filter.insert(drop_id) {
                    let mut bigger = CuckooFilter::with_capacity(
                        (self.drops.len() * 2).max(1 << 12),
                        FingerprintWidth::Compact,
                    );
                    for key in self.drops.keys() {
                        let _ = bigger.insert(key);
                    }
                    *filter = bigger;
                }
                fresh += 1;
            }
        }
        fresh
    }

    /// Preview the merged state after applying `registrations`:
    /// returns the would-be `VaultRef` and the registration counts,
    /// without mutating the index. Used to compute a snapshot's thin
    /// manifest root before appending its oplog entry (#370).
    #[must_use]
    pub fn preview_registrations(
        &self,
        registrations: &[SnapshotSlabRegistration],
    ) -> (VaultRef, IndexMergeReport) {
        let mut slabs = self.slabs.clone();
        let mut drops = self.drops.clone();
        let mut report = IndexMergeReport::default();
        for reg in registrations {
            match slabs.entry(reg.slab_id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(reg.record.clone());
                    report.new_slabs += 1;
                }
                std::collections::btree_map::Entry::Occupied(_) => {
                    report.duplicate_slabs += 1;
                }
            }
            for drop_id in &reg.drop_ids {
                match drops.entry(*drop_id) {
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(reg.slab_id);
                        report.new_drops += 1;
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {
                        report.duplicate_drops += 1;
                    }
                }
            }
        }
        let root = index_root_of(&self.vault_id, &slabs, &drops);
        (
            VaultRef {
                vault_id: self.vault_id,
                index_root: root,
            },
            report,
        )
    }

    /// Apply a prune: remove dead drops and unreferenced slabs.
    /// Deletions mirror into the cuckoo filter in lockstep so pruned
    /// drops leave no ghost fingerprints behind.
    pub fn apply_prune(&mut self, dead_drops: &[[u8; 32]], dead_slabs: &[SlabId]) {
        {
            let mut filter = self.filter.lock().expect("filter lock");
            for drop_id in dead_drops {
                if self.drops.remove(drop_id).is_some() {
                    let _ = filter.delete(drop_id);
                }
            }
        }
        for slab_id in dead_slabs {
            self.slabs.remove(slab_id);
        }
    }

    /// Approximate-membership fast path: false ONLY when definitely
    /// absent; true verifies against the exact map so callers never
    /// observe a false positive.
    #[must_use]
    pub fn fast_contains(&self, drop_id: &[u8; 32]) -> bool {
        if !self.filter.lock().expect("filter lock").contains(drop_id) {
            return false;
        }
        self.drops.contains_key(drop_id)
    }

    /// Filter-only probe (exposed for tests checking that prune
    /// actually deletes fingerprints from the cuckoo filter).
    #[must_use]
    pub fn filter_contains(&self, drop_id: &[u8; 32]) -> bool {
        self.filter.lock().expect("filter lock").contains(drop_id)
    }

    /// Flat BLAKE3-checksummed checkpoint byte image.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"LVLT");
        out.push(2);
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(self.slabs.len())
                .expect("slab count fits u32")
                .to_le_bytes(),
        );
        for (slab_id, record) in &self.slabs {
            out.extend_from_slice(&slab_id.to_bytes());
            out.push(record.storage_class.unwrap_or(0));
            out.extend_from_slice(
                &u32::try_from(record.locators.len())
                    .expect("locator count fits u32")
                    .to_le_bytes(),
            );
            for locator in &record.locators {
                out.extend_from_slice(
                    &u32::try_from(locator.len())
                        .expect("locator length fits u32")
                        .to_le_bytes(),
                );
                out.extend_from_slice(locator.as_bytes());
            }
        }
        out.extend_from_slice(&(self.drops.len() as u64).to_le_bytes());
        let mut drops: Vec<(&[u8; 32], &SlabId)> = self.drops.iter().collect();
        drops.sort_unstable();
        for (drop_id, slab_id) in drops {
            out.extend_from_slice(drop_id);
            out.extend_from_slice(&slab_id.to_bytes());
        }
        let checksum = blake3::hash(&out);
        out.extend_from_slice(checksum.as_bytes());
        out
    }

    /// Load a checkpoint produced by [`Self::serialize`].
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] for bad magic, truncation, or checksum
    /// mismatch.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, CoreError> {
        const HEADER: usize = 4 + 1 + 32 + 4;
        if bytes.len() < HEADER + 32 || &bytes[0..4] != b"LVLT" {
            return Err(CoreError::Corrupt {
                reason: "vault index: bad magic or truncated header".into(),
            });
        }
        let version = bytes[4];
        if version != 1 && version != 2 {
            return Err(CoreError::UnsupportedFeature {
                feature: format!("vault index format version {version}"),
            });
        }
        let mut vault_id = [0u8; 32];
        vault_id.copy_from_slice(&bytes[5..37]);
        let mut pos = 37usize;
        // v2 adds the commit generation (v1 checkpoints read as 0).
        let generation = if version >= 2 {
            read_u64_adv(bytes, &mut pos)?
        } else {
            0
        };
        let slab_count = read_u32_adv(bytes, &mut pos)? as usize;
        let mut slabs = BTreeMap::new();
        for _ in 0..slab_count {
            let slab_id = read_slab_id(bytes, &mut pos)?;
            let class = read_u8(bytes, &mut pos)?;
            let locator_count = read_u32_adv(bytes, &mut pos)? as usize;
            ensure_count_fits(bytes, pos, locator_count, 4, "locator")?;
            let mut locators = Vec::with_capacity(locator_count);
            for _ in 0..locator_count {
                let len = read_u32_adv(bytes, &mut pos)? as usize;
                let uri_bytes = read_slice(bytes, &mut pos, len)?;
                locators.push(String::from_utf8_lossy(uri_bytes).into_owned());
            }
            let storage_class = if class == 0 { None } else { Some(class) };
            slabs.insert(
                slab_id,
                VaultSlabRecord {
                    locators,
                    storage_class,
                },
            );
        }
        let drop_count =
            usize::try_from(read_u64_adv(bytes, &mut pos)?).map_err(|_| CoreError::Corrupt {
                reason: "vault index: drop count exceeds usize".into(),
            })?;
        ensure_count_fits(bytes, pos, drop_count, 72, "drop")?;
        let mut drops = HashMap::with_capacity(drop_count);
        for _ in 0..drop_count {
            let drop_id = read_32(bytes, &mut pos)?;
            let slab_id = read_slab_id(bytes, &mut pos)?;
            drops.insert(drop_id, slab_id);
        }
        let checksum_start = pos;
        let expected = read_slice(bytes, &mut pos, 32)?;
        if pos != bytes.len() {
            return Err(CoreError::Corrupt {
                reason: "vault index: trailing bytes after checksum".into(),
            });
        }
        let actual = blake3::hash(&bytes[..checksum_start]);
        if actual.as_bytes() != expected {
            return Err(CoreError::Corrupt {
                reason: "vault index: checkpoint checksum mismatch".into(),
            });
        }
        let mut filter =
            CuckooFilter::with_capacity(drop_count.max(1 << 12), FingerprintWidth::Compact);
        for key in drops.keys() {
            let _ = filter.insert(key);
        }
        Ok(Self {
            vault_id,
            slabs,
            drops,
            filter: Mutex::new(filter),
            generation,
        })
    }
}

impl DropRegistry for VaultIndex {
    fn contains(&self, drop_id: &[u8; 32]) -> bool {
        self.fast_contains(drop_id)
    }

    fn slab_of(&self, drop_id: &[u8; 32]) -> Option<SlabId> {
        if !self.filter.lock().expect("filter lock").contains(drop_id) {
            return None;
        }
        self.drops.get(drop_id).copied()
    }

    fn drop_count(&self) -> usize {
        self.drops.len()
    }

    fn for_each_drop(&self, f: &mut dyn FnMut(&[u8; 32], SlabId)) {
        for (drop_id, slab_id) in &self.drops {
            f(drop_id, *slab_id);
        }
    }
}

fn read_slice<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], CoreError> {
    let end = pos.checked_add(n).ok_or_else(|| CoreError::Corrupt {
        reason: "vault decode: length overflow".into(),
    })?;
    let slice = buf.get(*pos..end).ok_or_else(|| CoreError::Corrupt {
        reason: "vault decode: truncated buffer".into(),
    })?;
    *pos = end;
    Ok(slice)
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, CoreError> {
    Ok(read_slice(buf, pos, 1)?[0])
}

fn read_u32(buf: &[u8], offset: usize) -> Result<u32, CoreError> {
    let s = buf
        .get(offset..offset + 4)
        .ok_or_else(|| CoreError::Corrupt {
            reason: "vault decode: truncated u32".into(),
        })?;
    Ok(u32::from_le_bytes(s.try_into().expect("4 bytes")))
}

fn read_u32_adv(buf: &[u8], pos: &mut usize) -> Result<u32, CoreError> {
    let s = read_slice(buf, pos, 4)?;
    Ok(u32::from_le_bytes(s.try_into().expect("4 bytes")))
}

fn read_u64_adv(buf: &[u8], pos: &mut usize) -> Result<u64, CoreError> {
    let s = read_slice(buf, pos, 8)?;
    Ok(u64::from_le_bytes(s.try_into().expect("8 bytes")))
}

fn read_32(buf: &[u8], pos: &mut usize) -> Result<[u8; 32], CoreError> {
    let mut out = [0u8; 32];
    out.copy_from_slice(read_slice(buf, pos, 32)?);
    Ok(out)
}

fn read_slab_id(buf: &[u8], pos: &mut usize) -> Result<SlabId, CoreError> {
    let mut raw = [0u8; 40];
    raw.copy_from_slice(read_slice(buf, pos, 40)?);
    Ok(SlabId::from_bytes(&raw))
}

/// DoS guard for counted allocations in vault checkpoint/WAL decoding:
/// `count` entries each need at least `min_width` bytes, so reject a
/// count whose minimum footprint exceeds the remaining buffer before
/// any `Vec::with_capacity`.
fn ensure_count_fits(
    buf: &[u8],
    pos: usize,
    count: usize,
    min_width: usize,
    what: &str,
) -> Result<(), CoreError> {
    let need = count
        .checked_mul(min_width)
        .ok_or_else(|| CoreError::Corrupt {
            reason: format!("vault decode: {what} count {count} overflows usize"),
        })?;
    let remaining = buf.len().saturating_sub(pos);
    if remaining < need {
        return Err(CoreError::Corrupt {
            reason: format!(
                "vault decode: {what} count {count} needs at least {need} bytes, {remaining} remain"
            ),
        });
    }
    Ok(())
}

fn random_id() -> [u8; 32] {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u64, |d| d.as_nanos() as u64);
    let pid = u64::from(std::process::id());
    let mut seed = splitmix64(nanos ^ splitmix64(pid) ^ splitmix64(seq));
    let mut id = [0u8; 32];
    for lane in id.chunks_exact_mut(8) {
        seed = splitmix64(seed);
        lane.copy_from_slice(&seed.to_le_bytes());
    }
    id
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const WAL_REGISTER_SLAB: u8 = 0x01;
const WAL_PRUNE: u8 = 0x02;
/// Atomic snapshot commit entry: `(generation, snapshot_root,
/// registrations)` — the multi-writer CAS oplog record (#370).
const WAL_SNAPSHOT_ENTRY: u8 = 0x03;

const VAULT_LOCK_FILE: &str = "vault.lock";

/// Short-lived cross-process exclusive lock around vault WAL/index
/// mutations (the CAS section of a snapshot commit; slab data writes
/// happen outside it — content-addressed and idempotent, #370).
struct VaultLock {
    path: PathBuf,
}

impl VaultLock {
    fn acquire(dir: &Path) -> Result<Self, CoreError> {
        let path = dir.join(VAULT_LOCK_FILE);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut f) => {
                    let _ = f.write_all(std::process::id().to_string().as_bytes());
                    return Ok(Self { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if std::time::Instant::now() >= deadline {
                        return Err(CoreError::Corrupt {
                            reason: "vault lock: timed out waiting for vault.lock".into(),
                        });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(e) => return Err(wal_io(e)),
            }
        }
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn core_to_io(e: CoreError) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// Cheap change detector for cross-host refresh: (checkpoint size,
/// WAL size). A different writer's append or checkpoint changes at
/// least one of the two.
fn disk_fingerprint(dir: &Path) -> (u64, u64) {
    let len = |name: &str| std::fs::metadata(dir.join(name)).map_or(0, |m| m.len());
    (len(VAULT_INDEX_FILE), len(VAULT_WAL_FILE))
}

/// Crash-safe vault persistence: atomic checkpoint (`vault.idx`) +
/// checksummed append-only WAL (`vault.wal`).
pub struct VaultStore {
    dir: PathBuf,
    pub index: VaultIndex,
    wal: Mutex<std::fs::File>,
    /// Last on-disk fingerprint this store observed; `refresh` skips
    /// the read+replay when unchanged (two stats).
    disk_seen: (u64, u64),
}

impl VaultStore {
    /// Open (or create) the vault rooted at `dir`. Replays complete
    /// WAL frames after the checkpoint and truncates any torn tail
    /// frame left by a crash mid-append.
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] if `vault.idx` is corrupt or I/O fails.
    pub fn open(dir: &Path) -> Result<Self, CoreError> {
        std::fs::create_dir_all(dir).map_err(wal_io)?;
        let index_path = dir.join(VAULT_INDEX_FILE);
        let mut wal = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(dir.join(VAULT_WAL_FILE))
            .map_err(wal_io)?;
        let mut index = if index_path.exists() {
            let bytes = std::fs::read(&index_path).map_err(wal_io)?;
            VaultIndex::deserialize(&bytes)?
        } else {
            // First open persists the checkpoint under the vault lock
            // so concurrent hosts opening a fresh vault agree on one
            // vault_id (and any pre-existing WAL replays into it).
            let _lock = VaultLock::acquire(dir)?;
            if index_path.exists() {
                let bytes = std::fs::read(&index_path).map_err(wal_io)?;
                VaultIndex::deserialize(&bytes)?
            } else {
                let mut fresh = VaultIndex::new();
                replay_wal(&mut fresh, &mut wal, true)?;
                write_checkpoint_file(dir, &fresh).map_err(wal_io)?;
                wal.set_len(0).map_err(wal_io)?;
                wal.seek(SeekFrom::Start(0)).map_err(wal_io)?;
                wal.sync_all().map_err(wal_io)?;
                fresh
            }
        };
        replay_wal(&mut index, &mut wal, true)?;
        let disk_seen = disk_fingerprint(dir);
        Ok(Self {
            dir: dir.to_path_buf(),
            index,
            wal: Mutex::new(wal),
            disk_seen,
        })
    }

    /// Reload other writers' checkpoint/WAL entries and merge them
    /// into the in-memory index (#370). Cheap when nothing changed on
    /// disk: just the two size stats.
    ///
    /// # Errors
    ///
    /// [`CoreError`] on unreadable/corrupt vault files.
    pub fn refresh(&mut self) -> Result<IndexMergeReport, CoreError> {
        let fp = disk_fingerprint(&self.dir);
        if fp == self.disk_seen {
            return Ok(IndexMergeReport::default());
        }
        let index_path = self.dir.join(VAULT_INDEX_FILE);
        let mut disk = if index_path.exists() {
            let bytes = std::fs::read(&index_path).map_err(wal_io)?;
            VaultIndex::deserialize(&bytes)?
        } else {
            VaultIndex::with_id(self.index.vault_id())
        };
        if let Ok(mut wal) = std::fs::OpenOptions::new()
            .read(true)
            .open(self.dir.join(VAULT_WAL_FILE))
        {
            replay_wal(&mut disk, &mut wal, false)?;
        }
        let report = self.index.merge(&disk)?;
        self.disk_seen = fp;
        Ok(report)
    }

    /// Commit a snapshot's slab registrations as one atomic oplog
    /// entry carrying `snapshot_root`, with `expected_generation` as
    /// the CAS token (#370). Under a short cross-process lock:
    /// refresh from disk, check the generation, append the entry,
    /// apply it. Returns [`SnapshotCommitAttempt::StaleBase`] (no
    /// mutation) when another writer committed first.
    ///
    /// # Errors
    ///
    /// [`CoreError`] on I/O, lock timeout, or corrupt vault files.
    pub fn commit_snapshot_entry(
        &mut self,
        expected_generation: u64,
        snapshot_root: [u8; 32],
        registrations: &[SnapshotSlabRegistration],
    ) -> Result<SnapshotCommitAttempt, CoreError> {
        self.commit_snapshot_entry_with(expected_generation, registrations, &mut |_| {
            Ok(snapshot_root)
        })
    }

    /// [`Self::commit_snapshot_entry`] with the snapshot root derived
    /// from the would-be merged `VaultRef` (thin-manifest rewrite
    /// happens inside the CAS section so the oplog records the root
    /// of the state actually committed).
    ///
    /// # Errors
    ///
    /// [`CoreError`] on I/O, lock timeout, corrupt vault files, or a
    /// snapshot-root closure error.
    pub fn commit_snapshot_entry_with(
        &mut self,
        expected_generation: u64,
        registrations: &[SnapshotSlabRegistration],
        snapshot_root: &mut dyn FnMut(&VaultRef) -> Result<[u8; 32], CoreError>,
    ) -> Result<SnapshotCommitAttempt, CoreError> {
        let _lock = VaultLock::acquire(&self.dir)?;
        self.refresh()?;
        if self.index.generation() != expected_generation {
            return Ok(SnapshotCommitAttempt::StaleBase {
                actual_generation: self.index.generation(),
            });
        }
        let (vault_ref, counts) = self.index.preview_registrations(registrations);
        let root = snapshot_root(&vault_ref)?;
        let generation = expected_generation + 1;
        let payload = encode_snapshot_entry(generation, &root, registrations);
        {
            let mut wal = self.wal.lock().expect("wal lock");
            append_frame(&mut wal, &payload).map_err(wal_io)?;
            wal.flush().map_err(wal_io)?;
            wal.sync_data().map_err(wal_io)?;
        }
        for reg in registrations {
            self.index
                .register_slab(reg.slab_id, reg.record.clone(), &reg.drop_ids);
        }
        self.index.set_generation(generation);
        self.disk_seen = disk_fingerprint(&self.dir);
        Ok(SnapshotCommitAttempt::Committed(SnapshotCommit {
            generation,
            vault_ref,
            new_slabs: counts.new_slabs,
            new_drops: counts.new_drops,
            duplicate_slabs: counts.duplicate_slabs,
            duplicate_drops: counts.duplicate_drops,
        }))
    }

    /// CAS snapshot commit with automatic stale-base retry: refresh,
    /// attempt, retry when another writer committed first (#370).
    /// Registrations are additive and idempotent, so retrying after a
    /// refresh is always safe.
    ///
    /// # Errors
    ///
    /// [`CoreError`] on I/O, corrupt vault files, closure error, or
    /// persistent CAS contention.
    pub fn commit_snapshot_with_retry(
        &mut self,
        registrations: &[SnapshotSlabRegistration],
        snapshot_root: &mut dyn FnMut(&VaultRef) -> Result<[u8; 32], CoreError>,
    ) -> Result<SnapshotCommit, CoreError> {
        for _ in 0..64 {
            self.refresh()?;
            let expected = self.index.generation();
            match self.commit_snapshot_entry_with(expected, registrations, snapshot_root)? {
                SnapshotCommitAttempt::Committed(commit) => return Ok(commit),
                SnapshotCommitAttempt::StaleBase { .. } => {}
            }
        }
        Err(CoreError::Corrupt {
            reason: "vault snapshot CAS: stale base after 64 retries".into(),
        })
    }

    /// Root directory of this vault.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Append a register-slab WAL frame (fsynced) and mutate the index.
    ///
    /// # Errors
    ///
    /// Propagates WAL write / fsync errors.
    pub fn register_slab(
        &mut self,
        slab_id: SlabId,
        record: VaultSlabRecord,
        drop_ids: &[[u8; 32]],
    ) -> std::io::Result<usize> {
        let _lock = VaultLock::acquire(&self.dir).map_err(core_to_io)?;
        self.refresh().map_err(core_to_io)?;
        // Idempotent cross-host registration: a slab already present
        // with every drop mapped appends nothing and reports 0 fresh
        // drops (no double-count, #370).
        let slab_known = self.index.slab_record(&slab_id).is_some();
        let drops_known = drop_ids
            .iter()
            .all(|drop_id| self.index.slab_of(drop_id).is_some());
        if slab_known && drops_known {
            return Ok(0);
        }
        {
            let mut wal = self.wal.lock().expect("wal lock");
            let mut payload = Vec::with_capacity(64 + drop_ids.len() * 32);
            payload.push(WAL_REGISTER_SLAB);
            payload.extend_from_slice(&slab_id.to_bytes());
            payload.push(record.storage_class.unwrap_or(0));
            payload.extend_from_slice(
                &u32::try_from(record.locators.len())
                    .expect("locator count fits u32")
                    .to_le_bytes(),
            );
            for locator in &record.locators {
                payload.extend_from_slice(
                    &u32::try_from(locator.len())
                        .expect("locator length fits u32")
                        .to_le_bytes(),
                );
                payload.extend_from_slice(locator.as_bytes());
            }
            payload.extend_from_slice(
                &u32::try_from(drop_ids.len())
                    .expect("drop count fits u32")
                    .to_le_bytes(),
            );
            for drop_id in drop_ids {
                payload.extend_from_slice(drop_id);
            }
            append_frame(&mut wal, &payload)?;
            wal.flush()?;
            wal.sync_data()?;
        }
        let fresh = self.index.register_slab(slab_id, record, drop_ids);
        self.index.set_generation(self.index.generation() + 1);
        self.disk_seen = disk_fingerprint(&self.dir);
        Ok(fresh)
    }

    /// Append a prune WAL frame (fsynced) and apply it.
    ///
    /// # Errors
    ///
    /// Propagates WAL write / fsync errors.
    pub fn apply_prune(
        &mut self,
        dead_drops: &[[u8; 32]],
        dead_slabs: &[SlabId],
    ) -> std::io::Result<()> {
        let _lock = VaultLock::acquire(&self.dir).map_err(core_to_io)?;
        self.refresh().map_err(core_to_io)?;
        {
            let mut wal = self.wal.lock().expect("wal lock");
            let mut payload =
                Vec::with_capacity(16 + dead_drops.len() * 32 + dead_slabs.len() * 40);
            payload.push(WAL_PRUNE);
            payload.extend_from_slice(
                &u32::try_from(dead_drops.len())
                    .expect("drop count fits u32")
                    .to_le_bytes(),
            );
            for drop_id in dead_drops {
                payload.extend_from_slice(drop_id);
            }
            payload.extend_from_slice(
                &u32::try_from(dead_slabs.len())
                    .expect("slab count fits u32")
                    .to_le_bytes(),
            );
            for slab_id in dead_slabs {
                payload.extend_from_slice(&slab_id.to_bytes());
            }
            append_frame(&mut wal, &payload)?;
            wal.flush()?;
            wal.sync_data()?;
        }
        self.index.apply_prune(dead_drops, dead_slabs);
        self.index.set_generation(self.index.generation() + 1);
        self.disk_seen = disk_fingerprint(&self.dir);
        Ok(())
    }

    /// Atomically checkpoint `vault.idx` (temp file → sync → rename)
    /// and truncate the WAL. Takes the vault lock and refreshes from
    /// disk first so a concurrent writer's committed entries land in
    /// the checkpoint instead of being truncated away (#370).
    ///
    /// # Errors
    ///
    /// Propagates filesystem write / rename errors.
    pub fn checkpoint(&mut self) -> std::io::Result<()> {
        let _lock = VaultLock::acquire(&self.dir).map_err(core_to_io)?;
        self.refresh().map_err(core_to_io)?;
        write_checkpoint_file(&self.dir, &self.index)?;
        let mut wal = self.wal.lock().expect("wal lock");
        wal.set_len(0)?;
        wal.seek(SeekFrom::Start(0))?;
        wal.sync_all()?;
        drop(wal);
        self.disk_seen = disk_fingerprint(&self.dir);
        Ok(())
    }
}

/// Write `index` to `vault.idx` via temp file + fsync + atomic rename.
fn write_checkpoint_file(dir: &Path, index: &VaultIndex) -> std::io::Result<()> {
    let bytes = index.serialize();
    let tmp = dir.join(format!("{VAULT_INDEX_FILE}.tmp"));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, dir.join(VAULT_INDEX_FILE))?;
    Ok(())
}

/// Encode a `WAL_SNAPSHOT_ENTRY` payload (#370).
fn encode_snapshot_entry(
    generation: u64,
    snapshot_root: &[u8; 32],
    registrations: &[SnapshotSlabRegistration],
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(WAL_SNAPSHOT_ENTRY);
    payload.extend_from_slice(&generation.to_le_bytes());
    payload.extend_from_slice(snapshot_root);
    payload.extend_from_slice(
        &u32::try_from(registrations.len())
            .expect("slab count fits u32")
            .to_le_bytes(),
    );
    for reg in registrations {
        payload.extend_from_slice(&reg.slab_id.to_bytes());
        payload.push(reg.record.storage_class.unwrap_or(0));
        payload.extend_from_slice(
            &u32::try_from(reg.record.locators.len())
                .expect("locator count fits u32")
                .to_le_bytes(),
        );
        for locator in &reg.record.locators {
            payload.extend_from_slice(
                &u32::try_from(locator.len())
                    .expect("locator length fits u32")
                    .to_le_bytes(),
            );
            payload.extend_from_slice(locator.as_bytes());
        }
        payload.extend_from_slice(
            &u32::try_from(reg.drop_ids.len())
                .expect("drop count fits u32")
                .to_le_bytes(),
        );
        for drop_id in &reg.drop_ids {
            payload.extend_from_slice(drop_id);
        }
    }
    payload
}

/// Frame layout: `[b"LVWF"][len: u32 LE][payload: len][blake3(len||payload): 32]`.
fn append_frame(wal: &mut std::fs::File, payload: &[u8]) -> std::io::Result<()> {
    wal.seek(SeekFrom::End(0))?;
    let len_bytes = u32::try_from(payload.len())
        .expect("frame fits u32")
        .to_le_bytes();
    let mut hasher = blake3::Hasher::new();
    hasher.update(&len_bytes);
    hasher.update(payload);
    let checksum = hasher.finalize();

    let mut frame = Vec::with_capacity(4 + 4 + payload.len() + 32);
    frame.extend_from_slice(b"LVWF");
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(checksum.as_bytes());
    wal.write_all(&frame)
}

fn replay_wal(
    index: &mut VaultIndex,
    wal: &mut std::fs::File,
    truncate_torn_tail: bool,
) -> Result<(), CoreError> {
    wal.seek(SeekFrom::Start(0)).map_err(wal_io)?;
    let mut bytes = Vec::new();
    wal.read_to_end(&mut bytes).map_err(wal_io)?;
    let mut pos = 0usize;
    while pos + 8 <= bytes.len() {
        if &bytes[pos..pos + 4] != b"LVWF" {
            break;
        }
        let len = read_u32(&bytes, pos + 4)? as usize;
        let Some(frame_end) = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(len))
            .and_then(|v| v.checked_add(32))
        else {
            break;
        };
        if frame_end > bytes.len() {
            break; // torn tail from crash mid-append
        }
        let hashed = &bytes[pos + 4..pos + 8 + len];
        let checksum = &bytes[pos + 8 + len..frame_end];
        if blake3::hash(hashed).as_bytes() != checksum {
            break; // corrupt tail; retain the valid prefix
        }
        apply_frame(index, &bytes[pos + 8..pos + 8 + len])?;
        pos = frame_end;
    }
    if truncate_torn_tail && pos < bytes.len() {
        wal.set_len(pos as u64).map_err(wal_io)?;
    }
    wal.seek(SeekFrom::End(0)).map_err(wal_io)?;
    Ok(())
}

fn apply_frame(index: &mut VaultIndex, payload: &[u8]) -> Result<(), CoreError> {
    let mut pos = 0usize;
    match read_u8(payload, &mut pos)? {
        WAL_REGISTER_SLAB => {
            let slab_id = read_slab_id(payload, &mut pos)?;
            let class = read_u8(payload, &mut pos)?;
            let locator_count = read_u32_adv(payload, &mut pos)? as usize;
            ensure_count_fits(payload, pos, locator_count, 4, "locator")?;
            let mut locators = Vec::with_capacity(locator_count);
            for _ in 0..locator_count {
                let len = read_u32_adv(payload, &mut pos)? as usize;
                let uri = read_slice(payload, &mut pos, len)?;
                locators.push(String::from_utf8_lossy(uri).into_owned());
            }
            let drop_count = read_u32_adv(payload, &mut pos)? as usize;
            ensure_count_fits(payload, pos, drop_count, 32, "drop")?;
            let mut drop_ids = Vec::with_capacity(drop_count);
            for _ in 0..drop_count {
                drop_ids.push(read_32(payload, &mut pos)?);
            }
            let record = VaultSlabRecord {
                locators,
                storage_class: if class == 0 { None } else { Some(class) },
            };
            index.register_slab(slab_id, record, &drop_ids);
            index.set_generation(index.generation() + 1);
            Ok(())
        }
        WAL_PRUNE => {
            let dead_drop_count = read_u32_adv(payload, &mut pos)? as usize;
            ensure_count_fits(payload, pos, dead_drop_count, 32, "dead drop")?;
            let mut dead_drops = Vec::with_capacity(dead_drop_count);
            for _ in 0..dead_drop_count {
                dead_drops.push(read_32(payload, &mut pos)?);
            }
            let dead_slab_count = read_u32_adv(payload, &mut pos)? as usize;
            ensure_count_fits(payload, pos, dead_slab_count, 40, "dead slab")?;
            let mut dead_slabs = Vec::with_capacity(dead_slab_count);
            for _ in 0..dead_slab_count {
                dead_slabs.push(read_slab_id(payload, &mut pos)?);
            }
            index.apply_prune(&dead_drops, &dead_slabs);
            index.set_generation(index.generation() + 1);
            Ok(())
        }
        WAL_SNAPSHOT_ENTRY => {
            let generation = read_u64_adv(payload, &mut pos)?;
            let _snapshot_root = read_32(payload, &mut pos)?;
            let slab_count = read_u32_adv(payload, &mut pos)? as usize;
            ensure_count_fits(payload, pos, slab_count, 49, "slab")?;
            for _ in 0..slab_count {
                let slab_id = read_slab_id(payload, &mut pos)?;
                let class = read_u8(payload, &mut pos)?;
                let locator_count = read_u32_adv(payload, &mut pos)? as usize;
                ensure_count_fits(payload, pos, locator_count, 4, "locator")?;
                let mut locators = Vec::with_capacity(locator_count);
                for _ in 0..locator_count {
                    let len = read_u32_adv(payload, &mut pos)? as usize;
                    let uri = read_slice(payload, &mut pos, len)?;
                    locators.push(String::from_utf8_lossy(uri).into_owned());
                }
                let drop_count = read_u32_adv(payload, &mut pos)? as usize;
                ensure_count_fits(payload, pos, drop_count, 32, "drop")?;
                let mut drop_ids = Vec::with_capacity(drop_count);
                for _ in 0..drop_count {
                    drop_ids.push(read_32(payload, &mut pos)?);
                }
                let record = VaultSlabRecord {
                    locators,
                    storage_class: if class == 0 { None } else { Some(class) },
                };
                index.register_slab(slab_id, record, &drop_ids);
            }
            index.set_generation(generation);
            Ok(())
        }
        other => Err(CoreError::Corrupt {
            reason: format!("vault WAL: unknown op {other:#x}"),
        }),
    }
}

fn wal_io(e: std::io::Error) -> CoreError {
    CoreError::Corrupt {
        reason: format!("vault I/O: {e}"),
    }
}

/// An O(1) [`SlabSource`] backed by a [`VaultIndex`] with a lazy
/// per-slab mmap cache. Opening a 10,000-snapshot vault touches zero
/// slabs; reading a drop loads ONLY the single slab that holds it.
///
/// Dictionary-aware (#536): a snapshot's dictionary section (either
/// wire version) is resolved into a `dict_id → bytes` table with
/// [`Self::install_dictionaries`] / [`Self::for_manifest`], and every
/// slab store this source opens carries it — so dictionary-aided drops
/// in vault snapshots decode. A version-2 section names dictionary
/// *drops*, which live in the vault's own slabs like any other drop and
/// are read back through this same source.
pub struct VaultSlabSource {
    index: Arc<VaultIndex>,
    dir: PathBuf,
    slabs: Mutex<HashMap<SlabId, Arc<OnceLock<Option<Arc<SlabStore>>>>>>,
    /// Vault key for sealed drops (#369); `None` = plaintext-only.
    vault_key: Option<crate::vault_crypto::VaultKey>,
    /// Per-drop keys for drops sealed with per-drop key envelopes (#498);
    /// `None` = no per-drop keyring attached.
    drop_keyring: Option<crate::vault_crypto::DropKeyring>,
    /// Dictionary table (`dict_id` → dictionary bytes) resolved from a
    /// snapshot's dictionary section (#536); empty = dictionary-free.
    dictionaries: HashMap<u8, Vec<u8>>,
    /// Version-3 warm-start prefix sources (`dict_id` → entry, #557),
    /// resolved lazily per decode: the source drop may live in another
    /// vault slab, so the per-slab stores get a cross-slab resolver.
    prefix_sources: HashMap<u8, crate::dictionary_section::PrefixSource>,
}

/// Build the cross-slab prefix resolver for a vault snapshot: a
/// version-3 warm-start prefix `dict_id` resolves to its source
/// drop's plaintext by opening the source's slab store (the source
/// drop may live in another slab than the consumer, #557).
fn vault_prefix_resolver(
    index: &Arc<VaultIndex>,
    dir: &Path,
    dictionaries: &HashMap<u8, Vec<u8>>,
    prefix_sources: &HashMap<u8, crate::dictionary_section::PrefixSource>,
    vault_key: Option<&crate::vault_crypto::VaultKey>,
    drop_keyring: Option<&crate::vault_crypto::DropKeyring>,
) -> crate::slab_store::PrefixResolver {
    let index = Arc::clone(index);
    let dir = dir.to_path_buf();
    let dictionaries = dictionaries.clone();
    let prefix_sources = prefix_sources.clone();
    let vault_key = vault_key.cloned();
    let drop_keyring = drop_keyring.cloned();
    crate::slab_store::PrefixResolver(Arc::new(move |dict_id| {
        let entry = *prefix_sources.get(&dict_id)?;
        vault_decode_drop(
            &index,
            &dir,
            &dictionaries,
            &prefix_sources,
            vault_key.as_ref(),
            drop_keyring.as_ref(),
            &entry.source_drop_id,
        )
    }))
}

/// Build the cross-slab base-drop resolver for `ml-tensor-delta`
/// drops (#656): the base tensor drop may live in any vault slab.
fn vault_base_resolver(
    index: &Arc<VaultIndex>,
    dir: &Path,
    dictionaries: &HashMap<u8, Vec<u8>>,
    prefix_sources: &HashMap<u8, crate::dictionary_section::PrefixSource>,
    vault_key: Option<&crate::vault_crypto::VaultKey>,
    drop_keyring: Option<&crate::vault_crypto::DropKeyring>,
) -> crate::slab_store::BaseResolver {
    let index = Arc::clone(index);
    let dir = dir.to_path_buf();
    let dictionaries = dictionaries.clone();
    let prefix_sources = prefix_sources.clone();
    let vault_key = vault_key.cloned();
    let drop_keyring = drop_keyring.cloned();
    crate::slab_store::BaseResolver(Arc::new(move |drop_id: &[u8; 32]| {
        vault_decode_drop(
            &index,
            &dir,
            &dictionaries,
            &prefix_sources,
            vault_key.as_ref(),
            drop_keyring.as_ref(),
            drop_id,
        )
    }))
}

/// Decode one drop from the vault's slabs: open its slab's store
/// (lazy mmap) with the snapshot's dictionary table, prefix sources
/// and the same cross-slab resolver attached.
fn vault_decode_drop(
    index: &Arc<VaultIndex>,
    dir: &Path,
    dictionaries: &HashMap<u8, Vec<u8>>,
    prefix_sources: &HashMap<u8, crate::dictionary_section::PrefixSource>,
    vault_key: Option<&crate::vault_crypto::VaultKey>,
    drop_keyring: Option<&crate::vault_crypto::DropKeyring>,
    drop_id: &[u8; 32],
) -> Option<Result<Vec<u8>, CoreError>> {
    let slab_id = index.slab_of(drop_id)?;
    let record = index.slab_record(&slab_id)?;
    let locator = record.locators.first()?;
    let anchor = dir.join(VAULT_INDEX_FILE);
    let single = crate::slab_index::SlabIndex {
        entries: vec![crate::slab_index::SlabIndexEntry {
            slab_id,
            locators: vec![LocatorEntry {
                uri: locator.clone(),
            }],
        }],
    };
    let mut store = SlabStore::load_mmap(&anchor, &single).ok()?;
    if let Some(key) = vault_key {
        store.set_vault_key(key.clone());
    }
    if let Some(ring) = drop_keyring {
        store.set_drop_keyring(ring.clone());
    }
    if !dictionaries.is_empty() {
        store.set_dictionaries(dictionaries.clone());
    }
    if !prefix_sources.is_empty() {
        store.set_prefix_sources(prefix_sources.clone());
        store.set_prefix_resolver(vault_prefix_resolver(
            index,
            dir,
            dictionaries,
            prefix_sources,
            vault_key,
            drop_keyring,
        ));
    }
    store.set_base_resolver(vault_base_resolver(
        index,
        dir,
        dictionaries,
        prefix_sources,
        vault_key,
        drop_keyring,
    ));
    store.plaintext_for(drop_id)
}

impl VaultSlabSource {
    /// Build over a shared vault index and the directory containing
    /// the vault's slab sidecars.
    #[must_use]
    pub fn new(index: Arc<VaultIndex>, dir: &Path) -> Self {
        Self {
            index,
            dir: dir.to_path_buf(),
            slabs: Mutex::new(HashMap::new()),
            vault_key: None,
            drop_keyring: None,
            dictionaries: HashMap::new(),
            prefix_sources: HashMap::new(),
        }
    }

    /// Build a source for ONE snapshot: parse `manifest`'s dictionary
    /// section (either wire version) and resolve it through the vault's
    /// own slab set before the first read (#536).
    ///
    /// A version-2 section names dictionary drops, which are ordinary
    /// content-addressed drops registered in the vault index like any
    /// other; they are read back through this source and verified
    /// (`BLAKE3(plaintext) == drop_id`) before the table is installed.
    /// A snapshot without a dictionary section yields a plain
    /// [`Self::new`] source.
    ///
    /// # Errors
    ///
    /// [`CoreError`] for a malformed manifest, plus every
    /// [`Self::install_dictionaries`] failure (a dictionary drop that is
    /// missing from the vault, undecodable, or fails its `DropId`).
    pub fn for_manifest(
        index: Arc<VaultIndex>,
        dir: &Path,
        manifest: &[u8],
    ) -> Result<Self, CoreError> {
        let mut source = Self::new(index, dir);
        if let Some(section) = crate::verify::dictionary_section_from_manifest(manifest)? {
            source.install_dictionaries(&section)?;
        }
        Ok(source)
    }

    /// Attach a pre-resolved dictionary table (`dict_id` → dictionary
    /// bytes), e.g. from a version-1 (inline) dictionary section or from
    /// a caller that already resolved one. Drops whose `dict_id` is in
    /// the map decode via the dict-aware path. Prefer
    /// [`Self::for_manifest`]: a version-2 section carries drop ids, not
    /// bytes, and must be resolved out of the vault first.
    #[must_use]
    pub fn with_dictionaries(mut self, dictionaries: HashMap<u8, Vec<u8>>) -> Self {
        self.dictionaries = dictionaries;
        self
    }

    /// Resolve a snapshot's dictionary section against the vault's own
    /// slab set and install the resulting table (#536).
    ///
    /// Version-2 entries name ordinary content-addressed drops living in
    /// the vault slabs, so they are read through this very source — the
    /// dictionary drop carries `dict_id = NO_DICT` and decodes
    /// standalone — and verified before install:
    /// `BLAKE3(plaintext) == drop_id`, failing closed. Version-1 (inline)
    /// entries install unchanged.
    ///
    /// Dictionaries are **per snapshot**: `dict_id` is an image-scoped
    /// name (the training class id), so two snapshots of one vault can
    /// map the same `dict_id` to different dictionary bytes. Read each
    /// snapshot through its own source unless their tables are known to
    /// agree; a mismatch fails closed at the dict-aided drop's own
    /// `DropId` check instead of decoding to plausible garbage.
    ///
    /// Slab stores cached before this call predate the table, so the
    /// cache is dropped (`&mut self` excludes concurrent readers).
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] when a version-2 dictionary drop is absent
    /// from the vault, cannot be decoded (e.g. sealed with a key this
    /// source lacks), or fails its `DropId` verification.
    pub fn install_dictionaries(
        &mut self,
        section: &crate::dictionary_section::ParsedDictionarySection,
    ) -> Result<(), CoreError> {
        let resolved =
            crate::dictionary_section::resolve_dictionary_section(section, &|drop_id| {
                self.plaintext_uncached(drop_id)
            })?;
        self.dictionaries = resolved
            .dictionaries
            .into_iter()
            .map(|dict| (dict.class_id, dict.data))
            .collect();
        self.prefix_sources = resolved
            .prefix_sources
            .into_iter()
            .map(|p| (p.class_id, p))
            .collect();
        self.slabs.lock().expect("slab map lock").clear();
        Ok(())
    }

    /// Number of dictionaries installed in this source.
    #[must_use]
    pub fn dictionary_count(&self) -> usize {
        self.dictionaries.len()
    }

    /// Attach the vault key so sealed drops decrypt on read (#369).
    /// Must be called before the first read (slab stores are cached).
    #[must_use]
    pub fn with_master_key(mut self, key: crate::vault_crypto::VaultKey) -> Self {
        self.vault_key = Some(key);
        self
    }

    /// Attach a per-drop keyring so drops sealed with per-drop key
    /// envelopes decrypt on read (#498). Must be called before the first
    /// read (slab stores are cached). Drops whose envelope was destroyed
    /// are absent from the ring and fail closed.
    #[must_use]
    pub fn with_drop_keyring(mut self, keyring: crate::vault_crypto::DropKeyring) -> Self {
        self.drop_keyring = Some(keyring);
        self
    }

    /// How many distinct slabs have actually been opened/mmapped so
    /// far (diagnostic / test probe for O(1) lazy loading).
    #[must_use]
    pub fn opened_slab_count(&self) -> usize {
        self.slabs.lock().expect("slab map lock").len()
    }

    /// Read one drop WITHOUT populating the per-slab cache. Used while
    /// resolving a dictionary section: those stores must not be cached
    /// ahead of the table they are about to produce, or a dict-aided drop
    /// sharing the dictionary drop's slab would decode against no
    /// dictionary.
    fn plaintext_uncached(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        let slab_id = self.index.slab_of(drop_id)?;
        let store = self.open_slab_store(&slab_id)?;
        store.plaintext_for(drop_id)
    }

    /// Open ONE slab's store (lazy mmap) with this source's keys and
    /// dictionary table applied.
    fn open_slab_store(&self, slab_id: &SlabId) -> Option<SlabStore> {
        let record = self.index.slab_record(slab_id)?;
        let locator = record.locators.first()?;
        let anchor = self.dir.join(VAULT_INDEX_FILE);
        let single = crate::slab_index::SlabIndex {
            entries: vec![crate::slab_index::SlabIndexEntry {
                slab_id: *slab_id,
                locators: vec![LocatorEntry {
                    uri: locator.clone(),
                }],
            }],
        };
        let mut store = SlabStore::load_mmap(&anchor, &single).ok()?;
        if let Some(key) = &self.vault_key {
            store.set_vault_key(key.clone());
        }
        if let Some(ring) = &self.drop_keyring {
            store.set_drop_keyring(ring.clone());
        }
        if !self.dictionaries.is_empty() {
            store.set_dictionaries(self.dictionaries.clone());
        }
        if !self.prefix_sources.is_empty() {
            store.set_prefix_sources(self.prefix_sources.clone());
            store.set_prefix_resolver(vault_prefix_resolver(
                &self.index,
                &self.dir,
                &self.dictionaries,
                &self.prefix_sources,
                self.vault_key.as_ref(),
                self.drop_keyring.as_ref(),
            ));
        }
        // Base-drop resolution for `ml-tensor-delta` drops (#656):
        // the base tensor drop may live in another vault slab.
        store.set_base_resolver(vault_base_resolver(
            &self.index,
            &self.dir,
            &self.dictionaries,
            &self.prefix_sources,
            self.vault_key.as_ref(),
            self.drop_keyring.as_ref(),
        ));
        Some(store)
    }

    fn slab_store(&self, slab_id: &SlabId) -> Option<Arc<SlabStore>> {
        let cell = {
            let mut map = self.slabs.lock().expect("slab map lock");
            map.entry(*slab_id)
                .or_insert_with(|| Arc::new(OnceLock::new()))
                .clone()
        };
        cell.get_or_init(|| self.open_slab_store(slab_id).map(Arc::new))
            .clone()
    }
}

impl SlabSource for VaultSlabSource {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        let slab_id = self.index.slab_of(drop_id)?;
        let store = self.slab_store(&slab_id)?;
        store.plaintext_for(drop_id)
    }

    /// Dispatch to the owning slab's store so the store's fast paths
    /// (zero-copy STORE borrow, frame-parallel seekable decode) are
    /// reached through the vault too (#567). The store is opened lazily
    /// behind an `Arc`, so a borrowed STORE slice is copied once here —
    /// the trait's default would decode the whole drop and copy the
    /// slice a second time.
    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<crate::slab_source::PlaintextSlice<'a>, CoreError>> {
        use crate::slab_source::PlaintextSlice;
        let slab_id = self.index.slab_of(drop_id)?;
        let store = self.slab_store(&slab_id)?;
        Some(match store.slice_plaintext(drop_id, off, len)? {
            Ok(PlaintextSlice::Borrowed(bytes)) => Ok(PlaintextSlice::Owned(bytes.to_vec())),
            Ok(PlaintextSlice::Owned(v)) => Ok(PlaintextSlice::Owned(v)),
            Ok(PlaintextSlice::Shared { arc, start, len }) => {
                Ok(PlaintextSlice::Shared { arc, start, len })
            }
            Err(e) => Err(e),
        })
    }

    /// Whole-drop direct-to-file path (STORE drops write the mapped slab
    /// bytes straight into the file, no decoded buffer) (#567).
    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        let slab_id = self.index.slab_of(drop_id)?;
        let store = self.slab_store(&slab_id)?;
        store.decode_slice_to_file(drop_id, off, len, file)
    }

    fn slab_count(&self) -> usize {
        self.index.slab_count()
    }

    fn drop_count(&self) -> usize {
        self.index.drop_count()
    }

    fn read_range(
        &self,
        slab_id: &SlabId,
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        let store = self.slab_store(slab_id)?;
        store.read_range(slab_id, off, len)
    }

    fn storage_class(&self, slab_id: &SlabId) -> Option<u8> {
        self.index.slab_record(slab_id)?.storage_class
    }
}

/// One `(snapshot, path, inode)` reference to a drop.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotDropRef {
    pub snapshot_id: [u8; 32],
    pub path: PathBuf,
    pub inode_number: u64,
}

/// Vault-wide reverse index built from parsed snapshot manifests ONLY
/// (never touches slab bytes): answers "which snapshots/files hold
/// this drop", per-file ordered drop lists (input to near-dup
/// Jaccard clustering), and refcount prune plans.
#[derive(Default)]
pub struct VaultReverseIndex {
    by_drop: HashMap<[u8; 32], Vec<SnapshotDropRef>>,
    per_snapshot: Vec<BTreeMap<PathBuf, Vec<DropId>>>,
    snapshot_ids: Vec<[u8; 32]>,
    /// Per-snapshot dictionary drop ids (dictionary section v2), in
    /// `snapshot_ids` order: live content for that snapshot that no
    /// inode slice references (#536).
    per_snapshot_dictionaries: Vec<Vec<[u8; 32]>>,
}

impl VaultReverseIndex {
    /// Register one parsed snapshot into the index (incremental,
    /// streaming-friendly for large vaults).
    ///
    /// # Errors
    ///
    /// Propagates live-tree corruption errors.
    pub fn add_snapshot(
        &mut self,
        snapshot_id: [u8; 32],
        blob: &crate::metadata::MetadataBlob,
        root_inode: u64,
    ) -> Result<(), CoreError> {
        self.add_snapshot_with_dictionaries(snapshot_id, blob, root_inode, None)
    }

    /// [`Self::add_snapshot`], plus the snapshot's dictionary section:
    /// the dictionary drops a **version-2** section names are live
    /// content for that snapshot even though no inode slice points at
    /// them, so a prune that keeps the snapshot keeps them (#536).
    /// `None` — or a version-1 (inline) section — registers no extra
    /// references.
    ///
    /// # Errors
    ///
    /// Propagates live-tree corruption errors.
    pub fn add_snapshot_with_dictionaries(
        &mut self,
        snapshot_id: [u8; 32],
        blob: &crate::metadata::MetadataBlob,
        root_inode: u64,
        dictionary_section: Option<&crate::dictionary_section::ParsedDictionarySection>,
    ) -> Result<(), CoreError> {
        let paths = crate::query::path_map(blob, root_inode)?;
        let mut file_map = BTreeMap::new();
        for (path, entry) in &paths {
            let Some(inode) = blob.inode_by_number(entry.inode_number) else {
                continue;
            };
            let drops = crate::query::file_drops(inode);
            if drops.is_empty() {
                continue;
            }
            for drop in &drops {
                self.by_drop
                    .entry(*drop.as_bytes())
                    .or_default()
                    .push(SnapshotDropRef {
                        snapshot_id,
                        path: path.clone(),
                        inode_number: entry.inode_number,
                    });
            }
            file_map.insert(path.clone(), drops);
        }
        self.snapshot_ids.push(snapshot_id);
        self.per_snapshot.push(file_map);
        let dictionaries = dictionary_section.map_or_else(Vec::new, |section| {
            section
                .entries()
                .into_iter()
                .filter_map(|entry| match entry {
                    crate::dictionary_section::DictionaryEntry::ByDropId { drop_id, .. } => {
                        Some(*drop_id)
                    }
                    crate::dictionary_section::DictionaryEntry::Inline { .. } => None,
                })
                .collect()
        });
        self.per_snapshot_dictionaries.push(dictionaries);
        Ok(())
    }

    /// Build from an iterator of `(snapshot_id, blob, root_inode)`.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::add_snapshot`] errors.
    pub fn build<'a, I>(entries: I) -> Result<Self, CoreError>
    where
        I: IntoIterator<Item = ([u8; 32], &'a crate::metadata::MetadataBlob, u64)>,
    {
        let mut index = Self::default();
        for (snapshot_id, blob, root_inode) in entries {
            index.add_snapshot(snapshot_id, blob, root_inode)?;
        }
        Ok(index)
    }

    /// Every `(snapshot, path, inode)` referencing `drop_id`.
    #[must_use]
    pub fn snapshots_with_drop(&self, drop_id: &[u8; 32]) -> &[SnapshotDropRef] {
        self.by_drop.get(drop_id).map_or(&[], Vec::as_slice)
    }

    /// Ordered drop ids of one file in one snapshot (by registration
    /// index).
    #[must_use]
    pub fn file_drops(&self, snapshot_index: usize, path: &Path) -> Option<&[DropId]> {
        self.per_snapshot
            .get(snapshot_index)?
            .get(path)
            .map(Vec::as_slice)
    }

    /// Dictionary drop ids registered for one snapshot (dictionary
    /// section v2), in registration order; empty when the snapshot
    /// carries none.
    #[must_use]
    pub fn snapshot_dictionaries(&self, snapshot_index: usize) -> &[[u8; 32]] {
        self.per_snapshot_dictionaries
            .get(snapshot_index)
            .map_or(&[], Vec::as_slice)
    }

    /// Number of indexed snapshots.
    #[must_use]
    pub fn snapshot_count(&self) -> usize {
        self.snapshot_ids.len()
    }

    /// Refcount prune plan over the `keep` snapshot set: drops and
    /// slabs unreferenced by any kept snapshot. Touches zero slab
    /// bytes. A kept snapshot's dictionary drops count as referenced
    /// (#536): no inode slice points at them, but the snapshot cannot
    /// decode its dict-aided drops without them.
    #[must_use]
    pub fn prune_plan(&self, vault: &VaultIndex, keep: &[[u8; 32]]) -> PrunePlan {
        let keep_set: HashSet<[u8; 32]> = keep.iter().copied().collect();
        let mut live_drops: HashSet<[u8; 32]> = HashSet::new();
        for (snapshot_index, snapshot_id) in self.snapshot_ids.iter().enumerate() {
            if !keep_set.contains(snapshot_id) {
                continue;
            }
            for drops in self.per_snapshot[snapshot_index].values() {
                live_drops.extend(drops.iter().map(|d| *d.as_bytes()));
            }
            live_drops.extend(
                self.per_snapshot_dictionaries[snapshot_index]
                    .iter()
                    .copied(),
            );
        }
        let mut live_slabs: HashSet<SlabId> = HashSet::new();
        let mut dead_drops = Vec::new();
        for (drop_id, slab_id) in &vault.drops {
            if live_drops.contains(drop_id) {
                live_slabs.insert(*slab_id);
            } else {
                dead_drops.push(*drop_id);
            }
        }
        dead_drops.sort_unstable();
        let dead_slabs: Vec<SlabId> = vault
            .slabs
            .keys()
            .filter(|slab_id| !live_slabs.contains(slab_id))
            .copied()
            .collect();
        PrunePlan {
            dead_drops,
            dead_slabs,
        }
    }
}

/// Drops and slabs unreferenced by the retained snapshot set.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PrunePlan {
    pub dead_drops: Vec<[u8; 32]>,
    pub dead_slabs: Vec<SlabId>,
}

/// Result of adopting an existing image or layer chain into a vault.
#[derive(Clone, Debug)]
pub struct Adoption {
    pub thin_manifest: Vec<u8>,
    pub merkle_root: ManifestRoot,
    pub vault_ref: VaultRef,
    pub registered_slabs: usize,
    pub registered_drops: usize,
}

/// Import an existing standalone `.lim` image at `manifest_path` into
/// `vault`: register its slabs and drops (NO slab bytes move) and
/// rewrite its manifest into a thin manifest referencing the vault.
///
/// # Errors
///
/// [`CoreError`] when the manifest or its slabs cannot be read/parsed.
pub fn adopt_manifest(manifest_path: &Path, vault: &mut VaultIndex) -> Result<Adoption, CoreError> {
    adopt_chain(&[manifest_path], vault)
}

/// Import a layer chain (`chain[0]` = top snapshot, following = bases)
/// into `vault`: every slab across every layer registers in place (no
/// slab bytes copied or moved), and the top manifest is rewritten to
/// a flat thin manifest referencing the vault.
///
/// # Errors
///
/// [`CoreError`] when `chain` is empty or any manifest/slab fails to
/// read or parse.
pub fn adopt_chain(chain: &[&Path], vault: &mut VaultIndex) -> Result<Adoption, CoreError> {
    let (&top_path, _) = chain.split_first().ok_or_else(|| CoreError::Corrupt {
        reason: "adopt_chain: empty chain".into(),
    })?;
    let mut registered_slabs = 0usize;
    let mut registered_drops = 0usize;
    let mut top_bytes = Vec::new();
    for (idx, &manifest_path) in chain.iter().enumerate() {
        let bytes = std::fs::read(manifest_path).map_err(wal_io)?;
        let hints = crate::verify::slab_hints_from_manifest(&bytes)
            .ok()
            .flatten();
        let mut cursor = ManifestCursor::new(&bytes);
        parse_manifest_header(&mut cursor)?;
        parse_feature_flags_section(&mut cursor)?;
        parse_metadata_reference(&mut cursor)?;
        let slab_index = parse_slab_index(&mut cursor)?;
        for entry in &slab_index.entries {
            let store = SlabStore::load_mmap(
                manifest_path,
                &crate::slab_index::SlabIndex {
                    entries: vec![entry.clone()],
                },
            )?;
            let mut drop_ids = Vec::with_capacity(store.drop_count());
            store.for_each_drop(&mut |drop_id, _| drop_ids.push(*drop_id));
            let storage_class = hints.as_ref().and_then(|h| h.storage_class(&entry.slab_id));
            let record = VaultSlabRecord {
                locators: entry.locators.iter().map(|l| l.uri.clone()).collect(),
                storage_class,
            };
            let before = vault.slab_count();
            registered_drops += vault.register_slab(entry.slab_id, record, &drop_ids);
            if vault.slab_count() > before {
                registered_slabs += 1;
            }
        }
        if idx == 0 {
            top_bytes = bytes;
        }
    }
    let vault_ref = vault.vault_ref();
    let (thin_manifest, merkle_root) = rewrite_as_thin(&top_bytes, &vault_ref)?;
    Ok(Adoption {
        thin_manifest,
        merkle_root,
        vault_ref,
        registered_slabs,
        registered_drops,
    })
}

/// Rewrite a standalone or layered manifest into a thin manifest:
/// header, feature flags (+ optional `0x0004`), metadata reference,
/// optional EC/DMS, and history are kept verbatim; `slab_index`
/// becomes empty; `VaultRef` is appended as the trailer (delta
/// linkage is stripped because the flat vault replaces chain
/// resolution).
///
/// # Errors
///
/// [`CoreError`] when the input manifest is malformed.
pub fn rewrite_as_thin(
    manifest_bytes: &[u8],
    vault_ref: &VaultRef,
) -> Result<(Vec<u8>, ManifestRoot), CoreError> {
    let mut cursor = ManifestCursor::new(manifest_bytes);
    parse_manifest_header(&mut cursor)?;
    let header_end = cursor.position();
    let flags = parse_feature_flags_section(&mut cursor)?;
    let meta_ref_start = cursor.position();
    parse_metadata_reference(&mut cursor)?;
    let meta_ref_end = cursor.position();
    parse_slab_index(&mut cursor)?;
    let post_slab_start = cursor.position();
    if flags.is_required(0x0001) || flags.get(0x0001).is_some() {
        parse_ec_params(&mut cursor)?;
    }
    if flags.is_required(0x0002) || flags.get(0x0002).is_some() {
        parse_dms_policy(&mut cursor)?;
    }
    parse_history(&mut cursor)?;
    let history_end = cursor.position();

    // Preserve profile descriptor & dictionary section if present
    // (skip slab hints and delta linkage: vault holds slab placement
    // and flat resolution replaces delta chains).
    let mut trailer_keep_end = history_end;
    if trailer_keep_end < manifest_bytes.len() {
        let mut probe = ManifestCursor::new(&manifest_bytes[trailer_keep_end..]);
        if crate::profile_descriptor::parse_profile_descriptor(&mut probe).is_ok() {
            trailer_keep_end += probe.position();
        }
    }
    if trailer_keep_end < manifest_bytes.len() {
        let mut probe = ManifestCursor::new(&manifest_bytes[trailer_keep_end..]);
        if crate::dictionary_section::parse_dictionary_section_any(&mut probe).is_ok() {
            trailer_keep_end += probe.position();
        }
    }

    let mut out = Vec::with_capacity(manifest_bytes.len() + VAULT_REF_SECTION_LEN + 8);
    out.extend_from_slice(&manifest_bytes[..header_end]);

    // Feature flags: preserve existing + add 0x0004 (optional),
    // dropping slab-hints flag since slab hints moved to the vault.
    let mut flag_entries: Vec<(u16, bool)> = flags
        .entries
        .iter()
        .filter(|f| f.flag_id != crate::slab_hints::FEATURE_FLAG_SLAB_HINTS)
        .map(|f| (f.flag_id, f.required))
        .collect();
    if !flag_entries
        .iter()
        .any(|(id, _)| *id == FEATURE_FLAG_VAULT_REF)
    {
        flag_entries.push((FEATURE_FLAG_VAULT_REF, false));
    }
    out.push(crate::feature_flags::FEATURE_FLAGS_SECTION_VERSION);
    out.extend_from_slice(
        &u32::try_from(flag_entries.len())
            .expect("flag count fits u32")
            .to_le_bytes(),
    );
    for (flag_id, required) in &flag_entries {
        out.extend_from_slice(&flag_id.to_le_bytes());
        out.push(u8::from(*required));
    }

    // Metadata reference verbatim (handles both v1 and v2).
    out.extend_from_slice(&manifest_bytes[meta_ref_start..meta_ref_end]);
    // Empty slab index.
    out.push(crate::slab_index::SLAB_INDEX_SECTION_VERSION);
    out.extend_from_slice(&0u32.to_le_bytes());
    // EC/DMS (if any) + history + profile/dictionary trailer verbatim.
    out.extend_from_slice(&manifest_bytes[post_slab_start..trailer_keep_end]);
    // VaultRef trailer (65 bytes).
    encode_vault_ref(vault_ref, &mut out);

    let report = crate::verify::manifest_root(&out)?;
    Ok((out, report.root))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workdir(name: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("limnifs-vault-{name}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        p
    }

    fn sid(ordinal: u64) -> SlabId {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&ordinal.to_le_bytes());
        SlabId::new(ordinal, hash)
    }

    fn did(n: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&n.to_le_bytes());
        b[8..16].copy_from_slice(&splitmix64(n).to_le_bytes());
        b
    }

    #[test]
    fn vault_ref_encode_parse_round_trip() {
        let r = VaultRef {
            vault_id: [0x11; 32],
            index_root: [0x22; 32],
        };
        let mut wire = Vec::new();
        encode_vault_ref(&r, &mut wire);
        assert_eq!(wire.len(), VAULT_REF_SECTION_LEN);
        let parsed = parse_vault_ref(&mut ManifestCursor::new(&wire)).expect("parse");
        assert_eq!(parsed, r);
    }

    #[test]
    fn vault_store_wal_survives_torn_tail_and_checkpoints_cleanly() {
        let dir = workdir("wal");
        let slab0 = sid(0);
        let slab1 = sid(1);
        let drops0: Vec<[u8; 32]> = (0..100u64).map(did).collect();
        let drops1: Vec<[u8; 32]> = (100..200u64).map(did).collect();
        let expected_root;
        {
            let mut store = VaultStore::open(&dir).expect("open");
            store
                .register_slab(
                    slab0,
                    VaultSlabRecord {
                        locators: vec!["file:slab-0.bin".into()],
                        storage_class: None,
                    },
                    &drops0,
                )
                .expect("reg 0");
            store.checkpoint().expect("checkpoint");
            // Post-checkpoint WAL append.
            store
                .register_slab(
                    slab1,
                    VaultSlabRecord {
                        locators: vec!["file:slab-1.bin".into()],
                        storage_class: Some(crate::slab_hints::STORAGE_CLASS_COLD),
                    },
                    &drops1,
                )
                .expect("reg 1");
            expected_root = store.index.index_root();
        }
        // Simulate a crash mid-append: write half a WAL frame at the tail.
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join(VAULT_WAL_FILE))
                .expect("open wal");
            f.write_all(b"LVWF\x40\x00\x00\x00partial-garbage-frame")
                .expect("append torn");
        }
        // Reopen: checkpoint + valid WAL frame recovered; torn tail ignored.
        let store = VaultStore::open(&dir).expect("reopen");
        assert_eq!(store.index.slab_count(), 2);
        assert_eq!(store.index.drop_count(), 200);
        assert_eq!(store.index.index_root(), expected_root);
        assert_eq!(store.index.slab_of(&drops0[0]), Some(slab0));
        assert_eq!(store.index.slab_of(&drops1[99]), Some(slab1));
        assert_eq!(
            store.index.slab_record(&slab1).expect("rec").storage_class,
            Some(crate::slab_hints::STORAGE_CLASS_COLD)
        );
    }

    #[test]
    fn ten_thousand_snapshots_o1_lookup_and_refcount_prune_without_slab_reads() {
        // Acceptance: 10,000-snapshot vault — open + random drop
        // lookup is O(1) (zero chain walking, lazy single-slab load),
        // and refcount prune across all 10,000 snapshots runs without
        // reading any slab bytes, deleting pruned entries from BOTH
        // the exact map and the cuckoo filter.
        let work = workdir("10k");
        let tree_a = work.join("tree_a");
        let tree_b = work.join("tree_b");
        std::fs::create_dir_all(&tree_a).expect("a");
        std::fs::create_dir_all(&tree_b).expect("b");
        let data_a: Vec<u8> = (0..80_000usize)
            .map(|i| ((i * 7 + 3) % 251) as u8)
            .collect();
        let data_b: Vec<u8> = (0..80_000usize)
            .map(|i| ((i * 13 + 9) % 251) as u8)
            .collect();
        std::fs::write(tree_a.join("a.bin"), &data_a).expect("write a");
        std::fs::write(tree_b.join("b.bin"), &data_b).expect("write b");

        let art_a = limnifs_write::write_directory(&tree_a).expect("write a");
        let art_b = limnifs_write::write_directory(&tree_b).expect("write b");
        let vault_dir = work.join("vault");
        std::fs::create_dir_all(&vault_dir).expect("vault dir");
        for art in [&art_a, &art_b] {
            for slab in &art.slabs {
                let name = slab.locator.rsplit(['/', ':']).next().expect("name");
                std::fs::write(vault_dir.join(name), &slab.bytes).expect("write slab");
            }
        }
        let man_a = vault_dir.join("a.lim");
        let man_b = vault_dir.join("b.lim");
        std::fs::write(&man_a, &art_a.bytes).expect("man a");
        std::fs::write(&man_b, &art_b.bytes).expect("man b");

        let mut vault = VaultIndex::new();
        let adopted_a = adopt_manifest(&man_a, &mut vault).expect("adopt a");
        let adopted_b = adopt_manifest(&man_b, &mut vault).expect("adopt b");
        assert_eq!(vault.slab_count(), 2);

        // Verify thin manifests parse cleanly with zero extra bytes.
        let report_a = crate::verify::manifest_root(&adopted_a.thin_manifest).expect("root a");
        assert_eq!(report_a.root, adopted_a.merkle_root);
        assert_eq!(report_a.extra_bytes_remaining, 0);
        assert_eq!(
            vault_ref_from_manifest(&adopted_a.thin_manifest).expect("vref"),
            Some(adopted_a.vault_ref)
        );

        // Parse the two metadata blobs once, then register 10,000
        // logical snapshots (5,000 referencing tree A, 5,000 tree B).
        let parse_blob = |bytes: &[u8]| {
            let mut c = ManifestCursor::new(bytes);
            parse_manifest_header(&mut c).expect("h");
            parse_feature_flags_section(&mut c).expect("f");
            let mr = parse_metadata_reference(&mut c).expect("mr");
            let raw = mr.inline_metadata.expect("inline").to_vec();
            let blob = crate::parse_metadata_blob(&mut ManifestCursor::new(&raw)).expect("blob");
            let root = blob.root_inode_number().expect("root");
            (blob, root)
        };
        let (blob_a, root_a) = parse_blob(&adopted_a.thin_manifest);
        let (blob_b, root_b) = parse_blob(&adopted_b.thin_manifest);

        let mut rev = VaultReverseIndex::default();
        for i in 0..5_000u64 {
            rev.add_snapshot(did(i), &blob_a, root_a).expect("add a");
        }
        for i in 5_000..10_000u64 {
            rev.add_snapshot(did(i), &blob_b, root_b).expect("add b");
        }
        assert_eq!(rev.snapshot_count(), 10_000);

        // O(1) lookup via VaultSlabSource: reading a drop from A
        // opens ONLY slab A (opened_slab_count == 1, slab B untouched).
        let drop_a = *rev.file_drops(0, Path::new("a.bin")).expect("a drops")[0].as_bytes();
        let drop_b = *rev.file_drops(5_000, Path::new("b.bin")).expect("b drops")[0].as_bytes();
        let vault_arc = Arc::new(vault);
        let source = VaultSlabSource::new(Arc::clone(&vault_arc), &vault_dir);
        assert_eq!(source.opened_slab_count(), 0);
        let read_a = source
            .plaintext_for(&drop_a)
            .expect("found")
            .expect("decode");
        assert_eq!(read_a, data_a);
        assert_eq!(
            source.opened_slab_count(),
            1,
            "O(1) lookup must open only the target drop's slab"
        );
        drop(source);

        // Keep ONLY snapshot 0 (tree A); all 5,000 snapshots of tree B
        // are pruned without reading any slab bytes.
        let mut vault = Arc::try_unwrap(vault_arc).ok().expect("unique");
        let plan = rev.prune_plan(&vault, &[did(0)]);
        assert!(!plan.dead_drops.is_empty());
        assert!(plan.dead_drops.contains(&drop_b));
        assert!(!plan.dead_drops.contains(&drop_a));
        assert_eq!(plan.dead_slabs.len(), 1);

        vault.apply_prune(&plan.dead_drops, &plan.dead_slabs);
        assert!(!vault.contains(&drop_b), "pruned drop must not be present");
        assert!(
            !vault.filter_contains(&drop_b),
            "pruned drop must be deleted from cuckoo filter too"
        );
        assert!(vault.contains(&drop_a), "retained drop must survive prune");
        assert_eq!(vault.slab_count(), 1);
    }

    #[test]
    fn adopt_chain_flattens_layer_and_reads_all_files_through_vault() {
        let work = workdir("chain");
        let tree = work.join("tree");
        std::fs::create_dir_all(&tree).expect("tree");
        let base_data: Vec<u8> = (0..90_000usize).map(|i| ((i * 11) % 251) as u8).collect();
        let layer_data: Vec<u8> = (0..90_000usize).map(|i| ((i * 17) % 251) as u8).collect();
        std::fs::write(tree.join("kept.bin"), &base_data).expect("kept");

        let img_dir = work.join("imgs");
        std::fs::create_dir_all(&img_dir).expect("imgs");
        let base_art = limnifs_write::write_directory(&tree).expect("base");
        let base_man = img_dir.join("base.lim");
        std::fs::write(&base_man, &base_art.bytes).expect("write base");
        for s in &base_art.slabs {
            let name = s.locator.rsplit(['/', ':']).next().expect("name");
            std::fs::write(img_dir.join(name), &s.bytes).expect("slab");
        }

        std::fs::write(tree.join("new.bin"), &layer_data).expect("new");
        let mut cfg = limnifs_write::WriteConfig::default_v0_1();
        cfg.carry_forward = true;
        let layer_art = limnifs_write::write_layer(&base_man, &tree, &cfg).expect("layer");
        let layer_man = img_dir.join("layer.lim");
        std::fs::write(&layer_man, &layer_art.bytes).expect("write layer");
        for s in &layer_art.slabs {
            let name = s.locator.rsplit(['/', ':']).next().expect("name");
            std::fs::write(img_dir.join(name), &s.bytes).expect("slab");
        }

        // Adopt [layer, base] in place — NO slab files copied/moved.
        let mut vault = VaultIndex::new();
        let adopted = adopt_chain(&[&layer_man, &base_man], &mut vault).expect("adopt chain");
        assert!(adopted.registered_slabs >= 2);

        // Read BOTH the carried base file AND the new layer file
        // through the single flat VaultSlabSource (no delta chain!).
        let mut c = ManifestCursor::new(&adopted.thin_manifest);
        parse_manifest_header(&mut c).expect("h");
        parse_feature_flags_section(&mut c).expect("f");
        let mr = parse_metadata_reference(&mut c).expect("mr");
        let blob = crate::parse_metadata_blob(&mut ManifestCursor::new(
            mr.inline_metadata.as_deref().expect("inline"),
        ))
        .expect("blob");
        let root = blob.root_inode_number().expect("root");
        let paths = crate::query::path_map(&blob, root).expect("paths");
        let source = VaultSlabSource::new(Arc::new(vault), &img_dir);

        for (name, expected) in [("kept.bin", &base_data), ("new.bin", &layer_data)] {
            let ino = paths.get(Path::new(name)).expect("path").inode_number;
            let inode = blob.inode_by_number(ino).expect("inode");
            let read_back =
                crate::live_tree::file_plaintext(inode, Some(&source)).expect("read back");
            assert_eq!(&read_back, expected, "mismatch at {name}");
        }
    }

    #[test]
    fn vault_source_store_drops_take_the_direct_paths() {
        let work = workdir("storefast");
        let tree = work.join("tree");
        std::fs::create_dir_all(&tree).expect("tree");
        // Deterministic pseudo-random bytes: incompressible, so the writer
        // stores them verbatim (CODEC_STORE).
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let data: Vec<u8> = (0..90_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 32) as u8
            })
            .collect();
        std::fs::write(tree.join("rand.bin"), &data).expect("rand");

        let img_dir = work.join("imgs");
        std::fs::create_dir_all(&img_dir).expect("imgs");
        let art = limnifs_write::write_directory(&tree).expect("write");
        let man = img_dir.join("base.lim");
        std::fs::write(&man, &art.bytes).expect("man");
        for s in &art.slabs {
            let name = s.locator.rsplit(['/', ':']).next().expect("name");
            std::fs::write(img_dir.join(name), &s.bytes).expect("slab");
        }
        let mut vault = VaultIndex::new();
        let adopted = adopt_chain(&[&man], &mut vault).expect("adopt");
        let mut c = ManifestCursor::new(&adopted.thin_manifest);
        parse_manifest_header(&mut c).expect("h");
        parse_feature_flags_section(&mut c).expect("f");
        let mr = parse_metadata_reference(&mut c).expect("mr");
        let blob = crate::parse_metadata_blob(&mut ManifestCursor::new(
            mr.inline_metadata.as_deref().expect("inline"),
        ))
        .expect("blob");
        let root = blob.root_inode_number().expect("root");
        let paths = crate::query::path_map(&blob, root).expect("paths");
        let ino = paths.get(Path::new("rand.bin")).expect("path").inode_number;
        let inode = blob.inode_by_number(ino).expect("inode");
        let source = VaultSlabSource::new(Arc::new(vault), &img_dir);

        // Whole-file read through the vault's slice path.
        let full = crate::live_tree::file_plaintext(inode, Some(&source)).expect("read back");
        assert_eq!(full, data, "vault slice path must return the STORE bytes");

        let crate::inode::ContentHandle::SliceMap(slices) = &inode.content_handle else {
            panic!("expected slice map");
        };
        let first = &slices[0];
        let len = first.drop_byte_len as usize;
        // The overridden slice_plaintext returns the bytes.
        let got = source
            .slice_plaintext(first.drop_id.as_bytes(), 0, len)
            .expect("present")
            .expect("ok");
        assert_eq!(got.as_slice(), &data[..len]);
        // decode_slice_to_file writes the STORE drop straight into a file.
        let tmp = work.join("direct.bin");
        let file = std::fs::File::create(&tmp).expect("create");
        let handled = source
            .decode_slice_to_file(first.drop_id.as_bytes(), 0, len, &file)
            .expect("STORE drop takes the direct write")
            .expect("write ok");
        assert!(handled, "vault delegates the STORE direct-write fast path");
        drop(file);
        assert_eq!(
            std::fs::read(&tmp).expect("read"),
            &data[..len],
            "the direct write must reproduce the drop plaintext"
        );
    }

    fn record(name: &str) -> VaultSlabRecord {
        VaultSlabRecord {
            locators: vec![format!("file:{name}")],
            storage_class: None,
        }
    }

    #[test]
    fn v1_checkpoint_still_loads_with_generation_zero() {
        let mut idx = VaultIndex::with_id([0x5A; 32]);
        let drops: Vec<[u8; 32]> = (0..8u64).map(did).collect();
        idx.register_slab(sid(0), record("slab-0.bin"), &drops);
        idx.set_generation(7);
        let v2 = idx.serialize();
        // Re-encode the same checkpoint as v1 (no generation field).
        let mut v1 = Vec::new();
        v1.extend_from_slice(&v2[..4]);
        v1.push(1);
        v1.extend_from_slice(&v2[5..37]); // vault_id
        v1.extend_from_slice(&v2[45..v2.len() - 32]); // everything after generation
        let checksum = blake3::hash(&v1);
        v1.extend_from_slice(checksum.as_bytes());
        let loaded = VaultIndex::deserialize(&v1).expect("v1 loads");
        assert_eq!(loaded.vault_id(), [0x5A; 32]);
        assert_eq!(loaded.generation(), 0);
        assert_eq!(loaded.slab_count(), 1);
        assert_eq!(loaded.drop_count(), 8);
        assert_eq!(loaded.slab_of(&drops[0]), Some(sid(0)));
        // v2 round-trips the generation.
        let v2_loaded = VaultIndex::deserialize(&v2).expect("v2 loads");
        assert_eq!(v2_loaded.generation(), 7);
    }

    #[test]
    fn checkpoint_rejects_locator_count_without_room_before_allocating() {
        // v1 checkpoint header with one slab whose locator_count is
        // u32::MAX and no locator bytes: must fail Corrupt, never
        // allocate the locator vector.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"LVLT");
        bytes.push(1); // version 1
        bytes.extend_from_slice(&[0u8; 32]); // vault_id
        bytes.extend_from_slice(&1u32.to_le_bytes()); // slab_count
        bytes.extend_from_slice(&sid(0).to_bytes()); // slab_id
        bytes.push(0); // class
        bytes.extend_from_slice(&u32::MAX.to_le_bytes()); // locator_count
        match VaultIndex::deserialize(&bytes) {
            Err(CoreError::Corrupt { .. }) => {}
            Err(other) => panic!("expected Corrupt, got {other:?}"),
            Ok(_) => panic!("expected Corrupt, got Ok"),
        }
    }

    #[test]
    fn wal_frames_reject_huge_counts_without_room_before_allocating() {
        let mut payload = vec![WAL_REGISTER_SLAB];
        payload.extend_from_slice(&sid(0).to_bytes());
        payload.push(0);
        payload.extend_from_slice(&u32::MAX.to_le_bytes()); // locator_count
        let mut idx = VaultIndex::new();
        match apply_frame(&mut idx, &payload) {
            Err(CoreError::Corrupt { .. }) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }

        let mut payload = vec![WAL_PRUNE];
        payload.extend_from_slice(&u32::MAX.to_le_bytes()); // dead_drop_count
        match apply_frame(&mut idx, &payload) {
            Err(CoreError::Corrupt { .. }) => {}
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn merge_is_idempotent_and_keeps_first_drop_mapping() {
        let mut a = VaultIndex::with_id([0x11; 32]);
        let mut b = VaultIndex::with_id([0x11; 32]);
        let da: Vec<[u8; 32]> = (0..6u64).map(did).collect();
        let db: Vec<[u8; 32]> = (3..9u64).map(did).collect();
        a.register_slab(sid(0), record("a.bin"), &da);
        b.register_slab(sid(1), record("b.bin"), &db);
        b.set_generation(3);

        let report = a.merge(&b).expect("merge");
        assert_eq!(report.new_slabs, 1);
        assert_eq!(report.new_drops, 3, "drops 6..9 are new");
        assert_eq!(report.duplicate_drops, 3, "shared drops 3..6");
        assert_eq!(a.generation(), 3);
        assert_eq!(
            a.slab_of(&da[4]),
            Some(sid(0)),
            "shared drop keeps its first slab mapping"
        );

        let again = a.merge(&b).expect("idempotent merge");
        assert_eq!(again.new_slabs, 0);
        assert_eq!(again.new_drops, 0);
        assert_eq!(again.duplicate_slabs, 1);
        assert_eq!(again.duplicate_drops, 6);

        let other = VaultIndex::with_id([0x22; 32]);
        assert!(a.merge(&other).is_err(), "vault_id mismatch rejected");
    }

    #[test]
    fn refresh_sees_another_writers_committed_entry() {
        let dir = workdir("refresh");
        let a_drops: Vec<[u8; 32]> = (0..10u64).map(did).collect();
        let b_drops: Vec<[u8; 32]> = (5..15u64).map(did).collect();
        let mut a = VaultStore::open(&dir).expect("open a");
        let mut b = VaultStore::open(&dir).expect("open b");
        let regs_a = vec![SnapshotSlabRegistration {
            slab_id: sid(0),
            record: record("a.bin"),
            drop_ids: a_drops.clone(),
        }];
        let attempt = a
            .commit_snapshot_entry(0, [0xAA; 32], &regs_a)
            .expect("commit a");
        match attempt {
            SnapshotCommitAttempt::Committed(c) => assert_eq!(c.generation, 1),
            SnapshotCommitAttempt::StaleBase { .. } => panic!("unexpected stale base"),
        }
        assert_eq!(b.index.drop_count(), 0, "b has not refreshed yet");

        let report = b.refresh().expect("refresh b");
        assert_eq!(report.new_slabs, 1);
        assert_eq!(report.new_drops, 10);
        assert_eq!(b.index.generation(), 1);
        assert_eq!(b.index.slab_of(&a_drops[0]), Some(sid(0)));
        assert_eq!(
            b.refresh().expect("second refresh"),
            IndexMergeReport::default(),
            "unchanged disk is a no-op"
        );

        // b commits on the refreshed generation with overlapping drops.
        let regs_b = vec![SnapshotSlabRegistration {
            slab_id: sid(1),
            record: record("b.bin"),
            drop_ids: b_drops,
        }];
        let attempt = b
            .commit_snapshot_entry(1, [0xBB; 32], &regs_b)
            .expect("commit b");
        match attempt {
            SnapshotCommitAttempt::Committed(c) => {
                assert_eq!(c.generation, 2);
                assert_eq!(c.new_slabs, 1);
                assert_eq!(c.new_drops, 5);
                assert_eq!(c.duplicate_drops, 5);
            }
            SnapshotCommitAttempt::StaleBase { .. } => panic!("unexpected stale base"),
        }
    }

    #[test]
    fn stale_base_detected_and_retry_merges_both_writers() {
        let dir = workdir("cas");
        let a_drops: Vec<[u8; 32]> = (0..6u64).map(did).collect();
        let b_drops: Vec<[u8; 32]> = (3..9u64).map(did).collect();
        let mut a = VaultStore::open(&dir).expect("open a");
        let mut b = VaultStore::open(&dir).expect("open b");
        let regs_a = vec![SnapshotSlabRegistration {
            slab_id: sid(0),
            record: record("a.bin"),
            drop_ids: a_drops.clone(),
        }];
        let regs_b = vec![SnapshotSlabRegistration {
            slab_id: sid(1),
            record: record("b.bin"),
            drop_ids: b_drops.clone(),
        }];
        assert!(matches!(
            a.commit_snapshot_entry(0, [1; 32], &regs_a).expect("a"),
            SnapshotCommitAttempt::Committed(_)
        ));
        // b still thinks generation 0 → CAS conflict, no mutation.
        match b.commit_snapshot_entry(0, [2; 32], &regs_b).expect("b") {
            SnapshotCommitAttempt::StaleBase { actual_generation } => {
                assert_eq!(actual_generation, 1);
            }
            SnapshotCommitAttempt::Committed(_) => panic!("expected stale base"),
        }
        assert_eq!(
            b.index.drop_count(),
            6,
            "refresh merged a's entry; b's own registrations were not applied"
        );
        assert_eq!(b.index.generation(), 1);
        assert!(
            b.index.slab_of(&b_drops[5]).is_none(),
            "stale attempt must not apply b's new drops"
        );

        // Retry path: refresh + commit against the new generation.
        let mut root_calls = 0usize;
        let commit = b
            .commit_snapshot_with_retry(&regs_b, &mut |vref| {
                root_calls += 1;
                assert_eq!(vref.vault_id, a.index.vault_id());
                Ok([0xCD; 32])
            })
            .expect("retry commit");
        assert_eq!(root_calls, 1);
        assert_eq!(commit.generation, 2);
        assert_eq!(commit.new_drops, 3);
        assert_eq!(commit.duplicate_drops, 3);
        assert_eq!(b.index.slab_count(), 2);
        assert_eq!(b.index.drop_count(), 9, "union 0..9");
        assert_eq!(b.index.slab_of(&a_drops[5]), Some(sid(0)));

        // Reopen replays the oplog: both entries + generation persist.
        drop(a);
        drop(b);
        let reopened = VaultStore::open(&dir).expect("reopen");
        assert_eq!(reopened.index.generation(), 2);
        assert_eq!(reopened.index.drop_count(), 9);
        assert_eq!(reopened.index.slab_count(), 2);
    }

    #[test]
    fn duplicate_register_is_idempotent_no_wal_growth() {
        let dir = workdir("dup");
        let drops: Vec<[u8; 32]> = (0..4u64).map(did).collect();
        let mut store = VaultStore::open(&dir).expect("open");
        assert_eq!(
            store
                .register_slab(sid(0), record("a.bin"), &drops)
                .expect("first"),
            4
        );
        let wal_len_first = std::fs::metadata(dir.join(VAULT_WAL_FILE))
            .expect("wal")
            .len();
        assert_eq!(
            store
                .register_slab(sid(0), record("a.bin"), &drops)
                .expect("dup"),
            0,
            "duplicate registration reports zero fresh drops"
        );
        assert_eq!(
            std::fs::metadata(dir.join(VAULT_WAL_FILE))
                .expect("wal")
                .len(),
            wal_len_first,
            "duplicate registration appends no WAL frame"
        );
        assert_eq!(store.index.drop_count(), 4);
        assert_eq!(store.index.generation(), 1);
    }

    #[test]
    fn checkpoint_preserves_generation_and_snapshot_entries() {
        let dir = workdir("ckpt");
        let drops: Vec<[u8; 32]> = (0..5u64).map(did).collect();
        let mut store = VaultStore::open(&dir).expect("open");
        let regs = vec![SnapshotSlabRegistration {
            slab_id: sid(0),
            record: record("a.bin"),
            drop_ids: drops.clone(),
        }];
        let commit = store
            .commit_snapshot_entry(0, [0x77; 32], &regs)
            .expect("commit");
        assert!(matches!(commit, SnapshotCommitAttempt::Committed(_)));
        store.checkpoint().expect("checkpoint");
        drop(store);
        let reopened = VaultStore::open(&dir).expect("reopen");
        assert_eq!(reopened.index.generation(), 1);
        assert_eq!(reopened.index.drop_count(), 5);
        assert_eq!(reopened.index.slab_of(&drops[2]), Some(sid(0)));
    }
}
