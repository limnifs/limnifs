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
//!   zero slabs until a drop is read.
//! - **`VaultReverseIndex` / `PrunePlan`** — refcount walks over
//!   snapshot manifests ONLY (no slab bytes touched), emitting dead
//!   drops/slabs; committing a prune deletes dead drops from BOTH
//!   the exact map and the cuckoo filter.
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
        if crate::dictionary_section::parse_dictionary_section(&mut probe).is_ok() {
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
        }
    }

    /// The vault identity.
    #[must_use]
    pub const fn vault_id(&self) -> [u8; 32] {
        self.vault_id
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
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"limnifs/vault-index/v1");
        hasher.update(&self.vault_id);
        hasher.update(&(self.slabs.len() as u64).to_le_bytes());
        for (slab_id, record) in &self.slabs {
            hasher.update(&slab_id.to_bytes());
            hasher.update(&(record.locators.len() as u32).to_le_bytes());
            for locator in &record.locators {
                hasher.update(&(locator.len() as u32).to_le_bytes());
                hasher.update(locator.as_bytes());
            }
            hasher.update(&[record.storage_class.unwrap_or(0)]);
        }
        let mut drops: Vec<(&[u8; 32], &SlabId)> = self.drops.iter().collect();
        drops.sort_unstable();
        hasher.update(&(drops.len() as u64).to_le_bytes());
        for (drop_id, slab_id) in drops {
            hasher.update(drop_id);
            hasher.update(&slab_id.to_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    /// Register a slab and its drops. Idempotent per slab id.
    /// Returns how many drops were newly registered.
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
            if self.drops.insert(*drop_id, slab_id).is_none() {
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
        out.push(1);
        out.extend_from_slice(&self.vault_id);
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
        if bytes[4] != 1 {
            return Err(CoreError::UnsupportedFeature {
                feature: format!("vault index format version {}", bytes[4]),
            });
        }
        let mut vault_id = [0u8; 32];
        vault_id.copy_from_slice(&bytes[5..37]);
        let slab_count = read_u32(bytes, 37)? as usize;
        let mut pos = 41usize;
        let mut slabs = BTreeMap::new();
        for _ in 0..slab_count {
            let slab_id = read_slab_id(bytes, &mut pos)?;
            let class = read_u8(bytes, &mut pos)?;
            let locator_count = read_u32_adv(bytes, &mut pos)? as usize;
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

/// Crash-safe vault persistence: atomic checkpoint (`vault.idx`) +
/// checksummed append-only WAL (`vault.wal`).
pub struct VaultStore {
    dir: PathBuf,
    pub index: VaultIndex,
    wal: Mutex<std::fs::File>,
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
        let mut index = if index_path.exists() {
            let bytes = std::fs::read(&index_path).map_err(wal_io)?;
            VaultIndex::deserialize(&bytes)?
        } else {
            VaultIndex::new()
        };
        let mut wal = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(dir.join(VAULT_WAL_FILE))
            .map_err(wal_io)?;
        replay_wal(&mut index, &mut wal)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            index,
            wal: Mutex::new(wal),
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
        Ok(self.index.register_slab(slab_id, record, drop_ids))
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
        Ok(())
    }

    /// Atomically checkpoint `vault.idx` (temp file → sync → rename)
    /// and truncate the WAL.
    ///
    /// # Errors
    ///
    /// Propagates filesystem write / rename errors.
    pub fn checkpoint(&mut self) -> std::io::Result<()> {
        let bytes = self.index.serialize();
        let tmp = self.dir.join(format!("{VAULT_INDEX_FILE}.tmp"));
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, self.dir.join(VAULT_INDEX_FILE))?;
        let mut wal = self.wal.lock().expect("wal lock");
        wal.set_len(0)?;
        wal.seek(SeekFrom::Start(0))?;
        wal.sync_all()?;
        Ok(())
    }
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

fn replay_wal(index: &mut VaultIndex, wal: &mut std::fs::File) -> Result<(), CoreError> {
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
    if pos < bytes.len() {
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
            let mut locators = Vec::with_capacity(locator_count);
            for _ in 0..locator_count {
                let len = read_u32_adv(payload, &mut pos)? as usize;
                let uri = read_slice(payload, &mut pos, len)?;
                locators.push(String::from_utf8_lossy(uri).into_owned());
            }
            let drop_count = read_u32_adv(payload, &mut pos)? as usize;
            let mut drop_ids = Vec::with_capacity(drop_count);
            for _ in 0..drop_count {
                drop_ids.push(read_32(payload, &mut pos)?);
            }
            let record = VaultSlabRecord {
                locators,
                storage_class: if class == 0 { None } else { Some(class) },
            };
            index.register_slab(slab_id, record, &drop_ids);
            Ok(())
        }
        WAL_PRUNE => {
            let dead_drop_count = read_u32_adv(payload, &mut pos)? as usize;
            let mut dead_drops = Vec::with_capacity(dead_drop_count);
            for _ in 0..dead_drop_count {
                dead_drops.push(read_32(payload, &mut pos)?);
            }
            let dead_slab_count = read_u32_adv(payload, &mut pos)? as usize;
            let mut dead_slabs = Vec::with_capacity(dead_slab_count);
            for _ in 0..dead_slab_count {
                dead_slabs.push(read_slab_id(payload, &mut pos)?);
            }
            index.apply_prune(&dead_drops, &dead_slabs);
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
pub struct VaultSlabSource {
    index: Arc<VaultIndex>,
    dir: PathBuf,
    slabs: Mutex<HashMap<SlabId, Arc<OnceLock<Option<Arc<SlabStore>>>>>>,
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
        }
    }

    /// How many distinct slabs have actually been opened/mmapped so
    /// far (diagnostic / test probe for O(1) lazy loading).
    #[must_use]
    pub fn opened_slab_count(&self) -> usize {
        self.slabs.lock().expect("slab map lock").len()
    }

    fn slab_store(&self, slab_id: &SlabId) -> Option<Arc<SlabStore>> {
        let cell = {
            let mut map = self.slabs.lock().expect("slab map lock");
            map.entry(*slab_id)
                .or_insert_with(|| Arc::new(OnceLock::new()))
                .clone()
        };
        cell.get_or_init(|| {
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
            SlabStore::load_mmap(&anchor, &single).ok().map(Arc::new)
        })
        .clone()
    }
}

impl SlabSource for VaultSlabSource {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        let slab_id = self.index.slab_of(drop_id)?;
        let store = self.slab_store(&slab_id)?;
        store.plaintext_for(drop_id)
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

    /// Number of indexed snapshots.
    #[must_use]
    pub fn snapshot_count(&self) -> usize {
        self.snapshot_ids.len()
    }

    /// Refcount prune plan over the `keep` snapshot set: drops and
    /// slabs unreferenced by any kept snapshot. Touches zero slab
    /// bytes.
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
        if crate::dictionary_section::parse_dictionary_section(&mut probe).is_ok() {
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
}
