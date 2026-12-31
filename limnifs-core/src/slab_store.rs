//! Slab store — owns all slab bytes for an image and provides O(1)
//! `DropId` → plaintext lookup across slabs.
//!
//! Supports two storage modes:
//! - [`SlabSource::Memory`] — slab bytes loaded into a `Vec<u8>`.
//!   Used by [`SlabStore::load`] (eager read) and [`SlabStore::from_bytes`].
//! - [`SlabSource::Mapped`] — slab bytes memory-mapped via `memmap2`.
//!   Used by [`SlabStore::load_mmap`]. The kernel handles paging; only
//!   accessed pages enter RAM. Ideal for large images and random-access
//!   workloads.
//!
//! Streaming: [`SlabStore::stream_drop`] writes a drop's decompressed
//! plaintext directly to a [`std::io::Write`] impl, avoiding the
//! intermediate `Vec<u8>` allocation. For extracting a 1 GiB image,
//! this keeps peak RSS at `max_single_drop_size` instead of
//! `total_image_plaintext`.

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::OnceLock;

use crate::error::CoreError;
use crate::slab_reader::{parse_slab, SlabView};

/// Storage mode for a single slab's bytes. `Mapped` (mmap) is only
/// available on filesystem-capable targets; wasm builds use `Memory`.
#[derive(Debug)]
pub enum SlabSource {
    /// Slab bytes held in an owned `Vec<u8>`.
    Memory(Vec<u8>),
    /// Slab bytes memory-mapped from a file. The kernel pages pages
    /// on demand; unaccessed regions consume no RSS.
    #[cfg(not(target_arch = "wasm32"))]
    Mapped(memmap2::Mmap),
}

impl SlabSource {
    /// Read-only access to the slab bytes, regardless of storage mode.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Memory(v) => v.as_slice(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Mapped(m) => m.as_ref(),
        }
    }
}

/// Owned parse of one slab's record table. The slab BYTES stay in
/// `SlabSource` (owned or mmap'd); this holds only the derived
/// structure so per-read work is a lookup, not a re-parse.
#[derive(Debug)]
struct ParsedSlab {
    slab_id: limnifs_format::SlabId,
    records: Vec<crate::drop_record::DropRecord>,
    solid_window_start: usize,
}

/// Cap on cached warm-start prefix views (bytes). A prefix view is a
/// whole source drop's canonical view (tens of MiB for a solid group),
/// so the cache is a small working set; crossing the cap clears it.
const PREFIX_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;

/// Maximum depth of a warm-start prefix chain (v3 entry → source drop
/// → its own v3 entry → ...). Rejects cyclic or pathological chains:
/// going deeper fails the lookup closed like a missing dictionary.
const MAX_PREFIX_CHAIN: usize = 64;

thread_local! {
    static PREFIX_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII depth guard for warm-start prefix resolution.
pub(crate) struct PrefixDepthGuard;

impl PrefixDepthGuard {
    pub(crate) fn enter() -> Option<Self> {
        PREFIX_DEPTH.with(|d| {
            let cur = d.get();
            if cur >= MAX_PREFIX_CHAIN {
                None
            } else {
                d.set(cur + 1);
                Some(Self)
            }
        })
    }
}

impl Drop for PrefixDepthGuard {
    fn drop(&mut self) {
        PREFIX_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

#[derive(Debug, Default)]
struct PrefixCache {
    entries: HashMap<u8, std::sync::Arc<Vec<u8>>>,
    bytes: usize,
}

/// Resolves a version-3 warm-start prefix entry to its source drop's
/// plaintext. Attached to sandboxed single-slab stores (the vault's
/// per-slab stores) whose source drop may live in a different slab.
#[derive(Clone)]
pub struct PrefixResolver(
    pub std::sync::Arc<dyn Fn(u8) -> Option<Result<Vec<u8>, CoreError>> + Send + Sync>,
);

impl std::fmt::Debug for PrefixResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrefixResolver")
    }
}

// The resolver closure only reads cloned state (slab metadata, key
// material) and returns owned bytes, so a panic elsewhere leaves it
// usable — keep the reader auto traits the semver pin test checks.
impl std::panic::UnwindSafe for PrefixResolver {}
impl std::panic::RefUnwindSafe for PrefixResolver {}

/// Resolves a base tensor drop referenced by an `ml-tensor-delta`
/// drop (codec `0x39`, #656) to its plaintext. Attached to single-slab
/// stores whose base drop may live in another slab or image (the
/// vault's per-slab stores, the layer read chain).
#[derive(Clone)]
pub struct BaseResolver(
    pub std::sync::Arc<dyn Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> + Send + Sync>,
);

impl std::fmt::Debug for BaseResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BaseResolver")
    }
}

impl std::panic::UnwindSafe for BaseResolver {}
impl std::panic::RefUnwindSafe for BaseResolver {}

/// Maximum depth of a base-drop chain (delta → base delta → ...): a
/// chain of snapshots deltas can be several hops deep. Going deeper
/// fails the lookup closed like a missing base.
const MAX_BASE_CHAIN: usize = 64;

thread_local! {
    static BASE_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// RAII depth guard for base-drop resolution.
pub(crate) struct BaseDepthGuard;

impl BaseDepthGuard {
    pub(crate) fn enter() -> Option<Self> {
        BASE_DEPTH.with(|d| {
            let cur = d.get();
            if cur >= MAX_BASE_CHAIN {
                None
            } else {
                d.set(cur + 1);
                Some(Self)
            }
        })
    }
}

impl Drop for BaseDepthGuard {
    fn drop(&mut self) {
        BASE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// All slabs for one image, with a `DropId → slab_ordinal` index for
/// O(1) lookup. Slab ordinals match the order of the manifest's
/// `slab_index` entries.
#[derive(Debug, Default)]
pub struct SlabStore {
    /// One slab source per ordinal. Index = ordinal.
    slabs: Vec<SlabSource>,
    /// Parsed record tables, one per ordinal, built at construction.
    /// Reads never re-walk a slab's records:
    /// every lookup is an O(1) index hit plus a bounds-checked slice.
    parsed: Vec<ParsedSlab>,
    /// `DropId` → (slab ordinal, record index). Built once at load.
    drop_index: HashMap<[u8; 32], (usize, usize)>,
    /// `dict_id` → raw dictionary bytes. Populated by
    /// [`SlabStore::set_dictionaries`] when the caller has parsed
    /// the manifest's `dictionary_section`. Drops whose
    /// `DropRecord::dict_id != NO_DICT` consult this map at
    /// decompression time.
    dictionaries: HashMap<u8, Vec<u8>>,
    /// Version-3 warm-start prefix sources (`dict_id` → entry, #557):
    /// the consumer drop's codec and the source drop whose plaintext's
    /// canonical prefix view is its LZMA preset dictionary. Resolved
    /// lazily on the first `dict_id` lookup.
    prefix_sources: HashMap<u8, crate::dictionary_section::PrefixSource>,
    /// Resolved warm-start prefix views, keyed by `dict_id`.
    prefix_cache: std::sync::Mutex<PrefixCache>,
    /// External prefix-source resolver (per-slab vault stores).
    prefix_resolver: Option<PrefixResolver>,
    /// Slab-hints entries (spec §5.11), when the caller parsed them
    /// from the manifest. Backs `storage_class()`; advisory only.
    hints: Option<crate::slab_hints::SlabHints>,
    /// Vault key for decrypting sealed drops (#369). `None` means
    /// plaintext-only; sealed drops then fail closed.
    vault_key: Option<crate::vault_crypto::VaultKey>,
    /// Per-drop keys for drops sealed with per-drop key envelopes
    /// (#498). Looked up by drop id when `vault_key` is absent.
    drop_keyring: Option<crate::vault_crypto::DropKeyring>,
    /// Cross-store base-drop resolver for `ml-tensor-delta` drops
    /// (#656). `OnceLock` so a chain of stores can share one
    /// `Arc<Vec<SlabStore>>` and install the resolver after the
    /// vector exists (see [`attach_chain_base_resolvers`]).
    base_resolver: OnceLock<BaseResolver>,
}

/// Parse one slab and derive its owned index entries: the record
/// table plus `DropId → (ordinal, record index)` pairs.
fn index_slab(
    bytes: &[u8],
    ordinal: usize,
) -> Result<(ParsedSlab, Vec<([u8; 32], (usize, usize))>), CoreError> {
    let view: SlabView<'_> = parse_slab(bytes)?;
    let mut entries = Vec::with_capacity(view.drop_records().len());
    for (ridx, record) in view.drop_records().iter().enumerate() {
        entries.push((*record.drop_id.as_bytes(), (ordinal, ridx)));
    }
    Ok((
        ParsedSlab {
            slab_id: view.header().slab_id,
            records: view.drop_records().to_vec(),
            solid_window_start: view.solid_window_offset(),
        },
        entries,
    ))
}

/// Decode a drop's raw window bytes through its representation.
/// Shared by every SlabStore read path (full, ranged, streaming) —
/// one place for the seekable / dictionary / plain trichotomy.
fn decode_drop(
    record: &crate::drop_record::DropRecord,
    raw: &[u8],
    dict_lookup: &dyn Fn(u8) -> Option<Vec<u8>>,
    base_lookup: &dyn Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>>,
    vault_key: Option<&crate::vault_crypto::VaultKey>,
    drop_keyring: Option<&crate::vault_crypto::DropKeyring>,
    slab_id: &limnifs_format::SlabId,
) -> Result<Vec<u8>, CoreError> {
    // Sealed drop (#369): open the AEAD layer first, then decode the
    // compressed payload inside it. Errors name the offending slab so
    // verify reports the tampered slab id. #498: a per-drop keyring
    // supplies each drop's own key; an erased drop simply has no entry
    // and fails closed here.
    let opened_storage: Vec<u8>;
    let raw: &[u8] = if record.representation.aead != 0x00 {
        let key = vault_key
            .or_else(|| drop_keyring.and_then(|ring| ring.key_for(record.drop_id.as_bytes())));
        let Some(key) = key else {
            let detail = if drop_keyring.is_some() {
                format!(
                    "sealed drop {} has no per-drop key envelope (erased, or this identity holds none)",
                    record.drop_id.to_text()
                )
            } else {
                format!(
                    "sealed drop {} (AEAD 0x{:02X}) requires a vault key",
                    record.drop_id.to_text(),
                    record.representation.aead
                )
            };
            return Err(if drop_keyring.is_some() {
                CoreError::Corrupt {
                    reason: format!("slab {slab_id:?}: {detail}"),
                }
            } else {
                CoreError::UnsupportedFeature {
                    feature: format!("slab {slab_id:?}: {detail}"),
                }
            });
        };
        match crate::vault_crypto::open_drop(
            key,
            record.representation.aead,
            record.drop_id.as_bytes(),
            raw,
        ) {
            Ok(plain) => {
                opened_storage = plain;
                &opened_storage[..]
            }
            Err(e) => {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "slab {slab_id:?}: sealed drop {} failed to open: {e}",
                        record.drop_id.to_text()
                    ),
                });
            }
        }
    } else {
        raw
    };
    if record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0 {
        if record.dict_id != crate::drop_record::NO_DICT {
            return Err(CoreError::UnsupportedFeature {
                feature: "seekable drop with trained dictionary (not combinable)".into(),
            });
        }
        return crate::seekable::decode_seekable(
            record.representation.codec,
            raw,
            record.plaintext_len,
        );
    }
    if record.solid_window_index != 0 {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "solid_window_index {} (only single-window slabs supported in v0.1)",
                record.solid_window_index
            ),
        });
    }
    if record.dict_id == crate::drop_record::NO_DICT {
        crate::codec::decompress_with_base(
            record.representation.codec,
            raw,
            record.plaintext_len,
            base_lookup,
        )
    } else {
        let Some(dict_bytes) = dict_lookup(record.dict_id) else {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "drop references dict_id 0x{:02X} but no dictionary_section provided or resolvable prefix source",
                    record.dict_id
                ),
            });
        };
        crate::codec::decompress_with_resolved_dictionary(
            record.representation.codec,
            raw,
            record.plaintext_len,
            &dict_bytes,
        )
    }
}

impl SlabStore {
    /// Load every slab into memory (eager read). After this call,
    /// every drop referenced by the metadata blob is locatable via
    /// [`SlabStore::plaintext_for`].
    ///
    /// For large images, prefer [`SlabStore::load_mmap`] which avoids
    /// materialising all slab bytes in RSS.
    ///
    /// # Errors
    /// - [`CoreError::Corrupt`] if the slab index is empty, if any
    ///   slab file cannot be read, or if any slab fails to parse.
    pub fn load(
        manifest_path: &Path,
        slab_index: &crate::slab_index::SlabIndex,
    ) -> Result<Self, CoreError> {
        if slab_index.is_empty() {
            return Ok(Self::default());
        }

        let parent = manifest_path.parent().unwrap_or_else(|| Path::new("."));
        let mut slabs = Vec::with_capacity(slab_index.len());
        let mut drop_index: HashMap<[u8; 32], (usize, usize)> = HashMap::new();
        let mut parsed: Vec<ParsedSlab> = Vec::with_capacity(slab_index.len());

        for (ordinal, entry) in slab_index.entries.iter().enumerate() {
            let locator = entry
                .locators
                .first()
                .ok_or_else(|| CoreError::Corrupt {
                    reason: format!(
                        "slab_index entry {ordinal}: slab_id (ordinal {}) declares zero locators (unreachable)",
                        entry.slab_id.ordinal
                    ),
                })?;
            let slab_name = crate::locator::local_sidecar_name(&locator.uri).map_err(|e| {
                CoreError::Corrupt {
                    reason: format!("slab_index entry {ordinal}: {e}"),
                }
            })?;
            let slab_path = parent.join(slab_name);
            let bytes = std::fs::read(&slab_path).map_err(|e| CoreError::Corrupt {
                reason: format!(
                    "slab_index entry {ordinal}: cannot read slab file {}: {e}",
                    slab_path.display()
                ),
            })?;

            let (slab_parsed, entries) = index_slab(&bytes, ordinal)?;
            parsed.push(slab_parsed);
            drop_index.extend(entries);
            slabs.push(SlabSource::Memory(bytes));
        }

        Ok(Self {
            slabs,
            parsed,
            drop_index,
            dictionaries: HashMap::new(),
            prefix_sources: HashMap::new(),
            prefix_cache: std::sync::Mutex::new(PrefixCache::default()),
            prefix_resolver: None,
            hints: None,
            vault_key: None,
            drop_keyring: None,
            base_resolver: OnceLock::new(),
        })
    }

    /// Memory-map every slab file. The kernel pages data on demand;
    /// unaccessed slab regions consume no RSS. Ideal for large images
    /// and random-access workloads (locate, `read_random`, partial extract).
    ///
    /// # Errors
    /// - [`CoreError::Corrupt`] if any slab file cannot be opened,
    ///   mmap'd, or parsed.
    pub fn load_mmap(
        manifest_path: &Path,
        slab_index: &crate::slab_index::SlabIndex,
    ) -> Result<Self, CoreError> {
        let dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
        Self::load_mmap_in(dir, slab_index)
    }

    /// mmap every slab resolved from `dir` (the manifest's
    /// directory). Same contract as [`SlabStore::load_mmap`], for
    /// callers that hold the manifest bytes rather than a path —
    /// the VFS opens from in-memory manifests.
    ///
    /// # Errors
    /// - [`CoreError::Corrupt`] if any slab file cannot be opened,
    ///   mmap'd, or parsed.
    pub fn load_mmap_in(
        dir: &Path,
        slab_index: &crate::slab_index::SlabIndex,
    ) -> Result<Self, CoreError> {
        if slab_index.is_empty() {
            return Ok(Self::default());
        }

        let mut slabs = Vec::with_capacity(slab_index.len());
        let mut drop_index: HashMap<[u8; 32], (usize, usize)> = HashMap::new();
        let mut parsed: Vec<ParsedSlab> = Vec::with_capacity(slab_index.len());

        for (ordinal, entry) in slab_index.entries.iter().enumerate() {
            let locator = entry.locators.first().ok_or_else(|| CoreError::Corrupt {
                reason: format!("slab_index entry {ordinal}: zero locators (unreachable)"),
            })?;
            let slab_name = crate::locator::local_sidecar_name(&locator.uri).map_err(|e| {
                CoreError::Corrupt {
                    reason: format!("slab_index entry {ordinal}: {e}"),
                }
            })?;
            let slab_path = dir.join(slab_name);

            // Non-mmap targets (wasm): read the slab into memory via
            // the same eager path as [`SlabStore::load`].
            #[cfg(target_arch = "wasm32")]
            {
                let bytes = std::fs::read(&slab_path).map_err(|e| CoreError::Corrupt {
                    reason: format!(
                        "slab_index entry {ordinal}: cannot read slab file {}: {e}",
                        slab_path.display()
                    ),
                })?;
                let (slab_parsed, entries) = index_slab(&bytes, ordinal)?;
                parsed.push(slab_parsed);
                drop_index.extend(entries);
                slabs.push(SlabSource::Memory(bytes));
                continue;
            }

            #[cfg(not(target_arch = "wasm32"))]
            {
                let file = std::fs::File::open(&slab_path).map_err(|e| CoreError::Corrupt {
                    reason: format!(
                        "slab_index entry {ordinal}: cannot open slab file {}: {e}",
                        slab_path.display()
                    ),
                })?;

                // SAFETY: mmap is safe here because:
                // 1. The file is opened read-only — no external mutation
                //    can corrupt the mapped bytes.
                // 2. LimniFS slab files are immutable after write — the
                //    writer never modifies a slab once sealed.
                // 3. We map the entire file; no sub-range calculation
                //    that could be wrong.
                // 4. The mapped bytes are only read (no mutation through
                //    the mapping).
                #[allow(unsafe_code)]
                let mmap =
                    unsafe { memmap2::Mmap::map(&file) }.map_err(|e| CoreError::Corrupt {
                        reason: format!(
                            "slab_index entry {ordinal}: mmap failed on {}: {e}",
                            slab_path.display()
                        ),
                    })?;

                #[cfg(unix)]
                #[allow(unsafe_code)]
                {
                    let ptr = mmap.as_ref().as_ptr() as *mut libc::c_void;
                    let len = mmap.as_ref().len();
                    // SAFETY: ptr and len describe the valid read-only
                    // mmap region above. madvise with MADV_WILLNEED is a
                    // prefetch hint — no mutation, no UB.
                    unsafe {
                        let _ = libc::madvise(ptr, len, libc::MADV_WILLNEED);
                    }
                }

                let (slab_parsed, entries) = index_slab(&mmap[..], ordinal)?;
                parsed.push(slab_parsed);
                drop_index.extend(entries);
                slabs.push(SlabSource::Mapped(mmap));
            }
        }

        Ok(Self {
            slabs,
            parsed,
            drop_index,
            dictionaries: HashMap::new(),
            prefix_sources: HashMap::new(),
            prefix_cache: std::sync::Mutex::new(PrefixCache::default()),
            prefix_resolver: None,
            hints: None,
            vault_key: None,
            drop_keyring: None,
            base_resolver: OnceLock::new(),
        })
    }

    /// Build a store directly from in-memory slab bytes.
    ///
    /// # Errors
    /// - [`CoreError::Corrupt`] if any slab fails to parse.
    pub fn from_bytes(slabs: Vec<Vec<u8>>) -> Result<Self, CoreError> {
        let mut drop_index = HashMap::new();
        let mut parsed = Vec::with_capacity(slabs.len());
        for (ordinal, bytes) in slabs.iter().enumerate() {
            let (slab_parsed, entries) = index_slab(bytes, ordinal)?;
            parsed.push(slab_parsed);
            drop_index.extend(entries);
        }
        Ok(Self {
            slabs: slabs.into_iter().map(SlabSource::Memory).collect(),
            parsed,
            drop_index,
            dictionaries: HashMap::new(),
            prefix_sources: HashMap::new(),
            prefix_cache: std::sync::Mutex::new(PrefixCache::default()),
            prefix_resolver: None,
            hints: None,
            vault_key: None,
            drop_keyring: None,
            base_resolver: OnceLock::new(),
        })
    }

    /// Build directly from storage modes (owned or mmap'd). Callers
    /// that already hold slab bytes or mmaps skip the intermediate
    /// `Vec<Vec<u8>>`.
    ///
    /// # Errors
    /// - [`CoreError::Corrupt`] if any slab fails to parse.
    pub fn from_sources(slabs: Vec<SlabSource>) -> Result<Self, CoreError> {
        let mut drop_index = HashMap::new();
        let mut parsed = Vec::with_capacity(slabs.len());
        for (ordinal, source) in slabs.iter().enumerate() {
            let (slab_parsed, entries) = index_slab(source.as_bytes(), ordinal)?;
            parsed.push(slab_parsed);
            drop_index.extend(entries);
        }
        Ok(Self {
            slabs,
            parsed,
            drop_index,
            dictionaries: HashMap::new(),
            prefix_sources: HashMap::new(),
            prefix_cache: std::sync::Mutex::new(PrefixCache::default()),
            prefix_resolver: None,
            hints: None,
            vault_key: None,
            drop_keyring: None,
            base_resolver: OnceLock::new(),
        })
    }

    /// Number of slabs in the store.
    #[must_use]
    pub fn slab_count(&self) -> usize {
        self.slabs.len()
    }

    /// Number of unique drops indexed across all slabs.
    #[must_use]
    pub fn drop_count(&self) -> usize {
        self.drop_index.len()
    }

    /// Returns true if `drop_id` is present in any slab.
    #[must_use]
    pub fn contains(&self, drop_id: &[u8; 32]) -> bool {
        self.drop_index.contains_key(drop_id)
    }

    /// Iterator over every `DropId` known to this store. Used by
    /// `limnifs_write::write_layer` to build the base-image drop set
    /// so the layer can reference rather than re-encode matching chunks.
    #[must_use]
    pub fn drop_index_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.drop_index.keys()
    }

    /// Borrowed view onto a slab's bytes, regardless of storage mode.
    /// Index = slab ordinal.
    #[must_use]
    pub fn slab(&self, ordinal: usize) -> Option<&[u8]> {
        self.slabs.get(ordinal).map(SlabSource::as_bytes)
    }

    /// Parsed [`crate::drop_record::DropRecord`] and owning [`limnifs_format::SlabId`]
    /// for `drop_id`, without decompressing any payload. Used by
    /// `query::stored_size_summary` for exact stored-byte, per-codec,
    /// and per-tier accounting.
    #[must_use]
    pub fn drop_record(
        &self,
        drop_id: &[u8; 32],
    ) -> Option<(&crate::drop_record::DropRecord, limnifs_format::SlabId)> {
        let &(ordinal, ridx) = self.drop_index.get(drop_id)?;
        let parsed = self.parsed.get(ordinal)?;
        let record = parsed.records.get(ridx)?;
        Some((record, parsed.slab_id))
    }

    /// Fetch the plaintext of `drop_id` into an owned `Vec<u8>`.
    ///
    /// For streaming (no intermediate allocation), use
    /// [`SlabStore::stream_drop`] instead.
    ///
    /// Returns:
    /// - `None` if no slab contains this drop.
    /// - `Some(Err(..))` if the slab is corrupt or the codec is unsupported.
    /// - `Some(Ok(bytes))` on success.
    #[must_use]
    pub fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        let (bytes, record, (start, end), slab_id) = self.locate_window(drop_id)?;
        let raw = &bytes[start..end];
        Some(decode_drop(
            record,
            raw,
            &|id| self.dict_bytes(id),
            &|id| self.base_plaintext_for(id),
            self.vault_key.as_ref(),
            self.drop_keyring.as_ref(),
            slab_id,
        ))
    }

    /// Plaintext bytes for the sub-range `[off, off + len)` of
    /// `drop_id`, with fast paths that skip the decode-and-copy
    /// round trip:
    ///
    /// - `CODEC_STORE` drops (unencrypted, no dictionary): the
    ///   plaintext is the slab mapping itself — borrowed, zero copy.
    /// - Seekable containers: the covering frames decode (all frames
    ///   in parallel when the range spans the whole container).
    /// - Everything else: decode the drop; the owned buffer is
    ///   returned directly when the slice spans the whole drop.
    ///
    /// Returns `None` if no slab contains this drop. Out-of-range
    /// requests yield a short read (`min(len, available)` bytes) so
    /// callers report the same error as the decoded-range path.
    #[must_use]
    pub fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<crate::slab_source::PlaintextSlice<'a>, CoreError>> {
        use crate::slab_source::PlaintextSlice;
        let (bytes, record, (start, end), slab_id) = self.locate_window(drop_id)?;
        let raw = &bytes[start..end];
        let total = u64::from(record.plaintext_len);

        // Zero-copy path: an uncompressed drop's window bytes are its
        // plaintext.
        if record.flags & crate::seekable::DROP_FLAG_SEEKABLE == 0
            && record.representation.aead == 0
            && record.solid_window_index == 0
            && record.dict_id == crate::drop_record::NO_DICT
            && record.representation.codec == crate::codec::CODEC_STORE
            && raw.len() as u64 == total
        {
            let o = usize::try_from(off).unwrap_or(usize::MAX).min(raw.len());
            let avail = (raw.len() - o).min(len);
            return Some(Ok(PlaintextSlice::Borrowed(&raw[o..o + avail])));
        }

        // Seekable container (LMSK): decode only the covering frames —
        // or every frame, in parallel, when the range is the whole
        // container.
        if record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0
            && record.representation.aead == 0
        {
            if record.dict_id != crate::drop_record::NO_DICT {
                return Some(Err(CoreError::UnsupportedFeature {
                    feature: "seekable drop with trained dictionary (not combinable)".into(),
                }));
            }
            let avail = if off >= total {
                0
            } else {
                usize::try_from((total - off).min(len as u64)).unwrap_or(0)
            };
            if avail == 0 {
                return Some(Ok(PlaintextSlice::Owned(Vec::new())));
            }
            // Whole-container decodes (the extract shape) skip the
            // per-frame BLAKE3 commitment pass: the slice seam mirrors
            // the non-seekable codecs, which decode without re-hashing
            // the plaintext. Structural validation, footer checks, and
            // codec framing stay active; `verify --deep` / `check` go
            // through the checked `decode_seekable*` paths.
            let result = if off == 0 && avail as u64 == total {
                crate::seekable::decode_seekable_parallel_unchecked(
                    record.representation.codec,
                    raw,
                    record.plaintext_len,
                )
            } else {
                crate::seekable::decode_seekable_range(record.representation.codec, raw, off, avail)
            };
            return Some(result.map(PlaintextSlice::Owned));
        }

        // Everything else (compressed chunks, dictionary drops, sealed
        // drops, solid-window sub-ranges): decode the drop once.
        let plaintext = decode_drop(
            record,
            raw,
            &|id| self.dict_bytes(id),
            &|id| self.base_plaintext_for(id),
            self.vault_key.as_ref(),
            self.drop_keyring.as_ref(),
            slab_id,
        );
        Some(match plaintext {
            Ok(bytes) => {
                let o = usize::try_from(off).unwrap_or(usize::MAX).min(bytes.len());
                let avail = (bytes.len() - o).min(len);
                if o == 0 && avail == bytes.len() {
                    Ok(PlaintextSlice::Owned(bytes))
                } else {
                    Ok(PlaintextSlice::Owned(bytes[o..o + avail].to_vec()))
                }
            }
            Err(e) => Err(e),
        })
    }

    /// Streaming decode fast path for a whole-drop slice: codecs with
    /// a decode→write implementation (num-xform BE16, seekable
    /// containers) write directly into `file`; everything else
    /// returns `None`.
    #[must_use]
    pub fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        // #567: a STORE drop's window bytes are its plaintext — write the
        // mapped slab slice straight into the file (no decoded buffer, no
        // second copy). A plain sequential write, so the path exists on
        // every platform; the seekable and num-xform decoders below need
        // positioned writes and stay unix-only.
        if let Some((bytes, start, end)) = self.locate_store_window(drop_id, off, len) {
            use std::io::Write as _;
            let mut out = file;
            return Some(
                out.write_all(&bytes[start..end])
                    .map(|()| true)
                    .map_err(|e| CoreError::Corrupt {
                        reason: format!("store: write failed: {e}"),
                    }),
            );
        }
        #[allow(unused_variables)]
        let _ = (drop_id, off, len, file);
        #[cfg(unix)]
        {
            let (bytes, record, (start, end), _slab_id) = self.locate_window(drop_id)?;
            if record.representation.aead != 0
                || record.solid_window_index != 0
                || record.dict_id != crate::drop_record::NO_DICT
            {
                return None;
            }
            if off != 0 || len as u64 != u64::from(record.plaintext_len) {
                return None;
            }
            let raw = &bytes[start..end];
            if record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0 {
                return Some(crate::seekable::decode_seekable_to_file(
                    record.representation.codec,
                    raw,
                    record.plaintext_len,
                    file,
                ));
            }
            if record.representation.codec != crate::codec::CODEC_NUM_XFORM {
                return None;
            }
            Some(crate::codec::transform_num::decode_be16_to_file(
                raw,
                record.plaintext_len,
                file,
            ))
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// The slab bytes and window of a whole-drop slice over an
    /// unencrypted, dictionary-free, non-seekable STORE drop — the bytes
    /// to write verbatim (#567). `None` for any other shape.
    fn locate_store_window<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<(&'a [u8], usize, usize)> {
        let (bytes, record, (start, end), _) = self.locate_window(drop_id)?;
        let whole = u64::try_from(len).ok() == Some(u64::from(record.plaintext_len))
            && end - start == usize::try_from(record.plaintext_len).unwrap_or(usize::MAX);
        (record.representation.aead == 0
            && record.solid_window_index == 0
            && record.dict_id == crate::drop_record::NO_DICT
            && record.flags & crate::seekable::DROP_FLAG_SEEKABLE == 0
            && record.representation.codec == crate::codec::CODEC_STORE
            && off == 0
            && whole)
            .then_some((bytes, start, end))
    }

    /// Locate a drop: its slab's bytes, its record, and its resolved
    /// byte range in the solid window — all in O(1) via the
    /// construction-time index.
    fn locate_window(
        &self,
        drop_id: &[u8; 32],
    ) -> Option<(
        &[u8],
        &crate::drop_record::DropRecord,
        (usize, usize),
        &limnifs_format::SlabId,
    )> {
        let (ordinal, ridx) = *self.drop_index.get(drop_id)?;
        let bytes = self.slabs.get(ordinal)?.as_bytes();
        let slab = self.parsed.get(ordinal)?;
        let record = slab.records.get(ridx)?;
        let offset = usize::try_from(record.offset_in_window).ok()?;
        let len = usize::try_from(record.len_in_window).ok()?;
        let start = slab.solid_window_start.checked_add(offset)?;
        let end = start.checked_add(len)?;
        if end > bytes.len() {
            return None;
        }
        Some((bytes, record, (start, end), &slab.slab_id))
    }

    /// Decompress only `[off, off+len)` of `drop_id`'s plaintext.
    ///
    /// Seekable (slab v2) drops decode just the covering container
    /// frames; everything else decodes the full drop and slices.
    /// Returns `None` if no slab contains this drop.
    #[must_use]
    pub fn plaintext_range(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        let (bytes, record, (start, end), slab_id) = self.locate_window(drop_id)?;
        let raw = &bytes[start..end];
        if record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0
            && record.representation.aead == 0
        {
            return Some(crate::seekable::decode_seekable_range(
                record.representation.codec,
                raw,
                off,
                len,
            ));
        }
        // Non-seekable (or sealed): full decode + slice.
        let plaintext = decode_drop(
            record,
            raw,
            &|id| self.dict_bytes(id),
            &|id| self.base_plaintext_for(id),
            self.vault_key.as_ref(),
            self.drop_keyring.as_ref(),
            slab_id,
        );
        Some(match plaintext {
            Ok(bytes) => {
                let total = bytes.len() as u64;
                if off > total || off + len as u64 > total {
                    Err(CoreError::Corrupt {
                        reason: format!(
                            "drop range [{off}, {}) outside plaintext length {total}",
                            off + len as u64
                        ),
                    })
                } else {
                    Ok(bytes[off as usize..off as usize + len].to_vec())
                }
            }
            Err(e) => Err(e),
        })
    }

    /// The drop's raw window bytes plus its record, for callers that
    /// implement their own decode policy over the container (the
    /// frame cache in `slab_cache`). O(1) via the index.
    pub(crate) fn raw_window(
        &self,
        drop_id: &[u8; 32],
    ) -> Option<(&[u8], &crate::drop_record::DropRecord)> {
        let (bytes, record, (start, end), _) = self.locate_window(drop_id)?;
        Some((&bytes[start..end], record))
    }

    /// Whether `drop_id`'s record carries the SEEKABLE flag.
    /// Returns `None` if no slab contains this drop.
    #[must_use]
    pub fn drop_is_seekable(&self, drop_id: &[u8; 32]) -> Option<bool> {
        let (_, record, _, _) = self.locate_window(drop_id)?;
        // Sealed drops are decoded as a whole (decrypt then decode), so
        // the frame cache's raw-window path must not engage for them.
        Some(
            record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0
                && record.representation.aead == 0,
        )
    }

    /// Install the cross-store base-drop resolver for
    /// `ml-tensor-delta` drops (#656). Later calls are ignored.
    pub fn set_base_resolver(&self, resolver: BaseResolver) {
        let _ = self.base_resolver.set(resolver);
    }

    /// Resolve a base-drop reference of an `ml-tensor-delta` drop:
    /// this store first, then the installed [`BaseResolver`]. Bounded
    /// by [`MAX_BASE_CHAIN`] so a cyclic reference fails closed.
    fn base_plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        let _guard = BaseDepthGuard::enter()?;
        if let Some(found) = self.plaintext_for(drop_id) {
            return Some(found);
        }
        self.base_resolver
            .get()
            .and_then(|resolver| (resolver.0)(drop_id))
    }

    /// Set the dictionary table parsed from the manifest's
    /// `dictionary_section`. Drops whose `DropRecord::dict_id`
    /// references an id in this map will be decompressed via the
    /// dict-aware ZSTD path; drops with `dict_id == NO_DICT` (0xFF)
    /// are unaffected.
    ///
    /// Keys are `dict_id` (0..=254); values are raw dictionary bytes.
    pub fn set_dictionaries(&mut self, dictionaries: HashMap<u8, Vec<u8>>) {
        self.dictionaries = dictionaries;
    }

    /// Install the version-3 warm-start prefix sources (`dict_id` →
    /// entry, #557). A drop whose `dict_id` names a source is decoded
    /// with the LZMA preset dictionary derived from the source drop's
    /// plaintext on first use ([`SlabStore::dict_bytes`]).
    pub fn set_prefix_sources(
        &mut self,
        sources: HashMap<u8, crate::dictionary_section::PrefixSource>,
    ) {
        self.prefix_sources = sources;
    }

    /// Attach an external resolver that maps a prefix `dict_id` to its
    /// source drop's plaintext. Used by per-slab stores (vault) whose
    /// source drop may live in another slab store.
    pub fn set_prefix_resolver(&mut self, resolver: PrefixResolver) {
        self.prefix_resolver = Some(resolver);
    }

    /// Resolve a `dict_id` to the bytes a dict-aided drop decodes
    /// with: the installed dictionary bytes when present (v1/v2/v3
    /// ZSTD entries), else the version-3 warm-start prefix view
    /// derived from the source drop's plaintext — the source drop is
    /// decoded (through this store, or the attached resolver), its
    /// `BLAKE3` checked against the entry's `source_drop_id`, and the
    /// codec's canonical prefix view derived (#557). Views are cached
    /// up to [`PREFIX_CACHE_MAX_BYTES`]. Any failure (missing source,
    /// decode error, hash mismatch, chain deeper than
    /// [`MAX_PREFIX_CHAIN`]) returns `None`, failing the consumer's
    /// decode closed.
    fn dict_bytes(&self, id: u8) -> Option<Vec<u8>> {
        if let Some(bytes) = self.dictionaries.get(&id) {
            return Some(bytes.clone());
        }
        let entry = *self.prefix_sources.get(&id)?;
        {
            let cache = self.prefix_cache.lock().ok()?;
            if let Some(hit) = cache.entries.get(&id) {
                return Some(hit.as_ref().clone());
            }
        }
        let _guard = PrefixDepthGuard::enter()?;
        let plain = match &self.prefix_resolver {
            Some(resolver) => match (resolver.0)(id)? {
                Ok(bytes) => bytes,
                Err(_) => return None,
            },
            None => match self.plaintext_for(&entry.source_drop_id)? {
                Ok(bytes) => bytes,
                Err(_) => return None,
            },
        };
        if crate::merkle::hash_section(&plain) != entry.source_drop_id {
            return None;
        }
        let view = crate::codec::derive_prefix(entry.codec_id, &plain)?;
        if view.len() <= PREFIX_CACHE_MAX_BYTES {
            if let Ok(mut cache) = self.prefix_cache.lock() {
                if cache.bytes + view.len() > PREFIX_CACHE_MAX_BYTES {
                    cache.entries.clear();
                    cache.bytes = 0;
                }
                cache.bytes += view.len();
                cache.entries.insert(id, std::sync::Arc::new(view.clone()));
            }
        }
        Some(view)
    }

    /// Attach the manifest's parsed slab hints (spec §5.11). Backs
    /// [`SlabSource::storage_class`] for tiered-read orchestration.
    pub fn set_hints(&mut self, hints: crate::slab_hints::SlabHints) {
        self.hints = Some(hints);
    }

    /// Attach a vault key so sealed drops (`representation.aead != 0`)
    /// decrypt on read (#369). Without a key, sealed drops fail closed
    /// with an `UnsupportedFeature` naming the slab.
    pub fn set_vault_key(&mut self, key: crate::vault_crypto::VaultKey) {
        self.vault_key = Some(key);
    }

    /// Attach a per-drop keyring so drops sealed with per-drop key
    /// envelopes decrypt on read (#498). A drop whose envelope was
    /// destroyed (cryptographic erasure) is absent from the ring and
    /// fails closed without affecting the other drops.
    pub fn set_drop_keyring(&mut self, keyring: crate::vault_crypto::DropKeyring) {
        self.drop_keyring = Some(keyring);
    }

    /// Number of registered dictionaries.
    #[must_use]
    pub fn dictionary_count(&self) -> usize {
        self.dictionaries.len()
    }

    /// Stream a drop's decompressed plaintext directly to `writer`.
    /// Avoids the intermediate `Vec<u8>` allocation that
    /// [`plaintext_for`][Self::plaintext_for] creates.
    ///
    /// For extracting a multi-drop file, call this once per slice.
    /// Peak RSS stays at `max_single_drop_size`, not
    /// `total_file_size`.
    ///
    /// # Errors
    /// - [`CoreError::Corrupt`] if the drop is not found or
    ///   decompression fails.
    /// - [`CoreError::Io`] propagated from `writer`.
    pub fn stream_drop<W: Write>(
        &self,
        drop_id: &[u8; 32],
        writer: &mut W,
    ) -> Result<u64, CoreError> {
        let (bytes, record, (start, end), slab_id) =
            self.locate_window(drop_id)
                .ok_or_else(|| CoreError::Corrupt {
                    reason: format!("stream_drop: drop {:02x?} not in any slab", &drop_id[..4]),
                })?;
        let raw = &bytes[start..end];
        let plaintext = decode_drop(
            record,
            raw,
            &|id| self.dict_bytes(id),
            &|id| self.base_plaintext_for(id),
            self.vault_key.as_ref(),
            self.drop_keyring.as_ref(),
            slab_id,
        )?;
        let len = plaintext.len() as u64;
        writer
            .write_all(&plaintext)
            .map_err(|e| CoreError::Corrupt {
                reason: format!("stream_drop: write failed: {e}"),
            })?;
        Ok(len)
    }
}

impl crate::slab_source::SlabSource for SlabStore {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        SlabStore::plaintext_for(self, drop_id)
    }
    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<crate::slab_source::PlaintextSlice<'a>, CoreError>> {
        SlabStore::slice_plaintext(self, drop_id, off, len)
    }
    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        SlabStore::decode_slice_to_file(self, drop_id, off, len, file)
    }
    fn slab_count(&self) -> usize {
        self.slab_count()
    }
    fn drop_count(&self) -> usize {
        self.drop_count()
    }
    fn read_range(
        &self,
        slab_id: &limnifs_format::SlabId,
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        let idx = usize::try_from(slab_id.ordinal)
            .ok()
            .filter(|&i| self.parsed.get(i).is_some_and(|p| &p.slab_id == slab_id))
            .or_else(|| self.parsed.iter().position(|p| &p.slab_id == slab_id))?;
        let bytes = self.slabs.get(idx)?.as_bytes();
        let total = bytes.len() as u64;
        let start = off.min(total) as usize;
        let end = (off.saturating_add(len as u64)).min(total) as usize;
        Some(Ok(bytes[start..end].to_vec()))
    }
    fn storage_class(&self, slab_id: &limnifs_format::SlabId) -> Option<u8> {
        self.hints.as_ref()?.storage_class(slab_id)
    }
}

impl crate::drop_registry::DropRegistry for SlabStore {
    fn contains(&self, drop_id: &[u8; 32]) -> bool {
        self.drop_index.contains_key(drop_id)
    }

    fn slab_of(&self, drop_id: &[u8; 32]) -> Option<limnifs_format::SlabId> {
        let &(ordinal, _) = self.drop_index.get(drop_id)?;
        self.parsed.get(ordinal).map(|p| p.slab_id)
    }

    fn drop_count(&self) -> usize {
        self.drop_index.len()
    }

    fn for_each_drop(&self, f: &mut dyn FnMut(&[u8; 32], limnifs_format::SlabId)) {
        for (drop_id, &(ordinal, _)) in &self.drop_index {
            if let Some(parsed) = self.parsed.get(ordinal) {
                f(drop_id, parsed.slab_id);
            }
        }
    }
}

/// Attach cross-store base-drop resolvers to a chain of stores
/// (layer reads, deep verify): store `i` resolves a base drop from
/// itself first, then stores `i + 1..` (innermost image to outermost
/// base). Each resolver holds strong `Arc` handles to the later
/// stores only, so the chain is acyclic and frees when the last
/// handle drops.
#[must_use]
pub fn attach_chain_base_resolvers(stores: Vec<SlabStore>) -> Vec<std::sync::Arc<SlabStore>> {
    let arcs: Vec<std::sync::Arc<SlabStore>> =
        stores.into_iter().map(std::sync::Arc::new).collect();
    for i in 0..arcs.len() {
        let later: Vec<std::sync::Arc<SlabStore>> = arcs[i + 1..].to_vec();
        arcs[i].set_base_resolver(BaseResolver(std::sync::Arc::new(
            move |drop_id: &[u8; 32]| later.iter().find_map(|store| store.plaintext_for(drop_id)),
        )));
    }
    arcs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_store_has_no_drops() {
        let store = SlabStore::default();
        assert_eq!(store.slab_count(), 0);
        assert_eq!(store.drop_count(), 0);
        let id = [0u8; 32];
        assert!(!store.contains(&id));
        assert!(store.plaintext_for(&id).is_none());
    }

    #[test]
    fn from_bytes_rejects_invalid_slab() {
        let result = SlabStore::from_bytes(vec![vec![0u8; 16]]);
        assert!(result.is_err(), "garbage slab must fail validation");
    }

    fn two_drop_slab() -> (SlabStore, [u8; 32], Vec<u8>, [u8; 32], Vec<u8>) {
        let store_pt = vec![0xABu8; 4096];
        let store_id = crate::merkle::hash_section(&store_pt);
        let lz4_pt = vec![0x11u8; 4096];
        let lz4_id = crate::merkle::hash_section(&lz4_pt);
        let lz4 = crate::codec::compress(crate::codec::CODEC_LZ4, &lz4_pt).expect("lz4");
        let mut slab = Vec::new();
        slab.extend_from_slice(b"LIM1");
        slab.extend_from_slice(&1u16.to_le_bytes());
        slab.extend_from_slice(&[0u8; 8]); // slab id ordinal
        slab.extend_from_slice(&store_id); // slab id hash (arbitrary)
        let total_len: u64 = 56 + 50 * 2 + store_pt.len() as u64 + lz4.len() as u64;
        slab.extend_from_slice(&total_len.to_le_bytes());
        slab.push(0x00); // ec descriptor
        slab.push(0x00); // crypto hint
        let mut record = |id: &[u8; 32], pt: &[u8], codec: u8, offset: u32, len: u32| {
            slab.extend_from_slice(id);
            slab.extend_from_slice(&(pt.len() as u32).to_le_bytes());
            slab.push(codec);
            slab.push(0x00); // aead
            slab.push(0x00); // ec
            slab.push(0x00); // swi
            slab.extend_from_slice(&offset.to_le_bytes());
            slab.extend_from_slice(&len.to_le_bytes());
            slab.push(crate::drop_record::NO_DICT);
            slab.push(0x00); // flags
        };
        record(&store_id, &store_pt, crate::codec::CODEC_STORE, 0, 4096);
        record(
            &lz4_id,
            &lz4_pt,
            crate::codec::CODEC_LZ4,
            4096,
            u32::try_from(lz4.len()).unwrap(),
        );
        slab.extend_from_slice(&store_pt);
        slab.extend_from_slice(&lz4);
        let store = SlabStore::from_bytes(vec![slab]).expect("slab parses");
        (store, store_id, store_pt, lz4_id, lz4_pt)
    }

    #[test]
    fn slice_plaintext_seekable_container_parallel_and_ranged() {
        use crate::slab_source::PlaintextSlice;
        // 1.1 MiB → 5 frames at 256 KiB, above the 4-frame threshold
        // for the frame-parallel whole-container decode.
        let pt: Vec<u8> = (0..1_100_000usize).map(|i| (i % 251) as u8).collect();
        let container = crate::seekable::encode_seekable_v2(
            crate::codec::CODEC_LZ4,
            &pt,
            &crate::codec::CodecTunables::default(),
        )
        .expect("encode seekable");
        let drop_id = crate::merkle::hash_section(&pt);
        let mut slab = Vec::new();
        slab.extend_from_slice(b"LIM1");
        slab.extend_from_slice(&1u16.to_le_bytes());
        slab.extend_from_slice(&[0u8; 8]);
        slab.extend_from_slice(&drop_id);
        let total_len: u64 = 56 + 50 + container.len() as u64;
        slab.extend_from_slice(&total_len.to_le_bytes());
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&drop_id);
        slab.extend_from_slice(&(pt.len() as u32).to_le_bytes());
        slab.push(crate::codec::CODEC_LZ4);
        slab.push(0x00);
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&0u32.to_le_bytes());
        slab.extend_from_slice(&(container.len() as u32).to_le_bytes());
        slab.push(crate::drop_record::NO_DICT);
        slab.push(crate::seekable::DROP_FLAG_SEEKABLE);
        slab.extend_from_slice(&container);
        let store = SlabStore::from_bytes(vec![slab]).expect("slab parses");

        // Full range takes the frame-parallel whole-container decode.
        let full = store
            .slice_plaintext(&drop_id, 0, pt.len())
            .expect("present")
            .expect("ok");
        assert!(matches!(full, PlaintextSlice::Owned(_)));
        assert_eq!(full.as_slice(), pt.as_slice());

        // A sub-range decodes only the covering frames and slices.
        let part = store
            .slice_plaintext(&drop_id, 300_000, 4096)
            .expect("present")
            .expect("ok");
        assert_eq!(part.as_slice(), &pt[300_000..300_000 + 4096]);
    }

    #[test]
    fn slice_plaintext_borrows_store_drops_zero_copy() {
        use crate::slab_source::PlaintextSlice;
        let (store, store_id, store_pt, lz4_id, lz4_pt) = two_drop_slab();

        // STORE drop: borrowed straight from the slab bytes.
        let got = store
            .slice_plaintext(&store_id, 100, 64)
            .expect("present")
            .expect("ok");
        assert!(
            matches!(got, PlaintextSlice::Borrowed(_)),
            "zero-copy STORE slice"
        );
        assert_eq!(got.as_slice(), &store_pt[100..164]);

        // Out-of-range request returns a short read (not a panic).
        let short = store
            .slice_plaintext(&store_id, 4000, 200)
            .expect("present")
            .expect("ok");
        assert_eq!(short.len(), 96);

        // Compressed drop: owned decode; full range returns the
        // whole buffer, sub-range the slice.
        let full = store
            .slice_plaintext(&lz4_id, 0, 4096)
            .expect("present")
            .expect("ok");
        assert!(matches!(full, PlaintextSlice::Owned(_)));
        assert_eq!(full.as_slice(), lz4_pt.as_slice());
        let part = store
            .slice_plaintext(&lz4_id, 10, 100)
            .expect("present")
            .expect("ok");
        assert_eq!(part.as_slice(), &lz4_pt[10..110]);

        // Missing drop -> None.
        assert!(store.slice_plaintext(&[0u8; 32], 0, 1).is_none());
    }

    #[test]
    fn decode_slice_to_file_writes_store_drops_directly() {
        let (store, store_id, store_pt, lz4_id, _lz4_pt) = two_drop_slab();
        let tmp = std::env::temp_dir().join(format!(
            "limnifs-store-direct-{}-{}.bin",
            std::process::id(),
            store_pt.len()
        ));
        let file = std::fs::File::create(&tmp).expect("create temp");
        let handled = store
            .decode_slice_to_file(&store_id, 0, store_pt.len(), &file)
            .expect("STORE drop takes the direct write")
            .expect("write succeeds");
        assert!(handled, "the STORE fast path handled the whole drop");
        drop(file);
        let written = std::fs::read(&tmp).expect("read back");
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(written, store_pt, "the file holds the mapped plaintext");

        // A compressed drop still returns None: the caller falls back to
        // the decode path.
        let file = std::fs::File::create(&tmp).expect("create temp");
        assert!(store
            .decode_slice_to_file(&lz4_id, 0, 4096, &file)
            .is_none());
        drop(file);
        let _ = std::fs::remove_file(&tmp);

        // A partial range does not take the whole-drop fast path.
        let file = std::fs::File::create(&tmp).expect("create temp");
        assert!(
            store
                .decode_slice_to_file(&store_id, 0, 100, &file)
                .is_none(),
            "a 100-byte range of a 4096-byte drop stays on the generic path"
        );
        drop(file);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn stream_drop_missing_returns_error() {
        let store = SlabStore::default();
        let mut output = Vec::new();
        let result = store.stream_drop(&[0u8; 32], &mut output);
        assert!(result.is_err());
        assert!(output.is_empty());
    }
}
