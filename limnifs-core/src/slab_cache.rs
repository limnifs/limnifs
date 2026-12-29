//! Hot slab cache — SIEVE-evicted, byte-and-count bounded cache over
//! decoded drop plaintexts shared as `Arc<[u8]>`.
//!
//! [`SlabStore::plaintext_for`] decompresses on every call. For
//! read-heavy workloads (mount, `cat-multi`, windowed reads, turnover
//! on a hot image) the same drops are decoded over and over — reading
//! a 19.5 MiB file through 8 KiB windows re-decompressed the whole
//! drop per window (~48 GB of wasted codec work; limnifs#192).
//! [`CachedSlabStore`] wraps a [`SlabStore`] and keeps recently
//! decoded plaintexts in a bounded cache keyed by `DropId`.
//!
//! ## Design
//!
//! - **SIEVE eviction** (Yang et al., USENIX ATC '24): one FIFO +
//!   a visited bit per entry. O(1) per op, scan-resistant, evaluated
//!   across 6,594 traces to beat LRU/ARC/LIRS-class policies. Hit →
//!   set visited (no reorder). Eviction scans from the oldest entry:
//!   visited entries get the bit cleared and rotate to the newest
//!   end; unvisited entries evict. Replaces the previous plain LRU.
//! - **Byte AND count bounds.** The cache tracks summed plaintext
//!   size and evicts (SIEVE-wise) until an insert fits. A drop larger
//!   than the whole byte budget bypasses the cache — returned to the
//!   caller, never inserted — so one huge drop can neither blow the
//!   budget nor evict the entire working set.
//! - **`Arc<[u8]>` values.** Hits are refcount bumps (zero-copy);
//!   callers that only borrow never pay a clone. The legacy
//!   `plaintext_for` (owned `Vec`) remains a thin copy over
//!   [`CachedSlabStore::decoded`].
//! - Thread-safe via `Mutex`; contention is negligible at this
//!   granularity (one lock per `SlabStore`, microsecond hold times).
//! - Cache hits avoid both the slab-fetch and the decompress; on a
//!   `cat-multi` of a 1000-file tree the second invocation runs
//!   ~10× faster.
//!
//! ## Why not cache compressed bytes
//!
//! Compressed bytes are already memory-mapped via `SlabStore`'s
//! mmap'd slabs. The kernel page cache handles them. The expensive
//! step is decompression — that's what this cache targets.
//!
//! See `TODO.impl/03-core-reader/03-hot-slab-cache.md`.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use crate::drop_record::DropRecord;
use crate::paged_slab::{PagedSlab, PagedSlabSet};
use crate::slab_store::SlabStore;
use crate::CoreError;

/// Default cache capacity: 1024 entries.
pub const DEFAULT_CACHE_CAPACITY: usize = 1024;

/// Default byte budget for the decoded-plaintext cache: 64 MiB.
/// Combined with the entry cap, whichever binds first evicts.
pub const DEFAULT_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Default byte budget for the seekable frame cache (256 KiB frames).
pub const DEFAULT_FRAME_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Cache statistics (limnifs#192 P4 observability).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    /// Decodes whose result exceeded the byte budget and were not
    /// inserted.
    pub bypassed: u64,
    pub entries: usize,
    pub bytes: usize,
    pub byte_budget: usize,
    pub entry_capacity: usize,
}

/// What the cache wraps: local slabs (mmap/memory), a remote
/// positioned-reader slab set (manifest-only / network-first images),
/// or both (local sidecar present for some slabs, fetched for the
/// rest). Every variant answers the drop-level questions the cache
/// needs, so the SIEVE drop cache, the seekable frame cache, and the
/// decode path are identical for local and remote slabs.
enum InnerStore {
    Local(SlabStore),
    Remote(PagedSlabSet),
    Mixed {
        local: SlabStore,
        remote: PagedSlabSet,
    },
}

/// A drop's stored window bytes, borrowed for local slabs and ranged
/// for remote ones. The seekable-frame path reads only the footer and
/// the covering frame's byte range through this abstraction, so a
/// remote drop never materializes its whole compressed window.
enum WindowReader<'a> {
    /// Local slab bytes (mmap/memory) — zero-copy slices.
    Slice(&'a [u8]),
    /// Remote slab window: byte `off` of the drop window lives at
    /// `base + off` in `slab`, fetched through the paged reader.
    Remote {
        slab: &'a PagedSlab,
        base: u64,
        len: u64,
    },
}

impl WindowReader<'_> {
    /// Window length in bytes (`record.len_in_window`).
    fn len(&self) -> u64 {
        match self {
            Self::Slice(raw) => raw.len() as u64,
            Self::Remote { len, .. } => *len,
        }
    }

    /// Read `[off, off + len)` of the drop window. Local slabs borrow;
    /// remote slabs fetch the covering pages (coalesced) through the
    /// slab's paged reader.
    fn read_at<'s>(&'s self, off: u64, len: usize) -> Result<Cow<'s, [u8]>, CoreError> {
        match self {
            Self::Slice(raw) => {
                let start = usize::try_from(off).map_err(|_| CoreError::Corrupt {
                    reason: format!("window offset {off} exceeds usize"),
                })?;
                let end = start.checked_add(len).ok_or_else(|| CoreError::Corrupt {
                    reason: format!("window read offset {off} + length {len} overflows usize"),
                })?;
                raw.get(start..end)
                    .map(Cow::Borrowed)
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: format!(
                            "window read [{off}, {end}) outside window length {}",
                            raw.len()
                        ),
                    })
            }
            Self::Remote {
                slab,
                base,
                len: total,
            } => {
                let end = off
                    .checked_add(len as u64)
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: format!("window read offset {off} + length {len} overflows u64"),
                    })?;
                if end > *total {
                    return Err(CoreError::Corrupt {
                        reason: format!("window read [{off}, {end}) outside window length {total}"),
                    });
                }
                let abs = base.checked_add(off).ok_or_else(|| CoreError::Corrupt {
                    reason: format!("window read offset {base} + {off} overflows u64"),
                })?;
                slab.read_at(abs, len).map(Cow::Owned)
            }
        }
    }
}

/// Parse the seekable footer of a ranged (remote) window: read the
/// 10-byte tail, derive the entry-table size from it, then fetch
/// exactly the footer bytes and parse the suffix. Two small ranged
/// reads through the paged reader; no frame payload is touched.
fn parse_remote_window_footer(
    window: &WindowReader<'_>,
) -> Result<crate::seekable::SeekFooter, CoreError> {
    const TAIL_LEN: usize = 10;
    let total = window.len();
    if total < 18 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: length {total} too small for one frame entry + footer"
            ),
        });
    }
    let tail_bytes = window.read_at(total - 10, TAIL_LEN)?;
    if tail_bytes.len() != TAIL_LEN {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: footer tail truncated ({} of {TAIL_LEN} bytes)",
                tail_bytes.len()
            ),
        });
    }
    let tail = crate::seekable::parse_footer_tail(tail_bytes.as_ref())?;
    let footer_len = crate::seekable::footer_len_from_tail(total, &tail)?;
    let footer_len_us = usize::try_from(footer_len).map_err(|_| CoreError::Corrupt {
        reason: format!("seekable container: footer length {footer_len} exceeds usize"),
    })?;
    let footer_bytes = window.read_at(total - footer_len, footer_len_us)?;
    if footer_bytes.len() != footer_len_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: footer truncated ({} of {footer_len_us} bytes)",
                footer_bytes.len()
            ),
        });
    }
    crate::seekable::parse_footer_suffix(total, footer_bytes.as_ref())
}

impl InnerStore {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        match self {
            Self::Local(store) => store.plaintext_for(drop_id),
            Self::Remote(set) => set.plaintext_for(drop_id),
            Self::Mixed { local, remote } => local
                .plaintext_for(drop_id)
                .or_else(|| remote.plaintext_for(drop_id)),
        }
    }

    fn drop_is_seekable(&self, drop_id: &[u8; 32]) -> Option<bool> {
        match self {
            Self::Local(store) => store.drop_is_seekable(drop_id),
            Self::Remote(set) => set.drop_is_seekable(drop_id),
            Self::Mixed { local, remote } => local
                .drop_is_seekable(drop_id)
                .or_else(|| remote.drop_is_seekable(drop_id)),
        }
    }

    /// Window bytes + record for `drop_id`: borrowed for local slabs,
    /// a ranged reader for remote ones (nothing fetched yet). `None`
    /// when neither backing holds the drop.
    fn window_reader<'a>(
        &'a self,
        drop_id: &[u8; 32],
    ) -> Option<Result<(WindowReader<'a>, &'a DropRecord), CoreError>> {
        match self {
            Self::Local(store) => store
                .raw_window(drop_id)
                .map(|(raw, record)| Ok((WindowReader::Slice(raw), record))),
            Self::Remote(set) => set.window_location(drop_id).map(|res| {
                res.map(|loc| {
                    (
                        WindowReader::Remote {
                            slab: loc.slab,
                            base: loc.start,
                            len: loc.len,
                        },
                        loc.record,
                    )
                })
            }),
            Self::Mixed { local, remote } => {
                if let Some((raw, record)) = local.raw_window(drop_id) {
                    Some(Ok((WindowReader::Slice(raw), record)))
                } else {
                    remote.window_location(drop_id).map(|res| {
                        res.map(|loc| {
                            (
                                WindowReader::Remote {
                                    slab: loc.slab,
                                    base: loc.start,
                                    len: loc.len,
                                },
                                loc.record,
                            )
                        })
                    })
                }
            }
        }
    }

    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        match self {
            Self::Local(store) => SlabStore::decode_slice_to_file(store, drop_id, off, len, file),
            // Remote slabs have no direct-to-file streaming fast path;
            // callers fall back to `slice_plaintext`, which fetches and
            // decodes through the same paged path as local reads.
            Self::Remote(_) | Self::Mixed { .. } => None,
        }
    }

    fn slab_count(&self) -> usize {
        match self {
            Self::Local(store) => store.slab_count(),
            Self::Remote(set) => set.slab_count(),
            Self::Mixed { local, remote } => local.slab_count() + remote.slab_count(),
        }
    }

    fn drop_count(&self) -> usize {
        match self {
            Self::Local(store) => store.drop_count(),
            Self::Remote(set) => set.drop_count(),
            Self::Mixed { local, remote } => local.drop_count() + remote.drop_count(),
        }
    }

    fn drop_ids(&self) -> Vec<[u8; 32]> {
        match self {
            Self::Local(store) => store.drop_index_keys().copied().collect(),
            Self::Remote(set) => remote_drop_ids(set),
            Self::Mixed { local, remote } => {
                let mut ids: Vec<[u8; 32]> = store_drop_ids(local);
                ids.extend(remote_drop_ids(remote));
                ids
            }
        }
    }

    fn contains(&self, drop_id: &[u8; 32]) -> bool {
        match self {
            Self::Local(store) => store.contains(drop_id),
            Self::Remote(set) => set.contains(drop_id),
            Self::Mixed { local, remote } => local.contains(drop_id) || remote.contains(drop_id),
        }
    }

    fn set_dictionaries(&mut self, dictionaries: HashMap<u8, Vec<u8>>) {
        match self {
            Self::Local(store) => store.set_dictionaries(dictionaries),
            Self::Remote(set) => set.set_dictionaries(dictionaries),
            Self::Mixed { local, remote } => {
                local.set_dictionaries(dictionaries.clone());
                remote.set_dictionaries(dictionaries);
            }
        }
    }

    fn set_prefix_sources(
        &mut self,
        sources: HashMap<u8, crate::dictionary_section::PrefixSource>,
    ) {
        match self {
            Self::Local(store) => store.set_prefix_sources(sources),
            Self::Remote(set) => set.set_prefix_sources(sources),
            Self::Mixed { local, remote } => {
                local.set_prefix_sources(sources.clone());
                remote.set_prefix_sources(sources);
            }
        }
    }
}

fn store_drop_ids(store: &SlabStore) -> Vec<[u8; 32]> {
    store.drop_index_keys().copied().collect()
}

fn remote_drop_ids(set: &PagedSlabSet) -> Vec<[u8; 32]> {
    (0..set.slab_count())
        .filter_map(|ordinal| set.slab(ordinal))
        .flat_map(|slab| {
            slab.drop_records()
                .iter()
                .map(|record| *record.drop_id.as_bytes())
        })
        .collect()
}

/// Bounded LRU cache wrapping a slab backend (local [`SlabStore`], or a
/// [`PagedSlabSet`] for manifest-only images). Cache hits return the
/// cached plaintext directly; misses fetch from the inner store and
/// insert.
pub struct CachedSlabStore {
    inner: InnerStore,
    cache: Mutex<SieveCache>,
    /// Parsed container footers, memoized per drop: windowed traffic
    /// re-parses the footer per read otherwise (O(frames) per 8 KiB
    /// window). Bounded by distinct seekable drops touched; cleared
    /// wholesale past a generous cap (footers are ~12 B/frame).
    footers:
        Mutex<std::collections::HashMap<[u8; 32], std::sync::Arc<crate::seekable::SeekFooter>>>,
    /// Frame-level cache for SEEKABLE drops. Windowed traffic would
    /// thrash a full-drop cache (one 19.5 MiB drop evicts
    /// everything), but 256 KiB frames fit a working set: repeat
    /// windows become refcount bumps instead of re-decodes.
    frames: Mutex<SieveCache>,
}

/// SIEVE cache (USENIX ATC '24): FIFO order + per-entry visited bit.
/// Hits set the bit lazily; eviction scans from the oldest entry
/// clearing visited bits (rotation to the newest end) until an
/// unvisited entry evicts. O(1) amortized per operation,
/// scan-resistant, no tuning knobs.
struct SieveCache {
    /// DropId -> shared plaintext.
    entries: HashMap<[u8; 32], std::sync::Arc<[u8]>>,
    /// FIFO order; front = oldest. The `bool` is the visited bit.
    order: VecDeque<([u8; 32], bool)>,
    entry_capacity: usize,
    byte_budget: usize,
    bytes: usize,
    hits: u64,
    misses: u64,
    evictions: u64,
    bypassed: u64,
}

impl SieveCache {
    fn new(entry_capacity: usize, byte_budget: usize) -> Self {
        let cap = entry_capacity.max(1);
        Self {
            entries: HashMap::with_capacity(cap.min(4096)),
            order: VecDeque::with_capacity(cap.min(4096)),
            entry_capacity: cap,
            byte_budget,
            bytes: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            bypassed: 0,
        }
    }

    fn get(&mut self, key: &[u8; 32]) -> Option<std::sync::Arc<[u8]>> {
        if let Some(v) = self.entries.get(key) {
            self.hits += 1;
            let shared = std::sync::Arc::clone(v);
            // SIEVE lazy promotion: set the visited bit, do not
            // reorder. Linear slot scan is bounded by entry capacity
            // (default 1024) and scans newest-first.
            for slot in self.order.iter_mut().rev() {
                if &slot.0 == key {
                    slot.1 = true;
                    break;
                }
            }
            Some(shared)
        } else {
            self.misses += 1;
            None
        }
    }

    /// Insert `value`; returns `false` when the value exceeds the
    /// byte budget (bypass — the caller still uses the value, it
    /// just never enters the cache).
    fn insert(&mut self, key: [u8; 32], value: std::sync::Arc<[u8]>) -> bool {
        let vbytes = value.len();
        if vbytes > self.byte_budget {
            self.bypassed += 1;
            return false;
        }
        if let Some(old) = self.insert_entry(key, value) {
            // Replace-in-place keeps the queue position (refreshing a
            // known drop's bytes is not a recency event).
            self.bytes -= old.len();
        } else {
            self.order.push_back((key, false));
        }
        self.bytes += vbytes;
        self.evict_until_fits();
        true
    }

    fn insert_entry(
        &mut self,
        key: [u8; 32],
        value: std::sync::Arc<[u8]>,
    ) -> Option<std::sync::Arc<[u8]>> {
        let prev = self.entries.insert(key, value);
        if prev.is_some() {
            for slot in self.order.iter_mut().rev() {
                if slot.0 == key {
                    slot.1 = true;
                    break;
                }
            }
        }
        prev
    }

    fn evict_until_fits(&mut self) {
        // SIEVE hand from the oldest entry: visited -> clear bit and
        // rotate to newest; unvisited -> evict. Amortized O(1): each
        // rotation clears a bit only a hit can set again.
        while self.bytes > self.byte_budget || self.entries.len() > self.entry_capacity {
            let Some((key, visited)) = self.order.pop_front() else {
                break;
            };
            if visited {
                self.order.push_back((key, false));
            } else if let Some(v) = self.entries.remove(&key) {
                self.bytes -= v.len();
                self.evictions += 1;
            }
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn stats(&self) -> CacheStats {
        CacheStats {
            hits: self.hits,
            misses: self.misses,
            evictions: self.evictions,
            bypassed: self.bypassed,
            entries: self.entries.len(),
            bytes: self.bytes,
            byte_budget: self.byte_budget,
            entry_capacity: self.entry_capacity,
        }
    }
}

impl CachedSlabStore {
    /// Wrap `inner` with the given entry capacity and byte budget.
    #[must_use]
    pub fn with_bounds(inner: SlabStore, entry_capacity: usize, byte_budget: usize) -> Self {
        Self::with_frame_budget(
            inner,
            entry_capacity,
            byte_budget,
            DEFAULT_FRAME_CACHE_BYTES,
        )
    }

    /// [`Self::with_bounds`] plus an explicit frame-cache byte budget
    /// (see [`DEFAULT_FRAME_CACHE_BYTES`]).
    #[must_use]
    pub fn with_frame_budget(
        inner: SlabStore,
        entry_capacity: usize,
        byte_budget: usize,
        frame_byte_budget: usize,
    ) -> Self {
        Self::with_inner(
            InnerStore::Local(inner),
            entry_capacity,
            byte_budget,
            frame_byte_budget,
        )
    }

    /// Wrap a positioned-reader slab set (manifest-only / network-first
    /// images) with the same drop and seekable-frame caches as
    /// [`Self::with_frame_budget`]. Payload bytes are fetched on demand
    /// through the set's positioned readers; the decoded-drop and
    /// frame-decode paths are unchanged.
    #[must_use]
    pub fn with_remote_frame_budget(
        inner: PagedSlabSet,
        entry_capacity: usize,
        byte_budget: usize,
        frame_byte_budget: usize,
    ) -> Self {
        Self::with_inner(
            InnerStore::Remote(inner),
            entry_capacity,
            byte_budget,
            frame_byte_budget,
        )
    }

    /// Wrap a local slab store and a remote positioned-reader set
    /// together: local slabs resolve first, then remote ones. Used by
    /// manifest-only opens where some slabs still have local sidecars.
    #[must_use]
    pub fn with_local_and_remote_frame_budget(
        local: SlabStore,
        remote: PagedSlabSet,
        entry_capacity: usize,
        byte_budget: usize,
        frame_byte_budget: usize,
    ) -> Self {
        Self::with_inner(
            InnerStore::Mixed { local, remote },
            entry_capacity,
            byte_budget,
            frame_byte_budget,
        )
    }

    fn with_inner(
        inner: InnerStore,
        entry_capacity: usize,
        byte_budget: usize,
        frame_byte_budget: usize,
    ) -> Self {
        // 256 KiB frames: an entry per 128 KiB of budget (half a
        // frame, so partially-used budgets still hold whole frames),
        // clamped to a sane range.
        let frame_entries = (frame_byte_budget / (128 * 1024)).clamp(16, 1024);
        Self {
            inner,
            cache: Mutex::new(SieveCache::new(entry_capacity, byte_budget)),
            frames: Mutex::new(SieveCache::new(frame_entries, frame_byte_budget)),
            footers: Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// Wrap `inner` with a cache of the given capacity (in entries)
    /// and the default byte budget.
    #[must_use]
    pub fn new(inner: SlabStore, capacity: usize) -> Self {
        Self::with_bounds(inner, capacity, DEFAULT_CACHE_BYTES)
    }

    /// Wrap `inner` with the default capacity and byte budget.
    #[must_use]
    pub fn with_default_capacity(inner: SlabStore) -> Self {
        Self::new(inner, DEFAULT_CACHE_CAPACITY)
    }

    /// Fetch `drop_id`'s plaintext as a shared, zero-copy handle.
    ///
    /// Cache hits are an `Arc` refcount bump. Misses fetch from the
    /// inner store and insert; a plaintext larger than the byte
    /// budget is returned but not cached (bypass). Use this on hot
    /// read paths (windowed reads, mount); use
    /// [`Self::plaintext_for`] only when an owned `Vec` is truly
    /// needed.
    pub fn decoded(&self, drop_id: &[u8; 32]) -> Option<Result<std::sync::Arc<[u8]>, CoreError>> {
        {
            let mut cache = self.cache.lock().expect("cache mutex poisoned");
            if let Some(hit) = cache.get(drop_id) {
                return Some(Ok(hit));
            }
        }
        self.decoded_fetch_insert(drop_id)
    }

    /// The known-miss path: fetch from inner (cache lock dropped
    /// during the decompress so concurrent readers of other drops
    /// proceed) and insert. Callers that have ALREADY looked the
    /// drop up and missed use this instead of `decoded` — a second
    /// lookup would count the same cold read as two misses.
    fn decoded_fetch_insert(
        &self,
        drop_id: &[u8; 32],
    ) -> Option<Result<std::sync::Arc<[u8]>, CoreError>> {
        let plaintext = self.inner.plaintext_for(drop_id)?;
        match plaintext {
            Ok(bytes) => {
                let shared: std::sync::Arc<[u8]> = bytes.into();
                let mut cache = self.cache.lock().expect("cache mutex poisoned");
                cache.insert(*drop_id, std::sync::Arc::clone(&shared));
                Some(Ok(shared))
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Decompress only `[off, off+len)` of `drop_id`'s plaintext.
    ///
    /// Cache hits slice the resident full-drop `Arc` (zero decode).
    /// Misses on seekable drops decode only the covering container
    /// frames (never cached — windowed traffic would thrash the
    /// byte budget). Misses on non-seekable drops decode the full
    /// drop, insert it, and slice, so repeat windows on the same
    /// drop are cheap.
    pub fn decoded_range(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        {
            let mut cache = self.cache.lock().expect("cache mutex poisoned");
            if let Some(hit) = cache.get(drop_id) {
                let total = hit.len() as u64;
                return Some(if off > total || off + len as u64 > total {
                    Err(CoreError::Corrupt {
                        reason: format!(
                            "decoded_range [{off}, {}) outside drop length {total}",
                            off + len as u64
                        ),
                    })
                } else {
                    Ok(hit[off as usize..off as usize + len].to_vec())
                });
            }
        }
        if self.inner.drop_is_seekable(drop_id) == Some(true) {
            return self.cached_frame_range(drop_id, off, len);
        }
        // Non-seekable: full decode (populating the cache), then slice.
        match self.decoded_fetch_insert(drop_id)? {
            Ok(full) => {
                let total = full.len() as u64;
                Some(if off > total || off + len as u64 > total {
                    Err(CoreError::Corrupt {
                        reason: format!(
                            "decoded_range [{off}, {}) outside drop length {total}",
                            off + len as u64
                        ),
                    })
                } else {
                    Ok(full[off as usize..off as usize + len].to_vec())
                })
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Zero-copy ranged decode: writes the requested range directly
    /// into `buf` and returns the number of bytes written.
    /// `len = min(buf.len(), bytes_available in drop)`. On decode
    /// error or out-of-bounds off/len, returns `Err(CoreError)`;
    /// `buf` is left in an unspecified state on error (callers that
    /// care should not read it). Prefer `read_at_into` from the reader
    /// surface — this is the slab-cache internal.
    pub fn decoded_range_into(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        buf: &mut [u8],
    ) -> Option<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Some(Ok(0));
        }
        let want = buf.len();
        // Full-drop cache hit — slice the resident Arc directly into
        // caller's buffer (refcount bump on hit, no decode, no alloc).
        {
            let mut cache = self.cache.lock().expect("cache mutex poisoned");
            if let Some(hit) = cache.get(drop_id) {
                let total = hit.len() as u64;
                return Some(if off >= total {
                    Ok(0)
                } else {
                    let avail = usize::try_from(total - off).unwrap_or(0).min(want);
                    buf[..avail].copy_from_slice(&hit[off as usize..off as usize + avail]);
                    Ok(avail)
                });
            }
        }
        self.decoded_range_into_after_miss(drop_id, off, buf)
    }

    /// [`Self::decoded_range_into`] for a caller that has already
    /// looked the drop up and missed (no second miss counted).
    fn decoded_range_into_after_miss(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        buf: &mut [u8],
    ) -> Option<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Some(Ok(0));
        }
        let want = buf.len();
        if self.inner.drop_is_seekable(drop_id) == Some(true) {
            return self.cached_frame_range_into(drop_id, off, buf);
        }
        // Non-seekable: full decode (populating the cache), then
        // slice directly into the caller's buffer.
        match self.decoded_fetch_insert(drop_id)? {
            Ok(full) => {
                let total = full.len() as u64;
                Some(if off >= total {
                    Ok(0)
                } else {
                    let avail = usize::try_from(total - off).unwrap_or(0).min(want);
                    buf[..avail].copy_from_slice(&full[off as usize..off as usize + avail]);
                    Ok(avail)
                })
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Plaintext bytes for `[off, off + len)` of `drop_id`, sharing
    /// the cached decoded drop on a hit (`Arc` refcount bump, no
    /// copy); a miss decodes the drop and populates the cache.
    #[must_use]
    pub fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<crate::slab_source::PlaintextSlice<'a>, CoreError>> {
        use crate::slab_source::PlaintextSlice;
        {
            let mut cache = self.cache.lock().expect("cache mutex poisoned");
            if let Some(hit) = cache.get(drop_id) {
                let total = hit.len() as u64;
                let avail = if off >= total {
                    0
                } else {
                    usize::try_from((total - off).min(len as u64)).unwrap_or(0)
                };
                let start = usize::try_from(off).unwrap_or(usize::MAX).min(hit.len());
                return Some(Ok(PlaintextSlice::Shared {
                    arc: hit,
                    start,
                    len: avail,
                }));
            }
        }
        let mut buf = vec![0u8; len];
        match self.decoded_range_into_after_miss(drop_id, off, &mut buf)? {
            Ok(n) => {
                buf.truncate(n);
                Some(Ok(PlaintextSlice::Owned(buf)))
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Parsed seekable footer for `drop_id`'s window, memoized in the
    /// footer cache. On a miss the footer is parsed from the window:
    /// zero-copy for local slabs; a ranged read of the 10-byte tail
    /// plus the entry table for remote slabs (no frame payload bytes).
    fn window_footer(
        &self,
        drop_id: &[u8; 32],
        window: &WindowReader<'_>,
    ) -> Result<std::sync::Arc<crate::seekable::SeekFooter>, CoreError> {
        {
            let mut footers = self.footers.lock().expect("footer cache poisoned");
            if let Some(hit) = footers.get(drop_id) {
                return Ok(std::sync::Arc::clone(hit));
            }
        }
        let parsed = std::sync::Arc::new(match window {
            WindowReader::Slice(raw) => crate::seekable::parse_footer(raw)?,
            WindowReader::Remote { .. } => parse_remote_window_footer(window)?,
        });
        let mut footers = self.footers.lock().expect("footer cache poisoned");
        if footers.len() >= 4096 {
            footers.clear();
        }
        footers.insert(*drop_id, std::sync::Arc::clone(&parsed));
        Ok(parsed)
    }

    /// Zero-copy ranged decode for SEEKABLE drops through the frame
    /// cache. Edge frames are sliced; interior frames are decoded
    /// once and copied into `buf` (frame cache retains them for
    /// repeats).
    fn cached_frame_range_into(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        buf: &mut [u8],
    ) -> Option<Result<usize, CoreError>> {
        let (window, record) = match self.inner.window_reader(drop_id)? {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let footer = match self.window_footer(drop_id, &window) {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        let total = footer.total_uncomp();
        if off > total {
            return Some(Err(CoreError::Corrupt {
                reason: format!(
                    "decoded_range_into [{off}, {}) outside drop length {total}",
                    off + buf.len() as u64
                ),
            }));
        }
        let want = buf.len();
        let avail_total = usize::try_from(total - off).unwrap_or(0).min(want);
        let first = footer.frame_containing(off);
        let mut written = 0usize;
        let mut comp_pos = u64::try_from(footer.compressed_offset_of(first)).unwrap_or(u64::MAX);
        let mut cum = footer.uncomp_offset(first);
        for i in first..footer.uncomp_lens.len() {
            let uncomp_len = footer.uncomp_lens[i];
            let comp_len = footer.comp_lens[i] as usize;

            let key = crate::seekable::frame_key(drop_id, i as u32);
            let decoded = {
                let mut frames = self.frames.lock().expect("frame cache poisoned");
                if let Some(hit) = frames.get(&key) {
                    hit
                } else {
                    drop(frames);
                    let frame_bytes = match window.read_at(comp_pos, comp_len) {
                        Ok(bytes) => bytes,
                        Err(e) => return Some(Err(e)),
                    };
                    crate::seekable::count_frame_decode();
                    let decoded_vec = match crate::codec::decompress(
                        record.representation.codec,
                        frame_bytes.as_ref(),
                        uncomp_len,
                    ) {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    if let Err(e) = footer.verify_frame_plaintext(i, &decoded_vec) {
                        return Some(Err(e));
                    }
                    let decoded: std::sync::Arc<[u8]> = decoded_vec.into();
                    let mut frames = self.frames.lock().expect("frame cache poisoned");
                    frames.insert(key, std::sync::Arc::clone(&decoded));
                    decoded
                }
            };

            let frame_avail = usize::try_from(footer.uncomp_lens[i] as u64).unwrap_or(0);
            let slice_from = off.saturating_sub(cum) as usize;
            let slice_to_unclamped = (off + want as u64)
                .saturating_sub(cum)
                .min(u64::from(uncomp_len));
            let slice_to = slice_to_unclamped as usize;
            let take = slice_to
                .saturating_sub(slice_from)
                .min(frame_avail.saturating_sub(slice_from));
            if take == 0 {
                break;
            }
            buf[written..written + take].copy_from_slice(&decoded[slice_from..slice_from + take]);
            written += take;
            if written >= avail_total {
                break;
            }
            comp_pos += comp_len as u64;
            cum += u64::from(uncomp_len);
        }
        Some(Ok(written))
    }

    /// Ranged decode for SEEKABLE drops through the frame cache.
    ///
    /// Covering frames resolve from the frame SIEVE cache; misses
    /// decode one frame (256 KiB bound) and insert. Edge frames are
    /// sliced, so the output is exactly `[off, off+len)`.
    fn cached_frame_range(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        let (window, record) = match self.inner.window_reader(drop_id)? {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let footer = match self.window_footer(drop_id, &window) {
            Ok(f) => f,
            Err(e) => return Some(Err(e)),
        };
        let total = footer.total_uncomp();
        if off > total || off + len as u64 > total {
            return Some(Err(CoreError::Corrupt {
                reason: format!(
                    "decoded_range [{off}, {}) outside drop length {total}",
                    off + len as u64
                ),
            }));
        }
        let first = footer.frame_containing(off);
        let mut out = Vec::with_capacity(len);
        let mut comp_pos = u64::try_from(footer.compressed_offset_of(first)).unwrap_or(u64::MAX);
        let mut cum = footer.uncomp_offset(first);
        for i in first..footer.uncomp_lens.len() {
            let uncomp_len = footer.uncomp_lens[i];
            let comp_len = footer.comp_lens[i] as usize;

            let key = crate::seekable::frame_key(drop_id, i as u32);
            let decoded = {
                let mut frames = self.frames.lock().expect("frame cache poisoned");
                if let Some(hit) = frames.get(&key) {
                    hit
                } else {
                    // Decode outside the lock so concurrent readers of
                    // other frames proceed.
                    drop(frames);
                    let frame_bytes = match window.read_at(comp_pos, comp_len) {
                        Ok(bytes) => bytes,
                        Err(e) => return Some(Err(e)),
                    };
                    crate::seekable::count_frame_decode();
                    let decoded_vec = match crate::codec::decompress(
                        record.representation.codec,
                        frame_bytes.as_ref(),
                        uncomp_len,
                    ) {
                        Ok(v) => v,
                        Err(e) => return Some(Err(e)),
                    };
                    if let Err(e) = footer.verify_frame_plaintext(i, &decoded_vec) {
                        return Some(Err(e));
                    }
                    let decoded: std::sync::Arc<[u8]> = decoded_vec.into();
                    let mut frames = self.frames.lock().expect("frame cache poisoned");
                    frames.insert(key, std::sync::Arc::clone(&decoded));
                    decoded
                }
            };

            let slice_from = off.saturating_sub(cum) as usize;
            let slice_to = ((off + len as u64) - cum).min(u64::from(uncomp_len)) as usize;
            out.extend_from_slice(&decoded[slice_from..slice_to]);
            if cum + u64::from(uncomp_len) >= off + len as u64 {
                break;
            }
            comp_pos += comp_len as u64;
            cum += u64::from(uncomp_len);
        }
        Some(Ok(out))
    }

    /// Fetch `drop_id`'s plaintext as an owned `Vec`.
    ///
    /// Convenience over [`Self::decoded`] for callers outside the
    /// hot path — every call pays one copy.
    #[must_use]
    pub fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        match self.decoded(drop_id)? {
            Ok(shared) => Some(Ok(shared.to_vec())),
            Err(e) => Some(Err(e)),
        }
    }

    /// Snapshot of cache counters (hits/misses/evictions/bypasses,
    /// current bytes/entries vs budgets).
    #[must_use]
    pub fn cache_stats(&self) -> CacheStats {
        self.cache.lock().expect("cache mutex poisoned").stats()
    }

    /// Number of entries currently cached.
    #[must_use]
    pub fn cache_len(&self) -> usize {
        self.cache.lock().expect("cache mutex poisoned").len()
    }

    /// Cache capacity (in entries).
    #[must_use]
    pub fn cache_capacity(&self) -> usize {
        self.cache
            .lock()
            .expect("cache mutex poisoned")
            .entry_capacity
    }

    /// Delegate slab count to the inner store.
    #[must_use]
    pub fn slab_count(&self) -> usize {
        self.inner.slab_count()
    }

    /// Delegate drop count to the inner store.
    #[must_use]
    pub fn drop_count(&self) -> usize {
        self.inner.drop_count()
    }

    /// Every drop id held by the backing store (local slabs, remote
    /// paged slabs, or both), sorted and deduplicated.
    #[must_use]
    pub fn drop_ids(&self) -> Vec<[u8; 32]> {
        let mut ids = self.inner.drop_ids();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Whether the backing store has a record for `drop_id`.
    #[must_use]
    pub fn contains(&self, drop_id: &[u8; 32]) -> bool {
        self.inner.contains(drop_id)
    }

    /// Install the dictionary table (`class_id` → dictionary bytes)
    /// into every backing half.
    pub fn set_dictionaries(&mut self, dictionaries: HashMap<u8, Vec<u8>>) {
        self.inner.set_dictionaries(dictionaries);
    }

    /// Install version-3 warm-start prefix sources into every backing
    /// half.
    pub fn set_prefix_sources(
        &mut self,
        sources: HashMap<u8, crate::dictionary_section::PrefixSource>,
    ) {
        self.inner.set_prefix_sources(sources);
    }

    /// Resolve `section`'s dictionary entries through this store and
    /// install the dictionary table and version-3 prefix sources.
    ///
    /// Version-2/3 dictionary drops are decoded through the backing
    /// store (local or remote) and verified against their `DropId`;
    /// version-1 inline entries install unchanged.
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] when a referenced dictionary drop is
    /// missing, cannot be decoded, or fails its `DropId` verification;
    /// [`CoreError::UnsupportedFeature`] for an unknown version-3
    /// codec.
    pub fn install_dictionaries(
        &mut self,
        section: &crate::dictionary_section::ParsedDictionarySection,
    ) -> Result<(), CoreError> {
        let resolved =
            crate::dictionary_section::resolve_dictionary_section(section, &|drop_id| {
                self.plaintext_for(drop_id)
            })?;
        let map: HashMap<u8, Vec<u8>> = resolved
            .dictionaries
            .into_iter()
            .map(|d| (d.class_id, d.data))
            .collect();
        let prefixes: HashMap<u8, crate::dictionary_section::PrefixSource> = resolved
            .prefix_sources
            .into_iter()
            .map(|p| (p.class_id, p))
            .collect();
        self.set_dictionaries(map);
        self.set_prefix_sources(prefixes);
        Ok(())
    }
}

impl crate::slab_source::SlabSource for CachedSlabStore {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, crate::CoreError>> {
        CachedSlabStore::plaintext_for(self, drop_id)
    }
    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<crate::slab_source::PlaintextSlice<'a>, crate::CoreError>> {
        CachedSlabStore::slice_plaintext(self, drop_id, off, len)
    }
    /// Seekable/zero-copy fast path over the inherent method; every
    /// other source falls back to the trait's decode-and-copy
    /// default. One seekable implementation, two views.
    fn decoded_range_into(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        buf: &mut [u8],
    ) -> Option<Result<usize, crate::CoreError>> {
        CachedSlabStore::decoded_range_into(self, drop_id, off, buf)
    }
    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, crate::CoreError>> {
        self.inner.decode_slice_to_file(drop_id, off, len, file)
    }
    fn slab_count(&self) -> usize {
        self.slab_count()
    }
    fn drop_count(&self) -> usize {
        self.drop_count()
    }
}

// 0.3.93's `CachedSlabStore` (and through it `ImageReader` /
// `FileReader`) was `UnwindSafe` + `RefUnwindSafe` by auto derivation.
// The remote backend holds `Arc<dyn PositionedReader>`, and trait
// objects do not get unwind-safe auto impls even when the trait is
// `Send + Sync`, so the 0.3.93 guarantee is restated explicitly rather
// than silently dropped. It holds because every interior-mutable cell
// in the store is a `Mutex` (a poisoned lock panics on the next use
// instead of exposing a broken invariant), the slab sources are
// immutable, and a `PositionedReader` — being `Send + Sync` — can only
// mutate through thread-safe shared-state primitives, which are
// themselves `RefUnwindSafe`. A panic can therefore never leave the
// store usable-but-inconsistent. Pinned by the auto-trait test in
// `read::tests` and by `cargo semver-checks` against the published crate.
impl std::panic::UnwindSafe for CachedSlabStore {}
impl std::panic::RefUnwindSafe for CachedSlabStore {}

#[cfg(test)]
mod tests {
    use super::*;

    fn arc(bytes: &[u8]) -> std::sync::Arc<[u8]> {
        std::sync::Arc::from(bytes.to_vec())
    }

    /// A minimal one-drop slab store: 8 KiB of 0xCD, LZ4-compressed,
    /// with the slab header + one drop record built by hand (the cache
    /// lives inside limnifs-core, so tests cannot call limnifs-write).
    fn tiny_slab_store() -> (SlabStore, [u8; 32], Vec<u8>) {
        let plaintext = vec![0xCDu8; 8192];
        let drop_id = crate::merkle::hash_section(&plaintext);
        let compressed = crate::codec::compress(crate::codec::CODEC_LZ4, &plaintext).expect("lz4");

        // Build a minimal slab: header + drop record + window.
        let mut slab_bytes = Vec::new();
        slab_bytes.extend_from_slice(b"LIM1");
        slab_bytes.extend_from_slice(&1u16.to_le_bytes()); // format version
                                                           // SlabId: ordinal 0, content hash = drop_id (any 32 bytes).
        slab_bytes.extend_from_slice(&[0u8; 8]); // ordinal u64 LE = 0
        slab_bytes.extend_from_slice(&drop_id);
        let total_len: u64 = 56 + 50 + compressed.len() as u64; // header + drop record + window
        slab_bytes.extend_from_slice(&total_len.to_le_bytes());
        slab_bytes.push(0x00); // ec_descriptor
        slab_bytes.push(0x00); // crypto_hint
                               // Drop record (49 bytes): drop_id + plaintext_len(u32) +
                               // codec(u8) + aead(u8) + ec(u8) + swi(u8) + offset(u32) +
                               // len(u32) + dict_id(u8).
        slab_bytes.extend_from_slice(&drop_id);
        slab_bytes.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        slab_bytes.push(crate::codec::CODEC_LZ4);
        slab_bytes.push(0x00);
        slab_bytes.push(0x00);
        slab_bytes.push(0x00);
        slab_bytes.extend_from_slice(&0u32.to_le_bytes()); // offset
        slab_bytes.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        slab_bytes.push(crate::drop_record::NO_DICT);
        slab_bytes.push(0x00); // flags
                               // Window.
        slab_bytes.extend_from_slice(&compressed);

        let store = SlabStore::from_bytes(vec![slab_bytes]).expect("slab parses");
        (store, drop_id, plaintext)
    }

    #[test]
    fn cached_slab_store_enumerates_and_contains_drops() {
        let (store, drop_id, _plaintext) = tiny_slab_store();
        let cached = CachedSlabStore::with_default_capacity(store);
        assert_eq!(cached.drop_ids(), vec![drop_id]);
        assert!(cached.contains(&drop_id));
        assert!(!cached.contains(&[0xAB; 32]));
    }

    #[test]
    fn cached_slab_store_installs_dictionary_sections() {
        use crate::dictionary_section::{
            Dictionary, DictionaryRef, DictionarySection, ParsedDictionarySection,
        };
        let (store, drop_id, _plaintext) = tiny_slab_store();
        let mut cached = CachedSlabStore::with_default_capacity(store);

        // Version 1: inline bytes install unchanged.
        let inline = ParsedDictionarySection::Inline(DictionarySection {
            version: 1,
            dicts: vec![Dictionary {
                codec_id: crate::codec::CODEC_ZSTD,
                class_id: 2,
                data: vec![0x42; 64],
            }],
        });
        cached
            .install_dictionaries(&inline)
            .expect("inline dictionaries install");

        // Version 2: the dictionary drop resolves through the store
        // and is verified against its DropId.
        let by_drop = ParsedDictionarySection::ByDropId(vec![DictionaryRef {
            codec_id: crate::codec::CODEC_ZSTD,
            class_id: 2,
            drop_id,
        }]);
        cached
            .install_dictionaries(&by_drop)
            .expect("drop-referenced dictionary resolves");

        // A missing dictionary drop fails closed.
        let missing = ParsedDictionarySection::ByDropId(vec![DictionaryRef {
            codec_id: crate::codec::CODEC_ZSTD,
            class_id: 2,
            drop_id: [0xAB; 32],
        }]);
        let err = cached
            .install_dictionaries(&missing)
            .expect_err("missing dictionary drop must fail");
        assert!(
            err.to_string().contains("not present in any slab"),
            "got: {err}"
        );
    }

    #[test]
    fn sieve_entry_cap_evicts_oldest_unvisited() {
        let mut cache = SieveCache::new(2, DEFAULT_CACHE_BYTES);
        assert!(cache.insert([1; 32], arc(&[0xAA])));
        assert!(cache.insert([2; 32], arc(&[0xBB])));
        assert!(cache.insert([3; 32], arc(&[0xCC])));
        // [1;32] was never visited — SIEVE evicts it first.
        assert!(!cache.entries.contains_key(&[1; 32]));
        assert!(cache.entries.contains_key(&[2; 32]));
        assert!(cache.entries.contains_key(&[3; 32]));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.evictions, 1);
    }

    #[test]
    fn sieve_visit_survives_scan() {
        // The scan-resistance property: touching an entry before a
        // burst of new inserts keeps it resident.
        let mut cache = SieveCache::new(2, DEFAULT_CACHE_BYTES);
        assert!(cache.insert([1; 32], arc(&[0xAA])));
        assert!(cache.insert([2; 32], arc(&[0xBB])));
        let hit = cache.get(&[1; 32]).expect("hit");
        assert_eq!(&*hit, &[0xAA]);
        assert!(cache.insert([3; 32], arc(&[0xCC])));
        // [2;32] unvisited evicts; visited [1;32] survives.
        assert!(cache.entries.contains_key(&[1; 32]));
        assert!(!cache.entries.contains_key(&[2; 32]));
        assert!(cache.entries.contains_key(&[3; 32]));
        assert!(cache.stats().hits >= 1);
    }

    #[test]
    fn sieve_byte_budget_evicts_until_fits() {
        let mut cache = SieveCache::new(100, 100);
        assert!(cache.insert([1; 32], arc(&[0x41; 40])));
        assert!(cache.insert([2; 32], arc(&[0x42; 40])));
        // Budget 100: inserting a third 40-byte entry must evict
        // until bytes <= 100.
        assert!(cache.insert([3; 32], arc(&[0x43; 40])));
        assert!(cache.bytes <= 100, "bytes {} over budget", cache.bytes);
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn sieve_oversized_value_bypasses() {
        let mut cache = SieveCache::new(100, 64);
        assert!(cache.insert([1; 32], arc(&[0xAA])));
        // A value bigger than the whole budget: returned usable but
        // never inserted, and the existing entry survives.
        assert!(!cache.insert([9; 32], arc(&[0xEE; 65])));
        assert!(cache.entries.contains_key(&[1; 32]));
        assert!(!cache.entries.contains_key(&[9; 32]));
        assert_eq!(cache.bypassed, 1);
    }

    #[test]
    fn sieve_replace_updates_value_without_growing() {
        let mut cache = SieveCache::new(2, DEFAULT_CACHE_BYTES);
        assert!(cache.insert([1; 32], arc(&[0xAA; 10])));
        assert!(cache.insert([1; 32], arc(&[0xBB; 20])));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.bytes, 20);
        assert_eq!(&*cache.entries[&[1; 32]], &[0xBB; 20]);
    }

    #[test]
    fn cached_slab_store_round_trips_against_slab_store() {
        // Build a tiny image so we have a real SlabStore with at
        // least one drop.
        let (store, drop_id, plaintext) = tiny_slab_store();
        let cached = CachedSlabStore::with_default_capacity(store);

        // First call: cache miss.
        let pt1 = cached
            .plaintext_for(&drop_id)
            .expect("drop exists")
            .expect("decompress ok");
        assert_eq!(pt1, plaintext);
        assert_eq!(cached.cache_len(), 1, "first call should populate cache");
        let stats = cached.cache_stats();
        assert_eq!((stats.misses, stats.hits), (1, 0), "first call is a miss");

        // Second call: cache hit, same plaintext.
        let pt2 = cached
            .plaintext_for(&drop_id)
            .expect("drop exists")
            .expect("decompress ok");
        assert_eq!(pt2, plaintext);
        assert_eq!(cached.cache_len(), 1, "second call should hit, not insert");
        let stats = cached.cache_stats();
        assert_eq!(
            (stats.misses, stats.hits),
            (1, 1),
            "second call must hit the cache, not decode again"
        );
    }
}
