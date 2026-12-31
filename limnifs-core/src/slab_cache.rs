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
use crate::inode::{ContentHandle, Inode};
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
    /// A shared handle to one store of a base-resolved chain (#656):
    /// the cache logic is identical to `Local`, but the store is
    /// owned elsewhere (the chain) so its base resolver stays valid.
    Shared(std::sync::Arc<SlabStore>),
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
#[derive(Clone, Copy)]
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

    /// Best-effort [`WindowReader::read_at`] for speculative prefetch
    /// (#611): returns `Ok(None)` when a remote page fetch is refused
    /// by the fetch budget.
    fn try_read_at<'s>(&'s self, off: u64, len: usize) -> Result<Option<Cow<'s, [u8]>>, CoreError> {
        match self {
            Self::Slice(raw) => {
                let start = usize::try_from(off).map_err(|_| CoreError::Corrupt {
                    reason: format!("window offset {off} exceeds usize"),
                })?;
                let end = start.checked_add(len).ok_or_else(|| CoreError::Corrupt {
                    reason: format!("window read offset {off} + length {len} overflows usize"),
                })?;
                raw.get(start..end)
                    .map(|slice| Some(Cow::Borrowed(slice)))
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
                slab.try_read_at(abs, len).map(|opt| opt.map(Cow::Owned))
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

/// Best-effort [`parse_remote_window_footer`] for speculative
/// prefetch (#611): the two footer reads go through the soft-budget
/// window reader. `Ok(None)` means the fetch budget refused one of
/// them (the budget is left untouched for that read).
fn try_parse_remote_window_footer(
    window: &WindowReader<'_>,
) -> Result<Option<crate::seekable::SeekFooter>, CoreError> {
    const TAIL_LEN: usize = 10;
    let total = window.len();
    if total < 18 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: length {total} too small for one frame entry + footer"
            ),
        });
    }
    let tail_bytes = match window.try_read_at(total - 10, TAIL_LEN)? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };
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
    let footer_bytes = match window.try_read_at(total - footer_len, footer_len_us)? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };
    if footer_bytes.len() != footer_len_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: footer truncated ({} of {footer_len_us} bytes)",
                footer_bytes.len()
            ),
        });
    }
    crate::seekable::parse_footer_suffix(total, footer_bytes.as_ref()).map(Some)
}

impl InnerStore {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        match self {
            Self::Local(store) => store.plaintext_for(drop_id),
            Self::Shared(store) => store.plaintext_for(drop_id),
            Self::Remote(set) => set.plaintext_for(drop_id),
            Self::Mixed { local, remote } => local
                .plaintext_for(drop_id)
                .or_else(|| remote.plaintext_for(drop_id)),
        }
    }

    fn drop_is_seekable(&self, drop_id: &[u8; 32]) -> Option<bool> {
        match self {
            Self::Local(store) => store.drop_is_seekable(drop_id),
            Self::Shared(store) => store.drop_is_seekable(drop_id),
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
            Self::Shared(store) => store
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
            Self::Shared(store) => SlabStore::decode_slice_to_file(store, drop_id, off, len, file),
            // Remote slabs have no direct-to-file streaming fast path;
            // callers fall back to `slice_plaintext`, which fetches and
            // decodes through the same paged path as local reads.
            Self::Remote(_) | Self::Mixed { .. } => None,
        }
    }

    fn slab_count(&self) -> usize {
        match self {
            Self::Local(store) => store.slab_count(),
            Self::Shared(store) => store.slab_count(),
            Self::Remote(set) => set.slab_count(),
            Self::Mixed { local, remote } => local.slab_count() + remote.slab_count(),
        }
    }

    fn drop_count(&self) -> usize {
        match self {
            Self::Local(store) => store.drop_count(),
            Self::Shared(store) => store.drop_count(),
            Self::Remote(set) => set.drop_count(),
            Self::Mixed { local, remote } => local.drop_count() + remote.drop_count(),
        }
    }

    fn drop_ids(&self) -> Vec<[u8; 32]> {
        match self {
            Self::Local(store) => store.drop_index_keys().copied().collect(),
            Self::Shared(store) => store.drop_index_keys().copied().collect(),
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
            Self::Shared(store) => store.contains(drop_id),
            Self::Remote(set) => set.contains(drop_id),
            Self::Mixed { local, remote } => local.contains(drop_id) || remote.contains(drop_id),
        }
    }

    fn set_dictionaries(&mut self, dictionaries: HashMap<u8, Vec<u8>>) {
        match self {
            Self::Local(store) => store.set_dictionaries(dictionaries),
            // Shared chain members installed their dictionaries before
            // being shared (the resolver chain owns them).
            Self::Shared(_) => {}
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
            Self::Shared(_) => {}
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
    /// window). Bounded by entry count AND total heap bytes (footers
    /// are ~12-48 B/frame, so a hostile container's footer can dwarf
    /// its window; a count-only cap is not a memory bound).
    footers: Mutex<FooterCache>,
    /// Frame-level cache for SEEKABLE drops. Windowed traffic would
    /// thrash a full-drop cache (one 19.5 MiB drop evicts
    /// everything), but 256 KiB frames fit a working set: repeat
    /// windows become refcount bumps instead of re-decodes.
    frames: Mutex<SieveCache>,
    /// Bounded readahead: maximum number of upcoming remote frames
    /// (seekable drops) or drops (non-seekable drops) to prefetch after
    /// a file read. `0` (the default) disables prefetch; set from
    /// [`crate::read::RemoteFetchBudget::remote_prefetch_frames`].
    remote_prefetch_frames: usize,
    /// Bound on concurrent fetched units during readahead prefetch
    /// (#660): at most this many frames/drops are fetched in parallel.
    /// `1` keeps prefetch sequential. Set from
    /// [`crate::read::RemoteFetchBudget::prefetch_concurrency`].
    remote_prefetch_concurrency: usize,
}

/// Bounded cache of parsed seekable-container footers. Cleared
/// wholesale when adding an entry would exceed the entry-count cap or
/// the byte budget; a single footer larger than the byte budget is
/// returned to the caller but never cached.
struct FooterCache {
    entries: std::collections::HashMap<[u8; 32], std::sync::Arc<crate::seekable::SeekFooter>>,
    bytes: usize,
    byte_budget: usize,
}

impl FooterCache {
    const MAX_ENTRIES: usize = 4096;

    fn new(byte_budget: usize) -> Self {
        Self {
            entries: std::collections::HashMap::new(),
            bytes: 0,
            byte_budget,
        }
    }

    fn get(&self, key: &[u8; 32]) -> Option<std::sync::Arc<crate::seekable::SeekFooter>> {
        self.entries.get(key).cloned()
    }

    fn insert(&mut self, key: [u8; 32], footer: std::sync::Arc<crate::seekable::SeekFooter>) {
        let size = footer.heap_bytes();
        if self.entries.len() >= Self::MAX_ENTRIES
            || self.bytes.saturating_add(size) > self.byte_budget
        {
            self.entries.clear();
            self.bytes = 0;
        }
        if size > self.byte_budget {
            return;
        }
        if let Some(old) = self.entries.insert(key, footer) {
            self.bytes = self.bytes.saturating_sub(old.heap_bytes());
        }
        self.bytes += size;
    }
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

    /// Whether `key` is currently resident, without counting a hit or
    /// touching the SIEVE visited bit (used by readahead prefetch to
    /// skip already-cached units).
    fn contains(&self, key: &[u8; 32]) -> bool {
        self.entries.contains_key(key)
    }

    /// Whether an entry of `size` bytes could be stored without
    /// immediately bypassing the byte budget.
    fn can_fit(&self, size: usize) -> bool {
        size <= self.byte_budget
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
            footers: Mutex::new(FooterCache::new(frame_byte_budget)),
            remote_prefetch_frames: 0,
            remote_prefetch_concurrency: 1,
        }
    }

    /// Enable bounded readahead prefetch (#611): after each file read
    /// served by a remote locator, prefetch up to `frames` upcoming
    /// frames (or non-seekable drops) of the same file into the
    /// frame/drop caches. `0` disables prefetch.
    pub fn set_remote_prefetch_frames(&mut self, frames: usize) {
        self.remote_prefetch_frames = frames;
    }

    /// Bound the concurrency of readahead prefetch (#660): fetch at
    /// most `concurrency` planned frames/drops at the same time
    /// (`0`/`1` = sequential). Values below 1 are treated as 1. Only
    /// affects prefetch once [`Self::set_remote_prefetch_frames`] is
    /// non-zero.
    pub fn set_remote_prefetch_concurrency(&mut self, concurrency: usize) {
        self.remote_prefetch_concurrency = concurrency.max(1);
    }

    /// The current prefetch concurrency bound.
    #[must_use]
    pub fn remote_prefetch_concurrency(&self) -> usize {
        self.remote_prefetch_concurrency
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

    /// Wrap a shared store handle (one member of a base-resolved
    /// chain, #656) with the default capacity, drop-cache byte budget
    /// and frame-cache byte budget.
    #[must_use]
    pub fn with_shared_default(inner: std::sync::Arc<SlabStore>) -> Self {
        Self::with_inner(
            InnerStore::Shared(inner),
            DEFAULT_CACHE_CAPACITY,
            DEFAULT_CACHE_BYTES,
            DEFAULT_FRAME_CACHE_BYTES,
        )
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
            let footers = self.footers.lock().expect("footer cache poisoned");
            if let Some(hit) = footers.get(drop_id) {
                return Ok(hit);
            }
        }
        let parsed = std::sync::Arc::new(match window {
            WindowReader::Slice(raw) => crate::seekable::parse_footer(raw)?,
            WindowReader::Remote { .. } => parse_remote_window_footer(window)?,
        });
        let mut footers = self.footers.lock().expect("footer cache poisoned");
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
    /// Bounded readahead prefetch (#611): after a file read of `inode`
    /// served `[offset, offset + served)`, best-effort prefetch up to
    /// `remote_prefetch_frames` upcoming frames (seekable `LMSK` drops)
    /// or drops (non-seekable drops) of the same file into the
    /// frame/drop caches, when the drop is served by a remote locator.
    ///
    /// Only bytes covered by the file's own slices are ever fetched:
    /// frames are restricted to those intersecting the slice's drop
    /// range. Every prefetched byte is charged against the shared
    /// [`crate::paged_slab::FetchBudget`] through soft reads — when the
    /// next fetch would exceed it, prefetch stops and the budget is
    /// left untouched. Prefetch failures are dropped silently; the
    /// foreground read has already completed before this runs.
    pub(crate) fn prefetch_after_read(&self, inode: &Inode, offset: u64, served: usize) {
        if self.remote_prefetch_frames == 0 || served == 0 {
            return;
        }
        let ContentHandle::SliceMap(slices) = &inode.content_handle else {
            return;
        };
        let remote = match &self.inner {
            InnerStore::Remote(set) => set,
            InnerStore::Mixed { remote, .. } => remote,
            InnerStore::Local(_) | InnerStore::Shared(_) => return,
        };
        let local = match &self.inner {
            InnerStore::Mixed { local, .. } => Some(local),
            _ => None,
        };
        let Ok(served_u64) = u64::try_from(served) else {
            return;
        };
        let Some(last_byte) = offset.checked_add(served_u64 - 1) else {
            return;
        };
        let Some(start_slice) = slices
            .iter()
            .position(|s| s.file_byte_start <= last_byte && last_byte < s.file_byte_end)
        else {
            return;
        };

        // Stage 1: collect slice candidates from metadata only (no
        // network I/O) — the seekable drops whose footer must be parsed
        // and the whole non-seekable drops to prefetch.
        let mut probes: Vec<FooterProbe<'_>> = Vec::new();
        let mut candidates: Vec<PrefetchCandidate<'_>> = Vec::new();
        // The current slice may contribute no frame (its drop is
        // already materialized), and every later candidate contributes
        // at least one frame/drop — so at most `remote_prefetch_frames`
        // candidates beyond the current slice can be reached within
        // the budget. Cap the candidate list before probing footers so
        // a small prefetch budget never turns into footer reads for
        // every later drop.
        let max_candidates = self.remote_prefetch_frames.saturating_add(1);
        for (index, slice) in slices.iter().enumerate().skip(start_slice) {
            if candidates.len() >= max_candidates {
                break;
            }
            let is_current = index == start_slice;
            let drop_key = slice.drop_id.as_bytes();
            // Mixed store: a drop with a local sidecar is served
            // locally — never prefetch it over the network.
            if local.is_some_and(|store| store.raw_window(drop_key).is_some()) {
                continue;
            }
            let Some(Ok(location)) = remote.window_location(drop_key) else {
                continue;
            };
            let slice_start = u64::from(slice.drop_byte_start);
            let slice_end = slice_start.saturating_add(u64::from(slice.drop_byte_len));
            if slice_end <= slice_start {
                continue;
            }
            let seekable = location.record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0
                && location.record.representation.aead == 0;
            if seekable {
                let window = WindowReader::Remote {
                    slab: location.slab,
                    base: location.start,
                    len: location.len,
                };
                let probe = probes.len();
                probes.push(FooterProbe {
                    drop_id: *drop_key,
                    window,
                });
                candidates.push(PrefetchCandidate::Seekable {
                    probe,
                    drop_id: *drop_key,
                    window,
                    record: location.record,
                    is_current,
                    slice_start,
                    slice_end,
                    last_byte,
                    file_byte_start: slice.file_byte_start,
                    drop_byte_len: slice.drop_byte_len,
                });
            } else if !is_current {
                // Non-seekable drop: one prefetch unit per slice's
                // drop. The current slice's drop was already
                // materialized by the foreground read, and a partial
                // slice of a shared drop (solid-group sub-range) is
                // left alone so prefetch never reads a whole drop for
                // bytes that are not this file's.
                let covers_whole_drop = slice.drop_byte_start == 0
                    && u64::from(slice.drop_byte_len) == u64::from(location.record.plaintext_len);
                if !covers_whole_drop {
                    continue;
                }
                let plaintext_len =
                    usize::try_from(location.record.plaintext_len).unwrap_or(usize::MAX);
                {
                    let cache = self.cache.lock().expect("cache mutex poisoned");
                    if !cache.can_fit(plaintext_len) {
                        // A drop larger than the cache's whole byte
                        // budget would bypass the cache: prefetching
                        // it cannot serve a later read.
                        continue;
                    }
                }
                candidates.push(PrefetchCandidate::Drop { drop_id: *drop_key });
            }
        }
        if candidates.is_empty() {
            return;
        }

        // Stage 2: parse the needed footers concurrently (#660) — the
        // footer of a seekable drop is a small ranged read of the
        // window tail; parsing them serially made a multi-drop
        // prefetch pay one round trip per drop before any frame could
        // start.
        let footers = self.fetch_footers_parallel(&probes);

        // Stage 3: build the frame/drop units in file order, bounded by
        // `remote_prefetch_frames`, then execute them with bounded
        // concurrency.
        let mut units: Vec<PrefetchUnit<'_>> = Vec::new();
        let mut budget = self.remote_prefetch_frames;
        for candidate in &candidates {
            if budget == 0 {
                break;
            }
            match candidate {
                PrefetchCandidate::Seekable {
                    probe,
                    drop_id,
                    window,
                    record,
                    is_current,
                    slice_start,
                    slice_end,
                    last_byte: last,
                    file_byte_start,
                    drop_byte_len,
                } => {
                    let Some(footer) = footers[*probe].as_ref() else {
                        // Footer unreadable or budget-refused: skip
                        // this drop silently.
                        continue;
                    };
                    let total = footer.total_uncomp();
                    if *slice_start >= total {
                        continue;
                    }
                    let slice_end_clamped = (*slice_end).min(total);
                    let end_frame = footer.frame_containing(slice_end_clamped - 1);
                    let first_frame = if *is_current {
                        // Next frame after the one holding the last
                        // byte the foreground read consumed.
                        let delta = last
                            .saturating_sub(*file_byte_start)
                            .min(u64::from(*drop_byte_len).saturating_sub(1));
                        footer.frame_containing(slice_start.saturating_add(delta)) + 1
                    } else {
                        footer.frame_containing(*slice_start)
                    };
                    for i in first_frame..=end_frame {
                        if budget == 0 {
                            break;
                        }
                        let frame_start = footer.uncomp_offset(i);
                        let frame_end =
                            frame_start.saturating_add(u64::from(footer.uncomp_lens[i]));
                        if frame_end <= *slice_start || frame_start >= *slice_end {
                            continue;
                        }
                        budget -= 1;
                        // A frame already decoded (foreground read or
                        // an earlier prefetch) spends the budget like
                        // before but needs no unit: a repeated read_at
                        // re-plans the same upcoming frames on every
                        // call and must do no work for cached ones.
                        if self.frame_is_cached(drop_id, i) {
                            continue;
                        }
                        units.push(PrefetchUnit::Frame {
                            drop_id: *drop_id,
                            window: *window,
                            record: *record,
                            footer: std::sync::Arc::clone(footer),
                            index: i,
                        });
                    }
                }
                PrefetchCandidate::Drop { drop_id } => {
                    budget -= 1;
                    // Already-cached drops spend the budget as before
                    // but need no fetch unit.
                    let cached = {
                        let cache = self.cache.lock().expect("cache mutex poisoned");
                        cache.contains(drop_id)
                    };
                    if !cached {
                        units.push(PrefetchUnit::Drop { drop_id: *drop_id });
                    }
                }
            }
        }
        self.execute_prefetch(remote, &units);
    }

    /// Parse the footers of `probes` with at most
    /// `remote_prefetch_concurrency` workers (#660). A footer that is
    /// already cached costs nothing; a failed or budget-refused parse
    /// yields `None` for that probe.
    fn fetch_footers_parallel<'a>(
        &self,
        probes: &[FooterProbe<'a>],
    ) -> Vec<Option<std::sync::Arc<crate::seekable::SeekFooter>>> {
        let mut out: Vec<Option<std::sync::Arc<crate::seekable::SeekFooter>>> =
            vec![None; probes.len()];
        if probes.is_empty() {
            return out;
        }
        let concurrency = self.remote_prefetch_concurrency.clamp(1, probes.len());
        if concurrency <= 1 {
            for (slot, probe) in out.iter_mut().zip(probes) {
                *slot = self
                    .try_window_footer(&probe.drop_id, &probe.window)
                    .ok()
                    .flatten();
            }
            return out;
        }
        let results = std::sync::Mutex::new(Vec::with_capacity(probes.len()));
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..concurrency {
                scope.spawn(|| loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    let Some(probe) = probes.get(index) else {
                        break;
                    };
                    let footer = self
                        .try_window_footer(&probe.drop_id, &probe.window)
                        .ok()
                        .flatten();
                    results
                        .lock()
                        .expect("footer results poisoned")
                        .push((index, footer));
                });
            }
        });
        for (index, footer) in results.into_inner().expect("footer results poisoned") {
            out[index] = footer;
        }
        out
    }

    /// Whether seekable frame `index` of `drop_id` is already decoded in
    /// the frame cache (used to skip already-prefetched frames in the
    /// prefetch plan, #660).
    fn frame_is_cached(&self, drop_id: &[u8; 32], index: usize) -> bool {
        let Ok(index) = u32::try_from(index) else {
            return false;
        };
        let key = crate::seekable::frame_key(drop_id, index);
        self.frames
            .lock()
            .expect("frame cache poisoned")
            .contains(&key)
    }

    /// Execute a prefetch plan (#660).
    ///
    /// Phase 1 warms the compressed page runs a frame decode will need:
    /// every unique 256 KiB slab page covered by a planned frame is
    /// fetched once (deduplicated across frames that share a page),
    /// with at most `self.remote_prefetch_concurrency` fetches in
    /// flight. Phase 2 decodes the planned frames (page-cache hits, no
    /// further network) and fetches whole non-seekable drops, again
    /// bounded by the concurrency. Every fetch charges the shared fetch
    /// budget softly; a budget refusal stops the whole prefetch without
    /// failing the foreground read, and a failed unit is skipped
    /// best-effort.
    fn execute_prefetch<'a>(&self, remote: &'a PagedSlabSet, units: &[PrefetchUnit<'a>]) {
        if units.is_empty() {
            return;
        }
        let page_units = page_prefetch_units(units);
        if !page_units.is_empty() && !self.run_prefetch_units(remote, &page_units) {
            return;
        }
        // Frames decode from the warmed page cache; drops fetch whole.
        let _ = self.run_prefetch_units(remote, units);
    }

    /// Run `units` with at most `remote_prefetch_concurrency` in
    /// flight; returns `false` when the fetch budget refused a unit
    /// (the remaining prefetch stops).
    fn run_prefetch_units<'a>(&self, remote: &'a PagedSlabSet, units: &[PrefetchUnit<'a>]) -> bool {
        if units.is_empty() {
            return true;
        }
        let concurrency = self.remote_prefetch_concurrency.clamp(1, units.len());
        if concurrency <= 1 {
            for unit in units {
                match self.run_prefetch_unit(remote, unit) {
                    Ok(PrefetchOutcome::Done) => {}
                    Ok(PrefetchOutcome::BudgetSkipped) => return false,
                    Err(_) => {}
                }
            }
            return true;
        }
        // Bounded concurrency with scoped std threads: workers pull the
        // next planned unit from a shared counter; no extra dependency
        // and no global thread pool. `stop` halts new units once the
        // fetch budget refuses one.
        let next = std::sync::atomic::AtomicUsize::new(0);
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..concurrency {
                scope.spawn(|| loop {
                    if stop.load(std::sync::atomic::Ordering::Acquire) {
                        break;
                    }
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    let Some(unit) = units.get(index) else {
                        break;
                    };
                    match self.run_prefetch_unit(remote, unit) {
                        Ok(PrefetchOutcome::Done) => {}
                        Ok(PrefetchOutcome::BudgetSkipped) => {
                            stop.store(true, std::sync::atomic::Ordering::Release);
                            break;
                        }
                        Err(_) => {}
                    }
                });
            }
        });
        !stop.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Run one planned prefetch unit (a page run, a seekable frame
    /// decode, or a whole drop).
    fn run_prefetch_unit(
        &self,
        remote: &PagedSlabSet,
        unit: &PrefetchUnit<'_>,
    ) -> Result<PrefetchOutcome, CoreError> {
        match unit {
            PrefetchUnit::Frame {
                drop_id,
                window,
                record,
                footer,
                index,
            } => self.prefetch_frame(drop_id, window, record, footer, *index),
            PrefetchUnit::Drop { drop_id } => self.prefetch_drop(drop_id, remote),
            PrefetchUnit::Pages { slab, offset, len } => {
                // A page already resident needs no read (and no copy):
                // page units are deduplicated across frames, but a page
                // can also be cached from a footer/foreground read.
                if slab.page_is_cached(*offset) {
                    return Ok(PrefetchOutcome::Done);
                }
                match slab.try_read_at(*offset, *len)? {
                    Some(_) => Ok(PrefetchOutcome::Done),
                    None => Ok(PrefetchOutcome::BudgetSkipped),
                }
            }
        }
    }

    /// [`Self::window_footer`] for speculative prefetch: parses the
    /// footer through soft-budget reads, returning `Ok(None)` when the
    /// budget refuses a needed fetch.
    fn try_window_footer(
        &self,
        drop_id: &[u8; 32],
        window: &WindowReader<'_>,
    ) -> Result<Option<std::sync::Arc<crate::seekable::SeekFooter>>, CoreError> {
        {
            let footers = self.footers.lock().expect("footer cache poisoned");
            if let Some(hit) = footers.get(drop_id) {
                return Ok(Some(hit));
            }
        }
        let parsed = match window {
            WindowReader::Slice(raw) => std::sync::Arc::new(crate::seekable::parse_footer(raw)?),
            WindowReader::Remote { .. } => match try_parse_remote_window_footer(window)? {
                Some(footer) => std::sync::Arc::new(footer),
                None => return Ok(None),
            },
        };
        let mut footers = self.footers.lock().expect("footer cache poisoned");
        footers.insert(*drop_id, std::sync::Arc::clone(&parsed));
        Ok(Some(parsed))
    }

    /// Prefetch frame `index` of a remote seekable drop into the frame
    /// cache: soft-read the compressed frame, decode it, verify its
    /// v2 frame commitment, and cache the decoded bytes.
    fn prefetch_frame(
        &self,
        drop_id: &[u8; 32],
        window: &WindowReader<'_>,
        record: &DropRecord,
        footer: &crate::seekable::SeekFooter,
        index: usize,
    ) -> Result<PrefetchOutcome, CoreError> {
        let Ok(index_u32) = u32::try_from(index) else {
            return Ok(PrefetchOutcome::Done);
        };
        let key = crate::seekable::frame_key(drop_id, index_u32);
        let uncomp_len = footer.uncomp_lens[index];
        {
            let frames = self.frames.lock().expect("frame cache poisoned");
            if frames.contains(&key) {
                return Ok(PrefetchOutcome::Done);
            }
            if !frames.can_fit(usize::try_from(uncomp_len).unwrap_or(usize::MAX)) {
                // A frame larger than the cache's whole byte budget
                // would bypass the cache: prefetching it cannot serve
                // a later read.
                return Ok(PrefetchOutcome::Done);
            }
        }
        let comp_pos = footer.compressed_offset_of(index);
        let comp_len = footer.comp_lens[index] as usize;
        let frame_bytes =
            match window.try_read_at(u64::try_from(comp_pos).unwrap_or(u64::MAX), comp_len)? {
                Some(bytes) => bytes,
                None => return Ok(PrefetchOutcome::BudgetSkipped),
            };
        if frame_bytes.len() != comp_len {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "seekable frame {index} truncated: {} of {comp_len} bytes",
                    frame_bytes.len()
                ),
            });
        }
        crate::seekable::count_frame_decode();
        let decoded_vec = crate::codec::decompress(
            record.representation.codec,
            frame_bytes.as_ref(),
            uncomp_len,
        )?;
        footer.verify_frame_plaintext(index, &decoded_vec)?;
        let decoded: std::sync::Arc<[u8]> = decoded_vec.into();
        let mut frames = self.frames.lock().expect("frame cache poisoned");
        frames.insert(key, decoded);
        Ok(PrefetchOutcome::Done)
    }

    /// Prefetch a non-seekable remote drop into the drop cache through
    /// a soft-budget window read and decode.
    fn prefetch_drop(
        &self,
        drop_id: &[u8; 32],
        remote: &PagedSlabSet,
    ) -> Result<PrefetchOutcome, CoreError> {
        {
            let cache = self.cache.lock().expect("cache mutex poisoned");
            if cache.contains(drop_id) {
                return Ok(PrefetchOutcome::Done);
            }
        }
        let Some(result) = remote.try_plaintext_for(drop_id) else {
            return Ok(PrefetchOutcome::Done);
        };
        let Some(bytes) = result? else {
            return Ok(PrefetchOutcome::BudgetSkipped);
        };
        let shared: std::sync::Arc<[u8]> = bytes.into();
        let mut cache = self.cache.lock().expect("cache mutex poisoned");
        cache.insert(*drop_id, shared);
        Ok(PrefetchOutcome::Done)
    }
}

/// Outcome of one best-effort readahead prefetch attempt (#611).
enum PrefetchOutcome {
    /// Completed: fetched and cached, already cached, or skipped as
    /// uncacheable.
    Done,
    /// The fetch budget refused a needed read: stop prefetching.
    BudgetSkipped,
}

/// One seekable drop whose footer the readahead prefetch must parse
/// (#660): the footer is a small ranged read of the window tail and is
/// fetched concurrently for every drop in the plan.
struct FooterProbe<'a> {
    drop_id: [u8; 32],
    window: WindowReader<'a>,
}

/// A slice candidate for readahead prefetch, collected from the file's
/// slice map before any speculative fetch runs (#660).
enum PrefetchCandidate<'a> {
    /// A seekable (`LMSK`) drop: its frames are planned from the parsed
    /// footer (`probe` indexes into the `FooterProbe` list).
    Seekable {
        probe: usize,
        drop_id: [u8; 32],
        window: WindowReader<'a>,
        record: &'a DropRecord,
        is_current: bool,
        slice_start: u64,
        slice_end: u64,
        last_byte: u64,
        file_byte_start: u64,
        drop_byte_len: u32,
    },
    /// A whole non-seekable drop to prefetch.
    Drop { drop_id: [u8; 32] },
}

/// One planned readahead prefetch unit (#611/#660): a single seekable
/// frame, a whole non-seekable drop, or a 256 KiB slab page run warmed
/// ahead of a frame decode, planned from the file's slice map before
/// any speculative fetch runs. Planning all units first lets
/// [`CachedSlabStore::execute_prefetch`] run them with bounded
/// concurrency over the remote locator's connection pool.
enum PrefetchUnit<'a> {
    Frame {
        drop_id: [u8; 32],
        window: WindowReader<'a>,
        record: &'a DropRecord,
        footer: std::sync::Arc<crate::seekable::SeekFooter>,
        index: usize,
    },
    Drop {
        drop_id: [u8; 32],
    },
    /// One slab page run to warm into the paged-slab cache before the
    /// frame decode phase (deduplicated across frames sharing a page,
    /// #660).
    Pages {
        slab: &'a PagedSlab,
        offset: u64,
        len: usize,
    },
}

/// The unique slab page runs covered by the `Frame` units of `units`,
/// in first-appearance order (#660). Concurrent frame prefetch of
/// frames that share a 256 KiB slab page would otherwise fetch that
/// page once per frame; warming each page once removes the duplicate
/// requests without serializing the fetch phase.
fn page_prefetch_units<'a>(units: &[PrefetchUnit<'a>]) -> Vec<PrefetchUnit<'a>> {
    let mut seen: std::collections::HashSet<(usize, u64)> = std::collections::HashSet::new();
    let mut out = Vec::new();
    let page = crate::paged_slab::PAGED_PAGE_SIZE;
    for unit in units {
        let PrefetchUnit::Frame {
            window,
            footer,
            index,
            ..
        } = unit
        else {
            continue;
        };
        let WindowReader::Remote { slab, base, .. } = window else {
            continue;
        };
        let slab: &'a PagedSlab = *slab;
        let base: u64 = *base;
        let comp_pos = u64::try_from(footer.compressed_offset_of(*index)).unwrap_or(u64::MAX);
        let comp_len = u64::from(footer.comp_lens[*index]);
        if comp_len == 0 {
            continue;
        }
        let Some(abs_start) = base.checked_add(comp_pos) else {
            continue;
        };
        let Some(abs_end) = abs_start.checked_add(comp_len) else {
            continue;
        };
        let first_page = abs_start / page;
        let last_page = (abs_end - 1) / page;
        for page_index in first_page..=last_page {
            let key = (std::ptr::from_ref(slab) as usize, page_index);
            if !seen.insert(key) {
                continue;
            }
            let Some(offset) = page_index.checked_mul(page) else {
                continue;
            };
            out.push(PrefetchUnit::Pages {
                slab,
                offset,
                len: usize::try_from(page).unwrap_or(usize::MAX),
            });
        }
    }
    out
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

    /// A recording positioned reader over owned bytes.
    struct RecordingReader {
        bytes: Vec<u8>,
        reads: std::sync::Mutex<Vec<(u64, usize)>>,
    }

    impl crate::paged_slab::PositionedReader for RecordingReader {
        fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
            self.reads.lock().expect("reads").push((offset, len));
            let start = usize::try_from(offset)
                .unwrap_or(self.bytes.len())
                .min(self.bytes.len());
            let end = start.saturating_add(len).min(self.bytes.len());
            Ok(self.bytes[start..end].to_vec())
        }
    }

    /// Build a one-drop slab holding `plaintext` as a seekable LZ4
    /// container with `frame_bytes`-byte frames.
    fn seekable_slab(
        plaintext: &[u8],
        frame_bytes: usize,
    ) -> (Vec<u8>, crate::seekable::SeekFooter) {
        let drop_id = [0x5Au8; 32];
        let container = crate::seekable::encode_seekable_with_frame_size(
            crate::codec::CODEC_LZ4,
            plaintext,
            &crate::codec::CodecTunables::default(),
            frame_bytes,
        )
        .expect("encode seekable");
        let footer = crate::seekable::parse_seek_footer(&container).expect("footer");
        let total_len = 56 + 50 + container.len();
        let mut slab = Vec::with_capacity(total_len);
        slab.extend_from_slice(b"LIM1");
        slab.extend_from_slice(&1u16.to_le_bytes());
        slab.extend_from_slice(&0u64.to_le_bytes());
        slab.extend_from_slice(&drop_id);
        slab.extend_from_slice(&(total_len as u64).to_le_bytes());
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&drop_id);
        slab.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        slab.push(crate::codec::CODEC_LZ4);
        slab.push(0x00);
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&0u32.to_le_bytes());
        slab.extend_from_slice(&(container.len() as u32).to_le_bytes());
        slab.push(crate::drop_record::NO_DICT);
        slab.push(crate::seekable::DROP_FLAG_SEEKABLE);
        slab.extend_from_slice(&container);
        (slab, footer)
    }

    /// Readahead prefetch must never decode (or fetch) frames outside
    /// the file's own slice ranges.
    #[test]
    fn prefetch_stays_within_the_files_slice_range() {
        const FRAME: usize = 256 * 1024;
        // Four incompressible 256 KiB frames.
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut plaintext = Vec::with_capacity(4 * FRAME);
        while plaintext.len() < 4 * FRAME {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            plaintext.extend_from_slice(&state.to_le_bytes());
        }
        plaintext.truncate(4 * FRAME);
        let (slab, footer) = seekable_slab(&plaintext, FRAME);
        assert!(
            footer.frame_count() >= 4,
            "need at least four frames, got {}",
            footer.frame_count()
        );

        let drop_id = [0x5Au8; 32];
        let recording = std::sync::Arc::new(RecordingReader {
            bytes: slab,
            reads: std::sync::Mutex::new(Vec::new()),
        });
        let budget = std::sync::Arc::new(crate::paged_slab::FetchBudget::new(64 << 20, 64 << 20));
        let bounded = std::sync::Arc::new(crate::paged_slab::BoundedPositionedReader::new(
            std::sync::Arc::clone(&recording)
                as std::sync::Arc<dyn crate::paged_slab::PositionedReader>,
            budget,
        ));
        let set = crate::paged_slab::PagedSlabSet::open(vec![bounded]).expect("open set");
        let mut store = CachedSlabStore::with_remote_frame_budget(
            set,
            1024,
            DEFAULT_CACHE_BYTES,
            DEFAULT_FRAME_CACHE_BYTES,
        );
        store.set_remote_prefetch_frames(8);

        // The file's slice covers only frames 0 and 1 of the 4-frame
        // drop; frames 2 and 3 lie beyond this file's bounds.
        let inode = Inode {
            number: 1,
            mode: 0o100_644,
            uid: 0,
            gid: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            nlink: 1,
            atime_ns: None,
            xattrs: Vec::new(),
            content_handle: ContentHandle::SliceMap(vec![crate::inode::SliceRef {
                file_byte_start: 0,
                file_byte_end: (2 * FRAME) as u64,
                drop_id: limnifs_format::DropId::from_bytes(drop_id),
                drop_byte_start: 0,
                drop_byte_len: (2 * FRAME) as u32,
            }]),
        };

        // Simulate the foreground read ending at the end of frame 0:
        // prefetch may decode frame 1, but must not touch frames 2+.
        store.prefetch_after_read(&inode, 0, FRAME);

        {
            let reads = recording.reads.lock().expect("reads");
            assert!(!reads.is_empty(), "prefetch must fetch frame 1 bytes");
            let window_base = 56 + 50;
            let frame1_end = window_base + footer.compressed_offset_of(2);
            assert!(
                reads.iter().any(|&(off, len)| {
                    off < frame1_end as u64 && off + len as u64 > window_base as u64
                }),
                "prefetch must read inside the frame 1 region"
            );
        }

        let frames = store.frames.lock().expect("frame cache");
        let key = |i: u32| crate::seekable::frame_key(&drop_id, i);
        assert!(
            frames.contains(&key(1)),
            "frame 1 (inside the file's slice) must be prefetched"
        );
        assert!(
            !frames.contains(&key(2)),
            "frame 2 (outside the file's slice) must not be prefetched"
        );
        assert!(
            !frames.contains(&key(3)),
            "frame 3 (outside the file's slice) must not be prefetched"
        );
    }

    /// A positioned reader that records the peak number of overlapping
    /// `read_at` calls (sleeping inside each so concurrent prefetch
    /// workers really overlap).
    struct ConcurrencyProbe {
        bytes: Vec<u8>,
        in_flight: std::sync::atomic::AtomicUsize,
        max_in_flight: std::sync::atomic::AtomicUsize,
        calls: std::sync::atomic::AtomicUsize,
        delay: std::time::Duration,
    }

    impl ConcurrencyProbe {
        fn new(bytes: Vec<u8>, delay: std::time::Duration) -> Self {
            Self {
                bytes,
                in_flight: std::sync::atomic::AtomicUsize::new(0),
                max_in_flight: std::sync::atomic::AtomicUsize::new(0),
                calls: std::sync::atomic::AtomicUsize::new(0),
                delay,
            }
        }
    }

    impl crate::paged_slab::PositionedReader for ConcurrencyProbe {
        fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
            use std::sync::atomic::Ordering;
            let now = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            self.max_in_flight.fetch_max(now, Ordering::AcqRel);
            self.calls.fetch_add(1, Ordering::AcqRel);
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            let start = usize::try_from(offset)
                .unwrap_or(self.bytes.len())
                .min(self.bytes.len());
            let end = start.saturating_add(len).min(self.bytes.len());
            let out = self.bytes[start..end].to_vec();
            self.in_flight.fetch_sub(1, Ordering::AcqRel);
            Ok(out)
        }
    }

    /// Frames whose uncompressed size is `frames × 256 KiB`, as one
    /// seekable LZ4 container in a one-drop slab.
    fn prefetch_parallel_fixture(frames: usize) -> (Vec<u8>, Vec<u8>, crate::seekable::SeekFooter) {
        let frame = crate::seekable::SEEKABLE_FRAME_SIZE;
        let mut state = 0x0BAD_C0DE_1234_5678u64;
        let mut plaintext = Vec::with_capacity(frames * frame);
        while plaintext.len() < frames * frame {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            plaintext.extend_from_slice(&state.to_le_bytes());
        }
        plaintext.truncate(frames * frame);
        let (slab, footer) = seekable_slab(&plaintext, frame);
        (plaintext, slab, footer)
    }

    fn prefetch_probe_store(
        probe: &std::sync::Arc<ConcurrencyProbe>,
        concurrency: usize,
    ) -> CachedSlabStore {
        let budget = std::sync::Arc::new(crate::paged_slab::FetchBudget::new(64 << 20, 64 << 20));
        let bounded = std::sync::Arc::new(crate::paged_slab::BoundedPositionedReader::new(
            std::sync::Arc::clone(probe) as std::sync::Arc<dyn crate::paged_slab::PositionedReader>,
            budget,
        ));
        let set = crate::paged_slab::PagedSlabSet::open(vec![bounded]).expect("open set");
        let mut store = CachedSlabStore::with_remote_frame_budget(
            set,
            1024,
            DEFAULT_CACHE_BYTES,
            DEFAULT_FRAME_CACHE_BYTES,
        );
        store.set_remote_prefetch_frames(8);
        store.set_remote_prefetch_concurrency(concurrency);
        store
    }

    fn whole_drop_inode(plaintext_len: usize) -> Inode {
        Inode {
            number: 1,
            mode: 0o100_644,
            uid: 0,
            gid: 0,
            mtime_ns: 0,
            ctime_ns: 0,
            nlink: 1,
            atime_ns: None,
            xattrs: Vec::new(),
            content_handle: ContentHandle::SliceMap(vec![crate::inode::SliceRef {
                file_byte_start: 0,
                file_byte_end: plaintext_len as u64,
                drop_id: limnifs_format::DropId::from_bytes([0x5Au8; 32]),
                drop_byte_start: 0,
                drop_byte_len: u32::try_from(plaintext_len).expect("len fits u32"),
            }]),
        }
    }

    /// Parallel readahead prefetch (#660) fetches several frames at
    /// once, bounded by `prefetch_concurrency`; `1` stays sequential.
    #[test]
    fn parallel_prefetch_bounds_concurrency_and_prefetches_the_same_frames() {
        const FRAME: usize = crate::seekable::SEEKABLE_FRAME_SIZE;
        let (plaintext, slab, footer) = prefetch_parallel_fixture(8);
        assert!(
            footer.frame_count() >= 8,
            "need at least eight frames, got {}",
            footer.frame_count()
        );
        let inode = whole_drop_inode(plaintext.len());
        let drop_id = [0x5Au8; 32];

        // Parallel: four workers, eight planned frames -> overlap, but
        // never more than four fetches in flight.
        let probe = std::sync::Arc::new(ConcurrencyProbe::new(
            slab.clone(),
            std::time::Duration::from_millis(25),
        ));
        let store = prefetch_probe_store(&probe, 4);
        assert_eq!(store.remote_prefetch_concurrency(), 4);
        store.prefetch_after_read(&inode, 0, FRAME);
        let max_parallel = probe
            .max_in_flight
            .load(std::sync::atomic::Ordering::Acquire);
        assert!(
            max_parallel >= 2,
            "parallel prefetch must overlap fetches (peak in flight {max_parallel})"
        );
        assert!(
            max_parallel <= 4,
            "prefetch concurrency bound must hold (peak in flight {max_parallel} > 4)"
        );
        {
            let frames = store.frames.lock().expect("frame cache");
            let key = |i: u32| crate::seekable::frame_key(&drop_id, i);
            assert!(frames.contains(&key(1)), "frame 1 must be prefetched");
            assert!(
                frames.contains(&key(7)),
                "the last planned frame must be prefetched"
            );
        }

        // Sequential: same units, peak in flight is 1.
        let probe = std::sync::Arc::new(ConcurrencyProbe::new(
            slab,
            std::time::Duration::from_millis(5),
        ));
        let sequential = prefetch_probe_store(&probe, 1);
        assert_eq!(sequential.remote_prefetch_concurrency(), 1);
        sequential.prefetch_after_read(&inode, 0, FRAME);
        assert_eq!(
            probe
                .max_in_flight
                .load(std::sync::atomic::Ordering::Acquire),
            1,
            "concurrency 1 keeps prefetch sequential"
        );
        let frames = sequential.frames.lock().expect("frame cache");
        let key = |i: u32| crate::seekable::frame_key(&drop_id, i);
        assert!(frames.contains(&key(1)));
        assert!(frames.contains(&key(7)));
    }

    #[test]
    fn footer_cache_is_bounded_by_bytes_not_just_entries() {
        // 4096 one-byte store frames: the footer carries an entry per
        // frame, so its heap footprint dwarfs the tiny window.
        let plaintext = vec![0xABu8; 4096];
        let container = crate::seekable::encode_seekable_with_frame_size(
            crate::codec::CODEC_STORE,
            &plaintext,
            &crate::codec::CodecTunables::default(),
            1,
        )
        .expect("encode");
        let footer =
            std::sync::Arc::new(crate::seekable::parse_seek_footer(&container).expect("footer"));
        let one = footer.heap_bytes();
        assert!(
            one > 4096,
            "footer footprint {one} should exceed the window"
        );

        let mut cache = FooterCache::new(one * 3);
        for i in 0..10u8 {
            cache.insert([i; 32], std::sync::Arc::clone(&footer));
            assert!(
                cache.bytes <= one * 3,
                "cache bytes {} exceed budget {}",
                cache.bytes,
                one * 3
            );
            assert!(cache.entries.len() <= 3);
        }

        // A single footer larger than the budget is used but not cached.
        let mut tiny = FooterCache::new(1);
        tiny.insert([9; 32], std::sync::Arc::clone(&footer));
        assert!(tiny.entries.is_empty());
        assert_eq!(tiny.bytes, 0);
    }
}
