//! Persistent, bounded disk cache for remote slab reads (#617).
//!
//! A manifest-only (network-first) read fetches slab bytes in
//! page-aligned runs through each slab's
//! [`crate::fetch::FailoverPositionedReader`] — the record table at
//! open, drop payload pages, and seekable (`LMSK`) per-frame ranges.
//! Those bytes are in memory only: the drop/frame caches drop them on
//! eviction and nothing survives process exit, so re-running
//! `limni cat` / `extract` / `verify --deep` against the same remote
//! image re-fetches everything over the network.
//!
//! [`RemoteSlabCache`] adds a bounded on-disk cache in front of that
//! fetch path, and [`CachingPositionedReader`] is the
//! [`PositionedReader`] wrapper that consults it before the network:
//!
//! - **Key = manifest slab identity + range.** An entry is keyed by
//!   the slab's [`SlabId`] from the manifest's slab-index entry (the
//!   ordinal and 32-byte slab hash — never a caller path or locator
//!   URI), the slab-relative byte offset, and the requested length.
//!   An entry can therefore never be served for another slab.
//! - **Integrity.** Each entry file is a small fixed header (magic,
//!   format version, the key fields, the payload length, and the
//!   `BLAKE3` checksum of the payload) followed by the exact fetched
//!   bytes. A missing file, unreadable file, bad magic/version, key
//!   mismatch, size mismatch, or checksum mismatch is a cache miss:
//!   the entry is discarded and the range is fetched again once —
//!   cache corruption is never surfaced as a read error.
//! - **Bounded and evicted.** The total size of the entry files in
//!   the cache directory is capped (`max_bytes`, default
//!   [`crate::read::DEFAULT_REMOTE_CACHE_MAX_BYTES`]). When a store
//!   pushes the directory over the cap, entries are evicted least
//!   recently used first (file modification time, refreshed on every
//!   hit, with a deterministic filename tiebreak). A single entry
//!   larger than the cap is never stored.
//! - **Safe writes and concurrency.** Entries are written to a unique
//!   temp file in the cache directory and atomically renamed into
//!   place; a crash mid-write leaves a temp file, never a torn entry
//!   (and stale temp files are swept). The in-process state is
//!   mutex-guarded for parallel readers, and every mutation tolerates
//!   a concurrent process touching the same directory (atomic rename,
//!   `NotFound`-tolerant eviction). Caching is best effort: a failed
//!   write or eviction never fails a read.
//! - **Fixed-size names.** The entry filename is the lowercase hex
//!   `BLAKE3` digest of the key plus `.rmc` (68 bytes). Nothing from
//!   the manifest or a locator URI is ever used as a path component,
//!   so a hostile slab identity cannot traverse out of the cache
//!   directory.
//!
//! Cache hits are served from disk and cost zero [`FetchBudget`]
//! bytes; only real network fetches are charged
//! ([`crate::paged_slab::FetchBudget`]). The wrapper sits above the
//! failover/budget reader and below the paged-slab page cache, so
//! every remote range read — record-table page, drop page run, or
//! seekable frame — is cached on the same terms.
//!
//! [`FetchBudget`]: crate::paged_slab::FetchBudget

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use limnifs_format::SlabId;

use crate::error::CoreError;
use crate::paged_slab::PositionedReader;

/// Entry file suffix. Entry filenames are a fixed-size lowercase hex
/// digest followed by this suffix.
const ENTRY_EXT: &str = ".rmc";

/// Width of the key digest in hex characters (an unkeyed 32-byte
/// `BLAKE3` hash).
const DIGEST_HEX_LEN: usize = 64;

/// Entry header magic.
const ENTRY_MAGIC: [u8; 4] = *b"LMRC";

/// Entry header format version.
const ENTRY_VERSION: u32 = 1;

/// Entry header width: magic (4) + version (4) + slab id (40) +
/// offset (8) + requested length (8) + payload length (8) + payload
/// `BLAKE3` (32).
const HEADER_LEN: usize = 4 + 4 + 40 + 8 + 8 + 8 + 32;

/// Domain separator for the key digest, versioned alongside the entry
/// format so a future layout cannot collide with v1 entries.
const KEY_DOMAIN: &[u8] = b"limnifs/remote-cache/entry-key/v1\0";

/// Prefix of in-flight temp files written beside the entries.
const TMP_PREFIX: &str = ".tmp-";

/// Age after which an abandoned temp file (a crashed writer's
/// leftover) is removed during a sweep.
const STALE_TMP_AGE: Duration = Duration::from_secs(3600);

/// The fixed-size cache entry filename for one slab range:
/// `BLAKE3(domain || slab id || offset LE || length LE)` in lowercase
/// hex plus `.rmc`. Only the digest determines the name — no manifest
/// or locator string ever reaches the filesystem path.
#[must_use]
pub fn entry_file_name(slab_id: &SlabId, offset: u64, len: usize) -> String {
    let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
    let mut hasher = blake3::Hasher::new();
    hasher.update(KEY_DOMAIN);
    hasher.update(&slab_id.to_bytes());
    hasher.update(&offset.to_le_bytes());
    hasher.update(&len_u64.to_le_bytes());
    format!("{}{ENTRY_EXT}", hasher.finalize().to_hex())
}

/// True for a name in the cache directory that is one of our entry
/// files: exactly [`DIGEST_HEX_LEN`] lowercase hex characters plus
/// [`ENTRY_EXT`]. Unrelated user files in a shared directory are
/// never counted or evicted.
fn is_entry_file_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(ENTRY_EXT) else {
        return false;
    };
    stem.len() == DIGEST_HEX_LEN && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn read_u32_le(bytes: &[u8], at: usize) -> u32 {
    let mut chunk = [0u8; 4];
    chunk.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(chunk)
}

fn read_u64_le(bytes: &[u8], at: usize) -> u64 {
    let mut chunk = [0u8; 8];
    chunk.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(chunk)
}

/// Encode one entry: header + exact payload bytes.
fn encode_entry(slab_id: &SlabId, offset: u64, len: u64, payload: &[u8]) -> Vec<u8> {
    let payload_len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(payload.len()));
    out.extend_from_slice(&ENTRY_MAGIC);
    out.extend_from_slice(&ENTRY_VERSION.to_le_bytes());
    out.extend_from_slice(&slab_id.to_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(blake3::hash(payload).as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decode and validate one entry against the key being looked up.
/// `None` for any corruption: short file, bad magic or version, key
/// mismatch, implausible payload length, or payload checksum
/// mismatch.
fn decode_entry(bytes: &[u8], slab_id: &SlabId, offset: u64, len: u64) -> Option<Vec<u8>> {
    if bytes.len() < HEADER_LEN || bytes[..4] != ENTRY_MAGIC {
        return None;
    }
    if read_u32_le(bytes, 4) != ENTRY_VERSION {
        return None;
    }
    let stored_slab_bytes: [u8; 40] = bytes[8..48].try_into().ok()?;
    if SlabId::from_bytes(&stored_slab_bytes) != *slab_id {
        return None;
    }
    if read_u64_le(bytes, 48) != offset || read_u64_le(bytes, 56) != len {
        return None;
    }
    let payload_len = read_u64_le(bytes, 64);
    if payload_len > len {
        return None;
    }
    let mut payload_hash = [0u8; 32];
    payload_hash.copy_from_slice(&bytes[72..104]);
    let payload_len_us = usize::try_from(payload_len).ok()?;
    if HEADER_LEN.checked_add(payload_len_us)? != bytes.len() {
        return None;
    }
    let payload = &bytes[HEADER_LEN..];
    if blake3::hash(payload).as_bytes() != &payload_hash {
        return None;
    }
    Some(payload.to_vec())
}

/// In-process cache bookkeeping, guarded by one mutex.
#[derive(Debug)]
struct CacheState {
    /// Total size of entry files currently in the directory, updated
    /// by stores and recomputed from a directory scan on every sweep.
    tracked_bytes: u64,
    /// Monotonic counter for unique temp filenames within this
    /// process.
    temp_seq: u64,
}

/// A bounded persistent disk cache for remote slab ranges, shared by
/// every remote slab reader that enables it (one instance per open
/// or per CLI invocation).
///
/// Entries are keyed by the manifest slab identity and the requested
/// slab-relative range; see the module docs for the on-disk format,
/// integrity checks, and eviction policy. The cache never fails a
/// read: every filesystem error is treated as a miss or a skipped
/// store.
#[derive(Debug)]
pub struct RemoteSlabCache {
    dir: PathBuf,
    max_bytes: u64,
    state: Mutex<CacheState>,
}

impl RemoteSlabCache {
    /// Open (creating if needed) the cache directory `dir` with a
    /// total entry-file size cap of `max_bytes` (header + payload).
    ///
    /// The directory is scanned once to learn its current footprint;
    /// if it already exceeds `max_bytes`, least-recently-used entries
    /// are evicted immediately. A `max_bytes` below one entry's size
    /// simply stores nothing.
    ///
    /// # Errors
    ///
    /// [`std::io::Error`] when the directory cannot be created or
    /// read.
    pub fn new(dir: impl Into<PathBuf>, max_bytes: u64) -> std::io::Result<Self> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        let mut state = CacheState {
            tracked_bytes: scan_entry_bytes(&dir)?,
            temp_seq: 0,
        };
        if state.tracked_bytes > max_bytes {
            sweep(&dir, max_bytes, &mut state);
        }
        Ok(Self {
            dir,
            max_bytes,
            state: Mutex::new(state),
        })
    }

    /// The cache directory.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The total entry-file byte cap.
    #[must_use]
    pub const fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Path of the entry file for one slab range (directly inside the
    /// cache directory; the name is the fixed-size key digest).
    fn entry_path(&self, slab_id: &SlabId, offset: u64, len: usize) -> PathBuf {
        self.dir.join(entry_file_name(slab_id, offset, len))
    }

    /// Look up one cached slab range. Returns `None` on a miss, an
    /// unreadable file, or a corrupt entry (which is removed so the
    /// refetch overwrites it with a clean copy). A hit refreshes the
    /// entry's access time for LRU eviction.
    fn lookup(&self, slab_id: &SlabId, offset: u64, len: usize) -> Option<Vec<u8>> {
        let path = self.entry_path(slab_id, offset, len);
        let bytes = fs::read(&path).ok()?;
        let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
        match decode_entry(&bytes, slab_id, offset, len_u64) {
            Some(payload) => {
                touch(&path);
                Some(payload)
            }
            None => {
                let _ = fs::remove_file(&path);
                None
            }
        }
    }

    /// Best-effort store of one successfully fetched slab range.
    /// Writes a unique temp file and renames it into place, then
    /// evicts least-recently-used entries when the directory exceeds
    /// the cap. Every failure is swallowed — the cache never turns a
    /// read into an error.
    fn store(&self, slab_id: &SlabId, offset: u64, len: usize, payload: &[u8]) {
        let Ok(payload_len) = u64::try_from(payload.len()) else {
            return;
        };
        let Some(entry_len) = payload_len.checked_add(HEADER_LEN as u64) else {
            return;
        };
        if entry_len > self.max_bytes {
            return;
        }
        let len_u64 = u64::try_from(len).unwrap_or(u64::MAX);
        let entry = encode_entry(slab_id, offset, len_u64, payload);
        let final_path = self.entry_path(slab_id, offset, len);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tmp_path) = write_temp(&self.dir, &mut state, &entry) else {
            return;
        };
        if fs::rename(&tmp_path, &final_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
            return;
        }
        // An overwrite of the same key is over-counted until the next
        // sweep's directory scan corrects it — that only triggers an
        // extra sweep, never an over-cap directory.
        state.tracked_bytes = state.tracked_bytes.saturating_add(entry_len);
        if state.tracked_bytes > self.max_bytes {
            sweep(&self.dir, self.max_bytes, &mut state);
        }
    }
}

/// Refresh an entry's modification time so LRU eviction keeps hot
/// entries. Best effort: a read-only file or directory just keeps its
/// old timestamp.
fn touch(path: &Path) {
    if let Ok(file) = OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(SystemTime::now());
    }
}

/// Create a unique temp file in `dir` and write `bytes` to it.
/// Returns its path, or `None` on any I/O failure (a colliding temp
/// name is retried with the next sequence number).
fn write_temp(dir: &Path, state: &mut CacheState, bytes: &[u8]) -> Option<PathBuf> {
    for _ in 0..4 {
        let seq = state.temp_seq;
        state.temp_seq = state.temp_seq.wrapping_add(1);
        let path = dir.join(format!("{TMP_PREFIX}{}-{seq}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                if file.write_all(bytes).is_err() {
                    let _ = fs::remove_file(&path);
                    return None;
                }
                return Some(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return None,
        }
    }
    None
}

/// Sum the sizes of entry files in `dir`.
fn scan_entry_bytes(dir: &Path) -> std::io::Result<u64> {
    let mut total: u64 = 0;
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !is_entry_file_name(&name) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

/// Deterministically evict least-recently-used entries until the
/// total entry-file size is at most `max_bytes`, recompute
/// `state.tracked_bytes` from the directory scan, and remove stale
/// abandoned temp files. Entries are ordered by modification time
/// (refreshed on every cache hit) with the filename as a tiebreak, so
/// equal timestamps still evict in a fixed order.
fn sweep(dir: &Path, max_bytes: u64, state: &mut CacheState) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    let mut entries: Vec<(SystemTime, String, u64)> = Vec::new();
    let mut total: u64 = 0;
    for entry in read_dir.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if is_entry_file_name(&name) {
            let size = meta.len();
            total = total.saturating_add(size);
            entries.push((modified, name, size));
        } else if name.starts_with(TMP_PREFIX)
            && now
                .duration_since(modified)
                .is_ok_and(|age| age >= STALE_TMP_AGE)
        {
            let _ = fs::remove_file(entry.path());
        }
    }
    if total > max_bytes {
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, name, size) in entries {
            if total <= max_bytes {
                break;
            }
            match fs::remove_file(dir.join(&name)) {
                Ok(()) => total = total.saturating_sub(size),
                // A concurrent process evicted it first.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    total = total.saturating_sub(size);
                }
                Err(_) => {}
            }
        }
    }
    state.tracked_bytes = total;
}

/// A [`PositionedReader`] that checks a [`RemoteSlabCache`] before its
/// inner reader and stores every successfully fetched range.
///
/// The key is the slab's manifest [`SlabId`] plus the requested
/// `(offset, len)`; a hit returns the cached bytes without touching
/// the inner reader (so it costs zero [`FetchBudget`] bytes), and a
/// miss delegates to the inner reader and stores the exact bytes it
/// returned. `try_read_at` (speculative readahead) follows the same
/// policy: cached hits are served, misses delegate softly, and only a
/// real fetched result is stored.
///
/// [`FetchBudget`]: crate::paged_slab::FetchBudget
pub struct CachingPositionedReader {
    slab_id: SlabId,
    inner: Arc<dyn PositionedReader>,
    cache: Arc<RemoteSlabCache>,
}

impl CachingPositionedReader {
    /// Wrap `inner` (the remote reader for `slab_id`) with `cache`.
    #[must_use]
    pub fn new(
        slab_id: SlabId,
        inner: Arc<dyn PositionedReader>,
        cache: Arc<RemoteSlabCache>,
    ) -> Self {
        Self {
            slab_id,
            inner,
            cache,
        }
    }

    /// The manifest slab identity this reader's cache keys are bound
    /// to.
    #[must_use]
    pub const fn slab_id(&self) -> &SlabId {
        &self.slab_id
    }

    /// The shared disk cache consulted before the inner reader.
    #[must_use]
    pub fn cache(&self) -> &Arc<RemoteSlabCache> {
        &self.cache
    }

    /// The shared over-delivery guard: a positioned source must never
    /// return more bytes than requested.
    fn check_len(&self, offset: u64, len: usize, bytes: &[u8]) -> Result<(), CoreError> {
        if bytes.len() > len {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "caching remote source over-delivered: {} bytes for a {len}-byte request at offset {offset}",
                    bytes.len()
                ),
            });
        }
        Ok(())
    }
}

impl PositionedReader for CachingPositionedReader {
    fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
        if len == 0 {
            return self.inner.read_at(offset, len);
        }
        if let Some(bytes) = self.cache.lookup(&self.slab_id, offset, len) {
            return Ok(bytes);
        }
        let bytes = self.inner.read_at(offset, len)?;
        self.check_len(offset, len, &bytes)?;
        self.cache.store(&self.slab_id, offset, len, &bytes);
        Ok(bytes)
    }

    fn try_read_at(&self, offset: u64, len: usize) -> Result<Option<Vec<u8>>, CoreError> {
        if len == 0 {
            return self.inner.try_read_at(offset, len);
        }
        if let Some(bytes) = self.cache.lookup(&self.slab_id, offset, len) {
            return Ok(Some(bytes));
        }
        let Some(bytes) = self.inner.try_read_at(offset, len)? else {
            return Ok(None);
        };
        self.check_len(offset, len, &bytes)?;
        self.cache.store(&self.slab_id, offset, len, &bytes);
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn slab(tag: u8) -> SlabId {
        SlabId::new(0, [tag; 32])
    }

    fn entry_files(dir: &Path) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = fs::read_dir(dir)
            .expect("read cache dir")
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                if !is_entry_file_name(&name) {
                    return None;
                }
                Some((name, entry.metadata().ok()?.len()))
            })
            .collect();
        out.sort();
        out
    }

    fn total_entry_bytes(dir: &Path) -> u64 {
        entry_files(dir).iter().map(|(_, size)| *size).sum()
    }

    /// A deterministic in-memory positioned source that counts calls.
    struct MockSource {
        bytes: Vec<u8>,
        calls: AtomicUsize,
    }

    impl MockSource {
        fn new(bytes: Vec<u8>) -> Arc<Self> {
            Arc::new(Self {
                bytes,
                calls: AtomicUsize::new(0),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Acquire)
        }
    }

    impl PositionedReader for MockSource {
        fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
            self.calls.fetch_add(1, Ordering::AcqRel);
            let Some(start) = usize::try_from(offset)
                .ok()
                .filter(|s| *s <= self.bytes.len())
            else {
                return Ok(Vec::new());
            };
            let end = start.saturating_add(len).min(self.bytes.len());
            Ok(self.bytes[start..end].to_vec())
        }
    }

    #[test]
    fn entry_file_name_is_a_fixed_size_hex_digest() {
        let id = slab(0xAB);
        let name = entry_file_name(&id, 256 * 1024, 4096);
        assert_eq!(name.len(), DIGEST_HEX_LEN + ENTRY_EXT.len());
        assert!(is_entry_file_name(&name));
        assert!(name[..DIGEST_HEX_LEN]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        // Deterministic, and every key component changes the name.
        assert_eq!(name, entry_file_name(&id, 256 * 1024, 4096));
        assert_ne!(name, entry_file_name(&slab(0xAC), 256 * 1024, 4096));
        assert_ne!(
            name,
            entry_file_name(&SlabId::new(1, [0xAB; 32]), 256 * 1024, 4096)
        );
        assert_ne!(name, entry_file_name(&id, 0, 4096));
        assert_ne!(name, entry_file_name(&id, 256 * 1024, 4097));
    }

    #[test]
    fn hostile_slab_identities_stay_flat_inside_the_cache_dir() {
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("cache");
        let cache = Arc::new(RemoteSlabCache::new(&dir, 1024 * 1024).expect("cache"));
        // Slab hashes whose bytes spell path-traversal strings, NULs,
        // separators and dots — the key never reaches the path.
        let mut traversal = [b'.'; 32];
        traversal[..2].copy_from_slice(b"..");
        let hostile_ids = [
            SlabId::new(u64::MAX, traversal),
            SlabId::new(u64::MAX, [b'/'; 32]),
            SlabId::new(0, [b'\\'; 32]),
            SlabId::new(u64::MAX, [0u8; 32]),
        ];
        for id in hostile_ids {
            let source = MockSource::new(b"0123456789".to_vec());
            let reader = CachingPositionedReader::new(
                id,
                Arc::clone(&source) as Arc<dyn PositionedReader>,
                Arc::clone(&cache),
            );
            // Extreme offset and length values are part of the key.
            assert_eq!(
                reader.read_at(u64::MAX - 1, 4).expect("read"),
                Vec::<u8>::new()
            );
            assert_eq!(
                reader.read_at(u64::MAX, usize::MAX).expect("read"),
                Vec::<u8>::new()
            );
            assert_eq!(reader.read_at(0, 4).expect("read"), b"0123");
            let name = entry_file_name(&id, u64::MAX - 1, 4);
            assert_eq!(Path::new(&name).components().count(), 1);
            assert!(!name.contains('/') && !name.contains('\\') && !name.contains('\0'));
            assert!(!name.starts_with('.'));
        }
        // Every file created is a direct flat child of the cache dir
        // with a fixed-size hex name; nothing escaped to the parent.
        let entries: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .collect();
        assert!(!entries.is_empty(), "cache should hold entries");
        for entry in entries {
            assert_eq!(entry.path().parent().expect("parent"), dir.as_path());
            let name = entry.file_name().into_string().expect("utf8");
            assert!(is_entry_file_name(&name), "unexpected file {name}");
        }
        // The parent of the cache dir (a fresh tempdir) holds nothing
        // else — no stray file was written beside the cache directory.
        let parent_strays: Vec<_> = fs::read_dir(root.path())
            .expect("read parent")
            .filter_map(Result::ok)
            .filter(|entry| entry.path() != dir)
            .collect();
        assert!(
            parent_strays.is_empty(),
            "no cache file may land outside the cache dir"
        );
    }

    #[test]
    fn store_lookup_roundtrip_and_miss() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = RemoteSlabCache::new(dir.path(), 1024 * 1024).expect("cache");
        let id = slab(0x11);
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        cache.store(&id, 256 * 1024, 4096, &payload);
        assert_eq!(cache.lookup(&id, 256 * 1024, 4096), Some(payload.clone()));
        // Same bytes encoded in the file: header + payload.
        let (name, size) = entry_files(dir.path()).pop().expect("entry");
        assert_eq!(name, entry_file_name(&id, 256 * 1024, 4096));
        assert_eq!(size, (HEADER_LEN + payload.len()) as u64);
        // Different key components are misses (no cross-slab reuse).
        assert!(cache.lookup(&slab(0x12), 256 * 1024, 4096).is_none());
        assert!(cache.lookup(&id, 0, 4096).is_none());
        assert!(cache.lookup(&id, 256 * 1024, 4097).is_none());
        assert!(cache.lookup(&id, 256 * 1024, 0).is_none());
    }

    #[test]
    fn corrupt_entries_are_discarded_on_lookup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = RemoteSlabCache::new(dir.path(), 1024 * 1024).expect("cache");
        let id = slab(0x22);
        let payload = b"the quick brown fox".to_vec();
        let store_one = || {
            cache.store(&id, 0, 64, &payload);
            let name = entry_file_name(&id, 0, 64);
            let path = dir.path().join(&name);
            fs::read(&path).expect("entry bytes")
        };

        // Flip one payload byte: checksum mismatch.
        let mut bytes = store_one();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        fs::write(dir.path().join(entry_file_name(&id, 0, 64)), &bytes).expect("corrupt payload");
        assert_eq!(cache.lookup(&id, 0, 64), None);
        assert!(
            !dir.path().join(entry_file_name(&id, 0, 64)).exists(),
            "corrupt entry is discarded"
        );

        // Flip a key field inside the embedded header: key mismatch.
        let mut bytes = store_one();
        bytes[8] ^= 0xFF; // first byte of the stored slab hash
        fs::write(dir.path().join(entry_file_name(&id, 0, 64)), &bytes).expect("corrupt key");
        assert_eq!(cache.lookup(&id, 0, 64), None);

        // Bad magic.
        let mut bytes = store_one();
        bytes[0] ^= 0xFF;
        fs::write(dir.path().join(entry_file_name(&id, 0, 64)), &bytes).expect("bad magic");
        assert_eq!(cache.lookup(&id, 0, 64), None);

        // Truncated file (short header / short payload).
        let bytes = store_one();
        fs::write(
            dir.path().join(entry_file_name(&id, 0, 64)),
            &bytes[..HEADER_LEN - 1],
        )
        .expect("short header");
        assert_eq!(cache.lookup(&id, 0, 64), None);
        fs::write(
            dir.path().join(entry_file_name(&id, 0, 64)),
            &bytes[..bytes.len() - 1],
        )
        .expect("short payload");
        assert_eq!(cache.lookup(&id, 0, 64), None);
    }

    #[test]
    fn entry_larger_than_the_cap_is_not_stored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = RemoteSlabCache::new(dir.path(), 1000).expect("cache");
        cache.store(&slab(0x33), 0, 2048, &vec![0xAA; 2048]);
        assert!(entry_files(dir.path()).is_empty());
        assert_eq!(cache.lookup(&slab(0x33), 0, 2048), None);
    }

    #[test]
    fn eviction_keeps_the_cache_under_the_cap_lru_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let entry_size = (HEADER_LEN + 1000) as u64;
        // Room for exactly three entries.
        let cap = 3 * entry_size;
        let cache = RemoteSlabCache::new(dir.path(), cap).expect("cache");
        let id = slab(0x44);
        let name_of = |offset: u64| entry_file_name(&id, offset, 1000);
        let names = |dir: &Path| -> Vec<String> {
            entry_files(dir).into_iter().map(|(name, _)| name).collect()
        };

        // Three entries with explicit access times: A oldest, then B, then C.
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        for (i, offset) in [0u64, 1024, 2048].into_iter().enumerate() {
            cache.store(&id, offset, 1000, &vec![i as u8; 1000]);
            let path = dir.path().join(name_of(offset));
            let file = OpenOptions::new().write(true).open(&path).expect("open");
            file.set_modified(base + Duration::from_secs(i as u64 * 10))
                .expect("set mtime");
        }
        assert_eq!(entry_files(dir.path()).len(), 3);
        assert!(total_entry_bytes(dir.path()) <= cap);

        // A fourth store trips the cap: the oldest (offset 0) goes first.
        cache.store(&id, 3072, 1000, &vec![9u8; 1000]);
        assert!(total_entry_bytes(dir.path()) <= cap);
        let survivors = names(dir.path());
        assert_eq!(survivors.len(), 3);
        assert!(
            !survivors.contains(&name_of(0)),
            "least recently used entry evicted"
        );
        assert!(survivors.contains(&name_of(1024)));
        assert!(survivors.contains(&name_of(2048)));
        assert!(survivors.contains(&name_of(3072)));

        // A cache hit refreshes LRU order: touching offset 1024 leaves
        // the untouched 2048 (still at its old mtime) as the next
        // victim when the fifth entry arrives.
        assert!(cache.lookup(&id, 1024, 1000).is_some());
        cache.store(&id, 4096, 1000, &vec![7u8; 1000]);
        assert!(total_entry_bytes(dir.path()) <= cap);
        let survivors = names(dir.path());
        assert_eq!(survivors.len(), 3);
        assert!(
            !survivors.contains(&name_of(2048)),
            "the untouched entry is evicted next"
        );
        assert!(survivors.contains(&name_of(1024)));
        assert!(survivors.contains(&name_of(3072)));
        assert!(survivors.contains(&name_of(4096)));
    }

    #[test]
    fn new_evicts_when_the_directory_starts_over_the_cap() {
        let dir = tempfile::tempdir().expect("tempdir");
        let id = slab(0x55);
        let entry_size = (HEADER_LEN + 512) as u64;
        {
            let cache = RemoteSlabCache::new(dir.path(), 10 * entry_size).expect("cache");
            for offset in 0..4u64 {
                cache.store(&id, offset, 512, &vec![offset as u8; 512]);
            }
        }
        assert_eq!(entry_files(dir.path()).len(), 4);
        // Re-open with room for two entries: construction sweeps.
        let cache = RemoteSlabCache::new(dir.path(), 2 * entry_size).expect("reopen");
        assert!(total_entry_bytes(dir.path()) <= 2 * entry_size);
        assert_eq!(entry_files(dir.path()).len(), 2);
        assert_eq!(cache.max_bytes(), 2 * entry_size);
    }

    #[test]
    fn unrelated_files_in_the_cache_dir_are_never_counted_or_evicted() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("README.txt"), b"keep me").expect("foreign file");
        fs::write(dir.path().join("keep.other"), vec![0u8; 4096]).expect("foreign file");
        let entry_size = (HEADER_LEN + 512) as u64;
        let cache = RemoteSlabCache::new(dir.path(), 2 * entry_size).expect("cache");
        for offset in 0..4u64 {
            cache.store(&slab(0x66), offset, 512, &vec![offset as u8; 512]);
        }
        assert!(total_entry_bytes(dir.path()) <= 2 * entry_size);
        assert_eq!(
            fs::read(dir.path().join("README.txt")).expect("foreign file"),
            b"keep me"
        );
        assert_eq!(
            fs::metadata(dir.path().join("keep.other"))
                .expect("foreign file")
                .len(),
            4096
        );
    }

    #[test]
    fn caching_reader_serves_hits_without_touching_the_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = Arc::new(RemoteSlabCache::new(dir.path(), 1024 * 1024).expect("cache"));
        let source = MockSource::new((0..10_000u32).map(|i| (i % 251) as u8).collect());
        let id = slab(0x77);
        let reader = CachingPositionedReader::new(
            id,
            Arc::clone(&source) as Arc<dyn PositionedReader>,
            Arc::clone(&cache),
        );
        assert_eq!(reader.slab_id(), &id);
        assert!(Arc::ptr_eq(reader.cache(), &cache));

        let first = reader.read_at(100, 1000).expect("first read");
        assert_eq!(source.calls(), 1);
        assert_eq!(first.len(), 1000);
        // Same range through a fresh reader over the same cache: hit.
        let second_reader = CachingPositionedReader::new(
            id,
            Arc::clone(&source) as Arc<dyn PositionedReader>,
            Arc::clone(&cache),
        );
        assert_eq!(second_reader.read_at(100, 1000).expect("hit"), first);
        assert_eq!(source.calls(), 1, "a cache hit must not touch the source");

        // try_read_at follows the same policy.
        assert_eq!(
            second_reader.try_read_at(100, 1000).expect("soft hit"),
            Some(first.clone())
        );
        assert_eq!(source.calls(), 1);
        let soft_miss = second_reader.try_read_at(0, 16).expect("soft miss");
        assert_eq!(soft_miss.as_deref(), Some(&source.bytes[..16]));
        assert_eq!(source.calls(), 2);
        // The soft miss was stored too.
        assert_eq!(
            second_reader.try_read_at(0, 16).expect("soft hit 2"),
            Some(source.bytes[..16].to_vec())
        );
        assert_eq!(source.calls(), 2);

        // A zero-length read bypasses the cache.
        assert_eq!(reader.read_at(0, 0).expect("empty"), Vec::<u8>::new());
        assert_eq!(source.calls(), 3);
    }

    #[test]
    fn caching_reader_refetches_once_after_cache_corruption() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = Arc::new(RemoteSlabCache::new(dir.path(), 1024 * 1024).expect("cache"));
        let source = MockSource::new(vec![0xAB; 4096]);
        let id = slab(0x88);
        let reader = CachingPositionedReader::new(
            id,
            Arc::clone(&source) as Arc<dyn PositionedReader>,
            Arc::clone(&cache),
        );
        let first = reader.read_at(0, 4096).expect("populate");
        assert_eq!(first, vec![0xAB; 4096]);
        assert_eq!(source.calls(), 1);

        // Corrupt the stored payload; the same reader must refetch
        // exactly once and return the correct bytes.
        let path = dir.path().join(entry_file_name(&id, 0, 4096));
        let mut entry = fs::read(&path).expect("entry");
        let last = entry.len() - 1;
        entry[last] ^= 0xFF;
        fs::write(&path, &entry).expect("corrupt entry");
        assert_eq!(reader.read_at(0, 4096).expect("refetch"), first);
        assert_eq!(source.calls(), 2, "refetched exactly once");
        // The refetched entry is valid again: the next read is a hit.
        assert_eq!(reader.read_at(0, 4096).expect("hit"), first);
        assert_eq!(source.calls(), 2);
    }

    #[test]
    fn caching_reader_rejects_an_over_delivering_source() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = Arc::new(RemoteSlabCache::new(dir.path(), 1024 * 1024).expect("cache"));
        let source: Arc<dyn PositionedReader> =
            Arc::new(|_offset: u64, _len: usize| Ok(vec![0u8; 64]));
        let reader = CachingPositionedReader::new(slab(0x99), source, cache);
        match reader.read_at(0, 8) {
            Err(CoreError::Corrupt { reason }) => {
                assert!(reason.contains("over-delivered"), "got: {reason}");
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
        assert!(
            entry_files(dir.path()).is_empty(),
            "an over-delivering response is never cached"
        );
    }
}
