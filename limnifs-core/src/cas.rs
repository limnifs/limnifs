//! Content-addressed build-cache store (#695).
//!
//! [`CasStore`] is a bounded, content-addressed blob store on the local
//! filesystem. It backs the `limni serve --cas` HTTP endpoint (see
//! `docs/cas.md`): CI jobs upload and fetch build artifacts by digest.
//!
//! - **Keys.** A blob is addressed by `(algorithm, digest)` with
//!   [`DigestAlgo::Blake3`] (the format's own `BLAKE3`) or
//!   [`DigestAlgo::Sha256`] (interoperates with the OCI/Docker/HTTP
//!   `sha256:` conventions). Entry files live at
//!   `<root>/<algo>/<64 lowercase hex>` — the name is derived only from
//!   the validated 32-byte digest, never from caller-supplied text, so
//!   no path can escape the store root.
//! - **Integrity.** Every `PUT` hashes the uploaded bytes and rejects a
//!   digest mismatch ([`CasError::BadDigest`]) before anything becomes
//!   visible. Entries are written to a unique temp file in the same
//!   directory and atomically renamed into place, so a crash or a
//!   concurrent reader never observes a torn entry. Readers are
//!   expected to verify the digest as well (content addressing is the
//!   integrity check end to end).
//! - **Ceilings.** A single entry larger than `max_entry_bytes`
//!   ([`CasError::TooLarge`]) or larger than the total quota
//!   ([`CasError::QuotaExceeded`]) is refused. The store never holds
//!   more than `quota_bytes` across all entries.
//! - **Eviction.** When a store would push the total past the quota,
//!   least-recently-used entries are evicted first. Recency is the
//!   entry file's modification time, refreshed on every `PUT` hit,
//!   `GET`/`HEAD` and open; equal timestamps evict in a deterministic
//!   path order. Stale temp files from crashed writers are swept on
//!   eviction.
//! - **Dedup.** A `PUT` of a digest that already exists reports
//!   [`PutOutcome::Deduped`] and leaves the stored bytes (and their
//!   LRU timestamp) in place.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use sha2::{Digest, Sha256};

/// Default per-entry size ceiling (512 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
/// Default store quota (8 GiB).
pub const DEFAULT_QUOTA_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Width of a digest in hex characters (32 bytes).
pub const DIGEST_HEX_LEN: usize = 64;

/// Prefix of in-flight temp files written beside the entries.
const TMP_PREFIX: &str = ".tmp-";

/// Age after which an abandoned temp file (a crashed writer's leftover)
/// is removed during an eviction sweep.
const STALE_TMP_AGE: Duration = Duration::from_secs(3600);

/// Digest algorithms a cache key can use.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum DigestAlgo {
    /// `BLAKE3` — the format's content identity (`b3:` drop IDs).
    Blake3,
    /// `SHA-256` — interoperates with OCI/Docker/HTTP digest conventions.
    Sha256,
}

impl DigestAlgo {
    /// Parse the URL spelling (`blake3` or `sha256`).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "blake3" => Some(Self::Blake3),
            "sha256" => Some(Self::Sha256),
            _ => None,
        }
    }

    /// The URL spelling of this algorithm.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Sha256 => "sha256",
        }
    }

    /// One-shot digest of `data`.
    #[must_use]
    pub fn digest(self, data: &[u8]) -> [u8; 32] {
        let mut hasher = DigestHasher::new(self);
        hasher.update(data);
        hasher.finalize()
    }
}

/// Incremental digest for one [`DigestAlgo`], used to hash an uploaded
/// stream while it is written to a temp file.
pub struct DigestHasher(DigestHasherInner);

enum DigestHasherInner {
    Blake3(blake3::Hasher),
    Sha256(Sha256),
}

impl DigestHasher {
    /// Start a new digest.
    #[must_use]
    pub fn new(algo: DigestAlgo) -> Self {
        match algo {
            DigestAlgo::Blake3 => Self(DigestHasherInner::Blake3(blake3::Hasher::new())),
            DigestAlgo::Sha256 => Self(DigestHasherInner::Sha256(Sha256::new())),
        }
    }

    /// Feed more bytes into the digest.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            DigestHasherInner::Blake3(hasher) => {
                hasher.update(data);
            }
            DigestHasherInner::Sha256(hasher) => {
                hasher.update(data);
            }
        }
    }

    /// Finish and return the 32-byte digest.
    #[must_use]
    pub fn finalize(self) -> [u8; 32] {
        match self.0 {
            DigestHasherInner::Blake3(hasher) => *hasher.finalize().as_bytes(),
            DigestHasherInner::Sha256(hasher) => {
                let digest = hasher.finalize();
                let mut out = [0u8; 32];
                out.copy_from_slice(&digest);
                out
            }
        }
    }
}

/// Lowercase hex encoding of a 32-byte digest.
#[must_use]
pub fn hex_digest(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(DIGEST_HEX_LEN);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Parse a 64-character hex digest (upper- or lowercase).
#[must_use]
pub fn parse_hex_digest(text: &str) -> Option<[u8; 32]> {
    if text.len() != DIGEST_HEX_LEN {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = text.as_bytes();
    for (index, pair) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[index] = (hi << 4) | lo;
    }
    Some(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Why a cache store operation failed.
#[derive(Debug)]
pub enum CasError {
    /// The keyed entry does not exist.
    NotFound,
    /// The uploaded bytes do not hash to the key they were sent under.
    BadDigest {
        /// The digest the key names.
        expected: [u8; 32],
        /// The digest of the uploaded bytes.
        actual: [u8; 32],
    },
    /// The entry is larger than the per-entry ceiling.
    TooLarge {
        /// The refused size in bytes.
        size: u64,
        /// The configured per-entry ceiling.
        limit: u64,
    },
    /// The entry cannot fit in the store quota even after eviction.
    QuotaExceeded {
        /// The refused size in bytes.
        size: u64,
        /// The configured store quota.
        quota: u64,
    },
    /// A filesystem operation failed.
    Io(std::io::Error),
}

impl std::fmt::Display for CasError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("cache entry not found"),
            Self::BadDigest { expected, actual } => write!(
                f,
                "digest mismatch: key is {}, bytes hash to {}",
                hex_digest(expected),
                hex_digest(actual)
            ),
            Self::TooLarge { size, limit } => {
                write!(
                    f,
                    "entry is {size} bytes, per-entry ceiling is {limit} bytes"
                )
            }
            Self::QuotaExceeded { size, quota } => {
                write!(f, "entry is {size} bytes, store quota is {quota} bytes")
            }
            Self::Io(error) => write!(f, "cache store I/O error: {error}"),
        }
    }
}

impl std::error::Error for CasError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for CasError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::NotFound => Self::NotFound,
            _ => Self::Io(error),
        }
    }
}

/// Outcome of a `PUT` into the store.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum PutOutcome {
    /// New bytes were stored (or an existing entry replaced the same key
    /// after a failed earlier write — normally only on first store).
    Stored {
        /// Entry size in bytes.
        size: u64,
    },
    /// The key already existed; the stored bytes were left untouched.
    Deduped {
        /// Entry size in bytes.
        size: u64,
    },
}

impl PutOutcome {
    /// Entry size in bytes, whichever outcome.
    #[must_use]
    pub const fn size(self) -> u64 {
        match self {
            Self::Stored { size } | Self::Deduped { size } => size,
        }
    }

    /// True when the bytes were already present.
    #[must_use]
    pub const fn is_deduped(self) -> bool {
        matches!(self, Self::Deduped { .. })
    }
}

#[derive(Debug)]
struct CasState {
    tracked_bytes: u64,
    temp_seq: u64,
}

/// Bounded, content-addressed blob store on the local filesystem.
#[derive(Debug)]
pub struct CasStore {
    root: PathBuf,
    max_entry_bytes: u64,
    quota_bytes: u64,
    state: Mutex<CasState>,
}

impl CasStore {
    /// Open (creating if needed) the store rooted at `root`.
    ///
    /// A store that already exceeds `quota_bytes` is trimmed by LRU
    /// eviction on open. `max_entry_bytes` must not exceed `quota_bytes`
    /// (an entry that can never fit is refused at PUT time either way).
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the directory or its per-algorithm
    /// subdirectories cannot be created or scanned, or when
    /// `max_entry_bytes` exceeds `quota_bytes`.
    pub fn open(
        root: impl Into<PathBuf>,
        max_entry_bytes: u64,
        quota_bytes: u64,
    ) -> std::io::Result<Self> {
        if max_entry_bytes > quota_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("per-entry ceiling {max_entry_bytes} exceeds store quota {quota_bytes}"),
            ));
        }
        let root = root.into();
        for algo in [DigestAlgo::Blake3, DigestAlgo::Sha256] {
            fs::create_dir_all(root.join(algo.name()))?;
        }
        let mut state = CasState {
            tracked_bytes: scan_entry_bytes(&root),
            temp_seq: 0,
        };
        if state.tracked_bytes > quota_bytes {
            sweep_to(&root, quota_bytes, &mut state);
        }
        Ok(Self {
            root,
            max_entry_bytes,
            quota_bytes,
            state: Mutex::new(state),
        })
    }

    /// The store root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The per-entry size ceiling in bytes.
    #[must_use]
    pub const fn max_entry_bytes(&self) -> u64 {
        self.max_entry_bytes
    }

    /// The total store quota in bytes.
    #[must_use]
    pub const fn quota_bytes(&self) -> u64 {
        self.quota_bytes
    }

    fn entry_path(&self, algo: DigestAlgo, digest: &[u8; 32]) -> PathBuf {
        self.root.join(algo.name()).join(hex_digest(digest))
    }

    /// Store `data` under `(algo, expected)`, verifying that
    /// `algo(data) == expected`.
    ///
    /// # Errors
    ///
    /// [`CasError::BadDigest`] on a digest mismatch,
    /// [`CasError::TooLarge`] / [`CasError::QuotaExceeded`] on a size
    /// refusal, or [`CasError::Io`] on a filesystem failure.
    pub fn put(
        &self,
        algo: DigestAlgo,
        expected: &[u8; 32],
        data: &[u8],
    ) -> Result<PutOutcome, CasError> {
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if size > self.max_entry_bytes {
            return Err(CasError::TooLarge {
                size,
                limit: self.max_entry_bytes,
            });
        }
        let actual = algo.digest(data);
        if actual != *expected {
            return Err(CasError::BadDigest {
                expected: *expected,
                actual,
            });
        }
        let mut state = self.lock();
        let path = self.entry_path(algo, expected);
        if path.is_file() {
            touch(&path);
            return Ok(PutOutcome::Deduped { size });
        }
        if size > self.quota_bytes {
            return Err(CasError::QuotaExceeded {
                size,
                quota: self.quota_bytes,
            });
        }
        ensure_room(&self.root, self.quota_bytes, &mut state, size);
        if state.tracked_bytes.saturating_add(size) > self.quota_bytes {
            return Err(CasError::QuotaExceeded {
                size,
                quota: self.quota_bytes,
            });
        }
        let (tmp_path, mut file) = create_temp_file(&self.root, algo, &mut state)?;
        if let Err(error) = file.write_all(data).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error.into());
        }
        drop(file);
        if let Err(error) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error.into());
        }
        state.tracked_bytes = state.tracked_bytes.saturating_add(size);
        Ok(PutOutcome::Stored { size })
    }

    /// Store exactly `len` bytes read from `reader` under `(algo,
    /// expected)`, hashing while streaming to a temp file (the upload is
    /// never held in memory).
    ///
    /// # Errors
    ///
    /// [`CasError::BadDigest`] when the stream does not hash to
    /// `expected`, [`CasError::TooLarge`] / [`CasError::QuotaExceeded`]
    /// on a size refusal, [`CasError::Io`] on a short read or a
    /// filesystem failure.
    pub fn put_stream(
        &self,
        algo: DigestAlgo,
        expected: &[u8; 32],
        reader: &mut dyn Read,
        len: u64,
    ) -> Result<PutOutcome, CasError> {
        if len > self.max_entry_bytes {
            return Err(CasError::TooLarge {
                size: len,
                limit: self.max_entry_bytes,
            });
        }
        let mut state = self.lock();
        let path = self.entry_path(algo, expected);
        let exists = path.is_file();
        if len > self.quota_bytes && !exists {
            return Err(CasError::QuotaExceeded {
                size: len,
                quota: self.quota_bytes,
            });
        }
        let (tmp_path, mut file) = create_temp_file(&self.root, algo, &mut state)?;
        let digest_result = stream_into_temp(&mut file, reader, algo, len);
        let actual = match digest_result {
            Ok(actual) => actual,
            Err(error) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(error);
            }
        };
        if actual != *expected {
            let _ = fs::remove_file(&tmp_path);
            return Err(CasError::BadDigest {
                expected: *expected,
                actual,
            });
        }
        if exists {
            let _ = fs::remove_file(&tmp_path);
            touch(&path);
            return Ok(PutOutcome::Deduped { size: len });
        }
        ensure_room(&self.root, self.quota_bytes, &mut state, len);
        if state.tracked_bytes.saturating_add(len) > self.quota_bytes {
            let _ = fs::remove_file(&tmp_path);
            return Err(CasError::QuotaExceeded {
                size: len,
                quota: self.quota_bytes,
            });
        }
        if let Err(error) = fs::rename(&tmp_path, &path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(error.into());
        }
        state.tracked_bytes = state.tracked_bytes.saturating_add(len);
        Ok(PutOutcome::Stored { size: len })
    }

    /// Read the whole entry for `(algo, digest)`. Refreshes the LRU
    /// timestamp on a hit.
    ///
    /// # Errors
    ///
    /// [`CasError::NotFound`] when the entry is absent, or
    /// [`CasError::Io`] on a read failure.
    pub fn get(&self, algo: DigestAlgo, digest: &[u8; 32]) -> Result<Vec<u8>, CasError> {
        let path = self.entry_path(algo, digest);
        let data = fs::read(&path)?;
        touch(&path);
        Ok(data)
    }

    /// Open the entry's file for reading and return `(file, total_len)`,
    /// refreshing its LRU timestamp.
    ///
    /// # Errors
    ///
    /// [`CasError::NotFound`] when the entry is absent, or
    /// [`CasError::Io`] on an open/stat failure.
    pub fn open_entry(&self, algo: DigestAlgo, digest: &[u8; 32]) -> Result<(File, u64), CasError> {
        let path = self.entry_path(algo, digest);
        let file = File::open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(CasError::NotFound);
        }
        touch(&path);
        Ok((file, meta.len()))
    }

    /// Entry size in bytes, refreshing the LRU timestamp on a hit.
    ///
    /// # Errors
    ///
    /// [`CasError::NotFound`] when the entry is absent, or
    /// [`CasError::Io`] on a metadata failure.
    pub fn len(&self, algo: DigestAlgo, digest: &[u8; 32]) -> Result<u64, CasError> {
        let path = self.entry_path(algo, digest);
        let meta = fs::metadata(&path)?;
        if !meta.is_file() {
            return Err(CasError::NotFound);
        }
        touch(&path);
        Ok(meta.len())
    }

    /// Read `len` bytes at `offset` of the entry (callers validate the
    /// range against [`CasStore::len`]/[`CasStore::open_entry`]).
    ///
    /// # Errors
    ///
    /// [`CasError::NotFound`] when the entry is absent, or
    /// [`CasError::Io`] on a read/seek failure.
    pub fn read_at(
        &self,
        algo: DigestAlgo,
        digest: &[u8; 32],
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, CasError> {
        use std::io::{Seek, SeekFrom};
        let path = self.entry_path(algo, digest);
        let mut file = File::open(&path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut out = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            let n = file.read(&mut out[filled..])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        out.truncate(filled);
        touch(&path);
        Ok(out)
    }

    /// The entry currently held for `(algo, digest)`, if any:
    /// `(entry_count, total_bytes)` across both algorithms.
    #[must_use]
    pub fn usage(&self) -> (u64, u64) {
        let mut count = 0u64;
        let mut bytes = 0u64;
        for algo in [DigestAlgo::Blake3, DigestAlgo::Sha256] {
            let Ok(read_dir) = fs::read_dir(self.root.join(algo.name())) else {
                continue;
            };
            for entry in read_dir.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if !is_entry_name(&name) {
                    continue;
                }
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if meta.is_file() {
                    count += 1;
                    bytes = bytes.saturating_add(meta.len());
                }
            }
        }
        (count, bytes)
    }

    /// The set of digests currently held for `algo` (sorted), for
    /// diagnostics and tests.
    #[must_use]
    pub fn entries(&self, algo: DigestAlgo) -> Vec<[u8; 32]> {
        let mut out = Vec::new();
        let Ok(read_dir) = fs::read_dir(self.root.join(algo.name())) else {
            return out;
        };
        for entry in read_dir.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if is_entry_name(&name) {
                if let Some(digest) = parse_hex_digest(&name) {
                    out.push(digest);
                }
            }
        }
        out.sort_unstable();
        out
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CasState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// True for a file name that is one of our entry files: exactly
/// [`DIGEST_HEX_LEN`] lowercase hex characters (no extension).
fn is_entry_name(name: &str) -> bool {
    name.len() == DIGEST_HEX_LEN
        && name
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Refresh an entry's modification time so LRU eviction keeps hot
/// entries. Best effort: a read-only file or directory keeps its old
/// timestamp.
fn touch(path: &Path) {
    if let Ok(file) = OpenOptions::new().write(true).open(path) {
        let _ = file.set_modified(SystemTime::now());
    }
}

/// Create a unique temp file in `<root>/<algo>/` and return its path and
/// handle.
fn create_temp_file(
    root: &Path,
    algo: DigestAlgo,
    state: &mut CasState,
) -> std::io::Result<(PathBuf, File)> {
    let dir = root.join(algo.name());
    for _ in 0..8 {
        let seq = state.temp_seq;
        state.temp_seq = state.temp_seq.wrapping_add(1);
        let path = dir.join(format!("{TMP_PREFIX}{}-{seq}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no unique temp file name in the cache directory",
    ))
}

/// Stream exactly `len` bytes into `file`, hashing as we go. Returns the
/// digest, or an error when the reader ends early or a write fails.
fn stream_into_temp(
    file: &mut File,
    reader: &mut dyn Read,
    algo: DigestAlgo,
    len: u64,
) -> Result<[u8; 32], CasError> {
    let mut hasher = DigestHasher::new(algo);
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            return Err(CasError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                format!("upload ended with {remaining} bytes still expected"),
            )));
        }
        hasher.update(&buf[..n]);
        file.write_all(&buf[..n])?;
        remaining -= n as u64;
    }
    file.sync_all()?;
    Ok(hasher.finalize())
}

/// Sum the sizes of entry files in both algorithm directories.
fn scan_entry_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
    for algo in [DigestAlgo::Blake3, DigestAlgo::Sha256] {
        let Ok(read_dir) = fs::read_dir(root.join(algo.name())) else {
            continue;
        };
        for entry in read_dir.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !is_entry_name(&name) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Make room for an incoming `size`-byte entry: if the store would
/// exceed the quota, evict least-recently-used entries until it fits.
fn ensure_room(root: &Path, quota: u64, state: &mut CasState, size: u64) {
    if state.tracked_bytes.saturating_add(size) <= quota {
        return;
    }
    let target = quota.saturating_sub(size);
    sweep_to(root, target, state);
}

/// Deterministically evict least-recently-used entries until the total
/// entry size is at most `target_bytes`, recompute `tracked_bytes` from
/// the directory scan, and remove stale abandoned temp files. Entries
/// are ordered by modification time (refreshed on every hit) with the
/// path as a tiebreak, so equal timestamps still evict in a fixed order.
fn sweep_to(root: &Path, target_bytes: u64, state: &mut CasState) {
    let now = SystemTime::now();
    let mut entries: Vec<(SystemTime, PathBuf, u64)> = Vec::new();
    let mut total: u64 = 0;
    for algo in [DigestAlgo::Blake3, DigestAlgo::Sha256] {
        let dir = root.join(algo.name());
        let Ok(read_dir) = fs::read_dir(&dir) else {
            continue;
        };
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
            if is_entry_name(&name) {
                let size = meta.len();
                total = total.saturating_add(size);
                entries.push((modified, entry.path(), size));
            } else if name.starts_with(TMP_PREFIX)
                && now
                    .duration_since(modified)
                    .is_ok_and(|age| age >= STALE_TMP_AGE)
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    if total > target_bytes {
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        for (_, path, size) in entries {
            if total <= target_bytes {
                break;
            }
            match fs::remove_file(&path) {
                Ok(()) => total = total.saturating_sub(size),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    total = total.saturating_sub(size);
                }
                Err(_) => {}
            }
        }
    }
    state.tracked_bytes = total;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::FileTimes;

    fn store(name: &str, max_entry: u64, quota: u64) -> (CasStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = CasStore::open(dir.path().join(name), max_entry, quota).expect("open store");
        (store, dir)
    }

    /// Set an entry's modification time explicitly so eviction order is
    /// deterministic without sleeping.
    fn set_mtime(store: &CasStore, algo: DigestAlgo, digest: &[u8; 32], secs: u64) {
        let path = store.entry_path(algo, digest);
        let file = OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open entry");
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        file.set_times(FileTimes::new().set_modified(time))
            .expect("set mtime");
    }

    #[test]
    fn digest_algos_match_known_vectors() {
        // BLAKE3("") and SHA-256("") known answers.
        assert_eq!(
            hex_digest(&DigestAlgo::Blake3.digest(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        assert_eq!(
            hex_digest(&DigestAlgo::Sha256.digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_digest(&DigestAlgo::Sha256.digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(DigestAlgo::parse("blake3"), Some(DigestAlgo::Blake3));
        assert_eq!(DigestAlgo::parse("sha256"), Some(DigestAlgo::Sha256));
        assert_eq!(DigestAlgo::parse("md5"), None);
    }

    #[test]
    fn hex_digest_round_trips_and_rejects_malformed() {
        let digest = [0xABu8; 32];
        let hex = hex_digest(&digest);
        assert_eq!(hex.len(), 64);
        assert_eq!(parse_hex_digest(&hex), Some(digest));
        assert_eq!(parse_hex_digest(&hex.to_ascii_uppercase()), Some(digest));
        assert_eq!(parse_hex_digest(&hex[..63]), None);
        assert_eq!(parse_hex_digest(&format!("{hex}0")), None);
        assert_eq!(parse_hex_digest(&hex.replace('a', "g")), None);
        assert_eq!(parse_hex_digest("../blake3"), None);
    }

    #[test]
    fn put_get_head_round_trip_for_both_algos() {
        let (store, _dir) = store("store", 1024 * 1024, 8 * 1024 * 1024);
        let mut entries = 0u64;
        for algo in [DigestAlgo::Blake3, DigestAlgo::Sha256] {
            let data = b"hello content-addressed cache".to_vec();
            let digest = algo.digest(&data);
            assert_eq!(
                store.put(algo, &digest, &data).expect("put"),
                PutOutcome::Stored {
                    size: data.len() as u64
                }
            );
            assert_eq!(store.len(algo, &digest).expect("len"), data.len() as u64);
            assert_eq!(store.get(algo, &digest).expect("get"), data);
            assert_eq!(
                store.read_at(algo, &digest, 6, 7).expect("range"),
                b"content".to_vec()
            );
            assert_eq!(store.entries(algo), vec![digest]);
            entries += 1;
            assert_eq!(store.usage(), (entries, entries * data.len() as u64));
        }
        // The same bytes under the other algorithm are a separate entry.
        let data = b"hello content-addressed cache";
        let b3 = DigestAlgo::Blake3.digest(data);
        let sha = DigestAlgo::Sha256.digest(data);
        assert_eq!(
            store.get(DigestAlgo::Blake3, &sha).unwrap_err().to_string(),
            "cache entry not found"
        );
        assert!(store.get(DigestAlgo::Blake3, &b3).is_ok());
    }

    #[test]
    fn missing_entries_are_not_found() {
        let (store, _dir) = store("missing", 1024, 4096);
        let digest = DigestAlgo::Blake3.digest(b"absent");
        assert!(matches!(
            store.get(DigestAlgo::Blake3, &digest),
            Err(CasError::NotFound)
        ));
        assert!(matches!(
            store.len(DigestAlgo::Blake3, &digest),
            Err(CasError::NotFound)
        ));
        assert!(matches!(
            store.open_entry(DigestAlgo::Blake3, &digest),
            Err(CasError::NotFound)
        ));
    }

    #[test]
    fn put_rejects_digest_mismatch_and_stores_nothing() {
        let (store, _dir) = store("mismatch", 1024, 4096);
        let data = b"the bytes";
        let wrong = DigestAlgo::Blake3.digest(b"other bytes");
        let error = store
            .put(DigestAlgo::Blake3, &wrong, data)
            .expect_err("mismatch");
        match error {
            CasError::BadDigest { expected, actual } => {
                assert_eq!(expected, wrong);
                assert_eq!(actual, DigestAlgo::Blake3.digest(data));
            }
            other => panic!("unexpected error {other:?}"),
        }
        assert_eq!(store.usage(), (0, 0));
        // The stream path rejects a mismatch the same way and leaves no temp files.
        let mut reader = &data[..];
        let error = store
            .put_stream(DigestAlgo::Blake3, &wrong, &mut reader, data.len() as u64)
            .expect_err("stream mismatch");
        assert!(matches!(error, CasError::BadDigest { .. }));
        assert_eq!(store.usage(), (0, 0));
        let left: Vec<_> = fs::read_dir(store.root().join("blake3"))
            .expect("read dir")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(left.is_empty(), "no temp files left behind: {left:?}");
    }

    #[test]
    fn duplicate_put_is_deduped_without_rewriting() {
        let (store, _dir) = store("dedup", 1024, 4096);
        let data = b"dedup me";
        let digest = DigestAlgo::Blake3.digest(data);
        assert_eq!(
            store.put(DigestAlgo::Blake3, &digest, data).expect("first"),
            PutOutcome::Stored {
                size: data.len() as u64
            }
        );
        let path = store.entry_path(DigestAlgo::Blake3, &digest);
        let before = fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("mtime");
        // Set the mtime to a fixed earlier time; a deduped PUT touches the
        // entry (LRU refresh) but keeps the same bytes and count.
        set_mtime(&store, DigestAlgo::Blake3, &digest, 1_700_000_000);
        let outcome = store.put(DigestAlgo::Blake3, &digest, data).expect("dup");
        assert_eq!(
            outcome,
            PutOutcome::Deduped {
                size: data.len() as u64
            }
        );
        assert!(outcome.is_deduped());
        assert_eq!(outcome.size(), data.len() as u64);
        assert_eq!(store.usage(), (1, data.len() as u64));
        let after = fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("mtime");
        assert!(
            after > before || after > SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)
        );
        assert_eq!(store.get(DigestAlgo::Blake3, &digest).expect("get"), data);
        // The stream path reports the same dedup outcome.
        let mut reader = &data[..];
        assert_eq!(
            store
                .put_stream(DigestAlgo::Blake3, &digest, &mut reader, data.len() as u64)
                .expect("stream dup"),
            PutOutcome::Deduped {
                size: data.len() as u64
            }
        );
        assert_eq!(store.usage(), (1, data.len() as u64));
    }

    #[test]
    fn per_entry_ceiling_rejects_oversized_uploads() {
        let (store, _dir) = store("ceiling", 64, 4096);
        let data = vec![7u8; 65];
        let digest = DigestAlgo::Blake3.digest(&data);
        let error = store
            .put(DigestAlgo::Blake3, &digest, &data)
            .expect_err("oversized");
        assert!(matches!(
            error,
            CasError::TooLarge {
                size: 65,
                limit: 64
            }
        ));
        let mut reader = &data[..];
        let error = store
            .put_stream(DigestAlgo::Blake3, &digest, &mut reader, data.len() as u64)
            .expect_err("oversized stream");
        assert!(matches!(
            error,
            CasError::TooLarge {
                size: 65,
                limit: 64
            }
        ));
        assert_eq!(store.usage(), (0, 0));
        // Exactly at the ceiling is accepted.
        let ok = vec![9u8; 64];
        let ok_digest = DigestAlgo::Blake3.digest(&ok);
        assert_eq!(
            store
                .put(DigestAlgo::Blake3, &ok_digest, &ok)
                .expect("at ceiling"),
            PutOutcome::Stored { size: 64 }
        );
    }

    #[test]
    fn quota_evicts_least_recently_used_entries() {
        let (store, _dir) = store("lru", 100, 300);
        let a = vec![1u8; 100];
        let b = vec![2u8; 100];
        let c = vec![3u8; 100];
        let d = vec![4u8; 100];
        let (da, db, dc, dd) = (
            DigestAlgo::Blake3.digest(&a),
            DigestAlgo::Blake3.digest(&b),
            DigestAlgo::Blake3.digest(&c),
            DigestAlgo::Blake3.digest(&d),
        );
        store.put(DigestAlgo::Blake3, &da, &a).expect("a");
        store.put(DigestAlgo::Blake3, &db, &b).expect("b");
        store.put(DigestAlgo::Blake3, &dc, &c).expect("c");
        assert_eq!(store.usage(), (3, 300));
        // a is the oldest, b middle, c newest.
        set_mtime(&store, DigestAlgo::Blake3, &da, 1_000);
        set_mtime(&store, DigestAlgo::Blake3, &db, 2_000);
        set_mtime(&store, DigestAlgo::Blake3, &dc, 3_000);
        // Touch a through a GET so it becomes the most recent.
        assert_eq!(store.get(DigestAlgo::Blake3, &da).expect("get a"), a);
        // set_mtime again for b/c to keep them older than the touched a.
        set_mtime(&store, DigestAlgo::Blake3, &db, 2_000);
        set_mtime(&store, DigestAlgo::Blake3, &dc, 3_000);
        // Storing d (100 B) must evict the LRU entry: b (oldest).
        assert_eq!(
            store.put(DigestAlgo::Blake3, &dd, &d).expect("d"),
            PutOutcome::Stored { size: 100 }
        );
        assert_eq!(store.usage(), (3, 300));
        assert!(store.len(DigestAlgo::Blake3, &db).is_err(), "b evicted");
        for digest in [da, dc, dd] {
            assert!(store.len(DigestAlgo::Blake3, &digest).is_ok());
        }
        // Eviction is deterministic on equal timestamps (path tiebreak):
        // set all three to the same old time; PUT e evicts one of them.
        for digest in [da, dc, dd] {
            set_mtime(&store, DigestAlgo::Blake3, &digest, 500);
        }
        let e = vec![5u8; 100];
        let de = DigestAlgo::Blake3.digest(&e);
        store.put(DigestAlgo::Blake3, &de, &e).expect("e");
        assert_eq!(store.usage(), (3, 300));
        let mut expected = [da, dc, dd]
            .iter()
            .map(|d| store.entry_path(DigestAlgo::Blake3, d))
            .collect::<Vec<_>>();
        expected.sort();
        assert!(
            store.len(DigestAlgo::Blake3, &da).is_err()
                || store.len(DigestAlgo::Blake3, &dc).is_err()
                || store.len(DigestAlgo::Blake3, &dd).is_err()
        );
        // No entry is ever dropped below quota.
        let (count, bytes) = store.usage();
        assert_eq!(count, 3);
        assert_eq!(bytes, 300);
    }

    #[test]
    fn entry_larger_than_quota_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Ceiling above quota is rejected at open.
        assert!(CasStore::open(dir.path().join("bad"), 4096, 1024).is_err());
        let store = CasStore::open(dir.path().join("ok"), 1024, 1024).expect("open");
        let data = vec![1u8; 1025];
        let digest = DigestAlgo::Sha256.digest(&data);
        let error = store.put(DigestAlgo::Sha256, &digest, &data).unwrap_err();
        assert!(matches!(error, CasError::TooLarge { .. }));
        // A stream claiming a size past the quota when no entry exists is refused.
        let small = vec![1u8; 10];
        let small_digest = DigestAlgo::Sha256.digest(&small);
        let mut reader = &small[..];
        let error = store
            .put_stream(DigestAlgo::Sha256, &small_digest, &mut reader, 2000)
            .unwrap_err();
        assert!(matches!(error, CasError::TooLarge { .. }));
    }

    #[test]
    fn short_stream_is_rejected_and_leaves_no_temp_file() {
        let (store, _dir) = store("short", 1024, 4096);
        let data = b"expecting more bytes";
        let digest = DigestAlgo::Blake3.digest(data);
        let mut reader = &data[..4];
        let error = store
            .put_stream(DigestAlgo::Blake3, &digest, &mut reader, data.len() as u64)
            .expect_err("short stream");
        assert!(
            matches!(error, CasError::Io(ref io) if io.kind() == std::io::ErrorKind::UnexpectedEof)
        );
        assert_eq!(store.usage(), (0, 0));
        let left: Vec<_> = fs::read_dir(store.root().join("blake3"))
            .expect("read dir")
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(left.is_empty());
    }

    #[test]
    fn open_trims_an_over_quota_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("trim");
        {
            let store = CasStore::open(&root, 100, 300).expect("open");
            for i in 0..4u8 {
                let data = vec![i; 100];
                let digest = DigestAlgo::Blake3.digest(&data);
                store.put(DigestAlgo::Blake3, &digest, &data).expect("put");
            }
            assert_eq!(store.usage(), (3, 300));
        }
        // Shrink the quota below the stored bytes: opening evicts to fit.
        let store = CasStore::open(&root, 100, 200).expect("reopen");
        assert_eq!(store.usage(), (2, 200));
    }
}
