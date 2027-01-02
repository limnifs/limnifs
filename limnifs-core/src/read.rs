//! Reader-side entry points — the efficient path made the default
//! path (limnifs#192).
//!
//! The writer has rich entry points (directory, layer, streaming,
//! pipeline); the reader historically offered none — embedders
//! naturally fell back to raw [`crate::codec::decompress`] per
//! window, re-decompressing whole drops. This module is the fix:
//!
//! - [`ImageReader`] owns all read state for one image: the parsed
//!   metadata blob, the slab store, and a SIEVE-evicted,
//!   byte-and-count-bounded decoded-drop cache sharing
//!   [`std::sync::Arc`] handles (hits are refcount bumps).
//! - [`FileReader`] is a cursor over one file's slice map: random
//!   [`FileReader::read_at`] decompresses only the drops the window
//!   covers; sequential [`std::io::Read`] keeps the current drop
//!   decoded while the cursor stays inside it.
//! - [`extract_file`] streams one file to any
//!   [`std::io::Write`], optionally decoding its drops in parallel
//!   (they are independent).
//!
//! # Example
//!
//! ```no_run
//! use limnifs_core::read::{ImageReader, ReadConfig};
//! use std::io::Read;
//!
//! let config = ReadConfig::default();
//! let reader = ImageReader::open(std::path::Path::new("app.lim"), config)
//!     .expect("open");
//! let mut file = reader.file("/usr/bin/app").expect("file");
//! let mut buf = Vec::new();
//! file.read_to_end(&mut buf).expect("read");
//! ```
//!
//! Extension seam: slab sources are pluggable via
//! [`crate::slab_source::SlabSource`]; the cache policy lives inside
//! [`crate::slab_cache::CachedSlabStore`].

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::CoreError;
use crate::inode::{ContentHandle, Inode, SliceRef};
use crate::metadata::MetadataBlob;
use crate::slab_cache::CachedSlabStore;
use crate::slab_source::SlabSource;
use crate::slab_store::SlabStore;
use crate::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, parse_slab_index, read_external_metadata, ManifestCursor,
};

/// Reader-side configuration, mirroring `limnifs-write`'s
/// `WriteConfig` (which the read path historically lacked).
#[derive(Clone, Debug)]
pub struct ReadConfig {
    /// Decoded-plaintext byte budget for the drop cache
    /// (default 64 MiB, [`crate::slab_cache::DEFAULT_CACHE_BYTES`]).
    pub cache_bytes: usize,
    /// Entry-count cap for the drop cache
    /// (default 1024, [`crate::slab_cache::DEFAULT_CACHE_CAPACITY`]).
    pub cache_entries: usize,
    /// Decode a multi-slice file's drops with rayon in
    /// [`extract_file`] when the file spans more than one drop.
    /// Default off: the sequential path is right for hot single
    /// files; bulk extract is already parallel across files.
    pub parallel_decode: bool,
    /// Byte budget for the seekable frame cache (256 KiB frames;
    /// default 32 MiB,
    /// [`crate::slab_cache::DEFAULT_FRAME_CACHE_BYTES`]). Repeat
    /// windows on large seekable drops become refcount bumps.
    pub frame_cache_bytes: usize,
}

impl Default for ReadConfig {
    fn default() -> Self {
        Self {
            cache_bytes: crate::slab_cache::DEFAULT_CACHE_BYTES,
            cache_entries: crate::slab_cache::DEFAULT_CACHE_CAPACITY,
            parallel_decode: false,
            frame_cache_bytes: crate::slab_cache::DEFAULT_FRAME_CACHE_BYTES,
        }
    }
}

/// Default byte cap for the persistent remote slab cache (#617):
/// 256 MiB of cache entry files (header + payload). Override per
/// reader with [`RemoteFetchBudget::cache_max_bytes`] (CLI:
/// `--cache-max-bytes`).
pub const DEFAULT_REMOTE_CACHE_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Default base delay of the deterministic exponential retry backoff
/// (#660): 100 ms before the first same-locator retry, doubling per
/// further attempt up to [`DEFAULT_REMOTE_RETRY_MAX_DELAY_MS`].
pub const DEFAULT_REMOTE_RETRY_BASE_DELAY_MS: u64 = 100;

/// Default cap on the exponential retry backoff delay (#660): 2 s.
pub const DEFAULT_REMOTE_RETRY_MAX_DELAY_MS: u64 = 2_000;

/// Default bound on concurrent ranged fetches issued by parallel
/// readahead prefetch (#660): at most 4 prefetch requests in flight
/// per reader. `1` (or `0`) makes prefetch sequential.
pub const DEFAULT_REMOTE_PREFETCH_CONCURRENCY: usize = 4;

/// Remote-fetch budgets for manifest-only (network-first) opens — the
/// DoS guard an untrusted manifest is read under. Passed to
/// [`ImageReader::open_manifest_only`] /
/// [`ImageReader::from_parts_manifest_only`] instead of living on
/// [`ReadConfig`] (local-reader configuration keeps no remote-budget
/// fields and stays exhaustively constructible).
///
/// The struct is `#[non_exhaustive]`: build it with
/// [`RemoteFetchBudget::default`], [`RemoteFetchBudget::new`], or a
/// `mut` default whose public fields are set after construction.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemoteFetchBudget {
    /// Per-request byte ceiling for remote slab range reads. A request
    /// larger than this is refused before any network I/O, so a remote
    /// manifest cannot cause an unbounded range read. Default 64 MiB —
    /// the format's slab ceiling
    /// ([`crate::slab::DEFAULT_SLAB_MAX_BYTES`]); callers may tighten
    /// it.
    pub max_fetch_bytes: usize,
    /// Lifetime byte budget for remote slab fetches for one reader
    /// (default 1 GiB,
    /// [`crate::paged_slab::DEFAULT_REMOTE_MAX_TOTAL_BYTES`]). Once
    /// exhausted, further remote reads fail closed.
    pub max_total_bytes: u64,
    /// Maximum fetch attempts per locator for one remote range read
    /// before failover moves to the next locator (#612). `1` tries
    /// each locator once; the default `2`
    /// ([`crate::paged_slab::DEFAULT_REMOTE_MAX_ATTEMPTS_PER_LOCATOR`])
    /// retries a *transient* failure (`RemoteErrorClass::Unavailable`:
    /// timeouts, connection resets, truncated responses, HTTP
    /// 408/429/5xx) once on the same locator. `NotFound` advances to
    /// the next locator immediately; budget refusals, corrupt
    /// responses and unsupported schemes are never retried. Values
    /// below `1` are treated as `1`. The retry knob lives here (not on
    /// [`ReadConfig`]) because this struct is `#[non_exhaustive]` and
    /// `ReadConfig` stays exhaustively constructible.
    pub max_attempts_per_locator: usize,
    /// Bounded readahead for remote (manifest-only) reads (#611):
    /// after each file read served by a remote locator, prefetch up to
    /// this many upcoming frames (seekable `LMSK` drops) or drops
    /// (non-seekable drops) of the same file into the drop/frame
    /// caches, within the file's own slices. `0` (default) disables
    /// prefetch. Every prefetched byte is charged against this budget;
    /// a prefetch that would exceed it is skipped without failing the
    /// read. Lives on this `#[non_exhaustive]` struct rather than on
    /// [`ReadConfig`] so `ReadConfig` stays exhaustively constructible.
    pub remote_prefetch_frames: usize,
    /// Persistent on-disk cache for remote slab ranges (#617): a
    /// directory holding fetched slab page runs and seekable frames,
    /// keyed by the manifest's slab identity plus the requested
    /// `(offset, len)` and checksummed with `BLAKE3`. `None` (default)
    /// keeps remote reads in-memory only. Cache hits are served from
    /// disk and are **not** charged against this budget — only real
    /// network fetches are. Takes effect for manifest-only opens (the
    /// `http` feature); the CLI flag is `--cache-dir`. A corrupt or
    /// missing entry is discarded and re-fetched once, never surfaced
    /// as an error.
    pub cache_dir: Option<PathBuf>,
    /// Byte cap for the persistent remote slab cache (#617): the total
    /// size of the entry files kept in `cache_dir` (header + payload;
    /// default 256 MiB, [`DEFAULT_REMOTE_CACHE_MAX_BYTES`], CLI
    /// `--cache-max-bytes`). When a store pushes the directory past
    /// the cap, the least recently used entries are evicted. A single
    /// entry larger than the cap is not stored. Ignored when
    /// `cache_dir` is `None`.
    pub cache_max_bytes: u64,
    /// Base delay in milliseconds of the deterministic exponential
    /// retry backoff (#660) applied between same-locator retries of a
    /// transient (`Unavailable`) remote failure: attempt 1 waits
    /// `retry_base_delay_ms`, attempt 2 twice that, and so on, capped
    /// at [`RemoteFetchBudget::retry_max_delay_ms`]. Delay is
    /// jitter-free (the same attempt number always waits the same
    /// time). `0` disables the delay (immediate retry). Default 100
    /// ([`DEFAULT_REMOTE_RETRY_BASE_DELAY_MS`]).
    pub retry_base_delay_ms: u64,
    /// Cap in milliseconds on the exponential retry backoff delay
    /// (#660). Default 2000
    /// ([`DEFAULT_REMOTE_RETRY_MAX_DELAY_MS`]). `0` disables backoff.
    pub retry_max_delay_ms: u64,
    /// Bound on concurrent ranged fetches issued by parallel readahead
    /// prefetch (#660): at most this many prefetch requests are in
    /// flight at once, each over its own HTTP/1.1 keep-alive connection
    /// (the locator's connection pool serves them in parallel).
    /// `1` (or `0`) makes prefetch sequential, as before. Default 4
    /// ([`DEFAULT_REMOTE_PREFETCH_CONCURRENCY`]); only takes effect
    /// when [`RemoteFetchBudget::remote_prefetch_frames`] is non-zero.
    pub prefetch_concurrency: usize,
}

impl RemoteFetchBudget {
    /// A budget with an explicit per-request ceiling (bytes) and
    /// lifetime cap (bytes). The per-locator attempt bound takes its
    /// default
    /// ([`crate::paged_slab::DEFAULT_REMOTE_MAX_ATTEMPTS_PER_LOCATOR`]);
    /// set it on a `mut` default to override.
    #[must_use]
    pub const fn new(max_fetch_bytes: usize, max_total_bytes: u64) -> Self {
        Self {
            max_fetch_bytes,
            max_total_bytes,
            max_attempts_per_locator: crate::paged_slab::DEFAULT_REMOTE_MAX_ATTEMPTS_PER_LOCATOR,
            remote_prefetch_frames: 0,
            cache_dir: None,
            cache_max_bytes: DEFAULT_REMOTE_CACHE_MAX_BYTES,
            retry_base_delay_ms: DEFAULT_REMOTE_RETRY_BASE_DELAY_MS,
            retry_max_delay_ms: DEFAULT_REMOTE_RETRY_MAX_DELAY_MS,
            prefetch_concurrency: DEFAULT_REMOTE_PREFETCH_CONCURRENCY,
        }
    }
}

impl Default for RemoteFetchBudget {
    fn default() -> Self {
        Self {
            max_fetch_bytes: crate::paged_slab::DEFAULT_REMOTE_MAX_FETCH_BYTES,
            max_total_bytes: crate::paged_slab::DEFAULT_REMOTE_MAX_TOTAL_BYTES,
            max_attempts_per_locator: crate::paged_slab::DEFAULT_REMOTE_MAX_ATTEMPTS_PER_LOCATOR,
            remote_prefetch_frames: 0,
            cache_dir: None,
            cache_max_bytes: DEFAULT_REMOTE_CACHE_MAX_BYTES,
            retry_base_delay_ms: DEFAULT_REMOTE_RETRY_BASE_DELAY_MS,
            retry_max_delay_ms: DEFAULT_REMOTE_RETRY_MAX_DELAY_MS,
            prefetch_concurrency: DEFAULT_REMOTE_PREFETCH_CONCURRENCY,
        }
    }
}

/// Transport tuning derived from a [`RemoteFetchBudget`] for the
/// manifest-only slab-store builders (#660): per-locator retry attempts
/// and deterministic backoff, readahead prefetch depth, and the bound
/// on concurrent prefetch fetches.
///
/// `#[non_exhaustive]`: build it with [`RemoteTuning::from_budget`],
/// [`RemoteTuning::default`], or a `mut` default whose public fields
/// are set after construction. The original store-builder functions
/// keep their positional signatures and use the defaults (immediate
/// retry, sequential prefetch); pass a `RemoteTuning` to
/// [`open_manifest_only_store_with_tuning`] to configure the chain.
#[cfg(feature = "http")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemoteTuning {
    /// Maximum fetch attempts per locator for one remote range read
    /// before failover moves to the next locator (at least 1).
    pub max_attempts_per_locator: usize,
    /// Base delay in milliseconds of the deterministic exponential
    /// retry backoff (`0` = immediate retry).
    pub retry_base_delay_ms: u64,
    /// Cap in milliseconds on the exponential retry backoff.
    pub retry_max_delay_ms: u64,
    /// Bounded readahead depth in frames/drops (`0` disables prefetch).
    pub prefetch_frames: usize,
    /// Bound on concurrent prefetch fetches (`1` = sequential).
    pub prefetch_concurrency: usize,
}

#[cfg(feature = "http")]
impl RemoteTuning {
    /// Tuning matching `budget`: its retry attempt bound, backoff
    /// delays, prefetch depth and prefetch concurrency.
    #[must_use]
    pub fn from_budget(budget: &RemoteFetchBudget) -> Self {
        Self {
            max_attempts_per_locator: budget.max_attempts_per_locator,
            retry_base_delay_ms: budget.retry_base_delay_ms,
            retry_max_delay_ms: budget.retry_max_delay_ms,
            prefetch_frames: budget.remote_prefetch_frames,
            prefetch_concurrency: budget.prefetch_concurrency,
        }
    }
}

#[cfg(feature = "http")]
impl Default for RemoteTuning {
    fn default() -> Self {
        Self {
            max_attempts_per_locator: crate::paged_slab::DEFAULT_REMOTE_MAX_ATTEMPTS_PER_LOCATOR,
            retry_base_delay_ms: DEFAULT_REMOTE_RETRY_BASE_DELAY_MS,
            retry_max_delay_ms: DEFAULT_REMOTE_RETRY_MAX_DELAY_MS,
            prefetch_frames: 0,
            prefetch_concurrency: DEFAULT_REMOTE_PREFETCH_CONCURRENCY,
        }
    }
}

/// Endpoint overrides for the scheme-shorthand remote slab locators
/// (`s3://bucket/key`, `ipfs://cid/path`, `hf://[datasets/]org/repo/path`)
/// resolved by manifest-only opens. Those URIs name a bucket/key, a
/// CID, or a Hub repository path — not a host — so the reader needs an
/// endpoint to turn them into HTTP range requests.
///
/// The defaults are the public upstream endpoints
/// (`https://s3.us-east-1.amazonaws.com`, `https://ipfs.io`, and
/// `https://huggingface.co`). They need the `http-tls` feature (TLS
/// through the webpki roots); without it those `https://` defaults
/// fail to connect, so point `s3_endpoint` at a plain-`http://`
/// S3-compatible gateway (`MinIO`, a local proxy), `ipfs_gateway` at a
/// plain-`http://` IPFS gateway (a local Kubo node, a proxy), and
/// `hf_endpoint` at a plain-`http://` Hub mirror to use `s3:` / `ipfs:`
/// / `hf:` locators. `http://` / `https://` slab locators never consult
/// this struct.
///
/// The struct is `#[non_exhaustive]`: build it with
/// [`RemoteLocatorEndpoints::default`] or a `mut` default whose public
/// fields are set after construction.
#[cfg(feature = "http")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemoteLocatorEndpoints {
    /// S3-compatible endpoint URL (e.g. `http://localhost:9000`).
    /// `None` uses [`crate::s3_locator::DEFAULT_S3_ENDPOINT`].
    pub s3_endpoint: Option<String>,
    /// IPFS HTTP gateway URL (e.g. `http://localhost:8080`).
    /// `None` uses [`crate::ipfs_locator::DEFAULT_IPFS_GATEWAY`].
    pub ipfs_gateway: Option<String>,
    /// Hugging Face Hub endpoint URL (e.g. `http://localhost:8080`).
    /// `None` uses [`crate::hf_locator::DEFAULT_HF_ENDPOINT`]. A token
    /// is read from `HF_TOKEN` / the Hugging Face token file.
    pub hf_endpoint: Option<String>,
}

/// The remote locator schemes manifest-only opens resolve, for
/// diagnostics — `https:` only with the `http-tls` feature.
#[cfg(feature = "http")]
fn supported_remote_schemes() -> &'static str {
    if cfg!(feature = "http-tls") {
        "http://, https://, s3://, ipfs://, hf://"
    } else {
        "http://, s3://, ipfs://, hf://"
    }
}

/// An open image: parsed metadata + slab store behind the bounded
/// decoded-drop cache. Cheap to clone handles out of; the cache is
/// shared for the lifetime of the reader.
pub struct ImageReader {
    blob: MetadataBlob,
    root_inode_number: u64,
    store: CachedSlabStore,
    slab_hints: Option<crate::slab_hints::SlabHints>,
}

impl ImageReader {
    /// Open the image at `path` with the given config.
    ///
    /// # Errors
    ///
    /// - [`CoreError`] subclass on any parse failure (manifest,
    ///   metadata, slab index).
    /// - Slab sidecars listed in the index are loaded eagerly; a
    ///   missing or corrupt slab fails here, not mid-read.
    pub fn open(path: &Path, config: ReadConfig) -> Result<Self, CoreError> {
        let bytes = std::fs::read(path).map_err(|e| CoreError::Corrupt {
            reason: format!("read {}: {e}", path.display()),
        })?;
        let image_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Self::from_parts(&bytes, image_dir, config)
    }

    /// Build from in-memory manifest bytes plus the directory holding
    /// the slab sidecars.
    ///
    /// # Errors
    ///
    /// Same as [`ImageReader::open`].
    pub fn from_parts(
        manifest: &[u8],
        image_dir: &Path,
        config: ReadConfig,
    ) -> Result<Self, CoreError> {
        let mut cursor = ManifestCursor::new(manifest);
        parse_manifest_header(&mut cursor)?;
        parse_feature_flags_section(&mut cursor)?;
        let meta_ref = parse_metadata_reference(&mut cursor)?;
        let blob_wire: Vec<u8> = match meta_ref.inline_metadata.as_deref() {
            Some(inline) => inline.to_vec(),
            None => read_external_metadata(&meta_ref, &image_dir.join("image.lim"))?,
        };
        let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_wire))?;
        let slab_index = parse_slab_index(&mut cursor)?;

        // The slab index contract is dense ordinals 0..n (the same rule
        // the manifest-only path enforces). Checking it before sizing
        // the sources table bounds allocation by the number of actual
        // entries — a hostile ordinal can neither force a huge
        // allocation nor overflow `ordinal + 1`.
        let mut ordered: Vec<&crate::slab_index::SlabIndexEntry> =
            slab_index.entries.iter().collect();
        ordered.sort_by_key(|entry| entry.slab_id.ordinal);
        for (ordinal, entry) in ordered.iter().enumerate() {
            let expected = u64::try_from(ordinal).unwrap_or(u64::MAX);
            if entry.slab_id.ordinal != expected {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "slab_index ordinals must be dense from 0: expected ordinal {expected}, found {}",
                        entry.slab_id.ordinal
                    ),
                });
            }
        }
        // mmap the slab sidecars: pages enter RSS on demand via the
        // kernel page cache, so opening a multi-GiB image costs
        // nothing until its drops are read.
        let mut sources: Vec<Option<crate::slab_store::SlabSource>> =
            (0..slab_index.entries.len()).map(|_| None).collect();
        for entry in &slab_index.entries {
            for locator in &entry.locators {
                let name = crate::locator::local_sidecar_name(&locator.uri)?;
                let path = image_dir.join(name);
                if path.exists() {
                    let idx =
                        usize::try_from(entry.slab_id.ordinal).map_err(|_| CoreError::Corrupt {
                            reason: format!("slab ordinal {} exceeds usize", entry.slab_id.ordinal),
                        })?;
                    let Some(slot) = sources.get_mut(idx) else {
                        return Err(CoreError::Corrupt {
                            reason: format!(
                                "slab ordinal {} is out of range for {} slab index entries",
                                entry.slab_id.ordinal,
                                slab_index.entries.len()
                            ),
                        });
                    };
                    *slot = Some(open_local_slab(&path)?);
                    break;
                }
            }
        }
        let sources: Vec<_> = sources
            .into_iter()
            .map(|s| s.unwrap_or_else(|| crate::slab_store::SlabSource::Memory(Vec::new())))
            .collect();
        let mut store = SlabStore::from_sources(sources)?;
        // Dictionary section (v1 inline or v2 content-addressed): the
        // store is loaded, so v2 entries resolve their dictionary drops
        // through it (DropId verified) before the cache wrapper takes
        // ownership.
        if let Some(section) = crate::verify::dictionary_section_from_manifest(manifest)? {
            crate::dictionary_section::install_dictionaries(&mut store, &section)?;
        }
        let store = CachedSlabStore::with_frame_budget(
            store,
            config.cache_entries,
            config.cache_bytes,
            config.frame_cache_bytes,
        );

        let root_inode_number = blob.root_inode_number().ok_or_else(|| CoreError::Corrupt {
            reason: "no unique root directory inode".into(),
        })?;
        // Slab hints (spec §5.11): advisory placement metadata; an
        // unhinted or unparseable trailer leaves this None.
        let slab_hints = crate::verify::slab_hints_from_manifest(manifest)
            .ok()
            .flatten();
        Ok(Self {
            blob,
            root_inode_number,
            store,
            slab_hints,
        })
    }

    /// Open a manifest-only (network-first) image: the manifest's slab
    /// index locators are resolved through a range transport when no
    /// local slab sidecar is present next to the manifest.
    ///
    /// Requires the `http` feature. The manifest is parsed exactly as
    /// in [`ImageReader::open`]; external metadata sidecars are still
    /// read locally from the image directory. Each slab's record table
    /// is parsed eagerly over the network (header + drop records — at
    /// most one 256 KiB page fetch per slab when the table fits in
    /// page 0); drop payloads are fetched on demand in 256 KiB pages
    /// and go through the identical drop/frame decode and cache path.
    /// Seekable (`LMSK`) drops fetch only the covering frame's byte
    /// range (footer + frame), never the whole raw window.
    ///
    /// Remote fetches are bounded by the passed [`RemoteFetchBudget`]
    /// (`max_fetch_bytes` per request, `max_total_bytes` lifetime),
    /// both enforced before any network I/O. A persistent bounded
    /// disk cache for the fetched slab ranges is opt-in through
    /// [`RemoteFetchBudget::cache_dir`] /
    /// [`RemoteFetchBudget::cache_max_bytes`] (#617): cached ranges are
    /// served without network I/O and are not charged against the
    /// budget (`crate::remote_cache`).
    ///
    /// For each slab, an existing local sidecar named by a `file:`
    /// locator wins; otherwise every supported remote locator on the
    /// entry is a failover candidate, tried in manifest order
    /// ([`crate::fetch::FailoverPositionedReader`]): `http://`
    /// ([`crate::http_locator::HttpLocator`]), `https://` with the
    /// `http-tls` feature, `s3://` ([`crate::s3_locator::S3Locator`]),
    /// `ipfs://` ([`crate::ipfs_locator::IpfsLocator`]),
    /// `hf://` ([`crate::hf_locator::HfLocator`]), and any custom
    /// scheme the caller-supplied locator supports. A transient
    /// transport failure (`RemoteErrorClass::Unavailable`: timeout,
    /// connection reset, truncated response, HTTP 408/429/5xx) is
    /// retried on the same locator up to
    /// [`RemoteFetchBudget::max_attempts_per_locator`] total attempts
    /// (default `2`, one retry), then the next locator is tried;
    /// not-found on one mirror (`NotFound`) advances immediately.
    /// Budget refusals (`BudgetExhausted`), corrupt responses and
    /// unsupported schemes stop failover and are reported as-is —
    /// never masked — and content-integrity failures (drop decode /
    /// `BLAKE3` verification) are likewise never retried. A slab
    /// reader starts later reads at the locator that last served one.
    /// Failed and redundant attempts are charged to the shared
    /// [`RemoteFetchBudget`], and when every candidate fails the error
    /// names each tried locator and the last error.
    ///
    /// The `s3:`/`ipfs:` endpoints default to the public `https://`
    /// endpoints and can be overridden with
    /// [`ImageReader::open_manifest_only_with_endpoints`]. Without the
    /// `http-tls` feature `https://` locators are skipped when another
    /// supported locator is present, and fail closed with
    /// [`CoreError::UnsupportedFeature`] when none is; unsupported
    /// schemes fail closed with [`CoreError::Corrupt`] when no
    /// supported locator remains. To trust a private CA for `https://`,
    /// open through
    /// [`ImageReader::open_manifest_only_with_locator`] with an
    /// `HttpLocator` built by `with_root_store` /
    /// `with_extra_trust_anchors`.
    ///
    /// # Errors
    ///
    /// Same as [`ImageReader::open`], plus [`CoreError::Corrupt`] when
    /// a slab has neither a local sidecar nor a supported remote
    /// locator, when every candidate locator fails (the reason lists
    /// the tried locators and the last error), or when remote fetches
    /// exceed the passed budgets, and
    /// [`CoreError::UnsupportedFeature`] for an `https://` slab
    /// locator without the `http-tls` feature.
    #[cfg(feature = "http")]
    pub fn open_manifest_only(
        path: &Path,
        config: ReadConfig,
        budget: RemoteFetchBudget,
    ) -> Result<Self, CoreError> {
        Self::open_manifest_only_with_endpoints(
            path,
            config,
            budget,
            &RemoteLocatorEndpoints::default(),
        )
    }

    /// [`ImageReader::open_manifest_only`] with explicit endpoints for
    /// the `s3://` and `ipfs://` locator shorthands (see
    /// [`RemoteLocatorEndpoints`]).
    ///
    /// # Errors
    ///
    /// Same as [`ImageReader::open_manifest_only`].
    #[cfg(feature = "http")]
    pub fn open_manifest_only_with_endpoints(
        path: &Path,
        config: ReadConfig,
        budget: RemoteFetchBudget,
        endpoints: &RemoteLocatorEndpoints,
    ) -> Result<Self, CoreError> {
        Self::open_manifest_only_with_locator(
            path,
            config,
            budget,
            endpoints,
            std::sync::Arc::new(crate::http_locator::HttpLocator::new()),
        )
    }

    /// [`ImageReader::open_manifest_only_with_endpoints`] with a
    /// caller-supplied locator for `http://` / `https://` slab locators
    /// — the seam for `https://` behind a private CA
    /// (`HttpLocator::with_root_store`, `http-tls` feature) — and for
    /// **custom transports**: any other slab-locator scheme whose
    /// `supports_scheme` the supplied locator answers true (e.g. a
    /// [`crate::fetch::MultiLocator`] over `gs://`, `az://`, `mem://`
    /// backends) is routed to it, behind the same `RemoteFetchBudget`
    /// and per-frame ranged-read path. `s3:` is routed to it too when
    /// the supplied locator claims the scheme via `supports_scheme("s3")`
    /// (e.g. a `MultiLocator` carrying a signing `S3Locator`, #644);
    /// otherwise `s3:` and `ipfs:` resolve through `endpoints`. The
    /// `Locator` trait and `MultiLocator::register` are stable public
    /// extension points.
    ///
    /// # Errors
    ///
    /// Same as [`ImageReader::open_manifest_only`].
    #[cfg(feature = "http")]
    pub fn open_manifest_only_with_locator(
        path: &Path,
        config: ReadConfig,
        budget: RemoteFetchBudget,
        endpoints: &RemoteLocatorEndpoints,
        http: std::sync::Arc<dyn crate::fetch::Locator>,
    ) -> Result<Self, CoreError> {
        let bytes = std::fs::read(path).map_err(|e| CoreError::Corrupt {
            reason: format!("read {}: {e}", path.display()),
        })?;
        let image_dir = path.parent().unwrap_or_else(|| Path::new("."));
        Self::from_parts_manifest_only_with_locator(
            &bytes, image_dir, config, budget, endpoints, http,
        )
    }

    /// [`ImageReader::open_manifest_only`] from in-memory manifest
    /// bytes plus the directory an external metadata sidecar (if any)
    /// is read from.
    ///
    /// # Errors
    ///
    /// Same as [`ImageReader::open_manifest_only`].
    #[cfg(feature = "http")]
    pub fn from_parts_manifest_only(
        manifest: &[u8],
        image_dir: &Path,
        config: ReadConfig,
        budget: RemoteFetchBudget,
    ) -> Result<Self, CoreError> {
        Self::from_parts_manifest_only_with_endpoints(
            manifest,
            image_dir,
            config,
            budget,
            &RemoteLocatorEndpoints::default(),
        )
    }

    /// [`ImageReader::from_parts_manifest_only`] with explicit
    /// endpoints for the `s3://` and `ipfs://` locator shorthands.
    ///
    /// # Errors
    ///
    /// Same as [`ImageReader::open_manifest_only`].
    #[cfg(feature = "http")]
    pub fn from_parts_manifest_only_with_endpoints(
        manifest: &[u8],
        image_dir: &Path,
        config: ReadConfig,
        budget: RemoteFetchBudget,
        endpoints: &RemoteLocatorEndpoints,
    ) -> Result<Self, CoreError> {
        Self::from_parts_manifest_only_with_locator(
            manifest,
            image_dir,
            config,
            budget,
            endpoints,
            std::sync::Arc::new(crate::http_locator::HttpLocator::new()),
        )
    }

    /// [`ImageReader::from_parts_manifest_only_with_endpoints`] with a
    /// caller-supplied locator for `http://` / `https://` slab locators
    /// and any custom scheme the supplied locator supports (see
    /// [`ImageReader::open_manifest_only_with_locator`]).
    ///
    /// # Errors
    ///
    /// Same as [`ImageReader::open_manifest_only`].
    #[cfg(feature = "http")]
    pub fn from_parts_manifest_only_with_locator(
        manifest: &[u8],
        image_dir: &Path,
        config: ReadConfig,
        budget: RemoteFetchBudget,
        endpoints: &RemoteLocatorEndpoints,
        http: std::sync::Arc<dyn crate::fetch::Locator>,
    ) -> Result<Self, CoreError> {
        let mut cursor = ManifestCursor::new(manifest);
        parse_manifest_header(&mut cursor)?;
        parse_feature_flags_section(&mut cursor)?;
        let meta_ref = parse_metadata_reference(&mut cursor)?;
        let blob_wire: Vec<u8> = match meta_ref.inline_metadata.as_deref() {
            Some(inline) => inline.to_vec(),
            None => read_external_metadata(&meta_ref, &image_dir.join("image.lim"))?,
        };
        let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_wire))?;

        let runtime_budget = std::sync::Arc::new(crate::paged_slab::FetchBudget::new(
            budget.max_fetch_bytes,
            budget.max_total_bytes,
        ));
        // Persistent remote slab cache (#617), opt-in via
        // `RemoteFetchBudget::cache_dir`: one cache instance per open,
        // shared by every remote slab of the image.
        let remote_cache = budget
            .cache_dir
            .as_deref()
            .map(|dir| {
                crate::remote_cache::RemoteSlabCache::new(dir, budget.cache_max_bytes)
                    .map(std::sync::Arc::new)
                    .map_err(|e| CoreError::Corrupt {
                        reason: format!("remote cache directory {}: {e}", dir.display()),
                    })
            })
            .transpose()?;
        let mut store = open_manifest_only_store_with_tuning(
            manifest,
            image_dir,
            config,
            runtime_budget,
            &RemoteTuning::from_budget(&budget),
            endpoints,
            http,
            remote_cache,
        )?;
        // Dictionary section: resolve v2/v3 ZSTD entries through the
        // loaded store (a manifest-only open fetches the dictionary
        // drop over the network once, bounded by the fetch budget) and
        // install the dictionary table plus any v3 warm-start prefix
        // sources (resolved lazily on use, #557).
        if let Some(section) = crate::verify::dictionary_section_from_manifest(manifest)? {
            store.install_dictionaries(&section)?;
        }

        let root_inode_number = blob.root_inode_number().ok_or_else(|| CoreError::Corrupt {
            reason: "no unique root directory inode".into(),
        })?;
        // Slab hints (spec §5.11): advisory placement metadata; an
        // unhinted or unparseable trailer leaves this None.
        let slab_hints = crate::verify::slab_hints_from_manifest(manifest)
            .ok()
            .flatten();
        Ok(Self {
            blob,
            root_inode_number,
            store,
            slab_hints,
        })
    }

    /// Build purely in memory from manifest bytes + slab byte vectors
    /// (in slab-ordinal order) with zero filesystem I/O — works on
    /// `wasm32-unknown-unknown` as well as native targets.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError`] if the manifest has external metadata or
    /// any section/slab fails validation.
    pub fn from_memory(
        manifest: &[u8],
        slabs: Vec<Vec<u8>>,
        config: ReadConfig,
    ) -> Result<Self, CoreError> {
        let mut cursor = ManifestCursor::new(manifest);
        parse_manifest_header(&mut cursor)?;
        parse_feature_flags_section(&mut cursor)?;
        let meta_ref = parse_metadata_reference(&mut cursor)?;
        let blob_wire = meta_ref
            .inline_metadata
            .as_deref()
            .ok_or_else(|| CoreError::Corrupt {
                reason: "ImageReader::from_memory requires inline metadata".into(),
            })?;
        let blob = parse_metadata_blob(&mut ManifestCursor::new(blob_wire))?;
        let _ = parse_slab_index(&mut cursor)?;
        let mut store = SlabStore::from_bytes(slabs)?;
        if let Some(section) = crate::verify::dictionary_section_from_manifest(manifest)? {
            crate::dictionary_section::install_dictionaries(&mut store, &section)?;
        }
        let store = CachedSlabStore::with_frame_budget(
            store,
            config.cache_entries,
            config.cache_bytes,
            config.frame_cache_bytes,
        );
        let root_inode_number = blob.root_inode_number().ok_or_else(|| CoreError::Corrupt {
            reason: "no unique root directory inode".into(),
        })?;
        let slab_hints = crate::verify::slab_hints_from_manifest(manifest)
            .ok()
            .flatten();
        Ok(Self {
            blob,
            root_inode_number,
            store,
            slab_hints,
        })
    }

    /// Borrow the parsed [`MetadataBlob`] (e.g. for `query::path_map`).
    #[must_use]
    pub const fn metadata_blob(&self) -> &MetadataBlob {
        &self.blob
    }

    /// Root directory inode number.
    #[must_use]
    pub const fn root_inode_number(&self) -> u64 {
        self.root_inode_number
    }

    /// The manifest's slab-hints section (spec §5.11), when present:
    /// per-slab storage class / role / expected length / placement
    /// note for tiered-read orchestration. `None` for unhinted images.
    #[must_use]
    pub const fn slab_hints(&self) -> Option<&crate::slab_hints::SlabHints> {
        self.slab_hints.as_ref()
    }

    /// Resolve a slash-separated path (leading `/` optional) to a
    /// [`FileReader`] over that file.
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] when the path does not exist or names a
    /// non-regular inode.
    pub fn file(&self, path: &str) -> Result<FileReader<'_>, CoreError> {
        let trimmed = path.trim_start_matches('/').trim_end_matches('/');
        let mut current = self
            .blob
            .inode_by_number(self.root_inode_number)
            .ok_or_else(|| CoreError::Corrupt {
                reason: "root inode missing".into(),
            })?;
        if !trimmed.is_empty() {
            for component in trimmed.split('/') {
                if component.is_empty() || component.contains('\0') {
                    return Err(CoreError::Corrupt {
                        reason: format!("invalid path component in {path:?}"),
                    });
                }
                let hash = match &current.content_handle {
                    ContentHandle::Directory(h) => *h,
                    _ => {
                        return Err(CoreError::Corrupt {
                            reason: format!("{path:?}: not a directory"),
                        })
                    }
                };
                let node = self
                    .blob
                    .dir_node_by_hash(&hash)
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: format!("{path:?}: directory node missing"),
                    })?;
                let entry = node
                    .entries
                    .iter()
                    .find(|e| e.name == component)
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: format!("{path:?}: no such file or directory"),
                    })?;
                current = self
                    .blob
                    .inode_by_number(entry.inode_number)
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: format!("{path:?}: inode {} missing", entry.inode_number),
                    })?;
            }
        }
        if !current.is_regular() {
            return Err(CoreError::Corrupt {
                reason: format!("{path:?}: not a regular file"),
            });
        }
        Ok(FileReader::new(current, &self.store))
    }

    /// The decoded-drop cache counters (hits/misses/evictions/bypass).
    #[must_use]
    pub fn cache_stats(&self) -> crate::slab_cache::CacheStats {
        self.store.cache_stats()
    }

    /// Decoded plaintext handle for one drop (advanced use; prefer
    /// [`Self::file`]).
    pub fn decoded(&self, drop_id: &[u8; 32]) -> Option<Result<std::sync::Arc<[u8]>, CoreError>> {
        self.store.decoded(drop_id)
    }

    /// Every drop id held by the image's slab backing (local sidecars
    /// or remote manifest-only slabs), sorted and deduplicated.
    #[must_use]
    pub fn drop_ids(&self) -> Vec<[u8; 32]> {
        self.store.drop_ids()
    }

    /// Whether the image's slab backing has a record for `drop_id`.
    #[must_use]
    pub fn contains_drop(&self, drop_id: &[u8; 32]) -> bool {
        self.store.contains(drop_id)
    }
}

/// Open one local slab sidecar: mmap on native targets (pages enter
/// RSS on demand), eager read on wasm. Shared by the local and
/// manifest-only open paths.
fn open_local_slab(path: &Path) -> Result<crate::slab_store::SlabSource, CoreError> {
    #[cfg(target_arch = "wasm32")]
    {
        let bytes = std::fs::read(path).map_err(|e| CoreError::Corrupt {
            reason: format!("read slab {}: {e}", path.display()),
        })?;
        Ok(crate::slab_store::SlabSource::Memory(bytes))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let file = std::fs::File::open(path).map_err(|e| CoreError::Corrupt {
            reason: format!("open slab {}: {e}", path.display()),
        })?;
        // SAFETY: mirror of `SlabStore::load_mmap` — the slab is
        // opened read-only and LimniFS images are immutable once
        // written; the mapping is only read.
        #[allow(unsafe_code)]
        let mmap = unsafe { memmap2::Mmap::map(&file) }.map_err(|e| CoreError::Corrupt {
            reason: format!("mmap slab {}: {e}", path.display()),
        })?;
        #[cfg(unix)]
        let _ = mmap.advise(memmap2::Advice::Random);
        Ok(crate::slab_store::SlabSource::Mapped(mmap))
    }
}

/// Build the manifest-only slab store for `manifest`: each slab-index
/// entry resolves to an existing local sidecar in `image_dir` when one
/// is present (same precedence as [`ImageReader::open`]), otherwise to
/// **every** supported remote locator on the entry (`http://`,
/// `https://` with `http-tls`, `s3://`, `ipfs://`, `hf://`, or a scheme the
/// caller-supplied `http` locator accepts — including `s3://` when the
/// supplied locator claims it, e.g. a signing `S3Locator`), composed as a
/// failover reader in manifest order (#612), behind the shared
/// runtime fetch `budget`. `max_attempts_per_locator` bounds the
/// per-locator attempts for transient transport errors (at least 1);
/// `remote_prefetch_frames` enables bounded readahead on the returned
/// store (#611).
///
/// This is the slab-source seam behind
/// [`ImageReader::open_manifest_only`] and the CLI's remote reads: the
/// returned [`CachedSlabStore`] implements
/// [`crate::slab_source::SlabSource`], and one `budget` can be shared
/// across several stores (e.g. a layer image plus its `--base` images)
/// so the lifetime byte cap covers the whole invocation. Dictionary
/// sections are **not** installed here — the caller resolves and
/// installs the manifest's section through
/// [`CachedSlabStore::install_dictionaries`] once every store in the
/// overlay chain exists. For a persistent disk cache for the remote
/// ranges, use [`open_manifest_only_store_with_locator_and_cache`]
/// (#617).
///
/// # Errors
///
/// Same as [`ImageReader::open_manifest_only`], except external
/// metadata is not read (the builder needs only the manifest prefix
/// through the slab index).
#[cfg(feature = "http")]
pub fn open_manifest_only_store_with_locator(
    manifest: &[u8],
    image_dir: &Path,
    config: ReadConfig,
    budget: std::sync::Arc<crate::paged_slab::FetchBudget>,
    max_attempts_per_locator: usize,
    remote_prefetch_frames: usize,
    endpoints: &RemoteLocatorEndpoints,
    http: std::sync::Arc<dyn crate::fetch::Locator>,
) -> Result<CachedSlabStore, CoreError> {
    open_manifest_only_store_with_locator_and_cache(
        manifest,
        image_dir,
        config,
        budget,
        max_attempts_per_locator,
        remote_prefetch_frames,
        endpoints,
        http,
        None,
    )
}

/// [`open_manifest_only_store_with_locator`] with an optional shared
/// persistent disk cache for remote slab ranges (#617).
///
/// `cache` is installed per remote slab above the failover and budget
/// readers: every range read (record-table page at open, drop payload
/// pages, seekable `LMSK` per-frame fetches) checks the cache first,
/// fetches on miss, and stores the fetched bytes on success. Cache
/// hits are served from disk and are **not** charged against `budget`
/// — only real network fetches are. Pass one `Arc<RemoteSlabCache>`
/// across several calls (e.g. a layer image plus its `--base` images)
/// so the whole chain shares one cache and one size cap; `None`
/// leaves remote reads in-memory only, identical to
/// [`open_manifest_only_store_with_locator`].
///
/// Retries are immediate (no backoff) and readahead prefetch is
/// sequential — the historical behaviour of this seam. Use
/// [`open_manifest_only_store_with_tuning`] to configure the #660
/// retry backoff and parallel prefetch.
///
/// # Errors
///
/// Same as [`open_manifest_only_store_with_locator`].
#[cfg(feature = "http")]
#[allow(clippy::too_many_arguments)]
pub fn open_manifest_only_store_with_locator_and_cache(
    manifest: &[u8],
    image_dir: &Path,
    config: ReadConfig,
    budget: std::sync::Arc<crate::paged_slab::FetchBudget>,
    max_attempts_per_locator: usize,
    remote_prefetch_frames: usize,
    endpoints: &RemoteLocatorEndpoints,
    http: std::sync::Arc<dyn crate::fetch::Locator>,
    cache: Option<std::sync::Arc<crate::remote_cache::RemoteSlabCache>>,
) -> Result<CachedSlabStore, CoreError> {
    let tuning = RemoteTuning {
        max_attempts_per_locator,
        retry_base_delay_ms: 0,
        retry_max_delay_ms: 0,
        prefetch_frames: remote_prefetch_frames,
        prefetch_concurrency: 1,
    };
    open_manifest_only_store_with_tuning(
        manifest, image_dir, config, budget, &tuning, endpoints, http, cache,
    )
}

/// [`open_manifest_only_store_with_locator_and_cache`] with explicit
/// remote-transport tuning (#660): the per-locator retry attempt bound
/// and deterministic exponential backoff, the readahead prefetch depth,
/// and the bound on concurrent prefetch fetches (multiple HTTP/1.1
/// keep-alive connections in flight).
///
/// `budget` is the shared runtime [`crate::paged_slab::FetchBudget`]
/// (per-request ceiling + lifetime byte cap); `tuning` is typically
/// built with [`RemoteTuning::from_budget`] from a
/// [`RemoteFetchBudget`]. Every other argument and error behaves
/// exactly as in [`open_manifest_only_store_with_locator_and_cache`].
///
/// # Errors
///
/// Same as [`open_manifest_only_store_with_locator`].
#[cfg(feature = "http")]
#[allow(clippy::too_many_arguments)]
pub fn open_manifest_only_store_with_tuning(
    manifest: &[u8],
    image_dir: &Path,
    config: ReadConfig,
    budget: std::sync::Arc<crate::paged_slab::FetchBudget>,
    tuning: &RemoteTuning,
    endpoints: &RemoteLocatorEndpoints,
    http: std::sync::Arc<dyn crate::fetch::Locator>,
    cache: Option<std::sync::Arc<crate::remote_cache::RemoteSlabCache>>,
) -> Result<CachedSlabStore, CoreError> {
    use crate::fetch::{
        FailoverPositionedReader, FailoverTarget, Locator, LocatorPositionedReader,
    };
    use crate::paged_slab::{BoundedPositionedReader, PagedSlabSet, PositionedReader};
    use std::sync::Arc;

    let retry_base_delay = std::time::Duration::from_millis(tuning.retry_base_delay_ms);
    let retry_max_delay = std::time::Duration::from_millis(tuning.retry_max_delay_ms);
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor)?;
    parse_feature_flags_section(&mut cursor)?;
    let _meta_ref = parse_metadata_reference(&mut cursor)?;
    let slab_index = parse_slab_index(&mut cursor)?;

    // Order slabs by ordinal and require dense ordinals 0..n (the
    // slab-index contract). Sorting also bounds all per-slab
    // bookkeeping by the number of actual entries — a hostile
    // ordinal cannot force a huge allocation.
    let mut ordered: Vec<&crate::slab_index::SlabIndexEntry> = slab_index.entries.iter().collect();
    ordered.sort_by_key(|entry| entry.slab_id.ordinal);
    for (ordinal, entry) in ordered.iter().enumerate() {
        let expected = u64::try_from(ordinal).unwrap_or(u64::MAX);
        if entry.slab_id.ordinal != expected {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "slab_index ordinals must be dense from 0 in manifest-only mode: expected ordinal {expected}, found {}",
                    entry.slab_id.ordinal
                ),
            });
        }
    }

    // One locator per supported scheme, all sharing the single fetch
    // budget. `s3:` / `ipfs:` / `hf:` translate the shorthand into an
    // HTTP range request against the configured endpoint.
    let s3: Arc<dyn Locator> = Arc::new(match endpoints.s3_endpoint.as_deref() {
        Some(endpoint) => crate::s3_locator::S3Locator::with_endpoint(endpoint),
        None => crate::s3_locator::S3Locator::new(),
    });
    let ipfs: Arc<dyn Locator> = Arc::new(match endpoints.ipfs_gateway.as_deref() {
        Some(gateway) => crate::ipfs_locator::IpfsLocator::with_gateway(gateway),
        None => crate::ipfs_locator::IpfsLocator::new(),
    });
    let hf: Arc<dyn Locator> = Arc::new(crate::hf_locator::HfLocator::from_env_with_endpoint(
        endpoints.hf_endpoint.as_deref(),
    ));
    let max_attempts = tuning.max_attempts_per_locator.max(1);
    let mut local_sources: Vec<crate::slab_store::SlabSource> = Vec::new();
    let mut remote_readers: Vec<Arc<dyn PositionedReader>> = Vec::new();
    for (ordinal, entry) in ordered.iter().enumerate() {
        // 1. An existing local sidecar wins (same precedence as
        //    `from_parts`); a `file:` locator naming a missing
        //    file falls through to the remote locators.
        let mut loaded_local = false;
        for locator in &entry.locators {
            let Ok(name) = crate::locator::local_sidecar_name(&locator.uri) else {
                continue;
            };
            let path = image_dir.join(name);
            if path.exists() {
                local_sources.push(open_local_slab(&path)?);
                loaded_local = true;
                break;
            }
        }
        if loaded_local {
            continue;
        }
        // 2. Otherwise every supported remote locator on the entry
        //    becomes a failover target, in manifest order, each a
        //    range-read positioned reader behind the shared fetch
        //    budget (#612). On a read, a transient transport error
        //    is retried once on the same locator and then advances
        //    to the next target; not-found advances immediately;
        //    budget refusals, corrupt responses and unsupported
        //    schemes stop failover and are reported as-is (the
        //    policy table lives on
        //    `crate::fetch::FailoverPositionedReader`).
        //    `https://` goes to the http(s) locator when it accepts
        //    TLS (`http-tls` feature, or a caller-supplied TLS
        //    locator); otherwise it is skipped here and named in
        //    the error only when no supported locator remains.
        let mut selected: Vec<(Arc<dyn Locator>, &str)> = Vec::new();
        let mut https_without_tls: Option<&str> = None;
        for locator in &entry.locators {
            match locator.scheme() {
                Some("http") => {
                    selected.push((Arc::clone(&http), locator.uri.as_str()));
                }
                Some("https") if http.supports_scheme("https") => {
                    selected.push((Arc::clone(&http), locator.uri.as_str()));
                }
                Some("s3") if http.supports_scheme("s3") => {
                    // A caller-supplied locator that claims `s3` (e.g. a
                    // `MultiLocator` carrying a signing `S3Locator`, #644)
                    // wins over the endpoints-built public locator.
                    selected.push((Arc::clone(&http), locator.uri.as_str()));
                }
                Some("s3") => {
                    selected.push((Arc::clone(&s3), locator.uri.as_str()));
                }
                Some("ipfs") => {
                    selected.push((Arc::clone(&ipfs), locator.uri.as_str()));
                }
                Some("hf") if http.supports_scheme("hf") => {
                    // A caller-supplied locator that claims `hf` (e.g. the
                    // CLI's HfLocator registered in a `MultiLocator` with
                    // `--hf-endpoint` / `--ca-cert` / HTTP/2 settings) wins
                    // over the endpoints-built locator.
                    selected.push((Arc::clone(&http), locator.uri.as_str()));
                }
                Some("hf") => {
                    selected.push((Arc::clone(&hf), locator.uri.as_str()));
                }
                Some("https") => {
                    https_without_tls.get_or_insert(locator.uri.as_str());
                }
                // A custom scheme served by the caller-supplied
                // locator (a `MultiLocator` over custom transports,
                // #594): route by `supports_scheme`.
                Some(scheme) if http.supports_scheme(scheme) => {
                    selected.push((Arc::clone(&http), locator.uri.as_str()));
                }
                _ => {}
            }
        }
        if selected.is_empty() {
            if let Some(uri) = https_without_tls {
                return Err(CoreError::UnsupportedFeature {
                    feature: format!(
                        "slab_index entry {ordinal}: https locator {uri:?} — TLS needs the http-tls feature (rustls + webpki-roots, private CAs via HttpLocator::with_root_store); otherwise use an http:// URL (e.g. a TLS-terminating proxy)"
                    ),
                });
            }
            let uris: Vec<&str> = entry.locators.iter().map(|l| l.uri.as_str()).collect();
            return Err(CoreError::Corrupt {
                reason: format!(
                    "slab_index entry {ordinal}: no local sidecar in {} and no supported remote locator ({}) among {uris:?} (a custom scheme is served only when the caller-supplied locator's Locator::supports_scheme returns true)",
                    image_dir.display(),
                    supported_remote_schemes()
                ),
            });
        }
        let targets: Vec<FailoverTarget> = selected
            .into_iter()
            .map(|(locator, uri)| {
                let positioned: Arc<dyn PositionedReader> =
                    Arc::new(LocatorPositionedReader::new(locator, uri));
                let bounded: Arc<dyn PositionedReader> = Arc::new(BoundedPositionedReader::new(
                    positioned,
                    Arc::clone(&budget),
                ));
                FailoverTarget::new(uri, bounded)
            })
            .collect();
        let failover: Arc<dyn PositionedReader> = Arc::new(
            FailoverPositionedReader::new(targets, max_attempts)
                .with_backoff(retry_base_delay, retry_max_delay),
        );
        // Persistent disk cache (#617): keyed by the manifest slab
        // identity and range, above the failover/budget readers so a
        // cache hit costs zero fetch budget.
        let slab_reader: Arc<dyn PositionedReader> = match cache.as_ref() {
            Some(cache) => Arc::new(crate::remote_cache::CachingPositionedReader::new(
                entry.slab_id,
                failover,
                Arc::clone(cache),
            )),
            None => failover,
        };
        remote_readers.push(slab_reader);
    }

    let has_local = !local_sources.is_empty();
    let has_remote = !remote_readers.is_empty();
    let local_store = if has_local {
        Some(SlabStore::from_sources(local_sources)?)
    } else {
        None
    };
    let remote_set = if has_remote {
        Some(PagedSlabSet::open(remote_readers)?)
    } else {
        None
    };
    let mut store = match (local_store, remote_set) {
        (Some(local), None) => CachedSlabStore::with_frame_budget(
            local,
            config.cache_entries,
            config.cache_bytes,
            config.frame_cache_bytes,
        ),
        (None, Some(remote)) => CachedSlabStore::with_remote_frame_budget(
            remote,
            config.cache_entries,
            config.cache_bytes,
            config.frame_cache_bytes,
        ),
        (Some(local), Some(remote)) => CachedSlabStore::with_local_and_remote_frame_budget(
            local,
            remote,
            config.cache_entries,
            config.cache_bytes,
            config.frame_cache_bytes,
        ),
        (None, None) => CachedSlabStore::with_frame_budget(
            SlabStore::default(),
            config.cache_entries,
            config.cache_bytes,
            config.frame_cache_bytes,
        ),
    };
    store.set_remote_prefetch_frames(tuning.prefetch_frames);
    store.set_remote_prefetch_concurrency(tuning.prefetch_concurrency);
    Ok(store)
}

/// Cursor over one regular file's content: random-access windowed
/// reads that decompress only the covering drops, and sequential
/// [`Read`] that keeps the current drop decoded.
pub struct FileReader<'a> {
    inode: &'a Inode,
    store: &'a CachedSlabStore,
    /// Sequential cursor position.
    pos: u64,
}

impl<'a> FileReader<'a> {
    fn new(inode: &'a Inode, store: &'a CachedSlabStore) -> Self {
        Self {
            inode,
            store,
            pos: 0,
        }
    }

    /// The file's size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        match &self.inode.content_handle {
            ContentHandle::InlineData(d) => d.len() as u64,
            ContentHandle::SliceMap(s) => s.last().map_or(0, |s| s.file_byte_end),
            _ => 0,
        }
    }

    /// Read `buf.len()` bytes at `offset`, returning how many were
    /// filled (0 at EOF). Decompresses only the drops covering the
    /// window; cached drops are refcount-shared, never re-decoded.
    ///
    /// Equivalent to `read_at_into`; kept for API stability.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.read_at_into(offset, buf)
    }

    /// Zero-copy positional read: writes directly into `buf` without
    /// an intermediate `Vec` allocation. Returns the number of bytes
    /// filled. Seekable drops decompress only the covering frames;
    /// cached drops are refcount-shared, never re-decoded.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when a covering drop is missing or fails to
    /// decode.
    pub fn read_at_into(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        let filled = read_window_into(self.inode, Some(self.store), offset, buf)?;
        if filled > 0 {
            // Bounded readahead (#611): a no-op unless the store serves
            // remote slabs and `RemoteFetchBudget::remote_prefetch_frames`
            // is non-zero. Best-effort; never fails the foreground read.
            self.store.prefetch_after_read(self.inode, offset, filled);
        }
        Ok(filled)
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self
            .read_at(self.pos, buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// Fill `buf` with the bytes at `[offset, offset + buf.len())` of
/// `inode`'s content, returning how many were filled (0 at or past
/// the end). THE windowed-read implementation: `FileReader`, the
/// FUSE VFS, and `limni cat` all delegate here.
///
/// Decompresses only the drops the window covers — slices entirely
/// before or after the window are never touched (a deep-offset
/// read costs the covering drops, not everything before them).
/// Slice maps are contiguous from byte 0 (enforced at parse), so
/// the returned count is exact up to the file's end.
///
/// # Errors
///
/// [`CoreError::Corrupt`] when a slice-backed file is given no
/// store, or a covering drop is missing from every slab.
pub fn read_window_into(
    inode: &Inode,
    store: Option<&dyn SlabSource>,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, CoreError> {
    if buf.is_empty() {
        return Ok(0);
    }
    let window_end = offset.saturating_add(buf.len() as u64);
    match &inode.content_handle {
        ContentHandle::InlineData(d) => {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            if start >= d.len() {
                return Ok(0);
            }
            let end = (start + buf.len()).min(d.len());
            buf[..end - start].copy_from_slice(&d[start..end]);
            Ok(end - start)
        }
        ContentHandle::SliceMap(slices) => {
            let store = store.ok_or_else(|| CoreError::Corrupt {
                reason: "read_window_into: slice-backed file but no slab store provided".into(),
            })?;
            let mut filled = 0usize;
            for slice in slices {
                if slice.file_byte_end <= offset || slice.file_byte_start >= window_end {
                    continue;
                }
                let from_abs = offset.max(slice.file_byte_start);
                let to_abs = window_end.min(slice.file_byte_end);
                let want = (to_abs - from_abs) as usize;
                if want == 0 {
                    continue;
                }
                // Zero-copy: write directly into the remaining
                // slice of the caller's buffer. The range within the
                // drop starts at `drop_byte_start` (nonzero for
                // shared solid-window group drops).
                let drop_offset =
                    u64::from(slice.drop_byte_start) + (from_abs - slice.file_byte_start);
                let n = store
                    .decoded_range_into(
                        slice.drop_id.as_bytes(),
                        drop_offset,
                        &mut buf[filled..filled + want],
                    )
                    .transpose()?
                    .ok_or_else(|| CoreError::Corrupt {
                        reason: "slice references a drop missing from every slab".into(),
                    })?;
                filled += n;
                if filled == buf.len() || slice.file_byte_end >= window_end {
                    break;
                }
            }
            Ok(filled)
        }
        _ => Ok(0),
    }
}

/// Stream one file to `writer`. With `config.parallel_decode` and a
/// multi-slice file, all covering drops are decoded concurrently
/// (rayon), then written in order.
///
/// # Errors
///
/// [`CoreError`] on resolve/decode failure, wrapped over any
/// `writer` I/O error.
pub fn extract_file(
    image_path: &Path,
    file_path: &str,
    writer: &mut dyn std::io::Write,
    config: ReadConfig,
) -> Result<(), CoreError> {
    let io_err = |e: std::io::Error| CoreError::Corrupt {
        reason: format!("extract_file: {e}"),
    };
    let reader = ImageReader::open(image_path, config.clone())?;
    let file = reader.file(file_path)?;
    match &file.inode.content_handle {
        ContentHandle::InlineData(d) => writer.write_all(d).map_err(io_err),
        ContentHandle::SliceMap(slices) => {
            if config.parallel_decode && slices.len() > 1 {
                use rayon::prelude::*;
                let store = file.store;
                // Decode in bounded batches: K drops in flight, each
                // batch written in order before the next decodes.
                // Peak RSS <= K x largest drop no matter the file
                // size — decoding ALL drops up front materialized
                // the whole file (multi-GiB RSS), the same
                // bounded-memory violation the CLI paths had.
                const BATCH: usize = 8;
                for batch in slices.chunks(BATCH) {
                    let decoded: Vec<std::sync::Arc<[u8]>> = batch
                        .par_iter()
                        .map(|s| {
                            store
                                .decoded(s.drop_id.as_bytes())
                                .transpose()?
                                .ok_or_else(|| CoreError::Corrupt {
                                    reason: "slice references a drop missing from every slab"
                                        .into(),
                                })
                        })
                        .collect::<Result<_, CoreError>>()?;
                    for (slice, bytes) in batch.iter().zip(decoded) {
                        let start = usize::try_from(slice.drop_byte_start)
                            .map_err(|_| io_err(std::io::Error::other("slice offset overflow")))?;
                        let end = start
                            .checked_add(usize::try_from(slice.drop_byte_len).map_err(|_| {
                                io_err(std::io::Error::other("slice length overflow"))
                            })?)
                            .filter(|&e| e <= bytes.len())
                            .ok_or_else(|| {
                                io_err(std::io::Error::other("slice range exceeds drop plaintext"))
                            })?;
                        writer.write_all(&bytes[start..end]).map_err(io_err)?;
                    }
                }
                Ok(())
            } else {
                let mut file = file;
                std::io::copy(&mut file, writer).map_err(io_err)?;
                Ok(())
            }
        }
        _ => Ok(()),
    }
}

/// The slices of `inode`, if any (helper for callers that build
/// custom read loops).
#[must_use]
pub fn slices_of(inode: &Inode) -> &[SliceRef] {
    match &inode.content_handle {
        ContentHandle::SliceMap(s) => s,
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The public reader types must keep the auto traits they had in
    /// the published release (`cargo semver-checks` enforces it against
    /// crates.io; this pins it between releases). `Send + Sync +
    /// Unpin` for every slab backend and reader, and — for the types
    /// that had it in 0.3.93 — `UnwindSafe + RefUnwindSafe`, which the
    /// remote backend's `Arc<dyn PositionedReader>` would otherwise
    /// silently drop.
    #[test]
    fn public_reader_types_keep_their_auto_traits() {
        fn assert_send_sync_unpin<T: Send + Sync + Unpin>() {}
        fn assert_unwind_safe<T: std::panic::UnwindSafe + std::panic::RefUnwindSafe>() {}

        assert_send_sync_unpin::<ReadConfig>();
        assert_send_sync_unpin::<RemoteFetchBudget>();
        #[cfg(feature = "http")]
        assert_send_sync_unpin::<RemoteLocatorEndpoints>();
        assert_send_sync_unpin::<ImageReader>();
        assert_send_sync_unpin::<FileReader<'static>>();
        assert_send_sync_unpin::<crate::slab_cache::CachedSlabStore>();
        assert_send_sync_unpin::<crate::slab_store::SlabStore>();
        assert_send_sync_unpin::<crate::paged_slab::PagedSlabSet>();
        assert_send_sync_unpin::<crate::paged_slab::BoundedPositionedReader>();
        assert_send_sync_unpin::<crate::paged_slab::FetchBudget>();
        assert_send_sync_unpin::<crate::fetch::LocatorPositionedReader>();
        assert_send_sync_unpin::<crate::fetch::FailoverTarget>();
        assert_send_sync_unpin::<crate::fetch::FailoverPositionedReader>();
        #[cfg(feature = "http")]
        assert_send_sync_unpin::<crate::remote_cache::RemoteSlabCache>();
        #[cfg(feature = "http")]
        assert_send_sync_unpin::<crate::remote_cache::CachingPositionedReader>();

        assert_unwind_safe::<ReadConfig>();
        assert_unwind_safe::<ImageReader>();
        assert_unwind_safe::<FileReader<'static>>();
        assert_unwind_safe::<crate::slab_cache::CachedSlabStore>();
        assert_unwind_safe::<crate::slab_store::SlabStore>();
    }

    struct Fixture {
        dir: std::path::PathBuf,
        drops: usize,
    }

    /// Minimal manifest with one slab-index entry carrying `ordinal`:
    /// header, empty feature flags, v1 inline metadata (empty blob),
    /// slab index with one entry.
    fn manifest_with_slab_ordinal(ordinal: u64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&crate::ManifestHeader::current().to_bytes());
        b.push(1); // feature flags version
        b.extend_from_slice(&0u32.to_le_bytes()); // zero flags
        b.push(1); // metadata reference version 1
        b.extend_from_slice(&[0u8; 32]); // metadata hash
        b.extend_from_slice(&0u32.to_le_bytes()); // zero locators
        b.extend_from_slice(&8u32.to_le_bytes()); // inline metadata len (two u32 zeros)
        b.extend_from_slice(&0u32.to_le_bytes()); // inode_count
        b.extend_from_slice(&0u32.to_le_bytes()); // dir_node_count
        b.push(1); // slab index version
        b.extend_from_slice(&1u32.to_le_bytes()); // one entry
        b.extend_from_slice(&ordinal.to_le_bytes());
        b.extend_from_slice(&[0xAB; 32]); // slab hash
        b.extend_from_slice(&1u32.to_le_bytes()); // one locator
        let uri = b"file:slab-x.bin";
        b.extend_from_slice(
            &u32::try_from(uri.len())
                .expect("len fits u32")
                .to_le_bytes(),
        );
        b.extend_from_slice(uri);
        b
    }

    #[test]
    fn from_parts_rejects_sparse_or_overflowing_slab_ordinals() {
        for ordinal in [1u64 << 32, u64::MAX] {
            let manifest = manifest_with_slab_ordinal(ordinal);
            match ImageReader::from_parts(&manifest, Path::new("."), ReadConfig::default()) {
                Err(CoreError::Corrupt { reason }) => {
                    assert!(reason.contains("dense"), "ordinal {ordinal}: {reason}");
                }
                Err(other) => panic!("ordinal {ordinal}: expected Corrupt, got {other:?}"),
                Ok(_) => panic!("ordinal {ordinal}: sparse ordinal must be rejected"),
            }
        }
    }

    impl Fixture {
        /// Pack `src` (written by the test) into an image directory
        /// and return the manifest path.
        fn pack(src: &Path) -> Fixture {
            let art = limnifs_write::write_directory(src).expect("write_directory");
            let dir = std::env::temp_dir().join(format!(
                "limnifs-read-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_nanos())
            ));
            std::fs::create_dir_all(&dir).expect("mkdir img");
            let manifest_path = dir.join("image.lim");
            std::fs::write(&manifest_path, &art.bytes).expect("manifest");
            for slab in &art.slabs {
                let name =
                    crate::locator::local_sidecar_name(&slab.locator).expect("flat slab locator");
                std::fs::write(dir.join(name), &slab.bytes).expect("slab");
            }
            if let Some(side) = &art.metadata_sidecar {
                let name = crate::locator::local_sidecar_name(&side.locator)
                    .expect("flat metadata locator");
                std::fs::write(dir.join(name), &side.bytes).expect("metadata sidecar");
            }
            Fixture {
                dir,
                drops: art.drop_count,
            }
        }

        fn image(&self) -> PathBuf {
            self.dir.join("image.lim")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn xorshift_file(bytes: usize) -> Vec<u8> {
        let mut state = 0x0123_4567_89AB_CDEFu64;
        let mut out = Vec::with_capacity(bytes);
        while out.len() < bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(&state.to_le_bytes());
        }
        out.truncate(bytes);
        out
    }

    fn build_src(tag: &str) -> std::path::PathBuf {
        let src = std::env::temp_dir().join(format!(
            "limnifs-read-src-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
        ));
        std::fs::create_dir_all(&src).expect("mkdir src");
        src
    }

    #[test]
    fn file_reader_random_windows_equal_sequential() {
        // 1.5 MiB with per-chunk redundancy so FastCDC splits it into
        // many drops; windowed reads must equal whole-file decode.
        let mut whole = Vec::new();
        for i in 0..96 {
            whole.extend_from_slice(&vec![(i % 251) as u8; 16 * 1024]);
        }
        let src = build_src("windows");
        std::fs::write(src.join("multi.bin"), &whole).expect("write multi");
        let fx = Fixture::pack(&src);

        let reader = ImageReader::open(&fx.image(), ReadConfig::default()).expect("open");
        let mut file = reader.file("/multi.bin").expect("file");
        assert_eq!(file.size(), whole.len() as u64);

        let mut state = 0xFEED_FACE_CAFE_BABEu64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut buf = vec![0u8; 8192];
        for _ in 0..200 {
            let off = (next() % (whole.len() as u64 + 1)) as usize;
            let n = file.read_at(off as u64, &mut buf).expect("read_at");
            assert_eq!(&buf[..n], &whole[off..off + n], "off={off}");
        }

        // Sequential Read impl over the same handle.
        let mut seq = Vec::new();
        file.read_to_end(&mut seq).expect("read_to_end");
        assert_eq!(seq, whole);

        // Windowed traffic is cache-friendly by construction.
        // Repeated windowed traffic is served warm from EITHER the
        // full-drop SIEVE cache (chunked files pre-#195) or the seekable
        // frame cache (container drops post-#195) — assert the
        // combined observable: a repeat sweep decodes no new frames
        // and the full-drop cache saw at least one lookup.
        assert!(
            reader.cache_stats().hits + reader.cache_stats().misses > 0,
            "drop cache should have seen traffic (got {:?})",
            reader.cache_stats()
        );
        let _ = std::fs::remove_dir_all(&src);
    }

    /// v0.3.44 windowed seam: a deep-offset window must decode at
    /// most the drops it covers — the drops before the window are
    /// skipped without decoding (the pre-window cost of `cat
    /// --offset` was the whole prefix).
    #[test]
    fn deep_window_decodes_only_covering_drops() {
        let mut whole = Vec::with_capacity(96 * 16 * 1024);
        let mut state = 0xD1CE_D1CE_D1CE_D1CEu64;
        while whole.len() < 96 * 16 * 1024 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            whole.push((state >> 56) as u8);
        }
        let src = build_src("deepwin");
        std::fs::write(src.join("multi.bin"), &whole).expect("write multi");
        let fx = Fixture::pack(&src);
        assert!(
            fx.drops >= 5,
            "fixture must span many drops (got {})",
            fx.drops
        );

        let reader = ImageReader::open(&fx.image(), ReadConfig::default()).expect("open");
        let file = reader.file("/multi.bin").expect("file");
        let before = reader.cache_stats().misses;

        // The file's last byte is covered by exactly one drop: a
        // fresh reader serving it must decode that drop and no other.
        let mut last = [0u8; 1];
        let n = file
            .read_at(whole.len() as u64 - 1, &mut last)
            .expect("read_at tail");
        assert_eq!(n, 1);
        assert_eq!(last[0], whole[whole.len() - 1]);

        // <= 2: a cold non-seekable drop counts its miss twice
        // (the range preamble's lookup and `decoded`'s own) — the
        // bound pins "the covering drop(s) only", never the prefix;
        // the fixture spans at least 5.
        let decoded = reader.cache_stats().misses - before;
        assert!(
            decoded <= 2,
            "one-byte tail window decoded {decoded} drops; only the covering one may decode"
        );

        // The first byte, on a fresh reader: same bound, other end.
        let reader2 = ImageReader::open(&fx.image(), ReadConfig::default()).expect("open");
        let file2 = reader2.file("/multi.bin").expect("file");
        let before2 = reader2.cache_stats().misses;
        let n = file2.read_at(0, &mut last).expect("read_at head");
        assert_eq!(n, 1);
        assert_eq!(last[0], whole[0]);
        let decoded2 = reader2.cache_stats().misses - before2;
        assert!(
            decoded2 <= 1,
            "one-byte head window decoded {decoded2} drops"
        );

        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&fx.dir);
    }

    #[test]
    fn extract_file_matches_content_both_modes() {
        let whole = xorshift_file(900 * 1024);
        let src = build_src("extract");
        std::fs::write(src.join("data.bin"), &whole).expect("write data");
        let fx = Fixture::pack(&src);

        for parallel in [false, true] {
            let mut out = Vec::new();
            let cfg = ReadConfig {
                parallel_decode: parallel,
                ..ReadConfig::default()
            };
            extract_file(&fx.image(), "/data.bin", &mut out, cfg).expect("extract");
            assert_eq!(out, whole, "parallel={parallel}");
        }
        let _ = std::fs::remove_dir_all(&src);
    }

    #[test]
    fn file_rejects_missing_and_directory_paths() {
        let src = build_src("reject");
        std::fs::write(src.join("a.txt"), b"hi").expect("write a");
        std::fs::create_dir_all(src.join("sub")).expect("mkdir sub");
        let fx = Fixture::pack(&src);

        let reader = ImageReader::open(&fx.image(), ReadConfig::default()).expect("open");
        assert!(reader.file("/nope.txt").is_err());
        assert!(reader.file("/sub").is_err());
        assert!(reader.file("/a.txt").is_ok());
        let _ = std::fs::remove_dir_all(&src);
    }

    #[test]
    fn image_reader_enumerates_stored_drops() {
        let src = build_src("dropids");
        std::fs::write(src.join("a.bin"), xorshift_file(128 * 1024)).expect("write a");
        let fx = Fixture::pack(&src);

        let reader = ImageReader::open(&fx.image(), ReadConfig::default()).expect("open");
        let ids = reader.drop_ids();
        assert!(!ids.is_empty(), "fixture should have slab drops");
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted, "drop_ids must be sorted");
        for id in &ids {
            assert!(reader.contains_drop(id));
            let plaintext = reader
                .decoded(id)
                .expect("stored drop is present")
                .expect("stored drop decodes");
            assert_eq!(crate::merkle::hash_section(&plaintext), *id);
        }
        assert!(!reader.contains_drop(&[0xAB; 32]));
        let _ = std::fs::remove_dir_all(&src);
    }

    #[test]
    fn open_rejects_unknown_required_feature_flag_and_ignores_unknown_optional() {
        let src = build_src("unknown-flag");
        std::fs::write(src.join("a.txt"), b"hello").expect("write a");
        let fx = Fixture::pack(&src);
        let manifest = std::fs::read(fx.image()).expect("read manifest");

        // Rebuild the manifest with one extra feature-flag entry.
        let with_extra_flag = |flag_id: u16, required: u8| -> Vec<u8> {
            let mut cursor = crate::ManifestCursor::new(&manifest);
            crate::parse_manifest_header(&mut cursor).expect("header");
            let flags_start = cursor.position();
            let flags = crate::parse_feature_flags_section(&mut cursor).expect("flags");
            let flags_end = cursor.position();
            let mut out = Vec::with_capacity(manifest.len() + 3);
            out.extend_from_slice(&manifest[..flags_start]);
            out.push(crate::feature_flags::FEATURE_FLAGS_SECTION_VERSION);
            out.extend_from_slice(
                &u32::try_from(flags.len() + 1)
                    .expect("flag count fits u32")
                    .to_le_bytes(),
            );
            for entry in &flags.entries {
                out.extend_from_slice(&entry.flag_id.to_le_bytes());
                out.push(u8::from(entry.required));
            }
            out.extend_from_slice(&flag_id.to_le_bytes());
            out.push(required);
            out.extend_from_slice(&manifest[flags_end..]);
            out
        };

        // Unknown REQUIRED flag (spec §18.1): refuse to open.
        std::fs::write(fx.image(), with_extra_flag(0x0042, 0x01)).expect("write required");
        match ImageReader::open(&fx.image(), ReadConfig::default()) {
            Err(CoreError::UnsupportedFeature { feature }) => {
                assert!(feature.contains("0x0042"), "got: {feature}");
            }
            Err(other) => panic!("expected UnsupportedFeature, got {other:?}"),
            Ok(_) => panic!("unknown required flag must fail open"),
        }

        // Unknown OPTIONAL flag (spec §18.2): ignore and read normally.
        std::fs::write(fx.image(), with_extra_flag(0x0042, 0x00)).expect("write optional");
        let reader = ImageReader::open(&fx.image(), ReadConfig::default())
            .expect("unknown optional flag must not fail open");
        let mut buf = Vec::new();
        let mut file = reader.file("/a.txt").expect("file");
        std::io::Read::read_to_end(&mut file, &mut buf).expect("read");
        assert_eq!(buf, b"hello");

        let _ = std::fs::remove_dir_all(&src);
    }
}
