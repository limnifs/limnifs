//! Locator fetch trait — abstracts how slab bytes and metadata blobs
//! are fetched from storage at runtime.
//!
//! The wire-format [`crate::locator`] module parses locator URIs from
//! the manifest. This module provides the runtime abstraction for
//! actually fetching the bytes those URIs reference.
//!
//! ## URI scheme conventions
//!
//! | Scheme | Implementation | Notes |
//! |---|---|---|
//! | `file:` | [`FileLocator`] | Local path relative to manifest |
//! | `http:` | [`crate::http_locator::HttpLocator`] | HTTP range streaming (08-locators) |
//! | `https:` | [`crate::http_locator::HttpLocator`] | Same client over rustls — needs the `http-tls` feature (#515) |
//! | `s3:` | _future_ | S3 GetObject (08-locators) |
//! | `ipfs:` | _future_ | IPFS CAR (Phase 3) |

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::error::CoreError;

/// Error from a [`Locator`] operation.
#[derive(Debug)]
pub enum LocatorError {
    /// The URI scheme is not recognised by this locator.
    UnsupportedScheme { scheme: String },
    /// The URI is malformed (missing path, bad encoding, etc.).
    InvalidUri { reason: String },
    /// The underlying storage returned an I/O error.
    Io(std::io::Error),
    /// The resource was not found.
    NotFound,
    /// The server returned an error status (HTTP-only).
    Status { code: u16, body: String },
}

impl std::fmt::Display for LocatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedScheme { scheme } => {
                write!(f, "unsupported locator scheme: {scheme}")
            }
            Self::InvalidUri { reason } => write!(f, "invalid URI: {reason}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::NotFound => write!(f, "resource not found"),
            Self::Status { code, body } => {
                write!(f, "HTTP {code}: {body}")
            }
        }
    }
}

impl std::error::Error for LocatorError {}

impl From<std::io::Error> for LocatorError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::NotFound {
            Self::NotFound
        } else {
            Self::Io(e)
        }
    }
}

/// A storage backend that resolves locator URIs to bytes.
///
/// Implementations MUST be deterministic: the same URI always yields
/// the same bytes. This invariant is what makes content-addressed
/// dedup safe.
///
/// # OCP
///
/// New locator backends (HTTP, S3, IPFS) are added by implementing
/// this trait — no changes to existing code.
pub trait Locator: Send + Sync {
    /// Fetch the bytes at `uri`.
    ///
    /// # Errors
    ///
    /// Returns [`LocatorError`] if the URI is unsupported, malformed,
    /// or the fetch fails.
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError>;

    /// Fetch a byte range `[offset, offset + length)` from `uri`.
    ///
    /// The default implementation fetches the full resource and slices
    /// in memory; locators that support range requests natively (HTTP,
    /// S3) override this to avoid downloading the entire resource.
    ///
    /// `offset` past EOF returns an empty `Vec`. `offset + length` past
    /// EOF returns the available suffix (clamped to the resource size).
    ///
    /// # Errors
    ///
    /// Returns [`LocatorError`] if the URI is unsupported, malformed,
    /// or the fetch fails.
    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        let data = self.fetch(uri)?;
        let total = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let start = offset.min(total);
        let end = start.saturating_add(length).min(total);
        let start_us = usize::try_from(start).unwrap_or(usize::MAX);
        let end_us = usize::try_from(end).unwrap_or(usize::MAX);
        Ok(data[start_us..end_us].to_vec())
    }

    /// The URI scheme this locator handles (e.g. `"file"`).
    fn scheme(&self) -> &'static str;

    /// Whether this locator accepts URIs of `scheme`.
    ///
    /// Defaults to `scheme == self.scheme()`. A locator that serves
    /// more than one scheme overrides this — [`HttpLocator`] under the
    /// `http-tls` feature takes `https` as well as `http`. Dispatchers
    /// ([`MultiLocator`], manifest-only slab selection) route by this,
    /// never by string-comparing [`Locator::scheme`].
    fn supports_scheme(&self, scheme: &str) -> bool {
        self.scheme() == scheme
    }
}

/// A locator that reads from the local filesystem.
#[derive(Debug, Clone)]
pub struct FileLocator {
    base_dir: PathBuf,
}

impl FileLocator {
    /// Create a new file locator rooted at `base_dir`.
    #[must_use]
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }

    /// Create a locator rooted at the parent of `manifest_path`.
    #[must_use]
    pub fn for_manifest(manifest_path: &Path) -> Self {
        let base_dir = manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Self { base_dir }
    }

    fn resolve(&self, uri: &str) -> Result<PathBuf, LocatorError> {
        let path_str =
            uri.strip_prefix("file:")
                .ok_or_else(|| LocatorError::UnsupportedScheme {
                    scheme: scheme_of(uri).to_owned(),
                })?;
        // Flat-name gate: refuse paths that could escape base_dir
        // (CWE-22) — see locator::local_sidecar_name.
        let path_str =
            crate::locator::local_sidecar_name(uri).map_err(|e| LocatorError::InvalidUri {
                reason: e.to_string(),
            })?;
        if path_str.is_empty() {
            return Err(LocatorError::InvalidUri {
                reason: "file: URI has empty path".into(),
            });
        }
        Ok(self.base_dir.join(path_str))
    }
}

impl Locator for FileLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        let path = self.resolve(uri)?;
        if !path.exists() {
            return Err(LocatorError::NotFound);
        }
        Ok(std::fs::read(&path)?)
    }

    fn scheme(&self) -> &'static str {
        "file"
    }
}

/// A dispatcher that routes URIs to the appropriate [`Locator`] by
/// scheme.
#[derive(Default)]
pub struct MultiLocator {
    locators: Vec<Box<dyn Locator>>,
}

impl MultiLocator {
    /// Create an empty dispatcher.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a locator (builder pattern).
    #[must_use]
    pub fn with(mut self, locator: Box<dyn Locator>) -> Self {
        self.locators.push(locator);
        self
    }

    /// Register a locator (chain pattern).
    pub fn register(&mut self, locator: Box<dyn Locator>) -> &mut Self {
        self.locators.push(locator);
        self
    }
}

impl Locator for MultiLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        let scheme = scheme_of(uri);
        for locator in &self.locators {
            if locator.supports_scheme(scheme) {
                return locator.fetch(uri);
            }
        }
        Err(LocatorError::UnsupportedScheme {
            scheme: scheme.to_owned(),
        })
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        let scheme = scheme_of(uri);
        for locator in &self.locators {
            if locator.supports_scheme(scheme) {
                return locator.fetch_range(uri, offset, length);
            }
        }
        Err(LocatorError::UnsupportedScheme {
            scheme: scheme.to_owned(),
        })
    }

    fn scheme(&self) -> &'static str {
        "multi"
    }

    /// A `MultiLocator` supports every scheme any registered locator
    /// supports — so it can be handed to
    /// [`crate::read::ImageReader::open_manifest_only_with_locator`]
    /// as the caller-supplied locator for custom transports (#594).
    fn supports_scheme(&self, scheme: &str) -> bool {
        self.locators.iter().any(|l| l.supports_scheme(scheme))
    }
}

/// Coarse class of a remote-read failure (#594), so callers can map
/// failures to their own alert kinds without string matching.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RemoteErrorClass {
    /// The remote could not be reached (transport I/O error, HTTP 5xx,
    /// 408 / 429).
    Unavailable,
    /// The resource does not exist (HTTP 404 / 410, `LocatorError::NotFound`).
    NotFound,
    /// The response or the transferred data are invalid (other HTTP
    /// statuses, decode / integrity failures).
    Corrupt,
    /// A fetch-budget check (`RemoteFetchBudget` per-request ceiling or
    /// lifetime total) rejected the read before the transport was
    /// touched.
    BudgetExhausted,
    /// A malformed locator URI or a scheme no locator supports.
    Unsupported,
}

impl RemoteErrorClass {
    /// Stable lowercase name (`"unavailable"`, `"not_found"`,
    /// `"corrupt"`, `"budget_exhausted"`, `"unsupported"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::NotFound => "not_found",
            Self::Corrupt => "corrupt",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Classify a [`LocatorError`] returned by a [`Locator`] transport.
#[must_use]
pub fn classify_locator_error(error: &LocatorError) -> RemoteErrorClass {
    match error {
        LocatorError::NotFound => RemoteErrorClass::NotFound,
        LocatorError::UnsupportedScheme { .. } | LocatorError::InvalidUri { .. } => {
            RemoteErrorClass::Unsupported
        }
        LocatorError::Io(e) if e.kind() == std::io::ErrorKind::NotFound => {
            RemoteErrorClass::NotFound
        }
        LocatorError::Io(_) => RemoteErrorClass::Unavailable,
        LocatorError::Status { code, .. } => match *code {
            404 | 410 => RemoteErrorClass::NotFound,
            408 | 429 | 500..=599 => RemoteErrorClass::Unavailable,
            _ => RemoteErrorClass::Corrupt,
        },
    }
}

/// Classify a [`CoreError`] raised by a remote read path
/// (manifest-only opens, [`LocatorPositionedReader`],
/// [`crate::paged_slab::BoundedPositionedReader`], paged slabs, remote
/// LMSK frame reads) into a [`RemoteErrorClass`].
///
/// The classification is the engine's contract: callers match on the
/// returned class instead of inspecting error strings.
#[must_use]
pub fn classify_remote_error(error: &CoreError) -> RemoteErrorClass {
    match error {
        CoreError::UnsupportedFeature { .. } => RemoteErrorClass::Unsupported,
        CoreError::TooShort { .. } | CoreError::BadMagic { .. } => RemoteErrorClass::Corrupt,
        CoreError::Corrupt { reason } => {
            if reason.contains("exceeds per-fetch budget")
                || reason.contains("exceeds lifetime budget")
                || reason.contains("[budget_exhausted]")
            {
                RemoteErrorClass::BudgetExhausted
            } else if reason.contains("[unavailable]") {
                RemoteErrorClass::Unavailable
            } else if reason.contains("[not_found]") {
                RemoteErrorClass::NotFound
            } else if reason.contains("[unsupported]")
                || reason.contains("no supported remote locator")
            {
                RemoteErrorClass::Unsupported
            } else {
                RemoteErrorClass::Corrupt
            }
        }
    }
}

/// A [`PositionedReader`] over any [`Locator`] URI — the glue that
/// turns a remote slab locator (`https:`, `s3:`, `gs:`, `az:`) into
/// the paged-slab read path. Every `read_at` routes to
/// [`Locator::fetch_range`], so a range-capable backend (HTTP Range,
/// S3 GetObject `range=`) transfers exactly the requested bytes; a
/// backend without native ranges falls back to its full-fetch
/// default.
pub struct LocatorPositionedReader {
    locator: Arc<dyn Locator>,
    uri: String,
}

impl LocatorPositionedReader {
    /// Bind `uri` to `locator`.
    #[must_use]
    pub fn new(locator: Arc<dyn Locator>, uri: impl Into<String>) -> Self {
        Self {
            locator,
            uri: uri.into(),
        }
    }
}

impl crate::paged_slab::PositionedReader for LocatorPositionedReader {
    fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
        let length = u64::try_from(len).map_err(|_| CoreError::Corrupt {
            reason: format!("read length {len} exceeds u64"),
        })?;
        self.locator
            .fetch_range(&self.uri, offset, length)
            .map_err(|e| CoreError::Corrupt {
                reason: format!(
                    "range fetch {} [{}]: {e}",
                    self.uri,
                    classify_locator_error(&e).as_str()
                ),
            })
    }
}

fn scheme_of(uri: &str) -> &str {
    match uri.find(':') {
        Some(pos) => &uri[..pos],
        None => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn file_locator_reads_local_file() {
        let dir =
            std::env::temp_dir().join(format!("limnifs-locator-trait-{}-1", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("data.bin");
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(b"hello locator").expect("write");
        let locator = FileLocator::new(&dir);
        let data = locator.fetch("file:data.bin").expect("fetch");
        assert_eq!(data, b"hello locator");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A locator mock that counts every `fetch_range` — the probe for
    /// "the paged path routes through range fetches" (spec #319).
    struct CountingLocator {
        data: Vec<u8>,
        calls: std::sync::Mutex<Vec<(u64, u64)>>,
    }

    impl Locator for CountingLocator {
        fn fetch(&self, _uri: &str) -> Result<Vec<u8>, LocatorError> {
            Ok(self.data.clone())
        }
        fn fetch_range(
            &self,
            _uri: &str,
            offset: u64,
            length: u64,
        ) -> Result<Vec<u8>, LocatorError> {
            self.calls.lock().expect("lock").push((offset, length));
            let total = self.data.len() as u64;
            let start = offset.min(total) as usize;
            let end = offset.saturating_add(length).min(total) as usize;
            Ok(self.data[start..end].to_vec())
        }
        fn scheme(&self) -> &'static str {
            "https"
        }
    }

    #[test]
    fn paged_slab_reads_route_through_locator_fetch_range() {
        use crate::paged_slab::{PagedBytes, PagedSlabSet, PositionedReader, PAGED_PAGE_SIZE};
        use crate::slab_source::SlabSource as _;
        use std::sync::Arc as StdArc;

        // Multi-page slab (> 1 MiB) holding two drops: reading the
        // first drop must only fetch its pages, never the second
        // drop's tail — proving the paged path uses range requests
        // rather than downloading the whole slab.
        let drop0: Vec<u8> = (0..10_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let drop1: Vec<u8> = (0..1_200_000u32).map(|i| (i * 13 % 251) as u8).collect();
        let id0 = crate::merkle::hash_section(&drop0);
        let id1 = crate::merkle::hash_section(&drop1);

        let mut records = Vec::new();
        let mut solid = Vec::new();
        for (id, body) in [(&id0, &drop0), (&id1, &drop1)] {
            let off = u32::try_from(solid.len()).unwrap();
            let len = u32::try_from(body.len()).unwrap();
            records.extend_from_slice(id);
            records.extend_from_slice(&len.to_le_bytes());
            records.extend_from_slice(&[0x00, 0x00, 0x00]); // store, plain, no EC
            records.push(0x00); // solid_window_index
            records.extend_from_slice(&off.to_le_bytes());
            records.extend_from_slice(&len.to_le_bytes());
            records.push(crate::drop_record::NO_DICT);
            records.push(0x00); // flags
            solid.extend_from_slice(body);
        }
        let total_len = crate::slab::SLAB_HEADER_LEN + records.len() + solid.len();
        let mut slab = Vec::with_capacity(total_len);
        slab.extend_from_slice(b"LIM1");
        slab.extend_from_slice(&1u16.to_le_bytes());
        slab.extend_from_slice(&0u64.to_le_bytes());
        slab.extend_from_slice(&[7u8; 32]);
        slab.extend_from_slice(&u64::try_from(total_len).unwrap().to_le_bytes());
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&records);
        slab.extend_from_slice(&solid);

        let locator = StdArc::new(CountingLocator {
            data: slab.clone(),
            calls: std::sync::Mutex::new(Vec::new()),
        });
        let reader: StdArc<dyn PositionedReader> = StdArc::new(LocatorPositionedReader::new(
            locator.clone(),
            "https://slab/0",
        ));
        let set = PagedSlabSet::open(vec![
            StdArc::new(PagedBytes::new(reader)) as StdArc<dyn PositionedReader>
        ])
        .expect("open");

        let plaintext = set.plaintext_for(&id0).expect("found").expect("decode");
        assert_eq!(plaintext, drop0);

        let served = locator.calls.lock().expect("lock").clone();
        assert!(!served.is_empty(), "range fetches must back the reads");
        let total_requested: u64 = served.iter().map(|(_, l)| l).sum();
        assert!(
            total_requested <= PAGED_PAGE_SIZE,
            "reading a 10 KiB drop in page 0 must fetch at most one page ({total_requested} vs {PAGED_PAGE_SIZE}; full slab is {total_len})"
        );

        // read_range over the paged set returns exact windows.
        let win = set
            .read_range(&limnifs_format::SlabId::new(0, [7u8; 32]), 60, 32)
            .expect("supported")
            .expect("read");
        assert_eq!(win, &slab[60..92]);
    }

    #[test]
    fn file_locator_rejects_non_file_scheme() {
        let locator = FileLocator::new("/tmp");
        match locator.fetch("https://example.com/data.bin") {
            Err(LocatorError::UnsupportedScheme { scheme }) => {
                assert_eq!(scheme, "https");
            }
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[test]
    fn file_locator_rejects_empty_path() {
        let locator = FileLocator::new("/tmp");
        match locator.fetch("file:") {
            Err(LocatorError::InvalidUri { .. }) => {}
            other => panic!("expected InvalidUri, got {other:?}"),
        }
    }

    #[test]
    fn file_locator_returns_not_found() {
        let locator = FileLocator::new("/tmp");
        match locator.fetch("file:nonexistent-12345.bin") {
            Err(LocatorError::NotFound) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    #[test]
    fn multi_locator_dispatches_by_scheme() {
        let dir =
            std::env::temp_dir().join(format!("limnifs-locator-trait-{}-2", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create dir");
        let path = dir.join("slab-0.bin");
        let mut file = std::fs::File::create(&path).expect("create");
        file.write_all(b"slab data").expect("write");

        let multi = MultiLocator::new().with(Box::new(FileLocator::new(&dir)));
        let data = multi.fetch("file:slab-0.bin").expect("fetch");
        assert_eq!(data, b"slab data");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn multi_locator_rejects_unregistered_scheme() {
        let multi = MultiLocator::new();
        match multi.fetch("s3://bucket/key") {
            Err(LocatorError::UnsupportedScheme { scheme }) => {
                assert_eq!(scheme, "s3");
            }
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[test]
    fn scheme_of_extracts_prefix() {
        assert_eq!(scheme_of("file:data.bin"), "file");
        assert_eq!(scheme_of("https://example.com/x"), "https");
        assert_eq!(scheme_of("s3://bucket/key"), "s3");
        assert_eq!(scheme_of("no-scheme"), "");
    }

    #[test]
    fn for_manifest_uses_parent_dir() {
        let path = std::path::Path::new("/tmp/manifest.lim");
        let locator = FileLocator::for_manifest(path);
        assert_eq!(locator.base_dir, std::path::Path::new("/tmp"));
    }

    #[test]
    fn multi_locator_supports_scheme_and_fetch_range_delegates() {
        let mut multi = MultiLocator::new();
        multi.register(Box::new(CountingLocator {
            data: b"0123456789".to_vec(),
            calls: std::sync::Mutex::new(Vec::new()),
        }));
        assert!(multi.supports_scheme("https"));
        assert!(!multi.supports_scheme("mem"));
        let slice = multi
            .fetch_range("https://host/x", 2, 4)
            .expect("range through MultiLocator");
        assert_eq!(slice, b"2345");
        match multi.fetch_range("mem://x/y", 0, 1) {
            Err(LocatorError::UnsupportedScheme { scheme }) => assert_eq!(scheme, "mem"),
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[test]
    fn classify_locator_error_maps_every_variant() {
        use RemoteErrorClass::{Corrupt, NotFound, Unavailable, Unsupported};
        assert_eq!(classify_locator_error(&LocatorError::NotFound), NotFound);
        assert_eq!(
            classify_locator_error(&LocatorError::UnsupportedScheme { scheme: "x".into() }),
            Unsupported
        );
        assert_eq!(
            classify_locator_error(&LocatorError::InvalidUri {
                reason: "bad".into()
            }),
            Unsupported
        );
        assert_eq!(
            classify_locator_error(&LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "missing"
            ))),
            NotFound
        );
        assert_eq!(
            classify_locator_error(&LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionRefused,
                "down"
            ))),
            Unavailable
        );
        for code in [404u16, 410] {
            assert_eq!(
                classify_locator_error(&LocatorError::Status {
                    code,
                    body: String::new()
                }),
                NotFound
            );
        }
        for code in [408u16, 429, 500, 503, 599] {
            assert_eq!(
                classify_locator_error(&LocatorError::Status {
                    code,
                    body: String::new()
                }),
                Unavailable
            );
        }
        for code in [400u16, 403, 418] {
            assert_eq!(
                classify_locator_error(&LocatorError::Status {
                    code,
                    body: String::new()
                }),
                Corrupt
            );
        }
    }

    #[test]
    fn classify_remote_error_maps_documented_reasons() {
        use RemoteErrorClass::{BudgetExhausted, Corrupt, NotFound, Unavailable, Unsupported};
        let corrupt = |reason: &str| CoreError::Corrupt {
            reason: reason.to_owned(),
        };
        assert_eq!(
            classify_remote_error(&corrupt(
                "remote fetch of 10 bytes at offset 0 exceeds per-fetch budget 5"
            )),
            BudgetExhausted
        );
        assert_eq!(
            classify_remote_error(&corrupt(
                "remote fetch of 10 bytes at offset 0 exceeds lifetime budget 5"
            )),
            BudgetExhausted
        );
        assert_eq!(
            classify_remote_error(&corrupt(
                "range fetch mem://x [not_found]: resource not found"
            )),
            NotFound
        );
        assert_eq!(
            classify_remote_error(&corrupt(
                "range fetch mem://x [unavailable]: I/O error: down"
            )),
            Unavailable
        );
        assert_eq!(
            classify_remote_error(&corrupt(
                "range fetch mem://x [unsupported]: unsupported locator scheme: mem"
            )),
            Unsupported
        );
        assert_eq!(
            classify_remote_error(&corrupt(
                "range fetch mem://x [corrupt]: HTTP 403: forbidden"
            )),
            Corrupt
        );
        assert_eq!(
            classify_remote_error(&corrupt(
                "slab_index entry 0: no local sidecar in /tmp and no supported remote locator (http://, s3://, ipfs://) among [\"mem://x\"]"
            )),
            Unsupported
        );
        assert_eq!(
            classify_remote_error(&corrupt("unrelated corrupt reason")),
            Corrupt
        );
        assert_eq!(
            classify_remote_error(&CoreError::UnsupportedFeature {
                feature: "https TLS".into()
            }),
            Unsupported
        );
    }
}
