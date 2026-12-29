//! #612 — multi-locator failover and bounded retry for manifest
//! slab locators.
//!
//! In-process HTTP fixtures: a primary locator that returns 500,
//! drops the connection mid-body, or hangs until the client times out,
//! with a secondary mirror serving the same slab bytes.
//! `ImageReader::open_manifest_only` reads byte-exact through the
//! failover, deep drop verification (`verify::verify_drops`) passes
//! over the same failover targets, and an exhausted failover error
//! lists every tried locator and the last error. A custom `mem://`
//! locator fails over alongside HTTP, and the shared `FetchBudget`
//! accounts failed/redundant attempts and stops failover on refusal.
#![cfg(feature = "http")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use limnifs_core::fetch::{
    classify_remote_error, FailoverPositionedReader, FailoverTarget, Locator, LocatorError,
    LocatorPositionedReader, MultiLocator, RemoteErrorClass,
};
use limnifs_core::http_locator::HttpLocator;
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::paged_slab::{
    BoundedPositionedReader, FetchBudget, PagedSlabSet, PositionedReader,
    DEFAULT_REMOTE_MAX_FETCH_BYTES, DEFAULT_REMOTE_MAX_TOTAL_BYTES, PAGED_PAGE_SIZE,
};
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
use limnifs_core::verify;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    CoreError, ManifestCursor, SLAB_INDEX_SECTION_VERSION,
};
use limnifs_format::DropId;
use limnifs_write::{WriteArtifact, WriteConfig};

// -------------------- in-process HTTP fixture server --------------------

/// What a fixture server does with every incoming request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Behavior {
    /// Normal range serving (200 / 206 / 404 for unknown paths).
    Serve,
    /// HTTP 500 Internal Server Error.
    Status500,
    /// Advertise the full range in the 206 headers, send half the
    /// body, then close the connection (the client's `read_exact` sees
    /// `UnexpectedEof`).
    DropMidBody,
    /// Read the request and never answer (the client hits its socket
    /// read timeout).
    Hang,
}

struct FixtureServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicU64>,
    served_bytes: Arc<AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FixtureServer {
    fn start(files: HashMap<String, Vec<u8>>, behavior: Behavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicU64::new(0));
        let served_bytes = Arc::new(AtomicU64::new(0));
        let files = Arc::new(Mutex::new(files));
        let thread_stop = Arc::clone(&stop);
        let thread_requests = Arc::clone(&requests);
        let thread_served = Arc::clone(&served_bytes);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let files = Arc::clone(&files);
                        let requests = Arc::clone(&thread_requests);
                        let served = Arc::clone(&thread_served);
                        // One detached thread per connection: a
                        // hanging primary must not stall the accept
                        // loop or the retry.
                        std::thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            handle_connection(stream, &files, &requests, &served, behavior);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            requests,
            served_bytes,
            handle: Some(handle),
        }
    }

    fn url(&self, name: &str) -> String {
        format!("http://{}/{name}", self.addr)
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Acquire)
    }

    fn served_bytes(&self) -> u64 {
        self.served_bytes.load(Ordering::Acquire)
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(
    mut stream: TcpStream,
    files: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: &Arc<AtomicU64>,
    served_bytes: &Arc<AtomicU64>,
    behavior: Behavior,
) {
    // Read the request head.
    let mut request = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&chunk[..n]),
        }
        if request.windows(4).any(|w| w == b"\r\n\r\n") || request.len() > 64 * 1024 {
            break;
        }
    }
    requests.fetch_add(1, Ordering::AcqRel);

    match behavior {
        Behavior::Hang => {
            std::thread::sleep(Duration::from_millis(1500));
            return;
        }
        Behavior::Status500 => {
            let body = b"internal error";
            let header = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
            return;
        }
        Behavior::Serve | Behavior::DropMidBody => {}
    }

    let text = String::from_utf8_lossy(&request);
    let path = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .trim_start_matches('/')
        .to_owned();
    let range = text.lines().find_map(|line| {
        let rest = line.strip_prefix("Range:")?.trim().strip_prefix("bytes=")?;
        let (start, end) = rest.split_once('-')?;
        Some((start.parse::<u64>().ok()?, end.parse::<u64>().ok()?))
    });

    let body = files.lock().expect("files lock").get(&path).cloned();
    let Some(body) = body else {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = stream.flush();
        return;
    };

    let (header, payload): (String, &[u8]) = match range {
        Some((start, end_inclusive)) => {
            if start >= body.len() as u64 {
                let _ = stream.write_all(
                    b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                let _ = stream.flush();
                return;
            }
            let s = usize::try_from(start).unwrap_or(usize::MAX);
            let e_excl = usize::try_from(
                end_inclusive
                    .saturating_add(1)
                    .min(body.len() as u64)
                    .max(start),
            )
            .unwrap_or(body.len());
            let payload = &body[s..e_excl.min(body.len())];
            (
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
                     Content-Range: bytes {s}-{}/{total}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
                    e_excl.saturating_sub(1),
                    total = body.len(),
                    len = payload.len(),
                ),
                payload,
            )
        }
        None => (
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            ),
            body.as_slice(),
        ),
    };
    let _ = stream.write_all(header.as_bytes());
    let deliver = if behavior == Behavior::DropMidBody {
        payload.len() / 2
    } else {
        payload.len()
    };
    let _ = stream.write_all(&payload[..deliver]);
    let _ = stream.flush();
    if behavior == Behavior::DropMidBody {
        return; // Close mid-body: the client sees a truncated response.
    }
    served_bytes.fetch_add(deliver as u64, Ordering::AcqRel);
}

// -------------------- image fixture --------------------

#[derive(Clone)]
struct SourceFile {
    name: &'static str,
    bytes: Vec<u8>,
}

/// 1.2 MB of incompressible bytes: `FastCDC` (600 KiB – 1 MiB chunks)
/// splits it into STORE drops that span several 256 KiB pages.
fn xorshift_block(len: usize, mut state: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn source_files() -> Vec<SourceFile> {
    vec![SourceFile {
        name: "noise.bin",
        bytes: xorshift_block(1_200_000, 0x0BAD_F00D_DEAD_BEEF),
    }]
}

fn write_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.chunking.min_chunk_size = 600 * 1024;
    cfg.chunking.avg_chunk_size = 800 * 1024;
    cfg.chunking.max_chunk_size = 1024 * 1024;
    cfg
}

/// Rewrite every slab-index entry's locator list through `map`, which
/// receives the sidecar name and returns the URIs to emit. The
/// optional trailer after the slab index is kept byte-for-byte.
fn rewrite_slab_locators_multi(manifest: &[u8], map: impl Fn(&str) -> Vec<String>) -> Vec<u8> {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("metadata reference");
    let slab_index_start = cursor.position();
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    let slab_index_end = cursor.position();

    let mut section = Vec::new();
    section.push(SLAB_INDEX_SECTION_VERSION);
    section.extend_from_slice(
        &u32::try_from(slab_index.entries.len())
            .expect("entry count fits u32")
            .to_le_bytes(),
    );
    for entry in &slab_index.entries {
        let name =
            local_sidecar_name(&entry.locators[0].uri).expect("writer emits flat file: locators");
        let uris = map(name);
        section.extend_from_slice(&entry.slab_id.to_bytes());
        section.extend_from_slice(
            &u32::try_from(uris.len())
                .expect("locator count fits u32")
                .to_le_bytes(),
        );
        for uri in uris {
            section.extend_from_slice(
                &u32::try_from(uri.len())
                    .expect("URI fits u32")
                    .to_le_bytes(),
            );
            section.extend_from_slice(uri.as_bytes());
        }
    }
    let mut out =
        Vec::with_capacity(manifest.len() - (slab_index_end - slab_index_start) + section.len());
    out.extend_from_slice(&manifest[..slab_index_start]);
    out.extend_from_slice(&section);
    out.extend_from_slice(&manifest[slab_index_end..]);
    out
}

/// A written single-slab image plus the pieces the failover tests
/// serve and rewrite.
struct WrittenImage {
    files: Vec<SourceFile>,
    manifest: Vec<u8>,
    metadata_sidecar: Option<(String, Vec<u8>)>,
    slab_names: Vec<String>,
    slab_bytes: Vec<Vec<u8>>,
    drop_ids: Vec<DropId>,
}

struct FailoverFixture {
    _dir: tempfile::TempDir,
    manifest_path: std::path::PathBuf,
    files: Vec<SourceFile>,
    /// One list of locator URIs per slab, in slab-ordinal order.
    slab_uris: Vec<Vec<String>>,
    drop_ids: Vec<DropId>,
    slab_count: usize,
}

fn write_image() -> WrittenImage {
    let files = source_files();
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    let artifact: WriteArtifact =
        limnifs_write::write_directory_with_config(src.path(), &write_config())
            .expect("write image");
    assert!(!artifact.slabs.is_empty(), "fixture must produce slabs");
    let slab_names: Vec<String> = artifact
        .slabs
        .iter()
        .map(|s| {
            local_sidecar_name(&s.locator)
                .expect("flat slab locator")
                .to_owned()
        })
        .collect();
    let slab_bytes: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.clone()).collect();
    let drop_ids: Vec<DropId> = artifact
        .slabs
        .iter()
        .flat_map(|s| s.drop_ids.iter().map(|id| DropId::from_bytes(*id)))
        .collect();
    let metadata_sidecar = artifact.metadata_sidecar.as_ref().map(|side| {
        (
            local_sidecar_name(&side.locator)
                .expect("flat metadata locator")
                .to_owned(),
            side.bytes.clone(),
        )
    });
    WrittenImage {
        files,
        manifest: artifact.bytes.clone(),
        metadata_sidecar,
        slab_names,
        slab_bytes,
        drop_ids,
    }
}

impl WrittenImage {
    fn slab_count(&self) -> usize {
        self.slab_names.len()
    }

    /// The slab sidecar bytes keyed by sidecar name, ready to serve.
    fn served_files(&self) -> HashMap<String, Vec<u8>> {
        self.slab_names
            .iter()
            .cloned()
            .zip(self.slab_bytes.iter().cloned())
            .collect()
    }

    /// Write a manifest-only directory whose slab-index entries carry
    /// the locator URIs returned by `map(name)`.
    fn manifest_only(&self, map: impl Fn(&str) -> Vec<String>) -> FailoverFixture {
        let slab_uris: Vec<Vec<String>> = self
            .slab_names
            .iter()
            .map(|name| map(name.as_str()))
            .collect();
        let manifest = rewrite_slab_locators_multi(&self.manifest, &map);
        let dir = tempfile::tempdir().expect("manifest-only dir");
        let manifest_path = dir.path().join("image.lim");
        std::fs::write(&manifest_path, &manifest).expect("write manifest");
        if let Some((name, bytes)) = &self.metadata_sidecar {
            std::fs::write(dir.path().join(name), bytes).expect("metadata sidecar");
        }
        for name in &self.slab_names {
            assert!(
                !dir.path().join(name).exists(),
                "manifest-only dir must hold no slab sidecars"
            );
        }
        FailoverFixture {
            _dir: dir,
            manifest_path,
            files: self.files.clone(),
            slab_uris,
            drop_ids: self.drop_ids.clone(),
            slab_count: self.slab_names.len(),
        }
    }
}

fn read_window(file: &limnifs_core::read::FileReader<'_>, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let n = file.read_at(offset, &mut buf).expect("read_at");
    buf.truncate(n);
    buf
}

/// Random text over a 64-character alphabet (~6 bits/byte): zstd
/// encodes a 2 MiB file to roughly 75%, so it becomes one seekable
/// (`LMSK`) drop whose compressed container spans several 256 KiB
/// pages.
fn alphabet_text(len: usize, mut state: u64) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(ALPHABET[(state & 63) as usize]);
    }
    out.truncate(len);
    out
}

fn assert_files_byte_exact(reader: &ImageReader, files: &[SourceFile]) {
    for file in files {
        let path = format!("/{}", file.name);
        let mut f = reader.file(&path).expect("file resolves");
        let mut whole = Vec::new();
        f.read_to_end(&mut whole).expect("read_to_end");
        assert_eq!(whole, file.bytes, "{path} read_to_end");

        // A mid-file window beyond the cached first page exercises the
        // paged (and, for seekable drops, per-frame) remote fetch.
        let mid = file.bytes.len() / 2;
        let f = reader.file(&path).expect("file resolves");
        let mut buf = vec![0u8; 4096];
        let n = f.read_at(mid as u64, &mut buf).expect("read_at mid");
        assert_eq!(&buf[..n], &file.bytes[mid..mid + n], "{path} mid window");
    }
}

/// Build a `PagedSlabSet` over one `FailoverPositionedReader` per slab
/// (each target a budget-bounded `LocatorPositionedReader` over
/// `HttpLocator`) — the same positioned-reader stack the manifest-only
/// open builds, fed directly so `verify::verify_drops` can run the
/// deep drop check over the failover targets.
fn failover_paged_set(
    slab_uris: &[Vec<String>],
    budget: &Arc<FetchBudget>,
    max_attempts: usize,
) -> PagedSlabSet {
    let http: Arc<dyn Locator> = Arc::new(HttpLocator::new());
    let readers: Vec<Arc<dyn PositionedReader>> = slab_uris
        .iter()
        .map(|uris| {
            let targets: Vec<FailoverTarget> = uris
                .iter()
                .map(|uri| {
                    let positioned: Arc<dyn PositionedReader> =
                        Arc::new(LocatorPositionedReader::new(Arc::clone(&http), uri.clone()));
                    let bounded: Arc<dyn PositionedReader> =
                        Arc::new(BoundedPositionedReader::new(positioned, Arc::clone(budget)));
                    FailoverTarget::new(uri.clone(), bounded)
                })
                .collect();
            Arc::new(FailoverPositionedReader::new(targets, max_attempts))
                as Arc<dyn PositionedReader>
        })
        .collect();
    PagedSlabSet::open(readers).expect("open failover paged slab set")
}

fn assert_deep_verification_passes(fx: &FailoverFixture) {
    let budget = Arc::new(FetchBudget::new(
        DEFAULT_REMOTE_MAX_FETCH_BYTES,
        DEFAULT_REMOTE_MAX_TOTAL_BYTES,
    ));
    let set = failover_paged_set(&fx.slab_uris, &budget, 2);
    let report = verify::verify_drops(&set, &fx.drop_ids);
    assert!(
        report.is_ok(),
        "deep drop verification through failover: {report:?}"
    );
    assert_eq!(report.verified, fx.drop_ids.len());
}

// -------------------- HTTP failover tests --------------------

#[test]
fn primary_500_fails_over_to_secondary() {
    let img = write_image();
    let primary = FixtureServer::start(img.served_files(), Behavior::Status500);
    let secondary = FixtureServer::start(img.served_files(), Behavior::Serve);
    let fx = img.manifest_only(|name| vec![primary.url(name), secondary.url(name)]);

    let reader = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open fails over to the secondary mirror");
    assert_files_byte_exact(&reader, &fx.files);

    let slabs = u64::try_from(fx.slab_count).expect("slab count fits u64");
    assert_eq!(
        primary.requests(),
        2 * slabs,
        "each slab's first fetch retries the 500 primary once, then fails over"
    );
    assert!(secondary.requests() > 0, "secondary must serve");
    assert!(secondary.served_bytes() > 0);

    assert_deep_verification_passes(&fx);
}

#[test]
fn primary_dropping_the_connection_fails_over_to_secondary() {
    let img = write_image();
    let primary = FixtureServer::start(img.served_files(), Behavior::DropMidBody);
    let secondary = FixtureServer::start(img.served_files(), Behavior::Serve);
    let fx = img.manifest_only(|name| vec![primary.url(name), secondary.url(name)]);

    let reader = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open fails over past the truncated primary");
    assert_files_byte_exact(&reader, &fx.files);
    assert!(
        primary.requests() >= 2,
        "the truncated primary is retried once ({} requests)",
        primary.requests()
    );
    assert!(secondary.requests() > 0);
    assert!(secondary.served_bytes() > 0);

    assert_deep_verification_passes(&fx);
}

#[test]
fn primary_timeout_fails_over_to_secondary() {
    let img = write_image();
    let primary = FixtureServer::start(img.served_files(), Behavior::Hang);
    let secondary = FixtureServer::start(img.served_files(), Behavior::Serve);
    let fx = img.manifest_only(|name| vec![primary.url(name), secondary.url(name)]);
    let locator = Arc::new(HttpLocator::new().with_timeout(Duration::from_millis(250)));

    let started = Instant::now();
    let reader = ImageReader::open_manifest_only_with_locator(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        locator,
    )
    .expect("open fails over past the hanging primary");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the short timeout must fire before the failover (took {:?})",
        started.elapsed()
    );
    assert_files_byte_exact(&reader, &fx.files);
    assert!(
        primary.requests() >= 2,
        "the hanging primary is retried once ({} requests)",
        primary.requests()
    );
    assert!(secondary.requests() > 0, "secondary must serve");
}

#[test]
#[allow(clippy::too_many_lines)]
fn all_locators_fail_reports_attempts_and_last_error() {
    let img = write_image();
    let primary = FixtureServer::start(img.served_files(), Behavior::Status500);
    let secondary = FixtureServer::start(img.served_files(), Behavior::Status500);
    let fx = img.manifest_only(|name| vec![primary.url(name), secondary.url(name)]);
    let first_primary_uri = fx.slab_uris[0][0].clone();
    let first_secondary_uri = fx.slab_uris[0][1].clone();

    let Err(err) = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    ) else {
        panic!("all locators failing must fail the open");
    };
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::Unavailable,
        "{err:?}"
    );
    let CoreError::Corrupt { reason } = &err else {
        panic!("expected Corrupt, got {err:?}");
    };
    assert!(reason.contains(&first_primary_uri), "{reason}");
    assert!(reason.contains(&first_secondary_uri), "{reason}");
    assert!(reason.contains("(2 attempt(s))"), "{reason}");
    assert!(reason.contains("last error:"), "{reason}");
    assert!(reason.contains("HTTP 500"), "{reason}");
    assert_eq!(primary.requests(), 2, "the 500 primary is retried once");
    assert_eq!(secondary.requests(), 2, "the 500 secondary is retried once");

    // A 404 mirror advances immediately (no retry); the last error's
    // class is preserved in the aggregated error.
    let primary_500 = FixtureServer::start(img.served_files(), Behavior::Status500);
    let secondary_404 = FixtureServer::start(HashMap::new(), Behavior::Serve);
    let fx_404 = img.manifest_only(|name| vec![primary_500.url(name), secondary_404.url(name)]);
    let Err(err) = ImageReader::open_manifest_only(
        &fx_404.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    ) else {
        panic!("all locators failing must fail the open");
    };
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::NotFound,
        "{err:?}"
    );
    let CoreError::Corrupt { reason } = &err else {
        panic!("expected Corrupt, got {err:?}");
    };
    assert!(reason.contains(&fx_404.slab_uris[0][0]), "{reason}");
    assert!(reason.contains(&fx_404.slab_uris[0][1]), "{reason}");
    assert!(reason.contains("(2 attempt(s))"), "{reason}");
    assert!(reason.contains("(1 attempt(s))"), "{reason}");
    assert!(reason.contains("[not_found]"), "{reason}");
    assert_eq!(primary_500.requests(), 2, "the 500 primary is retried once");
    assert_eq!(secondary_404.requests(), 1, "a 404 mirror is not retried");
}

#[test]
fn max_attempts_per_locator_one_disables_the_retry() {
    let img = write_image();
    let primary = FixtureServer::start(img.served_files(), Behavior::Status500);
    let secondary = FixtureServer::start(img.served_files(), Behavior::Serve);
    let fx = img.manifest_only(|name| vec![primary.url(name), secondary.url(name)]);

    let mut budget = RemoteFetchBudget::default();
    budget.max_attempts_per_locator = 1;
    let reader = ImageReader::open_manifest_only(&fx.manifest_path, ReadConfig::default(), budget)
        .expect("fails over without retrying the primary");
    assert_files_byte_exact(&reader, &fx.files);
    assert_eq!(
        primary.requests(),
        u64::try_from(fx.slab_count).expect("slab count fits u64"),
        "one attempt per slab, no retry"
    );
    assert!(secondary.requests() > 0);
}

#[cfg(not(feature = "http-tls"))]
#[test]
fn https_without_tls_is_skipped_when_another_supported_locator_serves() {
    let img = write_image();
    let secondary = FixtureServer::start(img.served_files(), Behavior::Serve);
    let fx =
        img.manifest_only(|name| vec![format!("https://127.0.0.1:9/{name}"), secondary.url(name)]);
    let reader = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("the http mirror serves when the https locator is unsupported");
    assert_files_byte_exact(&reader, &fx.files);
    assert!(secondary.requests() > 0);
}

/// The per-frame seekable (`LMSK`) fetch path from #514 resolves
/// through the same failover reader as whole-slab opens.
#[test]
#[allow(clippy::too_many_lines)]
fn per_frame_seekable_fetch_fails_over_to_secondary() {
    let content = alphabet_text(2 * 1024 * 1024, 0x6120_F411_0400_0001);
    let src = tempfile::tempdir().expect("src tempdir");
    std::fs::write(src.path().join("big.bin"), &content).expect("write big");

    // One FastCDC chunk = the whole 2 MiB file, zstd-only, so the file
    // is a single seekable drop: 8 frames at the 256 KiB default.
    let mut cfg = WriteConfig::default_v0_1();
    cfg.chunking.min_chunk_size = 2 * 1024 * 1024;
    cfg.chunking.avg_chunk_size = 3 * 1024 * 1024;
    cfg.chunking.max_chunk_size = 6 * 1024 * 1024;
    cfg.tournament.codecs = vec!["zstd".into()];
    let artifact = limnifs_write::write_directory_with_config(src.path(), &cfg).expect("write");
    assert_eq!(artifact.slabs.len(), 1, "single slab expected");
    let slab = &artifact.slabs[0];
    let view = limnifs_core::parse_slab(&slab.bytes).expect("slab parses");
    let record = view
        .drop_records()
        .iter()
        .find(|r| r.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE != 0)
        .expect("seekable drop");
    let window_len = u64::from(record.len_in_window);
    assert!(
        window_len > 3 * PAGED_PAGE_SIZE,
        "compressed seekable window must span several pages (got {window_len})"
    );

    let name = local_sidecar_name(&slab.locator).expect("flat").to_owned();
    let mut files = HashMap::new();
    files.insert(name, slab.bytes.clone());
    let primary = FixtureServer::start(files.clone(), Behavior::Status500);
    let secondary = FixtureServer::start(files, Behavior::Serve);
    let manifest = rewrite_slab_locators_multi(&artifact.bytes, |name| {
        vec![primary.url(name), secondary.url(name)]
    });
    let dir = tempfile::tempdir().expect("manifest-only dir");
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &manifest).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let meta_name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(dir.path().join(meta_name), &sidecar.bytes).expect("metadata sidecar");
    }

    let reader = ImageReader::open_manifest_only(
        &manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open fails over to the secondary mirror");
    let primary_after_open = primary.requests();
    assert_eq!(
        primary_after_open, 2,
        "primary attempt + retry on the record-table fetch"
    );

    // Cold window in frame 4 (uncompressed [1 MiB, 1.25 MiB)): the
    // footer + covering frame fetch through the failover reader — the
    // secondary serves, and the failed primary is not re-hit.
    let file = reader.file("/big.bin").expect("file");
    let off = 1_048_576u64; // 4 * 256 KiB
    let requests_before = secondary.requests();
    let bytes_before = secondary.served_bytes();
    let got = read_window(&file, off, 8192);
    let start = usize::try_from(off).expect("offset fits usize");
    assert_eq!(got, &content[start..start + 8192]);
    let bytes_delta = secondary.served_bytes() - bytes_before;
    assert!(
        secondary.requests() > requests_before,
        "the per-frame fetch must go to the secondary"
    );
    assert!(
        bytes_delta < window_len,
        "per-frame failover must fetch less than the full window: {bytes_delta} vs {window_len}"
    );
    assert!(
        bytes_delta <= 3 * PAGED_PAGE_SIZE,
        "footer page + covering frame should fit a few pages, served {bytes_delta}"
    );
    assert_eq!(
        primary.requests(),
        primary_after_open,
        "sticky failover: the failed primary is not re-hit for frame reads"
    );

    // A repeat window is served from the frame cache: zero fetches.
    let requests_before = secondary.requests();
    assert_eq!(read_window(&file, off, 8192), got);
    assert_eq!(secondary.requests(), requests_before);
}

// -------------------- custom-scheme locator failover --------------------

/// A toy custom transport for the `mem://` scheme, with native range
/// fetches and an outage switch.
#[derive(Clone)]
struct MemLocator {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    calls: Arc<AtomicU64>,
    down: Arc<AtomicBool>,
}

impl MemLocator {
    fn new() -> Self {
        Self {
            objects: Arc::new(Mutex::new(HashMap::new())),
            calls: Arc::new(AtomicU64::new(0)),
            down: Arc::new(AtomicBool::new(false)),
        }
    }

    fn insert(&self, uri: &str, bytes: Vec<u8>) {
        self.objects
            .lock()
            .expect("lock")
            .insert(uri.to_owned(), bytes);
    }

    fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::Release);
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::Acquire)
    }

    fn lookup(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        if self.down.load(Ordering::Acquire) {
            return Err(LocatorError::Io(std::io::Error::other(
                "mem backend unavailable",
            )));
        }
        self.objects
            .lock()
            .expect("lock")
            .get(uri)
            .cloned()
            .ok_or(LocatorError::NotFound)
    }
}

impl Locator for MemLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        self.lookup(uri)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        self.calls.fetch_add(1, Ordering::AcqRel);
        let data = self.lookup(uri)?;
        let total = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let start = offset.min(total);
        let end = start.saturating_add(length).min(total);
        let start_us = usize::try_from(start).unwrap_or(usize::MAX);
        let end_us = usize::try_from(end).unwrap_or(usize::MAX);
        Ok(data[start_us..end_us].to_vec())
    }

    fn scheme(&self) -> &'static str {
        "mem"
    }
}

fn multi_with(mem: &MemLocator) -> Arc<dyn Locator> {
    let mut multi = MultiLocator::new();
    multi.register(Box::new(mem.clone()));
    multi.register(Box::new(HttpLocator::new()));
    Arc::new(multi)
}

#[test]
fn custom_mem_locator_fails_over_to_http_and_back() {
    let img = write_image();

    // 1. `mem://` primary is down; the `http://` secondary serves.
    let mem_down = MemLocator::new();
    mem_down.set_down(true);
    let http_secondary = FixtureServer::start(img.served_files(), Behavior::Serve);
    let fx = img.manifest_only(|name| {
        vec![
            format!("mem://vault/slabs/{name}"),
            http_secondary.url(name),
        ]
    });
    let reader = ImageReader::open_manifest_only_with_locator(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        multi_with(&mem_down),
    )
    .expect("mem:// outage fails over to the http mirror");
    assert_files_byte_exact(&reader, &fx.files);
    assert!(
        mem_down.calls() >= 2,
        "the down mem locator is tried and retried ({} calls)",
        mem_down.calls()
    );
    assert!(http_secondary.requests() > 0);
    assert!(http_secondary.served_bytes() > 0);

    // 2. `http://` primary returns 500; the `mem://` secondary serves.
    let http_primary = FixtureServer::start(img.served_files(), Behavior::Status500);
    let mem_up = MemLocator::new();
    for (name, bytes) in img.slab_names.iter().zip(img.slab_bytes.iter()) {
        mem_up.insert(&format!("mem://vault/slabs/{name}"), bytes.clone());
    }
    let fx =
        img.manifest_only(|name| vec![http_primary.url(name), format!("mem://vault/slabs/{name}")]);
    let reader = ImageReader::open_manifest_only_with_locator(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        multi_with(&mem_up),
    )
    .expect("http 500 fails over to the mem mirror");
    assert_files_byte_exact(&reader, &fx.files);
    assert!(
        http_primary.requests() >= 2,
        "the 500 http primary is retried once ({} requests)",
        http_primary.requests()
    );
    assert!(mem_up.calls() > 0, "the mem mirror must serve the failover");
}

// -------------------- budget interaction --------------------

#[test]
fn failover_budget_accounts_failed_attempts_and_stops_on_refusal() {
    let img = write_image();
    assert_eq!(img.slab_count(), 1, "single-slab fixture");
    let primary = FixtureServer::start(img.served_files(), Behavior::Status500);
    let secondary = FixtureServer::start(img.served_files(), Behavior::Serve);
    let fx = img.manifest_only(|name| vec![primary.url(name), secondary.url(name)]);

    // Opening the slab fetches page 0 three times: the 500 primary,
    // its retry, and the secondary that serves it. Size the lifetime
    // budget to exactly those three charged attempts.
    let mut budget = RemoteFetchBudget::default();
    budget.max_total_bytes = 3 * PAGED_PAGE_SIZE;
    let reader = ImageReader::open_manifest_only(&fx.manifest_path, ReadConfig::default(), budget)
        .expect("open fits exactly the three charged attempts");
    assert_eq!(primary.requests(), 2, "primary attempt + retry are charged");
    assert_eq!(secondary.requests(), 1, "secondary serves page 0");
    let primary_after_open = primary.requests();
    let secondary_after_open = secondary.requests();

    // A cold window past the cached first page needs another fetch:
    // the shared budget is exhausted, the refusal stops failover, and
    // neither locator is contacted.
    let file = reader.file("/noise.bin").expect("file");
    let mut buf = vec![0u8; 4096];
    let err = file
        .read_at(1_000_000, &mut buf)
        .expect_err("lifetime budget exhausted");
    assert_eq!(
        classify_remote_error(&err),
        RemoteErrorClass::BudgetExhausted,
        "{err:?}"
    );
    match &err {
        CoreError::Corrupt { reason } => {
            assert!(reason.contains("lifetime budget"), "{reason}");
        }
        other => panic!("expected Corrupt, got {other:?}"),
    }
    assert_eq!(
        secondary.requests(),
        secondary_after_open,
        "a budget refusal must not reach the transport"
    );
    assert_eq!(
        primary.requests(),
        primary_after_open,
        "a budget refusal must not advance to the next locator"
    );
}
