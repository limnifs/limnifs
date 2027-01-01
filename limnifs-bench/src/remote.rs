//! Cold-start remote-read benchmark (#660): local loopback range
//! servers (HTTP/1.1 and HTTP/2) in front of a manifest-only synthetic
//! image.
//!
//! Measures, per configuration, over `--iterations` fresh readers
//! (cold caches each time):
//!
//! - **open** — `ImageReader::open_manifest_only` (the record-table
//!   page fetch per slab).
//! - **first window** — time from open start to the first 8 KiB
//!   window read returning (the lazy-pull "time to first response"
//!   metric); `first_window_bytes` / `first_window_requests` are the
//!   server-side bytes and HTTP requests made up to that point
//!   (**bytes-on-first-read**).
//! - **first file** — time from open start to a complete sequential
//!   read of the image's file (`time_to_first_file_ms`), with the
//!   server-side request/byte counts for the whole read.
//!
//! Two transports are measured against the same fixture bytes and
//! the same read path:
//!
//! - `http1-*` rows talk to a loopback HTTP/1.1 keep-alive range
//!   server (the existing `std::net` server); parallel prefetch takes
//!   one connection per in-flight request.
//! - `http2-*` rows talk to a loopback HTTP/2 (h2c prior knowledge)
//!   range server (`h2` server side on a tokio runtime) with
//!   `HttpLocator::with_http2(true)`: parallel prefetch multiplexes
//!   its ranged fetches as concurrent streams over ONE connection.
//!
//! Configurations differ only in the readahead prefetch knobs
//! (`RemoteFetchBudget::remote_prefetch_frames` /
//! `prefetch_concurrency`): sequential (prefetch off), serial
//! prefetch, and parallel prefetch over 2 / 4 / 8 concurrent fetches.
//! `--latency-ms` delays each server response to model a WAN round
//! trip (default 0: raw loopback).
//!
//! Everything runs in-process on 127.0.0.1 — no external network, no
//! external server, bounded data (a few MiB synthetic file that the
//! writer packs into seekable `LMSK` frames). Reads go through the
//! normal manifest-only path, so every drop/frame is decoded and
//! verified against its `DropId` by the reader; the harness also
//! compares the assembled bytes against the source fixture.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde::Serialize;

use limnifs_core::fetch::Locator;
use limnifs_core::http_locator::HttpLocator;
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
use limnifs_write::{write_directory_with_config, WriteConfig};

/// Bench options (`limnifs-bench remote`).
pub struct Options {
    pub work_dir: PathBuf,
    pub size_kib: usize,
    pub iterations: usize,
    pub latency_ms: u64,
    pub json: bool,
}

/// Which local range server (and locator transport) a scenario uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Http1,
    Http2,
}

/// One measured configuration.
#[derive(Serialize)]
struct Measurement {
    scenario: String,
    transport: &'static str,
    prefetch_frames: usize,
    concurrency: usize,
    open_ms: f64,
    open_ms_min: f64,
    first_window_ms: f64,
    first_window_ms_min: f64,
    first_window_bytes: u64,
    first_window_requests: u64,
    time_to_first_file_ms: f64,
    time_to_first_file_ms_min: f64,
    file_bytes: u64,
    file_requests: u64,
    peak_in_flight: u64,
    connections: u64,
    verified: bool,
}

/// Fixture description + measurements (`--json`).
#[derive(Serialize)]
struct Report {
    issue: u32,
    fixture: FixtureReport,
    results: Vec<Measurement>,
}

#[derive(Serialize)]
struct FixtureReport {
    file_bytes: usize,
    slab_bytes: u64,
    slabs: usize,
    drops: usize,
    seekable_drops: usize,
    frames: usize,
    latency_ms: u64,
    iterations: usize,
}

/// The HTTP/1.1 server-side counters measured per scenario.
#[derive(Default)]
struct Counters {
    requests: AtomicU64,
    served_bytes: AtomicU64,
    in_flight: AtomicU64,
    peak_in_flight: AtomicU64,
    connections: AtomicU64,
}

impl Counters {
    fn reset(&self) {
        self.requests.store(0, Ordering::Release);
        self.served_bytes.store(0, Ordering::Release);
        self.in_flight.store(0, Ordering::Release);
        self.peak_in_flight.store(0, Ordering::Release);
        self.connections.store(0, Ordering::Release);
    }

    fn begin_request(&self) {
        self.requests.fetch_add(1, Ordering::AcqRel);
        let now = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak_in_flight.fetch_max(now, Ordering::AcqRel);
    }

    fn end_request(&self) {
        self.in_flight.fetch_sub(1, Ordering::AcqRel);
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Acquire)
    }

    fn served_bytes(&self) -> u64 {
        self.served_bytes.load(Ordering::Acquire)
    }

    fn peak_in_flight(&self) -> u64 {
        self.peak_in_flight.load(Ordering::Acquire)
    }

    fn connections(&self) -> u64 {
        self.connections.load(Ordering::Acquire)
    }
}

/// The configurations measured. `prefetch_frames = 64` covers every
/// frame of the default fixture's file. HTTP/1.1 and HTTP/2 share the
/// same fixture bytes, read path, and knobs; they differ only in the
/// transport (and HTTP/2's `transport` field in the report).
const HTTP1_SCENARIOS: &[(&str, usize, usize)] = &[
    ("http1-sequential", 0, 1),
    ("http1-prefetch-serial", 64, 1),
    ("http1-prefetch-parallel-2", 64, 2),
    ("http1-prefetch-parallel-4", 64, 4),
    ("http1-prefetch-parallel-8", 64, 8),
];

const HTTP2_SCENARIOS: &[(&str, usize, usize)] = &[
    ("http2-sequential", 0, 1),
    ("http2-prefetch-serial", 64, 1),
    ("http2-prefetch-parallel-2", 64, 2),
    ("http2-prefetch-parallel-4", 64, 4),
    ("http2-prefetch-parallel-8", 64, 8),
];

/// Deterministic, compressible payload: each 32-byte random block is
/// emitted twice so zstd compresses to roughly half and the chunked
/// file becomes seekable drops whose frames span several 256 KiB slab
/// pages.
fn half_redundant(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len + 64);
    while out.len() < len {
        let mut block = [0u8; 32];
        for word in block.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            word.copy_from_slice(&state.to_le_bytes());
        }
        out.extend_from_slice(&block);
        out.extend_from_slice(&block);
    }
    out.truncate(len);
    out
}

fn benchmark_write_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "zstd".into();
    cfg.defaults.binary_codec = "zstd".into();
    cfg.tournament.codecs = vec!["zstd".into()];
    // ~512 KiB–1 MiB chunks: each chunk is a seekable drop of several
    // 256 KiB frames, and the file spans several drops.
    cfg.chunking.min_chunk_size = 512 * 1024;
    cfg.chunking.avg_chunk_size = 768 * 1024;
    cfg.chunking.max_chunk_size = 1024 * 1024;
    cfg
}

// -------------------- loopback HTTP/1.1 range server --------------------

struct Http1Server {
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Http1Server {
    fn start_on(listener: TcpListener, files: HashMap<String, Vec<u8>>, latency: Duration) -> Self {
        listener.set_nonblocking(true).expect("nonblocking");
        let counters = Arc::new(Counters::default());
        let stop = Arc::new(AtomicBool::new(false));
        let files = Arc::new(files);

        let thread_stop = Arc::clone(&stop);
        let thread_counters = Arc::clone(&counters);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        thread_counters.connections.fetch_add(1, Ordering::AcqRel);
                        let files = Arc::clone(&files);
                        let counters = Arc::clone(&thread_counters);
                        std::thread::spawn(move || {
                            serve_client(stream, &files, &counters, latency);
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
            counters,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Http1Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Serve persistent HTTP/1.1 range requests on one connection.
fn serve_client(
    mut stream: TcpStream,
    files: &HashMap<String, Vec<u8>>,
    counters: &Counters,
    latency: Duration,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(clone);
    loop {
        let mut request_line = String::new();
        match reader.read_line(&mut request_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let mut range: Option<(u64, u64)> = None;
        let mut client_close = false;
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                break;
            }
            if let Some(value) = trimmed.strip_prefix("Range:") {
                if let Some(rest) = value.trim().strip_prefix("bytes=") {
                    if let Some((s, e)) = rest.split_once('-') {
                        let start = s.parse::<u64>().unwrap_or(0);
                        let end = e.parse::<u64>().unwrap_or(u64::MAX);
                        range = Some((start, end));
                    }
                }
            } else if let Some(value) = trimmed.strip_prefix("Connection:") {
                if value.trim().eq_ignore_ascii_case("close") {
                    client_close = true;
                }
            }
        }
        let path = request_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .trim_start_matches('/')
            .to_owned();
        counters.begin_request();
        if !latency.is_zero() {
            std::thread::sleep(latency);
        }
        let body = files.get(&path);
        let Some(body) = body else {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = stream.flush();
            counters.end_request();
            return;
        };
        if let Some((start, end_inclusive)) = range {
            if start >= body.len() as u64 {
                let _ = stream
                    .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n");
                let _ = stream.flush();
                counters.end_request();
                if client_close {
                    return;
                }
                continue;
            }
            let s = usize::try_from(start).unwrap_or(usize::MAX).min(body.len());
            let e_excl = usize::try_from(
                end_inclusive
                    .saturating_add(1)
                    .min(body.len() as u64)
                    .max(start),
            )
            .unwrap_or(body.len())
            .min(body.len());
            let chunk = &body[s..e_excl];
            let header = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
                 Content-Range: bytes {s}-{}/{total}\r\nContent-Length: {len}\r\n\r\n",
                e_excl.saturating_sub(1),
                total = body.len(),
                len = chunk.len(),
            );
            counters
                .served_bytes
                .fetch_add(chunk.len() as u64, Ordering::AcqRel);
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(chunk);
        } else {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            counters
                .served_bytes
                .fetch_add(body.len() as u64, Ordering::AcqRel);
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
        counters.end_request();
        if client_close {
            return;
        }
    }
}

// -------------------- loopback HTTP/2 range server --------------------

struct Http2Server {
    counters: Arc<Counters>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Http2Server {
    /// Start an HTTP/2 (h2c prior knowledge) range server on an
    /// already-bound listener.
    fn start_on(listener: TcpListener, files: HashMap<String, Vec<u8>>, latency: Duration) -> Self {
        let _ = listener.set_nonblocking(true);
        let counters = Arc::new(Counters::default());
        let stop = Arc::new(AtomicBool::new(false));
        let files = Arc::new(files);
        let thread_stop = Arc::clone(&stop);
        let thread_counters = Arc::clone(&counters);
        let handle = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                loop {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    // Poll the listener for a short interval so `stop`
                    // is observed without needing tokio's `select!`
                    // (which needs the `macros` feature). `accept` is
                    // cancel-safe.
                    match tokio::time::timeout(Duration::from_millis(10), listener.accept()).await {
                        Ok(Ok((socket, _))) => {
                            thread_counters.connections.fetch_add(1, Ordering::AcqRel);
                            let files = Arc::clone(&files);
                            let counters = Arc::clone(&thread_counters);
                            tokio::spawn(async move {
                                let Ok(mut h2) = h2::server::handshake(socket).await else {
                                    return;
                                };
                                while let Some(accepted) = h2.accept().await {
                                    let Ok((request, respond)) = accepted else {
                                        break;
                                    };
                                    let files = Arc::clone(&files);
                                    let counters = Arc::clone(&counters);
                                    tokio::spawn(async move {
                                        serve_h2_stream(
                                            request, respond, &files, &counters, latency,
                                        )
                                        .await;
                                    });
                                }
                            });
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {}
                    }
                }
            });
        });
        Self {
            counters,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for Http2Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Serve one HTTP/2 stream: the same range semantics and latency model
/// as the HTTP/1.1 loopback server, with per-stream in-flight counting
/// so multiplexing is visible as `peak_in_flight > 1`.
async fn serve_h2_stream(
    request: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    files: &HashMap<String, Vec<u8>>,
    counters: &Counters,
    latency: Duration,
) {
    let (parts, _body) = request.into_parts();
    let path = parts.uri.path().trim_start_matches('/').to_owned();
    let range = parts
        .headers
        .get(http::header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_range);
    counters.begin_request();
    if !latency.is_zero() {
        tokio::time::sleep(latency).await;
    }
    let Some(body) = files.get(&path) else {
        send_h2_response(&mut respond, 404, None, Vec::new());
        counters.end_request();
        return;
    };
    let (status, content_range, chunk): (u16, Option<String>, Vec<u8>) = match range {
        Some((start, end_inclusive)) => {
            if start >= body.len() as u64 {
                (416, None, Vec::new())
            } else {
                let s = usize::try_from(start).unwrap_or(body.len()).min(body.len());
                let e_excl = usize::try_from(
                    end_inclusive
                        .saturating_add(1)
                        .min(body.len() as u64)
                        .max(start),
                )
                .unwrap_or(body.len())
                .max(s);
                (
                    206,
                    Some(format!(
                        "bytes {s}-{}/{total}",
                        e_excl.saturating_sub(1),
                        total = body.len()
                    )),
                    body[s..e_excl].to_vec(),
                )
            }
        }
        None => (200, None, body.clone()),
    };
    counters
        .served_bytes
        .fetch_add(chunk.len() as u64, Ordering::AcqRel);
    send_h2_response(&mut respond, status, content_range.as_deref(), chunk);
    counters.end_request();
}

fn parse_range(value: &str) -> Option<(u64, u64)> {
    let rest = value.trim().strip_prefix("bytes=")?;
    let (start, end) = rest.split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = end.parse::<u64>().ok().unwrap_or(u64::MAX).max(start);
    Some((start, end))
}

fn send_h2_response(
    respond: &mut h2::server::SendResponse<Bytes>,
    status: u16,
    content_range: Option<&str>,
    body: Vec<u8>,
) {
    let Ok(status_code) = http::StatusCode::from_u16(status) else {
        return;
    };
    let mut builder = http::Response::builder()
        .status(status_code)
        .header(http::header::CONTENT_LENGTH, body.len());
    if let Some(range) = content_range {
        builder = builder.header(http::header::CONTENT_RANGE, range);
    }
    let Ok(response) = builder.body(()) else {
        return;
    };
    match respond.send_response(response, body.is_empty()) {
        Ok(mut send) => {
            if !body.is_empty() {
                let _ = send.send_data(Bytes::from(body), true);
            }
        }
        Err(_) => {}
    }
}

// -------------------- fixture --------------------

/// One served copy of the manifest-only image: its manifest path and
/// the counters of the loopback server behind it.
struct Served {
    manifest_path: PathBuf,
    counters: Arc<Counters>,
}

struct Fixture {
    http1: Served,
    http2: Served,
    source_bytes: Vec<u8>,
    /// Kept alive for the duration of the benchmark.
    _http1_server: Http1Server,
    _http2_server: Http2Server,
    report: FixtureReport,
}

fn build_fixture(
    work_dir: &Path,
    size_kib: usize,
    latency_ms: u64,
    iterations: usize,
) -> Result<Fixture, String> {
    std::fs::create_dir_all(work_dir).map_err(|e| format!("create {}: {e}", work_dir.display()))?;
    let src = work_dir.join("remote-src");
    std::fs::create_dir_all(&src).map_err(|e| format!("create {}: {e}", src.display()))?;
    let source_bytes = half_redundant(size_kib * 1024);
    std::fs::write(src.join("remote.bin"), &source_bytes)
        .map_err(|e| format!("write fixture: {e}"))?;

    let artifact = write_directory_with_config(&src, &benchmark_write_config())
        .map_err(|e| format!("pack fixture: {e}"))?;
    if artifact.slabs.is_empty() {
        return Err("fixture produced no slabs".to_owned());
    }

    // Bind both loopback listeners before rewriting the manifests so
    // each exported locator embeds its server's real port. The two
    // manifests are byte-identical except for that loopback port, and
    // both servers serve the same slab bytes.
    let http1_listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
    let http2_listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
    let http1_addr = http1_listener
        .local_addr()
        .map_err(|e| format!("local addr: {e}"))?;
    let http2_addr = http2_listener
        .local_addr()
        .map_err(|e| format!("local addr: {e}"))?;

    let mut served_files: HashMap<String, Vec<u8>> = HashMap::new();
    let mut slab_bytes = 0u64;
    let mut drops = 0usize;
    let mut seekable_drops = 0usize;
    let mut frames = 0usize;
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).map_err(|e| format!("sidecar name: {e}"))?;
        slab_bytes += slab.bytes.len() as u64;
        drops += slab.drop_ids.len();
        let view = limnifs_core::parse_slab(&slab.bytes).map_err(|e| format!("parse slab: {e}"))?;
        for record in view.drop_records() {
            if record.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE != 0 {
                seekable_drops += 1;
                let plain = u64::from(record.plaintext_len);
                let frame = u64::try_from(limnifs_core::seekable::SEEKABLE_FRAME_SIZE).unwrap_or(1);
                frames += usize::try_from(plain.div_ceil(frame)).unwrap_or(0);
            }
        }
        served_files.insert(format!("slabs/{name}"), slab.bytes.clone());
    }

    let remote_dir = work_dir.join("remote-export");
    std::fs::create_dir_all(&remote_dir)
        .map_err(|e| format!("create {}: {e}", remote_dir.display()))?;
    let http1_manifest = remote_dir.join("image-http1.lim");
    let http2_manifest = remote_dir.join("image-http2.lim");
    let http1_prefix = format!("http://{http1_addr}/slabs");
    let http2_prefix = format!("http://{http2_addr}/slabs");
    let (h1_bytes, _root) =
        limnifs_write::rewrite_with_slab_uri_prefix(&artifact.bytes, &http1_prefix)
            .map_err(|e| format!("rewrite slab locators (http1): {e}"))?;
    let (h2_bytes, _root) =
        limnifs_write::rewrite_with_slab_uri_prefix(&artifact.bytes, &http2_prefix)
            .map_err(|e| format!("rewrite slab locators (http2): {e}"))?;
    std::fs::write(&http1_manifest, &h1_bytes).map_err(|e| format!("write manifest: {e}"))?;
    std::fs::write(&http2_manifest, &h2_bytes).map_err(|e| format!("write manifest: {e}"))?;
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name =
            local_sidecar_name(&sidecar.locator).map_err(|e| format!("metadata name: {e}"))?;
        std::fs::write(remote_dir.join(&name), &sidecar.bytes)
            .map_err(|e| format!("write metadata sidecar: {e}"))?;
    }

    let latency = Duration::from_millis(latency_ms);
    let http1_server = Http1Server::start_on(http1_listener, served_files.clone(), latency);
    let http2_server = Http2Server::start_on(http2_listener, served_files, latency);
    let http1_counters = Arc::clone(&http1_server.counters);
    let http2_counters = Arc::clone(&http2_server.counters);
    let report = FixtureReport {
        file_bytes: source_bytes.len(),
        slab_bytes,
        slabs: artifact.slabs.len(),
        drops,
        seekable_drops,
        frames,
        latency_ms,
        iterations,
    };
    Ok(Fixture {
        http1: Served {
            manifest_path: http1_manifest,
            counters: http1_counters,
        },
        http2: Served {
            manifest_path: http2_manifest,
            counters: http2_counters,
        },
        source_bytes,
        _http1_server: http1_server,
        _http2_server: http2_server,
        report,
    })
}

// -------------------- measurement --------------------

fn median(values: &mut [f64]) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = values.len() / 2;
    if values.len() % 2 == 0 && mid > 0 {
        (values[mid - 1] + values[mid]) / 2.0
    } else {
        values[mid]
    }
}

fn measure(
    fixture: &Fixture,
    transport: Transport,
    scenario: (usize, usize),
    iterations: usize,
) -> Measurement {
    let (prefetch_frames, concurrency) = scenario;
    let served = match transport {
        Transport::Http1 => &fixture.http1,
        Transport::Http2 => &fixture.http2,
    };
    let mut open_ms = Vec::with_capacity(iterations);
    let mut first_window_ms = Vec::with_capacity(iterations);
    let mut first_file_ms = Vec::with_capacity(iterations);
    let mut first_window_bytes = 0u64;
    let mut first_window_requests = 0u64;
    let mut file_bytes = 0u64;
    let mut file_requests = 0u64;
    let mut peak_in_flight = 0u64;
    let mut connections = 0u64;
    let mut verified = true;

    for _ in 0..iterations {
        served.counters.reset();
        let mut budget = RemoteFetchBudget::default();
        budget.remote_prefetch_frames = if prefetch_frames == 0 {
            0
        } else {
            prefetch_frames
        };
        budget.prefetch_concurrency = concurrency.max(1);
        // A fresh locator per iteration keeps the cold-start comparison
        // honest: no connection is reused across readers (for HTTP/2
        // this means one fresh multiplexed connection per iteration).
        let locator: Arc<dyn Locator> = match transport {
            Transport::Http1 => Arc::new(HttpLocator::new()),
            Transport::Http2 => Arc::new(HttpLocator::new().with_http2(true)),
        };

        let start = Instant::now();
        let reader = ImageReader::open_manifest_only_with_locator(
            &served.manifest_path,
            ReadConfig::default(),
            budget,
            &RemoteLocatorEndpoints::default(),
            locator,
        )
        .expect("open manifest-only fixture");
        let opened = start.elapsed().as_secs_f64() * 1000.0;

        let file = reader.file("/remote.bin").expect("file resolves");
        let mut out = Vec::with_capacity(fixture.source_bytes.len());
        let mut buf = vec![0u8; 8192];
        let mut pos = 0u64;
        let mut first_window = 0.0;
        let mut first = true;
        loop {
            let n = file.read_at(pos, &mut buf).expect("windowed read");
            if n == 0 {
                break;
            }
            if first {
                first_window = start.elapsed().as_secs_f64() * 1000.0;
                first_window_bytes = served.counters.served_bytes();
                first_window_requests = served.counters.requests();
                first = false;
            }
            out.extend_from_slice(&buf[..n]);
            pos += n as u64;
        }
        let first_file = start.elapsed().as_secs_f64() * 1000.0;
        file_bytes = served.counters.served_bytes();
        file_requests = served.counters.requests();
        peak_in_flight = peak_in_flight.max(served.counters.peak_in_flight());
        connections = connections.max(served.counters.connections());
        if out != fixture.source_bytes {
            verified = false;
        }
        open_ms.push(opened);
        first_window_ms.push(first_window);
        first_file_ms.push(first_file);
    }

    let min_of = |values: &[f64]| values.iter().copied().fold(f64::INFINITY, f64::min);
    let open_min = min_of(&open_ms);
    let first_window_min = min_of(&first_window_ms);
    let first_file_min = min_of(&first_file_ms);
    Measurement {
        scenario: String::new(),
        transport: match transport {
            Transport::Http1 => "http1",
            Transport::Http2 => "http2",
        },
        prefetch_frames,
        concurrency,
        open_ms: median(&mut open_ms),
        open_ms_min: open_min,
        first_window_ms: median(&mut first_window_ms),
        first_window_ms_min: first_window_min,
        first_window_bytes,
        first_window_requests,
        time_to_first_file_ms: median(&mut first_file_ms),
        time_to_first_file_ms_min: first_file_min,
        file_bytes,
        file_requests,
        peak_in_flight,
        connections,
        verified,
    }
}

/// Run the cold-start remote benchmark and print the report.
pub fn run(options: &Options) -> Result<(), String> {
    let iterations = options.iterations.max(1);
    let fixture = build_fixture(
        &options.work_dir,
        options.size_kib.max(64),
        options.latency_ms,
        iterations,
    )?;
    let mut results = Vec::with_capacity(HTTP1_SCENARIOS.len() + HTTP2_SCENARIOS.len());
    for (transport, scenarios) in [
        (Transport::Http1, HTTP1_SCENARIOS),
        (Transport::Http2, HTTP2_SCENARIOS),
    ] {
        for &(label, prefetch_frames, concurrency) in scenarios {
            let mut measurement = measure(
                &fixture,
                transport,
                (prefetch_frames, concurrency),
                iterations,
            );
            measurement.scenario = label.to_owned();
            if !measurement.verified {
                return Err(format!(
                    "scenario {label}: read bytes differ from the source fixture"
                ));
            }
            results.push(measurement);
        }
    }

    if options.json {
        let report = Report {
            issue: 660,
            fixture: FixtureReport {
                file_bytes: fixture.report.file_bytes,
                slab_bytes: fixture.report.slab_bytes,
                slabs: fixture.report.slabs,
                drops: fixture.report.drops,
                seekable_drops: fixture.report.seekable_drops,
                frames: fixture.report.frames,
                latency_ms: fixture.report.latency_ms,
                iterations,
            },
            results,
        };
        let text =
            serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
        println!("{text}");
        return Ok(());
    }

    println!(
        "remote cold-start benchmark (#660): file {} B, slab {} B, {} slab(s), {} drops ({} seekable, ~{} frames), latency {} ms, {} iteration(s)",
        fixture.report.file_bytes,
        fixture.report.slab_bytes,
        fixture.report.slabs,
        fixture.report.drops,
        fixture.report.seekable_drops,
        fixture.report.frames,
        fixture.report.latency_ms,
        iterations
    );
    println!(
        "{:<26} {:>8} {:>20} {:>15} {:>13} {:>23} {:>13} {:>10} {:>6} {:>8}",
        "scenario",
        "conc",
        "open ms (min/med)",
        "first-win B/req",
        "first-window ms",
        "to-first-file ms (min/med)",
        "file B/req",
        "peak-inflight",
        "conns",
        "verified"
    );
    for m in &results {
        println!(
            "{:<26} {:>8} {:>9.2}/{:<10.2} {:>9}/{:>4} {:>8.2}/{:<6.2} {:>12.2}/{:<10.2} {:>8}/{:>4} {:>10} {:>6} {:>8}",
            m.scenario,
            m.concurrency,
            m.open_ms_min,
            m.open_ms,
            m.first_window_bytes,
            m.first_window_requests,
            m.first_window_ms_min,
            m.first_window_ms,
            m.time_to_first_file_ms_min,
            m.time_to_first_file_ms,
            m.file_bytes,
            m.file_requests,
            m.peak_in_flight,
            m.connections,
            m.verified
        );
    }
    Ok(())
}
