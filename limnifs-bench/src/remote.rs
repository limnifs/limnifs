//! Cold-start remote-read benchmark (#660): a local loopback HTTP/1.1
//! range server in front of a manifest-only synthetic image.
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
//! Configurations differ only in the readahead prefetch knobs
//! (`RemoteFetchBudget::remote_prefetch_frames` /
//! `prefetch_concurrency`): sequential (prefetch off), serial
//! prefetch, and parallel prefetch over 2 / 4 / 8 HTTP/1.1 keep-alive
//! connections. `--latency-ms` delays each server response to model a
//! WAN round trip (default 0: raw loopback).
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

use serde::Serialize;

use limnifs_core::locator::local_sidecar_name;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget};
use limnifs_write::{write_directory_with_config, WriteConfig};

/// Bench options (`limnifs-bench remote`).
pub struct Options {
    pub work_dir: PathBuf,
    pub size_kib: usize,
    pub iterations: usize,
    pub latency_ms: u64,
    pub json: bool,
}

/// One measured configuration.
#[derive(Serialize)]
struct Measurement {
    scenario: String,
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

/// The configurations measured. `prefetch_frames = 64` covers every
/// frame of the default fixture's file.
const SCENARIOS: &[(&str, usize, usize)] = &[
    ("http1-sequential", 0, 1),
    ("http1-prefetch-serial", 64, 1),
    ("http1-prefetch-parallel-2", 64, 2),
    ("http1-prefetch-parallel-4", 64, 4),
    ("http1-prefetch-parallel-8", 64, 8),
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

struct Server {
    addr: SocketAddr,
    requests: Arc<AtomicU64>,
    served_bytes: Arc<AtomicU64>,
    in_flight: Arc<AtomicU64>,
    peak_in_flight: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Server {
    fn start(listener: TcpListener, files: HashMap<String, Vec<u8>>, latency: Duration) -> Self {
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(AtomicU64::new(0));
        let served_bytes = Arc::new(AtomicU64::new(0));
        let in_flight = Arc::new(AtomicU64::new(0));
        let peak_in_flight = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let files = Arc::new(files);

        let thread_stop = Arc::clone(&stop);
        let thread_requests = Arc::clone(&requests);
        let thread_served = Arc::clone(&served_bytes);
        let thread_in_flight = Arc::clone(&in_flight);
        let thread_peak = Arc::clone(&peak_in_flight);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let files = Arc::clone(&files);
                        let requests = Arc::clone(&thread_requests);
                        let served = Arc::clone(&thread_served);
                        let in_flight = Arc::clone(&thread_in_flight);
                        let peak = Arc::clone(&thread_peak);
                        std::thread::spawn(move || {
                            serve_client(
                                stream, &files, &requests, &served, &in_flight, &peak, latency,
                            );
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
            requests,
            served_bytes,
            in_flight,
            peak_in_flight,
            stop,
            handle: Some(handle),
        }
    }

    fn reset_counters(&self) {
        self.requests.store(0, Ordering::Release);
        self.served_bytes.store(0, Ordering::Release);
        self.peak_in_flight.store(0, Ordering::Release);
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
}

impl Drop for Server {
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
    requests: &AtomicU64,
    served_bytes: &AtomicU64,
    in_flight: &AtomicU64,
    peak_in_flight: &AtomicU64,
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
        requests.fetch_add(1, Ordering::AcqRel);
        let now = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        peak_in_flight.fetch_max(now, Ordering::AcqRel);
        if !latency.is_zero() {
            std::thread::sleep(latency);
        }
        let body = files.get(&path);
        let Some(body) = body else {
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = stream.flush();
            in_flight.fetch_sub(1, Ordering::AcqRel);
            return;
        };
        if let Some((start, end_inclusive)) = range {
            if start >= body.len() as u64 {
                let _ = stream
                    .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n");
                let _ = stream.flush();
                in_flight.fetch_sub(1, Ordering::AcqRel);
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
            served_bytes.fetch_add(chunk.len() as u64, Ordering::AcqRel);
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(chunk);
        } else {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            served_bytes.fetch_add(body.len() as u64, Ordering::AcqRel);
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
        in_flight.fetch_sub(1, Ordering::AcqRel);
        if client_close {
            return;
        }
    }
}

// -------------------- fixture --------------------

struct Fixture {
    manifest_path: PathBuf,
    source_bytes: Vec<u8>,
    server: Server,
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

    // Bind before rewriting the manifest so the exported locators
    // embed the real loopback port.
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("local addr: {e}"))?;
    let prefix = format!("http://{addr}/slabs");
    let (exported, _root) = limnifs_write::rewrite_with_slab_uri_prefix(&artifact.bytes, &prefix)
        .map_err(|e| format!("rewrite slab locators: {e}"))?;

    let remote_dir = work_dir.join("remote-export");
    std::fs::create_dir_all(&remote_dir)
        .map_err(|e| format!("create {}: {e}", remote_dir.display()))?;
    let manifest_path = remote_dir.join("image.lim");
    std::fs::write(&manifest_path, &exported).map_err(|e| format!("write manifest: {e}"))?;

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
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name =
            local_sidecar_name(&sidecar.locator).map_err(|e| format!("metadata name: {e}"))?;
        std::fs::write(remote_dir.join(&name), &sidecar.bytes)
            .map_err(|e| format!("write metadata sidecar: {e}"))?;
    }

    let server = Server::start(listener, served_files, Duration::from_millis(latency_ms));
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
        manifest_path,
        source_bytes,
        server,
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

fn measure(fixture: &Fixture, scenario: (usize, usize), iterations: usize) -> Measurement {
    let (prefetch_frames, concurrency) = scenario;
    let mut open_ms = Vec::with_capacity(iterations);
    let mut first_window_ms = Vec::with_capacity(iterations);
    let mut first_file_ms = Vec::with_capacity(iterations);
    let mut first_window_bytes = 0u64;
    let mut first_window_requests = 0u64;
    let mut file_bytes = 0u64;
    let mut file_requests = 0u64;
    let mut peak_in_flight = 0u64;
    let mut verified = true;

    for _ in 0..iterations {
        fixture.server.reset_counters();
        let mut budget = RemoteFetchBudget::default();
        budget.remote_prefetch_frames = if prefetch_frames == 0 {
            0
        } else {
            prefetch_frames
        };
        budget.prefetch_concurrency = concurrency.max(1);

        let start = Instant::now();
        let reader =
            ImageReader::open_manifest_only(&fixture.manifest_path, ReadConfig::default(), budget)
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
                first_window_bytes = fixture.server.served_bytes();
                first_window_requests = fixture.server.requests();
                first = false;
            }
            out.extend_from_slice(&buf[..n]);
            pos += n as u64;
        }
        let first_file = start.elapsed().as_secs_f64() * 1000.0;
        file_bytes = fixture.server.served_bytes();
        file_requests = fixture.server.requests();
        peak_in_flight = peak_in_flight.max(fixture.server.peak_in_flight());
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
    let mut results = Vec::with_capacity(SCENARIOS.len());
    for &(label, prefetch_frames, concurrency) in SCENARIOS {
        let mut measurement = measure(&fixture, (prefetch_frames, concurrency), iterations);
        measurement.scenario = label.to_owned();
        if !measurement.verified {
            return Err(format!(
                "scenario {label}: read bytes differ from the source fixture"
            ));
        }
        results.push(measurement);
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
        "{:<26} {:>8} {:>20} {:>15} {:>13} {:>23} {:>13} {:>10} {:>8}",
        "scenario",
        "conc",
        "open ms (min/med)",
        "first-win B/req",
        "first-window ms",
        "to-first-file ms (min/med)",
        "file B/req",
        "peak-inflight",
        "verified"
    );
    for m in &results {
        println!(
            "{:<26} {:>8} {:>9.2}/{:<10.2} {:>9}/{:>4} {:>8.2}/{:<6.2} {:>12.2}/{:<10.2} {:>8}/{:>4} {:>10} {:>8}",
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
            m.verified
        );
    }
    Ok(())
}
