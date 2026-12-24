//! Manifest-only (network-first) reader integration tests.
//!
//! Build a real image with the writer, serve its slab bytes from a
//! local `std::net::TcpListener` HTTP/1.1 range server (no new
//! dependencies), copy only the manifest (plus the external metadata
//! sidecar when the writer emits one) into a manifest-only directory,
//! and read files through `ImageReader::open_manifest_only`.
#![cfg(feature = "http")]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use limnifs_core::locator::local_sidecar_name;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    ManifestCursor, SLAB_INDEX_SECTION_VERSION,
};

// -------------------- local HTTP range server --------------------

struct SlabServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    served_bytes: Arc<AtomicU64>,
    requests: Arc<AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SlabServer {
    fn start(files: HashMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let served_bytes = Arc::new(AtomicU64::new(0));
        let requests = Arc::new(AtomicU64::new(0));
        let files = Arc::new(Mutex::new(files));
        let thread_stop = Arc::clone(&stop);
        let thread_served = Arc::clone(&served_bytes);
        let thread_requests = Arc::clone(&requests);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        serve_connection(stream, &files, &thread_served, &thread_requests);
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
            served_bytes,
            requests,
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

impl Drop for SlabServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_connection(
    mut stream: TcpStream,
    files: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
    served_bytes: &Arc<AtomicU64>,
    requests: &Arc<AtomicU64>,
) {
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(clone);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .trim_start_matches('/')
        .to_owned();
    let mut range: Option<(u64, u64)> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some(value) = trimmed.strip_prefix("Range:") {
            if let Some(rest) = value.trim().strip_prefix("bytes=") {
                if let Some((start, end)) = rest.split_once('-') {
                    let s = start.parse::<u64>().unwrap_or(0);
                    let e = end.parse::<u64>().unwrap_or(u64::MAX);
                    range = Some((s, e));
                }
            }
        }
    }
    requests.fetch_add(1, Ordering::AcqRel);

    let body = files.lock().expect("files lock").get(&path).cloned();
    let Some(body) = body else {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        return;
    };

    if let Some((start, end_inclusive)) = range {
        if start >= body.len() as u64 {
            let _ = stream
                .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n");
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
        let chunk = &body[s..e_excl.min(body.len())];
        let header = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
             Content-Range: bytes {s}-{}/{total}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
            e_excl.saturating_sub(1),
            total = body.len(),
            len = chunk.len(),
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(chunk);
        let _ = stream.flush();
        served_bytes.fetch_add(chunk.len() as u64, Ordering::AcqRel);
    } else {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
        served_bytes.fetch_add(body.len() as u64, Ordering::AcqRel);
    }
}

// -------------------- manifest rewriting --------------------

/// Rewrite every slab-index locator URI through `map`, re-encoding
/// just the slab-index section (the optional trailer after it is kept
/// byte-for-byte). The writer emits `file:` slab locators; this is how
/// the test produces the manifest a future writer option would emit.
fn rewrite_slab_locators(manifest: &[u8], map: impl Fn(&str) -> String) -> Vec<u8> {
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
        section.extend_from_slice(&entry.slab_id.to_bytes());
        section.extend_from_slice(
            &u32::try_from(entry.locators.len())
                .expect("locator count fits u32")
                .to_le_bytes(),
        );
        for locator in &entry.locators {
            let uri = map(&locator.uri);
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

// -------------------- fixture --------------------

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

/// Deterministic word-soup text: compressible (lz4 wins the
/// tournament → eligible for seekable framing) but not degenerate.
fn patterned_text(len: usize) -> Vec<u8> {
    const WORDS: [&[u8]; 8] = [
        b"limnifs",
        b"manifest",
        b"network",
        b"first",
        b"slab",
        b"fetch",
        b"window",
        b"frame",
    ];
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(WORDS[(state & 7) as usize]);
        out.push(if state & 8 == 0 { b' ' } else { b'\n' });
    }
    out.truncate(len);
    out
}

struct SourceFile {
    name: &'static str,
    bytes: Vec<u8>,
}

fn source_files() -> Vec<SourceFile> {
    vec![
        SourceFile {
            name: "hello.txt",
            bytes: patterned_text(8 * 1024),
        },
        SourceFile {
            name: "big.txt",
            // Seekable-eligible drops (>256 KiB plaintext, lz4/zstd/brotli).
            bytes: patterned_text(2_500_000),
        },
        SourceFile {
            name: "noise.bin",
            // Incompressible payload: large STORE drops that span
            // multiple 256 KiB paged fetches.
            bytes: xorshift_block(1_200_000, 0x0BAD_F00D_DEAD_BEEF),
        },
    ]
}

struct Fixture {
    /// Manifest-only directory: holds image.lim (+ external metadata
    /// sidecar when the writer emitted one) and NO slab sidecars.
    _dir: tempfile::TempDir,
    manifest_path: PathBuf,
    server: SlabServer,
    files: Vec<SourceFile>,
    /// True when at least one slab record carries the seekable flag.
    has_seekable_drop: bool,
    slab_total_bytes: u64,
}

fn write_config() -> limnifs_write::WriteConfig {
    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
    // Large chunks so incompressible drops span several 256 KiB pages
    // deterministically (FastCDC chunks live in [min, max]).
    cfg.chunking.min_chunk_size = 600 * 1024;
    cfg.chunking.avg_chunk_size = 800 * 1024;
    cfg.chunking.max_chunk_size = 1024 * 1024;
    cfg
}

fn build_fixture() -> Fixture {
    let files = source_files();
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    let artifact = limnifs_write::write_directory_with_config(src.path(), &write_config())
        .expect("write image");
    assert!(!artifact.slabs.is_empty(), "fixture must produce slabs");

    let mut has_seekable_drop = false;
    let mut slab_files: HashMap<String, Vec<u8>> = HashMap::new();
    let mut slab_total_bytes = 0u64;
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator)
            .expect("flat slab locator")
            .to_owned();
        let view = limnifs_core::parse_slab(&slab.bytes).expect("slab parses");
        if view
            .drop_records()
            .iter()
            .any(|r| r.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE != 0)
        {
            has_seekable_drop = true;
        }
        slab_total_bytes += slab.bytes.len() as u64;
        slab_files.insert(name, slab.bytes.clone());
    }
    let server = SlabServer::start(slab_files);

    let remote_manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("writer emits flat file: locators");
        server.url(name)
    });

    let dir = tempfile::tempdir().expect("manifest-only tempdir");
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &remote_manifest).expect("write manifest");
    // External metadata (when emitted) stays a local sidecar next to
    // the manifest — only the slab payloads move to the network.
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(dir.path().join(name), &sidecar.bytes).expect("write metadata sidecar");
    }
    // Sanity: the manifest-only directory contains no slab files.
    for name in artifact
        .slabs
        .iter()
        .map(|s| local_sidecar_name(&s.locator).expect("flat"))
    {
        assert!(!dir.path().join(name).exists());
    }

    Fixture {
        _dir: dir,
        manifest_path,
        server,
        files,
        has_seekable_drop,
        slab_total_bytes,
    }
}

fn read_window(file: &limnifs_core::read::FileReader<'_>, offset: u64, len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let n = file.read_at(offset, &mut buf).expect("read_at");
    buf.truncate(n);
    buf
}

// -------------------- tests --------------------

#[test]
fn manifest_only_image_reads_byte_exact_over_http() {
    let fx = build_fixture();
    assert!(
        fx.has_seekable_drop,
        "fixture must include a seekable (LMSK) drop so the frame path is exercised"
    );
    assert!(
        fx.slab_total_bytes > limnifs_core::paged_slab::PAGED_PAGE_SIZE,
        "fixture slab must span more than one page (got {} bytes)",
        fx.slab_total_bytes
    );

    let reader = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open");
    assert!(
        fx.server.requests() > 0,
        "opening must fetch the slab record tables over HTTP"
    );

    for file in &fx.files {
        let path = format!("/{}", file.name);
        let whole = &file.bytes;
        let f = reader.file(&path).expect("file resolves");
        assert_eq!(f.size(), whole.len() as u64, "{path} size");

        // Deep and boundary windows must match the local source bytes.
        let probes: [(u64, usize); 10] = [
            (0, 1),
            (0, 8192),
            (1, 17),
            (4095, 4096),
            (65_536, 8192),
            (262_144 - 7, 8192),
            (262_144, 256 * 1024),
            ((whole.len() / 2) as u64, 8192),
            (whole.len() as u64 - 1, 8192),
            (whole.len() as u64, 16),
        ];
        for (offset, len) in probes {
            if offset > whole.len() as u64 {
                continue;
            }
            let got = read_window(&f, offset, len);
            let start = usize::try_from(offset).expect("probe offset fits usize");
            let end = (start + len).min(whole.len());
            assert_eq!(
                got,
                &whole[start..end],
                "{path} window offset={offset} len={len}"
            );
        }

        // Sequential `Read` (read_to_end) is byte-exact too.
        let mut via_read = Vec::new();
        let mut f = reader.file(&path).expect("file resolves");
        f.read_to_end(&mut via_read).expect("read_to_end");
        assert_eq!(&via_read, whole, "{path} read_to_end");
    }

    assert!(
        fx.server.served_bytes() > 0,
        "payload bytes must have come from the HTTP server"
    );
    assert!(
        reader.cache_stats().hits + reader.cache_stats().misses > 0,
        "the decoded-drop cache path must be active"
    );
}

#[test]
fn manifest_alone_verifies_without_fetching() {
    let fx = build_fixture();
    // Everything on disk: the manifest + (optionally) metadata sidecar.
    let manifest = std::fs::read(&fx.manifest_path).expect("manifest bytes");
    let report = limnifs_core::verify::manifest_root(&manifest).expect("manifest-root walk");
    assert_eq!(report.extra_bytes_remaining, 0);
    assert_eq!(
        report.root,
        limnifs_core::verify::manifest_root(&manifest)
            .expect("deterministic")
            .root
    );
    // The manifest root recomputation must not touch the network.
    assert_eq!(fx.server.requests(), 0);
}

#[test]
fn remote_per_fetch_budget_refuses_oversized_range_before_network() {
    let fx = build_fixture();
    // One page: opening (one page-sized fetch) fits; a multi-page drop
    // read must be refused before the transport is touched.
    let budget = RemoteFetchBudget::new(
        usize::try_from(limnifs_core::paged_slab::PAGED_PAGE_SIZE).expect("page size fits usize"),
        limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_TOTAL_BYTES,
    );
    let reader = ImageReader::open_manifest_only(&fx.manifest_path, ReadConfig::default(), budget)
        .expect("open");
    let requests_after_open = fx.server.requests();

    // noise.bin's first drop is >= 600 KiB of STORE data — its paged
    // fetch spans multiple pages, over the one-page ceiling.
    let noise = reader.file("/noise.bin").expect("file");
    let mut buf = vec![0u8; 4096];
    let err = noise
        .read_at(0, &mut buf)
        .expect_err("over-budget fetch must fail closed");
    match &err {
        limnifs_core::CoreError::Corrupt { reason } => {
            assert!(
                reason.contains("per-fetch budget"),
                "expected per-fetch budget message, got: {reason}"
            );
        }
        other => panic!("expected Corrupt, got {other:?}"),
    }
    assert_eq!(
        fx.server.requests(),
        requests_after_open,
        "an over-budget fetch must never reach the HTTP server"
    );
}

#[test]
fn remote_lifetime_budget_fails_closed() {
    let fx = build_fixture();
    // Exactly one page of lifetime budget: opening consumes it.
    let budget = RemoteFetchBudget::new(
        limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_FETCH_BYTES,
        limnifs_core::paged_slab::PAGED_PAGE_SIZE,
    );
    let reader = ImageReader::open_manifest_only(&fx.manifest_path, ReadConfig::default(), budget)
        .expect("open");
    let noise = reader.file("/noise.bin").expect("file");
    let mut buf = vec![0u8; 4096];
    match noise.read_at(0, &mut buf) {
        Err(limnifs_core::CoreError::Corrupt { reason }) => {
            assert!(
                reason.contains("lifetime budget"),
                "expected lifetime budget message, got: {reason}"
            );
        }
        Err(other) => panic!("expected Corrupt, got {other:?}"),
        Ok(n) => panic!("expected lifetime budget failure, read {n} bytes"),
    }
}

#[test]
fn manifest_only_open_rejects_unsupported_locator_schemes() {
    // An `https://` slab locator fails closed with a named error (the
    // http feature implements plain HTTP/1.1 only).
    let files = source_files();
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    let artifact = limnifs_write::write_directory_with_config(src.path(), &write_config())
        .expect("write image");
    let manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("flat");
        format!("https://example.invalid/{name}")
    });
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest_path: &Path = &dir.path().join("image.lim");
    std::fs::write(manifest_path, &manifest).expect("write manifest");

    match ImageReader::open_manifest_only(
        manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    ) {
        Err(limnifs_core::CoreError::UnsupportedFeature { feature }) => {
            assert!(feature.contains("https"), "got: {feature}");
        }
        Err(other) => panic!("expected UnsupportedFeature, got {other:?}"),
        Ok(_) => panic!("https locator must fail closed"),
    }
}
