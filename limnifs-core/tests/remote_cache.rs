//! Persistent remote slab disk cache integration tests (#617).
//!
//! Build real images with the writer, serve their slab bytes from an
//! in-process HTTP/1.1 range server (`std::net::TcpListener`, no new
//! dependencies), copy only the manifest (plus the external metadata
//! sidecar when emitted) into a manifest-only directory, and read
//! through `ImageReader::open_manifest_only` with a `cache_dir` on the
//! `RemoteFetchBudget`.
#![cfg(feature = "http")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use limnifs_core::locator::local_sidecar_name;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    CoreError, ManifestCursor, SLAB_INDEX_SECTION_VERSION,
};

// -------------------- local HTTP range server --------------------

struct SlabServer {
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicU64>,
    served_bytes: Arc<AtomicU64>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SlabServer {
    fn start(listener: TcpListener, files: HashMap<String, Vec<u8>>) -> Self {
        listener.set_nonblocking(true).expect("nonblocking");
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
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        serve_connection(stream, &files, &thread_requests, &thread_served);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            stop,
            requests,
            served_bytes,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Acquire)
    }

    fn served_bytes(&self) -> u64 {
        self.served_bytes.load(Ordering::Acquire)
    }

    fn reset_counters(&self) {
        self.served_bytes.store(0, Ordering::Release);
        self.requests.store(0, Ordering::Release);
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

/// Serve one HTTP/1.1 range request on a plain TCP stream.
fn serve_connection(
    stream: TcpStream,
    files: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: &Arc<AtomicU64>,
    served_bytes: &Arc<AtomicU64>,
) {
    serve_connection_on(stream, files, requests, served_bytes);
}

fn serve_connection_on(
    mut stream: impl Read + Write,
    files: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: &Arc<AtomicU64>,
    served_bytes: &Arc<AtomicU64>,
) {
    let mut range: Option<(u64, u64)> = None;
    let mut request_line: Option<String> = None;
    loop {
        let Some(line) = read_line(&mut stream) else {
            return;
        };
        if line.trim_end().is_empty() {
            break;
        }
        if request_line.is_none() {
            request_line = Some(line);
            continue;
        }
        if let Some(value) = line.trim_end().strip_prefix("Range:") {
            if let Some(rest) = value.trim().strip_prefix("bytes=") {
                if let Some((start, end)) = rest.split_once('-') {
                    let s = start.parse::<u64>().unwrap_or(0);
                    let e = end.parse::<u64>().unwrap_or(u64::MAX);
                    range = Some((s, e));
                }
            }
        }
    }
    let path = request_line
        .as_deref()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("/")
        .trim_start_matches('/')
        .to_owned();
    requests.fetch_add(1, Ordering::AcqRel);

    let body = files.lock().expect("files lock").get(&path).cloned();
    let Some(body) = body else {
        let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        let _ = stream.flush();
        return;
    };

    if let Some((start, end_inclusive)) = range {
        if start >= body.len() as u64 {
            let _ = stream
                .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n");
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
        let chunk = &body[s..e_excl.min(body.len())];
        let header = format!(
            "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
             Content-Range: bytes {s}-{}/{total}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
            e_excl.saturating_sub(1),
            total = body.len(),
            len = chunk.len(),
        );
        // Charge before writing so a completed client request always
        // observes its own counter increment.
        served_bytes.fetch_add(chunk.len() as u64, Ordering::AcqRel);
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(chunk);
        let _ = stream.flush();
    } else {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        served_bytes.fetch_add(body.len() as u64, Ordering::AcqRel);
        let _ = stream.write_all(header.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
    }
}

/// Read one CRLF-terminated line (terminator stripped) from a blocking
/// byte stream. `None` on EOF before any byte or on a read error.
fn read_line(stream: &mut impl Read) -> Option<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut read_any = false;
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                read_any = true;
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    line.push(byte[0]);
                }
            }
            Err(_) => return None,
        }
    }
    if !read_any {
        return None;
    }
    Some(String::from_utf8_lossy(&line).into_owned())
}

// -------------------- manifest rewriting --------------------

/// Rewrite every slab-index locator URI through `map`, re-encoding
/// just the slab-index section (the optional trailer after it is kept
/// byte-for-byte).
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

/// Deterministic word-soup text: compressible but not degenerate.
fn patterned_text(len: usize, mut state: u64) -> Vec<u8> {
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

/// Random text over a 64-character alphabet (~6 bits/byte): zstd
/// encodes it to roughly 75% of plaintext, so a 1.5 MiB file is a
/// seekable drop whose compressed window spans several pages.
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

struct SourceFile {
    name: &'static str,
    bytes: Vec<u8>,
}

struct Fixture {
    _dir: tempfile::TempDir,
    manifest_path: PathBuf,
    server: SlabServer,
    files: Vec<SourceFile>,
    has_seekable_drop: bool,
}

fn default_files() -> Vec<SourceFile> {
    vec![
        SourceFile {
            name: "hello.txt",
            bytes: patterned_text(8 * 1024, 0x1111_2222_3333_4444),
        },
        SourceFile {
            name: "noise.bin",
            // Incompressible payload: large STORE drops that span
            // several 256 KiB paged fetches.
            bytes: xorshift_block(1_400_000, 0x0BAD_F00D_DEAD_BEEF),
        },
    ]
}

/// Chunk sizes that make incompressible drops span several 256 KiB
/// pages deterministically.
fn default_write_config() -> limnifs_write::WriteConfig {
    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
    cfg.chunking.min_chunk_size = 600 * 1024;
    cfg.chunking.avg_chunk_size = 800 * 1024;
    cfg.chunking.max_chunk_size = 1024 * 1024;
    cfg
}

fn build_fixture() -> Fixture {
    build_fixture_with(default_files(), &default_write_config())
}

fn build_fixture_with(files: Vec<SourceFile>, cfg: &limnifs_write::WriteConfig) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("local addr");

    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    let artifact =
        limnifs_write::write_directory_with_config(src.path(), cfg).expect("write image");
    assert!(!artifact.slabs.is_empty(), "fixture must produce slabs");

    let mut has_seekable_drop = false;
    let mut server_files: HashMap<String, Vec<u8>> = HashMap::new();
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
        server_files.insert(name, slab.bytes.clone());
    }
    let server = SlabServer::start(listener, server_files);

    let remote_manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("writer emits flat file: locators");
        format!("http://{addr}/{name}")
    });
    let dir = tempfile::tempdir().expect("manifest-only tempdir");
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &remote_manifest).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(dir.path().join(name), &sidecar.bytes).expect("write metadata sidecar");
    }
    Fixture {
        _dir: dir,
        manifest_path,
        server,
        files,
        has_seekable_drop,
    }
}

// -------------------- helpers --------------------

fn cached_budget(dir: &Path) -> RemoteFetchBudget {
    let mut budget = RemoteFetchBudget::default();
    budget.cache_dir = Some(dir.to_path_buf());
    budget
}

/// A budget that refuses every network fetch: a read can only succeed
/// if every range it needs is served from the disk cache (proving both
/// zero HTTP requests and that cache hits are not charged).
fn zero_budget_cached(dir: &Path) -> RemoteFetchBudget {
    let mut budget = RemoteFetchBudget::new(0, 0);
    budget.cache_dir = Some(dir.to_path_buf());
    budget
}

/// Read every fixture file to the end through a fresh `FileReader`.
fn read_all_files(
    reader: &ImageReader,
    files: &[SourceFile],
) -> Result<Vec<(String, Vec<u8>)>, CoreError> {
    let mut out = Vec::with_capacity(files.len());
    for file in files {
        let path = format!("/{}", file.name);
        let mut handle = reader.file(&path)?;
        let mut got = Vec::new();
        handle
            .read_to_end(&mut got)
            .map_err(|e| CoreError::Corrupt {
                reason: format!("{path}: {e}"),
            })?;
        out.push((file.name.to_owned(), got));
    }
    Ok(out)
}

fn expected_contents(files: &[SourceFile]) -> Vec<(String, Vec<u8>)> {
    files
        .iter()
        .map(|f| (f.name.to_owned(), f.bytes.clone()))
        .collect()
}

/// True for a cache entry filename: 64 hex characters plus `.rmc`.
fn is_cache_entry_name(name: &str) -> bool {
    name.strip_suffix(".rmc")
        .is_some_and(|stem| stem.len() == 64 && stem.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn cache_entries(dir: &Path) -> Vec<(String, u64)> {
    let mut entries: Vec<(String, u64)> = std::fs::read_dir(dir)
        .expect("read cache dir")
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            if !is_cache_entry_name(&name) {
                return None;
            }
            Some((name, entry.metadata().ok()?.len()))
        })
        .collect();
    entries.sort();
    entries
}

fn cache_total_bytes(dir: &Path) -> u64 {
    cache_entries(dir).iter().map(|(_, size)| *size).sum()
}

// -------------------- tests --------------------

#[test]
fn first_read_populates_cache_and_fresh_reader_serves_it_with_zero_requests() {
    let fx = build_fixture();
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let expected = expected_contents(&fx.files);

    let first = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        cached_budget(cache_dir.path()),
    )
    .expect("open");
    assert_eq!(read_all_files(&first, &fx.files).expect("read"), expected);
    assert!(fx.server.requests() > 0, "cold read must fetch slabs");
    assert!(fx.server.served_bytes() > 0);

    let entries = cache_entries(cache_dir.path());
    assert_eq!(
        entries.len(),
        std::fs::read_dir(cache_dir.path())
            .expect("read cache dir")
            .count(),
        "every cache dir file must be a valid entry"
    );
    assert!(!entries.is_empty(), "cache dir must be populated");
    for (name, _) in &entries {
        // Every entry is a flat fixed-size key digest + `.rmc`.
        assert_eq!(name.len(), 64 + 4, "unexpected cache entry name {name}");
        assert!(name[..64].bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // A fresh reader with a zero fetch budget (no network fetch can be
    // charged) serves the identical read from disk: zero HTTP requests.
    fx.server.reset_counters();
    let second = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        zero_budget_cached(cache_dir.path()),
    )
    .expect("open from cache");
    assert_eq!(read_all_files(&second, &fx.files).expect("read"), expected);
    assert_eq!(
        fx.server.requests(),
        0,
        "cache hits must issue no HTTP requests"
    );
    assert_eq!(fx.server.served_bytes(), 0);
}

#[test]
fn corrupt_cache_entries_are_discarded_and_refetched_once() {
    let fx = build_fixture();
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let expected = expected_contents(&fx.files);

    let first = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        cached_budget(cache_dir.path()),
    )
    .expect("open");
    assert_eq!(read_all_files(&first, &fx.files).expect("read"), expected);
    let entries = cache_entries(cache_dir.path());
    assert!(
        entries.len() >= 2,
        "fixture must populate several cache entries, got {}",
        entries.len()
    );

    // Corrupt one entry's payload (flip its last byte) and truncate
    // another to a partial header.
    let payload_entry = cache_dir.path().join(&entries[0].0);
    let mut bytes = std::fs::read(&payload_entry).expect("entry bytes");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&payload_entry, &bytes).expect("corrupt payload entry");
    let header_entry = cache_dir.path().join(&entries[1].0);
    std::fs::write(&header_entry, b"LMRC").expect("truncate header entry");

    // A fresh reader detects both corruptions, discards the entries,
    // and re-fetches them: the read succeeds and the network is hit.
    fx.server.reset_counters();
    let second = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        cached_budget(cache_dir.path()),
    )
    .expect("open over corrupt cache");
    assert_eq!(read_all_files(&second, &fx.files).expect("read"), expected);
    assert!(
        fx.server.requests() > 0,
        "corrupt cache entries must be re-fetched"
    );

    // The re-fetched entries were rewritten clean: another fresh
    // zero-budget reader serves the same read from disk.
    fx.server.reset_counters();
    let third = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        zero_budget_cached(cache_dir.path()),
    )
    .expect("open after cache repair");
    assert_eq!(read_all_files(&third, &fx.files).expect("read"), expected);
    assert_eq!(fx.server.requests(), 0);
}

#[test]
fn eviction_keeps_the_cache_dir_under_the_cap() {
    let fx = build_fixture();
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let expected = expected_contents(&fx.files);
    let page = limnifs_core::paged_slab::PAGED_PAGE_SIZE;
    // Holds two one-page entries (two 256 KiB payloads plus headers),
    // never three, and never a multi-page run.
    let cap = 2 * page + 4096;
    let mut budget = cached_budget(cache_dir.path());
    budget.cache_max_bytes = cap;

    let reader = ImageReader::open_manifest_only(&fx.manifest_path, ReadConfig::default(), budget)
        .expect("open");
    assert_eq!(read_all_files(&reader, &fx.files).expect("read"), expected);

    let entries = cache_entries(cache_dir.path());
    let total = cache_total_bytes(cache_dir.path());
    assert!(
        total <= cap,
        "cache dir holds {total} bytes, over the {cap}-byte cap"
    );
    assert!(!entries.is_empty(), "at least one entry survives eviction");
    assert!(
        entries.len() <= 2,
        "the cap admits at most two one-page entries, got {}",
        entries.len()
    );

    // Evicted pages go back to the network: a zero-budget fresh reader
    // cannot serve the full read from the truncated cache.
    let fresh = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        zero_budget_cached(cache_dir.path()),
    );
    let full_read = fresh.and_then(|reader| read_all_files(&reader, &fx.files));
    assert!(
        full_read.is_err(),
        "evicted pages must not be served from the cache"
    );

    // A normal-budget reader still reads the image byte-exact,
    // fetching only what eviction dropped.
    let repaired = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        cached_budget(cache_dir.path()),
    )
    .expect("open with eviction");
    assert_eq!(
        read_all_files(&repaired, &fx.files).expect("read"),
        expected
    );
}

#[test]
fn seekable_frame_reads_are_cached_too() {
    let content = alphabet_text(1536 * 1024, 0x5151_CAFE_D00D_F00D);
    let files = vec![SourceFile {
        name: "big.bin",
        bytes: content.clone(),
    }];
    // Single FastCDC chunk: the whole 1.5 MiB file is one seekable
    // drop whose compressed window spans several 256 KiB pages.
    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
    cfg.chunking.min_chunk_size = 1536 * 1024;
    cfg.chunking.avg_chunk_size = 2 * 1024 * 1024;
    cfg.chunking.max_chunk_size = 4 * 1024 * 1024;
    cfg.tournament.codecs = vec!["zstd".into()];
    let fx = build_fixture_with(files, &cfg);
    assert!(
        fx.has_seekable_drop,
        "fixture must include a seekable (LMSK) drop"
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let first = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        cached_budget(cache_dir.path()),
    )
    .expect("open");
    let file = first.file("/big.bin").expect("file");
    // A cold window in frame 4 (uncompressed [1 MiB, 1.25 MiB)).
    let off = 1_048_576u64;
    let mut buf = vec![0u8; 8192];
    let n = file.read_at(off, &mut buf).expect("read_at");
    assert_eq!(n, 8192);
    let start = usize::try_from(off).expect("offset fits usize");
    assert_eq!(&buf[..n], &content[start..start + 8192]);
    assert!(fx.server.requests() > 0);
    assert!(
        !cache_entries(cache_dir.path()).is_empty(),
        "footer / covering-frame page runs must be cached"
    );

    // The frame path's page runs are on disk: a fresh reader with a
    // zero fetch budget serves the same window with zero HTTP requests.
    fx.server.reset_counters();
    let second = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        zero_budget_cached(cache_dir.path()),
    )
    .expect("open from cache");
    let cached_handle = second.file("/big.bin").expect("file");
    let mut cached_buf = vec![0u8; 8192];
    let cached_n = cached_handle
        .read_at(off, &mut cached_buf)
        .expect("read_at from cache");
    assert_eq!(cached_n, 8192);
    assert_eq!(cached_buf, buf);
    assert_eq!(
        fx.server.requests(),
        0,
        "cached frame reads must issue no HTTP requests"
    );
}
