//! Manifest-only (network-first) reader integration tests.
//!
//! Build a real image with the writer, serve its slab bytes from a
//! local `std::net::TcpListener` HTTP/1.1 range server (no new
//! dependencies), copy only the manifest (plus the external metadata
//! sidecar when the writer emits one) into a manifest-only directory,
//! and read files through `ImageReader::open_manifest_only`.
//!
//! With the `http-tls` feature the same server also speaks TLS (a
//! self-signed certificate from the dev-only `rcgen` crate, presented
//! through a rustls `ServerConnection`), exercising the manifest-only
//! open over `https://` locators with a private trust anchor — all
//! in-process, 127.0.0.1 only.
#![cfg(feature = "http")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use limnifs_core::http_locator::HttpLocator;
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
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
    /// Present when the server speaks TLS (`http-tls` feature).
    #[cfg(feature = "http-tls")]
    tls: Option<Arc<rustls::ServerConfig>>,
}

impl SlabServer {
    fn start(files: HashMap<String, Vec<u8>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        Self::start_on(listener, files)
    }

    /// Serve on an already-bound listener (lets a test learn the port
    /// before the writer embeds it in slab locators).
    fn start_on(listener: TcpListener, files: HashMap<String, Vec<u8>>) -> Self {
        #[cfg(feature = "http-tls")]
        {
            Self::spawn(listener, files, None)
        }
        #[cfg(not(feature = "http-tls"))]
        {
            Self::spawn(listener, files)
        }
    }

    /// Serve the same byte range protocol over TLS with `config`
    /// (`http-tls` feature).
    #[cfg(feature = "http-tls")]
    fn start_tls(files: HashMap<String, Vec<u8>>, config: Arc<rustls::ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        Self::spawn(listener, files, Some(config))
    }

    fn spawn(
        listener: TcpListener,
        files: HashMap<String, Vec<u8>>,
        #[cfg(feature = "http-tls")] tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let served_bytes = Arc::new(AtomicU64::new(0));
        let requests = Arc::new(AtomicU64::new(0));
        let files = Arc::new(Mutex::new(files));
        let thread_stop = Arc::clone(&stop);
        let thread_served = Arc::clone(&served_bytes);
        let thread_requests = Arc::clone(&requests);
        #[cfg(feature = "http-tls")]
        let thread_tls = tls.clone();
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        #[cfg(feature = "http-tls")]
                        if let Some(config) = thread_tls.as_ref() {
                            serve_tls_connection(
                                stream,
                                Arc::clone(config),
                                &files,
                                &thread_served,
                                &thread_requests,
                            );
                            continue;
                        }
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
            #[cfg(feature = "http-tls")]
            tls,
        }
    }

    /// `http` or `https` depending on how this server was started.
    fn scheme(&self) -> &'static str {
        #[cfg(feature = "http-tls")]
        if self.tls.is_some() {
            return "https";
        }
        "http"
    }

    fn url(&self, name: &str) -> String {
        format!("{}://{}/{name}", self.scheme(), self.addr)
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
    served_bytes: &Arc<AtomicU64>,
    requests: &Arc<AtomicU64>,
) {
    serve_connection_on(stream, files, served_bytes, requests);
}

/// Serve one request over TLS: the handshake runs inside the first
/// read; the connection is closed politely (`close_notify`) after the
/// response.
#[cfg(feature = "http-tls")]
fn serve_tls_connection(
    stream: TcpStream,
    config: Arc<rustls::ServerConfig>,
    files: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
    served_bytes: &Arc<AtomicU64>,
    requests: &Arc<AtomicU64>,
) {
    let Ok(conn) = rustls::ServerConnection::new(config) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(conn, stream);
    serve_connection_on(&mut tls, files, served_bytes, requests);
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

/// Transport-agnostic request handling for any `Read + Write` stream.
/// A read error (e.g. a client that rejected our certificate during
/// the handshake) ends the exchange quietly.
fn serve_connection_on(
    mut stream: impl Read + Write,
    files: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
    served_bytes: &Arc<AtomicU64>,
    requests: &Arc<AtomicU64>,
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
///
/// Byte-at-a-time on purpose: a generic stream (TLS or TCP) cannot be
/// cloned for a `BufReader` the way `TcpStream` can, and request heads
/// are a few hundred bytes.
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

/// The `aws-lc-rs` crypto provider for the in-process TLS test server —
/// rustls' maintained default; #522 moved here from `ring`, which
/// rustls 0.23.48 deprecated for lacking post-quantum key exchange.
#[cfg(feature = "http-tls")]
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A self-signed server certificate (SAN `localhost` + `127.0.0.1`)
/// and the rustls server configuration presenting it. The DER bytes
/// become the client's trust anchor.
#[cfg(feature = "http-tls")]
fn tls_server_config() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("cert params");
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    let key_pair = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let key =
        rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).expect("PKCS#8 key");
    let config = rustls::ServerConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .expect("default protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .expect("server config");
    (cert.der().to_vec(), Arc::new(config))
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
    /// Writer output kept for the lazy-pull TOC tests: the original
    /// manifest bytes, the metadata blob, the root inode, and the slab
    /// sidecar bytes in slab-ordinal order.
    manifest_bytes: Vec<u8>,
    blob: Vec<u8>,
    root_inode: u64,
    slabs: Vec<Vec<u8>>,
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
    build_fixture_with("", SlabServer::url)
}

/// Build the network-first fixture with custom remote locators: every
/// slab file is served under the `key_prefix` path and the manifest's
/// slab-index locators are rewritten via `remote_locator` (e.g. `s3://`
/// or `ipfs://` shorthands for the scheme-wiring tests).
fn build_fixture_with(
    key_prefix: &str,
    remote_locator: impl Fn(&SlabServer, &str) -> String,
) -> Fixture {
    build_fixture_serving(key_prefix, remote_locator, SlabServer::start)
}

/// The same fixture served over TLS by a self-signed test certificate
/// (`http-tls` feature); the returned root is the certificate's DER.
#[cfg(feature = "http-tls")]
fn build_fixture_tls() -> (Vec<u8>, Fixture) {
    let (root, config) = tls_server_config();
    let fx = build_fixture_serving("", SlabServer::url, move |files| {
        SlabServer::start_tls(files, config)
    });
    (root, fx)
}

fn build_fixture_serving(
    key_prefix: &str,
    remote_locator: impl Fn(&SlabServer, &str) -> String,
    start: impl FnOnce(HashMap<String, Vec<u8>>) -> SlabServer,
) -> Fixture {
    build_fixture_from(
        source_files(),
        &write_config(),
        key_prefix,
        remote_locator,
        start,
    )
}

fn build_fixture_from(
    files: Vec<SourceFile>,
    write_config: &limnifs_write::WriteConfig,
    key_prefix: &str,
    remote_locator: impl Fn(&SlabServer, &str) -> String,
    start: impl FnOnce(HashMap<String, Vec<u8>>) -> SlabServer,
) -> Fixture {
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    let artifact =
        limnifs_write::write_directory_with_config(src.path(), write_config).expect("write image");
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
        slab_files.insert(format!("{key_prefix}{name}"), slab.bytes.clone());
    }
    let server = start(slab_files);

    let remote_manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("writer emits flat file: locators");
        remote_locator(&server, name)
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
        manifest_bytes: artifact.bytes.clone(),
        blob: {
            let mut cursor = ManifestCursor::new(&artifact.bytes);
            parse_manifest_header(&mut cursor).expect("header");
            parse_feature_flags_section(&mut cursor).expect("flags");
            let mut meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
            match meta_ref.inline_metadata.take() {
                Some(inline) => inline,
                None => artifact
                    .metadata_sidecar
                    .as_ref()
                    .expect("external metadata sidecar")
                    .bytes
                    .clone(),
            }
        },
        root_inode: artifact.root_inode_number,
        slabs: artifact.slabs.iter().map(|s| s.bytes.clone()).collect(),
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

// -------------------- remote readahead prefetch (#611) --------------------

/// Deterministic payload that zstd compresses to roughly half its size
/// (each 32-byte random block is emitted twice): the chunked 3 MiB
/// file becomes seekable drops whose frames span several 256 KiB slab
/// pages, so readahead necessarily crosses page boundaries.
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

fn prefetch_write_config() -> limnifs_write::WriteConfig {
    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    // ZSTD only: the default tournament would also run Brotli, which
    // is needlessly slow in a debug test build on this payload.
    cfg.defaults.text_codec = "zstd".into();
    cfg.defaults.binary_codec = "zstd".into();
    cfg.tournament.codecs = vec!["zstd".into()];
    // ~800 KiB chunks: each is a seekable drop of several 256 KiB
    // frames, and the file spans several chunks.
    cfg.chunking.min_chunk_size = 600 * 1024;
    cfg.chunking.avg_chunk_size = 800 * 1024;
    cfg.chunking.max_chunk_size = 1024 * 1024;
    cfg
}

fn build_prefetch_fixture() -> Fixture {
    let files = vec![SourceFile {
        name: "big.bin",
        bytes: half_redundant(3 * 1024 * 1024),
    }];
    build_fixture_from(
        files,
        &prefetch_write_config(),
        "",
        SlabServer::url,
        SlabServer::start,
    )
}

fn read_sequential(file: &limnifs_core::read::FileReader<'_>, window: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; window];
    let mut pos = 0u64;
    loop {
        let n = file.read_at(pos, &mut buf).expect("read_at");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        pos += n as u64;
    }
    out
}

#[test]
fn remote_prefetch_reads_ahead_matches_source_and_repeats_zero() {
    let fx = build_prefetch_fixture();
    let file_bytes = fx.files[0].bytes.clone();
    assert_eq!(
        fx.slabs.len(),
        1,
        "prefetch fixture must pack into one slab"
    );
    let view = limnifs_core::parse_slab(&fx.slabs[0]).expect("slab parses");
    let record = view
        .drop_records()
        .iter()
        .find(|r| r.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE != 0)
        .expect("prefetch fixture must hold a seekable drop");
    let two_frames =
        2 * u64::try_from(limnifs_core::seekable::SEEKABLE_FRAME_SIZE).unwrap_or(u64::MAX);
    assert!(
        u64::from(record.plaintext_len) > two_frames,
        "the file must span several seekable frames (plaintext_len {})",
        record.plaintext_len
    );

    // Baseline: prefetch off. One 8 KiB window read.
    fx.server.reset_counters();
    let off = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open prefetch off");
    let file_off = off.file("/big.bin").expect("file");
    let mut head = vec![0u8; 8192];
    let n = file_off.read_at(0, &mut head).expect("head read off");
    assert_eq!(n, head.len());
    assert_eq!(head, &file_bytes[..8192]);
    let baseline_requests = fx.server.requests();
    let baseline_bytes = fx.server.served_bytes();
    drop(off);

    // Prefetch on: the same read pulls upcoming frames ahead of demand.
    fx.server.reset_counters();
    let mut budget = RemoteFetchBudget::default();
    budget.remote_prefetch_frames = 8;
    let on = ImageReader::open_manifest_only(&fx.manifest_path, ReadConfig::default(), budget)
        .expect("open prefetch on");
    let file_on = on.file("/big.bin").expect("file");
    let mut head_on = vec![0u8; 8192];
    let n = file_on.read_at(0, &mut head_on).expect("head read on");
    assert_eq!(n, head_on.len());
    assert_eq!(
        head_on, head,
        "prefetch must not change the foreground bytes"
    );
    assert!(
        fx.server.requests() > baseline_requests,
        "prefetch must issue extra range requests ahead of demand ({} vs {})",
        fx.server.requests(),
        baseline_requests
    );
    assert!(
        fx.server.served_bytes() > baseline_bytes,
        "prefetch must fetch extra bytes ahead of demand ({} vs {})",
        fx.server.served_bytes(),
        baseline_bytes
    );

    // Cached results serve a repeat read of the same window: 0 fetches.
    let before_repeat = fx.server.requests();
    let mut repeat = vec![0u8; 8192];
    let n = file_on.read_at(0, &mut repeat).expect("repeat read");
    assert_eq!(n, repeat.len());
    assert_eq!(repeat, head_on);
    assert_eq!(
        fx.server.requests(),
        before_repeat,
        "a repeat read served from cache must fetch 0 bytes"
    );

    // Sequential read of the whole file: byte-identical to the source,
    // and identical to the prefetch-off reader's output.
    let whole_on = read_sequential(&file_on, 64 * 1024);
    assert_eq!(whole_on, file_bytes);
    drop(on);

    let off2 = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open prefetch off again");
    let file_off2 = off2.file("/big.bin").expect("file");
    let whole_off = read_sequential(&file_off2, 64 * 1024);
    assert_eq!(whole_off, whole_on);
}

#[test]
fn remote_prefetch_respects_a_tight_fetch_budget() {
    let fx = build_prefetch_fixture();
    let file_bytes = fx.files[0].bytes.clone();

    // Measure what opening + the first 8 KiB window actually costs.
    // The fixture's single slab is larger than a page and the test
    // server clamps ranges at the slab length exactly as the paged
    // reader does, so served bytes equal the budget charge.
    fx.server.reset_counters();
    let baseline = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open baseline");
    let open_bytes = fx.server.served_bytes();
    let open_requests = fx.server.requests();
    let file = baseline.file("/big.bin").expect("file");
    let mut head = vec![0u8; 8192];
    assert_eq!(
        file.read_at(0, &mut head).expect("baseline read"),
        head.len()
    );
    let foreground_bytes = fx.server.served_bytes() - open_bytes;
    let foreground_requests = fx.server.requests() - open_requests;
    assert!(
        foreground_bytes > 0,
        "fixture must fetch frame/footer bytes for the foreground read"
    );
    drop(baseline);

    // Tight budget: exactly enough for open + the foreground window,
    // nothing left for readahead.
    let mut tight = RemoteFetchBudget::new(
        limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_FETCH_BYTES,
        open_bytes + foreground_bytes,
    );
    tight.remote_prefetch_frames = 8;
    fx.server.reset_counters();
    let reader =
        ImageReader::open_manifest_only(&fx.manifest_path, ReadConfig::default(), tight.clone())
            .expect("open within tight budget");
    assert_eq!(fx.server.served_bytes(), open_bytes);
    let file = reader.file("/big.bin").expect("file");
    let mut got = vec![0u8; 8192];
    let n = file
        .read_at(0, &mut got)
        .expect("within-budget read must not fail because prefetch was skipped");
    assert_eq!(n, got.len());
    assert_eq!(got, &file_bytes[..8192]);
    assert_eq!(
        fx.server.served_bytes(),
        open_bytes + foreground_bytes,
        "prefetch must be skipped when it would exceed the budget (no over-budget fetch)"
    );
    assert_eq!(
        fx.server.requests(),
        open_requests + foreground_requests,
        "a budget-skipped prefetch must not reach the server"
    );
    assert!(
        fx.server.served_bytes() <= tight.max_total_bytes,
        "served {} bytes, exceeding the lifetime budget {}",
        fx.server.served_bytes(),
        tight.max_total_bytes
    );
}

/// An `https://` slab locator without the `http-tls` feature fails
/// closed with a named error before any socket is opened.
#[cfg(not(feature = "http-tls"))]
#[test]
fn manifest_only_open_rejects_https_locator_without_tls_feature() {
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

/// With `http-tls` the same `https://` locator is *attempted*: the
/// failure moves from `UnsupportedFeature` to a transport error naming
/// the host (127.0.0.1:9 is closed — no DNS, no network beyond
/// loopback).
#[cfg(feature = "http-tls")]
#[test]
fn manifest_only_open_attempts_https_locators_with_tls_feature() {
    let files = source_files();
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    let artifact = limnifs_write::write_directory_with_config(src.path(), &write_config())
        .expect("write image");
    let manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("flat");
        format!("https://127.0.0.1:9/{name}")
    });
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest_path: &Path = &dir.path().join("image.lim");
    std::fs::write(manifest_path, &manifest).expect("write manifest");

    match ImageReader::open_manifest_only(
        manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    ) {
        Err(limnifs_core::CoreError::Corrupt { reason }) => {
            assert!(
                reason.contains("https://127.0.0.1:9/"),
                "the https locator must be attempted, got: {reason}"
            );
        }
        Err(limnifs_core::CoreError::UnsupportedFeature { feature }) => {
            panic!("https must be supported under http-tls, got UnsupportedFeature: {feature}")
        }
        Err(other) => panic!("expected Corrupt from the closed port, got {other:?}"),
        Ok(_) => panic!("expected the closed port to fail the open"),
    }
}

/// Schemes no locator handles (`ftp:`) fail closed regardless of TLS.
#[test]
fn manifest_only_open_rejects_unsupported_locator_schemes() {
    let files = source_files();
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    let artifact = limnifs_write::write_directory_with_config(src.path(), &write_config())
        .expect("write image");
    let manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("flat");
        format!("ftp://example.invalid/{name}")
    });
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest_path: &Path = &dir.path().join("image.lim");
    std::fs::write(manifest_path, &manifest).expect("write manifest");

    match ImageReader::open_manifest_only(
        manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    ) {
        Err(limnifs_core::CoreError::Corrupt { reason }) => {
            assert!(
                reason.contains("no supported remote locator"),
                "got: {reason}"
            );
            assert!(
                reason.contains("ipfs://"),
                "names the supported schemes: {reason}"
            );
        }
        Err(other) => panic!("expected Corrupt, got {other:?}"),
        Ok(_) => panic!("an ftp locator must fail closed"),
    }
}

#[cfg(feature = "http-tls")]
#[test]
fn manifest_only_image_reads_byte_exact_over_https() {
    let (root, fx) = build_fixture_tls();
    assert_eq!(fx.server.scheme(), "https", "fixture must serve over TLS");
    assert!(
        fx.has_seekable_drop,
        "fixture must include a seekable (LMSK) drop so the frame path is exercised"
    );
    assert!(
        fx.slab_total_bytes > limnifs_core::paged_slab::PAGED_PAGE_SIZE,
        "fixture slab must span more than one page (got {} bytes)",
        fx.slab_total_bytes
    );

    // The private test root replaces the public webpki bundle through
    // the caller-supplied locator seam.
    let locator = HttpLocator::with_root_store(vec![root]).expect("private root store");
    let reader = ImageReader::open_manifest_only_with_locator(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        Arc::new(locator),
    )
    .expect("open over https");
    assert!(
        fx.server.requests() > 0,
        "opening must fetch the slab record tables over HTTPS"
    );

    for file in &fx.files {
        let path = format!("/{}", file.name);
        let mut got = Vec::new();
        reader
            .file(&path)
            .expect("file resolves")
            .read_to_end(&mut got)
            .expect("read_to_end over https");
        assert_eq!(&got, &file.bytes, "{path} byte-exact over https");
        // Windowed reads — including a page-boundary probe on files
        // large enough — hit the https range path.
        let f = reader.file(&path).expect("file resolves");
        let probes: [(u64, usize); 3] = [
            (0, 8192),
            (file.bytes.len() as u64 / 2, 8192),
            (262_144 - 7, 8192),
        ];
        for (offset, len) in probes {
            if offset > file.bytes.len() as u64 {
                continue;
            }
            let got = read_window(&f, offset, len);
            let start = usize::try_from(offset).expect("probe offset fits usize");
            let end = (start + len).min(file.bytes.len());
            assert_eq!(
                &got,
                &file.bytes[start..end],
                "{path} window offset={offset}"
            );
        }
    }

    assert!(
        fx.server.served_bytes() > 0,
        "payload bytes must have come from the TLS server"
    );
    assert!(
        reader.cache_stats().hits + reader.cache_stats().misses > 0,
        "the decoded-drop cache path must be active"
    );
}

#[cfg(feature = "http-tls")]
#[test]
fn manifest_only_https_self_signed_fails_closed_without_private_root() {
    // Default locator = public webpki roots only: the self-signed
    // server is rejected (UnknownIssuer) before any slab byte is
    // decoded, and the open fails.
    let (_root, fx) = build_fixture_tls();
    match ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    ) {
        Err(limnifs_core::CoreError::Corrupt { reason }) => {
            assert!(
                reason.contains("UnknownIssuer"),
                "expected an UnknownIssuer rejection, got: {reason}"
            );
        }
        Err(other) => panic!("expected Corrupt from the TLS rejection, got {other:?}"),
        Ok(_) => panic!("a self-signed server must not be trusted by the public roots"),
    }
}

// -------------------- s3: / ipfs: locator wiring --------------------

/// Full byte-exactness check over every fixture file: sequential
/// `read_to_end` plus one mid-file window.
fn assert_files_byte_exact(reader: &ImageReader, files: &[SourceFile]) {
    for file in files {
        let path = format!("/{}", file.name);
        let mut f = reader.file(&path).expect("file resolves");
        let mut via_read = Vec::new();
        f.read_to_end(&mut via_read).expect("read_to_end");
        assert_eq!(via_read, file.bytes, "{path} read_to_end");

        let mid = file.bytes.len() / 2;
        let f = reader.file(&path).expect("file resolves");
        let mut buf = vec![0u8; 4096];
        let n = f.read_at(mid as u64, &mut buf).expect("read_at");
        assert_eq!(&buf[..n], &file.bytes[mid..mid + n], "{path} mid window");
    }
}

#[test]
fn manifest_only_image_reads_byte_exact_over_s3_locators() {
    // Locators are `s3://bucket/<name>`; the S3Locator translates them
    // to `{endpoint}/bucket/<name>` against the local fixture server.
    let fx = build_fixture_with("bucket/", |_server, name| format!("s3://bucket/{name}"));
    let mut endpoints = RemoteLocatorEndpoints::default();
    endpoints.s3_endpoint = Some(format!("http://{}", fx.server.addr));
    let reader = ImageReader::open_manifest_only_with_endpoints(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &endpoints,
    )
    .expect("open through s3: locator");
    assert!(
        fx.server.requests() > 0,
        "opening must fetch the slab record tables through the S3 locator"
    );
    assert_files_byte_exact(&reader, &fx.files);
    assert!(fx.server.served_bytes() > 0);
}

#[test]
fn manifest_only_s3_routes_to_a_caller_supplied_s3_locator() {
    // Locators are `s3://bucket/<name>`; the default endpoints point at
    // the public AWS host, so success proves a caller-supplied locator
    // that claims `s3` (#644 — e.g. a signing S3Locator) is routed the
    // scheme ahead of the endpoints-built one.
    let fx = build_fixture_with("bucket/", |_server, name| format!("s3://bucket/{name}"));
    let supplied: Arc<dyn limnifs_core::fetch::Locator> = Arc::new(
        limnifs_core::s3_locator::S3Locator::with_endpoint(format!("http://{}", fx.server.addr)),
    );
    let reader = ImageReader::open_manifest_only_with_locator(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        supplied,
    )
    .expect("open through the caller-supplied s3 locator");
    assert!(
        fx.server.requests() > 0,
        "opening must fetch the slab record tables through the supplied S3 locator"
    );
    assert_files_byte_exact(&reader, &fx.files);
}

#[test]
fn s3_locator_path_enforces_the_fetch_budget_before_network() {
    let fx = build_fixture_with("bucket/", |_server, name| format!("s3://bucket/{name}"));
    let mut endpoints = RemoteLocatorEndpoints::default();
    endpoints.s3_endpoint = Some(format!("http://{}", fx.server.addr));
    let budget = RemoteFetchBudget::new(
        usize::try_from(limnifs_core::paged_slab::PAGED_PAGE_SIZE).expect("page fits usize"),
        limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_TOTAL_BYTES,
    );
    let reader = ImageReader::open_manifest_only_with_endpoints(
        &fx.manifest_path,
        ReadConfig::default(),
        budget,
        &endpoints,
    )
    .expect("open");
    let requests_after_open = fx.server.requests();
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
        "an over-budget fetch must never reach the S3 endpoint"
    );
}

#[test]
fn manifest_only_image_reads_byte_exact_over_ipfs_locators() {
    // Locators are `ipfs://<cid>/<name>`; the IpfsLocator fetches
    // `{gateway}/ipfs/<cid>/<name>` from the local fixture server.
    let fx = build_fixture_with("ipfs/bafyfakecid/", |_server, name| {
        format!("ipfs://bafyfakecid/{name}")
    });
    let mut endpoints = RemoteLocatorEndpoints::default();
    endpoints.ipfs_gateway = Some(format!("http://{}", fx.server.addr));
    let reader = ImageReader::open_manifest_only_with_endpoints(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &endpoints,
    )
    .expect("open through ipfs: locator");
    assert!(
        fx.server.requests() > 0,
        "opening must fetch the slab record tables through the IPFS gateway"
    );
    assert_files_byte_exact(&reader, &fx.files);
    assert!(fx.server.served_bytes() > 0);
}

#[test]
fn ipfs_locator_path_enforces_the_fetch_budget_before_network() {
    let fx = build_fixture_with("ipfs/bafyfakecid/", |_server, name| {
        format!("ipfs://bafyfakecid/{name}")
    });
    let mut endpoints = RemoteLocatorEndpoints::default();
    endpoints.ipfs_gateway = Some(format!("http://{}", fx.server.addr));
    let budget = RemoteFetchBudget::new(
        usize::try_from(limnifs_core::paged_slab::PAGED_PAGE_SIZE).expect("page fits usize"),
        limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_TOTAL_BYTES,
    );
    let reader = ImageReader::open_manifest_only_with_endpoints(
        &fx.manifest_path,
        ReadConfig::default(),
        budget,
        &endpoints,
    )
    .expect("open");
    let requests_after_open = fx.server.requests();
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
        "an over-budget fetch must never reach the IPFS gateway"
    );
}

#[test]
fn manifest_only_image_reads_byte_exact_over_hf_locators() {
    // Locators are `hf://datasets/org/repo/<name>@v1`; the HfLocator
    // fetches `{endpoint}/datasets/org/repo/resolve/v1/<name>` from the
    // local fixture server.
    let fx = build_fixture_with("datasets/org/repo/resolve/v1/", |_server, name| {
        format!("hf://datasets/org/repo/{name}@v1")
    });
    let mut endpoints = RemoteLocatorEndpoints::default();
    endpoints.hf_endpoint = Some(format!("http://{}", fx.server.addr));
    let reader = ImageReader::open_manifest_only_with_endpoints(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &endpoints,
    )
    .expect("open through hf: locator");
    assert!(
        fx.server.requests() > 0,
        "opening must fetch the slab record tables through the HF endpoint"
    );
    assert_files_byte_exact(&reader, &fx.files);
    assert!(fx.server.served_bytes() > 0);
}

#[test]
fn manifest_only_hf_routes_to_a_caller_supplied_hf_locator() {
    // The endpoints default to the public Hub; success proves a
    // caller-supplied locator claiming `hf` is routed the scheme ahead
    // of the endpoints-built one.
    let fx = build_fixture_with("datasets/org/repo/resolve/main/", |_server, name| {
        format!("hf://datasets/org/repo/{name}")
    });
    let supplied: Arc<dyn limnifs_core::fetch::Locator> = Arc::new(
        limnifs_core::hf_locator::HfLocator::with_endpoint(format!("http://{}", fx.server.addr)),
    );
    let reader = ImageReader::open_manifest_only_with_locator(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &RemoteLocatorEndpoints::default(),
        supplied,
    )
    .expect("open through the caller-supplied hf locator");
    assert!(fx.server.requests() > 0);
    assert_files_byte_exact(&reader, &fx.files);
}

#[test]
fn hf_locator_path_enforces_the_fetch_budget_before_network() {
    let fx = build_fixture_with("datasets/org/repo/resolve/main/", |_server, name| {
        format!("hf://datasets/org/repo/{name}")
    });
    let mut endpoints = RemoteLocatorEndpoints::default();
    endpoints.hf_endpoint = Some(format!("http://{}", fx.server.addr));
    let budget = RemoteFetchBudget::new(
        usize::try_from(limnifs_core::paged_slab::PAGED_PAGE_SIZE).expect("page fits usize"),
        limnifs_core::paged_slab::DEFAULT_REMOTE_MAX_TOTAL_BYTES,
    );
    let reader = ImageReader::open_manifest_only_with_endpoints(
        &fx.manifest_path,
        ReadConfig::default(),
        budget,
        &endpoints,
    )
    .expect("open");
    let requests_after_open = fx.server.requests();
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
        "an over-budget fetch must never reach the HF endpoint"
    );
}

#[test]
fn hf_locator_cold_read_stays_below_full_image() {
    // Cold-read scorecard probe (#689): a tiny one-file image whose
    // 3 MiB text payload is chunked into seekable zstd drops, opened
    // manifest-only through the HF locator. Reading the first 8 KiB
    // must fetch only the record-table page, the LMSK footer page and
    // the covering frame — far below the full slab. Counts are
    // deterministic (no timing assertions).
    let files = vec![SourceFile {
        name: "big.txt",
        bytes: patterned_text(3 * 1024 * 1024),
    }];
    let fx = build_fixture_from(
        files,
        &prefetch_write_config(),
        "datasets/org/repo/resolve/main/",
        |_server, name| format!("hf://datasets/org/repo/{name}@main"),
        SlabServer::start,
    );
    assert!(fx.has_seekable_drop, "fixture must contain a seekable drop");
    let mut endpoints = RemoteLocatorEndpoints::default();
    endpoints.hf_endpoint = Some(format!("http://{}", fx.server.addr));
    fx.server.reset_counters();
    let reader = ImageReader::open_manifest_only_with_endpoints(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
        &endpoints,
    )
    .expect("open");
    let file = reader.file("/big.txt").expect("big.txt");
    let mut buf = vec![0u8; 8192];
    let n = file.read_at(0, &mut buf).expect("cold read");
    let expected = &fx.files[0].bytes;
    assert_eq!(&buf[..n], &expected[..8192]);
    let requests = fx.server.requests();
    let served = fx.server.served_bytes();
    eprintln!(
        "HF_COLD_READ tiny-fixture requests={requests} served_bytes={served} slab_total_bytes={} manifest_bytes={}",
        fx.slab_total_bytes,
        fx.manifest_bytes.len()
    );
    assert!(requests > 0);
    assert!(
        requests <= 4,
        "cold read issued {requests} requests; expected a bounded handful of pages"
    );
    assert!(
        served < fx.slab_total_bytes,
        "cold read fetched {served} bytes, expected less than the {} slab bytes",
        fx.slab_total_bytes
    );
}

// -------------------- writer-emitted remote locators --------------------

#[test]
fn writer_emitted_remote_locators_read_manifest_only() {
    let files = source_files();
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    // Bind first so the writer can embed the real local server URL.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let prefix = format!("http://{addr}/slabs");
    let artifact = limnifs_write::write_directory_with_config(src.path(), &write_config())
        .expect("write image");
    assert!(!artifact.slabs.is_empty(), "fixture must produce slabs");
    let artifact = artifact.with_slab_uri_prefix(&prefix).expect("prefix");

    // The manifest alone still verifies (the slab-index rewrite
    // recomputed the root).
    let report = limnifs_core::verify::manifest_root(&artifact.bytes).expect("manifest walk");
    assert_eq!(report.root, artifact.merkle_root);

    let mut served_files: HashMap<String, Vec<u8>> = HashMap::new();
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat");
        served_files.insert(format!("slabs/{name}"), slab.bytes.clone());
    }
    let server = SlabServer::start_on(listener, served_files);

    let dir = tempfile::tempdir().expect("manifest-only dir");
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &artifact.bytes).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("flat metadata");
        std::fs::write(dir.path().join(name), &sidecar.bytes).expect("metadata sidecar");
    }
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat");
        assert!(
            !dir.path().join(name).exists(),
            "manifest-only dir must hold no slab sidecars"
        );
    }

    let reader = ImageReader::open_manifest_only(
        &manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open writer-emitted manifest-only image");
    assert_files_byte_exact(&reader, &files);
    assert!(
        server.served_bytes() > 0,
        "slab payloads must come from the HTTP server"
    );
}

#[test]
fn exported_manifest_reads_byte_exact_manifest_only() {
    // `limni export-manifest` in library form: take a LOCAL image on
    // disk (manifest + slab sidecars + external metadata sidecar),
    // rewrite its manifest through `rewrite_with_slab_uri_prefix` — the
    // exact call the CLI makes — and read the exported manifest with
    // `open_manifest_only` while the ORIGINAL sidecars are served over
    // the local HTTP fixture.
    let files = source_files();
    let src = tempfile::tempdir().expect("src tempdir");
    for file in &files {
        std::fs::write(src.path().join(file.name), &file.bytes).expect("write source");
    }
    // Force the metadata blob external so the exported manifest's
    // metadata-sidecar reference is exercised too (the reader still
    // resolves it locally next to the manifest). The threshold is
    // compared against the COMPRESSED metadata blob, so use 1 byte.
    let mut cfg = write_config();
    cfg.defaults.metadata_externalize_threshold = 1;
    let artifact =
        limnifs_write::write_directory_with_config(src.path(), &cfg).expect("write image");
    assert!(!artifact.slabs.is_empty(), "fixture must produce slabs");
    let sidecar = artifact
        .metadata_sidecar
        .as_ref()
        .expect("metadata externalized at 1 byte");

    // The local source image on disk: manifest + slab sidecars +
    // metadata sidecar together.
    let local_dir = tempfile::tempdir().expect("local image dir");
    let local_manifest_path = local_dir.path().join("image.lim");
    std::fs::write(&local_manifest_path, &artifact.bytes).expect("write local manifest");
    let mut served_files: HashMap<String, Vec<u8>> = HashMap::new();
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator)
            .expect("flat slab locator")
            .to_owned();
        std::fs::write(local_dir.path().join(&name), &slab.bytes).expect("write local slab");
        served_files.insert(format!("slabs/{name}"), slab.bytes.clone());
    }
    let meta_name = local_sidecar_name(&sidecar.locator)
        .expect("flat metadata locator")
        .to_owned();
    std::fs::write(local_dir.path().join(&meta_name), &sidecar.bytes)
        .expect("write local metadata");

    // Bind first so the exported locators embed the real server URL.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let prefix = format!("http://{addr}/slabs");

    let (exported, exported_root) =
        limnifs_write::rewrite_with_slab_uri_prefix(&artifact.bytes, &prefix).expect("export");
    assert_ne!(
        exported_root, artifact.merkle_root,
        "the slab index is hashed into the root, so the export changes it"
    );
    let report = limnifs_core::verify::manifest_root(&exported).expect("manifest walk");
    assert_eq!(report.extra_bytes_remaining, 0);
    assert_eq!(report.root, exported_root);

    let server = SlabServer::start_on(listener, served_files);

    // The exported manifest sits in its own directory with the metadata
    // sidecar (copied by `limni export-manifest`) and NO slab sidecars.
    let remote_dir = tempfile::tempdir().expect("exported manifest dir");
    let manifest_path = remote_dir.path().join("image.lim");
    std::fs::write(&manifest_path, &exported).expect("write exported manifest");
    std::fs::write(remote_dir.path().join(&meta_name), &sidecar.bytes).expect("metadata sidecar");
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat");
        assert!(
            !remote_dir.path().join(name).exists(),
            "exported manifest dir must hold no slab sidecars"
        );
    }

    let reader = ImageReader::open_manifest_only(
        &manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open exported manifest-only image");
    assert_files_byte_exact(&reader, &files);
    assert!(
        server.served_bytes() > 0,
        "slab payloads must come from the HTTP server"
    );

    // The source image is untouched and still reads locally from its
    // own sidecars, byte-exact.
    assert_eq!(
        std::fs::read(&local_manifest_path).expect("read local manifest"),
        artifact.bytes
    );
    let local =
        ImageReader::open(&local_manifest_path, ReadConfig::default()).expect("open local image");
    assert_files_byte_exact(&local, &files);
}

// -------------------- per-frame remote fetch --------------------

/// Random text over a 64-character alphabet: ~6 bits/byte, so zstd
/// encodes a 2 MiB file to roughly 75% — a seekable drop whose
/// compressed container spans many 256 KiB pages (unlike highly
/// repetitive text, which packs into one page).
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

#[test]
fn seekable_remote_window_fetches_only_covering_frame() {
    let content = alphabet_text(2 * 1024 * 1024, 0x5151_CAFE_D00D_F00D);
    let src = tempfile::tempdir().expect("src tempdir");
    std::fs::write(src.path().join("big.bin"), &content).expect("write big");

    // Single FastCDC chunk (min == file length), so the whole 2 MiB
    // file is one seekable drop: 8 frames at the 256 KiB default.
    // zstd alone keeps the test fast and still ~75% of plaintext.
    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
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
        window_len > 3 * limnifs_core::paged_slab::PAGED_PAGE_SIZE,
        "compressed seekable window must span several pages (got {window_len})"
    );

    let name = local_sidecar_name(&slab.locator).expect("flat").to_owned();
    let mut files = HashMap::new();
    files.insert(name.clone(), slab.bytes.clone());
    let server = SlabServer::start(files);
    let remote_manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("flat");
        server.url(name)
    });
    let dir = tempfile::tempdir().expect("manifest-only dir");
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &remote_manifest).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("flat metadata");
        std::fs::write(dir.path().join(name), &sidecar.bytes).expect("metadata sidecar");
    }

    let reader = ImageReader::open_manifest_only(
        &manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open");
    let file = reader.file("/big.bin").expect("file");

    // Cold window in frame 4 (uncompressed [1 MiB, 1.25 MiB)): only
    // the footer (tail + entry table) and this frame's page(s) may be
    // fetched — never the whole compressed window.
    let off = 1_048_576u64; // 4 * 256 KiB
    let requests_before = server.requests();
    let bytes_before = server.served_bytes();
    let got = read_window(&file, off, 8192);
    let start = usize::try_from(off).expect("offset fits usize");
    assert_eq!(got, &content[start..start + 8192]);
    let requests_delta = server.requests() - requests_before;
    let bytes_delta = server.served_bytes() - bytes_before;

    assert!(
        bytes_delta < window_len,
        "per-frame fetch must serve less than the full window: {bytes_delta} vs {window_len}"
    );
    assert!(
        bytes_delta <= 3 * limnifs_core::paged_slab::PAGED_PAGE_SIZE,
        "footer page + covering frame should fit a few pages, served {bytes_delta} bytes"
    );
    assert!(
        requests_delta <= 3,
        "footer + covering frame should be at most 3 requests, got {requests_delta}"
    );

    // A repeat window is served from the frame cache: zero fetches.
    let requests_before = server.requests();
    let bytes_before = server.served_bytes();
    assert_eq!(read_window(&file, off, 8192), got);
    assert_eq!(server.requests(), requests_before);
    assert_eq!(server.served_bytes(), bytes_before);

    // Another frame decodes byte-exact too.
    assert_eq!(
        read_window(&file, 200_000, 4096),
        &content[200_000..204_096]
    );
}

// -------------------- lazy-pull TOC (#561) --------------------

#[test]
fn lazy_pull_toc_reads_a_file_from_its_ranges_only() {
    let fx = build_fixture();
    let blob =
        limnifs_core::parse_metadata_blob(&mut ManifestCursor::new(&fx.blob)).expect("blob parse");
    let slab_refs: Vec<&[u8]> = fx.slabs.iter().map(Vec::as_slice).collect();
    let toc = limnifs_core::toc::build_toc(&fx.manifest_bytes, &blob, fx.root_inode, &slab_refs)
        .expect("build toc");
    let locator = HttpLocator::new();
    let prefix = format!("{}://{}", fx.server.scheme(), fx.server.addr);

    // The TOC path: one HTTP range request per covering drop of the file.
    let big = &fx
        .files
        .iter()
        .find(|f| f.name == "big.txt")
        .expect("big.txt")
        .bytes;
    let bytes_before = fx.server.served_bytes();
    let requests_before = fx.server.requests();
    let got = limnifs_core::toc::read_file_via_locator(&toc, "/big.txt", &locator, &prefix)
        .expect("read via toc");
    assert_eq!(&got, big, "toc read byte-exact over HTTP");
    let toc_bytes = fx.server.served_bytes() - bytes_before;
    let toc_requests = fx.server.requests() - requests_before;
    let file = toc.file("/big.txt").expect("file indexed");
    let drops: std::collections::HashSet<u32> = file.slices.iter().map(|s| s.drop).collect();
    assert_eq!(
        toc_requests,
        drops.len() as u64,
        "one request per covering drop"
    );

    // The fallback path (no TOC): the manifest-only reader fetches the
    // slab record-table pages and paged drop windows.
    let bytes_before = fx.server.served_bytes();
    let reader = ImageReader::open_manifest_only(
        &fx.manifest_path,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("open manifest-only");
    let mut f = reader.file("/big.txt").expect("file");
    let mut out = Vec::new();
    f.read_to_end(&mut out).expect("read");
    let fallback_bytes = fx.server.served_bytes() - bytes_before;
    assert_eq!(out, *big);

    // The TOC route fetches only the covering drop windows: no more
    // than the manifest-only path (record-table page + page-rounded
    // windows), and the TOC itself is smaller than the image.
    assert!(
        toc_bytes > 0 && toc_requests > 0,
        "toc route must fetch the covering ranges over HTTP"
    );
    assert!(
        toc_bytes <= fallback_bytes,
        "toc route fetched {toc_bytes} B, manifest-only {fallback_bytes} B"
    );
    // The helper: TOC first, and with no TOC the manifest-only reader
    // path still reconstructs the file.
    let via_toc = limnifs_core::toc::read_file_via_locator_or_image(
        Some(&toc),
        &fx.manifest_path,
        "/big.txt",
        &locator,
        &prefix,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("toc path");
    assert_eq!(via_toc, *big);
    let via_image = limnifs_core::toc::read_file_via_locator_or_image(
        None,
        &fx.manifest_path,
        "/big.txt",
        &locator,
        &prefix,
        ReadConfig::default(),
        RemoteFetchBudget::default(),
    )
    .expect("fallback path");
    assert_eq!(via_image, *big);

    let toc_json = toc.to_json().expect("toc json");
    let image_bytes: u64 = fx.slabs.iter().map(|s| s.len() as u64).sum();
    assert!(
        toc_json.len() as u64 <= image_bytes,
        "toc {} B vs slabs {image_bytes} B",
        toc_json.len()
    );
    println!(
        "toc bytes={} json={} requests={} | manifest-only bytes={}",
        toc_bytes,
        toc_json.len(),
        toc_requests,
        fallback_bytes
    );
}

#[test]
#[ignore = "manual corpus bench: set LIMNIFS_TOC_BENCH_DIR to an image dir (image.lim + slabs)"] // TODO.impl/561-toc-corpus-bench.md
fn toc_corpus_bench() {
    let dir = PathBuf::from(std::env::var("LIMNIFS_TOC_BENCH_DIR").expect("LIMNIFS_TOC_BENCH_DIR"));
    let files_arg = std::env::var("LIMNIFS_TOC_BENCH_FILES").unwrap_or_default();
    let manifest_path = dir.join("image.lim");
    let manifest_bytes = std::fs::read(&manifest_path).expect("manifest");
    let mut cursor = ManifestCursor::new(&manifest_bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let mut meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let blob_bytes = match meta_ref.inline_metadata.take() {
        Some(inline) => inline,
        None => limnifs_core::read_external_metadata(&meta_ref, &manifest_path)
            .expect("external metadata"),
    };
    let blob = limnifs_core::parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes))
        .expect("blob parse");
    let root_inode = blob.root_inode_number().expect("root inode");
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    let slab_names: Vec<String> = slab_index
        .entries
        .iter()
        .map(|e| {
            local_sidecar_name(&e.locators[0].uri)
                .expect("file locator")
                .to_owned()
        })
        .collect();
    let slabs: Vec<Vec<u8>> = slab_names
        .iter()
        .map(|n| std::fs::read(dir.join(n)).expect("slab"))
        .collect();
    let slab_refs: Vec<&[u8]> = slabs.iter().map(Vec::as_slice).collect();
    let toc = limnifs_core::toc::build_toc(&manifest_bytes, &blob, root_inode, &slab_refs)
        .expect("build toc");
    let server_files: HashMap<String, Vec<u8>> = slab_names
        .iter()
        .cloned()
        .zip(slabs.iter().cloned())
        .collect();
    let server = SlabServer::start(server_files);
    let remote_manifest = rewrite_slab_locators(&manifest_bytes, |uri| {
        let name = local_sidecar_name(uri).expect("file locator");
        server.url(name)
    });
    let locator = HttpLocator::new();
    let prefix = format!("{}://{}", server.scheme(), server.addr);
    let slab_bytes: u64 = slabs.iter().map(|s| s.len() as u64).sum();
    let toc_json = toc.to_json().expect("toc json");
    println!(
        "image bytes={} manifest={} slabs={} toc_json={} files={} drops={}",
        manifest_bytes.len() as u64 + slab_bytes,
        manifest_bytes.len(),
        slab_bytes,
        toc_json.len(),
        toc.files.len(),
        toc.drops.len()
    );
    let mut paths: Vec<String> = files_arg
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if paths.is_empty() {
        if let Some(f) = toc
            .files
            .iter()
            .filter(|f| !f.inline)
            .max_by_key(|f| f.size)
        {
            paths.push(f.path.clone());
        }
    }
    for path in paths {
        let file = toc.file(&path).expect("file in toc");
        let bytes_before = server.served_bytes();
        let requests_before = server.requests();
        let got_toc =
            limnifs_core::toc::read_file_via_locator(&toc, &path, &locator, &prefix).expect("toc");
        let toc_bytes = server.served_bytes() - bytes_before;
        let toc_requests = server.requests() - requests_before;
        let bytes_before = server.served_bytes();
        let reader = ImageReader::from_parts_manifest_only_with_locator(
            &remote_manifest,
            &dir,
            ReadConfig::default(),
            RemoteFetchBudget::default(),
            &RemoteLocatorEndpoints::default(),
            Arc::new(HttpLocator::new()),
        )
        .expect("manifest-only open");
        let mut f = reader.file(&path).expect("file");
        let mut got_mo = Vec::new();
        f.read_to_end(&mut got_mo).expect("read");
        let mo_bytes = server.served_bytes() - bytes_before;
        assert_eq!(got_toc, got_mo, "{path}");
        println!(
            "file {path} size={} slices={} toc_bytes={toc_bytes} toc_requests={toc_requests} manifest_only_bytes={mo_bytes}",
            file.size,
            file.slices.len()
        );
    }
}
