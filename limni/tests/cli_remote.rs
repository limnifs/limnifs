//! CLI manifest-only (network-first) read tests (#613): `ls`, `stat`,
//! `tree`, `cat`, `cat-multi`, `extract`, and `verify --deep` against
//! an in-process HTTP/1.1 range server (`std::net::TcpListener`, no new
//! dependencies) serving the slab bytes of a manifest-only image built
//! with `limnifs-write` and rewritten exactly as in
//! `manifest_only_cli.rs`.
#![cfg(feature = "http")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use limnifs_core::locator::local_sidecar_name;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    ManifestCursor, SLAB_INDEX_SECTION_VERSION,
};

#[cfg(feature = "s3-auth")]
use sha2::{Digest, Sha256};

// -------------------- mock S3 SigV4 validation (#644) --------------------

/// Credentials the mock S3 expects on signed requests.
#[cfg(feature = "s3-auth")]
#[derive(Clone, Debug)]
struct ExpectedAuth {
    access_key: String,
    secret_key: String,
    region: String,
    session_token: Option<String>,
}

/// One request as received by the mock server.
#[cfg(feature = "s3-auth")]
#[derive(Clone, Debug)]
struct SeenRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
}

/// Per-server `SigV4` expectation and observations. `serve_connection`
/// records every request; when `expected` is set it independently
/// recomputes the AWS `SigV4` signature and answers 403 on a mismatch.
#[derive(Default)]
struct ServerAuthState {
    #[cfg(feature = "s3-auth")]
    expected: Option<ExpectedAuth>,
    #[cfg(feature = "s3-auth")]
    seen: Vec<SeenRequest>,
    #[cfg(feature = "s3-auth")]
    sig_valid: Vec<bool>,
}

// -------------------- local HTTP range server --------------------

struct SlabServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicU64>,
    served_bytes: Arc<AtomicU64>,
    #[cfg_attr(not(feature = "s3-auth"), allow(dead_code))]
    auth: Arc<Mutex<ServerAuthState>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl SlabServer {
    /// Serve `files` (request path without leading `/` -> bytes) on an
    /// already-bound listener, so a test can learn the port before the
    /// writer embeds it in slab locators.
    fn start(listener: TcpListener, files: HashMap<String, Vec<u8>>) -> Self {
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicU64::new(0));
        let served_bytes = Arc::new(AtomicU64::new(0));
        let auth = Arc::new(Mutex::new(ServerAuthState::default()));
        let files = Arc::new(Mutex::new(files));
        let thread_stop = Arc::clone(&stop);
        let thread_requests = Arc::clone(&requests);
        let thread_served = Arc::clone(&served_bytes);
        let thread_auth = Arc::clone(&auth);
        let handle = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        serve_connection(
                            stream,
                            &files,
                            &thread_requests,
                            &thread_served,
                            &thread_auth,
                        );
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
            auth,
            handle: Some(handle),
        }
    }

    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Acquire)
    }

    fn served_bytes(&self) -> u64 {
        self.served_bytes.load(Ordering::Acquire)
    }

    /// Require every incoming request to carry a valid AWS `SigV4`
    /// signature for `expected`; invalid signatures get 403.
    #[cfg(feature = "s3-auth")]
    fn expect_sigv4(&self, expected: ExpectedAuth) {
        self.auth.lock().expect("auth lock").expected = Some(expected);
    }

    /// Every request the server received, in order.
    #[cfg(feature = "s3-auth")]
    fn seen_requests(&self) -> Vec<SeenRequest> {
        self.auth.lock().expect("auth lock").seen.clone()
    }

    /// Signature-validation outcome per request received while an
    /// expectation was installed (`true` = valid, `false` = rejected).
    #[cfg(feature = "s3-auth")]
    fn sig_validations(&self) -> Vec<bool> {
        self.auth.lock().expect("auth lock").sig_valid.clone()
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

/// Read the request line and lowercased header map of one HTTP/1.1
/// request; `None` on EOF before a request line.
fn read_request_head(stream: &mut TcpStream) -> Option<(String, String, HashMap<String, String>)> {
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut request_line: Option<String> = None;
    loop {
        let line = read_line(stream)?;
        if line.trim_end().is_empty() {
            break;
        }
        if request_line.is_none() {
            request_line = Some(line);
            continue;
        }
        if let Some((name, value)) = line.trim_end().split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }
    let request_line = request_line.unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("/").to_owned();
    Some((method, target, headers))
}

/// Serve one HTTP/1.1 range request on a plain TCP stream. With an
/// installed `SigV4` expectation, an unsigned or mis-signed request is
/// rejected with 403 `SignatureDoesNotMatch` before any bytes are sent.
fn serve_connection(
    mut stream: TcpStream,
    files: &Arc<Mutex<HashMap<String, Vec<u8>>>>,
    requests: &Arc<AtomicU64>,
    served_bytes: &Arc<AtomicU64>,
    auth: &Arc<Mutex<ServerAuthState>>,
) {
    let Some((method, target, headers)) = read_request_head(&mut stream) else {
        return;
    };
    requests.fetch_add(1, Ordering::AcqRel);

    #[cfg(feature = "s3-auth")]
    {
        let mut state = auth.lock().expect("auth lock");
        let seen = SeenRequest {
            method,
            target: target.clone(),
            headers: headers.clone(),
        };
        let valid = state.expected.clone().map(|expected| {
            let valid = validate_sigv4(&seen, &expected);
            state.sig_valid.push(valid);
            valid
        });
        state.seen.push(seen);
        drop(state);
        if valid == Some(false) {
            let body = b"SignatureDoesNotMatch";
            let head = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.flush();
            return;
        }
    }
    #[cfg(not(feature = "s3-auth"))]
    let _ = (auth, method);

    let path = target
        .split('?')
        .next()
        .unwrap_or("/")
        .trim_start_matches('/')
        .to_owned();
    let range = headers.get("range").and_then(|value| {
        let rest = value.strip_prefix("bytes=")?;
        let (start, end) = rest.split_once('-')?;
        Some((start.parse::<u64>().ok()?, end.parse::<u64>().ok()?))
    });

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

/// Test-local HMAC-SHA256 over `sha2` (independent of the signer under
/// test; pinned by the RFC 4231 vectors in `limnifs-core`).
#[cfg(feature = "s3-auth")]
fn test_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        block[..32].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

#[cfg(feature = "s3-auth")]
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// Split an `Authorization: AWS4-HMAC-SHA256 ...` header into
/// `(Credential, SignedHeaders, Signature)`.
#[cfg(feature = "s3-auth")]
fn parse_authorization_header(auth: &str) -> Option<(&str, &str, &str)> {
    let rest = auth.strip_prefix("AWS4-HMAC-SHA256 ")?;
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for part in rest.split(", ") {
        if let Some(v) = part.strip_prefix("Credential=") {
            credential = Some(v);
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = Some(v);
        } else if let Some(v) = part.strip_prefix("Signature=") {
            signature = Some(v);
        }
    }
    Some((credential?, signed_headers?, signature?))
}

/// Recompute the AWS `SigV4` signature for a received request from its
/// method, target and headers, and compare it with the received
/// `Authorization` header. Any mismatch — wrong key, wrong region,
/// missing or wrong session token, unsigned `Range`, tampered header —
/// returns `false`.
#[cfg(feature = "s3-auth")]
fn validate_sigv4(req: &SeenRequest, expected: &ExpectedAuth) -> bool {
    use limnifs_core::sigv4::{EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD};

    let Some(auth) = req.headers.get("authorization") else {
        return false;
    };
    let Some((credential, signed_headers, signature)) = parse_authorization_header(auth) else {
        return false;
    };

    let scope: Vec<&str> = credential.split('/').collect();
    if scope.len() != 5 || scope[0] != expected.access_key {
        return false;
    }
    let date = scope[1];
    if scope[2] != expected.region || scope[3] != "s3" || scope[4] != "aws4_request" {
        return false;
    }

    let Some(amz_date) = req.headers.get("x-amz-date") else {
        return false;
    };
    if amz_date.len() != 16
        || amz_date.as_bytes()[8] != b'T'
        || !amz_date.ends_with('Z')
        || &amz_date[..8] != date
    {
        return false;
    }

    let Some(payload_hash) = req.headers.get("x-amz-content-sha256") else {
        return false;
    };
    let known_hash = payload_hash == EMPTY_BODY_SHA256
        || payload_hash == UNSIGNED_PAYLOAD
        || (payload_hash.len() == 64 && payload_hash.bytes().all(|b| b.is_ascii_hexdigit()));
    if !known_hash {
        return false;
    }

    match &expected.session_token {
        Some(token) => {
            if req.headers.get("x-amz-security-token").map(String::as_str) != Some(token.as_str()) {
                return false;
            }
            if !signed_headers
                .split(';')
                .any(|h| h == "x-amz-security-token")
            {
                return false;
            }
        }
        None => {
            if req.headers.contains_key("x-amz-security-token") {
                return false;
            }
        }
    }

    let signed_list: Vec<&str> = signed_headers.split(';').collect();
    if signed_list.windows(2).any(|w| w[0] >= w[1]) {
        return false;
    }
    for required in ["host", "x-amz-content-sha256", "x-amz-date"] {
        if !signed_list.contains(&required) {
            return false;
        }
    }
    if req.headers.contains_key("range") && !signed_list.contains(&"range") {
        return false;
    }

    let mut canonical_headers = String::new();
    for name in &signed_list {
        let Some(value) = req.headers.get(*name) else {
            return false;
        };
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value.trim());
        canonical_headers.push('\n');
    }

    let (target_path, query) = match req.target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (req.target.as_str(), ""),
    };
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method, target_path, query, canonical_headers, signed_headers, payload_hash
    );
    let hashed = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let scope = format!("{date}/{}/s3/aws4_request", expected.region);
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashed}");

    let k_date = test_hmac_sha256(
        format!("AWS4{}", expected.secret_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = test_hmac_sha256(&k_date, expected.region.as_bytes());
    let k_service = test_hmac_sha256(&k_region, b"s3");
    let k_signing = test_hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hex_lower(&test_hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    signature.len() == 64 && signature == expected_sig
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
/// byte-for-byte) — same helper as `manifest_only_cli.rs`.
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
            .expect("count fits u32")
            .to_le_bytes(),
    );
    for entry in &slab_index.entries {
        section.extend_from_slice(&entry.slab_id.to_bytes());
        section.extend_from_slice(
            &u32::try_from(entry.locators.len())
                .expect("count fits u32")
                .to_le_bytes(),
        );
        for locator in &entry.locators {
            let uri = map(&locator.uri);
            section.extend_from_slice(
                &u32::try_from(uri.len())
                    .expect("uri fits u32")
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

/// Scratch directory removed when the fixture drops.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limni-cli-remote-{tag}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir temp");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// How the fixture's slab locators are rewritten and where the server
/// serves each slab.
#[derive(Clone, Copy)]
#[allow(dead_code)] // `HttpsDead` is only constructed under `http-tls`
enum LocatorStyle {
    /// `http://127.0.0.1:<port>/<name>`, served at `<name>`.
    Http,
    /// `s3://bucket/slabs/<name>`, served path-style at
    /// `bucket/slabs/<name>` (driven by `--s3-endpoint`).
    S3,
    /// `ipfs://cid/slabs/<name>`, served at `ipfs/cid/slabs/<name>`
    /// (driven by `--ipfs-gateway`).
    Ipfs,
    /// `hf://datasets/org/repo/slabs/<name>@v1`, served at
    /// `datasets/org/repo/resolve/v1/slabs/<name>` (driven by
    /// `--hf-endpoint`).
    Hf,
    /// `https://127.0.0.1:9/<name>` — an unreachable TLS endpoint
    /// (port 9 is never served); proves `--ca-cert` accepts the bundle
    /// and selects the TLS-capable locator.
    HttpsDead,
}

struct Fixture {
    _src: TempDir,
    _out: TempDir,
    image: PathBuf,
    server: SlabServer,
    files: Vec<(String, Vec<u8>)>,
}

impl Fixture {
    fn file(&self, name: &str) -> &[u8] {
        &self
            .files
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("no fixture file {name}"))
            .1
    }
}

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

/// Build a manifest-only image directory (image.lim plus the metadata
/// sidecar when one is emitted; no slab sidecars) and serve its slabs
/// on a local HTTP server.
fn build_fixture(tag: &str, style: LocatorStyle, corrupt_slab: bool) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let src = TempDir::new(&format!("{tag}-src"));
    let big = xorshift_block(160 * 1024, 0x9E37_79B9_7F4A_7C15);
    let text = patterned_text(48 * 1024, 0x1234_5678_9ABC_DEF0);
    let tiny = b"hello remote world\n".to_vec();
    std::fs::write(src.path().join("big.bin"), &big).expect("write big");
    std::fs::write(src.path().join("text.txt"), &text).expect("write text");
    std::fs::create_dir_all(src.path().join("sub")).expect("mkdir sub");
    std::fs::write(src.path().join("sub/tiny.txt"), &tiny).expect("write tiny");
    let artifact = limnifs_write::write_directory(src.path()).expect("pack");
    assert!(!artifact.slabs.is_empty(), "fixture must produce a slab");

    let uri_and_path = |name: &str| -> (String, String) {
        match style {
            LocatorStyle::Http => (format!("http://{addr}/{name}"), name.to_owned()),
            LocatorStyle::S3 => (
                format!("s3://bucket/slabs/{name}"),
                format!("bucket/slabs/{name}"),
            ),
            LocatorStyle::Ipfs => (
                format!("ipfs://cid/slabs/{name}"),
                format!("ipfs/cid/slabs/{name}"),
            ),
            LocatorStyle::Hf => (
                format!("hf://datasets/org/repo/slabs/{name}@v1"),
                format!("datasets/org/repo/resolve/v1/slabs/{name}"),
            ),
            LocatorStyle::HttpsDead => (format!("https://127.0.0.1:9/{name}"), name.to_owned()),
        }
    };

    let mut server_files: HashMap<String, Vec<u8>> = HashMap::new();
    let mut uri_by_name: HashMap<String, String> = HashMap::new();
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat slab locator");
        let (uri, served_path) = uri_and_path(name);
        uri_by_name.insert(name.to_owned(), uri);
        let mut bytes = slab.bytes.clone();
        if corrupt_slab {
            // Flip a byte at the very end of the solid window: the
            // drop decodes wrong (or fails to) and must fail its
            // BLAKE3 check.
            let last = bytes.len() - 1;
            bytes[last] ^= 0xFF;
        }
        server_files.insert(served_path, bytes);
    }

    let remote_manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("writer emits flat file: locators");
        uri_by_name
            .get(name)
            .cloned()
            .unwrap_or_else(|| panic!("no rewritten URI for slab {name}"))
    });
    let out = TempDir::new(tag);
    let image = out.path().join("image.lim");
    std::fs::write(&image, &remote_manifest).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(out.path().join(name), &sidecar.bytes).expect("metadata sidecar");
    }
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat slab locator");
        assert!(
            !out.path().join(name).exists(),
            "manifest-only dir has no slabs"
        );
    }

    let server = SlabServer::start(listener, server_files);
    Fixture {
        _src: src,
        _out: out,
        image,
        server,
        files: vec![
            ("big.bin".to_owned(), big),
            ("text.txt".to_owned(), text),
            ("sub/tiny.txt".to_owned(), tiny),
        ],
    }
}

fn limni() -> String {
    std::env::var("CARGO_BIN_EXE_limni").expect("limni binary path")
}

/// AWS and Hugging Face environment variables cleared from every
/// child process so tests stay hermetic on machines with ambient
/// credentials (#644, #660, #689).
const AWS_ENV_VARS: [&str; 19] = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_ENDPOINT_URL",
    "AWS_ENDPOINT_URL_S3",
    "AWS_ENDPOINT_URL_STS",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT",
    "HF_TOKEN",
    "HF_TOKEN_PATH",
    "HF_HOME",
];

fn run_with_env(args: &[&str], env: &[(&str, &str)]) -> std::process::Output {
    let mut command = std::process::Command::new(limni());
    command.args(args);
    for name in AWS_ENV_VARS {
        command.env_remove(name);
    }
    // The AWS credential chain (#660) falls back to shared profile
    // files and IMDSv2: point profile files at a path that does not
    // exist and disable the metadata probe so no ambient host state
    // can sign requests or stall the test.
    let no_such_file = std::env::temp_dir().join("limnifs-test-no-such-aws-file");
    command.env("AWS_SHARED_CREDENTIALS_FILE", &no_such_file);
    command.env("AWS_CONFIG_FILE", &no_such_file);
    command.env("AWS_EC2_METADATA_DISABLED", "true");
    command.env(
        "HF_HOME",
        std::env::temp_dir().join("limnifs-test-no-such-hf-home"),
    );
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().expect("spawn limni")
}

fn run(args: &[&str]) -> std::process::Output {
    run_with_env(args, &[])
}

fn assert_success(out: &std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// -------------------- tests --------------------

#[test]
fn ls_stat_tree_and_diff_work_from_the_manifest_alone() {
    let fx = build_fixture("meta", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");

    let ls = run(&["ls", img]);
    assert_success(&ls, "ls");
    let listing = String::from_utf8_lossy(&ls.stdout);
    for name in ["big.bin", "text.txt", "sub"] {
        assert!(listing.contains(name), "ls should list {name}: {listing}");
    }
    assert_success(&run(&["ls", img, "--remote"]), "ls --remote");
    assert_success(&run(&["ls", img, "/sub"]), "ls /sub");
    assert_success(&run(&["ls", img, "/sub", "--remote"]), "ls /sub --remote");

    let stat = run(&["stat", img, "/big.bin", "--remote"]);
    assert_success(&stat, "stat --remote");
    assert!(
        String::from_utf8_lossy(&stat.stdout).contains("slice map"),
        "stat should report the big file's slice map: {}",
        String::from_utf8_lossy(&stat.stdout)
    );

    assert_success(&run(&["tree", img, "--remote"]), "tree --remote");

    let diff = run(&["diff", img, img, "--remote", "--json"]);
    assert_success(&diff, "diff --remote");
    let report: serde_json::Value = serde_json::from_slice(&diff.stdout).expect("diff json");
    assert_eq!(report["added"].as_array().map(Vec::len), Some(0));
    assert_eq!(report["removed"].as_array().map(Vec::len), Some(0));
    assert_eq!(report["changed"].as_array().map(Vec::len), Some(0));

    assert_eq!(
        fx.server.requests(),
        0,
        "manifest-only reads must not fetch slab bytes"
    );
}

#[test]
fn cat_and_cat_multi_read_slabs_through_remote_locators() {
    let fx = build_fixture("cat", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");

    // Without --remote, a manifest-only image has no slab sidecars.
    let local = run(&["cat", img, "/big.bin"]);
    assert!(!local.status.success(), "cat without --remote must fail");
    assert_eq!(fx.server.requests(), 0, "no --remote, no network");

    let out = run(&["cat", img, "/big.bin", "--remote"]);
    assert_success(&out, "cat --remote");
    assert_eq!(out.stdout, fx.file("big.bin"));
    assert!(fx.server.requests() >= 1, "cat --remote must fetch slabs");
    assert!(fx.server.served_bytes() > 0);

    // Inline file through the remote chain.
    let tiny = run(&["cat", img, "/sub/tiny.txt", "--remote"]);
    assert_success(&tiny, "cat inline --remote");
    assert_eq!(tiny.stdout, fx.file("sub/tiny.txt"));

    // Subrange read.
    let range = run(&[
        "cat", img, "/big.bin", "--remote", "--offset", "1000", "--length", "128",
    ]);
    assert_success(&range, "cat subrange --remote");
    assert_eq!(&range.stdout[..], &fx.file("big.bin")[1000..1128]);

    // cat-multi through the same remote chain.
    let multi = run(&["cat-multi", img, "/big.bin", "/text.txt", "--remote"]);
    assert_success(&multi, "cat-multi --remote");
    let mut expected = Vec::new();
    expected.extend_from_slice(b"==> /big.bin ==>\n");
    expected.extend_from_slice(fx.file("big.bin"));
    expected.extend_from_slice(b"\n==> /text.txt ==>\n");
    expected.extend_from_slice(fx.file("text.txt"));
    expected.extend_from_slice(b"\n");
    assert_eq!(multi.stdout, expected);
}

/// The readahead / retry tuning flags (#660) parse, plumb into
/// `RemoteFetchBudget`, and the remote read stays byte-exact.
#[test]
fn prefetch_and_retry_flags_read_byte_exact() {
    let fx = build_fixture("prefetch-flags", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");
    let out = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--prefetch-frames",
        "8",
        "--prefetch-concurrency",
        "4",
        "--retry-base-delay-ms",
        "1",
        "--retry-max-delay-ms",
        "5",
    ]);
    assert_success(&out, "cat with prefetch/retry flags");
    assert_eq!(out.stdout, fx.file("big.bin"));
    assert!(
        fx.server.requests() >= 1,
        "the tuned remote path must still fetch the slab"
    );
}

/// Without the `http2` feature, `--http2` fails with a clear feature
/// message instead of being silently ignored (the plain `http` build
/// only carries the HTTP/1.1 transport).
#[cfg(not(feature = "http2"))]
#[test]
fn http2_flag_requires_the_http2_feature() {
    let fx = build_fixture("http2-no-feature", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");
    let out = run(&["cat", img, "/big.bin", "--remote", "--http2"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("built without the `http2` feature"),
        "expected the http2 feature refusal: {stderr}"
    );
    assert_eq!(fx.server.requests(), 0, "refusal precedes network");
}

#[test]
fn extract_writes_the_tree_from_remote_slabs() {
    let fx = build_fixture("extract", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");

    let dest = TempDir::new("extract-out");
    let out_dir = dest.path().join("tree");

    // Without --remote, extraction cannot resolve the remote slabs.
    let local = run(&["extract", img, out_dir.to_str().expect("utf8")]);
    assert!(
        !local.status.success(),
        "extract without --remote must fail"
    );
    assert_eq!(fx.server.requests(), 0, "no --remote, no network");

    let out = run(&["extract", img, out_dir.to_str().expect("utf8"), "--remote"]);
    assert_success(&out, "extract --remote");
    for (name, bytes) in &fx.files {
        let got = std::fs::read(out_dir.join(name))
            .unwrap_or_else(|e| panic!("read extracted {name}: {e}"));
        assert_eq!(&got, bytes, "extracted {name} must be byte-exact");
    }
    assert!(
        fx.server.requests() >= 1,
        "extract --remote must fetch slabs"
    );
}

#[test]
fn verify_deep_remote_hashes_every_drop() {
    let fx = build_fixture("verify", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");

    // Without --remote: the clean "needs slab bytes" refusal, pointing
    // at --remote as the way to fetch them.
    let local = run(&["verify", img, "--deep"]);
    assert!(!local.status.success());
    let stderr = String::from_utf8_lossy(&local.stderr);
    assert!(
        stderr.contains("verify --deep needs the slab bytes"),
        "expected the local-sidecar requirement: {stderr}"
    );
    assert!(
        stderr.contains("--remote"),
        "the refusal should point at --remote: {stderr}"
    );
    assert_eq!(fx.server.requests(), 0, "no --remote, no network");

    let remote = run(&["verify", img, "--deep", "--remote"]);
    assert_success(&remote, "verify --deep --remote");
    let stdout = String::from_utf8_lossy(&remote.stdout);
    assert!(
        stdout.contains("all content hashes match"),
        "deep verify should report the hashed drops: {stdout}"
    );
    assert!(fx.server.requests() >= 1, "verify --deep --remote fetches");

    // --repair rewrites local slabs in place and cannot repair remote ones.
    let repair = run(&["verify", img, "--deep", "--remote", "--repair"]);
    assert!(!repair.status.success());
    let stderr = String::from_utf8_lossy(&repair.stderr);
    assert!(
        stderr.contains("cannot repair remote"),
        "repair over --remote should be refused clearly: {stderr}"
    );
}

#[test]
fn verify_deep_remote_detects_a_corrupt_remote_slab() {
    let fx = build_fixture("verify-corrupt", LocatorStyle::Http, true);
    let img = fx.image.to_str().expect("utf8 path");

    let remote = run(&["verify", img, "--deep", "--remote"]);
    assert!(
        !remote.status.success(),
        "verify --deep --remote must fail on a corrupt remote slab"
    );
    let stderr = String::from_utf8_lossy(&remote.stderr);
    assert!(
        stderr.contains("drops failed deep verification"),
        "expected a deep-verification failure: {stderr}"
    );
}

#[test]
fn tight_fetch_budgets_fail_cleanly_before_network() {
    let fx = build_fixture("budget", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");

    let total = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--max-total-bytes",
        "16",
    ]);
    assert!(!total.status.success(), "a tight lifetime budget must fail");
    let stderr = String::from_utf8_lossy(&total.stderr);
    assert!(
        stderr.contains("exceeds lifetime budget 16"),
        "the refusal should name the lifetime budget: {stderr}"
    );
    assert_eq!(fx.server.requests(), 0, "budget refusal precedes network");

    let fetch = run(&["cat", img, "/big.bin", "--remote", "--max-fetch-bytes", "8"]);
    assert!(
        !fetch.status.success(),
        "a tight per-fetch budget must fail"
    );
    let stderr = String::from_utf8_lossy(&fetch.stderr);
    assert!(
        stderr.contains("exceeds per-fetch budget 8"),
        "the refusal should name the per-fetch budget: {stderr}"
    );
    assert_eq!(fx.server.requests(), 0, "budget refusal precedes network");

    let deep = run(&[
        "verify",
        img,
        "--deep",
        "--remote",
        "--max-total-bytes",
        "16",
    ]);
    assert!(
        !deep.status.success(),
        "verify --deep --remote must honour the lifetime budget"
    );
    let stderr = String::from_utf8_lossy(&deep.stderr);
    assert!(
        stderr.contains("lifetime budget 16"),
        "deep verify should name the lifetime budget: {stderr}"
    );
    assert_eq!(fx.server.requests(), 0, "budget refusal precedes network");
}

#[test]
fn s3_and_ipfs_endpoint_flags_route_scheme_locators() {
    let fx = build_fixture("s3", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    let s3_args = format!("http://{}", fx.server.addr);
    let out = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--s3-endpoint",
        &s3_args,
    ]);
    assert_success(&out, "cat --remote --s3-endpoint");
    assert_eq!(out.stdout, fx.file("big.bin"));

    let fx = build_fixture("ipfs", LocatorStyle::Ipfs, false);
    let img = fx.image.to_str().expect("utf8 path");
    let gateway_args = format!("http://{}", fx.server.addr);
    let out = run(&[
        "cat",
        img,
        "/text.txt",
        "--remote",
        "--ipfs-gateway",
        &gateway_args,
    ]);
    assert_success(&out, "cat --remote --ipfs-gateway");
    assert_eq!(out.stdout, fx.file("text.txt"));
}

#[test]
fn hf_endpoint_flag_routes_hf_locators_and_never_prints_the_token() {
    let fx = build_fixture("hf", LocatorStyle::Hf, false);
    let img = fx.image.to_str().expect("utf8 path");
    let hf_args = format!("http://{}", fx.server.addr);
    // The mock server is unauthenticated; the point here is that the
    // locator chain routes `hf://` through `--hf-endpoint` and that a
    // token in the environment never appears in stdout/stderr.
    let secret = "hf_supersecret_cli_token_value";
    let out = run_with_env(
        &[
            "cat",
            img,
            "/big.bin",
            "--remote",
            "--hf-endpoint",
            &hf_args,
        ],
        &[("HF_TOKEN", secret)],
    );
    assert_success(&out, "cat --remote --hf-endpoint");
    assert_eq!(out.stdout, fx.file("big.bin"));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(secret));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
}

/// A self-signed test CA certificate (public certificate only; the
/// private key was discarded) for exercising `--ca-cert` PEM parsing.
const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBIzCB1qADAgECAhR4V1t4ideerwgUo+0PJWKLTa1onDAFBgMrZXAwGDEWMBQG
A1UEAwwNbGltbmktdGVzdC1jYTAeFw0yNjEyMjkxNjU0MDRaFw0zNjEyMjYxNjU0
MDRaMBgxFjAUBgNVBAMMDWxpbW5pLXRlc3QtY2EwKjAFBgMrZXADIQA0ajt09sok
g5AQ9Bt/ixhLIQm7Z5ihfNxR8xeHslLuS6MyMDAwHQYDVR0OBBYEFD9kfuKH99oq
Q/RJT3ooGoFiDGpUMA8GA1UdEwEB/wQFMAMBAf8wBQYDK2VwA0EAqcBJ4aJnyu2+
dGOK2vn8dABjl7kqMBX2bvRrAcKF8YrVQJbH8wVAMzXwmHjxA10DVi54fMghk7mS
uleQxXpCBg==
-----END CERTIFICATE-----
";

/// Without `http-tls`, `--ca-cert` fails with a clear feature message
/// (the plain `http` build cannot parse trust anchors into a TLS
/// locator).
#[cfg(not(feature = "http-tls"))]
#[test]
fn ca_cert_requires_the_http_tls_feature() {
    let fx = build_fixture("cacert", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");
    let ca_dir = TempDir::new("cacert-pem");
    let pem = ca_dir.path().join("ca.pem");
    std::fs::write(&pem, TEST_CA_PEM).expect("write ca pem");

    let out = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--ca-cert",
        pem.to_str().expect("utf8 path"),
    ]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("built without the `http-tls` feature"),
        "expected the http-tls feature refusal: {stderr}"
    );
    assert_eq!(fx.server.requests(), 0, "refusal precedes network");
}

/// With `http-tls`, `--ca-cert` accepts a valid PEM bundle, rejects
/// garbage with a clear error, and arms the TLS path for `https://`
/// locators.
#[cfg(feature = "http-tls")]
#[test]
fn ca_cert_parses_a_pem_bundle_and_arms_tls() {
    let fx = build_fixture("cacert-ok", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");
    let ca_dir = TempDir::new("cacert-valid");
    let pem = ca_dir.path().join("ca.pem");
    std::fs::write(&pem, TEST_CA_PEM).expect("write ca pem");

    let out = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--ca-cert",
        pem.to_str().expect("utf8 path"),
    ]);
    assert_success(&out, "cat --remote --ca-cert");
    assert_eq!(out.stdout, fx.file("big.bin"));

    // A non-PEM file is rejected by name.
    std::fs::write(&pem, b"not a certificate").expect("write bad pem");
    let bad = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--ca-cert",
        pem.to_str().expect("utf8 path"),
    ]);
    assert!(!bad.status.success());
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("no CERTIFICATE block"),
        "garbage --ca-cert should be rejected clearly: {stderr}"
    );

    // A valid bundle arms the TLS-capable locator: an `https://`
    // locator reaches the transport and fails on the connection
    // (port 9 is never served), not on PEM parsing or "needs
    // http-tls".
    let https = build_fixture("cacert-https", LocatorStyle::HttpsDead, false);
    let https_img = https.image.to_str().expect("utf8 path");
    std::fs::write(&pem, TEST_CA_PEM).expect("write ca pem");
    let dead = run(&[
        "cat",
        https_img,
        "/big.bin",
        "--remote",
        "--ca-cert",
        pem.to_str().expect("utf8 path"),
    ]);
    assert!(!dead.status.success());
    let stderr = String::from_utf8_lossy(&dead.stderr);
    assert!(
        stderr.contains("https://127.0.0.1:9/"),
        "the https locator should reach the transport: {stderr}"
    );
    assert!(
        !stderr.contains("no CERTIFICATE block") && !stderr.contains("http-tls feature"),
        "PEM parsing / TLS feature gating should have succeeded: {stderr}"
    );
}

/// A manifest-only image whose drops use a v2 dictionary section:
/// reading remotely fetches the dictionary drop through the same
/// budgeted slab path and decodes byte-exact.
#[test]
fn remote_reads_resolve_a_dictionary_section() {
    fn log_text(i: usize) -> Vec<u8> {
        use std::fmt::Write as _;
        const SERVICES: [&str; 4] = ["api", "auth", "billing", "search"];
        let mut out = String::with_capacity(24 * 1024);
        let mut line = 0usize;
        while out.len() < 24 * 1024 {
            let _ = writeln!(
                out,
                "2026-12-{:02}T09:{:02}:{:02}.{:06} service={} req_id=req-{}-{} status={} bytes={} region=us-east-1",
                line % 28 + 1,
                line % 60,
                (line * 7) % 60,
                (line * 991) % 1_000_000,
                SERVICES[i % SERVICES.len()],
                i,
                line,
                200 + (line % 3) * 100,
                (line * 997) % 50_000,
            );
            line += 1;
        }
        out.into_bytes()
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let src = TempDir::new("dict-src");
    let mut expected: Vec<(String, Vec<u8>)> = Vec::new();
    for i in 0..60 {
        let content = log_text(i);
        let name = format!("log-{i:03}.txt");
        std::fs::write(src.path().join(&name), &content).expect("write log");
        expected.push((name, content));
    }
    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
    cfg.defaults.text_codec = "zstd".into();
    cfg.defaults.binary_codec = "zstd".into();
    cfg.tournament.codecs = vec!["zstd".to_owned()];
    cfg.dictionaries.enabled = true;
    cfg.dictionaries.min_class_size = 20;
    cfg.dictionaries.max_dict_size = 1024;
    let artifact =
        limnifs_write::write_directory_with_config(src.path(), &cfg).expect("pack dict image");
    assert!(
        limnifs_core::verify::dictionary_section_from_manifest(&artifact.bytes)
            .expect("dictionary section parses")
            .is_some(),
        "fixture must emit a dictionary section"
    );

    let mut server_files: HashMap<String, Vec<u8>> = HashMap::new();
    let mut uri_by_name: HashMap<String, String> = HashMap::new();
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat slab locator");
        uri_by_name.insert(name.to_owned(), format!("http://{addr}/{name}"));
        server_files.insert(name.to_owned(), slab.bytes.clone());
    }
    let remote_manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("file locator");
        uri_by_name
            .get(name)
            .cloned()
            .unwrap_or_else(|| panic!("no rewritten URI for slab {name}"))
    });
    let out = TempDir::new("dict-out");
    let image = out.path().join("image.lim");
    std::fs::write(&image, &remote_manifest).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("metadata locator");
        std::fs::write(out.path().join(name), &sidecar.bytes).expect("metadata sidecar");
    }
    let _server = SlabServer::start(listener, server_files);

    let img = image.to_str().expect("utf8 path");
    for (name, bytes) in expected.iter().take(5) {
        let out = run(&["cat", img, &format!("/{name}"), "--remote"]);
        assert_success(&out, &format!("cat {name} --remote"));
        assert_eq!(&out.stdout, bytes, "{name} must be byte-exact");
    }
    let verify = run(&["verify", img, "--deep", "--remote"]);
    assert_success(&verify, "verify --deep --remote on a dictionary image");
}

#[test]
fn cache_dir_serves_repeated_remote_cat_with_zero_requests() {
    let fx = build_fixture("cache", LocatorStyle::Http, false);
    let img = fx.image.to_str().expect("utf8 path");
    let cache = TempDir::new("cache-dir");
    let cache_path = cache.path().to_str().expect("utf8 cache path");

    // Cold invocation: fetches slabs and populates the cache directory.
    let cold = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--cache-dir",
        cache_path,
    ]);
    assert_success(&cold, "cat --remote --cache-dir (cold)");
    assert_eq!(cold.stdout, fx.file("big.bin"));
    assert!(fx.server.requests() > 0, "cold read must fetch slabs");
    let entries: Vec<_> = std::fs::read_dir(cache.path())
        .expect("read cache dir")
        .filter_map(Result::ok)
        .collect();
    assert!(!entries.is_empty(), "cache dir must be populated");
    for entry in &entries {
        let name = entry.file_name().into_string().expect("utf8 cache entry");
        assert_eq!(name.len(), 68, "fixed-size key digest name: {name}");
        assert!(
            std::path::Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rmc")),
            "cache entry must carry the .rmc suffix: {name}"
        );
        assert!(name[..64].bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // Second invocation (a fresh process) is served from the disk
    // cache: byte-exact output and zero HTTP requests.
    let before = fx.server.requests();
    let warm = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--cache-dir",
        cache_path,
    ]);
    assert_success(&warm, "cat --remote --cache-dir (warm)");
    assert_eq!(warm.stdout, fx.file("big.bin"));
    assert_eq!(
        fx.server.requests(),
        before,
        "warm read must issue zero HTTP requests"
    );

    // --cache-max-bytes only applies alongside --cache-dir.
    let bad = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--cache-max-bytes",
        "1024",
    ]);
    assert!(
        !bad.status.success(),
        "--cache-max-bytes must require --cache-dir"
    );

    // A cap smaller than one entry still serves the read (nothing is
    // kept on disk).
    let tiny = TempDir::new("cache-tiny");
    let capped = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--cache-dir",
        tiny.path().to_str().expect("utf8"),
        "--cache-max-bytes",
        "1024",
    ]);
    assert_success(&capped, "cat --remote --cache-max-bytes 1024");
    assert_eq!(capped.stdout, fx.file("big.bin"));
    let total: u64 = std::fs::read_dir(tiny.path())
        .expect("read tiny cache")
        .filter_map(Result::ok)
        .filter_map(|entry| entry.metadata().ok())
        .map(|meta| meta.len())
        .sum();
    assert!(
        total <= 1024,
        "tiny cache holds {total} bytes, over its 1024-byte cap"
    );
}

// -------------------- S3 request signing (#644) --------------------

/// Credentials the signed-S3 tests expect the mock server to validate.
#[cfg(feature = "s3-auth")]
fn expected_cli_auth(session_token: Option<&str>) -> ExpectedAuth {
    ExpectedAuth {
        access_key: "AKIDCLI".into(),
        secret_key: "CLISECRETKEY".into(),
        region: "us-west-2".into(),
        session_token: session_token.map(str::to_owned),
    }
}

/// Signed `s3://` reads use the AWS environment credentials: the mock
/// S3 independently validates every `SigV4` signature (range requests
/// included), the bytes match, `--s3-endpoint` and `AWS_ENDPOINT_URL_S3`
/// both select the endpoint, and the secret never appears in output.
#[cfg(feature = "s3-auth")]
#[test]
fn s3_signed_remote_read_uses_environment_credentials() {
    let fx = build_fixture("s3-signed", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    fx.server.expect_sigv4(expected_cli_auth(None));
    let endpoint = format!("http://{}", fx.server.addr);

    let out = run_with_env(
        &[
            "cat",
            img,
            "/big.bin",
            "--remote",
            "--s3-endpoint",
            &endpoint,
        ],
        &[
            ("AWS_ACCESS_KEY_ID", "AKIDCLI"),
            ("AWS_SECRET_ACCESS_KEY", "CLISECRETKEY"),
            ("AWS_REGION", "us-west-2"),
        ],
    );
    assert_success(&out, "cat --remote signed s3");
    assert_eq!(out.stdout, fx.file("big.bin"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("CLISECRETKEY"),
        "secret must never reach the output: {stderr}"
    );
    let seen = fx.server.seen_requests();
    assert!(!seen.is_empty(), "cat --remote must fetch over s3://");
    assert!(
        fx.server.sig_validations().iter().all(|valid| *valid)
            && !fx.server.sig_validations().is_empty(),
        "every request must carry a valid SigV4 signature: {:?}",
        fx.server.sig_validations()
    );
    for req in &seen {
        assert_eq!(req.method, "GET");
        assert!(req.target.starts_with("/bucket/slabs/"), "{:?}", req.target);
        let auth = req
            .headers
            .get("authorization")
            .expect("Authorization header");
        assert!(
            auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIDCLI/"),
            "{auth}"
        );
        assert!(auth.contains("/us-west-2/s3/aws4_request"), "{auth}");
    }

    // Endpoint env fallback: AWS_ENDPOINT_URL_S3 is used without a flag.
    let before = fx.server.sig_validations().len();
    let out = run_with_env(
        &["cat", img, "/text.txt", "--remote"],
        &[
            ("AWS_ACCESS_KEY_ID", "AKIDCLI"),
            ("AWS_SECRET_ACCESS_KEY", "CLISECRETKEY"),
            ("AWS_REGION", "us-west-2"),
            ("AWS_ENDPOINT_URL_S3", &endpoint),
        ],
    );
    assert_success(&out, "cat --remote signed s3 via AWS_ENDPOINT_URL_S3");
    assert_eq!(out.stdout, fx.file("text.txt"));
    let validations = fx.server.sig_validations();
    assert!(validations.len() > before, "second read must sign requests");
    assert!(
        validations.iter().all(|valid| *valid),
        "AWS_ENDPOINT_URL_S3 requests must be signed: {validations:?}"
    );
}

/// `--s3-region` overrides `AWS_REGION`/`AWS_DEFAULT_REGION`, and an
/// `AWS_SESSION_TOKEN` is sent as `x-amz-security-token` and signed.
#[cfg(feature = "s3-auth")]
#[test]
fn s3_region_flag_overrides_environment_and_session_token_is_sent() {
    let fx = build_fixture("s3-region", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    fx.server
        .expect_sigv4(expected_cli_auth(Some("CLISESSIONTOKEN")));
    let endpoint = format!("http://{}", fx.server.addr);

    let out = run_with_env(
        &[
            "cat",
            img,
            "/big.bin",
            "--remote",
            "--s3-endpoint",
            &endpoint,
            "--s3-region",
            "us-west-2",
        ],
        &[
            ("AWS_ACCESS_KEY_ID", "AKIDCLI"),
            ("AWS_SECRET_ACCESS_KEY", "CLISECRETKEY"),
            ("AWS_DEFAULT_REGION", "eu-central-1"),
            ("AWS_SESSION_TOKEN", "CLISESSIONTOKEN"),
        ],
    );
    assert_success(&out, "cat --remote --s3-region");
    assert_eq!(out.stdout, fx.file("big.bin"));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("CLISESSIONTOKEN") && !stderr.contains("CLISECRETKEY"),
        "credentials must never reach the output: {stderr}"
    );
    let seen = fx.server.seen_requests();
    assert!(!seen.is_empty());
    assert!(
        fx.server.sig_validations().iter().all(|valid| *valid),
        "signed requests must validate: {:?}",
        fx.server.sig_validations()
    );
    for req in &seen {
        assert_eq!(
            req.headers.get("x-amz-security-token").map(String::as_str),
            Some("CLISESSIONTOKEN")
        );
        assert!(req
            .headers
            .get("authorization")
            .expect("Authorization")
            .contains("/us-west-2/s3/aws4_request"));
    }
}

/// A wrong secret produces an invalid signature, which the mock S3
/// rejects with 403; the CLI fails with an error (and never echoes the
/// secret).
#[cfg(feature = "s3-auth")]
#[test]
fn s3_signed_request_with_wrong_secret_is_rejected() {
    let fx = build_fixture("s3-wrong-secret", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    fx.server.expect_sigv4(expected_cli_auth(None));
    let endpoint = format!("http://{}", fx.server.addr);

    let out = run_with_env(
        &[
            "cat",
            img,
            "/big.bin",
            "--remote",
            "--s3-endpoint",
            &endpoint,
        ],
        &[
            ("AWS_ACCESS_KEY_ID", "AKIDCLI"),
            ("AWS_SECRET_ACCESS_KEY", "WRONGSECRETKEY"),
            ("AWS_REGION", "us-west-2"),
        ],
    );
    assert!(!out.status.success(), "wrong secret must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("403") || stderr.contains("SignatureDoesNotMatch"),
        "expected a signature rejection: {stderr}"
    );
    assert!(
        !stderr.contains("WRONGSECRETKEY"),
        "secret must never appear in errors: {stderr}"
    );
    assert!(
        fx.server.sig_validations().iter().any(|valid| !*valid),
        "mock S3 must have rejected a bad signature"
    );
}

/// With `s3-auth` compiled in but no credentials in the environment,
/// the `s3://` path stays unsigned (public-bucket behaviour) and sends
/// no `Authorization` or `x-amz-*` headers.
#[cfg(feature = "s3-auth")]
#[test]
fn s3_public_path_without_credentials_is_unsigned() {
    let fx = build_fixture("s3-unsigned", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    let endpoint = format!("http://{}", fx.server.addr);

    // `run` clears all AWS_* variables from the child process.
    let out = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--s3-endpoint",
        &endpoint,
    ]);
    assert_success(&out, "unsigned s3 --remote");
    assert_eq!(out.stdout, fx.file("big.bin"));
    let seen = fx.server.seen_requests();
    assert!(!seen.is_empty());
    for req in &seen {
        for header in [
            "authorization",
            "x-amz-date",
            "x-amz-content-sha256",
            "x-amz-security-token",
        ] {
            assert!(
                !req.headers.contains_key(header),
                "unsigned request carried {header}"
            );
        }
    }
    assert!(
        fx.server.sig_validations().is_empty(),
        "no signature expectation was installed"
    );
}

/// `--s3-auth` explicitly requires credentials: without them the CLI
/// fails before any network I/O and names the environment variables.
#[cfg(feature = "s3-auth")]
#[test]
fn s3_auth_flag_without_credentials_fails_clearly() {
    let fx = build_fixture("s3-auth-no-creds", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    let endpoint = format!("http://{}", fx.server.addr);

    let out = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--s3-auth",
        "--s3-endpoint",
        &endpoint,
    ]);
    assert!(
        !out.status.success(),
        "--s3-auth without credentials must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("AWS_ACCESS_KEY_ID") && stderr.contains("AWS_SECRET_ACCESS_KEY"),
        "error must name the required environment variables: {stderr}"
    );
    assert_eq!(
        fx.server.requests(),
        0,
        "credential refusal precedes network"
    );
}

/// Credentials present in the environment but no region is a clear
/// configuration error (core's `from_env` semantics).
#[cfg(feature = "s3-auth")]
#[test]
fn s3_credentials_without_region_fail_clearly() {
    let fx = build_fixture("s3-no-region", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    let endpoint = format!("http://{}", fx.server.addr);

    let out = run_with_env(
        &[
            "cat",
            img,
            "/big.bin",
            "--remote",
            "--s3-endpoint",
            &endpoint,
        ],
        &[
            ("AWS_ACCESS_KEY_ID", "AKIDCLI"),
            ("AWS_SECRET_ACCESS_KEY", "CLISECRETKEY"),
        ],
    );
    assert!(!out.status.success(), "missing region must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("AWS_REGION") && stderr.contains("AWS_DEFAULT_REGION"),
        "error must name the region variables: {stderr}"
    );
    assert!(
        stderr.contains("--s3-region"),
        "error should point at --s3-region: {stderr}"
    );
    assert_eq!(
        fx.server.requests(),
        0,
        "configuration refusal precedes network"
    );
}

/// Without the `s3-auth` feature, `--s3-auth` and `--s3-region` are
/// refused with a clear feature message instead of being silently
/// ignored — the unsigned path is never substituted for a requested
/// auth.
#[cfg(not(feature = "s3-auth"))]
#[test]
fn s3_auth_flags_require_the_s3_auth_feature() {
    let fx = build_fixture("s3-no-feature", LocatorStyle::S3, false);
    let img = fx.image.to_str().expect("utf8 path");
    let endpoint = format!("http://{}", fx.server.addr);

    let auth = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--s3-auth",
        "--s3-endpoint",
        &endpoint,
    ]);
    assert!(!auth.status.success(), "--s3-auth needs the feature");
    let stderr = String::from_utf8_lossy(&auth.stderr);
    assert!(
        stderr.contains("built without the `s3-auth` feature"),
        "expected the s3-auth feature refusal: {stderr}"
    );

    let region = run(&[
        "cat",
        img,
        "/big.bin",
        "--remote",
        "--s3-region",
        "us-east-1",
        "--s3-endpoint",
        &endpoint,
    ]);
    assert!(!region.status.success(), "--s3-region needs the feature");
    let stderr = String::from_utf8_lossy(&region.stderr);
    assert!(
        stderr.contains("built without the `s3-auth` feature"),
        "expected the s3-auth feature refusal: {stderr}"
    );
    assert_eq!(fx.server.requests(), 0, "feature refusal precedes network");
}
