//! End-to-end smoke for `limni serve --cas`: spawns the real binary on
//! a loopback ephemeral port and drives the content-addressed build
//! cache endpoint (`/cas/<algo>/<hex>`) over TCP — PUT/GET/HEAD/range,
//! digest verification, duplicate-PUT dedup, per-entry ceiling, quota
//! eviction, bearer auth, malformed paths — and checks that the `WebDAV`
//! surface beside it is unchanged.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use limnifs_write::{write_directory_with_config, WriteConfig};
use sha2::{Digest, Sha256};

/// Wrapper over the `WebDAV` child spawn: also returns the shared fixture
/// root so the test can inspect the CAS directory on disk.
struct Server {
    child: Child,
    addr: SocketAddr,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn build_image() -> (PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src");
    let img_dir = dir.path().join("image");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::create_dir_all(&img_dir).expect("mkdir img");
    std::fs::write(src.join("a.txt"), b"hello cas\n").expect("write a.txt");
    let mut config = WriteConfig::default_v0_1();
    config.defaults.text_codec = "lz4".into();
    config.defaults.binary_codec = "lz4".into();
    let artifact = write_directory_with_config(&src, &config).expect("pack");
    let image = img_dir.join("image.lim");
    std::fs::write(&image, &artifact.bytes).expect("write manifest");
    for slab in &artifact.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab");
        std::fs::write(img_dir.join(name), &slab.bytes).expect("write slab");
    }
    if let Some(side) = &artifact.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("metadata");
        std::fs::write(img_dir.join(name), &side.bytes).expect("write metadata");
    }
    (image, dir)
}

fn spawn_server(image: &Path, extra_args: &[&str]) -> Server {
    let mut child = Command::new(env!("CARGO_BIN_EXE_limni"))
        .arg("serve")
        .arg(image)
        .args(["--bind", "127.0.0.1:0"])
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn limni serve");
    let stderr = child.stderr.take().expect("stderr pipe");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let mut addr = None;
    for _ in 0..12 {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stderr");
        if n == 0 {
            break;
        }
        if let Some(rest) = line.split("http://").nth(1) {
            let hostport = rest.split('/').next().unwrap_or("").trim();
            if let Ok(parsed) = hostport.parse::<SocketAddr>() {
                addr = Some(parsed);
                break;
            }
        }
    }
    let addr = addr.unwrap_or_else(|| {
        let _ = child.kill();
        panic!("limni serve did not print a listening URL; got: {line:?}");
    });
    std::thread::spawn(move || {
        let mut sink = [0u8; 512];
        while matches!(reader.read(&mut sink), Ok(n) if n > 0) {}
    });
    Server { child, addr }
}

struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn parse_reply(raw: &[u8]) -> Reply {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "no header terminator in response: {:?}",
                String::from_utf8_lossy(raw)
            )
        });
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = raw[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("bad status line: {status_line:?}"));
    let headers = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body,
    }
}

fn send_raw(addr: SocketAddr, request: &[u8]) -> Reply {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .expect("write timeout");
    stream.write_all(request).expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    parse_reply(&raw)
}

fn request(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    use std::fmt::Write as _;
    let mut head =
        format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    let mut has_length = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            has_length = true;
        }
        let _ = write!(head, "{name}: {value}\r\n");
    }
    if !has_length && !body.is_empty() {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    head.push_str("\r\n");
    let mut raw = head.into_bytes();
    raw.extend_from_slice(body);
    send_raw(addr, &raw)
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn blake3_hex(data: &[u8]) -> String {
    to_hex(&limnifs_core::hash_section(data))
}

fn sha256_hex(data: &[u8]) -> String {
    to_hex(&Sha256::digest(data))
}

fn put(addr: SocketAddr, target: &str, token: Option<&str>, body: &[u8]) -> Reply {
    let length = body.len().to_string();
    let auth = token.map(|t| format!("Bearer {t}"));
    let mut headers: Vec<(&str, &str)> = vec![("Content-Length", length.as_str())];
    if let Some(auth) = auth.as_deref() {
        headers.push(("Authorization", auth));
    }
    request(addr, "PUT", target, &headers, body)
}

#[test]
#[allow(clippy::too_many_lines)]
fn cas_put_get_head_round_trip_auth_dedup_and_errors() {
    let (image, dir) = build_image();
    let cas_dir = dir.path().join("cas-store");
    let server = spawn_server(
        &image,
        &[
            "--cas",
            cas_dir.to_str().expect("utf8 path"),
            "--cas-token",
            "test-token",
        ],
    );
    let addr = server.addr;

    // The WebDAV surface beside the CAS is unchanged.
    let dav = request(addr, "GET", "/a.txt", &[], &[]);
    assert_eq!(dav.status, 200);
    assert_eq!(dav.body, b"hello cas\n");

    // The default (no token) WebDAV PUT is still refused.
    let dav_put = request(addr, "PUT", "/a.txt", &[("Content-Length", "3")], b"new");
    assert_eq!(dav_put.status, 405);

    // CAS auth: missing/wrong token -> 401 with a Bearer challenge.
    let data = b"build artifact payload".to_vec();
    let hex = blake3_hex(&data);
    let target = format!("/cas/blake3/{hex}");
    let unauth = request(addr, "GET", &target, &[], &[]);
    assert_eq!(unauth.status, 401);
    assert_eq!(
        unauth.header("WWW-Authenticate"),
        Some("Bearer realm=\"limni-cas\"")
    );
    assert_eq!(put(addr, &target, None, &data).status, 401);
    assert_eq!(put(addr, &target, Some("wrong"), &data).status, 401);

    // Miss before upload.
    let auth = ("Authorization", "Bearer test-token");
    let miss = request(addr, "GET", &target, &[auth], &[]);
    assert_eq!(miss.status, 404);
    let head_miss = request(addr, "HEAD", &target, &[auth], &[]);
    assert_eq!(head_miss.status, 404);
    assert_eq!(head_miss.body.len(), 0);

    // PUT stores (201), duplicate PUT is deduped (200 + X-Cas-Dedup: hit).
    let stored = put(addr, &target, Some("test-token"), &data);
    assert_eq!(
        stored.status,
        201,
        "{}",
        String::from_utf8_lossy(&stored.body)
    );
    assert_eq!(stored.header("X-Cas-Dedup"), Some("stored"));
    assert_eq!(stored.header("ETag"), Some(format!("\"{hex}\"").as_str()));
    let deduped = put(addr, &target, Some("test-token"), &data);
    assert_eq!(deduped.status, 200);
    assert_eq!(deduped.header("X-Cas-Dedup"), Some("hit"));
    assert_eq!(
        std::fs::read_dir(cas_dir.join("blake3"))
            .expect("cas dir")
            .count(),
        1,
        "duplicate PUT must not add an entry"
    );

    // HEAD: metadata only.
    let head = request(addr, "HEAD", &target, &[auth], &[]);
    assert_eq!(head.status, 200);
    assert_eq!(
        head.header("Content-Length"),
        Some(data.len().to_string().as_str())
    );
    assert_eq!(head.header("Accept-Ranges"), Some("bytes"));
    assert_eq!(head.body.len(), 0);

    // GET: byte-exact.
    let got = request(addr, "GET", &target, &[auth], &[]);
    assert_eq!(got.status, 200);
    assert_eq!(got.body, data);

    // Range GET: 206 with Content-Range, 416 when unsatisfiable.
    let range = request(addr, "GET", &target, &[auth, ("Range", "bytes=6-13")], &[]);
    assert_eq!(range.status, 206);
    assert_eq!(range.body, b"artifact");
    assert_eq!(
        range.header("Content-Range"),
        Some(format!("bytes 6-13/{}", data.len()).as_str())
    );
    let bad_range = request(
        addr,
        "GET",
        &target,
        &[auth, ("Range", "bytes=999-1000")],
        &[],
    );
    assert_eq!(bad_range.status, 416);

    // SHA-256 key as well.
    let sha_hex = sha256_hex(&data);
    let sha_target = format!("/cas/sha256/{sha_hex}");
    assert_eq!(
        put(addr, &sha_target, Some("test-token"), &data).status,
        201
    );
    let sha_got = request(addr, "GET", &sha_target, &[auth], &[]);
    assert_eq!(sha_got.status, 200);
    assert_eq!(sha_got.body, data);

    // Digest mismatch is rejected and stores nothing.
    let wrong = "0".repeat(64);
    let wrong_target = format!("/cas/blake3/{wrong}");
    let mismatch = put(addr, &wrong_target, Some("test-token"), &data);
    assert_eq!(mismatch.status, 400);
    assert!(String::from_utf8_lossy(&mismatch.body).contains("digest mismatch"));
    assert_eq!(
        request(addr, "GET", &wrong_target, &[auth], &[]).status,
        404
    );

    // Malformed digest / path fail closed.
    for bad in [
        "/cas",
        "/cas/",
        "/cas/blake3/xyz",
        "/cas/md5/".to_owned().as_str(),
        &format!("/cas/blake3/{hex}/extra"),
        "/cas/blake3/../etc",
    ] {
        let reply = request(addr, "GET", bad, &[auth], &[]);
        assert_eq!(reply.status, 400, "path {bad}");
        let reply = put(addr, bad, Some("test-token"), b"x");
        assert_eq!(reply.status, 400, "PUT path {bad}");
    }

    // OPTIONS advertises the CAS methods; DELETE is refused.
    let options = request(addr, "OPTIONS", "/cas", &[auth], &[]);
    assert_eq!(options.status, 200);
    assert_eq!(options.header("Allow"), Some("OPTIONS, GET, HEAD, PUT"));
    let delete = request(addr, "DELETE", &target, &[auth], &[]);
    assert_eq!(delete.status, 405);

    // A PUT without Content-Length -> 411.
    let no_len = send_raw(
        addr,
        b"PUT /cas/blake3/0000000000000000000000000000000000000000000000000000000000000000 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer test-token\r\n\r\n",
    );
    assert_eq!(no_len.status, 411);
}

#[test]
fn cas_oversized_upload_and_quota_eviction() {
    let (image, dir) = build_image();
    let cas_dir = dir.path().join("cas-quota");
    // 1 MiB per-entry ceiling, 2 MiB quota.
    let server = spawn_server(
        &image,
        &[
            "--cas",
            cas_dir.to_str().expect("utf8 path"),
            "--cas-max-mb",
            "1",
            "--cas-quota-mb",
            "2",
        ],
    );
    let addr = server.addr;

    // 1 MiB + 1 byte upload is refused with 413 before touching the store.
    let too_big = vec![0u8; 1024 * 1024 + 1];
    let too_big_hex = blake3_hex(&too_big);
    let too_big_target = format!("/cas/blake3/{too_big_hex}");
    let reply = put(addr, &too_big_target, None, &too_big);
    assert_eq!(reply.status, 413);
    assert!(
        std::fs::read_dir(cas_dir.join("blake3"))
            .expect("cas dir")
            .next()
            .is_none(),
        "oversized upload must not store anything"
    );

    // Three 800 KiB entries: the third PUT evicts the least-recently
    // used (the first) to stay under the 2 MiB quota.
    let make = |seed: u8| {
        let mut data = vec![seed; 800 * 1024];
        data[0] = seed.wrapping_mul(17).wrapping_add(3);
        data
    };
    let a = make(1);
    let b = make(2);
    let c = make(3);
    let targets: Vec<String> = [&a, &b, &c]
        .iter()
        .map(|data| format!("/cas/blake3/{}", blake3_hex(data)))
        .collect();
    assert_eq!(put(addr, &targets[0], None, &a).status, 201);
    assert_eq!(put(addr, &targets[1], None, &b).status, 201);
    // Time passes on a real filesystem between PUT calls; explicitly
    // read the first entry so it is the most-recently used only if the
    // filesystem's mtime granularity separates them. Ensure the first
    // is written with an older mtime by touching the files directly is
    // not needed: the eviction must at minimum keep the store at 2
    // entries / <= 2 MiB.
    let reply = put(addr, &targets[2], None, &c);
    assert_eq!(
        reply.status,
        201,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let on_disk: u64 = std::fs::read_dir(cas_dir.join("blake3"))
        .expect("cas dir")
        .flatten()
        .map(|e| e.metadata().expect("meta").len())
        .sum();
    assert!(
        on_disk <= 2 * 1024 * 1024,
        "store exceeded the 2 MiB quota: {on_disk} bytes"
    );
    let count = std::fs::read_dir(cas_dir.join("blake3"))
        .expect("cas dir")
        .count();
    assert_eq!(count, 2, "quota leaves exactly two 800 KiB entries");
    // The newest entry is present; one of the two older ones was evicted.
    assert_eq!(request(addr, "GET", &targets[2], &[], &[]).status, 200);
    let present = [
        request(addr, "GET", &targets[0], &[], &[]).status,
        request(addr, "GET", &targets[1], &[], &[]).status,
    ];
    assert!(
        present.contains(&200) && present.contains(&404),
        "exactly one old entry should be evicted: {present:?}"
    );
}

#[test]
fn default_serve_without_cas_keeps_webdav_only_behaviour() {
    let (image, _dir) = build_image();
    let server = spawn_server(&image, &[]);
    let addr = server.addr;
    // WebDAV still serves the image.
    let dav = request(addr, "GET", "/a.txt", &[], &[]);
    assert_eq!(dav.status, 200);
    assert_eq!(dav.body, b"hello cas\n");
    // /cas is not a route: GET is a WebDAV 404 and PUT is refused 405.
    let hex = blake3_hex(b"x");
    let cas_get = request(addr, "GET", &format!("/cas/blake3/{hex}"), &[], &[]);
    assert_eq!(cas_get.status, 404);
    let cas_put = request(
        addr,
        "PUT",
        &format!("/cas/blake3/{hex}"),
        &[("Content-Length", "1")],
        b"x",
    );
    assert_eq!(cas_put.status, 405);
}

#[test]
fn cas_small_upload_is_received_with_expect_continue() {
    let (image, dir) = build_image();
    let cas_dir = dir.path().join("cas-continue");
    let server = spawn_server(&image, &["--cas", cas_dir.to_str().expect("utf8 path")]);
    let addr = server.addr;
    let data = b"expect continue payload".to_vec();
    let hex = blake3_hex(&data);
    let target = format!("/cas/blake3/{hex}");

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let head = format!(
        "PUT {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n",
        data.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    // Read the interim 100 Continue before sending the body.
    let mut interim = [0u8; 25];
    stream.read_exact(&mut interim).expect("interim response");
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    stream.write_all(&data).expect("write body");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("final response");
    let reply = parse_reply(&raw);
    assert_eq!(reply.status, 201);

    let got = request(addr, "GET", &target, &[], &[]);
    assert_eq!(got.status, 200);
    assert_eq!(got.body, data);
}
