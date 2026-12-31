//! End-to-end smoke for `limni serve`: spawns the real binary on a
//! loopback ephemeral port and drives the read-only `WebDAV` protocol
//! over TCP (OPTIONS, PROPFIND, GET, HEAD, Range, refused writes).
//!
//! Runs on every host — no FUSE, no macFUSE, no root, no subprocess
//! in the product: the test spawns the CLI (test-only) and the CLI
//! itself only binds a localhost socket.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use limnifs_write::{write_directory_with_config, WriteConfig};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn xorshift(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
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

struct Fixture {
    dir: PathBuf,
    image: PathBuf,
    big: Vec<u8>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn build_fixture() -> Fixture {
    let id = COUNTER.fetch_add(1, Ordering::SeqCst);
    let base = std::env::temp_dir().join(format!("limni-webdav-smoke-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let src = base.join("src");
    let img_dir = base.join("image");
    std::fs::create_dir_all(src.join("sub")).expect("mkdir src");
    std::fs::create_dir_all(&img_dir).expect("mkdir img");
    std::fs::write(src.join("a.txt"), b"hello webdav\n").expect("write a.txt");
    std::fs::write(src.join("sub").join("b.txt"), b"nested").expect("write b.txt");
    let big = xorshift(600 * 1024 + 7, 0xD00D_F00D);
    std::fs::write(src.join("big.bin"), &big).expect("write big.bin");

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
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat metadata");
        std::fs::write(img_dir.join(name), &side.bytes).expect("write metadata");
    }
    let _ = std::fs::remove_dir_all(&src);
    Fixture {
        dir: base,
        image,
        big,
    }
}

/// Spawn `limni serve <image> --bind 127.0.0.1:0`, parse the printed
/// URL, and return the child plus the bound address.
fn spawn_server(image: &Path) -> (Child, SocketAddr) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_limni"))
        .arg("serve")
        .arg(image)
        .args(["--bind", "127.0.0.1:0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn limni serve");
    let stderr = child.stderr.take().expect("stderr pipe");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let mut addr = None;
    for _ in 0..8 {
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
    // Drain the remaining status line so the child never blocks on a
    // full stderr pipe.
    std::thread::spawn(move || {
        let mut sink = [0u8; 512];
        while matches!(reader.read(&mut sink), Ok(n) if n > 0) {}
    });
    (child, addr)
}

struct HttpReply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpReply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

fn exchange(addr: SocketAddr, request: &str) -> HttpReply {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .expect("write timeout");
    stream.write_all(request.as_bytes()).expect("write request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "no header terminator in response: {:?}",
                String::from_utf8_lossy(&raw)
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
    HttpReply {
        status,
        headers,
        body,
    }
}

fn get(addr: SocketAddr, target: &str) -> HttpReply {
    exchange(
        addr,
        &format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
}

#[test]
#[allow(clippy::too_many_lines)]
fn serve_webdav_read_only_round_trip_on_loopback() {
    let fixture = build_fixture();
    let (mut child, addr) = spawn_server(&fixture.image);

    // OPTIONS: class-1 WebDAV, read-only method set.
    let options = exchange(
        addr,
        "OPTIONS / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(options.status, 200);
    assert_eq!(options.header("DAV"), Some("1"));
    let allow = options.header("Allow").unwrap_or("");
    assert!(allow.contains("PROPFIND"), "Allow: {allow}");
    assert!(!allow.contains("PUT"), "Allow advertises writes: {allow}");

    // PROPFIND depth 1 lists the tree.
    let propfind = exchange(
        addr,
        "PROPFIND / HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(
        propfind.status,
        207,
        "body: {}",
        String::from_utf8_lossy(&propfind.body)
    );
    let xml = String::from_utf8(propfind.body).expect("utf8 xml");
    assert!(xml.contains("<D:href>/a.txt</D:href>"), "{xml}");
    assert!(xml.contains("<D:href>/big.bin</D:href>"), "{xml}");
    assert!(xml.contains("<D:href>/sub/</D:href>"), "{xml}");
    let a_text: &[u8] = b"hello webdav\n";
    assert!(
        xml.contains(&format!(
            "<D:getcontentlength>{}</D:getcontentlength>",
            a_text.len()
        )),
        "{xml}"
    );

    // list
    let ls = get(addr, "/sub");
    assert_eq!(ls.status, 200);
    let html = String::from_utf8(ls.body).expect("utf8 html");
    assert!(html.contains("b.txt"), "{html}");

    // cat
    let cat = get(addr, "/a.txt");
    assert_eq!(cat.status, 200);
    assert_eq!(cat.body, a_text);
    assert_eq!(
        cat.header("Content-Length"),
        Some(a_text.len().to_string().as_str())
    );
    assert_eq!(cat.header("Accept-Ranges"), Some("bytes"));

    // nested cat
    let nested = get(addr, "/sub/b.txt");
    assert_eq!(nested.status, 200);
    assert_eq!(nested.body, b"nested");

    // slab-backed cat
    let big = get(addr, "/big.bin");
    assert_eq!(big.status, 200);
    assert_eq!(big.body, fixture.big);

    // stat via PROPFIND depth 0
    let stat = exchange(
        addr,
        "PROPFIND /big.bin HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(stat.status, 207);
    let xml = String::from_utf8(stat.body).expect("utf8 xml");
    assert!(
        xml.contains(&format!(
            "<D:getcontentlength>{}</D:getcontentlength>",
            fixture.big.len()
        )),
        "{xml}"
    );
    assert!(xml.contains("<D:resourcetype/>"), "{xml}");

    // HEAD: same headers, no body.
    let head = exchange(
        addr,
        "HEAD /a.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(head.status, 200);
    assert_eq!(head.body, Vec::<u8>::new());
    assert_eq!(
        head.header("Content-Length"),
        Some(a_text.len().to_string().as_str())
    );

    // Range read.
    let range = exchange(
        addr,
        "GET /a.txt HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(range.status, 206);
    assert_eq!(range.body, b"hello");
    assert_eq!(
        range.header("Content-Range"),
        Some(format!("bytes 0-4/{}", a_text.len()).as_str())
    );

    // Errors.
    assert_eq!(get(addr, "/missing").status, 404);
    assert_eq!(
        exchange(
            addr,
            "PROPFIND /missing HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nConnection: close\r\n\r\n",
        )
        .status,
        404
    );
    // Traversal is rejected before touching the tree.
    assert_eq!(get(addr, "/../a.txt").status, 400);
    assert_eq!(get(addr, "/sub/../../a.txt").status, 400);

    // Read-only: mutating and locking methods are refused.
    for method in [
        "PUT",
        "DELETE",
        "MKCOL",
        "MOVE",
        "COPY",
        "PROPPATCH",
        "LOCK",
        "UNLOCK",
    ] {
        let reply = exchange(
            addr,
            &format!(
                "{method} /a.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        );
        assert_eq!(reply.status, 405, "method {method}");
        assert!(reply.header("Allow").is_some(), "Allow header on {method}");
    }
    // Nothing was written: the file still reads back unchanged.
    assert_eq!(get(addr, "/a.txt").body, a_text);

    let _ = child.kill();
    let _ = child.wait();
}
