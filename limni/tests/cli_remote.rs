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

// -------------------- local HTTP range server --------------------

struct SlabServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicU64>,
    served_bytes: Arc<AtomicU64>,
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
            addr,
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
    mut stream: TcpStream,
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

fn run(args: &[&str]) -> std::process::Output {
    std::process::Command::new(limni())
        .args(args)
        .output()
        .expect("spawn limni")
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
