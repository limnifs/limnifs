//! CLI integration tests for the OCI workstream (#659):
//! `limni toc --oci-artifact`, `limni push`, `limni pull` (registry and
//! `oci-layout:<DIR>`), and the lazy-pull read over OCI distribution
//! blob range requests.
//!
//! The registry tests run against an in-process HTTP/1.1 mock of the
//! OCI distribution API (`std::net::TcpListener`, no network, no
//! external registry binary): blobs, uploads, manifests, the referrers
//! API, the `sha256-<hex>` referrer tag fallback, Bearer/Basic auth,
//! and fault injection for retry coverage.

#[cfg(feature = "http")]
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::{Command, Output};

use limnifs_core::oci::{sha256_digest, OciManifest, MEDIA_TYPE_LIM_SLAB, MEDIA_TYPE_LIM_TOC};
#[cfg(feature = "http")]
use limnifs_core::oci::{
    OciIndex, ANNOTATION_TOC_DIGEST, MEDIA_TYPE_LIM_MANIFEST, MEDIA_TYPE_LIM_METADATA,
};
use limnifs_write::{write_directory_with_config, WriteConfig};

const TOC_FORMAT: &str = "limnifs-toc-v1";

fn patterned_text(len: usize, seed: u64) -> Vec<u8> {
    const WORDS: [&[u8]; 8] = [
        b"limnifs",
        b"oci",
        b"lazy",
        b"pull",
        b"slab",
        b"range",
        b"toc",
        b"referrer",
    ];
    let mut state = 0x1234_5678_9ABC_DEF0u64 ^ seed;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(WORDS[usize::try_from(state & 7).unwrap()]);
        out.push(if state & 8 == 0 { b' ' } else { b'\n' });
    }
    out.truncate(len);
    out
}

fn xorshift_block(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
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

// ---------------------------------------------------------------------------
// Local image fixture
// ---------------------------------------------------------------------------

struct CliFixture {
    dir: PathBuf,
    _tmp: tempfile::TempDir,
    img_dir: PathBuf,
    image: PathBuf,
    files: Vec<(&'static str, Vec<u8>)>,
}

impl CliFixture {
    fn new(_name: &str, external_metadata: bool) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().to_path_buf();
        let src = dir.join("src");
        let img_dir = dir.join("img");
        std::fs::create_dir_all(src.join("sub")).expect("mkdir src/sub");
        std::fs::create_dir_all(&img_dir).expect("mkdir img");
        let files: Vec<(&'static str, Vec<u8>)> = vec![
            ("small.txt", b"inline small file\n".to_vec()),
            ("big.txt", patterned_text(400_000, 7)),
            ("blob.bin", xorshift_block(150_000, 0xFEED_FACE)),
            ("sub/nested.txt", patterned_text(120_000, 3)),
        ];
        for (name, bytes) in &files {
            std::fs::write(src.join(name), bytes).expect("write source");
        }
        let mut config = WriteConfig::default_v0_1();
        config.defaults.text_codec = "lz4".into();
        config.defaults.binary_codec = "lz4".into();
        if external_metadata {
            config.defaults.metadata_externalize_threshold = 0;
        }
        let artifact = write_directory_with_config(&src, &config).expect("pack");
        let image = img_dir.join("image.lim");
        std::fs::write(&image, &artifact.bytes).expect("manifest");
        for slab in &artifact.slabs {
            let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("slab name");
            std::fs::write(img_dir.join(name), &slab.bytes).expect("slab");
        }
        if let Some(side) = &artifact.metadata_sidecar {
            let name =
                limnifs_core::locator::local_sidecar_name(&side.locator).expect("sidecar name");
            std::fs::write(img_dir.join(name), &side.bytes).expect("metadata sidecar");
        }
        Self {
            dir,
            _tmp: tmp,
            img_dir,
            image,
            files,
        }
    }

    fn source(&self, path: &str) -> &[u8] {
        let name = path.trim_start_matches('/');
        &self
            .files
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("no source {name}"))
            .1
    }

    /// The sidecar files in the image directory (everything but the
    /// `.lim` manifest).
    fn sidecars(&self) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(&self.img_dir).expect("read img dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "image.lim" {
                continue;
            }
            out.push((name, std::fs::read(entry.path()).expect("read sidecar")));
        }
        out.sort();
        out
    }
}

fn bin() -> String {
    std::env::var("CARGO_BIN_EXE_limni").expect("CARGO_BIN_EXE_limni")
}

const CLEARED_ENV: &[&str] = &[
    "LIMNI_REGISTRY_USERNAME",
    "LIMNI_REGISTRY_PASSWORD",
    "LIMNI_REGISTRY_TOKEN",
    "LIMNI_REGISTRY_SIGV4",
    "LIMNI_REGISTRY_SIGV4_REGION",
    "LIMNI_REGISTRY_SIGV4_SERVICE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
];

fn run_with_env(args: &[&str], envs: &[(&str, Option<&str>)]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    for name in CLEARED_ENV {
        cmd.env_remove(name);
    }
    // Isolate from any host Docker credentials.
    cmd.env("DOCKER_CONFIG", "/nonexistent-limni-docker-config");
    for (name, value) in envs {
        match value {
            Some(value) => {
                cmd.env(name, value);
            }
            None => {
                cmd.env_remove(name);
            }
        }
    }
    cmd.output().expect("spawn limni")
}

fn run(args: &[&str]) -> Output {
    run_with_env(args, &[])
}

fn assert_success(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed (exit {:?})\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stderr_string(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout_string(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[allow(dead_code)]
fn toc_from_bytes(bytes: &[u8]) -> limnifs_core::toc::Toc {
    let text = std::str::from_utf8(bytes).expect("toc utf8");
    limnifs_core::toc::Toc::from_json(text).expect("toc parse")
}

/// Assert that `dir` contains the image + sidecars byte-identical to the
/// fixture's image directory.
fn assert_image_dir_matches(fx: &CliFixture, dir: &std::path::Path) {
    assert_eq!(
        std::fs::read(dir.join("image.lim")).expect("pulled image.lim"),
        std::fs::read(&fx.image).expect("source image.lim")
    );
    for (name, bytes) in fx.sidecars() {
        assert_eq!(
            std::fs::read(dir.join(&name)).unwrap_or_else(|e| panic!("pulled sidecar {name}: {e}")),
            bytes,
            "sidecar {name} byte-identical"
        );
    }
}

// ---------------------------------------------------------------------------
// Offline tests (every build: no `http` feature needed)
// ---------------------------------------------------------------------------

#[test]
#[allow(clippy::too_many_lines)]
fn toc_oci_artifact_manifest_and_layout_round_trip() {
    let fx = CliFixture::new("layout", false);
    let toc_json_path = fx.dir.join("toc.json");
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--out",
        toc_json_path.to_str().unwrap(),
    ]);
    assert_success(&out, "toc --out");
    let toc_text = std::fs::read_to_string(&toc_json_path).expect("toc file");
    let toc = limnifs_core::toc::Toc::from_json(&toc_text).expect("parse toc");
    assert_eq!(toc.format, TOC_FORMAT);
    assert!(toc.file("/big.txt").is_some());

    // --oci-artifact on stdout: an OCI 1.1 referrer manifest.
    let out = run(&["toc", fx.image.to_str().unwrap(), "--oci-artifact"]);
    assert_success(&out, "toc --oci-artifact");
    let manifest: OciManifest =
        serde_json::from_slice(&out.stdout).expect("referrer manifest JSON on stdout");
    assert_eq!(manifest.schema_version, 2);
    assert_eq!(
        manifest.media_type,
        limnifs_core::oci::MEDIA_TYPE_OCI_MANIFEST
    );
    assert_eq!(
        manifest.artifact_type.as_deref(),
        Some(MEDIA_TYPE_LIM_TOC),
        "artifactType is the TOC media type"
    );
    assert_eq!(manifest.layers.len(), 1);
    assert_eq!(manifest.layers[0].media_type, MEDIA_TYPE_LIM_TOC);
    let subject = manifest
        .subject
        .clone()
        .expect("subject = the layer manifest");
    assert!(subject.digest.starts_with("sha256:"));
    assert_eq!(
        subject.media_type,
        limnifs_core::oci::MEDIA_TYPE_OCI_MANIFEST
    );
    assert!(subject.size > 0);
    assert!(
        stderr_string(&out).contains("OCI TOC referrer artifact"),
        "summary on stderr so stdout stays pure JSON: {}",
        stderr_string(&out)
    );

    // --out + --toc-out: referrer manifest file + TOC blob, digests agree.
    let art_path = fx.dir.join("toc-artifact.json");
    let toc_blob_path = fx.dir.join("toc-blob.json");
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--oci-artifact",
        "--out",
        art_path.to_str().unwrap(),
        "--toc-out",
        toc_blob_path.to_str().unwrap(),
    ]);
    assert_success(&out, "toc --oci-artifact --out --toc-out");
    let art: OciManifest =
        serde_json::from_slice(&std::fs::read(&art_path).expect("artifact file")).expect("parse");
    let blob = std::fs::read(&toc_blob_path).expect("toc blob");
    assert_eq!(art.layers[0].digest, sha256_digest(&blob));
    assert_eq!(art.layers[0].size, blob.len() as u64);
    assert_eq!(
        art.subject.as_ref().expect("subject").digest,
        subject.digest,
        "locally derived subject digest is deterministic"
    );
    assert_eq!(
        blob,
        toc.to_json().expect("toc json").as_bytes(),
        "TOC blob equals limni toc output"
    );

    // --layout: a full OCI image layout carrying the .lim artifact + TOC referrer.
    let layout_dir = fx.dir.join("layout");
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--oci-artifact",
        "--layout",
        layout_dir.to_str().unwrap(),
    ]);
    assert_success(&out, "toc --oci-artifact --layout");
    assert!(layout_dir.join("oci-layout").is_file());
    assert!(layout_dir.join("index.json").is_file());
    let contents = limnifs_core::oci::read_oci_layout(&layout_dir).expect("read layout");
    let attachment = contents.toc.as_ref().expect("TOC attachment");
    assert_eq!(attachment.source, limnifs_core::oci::TocSource::Referrer);
    assert_eq!(attachment.root, toc.root);
    assert_eq!(attachment.bytes, blob);
    assert_eq!(
        contents.lim.manifest_digest, subject.digest,
        "layout manifest digest matches the referrer subject"
    );

    // Pull from the layout.
    let pulled = fx.dir.join("pulled");
    let out = run(&[
        "pull",
        &format!("oci-layout:{}", layout_dir.display()),
        "--dest",
        pulled.to_str().unwrap(),
    ]);
    assert_success(&out, "pull oci-layout");
    let pulled_stdout = stdout_string(&out);
    assert!(pulled_stdout.contains("pulled"), "got: {pulled_stdout}");
    assert!(
        pulled_stdout.contains("via referrers API"),
        "got: {pulled_stdout}"
    );
    assert_image_dir_matches(&fx, &pulled);
    assert_eq!(
        std::fs::read(pulled.join("toc.json")).expect("pulled toc"),
        blob,
        "pulled toc.json is the exact TOC blob"
    );

    // The pulled image verifies and reads via the normal CLI.
    let out = run(&[
        "verify",
        pulled.join("image.lim").to_str().unwrap(),
        "--deep",
    ]);
    assert_success(&out, "verify --deep pulled image");
    let out = run(&[
        "cat",
        pulled.join("image.lim").to_str().unwrap(),
        "/big.txt",
    ]);
    assert_success(&out, "cat pulled image");
    assert_eq!(out.stdout, fx.source("/big.txt"));

    // --no-toc skips the TOC sidecar.
    let pulled_notoc = fx.dir.join("pulled-notoc");
    let out = run(&[
        "pull",
        &format!("oci-layout:{}", layout_dir.display()),
        "--dest",
        pulled_notoc.to_str().unwrap(),
        "--no-toc",
    ]);
    assert_success(&out, "pull --no-toc");
    assert!(pulled_notoc.join("image.lim").is_file());
    assert!(!pulled_notoc.join("toc.json").exists());

    // Tampering a slab blob in the layout fails closed on pull.
    let tampered_dir = fx.dir.join("layout-tampered");
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--oci-artifact",
        "--layout",
        tampered_dir.to_str().unwrap(),
    ]);
    assert_success(&out, "toc --layout tampered");
    let slab_layer = contents
        .lim
        .manifest
        .layers
        .iter()
        .find(|l| l.media_type == MEDIA_TYPE_LIM_SLAB)
        .expect("slab layer");
    let slab_hex = limnifs_core::oci::sha256_digest_hex(&slab_layer.digest)
        .expect("hex")
        .to_owned();
    let slab_path = tampered_dir.join("blobs").join("sha256").join(slab_hex);
    let mut bytes = std::fs::read(&slab_path).expect("slab blob");
    bytes[0] ^= 0x01;
    std::fs::write(&slab_path, &bytes).expect("tamper slab blob");
    let bad_dest = fx.dir.join("pulled-bad");
    let out = run(&[
        "pull",
        &format!("oci-layout:{}", tampered_dir.display()),
        "--dest",
        bad_dest.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "tampered slab must fail closed");
    let err = stderr_string(&out);
    assert!(
        err.contains("digest mismatch") || err.contains("DigestMismatch"),
        "expected a digest mismatch error, got: {err}"
    );
    assert!(
        !bad_dest.join("image.lim").exists(),
        "nothing may be materialized on a failed pull"
    );
}

#[test]
fn toc_oci_artifact_subject_override() {
    let fx = CliFixture::new("subject", false);
    let digest = format!("sha256:{}", "ab".repeat(32));
    let art_path = fx.dir.join("subject-artifact.json");
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--oci-artifact",
        "--subject",
        &digest,
        "--subject-size",
        "4096",
        "--out",
        art_path.to_str().unwrap(),
    ]);
    assert_success(&out, "toc --oci-artifact --subject");
    let art: OciManifest =
        serde_json::from_slice(&std::fs::read(&art_path).expect("artifact")).expect("parse");
    let subject = art.subject.as_ref().expect("subject");
    assert_eq!(subject.digest, digest);
    assert_eq!(subject.size, 4096);

    // --subject without --subject-size is a usage error.
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--oci-artifact",
        "--subject",
        &digest,
    ]);
    assert!(!out.status.success());
    assert!(stderr_string(&out).contains("subject-size"));

    // A malformed subject digest fails closed.
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--oci-artifact",
        "--subject",
        "sha256:abc",
        "--subject-size",
        "1",
    ]);
    assert!(!out.status.success());
}

#[test]
fn toc_oci_artifact_layout_with_subject_is_refused() {
    let fx = CliFixture::new("subject-layout", false);
    let digest = format!("sha256:{}", "cd".repeat(32));
    let layout = fx.dir.join("layout");
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--oci-artifact",
        "--subject",
        &digest,
        "--subject-size",
        "1",
        "--layout",
        layout.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(stderr_string(&out).contains("--subject cannot be combined with --layout"));
}

#[cfg(not(feature = "http"))]
#[test]
fn push_and_registry_pull_need_the_http_feature() {
    let fx = CliFixture::new("nohttp", false);
    let out = run(&[
        "push",
        fx.image.to_str().unwrap(),
        "127.0.0.1:1/limnifs/test:v1",
        "--plain-http",
    ]);
    assert!(!out.status.success());
    assert!(
        stderr_string(&out).contains("built without the `http` feature"),
        "got: {}",
        stderr_string(&out)
    );
    let out = run(&[
        "pull",
        "127.0.0.1:1/limnifs/test:v1",
        "--dest",
        fx.dir.join("out").to_str().unwrap(),
        "--plain-http",
    ]);
    assert!(!out.status.success());
    assert!(
        stderr_string(&out).contains("built without the `http` feature"),
        "got: {}",
        stderr_string(&out)
    );
}

// ---------------------------------------------------------------------------
// In-process mock OCI distribution registry (`http` feature only)
// ---------------------------------------------------------------------------

#[cfg(feature = "http")]
mod mock {
    use std::collections::{BTreeSet, HashMap};
    use std::fmt::Write as _;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    pub const USER: &str = "limnifs";
    pub const PASSWORD: &str = "s3cret";

    pub type Response = (u16, Vec<(String, String)>, Vec<u8>);

    #[derive(Clone, Debug)]
    pub struct RecordedRequest {
        pub method: String,
        pub target: String,
        pub headers: HashMap<String, String>,
    }

    impl RecordedRequest {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .get(&name.to_ascii_lowercase())
                .map(String::as_str)
        }
    }

    pub struct RegistryState {
        pub blobs: HashMap<String, HashMap<String, Vec<u8>>>,
        pub manifests: HashMap<String, HashMap<String, Vec<u8>>>,
        pub manifest_types: HashMap<(String, String), String>,
        pub referrers_supported: bool,
        pub require_bearer: bool,
        pub token: String,
        pub expected_basic: Option<String>,
        pub token_requests: usize,
        pub issued_tokens: usize,
        pub requests: Vec<RecordedRequest>,
        pub fail_next: Vec<(String, String, u16)>,
        pub blob_uploads: usize,
        pub blob_mounts: usize,
        pub served_bytes: u64,
        pub range_requests: usize,
        upload_seq: usize,
    }

    impl Default for RegistryState {
        fn default() -> Self {
            Self {
                blobs: HashMap::new(),
                manifests: HashMap::new(),
                manifest_types: HashMap::new(),
                referrers_supported: true,
                require_bearer: false,
                token: "limnifs-test-token".to_owned(),
                expected_basic: None,
                token_requests: 0,
                issued_tokens: 0,
                requests: Vec::new(),
                fail_next: Vec::new(),
                blob_uploads: 0,
                blob_mounts: 0,
                served_bytes: 0,
                range_requests: 0,
                upload_seq: 0,
            }
        }
    }

    pub struct MockRegistry {
        pub addr: SocketAddr,
        pub state: Arc<Mutex<RegistryState>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockRegistry {
        pub fn start(configure: impl FnOnce(&mut RegistryState)) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock registry");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("local addr");
            let mut state = RegistryState::default();
            configure(&mut state);
            let state = Arc::new(Mutex::new(state));
            let stop = Arc::new(AtomicBool::new(false));
            let thread_stop = Arc::clone(&stop);
            let thread_state = Arc::clone(&state);
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                            serve_connection(stream, addr, &thread_state);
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
                state,
                stop,
                handle: Some(handle),
            }
        }

        pub fn host(&self) -> String {
            format!("127.0.0.1:{}", self.addr.port())
        }

        pub fn reference(&self, repo: &str, tag: &str) -> String {
            format!("{}/{repo}:{tag}", self.host())
        }

        pub fn with_state<T>(&self, f: impl FnOnce(&RegistryState) -> T) -> T {
            let state = self.state.lock().expect("state lock");
            f(&state)
        }

        pub fn with_state_mut<T>(&self, f: impl FnOnce(&mut RegistryState) -> T) -> T {
            let mut state = self.state.lock().expect("state lock");
            f(&mut state)
        }
    }

    impl Drop for MockRegistry {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve_connection(stream: TcpStream, addr: SocketAddr, state: &Arc<Mutex<RegistryState>>) {
        let Ok(clone) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(clone);
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let target = parts.next().unwrap_or("").to_owned();
        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                break;
            }
            if let Some((key, value)) = line.split_once(':') {
                headers.insert(key.trim().to_ascii_lowercase(), value.trim().to_owned());
            }
        }
        let content_length: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if content_length > 64 * 1024 * 1024 {
            return;
        }
        let mut body = vec![0u8; content_length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let request = RecordedRequest {
            method: method.clone(),
            target,
            headers,
        };
        let response = {
            let mut guard = state.lock().expect("state lock");
            guard.requests.push(request.clone());
            route(&mut guard, addr, &request, &body)
        };
        let mut out = stream;
        let (status, response_headers, response_body) = response;
        let mut head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            reason(status),
            response_body.len()
        );
        for (key, value) in &response_headers {
            let _ = write!(head, "{key}: {value}\r\n");
        }
        head.push_str("\r\n");
        let _ = out.write_all(head.as_bytes());
        if method != "HEAD" {
            let _ = out.write_all(&response_body);
        }
        let _ = out.flush();
    }

    fn reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            201 => "Created",
            202 => "Accepted",
            206 => "Partial Content",
            400 => "Bad Request",
            401 => "Unauthorized",
            404 => "Not Found",
            405 => "Method Not Allowed",
            416 => "Range Not Satisfiable",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            _ => "Status",
        }
    }

    fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(char::from(DIGITS[usize::from(byte >> 4)]));
            out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        out
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex(&Sha256::digest(bytes))
    }

    fn percent_decode(text: &str) -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hi = u8::from_str_radix(&text[i + 1..i + 2], 16).unwrap_or(0);
                let lo = u8::from_str_radix(&text[i + 2..i + 3], 16).unwrap_or(0);
                out.push((hi << 4) | lo);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn parse_query(query: &str) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for part in query.split('&') {
            if part.is_empty() {
                continue;
            }
            let (key, value) = match part.split_once('=') {
                Some((k, v)) => (k, v),
                None => (part, ""),
            };
            out.insert(percent_decode(key), percent_decode(value));
        }
        out
    }

    fn parse_range(header: &str, total: u64) -> Option<(u64, u64)> {
        let rest = header.strip_prefix("bytes=")?;
        let (start_str, end_str) = rest.split_once('-')?;
        let start: u64 = start_str.parse().ok()?;
        let end: u64 = end_str.parse().ok()?;
        if total == 0 || start >= total || end < start {
            return None;
        }
        Some((start, end.min(total - 1)))
    }

    fn bearer_gate(
        state: &RegistryState,
        addr: SocketAddr,
        request: &RecordedRequest,
    ) -> Option<Response> {
        if !state.require_bearer {
            return None;
        }
        let expected = format!("Bearer {}", state.token);
        if request.header("authorization") == Some(expected.as_str()) {
            return None;
        }
        let challenge = format!(
            "Bearer realm=\"http://{addr}/token\",service=\"limnifs-test\",scope=\"repository:limnifs-test:pull,push\""
        );
        Some((
            401,
            vec![("WWW-Authenticate".to_owned(), challenge)],
            b"unauthorized".to_vec(),
        ))
    }

    fn build_referrers(state: &RegistryState, repo: &str, digest: &str) -> String {
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut descriptors = Vec::new();
        if let Some(map) = state.manifests.get(repo) {
            for bytes in map.values() {
                let manifest_digest = format!("sha256:{}", sha256_hex(bytes));
                if !seen.insert(manifest_digest.clone()) {
                    continue;
                }
                let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else {
                    continue;
                };
                if value["subject"]["digest"].as_str() != Some(digest) {
                    continue;
                }
                let mut descriptor = serde_json::json!({
                    "mediaType": value["mediaType"].as_str().unwrap_or("application/vnd.oci.image.manifest.v1+json"),
                    "digest": manifest_digest,
                    "size": bytes.len(),
                });
                if let Some(artifact_type) = value["artifactType"].as_str() {
                    descriptor["artifactType"] =
                        serde_json::Value::String(artifact_type.to_owned());
                }
                descriptors.push(descriptor);
            }
        }
        serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": descriptors,
        })
        .to_string()
    }

    #[allow(clippy::too_many_lines)]
    fn route(
        state: &mut RegistryState,
        addr: SocketAddr,
        request: &RecordedRequest,
        body: &[u8],
    ) -> Response {
        if let Some(idx) = state.fail_next.iter().position(|(method, part, _)| {
            method == &request.method && request.target.contains(part.as_str())
        }) {
            let (_, _, status) = state.fail_next.remove(idx);
            return (
                status,
                vec![],
                format!("injected failure {status}").into_bytes(),
            );
        }
        let (path, query) = match request.target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (request.target.as_str(), ""),
        };
        if path == "/token" {
            state.token_requests += 1;
            let basic_ok = match &state.expected_basic {
                Some(expected) => request.header("authorization") == Some(expected.as_str()),
                None => true,
            };
            if state.require_bearer && !basic_ok {
                return (
                    401,
                    vec![(
                        "WWW-Authenticate".to_owned(),
                        "Basic realm=\"limnifs-test\"".to_owned(),
                    )],
                    b"unauthorized".to_vec(),
                );
            }
            state.issued_tokens += 1;
            let token = state.token.clone();
            return (
                200,
                vec![("Content-Type".to_owned(), "application/json".to_owned())],
                format!("{{\"token\":\"{token}\"}}").into_bytes(),
            );
        }
        if path == "/v2/" || path == "/v2" {
            if let Some(response) = bearer_gate(state, addr, request) {
                return response;
            }
            return (
                200,
                vec![("Content-Type".to_owned(), "application/json".to_owned())],
                b"{}".to_vec(),
            );
        }
        if !path.starts_with("/v2/") {
            return (404, vec![], b"not found".to_vec());
        }
        if let Some(response) = bearer_gate(state, addr, request) {
            return response;
        }
        let repo_start = "/v2/".len();

        if request.method == "POST" && path.ends_with("/blobs/uploads/") {
            let repo = &path[repo_start..path.len() - "/blobs/uploads/".len()];
            let params = parse_query(query);
            if let (Some(mount), Some(from)) = (params.get("mount"), params.get("from")) {
                let available = state
                    .blobs
                    .get(from)
                    .and_then(|blobs| blobs.get(mount))
                    .cloned();
                if let Some(bytes) = available {
                    state
                        .blobs
                        .entry(repo.to_owned())
                        .or_default()
                        .insert(mount.clone(), bytes);
                    state.blob_mounts += 1;
                    return (
                        201,
                        vec![
                            ("Location".to_owned(), format!("/v2/{repo}/blobs/{mount}")),
                            ("Docker-Content-Digest".to_owned(), mount.clone()),
                        ],
                        vec![],
                    );
                }
            }
            state.upload_seq += 1;
            let id = format!("upload-{}", state.upload_seq);
            return (
                202,
                vec![(
                    "Location".to_owned(),
                    format!("/v2/{repo}/blobs/uploads/{id}?state=abc"),
                )],
                vec![],
            );
        }
        if request.method == "PUT" && path.contains("/blobs/uploads/") {
            let pos = path.find("/blobs/uploads/").expect("marker");
            let repo = &path[repo_start..pos];
            let params = parse_query(query);
            let Some(digest) = params.get("digest") else {
                return (400, vec![], b"missing digest".to_vec());
            };
            if sha256_hex(body) != digest.strip_prefix("sha256:").unwrap_or("") {
                return (400, vec![], b"digest mismatch".to_vec());
            }
            state
                .blobs
                .entry(repo.to_owned())
                .or_default()
                .insert(digest.clone(), body.to_vec());
            state.blob_uploads += 1;
            return (
                201,
                vec![
                    ("Location".to_owned(), format!("/v2/{repo}/blobs/{digest}")),
                    ("Docker-Content-Digest".to_owned(), digest.clone()),
                ],
                vec![],
            );
        }
        if request.method == "GET" {
            if let Some(pos) = path.find("/referrers/") {
                let repo = &path[repo_start..pos];
                let digest = percent_decode(&path[pos + "/referrers/".len()..]);
                if !state.referrers_supported {
                    return (404, vec![], b"referrers API unsupported".to_vec());
                }
                let index = build_referrers(state, repo, &digest);
                state.served_bytes += index.len() as u64;
                return (
                    200,
                    vec![(
                        "Content-Type".to_owned(),
                        "application/vnd.oci.image.index.v1+json".to_owned(),
                    )],
                    index.into_bytes(),
                );
            }
            if let Some(pos) = path.find("/manifests/") {
                let repo = &path[repo_start..pos];
                let reference = percent_decode(&path[pos + "/manifests/".len()..]);
                let Some(bytes) = state
                    .manifests
                    .get(repo)
                    .and_then(|map| map.get(&reference))
                    .cloned()
                else {
                    return (404, vec![], b"manifest unknown".to_vec());
                };
                let digest = format!("sha256:{}", sha256_hex(&bytes));
                let content_type = state
                    .manifest_types
                    .get(&(repo.to_owned(), digest.clone()))
                    .cloned()
                    .unwrap_or_else(|| "application/vnd.oci.image.manifest.v1+json".to_owned());
                state.served_bytes += bytes.len() as u64;
                return (
                    200,
                    vec![
                        ("Content-Type".to_owned(), content_type),
                        ("Docker-Content-Digest".to_owned(), digest),
                    ],
                    bytes,
                );
            }
            if let Some(pos) = path.find("/blobs/") {
                let repo = &path[repo_start..pos];
                let digest = percent_decode(&path[pos + "/blobs/".len()..]);
                let Some(bytes) = state
                    .blobs
                    .get(repo)
                    .and_then(|map| map.get(&digest))
                    .cloned()
                else {
                    return (404, vec![], b"blob unknown".to_vec());
                };
                if let Some(range) = request.header("range") {
                    state.range_requests += 1;
                    if let Some((start, end)) = parse_range(range, bytes.len() as u64) {
                        let slice = bytes[usize::try_from(start).expect("start fits usize")
                            ..=usize::try_from(end).expect("end fits usize")]
                            .to_vec();
                        state.served_bytes += slice.len() as u64;
                        return (
                            206,
                            vec![
                                (
                                    "Content-Range".to_owned(),
                                    format!("bytes {start}-{end}/{}", bytes.len()),
                                ),
                                (
                                    "Content-Type".to_owned(),
                                    "application/octet-stream".to_owned(),
                                ),
                            ],
                            slice,
                        );
                    }
                    return (416, vec![], vec![]);
                }
                state.served_bytes += bytes.len() as u64;
                return (
                    200,
                    vec![
                        (
                            "Content-Type".to_owned(),
                            "application/octet-stream".to_owned(),
                        ),
                        ("Docker-Content-Digest".to_owned(), digest),
                    ],
                    bytes,
                );
            }
        }
        if request.method == "HEAD" && path.contains("/blobs/") {
            let pos = path.find("/blobs/").expect("marker");
            let repo = &path[repo_start..pos];
            let digest = percent_decode(&path[pos + "/blobs/".len()..]);
            return match state.blobs.get(repo).and_then(|map| map.get(&digest)) {
                Some(_) => (
                    200,
                    vec![
                        (
                            "Content-Type".to_owned(),
                            "application/octet-stream".to_owned(),
                        ),
                        ("Docker-Content-Digest".to_owned(), digest),
                    ],
                    vec![],
                ),
                None => (404, vec![], vec![]),
            };
        }
        if request.method == "PUT" {
            if let Some(pos) = path.find("/manifests/") {
                let repo = &path[repo_start..pos];
                let reference = percent_decode(&path[pos + "/manifests/".len()..]);
                let digest = format!("sha256:{}", sha256_hex(body));
                if reference.starts_with("sha256:") && reference != digest {
                    return (400, vec![], b"manifest digest mismatch".to_vec());
                }
                let content_type = request
                    .header("content-type")
                    .unwrap_or("application/vnd.oci.image.manifest.v1+json")
                    .to_owned();
                let entry = state.manifests.entry(repo.to_owned()).or_default();
                entry.insert(digest.clone(), body.to_vec());
                if !reference.starts_with("sha256:") {
                    entry.insert(reference.clone(), body.to_vec());
                }
                state
                    .manifest_types
                    .insert((repo.to_owned(), digest.clone()), content_type);
                return (
                    201,
                    vec![("Docker-Content-Digest".to_owned(), digest)],
                    vec![],
                );
            }
        }
        (405, vec![], b"unsupported".to_vec())
    }
}

#[cfg(feature = "http")]
mod registry_tests {
    use super::mock::{MockRegistry, RegistryState, PASSWORD, USER};
    use super::*;
    use limnifs_core::oci::registry::{parse_reference, RegistryClient, RegistryConfig};

    fn basic(username: &str, password: &str) -> String {
        // Minimal base64 encoder for the Basic Authorization header.
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes = format!("{username}:{password}");
        let mut out = String::new();
        for chunk in bytes.as_bytes().chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(char::from(ALPHABET[((triple >> 18) & 0x3F) as usize]));
            out.push(char::from(ALPHABET[((triple >> 12) & 0x3F) as usize]));
            if chunk.len() > 1 {
                out.push(char::from(ALPHABET[((triple >> 6) & 0x3F) as usize]));
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(char::from(ALPHABET[(triple & 0x3F) as usize]));
            } else {
                out.push('=');
            }
        }
        format!("Basic {out}")
    }

    fn toc_manifest_in_repo(
        state: &RegistryState,
        repo: &str,
        subject_digest: &str,
    ) -> OciManifest {
        for bytes in state.manifests[repo].values() {
            let Ok(manifest) = OciManifest::from_json(bytes) else {
                continue;
            };
            if manifest.artifact_type.as_deref() == Some(MEDIA_TYPE_LIM_TOC)
                && manifest.subject.as_ref().map(|s| s.digest.as_str()) == Some(subject_digest)
            {
                return manifest;
            }
        }
        panic!("no TOC referrer manifest for subject {subject_digest} in {repo}");
    }

    /// Generate an Ed25519 keypair in `dir/keys` and sign an image
    /// provenance bundle for `image` at `<image>.sigstore.json`.
    /// Returns the bundle bytes and the public key path.
    fn sign_provenance_bundle(
        image: &std::path::Path,
        dir: &std::path::Path,
    ) -> (Vec<u8>, PathBuf) {
        let keys = dir.join("keys");
        std::fs::create_dir_all(&keys).expect("keys dir");
        let out = run(&["sign-keygen", "--out-dir", keys.to_str().unwrap()]);
        assert_success(&out, "sign-keygen");
        let bundle = dir.join(format!(
            "{}.sigstore.json",
            image.file_name().expect("file name").to_string_lossy()
        ));
        let out = run_with_env(
            &[
                "provenance",
                image.to_str().unwrap(),
                "--sign-key",
                keys.join("signing.pem").to_str().unwrap(),
                "--out",
                bundle.to_str().unwrap(),
            ],
            &[("SOURCE_DATE_EPOCH", Some("1700000000"))],
        );
        assert_success(&out, "provenance");
        let bytes = std::fs::read(&bundle).expect("bundle bytes");
        (bytes, keys.join("signing-pub.pem"))
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn push_pull_round_trip_with_referrer_and_toc() {
        // External metadata sidecar exercises the metadata layer path.
        let fx = CliFixture::new("pushpull", true);
        let reg = MockRegistry::start(|_| {});
        let reference = reg.reference("limnifs/test", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
        ]);
        assert_success(&out, "push");
        let stdout = stdout_string(&out);
        assert!(stdout.contains("pushed"), "got: {stdout}");
        assert!(
            stdout.contains("registry referrers API"),
            "referrer registered through the referrers API: {stdout}"
        );
        assert!(stdout.contains("uploaded"), "got: {stdout}");

        // Inspect the pushed artifact in the mock registry state.
        let manifest_bytes = reg.with_state(|s| s.manifests["limnifs/test"]["v1"].clone());
        let manifest = OciManifest::from_json(&manifest_bytes).expect("pushed manifest");
        assert_eq!(
            manifest.artifact_type.as_deref(),
            Some(MEDIA_TYPE_LIM_MANIFEST)
        );
        let manifest_digest = sha256_digest(&manifest_bytes);
        assert!(
            manifest
                .layers
                .iter()
                .any(|l| l.media_type == MEDIA_TYPE_LIM_MANIFEST),
            "the .lim manifest layer is present"
        );
        assert!(
            manifest
                .layers
                .iter()
                .any(|l| l.media_type == MEDIA_TYPE_LIM_SLAB),
            "slab layers are present"
        );
        assert!(
            manifest
                .layers
                .iter()
                .any(|l| l.media_type == MEDIA_TYPE_LIM_METADATA),
            "external metadata layer is present"
        );
        let toc_digest = manifest
            .annotations
            .get(ANNOTATION_TOC_DIGEST)
            .expect("toc digest annotation")
            .clone();
        let toc_manifest =
            reg.with_state(|s| toc_manifest_in_repo(s, "limnifs/test", &manifest_digest));
        assert_eq!(
            toc_manifest.artifact_type.as_deref(),
            Some(MEDIA_TYPE_LIM_TOC)
        );
        assert_eq!(toc_manifest.layers[0].digest, toc_digest);
        let toc_manifest_bytes = serde_json::to_vec(&toc_manifest).expect("serialize");
        assert!(
            reg.with_state(
                |s| s.manifests["limnifs/test"].contains_key(&sha256_digest(&toc_manifest_bytes))
            ),
            "TOC referrer manifest stored by digest"
        );

        // Pull back and verify everything.
        let dest = fx.dir.join("pulled");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull");
        let stdout = stdout_string(&out);
        assert!(stdout.contains("via referrers API"), "got: {stdout}");
        assert_image_dir_matches(&fx, &dest);
        let toc_bytes = std::fs::read(dest.join("toc.json")).expect("pulled toc");
        assert_eq!(sha256_digest(&toc_bytes), toc_digest);
        let toc = toc_from_bytes(&toc_bytes);
        assert_eq!(toc.format, TOC_FORMAT);
        assert!(toc.file("/big.txt").is_some());
        assert_eq!(
            std::fs::read(dest.join("toc.json")).expect("toc"),
            reg.with_state(|s| s.blobs["limnifs/test"][&toc_digest].clone())
        );

        // The pulled image verifies deeply and reads via the CLI.
        let out = run(&["verify", dest.join("image.lim").to_str().unwrap(), "--deep"]);
        assert_success(&out, "verify --deep");
        let out = run(&["cat", dest.join("image.lim").to_str().unwrap(), "/big.txt"]);
        assert_success(&out, "cat");
        assert_eq!(out.stdout, fx.source("/big.txt"));

        // Pull by manifest digest.
        let digest_reference = format!("{}/limnifs/test@{manifest_digest}", reg.host());
        let dest_digest = fx.dir.join("pulled-digest");
        let out = run(&[
            "pull",
            &digest_reference,
            "--dest",
            dest_digest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull by digest");
        assert_image_dir_matches(&fx, &dest_digest);

        // --no-toc skips the TOC sidecar.
        let dest_notoc = fx.dir.join("pulled-notoc");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest_notoc.to_str().unwrap(),
            "--plain-http",
            "--no-toc",
        ]);
        assert_success(&out, "pull --no-toc");
        assert!(!dest_notoc.join("toc.json").exists());
        assert!(dest_notoc.join("image.lim").is_file());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn push_with_attestation_attaches_sigstore_referrer() {
        use limnifs_core::oci_referrer::{
            OciReferrerManifest, OCI_EMPTY_CONFIG_BYTES, OCI_EMPTY_CONFIG_DIGEST,
            OCI_IMAGE_MANIFEST_MEDIA_TYPE,
        };
        use limnifs_core::provenance::SIGSTORE_BUNDLE_MEDIA_TYPE_V03;
        use limnifs_core::provenance::{sha256_hex, SigstoreJsonBundle};

        let fx = CliFixture::new("attest", false);
        let (bundle_bytes, pubkey) = sign_provenance_bundle(&fx.image, &fx.dir);
        let bundle_path = fx.dir.join("image.lim.sigstore.json");
        assert_eq!(
            std::fs::read(&bundle_path).expect("bundle is <image>.sigstore.json"),
            bundle_bytes
        );

        let reg = MockRegistry::start(|_| {});
        let reference = reg.reference("attest/repo", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--with-attestation",
            bundle_path.to_str().unwrap(),
        ]);
        assert_success(&out, "push --with-attestation");
        let stdout = stdout_string(&out);
        assert!(
            stdout.contains("attestation referrers: registry referrers API"),
            "got: {stdout}"
        );

        // The pushed OCI image manifest and its .lim manifest layer.
        let manifest_bytes = reg.with_state(|s| s.manifests["attest/repo"]["v1"].clone());
        let image_digest = sha256_digest(&manifest_bytes);
        let image_manifest = OciManifest::from_json(&manifest_bytes).expect("image manifest");
        let lim_layer = image_manifest
            .layers
            .iter()
            .find(|l| l.media_type == MEDIA_TYPE_LIM_MANIFEST)
            .expect(".lim manifest layer")
            .clone();
        let lim_file_bytes = std::fs::read(&fx.image).expect(".lim manifest file");
        let lim_file_digest = sha256_digest(&lim_file_bytes);
        assert_eq!(
            lim_layer.digest, lim_file_digest,
            "the .lim layer blob is the .lim manifest file"
        );

        // The Sigstore referrer manifest: artifactType = bundle media
        // type, subject = the OCI image manifest (digest + size), one
        // layer = the bundle blob.
        let (referrer_digest, referrer_bytes) = reg.with_state(|s| {
            for (digest, bytes) in &s.manifests["attest/repo"] {
                let Ok(manifest) = OciReferrerManifest::from_json_bytes(bytes) else {
                    continue;
                };
                if manifest.artifact_type == SIGSTORE_BUNDLE_MEDIA_TYPE_V03 {
                    return (digest.clone(), bytes.clone());
                }
            }
            panic!("no Sigstore referrer manifest in attest/repo");
        });
        assert_eq!(referrer_digest, sha256_digest(&referrer_bytes));
        let referrer =
            OciReferrerManifest::from_json_bytes(&referrer_bytes).expect("referrer manifest");
        assert_eq!(referrer.artifact_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);
        assert_eq!(
            referrer.subject.digest, image_digest,
            "referrer subject is the pushed OCI image manifest digest"
        );
        assert_eq!(referrer.subject.media_type, OCI_IMAGE_MANIFEST_MEDIA_TYPE);
        assert_eq!(referrer.subject.size, manifest_bytes.len() as u64);
        assert_eq!(referrer.layers.len(), 1);
        assert_eq!(
            referrer.layers[0].media_type,
            SIGSTORE_BUNDLE_MEDIA_TYPE_V03
        );
        assert_eq!(referrer.layers[0].digest, sha256_digest(&bundle_bytes));
        assert_eq!(referrer.layers[0].size, bundle_bytes.len() as u64);
        assert_eq!(referrer.config.digest, OCI_EMPTY_CONFIG_DIGEST);
        assert_eq!(
            referrer.config.media_type,
            limnifs_core::oci::MEDIA_TYPE_OCI_EMPTY_CONFIG
        );
        assert_eq!(referrer.config.size, 2);

        // The bundle's in-toto statement subject is the .lim manifest
        // (layer 0) digest — the image file that was signed.
        let bundle =
            SigstoreJsonBundle::from_json(std::str::from_utf8(&bundle_bytes).expect("bundle utf8"))
                .expect("bundle parses");
        let statement = bundle.statement_payload().expect("statement");
        assert_eq!(
            statement.subject[0]
                .digest
                .get("sha256")
                .map(String::as_str),
            Some(sha256_hex(&lim_file_bytes).as_str()),
            "statement subject sha256 = .lim layer digest"
        );
        assert_eq!(
            bundle.media_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
            "bundle media type names the referrer artifactType"
        );

        // The bundle blob, the empty OCI config blob and the TOC blob
        // are all in the repository.
        let toc_digest = image_manifest
            .annotations
            .get(ANNOTATION_TOC_DIGEST)
            .expect("toc digest annotation")
            .clone();
        reg.with_state(|s| {
            let blobs = &s.blobs["attest/repo"];
            assert_eq!(
                blobs.get(&sha256_digest(&bundle_bytes)).map(Vec::as_slice),
                Some(bundle_bytes.as_slice()),
                "bundle blob stored under its sha256"
            );
            assert_eq!(
                blobs.get(OCI_EMPTY_CONFIG_DIGEST).map(Vec::as_slice),
                Some(OCI_EMPTY_CONFIG_BYTES),
                "OCI 1.1 empty config blob stored"
            );
            assert!(blobs.contains_key(&toc_digest), "TOC blob stored");
        });

        // The referrers API lists both referrers of the image manifest:
        // the TOC and the Sigstore attestation.
        let client = RegistryClient::new(RegistryConfig {
            plain_http: true,
            ..RegistryConfig::default()
        });
        let parsed = parse_reference(&reference, true).expect("reference");
        let index = client
            .referrers(&parsed, &image_digest)
            .expect("referrers request")
            .expect("referrers API supported");
        let attestation_entry = index
            .manifests
            .iter()
            .find(|d| d.artifact_type.as_deref() == Some(SIGSTORE_BUNDLE_MEDIA_TYPE_V03))
            .expect("attestation referrer listed by the referrers API");
        assert_eq!(attestation_entry.digest, referrer_digest);
        assert_eq!(
            attestation_entry.media_type,
            limnifs_core::oci::MEDIA_TYPE_OCI_MANIFEST
        );
        assert_eq!(attestation_entry.size, referrer_bytes.len() as u64);
        assert!(
            index
                .manifests
                .iter()
                .any(|d| d.artifact_type.as_deref() == Some(MEDIA_TYPE_LIM_TOC)),
            "TOC referrer still listed"
        );

        // The local bundle verifies against the image + public key.
        let out = run(&[
            "verify-provenance",
            bundle_path.to_str().unwrap(),
            fx.image.to_str().unwrap(),
            "--pubkey",
            pubkey.to_str().unwrap(),
        ]);
        assert_success(&out, "verify-provenance");

        // The image still pulls cleanly: the attestation referrer is
        // not mistaken for the TOC referrer.
        let dest = fx.dir.join("pulled");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull with attestation referrer");
        assert!(stdout_string(&out).contains("via referrers API"));
        assert_image_dir_matches(&fx, &dest);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn push_with_attestation_uses_referrer_tag_fallback() {
        use limnifs_core::oci_referrer::OciReferrerManifest;
        use limnifs_core::provenance::SIGSTORE_BUNDLE_MEDIA_TYPE_V03;

        let fx = CliFixture::new("attest-fallback", false);
        let (bundle_bytes, _pubkey) = sign_provenance_bundle(&fx.image, &fx.dir);
        let bundle_path = fx.dir.join("image.lim.sigstore.json");
        let reg = MockRegistry::start(|s| s.referrers_supported = false);
        let reference = reg.reference("attest-fallback/repo", "v1");
        // `--bundle` is the documented alias of `--with-attestation`.
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--bundle",
            bundle_path.to_str().unwrap(),
        ]);
        assert_success(&out, "push --bundle without referrers API");
        let stdout = stdout_string(&out);
        assert!(
            stdout.contains("referrers:     fallback tag sha256-"),
            "TOC fallback tag: {stdout}"
        );
        assert!(
            stdout.contains("attestation referrers: fallback tag sha256-"),
            "attestation fallback tag: {stdout}"
        );

        let manifest_bytes = reg.with_state(|s| s.manifests["attest-fallback/repo"]["v1"].clone());
        let image_digest = sha256_digest(&manifest_bytes);
        let tag = format!(
            "sha256-{}",
            image_digest.strip_prefix("sha256:").expect("prefix")
        );
        let index_bytes = reg.with_state(|s| s.manifests["attest-fallback/repo"][&tag].clone());
        let index = OciIndex::from_json(&index_bytes).expect("fallback index");
        // One fallback tag index carries both referrers: the TOC
        // descriptor (written by the image push) and the attestation
        // descriptor appended by the attestation push.
        assert_eq!(index.manifests.len(), 2, "index: {:?}", index.manifests);
        assert!(
            index
                .manifests
                .iter()
                .any(|d| d.artifact_type.as_deref() == Some(MEDIA_TYPE_LIM_TOC)),
            "TOC descriptor survives in the fallback index"
        );
        let attestation = index
            .manifests
            .iter()
            .find(|d| d.artifact_type.as_deref() == Some(SIGSTORE_BUNDLE_MEDIA_TYPE_V03))
            .expect("attestation descriptor in the fallback index");
        assert_eq!(
            attestation.media_type,
            limnifs_core::oci::MEDIA_TYPE_OCI_MANIFEST
        );
        let referrer_bytes =
            reg.with_state(|s| s.manifests["attest-fallback/repo"][&attestation.digest].clone());
        assert_eq!(sha256_digest(&referrer_bytes), attestation.digest);
        assert_eq!(attestation.size, referrer_bytes.len() as u64);
        let referrer =
            OciReferrerManifest::from_json_bytes(&referrer_bytes).expect("referrer manifest");
        assert_eq!(referrer.subject.digest, image_digest);
        assert_eq!(
            referrer.layers[0].digest,
            sha256_digest(&bundle_bytes),
            "referrer layer digest binds the pushed bundle bytes"
        );

        // The image still pulls through the same fallback tag (the
        // TOC descriptor is still found next to the attestation one).
        let dest = fx.dir.join("pulled");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull via referrer tag");
        assert!(
            stdout_string(&out).contains("via referrer tag"),
            "got: {}",
            stdout_string(&out)
        );
        assert_image_dir_matches(&fx, &dest);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn push_with_attestation_refuses_tampered_or_mismatched_bundle() {
        use limnifs_core::provenance::{base64_decode, base64_encode, SigstoreJsonBundle};

        let fx = CliFixture::new("attest-tamper", false);
        let reg = MockRegistry::start(|_| {});
        let reference = reg.reference("attest-tamper/repo", "v1");
        let repo_is_empty = || {
            reg.with_state(|s| {
                s.manifests
                    .get("attest-tamper/repo")
                    .is_none_or(std::collections::HashMap::is_empty)
                    && s.blobs
                        .get("attest-tamper/repo")
                        .is_none_or(std::collections::HashMap::is_empty)
            })
        };

        // 1. Malformed JSON fails closed before any upload.
        let malformed = fx.dir.join("malformed.json");
        std::fs::write(&malformed, b"{not json").expect("write malformed");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--with-attestation",
            malformed.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "malformed bundle must fail push");
        let err = stderr_string(&out);
        assert!(err.contains("bundle JSON"), "got: {err}");
        assert!(repo_is_empty(), "nothing is pushed on a bad bundle");

        // 2. A valid bundle signed for a different image: the statement
        //    subject does not match the .lim manifest being pushed.
        let other_src = fx.dir.join("other-src");
        std::fs::create_dir_all(&other_src).expect("other src");
        std::fs::write(other_src.join("different.txt"), b"another image\n").expect("write other");
        let other_image = fx.dir.join("other.lim");
        let out = run(&[
            "limn",
            other_src.to_str().unwrap(),
            other_image.to_str().unwrap(),
        ]);
        assert_success(&out, "limn other image");
        let (_other_bundle, _other_pub) = sign_provenance_bundle(&other_image, &fx.dir);
        let other_bundle = fx.dir.join("other.lim.sigstore.json");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--with-attestation",
            other_bundle.to_str().unwrap(),
        ]);
        assert!(
            !out.status.success(),
            "bundle for another image must fail push"
        );
        let err = stderr_string(&out);
        assert!(err.contains("subject does not match"), "got: {err}");
        assert!(repo_is_empty(), "nothing is pushed on a subject mismatch");

        // 3. A bundle with the statement payload tampered in place (the
        //    subject sha256 rewritten) fails the same binding check.
        let (good_bytes, pubkey) = sign_provenance_bundle(&fx.image, &fx.dir);
        let good_bundle = fx.dir.join("image.lim.sigstore.json");
        let mut value: serde_json::Value =
            serde_json::from_slice(&good_bytes).expect("bundle JSON value");
        let payload_b64 = value["dsseEnvelope"]["payload"]
            .as_str()
            .expect("dsse payload")
            .to_owned();
        let payload = base64_decode(&payload_b64).expect("payload base64");
        let mut statement: serde_json::Value =
            serde_json::from_slice(&payload).expect("statement JSON");
        statement["subject"][0]["digest"]["sha256"] = serde_json::Value::String("0".repeat(64));
        value["dsseEnvelope"]["payload"] =
            serde_json::Value::String(base64_encode(&serde_json::to_vec(&statement).unwrap()));
        let tampered = fx.dir.join("tampered.sigstore.json");
        std::fs::write(&tampered, serde_json::to_vec(&value).unwrap()).expect("write tampered");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--with-attestation",
            tampered.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "tampered payload must fail push");
        let err = stderr_string(&out);
        assert!(err.contains("subject does not match"), "got: {err}");
        assert!(repo_is_empty(), "nothing is pushed on a tampered payload");

        // 4. A structurally broken bundle (missing dsseEnvelope) fails.
        let mut broken: serde_json::Value =
            serde_json::from_slice(&good_bytes).expect("bundle JSON value");
        broken
            .as_object_mut()
            .expect("object")
            .remove("dsseEnvelope");
        let broken_path = fx.dir.join("broken.sigstore.json");
        std::fs::write(&broken_path, serde_json::to_vec(&broken).unwrap()).expect("write broken");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--with-attestation",
            broken_path.to_str().unwrap(),
        ]);
        assert!(!out.status.success(), "bundle without DSSE must fail push");
        assert!(
            stderr_string(&out).contains("dsseEnvelope"),
            "got: {}",
            stderr_string(&out)
        );
        assert!(repo_is_empty(), "nothing is pushed on a broken bundle");

        // 5. After a good push, the referrer manifest's layer digest
        //    binds the stored bundle bytes: tampering the stored blob
        //    breaks the digest, and verifying the tampered bytes fails.
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--with-attestation",
            good_bundle.to_str().unwrap(),
        ]);
        assert_success(&out, "push with valid attestation");
        let bundle_digest = sha256_digest(&good_bytes);
        reg.with_state_mut(|s| {
            let blob = s
                .blobs
                .get_mut("attest-tamper/repo")
                .expect("repo blobs")
                .get_mut(&bundle_digest)
                .expect("bundle blob");
            blob[0] ^= 0xff;
        });
        let stored = reg.with_state(|s| s.blobs["attest-tamper/repo"][&bundle_digest].clone());
        assert_ne!(
            sha256_digest(&stored),
            bundle_digest,
            "tampered stored bundle no longer matches the referrer layer digest"
        );
        let tampered_file = fx.dir.join("stored-tampered.json");
        std::fs::write(&tampered_file, &stored).expect("write stored tampered");
        let out = run(&[
            "verify-provenance",
            tampered_file.to_str().unwrap(),
            fx.image.to_str().unwrap(),
            "--pubkey",
            pubkey.to_str().unwrap(),
        ]);
        assert!(
            !out.status.success(),
            "verification of tampered bundle bytes must fail"
        );

        // The untouched bundle still parses as the Sigstore bundle that
        // was pushed.
        let parsed =
            SigstoreJsonBundle::from_json(std::str::from_utf8(&good_bytes).expect("bundle utf8"))
                .expect("good bundle parses");
        assert!(parsed.dsse_envelope.is_some());
    }

    #[test]
    fn push_dedups_existing_blobs_and_mounts_from_source_repo() {
        let fx = CliFixture::new("dedup", false);
        let reg = MockRegistry::start(|_| {});
        let r1 = reg.reference("a/t", "v1");
        let out = run(&["push", fx.image.to_str().unwrap(), &r1, "--plain-http"]);
        assert_success(&out, "first push");
        let (u1, m1) = reg.with_state(|s| (s.blob_uploads, s.blob_mounts));
        assert!(u1 > 0, "first push uploads blobs");
        assert_eq!(m1, 0);

        // Second push to the same repo: every blob is already present.
        let out = run(&["push", fx.image.to_str().unwrap(), &r1, "--plain-http"]);
        assert_success(&out, "second push");
        let stdout = stdout_string(&out);
        assert!(stdout.contains("0 uploaded"), "got: {stdout}");
        assert!(stdout.contains("already present"), "got: {stdout}");
        let (u2, m2) = reg.with_state(|s| (s.blob_uploads, s.blob_mounts));
        assert_eq!(u2, u1, "dedup: no blob re-uploaded");
        assert_eq!(m2, m1);

        // Push to a second repo with --mount-from a/t: blobs are mounted.
        let r2 = reg.reference("b/t", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &r2,
            "--plain-http",
            "--mount-from",
            "a/t",
        ]);
        assert_success(&out, "mount push");
        let stdout = stdout_string(&out);
        assert!(stdout.contains("mounted"), "got: {stdout}");
        assert!(stdout.contains("0 uploaded"), "got: {stdout}");
        let (u3, m3) = reg.with_state(|s| (s.blob_uploads, s.blob_mounts));
        assert_eq!(u3, u2, "mount avoids uploads");
        assert!(m3 > m2, "cross-repository mount used");

        // The mounted repo pulls cleanly.
        let dest = fx.dir.join("mounted-pull");
        let out = run(&[
            "pull",
            &r2,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull mounted repo");
        assert_image_dir_matches(&fx, &dest);
    }

    #[test]
    fn bearer_auth_challenge_flow_and_static_token() {
        let fx = CliFixture::new("auth", false);
        let reg = MockRegistry::start(|s| {
            s.require_bearer = true;
            s.token = "token-abc-123".to_owned();
            s.expected_basic = Some(basic(USER, PASSWORD));
        });
        let reference = reg.reference("auth/repo", "v1");

        // No credentials: the anonymous challenge has no token endpoint
        // credentials; the token endpoint rejects the anonymous request.
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
        ]);
        assert!(!out.status.success(), "anonymous push must fail");
        let err = stderr_string(&out);
        assert!(
            err.contains("LIMNI_REGISTRY_USERNAME") || err.contains("token"),
            "got: {err}"
        );

        // Wrong password: the token endpoint rejects the Basic credentials.
        let out = run_with_env(
            &[
                "push",
                fx.image.to_str().unwrap(),
                &reference,
                "--plain-http",
            ],
            &[
                ("LIMNI_REGISTRY_USERNAME", Some(USER)),
                ("LIMNI_REGISTRY_PASSWORD", Some("wrong-password")),
            ],
        );
        assert!(!out.status.success(), "wrong password must fail");
        assert!(
            stderr_string(&out).contains("credentials rejected")
                || stderr_string(&out).contains("401"),
            "got: {}",
            stderr_string(&out)
        );

        // Correct credentials: token endpoint issues a bearer token and
        // the retried /v2 requests carry it.
        let out = run_with_env(
            &[
                "push",
                fx.image.to_str().unwrap(),
                &reference,
                "--plain-http",
            ],
            &[
                ("LIMNI_REGISTRY_USERNAME", Some(USER)),
                ("LIMNI_REGISTRY_PASSWORD", Some(PASSWORD)),
            ],
        );
        assert_success(&out, "bearer push");
        let (token_requests, issued) = reg.with_state(|s| (s.token_requests, s.issued_tokens));
        assert!(token_requests >= 1, "token endpoint queried");
        assert!(issued >= 1, "token issued");
        let bearer_requests = reg.with_state(|s| {
            s.requests
                .iter()
                .filter(|r| r.header("authorization") == Some("Bearer token-abc-123"))
                .count()
        });
        assert!(bearer_requests > 0, "requests carry the bearer token");

        // Pull with credentials (fresh process → fresh token exchange).
        let dest = fx.dir.join("pulled");
        let out = run_with_env(
            &[
                "pull",
                &reference,
                "--dest",
                dest.to_str().unwrap(),
                "--plain-http",
            ],
            &[
                ("LIMNI_REGISTRY_USERNAME", Some(USER)),
                ("LIMNI_REGISTRY_PASSWORD", Some(PASSWORD)),
            ],
        );
        assert_success(&out, "bearer pull");
        assert_image_dir_matches(&fx, &dest);

        // Static token: LIMNI_REGISTRY_TOKEN is sent directly, no token
        // endpoint call.
        let reg2 = MockRegistry::start(|s| {
            s.require_bearer = true;
            s.token = "static-token-xyz".to_owned();
        });
        let reference2 = reg2.reference("static/repo", "v1");
        let out = run_with_env(
            &[
                "push",
                fx.image.to_str().unwrap(),
                &reference2,
                "--plain-http",
            ],
            &[("LIMNI_REGISTRY_TOKEN", Some("static-token-xyz"))],
        );
        assert_success(&out, "static-token push");
        assert_eq!(
            reg2.with_state(|s| s.token_requests),
            0,
            "static token needs no token endpoint"
        );
    }

    #[test]
    fn transient_failures_are_retried() {
        let fx = CliFixture::new("retry", false);
        let reg = MockRegistry::start(|s| {
            s.fail_next
                .push(("PUT".to_owned(), "/manifests/v1".to_owned(), 503));
            s.fail_next
                .push(("POST".to_owned(), "/blobs/uploads/".to_owned(), 502));
        });
        let reference = reg.reference("retry/repo", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
        ]);
        assert_success(&out, "push with transient failures");
        let manifest_puts = reg.with_state(|s| {
            s.requests
                .iter()
                .filter(|r| r.method == "PUT" && r.target.ends_with("/manifests/v1"))
                .count()
        });
        assert!(
            manifest_puts >= 2,
            "manifest PUT retried, saw {manifest_puts}"
        );
        let upload_posts = reg.with_state(|s| {
            s.requests
                .iter()
                .filter(|r| r.method == "POST" && r.target.ends_with("/blobs/uploads/"))
                .count()
        });
        assert!(upload_posts >= 2, "upload POST retried, saw {upload_posts}");

        // Pull with a transient 500 on a blob fetch: the retry recovers.
        reg.with_state_mut(|s| {
            s.fail_next
                .push(("GET".to_owned(), "/blobs/sha256:".to_owned(), 500));
        });
        let dest = fx.dir.join("pulled");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull with transient failure");
        assert_image_dir_matches(&fx, &dest);
    }

    #[test]
    fn referrer_tag_schema_and_annotation_fallbacks() {
        let fx = CliFixture::new("fallback", false);
        let reg = MockRegistry::start(|s| s.referrers_supported = false);
        let reference = reg.reference("fallback/repo", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
        ]);
        assert_success(&out, "push without referrers API");
        let stdout = stdout_string(&out);
        assert!(stdout.contains("fallback tag sha256-"), "got: {stdout}");

        let (tag, index_bytes) = reg.with_state(|s| {
            let map = &s.manifests["fallback/repo"];
            let tag = map
                .keys()
                .find(|k| k.starts_with("sha256-"))
                .cloned()
                .expect("sha256-<hex> fallback tag");
            let bytes = map[&tag].clone();
            (tag, bytes)
        });
        let index = OciIndex::from_json(&index_bytes).expect("fallback index");
        assert!(
            index
                .manifests
                .iter()
                .any(|d| d.artifact_type.as_deref() == Some(MEDIA_TYPE_LIM_TOC)),
            "fallback index lists the TOC referrer descriptor"
        );

        // Pull: no referrers API → referrer tag schema supplies the TOC.
        let dest = fx.dir.join("pulled-tag");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull via referrer tag");
        assert!(
            stdout_string(&out).contains("via referrer tag"),
            "got: {}",
            stdout_string(&out)
        );
        assert!(dest.join("toc.json").is_file());
        assert_image_dir_matches(&fx, &dest);

        // Drop the fallback tag: the manifest annotation still carries
        // the TOC digest, so the sidecar form resolves it.
        reg.with_state_mut(|s| {
            s.manifests
                .get_mut("fallback/repo")
                .expect("repo manifests")
                .remove(&tag);
        });
        let dest2 = fx.dir.join("pulled-annotation");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest2.to_str().unwrap(),
            "--plain-http",
        ]);
        assert_success(&out, "pull via annotation");
        assert!(
            stdout_string(&out).contains("via annotation"),
            "got: {}",
            stdout_string(&out)
        );
        assert!(dest2.join("toc.json").is_file());
        assert_image_dir_matches(&fx, &dest2);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pull_fails_closed_on_tampered_blobs_toc_and_oversize() {
        let fx = CliFixture::new("tamper", false);
        let reg = MockRegistry::start(|_| {});
        let reference = reg.reference("tamper/repo", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
        ]);
        assert_success(&out, "push");

        let manifest_bytes = reg.with_state(|s| s.manifests["tamper/repo"]["v1"].clone());
        let manifest = OciManifest::from_json(&manifest_bytes).expect("manifest");
        let slab_layer = manifest
            .layers
            .iter()
            .find(|l| l.media_type == MEDIA_TYPE_LIM_SLAB)
            .expect("slab layer")
            .clone();
        let toc_digest = manifest
            .annotations
            .get(ANNOTATION_TOC_DIGEST)
            .expect("toc annotation")
            .clone();

        // Corrupt the slab blob; pull must fail digest verification.
        reg.with_state_mut(|s| {
            let bytes = s
                .blobs
                .get_mut("tamper/repo")
                .expect("repo blobs")
                .get_mut(&slab_layer.digest)
                .expect("slab blob");
            bytes[0] ^= 0xff;
        });
        let dest = fx.dir.join("bad-slab");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert!(!out.status.success(), "tampered slab blob must fail");
        let err = stderr_string(&out);
        assert!(err.contains("digest mismatch"), "got: {err}");
        assert!(
            !dest.join("image.lim").exists(),
            "nothing is materialized on a failed pull"
        );

        // Restore the slab, corrupt the TOC blob.
        reg.with_state_mut(|s| {
            let bytes = s
                .blobs
                .get_mut("tamper/repo")
                .expect("repo blobs")
                .get_mut(&slab_layer.digest)
                .expect("slab blob");
            bytes[0] ^= 0xff;
            let toc = s
                .blobs
                .get_mut("tamper/repo")
                .expect("repo blobs")
                .get_mut(&toc_digest)
                .expect("toc blob");
            toc[0] ^= 0xff;
        });
        let dest = fx.dir.join("bad-toc");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
        ]);
        assert!(!out.status.success(), "tampered TOC blob must fail");
        assert!(
            stderr_string(&out).contains("digest mismatch"),
            "got: {}",
            stderr_string(&out)
        );

        // Restore, then pull under a tiny blob size cap: fails closed.
        reg.with_state_mut(|s| {
            let toc = s
                .blobs
                .get_mut("tamper/repo")
                .expect("repo blobs")
                .get_mut(&toc_digest)
                .expect("toc blob");
            toc[0] ^= 0xff;
        });
        let dest = fx.dir.join("too-small");
        let out = run(&[
            "pull",
            &reference,
            "--dest",
            dest.to_str().unwrap(),
            "--plain-http",
            "--max-blob-bytes",
            "16",
        ]);
        assert!(!out.status.success(), "oversize blob must fail closed");
        let err = stderr_string(&out);
        assert!(
            err.contains("exceeds") && err.contains("blob"),
            "expected a size-cap error, got: {err}"
        );
    }

    #[test]
    fn lazy_read_over_oci_blob_ranges_verifies_each_window() {
        let fx = CliFixture::new("lazy", false);
        let reg = MockRegistry::start(|_| {});
        let reference_str = reg.reference("lazy/repo", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference_str,
            "--plain-http",
        ]);
        assert_success(&out, "push");

        // Library client: pull the artifact metadata + TOC, then fetch
        // only the covering drop windows from the slab blob with Range
        // requests. The TOC reader verifies every window against its
        // DropId.
        let client = RegistryClient::new(RegistryConfig {
            plain_http: true,
            ..RegistryConfig::default()
        });
        let reference = parse_reference(&reference_str, true).expect("reference");

        // Eager path: pull every blob (what `limni pull` transfers).
        let eager_before = reg.with_state(|s| (s.served_bytes, s.requests.len()));
        let eager_start = std::time::Instant::now();
        let _eager = client.pull(&reference).expect("client pull");
        let eager_elapsed = eager_start.elapsed();
        let eager_after = reg.with_state(|s| (s.served_bytes, s.requests.len()));
        let eager_bytes = eager_after.0 - eager_before.0;
        let eager_requests = eager_after.1 - eager_before.1;

        // Lazy path: fetch only the OCI manifest + TOC blob, then the
        // covering drop windows of one file via Range requests. Every
        // window is verified against its DropId by the TOC reader.
        let lazy_before = reg.with_state(|s| (s.served_bytes, s.requests.len(), s.range_requests));
        let lazy_start = std::time::Instant::now();
        let lazy = client.pull_toc(&reference).expect("pull_toc");
        let toc_attachment = lazy.toc.as_ref().expect("TOC attachment");
        let toc = toc_from_bytes(&toc_attachment.bytes);
        assert_eq!(toc.root, lazy.root);
        let slab_name = toc.slabs[0].name.clone();
        let slab_digest = lazy
            .slab(&slab_name)
            .expect("slab descriptor")
            .digest
            .clone();
        let got = limnifs_core::toc::read_file(&toc, "/big.txt", &mut |_toc, drop| {
            client
                .get_blob_range(&reference, &slab_digest, drop.offset, drop.length)
                .map_err(|e| limnifs_core::CoreError::Corrupt {
                    reason: e.to_string(),
                })
        })
        .expect("lazy read via OCI blob ranges");
        let lazy_elapsed = lazy_start.elapsed();
        let lazy_after = reg.with_state(|s| (s.served_bytes, s.requests.len(), s.range_requests));
        assert_eq!(got, fx.source("/big.txt"), "lazy OCI read byte-exact");
        let lazy_bytes = lazy_after.0 - lazy_before.0;
        let lazy_requests = lazy_after.1 - lazy_before.1;
        assert!(lazy_after.2 > lazy_before.2, "range requests were used");
        let file = toc.file("/big.txt").expect("file");
        let drops: HashSet<u32> = file.slices.iter().map(|s| s.drop).collect();
        let drop_bytes: u64 = drops.iter().map(|&i| toc.drops[i as usize].length).sum();
        assert!(
            lazy_bytes >= drop_bytes,
            "lazy read served at least the covering drop windows"
        );
        println!(
            "oc-bench: lazy_bytes={lazy_bytes} drop_bytes={drop_bytes} toc_blob={} manifests_and_refs={} lazy_requests={lazy_requests} eager_bytes={eager_bytes} eager_requests={eager_requests} lazy_ms={} eager_ms={}",
            toc_attachment.bytes.len(),
            lazy_bytes - drop_bytes,
            lazy_elapsed.as_millis(),
            eager_elapsed.as_millis()
        );
    }

    /// Manual OCI lazy-pull bench against a real image directory (e.g.
    /// the `python` corpus image): set `LIMNIFS_OCI_BENCH_DIR` to an
    /// image dir (`image.lim` + sidecars), optionally
    /// `LIMNIFS_OCI_BENCH_FILES` (`:`-separated paths), and run with
    /// `--ignored --nocapture`. Pushes the artifact into the in-process
    /// mock registry, then measures the eager pull and the lazy
    /// first-file read (`pull_toc` + `get_blob_range` + TOC reader).
    #[ignore = "manual OCI lazy-pull bench: set LIMNIFS_OCI_BENCH_DIR to an image dir"] // TODO.impl/659-oci-lazy-pull.md
    #[test]
    #[allow(clippy::too_many_lines)]
    fn oci_cli_lazy_pull_bench() {
        let Ok(dir) = std::env::var("LIMNIFS_OCI_BENCH_DIR") else {
            eprintln!("LIMNIFS_OCI_BENCH_DIR not set; skipping");
            return;
        };
        let image = std::path::PathBuf::from(dir).join("image.lim");
        let reg = MockRegistry::start(|_| {});
        let reference_str = reg.reference("bench/python", "v1");
        let out = run(&[
            "push",
            image.to_str().expect("image path"),
            &reference_str,
            "--plain-http",
        ]);
        assert_success(&out, "bench push");

        let client = RegistryClient::new(RegistryConfig {
            plain_http: true,
            ..RegistryConfig::default()
        });
        let reference = parse_reference(&reference_str, true).expect("reference");

        // Eager pull (what `limni pull` transfers): every blob.
        let before = reg.with_state(|s| (s.served_bytes, s.requests.len()));
        let start = std::time::Instant::now();
        let pulled = client.pull(&reference).expect("eager pull");
        let eager_elapsed = start.elapsed();
        let after = reg.with_state(|s| (s.served_bytes, s.requests.len()));
        let blob_bytes: u64 = pulled
            .lim
            .blobs
            .iter()
            .map(|b| b.bytes.len() as u64)
            .sum::<u64>()
            + pulled.toc.as_ref().map_or(0, |t| t.bytes.len() as u64);
        let toc_attachment = pulled
            .toc
            .as_ref()
            .expect("TOC attachment after eager pull");
        let parsed = toc_from_bytes(&toc_attachment.bytes);
        println!(
            "oci-cli-bench: eager bytes={} requests={} elapsed_ms={} blob_bytes={} toc_blob={} files={} drops={} slabs={} root={}",
            after.0 - before.0,
            after.1 - before.1,
            eager_elapsed.as_millis(),
            blob_bytes,
            toc_attachment.bytes.len(),
            parsed.files.len(),
            parsed.drops.len(),
            parsed.slabs.len(),
            parsed.root
        );

        let mut targets: Vec<String> = std::env::var("LIMNIFS_OCI_BENCH_FILES")
            .map(|s| s.split(':').map(str::to_owned).collect())
            .unwrap_or_default();
        if targets.is_empty() {
            for candidate in [
                "/Python-3.12.0/Misc/svnmap.txt",
                "/Python-3.12.0/Parser/parser.c",
                "/Python-3.12.0/Tools/build/smelly.py",
            ] {
                if parsed.file(candidate).is_some() {
                    targets.push(candidate.to_owned());
                }
            }
        }
        if targets.is_empty() {
            let mut sized: Vec<&limnifs_core::toc::TocFile> =
                parsed.files.iter().filter(|f| !f.inline).collect();
            sized.sort_by_key(|f| std::cmp::Reverse(f.size));
            targets = sized.into_iter().take(3).map(|f| f.path.clone()).collect();
        }
        for path in targets {
            let before = reg.with_state(|s| (s.served_bytes, s.requests.len(), s.range_requests));
            let start = std::time::Instant::now();
            let lazy = client.pull_toc(&reference).expect("pull_toc");
            let toc_attachment = lazy.toc.as_ref().expect("toc attachment");
            let toc = toc_from_bytes(&toc_attachment.bytes);
            let Some(file) = toc.file(&path).cloned() else {
                println!("oci-cli-bench: file {path} not in TOC");
                continue;
            };
            let mut read = |_toc: &limnifs_core::toc::Toc,
                            drop: &limnifs_core::toc::TocDrop|
             -> Result<Vec<u8>, limnifs_core::CoreError> {
                let slab_name = &toc.slabs[drop.slab as usize].name;
                let descriptor =
                    lazy.slab(slab_name)
                        .ok_or_else(|| limnifs_core::CoreError::Corrupt {
                            reason: format!("no slab layer descriptor for {slab_name}"),
                        })?;
                client
                    .get_blob_range(&reference, &descriptor.digest, drop.offset, drop.length)
                    .map_err(|e| limnifs_core::CoreError::Corrupt {
                        reason: e.to_string(),
                    })
            };
            let got = limnifs_core::toc::read_file(&toc, &path, &mut read).expect("lazy read");
            let elapsed = start.elapsed();
            let after = reg.with_state(|s| (s.served_bytes, s.requests.len(), s.range_requests));
            assert_eq!(got.len() as u64, file.size);
            let drops: HashSet<u32> = file.slices.iter().map(|s| s.drop).collect();
            let drop_bytes: u64 = drops.iter().map(|&i| toc.drops[i as usize].length).sum();
            let total = after.0 - before.0;
            println!(
                "oci-cli-bench: file {path} size={} slices={} drops={} lazy_bytes={} drop_bytes={} toc_blob={} manifests_and_refs={} requests={} range_requests={} elapsed_ms={}",
                file.size,
                file.slices.len(),
                drops.len(),
                total,
                drop_bytes,
                toc_attachment.bytes.len(),
                total - drop_bytes,
                after.1 - before.1,
                after.2 - before.2,
                elapsed.as_millis()
            );
        }
    }

    #[cfg(feature = "s3-auth")]
    #[test]
    fn sigv4_signed_registry_requests() {
        let fx = CliFixture::new("sigv4", false);
        let reg = MockRegistry::start(|_| {});
        let reference = reg.reference("sigv4/repo", "v1");
        let envs: [(&str, Option<&str>); 5] = [
            ("LIMNI_REGISTRY_SIGV4", Some("1")),
            ("AWS_ACCESS_KEY_ID", Some("AKIAEXAMPLE")),
            ("AWS_SECRET_ACCESS_KEY", Some("secret-key-example")),
            ("AWS_REGION", Some("us-east-1")),
            ("LIMNI_REGISTRY_SIGV4_SERVICE", Some("execute-api")),
        ];
        let out = run_with_env(
            &[
                "push",
                fx.image.to_str().unwrap(),
                &reference,
                "--plain-http",
            ],
            &envs,
        );
        assert_success(&out, "sigv4 push");
        let signed = reg.with_state(|s| {
            s.requests
                .iter()
                .filter(|r| {
                    r.header("authorization")
                        .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 "))
                        && r.header("x-amz-date").is_some()
                        && r.header("x-amz-content-sha256").is_some()
                })
                .count()
        });
        assert!(signed > 0, "requests carry SigV4 headers");
        let credential_scope = reg.with_state(|s| {
            s.requests.iter().any(|r| {
                r.header("authorization").is_some_and(|a| {
                    a.contains("Credential=AKIAEXAMPLE/") && a.contains("/execute-api/aws4_request")
                })
            })
        });
        assert!(
            credential_scope,
            "credential scope carries the configured service"
        );

        let dest = fx.dir.join("pulled");
        let out = run_with_env(
            &[
                "pull",
                &reference,
                "--dest",
                dest.to_str().unwrap(),
                "--plain-http",
            ],
            &envs,
        );
        assert_success(&out, "sigv4 pull");
        assert_image_dir_matches(&fx, &dest);
    }

    #[cfg(not(feature = "s3-auth"))]
    #[test]
    fn sigv4_env_needs_the_s3_auth_feature() {
        let fx = CliFixture::new("sigv4-noauth", false);
        let out = run_with_env(
            &[
                "push",
                fx.image.to_str().unwrap(),
                "127.0.0.1:1/x/y:v1",
                "--plain-http",
            ],
            &[("LIMNI_REGISTRY_SIGV4", Some("1"))],
        );
        assert!(!out.status.success());
        assert!(
            stderr_string(&out).contains("s3-auth"),
            "got: {}",
            stderr_string(&out)
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn push_with_sbom_attaches_signed_sbom_referrer() {
        use limnifs_core::oci_referrer::OciReferrerManifest;
        use limnifs_core::provenance::SIGSTORE_BUNDLE_MEDIA_TYPE_V03;

        let fx = CliFixture::new("sbom-push", false);
        let keys = fx.dir.join("sbom-keys");
        std::fs::create_dir_all(&keys).expect("keys");
        let out = run(&["sign-keygen", "--out-dir", keys.to_str().unwrap()]);
        assert_success(&out, "sign-keygen");
        let bundle_path = fx.dir.join("image.lim.sbom.sigstore.json");
        let out = run(&[
            "sbom",
            fx.image.to_str().unwrap(),
            "--format",
            "cyclonedx",
            "--sign-key",
            keys.join("signing.pem").to_str().unwrap(),
            "--out",
            bundle_path.to_str().unwrap(),
        ]);
        assert_success(&out, "sbom --sign-key");
        let bundle_bytes = std::fs::read(&bundle_path).expect("bundle bytes");

        let reg = MockRegistry::start(|_| {});
        let reference = reg.reference("sbom/repo", "v1");
        let out = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference,
            "--plain-http",
            "--with-sbom",
            bundle_path.to_str().unwrap(),
        ]);
        assert_success(&out, "push --with-sbom");
        let stdout = stdout_string(&out);
        assert!(stdout.contains("sbom referrer:"), "got: {stdout}");
        assert!(
            stdout.contains("predicateType https://cyclonedx.org/bom"),
            "got: {stdout}"
        );

        let manifest_bytes = reg.with_state(|s| s.manifests["sbom/repo"]["v1"].clone());
        let image_digest = sha256_digest(&manifest_bytes);
        let bundle_digest = sha256_digest(&bundle_bytes);
        let (referrer_digest, referrer_bytes) = reg.with_state(|s| {
            for (digest, bytes) in &s.manifests["sbom/repo"] {
                let Ok(manifest) = OciReferrerManifest::from_json_bytes(bytes) else {
                    continue;
                };
                if manifest.artifact_type == SIGSTORE_BUNDLE_MEDIA_TYPE_V03
                    && manifest
                        .layers
                        .iter()
                        .any(|layer| layer.digest == bundle_digest)
                {
                    return (digest.clone(), bytes.clone());
                }
            }
            panic!("no signed-SBOM referrer manifest in sbom/repo");
        });
        assert_eq!(referrer_digest, sha256_digest(&referrer_bytes));
        let referrer =
            OciReferrerManifest::from_json_bytes(&referrer_bytes).expect("referrer manifest");
        assert_eq!(referrer.artifact_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);
        assert_eq!(referrer.subject.digest, image_digest);
        assert_eq!(referrer.layers.len(), 1);
        assert_eq!(
            referrer.layers[0].media_type,
            SIGSTORE_BUNDLE_MEDIA_TYPE_V03
        );
        assert_eq!(referrer.layers[0].digest, bundle_digest);
        assert_eq!(referrer.layers[0].size, bundle_bytes.len() as u64);
        reg.with_state(|s| {
            assert_eq!(
                s.blobs["sbom/repo"].get(&bundle_digest).map(Vec::as_slice),
                Some(bundle_bytes.as_slice()),
                "signed SBOM bundle blob stored under its sha256"
            );
        });
        let client = RegistryClient::new(RegistryConfig {
            plain_http: true,
            ..RegistryConfig::default()
        });
        let parsed = parse_reference(&reference, true).expect("reference");
        let index = client
            .referrers(&parsed, &image_digest)
            .expect("referrers request")
            .expect("referrers API supported");
        assert!(
            index
                .manifests
                .iter()
                .any(|d| d.artifact_type.as_deref() == Some(SIGSTORE_BUNDLE_MEDIA_TYPE_V03)),
            "signed SBOM referrer listed by the referrers API"
        );
        // The bundle verifies against the image + public key with the
        // CycloneDX predicate type.
        let out = run(&[
            "verify-provenance",
            bundle_path.to_str().unwrap(),
            fx.image.to_str().unwrap(),
            "--pubkey",
            keys.join("signing-pub.pem").to_str().unwrap(),
            "--predicate-type",
            "https://cyclonedx.org/bom",
        ]);
        assert_success(&out, "verify-provenance sbom bundle");

        // A provenance bundle (wrong predicateType) is refused by
        // --with-sbom before anything is uploaded.
        let (prov_bytes, _pubkey) = sign_provenance_bundle(&fx.image, &fx.dir);
        let prov_path = fx.dir.join("image.lim.sigstore.json");
        std::fs::write(&prov_path, &prov_bytes).expect("write provenance bundle");
        let reg2 = MockRegistry::start(|_| {});
        let reference2 = reg2.reference("sbom/bad", "v1");
        let bad = run(&[
            "push",
            fx.image.to_str().unwrap(),
            &reference2,
            "--plain-http",
            "--with-sbom",
            prov_path.to_str().unwrap(),
        ]);
        assert!(
            !bad.status.success(),
            "--with-sbom accepted a provenance bundle"
        );
        assert!(
            stderr_string(&bad).contains("predicateType"),
            "got: {}",
            stderr_string(&bad)
        );
        assert!(
            reg2.with_state(|s| s.requests.is_empty()),
            "rejected --with-sbom must fail before any upload"
        );
    }
}
