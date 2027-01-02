//! CLI end-to-end tests for #693: `OCFL` 1.1 and `BagIt` 1.0 export,
//! validation, tamper rejection, and import/round-trip byte exactness.

#![allow(clippy::doc_markdown)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use limnifs_core::read::{ImageReader, ReadConfig};
use serde_json::Value;

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limni-preservation-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("mkdir temp");
        Self(path)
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

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limni"))
        .args(args)
        .output()
        .expect("run limni")
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_fail(output: &Output, what: &str) {
    assert!(
        !output.status.success(),
        "{what} unexpectedly succeeded:\nstdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn fixture(work: &Path, tag: &str) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let src = work.join(format!("{tag}-src"));
    std::fs::create_dir_all(src.join("sub")).expect("mkdir sub");
    let files = vec![
        (
            "hello.txt".to_owned(),
            b"hello preservation world\n".to_vec(),
        ),
        (
            "sub/data.bin".to_owned(),
            (0..4096u32)
                .map(|i| u8::try_from(i % 251).expect("fits"))
                .collect(),
        ),
        ("empty.txt".to_owned(), Vec::new()),
    ];
    for (path, bytes) in &files {
        let target = src.join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(target, bytes).expect("write source");
    }
    let image = work.join(format!("{tag}.lim"));
    let out = run(&["limn", path_str(&src), path_str(&image)]);
    assert_ok(&out, "limn fixture");
    (image, files)
}

fn read_image_file(image: &Path, path: &str) -> Vec<u8> {
    let reader = ImageReader::open(image, ReadConfig::default()).expect("open image");
    let mut file = reader.file(path).expect("file");
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).expect("read file");
    bytes
}

fn assert_image_matches(image: &Path, files: &[(String, Vec<u8>)]) {
    for (path, expected) in files {
        assert_eq!(
            &read_image_file(image, &format!("/{path}")),
            expected,
            "{path} after round trip"
        );
    }
}

fn run_validator(kind: &str, package: &Path) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("scripts")
        .join("validate-ocfl-bagit.py");
    let output = match Command::new("python3")
        .arg(&script)
        .arg(kind)
        .arg(package)
        .output()
    {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("python3 not found; skipping standalone validator run");
            return;
        }
        Err(error) => panic!("run validation script: {error}"),
    };
    assert!(
        output.status.success(),
        "validation script {kind} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn sha256_hex(bytes: &[u8]) -> String {
    let (sha, _) = limnifs_core::sbom::file_hashes(bytes);
    sha
}

#[test]
fn ocfl_export_validate_import_round_trip() {
    let work = TempDir::new("ocfl");
    let (image, files) = fixture(work.path(), "ocfl");
    let ocfl = work.path().join("object");
    let out = run(&[
        "export-ocfl",
        path_str(&image),
        path_str(&ocfl),
        "--created",
        "2027-01-02T03:04:05Z",
        "--message",
        "initial preservation export",
    ]);
    assert_ok(&out, "export-ocfl");

    // OCFL 1.1 layout.
    assert_eq!(
        std::fs::read_to_string(ocfl.join("0=ocfl_object_1.1")).expect("declaration"),
        "ocfl_object_1.1\n"
    );
    let inventory_bytes = std::fs::read(ocfl.join("inventory.json")).expect("inventory");
    let inventory: Value = serde_json::from_slice(&inventory_bytes).expect("inventory JSON");
    assert!(
        inventory["id"]
            .as_str()
            .expect("id")
            .starts_with("urn:limnifs:"),
        "default id binds the ManifestRoot"
    );
    assert_eq!(inventory["type"], "https://ocfl.io/1.1/spec/#inventory");
    assert_eq!(inventory["digestAlgorithm"], "sha256");
    assert_eq!(inventory["head"], "v1");
    assert_eq!(
        inventory["versions"]["v1"]["created"],
        "2027-01-02T03:04:05Z"
    );
    assert_eq!(
        inventory["versions"]["v1"]["message"],
        "initial preservation export"
    );
    assert_eq!(
        std::fs::read(ocfl.join("v1/inventory.json")).expect("v1 inventory"),
        inventory_bytes
    );
    let inventory_sha =
        limnifs_core::preservation::sha256_file(&ocfl.join("inventory.json")).unwrap();
    assert_eq!(
        std::fs::read_to_string(ocfl.join("inventory.json.sha256")).unwrap(),
        format!("{inventory_sha}  inventory.json\n")
    );
    assert_eq!(
        std::fs::read_to_string(ocfl.join("v1/inventory.json.sha256")).unwrap(),
        format!("{inventory_sha}  inventory.json\n")
    );
    // Content tree + manifest digests + state logical paths.
    let hello_sha = sha256_hex(b"hello preservation world\n");
    assert_eq!(
        limnifs_core::preservation::sha256_file(&ocfl.join("v1/content/hello.txt")).unwrap(),
        hello_sha
    );
    let manifest = inventory["manifest"].as_object().expect("manifest");
    let entries = manifest
        .get(&hello_sha)
        .and_then(Value::as_array)
        .expect("manifest sha256 entry");
    assert_eq!(entries, &vec![Value::String("v1/content/hello.txt".into())]);
    let state = inventory["versions"]["v1"]["state"]
        .as_object()
        .expect("state");
    assert_eq!(
        state.get(&hello_sha).and_then(Value::as_array),
        Some(&vec![Value::String("hello.txt".into())])
    );
    // BLAKE3 fixity log carries per-logical-path digests.
    let log = std::fs::read_to_string(ocfl.join("logs/limnifs-blake3.txt")).expect("blake3 log");
    let (_, b3) = limnifs_core::sbom::file_hashes(b"hello preservation world\n");
    assert!(log.contains(&format!("{b3}  hello.txt\n")), "log: {log}");
    run_validator("ocfl", &ocfl);

    // Import via `limni import` (auto-detected OCFL) and via
    // `limni convert --ocfl`; content is byte-exact.
    let imported = work.path().join("imported.lim");
    let out = run(&["import", path_str(&ocfl), path_str(&imported)]);
    assert_ok(&out, "import ocfl");
    assert_image_matches(&imported, &files);
    let converted = work.path().join("converted.lim");
    let out = run(&["convert", "--ocfl", path_str(&ocfl), path_str(&converted)]);
    assert_ok(&out, "convert --ocfl");
    assert_image_matches(&converted, &files);
    let verify = run(&["verify", path_str(&imported), "--deep"]);
    assert_ok(&verify, "verify --deep imported ocfl image");

    // A tampered content file fails closed on import.
    std::fs::write(ocfl.join("v1/content/hello.txt"), b"tampered").expect("tamper");
    let bad = work.path().join("bad.lim");
    let out = run(&["import", path_str(&ocfl), path_str(&bad)]);
    assert_fail(&out, "import tampered ocfl");
    assert!(!bad.exists(), "failed import must not write an image");

    // Non-empty destination is refused.
    let non_empty = work.path().join("non-empty");
    std::fs::create_dir_all(&non_empty).unwrap();
    std::fs::write(non_empty.join("keep.txt"), b"keep").unwrap();
    let out = run(&["export-ocfl", path_str(&image), path_str(&non_empty)]);
    assert_fail(&out, "export-ocfl non-empty destination");
}

#[test]
fn bagit_export_validate_import_round_trip() {
    let work = TempDir::new("bagit");
    let (image, files) = fixture(work.path(), "bagit");
    let bag = work.path().join("bag");
    let out = run(&[
        "export-bagit",
        path_str(&image),
        path_str(&bag),
        "--created",
        "2027-01-02T03:04:05Z",
    ]);
    assert_ok(&out, "export-bagit");

    assert_eq!(
        std::fs::read_to_string(bag.join("bagit.txt")).unwrap(),
        "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"
    );
    let manifest = std::fs::read_to_string(bag.join("manifest-sha256.txt")).unwrap();
    assert!(manifest.contains(&format!(
        "{}  data/hello.txt",
        sha256_hex(b"hello preservation world\n")
    )));
    assert!(manifest.contains("  data/sub/data.bin\n"));
    assert!(manifest.contains("  data/empty.txt\n"));
    let tagmanifest = std::fs::read_to_string(bag.join("tagmanifest-sha256.txt")).unwrap();
    for tag in ["bagit.txt", "bag-info.txt", "manifest-sha256.txt"] {
        assert!(
            tagmanifest.contains(&format!("  {tag}\n")),
            "tagmanifest lists {tag}: {tagmanifest}"
        );
    }
    let info = std::fs::read_to_string(bag.join("bag-info.txt")).unwrap();
    assert!(info.contains("Bagging-Date: 2027-01-02\n"), "{info}");
    let expected_bytes: u64 = files.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    assert!(
        info.contains(&format!("Payload-Oxum: {expected_bytes}.3\n")),
        "{info}"
    );
    run_validator("bagit", &bag);

    let imported = work.path().join("imported.lim");
    let out = run(&["import", path_str(&bag), path_str(&imported)]);
    assert_ok(&out, "import bagit");
    assert_image_matches(&imported, &files);
    let converted = work.path().join("converted.lim");
    let out = run(&["convert", "--bagit", path_str(&bag), path_str(&converted)]);
    assert_ok(&out, "convert --bagit");
    assert_image_matches(&converted, &files);
    let verify = run(&["verify", path_str(&imported), "--deep"]);
    assert_ok(&verify, "verify --deep imported bagit image");

    // Tampered payload fails closed.
    std::fs::write(bag.join("data/hello.txt"), b"tampered").expect("tamper");
    let bad = work.path().join("bad.lim");
    let out = run(&["import", path_str(&bag), path_str(&bad)]);
    assert_fail(&out, "import tampered bagit");
    assert!(!bad.exists(), "failed import must not write an image");
}

#[test]
fn bagit_import_rejects_unlisted_payload_and_bad_tag() {
    let work = TempDir::new("bagit-bad");
    let (image, _files) = fixture(work.path(), "bagit-bad");
    let bag = work.path().join("bag");
    let out = run(&["export-bagit", path_str(&image), path_str(&bag)]);
    assert_ok(&out, "export-bagit");

    // Unlisted extra payload file.
    let extra = bag.join("data/extra.txt");
    std::fs::write(&extra, b"extra").unwrap();
    let bad = work.path().join("bad.lim");
    let out = run(&["import", path_str(&bag), path_str(&bad)]);
    assert_fail(&out, "import bagit with unlisted payload");
    std::fs::remove_file(&extra).unwrap();

    // Tampered tag file covered by tagmanifest.
    let info = bag.join("bag-info.txt");
    let original = std::fs::read(&info).unwrap();
    std::fs::write(&info, b"Bagging-Date: 2020-01-01\n").unwrap();
    let out = run(&["import", path_str(&bag), path_str(&bad)]);
    assert_fail(&out, "import bagit with tampered bag-info.txt");
    std::fs::write(&info, original).unwrap();

    // Unknown input format fails clearly.
    let unknown = work.path().join("unknown");
    std::fs::create_dir_all(&unknown).unwrap();
    let out = run(&["import", path_str(&unknown), path_str(&bad)]);
    assert_fail(&out, "import unknown package");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("neither an OCFL 1.1 object"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
