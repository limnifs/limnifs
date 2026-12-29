//! Manifest-only (network-first) CLI checks: `limni verify` and
//! `limni inspect` work on the manifest alone, and `verify --deep`
//! reports the remote slab requirement cleanly.
//!
//! The manifest's slab locators point at an HTTP URL that is never
//! served — these commands must not fetch slab bytes.
use std::path::{Path, PathBuf};

use limnifs_core::locator::local_sidecar_name;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    ManifestCursor, SLAB_INDEX_SECTION_VERSION,
};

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

/// Scratch directory removed when the fixture drops.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "limni-manifest-only-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.subsec_nanos())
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

/// Build a manifest-only image directory: image.lim plus (only when
/// the writer emitted one) the metadata sidecar; no slab sidecars.
fn manifest_only_image(tag: &str) -> (TempDir, PathBuf) {
    let src = TempDir::new(&format!("{tag}-src"));
    std::fs::write(src.path().join("a.txt"), b"hello manifest-only world").expect("write a");
    std::fs::write(src.path().join("b.txt"), vec![b'x'; 40 * 1024]).expect("write b");
    let artifact = limnifs_write::write_directory(src.path()).expect("pack");
    assert!(!artifact.slabs.is_empty(), "fixture must produce a slab");

    let remote_manifest = rewrite_slab_locators(&artifact.bytes, |uri| {
        let name = local_sidecar_name(uri).expect("writer emits flat file: locators");
        // Port 9 (discard) is never served: these commands must not
        // touch the network for the manifest alone.
        format!("http://127.0.0.1:9/{name}")
    });
    let dir = TempDir::new(tag);
    let manifest_path = dir.path().join("image.lim");
    std::fs::write(&manifest_path, &remote_manifest).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(dir.path().join(name), &sidecar.bytes).expect("metadata sidecar");
    }
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat slab locator");
        assert!(
            !dir.path().join(name).exists(),
            "manifest-only dir has no slabs"
        );
    }
    (dir, manifest_path)
}

fn limni() -> String {
    std::env::var("CARGO_BIN_EXE_limni").expect("limni binary path")
}

#[test]
fn verify_and_inspect_work_on_the_manifest_alone() {
    let (_dir, image) = manifest_only_image("vi");
    let img = image.to_str().expect("utf8 path");

    let verify = std::process::Command::new(limni())
        .args(["verify", img, "--json"])
        .output()
        .expect("spawn verify");
    assert!(
        verify.status.success(),
        "verify on manifest-only image failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("verify --json is valid JSON");
    assert!(
        v["slab_index_entries"].as_u64().unwrap_or(0) >= 1,
        "verify should report the slab index ({v})"
    );

    let inspect = std::process::Command::new(limni())
        .args(["inspect", img, "--json"])
        .output()
        .expect("spawn inspect");
    assert!(
        inspect.status.success(),
        "inspect on manifest-only image failed: {}",
        String::from_utf8_lossy(&inspect.stderr)
    );
    let v: serde_json::Value =
        serde_json::from_slice(&inspect.stdout).expect("inspect --json is valid JSON");
    let slabs = v["slabs"].as_array().expect("slabs array");
    assert_eq!(slabs.len(), 1);
    assert!(
        slabs[0]["file"].is_null(),
        "remote slab has no local file: {v}"
    );

    let human = std::process::Command::new(limni())
        .args(["inspect", img])
        .output()
        .expect("spawn inspect");
    assert!(human.status.success());
    let stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        stdout.contains("remote locator") && stdout.contains("http://127.0.0.1:9/"),
        "inspect should name the remote locator: {stdout}"
    );
}

#[test]
fn verify_deep_reports_the_remote_requirement_cleanly() {
    let (_dir, image) = manifest_only_image("deep");
    let img = image.to_str().expect("utf8 path");

    let deep = std::process::Command::new(limni())
        .args(["verify", img, "--deep"])
        .output()
        .expect("spawn verify --deep");
    assert!(
        !deep.status.success(),
        "verify --deep must not claim success without slab bytes"
    );
    let stderr = String::from_utf8_lossy(&deep.stderr);
    assert!(
        stderr.contains("verify --deep needs the slab bytes"),
        "deep verify should explain the remote requirement: {stderr}"
    );
    assert!(
        stderr.contains("http://127.0.0.1:9/"),
        "deep verify should name the remote locator: {stderr}"
    );
    assert!(
        stderr.contains("plain `limni verify` works on the manifest alone"),
        "deep verify should point at the manifest-alone check: {stderr}"
    );
    assert!(
        stderr.contains("--remote"),
        "deep verify should point at --remote as the network-first path: {stderr}"
    );
}

#[test]
fn verify_deep_remote_selects_the_remote_path_only_with_remote() {
    let (_dir, image) = manifest_only_image("deep-remote");
    let img = image.to_str().expect("utf8 path");

    let deep = std::process::Command::new(limni())
        .args(["verify", img, "--deep", "--remote"])
        .output()
        .expect("spawn verify --deep --remote");
    assert!(
        !deep.status.success(),
        "verify --deep --remote must not claim success against an unserved locator"
    );
    let stderr = String::from_utf8_lossy(&deep.stderr);
    assert!(
        !stderr.contains("verify --deep needs the slab bytes"),
        "the local-sidecar refusal must not fire when --remote is given: {stderr}"
    );
    #[cfg(not(feature = "http"))]
    assert!(
        stderr.contains("built without the `http` feature"),
        "a build without http should name the missing feature: {stderr}"
    );
    #[cfg(feature = "http")]
    assert!(
        !stderr.contains("built without the `http` feature"),
        "an http build should attempt the remote slabs: {stderr}"
    );
}

#[test]
fn limn_slab_uri_prefix_and_manifest_only_emit_remote_locators() {
    let src = TempDir::new("prefix-src");
    std::fs::write(src.path().join("a.bin"), vec![b'z'; 48 * 1024]).expect("write a");
    let out = TempDir::new("prefix-out");
    let img = out.path().join("image.lim");

    let output = std::process::Command::new(limni())
        .args([
            "limn",
            "--slab-uri-prefix",
            "http://127.0.0.1:9/slabs",
            "--manifest-only",
            src.path().to_str().expect("utf8"),
            img.to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn limn");
    assert!(
        output.status.success(),
        "limn failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Only the manifest sits in the output directory — no slab sidecar.
    let files: Vec<String> = std::fs::read_dir(out.path())
        .expect("read out dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, vec!["image.lim".to_owned()], "manifest-only output");

    // Every slab-index entry carries the local `file:` locator first
    // and the remote URL second; the manifest root still verifies.
    let manifest = std::fs::read(&img).expect("manifest bytes");
    let mut cursor = ManifestCursor::new(&manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("metadata reference");
    let index = parse_slab_index(&mut cursor).expect("slab index");
    assert!(!index.entries.is_empty(), "fixture must have slabs");
    for entry in &index.entries {
        assert_eq!(entry.locators.len(), 2, "{entry:?}");
        let local = local_sidecar_name(&entry.locators[0].uri).expect("local locator first");
        assert_eq!(
            entry.locators[1].uri,
            format!("http://127.0.0.1:9/slabs/{local}")
        );
    }
    let report = limnifs_core::verify::manifest_root(&manifest).expect("manifest walk");
    assert_eq!(report.extra_bytes_remaining, 0);

    let verify = std::process::Command::new(limni())
        .args(["verify", img.to_str().expect("utf8"), "--json"])
        .output()
        .expect("spawn verify");
    assert!(
        verify.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // `inspect` reads the manifest alone and names the remote locator
    // (the local `file:` locator's sidecar is absent).
    let inspect = std::process::Command::new(limni())
        .args(["inspect", img.to_str().expect("utf8")])
        .output()
        .expect("spawn inspect");
    assert!(inspect.status.success(), "inspect failed");
    let stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(
        stdout.contains("remote locator http://127.0.0.1:9/slabs/"),
        "inspect should name the remote locator: {stdout}"
    );
}

#[test]
fn limn_slab_uri_prefix_keeps_local_sidecars_without_manifest_only() {
    let src = TempDir::new("prefix-local-src");
    std::fs::write(src.path().join("a.bin"), vec![b'q'; 48 * 1024]).expect("write a");
    let out = TempDir::new("prefix-local-out");
    let img = out.path().join("image.lim");

    let output = std::process::Command::new(limni())
        .args([
            "limn",
            "--slab-uri-prefix",
            "s3://bucket/slabs",
            src.path().to_str().expect("utf8"),
            img.to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn limn");
    assert!(
        output.status.success(),
        "limn failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The slab sidecar was written next to the manifest and the local
    // copy still reads byte-exact through `limni cat`.
    let files: Vec<String> = std::fs::read_dir(out.path())
        .expect("read out dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        files.iter().any(|f| f.starts_with("slab-")),
        "local slab sidecar must be written: {files:?}"
    );
    let cat = std::process::Command::new(limni())
        .args(["cat", img.to_str().expect("utf8"), "/a.bin"])
        .output()
        .expect("spawn cat");
    assert!(cat.status.success(), "cat failed");
    assert_eq!(cat.stdout, vec![b'q'; 48 * 1024]);

    let manifest = std::fs::read(&img).expect("manifest bytes");
    let mut cursor = ManifestCursor::new(&manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("metadata reference");
    let index = parse_slab_index(&mut cursor).expect("slab index");
    for entry in &index.entries {
        assert_eq!(entry.locators.len(), 2, "{entry:?}");
        assert!(entry.locators[1].uri.starts_with("s3://bucket/slabs/slab-"));
    }
}

#[test]
fn manifest_only_without_slab_uri_prefix_is_rejected() {
    let src = TempDir::new("mo-noprefix-src");
    std::fs::write(src.path().join("a.bin"), vec![b'x'; 48 * 1024]).expect("write a");
    let out = TempDir::new("mo-noprefix-out");
    let img = out.path().join("image.lim");

    let output = std::process::Command::new(limni())
        .args([
            "limn",
            "--manifest-only",
            src.path().to_str().expect("utf8"),
            img.to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn limn");
    assert!(!output.status.success(), "--manifest-only alone must fail");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--manifest-only requires --slab-uri-prefix"),
        "got: {stderr}"
    );
    assert!(!img.exists(), "no manifest should be written");
}

// -------------------- limni export-manifest --------------------

#[test]
#[allow(clippy::too_many_lines)]
fn export_manifest_rewrites_locators_for_remote_serving() {
    let src_tree = TempDir::new("em-src-tree");
    std::fs::write(src_tree.path().join("big.bin"), vec![b'k'; 96 * 1024]).expect("big");
    std::fs::write(src_tree.path().join("small.txt"), b"inline").expect("small");
    // Force an external metadata sidecar (threshold compares the
    // compressed blob, so 1 byte externalizes it).
    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
    cfg.defaults.metadata_externalize_threshold = 1;
    let artifact = limnifs_write::write_directory_with_config(src_tree.path(), &cfg).expect("pack");
    assert!(!artifact.slabs.is_empty(), "fixture must produce a slab");
    let meta = artifact
        .metadata_sidecar
        .as_ref()
        .expect("metadata externalized");

    let src_dir = TempDir::new("em-src-img");
    let image = src_dir.path().join("image.lim");
    std::fs::write(&image, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat slab locator");
        std::fs::write(src_dir.path().join(name), &slab.bytes).expect("slab sidecar");
    }
    let meta_name = local_sidecar_name(&meta.locator)
        .expect("flat metadata locator")
        .to_owned();
    std::fs::write(src_dir.path().join(&meta_name), &meta.bytes).expect("metadata sidecar");

    let out_dir = TempDir::new("em-out");
    let out = out_dir.path().join("m.lim");
    let prefix = "http://127.0.0.1:9/slabs";
    let output = std::process::Command::new(limni())
        .args([
            "export-manifest",
            image.to_str().expect("utf8"),
            "--out",
            out.to_str().expect("utf8"),
            "--slab-uri-prefix",
            prefix,
        ])
        .output()
        .expect("spawn export-manifest");
    assert!(
        output.status.success(),
        "export-manifest failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The exported manifest is byte-identical to the writer's own
    // `rewrite_with_slab_uri_prefix` — the function the core
    // manifest-only read test (`network_first.rs`) reads byte-exact
    // over its local HTTP fixture — and the source image is untouched.
    let exported = std::fs::read(&out).expect("exported manifest");
    let (expected, expected_root) =
        limnifs_write::rewrite_with_slab_uri_prefix(&artifact.bytes, prefix)
            .expect("library rewrite");
    assert_eq!(
        exported, expected,
        "CLI export must match the library rewrite byte for byte"
    );
    assert_eq!(
        std::fs::read(&image).expect("source manifest"),
        artifact.bytes,
        "export must not touch the source image"
    );

    let mut cursor = ManifestCursor::new(&exported);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("metadata reference");
    let index = parse_slab_index(&mut cursor).expect("slab index");
    assert!(!index.entries.is_empty(), "fixture must have slabs");
    for entry in &index.entries {
        assert_eq!(entry.locators.len(), 2, "{entry:?}");
        let local = local_sidecar_name(&entry.locators[0].uri).expect("local locator first");
        assert_eq!(entry.locators[1].uri, format!("{prefix}/{local}"));
    }
    let report = limnifs_core::verify::manifest_root(&exported).expect("manifest walk");
    assert_eq!(report.extra_bytes_remaining, 0);
    assert_eq!(report.root, expected_root);

    // The output directory holds the manifest plus the copied metadata
    // sidecar (the reference stays valid) — never the slab sidecars.
    let files: Vec<String> = std::fs::read_dir(out_dir.path())
        .expect("read out dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    assert!(files.contains(&"m.lim".to_owned()), "{files:?}");
    assert!(
        files.contains(&meta_name),
        "metadata sidecar must be copied beside the export: {files:?}"
    );
    assert_eq!(
        std::fs::read(out_dir.path().join(&meta_name)).expect("copied metadata sidecar"),
        meta.bytes
    );
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat");
        assert!(
            !out_dir.path().join(name).exists(),
            "exported dir must hold no slab sidecars"
        );
    }

    // `limni verify` works on the exported manifest alone; `--deep`
    // reports the remote slab requirement cleanly.
    let verify = std::process::Command::new(limni())
        .args(["verify", out.to_str().expect("utf8"), "--json"])
        .output()
        .expect("spawn verify");
    assert!(
        verify.status.success(),
        "verify on exported manifest failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let v: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("verify --json is valid JSON");
    assert!(
        v["slab_index_entries"].as_u64().unwrap_or(0) >= 1,
        "verify should report the slab index ({v})"
    );

    let deep = std::process::Command::new(limni())
        .args(["verify", out.to_str().expect("utf8"), "--deep"])
        .output()
        .expect("spawn verify --deep");
    assert!(
        !deep.status.success(),
        "verify --deep must not claim success without slab bytes"
    );
    let stderr = String::from_utf8_lossy(&deep.stderr);
    assert!(
        stderr.contains("verify --deep needs the slab bytes"),
        "deep verify should explain the remote requirement: {stderr}"
    );
    assert!(
        stderr.contains(prefix),
        "deep verify should name the remote locator: {stderr}"
    );
    assert!(
        stderr.contains("plain `limni verify` works on the manifest alone"),
        "deep verify should point at the manifest-alone check: {stderr}"
    );

    // The source image still reads locally from its own sidecars.
    let cat = std::process::Command::new(limni())
        .args(["cat", image.to_str().expect("utf8"), "/big.bin"])
        .output()
        .expect("spawn cat");
    assert!(
        cat.status.success(),
        "cat on the source image failed: {}",
        String::from_utf8_lossy(&cat.stderr)
    );
    assert_eq!(cat.stdout, vec![b'k'; 96 * 1024]);
}

#[test]
fn export_manifest_rejects_an_image_with_no_slab_entries() {
    let src = TempDir::new("em-inline-src");
    std::fs::write(src.path().join("tiny.txt"), b"inline only").expect("tiny");
    let out_dir = TempDir::new("em-inline-out");
    let image = out_dir.path().join("image.lim");
    let limn = std::process::Command::new(limni())
        .args([
            "limn",
            src.path().to_str().expect("utf8"),
            image.to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn limn");
    assert!(
        limn.status.success(),
        "limn failed: {}",
        String::from_utf8_lossy(&limn.stderr)
    );

    let exported = out_dir.path().join("m.lim");
    let output = std::process::Command::new(limni())
        .args([
            "export-manifest",
            image.to_str().expect("utf8"),
            "--out",
            exported.to_str().expect("utf8"),
            "--slab-uri-prefix",
            "s3://bucket/slabs",
        ])
        .output()
        .expect("spawn export-manifest");
    assert!(
        !output.status.success(),
        "an inline-only image has no slab entries to point at a prefix"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("empty slab index"),
        "expected the empty-slab-index reason: {stderr}"
    );
    assert!(!exported.exists(), "no manifest should be written");
}

#[test]
fn export_manifest_requires_a_slab_uri_prefix() {
    let src = TempDir::new("em-noprefix-src");
    std::fs::write(src.path().join("a.bin"), vec![b'x'; 48 * 1024]).expect("write a");
    let out_dir = TempDir::new("em-noprefix-out");
    let image = out_dir.path().join("image.lim");
    let limn = std::process::Command::new(limni())
        .args([
            "limn",
            src.path().to_str().expect("utf8"),
            image.to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn limn");
    assert!(limn.status.success());

    let exported = out_dir.path().join("m.lim");
    let output = std::process::Command::new(limni())
        .args([
            "export-manifest",
            image.to_str().expect("utf8"),
            "--out",
            exported.to_str().expect("utf8"),
        ])
        .output()
        .expect("spawn export-manifest");
    assert!(
        !output.status.success(),
        "--slab-uri-prefix is required for export-manifest"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--slab-uri-prefix"),
        "clap should name the missing flag: {stderr}"
    );
}
