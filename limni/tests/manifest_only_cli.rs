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
}
