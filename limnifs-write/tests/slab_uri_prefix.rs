//! Remote slab-locator emission (#514): `WriteArtifact::with_slab_uri_prefix`
//! appends `<prefix>/<sidecar-name>` to every slab-index entry while
//! keeping the local `file:` locator first, and recomputes the
//! `ManifestRoot` (the slab-index section is hashed into it).

use std::path::{Path, PathBuf};

use limnifs_core::locator::local_sidecar_name;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    verify, ManifestCursor,
};
use limnifs_write::{write_directory_with_config, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-slab-uri-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn pseudorandom(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push((x >> 24) as u8);
    }
    out
}

fn slab_locators(manifest: &[u8]) -> Vec<Vec<String>> {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("metadata reference");
    let index = parse_slab_index(&mut cursor).expect("slab index");
    index
        .entries
        .iter()
        .map(|entry| entry.locators.iter().map(|l| l.uri.clone()).collect())
        .collect()
}

fn write_artifact_files(artifact: &limnifs_write::WriteArtifact, manifest: &Path) {
    let dir = manifest.parent().expect("parent");
    std::fs::write(manifest, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("flat locator");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("flat metadata locator");
        std::fs::write(dir.join(name), &sidecar.bytes).expect("metadata sidecar");
    }
}

fn fixture(work: &Path) -> (limnifs_write::WriteArtifact, Vec<u8>) {
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let payload = pseudorandom(7, 150_000);
    std::fs::write(tree.join("payload.bin"), &payload).expect("payload");
    std::fs::write(tree.join("tiny.txt"), b"inline bytes").expect("tiny");
    let artifact =
        write_directory_with_config(&tree, &WriteConfig::default_v0_1()).expect("write directory");
    assert!(!artifact.slabs.is_empty(), "fixture must produce a slab");
    (artifact, payload)
}

#[test]
fn prefix_appends_remote_locator_and_recomputes_root() {
    let work = workdir("append");
    let (artifact, payload) = fixture(&work);
    let local_locators = slab_locators(&artifact.bytes);
    assert_eq!(local_locators.len(), artifact.slabs.len());
    for locators in &local_locators {
        assert_eq!(
            locators.len(),
            1,
            "writer emits one local locator by default"
        );
        assert!(locators[0].starts_with("file:"), "{locators:?}");
    }

    // Trailing slash on the prefix is normalized away.
    let prefixed = artifact
        .clone()
        .with_slab_uri_prefix("http://example.test/slabs/")
        .expect("prefix applies");

    let entries = slab_locators(&prefixed.bytes);
    assert_eq!(entries.len(), artifact.slabs.len());
    for locators in &entries {
        assert_eq!(locators.len(), 2, "local + remote: {locators:?}");
        let name = local_sidecar_name(&locators[0]).expect("local locator first");
        assert_eq!(locators[1], format!("http://example.test/slabs/{name}"));
    }

    // The slab-index section is hashed into the ManifestRoot: the
    // artifact's root must agree with a fresh walk of its bytes and
    // differ from the unprefixed image.
    let report = verify::manifest_root(&prefixed.bytes).expect("manifest walk");
    assert_eq!(report.extra_bytes_remaining, 0);
    assert_eq!(report.root, prefixed.merkle_root);
    assert_ne!(prefixed.merkle_root, artifact.merkle_root);
    assert_eq!(
        verify::manifest_root(&artifact.bytes)
            .expect("orig walk")
            .root,
        artifact.merkle_root
    );

    // Local reads are unaffected: the sidecars still resolve through
    // the first (file:) locator, byte-exact.
    let manifest_path = work.join("image.lim");
    write_artifact_files(&prefixed, &manifest_path);
    let reader = ImageReader::open(&manifest_path, ReadConfig::default()).expect("open local");
    let file = reader.file("/payload.bin").expect("payload");
    let mut got = vec![0u8; payload.len()];
    let n = file.read_at(0, &mut got).expect("read_at");
    assert_eq!(n, payload.len());
    assert_eq!(got, payload);

    // Idempotent for the same prefix.
    let again = prefixed
        .clone()
        .with_slab_uri_prefix("http://example.test/slabs")
        .expect("second prefix");
    assert_eq!(again.bytes, prefixed.bytes);
    assert_eq!(again.merkle_root, prefixed.merkle_root);
}

#[test]
fn prefix_accepts_every_locator_scheme_and_rejects_malformed() {
    let work = workdir("schemes");
    let (artifact, _payload) = fixture(&work);
    for prefix in [
        "http://host:8080/slabs",
        "s3://bucket/slabs",
        "ipfs://bafyfakecid/slabs",
    ] {
        let prefixed = artifact
            .clone()
            .with_slab_uri_prefix(prefix)
            .unwrap_or_else(|e| panic!("{prefix}: {e}"));
        let entries = slab_locators(&prefixed.bytes);
        for locators in &entries {
            assert_eq!(locators.len(), 2);
            let name = local_sidecar_name(&locators[0]).expect("local");
            assert_eq!(locators[1], format!("{prefix}/{name}"));
        }
        assert_eq!(
            verify::manifest_root(&prefixed.bytes).expect("walk").root,
            prefixed.merkle_root
        );
    }

    for bad in ["", "no-scheme", "1bad://host/x", "http://", "s3://", "file"] {
        let err = artifact
            .clone()
            .with_slab_uri_prefix(bad)
            .expect_err("malformed prefix must be rejected");
        let msg = err.to_string();
        assert!(msg.contains("invalid slab URI prefix"), "{bad:?}: {msg}");
    }
}

#[test]
fn layer_artifact_keeps_history_and_delta_linkage_under_the_prefix() {
    use limnifs_write::write_layer;

    let work = workdir("layer");
    let base_tree = work.join("base");
    std::fs::create_dir_all(&base_tree).expect("base tree");
    std::fs::write(base_tree.join("shared.bin"), pseudorandom(11, 120_000)).expect("shared");
    let base =
        write_directory_with_config(&base_tree, &WriteConfig::default_v0_1()).expect("write base");
    let base_path = work.join("base.lim");
    write_artifact_files(&base, &base_path);

    let layer_tree = work.join("layer");
    std::fs::create_dir_all(&layer_tree).expect("layer tree");
    std::fs::write(layer_tree.join("shared.bin"), pseudorandom(11, 120_000)).expect("shared");
    std::fs::write(layer_tree.join("fresh.bin"), pseudorandom(12, 130_000)).expect("fresh");
    let layer =
        write_layer(&base_path, &layer_tree, &WriteConfig::default_v0_1()).expect("write layer");

    let prefixed = layer
        .clone()
        .with_slab_uri_prefix("s3://bucket/layers")
        .expect("prefix applies to a layer");
    // Only the layer's own slabs are in the slab index; each gains the
    // remote locator and the delta-linkage/history trailer survives the
    // rewrite (the recomputed root matches the fresh manifest walk).
    let entries = slab_locators(&prefixed.bytes);
    assert_eq!(entries.len(), layer.slabs.len());
    for locators in &entries {
        assert_eq!(locators.len(), 2, "{locators:?}");
        let name = local_sidecar_name(&locators[0]).expect("local");
        assert_eq!(locators[1], format!("s3://bucket/layers/{name}"));
    }
    let report = verify::manifest_root(&prefixed.bytes).expect("manifest walk");
    assert_eq!(report.extra_bytes_remaining, 0);
    assert_eq!(report.root, prefixed.merkle_root);
    assert_ne!(prefixed.merkle_root, layer.merkle_root);
}
