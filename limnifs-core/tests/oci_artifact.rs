//! Integration tests for OCI artifacts, the OCI 1.1 TOC referrer, and
//! OCI image layouts (`limnifs_core::oci`, #659).
//!
//! Builds real images with the writer, constructs the `.lim` artifact +
//! TOC referrer, round-trips an OCI layout, materializes it, and checks
//! the fail-closed paths: digest/size tampering, subject mismatch, and
//! TOC window verification against `DropId`.

use std::collections::{HashMap, HashSet};
use std::io::Read;

use limnifs_core::fetch::{FileLocator, Locator, LocatorError};
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::metadata::parse_metadata_blob;
use limnifs_core::oci::{
    build_lim_artifact, build_toc_artifact, lim_manifest_expectations, materialize_lim_artifact,
    parse_toc_for_manifest, read_oci_layout, sha256_digest, sha256_digest_hex, verify_blob,
    write_oci_layout, Descriptor, LimArtifact, LimArtifactInput, OciManifest, TocArtifact, TocRef,
    TocSource, ANNOTATION_ROOT, ANNOTATION_SLAB_NAME, ANNOTATION_TOC_DIGEST, ANNOTATION_TOC_NAME,
    ANNOTATION_TOC_SIZE, EMPTY_CONFIG_DIGEST, EMPTY_CONFIG_SIZE, MEDIA_TYPE_LIM_MANIFEST,
    MEDIA_TYPE_LIM_METADATA, MEDIA_TYPE_LIM_SLAB, MEDIA_TYPE_LIM_TOC, MEDIA_TYPE_OCI_EMPTY_CONFIG,
    MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST,
};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::toc::{build_toc, read_file, read_file_via_locator, Toc, TOC_FORMAT};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, CoreError,
    ManifestCursor,
};
use limnifs_write::{write_directory_with_config, WriteConfig};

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

fn source_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("tiny.txt", b"inline content".to_vec()),
        ("hello.txt", patterned_text(8 * 1024, 1)),
        ("big.txt", patterned_text(2_500_000, 2)),
        (
            "noise.bin",
            xorshift_block(1_200_000, 0x0BAD_F00D_DEAD_BEEF),
        ),
        ("sub/nested.txt", patterned_text(200_000, 3)),
    ]
}

struct Fixture {
    sources: Vec<(&'static str, Vec<u8>)>,
    manifest: Vec<u8>,
    root_hex: String,
    slabs: Vec<(String, Vec<u8>)>,
    metadata: Option<(String, Vec<u8>)>,
    toc: Toc,
    toc_json: Vec<u8>,
    lim: LimArtifact,
    toc_artifact: TocArtifact,
}

impl Fixture {
    fn build(external_metadata: bool) -> Self {
        let files = source_files();
        let src = tempfile::tempdir().expect("source tempdir");
        for (name, bytes) in &files {
            let path = src.path().join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("mkdir");
            }
            std::fs::write(&path, bytes).expect("write source");
        }
        let mut config = WriteConfig::default_v0_1();
        config.defaults.text_codec = "lz4".into();
        config.defaults.binary_codec = "lz4".into();
        if external_metadata {
            config.defaults.metadata_externalize_threshold = 0;
        }
        let artifact = write_directory_with_config(src.path(), &config).expect("write image");

        let manifest = artifact.bytes.clone();
        let root_hex = limnifs_core::oci::hex_encode(artifact.merkle_root.as_bytes());
        let mut cursor = ManifestCursor::new(&manifest);
        parse_manifest_header(&mut cursor).expect("header");
        parse_feature_flags_section(&mut cursor).expect("flags");
        let mut meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
        let blob_bytes = if let Some(inline) = meta_ref.inline_metadata.take() {
            inline
        } else {
            let wire = artifact
                .metadata_sidecar
                .as_ref()
                .expect("external metadata sidecar")
                .bytes
                .clone();
            if meta_ref.codec == 0 {
                wire
            } else {
                limnifs_core::codec::decompress(meta_ref.codec, &wire, meta_ref.uncompressed_len)
                    .expect("decompress external metadata sidecar")
            }
        };
        let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes)).expect("metadata");
        let slabs: Vec<(String, Vec<u8>)> = artifact
            .slabs
            .iter()
            .map(|s| {
                (
                    local_sidecar_name(&s.locator)
                        .expect("flat slab locator")
                        .to_owned(),
                    s.bytes.clone(),
                )
            })
            .collect();
        let metadata: Option<(String, Vec<u8>)> = artifact.metadata_sidecar.as_ref().map(|m| {
            (
                local_sidecar_name(&m.locator)
                    .expect("flat metadata locator")
                    .to_owned(),
                m.bytes.clone(),
            )
        });
        let slab_refs: Vec<&[u8]> = slabs.iter().map(|(_, b)| b.as_slice()).collect();
        let toc =
            build_toc(&manifest, &blob, artifact.root_inode_number, &slab_refs).expect("build toc");
        let toc_json = toc.to_json().expect("toc json").into_bytes();
        let input = LimArtifactInput {
            manifest: &manifest,
            root: &root_hex,
            title: "image.lim",
            slabs: slabs
                .iter()
                .map(|(name, bytes)| (name.clone(), bytes.as_slice()))
                .collect(),
            metadata: metadata
                .as_ref()
                .map(|(name, bytes)| (name.clone(), bytes.as_slice())),
            toc: Some(TocRef {
                name: "toc.json",
                bytes: &toc_json,
            }),
        };
        let lim = build_lim_artifact(&input).expect("build lim artifact");
        let toc_artifact = build_toc_artifact(&toc_json, &lim.descriptor(), &root_hex, "toc.json")
            .expect("build toc artifact");
        Self {
            sources: files,
            manifest,
            root_hex,
            slabs,
            metadata,
            toc,
            toc_json,
            lim,
            toc_artifact,
        }
    }

    fn source(&self, path: &str) -> &[u8] {
        let name = path.trim_start_matches('/');
        &self
            .sources
            .iter()
            .find(|(n, _)| *n == name)
            .unwrap_or_else(|| panic!("no source {name}"))
            .1
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn toc_referrer_artifact_shape_and_digests() {
    for external_metadata in [false, true] {
        let fx = Fixture::build(external_metadata);
        let lim = &fx.lim;
        let toc = &fx.toc_artifact;

        // The `.lim` OCI manifest.
        assert_eq!(lim.manifest.schema_version, 2);
        assert_eq!(lim.manifest.media_type, MEDIA_TYPE_OCI_MANIFEST);
        assert_eq!(
            lim.manifest.artifact_type.as_deref(),
            Some(MEDIA_TYPE_LIM_MANIFEST)
        );
        assert_eq!(lim.manifest.config.media_type, MEDIA_TYPE_OCI_EMPTY_CONFIG);
        assert_eq!(lim.manifest.config.digest, EMPTY_CONFIG_DIGEST);
        assert_eq!(lim.manifest.config.size, EMPTY_CONFIG_SIZE);
        assert!(lim.manifest.subject.is_none());
        assert_eq!(
            lim.manifest
                .annotations
                .get(ANNOTATION_ROOT)
                .map(String::as_str),
            Some(fx.root_hex.as_str())
        );
        assert_eq!(
            lim.manifest.annotations.get(ANNOTATION_TOC_DIGEST),
            Some(&sha256_digest(&fx.toc_json))
        );
        assert_eq!(
            lim.manifest.annotations.get(ANNOTATION_TOC_SIZE),
            Some(&fx.toc_json.len().to_string())
        );
        assert_eq!(
            lim.manifest
                .annotations
                .get(ANNOTATION_TOC_NAME)
                .map(String::as_str),
            Some("toc.json")
        );

        // Layers: .lim manifest, slabs in order, external metadata when present.
        let expected_layers = 1 + fx.slabs.len() + usize::from(external_metadata);
        assert_eq!(lim.manifest.layers.len(), expected_layers);
        assert_eq!(lim.blobs.len(), expected_layers);
        let manifest_layer = &lim.manifest.layers[0];
        assert_eq!(manifest_layer.media_type, MEDIA_TYPE_LIM_MANIFEST);
        assert_eq!(manifest_layer.digest, sha256_digest(&fx.manifest));
        assert_eq!(manifest_layer.size, fx.manifest.len() as u64);
        for (i, (name, bytes)) in fx.slabs.iter().enumerate() {
            let layer = &lim.manifest.layers[1 + i];
            assert_eq!(layer.media_type, MEDIA_TYPE_LIM_SLAB);
            assert_eq!(layer.digest, sha256_digest(bytes));
            assert_eq!(layer.size, bytes.len() as u64);
            assert_eq!(
                layer
                    .annotations
                    .get(ANNOTATION_SLAB_NAME)
                    .map(String::as_str),
                Some(name.as_str()),
                "slab layer annotations preserve slab-ordinal order"
            );
        }
        if let Some((name, bytes)) = &fx.metadata {
            let layer = lim.manifest.layers.last().expect("metadata layer");
            assert_eq!(layer.media_type, MEDIA_TYPE_LIM_METADATA);
            assert_eq!(layer.digest, sha256_digest(bytes));
            assert_eq!(
                layer
                    .annotations
                    .get(limnifs_core::oci::ANNOTATION_METADATA_NAME),
                Some(name)
            );
        } else {
            assert!(lim
                .manifest
                .layers
                .iter()
                .all(|l| l.media_type != MEDIA_TYPE_LIM_METADATA));
        }
        assert_eq!(lim.manifest_digest, sha256_digest(&lim.manifest_json));
        verify_blob(
            &lim.manifest_json,
            &lim.manifest_digest,
            lim.manifest_json.len() as u64,
        )
        .expect("manifest digest");
        assert_eq!(
            OciManifest::from_json(&lim.manifest_json).expect("reparse"),
            lim.manifest
        );

        // The TOC referrer manifest.
        assert_eq!(toc.manifest.schema_version, 2);
        assert_eq!(toc.manifest.media_type, MEDIA_TYPE_OCI_MANIFEST);
        assert_eq!(
            toc.manifest.artifact_type.as_deref(),
            Some(MEDIA_TYPE_LIM_TOC)
        );
        assert_eq!(toc.manifest.config.media_type, MEDIA_TYPE_OCI_EMPTY_CONFIG);
        let subject = toc.manifest.subject.as_ref().expect("subject");
        assert_eq!(subject.media_type, MEDIA_TYPE_OCI_MANIFEST);
        assert_eq!(subject.digest, lim.manifest_digest);
        assert_eq!(subject.size, lim.manifest_json.len() as u64);
        assert_eq!(toc.manifest.layers.len(), 1);
        let toc_layer = &toc.manifest.layers[0];
        assert_eq!(toc_layer.media_type, MEDIA_TYPE_LIM_TOC);
        assert_eq!(toc_layer.digest, sha256_digest(&fx.toc_json));
        assert_eq!(toc_layer.size, fx.toc_json.len() as u64);
        assert_eq!(toc.blob.descriptor, *toc_layer);
        assert_eq!(toc.blob.bytes, fx.toc_json);
        assert_eq!(toc.manifest_digest, sha256_digest(&toc.manifest_json));
        assert_eq!(
            OciManifest::from_json(&toc.manifest_json).expect("reparse"),
            toc.manifest
        );
        assert_eq!(
            toc.referrer_descriptor().artifact_type.as_deref(),
            Some(MEDIA_TYPE_LIM_TOC)
        );
        assert_eq!(
            lim.referrer_descriptor().artifact_type.as_deref(),
            Some(MEDIA_TYPE_LIM_MANIFEST)
        );

        // The .lim manifest expectations match the fixture.
        let expectations = lim_manifest_expectations(&fx.manifest).expect("expectations");
        assert_eq!(expectations.root, fx.root_hex);
        let slab_names: Vec<String> = fx.slabs.iter().map(|(n, _)| n.clone()).collect();
        assert_eq!(expectations.slab_names, slab_names);
        assert_eq!(
            expectations.metadata_name,
            fx.metadata.as_ref().map(|(n, _)| n.clone())
        );

        // TOC parses and binds the manifest root.
        let parsed = parse_toc_for_manifest(&fx.toc_json, &fx.manifest).expect("toc root");
        assert_eq!(parsed.root, fx.root_hex);
        assert_eq!(parsed.format, TOC_FORMAT);
    }
}

#[test]
fn oci_layout_round_trips_and_materializes() {
    for external_metadata in [false, true] {
        let fx = Fixture::build(external_metadata);
        let layout = tempfile::tempdir().expect("layout dir");
        let summary = write_oci_layout(layout.path(), &fx.lim, Some(&fx.toc_artifact), "image.lim")
            .expect("write layout");
        assert_eq!(summary.lim_manifest_digest, fx.lim.manifest_digest);
        assert_eq!(
            summary.toc_manifest_digest.as_deref(),
            Some(fx.toc_artifact.manifest_digest.as_str())
        );
        assert!(layout.path().join("oci-layout").is_file());
        assert!(layout.path().join("index.json").is_file());
        let index_bytes = std::fs::read(layout.path().join("index.json")).expect("index");
        let index = limnifs_core::oci::OciIndex::from_json(&index_bytes).expect("index parse");
        assert_eq!(index.media_type, MEDIA_TYPE_OCI_INDEX);
        assert_eq!(index.manifests.len(), 2);
        assert_eq!(index.manifests[0].digest, fx.lim.manifest_digest);
        assert_eq!(
            index.manifests[0]
                .annotations
                .get(limnifs_core::oci::ANNOTATION_REF_NAME)
                .map(String::as_str),
            Some("image.lim")
        );
        assert_eq!(
            index.manifests[1].artifact_type.as_deref(),
            Some(MEDIA_TYPE_LIM_TOC)
        );
        assert_eq!(index.manifests[1].digest, fx.toc_artifact.manifest_digest);

        let contents = read_oci_layout(layout.path()).expect("read layout");
        assert_eq!(contents.lim.manifest_digest, fx.lim.manifest_digest);
        assert_eq!(contents.lim.manifest, fx.lim.manifest);
        assert_eq!(contents.lim.blobs.len(), fx.lim.blobs.len());
        for (got, want) in contents.lim.blobs.iter().zip(fx.lim.blobs.iter()) {
            assert_eq!(got.descriptor, want.descriptor);
            assert_eq!(got.bytes, want.bytes);
        }
        let toc = contents.toc.as_ref().expect("TOC attached");
        assert_eq!(toc.source, TocSource::Referrer);
        assert_eq!(toc.bytes, fx.toc_json);
        assert_eq!(toc.digest, sha256_digest(&fx.toc_json));
        assert_eq!(toc.name, "toc.json");
        assert_eq!(toc.root, fx.root_hex);

        // Materialize into a fresh directory and read the image + TOC.
        let out = tempfile::tempdir().expect("out dir");
        let written =
            materialize_lim_artifact(out.path(), &contents.lim, Some(toc)).expect("materialize");
        assert_eq!(written.manifest_path, out.path().join("image.lim"));
        assert_eq!(written.slab_paths.len(), fx.slabs.len());
        for ((name, want), path) in fx.slabs.iter().zip(written.slab_paths.iter()) {
            assert_eq!(path, &out.path().join(name));
            assert_eq!(&std::fs::read(path).expect("slab"), want);
        }
        assert_eq!(
            written.metadata_path.is_some(),
            fx.metadata.is_some(),
            "external metadata sidecar materialized iff present"
        );
        assert_eq!(
            written.toc_path.as_deref(),
            Some(out.path().join("toc.json").as_path())
        );
        assert_eq!(
            std::fs::read(&written.manifest_path).expect("manifest"),
            fx.manifest
        );
        assert_eq!(
            std::fs::read(out.path().join("toc.json")).expect("toc"),
            fx.toc_json
        );

        // The materialized image opens with the normal reader.
        let reader = ImageReader::open(&written.manifest_path, ReadConfig::default())
            .expect("ImageReader::open materialized image");
        let mut file = reader.file("/big.txt").expect("big.txt inode");
        let mut got = Vec::new();
        file.read_to_end(&mut got).expect("read big.txt");
        assert_eq!(got, fx.source("/big.txt"));

        // The pulled TOC drives the TOC reader over the materialized slabs.
        let toc_text = String::from_utf8(toc.bytes.clone()).expect("toc utf8");
        let pulled_toc = Toc::from_json(&toc_text).expect("toc parse");
        let locator = FileLocator::new(out.path());
        for path in ["/big.txt", "/hello.txt", "/sub/nested.txt"] {
            let got = read_file_via_locator(&pulled_toc, path, &locator, "file:")
                .unwrap_or_else(|e| panic!("toc read {path}: {e}"));
            assert_eq!(got, fx.source(path), "{path} byte-exact via pulled TOC");
        }
    }
}

struct MemLocator {
    files: HashMap<String, Vec<u8>>,
}

impl MemLocator {
    fn new() -> Self {
        Self {
            files: HashMap::new(),
        }
    }
}

impl Locator for MemLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        self.files.get(uri).cloned().ok_or(LocatorError::NotFound)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        self.files
            .get(uri)
            .ok_or(LocatorError::NotFound)
            .map(|data| {
                let start = usize::try_from(offset.min(data.len() as u64)).expect("start fits");
                let end =
                    usize::try_from((offset + length).min(data.len() as u64)).expect("end fits");
                data[start..end].to_vec()
            })
    }

    fn scheme(&self) -> &'static str {
        "http"
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn toc_from_oci_artifact_verifies_every_window_and_fails_closed_on_tampering() {
    let fx = Fixture::build(false);
    let layout = tempfile::tempdir().expect("layout");
    write_oci_layout(layout.path(), &fx.lim, Some(&fx.toc_artifact), "image.lim").expect("layout");
    let contents = read_oci_layout(layout.path()).expect("read layout");
    let toc = contents.toc.as_ref().expect("toc");
    let toc_text = String::from_utf8(toc.bytes.clone()).expect("utf8");
    let toc = Toc::from_json(&toc_text).expect("toc parse");

    // Serve the slabs under `http://oci.example/slabs` from the layout's
    // verified blobs and read the file via the TOC locator path.
    let mut locator = MemLocator::new();
    let prefix = "http://oci.example/slabs";
    for blob in &contents.lim.blobs {
        if blob.descriptor.media_type == MEDIA_TYPE_LIM_SLAB {
            let name = blob
                .descriptor
                .annotations
                .get(ANNOTATION_SLAB_NAME)
                .expect("slab name");
            locator
                .files
                .insert(format!("{prefix}/{name}"), blob.bytes.clone());
        }
    }
    let big = fx.source("/big.txt");
    let got = read_file_via_locator(&toc, "/big.txt", &locator, prefix).expect("read via toc");
    assert_eq!(got, big);

    // Every covering drop window was verified against its DropId: a
    // flipped byte inside the covering window fails closed.
    let mut corrupt = MemLocator::new();
    for (uri, bytes) in &locator.files {
        corrupt.files.insert(uri.clone(), bytes.clone());
    }
    let first_drop = &toc.drops[toc.file("/big.txt").expect("file").slices[0].drop as usize];
    let corrupt_uri = format!("{prefix}/{}", toc.slabs[first_drop.slab as usize].name);
    let corrupt_offset = usize::try_from(first_drop.offset).expect("offset fits");
    corrupt.files.get_mut(&corrupt_uri).expect("slab file")[corrupt_offset] ^= 0x01;
    assert!(
        read_file_via_locator(&toc, "/big.txt", &corrupt, prefix).is_err(),
        "a flipped slab byte must fail closed"
    );

    // Tampered TOC fields fail closed (each window is decoded and
    // hashed against the drop's DropId before any byte is returned).
    let path = "/big.txt";
    let drop_idx = toc.file(path).expect("file").slices[0].drop as usize;

    let mut bad = toc.clone();
    bad.drops[drop_idx].drop_id = "b3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
    assert!(read_file_via_locator(&bad, path, &locator, prefix).is_err());

    let mut bad = toc.clone();
    bad.drops[drop_idx].codec = 0x7E;
    assert!(read_file_via_locator(&bad, path, &locator, prefix).is_err());

    let mut bad = toc.clone();
    bad.drops[drop_idx].offset += 1;
    assert!(read_file_via_locator(&bad, path, &locator, prefix).is_err());

    let mut bad = toc.clone();
    bad.drops[drop_idx].length += 1;
    assert!(read_file_via_locator(&bad, path, &locator, prefix).is_err());

    let mut bad = toc.clone();
    bad.drops[drop_idx].aead = 1;
    assert!(read_file_via_locator(&bad, path, &locator, prefix).is_err());

    // Unknown path fails closed.
    assert!(read_file_via_locator(&toc, "/nope.txt", &locator, prefix).is_err());

    // A tampered TOC window with matching digests still fails closed on
    // read: rebuild the TOC with a shifted drop offset, re-hash the blob
    // and manifest (so the OCI digests are consistent) — the root stays
    // the image root, but the fetched window no longer hashes to DropId.
    let mut shifted = Toc::from_json(&toc_text).expect("parse");
    shifted.drops[drop_idx].offset += 1;
    let shifted_json = shifted.to_json().expect("json").into_bytes();
    let shifted_artifact = build_toc_artifact(
        &shifted_json,
        &fx.lim.descriptor(),
        &fx.root_hex,
        "toc.json",
    )
    .expect("shifted toc artifact");
    let layout2 = tempfile::tempdir().expect("layout2");
    // The .lim artifact manifest still carries the original TOC digest
    // annotation, so building a layout with the tampered referrer must
    // fail closed at read time.
    write_oci_layout(
        layout2.path(),
        &fx.lim,
        Some(&shifted_artifact),
        "image.lim",
    )
    .expect("write shifted layout");
    let err = read_oci_layout(layout2.path()).expect_err("annotation/referrer digest disagreement");
    assert!(
        matches!(err, limnifs_core::oci::OciError::DigestMismatch { .. }),
        "expected digest mismatch, got {err:?}"
    );

    // Without the annotation pointing at the original digest, the
    // tampered TOC is accepted by the layout reader (root still binds)
    // but the TOC reader itself rejects every read.
    let mut shifted_toc = Toc::from_json(&toc_text).expect("parse");
    shifted_toc.drops[drop_idx].offset += 1;
    let shifted_blob = shifted_toc.to_json().expect("json").into_bytes();
    let mut lim_without_toc = fx.lim.clone();
    lim_without_toc
        .manifest
        .annotations
        .remove(ANNOTATION_TOC_DIGEST);
    lim_without_toc
        .manifest
        .annotations
        .remove(ANNOTATION_TOC_SIZE);
    // Re-hash the modified .lim manifest so the artifact stays consistent.
    let manifest_json = lim_without_toc.manifest.to_json().expect("manifest json");
    lim_without_toc.manifest_digest = sha256_digest(&manifest_json);
    lim_without_toc.manifest_descriptor = Descriptor::bare(
        MEDIA_TYPE_OCI_MANIFEST,
        lim_without_toc.manifest_digest.clone(),
        manifest_json.len() as u64,
    );
    lim_without_toc.manifest_json = manifest_json;
    let shifted_referrer = build_toc_artifact(
        &shifted_blob,
        &lim_without_toc.descriptor(),
        &fx.root_hex,
        "toc.json",
    )
    .expect("shifted toc referrer");
    let layout3 = tempfile::tempdir().expect("layout3");
    write_oci_layout(
        layout3.path(),
        &lim_without_toc,
        Some(&shifted_referrer),
        "image.lim",
    )
    .expect("write layout3");
    let shifted_contents = read_oci_layout(layout3.path()).expect("layout3 digest-consistent");
    let shifted_text = String::from_utf8(shifted_contents.toc.expect("toc3").bytes).expect("utf8");
    let read_back = Toc::from_json(&shifted_text).expect("parse toc3");
    assert!(
        read_file_via_locator(&read_back, path, &locator, prefix).is_err(),
        "tampered TOC window must fail DropId verification on read"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn layout_tamper_subject_and_missing_blob_fail_closed() {
    let fx = Fixture::build(false);

    // Wrong subject: build a referrer that names a different manifest.
    let wrong_subject = Descriptor::bare(
        MEDIA_TYPE_OCI_MANIFEST,
        sha256_digest(b"some other manifest"),
        20,
    );
    let wrong_toc = build_toc_artifact(&fx.toc_json, &wrong_subject, &fx.root_hex, "toc.json")
        .expect("wrong-subject toc artifact");
    let layout = tempfile::tempdir().expect("layout");
    write_oci_layout(layout.path(), &fx.lim, Some(&wrong_toc), "image.lim").expect("layout");
    let err = read_oci_layout(layout.path()).expect_err("subject mismatch");
    assert!(
        matches!(err, limnifs_core::oci::OciError::DigestMismatch { .. }),
        "expected subject digest mismatch, got {err:?}"
    );

    // Flip a byte of a slab blob in the on-disk layout: digest check fails.
    let fx2 = Fixture::build(false);
    let layout2 = tempfile::tempdir().expect("layout2");
    write_oci_layout(
        layout2.path(),
        &fx2.lim,
        Some(&fx2.toc_artifact),
        "image.lim",
    )
    .expect("layout2");
    let slab = &fx2.slabs[0];
    let slab_hex = sha256_digest_hex(&sha256_digest(&slab.1))
        .expect("hex")
        .to_owned();
    let slab_path = layout2.path().join("blobs").join("sha256").join(&slab_hex);
    let mut bytes = std::fs::read(&slab_path).expect("slab blob");
    bytes[0] ^= 0x01;
    std::fs::write(&slab_path, &bytes).expect("tamper slab blob");
    let err = read_oci_layout(layout2.path()).expect_err("tampered slab blob");
    assert!(
        matches!(err, limnifs_core::oci::OciError::DigestMismatch { .. }),
        "expected slab digest mismatch, got {err:?}"
    );

    // Flip a byte of the TOC blob: the manifest annotation / referrer
    // layer descriptor no longer matches the blob digest.
    let fx3 = Fixture::build(false);
    let layout3 = tempfile::tempdir().expect("layout3");
    write_oci_layout(
        layout3.path(),
        &fx3.lim,
        Some(&fx3.toc_artifact),
        "image.lim",
    )
    .expect("layout3");
    let toc_hex = sha256_digest_hex(&sha256_digest(&fx3.toc_json))
        .expect("hex")
        .to_owned();
    let toc_path = layout3.path().join("blobs").join("sha256").join(&toc_hex);
    let mut bytes = std::fs::read(&toc_path).expect("toc blob");
    let last = bytes.len() - 2;
    bytes[last] ^= 0x01;
    std::fs::write(&toc_path, &bytes).expect("tamper toc blob");
    let err = read_oci_layout(layout3.path()).expect_err("tampered toc blob");
    assert!(
        matches!(err, limnifs_core::oci::OciError::DigestMismatch { .. }),
        "expected TOC digest mismatch, got {err:?}"
    );

    // Missing manifest blob: the layout fails closed with an I/O error.
    let fx4 = Fixture::build(false);
    let layout4 = tempfile::tempdir().expect("layout4");
    write_oci_layout(
        layout4.path(),
        &fx4.lim,
        Some(&fx4.toc_artifact),
        "image.lim",
    )
    .expect("layout4");
    let manifest_hex = sha256_digest_hex(&fx4.lim.manifest_digest)
        .expect("hex")
        .to_owned();
    std::fs::remove_file(
        layout4
            .path()
            .join("blobs")
            .join("sha256")
            .join(manifest_hex),
    )
    .expect("remove manifest blob");
    let err = read_oci_layout(layout4.path()).expect_err("missing manifest blob");
    assert!(
        matches!(err, limnifs_core::oci::OciError::Io { .. }),
        "expected missing-blob I/O error, got {err:?}"
    );

    // An annotation-only layout (no referrer manifest in index.json)
    // still resolves the TOC through the manifest annotation.
    let fx5 = Fixture::build(false);
    let layout5 = tempfile::tempdir().expect("layout5");
    write_oci_layout(layout5.path(), &fx5.lim, None, "image.lim").expect("layout5");
    let toc_hex5 = sha256_digest_hex(&sha256_digest(&fx5.toc_json))
        .expect("hex")
        .to_owned();
    std::fs::write(
        layout5.path().join("blobs").join("sha256").join(toc_hex5),
        &fx5.toc_json,
    )
    .expect("place toc blob");
    let contents = read_oci_layout(layout5.path()).expect("annotation-only layout");
    let toc = contents.toc.expect("annotation toc");
    assert_eq!(toc.source, TocSource::Annotation);
    assert_eq!(toc.bytes, fx5.toc_json);
    assert_eq!(toc.name, "toc.json");
}

/// A tampered TOC whose `root` no longer matches the manifest is
/// rejected by `parse_toc_for_manifest` and by the layout reader.
#[test]
fn toc_root_mismatch_is_rejected() {
    let fx = Fixture::build(false);
    let mut toc = fx.toc.clone();
    toc.root = "0".repeat(64);
    let json = toc.to_json().expect("json");
    let err = parse_toc_for_manifest(json.as_bytes(), &fx.manifest).expect_err("root mismatch");
    assert!(matches!(
        err,
        limnifs_core::oci::OciError::DigestMismatch { .. }
    ));

    // Non-UTF-8 / wrong-format TOC blobs fail closed too.
    assert!(parse_toc_for_manifest(&[0xff, 0xfe], &fx.manifest).is_err());
    let wrong_format = String::from_utf8(fx.toc_json.clone())
        .expect("utf8")
        .replace(TOC_FORMAT, "limnifs-toc-v0");
    assert!(parse_toc_for_manifest(wrong_format.as_bytes(), &fx.manifest).is_err());
}

/// `read_file` (the closure-driven TOC reader) verifies each fetched
/// window against its `DropId`; a tampered fetched window fails.
#[test]
fn toc_closure_reader_fails_closed_on_tampered_window() {
    let fx = Fixture::build(false);
    let fetch_from_fixture =
        |toc: &Toc, drop: &limnifs_core::TocDrop| -> Result<Vec<u8>, CoreError> {
            let (_, slab) = fx
                .slabs
                .get(drop.slab as usize)
                .ok_or_else(|| CoreError::Corrupt {
                    reason: "slab out of range".into(),
                })?;
            let start = usize::try_from(drop.offset).map_err(|_| CoreError::Corrupt {
                reason: "offset".into(),
            })?;
            let end = start
                .checked_add(
                    usize::try_from(drop.length).map_err(|_| CoreError::Corrupt {
                        reason: "length".into(),
                    })?,
                )
                .filter(|&e| e <= slab.len())
                .ok_or_else(|| CoreError::Corrupt {
                    reason: "range".into(),
                })?;
            let _ = toc;
            Ok(slab[start..end].to_vec())
        };
    let got =
        read_file(&fx.toc, "/big.txt", &mut |t, d| fetch_from_fixture(t, d)).expect("clean read");
    assert_eq!(got, fx.source("/big.txt"));

    let mut flipped = false;
    let err = read_file(&fx.toc, "/big.txt", &mut |t, d| {
        let mut raw = fetch_from_fixture(t, d)?;
        if !flipped {
            raw[0] ^= 0x01;
            flipped = true;
        }
        Ok(raw)
    })
    .expect_err("flipped window must fail");
    assert!(matches!(err, CoreError::Corrupt { .. }));
}

/// Manual OCI lazy-pull bench: set `LIMNIFS_OCI_BENCH_DIR` to an image
/// directory (`image.lim` + slab sidecars) and run with `--ignored`. It
/// reports artifact sizes and per-file lazy-read bytes (TOC blob +
/// covering drop windows) vs eager pull bytes.
#[ignore = "manual OCI lazy-pull bench: set LIMNIFS_OCI_BENCH_DIR to an image dir"] // TODO.impl/659-oci-lazy-pull.md
#[test]
#[allow(clippy::too_many_lines)]
fn oci_lazy_pull_bench() {
    let Ok(dir) = std::env::var("LIMNIFS_OCI_BENCH_DIR") else {
        eprintln!("LIMNIFS_OCI_BENCH_DIR not set; skipping");
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let image = dir.join("image.lim");
    let manifest = std::fs::read(&image).expect("read image.lim");
    let root_hex = limnifs_core::oci::manifest_root_hex(&manifest).expect("root");
    let mut cursor = ManifestCursor::new(&manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let mut meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let blob_bytes = match meta_ref.inline_metadata.take() {
        Some(inline) => inline,
        None => limnifs_core::read_external_metadata(&meta_ref, &image).expect("metadata"),
    };
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes)).expect("metadata blob");
    let slab_index = {
        // parse_slab_index after the metadata reference
        let mut c = ManifestCursor::new(&manifest);
        parse_manifest_header(&mut c).unwrap();
        parse_feature_flags_section(&mut c).unwrap();
        parse_metadata_reference(&mut c).unwrap();
        limnifs_core::parse_slab_index(&mut c).unwrap()
    };
    let mut slabs: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in &slab_index.entries {
        let name = entry
            .locators
            .iter()
            .find_map(|l| local_sidecar_name(&l.uri).ok())
            .expect("file: locator")
            .to_owned();
        let bytes = std::fs::read(dir.join(&name)).expect("read slab");
        slabs.push((name, bytes));
    }
    let metadata: Option<(String, Vec<u8>)> = if meta_ref.is_inlined() {
        None
    } else {
        let uri = &meta_ref.locators[0].uri;
        let name = local_sidecar_name(uri)
            .expect("meta sidecar name")
            .to_owned();
        let bytes = std::fs::read(dir.join(&name)).expect("read metadata sidecar");
        Some((name, bytes))
    };
    let root_inode = blob.root_inode_number().expect("root inode");
    let slab_refs: Vec<&[u8]> = slabs.iter().map(|(_, b)| b.as_slice()).collect();
    let toc = build_toc(&manifest, &blob, root_inode, &slab_refs).expect("build toc");
    let toc_json = toc.to_json().expect("toc json").into_bytes();
    let input = LimArtifactInput {
        manifest: &manifest,
        root: &root_hex,
        title: "image.lim",
        slabs: slabs
            .iter()
            .map(|(name, bytes)| (name.clone(), bytes.as_slice()))
            .collect(),
        metadata: metadata
            .as_ref()
            .map(|(name, bytes)| (name.clone(), bytes.as_slice())),
        toc: Some(TocRef {
            name: "toc.json",
            bytes: &toc_json,
        }),
    };
    let lim = build_lim_artifact(&input).expect("lim artifact");
    let toc_artifact =
        build_toc_artifact(&toc_json, &lim.descriptor(), &root_hex, "toc.json").expect("toc art");
    let slab_bytes: u64 = slabs.iter().map(|(_, b)| b.len() as u64).sum();
    let eager_bytes =
        slab_bytes + manifest.len() as u64 + metadata.as_ref().map_or(0, |(_, b)| b.len() as u64);
    println!(
        "oci_image_bytes={} manifest={} slabs={} metadata={} toc_json={} lim_manifest_json={} toc_manifest_json={}",
        eager_bytes,
        manifest.len(),
        slab_bytes,
        metadata.as_ref().map_or(0, |(_, b)| b.len()),
        toc_json.len(),
        lim.manifest_json.len(),
        toc_artifact.manifest_json.len(),
    );
    println!(
        "files={} drops={} slabs={} toc_format={}",
        toc.files.len(),
        toc.drops.len(),
        toc.slabs.len(),
        toc.format
    );

    // Pick files: LIMNIFS_OCI_BENCH_FILES (colon-separated) or the three
    // named #561 benchmark files when present, else the 3 largest.
    let mut targets: Vec<String> = std::env::var("LIMNIFS_OCI_BENCH_FILES")
        .map(|s| s.split(':').map(str::to_owned).collect())
        .unwrap_or_default();
    if targets.is_empty() {
        for candidate in [
            "/Python-3.12.0/Misc/svnmap.txt",
            "/Python-3.12.0/Tools/build/smelly.py",
            "/Python-3.12.0/Parser/parser.c",
        ] {
            if toc.file(candidate).is_some() {
                targets.push(candidate.to_owned());
            }
        }
    }
    if targets.is_empty() {
        let mut sized: Vec<&limnifs_core::TocFile> =
            toc.files.iter().filter(|f| !f.inline).collect();
        sized.sort_by_key(|f| std::cmp::Reverse(f.size));
        targets = sized.into_iter().take(3).map(|f| f.path.clone()).collect();
    }
    for path in targets {
        let Some(file) = toc.file(&path) else {
            println!("file {path} not in toc");
            continue;
        };
        let drops: HashSet<u32> = file.slices.iter().map(|s| s.drop).collect();
        let window_bytes: u64 = drops.iter().map(|&i| toc.drops[i as usize].length).sum();
        // Attach overhead: OCI image manifest + TOC referrer manifest +
        // TOC blob. (The OCI manifests are fetched once by a client; the
        // TOC blob is the lazy index.)
        let manifests_overhead =
            lim.manifest_json.len() as u64 + toc_artifact.manifest_json.len() as u64;
        let lazy_bytes = window_bytes + toc_json.len() as u64 + manifests_overhead;
        let start = std::time::Instant::now();
        let mut fetched: u64 = 0;
        let mut requests_done: u64 = 0;
        let got = read_file(&toc, &path, &mut |t, drop| {
            let (_, slab) = &slabs[drop.slab as usize];
            let start = usize::try_from(drop.offset).expect("offset");
            let end = start + usize::try_from(drop.length).expect("length");
            fetched += drop.length;
            requests_done += 1;
            let _ = t;
            Ok(slab[start..end].to_vec())
        })
        .expect("toc read");
        let elapsed = start.elapsed();
        assert_eq!(got.len() as u64, file.size);
        println!(
            "file {path} size={} slices={} drops={} lazy_bytes={} drop_bytes={} requests={} manifests_overhead={} elapsed_us={}",
            file.size,
            file.slices.len(),
            drops.len(),
            lazy_bytes,
            fetched,
            requests_done,
            manifests_overhead,
            elapsed.as_micros()
        );
    }
}
