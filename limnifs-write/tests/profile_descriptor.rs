//! #538 — a named write profile records itself in the optional
//! profile-descriptor trailer section (spec §5.11 /
//! `bit-level/56-profile-descriptor.md`): the `*_with_profile` writer
//! entry points take the name, the plain entry points emit no
//! section. The section carries no Merkle slot, so the root and the
//! trailer attribution are unchanged.

use limnifs_core::profile_descriptor::{ProfileDescriptor, PROFILE_DESCRIPTOR_SECTION_VERSION};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_write::config::WriteConfig;
use limnifs_write::{
    write_directory_with_config, write_directory_with_config_and_profile, write_layer_with_profile,
};

fn stage(root: &std::path::Path) {
    std::fs::create_dir_all(root.join("docs")).expect("mkdir");
    std::fs::write(
        root.join("README.md"),
        "limnifs profile descriptor\n".repeat(64),
    )
    .expect("write");
    std::fs::write(root.join("docs/guide.txt"), "guide\n".repeat(200)).expect("write");
}

fn workdir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "limnifs-profile-desc-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Write manifest + sidecars to `dir` the way the CLI does, so an
/// `ImageReader` (or `write_layer`) can open the image in place.
fn materialize(
    dir: &std::path::Path,
    artifact: &limnifs_write::WriteArtifact,
) -> std::path::PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir image");
    let image = dir.join("image.lim");
    std::fs::write(&image, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &artifact.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat sidecar");
        std::fs::write(dir.join(name), &side.bytes).expect("sidecar");
    }
    image
}

fn read_file_bytes(reader: &ImageReader, path: &str) -> Vec<u8> {
    let file = reader.file(path).expect("file");
    let mut buf = vec![0u8; usize::try_from(file.size()).expect("size fits usize")];
    let mut done = 0usize;
    while done < buf.len() {
        let n = file
            .read_at(u64::try_from(done).expect("fits u64"), &mut buf[done..])
            .expect("read");
        assert!(n > 0, "unexpected EOF at {done}");
        done += n;
    }
    buf
}

#[test]
fn profile_write_emits_the_descriptor_and_keeps_the_root() {
    let temp = workdir("emit");
    let src = temp.join("src");
    stage(&src);
    // Pinned host metadata: Windows (NTFS) updates a directory's
    // last-write time lazily, so an unpinned second write records a
    // different mtime for the `docs` directory.
    let cfg = WriteConfig::from_profile("web")
        .expect("web profile")
        .with_source_date_epoch(1_700_000_000)
        .with_normalized_metadata();

    let artifact =
        write_directory_with_config_and_profile(&src, &cfg, Some("web")).expect("profile write");

    let desc = limnifs_core::verify::profile_descriptor_from_manifest(&artifact.bytes)
        .expect("manifest walks")
        .expect("the web profile write carries its descriptor");
    assert_eq!(desc.version, PROFILE_DESCRIPTOR_SECTION_VERSION);
    assert_eq!(desc.profile_name.as_deref(), Some("web"));
    assert!(
        desc.blake3_hashing && desc.cross_file_dedup && desc.integrity_verify,
        "content addressing, dedup and the Merkle root are always on: {desc:?}"
    );

    // No Merkle slot: the reader reproduces the writer's root and
    // attributes the whole trailer.
    let report = limnifs_core::verify::manifest_root(&artifact.bytes).expect("root");
    assert_eq!(
        report.root, artifact.merkle_root,
        "the descriptor carries no Merkle slot"
    );
    assert_eq!(
        report.extra_bytes_remaining, 0,
        "the trailer is fully attributed"
    );

    // The encoded bytes are exactly what the descriptor says.
    let mut encoded = Vec::new();
    limnifs_core::profile_descriptor::encode_profile_descriptor(
        &ProfileDescriptor {
            version: PROFILE_DESCRIPTOR_SECTION_VERSION,
            profile_name: Some("web".into()),
            blake3_hashing: true,
            cross_file_dedup: true,
            content_classification: desc.content_classification,
            integrity_verify: true,
            read_write: false,
            auto_turnover: false,
        },
        &mut encoded,
    );
    assert!(
        artifact
            .bytes
            .windows(encoded.len())
            .any(|w| w == encoded.as_slice()),
        "the encoded descriptor is in the manifest"
    );

    // Deterministic, and the image still reads byte-exact.
    let again =
        write_directory_with_config_and_profile(&src, &cfg, Some("web")).expect("second write");
    assert_eq!(artifact.bytes, again.bytes, "profile write is reproducible");

    let image = materialize(&temp.join("image"), &artifact);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    assert_eq!(
        read_file_bytes(&reader, "README.md"),
        "limnifs profile descriptor\n".repeat(64).into_bytes(),
        "byte-exact read through the descriptor-bearing manifest"
    );
    drop(reader);

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn default_write_emits_no_descriptor() {
    let temp = workdir("default");
    let src = temp.join("src");
    stage(&src);
    let artifact =
        write_directory_with_config(&src, &WriteConfig::default_v0_1()).expect("default write");
    let desc = limnifs_core::verify::profile_descriptor_from_manifest(&artifact.bytes)
        .expect("manifest walks");
    assert!(
        desc.is_none(),
        "a profile-less write emits no descriptor: {desc:?}"
    );

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn long_profile_name_is_clamped_to_the_wire_cap() {
    let temp = workdir("clamp");
    let src = temp.join("src");
    stage(&src);
    let long = "x".repeat(100);
    let artifact =
        write_directory_with_config_and_profile(&src, &WriteConfig::default_v0_1(), Some(&long))
            .expect("write");
    let desc = limnifs_core::verify::profile_descriptor_from_manifest(&artifact.bytes)
        .expect("manifest walks")
        .expect("descriptor present");
    assert_eq!(
        desc.profile_name.as_deref().map(str::len),
        Some(64),
        "the name is clamped to the 64-byte wire cap"
    );

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn layer_write_with_profile_emits_the_descriptor() {
    let temp = workdir("layer");
    let base_src = temp.join("base-src");
    stage(&base_src);
    let base =
        write_directory_with_config(&base_src, &WriteConfig::default_v0_1()).expect("base write");
    let base_image = materialize(&temp.join("base-image"), &base);

    let layer_src = temp.join("layer-src");
    std::fs::create_dir_all(&layer_src).expect("mkdir");
    std::fs::write(layer_src.join("extra.txt"), "layer extra\n".repeat(32)).expect("write");

    let layer = write_layer_with_profile(
        &base_image,
        &layer_src,
        &WriteConfig::default_v0_1(),
        Some("archive"),
    )
    .expect("layer write");
    let desc = limnifs_core::verify::profile_descriptor_from_manifest(&layer.bytes)
        .expect("manifest walks")
        .expect("the layer carries its descriptor");
    assert_eq!(desc.profile_name.as_deref(), Some("archive"));

    let report = limnifs_core::verify::manifest_root(&layer.bytes).expect("root");
    assert_eq!(
        report.root, layer.merkle_root,
        "no Merkle slot on the layer path"
    );
    assert_eq!(report.extra_bytes_remaining, 0, "trailer attributed");

    let _ = std::fs::remove_dir_all(&temp);
}
