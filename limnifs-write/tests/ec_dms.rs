//! Erasure coding + DMS policy writer integration (#270):
//! emits flag-gated `ec_params` (§5.6) and `dms_policy` (§5.7),
//! hashes both into the Merkle root (writer/reader parity), sets
//! `ec_descriptor = 0x01` on slabs, generates `.ec` parity sidecars,
//! and repairs multi-shard bitrot offline back to byte-exact health.
//!
//! Reader/writer root parity across every writer path (#521): the
//! reader (`verify::manifest_root`) hashes the EC/DMS sections
//! whenever their flag-gated bytes are present, so each path that
//! emits them — the directory build, the layer build (whose
//! `delta_linkage.base_root` must also be the base's *reader* root),
//! the RW commit, the stream writer, and the metadata-only
//! turnover/compaction rebuild — must record exactly that root. Paths
//! that never emit the sections (flatten) keep the slots empty on
//! both sides.

use std::path::{Path, PathBuf};

use limnifs_core::ec_repair::{repair_slab_bytes, SlabParitySet};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_dms_policy, parse_ec_params, parse_feature_flags_section, parse_manifest_header,
    parse_metadata_reference, parse_slab_header, parse_slab_index, verify, ManifestCursor,
    ManifestRoot, FEATURE_FLAG_DMS, FEATURE_FLAG_EC,
};
use limnifs_write::rw::RwImage;
use limnifs_write::stream::{EntryMeta, StreamWriter};
use limnifs_write::{
    write_directory_with_config, write_layer, DmsConfig, DmsShareConfig, EcConfig, WriteArtifact,
    WriteConfig,
};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-ec-dms-{name}-{}-{seq}",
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

fn write_artifact(artifact: &WriteArtifact, manifest: &Path) {
    let dir = manifest.parent().expect("parent");
    std::fs::write(manifest, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    for parity in &artifact.ec_parity {
        let name = parity.locator.rsplit(['/', ':']).next().expect("name");
        std::fs::write(dir.join(name), &parity.bytes).expect("parity");
    }
}

#[test]
fn ec_and_dms_emit_merkle_parity_and_offline_two_shard_repair() {
    let work = workdir("full");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let data = pseudorandom(0xDEAD_BEEF, 240_000);
    std::fs::write(tree.join("payload.bin"), &data).expect("payload");
    std::fs::write(tree.join("small.txt"), b"inline text").expect("small");

    let mut cfg = WriteConfig::default_v0_1();
    cfg.ec = Some(EcConfig { k: 4, m: 2 });
    cfg.dms = Some(DmsConfig {
        k: 2,
        n: 3,
        shares: vec![
            DmsShareConfig {
                custodian_id: "alice".into(),
                share_data: vec![0x01; 32],
            },
            DmsShareConfig {
                custodian_id: "bob".into(),
                share_data: vec![0x02; 32],
            },
            DmsShareConfig {
                custodian_id: "carol".into(),
                share_data: vec![0x03; 32],
            },
        ],
        reconstruction_hint: Some("combine any two shares".into()),
    });

    let artifact = write_directory_with_config(&tree, &cfg).expect("write");
    assert!(!artifact.slabs.is_empty());
    assert_eq!(artifact.ec_parity.len(), artifact.slabs.len());

    let manifest = work.join("image.lim");
    write_artifact(&artifact, &manifest);

    // 1. Writer/reader Merkle root parity — both EC and DMS slots are
    //    hashed by both writer and reader.
    let report = verify::manifest_root(&artifact.bytes).expect("verify root");
    assert_eq!(
        report.root, artifact.merkle_root,
        "EC+DMS manifest root must match writer bit-for-bit"
    );
    assert_eq!(report.extra_bytes_remaining, 0);

    // 2. Parse flags, ec_params, dms_policy, and slab headers back.
    let mut cursor = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    let flags = parse_feature_flags_section(&mut cursor).expect("flags");
    assert!(flags.get(FEATURE_FLAG_EC).is_some());
    assert!(flags.get(FEATURE_FLAG_DMS).is_some());
    parse_metadata_reference(&mut cursor).expect("meta");
    let slab_index = parse_slab_index(&mut cursor).expect("slab_index");
    let ec_params = parse_ec_params(&mut cursor).expect("ec_params");
    assert_eq!((ec_params.k, ec_params.m), (4, 2));
    let dms_policy = parse_dms_policy(&mut cursor).expect("dms_policy");
    assert_eq!((dms_policy.k, dms_policy.n), (2, 3));
    assert_eq!(dms_policy.shares.len(), 3);
    assert_eq!(
        dms_policy.reconstruction_hint.as_deref(),
        Some("combine any two shares")
    );

    let slab0_header =
        parse_slab_header(&mut ManifestCursor::new(&artifact.slabs[0].bytes)).expect("slab header");
    assert!(
        slab0_header.has_erasure_coding(),
        "slab header must declare EC"
    );

    // 3. Corrupt TWO distinct data shards of slab 0 on disk, confirm
    //    verify_store fails, then run offline Reed-Solomon repair and
    //    confirm byte-exact recovery + ImageReader read-back.
    let slab_name = artifact.slabs[0]
        .locator
        .rsplit(['/', ':'])
        .next()
        .expect("name");
    let slab_path = work.join(slab_name);
    let ec_path = work.join(format!("{slab_name}.ec"));
    let parity =
        SlabParitySet::deserialize(&std::fs::read(&ec_path).expect("read ec")).expect("parse ec");

    let mut corrupt = std::fs::read(&slab_path).expect("read slab");
    // Corrupt data shard 1 (middle of solid window) and data shard 3 (tail).
    corrupt[parity.shard_len + 42] ^= 0xFF;
    corrupt[parity.shard_len * 3 + 11] ^= 0x55;
    std::fs::write(&slab_path, &corrupt).expect("write corrupt");

    let degraded_store = SlabStore::load_mmap(&manifest, &slab_index).expect("load degraded");
    assert!(
        !verify::verify_store(&degraded_store).is_ok(),
        "corrupted slab must fail drop verification"
    );
    drop(degraded_store);

    let outcome = repair_slab_bytes(Some(&corrupt), &parity).expect("repair");
    assert_eq!(outcome.reconstructed, vec![1, 3]);
    assert_eq!(outcome.slab_bytes, artifact.slabs[0].bytes);
    std::fs::write(&slab_path, &outcome.slab_bytes).expect("write repaired");

    // Verify + full read-back after repair.
    let healthy_store = SlabStore::load_mmap(&manifest, &slab_index).expect("load healthy");
    assert!(verify::verify_store(&healthy_store).is_ok());

    let reader = ImageReader::open(&manifest, ReadConfig::default()).expect("open reader");
    let f = reader.file("payload.bin").expect("open payload");
    let mut read_back = vec![0u8; data.len()];
    let n = f.read_at(0, &mut read_back).expect("read_at");
    assert_eq!(n, data.len());
    assert_eq!(read_back, data);
}

/// `WriteConfig` with RS(4, 2) erasure coding and a 2-of-3 Shamir
/// DMS policy — both optional sections present, both flag-gated.
fn ec_dms_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.ec = Some(EcConfig { k: 4, m: 2 });
    cfg.dms = Some(DmsConfig {
        k: 2,
        n: 3,
        shares: vec![
            DmsShareConfig {
                custodian_id: "alice".into(),
                share_data: vec![0x01; 32],
            },
            DmsShareConfig {
                custodian_id: "bob".into(),
                share_data: vec![0x02; 32],
            },
            DmsShareConfig {
                custodian_id: "carol".into(),
                share_data: vec![0x03; 32],
            },
        ],
        reconstruction_hint: Some("combine any two shares".into()),
    });
    cfg
}

/// Parse the writer's 37-byte delta-linkage section from the manifest
/// tail (the writer always emits it last, at a fixed width).
fn delta_linkage_at_tail(manifest: &[u8]) -> limnifs_core::delta_linkage::DeltaLinkage {
    let tail = manifest
        .len()
        .checked_sub(limnifs_core::verify::WRITER_DELTA_LINKAGE_LEN);
    let start = tail.expect("manifest carries a delta-linkage tail");
    let mut cursor = ManifestCursor::new(&manifest[start..]);
    limnifs_core::delta_linkage::parse_delta_linkage(&mut cursor).expect("delta linkage parses")
}

/// Parse a manifest's flag-gated EC/DMS sections back (asserting the
/// flags declare them) and return the parsed values.
fn ec_dms_sections(manifest: &[u8]) -> (limnifs_core::EcParams, limnifs_core::DmsPolicy) {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).expect("header");
    let flags = parse_feature_flags_section(&mut cursor).expect("flags");
    assert!(flags.get(FEATURE_FLAG_EC).is_some(), "EC flag declared");
    assert!(flags.get(FEATURE_FLAG_DMS).is_some(), "DMS flag declared");
    parse_metadata_reference(&mut cursor).expect("metadata reference");
    parse_slab_index(&mut cursor).expect("slab index");
    let ec = parse_ec_params(&mut cursor).expect("ec_params");
    let dms = parse_dms_policy(&mut cursor).expect("dms_policy");
    (ec, dms)
}

fn assert_reader_root_parity(artifact: &WriteArtifact, label: &str) -> ManifestRoot {
    let report = verify::manifest_root(&artifact.bytes).unwrap_or_else(|e| panic!("{label}: {e}"));
    assert_eq!(
        report.root, artifact.merkle_root,
        "{label}: reader root must equal the writer-recorded root"
    );
    assert_eq!(
        report.extra_bytes_remaining, 0,
        "{label}: every trailing byte must be attributed"
    );
    report.root
}

#[test]
fn layer_over_ec_dms_base_anchors_the_base_reader_root() {
    // #521: the layer writer re-derives its `delta_linkage.base_root`
    // from the base manifest. A base carrying `ec_params`/`dms_policy`
    // sections must anchor the root READERS compute for it (both
    // sections hashed), not a re-derivation with those slots empty.
    let work = workdir("layer-base");
    let base_tree = work.join("base");
    let layer_tree = work.join("layer");
    std::fs::create_dir_all(&base_tree).expect("base tree");
    std::fs::create_dir_all(&layer_tree).expect("layer tree");
    let data = pseudorandom(0x1234_5678, 220_000);
    std::fs::write(base_tree.join("payload.bin"), &data).expect("base payload");
    std::fs::write(base_tree.join("note.txt"), b"base note").expect("base note");
    std::fs::write(layer_tree.join("payload.bin"), &data).expect("same payload in layer");
    std::fs::write(layer_tree.join("added.txt"), b"added in the layer").expect("added");

    let base_artifact = write_directory_with_config(&base_tree, &ec_dms_config()).expect("base");
    assert!(!base_artifact.slabs.is_empty());
    let base_manifest = work.join("base.lim");
    write_artifact(&base_artifact, &base_manifest);
    let (base_ec, base_dms) = ec_dms_sections(&base_artifact.bytes);
    assert_eq!((base_ec.k, base_ec.m), (4, 2));
    assert_eq!((base_dms.k, base_dms.n), (2, 3));
    let base_root = assert_reader_root_parity(&base_artifact, "EC+DMS base");

    // The layer itself is a plain build over the EC/DMS base.
    let layer_artifact =
        write_layer(&base_manifest, &layer_tree, &WriteConfig::default_v0_1()).expect("layer");
    let layer_root = assert_reader_root_parity(&layer_artifact, "layer over EC+DMS base");
    assert_ne!(layer_root, base_root);

    let linkage = delta_linkage_at_tail(&layer_artifact.bytes);
    assert_eq!(
        linkage.base_root, base_root,
        "delta_linkage.base_root must be the base's reader root"
    );
    assert_eq!(linkage.base_root, base_artifact.merkle_root);

    // Layer-on-layer: the second layer anchors the first layer's
    // reader root too (that root includes the first delta-linkage
    // section, which the old re-derivation hashed empty).
    let layer_manifest = work.join("layer.lim");
    write_artifact(&layer_artifact, &layer_manifest);
    let top_tree = work.join("top");
    std::fs::create_dir_all(&top_tree).expect("top tree");
    std::fs::write(top_tree.join("top.txt"), b"top of the chain").expect("top");
    let top_artifact =
        write_layer(&layer_manifest, &top_tree, &WriteConfig::default_v0_1()).expect("top layer");
    let top_root = assert_reader_root_parity(&top_artifact, "layer over layer");
    assert_eq!(
        delta_linkage_at_tail(&top_artifact.bytes).base_root,
        layer_root
    );
    assert_ne!(top_root, layer_root);
}

#[test]
fn layer_with_ec_dms_config_matches_reader_root() {
    // The LAYER itself emits EC/DMS: `assemble` hashes the sections it
    // emits and the reader hashes the same flag-gated bytes.
    let work = workdir("layer-ec");
    let base_tree = work.join("base");
    let layer_tree = work.join("layer");
    std::fs::create_dir_all(&base_tree).expect("base tree");
    std::fs::create_dir_all(&layer_tree).expect("layer tree");
    std::fs::write(base_tree.join("base.txt"), b"only in the base").expect("base file");
    let fresh = pseudorandom(0x0BAD_C0DE, 190_000);
    std::fs::write(layer_tree.join("fresh.bin"), &fresh).expect("fresh layer content");

    let base_artifact =
        write_directory_with_config(&base_tree, &WriteConfig::default_v0_1()).expect("base");
    let base_root = assert_reader_root_parity(&base_artifact, "plain base");
    let base_manifest = work.join("base.lim");
    write_artifact(&base_artifact, &base_manifest);

    let layer_artifact = write_layer(&base_manifest, &layer_tree, &ec_dms_config()).expect("layer");
    assert!(!layer_artifact.slabs.is_empty());
    assert_eq!(layer_artifact.ec_parity.len(), layer_artifact.slabs.len());
    let (ec, dms) = ec_dms_sections(&layer_artifact.bytes);
    assert_eq!((ec.k, ec.m), (4, 2));
    assert_eq!(dms.shares.len(), 3);
    assert_reader_root_parity(&layer_artifact, "EC+DMS layer");
    assert_eq!(
        delta_linkage_at_tail(&layer_artifact.bytes).base_root,
        base_root
    );
}

#[test]
fn rw_commit_with_ec_dms_matches_reader_root() {
    // The RW path rebuilds through `write_directory_with_config`, so
    // its commits emit and hash EC/DMS exactly like the directory
    // build; reopening and committing again must keep the parity.
    let work = workdir("rw");
    let manifest = work.join("rw.lim");
    let payload = pseudorandom(0xA11CE, 150_000);

    let mut image = RwImage::create_new(&manifest, ec_dms_config());
    image.add_file("/a.bin", &payload).expect("add");
    let first = image.commit().expect("first commit");
    assert_eq!(first.ec_parity.len(), first.slabs.len());
    let (ec, _) = ec_dms_sections(&first.bytes);
    assert_eq!((ec.k, ec.m), (4, 2));
    let first_root = assert_reader_root_parity(&first, "RW first commit");

    let mut image = RwImage::open(&manifest, ec_dms_config()).expect("reopen");
    assert_eq!(image.read_file("/a.bin").expect("read"), payload);
    image
        .update_file("/a.bin", &pseudorandom(0xB0B, 160_000))
        .expect("update");
    let second = image.commit().expect("second commit");
    assert_reader_root_parity(&second, "RW second commit");
    assert_ne!(second.merkle_root, first_root);
}

#[test]
fn stream_writer_with_ec_dms_matches_reader_root() {
    // The streaming writer honors `WriteConfig::{ec, dms}` like every
    // other path (it used to drop both silently).
    let config = ec_dms_config();
    let mut writer = StreamWriter::new(&config).expect("stream writer");
    let data = pseudorandom(0x5EED, 200_000);
    let mut reader = std::io::Cursor::new(data.clone());
    writer
        .add_file("payload.bin", EntryMeta::new(0, 0o644), &[], &mut reader)
        .expect("add stream entry");
    let artifact = writer.finish().expect("finish");
    assert!(!artifact.slabs.is_empty());
    assert_eq!(artifact.ec_parity.len(), artifact.slabs.len());
    let (ec, dms) = ec_dms_sections(&artifact.bytes);
    assert_eq!((ec.k, ec.m), (4, 2));
    assert_eq!(dms.shares.len(), 3);
    let _ = assert_reader_root_parity(&artifact, "stream writer");
}

#[test]
fn turnover_of_ec_dms_image_matches_reader_root() {
    // `turnover::run` → `compact_image` never emits an `ec_params`
    // section (the compacted slab has no parity), so it must also not
    // declare the EC flag — a reader would parse a section that is
    // not there. The DMS policy is image-level and carried verbatim,
    // hashed exactly as the reader hashes it.
    let work = workdir("turnover");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let data = pseudorandom(0x7E57, 200_000);
    std::fs::write(tree.join("payload.bin"), &data).expect("payload");
    let artifact = write_directory_with_config(&tree, &ec_dms_config()).expect("write");
    let slab_bytes = artifact.slab_bytes().expect("single slab");

    let result = limnifs_write::turnover::run(&artifact.bytes, slab_bytes).expect("turnover");
    let report = verify::manifest_root(&result.manifest_bytes).expect("turnover root");
    assert_eq!(report.root, result.merkle_root, "turnover root parity");
    assert_eq!(report.extra_bytes_remaining, 0);

    let mut cursor = ManifestCursor::new(&result.manifest_bytes);
    parse_manifest_header(&mut cursor).expect("header");
    let flags = parse_feature_flags_section(&mut cursor).expect("flags");
    assert!(
        flags.get(FEATURE_FLAG_EC).is_none(),
        "compaction must drop the EC flag with the section"
    );
    assert!(flags.get(FEATURE_FLAG_DMS).is_some(), "DMS flag carried");
    parse_metadata_reference(&mut cursor).expect("metadata reference");
    parse_slab_index(&mut cursor).expect("slab index");
    let policy = parse_dms_policy(&mut cursor).expect("dms_policy carried verbatim");
    assert_eq!((policy.k, policy.n), (2, 3));
    assert_eq!(policy.shares.len(), 3);
    assert_eq!(
        policy.reconstruction_hint.as_deref(),
        Some("combine any two shares")
    );

    // The rebuilt image is a standalone, readable image.
    let new_manifest = work.join("turnover.lim");
    std::fs::write(&new_manifest, &result.manifest_bytes).expect("write manifest");
    std::fs::write(
        work.join("slab-0.bin"),
        result.slab_bytes.as_deref().expect("compacted slab"),
    )
    .expect("write slab");
    let reader = ImageReader::open(&new_manifest, ReadConfig::default()).expect("open turnover");
    let file = reader.file("payload.bin").expect("payload");
    let mut read_back = vec![0u8; data.len()];
    let n = file.read_at(0, &mut read_back).expect("read_at");
    assert_eq!(n, data.len());
    assert_eq!(read_back, data);
}
