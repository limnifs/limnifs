//! Erasure coding + DMS policy writer integration (#270):
//! emits flag-gated `ec_params` (§5.6) and `dms_policy` (§5.7),
//! hashes both into the Merkle root (writer/reader parity), sets
//! `ec_descriptor = 0x01` on slabs, generates `.ec` parity sidecars,
//! and repairs multi-shard bitrot offline back to byte-exact health.

use std::path::{Path, PathBuf};

use limnifs_core::ec_repair::{repair_slab_bytes, SlabParitySet};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_dms_policy, parse_ec_params, parse_feature_flags_section, parse_manifest_header,
    parse_metadata_reference, parse_slab_header, parse_slab_index, verify, ManifestCursor,
    FEATURE_FLAG_DMS, FEATURE_FLAG_EC,
};
use limnifs_write::{
    write_directory_with_config, DmsConfig, DmsShareConfig, EcConfig, WriteArtifact, WriteConfig,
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
