//! #592 — deep verification and self-healing repair orchestrator.

use std::path::{Path, PathBuf};

use limnifs_core::deep_repair::{
    deep_verify_and_repair, DeepVerifyOptions, RepairStatus, SlabProblem, DEEP_REPAIR_JSON_VERSION,
};
use limnifs_write::{write_directory_with_config, EcConfig, WriteArtifact, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-deep-repair-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn pseudorandom(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9).wrapping_add(1);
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

/// Build an EC-protected image (k data shards, m parity shards) and
/// return the manifest path + the artifact.
fn ec_image(name: &str, k: u8, m: u8) -> (PathBuf, WriteArtifact) {
    let work = workdir(name);
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("payload.bin"), pseudorandom(0x00C0_FFEE, 240_000)).expect("payload");
    std::fs::write(tree.join("small.txt"), b"inline text").expect("small");
    let mut cfg = WriteConfig::default_v0_1();
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg.ec = Some(EcConfig { k, m });
    let artifact = write_directory_with_config(&tree, &cfg).expect("write");
    assert!(!artifact.slabs.is_empty());
    assert_eq!(artifact.ec_parity.len(), artifact.slabs.len());
    let manifest = work.join("image.lim");
    write_artifact(&artifact, &manifest);
    (manifest, artifact)
}

fn slab_path(manifest: &Path, artifact: &WriteArtifact, idx: usize) -> PathBuf {
    let name = artifact.slabs[idx]
        .locator
        .rsplit(['/', ':'])
        .next()
        .expect("name");
    manifest.parent().expect("parent").join(name)
}

#[test]
fn healthy_ec_image_verifies_clean() {
    let (manifest, artifact) = ec_image("healthy", 4, 2);
    let report =
        deep_verify_and_repair(&manifest, &DeepVerifyOptions::default()).expect("deep verify");
    assert!(
        report.is_clean(),
        "no issues on a healthy image: {report:?}"
    );
    assert!(report.is_healthy());
    assert!(report.read_only);
    assert_eq!(report.version, DEEP_REPAIR_JSON_VERSION);
    assert_eq!(report.mode, "full");
    assert_eq!(report.sample_seed, None);
    assert_eq!(report.sample_count, None);
    assert_eq!(report.slabs_total, artifact.slabs.len());
    assert_eq!(report.slabs_ok, artifact.slabs.len());
    assert!(report.drops_verified >= 1);
    assert_eq!(report.slabs_repaired, 0);
    assert_eq!(report.slabs_unrepairable, 0);

    // The report is a versioned serde document (hex hashes included).
    let json = serde_json::to_string(&report).expect("serialize report");
    let value: serde_json::Value = serde_json::from_str(&json).expect("json");
    assert_eq!(value["version"], 1);
    assert_eq!(value["mode"], "full");
    assert_eq!(value["read_only"], true);
    let back: limnifs_core::deep_repair::DeepRepairReport =
        serde_json::from_str(&json).expect("deserialize report");
    assert_eq!(back, report);
}

#[test]
fn corrupt_slab_detected_read_only_then_repaired() {
    let (manifest, artifact) = ec_image("repair", 4, 2);
    let path = slab_path(&manifest, &artifact, 0);
    let original = std::fs::read(&path).expect("slab");

    // Flip one byte in the middle of the slab: one data shard's hash
    // breaks, within the m = 2 parity budget.
    let mut corrupted = original.clone();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0x01;
    std::fs::write(&path, &corrupted).expect("corrupt slab");

    // Read-only: detected, no writes.
    let read_only =
        deep_verify_and_repair(&manifest, &DeepVerifyOptions::default()).expect("read-only pass");
    assert!(!read_only.is_clean());
    assert!(read_only.read_only);
    assert_eq!(read_only.issues.len(), 1);
    let issue = &read_only.issues[0];
    assert_eq!(issue.problem, SlabProblem::Corrupt);
    assert_eq!(issue.status, RepairStatus::Planned);
    assert!(!read_only.is_healthy());
    assert_eq!(
        std::fs::read(&path).expect("slab"),
        corrupted,
        "read-only pass must not write"
    );

    // Repair: the slab is rebuilt from its parity sidecar and re-verified.
    let repaired = deep_verify_and_repair(
        &manifest,
        &DeepVerifyOptions {
            repair: true,
            ..DeepVerifyOptions::default()
        },
    )
    .expect("repair pass");
    assert_eq!(repaired.slabs_repaired, 1);
    assert_eq!(repaired.slabs_unrepairable, 0);
    assert!(repaired.is_healthy());
    assert!(!repaired.read_only);
    assert_eq!(repaired.issues[0].status, RepairStatus::Repaired);
    assert!(
        !repaired.issues[0].reconstructed.is_empty(),
        "reconstructed shard indices are reported"
    );
    assert_eq!(
        std::fs::read(&path).expect("repaired slab"),
        original,
        "repaired slab is byte-identical to the original"
    );

    // A subsequent verify passes.
    let clean =
        deep_verify_and_repair(&manifest, &DeepVerifyOptions::default()).expect("re-verify");
    assert!(clean.is_clean());
    assert!(clean.is_healthy());
}

#[test]
fn damage_beyond_the_parity_budget_is_unrepairable() {
    let (manifest, artifact) = ec_image("unrepairable", 4, 2);
    let path = slab_path(&manifest, &artifact, 0);
    let original = std::fs::read(&path).expect("slab");
    // Damage three of the four data shards: more than m = 2.
    let shard_len = original.len().div_ceil(4);
    let mut broken: Vec<u8> = original.clone();
    for shard in 0..3usize {
        let at = shard * shard_len + shard_len / 2;
        broken[at] ^= 0xFF;
    }
    std::fs::write(&path, &broken).expect("corrupt slab");

    let report = deep_verify_and_repair(
        &manifest,
        &DeepVerifyOptions {
            repair: true,
            ..DeepVerifyOptions::default()
        },
    )
    .expect("repair pass");
    assert_eq!(report.slabs_unrepairable, 1);
    assert_eq!(report.slabs_repaired, 0);
    assert!(!report.is_healthy());
    assert_eq!(report.issues.len(), 1);
    assert_eq!(report.issues[0].problem, SlabProblem::Corrupt);
    assert_eq!(report.issues[0].status, RepairStatus::Unrepairable);
    assert_eq!(
        std::fs::read(&path).expect("slab"),
        broken,
        "an unrepairable slab is left untouched"
    );
}

#[test]
fn missing_parity_sidecar_and_missing_slab_are_classified() {
    let (manifest, artifact) = ec_image("missing", 2, 2);
    let path = slab_path(&manifest, &artifact, 0);
    let original = std::fs::read(&path).expect("slab");

    // No parity sidecar + corrupted slab → unrepairable with detail.
    let ec_name = format!(
        "{}.ec",
        path.file_name().expect("name").to_str().expect("utf8")
    );
    let ec_path = path.with_file_name(&ec_name);
    let saved_ec = std::fs::read(&ec_path).expect("ec sidecar");
    std::fs::write(&ec_path, b"not a parity sidecar").expect("break parity sidecar");
    let mut corrupted = original.clone();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0x01;
    std::fs::write(&path, &corrupted).expect("corrupt slab");
    let report = deep_verify_and_repair(
        &manifest,
        &DeepVerifyOptions {
            repair: true,
            ..DeepVerifyOptions::default()
        },
    )
    .expect("pass");
    assert_eq!(report.issues[0].status, RepairStatus::Unrepairable);
    assert!(report.issues[0].detail.is_some());

    // Restore parity, delete the slab file: missing + k = 2 parity
    // shards reconstruct the whole slab.
    std::fs::write(&ec_path, &saved_ec).expect("restore parity");
    std::fs::remove_file(&path).expect("remove slab");
    let read_only =
        deep_verify_and_repair(&manifest, &DeepVerifyOptions::default()).expect("read-only");
    assert_eq!(read_only.issues[0].problem, SlabProblem::Missing);
    assert_eq!(read_only.issues[0].status, RepairStatus::Planned);
    let repaired = deep_verify_and_repair(
        &manifest,
        &DeepVerifyOptions {
            repair: true,
            ..DeepVerifyOptions::default()
        },
    )
    .expect("repair pass");
    assert_eq!(repaired.issues[0].status, RepairStatus::Repaired);
    assert_eq!(
        std::fs::read(&path).expect("slab"),
        original,
        "missing slab rebuilt from parity"
    );
    let clean = deep_verify_and_repair(&manifest, &DeepVerifyOptions::default()).expect("verify");
    assert!(clean.is_clean());
}

#[test]
fn sampled_mode_verifies_a_deterministic_sample() {
    let (manifest, _artifact) = ec_image("sampled", 2, 2);
    let opts = DeepVerifyOptions {
        sample: Some((42, 1)),
        repair: false,
    };
    let report = deep_verify_and_repair(&manifest, &opts).expect("sampled pass");
    assert_eq!(report.mode, "sampled");
    assert_eq!(report.sample_seed, Some(42));
    assert_eq!(report.sample_count, Some(1));
    assert_eq!(report.drops_verified, 1);
    assert!(report.is_clean());
}

#[test]
fn lmsk_v2_frames_are_counted() {
    let work = workdir("frames");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    // Compressible patterned content (lz4-compressible → seekable codec).
    let data: Vec<u8> = (0..1_500_000u32)
        .map(|i| u8::try_from((i * 73 + 11) % 251).expect("fits u8"))
        .collect();
    std::fs::write(tree.join("big.bin"), &data).expect("big");
    let mut cfg = WriteConfig::default_v0_1();
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg.defaults.seekable_v2 = true;
    cfg.skip_chunking = true;
    let artifact = write_directory_with_config(&tree, &cfg).expect("write");
    let manifest = work.join("image.lim");
    write_artifact(&artifact, &manifest);

    let report =
        deep_verify_and_repair(&manifest, &DeepVerifyOptions::default()).expect("deep verify");
    assert!(report.is_clean());
    assert_eq!(report.drops_verified, 1);
    // 1.5 MB in 256 KiB frames = 6 frames.
    assert_eq!(report.frames_verified, 6);
}
