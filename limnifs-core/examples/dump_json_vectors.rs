//! Dump the committed JSON schema vectors (#591) into a directory.
//!
//! Generates deterministic fixtures (an LMSK v2 image challenged through
//! the `PoR` protocol, a small image proved through selective disclosure,
//! plus fixed erasure and anchor-report values), serializes the
//! `limnifs-core` document types with `serde_json`, and writes one JSON
//! file per vector. The committed copies live in
//! `limnifs-conformance/vectors/` and are round-tripped by that crate's
//! `tests/json_vectors.rs`.
//!
//! Usage: `cargo run -p limnifs-core --example dump_json_vectors -- <out_dir>`

use std::path::{Path, PathBuf};

use limnifs_core::anchor::{AnchorReport, AnchorStatus};
use limnifs_core::deep_repair::{
    DeepRepairReport, RepairStatus, SlabIssue, SlabProblem, DEEP_REPAIR_JSON_VERSION,
};
use limnifs_core::erasure::{EraseDropsReport, ErasureAuditReport, ErasureRecord};
use limnifs_core::por::{
    challenge_set, frame_layout, respond, verify_response, DropChallenge, FrameResponse, PorVerdict,
};
use limnifs_core::prove::{
    prove_membership, prove_predicate, verify_membership, verify_predicate, Predicate, Proof,
    VerifiedProof,
};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, ManifestCursor,
};
use limnifs_write::{write_directory_with_config, WriteConfig};

const PIN: u64 = 1_700_000_000;
const SEED: [u8; 32] = [0x42; 32];

fn write_json<T: serde::Serialize>(dir: &Path, name: &str, value: &T) {
    let text = serde_json::to_string_pretty(value).expect("serialize vector");
    std::fs::write(dir.join(name), format!("{text}\n")).expect("write vector");
    eprintln!("wrote {name}");
}

fn deterministic_config() -> WriteConfig {
    let mut config = WriteConfig::default_v0_1()
        .with_source_date_epoch(PIN)
        .with_normalized_metadata();
    config.defaults.text_codec = "lz4".into();
    config.defaults.binary_codec = "lz4".into();
    config
}

/// Build an image with one LMSK v2 drop: one file, no chunking, the
/// whole file becomes a single seekable container.
fn por_fixture() -> (SlabStore, [u8; 32]) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let content: Vec<u8> = (0..2_621_440u32)
        .map(|i| u8::try_from((i * 73 + 11) % 251).expect("fits u8"))
        .collect();
    std::fs::write(tmp.path().join("big.bin"), &content).expect("write big.bin");

    let mut config = deterministic_config();
    config.defaults.seekable_v2 = true;
    // Small frames keep the response vectors compact.
    config.defaults.seekable_frame_bytes = Some(4096);
    config.skip_chunking = true;
    let artifact = write_directory_with_config(tmp.path(), &config).expect("pack por fixture");
    let slabs: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.clone()).collect();
    let store = SlabStore::from_bytes(slabs).expect("slab store");
    let mut drop_id = None;
    for id in store.drop_index_keys() {
        if frame_layout(&store, id).ok().flatten().is_some() {
            drop_id = Some(*id);
            break;
        }
    }
    let drop_id = drop_id.expect("the fixture image has an LMSK v2 drop");
    (store, drop_id)
}

/// Build the small selective-disclosure fixture image (same shape as
/// `tests/prove.rs`) and return `(manifest, inline metadata blob)`.
fn proof_fixture() -> (Vec<u8>, Vec<u8>) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path();
    std::fs::create_dir_all(src.join("sub")).expect("mkdir sub");
    std::fs::write(src.join("visible.txt"), b"hello visible world\n").expect("write");
    std::fs::write(src.join("sub").join("secret.txt"), b"secret bytes\n").expect("write");
    std::fs::write(src.join("dup1.txt"), b"duplicate content\n").expect("write");
    std::fs::write(src.join("dup2.txt"), b"duplicate content\n").expect("write");

    let config = deterministic_config();
    let artifact = write_directory_with_config(src, &config).expect("pack proof fixture");
    let mut cursor = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let mut meta_ref = parse_metadata_reference(&mut cursor).expect("metadata ref");
    let blob = meta_ref.inline_metadata.take().expect("inline metadata");
    (artifact.bytes, blob)
}

#[allow(clippy::too_many_lines)]
fn main() {
    let out = std::env::args().nth(1).map_or_else(
        || PathBuf::from("limnifs-conformance/vectors"),
        PathBuf::from,
    );
    std::fs::create_dir_all(&out).expect("create out dir");

    // ---- PoR documents over an LMSK v2 drop --------------------------
    let (store, drop_id) = por_fixture();
    let layout = frame_layout(&store, &drop_id)
        .expect("layout")
        .expect("lmsk v2");
    let set = challenge_set(
        &store,
        &[limnifs_format::DropId::from_bytes(drop_id)],
        &SEED,
        2,
    )
    .expect("challenge set");
    let indices = set.drops[0].indices.clone();
    let responses = respond(&store, &drop_id, &indices).expect("respond");
    let verdict = verify_response(&store, &drop_id, &indices, &responses).expect("verdict");
    assert!(verdict.is_ok(), "deterministic responses verify");

    write_json(&out, "por-challenge-set.json", &set);
    write_json(&out, "por-frame-response.json", &responses);
    write_json(&out, "por-verdict.json", &verdict);
    write_json(&out, "por-frame-layout.json", &layout);
    // Standalone shapes of the single documents inside the set.
    let single: &DropChallenge = &set.drops[0];
    write_json(&out, "por-drop-challenge.json", single);
    let first_frame: &FrameResponse = &responses[0];
    write_json(&out, "por-frame-response-single.json", first_frame);
    let verdict_copy: &PorVerdict = &verdict;
    write_json(&out, "por-verdict-single.json", verdict_copy);

    // ---- Selective-disclosure documents ------------------------------
    let (manifest, blob) = proof_fixture();
    let root = limnifs_core::verify::manifest_root(&manifest)
        .expect("root")
        .root;
    let membership = prove_membership(&manifest, &blob, "/visible.txt").expect("prove membership");
    let predicate = prove_predicate(
        &manifest,
        &blob,
        "/visible.txt",
        &[Predicate::SizeLe { max: 1000 }],
        None,
    )
    .expect("prove predicate");
    write_json(
        &out,
        "proof-membership.json",
        &Proof::Membership(membership.clone()),
    );
    write_json(
        &out,
        "proof-predicate.json",
        &Proof::Predicate(predicate.clone()),
    );
    write_json(&out, "predicate.json", &Predicate::SizeLe { max: 1000 });
    write_json(
        &out,
        "predicate-hash-prefix.json",
        &Predicate::HashPrefix {
            prefix: vec![0xab, 0xcd],
        },
    );
    let verified_membership = verify_membership(root, &membership).expect("verify membership");
    let verified_predicate = verify_predicate(root, &predicate).expect("verify predicate");
    write_json(
        &out,
        "verified-proof-membership.json",
        &VerifiedProof::Membership(verified_membership),
    );
    write_json(
        &out,
        "verified-proof-predicate.json",
        &VerifiedProof::Predicate(verified_predicate),
    );

    // ---- Erasure documents -------------------------------------------
    let record = ErasureRecord {
        timestamp_unix: 1_700_000_000,
        path: "/secret.txt".into(),
        drops: vec![[0x11; 32], [0x22; 32]],
        removed: 2,
        already_erased: 0,
        prev_hash: [0u8; 32],
        hash: [0x33; 32],
    };
    write_json(&out, "erasure-record.json", &record);
    let erase_drops_report = EraseDropsReport {
        record: record.clone(),
        erased: vec![[0x11; 32]],
        already_erased: vec![[0x22; 32]],
    };
    write_json(&out, "erase-drops-report.json", &erase_drops_report);
    let audit = ErasureAuditReport {
        records: 1,
        erased_drops: 2,
        remaining_key_envelopes: Vec::new(),
    };
    write_json(&out, "erasure-audit.json", &audit);

    // ---- Anchor verification report ----------------------------------
    let report = AnchorReport {
        digest: [0x44; 32],
        status: AnchorStatus::Verified {
            merkle_root: [0x55; 32],
            block_height: 850_000,
            block_time: 1_700_000_000,
        },
    };
    write_json(&out, "anchor-report.json", &report);
    let pending = AnchorReport {
        digest: [0x44; 32],
        status: AnchorStatus::Pending,
    };
    write_json(&out, "anchor-report-pending.json", &pending);

    // ---- Deep verify + repair report (#592) --------------------------
    let deep = DeepRepairReport {
        version: DEEP_REPAIR_JSON_VERSION,
        mode: "full".into(),
        sample_seed: None,
        sample_count: None,
        read_only: false,
        slabs_total: 2,
        slabs_ok: 2,
        drops_verified: 5,
        frames_verified: 0,
        slabs_repaired: 1,
        slabs_unrepairable: 0,
        issues: vec![SlabIssue {
            ordinal: 0,
            slab_hash: [0x66; 32],
            problem: SlabProblem::Corrupt,
            status: RepairStatus::Repaired,
            reconstructed: vec![1],
            failed_drops: vec![[0x77; 32]],
            detail: None,
        }],
    };
    write_json(&out, "deep-repair-report.json", &deep);
}
