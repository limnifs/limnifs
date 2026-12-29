//! Round-trip the committed JSON schema vectors (#591) against the
//! documented `limnifs-core` document types.

use std::path::PathBuf;

use limnifs_core::anchor::{AnchorReport, AnchorStatus};
use limnifs_core::deep_repair::{DeepRepairReport, RepairStatus};
use limnifs_core::erasure::{EraseDropsReport, ErasureAuditReport, ErasureRecord};
use limnifs_core::por::{ChallengeSet, DropChallenge, FrameLayout, FrameResponse, PorVerdict};
use limnifs_core::prove::{Predicate, Proof, VerifiedProof};
use serde::de::DeserializeOwned;
use serde::Serialize;

fn read(name: &str) -> serde_json::Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(name);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    serde_json::from_str(&text).expect("valid JSON")
}

fn roundtrip<T: Serialize + DeserializeOwned + PartialEq>(name: &str) -> T {
    let value = read(name);
    let parsed: T = serde_json::from_value(value.clone())
        .unwrap_or_else(|e| panic!("{name}: deserialize: {e}"));
    let reserialized = serde_json::to_value(&parsed).expect("serialize");
    assert_eq!(reserialized, value, "{name}: round-trip mismatch");
    parsed
}

#[test]
fn por_vectors_round_trip() {
    let set: ChallengeSet = roundtrip("por-challenge-set.json");
    set.validate().expect("challenge set version is current");
    assert_eq!(set.version, limnifs_core::por::POR_JSON_VERSION);
    let single: DropChallenge = roundtrip("por-drop-challenge.json");
    assert_eq!(set.drops, vec![single.clone()]);
    let responses: Vec<FrameResponse> = roundtrip("por-frame-response.json");
    let verdict: PorVerdict = roundtrip("por-verdict.json");
    let _: FrameResponse = roundtrip("por-frame-response-single.json");
    let _: FrameLayout = roundtrip("por-frame-layout.json");
    let verdict_single: PorVerdict = roundtrip("por-verdict-single.json");
    assert_eq!(responses.len(), single.indices.len());
    assert_eq!(verdict, verdict_single);
    assert!(verdict.is_ok(), "the deterministic responses verify");
    assert_eq!(verdict.verified, responses.len());
    assert_eq!(verdict.plaintext_bytes, 2 * 4096);
}

#[test]
fn selective_disclosure_vectors_round_trip() {
    let _: Proof = roundtrip("proof-membership.json");
    let _: Proof = roundtrip("proof-predicate.json");
    let _: Predicate = roundtrip("predicate.json");
    let _: Predicate = roundtrip("predicate-hash-prefix.json");
    let _: VerifiedProof = roundtrip("verified-proof-membership.json");
    let _: VerifiedProof = roundtrip("verified-proof-predicate.json");
}

#[test]
fn erasure_and_anchor_vectors_round_trip() {
    let record: ErasureRecord = roundtrip("erasure-record.json");
    assert_eq!(record.drops.len(), 2);
    let _: ErasureAuditReport = roundtrip("erasure-audit.json");
    let erased: EraseDropsReport = roundtrip("erase-drops-report.json");
    assert_eq!(erased.erased, vec![[0x11; 32]]);
    assert_eq!(erased.already_erased, vec![[0x22; 32]]);
    let report: AnchorReport = roundtrip("anchor-report.json");
    assert!(matches!(report.status, AnchorStatus::Verified { .. }));
    let pending: AnchorReport = roundtrip("anchor-report-pending.json");
    assert!(matches!(pending.status, AnchorStatus::Pending));
}

#[test]
fn deep_repair_report_vector_round_trips() {
    let report: DeepRepairReport = roundtrip("deep-repair-report.json");
    assert_eq!(
        report.version,
        limnifs_core::deep_repair::DEEP_REPAIR_JSON_VERSION
    );
    assert_eq!(report.issues.len(), 1);
    assert_eq!(report.issues[0].status, RepairStatus::Repaired);
    assert!(report.is_healthy());
    assert!(!report.is_clean());
}
