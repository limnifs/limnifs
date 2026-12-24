//! Integration tests for selective disclosure (`limnifs_core::prove`):
//! build a real image with the writer, generate proofs, and verify
//! them against the manifest root alone.

use limnifs_core::prove::{
    prove_membership, prove_predicate, verify, verify_membership, verify_predicate, Predicate,
    Proof, PROOF_VERSION,
};
use limnifs_core::{
    hash_section, parse_feature_flags_section, parse_manifest_header, parse_metadata_reference,
    ManifestCursor, ManifestRoot,
};
use limnifs_write::{write_directory_with_config, WriteConfig};

const VISIBLE: &[u8] = b"hello visible world\n";
const SECRET: &[u8] = b"secret bytes\n";
const DUPLICATE: &[u8] = b"duplicate content\n";
const BIG_LEN: usize = 20_000;

fn big_content() -> Vec<u8> {
    (0..BIG_LEN)
        .map(|i| u8::try_from((i * 73 + 11) % 251).unwrap())
        .collect()
}

fn pad_content() -> Vec<u8> {
    (0..3000)
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect()
}

struct Image {
    manifest: Vec<u8>,
    blob: Vec<u8>,
    root: ManifestRoot,
}

fn build_image() -> Image {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path();
    std::fs::create_dir_all(src.join("sub")).expect("mkdir sub");
    std::fs::write(src.join("visible.txt"), VISIBLE).expect("write visible");
    std::fs::write(src.join("sub").join("secret.txt"), SECRET).expect("write secret");
    std::fs::write(src.join("pad.bin"), pad_content()).expect("write pad");
    std::fs::write(src.join("big.bin"), big_content()).expect("write big");
    std::fs::write(src.join("dup1.txt"), DUPLICATE).expect("write dup1");
    std::fs::write(src.join("dup2.txt"), DUPLICATE).expect("write dup2");

    let mut config = WriteConfig::default_v0_1();
    config.defaults.text_codec = "lz4".into();
    config.defaults.binary_codec = "lz4".into();
    let artifact = write_directory_with_config(src, &config).expect("pack");

    let mut cursor = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let mut meta_ref = parse_metadata_reference(&mut cursor).expect("metadata ref");
    let blob = meta_ref
        .inline_metadata
        .take()
        .expect("test image has inline metadata");

    Image {
        manifest: artifact.bytes,
        blob,
        root: artifact.merkle_root,
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[test]
fn membership_proof_verifies_against_the_root() {
    let image = build_image();
    let report = limnifs_core::verify::manifest_root(&image.manifest).expect("root");
    assert_eq!(report.root, image.root, "writer root matches verifier root");

    let proof = prove_membership(&image.manifest, &image.blob, "/visible.txt").expect("prove");
    assert_eq!(proof.version, PROOF_VERSION);
    assert_eq!(proof.path, "/visible.txt");
    assert_eq!(proof.root.as_bytes(), image.root.as_bytes());
    assert_eq!(proof.inode.size, VISIBLE.len() as u64);
    match &proof.inode.content {
        limnifs_core::prove::ContentStatement::Inline { size, digest } => {
            assert_eq!(*size, VISIBLE.len() as u64);
            assert_eq!(digest.as_bytes(), &hash_section(VISIBLE));
        }
        other @ limnifs_core::prove::ContentStatement::Slices { .. } => {
            panic!("expected inline statement, got {other:?}")
        }
    }

    let verified = verify_membership(image.root, &proof).expect("verify");
    assert_eq!(verified.path, "/visible.txt");
    assert_eq!(verified.size, VISIBLE.len() as u64);
    assert_eq!(
        verified.content_digest.unwrap().as_bytes(),
        &hash_section(VISIBLE)
    );
    assert!(verified.drop_ids.is_empty(), "no drop ids revealed");

    // The generic entry point accepts the same proof.
    let verified = verify(image.root, &Proof::Membership(proof)).expect("verify generic");
    assert!(matches!(
        verified,
        limnifs_core::prove::VerifiedProof::Membership(_)
    ));
}

#[test]
fn nested_path_and_slice_backed_file_verify() {
    let image = build_image();

    let nested = prove_membership(&image.manifest, &image.blob, "/sub/secret.txt").expect("prove");
    let verified = verify_membership(image.root, &nested).expect("verify");
    assert_eq!(verified.path, "/sub/secret.txt");
    assert_eq!(verified.size, SECRET.len() as u64);

    let big = prove_membership(&image.manifest, &image.blob, "big.bin").expect("prove big");
    assert_eq!(big.path, "/big.bin");
    let verified = verify_membership(image.root, &big).expect("verify big");
    assert_eq!(verified.size, BIG_LEN as u64);
    assert!(
        verified.content_digest.is_none(),
        "slice-backed has no inline digest"
    );
    assert!(!verified.drop_ids.is_empty(), "slice map references drops");
    match &big.inode.content {
        limnifs_core::prove::ContentStatement::Slices { slices } => {
            assert!(!slices.is_empty(), "slices present");
            assert!(slices[0].drop_id.starts_with("b3:"));
        }
        other @ limnifs_core::prove::ContentStatement::Inline { .. } => {
            panic!("expected slices statement, got {other:?}")
        }
    }
}

#[test]
fn shared_inline_file_verifies() {
    let image = build_image();
    let proof = prove_membership(&image.manifest, &image.blob, "/dup2.txt").expect("prove dup");
    assert!(proof.witness.shared_inline.is_some());
    let verified = verify_membership(image.root, &proof).expect("verify dup");
    assert_eq!(verified.size, DUPLICATE.len() as u64);
    assert_eq!(
        verified.content_digest.unwrap().as_bytes(),
        &hash_section(DUPLICATE)
    );
}

#[test]
fn tampered_membership_proofs_fail() {
    let image = build_image();
    let base = prove_membership(&image.manifest, &image.blob, "/visible.txt").expect("prove");

    let mut bad = base.clone();
    bad.chunks[0].data[0] ^= 0x01;
    assert!(
        verify_membership(image.root, &bad).is_err(),
        "chunk data tamper"
    );

    let mut bad = base.clone();
    bad.chunks[0].siblings[0] = limnifs_core::prove::Hash32::from([0u8; 32]);
    assert!(
        verify_membership(image.root, &bad).is_err(),
        "sibling tamper"
    );

    let mut bad = base.clone();
    bad.path = "/sub/secret.txt".to_owned();
    assert!(verify_membership(image.root, &bad).is_err(), "path tamper");

    let mut bad = base.clone();
    bad.inode.size += 1;
    assert!(
        verify_membership(image.root, &bad).is_err(),
        "inode statement tamper"
    );

    let mut bad = base.clone();
    bad.witness.steps[0].name = "secret.txt".to_owned();
    assert!(
        verify_membership(image.root, &bad).is_err(),
        "step name tamper"
    );

    let mut bad = base.clone();
    bad.section_hashes.history = limnifs_core::prove::Hash32::from([0xAAu8; 32]);
    assert!(
        verify_membership(image.root, &bad).is_err(),
        "section hash tamper"
    );

    let mut bad = base.clone();
    bad.root = limnifs_core::prove::Hash32::from([0xBBu8; 32]);
    assert!(
        verify_membership(image.root, &bad).is_err(),
        "root field tamper"
    );

    // A proof for another image's root must not verify.
    let other_root = ManifestRoot::from_bytes([0xCCu8; 32]);
    assert!(verify_membership(other_root, &base).is_err(), "wrong root");
}

#[test]
fn proof_discloses_no_other_path() {
    let image = build_image();
    let proof = prove_membership(&image.manifest, &image.blob, "/visible.txt").expect("prove");
    let json = serde_json::to_string(&Proof::Membership(proof.clone())).expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid json");

    assert_eq!(value["proof_type"], "membership");
    assert_eq!(value["path"], "/visible.txt");
    let steps = value["witness"]["steps"].as_array().expect("steps");
    assert_eq!(steps.len(), 1);
    assert_eq!(steps[0]["name"], "visible.txt");

    // No other path appears in the JSON fields: the secret lives under
    // /sub, and the proof neither names it nor ships its directory node.
    assert!(
        !json.contains("secret.txt"),
        "secret path leaked into proof JSON"
    );
    assert!(
        !json.contains("/sub/"),
        "secret path leaked into proof JSON"
    );

    // The proof reveals only the chunks covering the path's records —
    // not the whole metadata blob.
    let total_chunks = image.blob.len().div_ceil(1024);
    assert!(
        proof.chunks.len() < total_chunks,
        "proof revealed {} of {total_chunks} metadata chunks",
        proof.chunks.len()
    );
    let revealed_bytes: usize = proof.chunks.iter().map(|c| c.data.len()).sum();
    assert!(revealed_bytes < image.blob.len());
}

#[test]
fn predicates_verify_for_inline_and_slice_backed_files() {
    let image = build_image();

    // Inline: the digest is recomputed from committed bytes.
    let visible_digest = hash_section(VISIBLE);
    let prefix = hex(&visible_digest[..4]);
    let predicates = vec![
        Predicate::parse(&format!("size<={}", VISIBLE.len())).unwrap(),
        Predicate::parse(&format!("hash-prefix={prefix}")).unwrap(),
    ];
    let proof = prove_predicate(
        &image.manifest,
        &image.blob,
        "/visible.txt",
        &predicates,
        None,
    )
    .expect("prove inline predicate");
    let verified = verify_predicate(image.root, &proof).expect("verify inline predicate");
    assert_eq!(verified.predicates, predicates);
    assert_eq!(verified.content_digest.unwrap().as_bytes(), &visible_digest);
    assert!(verify(image.root, &Proof::Predicate(proof.clone())).is_ok());

    // Inline: a mismatched claimed content hash is rejected.
    let mut bad = proof.clone();
    bad.content_hash = Some(limnifs_core::prove::Hash32::from([0u8; 32]));
    assert!(verify_predicate(image.root, &bad).is_err());

    // Slice-backed: whole-file digest is supplied by the prover.
    let big = big_content();
    let big_digest = hash_section(&big);
    let big_prefix = hex(&big_digest[..5]);
    let big_predicates = vec![
        Predicate::parse(&format!("size<={BIG_LEN}")).unwrap(),
        Predicate::parse(&format!("hash-prefix={big_prefix}")).unwrap(),
    ];
    let proof = prove_predicate(
        &image.manifest,
        &image.blob,
        "/big.bin",
        &big_predicates,
        Some(big_digest),
    )
    .expect("prove big predicate");
    let verified = verify_predicate(image.root, &proof).expect("verify big predicate");
    assert_eq!(verified.content_digest.unwrap().as_bytes(), &big_digest);

    // A predicate that does not hold is rejected at generation time.
    assert!(prove_predicate(
        &image.manifest,
        &image.blob,
        "/visible.txt",
        &[Predicate::parse("size<=1").unwrap()],
        None,
    )
    .is_err());

    // ... and at verification time if a valid proof is edited.
    let mut bad = proof.clone();
    bad.predicates = vec![Predicate::parse("size<=1").unwrap()];
    assert!(verify_predicate(image.root, &bad).is_err());

    // Wrong hash prefix fails verification.
    let mut bad = proof.clone();
    bad.predicates = vec![Predicate::parse("hash-prefix=00000000").unwrap()];
    assert!(verify_predicate(image.root, &bad).is_err());
}

#[test]
fn bad_paths_and_bad_blob_are_rejected() {
    let image = build_image();
    assert!(prove_membership(&image.manifest, &image.blob, "/nope.txt").is_err());
    assert!(prove_membership(&image.manifest, &image.blob, "/sub").is_err());
    assert!(prove_membership(&image.manifest, &image.blob, "/sub/").is_err());

    // A blob that does not hash into the manifest's metadata slot is rejected.
    let mut blob = image.blob.clone();
    blob.push(0);
    assert!(prove_membership(&image.manifest, &blob, "/visible.txt").is_err());
}
