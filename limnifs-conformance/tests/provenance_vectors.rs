//! Round-trip the committed Sigstore-format provenance bundle vector
//! (#661, `vectors/provenance-bundle.json`).
//!
//! The vector was produced by an independent RFC 8032 Ed25519
//! implementation (Python `hashlib` SHA-512 only) from seed `[0x22; 32]`
//! over the in-toto image-provenance statement for manifest bytes
//! `"limnifs provenance vector manifest\n"` and `ManifestRoot` `42*32`.
//! This test pins: exact re-serialization bytes, signature
//! verification with the public key of that seed, the DSSE PAE, and the
//! statement/predicate field values.

#![cfg(feature = "provenance")]
#![forbid(unsafe_code)]

use limnifs_core::provenance::{
    sha256_hex, verify_dsse_bundle_json, verify_subject_bytes, SigstoreJsonBundle, VerifyOptions,
    PREDICATE_TYPE_IMAGE_PROVENANCE_V1, SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
};
use limnifs_core::signing::{encode_public_key_pem, SignScheme, SigningKeyPair};

const MANIFEST: &[u8] = b"limnifs provenance vector manifest\n";

#[allow(clippy::too_many_lines)]
#[test]
fn provenance_bundle_vector_round_trips() {
    let text = include_str!("../vectors/provenance-bundle.json").replace("\r\n", "\n");
    let bundle = SigstoreJsonBundle::from_json(&text).expect("parse bundle");
    assert_eq!(bundle.media_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);
    assert_eq!(
        bundle.to_json().expect("re-serialize"),
        text,
        "committed bytes are exactly the deterministic serialization"
    );

    // Public key of seed [0x22; 32] (matches the Rust and Python
    // implementations; see tests/external_key_vectors.rs).
    let keypair = SigningKeyPair::from_bytes([0x22; 32]);
    let public_pem = encode_public_key_pem(SignScheme::Ed25519, keypair.public().as_bytes())
        .expect("public pem");
    let verified = verify_dsse_bundle_json(&text, &public_pem, &VerifyOptions::default())
        .expect("vector verifies");
    assert_eq!(verified.scheme, SignScheme::Ed25519);
    assert_eq!(verified.predicate_type, PREDICATE_TYPE_IMAGE_PROVENANCE_V1);
    assert_eq!(verified.subject_count, 1);
    assert_eq!(verified.tlog_entries, 0);
    assert!(!verified.tlog_verified);
    assert_eq!(
        verified.key_id,
        format!(
            "Ed25519:{}",
            "1325b850c2871916eae203f0efc3c8987f64e5e3cdb27679e6d1fa97808357e6"
        )
    );

    let statement = verified.statement;
    assert_eq!(statement.type_, "https://in-toto.io/Statement/v1");
    assert_eq!(statement.subject.len(), 1);
    assert_eq!(statement.subject[0].name, "image.lim");
    assert_eq!(
        statement.subject[0]
            .digest
            .get("sha256")
            .map(String::as_str),
        Some(sha256_hex(MANIFEST).as_str())
    );
    verify_subject_bytes(&statement, Some("image.lim"), MANIFEST).expect("subject digest");

    let predicate = &statement.predicate;
    assert_eq!(
        predicate["manifestRoot"].as_str(),
        Some("4242424242424242424242424242424242424242424242424242424242424242")
    );
    assert_eq!(predicate["manifestSize"].as_u64(), Some(35));
    assert_eq!(predicate["fileCount"].as_u64(), Some(2));
    assert_eq!(predicate["dirCount"].as_u64(), Some(1));
    assert_eq!(predicate["inodeCount"].as_u64(), Some(3));
    assert_eq!(predicate["dropCount"].as_u64(), Some(1));
    assert_eq!(predicate["slabCount"].as_u64(), Some(1));
    assert_eq!(predicate["slabBytes"].as_u64(), Some(128));
    assert_eq!(predicate["profile"].as_str(), Some("balanced"));
    let recipe = &predicate["reproducibleBuild"];
    assert_eq!(
        recipe["type"].as_str(),
        Some("https://limnifs.org/build/recipe/limni-limn/v1")
    );
    assert_eq!(recipe["sourceDateEpoch"].as_u64(), Some(1_700_000_000));
    assert_eq!(recipe["metadataNormalized"].as_bool(), Some(true));
    assert_eq!(recipe["profile"].as_str(), Some("balanced"));
    assert_eq!(recipe["tool"]["name"].as_str(), Some("limni"));
    assert_eq!(recipe["tool"]["version"].as_str(), Some("0.4.15"));
    assert_eq!(
        predicate["sourceInputs"][0]["uri"].as_str(),
        Some("git+https://github.com/limnifs/limnifs")
    );
    assert_eq!(
        predicate["sourceInputs"][0]["digest"]["gitCommit"].as_str(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );

    // Tampering either the payload or signature fails verification.
    let mut tampered_payload = bundle.clone();
    let envelope = tampered_payload.dsse_envelope.as_mut().expect("dsse");
    let mut payload =
        limnifs_core::provenance::base64_decode(&envelope.payload).expect("payload b64");
    let last = payload.len() - 1;
    payload[last] ^= 0x01;
    envelope.payload = limnifs_core::provenance::base64_encode(&payload);
    assert!(
        verify_dsse_bundle_json(
            &tampered_payload.to_json().expect("json"),
            &public_pem,
            &VerifyOptions::default()
        )
        .is_err(),
        "tampered payload must fail"
    );

    let mut tampered_sig = bundle;
    let signature = limnifs_core::provenance::base64_decode(
        &tampered_sig.dsse_envelope.as_ref().unwrap().signatures[0].sig,
    )
    .expect("sig b64");
    let mut bad = signature;
    bad[0] ^= 0x80;
    tampered_sig.dsse_envelope.as_mut().unwrap().signatures[0].sig =
        limnifs_core::provenance::base64_encode(&bad);
    assert!(
        verify_dsse_bundle_json(
            &tampered_sig.to_json().expect("json"),
            &public_pem,
            &VerifyOptions::default()
        )
        .is_err(),
        "tampered signature must fail"
    );
}
