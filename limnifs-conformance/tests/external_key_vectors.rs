//! Conformance vectors for the pluggable external-key interface (#595):
//! opaque key handles over software test implementations for X25519 /
//! `MLKEM768-X25519` key wrap and Ed25519 / ML-DSA manifest signing.
//!
//! ## Vector sources
//!
//! The X25519 public keys, the Ed25519 public key, the Ed25519
//! signature over the fixed `ManifestRoot`, and the version-3 `.limsig`
//! sidecar bytes below were produced independently with Python
//! `cryptography` 49 (X25519 `from_private_bytes` / Ed25519
//! `from_private_bytes` + `sign`) from the fixed seeds and root:
//!
//! * X25519 secret `11*32` → public key
//!   `7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13`.
//! * X25519 secret `22*32` → public key
//!   `0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20`.
//! * Ed25519 seed `22*32`, message (root) `42*32` → public key
//!   `a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0`,
//!   signature
//!   `7022413f09ea1183cc470dcbdd90d2f9bbe07add9f97340119d3cdfd7a771cdb` +
//!   `ed0c16bdb2d43dbceedd07d59f098863ab28edf1d846d9894c7d76e7d42e570f`.
//! * `.limsig` v3 with scheme 1 (Ed25519), mode 0 (keypair), the root,
//!   public key, signature, and reference `limnifs-external-key-v1`
//!   (`ref_len` 23 LE) → the 160-byte hex below.
//!
//! The hybrid leg reuses the `MLKEM768-X25519` construction pinned by
//! `key_wrap_pq_vectors.rs` (draft-irtf-cfrg-concrete-hybrid-kems-04
//! Appendix B.2) and checks that an external hybrid handle agrees with
//! the software identity in both directions.

#![cfg(feature = "external-key")]
#![forbid(unsafe_code)]

use limnifs_core::external_key::{
    sign_manifest_to_limsig_with_external_key, sign_manifest_with_external_key,
    unwrap_key_hybrid_with_external_handle, unwrap_key_with_external_handle,
    wrap_key_hybrid_with_external_handle, wrap_key_with_external_handle, SoftwareKeyHandle,
    ExternalKeyAlgorithm, ExternalKeyHandle,
};
use limnifs_core::key_wrap::{unwrap_key, wrap_key, KeyPair};
use limnifs_core::key_wrap_pq::{
    unwrap_key_hybrid, wrap_key_hybrid, wrap_key_hybrid_with, HybridKeyPair,
    HYBRID_ENCAPS_RANDOMNESS_LEN,
};
use limnifs_core::signing::{
    decode_limsig, decode_limsig_with_key_reference, sign, sign_mldsa, verify_manifest_signature,
    MlDsaKeyPair, SignScheme, SigningKeyPair, LIMSIG_VERSION_V1, LIMSIG_VERSION_V3,
};

const X25519_SECRET_11: [u8; 32] = [0x11; 32];
const X25519_SECRET_22: [u8; 32] = [0x22; 32];
const ED25519_SEED: [u8; 32] = [0x22; 32];
const MLDSA_SEED: [u8; 32] = [0x65; 32];
const ROOT: [u8; 32] = [0x42; 32];
const KEY_REFERENCE: &str = "limnifs-external-key-v1";

fn hex_decode(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "hex length");
    let nibble = |b: u8| -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            other => panic!("bad hex digit {other}"),
        }
    };
    hex.as_bytes()
        .chunks_exact(2)
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

#[test]
fn x25519_external_handle_vector() {
    let handle = SoftwareKeyHandle::from_x25519_secret(X25519_SECRET_11)
        .with_key_reference("vector:x25519");
    assert_eq!(handle.algorithm(), ExternalKeyAlgorithm::X25519);
    assert_eq!(
        handle.public_key().expect("public key"),
        hex_decode("7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13")
    );
    let other = SoftwareKeyHandle::from_x25519_secret(X25519_SECRET_22);
    assert_eq!(
        other.public_key().expect("public key"),
        hex_decode("0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20")
    );

    let master = b"32-byte master key for AEAD12345";
    let envelope = wrap_key_with_external_handle(&handle, master).expect("wrap");
    assert_eq!(
        unwrap_key_with_external_handle(&handle, &envelope).expect("unwrap"),
        master
    );
    // Software compatibility in both directions.
    let software = KeyPair::from_secret_bytes(X25519_SECRET_11);
    assert_eq!(
        unwrap_key(&software.secret_bytes(), &envelope).expect("software unwrap"),
        master
    );
    let software_envelope = wrap_key(&software.public(), master).expect("software wrap");
    assert_eq!(
        unwrap_key_with_external_handle(&handle, &software_envelope).expect("handle unwrap"),
        master
    );
    assert!(unwrap_key_with_external_handle(&other, &envelope).is_err());
}

#[test]
fn ed25519_external_handle_and_limsig_v3_vector() {
    let handle =
        SoftwareKeyHandle::from_ed25519_seed(ED25519_SEED).with_key_reference(KEY_REFERENCE);
    assert_eq!(handle.algorithm(), ExternalKeyAlgorithm::Ed25519);
    assert_eq!(
        handle.public_key().expect("public key"),
        hex_decode("a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0")
    );

    let signed = sign_manifest_with_external_key(&handle, &ROOT).expect("sign");
    assert_eq!(signed.scheme, SignScheme::Ed25519);
    assert_eq!(signed.public_key, handle.public_key().expect("pk"));
    assert_eq!(
        signed.signature.to_vec(),
        hex_decode(concat!(
            "7022413f09ea1183cc470dcbdd90d2f9bbe07add9f97340119d3cdfd7a771cdb",
            "ed0c16bdb2d43dbceedd07d59f098863ab28edf1d846d9894c7d76e7d42e570f"
        ))
    );
    // Same bytes as the software signer over the same seed.
    let software =
        sign(&SigningKeyPair::from_bytes(ED25519_SEED), &ROOT).expect("software sign");
    assert_eq!(signed.signature, software.signature);
    assert_eq!(signed.public_key, software.public_key);
    verify_manifest_signature(&signed).expect("verify");

    // Canonical encoding is still the 134-byte v1 sidecar.
    let v1 = signed.to_limsig();
    assert_eq!(v1.len(), 134);
    assert_eq!(v1[4], LIMSIG_VERSION_V1);
    assert_eq!(decode_limsig(&v1).expect("decode v1"), signed);

    // Version-3 sidecar with the key reference matches the pinned bytes.
    let expected_v3 = concat!(
        "4c4d5347030100",
        "4242424242424242424242424242424242424242424242424242424242424242",
        "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        "7022413f09ea1183cc470dcbdd90d2f9bbe07add9f97340119d3cdfd7a771cdb",
        "ed0c16bdb2d43dbceedd07d59f098863ab28edf1d846d9894c7d76e7d42e570f",
        "1700",
        "6c696d6e6966732d65787465726e616c2d6b65792d7631"
    );
    let v3 = sign_manifest_to_limsig_with_external_key(&handle, &ROOT).expect("limsig v3");
    assert_eq!(v3, hex_decode(expected_v3));
    assert_eq!(v3[4], LIMSIG_VERSION_V3);
    let (decoded, reference) = decode_limsig_with_key_reference(&v3).expect("decode v3");
    assert_eq!(decoded, signed);
    assert_eq!(reference.as_deref(), Some(KEY_REFERENCE));
    verify_manifest_signature(&decoded).expect("verify v3");
    assert_eq!(decode_limsig(&v3).expect("decode_limsig v3"), signed);
}

#[test]
fn hybrid_external_handle_matches_software_identity() {
    let seed = [0x11u8; 32];
    let handle = SoftwareKeyHandle::from_mlkem768_x25519_seed(seed)
        .expect("hybrid handle")
        .with_key_reference("vector:mlkem768-x25519");
    let software = HybridKeyPair::from_seed(&seed).expect("hybrid keypair");
    assert_eq!(handle.algorithm(), ExternalKeyAlgorithm::MlKem768X25519);
    assert_eq!(
        handle.public_key().expect("public key"),
        software.public_key().to_bytes().to_vec()
    );

    let master = b"32-byte master key for AEAD12345";
    // Deterministic software-side encapsulation unwraps through the
    // external handle (no randomness involved in decapsulation).
    let randomness = [0x5Au8; HYBRID_ENCAPS_RANDOMNESS_LEN];
    let deterministic =
        wrap_key_hybrid_with(&software.public_key(), master, &randomness).expect("wrap with");
    assert_eq!(
        unwrap_key_hybrid_with_external_handle(&handle, &deterministic).expect("handle unwrap"),
        master
    );
    assert_eq!(
        unwrap_key_hybrid(&software, &deterministic).expect("software unwrap"),
        master
    );

    // External wrap is byte-compatible with the software unwrap.
    let envelope = wrap_key_hybrid_with_external_handle(&handle, master).expect("wrap");
    assert_eq!(
        unwrap_key_hybrid(&software, &envelope).expect("software unwrap"),
        master
    );
    let software_envelope =
        wrap_key_hybrid(&software.public_key(), master).expect("software wrap");
    assert_eq!(
        unwrap_key_hybrid_with_external_handle(&handle, &software_envelope)
            .expect("handle unwrap"),
        master
    );
    // The hybrid handle's public key ends in the X25519 public half
    // (`ek_T`) and its X25519 operation is deterministic and
    // contributory.
    let public = handle.public_key().expect("public key");
    assert_eq!(&public[public.len() - 32..], &software.x25519_public_key());
    let peer = software.x25519_public_key();
    assert_eq!(
        handle.x25519_diffie_hellman(&peer).expect("dh"),
        handle.x25519_diffie_hellman(&peer).expect("dh")
    );
    assert_ne!(handle.x25519_diffie_hellman(&peer).expect("dh"), [0u8; 32]);
}

#[test]
fn mldsa_external_handle_matches_software_signer() {
    for scheme in [SignScheme::MlDsa65, SignScheme::MlDsa87] {
        let kp = MlDsaKeyPair::from_seed(scheme, &MLDSA_SEED).expect("keypair");
        let handle = SoftwareKeyHandle::from_ml_dsa_bytes(scheme, &kp.to_bytes())
            .expect("handle")
            .with_key_reference("vector:mldsa");
        assert_eq!(
            handle.algorithm(),
            match scheme {
                SignScheme::MlDsa65 => ExternalKeyAlgorithm::MlDsa65,
                SignScheme::MlDsa87 => ExternalKeyAlgorithm::MlDsa87,
                SignScheme::Ed25519 => panic!("not an ML-DSA scheme"),
            }
        );
        let signed = sign_manifest_with_external_key(&handle, &ROOT).expect("sign");
        let software = sign_mldsa(&kp, &ROOT).expect("software sign");
        assert_eq!(signed, software);
        verify_manifest_signature(&signed).expect("verify");

        // v3 sidecar (key reference recorded) and legacy v2 both verify.
        let v3 = sign_manifest_to_limsig_with_external_key(&handle, &ROOT).expect("limsig v3");
        assert_eq!(v3[4], LIMSIG_VERSION_V3);
        let (decoded, reference) = decode_limsig_with_key_reference(&v3).expect("decode v3");
        assert_eq!(decoded, signed);
        assert_eq!(reference.as_deref(), Some("vector:mldsa"));
        verify_manifest_signature(&decoded).expect("verify v3");
        let v2 = signed.to_limsig();
        assert_eq!(v2[4], 2);
        assert_eq!(decode_limsig(&v2).expect("decode v2"), signed);
    }
}
