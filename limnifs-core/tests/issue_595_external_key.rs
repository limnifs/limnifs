//! Issue #595 — pluggable external-key interface for key wrap + manifest
//! signing.
//!
//! Proves that wrap/unwrap and sign/verify work through a non-byte-exposing
//! key handle (an in-memory mock backed by hidden bytes, plus the
//! `SoftwareKeyHandle` reference impl), that the produced envelopes and
//! signatures stay compatible with the existing software verifiers and
//! envelope loaders, and that the additive version-3 metadata formats
//! (envelope records with algorithm id + key reference; `.limsig` v3)
//! round-trip while leaving v1/v2 bytes untouched.

#![cfg(all(feature = "key-wrap", feature = "signing"))]
#![forbid(unsafe_code)]

use limnifs_core::external_key::{
    sign_manifest_to_limsig_with_external_key, sign_manifest_with_external_key,
    unwrap_key_with_external_handle, wrap_key_with_external_handle, ExternalKeyAlgorithm,
    ExternalKeyError, ExternalKeyHandle, ExternalKeyRecipient, SoftwareKeyHandle,
    KEY_REFERENCE_MAX_LEN,
};
use limnifs_core::key_wrap::{unwrap_key, wrap_key, KeyPair};
use limnifs_core::signing::{
    decode_limsig, decode_limsig_with_key_reference, sign, verify, verify_manifest_signature,
    SigningKeyPair, LIMSIG_VERSION_V1, LIMSIG_VERSION_V3,
};
use limnifs_core::vault_crypto::{
    load_vault_key_with_external_handle, load_vault_key_with_identity,
    vault_key_envelope_recipients, vault_key_envelope_version, write_vault_key_envelopes_external,
    VaultKey, ENVELOPE_VERSION_EXTERNAL, VAULT_KEY_FILE,
};

/// An in-memory mock external key store backed by a hidden `[u8; 32]`
/// secret: the field is private, there is no accessor, and `Debug` is
/// not derived. Only public-key metadata and the external-key
/// operations leave the type.
struct HiddenBytesHandle {
    algorithm: ExternalKeyAlgorithm,
    secret: [u8; 32],
    reference: Option<String>,
}

impl HiddenBytesHandle {
    fn x25519(secret: [u8; 32], reference: Option<&str>) -> Self {
        Self {
            algorithm: ExternalKeyAlgorithm::X25519,
            secret,
            reference: reference.map(str::to_owned),
        }
    }

    fn ed25519(secret: [u8; 32], reference: Option<&str>) -> Self {
        Self {
            algorithm: ExternalKeyAlgorithm::Ed25519,
            secret,
            reference: reference.map(str::to_owned),
        }
    }
}

impl ExternalKeyHandle for HiddenBytesHandle {
    fn algorithm(&self) -> ExternalKeyAlgorithm {
        self.algorithm
    }

    fn public_key(&self) -> Result<Vec<u8>, ExternalKeyError> {
        match self.algorithm {
            ExternalKeyAlgorithm::X25519 => {
                let pair = KeyPair::from_secret_bytes(self.secret);
                Ok(pair.public().as_bytes().to_vec())
            }
            ExternalKeyAlgorithm::Ed25519 => {
                let pair = SigningKeyPair::from_bytes(self.secret);
                Ok(pair.public().to_bytes().to_vec())
            }
            other => Err(ExternalKeyError::UnsupportedOperation {
                algorithm: other,
                operation: "public_key",
            }),
        }
    }

    fn key_reference(&self) -> Option<String> {
        self.reference.clone()
    }

    fn x25519_diffie_hellman(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], ExternalKeyError> {
        if self.algorithm != ExternalKeyAlgorithm::X25519 {
            return Err(ExternalKeyError::UnsupportedOperation {
                algorithm: self.algorithm,
                operation: "x25519_diffie_hellman",
            });
        }
        Ok(x25519_dalek::x25519(self.secret, *peer_public))
    }

    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, ExternalKeyError> {
        if self.algorithm != ExternalKeyAlgorithm::Ed25519 {
            return Err(ExternalKeyError::UnsupportedOperation {
                algorithm: self.algorithm,
                operation: "sign_message",
            });
        }
        let root: [u8; 32] = message.try_into().map_err(|_| {
            ExternalKeyError::Crypto("Ed25519 handle only signs 32-byte manifest roots".into())
        })?;
        let bundle = sign(&SigningKeyPair::from_bytes(self.secret), &root)
            .map_err(ExternalKeyError::from)?;
        Ok(bundle.signature.to_vec())
    }
}

#[test]
fn opaque_handle_wraps_and_unwraps_the_master_key() {
    let master = [0x42u8; 32];
    let alice = HiddenBytesHandle::x25519([0x11; 32], Some("mock:alice"));

    let envelope = wrap_key_with_external_handle(&alice, &master).expect("wrap");
    let recovered = unwrap_key_with_external_handle(&alice, &envelope).expect("unwrap");
    assert_eq!(recovered, master);

    // The v1 envelope is byte-compatible with the software path: the
    // existing software unwrap opens it with the matching secret, and a
    // software-wrapped envelope opens through the handle.
    let software = KeyPair::from_secret_bytes([0x11; 32]);
    assert_eq!(
        unwrap_key(&software.secret_bytes(), &envelope).expect("software unwrap"),
        master
    );
    let software_envelope = wrap_key(&software.public(), &master).expect("software wrap");
    assert_eq!(
        unwrap_key_with_external_handle(&alice, &software_envelope).expect("handle unwrap"),
        master
    );

    // Wrong handle, tampered ciphertext, and tampered ephemeral key fail
    // closed.
    let bob = HiddenBytesHandle::x25519([0x22; 32], None);
    assert!(unwrap_key_with_external_handle(&bob, &envelope).is_err());
    let mut tampered = envelope.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(unwrap_key_with_external_handle(&alice, &tampered).is_err());
    let mut tampered = envelope.clone();
    tampered.ephemeral_public[0] ^= 0x01;
    assert!(unwrap_key_with_external_handle(&alice, &tampered).is_err());

    // A non-contributory (all-zero) peer point is rejected.
    let non_contributory = limnifs_core::key_wrap::WrappedKey {
        ephemeral_public: [0u8; 32],
        ciphertext: envelope.ciphertext.clone(),
    };
    match unwrap_key_with_external_handle(&alice, &non_contributory) {
        Err(ExternalKeyError::Crypto(msg)) => assert!(msg.contains("all-zero"), "{msg}"),
        other => panic!("expected non-contributory rejection, got {other:?}"),
    }
}

#[test]
fn opaque_handle_signs_manifest_verified_by_existing_verifier() {
    let seed = [0x22u8; 32];
    let root = [0x5Au8; 32];
    let signer = HiddenBytesHandle::ed25519(seed, Some("mock:enclave-slot-1"));

    let signed = sign_manifest_with_external_key(&signer, &root).expect("sign");
    // Byte-identical to the software signer over the same hidden bytes.
    let software = sign(&SigningKeyPair::from_bytes(seed), &root).expect("software sign");
    assert_eq!(signed.public_key, software.public_key);
    assert_eq!(signed.signature, software.signature);
    assert_eq!(signed.to_limsig(), software.to_limsig());
    verify_manifest_signature(&signed).expect("verify manifest signature");
    verify(&software).expect("verify bundle");

    // v3 sidecar carries the key reference and still verifies.
    let limsig = sign_manifest_to_limsig_with_external_key(&signer, &root).expect("limsig");
    assert_eq!(limsig[4], LIMSIG_VERSION_V3);
    let (decoded, reference) =
        decode_limsig_with_key_reference(&limsig).expect("decode limsig v3");
    assert_eq!(decoded, signed);
    assert_eq!(reference.as_deref(), Some("mock:enclave-slot-1"));
    verify_manifest_signature(&decoded).expect("verify decoded v3");
    // The legacy decoder accepts v3 (ignoring metadata) and still verifies.
    let legacy_view = decode_limsig(&limsig).expect("decode_limsig");
    assert_eq!(legacy_view, signed);
    verify_manifest_signature(&legacy_view).expect("verify legacy view");
    // Existing software v1 sidecar bytes are unchanged.
    let v1 = software.to_limsig();
    assert_eq!(v1.len(), 134);
    assert_eq!(v1[4], LIMSIG_VERSION_V1);
    let (decoded_v1, reference_v1) = decode_limsig_with_key_reference(&v1).expect("v1");
    assert_eq!(decoded_v1, software.into());
    assert_eq!(reference_v1, None);
}

#[test]
fn software_handle_matches_software_paths_and_redacts_debug() {
    let seed = [0x77u8; 32];
    let root = [0x11u8; 32];
    let handle = SoftwareKeyHandle::from_ed25519_seed(seed).with_key_reference("sw:test");
    let signed = sign_manifest_with_external_key(&handle, &root).expect("sign");
    let software = sign(&SigningKeyPair::from_bytes(seed), &root).expect("software");
    assert_eq!(signed, software.into());
    verify_manifest_signature(&signed).expect("verify");

    let printed = format!("{handle:?}");
    assert!(printed.contains("<redacted>"), "{printed}");
    assert!(printed.contains("sw:test"), "{printed}");

    // X25519 software handle round-trips and matches the software keys.
    let master = [0x33u8; 32];
    let x_handle = SoftwareKeyHandle::from_x25519_secret([0x44; 32]);
    let envelope = wrap_key_with_external_handle(&x_handle, &master).expect("wrap");
    assert_eq!(
        unwrap_key_with_external_handle(&x_handle, &envelope).expect("unwrap"),
        master
    );
    let public = KeyPair::from_secret_bytes([0x44; 32]).public();
    let software_envelope = wrap_key(&public, &master).expect("software wrap");
    assert_eq!(
        unwrap_key_with_external_handle(&x_handle, &software_envelope).expect("unwrap software"),
        master
    );
}

#[cfg(feature = "key-wrap-pq")]
#[test]
fn hybrid_handle_round_trip_and_software_compatibility() {
    use limnifs_core::external_key::{
        unwrap_key_hybrid_with_external_handle, wrap_key_hybrid_with_external_handle,
    };
    use limnifs_core::key_wrap_pq::{unwrap_key_hybrid, wrap_key_hybrid, HybridKeyPair};

    let master = [0x66u8; 32];
    let handle = SoftwareKeyHandle::from_mlkem768_x25519_seed([0x21; 32])
        .expect("hybrid handle")
        .with_key_reference("tpm:0x81000002");
    let software = HybridKeyPair::from_seed(&[0x21; 32]).expect("hybrid kp");

    let envelope = wrap_key_hybrid_with_external_handle(&handle, &master).expect("wrap hybrid");
    assert_eq!(
        unwrap_key_hybrid_with_external_handle(&handle, &envelope).expect("unwrap hybrid"),
        master
    );
    assert_eq!(
        unwrap_key_hybrid(&software, &envelope).expect("software hybrid unwrap"),
        master
    );
    let software_envelope =
        wrap_key_hybrid(&software.public_key(), &master).expect("software hybrid wrap");
    assert_eq!(
        unwrap_key_hybrid_with_external_handle(&handle, &software_envelope)
            .expect("handle hybrid unwrap"),
        master
    );

    // The hybrid handle's X25519 half unwraps a v1 envelope addressed to
    // the hybrid X25519 public key.
    let v1 = wrap_key(
        &x25519_dalek::PublicKey::from(software.x25519_public_key()),
        &master,
    )
    .expect("v1 wrap");
    assert_eq!(
        unwrap_key_with_external_handle(&handle, &v1).expect("x25519 half"),
        master
    );

    let other = SoftwareKeyHandle::from_mlkem768_x25519_seed([0x22; 32]).expect("other");
    assert!(unwrap_key_hybrid_with_external_handle(&other, &envelope).is_err());
}

#[cfg(feature = "signing-mldsa")]
#[test]
fn mldsa_handle_signs_both_schemes_and_verifies() {
    use limnifs_core::signing::{MlDsaKeyPair, SignScheme};

    let root = [0x42u8; 32];
    for scheme in [SignScheme::MlDsa65, SignScheme::MlDsa87] {
        let kp = MlDsaKeyPair::from_seed(scheme, &[0x65; 32]).expect("kp");
        let handle =
            SoftwareKeyHandle::from_ml_dsa_bytes(scheme, &kp.to_bytes()).expect("handle");
        let signed = sign_manifest_with_external_key(&handle, &root).expect("sign");
        assert_eq!(signed.scheme, scheme);
        assert_eq!(signed.public_key, kp.public_bytes());
        verify_manifest_signature(&signed).expect("verify");
        // Legacy `.to_limsig()` for ML-DSA stays the v2 layout.
        let v2 = signed.to_limsig();
        assert_eq!(v2[4], 2);
        assert_eq!(decode_limsig(&v2).expect("decode v2"), signed);
        // v3 carries a key reference.
        let handle = handle.with_key_reference("hsm:slot-2");
        let v3 = sign_manifest_to_limsig_with_external_key(&handle, &root).expect("limsig");
        assert_eq!(v3[4], LIMSIG_VERSION_V3);
        let (decoded, reference) = decode_limsig_with_key_reference(&v3).expect("decode v3");
        assert_eq!(decoded, signed);
        assert_eq!(reference.as_deref(), Some("hsm:slot-2"));
        verify_manifest_signature(&decoded).expect("verify v3");
    }
}

#[test]
fn vault_key_envelopes_carry_algorithm_and_key_reference() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = VaultKey::from_master([0x42; 32], 0x01).expect("vault key");
    let alice = HiddenBytesHandle::x25519([0x11; 32], Some("mock:vault-key"));
    let recipient = ExternalKeyRecipient::from_handle(&alice).expect("recipient");

    let size =
        write_vault_key_envelopes_external(dir.path(), &key, std::slice::from_ref(&recipient))
            .expect("write external envelopes");
    assert_eq!(
        vault_key_envelope_version(dir.path()).expect("version"),
        ENVELOPE_VERSION_EXTERNAL
    );
    let raw = std::fs::read(dir.path().join(VAULT_KEY_FILE)).expect("read");
    assert_eq!(&raw[..5], b"LVKE\x03");
    assert_eq!(raw.len(), size);

    // Metadata round-trips: algorithm, public key, and key reference.
    let listed = vault_key_envelope_recipients(dir.path()).expect("recipients");
    assert_eq!(listed, vec![recipient]);
    assert_eq!(listed[0].algorithm, ExternalKeyAlgorithm::X25519);
    assert_eq!(listed[0].key_reference.as_deref(), Some("mock:vault-key"));

    // The external handle unwraps; the software identity loader accepts
    // the same v3 X25519 record.
    assert_eq!(
        load_vault_key_with_external_handle(dir.path(), &alice).expect("external load"),
        key
    );
    assert_eq!(
        load_vault_key_with_identity(dir.path(), &KeyPair::from_secret_bytes([0x11; 32]))
            .expect("software load"),
        key
    );
    assert!(
        load_vault_key_with_external_handle(
            dir.path(),
            &HiddenBytesHandle::x25519([0x12; 32], None)
        )
        .is_err()
    );
}

#[test]
fn handle_failure_modes_fail_closed() {
    // A backend failure surfaces as `Backend` from the handle call and
    // as `Corrupt` from the vault loader.
    struct Locked;
    impl ExternalKeyHandle for Locked {
        fn algorithm(&self) -> ExternalKeyAlgorithm {
            ExternalKeyAlgorithm::X25519
        }
        fn public_key(&self) -> Result<Vec<u8>, ExternalKeyError> {
            Err(ExternalKeyError::Backend("key store locked".into()))
        }
    }
    assert!(matches!(
        wrap_key_with_external_handle(&Locked, &[0u8; 32]),
        Err(ExternalKeyError::Backend(_))
    ));
    assert!(matches!(
        ExternalKeyRecipient::from_handle(&Locked),
        Err(ExternalKeyError::Backend(_))
    ));

    // A signing handle cannot wrap/unwrap; a wrapping handle cannot sign.
    let signer = HiddenBytesHandle::ed25519([0x55; 32], None);
    assert!(matches!(
        wrap_key_with_external_handle(&signer, &[0u8; 32]),
        Err(ExternalKeyError::UnsupportedOperation { .. })
    ));
    let wrapper = HiddenBytesHandle::x25519([0x66; 32], None);
    assert!(matches!(
        sign_manifest_with_external_key(&wrapper, &[0u8; 32]),
        Err(ExternalKeyError::UnsupportedOperation { .. })
    ));

    // Tampered manifest roots and oversized key references fail closed.
    let root = [0x42u8; 32];
    let signed = sign_manifest_with_external_key(&signer, &root).expect("sign");
    let mut tampered = signed.clone();
    tampered.manifest_root[0] ^= 0x01;
    assert!(verify_manifest_signature(&tampered).is_err());

    let too_long = "r".repeat(KEY_REFERENCE_MAX_LEN + 1);
    let manifest = limnifs_core::signing::ManifestSignature::from(
        sign(&SigningKeyPair::from_bytes([0x55; 32]), &root).expect("sign"),
    );
    assert!(manifest.to_limsig_with_key_reference(Some(&too_long)).is_err());
}
