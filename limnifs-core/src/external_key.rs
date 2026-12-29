//! Pluggable external-key interface (#595) — hardware-backed key custody.
//!
//! The software-key entry points in [`crate::key_wrap`],
//! [`crate::key_wrap_pq`], and [`crate::signing`] take raw secret-key
//! bytes in process memory. Callers that keep private keys
//! non-exportable in a platform key store — the macOS Secure Enclave,
//! Windows CNG, a TPM 2.0 — implement [`ExternalKeyHandle`] instead: an
//! opaque handle that exposes only public data (the public key and an
//! optional key reference) and the per-operation outputs of the
//! private-key operation the backend performs internally:
//!
//! * **Key wrap** (`key-wrap`): X25519 scalar multiplication
//!   ([`ExternalKeyHandle::x25519_diffie_hellman`]) for v1 envelopes,
//!   and — with `key-wrap-pq` — ML-KEM-768 decapsulation
//!   ([`ExternalKeyHandle::ml_kem768_decapsulate`]) plus the X25519
//!   half for `MLKEM768-X25519` v2 envelopes.
//! * **Manifest signing** (`signing`): Ed25519 and, with
//!   `signing-mldsa`, ML-DSA-65/87 signatures over the 32-byte
//!   `ManifestRoot` ([`ExternalKeyHandle::sign_message`]).
//!
//! The raw secret never reaches `limnifs-core`: only the per-envelope
//! shared secret or the signature leaves the backend. The constructed
//! envelopes and signatures are wire-compatible with the software
//! paths — a v1/v2 envelope produced through a handle unwraps with
//! [`crate::key_wrap::unwrap_key`] given the matching secret, and a
//! signing handle's [`crate::signing::ManifestSignature`] verifies with
//! [`crate::signing::verify_manifest_signature`].
//!
//! ## Wire metadata (version 3, additive)
//!
//! Envelope and signature formats gain an additive, version-tagged way
//! to carry the recipient algorithm and an optional backend key
//! reference (a non-secret label such as a keychain name or TPM
//! handle). Existing v1/v2 bytes and the software writers are
//! unchanged; readers accept the new version only when built with this
//! interface.
//!
//! * `vault.key` (`LVKE`) / `.lkey` (`LDKE`) **version 3**: header as
//!   in v1/v2, followed by per-recipient records
//!   `alg u8 | ref_len u16 LE | ref | public_key | transcript |
//!   wrapped_len u32 LE | wrapped`, where `transcript` is the 32-byte
//!   X25519 ephemeral public key (`X25519`) or the 1120-byte
//!   `MLKEM768-X25519` KEM ciphertext, and the trailing BLAKE3 checksum
//!   is unchanged. Version 3 may mix algorithms across recipients.
//! * `.limsig` **version 3** ([`crate::signing::LIMSIG_VERSION_V3`]):
//!   `LMSG | 3 | scheme | mode | root [32] | pk | sig |
//!   ref_len u16 LE | ref` — the v2 scheme-tagged layout plus an
//!   optional key-reference string.
//!
//! Readers that predate version 3 fail closed on it (unknown envelope
//! version / unknown `.limsig` version). See
//! `docs/api-stability.md` and `docs/external-key-custody.md`.
//!
//! ## Software reference handle
//!
//! [`SoftwareKeyHandle`] implements the trait over hidden in-memory
//! bytes. It exists for tests and conformance vectors and as a template
//! for platform backends; it is **not** hardware custody.

#![cfg(any(feature = "key-wrap", feature = "signing"))]

use std::fmt;

#[cfg(feature = "key-wrap")]
use crate::error::CoreError;

/// Wire algorithm id for X25519 key-wrap keys (`key-wrap`).
pub const ALGORITHM_ID_X25519: u8 = 1;
/// Wire algorithm id for `MLKEM768-X25519` hybrid key-wrap keys
/// (`key-wrap-pq`).
pub const ALGORITHM_ID_MLKEM768_X25519: u8 = 2;
/// Wire algorithm id for Ed25519 signing keys (`signing`).
pub const ALGORITHM_ID_ED25519: u8 = 3;
/// Wire algorithm id for ML-DSA-65 signing keys (`signing-mldsa`).
pub const ALGORITHM_ID_ML_DSA_65: u8 = 4;
/// Wire algorithm id for ML-DSA-87 signing keys (`signing-mldsa`).
pub const ALGORITHM_ID_ML_DSA_87: u8 = 5;

/// Maximum length in bytes of a key-reference string carried in
/// external-key metadata (version-3 envelope records and `.limsig`
/// sidecars).
pub const KEY_REFERENCE_MAX_LEN: usize = 1024;

/// Wire size of an `MLKEM768-X25519` encapsulation key
/// (`ek_PQ || ek_T`).
const HYBRID_PUBLIC_KEY_LEN: usize = 1216;
/// Wire size of an `MLKEM768-X25519` KEM ciphertext
/// (`ct_PQ || ct_T`).
const HYBRID_KEM_CIPHERTEXT_LEN: usize = 1120;
/// Wire size of the X25519 ephemeral public key in a v1 record.
const X25519_PUBLIC_KEY_LEN: usize = 32;
/// Smallest possible external-key envelope record: algorithm id,
/// reference length, a 32-byte public key, a 32-byte transcript, the
/// wrapped-length field, and an empty wrapped key.
#[cfg(feature = "key-wrap")]
const MIN_EXTERNAL_RECORD_LEN: usize = 1 + 2 + X25519_PUBLIC_KEY_LEN + X25519_PUBLIC_KEY_LEN + 4;

#[cfg(feature = "key-wrap-pq")]
const _: () = {
    assert!(HYBRID_PUBLIC_KEY_LEN == crate::key_wrap_pq::HYBRID_ENCAPS_KEY_LEN);
    assert!(HYBRID_KEM_CIPHERTEXT_LEN == crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN);
    assert!(X25519_PUBLIC_KEY_LEN == crate::key_wrap_pq::X25519_LEN);
};

/// Algorithm of an externally held key.
///
/// The numeric ids are wire format (the algorithm byte of version-3
/// external-key envelope records) — never renumber.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ExternalKeyAlgorithm {
    /// X25519 key for v1 key-wrap envelopes.
    X25519,
    /// `MLKEM768-X25519` hybrid key for v2 key-wrap envelopes
    /// (operations require the `key-wrap-pq` feature).
    MlKem768X25519,
    /// Ed25519 manifest signing key.
    Ed25519,
    /// ML-DSA-65 manifest signing key (requires `signing-mldsa`).
    MlDsa65,
    /// ML-DSA-87 manifest signing key (requires `signing-mldsa`).
    MlDsa87,
}

impl ExternalKeyAlgorithm {
    /// Wire algorithm identifier.
    #[must_use]
    pub const fn wire_id(self) -> u8 {
        match self {
            Self::X25519 => ALGORITHM_ID_X25519,
            Self::MlKem768X25519 => ALGORITHM_ID_MLKEM768_X25519,
            Self::Ed25519 => ALGORITHM_ID_ED25519,
            Self::MlDsa65 => ALGORITHM_ID_ML_DSA_65,
            Self::MlDsa87 => ALGORITHM_ID_ML_DSA_87,
        }
    }

    /// Parse a wire algorithm identifier.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::Format`] for an unknown id.
    pub fn from_wire_id(id: u8) -> Result<Self, ExternalKeyError> {
        match id {
            ALGORITHM_ID_X25519 => Ok(Self::X25519),
            ALGORITHM_ID_MLKEM768_X25519 => Ok(Self::MlKem768X25519),
            ALGORITHM_ID_ED25519 => Ok(Self::Ed25519),
            ALGORITHM_ID_ML_DSA_65 => Ok(Self::MlDsa65),
            ALGORITHM_ID_ML_DSA_87 => Ok(Self::MlDsa87),
            other => Err(ExternalKeyError::Format(format!(
                "unknown external-key algorithm id {other}"
            ))),
        }
    }

    /// Human-readable algorithm name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X25519 => "X25519",
            Self::MlKem768X25519 => "MLKEM768-X25519",
            Self::Ed25519 => "Ed25519",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Public-key length in bytes for this algorithm's wire encoding.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::X25519 => X25519_PUBLIC_KEY_LEN,
            Self::MlKem768X25519 => HYBRID_PUBLIC_KEY_LEN,
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Whether this algorithm is a key-wrap (recipient) algorithm.
    #[must_use]
    pub const fn is_key_wrap(self) -> bool {
        matches!(self, Self::X25519 | Self::MlKem768X25519)
    }

    /// Whether this algorithm is a manifest-signing algorithm.
    #[must_use]
    pub const fn is_signing(self) -> bool {
        matches!(self, Self::Ed25519 | Self::MlDsa65 | Self::MlDsa87)
    }
}

/// Errors from the external-key interface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ExternalKeyError {
    /// The key handle's backend failed or refused the operation
    /// (platform key store unavailable, user cancelled, I/O error).
    Backend(String),
    /// The handle's algorithm does not support the requested operation
    /// (for example a signing handle asked to unwrap an envelope).
    UnsupportedOperation {
        /// The handle's algorithm.
        algorithm: ExternalKeyAlgorithm,
        /// The operation that was requested.
        operation: &'static str,
    },
    /// The build lacks the cargo feature that implements this
    /// algorithm.
    FeatureRequired {
        /// Cargo feature name (`key-wrap-pq`, `signing-mldsa`).
        feature: &'static str,
        /// The algorithm that needs it.
        algorithm: ExternalKeyAlgorithm,
    },
    /// A public key, signature, or caller-supplied value is malformed
    /// or does not match the algorithm.
    InvalidKey(String),
    /// The underlying cryptographic operation failed: wrong recipient,
    /// tampered envelope, non-contributory key, ...
    Crypto(String),
    /// Malformed metadata or wire framing.
    Format(String),
}

impl fmt::Display for ExternalKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(msg) => write!(f, "external key backend: {msg}"),
            Self::UnsupportedOperation {
                algorithm,
                operation,
            } => write!(
                f,
                "external key: {} does not support {operation}",
                algorithm.name()
            ),
            Self::FeatureRequired { feature, algorithm } => write!(
                f,
                "external key: {} requires the `{feature}` feature",
                algorithm.name()
            ),
            Self::InvalidKey(msg) => write!(f, "external key: {msg}"),
            Self::Crypto(msg) => write!(f, "external key crypto: {msg}"),
            Self::Format(msg) => write!(f, "external key format: {msg}"),
        }
    }
}

impl std::error::Error for ExternalKeyError {}

#[cfg(feature = "key-wrap")]
impl From<crate::key_wrap::KeyWrapError> for ExternalKeyError {
    fn from(error: crate::key_wrap::KeyWrapError) -> Self {
        Self::Crypto(error.to_string())
    }
}

#[cfg(feature = "signing")]
impl From<crate::signing::SignError> for ExternalKeyError {
    fn from(error: crate::signing::SignError) -> Self {
        Self::Crypto(error.to_string())
    }
}

/// An opaque handle to a private key held outside `limnifs-core`.
///
/// The handle exposes only public data ([`Self::public_key`],
/// [`Self::key_reference`]) and the results of operations its backend
/// performs internally (`X25519` scalar multiplication, `ML-KEM-768`
/// decapsulation, signing). Secret-key bytes never leave the
/// implementation.
///
/// Methods that do not apply to the handle's algorithm are defaulted
/// to [`ExternalKeyError::UnsupportedOperation`]; a key handle
/// implements only the operations its algorithm family supports:
///
/// | Algorithm | Operations |
/// |---|---|
/// | `X25519` | `x25519_diffie_hellman` |
/// | `MlKem768X25519` | `ml_kem768_decapsulate` + `x25519_diffie_hellman` (X25519 half) |
/// | `Ed25519` | `sign_message` |
/// | `MlDsa65`, `MlDsa87` | `sign_message` |
///
/// The helper entry points in this module validate the algorithm and
/// the public-key length before calling the handle, so an
/// implementation can rely on well-formed inputs.
pub trait ExternalKeyHandle {
    /// Algorithm of the held key.
    fn algorithm(&self) -> ExternalKeyAlgorithm;

    /// The held key's public key in the wire encoding for
    /// [`Self::algorithm`]: 32 bytes for `X25519` and `Ed25519`,
    /// 1216 bytes (`ek_PQ || ek_T`) for `MlKem768X25519`, 1952 for
    /// `MlDsa65`, 2592 for `MlDsa87`.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::Backend`] (or any backend-specific
    /// error) when the key store cannot report the public key.
    fn public_key(&self) -> Result<Vec<u8>, ExternalKeyError>;

    /// Optional stable reference identifying the key in its backend
    /// (keychain label, CNG key name, TPM persistent handle). It is
    /// recorded in external-key metadata and is never secret.
    fn key_reference(&self) -> Option<String> {
        None
    }

    /// Raw X25519 Diffie-Hellman with `peer_public`, computed with the
    /// held private scalar inside the backend.
    ///
    /// For an `MlKem768X25519` handle this is the hybrid key's X25519
    /// half (`seed_T`), used for both the hybrid leg and legacy v1
    /// envelopes addressed to `ek_T`.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::UnsupportedOperation`] by default;
    /// backend errors otherwise.
    fn x25519_diffie_hellman(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], ExternalKeyError> {
        let _ = peer_public;
        Err(ExternalKeyError::UnsupportedOperation {
            algorithm: self.algorithm(),
            operation: "x25519_diffie_hellman",
        })
    }

    /// ML-KEM-768 decapsulation of `ciphertext` (the 1088-byte FIPS 203
    /// ciphertext `ct_PQ`) with the held decapsulation key inside the
    /// backend, returning the 32-byte shared secret `ss_PQ`.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::UnsupportedOperation`] by default;
    /// backend errors otherwise. An invalid ML-KEM ciphertext is not
    /// an error (implicit rejection yields a pseudorandom secret).
    fn ml_kem768_decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32], ExternalKeyError> {
        let _ = ciphertext;
        Err(ExternalKeyError::UnsupportedOperation {
            algorithm: self.algorithm(),
            operation: "ml_kem768_decapsulate",
        })
    }

    /// Sign `message` with the held signing key, returning the
    /// scheme-encoded signature: Ed25519 64 bytes, ML-DSA-65 3309
    /// bytes, ML-DSA-87 4627 bytes.
    ///
    /// Manifest signing passes the raw 32-byte `ManifestRoot` as the
    /// message (the same message the software signers sign); ML-DSA
    /// signatures use the empty FIPS 204 context string.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::UnsupportedOperation`] by default;
    /// backend errors otherwise.
    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, ExternalKeyError> {
        let _ = message;
        Err(ExternalKeyError::UnsupportedOperation {
            algorithm: self.algorithm(),
            operation: "sign_message",
        })
    }
}

// ---------------------------------------------------------------------------
// Key-wrap entry points (feature `key-wrap`)
// ---------------------------------------------------------------------------

#[cfg(feature = "key-wrap")]
fn x25519_public_from_handle<H: ExternalKeyHandle + ?Sized>(
    handle: &H,
    operation: &'static str,
) -> Result<x25519_dalek::PublicKey, ExternalKeyError> {
    match handle.algorithm() {
        ExternalKeyAlgorithm::X25519 => {}
        other => {
            return Err(ExternalKeyError::UnsupportedOperation {
                algorithm: other,
                operation,
            });
        }
    }
    let bytes = handle.public_key()?;
    let key: [u8; X25519_PUBLIC_KEY_LEN] = bytes.as_slice().try_into().map_err(|_| {
        ExternalKeyError::InvalidKey(format!(
            "X25519 public key must be {X25519_PUBLIC_KEY_LEN} bytes, got {}",
            bytes.len()
        ))
    })?;
    Ok(x25519_dalek::PublicKey::from(key))
}

/// Wrap `plaintext_key` to the public key of an external X25519 key
/// handle, producing a standard v1 [`crate::key_wrap::WrappedKey`]
/// envelope (byte-compatible with [`crate::key_wrap::wrap_key`]).
///
/// Only the handle's public key is read; no private-key operation runs.
/// For an `MlKem768X25519` handle use
/// [`wrap_key_hybrid_with_external_handle`].
///
/// # Errors
///
/// Returns [`ExternalKeyError::UnsupportedOperation`] when the handle
/// is not an `X25519` key, [`ExternalKeyError::Backend`] if the handle
/// cannot report its public key, [`ExternalKeyError::InvalidKey`] for
/// a malformed public key, or [`ExternalKeyError::Crypto`] if wrapping
/// fails.
#[cfg(feature = "key-wrap")]
pub fn wrap_key_with_external_handle<H: ExternalKeyHandle + ?Sized>(
    recipient: &H,
    plaintext_key: &[u8],
) -> Result<crate::key_wrap::WrappedKey, ExternalKeyError> {
    let public = x25519_public_from_handle(recipient, "wrap_key")?;
    crate::key_wrap::wrap_key(&public, plaintext_key).map_err(ExternalKeyError::from)
}

/// Unwrap a v1 X25519 [`crate::key_wrap::WrappedKey`] envelope with an
/// external key handle.
///
/// The X25519 scalar multiplication runs inside the handle's backend
/// ([`ExternalKeyHandle::x25519_diffie_hellman`]); `limnifs-core`
/// derives the AEAD key and opens the envelope exactly as
/// [`crate::key_wrap::unwrap_key`] does. An `X25519` handle, or the
/// X25519 half of an `MlKem768X25519` handle, may unwrap v1 envelopes
/// (mirroring [`crate::key_wrap_pq::HybridKeyPair::x25519_secret_bytes`]).
/// A non-contributory (all-zero) shared secret is rejected.
///
/// # Errors
///
/// Returns [`ExternalKeyError::UnsupportedOperation`] for a signing
/// handle, [`ExternalKeyError::Backend`] for a backend failure,
/// [`ExternalKeyError::Crypto`] for a wrong key, tampered envelope, or
/// non-contributory peer key.
#[cfg(feature = "key-wrap")]
pub fn unwrap_key_with_external_handle<H: ExternalKeyHandle + ?Sized>(
    handle: &H,
    envelope: &crate::key_wrap::WrappedKey,
) -> Result<Vec<u8>, ExternalKeyError> {
    match handle.algorithm() {
        ExternalKeyAlgorithm::X25519 | ExternalKeyAlgorithm::MlKem768X25519 => {}
        other => {
            return Err(ExternalKeyError::UnsupportedOperation {
                algorithm: other,
                operation: "unwrap_key",
            });
        }
    }
    let shared = handle.x25519_diffie_hellman(&envelope.ephemeral_public)?;
    if shared == [0u8; X25519_PUBLIC_KEY_LEN] {
        return Err(ExternalKeyError::Crypto(
            "X25519 shared secret is all-zero (non-contributory peer key)".into(),
        ));
    }
    crate::key_wrap::open_with_shared_secret(&shared, envelope).map_err(ExternalKeyError::from)
}

/// Wrap `plaintext_key` to a hybrid (`MLKEM768-X25519`) external key
/// handle, producing a standard v2
/// [`crate::key_wrap_pq::HybridWrappedKey`] envelope (byte-compatible
/// with [`crate::key_wrap_pq::wrap_key_hybrid`]).
///
/// Only the handle's public key is read; no private-key operation runs.
///
/// # Errors
///
/// Returns [`ExternalKeyError::UnsupportedOperation`] when the handle
/// is not an `MlKem768X25519` key, [`ExternalKeyError::Backend`] if the
/// handle cannot report its public key, [`ExternalKeyError::InvalidKey`]
/// for a malformed hybrid public key, or [`ExternalKeyError::Crypto`]
/// if wrapping fails.
#[cfg(feature = "key-wrap-pq")]
pub fn wrap_key_hybrid_with_external_handle<H: ExternalKeyHandle + ?Sized>(
    recipient: &H,
    plaintext_key: &[u8],
) -> Result<crate::key_wrap_pq::HybridWrappedKey, ExternalKeyError> {
    if recipient.algorithm() != ExternalKeyAlgorithm::MlKem768X25519 {
        return Err(ExternalKeyError::UnsupportedOperation {
            algorithm: recipient.algorithm(),
            operation: "wrap_key_hybrid",
        });
    }
    let bytes = recipient.public_key()?;
    let public = crate::key_wrap_pq::HybridPublicKey::from_bytes(&bytes)
        .map_err(|e| ExternalKeyError::InvalidKey(format!("MLKEM768-X25519 public key: {e}")))?;
    crate::key_wrap_pq::wrap_key_hybrid(&public, plaintext_key).map_err(ExternalKeyError::from)
}

/// Unwrap a v2 hybrid [`crate::key_wrap_pq::HybridWrappedKey`] envelope
/// with an external hybrid key handle.
///
/// ML-KEM-768 decapsulation ([`ExternalKeyHandle::ml_kem768_decapsulate`])
/// and the X25519 Diffie-Hellman
/// ([`ExternalKeyHandle::x25519_diffie_hellman`]) both run inside the
/// handle; core recombines the shared secrets with the `C2PRICombiner`,
/// derives the AEAD key and opens the envelope.
///
/// # Errors
///
/// Returns [`ExternalKeyError::UnsupportedOperation`] when the handle
/// is not an `MlKem768X25519` key, [`ExternalKeyError::Backend`] for a
/// backend failure, [`ExternalKeyError::InvalidKey`] for a malformed
/// public key, or [`ExternalKeyError::Crypto`] for a wrong key or
/// tampered envelope.
#[cfg(feature = "key-wrap-pq")]
pub fn unwrap_key_hybrid_with_external_handle<H: ExternalKeyHandle + ?Sized>(
    handle: &H,
    envelope: &crate::key_wrap_pq::HybridWrappedKey,
) -> Result<Vec<u8>, ExternalKeyError> {
    if handle.algorithm() != ExternalKeyAlgorithm::MlKem768X25519 {
        return Err(ExternalKeyError::UnsupportedOperation {
            algorithm: handle.algorithm(),
            operation: "unwrap_key_hybrid",
        });
    }
    let public_bytes = handle.public_key()?;
    let recipient = crate::key_wrap_pq::HybridPublicKey::from_bytes(&public_bytes)
        .map_err(|e| ExternalKeyError::InvalidKey(format!("MLKEM768-X25519 public key: {e}")))?;
    let kem_ciphertext = &envelope.kem_ciphertext;
    if kem_ciphertext.len() != crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN {
        return Err(ExternalKeyError::Crypto(format!(
            "MLKEM768-X25519 ciphertext must be {} bytes, got {}",
            crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN,
            kem_ciphertext.len()
        )));
    }
    let (ct_pq, ct_t_slice) = kem_ciphertext.split_at(crate::key_wrap_pq::MLKEM768_CIPHERTEXT_LEN);
    let ct_t: [u8; crate::key_wrap_pq::X25519_LEN] = ct_t_slice
        .try_into()
        .map_err(|_| ExternalKeyError::Crypto("MLKEM768-X25519 ciphertext is malformed".into()))?;
    let ss_pq = handle.ml_kem768_decapsulate(ct_pq)?;
    let ss_t = handle.x25519_diffie_hellman(&ct_t)?;
    let ek_t = recipient.x25519_public();
    let shared = crate::key_wrap_pq::combiner(&ss_pq, &ss_t, &ct_t, &ek_t);
    crate::key_wrap_pq::open_with_shared_secret(recipient.as_bytes(), &shared, envelope)
        .map_err(ExternalKeyError::from)
}

// ---------------------------------------------------------------------------
// Manifest signing entry points (feature `signing`)
// ---------------------------------------------------------------------------

/// Sign a 32-byte `ManifestRoot` through an external signing key handle
/// (Ed25519, ML-DSA-65, or ML-DSA-87), returning a standard
/// [`crate::signing::ManifestSignature`] that verifies with
/// [`crate::signing::verify_manifest_signature`].
///
/// [`ExternalKeyHandle::sign_message`] is called with the raw 32-byte
/// root — the same message the software signers sign. For ML-DSA the
/// backend returns a FIPS 204 signature with the empty context string
/// (deterministic or hedged signing both verify).
///
/// # Errors
///
/// Returns [`ExternalKeyError::UnsupportedOperation`] for a non-signing
/// handle, [`ExternalKeyError::FeatureRequired`] for an ML-DSA handle
/// in a build without `signing-mldsa`, [`ExternalKeyError::Backend`]
/// for a backend failure, [`ExternalKeyError::InvalidKey`] when the
/// public key or signature length does not match the scheme, or
/// [`ExternalKeyError::Crypto`] if the backend refuses to sign.
#[cfg(feature = "signing")]
pub fn sign_manifest_with_external_key<H: ExternalKeyHandle + ?Sized>(
    signer: &H,
    manifest_root: &[u8; 32],
) -> Result<crate::signing::ManifestSignature, ExternalKeyError> {
    use crate::signing::{ManifestSignature, SignMode, SignScheme};

    let scheme = match signer.algorithm() {
        ExternalKeyAlgorithm::Ed25519 => SignScheme::Ed25519,
        ExternalKeyAlgorithm::MlDsa65 => {
            #[cfg(not(feature = "signing-mldsa"))]
            {
                return Err(ExternalKeyError::FeatureRequired {
                    feature: "signing-mldsa",
                    algorithm: ExternalKeyAlgorithm::MlDsa65,
                });
            }
            #[cfg(feature = "signing-mldsa")]
            {
                SignScheme::MlDsa65
            }
        }
        ExternalKeyAlgorithm::MlDsa87 => {
            #[cfg(not(feature = "signing-mldsa"))]
            {
                return Err(ExternalKeyError::FeatureRequired {
                    feature: "signing-mldsa",
                    algorithm: ExternalKeyAlgorithm::MlDsa87,
                });
            }
            #[cfg(feature = "signing-mldsa")]
            {
                SignScheme::MlDsa87
            }
        }
        other => {
            return Err(ExternalKeyError::UnsupportedOperation {
                algorithm: other,
                operation: "sign_manifest",
            });
        }
    };
    let public_key = signer.public_key()?;
    if public_key.len() != scheme.public_key_len() {
        return Err(ExternalKeyError::InvalidKey(format!(
            "{} public key must be {} bytes, got {}",
            scheme.name(),
            scheme.public_key_len(),
            public_key.len()
        )));
    }
    let signature = signer.sign_message(manifest_root)?;
    if signature.len() != scheme.signature_len() {
        return Err(ExternalKeyError::InvalidKey(format!(
            "{} signature must be {} bytes, got {}",
            scheme.name(),
            scheme.signature_len(),
            signature.len()
        )));
    }
    Ok(ManifestSignature {
        scheme,
        mode: SignMode::Keypair,
        manifest_root: *manifest_root,
        public_key,
        signature,
    })
}

/// Sign `manifest_root` with an external signing handle and encode the
/// version-3 `.limsig` sidecar carrying
/// [`ExternalKeyHandle::key_reference`] (`None` → empty reference).
///
/// The result decodes with [`crate::signing::decode_limsig_with_key_reference`]
/// and verifies with [`crate::signing::verify_manifest_signature`].
///
/// # Errors
///
/// Propagates [`sign_manifest_with_external_key`] errors and
/// [`crate::signing::SignError`] from v3 encoding.
#[cfg(feature = "signing")]
pub fn sign_manifest_to_limsig_with_external_key<H: ExternalKeyHandle + ?Sized>(
    signer: &H,
    manifest_root: &[u8; 32],
) -> Result<Vec<u8>, ExternalKeyError> {
    let signature = sign_manifest_with_external_key(signer, manifest_root)?;
    let reference = signer.key_reference();
    signature
        .to_limsig_with_key_reference(reference.as_deref())
        .map_err(ExternalKeyError::from)
}

// ---------------------------------------------------------------------------
// Software reference handle (hidden bytes; tests/vectors/templates)
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum SoftwareKeyMaterial {
    #[cfg(feature = "key-wrap")]
    X25519(crate::key_wrap::KeyPair),
    #[cfg(feature = "key-wrap-pq")]
    MlKem768X25519(crate::key_wrap_pq::HybridKeyPair),
    #[cfg(feature = "signing")]
    Ed25519(crate::signing::SigningKeyPair),
    #[cfg(feature = "signing-mldsa")]
    MlDsa(crate::signing::MlDsaKeyPair),
}

/// A software-backed [`ExternalKeyHandle`] holding hidden secret key
/// material in process memory.
///
/// This is the reference implementation of the external-key interface
/// used by the test suite and conformance vectors. It is **not**
/// hardware custody — the secret lives in a private field that the
/// type never exposes (no accessor; `Debug` redacts it). Platform
/// backends implement [`ExternalKeyHandle`] with the same operations
/// while the private key stays inside the Secure Enclave / CNG / TPM.
#[derive(Clone)]
pub struct SoftwareKeyHandle {
    algorithm: ExternalKeyAlgorithm,
    material: SoftwareKeyMaterial,
    key_reference: Option<String>,
}

impl fmt::Debug for SoftwareKeyHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKeyHandle")
            .field("algorithm", &self.algorithm)
            .field("key_reference", &self.key_reference)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl SoftwareKeyHandle {
    /// X25519 handle over the raw secret bytes, matching
    /// [`crate::key_wrap::KeyPair::from_secret_bytes`].
    #[cfg(feature = "key-wrap")]
    #[must_use]
    pub fn from_x25519_secret(secret: [u8; 32]) -> Self {
        Self {
            algorithm: ExternalKeyAlgorithm::X25519,
            material: SoftwareKeyMaterial::X25519(crate::key_wrap::KeyPair::from_secret_bytes(
                secret,
            )),
            key_reference: None,
        }
    }

    /// Hybrid (`MLKEM768-X25519`) handle over a 32-byte seed, matching
    /// [`crate::key_wrap_pq::HybridKeyPair::from_seed`].
    ///
    /// # Errors
    ///
    /// Propagates [`crate::key_wrap::KeyWrapError`] (infallible for a
    /// 32-byte seed).
    #[cfg(feature = "key-wrap-pq")]
    pub fn from_mlkem768_x25519_seed(seed: [u8; 32]) -> Result<Self, ExternalKeyError> {
        Ok(Self {
            algorithm: ExternalKeyAlgorithm::MlKem768X25519,
            material: SoftwareKeyMaterial::MlKem768X25519(
                crate::key_wrap_pq::HybridKeyPair::from_seed(&seed)?,
            ),
            key_reference: None,
        })
    }

    /// Ed25519 handle over a 32-byte seed, matching
    /// [`crate::signing::SigningKeyPair::from_bytes`].
    #[cfg(feature = "signing")]
    #[must_use]
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        Self {
            algorithm: ExternalKeyAlgorithm::Ed25519,
            material: SoftwareKeyMaterial::Ed25519(crate::signing::SigningKeyPair::from_bytes(
                seed,
            )),
            key_reference: None,
        }
    }

    /// ML-DSA handle over raw FIPS 204 private-key bytes (`skEncode`),
    /// matching [`crate::signing::MlDsaKeyPair::from_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::Crypto`] when `scheme` is not an
    /// ML-DSA parameter set or the private key is malformed.
    #[cfg(feature = "signing-mldsa")]
    pub fn from_ml_dsa_bytes(
        scheme: crate::signing::SignScheme,
        secret: &[u8],
    ) -> Result<Self, ExternalKeyError> {
        let algorithm = match scheme {
            crate::signing::SignScheme::MlDsa65 => ExternalKeyAlgorithm::MlDsa65,
            crate::signing::SignScheme::MlDsa87 => ExternalKeyAlgorithm::MlDsa87,
            crate::signing::SignScheme::Ed25519 => {
                return Err(ExternalKeyError::InvalidKey(
                    "Ed25519 is not an ML-DSA scheme".into(),
                ));
            }
        };
        Ok(Self {
            algorithm,
            material: SoftwareKeyMaterial::MlDsa(crate::signing::MlDsaKeyPair::from_bytes(
                scheme, secret,
            )?),
            key_reference: None,
        })
    }

    /// Attach a key-reference label (recorded in external-key metadata;
    /// never secret).
    #[must_use]
    pub fn with_key_reference(mut self, reference: impl Into<String>) -> Self {
        self.key_reference = Some(reference.into());
        self
    }
}

impl ExternalKeyHandle for SoftwareKeyHandle {
    fn algorithm(&self) -> ExternalKeyAlgorithm {
        self.algorithm
    }

    fn public_key(&self) -> Result<Vec<u8>, ExternalKeyError> {
        match &self.material {
            #[cfg(feature = "key-wrap")]
            SoftwareKeyMaterial::X25519(keypair) => Ok(keypair.public().as_bytes().to_vec()),
            #[cfg(feature = "key-wrap-pq")]
            SoftwareKeyMaterial::MlKem768X25519(keypair) => {
                Ok(keypair.public_key().to_bytes().to_vec())
            }
            #[cfg(feature = "signing")]
            SoftwareKeyMaterial::Ed25519(keypair) => Ok(keypair.public().to_bytes().to_vec()),
            #[cfg(feature = "signing-mldsa")]
            SoftwareKeyMaterial::MlDsa(keypair) => Ok(keypair.public_bytes()),
        }
    }

    fn key_reference(&self) -> Option<String> {
        self.key_reference.clone()
    }

    fn x25519_diffie_hellman(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], ExternalKeyError> {
        match &self.material {
            #[cfg(feature = "key-wrap")]
            SoftwareKeyMaterial::X25519(keypair) => {
                Ok(x25519_dalek::x25519(keypair.secret_bytes(), *peer_public))
            }
            #[cfg(feature = "key-wrap-pq")]
            SoftwareKeyMaterial::MlKem768X25519(keypair) => Ok(x25519_dalek::x25519(
                keypair.x25519_secret_bytes(),
                *peer_public,
            )),
            _ => Err(ExternalKeyError::UnsupportedOperation {
                algorithm: self.algorithm,
                operation: "x25519_diffie_hellman",
            }),
        }
    }

    fn ml_kem768_decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32], ExternalKeyError> {
        match &self.material {
            #[cfg(feature = "key-wrap-pq")]
            SoftwareKeyMaterial::MlKem768X25519(keypair) => {
                crate::key_wrap_pq::decapsulate_pq(keypair, ciphertext)
                    .map_err(ExternalKeyError::from)
            }
            _ => Err(ExternalKeyError::UnsupportedOperation {
                algorithm: self.algorithm,
                operation: "ml_kem768_decapsulate",
            }),
        }
    }

    fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, ExternalKeyError> {
        match &self.material {
            #[cfg(feature = "signing")]
            SoftwareKeyMaterial::Ed25519(keypair) => {
                use ed25519_dalek::Signer as _;
                let signature = keypair.try_sign(message).map_err(|e| {
                    ExternalKeyError::Backend(format!("Ed25519 signing failed: {e}"))
                })?;
                Ok(signature.to_bytes().to_vec())
            }
            #[cfg(feature = "signing-mldsa")]
            SoftwareKeyMaterial::MlDsa(keypair) => {
                keypair.sign_bytes(message).map_err(ExternalKeyError::from)
            }
            _ => Err(ExternalKeyError::UnsupportedOperation {
                algorithm: self.algorithm,
                operation: "sign_message",
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Version-3 external-key envelope metadata (feature `key-wrap`)
// ---------------------------------------------------------------------------

/// Public description of one recipient in a version-3 external-key
/// envelope (`LVKE`/`LDKE` version 3): the recipient key algorithm, its
/// public key bytes, and an optional backend key reference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalKeyRecipient {
    /// Recipient key algorithm (`X25519` or `MlKem768X25519`).
    pub algorithm: ExternalKeyAlgorithm,
    /// Recipient public key bytes in the wire encoding for `algorithm`
    /// (`X25519`: 32 bytes; `MlKem768X25519`: 1216 bytes
    /// `ek_PQ || ek_T`).
    pub public_key: Vec<u8>,
    /// Optional non-secret backend key reference (keychain label, TPM
    /// handle, ...).
    pub key_reference: Option<String>,
}

impl ExternalKeyRecipient {
    /// Build a recipient descriptor from an external key handle. Reads
    /// only public metadata (algorithm, public key, key reference); no
    /// private-key operation runs.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::UnsupportedOperation`] for a
    /// signing-only handle, [`ExternalKeyError::InvalidKey`] if the
    /// public key does not match the algorithm, or the backend error
    /// from [`ExternalKeyHandle::public_key`].
    pub fn from_handle(handle: &dyn ExternalKeyHandle) -> Result<Self, ExternalKeyError> {
        Self::new(
            handle.algorithm(),
            handle.public_key()?,
            handle.key_reference(),
        )
    }

    /// Build and validate a recipient descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`ExternalKeyError::UnsupportedOperation`] when
    /// `algorithm` is not a key-wrap algorithm,
    /// [`ExternalKeyError::InvalidKey`] for a wrong public-key length or
    /// an oversized key reference.
    pub fn new(
        algorithm: ExternalKeyAlgorithm,
        public_key: Vec<u8>,
        key_reference: Option<String>,
    ) -> Result<Self, ExternalKeyError> {
        if !algorithm.is_key_wrap() {
            return Err(ExternalKeyError::UnsupportedOperation {
                algorithm,
                operation: "envelope recipient",
            });
        }
        if public_key.len() != algorithm.public_key_len() {
            return Err(ExternalKeyError::InvalidKey(format!(
                "{} public key must be {} bytes, got {}",
                algorithm.name(),
                algorithm.public_key_len(),
                public_key.len()
            )));
        }
        if let Some(reference) = &key_reference {
            if reference.len() > KEY_REFERENCE_MAX_LEN {
                return Err(ExternalKeyError::InvalidKey(format!(
                    "key reference must be at most {KEY_REFERENCE_MAX_LEN} bytes, got {}",
                    reference.len()
                )));
            }
        }
        Ok(Self {
            algorithm,
            public_key,
            key_reference,
        })
    }
}

/// One parsed record of a version-3 external-key envelope file
/// (`LVKE`/`LDKE` version 3).
#[cfg(feature = "key-wrap")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExternalEnvelopeRecord {
    pub(crate) algorithm: ExternalKeyAlgorithm,
    pub(crate) key_reference: Option<String>,
    pub(crate) public_key: Vec<u8>,
    /// Key-exchange transcript: the 32-byte X25519 ephemeral public key
    /// for `X25519`, or the 1120-byte `MLKEM768-X25519` KEM ciphertext
    /// for `MlKem768X25519`.
    pub(crate) transcript: Vec<u8>,
    pub(crate) ciphertext: Vec<u8>,
}

#[cfg(feature = "key-wrap")]
impl ExternalEnvelopeRecord {
    pub(crate) fn recipient(&self) -> ExternalKeyRecipient {
        ExternalKeyRecipient {
            algorithm: self.algorithm,
            public_key: self.public_key.clone(),
            key_reference: self.key_reference.clone(),
        }
    }

    pub(crate) fn x25519_envelope(&self) -> Option<crate::key_wrap::WrappedKey> {
        if self.algorithm != ExternalKeyAlgorithm::X25519 {
            return None;
        }
        let ephemeral_public: [u8; X25519_PUBLIC_KEY_LEN] =
            self.transcript.as_slice().try_into().ok()?;
        Some(crate::key_wrap::WrappedKey {
            ephemeral_public,
            ciphertext: self.ciphertext.clone(),
        })
    }

    #[cfg(feature = "key-wrap-pq")]
    pub(crate) fn hybrid_envelope(&self) -> Option<crate::key_wrap_pq::HybridWrappedKey> {
        if self.algorithm != ExternalKeyAlgorithm::MlKem768X25519 {
            return None;
        }
        Some(crate::key_wrap_pq::HybridWrappedKey {
            kem_ciphertext: self.transcript.clone(),
            ciphertext: self.ciphertext.clone(),
        })
    }
}

#[cfg(feature = "key-wrap")]
fn append_wrapped_ciphertext(out: &mut Vec<u8>, ciphertext: &[u8]) -> Result<(), CoreError> {
    let len = u32::try_from(ciphertext.len()).map_err(|_| CoreError::Corrupt {
        reason: "external key record: wrapped key length exceeds u32".into(),
    })?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(ciphertext);
    Ok(())
}

/// Serialize one version-3 external-key envelope record for `recipient`,
/// wrapping `plaintext_key` through the matching software construction
/// (X25519 v1 or `MLKEM768-X25519` v2). Requires `key-wrap`; hybrid
/// recipients additionally require `key-wrap-pq`.
///
/// Record layout: `alg u8 | ref_len u16 LE | ref | public_key |
/// transcript | wrapped_len u32 LE | wrapped`.
#[cfg(feature = "key-wrap")]
pub(crate) fn encode_external_record(
    recipient: &ExternalKeyRecipient,
    plaintext_key: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let reference = recipient.key_reference.as_deref().unwrap_or("");
    if reference.len() > KEY_REFERENCE_MAX_LEN {
        return Err(CoreError::Corrupt {
            reason: format!(
                "external key record: key reference must be at most {KEY_REFERENCE_MAX_LEN} bytes, got {}",
                reference.len()
            ),
        });
    }
    if recipient.public_key.len() != recipient.algorithm.public_key_len() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "external key record: {} public key must be {} bytes, got {}",
                recipient.algorithm.name(),
                recipient.algorithm.public_key_len(),
                recipient.public_key.len()
            ),
        });
    }
    let mut out = Vec::new();
    out.push(recipient.algorithm.wire_id());
    out.extend_from_slice(
        &u16::try_from(reference.len())
            .expect("key reference length is bounded by KEY_REFERENCE_MAX_LEN")
            .to_le_bytes(),
    );
    out.extend_from_slice(reference.as_bytes());
    out.extend_from_slice(&recipient.public_key);
    match recipient.algorithm {
        ExternalKeyAlgorithm::X25519 => {
            let key: [u8; X25519_PUBLIC_KEY_LEN] = recipient
                .public_key
                .as_slice()
                .try_into()
                .expect("validated 32-byte X25519 public key");
            let public = x25519_dalek::PublicKey::from(key);
            let wrapped = crate::key_wrap::wrap_key(&public, plaintext_key).map_err(|e| {
                CoreError::Corrupt {
                    reason: format!("external key record: key wrap failed: {e}"),
                }
            })?;
            out.extend_from_slice(&wrapped.ephemeral_public);
            append_wrapped_ciphertext(&mut out, &wrapped.ciphertext)?;
        }
        ExternalKeyAlgorithm::MlKem768X25519 => {
            #[cfg(feature = "key-wrap-pq")]
            {
                let public = crate::key_wrap_pq::HybridPublicKey::from_bytes(&recipient.public_key)
                    .map_err(|e| CoreError::Corrupt {
                        reason: format!("external key record: recipient key: {e}"),
                    })?;
                let wrapped =
                    crate::key_wrap_pq::wrap_key_hybrid(&public, plaintext_key).map_err(|e| {
                        CoreError::Corrupt {
                            reason: format!("external key record: hybrid key wrap failed: {e}"),
                        }
                    })?;
                out.extend_from_slice(&wrapped.kem_ciphertext);
                append_wrapped_ciphertext(&mut out, &wrapped.ciphertext)?;
            }
            #[cfg(not(feature = "key-wrap-pq"))]
            {
                return Err(CoreError::UnsupportedFeature {
                    feature: "external key algorithm MLKEM768-X25519 (requires key-wrap-pq)".into(),
                });
            }
        }
        other => {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "external key record: {} is not a key-wrap algorithm",
                    other.name()
                ),
            });
        }
    }
    Ok(out)
}

/// Parse `count` version-3 external-key envelope records starting at
/// `bytes[start..body_end]`, returning the records and the first byte
/// after the last record.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] for unknown algorithms, truncated
/// records, oversized or non-UTF-8 key references, or trailing garbage.
#[cfg(feature = "key-wrap")]
pub(crate) fn decode_external_records(
    bytes: &[u8],
    start: usize,
    body_end: usize,
    count: usize,
    label: &str,
) -> Result<(Vec<ExternalEnvelopeRecord>, usize), CoreError> {
    let corrupt = |reason: String| CoreError::Corrupt {
        reason: format!("{label}: {reason}"),
    };
    if start > body_end || body_end > bytes.len() {
        return Err(corrupt("truncated external envelope".into()));
    }
    let mut pos = start;
    let mut records = Vec::with_capacity(count.min((body_end - start) / MIN_EXTERNAL_RECORD_LEN));
    for _ in 0..count {
        if body_end - pos < 1 {
            return Err(corrupt("truncated external envelope record".into()));
        }
        let algorithm = ExternalKeyAlgorithm::from_wire_id(bytes[pos])
            .map_err(|e| corrupt(format!("external envelope record: {e}")))?;
        pos += 1;
        if !algorithm.is_key_wrap() {
            return Err(corrupt(format!(
                "external envelope record: {} is not a key-wrap algorithm",
                algorithm.name()
            )));
        }
        if body_end - pos < 2 {
            return Err(corrupt("truncated external envelope record".into()));
        }
        let ref_len = usize::from(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
        pos += 2;
        if ref_len > KEY_REFERENCE_MAX_LEN {
            return Err(corrupt(format!(
                "key reference must be at most {KEY_REFERENCE_MAX_LEN} bytes, got {ref_len}"
            )));
        }
        if body_end - pos < ref_len {
            return Err(corrupt("truncated external envelope record".into()));
        }
        let key_reference = if ref_len == 0 {
            None
        } else {
            let reference = std::str::from_utf8(&bytes[pos..pos + ref_len])
                .map_err(|_| corrupt("key reference is not valid UTF-8".into()))?;
            Some(reference.to_owned())
        };
        pos += ref_len;
        let public_len = algorithm.public_key_len();
        if body_end - pos < public_len {
            return Err(corrupt("truncated external envelope record".into()));
        }
        let public_key = bytes[pos..pos + public_len].to_vec();
        pos += public_len;
        let transcript_len = match algorithm {
            ExternalKeyAlgorithm::X25519 => X25519_PUBLIC_KEY_LEN,
            ExternalKeyAlgorithm::MlKem768X25519 => HYBRID_KEM_CIPHERTEXT_LEN,
            other => {
                return Err(corrupt(format!(
                    "external envelope record: {} is not a key-wrap algorithm",
                    other.name()
                )));
            }
        };
        if body_end - pos < transcript_len {
            return Err(corrupt("truncated external envelope record".into()));
        }
        let transcript = bytes[pos..pos + transcript_len].to_vec();
        pos += transcript_len;
        if body_end - pos < 4 {
            return Err(corrupt("truncated external envelope record".into()));
        }
        let wrapped_len = usize::try_from(u32::from_le_bytes(
            bytes[pos..pos + 4].try_into().expect("4 bytes"),
        ))
        .map_err(|_| corrupt("wrapped key length exceeds usize".into()))?;
        pos += 4;
        if body_end - pos < wrapped_len {
            return Err(corrupt("truncated external envelope record".into()));
        }
        let ciphertext = bytes[pos..pos + wrapped_len].to_vec();
        pos += wrapped_len;
        records.push(ExternalEnvelopeRecord {
            algorithm,
            key_reference,
            public_key,
            transcript,
            ciphertext,
        });
    }
    Ok((records, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "key-wrap")]
    fn x25519_handle(seed: u8, reference: Option<&str>) -> SoftwareKeyHandle {
        let handle = SoftwareKeyHandle::from_x25519_secret([seed; 32]);
        match reference {
            Some(reference) => handle.with_key_reference(reference),
            None => handle,
        }
    }

    #[test]
    fn algorithm_ids_round_trip_and_reject_unknowns() {
        let all = [
            ExternalKeyAlgorithm::X25519,
            ExternalKeyAlgorithm::MlKem768X25519,
            ExternalKeyAlgorithm::Ed25519,
            ExternalKeyAlgorithm::MlDsa65,
            ExternalKeyAlgorithm::MlDsa87,
        ];
        for algorithm in all {
            let id = algorithm.wire_id();
            assert_eq!(
                ExternalKeyAlgorithm::from_wire_id(id).expect("parse"),
                algorithm
            );
        }
        let expected_lens = [
            (ExternalKeyAlgorithm::X25519, 32),
            (ExternalKeyAlgorithm::MlKem768X25519, 1216),
            (ExternalKeyAlgorithm::Ed25519, 32),
            (ExternalKeyAlgorithm::MlDsa65, 1952),
            (ExternalKeyAlgorithm::MlDsa87, 2592),
        ];
        for (algorithm, len) in expected_lens {
            assert_eq!(algorithm.public_key_len(), len);
        }
        assert!(ExternalKeyAlgorithm::from_wire_id(0).is_err());
        assert!(ExternalKeyAlgorithm::from_wire_id(6).is_err());
        assert!(ExternalKeyAlgorithm::X25519.is_key_wrap());
        assert!(ExternalKeyAlgorithm::MlKem768X25519.is_key_wrap());
        assert!(ExternalKeyAlgorithm::Ed25519.is_signing());
        assert!(ExternalKeyAlgorithm::MlDsa65.is_signing());
        assert!(ExternalKeyAlgorithm::MlDsa87.is_signing());
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn x25519_handle_wrap_unwrap_round_trip_and_software_compatibility() {
        let handle = x25519_handle(0x11, Some("test:x25519"));
        let master = b"32-byte master key for AEAD12345";
        let envelope = wrap_key_with_external_handle(&handle, master).expect("wrap");
        let recovered = unwrap_key_with_external_handle(&handle, &envelope).expect("unwrap");
        assert_eq!(recovered.as_slice(), master);

        // The external-key envelope is a plain v1 envelope: the software
        // unwrap with the matching secret opens it.
        let software = crate::key_wrap::KeyPair::from_secret_bytes([0x11; 32]);
        assert_eq!(
            crate::key_wrap::unwrap_key(&software.secret_bytes(), &envelope).expect("software"),
            master
        );
        // And a software-wrapped envelope unwraps through the handle.
        let software_envelope =
            crate::key_wrap::wrap_key(&software.public(), master).expect("software wrap");
        assert_eq!(
            unwrap_key_with_external_handle(&handle, &software_envelope).expect("handle unwrap"),
            master
        );

        // A different handle cannot unwrap.
        let other = x25519_handle(0x22, None);
        match unwrap_key_with_external_handle(&other, &envelope) {
            Err(ExternalKeyError::Crypto(_)) => {}
            other_result => panic!("wrong handle must fail with Crypto, got {other_result:?}"),
        }

        // Tampering fails closed.
        let mut tampered = envelope.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(unwrap_key_with_external_handle(&handle, &tampered).is_err());
        let mut tampered = envelope.clone();
        tampered.ephemeral_public[0] ^= 0x01;
        assert!(unwrap_key_with_external_handle(&handle, &tampered).is_err());

        // A non-contributory (all-zero) shared secret is rejected.
        let non_contributory = crate::key_wrap::WrappedKey {
            ephemeral_public: [0u8; 32],
            ciphertext: envelope.ciphertext.clone(),
        };
        match unwrap_key_with_external_handle(&handle, &non_contributory) {
            Err(ExternalKeyError::Crypto(msg)) => assert!(msg.contains("all-zero"), "{msg}"),
            other_result => panic!("non-contributory key must fail, got {other_result:?}"),
        }
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn x25519_handle_public_key_and_reference() {
        let handle = x25519_handle(0x33, Some("keychain:label"));
        let software = crate::key_wrap::KeyPair::from_secret_bytes([0x33; 32]);
        assert_eq!(handle.algorithm(), ExternalKeyAlgorithm::X25519);
        assert_eq!(
            handle.public_key().expect("public"),
            software.public().as_bytes().to_vec()
        );
        assert_eq!(handle.key_reference().as_deref(), Some("keychain:label"));
        assert_eq!(x25519_handle(0x33, None).key_reference(), None);
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn software_handle_debug_redacts_secret() {
        let secret = [0xABu8; 32];
        let handle = SoftwareKeyHandle::from_x25519_secret(secret);
        let printed = format!("{handle:?}");
        assert!(printed.contains("<redacted>"), "{printed}");
        assert!(!printed.contains("abababab"), "{printed}");
    }

    #[cfg(feature = "key-wrap-pq")]
    #[test]
    fn hybrid_handle_wrap_unwrap_and_legacy_x25519_half() {
        let handle = SoftwareKeyHandle::from_mlkem768_x25519_seed([0x44; 32])
            .expect("hybrid handle")
            .with_key_reference("tpm:0x81000001");
        let master = b"32-byte master key for AEAD12345";
        let envelope = wrap_key_hybrid_with_external_handle(&handle, master).expect("wrap");
        let recovered =
            unwrap_key_hybrid_with_external_handle(&handle, &envelope).expect("unwrap hybrid");
        assert_eq!(recovered.as_slice(), master);

        // The software hybrid identity unwraps the handle's envelope.
        let software = crate::key_wrap_pq::HybridKeyPair::from_seed(&[0x44; 32]).expect("kp");
        assert_eq!(
            crate::key_wrap_pq::unwrap_key_hybrid(&software, &envelope).expect("software"),
            master
        );
        // And a software-wrapped hybrid envelope unwraps through the handle.
        let software_envelope =
            crate::key_wrap_pq::wrap_key_hybrid(&software.public_key(), master).expect("wrap");
        assert_eq!(
            unwrap_key_hybrid_with_external_handle(&handle, &software_envelope)
                .expect("handle unwrap"),
            master
        );

        // The handle's X25519 half unwraps a v1 envelope addressed to it.
        let x25519_half = software.x25519_public_key();
        let v1 = crate::key_wrap::wrap_key(&x25519_dalek::PublicKey::from(x25519_half), master)
            .expect("v1 wrap");
        assert_eq!(
            unwrap_key_with_external_handle(&handle, &v1).expect("x25519 half"),
            master
        );

        // Wrong hybrid handle fails closed.
        let other = SoftwareKeyHandle::from_mlkem768_x25519_seed([0x45; 32]).expect("other");
        match unwrap_key_hybrid_with_external_handle(&other, &envelope) {
            Err(ExternalKeyError::Crypto(_)) => {}
            other_result => panic!("wrong handle must fail, got {other_result:?}"),
        }
    }

    #[cfg(all(feature = "key-wrap", feature = "signing"))]
    #[test]
    fn wrong_algorithm_handle_rejected_for_ops() {
        let signer = SoftwareKeyHandle::from_ed25519_seed([0x55; 32]);
        let master = [0x01u8; 32];
        match wrap_key_with_external_handle(&signer, &master) {
            Err(ExternalKeyError::UnsupportedOperation { algorithm, .. }) => {
                assert_eq!(algorithm, ExternalKeyAlgorithm::Ed25519);
            }
            other_result => panic!("expected UnsupportedOperation, got {other_result:?}"),
        }
        let envelope = crate::key_wrap::WrappedKey {
            ephemeral_public: [9u8; 32],
            ciphertext: vec![0u8; 48],
        };
        assert!(matches!(
            unwrap_key_with_external_handle(&signer, &envelope),
            Err(ExternalKeyError::UnsupportedOperation { .. })
        ));

        let wrapper = x25519_handle(0x66, None);
        match sign_manifest_with_external_key(&wrapper, &[0x02u8; 32]) {
            Err(ExternalKeyError::UnsupportedOperation { algorithm, .. }) => {
                assert_eq!(algorithm, ExternalKeyAlgorithm::X25519);
            }
            other_result => panic!("expected UnsupportedOperation, got {other_result:?}"),
        }
    }

    #[cfg(feature = "signing")]
    #[test]
    fn ed25519_handle_sign_matches_software_and_verifies() {
        let seed = [0x77u8; 32];
        let handle = SoftwareKeyHandle::from_ed25519_seed(seed);
        let root = [0x42u8; 32];
        let signed = sign_manifest_with_external_key(&handle, &root).expect("sign");
        let software =
            crate::signing::sign(&crate::signing::SigningKeyPair::from_bytes(seed), &root)
                .expect("software sign");
        assert_eq!(signed.scheme, crate::signing::SignScheme::Ed25519);
        assert_eq!(signed.public_key, software.public_key);
        assert_eq!(signed.signature, software.signature);
        crate::signing::verify_manifest_signature(&signed).expect("verify");
        // The v1 canonical bytes are byte-identical to the software signer.
        assert_eq!(signed.to_limsig(), software.to_limsig());

        // Tampered root does not verify.
        let mut tampered = signed.clone();
        tampered.manifest_root[0] ^= 0x01;
        assert!(crate::signing::verify_manifest_signature(&tampered).is_err());
    }

    #[cfg(feature = "signing-mldsa")]
    #[test]
    fn mldsa_handle_sign_matches_software_both_schemes() {
        use crate::signing::{sign_mldsa, MlDsaKeyPair, SignScheme};
        for scheme in [SignScheme::MlDsa65, SignScheme::MlDsa87] {
            let kp = MlDsaKeyPair::from_seed(scheme, &[0x65u8; 32]).expect("kp");
            let handle = SoftwareKeyHandle::from_ml_dsa_bytes(scheme, &kp.to_bytes())
                .expect("handle")
                .with_key_reference("hsm:slot-1");
            let root = [0x42u8; 32];
            let signed = sign_manifest_with_external_key(&handle, &root).expect("sign");
            let software = sign_mldsa(&kp, &root).expect("software sign");
            assert_eq!(signed, software);
            crate::signing::verify_manifest_signature(&signed).expect("verify");
            // v3 sidecar with key reference round-trips and verifies.
            let bytes = sign_manifest_to_limsig_with_external_key(&handle, &root).expect("limsig");
            assert_eq!(bytes[4], crate::signing::LIMSIG_VERSION_V3);
            let (decoded, reference) =
                crate::signing::decode_limsig_with_key_reference(&bytes).expect("decode");
            assert_eq!(decoded, signed);
            assert_eq!(reference.as_deref(), Some("hsm:slot-1"));
            crate::signing::verify_manifest_signature(&decoded).expect("verify decoded");
        }
    }

    #[cfg(feature = "signing")]
    #[test]
    fn invalid_handle_outputs_rejected() {
        struct BadHandle {
            algorithm: ExternalKeyAlgorithm,
            public_key_len: usize,
            signature_len: usize,
        }
        impl ExternalKeyHandle for BadHandle {
            fn algorithm(&self) -> ExternalKeyAlgorithm {
                self.algorithm
            }
            fn public_key(&self) -> Result<Vec<u8>, ExternalKeyError> {
                Ok(vec![0u8; self.public_key_len])
            }
            fn sign_message(&self, _message: &[u8]) -> Result<Vec<u8>, ExternalKeyError> {
                Ok(vec![0u8; self.signature_len])
            }
        }
        let short_key = BadHandle {
            algorithm: ExternalKeyAlgorithm::Ed25519,
            public_key_len: 31,
            signature_len: 64,
        };
        assert!(matches!(
            sign_manifest_with_external_key(&short_key, &[0u8; 32]),
            Err(ExternalKeyError::InvalidKey(_))
        ));
        let short_signature = BadHandle {
            algorithm: ExternalKeyAlgorithm::Ed25519,
            public_key_len: 32,
            signature_len: 63,
        };
        assert!(matches!(
            sign_manifest_with_external_key(&short_signature, &[0u8; 32]),
            Err(ExternalKeyError::InvalidKey(_))
        ));
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn external_key_error_display_and_conversions() {
        let err = ExternalKeyError::UnsupportedOperation {
            algorithm: ExternalKeyAlgorithm::Ed25519,
            operation: "unwrap_key",
        };
        assert!(err.to_string().contains("Ed25519"));
        assert!(err.to_string().contains("unwrap_key"));
        let err = ExternalKeyError::Backend("locked".into());
        assert!(err.to_string().contains("locked"));
        let err = ExternalKeyError::FeatureRequired {
            feature: "key-wrap-pq",
            algorithm: ExternalKeyAlgorithm::MlKem768X25519,
        };
        assert!(err.to_string().contains("key-wrap-pq"));
        let converted: ExternalKeyError = crate::key_wrap::KeyWrapError::Crypto("x".into()).into();
        assert!(matches!(converted, ExternalKeyError::Crypto(_)));
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn envelope_record_round_trips_all_algorithms() {
        let mut recipients = vec![
            ExternalKeyRecipient::from_handle(&x25519_handle(0x12, Some("se:key-a")))
                .expect("x25519 recipient"),
            ExternalKeyRecipient::from_handle(&x25519_handle(0x13, None)).expect("x25519 no ref"),
        ];
        #[cfg(feature = "key-wrap-pq")]
        recipients.push(
            ExternalKeyRecipient::from_handle(
                &SoftwareKeyHandle::from_mlkem768_x25519_seed([0x14; 32])
                    .expect("hybrid")
                    .with_key_reference("tpm:handle"),
            )
            .expect("hybrid recipient"),
        );
        let master = b"32-byte master key for AEAD12345";
        let mut body = Vec::new();
        for recipient in &recipients {
            body.extend_from_slice(&encode_external_record(recipient, master).expect("encode"));
        }
        let (records, end) =
            decode_external_records(&body, 0, body.len(), recipients.len(), "test")
                .expect("decode");
        assert_eq!(end, body.len());
        assert_eq!(records.len(), recipients.len());
        for (record, recipient) in records.iter().zip(&recipients) {
            assert_eq!(record.recipient(), *recipient);
        }
        // X25519 records unwrap with the handle; hybrid records unwrap
        // through the hybrid handle (seeded through the same keypair).
        let x_handle = x25519_handle(0x12, None);
        let first = records[0].x25519_envelope().expect("x25519 envelope");
        assert_eq!(
            unwrap_key_with_external_handle(&x_handle, &first).expect("unwrap"),
            master
        );
        #[cfg(feature = "key-wrap-pq")]
        {
            let hybrid_handle =
                SoftwareKeyHandle::from_mlkem768_x25519_seed([0x14; 32]).expect("hybrid");
            let hybrid_record = records[2].hybrid_envelope().expect("hybrid envelope");
            assert_eq!(
                unwrap_key_hybrid_with_external_handle(&hybrid_handle, &hybrid_record)
                    .expect("unwrap hybrid"),
                master
            );
        }
        // Re-decoding with the wrong count or bounds fails closed.
        assert!(decode_external_records(&body, 0, body.len(), 1, "test").is_ok());
        assert!(
            decode_external_records(&body, 0, body.len() - 1, recipients.len(), "test").is_err()
        );
        assert!(
            decode_external_records(&body, 0, body.len(), recipients.len() + 1, "test").is_err()
        );
        assert!(decode_external_records(&body, body.len() + 1, body.len(), 0, "test").is_err());
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn envelope_record_rejects_malformed_framing() {
        let recipient =
            ExternalKeyRecipient::from_handle(&x25519_handle(0x15, None)).expect("recipient");
        let master = [0x09u8; 32];
        let good = encode_external_record(&recipient, &master).expect("encode");
        // Unknown algorithm id.
        let mut bad = good.clone();
        bad[0] = 99;
        assert!(decode_external_records(&bad, 0, bad.len(), 1, "test").is_err());
        // Signing algorithm id is not valid in an envelope record.
        let mut bad = good.clone();
        bad[0] = ALGORITHM_ID_ED25519;
        assert!(decode_external_records(&bad, 0, bad.len(), 1, "test").is_err());
        // Oversized reference length.
        let mut bad = good.clone();
        bad[1..3].copy_from_slice(
            &u16::try_from(KEY_REFERENCE_MAX_LEN + 1)
                .expect("fits")
                .to_le_bytes(),
        );
        assert!(decode_external_records(&bad, 0, bad.len(), 1, "test").is_err());
        // Truncated at every prefix length fails closed.
        for len in 0..good.len() {
            assert!(
                decode_external_records(&good[..len], 0, len, 1, "test").is_err(),
                "prefix of length {len} must fail"
            );
        }
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn non_utf8_key_reference_rejected() {
        let recipient =
            ExternalKeyRecipient::from_handle(&x25519_handle(0x16, Some("ok"))).expect("recipient");
        let mut bytes = encode_external_record(&recipient, &[0x01; 32]).expect("encode");
        // Reference occupies bytes 3..5 ("ok"); replace with invalid UTF-8.
        bytes[3] = 0xFF;
        bytes[4] = 0xFE;
        assert!(decode_external_records(&bytes, 0, bytes.len(), 1, "test").is_err());
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn recipient_new_validates_algorithm_and_lengths() {
        assert!(matches!(
            ExternalKeyRecipient::new(ExternalKeyAlgorithm::Ed25519, vec![0u8; 32], None),
            Err(ExternalKeyError::UnsupportedOperation { .. })
        ));
        assert!(matches!(
            ExternalKeyRecipient::new(ExternalKeyAlgorithm::X25519, vec![0u8; 31], None),
            Err(ExternalKeyError::InvalidKey(_))
        ));
        let long_ref = "x".repeat(KEY_REFERENCE_MAX_LEN + 1);
        assert!(matches!(
            ExternalKeyRecipient::new(ExternalKeyAlgorithm::X25519, vec![0u8; 32], Some(long_ref)),
            Err(ExternalKeyError::InvalidKey(_))
        ));
    }
}
