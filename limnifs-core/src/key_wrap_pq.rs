//! Post-quantum hybrid recipient key wrap — X25519 **and** ML-KEM-768
//! (FIPS 203) behind the opt-in `key-wrap-pq` feature (#570).
//!
//! ## Hybrid KEM: `MLKEM768-X25519`
//!
//! This module implements the concrete hybrid KEM `MLKEM768-X25519`
//! from `draft-irtf-cfrg-concrete-hybrid-kems-04` §4.2 (the CG
//! framework of `draft-irtf-cfrg-hybrid-kems-07` §5.5, identical to
//! X-Wing) — the same construction the HPKE PQ draft
//! (`draft-ietf-hpke-pq-05`, KEM id `0x647a`) registers for HPKE:
//!
//! * `PRG = SHAKE256`, `KDF = SHA3-256`, label `\.//^\`
//!   (`5C 2E 2F 2F 5E 5C`), `Nseed = 32`, `Nek = 1216`, `Ndk = 32`,
//!   `Nct = 1120`, `Nss = 32`.
//! * Key derivation: `seed_full = SHAKE256(seed, 96)`;
//!   `seed_PQ = seed_full[0..64]` (FIPS 203 `(d, z)` for
//!   `ML-KEM.KeyGen_internal`); `seed_T = seed_full[64..96]` (X25519
//!   scalar). `ek = ek_PQ || ek_T` (`1184 + 32` bytes),
//!   `dk = seed`.
//! * Encapsulation: `(ss_PQ, ct_PQ) = ML-KEM-768.Encaps(ek_PQ)`;
//!   `sk_E = X25519 scalar seed`; `ct_T = X25519(sk_E, 9)`;
//!   `ss_T = X25519(sk_E, ek_T)`;
//!   `ct = ct_PQ || ct_T` (`1088 + 32` bytes);
//!   `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)` — the
//!   framework's `C2PRICombiner`.
//! * Decapsulation: `(ct_PQ, ct_T) = split(ct)`;
//!   `ss_PQ = ML-KEM-768.Decaps(dk_PQ, ct_PQ)`;
//!   `ss_T = X25519(dk_T, ct_T)`; same combiner.
//!
//! The combiner binds the classical transcript (`ct_T`, `ek_T`) and
//! both shared secrets into one SHA3-256 output, so the result stays
//! secret if **either** ML-KEM-768 or X25519 is secure (the ML-KEM
//! side relies on C2PRI, as in X-Wing).
//!
//! ## Key wrap (HPKE-shaped, v2)
//!
//! The hybrid shared secret feeds the same construction shape as the
//! v1 X25519 envelope in [`crate::key_wrap`], under a **separate**
//! HKDF salt so the two envelope versions can never derive the same
//! AEAD key:
//!
//! 1. `prk = HKDF-Extract(salt="limnifs-keywrap-v2", IKM=ss)`.
//! 2. `aead_key = HKDF-Expand(prk, "key", 32)`.
//! 3. `aead_nonce = HKDF-Expand(prk, "nonce", 24)`.
//! 4. `ct = XChaCha20-Poly1305.seal(aead_key, aead_nonce, plaintext,
//!    aad = "limnifs-keywrap-v2" || recipient_ek(1216) || kem_ct(1120))`.
//! 5. Envelope = `(kem_ct, ct)`.
//!
//! The AEAD associated data binds the full recipient key and KEM
//! ciphertext on top of the combiner, so tampering any byte of the
//! transcript fails closed.
//!
//! ## Version negotiation
//!
//! Envelopes are versioned by the carrier file (see
//! [`crate::vault_crypto`]): version 1 is the X25519-only envelope
//! written by [`crate::key_wrap::wrap_key`], version 2 carries a
//! [`HybridWrappedKey`] produced here. Readers built without
//! `key-wrap-pq` reject a version-2 file with
//! [`crate::CoreError::UnsupportedFeature`] naming the version;
//! readers built with it accept both versions. A hybrid recipient
//! keypair never shares key material with a v1 X25519 keypair
//! (its X25519 half comes from the SHAKE256 seed expansion), as the
//! framework requires.

#![cfg(feature = "key-wrap-pq")]

use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use sha3::{Digest, Sha3_256, Shake256};
use x25519_dalek::X25519_BASEPOINT_BYTES;

use crate::aead::AEAD_XCHACHA20_POLY1305;
use crate::crypto;
use crate::key_wrap::{derive_key_and_nonce_with_salt, KeyWrapError};

/// FIPS 203 ML-KEM-768 encapsulation key length (bytes).
pub const MLKEM768_ENCAPS_KEY_LEN: usize = ml_kem_768::EK_LEN;
/// FIPS 203 ML-KEM-768 ciphertext length (bytes).
pub const MLKEM768_CIPHERTEXT_LEN: usize = ml_kem_768::CT_LEN;
/// X25519 group element / scalar length (bytes).
pub const X25519_LEN: usize = 32;
/// `MLKEM768-X25519` hybrid encapsulation key `ek_PQ || ek_T` (bytes).
pub const HYBRID_ENCAPS_KEY_LEN: usize = MLKEM768_ENCAPS_KEY_LEN + X25519_LEN;
/// `MLKEM768-X25519` hybrid ciphertext `ct_PQ || ct_T` (bytes).
pub const HYBRID_KEM_CIPHERTEXT_LEN: usize = MLKEM768_CIPHERTEXT_LEN + X25519_LEN;
/// Hybrid decapsulation key (seed) length (bytes).
pub const HYBRID_SEED_LEN: usize = 32;
/// Deterministic encapsulation randomness: ML-KEM `m` (32 bytes) ||
/// X25519 ephemeral scalar seed (32 bytes).
pub const HYBRID_ENCAPS_RANDOMNESS_LEN: usize = 64;
/// `MLKEM768-X25519` combiner label `\.//^\`
/// (`draft-irtf-cfrg-concrete-hybrid-kems-04` §4.2).
pub const HYBRID_COMBINER_LABEL: [u8; 6] = [0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C];

/// HKDF salt domain-separating the v2 hybrid derivation from the v1
/// X25519 derivation (`limnifs-keywrap-v1`).
const KEYWRAP_V2_SALT: &[u8] = b"limnifs-keywrap-v2";

/// AEAD associated-data domain for v2 hybrid envelopes.
const KEYWRAP_V2_AAD_DOMAIN: &[u8] = b"limnifs-keywrap-v2";

/// AEAD nonce length (`XChaCha20` = 24 bytes).
const AEAD_NONCE_LEN: usize = 24;

// The FIPS 203 ML-KEM-768 parameter sizes are wire-format constants.
const _: () = {
    assert!(MLKEM768_ENCAPS_KEY_LEN == 1184);
    assert!(MLKEM768_CIPHERTEXT_LEN == 1088);
    assert!(HYBRID_ENCAPS_KEY_LEN == 1216);
    assert!(HYBRID_KEM_CIPHERTEXT_LEN == 1120);
};

/// An `MLKEM768-X25519` encapsulation (public) key: `ek_PQ || ek_T`.
///
/// `from_bytes` validates the embedded ML-KEM-768 encapsulation key
/// (FIPS 203 modulus check) so a malformed key never reaches
/// encapsulation.
#[derive(Clone, Eq, PartialEq)]
pub struct HybridPublicKey {
    bytes: [u8; HYBRID_ENCAPS_KEY_LEN],
}

impl std::fmt::Debug for HybridPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HybridPublicKey(x25519={}, ml-kem-768={} bytes)",
            hex_prefix(&self.x25519_public()),
            MLKEM768_ENCAPS_KEY_LEN
        )
    }
}

impl HybridPublicKey {
    /// Parse a hybrid encapsulation key from `ek_PQ || ek_T` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`KeyWrapError::Crypto`] on a length mismatch or when
    /// the ML-KEM-768 encapsulation key fails its FIPS 203 validation.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyWrapError> {
        let array: [u8; HYBRID_ENCAPS_KEY_LEN] = bytes.try_into().map_err(|_| {
            KeyWrapError::Crypto(format!(
                "MLKEM768-X25519 encapsulation key must be {HYBRID_ENCAPS_KEY_LEN} bytes, got {}",
                bytes.len()
            ))
        })?;
        // FIPS 203 §7.2 encapsulation key check (modulus check).
        ml_kem_768::EncapsKey::try_from_bytes(ml_kem_768_ek(&array))
            .map_err(|e| KeyWrapError::Crypto(format!("ML-KEM-768 encapsulation key: {e}")))?;
        Ok(Self { bytes: array })
    }

    /// The serialized encapsulation key (`ek_PQ || ek_T`, 1216 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HYBRID_ENCAPS_KEY_LEN] {
        self.bytes
    }

    /// The serialized encapsulation key (`ek_PQ || ek_T`, 1216 bytes).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; HYBRID_ENCAPS_KEY_LEN] {
        &self.bytes
    }

    /// The classical (X25519) half of the hybrid key (`ek_T`).
    #[must_use]
    pub fn x25519_public(&self) -> [u8; X25519_LEN] {
        let mut out = [0u8; X25519_LEN];
        out.copy_from_slice(&self.bytes[MLKEM768_ENCAPS_KEY_LEN..]);
        out
    }

    /// The post-quantum (ML-KEM-768) half of the hybrid key (`ek_PQ`).
    #[must_use]
    pub fn ml_kem_encaps_key(&self) -> [u8; MLKEM768_ENCAPS_KEY_LEN] {
        ml_kem_768_ek(&self.bytes)
    }
}

/// An `MLKEM768-X25519` keypair. The decapsulation key is the 32-byte
/// seed; the ML-KEM-768 and X25519 keys are derived from it by SHAKE256
/// expansion, so the private half serializes as [`HYBRID_SEED_LEN`]
/// bytes. `Debug` redacts all secret material.
#[derive(Clone)]
pub struct HybridKeyPair {
    seed: [u8; HYBRID_SEED_LEN],
    ml_kem_decaps: ml_kem_768::DecapsKey,
    public: HybridPublicKey,
    x25519_secret: [u8; X25519_LEN],
}

impl std::fmt::Debug for HybridKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKeyPair")
            .field("seed", &"<redacted>")
            .field("public", &self.public)
            .finish()
    }
}

impl HybridKeyPair {
    /// Derive a keypair from a 32-byte seed: `SHAKE256(seed, 96)`
    /// splits into the 64-byte ML-KEM-768 seed and the 32-byte X25519
    /// scalar (`draft-irtf-cfrg-hybrid-kems-07` §5.1.1 / §5.5).
    ///
    /// # Errors
    ///
    /// Infallible for valid crate inputs; the `Result` mirrors
    /// [`crate::key_wrap::KeyPair::from_secret_bytes`]'s callers.
    pub fn from_seed(seed: &[u8; HYBRID_SEED_LEN]) -> Result<Self, KeyWrapError> {
        let mut seed_full = [0u8; 96];
        {
            use sha3::digest::{ExtendableOutput, Update as _, XofReader as _};
            let mut xof = Shake256::default();
            xof.update(seed);
            xof.finalize_xof().read(&mut seed_full);
        }
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        d.copy_from_slice(&seed_full[..32]);
        z.copy_from_slice(&seed_full[32..64]);
        let (encaps, decaps) = ml_kem_768::KG::keygen_from_seed(d, z);
        let mut x25519_secret = [0u8; X25519_LEN];
        x25519_secret.copy_from_slice(&seed_full[64..96]);
        let x25519_public = x25519_dalek::x25519(x25519_secret, X25519_BASEPOINT_BYTES);
        let ek_pq = encaps.into_bytes();
        let mut bytes = [0u8; HYBRID_ENCAPS_KEY_LEN];
        bytes[..MLKEM768_ENCAPS_KEY_LEN].copy_from_slice(&ek_pq);
        bytes[MLKEM768_ENCAPS_KEY_LEN..].copy_from_slice(&x25519_public);
        seed_full.fill(0);
        d.fill(0);
        z.fill(0);
        Ok(Self {
            seed: *seed,
            ml_kem_decaps: decaps,
            public: HybridPublicKey { bytes },
            x25519_secret,
        })
    }

    /// Generate a keypair, drawing the 32-byte seed from caller-owned
    /// RNG entropy (mirroring [`crate::key_wrap::KeyPair::generate`]).
    ///
    /// # Errors
    ///
    /// Returns [`KeyWrapError::Crypto`] if the RNG fails.
    pub fn generate<F: FnMut(&mut [u8]) -> Result<(), KeyWrapError>>(
        mut rng: F,
    ) -> Result<Self, KeyWrapError> {
        let mut seed = [0u8; HYBRID_SEED_LEN];
        rng(&mut seed)?;
        Self::from_seed(&seed)
    }

    /// The 32-byte decapsulation-key seed (serialize this to persist
    /// the identity).
    #[must_use]
    pub fn seed(&self) -> [u8; HYBRID_SEED_LEN] {
        self.seed
    }

    /// The hybrid encapsulation (public) key.
    #[must_use]
    pub fn public_key(&self) -> HybridPublicKey {
        self.public.clone()
    }

    /// The classical half of the public key (`ek_T`).
    #[must_use]
    pub fn x25519_public_key(&self) -> [u8; X25519_LEN] {
        self.public.x25519_public()
    }

    /// The classical X25519 scalar (`seed_T`) derived from the seed.
    /// Exposed so a hybrid identity can also unwrap a legacy v1
    /// X25519 envelope addressed to [`Self::x25519_public_key`].
    #[must_use]
    pub fn x25519_secret_bytes(&self) -> [u8; X25519_LEN] {
        self.x25519_secret
    }
}

/// One recipient's hybrid wrapped key: the `MLKEM768-X25519`
/// ciphertext plus the AEAD-sealed key bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HybridWrappedKey {
    /// Hybrid KEM ciphertext: `ct_PQ (1088) || ct_T (32)` (1120 bytes).
    pub kem_ciphertext: Vec<u8>,
    /// `XChaCha20-Poly1305` ciphertext of the wrapped key
    /// (`plaintext_len + 16` tag bytes).
    pub ciphertext: Vec<u8>,
}

/// Hybrid KEM encapsulation with caller-supplied randomness
/// (`ML-KEM m || X25519 ephemeral seed`, 64 bytes). Returns
/// `(shared_secret, ciphertext)` with the ciphertext
/// `ct_PQ || ct_T` (1120 bytes).
///
/// This is the deterministic [`HybridPublicKey`] encapsulation entry
/// point used by the conformance vectors; [`wrap_key_hybrid`] draws
/// fresh OS randomness.
///
/// # Errors
///
/// Returns [`KeyWrapError::Crypto`] if the recipient key cannot be
/// decoded.
pub fn hybrid_encaps(
    recipient: &HybridPublicKey,
    randomness: &[u8; HYBRID_ENCAPS_RANDOMNESS_LEN],
) -> Result<([u8; 32], Vec<u8>), KeyWrapError> {
    let ek = ml_kem_768::EncapsKey::try_from_bytes(recipient.ml_kem_encaps_key())
        .map_err(|e| KeyWrapError::Crypto(format!("ML-KEM-768 encapsulation key: {e}")))?;
    let mut m = [0u8; 32];
    let mut sk_e = [0u8; X25519_LEN];
    m.copy_from_slice(&randomness[..32]);
    sk_e.copy_from_slice(&randomness[32..]);

    let (ss_pq, ct_pq) = ek.encaps_from_seed(&m);
    let ss_pq = ss_pq.into_bytes();
    let ct_pq = ct_pq.into_bytes();

    let ct_t = x25519_dalek::x25519(sk_e, X25519_BASEPOINT_BYTES);
    let ek_t = recipient.x25519_public();
    let ss_t = x25519_dalek::x25519(sk_e, ek_t);

    let ss = combiner(&ss_pq, &ss_t, &ct_t, &ek_t);

    let mut ciphertext = Vec::with_capacity(HYBRID_KEM_CIPHERTEXT_LEN);
    ciphertext.extend_from_slice(&ct_pq);
    ciphertext.extend_from_slice(&ct_t);

    m.fill(0);
    sk_e.fill(0);
    Ok((ss, ciphertext))
}

/// Hybrid KEM decapsulation: `MLKEM768-X25519.Decaps(dk, ct)`.
///
/// # Errors
///
/// Returns [`KeyWrapError::Crypto`] when `kem_ciphertext` is not
/// exactly [`HYBRID_KEM_CIPHERTEXT_LEN`] bytes or the ML-KEM-768
/// ciphertext is malformed. An invalid ML-KEM ciphertext is not an
/// error for ML-KEM itself (implicit rejection yields a pseudorandom
/// secret); the combined secret then simply fails AEAD authentication.
pub fn hybrid_decaps(
    identity: &HybridKeyPair,
    kem_ciphertext: &[u8],
) -> Result<[u8; 32], KeyWrapError> {
    if kem_ciphertext.len() != HYBRID_KEM_CIPHERTEXT_LEN {
        return Err(KeyWrapError::Crypto(format!(
            "MLKEM768-X25519 ciphertext must be {HYBRID_KEM_CIPHERTEXT_LEN} bytes, got {}",
            kem_ciphertext.len()
        )));
    }
    let (ct_pq, ct_t_slice) = kem_ciphertext.split_at(MLKEM768_CIPHERTEXT_LEN);
    let mut ct_t = [0u8; X25519_LEN];
    ct_t.copy_from_slice(ct_t_slice);
    let ss_pq = decapsulate_pq(identity, ct_pq)?;
    let ek_t = identity.x25519_public_key();
    let ss_t = x25519_dalek::x25519(identity.x25519_secret, ct_t);
    Ok(combiner(&ss_pq, &ss_t, &ct_t, &ek_t))
}

/// ML-KEM-768 decapsulation only: `ML-KEM-768.Decaps(dk_PQ, ct_PQ)`
/// returning the 32-byte shared secret `ss_PQ`.
///
/// Used by [`hybrid_decaps`] and the external-key path
/// ([`crate::external_key`]), where the decapsulation runs inside the
/// key handle's backend and the core performs the hybrid combiner.
///
/// # Errors
///
/// Returns [`KeyWrapError::Crypto`] when `ciphertext` is not exactly
/// [`MLKEM768_CIPHERTEXT_LEN`] bytes or is malformed.
pub(crate) fn decapsulate_pq(
    identity: &HybridKeyPair,
    ciphertext: &[u8],
) -> Result<[u8; 32], KeyWrapError> {
    if ciphertext.len() != MLKEM768_CIPHERTEXT_LEN {
        return Err(KeyWrapError::Crypto(format!(
            "ML-KEM-768 ciphertext must be {MLKEM768_CIPHERTEXT_LEN} bytes, got {}",
            ciphertext.len()
        )));
    }
    let mut ct_pq = [0u8; MLKEM768_CIPHERTEXT_LEN];
    ct_pq.copy_from_slice(ciphertext);
    let ct = ml_kem_768::CipherText::try_from_bytes(ct_pq)
        .map_err(|e| KeyWrapError::Crypto(format!("ML-KEM-768 ciphertext: {e}")))?;
    let ss_pq = identity
        .ml_kem_decaps
        .try_decaps(&ct)
        .map_err(|e| KeyWrapError::Crypto(format!("ML-KEM-768 decapsulation: {e}")))?
        .into_bytes();
    Ok(ss_pq)
}

/// `C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, label)` = SHA3-256 of
/// `ss_PQ || ss_T || ct_T || ek_T || label` (`\.//^\`).
pub(crate) fn combiner(
    ss_pq: &[u8; 32],
    ss_t: &[u8; 32],
    ct_t: &[u8; 32],
    ek_t: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_pq);
    hasher.update(ss_t);
    hasher.update(ct_t);
    hasher.update(ek_t);
    hasher.update(HYBRID_COMBINER_LABEL);
    hasher.finalize().into()
}

/// Wrap `plaintext_key` to a hybrid recipient with an ephemeral
/// X25519 keypair and a fresh ML-KEM-768 encapsulation (OS randomness),
/// deriving the AEAD key and nonce from the combined shared secret.
///
/// # Errors
///
/// Returns [`KeyWrapError::Crypto`] if the CSPRNG, HKDF, or AEAD fails.
pub fn wrap_key_hybrid(
    recipient: &HybridPublicKey,
    plaintext_key: &[u8],
) -> Result<HybridWrappedKey, KeyWrapError> {
    let mut randomness = [0u8; HYBRID_ENCAPS_RANDOMNESS_LEN];
    getrandom::fill(&mut randomness).map_err(|e| KeyWrapError::Crypto(format!("csprng: {e}")))?;
    let wrapped = wrap_key_hybrid_with(recipient, plaintext_key, &randomness);
    randomness.fill(0);
    wrapped
}

/// Deterministic counterpart of [`wrap_key_hybrid`] taking the 64-byte
/// encapsulation randomness (`ML-KEM m || X25519 ephemeral seed`).
/// Used to derive fixed conformance vectors.
///
/// # Errors
///
/// Returns [`KeyWrapError::Crypto`] if encapsulation, HKDF, or AEAD
/// fails.
pub fn wrap_key_hybrid_with(
    recipient: &HybridPublicKey,
    plaintext_key: &[u8],
    randomness: &[u8; HYBRID_ENCAPS_RANDOMNESS_LEN],
) -> Result<HybridWrappedKey, KeyWrapError> {
    let (shared, kem_ciphertext) = hybrid_encaps(recipient, randomness)?;
    let (aead_key, aead_nonce) = derive_key_and_nonce_with_salt(KEYWRAP_V2_SALT, &shared);
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&aead_nonce);
    let aad = hybrid_aad(&recipient.to_bytes(), &kem_ciphertext);
    let ciphertext = crypto::seal(
        AEAD_XCHACHA20_POLY1305,
        &aead_key,
        &nonce,
        plaintext_key,
        &aad,
    )
    .map_err(|e| KeyWrapError::Crypto(format!("AEAD seal: {e}")))?;
    Ok(HybridWrappedKey {
        kem_ciphertext,
        ciphertext,
    })
}

/// Unwrap a [`HybridWrappedKey`] using a hybrid identity.
///
/// # Errors
///
/// Returns [`KeyWrapError::Crypto`] if the KEM ciphertext is malformed
/// or the AEAD open fails (wrong recipient, tampered ciphertext or
/// transcript).
pub fn unwrap_key_hybrid(
    identity: &HybridKeyPair,
    envelope: &HybridWrappedKey,
) -> Result<Vec<u8>, KeyWrapError> {
    let shared = hybrid_decaps(identity, &envelope.kem_ciphertext)?;
    open_with_shared_secret(&identity.public_key().to_bytes(), &shared, envelope)
}

/// Open a v2 hybrid envelope from an already-computed combined shared
/// secret (`C2PRICombiner` output) and the recipient's hybrid
/// encapsulation key.
///
/// Shared by [`unwrap_key_hybrid`] and the external-key path
/// ([`crate::external_key::unwrap_key_hybrid_with_external_handle`]),
/// where ML-KEM-768 decapsulation and the X25519 half run inside the
/// key handle's backend.
pub(crate) fn open_with_shared_secret(
    recipient_ek: &[u8; HYBRID_ENCAPS_KEY_LEN],
    shared: &[u8; 32],
    envelope: &HybridWrappedKey,
) -> Result<Vec<u8>, KeyWrapError> {
    let (aead_key, aead_nonce) = derive_key_and_nonce_with_salt(KEYWRAP_V2_SALT, shared);
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&aead_nonce);
    let aad = hybrid_aad(recipient_ek, &envelope.kem_ciphertext);
    crypto::open(
        AEAD_XCHACHA20_POLY1305,
        &aead_key,
        &nonce,
        &envelope.ciphertext,
        &aad,
    )
    .map_err(|e| KeyWrapError::Crypto(format!("AEAD open: {e}")))
}

/// AEAD associated data for a v2 hybrid envelope: the domain string,
/// the recipient's full hybrid public key, and the KEM ciphertext.
fn hybrid_aad(recipient_ek: &[u8; HYBRID_ENCAPS_KEY_LEN], kem_ciphertext: &[u8]) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(KEYWRAP_V2_AAD_DOMAIN.len() + recipient_ek.len() + kem_ciphertext.len());
    aad.extend_from_slice(KEYWRAP_V2_AAD_DOMAIN);
    aad.extend_from_slice(recipient_ek);
    aad.extend_from_slice(kem_ciphertext);
    aad
}

fn ml_kem_768_ek(hybrid_key: &[u8; HYBRID_ENCAPS_KEY_LEN]) -> [u8; MLKEM768_ENCAPS_KEY_LEN] {
    let mut out = [0u8; MLKEM768_ENCAPS_KEY_LEN];
    out.copy_from_slice(&hybrid_key[..MLKEM768_ENCAPS_KEY_LEN]);
    out
}

fn hex_prefix(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev_urandom_rng(out: &mut [u8]) -> Result<(), KeyWrapError> {
        getrandom::fill(out).map_err(|e| KeyWrapError::Crypto(format!("csprng: {e}")))
    }

    fn recipient(seed: u8) -> HybridKeyPair {
        HybridKeyPair::from_seed(&[seed; HYBRID_SEED_LEN]).expect("hybrid keypair")
    }

    /// Seeded xorshift for deterministic property-style loops.
    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn wrap_unwrap_round_trip() {
        let keypair = recipient(0x11);
        let master_key = b"32-byte master key for AEAD12345";
        let envelope = wrap_key_hybrid(&keypair.public_key(), master_key).expect("wrap");
        assert_eq!(envelope.kem_ciphertext.len(), HYBRID_KEM_CIPHERTEXT_LEN);
        assert_eq!(envelope.ciphertext.len(), master_key.len() + 16);
        let recovered = unwrap_key_hybrid(&keypair, &envelope).expect("unwrap");
        assert_eq!(recovered.as_slice(), master_key);
    }

    #[test]
    fn keypair_seed_round_trips() {
        let original = HybridKeyPair::generate(dev_urandom_rng).expect("gen");
        let restored = HybridKeyPair::from_seed(&original.seed()).expect("restore");
        assert_eq!(restored.public_key(), original.public_key());
        assert_eq!(
            restored.x25519_secret_bytes(),
            original.x25519_secret_bytes()
        );
        assert_eq!(restored.x25519_public_key(), original.x25519_public_key());
    }

    #[test]
    fn public_key_round_trips_and_rejects_bad_input() {
        let keypair = recipient(0x22);
        let bytes = keypair.public_key().to_bytes();
        assert_eq!(bytes.len(), HYBRID_ENCAPS_KEY_LEN);
        let parsed = HybridPublicKey::from_bytes(&bytes).expect("parse");
        assert_eq!(parsed, keypair.public_key());
        assert_eq!(parsed.x25519_public(), keypair.x25519_public_key());
        assert!(HybridPublicKey::from_bytes(&bytes[..HYBRID_ENCAPS_KEY_LEN - 1]).is_err());
        assert!(HybridPublicKey::from_bytes(&[0u8; HYBRID_ENCAPS_KEY_LEN + 1]).is_err());
    }

    #[test]
    fn wrong_recipient_cannot_unwrap() {
        let alice = recipient(0x11);
        let bob = recipient(0x44);
        let master_key = b"32-byte master key for AEAD12345";
        let envelope = wrap_key_hybrid(&alice.public_key(), master_key).expect("wrap");
        match unwrap_key_hybrid(&bob, &envelope) {
            Err(KeyWrapError::Crypto(_)) => {}
            Ok(plaintext) => panic!("bob must not unwrap alice's envelope: {plaintext:?}"),
        }
    }

    #[test]
    fn deterministic_encapsulation_matches_draft_vector() {
        // draft-irtf-cfrg-concrete-hybrid-kems-04 Appendix B.2, vector 0.
        let seed = [0u8; 32];
        let randomness = [0x64u8; 64];
        let keypair = HybridKeyPair::from_seed(&seed).expect("derive");
        let expected_ek = hex_to_bytes(
            "3d209f716752f6408e7f89bceef97ac388530045377927644ef046c0a7cae978c8841a0133aac4f1e1a7027277f671219cf58b85d29c8fec08edd432e787a3cf9936fe0026a113cb9efb1d7214049527bfe2141ea170b0294a59403ab0ce16760a8baa95b823cbb8aacdcc17ef32775223c791e3740163941f9bb3f63346bef1c050c31f932c62719429aff14c2bd438ab135bed692d56c77c04cbbffd6335b578318b513771e84b14ea821262141ca006ccb8bf2500aa1008970f216fe7f1ae34125aa290492c069a189222adc322f97649c762c7d3128ad3bb2667971d0744014bc3b67445cbcd0b3e7ea69fb1cb9f9c331f97487920187292926d04a25a2650abbd44982bb0c3c6301fe6a61330d24d8a3c7021dc3e3392c79a139b37613bba67a2984298507b84a4d61eef18acfb979af2d39caa4c0db4513815359d76fc378c63a7f4f3053b17168d0221cf0c2eec5514ba235f81d04d67c3b5c518094917671c26a7c046457533cc32844581277a03eb065c4529a779a9a5878f2aac3f81db9ed3d8c9345697058cbb99d379bca16d8fdb61d129960390524791b9d3e501b900bd1e5002e095be06c23f1fb212f5801f24b6b28c0c5493d246d02aa29fa3acfbe15ac4e212eb0b6f69ebbea259a2703aa4c308224bdb741c65c7a5d4bff788279507bbfe513d7aa5694e7b3cdf62ab36432742d4a0ca9b3570ba742fa803b46989c8526ea586cc4fc32866143b79601725fa545fd280b404530318bbc3371194710b6d74beaa629eb18a36a953b75915ae96999ba5c88cdc56a46861c50032c9b630bcc1445a30878979bc55a2c0955bf399b231203b90c651b6afe0e242b5a543250b142f7291ed753d816098f7913302a8ce91641716623d4fc2ac6772aa5f3674042b7c4a18a2186289a4ac4e200774596ca03e6798c7506b984999db6ac142586bae0799f1e776f9f5247dc574d8556ddf9bbbc4ca3643263457f74248010d62d4311268360aecb4902b450bf2050ecb8ba7a92820d233f5a14ed31225a1d17ca6f19e825894cfb1807d922cbd60761134be419144bcf72006366a4460137ad9136c113f05eb54c409520edc72e4150cc3a24b0f819eec11bbd19ca9645b0810a60b4a8a9e9c3955396a1653955b047bcf4f98433c27236c570d75f809e44aaf2dc33665826351872c293350ab324518c8c0c80b521c80c81a56bdc968a5650315a830c8bb17532c62ccc23b1d46412c256b224fd4674491803501d0143125c7577239689965b6989ca561793c0f85c62a9e13487da17662a7188c70b1040a67ed4c3f85e74e3691822fb96314d6134fe6a626b3cbe1461d62a7b573b2cc75579ffa22967e36ceb2a1aa0b71875a22751d706b72ca9ecd0c8100ad0aa58009a5c83fffe91759e6baa0a9345af99fe3b69509dbc84032868844ab3f65bb1df8beadf36442e48e339c967023a525411544c789a2f04dacd06ffef78302210450b931f6b4c32aab34a3f5260b810f4c9a946fc22d3baabaa80ba8d9955d6dc35e8609b4256b482cdc9d8977c1a47a354e7c527fdb1672e166917b95cd6351820261daab361f8a2dcbb240c55abd6a8105e5291b427b566d731e6b7047189cff20d8b120e0b3e72472d1b0086812200fd3698e23f06e4f4e08bbb54cc2f63601b7f85accfeea2d17964c66b5194b0f08e18519faaee194e3c102823062",
        );
        assert_eq!(
            keypair.public_key().to_bytes().as_slice(),
            expected_ek.as_slice()
        );
        assert_eq!(keypair.public_key().to_bytes().len(), 1216);
        let expected_ct = hex_to_bytes(
            "d81018a94f8078e02105beaa814e003390befa4589bb614f77397af42d8e8150796f2c88a4efca81b8cf93c0ae3716c54ec1b045e3875f38c2dd12d7f717bd7fb701a9fecda5ed8b764c9a35d4a5c1d8930f6071f653eebb2d1afa77debb8302d16f17e0f5f3920a71a4d49beafa0e1c7e443f8abca64a65a9e81a97e7357bf902573363c0e1a12e5228036828e3f759121fada92441fe334e85d79347e470d2fed945541d832c54baaa3cb7526c3853954db4f73547cc7c27fd38398bfa7704952cb841e38b270e4db7435f0ee22f57d7ad3270bd0c88e71b4b864cf2277c65daa10a6dad4c7abecd95cc4ebec39c08404b522e4ecc1545713f76bebd3b5a0f2feb3461936065dbd13f6a1f61e1b142a2af2e5a482ba2c50cf0317049c0b3bfd6d5e9240eba9111d2030fdea17e33b6524020d30b0c4f8069285f3a6ca267d287d01e827d8422bf5426e11688bfc73756af1841b1c87e126cb50c914b5b2b8673488ad3b074cad77a3840eb12dd688f313ee1e9ff8c479a678f276356fc9d65e1d5b4c1e9855b4175db144f7767c12061769190fe6b5e51563b91f94d131a2b796bd2980ed0dab4ae7a7110e920007a757158a5eb8662cbf89ddffe9d8196821313cdc00108853fc4746b111d5b56da638d8ed2973918960f5dfe93ead3ae521e957cec3c8d843e8fce234c70ad055177f235439d6098bdd771b1cfcfadaab4f50a7378185c62409f383c8ff658c2a2af66498cfd81e962766ac6b774e88424fb4f331837d0a28502708477caf8780a156d723f68fca791e1cd2397bfc2b24c77c765d9b2af36f732d52107517efd8157b283b440a613f756c364ca108971a8878199a93f260baec3e850033cc032c2e53f823576affb4d3b116e2d16049152c35aaa263ab376f0ad5ede6a749607a283e3016e62191c0e8fde33e718cd989591c9a205d608d99fcb8a7471603d716cb01b56328d7d880aec2851f4e6d8b5016c25647e9026ebb441543e8012dbfcf078d4012b8c39184dd64f3821b4774ae4e36365f8baf2bd1f6667c017a1e65ff8a1554458fb3f367c02721752bfa56fc7fd566ae95ffb208f919ef12f4cf8a2fdd141a8df559bddb7b8d1f04ee6d4cf7805d142989caf216dfae985faaab9974f6d9f8aa1129084db8db912b1655f595ffbaa66491ab4655fd734cfd4bb0c0289d4bcc8fc5e9943b351cb147c8db059a24004d1c3e3bb4c14a881e5101acb736c65c5d579acb67ee85a560277b43338fe79d34b772c5da001da3b5a3383dd81319a0b4542e6d7e46eed5314cc70eb231de27b6e760db598ba19995cf69be0e4458e35f3f274aca2455d43fe3344e183c6dc47c857dbe9907b41e41006d91b25adcafc098fe66f7554be8dad493c4f4b1dbf7a51464139db474afab5572f92a2232b59be56a72c0505149dae5cde1e602877037de7802b5f6fa47a4c9a3e52d6ca15339920254e9ffb53c7b834cc0288ed9905a1841e9390ea94a8898bd4c6b6d6027e4d43c7867242515bbeefe12340fc6b3d57762f8badb69433f9c6d060f85f5e5c6b6803a816d141c075f63541ad10",
        );
        let shared = hybrid_decaps(&keypair, &expected_ct).expect("decaps");
        assert_eq!(
            shared.as_slice(),
            hex_to_bytes("e5ba94031ea6efd69c09c254f6d9783136ba6037e2d4c43bcccf19d6f3f4343a")
                .as_slice()
        );
        let parsed_ek = HybridPublicKey::from_bytes(&expected_ek).expect("ek");
        let (ss, ct) = hybrid_encaps(&parsed_ek, &randomness).expect("encaps");
        assert_eq!(ct, expected_ct);
        assert_eq!(ss, shared);
    }

    #[test]
    fn tampered_kem_ciphertext_rejected() {
        let keypair = recipient(0x33);
        let master_key = b"32-byte master key for AEAD12345";
        let envelope = wrap_key_hybrid(&keypair.public_key(), master_key).expect("wrap");
        // Flip a bit in the ML-KEM ciphertext half.
        let mut tampered = envelope.clone();
        tampered.kem_ciphertext[0] ^= 0x01;
        assert!(unwrap_key_hybrid(&keypair, &tampered).is_err());
        // Flip a bit in the X25519 ephemeral half (ct_T).
        let mut tampered = envelope.clone();
        let last = tampered.kem_ciphertext.len() - 1;
        tampered.kem_ciphertext[last] ^= 0x01;
        assert!(unwrap_key_hybrid(&keypair, &tampered).is_err());
    }

    #[test]
    fn tampered_aead_ciphertext_rejected() {
        let keypair = recipient(0x33);
        let master_key = b"32-byte master key for AEAD12345";
        let mut envelope = wrap_key_hybrid(&keypair.public_key(), master_key).expect("wrap");
        envelope.ciphertext[0] ^= 0x01;
        assert!(unwrap_key_hybrid(&keypair, &envelope).is_err());
    }

    #[test]
    fn every_byte_flip_in_the_envelope_fails_closed() {
        // Property: for a fixed recipient and plaintext, mutating any
        // single byte of the hybrid envelope (KEM transcript or AEAD
        // ciphertext) must make unwrap fail.
        let keypair = recipient(0x55);
        let master_key = [0xABu8; 32];
        let envelope = wrap_key_hybrid(&keypair.public_key(), &master_key).expect("wrap");
        for i in 0..envelope.kem_ciphertext.len() {
            let mut tampered = envelope.clone();
            tampered.kem_ciphertext[i] ^= 0x80;
            assert!(
                unwrap_key_hybrid(&keypair, &tampered).is_err(),
                "kem_ciphertext byte {i} must be authenticated"
            );
        }
        for i in 0..envelope.ciphertext.len() {
            let mut tampered = envelope.clone();
            tampered.ciphertext[i] ^= 0x80;
            assert!(
                unwrap_key_hybrid(&keypair, &tampered).is_err(),
                "ciphertext byte {i} must be authenticated"
            );
        }
    }

    #[test]
    fn wrong_kem_ciphertext_length_rejected() {
        let keypair = recipient(0x55);
        let envelope = HybridWrappedKey {
            kem_ciphertext: vec![0u8; HYBRID_KEM_CIPHERTEXT_LEN - 1],
            ciphertext: vec![0u8; 48],
        };
        assert!(unwrap_key_hybrid(&keypair, &envelope).is_err());
    }

    #[test]
    fn seeded_property_round_trips_and_freshness() {
        // Property-style loop over deterministic seeds: every recipient
        // seed round-trips; two wraps of the same key differ in both
        // halves (fresh ML-KEM m and fresh X25519 ephemeral scalar);
        // all recipients recover the same plaintext.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..8 {
            let mut seed = [0u8; 32];
            for chunk in seed.chunks_mut(8) {
                chunk.copy_from_slice(&xorshift(&mut state).to_le_bytes());
            }
            let keypair = HybridKeyPair::from_seed(&seed).expect("keypair");
            let plaintext_len = usize::try_from(xorshift(&mut state) % 64).expect("len") + 1;
            let mut plaintext = vec![0u8; plaintext_len];
            for byte in &mut plaintext {
                *byte = (xorshift(&mut state) & 0xFF) as u8;
            }
            let envelope_a = wrap_key_hybrid(&keypair.public_key(), &plaintext).expect("wrap a");
            let envelope_b = wrap_key_hybrid(&keypair.public_key(), &plaintext).expect("wrap b");
            assert_ne!(envelope_a.kem_ciphertext, envelope_b.kem_ciphertext);
            assert_ne!(envelope_a.ciphertext, envelope_b.ciphertext);
            assert_eq!(
                unwrap_key_hybrid(&keypair, &envelope_a).expect("unwrap a"),
                plaintext
            );
            assert_eq!(
                unwrap_key_hybrid(&keypair, &envelope_b).expect("unwrap b"),
                plaintext
            );
        }
    }

    #[test]
    fn deterministic_wrap_is_stable() {
        let keypair = recipient(0x77);
        let plaintext = b"fixed plaintext for vector";
        let randomness = [0x5Au8; HYBRID_ENCAPS_RANDOMNESS_LEN];
        let a = wrap_key_hybrid_with(&keypair.public_key(), plaintext, &randomness).expect("a");
        let b = wrap_key_hybrid_with(&keypair.public_key(), plaintext, &randomness).expect("b");
        assert_eq!(a, b);
        assert_eq!(unwrap_key_hybrid(&keypair, &a).expect("unwrap"), plaintext);
        // A different recipient's public key must not unwrap it.
        let other = recipient(0x78);
        assert!(unwrap_key_hybrid(&other, &a).is_err());
    }

    #[test]
    fn x25519_half_is_domain_separated_from_v1_keys() {
        // Hybrid keys derive their X25519 scalar by SHAKE256 expansion,
        // never from the raw seed (the framework forbids hybrid/non-hybrid
        // key reuse).
        let seed = [0u8; 32];
        let keypair = HybridKeyPair::from_seed(&seed).expect("keypair");
        assert_ne!(keypair.x25519_secret_bytes(), seed);
    }

    #[test]
    fn debug_redacts_secrets() {
        let keypair = recipient(0x99);
        let printed = format!("{keypair:?}");
        assert!(printed.contains("<redacted>"));
        assert!(!printed.contains(&hex_prefix(&keypair.seed())));
    }

    fn hex_to_bytes(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        let nibble = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            _ => panic!("bad hex digit"),
        };
        bytes
            .chunks_exact(2)
            .map(|p| (nibble(p[0]) << 4) | nibble(p[1]))
            .collect()
    }
}
