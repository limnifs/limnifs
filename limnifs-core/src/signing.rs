//! Manifest signing — Ed25519 and post-quantum ML-DSA signatures
//! over the `ManifestRoot`.
//!
//! ## Design
//!
//! v1 ships **keypair mode**: the signer holds a private key, signs
//! the manifest root, and the verifier checks with the corresponding
//! public key. No network, no third party.
//!
//! ## Schemes
//!
//! - **Ed25519** (scheme id 1) — the default, via `ed25519-dalek`.
//! - **ML-DSA-65** (scheme id 2) and **ML-DSA-87** (scheme id 3) —
//!   FIPS 204 post-quantum signatures, opt-in behind the
//!   `signing-mldsa` feature (`fips204`, pure Rust, MIT OR
//!   Apache-2.0). ML-DSA signatures use the FIPS 204 deterministic
//!   variant (`rnd = 0^32`) with an empty context string, so signing
//!   is reproducible and matches Ed25519's raw-over-root message.
//!
//! ### `.limsig` layout
//!
//! The legacy v1 layout is fixed and its bytes are unchanged for
//! Ed25519 keypair signatures:
//! `LMSG | ver=1 | mode | root [32] | pk [32] | sig [64]` (134 bytes).
//!
//! Scheme-tagged v2 sidecars carry a scheme id and scheme-sized
//! fields: `LMSG | ver=2 | scheme u8 | mode u8 | root [32] |
//! pk [pk_len] | sig [sig_len]`. [`decode_limsig`] accepts both
//! versions and auto-detects the scheme.
//!
//! Keyless Fulcio + Rekor bundle verification lives in the sibling
//! [`crate::sigstore`] module: short-lived CA-signed identity
//! certificates plus RFC 6962 transparency-log Merkle inclusion proofs,
//! verified completely offline against a pinned `TrustRoot`.
//!
//! ## What is signed
//!
//! The 32-byte `ManifestRoot` (BLAKE3-derived). Drops are
//! transitively covered via the Merkle tree whose root IS the
//! `ManifestRoot`. Tampering any byte of the manifest invalidates
//! the signature.
//!
//! ## Library dependencies
//!
//! `ed25519-dalek` (MIT OR Apache-2.0); optional `fips204`
//! (MIT OR Apache-2.0, MSRV 1.85, no C dependencies).
//!
//! Sigstore keyless signing is deferred — tracked in
//! limnifs/limnifs#268.

#![cfg(feature = "signing")]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Errors from signing and verification.
#[derive(Debug)]
pub enum SignError {
    /// Cryptographic operation failed (signature generation, parsing,
    /// verification).
    Crypto(String),
}

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Crypto(s) => write!(f, "sign: {s}"),
        }
    }
}

impl std::error::Error for SignError {}

/// An Ed25519 keypair for signing.
#[derive(Clone, Debug)]
pub struct SigningKeyPair {
    secret: SigningKey,
}

impl SigningKeyPair {
    /// Generate a new keypair using the supplied RNG (caller-owned
    /// entropy, mirroring the Shamir pattern).
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] if the RNG fails.
    pub fn generate<F: FnMut(&mut [u8]) -> Result<(), SignError>>(
        mut rng: F,
    ) -> Result<Self, SignError> {
        let mut secret = [0u8; 32];
        rng(&mut secret)?;
        Ok(Self {
            secret: SigningKey::from_bytes(&secret),
        })
    }

    /// Construct from raw secret bytes (caller-managed serialization).
    #[must_use]
    pub fn from_bytes(secret: [u8; 32]) -> Self {
        Self {
            secret: SigningKey::from_bytes(&secret),
        }
    }

    /// The 32-byte secret.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    /// The 32-byte public key.
    #[must_use]
    pub fn public(&self) -> VerifyingKey {
        self.secret.verifying_key()
    }
}

impl Signer<Signature> for SigningKeyPair {
    fn try_sign(&self, msg: &[u8]) -> Result<Signature, ed25519_dalek::SignatureError> {
        self.secret.try_sign(msg)
    }
}

/// Fixed PKCS#8 v2 DER prefix for an Ed25519 private key
/// (RFC 8410): `PrivateKeyInfo` with algorithm `id-Ed25519` and a
/// 32-byte seed. Every Ed25519 PKCS#8 encoding (OpenSSL, cosign,
/// `openssl genpkey`) has exactly this 16-byte prefix before the seed.
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// Fixed SPKI DER prefix for an Ed25519 public key (RFC 8410):
/// 12 bytes then the 32-byte key.
const SPKI_ED25519_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const PEM_PRIVATE_HEADER: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_PRIVATE_FOOTER: &str = "-----END PRIVATE KEY-----";
const PEM_PUBLIC_HEADER: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_PUBLIC_FOOTER: &str = "-----END PUBLIC KEY-----";

fn pem_wrap(label: &str, der: &[u8]) -> String {
    // 16 bytes per base64 line is conventional enough at these sizes
    // (48-byte DER -> 64 chars of base64 -> 4 lines).
    let b64 = {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(der.len().div_ceil(3) * 4);
        for c in der.chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(TABLE[(n >> 18) as usize & 63] as char);
            out.push(TABLE[(n >> 12) as usize & 63] as char);
            out.push(if c.len() > 1 {
                TABLE[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if c.len() > 2 {
                TABLE[n as usize & 63] as char
            } else {
                '='
            });
        }
        out
    };
    let mut out = format!("-----BEGIN {label}-----\n");
    for c in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(c).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_unwrap(
    expected_header: &str,
    expected_footer: &str,
    pem: &str,
) -> Result<Vec<u8>, SignError> {
    let err = |what: &str| SignError::Crypto(format!("pem: {what}"));
    let trimmed = pem.trim();
    if !trimmed.starts_with(expected_header) {
        return Err(err("unexpected PEM label"));
    }
    let body = trimmed
        .strip_prefix(expected_header)
        .and_then(|r| r.strip_suffix(expected_footer))
        .ok_or_else(|| err("missing PEM footer"))?;
    let b64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    let mut out = Vec::with_capacity(b64.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in b64.chars() {
        let v = match c {
            'A'..='Z' => u32::from(c) - 65,
            'a'..='z' => u32::from(c) - 71,
            '0'..='9' => u32::from(c) + 4,
            '+' => 62,
            '/' => 63,
            '=' => break,
            _ => return Err(err("invalid base64 character")),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(out)
}

/// Encode a 32-byte Ed25519 seed as a PKCS#8 v2 PEM
/// (`-----BEGIN PRIVATE KEY-----`).
#[must_use]
pub fn encode_private_pkcs8_pem(seed: &[u8; 32]) -> String {
    let mut der = Vec::with_capacity(PKCS8_ED25519_PREFIX.len() + 32);
    der.extend_from_slice(&PKCS8_ED25519_PREFIX);
    der.extend_from_slice(seed);
    pem_wrap("PRIVATE KEY", &der)
}

/// Decode a 32-byte Ed25519 seed from a PKCS#8 v2 PEM.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the PEM is malformed or the DER
/// is not an Ed25519 `PrivateKeyInfo` with a 32-byte seed.
pub fn decode_private_pkcs8_pem(pem: &str) -> Result<[u8; 32], SignError> {
    let der = pem_unwrap(PEM_PRIVATE_HEADER, PEM_PRIVATE_FOOTER, pem)?;
    if der.len() != PKCS8_ED25519_PREFIX.len() + 32
        || der[..PKCS8_ED25519_PREFIX.len()] != PKCS8_ED25519_PREFIX
    {
        return Err(SignError::Crypto(
            "not an Ed25519 PKCS#8 private key (unexpected DER layout)".into(),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&der[PKCS8_ED25519_PREFIX.len()..]);
    Ok(seed)
}

/// Encode a 32-byte Ed25519 public key as an SPKI PEM
/// (`-----BEGIN PUBLIC KEY-----`).
#[must_use]
pub fn encode_public_spki_pem(public: &[u8; 32]) -> String {
    let mut der = Vec::with_capacity(SPKI_ED25519_PREFIX.len() + 32);
    der.extend_from_slice(&SPKI_ED25519_PREFIX);
    der.extend_from_slice(public);
    pem_wrap("PUBLIC KEY", &der)
}

/// Decode a 32-byte Ed25519 public key from an SPKI PEM.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the PEM is malformed or the DER
/// is not an Ed25519 `SubjectPublicKeyInfo`.
pub fn decode_public_spki_pem(pem: &str) -> Result<[u8; 32], SignError> {
    let der = pem_unwrap(PEM_PUBLIC_HEADER, PEM_PUBLIC_FOOTER, pem)?;
    if der.len() != SPKI_ED25519_PREFIX.len() + 32
        || der[..SPKI_ED25519_PREFIX.len()] != SPKI_ED25519_PREFIX
    {
        return Err(SignError::Crypto(
            "not an Ed25519 SPKI public key (unexpected DER layout)".into(),
        ));
    }
    let mut public = [0u8; 32];
    public.copy_from_slice(&der[SPKI_ED25519_PREFIX.len()..]);
    Ok(public)
}

fn pem_label(pem: &str) -> Result<&str, SignError> {
    let trimmed = pem.trim();
    let rest = trimmed
        .strip_prefix("-----BEGIN ")
        .ok_or_else(|| SignError::Crypto("pem: missing BEGIN label".into()))?;
    let end = rest
        .find("-----")
        .ok_or_else(|| SignError::Crypto("pem: malformed BEGIN label".into()))?;
    Ok(&rest[..end])
}

/// Decoded public-key material: scheme tag plus raw scheme-specific
/// key bytes (Ed25519: 32, ML-DSA-65: 1952, ML-DSA-87: 2592).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKeyMaterial {
    /// Signature scheme the key belongs to.
    pub scheme: SignScheme,
    /// Raw public-key bytes.
    pub bytes: Vec<u8>,
}

/// Decoded private-key material.
#[derive(Clone, Eq, PartialEq)]
pub enum PrivateKeyMaterial {
    /// Ed25519 32-byte seed from a PKCS#8 PEM.
    Ed25519([u8; 32]),
    /// ML-DSA raw FIPS 204 `skEncode` bytes.
    MlDsa {
        /// ML-DSA parameter set (`MlDsa65` or `MlDsa87`).
        scheme: SignScheme,
        /// Raw private-key bytes.
        bytes: Vec<u8>,
    },
}

impl std::fmt::Debug for PrivateKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ed25519(_) => write!(f, "PrivateKeyMaterial::Ed25519(<redacted>)"),
            Self::MlDsa { scheme, .. } => {
                write!(
                    f,
                    "PrivateKeyMaterial::MlDsa({}, <redacted>)",
                    scheme.name()
                )
            }
        }
    }
}

/// Encode a public key as a PEM envelope tagged with its scheme.
///
/// Ed25519 keys keep the existing SPKI PEM layout
/// (`-----BEGIN PUBLIC KEY-----`); ML-DSA keys use
/// `-----BEGIN ML-DSA-65 PUBLIC KEY-----` / `ML-DSA-87` over the raw
/// FIPS 204 public-key encoding (requires the `signing-mldsa` feature).
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the key length does not match
/// `scheme`, or if an ML-DSA key is encoded without `signing-mldsa`.
pub fn encode_public_key_pem(scheme: SignScheme, key: &[u8]) -> Result<String, SignError> {
    match scheme {
        SignScheme::Ed25519 => {
            let key: [u8; 32] = key.try_into().map_err(|_| {
                SignError::Crypto(format!(
                    "pem: Ed25519 public key must be 32 bytes, got {}",
                    key.len()
                ))
            })?;
            Ok(encode_public_spki_pem(&key))
        }
        SignScheme::MlDsa65 | SignScheme::MlDsa87 => encode_mldsa_pem(scheme, key, false),
    }
}

/// Encode a private key as a PEM envelope tagged with its scheme.
///
/// Ed25519 keys keep the existing PKCS#8 PEM layout
/// (`-----BEGIN PRIVATE KEY-----`, 32-byte seed); ML-DSA keys use
/// `-----BEGIN ML-DSA-65 PRIVATE KEY-----` / `ML-DSA-87` over the raw
/// FIPS 204 private-key encoding (requires the `signing-mldsa` feature).
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the key length does not match
/// `scheme`, or if an ML-DSA key is encoded without `signing-mldsa`.
pub fn encode_private_key_pem(scheme: SignScheme, key: &[u8]) -> Result<String, SignError> {
    match scheme {
        SignScheme::Ed25519 => {
            let seed: [u8; 32] = key.try_into().map_err(|_| {
                SignError::Crypto(format!(
                    "pem: Ed25519 private key seed must be 32 bytes, got {}",
                    key.len()
                ))
            })?;
            Ok(encode_private_pkcs8_pem(&seed))
        }
        SignScheme::MlDsa65 | SignScheme::MlDsa87 => encode_mldsa_pem(scheme, key, true),
    }
}

fn encode_mldsa_pem(scheme: SignScheme, key: &[u8], private: bool) -> Result<String, SignError> {
    #[cfg(not(feature = "signing-mldsa"))]
    {
        let _ = (scheme, key, private);
        Err(mldsa_feature_required(scheme))
    }
    #[cfg(feature = "signing-mldsa")]
    {
        let (expected, kind, kind_upper) = if private {
            (scheme.secret_key_len(), "private", "PRIVATE KEY")
        } else {
            (scheme.public_key_len(), "public", "PUBLIC KEY")
        };
        if key.len() != expected {
            return Err(SignError::Crypto(format!(
                "pem: {} {kind} key must be {expected} bytes, got {}",
                scheme.name(),
                key.len()
            )));
        }
        Ok(pem_wrap(&format!("{} {kind_upper}", scheme.name()), key))
    }
}

fn decode_mldsa_key_bytes(
    pem: &str,
    scheme: SignScheme,
    private: bool,
) -> Result<Vec<u8>, SignError> {
    #[cfg(not(feature = "signing-mldsa"))]
    {
        let _ = (pem, scheme, private);
        Err(mldsa_feature_required(scheme))
    }
    #[cfg(feature = "signing-mldsa")]
    {
        let kind_upper = if private { "PRIVATE KEY" } else { "PUBLIC KEY" };
        let label = format!("{} {kind_upper}", scheme.name());
        let header = format!("-----BEGIN {label}-----");
        let footer = format!("-----END {label}-----");
        let bytes = pem_unwrap(&header, &footer, pem)?;
        let expected = if private {
            scheme.secret_key_len()
        } else {
            scheme.public_key_len()
        };
        if bytes.len() != expected {
            let kind = if private { "private" } else { "public" };
            return Err(SignError::Crypto(format!(
                "pem: {} {kind} key must be {expected} bytes, got {}",
                scheme.name(),
                bytes.len()
            )));
        }
        Ok(bytes)
    }
}

/// Decode a public-key PEM, detecting the scheme from the label.
///
/// Accepts the existing Ed25519 SPKI layout (`PUBLIC KEY`) and the
/// scheme-tagged ML-DSA layouts (`ML-DSA-65 PUBLIC KEY`,
/// `ML-DSA-87 PUBLIC KEY`).
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the label is not recognized, the
/// PEM is malformed, the key length is wrong, or an ML-DSA key is
/// decoded without `signing-mldsa`.
pub fn decode_public_key_pem(pem: &str) -> Result<PublicKeyMaterial, SignError> {
    match pem_label(pem)? {
        "PUBLIC KEY" => {
            let bytes = decode_public_spki_pem(pem)?;
            Ok(PublicKeyMaterial {
                scheme: SignScheme::Ed25519,
                bytes: bytes.to_vec(),
            })
        }
        "ML-DSA-65 PUBLIC KEY" => Ok(PublicKeyMaterial {
            scheme: SignScheme::MlDsa65,
            bytes: decode_mldsa_key_bytes(pem, SignScheme::MlDsa65, false)?,
        }),
        "ML-DSA-87 PUBLIC KEY" => Ok(PublicKeyMaterial {
            scheme: SignScheme::MlDsa87,
            bytes: decode_mldsa_key_bytes(pem, SignScheme::MlDsa87, false)?,
        }),
        other => Err(SignError::Crypto(format!(
            "pem: unsupported public key label `{other}`"
        ))),
    }
}

/// Decode a private-key PEM, detecting the scheme from the label.
///
/// Accepts the existing Ed25519 PKCS#8 layout (`PRIVATE KEY`) and the
/// scheme-tagged ML-DSA layouts (`ML-DSA-65 PRIVATE KEY`,
/// `ML-DSA-87 PRIVATE KEY`).
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the label is not recognized, the
/// PEM is malformed, the key length is wrong, or an ML-DSA key is
/// decoded without `signing-mldsa`.
pub fn decode_private_key_pem(pem: &str) -> Result<PrivateKeyMaterial, SignError> {
    match pem_label(pem)? {
        "PRIVATE KEY" => Ok(PrivateKeyMaterial::Ed25519(decode_private_pkcs8_pem(pem)?)),
        "ML-DSA-65 PRIVATE KEY" => Ok(PrivateKeyMaterial::MlDsa {
            scheme: SignScheme::MlDsa65,
            bytes: decode_mldsa_key_bytes(pem, SignScheme::MlDsa65, true)?,
        }),
        "ML-DSA-87 PRIVATE KEY" => Ok(PrivateKeyMaterial::MlDsa {
            scheme: SignScheme::MlDsa87,
            bytes: decode_mldsa_key_bytes(pem, SignScheme::MlDsa87, true)?,
        }),
        other => Err(SignError::Crypto(format!(
            "pem: unsupported private key label `{other}`"
        ))),
    }
}

/// Sign `manifest_root` with the private key encoded in `pem`.
///
/// The scheme is taken from the PEM label (Ed25519 PKCS#8 or
/// scheme-tagged ML-DSA); the matching [`ManifestSignature`] encodes
/// Ed25519 in the byte-exact v1 layout and ML-DSA in the
/// scheme-tagged v2 layout.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] on a malformed key, a mismatched or
/// unsupported scheme, or a signing failure.
pub fn sign_manifest_with_key_pem(
    pem: &str,
    manifest_root: &[u8; 32],
) -> Result<ManifestSignature, SignError> {
    match decode_private_key_pem(pem)? {
        PrivateKeyMaterial::Ed25519(seed) => {
            let keypair = SigningKeyPair::from_bytes(seed);
            Ok(sign(&keypair, manifest_root)?.into())
        }
        PrivateKeyMaterial::MlDsa { scheme, bytes } => {
            #[cfg(feature = "signing-mldsa")]
            {
                let keypair = MlDsaKeyPair::from_bytes(scheme, &bytes)?;
                sign_mldsa(&keypair, manifest_root)
            }
            #[cfg(not(feature = "signing-mldsa"))]
            {
                let _ = (scheme, bytes);
                Err(mldsa_feature_required(scheme))
            }
        }
    }
}

/// Sign an arbitrary message with the private key encoded in `pem`,
/// returning `(scheme, public_key_bytes, signature_bytes)`.
///
/// This is the message-agnostic sibling of
/// [`sign_manifest_with_key_pem`], used by provenance bundles (DSSE
/// PAE payloads, #661). Ed25519 signs the raw message; ML-DSA uses the
/// FIPS 204 deterministic variant (`rnd = 0^32`, empty context), so
/// signing the same message with the same key is byte-deterministic for
/// both schemes.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] on a malformed key, a mismatched or
/// unsupported scheme, or a signing failure.
pub fn sign_message_with_key_pem(
    pem: &str,
    message: &[u8],
) -> Result<(SignScheme, Vec<u8>, Vec<u8>), SignError> {
    match decode_private_key_pem(pem)? {
        PrivateKeyMaterial::Ed25519(seed) => {
            let keypair = SigningKeyPair::from_bytes(seed);
            let sig: Signature = keypair.sign(message);
            Ok((
                SignScheme::Ed25519,
                keypair.public().to_bytes().to_vec(),
                sig.to_bytes().to_vec(),
            ))
        }
        PrivateKeyMaterial::MlDsa { scheme, bytes } => {
            #[cfg(feature = "signing-mldsa")]
            {
                let keypair = MlDsaKeyPair::from_bytes(scheme, &bytes)?;
                let signature = keypair.sign_bytes(message)?;
                Ok((scheme, keypair.public_bytes(), signature))
            }
            #[cfg(not(feature = "signing-mldsa"))]
            {
                let _ = (scheme, bytes);
                Err(mldsa_feature_required(scheme))
            }
        }
    }
}

/// Verify a raw scheme-tagged signature over an arbitrary message.
///
/// The message-agnostic sibling of [`verify_manifest_signature`], used
/// by provenance bundles (#661). `public_key` and `signature` are raw
/// scheme-specific bytes (Ed25519: 32/64, ML-DSA-65: 1952/3309,
/// ML-DSA-87: 2592/4627).
///
/// # Errors
///
/// Returns [`SignError::Crypto`] when the key or signature length does
/// not match `scheme`, the `signing-mldsa` feature is missing for an
/// ML-DSA scheme, or verification fails.
pub fn verify_message_signature(
    scheme: SignScheme,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignError> {
    match scheme {
        SignScheme::Ed25519 => {
            let public_key: [u8; 32] = public_key.try_into().map_err(|_| {
                SignError::Crypto(format!(
                    "verify: Ed25519 public key must be 32 bytes, got {}",
                    public_key.len()
                ))
            })?;
            let signature: [u8; 64] = signature.try_into().map_err(|_| {
                SignError::Crypto(format!(
                    "verify: Ed25519 signature must be 64 bytes, got {}",
                    signature.len()
                ))
            })?;
            let verifying = VerifyingKey::from_bytes(&public_key)
                .map_err(|e| SignError::Crypto(format!("public key parse: {e}")))?;
            let sig = Signature::from_bytes(&signature);
            verifying
                .verify(message, &sig)
                .map_err(|e| SignError::Crypto(format!("verify: {e}")))
        }
        SignScheme::MlDsa65 | SignScheme::MlDsa87 => {
            #[cfg(feature = "signing-mldsa")]
            {
                mldsa::verify_ml_dsa(scheme, public_key, message, signature)
            }
            #[cfg(not(feature = "signing-mldsa"))]
            {
                Err(mldsa_feature_required(scheme))
            }
        }
    }
}

/// Magic for the `.limsig` sidecar file.
pub const LIMSIG_MAGIC: [u8; 4] = *b"LMSG";
/// Length of a canonical `.limsig` sidecar: magic + version + mode +
/// root + pubkey + signature.
pub const LIMSIG_LEN: usize = 4 + 1 + 1 + 32 + 32 + 64;
/// `.limsig` version byte for the legacy fixed-layout Ed25519 sidecar.
pub const LIMSIG_VERSION_V1: u8 = 1;
/// `.limsig` version byte for the scheme-tagged layout.
pub const LIMSIG_VERSION_V2: u8 = 2;
/// `.limsig` version byte for the scheme-tagged layout carrying an
/// external-key reference (#595):
/// `LMSG | 3 | scheme u8 | mode u8 | root [32] | pk | sig |
/// ref_len u16 LE | ref [ref_len]`.
pub const LIMSIG_VERSION_V3: u8 = 3;
/// Wire scheme id for Ed25519 (legacy v1 sidecars imply it).
pub const SCHEME_ID_ED25519: u8 = 1;
/// Wire scheme id for ML-DSA-65.
pub const SCHEME_ID_ML_DSA_65: u8 = 2;
/// Wire scheme id for ML-DSA-87.
pub const SCHEME_ID_ML_DSA_87: u8 = 3;

impl SignatureBundle {
    /// Encode as the canonical `.limsig` sidecar layout:
    /// `LMSG | ver u8 | mode u8 | root [32] | pubkey [32] | sig [64]`.
    #[must_use]
    pub fn to_limsig(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(LIMSIG_LEN);
        out.extend_from_slice(&LIMSIG_MAGIC);
        out.push(LIMSIG_VERSION_V1);
        out.push(mode_to_byte(self.mode));
        out.extend_from_slice(&self.manifest_root);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Decode a `.limsig` sidecar produced by [`Self::to_limsig`].
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] on length, magic, or version
    /// mismatch.
    pub fn from_limsig(bytes: &[u8]) -> Result<Self, SignError> {
        if bytes.len() != LIMSIG_LEN {
            return Err(SignError::Crypto(format!(
                "limsig: expected {LIMSIG_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        if bytes[..4] != LIMSIG_MAGIC {
            return Err(SignError::Crypto("limsig: bad magic".into()));
        }
        if bytes[4] != LIMSIG_VERSION_V1 {
            return Err(SignError::Crypto(format!(
                "limsig: unsupported version {}",
                bytes[4]
            )));
        }
        let mut copy32 = |off: usize| -> [u8; 32] {
            let mut a = [0u8; 32];
            a.copy_from_slice(&bytes[off..off + 32]);
            a
        };
        Ok(Self {
            manifest_root: copy32(6),
            public_key: copy32(38),
            signature: {
                let mut a = [0u8; 64];
                a.copy_from_slice(&bytes[70..134]);
                a
            },
            mode: if bytes[5] == 0 {
                SignMode::Keypair
            } else {
                SignMode::Keyless
            },
        })
    }
}

/// A signature bundle: covers a `ManifestRoot` with one of the
/// supported modes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureBundle {
    /// The 32-byte `ManifestRoot` that was signed.
    pub manifest_root: [u8; 32],
    /// 64-byte Ed25519 signature over `manifest_root`.
    pub signature: [u8; 64],
    /// 32-byte signer public key (keypair mode).
    pub public_key: [u8; 32],
    /// Sigstore mode marker (keyless would carry a cert chain instead).
    pub mode: SignMode,
}

/// Signature provenance mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignMode {
    /// Plain keypair signature. Offline-verifiable.
    Keypair,
    /// Keyless Fulcio + Rekor bundle (see [`crate::sigstore`]).
    Keyless,
}

fn mode_to_byte(mode: SignMode) -> u8 {
    match mode {
        SignMode::Keypair => 0,
        SignMode::Keyless => 1,
    }
}

fn mode_from_byte(byte: u8) -> Result<SignMode, SignError> {
    match byte {
        0 => Ok(SignMode::Keypair),
        1 => Ok(SignMode::Keyless),
        other => Err(SignError::Crypto(format!(
            "limsig: unknown signature mode {other}"
        ))),
    }
}

/// Signature scheme identifier carried in scheme-tagged (v2) `.limsig`
/// sidecars.
///
/// Scheme ids are wire format — never renumber.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignScheme {
    /// Ed25519 (scheme id 1). Legacy v1 sidecars imply it.
    Ed25519,
    /// ML-DSA-65 (FIPS 204, NIST security category 3; scheme id 2).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204, NIST security category 5; scheme id 3).
    MlDsa87,
}

impl SignScheme {
    /// Wire scheme identifier.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Ed25519 => SCHEME_ID_ED25519,
            Self::MlDsa65 => SCHEME_ID_ML_DSA_65,
            Self::MlDsa87 => SCHEME_ID_ML_DSA_87,
        }
    }

    /// Parse a wire scheme identifier.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] for an unknown scheme id.
    pub fn from_id(id: u8) -> Result<Self, SignError> {
        match id {
            SCHEME_ID_ED25519 => Ok(Self::Ed25519),
            SCHEME_ID_ML_DSA_65 => Ok(Self::MlDsa65),
            SCHEME_ID_ML_DSA_87 => Ok(Self::MlDsa87),
            other => Err(SignError::Crypto(format!(
                "limsig: unknown signature scheme {other}"
            ))),
        }
    }

    /// Human-readable scheme name (also the PEM label prefix for
    /// ML-DSA keys).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Wire public-key size in bytes.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Wire signature size in bytes.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// Private-key size in bytes (Ed25519: 32-byte seed; ML-DSA: raw
    /// FIPS 204 `skEncode` length).
    #[must_use]
    pub const fn secret_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
        }
    }
}

/// Scheme-aware manifest signature: the decoded form of any `.limsig`
/// sidecar (legacy v1 Ed25519 or scheme-tagged v2).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestSignature {
    /// Signature scheme.
    pub scheme: SignScheme,
    /// Provenance mode (`Keypair` for all currently supported schemes).
    pub mode: SignMode,
    /// The signed 32-byte `ManifestRoot`.
    pub manifest_root: [u8; 32],
    /// Scheme-specific public-key bytes.
    pub public_key: Vec<u8>,
    /// Scheme-specific signature bytes.
    pub signature: Vec<u8>,
}

impl From<SignatureBundle> for ManifestSignature {
    fn from(bundle: SignatureBundle) -> Self {
        Self {
            scheme: SignScheme::Ed25519,
            mode: bundle.mode,
            manifest_root: bundle.manifest_root,
            public_key: bundle.public_key.to_vec(),
            signature: bundle.signature.to_vec(),
        }
    }
}

impl ManifestSignature {
    /// Byte length of a scheme-tagged v2 `.limsig` for `scheme`.
    #[must_use]
    pub const fn limsig_v2_len(scheme: SignScheme) -> usize {
        4 + 1 + 1 + 1 + 32 + scheme.public_key_len() + scheme.signature_len()
    }

    /// Byte length of a version-3 `.limsig` for `scheme` carrying a
    /// `key_reference_len`-byte external-key reference:
    /// `v2 length + 2 + key_reference_len`.
    #[must_use]
    pub const fn limsig_v3_len(scheme: SignScheme, key_reference_len: usize) -> usize {
        Self::limsig_v2_len(scheme) + 2 + key_reference_len
    }

    /// Encode in the canonical `.limsig` layout.
    ///
    /// Ed25519 keypair bundles keep the byte-exact v1 layout
    /// (`LMSG | 1 | mode | root [32] | pk [32] | sig [64]`, 134
    /// bytes); every other scheme uses the scheme-tagged v2 layout
    /// (`LMSG | 2 | scheme | mode | root [32] | pk | sig`).
    #[must_use]
    pub fn to_limsig(&self) -> Vec<u8> {
        if self.scheme == SignScheme::Ed25519
            && self.mode == SignMode::Keypair
            && self.public_key.len() == SignScheme::Ed25519.public_key_len()
            && self.signature.len() == SignScheme::Ed25519.signature_len()
        {
            let mut out = Vec::with_capacity(LIMSIG_LEN);
            out.extend_from_slice(&LIMSIG_MAGIC);
            out.push(LIMSIG_VERSION_V1);
            out.push(mode_to_byte(self.mode));
            out.extend_from_slice(&self.manifest_root);
            out.extend_from_slice(&self.public_key);
            out.extend_from_slice(&self.signature);
            out
        } else {
            self.to_limsig_v2()
        }
    }

    /// Encode in the scheme-tagged v2 layout, regardless of scheme.
    #[must_use]
    pub fn to_limsig_v2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::limsig_v2_len(self.scheme));
        out.extend_from_slice(&LIMSIG_MAGIC);
        out.push(LIMSIG_VERSION_V2);
        out.push(self.scheme.id());
        out.push(mode_to_byte(self.mode));
        out.extend_from_slice(&self.manifest_root);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Encode in the version-3 layout: the scheme-tagged layout plus an
    /// optional external-key reference string
    /// (`LMSG | 3 | scheme | mode | root [32] | pk | sig |
    /// ref_len u16 LE | ref`).
    ///
    /// The signed material is unchanged — the signature still covers
    /// the raw 32-byte `ManifestRoot` and verifies with
    /// [`verify_manifest_signature`]; version 3 only carries the
    /// non-secret key-custody metadata (e.g. the backend key label of an
    /// [`crate::external_key::ExternalKeyHandle`], or another label such
    /// as a hardware key id). `None` encodes an empty reference
    /// (`ref_len = 0`). Existing v1/v2 sidecars are untouched; readers
    /// that predate version 3 reject it with an unsupported-version
    /// error.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] when the public key or signature
    /// length does not match `scheme`, or when `key_reference` exceeds
    /// [`crate::external_key::KEY_REFERENCE_MAX_LEN`] bytes.
    pub fn to_limsig_with_key_reference(
        &self,
        key_reference: Option<&str>,
    ) -> Result<Vec<u8>, SignError> {
        if self.public_key.len() != self.scheme.public_key_len() {
            return Err(SignError::Crypto(format!(
                "limsig: {} public key must be {} bytes, got {}",
                self.scheme.name(),
                self.scheme.public_key_len(),
                self.public_key.len()
            )));
        }
        if self.signature.len() != self.scheme.signature_len() {
            return Err(SignError::Crypto(format!(
                "limsig: {} signature must be {} bytes, got {}",
                self.scheme.name(),
                self.scheme.signature_len(),
                self.signature.len()
            )));
        }
        let reference = key_reference.unwrap_or("");
        if reference.len() > crate::external_key::KEY_REFERENCE_MAX_LEN {
            return Err(SignError::Crypto(format!(
                "limsig: key reference must be at most {} bytes, got {}",
                crate::external_key::KEY_REFERENCE_MAX_LEN,
                reference.len()
            )));
        }
        let mut out = Vec::with_capacity(Self::limsig_v3_len(self.scheme, reference.len()));
        out.extend_from_slice(&LIMSIG_MAGIC);
        out.push(LIMSIG_VERSION_V3);
        out.push(self.scheme.id());
        out.push(mode_to_byte(self.mode));
        out.extend_from_slice(&self.manifest_root);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.signature);
        out.extend_from_slice(
            &u16::try_from(reference.len())
                .expect("key reference length is bounded by KEY_REFERENCE_MAX_LEN")
                .to_le_bytes(),
        );
        out.extend_from_slice(reference.as_bytes());
        Ok(out)
    }
}

/// Decode a `.limsig` sidecar — legacy v1 Ed25519, scheme-tagged v2,
/// or external-key version 3 — discarding any key-reference metadata.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] on bad magic, unknown version or
/// scheme, malformed mode, or a length that does not match the scheme.
pub fn decode_limsig(bytes: &[u8]) -> Result<ManifestSignature, SignError> {
    decode_limsig_with_key_reference(bytes).map(|(signature, _)| signature)
}

/// Decode a `.limsig` sidecar and return its optional external-key
/// reference metadata.
///
/// Versions 1 and 2 carry no key reference (`None`); version 3 returns
/// the recorded reference string (`None` when `ref_len = 0`). The
/// signature itself decodes and verifies identically across versions.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] on bad magic, unknown version or
/// scheme, malformed mode, an oversized or non-UTF-8 key reference, or
/// a length that does not match the scheme and reference length.
pub fn decode_limsig_with_key_reference(
    bytes: &[u8],
) -> Result<(ManifestSignature, Option<String>), SignError> {
    if bytes.len() < 5 {
        return Err(SignError::Crypto(format!(
            "limsig: too short ({} bytes)",
            bytes.len()
        )));
    }
    if bytes[..4] != LIMSIG_MAGIC {
        return Err(SignError::Crypto("limsig: bad magic".into()));
    }
    match bytes[4] {
        LIMSIG_VERSION_V1 => Ok((SignatureBundle::from_limsig(bytes)?.into(), None)),
        LIMSIG_VERSION_V2 => Ok((decode_limsig_v2(bytes)?, None)),
        LIMSIG_VERSION_V3 => decode_limsig_v3(bytes),
        other => Err(SignError::Crypto(format!(
            "limsig: unsupported version {other}"
        ))),
    }
}

fn decode_limsig_v3(bytes: &[u8]) -> Result<(ManifestSignature, Option<String>), SignError> {
    if bytes.len() < 7 {
        return Err(SignError::Crypto(format!(
            "limsig: v3 payload too short ({} bytes)",
            bytes.len()
        )));
    }
    let scheme = SignScheme::from_id(bytes[5])?;
    let mode = mode_from_byte(bytes[6])?;
    // magic(4) + version(1) + scheme(1) + mode(1) + root(32) + pk + sig.
    let fixed = ManifestSignature::limsig_v2_len(scheme);
    if bytes.len() < fixed + 2 {
        return Err(SignError::Crypto(format!(
            "limsig: v3 payload too short ({} bytes)",
            bytes.len()
        )));
    }
    let ref_len = usize::from(u16::from_le_bytes(
        bytes[fixed..fixed + 2].try_into().expect("2 bytes"),
    ));
    if ref_len > crate::external_key::KEY_REFERENCE_MAX_LEN {
        return Err(SignError::Crypto(format!(
            "limsig: key reference must be at most {} bytes, got {ref_len}",
            crate::external_key::KEY_REFERENCE_MAX_LEN
        )));
    }
    let expected = ManifestSignature::limsig_v3_len(scheme, ref_len);
    if bytes.len() != expected {
        return Err(SignError::Crypto(format!(
            "limsig: expected {expected} bytes for {} v3 with a {ref_len}-byte key reference, got {}",
            scheme.name(),
            bytes.len()
        )));
    }
    let mut manifest_root = [0u8; 32];
    manifest_root.copy_from_slice(&bytes[7..39]);
    let pk_start = 39;
    let pk_end = pk_start + scheme.public_key_len();
    let sig_end = pk_end + scheme.signature_len();
    let key_reference = if ref_len == 0 {
        None
    } else {
        let reference = std::str::from_utf8(&bytes[fixed + 2..expected])
            .map_err(|_| SignError::Crypto("limsig: v3 key reference is not valid UTF-8".into()))?;
        Some(reference.to_owned())
    };
    Ok((
        ManifestSignature {
            scheme,
            mode,
            manifest_root,
            public_key: bytes[pk_start..pk_end].to_vec(),
            signature: bytes[pk_end..sig_end].to_vec(),
        },
        key_reference,
    ))
}

fn decode_limsig_v2(bytes: &[u8]) -> Result<ManifestSignature, SignError> {
    if bytes.len() < 7 {
        return Err(SignError::Crypto(format!(
            "limsig: v2 payload too short ({} bytes)",
            bytes.len()
        )));
    }
    let scheme = SignScheme::from_id(bytes[5])?;
    let mode = mode_from_byte(bytes[6])?;
    let expected = ManifestSignature::limsig_v2_len(scheme);
    if bytes.len() != expected {
        return Err(SignError::Crypto(format!(
            "limsig: expected {expected} bytes for {}, got {}",
            scheme.name(),
            bytes.len()
        )));
    }
    let mut manifest_root = [0u8; 32];
    manifest_root.copy_from_slice(&bytes[7..39]);
    let pk_start = 39;
    let pk_end = pk_start + scheme.public_key_len();
    Ok(ManifestSignature {
        scheme,
        mode,
        manifest_root,
        public_key: bytes[pk_start..pk_end].to_vec(),
        signature: bytes[pk_end..].to_vec(),
    })
}

/// Verify a scheme-aware [`ManifestSignature`].
///
/// Ed25519 bundles verify via [`verify`]; ML-DSA bundles verify with
/// the matching FIPS 204 parameter set and require the
/// `signing-mldsa` feature.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] when the mode or scheme is
/// unsupported, key or signature lengths do not match the scheme, or
/// verification fails.
pub fn verify_manifest_signature(bundle: &ManifestSignature) -> Result<(), SignError> {
    if bundle.mode != SignMode::Keypair {
        return Err(SignError::Crypto(format!(
            "verify: mode {:?} not implemented (Keypair only)",
            bundle.mode
        )));
    }
    match bundle.scheme {
        SignScheme::Ed25519 => {
            let signature: [u8; 64] = bundle.signature.as_slice().try_into().map_err(|_| {
                SignError::Crypto(format!(
                    "verify: Ed25519 signature must be 64 bytes, got {}",
                    bundle.signature.len()
                ))
            })?;
            let public_key: [u8; 32] = bundle.public_key.as_slice().try_into().map_err(|_| {
                SignError::Crypto(format!(
                    "verify: Ed25519 public key must be 32 bytes, got {}",
                    bundle.public_key.len()
                ))
            })?;
            verify(&SignatureBundle {
                manifest_root: bundle.manifest_root,
                signature,
                public_key,
                mode: bundle.mode,
            })
        }
        SignScheme::MlDsa65 | SignScheme::MlDsa87 => {
            #[cfg(feature = "signing-mldsa")]
            {
                mldsa::verify_ml_dsa(
                    bundle.scheme,
                    &bundle.public_key,
                    &bundle.manifest_root,
                    &bundle.signature,
                )
            }
            #[cfg(not(feature = "signing-mldsa"))]
            {
                Err(mldsa_feature_required(bundle.scheme))
            }
        }
    }
}

/// Error for an ML-DSA operation requested from a build without the
/// `signing-mldsa` feature.
#[cfg(not(feature = "signing-mldsa"))]
fn mldsa_feature_required(scheme: SignScheme) -> SignError {
    SignError::Crypto(format!(
        "{} signing requires the `signing-mldsa` feature",
        scheme.name()
    ))
}

/// ML-DSA (FIPS 204) manifest signing — feature `signing-mldsa`.
#[cfg(feature = "signing-mldsa")]
mod mldsa {
    use super::{ManifestSignature, SignError, SignMode, SignScheme};
    use fips204::ml_dsa_65;
    use fips204::ml_dsa_87;
    use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

    /// FIPS 204 deterministic-signing randomness (`rnd = 0^32`).
    const DETERMINISTIC_RND: [u8; 32] = [0u8; 32];

    // The wire-format sizes in `SignScheme` must track the crate's
    // FIPS 204 parameter-set constants.
    const _: () = {
        assert!(SignScheme::MlDsa65.public_key_len() == ml_dsa_65::PK_LEN);
        assert!(SignScheme::MlDsa65.signature_len() == ml_dsa_65::SIG_LEN);
        assert!(SignScheme::MlDsa65.secret_key_len() == ml_dsa_65::SK_LEN);
        assert!(SignScheme::MlDsa87.public_key_len() == ml_dsa_87::PK_LEN);
        assert!(SignScheme::MlDsa87.signature_len() == ml_dsa_87::SIG_LEN);
        assert!(SignScheme::MlDsa87.secret_key_len() == ml_dsa_87::SK_LEN);
    };

    /// An ML-DSA signing keypair (ML-DSA-65 or ML-DSA-87).
    #[derive(Clone)]
    pub struct MlDsaKeyPair {
        inner: Inner,
    }

    #[derive(Clone)]
    enum Inner {
        MlDsa65 {
            public: ml_dsa_65::PublicKey,
            secret: ml_dsa_65::PrivateKey,
        },
        MlDsa87 {
            public: ml_dsa_87::PublicKey,
            secret: ml_dsa_87::PrivateKey,
        },
    }

    fn not_mldsa(scheme: SignScheme) -> SignError {
        SignError::Crypto(format!("{} is not an ML-DSA scheme", scheme.name()))
    }

    impl MlDsaKeyPair {
        /// Derive a keypair from a 32-byte FIPS 204 key-generation seed
        /// (ξ).
        ///
        /// # Errors
        ///
        /// Returns [`SignError::Crypto`] if `scheme` is not an ML-DSA
        /// parameter set.
        pub fn from_seed(scheme: SignScheme, seed: &[u8; 32]) -> Result<Self, SignError> {
            match scheme {
                SignScheme::MlDsa65 => {
                    let (public, secret) = ml_dsa_65::KG::keygen_from_seed(seed);
                    Ok(Self {
                        inner: Inner::MlDsa65 { public, secret },
                    })
                }
                SignScheme::MlDsa87 => {
                    let (public, secret) = ml_dsa_87::KG::keygen_from_seed(seed);
                    Ok(Self {
                        inner: Inner::MlDsa87 { public, secret },
                    })
                }
                SignScheme::Ed25519 => Err(not_mldsa(scheme)),
            }
        }

        /// Generate a keypair, drawing the 32-byte FIPS 204 seed from
        /// caller-owned RNG entropy (mirroring
        /// [`super::SigningKeyPair::generate`]).
        ///
        /// # Errors
        ///
        /// Returns [`SignError::Crypto`] if the RNG fails or `scheme`
        /// is not an ML-DSA parameter set.
        pub fn generate<F: FnMut(&mut [u8]) -> Result<(), SignError>>(
            scheme: SignScheme,
            mut rng: F,
        ) -> Result<Self, SignError> {
            let mut seed = [0u8; 32];
            rng(&mut seed)?;
            Self::from_seed(scheme, &seed)
        }

        /// Parse a keypair from raw FIPS 204 private-key bytes
        /// (`skEncode`).
        ///
        /// # Errors
        ///
        /// Returns [`SignError::Crypto`] if `scheme` is not ML-DSA or
        /// the private key is malformed.
        pub fn from_bytes(scheme: SignScheme, secret: &[u8]) -> Result<Self, SignError> {
            match scheme {
                SignScheme::MlDsa65 => {
                    let sk: [u8; ml_dsa_65::SK_LEN] = secret.try_into().map_err(|_| {
                        SignError::Crypto(format!(
                            "ML-DSA-65 private key must be {} bytes, got {}",
                            ml_dsa_65::SK_LEN,
                            secret.len()
                        ))
                    })?;
                    let secret = ml_dsa_65::PrivateKey::try_from_bytes(sk).map_err(|e| {
                        SignError::Crypto(format!("ML-DSA-65 private key parse: {e}"))
                    })?;
                    let public = secret.get_public_key();
                    Ok(Self {
                        inner: Inner::MlDsa65 { public, secret },
                    })
                }
                SignScheme::MlDsa87 => {
                    let sk: [u8; ml_dsa_87::SK_LEN] = secret.try_into().map_err(|_| {
                        SignError::Crypto(format!(
                            "ML-DSA-87 private key must be {} bytes, got {}",
                            ml_dsa_87::SK_LEN,
                            secret.len()
                        ))
                    })?;
                    let secret = ml_dsa_87::PrivateKey::try_from_bytes(sk).map_err(|e| {
                        SignError::Crypto(format!("ML-DSA-87 private key parse: {e}"))
                    })?;
                    let public = secret.get_public_key();
                    Ok(Self {
                        inner: Inner::MlDsa87 { public, secret },
                    })
                }
                SignScheme::Ed25519 => Err(not_mldsa(scheme)),
            }
        }

        /// Serialize the private key in its raw FIPS 204 encoding.
        #[must_use]
        pub fn to_bytes(&self) -> Vec<u8> {
            match &self.inner {
                Inner::MlDsa65 { secret, .. } => secret.clone().into_bytes().to_vec(),
                Inner::MlDsa87 { secret, .. } => secret.clone().into_bytes().to_vec(),
            }
        }

        /// Serialize the public key in its raw FIPS 204 encoding.
        #[must_use]
        pub fn public_bytes(&self) -> Vec<u8> {
            match &self.inner {
                Inner::MlDsa65 { public, .. } => public.clone().into_bytes().to_vec(),
                Inner::MlDsa87 { public, .. } => public.clone().into_bytes().to_vec(),
            }
        }

        /// The keypair's scheme.
        #[must_use]
        pub fn scheme(&self) -> SignScheme {
            match self.inner {
                Inner::MlDsa65 { .. } => SignScheme::MlDsa65,
                Inner::MlDsa87 { .. } => SignScheme::MlDsa87,
            }
        }

        /// Sign `message` with the FIPS 204 deterministic variant
        /// (`rnd = 0^32`) and an empty context string, returning the
        /// raw scheme-encoded signature.
        ///
        /// # Errors
        ///
        /// Returns [`SignError::Crypto`] if signing fails.
        pub(crate) fn sign_bytes(&self, message: &[u8]) -> Result<Vec<u8>, SignError> {
            match &self.inner {
                Inner::MlDsa65 { secret, .. } => Ok(secret
                    .try_sign_with_seed(&DETERMINISTIC_RND, message, &[])
                    .map_err(|e| SignError::Crypto(format!("ML-DSA-65 sign: {e}")))?
                    .to_vec()),
                Inner::MlDsa87 { secret, .. } => Ok(secret
                    .try_sign_with_seed(&DETERMINISTIC_RND, message, &[])
                    .map_err(|e| SignError::Crypto(format!("ML-DSA-87 sign: {e}")))?
                    .to_vec()),
            }
        }
    }

    /// Sign `manifest_root` with an ML-DSA keypair.
    ///
    /// Uses the FIPS 204 deterministic variant (`rnd = 0^32`) with an
    /// empty context string, so signing is reproducible and needs no
    /// entropy at sign time; the message is the raw 32-byte root,
    /// mirroring Ed25519.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] if signing fails.
    pub fn sign_mldsa(
        signer: &MlDsaKeyPair,
        manifest_root: &[u8; 32],
    ) -> Result<ManifestSignature, SignError> {
        Ok(ManifestSignature {
            scheme: signer.scheme(),
            mode: SignMode::Keypair,
            manifest_root: *manifest_root,
            public_key: signer.public_bytes(),
            signature: signer.sign_bytes(manifest_root)?,
        })
    }

    /// Verify an ML-DSA signature over an arbitrary message.
    pub(super) fn verify_ml_dsa(
        scheme: SignScheme,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), SignError> {
        match scheme {
            SignScheme::MlDsa65 => {
                let pk: [u8; ml_dsa_65::PK_LEN] = public_key.try_into().map_err(|_| {
                    SignError::Crypto(format!(
                        "verify: ML-DSA-65 public key must be {} bytes, got {}",
                        ml_dsa_65::PK_LEN,
                        public_key.len()
                    ))
                })?;
                let sig: [u8; ml_dsa_65::SIG_LEN] = signature.try_into().map_err(|_| {
                    SignError::Crypto(format!(
                        "verify: ML-DSA-65 signature must be {} bytes, got {}",
                        ml_dsa_65::SIG_LEN,
                        signature.len()
                    ))
                })?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(pk)
                    .map_err(|e| SignError::Crypto(format!("ML-DSA-65 public key parse: {e}")))?;
                if pk.verify(message, &sig, &[]) {
                    Ok(())
                } else {
                    Err(SignError::Crypto(
                        "verify: ML-DSA-65 signature invalid".into(),
                    ))
                }
            }
            SignScheme::MlDsa87 => {
                let pk: [u8; ml_dsa_87::PK_LEN] = public_key.try_into().map_err(|_| {
                    SignError::Crypto(format!(
                        "verify: ML-DSA-87 public key must be {} bytes, got {}",
                        ml_dsa_87::PK_LEN,
                        public_key.len()
                    ))
                })?;
                let sig: [u8; ml_dsa_87::SIG_LEN] = signature.try_into().map_err(|_| {
                    SignError::Crypto(format!(
                        "verify: ML-DSA-87 signature must be {} bytes, got {}",
                        ml_dsa_87::SIG_LEN,
                        signature.len()
                    ))
                })?;
                let pk = ml_dsa_87::PublicKey::try_from_bytes(pk)
                    .map_err(|e| SignError::Crypto(format!("ML-DSA-87 public key parse: {e}")))?;
                if pk.verify(message, &sig, &[]) {
                    Ok(())
                } else {
                    Err(SignError::Crypto(
                        "verify: ML-DSA-87 signature invalid".into(),
                    ))
                }
            }
            SignScheme::Ed25519 => Err(SignError::Crypto(
                "internal: verify_ml_dsa called for Ed25519".into(),
            )),
        }
    }
}

#[cfg(feature = "signing-mldsa")]
pub use mldsa::{sign_mldsa, MlDsaKeyPair};

/// Sign `manifest_root` with `signer`.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the underlying signing call fails
/// (vanishingly rare for Ed25519 on valid keys).
pub fn sign(
    signer: &SigningKeyPair,
    manifest_root: &[u8; 32],
) -> Result<SignatureBundle, SignError> {
    let sig: Signature = signer.sign(manifest_root);
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&sig.to_bytes());
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(signer.public().as_bytes());
    Ok(SignatureBundle {
        manifest_root: *manifest_root,
        signature: sig_bytes,
        public_key: pub_bytes,
        mode: SignMode::Keypair,
    })
}

/// Verify `bundle` against the `SignMode`'s rules.
///
/// For `SignMode::Keypair`: checks `signature` over `manifest_root`
/// using `public_key`. No network.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if verification fails (wrong key,
/// tampered root, tampered signature, mode mismatch).
pub fn verify(bundle: &SignatureBundle) -> Result<(), SignError> {
    if bundle.mode != SignMode::Keypair {
        return Err(SignError::Crypto(format!(
            "verify: mode {:?} not implemented (v1 supports Keypair only)",
            bundle.mode
        )));
    }
    let verifying = VerifyingKey::from_bytes(&bundle.public_key)
        .map_err(|e| SignError::Crypto(format!("public key parse: {e}")))?;
    let sig = Signature::from_bytes(&bundle.signature);
    verifying
        .verify(&bundle.manifest_root, &sig)
        .map_err(|e| SignError::Crypto(format!("verify: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev_urandom_rng(out: &mut [u8]) -> Result<(), SignError> {
        getrandom::fill(out).map_err(|e| SignError::Crypto(format!("csprng: {e}")))
    }

    #[test]
    fn sign_verify_round_trip() {
        let signer = SigningKeyPair::generate(dev_urandom_rng).expect("keypair");
        let root = [0x42u8; 32];
        let bundle = sign(&signer, &root).expect("sign");
        verify(&bundle).expect("verify");
    }

    #[test]
    fn sign_verify_random_root() {
        let signer = SigningKeyPair::generate(dev_urandom_rng).expect("keypair");
        let mut root = [0u8; 32];
        dev_urandom_rng(&mut root).unwrap();
        let bundle = sign(&signer, &root).expect("sign");
        verify(&bundle).expect("verify");
    }

    #[test]
    fn verify_rejects_tampered_root() {
        let signer = SigningKeyPair::generate(dev_urandom_rng).expect("keypair");
        let root = [0x42u8; 32];
        let mut bundle = sign(&signer, &root).expect("sign");
        bundle.manifest_root[0] ^= 0x01;
        match verify(&bundle) {
            Err(SignError::Crypto(_)) => {}
            Ok(()) => panic!("tampered root must fail"),
        }
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let signer = SigningKeyPair::generate(dev_urandom_rng).expect("keypair");
        let root = [0x42u8; 32];
        let mut bundle = sign(&signer, &root).expect("sign");
        bundle.signature[0] ^= 0x01;
        match verify(&bundle) {
            Err(SignError::Crypto(_)) => {}
            Ok(()) => panic!("tampered signature must fail"),
        }
    }

    #[test]
    fn verify_rejects_wrong_public_key() {
        let signer_a = SigningKeyPair::generate(dev_urandom_rng).expect("keypair a");
        let signer_b = SigningKeyPair::generate(dev_urandom_rng).expect("keypair b");
        let root = [0x42u8; 32];
        let mut bundle = sign(&signer_a, &root).expect("sign with a");
        // Swap in B's public key.
        bundle.public_key = signer_b.public().to_bytes();
        match verify(&bundle) {
            Err(SignError::Crypto(_)) => {}
            Ok(()) => panic!("mismatched public key must fail"),
        }
    }

    #[test]
    fn bundle_is_offline_verifiable() {
        // No network calls. We can't assert "no syscall", but we can
        // verify the bundle in a fresh process context — i.e., without
        // the signer's secret key. This pins offline-verifiability.
        let signer = SigningKeyPair::generate(dev_urandom_rng).expect("keypair");
        let root = [0xABu8; 32];
        let bundle = sign(&signer, &root).expect("sign");

        // verify() only reads `bundle` (which carries only public
        // data: manifest_root, signature, public_key, mode). The
        // signer's secret is never referenced past this point.
        let _ = signer;
        verify(&bundle).expect("offline verify");
    }

    #[test]
    fn keypair_round_trips_through_bytes() {
        let original = SigningKeyPair::generate(dev_urandom_rng).expect("gen");
        let secret_bytes = original.to_bytes();
        let restored = SigningKeyPair::from_bytes(secret_bytes);
        assert_eq!(restored.to_bytes(), secret_bytes);
        assert_eq!(restored.public().as_bytes(), original.public().as_bytes());
    }

    #[test]
    fn keyless_mode_rejected_in_v1() {
        // The Keyless mode constant exists for forward compatibility,
        // but verify must reject it until Fulcio + Rekor support ships.
        let signer = SigningKeyPair::generate(dev_urandom_rng).expect("keypair");
        let root = [0x42u8; 32];
        let mut bundle = sign(&signer, &root).expect("sign");
        bundle.mode = SignMode::Keyless;
        match verify(&bundle) {
            Err(SignError::Crypto(_)) => {}
            Ok(()) => panic!("Keyless mode must not verify in v1"),
        }
    }

    #[test]
    fn different_signers_produce_different_signatures() {
        let signer_a = SigningKeyPair::generate(dev_urandom_rng).expect("a");
        let signer_b = SigningKeyPair::generate(dev_urandom_rng).expect("b");
        let root = [0x99u8; 32];
        let bundle_a = sign(&signer_a, &root).expect("sign a");
        let bundle_b = sign(&signer_b, &root).expect("sign b");
        assert_ne!(bundle_a.signature, bundle_b.signature);
        assert_ne!(bundle_a.public_key, bundle_b.public_key);
        // Both verify against their own public key.
        verify(&bundle_a).expect("a verifies");
        verify(&bundle_b).expect("b verifies");
    }

    #[test]
    fn pem_private_round_trip_matches_openssl_layout() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i * 7 + 3) as u8);
        let pem = encode_private_pkcs8_pem(&seed);
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        assert!(pem.ends_with("-----END PRIVATE KEY-----\n"));
        let back = decode_private_pkcs8_pem(&pem).expect("decode");
        assert_eq!(back, seed);
        // Truncated / wrong label must fail.
        assert!(decode_private_pkcs8_pem(
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"
        )
        .is_err());
    }

    #[test]
    fn pem_public_round_trip() {
        let public: [u8; 32] = core::array::from_fn(|i| (i * 13 + 1) as u8);
        let pem = encode_public_spki_pem(&public);
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        let back = decode_public_spki_pem(&pem).expect("decode");
        assert_eq!(back, public);
    }

    #[test]
    fn limsig_sidecar_round_trip_and_rejects_garbage() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let kp = SigningKeyPair::from_bytes(seed);
        let root = [7u8; 32];
        let bundle = sign(&kp, &root).expect("sign");
        let bytes = bundle.to_limsig();
        assert_eq!(bytes.len(), LIMSIG_LEN);
        let back = SignatureBundle::from_limsig(&bytes).expect("decode");
        assert_eq!(back, bundle);
        assert!(SignatureBundle::from_limsig(&bytes[..LIMSIG_LEN - 1]).is_err());
        let mut bad = bytes.clone();
        bad[0] = b'X';
        assert!(SignatureBundle::from_limsig(&bad).is_err());
        verify(&back).expect("verify");
    }

    #[test]
    fn manifest_signature_preserves_v1_ed25519_bytes() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i * 3 + 1) as u8);
        let kp = SigningKeyPair::from_bytes(seed);
        let root = [0x5Au8; 32];
        let bundle = sign(&kp, &root).expect("sign");
        let v1_bytes = bundle.to_limsig();
        assert_eq!(v1_bytes.len(), LIMSIG_LEN);
        assert_eq!(v1_bytes[4], LIMSIG_VERSION_V1);

        let manifest = ManifestSignature::from(bundle);
        assert_eq!(manifest.scheme, SignScheme::Ed25519);
        assert_eq!(manifest.to_limsig(), v1_bytes);
        verify_manifest_signature(&manifest).expect("verify via manifest wrapper");

        let decoded = decode_limsig(&v1_bytes).expect("decode v1");
        assert_eq!(decoded, manifest);
        assert_eq!(decoded.to_limsig(), v1_bytes);
    }

    #[test]
    fn v2_scheme_tag_round_trips_and_rejects_unknowns() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i * 5 + 2) as u8);
        let kp = SigningKeyPair::from_bytes(seed);
        let bundle = sign(&kp, &[0x11u8; 32]).expect("sign");
        let manifest = ManifestSignature::from(bundle);

        // Force the scheme-tagged v2 encoding and decode it back.
        let v2 = manifest.to_limsig_v2();
        assert_eq!(
            v2.len(),
            ManifestSignature::limsig_v2_len(SignScheme::Ed25519)
        );
        assert_eq!(v2[4], LIMSIG_VERSION_V2);
        assert_eq!(v2[5], SCHEME_ID_ED25519);
        let back = decode_limsig(&v2).expect("decode v2");
        assert_eq!(back, manifest);
        verify_manifest_signature(&back).expect("verify v2 Ed25519");
        // Canonical re-encode keeps legacy v1 bytes.
        assert_eq!(back.to_limsig(), manifest.to_limsig());

        // Unknown version, scheme, mode, and length all fail closed.
        let mut bad_version = v2.clone();
        bad_version[4] = 9;
        assert!(decode_limsig(&bad_version).is_err());
        let mut bad_scheme = v2.clone();
        bad_scheme[5] = 99;
        assert!(decode_limsig(&bad_scheme).is_err());
        let mut bad_mode = v2.clone();
        bad_mode[6] = 7;
        assert!(decode_limsig(&bad_mode).is_err());
        assert!(decode_limsig(&v2[..v2.len() - 1]).is_err());
        assert!(decode_limsig(&v2[..3]).is_err());
    }

    #[test]
    fn limsig_v3_carries_key_reference_and_keeps_v1_v2_decoding() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i * 9 + 2) as u8);
        let kp = SigningKeyPair::from_bytes(seed);
        let root = [0x5Au8; 32];
        let manifest = ManifestSignature::from(sign(&kp, &root).expect("sign"));

        // Legacy v1 and v2 bytes decode with no key reference.
        let v1 = manifest.to_limsig();
        let (decoded, reference) = decode_limsig_with_key_reference(&v1).expect("v1");
        assert_eq!(decoded, manifest);
        assert_eq!(reference, None);
        let v2 = manifest.to_limsig_v2();
        let (decoded, reference) = decode_limsig_with_key_reference(&v2).expect("v2");
        assert_eq!(decoded, manifest);
        assert_eq!(reference, None);

        // v3 with a reference round-trips and still verifies.
        let reference_text = "secure-enclave:label=limnifs-vault";
        let v3 = manifest
            .to_limsig_with_key_reference(Some(reference_text))
            .expect("encode v3");
        assert_eq!(v3[4], LIMSIG_VERSION_V3);
        assert_eq!(
            v3.len(),
            ManifestSignature::limsig_v3_len(SignScheme::Ed25519, reference_text.len())
        );
        let (decoded, reference) = decode_limsig_with_key_reference(&v3).expect("v3");
        assert_eq!(decoded, manifest);
        assert_eq!(reference.as_deref(), Some(reference_text));
        verify_manifest_signature(&decoded).expect("verify v3");
        assert_eq!(decode_limsig(&v3).expect("decode_limsig v3"), manifest);

        // Empty reference encodes as ref_len 0 → None.
        let v3_empty = manifest
            .to_limsig_with_key_reference(None)
            .expect("v3 none");
        assert_eq!(
            v3_empty.len(),
            ManifestSignature::limsig_v3_len(SignScheme::Ed25519, 0)
        );
        let (decoded, reference) = decode_limsig_with_key_reference(&v3_empty).expect("v3 none");
        assert_eq!(decoded, manifest);
        assert_eq!(reference, None);

        // Oversized reference on encode is rejected.
        let too_long = "x".repeat(crate::external_key::KEY_REFERENCE_MAX_LEN + 1);
        assert!(manifest
            .to_limsig_with_key_reference(Some(&too_long))
            .is_err());

        // Tampered v3 framing fails closed.
        let mut bad = v3.clone();
        bad[0] = b'X';
        assert!(decode_limsig(&bad).is_err());
        let mut bad = v3.clone();
        bad[4] = 9;
        assert!(decode_limsig(&bad).is_err());
        assert!(decode_limsig(&v3[..v3.len() - 1]).is_err());
        let mut extended = v3.clone();
        extended.push(0);
        assert!(decode_limsig(&extended).is_err());
        // Invalid UTF-8 in the reference.
        let mut bad = v3.clone();
        let ref_start = v3.len() - reference_text.len();
        bad[ref_start] = 0xFF;
        assert!(decode_limsig(&bad).is_err());
        // Oversized ref_len field is rejected.
        let fixed = ManifestSignature::limsig_v2_len(SignScheme::Ed25519);
        let mut bad = v3[..fixed + 2].to_vec();
        bad[fixed..fixed + 2].copy_from_slice(
            &u16::try_from(crate::external_key::KEY_REFERENCE_MAX_LEN + 1)
                .expect("fits")
                .to_le_bytes(),
        );
        assert!(decode_limsig(&bad).is_err());
    }

    #[test]
    fn scheme_aware_pem_round_trips_ed25519() {
        let seed: [u8; 32] = core::array::from_fn(|i| (i * 7 + 4) as u8);
        let kp = SigningKeyPair::from_bytes(seed);
        let public = kp.public().to_bytes();

        let private_pem = encode_private_key_pem(SignScheme::Ed25519, &seed).expect("enc priv");
        assert_eq!(private_pem, encode_private_pkcs8_pem(&seed));
        let public_pem = encode_public_key_pem(SignScheme::Ed25519, &public).expect("enc pub");
        assert_eq!(public_pem, encode_public_spki_pem(&public));

        let priv_material = decode_private_key_pem(&private_pem).expect("dec priv");
        assert_eq!(priv_material, PrivateKeyMaterial::Ed25519(seed));
        let pub_material = decode_public_key_pem(&public_pem).expect("dec pub");
        assert_eq!(
            pub_material,
            PublicKeyMaterial {
                scheme: SignScheme::Ed25519,
                bytes: public.to_vec(),
            }
        );

        let root = [0x33u8; 32];
        let signed = sign_manifest_with_key_pem(&private_pem, &root).expect("sign pem");
        assert_eq!(
            signed.to_limsig(),
            sign(&kp, &root).expect("sign").to_limsig()
        );
        verify_manifest_signature(&signed).expect("verify pem");

        assert!(
            decode_public_key_pem("-----BEGIN NOPE KEY-----\nAAAA\n-----END NOPE KEY-----")
                .is_err()
        );
        assert!(encode_public_key_pem(SignScheme::Ed25519, &[0u8; 31]).is_err());
    }

    #[cfg(not(feature = "signing-mldsa"))]
    #[test]
    fn mldsa_paths_require_feature() {
        // Key PEMs with ML-DSA labels fail with the feature message.
        assert!(decode_public_key_pem(
            "-----BEGIN ML-DSA-65 PUBLIC KEY-----\nAAAA\n-----END ML-DSA-65 PUBLIC KEY-----"
        )
        .is_err());
        assert!(decode_private_key_pem(
            "-----BEGIN ML-DSA-87 PRIVATE KEY-----\nAAAA\n-----END ML-DSA-87 PRIVATE KEY-----"
        )
        .is_err());
        assert!(encode_public_key_pem(SignScheme::MlDsa65, &[0u8; 10]).is_err());
        assert!(encode_private_key_pem(SignScheme::MlDsa87, &[0u8; 10]).is_err());

        // A well-formed v2 ML-DSA sidecar decodes (the scheme framing is
        // feature-independent) but cannot verify without the crypto.
        let mut bytes = vec![0u8; ManifestSignature::limsig_v2_len(SignScheme::MlDsa65)];
        bytes[..4].copy_from_slice(&LIMSIG_MAGIC);
        bytes[4] = LIMSIG_VERSION_V2;
        bytes[5] = SCHEME_ID_ML_DSA_65;
        bytes[6] = 0;
        let decoded = decode_limsig(&bytes).expect("v2 framing decodes");
        assert_eq!(decoded.scheme, SignScheme::MlDsa65);
        let err = verify_manifest_signature(&decoded).expect_err("must require feature");
        assert!(err.to_string().contains("signing-mldsa"), "{err}");
    }

    #[cfg(feature = "signing-mldsa")]
    mod mldsa_tests {
        use super::*;

        const SEED_65: [u8; 32] = [0x65; 32];
        const SEED_65_B: [u8; 32] = [0x66; 32];
        const SEED_87: [u8; 32] = [0x87; 32];
        const ROOT: [u8; 32] = [0x42; 32];

        #[test]
        fn keypair_bytes_round_trip() {
            for scheme in [SignScheme::MlDsa65, SignScheme::MlDsa87] {
                let kp = MlDsaKeyPair::from_seed(scheme, &SEED_65).expect("from_seed");
                assert_eq!(kp.scheme(), scheme);
                let secret = kp.to_bytes();
                let public = kp.public_bytes();
                assert_eq!(secret.len(), scheme.secret_key_len());
                assert_eq!(public.len(), scheme.public_key_len());
                let restored = MlDsaKeyPair::from_bytes(scheme, &secret).expect("from_bytes");
                assert_eq!(restored.public_bytes(), public);
                assert_eq!(restored.to_bytes(), secret);
            }
            assert!(MlDsaKeyPair::from_seed(SignScheme::Ed25519, &SEED_65).is_err());
            assert!(MlDsaKeyPair::from_bytes(SignScheme::MlDsa65, &[0u8; 10]).is_err());
        }

        #[test]
        fn generate_uses_caller_rng() {
            let mut calls = 0u8;
            let kp = MlDsaKeyPair::generate(SignScheme::MlDsa65, |buf| {
                calls += 1;
                buf.copy_from_slice(&SEED_65);
                Ok(())
            })
            .expect("generate");
            assert_eq!(calls, 1);
            assert_eq!(
                kp.public_bytes(),
                MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &SEED_65)
                    .expect("seed")
                    .public_bytes()
            );
        }

        #[test]
        fn sign_verify_round_trip_both_schemes() {
            for scheme in [SignScheme::MlDsa65, SignScheme::MlDsa87] {
                let kp = MlDsaKeyPair::from_seed(scheme, &SEED_65).expect("keypair");
                let bundle = sign_mldsa(&kp, &ROOT).expect("sign");
                assert_eq!(bundle.scheme, scheme);
                assert_eq!(bundle.mode, SignMode::Keypair);
                assert_eq!(bundle.public_key.len(), scheme.public_key_len());
                assert_eq!(bundle.signature.len(), scheme.signature_len());
                verify_manifest_signature(&bundle).expect("verify");

                let bytes = bundle.to_limsig();
                assert_eq!(bytes[4], LIMSIG_VERSION_V2);
                assert_eq!(bytes[5], scheme.id());
                assert_eq!(bytes[6], 0);
                assert_eq!(bytes.len(), ManifestSignature::limsig_v2_len(scheme));
                let decoded = decode_limsig(&bytes).expect("decode");
                assert_eq!(decoded, bundle);
                verify_manifest_signature(&decoded).expect("verify decoded");

                // FIPS 204 deterministic variant: same key + root => same bytes.
                let again = sign_mldsa(&kp, &ROOT).expect("sign again");
                assert_eq!(again.signature, bundle.signature);
            }
        }

        #[test]
        fn verify_rejects_tampered_root_and_signature() {
            let kp = MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &SEED_65).expect("keypair");
            let good = sign_mldsa(&kp, &ROOT).expect("sign");

            let mut tampered_root = good.clone();
            tampered_root.manifest_root[0] ^= 0x01;
            assert!(verify_manifest_signature(&tampered_root).is_err());

            let mut tampered_sig = good.clone();
            tampered_sig.signature[0] ^= 0x01;
            assert!(verify_manifest_signature(&tampered_sig).is_err());

            let mut tampered_pk = good.clone();
            tampered_pk.public_key[0] ^= 0x01;
            assert!(verify_manifest_signature(&tampered_pk).is_err());

            // Tampered bytes survive the wire round-trip and still fail.
            tampered_sig.signature[10] ^= 0x80;
            let decoded = decode_limsig(&tampered_sig.to_limsig()).expect("decode");
            assert!(verify_manifest_signature(&decoded).is_err());
        }

        #[test]
        fn verify_rejects_wrong_key_and_cross_scheme() {
            let kp_a = MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &SEED_65).expect("a");
            let kp_b = MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &SEED_65_B).expect("b");
            let good = sign_mldsa(&kp_a, &ROOT).expect("sign");

            let mut wrong_key = good.clone();
            wrong_key.public_key = kp_b.public_bytes();
            assert!(verify_manifest_signature(&wrong_key).is_err());

            // Claiming a different parameter set must fail (lengths differ).
            let mut cross = good.clone();
            cross.scheme = SignScheme::MlDsa87;
            assert!(verify_manifest_signature(&cross).is_err());

            // Claiming Ed25519 must fail too.
            let mut ed = good.clone();
            ed.scheme = SignScheme::Ed25519;
            assert!(verify_manifest_signature(&ed).is_err());
        }

        #[test]
        fn limsig_v2_rejects_malformed_payloads() {
            let kp = MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &SEED_65).expect("keypair");
            let good = sign_mldsa(&kp, &ROOT).expect("sign").to_limsig();

            let mut bad_scheme = good.clone();
            bad_scheme[5] = 42;
            assert!(decode_limsig(&bad_scheme).is_err());

            let mut other_scheme = good.clone();
            other_scheme[5] = SignScheme::MlDsa87.id(); // wrong expected length
            assert!(decode_limsig(&other_scheme).is_err());

            assert!(decode_limsig(&good[..good.len() - 1]).is_err());
            let mut extended = good.clone();
            extended.push(0);
            assert!(decode_limsig(&extended).is_err());
        }

        #[test]
        fn key_pem_round_trip_and_auto_detect() {
            for (scheme, seed) in [
                (SignScheme::MlDsa65, SEED_65),
                (SignScheme::MlDsa87, SEED_87),
            ] {
                let kp = MlDsaKeyPair::from_seed(scheme, &seed).expect("keypair");
                let secret = kp.to_bytes();
                let public = kp.public_bytes();

                let priv_pem = encode_private_key_pem(scheme, &secret).expect("enc priv");
                assert!(priv_pem
                    .starts_with(&format!("-----BEGIN {} PRIVATE KEY-----\n", scheme.name())));
                let pub_pem = encode_public_key_pem(scheme, &public).expect("enc pub");
                assert!(
                    pub_pem.starts_with(&format!("-----BEGIN {} PUBLIC KEY-----\n", scheme.name()))
                );

                let priv_material = decode_private_key_pem(&priv_pem).expect("dec priv");
                assert_eq!(
                    priv_material,
                    PrivateKeyMaterial::MlDsa {
                        scheme,
                        bytes: secret.clone(),
                    }
                );
                let pub_material = decode_public_key_pem(&pub_pem).expect("dec pub");
                assert_eq!(
                    pub_material,
                    PublicKeyMaterial {
                        scheme,
                        bytes: public.clone(),
                    }
                );

                let signed = sign_manifest_with_key_pem(&priv_pem, &ROOT).expect("sign pem");
                assert_eq!(signed.scheme, scheme);
                verify_manifest_signature(&signed).expect("verify pem");

                // Wrong length and wrong scheme label fail.
                assert!(encode_private_key_pem(scheme, &secret[..10]).is_err());
                assert!(encode_public_key_pem(scheme, &public[..10]).is_err());
            }
        }

        #[test]
        fn mldsa_limsig_does_not_verify_as_ed25519_v1() {
            let kp = MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &SEED_65).expect("keypair");
            let bundle = sign_mldsa(&kp, &ROOT).expect("sign");
            // A v1 sidecar has a fixed 134-byte length, so a PQ bundle can
            // never be misread as v1.
            assert!(SignatureBundle::from_limsig(&bundle.to_limsig()).is_err());
            // decode_limsig accepts it as v2 only.
            assert_eq!(
                decode_limsig(&bundle.to_limsig()).expect("v2").scheme,
                SignScheme::MlDsa65
            );
        }
    }
}
