//! Provenance: Sigstore-format bundles, in-toto/SLSA predicates, and
//! reproducible-build attestations (#661).
//!
//! ## Scope (honest, offline, key-based)
//!
//! Supported — no network, no new dependencies:
//!
//! - **Sigstore bundle JSON** (`application/vnd.dev.sigstore.bundle.v0.3+json`;
//!   v0.1/v0.2 accepted on read) carrying a **DSSE envelope**
//!   (`application/vnd.in-toto+json`) whose payload is an **in-toto
//!   Statement v1** ([`Statement`]).
//! - **Key-based signing and verification** with the existing `limni`
//!   Ed25519 and ML-DSA-65/87 key PEMs (`signing` / `signing-mldsa`
//!   features): the DSSE Pre-Authentication Encoding is signed with the
//!   message-agnostic
//!   [`crate::signing::sign_message_with_key_pem`].
//! - **Predicates**: LimniFS image provenance
//!   ([`PREDICATE_TYPE_IMAGE_PROVENANCE_V1`]), SLSA Provenance v1
//!   ([`PREDICATE_TYPE_SLSA_PROVENANCE_V1`]) for images and releases,
//!   and a reproducible-build attestation
//!   ([`PREDICATE_TYPE_REPRODUCIBLE_BUILD_V1`]) carrying the recipe
//!   fields (`sourceDateEpoch` = `SOURCE_DATE_EPOCH`, profile, tool).
//!
//! Explicitly **not** supported — rejected with
//! [`ProvenanceError::Unsupported`], never silently accepted:
//!
//! - **Keyless / Fulcio OIDC certificate bundles**:
//!   `verificationMaterial.certificate` and
//!   `verificationMaterial.x509CertificateChain` fail closed. This
//!   build has no X.509 chain or OIDC identity verifier and does not
//!   claim Sigstore keyless integration. (The separate #268 offline
//!   *model* — a binary `.limbundle` with a CA-signed identity
//!   certificate and RFC 6962 inclusion proof — lives in
//!   [`crate::sigstore`] and is unchanged.)
//! - **Transparency-log verification**: `tlogEntries` are parsed,
//!   preserved and surfaced ([`VerifiedAttestation::tlog_entries`]),
//!   but never verified offline — `tlog_verified` is always `false`
//!   and `VerifyOptions::require_tlog` fails closed.
//! - **Sigstore `messageSignature`** (detached blob) bundles.
//!
//! ## Verification material
//!
//! A key-based Sigstore bundle names the verifying key with
//! `verificationMaterial.publicKey.hint`; the verifier supplies the
//! public key out of band (a PEM, as with `.limsig`). Bundles emitted
//! here set `publicKey.hint` to [`signing_key_id`]
//! (`<Scheme>:<sha256 hex of raw public key>`) and leave the DSSE
//! signature `keyid` **empty**, which is what `cosign
//! verify-blob-attestation --key` / sigstore-go accept (they filter out
//! signatures whose non-empty `keyid` does not match the verifier).
//! On verification a non-empty `keyid` must equal [`signing_key_id`] to
//! be a candidate signature (so a tampered `keyid` fails closed); `hint`
//! is advisory and does not authenticate anything.
//!
//! ## Determinism
//!
//! Statements serialize through `serde_json` with fixed struct field
//! order and `BTreeMap` digest/annotation maps; every optional field is
//! skipped when absent; no wall-clock time or host path is embedded.
//! Signing is deterministic for Ed25519 and for FIPS 204 ML-DSA
//! (`rnd = 0^32`), so the same statement and key always produce
//! byte-identical bundle JSON.

#![cfg(feature = "signing")]

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::signing::{
    decode_public_key_pem, sign_message_with_key_pem, verify_message_signature, SignError,
    SignScheme,
};

/// in-toto Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_TYPE_V1: &str = "https://in-toto.io/Statement/v1";
/// DSSE payload type for in-toto statements.
pub const DSSE_PAYLOAD_TYPE_IN_TOTO: &str = "application/vnd.in-toto+json";
/// Sigstore bundle media type, bundle format v0.3 (emitted here).
pub const SIGSTORE_BUNDLE_MEDIA_TYPE_V03: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
/// Sigstore bundle media type, bundle format v0.2 (accepted on read).
pub const SIGSTORE_BUNDLE_MEDIA_TYPE_V02: &str =
    "application/vnd.dev.sigstore.bundle+json;version=0.2";
/// Sigstore bundle media type, bundle format v0.1 (accepted on read).
pub const SIGSTORE_BUNDLE_MEDIA_TYPE_V01: &str =
    "application/vnd.dev.sigstore.bundle+json;version=0.1";

/// in-toto predicateType: SLSA Provenance v1
/// (<https://slsa.dev/provenance/v1>).
pub const PREDICATE_TYPE_SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
/// in-toto predicateType: LimniFS image provenance v1 (what was
/// signed: ManifestRoot, image size, counts, reproducible recipe).
pub const PREDICATE_TYPE_IMAGE_PROVENANCE_V1: &str =
    "https://limnifs.org/attestation/image-provenance/v1";
/// in-toto predicateType: LimniFS reproducible-build attestation v1.
pub const PREDICATE_TYPE_REPRODUCIBLE_BUILD_V1: &str =
    "https://limnifs.org/attestation/reproducible-build/v1";

/// SLSA `buildType` for `limni limn` image builds.
pub const BUILD_TYPE_LIMNI_IMAGE_V1: &str = "https://limnifs.org/build/limni-limn/v1";
/// SLSA `buildType` for LimniFS release packaging.
pub const BUILD_TYPE_LIMNI_RELEASE_V1: &str = "https://limnifs.org/build/limni-release/v1";
/// Reproducible-build recipe type for `limni limn` images.
pub const RECIPE_TYPE_LIMNI_IMAGE_V1: &str = "https://limnifs.org/build/recipe/limni-limn/v1";
/// Reproducible-build recipe type for release artifacts.
pub const RECIPE_TYPE_LIMNI_RELEASE_V1: &str = "https://limnifs.org/build/recipe/limni-release/v1";

/// Errors from provenance bundle generation and verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProvenanceError {
    /// Malformed JSON, base64, or statement fields.
    Invalid(String),
    /// Signature generation or verification failed.
    Crypto(String),
    /// The bundle does not match the expected subject, root, or predicate.
    Mismatch(String),
    /// A Sigstore feature this offline key-based verifier does not
    /// implement (keyless Fulcio certificates, Rekor verification,
    /// message-signature bundles).
    Unsupported(String),
}

impl fmt::Display for ProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "provenance: {reason}"),
            Self::Crypto(reason) => write!(f, "provenance: {reason}"),
            Self::Mismatch(reason) => write!(f, "provenance: {reason}"),
            Self::Unsupported(reason) => write!(f, "provenance: unsupported: {reason}"),
        }
    }
}

impl std::error::Error for ProvenanceError {}

impl From<SignError> for ProvenanceError {
    fn from(error: SignError) -> Self {
        Self::Crypto(error.to_string())
    }
}

impl From<serde_json::Error> for ProvenanceError {
    fn from(error: serde_json::Error) -> Self {
        Self::Invalid(format!("JSON: {error}"))
    }
}

// ---------------------------------------------------------------------------
// Base64 (RFC 4648 standard alphabet; padding optional on decode)
// ---------------------------------------------------------------------------

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard base64 encoding with `=` padding.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(
            B64_ALPHABET[usize::try_from((n >> 18) & 0x3f).unwrap()],
        ));
        out.push(char::from(
            B64_ALPHABET[usize::try_from((n >> 12) & 0x3f).unwrap()],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                B64_ALPHABET[usize::try_from((n >> 6) & 0x3f).unwrap()],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(B64_ALPHABET[usize::try_from(n & 0x3f).unwrap()]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Standard base64 decoding. Padding is optional; non-alphabet bytes
/// are rejected.
///
/// # Errors
///
/// Returns [`ProvenanceError::Invalid`] on an invalid character or
/// malformed length/padding.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, ProvenanceError> {
    let bytes = text.as_bytes();
    let mut end = bytes.len();
    let mut pad = 0usize;
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
        pad += 1;
    }
    if pad > 2 {
        return Err(ProvenanceError::Invalid(
            "base64: more than two padding characters".into(),
        ));
    }
    if pad > 0 && bytes.len() % 4 != 0 {
        return Err(ProvenanceError::Invalid(
            "base64: padded input length is not a multiple of 4".into(),
        ));
    }
    if end % 4 == 1 {
        return Err(ProvenanceError::Invalid(
            "base64: invalid encoded length".into(),
        ));
    }
    let mut out = Vec::with_capacity(end / 4 * 3 + 2);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for (index, &c) in bytes[..end].iter().enumerate() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => {
                return Err(ProvenanceError::Invalid(format!(
                    "base64: invalid character at byte {index}"
                )))
            }
        };
        buf = (buf << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// DSSE envelope (https://github.com/secure-systems-lab/dsse)
// ---------------------------------------------------------------------------

/// DSSE Pre-Authentication Encoding:
/// `DSSEv1 SP len(type) SP type SP len(payload) SP payload`.
#[must_use]
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + payload_type.len() + 12 + payload.len());
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(payload_type.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload.len().to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload);
    out
}

/// DSSE envelope JSON (`payload` and `sig` are base64 strings).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
    /// Base64-encoded payload bytes (the in-toto Statement JSON).
    pub payload: String,
    /// Payload media type ([`DSSE_PAYLOAD_TYPE_IN_TOTO`]).
    pub payload_type: String,
    /// One or more signatures over the PAE.
    #[serde(default)]
    pub signatures: Vec<DsseSignature>,
}

/// One DSSE signature (`sig` is base64; `keyid` is optional).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Base64-encoded signature over the PAE bytes.
    pub sig: String,
    /// DSSE key id (empty string when absent).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub keyid: String,
}

// ---------------------------------------------------------------------------
// in-toto Statement v1
// ---------------------------------------------------------------------------

/// A subject of an in-toto statement: a name plus a digest set
/// (algorithm → lowercase hex).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Subject {
    /// Artifact name (relative path / file name).
    pub name: String,
    /// Digest set, e.g. `{"sha256": "<64 hex>"}`.
    pub digest: BTreeMap<String, String>,
}

impl Subject {
    /// Subject for `bytes`: `sha256` digest (lowercase hex).
    #[must_use]
    pub fn from_bytes(name: impl Into<String>, bytes: &[u8]) -> Self {
        let mut digest = BTreeMap::new();
        digest.insert("sha256".to_string(), sha256_hex(bytes));
        Self {
            name: name.into(),
            digest,
        }
    }
}

/// in-toto Statement v1 (`https://in-toto.io/Statement/v1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Statement {
    /// Always [`IN_TOTO_STATEMENT_TYPE_V1`].
    #[serde(rename = "_type")]
    pub type_: String,
    /// Attested artifacts.
    pub subject: Vec<Subject>,
    /// Predicate type URI.
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Predicate body (typed predicates serialize through `serde`).
    pub predicate: serde_json::Value,
}

impl Statement {
    /// Build a statement for `subject` and a typed `predicate`.
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] if the predicate does not
    /// serialize.
    pub fn new<T: Serialize>(
        subject: Vec<Subject>,
        predicate_type: impl Into<String>,
        predicate: &T,
    ) -> Result<Self, ProvenanceError> {
        Ok(Self {
            type_: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject,
            predicate_type: predicate_type.into(),
            predicate: serde_json::to_value(predicate)
                .map_err(|e| ProvenanceError::Invalid(format!("predicate JSON: {e}")))?,
        })
    }

    /// Check the structural invariants shared by every in-toto v1
    /// statement: `_type`, non-empty subject with hex digests, and a
    /// non-empty predicateType.
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] on any violation.
    pub fn validate(&self) -> Result<(), ProvenanceError> {
        if self.type_ != IN_TOTO_STATEMENT_TYPE_V1 {
            return Err(ProvenanceError::Invalid(format!(
                "in-toto statement _type {:?} is not {IN_TOTO_STATEMENT_TYPE_V1:?}",
                self.type_
            )));
        }
        if self.subject.is_empty() {
            return Err(ProvenanceError::Invalid(
                "in-toto statement has no subject".into(),
            ));
        }
        for subject in &self.subject {
            if subject.name.is_empty() {
                return Err(ProvenanceError::Invalid(
                    "in-toto subject name is empty".into(),
                ));
            }
            if subject.digest.is_empty() {
                return Err(ProvenanceError::Invalid(format!(
                    "in-toto subject {:?} has no digests",
                    subject.name
                )));
            }
            for (algorithm, value) in &subject.digest {
                if value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_hexdigit())
                    || value.len() % 2 != 0
                {
                    return Err(ProvenanceError::Invalid(format!(
                        "in-toto subject {:?} digest {algorithm:?} is not a hex digest",
                        subject.name
                    )));
                }
            }
        }
        if self.predicate_type.is_empty() {
            return Err(ProvenanceError::Invalid(
                "in-toto statement predicateType is empty".into(),
            ));
        }
        Ok(())
    }

    /// Deterministic compact JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] if serialization fails.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProvenanceError> {
        serde_json::to_vec(self)
            .map_err(|e| ProvenanceError::Invalid(format!("statement JSON: {e}")))
    }

    /// Parse and validate an in-toto Statement from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] on malformed JSON or a
    /// failed [`Statement::validate`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProvenanceError> {
        let statement: Self = serde_json::from_slice(bytes)
            .map_err(|e| ProvenanceError::Invalid(format!("statement JSON: {e}")))?;
        statement.validate()?;
        Ok(statement)
    }
}

// ---------------------------------------------------------------------------
// SLSA Provenance v1 predicate (https://slsa.dev/provenance/v1)
// ---------------------------------------------------------------------------

/// A SLSA/OCI resource descriptor (`ResourceDescriptor`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDescriptor {
    /// Human-readable name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Resource URI (e.g. `git+https://…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Digest set (algorithm → lowercase hex).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub digest: BTreeMap<String, String>,
    /// Content media type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// Free-form annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl ResourceDescriptor {
    /// Resource descriptor for a URI plus one digest
    /// (`algorithm` → `hex`).
    #[must_use]
    pub fn with_digest(
        uri: impl Into<String>,
        algorithm: impl Into<String>,
        hex: impl Into<String>,
    ) -> Self {
        let mut digest = BTreeMap::new();
        digest.insert(algorithm.into(), hex.into());
        Self {
            uri: Some(uri.into()),
            digest,
            ..Self::default()
        }
    }
}

/// SLSA `builder` identity.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Builder {
    /// Builder URI (e.g. a workflow URI).
    pub id: String,
    /// Builder version pins.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub version: BTreeMap<String, String>,
    /// Build-platform dependencies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub builder_dependencies: Vec<ResourceDescriptor>,
}

impl Builder {
    /// Builder with the given id URI.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ..Self::default()
        }
    }
}

/// SLSA `runDetails.metadata`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunMetadata {
    /// Unique invocation id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    /// RFC 3339 build start time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_on: Option<String>,
    /// RFC 3339 build finish time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_on: Option<String>,
}

/// SLSA `buildDefinition`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildDefinition {
    /// Build type URI (defines the externalParameters schema).
    pub build_type: String,
    /// Build inputs, defined by the build type.
    pub external_parameters: serde_json::Value,
    /// Optional internal parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub internal_parameters: Option<serde_json::Value>,
    /// Resolved source/tool dependencies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_dependencies: Vec<ResourceDescriptor>,
}

/// SLSA `runDetails`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDetails {
    /// Builder identity.
    pub builder: Builder,
    /// Optional invocation metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<RunMetadata>,
    /// Optional byproducts (e.g. an SBOM).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub byproducts: Vec<ResourceDescriptor>,
}

/// SLSA Provenance v1 predicate (`https://slsa.dev/provenance/v1`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaProvenanceV1 {
    /// What was built and how.
    pub build_definition: BuildDefinition,
    /// Who built it and when.
    pub run_details: RunDetails,
}

// ---------------------------------------------------------------------------
// Reproducible-build recipe + LimniFS predicates
// ---------------------------------------------------------------------------

/// Tool identity recorded in a reproducible-build recipe.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ToolIdentity {
    /// Tool name (e.g. `limni`).
    pub name: String,
    /// Tool version.
    pub version: String,
}

/// Reproducible-build recipe: the pinned inputs a third party needs to
/// reproduce an artifact byte-for-byte.
///
/// `source_date_epoch` carries the `SOURCE_DATE_EPOCH` convention
/// (seconds since the UNIX epoch) and pins every recorded mtime;
/// `metadata_normalized` records whether uid/gid and permission bits
/// were normalized.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReproducibleBuildRecipe {
    /// Recipe type URI.
    #[serde(rename = "type")]
    pub recipe_type: String,
    /// Pinned `SOURCE_DATE_EPOCH` (Unix seconds), when set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_date_epoch: Option<u64>,
    /// Whether ownership/permission metadata was normalized.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_normalized: Option<bool>,
    /// Writer profile name, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Machine-independent command template (no host paths).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Tool that produced the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolIdentity>,
    /// Recipe-defined environment knobs (e.g. `RUSTFLAGS`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
}

impl ReproducibleBuildRecipe {
    /// Recipe skeleton with only its type set.
    #[must_use]
    pub fn new(recipe_type: impl Into<String>) -> Self {
        Self {
            recipe_type: recipe_type.into(),
            source_date_epoch: None,
            metadata_normalized: None,
            profile: None,
            command: None,
            tool: None,
            environment: BTreeMap::new(),
        }
    }
}

/// LimniFS image provenance predicate v1
/// (`https://limnifs.org/attestation/image-provenance/v1`).
///
/// Carries what was signed: the `ManifestRoot`, the manifest file
/// digest and size, writer statistics, and the reproducible-build
/// recipe. Also used as SLSA `externalParameters` for image builds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageProvenanceV1 {
    /// The image's `ManifestRoot` (BLAKE3, 64-char lowercase hex).
    pub manifest_root: String,
    /// SHA-256 of the `.lim` manifest file (64-char lowercase hex).
    pub manifest_sha256: String,
    /// Size of the `.lim` manifest file in bytes.
    pub manifest_size: u64,
    /// Regular-file count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_count: Option<u64>,
    /// Directory count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_count: Option<u64>,
    /// Inode count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inode_count: Option<u64>,
    /// Drop count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_count: Option<u64>,
    /// Slab sidecar count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slab_count: Option<u64>,
    /// Total slab sidecar bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slab_bytes: Option<u64>,
    /// Writer profile name recorded in the image's profile descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Reproducible-build recipe.
    pub reproducible_build: ReproducibleBuildRecipe,
    /// Source inputs (also SLSA `resolvedDependencies`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_inputs: Vec<ResourceDescriptor>,
}

/// Inputs for building LimniFS image provenance statements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImageProvenanceInputs {
    /// Subject name (manifest file name, no directories).
    pub subject_name: String,
    /// Raw `.lim` manifest bytes.
    pub manifest_bytes: Vec<u8>,
    /// The image's `ManifestRoot`.
    pub manifest_root: [u8; 32],
    /// Regular-file count.
    pub file_count: Option<u64>,
    /// Directory count.
    pub dir_count: Option<u64>,
    /// Inode count.
    pub inode_count: Option<u64>,
    /// Drop count.
    pub drop_count: Option<u64>,
    /// Slab sidecar count.
    pub slab_count: Option<u64>,
    /// Total slab sidecar bytes.
    pub slab_bytes: Option<u64>,
    /// Writer profile name, when known.
    pub profile: Option<String>,
    /// Reproducible-build recipe.
    pub recipe: ReproducibleBuildRecipe,
    /// Source inputs.
    pub source_inputs: Vec<ResourceDescriptor>,
}

impl ImageProvenanceInputs {
    /// Inputs with only the required fields; stats are `None`.
    #[must_use]
    pub fn new(
        subject_name: impl Into<String>,
        manifest_bytes: Vec<u8>,
        manifest_root: [u8; 32],
        recipe: ReproducibleBuildRecipe,
    ) -> Self {
        Self {
            subject_name: subject_name.into(),
            manifest_bytes,
            manifest_root,
            file_count: None,
            dir_count: None,
            inode_count: None,
            drop_count: None,
            slab_count: None,
            slab_bytes: None,
            profile: None,
            recipe,
            source_inputs: Vec::new(),
        }
    }

    /// in-toto subject for the manifest file (`sha256` of its bytes).
    #[must_use]
    pub fn subject(&self) -> Subject {
        Subject::from_bytes(self.subject_name.clone(), &self.manifest_bytes)
    }

    /// Build the image provenance predicate body.
    #[must_use]
    pub fn image_provenance(&self) -> ImageProvenanceV1 {
        ImageProvenanceV1 {
            manifest_root: hex_encode(&self.manifest_root),
            manifest_sha256: sha256_hex(&self.manifest_bytes),
            manifest_size: self.manifest_bytes.len() as u64,
            file_count: self.file_count,
            dir_count: self.dir_count,
            inode_count: self.inode_count,
            drop_count: self.drop_count,
            slab_count: self.slab_count,
            slab_bytes: self.slab_bytes,
            profile: self.profile.clone(),
            reproducible_build: self.recipe.clone(),
            source_inputs: self.source_inputs.clone(),
        }
    }

    /// in-toto statement with predicateType
    /// [`PREDICATE_TYPE_IMAGE_PROVENANCE_V1`].
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError`] if serialization fails.
    pub fn image_statement(&self) -> Result<Statement, ProvenanceError> {
        Statement::new(
            vec![self.subject()],
            PREDICATE_TYPE_IMAGE_PROVENANCE_V1,
            &self.image_provenance(),
        )
    }

    /// SLSA Provenance v1 statement for the image: `buildType`
    /// [`BUILD_TYPE_LIMNI_IMAGE_V1`], `externalParameters` equal to the
    /// image provenance predicate, `resolvedDependencies` equal to the
    /// source inputs.
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] when `builder.id` is empty,
    /// or if serialization fails.
    pub fn slsa_statement(
        &self,
        builder: &Builder,
        metadata: Option<RunMetadata>,
    ) -> Result<Statement, ProvenanceError> {
        if builder.id.is_empty() {
            return Err(ProvenanceError::Invalid(
                "SLSA runDetails.builder.id must not be empty".into(),
            ));
        }
        let external_parameters = serde_json::to_value(self.image_provenance())?;
        let predicate = SlsaProvenanceV1 {
            build_definition: BuildDefinition {
                build_type: BUILD_TYPE_LIMNI_IMAGE_V1.to_string(),
                external_parameters,
                internal_parameters: None,
                resolved_dependencies: self.source_inputs.clone(),
            },
            run_details: RunDetails {
                builder: builder.clone(),
                metadata,
                byproducts: Vec::new(),
            },
        };
        Statement::new(
            vec![self.subject()],
            PREDICATE_TYPE_SLSA_PROVENANCE_V1,
            &predicate,
        )
    }
}

/// SLSA `externalParameters` for a LimniFS release build
/// (`BUILD_TYPE_LIMNI_RELEASE_V1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseExternalParameters {
    /// Release tag (e.g. `limni-v0.4.15`).
    pub tag: String,
    /// Release version (e.g. `0.4.15`).
    pub version: String,
    /// Source commit SHA, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// Reproducible-build recipe.
    pub recipe: ReproducibleBuildRecipe,
    /// Reproducibility signal (mirrors the SLSA `buildReproduced`
    /// convention): `Some(true)` when two independent rebuilds were
    /// byte-identical, `Some(false)` when they differed (explained in
    /// `reproducibility_diff`), `None` when no comparison was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_reproduced: Option<bool>,
    /// Explanation of a reproducibility difference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reproducibility_diff: Option<String>,
}

/// Inputs for building the release SLSA provenance statement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReleaseProvenanceInputs {
    /// Release tag.
    pub tag: String,
    /// Release version.
    pub version: String,
    /// Source commit SHA.
    pub commit: Option<String>,
    /// Reproducible-build recipe.
    pub recipe: ReproducibleBuildRecipe,
    /// Builder identity (non-empty `id`).
    pub builder: Builder,
    /// Optional invocation metadata.
    pub metadata: Option<RunMetadata>,
    /// Resolved source/tool dependencies.
    pub resolved_dependencies: Vec<ResourceDescriptor>,
    /// Optional byproducts (e.g. SBOM descriptors).
    pub byproducts: Vec<ResourceDescriptor>,
    /// Two-rebuild comparison result.
    pub build_reproduced: Option<bool>,
    /// Explanation when `build_reproduced` is `Some(false)`.
    pub reproducibility_diff: Option<String>,
}

/// Build the SLSA Provenance v1 statement for a set of release
/// artifacts (`buildType` [`BUILD_TYPE_LIMNI_RELEASE_V1`]).
///
/// # Errors
///
/// Returns [`ProvenanceError::Invalid`] when there are no subjects, the
/// tag/version is empty, `builder.id` is empty, or serialization fails.
pub fn build_release_slsa_statement(
    subjects: &[Subject],
    inputs: &ReleaseProvenanceInputs,
) -> Result<Statement, ProvenanceError> {
    if subjects.is_empty() {
        return Err(ProvenanceError::Invalid(
            "release statement needs at least one subject".into(),
        ));
    }
    if inputs.tag.is_empty() || inputs.version.is_empty() {
        return Err(ProvenanceError::Invalid(
            "release tag and version must not be empty".into(),
        ));
    }
    if inputs.builder.id.is_empty() {
        return Err(ProvenanceError::Invalid(
            "SLSA runDetails.builder.id must not be empty".into(),
        ));
    }
    let external_parameters = serde_json::to_value(ReleaseExternalParameters {
        tag: inputs.tag.clone(),
        version: inputs.version.clone(),
        commit: inputs.commit.clone(),
        recipe: inputs.recipe.clone(),
        build_reproduced: inputs.build_reproduced,
        reproducibility_diff: inputs.reproducibility_diff.clone(),
    })?;
    let predicate = SlsaProvenanceV1 {
        build_definition: BuildDefinition {
            build_type: BUILD_TYPE_LIMNI_RELEASE_V1.to_string(),
            external_parameters,
            internal_parameters: None,
            resolved_dependencies: inputs.resolved_dependencies.clone(),
        },
        run_details: RunDetails {
            builder: inputs.builder.clone(),
            metadata: inputs.metadata.clone(),
            byproducts: inputs.byproducts.clone(),
        },
    };
    let mut statement = Statement::new(
        subjects.to_vec(),
        PREDICATE_TYPE_SLSA_PROVENANCE_V1,
        &predicate,
    )?;
    statement.validate()?;
    Ok(statement)
}

/// One artifact's two-rebuild comparison result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RebuildComparison {
    /// Artifact name (subject name).
    pub name: String,
    /// Digest set of the first build.
    pub first_build: BTreeMap<String, String>,
    /// Digest set of the second build.
    pub second_build: BTreeMap<String, String>,
    /// True when the two builds were byte-identical.
    pub identical: bool,
}

/// Compare two independent builds of the same artifact.
#[must_use]
pub fn compare_rebuilds(name: impl Into<String>, first: &[u8], second: &[u8]) -> RebuildComparison {
    RebuildComparison {
        name: name.into(),
        first_build: digest_set(first),
        second_build: digest_set(second),
        identical: first == second,
    }
}

/// Reproducible-build attestation predicate v1
/// (`https://limnifs.org/attestation/reproducible-build/v1`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReproducibleBuildAttestationV1 {
    /// The pinned recipe (`SOURCE_DATE_EPOCH`, profile, tool).
    pub recipe: ReproducibleBuildRecipe,
    /// True when every recorded comparison was byte-identical.
    pub reproduced: bool,
    /// Per-artifact two-rebuild comparisons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rebuilds: Vec<RebuildComparison>,
    /// Explanation when `reproduced` is false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_explanation: Option<String>,
}

/// Build an in-toto statement carrying a reproducible-build
/// attestation over `subjects`.
///
/// `reproduced` is true iff at least one comparison is recorded and
/// every comparison is byte-identical.
///
/// # Errors
///
/// Returns [`ProvenanceError::Invalid`] when `subject` is empty or
/// serialization fails.
pub fn build_reproducible_build_statement(
    subjects: Vec<Subject>,
    recipe: &ReproducibleBuildRecipe,
    rebuilds: Vec<RebuildComparison>,
    diff_explanation: Option<String>,
) -> Result<Statement, ProvenanceError> {
    if subjects.is_empty() {
        return Err(ProvenanceError::Invalid(
            "reproducible-build statement needs at least one subject".into(),
        ));
    }
    let reproduced = !rebuilds.is_empty() && rebuilds.iter().all(|comparison| comparison.identical);
    let predicate = ReproducibleBuildAttestationV1 {
        recipe: recipe.clone(),
        reproduced,
        rebuilds,
        diff_explanation,
    };
    let statement = Statement::new(subjects, PREDICATE_TYPE_REPRODUCIBLE_BUILD_V1, &predicate)?;
    statement.validate()?;
    Ok(statement)
}

// ---------------------------------------------------------------------------
// Sigstore bundle JSON (https://github.com/sigstore/protobuf-specs)
// ---------------------------------------------------------------------------

/// Sigstore bundle JSON, DSSE content.
///
/// Field names follow the Sigstore protobuf JSON mapping
/// (`mediaType`, `verificationMaterial`, `dsseEnvelope`,
/// `messageSignature`); unknown fields are preserved in `extra` for
/// round-tripping external bundles.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigstoreJsonBundle {
    /// Bundle media type ([`SIGSTORE_BUNDLE_MEDIA_TYPE_V03`] on emit).
    pub media_type: String,
    /// Verification material (key id/hint, certificate, tlog entries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_material: Option<VerificationMaterial>,
    /// Detached message signature content (not supported for verify).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_signature: Option<MessageSignature>,
    /// DSSE envelope content (the in-toto attestation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dsse_envelope: Option<DsseEnvelope>,
    /// Unknown top-level fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl SigstoreJsonBundle {
    /// Deterministic pretty-printed JSON with a trailing newline.
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] if serialization fails.
    pub fn to_json(&self) -> Result<String, ProvenanceError> {
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|e| ProvenanceError::Invalid(format!("bundle JSON: {e}")))?;
        text.push('\n');
        Ok(text)
    }

    /// Parse a Sigstore bundle JSON document.
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] on malformed JSON.
    pub fn from_json(text: &str) -> Result<Self, ProvenanceError> {
        serde_json::from_str(text)
            .map_err(|e| ProvenanceError::Invalid(format!("bundle JSON: {e}")))
    }

    /// Decode and parse the DSSE payload as an in-toto statement
    /// (without verifying the signature).
    ///
    /// # Errors
    ///
    /// Returns [`ProvenanceError::Invalid`] when the bundle has no DSSE
    /// envelope, the payload is not base64, or the statement JSON is
    /// malformed.
    pub fn statement_payload(&self) -> Result<Statement, ProvenanceError> {
        let envelope = self.dsse_envelope.as_ref().ok_or_else(|| {
            ProvenanceError::Invalid("sigstore bundle: missing dsseEnvelope".into())
        })?;
        let payload = base64_decode(&envelope.payload)?;
        Statement::from_json_bytes(&payload)
    }
}

/// Sigstore `VerificationMaterial`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationMaterial {
    /// Key-based verification: key id/hint (the verifier supplies the
    /// public key out of band).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<PublicKeyIdentifier>,
    /// Keyless (Fulcio) certificate — parsed, rejected on verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Certificate>,
    /// Keyless (Fulcio) certificate chain — parsed, rejected on verify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x509_certificate_chain: Option<X509CertificateChain>,
    /// Transparency-log entries — parsed/preserved, never verified offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tlog_entries: Option<Vec<TransparencyLogEntry>>,
    /// Timestamp verification data — preserved verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_verification_data: Option<serde_json::Value>,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `PublicKeyIdentifier`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyIdentifier {
    /// Key id / hint (advisory; `limni` emits [`signing_key_id`]).
    #[serde(default)]
    pub hint: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `X509CertificateChain`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X509CertificateChain {
    /// DER certificate bytes (base64 `rawBytes`).
    #[serde(default)]
    pub certificates: Vec<X509Certificate>,
}

/// One `X509Certificate` (`rawBytes`, base64 DER).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X509Certificate {
    /// Base64 DER certificate bytes.
    #[serde(default)]
    pub raw_bytes: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore keyless `Certificate` (`rawBytes`, base64 DER).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Certificate {
    /// Base64 DER certificate bytes.
    #[serde(default)]
    pub raw_bytes: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `MessageSignature` (detached blob content; parsed, not verified).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageSignature {
    /// Digest of the signed message.
    pub message_digest: MessageDigest,
    /// Base64 signature bytes.
    pub signature: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `MessageDigest` (`algorithm` name + base64 `digest`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageDigest {
    /// Hash algorithm name (e.g. `SHA2_256`).
    pub algorithm: String,
    /// Base64 digest bytes.
    pub digest: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `TransparencyLogEntry`.
///
/// Only parsed and preserved: offline Rekor inclusion/checkpoint
/// verification is not implemented here (see module docs). Integer-like
/// fields are kept as JSON values so both the protojson form (decimal
/// strings) and plain JSON numbers round-trip verbatim.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransparencyLogEntry {
    /// Log index (`logIndex`, decimal string or number).
    #[serde(default)]
    pub log_index: serde_json::Value,
    /// Transparency log id (`logId.keyId`, base64).
    #[serde(default)]
    pub log_id: LogId,
    /// Entry kind/version (`kindVersion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_version: Option<KindVersion>,
    /// Integrated time (`integratedTime`, RFC 3339 string or decimal
    /// seconds string/number).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrated_time: Option<serde_json::Value>,
    /// Signed entry timestamp (`inclusionPromise`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_promise: Option<InclusionPromise>,
    /// Merkle inclusion proof (`inclusionProof`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion_proof: Option<InclusionProof>,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TransparencyLogEntry {
    /// `logIndex` as an integer, accepting a JSON number or decimal string.
    #[must_use]
    pub fn log_index_u64(&self) -> Option<u64> {
        json_u64(&self.log_index)
    }

    /// `integratedTime` as Unix seconds, accepting a number, a decimal
    /// string, or an RFC 3339 UTC timestamp string.
    #[must_use]
    pub fn integrated_time_unix(&self) -> Option<u64> {
        let value = self.integrated_time.as_ref()?;
        if let Some(seconds) = json_u64(value) {
            return Some(seconds);
        }
        value.as_str().and_then(unix_from_rfc3339)
    }
}

/// Sigstore `LogId`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogId {
    /// Base64 log public-key id.
    #[serde(default)]
    pub key_id: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `KindVersion`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KindVersion {
    /// Entry kind (e.g. `dsse`).
    #[serde(default)]
    pub kind: String,
    /// Entry schema version.
    #[serde(default)]
    pub version: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `InclusionPromise`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InclusionPromise {
    /// Base64 signed entry timestamp.
    #[serde(default)]
    pub signed_entry_timestamp: String,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Sigstore `InclusionProof`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InclusionProof {
    /// Leaf log index.
    #[serde(default)]
    pub log_index: serde_json::Value,
    /// Base64 Merkle root hash.
    #[serde(default)]
    pub root_hash: String,
    /// Base64 audit path hashes.
    #[serde(default)]
    pub hashes: Vec<String>,
    /// Tree size at the proof.
    #[serde(default)]
    pub tree_size: serde_json::Value,
    /// Checkpoint (message `{envelope}` or bare string, kept verbatim).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<serde_json::Value>,
    /// Unknown fields, preserved verbatim.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

fn json_u64(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(number) => number.as_u64(),
        serde_json::Value::String(text) => text.trim().parse::<u64>().ok(),
        _ => None,
    }
}

/// Parse a UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into
/// Unix seconds. Offsets other than `Z` are rejected.
fn unix_from_rfc3339(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = text.get(0..4)?.parse().ok()?;
    let month: u32 = text.get(5..7)?.parse().ok()?;
    let day: u32 = text.get(8..10)?.parse().ok()?;
    let hour: u32 = text.get(11..13)?.parse().ok()?;
    let minute: u32 = text.get(14..16)?.parse().ok()?;
    let second: u32 = text.get(17..19)?.parse().ok()?;
    let mut rest = text.get(19..)?;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = fraction.get(digits..)?;
    }
    if rest != "Z" {
        return None;
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    Some(
        u64::try_from(days).ok()? * 86_400
            + u64::from(hour) * 3_600
            + u64::from(minute) * 60
            + u64::from(second),
    )
}

/// Days since 1970-01-01 for a proleptic Gregorian date
/// (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let yoe = year - era * 400;
    let month = i64::from(month);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------
// Key id + signing
// ---------------------------------------------------------------------------

/// Stable signing-key identifier used as the Sigstore
/// `verificationMaterial.publicKey.hint`:
/// `<Scheme>:<sha256 hex of raw public key bytes>`. The DSSE signature
/// `keyid` is left empty on emit for `cosign` / sigstore-go
/// interoperability (see the module docs).
#[must_use]
pub fn signing_key_id(scheme: SignScheme, public_key: &[u8]) -> String {
    format!("{}:{}", scheme.name(), sha256_hex(public_key))
}

/// Sign `statement` into a Sigstore bundle JSON (media type v0.3)
/// carrying a DSSE envelope.
///
/// The key is the PEM-encoded Ed25519 or ML-DSA private key accepted by
/// [`crate::signing::sign_manifest_with_key_pem`]; the scheme comes
/// from the PEM label. Signing is deterministic for both schemes.
///
/// # Errors
///
/// Returns [`ProvenanceError`] on an invalid statement or key, or a
/// signing failure (including an ML-DSA key without the
/// `signing-mldsa` feature).
pub fn sign_statement_with_key_pem(
    statement: &Statement,
    private_key_pem: &str,
) -> Result<SigstoreJsonBundle, ProvenanceError> {
    statement.validate()?;
    let payload = statement.to_json_bytes()?;
    let pae = dsse_pae(DSSE_PAYLOAD_TYPE_IN_TOTO, &payload);
    let (scheme, public_key, signature) = sign_message_with_key_pem(private_key_pem, &pae)?;
    let key_id = signing_key_id(scheme, &public_key);
    Ok(SigstoreJsonBundle {
        media_type: SIGSTORE_BUNDLE_MEDIA_TYPE_V03.to_string(),
        verification_material: Some(VerificationMaterial {
            public_key: Some(PublicKeyIdentifier {
                hint: key_id,
                extra: BTreeMap::new(),
            }),
            ..VerificationMaterial::default()
        }),
        message_signature: None,
        dsse_envelope: Some(DsseEnvelope {
            payload: base64_encode(&payload),
            payload_type: DSSE_PAYLOAD_TYPE_IN_TOTO.to_string(),
            signatures: vec![DsseSignature {
                sig: base64_encode(&signature),
                // Empty on emit: cosign/sigstore-go select signatures by
                // keyid and skip a non-empty keyid that does not match
                // their key id. The key id lives in publicKey.hint.
                keyid: String::new(),
            }],
        }),
        extra: BTreeMap::new(),
    })
}

/// Sign `statement` with `private_key_pem` and return the bundle JSON
/// text ([`SigstoreJsonBundle::to_json`]).
///
/// # Errors
///
/// Returns [`ProvenanceError`] on an invalid statement, key, or
/// signing failure.
pub fn sign_statement_to_json(
    statement: &Statement,
    private_key_pem: &str,
) -> Result<String, ProvenanceError> {
    sign_statement_with_key_pem(statement, private_key_pem)?.to_json()
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Verification policy for [`verify_dsse_bundle`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VerifyOptions {
    /// Require the in-toto `predicateType` to equal this URI.
    pub expected_predicate_type: Option<String>,
    /// Require a transparency-log entry. Offline Rekor
    /// inclusion/checkpoint verification is not implemented, so this
    /// fails closed with [`ProvenanceError::Unsupported`] rather than
    /// accepting an unverified log claim.
    pub require_tlog: bool,
}

/// Summary of an offline-verified Sigstore-format DSSE bundle.
#[derive(Clone, Debug, PartialEq)]
pub struct VerifiedAttestation {
    /// Signature scheme of the verifying key.
    pub scheme: SignScheme,
    /// Verifying key id ([`signing_key_id`]).
    pub key_id: String,
    /// `verificationMaterial.publicKey.hint` (advisory; echoed).
    pub key_hint: Option<String>,
    /// The statement's `predicateType`.
    pub predicate_type: String,
    /// Number of subjects in the statement.
    pub subject_count: usize,
    /// Number of `tlogEntries` present in the bundle.
    pub tlog_entries: usize,
    /// Always `false`: offline Rekor verification is not implemented;
    /// parsed tlog entries are never trusted.
    pub tlog_verified: bool,
    /// The verified in-toto statement.
    pub statement: Statement,
}

/// True when `media_type` is one of the Sigstore bundle media types
/// this module emits or accepts (v0.1, v0.2, or v0.3).
#[must_use]
pub fn is_known_bundle_media_type(media_type: &str) -> bool {
    matches!(
        media_type,
        SIGSTORE_BUNDLE_MEDIA_TYPE_V01
            | SIGSTORE_BUNDLE_MEDIA_TYPE_V02
            | SIGSTORE_BUNDLE_MEDIA_TYPE_V03
    )
}

/// Verify a Sigstore-format DSSE bundle offline against a public key
/// (Ed25519 SPKI PEM or scheme-tagged ML-DSA PEM).
///
/// Checks: media type; verification material is key-based (keyless
/// certificate material is rejected as [`ProvenanceError::Unsupported`]);
/// DSSE `payloadType` is in-toto; a DSSE signature whose `keyid` is empty
/// or equals the verifying key's id verifies the PAE over the payload;
/// the payload parses as a valid in-toto Statement v1; and the
/// predicateType matches `options.expected_predicate_type` when set.
///
/// `tlogEntries` are counted but never verified (`tlog_verified` is
/// always `false`); `options.require_tlog` fails closed.
///
/// # Errors
///
/// Returns [`ProvenanceError::Unsupported`] for keyless certificate
/// material, `messageSignature` bundles, or `require_tlog`;
/// [`ProvenanceError::Mismatch`] for a wrong predicateType;
/// [`ProvenanceError::Crypto`] when no signature verifies; and
/// [`ProvenanceError::Invalid`] for malformed bundles/statements.
pub fn verify_dsse_bundle(
    bundle: &SigstoreJsonBundle,
    public_key_pem: &str,
    options: &VerifyOptions,
) -> Result<VerifiedAttestation, ProvenanceError> {
    if !is_known_bundle_media_type(&bundle.media_type) {
        return Err(ProvenanceError::Unsupported(format!(
            "Sigstore bundle mediaType {:?} is not supported (expected v0.1, v0.2, or v0.3)",
            bundle.media_type
        )));
    }
    let material = bundle.verification_material.as_ref().ok_or_else(|| {
        ProvenanceError::Invalid("sigstore bundle: missing verificationMaterial".into())
    })?;
    if material.certificate.is_some() || material.x509_certificate_chain.is_some() {
        return Err(ProvenanceError::Unsupported(
            "Sigstore keyless (Fulcio/OIDC certificate) verification is not supported: \
             this verifier is offline and key-based — pass a public key"
                .into(),
        ));
    }
    let public_key = material.public_key.as_ref().ok_or_else(|| {
        ProvenanceError::Invalid("sigstore bundle: missing verificationMaterial.publicKey".into())
    })?;
    let envelope = match (&bundle.dsse_envelope, &bundle.message_signature) {
        (Some(envelope), _) => envelope,
        (None, Some(_)) => {
            return Err(ProvenanceError::Unsupported(
                "Sigstore messageSignature (detached blob) bundles are not supported; \
                 expected a DSSE in-toto statement"
                    .into(),
            ))
        }
        (None, None) => {
            return Err(ProvenanceError::Invalid(
                "sigstore bundle: missing dsseEnvelope".into(),
            ))
        }
    };
    if envelope.payload_type != DSSE_PAYLOAD_TYPE_IN_TOTO {
        return Err(ProvenanceError::Unsupported(format!(
            "DSSE payloadType {:?} is not {DSSE_PAYLOAD_TYPE_IN_TOTO:?}",
            envelope.payload_type
        )));
    }
    let tlog_entries = material.tlog_entries.as_ref().map_or(0, Vec::len);
    if options.require_tlog {
        if tlog_entries == 0 {
            return Err(ProvenanceError::Mismatch(
                "policy requires a transparency-log entry; bundle has none".into(),
            ));
        }
        return Err(ProvenanceError::Unsupported(
            "offline Rekor transparency-log verification is not implemented; \
             cannot satisfy require_tlog"
                .into(),
        ));
    }

    let key = decode_public_key_pem(public_key_pem)?;
    let expected_key_id = signing_key_id(key.scheme, &key.bytes);
    let payload = base64_decode(&envelope.payload)?;
    let pae = dsse_pae(&envelope.payload_type, &payload);

    let mut verified = false;
    let mut last_error: Option<String> = None;
    for signature in &envelope.signatures {
        if !signature.keyid.is_empty() && signature.keyid != expected_key_id {
            last_error = Some(format!(
                "signature keyid {:?} does not match verifying key id {:?}",
                signature.keyid, expected_key_id
            ));
            continue;
        }
        let sig_bytes = base64_decode(&signature.sig)?;
        match verify_message_signature(key.scheme, &key.bytes, &pae, &sig_bytes) {
            Ok(()) => {
                verified = true;
                break;
            }
            Err(error) => last_error = Some(error.to_string()),
        }
    }
    if !verified {
        let reason = last_error.unwrap_or_else(|| {
            if envelope.signatures.is_empty() {
                "DSSE envelope has no signatures".into()
            } else {
                "no DSSE signature verifies under the supplied public key".into()
            }
        });
        return Err(ProvenanceError::Crypto(format!(
            "sigstore verify: {reason}"
        )));
    }

    let statement = Statement::from_json_bytes(&payload)?;
    if let Some(expected) = &options.expected_predicate_type {
        if &statement.predicate_type != expected {
            return Err(ProvenanceError::Mismatch(format!(
                "predicateType {:?} does not match expected {:?}",
                statement.predicate_type, expected
            )));
        }
    }
    Ok(VerifiedAttestation {
        scheme: key.scheme,
        key_id: expected_key_id,
        key_hint: (!public_key.hint.is_empty()).then(|| public_key.hint.clone()),
        predicate_type: statement.predicate_type.clone(),
        subject_count: statement.subject.len(),
        tlog_entries,
        tlog_verified: false,
        statement,
    })
}

/// Parse `bundle_json` and verify it with [`verify_dsse_bundle`].
///
/// # Errors
///
/// As [`verify_dsse_bundle`], plus [`ProvenanceError::Invalid`] for
/// malformed bundle JSON.
pub fn verify_dsse_bundle_json(
    bundle_json: &str,
    public_key_pem: &str,
    options: &VerifyOptions,
) -> Result<VerifiedAttestation, ProvenanceError> {
    let bundle = SigstoreJsonBundle::from_json(bundle_json)?;
    verify_dsse_bundle(&bundle, public_key_pem, options)
}

// ---------------------------------------------------------------------------
// Subject / manifest-root binding checks
// ---------------------------------------------------------------------------

/// Check that `statement.subject` contains a subject whose digest set
/// matches `bytes`.
///
/// Subject selection: subjects whose `name` equals `subject_name` are
/// preferred; when none matches by name and the statement has exactly
/// one subject, that subject is used. The `sha256` digest is required
/// and must equal `SHA-256(bytes)`; `blake3`, when present, must equal
/// `BLAKE3(bytes)`; other algorithms are not checked.
///
/// # Errors
///
/// Returns [`ProvenanceError::Mismatch`] when no subject matches.
pub fn verify_subject_bytes(
    statement: &Statement,
    subject_name: Option<&str>,
    bytes: &[u8],
) -> Result<Subject, ProvenanceError> {
    let sha256 = sha256_hex(bytes);
    let blake3 = blake3_hex(bytes);
    let matches = |subject: &Subject| -> bool {
        let Some(got_sha) = subject.digest.get("sha256") else {
            return false;
        };
        if !got_sha.eq_ignore_ascii_case(&sha256) {
            return false;
        }
        match subject.digest.get("blake3") {
            Some(got_blake3) => got_blake3.eq_ignore_ascii_case(&blake3),
            None => true,
        }
    };
    let named: Vec<&Subject> = match subject_name {
        Some(name) => statement
            .subject
            .iter()
            .filter(|subject| subject.name == name)
            .collect(),
        None => statement.subject.iter().collect(),
    };
    let candidates: Vec<&Subject> =
        if named.is_empty() && subject_name.is_some() && statement.subject.len() == 1 {
            statement.subject.iter().collect()
        } else {
            named
        };
    if let Some(found) = candidates.iter().find(|subject| matches(subject)) {
        return Ok((*found).clone());
    }
    Err(ProvenanceError::Mismatch(format!(
        "statement subject does not match the supplied bytes (expected sha256 {sha256})"
    )))
}

/// Extract the LimniFS `ManifestRoot` (hex) a LimniFS provenance
/// statement binds, when its predicate carries one.
///
/// Reads `predicate.manifestRoot` from
/// [`PREDICATE_TYPE_IMAGE_PROVENANCE_V1`] and
/// `predicate.buildDefinition.externalParameters.manifestRoot` from
/// [`PREDICATE_TYPE_SLSA_PROVENANCE_V1`] (the image build type).
#[must_use]
pub fn statement_manifest_root(statement: &Statement) -> Option<&str> {
    match statement.predicate_type.as_str() {
        PREDICATE_TYPE_IMAGE_PROVENANCE_V1 => statement
            .predicate
            .get("manifestRoot")
            .and_then(serde_json::Value::as_str),
        PREDICATE_TYPE_SLSA_PROVENANCE_V1 => statement
            .predicate
            .get("buildDefinition")?
            .get("externalParameters")?
            .get("manifestRoot")
            .and_then(serde_json::Value::as_str),
        _ => None,
    }
}

/// Verify an in-toto statement against a `.lim` image: the subject
/// digest must match `image_bytes`, and the predicate must bind the
/// image's recomputed `ManifestRoot`.
///
/// # Errors
///
/// Returns [`ProvenanceError::Mismatch`] when the subject digest or the
/// recorded ManifestRoot does not match, or when the predicate binds no
/// ManifestRoot at all.
pub fn verify_image_statement(
    statement: &Statement,
    image_name: Option<&str>,
    image_bytes: &[u8],
    manifest_root: &[u8; 32],
) -> Result<Subject, ProvenanceError> {
    let subject = verify_subject_bytes(statement, image_name, image_bytes)?;
    let recorded = statement_manifest_root(statement).ok_or_else(|| {
        ProvenanceError::Mismatch(format!(
            "predicateType {:?} does not bind a LimniFS manifestRoot",
            statement.predicate_type
        ))
    })?;
    let actual = hex_encode(manifest_root);
    if !recorded.eq_ignore_ascii_case(&actual) {
        return Err(ProvenanceError::Mismatch(format!(
            "predicate manifestRoot {recorded:?} does not match the image's recomputed ManifestRoot {actual:?}"
        )));
    }
    Ok(subject)
}

// ---------------------------------------------------------------------------
// Digests
// ---------------------------------------------------------------------------

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex_encode(&Sha256::digest(bytes))
}

/// Digest set with `sha256` and `blake3` (lowercase hex), sorted.
fn digest_set(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut set = BTreeMap::new();
    set.insert("blake3".to_string(), blake3_hex(bytes));
    set.insert("sha256".to_string(), sha256_hex(bytes));
    set
}

/// Lowercase hex BLAKE3 of `bytes`.
#[must_use]
pub fn blake3_hex(bytes: &[u8]) -> String {
    hex_encode(blake3::hash(bytes).as_bytes())
}

fn hex_encode(bytes: &[u8]) -> String {
    crate::serde_hex::encode(bytes)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::{
        encode_private_key_pem, encode_public_key_pem, SignScheme, SigningKeyPair,
    };

    const ED_SEED: [u8; 32] = [0x22; 32];
    const ROOT: [u8; 32] = [0x42; 32];

    fn ed_keys() -> (String, String) {
        let keypair = SigningKeyPair::from_bytes(ED_SEED);
        let private = encode_private_key_pem(SignScheme::Ed25519, &ED_SEED).expect("private");
        let public =
            encode_public_key_pem(SignScheme::Ed25519, keypair.public().as_bytes()).expect("pub");
        (private, public)
    }

    fn sample_recipe() -> ReproducibleBuildRecipe {
        let mut recipe = ReproducibleBuildRecipe::new(RECIPE_TYPE_LIMNI_IMAGE_V1);
        recipe.source_date_epoch = Some(1_700_000_000);
        recipe.metadata_normalized = Some(true);
        recipe.profile = Some("balanced".into());
        recipe.command = Some("limni limn <source> <output> --profile balanced".into());
        recipe.tool = Some(ToolIdentity {
            name: "limni".into(),
            version: "0.4.15".into(),
        });
        recipe
    }

    fn sample_image_inputs() -> ImageProvenanceInputs {
        let manifest_bytes = b"lim manifest bytes".to_vec();
        let root = ROOT;
        let mut inputs =
            ImageProvenanceInputs::new("image.lim", manifest_bytes, root, sample_recipe());
        inputs.file_count = Some(12);
        inputs.dir_count = Some(3);
        inputs.inode_count = Some(15);
        inputs.drop_count = Some(9);
        inputs.slab_count = Some(2);
        inputs.slab_bytes = Some(4096);
        inputs.profile = Some("balanced".into());
        inputs.source_inputs = vec![ResourceDescriptor::with_digest(
            "git+https://github.com/limnifs/limnifs",
            "gitCommit",
            "0123456789abcdef0123456789abcdef01234567",
        )];
        inputs
    }

    #[test]
    fn base64_round_trips_and_rejects_garbage() {
        for len in 0..64 {
            let bytes: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + 11) % 256).unwrap())
                .collect();
            let encoded = base64_encode(&bytes);
            assert_eq!(base64_decode(&encoded).expect("decode"), bytes, "len {len}");
            let unpadded = encoded.trim_end_matches('=');
            assert_eq!(
                base64_decode(unpadded).expect("unpadded"),
                bytes,
                "len {len}"
            );
        }
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert!(base64_decode("aGVsbG8*").is_err());
        assert!(base64_decode("a").is_err());
        assert!(base64_decode("aGVsbG8==").is_err());
        assert!(base64_decode("====").is_err());
    }

    #[test]
    fn dsse_pae_matches_spec_vector() {
        // Test vector from the DSSE specification.
        let pae = dsse_pae("http://example.com/HelloWorld", b"hello world");
        assert_eq!(
            String::from_utf8(pae).unwrap(),
            "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
        let empty = dsse_pae("application/vnd.in-toto+json", b"");
        assert_eq!(
            String::from_utf8(empty).unwrap(),
            "DSSEv1 28 application/vnd.in-toto+json 0 "
        );
    }

    #[test]
    fn signing_key_id_is_scheme_and_digest_prefixed() {
        let id = signing_key_id(SignScheme::Ed25519, &[0xAA; 32]);
        assert!(id.starts_with("Ed25519:"));
        assert_eq!(id.len(), "Ed25519:".len() + 64);
        let id65 = signing_key_id(SignScheme::MlDsa65, &[0xAA; 32]);
        assert!(id65.starts_with("ML-DSA-65:"));
        assert_ne!(id, id65);
    }

    #[test]
    fn image_provenance_bundle_round_trips_and_is_deterministic() {
        let (private, public) = ed_keys();
        let inputs = sample_image_inputs();
        let statement = inputs.image_statement().expect("statement");
        statement.validate().expect("valid statement");
        assert_eq!(statement.type_, IN_TOTO_STATEMENT_TYPE_V1);
        assert_eq!(statement.predicate_type, PREDICATE_TYPE_IMAGE_PROVENANCE_V1);
        assert_eq!(statement.subject.len(), 1);
        assert_eq!(statement.subject[0].name, "image.lim");
        assert_eq!(
            statement.subject[0].digest.get("sha256").unwrap(),
            &sha256_hex(&inputs.manifest_bytes)
        );

        let bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");
        assert_eq!(bundle.media_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);
        let envelope = bundle.dsse_envelope.as_ref().expect("dsse");
        assert_eq!(envelope.payload_type, DSSE_PAYLOAD_TYPE_IN_TOTO);
        assert_eq!(envelope.signatures.len(), 1);
        let key = decode_public_key_pem(&public).expect("pub");
        let expected_id = signing_key_id(key.scheme, &key.bytes);
        assert!(
            envelope.signatures[0].keyid.is_empty(),
            "DSSE keyid is empty on emit (cosign/sigstore-go interop)"
        );
        assert_eq!(
            bundle
                .verification_material
                .as_ref()
                .unwrap()
                .public_key
                .as_ref()
                .unwrap()
                .hint,
            expected_id
        );

        // JSON text is deterministic and round-trips through parse.
        let json = bundle.to_json().expect("json");
        let second = sign_statement_to_json(&statement, &private).expect("sign again");
        assert_eq!(json, second, "bundle bytes must be deterministic");
        let parsed = SigstoreJsonBundle::from_json(&json).expect("parse");
        assert_eq!(parsed.to_json().expect("json2"), json);
        assert_eq!(parsed.statement_payload().expect("payload"), statement);

        // Verification succeeds offline with the public key.
        let verified =
            verify_dsse_bundle_json(&json, &public, &VerifyOptions::default()).expect("verify");
        assert_eq!(verified.scheme, SignScheme::Ed25519);
        assert_eq!(verified.key_id, expected_id);
        assert_eq!(verified.predicate_type, PREDICATE_TYPE_IMAGE_PROVENANCE_V1);
        assert_eq!(verified.subject_count, 1);
        assert_eq!(verified.tlog_entries, 0);
        assert!(!verified.tlog_verified);
        assert_eq!(verified.statement, statement);

        // Predicate fields.
        let predicate: ImageProvenanceV1 =
            serde_json::from_value(statement.predicate.clone()).expect("predicate");
        assert_eq!(predicate.manifest_root, hex_encode(&ROOT));
        assert_eq!(
            predicate.manifest_sha256,
            sha256_hex(&inputs.manifest_bytes)
        );
        assert_eq!(predicate.manifest_size, inputs.manifest_bytes.len() as u64);
        assert_eq!(predicate.file_count, Some(12));
        assert_eq!(predicate.profile.as_deref(), Some("balanced"));
        assert_eq!(
            predicate.reproducible_build.source_date_epoch,
            Some(1_700_000_000)
        );
        assert_eq!(predicate.source_inputs.len(), 1);

        // Subject + manifest root binding.
        verify_subject_bytes(&statement, Some("image.lim"), &inputs.manifest_bytes)
            .expect("subject");
        verify_image_statement(&statement, Some("image.lim"), &inputs.manifest_bytes, &ROOT)
            .expect("image binding");
    }

    #[test]
    fn verification_rejects_tampering_and_wrong_keys() {
        let (private, public) = ed_keys();
        let statement = sample_image_inputs().image_statement().expect("statement");
        let bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");
        let options = VerifyOptions::default();

        // 1. Tampered payload: re-encode the statement with a changed count.
        let mut tampered_bundle = bundle.clone();
        let mut tampered_statement = statement.clone();
        tampered_statement.predicate["fileCount"] = serde_json::json!(999);
        let payload = tampered_statement.to_json_bytes().expect("json");
        tampered_bundle.dsse_envelope.as_mut().unwrap().payload = base64_encode(&payload);
        assert!(matches!(
            verify_dsse_bundle(&tampered_bundle, &public, &options),
            Err(ProvenanceError::Crypto(_))
        ));

        // 2. Tampered signature bytes.
        let mut tampered_sig = bundle.clone();
        let sig = base64_decode(&tampered_sig.dsse_envelope.as_ref().unwrap().signatures[0].sig)
            .expect("sig");
        let mut bad_sig = sig.clone();
        bad_sig[0] ^= 0x01;
        tampered_sig.dsse_envelope.as_mut().unwrap().signatures[0].sig = base64_encode(&bad_sig);
        assert!(matches!(
            verify_dsse_bundle(&tampered_sig, &public, &options),
            Err(ProvenanceError::Crypto(_))
        ));

        // 3. Tampered DSSE keyid: no signature remains a candidate.
        let mut tampered_keyid = bundle.clone();
        tampered_keyid.dsse_envelope.as_mut().unwrap().signatures[0].keyid =
            "Ed25519:deadbeef".into();
        assert!(matches!(
            verify_dsse_bundle(&tampered_keyid, &public, &options),
            Err(ProvenanceError::Crypto(_))
        ));

        // 4. Wrong public key.
        let (_, other_public) = {
            let seed = [0x33u8; 32];
            let pair = SigningKeyPair::from_bytes(seed);
            (
                encode_private_key_pem(SignScheme::Ed25519, &seed).unwrap(),
                encode_public_key_pem(SignScheme::Ed25519, pair.public().as_bytes()).unwrap(),
            )
        };
        assert!(matches!(
            verify_dsse_bundle(&bundle, &other_public, &options),
            Err(ProvenanceError::Crypto(_))
        ));

        // 5. Expected predicateType mismatch.
        let wrong_type = VerifyOptions {
            expected_predicate_type: Some("https://example.com/other/v1".into()),
            ..VerifyOptions::default()
        };
        assert!(matches!(
            verify_dsse_bundle(&bundle, &public, &wrong_type),
            Err(ProvenanceError::Mismatch(_))
        ));

        // 6. Subject digest mismatch / manifest root mismatch.
        assert!(matches!(
            verify_subject_bytes(&statement, Some("image.lim"), b"different bytes"),
            Err(ProvenanceError::Mismatch(_))
        ));
        assert!(matches!(
            verify_image_statement(
                &statement,
                Some("image.lim"),
                &sample_image_inputs().manifest_bytes,
                &[0x55; 32]
            ),
            Err(ProvenanceError::Mismatch(_))
        ));
    }

    #[test]
    fn keyless_certificate_material_is_rejected_explicitly() {
        let (private, public) = ed_keys();
        let statement = sample_image_inputs().image_statement().expect("statement");
        let bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");

        let mut with_cert = bundle.clone();
        let material = with_cert.verification_material.as_mut().unwrap();
        material.public_key = None;
        material.certificate = Some(Certificate {
            raw_bytes: "MIIB".into(),
            extra: BTreeMap::new(),
        });
        let err = verify_dsse_bundle(&with_cert, &public, &VerifyOptions::default())
            .expect_err("keyless must be rejected");
        assert!(matches!(err, ProvenanceError::Unsupported(_)));
        assert!(err.to_string().contains("keyless"));

        let mut with_chain = bundle.clone();
        let material = with_chain.verification_material.as_mut().unwrap();
        material.public_key = None;
        material.x509_certificate_chain = Some(X509CertificateChain {
            certificates: vec![X509Certificate {
                raw_bytes: "MIIB".into(),
                extra: BTreeMap::new(),
            }],
        });
        let err = verify_dsse_bundle(&with_chain, &public, &VerifyOptions::default())
            .expect_err("certificate chain must be rejected");
        assert!(matches!(err, ProvenanceError::Unsupported(_)));

        // A certificate alongside a public key is still rejected: the
        // keyless identity claims cannot be verified here.
        let mut both = bundle;
        both.verification_material.as_mut().unwrap().certificate = Some(Certificate {
            raw_bytes: "MIIB".into(),
            extra: BTreeMap::new(),
        });
        assert!(matches!(
            verify_dsse_bundle(&both, &public, &VerifyOptions::default()),
            Err(ProvenanceError::Unsupported(_))
        ));
    }

    #[test]
    fn message_signature_bundles_are_unsupported() {
        let (private, public) = ed_keys();
        let statement = sample_image_inputs().image_statement().expect("statement");
        let mut bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");
        bundle.dsse_envelope = None;
        bundle.message_signature = Some(MessageSignature {
            message_digest: MessageDigest {
                algorithm: "SHA2_256".into(),
                digest: base64_encode(&[0x11; 32]),
                extra: BTreeMap::new(),
            },
            signature: base64_encode(&[0x22; 64]),
            extra: BTreeMap::new(),
        });
        let err = verify_dsse_bundle(&bundle, &public, &VerifyOptions::default())
            .expect_err("messageSignature unsupported");
        assert!(matches!(err, ProvenanceError::Unsupported(_)));
    }

    #[test]
    fn tlog_entries_round_trip_and_require_tlog_fails_closed() {
        let (private, public) = ed_keys();
        let statement = sample_image_inputs().image_statement().expect("statement");
        let mut bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");
        let entry_json = serde_json::json!({
            "logIndex": "26586660",
            "logId": { "keyId": "wNI9atQGlz+VWfO6LRygH4QUfY/IR/cmN4yWvyaKjfE=" },
            "kindVersion": { "kind": "dsse", "version": "0.0.1" },
            "integratedTime": "1683740019",
            "inclusionPromise": { "signedEntryTimestamp": "MEUCIQ" },
            "inclusionProof": {
                "logIndex": "26586660",
                "rootHash": "cm9vdA==",
                "treeSize": "26586661",
                "hashes": ["aGFzaA=="],
                "checkpoint": { "envelope": "rekor.sigstore.dev\n42\n" }
            }
        });
        let material = bundle.verification_material.as_mut().unwrap();
        material.tlog_entries = Some(vec![
            serde_json::from_value(entry_json.clone()).expect("tlog")
        ]);
        let parsed = SigstoreJsonBundle::from_json(&bundle.to_json().unwrap()).expect("parse");
        let entries = parsed
            .verification_material
            .as_ref()
            .unwrap()
            .tlog_entries
            .as_ref()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].log_index_u64(), Some(26_586_660));
        assert_eq!(entries[0].integrated_time_unix(), Some(1_683_740_019));
        // Round-trip preserves the tlog entry verbatim.
        let round_tripped: serde_json::Value = serde_json::to_value(entries).expect("value");
        assert_eq!(round_tripped[0], entry_json);

        // Normal verification accepts the bundle but never claims the
        // tlog entry is verified.
        let verified = verify_dsse_bundle(&parsed, &public, &VerifyOptions::default())
            .expect("verify without tlog policy");
        assert_eq!(verified.tlog_entries, 1);
        assert!(!verified.tlog_verified);

        // require_tlog fails closed.
        let require = VerifyOptions {
            require_tlog: true,
            ..VerifyOptions::default()
        };
        assert!(matches!(
            verify_dsse_bundle(&parsed, &public, &require),
            Err(ProvenanceError::Unsupported(_))
        ));

        // require_tlog with no entries fails as a policy mismatch.
        let no_tlog = sign_statement_with_key_pem(&statement, &private).expect("sign");
        assert!(matches!(
            verify_dsse_bundle(&no_tlog, &public, &require),
            Err(ProvenanceError::Mismatch(_))
        ));
    }

    #[test]
    fn rfc3339_integrated_time_parses() {
        assert_eq!(unix_from_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            unix_from_rfc3339("2023-05-10T14:53:39Z"),
            Some(1_683_730_419)
        );
        assert_eq!(
            unix_from_rfc3339("2023-05-10T14:53:39.123Z"),
            Some(1_683_730_419)
        );
        assert_eq!(unix_from_rfc3339("2023-05-10T14:53:39+02:00"), None);
        assert_eq!(unix_from_rfc3339("not a timestamp"), None);
    }

    #[test]
    fn slsa_image_statement_has_build_definition_and_dependencies() {
        let inputs = sample_image_inputs();
        let builder = Builder {
            id: "https://github.com/limnifs/limnifs/.github/workflows/release.yml".into(),
            version: BTreeMap::from([("limni".to_string(), "0.4.15".to_string())]),
            builder_dependencies: Vec::new(),
        };
        let metadata = RunMetadata {
            invocation_id: Some("run-123".into()),
            started_on: None,
            finished_on: None,
        };
        let statement = inputs
            .slsa_statement(&builder, Some(metadata))
            .expect("slsa statement");
        statement.validate().expect("valid");
        assert_eq!(statement.predicate_type, PREDICATE_TYPE_SLSA_PROVENANCE_V1);

        let slsa: SlsaProvenanceV1 =
            serde_json::from_value(statement.predicate.clone()).expect("predicate");
        assert_eq!(slsa.build_definition.build_type, BUILD_TYPE_LIMNI_IMAGE_V1);
        assert_eq!(
            slsa.build_definition.external_parameters["manifestRoot"],
            serde_json::Value::String(hex_encode(&ROOT))
        );
        assert_eq!(
            slsa.build_definition.external_parameters["reproducibleBuild"]["sourceDateEpoch"],
            serde_json::json!(1_700_000_000)
        );
        assert_eq!(slsa.build_definition.resolved_dependencies.len(), 1);
        assert_eq!(
            slsa.build_definition.resolved_dependencies[0].digest["gitCommit"],
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(
            slsa.run_details.builder.id,
            "https://github.com/limnifs/limnifs/.github/workflows/release.yml"
        );
        assert_eq!(
            slsa.run_details.metadata.unwrap().invocation_id.as_deref(),
            Some("run-123")
        );
        // SLSA predicate binds a ManifestRoot for verify_image_statement.
        let root = statement_manifest_root(&statement).expect("root");
        assert_eq!(root, hex_encode(&ROOT));
        verify_image_statement(&statement, Some("image.lim"), &inputs.manifest_bytes, &ROOT)
            .expect("image binding");

        // Empty builder id is rejected.
        let empty_builder = Builder::default();
        assert!(inputs.slsa_statement(&empty_builder, None).is_err());
    }

    #[test]
    fn release_slsa_statement_records_recipe_and_dependencies() {
        let subjects = vec![
            Subject::from_bytes("limni-v0.4.15-x86_64.tar.gz", b"tarball"),
            Subject::from_bytes("limni-v0.4.15.sha256", b"checksum"),
        ];
        let mut recipe = ReproducibleBuildRecipe::new(RECIPE_TYPE_LIMNI_RELEASE_V1);
        recipe.source_date_epoch = Some(1_733_000_000);
        recipe.command =
            Some("cargo build --release --locked --target <TARGET> --bin limni".into());
        recipe.tool = Some(ToolIdentity {
            name: "limni".into(),
            version: "0.4.15".into(),
        });
        let inputs = ReleaseProvenanceInputs {
            tag: "limni-v0.4.15".into(),
            version: "0.4.15".into(),
            commit: Some("0123456789abcdef0123456789abcdef01234567".into()),
            recipe,
            builder: Builder::new(
                "https://github.com/limnifs/limnifs/.github/workflows/release.yml",
            ),
            metadata: Some(RunMetadata {
                invocation_id: Some("12345".into()),
                started_on: None,
                finished_on: None,
            }),
            resolved_dependencies: vec![ResourceDescriptor::with_digest(
                "git+https://github.com/limnifs/limnifs",
                "gitCommit",
                "0123456789abcdef0123456789abcdef01234567",
            )],
            byproducts: vec![ResourceDescriptor {
                name: Some("sbom".into()),
                uri: None,
                digest: BTreeMap::from([("sha256".to_string(), sha256_hex(b"sbom"))]),
                media_type: Some("application/vnd.cyclonedx+json".into()),
                annotations: BTreeMap::new(),
            }],
            build_reproduced: Some(true),
            reproducibility_diff: None,
        };
        let statement =
            build_release_slsa_statement(&subjects, &inputs).expect("release statement");
        statement.validate().expect("valid");
        assert_eq!(statement.subject, subjects);
        let slsa: SlsaProvenanceV1 =
            serde_json::from_value(statement.predicate.clone()).expect("predicate");
        assert_eq!(
            slsa.build_definition.build_type,
            BUILD_TYPE_LIMNI_RELEASE_V1
        );
        let external: ReleaseExternalParameters =
            serde_json::from_value(slsa.build_definition.external_parameters.clone())
                .expect("external parameters");
        assert_eq!(external.tag, "limni-v0.4.15");
        assert_eq!(external.version, "0.4.15");
        assert_eq!(external.build_reproduced, Some(true));
        assert_eq!(external.recipe.source_date_epoch, Some(1_733_000_000));
        assert_eq!(slsa.run_details.byproducts.len(), 1);

        // Empty subjects rejected.
        assert!(build_release_slsa_statement(&[], &inputs).is_err());
    }

    #[test]
    fn reproducible_build_statement_tracks_byte_identity() {
        let recipe = sample_recipe();
        let subjects = vec![Subject::from_bytes("image.lim", b"same")];
        let equal = compare_rebuilds("image.lim", b"same", b"same");
        assert!(equal.identical);
        let statement =
            build_reproducible_build_statement(subjects.clone(), &recipe, vec![equal], None)
                .expect("statement");
        let predicate: ReproducibleBuildAttestationV1 =
            serde_json::from_value(statement.predicate.clone()).expect("predicate");
        assert!(predicate.reproduced);
        assert_eq!(predicate.rebuilds.len(), 1);
        assert_eq!(predicate.recipe.source_date_epoch, Some(1_700_000_000));

        let differ = compare_rebuilds("image.lim", b"first", b"second");
        assert!(!differ.identical);
        let statement = build_reproducible_build_statement(
            subjects,
            &recipe,
            vec![differ],
            Some("gzip header mtime differs".into()),
        )
        .expect("statement");
        let predicate: ReproducibleBuildAttestationV1 =
            serde_json::from_value(statement.predicate).expect("predicate");
        assert!(!predicate.reproduced);
        assert_eq!(
            predicate.diff_explanation.as_deref(),
            Some("gzip header mtime differs")
        );
        assert!(predicate.rebuilds[0].first_build.contains_key("sha256"));
        assert!(predicate.rebuilds[0].second_build.contains_key("blake3"));
    }

    #[test]
    fn statements_reject_malformed_shapes() {
        let inputs = sample_image_inputs();
        let mut statement = inputs.image_statement().expect("statement");
        // Bad _type.
        statement.type_ = "https://in-toto.io/Statement/v0.1".into();
        assert!(statement.validate().is_err());
        // Empty subject.
        let mut statement = inputs.image_statement().expect("statement");
        statement.subject.clear();
        assert!(statement.validate().is_err());
        // Non-hex digest.
        let mut statement = inputs.image_statement().expect("statement");
        statement.subject[0]
            .digest
            .insert("sha256".into(), "nothex".into());
        assert!(statement.validate().is_err());
        // Empty predicateType.
        let mut statement = inputs.image_statement().expect("statement");
        statement.predicate_type.clear();
        assert!(statement.validate().is_err());
    }

    #[test]
    fn unknown_bundle_media_type_and_payload_type_are_rejected() {
        let (private, public) = ed_keys();
        let statement = sample_image_inputs().image_statement().expect("statement");
        let bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");

        let mut bad_media = bundle.clone();
        bad_media.media_type = "application/vnd.example.bundle.v9+json".into();
        assert!(matches!(
            verify_dsse_bundle(&bad_media, &public, &VerifyOptions::default()),
            Err(ProvenanceError::Unsupported(_))
        ));

        let mut bad_payload_type = bundle;
        bad_payload_type
            .dsse_envelope
            .as_mut()
            .unwrap()
            .payload_type = "application/json".into();
        assert!(matches!(
            verify_dsse_bundle(&bad_payload_type, &public, &VerifyOptions::default()),
            Err(ProvenanceError::Unsupported(_))
        ));
    }

    #[test]
    fn older_sigstore_bundle_media_types_are_accepted_on_read() {
        let (private, public) = ed_keys();
        let statement = sample_image_inputs().image_statement().expect("statement");
        for media_type in [
            SIGSTORE_BUNDLE_MEDIA_TYPE_V02,
            SIGSTORE_BUNDLE_MEDIA_TYPE_V01,
        ] {
            let mut bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");
            bundle.media_type = media_type.into();
            verify_dsse_bundle(&bundle, &public, &VerifyOptions::default())
                .expect("older media type accepted on read");
        }
    }

    #[cfg(feature = "signing-mldsa")]
    #[test]
    fn mldsa65_bundle_signs_verifies_and_is_deterministic() {
        let seed = [0x65u8; 32];
        let keypair = crate::signing::MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &seed)
            .expect("mldsa keypair");
        let private =
            encode_private_key_pem(SignScheme::MlDsa65, &keypair.to_bytes()).expect("private");
        let public =
            encode_public_key_pem(SignScheme::MlDsa65, &keypair.public_bytes()).expect("public");

        let statement = sample_image_inputs().image_statement().expect("statement");
        let bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");
        let json = bundle.to_json().expect("json");
        assert_eq!(
            sign_statement_to_json(&statement, &private).expect("sign again"),
            json,
            "ML-DSA signing is deterministic (rnd = 0)"
        );
        let signature_bytes =
            base64_decode(&bundle.dsse_envelope.as_ref().unwrap().signatures[0].sig).expect("sig");
        assert_eq!(signature_bytes.len(), SignScheme::MlDsa65.signature_len());
        assert!(bundle
            .verification_material
            .as_ref()
            .unwrap()
            .public_key
            .as_ref()
            .unwrap()
            .hint
            .starts_with("ML-DSA-65:"));

        let verified = verify_dsse_bundle_json(&json, &public, &VerifyOptions::default())
            .expect("verify mldsa65");
        assert_eq!(verified.scheme, SignScheme::MlDsa65);

        // Tampered payload still fails for ML-DSA.
        let mut tampered = bundle;
        let mut statement2 = statement.clone();
        statement2.predicate["manifestSize"] = serde_json::json!(1);
        tampered.dsse_envelope.as_mut().unwrap().payload =
            base64_encode(&statement2.to_json_bytes().unwrap());
        assert!(matches!(
            verify_dsse_bundle(&tampered, &public, &VerifyOptions::default()),
            Err(ProvenanceError::Crypto(_))
        ));
    }

    #[cfg(feature = "signing-mldsa")]
    #[test]
    fn mldsa87_bundle_signs_and_verifies() {
        let seed = [0x87u8; 32];
        let keypair = crate::signing::MlDsaKeyPair::from_seed(SignScheme::MlDsa87, &seed)
            .expect("mldsa87 keypair");
        let private =
            encode_private_key_pem(SignScheme::MlDsa87, &keypair.to_bytes()).expect("private");
        let public =
            encode_public_key_pem(SignScheme::MlDsa87, &keypair.public_bytes()).expect("public");
        let statement = sample_image_inputs().image_statement().expect("statement");
        let bundle = sign_statement_with_key_pem(&statement, &private).expect("sign");
        let verified = verify_dsse_bundle(&bundle, &public, &VerifyOptions::default())
            .expect("verify mldsa87");
        assert_eq!(verified.scheme, SignScheme::MlDsa87);
    }
}
