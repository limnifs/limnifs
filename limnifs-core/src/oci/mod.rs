//! OCI artifacts, OCI 1.1 referrers, and OCI image layouts for LimniFS
//! images (#659).
//!
//! A `.lim` image is published as an **OCI artifact** — no image
//! conversion, no tar layer: the `.lim` manifest and its slab sidecars
//! (plus the external metadata sidecar, when the image uses one) are
//! uploaded as content-addressed blobs described by one OCI image
//! manifest. The lazy-pull TOC ([`crate::toc`]) rides alongside as an
//! **OCI 1.1 referrer artifact**:
//!
//! ```text
//! .lim image manifest (OCI image manifest, artifactType
//!                      application/vnd.limnifs.image.v1+lim)
//!   layers[0]  .lim manifest blob   application/vnd.limnifs.image.v1+lim
//!   layers[1]  slab sidecar blob    application/vnd.limnifs.slab.v1+bin
//!   layers[..] external metadata    application/vnd.limnifs.metadata.v1+bin
//!   annotations: org.limnifs.root, org.limnifs.format,
//!                org.limnifs.toc.digest / .size / .name
//!
//! TOC referrer manifest (OCI image manifest, artifactType
//!                       application/vnd.limnifs.toc.v1+json,
//!                       subject = the .lim image manifest descriptor)
//!   layers[0]  TOC JSON blob        application/vnd.limnifs.toc.v1+json
//! ```
//!
//! The TOC blob is referenced twice: as the `subject`-bearing referrer
//! manifest (discovered through the OCI distribution `referrers` API,
//! or the `sha256-<hex>` tag fallback) and through the
//! `org.limnifs.toc.*` annotations on the `.lim` manifest (the
//! annotation/sidecar form, which also lets a puller fetch the TOC by
//! digest without a referrers-capable registry). Both point at the same
//! blob digest.
//!
//! Everything in this module is offline and dependency-free (serde +
//! sha2 only) and compiles in air-gapped default builds. The OCI
//! distribution client lives in [`registry`] behind the `http` feature.
//!
//! ## Fail-closed rules
//!
//! - Every blob is checked against its declared size and SHA-256 digest
//!   ([`verify_blob`]) before it is trusted, both in layouts and on the
//!   pull path.
//! - The TOC's `root` must equal the `ManifestRoot` recomputed from the
//!   `.lim` manifest ([`parse_toc_for_manifest`]), and a referrer
//!   manifest's `subject` must equal the `.lim` manifest digest.
//! - Sidecar/title names are flat file names ([`validate_flat_name`]):
//!   no path separators, `..`, or control characters, so an untrusted
//!   artifact can never write outside the destination directory.
//! - Only the empty OCI config descriptor is accepted on a `.lim`
//!   artifact manifest.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cursor::ManifestCursor;
use crate::feature_flags::parse_feature_flags_section;
use crate::header::parse_manifest_header;
use crate::locator::local_sidecar_name;
use crate::merkle::compute_merkle_root;
use crate::metadata_reference::parse_metadata_reference;
use crate::slab_index::parse_slab_index;
use crate::toc::{Toc, TOC_FORMAT};

#[cfg(feature = "http")]
pub mod registry;

// ---------------------------------------------------------------------------
// Media types and annotation keys
// ---------------------------------------------------------------------------

/// OCI image manifest media type.
pub const MEDIA_TYPE_OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI image index media type (referrers lists, multi-manifest indexes).
pub const MEDIA_TYPE_OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
/// OCI 1.1 empty descriptor media type (the artifact `config`).
pub const MEDIA_TYPE_OCI_EMPTY_CONFIG: &str = "application/vnd.oci.empty.v1+json";
/// Media type and `artifactType` of a `.lim` image artifact: the OCI
/// image manifest that describes the `.lim` manifest + slab blobs.
pub const MEDIA_TYPE_LIM_MANIFEST: &str = "application/vnd.limnifs.image.v1+lim";
/// Media type of a `.lim` slab sidecar blob.
pub const MEDIA_TYPE_LIM_SLAB: &str = "application/vnd.limnifs.slab.v1+bin";
/// Media type of an external metadata sidecar blob.
pub const MEDIA_TYPE_LIM_METADATA: &str = "application/vnd.limnifs.metadata.v1+bin";
/// Media type and `artifactType` of the lazy-pull TOC blob / referrer.
pub const MEDIA_TYPE_LIM_TOC: &str = "application/vnd.limnifs.toc.v1+json";

/// Digest of the OCI 1.1 empty config blob (`{}`).
pub const EMPTY_CONFIG_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
/// Size of the OCI 1.1 empty config blob (`{}`).
pub const EMPTY_CONFIG_SIZE: u64 = 2;
/// Bytes of the OCI 1.1 empty config blob.
pub const EMPTY_CONFIG_BYTES: &[u8] = b"{}";

/// `org.limnifs.format` annotation value.
pub const LIM_ARTIFACT_FORMAT: &str = "limnifs-v1";
/// Annotation: the image's `ManifestRoot` (64-char lowercase hex).
pub const ANNOTATION_ROOT: &str = "org.limnifs.root";
/// Annotation: the artifact format tag (`limnifs-v1`).
pub const ANNOTATION_FORMAT: &str = "org.limnifs.format";
/// Annotation on the `.lim` manifest: digest of the attached TOC blob.
pub const ANNOTATION_TOC_DIGEST: &str = "org.limnifs.toc.digest";
/// Annotation on the `.lim` manifest: byte size of the attached TOC blob.
pub const ANNOTATION_TOC_SIZE: &str = "org.limnifs.toc.size";
/// Annotation: the TOC sidecar file name (`toc.json`).
pub const ANNOTATION_TOC_NAME: &str = "org.limnifs.toc.name";
/// Annotation on a slab layer: the slab sidecar name
/// (`slab-0-<hash>.bin`).
pub const ANNOTATION_SLAB_NAME: &str = "org.limnifs.slab.name";
/// Annotation on a metadata layer: the metadata sidecar name.
pub const ANNOTATION_METADATA_NAME: &str = "org.limnifs.metadata.name";
/// Standard OCI annotation: the file name of the blob.
pub const ANNOTATION_TITLE: &str = "org.opencontainers.image.title";
/// Standard OCI annotation: the reference name of a manifest in an
/// index (the image tag).
pub const ANNOTATION_REF_NAME: &str = "org.opencontainers.image.ref.name";

/// OCI image layout version marker written to `oci-layout`.
pub const OCI_LAYOUT_VERSION: &str = "1.0.0";

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Error from the offline OCI artifact/layout path or the OCI
/// distribution client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OciError {
    /// Malformed OCI document, reference, manifest, or inconsistent
    /// artifact structure.
    Invalid {
        /// What was wrong.
        reason: String,
    },
    /// A blob's size or SHA-256 digest disagreed with its descriptor,
    /// or the artifact disagreed with the image it names.
    DigestMismatch {
        /// What mismatched.
        reason: String,
    },
    /// A blob or response exceeded the configured size ceiling.
    TooLarge {
        /// Which object and the limit it passed.
        reason: String,
    },
    /// Filesystem I/O failure (layout read/write, materialization).
    Io {
        /// Which operation failed and why.
        reason: String,
    },
    /// Network or registry failure (HTTP status, auth, transport).
    Registry {
        /// What the request was and how it failed.
        reason: String,
    },
}

impl fmt::Display for OciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { reason } => write!(f, "invalid OCI artifact: {reason}"),
            Self::DigestMismatch { reason } => write!(f, "OCI digest mismatch: {reason}"),
            Self::TooLarge { reason } => write!(f, "OCI size limit: {reason}"),
            Self::Io { reason } => write!(f, "OCI I/O error: {reason}"),
            Self::Registry { reason } => write!(f, "registry error: {reason}"),
        }
    }
}

impl std::error::Error for OciError {}

pub(crate) fn invalid(reason: impl Into<String>) -> OciError {
    OciError::Invalid {
        reason: reason.into(),
    }
}

pub(crate) fn digest_mismatch(reason: impl Into<String>) -> OciError {
    OciError::DigestMismatch {
        reason: reason.into(),
    }
}

pub(crate) fn too_large(reason: impl Into<String>) -> OciError {
    OciError::TooLarge {
        reason: reason.into(),
    }
}

pub(crate) fn io_error(context: impl fmt::Display, error: impl fmt::Display) -> OciError {
    OciError::Io {
        reason: format!("{context}: {error}"),
    }
}

#[cfg(feature = "http")]
pub(crate) fn registry_error(reason: impl Into<String>) -> OciError {
    OciError::Registry {
        reason: reason.into(),
    }
}

// ---------------------------------------------------------------------------
// Digests, base64, small helpers
// ---------------------------------------------------------------------------

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Lowercase hex SHA-256 of `bytes` (no `sha256:` prefix).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

/// `sha256:<hex>` digest string of `bytes`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Validate a `sha256:<64 lowercase hex>` digest and return the raw
/// 32 digest bytes. Other algorithms are refused (fail closed).
pub fn parse_sha256_digest(digest: &str) -> Result<[u8; 32], OciError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(invalid(format!(
            "unsupported digest {digest:?}: only sha256 is supported"
        )));
    };
    if hex.len() != 64 {
        return Err(invalid(format!(
            "malformed sha256 digest {digest:?}: expected 64 hex digits"
        )));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_digit(hex.as_bytes()[i * 2])?;
        let lo = hex_digit(hex.as_bytes()[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_digit(byte: u8) -> Result<u8, OciError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid(format!(
            "malformed digest: unexpected hex digit {:?}",
            char::from(byte)
        ))),
    }
}

/// The lowercase hex part of a validated `sha256:` digest.
pub fn sha256_digest_hex(digest: &str) -> Result<&str, OciError> {
    parse_sha256_digest(digest)?;
    Ok(&digest["sha256:".len()..])
}

/// Verify `bytes` against a descriptor's declared size and digest.
///
/// The digest format is checked first ([`OciError::Invalid`]), then the
/// size and the SHA-256 digest ([`OciError::DigestMismatch`]).
pub fn verify_blob(bytes: &[u8], digest: &str, size: u64) -> Result<(), OciError> {
    parse_sha256_digest(digest)?;
    if bytes.len() as u64 != size {
        return Err(digest_mismatch(format!(
            "blob {digest} size mismatch: declared {size} bytes, got {} bytes",
            bytes.len()
        )));
    }
    let actual = sha256_digest(bytes);
    if actual != digest {
        return Err(digest_mismatch(format!(
            "blob digest mismatch: declared {digest}, content hashes to {actual}"
        )));
    }
    Ok(())
}

/// Standard base64 encoding (with `=` padding).
pub(crate) fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(char::from(ALPHABET[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(ALPHABET[((triple >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(ALPHABET[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

/// Standard base64 decoding (padding optional, non-base64 characters
/// rejected).
pub(crate) fn base64_decode(text: &str) -> Result<Vec<u8>, OciError> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in text.chars() {
        let v = match c {
            'A'..='Z' => u32::from(c) - 65,
            'a'..='z' => u32::from(c) - 71,
            '0'..='9' => u32::from(c) + 4,
            '+' => 62,
            '/' => 63,
            '=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return Err(invalid("invalid base64 character")),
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

/// Validate a sidecar/title name as a flat file name: no path
/// separators, no `.`/`..`, no NUL or control characters. Mirrors the
/// path-escape refusal of [`crate::locator::local_sidecar_name`].
pub fn validate_flat_name(name: &str) -> Result<(), OciError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(char::is_control)
    {
        return Err(invalid(format!(
            "name {name:?} is not a flat file name (refusing path separators, `..`, and control characters)"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// OCI descriptor / manifest / index documents
// ---------------------------------------------------------------------------

/// An OCI content descriptor (`mediaType`, `digest`, `size`, optional
/// `artifactType`, optional annotations).
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct Descriptor {
    /// Content media type.
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// `sha256:<hex>` content digest.
    pub digest: String,
    /// Content length in bytes.
    pub size: u64,
    /// Artifact type (referrers index entries / artifact manifests).
    #[serde(
        rename = "artifactType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_type: Option<String>,
    /// Descriptor annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl Descriptor {
    /// A bare descriptor with no `artifactType` and no annotations.
    #[must_use]
    pub fn bare(media_type: impl Into<String>, digest: impl Into<String>, size: u64) -> Self {
        Self {
            media_type: media_type.into(),
            digest: digest.into(),
            size,
            artifact_type: None,
            annotations: BTreeMap::new(),
        }
    }
}

/// The OCI 1.1 empty config descriptor (`{}`).
#[must_use]
pub fn empty_config_descriptor() -> Descriptor {
    Descriptor::bare(
        MEDIA_TYPE_OCI_EMPTY_CONFIG,
        EMPTY_CONFIG_DIGEST,
        EMPTY_CONFIG_SIZE,
    )
}

/// An OCI image manifest (or OCI 1.1 artifact manifest: an image
/// manifest with `artifactType` and/or `subject`).
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct OciManifest {
    /// Always 2.
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// [`MEDIA_TYPE_OCI_MANIFEST`].
    #[serde(rename = "mediaType")]
    pub media_type: String,
    /// The artifact type (e.g. [`MEDIA_TYPE_LIM_MANIFEST`] or
    /// [`MEDIA_TYPE_LIM_TOC`]).
    #[serde(
        rename = "artifactType",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub artifact_type: Option<String>,
    /// The config descriptor (the OCI empty descriptor for LimniFS
    /// artifacts).
    pub config: Descriptor,
    /// Layer descriptors in order.
    pub layers: Vec<Descriptor>,
    /// The subject descriptor: the manifest this artifact refers to
    /// (the TOC referrer's `.lim` image manifest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Descriptor>,
    /// Manifest annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

/// An OCI image index (`index.json`, referrers lists, referrer tag
/// fallback manifests).
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct OciIndex {
    /// Always 2.
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    /// [`MEDIA_TYPE_OCI_INDEX`] (tolerated absent on read; always
    /// written).
    #[serde(rename = "mediaType", default)]
    pub media_type: String,
    /// Manifest descriptors.
    pub manifests: Vec<Descriptor>,
    /// Index annotations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl OciIndex {
    /// An empty OCI image index.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            schema_version: 2,
            media_type: MEDIA_TYPE_OCI_INDEX.to_owned(),
            manifests: Vec::new(),
            annotations: BTreeMap::new(),
        }
    }

    /// Parse an index, failing closed on a non-2 schema version or a
    /// wrong non-empty media type.
    pub fn from_json(bytes: &[u8]) -> Result<Self, OciError> {
        let index: Self =
            serde_json::from_slice(bytes).map_err(|e| invalid(format!("OCI index JSON: {e}")))?;
        if index.schema_version != 2 {
            return Err(invalid(format!(
                "OCI index schemaVersion {} (expected 2)",
                index.schema_version
            )));
        }
        if !index.media_type.is_empty() && index.media_type != MEDIA_TYPE_OCI_INDEX {
            return Err(invalid(format!(
                "OCI index mediaType {:?} (expected {MEDIA_TYPE_OCI_INDEX})",
                index.media_type
            )));
        }
        Ok(index)
    }

    /// Serialize to compact JSON (deterministic: BTreeMap annotations,
    /// Vec order preserved).
    pub fn to_json(&self) -> Result<Vec<u8>, OciError> {
        serde_json::to_vec(self).map_err(|e| invalid(format!("OCI index serialization: {e}")))
    }
}

impl OciManifest {
    /// Parse an OCI image manifest, failing closed on a non-2 schema
    /// version or a non-image-manifest media type.
    pub fn from_json(bytes: &[u8]) -> Result<Self, OciError> {
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| invalid(format!("OCI manifest JSON: {e}")))?;
        if manifest.schema_version != 2 {
            return Err(invalid(format!(
                "OCI manifest schemaVersion {} (expected 2)",
                manifest.schema_version
            )));
        }
        if manifest.media_type != MEDIA_TYPE_OCI_MANIFEST {
            return Err(invalid(format!(
                "OCI manifest mediaType {:?} (expected {MEDIA_TYPE_OCI_MANIFEST})",
                manifest.media_type
            )));
        }
        Ok(manifest)
    }

    /// Serialize to compact JSON (deterministic: field order fixed,
    /// annotations in `BTreeMap` order).
    pub fn to_json(&self) -> Result<Vec<u8>, OciError> {
        serde_json::to_vec(self).map_err(|e| invalid(format!("OCI manifest serialization: {e}")))
    }
}

// ---------------------------------------------------------------------------
// `.lim` artifact + TOC referrer construction
// ---------------------------------------------------------------------------

/// One content-addressed blob of an artifact: its descriptor and its
/// bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArtifactBlob {
    /// The descriptor naming this blob inside its manifest.
    pub descriptor: Descriptor,
    /// The blob's bytes (already verified against the descriptor by the
    /// builder / puller).
    pub bytes: Vec<u8>,
}

/// The TOC blob referenced by an artifact manifest annotation.
#[derive(Clone, Copy, Debug)]
pub struct TocRef<'a> {
    /// Sidecar file name (`toc.json`).
    pub name: &'a str,
    /// The compact TOC JSON bytes.
    pub bytes: &'a [u8],
}

/// The inputs of [`build_lim_artifact`].
pub struct LimArtifactInput<'a> {
    /// The `.lim` manifest bytes.
    pub manifest: &'a [u8],
    /// The image's `ManifestRoot` as 64-char lowercase hex.
    pub root: &'a str,
    /// The `.lim` manifest's file name (`org.opencontainers.image.title`).
    pub title: &'a str,
    /// Slab sidecars in slab-ordinal order: `(sidecar name, bytes)`.
    pub slabs: Vec<(String, &'a [u8])>,
    /// The external metadata sidecar, when the image uses one:
    /// `(sidecar name, raw wire bytes)`.
    pub metadata: Option<(String, &'a [u8])>,
    /// The TOC to reference from the manifest annotations
    /// (`org.limnifs.toc.digest`, `.size`, `.name`).
    pub toc: Option<TocRef<'a>>,
}

/// The OCI artifact for one `.lim` image: the OCI image manifest that
/// describes the image plus the blobs its layers reference.
#[derive(Clone, Debug)]
pub struct LimArtifact {
    /// The parsed OCI image manifest.
    pub manifest: OciManifest,
    /// The manifest's compact JSON bytes.
    pub manifest_json: Vec<u8>,
    /// `sha256:<hex>` digest of `manifest_json`.
    pub manifest_digest: String,
    /// Bare descriptor of the manifest (`mediaType`/`digest`/`size`).
    pub manifest_descriptor: Descriptor,
    /// Layer blobs: the `.lim` manifest first, then slabs, then the
    /// optional external metadata sidecar.
    pub blobs: Vec<ArtifactBlob>,
}

impl LimArtifact {
    /// Bare descriptor (no `artifactType`): the `subject` of a TOC
    /// referrer manifest.
    #[must_use]
    pub fn descriptor(&self) -> Descriptor {
        self.manifest_descriptor.clone()
    }

    /// Descriptor as it appears in a referrers index: `artifactType`
    /// carries [`MEDIA_TYPE_LIM_MANIFEST`].
    #[must_use]
    pub fn referrer_descriptor(&self) -> Descriptor {
        let mut d = self.manifest_descriptor.clone();
        d.artifact_type = Some(MEDIA_TYPE_LIM_MANIFEST.to_owned());
        d
    }
}

/// The OCI 1.1 referrer artifact carrying a lazy-pull TOC for a `.lim`
/// image manifest.
#[derive(Clone, Debug)]
pub struct TocArtifact {
    /// The parsed referrer manifest (`artifactType` =
    /// [`MEDIA_TYPE_LIM_TOC`], `subject` = the `.lim` manifest
    /// descriptor).
    pub manifest: OciManifest,
    /// The manifest's compact JSON bytes.
    pub manifest_json: Vec<u8>,
    /// `sha256:<hex>` digest of `manifest_json`.
    pub manifest_digest: String,
    /// Bare descriptor of the referrer manifest.
    pub manifest_descriptor: Descriptor,
    /// The TOC JSON blob (layer 0).
    pub blob: ArtifactBlob,
}

impl TocArtifact {
    /// Bare descriptor (no `artifactType`) of the referrer manifest.
    #[must_use]
    pub fn descriptor(&self) -> Descriptor {
        self.manifest_descriptor.clone()
    }

    /// Descriptor as it appears in a referrers index: `artifactType`
    /// carries [`MEDIA_TYPE_LIM_TOC`].
    #[must_use]
    pub fn referrer_descriptor(&self) -> Descriptor {
        let mut d = self.manifest_descriptor.clone();
        d.artifact_type = Some(MEDIA_TYPE_LIM_TOC.to_owned());
        d
    }
}

fn check_root_hex(root: &str) -> Result<(), OciError> {
    if root.len() != 64 || !root.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid(format!(
            "ManifestRoot {root:?} is not 64 lowercase hex digits"
        )));
    }
    Ok(())
}

/// Build the OCI artifact for a `.lim` image (deterministic: the same
/// inputs always produce the same manifest JSON and digest).
///
/// Layers: the `.lim` manifest blob ([`MEDIA_TYPE_LIM_MANIFEST`],
/// annotated with its title and the `ManifestRoot`), each slab sidecar
/// ([`MEDIA_TYPE_LIM_SLAB`], annotated with `org.limnifs.slab.name`),
/// and the external metadata sidecar when present
/// ([`MEDIA_TYPE_LIM_METADATA`]). When `input.toc` is set the manifest
/// carries `org.limnifs.toc.digest` / `.size` / `.name` for the TOC
/// sidecar.
pub fn build_lim_artifact(input: &LimArtifactInput<'_>) -> Result<LimArtifact, OciError> {
    check_root_hex(input.root)?;
    validate_flat_name(input.title)?;

    let mut annotations = BTreeMap::new();
    annotations.insert(ANNOTATION_ROOT.to_owned(), input.root.to_owned());
    annotations.insert(ANNOTATION_FORMAT.to_owned(), LIM_ARTIFACT_FORMAT.to_owned());
    if let Some(toc) = &input.toc {
        validate_flat_name(toc.name)?;
        annotations.insert(ANNOTATION_TOC_DIGEST.to_owned(), sha256_digest(toc.bytes));
        annotations.insert(ANNOTATION_TOC_SIZE.to_owned(), toc.bytes.len().to_string());
        annotations.insert(ANNOTATION_TOC_NAME.to_owned(), toc.name.to_owned());
    }

    let mut layers = Vec::with_capacity(2 + input.slabs.len());
    let mut blobs =
        Vec::with_capacity(1 + input.slabs.len() + usize::from(input.metadata.is_some()));

    // Layer 0: the .lim manifest blob.
    let mut layer_annotations = BTreeMap::new();
    layer_annotations.insert(ANNOTATION_TITLE.to_owned(), input.title.to_owned());
    layer_annotations.insert(ANNOTATION_ROOT.to_owned(), input.root.to_owned());
    let mut descriptor = Descriptor::bare(
        MEDIA_TYPE_LIM_MANIFEST,
        sha256_digest(input.manifest),
        input.manifest.len() as u64,
    );
    descriptor.annotations = layer_annotations;
    layers.push(descriptor.clone());
    blobs.push(ArtifactBlob {
        descriptor,
        bytes: input.manifest.to_vec(),
    });

    // Slab sidecars, in slab-ordinal order.
    for (name, bytes) in &input.slabs {
        validate_flat_name(name)?;
        let mut a = BTreeMap::new();
        a.insert(ANNOTATION_TITLE.to_owned(), name.clone());
        a.insert(ANNOTATION_SLAB_NAME.to_owned(), name.clone());
        let mut descriptor = Descriptor::bare(
            MEDIA_TYPE_LIM_SLAB,
            sha256_digest(bytes),
            bytes.len() as u64,
        );
        descriptor.annotations = a;
        layers.push(descriptor.clone());
        blobs.push(ArtifactBlob {
            descriptor,
            bytes: (*bytes).to_vec(),
        });
    }

    // External metadata sidecar, when the image uses one.
    if let Some((name, bytes)) = &input.metadata {
        validate_flat_name(name)?;
        let mut a = BTreeMap::new();
        a.insert(ANNOTATION_TITLE.to_owned(), name.clone());
        a.insert(ANNOTATION_METADATA_NAME.to_owned(), name.clone());
        let mut descriptor = Descriptor::bare(
            MEDIA_TYPE_LIM_METADATA,
            sha256_digest(bytes),
            bytes.len() as u64,
        );
        descriptor.annotations = a;
        layers.push(descriptor.clone());
        blobs.push(ArtifactBlob {
            descriptor,
            bytes: (*bytes).to_vec(),
        });
    }

    let manifest = OciManifest {
        schema_version: 2,
        media_type: MEDIA_TYPE_OCI_MANIFEST.to_owned(),
        artifact_type: Some(MEDIA_TYPE_LIM_MANIFEST.to_owned()),
        config: empty_config_descriptor(),
        layers,
        subject: None,
        annotations,
    };
    let manifest_json = manifest.to_json()?;
    let manifest_digest = sha256_digest(&manifest_json);
    let manifest_descriptor = Descriptor::bare(
        MEDIA_TYPE_OCI_MANIFEST,
        manifest_digest.clone(),
        manifest_json.len() as u64,
    );
    Ok(LimArtifact {
        manifest,
        manifest_json,
        manifest_digest,
        manifest_descriptor,
        blobs,
    })
}

/// Build the OCI 1.1 referrer artifact manifest that attaches `toc_json`
/// to `subject` (the `.lim` image manifest descriptor).
///
/// The manifest's `artifactType` and its single layer's `mediaType` are
/// [`MEDIA_TYPE_LIM_TOC`]; its `subject` is `subject`; its annotations
/// carry `org.limnifs.root` and the sidecar name `name` (a flat file
/// name, e.g. `toc.json`).
pub fn build_toc_artifact(
    toc_json: &[u8],
    subject: &Descriptor,
    root: &str,
    name: &str,
) -> Result<TocArtifact, OciError> {
    check_root_hex(root)?;
    validate_flat_name(name)?;
    parse_sha256_digest(&subject.digest)?;
    if subject.media_type.is_empty() {
        return Err(invalid("TOC referrer subject descriptor has no mediaType"));
    }

    let mut layer_annotations = BTreeMap::new();
    layer_annotations.insert(ANNOTATION_TITLE.to_owned(), name.to_owned());
    layer_annotations.insert(ANNOTATION_ROOT.to_owned(), root.to_owned());
    let mut layer_descriptor = Descriptor::bare(
        MEDIA_TYPE_LIM_TOC,
        sha256_digest(toc_json),
        toc_json.len() as u64,
    );
    layer_descriptor.annotations = layer_annotations;

    let mut annotations = BTreeMap::new();
    annotations.insert(ANNOTATION_ROOT.to_owned(), root.to_owned());
    annotations.insert(ANNOTATION_TOC_NAME.to_owned(), name.to_owned());

    // The subject is a bare descriptor: mediaType, digest, size.
    let subject = Descriptor::bare(
        subject.media_type.clone(),
        subject.digest.clone(),
        subject.size,
    );
    let manifest = OciManifest {
        schema_version: 2,
        media_type: MEDIA_TYPE_OCI_MANIFEST.to_owned(),
        artifact_type: Some(MEDIA_TYPE_LIM_TOC.to_owned()),
        config: empty_config_descriptor(),
        layers: vec![layer_descriptor.clone()],
        subject: Some(subject),
        annotations,
    };
    let manifest_json = manifest.to_json()?;
    let manifest_digest = sha256_digest(&manifest_json);
    let manifest_descriptor = Descriptor::bare(
        MEDIA_TYPE_OCI_MANIFEST,
        manifest_digest.clone(),
        manifest_json.len() as u64,
    );
    Ok(TocArtifact {
        manifest,
        manifest_json,
        manifest_digest,
        manifest_descriptor,
        blob: ArtifactBlob {
            descriptor: layer_descriptor,
            bytes: toc_json.to_vec(),
        },
    })
}

// ---------------------------------------------------------------------------
// TOC / .lim manifest cross-checks
// ---------------------------------------------------------------------------

/// The `ManifestRoot` (64-char hex) of a `.lim` manifest, recomputed
/// with the reader's own root assembly.
pub fn manifest_root_hex(manifest: &[u8]) -> Result<String, OciError> {
    let hashes = crate::verify::section_hashes(manifest)
        .map_err(|e| invalid(format!("invalid .lim manifest: {e}")))?;
    Ok(hex_encode(compute_merkle_root(&hashes).as_bytes()))
}

/// Parse a TOC JSON blob and verify that it binds `manifest_bytes`: the
/// format tag is checked by [`Toc::from_json`], and `toc.root` must
/// equal the `ManifestRoot` recomputed from the `.lim` manifest.
pub fn parse_toc_for_manifest(toc_json: &[u8], manifest_bytes: &[u8]) -> Result<Toc, OciError> {
    let text = std::str::from_utf8(toc_json)
        .map_err(|e| invalid(format!("TOC blob is not UTF-8: {e}")))?;
    let toc = Toc::from_json(text).map_err(|e| OciError::Invalid {
        reason: format!("invalid TOC: {e}"),
    })?;
    if toc.format != TOC_FORMAT {
        return Err(invalid(format!("TOC format {:?}", toc.format)));
    }
    let root = manifest_root_hex(manifest_bytes)?;
    if toc.root != root {
        return Err(digest_mismatch(format!(
            "TOC root {} does not match the manifest root {root}",
            toc.root
        )));
    }
    Ok(toc)
}

/// What the `.lim` manifest says the image directory must contain: the
/// slab sidecar names (slab-ordinal order) and the external metadata
/// sidecar name, when not inline.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LimManifestExpectations {
    /// The recomputed `ManifestRoot` (64-char hex).
    pub root: String,
    /// Slab sidecar names in slab-ordinal order.
    pub slab_names: Vec<String>,
    /// External metadata sidecar name (`None` when metadata is inline
    /// or absent from the manifest).
    pub metadata_name: Option<String>,
}

/// Parse a `.lim` manifest far enough to name the blobs the artifact
/// must carry (slab sidecars + external metadata sidecar) and
/// recompute its `ManifestRoot`.
pub fn lim_manifest_expectations(manifest: &[u8]) -> Result<LimManifestExpectations, OciError> {
    let root = manifest_root_hex(manifest)?;
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor)
        .map_err(|e| invalid(format!("invalid .lim manifest header: {e}")))?;
    parse_feature_flags_section(&mut cursor)
        .map_err(|e| invalid(format!("invalid .lim feature flags: {e}")))?;
    let metadata_reference = parse_metadata_reference(&mut cursor)
        .map_err(|e| invalid(format!("invalid .lim metadata reference: {e}")))?;
    let slab_index = parse_slab_index(&mut cursor)
        .map_err(|e| invalid(format!("invalid .lim slab index: {e}")))?;

    let mut slab_names = Vec::with_capacity(slab_index.entries.len());
    for entry in &slab_index.entries {
        let name = entry
            .locators
            .iter()
            .find_map(|locator| local_sidecar_name(&locator.uri).ok())
            .or_else(|| {
                entry
                    .locators
                    .first()
                    .and_then(|l| l.uri.rsplit('/').next())
                    .filter(|name| !name.is_empty())
            })
            .ok_or_else(|| invalid("slab index entry carries no usable sidecar name"))?;
        validate_flat_name(name)?;
        slab_names.push(name.to_owned());
    }

    let metadata_name = if metadata_reference.is_inlined() {
        None
    } else {
        let uri = metadata_reference
            .locators
            .first()
            .ok_or_else(|| invalid("external metadata reference carries no locator"))?
            .uri
            .as_str();
        let name = local_sidecar_name(uri).map_err(|e| {
            invalid(format!(
                "external metadata sidecar locator {uri:?} is not a flat file: name: {e}"
            ))
        })?;
        validate_flat_name(name)?;
        Some(name.to_owned())
    };

    Ok(LimManifestExpectations {
        root,
        slab_names,
        metadata_name,
    })
}

// ---------------------------------------------------------------------------
// TOC attachment descriptions (no referrer manifest when annotation-only)
// ---------------------------------------------------------------------------

/// How a pulled/read TOC was attached to the `.lim` artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TocSource {
    /// Through the OCI distribution `referrers` API (the referrer
    /// manifest with `subject` = the `.lim` manifest).
    Referrer,
    /// Through the OCI 1.1 referrer tag schema (`sha256-<hex>` index
    /// manifest) when the registry has no referrers API.
    ReferrerTag,
    /// Through the `org.limnifs.toc.digest` / `.size` annotation on the
    /// `.lim` manifest (the annotation/sidecar form).
    Annotation,
}

impl TocSource {
    /// Stable lowercase name.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Referrer => "referrers API",
            Self::ReferrerTag => "referrer tag",
            Self::Annotation => "annotation",
        }
    }
}

/// A TOC verified to belong to a `.lim` image manifest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TocAttachment {
    /// The compact TOC JSON bytes.
    pub bytes: Vec<u8>,
    /// `sha256:<hex>` digest of `bytes`.
    pub digest: String,
    /// Sidecar file name the TOC is written under (`toc.json`).
    pub name: String,
    /// The image `ManifestRoot` the TOC binds.
    pub root: String,
    /// How the attachment was found.
    pub source: TocSource,
    /// The TOC referrer manifest digest, when one exists.
    pub manifest_digest: Option<String>,
}

// ---------------------------------------------------------------------------
// OCI image layout read/write
// ---------------------------------------------------------------------------

/// Summary of a written OCI image layout.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LayoutSummary {
    /// Digest of the `.lim` artifact manifest.
    pub lim_manifest_digest: String,
    /// Digest of the TOC referrer manifest, when written.
    pub toc_manifest_digest: Option<String>,
    /// Number of distinct blobs written (`blobs/sha256/*`).
    pub blob_count: usize,
    /// Total bytes of all written blobs + manifests + index.
    pub total_bytes: u64,
}

/// A `.lim` artifact read back from an OCI image layout.
#[derive(Clone, Debug)]
pub struct LayoutContents {
    /// The `.lim` artifact: OCI manifest plus the verified layer blobs.
    pub lim: LimArtifact,
    /// The attached TOC, when the layout carries one (referrer manifest
    /// first, then the manifest annotation).
    pub toc: Option<TocAttachment>,
}

/// The image manifest + referrer manifest a layout's `index.json`
/// declares, plus the blobs.
fn layout_blob_path(dir: &Path, digest: &str) -> Result<PathBuf, OciError> {
    let hex = sha256_digest_hex(digest)?;
    Ok(dir.join("blobs").join("sha256").join(hex))
}

fn write_layout_blob(dir: &Path, bytes: &[u8], digest: &str) -> Result<u64, OciError> {
    let path = layout_blob_path(dir, digest)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| io_error(format!("create {}", parent.display()), e))?;
    }
    std::fs::write(&path, bytes).map_err(|e| io_error(format!("write {}", path.display()), e))?;
    Ok(bytes.len() as u64)
}

fn read_layout_blob(dir: &Path, descriptor: &Descriptor) -> Result<Vec<u8>, OciError> {
    let path = layout_blob_path(dir, &descriptor.digest)?;
    let bytes = std::fs::read(&path).map_err(|e| {
        io_error(
            format!("read blob {} ({})", descriptor.digest, path.display()),
            e,
        )
    })?;
    verify_blob(&bytes, &descriptor.digest, descriptor.size)?;
    Ok(bytes)
}

/// Write a complete OCI image layout directory: `oci-layout`,
/// `index.json`, and `blobs/sha256/` holding the `.lim` manifest, its
/// slab (and external metadata) blobs, the image manifest, and — when
/// supplied — the TOC blob and its referrer manifest.
///
/// `index.json` lists the `.lim` image manifest descriptor (annotated
/// with `org.opencontainers.image.ref.name` = `ref_name`) and the TOC
/// referrer manifest descriptor (with `artifactType`). Every blob is
/// verified against its descriptor before writing (a builder bug fails
/// closed instead of emitting a corrupt layout).
pub fn write_oci_layout(
    dest: &Path,
    lim: &LimArtifact,
    toc: Option<&TocArtifact>,
    ref_name: &str,
) -> Result<LayoutSummary, OciError> {
    let blobs_dir = dest.join("blobs").join("sha256");
    std::fs::create_dir_all(&blobs_dir)
        .map_err(|e| io_error(format!("create {}", blobs_dir.display()), e))?;

    let mut blob_count = 0usize;
    let mut total_bytes = 0u64;
    let mut written: Vec<String> = Vec::new();
    let mut write_once = |bytes: &[u8], digest: &str| -> Result<(), OciError> {
        if written.iter().any(|d| d == digest) {
            return Ok(());
        }
        total_bytes += write_layout_blob(dest, bytes, digest)?;
        written.push(digest.to_owned());
        blob_count += 1;
        Ok(())
    };

    for blob in &lim.blobs {
        verify_blob(&blob.bytes, &blob.descriptor.digest, blob.descriptor.size)?;
        write_once(&blob.bytes, &blob.descriptor.digest)?;
    }
    verify_blob(
        &lim.manifest_json,
        &lim.manifest_digest,
        lim.manifest_json.len() as u64,
    )?;
    write_once(&lim.manifest_json, &lim.manifest_digest)?;

    if let Some(toc) = toc {
        verify_blob(
            &toc.blob.bytes,
            &toc.blob.descriptor.digest,
            toc.blob.descriptor.size,
        )?;
        verify_blob(
            &toc.manifest_json,
            &toc.manifest_digest,
            toc.manifest_json.len() as u64,
        )?;
        write_once(&toc.blob.bytes, &toc.blob.descriptor.digest)?;
        write_once(&toc.manifest_json, &toc.manifest_digest)?;
    }

    let mut lim_descriptor = lim.descriptor();
    lim_descriptor
        .annotations
        .insert(ANNOTATION_REF_NAME.to_owned(), ref_name.to_owned());
    lim_descriptor.artifact_type = Some(MEDIA_TYPE_LIM_MANIFEST.to_owned());
    let mut index = OciIndex::empty();
    index.manifests.push(lim_descriptor);
    if let Some(toc) = toc {
        index.manifests.push(toc.referrer_descriptor());
    }
    let index_json = index.to_json()?;

    let layout_path = dest.join("oci-layout");
    std::fs::write(
        &layout_path,
        format!("{{\"imageLayoutVersion\":\"{OCI_LAYOUT_VERSION}\"}}\n"),
    )
    .map_err(|e| io_error(format!("write {}", layout_path.display()), e))?;
    let index_path = dest.join("index.json");
    std::fs::write(&index_path, &index_json)
        .map_err(|e| io_error(format!("write {}", index_path.display()), e))?;
    total_bytes += index_json.len() as u64;

    Ok(LayoutSummary {
        lim_manifest_digest: lim.manifest_digest.clone(),
        toc_manifest_digest: toc.map(|t| t.manifest_digest.clone()),
        blob_count,
        total_bytes,
    })
}

#[derive(Deserialize)]
struct LayoutMarker {
    #[serde(rename = "imageLayoutVersion")]
    image_layout_version: String,
}

/// Read an OCI image layout directory produced by [`write_oci_layout`]
/// (or any layout holding a `.lim` artifact manifest: the index must
/// list the image manifest; its blobs are verified against the
/// descriptors).
///
/// The TOC is discovered first from the referrer manifests listed in
/// `index.json` (and their `subject` links), then from the
/// `org.limnifs.toc.*` annotations on the `.lim` manifest. Every blob
/// read is verified against its SHA-256 digest and size.
pub fn read_oci_layout(dir: &Path) -> Result<LayoutContents, OciError> {
    let marker_path = dir.join("oci-layout");
    let marker_bytes = std::fs::read(&marker_path)
        .map_err(|e| io_error(format!("read {}", marker_path.display()), e))?;
    let marker: LayoutMarker = serde_json::from_slice(&marker_bytes)
        .map_err(|e| invalid(format!("oci-layout JSON: {e}")))?;
    if marker.image_layout_version != OCI_LAYOUT_VERSION {
        return Err(invalid(format!(
            "unsupported imageLayoutVersion {:?} (expected {OCI_LAYOUT_VERSION})",
            marker.image_layout_version
        )));
    }

    let index_path = dir.join("index.json");
    let index_bytes = std::fs::read(&index_path)
        .map_err(|e| io_error(format!("read {}", index_path.display()), e))?;
    let index = OciIndex::from_json(&index_bytes)?;

    // Load and classify every manifest the index lists.
    let mut lim_manifest: Option<(Descriptor, OciManifest, Vec<u8>)> = None;
    let mut toc_manifests: Vec<(Descriptor, OciManifest, Vec<u8>)> = Vec::new();
    for descriptor in &index.manifests {
        let bytes = read_layout_blob(dir, descriptor)?;
        if bytes.len() as u64 != descriptor.size {
            return Err(digest_mismatch(format!(
                "index descriptor {} size mismatch",
                descriptor.digest
            )));
        }
        let manifest = match OciManifest::from_json(&bytes) {
            Ok(m) => m,
            // Non-manifest entries (e.g. a nested index) are not part
            // of the .lim artifact; skip them.
            Err(_) => continue,
        };
        let is_lim = manifest
            .layers
            .iter()
            .any(|l| l.media_type == MEDIA_TYPE_LIM_MANIFEST);
        if is_lim {
            if lim_manifest.is_some() {
                return Err(invalid(
                    "layout index lists more than one .lim artifact manifest",
                ));
            }
            lim_manifest = Some((descriptor.clone(), manifest, bytes));
        } else if manifest.artifact_type.as_deref() == Some(MEDIA_TYPE_LIM_TOC) {
            toc_manifests.push((descriptor.clone(), manifest, bytes));
        }
    }
    let (lim_descriptor, lim_manifest, lim_manifest_json) = lim_manifest.ok_or_else(|| {
        invalid("layout index.json lists no .lim artifact manifest (a layer with mediaType application/vnd.limnifs.image.v1+lim)")
    })?;
    let lim_manifest_digest = lim_descriptor.digest.clone();

    // Collect the layer blobs, checking names against the .lim manifest.
    let mut layer_blobs = Vec::with_capacity(lim_manifest.layers.len());
    let mut slab_names: Vec<String> = Vec::new();
    let mut metadata_name: Option<String> = None;
    let mut manifest_layer_seen = false;
    for layer in &lim_manifest.layers {
        match layer.media_type.as_str() {
            MEDIA_TYPE_LIM_MANIFEST => {
                if manifest_layer_seen {
                    return Err(invalid(
                        "artifact manifest has more than one .lim manifest layer",
                    ));
                }
                manifest_layer_seen = true;
                let title = layer
                    .annotations
                    .get(ANNOTATION_TITLE)
                    .map(String::as_str)
                    .unwrap_or("image.lim");
                validate_flat_name(title)?;
                let bytes = read_layout_blob(dir, layer)?;
                layer_blobs.push(ArtifactBlob {
                    descriptor: layer.clone(),
                    bytes,
                });
            }
            MEDIA_TYPE_LIM_SLAB => {
                let name = layer
                    .annotations
                    .get(ANNOTATION_SLAB_NAME)
                    .or_else(|| layer.annotations.get(ANNOTATION_TITLE))
                    .ok_or_else(|| {
                        invalid("slab layer carries no org.limnifs.slab.name annotation")
                    })?;
                validate_flat_name(name)?;
                if slab_names.iter().any(|n| n == name) {
                    return Err(invalid(format!("duplicate slab layer name {name:?}")));
                }
                slab_names.push(name.clone());
                let bytes = read_layout_blob(dir, layer)?;
                layer_blobs.push(ArtifactBlob {
                    descriptor: layer.clone(),
                    bytes,
                });
            }
            MEDIA_TYPE_LIM_METADATA => {
                let name = layer
                    .annotations
                    .get(ANNOTATION_METADATA_NAME)
                    .or_else(|| layer.annotations.get(ANNOTATION_TITLE))
                    .ok_or_else(|| {
                        invalid("metadata layer carries no org.limnifs.metadata.name annotation")
                    })?;
                validate_flat_name(name)?;
                if metadata_name.is_some() {
                    return Err(invalid(
                        "artifact manifest carries more than one metadata layer",
                    ));
                }
                metadata_name = Some(name.to_owned());
                let bytes = read_layout_blob(dir, layer)?;
                layer_blobs.push(ArtifactBlob {
                    descriptor: layer.clone(),
                    bytes,
                });
            }
            other => {
                return Err(invalid(format!(
                    "unsupported layer mediaType {other:?} in a .lim artifact manifest"
                )));
            }
        }
    }
    if !manifest_layer_seen {
        return Err(invalid("artifact manifest has no .lim manifest layer"));
    }
    // The `.lim` manifest blob (layer 0) carries the root and sidecar
    // names the rest of the artifact is checked against.
    let lim_blob_bytes = layer_blobs
        .iter()
        .find(|b| b.descriptor.media_type == MEDIA_TYPE_LIM_MANIFEST)
        .map(|b| b.bytes.clone())
        .ok_or_else(|| invalid("artifact manifest has no .lim manifest layer"))?;
    let expectations = lim_manifest_expectations(&lim_blob_bytes)?;
    if let Some(root) = lim_manifest.annotations.get(ANNOTATION_ROOT) {
        if root != &expectations.root {
            return Err(digest_mismatch(format!(
                "manifest root annotation {root} does not match the recomputed ManifestRoot {}",
                expectations.root
            )));
        }
    }
    if slab_names != expectations.slab_names {
        let mut a = slab_names.clone();
        let mut b = expectations.slab_names.clone();
        a.sort();
        b.sort();
        if a != b {
            return Err(invalid(format!(
                "slab layers {:?} do not match the .lim manifest slab sidecars {:?}",
                slab_names, expectations.slab_names
            )));
        }
    }
    match (&expectations.metadata_name, &metadata_name) {
        (None, Some(name)) => {
            return Err(invalid(format!(
                "artifact carries metadata layer {name:?} but the .lim manifest metadata is inline"
            )));
        }
        (Some(expected), None) => {
            return Err(invalid(format!(
                "artifact is missing the external metadata sidecar layer {expected:?}"
            )));
        }
        (Some(expected), Some(found)) if expected != found => {
            return Err(invalid(format!(
                "metadata layer name {found:?} does not match the .lim manifest metadata sidecar {expected:?}"
            )));
        }
        _ => {}
    }

    let lim = LimArtifact {
        manifest: lim_manifest.clone(),
        manifest_digest: lim_manifest_digest.clone(),
        manifest_descriptor: Descriptor::bare(
            MEDIA_TYPE_OCI_MANIFEST,
            lim_manifest_digest.clone(),
            lim_manifest_json.len() as u64,
        ),
        manifest_json: lim_manifest_json.clone(),
        blobs: layer_blobs,
    };

    // TOC via referrer manifest: the subject must be the .lim manifest.
    let mut toc: Option<TocAttachment> = None;
    if let Some((descriptor, manifest, _manifest_json)) = toc_manifests.first() {
        let Some(subject) = &manifest.subject else {
            return Err(invalid(format!(
                "TOC referrer manifest {} carries no subject",
                descriptor.digest
            )));
        };
        if subject.digest != lim_manifest_digest {
            return Err(digest_mismatch(format!(
                "TOC referrer subject {} does not match the .lim manifest digest {lim_manifest_digest}",
                subject.digest
            )));
        }
        if manifest.artifact_type.as_deref() != Some(MEDIA_TYPE_LIM_TOC) {
            return Err(invalid(format!(
                "referrer manifest {} is not a TOC artifact (artifactType {:?})",
                descriptor.digest, manifest.artifact_type
            )));
        }
        let toc_layers: Vec<&Descriptor> = manifest
            .layers
            .iter()
            .filter(|l| l.media_type == MEDIA_TYPE_LIM_TOC)
            .collect();
        if toc_layers.len() != 1 {
            return Err(invalid(format!(
                "TOC referrer manifest {} must carry exactly one TOC layer",
                descriptor.digest
            )));
        }
        let layer = toc_layers[0];
        let bytes = read_layout_blob(dir, layer)?;
        parse_toc_for_manifest(&bytes, &lim_blob_bytes)?;
        let name = manifest
            .annotations
            .get(ANNOTATION_TOC_NAME)
            .or_else(|| layer.annotations.get(ANNOTATION_TITLE))
            .cloned()
            .unwrap_or_else(|| "toc.json".to_owned());
        validate_flat_name(&name)?;
        if let Some(ann) = lim_manifest.annotations.get(ANNOTATION_TOC_DIGEST) {
            if ann != &layer.digest {
                return Err(digest_mismatch(format!(
                    "manifest TOC annotation digest {ann} disagrees with the referrer TOC blob digest {}",
                    layer.digest
                )));
            }
        }
        toc = Some(TocAttachment {
            bytes,
            digest: layer.digest.clone(),
            name,
            root: expectations.root.clone(),
            source: TocSource::Referrer,
            manifest_digest: Some(descriptor.digest.clone()),
        });
    }

    // Fall back to the manifest annotation (sidecar form).
    if toc.is_none() {
        if let Some(digest) = lim_manifest.annotations.get(ANNOTATION_TOC_DIGEST) {
            let size_text = lim_manifest
                .annotations
                .get(ANNOTATION_TOC_SIZE)
                .ok_or_else(|| {
                    invalid("manifest carries org.limnifs.toc.digest without org.limnifs.toc.size")
                })?;
            let size = size_text.parse::<u64>().map_err(|_| {
                invalid(format!(
                    "org.limnifs.toc.size {size_text:?} is not a number"
                ))
            })?;
            let descriptor = Descriptor::bare(MEDIA_TYPE_LIM_TOC, digest.clone(), size);
            let bytes = read_layout_blob(dir, &descriptor)?;
            parse_toc_for_manifest(&bytes, &lim_blob_bytes)?;
            let name = lim_manifest
                .annotations
                .get(ANNOTATION_TOC_NAME)
                .cloned()
                .unwrap_or_else(|| "toc.json".to_owned());
            validate_flat_name(&name)?;
            toc = Some(TocAttachment {
                bytes,
                digest: digest.clone(),
                name,
                root: expectations.root.clone(),
                source: TocSource::Annotation,
                manifest_digest: None,
            });
        }
    }

    Ok(LayoutContents { lim, toc })
}

// ---------------------------------------------------------------------------
// Materialization
// ---------------------------------------------------------------------------

/// Paths written by [`materialize_lim_artifact`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterializeSummary {
    /// The written `.lim` manifest path.
    pub manifest_path: PathBuf,
    /// The written slab sidecar paths, in artifact layer order.
    pub slab_paths: Vec<PathBuf>,
    /// The written external metadata sidecar path, if any.
    pub metadata_path: Option<PathBuf>,
    /// The written TOC sidecar path, if any.
    pub toc_path: Option<PathBuf>,
}

/// Write a pulled `.lim` artifact to `dest`: the `.lim` manifest, its
/// slab sidecars, the external metadata sidecar when present, and the
/// attached TOC sidecar. Every name is validated as a flat file name
/// before writing, so an untrusted artifact cannot escape `dest`.
pub fn materialize_lim_artifact(
    dest: &Path,
    lim: &LimArtifact,
    toc: Option<&TocAttachment>,
) -> Result<MaterializeSummary, OciError> {
    std::fs::create_dir_all(dest).map_err(|e| io_error(format!("create {}", dest.display()), e))?;
    let mut manifest_path: Option<PathBuf> = None;
    let mut slab_paths = Vec::new();
    let mut metadata_path: Option<PathBuf> = None;

    for blob in &lim.blobs {
        let descriptor = &blob.descriptor;
        match descriptor.media_type.as_str() {
            MEDIA_TYPE_LIM_MANIFEST => {
                if manifest_path.is_some() {
                    return Err(invalid("artifact has more than one .lim manifest blob"));
                }
                let title = descriptor
                    .annotations
                    .get(ANNOTATION_TITLE)
                    .map(String::as_str)
                    .unwrap_or("image.lim");
                validate_flat_name(title)?;
                let path = dest.join(title);
                write_file(&path, &blob.bytes)?;
                manifest_path = Some(path);
            }
            MEDIA_TYPE_LIM_SLAB => {
                let name = descriptor
                    .annotations
                    .get(ANNOTATION_SLAB_NAME)
                    .or_else(|| descriptor.annotations.get(ANNOTATION_TITLE))
                    .ok_or_else(|| invalid("slab blob carries no sidecar name annotation"))?;
                validate_flat_name(name)?;
                let path = dest.join(name);
                write_file(&path, &blob.bytes)?;
                slab_paths.push(path);
            }
            MEDIA_TYPE_LIM_METADATA => {
                let name = descriptor
                    .annotations
                    .get(ANNOTATION_METADATA_NAME)
                    .or_else(|| descriptor.annotations.get(ANNOTATION_TITLE))
                    .ok_or_else(|| invalid("metadata blob carries no sidecar name annotation"))?;
                validate_flat_name(name)?;
                let path = dest.join(name);
                write_file(&path, &blob.bytes)?;
                metadata_path = Some(path);
            }
            other => {
                return Err(invalid(format!(
                    "unsupported blob mediaType {other:?} while materializing"
                )));
            }
        }
    }
    let manifest_path =
        manifest_path.ok_or_else(|| invalid("artifact has no .lim manifest blob"))?;

    let toc_path = match toc {
        Some(toc) => {
            validate_flat_name(&toc.name)?;
            let path = dest.join(&toc.name);
            write_file(&path, &toc.bytes)?;
            Some(path)
        }
        None => None,
    };

    Ok(MaterializeSummary {
        manifest_path,
        slab_paths,
        metadata_path,
        toc_path,
    })
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<(), OciError> {
    std::fs::write(path, bytes).map_err(|e| io_error(format!("write {}", path.display()), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_round_trips_and_rejects_garbage() {
        for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let encoded = base64_encode(sample);
            assert_eq!(
                base64_decode(&encoded).expect("decode"),
                sample,
                "{encoded}"
            );
        }
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert!(base64_decode("Zm9v!").is_err());
    }

    #[test]
    fn digest_validation_fails_closed() {
        let ok = sha256_digest(b"hello");
        assert!(parse_sha256_digest(&ok).is_ok());
        assert!(parse_sha256_digest(&ok.replace("sha256:", "sha512:")).is_err());
        assert!(parse_sha256_digest("sha256:abc").is_err());
        assert!(parse_sha256_digest(
            "sha256:GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"
        )
        .is_err());
        assert!(verify_blob(b"hello", &ok, 5).is_ok());
        assert!(verify_blob(b"hello!", &ok, 5).is_err());
        assert!(verify_blob(b"hello", &ok, 6).is_err());
    }

    #[test]
    fn flat_names_refuse_path_escapes() {
        assert!(validate_flat_name("slab-0-abcd.bin").is_ok());
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b", "a\nb"] {
            assert!(validate_flat_name(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn empty_config_descriptor_matches_oci() {
        assert_eq!(EMPTY_CONFIG_BYTES, b"{}");
        assert_eq!(sha256_digest(EMPTY_CONFIG_BYTES), EMPTY_CONFIG_DIGEST);
        assert_eq!(EMPTY_CONFIG_BYTES.len() as u64, EMPTY_CONFIG_SIZE);
    }
}
