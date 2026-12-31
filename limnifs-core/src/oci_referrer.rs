//! OCI 1.1 referrer helpers for provenance artifacts (#661).
//!
//! OCI distribution 1.1 attaches signatures, SBOMs and attestations to
//! an image as *referrers*: an OCI image manifest whose `artifactType`
//! names the artifact kind and whose `subject` descriptor points at the
//! subject manifest. This module implements the pure-JSON pieces
//! offline — content descriptors, the referrer manifest, the Referrers
//! API index, and attaching a referrer to an OCI image layout
//! directory — without a registry client.
//!
//! Registry push/pull is a separate concern (#659); these helpers are
//! additive and self-contained, and depend only on `sha2` + `serde`
//! (no signing feature required).
//!
//! ## What a referrer looks like
//!
//! ```json
//! {
//!   "schemaVersion": 2,
//!   "mediaType": "application/vnd.oci.image.manifest.v1+json",
//!   "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json",
//!   "config": {
//!     "mediaType": "application/vnd.oci.empty.v1+json",
//!     "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
//!     "size": 2
//!   },
//!   "layers": [ { "mediaType": "...", "digest": "sha256:...", "size": 123 } ],
//!   "subject": { "mediaType": "application/vnd.oci.image.manifest.v1+json",
//!                "digest": "sha256:...", "size": 456 }
//! }
//! ```
//!
//! `OciReferrerManifest::for_artifact` builds exactly that shape; the
//! empty config is the OCI 1.1 `application/vnd.oci.empty.v1+json`
//! blob (`{}`, SHA-256 `44136fa3…`).

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// OCI image manifest media type (`schemaVersion: 2`).
pub const OCI_IMAGE_MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
/// OCI image index media type (the Referrers API response body).
pub const OCI_IMAGE_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
/// OCI 1.1 empty config media type.
pub const OCI_EMPTY_CONFIG_MEDIA_TYPE: &str = "application/vnd.oci.empty.v1+json";
/// Digest of the empty config blob `{}` (§ the OCI 1.1 spec).
pub const OCI_EMPTY_CONFIG_DIGEST: &str =
    "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
/// Bytes of the empty config blob.
pub const OCI_EMPTY_CONFIG_BYTES: &[u8] = b"{}";
/// Size of the empty config blob.
pub const OCI_EMPTY_CONFIG_SIZE: u64 = 2;

/// Errors from the OCI referrer helpers.
#[derive(Debug)]
pub enum ReferrerError {
    /// Malformed descriptor, manifest, index, or non-SHA-256 digest.
    Invalid(String),
    /// Filesystem error while reading/writing an OCI layout directory.
    Io(std::io::Error),
}

impl fmt::Display for ReferrerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(f, "oci referrer: {reason}"),
            Self::Io(source) => write!(f, "oci referrer: {source}"),
        }
    }
}

impl std::error::Error for ReferrerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Invalid(_) => None,
            Self::Io(source) => Some(source),
        }
    }
}

impl From<std::io::Error> for ReferrerError {
    fn from(source: std::io::Error) -> Self {
        Self::Io(source)
    }
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!(
        "sha256:{}",
        crate::serde_hex::encode(&Sha256::digest(bytes))
    )
}

/// Validate a `sha256:<64 lowercase hex>` digest string.
fn validate_digest(digest: &str) -> Result<(), ReferrerError> {
    let Some(hex) = digest.strip_prefix("sha256:") else {
        return Err(ReferrerError::Invalid(format!(
            "digest {digest:?} is not a sha256:<hex> digest"
        )));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(ReferrerError::Invalid(format!(
            "digest {digest:?} is not 64 lowercase hex characters after sha256:"
        )));
    }
    Ok(())
}

/// OCI content descriptor (`application/vnd.oci.descriptor.v1+json`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciDescriptor {
    /// Content media type.
    pub media_type: String,
    /// `sha256:<64 lowercase hex>` content digest.
    pub digest: String,
    /// Content byte length.
    pub size: u64,
    /// Artifact type, when this descriptor names a referrer manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_type: Option<String>,
    /// Free-form annotations (deterministic: `BTreeMap`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl OciDescriptor {
    /// Descriptor for `bytes` with SHA-256 content digest.
    #[must_use]
    pub fn for_bytes(media_type: impl Into<String>, bytes: &[u8]) -> Self {
        Self {
            media_type: media_type.into(),
            digest: sha256_digest(bytes),
            size: bytes.len() as u64,
            artifact_type: None,
            annotations: BTreeMap::new(),
        }
    }

    /// Check that `digest` is a `sha256:<64 lowercase hex>` string.
    ///
    /// # Errors
    ///
    /// Returns [`ReferrerError::Invalid`] on any other digest shape.
    pub fn validate(&self) -> Result<(), ReferrerError> {
        validate_digest(&self.digest)
    }

    /// The 64-hex part of a valid `sha256:` digest.
    #[must_use]
    pub fn sha256_hex(&self) -> Option<&str> {
        let hex = self.digest.strip_prefix("sha256:")?;
        (hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
            .then_some(hex)
    }
}

/// OCI image manifest that refers to a subject (`artifactType` +
/// `subject` + one layer carrying the artifact bytes).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciReferrerManifest {
    /// Always `2` for OCI image manifests.
    pub schema_version: u32,
    /// [`OCI_IMAGE_MANIFEST_MEDIA_TYPE`].
    pub media_type: String,
    /// The kind of artifact this manifest refers to (e.g. the Sigstore
    /// bundle media type).
    pub artifact_type: String,
    /// Empty OCI 1.1 config descriptor.
    pub config: OciDescriptor,
    /// Artifact layer descriptors (the Sigstore bundle blob).
    pub layers: Vec<OciDescriptor>,
    /// Descriptor of the subject the artifact refers to.
    pub subject: OciDescriptor,
    /// Optional annotations (deterministic: `BTreeMap`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
}

impl OciReferrerManifest {
    /// Build a minimal referrer manifest attaching one artifact layer
    /// to `subject`.
    #[must_use]
    pub fn for_artifact(
        subject: OciDescriptor,
        artifact_type: impl Into<String>,
        layer_media_type: impl Into<String>,
        artifact_bytes: &[u8],
    ) -> Self {
        Self {
            schema_version: 2,
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_string(),
            artifact_type: artifact_type.into(),
            config: OciDescriptor {
                media_type: OCI_EMPTY_CONFIG_MEDIA_TYPE.to_string(),
                digest: OCI_EMPTY_CONFIG_DIGEST.to_string(),
                size: OCI_EMPTY_CONFIG_SIZE,
                artifact_type: None,
                annotations: BTreeMap::new(),
            },
            layers: vec![OciDescriptor::for_bytes(layer_media_type, artifact_bytes)],
            subject,
            annotations: BTreeMap::new(),
        }
    }

    /// Deterministic compact JSON bytes (the blob the descriptor names).
    #[must_use]
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("OCI referrer manifest is a plain serde struct")
    }

    /// Parse and validate a referrer manifest from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ReferrerError::Invalid`] on malformed JSON, a schema
    /// version/media type that is not an OCI image manifest, or a
    /// non-SHA-256 subject digest.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ReferrerError> {
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| ReferrerError::Invalid(format!("referrer manifest JSON: {e}")))?;
        if manifest.schema_version != 2 || manifest.media_type != OCI_IMAGE_MANIFEST_MEDIA_TYPE {
            return Err(ReferrerError::Invalid(format!(
                "not an OCI image manifest (schemaVersion {}, mediaType {:?})",
                manifest.schema_version, manifest.media_type
            )));
        }
        manifest.subject.validate()?;
        for layer in &manifest.layers {
            layer.validate()?;
        }
        Ok(manifest)
    }

    /// Content descriptor of this manifest (SHA-256 over
    /// [`Self::to_json_bytes`]).
    #[must_use]
    pub fn descriptor(&self) -> OciDescriptor {
        OciDescriptor::for_bytes(OCI_IMAGE_MANIFEST_MEDIA_TYPE, &self.to_json_bytes())
    }
}

/// OCI image index listing referrers (the Referrers API response body).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciReferrersIndex {
    /// Always `2`.
    pub schema_version: u32,
    /// [`OCI_IMAGE_INDEX_MEDIA_TYPE`].
    pub media_type: String,
    /// One descriptor per referrer manifest.
    pub manifests: Vec<OciDescriptor>,
}

impl OciReferrersIndex {
    /// Index of `manifests` (deterministic order as supplied).
    #[must_use]
    pub fn new(manifests: Vec<OciDescriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: OCI_IMAGE_INDEX_MEDIA_TYPE.to_string(),
            manifests,
        }
    }

    /// Deterministic compact JSON bytes.
    #[must_use]
    pub fn to_json_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("OCI referrers index is a plain serde struct")
    }
}

/// Referrers API index JSON for `referrers` (compact, no whitespace).
///
/// # Errors
///
/// Returns [`ReferrerError::Invalid`] if any descriptor digest is not
/// `sha256:<64 hex>`.
pub fn referrers_index_json(referrers: &[OciDescriptor]) -> Result<String, ReferrerError> {
    for descriptor in referrers {
        descriptor.validate()?;
    }
    let index = OciReferrersIndex::new(referrers.to_vec());
    String::from_utf8(index.to_json_bytes())
        .map_err(|_| ReferrerError::Invalid("referrers index is not UTF-8".into()))
}

/// Write `bytes` to `blobs/sha256/<hex>` when the blob is not already
/// present (content-addressed, idempotent).
fn write_blob(blobs: &Path, hex: &str, bytes: &[u8]) -> Result<(), ReferrerError> {
    let path = blobs.join(hex);
    if path.exists() {
        return Ok(());
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Attach `artifact_bytes` to `layout_dir` as an OCI referrer of
/// `subject`.
///
/// Writes the artifact blob, the empty config blob, and the referrer
/// manifest blob under `blobs/sha256/`, then appends the referrer
/// manifest descriptor to `index.json`'s `manifests` array (an existing
/// descriptor with the same digest is not duplicated). Returns the
/// referrer manifest descriptor.
///
/// # Errors
///
/// Returns [`ReferrerError::Invalid`] for a malformed subject
/// descriptor or `index.json`, and [`ReferrerError::Io`] for
/// filesystem failures.
pub fn attach_referrer_to_layout(
    layout_dir: &Path,
    subject: &OciDescriptor,
    artifact_type: &str,
    layer_media_type: &str,
    artifact_bytes: &[u8],
) -> Result<OciDescriptor, ReferrerError> {
    subject.validate()?;
    let blobs = layout_dir.join("blobs").join("sha256");
    std::fs::create_dir_all(&blobs)?;

    let layer = OciDescriptor::for_bytes(layer_media_type, artifact_bytes);
    let layer_hex = layer
        .sha256_hex()
        .ok_or_else(|| ReferrerError::Invalid("layer digest is not sha256".into()))?
        .to_owned();
    write_blob(&blobs, &layer_hex, artifact_bytes)?;

    // Empty OCI 1.1 config blob; verify the constant against its bytes.
    let config_hex = OCI_EMPTY_CONFIG_DIGEST
        .strip_prefix("sha256:")
        .expect("OCI_EMPTY_CONFIG_DIGEST is a sha256 digest");
    if sha256_digest(OCI_EMPTY_CONFIG_BYTES) != OCI_EMPTY_CONFIG_DIGEST {
        return Err(ReferrerError::Invalid(
            "OCI_EMPTY_CONFIG_DIGEST does not match the empty config bytes".into(),
        ));
    }
    write_blob(&blobs, config_hex, OCI_EMPTY_CONFIG_BYTES)?;

    let manifest = OciReferrerManifest::for_artifact(
        subject.clone(),
        artifact_type,
        layer_media_type,
        artifact_bytes,
    );
    let manifest_bytes = manifest.to_json_bytes();
    let manifest_desc = OciDescriptor::for_bytes(OCI_IMAGE_MANIFEST_MEDIA_TYPE, &manifest_bytes);
    let manifest_hex = manifest_desc
        .sha256_hex()
        .ok_or_else(|| ReferrerError::Invalid("manifest digest is not sha256".into()))?
        .to_owned();
    write_blob(&blobs, &manifest_hex, &manifest_bytes)?;

    let index_path = layout_dir.join("index.json");
    let index_text = std::fs::read(&index_path)?;
    let mut index: serde_json::Value = serde_json::from_slice(&index_text)
        .map_err(|e| ReferrerError::Invalid(format!("index.json: {e}")))?;
    let manifests = index
        .get_mut("manifests")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| ReferrerError::Invalid("index.json: missing manifests array".into()))?;
    if !manifests.iter().any(|entry| {
        entry.get("digest").and_then(serde_json::Value::as_str) == Some(&manifest_desc.digest)
    }) {
        let desc = serde_json::to_value(&manifest_desc)
            .map_err(|e| ReferrerError::Invalid(format!("referrer descriptor: {e}")))?;
        manifests.push(desc);
    }
    let mut out = serde_json::to_vec(&index)
        .map_err(|e| ReferrerError::Invalid(format!("index.json serialize: {e}")))?;
    out.push(b'\n');
    std::fs::write(&index_path, out)?;
    Ok(manifest_desc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_layout(name: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "limnifs-oci-referrer-{name}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("blobs/sha256")).expect("mkdir");
        std::fs::write(
            dir.join("oci-layout"),
            "{\"imageLayoutVersion\":\"1.0.0\"}\n",
        )
        .expect("layout");
        std::fs::write(
            dir.join("index.json"),
            "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[]}\n",
        )
        .expect("index");
        dir
    }

    #[test]
    fn empty_config_digest_matches_bytes() {
        assert_eq!(
            sha256_digest(OCI_EMPTY_CONFIG_BYTES),
            OCI_EMPTY_CONFIG_DIGEST
        );
        assert_eq!(OCI_EMPTY_CONFIG_BYTES.len() as u64, OCI_EMPTY_CONFIG_SIZE);
    }

    #[test]
    fn referrer_manifest_shape_and_round_trip() {
        let bundle = b"{\"mediaType\":\"application/vnd.dev.sigstore.bundle.v0.3+json\"}";
        let subject_blob = b"image-manifest-bytes";
        let subject = OciDescriptor::for_bytes(OCI_IMAGE_MANIFEST_MEDIA_TYPE, subject_blob);
        assert_eq!(subject.size, subject_blob.len() as u64);
        assert!(subject.sha256_hex().is_some());

        let manifest = OciReferrerManifest::for_artifact(
            subject.clone(),
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            bundle,
        );
        assert_eq!(manifest.schema_version, 2);
        assert_eq!(manifest.media_type, OCI_IMAGE_MANIFEST_MEDIA_TYPE);
        assert_eq!(manifest.config.media_type, OCI_EMPTY_CONFIG_MEDIA_TYPE);
        assert_eq!(manifest.config.digest, OCI_EMPTY_CONFIG_DIGEST);
        assert_eq!(manifest.config.size, 2);
        assert_eq!(manifest.subject, subject);
        assert_eq!(manifest.layers.len(), 1);
        assert_eq!(manifest.layers[0].digest, sha256_digest(bundle));
        assert_eq!(manifest.layers[0].size, bundle.len() as u64);

        let json = manifest.to_json_bytes();
        let parsed = OciReferrerManifest::from_json_bytes(&json).expect("parse");
        assert_eq!(parsed, manifest);
        // Deterministic serialization.
        assert_eq!(parsed.to_json_bytes(), json);

        let desc = manifest.descriptor();
        assert_eq!(desc.media_type, OCI_IMAGE_MANIFEST_MEDIA_TYPE);
        assert_eq!(desc.digest, sha256_digest(&json));
        assert_eq!(desc.size, json.len() as u64);
    }

    #[test]
    fn referrer_manifest_rejects_wrong_shape() {
        let manifest = OciReferrerManifest::for_artifact(
            OciDescriptor::for_bytes(OCI_IMAGE_MANIFEST_MEDIA_TYPE, b"subject"),
            "application/test",
            "application/test",
            b"payload",
        );
        assert!(OciReferrerManifest::from_json_bytes(b"not json").is_err());
        let mut bad_version = manifest.clone();
        bad_version.schema_version = 1;
        assert!(OciReferrerManifest::from_json_bytes(&bad_version.to_json_bytes()).is_err());
        let mut bad_subject = manifest;
        bad_subject.subject.digest = "md5:deadbeef".into();
        assert!(OciReferrerManifest::from_json_bytes(&bad_subject.to_json_bytes()).is_err());
    }

    #[test]
    fn attach_referrer_to_layout_writes_blobs_and_index_without_duplicates() {
        let dir = temp_layout("attach");
        let subject = OciDescriptor::for_bytes(OCI_IMAGE_MANIFEST_MEDIA_TYPE, b"subject-bytes");
        let bundle = b"sigstore-bundle-json";
        let desc = attach_referrer_to_layout(
            &dir,
            &subject,
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            bundle,
        )
        .expect("attach");

        // Artifact blob and referrer manifest blob are content-addressed.
        let blob_path = dir
            .join("blobs/sha256")
            .join(desc.sha256_hex().expect("hex"));
        let manifest_bytes = std::fs::read(&blob_path).expect("manifest blob");
        assert_eq!(sha256_digest(&manifest_bytes), desc.digest);
        let parsed = OciReferrerManifest::from_json_bytes(&manifest_bytes).expect("manifest");
        assert_eq!(parsed.subject, subject);
        assert_eq!(parsed.layers[0].digest, sha256_digest(bundle));
        let layer_path = dir
            .join("blobs/sha256")
            .join(parsed.layers[0].sha256_hex().expect("layer hex"));
        assert_eq!(std::fs::read(layer_path).expect("layer blob"), bundle);
        let config_path = dir
            .join("blobs/sha256")
            .join(OCI_EMPTY_CONFIG_DIGEST.strip_prefix("sha256:").unwrap());
        assert_eq!(
            std::fs::read(config_path).expect("config blob"),
            OCI_EMPTY_CONFIG_BYTES
        );

        // index.json carries the referrer descriptor once.
        let index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("index.json")).expect("index"))
                .expect("index json");
        let manifests = index["manifests"].as_array().expect("manifests");
        assert_eq!(manifests.len(), 1);
        assert_eq!(manifests[0]["digest"].as_str(), Some(desc.digest.as_str()));

        // Attaching the same artifact again is idempotent.
        attach_referrer_to_layout(
            &dir,
            &subject,
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            "application/vnd.dev.sigstore.bundle.v0.3+json",
            bundle,
        )
        .expect("attach again");
        let index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("index.json")).expect("index"))
                .expect("index json");
        assert_eq!(index["manifests"].as_array().expect("manifests").len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn referrers_index_json_lists_descriptors() {
        let desc = OciDescriptor::for_bytes(OCI_IMAGE_MANIFEST_MEDIA_TYPE, b"referrer");
        let json = referrers_index_json(std::slice::from_ref(&desc)).expect("index");
        let parsed: OciReferrersIndex = serde_json::from_str(&json).expect("parse index");
        assert_eq!(parsed.schema_version, 2);
        assert_eq!(parsed.media_type, OCI_IMAGE_INDEX_MEDIA_TYPE);
        assert_eq!(parsed.manifests, vec![desc]);

        let bad = OciDescriptor {
            media_type: OCI_IMAGE_MANIFEST_MEDIA_TYPE.into(),
            digest: "sha256:zz".into(),
            size: 1,
            artifact_type: None,
            annotations: BTreeMap::new(),
        };
        assert!(referrers_index_json(&[bad]).is_err());
    }
}
