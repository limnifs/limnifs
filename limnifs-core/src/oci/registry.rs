//! OCI distribution client for `.lim` artifacts (#659) — the engine
//! behind `limni push` / `limni pull`.
//!
//! Speaks the [OCI distribution spec][dist] v1.1 over the hand-rolled
//! HTTP/1.1 client in [`crate::http_locator`] (no HTTP crate, no async,
//! no shell-out; `https://` registries need the opt-in `http-tls`
//! feature):
//!
//! - **Blobs**: `HEAD` existence check (dedup — an existing blob is
//!   never re-uploaded), optional cross-repository mount
//!   (`POST /v2/<name>/blobs/uploads/?mount=<digest>&from=<repo>`), and
//!   the two-step `POST` + `PUT <location>?digest=<digest>` upload.
//!   Every downloaded blob is verified against its descriptor's size
//!   and SHA-256 digest before it is trusted.
//! - **Manifests**: `PUT`/`GET /v2/<name>/manifests/<reference>`; a
//!   pulled manifest referenced by digest must hash to that digest, and
//!   a `Docker-Content-Digest` response header that disagrees with the
//!   body fails closed.
//! - **Referrers**: the TOC referrer manifest (pushed by digest with
//!   `subject` = the `.lim` manifest) is discovered through
//!   `GET /v2/<name>/referrers/<digest>`; a registry without the
//!   referrers API gets the OCI 1.1 fallback tag schema
//!   (`<algo>-<hex>` index manifest). Pulling also falls back to the
//!   `org.limnifs.toc.digest` annotation on the `.lim` manifest (the
//!   annotation/sidecar form).
//! - **Auth**: `WWW-Authenticate` challenge negotiation for `Bearer`
//!   (token endpoint queried with `service` + `scope`; Basic
//!   credentials from the environment or the Docker config feed the
//!   token endpoint) and `Basic`. Credentials come from
//!   `LIMNI_REGISTRY_USERNAME` / `LIMNI_REGISTRY_PASSWORD` /
//!   `LIMNI_REGISTRY_TOKEN`, or `~/.docker/config.json` `auths.<host>`
//!   (`auth` base64 or `identitytoken`). Secrets never appear in `Debug`
//!   output or error messages. Under the `s3-auth` feature a
//!   [`crate::sigv4::SigV4Signer`] can sign every request
//!   ([`RegistryClient::with_sigv4`]) — AWS SigV4 over the same
//!   credential rules as the S3 locator.
//! - **Retry**: transient transport errors and HTTP 429/5xx are retried
//!   up to [`RegistryConfig::max_attempts`] with a bounded backoff;
//!   redirects (`Location`) are followed up to four hops (presigned
//!   redirect targets are fetched without the registry `Authorization`
//!   header).
//! - **Limits**: blob sizes are capped by [`RegistryConfig::max_blob_bytes`]
//!   (fail-closed, before network I/O when the descriptor announces an
//!   over-cap size) and manifests/indexes by
//!   [`RegistryConfig::max_manifest_bytes`].
//!
//! [dist]: https://github.com/opencontainers/distribution-spec/blob/main/spec.md

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use super::{
    base64_decode, base64_encode, digest_mismatch, invalid, parse_sha256_digest, registry_error,
    sha256_digest, sha256_hex, too_large, validate_flat_name, verify_blob, ArtifactBlob,
    Descriptor, LimArtifact, LimManifestExpectations, OciError, OciIndex, OciManifest, TocArtifact,
    TocAttachment, TocSource, ANNOTATION_METADATA_NAME, ANNOTATION_ROOT, ANNOTATION_SLAB_NAME,
    ANNOTATION_TITLE, ANNOTATION_TOC_DIGEST, ANNOTATION_TOC_NAME, ANNOTATION_TOC_SIZE,
    EMPTY_CONFIG_BYTES, EMPTY_CONFIG_DIGEST, EMPTY_CONFIG_SIZE, MEDIA_TYPE_LIM_MANIFEST,
    MEDIA_TYPE_LIM_METADATA, MEDIA_TYPE_LIM_SLAB, MEDIA_TYPE_LIM_TOC, MEDIA_TYPE_OCI_EMPTY_CONFIG,
    MEDIA_TYPE_OCI_INDEX, MEDIA_TYPE_OCI_MANIFEST,
};
use crate::fetch::LocatorError;
use crate::http_locator::{FullResponse, HttpLocator};
use crate::oci::{lim_manifest_expectations, parse_toc_for_manifest};
use crate::oci_referrer::{OciDescriptor as ReferrerDescriptor, OciReferrerManifest};

/// Default per-blob size ceiling (128 MiB: covers the 64 MiB slab
/// ceiling and a manifest/metadata blob with headroom).
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 128 * 1024 * 1024;
/// Default manifest / index ceiling (4 MiB).
pub const DEFAULT_MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Default attempts per request on transient failures.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 4;
/// Default backoff before the first retry (doubles per attempt, capped
/// at 500 ms).
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(20);

// ---------------------------------------------------------------------------
// Reference parsing
// ---------------------------------------------------------------------------

/// A parsed OCI distribution reference:
/// `[scheme://]host[:port]/repository[:tag|@digest]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryReference {
    /// `http` or `https`.
    pub scheme: String,
    /// Host name (or bracketed IPv6 literal), without the port.
    pub host: String,
    /// Port (explicit, or the scheme default).
    pub port: u16,
    /// Repository name (`library/python`, `team/app`, ...).
    pub repository: String,
    /// Tag or `sha256:<hex>` digest.
    pub reference: String,
}

impl RegistryReference {
    /// True when `reference` is a `sha256:` digest rather than a tag.
    #[must_use]
    pub fn is_digest(&self) -> bool {
        self.reference.starts_with("sha256:")
    }

    /// Default port of `scheme`.
    fn default_port(scheme: &str) -> Option<u16> {
        match scheme {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        }
    }

    /// `scheme://host[:port]` (the port is omitted when it is the
    /// scheme default).
    #[must_use]
    pub fn origin(&self) -> String {
        if Self::default_port(&self.scheme) == Some(self.port) {
            format!("{}://{}", self.scheme, self.host)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }

    /// The `Host` header value (`host` or `host:port` when the port is
    /// not the scheme default).
    #[must_use]
    pub fn host_header(&self) -> String {
        if Self::default_port(&self.scheme) == Some(self.port) {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Split `host[:port]` (or `[v6]:port`) given the scheme default port.
fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), OciError> {
    if authority.is_empty() {
        return Err(registry_error("registry reference has an empty host"));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(registry_error(format!(
                "malformed IPv6 registry host {authority:?}"
            )));
        };
        let host = format!("[{}]", &rest[..end]);
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Ok((host, default_port));
        }
        let Some(port_str) = tail.strip_prefix(':') else {
            return Err(registry_error(format!(
                "malformed registry authority {authority:?}"
            )));
        };
        let port = port_str
            .parse::<u16>()
            .map_err(|_| registry_error(format!("invalid registry port in {authority:?}")))?;
        return Ok((host, port));
    }
    match authority.rfind(':') {
        Some(pos) => {
            let host = &authority[..pos];
            if host.is_empty() {
                return Err(registry_error(format!(
                    "malformed registry authority {authority:?}"
                )));
            }
            let port = authority[pos + 1..]
                .parse::<u16>()
                .map_err(|_| registry_error(format!("invalid registry port in {authority:?}")))?;
            Ok((host.to_owned(), port))
        }
        None => Ok((authority.to_owned(), default_port)),
    }
}

/// Validate an OCI distribution repository name: slash-separated
/// lowercase alphanumeric segments with `.`, `_`, or `-` separators;
/// no empty/`.`/`..` segments.
pub fn validate_repository(repository: &str) -> Result<(), OciError> {
    if repository.is_empty() {
        return Err(registry_error("empty repository name"));
    }
    for segment in repository.split('/') {
        let bytes = segment.as_bytes();
        if bytes.is_empty() || segment == "." || segment == ".." {
            return Err(registry_error(format!(
                "invalid repository {repository:?}: empty or dot path segment"
            )));
        }
        if !bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        }) {
            return Err(registry_error(format!(
                "invalid repository {repository:?}: allowed characters are a-z, 0-9, '.', '_', '-' and '/'"
            )));
        }
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return Err(registry_error(format!(
                "invalid repository {repository:?}: each segment must start and end alphanumeric"
            )));
        }
    }
    Ok(())
}

/// Validate a tag (`[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`) or a `sha256:`
/// digest.
pub fn validate_reference(reference: &str) -> Result<(), OciError> {
    if reference.starts_with("sha256:") {
        return parse_sha256_digest(reference).map(|_| ());
    }
    let bytes = reference.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(registry_error(format!(
            "invalid manifest reference {reference:?}: tags are 1..=128 characters"
        )));
    }
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if !first_ok || !rest_ok {
        return Err(registry_error(format!(
            "invalid manifest reference {reference:?}"
        )));
    }
    Ok(())
}

/// Parse an OCI distribution reference:
/// `[http(s)://]host[:port]/repository[:tag|@sha256:<hex>]`.
///
/// Without an explicit scheme the reference uses `https`, or `http`
/// when `plain_http` is set. Ports default to the scheme default.
/// A missing tag means `latest`. Everything is validated before any
/// network I/O (control characters, whitespace, path traversal).
pub fn parse_reference(input: &str, plain_http: bool) -> Result<RegistryReference, OciError> {
    if input.is_empty() {
        return Err(registry_error("empty registry reference"));
    }
    if input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(registry_error(format!(
            "registry reference {input:?} contains whitespace or control characters"
        )));
    }
    let trimmed = input;
    let (explicit_scheme, rest) = if let Some(r) = trimmed.strip_prefix("http://") {
        (Some("http"), r)
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        (Some("https"), r)
    } else {
        (None, trimmed)
    };
    let scheme = match explicit_scheme {
        Some(s) => s.to_owned(),
        None if plain_http => "http".to_owned(),
        None => "https".to_owned(),
    };
    let default_port = RegistryReference::default_port(&scheme)
        .ok_or_else(|| registry_error(format!("unsupported scheme {scheme:?}")))?;
    if rest.is_empty() {
        return Err(registry_error("registry reference has no path"));
    }
    let slash = rest.find('/').ok_or_else(|| {
        registry_error(format!(
            "registry reference {input:?} must be <host>/<repository>[:tag]"
        ))
    })?;
    let authority = &rest[..slash];
    let remainder = &rest[slash + 1..];
    if remainder.is_empty() {
        return Err(registry_error(format!(
            "registry reference {input:?} has no repository"
        )));
    }
    let (host, port) = split_host_port(authority, default_port)?;

    // Split an optional @digest, then a :tag after the last '/'.
    let (before_at, at_digest) = match remainder.split_once('@') {
        Some((before, digest)) => (before, Some(digest)),
        None => (remainder, None),
    };
    let (repository, tag) = match at_digest {
        Some(_) => (before_at, None),
        None => {
            let search_from = before_at.rfind('/').map_or(0, |p| p + 1);
            match before_at[search_from..].find(':') {
                Some(rel) => {
                    let colon = search_from + rel;
                    (&before_at[..colon], Some(&before_at[colon + 1..]))
                }
                None => (before_at, None),
            }
        }
    };
    let reference = match (at_digest, tag) {
        (Some(digest), _) => digest.to_owned(),
        (None, Some(tag)) => tag.to_owned(),
        (None, None) => "latest".to_owned(),
    };
    validate_repository(repository)?;
    validate_reference(&reference)?;
    Ok(RegistryReference {
        scheme,
        host,
        port,
        repository: repository.to_owned(),
        reference,
    })
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/// Registry credentials: a static bearer token and/or a username/password
/// pair (Basic on the token endpoint or a Basic challenge). `Debug`
/// redacts the password and token.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct RegistryAuth {
    /// Username (from `LIMNI_REGISTRY_USERNAME` or Docker config).
    pub username: Option<String>,
    /// Password (from `LIMNI_REGISTRY_PASSWORD` or Docker config).
    pub password: Option<String>,
    /// Static bearer token (`LIMNI_REGISTRY_TOKEN` or a Docker config
    /// `identitytoken`).
    pub token: Option<String>,
}

impl fmt::Debug for RegistryAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryAuth")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl RegistryAuth {
    /// Credentials from the standard LimniFS registry environment
    /// variables: `LIMNI_REGISTRY_USERNAME`, `LIMNI_REGISTRY_PASSWORD`,
    /// `LIMNI_REGISTRY_TOKEN` (empty values ignored).
    #[must_use]
    pub fn from_env() -> Self {
        let get = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        Self {
            username: get("LIMNI_REGISTRY_USERNAME"),
            password: get("LIMNI_REGISTRY_PASSWORD"),
            token: get("LIMNI_REGISTRY_TOKEN"),
        }
    }

    /// Read the `auths.<host>` entry of the Docker config file
    /// (`$DOCKER_CONFIG/config.json`, else `~/.docker/config.json`):
    /// the `auth` field is base64 of `username:password`; an
    /// `identitytoken` is a bearer token. Missing/unreadable config is
    /// not an error (returns empty credentials).
    #[must_use]
    pub fn from_docker_config(host: &str) -> Self {
        let dir = std::env::var_os("DOCKER_CONFIG")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".docker"))
            });
        let Some(dir) = dir else {
            return Self::default();
        };
        let path = dir.join("config.json");
        let Ok(text) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
            return Self::default();
        };
        let Some(auths) = value.get("auths").and_then(|a| a.as_object()) else {
            return Self::default();
        };
        for (key, entry) in auths {
            let normalized = key
                .strip_prefix("https://")
                .or_else(|| key.strip_prefix("http://"))
                .unwrap_or(key)
                .trim_end_matches('/');
            if normalized != host && key != host {
                continue;
            }
            let mut out = Self::default();
            if let Some(auth) = entry.get("auth").and_then(|v| v.as_str()) {
                if let Ok(decoded) = base64_decode(auth) {
                    if let Ok(pair) = String::from_utf8(decoded) {
                        if let Some((user, pass)) = pair.split_once(':') {
                            out.username = Some(user.to_owned());
                            out.password = Some(pass.to_owned());
                        }
                    }
                }
            }
            if let Some(token) = entry
                .get("identitytoken")
                .and_then(|v| v.as_str())
                .filter(|t| !t.is_empty())
            {
                out.token = Some(token.to_owned());
            }
            if out.username.is_some() || out.token.is_some() {
                return out;
            }
        }
        Self::default()
    }

    /// Fill missing fields from the Docker config entry for `host`;
    /// explicit credentials win.
    #[must_use]
    pub fn resolved_for(&self, host: &str) -> Self {
        let mut out = self.clone();
        let has_basic = out.username.is_some() && out.password.is_some();
        if out.token.is_some() && has_basic {
            return out;
        }
        let docker = Self::from_docker_config(host);
        if out.token.is_none() {
            out.token = docker.token;
        }
        if !(out.username.is_some() && out.password.is_some()) {
            if out.username.is_none() {
                out.username = docker.username;
            }
            if out.password.is_none() {
                out.password = docker.password;
            }
        }
        out
    }

    /// `Authorization: Basic ...` header value when both username and
    /// password are present.
    fn basic_header(&self) -> Option<String> {
        let user = self.username.as_deref()?;
        let pass = self.password.as_deref()?;
        let encoded = base64_encode(format!("{user}:{pass}").as_bytes());
        Some(format!("Basic {encoded}"))
    }
}

// ---------------------------------------------------------------------------
// Client configuration and reports
// ---------------------------------------------------------------------------

/// [`RegistryClient`] configuration.
#[derive(Clone, Debug)]
pub struct RegistryConfig {
    /// Parse schemeless references as `http://` (for registries without
    /// TLS, e.g. a local test registry). An explicit `http://` or
    /// `https://` reference scheme always wins.
    pub plain_http: bool,
    /// Per-blob size ceiling in bytes (default [`DEFAULT_MAX_BLOB_BYTES`]).
    pub max_blob_bytes: u64,
    /// Manifest / index size ceiling in bytes (default
    /// [`DEFAULT_MAX_MANIFEST_BYTES`]).
    pub max_manifest_bytes: u64,
    /// Attempts per request on transient failures (default
    /// [`DEFAULT_MAX_ATTEMPTS`]); `1` disables retries.
    pub max_attempts: u32,
    /// Backoff before the first retry (default [`DEFAULT_RETRY_BACKOFF`]).
    pub retry_backoff: Duration,
    /// Attempt a cross-repository blob mount from this repository
    /// before uploading a missing blob.
    pub mount_from: Option<String>,
    /// Credentials (see [`RegistryAuth`]).
    pub auth: RegistryAuth,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            plain_http: false,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_manifest_bytes: DEFAULT_MAX_MANIFEST_BYTES,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            mount_from: None,
            auth: RegistryAuth::default(),
        }
    }
}

/// Result of [`RegistryClient::push`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushReport {
    /// Digest of the pushed `.lim` artifact manifest.
    pub manifest_digest: String,
    /// Digest of the pushed TOC referrer manifest.
    pub toc_manifest_digest: String,
    /// Blobs uploaded over the two-step upload flow.
    pub blobs_uploaded: usize,
    /// Blobs cross-repository mounted (`--mount-from`).
    pub blobs_mounted: usize,
    /// Blobs already present in the repository (skipped).
    pub blobs_existing: usize,
    /// True when the registry's referrers API listed the TOC referrer
    /// after the push.
    pub referrers_api: bool,
    /// The `sha256-<hex>` fallback tag index written when the registry
    /// has no referrers API (or did not list the referrer).
    pub referrer_tag: Option<String>,
}

/// Result of [`RegistryClient::push_attestation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestationReport {
    /// Digest of the pushed attestation referrer manifest.
    pub referrer_manifest_digest: String,
    /// Digest of the attestation bundle blob (the referrer's single
    /// layer).
    pub bundle_digest: String,
    /// Digest of the subject manifest the attestation refers to (the
    /// pushed `.lim` OCI image manifest).
    pub subject_digest: String,
    /// Blobs uploaded over the two-step upload flow (the bundle blob
    /// and, when missing, the empty OCI 1.1 config blob).
    pub blobs_uploaded: usize,
    /// Blobs cross-repository mounted (`--mount-from`).
    pub blobs_mounted: usize,
    /// Blobs already present in the repository (skipped).
    pub blobs_existing: usize,
    /// True when the registry's referrers API listed the attestation
    /// referrer after the push.
    pub referrers_api: bool,
    /// The `sha256-<hex>` fallback tag index written when the registry
    /// has no referrers API (or did not list the referrer).
    pub referrer_tag: Option<String>,
}

/// Result of [`RegistryClient::pull`].
#[derive(Clone, Debug)]
pub struct PullResult {
    /// The pulled `.lim` artifact: manifest plus verified layer blobs.
    pub lim: LimArtifact,
    /// The pulled TOC attachment, when the artifact carries one.
    pub toc: Option<TocAttachment>,
}

/// Result of [`RegistryClient::pull_toc`]: the lazily fetched `.lim`
/// artifact header — the verified OCI image manifest, the decoded
/// `.lim` manifest expectations, the slab/metadata layer descriptors
/// (for [`RegistryClient::get_blob_range`]), and the attached TOC.
/// No slab blobs are downloaded.
#[derive(Clone, Debug)]
pub struct LazyArtifact {
    /// The `.lim` OCI image manifest.
    pub manifest: OciManifest,
    /// The manifest's compact JSON bytes.
    pub manifest_json: Vec<u8>,
    /// `sha256:<hex>` digest of `manifest_json`.
    pub manifest_digest: String,
    /// The recomputed `ManifestRoot` (64-char hex).
    pub root: String,
    /// Slab layer descriptors in layer order: `(sidecar name,
    /// descriptor)`. Pass the descriptor's digest to
    /// [`RegistryClient::get_blob_range`].
    pub slabs: Vec<(String, Descriptor)>,
    /// The external metadata sidecar layer, when present.
    pub metadata: Option<(String, Descriptor)>,
    /// The attached TOC, when present.
    pub toc: Option<TocAttachment>,
}

impl LazyArtifact {
    /// The descriptor of the named slab sidecar.
    #[must_use]
    pub fn slab(&self, name: &str) -> Option<&Descriptor> {
        self.slabs.iter().find(|(n, _)| n == name).map(|(_, d)| d)
    }
}

/// The decoded `.lim` OCI image manifest plus its classified layers.
struct ArtifactManifest {
    manifest: OciManifest,
    manifest_json: Vec<u8>,
    manifest_digest: String,
    lim_layer: Descriptor,
    slab_layers: Vec<(String, Descriptor)>,
    metadata_layer: Option<(String, Descriptor)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BlobOutcome {
    Exists,
    Mounted,
    Uploaded,
}

/// The `sha256-<hex>` referrer tag name (OCI 1.1 fallback referrers tag
/// schema) for a subject manifest digest.
#[must_use]
pub fn referrer_tag_name(subject_digest: &str) -> String {
    subject_digest.replacen(':', "-", 1)
}

// ---------------------------------------------------------------------------
// Small URL / header helpers
// ---------------------------------------------------------------------------

/// Percent-encode a query value, keeping the RFC 3986 query `pchar`
/// characters that OCI query parameters conventionally carry
/// (`:`, `/`, `,`) literal.
fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':' | b'/' | b',')
        {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn hex_nibble(byte: u8) -> Result<u8, OciError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(invalid("invalid percent-encoding")),
    }
}

fn percent_decode(text: &str) -> Result<String, OciError> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(invalid(format!("truncated percent-encoding in {text:?}")));
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| invalid("percent-decoded query is not UTF-8"))
}

fn parse_raw_query(raw: &str) -> Result<Vec<(String, String)>, OciError> {
    let mut pairs = Vec::new();
    if raw.is_empty() {
        return Ok(pairs);
    }
    for part in raw.split('&') {
        if part.is_empty() {
            continue;
        }
        let (key, value) = match part.split_once('=') {
            Some((k, v)) => (k, v),
            None => (part, ""),
        };
        pairs.push((percent_decode(key)?, percent_decode(value)?));
    }
    Ok(pairs)
}

/// `origin` of a URL (`scheme://authority`).
fn url_origin(url: &str) -> Option<String> {
    let scheme_end = url.find("://")?;
    let after = scheme_end + 3;
    let rest = &url[after..];
    let end = rest.find('/').map_or(url.len(), |p| after + p);
    Some(url[..end].to_owned())
}

/// Split a URL into its origin and the request path (without query).
fn url_path_no_query(url: &str) -> String {
    let origin = url_origin(url).unwrap_or_default();
    let rest = url
        .strip_prefix(&origin)
        .unwrap_or(url)
        .split('?')
        .next()
        .unwrap_or("/");
    if rest.is_empty() {
        "/".to_owned()
    } else {
        rest.to_owned()
    }
}

/// Resolve a `Location` header value against the request URL.
fn resolve_location(base_url: &str, location: &str) -> Result<String, OciError> {
    if location.is_empty()
        || location
            .chars()
            .any(|c| c.is_control() || c == ' ' || c == '\u{7f}')
    {
        return Err(registry_error(format!(
            "invalid Location header {location:?}"
        )));
    }
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    let origin = url_origin(base_url)
        .ok_or_else(|| registry_error(format!("base URL {base_url:?} has no origin")))?;
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    let without_query = base_url.split('?').next().unwrap_or(base_url);
    let dir_end = without_query
        .rfind('/')
        .map_or(without_query.len(), |p| p + 1);
    Ok(format!("{}{location}", &without_query[..dir_end]))
}

fn append_query_param(url: &str, key: &str, value: &str) -> String {
    let sep = if url.contains('?') { '&' } else { '?' };
    format!("{url}{sep}{key}={}", percent_encode_query(value))
}

/// Parse a `WWW-Authenticate` header: returns `(lowercase scheme,
/// lowercase parameter map)`.
fn parse_auth_header(header: &str) -> Option<(String, BTreeMap<String, String>)> {
    let header = header.trim();
    let space = header.find(|c: char| c.is_whitespace())?;
    let scheme = header[..space].to_ascii_lowercase();
    let mut params = BTreeMap::new();
    let rest = header[space..].trim_start();
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = rest[key_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            // Tolerate a bare token; skip it.
            continue;
        }
        i += 1; // skip '='
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut value = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                value.push(char::from(bytes[i]));
                i += 1;
            }
            if i < bytes.len() {
                i += 1; // closing quote
            }
            value
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            rest[start..i].trim().to_owned()
        };
        if !key.is_empty() {
            params.insert(key, value);
        }
    }
    Some((scheme, params))
}

fn is_transient(error: &LocatorError) -> bool {
    match error {
        LocatorError::Io(io) => !matches!(
            io.kind(),
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput
        ),
        _ => false,
    }
}

fn status_error(what: &str, url: &str, response: &FullResponse) -> OciError {
    let body: String = String::from_utf8_lossy(&response.body)
        .chars()
        .take(512)
        .collect();
    let body = body.trim();
    let suffix = if body.is_empty() {
        String::new()
    } else {
        format!(": {body}")
    };
    registry_error(format!("{what} {url}: HTTP {}{suffix}", response.status))
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// OCI distribution client for `.lim` artifacts (`limni push` /
/// `limni pull`). Requires the `http` feature; `https://` registries
/// additionally need `http-tls`.
pub struct RegistryClient {
    locator: HttpLocator,
    config: RegistryConfig,
    cached_auth: Mutex<Option<String>>,
    #[cfg(feature = "s3-auth")]
    sigv4: Option<crate::sigv4::SigV4Signer>,
}

impl fmt::Debug for RegistryClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistryClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl RegistryClient {
    /// Build a client over the default `HttpLocator` (webpki roots for
    /// `https://` under `http-tls`).
    #[must_use]
    pub fn new(config: RegistryConfig) -> Self {
        let locator = HttpLocator::new().with_max_response_bytes(Self::response_cap(&config));
        Self {
            locator,
            config,
            cached_auth: Mutex::new(None),
            #[cfg(feature = "s3-auth")]
            sigv4: None,
        }
    }

    /// Build a client over a caller-supplied [`HttpLocator`] (e.g. one
    /// that trusts a private CA through
    /// [`HttpLocator::with_extra_trust_anchors_pem`]).
    #[must_use]
    pub fn with_locator(config: RegistryConfig, locator: HttpLocator) -> Self {
        Self {
            locator: locator.with_max_response_bytes(Self::response_cap(&config)),
            config,
            cached_auth: Mutex::new(None),
            #[cfg(feature = "s3-auth")]
            sigv4: None,
        }
    }

    /// The largest single response the locator buffers: the larger of
    /// the blob and manifest ceilings. Per-object caps are enforced
    /// separately (with named errors) before any network I/O.
    fn response_cap(config: &RegistryConfig) -> usize {
        usize::try_from(config.max_blob_bytes.max(config.max_manifest_bytes)).unwrap_or(usize::MAX)
    }

    /// Sign every registry request with AWS SigV4 (requires the
    /// `s3-auth` feature). Credentials and region come from the
    /// caller-built [`crate::sigv4::SigV4Signer`]; redirects to another
    /// origin are followed without re-signing (presigned targets).
    #[cfg(feature = "s3-auth")]
    #[must_use]
    pub fn with_sigv4(mut self, signer: crate::sigv4::SigV4Signer) -> Self {
        self.sigv4 = Some(signer);
        self
    }

    /// The client's configuration.
    #[must_use]
    pub fn config(&self) -> &RegistryConfig {
        &self.config
    }

    /// Parse a reference with this client's `plain_http` setting.
    pub fn parse_reference(&self, input: &str) -> Result<RegistryReference, OciError> {
        parse_reference(input, self.config.plain_http)
    }

    fn auth_for(&self, reference: &RegistryReference) -> RegistryAuth {
        self.config.auth.resolved_for(&reference.host_header())
    }

    fn cached_auth(&self) -> Option<String> {
        self.cached_auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn cache_auth(&self, header: String) {
        *self
            .cached_auth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(header);
    }

    fn sleep_backoff(&self, attempt: u32) {
        let base = self.config.retry_backoff.as_millis();
        let millis = base.saturating_mul(1u128 << attempt.min(4)).min(500);
        if millis > 0 {
            std::thread::sleep(Duration::from_millis(millis as u64));
        }
    }

    /// One HTTP exchange: builds the final header list (Authorization +
    /// optional SigV4), sends the request, and maps transport failures.
    fn request_once(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        auth_header: Option<&str>,
        sign: bool,
    ) -> Result<FullResponse, RequestError> {
        let mut all = headers.to_vec();
        if let Some(value) = auth_header {
            all.push(("Authorization".to_owned(), value.to_owned()));
        }
        let mut request_url = url.to_owned();
        #[cfg(feature = "s3-auth")]
        if sign {
            if let Some(signer) = &self.sigv4 {
                let origin = url_origin(url)
                    .ok_or_else(|| registry_error(format!("invalid URL {url:?}")))?;
                let path_query = &url[origin.len()..];
                let (path, raw_query) = match path_query.split_once('?') {
                    Some((p, q)) => (p, q),
                    None => (path_query, ""),
                };
                let query_pairs = parse_raw_query(raw_query)?;
                let query_refs: Vec<(&str, &str)> = query_pairs
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let header_refs: Vec<(&str, &str)> = headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let authority = origin.split_once("://").map(|(_, a)| a).unwrap_or_default();
                let payload_hash = sha256_hex(body);
                let signed = signer.sign(&crate::sigv4::SignRequest {
                    method,
                    host: authority,
                    path,
                    query: &query_refs,
                    headers: &header_refs,
                    payload_hash: &payload_hash,
                    timestamp_unix: crate::sigv4::unix_seconds_now(),
                });
                for (name, value) in signed.headers() {
                    all.push((name.clone(), value.clone()));
                }
                let canonical_query = crate::sigv4::canonical_query_string(&query_refs);
                request_url = if canonical_query.is_empty() {
                    format!("{origin}{}", signed.canonical_uri())
                } else {
                    format!("{origin}{}?{canonical_query}", signed.canonical_uri())
                };
            }
        }
        let _ = sign;
        match self.locator.request(method, &request_url, &all, body) {
            Ok(response) => Ok(response),
            Err(error) if is_transient(&error) => Err(RequestError::Transient(registry_error(
                format!("{method} {request_url}: {error}"),
            ))),
            Err(error) => Err(RequestError::Fatal(registry_error(format!(
                "{method} {request_url}: {error}"
            )))),
        }
    }

    /// Send a request with auth negotiation, transient retry, and
    /// redirect following.
    fn execute(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        default_scope: &str,
    ) -> Result<FullResponse, OciError> {
        let max_attempts = self.config.max_attempts.max(1);
        let mut auth_header: Option<String> = self.cached_auth();
        if auth_header.is_none() {
            if let Some(token) = &auth.token {
                auth_header = Some(format!("Bearer {token}"));
            }
        }
        let initial_origin = url_origin(url).unwrap_or_default();
        let mut current_method = method.to_owned();
        let mut current_url = url.to_owned();
        let mut current_body: &[u8] = body;
        let mut current_headers = headers.to_vec();
        let mut attempt: u32 = 0;
        let mut redirects: u32 = 0;
        let mut challenged = false;
        loop {
            let same_origin = url_origin(&current_url).as_deref() == Some(initial_origin.as_str());
            let send_auth = if same_origin {
                auth_header.clone()
            } else {
                None
            };
            let response = self.request_once(
                &current_method,
                &current_url,
                &current_headers,
                current_body,
                send_auth.as_deref(),
                same_origin,
            );
            let response = match response {
                Ok(response) => response,
                Err(RequestError::Transient(error)) if attempt + 1 < max_attempts => {
                    let _ = error;
                    self.sleep_backoff(attempt);
                    attempt += 1;
                    continue;
                }
                Err(RequestError::Transient(error)) | Err(RequestError::Fatal(error)) => {
                    return Err(error);
                }
            };
            match response.status {
                401 => {
                    if challenged {
                        return Err(registry_error(format!(
                            "{current_method} {current_url}: registry rejected credentials (HTTP 401)"
                        )));
                    }
                    challenged = true;
                    let header =
                        self.answer_challenge(reference, &response, auth, default_scope)?;
                    self.cache_auth(header.clone());
                    auth_header = Some(header);
                    continue;
                }
                301 | 302 | 303 | 307 | 308 => {
                    let Some(location) = response.header("Location") else {
                        return Ok(response);
                    };
                    redirects += 1;
                    if redirects > 4 {
                        return Err(registry_error(format!(
                            "too many redirects following {current_url}"
                        )));
                    }
                    current_url = resolve_location(&current_url, location)?;
                    if response.status == 303 {
                        current_method = "GET".to_owned();
                        current_body = &[];
                    }
                    continue;
                }
                status if status == 429 || (500..=599).contains(&status) => {
                    if attempt + 1 < max_attempts {
                        self.sleep_backoff(attempt);
                        attempt += 1;
                        continue;
                    }
                    return Ok(response);
                }
                _ => return Ok(response),
            }
        }
    }

    /// Answer a 401 `WWW-Authenticate` challenge, returning the
    /// `Authorization` header value to retry with.
    fn answer_challenge(
        &self,
        reference: &RegistryReference,
        response: &FullResponse,
        auth: &RegistryAuth,
        default_scope: &str,
    ) -> Result<String, OciError> {
        let header = response.header("WWW-Authenticate").unwrap_or("");
        let Some((scheme, params)) = parse_auth_header(header) else {
            return Err(registry_error(format!(
                "{} returned HTTP 401 without a WWW-Authenticate challenge; set LIMNI_REGISTRY_TOKEN or LIMNI_REGISTRY_USERNAME / LIMNI_REGISTRY_PASSWORD",
                reference.origin()
            )));
        };
        match scheme.as_str() {
            "bearer" => {
                let realm = params.get("realm").ok_or_else(|| {
                    registry_error(format!(
                        "bearer challenge from {} has no realm",
                        reference.origin()
                    ))
                })?;
                let scope = params
                    .get("scope")
                    .map(String::as_str)
                    .unwrap_or(default_scope);
                let token =
                    self.fetch_bearer_token(realm, params.get("service").map(String::as_str), scope, auth)?;
                Ok(format!("Bearer {token}"))
            }
            "basic" => auth.basic_header().ok_or_else(|| {
                registry_error(format!(
                    "{} requires Basic authentication; set LIMNI_REGISTRY_USERNAME and LIMNI_REGISTRY_PASSWORD, add an entry to ~/.docker/config.json, or set LIMNI_REGISTRY_TOKEN",
                    reference.origin()
                ))
            }),
            other => Err(registry_error(format!(
                "registry {} requested unsupported authentication scheme {other:?}",
                reference.origin()
            ))),
        }
    }

    fn fetch_bearer_token(
        &self,
        realm: &str,
        service: Option<&str>,
        scope: &str,
        auth: &RegistryAuth,
    ) -> Result<String, OciError> {
        let mut url = realm.to_owned();
        if let Some(service) = service.filter(|s| !s.is_empty()) {
            let sep = if url.contains('?') { '&' } else { '?' };
            url.push(sep);
            url.push_str("service=");
            url.push_str(&percent_encode_query(service));
        }
        if !scope.is_empty() {
            let sep = if url.contains('?') { '&' } else { '?' };
            url.push(sep);
            url.push_str("scope=");
            url.push_str(&percent_encode_query(scope));
        }
        let mut headers = vec![("Accept".to_owned(), "application/json".to_owned())];
        if let Some(basic) = auth.basic_header() {
            headers.push(("Authorization".to_owned(), basic));
        }
        let max_attempts = self.config.max_attempts.max(1);
        let mut attempt = 0u32;
        let response = loop {
            match self.locator.request("GET", &url, &headers, &[]) {
                Ok(response)
                    if (response.status == 429 || (500..=599).contains(&response.status))
                        && attempt + 1 < max_attempts =>
                {
                    self.sleep_backoff(attempt);
                    attempt += 1;
                }
                Ok(response) => break response,
                Err(error) if is_transient(&error) && attempt + 1 < max_attempts => {
                    self.sleep_backoff(attempt);
                    attempt += 1;
                }
                Err(error) => {
                    return Err(registry_error(format!("token request {realm}: {error}")));
                }
            }
        };
        if response.status != 200 {
            let hint = if response.status == 401 || response.status == 403 {
                " (credentials rejected; set LIMNI_REGISTRY_USERNAME / LIMNI_REGISTRY_PASSWORD for this registry)"
            } else {
                ""
            };
            return Err(registry_error(format!(
                "registry token endpoint {realm} returned HTTP {}{hint}",
                response.status
            )));
        }
        if response.body.len() > 64 * 1024 {
            return Err(too_large("registry token endpoint response exceeds 64 KiB"));
        }
        let value: serde_json::Value = serde_json::from_slice(&response.body)
            .map_err(|e| registry_error(format!("token endpoint {realm}: invalid JSON: {e}")))?;
        let token = value
            .get("token")
            .and_then(|v| v.as_str())
            .or_else(|| value.get("access_token").and_then(|v| v.as_str()))
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                registry_error(format!("token endpoint {realm}: response has no token"))
            })?;
        Ok(token.to_owned())
    }

    fn repo_scope(reference: &RegistryReference, actions: &str) -> String {
        format!("repository:{}:{actions}", reference.repository)
    }

    /// `HEAD /v2/<name>/blobs/<digest>` — true when the blob exists.
    pub fn blob_exists(
        &self,
        reference: &RegistryReference,
        digest: &str,
    ) -> Result<bool, OciError> {
        parse_sha256_digest(digest)?;
        let auth = self.auth_for(reference);
        self.blob_exists_with(reference, &auth, digest)
    }

    fn blob_exists_with(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        digest: &str,
    ) -> Result<bool, OciError> {
        let url = format!(
            "{}/v2/{}/blobs/{}",
            reference.origin(),
            reference.repository,
            digest
        );
        let scope = Self::repo_scope(reference, "pull,push");
        let response = self.execute(reference, auth, "HEAD", &url, &[], &[], &scope)?;
        match response.status {
            200 => Ok(true),
            404 => Ok(false),
            _ => Err(status_error("HEAD", &url, &response)),
        }
    }

    /// Fetch one blob and verify it against `descriptor` (size + SHA-256
    /// digest). Fails closed before network I/O when the descriptor's
    /// declared size exceeds [`RegistryConfig::max_blob_bytes`].
    pub fn get_blob(
        &self,
        reference: &RegistryReference,
        descriptor: &Descriptor,
    ) -> Result<Vec<u8>, OciError> {
        let auth = self.auth_for(reference);
        self.get_blob_with(reference, &auth, descriptor)
    }

    fn get_blob_with(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        descriptor: &Descriptor,
    ) -> Result<Vec<u8>, OciError> {
        parse_sha256_digest(&descriptor.digest)?;
        if descriptor.size > self.config.max_blob_bytes {
            return Err(too_large(format!(
                "blob {} declared size {} bytes exceeds the {} byte blob limit",
                descriptor.digest, descriptor.size, self.config.max_blob_bytes
            )));
        }
        let url = format!(
            "{}/v2/{}/blobs/{}",
            reference.origin(),
            reference.repository,
            descriptor.digest
        );
        let scope = Self::repo_scope(reference, "pull");
        let response = self.execute(reference, auth, "GET", &url, &[], &[], &scope)?;
        match response.status {
            200 => {}
            404 => {
                return Err(registry_error(format!(
                    "blob {} not found in repository {}",
                    descriptor.digest, reference.repository
                )));
            }
            _ => return Err(status_error("GET", &url, &response)),
        }
        if response.body.len() as u64 > self.config.max_blob_bytes {
            return Err(too_large(format!(
                "blob {} response ({} bytes) exceeds the {} byte blob limit",
                descriptor.digest,
                response.body.len(),
                self.config.max_blob_bytes
            )));
        }
        verify_blob(&response.body, &descriptor.digest, descriptor.size)?;
        Ok(response.body)
    }

    /// Fetch a byte range of one blob with an HTTP `Range` request
    /// (`GET /v2/<name>/blobs/<digest>`, `Range: bytes=offset-end`).
    ///
    /// A `206` response must not over-deliver (more bytes than asked);
    /// a server that ignores `Range` (`200`) is sliced in memory; `416`
    /// (offset past EOF) returns empty. The returned bytes are the raw
    /// blob slice — the caller verifies content identity (e.g. the TOC
    /// reader checks every drop's decoded plaintext against its
    /// `DropId` before use).
    pub fn get_blob_range(
        &self,
        reference: &RegistryReference,
        digest: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, OciError> {
        parse_sha256_digest(digest)?;
        if length > self.config.max_blob_bytes {
            return Err(too_large(format!(
                "blob range length {length} exceeds the {} byte blob limit",
                self.config.max_blob_bytes
            )));
        }
        if length == 0 {
            return Ok(Vec::new());
        }
        let end = offset
            .checked_add(length)
            .and_then(|e| e.checked_sub(1))
            .ok_or_else(|| invalid("blob range offset + length overflows u64"))?;
        let range = format!("bytes={offset}-{end}");
        let auth = self.auth_for(reference);
        let url = format!(
            "{}/v2/{}/blobs/{}",
            reference.origin(),
            reference.repository,
            digest
        );
        let headers = vec![("Range".to_owned(), range.clone())];
        let scope = Self::repo_scope(reference, "pull");
        let response = self.execute(reference, &auth, "GET", &url, &headers, &[], &scope)?;
        match response.status {
            206 => {
                if response.body.len() as u64 > length {
                    return Err(digest_mismatch(format!(
                        "blob {digest} range {range} over-delivered {} bytes (asked {length})",
                        response.body.len()
                    )));
                }
                Ok(response.body)
            }
            200 => {
                if response.body.len() as u64 > self.config.max_blob_bytes {
                    return Err(too_large(format!(
                        "blob {digest} response ({} bytes) exceeds the {} byte blob limit",
                        response.body.len(),
                        self.config.max_blob_bytes
                    )));
                }
                let total = response.body.len() as u64;
                let start = usize::try_from(offset.min(total)).unwrap_or(response.body.len());
                let stop = usize::try_from(offset.saturating_add(length).min(total))
                    .unwrap_or(response.body.len());
                Ok(response.body[start..stop].to_vec())
            }
            416 => Ok(Vec::new()),
            _ => Err(status_error("GET", &url, &response)),
        }
    }

    fn get_manifest_fetch(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        reference_or_tag: &str,
        accept: &str,
        allow_missing: bool,
    ) -> Result<Option<ManifestFetch>, OciError> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            reference.origin(),
            reference.repository,
            reference_or_tag
        );
        let headers = vec![("Accept".to_owned(), accept.to_owned())];
        let scope = Self::repo_scope(reference, "pull");
        let response = self.execute(reference, auth, "GET", &url, &headers, &[], &scope)?;
        match response.status {
            200 => {}
            404 if allow_missing => return Ok(None),
            404 => {
                return Err(registry_error(format!(
                    "manifest {reference_or_tag} not found in repository {}",
                    reference.repository
                )));
            }
            _ => return Err(status_error("GET", &url, &response)),
        }
        if response.body.len() as u64 > self.config.max_manifest_bytes {
            return Err(too_large(format!(
                "manifest {reference_or_tag} ({} bytes) exceeds the {} byte manifest limit",
                response.body.len(),
                self.config.max_manifest_bytes
            )));
        }
        let digest = sha256_digest(&response.body);
        if let Some(header) = response.header("Docker-Content-Digest") {
            let header = header.trim();
            if header.starts_with("sha256:") && header != digest {
                return Err(digest_mismatch(format!(
                    "manifest {reference_or_tag}: Docker-Content-Digest {header} disagrees with the body digest {digest}"
                )));
            }
        }
        if reference_or_tag.starts_with("sha256:") && reference_or_tag != digest {
            return Err(digest_mismatch(format!(
                "manifest digest mismatch: requested {reference_or_tag}, body hashes to {digest}"
            )));
        }
        let content_type = response.header("Content-Type").unwrap_or("").to_owned();
        Ok(Some(ManifestFetch {
            bytes: response.body,
            digest,
            content_type,
        }))
    }

    fn put_manifest_bytes(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        reference_or_tag: &str,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<String, OciError> {
        let url = format!(
            "{}/v2/{}/manifests/{}",
            reference.origin(),
            reference.repository,
            reference_or_tag
        );
        let headers = vec![("Content-Type".to_owned(), media_type.to_owned())];
        let scope = Self::repo_scope(reference, "pull,push");
        let response = self.execute(reference, auth, "PUT", &url, &headers, bytes, &scope)?;
        match response.status {
            200 | 201 => {}
            _ => return Err(status_error("PUT", &url, &response)),
        }
        let digest = sha256_digest(bytes);
        if let Some(header) = response.header("Docker-Content-Digest") {
            let header = header.trim();
            if header.starts_with("sha256:") && header != digest {
                return Err(digest_mismatch(format!(
                    "manifest PUT {reference_or_tag}: Docker-Content-Digest {header} disagrees with the pushed digest {digest}"
                )));
            }
        }
        Ok(digest)
    }

    /// `GET /v2/<name>/referrers/<digest>`: `None` when the registry has
    /// no referrers API (HTTP 404/405/501).
    pub fn referrers(
        &self,
        reference: &RegistryReference,
        subject_digest: &str,
    ) -> Result<Option<OciIndex>, OciError> {
        let auth = self.auth_for(reference);
        self.referrers_with(reference, &auth, subject_digest)
    }

    fn referrers_with(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        subject_digest: &str,
    ) -> Result<Option<OciIndex>, OciError> {
        parse_sha256_digest(subject_digest)?;
        let url = format!(
            "{}/v2/{}/referrers/{}",
            reference.origin(),
            reference.repository,
            subject_digest
        );
        let headers = vec![(
            "Accept".to_owned(),
            format!("{MEDIA_TYPE_OCI_INDEX}, application/json"),
        )];
        let scope = Self::repo_scope(reference, "pull");
        let response = self.execute(reference, auth, "GET", &url, &headers, &[], &scope)?;
        match response.status {
            200 => {
                if response.body.len() as u64 > self.config.max_manifest_bytes {
                    return Err(too_large(format!(
                        "referrers index for {subject_digest} ({} bytes) exceeds the {} byte manifest limit",
                        response.body.len(),
                        self.config.max_manifest_bytes
                    )));
                }
                Ok(Some(OciIndex::from_json(&response.body)?))
            }
            404 | 405 | 501 => Ok(None),
            _ => Err(status_error("GET", &url, &response)),
        }
    }

    fn upload_to_location(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        location: &str,
        digest: &str,
        bytes: &[u8],
    ) -> Result<(), OciError> {
        let base = format!("{}/v2/{}/", reference.origin(), reference.repository);
        let location = resolve_location(&base, location)?;
        let upload_url = append_query_param(&location, "digest", digest);
        let headers = vec![(
            "Content-Type".to_owned(),
            "application/octet-stream".to_owned(),
        )];
        let scope = Self::repo_scope(reference, "pull,push");
        let response =
            self.execute(reference, auth, "PUT", &upload_url, &headers, bytes, &scope)?;
        match response.status {
            200 | 201 | 204 => Ok(()),
            _ => Err(status_error("PUT", &upload_url, &response)),
        }
    }

    fn ensure_blob(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        blob: &ArtifactBlob,
    ) -> Result<BlobOutcome, OciError> {
        verify_blob(&blob.bytes, &blob.descriptor.digest, blob.descriptor.size)?;
        if blob.bytes.len() as u64 > self.config.max_blob_bytes {
            return Err(too_large(format!(
                "blob {} ({} bytes) exceeds the {} byte blob limit",
                blob.descriptor.digest,
                blob.bytes.len(),
                self.config.max_blob_bytes
            )));
        }
        if self.blob_exists_with(reference, auth, &blob.descriptor.digest)? {
            return Ok(BlobOutcome::Exists);
        }
        if let Some(from) = &self.config.mount_from {
            validate_repository(from)
                .map_err(|e| registry_error(format!("--mount-from repository: {e}")))?;
            let url = format!(
                "{}/v2/{}/blobs/uploads/?mount={}&from={}",
                reference.origin(),
                reference.repository,
                blob.descriptor.digest,
                percent_encode_query(from)
            );
            let scope = Self::repo_scope(reference, "pull,push");
            let response = self.execute(reference, auth, "POST", &url, &[], &[], &scope)?;
            match response.status {
                201 => return Ok(BlobOutcome::Mounted),
                202 => {
                    let location = response.header("Location").ok_or_else(|| {
                        registry_error(format!("POST {url}: 202 without a Location header"))
                    })?;
                    self.upload_to_location(
                        reference,
                        auth,
                        location,
                        &blob.descriptor.digest,
                        &blob.bytes,
                    )?;
                    return Ok(BlobOutcome::Uploaded);
                }
                // Mount unsupported for this blob: fall through to a
                // regular upload.
                _ => {}
            }
        }
        let url = format!(
            "{}/v2/{}/blobs/uploads/",
            reference.origin(),
            reference.repository
        );
        let scope = Self::repo_scope(reference, "pull,push");
        let response = self.execute(reference, auth, "POST", &url, &[], &[], &scope)?;
        if response.status != 202 {
            return Err(status_error("POST", &url, &response));
        }
        let location = response
            .header("Location")
            .ok_or_else(|| registry_error(format!("POST {url}: 202 without a Location header")))?;
        self.upload_to_location(
            reference,
            auth,
            location,
            &blob.descriptor.digest,
            &blob.bytes,
        )?;
        Ok(BlobOutcome::Uploaded)
    }

    /// Push a `.lim` artifact and its TOC referrer to the registry.
    ///
    /// Order: blobs (dedup via `HEAD`, optional `--mount-from`, then
    /// upload), the TOC referrer manifest (by digest, with `subject`),
    /// the `.lim` image manifest at `reference`, then referrer
    /// registration: verified through the `referrers` API, or written as
    /// the `sha256-<hex>` tag index when the registry has no referrers
    /// API.
    pub fn push(
        &self,
        reference: &RegistryReference,
        lim: &LimArtifact,
        toc: &TocArtifact,
    ) -> Result<PushReport, OciError> {
        let auth = self.auth_for(reference);
        verify_blob(
            &lim.manifest_json,
            &lim.manifest_digest,
            lim.manifest_json.len() as u64,
        )?;
        verify_blob(
            &toc.manifest_json,
            &toc.manifest_digest,
            toc.manifest_json.len() as u64,
        )?;
        if toc.manifest.subject.as_ref().map(|s| s.digest.as_str())
            != Some(lim.manifest_digest.as_str())
        {
            return Err(digest_mismatch(
                "the TOC referrer's subject does not match the .lim manifest being pushed",
            ));
        }

        let mut blobs_uploaded = 0usize;
        let mut blobs_mounted = 0usize;
        let mut blobs_existing = 0usize;
        for blob in lim.blobs.iter().chain(std::iter::once(&toc.blob)) {
            match self.ensure_blob(reference, &auth, blob)? {
                BlobOutcome::Exists => blobs_existing += 1,
                BlobOutcome::Mounted => blobs_mounted += 1,
                BlobOutcome::Uploaded => blobs_uploaded += 1,
            }
        }

        // The referrer manifest must be pushed by digest (OCI 1.1).
        self.put_manifest_bytes(
            reference,
            &auth,
            &toc.manifest_digest,
            MEDIA_TYPE_OCI_MANIFEST,
            &toc.manifest_json,
        )?;

        // The .lim image manifest at the requested tag/digest.
        let pushed_digest = self.put_manifest_bytes(
            reference,
            &auth,
            &reference.reference,
            MEDIA_TYPE_OCI_MANIFEST,
            &lim.manifest_json,
        )?;
        if pushed_digest != lim.manifest_digest {
            return Err(digest_mismatch(format!(
                "pushed manifest digest {pushed_digest} != expected {}",
                lim.manifest_digest
            )));
        }

        // Referrer registration check / fallback tag schema.
        let (referrers_api, referrer_tag) = self.register_referrer(
            reference,
            &auth,
            &lim.manifest_digest,
            toc.referrer_descriptor(),
        )?;

        Ok(PushReport {
            manifest_digest: lim.manifest_digest.clone(),
            toc_manifest_digest: toc.manifest_digest.clone(),
            blobs_uploaded,
            blobs_mounted,
            blobs_existing,
            referrers_api,
            referrer_tag,
        })
    }

    /// Record a referrer manifest descriptor against `subject_digest`:
    /// verify through the registry's referrers API, or write it into the
    /// OCI 1.1 `sha256-<hex>` fallback tag index when the registry has
    /// no referrers API (or did not list it). Returns
    /// `(referrers_api, referrer_tag)`.
    fn register_referrer(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        subject_digest: &str,
        descriptor: Descriptor,
    ) -> Result<(bool, Option<String>), OciError> {
        let listed = self
            .referrers_with(reference, auth, subject_digest)?
            .is_some_and(|index| {
                index
                    .manifests
                    .iter()
                    .any(|d| d.digest == descriptor.digest)
            });
        if listed {
            return Ok((true, None));
        }
        let tag = referrer_tag_name(subject_digest);
        let mut index =
            match self.get_manifest_fetch(reference, auth, &tag, MEDIA_TYPE_OCI_INDEX, true)? {
                Some(fetch) => OciIndex::from_json(&fetch.bytes)
                    .map_err(|e| invalid(format!("referrer tag {tag}: {e}")))?,
                None => OciIndex::empty(),
            };
        if !index
            .manifests
            .iter()
            .any(|d| d.digest == descriptor.digest)
        {
            index.manifests.push(descriptor);
        }
        let body = index.to_json()?;
        self.put_manifest_bytes(reference, auth, &tag, MEDIA_TYPE_OCI_INDEX, &body)?;
        Ok((false, Some(tag)))
    }

    /// Attach an attestation bundle (e.g. a Sigstore-format provenance
    /// bundle) to an already-pushed `.lim` image manifest as an OCI 1.1
    /// **referrer**.
    ///
    /// `subject` is the descriptor of the pushed `.lim` OCI image
    /// manifest (see [`LimArtifact::descriptor`]); it must already exist
    /// in the repository with the declared digest and size. The referrer
    /// manifest is built with [`OciReferrerManifest::for_artifact`]:
    /// `artifactType` and the single layer's `mediaType` are
    /// `artifact_type` / `layer_media_type` (the Sigstore bundle media
    /// type, e.g. `application/vnd.dev.sigstore.bundle.v0.3+json`),
    /// `subject` is the image manifest, and the config is the OCI 1.1
    /// empty config. `bundle_bytes` is uploaded as the layer blob.
    ///
    /// The referrer manifest is pushed by digest, then registration is
    /// verified through the `referrers` API or recorded in the
    /// `sha256-<hex>` fallback tag index (appended to any referrer
    /// descriptors already there, e.g. the TOC referrer).
    ///
    /// # Errors
    ///
    /// Fails closed before any upload when the subject descriptor is
    /// malformed or not present in the repository at the declared size,
    /// or when the bundle exceeds the configured size ceilings.
    #[allow(clippy::too_many_lines)]
    pub fn push_attestation(
        &self,
        reference: &RegistryReference,
        subject: &Descriptor,
        artifact_type: &str,
        layer_media_type: &str,
        bundle_bytes: &[u8],
    ) -> Result<AttestationReport, OciError> {
        let auth = self.auth_for(reference);
        if subject.media_type != MEDIA_TYPE_OCI_MANIFEST {
            return Err(invalid(format!(
                "attestation subject mediaType {:?} is not an OCI image manifest ({MEDIA_TYPE_OCI_MANIFEST})",
                subject.media_type
            )));
        }
        parse_sha256_digest(&subject.digest)?;
        if artifact_type.is_empty() {
            return Err(invalid("attestation artifactType must not be empty"));
        }
        if layer_media_type.is_empty() {
            return Err(invalid("attestation layer mediaType must not be empty"));
        }
        if bundle_bytes.len() as u64 > self.config.max_blob_bytes {
            return Err(too_large(format!(
                "attestation bundle ({} bytes) exceeds the {} byte blob limit",
                bundle_bytes.len(),
                self.config.max_blob_bytes
            )));
        }

        // The referrer attaches to a manifest that must already be in
        // the repository, at the declared size (the pushed image).
        let subject_fetch = self
            .get_manifest_fetch(
                reference,
                &auth,
                &subject.digest,
                MEDIA_TYPE_OCI_MANIFEST,
                true,
            )?
            .ok_or_else(|| {
                registry_error(format!(
                    "attestation subject manifest {} not found in repository {} (push the image first)",
                    subject.digest, reference.repository
                ))
            })?;
        if subject_fetch.bytes.len() as u64 != subject.size {
            return Err(digest_mismatch(format!(
                "attestation subject size {} does not match the stored manifest {} ({} bytes)",
                subject.size,
                subject.digest,
                subject_fetch.bytes.len()
            )));
        }

        // Build the OCI 1.1 referrer manifest through the shared
        // oci_referrer helpers (artifactType + subject + bundle layer).
        let referrer_subject = ReferrerDescriptor {
            media_type: subject.media_type.clone(),
            digest: subject.digest.clone(),
            size: subject.size,
            artifact_type: None,
            annotations: BTreeMap::new(),
        };
        let referrer = OciReferrerManifest::for_artifact(
            referrer_subject,
            artifact_type,
            layer_media_type,
            bundle_bytes,
        );
        let manifest_json = referrer.to_json_bytes();
        let manifest_desc = referrer.descriptor();
        if manifest_json.len() as u64 > self.config.max_manifest_bytes {
            return Err(too_large(format!(
                "attestation referrer manifest ({} bytes) exceeds the {} byte manifest limit",
                manifest_json.len(),
                self.config.max_manifest_bytes
            )));
        }
        // Upload the bundle blob and the OCI 1.1 empty config blob
        // (dedup via HEAD, optional cross-repository mount).
        let layer = referrer
            .layers
            .first()
            .ok_or_else(|| invalid("attestation referrer manifest has no layer"))?;
        let blobs = [
            ArtifactBlob {
                descriptor: Descriptor::bare(
                    MEDIA_TYPE_OCI_EMPTY_CONFIG,
                    EMPTY_CONFIG_DIGEST,
                    EMPTY_CONFIG_SIZE,
                ),
                bytes: EMPTY_CONFIG_BYTES.to_vec(),
            },
            ArtifactBlob {
                descriptor: Descriptor::bare(layer_media_type, layer.digest.clone(), layer.size),
                bytes: bundle_bytes.to_vec(),
            },
        ];
        let mut blobs_uploaded = 0usize;
        let mut blobs_mounted = 0usize;
        let mut blobs_existing = 0usize;
        for blob in &blobs {
            match self.ensure_blob(reference, &auth, blob)? {
                BlobOutcome::Exists => blobs_existing += 1,
                BlobOutcome::Mounted => blobs_mounted += 1,
                BlobOutcome::Uploaded => blobs_uploaded += 1,
            }
        }

        // The referrer manifest is pushed by digest (OCI 1.1).
        let pushed_digest = self.put_manifest_bytes(
            reference,
            &auth,
            &manifest_desc.digest,
            MEDIA_TYPE_OCI_MANIFEST,
            &manifest_json,
        )?;
        if pushed_digest != manifest_desc.digest {
            return Err(digest_mismatch(format!(
                "pushed attestation referrer manifest digest {pushed_digest} != expected {}",
                manifest_desc.digest
            )));
        }

        let mut index_descriptor = Descriptor::bare(
            MEDIA_TYPE_OCI_MANIFEST,
            manifest_desc.digest.clone(),
            manifest_desc.size,
        );
        index_descriptor.artifact_type = Some(artifact_type.to_owned());
        let (referrers_api, referrer_tag) =
            self.register_referrer(reference, &auth, &subject.digest, index_descriptor)?;

        Ok(AttestationReport {
            referrer_manifest_digest: manifest_desc.digest,
            bundle_digest: layer.digest.clone(),
            subject_digest: subject.digest.clone(),
            blobs_uploaded,
            blobs_mounted,
            blobs_existing,
            referrers_api,
            referrer_tag,
        })
    }

    /// Fetch the `.lim` OCI image manifest at `reference` and classify
    /// its layers (config / artifactType validation included).
    fn fetch_artifact_manifest(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
    ) -> Result<ArtifactManifest, OciError> {
        let fetch = self
            .get_manifest_fetch(
                reference,
                auth,
                &reference.reference,
                MEDIA_TYPE_OCI_MANIFEST,
                false,
            )?
            .ok_or_else(|| {
                registry_error(format!(
                    "manifest {} not found in repository {}",
                    reference.reference, reference.repository
                ))
            })?;
        let manifest_json = fetch.bytes;
        let manifest = OciManifest::from_json(&manifest_json)?;
        if manifest.config.media_type != MEDIA_TYPE_OCI_EMPTY_CONFIG
            || manifest.config.digest != EMPTY_CONFIG_DIGEST
            || manifest.config.size != EMPTY_CONFIG_SIZE
        {
            return Err(invalid(format!(
                "unsupported .lim artifact config descriptor ({} {} / {} bytes); expected the OCI empty config",
                manifest.config.media_type, manifest.config.digest, manifest.config.size
            )));
        }
        if let Some(artifact_type) = &manifest.artifact_type {
            if artifact_type != MEDIA_TYPE_LIM_MANIFEST {
                return Err(invalid(format!(
                    "unsupported artifactType {artifact_type:?} for a .lim image (expected {MEDIA_TYPE_LIM_MANIFEST})"
                )));
            }
        }
        let mut lim_layer: Option<Descriptor> = None;
        let mut slab_layers: Vec<(String, Descriptor)> = Vec::new();
        let mut metadata_layer: Option<(String, Descriptor)> = None;
        for layer in &manifest.layers {
            match layer.media_type.as_str() {
                MEDIA_TYPE_LIM_MANIFEST => {
                    if lim_layer.replace(layer.clone()).is_some() {
                        return Err(invalid(
                            "artifact manifest carries more than one .lim manifest layer",
                        ));
                    }
                }
                MEDIA_TYPE_LIM_SLAB => {
                    let name = layer_name(layer, ANNOTATION_SLAB_NAME, "slab")?;
                    if slab_layers.iter().any(|(n, _)| n == &name) {
                        return Err(invalid(format!("duplicate slab layer name {name:?}")));
                    }
                    slab_layers.push((name, layer.clone()));
                }
                MEDIA_TYPE_LIM_METADATA => {
                    let name = layer_name(layer, ANNOTATION_METADATA_NAME, "metadata")?;
                    if metadata_layer.replace((name, layer.clone())).is_some() {
                        return Err(invalid(
                            "artifact manifest carries more than one metadata layer",
                        ));
                    }
                }
                other => {
                    return Err(invalid(format!(
                        "unsupported layer mediaType {other:?} in a .lim artifact manifest"
                    )));
                }
            }
        }
        let lim_layer = lim_layer
            .ok_or_else(|| invalid(".lim artifact manifest has no .lim manifest layer"))?;
        Ok(ArtifactManifest {
            manifest,
            manifest_json,
            manifest_digest: fetch.digest,
            lim_layer,
            slab_layers,
            metadata_layer,
        })
    }

    /// Fetch the `.lim` manifest blob and check it against the artifact
    /// manifest's annotations and layer names. Returns the manifest
    /// bytes plus the decoded expectations (root, sidecar names).
    fn check_lim_manifest(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        manifest: &OciManifest,
        lim_layer: &Descriptor,
        slab_layers: &[(String, Descriptor)],
        metadata_layer: &Option<(String, Descriptor)>,
    ) -> Result<(Vec<u8>, super::LimManifestExpectations), OciError> {
        let manifest_bytes = self.get_blob_with(reference, auth, lim_layer)?;
        let expectations = lim_manifest_expectations(&manifest_bytes)?;
        if let Some(root) = manifest.annotations.get(ANNOTATION_ROOT) {
            if root != &expectations.root {
                return Err(digest_mismatch(format!(
                    "artifact manifest root annotation {root} does not match the .lim ManifestRoot {}",
                    expectations.root
                )));
            }
        }
        let mut expected_slabs = expectations.slab_names.clone();
        let mut found_slabs: Vec<String> = slab_layers.iter().map(|(n, _)| n.clone()).collect();
        expected_slabs.sort();
        found_slabs.sort();
        if expected_slabs != found_slabs {
            return Err(invalid(format!(
                "artifact slab layers {:?} do not match the .lim manifest slab sidecars {:?}",
                found_slabs, expectations.slab_names
            )));
        }
        match (&expectations.metadata_name, metadata_layer) {
            (None, Some((name, _))) => {
                return Err(invalid(format!(
                    "artifact carries metadata layer {name:?} but the .lim manifest metadata is inline"
                )));
            }
            (Some(expected), None) => {
                return Err(invalid(format!(
                    "artifact is missing the external metadata sidecar layer {expected:?}"
                )));
            }
            (Some(expected), Some((found, _))) if expected != found => {
                return Err(invalid(format!(
                    "metadata layer name {found:?} does not match the .lim manifest metadata sidecar {expected:?}"
                )));
            }
            _ => {}
        }
        Ok((manifest_bytes, expectations))
    }

    /// Pull a `.lim` artifact (and its TOC, when attached) from the
    /// registry.
    ///
    /// Every blob is verified against its descriptor (size + SHA-256
    /// digest), the `.lim` manifest must agree with the artifact's
    /// layer names and `ManifestRoot` annotation, and the TOC (referrers
    /// API → referrer tag fallback → manifest annotation) must bind the
    /// same `ManifestRoot`.
    #[allow(clippy::too_many_lines)]
    pub fn pull(&self, reference: &RegistryReference) -> Result<PullResult, OciError> {
        let auth = self.auth_for(reference);
        let art = self.fetch_artifact_manifest(reference, &auth)?;
        let (manifest_bytes, expectations) = self.check_lim_manifest(
            reference,
            &auth,
            &art.manifest,
            &art.lim_layer,
            &art.slab_layers,
            &art.metadata_layer,
        )?;
        // The TOC binds the .lim manifest blob (not the OCI manifest
        // JSON): discover it before the blob bytes are moved below.
        let toc = self.discover_toc(
            reference,
            &auth,
            &art.manifest,
            &art.manifest_digest,
            &manifest_bytes,
            &expectations.root,
        )?;

        let mut blobs = Vec::with_capacity(1 + art.slab_layers.len() + 1);
        blobs.push(ArtifactBlob {
            descriptor: art.lim_layer.clone(),
            bytes: manifest_bytes,
        });
        for (_, layer) in &art.slab_layers {
            let bytes = self.get_blob_with(reference, &auth, layer)?;
            blobs.push(ArtifactBlob {
                descriptor: layer.clone(),
                bytes,
            });
        }
        if let Some((_, layer)) = &art.metadata_layer {
            let bytes = self.get_blob_with(reference, &auth, layer)?;
            blobs.push(ArtifactBlob {
                descriptor: layer.clone(),
                bytes,
            });
        }

        let lim = LimArtifact {
            manifest_descriptor: Descriptor::bare(
                MEDIA_TYPE_OCI_MANIFEST,
                art.manifest_digest.clone(),
                art.manifest_json.len() as u64,
            ),
            manifest: art.manifest,
            manifest_digest: art.manifest_digest.clone(),
            manifest_json: art.manifest_json.clone(),
            blobs,
        };
        Ok(PullResult { lim, toc })
    }

    /// Lazily pull only the `.lim` artifact header: the verified OCI
    /// image manifest, the decoded `.lim` manifest expectations (root,
    /// slab/metadata sidecar names), the layer descriptors (for
    /// [`RegistryClient::get_blob_range`]), and the attached TOC — **no
    /// slab blobs are downloaded**.
    ///
    /// This is the lazy-pull entry point: read a file by fetching only
    /// its covering drop windows from the slab blob
    /// ([`RegistryClient::get_blob_range`]) and letting
    /// [`crate::toc::read_file`] verify every window against its
    /// `DropId`.
    pub fn pull_toc(&self, reference: &RegistryReference) -> Result<LazyArtifact, OciError> {
        let auth = self.auth_for(reference);
        let art = self.fetch_artifact_manifest(reference, &auth)?;
        let (manifest_bytes, expectations) = self.check_lim_manifest(
            reference,
            &auth,
            &art.manifest,
            &art.lim_layer,
            &art.slab_layers,
            &art.metadata_layer,
        )?;
        let toc = self.discover_toc(
            reference,
            &auth,
            &art.manifest,
            &art.manifest_digest,
            &manifest_bytes,
            &expectations.root,
        )?;
        Ok(LazyArtifact {
            manifest: art.manifest,
            manifest_json: art.manifest_json,
            manifest_digest: art.manifest_digest,
            root: expectations.root,
            slabs: art.slab_layers,
            metadata: art.metadata_layer,
            toc,
        })
    }

    fn discover_toc(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        manifest: &OciManifest,
        manifest_digest: &str,
        lim_manifest_bytes: &[u8],
        root: &str,
    ) -> Result<Option<TocAttachment>, OciError> {
        if let Some(index) = self.referrers_with(reference, auth, manifest_digest)? {
            if let Some(attachment) = self.toc_from_referrer_index(
                reference,
                auth,
                &index,
                manifest,
                manifest_digest,
                lim_manifest_bytes,
                root,
                TocSource::Referrer,
            )? {
                return Ok(Some(attachment));
            }
        }
        let tag = referrer_tag_name(manifest_digest);
        if let Some(fetch) =
            self.get_manifest_fetch(reference, auth, &tag, MEDIA_TYPE_OCI_INDEX, true)?
        {
            let index = OciIndex::from_json(&fetch.bytes)
                .map_err(|e| invalid(format!("referrer tag {tag}: {e}")))?;
            if let Some(attachment) = self.toc_from_referrer_index(
                reference,
                auth,
                &index,
                manifest,
                manifest_digest,
                lim_manifest_bytes,
                root,
                TocSource::ReferrerTag,
            )? {
                return Ok(Some(attachment));
            }
        }
        // Annotation / sidecar form: `org.limnifs.toc.digest` + `.size`.
        match (
            manifest.annotations.get(ANNOTATION_TOC_DIGEST),
            manifest.annotations.get(ANNOTATION_TOC_SIZE),
        ) {
            (Some(digest), Some(size_text)) => {
                let size = size_text.parse::<u64>().map_err(|_| {
                    invalid(format!(
                        "org.limnifs.toc.size {size_text:?} is not a number"
                    ))
                })?;
                let descriptor = Descriptor::bare(MEDIA_TYPE_LIM_TOC, digest.clone(), size);
                let bytes = self.get_blob_with(reference, auth, &descriptor)?;
                parse_toc_for_manifest(&bytes, lim_manifest_bytes)?;
                let name = manifest
                    .annotations
                    .get(ANNOTATION_TOC_NAME)
                    .cloned()
                    .unwrap_or_else(|| "toc.json".to_owned());
                validate_flat_name(&name)?;
                Ok(Some(TocAttachment {
                    bytes,
                    digest: digest.clone(),
                    name,
                    root: root.to_owned(),
                    source: TocSource::Annotation,
                    manifest_digest: None,
                }))
            }
            (None, None) => Ok(None),
            _ => Err(invalid(
                "artifact manifest carries an incomplete TOC annotation (both org.limnifs.toc.digest and org.limnifs.toc.size are required)",
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn toc_from_referrer_index(
        &self,
        reference: &RegistryReference,
        auth: &RegistryAuth,
        index: &OciIndex,
        manifest: &OciManifest,
        manifest_digest: &str,
        lim_manifest_bytes: &[u8],
        root: &str,
        source: TocSource,
    ) -> Result<Option<TocAttachment>, OciError> {
        let Some(candidate) = index
            .manifests
            .iter()
            .find(|d| d.artifact_type.as_deref() == Some(MEDIA_TYPE_LIM_TOC))
        else {
            return Ok(None);
        };
        if candidate.size > self.config.max_manifest_bytes {
            return Err(too_large(format!(
                "TOC referrer manifest {} declares {} bytes, above the {} byte manifest limit",
                candidate.digest, candidate.size, self.config.max_manifest_bytes
            )));
        }
        let fetch = self
            .get_manifest_fetch(
                reference,
                auth,
                &candidate.digest,
                MEDIA_TYPE_OCI_MANIFEST,
                false,
            )?
            .ok_or_else(|| {
                registry_error(format!(
                    "TOC referrer manifest {} is listed in the referrers index but missing",
                    candidate.digest
                ))
            })?;
        if fetch.bytes.len() as u64 != candidate.size {
            return Err(digest_mismatch(format!(
                "TOC referrer manifest {} size mismatch: index declares {} bytes, fetched {}",
                candidate.digest,
                candidate.size,
                fetch.bytes.len()
            )));
        }
        let toc_manifest = OciManifest::from_json(&fetch.bytes)?;
        if toc_manifest.artifact_type.as_deref() != Some(MEDIA_TYPE_LIM_TOC) {
            return Err(invalid(format!(
                "referrer manifest {} artifactType {:?} (expected {MEDIA_TYPE_LIM_TOC})",
                candidate.digest, toc_manifest.artifact_type
            )));
        }
        let subject = toc_manifest.subject.as_ref().ok_or_else(|| {
            invalid(format!(
                "TOC referrer manifest {} has no subject",
                candidate.digest
            ))
        })?;
        if subject.digest != manifest_digest {
            return Err(digest_mismatch(format!(
                "TOC referrer subject {} does not match the pulled .lim manifest {manifest_digest}",
                subject.digest
            )));
        }
        let toc_layers: Vec<&Descriptor> = toc_manifest
            .layers
            .iter()
            .filter(|l| l.media_type == MEDIA_TYPE_LIM_TOC)
            .collect();
        if toc_layers.len() != 1 {
            return Err(invalid(format!(
                "TOC referrer manifest {} must carry exactly one TOC layer",
                candidate.digest
            )));
        }
        let layer = toc_layers[0];
        let bytes = self.get_blob_with(reference, auth, layer)?;
        parse_toc_for_manifest(&bytes, lim_manifest_bytes)?;
        let name = toc_manifest
            .annotations
            .get(ANNOTATION_TOC_NAME)
            .or_else(|| layer.annotations.get(ANNOTATION_TITLE))
            .cloned()
            .unwrap_or_else(|| "toc.json".to_owned());
        validate_flat_name(&name)?;
        if let Some(ann) = manifest.annotations.get(ANNOTATION_TOC_DIGEST) {
            if ann != &layer.digest {
                return Err(digest_mismatch(format!(
                    "manifest TOC annotation digest {ann} disagrees with the referrer TOC blob digest {}",
                    layer.digest
                )));
            }
        }
        Ok(Some(TocAttachment {
            bytes,
            digest: layer.digest.clone(),
            name,
            root: root.to_owned(),
            source,
            manifest_digest: Some(fetch.digest),
        }))
    }
}

struct ManifestFetch {
    bytes: Vec<u8>,
    digest: String,
    #[allow(dead_code)]
    content_type: String,
}

/// Failure of one HTTP exchange, tagged for the retry loop: transport
/// errors are transient, request-build errors are fatal.
enum RequestError {
    Transient(OciError),
    Fatal(OciError),
}

impl From<OciError> for RequestError {
    fn from(error: OciError) -> Self {
        Self::Fatal(error)
    }
}

fn layer_name(descriptor: &Descriptor, annotation: &str, kind: &str) -> Result<String, OciError> {
    let name = descriptor
        .annotations
        .get(annotation)
        .or_else(|| descriptor.annotations.get(ANNOTATION_TITLE))
        .ok_or_else(|| invalid(format!("{kind} layer carries no {annotation} annotation")))?;
    validate_flat_name(name)?;
    Ok(name.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_parsing_covers_schemes_tags_digests_and_ports() {
        let r = parse_reference("registry.example.com/team/app:v1", false).unwrap();
        assert_eq!(r.scheme, "https");
        assert_eq!(r.host, "registry.example.com");
        assert_eq!(r.port, 443);
        assert_eq!(r.repository, "team/app");
        assert_eq!(r.reference, "v1");
        assert_eq!(r.origin(), "https://registry.example.com");
        assert_eq!(r.host_header(), "registry.example.com");

        let r = parse_reference("localhost:5000/limnifs/test", true).unwrap();
        assert_eq!(r.scheme, "http");
        assert_eq!(r.host, "localhost");
        assert_eq!(r.port, 5000);
        assert_eq!(r.repository, "limnifs/test");
        assert_eq!(r.reference, "latest");
        assert_eq!(r.origin(), "http://localhost:5000");
        assert_eq!(r.host_header(), "localhost:5000");

        let r = parse_reference("http://127.0.0.1:5000/a/b/c:t1", false).unwrap();
        assert_eq!(r.scheme, "http");
        assert_eq!(r.repository, "a/b/c");
        assert_eq!(r.reference, "t1");

        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let r = parse_reference(&format!("reg.example/r@{digest}"), false).unwrap();
        assert_eq!(r.repository, "r");
        assert_eq!(r.reference, digest);
        assert!(r.is_digest());

        let r = parse_reference("[::1]:5000/repo:tag", true).unwrap();
        assert_eq!(r.host, "[::1]");
        assert_eq!(r.port, 5000);
        assert_eq!(r.repository, "repo");
    }

    #[test]
    fn reference_parsing_rejects_bad_inputs() {
        for bad in [
            "",
            "no-slash",
            "host/",
            "host//repo",
            "host/../repo",
            "host/Repo:tag",
            "host/repo:",
            "host/repo:bad tag",
            "host/repo@sha256:abc",
            "host/repo@md5:0123",
            "host/repo:tag\n",
        ] {
            assert!(
                parse_reference(bad, false).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn auth_header_parsing_handles_quotes_and_commas() {
        let (scheme, params) = parse_auth_header(
            r#"Bearer realm="https://auth.example/token",service="registry.example",scope="repository:a/b:pull,push""#,
        )
        .unwrap();
        assert_eq!(scheme, "bearer");
        assert_eq!(params["realm"], "https://auth.example/token");
        assert_eq!(params["service"], "registry.example");
        assert_eq!(params["scope"], "repository:a/b:pull,push");
        let (scheme, params) = parse_auth_header(r#"Basic realm="limnifs""#).unwrap();
        assert_eq!(scheme, "basic");
        assert_eq!(params["realm"], "limnifs");
    }

    #[test]
    fn location_resolution_and_query_helpers() {
        assert_eq!(
            resolve_location("https://h:5000/v2/a/manifests/t", "/v2/a/blobs/uploads/u1").unwrap(),
            "https://h:5000/v2/a/blobs/uploads/u1"
        );
        assert_eq!(
            resolve_location("https://h/v2/a/manifests/t", "https://cdn.example/x?sig=1").unwrap(),
            "https://cdn.example/x?sig=1"
        );
        assert_eq!(
            resolve_location("https://h/v2/a/manifests/t", "rel").unwrap(),
            "https://h/v2/a/manifests/rel"
        );
        assert_eq!(
            append_query_param(
                "http://h/v2/a/blobs/uploads/u?_state=x",
                "digest",
                "sha256:abc"
            ),
            "http://h/v2/a/blobs/uploads/u?_state=x&digest=sha256:abc"
        );
        assert_eq!(
            parse_raw_query("_state=a%3Db&x=1").unwrap(),
            vec![
                ("_state".to_owned(), "a=b".to_owned()),
                ("x".to_owned(), "1".to_owned())
            ]
        );
        assert_eq!(referrer_tag_name("sha256:abcd"), "sha256-abcd");
    }

    #[test]
    fn auth_debug_redacts_secrets() {
        let auth = RegistryAuth {
            username: Some("user".into()),
            password: Some("hunter2".into()),
            token: Some("s3cret".into()),
        };
        let debug = format!("{auth:?}");
        assert!(!debug.contains("hunter2"));
        assert!(!debug.contains("s3cret"));
    }
}
