//! S3 locator — fetches slab bytes from S3-compatible object stores
//! via path-style HTTP requests.
//!
//! ## Design
//!
//! S3's wire protocol is HTTP. The `s3:` scheme is a shorthand for a
//! bucket+key pair on a configurable endpoint. This locator translates
//! `s3://bucket/key` into `{endpoint}/bucket/key` and delegates to
//! [`HttpLocator`] for the actual fetch. The same code path supports
//! `AWS S3`, `MinIO`, `DigitalOcean Spaces`, `Backblaze B2`, etc. —
//! any store that honours path-style GET with byte-range requests.
//!
//! ## Authentication
//!
//! Constructors without credentials ([`S3Locator::new`],
//! [`S3Locator::with_endpoint`], [`S3Locator::with_endpoint_and_agent`])
//! target **public buckets** and **`MinIO` with anonymous access**: the
//! request is unsigned, exactly as before.
//!
//! With the opt-in `s3-auth` feature (#638), private buckets, IAM-role
//! credentials and STS session tokens are supported through AWS SigV4
//! request signing: [`S3Locator::with_credentials`] (explicit access
//! key / secret / optional session token / region / endpoint),
//! [`S3Locator::with_credentials_and_locator`] (supply your own
//! [`HttpLocator`], e.g. for a private CA), [`S3Locator::from_env`]
//! (standard `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! `AWS_SESSION_TOKEN`, `AWS_REGION` / `AWS_DEFAULT_REGION`, optional
//! `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL`) and
//! [`S3Locator::from_env_with_overrides`] (the same environment with
//! explicit region / endpoint overrides and an `Ok(None)` unsigned
//! fallback when no credentials are set; used by the `limni` CLI's
//! `--remote` S3 signing, #644). Signing is pure Rust
//! over the existing `sha2` dependency (no `hmac` / `aws-sdk` crate);
//! default builds carry no signing code and pay no cryptographic cost.
//! Signed GETs still go through [`HttpLocator`], so keep-alive pooling,
//! TLS resumption, retry/failover and the disk cache apply unchanged.
//! Secrets and signatures are never logged.
//!
//! ## Endpoint resolution
//!
//! | Pattern | Endpoint |
//! |---|---|
//! | AWS S3 public | `https://s3.<region>.amazonaws.com` |
//! | `MinIO` (local) | `http://localhost:9000` |
//! | Custom gateway | caller-supplied |
//!
//! See [`S3Locator`] and task `08-s3-locator.md`.

#![cfg(feature = "http")]

use crate::fetch::{Locator, LocatorError};
use crate::http_locator::HttpLocator;
#[cfg(feature = "s3-auth")]
use crate::http_locator::{RequestAuth, RequestContext};
#[cfg(feature = "s3-auth")]
use crate::sigv4::{self, Credentials, SigV4Signer, SignRequest};

/// Default S3 endpoint (AWS, `us-east-1`).
pub const DEFAULT_S3_ENDPOINT: &str = "https://s3.us-east-1.amazonaws.com";

/// A locator that fetches from S3-compatible object stores.
///
/// Build with [`S3Locator::with_endpoint`] for `MinIO` or custom
/// gateways; use [`S3Locator::new`] (or [`Default::default`]) for the
/// AWS public endpoint. Requests are unsigned unless credentials are
/// supplied under the `s3-auth` feature.
#[derive(Debug, Clone)]
pub struct S3Locator {
    endpoint: String,
    inner: HttpLocator,
    #[cfg(feature = "s3-auth")]
    signer: Option<SigV4Signer>,
}

impl S3Locator {
    /// Create an S3 locator pointing at the AWS public endpoint
    /// (`https://s3.us-east-1.amazonaws.com`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_endpoint_and_agent(DEFAULT_S3_ENDPOINT, HttpLocator::new())
    }

    /// Create an S3 locator pointing at a custom endpoint (e.g. `MinIO`
    /// at `http://localhost:9000`, or another region's AWS endpoint).
    #[must_use]
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self::with_endpoint_and_agent(endpoint, HttpLocator::new())
    }

    /// Compose an S3 locator with a pre-built [`HttpLocator`] (e.g. to
    /// inject a custom User-Agent).
    #[must_use]
    pub fn with_endpoint_and_agent(endpoint: impl Into<String>, inner: HttpLocator) -> Self {
        let mut endpoint = endpoint.into();
        if endpoint.ends_with('/') {
            endpoint.pop();
        }
        Self {
            endpoint,
            inner,
            #[cfg(feature = "s3-auth")]
            signer: None,
        }
    }

    /// Create a signing S3 locator from explicit credentials.
    ///
    /// `session_token` carries temporary STS / IAM-role credentials (sent
    /// as `x-amz-security-token`); `region` is the SigV4 credential-scope
    /// region. Every request is signed with AWS SigV4 (`s3` service) over
    /// the actual `Host` header and request target.
    #[cfg(feature = "s3-auth")]
    #[must_use]
    pub fn with_credentials(
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
        session_token: Option<String>,
        region: impl Into<String>,
        endpoint: impl Into<String>,
    ) -> Self {
        let mut credentials = Credentials::new(access_key, secret_key);
        if let Some(token) = session_token {
            credentials = credentials.with_session_token(token);
        }
        Self::with_credentials_and_locator(credentials, region, endpoint, HttpLocator::new())
    }

    /// Create a signing S3 locator that sends its requests through a
    /// caller-supplied [`HttpLocator`] (e.g. one configured with a
    /// private CA via `HttpLocator::with_extra_trust_anchors_pem`).
    #[cfg(feature = "s3-auth")]
    #[must_use]
    pub fn with_credentials_and_locator(
        credentials: Credentials,
        region: impl Into<String>,
        endpoint: impl Into<String>,
        inner: HttpLocator,
    ) -> Self {
        let mut locator = Self::with_endpoint_and_agent(endpoint, inner);
        locator.signer = Some(SigV4Signer::new(credentials, region));
        locator
    }

    /// Create a signing S3 locator from the standard AWS environment
    /// variables:
    ///
    /// - `AWS_ACCESS_KEY_ID` (required)
    /// - `AWS_SECRET_ACCESS_KEY` (required)
    /// - `AWS_SESSION_TOKEN` (optional, STS / IAM-role credentials)
    /// - `AWS_REGION`, falling back to `AWS_DEFAULT_REGION` (required)
    /// - `AWS_ENDPOINT_URL_S3`, falling back to `AWS_ENDPOINT_URL`, then
    ///   [`DEFAULT_S3_ENDPOINT`] (optional endpoint override)
    ///
    /// Empty values are treated as unset.
    #[cfg(feature = "s3-auth")]
    pub fn from_env() -> Result<Self, LocatorError> {
        Self::from_env_vars(get_env)
    }

    /// Like [`S3Locator::from_env`], with optional signing-region and
    /// endpoint overrides (the CLI's `--s3-region` / `--s3-endpoint`)
    /// and a caller-supplied [`HttpLocator`] for the actual requests
    /// (e.g. one configured with a private CA via
    /// [`HttpLocator::with_extra_trust_anchors_pem`]).
    ///
    /// Returns `Ok(None)` when neither `AWS_ACCESS_KEY_ID` nor
    /// `AWS_SECRET_ACCESS_KEY` is set — the caller should keep the
    /// unsigned public-bucket path. Setting only one of the two is a
    /// configuration error, as is a missing region. A non-empty
    /// `region` / `endpoint` override wins over the environment; every
    /// other variable is read exactly as in [`S3Locator::from_env`].
    #[cfg(feature = "s3-auth")]
    pub fn from_env_with_overrides(
        region: Option<&str>,
        endpoint: Option<&str>,
        inner: HttpLocator,
    ) -> Result<Option<Self>, LocatorError> {
        Self::from_env_vars_with(get_env, region, endpoint, inner)
    }

    #[cfg(feature = "s3-auth")]
    fn from_env_vars(get: impl Fn(&str) -> Option<String>) -> Result<Self, LocatorError> {
        Self::from_env_vars_with(get, None, None, HttpLocator::new())?
            .ok_or_else(|| missing_env("AWS_ACCESS_KEY_ID"))
    }

    /// Create a signing S3 locator through the full AWS credential
    /// chain (#660): environment → shared profile files
    /// (`AWS_PROFILE` / `AWS_DEFAULT_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`,
    /// `AWS_CONFIG_FILE`) → web identity / IRSA
    /// (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`) → IMDSv2
    /// (`AWS_EC2_METADATA_SERVICE_ENDPOINT`, short timeout,
    /// `AWS_EC2_METADATA_DISABLED=true` skips it). The region comes from
    /// `AWS_REGION` / `AWS_DEFAULT_REGION` or the selected profile's
    /// `region`. Half-configured providers are errors, never silent
    /// unsigned fallbacks. See [`crate::aws_credentials`].
    #[cfg(feature = "s3-auth")]
    pub fn from_credential_chain() -> Result<Self, LocatorError> {
        Self::from_credential_chain_vars(get_env, read_env_file, None, None, HttpLocator::new())?
            .ok_or_else(|| missing_env("AWS_ACCESS_KEY_ID"))
    }

    /// Like [`S3Locator::from_credential_chain`], with optional region
    /// and endpoint overrides (the CLI's `--s3-region` /
    /// `--s3-endpoint`), a caller-supplied [`HttpLocator`], and an
    /// `Ok(None)` unsigned fallback when no provider in the chain
    /// yields credentials.
    ///
    /// The overrides behave as in
    /// [`S3Locator::from_env_with_overrides`]; region resolution is
    /// override → `AWS_REGION` → `AWS_DEFAULT_REGION` → the selected
    /// profile's `region`. With credentials present but no region
    /// anywhere, the error names `AWS_REGION or AWS_DEFAULT_REGION`.
    #[cfg(feature = "s3-auth")]
    pub fn from_credential_chain_with_overrides(
        region: Option<&str>,
        endpoint: Option<&str>,
        inner: HttpLocator,
    ) -> Result<Option<Self>, LocatorError> {
        Self::from_credential_chain_vars(get_env, read_env_file, region, endpoint, inner)
    }

    #[cfg(feature = "s3-auth")]
    fn from_credential_chain_vars(
        get: impl Fn(&str) -> Option<String>,
        read_file: impl Fn(&str) -> Result<String, std::io::Error>,
        region_override: Option<&str>,
        endpoint_override: Option<&str>,
        inner: HttpLocator,
    ) -> Result<Option<Self>, LocatorError> {
        use crate::aws_credentials::resolve_credential_chain;

        let resolved = resolve_credential_chain(&get, &read_file, &inner)?;
        let Some(resolved) = resolved else {
            // No provider yielded credentials: keep the unsigned
            // public-bucket path.
            return Ok(None);
        };
        let region = match region_override
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| get("AWS_REGION"))
            .or_else(|| get("AWS_DEFAULT_REGION"))
        {
            Some(region) => Some(region),
            None => crate::aws_credentials::resolve_profile_region(&get, &read_file)?,
        };
        let region = region.ok_or_else(|| missing_env("AWS_REGION or AWS_DEFAULT_REGION"))?;
        let endpoint = endpoint_override
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| get("AWS_ENDPOINT_URL_S3"))
            .or_else(|| get("AWS_ENDPOINT_URL"))
            .unwrap_or_else(|| DEFAULT_S3_ENDPOINT.to_owned());
        let mut locator = Self::with_endpoint_and_agent(endpoint, inner);
        locator.signer = Some(SigV4Signer::new(resolved.into_credentials(), region));
        Ok(Some(locator))
    }

    #[cfg(feature = "s3-auth")]
    fn from_env_vars_with(
        get: impl Fn(&str) -> Option<String>,
        region_override: Option<&str>,
        endpoint_override: Option<&str>,
        inner: HttpLocator,
    ) -> Result<Option<Self>, LocatorError> {
        let access_key = get("AWS_ACCESS_KEY_ID");
        let secret_key = get("AWS_SECRET_ACCESS_KEY");
        if access_key.is_none() && secret_key.is_none() {
            return Ok(None);
        }
        let access_key = access_key.ok_or_else(|| missing_env("AWS_ACCESS_KEY_ID"))?;
        let secret_key = secret_key.ok_or_else(|| missing_env("AWS_SECRET_ACCESS_KEY"))?;
        let session_token = get("AWS_SESSION_TOKEN");
        let region = region_override
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| get("AWS_REGION"))
            .or_else(|| get("AWS_DEFAULT_REGION"))
            .ok_or_else(|| missing_env("AWS_REGION or AWS_DEFAULT_REGION"))?;
        let endpoint = endpoint_override
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| get("AWS_ENDPOINT_URL_S3"))
            .or_else(|| get("AWS_ENDPOINT_URL"))
            .unwrap_or_else(|| DEFAULT_S3_ENDPOINT.to_owned());
        let mut credentials = Credentials::new(access_key, secret_key);
        if let Some(token) = session_token {
            credentials = credentials.with_session_token(token);
        }
        Ok(Some(Self::with_credentials_and_locator(
            credentials,
            region,
            endpoint,
            inner,
        )))
    }

    fn translate(&self, uri: &str) -> Result<String, LocatorError> {
        let path = uri
            .strip_prefix("s3://")
            .ok_or_else(|| LocatorError::UnsupportedScheme {
                scheme: scheme_of(uri).to_owned(),
            })?;
        if path.is_empty() {
            return Err(LocatorError::InvalidUri {
                reason: "s3 URI has empty bucket/key".into(),
            });
        }
        // Path-style: s3://bucket/key -> {endpoint}/bucket/key
        // The bucket portion runs to the first '/' (the key boundary).
        if !path.contains('/') {
            return Err(LocatorError::InvalidUri {
                reason: format!("s3 URI {uri:?} is missing the key (expected s3://bucket/key)"),
            });
        }
        Ok(format!("{}/{path}", self.endpoint))
    }
}

impl Default for S3Locator {
    fn default() -> Self {
        Self::new()
    }
}

/// Headers from a signing hook for one S3 GET, and the canonical request
/// target (percent-encoded path) to send in its place.
#[cfg(feature = "s3-auth")]
fn sign_get(signer: &SigV4Signer, ctx: &RequestContext<'_>) -> Result<RequestAuth, LocatorError> {
    let mut extra: Vec<(&str, &str)> = Vec::with_capacity(1);
    if let Some(range) = ctx.range {
        extra.push(("range", range));
    }
    let request = SignRequest {
        method: ctx.method,
        host: ctx.host_header,
        path: ctx.path,
        query: &[],
        headers: &extra,
        payload_hash: sigv4::EMPTY_BODY_SHA256,
        timestamp_unix: sigv4::unix_seconds_now(),
    };
    let signed = signer.sign(&request);
    Ok(RequestAuth {
        headers: signed.headers().to_vec(),
        path: Some(signed.canonical_uri().to_owned()),
    })
}

impl Locator for S3Locator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        let http_uri = self.translate(uri)?;
        #[cfg(feature = "s3-auth")]
        {
            if let Some(signer) = &self.signer {
                return self
                    .inner
                    .fetch_signed(&http_uri, &|ctx| sign_get(signer, ctx));
            }
        }
        self.inner.fetch(&http_uri)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        let http_uri = self.translate(uri)?;
        #[cfg(feature = "s3-auth")]
        {
            if let Some(signer) = &self.signer {
                return self
                    .inner
                    .fetch_range_signed(&http_uri, offset, length, &|ctx| sign_get(signer, ctx));
            }
        }
        self.inner.fetch_range(&http_uri, offset, length)
    }

    fn scheme(&self) -> &'static str {
        "s3"
    }
}

fn scheme_of(uri: &str) -> &str {
    match uri.find(':') {
        Some(pos) => &uri[..pos],
        None => "",
    }
}

/// Read one environment variable, treating an empty value as unset.
#[cfg(feature = "s3-auth")]
fn get_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Read a credential/config/token file for the AWS credential chain
/// (#660).
#[cfg(feature = "s3-auth")]
fn read_env_file(path: &str) -> Result<String, std::io::Error> {
    std::fs::read_to_string(path)
}

/// The error for a missing S3 signing environment variable.
#[cfg(feature = "s3-auth")]
fn missing_env(name: &str) -> LocatorError {
    LocatorError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!("S3 signing configuration: environment variable {name} is not set"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// Translate-only tests (no network).
    #[test]
    fn translates_basic_uri() {
        let s3 = S3Locator::with_endpoint("http://localhost:9000");
        assert_eq!(
            s3.translate("s3://my-bucket/slab-0.bin").unwrap(),
            "http://localhost:9000/my-bucket/slab-0.bin"
        );
    }

    #[test]
    fn translates_strips_trailing_slash_from_endpoint() {
        let s3 = S3Locator::with_endpoint("http://localhost:9000/");
        assert_eq!(
            s3.translate("s3://b/k").unwrap(),
            "http://localhost:9000/b/k"
        );
    }

    #[test]
    fn translates_key_with_nested_path() {
        let s3 = S3Locator::with_endpoint("https://s3.us-west-2.amazonaws.com");
        assert_eq!(
            s3.translate("s3://bucket/path/to/object.bin").unwrap(),
            "https://s3.us-west-2.amazonaws.com/bucket/path/to/object.bin"
        );
    }

    #[test]
    fn rejects_non_s3_scheme() {
        let s3 = S3Locator::new();
        match s3.translate("http://x/y") {
            Err(LocatorError::UnsupportedScheme { scheme }) => assert_eq!(scheme, "http"),
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[test]
    fn rejects_missing_key() {
        let s3 = S3Locator::with_endpoint("http://localhost:9000");
        match s3.translate("s3://bucket-only") {
            Err(LocatorError::InvalidUri { .. }) => {}
            other => panic!("expected InvalidUri, got {other:?}"),
        }
    }

    #[test]
    fn rejects_empty_path() {
        let s3 = S3Locator::with_endpoint("http://localhost:9000");
        match s3.translate("s3://") {
            Err(LocatorError::InvalidUri { .. }) => {}
            other => panic!("expected InvalidUri, got {other:?}"),
        }
    }

    #[test]
    fn reports_s3_scheme() {
        let s3 = S3Locator::new();
        assert_eq!(s3.scheme(), "s3");
    }

    /// Round-trip fetch via a mini path-style S3 server.
    /// Confirms `HttpLocator` delegation works end-to-end.
    struct MiniS3 {
        listener: TcpListener,
        objects: std::collections::HashMap<String, Vec<u8>>,
    }

    impl MiniS3 {
        fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            Self {
                listener,
                objects: std::collections::HashMap::new(),
            }
        }

        fn with_object(mut self, key: &str, body: Vec<u8>) -> Self {
            self.objects.insert(format!("/bucket/{key}"), body);
            self
        }

        fn local_addr(&self) -> std::net::SocketAddr {
            self.listener.local_addr().unwrap()
        }

        fn serve_fully(&self) {
            let (mut sock, _) = self.listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut want_range: Option<(u64, u64)> = None;
            let mut path = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    break;
                }
                if let Some(rest) = trimmed.strip_prefix("GET ") {
                    path = rest.split_whitespace().next().unwrap_or("").to_owned();
                }
                if let Some(value) = trimmed.strip_prefix("Range:") {
                    let v = value.trim();
                    if let Some(rest) = v.strip_prefix("bytes=") {
                        if let Some((s, e)) = rest.split_once('-') {
                            let start = s.parse::<u64>().unwrap_or(0);
                            let end = e.parse::<u64>().unwrap_or(u64::MAX);
                            want_range = Some((start, end));
                        }
                    }
                }
            }
            let body = self.objects.get(&path);
            match body {
                None => {
                    let h = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                    sock.write_all(h.as_bytes()).unwrap();
                }
                Some(body) => {
                    if let Some((start, end)) = want_range {
                        let start_us = usize::try_from(start).unwrap_or(usize::MAX);
                        let end_us = end
                            .checked_add(1)
                            .map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX))
                            .min(body.len());
                        if start_us > body.len() {
                            let h =
                                "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n";
                            sock.write_all(h.as_bytes()).unwrap();
                            return;
                        }
                        let chunk = &body[start_us..end_us];
                        let header = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\
                             Content-Range: bytes {start}-{end}/{}\r\n\r\n",
                            chunk.len(),
                            body.len(),
                        );
                        sock.write_all(header.as_bytes()).unwrap();
                        sock.write_all(chunk).unwrap();
                    } else {
                        let header =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                        sock.write_all(header.as_bytes()).unwrap();
                        sock.write_all(body).unwrap();
                    }
                }
            }
        }
    }

    #[test]
    fn s3_round_trip_full_fetch() {
        let server = MiniS3::new().with_object("slab.bin", b"hello s3".to_vec());
        let addr = server.local_addr();
        let endpoint = format!("http://{addr}");

        let handle = std::thread::spawn(move || server.serve_fully());
        let s3 = S3Locator::with_endpoint(endpoint);
        let data = s3.fetch("s3://bucket/slab.bin").expect("fetch");
        handle.join().unwrap();
        assert_eq!(data, b"hello s3");
    }

    #[test]
    fn s3_round_trip_range_fetch() {
        let payload = b"0123456789ABCDEFGHIJ".to_vec();
        let server = MiniS3::new().with_object("slab.bin", payload);
        let addr = server.local_addr();
        let endpoint = format!("http://{addr}");

        let handle = std::thread::spawn(move || server.serve_fully());
        let s3 = S3Locator::with_endpoint(endpoint);
        let data = s3
            .fetch_range("s3://bucket/slab.bin", 5, 10)
            .expect("fetch_range");
        handle.join().unwrap();
        assert_eq!(data, b"56789ABCDE");
    }

    #[test]
    fn s3_returns_not_found_for_missing_object() {
        let server = MiniS3::new();
        let addr = server.local_addr();
        let endpoint = format!("http://{addr}");

        let handle = std::thread::spawn(move || server.serve_fully());
        let s3 = S3Locator::with_endpoint(endpoint);
        match s3.fetch("s3://bucket/no-such.bin") {
            Err(LocatorError::NotFound) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
        handle.join().unwrap();
    }

    /// In-process mock S3 that validates AWS SigV4 on every request.
    ///
    /// The expected signature is recomputed here from the *received*
    /// request (request line + headers + `x-amz-date`), using a local
    /// HMAC-SHA256 over `sha2` — independent of the signer under test —
    /// and compared against the received `Authorization` header. Any
    /// mismatch (tampered header, wrong secret, missing session token,
    /// unsigned `range`) yields 403 `SignatureDoesNotMatch`.
    #[cfg(feature = "s3-auth")]
    mod sigv4_tests {
        use super::*;
        use crate::http_locator::{HttpLocator, RequestAuth};
        use crate::sigv4::{
            Credentials, SigV4Signer, SignRequest, EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD,
        };
        use sha2::{Digest, Sha256};
        use std::collections::HashMap;
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct ExpectedAuth {
            access_key: String,
            secret_key: String,
            region: String,
            session_token: Option<String>,
        }

        #[derive(Clone, Debug)]
        struct SeenRequest {
            method: String,
            target: String,
            headers: HashMap<String, String>,
        }

        #[derive(Default)]
        struct MockState {
            objects: HashMap<String, Vec<u8>>,
            expected: Option<ExpectedAuth>,
            seen: Mutex<Vec<SeenRequest>>,
            sig_valid: Mutex<Option<bool>>,
        }

        struct MockS3 {
            listener: TcpListener,
            state: Arc<MockState>,
        }

        impl MockS3 {
            fn new(expected: Option<ExpectedAuth>) -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                Self {
                    listener,
                    state: Arc::new(MockState {
                        expected,
                        ..MockState::default()
                    }),
                }
            }

            fn with_object(mut self, target: &str, body: &[u8]) -> Self {
                Arc::get_mut(&mut self.state)
                    .expect("unique state before serving")
                    .objects
                    .insert(target.to_owned(), body.to_vec());
                self
            }

            fn local_addr(&self) -> std::net::SocketAddr {
                self.listener.local_addr().unwrap()
            }

            fn shared(&self) -> Arc<MockState> {
                Arc::clone(&self.state)
            }

            fn serve_once(self) {
                let (mut sock, _) = self.listener.accept().unwrap();
                let mut reader = BufReader::new(sock.try_clone().unwrap());

                let mut request_line = String::new();
                reader.read_line(&mut request_line).unwrap();
                let mut parts = request_line.split_whitespace();
                let method = parts.next().unwrap_or("").to_owned();
                let target = parts.next().unwrap_or("").to_owned();

                let mut headers: HashMap<String, String> = HashMap::new();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end();
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = trimmed.split_once(':') {
                        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
                    }
                }

                let seen = SeenRequest {
                    method: method.clone(),
                    target: target.clone(),
                    headers: headers.clone(),
                };
                self.state.seen.lock().unwrap().push(seen.clone());

                if let Some(expected) = &self.state.expected {
                    let valid = validate_sigv4(&seen, expected);
                    *self.state.sig_valid.lock().unwrap() = Some(valid);
                    if !valid {
                        let body = b"SignatureDoesNotMatch";
                        let head = format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n",
                            body.len()
                        );
                        sock.write_all(head.as_bytes()).unwrap();
                        sock.write_all(body).unwrap();
                        return;
                    }
                }

                let path = target.split('?').next().unwrap_or("");
                let Some(body) = self.state.objects.get(path) else {
                    let head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                    sock.write_all(head.as_bytes()).unwrap();
                    return;
                };
                if let Some((start, end)) = parse_range(headers.get("range")) {
                    let start_us = usize::try_from(start).unwrap_or(usize::MAX);
                    let end_us = end
                        .checked_add(1)
                        .map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX))
                        .min(body.len());
                    if start_us > body.len() {
                        let head =
                            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n";
                        sock.write_all(head.as_bytes()).unwrap();
                        return;
                    }
                    let chunk = &body[start_us..end_us];
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\n\
                         Content-Range: bytes {start}-{end}/{}\r\n\r\n",
                        chunk.len(),
                        body.len(),
                    );
                    sock.write_all(head.as_bytes()).unwrap();
                    sock.write_all(chunk).unwrap();
                } else {
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    sock.write_all(head.as_bytes()).unwrap();
                    sock.write_all(body).unwrap();
                }
            }
        }

        fn parse_range(header: Option<&String>) -> Option<(u64, u64)> {
            let rest = header?.strip_prefix("bytes=")?;
            let (s, e) = rest.split_once('-')?;
            Some((s.parse().ok()?, e.parse().ok()?))
        }

        /// Test-local HMAC-SHA256 over `sha2` (independent of the
        /// signer's implementation; pinned by the RFC 4231 vectors).
        fn test_hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
            let mut block = [0u8; 64];
            if key.len() > 64 {
                let d = Sha256::digest(key);
                block[..32].copy_from_slice(&d);
            } else {
                block[..key.len()].copy_from_slice(key);
            }
            let mut ipad = [0x36u8; 64];
            let mut opad = [0x5cu8; 64];
            for i in 0..64 {
                ipad[i] ^= block[i];
                opad[i] ^= block[i];
            }
            let mut inner = Sha256::new();
            inner.update(ipad);
            inner.update(data);
            let inner_digest = inner.finalize();
            let mut outer = Sha256::new();
            outer.update(opad);
            outer.update(inner_digest);
            let out = outer.finalize();
            let mut result = [0u8; 32];
            result.copy_from_slice(&out);
            result
        }

        fn hex_lower(bytes: &[u8]) -> String {
            bytes.iter().map(|b| format!("{b:02x}")).collect()
        }

        fn validate_sigv4(req: &SeenRequest, expected: &ExpectedAuth) -> bool {
            let Some(auth) = req.headers.get("authorization") else {
                return false;
            };
            let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
                return false;
            };
            let mut credential = None;
            let mut signed_headers = None;
            let mut signature = None;
            for part in rest.split(", ") {
                if let Some(v) = part.strip_prefix("Credential=") {
                    credential = Some(v);
                } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
                    signed_headers = Some(v);
                } else if let Some(v) = part.strip_prefix("Signature=") {
                    signature = Some(v);
                }
            }
            let (Some(credential), Some(signed_headers), Some(signature)) =
                (credential, signed_headers, signature)
            else {
                return false;
            };

            let scope: Vec<&str> = credential.split('/').collect();
            if scope.len() != 5 || scope[0] != expected.access_key {
                return false;
            }
            let date = scope[1];
            if scope[2] != expected.region || scope[3] != "s3" || scope[4] != "aws4_request" {
                return false;
            }

            let Some(amz_date) = req.headers.get("x-amz-date") else {
                return false;
            };
            if amz_date.len() != 16
                || amz_date.as_bytes()[8] != b'T'
                || !amz_date.ends_with('Z')
                || &amz_date[..8] != date
            {
                return false;
            }

            let Some(payload_hash) = req.headers.get("x-amz-content-sha256") else {
                return false;
            };
            let known_hash = payload_hash == EMPTY_BODY_SHA256
                || payload_hash == UNSIGNED_PAYLOAD
                || (payload_hash.len() == 64
                    && payload_hash.bytes().all(|b| b.is_ascii_hexdigit()));
            if !known_hash {
                return false;
            }

            match &expected.session_token {
                Some(token) => {
                    if req.headers.get("x-amz-security-token").map(String::as_str)
                        != Some(token.as_str())
                    {
                        return false;
                    }
                    if !signed_headers
                        .split(';')
                        .any(|h| h == "x-amz-security-token")
                    {
                        return false;
                    }
                }
                None => {
                    if req.headers.contains_key("x-amz-security-token") {
                        return false;
                    }
                }
            }

            let signed_list: Vec<&str> = signed_headers.split(';').collect();
            if signed_list.windows(2).any(|w| w[0] >= w[1]) {
                return false;
            }
            for required in ["host", "x-amz-content-sha256", "x-amz-date"] {
                if !signed_list.contains(&required) {
                    return false;
                }
            }
            if req.headers.contains_key("range") && !signed_list.contains(&"range") {
                return false;
            }

            let mut canonical_headers = String::new();
            for name in &signed_list {
                let Some(value) = req.headers.get(*name) else {
                    return false;
                };
                canonical_headers.push_str(name);
                canonical_headers.push(':');
                canonical_headers.push_str(value.trim());
                canonical_headers.push('\n');
            }

            let (target_path, query) = match req.target.split_once('?') {
                Some((path, query)) => (path, query),
                None => (req.target.as_str(), ""),
            };
            let canonical_request = format!(
                "{}\n{}\n{}\n{}\n{}\n{}",
                req.method, target_path, query, canonical_headers, signed_headers, payload_hash
            );
            let hashed = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
            let scope = format!("{date}/{}/s3/aws4_request", expected.region);
            let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashed}");

            let k_date = test_hmac_sha256(
                format!("AWS4{}", expected.secret_key).as_bytes(),
                date.as_bytes(),
            );
            let k_region = test_hmac_sha256(&k_date, expected.region.as_bytes());
            let k_service = test_hmac_sha256(&k_region, b"s3");
            let k_signing = test_hmac_sha256(&k_service, b"aws4_request");
            let expected_sig = hex_lower(&test_hmac_sha256(&k_signing, string_to_sign.as_bytes()));

            signature.len() == 64 && signature == expected_sig
        }

        fn expected_auth(session_token: Option<&str>) -> ExpectedAuth {
            ExpectedAuth {
                access_key: "AKIDTEST".into(),
                secret_key: "SECRETTESTKEY".into(),
                region: "us-east-1".into(),
                session_token: session_token.map(str::to_owned),
            }
        }

        #[test]
        fn signed_range_fetch_validates_against_mock_s3() {
            let payload = b"0123456789ABCDEFGHIJ".to_vec();
            let server =
                MockS3::new(Some(expected_auth(None))).with_object("/bucket/slab.bin", &payload);
            let addr = server.local_addr();
            let state = server.shared();
            let handle = std::thread::spawn(move || server.serve_once());

            let s3 = S3Locator::with_credentials(
                "AKIDTEST",
                "SECRETTESTKEY",
                None,
                "us-east-1",
                format!("http://{addr}"),
            );
            let data = s3
                .fetch_range("s3://bucket/slab.bin", 5, 10)
                .expect("signed range fetch");
            handle.join().unwrap();

            assert_eq!(data, b"56789ABCDE");
            assert_eq!(*state.sig_valid.lock().unwrap(), Some(true));
            let seen = state.seen.lock().unwrap();
            let req = seen.first().expect("one request");
            assert_eq!(req.method, "GET");
            assert_eq!(req.target, "/bucket/slab.bin");
            assert_eq!(
                req.headers.get("range").map(String::as_str),
                Some("bytes=5-14")
            );
            // Host carries the non-default mock port and the signature
            // was computed over exactly this value.
            assert_eq!(
                req.headers.get("host").map(String::as_str),
                Some(format!("127.0.0.1:{}", addr.port()).as_str())
            );
            let amz_date = req.headers.get("x-amz-date").expect("x-amz-date");
            assert_eq!(amz_date.len(), 16);
            assert!(amz_date.ends_with('Z'));
            assert_eq!(
                req.headers.get("x-amz-content-sha256").map(String::as_str),
                Some(EMPTY_BODY_SHA256)
            );
            assert!(!req.headers.contains_key("x-amz-security-token"));
            let auth = req.headers.get("authorization").expect("Authorization");
            let expected_prefix = format!(
                "AWS4-HMAC-SHA256 Credential=AKIDTEST/{}/us-east-1/s3/aws4_request, ",
                &amz_date[..8]
            );
            assert!(auth.starts_with(&expected_prefix), "{auth}");
            assert!(auth
                .contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature="));
            // Debug never leaks the secret.
            assert!(!format!("{s3:?}").contains("SECRETTESTKEY"));
        }

        #[test]
        fn signed_full_fetch_with_session_token_and_encoded_key() {
            let server = MockS3::new(Some(ExpectedAuth {
                region: "eu-west-2".into(),
                session_token: Some("SESSIONTOKEN123".into()),
                ..expected_auth(None)
            }))
            .with_object("/bucket/dir/a%20b.bin", b"hello signed s3");
            let addr = server.local_addr();
            let state = server.shared();
            let handle = std::thread::spawn(move || server.serve_once());

            let s3 = S3Locator::with_credentials(
                "AKIDTEST",
                "SECRETTESTKEY",
                Some("SESSIONTOKEN123".to_owned()),
                "eu-west-2",
                format!("http://{addr}"),
            );
            let data = s3.fetch("s3://bucket/dir/a b.bin").expect("signed fetch");
            handle.join().unwrap();

            assert_eq!(data, b"hello signed s3");
            assert_eq!(*state.sig_valid.lock().unwrap(), Some(true));
            let seen = state.seen.lock().unwrap();
            let req = seen.first().expect("one request");
            // The raw key was percent-encoded once and sent as the
            // canonical request target the signature covers.
            assert_eq!(req.target, "/bucket/dir/a%20b.bin");
            assert_eq!(
                req.headers.get("x-amz-security-token").map(String::as_str),
                Some("SESSIONTOKEN123")
            );
            let auth = req.headers.get("authorization").expect("Authorization");
            assert!(auth.contains("/eu-west-2/s3/aws4_request"));
            assert!(auth.contains(
                "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
            ));
            assert!(!format!("{s3:?}").contains("SESSIONTOKEN123"));
            assert!(!format!("{s3:?}").contains("SECRETTESTKEY"));
        }

        #[test]
        fn wrong_secret_is_rejected_with_403() {
            let server = MockS3::new(Some(expected_auth(None)))
                .with_object("/bucket/slab.bin", b"secret bytes");
            let addr = server.local_addr();
            let state = server.shared();
            let handle = std::thread::spawn(move || server.serve_once());

            let s3 = S3Locator::with_credentials(
                "AKIDTEST",
                "WRONG-SECRET",
                None,
                "us-east-1",
                format!("http://{addr}"),
            );
            match s3.fetch("s3://bucket/slab.bin") {
                Err(LocatorError::Status { code: 403, .. }) => {}
                other => panic!("expected 403 Status, got {other:?}"),
            }
            handle.join().unwrap();
            assert_eq!(*state.sig_valid.lock().unwrap(), Some(false));
        }

        #[test]
        fn tampered_authorization_header_is_rejected() {
            let server = MockS3::new(Some(expected_auth(None)))
                .with_object("/bucket/slab.bin", b"secret bytes");
            let addr = server.local_addr();
            let state = server.shared();
            let handle = std::thread::spawn(move || server.serve_once());

            let signer =
                SigV4Signer::new(Credentials::new("AKIDTEST", "SECRETTESTKEY"), "us-east-1");
            let inner = HttpLocator::new();
            let uri = format!("http://{addr}/bucket/slab.bin");
            let result = inner.fetch_signed(&uri, &|ctx| {
                let signed = signer.sign(&SignRequest {
                    method: ctx.method,
                    host: ctx.host_header,
                    path: ctx.path,
                    query: &[],
                    headers: &[],
                    payload_hash: EMPTY_BODY_SHA256,
                    timestamp_unix: 1_369_353_600,
                });
                let mut headers = signed.headers().to_vec();
                for (name, value) in &mut headers {
                    if name == "Authorization" {
                        let last = value.pop().expect("non-empty Authorization");
                        value.push(if last == '0' { '1' } else { '0' });
                    }
                }
                Ok(RequestAuth {
                    headers,
                    path: Some(signed.canonical_uri().to_owned()),
                })
            });
            match result {
                Err(LocatorError::Status { code: 403, .. }) => {}
                other => panic!("expected 403 Status for tampered signature, got {other:?}"),
            }
            handle.join().unwrap();
            assert_eq!(*state.sig_valid.lock().unwrap(), Some(false));
        }

        #[test]
        fn unsigned_locator_sends_no_auth_headers() {
            let server = MockS3::new(None).with_object("/bucket/slab.bin", b"public bytes");
            let addr = server.local_addr();
            let state = server.shared();
            let handle = std::thread::spawn(move || server.serve_once());

            // No credentials: the public-bucket path is unchanged.
            let s3 = S3Locator::with_endpoint(format!("http://{addr}"));
            let data = s3.fetch("s3://bucket/slab.bin").expect("public fetch");
            handle.join().unwrap();

            assert_eq!(data, b"public bytes");
            assert_eq!(*state.sig_valid.lock().unwrap(), None);
            let seen = state.seen.lock().unwrap();
            let req = seen.first().expect("one request");
            for header in [
                "authorization",
                "x-amz-date",
                "x-amz-content-sha256",
                "x-amz-security-token",
            ] {
                assert!(
                    !req.headers.contains_key(header),
                    "unsigned request carried {header}"
                );
            }
        }

        #[test]
        fn from_env_reads_standard_variables() {
            let mut vars = HashMap::new();
            vars.insert("AWS_ACCESS_KEY_ID", "ENVKEY");
            vars.insert("AWS_SECRET_ACCESS_KEY", "ENVSECRET");
            vars.insert("AWS_SESSION_TOKEN", "ENVTOKEN");
            vars.insert("AWS_DEFAULT_REGION", "ap-southeast-2");
            vars.insert("AWS_ENDPOINT_URL", "http://fallback:9000");
            vars.insert("AWS_ENDPOINT_URL_S3", "http://s3-override:9000/");
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());

            let s3 = S3Locator::from_env_vars(get).expect("from env");
            assert_eq!(s3.endpoint, "http://s3-override:9000");
            let signer = s3.signer.expect("signer configured");
            assert_eq!(signer.credentials().access_key_id(), "ENVKEY");
            assert_eq!(signer.credentials().session_token(), Some("ENVTOKEN"));
            assert_eq!(signer.region(), "ap-southeast-2");
            assert_eq!(signer.service(), "s3");

            // Minimal set: AWS_REGION wins over AWS_DEFAULT_REGION and
            // the default AWS endpoint is used when no override is set.
            let mut vars = HashMap::new();
            vars.insert("AWS_ACCESS_KEY_ID", "ENVKEY");
            vars.insert("AWS_SECRET_ACCESS_KEY", "ENVSECRET");
            vars.insert("AWS_REGION", "us-west-1");
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());
            let s3 = S3Locator::from_env_vars(get).expect("from env minimal");
            assert_eq!(s3.endpoint, DEFAULT_S3_ENDPOINT);
            let signer = s3.signer.expect("signer configured");
            assert_eq!(signer.region(), "us-west-1");
            assert_eq!(signer.credentials().session_token(), None);

            // Missing credentials / region fail with a clear message.
            let get = |_: &str| None;
            let err = S3Locator::from_env_vars(get).expect_err("missing access key");
            assert!(format!("{err}").contains("AWS_ACCESS_KEY_ID"), "{err}");

            let mut vars = HashMap::new();
            vars.insert("AWS_ACCESS_KEY_ID", "ENVKEY");
            vars.insert("AWS_SECRET_ACCESS_KEY", "ENVSECRET");
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());
            let err = S3Locator::from_env_vars(get).expect_err("missing region");
            assert!(
                format!("{err}").contains("AWS_REGION or AWS_DEFAULT_REGION"),
                "{err}"
            );
        }

        #[test]
        fn from_env_with_overrides_returns_none_without_credentials_and_errors_on_partial() {
            let get = |_: &str| None;
            let locator = S3Locator::from_env_vars_with(get, None, None, HttpLocator::new())
                .expect("no credentials");
            assert!(locator.is_none(), "no credentials keeps the unsigned path");

            // Only the access key set: a half-configured credential pair
            // is an error, never a silent unsigned fallback.
            let mut vars = HashMap::new();
            vars.insert("AWS_ACCESS_KEY_ID", "ENVKEY");
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());
            let err = S3Locator::from_env_vars_with(get, None, None, HttpLocator::new())
                .expect_err("partial credentials");
            assert!(format!("{err}").contains("AWS_SECRET_ACCESS_KEY"), "{err}");
        }

        #[test]
        fn from_env_with_overrides_prefers_explicit_region_and_endpoint() {
            let mut vars = HashMap::new();
            vars.insert("AWS_ACCESS_KEY_ID", "ENVKEY");
            vars.insert("AWS_SECRET_ACCESS_KEY", "ENVSECRET");
            vars.insert("AWS_SESSION_TOKEN", "ENVTOKEN");
            vars.insert("AWS_REGION", "eu-central-1");
            vars.insert("AWS_ENDPOINT_URL_S3", "http://env-endpoint:9000");
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());

            let s3 = S3Locator::from_env_vars_with(
                get,
                Some("us-west-2"),
                Some("http://cli-endpoint:9000"),
                HttpLocator::new(),
            )
            .expect("overrides")
            .expect("credentials present");
            assert_eq!(s3.endpoint, "http://cli-endpoint:9000");
            let signer = s3.signer.expect("signer configured");
            assert_eq!(signer.region(), "us-west-2");
            assert_eq!(signer.credentials().access_key_id(), "ENVKEY");
            assert_eq!(signer.credentials().session_token(), Some("ENVTOKEN"));

            // Empty overrides are treated as unset; the environment wins.
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());
            let s3 = S3Locator::from_env_vars_with(get, Some(""), Some(""), HttpLocator::new())
                .expect("empty overrides")
                .expect("credentials present");
            assert_eq!(s3.endpoint, "http://env-endpoint:9000");
            assert_eq!(s3.signer.expect("signer").region(), "eu-central-1");
        }

        // -------------------- credential chain (#660) --------------------

        #[test]
        fn credential_chain_uses_profile_credentials_and_profile_region() {
            let mut vars = HashMap::new();
            vars.insert("AWS_PROFILE", "work");
            vars.insert("AWS_SHARED_CREDENTIALS_FILE", "/cfg/credentials");
            vars.insert("AWS_CONFIG_FILE", "/cfg/config");
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());
            let read_file = |path: &str| -> Result<String, std::io::Error> {
                match path {
                    "/cfg/credentials" => Ok(
                        "[work]\naws_access_key_id = PROFILEKEY\naws_secret_access_key = PROFILESECRET\n"
                            .to_owned(),
                    ),
                    "/cfg/config" => Ok("[profile work]\nregion = eu-west-1\n".to_owned()),
                    _ => Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no such file",
                    )),
                }
            };
            let s3 = S3Locator::from_credential_chain_vars(
                get,
                read_file,
                None,
                Some("http://cli-endpoint:9000"),
                HttpLocator::new(),
            )
            .expect("chain")
            .expect("profile credentials");
            assert_eq!(s3.endpoint, "http://cli-endpoint:9000");
            let debug = format!("{s3:?}");
            let signer = s3.signer.expect("signer configured");
            assert_eq!(signer.credentials().access_key_id(), "PROFILEKEY");
            assert_eq!(signer.region(), "eu-west-1");
            assert!(!debug.contains("PROFILESECRET"));
        }

        #[test]
        fn credential_chain_without_providers_stays_unsigned() {
            let get = |_: &str| None;
            let read_file = |_: &str| -> Result<String, std::io::Error> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such file",
                ))
            };
            // Metadata disabled so the probe never touches the network.
            let vars: HashMap<&str, &str> = HashMap::new();
            let _ = vars;
            let result = S3Locator::from_credential_chain_vars(
                |name: &str| {
                    if name == "AWS_EC2_METADATA_DISABLED" {
                        Some("true".to_owned())
                    } else {
                        get(name)
                    }
                },
                read_file,
                None,
                None,
                HttpLocator::new(),
            )
            .expect("no credentials");
            assert!(result.is_none(), "no provider keeps the unsigned path");
        }

        #[test]
        fn credential_chain_env_without_region_names_the_region_vars() {
            let mut vars = HashMap::new();
            vars.insert("AWS_ACCESS_KEY_ID", "ENVKEY");
            vars.insert("AWS_SECRET_ACCESS_KEY", "ENVSECRET");
            vars.insert("AWS_EC2_METADATA_DISABLED", "true");
            let get = |name: &str| vars.get(name).map(|v| (*v).to_owned());
            let read_file = |_: &str| -> Result<String, std::io::Error> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such file",
                ))
            };
            let err = S3Locator::from_credential_chain_vars(
                get,
                read_file,
                None,
                None,
                HttpLocator::new(),
            )
            .expect_err("missing region");
            let msg = format!("{err}");
            assert!(msg.contains("AWS_REGION or AWS_DEFAULT_REGION"), "{msg}");
        }
    }
}
