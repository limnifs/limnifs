//! HTTP range-streaming locator — fetches slab bytes via HTTP
//! byte-range requests.
//!
//! ## Design
//!
//! The default transport is a hand-rolled HTTP/1.1 client over
//! `std::net::TcpStream`. No async, no external HTTP crate. The
//! request/response code is generic over any `Read + Write` transport
//! ([`Transport`]), so plain TCP and TLS share one code path. The wire
//! format is small enough that a focused implementation is both
//! clearer and dependency-free than wrapping `reqwest` or `ureq`.
//!
//! ## HTTP/2 (`http2` / `http2-tls` features, #660)
//!
//! With the opt-in `http2` feature a locator configured through
//! [`HttpLocator::with_http2`] (CLI `--http2`) instead multiplexes
//! concurrent requests for one authority as streams over a single
//! HTTP/2 connection (`crate::http2`, built on the `h2` crate and a
//! lazily started tokio runtime): `http://` uses h2c prior knowledge,
//! and with `http2-tls` `https://` negotiates ALPN `h2` over the same
//! rustls configuration (falling back to the HTTP/1.1 path here when
//! the server does not select `h2`). Default builds link no HTTP/2
//! code and the HTTP/1.1 keep-alive pool stays the default transport.
//!
//! ## TLS (`http-tls` feature, #515)
//!
//! With the opt-in `http-tls` feature, `https://` URIs go through
//! the `rustls` crate with its `aws-lc-rs` crypto provider (the provider
//! is passed explicitly, so no process-global `CryptoProvider` is
//! installed) and `webpki-roots` (Mozilla's root bundle) as the
//! default trust store; the server name for SNI and certificate
//! validation comes from the URI host. Private CAs are trusted through
//! `HttpLocator::with_root_store` (replaces the defaults) or
//! `HttpLocator::with_extra_trust_anchors` (adds to them). `aws-lc-rs`
//! builds C and assembly (AWS-LC), so the feature needs a C/C++
//! toolchain — that is why it is opt-in and default builds stay C-free.
//!
//! Without the feature `https://` fails closed with
//! [`LocatorError::UnsupportedScheme`]: terminate TLS at a local proxy
//! and point the manifest at `http://`.
//!
//! ## Wire details
//!
//! - Method: `GET`
//! - Headers: `Host`, `Connection: keep-alive`, optional `Range: bytes=...`
//! - Body: full bytes (200 OK) or requested range (206 Partial Content)
//! - Errors: 4xx / 5xx mapped to [`LocatorError::Status`]
//! - 404 → [`LocatorError::NotFound`]
//!
//! ## Persistent connections (#611)
//!
//! Each locator keeps a bounded idle pool of established HTTP/1.1
//! connections, keyed by `(scheme, host, port)`, and reuses them across
//! `fetch` / `fetch_range` calls. The response `Content-Length` and
//! `Connection` headers decide whether a connection goes back to the
//! pool: `Connection: close`, HTTP/1.0 without `keep-alive`, and
//! length-less bodies (read to EOF) end the connection. A pooled
//! connection the server closed while idle fails the exchange and the
//! request falls back to one fresh connection, so reuse is transparent.
//!
//! Under `http-tls` the rustls `ClientConfig` is built once per locator
//! and shared by every connection, with an in-memory client session
//! store ([`TLS_SESSION_CACHE_SIZE`] entries): a reconnection after a
//! close or pool eviction resumes the TLS session (ticket / session id)
//! instead of paying a full handshake.
//!
//! See [`HttpLocator`] and task `08-http-range-streaming.md`.

#![cfg(feature = "http")]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::fetch::{Locator, LocatorError};

#[cfg(feature = "http-tls")]
use rustls::pki_types::ServerName;

/// Default connect/read/write timeout for HTTP requests (covers the
/// TLS handshake too: the timeouts live on the socket underneath the
/// TLS stream). Overridable per locator with
/// [`HttpLocator::with_timeout`].
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum number of idle keep-alive connections retained per locator.
/// Past this bound the oldest idle connection is dropped (closed).
const MAX_IDLE_CONNECTIONS: usize = 8;

/// Largest response body a locator buffers by default (64 MiB, the
/// format's slab ceiling and the default remote fetch budget). A
/// hostile or buggy server streaming an unbounded body is failed
/// closed instead of exhausting memory; a range response is further
/// bounded by the requested length, and callers with a larger budget
/// can raise the cap via [`HttpLocator::with_max_response_bytes`].
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;

/// Largest single status/header line accepted from a server.
pub(crate) const MAX_HEADER_LINE_BYTES: usize = 16 * 1024;

/// Largest total status-line + header block accepted from a server.
pub(crate) const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum number of redirects followed by
/// [`HttpLocator::fetch_following_redirects`].
const MAX_REDIRECTS: usize = 5;

/// Largest error-response body kept for an error message.
pub(crate) const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

/// TLS sessions remembered per locator for session resumption
/// (server names whose TLS 1.3 tickets / TLS 1.2 session ids stay in
/// the in-memory client session store).
#[cfg(feature = "http-tls")]
const TLS_SESSION_CACHE_SIZE: usize = 32;

/// A locator that fetches bytes over HTTP/1.1.
///
/// Use [`HttpLocator::new`] for the default instance, or
/// [`HttpLocator::with_agent`] to set a custom User-Agent.
///
/// `http://` URIs need only the `http` feature. `https://` URIs
/// additionally need the `http-tls` feature (rustls + webpki-roots);
/// without it they fail closed with [`LocatorError::UnsupportedScheme`].
///
/// Clones share the idle connection pool and (under `http-tls`) the
/// TLS client configuration and its session store.
#[derive(Clone)]
pub struct HttpLocator {
    agent: String,
    /// Connect / read / write timeout for every request (default 30 s).
    timeout: Duration,
    /// Ceiling on one buffered response body (default 64 MiB,
    /// [`MAX_RESPONSE_BODY_BYTES`]).
    max_response_bytes: usize,
    /// Trust anchors for `https://` — webpki-roots by default, replaced
    /// or extended through the `http-tls` constructors below.
    #[cfg(feature = "http-tls")]
    roots: Arc<rustls::RootCertStore>,
    /// The locator's shared rustls client configuration, built lazily
    /// on the first `https://` connection. Keeping one config per
    /// locator is what lets its in-memory session store persist across
    /// reconnects (TLS session resumption, #611).
    #[cfg(feature = "http-tls")]
    tls_config: Arc<Mutex<Option<Arc<rustls::ClientConfig>>>>,
    /// Bounded idle keep-alive connection pool (#611).
    pool: Arc<Mutex<ConnectionPool>>,
    /// Multiplexed HTTP/2 connection pool (#660), shared by clones.
    #[cfg(feature = "http2")]
    http2_pool: Arc<crate::http2::Http2Pool>,
    /// Whether eligible requests route through HTTP/2 (#660). Off by
    /// default; enabled with [`HttpLocator::with_http2`].
    #[cfg(feature = "http2")]
    http2: bool,
}

// The HTTP/2 connection pool sits behind internal synchronization
// (`tokio::sync::Mutex`/`OnceCell`), which opts out of the auto
// `UnwindSafe`/`RefUnwindSafe` traits. The locator holds no logically
// inconsistent state across a panic (connections are lazily
// re-established), so keep the pre-HTTP/2 auto-trait contract for
// callers that catch panics around locator use.
impl std::panic::UnwindSafe for HttpLocator {}
impl std::panic::RefUnwindSafe for HttpLocator {}

impl std::fmt::Debug for HttpLocator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpLocator")
            .field("agent", &self.agent)
            .finish_non_exhaustive()
    }
}

impl HttpLocator {
    /// Create an HTTP locator with the default User-Agent.
    ///
    /// With the `http-tls` feature this trusts the webpki root bundle
    /// for `https://` URIs.
    #[must_use]
    pub fn new() -> Self {
        Self::with_agent(format!("limnifs/{}", env!("CARGO_PKG_VERSION")))
    }

    /// Create an HTTP locator with a custom User-Agent string.
    #[must_use]
    pub fn with_agent(agent: impl Into<String>) -> Self {
        Self {
            agent: agent.into(),
            timeout: HTTP_TIMEOUT,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
            #[cfg(feature = "http-tls")]
            roots: default_root_store(),
            #[cfg(feature = "http-tls")]
            tls_config: Arc::new(Mutex::new(None)),
            pool: Arc::new(Mutex::new(ConnectionPool::default())),
            #[cfg(feature = "http2")]
            http2_pool: Arc::new(crate::http2::Http2Pool::new()),
            #[cfg(feature = "http2")]
            http2: false,
        }
    }

    /// Override the connect / read / write socket timeout for every
    /// request (default 30 s, covering the TLS handshake too). A short
    /// timeout lets a manifest-only read advance to the next mirror
    /// quickly when a primary is unresponsive (#612).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the largest response body buffered for one request
    /// (default 64 MiB, [`MAX_RESPONSE_BODY_BYTES`]). Every response —
    /// full `fetch`, `206` range, or `200` fallback to a range request
    /// — is failed closed if its body exceeds this cap (a `206` body is
    /// additionally capped at the requested range length). Raise it
    /// alongside `RemoteFetchBudget::max_fetch_bytes` when a caller
    /// deliberately fetches larger ranges.
    #[must_use]
    pub fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Enable (or disable) multiplexed HTTP/2 for this locator's
    /// requests (#660, feature `http2`). Off by default: the
    /// synchronous HTTP/1.1 keep-alive client above stays the default
    /// transport.
    ///
    /// When enabled, every `fetch` / `fetch_range` (and signing/raw
    /// requests built on them) for one authority is multiplexed as
    /// concurrent streams over a single HTTP/2 connection, instead of
    /// one keep-alive connection per in-flight request. `http://` uses
    /// h2c prior knowledge; `https://` additionally needs the
    /// `http2-tls` feature to negotiate ALPN `h2` (with `http2` alone,
    /// or against a TLS server that selects HTTP/1.1, requests stay on
    /// the HTTP/1.1 transport). Clones of the locator share the
    /// HTTP/2 connection pool.
    ///
    /// The compile-time `http2` feature is opt-in so default builds
    /// stay air-gapped and dependency-free; without it this method
    /// does not exist.
    #[cfg(feature = "http2")]
    #[must_use]
    pub fn with_http2(mut self, enabled: bool) -> Self {
        self.http2 = enabled;
        self
    }

    /// Create an HTTP locator that trusts **only** `certs` — DER-encoded
    /// X.509 certificates (typically a private CA) — for `https://`
    /// URIs; the webpki roots are not consulted.
    ///
    /// The trust decision is the standard webpki chain validation
    /// against this store; connections are pooled and TLS sessions
    /// resume exactly as on the default-root locator.
    ///
    /// # Errors
    ///
    /// [`LocatorError::Io`] if a certificate cannot be parsed as a trust
    /// anchor.
    #[cfg(feature = "http-tls")]
    pub fn with_root_store(certs: Vec<Vec<u8>>) -> Result<Self, LocatorError> {
        let mut store = rustls::RootCertStore::empty();
        add_trust_anchors(&mut store, &certs)?;
        let mut locator = Self::with_agent(format!("limnifs/{}", env!("CARGO_PKG_VERSION")));
        locator.roots = Arc::new(store);
        Ok(locator)
    }

    /// Add DER-encoded X.509 trust anchors (a private CA) on top of the
    /// default webpki roots, so both public and private servers
    /// validate.
    ///
    /// # Errors
    ///
    /// [`LocatorError::Io`] if a certificate cannot be parsed as a trust
    /// anchor.
    #[cfg(feature = "http-tls")]
    pub fn with_extra_trust_anchors(mut self, certs: Vec<Vec<u8>>) -> Result<Self, LocatorError> {
        add_trust_anchors(Arc::make_mut(&mut self.roots), &certs)?;
        // The cached client configuration (if a connection was already
        // made) was built for the old anchors: reset it so the next
        // TLS connection is built against the extended store.
        self.tls_config = Arc::new(Mutex::new(None));
        Ok(self)
    }

    /// Create an HTTP locator that trusts **only** the certificates in
    /// the PEM bundle `pem` (typically a private CA chain) for
    /// `https://` URIs; the webpki roots are not consulted.
    ///
    /// Every `CERTIFICATE` block in the bundle is decoded to DER; other
    /// PEM block types are skipped.
    ///
    /// # Errors
    ///
    /// [`LocatorError::Io`] if the bundle has no `CERTIFICATE` block,
    /// a block is malformed, or a certificate cannot be parsed as a
    /// trust anchor.
    #[cfg(feature = "http-tls")]
    pub fn with_root_store_pem(pem: &str) -> Result<Self, LocatorError> {
        Self::with_root_store(parse_pem_certificates(pem)?)
    }

    /// Add the certificates in the PEM bundle `pem` on top of the
    /// default webpki roots, so both public and private servers
    /// validate.
    ///
    /// # Errors
    ///
    /// [`LocatorError::Io`] if the bundle has no `CERTIFICATE` block,
    /// a block is malformed, or a certificate cannot be parsed as a
    /// trust anchor.
    #[cfg(feature = "http-tls")]
    pub fn with_extra_trust_anchors_pem(self, pem: &str) -> Result<Self, LocatorError> {
        self.with_extra_trust_anchors(parse_pem_certificates(pem)?)
    }

    /// The locator's shared rustls client configuration, built once
    /// from `roots` and reused by every `https://` connection so the
    /// in-memory session store persists across reconnects.
    #[cfg(feature = "http-tls")]
    fn tls_config(&self) -> Result<Arc<rustls::ClientConfig>, LocatorError> {
        let mut slot = self
            .tls_config
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(config) = slot.as_ref() {
            return Ok(Arc::clone(config));
        }
        let config = tls_client_config(Arc::clone(&self.roots))?;
        *slot = Some(Arc::clone(&config));
        Ok(config)
    }

    /// Pop an idle keep-alive connection for `key`, if any.
    fn take_idle(&self, key: &ConnectionKey) -> Option<PooledConnection> {
        self.pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(key)
    }

    /// Return a reusable connection to the idle pool (bounded).
    fn put_idle(&self, conn: PooledConnection) {
        self.pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .put(conn);
    }

    /// Interpret a range-request response: 206 is the requested slice,
    /// a server that ignores `Range` (200) is sliced in memory to honour
    /// the caller's contract, and 416 (range past EOF) returns empty.
    fn range_response(
        &self,
        response: RawResponse,
        uri: &str,
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, LocatorError> {
        if response.status == 200 {
            let body = response.into_body(uri)?;
            let start = offset.min(body.len() as u64);
            let end = start.saturating_add(length).min(body.len() as u64);
            let s = usize::try_from(start).unwrap_or(usize::MAX);
            let e = usize::try_from(end).unwrap_or(usize::MAX);
            return Ok(body[s..e].to_vec());
        }
        if response.status == 206 {
            return response.into_body(uri);
        }
        if response.status == 416 {
            return Ok(Vec::new());
        }
        Err(LocatorError::Status {
            code: response.status,
            body: response.body_string(),
        })
    }

    /// Fetch `uri` (or a byte range of it) through the ordinary
    /// keep-alive HTTP transport, following `301`/`302`/`303`/`307`/`308`
    /// redirects (up to [`MAX_REDIRECTS`] hops) and sending `headers`
    /// verbatim on the request. Used by scheme locators whose upstream
    /// answers with a signed-URL redirect (the Hugging Face resolve
    /// endpoint redirects to its CDN).
    ///
    /// Security rules:
    /// - `Authorization` is stripped as soon as a redirect leaves the
    ///   original origin (`scheme`, host, port), so a bearer token is
    ///   only ever sent to the endpoint the caller trusted.
    /// - An `https://` URI never follows a redirect to `http://`.
    /// - Header names/values and redirect `Location` values are
    ///   rejected if they contain control characters.
    pub(crate) fn fetch_following_redirects(
        &self,
        uri: &str,
        range: Option<(u64, u64)>,
        headers: &[(String, String)],
    ) -> Result<Vec<u8>, LocatorError> {
        validate_headers(headers)?;
        let origin = origin_of(uri)?;
        let mut current = uri.to_owned();
        let mut current_headers = headers.to_vec();
        for hop in 0..=MAX_REDIRECTS {
            let mut req = HttpRequest::new(&current, self.agent.clone(), self.timeout)?;
            if let Some((offset, length)) = range {
                req = req.with_range(range_header(offset, length)?, length);
            }
            req.extra_headers = current_headers.clone();
            let response = req.send(self)?;
            if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                let Some(location) = response.location.as_deref() else {
                    return Err(LocatorError::Status {
                        code: response.status,
                        body: response.body_string(),
                    });
                };
                if hop == MAX_REDIRECTS {
                    return Err(LocatorError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("HTTP redirect chain exceeds {MAX_REDIRECTS} hops"),
                    )));
                }
                let next = resolve_redirect_uri(&current, location)?;
                let next_origin = origin_of(&next)?;
                if origin.scheme == Scheme::Https && next_origin.scheme == Scheme::Http {
                    return Err(LocatorError::InvalidUri {
                        reason: "refusing an https-to-http redirect".into(),
                    });
                }
                if next_origin != origin {
                    current_headers.retain(|(name, _)| !name.eq_ignore_ascii_case("authorization"));
                }
                current = next;
                continue;
            }
            if let Some((offset, length)) = range {
                return self.range_response(response, &current, offset, length);
            }
            return response.into_body(&current);
        }
        Err(LocatorError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP redirect chain did not terminate",
        )))
    }
}

/// The origin of an `http(s)://` URI: scheme, lowercase host, and
/// effective port.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    scheme: Scheme,
    host: String,
    port: u16,
}

fn origin_of(uri: &str) -> Result<Origin, LocatorError> {
    let (scheme, host, port, _) = parse_http_url(uri)?;
    Ok(Origin {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
    })
}

/// Validate extra request headers before they reach the wire:
/// non-empty names, no control characters or spaces (and no `:`), and
/// no control characters in values.
fn validate_headers(headers: &[(String, String)]) -> Result<(), LocatorError> {
    for (name, value) in headers {
        if name.is_empty()
            || name.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b':')
            || value.bytes().any(|b| b < 0x20 || b == 0x7F)
        {
            return Err(LocatorError::InvalidUri {
                reason: format!("invalid HTTP header name or value for {name:?}"),
            });
        }
    }
    Ok(())
}

/// Resolve a redirect `Location` header against the request URI
/// `base`. Supports absolute `http(s)://` URLs, scheme-relative
/// `//host/path`, origin-relative `/path`, and query-only `?query`
/// references. Control characters in `location` are rejected.
pub(crate) fn resolve_redirect_uri(base: &str, location: &str) -> Result<String, LocatorError> {
    if location.is_empty() || location.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(LocatorError::InvalidUri {
            reason: "redirect Location is empty or contains a control character".into(),
        });
    }
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_owned());
    }
    let (scheme, host, port, path) = parse_http_url(base)?;
    let scheme_prefix = match scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    let authority = host_header_value(scheme, &host, port);
    if location.starts_with("//") {
        return Ok(format!("{scheme_prefix}:{location}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{scheme_prefix}://{authority}{location}"));
    }
    if location.starts_with('?') {
        let path_only = path.split('?').next().unwrap_or("/");
        return Ok(format!(
            "{scheme_prefix}://{authority}{path_only}{location}"
        ));
    }
    Err(LocatorError::InvalidUri {
        reason: format!("unsupported redirect Location {location:?}"),
    })
}

/// The `Range` header value for `[offset, offset + length)`.
fn range_header(offset: u64, length: u64) -> Result<String, LocatorError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| LocatorError::InvalidUri {
            reason: format!("offset ({offset}) + length ({length}) overflows u64"),
        })?
        .saturating_sub(1);
    Ok(format!("bytes={offset}-{end}"))
}

/// Facts about the outgoing request that a signing hook needs.
#[cfg(feature = "s3-auth")]
pub(crate) struct RequestContext<'a> {
    /// HTTP method (`GET`).
    pub method: &'static str,
    /// The `Host` header value as it will be sent (host, plus `:port`
    /// when the port is non-default).
    pub host_header: &'a str,
    /// The request path as parsed from the URI (before canonicalisation).
    pub path: &'a str,
    /// The `Range` header value, when this is a range request.
    pub range: Option<&'a str>,
}

/// Headers produced by a signing hook, plus an optional canonical request
/// target to send in place of the raw path.
#[cfg(feature = "s3-auth")]
pub(crate) struct RequestAuth {
    pub headers: Vec<(String, String)>,
    pub path: Option<String>,
}

#[cfg(feature = "s3-auth")]
impl HttpLocator {
    /// Fetch a URI through the ordinary request path, adding headers from
    /// `sign`. The hook receives the actual `Host` header and request
    /// path this request will carry, so a signature computed over them
    /// matches what goes on the wire.
    pub(crate) fn fetch_signed(
        &self,
        uri: &str,
        sign: &dyn Fn(&RequestContext<'_>) -> Result<RequestAuth, LocatorError>,
    ) -> Result<Vec<u8>, LocatorError> {
        let mut req = HttpRequest::new(uri, self.agent.clone(), self.timeout)?;
        let auth = {
            let host_header = req.host_header();
            let ctx = RequestContext {
                method: "GET",
                host_header: &host_header,
                path: &req.path,
                range: None,
            };
            sign(&ctx)?
        };
        apply_request_auth(&mut req, auth);
        let response = req.send(self)?;
        response.into_body(uri)
    }

    /// Range counterpart of [`HttpLocator::fetch_signed`]: the hook also
    /// receives the `Range` header value so it can be signed.
    pub(crate) fn fetch_range_signed(
        &self,
        uri: &str,
        offset: u64,
        length: u64,
        sign: &dyn Fn(&RequestContext<'_>) -> Result<RequestAuth, LocatorError>,
    ) -> Result<Vec<u8>, LocatorError> {
        let range = range_header(offset, length)?;
        let mut req =
            HttpRequest::new(uri, self.agent.clone(), self.timeout)?.with_range(range, length);
        let auth = {
            let host_header = req.host_header();
            let ctx = RequestContext {
                method: "GET",
                host_header: &host_header,
                path: &req.path,
                range: req.range.as_deref(),
            };
            sign(&ctx)?
        };
        apply_request_auth(&mut req, auth);
        let response = req.send(self)?;
        self.range_response(response, uri, offset, length)
    }

    /// Crate-internal: send one unsigned request with an explicit method
    /// (`GET` or `PUT`) and extra headers, returning the raw status code
    /// and body without the `LocatorError` status mapping (#660). Used
    /// by the AWS credential providers for IMDSv2's token `PUT` and the
    /// two metadata `GET`s, where a 404 is a normal "no instance role"
    /// answer rather than an error. Response bodies remain bounded by
    /// the locator's `max_response_bytes` cap.
    pub(crate) fn request_raw(
        &self,
        method: &'static str,
        uri: &str,
        headers: &[(String, String)],
    ) -> Result<(u16, Vec<u8>), LocatorError> {
        let req = HttpRequest::new(uri, self.agent.clone(), self.timeout)?
            .with_method(method)
            .with_headers(headers.to_vec());
        // Control-plane credential probes (IMDSv2) stay on HTTP/1.1:
        // the link-local metadata endpoint does not speak h2c.
        #[cfg(feature = "http2")]
        let req = req.with_http1_only();
        let response = req.send(self)?;
        Ok((response.status, response.body))
    }
}

/// Install the headers (and canonical request target) from a signing
/// hook on `req`.
#[cfg(feature = "s3-auth")]
fn apply_request_auth(req: &mut HttpRequest, auth: RequestAuth) {
    if let Some(path) = auth.path {
        req.path = path;
    }
    req.extra_headers = auth.headers;
}

impl Default for HttpLocator {
    fn default() -> Self {
        Self::new()
    }
}

/// One HTTP/1.1 response with its status line, headers, and body —
/// the general request surface the OCI distribution client (#659)
/// needs on top of the read-only locator operations.
pub(crate) struct FullResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl FullResponse {
    /// Look up a response header by case-insensitive name.
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

impl HttpLocator {
    /// Send one HTTP/1.1 request with an arbitrary method, headers,
    /// and body over a fresh connection (`Connection: close`), reusing
    /// the locator's TLS configuration for `https://` URIs.
    ///
    /// The caller supplies the complete header list except `Host`,
    /// `User-Agent`, `Connection`, and `Content-Length`, which this
    /// method writes itself. Header names and values are rejected if
    /// they contain CR/LF or control characters (header injection).
    /// Response headers are captured; the body is bounded by the
    /// locator's `max_response_bytes`.
    pub(crate) fn request(
        &self,
        method: &str,
        uri: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<FullResponse, LocatorError> {
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase() || b == b'-') {
            return Err(LocatorError::InvalidUri {
                reason: format!("invalid HTTP method {method:?}"),
            });
        }
        for (name, value) in headers {
            if name.is_empty()
                || name.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b':')
                || value.bytes().any(|b| b < 0x20 || b == 0x7F)
            {
                return Err(LocatorError::InvalidUri {
                    reason: format!("invalid HTTP header name or value for {name:?}"),
                });
            }
        }
        let (scheme, host, port, path) = parse_http_url(uri)?;
        if scheme == Scheme::Https && !cfg!(feature = "http-tls") {
            return Err(LocatorError::UnsupportedScheme {
                scheme: "https".into(),
            });
        }
        let target = format!("{host}:{port}");
        let stream = TcpStream::connect_timeout(
            &target
                .to_socket_addrs_first()
                .ok_or_else(|| LocatorError::InvalidUri {
                    reason: format!("cannot resolve host:port {target}"),
                })?,
            self.timeout,
        )?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let mut transport = match scheme {
            Scheme::Http => Transport::Plain(stream),
            Scheme::Https => {
                #[cfg(feature = "http-tls")]
                {
                    tls_connect(stream, &host, &self.tls_config()?)?
                }
                #[cfg(not(feature = "http-tls"))]
                {
                    let _ = stream;
                    return Err(LocatorError::UnsupportedScheme {
                        scheme: "https".into(),
                    });
                }
            }
        };
        let host_header = host_header_value(scheme, &host, port);
        let path = path.replace(' ', "%20");
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {agent}\r\n\
             Connection: close\r\nContent-Length: {len}\r\n",
            agent = self.agent,
            len = body.len(),
        );
        for (name, value) in headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        transport.write_all(request.as_bytes())?;
        transport.write_all(body)?;
        transport.flush()?;
        let mut reader = BufReader::new(transport);
        let captured = read_response_capturing(
            &mut reader,
            self.max_response_bytes,
            None,
            method.eq_ignore_ascii_case("HEAD"),
        )?;
        Ok(FullResponse {
            status: captured.status,
            headers: captured.headers,
            body: captured.body,
        })
    }
}

impl Locator for HttpLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        let response = HttpRequest::new(uri, self.agent.clone(), self.timeout)?.send(self)?;
        response.into_body(uri)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        let range = range_header(offset, length)?;
        let response = HttpRequest::new(uri, self.agent.clone(), self.timeout)?
            .with_range(range, length)
            .send(self)?;
        self.range_response(response, uri, offset, length)
    }

    fn scheme(&self) -> &'static str {
        "http"
    }

    /// `http` always; `https` too once the `http-tls` feature is on.
    fn supports_scheme(&self, scheme: &str) -> bool {
        if cfg!(feature = "http-tls") {
            matches!(scheme, "http" | "https")
        } else {
            scheme == "http"
        }
    }
}

/// The authority a pooled connection is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ConnectionKey {
    pub(crate) scheme: Scheme,
    pub(crate) host: String,
    pub(crate) port: u16,
}

/// One established HTTP/1.1 connection: the authority it belongs to
/// plus the buffered transport. The `BufReader` stays with the
/// connection across pooled requests so any read-ahead buffered for
/// the previous response is not lost.
struct PooledConnection {
    key: ConnectionKey,
    reader: BufReader<Transport>,
}

/// Bounded idle keep-alive connection pool, one per locator (shared by
/// its clones). Idle connections are kept in return order; `take`
/// pops the most recently returned connection for the authority.
#[derive(Default)]
struct ConnectionPool {
    idle: Vec<PooledConnection>,
}

impl ConnectionPool {
    fn take(&mut self, key: &ConnectionKey) -> Option<PooledConnection> {
        let pos = self.idle.iter().rposition(|conn| &conn.key == key)?;
        Some(self.idle.remove(pos))
    }

    fn put(&mut self, conn: PooledConnection) {
        self.idle.push(conn);
        while self.idle.len() > MAX_IDLE_CONNECTIONS {
            self.idle.remove(0);
        }
    }
}

/// The connected transport: plain TCP or TLS over TCP. Both are
/// `Read + Write`, so the request/response code never needs to know
/// which one it is talking to.
enum Transport {
    Plain(TcpStream),
    #[cfg(feature = "http-tls")]
    Tls(rustls::StreamOwned<rustls::ClientConnection, TcpStream>),
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.read(buf),
            #[cfg(feature = "http-tls")]
            Self::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(stream) => stream.write(buf),
            #[cfg(feature = "http-tls")]
            Self::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(stream) => stream.flush(),
            #[cfg(feature = "http-tls")]
            Self::Tls(stream) => stream.flush(),
        }
    }
}

/// A single HTTP/1.1 request, accumulated as a builder.
struct HttpRequest {
    /// HTTP method (`GET` for every locator fetch; `PUT` is used by
    /// the IMDSv2 token request of the AWS credential chain, #660).
    method: &'static str,
    host: String,
    port: u16,
    path: String,
    scheme: Scheme,
    range: Option<String>,
    /// Requested range length in bytes, when this is a range request
    /// (bounds the accepted `206` response body).
    range_len: Option<usize>,
    /// Extra headers written verbatim after the built-in headers (used by
    /// signed S3 requests: `x-amz-*` and `Authorization`; and by the
    /// crate-internal credential providers, #660).
    extra_headers: Vec<(String, String)>,
    agent: String,
    timeout: Duration,
    /// Force the HTTP/1.1 path even when the locator enabled HTTP/2:
    /// used for crate-internal control-plane probes (the IMDSv2 token
    /// and metadata requests), whose link-local endpoint speaks
    /// HTTP/1.1 only.
    #[cfg(feature = "http2")]
    no_http2: bool,
}

impl HttpRequest {
    /// Parse `uri` into a request.
    fn new(uri: &str, agent: String, timeout: Duration) -> Result<Self, LocatorError> {
        let (scheme, host, port, path) = parse_http_url(uri)?;
        if scheme == Scheme::Https && !cfg!(feature = "http-tls") {
            // Fail closed before any socket is opened: without the
            // `http-tls` feature there is no TLS transport.
            return Err(LocatorError::UnsupportedScheme {
                scheme: "https".into(),
            });
        }
        Ok(Self {
            method: "GET",
            host,
            port,
            path,
            scheme,
            range: None,
            range_len: None,
            extra_headers: Vec::new(),
            agent,
            timeout,
            #[cfg(feature = "http2")]
            no_http2: false,
        })
    }

    fn with_range(mut self, range: String, length: u64) -> Self {
        self.range = Some(range);
        self.range_len = Some(usize::try_from(length).unwrap_or(usize::MAX));
        self
    }

    /// Override the HTTP method (`GET` by default).
    #[cfg(feature = "s3-auth")]
    fn with_method(mut self, method: &'static str) -> Self {
        self.method = method;
        self
    }

    /// Set the extra headers written verbatim after the built-in ones.
    #[cfg(feature = "s3-auth")]
    fn with_headers(mut self, headers: Vec<(String, String)>) -> Self {
        self.extra_headers = headers;
        self
    }

    /// Keep this request on the HTTP/1.1 transport even when the
    /// locator enabled HTTP/2 (crate-internal control-plane requests
    /// such as the IMDSv2 credential probes, #660).
    #[cfg(feature = "http2")]
    fn with_http1_only(mut self) -> Self {
        self.no_http2 = true;
        self
    }

    /// The `Host` header value: the host name, plus `:port` when the port
    /// is not the scheme default. SigV4 signs this exact value.
    fn host_header(&self) -> String {
        host_header_value(self.scheme, &self.host, self.port)
    }

    /// The authority a connection for this request is pooled under.
    fn connection_key(&self) -> ConnectionKey {
        ConnectionKey {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
        }
    }

    /// Whether this request routes through the multiplexed HTTP/2
    /// transport (#660): the locator enabled it and the scheme is
    /// supported by the compiled feature set (`http://` with `http2`,
    /// `https://` additionally with `http2-tls`). Everything else
    /// stays on the synchronous HTTP/1.1 path below.
    #[cfg(feature = "http2")]
    fn http2_eligible(&self, locator: &HttpLocator) -> bool {
        locator.http2
            && !self.no_http2
            && match self.scheme {
                Scheme::Http => true,
                Scheme::Https => cfg!(feature = "http2-tls"),
            }
    }

    /// Route this request through the locator's HTTP/2 pool (#660).
    /// Takes `&self` so an ALPN mismatch (`Http2Error::NotHttp2`) can
    /// fall back to the HTTP/1.1 path.
    #[cfg(feature = "http2")]
    fn send_http2(&self, locator: &HttpLocator) -> Result<RawResponse, crate::http2::Http2Error> {
        let tls = self.http2_tls_config(locator)?;
        let req = crate::http2::Http2Request {
            key: self.connection_key(),
            method: self.method,
            path: self.path.replace(' ', "%20"),
            range: self.range.clone(),
            range_len: self.range_len,
            extra_headers: self.extra_headers.clone(),
            agent: self.agent.clone(),
            timeout: self.timeout,
            max_response_bytes: locator.max_response_bytes,
        };
        locator.http2_pool.fetch(req, tls)
    }

    /// The TLS configuration for an HTTP/2 `https://` connection: the
    /// locator's rustls configuration (roots, crypto provider, session
    /// store) with ALPN `h2` and `http/1.1` offered, so a server that
    /// does not speak HTTP/2 still completes the handshake with
    /// `http/1.1` and the caller can fall back cleanly.
    #[cfg(all(feature = "http2", feature = "http2-tls"))]
    fn http2_tls_config(
        &self,
        locator: &HttpLocator,
    ) -> Result<Option<crate::http2::Http2TlsConfig>, crate::http2::Http2Error> {
        if self.scheme != Scheme::Https {
            return Ok(None);
        }
        let base = locator
            .tls_config()
            .map_err(crate::http2::Http2Error::Failed)?;
        let mut config = (*base).clone();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Some(Arc::new(config)))
    }

    /// Without `http2-tls` only cleartext `http://` is HTTP/2
    /// eligible (see [`Self::http2_eligible`]).
    #[cfg(all(feature = "http2", not(feature = "http2-tls")))]
    fn http2_tls_config(
        &self,
        _locator: &HttpLocator,
    ) -> Result<Option<crate::http2::Http2TlsConfig>, crate::http2::Http2Error> {
        Ok(None)
    }

    /// Send the request over the multiplexed HTTP/2 connection when the
    /// locator enabled it (#660), otherwise over an idle pooled
    /// HTTP/1.1 connection for the same authority when one is available
    /// and falling back to a fresh connection. Reusing an HTTP/1.1
    /// connection the server closed while idle fails the exchange; that
    /// falls back to one fresh connection (a `GET` range request is
    /// idempotent).
    fn send(self, locator: &HttpLocator) -> Result<RawResponse, LocatorError> {
        // Multiplexed HTTP/2 when the locator asked for it (#660). A
        // TLS server that does not negotiate `h2` falls through to the
        // HTTP/1.1 transport below.
        #[cfg(feature = "http2")]
        if self.http2_eligible(locator) {
            match self.send_http2(locator) {
                Ok(response) => return Ok(response),
                Err(crate::http2::Http2Error::NotHttp2) => {}
                Err(crate::http2::Http2Error::Failed(e)) => return Err(e),
            }
        }
        let key = self.connection_key();
        let max_response_bytes = locator.max_response_bytes;
        let range_len = self.range_len;
        if let Some(mut conn) = locator.take_idle(&key) {
            match self.exchange(&mut conn, max_response_bytes, range_len) {
                Ok((response, reusable)) => {
                    if reusable {
                        locator.put_idle(conn);
                    }
                    return Ok(response);
                }
                // The server closed (or reset) the pooled connection:
                // drop it and retry once on a fresh connection.
                Err(_) => {}
            }
        }
        let mut conn = self.connect(locator)?;
        let (response, reusable) = self.exchange(&mut conn, max_response_bytes, range_len)?;
        if reusable {
            locator.put_idle(conn);
        }
        Ok(response)
    }

    /// Serialise + send the request on `conn` and read its response.
    /// The boolean is whether `conn` may be reused afterwards
    /// (persistent HTTP/1.1, not `Connection: close`, body length known).
    fn exchange(
        &self,
        conn: &mut PooledConnection,
        max_response_bytes: usize,
        range_len: Option<usize>,
    ) -> Result<(RawResponse, bool), LocatorError> {
        self.write_request(conn.reader.get_mut())?;
        read_response(&mut conn.reader, max_response_bytes, range_len)
    }

    /// Open the TCP connection (timeouts included) and wrap it in TLS
    /// for `https://`. The rustls handshake itself runs lazily inside
    /// the first write/read on the returned stream, under the same
    /// socket timeouts. The TLS client configuration is the locator's
    /// shared one, so its session store survives across connections.
    fn connect(&self, locator: &HttpLocator) -> Result<PooledConnection, LocatorError> {
        let target = format!("{}:{}", self.host, self.port);
        let stream = TcpStream::connect_timeout(
            &target
                .to_socket_addrs_first()
                .ok_or_else(|| LocatorError::InvalidUri {
                    reason: format!("cannot resolve host:port {target}"),
                })?,
            self.timeout,
        )?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let transport = match self.scheme {
            Scheme::Http => Transport::Plain(stream),
            Scheme::Https => {
                #[cfg(feature = "http-tls")]
                {
                    tls_connect(stream, &self.host, &locator.tls_config()?)?
                }
                #[cfg(not(feature = "http-tls"))]
                {
                    let _ = stream;
                    return Err(LocatorError::UnsupportedScheme {
                        scheme: "https".into(),
                    });
                }
            }
        };
        Ok(PooledConnection {
            key: self.connection_key(),
            reader: BufReader::new(transport),
        })
    }

    fn write_request(&self, transport: &mut impl Write) -> Result<(), LocatorError> {
        let range_header = self
            .range
            .as_ref()
            .map(|r| format!("Range: {r}\r\n"))
            .unwrap_or_default();
        let extra_headers: String = self
            .extra_headers
            .iter()
            .map(|(name, value)| format!("{name}: {value}\r\n"))
            .collect();
        // A raw space in the path (S3 keys may contain spaces) would
        // split the request line; percent-encode it. Signed requests
        // already carry the canonical percent-encoded path here.
        let path = self.path.replace(' ', "%20");
        let content_length = if self.method == "GET" {
            ""
        } else {
            "Content-Length: 0\r\n"
        };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n\
             Connection: keep-alive\r\nAccept: */*\r\n{content_length}{range_header}{extra_headers}\r\n",
            method = self.method,
            host = self.host_header(),
            agent = self.agent,
        );
        transport.write_all(request.as_bytes())?;
        transport.flush()?;
        Ok(())
    }
}

/// The HTTP `Host` header value for a request: `host` alone when the port
/// is the scheme default, `host:port` otherwise.
pub(crate) fn host_header_value(scheme: Scheme, host: &str, port: u16) -> String {
    let default_port = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    if port == default_port {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    }
}

/// URI scheme of a locator URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Scheme {
    Http,
    Https,
}

/// Parse an `http(s)://host[:port]/path` URI.
///
/// Returns `(scheme, host, port, path)`. Port defaults to 80 for http,
/// 443 for https. Path defaults to `/` when absent.
fn parse_http_url(uri: &str) -> Result<(Scheme, String, u16, String), LocatorError> {
    let (scheme, rest) = uri
        .strip_prefix("http://")
        .map(|rest| (Scheme::Http, rest))
        .or_else(|| {
            uri.strip_prefix("https://")
                .map(|rest| (Scheme::Https, rest))
        })
        .ok_or_else(|| LocatorError::UnsupportedScheme {
            scheme: scheme_of(uri).to_owned(),
        })?;
    let (authority, path) = match rest.find('/') {
        Some(pos) => (&rest[..pos], &rest[pos..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(LocatorError::InvalidUri {
            reason: "http URI has empty authority".into(),
        });
    }
    // The URI comes from an attacker-controlled manifest locator and
    // is written into the HTTP request line / Host header: reject
    // control characters (CR/LF header or request-line injection)
    // everywhere. A space in the authority (Host) is rejected too; a
    // space in the path is legal for locator keys (S3 keys may contain
    // spaces) and is percent-encoded to `%20` when the request target
    // is written.
    if authority.bytes().any(|b| b <= 0x20 || b == 0x7F)
        || path.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return Err(LocatorError::InvalidUri {
            reason: "http URI contains a control character or space".into(),
        });
    }
    let default_port = match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    };
    let (host, port) = match authority.find(':') {
        Some(pos) => {
            let h = &authority[..pos];
            let p = &authority[pos + 1..];
            let port = p.parse::<u16>().map_err(|_| LocatorError::InvalidUri {
                reason: format!("invalid port: {p}"),
            })?;
            (h.to_owned(), port)
        }
        None => (authority.to_owned(), default_port),
    };
    Ok((scheme, host, port, path.to_owned()))
}

/// The webpki root bundle as the default `https://` trust store.
#[cfg(feature = "http-tls")]
fn default_root_store() -> Arc<rustls::RootCertStore> {
    let mut store = rustls::RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    Arc::new(store)
}

/// Decode every `CERTIFICATE` block of a PEM bundle to DER bytes.
///
/// Other PEM block types (e.g. `PRIVATE KEY`) are skipped and
/// whitespace inside a base64 body is ignored.
///
/// # Errors
///
/// [`LocatorError::Io`] (`InvalidData`) when the bundle has no
/// `CERTIFICATE` block, a block is unterminated or its END label does
/// not match its BEGIN label, or a base64 body contains a non-base64
/// character.
#[cfg(feature = "http-tls")]
pub fn parse_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, LocatorError> {
    let err = |what: String| {
        LocatorError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("PEM: {what}"),
        ))
    };
    let mut out = Vec::new();
    let mut lines = pem.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        let Some(label) = trimmed
            .strip_prefix("-----BEGIN ")
            .and_then(|rest| rest.strip_suffix("-----"))
        else {
            continue;
        };
        let mut body = String::new();
        let mut closed = false;
        for inner in lines.by_ref() {
            let inner = inner.trim();
            if let Some(end) = inner
                .strip_prefix("-----END ")
                .and_then(|rest| rest.strip_suffix("-----"))
            {
                if end != label {
                    return Err(err(format!(
                        "END label {end:?} does not match BEGIN label {label:?}"
                    )));
                }
                closed = true;
                break;
            }
            body.push_str(inner);
        }
        if !closed {
            return Err(err(format!("unterminated {label} block")));
        }
        if label != "CERTIFICATE" {
            continue;
        }
        out.push(decode_base64(&body).map_err(|what| err(format!("{label} block: {what}")))?);
    }
    if out.is_empty() {
        return Err(err("no CERTIFICATE block found".to_owned()));
    }
    Ok(out)
}

/// Decode a standard base64 body (padding optional, whitespace already
/// stripped) to bytes.
#[cfg(feature = "http-tls")]
fn decode_base64(body: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in body.chars() {
        let v = match c {
            'A'..='Z' => u32::from(c) - 65,
            'a'..='z' => u32::from(c) - 71,
            '0'..='9' => u32::from(c) + 4,
            '+' => 62,
            '/' => 63,
            '=' => break,
            _ => return Err("invalid base64 character"),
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

/// Add DER-encoded certificates to a root store.
#[cfg(feature = "http-tls")]
fn add_trust_anchors(
    store: &mut rustls::RootCertStore,
    certs: &[Vec<u8>],
) -> Result<(), LocatorError> {
    for der in certs {
        store
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .map_err(tls_error)?;
    }
    Ok(())
}

/// The `aws-lc-rs`-backed [`rustls::crypto::CryptoProvider`] for `https://`.
///
/// #522 moved this from the `ring` provider, deprecated in rustls
/// 0.23.48 because it has no post-quantum key exchange. aws-lc-rs is
/// rustls' maintained default provider and offers X25519MLKEM768; the
/// cost is the AWS-LC C build (see `docs/rustls-provider-evaluation.md`).
#[cfg(feature = "http-tls")]
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Build the TLS client configuration for `roots`.
///
/// Built once per locator (lazily, cached on [`HttpLocator`]) and
/// shared by every connection, with an in-memory client session store
/// so reconnects resume the TLS session (#611). The fallible
/// provider/version negotiation surfaces as a request error instead of
/// a constructor panic.
#[cfg(feature = "http-tls")]
fn tls_client_config(
    roots: Arc<rustls::RootCertStore>,
) -> Result<Arc<rustls::ClientConfig>, LocatorError> {
    let mut config = rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::in_memory_sessions(TLS_SESSION_CACHE_SIZE);
    Ok(Arc::new(config))
}

/// Wrap a connected TCP stream in a TLS client session for `host`
/// (SNI + certificate name validation both use it), driven by the
/// locator's shared [`rustls::ClientConfig`].
#[cfg(feature = "http-tls")]
fn tls_connect(
    stream: TcpStream,
    host: &str,
    config: &Arc<rustls::ClientConfig>,
) -> Result<Transport, LocatorError> {
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| LocatorError::InvalidUri {
            reason: format!("https URI host {host:?} is not a valid TLS server name"),
        })?;
    let conn = rustls::ClientConnection::new(Arc::clone(config), server_name).map_err(tls_error)?;
    Ok(Transport::Tls(rustls::StreamOwned::new(conn, stream)))
}

/// Map a rustls error onto [`LocatorError::Io`], keeping the rustls
/// description (e.g. `invalid peer certificate: UnknownIssuer`) in the
/// message.
#[cfg(feature = "http-tls")]
fn tls_error(e: rustls::Error) -> LocatorError {
    LocatorError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("TLS: {e}"),
    ))
}

fn scheme_of(uri: &str) -> &str {
    match uri.find(':') {
        Some(pos) => &uri[..pos],
        None => "",
    }
}

/// Parsed HTTP/1.1 response with its captured header list.
struct CapturedResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    keep_alive: bool,
}

/// Read and parse one HTTP/1.1 response from a buffered connection.
/// Body is read until EOF unless `Content-Length` or chunked transfer
/// encoding says where it ends.
///
/// Every byte limit is enforced while reading: status/header lines are
/// capped per line and in total, and the body is capped at
/// `max_response_bytes` (a `206` body is further capped at the
/// requested `range_len`, and a non-200/206 error body at
/// [`MAX_ERROR_BODY_BYTES`]). A hostile server therefore cannot force
/// an unbounded allocation or an unbounded buffer.
///
/// `head` suppresses body reading for HEAD responses (the server may
/// announce a `Content-Length` without sending a body); `204`, `304`,
/// and `1xx` responses also carry no body.
///
/// Returns the response plus whether the connection is reusable for a
/// follow-up request: HTTP/1.1 (or HTTP/1.0 with `Connection:
/// keep-alive`), no `Connection: close` token, and a length-delimited
/// body (`Content-Length` or chunked — an EOF-terminated body has
/// already consumed the connection).
///
/// Over TLS a server that closes without a `close_notify` alert makes
/// the EOF-terminated case an `UnexpectedEof` error — servers that
/// answer with `Content-Length` (or chunked) are unaffected.
fn read_response_capturing(
    reader: &mut impl BufRead,
    max_response_bytes: usize,
    range_len: Option<usize>,
    head: bool,
) -> Result<CapturedResponse, LocatorError> {
    let mut header_bytes = 0usize;
    let status_line = read_header_line(reader, &mut header_bytes)?;
    if status_line.is_empty() {
        return Err(LocatorError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed before a response status line",
        )));
    }
    let status = parse_status_line(&status_line)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let header = read_header_line(reader, &mut header_bytes)?;
        if header.is_empty() {
            return Err(LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "response truncated mid-headers",
            )));
        }
        let trimmed = header.trim_end();
        if trimmed.is_empty() {
            break;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        headers.push((name.to_owned(), value.to_owned()));
        let name_lower = name.to_ascii_lowercase();
        if name_lower == "content-length" {
            let n = value.parse::<usize>().map_err(|_| {
                LocatorError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("invalid Content-Length {value:?}"),
                ))
            })?;
            content_length = Some(n);
        } else if name_lower == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
            chunked = true;
        } else if name_lower == "connection" {
            for token in value.split(',') {
                let token = token.trim();
                if token.eq_ignore_ascii_case("close") {
                    connection_close = true;
                } else if token.eq_ignore_ascii_case("keep-alive") {
                    connection_keep_alive = true;
                }
            }
        }
    }

    let body_limit = match status.code {
        // A range answer can never legitimately exceed what was asked
        // for, and never exceeds the locator's response cap.
        206 => range_len.map_or(max_response_bytes, |l| l.min(max_response_bytes)),
        200 => max_response_bytes,
        // Error bodies are only shown in error messages.
        _ => max_response_bytes.min(MAX_ERROR_BODY_BYTES),
    };
    let no_body =
        head || status.code == 204 || status.code == 304 || (100..200).contains(&status.code);
    let body = if no_body {
        Vec::new()
    } else if chunked {
        read_chunked(reader, body_limit)?
    } else if let Some(n) = content_length {
        if n > body_limit {
            return Err(LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("response Content-Length {n} exceeds limit {body_limit} bytes"),
            )));
        }
        let mut buf = vec![0u8; n];
        reader.read_exact(&mut buf)?;
        buf
    } else {
        let mut buf = Vec::new();
        Read::take(&mut *reader, body_limit as u64 + 1).read_to_end(&mut buf)?;
        if buf.len() > body_limit {
            return Err(LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("response body exceeds limit {body_limit} bytes"),
            )));
        }
        buf
    };

    let length_delimited = chunked || content_length.is_some();
    let keep_alive =
        length_delimited && !connection_close && (status.http11 || connection_keep_alive);
    Ok(CapturedResponse {
        status: status.code,
        headers,
        body,
        keep_alive,
    })
}

/// [`read_response_capturing`] for the body-only `Locator` paths.
fn read_response(
    reader: &mut impl BufRead,
    max_response_bytes: usize,
    range_len: Option<usize>,
) -> Result<(RawResponse, bool), LocatorError> {
    let captured = read_response_capturing(reader, max_response_bytes, range_len, false)?;
    let location = captured
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.clone());
    Ok((
        RawResponse {
            status: captured.status,
            body: captured.body,
            location,
        },
        captured.keep_alive,
    ))
}

/// Read one header line (up to and including `\n`), refusing a line
/// longer than [`MAX_HEADER_LINE_BYTES`], and charge it against the
/// caller's total [`MAX_HEADER_BYTES`] budget. Returns the empty
/// string at EOF before any byte of a line.
fn read_header_line(reader: &mut impl BufRead, total: &mut usize) -> Result<String, LocatorError> {
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            break;
        }
        let take = available
            .iter()
            .position(|&b| b == b'\n')
            .map_or(available.len(), |i| i + 1);
        if buf.len() + take > MAX_HEADER_LINE_BYTES {
            return Err(LocatorError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP header line exceeds {MAX_HEADER_LINE_BYTES} bytes"),
            )));
        }
        buf.extend_from_slice(&available[..take]);
        reader.consume(take);
        if buf.last() == Some(&b'\n') {
            break;
        }
    }
    *total = total.saturating_add(buf.len());
    if *total > MAX_HEADER_BYTES {
        return Err(LocatorError::Io(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTP headers exceed {MAX_HEADER_BYTES} bytes"),
        )));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn read_chunked(reader: &mut impl BufRead, body_limit: usize) -> Result<Vec<u8>, LocatorError> {
    let mut buf = Vec::new();
    let mut header_bytes = 0usize;
    loop {
        let size_line = read_header_line(reader, &mut header_bytes)?;
        if size_line.is_empty() {
            return Err(LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "chunked response truncated mid-size",
            )));
        }
        let size_str = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_str, 16).map_err(|_| {
            LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid chunk size: {size_str:?}"),
            ))
        })?;
        if chunk_size == 0 {
            // Trailing headers (we read until empty line) then done.
            let mut tail_bytes = 0usize;
            loop {
                let tail = read_header_line(reader, &mut tail_bytes)?;
                if tail.is_empty() || tail.trim().is_empty() {
                    break;
                }
            }
            return Ok(buf);
        }
        if chunk_size > body_limit.saturating_sub(buf.len()) {
            return Err(LocatorError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("chunked response body exceeds limit {body_limit} bytes"),
            )));
        }
        let mut chunk = vec![0u8; chunk_size];
        reader.read_exact(&mut chunk)?;
        buf.extend_from_slice(&chunk);
        // Consume CRLF after chunk data.
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
}

/// Parsed status line: the numeric status code and whether the
/// response announced HTTP/1.1 (where persistent connections are the
/// default).
struct StatusLine {
    code: u16,
    http11: bool,
}

fn parse_status_line(line: &str) -> Result<StatusLine, LocatorError> {
    let trimmed = line.trim();
    let mut parts = trimmed.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let Some(code_str) = parts.next() else {
        return Err(LocatorError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("malformed status line: {trimmed:?}"),
        )));
    };
    if version.is_empty() || code_str.is_empty() {
        return Err(LocatorError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("malformed status line: {trimmed:?}"),
        )));
    }
    let code = code_str.parse::<u16>().map_err(|_| {
        LocatorError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("non-numeric status: {code_str:?}"),
        ))
    })?;
    Ok(StatusLine {
        code,
        http11: version.eq_ignore_ascii_case("HTTP/1.1"),
    })
}

/// Raw HTTP response: status code + body bytes (+ redirect `Location`).
pub(crate) struct RawResponse {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
    /// The `Location` response header, when present (redirects).
    pub(crate) location: Option<String>,
}

impl RawResponse {
    /// Map status code to a [`LocatorError`] or return the body.
    fn into_body(self, _uri: &str) -> Result<Vec<u8>, LocatorError> {
        if self.status == 200 || self.status == 206 {
            Ok(self.body)
        } else if self.status == 404 {
            Err(LocatorError::NotFound)
        } else {
            Err(LocatorError::Status {
                code: self.status,
                body: String::from_utf8_lossy(&self.body).into_owned(),
            })
        }
    }

    fn body_string(self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Helper trait: `to_socket_addrs` returning the first match.
trait ToSocketAddrsFirst {
    fn to_socket_addrs_first(&self) -> Option<std::net::SocketAddr>;
}

impl ToSocketAddrsFirst for str {
    fn to_socket_addrs_first(&self) -> Option<std::net::SocketAddr> {
        use std::net::ToSocketAddrs;
        self.to_socket_addrs().ok()?.next()
    }
}

impl ToSocketAddrsFirst for String {
    fn to_socket_addrs_first(&self) -> Option<std::net::SocketAddr> {
        self.as_str().to_socket_addrs_first()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    /// Serve exactly one HTTP/1.1 request on `stream`. Honours `Range`
    /// requests; supports Content-Length and chunked encoding (to
    /// exercise both). `close` adds a `Connection: close` response
    /// header (the caller closes the socket after serving).
    /// Transport-agnostic — the plain and the TLS test servers both
    /// call it. A read/write error (e.g. a client that aborted the TLS
    /// handshake) ends the exchange quietly instead of panicking the
    /// server thread.
    fn serve_one(stream: &mut (impl Read + Write), body: &[u8], chunked: bool, close: bool) {
        let mut reader = BufReader::new(stream);
        let mut range: Option<(u64, u64)> = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                break;
            }
            if let Some(value) = trimmed.strip_prefix("Range:") {
                let value = value.trim();
                if let Some(rest) = value.strip_prefix("bytes=") {
                    if let Some((s, e)) = rest.split_once('-') {
                        let start = s.parse::<u64>().unwrap_or(0);
                        let end = e.parse::<u64>().unwrap_or(body.len() as u64);
                        range = Some((start, end));
                    }
                }
            }
        }
        let connection = if close { "Connection: close\r\n" } else { "" };
        let stream = reader.get_mut();
        if let Some((start, end)) = range {
            let start_us = usize::try_from(start).unwrap_or(usize::MAX);
            if start_us > body.len() {
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n{connection}\r\n"
                    )
                    .as_bytes(),
                );
                return;
            }
            let end_plus_one = end
                .checked_add(1)
                .map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX));
            let e = end_plus_one.min(body.len());
            let chunk = &body[start_us..e];
            let header = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
                 Content-Range: bytes {start}-{end}/{total}\r\nContent-Length: {len}\r\n{connection}\r\n",
                total = body.len(),
                len = chunk.len(),
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(chunk);
        } else if chunked {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                 Transfer-Encoding: chunked\r\n{connection}\r\n"
            );
            let _ = stream.write_all(header.as_bytes());
            let line = format!("{:x}\r\n", body.len());
            let _ = stream.write_all(line.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.write_all(b"\r\n0\r\n\r\n");
        } else {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                 Content-Length: {}\r\n{connection}\r\n",
                body.len(),
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(body);
        }
        let _ = stream.flush();
    }

    /// A minimal plain HTTP/1.1 server for tests.
    struct MiniHttp {
        listener: TcpListener,
        body: Vec<u8>,
        chunked: bool,
    }

    impl MiniHttp {
        fn bind(body: Vec<u8>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            Self {
                listener,
                body,
                chunked: false,
            }
        }

        fn chunked(mut self) -> Self {
            self.chunked = true;
            self
        }

        fn local_addr(&self) -> SocketAddr {
            self.listener.local_addr().expect("addr")
        }

        fn serve_fully(&self) {
            let Ok((mut sock, _)) = self.listener.accept() else {
                return;
            };
            serve_one(&mut sock, &self.body, self.chunked, true);
        }
    }

    /// A minimal TLS HTTP/1.1 server for tests: a self-signed
    /// certificate (SAN `localhost` + `127.0.0.1`) presented through a
    /// rustls `ServerConnection`. The certificate's DER bytes are the
    /// trust anchor the client side is handed.
    #[cfg(feature = "http-tls")]
    struct MiniTls {
        listener: TcpListener,
        body: Vec<u8>,
        config: Arc<rustls::ServerConfig>,
    }

    /// PEM-encode DER bytes as one `CERTIFICATE` block (rcgen's `pem`
    /// feature is off, so tests encode the base64 themselves).
    #[cfg(feature = "http-tls")]
    fn pem_of_der(der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            b64.push(TABLE[(n >> 18) as usize & 63] as char);
            b64.push(TABLE[(n >> 12) as usize & 63] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[n as usize & 63] as char
            } else {
                '='
            });
        }
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or(""));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    #[cfg(feature = "http-tls")]
    fn self_signed_server_bundle() -> (Vec<u8>, String, Arc<rustls::ServerConfig>) {
        let mut params =
            rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("cert params");
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        let key_pair = rcgen::KeyPair::generate().expect("key pair");
        let cert = params.self_signed(&key_pair).expect("self-signed cert");
        let key = rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der())
            .expect("PKCS#8 key");
        let der = cert.der().to_vec();
        let pem = pem_of_der(&der);
        let config = rustls::ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .expect("server config");
        (der, pem, Arc::new(config))
    }

    #[cfg(feature = "http-tls")]
    fn self_signed_server() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
        let (der, _pem, config) = self_signed_server_bundle();
        (der, config)
    }

    #[cfg(feature = "http-tls")]
    impl MiniTls {
        fn bind(body: Vec<u8>, config: Arc<rustls::ServerConfig>) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            Self {
                listener,
                body,
                config,
            }
        }

        fn local_addr(&self) -> SocketAddr {
            self.listener.local_addr().expect("addr")
        }

        /// Accept one connection, run the handshake while reading the
        /// request, serve it, and close politely (`close_notify`).
        fn serve_fully(&self) {
            let Ok((sock, _)) = self.listener.accept() else {
                return;
            };
            let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&self.config)) else {
                return;
            };
            let mut stream = rustls::StreamOwned::new(conn, sock);
            serve_one(&mut stream, &self.body, false, true);
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }

        /// Accept `count` sequential TLS connections, serve one
        /// request on each (`Connection: close` so the client opens a
        /// fresh connection per request), and record the server-side
        /// handshake kind (`Full` vs `Resumed`) of each connection.
        fn serve_connections(
            &self,
            count: usize,
            kinds: &std::sync::Mutex<Vec<Option<rustls::HandshakeKind>>>,
        ) {
            for _ in 0..count {
                let Ok((sock, _)) = self.listener.accept() else {
                    return;
                };
                let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&self.config)) else {
                    return;
                };
                let mut stream = rustls::StreamOwned::new(conn, sock);
                serve_one(&mut stream, &self.body, false, true);
                let kind = stream.conn.handshake_kind();
                kinds.lock().expect("handshake kinds").push(kind);
                stream.conn.send_close_notify();
                let _ = stream.flush();
            }
        }
    }

    /// How the keep-alive test server treats each connection.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ConnBehavior {
        /// HTTP/1.1 with Content-Length, no `Connection` header, and
        /// the socket stays open for the next request.
        KeepAlive,
        /// Answer with `Connection: close` and close the socket.
        CloseWithHeader,
        /// HTTP/1.1 + Content-Length, no `Connection` header (so the
        /// client pools the connection) but close the socket anyway.
        CloseSilently,
        /// Ignore `Range` and answer 200 with the full body, keep-alive.
        FullBodyKeepAlive,
    }

    /// A multi-request plain HTTP/1.1 test server that counts accepted
    /// TCP connections and served requests. Connections are handled
    /// one at a time on the accept thread (tests are sequential on
    /// one connection at a time).
    struct TestHttpServer {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        accepts: Arc<AtomicUsize>,
        requests: Arc<AtomicUsize>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl TestHttpServer {
        fn start(body: Vec<u8>, behavior: ConnBehavior) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let stop = Arc::new(AtomicBool::new(false));
            let accepts = Arc::new(AtomicUsize::new(0));
            let requests = Arc::new(AtomicUsize::new(0));
            let thread_stop = Arc::clone(&stop);
            let thread_accepts = Arc::clone(&accepts);
            let thread_requests = Arc::clone(&requests);
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            thread_accepts.fetch_add(1, Ordering::AcqRel);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                            let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                            serve_keep_alive_client(stream, &body, behavior, &thread_requests);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                stop,
                accepts,
                requests,
                handle: Some(handle),
            }
        }

        fn addr(&self) -> SocketAddr {
            self.addr
        }

        fn accepts(&self) -> usize {
            self.accepts.load(Ordering::Acquire)
        }

        fn requests(&self) -> usize {
            self.requests.load(Ordering::Acquire)
        }
    }

    impl Drop for TestHttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// Serve requests on one accepted plain-TCP socket until the
    /// behavior or the client closes it.
    fn serve_keep_alive_client(
        mut stream: TcpStream,
        body: &[u8],
        behavior: ConnBehavior,
        requests: &AtomicUsize,
    ) {
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        loop {
            let mut request_line = String::new();
            match reader.read_line(&mut request_line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let mut range: Option<(u64, u64)> = None;
            let mut client_close = false;
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    break;
                }
                if let Some(value) = trimmed.strip_prefix("Range:") {
                    if let Some(rest) = value.trim().strip_prefix("bytes=") {
                        if let Some((s, e)) = rest.split_once('-') {
                            let start = s.parse::<u64>().unwrap_or(0);
                            let end = e.parse::<u64>().unwrap_or(u64::MAX);
                            range = Some((start, end));
                        }
                    }
                } else if let Some(value) = trimmed.strip_prefix("Connection:") {
                    if value.trim().eq_ignore_ascii_case("close") {
                        client_close = true;
                    }
                }
            }
            requests.fetch_add(1, Ordering::AcqRel);
            let close_header = behavior == ConnBehavior::CloseWithHeader;
            let connection = if close_header {
                "Connection: close\r\n"
            } else {
                ""
            };
            let effective_range = if behavior == ConnBehavior::FullBodyKeepAlive {
                None
            } else {
                range
            };
            if let Some((start, end)) = effective_range {
                if start >= body.len() as u64 {
                    let head = format!(
                        "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n{connection}\r\n"
                    );
                    let _ = stream.write_all(head.as_bytes());
                } else {
                    let s = usize::try_from(start).unwrap_or(body.len()).min(body.len());
                    let e_excl = end
                        .saturating_add(1)
                        .min(body.len() as u64)
                        .max(start)
                        .min(body.len() as u64);
                    let e = usize::try_from(e_excl).unwrap_or(body.len()).max(s);
                    let chunk = &body[s..e];
                    let head = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
                         Content-Range: bytes {s}-{}/{total}\r\nContent-Length: {len}\r\n{connection}\r\n",
                        e.saturating_sub(1),
                        total = body.len(),
                        len = chunk.len(),
                    );
                    let _ = stream.write_all(head.as_bytes());
                    let _ = stream.write_all(chunk);
                }
            } else {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                     Content-Length: {}\r\n{connection}\r\n",
                    body.len(),
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
            }
            let _ = stream.flush();
            if close_header || client_close {
                return;
            }
            if matches!(behavior, ConnBehavior::CloseSilently) {
                return;
            }
        }
    }

    fn keep_alive_payload() -> Vec<u8> {
        (0..=255u8).cycle().take(64 * 1024).collect()
    }

    #[test]
    fn range_fetches_reuse_one_keep_alive_connection() {
        let payload = keep_alive_payload();
        let server = TestHttpServer::start(payload.clone(), ConnBehavior::KeepAlive);
        let uri = format!("http://{}/slab.bin", server.addr());
        let locator = HttpLocator::new();
        let probes: [(u64, u64); 4] = [(0, 16), (100, 32), (1000, 4096), (65_528, 8)];
        for (offset, length) in probes {
            let data = locator
                .fetch_range(&uri, offset, length)
                .expect("fetch_range over keep-alive");
            let start = usize::try_from(offset).expect("offset fits usize");
            let end =
                (start + usize::try_from(length).expect("length fits usize")).min(payload.len());
            assert_eq!(data, &payload[start..end], "offset={offset} len={length}");
        }
        assert_eq!(
            server.accepts(),
            1,
            "all range fetches must share one TCP connection"
        );
        assert_eq!(server.requests(), probes.len());
        drop(locator);
    }

    #[test]
    fn full_fetches_reuse_one_keep_alive_connection() {
        let payload = keep_alive_payload();
        let server = TestHttpServer::start(payload.clone(), ConnBehavior::KeepAlive);
        let uri = format!("http://{}/slab.bin", server.addr());
        let locator = HttpLocator::new();
        for _ in 0..3 {
            let data = locator.fetch(&uri).expect("fetch over keep-alive");
            assert_eq!(data, payload);
        }
        assert_eq!(
            server.accepts(),
            1,
            "full fetches must share one connection"
        );
        assert_eq!(server.requests(), 3);
        drop(locator);
    }

    /// Two sequential fetches against a server that closes the
    /// connection after every response (either politely with
    /// `Connection: close` or silently) still return the right bytes,
    /// and each opens a fresh connection.
    #[test]
    fn server_closing_after_each_response_reconnects_transparently() {
        let payload = keep_alive_payload();
        for behavior in [ConnBehavior::CloseWithHeader, ConnBehavior::CloseSilently] {
            let server = TestHttpServer::start(payload.clone(), behavior);
            let uri = format!("http://{}/slab.bin", server.addr());
            let locator = HttpLocator::new();
            for (offset, length) in [(0u64, 16u64), (4096, 64), (60_000, 32)] {
                let data = locator
                    .fetch_range(&uri, offset, length)
                    .expect("fetch_range across reconnects");
                let start = usize::try_from(offset).expect("offset fits usize");
                let end = (start + usize::try_from(length).expect("length fits usize"))
                    .min(payload.len());
                assert_eq!(data, &payload[start..end]);
            }
            assert_eq!(server.requests(), 3);
            assert_eq!(
                server.accepts(),
                3,
                "every response closed the connection → one fresh connection per request"
            );
            drop(locator);
        }
    }

    #[test]
    fn keep_alive_200_fallback_serves_ranges_from_full_body() {
        let payload = keep_alive_payload();
        let server = TestHttpServer::start(payload.clone(), ConnBehavior::FullBodyKeepAlive);
        let uri = format!("http://{}/slab.bin", server.addr());
        let locator = HttpLocator::new();
        let first = locator.fetch_range(&uri, 10, 20).expect("200 fallback");
        assert_eq!(first, &payload[10..30]);
        let second = locator.fetch_range(&uri, 500, 100).expect("200 fallback");
        assert_eq!(second, &payload[500..600]);
        assert_eq!(
            server.accepts(),
            1,
            "200 fallback must reuse the connection"
        );
        assert_eq!(server.requests(), 2);
        drop(locator);
    }

    /// A response whose `Content-Length` promises more bytes than the
    /// server delivers is rejected (short-read rejection preserved).
    #[test]
    fn truncated_content_length_body_is_rejected() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
            }
            let _ =
                sock.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 100\r\n\r\n01234");
        });
        let locator = HttpLocator::new();
        let uri = format!("http://{addr}/slab.bin");
        let err = locator
            .fetch_range(&uri, 0, 100)
            .expect_err("truncated body must be rejected");
        handle.join().unwrap();
        match err {
            LocatorError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::UnexpectedEof),
            other => panic!("expected Io UnexpectedEof, got {other:?}"),
        }
    }

    /// Serve one canned raw HTTP response on an ephemeral listener:
    /// reads the request headers, writes `response`, then closes.
    fn serve_raw(response: Vec<u8>) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
            }
            let _ = sock.write_all(&response);
            let _ = sock.flush();
        });
        addr
    }

    fn assert_invalid_data(err: LocatorError) {
        match err {
            LocatorError::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::InvalidData),
            other => panic!("expected Io InvalidData, got {other:?}"),
        }
    }

    #[test]
    fn content_length_above_response_cap_is_rejected_without_allocating() {
        let addr =
            serve_raw(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n".to_vec());
        let locator = HttpLocator::new();
        let err = locator
            .fetch(&format!("http://{addr}/slab.bin"))
            .expect_err("huge Content-Length must be rejected");
        assert_invalid_data(err);
    }

    #[test]
    fn range_response_larger_than_requested_range_is_rejected() {
        let addr =
            serve_raw(b"HTTP/1.1 206 Partial Content\r\nContent-Length: 32\r\n\r\n".to_vec());
        let locator = HttpLocator::new();
        let err = locator
            .fetch_range(&format!("http://{addr}/slab.bin"), 0, 8)
            .expect_err("206 body over the requested range must be rejected");
        assert_invalid_data(err);
    }

    #[test]
    fn chunked_response_above_cap_is_rejected_before_allocating() {
        let addr =
            serve_raw(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n".to_vec());
        let locator = HttpLocator::new().with_max_response_bytes(64);
        let err = locator
            .fetch(&format!("http://{addr}/slab.bin"))
            .expect_err("oversized chunk must be rejected");
        assert_invalid_data(err);
    }

    #[test]
    fn eof_terminated_response_above_cap_is_rejected() {
        let mut response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        response.extend(std::iter::repeat_n(b'x', 4096));
        let addr = serve_raw(response);
        let locator = HttpLocator::new().with_max_response_bytes(1024);
        let err = locator
            .fetch(&format!("http://{addr}/slab.bin"))
            .expect_err("EOF-terminated body over the cap must be rejected");
        assert_invalid_data(err);
    }

    #[test]
    fn oversized_header_line_is_rejected() {
        let mut response = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        response.extend(std::iter::repeat_n(b'a', 20 * 1024));
        response.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let addr = serve_raw(response);
        let err = HttpLocator::new()
            .fetch(&format!("http://{addr}/slab.bin"))
            .expect_err("oversized header line must be rejected");
        assert_invalid_data(err);
    }

    #[test]
    fn parse_http_url_default_port() {
        let (scheme, h, p, path) = parse_http_url("http://example.com/foo").unwrap();
        assert_eq!(scheme, Scheme::Http);
        assert_eq!(h, "example.com");
        assert_eq!(p, 80);
        assert_eq!(path, "/foo");
    }

    #[test]
    fn parse_http_url_explicit_port() {
        let (_scheme, h, p, path) = parse_http_url("http://localhost:8080/bar").unwrap();
        assert_eq!(h, "localhost");
        assert_eq!(p, 8080);
        assert_eq!(path, "/bar");
    }

    #[test]
    fn parse_http_url_no_path() {
        let (_scheme, _h, _p, path) = parse_http_url("http://example.com").unwrap();
        assert_eq!(path, "/");
    }

    #[test]
    fn parse_https_url_defaults_to_port_443() {
        let (scheme, h, p, path) = parse_http_url("https://example.com/slab.bin").unwrap();
        assert_eq!(scheme, Scheme::Https);
        assert_eq!(h, "example.com");
        assert_eq!(p, 443);
        assert_eq!(path, "/slab.bin");
    }

    #[test]
    fn parse_https_url_explicit_port() {
        let (scheme, _h, p, _path) = parse_http_url("https://127.0.0.1:8443/x").unwrap();
        assert_eq!(scheme, Scheme::Https);
        assert_eq!(p, 8443);
    }

    #[test]
    fn parse_http_url_rejects_control_characters() {
        for uri in [
            "http://example.com/a\r\nX-Injected: 1",
            "http://example.com/a\nb",
            "http://exa\r\nmple.com/a",
            "http://exa mple.com/a",
            "http://example.com/a\tb",
        ] {
            match parse_http_url(uri) {
                Err(LocatorError::InvalidUri { .. }) => {}
                other => panic!("expected InvalidUri for {uri:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn parse_http_url_allows_space_in_path_and_request_line_encodes_it() {
        let (_scheme, _host, _port, path) = parse_http_url("http://example.com/a b").unwrap();
        assert_eq!(path, "/a b");
        let req = HttpRequest::new(
            "http://example.com/dir/a b.bin",
            "limnifs-test".to_owned(),
            Duration::from_secs(1),
        )
        .unwrap();
        let mut buf = Vec::new();
        req.write_request(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(
            text.starts_with("GET /dir/a%20b.bin HTTP/1.1\r\n"),
            "{text}"
        );
    }

    #[test]
    fn parse_http_url_rejects_other_schemes() {
        match parse_http_url("file:///tmp/x") {
            Err(LocatorError::UnsupportedScheme { scheme }) => assert_eq!(scheme, "file"),
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[test]
    fn http_locator_full_fetch() {
        let payload = b"the quick brown fox".to_vec();
        let server = MiniHttp::bind(payload);
        let addr = server.local_addr();
        let uri = format!("http://{addr}/slab.bin");

        let handle = std::thread::spawn(move || server.serve_fully());
        let locator = HttpLocator::new();
        let data = locator.fetch(&uri).expect("fetch");
        handle.join().unwrap();
        assert_eq!(data, b"the quick brown fox");
    }

    #[test]
    fn http_locator_range_fetch() {
        let payload = b"0123456789ABCDEFGHIJ".to_vec(); // 20 bytes
        let server = MiniHttp::bind(payload);
        let addr = server.local_addr();
        let uri = format!("http://{addr}/slab.bin");

        let handle = std::thread::spawn(move || server.serve_fully());
        let locator = HttpLocator::new();
        let data = locator.fetch_range(&uri, 5, 10).expect("fetch_range");
        handle.join().unwrap();
        assert_eq!(data, b"56789ABCDE");
    }

    #[test]
    fn http_locator_range_past_eof_clamps() {
        let payload = b"0123456789".to_vec();
        let server = MiniHttp::bind(payload);
        let addr = server.local_addr();
        let uri = format!("http://{addr}/slab.bin");

        let handle = std::thread::spawn(move || server.serve_fully());
        let locator = HttpLocator::new();
        let data = locator.fetch_range(&uri, 5, 100).expect("fetch_range");
        handle.join().unwrap();
        assert_eq!(data, b"56789");
    }

    #[test]
    fn http_locator_offset_past_eof_empty() {
        let payload = b"0123456789".to_vec();
        let server = MiniHttp::bind(payload);
        let addr = server.local_addr();
        let uri = format!("http://{addr}/slab.bin");

        let handle = std::thread::spawn(move || server.serve_fully());
        let locator = HttpLocator::new();
        let data = locator.fetch_range(&uri, 100, 10).expect("fetch_range");
        handle.join().unwrap();
        assert_eq!(data, b"");
    }

    #[test]
    fn http_locator_chunked_encoding() {
        let payload = b"chunked body data".to_vec();
        let server = MiniHttp::bind(payload).chunked();
        let addr = server.local_addr();
        let uri = format!("http://{addr}/slab.bin");

        let handle = std::thread::spawn(move || server.serve_fully());
        let locator = HttpLocator::new();
        let data = locator.fetch(&uri).expect("fetch");
        handle.join().unwrap();
        assert_eq!(data, b"chunked body data");
    }

    #[test]
    fn http_locator_404_returns_not_found() {
        let server = MiniHttp::bind(b"not found body".to_vec());
        let addr = server.local_addr();
        let uri = format!("http://{addr}/missing.bin");

        // Custom server that returns 404.
        let handle = std::thread::spawn(move || {
            let (mut sock, _) = server.listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let body = b"not found";
            let header = format!(
                "HTTP/1.1 404 Not Found\r\nContent-Length: {}\r\n\r\n",
                body.len(),
            );
            sock.write_all(header.as_bytes()).unwrap();
            sock.write_all(body).unwrap();
        });
        let locator = HttpLocator::new();
        match locator.fetch(&uri) {
            Err(LocatorError::NotFound) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
        handle.join().unwrap();
    }

    #[test]
    fn http_locator_500_returns_status_error() {
        let server = MiniHttp::bind(Vec::new());
        let addr = server.local_addr();
        let uri = format!("http://{addr}/fail.bin");

        let handle = std::thread::spawn(move || {
            let (mut sock, _) = server.listener.accept().unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    break;
                }
                if line.trim().is_empty() {
                    break;
                }
            }
            let body = b"internal error";
            let header = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n",
                body.len(),
            );
            sock.write_all(header.as_bytes()).unwrap();
            sock.write_all(body).unwrap();
        });
        let locator = HttpLocator::new();
        match locator.fetch(&uri) {
            Err(LocatorError::Status { code, .. }) => assert_eq!(code, 500),
            other => panic!("expected Status, got {other:?}"),
        }
        handle.join().unwrap();
    }

    #[test]
    fn http_locator_reports_http_scheme() {
        let locator = HttpLocator::new();
        assert_eq!(locator.scheme(), "http");
        assert!(locator.supports_scheme("http"));
    }

    #[test]
    fn http_locator_rejects_non_http_uri() {
        let locator = HttpLocator::new();
        match locator.fetch("file:///tmp/x") {
            Err(LocatorError::UnsupportedScheme { scheme }) => assert_eq!(scheme, "file"),
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[test]
    fn http_locator_rejects_empty_authority() {
        let locator = HttpLocator::new();
        match locator.fetch("http:///path-only") {
            Err(LocatorError::InvalidUri { .. }) => {}
            other => panic!("expected InvalidUri, got {other:?}"),
        }
    }

    /// Without the `http-tls` feature an `https://` URI fails closed
    /// before any socket is opened (the port below is never dialled).
    #[cfg(not(feature = "http-tls"))]
    #[test]
    fn https_fails_closed_without_the_tls_feature() {
        let locator = HttpLocator::new();
        assert!(!locator.supports_scheme("https"));
        match locator.fetch("https://127.0.0.1:9/slab.bin") {
            Err(LocatorError::UnsupportedScheme { scheme }) => assert_eq!(scheme, "https"),
            other => panic!("expected UnsupportedScheme, got {other:?}"),
        }
    }

    #[cfg(feature = "http-tls")]
    mod tls {
        use super::*;

        #[test]
        fn https_full_fetch_through_a_private_root() {
            let payload = b"tls: the quick brown fox".to_vec();
            let (root, config) = self_signed_server();
            let server = MiniTls::bind(payload, config);
            let addr = server.local_addr();
            let uri = format!("https://{addr}/slab.bin");

            let handle = std::thread::spawn(move || server.serve_fully());
            let locator = HttpLocator::with_root_store(vec![root]).expect("root store");
            let data = locator.fetch(&uri).expect("https fetch");
            handle.join().unwrap();
            assert_eq!(data, b"tls: the quick brown fox");
        }

        #[test]
        fn https_range_fetch_through_a_private_root() {
            let payload = b"0123456789ABCDEFGHIJ".to_vec(); // 20 bytes
            let (root, config) = self_signed_server();
            let server = MiniTls::bind(payload, config);
            let addr = server.local_addr();
            let uri = format!("https://{addr}/slab.bin");

            let handle = std::thread::spawn(move || server.serve_fully());
            let locator = HttpLocator::with_root_store(vec![root]).expect("root store");
            let data = locator.fetch_range(&uri, 5, 10).expect("https fetch_range");
            handle.join().unwrap();
            assert_eq!(data, b"56789ABCDE");
        }

        /// `with_extra_trust_anchors` keeps the webpki roots and adds
        /// the private CA — the deployment shape for images split
        /// between a public CDN and an internal server.
        #[test]
        fn https_range_fetch_with_extra_trust_anchor_beside_webpki() {
            let payload = b"0123456789ABCDEFGHIJ".to_vec();
            let (root, config) = self_signed_server();
            let server = MiniTls::bind(payload, config);
            let addr = server.local_addr();
            let uri = format!("https://{addr}/slab.bin");

            let handle = std::thread::spawn(move || server.serve_fully());
            let locator = HttpLocator::with_agent("limnifs-test")
                .with_extra_trust_anchors(vec![root])
                .expect("trust anchor");
            let data = locator.fetch_range(&uri, 3, 6).expect("https fetch_range");
            handle.join().unwrap();
            assert_eq!(data, b"345678");
        }

        /// Fail closed: with only the public webpki roots, a self-signed
        /// server is rejected as `UnknownIssuer` and no bytes are
        /// returned.
        #[test]
        fn https_self_signed_fails_closed_with_public_roots_only() {
            let (_root, config) = self_signed_server();
            let server = MiniTls::bind(b"must never be returned".to_vec(), config);
            let addr = server.local_addr();
            let uri = format!("https://{addr}/slab.bin");

            let handle = std::thread::spawn(move || server.serve_fully());
            let locator = HttpLocator::new();
            let err = locator
                .fetch(&uri)
                .expect_err("self-signed must fail closed");
            handle.join().unwrap();
            let msg = err.to_string();
            assert!(
                msg.contains("UnknownIssuer"),
                "expected an UnknownIssuer rejection, got: {msg}"
            );
        }

        /// The right root with the wrong DER bytes is refused up front.
        #[test]
        fn https_root_store_rejects_malformed_der() {
            match HttpLocator::with_root_store(vec![b"not a certificate".to_vec()]) {
                Err(LocatorError::Io(e)) => assert!(e.to_string().contains("TLS"), "{e}"),
                other => panic!("expected Io error, got {other:?}"),
            }
        }

        #[test]
        fn https_locator_supports_both_schemes() {
            let locator = HttpLocator::new();
            assert_eq!(locator.scheme(), "http");
            assert!(locator.supports_scheme("http"));
            assert!(locator.supports_scheme("https"));
            assert!(!locator.supports_scheme("s3"));
        }

        #[test]
        fn parse_pem_certificates_decodes_certificate_blocks() {
            let (der, pem, _config) = self_signed_server_bundle();
            assert_eq!(
                parse_pem_certificates(&pem).expect("single"),
                vec![der.clone()]
            );

            // A bundle with comments, multiple certs, and a non-cert
            // block: certificates are decoded, other blocks skipped.
            let bundle = format!(
                "# private CA\n{pem}\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n{pem}"
            );
            assert_eq!(
                parse_pem_certificates(&bundle).expect("bundle"),
                vec![der.clone(), der]
            );
        }

        #[test]
        fn parse_pem_certificates_rejects_malformed_bundles() {
            for (pem, needle) in [
                ("not a pem bundle", "no CERTIFICATE block"),
                (
                    "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                    "no CERTIFICATE block",
                ),
                (
                    "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
                    "invalid base64",
                ),
                (
                    "-----BEGIN CERTIFICATE-----\nAAAA\n",
                    "unterminated CERTIFICATE block",
                ),
                (
                    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END PRIVATE KEY-----\n",
                    "does not match BEGIN label",
                ),
            ] {
                let err = parse_pem_certificates(pem).expect_err(&format!("must reject {pem:?}"));
                let msg = err.to_string();
                assert!(msg.contains(needle), "expected {needle:?} in {msg:?}");
            }
        }

        #[test]
        fn https_fetch_with_pem_trust_anchors() {
            let payload = b"tls from pem".to_vec();
            let (_der, pem, config) = self_signed_server_bundle();
            let server = MiniTls::bind(payload, config);
            let addr = server.local_addr();
            let uri = format!("https://{addr}/slab.bin");

            // Extra anchors on top of webpki: a private CA validates.
            let handle = std::thread::spawn(move || server.serve_fully());
            let locator = HttpLocator::new()
                .with_extra_trust_anchors_pem(&pem)
                .expect("pem anchors");
            let data = locator.fetch(&uri).expect("https fetch");
            handle.join().unwrap();
            assert_eq!(data, b"tls from pem");

            // Replacing the whole store also works with the same PEM.
            let (_der, pem, config) = self_signed_server_bundle();
            let server = MiniTls::bind(b"roots only".to_vec(), config);
            let uri = format!("https://{}/slab.bin", server.local_addr());
            let handle = std::thread::spawn(move || server.serve_fully());
            let locator = HttpLocator::with_root_store_pem(&pem).expect("root store pem");
            let data = locator.fetch(&uri).expect("https fetch");
            handle.join().unwrap();
            assert_eq!(data, b"roots only");
        }

        #[test]
        fn pem_constructors_reject_garbage() {
            match HttpLocator::with_root_store_pem("garbage") {
                Err(LocatorError::Io(e)) => assert!(e.to_string().contains("PEM:"), "{e}"),
                other => panic!("expected Io error, got {other:?}"),
            }
            match HttpLocator::new().with_extra_trust_anchors_pem(
                "-----BEGIN CERTIFICATE-----\nAAAAAAAA\n-----END CERTIFICATE-----\n",
            ) {
                Err(LocatorError::Io(_)) => {}
                other => panic!("expected an anchor parse error, got {other:?}"),
            }
        }

        /// Reconnecting after a server-closed connection resumes the
        /// TLS session: the locator's shared `ClientConfig` keeps its
        /// in-memory session store populated by the first handshake,
        /// and the server reports the follow-up handshakes as resumed.
        #[test]
        fn https_reconnects_resume_the_tls_session() {
            let payload = b"0123456789ABCDEFGHIJ".to_vec();
            let (root, config) = self_signed_server();
            let server = MiniTls::bind(payload.clone(), config);
            let addr = server.local_addr();
            let uri = format!("https://{addr}/slab.bin");
            let kinds = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let kinds_thread = std::sync::Arc::clone(&kinds);
            let handle = std::thread::spawn(move || server.serve_connections(3, &kinds_thread));

            let locator = HttpLocator::with_root_store(vec![root]).expect("root store");
            for i in 0..3u64 {
                let data = locator
                    .fetch_range(&uri, i * 4, 4)
                    .expect("https fetch_range across reconnects");
                let start = usize::try_from(i * 4).expect("offset fits usize");
                assert_eq!(data, &payload[start..start + 4]);
            }
            handle.join().unwrap();

            let kinds = kinds.lock().expect("handshake kinds");
            assert_eq!(kinds.len(), 3, "three fetches opened three connections");
            assert_eq!(
                kinds[0],
                Some(rustls::HandshakeKind::Full),
                "the first handshake must be full"
            );
            for (i, kind) in kinds.iter().enumerate().skip(1) {
                assert_eq!(
                    *kind,
                    Some(rustls::HandshakeKind::Resumed),
                    "connection {i} must resume the session from the first handshake"
                );
            }
        }
    }

    // -------------------- parallel connections (#660) --------------------

    /// A connection-per-request HTTP/1.1 server whose responses are
    /// delayed by `delay`: each accepted connection is served on its
    /// own thread, so concurrent fetches really are in flight together.
    struct SlowHttpServer {
        addr: SocketAddr,
        accepts: std::sync::Arc<AtomicUsize>,
        stop: std::sync::Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl SlowHttpServer {
        fn start(body: Vec<u8>, delay: Duration) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let accepts = std::sync::Arc::new(AtomicUsize::new(0));
            let stop = std::sync::Arc::new(AtomicBool::new(false));
            let body = std::sync::Arc::new(body);
            let thread_stop = std::sync::Arc::clone(&stop);
            let thread_accepts = std::sync::Arc::clone(&accepts);
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            thread_accepts.fetch_add(1, Ordering::AcqRel);
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                            let body = std::sync::Arc::clone(&body);
                            std::thread::spawn(move || {
                                std::thread::sleep(delay);
                                serve_one(&mut stream, &body, false, true);
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                accepts,
                stop,
                handle: Some(handle),
            }
        }

        fn accepts(&self) -> usize {
            self.accepts.load(Ordering::Acquire)
        }
    }

    impl Drop for SlowHttpServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// Concurrent `fetch_range` calls each get their own HTTP/1.1
    /// keep-alive connection from the locator's pool (the transport
    /// parallel prefetch relies on, #660): all four complete with the
    /// right bytes and the server sees more than one connection.
    #[test]
    fn concurrent_range_fetches_use_multiple_connections() {
        let payload = keep_alive_payload();
        let server = SlowHttpServer::start(payload.clone(), Duration::from_millis(40));
        let uri = format!("http://{}/slab.bin", server.addr);
        let locator = std::sync::Arc::new(HttpLocator::new());
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
        let mut handles = Vec::new();
        for i in 0..4u64 {
            let locator = std::sync::Arc::clone(&locator);
            let uri = uri.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            let payload = payload.clone();
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let offset = i * 4096;
                let data = locator
                    .fetch_range(&uri, offset, 1024)
                    .expect("concurrent fetch_range");
                let start = usize::try_from(offset).expect("offset fits usize");
                assert_eq!(data, &payload[start..start + 1024]);
            }));
        }
        for handle in handles {
            handle.join().expect("concurrent fetch thread");
        }
        assert!(
            server.accepts() >= 2,
            "concurrent fetches must open multiple connections (got {})",
            server.accepts()
        );
    }

    /// `request_raw` (the crate-internal helper the AWS credential
    /// providers use, #660) sends the requested method and headers and
    /// returns a non-2xx status verbatim instead of a status error.
    #[cfg(feature = "s3-auth")]
    #[test]
    fn request_raw_sends_method_headers_and_returns_status() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let captured = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let thread_captured = std::sync::Arc::clone(&captured);
        let handle = std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            let mut head = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim_end().is_empty() {
                    break;
                }
                head.push_str(&line);
            }
            *thread_captured.lock().expect("capture") = head;
            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        });
        let locator = HttpLocator::new();
        let (status, body) = locator
            .request_raw(
                "PUT",
                &format!("http://{addr}/latest/api/token"),
                &[(
                    "X-aws-ec2-metadata-token-ttl-seconds".to_owned(),
                    "21600".to_owned(),
                )],
            )
            .expect("raw request");
        handle.join().unwrap();
        assert_eq!(status, 404, "non-2xx status is returned verbatim");
        assert!(body.is_empty());
        let head = captured.lock().expect("capture").clone();
        assert!(
            head.starts_with("PUT /latest/api/token HTTP/1.1\r\n"),
            "{head}"
        );
        assert!(
            head.contains("X-aws-ec2-metadata-token-ttl-seconds: 21600\r\n"),
            "{head}"
        );
        assert!(head.contains("Content-Length: 0\r\n"), "{head}");
    }

    /// IMDSv2 credential probes stay on HTTP/1.1 even when the locator
    /// has HTTP/2 enabled (the link-local metadata endpoint does not
    /// speak h2c), #660.
    #[cfg(all(feature = "s3-auth", feature = "http2"))]
    #[test]
    fn request_raw_credential_probes_stay_on_http11_with_http2_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let handle = std::thread::spawn(move || {
            let Ok((mut sock, _)) = listener.accept() else {
                return String::new();
            };
            let mut reader = BufReader::new(sock.try_clone().expect("clone"));
            let mut request_line = String::new();
            let _ = reader.read_line(&mut request_line);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim_end().is_empty() {
                    break;
                }
            }
            let _ = sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
            request_line
        });
        let locator = HttpLocator::new().with_http2(true);
        let (status, body) = locator
            .request_raw("PUT", &format!("http://{addr}/latest/api/token"), &[])
            .expect("credential probe over HTTP/1.1");
        assert_eq!(status, 404);
        assert!(body.is_empty());
        let request_line = handle.join().expect("join");
        assert!(
            request_line.starts_with("PUT /latest/api/token HTTP/1.1\r\n"),
            "{request_line}"
        );
    }
}
