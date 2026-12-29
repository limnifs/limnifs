//! HTTP range-streaming locator — fetches slab bytes via HTTP/1.1
//! byte-range requests.
//!
//! ## Design
//!
//! Hand-rolled HTTP/1.1 client over `std::net::TcpStream`. No async,
//! no external HTTP crate. The request/response code is generic over
//! any `Read + Write` transport ([`Transport`]), so plain TCP and TLS
//! share one code path. The wire format is small enough that a focused
//! implementation is both clearer and dependency-free than wrapping
//! `reqwest` or `ureq`.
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
//! - Headers: `Host`, `Connection: close`, optional `Range: bytes=...`
//! - Body: full bytes (200 OK) or requested range (206 Partial Content)
//! - Errors: 4xx / 5xx mapped to [`LocatorError::Status`]
//! - 404 → [`LocatorError::NotFound`]
//!
//! See [`HttpLocator`] and task `08-http-range-streaming.md`.

#![cfg(feature = "http")]

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::fetch::{Locator, LocatorError};

#[cfg(feature = "http-tls")]
use rustls::pki_types::ServerName;
#[cfg(feature = "http-tls")]
use std::sync::Arc;

/// Default connect/read/write timeout for HTTP requests (covers the
/// TLS handshake too: the timeouts live on the socket underneath the
/// TLS stream). Overridable per locator with
/// [`HttpLocator::with_timeout`].
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// A locator that fetches bytes over HTTP/1.1.
///
/// Use [`HttpLocator::new`] for the default instance, or
/// [`HttpLocator::with_agent`] to set a custom User-Agent.
///
/// `http://` URIs need only the `http` feature. `https://` URIs
/// additionally need the `http-tls` feature (rustls + webpki-roots);
/// without it they fail closed with [`LocatorError::UnsupportedScheme`].
#[derive(Debug, Clone)]
pub struct HttpLocator {
    agent: String,
    /// Connect / read / write timeout for every request (default 30 s).
    timeout: Duration,
    /// Trust anchors for `https://` — webpki-roots by default, replaced
    /// or extended through the `http-tls` constructors below.
    #[cfg(feature = "http-tls")]
    roots: Arc<rustls::RootCertStore>,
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
            #[cfg(feature = "http-tls")]
            roots: default_root_store(),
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

    /// Create an HTTP locator that trusts **only** `certs` — DER-encoded
    /// X.509 certificates (typically a private CA) — for `https://`
    /// URIs; the webpki roots are not consulted.
    ///
    /// One request per range read still performs a full TLS handshake;
    /// the trust decision is the standard webpki chain validation
    /// against this store.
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

    /// The trust anchors `https://` requests validate against (an
    /// empty placeholder without `http-tls`, where `https://` never
    /// reaches the transport).
    fn roots(&self) -> RootStoreRef {
        #[cfg(feature = "http-tls")]
        {
            RootStoreRef::Tls(Arc::clone(&self.roots))
        }
        #[cfg(not(feature = "http-tls"))]
        {
            RootStoreRef::Plain
        }
    }
}

impl Default for HttpLocator {
    fn default() -> Self {
        Self::new()
    }
}

impl Locator for HttpLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        let response =
            HttpRequest::new(uri, self.agent.clone(), self.timeout)?.send(self.roots())?;
        response.into_body(uri)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        let end = offset
            .checked_add(length)
            .ok_or_else(|| LocatorError::InvalidUri {
                reason: format!("offset ({offset}) + length ({length}) overflows u64"),
            })?
            .saturating_sub(1);
        let range = format!("bytes={offset}-{end}");
        let response = HttpRequest::new(uri, self.agent.clone(), self.timeout)?
            .with_range(range)
            .send(self.roots())?;
        // 206 Partial Content is expected for a range request; a
        // server that ignores Range (returning 200) is also tolerated
        // — we slice in memory to honour the caller's contract.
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
            // Range past EOF — return empty per the Locator contract
            // (mirrors the default-impl behaviour of clamping offset
            // to total length).
            return Ok(Vec::new());
        }
        Err(LocatorError::Status {
            code: response.status,
            body: response.body_string(),
        })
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

/// The trust anchors a request validates `https://` against.
enum RootStoreRef {
    /// No TLS build: `https://` was already rejected at URI parsing.
    #[cfg(not(feature = "http-tls"))]
    Plain,
    /// The locator's trust anchors (`http-tls`).
    #[cfg(feature = "http-tls")]
    Tls(Arc<rustls::RootCertStore>),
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
    host: String,
    port: u16,
    path: String,
    scheme: Scheme,
    range: Option<String>,
    agent: String,
    timeout: Duration,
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
            host,
            port,
            path,
            scheme,
            range: None,
            agent,
            timeout,
        })
    }

    fn with_range(mut self, range: String) -> Self {
        self.range = Some(range);
        self
    }

    /// Connect (plain or TLS), serialise, send, read response.
    fn send(self, roots: RootStoreRef) -> Result<RawResponse, LocatorError> {
        let mut transport = self.connect(roots)?;
        self.write_request(&mut transport)?;
        read_response(&mut transport)
    }

    /// Open the TCP connection (timeouts included) and wrap it in TLS
    /// for `https://`. The rustls handshake itself runs lazily inside
    /// the first write/read on the returned stream, under the same
    /// socket timeouts.
    fn connect(&self, roots: RootStoreRef) -> Result<Transport, LocatorError> {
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

        match (self.scheme, roots) {
            (Scheme::Http, _) => Ok(Transport::Plain(stream)),
            #[cfg(feature = "http-tls")]
            (Scheme::Https, RootStoreRef::Tls(roots)) => tls_connect(stream, &self.host, &roots),
            #[cfg(not(feature = "http-tls"))]
            (Scheme::Https, _) => Err(LocatorError::UnsupportedScheme {
                scheme: "https".into(),
            }),
        }
    }

    fn write_request(&self, transport: &mut impl Write) -> Result<(), LocatorError> {
        let range_header = self
            .range
            .as_ref()
            .map(|r| format!("Range: {r}\r\n"))
            .unwrap_or_default();
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {agent}\r\n\
             Connection: close\r\nAccept: */*\r\n{range_header}\r\n",
            path = self.path,
            host = self.host,
            agent = self.agent,
            range_header = range_header,
        );
        transport.write_all(request.as_bytes())?;
        transport.flush()?;
        Ok(())
    }
}

/// URI scheme of a locator URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scheme {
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
/// Built per connection rather than cached on the locator: the cost is
/// negligible next to the handshake it precedes, and it keeps the
/// constructors infallible (the fallible provider/version negotiation
/// surfaces as a request error instead of a constructor panic).
#[cfg(feature = "http-tls")]
fn tls_client_config(
    roots: Arc<rustls::RootCertStore>,
) -> Result<rustls::ClientConfig, LocatorError> {
    Ok(rustls::ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(tls_error)?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

/// Wrap a connected TCP stream in a TLS client session for `host`
/// (SNI + certificate name validation both use it).
#[cfg(feature = "http-tls")]
fn tls_connect(
    stream: TcpStream,
    host: &str,
    roots: &Arc<rustls::RootCertStore>,
) -> Result<Transport, LocatorError> {
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|_| LocatorError::InvalidUri {
            reason: format!("https URI host {host:?} is not a valid TLS server name"),
        })?;
    let conn =
        rustls::ClientConnection::new(Arc::new(tls_client_config(Arc::clone(roots))?), server_name)
            .map_err(tls_error)?;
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

/// Read and parse the HTTP/1.1 response from any byte stream. Body is
/// read until EOF (`Connection: close`) unless `Content-Length` or
/// chunked transfer encoding says where it ends.
///
/// Over TLS a server that closes without a `close_notify` alert makes
/// the EOF-terminated case an `UnexpectedEof` error — servers that
/// answer with `Content-Length` (or chunked) are unaffected.
fn read_response(stream: &mut impl Read) -> Result<RawResponse, LocatorError> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status = parse_status_line(&status_line)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut header = String::new();
        let bytes_read = reader.read_line(&mut header)?;
        if bytes_read == 0 {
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
        let name_lower = name.to_ascii_lowercase();
        let value = value.trim();
        if name_lower == "content-length" {
            content_length = value.parse::<usize>().ok();
        } else if name_lower == "transfer-encoding" && value.eq_ignore_ascii_case("chunked") {
            chunked = true;
        }
    }

    let body = if chunked {
        read_chunked(&mut reader)?
    } else if let Some(n) = content_length {
        let mut buf = vec![0u8; n];
        reader.read_exact(&mut buf)?;
        buf
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf)?;
        buf
    };

    Ok(RawResponse { status, body })
}

fn read_chunked(reader: &mut impl BufRead) -> Result<Vec<u8>, LocatorError> {
    let mut buf = Vec::new();
    loop {
        let mut size_line = String::new();
        let bytes_read = reader.read_line(&mut size_line)?;
        if bytes_read == 0 {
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
            loop {
                let mut tail = String::new();
                let n = reader.read_line(&mut tail)?;
                if n == 0 || tail.trim().is_empty() {
                    break;
                }
            }
            return Ok(buf);
        }
        let mut chunk = vec![0u8; chunk_size];
        reader.read_exact(&mut chunk)?;
        buf.extend_from_slice(&chunk);
        // Consume CRLF after chunk data.
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
}

fn parse_status_line(line: &str) -> Result<u16, LocatorError> {
    let trimmed = line.trim();
    let parts: Vec<&str> = trimmed.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(LocatorError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("malformed status line: {trimmed:?}"),
        )));
    }
    parts[1].parse::<u16>().map_err(|_| {
        LocatorError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("non-numeric status: {:?}", parts[1]),
        ))
    })
}

/// Raw HTTP response: status code + body bytes.
struct RawResponse {
    status: u16,
    body: Vec<u8>,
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

    /// Serve exactly one HTTP/1.1 request on `stream`. Honours `Range`
    /// requests; supports Content-Length and chunked encoding (to
    /// exercise both). Transport-agnostic — the plain and the TLS test
    /// servers both call it. A read/write error (e.g. a client that
    /// aborted the TLS handshake) ends the exchange quietly instead of
    /// panicking the server thread.
    fn serve_one(stream: &mut (impl Read + Write), body: &[u8], chunked: bool) {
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
        let stream = reader.get_mut();
        if let Some((start, end)) = range {
            let start_us = usize::try_from(start).unwrap_or(usize::MAX);
            if start_us > body.len() {
                let _ = stream
                    .write_all(b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\n\r\n");
                return;
            }
            let end_plus_one = end
                .checked_add(1)
                .map_or(usize::MAX, |v| usize::try_from(v).unwrap_or(usize::MAX));
            let e = end_plus_one.min(body.len());
            let chunk = &body[start_us..e];
            let header = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
                 Content-Range: bytes {start}-{end}/{total}\r\nContent-Length: {len}\r\n\r\n",
                total = body.len(),
                len = chunk.len(),
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(chunk);
        } else if chunked {
            let header = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            let _ = stream.write_all(header.as_bytes());
            let line = format!("{:x}\r\n", body.len());
            let _ = stream.write_all(line.as_bytes());
            let _ = stream.write_all(body);
            let _ = stream.write_all(b"\r\n0\r\n\r\n");
        } else {
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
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
            serve_one(&mut sock, &self.body, self.chunked);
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
            serve_one(&mut stream, &self.body, false);
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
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
    }
}
