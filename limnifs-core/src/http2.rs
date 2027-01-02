//! Multiplexed HTTP/2 transport for the HTTP locators (#660).
//!
//! The default transport in [`crate::http_locator`] is a synchronous,
//! dependency-free HTTP/1.1 client: parallel ranged fetches take one
//! keep-alive connection per in-flight request. Under the opt-in
//! `http2` feature a locator configured with
//! [`HttpLocator::with_http2`](crate::http_locator::HttpLocator::with_http2)
//! instead multiplexes every concurrent request for one authority as
//! streams over a single HTTP/2 connection (the `h2` crate) driven by
//! one shared tokio runtime.
//!
//! ## Architecture
//!
//! - A process-global tokio runtime (one worker thread + the IO/timer
//!   drivers) drives every HTTP/2 connection task and stream. The
//!   [`Locator`](crate::fetch::Locator) API is synchronous, so each
//!   request is spawned as a task on that runtime and the caller
//!   blocks on a std channel for its [`RawResponse`]. Callers never
//!   enter a tokio context, so the locator can be used from any sync
//!   thread (including the parallel prefetch workers).
//! - [`Http2Pool`] (one per `HttpLocator`, shared by its clones) maps
//!   the authority `(scheme, host, port)` to a lazily established
//!   connection. Concurrent first requests share one connection
//!   attempt (`tokio::sync::OnceCell`), so a burst of parallel ranged
//!   fetches opens exactly one connection.
//! - `http://` uses h2c prior knowledge (cleartext HTTP/2). `https://`
//!   (feature `http2-tls`) negotiates ALPN `h2` through `tokio-rustls`
//!   with the locator's existing rustls configuration and trust roots;
//!   a TLS server that selects `http/1.1` (or no ALPN) reports
//!   [`Http2Error::NotHttp2`] and the caller falls back to the
//!   synchronous HTTP/1.1 transport.
//!
//! ## Response caps
//!
//! Every bound of the HTTP/1.1 client still applies: the per-header
//! line cap ([`MAX_HEADER_LINE_BYTES`]), total header cap
//! ([`MAX_HEADER_BYTES`]; h2 is additionally configured with
//! `max_header_list_size`), the body cap (`max_response_bytes`), the
//! `206` range-length cap, the error-body cap, and `Content-Length`
//! validation (a declared length over the cap fails before reading;
//! a body shorter or longer than its declared length fails closed).
//! Bodies are buffered only up to the applicable cap, and trailers are
//! held to the same header caps as response headers.

#![cfg(all(feature = "http", feature = "http2"))]

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, OnceCell};

use crate::fetch::LocatorError;
use crate::http_locator::{
    host_header_value, ConnectionKey, RawResponse, Scheme, MAX_ERROR_BODY_BYTES, MAX_HEADER_BYTES,
    MAX_HEADER_LINE_BYTES,
};

#[cfg(feature = "http2-tls")]
use rustls::pki_types::ServerName;

/// Initial HTTP/2 stream flow-control window (1 MiB). Typical remote
/// reads are one 256 KiB slab page or LMSK frame, so a range response
/// fits in the stream window without a WINDOW_UPDATE round trip.
const H2_STREAM_WINDOW: u32 = 1024 * 1024;

/// Initial HTTP/2 connection flow-control window (8 MiB): enough
/// in-flight DATA for eight concurrent 256 KiB page fetches without a
/// WINDOW_UPDATE, bounded so a slow reader cannot be forced into
/// unbounded buffering.
const H2_CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;

/// TLS configuration passed to the HTTP/2 transport: the locator's
/// rustls [`ClientConfig`](rustls::ClientConfig) with ALPN `h2` /
/// `http/1.1` offered. Only meaningful when `http2-tls` is compiled
/// in; otherwise the type is `()`.
#[cfg(feature = "http2-tls")]
pub(crate) type Http2TlsConfig = Arc<rustls::ClientConfig>;

/// See [`Http2TlsConfig`] (no TLS without `http2-tls`).
#[cfg(not(feature = "http2-tls"))]
pub(crate) type Http2TlsConfig = ();

/// Process-wide tokio runtime for the HTTP/2 transport, built lazily
/// on the first HTTP/2 request. One runtime for the whole process
/// keeps every locator on the same single worker thread and avoids
/// creating a runtime per `HttpLocator` (runtime drop also panics
/// inside an async context, which a process-global runtime never
/// hits).
fn runtime() -> Result<&'static tokio::runtime::Runtime, LocatorError> {
    static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();
    let built = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("limnifs-http2")
            .enable_all()
            .build()
            .map_err(|e| format!("build HTTP/2 runtime: {e}"))
    });
    built
        .as_ref()
        .map_err(|msg| LocatorError::Io(io::Error::other(msg.clone())))
}

/// Why an HTTP/2 request did not produce a response.
pub(crate) enum Http2Error {
    /// The TLS server negotiated a protocol other than `h2` (ALPN
    /// chose `http/1.1` or nothing): the caller may retry over the
    /// HTTP/1.1 transport.
    NotHttp2,
    /// The request failed (I/O, protocol, cap, or timeout).
    Failed(LocatorError),
}

/// One HTTP/2 request, extracted from the HTTP/1.1 request builder.
pub(crate) struct Http2Request {
    /// Authority the request is bound to.
    pub(crate) key: ConnectionKey,
    /// HTTP method (`GET` for locator fetches; `PUT` for the IMDSv2
    /// token request of the AWS credential chain).
    pub(crate) method: &'static str,
    /// Request target path, percent-encoded where needed.
    pub(crate) path: String,
    /// `Range` header value, when this is a range request.
    pub(crate) range: Option<String>,
    /// Requested range length in bytes, when this is a range request
    /// (bounds the accepted `206` response body).
    pub(crate) range_len: Option<usize>,
    /// Extra headers (signed S3 requests: `x-amz-*` and
    /// `Authorization`; credential-provider request headers).
    pub(crate) extra_headers: Vec<(String, String)>,
    /// `User-Agent` header value.
    pub(crate) agent: String,
    /// Per-request connect/wait timeout.
    pub(crate) timeout: Duration,
    /// Ceiling on one buffered response body.
    pub(crate) max_response_bytes: usize,
}

/// One established HTTP/2 connection: the shared `SendRequest` handle
/// plus a flag the connection driver clears when the connection ends,
/// so a later request reconnects instead of reusing a dead handle.
#[derive(Clone)]
struct H2Conn {
    send: h2::client::SendRequest<Bytes>,
    alive: Arc<AtomicBool>,
}

/// HTTP/2 connection pool, one per locator (shared by its clones).
pub(crate) struct Http2Pool {
    /// Established (or being established) connection per authority.
    conns: Mutex<HashMap<ConnectionKey, Arc<OnceCell<H2Conn>>>>,
}

impl Http2Pool {
    /// An empty pool; connections are established lazily on the first
    /// request for an authority.
    pub(crate) fn new() -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
        }
    }

    /// Send one request over the pool's HTTP/2 connection for the
    /// request's authority and block until the response arrives.
    ///
    /// `tls` is the locator's ALPN-`h2` rustls configuration (used
    /// only to establish an `https://` connection; `None` for
    /// cleartext `http://`).
    pub(crate) fn fetch(
        self: &Arc<Self>,
        req: Http2Request,
        tls: Option<Http2TlsConfig>,
    ) -> Result<RawResponse, Http2Error> {
        let runtime = match runtime() {
            Ok(runtime) => runtime,
            Err(e) => return Err(Http2Error::Failed(e)),
        };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let pool = Arc::clone(self);
        runtime.spawn(async move {
            let result = pool.fetch_async(req, tls).await;
            let _ = tx.send(result);
        });
        rx.recv().unwrap_or_else(|_| {
            Err(Http2Error::Failed(LocatorError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/2 request task ended without a result",
            ))))
        })
    }

    /// Async body of [`Self::fetch`]: at most one retry, on a fresh
    /// connection, when a reused connection turned out to be dead or
    /// going away (mirrors the HTTP/1.1 pooled-connection retry;
    /// locator requests are idempotent `GET`s or an idempotent token
    /// `PUT`).
    async fn fetch_async(
        &self,
        req: Http2Request,
        tls: Option<Http2TlsConfig>,
    ) -> Result<RawResponse, Http2Error> {
        let mut attempt = 0u8;
        loop {
            let (conn, reused) = self.connection(&req, tls.clone()).await?;
            match exchange(&conn, &req).await {
                Ok(response) => return Ok(response),
                Err(failure) if failure.connection_broken && reused && attempt == 0 => {
                    self.invalidate(&req.key, &conn).await;
                    attempt = 1;
                }
                Err(failure) => return Err(Http2Error::Failed(failure.error)),
            }
        }
    }

    /// The shared connection for `req`'s authority, establishing it
    /// when absent or dead. `Ok((conn, reused))`: `reused` is true when
    /// an already-established connection was handed out.
    async fn connection(
        &self,
        req: &Http2Request,
        tls: Option<Http2TlsConfig>,
    ) -> Result<(H2Conn, bool), Http2Error> {
        let cell = {
            let mut conns = self.conns.lock().await;
            match conns.get(&req.key) {
                Some(cell) => {
                    if let Some(conn) = cell.get() {
                        if conn.alive.load(Ordering::Acquire) {
                            return Ok((conn.clone(), true));
                        }
                        // Dead connection: a OnceCell cannot be
                        // re-initialized, so replace the slot.
                        let fresh = Arc::new(OnceCell::new());
                        conns.insert(req.key.clone(), Arc::clone(&fresh));
                        fresh
                    } else {
                        // A connect is already in flight: share it.
                        Arc::clone(cell)
                    }
                }
                None => {
                    let fresh = Arc::new(OnceCell::new());
                    conns.insert(req.key.clone(), Arc::clone(&fresh));
                    fresh
                }
            }
        };
        let initialized = cell
            .get_or_try_init(|| async {
                match connect(&req.key, tls.as_ref(), req.timeout).await {
                    Ok(conn) => Ok(conn),
                    Err(ConnectError::NotHttp2) => Err(Http2Error::NotHttp2),
                    Err(ConnectError::Failed(e)) => Err(Http2Error::Failed(e)),
                }
            })
            .await;
        match initialized {
            Ok(conn) => Ok((conn.clone(), false)),
            Err(Http2Error::NotHttp2) => Err(Http2Error::NotHttp2),
            Err(Http2Error::Failed(e)) => Err(Http2Error::Failed(e)),
        }
    }

    /// Drop the pooled connection for `key` when it is still `conn`
    /// (another request may already have replaced it with a fresh one).
    async fn invalidate(&self, key: &ConnectionKey, conn: &H2Conn) {
        let mut conns = self.conns.lock().await;
        let is_current = conns
            .get(key)
            .and_then(|cell| cell.get())
            .is_some_and(|current| Arc::ptr_eq(&current.alive, &conn.alive));
        if is_current {
            conns.remove(key);
        }
    }
}

/// Why establishing a connection failed.
enum ConnectError {
    /// TLS ALPN did not select `h2` (the endpoint is HTTP/1.1 only).
    NotHttp2,
    /// TCP/TLS/handshake failure.
    Failed(LocatorError),
}

/// Establish one HTTP/2 connection to `key`'s authority: TCP connect,
/// optional TLS with ALPN `h2` (`http2-tls`), then the `h2` client
/// handshake. The connection driver is spawned on the global runtime;
/// it flips `alive` when the connection ends.
async fn connect(
    key: &ConnectionKey,
    tls: Option<&Http2TlsConfig>,
    timeout: Duration,
) -> Result<H2Conn, ConnectError> {
    let target = format!("{}:{}", key.host, key.port);
    let tcp = match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(&target)).await {
        Err(_) => return Err(ConnectError::Failed(timeout_error())),
        Ok(Err(e)) => return Err(ConnectError::Failed(LocatorError::Io(e))),
        Ok(Ok(tcp)) => tcp,
    };
    let _ = tcp.set_nodelay(true);
    match key.scheme {
        Scheme::Http => finish_handshake(tcp, timeout)
            .await
            .map_err(ConnectError::Failed),
        Scheme::Https => {
            #[cfg(feature = "http2-tls")]
            {
                let config = tls.ok_or_else(|| {
                    ConnectError::Failed(LocatorError::Io(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "HTTP/2 over https requires a TLS configuration",
                    )))
                })?;
                let server_name = ServerName::try_from(key.host.clone()).map_err(|_| {
                    ConnectError::Failed(LocatorError::InvalidUri {
                        reason: format!(
                            "https URI host {:?} is not a valid TLS server name",
                            key.host
                        ),
                    })
                })?;
                let connector = tokio_rustls::TlsConnector::from(Arc::clone(config));
                let stream = match tokio::time::timeout(
                    timeout,
                    connector.connect(server_name, tcp),
                )
                .await
                {
                    Err(_) => return Err(ConnectError::Failed(timeout_error())),
                    Ok(Err(e)) => {
                        return Err(ConnectError::Failed(LocatorError::Io(io::Error::new(
                            e.kind(),
                            format!("TLS: {e}"),
                        ))))
                    }
                    Ok(Ok(stream)) => stream,
                };
                if stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
                    return Err(ConnectError::NotHttp2);
                }
                finish_handshake(stream, timeout)
                    .await
                    .map_err(ConnectError::Failed)
            }
            #[cfg(not(feature = "http2-tls"))]
            {
                let _ = tls;
                Err(ConnectError::Failed(LocatorError::UnsupportedScheme {
                    scheme: "https".into(),
                }))
            }
        }
    }
}

/// Run the `h2` client handshake on `io` and spawn the connection
/// driver on the global runtime.
async fn finish_handshake<IO>(io: IO, timeout: Duration) -> Result<H2Conn, LocatorError>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(H2_STREAM_WINDOW)
        .initial_connection_window_size(H2_CONNECTION_WINDOW)
        .max_header_list_size(u32::try_from(MAX_HEADER_BYTES).unwrap_or(u32::MAX))
        .enable_push(false);
    let (send, connection) =
        match tokio::time::timeout(timeout, builder.handshake::<_, Bytes>(io)).await {
            Err(_) => return Err(timeout_error()),
            Ok(Err(e)) => return Err(h2_error(&e)),
            Ok(Ok(pair)) => pair,
        };
    let alive = Arc::new(AtomicBool::new(true));
    let alive_task = Arc::clone(&alive);
    tokio::spawn(async move {
        let _ = connection.await;
        alive_task.store(false, Ordering::Release);
    });
    Ok(H2Conn { send, alive })
}

/// A stream-level or response-level failure of one request.
struct ExchangeFailure {
    error: LocatorError,
    /// The HTTP/2 connection itself failed (GOAWAY, I/O, closed), not
    /// just this stream: a reused connection may be stale and the
    /// request is retried once on a fresh connection.
    connection_broken: bool,
}

/// A failure that is a property of the response or request, not of
/// the connection: never retried on a fresh connection.
fn local_failure(error: LocatorError) -> ExchangeFailure {
    ExchangeFailure {
        error,
        connection_broken: false,
    }
}

fn cap_failure(message: String) -> ExchangeFailure {
    local_failure(LocatorError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        message,
    )))
}

fn timeout_error() -> LocatorError {
    LocatorError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "HTTP/2 request timed out",
    ))
}

/// Map an `h2::Error` onto [`LocatorError`], preserving the underlying
/// `io::Error` when there is one. `alive` is the connection's liveness
/// flag: a connection-level error (GOAWAY, I/O, closed) marks the
/// failure as a broken connection.
fn h2_failure(e: h2::Error, alive: &AtomicBool) -> ExchangeFailure {
    let connection_broken = e.is_go_away()
        || e.is_io()
        || !alive.load(Ordering::Acquire)
        || (e.reason().is_some() && !e.is_reset());
    let error = h2_error(&e);
    ExchangeFailure {
        error,
        connection_broken,
    }
}

fn h2_error(e: &h2::Error) -> LocatorError {
    let text = e.to_string();
    LocatorError::Io(io::Error::new(
        io::ErrorKind::InvalidData,
        format!("HTTP/2: {text}"),
    ))
}

/// Send `req` as one stream on `conn` and read the complete response
/// under the same caps as the HTTP/1.1 client.
async fn exchange(conn: &H2Conn, req: &Http2Request) -> Result<RawResponse, ExchangeFailure> {
    let send_request = conn.send.clone();
    let mut send_request = match tokio::time::timeout(req.timeout, send_request.ready()).await {
        Err(_) => return Err(local_failure(timeout_error())),
        Ok(Err(e)) => return Err(h2_failure(e, &conn.alive)),
        Ok(Ok(send_request)) => send_request,
    };
    let request = build_request(req).map_err(local_failure)?;
    let (response_future, _send_stream) = send_request
        .send_request(request, true)
        .map_err(|e| h2_failure(e, &conn.alive))?;
    let response = match tokio::time::timeout(req.timeout, response_future).await {
        Err(_) => return Err(local_failure(timeout_error())),
        Ok(Err(e)) => return Err(h2_failure(e, &conn.alive)),
        Ok(Ok(response)) => response,
    };
    let status = response.status().as_u16();
    let mut header_bytes = 0usize;
    let mut content_length: Option<usize> = None;
    let mut location: Option<String> = None;
    for (name, value) in response.headers() {
        let value_bytes = value.as_bytes();
        // Serialized length of the equivalent HTTP/1.1 header line
        // ("name: value\r\n"), charged against the same caps.
        let line_len = name.as_str().len() + 2 + value_bytes.len() + 2;
        if line_len > MAX_HEADER_LINE_BYTES {
            return Err(cap_failure(format!(
                "HTTP header line exceeds {MAX_HEADER_LINE_BYTES} bytes"
            )));
        }
        header_bytes = header_bytes.saturating_add(line_len);
        if header_bytes > MAX_HEADER_BYTES {
            return Err(cap_failure(format!(
                "HTTP headers exceed {MAX_HEADER_BYTES} bytes"
            )));
        }
        if name.as_str().eq_ignore_ascii_case("content-length") {
            let parsed = std::str::from_utf8(value_bytes)
                .ok()
                .map(str::trim)
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or_else(|| {
                    cap_failure(format!(
                        "invalid Content-Length {:?}",
                        String::from_utf8_lossy(value_bytes)
                    ))
                })?;
            if let Some(previous) = content_length {
                if previous != parsed {
                    return Err(cap_failure(format!(
                        "conflicting Content-Length headers ({previous} vs {parsed})"
                    )));
                }
            }
            content_length = Some(parsed);
        } else if name.as_str().eq_ignore_ascii_case("location") {
            location = Some(String::from_utf8_lossy(value_bytes).into_owned());
        }
    }
    let body = read_body(
        response.into_body(),
        status,
        content_length,
        req.range_len,
        req.max_response_bytes,
        req.timeout,
        req.method.eq_ignore_ascii_case("HEAD"),
        &conn.alive,
    )
    .await?;
    Ok(RawResponse {
        status,
        body,
        location,
    })
}

/// Build the `http::Request` for one HTTP/2 stream: HTTP/2 request
/// version (so `:authority` carries the authority and no `Host` header
/// is emitted), `User-Agent`, `Accept`, optional `Range`, and any
/// extra (signed) headers. Every header name/value is validated.
fn build_request(req: &Http2Request) -> Result<Request<()>, LocatorError> {
    let authority = host_header_value(req.key.scheme, &req.key.host, req.key.port);
    let scheme = match req.key.scheme {
        Scheme::Http => "http",
        Scheme::Https => "https",
    };
    let uri = format!("{scheme}://{authority}{}", req.path);
    let invalid = |reason: String| LocatorError::InvalidUri { reason };
    let method = Method::from_bytes(req.method.as_bytes())
        .map_err(|e| invalid(format!("invalid HTTP method {:?}: {e}", req.method)))?;
    let agent = HeaderValue::from_str(&req.agent)
        .map_err(|e| invalid(format!("invalid User-Agent: {e}")))?;
    let mut builder = Request::builder()
        .version(http::Version::HTTP_2)
        .method(method)
        .uri(&uri)
        .header(http::header::USER_AGENT, agent)
        .header(http::header::ACCEPT, "*/*");
    if let Some(range) = &req.range {
        let value = HeaderValue::from_str(range)
            .map_err(|e| invalid(format!("invalid Range header: {e}")))?;
        builder = builder.header(http::header::RANGE, value);
    }
    for (name, value) in &req.extra_headers {
        let header_name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| invalid(format!("invalid HTTP header name {name:?}: {e}")))?;
        let header_value = HeaderValue::from_str(value)
            .map_err(|e| invalid(format!("invalid HTTP header value for {name:?}: {e}")))?;
        builder = builder.header(header_name, header_value);
    }
    builder
        .body(())
        .map_err(|e| invalid(format!("invalid HTTP/2 request: {e}")))
}

/// Read one HTTP/2 response body with the HTTP/1.1 client's limits:
/// `206` bodies are capped at the requested range length, `200` at
/// `max_response_bytes`, error bodies at `MAX_ERROR_BODY_BYTES`; a
/// declared `Content-Length` over the limit fails before reading and
/// a body whose length differs from its `Content-Length` fails closed.
/// Flow-control capacity is released as chunks are consumed so a
/// response larger than the initial stream window still streams.
#[allow(clippy::too_many_arguments)]
async fn read_body(
    mut body: h2::RecvStream,
    status: u16,
    content_length: Option<usize>,
    range_len: Option<usize>,
    max_response_bytes: usize,
    timeout: Duration,
    head: bool,
    alive: &AtomicBool,
) -> Result<Vec<u8>, ExchangeFailure> {
    let body_limit = match status {
        // A range answer can never legitimately exceed what was asked
        // for, and never exceeds the locator's response cap.
        206 => range_len.map_or(max_response_bytes, |len| len.min(max_response_bytes)),
        200 => max_response_bytes,
        // Error bodies are only shown in error messages.
        _ => max_response_bytes.min(MAX_ERROR_BODY_BYTES),
    };
    if let Some(n) = content_length {
        if n > body_limit {
            return Err(cap_failure(format!(
                "response Content-Length {n} exceeds limit {body_limit} bytes"
            )));
        }
    }
    let no_body = head || status == 204 || status == 304 || (100..200).contains(&status);
    if no_body {
        return Ok(Vec::new());
    }
    let max_len = content_length.map_or(body_limit, |n| n.min(body_limit));
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let chunk = match tokio::time::timeout(timeout, body.data()).await {
            Err(_) => return Err(local_failure(timeout_error())),
            Ok(None) => break,
            Ok(Some(Err(e))) => return Err(h2_failure(e, alive)),
            Ok(Some(Ok(chunk))) => chunk,
        };
        if chunk.len() > max_len.saturating_sub(buf.len()) {
            return Err(cap_failure(if let Some(n) = content_length {
                format!("response body exceeds Content-Length {n} bytes")
            } else {
                format!("response body exceeds limit {body_limit} bytes")
            }));
        }
        buf.extend_from_slice(&chunk);
        if let Err(e) = body.flow_control().release_capacity(chunk.len()) {
            return Err(h2_failure(e, alive));
        }
    }
    // Trailers are not used, but they are held to the same header
    // caps so a hostile server cannot stream unbounded trailer blocks.
    match tokio::time::timeout(timeout, body.trailers()).await {
        Err(_) => return Err(local_failure(timeout_error())),
        Ok(Err(e)) => return Err(h2_failure(e, alive)),
        Ok(Ok(Some(trailers))) => check_header_caps(trailers.iter())?,
        Ok(Ok(None)) => {}
    }
    if let Some(expected) = content_length {
        if buf.len() != expected {
            return Err(local_failure(LocatorError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "response body truncated: expected {expected} bytes, got {}",
                    buf.len()
                ),
            ))));
        }
    }
    Ok(buf)
}

/// Hold trailer headers to the per-line and total header caps.
fn check_header_caps<'a>(
    headers: impl Iterator<Item = (&'a HeaderName, &'a HeaderValue)>,
) -> Result<(), ExchangeFailure> {
    let mut header_bytes = 0usize;
    for (name, value) in headers {
        let line_len = name.as_str().len() + 2 + value.as_bytes().len() + 2;
        if line_len > MAX_HEADER_LINE_BYTES {
            return Err(cap_failure(format!(
                "HTTP header line exceeds {MAX_HEADER_LINE_BYTES} bytes"
            )));
        }
        header_bytes = header_bytes.saturating_add(line_len);
        if header_bytes > MAX_HEADER_BYTES {
            return Err(cap_failure(format!(
                "HTTP headers exceed {MAX_HEADER_BYTES} bytes"
            )));
        }
    }
    Ok(())
}
