//! HTTP/2 multiplexed remote reads (#660): in-process local HTTP/2
//! server tests — no external network, 127.0.0.1 only.
//!
//! The server is the `h2` crate's server side (the same crate the
//! client transport uses) driven by a tokio runtime on a background
//! thread. Every test speaks cleartext h2c prior knowledge except the
//! `http2-tls` ones, which add a TLS layer with ALPN `h2` (a
//! self-signed certificate from the dev-only `rcgen` crate) and a
//! TLS HTTP/1.1-only server that must trigger the fallback to the
//! synchronous HTTP/1.1 transport.
#![cfg(all(feature = "http", feature = "http2"))]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use limnifs_core::fetch::{Locator, LocatorError};
use limnifs_core::http_locator::HttpLocator;
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};

/// How the test server answers a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Standard range semantics: 206 for `Range`, 200 otherwise,
    /// 404 for an unknown path, 416 for an offset past EOF, truthful
    /// `Content-Length`.
    Normal,
    /// Ignore `Range` and answer 200 with the whole body.
    IgnoreRange,
    /// Answer 200 with the full body and **no** `Content-Length`.
    OmitContentLength,
    /// Answer 206 with a body longer than the requested range and no
    /// `Content-Length`.
    OverdeliverRange,
    /// Answer 206 declaring a `Content-Length` longer than the
    /// requested range.
    OverlongContentLength,
    /// Normal response plus one header line longer than the 16 KiB
    /// per-line cap.
    OversizeHeaderLine,
    /// Normal response plus a header block larger than the 64 KiB
    /// total cap.
    OversizeHeaders,
    /// Declare a `Content-Length`, send fewer bytes, end the stream.
    TruncateBody,
    /// Declare a `Content-Length`, send part of the body, reset the
    /// stream.
    ResetMidBody,
    /// Close the connection after serving the first request on it.
    CloseAfterFirstResponse,
    /// Answer 500 with a short error body.
    ServerError,
}

struct ServerState {
    files: HashMap<String, Vec<u8>>,
    mode: Mode,
    latency: Duration,
    requests: AtomicU64,
    served_bytes: AtomicU64,
    active_streams: AtomicU64,
    peak_streams: AtomicU64,
    connections: AtomicU64,
    ranges: Mutex<Vec<String>>,
    paths: Mutex<Vec<String>>,
    /// Lowercased header names observed on every request (used by the
    /// signed-S3 header assertions).
    #[cfg(feature = "s3-auth")]
    header_names: Mutex<Vec<String>>,
    #[cfg(feature = "http2-tls")]
    alpn: Mutex<Vec<String>>,
}

impl ServerState {
    fn requests(&self) -> u64 {
        self.requests.load(Ordering::Acquire)
    }
    fn served_bytes(&self) -> u64 {
        self.served_bytes.load(Ordering::Acquire)
    }
    fn peak_streams(&self) -> u64 {
        self.peak_streams.load(Ordering::Acquire)
    }
    fn connections(&self) -> u64 {
        self.connections.load(Ordering::Acquire)
    }
    fn ranges(&self) -> Vec<String> {
        self.ranges.lock().expect("ranges").clone()
    }
    fn paths(&self) -> Vec<String> {
        self.paths.lock().expect("paths").clone()
    }
    #[cfg(feature = "s3-auth")]
    fn header_names(&self) -> Vec<String> {
        self.header_names.lock().expect("header names").clone()
    }
}

/// A local HTTP/2 test server on a background thread.
struct H2Server {
    addr: SocketAddr,
    state: Arc<ServerState>,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl H2Server {
    fn start(files: HashMap<String, Vec<u8>>, mode: Mode, latency: Duration) -> Self {
        #[cfg(feature = "http2-tls")]
        {
            Self::start_with(files, mode, latency, None)
        }
        #[cfg(not(feature = "http2-tls"))]
        {
            Self::start_with(files, mode, latency)
        }
    }

    #[cfg(feature = "http2-tls")]
    fn start_tls(
        files: HashMap<String, Vec<u8>>,
        mode: Mode,
        latency: Duration,
        tls: Arc<rustls::ServerConfig>,
    ) -> Self {
        Self::start_with(files, mode, latency, Some(tls))
    }

    fn start_with(
        files: HashMap<String, Vec<u8>>,
        mode: Mode,
        latency: Duration,
        #[cfg(feature = "http2-tls")] tls: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        listener.set_nonblocking(true).expect("nonblocking");
        let state = Arc::new(ServerState {
            files,
            mode,
            latency,
            requests: AtomicU64::new(0),
            served_bytes: AtomicU64::new(0),
            active_streams: AtomicU64::new(0),
            peak_streams: AtomicU64::new(0),
            connections: AtomicU64::new(0),
            ranges: Mutex::new(Vec::new()),
            paths: Mutex::new(Vec::new()),
            #[cfg(feature = "s3-auth")]
            header_names: Mutex::new(Vec::new()),
            #[cfg(feature = "http2-tls")]
            alpn: Mutex::new(Vec::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                loop {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    // Poll the listener for a short interval so `stop`
                    // is observed without needing tokio's `select!`.
                    // `TcpListener::accept` is cancel-safe.
                    match tokio::time::timeout(Duration::from_millis(10), listener.accept()).await {
                        Ok(Ok((socket, _))) => {
                            thread_state.connections.fetch_add(1, Ordering::AcqRel);
                            let state = Arc::clone(&thread_state);
                            #[cfg(feature = "http2-tls")]
                            let tls = tls.clone();
                            tokio::spawn(async move {
                                #[cfg(feature = "http2-tls")]
                                if let Some(config) = tls {
                                    let acceptor = tokio_rustls::TlsAcceptor::from(config);
                                    let Ok(stream) = acceptor.accept(socket).await else {
                                        return;
                                    };
                                    if let Some(alpn) = stream.get_ref().1.alpn_protocol() {
                                        state
                                            .alpn
                                            .lock()
                                            .expect("alpn")
                                            .push(String::from_utf8_lossy(alpn).into_owned());
                                    }
                                    serve_h2_connection(stream, state).await;
                                    return;
                                }
                                serve_h2_connection(socket, state).await;
                            });
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {}
                    }
                }
            });
        });
        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}/{}", self.addr, path.trim_start_matches('/'))
    }

    #[cfg(feature = "http2-tls")]
    fn https_url(&self, path: &str) -> String {
        // 127.0.0.1 (not `localhost`): the sync HTTP/1.1 fallback
        // connects to the first resolved address only, and on
        // dual-stack hosts `localhost` can resolve to ::1 first while
        // the listener is IPv4-only.
        format!(
            "https://127.0.0.1:{}/{}",
            self.addr.port(),
            path.trim_start_matches('/')
        )
    }

    fn state(&self) -> &Arc<ServerState> {
        &self.state
    }
}

impl Drop for H2Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

async fn serve_h2_connection<IO>(io: IO, state: Arc<ServerState>)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Ok(mut h2) = h2::server::handshake(io).await else {
        return;
    };
    let close_after_first = state.mode == Mode::CloseAfterFirstResponse;
    while let Some(accepted) = h2.accept().await {
        let Ok((request, respond)) = accepted else {
            break;
        };
        let stream_state = Arc::clone(&state);
        tokio::spawn(serve_stream(request, respond, stream_state));
        if close_after_first {
            // Keep polling the h2 connection long enough for the
            // response to flush, then drop the connection (and with it
            // the TCP socket) without a graceful GOAWAY.
            let _ = tokio::time::timeout(Duration::from_millis(100), h2.accept()).await;
            break;
        }
    }
}

async fn serve_stream(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    state: Arc<ServerState>,
) {
    let (parts, _body) = request.into_parts();
    let path = parts.uri.path().trim_start_matches('/').to_owned();
    let range_header = parts
        .headers
        .get(http::header::RANGE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    state.requests.fetch_add(1, Ordering::AcqRel);
    state.paths.lock().expect("paths").push(path.clone());
    if let Some(range) = &range_header {
        state.ranges.lock().expect("ranges").push(range.clone());
    }
    #[cfg(feature = "s3-auth")]
    state
        .header_names
        .lock()
        .expect("header names")
        .extend(parts.headers.keys().map(|name| name.as_str().to_owned()));
    let active = state.active_streams.fetch_add(1, Ordering::AcqRel) + 1;
    state.peak_streams.fetch_max(active, Ordering::AcqRel);
    if !state.latency.is_zero() {
        tokio::time::sleep(state.latency).await;
    }
    send_plan(&state, &path, range_header.as_deref(), &mut respond);
    state.active_streams.fetch_sub(1, Ordering::AcqRel);
}

/// Parse a `Range: bytes=start-end` header into `(start, end_inclusive)`.
fn parse_range(value: &str) -> Option<(u64, u64)> {
    let rest = value.trim().strip_prefix("bytes=")?;
    let (start, end) = rest.split_once('-')?;
    let start = start.parse::<u64>().ok()?;
    let end = end.parse::<u64>().ok().unwrap_or(u64::MAX).max(start);
    Some((start, end))
}

#[allow(clippy::too_many_lines)]
fn send_plan(
    state: &Arc<ServerState>,
    path: &str,
    range: Option<&str>,
    respond: &mut h2::server::SendResponse<Bytes>,
) {
    let mode = state.mode;
    let status;
    let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
    let mut body: Vec<u8> = Vec::new();
    let declared_length: Option<usize>;
    let mut reset_mid_body = false;

    if mode == Mode::ServerError {
        status = 500;
        body = b"boom".to_vec();
        declared_length = Some(body.len());
    } else if let Some(file) = state.files.get(path) {
        let full = file.clone();
        match mode {
            Mode::Normal => {
                if let Some((start, end)) = range.and_then(parse_range) {
                    if start >= full.len() as u64 {
                        status = 416;
                        declared_length = Some(0);
                    } else {
                        let s = usize::try_from(start).unwrap_or(full.len());
                        let e = usize::try_from(end.saturating_add(1).min(full.len() as u64))
                            .unwrap_or(full.len())
                            .max(s);
                        body = full[s..e].to_vec();
                        status = 206;
                        declared_length = Some(body.len());
                    }
                } else {
                    body = full;
                    status = 200;
                    declared_length = Some(body.len());
                }
            }
            Mode::IgnoreRange | Mode::CloseAfterFirstResponse => {
                body = full;
                status = 200;
                declared_length = Some(body.len());
            }
            Mode::OmitContentLength => {
                body = full;
                status = 200;
                declared_length = None;
            }
            Mode::OverdeliverRange => {
                let (start, end) = range.and_then(parse_range).unwrap_or((0, u64::MAX));
                let s = usize::try_from(start).unwrap_or(full.len()).min(full.len());
                let requested = usize::try_from(end.saturating_sub(start).saturating_add(1))
                    .unwrap_or(full.len());
                let mut chunk = full[s..].to_vec();
                // Guarantee the body is longer than the requested range
                // even near EOF.
                let wanted = requested.saturating_add(64);
                if chunk.len() < wanted {
                    chunk.resize(wanted, 0xAB);
                }
                body = chunk;
                status = 206;
                declared_length = None;
            }
            Mode::OverlongContentLength => {
                let (start, end) = range.and_then(parse_range).unwrap_or((0, 0));
                let s = usize::try_from(start).unwrap_or(full.len()).min(full.len());
                let e = usize::try_from(end.saturating_add(1).min(full.len() as u64))
                    .unwrap_or(full.len())
                    .max(s);
                body = full[s..e].to_vec();
                status = 206;
                declared_length = Some(body.len().saturating_add(64));
            }
            Mode::OversizeHeaderLine => {
                body = full;
                status = 200;
                declared_length = Some(body.len());
                let big = "a".repeat(16 * 1024 + 1);
                headers.push((
                    HeaderName::from_static("x-oversize-line"),
                    HeaderValue::from_str(&big).expect("big header value"),
                ));
            }
            Mode::OversizeHeaders => {
                body = full;
                status = 200;
                declared_length = Some(body.len());
                let chunk = "b".repeat(8 * 1024);
                for index in 0..10 {
                    let name = format!("x-big-{index}");
                    headers.push((
                        HeaderName::from_bytes(name.as_bytes()).expect("header name"),
                        HeaderValue::from_str(&chunk).expect("header value"),
                    ));
                }
            }
            Mode::TruncateBody => {
                body = full.into_iter().take(100).collect();
                status = 200;
                declared_length = Some(1024);
            }
            Mode::ResetMidBody => {
                body = full.into_iter().take(100).collect();
                status = 200;
                declared_length = Some(1024);
                reset_mid_body = true;
            }
            Mode::ServerError => panic!("server-error mode is handled above"),
        }
    } else {
        status = 404;
        declared_length = Some(0);
    }

    let mut builder = Response::builder().status(StatusCode::from_u16(status).expect("status"));
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    if let Some(length) = declared_length {
        builder = builder.header(http::header::CONTENT_LENGTH, length);
    }
    let Ok(response) = builder.body(()) else {
        return;
    };
    state
        .served_bytes
        .fetch_add(body.len() as u64, Ordering::AcqRel);
    if reset_mid_body {
        if let Ok(mut send) = respond.send_response(response, false) {
            let partial = body;
            let _ = send.send_data(Bytes::from(partial), false);
            drop(send);
            respond.send_reset(h2::Reason::CANCEL);
        }
        return;
    }
    if let Ok(mut send) = respond.send_response(response, body.is_empty()) {
        if !body.is_empty() {
            let _ = send.send_data(Bytes::from(body), true);
        }
    }
}

// -------------------- transport tests --------------------

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or_default())
        .collect()
}

fn files_with(name: &str, body: Vec<u8>) -> HashMap<String, Vec<u8>> {
    let mut files = HashMap::new();
    files.insert(name.to_owned(), body);
    files
}

#[test]
fn http2_multiplexes_parallel_ranges_over_one_connection() {
    let body = payload(512 * 1024);
    let server = H2Server::start(
        files_with("slab.bin", body.clone()),
        Mode::Normal,
        Duration::from_millis(30),
    );
    let uri = server.url("slab.bin");
    let locator = Arc::new(HttpLocator::new().with_http2(true));
    let probes: [(u64, u64); 6] = [
        (0, 4096),
        (1000, 32),
        (65_000, 70_000),
        (200_000, 1024),
        (300_000, 9000),
        (511_000, 1024),
    ];
    let results: Vec<Vec<u8>> = std::thread::scope(|scope| {
        let handles: Vec<_> = probes
            .iter()
            .map(|&(offset, length)| {
                let locator = Arc::clone(&locator);
                let uri = uri.clone();
                scope.spawn(move || {
                    locator
                        .fetch_range(&uri, offset, length)
                        .expect("fetch_range over HTTP/2")
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("join"))
            .collect()
    });
    for ((offset, length), got) in probes.iter().zip(&results) {
        let start = usize::try_from(*offset).expect("offset");
        let end = (start + usize::try_from(*length).expect("length")).min(body.len());
        assert_eq!(got, &body[start..end], "offset={offset} len={length}");
    }
    // One connection carried all six streams, and at least two were in
    // flight concurrently (the server sleeps 30 ms on each).
    assert_eq!(server.state().connections(), 1);
    assert_eq!(server.state().requests(), 6);
    assert!(server.state().served_bytes() > 0);
    assert!(
        server.state().peak_streams() >= 2,
        "expected multiplexed streams, peak was {}",
        server.state().peak_streams()
    );
    let ranges = server.state().ranges();
    assert_eq!(ranges.len(), 6);
    assert!(
        ranges.contains(&"bytes=1000-1031".to_owned()),
        "ranges {ranges:?}"
    );
    assert!(
        ranges.contains(&"bytes=200000-201023".to_owned()),
        "ranges {ranges:?}"
    );
}

#[test]
fn http2_range_semantics_and_status_mapping() {
    let body = payload(64 * 1024);
    let server = H2Server::start(
        files_with("slab.bin", body.clone()),
        Mode::Normal,
        Duration::ZERO,
    );
    let locator = HttpLocator::new().with_http2(true);
    let uri = server.url("slab.bin");
    assert_eq!(
        locator.fetch_range(&uri, 100, 50).expect("range"),
        &body[100..150]
    );
    assert_eq!(locator.fetch(&uri).expect("full fetch"), body);
    // Offset past EOF -> 416 -> empty (range contract).
    assert_eq!(
        locator
            .fetch_range(&uri, 100_000, 10)
            .expect("416 maps to empty"),
        Vec::<u8>::new()
    );
    // Unknown path: `fetch_range` surfaces the HTTP status exactly as
    // the HTTP/1.1 path does, and `fetch` maps 404 to NotFound.
    let missing = server.url("missing.bin");
    match locator.fetch_range(&missing, 0, 4) {
        Err(LocatorError::Status { code: 404, .. }) => {}
        other => panic!("expected Status 404, got {other:?}"),
    }
    match locator.fetch(&missing) {
        Err(LocatorError::NotFound) => {}
        other => panic!("expected NotFound, got {other:?}"),
    }
    let ranges = server.state().ranges();
    assert!(
        ranges.contains(&"bytes=100-149".to_owned()),
        "ranges {ranges:?}"
    );
    assert!(
        ranges.contains(&"bytes=100000-100009".to_owned()),
        "ranges {ranges:?}"
    );
}

#[test]
fn http2_ignores_range_and_slices_200_in_memory() {
    let body = payload(32 * 1024);
    let server = H2Server::start(
        files_with("slab.bin", body.clone()),
        Mode::IgnoreRange,
        Duration::ZERO,
    );
    let locator = HttpLocator::new().with_http2(true);
    let uri = server.url("slab.bin");
    assert_eq!(
        locator.fetch_range(&uri, 1000, 200).expect("range"),
        &body[1000..1200]
    );
    assert_eq!(
        locator.fetch_range(&uri, 30_000, 9000).expect("clamped"),
        &body[30_000..]
    );
}

#[test]
fn http2_500_maps_to_status_error() {
    let server = H2Server::start(
        files_with("slab.bin", payload(1024)),
        Mode::ServerError,
        Duration::ZERO,
    );
    let locator = HttpLocator::new().with_http2(true);
    match locator.fetch_range(&server.url("slab.bin"), 0, 10) {
        Err(LocatorError::Status { code: 500, body }) => assert_eq!(body, "boom"),
        other => panic!("expected Status 500, got {other:?}"),
    }
}

#[test]
fn http2_enforces_response_caps_and_content_length() {
    let body = payload(64 * 1024);
    let files = files_with("slab.bin", body.clone());

    // Truthful Content-Length over the locator cap fails closed.
    let server = H2Server::start(files.clone(), Mode::Normal, Duration::ZERO);
    let locator = HttpLocator::new()
        .with_http2(true)
        .with_max_response_bytes(1024);
    let err = locator
        .fetch(&server.url("slab.bin"))
        .expect_err("Content-Length over cap must fail");
    assert!(
        err.to_string().contains("exceeds limit 1024 bytes"),
        "unexpected error: {err}"
    );

    // Streamed body over the cap with no Content-Length fails closed.
    let server = H2Server::start(files.clone(), Mode::OmitContentLength, Duration::ZERO);
    let err = locator
        .fetch(&server.url("slab.bin"))
        .expect_err("oversize body must fail");
    assert!(
        err.to_string().contains("exceeds limit 1024 bytes"),
        "unexpected error: {err}"
    );

    // 206 body longer than the requested range fails closed.
    let server = H2Server::start(files.clone(), Mode::OverdeliverRange, Duration::ZERO);
    let err = locator
        .fetch_range(&server.url("slab.bin"), 0, 100)
        .expect_err("over-delivering 206 must fail");
    assert!(
        err.to_string().contains("exceeds limit 100 bytes"),
        "unexpected error: {err}"
    );

    // 206 declaring a Content-Length longer than the requested range
    // fails closed.
    let server = H2Server::start(files.clone(), Mode::OverlongContentLength, Duration::ZERO);
    let err = locator
        .fetch_range(&server.url("slab.bin"), 0, 100)
        .expect_err("over-long 206 Content-Length must fail");
    assert!(
        err.to_string().contains("exceeds limit 100 bytes"),
        "unexpected error: {err}"
    );

    // A single header line over the 16 KiB cap fails closed.
    let server = H2Server::start(files.clone(), Mode::OversizeHeaderLine, Duration::ZERO);
    let err = locator
        .fetch(&server.url("slab.bin"))
        .expect_err("oversize header line must fail");
    assert!(
        err.to_string().contains("header line exceeds 16384 bytes"),
        "unexpected error: {err}"
    );

    // A total header block over the 64 KiB cap fails closed.
    let server = H2Server::start(files.clone(), Mode::OversizeHeaders, Duration::ZERO);
    assert!(locator.fetch(&server.url("slab.bin")).is_err());
}

#[test]
fn http2_truncated_and_reset_bodies_fail_closed() {
    let body = payload(4096);
    let files = files_with("slab.bin", body);
    let locator = HttpLocator::new().with_http2(true);

    let server = H2Server::start(files.clone(), Mode::TruncateBody, Duration::ZERO);
    match locator.fetch(&server.url("slab.bin")) {
        Err(LocatorError::Io(e)) => {
            // h2 enforces the declared Content-Length at the stream
            // layer (a library RST_STREAM); the transport's own
            // post-stream length check backs it up.
            assert!(
                e.to_string().contains("HTTP/2") || e.to_string().contains("truncated"),
                "error: {e}"
            );
        }
        other => panic!("expected truncated-body error, got {other:?}"),
    }

    let server = H2Server::start(files, Mode::ResetMidBody, Duration::ZERO);
    assert!(
        locator.fetch(&server.url("slab.bin")).is_err(),
        "a stream reset mid-body must surface as an error"
    );
}

#[test]
fn http2_reconnects_after_without_goaway_connection_close() {
    let body = payload(4096);
    let server = H2Server::start(
        files_with("slab.bin", body.clone()),
        Mode::CloseAfterFirstResponse,
        Duration::ZERO,
    );
    let locator = HttpLocator::new().with_http2(true);
    let uri = server.url("slab.bin");
    assert_eq!(
        locator.fetch_range(&uri, 0, 16).expect("first"),
        &body[0..16]
    );
    // Let the server finish its 100 ms flush window and drop the
    // connection; the pooled connection is then dead and the second
    // request must transparently reconnect.
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        locator.fetch_range(&uri, 32, 16).expect("second"),
        &body[32..48]
    );
    assert_eq!(server.state().connections(), 2);
}

#[test]
fn http2_against_an_http11_server_fails_closed() {
    // A plain HTTP/1.1 server that answers the h2c preface with a 400
    // and closes: the HTTP/2 transport must report an error rather
    // than mis-parse an HTTP/1.1 response (no silent downgrade for
    // cleartext `http://`).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    listener.set_nonblocking(true).expect("nonblocking");
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        while !thread_stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut buf = [0u8; 256];
                    let _ = std::io::Read::read(&mut socket, &mut buf);
                    let _ = std::io::Write::write_all(
                        &mut socket,
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    let locator = HttpLocator::new()
        .with_http2(true)
        .with_timeout(Duration::from_secs(5));
    let uri = format!("http://{addr}/slab.bin");
    assert!(
        locator.fetch_range(&uri, 0, 16).is_err(),
        "an HTTP/1.1-only cleartext server must fail over h2c"
    );
    stop.store(true, Ordering::Release);
    let _ = handle.join();
}

/// A request built through the crate-internal signing seam still
/// reaches the server with its extra headers when HTTP/2 is enabled
/// (`s3-auth` feature).
#[cfg(feature = "s3-auth")]
#[test]
fn http2_signed_s3_range_request_carries_headers() {
    use limnifs_core::s3_locator::S3Locator;

    let body = payload(8192);
    let server = H2Server::start(
        files_with("bucket/key.bin", body.clone()),
        Mode::Normal,
        Duration::ZERO,
    );
    let inner = HttpLocator::new().with_http2(true);
    // Point the S3 endpoint at the local server; explicit credentials
    // so the test never reads the process environment.
    let endpoint = format!("http://{}", server.addr);
    let s3 = S3Locator::with_credentials_and_locator(
        limnifs_core::sigv4::Credentials::new("AKIAEXAMPLE", "secret"),
        "us-east-1",
        endpoint,
        inner,
    );
    let got = s3
        .fetch_range("s3://bucket/key.bin", 100, 64)
        .expect("signed range fetch over HTTP/2");
    assert_eq!(got, &body[100..164]);
    let names = server.state().header_names();
    assert!(
        names.iter().any(|n| n == "authorization"),
        "headers: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "x-amz-date"),
        "headers: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "x-amz-content-sha256"),
        "headers: {names:?}"
    );
    assert!(names.contains(&"range".to_owned()), "headers: {names:?}");
    assert_eq!(server.state().connections(), 1);
}

// -------------------- end-to-end manifest-only read --------------------

fn half_redundant(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len + 64);
    while out.len() < len {
        let mut block = [0u8; 32];
        for word in block.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            word.copy_from_slice(&state.to_le_bytes());
        }
        out.extend_from_slice(&block);
        out.extend_from_slice(&block);
    }
    out.truncate(len);
    out
}

#[test]
fn http2_manifest_only_read_multiplexes_prefetch_on_one_connection() {
    use limnifs_write::{write_directory_with_config, WriteConfig};

    let dir = tempfile::tempdir().expect("tempdir");
    let source = half_redundant(3072 * 1024);
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).expect("create src");
    std::fs::write(src.join("remote.bin"), &source).expect("write source");

    let mut config = WriteConfig::default_v0_1();
    config.dictionaries.enabled = false;
    config.defaults.text_codec = "zstd".into();
    config.defaults.binary_codec = "zstd".into();
    config.tournament.codecs = vec!["zstd".into()];
    config.chunking.min_chunk_size = 512 * 1024;
    config.chunking.avg_chunk_size = 768 * 1024;
    config.chunking.max_chunk_size = 1024 * 1024;
    let artifact = write_directory_with_config(&src, &config).expect("write fixture");
    assert!(!artifact.slabs.is_empty(), "fixture must produce a slab");

    // Start the server first so the manifest can embed its ephemeral
    // loopback port: it serves by request path, so starting it before
    // rewriting the slab locators is fine.
    let mut served_files: HashMap<String, Vec<u8>> = HashMap::new();
    for slab in &artifact.slabs {
        let name = local_sidecar_name(&slab.locator).expect("sidecar name");
        served_files.insert(format!("slabs/{name}"), slab.bytes.clone());
    }
    let server = H2Server::start(served_files, Mode::Normal, Duration::from_millis(25));
    let prefix = format!("http://{}/slabs", server.addr);
    let (exported, _root) = limnifs_write::rewrite_with_slab_uri_prefix(&artifact.bytes, &prefix)
        .expect("rewrite slab locators");
    let remote_dir = dir.path().join("remote");
    std::fs::create_dir_all(&remote_dir).expect("create remote dir");
    let manifest_path = remote_dir.join("image.lim");
    std::fs::write(&manifest_path, &exported).expect("write manifest");
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = local_sidecar_name(&sidecar.locator).expect("metadata sidecar name");
        std::fs::write(remote_dir.join(name), &sidecar.bytes).expect("write metadata sidecar");
    }

    let mut budget = RemoteFetchBudget::default();
    budget.remote_prefetch_frames = 64;
    budget.prefetch_concurrency = 4;
    let locator = Arc::new(HttpLocator::new().with_http2(true));
    let reader = ImageReader::open_manifest_only_with_locator(
        &manifest_path,
        ReadConfig::default(),
        budget,
        &RemoteLocatorEndpoints::default(),
        locator,
    )
    .expect("open manifest-only image over HTTP/2");
    let file = reader.file("/remote.bin").expect("file resolves");
    let mut got = Vec::with_capacity(source.len());
    let mut buf = vec![0u8; 8192];
    let mut offset = 0u64;
    loop {
        let n = file.read_at(offset, &mut buf).expect("windowed read");
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        offset += n as u64;
    }
    assert_eq!(got.len(), source.len());
    assert!(got == source, "read bytes must match the fixture");
    assert_eq!(
        server.state().connections(),
        1,
        "prefetch must multiplex over the one HTTP/2 connection"
    );
    assert!(
        server.state().requests() >= 3,
        "expected multiple ranged fetches, got {}",
        server.state().requests()
    );
    assert!(
        server.state().peak_streams() >= 2,
        "expected concurrent streams, peak was {}",
        server.state().peak_streams()
    );
    assert!(
        server
            .state()
            .paths()
            .iter()
            .all(|path| path.starts_with("slabs/")),
        "paths: {:?}",
        server.state().paths()
    );
    let before = server.state().requests();
    // Re-reading after the prefetch warmed the caches issues no more
    // network requests.
    let _ = file.read_at(0, &mut buf).expect("cached re-read");
    assert_eq!(server.state().requests(), before);
}

// -------------------- TLS: ALPN h2 and HTTP/1.1 fallback --------------------

#[cfg(feature = "http2-tls")]
fn self_signed_server_config(alpn: Vec<Vec<u8>>) -> (Vec<u8>, Arc<rustls::ServerConfig>) {
    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("cert params");
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
            std::net::Ipv4Addr::LOCALHOST,
        )));
    let key_pair = rcgen::KeyPair::generate().expect("key pair");
    let cert = params.self_signed(&key_pair).expect("self-signed cert");
    let key =
        rustls::pki_types::PrivateKeyDer::try_from(key_pair.serialize_der()).expect("PKCS#8 key");
    let der = cert.der().to_vec();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("default protocol versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert.der().clone()], key)
    .expect("server config");
    config.alpn_protocols = alpn;
    (der, Arc::new(config))
}

#[cfg(feature = "http2-tls")]
#[test]
fn http2_tls_alpn_h2_fetch_works() {
    let body = payload(128 * 1024);
    let (der, server_config) = self_signed_server_config(vec![b"h2".to_vec()]);
    let server = H2Server::start_tls(
        files_with("slab.bin", body.clone()),
        Mode::Normal,
        Duration::ZERO,
        server_config,
    );
    let locator = HttpLocator::with_root_store(vec![der])
        .expect("root store")
        .with_http2(true);
    let uri = server.https_url("slab.bin");
    assert_eq!(
        locator.fetch_range(&uri, 100, 200).expect("https h2 range"),
        &body[100..300]
    );
    assert_eq!(locator.fetch(&uri).expect("https h2 full"), body);
    assert_eq!(server.state().connections(), 1);
    assert_eq!(
        server.state().alpn.lock().expect("alpn").as_slice(),
        ["h2".to_owned()],
        "the connection must negotiate ALPN h2"
    );
}

#[cfg(feature = "http2-tls")]
#[test]
fn http2_tls_http11_only_server_falls_back_to_http1() {
    use std::io::{BufRead, BufReader, Write};

    let body = payload(8192);
    let (der, server_config) = self_signed_server_config(vec![b"http/1.1".to_vec()]);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accepts = Arc::new(AtomicU64::new(0));
    let thread_accepts = Arc::clone(&accepts);
    let thread_body = body.clone();
    let handle = std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((socket, _)) = listener.accept() else {
                return;
            };
            thread_accepts.fetch_add(1, Ordering::AcqRel);
            let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&server_config)) else {
                return;
            };
            let mut stream = rustls::StreamOwned::new(conn, socket);
            let mut reader = BufReader::new(&mut stream);
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                // First connection: the HTTP/2 probe saw ALPN
                // `http/1.1` and closed before sending a request.
                continue;
            }
            let mut range: Option<(usize, usize)> = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    break;
                }
                if let Some(value) = trimmed.strip_prefix("Range:") {
                    if let Some(rest) = value.trim().strip_prefix("bytes=") {
                        if let Some((s, e)) = rest.split_once('-') {
                            let start = s.parse::<usize>().unwrap_or(0);
                            let end = e.parse::<usize>().unwrap_or(thread_body.len());
                            range = Some((start, end));
                        }
                    }
                }
            }
            let stream = &mut **reader.get_mut();
            let (status, chunk) = match range {
                Some((start, end)) if start < thread_body.len() => {
                    let end = end.min(thread_body.len().saturating_sub(1));
                    (206, &thread_body[start..=end])
                }
                _ => (200, &thread_body[..]),
            };
            let header = format!(
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                chunk.len()
            );
            let _ = stream.write_all(header.as_bytes());
            let _ = stream.write_all(chunk);
            let _ = stream.flush();
            stream.conn.send_close_notify();
            let _ = stream.flush();
        }
    });

    let locator = HttpLocator::with_root_store(vec![der])
        .expect("root store")
        .with_http2(true);
    let uri = format!("https://127.0.0.1:{}/slab.bin", addr.port());
    let got = locator
        .fetch_range(&uri, 100, 64)
        .expect("HTTP/1.1 fallback after ALPN mismatch");
    assert_eq!(got, &body[100..164]);
    assert_eq!(
        accepts.load(Ordering::Acquire),
        2,
        "one ALPN-mismatch probe + one HTTP/1.1 fallback connection"
    );
    let _ = handle.join();
}
