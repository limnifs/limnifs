//! Built-in read-only WebDAV server — the macFUSE-free path.
//!
//! `limni serve <image>` exposes a `.lim` image over WebDAV on
//! localhost (loopback by default) using only `std::net`. Any OS
//! WebDAV client can mount the URL without a kernel extension or FUSE
//! driver: `mount_webdav` / Finder on macOS, Explorer / `net use` on
//! Windows, davfs2 or GVfs on Linux. The server process itself never
//! spawns a helper or calls a mount API — mounting is the user's
//! operating-system client talking HTTP to the loopback listener.
//!
//! ## Protocol surface
//!
//! | Method | Result |
//! |---|---|
//! | `OPTIONS` | `200`, `DAV: 1`, `Allow: OPTIONS, GET, HEAD, PROPFIND` |
//! | `PROPFIND` | `207 Multi-Status` (`Depth: 0` or `1`; deeper requests are answered at depth 1) |
//! | `GET` / `HEAD` | file bytes with `ETag`, `Last-Modified`, `Accept-Ranges: bytes`, single `Range` → `206`; directories render an HTML index |
//! | everything else | `405 Method Not Allowed` with `Allow` (the image is read-only) |
//!
//! Paths are percent-decoded, validated per component, and `..` is
//! rejected — request paths can never escape the image. There is no
//! authentication: the default bind is loopback only; binding a
//! non-loopback address exposes the image to everyone who can reach
//! it.

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::mount_core::{validate_component, MountAttr, MountError, MountFs, NAME_MAX};

/// Largest request head (request line + headers) accepted.
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Largest request body drained before responding (PROPFIND XML).
const MAX_BODY_BYTES: usize = 64 * 1024;
/// Idle timeout for reading a request and writing its response.
const IO_TIMEOUT: Duration = Duration::from_secs(20);

/// Methods this server accepts; advertised in `Allow`.
pub const ALLOWED_METHODS: &str = "OPTIONS, GET, HEAD, PROPFIND";

/// Parsed HTTP request handed to [`WebDav::handle`]. Header names are
/// lowercase.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl Request {
    /// Build a request with no headers.
    #[must_use]
    pub fn new(method: &str, target: &str) -> Self {
        Self {
            method: method.to_ascii_uppercase(),
            target: target.to_owned(),
            headers: Vec::new(),
        }
    }

    /// Builder-style header append (name is lowercased).
    #[must_use]
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers
            .push((name.to_ascii_lowercase(), value.trim().to_owned()));
        self
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// HTTP response produced by [`WebDav::handle`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub(crate) fn new(status: u16, content_type: Option<&str>, body: Vec<u8>) -> Self {
        let mut headers = Vec::new();
        if let Some(content_type) = content_type {
            headers.push(("Content-Type".to_owned(), content_type.to_owned()));
        }
        Self {
            status,
            headers,
            body,
        }
    }

    pub(crate) fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_owned(), value.into()));
        self
    }

    pub(crate) fn header_value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Read-only WebDAV view over a [`MountFs`].
pub struct WebDav {
    fs: MountFs,
}

impl WebDav {
    /// Wrap a mount adapter.
    #[must_use]
    pub const fn new(fs: MountFs) -> Self {
        Self { fs }
    }

    /// Answer one request. Pure with respect to the network — unit
    /// tests drive this directly.
    #[must_use]
    pub fn handle(&self, request: &Request) -> Response {
        match request.method.as_str() {
            "OPTIONS" => Response::new(200, None, Vec::new())
                .header("DAV", "1")
                .header("MS-Author-Via", "DAV")
                .header("Allow", ALLOWED_METHODS)
                .header("Content-Length", "0"),
            "PROPFIND" => self.handle_propfind(request),
            "GET" | "HEAD" => {
                let is_head = request.method == "HEAD";
                self.handle_get(request, is_head)
            }
            _ => self.method_not_allowed(&request.method),
        }
    }

    fn method_not_allowed(&self, _method: &str) -> Response {
        Response::new(
            405,
            Some("text/plain; charset=utf-8"),
            b"405 Method Not Allowed\n".to_vec(),
        )
        .header("Allow", ALLOWED_METHODS)
    }

    fn handle_propfind(&self, request: &Request) -> Response {
        let Some(components) = decode_target(&request.target) else {
            return error_response(400);
        };
        let attr = match self.resolve(&components) {
            Ok(attr) => attr,
            Err(error) => return mount_error_response(&error),
        };
        let depth = match request.header("depth") {
            Some(value) if value.trim() == "0" => 0u8,
            // RFC 4918 defaults to infinity; we cap every deeper request
            // at depth 1 (the listing of the resource itself).
            _ => 1u8,
        };
        let mut body = String::from(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
        );
        push_prop_response(&mut body, &components, &attr);
        if depth == 1 && attr.is_dir() {
            match self.fs.readdir(attr.ino) {
                Ok(children) => {
                    for child in children {
                        let Ok(child_attr) = self.fs.getattr(child.ino) else {
                            continue;
                        };
                        let mut child_components = components.clone();
                        child_components.push(child.name);
                        push_prop_response(&mut body, &child_components, &child_attr);
                    }
                }
                Err(error) => return mount_error_response(&error),
            }
        }
        body.push_str("</D:multistatus>\n");
        Response::new(
            207,
            Some("application/xml; charset=utf-8"),
            body.into_bytes(),
        )
    }

    fn handle_get(&self, request: &Request, is_head: bool) -> Response {
        let Some(components) = decode_target(&request.target) else {
            return error_response(400);
        };
        let attr = match self.resolve(&components) {
            Ok(attr) => attr,
            Err(error) => return mount_error_response(&error),
        };
        let response = if attr.is_dir() {
            self.directory_index(&components, &attr)
        } else {
            self.file_response(&components, &attr, request.header("range"))
        };
        if is_head {
            let length = response.body.len();
            let mut head = response;
            head.body = Vec::new();
            if head.header_value("Content-Length").is_none() {
                head = head.header("Content-Length", length.to_string());
            }
            return head;
        }
        response
    }

    fn directory_index(&self, components: &[String], attr: &MountAttr) -> Response {
        let title = escape_xml(&display_path(components));
        let mut html = format!(
            "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>Index of {title}</title></head>\n<body><h1>Index of {title}</h1>\n<ul>\n"
        );
        if !components.is_empty() {
            let parent = &components[..components.len() - 1];
            html.push_str(&format!(
                "<li><a href=\"{}\">../</a></li>\n",
                escape_xml(&href_for(parent, true))
            ));
        }
        if let Ok(children) = self.fs.readdir(attr.ino) {
            for child in children {
                let Ok(child_attr) = self.fs.getattr(child.ino) else {
                    continue;
                };
                let mut child_components = components.to_vec();
                child_components.push(child.name.clone());
                let href = href_for(&child_components, child_attr.is_dir());
                let label = escape_xml(&child.name);
                let slash = if child_attr.is_dir() { "/" } else { "" };
                html.push_str(&format!(
                    "<li><a href=\"{}\">{label}{slash}</a></li>\n",
                    escape_xml(&href)
                ));
            }
        }
        html.push_str("</ul></body></html>\n");
        let body = html.into_bytes();
        Response::new(200, Some("text/html; charset=utf-8"), body)
            .header("Last-Modified", http_date(attr.mtime_ns))
            .header("ETag", etag_for(attr))
    }

    fn file_response(
        &self,
        components: &[String],
        attr: &MountAttr,
        range: Option<&str>,
    ) -> Response {
        let name = components.last().map_or("", String::as_str);
        let content_type = content_type_for(name);
        let last_modified = http_date(attr.mtime_ns);
        let etag = etag_for(attr);
        let total = attr.size;

        if let Some(range) = range.and_then(|value| parse_range(value, total)) {
            return match range {
                RangeSpec::Satisfiable { start, end } => {
                    let length = usize::try_from(end - start + 1).unwrap_or(usize::MAX);
                    match self.fs.read(attr.ino, start, length) {
                        Ok(data) => {
                            let body_len = data.len();
                            Response::new(206, Some(content_type), data)
                                .header("Content-Range", format!("bytes {start}-{end}/{total}"))
                                .header("Content-Length", body_len.to_string())
                                .header("Accept-Ranges", "bytes")
                                .header("Last-Modified", last_modified)
                                .header("ETag", etag)
                        }
                        Err(error) => mount_error_response(&error),
                    }
                }
                RangeSpec::Unsatisfiable => Response::new(
                    416,
                    Some("text/plain; charset=utf-8"),
                    b"416 Range Not Satisfiable\n".to_vec(),
                )
                .header("Content-Range", format!("bytes */{total}")),
            };
        }

        let length = usize::try_from(total).unwrap_or(usize::MAX);
        match self.fs.read(attr.ino, 0, length) {
            Ok(data) => {
                let body_len = data.len();
                Response::new(200, Some(content_type), data)
                    .header("Content-Length", body_len.to_string())
                    .header("Accept-Ranges", "bytes")
                    .header("Last-Modified", last_modified)
                    .header("ETag", etag)
            }
            Err(error) => mount_error_response(&error),
        }
    }

    fn resolve(&self, components: &[String]) -> Result<MountAttr, MountError> {
        let mut current = self.fs.root();
        for component in components {
            current = self.fs.lookup(current, component)?.ino;
        }
        self.fs.getattr(current)
    }
}

/// The HTTP surface served by `limni serve`: the read-only WebDAV
/// view of the image, optionally plus the content-addressed cache
/// endpoint (#695) on `/cas/...`.
pub struct Server {
    webdav: Arc<WebDav>,
    cas: Option<Arc<crate::cas::CasHttp>>,
}

impl Server {
    /// A WebDAV-only server (the default `limni serve`).
    #[must_use]
    pub fn new(webdav: Arc<WebDav>) -> Self {
        Self { webdav, cas: None }
    }

    /// Attach the content-addressed cache endpoint.
    #[must_use]
    pub fn with_cas(mut self, cas: Arc<crate::cas::CasHttp>) -> Self {
        self.cas = Some(cas);
        self
    }

    /// The attached CAS endpoint, if any.
    #[must_use]
    pub fn cas(&self) -> Option<&Arc<crate::cas::CasHttp>> {
        self.cas.as_ref()
    }
}

/// Serve `webdav` on `listener` until `shutdown` is set. Each
/// connection handles one request and closes with `Connection:
/// close`, so a slow client cannot pin the accept loop.
///
/// # Errors
///
/// Returns the listener's fatal I/O error, if any. Per-connection
/// errors are contained to that connection.
pub fn serve(
    listener: &TcpListener,
    webdav: Arc<WebDav>,
    shutdown: &AtomicBool,
) -> std::io::Result<()> {
    serve_server(listener, Arc::new(Server::new(webdav)), shutdown)
}

/// Serve a [`Server`] (WebDAV plus optional CAS) on `listener` until
/// `shutdown` is set.
///
/// # Errors
///
/// Returns the listener's fatal I/O error, if any. Per-connection
/// errors are contained to that connection.
pub fn serve_server(
    listener: &TcpListener,
    server: Arc<Server>,
    shutdown: &AtomicBool,
) -> std::io::Result<()> {
    listener.set_nonblocking(true)?;
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        match listener.accept() {
            Ok((stream, _peer)) => {
                let server = Arc::clone(&server);
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, &server);
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Accept connections forever on `listener`. Used by `limni serve`.
///
/// # Errors
///
/// Returns the listener's fatal I/O error, if any.
pub fn serve_forever(listener: &TcpListener, webdav: Arc<WebDav>) -> std::io::Result<()> {
    let shutdown = AtomicBool::new(false);
    serve(listener, webdav, &shutdown)
}

/// Accept connections forever on `listener` for a [`Server`] (WebDAV
/// plus optional CAS).
///
/// # Errors
///
/// Returns the listener's fatal I/O error, if any.
pub fn serve_server_forever(listener: &TcpListener, server: Arc<Server>) -> std::io::Result<()> {
    let shutdown = AtomicBool::new(false);
    serve_server(listener, server, &shutdown)
}

fn handle_connection(mut stream: TcpStream, server: &Server) -> std::io::Result<()> {
    // Accepted sockets can inherit non-blocking mode from some
    // platforms' accept(); force blocking mode with bounded timeouts.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let Some((request, leftover)) = read_request(&mut stream)? else {
        return Ok(());
    };
    if let Some(cas) = server.cas() {
        if crate::cas::is_cas_request(&request.target) {
            return cas.handle_connection(&mut stream, &request, &leftover);
        }
    }
    drain_body(&mut stream, &request, &leftover);
    let is_head = request.method == "HEAD";
    let response = server.webdav.handle(&request);
    write_response(&mut stream, &response, is_head)
}

/// Read a request head (request line + headers) from `stream` and
/// return it together with any body bytes that arrived in the same
/// read.
fn read_request(stream: &mut TcpStream) -> std::io::Result<Option<(Request, Vec<u8>)>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Ok(None);
        }
        let n = match stream.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(n) => n,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let leftover = buf[header_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let Some(request_line) = lines.next() else {
        return Ok(None);
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return Ok(Some((Request::new("", ""), Vec::new())));
    };
    if !version.starts_with("HTTP/1.") {
        return Ok(Some((Request::new("", ""), Vec::new())));
    }
    let mut request = Request {
        method: method.to_ascii_uppercase(),
        target: target.to_owned(),
        headers: Vec::new(),
    };
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        request
            .headers
            .push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok(Some((request, leftover)))
}

/// Drain a bounded WebDAV request body (PROPFIND XML) so the response
/// is not lost to a TCP reset on close.
fn drain_body(stream: &mut TcpStream, request: &Request, leftover: &[u8]) {
    let Some(length) = request
        .header("content-length")
        .and_then(|value| value.parse::<usize>().ok())
    else {
        return;
    };
    if length > MAX_BODY_BYTES {
        return;
    }
    let mut remaining = length.saturating_sub(leftover.len());
    let mut chunk = [0u8; 4096];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => remaining -= n,
            Err(_) => break,
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Write a response's status line and headers and flush. Used by
/// streaming handlers (the CAS endpoint's file-body `GET`) that write
/// the body themselves after the head.
pub(crate) fn write_head(stream: &mut TcpStream, response: &Response) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(256);
    let reason = reason_phrase(response.status);
    out.extend_from_slice(format!("HTTP/1.1 {} {reason}\r\n", response.status).as_bytes());
    out.extend_from_slice(b"Server: limni\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    let mut has_length = false;
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("Content-Length") {
            has_length = true;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !has_length {
        out.extend_from_slice(format!("Content-Length: {}\r\n", response.body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    stream.write_all(&out)?;
    stream.flush()
}

pub(crate) fn write_response(
    stream: &mut TcpStream,
    response: &Response,
    is_head: bool,
) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(256 + if is_head { 0 } else { response.body.len() });
    let reason = reason_phrase(response.status);
    out.extend_from_slice(format!("HTTP/1.1 {} {reason}\r\n", response.status).as_bytes());
    out.extend_from_slice(b"Server: limni\r\n");
    out.extend_from_slice(b"Connection: close\r\n");
    let mut has_length = false;
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("Content-Length") {
            has_length = true;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !has_length {
        out.extend_from_slice(format!("Content-Length: {}\r\n", response.body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    if !is_head {
        out.extend_from_slice(&response.body);
    }
    stream.write_all(&out)?;
    stream.flush()
}

pub(crate) fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        206 => "Partial Content",
        207 => "Multi-Status",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        507 => "Insufficient Storage",
        _ => "OK",
    }
}

fn error_response(status: u16) -> Response {
    Response::new(
        status,
        Some("text/plain; charset=utf-8"),
        format!("{status} {}\n", reason_phrase(status)).into_bytes(),
    )
}

fn mount_error_response(error: &MountError) -> Response {
    match error {
        MountError::NotFound | MountError::NoXattr | MountError::NotDirectory => {
            error_response(404)
        }
        MountError::InvalidInput | MountError::NameTooLong => error_response(400),
        MountError::IsDirectory => error_response(403),
        MountError::Io(_) => error_response(500),
    }
}

/// Percent-decode a request target into validated path components
/// relative to the image root. Rejects malformed escapes, non-UTF-8
/// names, NUL, embedded separators (`%2F`), over-long names and `..`.
fn decode_target(target: &str) -> Option<Vec<String>> {
    let path = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        rest.find('/').map_or("/", |index| &rest[index..])
    } else {
        target
    };
    let path = path.split(['?', '#']).next().unwrap_or("");
    if !path.starts_with('/') {
        return None;
    }
    let mut components = Vec::new();
    for raw in path.split('/') {
        if raw.is_empty() {
            continue;
        }
        let decoded = percent_decode(raw)?;
        if decoded.is_empty() || decoded == "." {
            continue;
        }
        if decoded == ".." || decoded.len() > NAME_MAX {
            return None;
        }
        validate_component(&decoded).ok()?;
        components.push(decoded);
    }
    Some(components)
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hi = hex_value(*bytes.get(i + 1)?)?;
                let lo = hex_value(*bytes.get(i + 2)?)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_encode(component: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(component.len());
    for &byte in component.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

fn href_for(components: &[String], is_dir: bool) -> String {
    if components.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::new();
    for component in components {
        out.push('/');
        out.push_str(&percent_encode(component));
    }
    if is_dir {
        out.push('/');
    }
    out
}

fn display_path(components: &[String]) -> String {
    if components.is_empty() {
        "/".to_owned()
    } else {
        let mut out = String::new();
        for component in components {
            out.push('/');
            out.push_str(component);
        }
        out
    }
}

fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn etag_for(attr: &MountAttr) -> String {
    format!("\"{:x}-{:x}-{:x}\"", attr.ino, attr.size, attr.mtime_ns)
}

fn content_type_for(name: &str) -> &'static str {
    let extension = name
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase());
    match extension.as_deref() {
        Some("txt" | "md" | "log") => "text/plain; charset=utf-8",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("pdf") => "application/pdf",
        _ => "application/octet-stream",
    }
}

/// One parsed `Range: bytes=...` request against a resource of `total`
/// bytes. `None` from [`parse_range`] means "ignore the header"
/// (malformed or multi-range → serve the full representation).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) enum RangeSpec {
    Satisfiable { start: u64, end: u64 },
    Unsatisfiable,
}

pub(crate) fn parse_range(header: &str, total: u64) -> Option<RangeSpec> {
    let spec = header.trim().strip_prefix("bytes=")?;
    if spec.contains(',') {
        return None; // multi-range: serve the whole file
    }
    let (first, last) = spec.split_once('-')?;
    let first = first.trim();
    let last = last.trim();
    if first.is_empty() {
        // Suffix range: last N bytes.
        let suffix: u64 = last.parse().ok()?;
        if suffix == 0 || total == 0 {
            return Some(RangeSpec::Unsatisfiable);
        }
        let start = total.saturating_sub(suffix);
        return Some(RangeSpec::Satisfiable {
            start,
            end: total - 1,
        });
    }
    let start: u64 = first.parse().ok()?;
    if start >= total {
        return Some(RangeSpec::Unsatisfiable);
    }
    let end = if last.is_empty() {
        total - 1
    } else {
        let end: u64 = last.parse().ok()?;
        if end < start {
            return None; // syntactically invalid range: ignore
        }
        end.min(total - 1)
    };
    Some(RangeSpec::Satisfiable { start, end })
}

/// IMF-fixdate HTTP date for a Unix-nanosecond timestamp
/// (`Tue, 14 Nov 2023 22:13:20 GMT`).
#[must_use]
pub fn http_date(mtime_ns: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = mtime_ns / 1_000_000_000;
    let days = secs / 86_400;
    let second_of_day = secs % 86_400;
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;

    // Civil-from-days (Howard Hinnant), days since 1970-01-01.
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    // 1970-01-01 was a Thursday (index 4).
    let weekday = (days + 4) % 7;

    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday as usize],
        day,
        MONTHS[(month - 1) as usize],
        year,
        hour,
        minute,
        second
    )
}

fn push_prop_response(body: &mut String, components: &[String], attr: &MountAttr) {
    let href = escape_xml(&href_for(components, attr.is_dir()));
    let displayname = escape_xml(components.last().map_or("/", String::as_str));
    body.push_str("<D:response>\n");
    body.push_str(&format!("<D:href>{href}</D:href>\n"));
    body.push_str("<D:propstat>\n<D:prop>\n");
    body.push_str(&format!("<D:displayname>{displayname}</D:displayname>\n"));
    if attr.is_dir() {
        body.push_str("<D:resourcetype><D:collection/></D:resourcetype>\n");
    } else {
        body.push_str("<D:resourcetype/>\n");
        body.push_str(&format!(
            "<D:getcontentlength>{}</D:getcontentlength>\n",
            attr.size
        ));
    }
    let name = components.last().map_or("", String::as_str);
    if !attr.is_dir() {
        body.push_str(&format!(
            "<D:getcontenttype>{}</D:getcontenttype>\n",
            content_type_for(name)
        ));
    }
    body.push_str(&format!(
        "<D:getlastmodified>{}</D:getlastmodified>\n",
        http_date(attr.mtime_ns)
    ));
    body.push_str(&format!(
        "<D:getetag>{}</D:getetag>\n",
        escape_xml(&etag_for(attr))
    ));
    body.push_str("</D:prop>\n<D:status>HTTP/1.1 200 OK</D:status>\n</D:propstat>\n");
    body.push_str("</D:response>\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::{build_fixture, A_TEXT, B_TEXT, LINK_TARGET, MTIME_NS};
    use crate::vfs::Vfs;
    use std::net::TcpListener;

    fn webdav() -> (WebDav, crate::test_fixture::Fixture) {
        let fixture = build_fixture("webdav");
        let vfs = Vfs::open(&fixture.image).expect("open image");
        (WebDav::new(MountFs::new(vfs)), fixture)
    }

    fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
        response.header_value(name)
    }

    #[test]
    fn options_advertises_class_one_read_only_dav() {
        let (dav, _fixture) = webdav();
        let response = dav.handle(&Request::new("OPTIONS", "/"));
        assert_eq!(response.status, 200);
        assert_eq!(header(&response, "DAV"), Some("1"));
        assert_eq!(header(&response, "Allow"), Some(ALLOWED_METHODS));
        assert_eq!(header(&response, "MS-Author-Via"), Some("DAV"));
        assert!(response.body.is_empty());
    }

    #[test]
    fn mutating_and_locking_methods_are_refused() {
        let (dav, _fixture) = webdav();
        for method in [
            "PUT",
            "DELETE",
            "MKCOL",
            "MOVE",
            "COPY",
            "PROPPATCH",
            "LOCK",
            "UNLOCK",
            "POST",
            "PATCH",
        ] {
            let response = dav.handle(&Request::new(method, "/a.txt"));
            assert_eq!(response.status, 405, "method {method}");
            assert_eq!(header(&response, "Allow"), Some(ALLOWED_METHODS));
        }
    }

    #[test]
    fn propfind_depth_one_lists_root_children() {
        let (dav, _fixture) = webdav();
        let request = Request::new("PROPFIND", "/").with_header("Depth", "1");
        let response = dav.handle(&request);
        assert_eq!(response.status, 207);
        assert_eq!(
            header(&response, "Content-Type"),
            Some("application/xml; charset=utf-8")
        );
        let body = String::from_utf8(response.body).expect("utf8 xml");
        assert!(body.contains("<D:multistatus xmlns:D=\"DAV:\">"));
        // Root itself plus all six children.
        assert_eq!(body.matches("<D:response>").count(), 7);
        for href in [
            "<D:href>/</D:href>",
            "<D:href>/a.txt</D:href>",
            "<D:href>/bad%3Aname.txt</D:href>",
            "<D:href>/big.bin</D:href>",
            "<D:href>/emptydir/</D:href>",
            "<D:href>/link</D:href>",
            "<D:href>/sub/</D:href>",
        ] {
            assert!(body.contains(href), "missing {href} in {body}");
        }
        // a.txt properties: non-collection, length 5, content type, mtime.
        assert!(body.contains(
            "<D:href>/a.txt</D:href>\n<D:propstat>\n<D:prop>\n<D:displayname>a.txt</D:displayname>\n<D:resourcetype/>\n<D:getcontentlength>5</D:getcontentlength>"
        ));
        assert!(body.contains("<D:getcontenttype>text/plain; charset=utf-8</D:getcontenttype>"));
        assert!(
            body.contains("<D:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</D:getlastmodified>")
        );
        // Directory gets collection resourcetype and a trailing-slash href.
        assert!(body.contains("<D:href>/sub/</D:href>"));
        assert!(body.contains("<D:resourcetype><D:collection/></D:resourcetype>"));
        assert!(!body.contains("<D:getcontentlength>0</D:getcontentlength>"));
    }

    #[test]
    fn propfind_depth_zero_and_subdirectory() {
        let (dav, _fixture) = webdav();
        let depth0 = dav.handle(&Request::new("PROPFIND", "/a.txt").with_header("Depth", "0"));
        assert_eq!(depth0.status, 207);
        let body = String::from_utf8(depth0.body).expect("utf8");
        assert_eq!(body.matches("<D:response>").count(), 1);
        assert!(body.contains("<D:href>/a.txt</D:href>"));

        // Missing Depth defaults to depth 1 (capped from infinity).
        let sub = dav.handle(&Request::new("PROPFIND", "/sub"));
        let body = String::from_utf8(sub.body).expect("utf8");
        assert_eq!(body.matches("<D:response>").count(), 2);
        assert!(body.contains("<D:href>/sub/</D:href>"));
        assert!(body.contains("<D:href>/sub/b.txt</D:href>"));

        // PROPFIND on a missing resource is 404.
        assert_eq!(
            dav.handle(&Request::new("PROPFIND", "/missing")).status,
            404
        );
    }

    #[test]
    fn propfind_percent_decodes_and_escapes_xml() {
        let (dav, _fixture) = webdav();
        // Space and XML-special names come back percent-encoded in href
        // and escaped in displayname. The fixture has plain names; prove
        // the codecs on an encoded lookup path and on a crafted name.
        assert_eq!(
            dav.handle(&Request::new("PROPFIND", "/a%2etxt")).status,
            207
        );
        assert_eq!(percent_decode("a%20b%26c").as_deref(), Some("a b&c"));
        assert_eq!(percent_decode("bad%2"), None);
        assert_eq!(percent_decode("bad%zz"), None);
        assert_eq!(percent_decode("%ff"), None);
        assert_eq!(
            escape_xml("\"a\" & <b> 'c'"),
            "&quot;a&quot; &amp; &lt;b&gt; &apos;c&apos;"
        );
        assert_eq!(percent_encode("a b&c/d"), "a%20b%26c%2Fd");
        assert_eq!(
            href_for(&["a b".to_owned(), "c".to_owned()], true),
            "/a%20b/c/"
        );
        assert_eq!(href_for(&[], true), "/");
    }

    #[test]
    fn get_and_head_serve_file_content_and_metadata() {
        let (dav, _fixture) = webdav();
        let get = dav.handle(&Request::new("GET", "/a.txt"));
        assert_eq!(get.status, 200);
        assert_eq!(get.body, A_TEXT);
        assert_eq!(header(&get, "Content-Length"), Some("5"));
        assert_eq!(header(&get, "Accept-Ranges"), Some("bytes"));
        assert_eq!(
            header(&get, "Content-Type"),
            Some("text/plain; charset=utf-8")
        );
        assert_eq!(
            header(&get, "Last-Modified"),
            Some("Tue, 14 Nov 2023 22:13:20 GMT")
        );
        assert!(header(&get, "ETag").is_some());

        let head = dav.handle(&Request::new("HEAD", "/a.txt"));
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty());
        assert_eq!(header(&head, "Content-Length"), Some("5"));
        assert_eq!(
            header(&head, "Content-Type"),
            get.header_value("Content-Type")
        );

        let nested = dav.handle(&Request::new("GET", "/sub/b.txt"));
        assert_eq!(nested.status, 200);
        assert_eq!(nested.body, B_TEXT);

        // Slab-backed multi-drop file, and case-exact lookup.
        let big = dav.handle(&Request::new("GET", "/big.bin"));
        assert_eq!(big.status, 200);
        assert_eq!(big.body, crate::test_fixture::big_bytes());
        assert_eq!(
            header(&big, "Content-Type"),
            Some("application/octet-stream")
        );

        // Symlink reads as its target text.
        let link = dav.handle(&Request::new("GET", "/link"));
        assert_eq!(link.status, 200);
        assert_eq!(link.body, LINK_TARGET.as_bytes());
    }

    #[test]
    fn get_range_requests_and_unsatisfiable_ranges() {
        let (dav, _fixture) = webdav();
        let ranged = dav.handle(&Request::new("GET", "/a.txt").with_header("Range", "bytes=1-3"));
        assert_eq!(ranged.status, 206);
        assert_eq!(ranged.body, b"ell");
        assert_eq!(header(&ranged, "Content-Range"), Some("bytes 1-3/5"));
        assert_eq!(header(&ranged, "Content-Length"), Some("3"));

        // Open-ended range clamps at EOF.
        let open = dav.handle(&Request::new("GET", "/a.txt").with_header("Range", "bytes=2-"));
        assert_eq!(open.status, 206);
        assert_eq!(open.body, b"llo");
        assert_eq!(header(&open, "Content-Range"), Some("bytes 2-4/5"));

        // Past-EOF end is clamped.
        let clamped = dav.handle(&Request::new("GET", "/a.txt").with_header("Range", "bytes=3-99"));
        assert_eq!(clamped.status, 206);
        assert_eq!(clamped.body, b"lo");
        assert_eq!(header(&clamped, "Content-Range"), Some("bytes 3-4/5"));

        // Suffix range.
        let suffix = dav.handle(&Request::new("GET", "/a.txt").with_header("Range", "bytes=-2"));
        assert_eq!(suffix.status, 206);
        assert_eq!(suffix.body, b"lo");
        assert_eq!(header(&suffix, "Content-Range"), Some("bytes 3-4/5"));

        // Unsatisfiable: start past EOF, suffix 0, empty file.
        for header_value in ["bytes=5-", "bytes=99-100", "bytes=-0"] {
            let response =
                dav.handle(&Request::new("GET", "/a.txt").with_header("Range", header_value));
            assert_eq!(response.status, 416, "range {header_value}");
            assert_eq!(header(&response, "Content-Range"), Some("bytes */5"));
        }
        // Syntactically invalid or multi-range: ignore the header.
        for header_value in ["bytes=3-1", "bytes=0-1,3-4", "items=0-1", "garbage"] {
            let response =
                dav.handle(&Request::new("GET", "/a.txt").with_header("Range", header_value));
            assert_eq!(response.status, 200, "range {header_value}");
            assert_eq!(response.body, A_TEXT);
        }
        // Suffix larger than the file yields the whole file.
        let whole = dav.handle(&Request::new("GET", "/a.txt").with_header("Range", "bytes=-99"));
        assert_eq!(whole.status, 206);
        assert_eq!(whole.body, A_TEXT);
        assert_eq!(header(&whole, "Content-Range"), Some("bytes 0-4/5"));
    }

    #[test]
    fn get_directory_renders_an_html_index() {
        let (dav, _fixture) = webdav();
        let response = dav.handle(&Request::new("GET", "/sub"));
        assert_eq!(response.status, 200);
        assert_eq!(
            header(&response, "Content-Type"),
            Some("text/html; charset=utf-8")
        );
        let html = String::from_utf8(response.body).expect("utf8 html");
        assert!(html.contains("<a href=\"/sub/b.txt\">b.txt</a>"));
        assert!(html.contains("<a href=\"/\">../</a>"));

        let root = dav.handle(&Request::new("GET", "/"));
        let html = String::from_utf8(root.body).expect("utf8 html");
        assert!(html.contains("<a href=\"/a.txt\">a.txt</a>"));
        assert!(html.contains("<a href=\"/bad%3Aname.txt\">bad:name.txt</a>"));
        assert!(html.contains("<a href=\"/emptydir/\">emptydir/</a>"));
        assert!(html.contains("<a href=\"/sub/\">sub/</a>"));

        // A name needing percent-encoding is reachable by its encoded href.
        let colon = dav.handle(&Request::new("GET", "/bad%3Aname.txt"));
        assert_eq!(colon.status, 200);
        assert_eq!(colon.body, crate::test_fixture::COLON_TEXT);
    }

    #[test]
    fn missing_resources_and_bad_paths() {
        let (dav, _fixture) = webdav();
        assert_eq!(dav.handle(&Request::new("GET", "/nope")).status, 404);
        assert_eq!(dav.handle(&Request::new("HEAD", "/nope")).status, 404);
        assert_eq!(dav.handle(&Request::new("GET", "/sub/nope")).status, 404);
        // A file used as a directory is not found as a path.
        assert_eq!(dav.handle(&Request::new("GET", "/a.txt/b")).status, 404);
        // Traversal, encoded separators and NUL are rejected.
        for target in [
            "/../a.txt",
            "/sub/../../etc/passwd",
            "/a%2Fb",
            "/%2e%2e/a.txt",
            "/a%00b",
            "/%ff",
        ] {
            let response = dav.handle(&Request::new("GET", target));
            assert_eq!(response.status, 400, "target {target}");
        }
        // Absolute-form request targets are accepted.
        assert_eq!(
            dav.handle(&Request::new("GET", "http://127.0.0.1:8080/a.txt"))
                .body,
            A_TEXT
        );
        // Unknown method still 405.
        assert_eq!(dav.handle(&Request::new("BREW", "/")).status, 405);
    }

    #[test]
    fn http_date_formats_imf_fixdate() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(MTIME_NS), "Tue, 14 Nov 2023 22:13:20 GMT");
        assert_eq!(
            http_date(951_782_400 * 1_000_000_000),
            "Tue, 29 Feb 2000 00:00:00 GMT"
        );
        // End-of-year rollover.
        assert_eq!(
            http_date(1_704_067_199 * 1_000_000_000),
            "Sun, 31 Dec 2023 23:59:59 GMT"
        );
        assert_eq!(
            http_date(1_704_067_200 * 1_000_000_000),
            "Mon, 01 Jan 2024 00:00:00 GMT"
        );
    }

    #[test]
    fn content_types_by_extension() {
        assert_eq!(content_type_for("a.txt"), "text/plain; charset=utf-8");
        assert_eq!(content_type_for("index.HTML"), "text/html; charset=utf-8");
        assert_eq!(content_type_for("data.json"), "application/json");
        assert_eq!(content_type_for("image.PNG"), "image/png");
        assert_eq!(content_type_for("blob.bin"), "application/octet-stream");
        assert_eq!(content_type_for("noext"), "application/octet-stream");
    }

    /// End-to-end through a real loopback socket: OPTIONS → PROPFIND →
    /// GET → HEAD → refused PUT, one request per connection.
    #[test]
    fn loopback_socket_round_trip() {
        let (dav, _fixture) = webdav();
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let shutdown = Arc::new(AtomicBool::new(false));
        let server_shutdown = Arc::clone(&shutdown);
        let dav = Arc::new(dav);
        let server_dav = Arc::clone(&dav);
        let handle = std::thread::spawn(move || {
            serve(&listener, server_dav, &server_shutdown).expect("serve");
        });

        let exchange = |request: &str| -> String {
            let mut stream = TcpStream::connect(addr).expect("connect");
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .expect("timeout");
            stream.write_all(request.as_bytes()).expect("write request");
            let mut out = Vec::new();
            stream.read_to_end(&mut out).expect("read response");
            String::from_utf8_lossy(&out).into_owned()
        };

        let options = exchange("OPTIONS / HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(options.starts_with("HTTP/1.1 200 OK\r\n"), "{options}");
        assert!(options.contains("DAV: 1\r\n"));
        assert!(options.contains("Connection: close\r\n"));

        let propfind = exchange(
            "PROPFIND / HTTP/1.1\r\nHost: localhost\r\nDepth: 1\r\nContent-Length: 0\r\n\r\n",
        );
        assert!(propfind.starts_with("HTTP/1.1 207 Multi-Status\r\n"));
        assert!(propfind.contains("<D:href>/a.txt</D:href>"));

        // PROPFIND with a (drained) XML body.
        let body = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>";
        let propfind_body = exchange(&format!(
            "PROPFIND /sub HTTP/1.1\r\nHost: localhost\r\nDepth: 0\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ));
        assert!(propfind_body.starts_with("HTTP/1.1 207 Multi-Status\r\n"));
        assert!(propfind_body.contains("<D:href>/sub/</D:href>"));

        let get = exchange("GET /a.txt HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(get.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(get.ends_with("\r\n\r\nhello"));

        let head = exchange("HEAD /a.txt HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(head.ends_with("\r\n\r\n"));
        assert!(head.contains("Content-Length: 5\r\n"));

        let put =
            exchange("PUT /a.txt HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\nnew");
        assert!(put.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));
        assert!(put.contains("Allow: OPTIONS, GET, HEAD, PROPFIND\r\n"));

        let missing = exchange("GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(missing.starts_with("HTTP/1.1 404 Not Found\r\n"));

        shutdown.store(true, Ordering::SeqCst);
        handle.join().expect("server thread");
    }
}
