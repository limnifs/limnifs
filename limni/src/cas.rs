//! Content-addressed build-cache endpoint for `limni serve --cas` (#695).
//!
//! `limni serve <image> --cas <DIR>` adds the lazy-pull cache endpoint
//! beside the read-only WebDAV surface:
//!
//! | Method | Target | Result |
//! |---|---|---|
//! | `PUT` | `/cas/blake3/<64-hex>` or `/cas/sha256/<64-hex>` | `201 Created` (stored), `200 OK` (already present — deduped), `400` digest mismatch, `411` missing `Content-Length`, `413` over the per-entry ceiling, `507` over the store quota |
//! | `GET` | same | `200 OK` bytes, `206 Partial Content` for a `Range` header, `404` miss |
//! | `HEAD` | same | the `GET` headers without a body (a hit refreshes LRU recency) |
//! | `OPTIONS` | any `/cas` path | `Allow: OPTIONS, GET, HEAD, PUT` |
//!
//! The store is [`limnifs_core::cas::CasStore`]: entries are keyed by
//! the digest in the path and verified on every `PUT`; `PUT` streams
//! the body to disk while hashing (never buffered in memory); quota
//! eviction is least-recently-used. An optional bearer token
//! (`--cas-token`) requires `Authorization: Bearer <token>` on every
//! `/cas` request. Paths are parsed strictly — exactly two segments
//! after `/cas/`, the first `blake3` or `sha256`, the second 64 hex
//! characters — so no request path can reach the filesystem outside
//! the store.

use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpStream;

use limnifs_core::cas::{
    hex_digest, parse_hex_digest, CasError, CasStore, DigestAlgo, PutOutcome, DIGEST_HEX_LEN,
};

use crate::webdav::{parse_range, write_head, write_response, RangeSpec, Request, Response};

/// Methods the CAS endpoint accepts; advertised in `Allow`.
pub const CAS_ALLOWED_METHODS: &str = "OPTIONS, GET, HEAD, PUT";

/// Path prefix of the cache endpoint.
pub const CAS_PATH_PREFIX: &str = "/cas";

/// Largest request body the server drains before refusing an upload
/// (so a client that is still sending sees the error response instead
/// of a broken pipe).
const MAX_DRAIN_BYTES: u64 = 16 * 1024 * 1024;

/// Strip an absolute-form request target (`http://host/path`) and any
/// query or fragment, leaving the path.
fn request_path(target: &str) -> &str {
    let path = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        rest.find('/').map_or("/", |index| &rest[index..])
    } else {
        target
    };
    path.split(['?', '#']).next().unwrap_or("")
}

/// True when `target` addresses the `/cas` endpoint (whether or not a
/// CAS store is attached — the router uses this to choose the handler).
#[must_use]
pub fn is_cas_request(target: &str) -> bool {
    let path = request_path(target);
    path == CAS_PATH_PREFIX || path.starts_with("/cas/")
}

/// A parsed `/cas/<algo>/<hex>` request target.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct CasTarget {
    /// The digest algorithm named by the first path segment.
    pub algo: DigestAlgo,
    /// The 32-byte digest named by the hex segment.
    pub digest: [u8; 32],
}

impl CasTarget {
    /// Lowercase hex of the digest.
    #[must_use]
    pub fn hex(&self) -> String {
        hex_digest(&self.digest)
    }
}

/// Parse `/cas/<algo>/<hex>` (absolute-form targets and query strings
/// tolerated; anything else — unknown algorithm, non-hex or wrong-length
/// digest, extra segments, percent-escapes — is rejected).
#[must_use]
pub fn parse_cas_target(target: &str) -> Option<CasTarget> {
    let path = request_path(target);
    let rest = path.strip_prefix("/cas/")?;
    let mut parts = rest.split('/');
    let algo_name = parts.next()?;
    let hex = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let algo = DigestAlgo::parse(algo_name)?;
    if hex.len() != DIGEST_HEX_LEN {
        return None;
    }
    let digest = parse_hex_digest(hex)?;
    Some(CasTarget { algo, digest })
}

/// The content-addressed cache HTTP handler.
pub struct CasHttp {
    store: CasStore,
    bearer_token: Option<String>,
}

impl CasHttp {
    /// Wrap a store, with an optional bearer token required on every
    /// `/cas` request.
    #[must_use]
    pub fn new(store: CasStore, bearer_token: Option<String>) -> Self {
        Self {
            store,
            bearer_token,
        }
    }

    /// The backing store.
    #[must_use]
    pub fn store(&self) -> &CasStore {
        &self.store
    }

    /// Answer one CAS request with the upload body in memory. This is
    /// the pure, network-free path (unit tests drive it directly); the
    /// live server streams bodies via [`CasHttp::handle_connection`].
    #[must_use]
    pub fn handle(&self, request: &Request, body: &[u8]) -> Response {
        let mut response = if !self.authorized(request) {
            unauthorized_response()
        } else if request.method == "OPTIONS" {
            options_response()
        } else if let Some(target) = parse_cas_target(&request.target) {
            match request.method.as_str() {
                "GET" | "HEAD" => self.handle_get(request, &target, request.method == "HEAD"),
                "PUT" => self.handle_put_bytes(request, &target, body),
                _ => method_not_allowed(),
            }
        } else {
            malformed_target_response()
        };
        // HEAD never carries a body, including on error responses.
        if request.method == "HEAD" {
            response.body.clear();
        }
        response
    }

    /// Serve one `/cas/...` request on a live connection. Body bytes
    /// may arrive in `leftover` (already read with the head) or later
    /// on the stream; `PUT` streams into the store without buffering
    /// the upload.
    ///
    /// # Errors
    ///
    /// Returns the connection's I/O error, if any.
    pub(crate) fn handle_connection(
        &self,
        stream: &mut TcpStream,
        request: &Request,
        leftover: &[u8],
    ) -> std::io::Result<()> {
        let is_head = request.method == "HEAD";
        if !self.authorized(request) {
            if request.method == "PUT" {
                drain_declared(stream, request, leftover);
            }
            return write_response(stream, &unauthorized_response(), is_head);
        }
        if request.method == "OPTIONS" {
            return write_response(stream, &options_response(), is_head);
        }
        let Some(target) = parse_cas_target(&request.target) else {
            if request.method == "PUT" {
                drain_declared(stream, request, leftover);
            }
            return write_response(stream, &malformed_target_response(), false);
        };
        match request.method.as_str() {
            "GET" | "HEAD" => self.stream_get(stream, request, &target, is_head),
            "PUT" => self.stream_put(stream, request, &target, leftover),
            _ => {
                if request.method == "PUT" {
                    drain_declared(stream, request, leftover);
                }
                write_response(stream, &method_not_allowed(), false)
            }
        }
    }

    fn authorized(&self, request: &Request) -> bool {
        let Some(expected) = &self.bearer_token else {
            return true;
        };
        let Some(value) = request.header("authorization") else {
            return false;
        };
        let Some((scheme, token)) = value.split_once(' ') else {
            return false;
        };
        scheme.eq_ignore_ascii_case("bearer")
            && constant_time_eq(token.trim().as_bytes(), expected.as_bytes())
    }

    fn plan_get(&self, request: &Request, target: &CasTarget) -> Result<GetPlan, Response> {
        let (file, total) = self
            .store
            .open_entry(target.algo, &target.digest)
            .map_err(cas_error_response)?;
        let etag = format!("\"{}\"", target.hex());
        let range = request
            .header("range")
            .and_then(|value| parse_range(value, total));
        match range {
            Some(RangeSpec::Unsatisfiable) => Err(Response::new(
                416,
                Some("text/plain; charset=utf-8"),
                b"416 Range Not Satisfiable\n".to_vec(),
            )
            .header("Content-Range", format!("bytes */{total}"))),
            Some(RangeSpec::Satisfiable { start, end }) => {
                let len = end - start + 1;
                let head = Response::new(206, Some("application/octet-stream"), Vec::new())
                    .header("Content-Range", format!("bytes {start}-{end}/{total}"))
                    .header("Content-Length", len.to_string())
                    .header("Accept-Ranges", "bytes")
                    .header("ETag", etag);
                Ok(GetPlan {
                    head,
                    file,
                    offset: start,
                    len,
                })
            }
            None => {
                let head = Response::new(200, Some("application/octet-stream"), Vec::new())
                    .header("Content-Length", total.to_string())
                    .header("Accept-Ranges", "bytes")
                    .header("ETag", etag);
                Ok(GetPlan {
                    head,
                    file,
                    offset: 0,
                    len: total,
                })
            }
        }
    }

    fn handle_get(&self, request: &Request, target: &CasTarget, is_head: bool) -> Response {
        let plan = match self.plan_get(request, target) {
            Ok(plan) => plan,
            Err(response) => return response,
        };
        if is_head {
            return plan.head;
        }
        match read_range_file(plan.file, plan.offset, plan.len) {
            Ok(bytes) => {
                let mut response = plan.head;
                response.body = bytes;
                response
            }
            Err(error) => cas_error_response(CasError::Io(error)),
        }
    }

    fn handle_put_bytes(&self, request: &Request, target: &CasTarget, body: &[u8]) -> Response {
        let declared = match check_put_length(request, &self.store) {
            Ok(len) => len,
            Err(response) => return response,
        };
        if declared != body.len() as u64 {
            return plain_response(
                400,
                "400 Bad Request: body length does not match Content-Length",
            );
        }
        match self.store.put(target.algo, &target.digest, body) {
            Ok(outcome) => put_response(target, outcome),
            Err(error) => cas_error_response(error),
        }
    }

    fn stream_get(
        &self,
        stream: &mut TcpStream,
        request: &Request,
        target: &CasTarget,
        is_head: bool,
    ) -> std::io::Result<()> {
        let plan = match self.plan_get(request, target) {
            Ok(plan) => plan,
            Err(response) => return write_response(stream, &response, is_head),
        };
        write_head(stream, &plan.head)?;
        if is_head {
            return Ok(());
        }
        let mut file = plan.file;
        file.seek(SeekFrom::Start(plan.offset))?;
        let mut remaining = plan.len;
        let mut buf = [0u8; 64 * 1024];
        while remaining > 0 {
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let n = file.read(&mut buf[..want])?;
            if n == 0 {
                break;
            }
            stream.write_all(&buf[..n])?;
            remaining -= n as u64;
        }
        stream.flush()
    }

    fn stream_put(
        &self,
        stream: &mut TcpStream,
        request: &Request,
        target: &CasTarget,
        leftover: &[u8],
    ) -> std::io::Result<()> {
        let len = match check_put_length(request, &self.store) {
            Ok(len) => len,
            Err(response) => {
                drain_declared(stream, request, leftover);
                return write_response(stream, &response, false);
            }
        };
        if request
            .header("expect")
            .is_some_and(|value| value.eq_ignore_ascii_case("100-continue"))
        {
            stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            stream.flush()?;
        }
        let prefix_len = u64::try_from(leftover.len()).unwrap_or(u64::MAX).min(len);
        let prefix_usize = usize::try_from(prefix_len).unwrap_or(leftover.len());
        let mut reader = std::io::Cursor::new(&leftover[..prefix_usize])
            .chain((&mut *stream).take(len - prefix_len));
        let result = self
            .store
            .put_stream(target.algo, &target.digest, &mut reader, len);
        let response = match result {
            Ok(outcome) => put_response(target, outcome),
            Err(error) => cas_error_response(error),
        };
        write_response(stream, &response, false)
    }
}

/// Drain the declared body of a refused PUT (bounded) so the client
/// can read the error response instead of hitting a broken pipe.
fn drain_declared(stream: &mut TcpStream, request: &Request, leftover: &[u8]) {
    let declared = request
        .header("content-length")
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let mut remaining = declared
        .saturating_sub(u64::try_from(leftover.len()).unwrap_or(0))
        .min(MAX_DRAIN_BYTES);
    let mut buf = [0u8; 64 * 1024];
    while remaining > 0 {
        let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        match stream.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => remaining -= n as u64,
            Err(_) => break,
        }
    }
}

struct GetPlan {
    head: Response,
    file: std::fs::File,
    offset: u64,
    len: u64,
}

/// Read exactly `len` bytes at `offset` from `file`.
fn read_range_file(mut file: std::fs::File, offset: u64, len: u64) -> std::io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let len_usize = usize::try_from(len).unwrap_or(usize::MAX);
    let mut out = vec![0u8; len_usize];
    file.read_exact(&mut out)?;
    Ok(out)
}

/// Validate the `Content-Length` of a `PUT` against the store's
/// per-entry ceiling. Returns the declared length or the error
/// response (`411` missing, `400` malformed, `413` over the ceiling).
fn check_put_length(request: &Request, store: &CasStore) -> Result<u64, Response> {
    let Some(value) = request.header("content-length") else {
        return Err(plain_response(
            411,
            "411 Length Required: PUT requires a Content-Length",
        ));
    };
    let Ok(len) = value.trim().parse::<u64>() else {
        return Err(plain_response(
            400,
            "400 Bad Request: invalid Content-Length",
        ));
    };
    if len > store.max_entry_bytes() {
        return Err(plain_response(
            413,
            &format!(
                "entry is {len} bytes, per-entry ceiling is {} bytes",
                store.max_entry_bytes()
            ),
        ));
    }
    Ok(len)
}

fn plain_response(status: u16, message: &str) -> Response {
    Response::new(
        status,
        Some("text/plain; charset=utf-8"),
        format!("{message}\n").into_bytes(),
    )
}

fn options_response() -> Response {
    Response::new(200, None, Vec::new())
        .header("Allow", CAS_ALLOWED_METHODS)
        .header("Accept-Ranges", "bytes")
        .header("Content-Length", "0")
}

fn unauthorized_response() -> Response {
    plain_response(401, "401 Unauthorized").header("WWW-Authenticate", "Bearer realm=\"limni-cas\"")
}

fn malformed_target_response() -> Response {
    plain_response(
        400,
        "400 Bad Request: expected /cas/blake3/<64-hex> or /cas/sha256/<64-hex>",
    )
}

fn method_not_allowed() -> Response {
    plain_response(405, "405 Method Not Allowed").header("Allow", CAS_ALLOWED_METHODS)
}

fn put_response(target: &CasTarget, outcome: PutOutcome) -> Response {
    let (status, dedup) = match outcome {
        PutOutcome::Stored { .. } => (201, "stored"),
        PutOutcome::Deduped { .. } => (200, "hit"),
    };
    Response::new(status, None, Vec::new())
        .header("ETag", format!("\"{}\"", target.hex()))
        .header(
            "Location",
            format!("/cas/{}/{}", target.algo.name(), target.hex()),
        )
        .header("X-Cas-Dedup", dedup)
        .header("Content-Length", "0")
}

fn cas_error_response(error: CasError) -> Response {
    match error {
        CasError::NotFound => plain_response(404, "404 Not Found"),
        CasError::BadDigest { expected, actual } => plain_response(
            400,
            &format!(
                "digest mismatch: key is {}, bytes hash to {}",
                hex_digest(&expected),
                hex_digest(&actual)
            ),
        ),
        CasError::TooLarge { size, limit } => plain_response(
            413,
            &format!("entry is {size} bytes, per-entry ceiling is {limit} bytes"),
        ),
        CasError::QuotaExceeded { size, quota } => plain_response(
            507,
            &format!("entry is {size} bytes, store quota is {quota} bytes"),
        ),
        CasError::Io(error) => {
            if error.kind() == std::io::ErrorKind::UnexpectedEof {
                plain_response(
                    400,
                    &format!(
                        "400 Bad Request: client closed the connection before the declared Content-Length ({error})"
                    ),
                )
            } else {
                plain_response(500, &format!("500 Internal Server Error: {error}"))
            }
        }
    }
}

/// Compare two byte strings without short-circuiting on the first
/// difference (the length comparison is not secret).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn service(
        max_entry: u64,
        quota: u64,
        token: Option<&str>,
    ) -> (Arc<CasHttp>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = CasStore::open(dir.path().join("cas"), max_entry, quota).expect("open store");
        (Arc::new(CasHttp::new(store, token.map(str::to_owned))), dir)
    }

    fn put_request(target: &str, len: usize) -> Request {
        Request::new("PUT", target).with_header("Content-Length", &len.to_string())
    }

    fn header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
        response.header_value(name)
    }

    #[test]
    fn target_parsing_is_strict() {
        let hex = hex_digest(&[0xABu8; 32]);
        let target = parse_cas_target(&format!("/cas/blake3/{hex}")).expect("valid blake3");
        assert_eq!(target.algo, DigestAlgo::Blake3);
        assert_eq!(target.hex(), hex);
        let target = parse_cas_target(&format!("/cas/sha256/{}", hex.to_uppercase()));
        assert_eq!(target.expect("valid sha256").algo, DigestAlgo::Sha256);
        // Absolute-form and query string are accepted.
        assert!(parse_cas_target(&format!("http://127.0.0.1:8080/cas/blake3/{hex}?x=1")).is_some());
        for bad in [
            "/cas",
            "/cas/",
            "/cas/blake3",
            "/cas/blake3/",
            &format!("/cas/md5/{hex}"),
            &format!("/cas/blake3/{hex}0"),
            &format!("/cas/blake3/{}", &hex[..63]),
            &format!("/cas/blake3/{hex}/extra"),
            "/cas/../blake3/x",
            "/cas/blake3/%2e%2e",
            &format!("/cas/blake3/{}", hex.replace('a', "g")),
            "/cas/blake3/not-hex",
        ] {
            assert!(parse_cas_target(bad).is_none(), "should reject {bad:?}");
        }
        assert!(is_cas_request("/cas"));
        assert!(is_cas_request("/cas/blake3/x"));
        assert!(!is_cas_request("/casfoo"));
        assert!(!is_cas_request("/a.txt"));
    }

    #[test]
    fn put_get_head_round_trip_and_dedup() {
        let (cas, _dir) = service(1024 * 1024, 8 * 1024 * 1024, None);
        let data = b"cacheable build artifact".to_vec();
        let hex = hex_digest(&DigestAlgo::Blake3.digest(&data));
        let target = format!("/cas/blake3/{hex}");

        // Miss before PUT.
        let miss = cas.handle(&Request::new("GET", &target), &[]);
        assert_eq!(miss.status, 404);
        let head_miss = cas.handle(&Request::new("HEAD", &target), &[]);
        assert_eq!(head_miss.status, 404);
        assert!(head_miss.body.is_empty());

        // PUT stores.
        let put = cas.handle(&put_request(&target, data.len()), &data);
        assert_eq!(put.status, 201, "{}", String::from_utf8_lossy(&put.body));
        assert_eq!(header(&put, "X-Cas-Dedup"), Some("stored"));
        assert_eq!(header(&put, "ETag"), Some(format!("\"{hex}\"").as_str()));

        // HEAD returns metadata only.
        let head = cas.handle(&Request::new("HEAD", &target), &[]);
        assert_eq!(head.status, 200);
        assert_eq!(
            header(&head, "Content-Length"),
            Some(data.len().to_string().as_str())
        );
        assert_eq!(header(&head, "Accept-Ranges"), Some("bytes"));
        assert!(head.body.is_empty());

        // GET returns the bytes.
        let get = cas.handle(&Request::new("GET", &target), &[]);
        assert_eq!(get.status, 200);
        assert_eq!(get.body, data);

        // Duplicate PUT is deduped: 200 + X-Cas-Dedup: hit, one entry.
        let dup = cas.handle(&put_request(&target, data.len()), &data);
        assert_eq!(dup.status, 200);
        assert_eq!(header(&dup, "X-Cas-Dedup"), Some("hit"));
        let (count, bytes) = cas.store().usage();
        assert_eq!(count, 1);
        assert_eq!(bytes, data.len() as u64);

        // SHA-256 keys work too and are independent of the BLAKE3 key.
        let sha = hex_digest(&DigestAlgo::Sha256.digest(&data));
        let sha_target = format!("/cas/sha256/{sha}");
        let put = cas.handle(&put_request(&sha_target, data.len()), &data);
        assert_eq!(put.status, 201);
        assert_eq!(
            cas.handle(&Request::new("GET", &sha_target), &[]).body,
            data
        );
        assert_eq!(cas.store().usage().0, 2);
    }

    #[test]
    fn put_rejects_wrong_digest_and_malformed_requests() {
        let (cas, _dir) = service(1024 * 1024, 8 * 1024 * 1024, None);
        let data = b"the data";
        let other = hex_digest(&DigestAlgo::Blake3.digest(b"other data"));
        let target = format!("/cas/blake3/{other}");
        let response = cas.handle(&put_request(&target, data.len()), data);
        assert_eq!(response.status, 400);
        assert!(String::from_utf8_lossy(&response.body).contains("digest mismatch"));
        assert_eq!(cas.store().usage(), (0, 0));

        // Missing Content-Length -> 411.
        let right = hex_digest(&DigestAlgo::Blake3.digest(data));
        let right_target = format!("/cas/blake3/{right}");
        let response = cas.handle(&Request::new("PUT", &right_target), data);
        assert_eq!(response.status, 411);

        // Declared length disagrees with the body -> 400.
        let response = cas.handle(&put_request(&right_target, data.len() + 1), data);
        assert_eq!(response.status, 400);

        // Malformed paths fail closed.
        for bad in [
            "/cas",
            "/cas/",
            "/cas/md5/abc",
            "/cas/blake3/xyz",
            "/cas/blake3/../etc",
        ] {
            let response = cas.handle(&put_request(bad, 0), &[]);
            assert_eq!(response.status, 400, "path {bad}");
            let response = cas.handle(&Request::new("GET", bad), &[]);
            assert_eq!(response.status, 400, "path {bad}");
        }

        // Wrong methods are refused.
        for method in ["POST", "DELETE", "PROPFIND", "PATCH"] {
            let response = cas.handle(&Request::new(method, &right_target), &[]);
            assert_eq!(response.status, 405, "method {method}");
            assert_eq!(header(&response, "Allow"), Some(CAS_ALLOWED_METHODS));
        }
        let options = cas.handle(&Request::new("OPTIONS", "/cas"), &[]);
        assert_eq!(options.status, 200);
        assert_eq!(header(&options, "Allow"), Some(CAS_ALLOWED_METHODS));
    }

    #[test]
    fn oversized_put_fails_closed() {
        let (cas, _dir) = service(64, 4096, None);
        let data = vec![1u8; 65];
        let hex = hex_digest(&DigestAlgo::Blake3.digest(&data));
        let target = format!("/cas/blake3/{hex}");
        let response = cas.handle(&put_request(&target, data.len()), &data);
        assert_eq!(response.status, 413);
        assert_eq!(cas.store().usage(), (0, 0));
    }

    #[test]
    fn bearer_auth_is_enforced_when_configured() {
        let (cas, _dir) = service(1024, 4096, Some("s3cret-token"));
        let data = b"protected";
        let hex = hex_digest(&DigestAlgo::Blake3.digest(data));
        let target = format!("/cas/blake3/{hex}");

        // No header, wrong token, wrong scheme -> 401 + challenge.
        for request in [
            Request::new("GET", &target),
            Request::new("GET", &target).with_header("Authorization", "Bearer wrong"),
            Request::new("GET", &target).with_header("Authorization", "Basic s3cret-token"),
            Request::new("PUT", &target).with_header("Content-Length", "9"),
            Request::new("OPTIONS", "/cas"),
        ] {
            let response = cas.handle(&request, data);
            assert_eq!(
                response.status, 401,
                "{} {}",
                request.method, request.target
            );
            assert_eq!(
                header(&response, "WWW-Authenticate"),
                Some("Bearer realm=\"limni-cas\"")
            );
        }
        assert_eq!(cas.store().usage(), (0, 0));

        // The right token passes, case-insensitively on the scheme.
        let put = cas.handle(
            &put_request(&target, data.len()).with_header("Authorization", "Bearer s3cret-token"),
            data,
        );
        assert_eq!(put.status, 201);
        let get = cas.handle(
            &Request::new("GET", &target).with_header("Authorization", "bearer s3cret-token"),
            &[],
        );
        assert_eq!(get.status, 200);
        assert_eq!(get.body, data);
    }

    #[test]
    fn range_get_serves_partial_content() {
        let (cas, _dir) = service(1024 * 1024, 8 * 1024 * 1024, None);
        let data = b"0123456789abcdefghij".to_vec();
        let hex = hex_digest(&DigestAlgo::Sha256.digest(&data));
        let target = format!("/cas/sha256/{hex}");
        assert_eq!(
            cas.handle(&put_request(&target, data.len()), &data).status,
            201
        );

        let partial = cas.handle(
            &Request::new("GET", &target).with_header("Range", "bytes=4-9"),
            &[],
        );
        assert_eq!(partial.status, 206);
        assert_eq!(partial.body, b"456789");
        assert_eq!(header(&partial, "Content-Range"), Some("bytes 4-9/20"));
        assert_eq!(header(&partial, "Content-Length"), Some("6"));

        let suffix = cas.handle(
            &Request::new("GET", &target).with_header("Range", "bytes=-3"),
            &[],
        );
        assert_eq!(suffix.status, 206);
        assert_eq!(suffix.body, b"hij");

        let unsatisfiable = cas.handle(
            &Request::new("GET", &target).with_header("Range", "bytes=100-200"),
            &[],
        );
        assert_eq!(unsatisfiable.status, 416);
        assert_eq!(header(&unsatisfiable, "Content-Range"), Some("bytes */20"));

        // HEAD with a Range returns the 206 headers and no body.
        let head = cas.handle(
            &Request::new("HEAD", &target).with_header("Range", "bytes=0-3"),
            &[],
        );
        assert_eq!(head.status, 206);
        assert!(head.body.is_empty());
    }

    #[test]
    fn quota_eviction_through_http() {
        let (cas, _dir) = service(100, 200, None);
        let a = vec![1u8; 100];
        let b = vec![2u8; 100];
        let c = vec![3u8; 100];
        let hex = |data: &[u8]| hex_digest(&DigestAlgo::Blake3.digest(data));
        let (ta, tb, tc) = (
            format!("/cas/blake3/{}", hex(&a)),
            format!("/cas/blake3/{}", hex(&b)),
            format!("/cas/blake3/{}", hex(&c)),
        );
        assert_eq!(cas.handle(&put_request(&ta, 100), &a).status, 201);
        assert_eq!(cas.handle(&put_request(&tb, 100), &b).status, 201);
        // a is older than b; GET a refreshes its recency on a real store
        // (filesystem mtime), but on fast filesystems both timestamps may
        // tie — a successful third PUT must evict exactly one entry and
        // stay at 2 entries / 200 bytes either way.
        assert_eq!(cas.handle(&Request::new("GET", &ta), &[]).status, 200);
        assert_eq!(cas.handle(&put_request(&tc, 100), &c).status, 201);
        let (count, bytes) = cas.store().usage();
        assert_eq!((count, bytes), (2, 200));
        assert_eq!(cas.handle(&Request::new("GET", &tc), &[]).status, 200);
    }
}
