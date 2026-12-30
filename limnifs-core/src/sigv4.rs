//! Pure-Rust AWS Signature Version 4 (SigV4) request signing.
//!
//! Opt-in behind the `s3-auth` feature (#638). Covers the header-based
//! `AWS4-HMAC-SHA256` scheme used by S3-compatible object stores for
//! `GET` / `HEAD` requests on private buckets, IAM-role credentials and
//! STS session tokens:
//!
//! - HMAC-SHA256 is implemented directly on the existing `sha2`
//!   dependency per RFC 2104 (no `hmac` or `aws-sdk` crate).
//! - Canonical request: [`canonical_uri`] (URI-encode each path segment
//!   per SigV4 rules, path-style `/bucket/key`), [`canonical_query_string`]
//!   (sorted, URI-encoded), canonical headers (`host`,
//!   `x-amz-content-sha256`, `x-amz-date`, `x-amz-security-token` when a
//!   session token is set, plus any extra signed headers), the signed
//!   headers list, and the payload hash.
//! - Credential scope `<date>/<region>/s3/aws4_request`; the
//!   `Authorization` header carries
//!   `AWS4-HMAC-SHA256 Credential=.../..., SignedHeaders=..., Signature=...`.
//! - The signing timestamp is caller-supplied (seconds since the Unix
//!   epoch) so the signer is deterministic; [`unix_seconds_now`] reads
//!   the wall clock for live requests.
//!
//! Secrets never appear in `Debug` output: [`Credentials`] redacts the
//! secret access key and session token, and [`SignedRequest`] redacts
//! the signature value, `Authorization` header and canonical request
//! (which embeds the session token).
//!
//! ## Payload hash
//!
//! [`EMPTY_BODY_SHA256`] is the hex SHA-256 of an empty body — the
//! recommended `x-amz-content-sha256` for bodyless `GET` / `HEAD`.
//! [`UNSIGNED_PAYLOAD`] is accepted by S3-compatible stores as well.

#![cfg(feature = "s3-auth")]

use sha2::{Digest, Sha256};

/// SigV4 algorithm identifier used in the string-to-sign and
/// `Authorization` header.
pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// `x-amz-content-sha256` value for an unsigned payload.
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Hex SHA-256 of the empty byte string (`e3b0c442...b855`).
pub const EMPTY_BODY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The HMAC block size in bytes (SHA-256).
const HMAC_BLOCK_SIZE: usize = 64;

/// Access credentials for AWS SigV4.
///
/// `Debug` redacts the secret access key and session token; the access
/// key id is not a secret (it is carried in the `Authorization` header).
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

impl Credentials {
    /// Create credentials from an access key id and secret access key.
    #[must_use]
    pub fn new(access_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self {
            access_key: access_key.into(),
            secret_key: secret_key.into(),
            session_token: None,
        }
    }

    /// Attach an STS session token (`x-amz-security-token`).
    #[must_use]
    pub fn with_session_token(mut self, token: impl Into<String>) -> Self {
        self.session_token = Some(token.into());
        self
    }

    /// The access key id (`AWS_ACCESS_KEY_ID`).
    #[must_use]
    pub fn access_key_id(&self) -> &str {
        &self.access_key
    }

    /// The session token, when these are temporary STS / IAM-role
    /// credentials.
    #[must_use]
    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }

    /// The secret access key (crate-internal; never logged).
    #[must_use]
    pub(crate) fn secret_access_key(&self) -> &str {
        &self.secret_key
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// The inputs of one SigV4-signed request.
#[derive(Debug, Clone)]
pub struct SignRequest<'a> {
    /// HTTP method (`GET`, `HEAD`, ...); canonicalised to uppercase.
    pub method: &'a str,
    /// The `Host` header value exactly as it goes on the wire — host
    /// name plus `:port` for a non-default port.
    pub host: &'a str,
    /// The request path as it goes on the wire (for example
    /// `/bucket/key`). Percent-encoded per SigV4 into the canonical URI;
    /// [`SignedRequest::canonical_uri`] returns the encoded path, which
    /// callers should send as the request target when it differs.
    pub path: &'a str,
    /// Query parameters, if any. Sorted and URI-encoded by the signer.
    pub query: &'a [(&'a str, &'a str)],
    /// Additional headers to sign (for example `range`). Callers send
    /// these headers themselves; the signer does not add them to
    /// [`SignedRequest::headers`].
    pub headers: &'a [(&'a str, &'a str)],
    /// The `x-amz-content-sha256` header value: [`EMPTY_BODY_SHA256`],
    /// [`UNSIGNED_PAYLOAD`], or the hex SHA-256 of the request body.
    pub payload_hash: &'a str,
    /// Signing time as seconds since the Unix epoch (formatted into
    /// `x-amz-date`). Caller-supplied so the signer is deterministic.
    pub timestamp_unix: u64,
}

/// A completed SigV4 signature: the headers to add to the request plus
/// the intermediate values (for tests and diagnostics).
///
/// `Debug` omits the signature, `Authorization` header and canonical
/// request — the canonical request embeds the session token, and
/// signature values are never logged.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedRequest {
    headers: Vec<(String, String)>,
    canonical_uri: String,
    canonical_request: String,
    string_to_sign: String,
    signed_headers: String,
    signature: String,
}

impl SignedRequest {
    /// Headers to add to the request: `x-amz-date`,
    /// `x-amz-content-sha256`, `x-amz-security-token` (when a session
    /// token is present) and `Authorization`.
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    /// Look up one of the produced headers by case-insensitive name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The canonical URI (percent-encoded request path). Send this as
    /// the request target when it differs from the raw path.
    #[must_use]
    pub fn canonical_uri(&self) -> &str {
        &self.canonical_uri
    }

    /// The canonical request text (SigV4 step 1).
    #[must_use]
    pub fn canonical_request(&self) -> &str {
        &self.canonical_request
    }

    /// The string to sign (SigV4 step 2).
    #[must_use]
    pub fn string_to_sign(&self) -> &str {
        &self.string_to_sign
    }

    /// Semicolon-separated lowercase signed header names.
    #[must_use]
    pub fn signed_headers(&self) -> &str {
        &self.signed_headers
    }

    /// The hex HMAC-SHA256 signature.
    #[must_use]
    pub fn signature(&self) -> &str {
        &self.signature
    }

    /// The full `Authorization` header value.
    #[must_use]
    pub fn authorization(&self) -> &str {
        self.header("Authorization").unwrap_or("")
    }
}

impl std::fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("SignedRequest")
            .field("headers", &header_names)
            .field("signed_headers", &self.signed_headers)
            .field("signature", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// A SigV4 signer bound to one credential set and region.
#[derive(Debug, Clone)]
pub struct SigV4Signer {
    credentials: Credentials,
    region: String,
    service: String,
}

impl SigV4Signer {
    /// Create a signer for the `s3` service in `region`.
    #[must_use]
    pub fn new(credentials: Credentials, region: impl Into<String>) -> Self {
        Self::with_service(credentials, region, "s3")
    }

    /// Create a signer for an arbitrary AWS service (`s3` for object
    /// stores).
    #[must_use]
    pub fn with_service(
        credentials: Credentials,
        region: impl Into<String>,
        service: impl Into<String>,
    ) -> Self {
        Self {
            credentials,
            region: region.into(),
            service: service.into(),
        }
    }

    /// The signing region.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// The signed service (`s3`).
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// The credentials this signer signs with.
    #[must_use]
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Compute the SigV4 headers for `request`.
    #[must_use]
    pub fn sign(&self, request: &SignRequest<'_>) -> SignedRequest {
        let amz_date = format_amz_date(request.timestamp_unix);
        let date = &amz_date[..8];

        let canonical_uri = canonical_uri(request.path);
        let canonical_query = canonical_query_string(request.query);

        // Canonical headers: host, the x-amz-* headers this signer adds,
        // and any caller-supplied headers, lowercased, trimmed and sorted
        // by header name.
        let mut canonical_entries: Vec<(String, String)> =
            Vec::with_capacity(4 + request.headers.len());
        canonical_entries.push(("host".into(), normalize_header_value(request.host)));
        canonical_entries.push((
            "x-amz-content-sha256".into(),
            normalize_header_value(request.payload_hash),
        ));
        canonical_entries.push(("x-amz-date".into(), amz_date.clone()));
        if let Some(token) = self.credentials.session_token() {
            canonical_entries.push(("x-amz-security-token".into(), normalize_header_value(token)));
        }
        for (name, value) in request.headers {
            canonical_entries.push((name.to_ascii_lowercase(), normalize_header_value(value)));
        }
        canonical_entries.sort_by(|a, b| a.0.cmp(&b.0));

        let mut canonical_headers = String::new();
        let mut signed_names: Vec<String> = Vec::new();
        let mut i = 0;
        while i < canonical_entries.len() {
            let name = &canonical_entries[i].0;
            let mut value = canonical_entries[i].1.clone();
            let mut j = i + 1;
            while j < canonical_entries.len() && canonical_entries[j].0 == *name {
                value.push(',');
                value.push_str(&canonical_entries[j].1);
                j += 1;
            }
            canonical_headers.push_str(name);
            canonical_headers.push(':');
            canonical_headers.push_str(&value);
            canonical_headers.push('\n');
            signed_names.push(name.clone());
            i = j;
        }
        let signed_headers = signed_names.join(";");

        let method = request.method.to_ascii_uppercase();
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n\
             {signed_headers}\n{}",
            request.payload_hash
        );

        let scope = format!("{date}/{}/{}/aws4_request", self.region, self.service);
        let hashed_canonical = sha256_hex(canonical_request.as_bytes());
        let string_to_sign = format!("{ALGORITHM}\n{amz_date}\n{scope}\n{hashed_canonical}");

        let signing_key = signing_key(
            self.credentials.secret_access_key(),
            date,
            &self.region,
            &self.service,
        );
        let signature = hex_encode(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        let authorization = format!(
            "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, \
             Signature={signature}",
            self.credentials.access_key_id()
        );

        let mut headers = vec![
            ("x-amz-date".to_owned(), amz_date),
            (
                "x-amz-content-sha256".to_owned(),
                request.payload_hash.to_owned(),
            ),
        ];
        if let Some(token) = self.credentials.session_token() {
            headers.push(("x-amz-security-token".to_owned(), token.to_owned()));
        }
        headers.push(("Authorization".to_owned(), authorization));

        SignedRequest {
            headers,
            canonical_uri,
            canonical_request,
            string_to_sign,
            signed_headers,
            signature,
        }
    }
}

/// Format seconds since the Unix epoch as SigV4 `x-amz-date`
/// (`YYYYMMDDTHHMMSSZ`, UTC).
#[must_use]
pub fn format_amz_date(unix_secs: u64) -> String {
    let days = unix_secs / 86_400;
    let secs_of_day = unix_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Convert days since 1970-01-01 to a proleptic Gregorian calendar date
/// (Howard Hinnant's `civil_from_days` algorithm).
fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    let z = i64::try_from(days_since_epoch).unwrap_or(i64::MAX) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y as u64, m as u64, d as u64)
}

/// Current wall-clock time as seconds since the Unix epoch.
#[must_use]
pub fn unix_seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Compute HMAC-SHA256 (RFC 2104) over `data` with `key`, directly on
/// `sha2::Sha256`.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let digest = Sha256::digest(key);
        block[..digest.len()].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut outer_pad = [0x5cu8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        inner_pad[i] ^= block[i];
        outer_pad[i] ^= block[i];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Lowercase hex encoding of `bytes`.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Lowercase hex SHA-256 of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

/// SigV4 URI-encoding: every byte except the RFC 3986 unreserved set
/// (`A-Z a-z 0-9 - _ . ~`) is percent-encoded with uppercase hex.
/// `/` is preserved when `encode_slash` is false (path segments) and
/// encoded when true (query names and values).
#[must_use]
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~'
        );
        if unreserved || (!encode_slash && b == b'/') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
    }
    out
}

/// Canonical URI for a request path: each path segment is URI-encoded
/// per SigV4 rules (slashes preserved, uppercase `%XX`) and the path
/// is anchored at `/`.
#[must_use]
pub fn canonical_uri(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        uri_encode(path, false)
    } else {
        uri_encode(&format!("/{path}"), false)
    }
}

/// Canonical query string: each name and value URI-encoded (`/`
/// encoded too), sorted by encoded name then encoded value, joined as
/// `name=value` pairs with `&`.
#[must_use]
pub fn canonical_query_string(pairs: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = pairs
        .iter()
        .map(|(name, value)| (uri_encode(name, true), uri_encode(value, true)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Derive the SigV4 signing key:
/// `HMAC(HMAC(HMAC(HMAC("AWS4"+secret, date), region), service), "aws4_request")`.
#[must_use]
pub fn signing_key(secret_access_key: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k_date = hmac_sha256(
        format!("AWS4{secret_access_key}").as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// Trim and collapse internal runs of spaces / tabs to one space (the
/// SigV4 canonical-header value normalization).
fn normalize_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut pending_space = false;
    for ch in value.trim().chars() {
        if ch == ' ' || ch == '\t' {
            pending_space = true;
        } else {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231 HMAC-SHA256 test vectors (cases 1-4, 6, 7).
    #[test]
    fn hmac_sha256_rfc4231_vectors() {
        let cases: Vec<(Vec<u8>, Vec<u8>, &str)> = vec![
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                (1u8..=25).collect(),
                vec![0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                vec![0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than \
                  block-size data. The key needs to be hashed before being used by the \
                  HMAC algorithm."
                    .to_vec(),
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];
        for (key, data, expected) in cases {
            assert_eq!(hex_encode(&hmac_sha256(&key, &data)), expected);
        }
    }

    #[test]
    fn empty_body_hash_matches_constant() {
        assert_eq!(sha256_hex(b""), EMPTY_BODY_SHA256);
    }

    #[test]
    fn formats_amz_dates() {
        assert_eq!(format_amz_date(0), "19700101T000000Z");
        assert_eq!(format_amz_date(1_369_353_600), "20130524T000000Z");
        assert_eq!(format_amz_date(1_709_164_800), "20240229T000000Z");
        assert_eq!(format_amz_date(1_709_251_199), "20240229T235959Z");
        assert_eq!(format_amz_date(1_709_251_200), "20240301T000000Z");
    }

    #[test]
    fn encodes_canonical_uri_segments() {
        assert_eq!(canonical_uri(""), "/");
        assert_eq!(canonical_uri("/bucket/key"), "/bucket/key");
        assert_eq!(canonical_uri("/bucket/a b.bin"), "/bucket/a%20b.bin");
        assert_eq!(canonical_uri("/bucket/a+b"), "/bucket/a%2Bb");
        assert_eq!(canonical_uri("/bucket/a~b_c-d.e"), "/bucket/a~b_c-d.e");
        assert_eq!(canonical_uri("/bucket/%2F"), "/bucket/%252F");
        assert_eq!(canonical_uri("/bucket/\u{20ac}"), "/bucket/%E2%82%AC");
        assert_eq!(canonical_uri("bucket/key"), "/bucket/key");
    }

    #[test]
    fn sorts_and_encodes_canonical_query() {
        assert_eq!(canonical_query_string(&[]), "");
        assert_eq!(
            canonical_query_string(&[("b", "2"), ("a", "1 2"), ("a", "0")]),
            "a=0&a=1%202&b=2"
        );
        assert_eq!(
            canonical_query_string(&[("prefix", "/a/b"), ("x", "a+b")]),
            "prefix=%2Fa%2Fb&x=a%2Bb"
        );
    }

    fn aws_docs_signer() -> SigV4Signer {
        SigV4Signer::new(
            Credentials::new(
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            ),
            "us-east-1",
        )
    }

    /// The "Example: GET Object" known answer from the AWS SigV4
    /// documentation (bucket `examplebucket`, key `test.txt`, signed
    /// `range` header).
    #[test]
    fn aws_docs_get_object_known_answer() {
        let signed = aws_docs_signer().sign(&SignRequest {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            path: "/test.txt",
            query: &[],
            headers: &[("range", "bytes=0-9")],
            payload_hash: EMPTY_BODY_SHA256,
            timestamp_unix: 1_369_353_600,
        });

        let expected_canonical = "GET\n/test.txt\n\n\
            host:examplebucket.s3.amazonaws.com\n\
            range:bytes=0-9\n\
            x-amz-content-sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n\
            x-amz-date:20130524T000000Z\n\n\
            host;range;x-amz-content-sha256;x-amz-date\n\
            e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(signed.canonical_request(), expected_canonical);
        assert_eq!(
            signed.string_to_sign(),
            "AWS4-HMAC-SHA256\n20130524T000000Z\n\
             20130524/us-east-1/s3/aws4_request\n\
             7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
        );
        assert_eq!(
            signed.signature(),
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(
            signed.signed_headers(),
            "host;range;x-amz-content-sha256;x-amz-date"
        );
        assert_eq!(
            signed.authorization(),
            "AWS4-HMAC-SHA256 \
             Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        assert_eq!(signed.header("x-amz-date"), Some("20130524T000000Z"));
        assert_eq!(
            signed.header("X-Amz-Content-Sha256"),
            Some(EMPTY_BODY_SHA256)
        );
        assert!(signed.header("x-amz-security-token").is_none());
    }

    /// Deterministic self-check for a session-token request over a
    /// non-default port with a query string and an unsigned payload.
    /// The expected signature was computed independently from the SigV4
    /// specification (not by this crate).
    #[test]
    fn session_token_signing_known_answer() {
        let signer = SigV4Signer::new(
            Credentials::new("AKIDEXAMPLE", "SECRETKEYEXAMPLE")
                .with_session_token("SESSIONTOKENEXAMPLE"),
            "eu-west-2",
        );
        let signed = signer.sign(&SignRequest {
            method: "GET",
            host: "minio.local:9000",
            path: "/my-bucket/dir/object bin.bin",
            query: &[("partNumber", "2"), ("uploadId", "abc/def")],
            headers: &[("range", "bytes=10-19")],
            payload_hash: UNSIGNED_PAYLOAD,
            timestamp_unix: 1_700_000_000,
        });
        assert_eq!(signed.canonical_uri(), "/my-bucket/dir/object%20bin.bin");
        assert_eq!(
            signed.signed_headers(),
            "host;range;x-amz-content-sha256;x-amz-date;x-amz-security-token"
        );
        assert_eq!(
            signed.header("x-amz-security-token"),
            Some("SESSIONTOKENEXAMPLE")
        );
        assert!(signed
            .canonical_request()
            .contains("x-amz-content-sha256:UNSIGNED-PAYLOAD\n"));
        assert_eq!(
            signed.canonical_request(),
            "GET\n/my-bucket/dir/object%20bin.bin\n\
             partNumber=2&uploadId=abc%2Fdef\n\
             host:minio.local:9000\n\
             range:bytes=10-19\n\
             x-amz-content-sha256:UNSIGNED-PAYLOAD\n\
             x-amz-date:20231114T221320Z\n\
             x-amz-security-token:SESSIONTOKENEXAMPLE\n\n\
             host;range;x-amz-content-sha256;x-amz-date;x-amz-security-token\n\
             UNSIGNED-PAYLOAD"
        );
        assert_eq!(
            signed.signature(),
            "c05c63ab46c57704730a81bd337cbaf573700f48500b6650a3521106103c12bb"
        );
    }

    #[test]
    fn debug_redacts_secrets() {
        let credentials = Credentials::new("AKIDEXAMPLE", "super-secret-key")
            .with_session_token("secret-session-token");
        let debug = format!("{credentials:?}");
        assert!(!debug.contains("super-secret-key"), "{debug}");
        assert!(!debug.contains("secret-session-token"), "{debug}");
        assert!(debug.contains("AKIDEXAMPLE"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");

        let signer = SigV4Signer::new(credentials, "us-east-1");
        let signed = signer.sign(&SignRequest {
            method: "GET",
            host: "example.com",
            path: "/bucket/key",
            query: &[],
            headers: &[],
            payload_hash: EMPTY_BODY_SHA256,
            timestamp_unix: 1_369_353_600,
        });
        let debug = format!("{signed:?}");
        assert!(!debug.contains(signed.signature()), "{debug}");
        assert!(!debug.contains("secret-session-token"), "{debug}");
        assert!(!debug.contains("AWS4-HMAC-SHA256 Credential"), "{debug}");
    }
}
