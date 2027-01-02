//! Hugging Face Hub locator — lazy, ranged reads of `.lim` slabs
//! hosted in Hugging Face model, dataset and space repositories
//! (#689).
//!
//! ## URI form
//!
//! ```text
//! hf://[models|datasets|spaces/]OWNER/REPO/PATH[@REVISION]
//! ```
//!
//! - The repository type defaults to a **model** repository when
//!   omitted; `models/`, `datasets/` and `spaces/` select explicitly.
//! - `REVISION` is a branch, tag or commit hash (default `main`).
//! - `PATH` is the file path inside the repository (for a slab locator,
//!   the sidecar file name or a path prefix).
//!
//! The locator resolves the URI to the Hub's HTTP resolve endpoint:
//!
//! ```text
//! <endpoint>/[datasets|spaces/]OWNER/REPO/resolve/REVISION/PATH
//! ```
//!
//! with path segments and the revision percent-encoded, then issues
//! ordinary `Range` requests through [`HttpLocator`] — the same
//! keep-alive, TLS, retry, failover, budget and disk-cache machinery as
//! the other remote locators. No new dependencies and no network code
//! in default builds: the module is gated on the `http` feature and
//! `https://` endpoints need `http-tls` (the default
//! `https://huggingface.co` endpoint needs both).
//!
//! ## Redirects
//!
//! The Hub resolve endpoint typically answers with a `302` to a signed
//! CDN URL. The locator follows up to five redirects while preserving
//! the `Range` header; the `Authorization` bearer token is sent only to
//! the original origin and stripped on any cross-origin redirect, and
//! an `https://` URL never follows a redirect to `http://`.
//!
//! ## Authentication
//!
//! Public repositories need no token. A token is read from `HF_TOKEN`,
//! then `HF_TOKEN_PATH`, then `$HF_HOME/token`, then
//! `$HOME/.cache/huggingface/token` (the standard `huggingface_hub`
//! token location). Tokens are never accepted on the command line,
//! never logged, never included in errors, and redacted from `Debug`
//! output. The token is sent as `Authorization: Bearer <token>` only
//! to the configured Hub endpoint origin.

#![cfg(feature = "http")]

use std::fmt;
use std::path::PathBuf;

use crate::fetch::{Locator, LocatorError};
use crate::http_locator::HttpLocator;

/// Default Hugging Face Hub endpoint.
pub const DEFAULT_HF_ENDPOINT: &str = "https://huggingface.co";

/// Environment variable carrying the Hugging Face access token.
pub const HF_TOKEN_ENV: &str = "HF_TOKEN";

/// A locator that fetches bytes from Hugging Face Hub repositories
/// through the resolve endpoint.
///
/// Build with [`HfLocator::new`] (or [`HfLocator::from_env`] to pick
/// up a token), [`HfLocator::with_endpoint`] for a custom Hub/mirror,
/// and [`HfLocator::with_token`] for an explicit token. `Debug`
/// redacts the token.
#[derive(Clone)]
pub struct HfLocator {
    endpoint: String,
    inner: HttpLocator,
    token: Option<String>,
}

impl fmt::Debug for HfLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HfLocator")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl HfLocator {
    /// Create a locator pointing at the default Hugging Face Hub
    /// endpoint (`https://huggingface.co`) with no token.
    #[must_use]
    pub fn new() -> Self {
        Self::with_endpoint(DEFAULT_HF_ENDPOINT)
    }

    /// Create a locator pointing at a custom Hub or mock endpoint,
    /// using a default [`HttpLocator`] transport.
    #[must_use]
    pub fn with_endpoint(endpoint: impl Into<String>) -> Self {
        Self::with_endpoint_and_locator(endpoint, HttpLocator::new())
    }

    /// Compose a locator with a pre-built [`HttpLocator`] (for example
    /// one carrying `--ca-cert` trust anchors or HTTP/2 settings).
    #[must_use]
    pub fn with_endpoint_and_locator(endpoint: impl Into<String>, inner: HttpLocator) -> Self {
        let mut endpoint = endpoint.into();
        while endpoint.ends_with('/') {
            endpoint.pop();
        }
        Self {
            endpoint,
            inner,
            token: None,
        }
    }

    /// Attach an access token. Empty or whitespace-only values clear
    /// the token. The token is sent as a bearer credential to the
    /// configured endpoint origin and never logged.
    #[must_use]
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        let token = token.into();
        let trimmed = token.trim();
        self.token = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        };
        self
    }

    /// Attach the token from `HF_TOKEN`, `HF_TOKEN_PATH`, or the
    /// standard Hugging Face token file, if one is set. An explicit
    /// [`HfLocator::with_token`] wins over the environment.
    #[must_use]
    pub fn with_env_token(mut self) -> Self {
        if self.token.is_none() {
            self.token = read_token_from_env_or_config();
        }
        self
    }

    /// Create a locator pointing at the default endpoint, with a token
    /// from `HF_TOKEN` / the Hugging Face token file when present.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_with_endpoint(None)
    }

    /// Create a locator with an optional endpoint override
    /// (`None` uses [`DEFAULT_HF_ENDPOINT`]) and a token from
    /// `HF_TOKEN` / the Hugging Face token file when present.
    #[must_use]
    pub fn from_env_with_endpoint(endpoint: Option<&str>) -> Self {
        let base = match endpoint {
            Some(endpoint) => Self::with_endpoint(endpoint),
            None => Self::new(),
        };
        base.with_env_token()
    }

    /// Resolve an `hf://` URI to the Hub resolve URL.
    ///
    /// # Errors
    ///
    /// - [`LocatorError::UnsupportedScheme`] if the URI is not `hf://`.
    /// - [`LocatorError::InvalidUri`] for a malformed reference: empty
    ///   owner/repo/path, empty path segments, `.`/`..` segments, an
    ///   empty revision, or characters not allowed in owner/repo names.
    pub fn resolve_url(&self, uri: &str) -> Result<String, LocatorError> {
        let rest = uri
            .strip_prefix("hf://")
            .ok_or_else(|| LocatorError::UnsupportedScheme {
                scheme: scheme_of(uri).to_owned(),
            })?;
        if rest.is_empty() {
            return Err(LocatorError::InvalidUri {
                reason: "hf URI is empty".into(),
            });
        }
        let (reference, revision) = match rest.rsplit_once('@') {
            Some((reference, revision)) => {
                if revision.is_empty() {
                    return Err(LocatorError::InvalidUri {
                        reason: "hf URI has an empty revision".into(),
                    });
                }
                (reference, revision)
            }
            None => (rest, "main"),
        };
        if reference.contains('@') {
            return Err(LocatorError::InvalidUri {
                reason: "hf URI has an invalid revision (multiple '@' separators)".into(),
            });
        }
        let segments: Vec<&str> = reference.split('/').collect();
        if segments.iter().any(|segment| segment.is_empty()) {
            return Err(LocatorError::InvalidUri {
                reason: "hf URI has an empty path segment".into(),
            });
        }
        let (repo_prefix, remaining) = match segments[0] {
            "models" => ("", &segments[1..]),
            "datasets" => ("datasets/", &segments[1..]),
            "spaces" => ("spaces/", &segments[1..]),
            _ => ("", &segments[..]),
        };
        if remaining.len() < 3 {
            return Err(LocatorError::InvalidUri {
                reason: "hf URI must name [models|datasets|spaces/]owner/repo/path[@revision]"
                    .into(),
            });
        }
        let owner = remaining[0];
        let repo = remaining[1];
        validate_repo_part("owner", owner)?;
        validate_repo_part("repo", repo)?;
        validate_revision(revision)?;

        let mut encoded_segments: Vec<String> = Vec::with_capacity(remaining.len() - 2);
        for segment in &remaining[2..] {
            if *segment == "." || *segment == ".." {
                return Err(LocatorError::InvalidUri {
                    reason: "hf URI path must not contain '.' or '..' segments".into(),
                });
            }
            if segment.chars().any(char::is_control) {
                return Err(LocatorError::InvalidUri {
                    reason: "hf URI path contains a control character".into(),
                });
            }
            encoded_segments.push(percent_encode(segment));
        }
        Ok(format!(
            "{}/{repo_prefix}{owner}/{repo}/resolve/{}/{}",
            self.endpoint,
            percent_encode(revision),
            encoded_segments.join("/"),
        ))
    }

    /// Build the `Authorization` header list for this locator.
    fn auth_headers(&self) -> Result<Vec<(String, String)>, LocatorError> {
        let Some(token) = &self.token else {
            return Ok(Vec::new());
        };
        if token.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(LocatorError::InvalidUri {
                reason: "HF token contains a control character".into(),
            });
        }
        Ok(vec![(
            "Authorization".to_owned(),
            format!("Bearer {token}"),
        )])
    }
}

impl Default for HfLocator {
    fn default() -> Self {
        Self::new()
    }
}

impl Locator for HfLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        let url = self.resolve_url(uri)?;
        let headers = self.auth_headers()?;
        self.inner.fetch_following_redirects(&url, None, &headers)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        let url = self.resolve_url(uri)?;
        let headers = self.auth_headers()?;
        self.inner
            .fetch_following_redirects(&url, Some((offset, length)), &headers)
    }

    fn scheme(&self) -> &'static str {
        "hf"
    }
}

fn scheme_of(uri: &str) -> &str {
    match uri.find(':') {
        Some(pos) => &uri[..pos],
        None => "",
    }
}

/// Validate a repository owner or name segment: non-empty, not `.` or
/// `..`, and ASCII letters, digits, `-`, `_`, `.` only.
fn validate_repo_part(kind: &str, value: &str) -> Result<(), LocatorError> {
    if value.is_empty() || value == "." || value == ".." {
        return Err(LocatorError::InvalidUri {
            reason: format!("hf URI has an invalid {kind} {value:?}"),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(LocatorError::InvalidUri {
            reason: format!("hf URI has an invalid {kind} {value:?}"),
        });
    }
    Ok(())
}

/// Validate a revision (branch, tag, or commit hash): non-empty, not
/// `.` or `..`, no control characters. Slashes and other reserved
/// characters are percent-encoded into a single URL segment.
fn validate_revision(revision: &str) -> Result<(), LocatorError> {
    if revision.is_empty() || revision == "." || revision == ".." || revision.contains('@') {
        return Err(LocatorError::InvalidUri {
            reason: format!("hf URI has an invalid revision {revision:?}"),
        });
    }
    if revision.chars().any(char::is_control) {
        return Err(LocatorError::InvalidUri {
            reason: "hf URI revision contains a control character".into(),
        });
    }
    Ok(())
}

/// Percent-encode every byte except RFC 3986 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`). Used per path segment so
/// `/` separators survive, and for the revision as a single segment.
fn percent_encode(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Read a token from `HF_TOKEN`, then `HF_TOKEN_PATH`, then
/// `$HF_HOME/token`, then `$HOME/.cache/huggingface/token`. Empty
/// values and unreadable files are treated as unset; the file
/// contents are never logged.
fn read_token_from_env_or_config() -> Option<String> {
    read_token_with(
        |name| std::env::var(name).ok(),
        |path| std::fs::read_to_string(path).ok(),
    )
}

/// Testable token-source resolution: `env` reads one environment
/// variable and `read_file` returns a file's text, if readable.
fn read_token_with<E, R>(env: E, read_file: R) -> Option<String>
where
    E: Fn(&str) -> Option<String>,
    R: Fn(&std::path::Path) -> Option<String>,
{
    fn non_empty(value: String) -> Option<String> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }
    if let Some(token) = env(HF_TOKEN_ENV).and_then(non_empty) {
        return Some(token);
    }
    if let Some(path) = env("HF_TOKEN_PATH").filter(|path| !path.is_empty()) {
        if let Some(token) = read_file(std::path::Path::new(&path)).and_then(non_empty) {
            return Some(token);
        }
    }
    let cache_dir = env("HF_HOME")
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env("HOME")
                .filter(|home| !home.is_empty())
                .map(|home| PathBuf::from(home).join(".cache").join("huggingface"))
        })?;
    read_file(&cache_dir.join("token")).and_then(non_empty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_locator::resolve_redirect_uri;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    // -------------------- URI resolution --------------------

    #[test]
    fn resolves_model_uri_with_default_revision() {
        let loc = HfLocator::new();
        assert_eq!(
            loc.resolve_url("hf://org/repo/slabs/slab-0-abc.bin")
                .unwrap(),
            "https://huggingface.co/org/repo/resolve/main/slabs/slab-0-abc.bin"
        );
    }

    #[test]
    fn resolves_model_uri_with_explicit_type_and_revision() {
        let loc = HfLocator::new();
        assert_eq!(
            loc.resolve_url("hf://models/org/repo/image.lim@v1.2.3")
                .unwrap(),
            "https://huggingface.co/org/repo/resolve/v1.2.3/image.lim"
        );
        assert_eq!(
            loc.resolve_url("hf://org/repo/image.lim@0123456789abcdef")
                .unwrap(),
            "https://huggingface.co/org/repo/resolve/0123456789abcdef/image.lim"
        );
    }

    #[test]
    fn resolves_dataset_uri() {
        let loc = HfLocator::new();
        assert_eq!(
            loc.resolve_url("hf://datasets/org/repo/path/to/image.lim@main")
                .unwrap(),
            "https://huggingface.co/datasets/org/repo/resolve/main/path/to/image.lim"
        );
    }

    #[test]
    fn resolves_space_uri() {
        let loc = HfLocator::new();
        assert_eq!(
            loc.resolve_url("hf://spaces/org/repo/data/image.lim@dev")
                .unwrap(),
            "https://huggingface.co/spaces/org/repo/resolve/dev/data/image.lim"
        );
    }

    #[test]
    fn resolves_custom_endpoint_and_strips_trailing_slash() {
        let loc = HfLocator::with_endpoint("http://127.0.0.1:8080/");
        assert_eq!(
            loc.resolve_url("hf://org/repo/a.bin").unwrap(),
            "http://127.0.0.1:8080/org/repo/resolve/main/a.bin"
        );
    }

    #[test]
    fn percent_encodes_path_segments_and_revision() {
        let loc = HfLocator::new();
        assert_eq!(
            loc.resolve_url("hf://datasets/org/repo/dir/my file #1%.bin@feature/x").unwrap(),
            "https://huggingface.co/datasets/org/repo/resolve/feature%2Fx/dir/my%20file%20%231%25.bin"
        );
        assert_eq!(
            loc.resolve_url("hf://org/repo/caf\u{e9}.bin").unwrap(),
            "https://huggingface.co/org/repo/resolve/main/caf%C3%A9.bin"
        );
        assert_eq!(
            loc.resolve_url("hf://org/repo/a?b=c.bin").unwrap(),
            "https://huggingface.co/org/repo/resolve/main/a%3Fb%3Dc.bin"
        );
    }

    #[test]
    fn rejects_malformed_references() {
        let loc = HfLocator::new();
        let cases = [
            ("http://example.com/x", "scheme"),
            ("hf://", "empty"),
            ("hf://org/repo", "must name"),
            ("hf://datasets/org/repo", "must name"),
            ("hf://org/repo/", "empty path segment"),
            ("hf://org//repo/path", "empty path segment"),
            ("hf://org/repo/../secret", "'.' or '..'"),
            ("hf://org/repo/./file", "'.' or '..'"),
            ("hf://org/repo/file@", "empty revision"),
            ("hf://org/repo/file@..", "invalid revision"),
            ("hf://org/repo/file@a@b", "invalid revision"),
            ("hf://bad owner/repo/file", "invalid owner"),
            ("hf://org/bad*repo/file", "invalid repo"),
        ];
        for (uri, needle) in cases {
            match loc.resolve_url(uri) {
                Err(err) => {
                    let message = err.to_string();
                    assert!(
                        message.contains(needle),
                        "URI {uri} error {message:?} should mention {needle:?}"
                    );
                }
                Ok(url) => panic!("URI {uri} unexpectedly resolved to {url}"),
            }
        }
    }

    #[test]
    fn rejects_control_characters() {
        let loc = HfLocator::new();
        for uri in [
            "hf://org/repo/a\nb.bin",
            "hf://org/repo/a.bin@rev\n",
            "hf://org/repo/a\u{7f}.bin",
        ] {
            assert!(
                loc.resolve_url(uri).is_err(),
                "URI with control character must be rejected: {uri:?}"
            );
        }
    }

    #[test]
    fn token_sources_resolve_in_priority_order() {
        use std::collections::HashMap;
        use std::path::{Path, PathBuf};

        let make_env = |pairs: &[(&str, &str)]| {
            let map: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |name: &str| map.get(name).cloned()
        };
        let token_path = PathBuf::from("/tmp/token-path");
        let hf_home = PathBuf::from("/hfhome");
        let home = PathBuf::from("/home/u");
        let empty_token = PathBuf::from("/tmp/empty-token");
        let hf_home_token = hf_home.join("token");
        let home_token = home.join(".cache").join("huggingface").join("token");
        let mut files: HashMap<PathBuf, &str> = HashMap::new();
        files.insert(token_path.clone(), "  hf_from_token_path\n");
        files.insert(hf_home_token, "hf_from_hf_home\n");
        files.insert(home_token, "hf_from_home_cache\n");
        files.insert(empty_token.clone(), " \n");
        let read_file = |path: &Path| files.get(path).map(|v| (*v).to_owned());
        let token_path = token_path.to_str().expect("utf-8 path");
        let hf_home = hf_home.to_str().expect("utf-8 path");
        let home = home.to_str().expect("utf-8 path");
        let empty_token = empty_token.to_str().expect("utf-8 path");

        // HF_TOKEN wins over every file source.
        let env = make_env(&[
            ("HF_TOKEN", " hf_env_token \n"),
            ("HF_TOKEN_PATH", token_path),
            ("HF_HOME", hf_home),
            ("HOME", home),
        ]);
        assert_eq!(
            read_token_with(env, read_file).as_deref(),
            Some("hf_env_token")
        );

        // Empty HF_TOKEN falls through to HF_TOKEN_PATH.
        let env = make_env(&[
            ("HF_TOKEN", "  "),
            ("HF_TOKEN_PATH", token_path),
            ("HF_HOME", hf_home),
        ]);
        assert_eq!(
            read_token_with(env, read_file).as_deref(),
            Some("hf_from_token_path")
        );

        // An unreadable HF_TOKEN_PATH falls through to HF_HOME/token.
        let env = make_env(&[("HF_TOKEN_PATH", "/nonexistent"), ("HF_HOME", hf_home)]);
        assert_eq!(
            read_token_with(env, read_file).as_deref(),
            Some("hf_from_hf_home")
        );

        // Without HF_HOME, the standard ~/.cache/huggingface/token is used.
        let env = make_env(&[("HOME", home)]);
        assert_eq!(
            read_token_with(env, read_file).as_deref(),
            Some("hf_from_home_cache")
        );

        // Empty token files and no env yield no token.
        let env = make_env(&[("HF_TOKEN_PATH", empty_token)]);
        assert_eq!(read_token_with(env, read_file), None);
        let env = make_env(&[]);
        assert_eq!(read_token_with(env, read_file), None);
    }

    #[test]
    fn scheme_is_hf() {
        assert_eq!(HfLocator::new().scheme(), "hf");
    }

    #[test]
    fn debug_redacts_token() {
        let loc = HfLocator::new().with_token("hf_SUPERSECRET_token_value");
        let rendered = format!("{loc:?}");
        assert!(rendered.contains("HfLocator"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("SUPERSECRET"), "got: {rendered}");
    }

    #[test]
    fn token_control_character_error_does_not_leak_token() {
        let loc = HfLocator::new().with_token("hf_secret\nvalue");
        let err = loc.fetch("hf://org/repo/a.bin").unwrap_err();
        let message = err.to_string();
        assert!(message.contains("control character"), "got: {message}");
        assert!(!message.contains("hf_secret"), "got: {message}");
    }

    // -------------------- mock Hub server --------------------

    struct SeenRequest {
        target: String,
        headers: Vec<(String, String)>,
    }

    impl SeenRequest {
        fn header(&self, name: &str) -> Option<&str> {
            self.headers
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.as_str())
        }
    }

    struct MockResponse {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockResponse {
        fn ok(body: &[u8]) -> Self {
            Self {
                status: 200,
                headers: Vec::new(),
                body: body.to_vec(),
            }
        }

        fn status(status: u16, headers: Vec<(String, String)>, body: &[u8]) -> Self {
            Self {
                status,
                headers,
                body: body.to_vec(),
            }
        }
    }

    struct MockHub {
        addr: String,
        seen: Arc<Mutex<Vec<SeenRequest>>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl MockHub {
        fn start<F>(handler: F) -> Self
        where
            F: Fn(&SeenRequest) -> MockResponse + Send + Sync + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let seen = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread_seen = Arc::clone(&seen);
            let thread_stop = Arc::clone(&stop);
            let handler = Arc::new(handler);
            let handle = thread::spawn(move || {
                while !thread_stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                            serve_one(stream, &handler, &thread_seen);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr: format!("http://{addr}"),
                seen,
                stop,
                handle: Some(handle),
            }
        }

        fn seen(&self) -> Vec<SeenRequest> {
            let mut guard = self.seen.lock().expect("seen lock");
            std::mem::take(&mut *guard)
        }
    }

    impl Drop for MockHub {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn serve_one<F>(stream: TcpStream, handler: &Arc<F>, seen: &Arc<Mutex<Vec<SeenRequest>>>)
    where
        F: Fn(&SeenRequest) -> MockResponse,
    {
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = request_line.split_whitespace();
        let _method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("").to_owned();
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim_end().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.trim().to_owned(), value.trim().to_owned()));
            }
        }
        let request = SeenRequest { target, headers };
        let response = handler(&request);
        seen.lock().expect("seen lock").push(SeenRequest {
            target: request.target.clone(),
            headers: request.headers.clone(),
        });
        let mut writer = stream;
        let reason = match response.status {
            200 => "OK",
            206 => "Partial Content",
            302 => "Found",
            401 => "Unauthorized",
            _ => "Error",
        };
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            response.status,
            response.body.len()
        );
        for (name, value) in &response.headers {
            head.push_str(name);
            head.push_str(": ");
            head.push_str(value);
            head.push_str("\r\n");
        }
        head.push_str("\r\n");
        let _ = writer.write_all(head.as_bytes());
        let _ = writer.write_all(&response.body);
        let _ = writer.flush();
    }

    /// Slice `full` according to the request's `Range` header,
    /// returning `(status, Content-Range, body)`.
    fn ranged(full: &[u8], request: &SeenRequest) -> (u16, Vec<(String, String)>, Vec<u8>) {
        if let Some(range) = request.header("range") {
            let spec = range.strip_prefix("bytes=").expect("bytes range");
            let (start, end) = spec.split_once('-').expect("range dash");
            let start: usize = start.parse().expect("start");
            let end: usize = end.parse().expect("end");
            let last = end.min(full.len().saturating_sub(1));
            let body = full[start..=last].to_vec();
            let content_range = format!("bytes {start}-{last}/{}", full.len());
            return (206, vec![("Content-Range".to_owned(), content_range)], body);
        }
        (200, Vec::new(), full.to_vec())
    }

    #[test]
    fn fetches_and_ranges_without_a_token() {
        let payload = b"hugging-face-slab-bytes".to_vec();
        let payload_for_server = payload.clone();
        let hub = MockHub::start(move |request| {
            let (status, headers, body) = ranged(&payload_for_server, request);
            MockResponse::status(status, headers, &body)
        });
        let loc = HfLocator::with_endpoint(&hub.addr);
        let full = loc
            .fetch("hf://datasets/org/repo/slabs/slab-0.bin@v1")
            .expect("fetch");
        assert_eq!(full, payload);
        let seen = hub.seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].target,
            "/datasets/org/repo/resolve/v1/slabs/slab-0.bin"
        );
        assert!(seen[0].header("authorization").is_none());

        let slice = loc
            .fetch_range("hf://datasets/org/repo/slabs/slab-0.bin@v1", 4, 9)
            .expect("range");
        assert_eq!(slice, payload[4..13]);
    }

    #[test]
    fn sends_bearer_token_only_when_configured() {
        let hub = MockHub::start(|request| {
            if request.header("authorization") == Some("Bearer hf_test_token") {
                let mut response = MockResponse::ok(b"authorized");
                response.status = 200;
                response
            } else {
                MockResponse::status(401, Vec::new(), b"missing token")
            }
        });
        let anonymous = HfLocator::with_endpoint(&hub.addr);
        let err = anonymous.fetch("hf://org/repo/a.bin").unwrap_err();
        assert!(err.to_string().contains("401"), "got: {err}");

        let authed = HfLocator::with_endpoint(&hub.addr).with_token("hf_test_token");
        let data = authed.fetch("hf://org/repo/a.bin").expect("authed fetch");
        assert_eq!(data, b"authorized");
        let seen = hub.seen();
        assert_eq!(seen.len(), 2);
        assert!(seen[0].header("authorization").is_none());
        assert_eq!(
            seen[1].header("authorization"),
            Some("Bearer hf_test_token")
        );
    }

    #[test]
    fn explicit_token_wins_over_env_token_builder() {
        let hub = MockHub::start(|request| {
            if request.header("authorization") == Some("Bearer hf_env_token") {
                MockResponse::ok(b"env")
            } else if request.header("authorization") == Some("Bearer hf_explicit_token") {
                MockResponse::ok(b"explicit")
            } else {
                MockResponse::status(401, Vec::new(), b"missing")
            }
        });
        let loc = HfLocator::with_endpoint(&hub.addr).with_token("hf_explicit_token");
        assert_eq!(loc.fetch("hf://org/repo/a.bin").unwrap(), b"explicit");
        // `with_env_token` keeps an already-attached explicit token.
        let loc = loc.with_env_token();
        assert_eq!(loc.fetch("hf://org/repo/a.bin").unwrap(), b"explicit");
        // The token is not readable through Debug.
        assert!(!format!("{loc:?}").contains("hf_explicit_token"));
    }

    #[test]
    fn follows_cross_origin_redirect_and_strips_authorization() {
        let payload = b"cdn-served-slab".to_vec();
        let cdn_payload = payload.clone();
        let cdn = MockHub::start(move |request| {
            let (status, headers, body) = ranged(&cdn_payload, request);
            MockResponse::status(status, headers, &body)
        });
        let cdn_url = format!("{}/signed/blob?token=cdn-signature", cdn.addr);
        let hub = MockHub::start(move |request| {
            if request.header("authorization") == Some("Bearer hf_origin_token") {
                MockResponse::status(302, vec![("Location".to_owned(), cdn_url.clone())], b"")
            } else {
                MockResponse::status(401, Vec::new(), b"missing origin token")
            }
        });
        let loc = HfLocator::with_endpoint(&hub.addr).with_token("hf_origin_token");
        // A range request must survive the redirect: the CDN sees Range
        // and returns just the requested slice.
        let slice = loc
            .fetch_range("hf://org/repo/slabs/slab-0.bin", 2, 6)
            .expect("redirected range");
        assert_eq!(slice, payload[2..8]);

        let origin_seen = hub.seen();
        assert_eq!(origin_seen.len(), 1);
        assert_eq!(
            origin_seen[0].header("authorization"),
            Some("Bearer hf_origin_token")
        );
        let cdn_seen = cdn.seen();
        assert_eq!(cdn_seen.len(), 1);
        assert_eq!(
            cdn_seen[0].target, "/signed/blob?token=cdn-signature",
            "redirect target path and query must be preserved"
        );
        assert_eq!(cdn_seen[0].header("range"), Some("bytes=2-7"));
        assert!(
            cdn_seen[0].header("authorization").is_none(),
            "bearer token must not be forwarded to the CDN origin"
        );
    }

    #[test]
    fn follows_origin_relative_redirect() {
        let payload = b"relative-redirect-body".to_vec();
        let hub_payload = payload.clone();
        let hub = MockHub::start(move |request| {
            if request.target == "/org/repo/resolve/main/a.bin" {
                MockResponse::status(
                    302,
                    vec![("Location".to_owned(), "/cdn/a.bin".to_owned())],
                    b"",
                )
            } else if request.target == "/cdn/a.bin" {
                let (status, headers, body) = ranged(&hub_payload, request);
                MockResponse::status(status, headers, &body)
            } else {
                MockResponse::status(404, Vec::new(), b"not found")
            }
        });
        let loc = HfLocator::with_endpoint(&hub.addr);
        let data = loc.fetch("hf://org/repo/a.bin").expect("relative redirect");
        assert_eq!(data, payload);
        let seen = hub.seen();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0].target, "/org/repo/resolve/main/a.bin");
        assert_eq!(seen[1].target, "/cdn/a.bin");
    }

    #[test]
    fn rejects_redirect_loops() {
        let hub = MockHub::start(|_request| {
            MockResponse::status(302, vec![("Location".to_owned(), "/loop".to_owned())], b"")
        });
        let loc = HfLocator::with_endpoint(&hub.addr);
        let err = loc.fetch("hf://org/repo/a.bin").unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("redirect chain"),
            "expected redirect bound error, got: {message}"
        );
        assert_eq!(hub.seen().len(), MAX_REDIRECT_EXPECTED_REQUESTS);
    }

    /// Five redirects followed plus the final refused hop.
    const MAX_REDIRECT_EXPECTED_REQUESTS: usize = 6;

    #[test]
    fn redirect_without_location_fails_closed() {
        let hub = MockHub::start(|_request| MockResponse::status(302, Vec::new(), b"no location"));
        let loc = HfLocator::with_endpoint(&hub.addr);
        let err = loc.fetch("hf://org/repo/a.bin").unwrap_err();
        assert!(err.to_string().contains("302"), "got: {err}");
    }

    #[test]
    fn redirect_control_characters_are_rejected() {
        let err = resolve_redirect_uri("http://127.0.0.1:1/org/repo/a.bin", "/bad\nnext")
            .expect_err("control character in Location must fail closed");
        assert!(err.to_string().contains("control character"), "got: {err}");
    }

    #[test]
    fn unsupported_redirect_location_fails_closed() {
        let hub = MockHub::start(|_request| {
            MockResponse::status(
                302,
                vec![("Location".to_owned(), "ftp://example.com/x".to_owned())],
                b"",
            )
        });
        let loc = HfLocator::with_endpoint(&hub.addr);
        let err = loc.fetch("hf://org/repo/a.bin").unwrap_err();
        assert!(
            err.to_string().contains("unsupported redirect Location"),
            "got: {err}"
        );
    }

    #[test]
    fn range_response_without_redirect_works_through_http_locator() {
        // A server that answers 200 instead of 206 is sliced in memory
        // (Locator `fetch_range` contract) — the redirect-following
        // path keeps the same range semantics.
        let payload = vec![b'z'; 64];
        let hub = MockHub::start(move |_request| MockResponse::ok(&payload));
        let loc = HfLocator::with_endpoint(&hub.addr);
        let slice = loc
            .fetch_range("hf://org/repo/a.bin", 10, 5)
            .expect("range");
        assert_eq!(slice, b"zzzzz");
    }
}
