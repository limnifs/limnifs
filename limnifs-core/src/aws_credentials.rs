//! AWS credential providers for S3-compatible object stores (#660).
//!
//! Opt-in behind the `s3-auth` feature (which implies `http`). The
//! standard AWS credential chain is implemented in pure Rust over the
//! existing `sha2`/`serde_json` dependencies and the in-crate
//! [`HttpLocator`] — no `aws-sdk`, no async runtime, no new dependency:
//!
//! 1. **Environment** — `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`
//!    (optional `AWS_SESSION_TOKEN`). Setting only one of the pair is
//!    an error, never a silent unsigned/partial fallback.
//! 2. **Shared profile files** — `AWS_PROFILE` / `AWS_DEFAULT_PROFILE`
//!    (default `default`), read from `AWS_SHARED_CREDENTIALS_FILE`
//!    (default `~/.aws/credentials`) and `AWS_CONFIG_FILE` (default
//!    `~/.aws/config`, sections `[profile <name>]` / `[default]`).
//!    `aws_access_key_id`, `aws_secret_access_key`, optional
//!    `aws_session_token` and `region`. A profile that sets one half
//!    of the credential pair is a configuration error.
//! 3. **Web identity / IRSA** — `AWS_WEB_IDENTITY_TOKEN_FILE` +
//!    `AWS_ROLE_ARN` (optional `AWS_ROLE_SESSION_NAME`) exchanged at
//!    STS `AssumeRoleWithWebIdentity` (GET query form over the
//!    [`HttpLocator`]; endpoint override `AWS_ENDPOINT_URL_STS`,
//!    default `https://sts.<region>.amazonaws.com` or the global
//!    `https://sts.amazonaws.com`). Setting only one of the two is a
//!    configuration error. An `https://` STS endpoint needs the
//!    `http-tls` feature (same fail-closed rule as `https://` slab
//!    locators).
//! 4. **IMDSv2** — `PUT /latest/api/token` then two
//!    `GET .../iam/security-credentials/...` requests against
//!    `AWS_EC2_METADATA_SERVICE_ENDPOINT` (default
//!    `http://169.254.169.254`), short timeout so a non-EC2 host does
//!    not stall the read path. `AWS_EC2_METADATA_DISABLED=true` skips
//!    it. IMDSv1 is never used (no token → no credentials).
//!
//! Secrets never appear in `Debug` output: [`ResolvedCredentials`]
//! delegates to [`Credentials`]'s redacted `Debug`, and the module
//! never logs request headers or bodies.

#![cfg(feature = "s3-auth")]

use std::collections::HashMap;
use std::time::Duration;

use crate::fetch::{Locator, LocatorError};
use crate::http_locator::HttpLocator;
use crate::sigv4::{uri_encode, Credentials};

/// Shared-credentials file path relative to `$HOME` (or `%USERPROFILE%`
/// on Windows).
pub const DEFAULT_SHARED_CREDENTIALS_FILE: &str = ".aws/credentials";

/// Config file path relative to `$HOME` (or `%USERPROFILE%`).
pub const DEFAULT_CONFIG_FILE: &str = ".aws/config";

/// Link-local EC2 instance metadata endpoint (IMDSv2).
pub const DEFAULT_IMDS_ENDPOINT: &str = "http://169.254.169.254";

/// Global AWS STS endpoint used for `AssumeRoleWithWebIdentity` when no
/// region is configured.
pub const DEFAULT_STS_ENDPOINT: &str = "https://sts.amazonaws.com";

/// Default IMDSv2 session-token TTL (seconds), sent as
/// `X-aws-ec2-metadata-token-ttl-seconds`.
pub const IMDS_TOKEN_TTL_SECONDS: u64 = 21_600;

/// Connect/read timeout for IMDSv2 probes: short, so a host that is not
/// an EC2 instance (or has metadata blocked) falls through quickly.
pub const IMDS_TIMEOUT: Duration = Duration::from_millis(500);

/// Largest STS / IMDS response body accepted (credential documents are
/// well under this; a hostile endpoint cannot force an unbounded read).
const MAX_CREDENTIAL_RESPONSE_BYTES: usize = 256 * 1024;

/// Largest web-identity token file read.
const MAX_TOKEN_FILE_BYTES: u64 = 64 * 1024;

/// Where a resolved credential set came from (diagnostics; carries no
/// secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSource {
    /// `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` environment pair.
    Environment,
    /// A shared profile file section (the profile name).
    Profile(String),
    /// STS `AssumeRoleWithWebIdentity` for the given role ARN.
    WebIdentity {
        /// The role ARN assumed (`AWS_ROLE_ARN`).
        role_arn: String,
    },
    /// EC2 instance metadata service v2.
    ImdsV2,
}

impl CredentialSource {
    /// Stable lowercase label (`"environment"`, `"profile"`,
    /// `"web-identity"`, `"imdsv2"`) for logs and metrics.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Environment => "environment",
            Self::Profile(_) => "profile",
            Self::WebIdentity { .. } => "web-identity",
            Self::ImdsV2 => "imdsv2",
        }
    }
}

/// Resolved AWS credentials plus provenance. `Debug` redacts the
/// secret access key and session token (via [`Credentials`]'s `Debug`).
#[derive(Clone)]
pub struct ResolvedCredentials {
    credentials: Credentials,
    source: CredentialSource,
    expiration_unix: Option<u64>,
}

impl ResolvedCredentials {
    /// The credentials for [`crate::sigv4::SigV4Signer`].
    #[must_use]
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    /// Which provider produced them.
    #[must_use]
    pub fn source(&self) -> &CredentialSource {
        &self.source
    }

    /// Expiry of temporary credentials in seconds since the Unix
    /// epoch, when the provider reported one (STS / IMDSv2).
    #[must_use]
    pub const fn expiration_unix(&self) -> Option<u64> {
        self.expiration_unix
    }

    /// Consume into the bare [`Credentials`].
    #[must_use]
    pub fn into_credentials(self) -> Credentials {
        self.credentials
    }
}

impl std::fmt::Debug for ResolvedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedCredentials")
            .field("credentials", &self.credentials)
            .field("source", &self.source)
            .field("expiration_unix", &self.expiration_unix)
            .finish()
    }
}

/// Read one environment variable, treating an empty (or whitespace-only)
/// value as unset.
fn env_value(get: &dyn Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    let value = get(name)?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// A `LocatorError::Io` with `InvalidInput` for a credential
/// configuration problem.
fn config_error(message: impl Into<String>) -> LocatorError {
    LocatorError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        message.into(),
    ))
}

/// The error for a missing credential environment variable.
fn missing_env(name: &str) -> LocatorError {
    config_error(format!(
        "S3 signing configuration: environment variable {name} is not set"
    ))
}

/// Parse an AWS INI file (shared credentials or config) into
/// `section -> key -> value`.
///
/// Section headers are `[name]`; `key = value` splits on the first `=`
/// with both sides trimmed; lines whose first non-space character is
/// `#` or `;` are comments; blank lines are ignored. Keys outside a
/// section are ignored.
#[must_use]
pub fn parse_aws_ini(text: &str) -> HashMap<String, HashMap<String, String>> {
    let mut sections: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut current: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = header.trim();
            if !name.is_empty() {
                sections.entry(name.to_owned()).or_default();
                current = Some(name.to_owned());
            }
            continue;
        }
        let Some(section) = current.as_deref() else {
            continue;
        };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        if key.is_empty() {
            continue;
        }
        if let Some(map) = sections.get_mut(section) {
            map.insert(key, value.to_owned());
        }
    }
    sections
}

/// The environment's home directory (`HOME`, or `USERPROFILE` on
/// Windows), for the default `~/.aws/...` paths.
fn home_dir(get: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    env_value(get, "HOME").or_else(|| env_value(get, "USERPROFILE"))
}

/// Join `relative` under the home directory, or `None` when the home
/// directory is unknown.
fn home_path(get: &dyn Fn(&str) -> Option<String>, relative: &str) -> Option<String> {
    let home = home_dir(get)?;
    Some(format!(
        "{}{}{relative}",
        home.trim_end_matches(['/', '\\']),
        std::path::MAIN_SEPARATOR
    ))
}

/// Read one INI file through `read_file`; a missing file is an empty
/// table (the profile simply does not exist), other I/O errors are
/// reported.
fn read_ini_file(
    path: Option<&str>,
    read_file: &dyn Fn(&str) -> Result<String, std::io::Error>,
) -> Result<HashMap<String, HashMap<String, String>>, LocatorError> {
    let Some(path) = path else {
        return Ok(HashMap::new());
    };
    match read_file(path) {
        Ok(text) => Ok(parse_aws_ini(&text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HashMap::new()),
        Err(e) => Err(LocatorError::Io(std::io::Error::new(
            e.kind(),
            format!("AWS config file {path}: {e}"),
        ))),
    }
}

/// The selected AWS profile name (`AWS_PROFILE`, then
/// `AWS_DEFAULT_PROFILE`, then `"default"`).
fn selected_profile(get: &dyn Fn(&str) -> Option<String>) -> String {
    env_value(get, "AWS_PROFILE")
        .or_else(|| env_value(get, "AWS_DEFAULT_PROFILE"))
        .unwrap_or_else(|| "default".to_owned())
}

/// First non-empty value of `key` across `sections` (in priority
/// order), trimmed.
fn section_field(sections: &[&HashMap<String, String>], key: &str) -> Option<String> {
    for section in sections {
        if let Some(value) = section.get(key) {
            let value = value.trim();
            if !value.is_empty() {
                return Some(value.to_owned());
            }
        }
    }
    None
}

struct ProfileLookup {
    profile: String,
    credentials: Option<Credentials>,
    region: Option<String>,
}

/// Parse the selected profile out of the shared credentials and config
/// files. Credentials win over config when both set them; a profile
/// that sets exactly one half of the access-key pair is an error.
fn lookup_profile(
    get: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Result<String, std::io::Error>,
) -> Result<ProfileLookup, LocatorError> {
    let profile = selected_profile(get);
    let credentials_path = env_value(get, "AWS_SHARED_CREDENTIALS_FILE")
        .or_else(|| home_path(get, DEFAULT_SHARED_CREDENTIALS_FILE));
    let config_path =
        env_value(get, "AWS_CONFIG_FILE").or_else(|| home_path(get, DEFAULT_CONFIG_FILE));
    let credentials_ini = read_ini_file(credentials_path.as_deref(), read_file)?;
    let config_ini = read_ini_file(config_path.as_deref(), read_file)?;

    let config_section = format!("profile {profile}");
    let config_alternate = if profile == "default" {
        Some("default".to_owned())
    } else {
        None
    };
    let credentials_section = credentials_ini.get(&profile);
    let config_profile = config_ini.get(&config_section).or_else(|| {
        config_alternate
            .as_deref()
            .and_then(|name| config_ini.get(name))
    });
    let mut sections: Vec<&HashMap<String, String>> = Vec::with_capacity(2);
    if let Some(section) = credentials_section {
        sections.push(section);
    }
    if let Some(section) = config_profile {
        sections.push(section);
    }

    let access_key = section_field(&sections, "aws_access_key_id");
    let secret_key = section_field(&sections, "aws_secret_access_key");
    let credentials = match (access_key, secret_key) {
        (None, None) => None,
        (Some(_), None) => {
            return Err(config_error(format!(
                "S3 signing configuration: AWS profile {profile:?} sets aws_access_key_id but not aws_secret_access_key"
            )));
        }
        (None, Some(_)) => {
            return Err(config_error(format!(
                "S3 signing configuration: AWS profile {profile:?} sets aws_secret_access_key but not aws_access_key_id"
            )));
        }
        (Some(access), Some(secret)) => {
            let mut creds = Credentials::new(access, secret);
            if let Some(token) = section_field(&sections, "aws_session_token") {
                creds = creds.with_session_token(token);
            }
            Some(creds)
        }
    };
    let region = section_field(&sections, "region");
    Ok(ProfileLookup {
        profile,
        credentials,
        region,
    })
}

/// Resolve credentials from the shared profile files (#660).
///
/// Returns `Ok(None)` when no profile section carries a credential
/// pair (the profile may exist for its `region` only). A half-set pair
/// is an error naming the profile and the missing key.
///
/// # Errors
///
/// [`LocatorError::Io`] (`InvalidInput`) for a half-configured profile,
/// or the underlying read error when a config/credentials file exists
/// but cannot be read.
pub fn resolve_profile_credentials(
    get: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Result<String, std::io::Error>,
) -> Result<Option<(String, Credentials)>, LocatorError> {
    let lookup = lookup_profile(get, read_file)?;
    Ok(lookup
        .credentials
        .map(|credentials| (lookup.profile, credentials)))
}

/// Resolve the `region` from the selected profile's shared credentials
/// or config section (`AWS_PROFILE` / `AWS_DEFAULT_PROFILE`, default
/// `default`), when set.
///
/// # Errors
///
/// Same as [`resolve_profile_credentials`].
pub fn resolve_profile_region(
    get: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Result<String, std::io::Error>,
) -> Result<Option<String>, LocatorError> {
    Ok(lookup_profile(get, read_file)?.region)
}

/// Resolve credentials from the standard AWS environment variables:
/// `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (optional
/// `AWS_SESSION_TOKEN`).
///
/// Returns `Ok(None)` when neither variable is set. Setting only one of
/// the pair is an error naming the missing variable.
///
/// # Errors
///
/// [`LocatorError::Io`] (`InvalidInput`) for a half-set environment
/// pair.
pub fn resolve_env_credentials(
    get: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<Credentials>, LocatorError> {
    let access_key = env_value(get, "AWS_ACCESS_KEY_ID");
    let secret_key = env_value(get, "AWS_SECRET_ACCESS_KEY");
    match (access_key, secret_key) {
        (None, None) => Ok(None),
        (Some(_), None) => Err(missing_env("AWS_SECRET_ACCESS_KEY")),
        (None, Some(_)) => Err(missing_env("AWS_ACCESS_KEY_ID")),
        (Some(access), Some(secret)) => {
            let mut credentials = Credentials::new(access, secret);
            if let Some(token) = env_value(get, "AWS_SESSION_TOKEN") {
                credentials = credentials.with_session_token(token);
            }
            Ok(Some(credentials))
        }
    }
}

/// Read and validate the web-identity token file (trimmed; empty or
/// oversized files are configuration errors).
fn read_web_identity_token(
    path: &str,
    read_file: &dyn Fn(&str) -> Result<String, std::io::Error>,
) -> Result<String, LocatorError> {
    let text = read_file(path).map_err(|e| {
        config_error(format!(
            "S3 signing configuration: AWS_WEB_IDENTITY_TOKEN_FILE {path:?}: {e}"
        ))
    })?;
    if text.len() as u64 > MAX_TOKEN_FILE_BYTES {
        return Err(config_error(format!(
            "S3 signing configuration: AWS_WEB_IDENTITY_TOKEN_FILE {path:?} exceeds {MAX_TOKEN_FILE_BYTES} bytes"
        )));
    }
    let token = text.trim();
    if token.is_empty() {
        return Err(config_error(format!(
            "S3 signing configuration: AWS_WEB_IDENTITY_TOKEN_FILE {path:?} is empty"
        )));
    }
    Ok(token.to_owned())
}

/// Extract the text of the first `<tag>...</tag>` element (simple
/// response documents; XML entities are unescaped).
fn xml_tag(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let rest = &text[start..];
    let end = rest.find(&close)?;
    let raw = &rest[..end];
    Some(
        raw.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&"),
    )
}

/// Convert `YYYY-MM-DDTHH:MM:SSZ` (UTC) to seconds since the Unix
/// epoch. `None` for anything else.
fn parse_iso8601_utc(text: &str) -> Option<u64> {
    let text = text.trim();
    if !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || (bytes[10] != b'T' && bytes[10] != b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = text[0..4].parse().ok()?;
    let month: u32 = text[5..7].parse().ok()?;
    let day: u32 = text[8..10].parse().ok()?;
    let hour: u64 = text[11..13].parse().ok()?;
    let minute: u64 = text[14..16].parse().ok()?;
    let second: u64 = text[17..19].parse().ok()?;
    if !matches!(month, 1..=12) || !matches!(day, 1..=31) || hour > 23 || minute > 59 || second > 60
    {
        return None;
    }
    let rest = &text[19..];
    if !rest.ends_with('Z') {
        return None;
    }
    // Howard Hinnant's days-from-civil algorithm.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((month + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return None;
    }
    let secs = u64::try_from(days).ok()? * 86_400 + hour * 3_600 + minute * 60 + second;
    Some(secs)
}

/// Resolve credentials through web identity / IRSA (#660):
/// `AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` (optional
/// `AWS_ROLE_SESSION_NAME`) are exchanged at STS
/// `AssumeRoleWithWebIdentity` over `http`.
///
/// Returns `Ok(None)` when neither variable is set; setting only one is
/// an error. The STS endpoint is `AWS_ENDPOINT_URL_STS`, else the
/// regional `https://sts.<region>.amazonaws.com` when a region is
/// configured, else [`DEFAULT_STS_ENDPOINT`].
///
/// # Errors
///
/// [`LocatorError::Io`] (`InvalidInput`) for a half configuration, an
/// unreadable/empty token file, or a malformed/unsuccessful STS
/// response; the locator's own error when the STS request fails
/// (including `UnsupportedScheme` for an `https://` endpoint without
/// the `http-tls` feature).
pub fn resolve_web_identity(
    get: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Result<String, std::io::Error>,
    http: &HttpLocator,
) -> Result<Option<ResolvedCredentials>, LocatorError> {
    let token_file = env_value(get, "AWS_WEB_IDENTITY_TOKEN_FILE");
    let role_arn = env_value(get, "AWS_ROLE_ARN");
    let (token_file, role_arn) = match (token_file, role_arn) {
        (None, None) => return Ok(None),
        (Some(_), None) => {
            return Err(config_error(
                "S3 signing configuration: AWS_WEB_IDENTITY_TOKEN_FILE is set but AWS_ROLE_ARN is not",
            ));
        }
        (None, Some(_)) => {
            return Err(config_error(
                "S3 signing configuration: AWS_ROLE_ARN is set but AWS_WEB_IDENTITY_TOKEN_FILE is not",
            ));
        }
        (Some(token_file), Some(role_arn)) => (token_file, role_arn),
    };
    let session_name =
        env_value(get, "AWS_ROLE_SESSION_NAME").unwrap_or_else(|| "limnifs-session".to_owned());
    let token = read_web_identity_token(&token_file, read_file)?;

    let endpoint = env_value(get, "AWS_ENDPOINT_URL_STS").unwrap_or_else(|| {
        match env_value(get, "AWS_REGION").or_else(|| env_value(get, "AWS_DEFAULT_REGION")) {
            Some(region) => format!("https://sts.{region}.amazonaws.com"),
            None => DEFAULT_STS_ENDPOINT.to_owned(),
        }
    });
    let endpoint = endpoint.trim_end_matches('/');
    let uri = format!(
        "{endpoint}/?Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}",
        uri_encode(&role_arn, true),
        uri_encode(&session_name, true),
        uri_encode(&token, true),
    );
    let client = http
        .clone()
        .with_max_response_bytes(MAX_CREDENTIAL_RESPONSE_BYTES);
    let body = client.fetch(&uri).map_err(|e| {
        config_error(format!(
            "S3 signing configuration: STS AssumeRoleWithWebIdentity request failed: {e}"
        ))
    })?;
    let text = String::from_utf8(body).map_err(|_| {
        config_error(
            "S3 signing configuration: STS AssumeRoleWithWebIdentity response is not UTF-8",
        )
    })?;
    let access_key = xml_tag(&text, "AccessKeyId")
        .ok_or_else(|| config_error("S3 signing configuration: STS response has no AccessKeyId"))?;
    let secret_key = xml_tag(&text, "SecretAccessKey").ok_or_else(|| {
        config_error("S3 signing configuration: STS response has no SecretAccessKey")
    })?;
    let session_token = xml_tag(&text, "SessionToken").ok_or_else(|| {
        config_error("S3 signing configuration: STS response has no SessionToken")
    })?;
    let expiration_unix = xml_tag(&text, "Expiration").and_then(|e| parse_iso8601_utc(&e));
    let credentials = Credentials::new(access_key, secret_key).with_session_token(session_token);
    Ok(Some(ResolvedCredentials {
        credentials,
        source: CredentialSource::WebIdentity { role_arn },
        expiration_unix,
    }))
}

/// Resolve credentials from EC2 instance metadata v2 (#660).
///
/// Flow: `PUT <endpoint>/latest/api/token` with
/// `X-aws-ec2-metadata-token-ttl-seconds`, then
/// `GET .../latest/meta-data/iam/security-credentials/` for the role
/// name and `GET .../security-credentials/<role>` for the JSON
/// credential document. `AWS_EC2_METADATA_SERVICE_ENDPOINT` overrides
/// the endpoint; `AWS_EC2_METADATA_DISABLED=true` skips the probe.
///
/// Returns `Ok(None)` when IMDS is disabled, unreachable (connection
/// error/timeout), answers 404 (no instance profile), or the role list
/// is empty. IMDSv1 is never used: a token-endpoint failure (e.g. 403
/// or 405) yields `Ok(None)`, not an unauthenticated fallback.
///
/// # Errors
///
/// [`LocatorError::Io`] (`InvalidInput`) for a malformed credential
/// document or an unexpected non-200 IMDS status after a token was
/// obtained.
pub fn resolve_imdsv2(
    get: &dyn Fn(&str) -> Option<String>,
    http: &HttpLocator,
) -> Result<Option<ResolvedCredentials>, LocatorError> {
    if env_value(get, "AWS_EC2_METADATA_DISABLED")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        return Ok(None);
    }
    let endpoint = env_value(get, "AWS_EC2_METADATA_SERVICE_ENDPOINT")
        .unwrap_or_else(|| DEFAULT_IMDS_ENDPOINT.to_owned());
    let endpoint = endpoint.trim_end_matches('/').to_owned();
    let ttl = env_value(get, "AWS_EC2_METADATA_TOKEN_TTL_SECONDS")
        .unwrap_or_else(|| IMDS_TOKEN_TTL_SECONDS.to_string());
    let client = http
        .clone()
        .with_timeout(IMDS_TIMEOUT)
        .with_max_response_bytes(MAX_CREDENTIAL_RESPONSE_BYTES);

    // 1. PUT the session token.
    let token_uri = format!("{endpoint}/latest/api/token");
    let (status, body) = match client.request_raw(
        "PUT",
        &token_uri,
        &[("X-aws-ec2-metadata-token-ttl-seconds".to_owned(), ttl)],
    ) {
        Ok(pair) => pair,
        // Not on EC2 / IMDS blocked / non-http endpoint: no credentials.
        Err(LocatorError::Io(_)) | Err(LocatorError::UnsupportedScheme { .. }) => return Ok(None),
        Err(other) => return Err(other),
    };
    if status != 200 {
        // 403/404/405: IMDSv2 unavailable (possibly an IMDSv1-only
        // proxy). Fail closed to the next chain step; never fall back
        // to IMDSv1.
        return Ok(None);
    }
    let token = match String::from_utf8(body) {
        Ok(text) => text.trim().to_owned(),
        Err(_) => {
            return Err(config_error(
                "S3 signing configuration: IMDSv2 token response is not UTF-8",
            ))
        }
    };
    if token.is_empty() {
        return Err(config_error(
            "S3 signing configuration: IMDSv2 token response is empty",
        ));
    }
    let token_header = [("X-aws-ec2-metadata-token".to_owned(), token)];

    // 2. The instance role name.
    let role_uri = format!("{endpoint}/latest/meta-data/iam/security-credentials/");
    let (status, body) = client.request_raw("GET", &role_uri, &token_header)?;
    if status == 404 {
        return Ok(None);
    }
    if status != 200 {
        return Err(config_error(format!(
            "S3 signing configuration: IMDSv2 role listing returned HTTP {status}"
        )));
    }
    let role_list = String::from_utf8(body)
        .map_err(|_| config_error("S3 signing configuration: IMDSv2 role listing is not UTF-8"))?;
    let Some(role) = role_list
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
    else {
        return Ok(None);
    };

    // 3. The credential document for that role.
    let credential_uri = format!(
        "{endpoint}/latest/meta-data/iam/security-credentials/{}",
        uri_encode(role, true)
    );
    let (status, body) = client.request_raw("GET", &credential_uri, &token_header)?;
    if status != 200 {
        return Err(config_error(format!(
            "S3 signing configuration: IMDSv2 credential document returned HTTP {status}"
        )));
    }
    let document: serde_json::Value = serde_json::from_slice(&body).map_err(|e| {
        config_error(format!(
            "S3 signing configuration: IMDSv2 credential document is not JSON: {e}"
        ))
    })?;
    let field = |name: &str| -> Result<String, LocatorError> {
        document
            .get(name)
            .and_then(serde_json::Value::as_str)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                config_error(format!(
                    "S3 signing configuration: IMDSv2 credential document has no {name}"
                ))
            })
    };
    let credentials = Credentials::new(field("AccessKeyId")?, field("SecretAccessKey")?)
        .with_session_token(field("Token")?);
    let expiration_unix = document
        .get("Expiration")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_iso8601_utc);
    Ok(Some(ResolvedCredentials {
        credentials,
        source: CredentialSource::ImdsV2,
        expiration_unix,
    }))
}

/// Resolve credentials through the full AWS credential chain (#660):
/// environment → shared profile files → web identity (IRSA) → IMDSv2.
///
/// The first provider that yields a credential set wins; its
/// provenance is returned alongside the credentials. Half-configured
/// providers (one of a required pair set) are errors rather than
/// silent fallbacks.
///
/// # Errors
///
/// Any provider's configuration error (half pair, half web-identity
/// pair, unreadable token file, malformed STS/IMDS response) or the
/// underlying locator error for a failed STS request. IMDS
/// unreachability is not an error (it yields `Ok(None)` when no other
/// provider matched).
pub fn resolve_credential_chain(
    get: &dyn Fn(&str) -> Option<String>,
    read_file: &dyn Fn(&str) -> Result<String, std::io::Error>,
    http: &HttpLocator,
) -> Result<Option<ResolvedCredentials>, LocatorError> {
    if let Some(credentials) = resolve_env_credentials(get)? {
        return Ok(Some(ResolvedCredentials {
            credentials,
            source: CredentialSource::Environment,
            expiration_unix: None,
        }));
    }
    if let Some((profile, credentials)) = resolve_profile_credentials(get, read_file)? {
        return Ok(Some(ResolvedCredentials {
            credentials,
            source: CredentialSource::Profile(profile),
            expiration_unix: None,
        }));
    }
    if let Some(resolved) = resolve_web_identity(get, read_file, http)? {
        return Ok(Some(resolved));
    }
    resolve_imdsv2(get, http)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::{Arc, Mutex};

    fn getter<'a>(vars: HashMap<&'a str, &'a str>) -> impl Fn(&str) -> Option<String> + 'a {
        move |name: &str| vars.get(name).map(|value| (*value).to_owned())
    }

    fn files<'a>(
        map: HashMap<&'a str, &'a str>,
    ) -> impl Fn(&str) -> Result<String, std::io::Error> + 'a {
        move |path: &str| match map.get(path) {
            Some(text) => Ok((*text).to_owned()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no such file",
            )),
        }
    }

    #[test]
    fn ini_parses_sections_keys_comments_and_whitespace() {
        let text = r#"
# comment
; another comment
[default]
aws_access_key_id = AKIDDEFAULT
aws_secret_access_key=SECRETDEFAULT

[profile work]
region = eu-west-1
aws_access_key_id =   AKIDWORK
aws_session_token = TOK

[other]
not-a-pair
key-without-equals
"#;
        let ini = parse_aws_ini(text);
        assert_eq!(ini["default"]["aws_access_key_id"].as_str(), "AKIDDEFAULT");
        assert_eq!(
            ini["default"]["aws_secret_access_key"].as_str(),
            "SECRETDEFAULT"
        );
        assert_eq!(ini["profile work"]["region"].as_str(), "eu-west-1");
        assert_eq!(
            ini["profile work"]["aws_access_key_id"].as_str(),
            "AKIDWORK"
        );
        assert_eq!(ini["profile work"]["aws_session_token"].as_str(), "TOK");
        assert!(ini["other"].is_empty(), "junk lines are ignored");
    }

    #[test]
    fn env_credentials_parse_full_pair_and_reject_half_configs() {
        let creds = resolve_env_credentials(&getter(HashMap::from([
            ("AWS_ACCESS_KEY_ID", "AKID"),
            ("AWS_SECRET_ACCESS_KEY", "SECRET"),
            ("AWS_SESSION_TOKEN", "TOKEN"),
        ])))
        .expect("valid env")
        .expect("credentials present");
        assert_eq!(creds.access_key_id(), "AKID");
        assert_eq!(creds.session_token(), Some("TOKEN"));

        let none = resolve_env_credentials(&getter(HashMap::new())).expect("no env");
        assert!(none.is_none());
        // Empty values count as unset.
        let none = resolve_env_credentials(&getter(HashMap::from([
            ("AWS_ACCESS_KEY_ID", ""),
            ("AWS_SECRET_ACCESS_KEY", "   "),
        ])))
        .expect("empty env");
        assert!(none.is_none());

        // Half pairs are errors naming the missing variable.
        let err = resolve_env_credentials(&getter(HashMap::from([("AWS_ACCESS_KEY_ID", "AKID")])))
            .expect_err("half env");
        assert!(format!("{err}").contains("AWS_SECRET_ACCESS_KEY"), "{err}");
        let err = resolve_env_credentials(&getter(HashMap::from([(
            "AWS_SECRET_ACCESS_KEY",
            "SECRET",
        )])))
        .expect_err("half env");
        assert!(format!("{err}").contains("AWS_ACCESS_KEY_ID"), "{err}");
    }

    #[test]
    fn profile_credentials_read_shared_file_and_config_region() {
        let vars = HashMap::from([
            ("AWS_SHARED_CREDENTIALS_FILE", "/cfg/credentials"),
            ("AWS_CONFIG_FILE", "/cfg/config"),
            ("AWS_PROFILE", "work"),
        ]);
        let content = HashMap::from([
            (
                "/cfg/credentials",
                "[default]\naws_access_key_id = DEFAULTKEY\naws_secret_access_key = DEFAULTSECRET\n\n[work]\naws_access_key_id = WORKKEY\naws_secret_access_key = WORKSECRET\naws_session_token = WORKTOKEN\n",
            ),
            (
                "/cfg/config",
                "[profile work]\nregion = eu-west-2\n\n[default]\nregion = us-east-1\n",
            ),
        ]);
        let get = getter(vars);
        let read = files(content);
        let (profile, creds) = resolve_profile_credentials(&get, &read)
            .expect("profile parse")
            .expect("present");
        assert_eq!(profile, "work");
        assert_eq!(creds.access_key_id(), "WORKKEY");
        assert_eq!(creds.session_token(), Some("WORKTOKEN"));
        assert_eq!(
            resolve_profile_region(&get, &read).expect("region"),
            Some("eu-west-2".to_owned())
        );

        // Default profile: [default] in both files; config may carry
        // credentials too, and region comes from the config section.
        let vars = HashMap::from([
            ("AWS_SHARED_CREDENTIALS_FILE", "/empty/credentials"),
            ("AWS_CONFIG_FILE", "/cfg/config"),
        ]);
        let content = HashMap::from([(
            "/cfg/config",
            "[default]\nregion = us-west-1\naws_access_key_id = CONFIGKEY\naws_secret_access_key = CONFIGSECRET\n",
        )]);
        let get = getter(vars);
        let read = files(content);
        let (profile, creds) = resolve_profile_credentials(&get, &read)
            .expect("config profile")
            .expect("present");
        assert_eq!(profile, "default");
        assert_eq!(creds.access_key_id(), "CONFIGKEY");
        assert_eq!(
            resolve_profile_region(&get, &read).expect("region"),
            Some("us-west-1".to_owned())
        );
    }

    #[test]
    fn profile_without_credentials_is_none_and_half_profile_is_an_error() {
        let vars = HashMap::from([("AWS_CONFIG_FILE", "/cfg/config")]);
        let content = HashMap::from([("/cfg/config", "[default]\nregion = ap-south-1\n")]);
        let get = getter(vars);
        let read = files(content);
        assert!(resolve_profile_credentials(&get, &read)
            .expect("region-only profile")
            .is_none());
        assert_eq!(
            resolve_profile_region(&get, &read).expect("region"),
            Some("ap-south-1".to_owned())
        );

        // Half pair in a profile is an error naming the profile and key.
        let content =
            HashMap::from([("/cfg/credentials", "[work]\naws_access_key_id = ONLYKEY\n")]);
        let get = getter(HashMap::from([
            ("AWS_SHARED_CREDENTIALS_FILE", "/cfg/credentials"),
            ("AWS_PROFILE", "work"),
        ]));
        let read = files(content);
        let err = resolve_profile_credentials(&get, &read).expect_err("half profile");
        let msg = format!("{err}");
        assert!(msg.contains("work"), "{msg}");
        assert!(msg.contains("aws_secret_access_key"), "{msg}");
    }

    /// Local HTTP server for the STS and IMDS mocks: handles one
    /// request per connection, returning `(status, body)` from
    /// `respond(method, target, headers)`.
    struct MockHttp {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<(String, String, HashMap<String, String>)>>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockHttp {
        fn start(
            respond: impl Fn(&str, &str, &HashMap<String, String>) -> (u16, String)
                + Send
                + Sync
                + 'static,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let seen = Arc::new(Mutex::new(Vec::new()));
            let thread_stop = Arc::clone(&stop);
            let thread_seen = Arc::clone(&seen);
            let handle = std::thread::spawn(move || {
                while !thread_stop.load(std::sync::atomic::Ordering::Acquire) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let mut reader =
                                BufReader::new(stream.try_clone().expect("clone stream"));
                            let mut request_line = String::new();
                            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                                continue;
                            }
                            let mut parts = request_line.split_whitespace();
                            let method = parts.next().unwrap_or("").to_owned();
                            let target = parts.next().unwrap_or("").to_owned();
                            let mut headers = HashMap::new();
                            loop {
                                let mut line = String::new();
                                if reader.read_line(&mut line).unwrap_or(0) == 0
                                    || line.trim_end().is_empty()
                                {
                                    break;
                                }
                                if let Some((name, value)) = line.trim_end().split_once(':') {
                                    headers.insert(
                                        name.trim().to_ascii_lowercase(),
                                        value.trim().to_owned(),
                                    );
                                }
                            }
                            thread_seen.lock().expect("seen").push((
                                method.clone(),
                                target.clone(),
                                headers.clone(),
                            ));
                            let (status, body) = respond(&method, &target, &headers);
                            let reason = match status {
                                200 => "OK",
                                404 => "Not Found",
                                _ => "Error",
                            };
                            let head = format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                body.len()
                            );
                            let _ = stream.write_all(head.as_bytes());
                            let _ = stream.write_all(body.as_bytes());
                            let _ = stream.flush();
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
                seen,
                stop,
                handle: Some(handle),
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        fn requests(&self) -> Vec<(String, String, HashMap<String, String>)> {
            self.seen.lock().expect("seen").clone()
        }
    }

    impl Drop for MockHttp {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn sts_body() -> String {
        "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
         <AssumeRoleWithWebIdentityResult><Credentials>\
         <AccessKeyId>ASIAWEBIDENTITY</AccessKeyId>\
         <SecretAccessKey>WEBSECRET</SecretAccessKey>\
         <SessionToken>WEBTOKEN</SessionToken>\
         <Expiration>2027-01-02T03:04:05Z</Expiration>\
         </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
            .to_owned()
    }

    #[test]
    fn web_identity_exchanges_the_token_at_sts() {
        let server = MockHttp::start(|_method, _target, _headers| (200, sts_body()));
        let endpoint = server.url();
        let vars = HashMap::from([
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/token"),
            ("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/limni"),
            ("AWS_ROLE_SESSION_NAME", "limni-reader"),
            ("AWS_ENDPOINT_URL_STS", endpoint.as_str()),
        ]);
        let content = HashMap::from([("/var/run/token", "  jwt-token-value\n")]);
        let get = getter(vars);
        let read = files(content);
        let resolved = resolve_web_identity(&get, &read, &HttpLocator::new())
            .expect("web identity")
            .expect("credentials present");
        assert_eq!(resolved.credentials().access_key_id(), "ASIAWEBIDENTITY");
        assert_eq!(resolved.credentials().session_token(), Some("WEBTOKEN"));
        assert_eq!(resolved.expiration_unix(), Some(1_798_859_045));
        assert_eq!(resolved.source().as_str(), "web-identity");
        match resolved.source() {
            CredentialSource::WebIdentity { role_arn } => {
                assert_eq!(role_arn, "arn:aws:iam::123456789012:role/limni");
            }
            other => panic!("expected WebIdentity source, got {other:?}"),
        }
        // Debug never leaks the secret or the session token.
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("WEBSECRET"), "{debug}");
        assert!(!debug.contains("WEBTOKEN"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");

        let seen = server.requests();
        assert_eq!(seen.len(), 1);
        let (method, target, _headers) = &seen[0];
        assert_eq!(method, "GET");
        assert!(
            target.starts_with("/?Action=AssumeRoleWithWebIdentity&Version=2011-06-15"),
            "{target}"
        );
        assert!(
            target.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Flimni"),
            "{target}"
        );
        assert!(target.contains("RoleSessionName=limni-reader"), "{target}");
        assert!(
            target.contains("WebIdentityToken=jwt-token-value"),
            "{target}"
        );
    }

    #[test]
    fn web_identity_rejects_half_configuration_and_bad_tokens() {
        let http = HttpLocator::new();
        let get = getter(HashMap::from([("AWS_WEB_IDENTITY_TOKEN_FILE", "/token")]));
        let err = resolve_web_identity(&get, &files(HashMap::new()), &http)
            .expect_err("token file without role arn");
        assert!(format!("{err}").contains("AWS_ROLE_ARN"), "{err}");

        let get = getter(HashMap::from([("AWS_ROLE_ARN", "arn:aws:iam::1:role/x")]));
        let err = resolve_web_identity(&get, &files(HashMap::new()), &http)
            .expect_err("role arn without token file");
        assert!(
            format!("{err}").contains("AWS_WEB_IDENTITY_TOKEN_FILE"),
            "{err}"
        );

        // Missing token file.
        let get = getter(HashMap::from([
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/missing"),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/x"),
        ]));
        let err = resolve_web_identity(&get, &files(HashMap::new()), &http)
            .expect_err("missing token file");
        assert!(format!("{err}").contains("/missing"), "{err}");

        // Empty token file.
        let content = HashMap::from([("/token", " \n")]);
        let get = getter(HashMap::from([
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token"),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/x"),
        ]));
        let err = resolve_web_identity(&get, &files(content), &http).expect_err("empty token file");
        assert!(format!("{err}").contains("empty"), "{err}");

        // A malformed STS answer is an error, not empty credentials.
        let server = MockHttp::start(|_, _, _| (200, "<Nope/>".to_owned()));
        let endpoint = server.url();
        let content = HashMap::from([("/token", "jwt")]);
        let get = getter(HashMap::from([
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token"),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/x"),
            ("AWS_ENDPOINT_URL_STS", endpoint.as_str()),
        ]));
        let err =
            resolve_web_identity(&get, &files(content), &http).expect_err("malformed STS response");
        assert!(format!("{err}").contains("AccessKeyId"), "{err}");
    }

    fn imds_server() -> MockHttp {
        MockHttp::start(|method, target, headers| {
            match (method, target) {
            ("PUT", "/latest/api/token") => {
                assert_eq!(
                    headers
                        .get("x-aws-ec2-metadata-token-ttl-seconds")
                        .map(String::as_str),
                    Some("21600")
                );
                (200, "IMDSTOKEN123".to_owned())
            }
            ("GET", "/latest/meta-data/iam/security-credentials/") => {
                assert_eq!(
                    headers
                        .get("x-aws-ec2-metadata-token")
                        .map(String::as_str),
                    Some("IMDSTOKEN123")
                );
                (200, "limni-instance-role\n".to_owned())
            }
            (
                "GET",
                "/latest/meta-data/iam/security-credentials/limni-instance-role",
            ) => (
                200,
                r#"{"Code":"Success","AccessKeyId":"ASIAIMDS","SecretAccessKey":"IMDSSECRET","Token":"IMDSTOKEN","Expiration":"2027-01-02T00:00:00Z"}"#
                    .to_owned(),
            ),
            _ => (404, String::new()),
        }
        })
    }

    #[test]
    fn imdsv2_puts_a_token_then_reads_the_role_document() {
        let server = imds_server();
        let endpoint = server.url();
        let vars = HashMap::from([("AWS_EC2_METADATA_SERVICE_ENDPOINT", endpoint.as_str())]);
        let get = getter(vars);
        let resolved = resolve_imdsv2(&get, &HttpLocator::new())
            .expect("imds")
            .expect("credentials present");
        assert_eq!(resolved.credentials().access_key_id(), "ASIAIMDS");
        assert_eq!(resolved.credentials().session_token(), Some("IMDSTOKEN"));
        assert_eq!(resolved.expiration_unix(), Some(1_798_848_000));
        assert_eq!(resolved.source().as_str(), "imdsv2");
        let debug = format!("{resolved:?}");
        assert!(!debug.contains("IMDSSECRET"), "{debug}");
        assert!(!debug.contains("IMDSTOKEN"), "{debug}");

        let seen = server.requests();
        assert_eq!(seen.len(), 3, "token PUT + role list + role doc");
        assert_eq!(seen[0].0, "PUT");
        assert_eq!(seen[0].1, "/latest/api/token");
        assert_eq!(seen[1].0, "GET");
        assert_eq!(seen[1].1, "/latest/meta-data/iam/security-credentials/");
        assert_eq!(
            seen[2].1,
            "/latest/meta-data/iam/security-credentials/limni-instance-role"
        );
    }

    #[test]
    fn imdsv2_disabled_unreachable_and_missing_role_are_none() {
        let get = getter(HashMap::from([("AWS_EC2_METADATA_DISABLED", "true")]));
        assert!(resolve_imdsv2(&get, &HttpLocator::new())
            .expect("disabled")
            .is_none());

        // Unreachable endpoint (closed port on loopback): Ok(None).
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let endpoint = format!("http://{addr}");
        let get = getter(HashMap::from([(
            "AWS_EC2_METADATA_SERVICE_ENDPOINT",
            endpoint.as_str(),
        )]));
        assert!(resolve_imdsv2(&get, &HttpLocator::new())
            .expect("unreachable")
            .is_none());

        // No instance role (404 on the role list): Ok(None).
        let server = MockHttp::start(|method, target, _| match (method, target) {
            ("PUT", "/latest/api/token") => (200, "tok".to_owned()),
            _ => (404, String::new()),
        });
        let endpoint = server.url();
        let get = getter(HashMap::from([(
            "AWS_EC2_METADATA_SERVICE_ENDPOINT",
            endpoint.as_str(),
        )]));
        assert!(resolve_imdsv2(&get, &HttpLocator::new())
            .expect("no role")
            .is_none());
    }

    #[test]
    fn credential_chain_prefers_env_then_profile_then_web_identity() {
        let server = MockHttp::start(|_, _, _| (200, sts_body()));
        let endpoint = server.url();
        let content = HashMap::from([
            (
                "/cfg/credentials",
                "[work]\naws_access_key_id = PROFILEKEY\naws_secret_access_key = PROFILESECRET\n",
            ),
            ("/token", "jwt"),
        ]);
        let read = files(content);

        // Environment wins over profile/web identity.
        let get = getter(HashMap::from([
            ("AWS_ACCESS_KEY_ID", "ENVKEY"),
            ("AWS_SECRET_ACCESS_KEY", "ENVSECRET"),
            ("AWS_PROFILE", "work"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token"),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/x"),
            ("AWS_ENDPOINT_URL_STS", endpoint.as_str()),
        ]));
        let resolved = resolve_credential_chain(&get, &read, &HttpLocator::new())
            .expect("chain env")
            .expect("present");
        assert_eq!(resolved.credentials().access_key_id(), "ENVKEY");
        assert_eq!(resolved.source().as_str(), "environment");

        // No env: the profile wins over web identity.
        let get = getter(HashMap::from([
            ("AWS_PROFILE", "work"),
            ("AWS_SHARED_CREDENTIALS_FILE", "/cfg/credentials"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token"),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/x"),
            ("AWS_ENDPOINT_URL_STS", endpoint.as_str()),
        ]));
        let resolved = resolve_credential_chain(&get, &read, &HttpLocator::new())
            .expect("chain profile")
            .expect("present");
        assert_eq!(resolved.credentials().access_key_id(), "PROFILEKEY");
        assert_eq!(resolved.source().as_str(), "profile");

        // No env/profile: web identity exchanges the token.
        let get = getter(HashMap::from([
            ("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent"),
            ("AWS_CONFIG_FILE", "/nonexistent"),
            ("AWS_WEB_IDENTITY_TOKEN_FILE", "/token"),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/x"),
            ("AWS_ENDPOINT_URL_STS", endpoint.as_str()),
        ]));
        let resolved = resolve_credential_chain(&get, &read, &HttpLocator::new())
            .expect("chain web identity")
            .expect("present");
        assert_eq!(resolved.credentials().access_key_id(), "ASIAWEBIDENTITY");
        assert_eq!(resolved.source().as_str(), "web-identity");
    }

    #[test]
    fn iso8601_utc_conversion() {
        assert_eq!(parse_iso8601_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_utc("2024-01-01T00:00:00Z"),
            Some(1_704_067_200)
        );
        assert_eq!(
            parse_iso8601_utc("2027-01-02T03:04:05Z"),
            Some(1_798_859_045)
        );
        assert_eq!(parse_iso8601_utc("2027-01-02T00:00:00+01:00"), None);
        assert_eq!(parse_iso8601_utc("not a date"), None);
    }
}
