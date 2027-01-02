//! Shared remote-read flags for the CLI's read commands (#613).
//!
//! `--remote` resolves slab bytes through the manifest-only
//! (network-first) path — `ImageReader::open_manifest_only*` and the
//! shared store builder — instead of requiring local slab sidecars.
//! The budget flags map onto `RemoteFetchBudget` (shared runtime
//! `FetchBudget`), `--s3-endpoint` / `--ipfs-gateway` onto
//! `RemoteLocatorEndpoints`, and `--ca-cert` onto an `HttpLocator`
//! that trusts a private CA bundle beside the built-in webpki roots.
//!
//! Under the opt-in `s3-auth` feature (#644, #660), `s3://` slab
//! locators are signed with AWS SigV4 when the AWS credential chain
//! yields credentials: environment (`AWS_ACCESS_KEY_ID`,
//! `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`,
//! `AWS_REGION` / `AWS_DEFAULT_REGION`), shared profile files
//! (`AWS_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`),
//! web identity / IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` +
//! `AWS_ROLE_ARN`), or IMDSv2 (`AWS_EC2_METADATA_SERVICE_ENDPOINT`).
//! The signing `S3Locator` is registered in a `MultiLocator` beside
//! the HTTP locator, overriding `--s3-endpoint` / `--s3-region` on top
//! of the environment. Without credentials `s3://` keeps the unsigned
//! public-bucket path; secrets are never accepted on the command line
//! or logged.
//!
//! The tuning flags map onto `RemoteFetchBudget` too: `--prefetch-frames`
//! / `--prefetch-concurrency` enable bounded parallel readahead fetch
//! (`remote_prefetch_frames` / `prefetch_concurrency`, #660) and
//! `--retry-base-delay-ms` / `--retry-max-delay-ms` set the
//! deterministic exponential retry backoff (#660). `--http2` (feature
//! `http2`, plus `http2-tls` for `https://`) multiplexes those
//! concurrent ranged fetches as streams over one HTTP/2 connection
//! (`HttpLocator::with_http2(true)`, #660).
//!
//! The flags are compiled into every build; without the `http` feature
//! `--remote` fails with an explicit "built without the `http` feature"
//! error and the default build stays air-gapped (no network code is
//! linked).

use std::path::PathBuf;

use clap::Args;

use crate::CliError;

/// Shared remote-read flags (`ls`, `cat`, `cat-multi`, `stat`, `tree`,
/// `extract`, `diff`, `verify --deep`).
#[derive(Debug, Clone, Default, Args)]
pub struct RemoteReadArgs {
    /// Network-first reads: resolve slab bytes from the manifest's
    /// remote slab locators (`http://`, `s3://`, `ipfs://`; `https://`
    /// with `http-tls`) instead of requiring local slab sidecars next
    /// to the manifest. Requires a build with the `http` feature.
    ///
    /// `ls`, `stat`, `tree`, and `diff` read only the manifest, so a
    /// manifest-only image already works without this flag; it is
    /// accepted there for a uniform remote flag set.
    #[arg(long)]
    pub remote: bool,
    /// Remote reads only: maximum bytes per range request (default
    /// 64 MiB, the format's slab ceiling). An over-budget request is
    /// refused before any network I/O.
    #[arg(long, value_name = "BYTES", requires = "remote")]
    pub max_fetch_bytes: Option<usize>,
    /// Remote reads only: lifetime cap on bytes fetched across all
    /// remote slabs of the invocation (default 1 GiB). Once exhausted,
    /// further remote reads fail closed.
    #[arg(long, value_name = "BYTES", requires = "remote")]
    pub max_total_bytes: Option<u64>,
    /// Remote reads only: S3-compatible endpoint URL for `s3://` slab
    /// locators (path-style: `s3://bucket/key` ->
    /// `<endpoint>/bucket/key`). Defaults to `AWS_ENDPOINT_URL_S3`,
    /// then `AWS_ENDPOINT_URL`, else the public AWS endpoint.
    #[arg(long, value_name = "URL", requires = "remote")]
    pub s3_endpoint: Option<String>,
    /// Remote reads only: require AWS SigV4 request signing for `s3://`
    /// slab locators. Credentials come from the standard AWS
    /// environment — `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
    /// optional `AWS_SESSION_TOKEN`, `AWS_REGION` / `AWS_DEFAULT_REGION`
    /// — never from the command line. Needs a build with the `s3-auth`
    /// feature (and `http`). Without this flag, credentials already in
    /// the environment still sign `s3://` requests when `s3-auth` is
    /// compiled in; without credentials `s3://` stays unsigned.
    #[arg(long, requires = "remote")]
    pub s3_auth: bool,
    /// Remote reads only: signing region for S3 SigV4 requests,
    /// overriding `AWS_REGION` / `AWS_DEFAULT_REGION`. Needs a build
    /// with the `s3-auth` feature (and `http`).
    #[arg(long, value_name = "REGION", requires = "remote")]
    pub s3_region: Option<String>,
    /// Remote reads only: IPFS HTTP gateway URL for `ipfs://` slab
    /// locators (`ipfs://cid/path` -> `<gateway>/ipfs/cid/path`).
    /// Defaults to the public ipfs.io gateway.
    #[arg(long, value_name = "URL", requires = "remote")]
    pub ipfs_gateway: Option<String>,
    /// Remote reads only: Hugging Face Hub endpoint URL for `hf://` slab
    /// locators (`hf://datasets/org/repo/path@rev` ->
    /// `<endpoint>/datasets/org/repo/resolve/rev/path`). Defaults to the
    /// public huggingface.co Hub. The token is read from `HF_TOKEN` or
    /// the Hugging Face token file — never from the command line.
    #[arg(long, value_name = "URL", requires = "remote")]
    pub hf_endpoint: Option<String>,
    /// Remote reads only: PEM bundle of CA certificates for `https://`
    /// slab locators (and signed `s3://` locators under `s3-auth`),
    /// trusted on top of the built-in webpki roots. Requires a build
    /// with the `http-tls` feature.
    #[arg(long, value_name = "PEM", requires = "remote")]
    pub ca_cert: Option<PathBuf>,
    /// Remote reads only: persistent on-disk cache directory for
    /// fetched remote slab bytes (page runs and seekable frames),
    /// keyed by slab identity and range and checksummed with BLAKE3.
    /// Re-reading the same remote image serves cached ranges from disk
    /// without network fetches. Without this flag remote reads stay
    /// in-memory only.
    #[arg(long, value_name = "PATH", requires = "remote")]
    pub cache_dir: Option<PathBuf>,
    /// Remote reads only: byte cap for the `--cache-dir` cache — the
    /// total size of cached entry files (default 256 MiB). When a
    /// store passes the cap, the least recently used entries are
    /// evicted. Requires `--cache-dir`.
    #[arg(long, value_name = "BYTES", requires = "cache_dir")]
    pub cache_max_bytes: Option<u64>,
    /// Remote reads only: bounded readahead prefetch depth — after a
    /// file read, prefetch up to this many upcoming frames (seekable
    /// drops) or drops (non-seekable drops) of the same file. `0`
    /// (default) disables prefetch. Every prefetched byte is charged
    /// against the fetch budget (soft: an over-budget prefetch is
    /// skipped).
    #[arg(long, value_name = "FRAMES", requires = "remote")]
    pub prefetch_frames: Option<usize>,
    /// Remote reads only: bound on concurrent prefetch fetches — at
    /// most this many range requests are in flight at once, each over
    /// its own HTTP/1.1 keep-alive connection (default 4; `1` makes
    /// prefetch sequential). Only takes effect with `--prefetch-frames`.
    #[arg(long, value_name = "N", requires = "remote")]
    pub prefetch_concurrency: Option<usize>,
    /// Remote reads only: base delay in milliseconds of the
    /// deterministic exponential retry backoff between same-locator
    /// retries of a transient failure (default 100; `0` retries
    /// immediately).
    #[arg(long, value_name = "MS", requires = "remote")]
    pub retry_base_delay_ms: Option<u64>,
    /// Remote reads only: cap in milliseconds on the exponential retry
    /// backoff delay (default 2000). `0` disables the backoff.
    #[arg(long, value_name = "MS", requires = "remote")]
    pub retry_max_delay_ms: Option<u64>,
    /// Remote reads only: multiplex concurrent ranged fetches over
    /// HTTP/2 — requests for one authority share a single HTTP/2
    /// connection as concurrent streams (`--prefetch-concurrency`
    /// bounds how many are in flight). Needs a build with the `http2`
    /// feature for `http://` slab locators (h2c prior knowledge);
    /// `https://` slab locators additionally need `http2-tls` (ALPN
    /// `h2`; a server that does not negotiate it falls back to
    /// HTTP/1.1).
    #[arg(long, requires = "remote")]
    pub http2: bool,
}

/// Validated runtime settings for one `--remote` invocation: the
/// locator, endpoint overrides, and fetch budget shared by every
/// remote store the command opens.
#[cfg(feature = "http")]
pub struct RemoteRuntime {
    pub endpoints: limnifs_core::read::RemoteLocatorEndpoints,
    pub locator: std::sync::Arc<dyn limnifs_core::fetch::Locator>,
    pub budget: limnifs_core::read::RemoteFetchBudget,
    /// Persistent remote slab cache shared by every remote store of
    /// the invocation (`--cache-dir`); `None` when the flag is absent.
    pub cache: Option<std::sync::Arc<limnifs_core::remote_cache::RemoteSlabCache>>,
}

/// Placeholder when the `http` feature is off: `resolve` never returns
/// `Some` in that build.
#[cfg(not(feature = "http"))]
pub struct RemoteRuntime;

impl RemoteReadArgs {
    /// Validate the remote flag set and build the runtime settings.
    /// `Ok(None)` when `--remote` is absent; `Err` with a clear
    /// "built without the `http` feature" message when the flag is
    /// used in a build that cannot serve it.
    pub fn resolve(&self) -> Result<Option<RemoteRuntime>, CliError> {
        if !self.remote {
            return Ok(None);
        }
        #[cfg(not(feature = "http"))]
        {
            let reason = if self.s3_auth || self.s3_region.is_some() {
                "--s3-auth / --s3-region need S3 request signing, but this limni was built without the `s3-auth` feature (rebuild with `--features s3-auth`, which implies `http`)".to_owned()
            } else if self.ca_cert.is_some() {
                "--ca-cert needs TLS support, but this limni was built without the `http-tls` feature (rebuild with `--features http-tls`, which implies `http`)".to_owned()
            } else if self.http2 {
                "--http2 needs HTTP/2 multiplexing, but this limni was built without the `http2` feature (rebuild with `--features http2`; add `http2-tls` for https:// slab locators)".to_owned()
            } else {
                "--remote needs network-first reads, but this limni was built without the `http` feature (rebuild with `--features http`; add `http-tls` for https:// slab locators, `s3-auth` for signed s3:// locators)".to_owned()
            };
            return Err(CliError::Unsupported { reason });
        }
        #[cfg(feature = "http")]
        {
            #[cfg(not(feature = "s3-auth"))]
            {
                if self.s3_auth || self.s3_region.is_some() {
                    let flag = if self.s3_auth {
                        "--s3-auth"
                    } else {
                        "--s3-region"
                    };
                    return Err(CliError::Unsupported {
                        reason: format!(
                            "{flag} needs S3 request signing, but this limni was built without the `s3-auth` feature (rebuild with `--features s3-auth`)"
                        ),
                    });
                }
            }
            #[cfg(not(feature = "http2"))]
            {
                if self.http2 {
                    return Err(CliError::Unsupported {
                        reason: "--http2 needs HTTP/2 multiplexing, but this limni was built without the `http2` feature (rebuild with `--features http2`; add `http2-tls` for https:// slab locators)".to_owned(),
                    });
                }
            }
            let mut budget = limnifs_core::read::RemoteFetchBudget::default();
            if let Some(max) = self.max_fetch_bytes {
                budget.max_fetch_bytes = max;
            }
            if let Some(max) = self.max_total_bytes {
                budget.max_total_bytes = max;
            }
            if let Some(frames) = self.prefetch_frames {
                budget.remote_prefetch_frames = frames;
            }
            if let Some(concurrency) = self.prefetch_concurrency {
                budget.prefetch_concurrency = concurrency.max(1);
            }
            if let Some(base) = self.retry_base_delay_ms {
                budget.retry_base_delay_ms = base;
            }
            if let Some(max) = self.retry_max_delay_ms {
                budget.retry_max_delay_ms = max;
            }
            let mut endpoints = limnifs_core::read::RemoteLocatorEndpoints::default();
            endpoints.s3_endpoint = self.s3_endpoint.clone();
            endpoints.ipfs_gateway = self.ipfs_gateway.clone();
            endpoints.hf_endpoint = self.hf_endpoint.clone();
            let cache = match &self.cache_dir {
                Some(dir) => {
                    let max_bytes = self
                        .cache_max_bytes
                        .unwrap_or(limnifs_core::read::DEFAULT_REMOTE_CACHE_MAX_BYTES);
                    let cache = limnifs_core::remote_cache::RemoteSlabCache::new(dir, max_bytes)
                        .map_err(|source| CliError::Unsupported {
                            reason: format!("--cache-dir {}: {source}", dir.display()),
                        })?;
                    // The library `ImageReader::open_manifest_only*` path
                    // (verify --deep --remote) enables its cache from the
                    // budget fields.
                    budget.cache_dir = Some(dir.clone());
                    budget.cache_max_bytes = max_bytes;
                    Some(std::sync::Arc::new(cache))
                }
                None => None,
            };
            let locator = self.build_locator()?;
            Ok(Some(RemoteRuntime {
                endpoints,
                locator,
                budget,
                cache,
            }))
        }
    }

    /// Build the `http(s)://` locator: the default webpki-roots one, or
    /// one that also trusts the `--ca-cert` PEM bundle; with `--http2`
    /// the locator multiplexes ranged fetches over HTTP/2 (#660). With
    /// `s3-auth` the same locator is the transport under a signing
    /// `S3Locator`.
    #[cfg(feature = "http")]
    fn build_http_locator(&self) -> Result<limnifs_core::http_locator::HttpLocator, CliError> {
        use limnifs_core::http_locator::HttpLocator;
        let locator = match &self.ca_cert {
            None => HttpLocator::new(),
            Some(path) => {
                #[cfg(feature = "http-tls")]
                {
                    let pem =
                        std::fs::read_to_string(path).map_err(|source| CliError::ReadFailed {
                            path: path.clone(),
                            source,
                        })?;
                    HttpLocator::new()
                        .with_extra_trust_anchors_pem(&pem)
                        .map_err(|e| CliError::Unsupported {
                            reason: format!("--ca-cert {}: {e}", path.display()),
                        })?
                }
                #[cfg(not(feature = "http-tls"))]
                {
                    let _ = path;
                    return Err(CliError::Unsupported {
                        reason: format!(
                            "--ca-cert {} needs TLS support for https:// slab locators, but this limni was built without the `http-tls` feature (rebuild with `--features http-tls`)",
                            path.display()
                        ),
                    });
                }
            }
        };
        #[cfg(feature = "http2")]
        let locator = locator.with_http2(self.http2);
        #[cfg(not(feature = "http2"))]
        let _ = &locator;
        Ok(locator)
    }

    /// Build the remote locator chain: the HTTP(S) locator, the Hugging
    /// Face Hub locator (`hf://`, using `--hf-endpoint` / default Hub,
    /// the shared HTTP transport for `--ca-cert` / `--http2`, and a
    /// token from `HF_TOKEN` or the Hugging Face token file), plus —
    /// with the `s3-auth` feature and credentials resolved from the AWS
    /// credential chain — a signing `S3Locator` registered in a
    /// `MultiLocator` so `s3://` slab locators are signed with SigV4
    /// (#644, #660). The AWS chain is environment → shared profile
    /// files → web identity / IRSA → IMDSv2 (see
    /// `limnifs_core::aws_credentials`). Without credentials the `s3://`
    /// path is unchanged (unsigned public bucket); `--s3-auth` /
    /// `--s3-region` in a build without the `s3-auth` feature are
    /// refused by `resolve`.
    #[cfg(feature = "http")]
    fn build_locator(&self) -> Result<std::sync::Arc<dyn limnifs_core::fetch::Locator>, CliError> {
        use limnifs_core::fetch::MultiLocator;
        use limnifs_core::hf_locator::{HfLocator, DEFAULT_HF_ENDPOINT};

        let http = self.build_http_locator()?;
        let hf_endpoint = self
            .hf_endpoint
            .clone()
            .unwrap_or_else(|| DEFAULT_HF_ENDPOINT.to_owned());
        let hf = HfLocator::with_endpoint_and_locator(hf_endpoint, http.clone()).with_env_token();
        #[cfg(feature = "s3-auth")]
        let s3 = {
            use limnifs_core::s3_locator::S3Locator;
            S3Locator::from_credential_chain_with_overrides(
                self.s3_region.as_deref(),
                self.s3_endpoint.as_deref(),
                http.clone(),
            )
            .map_err(|e| CliError::Unsupported {
                reason: format!(
                    "S3 request signing: {e}; provide credentials via AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (optional AWS_SESSION_TOKEN) and AWS_REGION or AWS_DEFAULT_REGION, or pass --s3-region — or configure AWS_PROFILE, AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN, or IMDSv2"
                ),
            })?
        };
        #[cfg(feature = "s3-auth")]
        if self.s3_auth && s3.is_none() {
            return Err(CliError::Unsupported {
                reason: "--s3-auth needs S3 signing credentials: set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (optional AWS_SESSION_TOKEN, AWS_REGION or AWS_DEFAULT_REGION) in the environment, or configure AWS_PROFILE, AWS_WEB_IDENTITY_TOKEN_FILE + AWS_ROLE_ARN, or IMDSv2; secrets are never accepted on the command line".to_owned(),
            });
        }
        let mut chain = MultiLocator::new();
        chain.register(Box::new(http));
        chain.register(Box::new(hf));
        #[cfg(feature = "s3-auth")]
        if let Some(s3) = s3 {
            chain.register(Box::new(s3));
        }
        Ok(std::sync::Arc::new(chain))
    }
}
