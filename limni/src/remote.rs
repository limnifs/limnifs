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
    /// `<endpoint>/bucket/key`). Defaults to the public AWS endpoint.
    #[arg(long, value_name = "URL", requires = "remote")]
    pub s3_endpoint: Option<String>,
    /// Remote reads only: IPFS HTTP gateway URL for `ipfs://` slab
    /// locators (`ipfs://cid/path` -> `<gateway>/ipfs/cid/path`).
    /// Defaults to the public ipfs.io gateway.
    #[arg(long, value_name = "URL", requires = "remote")]
    pub ipfs_gateway: Option<String>,
    /// Remote reads only: PEM bundle of CA certificates for `https://`
    /// slab locators, trusted on top of the built-in webpki roots.
    /// Requires a build with the `http-tls` feature.
    #[arg(long, value_name = "PEM", requires = "remote")]
    pub ca_cert: Option<PathBuf>,
}

/// Validated runtime settings for one `--remote` invocation: the
/// locator, endpoint overrides, and fetch budget shared by every
/// remote store the command opens.
#[cfg(feature = "http")]
pub struct RemoteRuntime {
    pub endpoints: limnifs_core::read::RemoteLocatorEndpoints,
    pub locator: std::sync::Arc<dyn limnifs_core::fetch::Locator>,
    pub budget: limnifs_core::read::RemoteFetchBudget,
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
            let reason = if self.ca_cert.is_some() {
                "--ca-cert needs TLS support, but this limni was built without the `http-tls` feature (rebuild with `--features http-tls`, which implies `http`)".to_owned()
            } else {
                "--remote needs network-first reads, but this limni was built without the `http` feature (rebuild with `--features http`; add `http-tls` for https:// slab locators)".to_owned()
            };
            Err(CliError::Unsupported { reason })
        }
        #[cfg(feature = "http")]
        {
            let mut budget = limnifs_core::read::RemoteFetchBudget::default();
            if let Some(max) = self.max_fetch_bytes {
                budget.max_fetch_bytes = max;
            }
            if let Some(max) = self.max_total_bytes {
                budget.max_total_bytes = max;
            }
            let mut endpoints = limnifs_core::read::RemoteLocatorEndpoints::default();
            endpoints.s3_endpoint = self.s3_endpoint.clone();
            endpoints.ipfs_gateway = self.ipfs_gateway.clone();
            let locator = self.build_locator()?;
            Ok(Some(RemoteRuntime {
                endpoints,
                locator,
                budget,
            }))
        }
    }

    /// Build the `http(s)://` locator: the default webpki-roots one, or
    /// one that also trusts the `--ca-cert` PEM bundle.
    #[cfg(feature = "http")]
    fn build_locator(&self) -> Result<std::sync::Arc<dyn limnifs_core::fetch::Locator>, CliError> {
        use limnifs_core::http_locator::HttpLocator;
        let Some(path) = &self.ca_cert else {
            return Ok(std::sync::Arc::new(HttpLocator::new()));
        };
        #[cfg(feature = "http-tls")]
        {
            let pem = std::fs::read_to_string(path).map_err(|source| CliError::ReadFailed {
                path: path.clone(),
                source,
            })?;
            let locator = HttpLocator::new()
                .with_extra_trust_anchors_pem(&pem)
                .map_err(|e| CliError::Unsupported {
                    reason: format!("--ca-cert {}: {e}", path.display()),
                })?;
            Ok(std::sync::Arc::new(locator))
        }
        #[cfg(not(feature = "http-tls"))]
        {
            Err(CliError::Unsupported {
                reason: format!(
                    "--ca-cert {} needs TLS support for https:// slab locators, but this limni was built without the `http-tls` feature (rebuild with `--features http-tls`)",
                    path.display()
                ),
            })
        }
    }
}
