# Custom transports — the `Locator` extension point (#594)

LimniFS resolves slab bytes through a small public trait, `Locator`.
The built-in backends (`file:`, `http:`/`https:`, `s3:`, `ipfs:`, `hf:`) are
implementations of it; a third-party transport (a cloud object store
with its own SDK, an in-memory fixture, a peer-to-peer fetch layer)
plugs in the same way — no engine changes, no fork.

This page states what is a **stable public extension point** within
0.4.x (additive changes only), and how a custom transport is wired in,
budgeted, ranged by frame, verified, and classified on failure.

## Stable public surface

| Item | Role |
|---|---|
| `limnifs_core::fetch::Locator` | The transport trait: `fetch(uri)`, `fetch_range(uri, offset, length)`, `scheme()`, `supports_scheme(scheme)`. Implement it for each backend. |
| `limnifs_core::fetch::MultiLocator` | Dispatcher over registered locators: `new()`, `with(Box<dyn Locator>)`, `register(&mut self, Box<dyn Locator>)`. It implements `Locator` itself (`scheme()` → `"multi"`), delegating `fetch`, `fetch_range` and `supports_scheme` to the first registered locator that supports the URI's scheme. |
| `limnifs_core::locator` | Manifest slab-locator URI parsing. **Any RFC 3986 scheme** is accepted (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, e.g. `gs:`, `az:`, `mem://`, `limni-p2p:`) — there is no reserved-scheme list, so a manifest can carry custom-scheme locators from any writer. |
| `ImageReader::open_manifest_only_with_locator` / `from_parts_manifest_only_with_locator` | Manifest-only opens that take a caller-supplied `Arc<dyn Locator>`. The supplied locator serves `http://`, `https://` (when `supports_scheme("https")`), **every custom scheme its `supports_scheme` answers true for**, `hf:` when it claims that scheme (`supports_scheme("hf")`), and `s3:` when it claims that scheme (`supports_scheme("s3")`, e.g. a `MultiLocator` carrying a signing `S3Locator`), ahead of the endpoints-built public S3 locator. `ipfs:` still resolves through `RemoteLocatorEndpoints`. |
| `limnifs_core::fetch::LocatorPositionedReader` | `PositionedReader` glue over a `Locator` + URI: every `read_at` routes to `Locator::fetch_range`. |
| `limnifs_core::fetch::{FailoverPositionedReader, FailoverTarget}` | Ordered multi-locator failover (#612): composes one `PositionedReader` per locator URI (`FailoverTarget::new(uri, reader)`), retries transient failures, and advances to the next locator. Manifest-only opens use it for every remote read; it is reusable directly over any `PositionedReader`s. |
| `limnifs_core::paged_slab::{PagedSlabSet, PagedSlab, PagedBytes, PositionedReader}` | The paged-slab layer. `PagedSlabSet` implements `limnifs_core::slab_source::SlabSource`, so `verify::verify_drops` / `verify_drop` run directly over a custom locator. |
| `limnifs_core::read::RemoteFetchBudget` | Per-request ceiling (`max_fetch_bytes`), lifetime byte budget (`max_total_bytes`), per-locator attempt bound (`max_attempts_per_locator`, default 2), deterministic exponential retry backoff (`retry_base_delay_ms` default 100, `retry_max_delay_ms` default 2000, #660), readahead prefetch depth (`remote_prefetch_frames`) and prefetch concurrency (`prefetch_concurrency`, default 4) for every remote slab read on the manifest-only path. |
| `limnifs_core::read::RemoteTuning` / `open_manifest_only_store_with_tuning` | Explicit transport tuning for the shared store-builder seam (#660): the retry attempt/backoff, prefetch depth and prefetch concurrency as one struct; `RemoteTuning::from_budget(&RemoteFetchBudget)` derives it from a budget. The positional store-builder functions keep their signatures (immediate retry, sequential prefetch). |
| `limnifs_core::fetch::retry_backoff_delay` | Deterministic, jitter-free exponential backoff schedule: `retry_backoff_delay(failed_attempt, base, max)` = `base × 2^(failed_attempt−1)` capped at `max`. `FailoverPositionedReader::with_backoff(base, max)` applies it; `retry_count()` reports same-locator retries. |
| `limnifs_core::fetch::{RemoteErrorClass, classify_locator_error, classify_remote_error}` | Structured error classification (below). |
| `limnifs_write::{WriteArtifact::with_slab_uri_prefix, rewrite_with_slab_uri_prefix, commit_vault_snapshot_with_slab_uri_prefix}` | Writer-side remote locator emission. The prefix is `<scheme>:<location>` validated against RFC 3986 only — custom schemes are accepted (e.g. `mem://vault/slabs`, `gs://bucket/slabs`). |

The end-to-end reference implementation is
`limnifs-core/tests/custom_locator.rs`: a toy `mem://` locator
registered in a `MultiLocator`, written into locators by
`with_slab_uri_prefix("mem://vault/slabs")`, and read manifest-only
through `open_manifest_only_with_locator` with per-frame range checks,
budget enforcement, drop verification, and error-class assertions.

## Implementing a transport

```rust
use limnifs_core::fetch::{Locator, LocatorError};

struct MyStore { /* client, endpoint, ... */ }

impl Locator for MyStore {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        // fetch the whole object; map missing → LocatorError::NotFound,
        // transport errors → LocatorError::Io(..) / Status { code, .. }
        todo!()
    }

    // Optional: override for native range reads (recommended).
    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        // return bytes [offset, offset + length), clamped at object end;
        // never more than `length` bytes (PositionedReader contract)
        todo!()
    }

    fn scheme(&self) -> &'static str { "gs" }

    // Optional: override when one locator serves several schemes
    // (e.g. an object store that accepts gs:// and az:// URIs).
    fn supports_scheme(&self, scheme: &str) -> bool {
        matches!(scheme, "gs" | "az")
    }
}
```

Contract notes:

- `Locator` implementations **must be deterministic** — the same URI
  always yields the same bytes (content addressing depends on it) — and
  must be `Send + Sync`.
- `fetch_range` must implement `pread` semantics: short only at EOF, an
  empty `Vec` at or past EOF, never more than `length` bytes. The
  default implementation fetches the whole object through `fetch` and
  slices in memory; override it for anything large.
- `supports_scheme` defaults to `scheme() == scheme`. Dispatchers
  (`MultiLocator`, manifest-only slab selection) route by
  `supports_scheme`, never by comparing `scheme()` strings.

Wire the transport in:

```rust
use limnifs_core::fetch::MultiLocator;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
use std::sync::Arc;

let mut multi = MultiLocator::new();
multi.register(Box::new(MyStore::new(/* ... */)));   // builder: MultiLocator::new().with(...)

let reader = ImageReader::open_manifest_only_with_locator(
    std::path::Path::new("manifest.lim"),
    ReadConfig::default(),
    RemoteFetchBudget::default(),
    &RemoteLocatorEndpoints::default(),
    Arc::new(multi),
)?;
```

A caller-supplied barer locator can also be passed directly (without
`MultiLocator`) as long as its `supports_scheme` answers true for the
manifest's custom scheme.

## Budgets, ranges, verification

- **`RemoteFetchBudget` is enforced for every transport.** The
  manifest-only open wraps each remote slab reader in a
  `BoundedPositionedReader` charged against one shared `FetchBudget`:
  a request above `max_fetch_bytes` or a cumulative read past
  `max_total_bytes` fails closed with a `CoreError::Corrupt` naming the
  budget **before the locator is called**.
- **Per-frame ranged reads** work through any custom locator: every
  slab read goes `PagedBytes` (256 KiB pages, coalesced runs) →
  `FailoverPositionedReader::read_at` → `BoundedPositionedReader` →
  `LocatorPositionedReader::read_at` → `Locator::fetch_range`. For
  seekable (`LMSK`) drops the covering frame's compressed range is
  computed from the footer, so a cold window fetches the footer page
  plus the covering frame's pages only — never the whole window.
- **Dedupe and caches** (decoded-drop SIEVE cache, seekable frame
  cache, page LRU) sit above the transport unchanged.
- **Verification**: `verify::manifest_root` checks the manifest alone
  with no fetch; `verify::verify_drops` / `verify_drop` accept any
  `SlabSource`, including a `PagedSlabSet` built from
  `LocatorPositionedReader`s over a custom locator — this is how drop
  content is verified without mounting.

## Failover and retry (#612)

A slab entry may list several locators (mirrors, local + remote,
several schemes). The manifest-only open tries every supported remote
locator on the entry in manifest order — local sidecar first, then
`http://` / `https://` / `s3://` / `ipfs://` / `hf://` — and any custom scheme
the caller-supplied locator answers true for — through
`FailoverPositionedReader`. Every ranged read (the record-table parse
at open, drop payload pages, and seekable `LMSK` per-frame fetches)
uses the same failover resolution, and once a locator has served a
read, later reads start there (a dead primary is not re-hit per page).

| Outcome | Class | Failover behaviour |
|---|---|---|
| timeout, connection reset, truncated response, HTTP 408/429/5xx, transport I/O error | `Unavailable` | **transient**: retried on the same locator up to `max_attempts_per_locator` total attempts (default 2), each retry after the deterministic exponential backoff (`FailoverPositionedReader::with_backoff`; `RemoteFetchBudget::retry_base_delay_ms` / `retry_max_delay_ms`, #660), then the next locator is tried |
| HTTP 404/410, missing object | `NotFound` | **not on this mirror**: next locator immediately (no retry) |
| `RemoteFetchBudget` per-request or lifetime refusal | `BudgetExhausted` | returned immediately — failover never routes around the budget |
| other HTTP statuses (e.g. 403), over-delivering source, invalid response data | `Corrupt` | returned immediately — reported, never masked |
| malformed URI, unsupported scheme, missing `http-tls` | `Unsupported` | returned immediately — deterministic, never retried |

The attempt bound is `RemoteFetchBudget::max_attempts_per_locator`
(`1` = try each locator once, `0` is treated as `1`). Budget
accounting is per attempt: each target is its own
`BoundedPositionedReader` over the single shared `FetchBudget`, so
bytes requested from failed or redundant attempts count toward
`max_total_bytes`, and a refusal mid-failover stops it. Content
integrity is verified above the transport (drop decode / `BLAKE3`),
so a corrupt payload is reported rather than masked by trying the next
mirror. When every locator fails, the `CoreError::Corrupt` reason names
each tried locator with its attempt count and embeds the last error, so
`classify_remote_error` reports the last failure's class. Without the
`http-tls` feature an `https://` locator is skipped when another
supported locator is present and fails closed with
`UnsupportedFeature` when none is.

**Parallel prefetch (#660).** Readahead prefetch
(`RemoteFetchBudget::remote_prefetch_frames`) plans its units from the
file's slice map and, when `prefetch_concurrency > 1` (default 4),
executes them with scoped `std` threads — footers of upcoming seekable
drops parsed in parallel, each unique 256 KiB slab page covered by a
planned frame warmed once (deduplicated across frames sharing a page),
then the frame decodes / whole drops — at most `prefetch_concurrency`
ranged reads in flight at once, each routed through the same
failover/budget/`Locator` chain. A custom `Locator` therefore sees
concurrent `fetch_range` calls when prefetch is enabled (`Locator` is
already `Send + Sync` and must be safe for concurrent calls); HTTP
locators take one HTTP/1.1 keep-alive connection per in-flight request
from their pool, or — with the opt-in `http2` feature and an
`HttpLocator::with_http2(true)` (CLI `--http2`) — multiplex those
concurrent requests as streams over one HTTP/2 connection (`http2-tls`
adds ALPN `h2` for `https://`, falling back to HTTP/1.1 when the
server does not negotiate it). The shared fetch budget is charged
atomically per request, so concurrency can never push it past
`max_total_bytes`; a budget refusal stops new prefetch units and never
fails the foreground read. See `docs/read-api.md` ("Parallel ranged
fetch and HTTP/2") for the HTTP/2 transport and its limits.

## Error classification

Callers mapping failures to their own alert kinds should match on
`limnifs_core::fetch::RemoteErrorClass` rather than inspect error
strings. `RemoteErrorClass::as_str()` returns a stable lowercase name.

| Class | `as_str()` | Raised for |
|---|---|---|
| `Unavailable` | `"unavailable"` | transport I/O errors, HTTP 408 / 429 / 5xx |
| `NotFound` | `"not_found"` | `LocatorError::NotFound`, I/O `NotFound`, HTTP 404 / 410 |
| `Corrupt` | `"corrupt"` | other HTTP statuses, invalid slab bytes, decode/integrity failures |
| `BudgetExhausted` | `"budget_exhausted"` | `RemoteFetchBudget` per-request or lifetime refusals (before any transport call) |
| `Unsupported` | `"unsupported"` | malformed locator URI, scheme no registered locator serves, missing `http-tls` for `https:` |

Two classifiers:

- `classify_locator_error(&LocatorError) -> RemoteErrorClass` — for an
  error returned directly by a `Locator` transport.
- `classify_remote_error(&CoreError) -> RemoteErrorClass` — for errors
  from the remote read path (manifest-only opens, `LocatorPositionedReader`,
  `BoundedPositionedReader`, paged slabs, remote LMSK frame reads).
  Transport failures ride `CoreError::Corrupt` with a `[class]` token in
  the message (`range fetch <uri> [not_found]: ...`); the classifier
  reads that token, the budget messages, and `UnsupportedFeature` /
  `TooShort` / `BadMagic`, and defaults to `Corrupt`. An exhausted
  failover read (every locator failed) produces a `Corrupt` reason that
  names the tried locators and embeds the last error, so the classifier
  reports the last failure's class.

## Writer-side emission

`WriteArtifact::with_slab_uri_prefix(prefix)` and
`limnifs_write::rewrite_with_slab_uri_prefix(manifest, prefix)` append
`<prefix>/<slab-sidecar-name>` to every slab-index entry (the local
`file:` locator stays first) and recompute the `ManifestRoot`. The only
prefix validation is RFC 3986 scheme syntax plus the 4 KiB locator
ceiling — custom schemes such as `mem://`, `gs://bucket/slabs` or
`limni-p2p://...` are accepted, and their URIs parse back from the
manifest like any other scheme.
