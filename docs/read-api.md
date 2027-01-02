# The LimniFS read path — API guide

How to read `.lim` images efficiently from Rust, and what the reader
does for you. Covers `ImageReader` / `FileReader` (the public library
API), the mount path, the caching and seekable-container machinery
underneath them, and the tuning knobs that matter.

## Quick start

```rust
use limnifs_core::read::{ImageReader, ReadConfig};
use std::io::Read;

let reader = ImageReader::open(std::path::Path::new("app.lim"), ReadConfig::default())?;
let mut file = reader.file("/usr/bin/app")?;
let mut buf = Vec::new();
file.read_to_end(&mut buf)?;
```

`ImageReader::open` parses the manifest, loads (or mmaps) the slab
sidecars listed in its index, and builds the drop cache. Missing or
corrupt slabs fail at `open`, never mid-read.

## The API surface

| Item | What it does |
|---|---|
| `ImageReader::open(path, config)` | Open an image from disk. |
| `ImageReader::from_parts(bytes, dir, config)` | Open from in-memory manifest bytes plus the sidecar directory. |
| `ImageReader::open_manifest_only(path, config, budget)` | Open a manifest-only (network-first) image: fetch slab bytes on demand through `http://`, `s3://`, `ipfs://`, and `hf://` locators (`http` feature; `https://` with `http-tls`). See [Manifest-only mode](#manifest-only-mode-network-first). |
| `ImageReader::open_manifest_only_with_endpoints(path, config, budget, endpoints)` | The same with explicit `s3:` / `ipfs:` / `hf:` endpoints (`RemoteLocatorEndpoints`). |
| `ImageReader::open_manifest_only_with_locator(path, config, budget, endpoints, locator)` / `from_parts_manifest_only_with_locator(bytes, dir, config, budget, endpoints, locator)` | The same with a caller-supplied locator for `http://` / `https://` slab locators and **any custom scheme its `Locator::supports_scheme` answers true for** — the seam for `https://` behind a private CA (`HttpLocator::with_root_store`) or a third-party transport (`MultiLocator::register`). See [TLS](#tls-https-locators-http-tls-feature) and [Custom transports](custom-locators.md). |
| `ImageReader::from_parts_manifest_only(bytes, dir, config, budget)` | The same from in-memory manifest bytes (external metadata sidecar still read from `dir`). |
| `ImageReader::from_parts_manifest_only_with_endpoints(bytes, dir, config, budget, endpoints)` | The same with explicit `s3:` / `ipfs:` / `hf:` endpoints. |
| `open_manifest_only_store_with_locator(manifest, dir, config, budget, endpoints, locator)` | The slab-source seam behind the manifest-only opens: builds the `CachedSlabStore` without installing dictionaries; takes a shared `Arc<FetchBudget>` so one lifetime byte cap can cover several stores (the CLI's layer + `--base` chains). |
| `open_manifest_only_store_with_locator_and_cache(manifest, dir, config, budget, endpoints, locator, cache)` | The same seam with an optional shared `Arc<RemoteSlabCache>`: installs the persistent disk cache per remote slab. See [Persistent remote slab cache](#persistent-remote-slab-cache-cache_dir). |
| `open_manifest_only_store_with_tuning(manifest, dir, config, budget, tuning, endpoints, locator, cache)` | The same seam with explicit `RemoteTuning` (#660): per-locator retry attempt bound and deterministic exponential backoff (`retry_base_delay_ms`, `retry_max_delay_ms`), readahead prefetch depth, and the bound on concurrent prefetch fetches (`prefetch_concurrency`). `RemoteTuning::from_budget(&RemoteFetchBudget)` derives it from a budget. |
| `limnifs_core::remote_cache::{RemoteSlabCache, CachingPositionedReader}` | The bounded on-disk cache for remote slab ranges (`RemoteSlabCache::new(dir, max_bytes)`) and the `PositionedReader` wrapper that consults it before fetching (`http` feature). |
| `CachedSlabStore::install_dictionaries(section)` | Resolve a manifest's dictionary section through the store (local or remote) and install the table + v3 prefix sources. |
| `reader.drop_ids()` / `reader.contains_drop(id)` | Enumerate the stored drop ids (sorted, deduplicated) and test membership — the `verify --deep --remote` surface. |
| `WriteArtifact::with_slab_uri_prefix(prefix)` | Append a remote slab locator `<prefix>/<sidecar-name>` to every slab-index entry (keeps the local `file:` locator) and recompute the `ManifestRoot`. |
| `limnifs_write::rewrite_with_slab_uri_prefix(manifest, prefix)` | The same rewrite as a free function over existing manifest bytes — returns `(bytes, ManifestRoot)`; the engine behind `limni export-manifest`. |
| `limnifs_write::commit_vault_snapshot_with_slab_uri_prefix(vault, root, prev_manifest, config, prefix)` | `commit_vault_snapshot` that records `<prefix>/<sidecar-name>` in each newly registered slab's vault record (`VaultSlabRecord::locators`) and returns the thin manifest for the updated vault root. |
| `reader.file(path)` | Resolve `/separated/path` to a `FileReader`. Errors on missing paths and non-regular inodes. |
| `FileReader::read_at(offset, buf)` | Positional read — decode only what the window touches. |
| `impl Read for FileReader` | Sequential streaming; tracks a cursor. |
| `FileReader::size()` | File length from the metadata blob. |
| `extract_file(image, path, writer, config)` | One-shot extract, optionally with `parallel_decode` (drops are independent — rayon decodes them concurrently, then writes in order). |
| `reader.cache_stats()` | SIEVE cache counters (hits/misses/evictions/bypasses, bytes vs budgets). |

### ReadConfig

| Field | Default | Meaning |
|---|---|---|
| `cache_bytes` | 64 MiB | Byte budget of the decoded-drop cache. |
| `cache_entries` | 1024 | Entry cap (whichever bound hits first evicts). |
| `parallel_decode` | false | `extract_file` decodes drops on rayon. |
| `frame_cache_bytes` | 32 MiB | Byte budget of the seekable frame cache. |

### RemoteFetchBudget

The remote-fetch budgets live in their own `#[non_exhaustive]` struct
(`limnifs_core::read::RemoteFetchBudget`), passed to the manifest-only
open — `ReadConfig` carries no remote-budget fields (and stays
exhaustively constructible).

| Field | Default | Meaning |
|---|---|---|
| `max_fetch_bytes` | 64 MiB | Per-request ceiling for remote slab range reads (the slab ceiling, `DEFAULT_SLAB_MAX_BYTES`); an over-ceiling request fails closed before network I/O. |
| `max_total_bytes` | 1 GiB | Lifetime byte budget for remote slab fetches per reader; charges accrue per attempt (failed and redundant failover attempts included). Once exhausted, further remote reads fail closed. |
| `max_attempts_per_locator` | 2 | Fetch attempts per locator for one remote range read before failover moves on: `1` tries each locator once, `2` retries a *transient* failure once on the same locator (#612). See [Failover and retry](#failover-and-retry). |
| `retry_base_delay_ms` | 100 | Base delay of the deterministic exponential retry backoff (#660): attempt 1 waits `retry_base_delay_ms`, attempt 2 twice that, and so on, capped at `retry_max_delay_ms`. Delay is jitter-free — the same attempt number always waits the same time. `0` retries immediately. |
| `retry_max_delay_ms` | 2000 | Cap on the exponential retry backoff delay (#660). `0` disables the delay. |
| `remote_prefetch_frames` | 0 | Readahead for remote (manifest-only) reads: after each file read, prefetch up to this many upcoming frames (seekable drops) or drops (non-seekable drops) of the same file. `0` disables prefetch. See [Readahead prefetch](#readahead-prefetch-remote-reads). |
| `prefetch_concurrency` | 4 | Bound on concurrent ranged fetches issued by readahead prefetch (#660): at most this many prefetch requests are in flight at once — each over its own HTTP/1.1 keep-alive connection by default, or that many multiplexed streams on the one HTTP/2 connection when the locator has `with_http2(true)` / `--http2`. `1` (or `0`) makes prefetch sequential. Only takes effect with `remote_prefetch_frames > 0`. |
| `cache_dir` | `None` | Directory of the persistent on-disk cache for remote slab ranges (#617); `None` keeps remote reads in-memory only. Cache hits are served from disk and are **not** charged to this budget. See [Persistent remote slab cache](#persistent-remote-slab-cache-cache_dir). |
| `cache_max_bytes` | 256 MiB | Byte cap for the `cache_dir` cache — total size of cached entry files (header + payload). Least-recently-used entries are evicted above the cap; an entry larger than the cap is not stored. |

Construct it with `RemoteFetchBudget::default()`,
`RemoteFetchBudget::new(max_fetch_bytes, max_total_bytes)`, or a `mut`
default whose public fields are set after construction
(`let mut b = RemoteFetchBudget::default(); b.max_fetch_bytes = 1 << 20;`).
The retry knob lives on this `#[non_exhaustive]` struct rather than on
`ReadConfig` so `ReadConfig` stays exhaustively constructible.

## What happens under a windowed read

The old reader materialized a whole drop's plaintext for every 8 KiB
window — reading a 19.5 MiB file through FUSE re-decompressed ~48 GiB
(limnifs#192). The current read path bounds the work instead:

1. **Slice map first.** `read_at` walks only the slices that intersect
   `[offset, offset+len)` — non-covering drops are never touched.
2. **Seekable containers.** Drops over 1 MiB written with general
   codecs are stored as independent ~256 KiB codec frames + a footer
   index. A windowed read binary-searches the footer and decompresses
   only the covering frame(s): a cold 8 KiB window on a 19.5 MiB drop
   costs one 256 KiB frame, not 19.5 MiB. Decoded frames live in their
   own SIEVE cache (`frame_cache_bytes`, 32 MiB default) so repeat
   windows in a hot frame are refcount bumps; footers are memoized.
3. **SIEVE drop cache.** Non-seekable (small) drops are cached whole
   as `Arc<[u8]>` — hits are refcount bumps. SIEVE (USENIX ATC '24)
   eviction is O(1) and scan-resistant; both an entry cap and a byte
   budget apply, and a drop larger than the whole budget bypasses the
   cache rather than evicting the working set. Slab record tables are
   parsed once at open, so every lookup is O(1) — no re-parse per
   read — and slab sidecars are mmap'd (pages enter RSS on demand).
4. **`drop_id` never changes.** A container still hashes the full
   plaintext (BLAKE3), so dedup and Merkle verification are unaffected.

`limnifs_core::seekable::frames_decoded()` exposes a process-wide
frame-decode counter — useful for asserting bounded work in tests
(the conformance and round-trip suites use it).

## Bounded-output drops (writer knob)

`WriteConfig::defaults.max_drop_size` (default 4 MiB, `0` =
unlimited) caps the plaintext of any single whole-file drop: files
above the cap fall back to FastCDC chunking + codec tournament, so
the decompressed unit behind a random access is bounded by
construction (the EROFS fixed-output-pcluster idea). The
`skip_chunking` (max-write) profile is exempt — whole-file is its
speed contract — and large drops there are seekable containers
instead.

Recipe — keep shared libraries raw (P3 from the audit):

```toml
[[categorizer]]
name = "shared-libs-store"
extensions = ["so", "dylib", "dll"]
codec = "store"
```

Shared libraries are usually already-compressed payloads; `store`
avoids burning CPU re-deflating them. Categorizer claims respect
`max_drop_size`: a `.so` larger than the cap falls through to
chunking (where the classifier stores the chunks anyway).

## Seekable drop containers (writer side)

Writers emit drops over 1 MiB (general codecs) as `LMSK` containers,
flagged in the drop record's trailing `flags` byte (bit0 = SEEKABLE):

```text
container := frame* footer
frame      := independently-decodable codec stream covering one
              contiguous uncompressed sub-range (256 KiB target)
footer     := per frame: u32 uncomp_len, u32 comp_len,
              then a fixed 10-byte tail read back-to-front:
              "LMSK" (4) + u16 version (2) + u32 frame_count (4)
```

There is exactly one slab format and one drop-record layout
(50 bytes) — alpha software carries no version history; images from
earlier versions are not readable. General stream codecs
(LZ4, ZSTD, XZ, Brotli, DEFLATE, Snappy, bzip2, PPMd, ...) emit
containers; whole-stream codecs (FLAC, RICEPP) and trained-dictionary
drops stay monolithic and rely on `max_drop_size` for bounding.
`defaults.seekable_drops = false` opts out entirely (maximum ratio;
`max-ratio` profile sets it).

## Manifest-only mode (network-first)

A manifest-only image is a `.lim` manifest whose slab payloads are not
present locally: `ImageReader::open_manifest_only` (requires the
`http` feature) resolves each slab through the slab index's locator
chain and fetches bytes on demand through the existing locator and
paged-slab machinery — no local slab sidecars, no full-image
download.

```rust
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget};
use std::io::Read;

// manifest.lim + (when external) metadata sidecar in the same directory;
// slab_index locators are http:// URLs (https:// with the `http-tls`
// feature — see "TLS" below). Requires the `http` feature.
let reader = ImageReader::open_manifest_only(
    std::path::Path::new("manifest.lim"),
    ReadConfig::default(),
    RemoteFetchBudget::default(),
)?;
let mut f = reader.file("/big.bin")?;
let mut window = [0u8; 8192];
f.read_at(4_194_304, &mut window)?;   // decompresses the covering frame only
let mut all = Vec::new();
f.read_to_end(&mut all)?;
```

How it works:

1. **Manifest + metadata parse** are identical to the local open path;
   an external metadata sidecar is still read locally from the image
   directory.
2. **Slab resolution:** for each slab index entry, an existing local
   sidecar named by a flat `file:` locator wins (same precedence as
   the local path); otherwise every supported remote locator on the
   entry is a failover target, in manifest order: `http://`
   (`HttpLocator`; `https://` too with the `http-tls` feature),
   `s3://bucket/key` (`S3Locator`), `ipfs://cid/path` (`IpfsLocator`),
   `hf://[datasets/]org/repo/path@rev` (`HfLocator`; see
   [hf-locator.md](hf-locator.md)),
   or any custom scheme the caller-supplied locator serves — each a
   `LocatorPositionedReader` over HTTP byte ranges over persistent
   connections (by default each locator keeps a bounded idle pool of
   HTTP/1.1 keep-alive connections, one request per coalesced page run,
   reconnecting transparently when the server closes a connection; with
   `HttpLocator::with_http2(true)` / `--http2` the concurrent requests
   are multiplexed as streams over one HTTP/2 connection instead — see
   [Parallel ranged fetch and HTTP/2](#parallel-ranged-fetch-and-http2-660)).
   The slab is
   opened as a `PagedSlab` (`PagedSlabSet` when any slab is remote).
   Each slab's record table is parsed eagerly — header + drop records
   fit in the first 256 KiB page for normal slabs, so that is one
   request per slab at `open`.
3. **On-demand payload fetch:** drop payloads are fetched in 256 KiB
   pages through a per-slab 16-page LRU (`PagedBytes`; 4 MiB per
   slab). Consecutive missing pages coalesce into one range request.
   For **seekable (`LMSK`) drops**, the covering frame's byte range is
   computed from the footer (`parse_seek_footer` + `comp_lens` offsets)
   and only that range is fetched: the 10-byte tail + footer entry
   table (one page, then memoized), then just the covering frame's
   page(s) — never the whole compressed window.
4. **Identical decode path:** the decoded-drop SIEVE cache, the
   seekable frame cache, and the drop/frame decode code are the same
   `CachedSlabStore` paths used for local images. The remote store
   supplies `plaintext_for`, `drop_is_seekable`, and `window_location`
   through the paged reader; nothing above the store changes.

### Failover and retry

A slab entry may list several locators (mirrors, local + remote,
several schemes). They are tried in manifest order — local sidecar
first, then each supported remote locator — through
`limnifs_core::fetch::FailoverPositionedReader` (#612); every ranged
read (the record-table parse at open, drop payload pages, and seekable
`LMSK` per-frame fetches) uses the same failover resolution. Once a
locator has served a read, later reads start there.

| Outcome | Class | Failover behaviour |
|---|---|---|
| timeout, connection reset, truncated response, HTTP 408/429/5xx, transport I/O error | `Unavailable` | **transient**: retried on the same locator up to `max_attempts_per_locator` total attempts (default 2), each retry after the deterministic exponential backoff (`retry_base_delay_ms` → `retry_max_delay_ms`, #660), then the next locator is tried |
| HTTP 404/410, missing object | `NotFound` | **not on this mirror**: next locator immediately (no retry) |
| `RemoteFetchBudget` per-request or lifetime refusal | `BudgetExhausted` | returned immediately — failover never routes around the budget |
| other HTTP statuses (e.g. 403), over-delivering source, invalid response data | `Corrupt` | returned immediately — reported, never masked |
| malformed URI, unsupported scheme, missing `http-tls` | `Unsupported` | returned immediately — deterministic, never retried |

Budget accounting is per attempt: each target is its own
`BoundedPositionedReader` over the single shared `FetchBudget`, so
bytes requested from failed or redundant attempts count toward
`max_total_bytes`. Content-integrity failures happen above the
transport layer (drop decode / `BLAKE3` verification) and are never
retried or masked. When every locator fails, the error is a
`CoreError::Corrupt` naming each tried locator with its attempt count
and embedding the last error (so `classify_remote_error` reports the
last failure's class). Without the `http-tls` feature an `https://`
locator is skipped when another supported locator is present and fails
closed with `UnsupportedFeature` when none is.

### Readahead prefetch (remote reads)

`RemoteFetchBudget::remote_prefetch_frames` (default `0`, off) opts into
bounded readahead for sequential `FileReader::read_at` / `Read` calls
(including sequential `extract_file`) on a remote (manifest-only)
image. After a file read returns, if the store serves remote slabs it
prefetches up to that many upcoming frames of the same file — 256 KiB
`LMSK` frames for seekable drops, whole drops for non-seekable ones —
into the frame/drop caches, so the next windows are cache hits.

- **Within the file's bounds only.** Prefetch walks the file's slice
  map: only frames intersecting a slice the file actually references
  are fetched; frames or drops beyond the file's ranges are never
  touched (a non-seekable drop is only prefetched when the slice covers
  the whole drop, so a shared solid-group drop is left alone).
- **Budgeted.** Every prefetched byte is charged against the open's
  `RemoteFetchBudget` through the same `BoundedPositionedReader`
  accounting (soft reads). A prefetch that would exceed the per-request
  ceiling or the lifetime total is skipped and leaves the budget
  untouched — a tight budget never turns a within-budget foreground
  read into a failure, and no over-budget request reaches the network.
- **Parallel with a bounded concurrency (#660).** The prefetch plan is
  executed in three bounded stages, by at most
  `RemoteFetchBudget::prefetch_concurrency` workers at once (default
  `4`, `1` = sequential) through scoped `std` threads — no extra
  dependency, no global thread pool:
  1. **Footers in parallel** — the small footer read of every upcoming
     seekable drop is parsed concurrently (already-cached footers cost
     nothing), so a multi-drop prefetch no longer pays one round trip
     per drop before any frame can start.
  2. **Unique page runs once** — every 256 KiB slab page covered by a
     planned frame is warmed once, deduplicated across frames that
     share a page (concurrent frame prefetch would otherwise fetch the
     same page once per frame), and fetched in parallel — over the
     locator's HTTP/1.1 keep-alive connections, or as multiplexed
     streams on the single HTTP/2 connection when HTTP/2 is enabled.
  3. **Frame decode + whole drops** — planned frames decode from the
     warmed page cache (no further network) and whole non-seekable
     drops fetch, again bounded by the concurrency.

  The fetch budget is charged atomically before each request: the
  lifetime cap is never exceeded even when workers race, and a refusal
  stops further prefetch stages without failing the foreground read.
- **Synchronous.** `FileReader::read_at` runs the prefetch before
  returning, so an enabled prefetch trades first-window latency for
  cache-hot follow-up reads; the default (`remote_prefetch_frames = 0`)
  fetches nothing ahead and keeps bytes-on-first-read minimal.
- **Best effort.** A failed prefetch (transport error, corrupt frame,
  budget refusal) is dropped silently; the foreground read has already
  returned its bytes.
- **Same results.** Prefetch only warms the caches: output is
  byte-identical with prefetch on or off, and a repeat read is served
  from cache with zero fetches.

```rust
let mut budget = RemoteFetchBudget::default();
budget.remote_prefetch_frames = 4;
let reader = ImageReader::open_manifest_only(
    std::path::Path::new("manifest.lim"),
    ReadConfig::default(),
    budget,
)?;
```

### Persistent remote slab cache (`cache_dir`)

`RemoteFetchBudget::cache_dir` (CLI: `--cache-dir <PATH>`, #617) opts
into a bounded persistent disk cache for fetched remote slab bytes.
Without it every manifest-only read is in-memory only: the drop/frame
SIEVE caches are lost on eviction and on process exit, so re-running
`limni cat` / `extract` / `verify --deep` against the same remote
image re-fetches the same ranges.

```rust
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget};

let mut budget = RemoteFetchBudget::default();
budget.cache_dir = Some(std::path::PathBuf::from("/var/cache/limni"));
budget.cache_max_bytes = 256 * 1024 * 1024;   // default
let reader = ImageReader::open_manifest_only(
    std::path::Path::new("manifest.lim"),
    ReadConfig::default(),
    budget,
)?;
```

- **What is cached.** Every range read through a remote slab's
  positioned reader — the record-table page fetched at open, drop
  payload page runs, and seekable `LMSK` per-frame fetches (including
  prefetch reads). A second open of the same image with the same
  `cache_dir` serves those ranges from disk: zero HTTP requests, and
  since cache hits never reach the budget-bounded reader they are
  **not charged** against `RemoteFetchBudget` (`max_total_bytes` /
  `max_fetch_bytes` count real network fetches only).
- **Key.** The manifest's slab identity — the slab-index entry's
  `SlabId` (ordinal + 32-byte slab hash), never a locator URI or
  caller path — plus the slab-relative byte offset and requested
  length. An entry can never be served for another slab. The entry
  filename is the lowercase hex BLAKE3 digest of the key plus `.rmc`
  (fixed 68 characters), so no manifest or locator string ever
  becomes a path component and a tampered slab hash cannot escape
  the cache directory.
- **Integrity.** Each entry file is a fixed header (magic, format
  version, the key fields, payload length, BLAKE3 checksum of the
  payload) followed by the exact fetched bytes. A missing, unreadable,
  truncated, or checksum-mismatched entry — or one whose header key
  disagrees with the lookup — is a miss: the entry is discarded and
  the range is fetched again once. Cache corruption is never
  surfaced as a read error.
- **Bounded with deterministic eviction.** `cache_max_bytes` (default
  256 MiB, `DEFAULT_REMOTE_CACHE_MAX_BYTES`) caps the total size of
  the entry files in `cache_dir` (header + payload). A cache hit
  refreshes the entry's modification time; when a store pushes the
  directory over the cap, least-recently-used entries are evicted
  (modification time, filename tiebreak). A single entry larger than
  the cap is not stored. Unrelated files in the directory are never
  counted or removed.
- **Atomic and concurrency-safe.** Entries are written to a unique
  temp file in the cache directory and renamed into place; stale
  abandoned temp files are swept. In-process state is mutex-guarded
  for parallel readers, and every mutation tolerates a concurrent
  process touching the same directory. Caching is best effort: a
  failed write or eviction never fails a read.
- **Sharing one cache across a chain.** `ImageReader::open_manifest_only*`
  builds one cache per open. The shared-store seam
  `open_manifest_only_store_with_locator_and_cache` takes an
  `Option<Arc<RemoteSlabCache>>` so a layer image and its `--base`
  images share one cache instance and one size cap (the CLI does
  this). `RemoteSlabCache::new(dir, max_bytes)` constructs the cache
  directly, and `CachingPositionedReader::new(slab_id, inner, cache)`
  wraps any `PositionedReader` with it.
- **Feature gating.** `limnifs_core::remote_cache` is behind the
  `http` feature; default builds stay air-gapped. Without `cache_dir`
  the manifest-only path is unchanged.

```sh
# First run fetches and populates the cache directory…
limni cat image.lim /big.bin --remote --cache-dir ~/.cache/limni
# …the second run makes zero HTTP requests.
limni cat image.lim /big.bin --remote --cache-dir ~/.cache/limni --cache-max-bytes 67108864
```

### Persistent HTTP connections

This is the default transport; a locator configured for HTTP/2
(`HttpLocator::with_http2(true)`, CLI `--http2`) replaces it with one
multiplexed HTTP/2 connection per authority — see
[Parallel ranged fetch and HTTP/2](#parallel-ranged-fetch-and-http2-660).

Each `HttpLocator` (and the `S3Locator` / `IpfsLocator` wrapping one)
keeps a bounded idle pool of established HTTP/1.1 connections, keyed
by `(scheme, host, port)`, and reuses them across `fetch` /
`fetch_range` calls instead of opening a fresh connection per range.
The response `Content-Length` and `Connection` headers decide reuse:
`Connection: close`, HTTP/1.0 without `keep-alive`, and length-less
responses (read to EOF) end the connection. A pooled connection that
the server closed while idle is dropped and the request transparently
retries once on a fresh connection. Response parsing semantics are
unchanged (206 partial content, 200 fallback sliced in memory, 416 →
empty, truncated `Content-Length` bodies rejected as `UnexpectedEof`,
default 30 s connect/read/write timeouts overridable with
`HttpLocator::with_timeout`).

### Parallel ranged fetch and HTTP/2 (#660)

Concurrent `fetch_range` calls on one locator each take their own
connection from the pool (or open a fresh one when the pool is empty),
so range requests run in parallel across HTTP/1.1 connections. The
manifest-only read path exposes this through parallel readahead
prefetch — `RemoteFetchBudget::remote_prefetch_frames` +
`prefetch_concurrency` (CLI: `--prefetch-frames`,
`--prefetch-concurrency`) — and through callers issuing reads from
several threads.

**HTTP/2 multiplexing (`http2` / `http2-tls` features).** An opt-in
HTTP/2 transport (`limnifs-core/src/http2.rs`) multiplexes every
concurrent request for one authority as streams over a single
connection. It is compiled in behind two features, so default builds
stay air-gapped and dependency-free (no new dependency without a
feature):

- `http2` — cleartext HTTP/2 (h2c prior knowledge) for `http://`
  locators. Pulls pure-Rust `h2` (MIT), `tokio`
  (`rt-multi-thread`, `net`, `time`, `io-util`, `sync`), `http` and
  `bytes` (plus h2's own `tokio-util`, `futures-core`/`-sink`,
  `indexmap`, `slab`, `tracing`). All in the `deny.toml` allowlist;
  the resolved versions compile at MSRV 1.85.
- `http2-tls` — HTTP/2 over TLS for `https://` locators: ALPN `h2` /
  `http/1.1` negotiated via `tokio-rustls` over the same rustls
  configuration and trust roots as `http-tls` (implies `http2` +
  `http-tls`).
- Enable at runtime with `HttpLocator::with_http2(true)` (CLI
  `--http2` on the `--remote` commands); the HTTP/1.1 keep-alive
  transport stays the default. `http://` uses h2c prior knowledge; a
  TLS server that does not select `h2` (ALPN chooses `http/1.1` or
  nothing) is retried once over the synchronous HTTP/1.1 path; a
  cleartext server that does not speak h2c fails closed (no silent
  downgrade). Without the `http2-tls` feature `https://` requests stay
  on HTTP/1.1.

Architecture: a process-wide tokio runtime (one worker thread plus the
IO/timer drivers, started lazily on the first HTTP/2 request) drives
every HTTP/2 connection task and stream. The `Locator` trait is
synchronous, so each request is spawned as a task on that runtime and
the caller blocks on a channel for its response — callers never enter
a tokio context. `Http2Pool` (one per `HttpLocator`, shared by its
clones) lazily establishes one connection per `(scheme, host, port)`;
concurrent first requests share the same connection attempt
(`tokio::sync::OnceCell`), so a burst of parallel ranged fetches opens
exactly one connection. A dead connection is detected through its
connection-task flag and replaced; a failed request on a *reused*
connection (GOAWAY, I/O error) is retried once on a fresh connection
(locator requests are idempotent `GET`s or the idempotent IMDSv2 token
`PUT`), mirroring the HTTP/1.1 pooled-connection retry. Concurrent
in-flight streams are bounded by the caller's concurrency —
`prefetch_concurrency` (default 4) for readahead prefetch — and by the
server's `SETTINGS_MAX_CONCURRENT_STREAMS` (h2 queues excess streams).
Flow-control windows are raised to 1 MiB per stream and 8 MiB per
connection so a 256 KiB slab page or `LMSK` frame fits without a
`WINDOW_UPDATE` round trip; server push is disabled. The HTTP/2 path
covers the `Locator` fetch/range surface, including signed `s3://`
requests. It does not stream request bodies, so the OCI registry
client's `HttpLocator::request` (PUT uploads) stays on HTTP/1.1, and
the IMDSv2 credential probes (link-local, HTTP/1.1-only) are kept on
HTTP/1.1 too (the STS web-identity `fetch` follows the locator's
scheme rules, with the TLS ALPN fallback).

The security-audit bounds apply unchanged on the HTTP/2 path: 16 KiB
per header line, 64 KiB total header block (also advertised as
`SETTINGS_MAX_HEADER_LIST_SIZE`), the 64 MiB body cap
(`HttpLocator::with_max_response_bytes`), `206` bodies capped at the
requested range length, error bodies at 64 KiB, `Content-Length`
validation (a declared length over the cap fails before reading; a
truncated or over-long body fails closed — h2 enforces a declared
`Content-Length` at the stream layer and the transport re-checks the
byte count), trailer headers held to the same header caps, buffering
bounded by the applicable cap, and the locator's connect/wait
timeouts (`HttpLocator::with_timeout`).

Cold-start numbers for the same manifest-only image over HTTP/1.1
keep-alive connections vs one multiplexed HTTP/2 connection (0 ms and
100 ms simulated RTT) are in
[`docs/benchmark-scorecard.md`](benchmark-scorecard.md) ("Remote
cold-start — HTTP/2 multiplexing vs HTTP/1.1 — 2027-01-01 (#660)");
the in-process local HTTP/2 server tests (no external network) are
`limnifs-core/tests/network_first_http2.rs`.

**Retry backoff (#660).** Transient (`Unavailable`) failures are
retried on the same locator up to `max_attempts_per_locator` times,
sleeping a deterministic exponential backoff between attempts:
`retry_backoff_delay(attempt, base, max)` = `base × 2^(attempt−1)`,
capped at `max` (defaults `retry_base_delay_ms = 100`,
`retry_max_delay_ms = 2000`). No jitter is applied, so retry timing is
reproducible; `0` disables the delay. `FailoverPositionedReader`
counts retries (`retry_count()`); CLI flags `--retry-base-delay-ms` /
`--retry-max-delay-ms` set the delays.

**Custom transports.** A third-party `Locator` for a custom URI scheme
(`gs:`, `az:`, `mem://`, ...) registers through `MultiLocator::register`
and is passed as the caller-supplied locator to
`open_manifest_only_with_locator`; the same fetch budget, per-frame
ranged reads, and paged-slab machinery apply. Structured error
classification (`RemoteErrorClass`, `classify_remote_error`) is the
stable way to map remote failures to alert kinds. The extension point
contract, a worked example, and the error-class table live in
[docs/custom-locators.md](custom-locators.md).

### s3: / ipfs: / hf: endpoints

`s3://bucket/key`, `ipfs://cid/path`, and
`hf://[datasets/]org/repo/path@rev` are scheme shorthands — they
name a bucket/key, a CID, or a Hub repository path, not a host.
`RemoteLocatorEndpoints` (`#[non_exhaustive]`, default upstream
endpoints) supplies the endpoint the locator turns them into over
HTTP range requests:

```rust
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};

let mut endpoints = RemoteLocatorEndpoints::default();
endpoints.s3_endpoint = Some("http://localhost:9000".into());   // MinIO / proxy
endpoints.ipfs_gateway = Some("http://localhost:8080".into());  // Kubo gateway
endpoints.hf_endpoint = Some("https://huggingface.co".into());  // or a Hub mirror
let reader = ImageReader::open_manifest_only_with_endpoints(
    std::path::Path::new("manifest.lim"),
    ReadConfig::default(),
    RemoteFetchBudget::default(),
    &endpoints,
)?;
```

The defaults are the public `https://s3.us-east-1.amazonaws.com`,
`https://ipfs.io`, and `https://huggingface.co` endpoints. They need
the `http-tls` feature (the locators delegate to an `HttpLocator`
with the webpki roots); without it they fail to connect — point them
at plain-`http://` gateways to use `s3:` / `ipfs:` / `hf:` locators.
The HF locator reads a token from `HF_TOKEN`, `HF_TOKEN_PATH`, or the
standard Hugging Face token file (never the command line) and follows
the Hub's resolve redirects while stripping the token on cross-origin
redirects; see [hf-locator.md](hf-locator.md).

A caller-supplied locator that claims the `s3` or `hf` scheme
(`supports_scheme("s3")` / `supports_scheme("hf")`, e.g. a
`MultiLocator` carrying a signing `S3Locator` or an `HfLocator`, #644)
is routed those slab locators ahead of the endpoints-built public one;
`ipfs://` still resolves through `ipfs_gateway`.

### S3 request signing (`s3-auth` feature)

Signed requests for private buckets, IAM-role credentials and STS
session tokens are an opt-in `limnifs-core` feature, so default builds
stay unauthenticated and add no cryptographic dependency:

```toml
[dependencies]
limnifs-core = { version = "0.4", features = ["s3-auth"] }
```

`s3-auth` implies `http`. It adds no new dependencies: HMAC-SHA256 is
implemented directly on the existing `sha2` dependency (RFC 2104) and
there is no `hmac` or `aws-sdk` crate. `S3Locator` signs every GET with
AWS SigV4 (`AWS4-HMAC-SHA256`, service `s3`) over the actual `Host`
header (including a non-default port) and the full request target:
`x-amz-date` (UTC `YYYYMMDDTHHMMSSZ`), `x-amz-content-sha256` (the
SHA-256 of the empty body; `UNSIGNED-PAYLOAD` is also supported by the
signer), `x-amz-security-token` when a session token is configured,
`Range` on range requests, canonical URI (each path segment
percent-encoded per SigV4), canonical query string, sorted canonical
headers, credential scope `<date>/<region>/s3/aws4_request`, and the
`Authorization` header. The signed request goes through the existing
`HttpLocator` path, so keep-alive pooling, TLS session resumption,
retry/failover and the remote disk cache apply unchanged. Secrets and
signature values never appear in `Debug` output.

Constructors (all additive; the unsigned constructors above are
unchanged and still fetch public buckets):

| Constructor | Use |
|---|---|
| `S3Locator::with_credentials(access_key, secret_key, session_token, region, endpoint)` | Explicit credentials; `session_token` is `Option<String>` for STS / IAM-role sessions. |
| `S3Locator::with_credentials_and_locator(credentials, region, endpoint, inner)` | The same, sending through a caller-built `HttpLocator` (e.g. a private CA via `with_extra_trust_anchors_pem`). |
| `S3Locator::from_env()` | Reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`, `AWS_REGION` / `AWS_DEFAULT_REGION`, and an optional endpoint override (`AWS_ENDPOINT_URL_S3`, then `AWS_ENDPOINT_URL`, else the AWS default). |
| `S3Locator::from_env_with_overrides(region, endpoint, inner)` | Like `from_env()` with explicit region / endpoint overrides and a caller-built `HttpLocator`; returns `Ok(None)` when neither `AWS_ACCESS_KEY_ID` nor `AWS_SECRET_ACCESS_KEY` is set (keep the unsigned path), and errors on a half-configured credential pair or a missing region. |
| `S3Locator::from_credential_chain()` | The full AWS credential chain (#660): environment → shared profile files → web identity / IRSA → IMDSv2 (below). |
| `S3Locator::from_credential_chain_with_overrides(region, endpoint, inner)` | The chain with region / endpoint overrides and a caller-built `HttpLocator`; `Ok(None)` when no provider yields credentials; errors on half-configured providers or a missing region. The CLI's `--remote` path uses this. |

**Credential-provider chain (#660).** `from_credential_chain*` (and
the `limni --remote` CLI) resolve S3 signing credentials in this
order, first match winning, implemented in
`limnifs_core::aws_credentials` in pure Rust over the existing
`sha2`/`serde_json` and `HttpLocator` — no `aws-sdk` crate, no new
dependency:

1. **Environment** — `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`
   (optional `AWS_SESSION_TOKEN`). Setting only one of the pair is an
   error naming the missing variable.
2. **Shared profile files** — `AWS_PROFILE` / `AWS_DEFAULT_PROFILE`
   (default `default`), read from `AWS_SHARED_CREDENTIALS_FILE`
   (default `~/.aws/credentials`) and `AWS_CONFIG_FILE` (default
   `~/.aws/config`, sections `[profile <name>]` / `[default]`):
   `aws_access_key_id`, `aws_secret_access_key`, optional
   `aws_session_token`, `region`. A profile that sets one half of the
   pair is a configuration error naming the profile and the missing
   key. The profile's `region` is also the last region fallback
   (override → `AWS_REGION` → `AWS_DEFAULT_REGION` → profile
   `region`).
3. **Web identity / IRSA** — `AWS_WEB_IDENTITY_TOKEN_FILE` +
   `AWS_ROLE_ARN` (optional `AWS_ROLE_SESSION_NAME`) exchanged at STS
   `AssumeRoleWithWebIdentity` via a GET query request over the
   locator's HTTP client (`AWS_ENDPOINT_URL_STS`, else
   `https://sts.<region>.amazonaws.com`, else
   `https://sts.amazonaws.com`). The `https://` STS endpoint needs the
   `http-tls` feature (same fail-closed rule as `https://` slab
   locators). Setting only one of the pair is an error; the token file
   is capped at 64 KiB and must be non-empty.
4. **IMDSv2** — `PUT <endpoint>/latest/api/token` (header
   `X-aws-ec2-metadata-token-ttl-seconds: 21600`), then
   `GET .../latest/meta-data/iam/security-credentials/` for the role
   and `GET .../security-credentials/<role>` for the JSON credential
   document. Endpoint `AWS_EC2_METADATA_SERVICE_ENDPOINT` (default
   `http://169.254.169.254`), short 500 ms timeout so a non-EC2 host
   falls through quickly, `AWS_EC2_METADATA_DISABLED=true` skips it.
   IMDSv1 is never used: a failed token request yields no credentials,
   not an unauthenticated GET.

Secrets are never logged: `Credentials` and `ResolvedCredentials`
`Debug` output redacts the secret access key and session token. STS
and IMDS responses are bounded (§ the response caps below).

```rust
use limnifs_core::s3_locator::S3Locator;
use limnifs_core::fetch::Locator;

let s3 = S3Locator::with_credentials(
    "AKIA...",                 // access key id
    "wJalr...",                // secret access key
    None,                      // Some(token) for STS / IAM-role credentials
    "us-east-1",               // signing region
    "https://s3.us-east-1.amazonaws.com",
);
let bytes = s3.fetch_range("s3://private-bucket/slab-0-abc.bin", 0, 4096)?;

// Or from the standard AWS environment variables:
let s3 = S3Locator::from_env()?;

// Or through the full AWS credential chain (env → profile → web
// identity → IMDSv2):
let s3 = S3Locator::from_credential_chain()?;
```

The signer is also usable directly (`limnifs_core::sigv4::{SigV4Signer,
Credentials, SignRequest}`) and takes a caller-supplied Unix timestamp so
its canonical request, string-to-sign and signature are deterministic.
S3 keys in `s3://bucket/key` URIs are treated as raw text and
percent-encoded once for the request target.

**CLI (`limni --remote`).** The `limni` CLI exposes the same signing
path behind its own opt-in `s3-auth` feature
(`limni` feature `s3-auth = ["http", "limnifs-core/s3-auth"]` — enable
it with `cargo build -p limni --features s3-auth` or `--features http,s3-auth`):

```sh
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_REGION=us-east-1 \
  limni cat image.lim /path --remote --s3-endpoint http://localhost:9000
```

With the feature compiled in, `s3://` slab locators are signed with
SigV4 whenever the AWS credential chain yields credentials (#660):
environment variables first (`AWS_ACCESS_KEY_ID` /
`AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`, optional
`AWS_REGION` / `AWS_DEFAULT_REGION`), then the shared profile files
(`AWS_PROFILE` / `AWS_DEFAULT_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`,
`AWS_CONFIG_FILE`), then web identity / IRSA
(`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`), then IMDSv2
(`AWS_EC2_METADATA_SERVICE_ENDPOINT`, skipped with
`AWS_EC2_METADATA_DISABLED=true`). Half-configured providers are
errors, never silent unsigned fallbacks; without credentials the
unsigned public-bucket path is unchanged. `--s3-region <REGION>`
overrides `AWS_REGION` / `AWS_DEFAULT_REGION` and `--s3-endpoint <URL>`
overrides `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL` / the AWS default;
`--ca-cert <PEM>` also applies to signed `s3://` locators. Secrets are
read from the environment/profile/token files only — there are no
secret flags, and secrets and signatures are never printed. `--s3-auth`
makes signing mandatory: without credentials it fails at startup naming
`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` instead of falling
back to an unsigned request. In a build without the `s3-auth` feature,
`--s3-auth` and `--s3-region` fail at startup with a message naming the
feature; plain `s3://` stays unsigned as before.

### TLS: `https://` locators (`http-tls` feature)

`https://` slab locators are an opt-in feature of `limnifs-core`
(re-exported by `limni`), so default builds stay free of C
dependencies:

```toml
[dependencies]
limnifs-core = { version = "0.3", features = ["http-tls"] }
```

`http-tls` implies `http`. It adds **rustls** (TLS 1.2 + 1.3, `aws-lc-rs`
crypto provider), **aws-lc-rs**, and **webpki-roots** (Mozilla's root
bundle, compiled in). The same hand-rolled HTTP/1.1 client runs over
the TLS stream: `TcpStream::connect_timeout` → `rustls::ClientConnection`
→ `rustls::StreamOwned`, with the URI host used for SNI and certificate
name validation (DNS name or IP literal), port defaulting to 443, and
the socket timeouts covering the handshake. Under `http2-tls` (plus
`HttpLocator::with_http2(true)`) `https://` connections instead
negotiate ALPN `h2` over the same rustls configuration via
`tokio-rustls` (see
[Parallel ranged fetch and HTTP/2](#parallel-ranged-fetch-and-http2-660)).
Failures — including an
untrusted or mismatched certificate — surface as `LocatorError::Io`
(`"TLS: invalid peer certificate: UnknownIssuer"`, …) and the open
fails closed before any slab byte is decoded. `S3Locator` /
`IpfsLocator` delegate to an `HttpLocator`, so their `https://`
endpoints work under the feature too.

Trust anchors:

| Constructor | Trusts |
|---|---|
| `HttpLocator::new()` / `default()` | The webpki root bundle only (public CAs). |
| `HttpLocator::with_root_store(certs)` | **Only** the given DER certificates — a private CA, no public roots. |
| `HttpLocator::with_root_store_pem(pem)` | The same from a PEM bundle (every `CERTIFICATE` block decoded to DER). |
| `HttpLocator::with_extra_trust_anchors(self, certs)` | The webpki roots **plus** the given DER certificates (images split between a public CDN and an internal host). |
| `HttpLocator::with_extra_trust_anchors_pem(self, pem)` | The same from a PEM bundle; the CLI's `--ca-cert <PEM>` flag. |
| `parse_pem_certificates(pem)` | Decode every `CERTIFICATE` block of a PEM bundle to DER (the parser behind the constructors above). |

Manifest-only open uses `HttpLocator::new()`; to read over a private
CA, pass your own locator:

```rust
use limnifs_core::http_locator::HttpLocator;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};
use std::sync::Arc;

let ca_der = std::fs::read("internal-ca.cer")?;          // DER, not PEM
let locator = HttpLocator::with_root_store(vec![ca_der])?;
let reader = ImageReader::open_manifest_only_with_locator(
    std::path::Path::new("manifest.lim"),                  // https:// locators
    ReadConfig::default(),
    RemoteFetchBudget::default(),
    &RemoteLocatorEndpoints::default(),
    Arc::new(locator),
)?;
```

(The `ipfs:` locator built by the manifest-only open always uses the
webpki roots. `s3:` resolves through `endpoints` — those locators use
the webpki roots too — unless a caller-supplied locator claims `s3`
via `supports_scheme("s3")`: pass a signing `S3Locator` (built with
`S3Locator::with_credentials_and_locator` and a private-CA
`HttpLocator`) to `open_manifest_only_with_locator` / the store
builder, or use the CLI's `--ca-cert` with `s3-auth`. `hf:` resolves
through `endpoints.hf_endpoint`; the CLI's chain registers an
`HfLocator` built over the same private-CA `HttpLocator`, so
`--ca-cert` applies to `hf://` as well.)

**The aws-lc-rs caveat.** `aws-lc-rs` builds C and assembly (AWS-LC,
via the `cc` crate — no CMake needed for non-FIPS builds), so enabling
`http-tls` requires a C/C++ toolchain. Windows x86_64 needs NASM
unless prebuilt objects are used — rustls' `aws_lc_rs` feature enables
`aws-lc-rs/prebuilt-nasm`, covering that case; `aws-lc-sys` ships
pre-generated bindings for the CI targets. This is the accepted
trade-off for an opt-in feature: the default build remains pure Rust
and C-free, and `cargo deny` keeps the license boundary (ISC for the
aws-lc-rs provider chain, CDLA-Permissive-2.0 for webpki-roots). The
provider offers X25519MLKEM768 post-quantum key exchange (rustls'
default provider; #522 moved here from `ring`, whose provider rustls
deprecated for lacking PQ).

Deployment models, in order of preference:

1. **`http-tls` with public roots** — the common case: slab locators on
   an `https://` CDN or object store; no configuration beyond the
   feature.
2. **`http-tls` with a private CA** — `with_root_store` /
   `with_extra_trust_anchors` with your CA's DER certificate; nothing
   else changes.
3. **Terminate TLS at a local reverse proxy** (no feature, no C):
   run `nginx`/`caddy`/`socat` on the reader host forwarding to the
   `https://` origin, and point the manifest's locators at
   `http://127.0.0.1:<port>/…` (`limni limn --slab-uri-prefix
   http://127.0.0.1:<port>/slabs`). `http://` locators are cleartext by
   design — only use them on loopback or a trusted network.

What the TLS path does not do (yet): no client certificates (mTLS), no
ALPN, and no system root store (`rustls-native-certs`) — pass DER
anchors explicitly. A server that closes a length-less response without
a TLS `close_notify` makes that response an `UnexpectedEof` error;
servers that send `Content-Length` (all common ones) are unaffected.

**TLS session resumption.** `http-tls` builds one rustls
`ClientConfig` per locator and shares it across every `https://`
connection; the config carries an in-memory client session store (32
server names). A reconnection after a close or pool eviction — or back
to a second host — offers the stored TLS 1.3 ticket / TLS 1.2 session
id and resumes the session instead of paying a full handshake. The
root store (`webpki-roots` or the private `with_root_store` /
`with_extra_trust_anchors` anchors) and the `aws-lc-rs` provider setup
are unchanged.

### Writing a manifest-only image

`WriteArtifact::with_slab_uri_prefix(prefix)` appends
`<prefix>/<slab-sidecar-name>` to every slab-index entry (the slab
index already carries a locator list; the local `file:` locator stays
first) and recomputes the `ManifestRoot` (the slab-index section is
hashed into it). The standalone form —
`limnifs_write::rewrite_with_slab_uri_prefix(manifest_bytes, prefix)` —
does the same for a manifest that is already on disk and returns
`(bytes, ManifestRoot)`. The CLI wires this to flags on `limni limn`
(and `limni layer`):

```sh
# Manifest + remote locator in the slab index, local sidecars kept:
limni limn --slab-uri-prefix http://host/slabs SRC image.lim
# Manifest-only: skip the local slab sidecars (requires a prefix):
limni limn --slab-uri-prefix http://host/slabs --manifest-only SRC image.lim
```

`--manifest-only` writes just the manifest (+ the metadata sidecar when
one is emitted). Slab-hints (spec §5.11) are placement advice and are
not a locator mechanism — the slab-index locator list is reused.

### Reading a manifest-only image from the CLI (`--remote`)

The read commands accept a shared remote flag set (`ls`, `stat`, `tree`,
`diff`, `cat`, `cat-multi`, `extract`, `verify --deep`):

```sh
# cat / extract / deepest verification against the manifest's locators
limni cat image.lim /big.bin --remote
limni extract image.lim out/ --remote
limni verify image.lim --deep --remote
```

- **`--remote`** resolves each slab through the manifest-only path
  (`ImageReader::open_manifest_only*` / the shared store builder): an
  existing local sidecar still wins per slab, otherwise the first
  supported remote locator is fetched on demand. Without it the read
  commands require local slab sidecars, exactly as before. `ls`, `stat`,
  `tree`, and `diff` read only the manifest (a manifest-only image
  already works without the flag); they accept the flag set for
  uniformity. `cat`, `cat-multi`, and `extract` also honour `--base`:
  every base image resolves its own manifest-only locators, and the
  invocation's lifetime fetch budget is shared across the whole chain.
- **Fetch budgets** map onto `RemoteFetchBudget`: `--max-fetch-bytes
  <BYTES>` (per range request, default 64 MiB) and `--max-total-bytes
  <BYTES>` (lifetime cap per invocation, default 1 GiB). Over-budget
  requests fail closed before network I/O with an error naming the
  budget (`exceeds per-fetch budget N` / `exceeds lifetime budget N`).
- **Readahead and retry tuning (#660).** `--prefetch-frames <FRAMES>`
  enables bounded readahead prefetch (default `0`, off);
  `--prefetch-concurrency <N>` bounds concurrent prefetch fetches — over
  HTTP/1.1 keep-alive connections, or multiplexed streams on one
  HTTP/2 connection with `--http2` (default 4, `1` = sequential);
  `--retry-base-delay-ms <MS>` (default 100) and
  `--retry-max-delay-ms <MS>` (default 2000) set the deterministic
  exponential retry backoff. `--http2` multiplexes concurrent ranged
  fetches over HTTP/2 (needs a build with the `http2` feature for
  `http://`; `http2-tls` adds ALPN `h2` for `https://`, falling back to
  HTTP/1.1 when the server does not negotiate it) — refused at startup
  without the feature. See [Readahead prefetch](#readahead-prefetch-remote-reads)
  and [Parallel ranged fetch and HTTP/2](#parallel-ranged-fetch-and-http2-660).
- **Endpoint overrides** map onto `RemoteLocatorEndpoints`:
  `--s3-endpoint <URL>` for `s3://` locators (defaulting to
  `AWS_ENDPOINT_URL_S3`, then `AWS_ENDPOINT_URL`, else the public AWS
  endpoint), `--ipfs-gateway <URL>` for `ipfs://` locators, and
  `--hf-endpoint <URL>` for `hf://` locators (default
  `https://huggingface.co`; token from `HF_TOKEN` or the Hugging Face
  token file).
- **S3 request signing (`s3-auth` feature, #644).** With `s3-auth`
  compiled in, `s3://` slab locators are signed with AWS SigV4 when
  `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (optional
  `AWS_SESSION_TOKEN`) are in the environment; `--s3-region <REGION>`
  overrides `AWS_REGION` / `AWS_DEFAULT_REGION`, and `--s3-auth`
  requires credentials (fails clearly when they are missing). Without
  credentials `s3://` stays unsigned; without the feature,
  `--s3-auth` / `--s3-region` are refused at startup with the feature
  name. Secrets are never accepted on the command line or logged. See
  [S3 request signing (`s3-auth` feature)](#s3-request-signing-s3-auth-feature).
- **`--ca-cert <PEM>`** (requires `http-tls`) adds a PEM CA bundle to the
  webpki roots for `https://` slab locators
  (`HttpLocator::with_extra_trust_anchors_pem`); signed `s3://`
  locators (`s3-auth`) use the same transport. The `ipfs:` locator
  still uses the default webpki roots; the CLI's `hf:` locator uses
  the same transport as the HTTP locator.
- **`--cache-dir <PATH>`** enables the persistent on-disk cache for
  remote slab ranges (shared by the layer and its `--base` chain);
  **`--cache-max-bytes <BYTES>`** sets its cap (default 256 MiB;
  requires `--cache-dir`). Re-running a read against the same cache
  directory serves cached ranges from disk with zero network requests.
  See [Persistent remote slab cache](#persistent-remote-slab-cache-cache_dir).
- **`verify --deep --remote`** enumerates the remote slabs' drops
  (`ImageReader::drop_ids`), checks every metadata-referenced drop is
  present, and fetches + hashes each drop under the budget. `--repair`
  is refused with `--remote`: it rewrites local slab sidecars in place.
- **Feature gating.** The flags compile into every build; default builds
  stay air-gapped. `limni --remote` in a build without the `http` feature
  fails with "built without the `http` feature", `--ca-cert` without
  `http-tls` with the matching `http-tls` message, and `--s3-auth` /
  `--s3-region` without `s3-auth` with the matching `s3-auth` message.
  Budget and endpoint flags require `--remote` (clap-enforced).

**Exporting an existing local image — `limni export-manifest`.** No
re-pack needed: rewrite the manifest of an image you already have and
serve its existing slab sidecars from `<prefix>`:

```sh
limni export-manifest image.lim --out m.lim --slab-uri-prefix http://host/slabs
```

The output manifest is the source manifest with `<prefix>/<sidecar-name>`
appended to every slab-index entry and the `ManifestRoot` recomputed
through the writer's own `rewrite_with_slab_uri_prefix` (the same root
assembly the writer uses). An external metadata sidecar reference is
kept valid by copying the metadata sidecar next to `--out`. The source
image and its slab sidecars are untouched; the output directory needs
no slab sidecars, so `m.lim` can be served alone (with the metadata
sidecar, when the image uses one) and read through
`ImageReader::open_manifest_only`. The command refuses an image with an
empty slab index (inline-only, or a thin vault manifest whose locators
live in the vault index).

**Vault snapshots.** The flat-vault commit path takes a prefix through
`limnifs_write::commit_vault_snapshot_with_slab_uri_prefix(vault,
root, prev_manifest, config, prefix)`: each newly registered slab's
vault record (`VaultSlabRecord::locators` — the same locator list the
vault registry already stores) gains `<prefix>/<sidecar-name>` after
its local `file:` locator. The vault index root hashes slab locators,
so the returned thin manifest's `VaultRef` / `ManifestRoot` change with
it; local `VaultSlabSource` reads keep using the first (`file:`)
locator. Registration is first-writer-wins: slabs already in the vault
index keep their existing record, and a snapshot that adds no new
slabs (carry-forward, dedup) leaves the registry untouched.

### DoS guard

An untrusted manifest controls the slab locators, the slab headers,
and the drop records, so remote reads are bounded before any network
I/O:

- `RemoteFetchBudget::max_fetch_bytes` (default 64 MiB, the format's
  slab ceiling) caps every underlying range request. `PagedBytes`
  clamps at the slab's declared length, so no manifest can ask for an
  unbounded range; an over-ceiling request fails with a
  `CoreError::Corrupt` naming the budget and never reaches the
  transport.
- `RemoteFetchBudget::max_total_bytes` (default 1 GiB) caps the
  lifetime bytes one reader may fetch, shared across all slabs'
  positioned readers.
- Slab ordinals must be dense from 0 in manifest-only mode
  (per-entry bookkeeping is bounded by the actual entry count).
- The slab header `total_length` is still validated by the existing
  64 MiB parse ceiling (`DEFAULT_SLAB_MAX_BYTES`), and the record-table
  walk bounds each drop's `len_in_window` by that slab length.

The caller-facing budget is `limnifs_core::read::RemoteFetchBudget`;
at runtime it becomes a shared `FetchBudget` enforced by
`BoundedPositionedReader` in `limnifs_core::paged_slab` — reusable
with any `PositionedReader`.

### Limits

- **TLS is opt-in.** `http://`, `s3://`, `ipfs://`, and `hf://` slab
  locators are wired into manifest-only open; `https://` locators need
  the `http-tls` feature (rustls over the webpki roots, private CAs via
  `HttpLocator::with_root_store`) and otherwise fail closed with
  `UnsupportedFeature` — see
  [TLS](#tls-https-locators-http-tls-feature) for the reverse-proxy
  alternative. Without the feature, point the `s3_endpoint` /
  `ipfs_gateway` / `hf_endpoint` overrides at plain-`http://` gateways
  for the scheme shorthands.
- **Writer/CLI emission.** `limni limn` and `limni layer` accept
  `--slab-uri-prefix <uri>` (appends the remote locator beside the
  local `file:` one) and `--manifest-only` (skips writing the local
  slab sidecars; requires a prefix). `limni export-manifest <image>
  --out m.lim --slab-uri-prefix <uri>` rewrites an existing local
  image's manifest in place of a re-pack, and
  `limnifs_write::commit_vault_snapshot_with_slab_uri_prefix` records
  the remote locator in the vault registry (`VaultSlabRecord::locators`)
  for newly registered slabs. Vault snapshots still resolve locally
  through the vault index (`VaultSlabSource` uses the first, `file:`,
  locator); a remote-first vault reader is not part of this API.
- **`limni verify` and `limni inspect` work on the manifest alone**;
  `limni verify --deep` needs slab bytes and reports the remote
  requirement cleanly instead of failing inside slab loading, unless
  `--remote` is given (then it hashes every drop through the remote
  slab path under the fetch budget).
- **Server response caps (since 0.4.15, #491).** Both HTTP transports
  bound every response while reading: header line 16 KiB, total
  headers 64 KiB (HTTP/2 also advertises the total as
  `SETTINGS_MAX_HEADER_LIST_SIZE` and holds trailer headers to the same
  caps), body 64 MiB (`HttpLocator::with_max_response_bytes` to raise,
  default the format's slab ceiling), a `206` body at the requested
  range length, and error bodies at 64 KiB. A hostile server streaming
  an unbounded body fails closed instead of exhausting memory. Manifest
  locator URIs reject control characters (and spaces in the authority)
  to block request-line/header injection.

## Vault snapshots and dictionaries

A flat-vault snapshot (spec §5.12) has an empty `slab_index`: its drops
resolve through the vault index, not through a per-image slab list.
Reads therefore go through `limnifs_core::vault::VaultSlabSource`, a
`SlabSource` that maps `drop_id → SlabId` in O(1) and lazily mmaps only
the slab a read touches:

```rust
use std::sync::Arc;
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore};

let vault = VaultStore::open(vault_dir)?;
// `VaultIndex` is not `Clone` (it owns a lock); hand the source its own
// copy of the table, or share one `Arc` across readers.
let index = Arc::new(VaultIndex::deserialize(&vault.index.serialize())?);
let source = VaultSlabSource::new(index, vault_dir);   // dictionary-free
```

A snapshot written with dictionaries enabled (the default) carries a
**dictionary section v2** whose entries are drop ids, and the dictionary
bytes live in the vault's own slabs as ordinary content-addressed drops
— registered, deduped, and erasure-coded like any other drop. Such a
snapshot needs the section resolved *before* the first read, which is
what the dictionary-aware constructor does:

```rust
let source = VaultSlabSource::for_manifest(index, vault_dir, &thin_manifest)?;
```

`for_manifest` parses the snapshot's section (either version), reads each
version-2 dictionary drop out of the vault (the dictionary drop itself
carries `dict_id = NO_DICT`, so it decodes standalone), verifies
`BLAKE3(bytes) == drop_id` — failing closed on a missing drop, a decode
failure, or a mismatch — and installs the resulting `dict_id → bytes`
table into every slab store the source opens. `install_dictionaries`
(&mut) and `with_dictionaries` (a pre-resolved table) are the lower-level
seams. A dictionary-free source reading a dictionary-aided drop fails
closed with `Corrupt` ("no dictionary_section provided"), never with
plausible garbage. Dictionary section version 3 (#557) adds warm-start
prefix entries: `install_dictionaries` installs them as descriptors and
the store resolves the source drop (decoded and `BLAKE3`-verified, the
canonical prefix view derived) lazily on the first `dict_id` lookup,
cached in a bounded working set.

**Dictionaries are per snapshot.** `dict_id` is an image-scoped name (the
training class id), so two snapshots of one vault can map the same
`dict_id` to different bytes: build one source per snapshot
(`for_manifest`) unless the tables are known to agree. Vault keys
(`with_master_key`) and per-drop keyrings (`with_drop_keyring`) compose
with this — the dictionary drop is sealed like any other drop and is
resolved through the same keys.

Refcount pruning follows the same rule: a snapshot's dictionary drops are
referenced content even though no inode slice points at them, so
`VaultReverseIndex::add_snapshot_with_dictionaries` records them and a
`prune_plan` that keeps the snapshot keeps them (a section-unaware
`add_snapshot` walk would plan them dead). Compaction and turnover keep
the pair together on standalone images: `compact_image` carries each
record's `dict_id` into the rebuilt slab, counts a version-2 section's
dictionary drops as referenced, and copies the section verbatim.

## Frame-level proof-of-replication

LMSK v2 containers (opt-in via `WriteConfig::defaults.seekable_v2`)
carry a per-frame BLAKE3 commitment in the footer. `limnifs_core::por`
exposes a deterministic spot-check protocol over those commitments:
`challenge` draws frame indices from a fresh seed, `respond` decodes
only those frames, and `verify_response` checks the returned plaintext
against the footer with no frame decode. The CLI is
`limni por challenge|respond|verify`. Protocol, sampling policy, and
limits are in [por.md](por.md).

## OCI artifacts and registry distribution

`limnifs_core::oci` publishes a `.lim` image as an OCI artifact — no
image conversion, no tar layer — with the lazy-pull TOC attached as an
OCI 1.1 referrer (`application/vnd.limnifs.toc.v1+json`, `subject` =
the `.lim` image manifest) and named by the manifest's
`org.limnifs.toc.digest` / `.size` / `.name` annotations. Its offline
core (`build_lim_artifact`, `build_toc_artifact`, `write_oci_layout`,
`read_oci_layout`, `materialize_lim_artifact`, `verify_blob`,
`lim_manifest_expectations`, `parse_toc_for_manifest`) is always
compiled; the distribution client `limnifs_core::oci::registry`
(`RegistryClient::{push, pull, get_blob, get_blob_range, referrers}`,
Bearer/Basic/Docker-config/`LIMNI_REGISTRY_*` auth, optional SigV4 under
`s3-auth`, blob dedup + mount, referrers API with the `sha256-<hex>`
fallback, retry) sits behind the `http` feature so default builds stay
air-gapped. The CLI surface is `limni toc --oci-artifact [--layout]`,
`limni push <image.lim> <reference>`, and `limni pull <reference>`.
Full contract, media types, fail-closed rules and limits:
[docs/oci-lazy-pull.md](oci-lazy-pull.md).

## FUSE mount

`limni mount` uses the same `CachedSlabStore` and windowed read path,
so mounts get the same bounds: 8 KiB FUSE reads decode at most one
seekable frame or one cached small drop. `limni` prints cache stats on
unmount for a quick sanity check of hit rates.
