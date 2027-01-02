# Hugging Face Hub locator — `hf://` lazy reads (#689)

LimniFS images can live in Hugging Face Hub repositories (models,
datasets, spaces) and be read lazily over HTTP range requests: the
`.lim` manifest stays local or small, and each slab byte range is
fetched on demand from the Hub's resolve endpoint. No full-image
download is needed to `cat`, `ls`, `tree`, `extract`, or `verify`
a file.

This is the same network-first path as `http://`, `https://`, `s3://`
and `ipfs://` — manifest-only open, `RemoteFetchBudget`, retry and
failover, seekable-frame ranges, and `--cache-dir` all apply
unchanged.

## URI syntax

```text
hf://[models|datasets|spaces/]OWNER/REPO/PATH[@REVISION]
```

| Part | Meaning |
|---|---|
| `models/`, `datasets/`, `spaces/` | Repository type. Omitted means a **model** repository (the URL has no type segment for models). |
| `OWNER/REPO` | Repository id: ASCII letters, digits, `-`, `_`, `.` only. |
| `PATH` | File path inside the repository, normally the slab sidecar name (`slab-0-<hash8>.bin`) or a prefix when the writer emits a `--slab-uri-prefix`. |
| `@REVISION` | Optional branch, tag, or commit hash; default `main`. Slashes and reserved characters are percent-encoded into one URL segment. |

The locator resolves to the Hub resolve URL:

```text
<endpoint>/[datasets|spaces/]OWNER/REPO/resolve/REVISION/PATH
```

Path segments are percent-encoded per RFC 3986 unreserved bytes
(spaces → `%20`, `#` → `%23`, `?` → `%3F`, `%` → `%25`, UTF-8 bytes
as uppercase hex). `.` and `..` path segments, empty segments, a
second `@` separator, control characters, and malformed repo names
fail closed with `LocatorError::InvalidUri`.

Examples:

```text
hf://org/repo/slabs/slab-0-1234abcd.bin
  -> https://huggingface.co/org/repo/resolve/main/slabs/slab-0-1234abcd.bin

hf://datasets/org/repo/path/to/image.lim@v1.0
  -> https://huggingface.co/datasets/org/repo/resolve/v1.0/path/to/image.lim

hf://spaces/org/repo/data/slab-0-1234abcd.bin@dev
  -> https://huggingface.co/spaces/org/repo/resolve/dev/data/slab-0-1234abcd.bin
```

## Authentication

Public repositories need no token. A token is discovered in this order:

1. `HF_TOKEN` environment variable.
2. `HF_TOKEN_PATH` — path to a token file.
3. `$HF_HOME/token` (standard `huggingface_hub` cache layout).
4. `$HOME/.cache/huggingface/token`.

The token is sent as `Authorization: Bearer <token>` only to the
configured Hub endpoint origin. The Hub resolve endpoint normally
answers with a `302` to a signed CDN URL; the locator follows up to
five redirects, preserves the `Range` header across the redirect,
**strips `Authorization` on any cross-origin redirect**, and refuses
an `https://` → `http://` downgrade. Tokens are never accepted on
the command line, never logged, never included in error messages,
and redacted from `Debug` output (`HfLocator { endpoint: ..., token:
Some("<redacted>"), .. }`).

## CLI

```sh
# Read through a manifest whose slab locators are hf://...
limni cat image.lim /path/inside/image --remote
limni extract image.lim ./out --remote --cache-dir ./lim-cache

# Custom Hub endpoint / mirror (plain http for local mirrors)
limni cat image.lim /big.bin --remote --hf-endpoint http://127.0.0.1:8080
```

`--hf-endpoint <URL>` overrides the default `https://huggingface.co`
for `hf://` slab locators. Every read command that accepts `--remote`
uses the same locator chain, so `--cache-dir`, `--max-fetch-bytes`,
`--max-total-bytes`, `--prefetch-frames`, `--retry-*`, `--http2`, and
`--ca-cert` apply to `hf://` reads exactly as they do to `http://`.

> The CLI still opens a **local** `.lim` manifest; `--remote` selects
> network-first slab resolution. Emit `hf://` slab locators with
> `limni limn --slab-uri-prefix 'hf://datasets/org/repo/'` or rewrite
> an existing manifest with `limni export-manifest`.

## Library

```rust
use limnifs_core::hf_locator::HfLocator;
use limnifs_core::read::{ImageReader, ReadConfig, RemoteFetchBudget, RemoteLocatorEndpoints};

// Default Hub endpoint, token from HF_TOKEN / the token file.
let locator = HfLocator::from_env();

// Or explicit endpoint + token:
let locator = HfLocator::with_endpoint("https://huggingface.co")
    .with_token(std::env::var("HF_TOKEN").unwrap_or_default());

let mut endpoints = RemoteLocatorEndpoints::default();
endpoints.hf_endpoint = Some("https://huggingface.co".into());
let reader = ImageReader::open_manifest_only_with_endpoints(
    std::path::Path::new("image.lim"),
    ReadConfig::default(),
    RemoteFetchBudget::default(),
    &endpoints,
)?;
```

A caller-supplied locator whose `supports_scheme("hf")` is true (for
example a `MultiLocator` carrying an `HfLocator`, as the CLI builds)
is routed `hf://` slab locators ahead of the endpoints-built default.

The module is gated on the `http` feature; `https://` endpoints (the
public Hub default) additionally need `http-tls`. Default builds stay
air-gapped and link no network code.

## Cold-read measurement — tiny fixture — 2027-01-02 (#689)

Fixture: one 3 MiB patterned text file (`patterned_text(3 MiB)`),
written with the `prefetch` zstd-only chunking config (600 KiB–1 MiB
chunks, LMSK v2 seekable drops, 256 KiB frames); the manifest is
485 B and the single slab is 604,172 B. The manifest-only fixture is
served by the in-process HTTP range mock and opened through
`ImageReader::open_manifest_only_with_endpoints` with
`endpoints.hf_endpoint = http://127.0.0.1:<port>`.

Test: `hf_locator_cold_read_stays_below_full_image` in
`limnifs-core/tests/network_first.rs` (debug build, counts are
deterministic — no timing assertions).

| Metric (open + cold 8 KiB read of `/big.txt`) | Measured |
|---|---:|
| Range requests | 1 |
| Bytes served | 262,144 B (one 256 KiB page) |
| Slab bytes | 604,172 B |
| Bytes fetched / slab | 43.4 % |
| Manifest bytes | 485 B |

The cold read fetches only the covering page (record table + seekable
footer/frame), not the full slab or image; the test asserts
`requests <= 4` and `served_bytes < slab_total_bytes`.

## Redirect handling

`HttpLocator::fetch_following_redirects` is the transport seam this
locator uses (crate-internal). It follows `301`/`302`/`303`/`307`/
`308` up to five hops over the existing keep-alive pool, accepting
absolute `http(s)://` URLs, scheme-relative `//host/path`,
origin-relative `/path`, and query-only `?query` locations. When the
configured `HttpLocator` has HTTP/2 enabled, redirects are inspected
on HTTP/2 responses too (the `location` header is captured in both
transports). `http_locator::resolve_redirect_uri` is unit-tested for
relative and malformed locations; the HF locator tests cover
cross-origin authorization stripping, range-preserving redirects,
loop bounds, and missing-`Location` failures.

## Limits

- **Read-only.** Publishing to the Hub (commit / Xet upload APIs) is
  not part of this locator; upload the `.lim` files with your normal
  Hub client or `huggingface_hub`.
- **HTTPS needs `http-tls`.** Without it, the default
  `https://huggingface.co` endpoint fails closed with
  `UnsupportedScheme`; use `--hf-endpoint http://…` behind a local
  mirror/proxy.
- **Revision syntax.** `@REVISION` occupies the end of the URI; a
  repository path containing a literal `@` is not representable
  (the URI fails closed rather than guessing). Revision slashes are
  encoded as `%2F`.
- **No token in URI or CLI.** Only `HF_TOKEN`, `HF_TOKEN_PATH`, or the
  standard token file are read.
- **Redirect scope.** Redirect targets are validated to `http(s)` and
  the bearer token is never forwarded off the original origin; signed
  CDN query strings are preserved verbatim on the redirected request.
