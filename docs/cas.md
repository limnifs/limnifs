# Content-addressed build cache (`limni serve --cas`)

`limni serve <image> --cas <DIR>` adds a **content-addressed build
cache** endpoint to the built-in HTTP server (#695). CI jobs upload
and fetch build artifacts by digest:

```text
PUT  /cas/blake3/<64-hex>      store bytes under BLAKE3(bytes) (or sha256)
GET  /cas/blake3/<64-hex>      fetch the bytes (with Range support)
HEAD /cas/blake3/<64-hex>      fetch size/headers only (refreshes LRU)
```

The cache is a local directory of content-addressed files: a `PUT` of a
key that already exists is deduplicated (no bytes rewritten), a single
entry cannot exceed the per-entry ceiling, and the total store stays
under a byte quota by evicting least-recently-used entries. An optional
bearer token (`--cas-token`) gates every `/cas` request. The default
`limni serve` WebDAV surface — and its read-only behaviour — is
unchanged when `--cas` is omitted.

## Quick start

```sh
# 1. Build an image (any .lim image works; the CAS lives beside it).
limni limn ./tree image.lim

# 2. Serve the image over WebDAV and enable the CAS endpoint.
limni serve image.lim --bind 127.0.0.1:8080 \
    --cas ./cache-store --cas-quota-mb 4096 --cas-max-mb 512 \
    --cas-token "$CACHE_TOKEN"

# 3. Upload an artifact by its digest.
digest=$(b3sum --no-names file.tar | cut -d' ' -f1)        # or: sha256sum
curl -fsS -X PUT -H "Authorization: Bearer $CACHE_TOKEN" \
    --data-binary @file.tar \
    "http://127.0.0.1:8080/cas/blake3/$digest"              # 201 Created

# 4. Fetch it back (200 OK; a second PUT is 200 OK with
#    X-Cas-Dedup: hit and stores nothing).
curl -fsS -H "Authorization: Bearer $CACHE_TOKEN" \
    -o file.tar "http://127.0.0.1:8080/cas/blake3/$digest"
```

`limni serve` prints both endpoints on startup:

```text
limni: content-addressed cache at http://127.0.0.1:8080/cas/<algo>/<hex> (algo blake3|sha256; dir ./cache-store, quota 4096 MiB, max entry 512 MiB, auth bearer)
limni: serving image.lim read-only over WebDAV at http://127.0.0.1:8080/
```

A runnable local demonstration is `scripts/cas-demo.sh`: it starts
`limni serve --cas` on an ephemeral loopback port and plays two CI jobs
against it — job 1 misses, uploads and verifies; job 2 hits the cache
and a duplicate upload is deduplicated — plus the rejection cases
(wrong digest, oversized upload, missing token, malformed path).

## Endpoint reference

Paths are exactly `/cas/<algo>/<hex>`: `<algo>` is `blake3` or
`sha256`; `<hex>` is 64 hex characters (upper- or lowercase; the stored
name is lowercase). Nothing else is accepted — extra segments,
percent-escapes, `..`, unknown algorithms and wrong-length or non-hex
digests all return `400 Bad Request`.

| Method | Target | Success | Errors |
|---|---|---|---|
| `PUT` | `/cas/blake3/<hex>`, `/cas/sha256/<hex>` | `201 Created` — stored; headers `ETag: "<hex>"`, `Location: /cas/<algo>/<hex>`, `X-Cas-Dedup: stored`. `200 OK` — key already present (dedup): bytes left untouched, `X-Cas-Dedup: hit`. | `400` digest mismatch (`algo(body) != key`) or malformed path; `411` missing `Content-Length`; `413` body over the per-entry ceiling; `507` body cannot fit the store quota; `401` unauthorized |
| `GET` | same | `200 OK` bytes; `Accept-Ranges: bytes`, `Content-Length`, `ETag`; `206 Partial Content` for a single `Range: bytes=…` with `Content-Range`; `416` unsatisfiable range | `404` miss; `400` malformed path; `401` unauthorized |
| `HEAD` | same | The `GET` headers with no body (`404`/`401`/`400` as above) | — |
| `OPTIONS` | any `/cas` path | `200 OK`, `Allow: OPTIONS, GET, HEAD, PUT`, `Accept-Ranges: bytes` | — |
| anything else | — | — | `405 Method Not Allowed` with `Allow` |

`PUT` requires `Content-Length` (no chunked transfer-encoding), reads
the body as a stream into a temp file while hashing (the upload is
never buffered in memory), verifies the digest, and atomically renames
the temp file into place. `Expect: 100-continue` is honoured (the
server sends `HTTP/1.1 100 Continue` before the body). A wrong-digest
`PUT` is rejected before the entry becomes visible (`400`, nothing
stored). `HEAD`/`GET`/dedup `PUT` refresh the entry's LRU recency.

## CLI flags

| Flag | Default | Meaning |
|---|---|---|
| `--cas <DIR>` | off | Enable the cache endpoint, backed by `<DIR>` (created if needed). Without it `serve` is WebDAV-only. |
| `--cas-max-mb <MIB>` | `512` | Per-entry size ceiling in MiB. Larger `PUT`s fail with `413`. |
| `--cas-quota-mb <MIB>` | `8192` | Total store quota in MiB (must be `>= --cas-max-mb`); least-recently-used entries are evicted to stay under it. |
| `--cas-token <TOKEN>` | none | Require `Authorization: Bearer <TOKEN>` on every `/cas` request (`401` otherwise). Strongly recommended when the server is reachable beyond loopback. |

The flags are always available (no Cargo feature): `limni serve` has no
dependencies and default builds stay air-gapped apart from the local
listener.

## Store layout and eviction

Entries live at `<DIR>/<algo>/<64-lowercase-hex>` — the filename is
derived only from the validated digest, never from request text, so a
request path cannot reach outside `<DIR>`. Writes go to a hidden temp
file in the same directory (`.tmp-<pid>-<seq>`) and are renamed into
place; a reader never sees a partial entry, and stale temp files from a
crashed writer are swept during eviction.

When a `PUT` would push the store past `--cas-quota-mb`, entries are
evicted oldest-first by file modification time (refreshed by `GET`,
`HEAD`, dedup `PUT` and open), with the path as a deterministic
tiebreak for equal timestamps. Eviction never lets the store exceed the
quota, and an entry larger than the quota is refused (`507` / `413`).
On startup an over-quota store is trimmed the same way.

Library API: `limnifs_core::cas::{CasStore, DigestAlgo, PutOutcome,
CasError}` (`put`, `put_stream`, `get`, `open_entry`, `len`, `read_at`,
`usage`, `entries`), re-exported from the crate root.

## GitHub Actions recipe

The cache endpoint is meant for a cache server reachable from the
builders: a self-hosted runner on the cache host or the same network,
or a loopback server started inside the job. A ready-to-copy workflow
is in [`docs/examples/github-actions-cas.yml`](examples/github-actions-cas.yml):

- **`build`** builds an artifact, hashes it (the key *is* its content
  digest), `HEAD`s the digest (`404` = miss, `200` = already stored)
  and `PUT`s it (`201` stored; a repeat run uploads the identical bytes
  and gets `200` with `X-Cas-Dedup: hit` — the duplicate is
  deduplicated without storing anything).
- **`test`** (`needs: build`, a second job that may run on another
  runner) restores the artifact with `GET /cas/sha256/<digest>` (`200`
  hit) and verifies the bytes against the digest before using them.

```yaml
env:
  CAS_URL: ${{ vars.CAS_URL }}        # http://cache.internal:8080

jobs:
  build:
    runs-on: self-hosted
    outputs:
      digest: ${{ steps.upload.outputs.digest }}
    steps:
      - uses: actions/checkout@v4
      - name: Build artifact
        run: |
          set -euo pipefail
          mkdir -p out
          # ... the real build, producing out/app.tar ...
          tar -cf out/app.tar -C . README.md
      - name: Upload to the content-addressed cache
        id: upload
        env:
          CAS_TOKEN: ${{ secrets.CAS_TOKEN }}
        run: |
          set -euo pipefail
          digest=$(sha256sum out/app.tar | awk '{print $1}')
          echo "digest=$digest" >> "$GITHUB_OUTPUT"
          # HEAD first: 404 = miss, 200 = a previous run already stored it.
          code=$(curl -sS -o /dev/null -w '%{http_code}' \
            -H "Authorization: Bearer $CAS_TOKEN" \
            "$CAS_URL/cas/sha256/$digest")
          echo "HEAD /cas/sha256/$digest -> HTTP $code"
          # PUT: 201 stored, 200 already present (deduplicated).
          code=$(curl -sS -o /dev/null -w '%{http_code}' -X PUT \
            -H "Authorization: Bearer $CAS_TOKEN" \
            --data-binary @out/app.tar \
            "$CAS_URL/cas/sha256/$digest")
          test "$code" = 201 -o "$code" = 200
  test:
    needs: build
    runs-on: self-hosted
    steps:
      - name: Restore the artifact by digest
        env:
          CAS_TOKEN: ${{ secrets.CAS_TOKEN }}
          DIGEST: ${{ needs.build.outputs.digest }}
        run: |
          set -euo pipefail
          mkdir -p out
          code=$(curl -sS -o out/app.tar -w '%{http_code}' \
            -H "Authorization: Bearer $CAS_TOKEN" \
            "$CAS_URL/cas/sha256/$DIGEST")
          test "$code" = 200
          echo "$DIGEST  out/app.tar" | sha256sum -c -
```

`sha256sum` is preinstalled on GitHub-hosted runners; on macOS use
`shasum -a 256`. A BLAKE3 key works the same way with
`/cas/blake3/<hex>` (e.g. `b3sum --no-names`). For a reproducible build
whose output digest is known before building, skip the build step when
`HEAD` returns `200` and download the cached artifact instead.

To run the cache server itself as a job step on the same runner, start
`limni serve image.lim --bind 127.0.0.1:8080 --cas "$RUNNER_TEMP/cache" --cas-token "$CAS_TOKEN"`
in the background before the restore step and stop it at the end.

### Dockerfile / container build example

A container build can restore a cached layer payload the same way — a
small builder stage fetches the artifact into the context and the build
stage `COPY`s it:

```dockerfile
FROM alpine:3.20 AS fetch
ARG CAS_URL
ARG CACHE_KEY
# CACHE_KEY is the artifact's digest (blake3:<hex> or sha256:<hex>).
RUN apk add --no-cache curl && \
    algo=${CACHE_KEY%%:*} && hex=${CACHE_KEY#*:} && \
    code=$(curl -sS -o /deps.tar -w '%{http_code}' \
      -H "Authorization: Bearer ${CAS_TOKEN}" \
      "$CAS_URL/cas/$algo/$hex") && \
    test "$code" = 200

FROM debian:bookworm-slim AS build
COPY --from=fetch /deps.tar /tmp/deps.tar
RUN mkdir -p /deps && tar -xf /tmp/deps.tar -C /deps && \
    # ... build using /deps ...
    true
```

Pass `--build-arg CACHE_KEY=blake3:<digest>` (with the secret supplied
through BuildKit's `--secret` rather than a build arg in production)
and the Dockerfile pulls the cached artifact straight from the CAS. If
`CACHE_KEY` is unknown at build time, use `docker build --build-context`
or compute the key from a lockfile in the CI step before invoking
`docker build`.

## Local demonstration

```sh
scripts/cas-demo.sh [path/to/limni] [path/to/image.lim]
```

With no image argument it builds a tiny image from a temporary tree.
It starts `limni serve --cas` on a loopback ephemeral port, then:

1. **Job 1** — `GET` misses (`404`), computes the digest, `PUT`s the
   artifact (`201`, `X-Cas-Dedup: stored`), `HEAD`s it, `GET`s it back
   byte-exact (range `206` too), and checks the stored file exists.
2. **Job 2** — `GET` hits (`200`) and a duplicate `PUT` returns `200`
   with `X-Cas-Dedup: hit` without adding a second entry.
3. **Rejections** — wrong digest (`400`), malformed path (`400`),
   missing bearer token (`401`), oversized upload (`413` with
   `--cas-max-mb 1`), and the WebDAV side still refusing `PUT` (`405`).

The script prints a one-line summary per check and exits non-zero on
any failure.

## Security notes

- **Loopback by default; no auth on WebDAV.** `limni serve` binds
  `127.0.0.1:8080` by default. The WebDAV view of the image is
  read-only and unauthenticated; binding a non-loopback address
  exposes the image to everyone who can reach it (as before).
- **CAS auth.** Without `--cas-token` anyone who can reach the listener
  can `PUT` and `GET` cache entries. With `--cas-token`, every `/cas`
  request must carry `Authorization: Bearer <TOKEN>` (`401` with
  `WWW-Authenticate: Bearer realm="limni-cas"` otherwise; the token
  comparison is constant-time). `serve` prints a warning if `--cas` is
  bound beyond loopback without `--cas-token`. The token is passed on
  the command line — visible in the process list — so run it under a
  process supervisor with restricted visibility, or keep the bind on
  loopback and put a TLS-terminating reverse proxy in front for remote
  access (the server itself speaks plain HTTP; `http-tls` is for
  `limni`'s client-side remote reads, not for `serve`).
- **Path traversal is closed by construction.** The only filesystem
  names ever built from a request are `<algo>` (strictly `blake3` or
  `sha256`) and the 64-hex digest (strictly `[0-9a-f]`, upper/lower);
  every other target under `/cas` is `400`. No percent-decoding,
  extension, separator or `..` can reach the store.
- **Integrity.** A `PUT` verifies `digest(body) == key` before the entry
  is visible, so a cache hit always returns the bytes the key names if
  the server is honest. Clients must still verify the downloaded bytes
  against the digest (they have it — it is the key): a compromised
  server or a corrupted disk could serve wrong bytes, and BLAKE3 /
  SHA-256 is the end-to-end check. Entries are written atomically
  (temp + rename) and never partially visible.
- **Resource limits.** `--cas-max-mb` bounds one upload (refused with
  `413` before reaching the store; a refused body is drained up to
  16 MiB so the client sees the response), `--cas-quota-mb` bounds the
  whole store, and `PUT` streams to disk without buffering the body in
  memory. Requests are served one per connection with the server's
  existing 20-second read/write timeouts and 64 KiB header cap.
- **Air-gapped default.** The endpoint adds no dependency, no Cargo
  feature and no network egress: `limni serve` only accepts connections
  on its bind address. Default builds remain air-gapped except the
  local server.
- **Cache poisoning is bounded by the key.** A writer with the token
  cannot store wrong bytes under a digest (the digest is verified on
  `PUT`), but can fill the quota and evict other entries — that is the
  nature of an unauthenticated/quota-bounded cache; use a dedicated
  bearer token per trust domain and a quota sized for the workload.

## Limits

- **Directory-backed store only.** The store is a directory of
  content-addressed files. A `.lim`-slab-backed store (entries as drops
  in a `.lim` image) is a follow-up; a directory snapshot can be packed
  into an immutable `.lim` image with `limni limn` for archival and
  served read-only through WebDAV.
- **Whole-entry dedup.** Dedup is by the full-blob digest (the key);
  chunk-level dedup between different blobs is what `.lim` images do,
  not this endpoint.
- **No chunked upload / delete.** `PUT` requires `Content-Length`;
  entries are removed only by quota eviction (there is no `DELETE`).
- **LRU resolution.** Recency is the entry file's modification time;
  filesystems with coarse timestamps tie, and ties evict in path order
  (deterministic).
