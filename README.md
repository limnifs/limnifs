# LimniFS

**Layered, Immutable, Merkle-rooted, Network Image filesystem.**

LimniFS is a content-addressed, compressed, immutable filesystem image
format for archival, distribution, and cold storage. It packs directory
trees into a single `.lim` file with BLAKE3 content addressing,
per-content-class compression, and Merkle-rooted integrity.

## Quick start

```bash
# Build
cargo build --release

# Create an image from a directory
./target/release/limni limn my-project/ my-project.lim

# Verify integrity
./target/release/limni verify my-project.lim

# List contents
./target/release/limni ls my-project.lim

# Extract
./target/release/limni extract my-project.lim output/

# Mount (Unix: requires FUSE; Windows release binaries include ProjFS via mount-windows)
./target/release/limni --features fuse mount my-project.lim /mnt/limnifs

# macFUSE-free / all-platform read-only browse: serve over WebDAV on localhost
./target/release/limni serve my-project.lim   # http://127.0.0.1:8080/

# Same listener, plus a content-addressed build cache at /cas/<algo>/<hex>
./target/release/limni serve my-project.lim --cas ./cache-store --cas-token "$CACHE_TOKEN"
```

## Features

- **Content-addressed.** Every drop's identity is `BLAKE3(plaintext)`.
  Codec, encryption, and erasure coding are representations, never identity.
- **Per-content-class compression.** The seine classifier routes each
  chunk to the best codec: ZSTD for text, LZ4 for binary, store for
  incompressible data.
- **Merkle-rooted integrity.** The manifest root commits to the entire
  image. One signature verifies everything.
- **Pure Rust.** No C dependencies. Air-gapped safe. `#![forbid(unsafe_code)]`.
  (The opt-in `http-tls` feature is the one exception: TLS comes from
  rustls's `aws-lc-rs` provider, which builds C/assembly — default builds
  stay C-free.)
- **Parallel.** The writer uses rayon for parallel chunking, hashing,
  and compression.
- **Codec registry.** 20+ registered codecs — store, LZ4, ZSTD, XZ/LZMA2,
  Brotli, DEFLATE, Snappy, FLAC, RICEPP, FSST+Brotli, BCJ filters and the
  typed transforms (csv-xform, num-xform, pcm-xform, metadata-xform) — all
  behind an OCP registry (spec §11, ids `0x00`–`0x29`).
- **Optional crypto.** XChaCha20-Poly1305 AEAD, HPKE key wrap, Ed25519
  and post-quantum ML-DSA signing, Shamir k-of-n secret sharing — each
  behind a feature flag.
- **Erasure coding.** Reed-Solomon systematic Vandermonde for
  per-slab redundancy, offline repair, and `verify --deep --repair`
  self-healing.
- **Remote locators (network-first).** HTTP range streaming, S3, IPFS/CAR,
  Hugging Face Hub (`hf://`), and `https://` (opt-in `http-tls`) — slabs can live anywhere.
  `ImageReader::open_manifest_only` reads a manifest whose slab sidecars
  are absent, fetching only the bytes a read touches, bounded by
  `RemoteFetchBudget`. The CLI reads manifest-only images directly:
  `limni ls/stat/tree/cat/cat-multi/extract/diff/verify --deep --remote`
  resolves the slab locators through the same reader (`--max-fetch-bytes`,
  `--max-total-bytes`, `--s3-endpoint`, `--s3-auth`, `--s3-region`,
  `--ipfs-gateway`, `--hf-endpoint`, `--cache-dir`
  with `--cache-max-bytes` for a persistent on-disk cache of fetched
  remote slab ranges, `--ca-cert <PEM>` with `http-tls`, and `--http2`
  with the opt-in `http2` / `http2-tls` features to multiplex ranged
  reads over HTTP/2). S3 SigV4
  signing for `s3://` locators is the opt-in `s3-auth` feature
  (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`, optional
  `AWS_SESSION_TOKEN`, `AWS_REGION` / `AWS_DEFAULT_REGION`). Emit the
  remote locators with `limni limn/layer
  --slab-uri-prefix <uri>` (plus `--manifest-only`), rewrite an existing
  local image's manifest with `limni export-manifest <image> --out m.lim
  --slab-uri-prefix <uri>`, or record them in the vault registry through
  `commit_vault_snapshot_with_slab_uri_prefix`. Custom transports
  implement the `Locator` trait and register with `MultiLocator::register`
  — see [docs/read-api.md](docs/read-api.md) and
  [docs/custom-locators.md](docs/custom-locators.md).
- **Lazy-pull TOC.** `limni toc <image> --out toc.json` emits a sidecar
  mapping every regular file to the exact compressed slab byte ranges
  a client needs (`limnifs_core::toc`): an HTTP locator fetches only
  those ranges (`read_file_via_locator`, one range request per covering
  drop, every window verified against its `DropId`), and without a TOC
  the manifest-only reader is the fallback
  (`read_file_via_locator_or_image`). See
  [docs/lazy-pull-toc.md](docs/lazy-pull-toc.md).
- **Platform mounts and WebDAV serving.** Read-only mount on Linux and
  macOS via `limni mount` (`fuse` feature, libfuse/macFUSE), on Windows
  via the built-in Projected File System (`mount-windows` feature,
  included in the Windows release binaries: `ProjectedFSLib`, no driver
  install, Windows 10 1809+), and a
  macFUSE-free path on every OS via `limni serve <image>`, a built-in
  read-only WebDAV server on localhost (no dependency, no kernel
  extension; mount the URL with the OS WebDAV client). See
  [docs/platform-mounts.md](docs/platform-mounts.md).
- **Content-addressed build cache.** `limni serve <image> --cas <dir>`
  adds `GET/HEAD/PUT /cas/<algo>/<hex>` (`blake3` or `sha256`) to the
  same listener: CI jobs upload and fetch artifacts by digest with
  digest verification on every `PUT`, duplicate-`PUT` dedup, per-entry
  size ceilings, quota/LRU eviction, optional bearer token auth and
  range `GET`. A GitHub Actions workflow and a runnable local demo
  (`scripts/cas-demo.sh`) show cache hits/misses and dedup across two
  jobs. See [docs/cas.md](docs/cas.md).
- **OCI artifacts and registry push/pull.** A `.lim` image distributes
  through OCI registries without image conversion: `limni push
  <image.lim> <reference>` uploads the `.lim` manifest and slab sidecars
  as content-addressed blobs described by one OCI image manifest
  (`application/vnd.limnifs.image.v1+lim`) and attaches the lazy-pull
  TOC as an OCI 1.1 referrer (`artifactType:
  application/vnd.limnifs.toc.v1+json`, `subject` = the image manifest)
  plus manifest annotations; `limni pull <reference>` (or
  `oci-layout:<DIR>`) verifies every blob by SHA-256 digest and size and
  writes the image with its `toc.json` sidecar. `limni toc --oci-artifact
  [--layout DIR]` emits the referrer manifest or a complete OCI layout
  offline. Registry auth covers bearer-token challenges, Basic, Docker
  config / `LIMNI_REGISTRY_*` environment credentials, and optional
  SigV4 (`s3-auth`); `limni push --with-attestation <bundle.json>`
  (alias `--bundle`) attaches a Sigstore provenance bundle as an OCI
  1.1 referrer of the pushed image manifest (validated against the `.lim`
  manifest before upload; referrers API with `sha256-<hex>` fallback
  tag); `limni push --with-sbom <bundle.json>` attaches a signed
  CycloneDX/SPDX SBOM bundle the same way; the network client is
  feature-gated behind `http`
  (`http-tls` for `https://`), so default builds stay air-gapped. See
  [docs/oci-lazy-pull.md](docs/oci-lazy-pull.md).
- **SBOM generation.** `limni sbom <image.lim>` emits deterministic
  CycloneDX 1.5 and SPDX 2.3 JSON from the file inventory (SHA-256 +
  BLAKE3) and recognised package manifests (`package.json`,
  `Cargo.lock`, `requirements.txt`, `go.mod`), optionally signs the
  document into a Sigstore bundle (`--sign-key` /
  `limni provenance --sbom`), and `limni push --with-sbom` attaches it
  as an OCI 1.1 referrer; see [docs/sbom.md](docs/sbom.md).
- **OCFL 1.1 and BagIt 1.0 preservation interop.** `limni export-ocfl
  <image.lim> <dir>` writes an OCFL 1.1 object (`0=ocfl_object_1.1`,
  `inventory.json` + sha256 sidecars, `v1/content/`, and a BLAKE3
  fixity log under `logs/`); `limni export-bagit` writes a BagIt 1.0
  bag (`bagit.txt`, `bag-info.txt`, `manifest-sha256.txt`,
  `tagmanifest-sha256.txt`, `data/`). `limni import <dir> <image.lim>`
  (or `limni convert --ocfl|--bagit`) verifies fixity and paths before
  writing a byte-exact `.lim` image; a standalone validator is in
  `scripts/validate-ocfl-bagit.py`. See
  [docs/ocfl-bagit.md](docs/ocfl-bagit.md).
- **Tar streaming.** `limn --from-tar` packs archives entry-by-entry
  (mmap'd, staged, packed across cores — nothing materialised);
  `limni tar` streams an image back out as a tar. Unix modes,
  ownership, and mtimes survive both directions.
- **Archive conversion.** `limni convert tree.tar.gz tree.lim` packs
  tar / tar.gz / tgz through the same streaming path (tar.gz decoded
  by a pure-Rust RFC 1952 reader), and `limni convert foo.squashfs|lz4|xz|zstd`
  / `foo.dwarfs` import SquashFS 4.0 and DwarFS (Frozen2) images through
  pure-Rust readers — paths, contents, modes, owners, timestamps,
  symlinks, hard links and (SquashFS) xattrs carried over; unsupported
  features are refused by name. See [docs/interop.md](docs/interop.md).
- **EROFS and composefs export.** `limni export-erofs <image> <out.erofs>`
  writes a bootable, deterministic plain-profile EROFS image (clean-room
  pure-Rust writer); `limnifs_write::erofs::read_erofs` validates the
  superblock (magic + CRC32-C), inode tree, sorted directory entries and
  data layout without mounting, and `verify_erofs` checks every entry and
  BLAKE3 content hash against the source tree. `limni export-composefs
  <image> <out-dir>` is the pure-Rust composefs writer: it emits the
  EROFS metadata image (`image.cfs`, overlayfs metacopy/redirect xattrs
  carrying per-file fs-verity SHA-256 digests) plus the content-addressed
  `objects/` store with no `mkcomposefs` on PATH. See
  [docs/erofs.md](docs/erofs.md) and [docs/interop.md](docs/interop.md).
- **Dry-run planning + shell completions.** `limni limn SRC --dry-run`
  walks, chunks, classifies, and whole-file categorizes the tree and
  reports predicted drops (exact BLAKE3 ids + dedup), input bytes, and
  per-class codec decisions without writing anything (`--json` for
  machines); `limni completions bash|zsh|fish` emits completions from
  the live CLI definition. See [docs/configuration.md](docs/configuration.md).
- **Layers.** `limni layer` writes an image that references a base's
  drops (only new content stored locally); `--base` resolves the
  chain in extract, cat, cat-multi, and tar.
- **Diff + deep check.** `limni diff` reports tree operations
  between images; `limni check` deep-hashes every drop across cores.
- **Staged compression.** Write fast (LZ4 / balanced), deepen later:
  `limni deepen image.lim --profile max-ratio` recompresses the
  existing drops under the target profile's per-class policy,
  keeping `DropId`s, metadata, and slice maps unchanged (see
  [docs/configuration.md](docs/configuration.md)).
- **Bounded random reads.** Large drops are stored as seekable
  ~256 KiB frames (zstd-seekable-style); a cold 8 KiB window decodes
  one frame, not the drop. SIEVE-evicted drop and frame caches make
  repeat windows zero-copy. See [docs/read-api.md](docs/read-api.md).
- **Timestamp anchoring.** `limni anchor` / `limni anchor-verify`
  emit and verify offline OpenTimestamps-shaped proofs (ops path to a
  Bitcoin block header) for the manifest root; `limni verify` reports
  anchor status when a proof sidecar is present. See
  [docs/anchoring.md](docs/anchoring.md).
- **Proof-of-replication spot checks.** LMSK v2 containers (opt-in:
  `defaults.seekable_v2`, vault snapshots) carry a per-frame BLAKE3
  commitment. `limni por challenge|respond|verify` samples frames
  deterministically from a fresh seed, decodes only those frames, and
  checks the returned plaintext against the footer without decoding the
  drop — a spot check, not a full PoR. See [docs/por.md](docs/por.md).
- **Cryptographic erasure.** Per-drop key envelopes wrapped to
  recipients with HPKE X25519; `limni erase <image> --path <p>`
  destroys one file's key material (leaving its ciphertext
  unrecoverable) and appends a hash-chained audit record to
  `erasure.log`, while the rest of the vault stays readable. See
  [docs/cryptographic-erasure.md](docs/cryptographic-erasure.md).
- **WASM ops and creator.** `limnifs-wasm` (`@limnifs/limni-wasm`) reads
  and creates images in the browser/edge: deterministic one-shot ops —
  `list`, `cat`, `verify`, `stats`, `diff` — over in-memory manifest +
  slabs bytes, and an `ImageBuilder` that packs `(path, bytes)` entries
  into that same image shape (no filesystem, no threads, no clock). The
  npm package also ships a TypeScript-typed JS SDK (`open(url | bytes |
  unpacked)`, `ls`, `stat`, `cat`/ranged reads, `verify`, `close`) with
  browser/bundler and Node entries and a browser demo. See
  [limnifs-wasm/README.md](limnifs-wasm/README.md),
  [docs/wasm-ops.md](docs/wasm-ops.md), and
  [docs/wasm-sdk.md](docs/wasm-sdk.md).

## Codec portfolio

The codec registry (`limnifs-core`, spec §11) is data-driven: adding a codec
is one new file + one `register()` call — the dispatch code never changes
(open/closed via [`CodecRegistry`]). Registered ids `0x00`–`0x29`:

| Id | Codec | Notes |
|---|---|---|
| 0x00 | store | mandatory; identity, no transform |
| 0x01 | lz4 | mandatory; in-tree fast path |
| 0x02 | zstd | `ruzstd` decode + encoder, tiered quality map |
| 0x03 | lzma / xz | `omnizip-lzma`; max-ratio runs preset-5 tunables |
| 0x04 | brotli | q11 |
| 0x05 / 0x06 | deflate / snappy | RFC 1951 / snappy framing |
| 0x07–0x0A | flac, ricepp, fsst-brotli, blosc2-shuffle-lz4 | specialist codecs |
| 0x0B–0x14 | zpaq, ppmd, glza, shuffle-zstd, bitshuffle-lz4, bzip2, deflate64, ppmd8, lz4-hc, libdeflate | extended tournament codecs |
| 0x20–0x24 | bcj-x86 / bcj-arm64 (+ lz4, zstd) | executable branch-call-jump filters |
| 0x25 | csv-xform | CSV columnar transform — `CXF1` / `CXF2` containers |
| 0x27 | num-xform | numeric-array byte/nibble-plane transform (FITS) |
| 0x28 | pcm-xform | PCM-audio sample-delta transform (WAV/AIFF, `PXF1`) |
| 0x29 | metadata-xform | metadata-blob columnar transform (`MXF1`) |
| 0x32 | text-xform | word-replacing text transform over xz (`TXF1`) — frequent words as two-byte codes, raw fallback |
| 0x33 | shuffle+xz | float32 byte-shuffle ahead of the tuned xz stream (weight class; `0x0E` composite layout) |
| 0x34 | xml-xform | word + XML markup-token transform over xz (`XMF1`) — `text-xform`'s word dictionary and codes plus frequent `<...>` tag tokens as three-byte codes; word-only and raw fallbacks |
| 0x35 | ml-xform | ML model-container canonicalization (`MLF1`) — safetensors / PyTorch zip / HDF5 tensors sorted by (name, shape, dtype) into one canonical stream, exact container reconstruction, raw fallback ([docs/ml-xform.md](docs/ml-xform.md)) |

| 0x36 | precomp-deflate | precomp deflate-stream recompression (`PCD2`, legacy `PCD1`) — ZIP/JAR/GZIP/PNG deflate streams decoded to raw bytes plus a zlib-level-6 parse predictor with a deviation stream (exact columnar token metadata as fallback) ahead of xz; byte-exact rebuild, opaque fallback on any parse failure |
| 0x37 | precomp-jpeg | precomp baseline-JPEG recompression (`PCJ2` context-modelled arithmetic-coded DCT coefficients; `PCJ1` still decodes) — entropy scan re-emitted bit-exactly; progressive/arithmetic JPEGs fall back to opaque |
| 0x38 | brotli-lw | standard Brotli stream using the RFC 7932 large-window extension (WBITS 25–30; default q11, WBITS 26 = 64 MiB) — registered, in no built-in profile: opt-in only via an explicit `tournament.codecs` entry (never beat `xml-xform` on measured groups; encoder decode-and-compare self-checked); old readers report an unsupported codec |

Full rows and bit-level containers: [limnifs/spec registries/11-codec.md](https://github.com/limnifs/spec/blob/main/registries/11-codec.md).

## Performance

**Gated in CI.** Hard gates run on every pull request and block every release:

| Gate | Floor | Latest reading |
|---|---:|---:|
| Warm 8 KiB random windows (`readperf`) | ≥ 200 MB/s | **7988 MB/s** |
| Sequential extract (`readperf`) | ≥ 100 MB/s | **2543 MB/s** |
| Create / pack throughput (`createperf`) | ≥ 50 MB/s | **328 MB/s** |
| Content hashes (`verify --deep`, E2E) | all match | green, every PR |
| BCJ-x86 on real ELF binaries | informational | 4.3% smaller than plain LZ4 |
| ZSTD dictionary win on text corpora | measured | positive, never larger |

**Four dimensions** — disk size, write (create), sequential read, random read —
are measured and published (method: [docs/read-performance.md](docs/read-performance.md),
16-dataset catalog tables (Silesia and enwik9 measured):
[docs/benchmark-scorecard.md](docs/benchmark-scorecard.md),
layered workloads: [docs/real-workloads.md](docs/real-workloads.md); generated dashboard and
the canonical competitor matrix, including where LimniFS loses:
[docs/prominence/benchmark-dashboard.md](docs/prominence/benchmark-dashboard.md) and
[docs/prominence/competitor-matrix.md](docs/prominence/competitor-matrix.md); case studies,
talk and paper drafts: [docs/prominence/README.md](docs/prominence/README.md)):

- **Disk.** At `max-ratio` (64 MiB solid groups since v0.4.3), every
  classic corpus beats its best competitor — php 8.48% vs tar+xz-6 8.80,
  linux 9.81% vs 10.35, python 20.33% vs 20.67, gpt2 83.34% vs 83.69,
  whisper-tiny 45.16% vs 45.27, resnet50 92.31% vs 92.51, taxi-csv 11.72%
  vs 11.98, Silesia 23.2517% vs 23.3550% (a tie before 64 MiB groups;
  dwarfs -l6 25.10%, squashfs-zstd15 29.74%), enwik9 22.0971% vs 23.3402%
  (tar+zstd-19 23.5333%). On the synthetic catalogs (32 MiB baseline),
  tiny-files is 13.73% vs squashfs-zstd15 34.59%, csv-synthetic 0.02% vs
  2.43%, fits-synthetic 25.34% vs 29.47%, wav-synthetic 0.02% vs 0.03%,
  repetitive 0.00% vs 0.01%; zeros ties, random is within 0.003 pp
  (100.0026%).
- **Write.** `balanced` create instructions −25–29% (v0.3.88); 1.93 s for a
  100k-file / 105 MB tree (v0.3.78); `max-ratio` is the archive tier
  (132 s for 548 MB gpt2 weights on the loaded bench host).
- **Read.** `limnifs-bench readcompare` — monolithic vs seekable (19.5 MiB LZ4
  fixture, 8 KiB windows):

| metric | monolithic | seekable (LMSK) |
|---|---:|---:|
| first 8 KiB window | 46.7 ms | 0.35 ms |
| cold windowed | 0.2 MB/s | 29.6 MB/s |
| sequential extract | 340 MB/s | 766 MB/s |
| frames decoded per window | — | 1.03 |

- **Profile trade-off** — gpt2 `model.safetensors` (548 MB), `limnifs-bench readbench`
  (CPU time, shared host load ~80–100; disk bytes exact):

| profile | image | ratio | seq read (CPU) | random 8 KiB (CPU) | decode unit |
|---|---:|---:|---:|---:|---|
| max-speed | 512.8 MB | 93.56% | 653 MB/s | 72 µs | 4 KiB chunks |
| balanced | 498.6 MB | 90.97% | 1855 MB/s | 415 µs | 8 MiB zstd-6 group (STORE chunks per-chunk) |
| max-ratio-fast | 462.0 MB | 84.29% | 186 MB/s | 34 ms | 8 MiB zstd-19 group |
| max-ratio | 456.8 MB | 83.34% | ~2 MB/s | 1.14 s (python) · 3.3 s (gpt2) | 64 MiB xz group (peak RSS ≈ 1 GB/core — bound it with `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB`) |

The `balanced` row is the #637 solid-window profile re-measured 2026-12-30
(gpt2 weights are mostly STORE chunks, so the image is nearly unchanged while
the grouped bands raise the average random 8 KiB read; `web` keeps the 64 KiB
chunk decode unit).

- **Archive tier with bounded random reads** — `archive` (a.k.a. `max-ratio-blocks`) is
  `max-ratio` with each solid group emitted as an LMSK v2 container of per-class adaptive
  frames: `brotli-lw` 4 MiB frames for text-class groups and `shuffle+zstd` 2 MiB frames for
  weight-class (`Binary`) groups. On the 32 MiB group dumps (2026-12-31) a cold 8 KiB read
  decodes one frame: ~30–35 ms CPU (python, 4 MiB brotli-lw frame) / 7 ms CPU (gpt2, readbench, 2 MiB
  shuffle+zstd frame; 3.7 ms per frame decode) instead of 1.1 s / 3.3 s for the 64 MiB xz group, at ~max-ratio size
  (python group 20.33% vs 20.35% for `xml-xform`; gpt2 aggregate 77.16% vs 77.45% for
  `shuffle+xz` — `shuffle+zstd` is smaller). `max-ratio-seekable` remains the 4 MiB
  LMSK-v1-framed variant. See [docs/read-performance.md](docs/read-performance.md).

**Profile ladder** (current defaults):

| Profile | Role | Strategy |
|---|---|---|
| `max-speed` | Fastest create | small chunks (avg 4 KiB), LZ4/STORE |
| `balanced` | Default general use | 64 KiB avg chunks folded into 8 MiB solid-window groups (ZSTD quality 6 behind an LZ4 probe, no tournament short-circuit), no trained dictionaries |
| `web` | Static-site / web-asset serving | `balanced` with a smaller decode unit: 32 KiB avg chunks (4–128 KiB), 64 KiB seekable frames, solid groups off, fast chunk encoder (ZSTD q2, 40% short-circuit) |
| `max-ratio-fast` | Near-max ratio at fast-tier speed | ZSTD-19 over 8 MiB solid-window groups |
| `max-ratio` | Smallest output | cross-group warm-start (#557: each group after the first also competes warm-started from the previous group's plaintext — LZMA preset dictionary via dictionary section v3; the reader re-derives the prefix from the source group's plaintext), xz preset 5 (nice 64, lc 4, pb 0, greedy 64, stride 2) over 64 MiB solid groups, run through `xml-xform` (#568: `text-xform`'s word transform — frequent words become 2-byte codes — plus frequent `<...>` XML tag tokens as 3-byte codes in a separate dictionary; the encoder compresses the raw, word-only and word+tag payloads and keeps the smallest, and the word-only payload is `text-xform`'s byte for byte — enwik9 21.1822 → 21.1568%, silesia −3 KB, php and python byte-identical, at the cost of a second xz pass, a third when tag tokens are present), with `shuffle+xz` (#568) competing for the weight bands the word form cannot take (gpt2 83.34 → 77.45%, whisper-tiny 45.16 → 43.01%, resnet50 92.31 → 85.11%) — 64 MiB dict for text groups, pb 2 for weight groups; 16 MiB CSV segments; metadata-xform; coalesced incompressible drops; no seekable containers. Peak RSS scales with `cores × dictionary`, so the pass runs at most `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` (default: half the installed RAM, 2–8 GiB) worth of concurrent group encoders |
| `max-ratio-ultra` | Ratio-tier maximum (opt-in, slow) | `max-ratio` with LZMA pushed to the xz `-9e` class: preset 9 (deepest chain the tuning table exposes), nice_match 273, every position inserted (stride 1), lc 4, pb 0, 64 MiB dict — same 64 MiB solid groups and format, same decode path (the registered `brotli-lw` codec, 0x38, is opt-in only via `tournament.codecs`; it is in no built-in profile — #640) |
| `balanced-solid` | Fast-tier solid compression | `max-ratio-fast` (ZSTD-19 over 8 MiB solid groups) with the metadata blob through `metadata-xform` at xz preset 1 |
| `max-ratio-blocks` | Archive tier, bounded random reads | `archive` under its #555 name: per-class adaptive LMSK v2 frames (`brotli-lw` 4 MiB for text-class groups, `shuffle+zstd` 2 MiB for weight-class groups) |
| `archive` | Archive tier, bounded random reads | `max-ratio` with per-class adaptive LMSK v2 solid-group frames: text-class groups `brotli-lw` (0x38, q11) 4 MiB frames (~30–35 ms CPU per cold 8 KiB read), weight-class groups `shuffle+zstd` (0x0E, zstd-19) 2 MiB frames (~4–7 ms CPU); measured ratio ≈ `max-ratio` (better on gpt2) |
| `max-ratio-seekable` | Archive tier, bounded random reads | `max-ratio` with its solid groups emitted as 4 MiB seekable frames (`seekable_frame_bytes` 4 MiB + `seekable_solid_groups`); transform-codec winners now frame instead of falling back to a monolithic group (#658) |
| `embedded` | Tiny decode footprint (tebiki/tebako class readers) | zstd Fastest / LZ4, 16 KiB avg chunks (2–64 KiB), categorizers and dictionaries off, 1 MiB `max_drop_size`, 64 KiB frames |
| `competitive`, `max-read`, `max-write`, `*-rw` | workload profiles | see [docs/configuration.md](docs/configuration.md) |

Where LimniFS is unmatched across every profile: content addressing,
flat vaults with O(1) snapshot lookup, millisecond verification, per-slab
Reed-Solomon offline repair, cross-OS metadata preservation, the typed
transforms (csv-xform / num-xform / pcm-xform / metadata-xform), and
`limni deepen` staged compression. Methodology: `benchmarks/README.md`
and the scorecard; the read/create gate floors above gate every PR and
release.

Codec tuning (profiles, the zstd tier map, per-codec quality knobs) is
documented in [docs/configuration.md](docs/configuration.md). The
wire-format compatibility guarantees — which releases may change the
format, the reader/writer contract, feature-flag negotiation, the
readability window, and the cross-version gate — are in
[docs/format-stability.md](docs/format-stability.md) (normative source:
[spec §17](https://github.com/limnifs/spec/blob/main/versioning/17-versioning.md)).
The Rust API semver contract for the published crates — public surface,
breaking-change definition, and the one-minor deprecation window — is in
[docs/api-stability.md](docs/api-stability.md).

The standalone, versioned entry point to the container format — version
table, frozen-v1 declaration, normative document index,
SHA-256-pinned conformance vectors with a one-command runner, and the
minimal independent reader — is [docs/format-spec.md](docs/format-spec.md).

## Crate structure

| Crate | Description |
|---|---|
| [`limnifs-format`] | Wire-format primitives (header, cursor, version constants) |
| [`limnifs-core`] | Manifest parser, drop store, codec registry, crypto, locators |
| [`limnifs-write`] | Writer pipeline (FastCDC, classifier, slab packing, deepening) |
| [`limnifs-conformance`] | Test vectors and differential harness |
| [`limni`] | The `limni` CLI binary |
| [`limnifs-reader`] | Minimal independent read-only reader (no `limnifs-core` dependency) |

## Feature flags

| Flag | Adds | Air-gapped safe? |
|---|---|---|
| (default) | BLAKE3, LZ4, ZSTD, Brotli, DEFLATE, Snappy, Ed25519 | yes |
| `http` | HTTP range streaming for remote slab locators (`https://` too with `http-tls`); enables the CLI's `--remote` read commands and the OCI distribution client (`limni push` / registry `limni pull`, `limnifs_core::oci::registry`) | network required |
| `http-tls` | `https://` slab locators via rustls + webpki-roots (private CAs via `HttpLocator::with_root_store` or the CLI's `--ca-cert <PEM>`); pulls `aws-lc-rs`, which builds C/assembly | network required, C toolchain |
| `http2` | Multiplexed HTTP/2 for `http://` remote slab locators (h2c prior knowledge; `HttpLocator::with_http2(true)`, CLI `--http2`); pure-Rust `h2` + `tokio` + `http` + `bytes` | network required |
| `http2-tls` | HTTP/2 over TLS for `https://` slab locators: ALPN `h2` via `tokio-rustls` over the `http-tls` rustls config, falling back to HTTP/1.1 when the server does not select `h2` (implies `http2` + `http-tls`) | network required, C toolchain |
| `s3-auth` | AWS SigV4 request signing for `s3://` remote slab locators (implies `http`; CLI `--s3-auth` / `--s3-region`, credentials from the AWS environment) | network required |
| `fuse` | FUSE mount (Unix; `limni mount`) | system FUSE required |
| `mount-windows` | ProjFS read-only mount on Windows (`limni mount`; built-in `ProjectedFSLib.dll`, no dependency) | Windows 10 1809+ / Server 2019+ |
| `tar` | `limn --from-tar` / `limni tar` / `limni convert` streaming (tar, tar.gz, SquashFS, DwarFS) (CLI) | yes |
| `sparse-index` | layer-build Bloom fast path (CLI accelerator) | yes |
| `xattr` | capture/restore extended attributes | unix filesystems |
| `key-wrap` | HPKE X25519 key wrap | yes |
| `key-wrap-pq` | Post-quantum hybrid key wrap: X25519 + ML-KEM-768 (FIPS 203) envelopes, version 2 (`limni wrap` / `rotate --pq`) | yes |
| `signing` | Ed25519 manifest signing | yes |
| `signing-mldsa` | ML-DSA-65 / ML-DSA-87 post-quantum manifest signing (FIPS 204) | yes |

Official release binaries are built with `tar`, `sparse-index`, `xattr`,
and `mount-windows` enabled (`mount-windows` is inert off Windows); the
default `cargo build` stays minimal. `limni serve` (WebDAV and the
`--cas` content-addressed cache endpoint) is always compiled and needs
no dependency or feature; the mount backends
(`fuse`, `mount-windows`) are opt-in when building from source. See
[docs/platform-mounts.md](docs/platform-mounts.md).

## Manifest signing

`limni limn --sign-key <KEY.pem>` signs the image's 32-byte
`ManifestRoot` and writes a `<image>.limsig` sidecar;
`limni verify-sig --pubkey <PUB.pem>` recomputes the root from the
image and verifies the signature offline; `limni extract --verify-key`
gates extraction on the same check.

- **Ed25519** (default, scheme id 1). `limni sign-keygen` writes
  `signing.pem` (PKCS#8 private) and `signing-pub.pem` (SPKI public).
  Ed25519 sidecars keep the canonical 134-byte v1 layout
  (`LMSG | 1 | mode | root [32] | pk [32] | sig [64]`), unchanged.
- **ML-DSA-65 / ML-DSA-87** (FIPS 204, NIST categories 3/5; scheme ids
  2/3), opt-in behind the `signing-mldsa` feature
  (`cargo build -p limni --features signing-mldsa`).
  `limni sign-keygen --scheme mldsa` (or `mldsa87`) writes
  `signing-ml-dsa-65.pem` / `signing-ml-dsa-65-pub.pem` (or
  `signing-ml-dsa-87.pem` / `signing-ml-dsa-87-pub.pem`). ML-DSA signs
  the raw root with the FIPS 204 deterministic variant
  (`rnd = 0^32`, empty context) and writes the scheme-tagged v2
  layout (`LMSG | 2 | scheme u8 | mode u8 | root [32] | pk | sig`).

Signing and verification auto-detect the scheme from the key file's
PEM label and the sidecar's version/scheme bytes; a scheme or key
mismatch fails closed.

### Provenance bundles (#661)

`limni limn --sign-bundle <KEY.pem>` writes a Sigstore-format
`.sigstore.json` bundle (DSSE envelope + in-toto Statement v1) next to
the image, signed offline with the same Ed25519 or ML-DSA key
(`--bundle-predicate image|slsa`). `limni provenance <IMAGE>` emits a
bundle for an existing image, `limni verify-sig <IMAGE> --bundle
<FILE.sigstore.json> --pubkey <PEM>` and `limni verify-provenance`
verify it offline (signature, subject digest, recomputed `ManifestRoot`),
and `limni attest-release` attests release artifacts as SLSA Provenance
v1. `limni export-oci --bundle` attaches the bundle as an OCI 1.1
referrer; `limni push --with-attestation <bundle.json>` (alias
`--bundle`) attaches it as an OCI 1.1 referrer of the pushed `.lim`
image manifest in a registry (bundle validated against the image
first). CI verifies an emitted bundle with the independent `cosign`
(`cosign verify-blob-attestation`, pinned v3.1.3) and rejects a
tampered image. Key-based only: keyless/Fulcio and Rekor verification
are explicitly unsupported; see [docs/provenance.md](docs/provenance.md).
`limni sbom <IMAGE>` generates CycloneDX 1.5 / SPDX 2.3 SBOMs, and
`limni provenance --sbom <SBOM.json>` / `limni sbom --sign-key` sign
them into the same Sigstore bundle format; `limni push --with-sbom`
attaches the signed SBOM as an OCI 1.1 referrer — see
[docs/sbom.md](docs/sbom.md).

## Installation

### Release binaries

Per-release `limni` binaries (tar.gz + sha256) are attached to every
GitHub release:

| Platform | Target |
|---|---|
| Linux x86_64 (glibc) | `x86_64-unknown-linux-gnu` |
| Linux x86_64 (musl, static) | `x86_64-unknown-linux-musl` |
| Linux arm64 (glibc) | `aarch64-unknown-linux-gnu` |
| Linux arm64 (musl, static) | `aarch64-unknown-linux-musl` |
| macOS arm64 | `aarch64-apple-darwin` |
| macOS Intel | `x86_64-apple-darwin` |
| Windows x86_64 | `x86_64-pc-windows-msvc` |
| Windows ARM64 | `aarch64-pc-windows-msvc` |

Every artifact executes a pack/extract round-trip smoke on its
native runner before upload (the macOS Intel binary additionally
under a Rosetta run).

### From source

```bash
git clone https://github.com/limnifs/limnifs.git
cd limnifs
cargo build --release
# Binary: target/release/limni
```

### From crates.io (library use)

```toml
[dependencies]
limnifs-core = "0.3"
```

### Bindings, packages and containers

- **Python** — `pip install limnifs`: open/list/stat/read/extract/verify/create
  over the C ABI, with a pure-Python manifest fallback (stdlib only); wheel
  build matrix in CI (`ubuntu-latest` / `macos-latest` / `windows-latest` ×
  Python 3.11/3.12).
- **C ABI** — `limnifs-capi` builds `liblimnifs` plus the versioned header
  `limnifs-capi/include/limnifs.h` (ABI version 1).
- **Homebrew** — `packaging/homebrew/limnifs.rb` (prebuilt release binaries);
  each release also attaches the rendered formula as the `limnifs.rb` asset.
- **Debian/apt and RPM** — `packaging/nfpm.yaml` (nfpm).
- **Nix** — root `flake.nix` / `packaging/nix/limnifs.nix`.
- **Container** — `packaging/Dockerfile` (multi-stage, non-root; published by
  the release workflow as `ghcr.io/limnifs/limni:<version>` and `:latest`).

```python
# Python
import limnifs
with limnifs.open("my-project.lim") as image:
    print(image.merkle_root)            # "b3:..."
    for entry in image.list():
        print(entry.kind, entry.size, entry.path)
    print(image.read("some/file.txt"))
```

See [docs/python.md](docs/python.md) for the Python guide,
[docs/c-api.md](docs/c-api.md) for the C ABI (ownership rules, ABI policy),
and [docs/bindings.md](docs/bindings.md) for packaging recipes and release
publication.

## License

Apache-2.0 OR MIT.

## Links

- [Format specification](https://github.com/limnifs/spec) and the [versioned v1 spec entry point](docs/format-spec.md)
- [Benchmark dashboard](docs/prominence/benchmark-dashboard.md) and [competitor matrix](docs/prominence/competitor-matrix.md) — generated from raw JSON; losses included
- [Case studies, talk and paper drafts](docs/prominence/README.md)
- [Python reference reader](https://github.com/limnifs/limnifs-py)
- [Python bindings guide](docs/python.md) and [C ABI guide](docs/c-api.md)
- [Bindings and packaging guide](docs/bindings.md)
- [Website](https://limnifs.org)
- [omnizip-rs](https://github.com/omnizip/omnizip-rs) — pure-Rust codec ports
- [Security policy](SECURITY.md), [threat model](docs/threat-model.md),
  [security audit scope](docs/security-audit-scope.md) and the
  [2027 codec-advisory CVE review](docs/cve-review-2027.md)
