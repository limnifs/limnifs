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

# Mount (requires FUSE; Linux/macOS)
./target/release/limni --features fuse mount my-project.lim /mnt/limnifs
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
- **Parallel.** The writer uses rayon for parallel chunking, hashing,
  and compression.
- **Six codecs.** Store, LZ4, ZSTD, Brotli, DEFLATE, Snappy — all pure
  Rust, all behind an OCP codec registry.
- **Optional crypto.** XChaCha20-Poly1305 AEAD, HPKE key wrap, Ed25519
  signing, Shamir k-of-n secret sharing — each behind a feature flag.
- **Erasure coding.** Reed-Solomon systematic Vandermonde for
  per-slab redundancy and offline repair.
- **Remote locators.** HTTP range streaming, S3, IPFS/CAR — slabs can
  live anywhere.
- **FUSE mount.** Read-only mount on Linux and macOS.
- **Tar streaming.** `limn --from-tar` packs archives entry-by-entry
  (mmap'd, staged, packed across cores — nothing materialised);
  `limni tar` streams an image back out as a tar. Unix modes,
  ownership, and mtimes survive both directions.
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

## Codec portfolio

| Id | Codec | Encode | Decode | Pure Rust |
|---|---|---|---|---|
| 0x00 | store | yes | yes | yes |
| 0x01 | LZ4 | yes | yes | yes (`lz4_flex`) |
| 0x02 | ZSTD | yes (L1) | yes | yes (`ruzstd`) |
| 0x03 | XZ/LZMA2 | yes (L6) | yes | yes (`omnizip-lzma`) |
| 0x04 | Brotli | yes (q11) | yes | yes (`brotli`) |
| 0x05 | DEFLATE | yes (L6) | yes | yes (`miniz_oxide`) |
| 0x06 | Snappy | yes | yes | yes (`omnizip-snappy` → `snap`) |

Adding a codec is one new file + one `register()` call — the dispatch
code never changes (open/closed via [`CodecRegistry`]).

## Performance

**Gated in CI.** Every claim below is a hard gate that runs on every
pull request and blocks every release (v0.3.52 tag-run readings,
2-core GitHub runner, median of three):

| Gate | Floor | v0.3.52 reading |
|---|---:|---:|
| Warm 8 KiB random windows (`readperf`) | ≥ 200 MB/s | **13,638 MB/s** |
| Sequential extract (`readperf`) | ≥ 100 MB/s | **1,655 MB/s** |
| Create / pack throughput (`createperf`) | ≥ 50 MB/s | **185 MB/s** |
| Content hashes (`verify --deep`, E2E) | all match | green, every PR |
| BCJ-x86 on real ELF binaries | informational | 4.3% smaller than plain LZ4 |
| ZSTD dictionary win on text corpora | measured | positive, never larger |

**Why the reads are fast** — shape measured at v0.2.65 (Apple
M-series) and re-confirmed at v0.3.52: a cold 8 KiB window into a 19.5 MiB
drop decodes ~1.03 × 256 KiB seekable frames, never the whole drop.
The failure mode behind limnifs#192 (~48 GiB of wasted decode) is
gone by construction:

| metric | monolithic | seekable | delta |
|---|---:|---:|---:|
| first 8 KiB window | 58.3 ms | 0.60 ms | **98x** |
| cold windowed | 0.1 MB/s | 11.4 MB/s | **83x** |
| warm windowed | 9099 MB/s | 6383 MB/s | 0.70x |
| sequential extract | 336 MB/s | 368 MB/s | 1.10x |
| image size | 14.52 MiB | 14.49 MiB | 1.00x |

**Versus squashfs / tar+zstd / DwarFS** (v0.3.61-era refresh, `python`
dataset, 2-core ubuntu + macOS arm64 runners, median of 3, `balanced`
profile; DwarFS from macOS, where Homebrew packages it):

| Format | Create | Extract | Image size |
|---|---:|---:|---:|
| LimniFS (balanced) | 0.68 s | 0.38 s | 32.5 MB |
| squashfs (zstd) | 0.25 s | 0.18 s | 28.0 MB |
| tar+zstd | 0.31 s | 0.28 s | 27.2 MB |
| DwarFS | 22.7 s (macOS) | — | 20.2 MB |

Honest read of the refresh (#271/#281): the v0.2-era claim that
LimniFS was 1.6–2.3× faster and 8% smaller than DwarFS no longer
holds. DwarFS compresses smaller at ~36× slower create; stock
squashfs at fast zstd levels beats a Brotli-tournament profile on
small runners, while at comparable high-ratio levels (`mksquashfs
zstd-15` on CPython 3.12, 105 MB / 4434 files) LimniFS `balanced`
packs **3.3× faster** (5.6 s vs 18.6 s) while trading ratio for
bounded random-access framing.

**Profile ladder** (re-tuned in #281 with 80/20 held-out dictionary
validation and an 8 KiB small-chunk tournament floor):

| Profile | Role | Strategy |
|---|---|---|
| `max-write` | Fastest ingest | Whole-file LZ4, skip chunking |
| `competitive` | Fast pack + good ratio | ZSTD text + LZ4 binary, no Brotli tournament drag |
| `balanced` | Default general use | ZSTD text + LZ4 binary, Brotli q4 tournament only ≥ 8 KiB, held-out validated dicts (≥ 200 drops) |
| `max-ratio-fast` | High ratio without LZMA/PPMd cost | Brotli q7 + ZSTD over 64 KiB chunks, held-out FastCover dicts, seekable |
| `max-ratio` | Archival smallest | Brotli q11 + PPMd7 + LZMA monolithic tournament |

Where LimniFS is unmatched across every profile: content addressing,
flat vaults with O(1) snapshot lookup, millisecond verification,
10 GB/s warm windowed reads, per-slab Reed-Solomon offline repair,
and cross-OS metadata preservation. Methodology:
`benchmarks/README.md`; the read/create gate floors above gate every
PR and release.

Read-path dimensions — disk size, create, sequential read and random 8 KiB
read per profile — are in [docs/read-performance.md](docs/read-performance.md)
(`limnifs-bench readbench`). Codec tuning (profiles, the zstd tier map,
per-codec quality knobs) is documented in [docs/configuration.md](docs/configuration.md). The
wire-format compatibility guarantees — which releases may change the
format, the reader/writer contract, feature-flag negotiation, the
readability window, and the cross-version gate — are in
[docs/format-stability.md](docs/format-stability.md) (normative source:
[spec §17](https://github.com/limnifs/spec/blob/main/versioning/17-versioning.md)).

## Crate structure

| Crate | Description |
|---|---|
| [`limnifs-format`] | Wire-format primitives (header, cursor, version constants) |
| [`limnifs-core`] | Manifest parser, drop store, codec registry, crypto, locators |
| [`limnifs-write`] | Writer pipeline (FastCDC, classifier, slab packing, deepening) |
| [`limnifs-conformance`] | Test vectors and differential harness |
| [`limni`] | The `limni` CLI binary |

## Feature flags

| Flag | Adds | Air-gapped safe? |
|---|---|---|
| (default) | BLAKE3, LZ4, ZSTD, Brotli, DEFLATE, Snappy, Ed25519 | yes |
| `http` | HTTP/S3/IPFS locators | network required |
| `fuse` | FUSE mount | system FUSE required |
| `tar` | `limn --from-tar` / `limni tar` streaming (CLI) | yes |
| `sparse-index` | layer-build Bloom fast path (CLI accelerator) | yes |
| `xattr` | capture/restore extended attributes | unix filesystems |
| `key-wrap` | HPKE X25519 key wrap | yes |
| `signing` | Ed25519 manifest signing | yes |

Official release binaries are built with `tar`, `sparse-index`, and
`xattr` enabled; the default `cargo build` stays minimal.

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

## License

Apache-2.0 OR MIT.

## Links

- [Format specification](https://github.com/limnifs/spec)
- [Python reference reader](https://github.com/limnifs/limnifs-py)
- [Website](https://limnifs.org)
- [omnizip-rs](https://github.com/omnizip/omnizip-rs) — pure-Rust codec ports
