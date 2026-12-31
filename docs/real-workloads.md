# Real-workload benchmarks — layered and versioned workloads (#466)

The [benchmark scorecard](benchmark-scorecard.md) measures one-shot archive
datasets. The workloads an outside team adopts a filesystem image format for
are layered and versioned — container image layers, package mirrors, model
weight distribution — where cross-version dedupe, bytes transferred per
update, and extract wall time are the numbers that decide.

> Reproducible case studies built from these three workloads (with sources and the
> limits named) are in
> [docs/prominence/case-studies/](prominence/case-studies/README.md); the generated public
> dashboard is [docs/prominence/benchmark-dashboard.md](prominence/benchmark-dashboard.md).

This document records a reproducible harness and measured numbers for one
real workload per category, built from public, pinned data:

| Category | Workload | Logical input | Versions |
|---|---|---:|---:|
| OCI image layers | `python:3.12.{0,1,2}-slim-bookworm` (linux/amd64), Docker Hub | 368.97 MiB | 3 |
| Package mirror | 30 crates.io crates, 3 successive mirror snapshots (29 real version bumps) | 77.51 MiB | 3 |
| ML model distribution | Whisper-tiny weights in 4 serializations (`openai/whisper-tiny`) | 576.46 MiB | 4 |

Raw outputs (not committed): `.scratch/real-workloads/out/real-workloads.json`
and `real-workloads.md`. Harness:
[`benchmarks/real_workloads.py`](../benchmarks/real_workloads.py) (data recipe,
driver) + `limnifs-bench realworkloads` ([`limnifs-bench/src/realworkloads.rs`](../limnifs-bench/src/realworkloads.rs)).

## Method

| | |
|---|---|
| Engine | `limni` 0.3.89, branch `bench/real-workloads` on `main` @ `f2e36ab` (+ the dedupe fix described below) |
| Machine | Apple M1 Max (10 cores), macOS 14.1.1, arm64, shared dev machine — load average **85.96** at run start |
| Profile | `balanced` (the fast tier; ratio-tier profiles store less — see the scorecard per-profile table) |
| Extract timing | median of 3 runs, warm page cache; single-host, single-shot, **informational** (byte counts are exact) |
| Compression baseline | `bsdtar` + `zstd -3 -T0` (`--use-compress-program`), i.e. zstd's default level |
| LimniFS accounting | standalone image = manifest + slab sidecars + metadata sidecar; `write_layer` = layer manifest + new slabs + sidecar; vault cumulative = vault slabs + metadata sidecars + `vault.idx`/`vault.wal` + all thin manifests |
| Verification | all 10 standalone images clean under `limni verify --deep`; every vault/layer/tar extraction in the harness verified against the source tree (path-for-path content digest for LimniFS; regular-file content multiset for tar, because bsdtar on macOS NFD-normalizes non-ASCII names) |

Reproduce:

```sh
cargo build --release -p limni --features tar,sparse-index,xattr
cargo build --release -p limnifs-bench
python3 benchmarks/real_workloads.py prepare       # downloads + verifies all pinned inputs
python3 benchmarks/real_workloads.py run           # limnifs-bench realworkloads + verify
python3 benchmarks/real_workloads.py verify        # limni verify --deep on standalone images
```

The bench command the script runs:

```sh
limnifs-bench realworkloads \
  --data .scratch/real-workloads/data --work .scratch/real-workloads/work \
  --out  .scratch/real-workloads/out  --extract-iters 3 --profile balanced
```

`limni verify --deep` (all clean):

```
work/oci/standalone-v0.lim:        verify --deep: 2526 drops — all content hashes match
work/oci/standalone-v1.lim:        verify --deep: 2532 drops — all content hashes match
work/oci/standalone-v2.lim:        verify --deep: 2545 drops — all content hashes match
work/packages/standalone-v0.lim:   verify --deep: 1300 drops — all content hashes match
work/packages/standalone-v1.lim:   verify --deep: 1319 drops — all content hashes match
work/packages/standalone-v2.lim:   verify --deep: 1322 drops — all content hashes match
work/models/standalone-v0.lim:     verify --deep: 3647 drops — all content hashes match
work/models/standalone-v1.lim:     verify --deep: 3647 drops — all content hashes match
work/models/standalone-v2.lim:     verify --deep: 3536 drops — all content hashes match
work/models/standalone-v3.lim:     verify --deep: 3536 drops — all content hashes match
```

`limni verify --deep` has no `--base`/vault resolution: layer images and
thin-manifest vault snapshots are verified by the harness by restoring them
and comparing every path and byte against the source tree
(`vault_extract_ok` / `layer_extract_ok` = true for every row below).

### What is measured

Per version, the harness measures:

- **standalone image** — self-contained `.lim` of that version
  (`write_directory_with_config`, the `limni limn` path).
- **flat-vault snapshot** — `commit_vault_snapshot` with
  `carry_forward = true` into one shared vault; the successive-version path
  (thin manifest per version, one slab namespace). Vault *new* bytes are the
  bytes written by that commit (new slabs + metadata sidecar + thin manifest +
  index/WAL growth); *cumulative* is the whole vault after that commit.
- **layer image (OCI)** — `write_layer(base = standalone-v0, root = version_i)`
  for each later version: a delta layer over the v0 base image, extracted
  through the layer→base chain.
- **tar+zstd full snapshot** — one `tar | zstd -3` archive per version
  (monolithic baseline).
- **tar diff layer** — `tar | zstd -3` over only the paths added/changed
  versus the previous version (the simple path-based layer/rsync baseline;
  deletions are tracked separately and applied on restore).
- **OCI published layer blobs** — the real tar+gzip layer blobs served by
  Docker Hub (digests and sizes from the pinned platform manifests).
- **unique plaintext** — distinct drops + inline content across all versions
  (compression-independent dedupe: `logical` vs `unique`).
- **extract wall** — full restore to a fresh directory, timed around manifest
  parse + decode + file writes (LimniFS) or archive read + write (tar).

### A dedupe fix found while measuring

The first OCI run showed vault updates storing 38.0 / 40.7 MiB for versions
whose new plaintext was only 23.2 / 19.8 MiB. Diagnosis: **whole-file
categorizer drops** (ELF executables → BCJ codecs via
`process_whole_file_drop`) never consulted `base_drop_index`, so unchanged ELF
files were re-compressed and re-emitted into every layer/ vault slab (758 of
989 drops in the v1 slab were duplicates present in the v0 slab — 63 MiB of
duplicated ELF data per version). Fixed in `limnifs-write/src/lib.rs`
(`referenced_whole_file_drop` checked for the categorizer and skip-chunking
whole-file paths, emitting the same `CODEC_REFERENCED` sentinel the chunk path
uses); regression test `limnifs-write/tests/whole_file_base_dedupe.rs`.
OCI vault updates changed from 38.0 / 40.7 to 10.6 / 10.0 MiB (cumulative
vault total 129.9 → 71.7 MiB) and `write_layer` from 38.0 / 41.3 to
10.6 / 14.5 MiB. All numbers below are post-fix.

## 1. OCI image layers

**Data.** Three successive releases of the public `python:3.12.x-slim-bookworm`
image for `linux/amd64`, pulled from Docker Hub (`registry-1.docker.io`,
repository `library/python`). Platform manifests are pinned by digest:

| Version | Platform manifest digest | Layers | Published layer blobs |
|---|---|---:|---:|
| python:3.12.0-slim-bookworm | `sha256:8e216a21…` | 5 | 44.98 MiB |
| python:3.12.1-slim-bookworm | `sha256:edae18c4…` | 5 | 45.39 MiB |
| python:3.12.2-slim-bookworm | `sha256:ac212230…` | 5 | 45.40 MiB |

Each layer blob is verified against its OCI sha256 digest and all layers are
applied in order to a rootfs directory with whiteout handling (`.wh.*` and
opaque dirs); uid/gid are normalized, file modes 0644/0755, device nodes
skipped (0 encountered). Full digests/sizes per layer are in
`workloads.json` (`prepare` writes them) and the pinned tags in
`benchmarks/real_workloads.py`.

| Version | Input MiB | Unique plain MiB | Standalone MiB | Vault new MiB | Vault cum MiB | `write_layer` MiB | tar+zstd full MiB | tar diff layer MiB | OCI blobs MiB | Extract: vault s | layer s | tar full s | tar layered s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3.12.0 | 122.90 | 117.60 | 51.04 | 51.12 | 51.12 | — | 38.93 | — | 44.98 | 0.89 | — | 2.60 | — |
| 3.12.1 | 122.98 | 23.15 | 51.08 | 10.58 | 61.70 | 10.57 | 38.96 | 7.94 | 45.39 | 0.74 | 0.68 | 2.81 | 2.94 |
| 3.12.2 | 123.09 | 19.75 | 51.19 | 10.01 | 71.70 | 14.48 | 39.01 | 8.01 | 45.40 | 0.91 | 0.68 | 2.87 | 2.24 |
| **Total** | **368.97** | **160.49** | **153.31** | **71.70** | | | **116.90** | | **135.76** | | | | |

`Unique plain MiB` is the newly-introduced unique plaintext per version
(cumulative unique = 160.49 MiB; **plaintext dedupe share 56.50%**).

- **Vault total: 71.70 MiB** = 19.43% of the 368.97 MiB logical input —
  38.7% less than storing 3 full tar+zstd snapshots (116.90 MiB), 53.2% less
  than three standalone `.lim` images (153.31 MiB), and 47.2% less than the
  published OCI layer blobs (135.76 MiB). Breakdown: 68.66 MiB slabs,
  2.95 MiB metadata sidecars, 0.10 MiB index/WAL, 576 B thin manifests.
- **Update transfer**: 10.58 MiB and 10.01 MiB per version — 4.3× / 4.5×
  smaller than re-pulling all layers from the registry (45.39 / 45.40 MiB;
  every layer digest changes between these releases) and slightly larger than
  the path-based tar diff layer (7.94 / 8.01 MiB, where per-file zstd-3
  compresses small changed text files better than `balanced`'s 64 KiB chunks;
  the vault path also handles arbitrary snapshot retrieval without path
  diffing). `write_layer` over the v0 base gives 10.57 / 14.48 MiB.
- **Extract**: vault restore 0.74–0.91 s and layer-chain restore 0.68 s vs
  2.60–2.87 s for a tar+zstd snapshot and 2.24–2.94 s for layered tar restore
  (≈3–4× faster). Every restore matched the source tree digest.

## 2. Package mirror

**Data.** 30 real crates.io crates, unpacked from their `.crate` archives into
three successive mirror snapshots (stable layout `<crate>/…`, plus an
`index.json` that changes with the set). Snapshot v0 holds the older release
of every crate; v1 bumps **19** crates to real newer releases; v2 bumps **10**
more; the rest are unchanged and exercised as carry-over content. Every
`.crate` is pinned by sha256 (59 pinned archives, 10.35 MB) in
`benchmarks/real_workloads.py`; sources are `https://static.crates.io/crates/
<crate>/<crate>-<version>.crate` (prepared from the local cargo cache when it
matches the pinned hash).

| Wave | Crate bumps (old → new) |
|---|---|
| v0 → v1 | aho-corasick 1.1.4→1.1.5, bitflags 2.13.1→2.13.2, bytes 1.12.1→1.12.2, flate2 1.1.10→1.1.11, getrandom 0.4.3→0.4.4, indexmap 2.14.1→2.14.2, libc 0.2.191→0.2.192, memchr 2.8.3→2.8.4, once_cell 1.21.3→1.21.4, rand 0.9.2→0.9.5, regex 1.13.1→1.13.2, rustix 1.1.5→1.1.6, semver 1.0.26→1.0.28, serde_json 1.0.154→1.0.157, smallvec 1.16.6→1.16.7, syn 2.0.117→2.0.119, thiserror 2.0.20→2.0.21, tokio 1.54.2→1.55.0, walkdir 2.5.0→2.5.1 |
| v1 → v2 | base64 0.22.1→0.23.1, cc 1.14.0→1.15.0, clap_builder 4.6.5→4.6.7, hashbrown 0.17.1→0.17.2, nix 0.31.3→0.32.0, proc-macro2 1.0.106→1.0.107, quote 1.0.45→1.0.47, rayon 1.11.0→1.12.0, serde 1.0.228→1.0.229, tempfile 3.20.0→3.27.0 |

Crate set: aho-corasick, base64, bitflags, bytes, cc, clap_builder, flate2,
getrandom, hashbrown, indexmap, libc, memchr, nix, once_cell, proc-macro2,
quote, rand, rayon, regex, rustix, semver, serde, serde_json, sha2, smallvec,
syn, thiserror, tokio, walkdir, tempfile.

| Snapshot | Input MiB | Unique plain new MiB | Standalone MiB | Vault new MiB | Vault cum MiB | Changed raw MiB | tar diff layer MiB | tar+zstd full MiB | vault extract s | tar extract s | layered tar s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| v0 | 25.50 | 25.27 | 7.58 | 7.62 | 7.62 | — | — | 4.56 | 0.31 | 0.63 | — |
| v1 (+19) | 25.96 | 8.63 | 7.70 | 3.15 | 10.77 | 9.19 | 1.68 | 4.66 | 0.31 | 0.53 | 0.65 |
| v2 (+10) | 26.05 | 3.15 | 7.73 | 1.48 | 12.25 | 3.83 | 0.78 | 4.67 | 0.31 | 0.56 | 0.78 |
| **Total** | **77.51** | **37.06** | **23.01** | **12.25** | | | | **13.89** | | | |

- **Plaintext dedupe share 52.19%** (77.51 → 37.06 MiB unique).
- **Vault total: 12.25 MiB** = 15.81% of logical input — 11.8% less than
  three full tar+zstd snapshots (13.89 MiB) and 46.8% less than three
  standalone `.lim` images (23.01 MiB). Breakdown: 10.57 MiB slabs,
  1.63 MiB thin manifests (inline metadata), 58 KiB index/WAL.
- **Update transfer**: 3.15 MiB and 1.48 MiB vs 9.19 / 3.83 MiB of changed
  files in the snapshot (66% / 61% less — version-to-version content dedupe
  inside the changed crates). A path-based tar diff layer compresses smaller
  (1.68 / 0.78 MiB) with zstd-3 because `balanced`'s per-chunk window is
  smaller than a whole-stream zstd; the ratio-tier profiles close that gap.
- **Extract**: vault restore 0.31 s vs 0.53–0.63 s for a full tar snapshot
  and 0.65–0.78 s for layered tar restore (≈2× faster).

## 3. ML model distribution

**Data.** Four real serializations of OpenAI Whisper-tiny from
`https://huggingface.co/openai/whisper-tiny/resolve/main/` (all pinned by
sha256):

| Variant | File | Bytes | sha256 |
|---|---|---:|---|
| v0 | `model.safetensors` | 151,061,672 | `7ebd0e69e78190ffe1438491fa05cc1f5c1aa3a4c4db3bc1723adbb551ea2395` |
| v1 | `pytorch_model.bin` | 151,095,027 | `9607f98a2b22d9e229ae43c52ecea79dcede9e0c5cfae67e8da6eda86d8aac1d` |
| v2 | `tf_model.h5` | 151,253,960 | `4144af98f9f31730fd565591248e046f56a6adbe1461d7306339769e09ec8ed0` |
| v3 | `flax_model.msgpack` | 151,048,591 | `a695f537d9f018eb43a9eb05bc22f4524351061bbf2890b2c01ac9b51b43ff4e` |

| Variant | Input MiB | Unique plain new MiB | Standalone MiB | Vault new MiB | Vault cum MiB | tar+zstd full MiB | vault extract s | tar extract s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| v0 safetensors | 144.06 | 144.06 | 137.77 | 137.88 | 137.88 | 84.10 | 0.52 | 0.51 |
| v1 pytorch_model.bin | 144.10 | 8.06 | 137.78 | 7.90 | 145.78 | 84.11 | 0.82 | 0.30 |
| v2 tf_model.h5 | 144.25 | 65.60 | 137.75 | 63.93 | 209.72 | 84.14 | 0.85 | 0.47 |
| v3 flax_model.msgpack | 144.05 | 6.59 | 137.73 | 6.50 | 216.22 | 84.12 | 0.70 | 0.27 |
| **Total** | **576.46** | **224.32** | **551.03** | **216.22** | | **336.46** | | |

- **Plaintext dedupe share 61.09%** across the serializations
  (576.46 → 224.32 MiB unique): `pytorch_model.bin` shares ~94% of its
  chunk bytes with `model.safetensors`, `tf_model.h5` ~54%, and
  `flax_model.msgpack` adds only 6.59 MiB once both earlier variants are in
  the vault.
- **Vault total: 216.22 MiB** = 37.51% of logical — 35.7% less than four
  tar+zstd archives (336.46 MiB) and 60.8% less than four standalone `.lim`
  images (551.03 MiB). Breakdown: 215.52 MiB slabs, 0.54 MiB thin manifests
  (inline metadata), 0.17 MiB index/WAL.
- **Download bytes per variant**: adding `pytorch_model.bin` costs 7.90 MiB
  instead of 84.1 MiB (91% less); `flax_model.msgpack` 6.50 MiB (92% less);
  `tf_model.h5` 63.93 MiB (24% less — it shares less with the earlier
  variants; the serialization interleaves tensor data differently).
- **Extract**: vault restore 0.52–0.85 s vs 0.27–0.51 s for tar+zstd — the
  tar baseline is faster here (single large mostly-incompressible file;
  LimniFS pays per-drop decode/framing, and cross-variant dedupe does not
  reduce a single variant's decode work).

- **Canonicalization (`#560`, [`docs/ml-xform.md`](ml-xform.md))**: the
  `ml-xform` codec (`0x35`) parses `model.safetensors`, `pytorch_model.bin`
  and `tf_model.h5` and emits tensors sorted by `(name, shape, dtype)` in a
  uniform row-major layout (HDF5 `kernel` datasets axis-reversed, names
  normalized). The canonical tensor stream of the three files is
  **byte-identical** (167 tensors, 151,053,665 B) and each container
  round-trips byte-exactly — but drop identity is still `BLAKE3(plaintext)`
  of the original container bytes, so these vault numbers are unchanged: the
  canonical stream makes chunk-level cross-container dedupe *possible*, not
  automatic.

## Reproducibility notes

- All downloads are pinned: Docker Hub platform manifest digests (script
  `OCI_TAGS`), 59 crates.io `.crate` sha256s (`CRATE_SHA`), Hugging Face file
  sha256s (`MODEL_VARIANTS`). `prepare` verifies every blob and fails on any
  mismatch; the OCI layers are content-addressed by their OCI digest.
- `benchmarks/real_workloads.py` uses only the Python standard library.
  Prepare takes ~2 min on first run (≈150 MB of OCI layers + 300 MB of
  Whisper files if not cached; the local whisper-tiny safetensors corpus is
  reused when its sha256 matches); the benchmark run takes a few minutes on
  this loaded host.
- The harness's `limni verify --deep` step requires a `limni` built with
  `--features tar,sparse-index,xattr` (shipped feature set); the bench binary
  is `cargo build --release -p limnifs-bench`.
- Layer/vault restores are timed through the library path
  (`walk_live_tree` + parallel `file_plaintext` over `VaultSlabSource` /
  `ChainedSlabSource`), matching the CLI's extract pipeline; the CLI has no
  vault-snapshot read path. `limni verify --deep` likewise accepts only
  self-contained images.

## Limitations

- Timings are single-host, single-shot medians on a shared, heavily loaded
  machine (load average 86 at run start): use them for relative shape, not
  absolute throughput; byte counts are exact and reproducible.
- Stored-byte numbers use the `balanced` profile (the fast tier). The
  scorecard's ratio-tier profiles (`max-ratio-fast`, `max-ratio`) compress
  better at higher create cost; the dedupe shares and transfer reductions are
  profile-independent.
- The tar baseline uses zstd's default level (`-3`) and, for the update
  baseline, path-level diffs (no content-defined chunking inside changed
  files). A stronger archive baseline (xz-6, more CPU) would compress the
  full snapshots further but does not change the cross-version dedupe story.
- OCI rootfs trees are content trees: file modes are normalized and device
  nodes skipped; bsdtar on macOS NFD-normalizes non-ASCII file names and
  symlink targets in its archives (tar round-trip verification therefore
  compares regular-file content multisets; LimniFS restores are verified
  path-for-path).
