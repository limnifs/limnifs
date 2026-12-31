# Representation-independent content identity for compressed filesystem images: the LimniFS design and evaluation

**Status:** draft for arXiv (not submitted). Venue and author list to be completed by the
project owner. **Artifact:** the repository at `github.com/limnifs/limnifs` with the
reproduction guide [docs/prominence/reproduction.md](../reproduction.md).

## Abstract

Read-only filesystem images and archive formats compress a directory tree into one object,
but typically bind identity to a representation: the digest changes when the stream is
recompressed, and a new version or serialization of the same content is stored again. We
present LimniFS, a content-addressed filesystem image format whose drop identity is
`BLAKE3(plaintext)`, with compression, encryption and erasure coding as representations
over that identity. A manifest commits to a Merkle root over ten section hashes and names
content-addressed slab sidecars; a drop store holds content-defined chunks; solid groups,
seekable frames and format-aware transforms (CSV, numeric arrays, PCM, metadata, model
containers, text/markup, byte-shuffle) sit behind a codec registry and a profile ladder.
We evaluate it with a reproducible harness that publishes raw JSON, exact competitor flags
and versions, and the cases where LimniFS loses. On the shipped-default competitor set the
`max-ratio` profile beats `tar+xz-6` on source and model corpora, e.g. php 8.5370% vs 8.80%
and gpt2 83.3523% vs 83.69% (v0.3.88 snapshot), and reaches 77.4483% on gpt2 with the
`shuffle+xz` transform against `7z -mx9` 81.8894%. Against the strongest same-class tools,
brotli 1.2.1 with a 1 GiB window still leads on text (enwik9 19.9103% vs 20.9589%, linux
9.6155% vs 9.9167%, python 19.8659% vs 20.1440%, php 8.2849% vs 8.3726%); `max-ratio` create
is the slow tier and an archive-tier cold 8 KiB read decodes a 64 MiB solid group. On real
workloads, a three-version Python image vault is 71.70 MiB (19.43% of 368.97 MiB logical,
38.7% less than three tar+zstd snapshots), a three-snapshot crate mirror vault is 12.25 MiB
(15.81%), and four Whisper-tiny serializations deduplicate 61.09% of plaintext (216.22 MiB
vault vs 336.46 MiB tar+zstd).

## 1. Introduction

A filesystem image format answers two questions: how many bytes does the tree take, and can
it be verified and read back cheaply and reliably. Content-addressed systems answer a third:
is this byte sequence the same content regardless of how it was compressed, encrypted or
packed? LimniFS is a content-addressed, compressed, immutable filesystem image format for
archival, distribution and cold storage. Its design separates an *identity plane*
(`DropId = BLAKE3(plaintext)`) from a *representation plane* (codecs, encryption, erasure
coding, solid groups, seekable frames), with a manifest that binds the identity of the whole
image through a Merkle root over its sections.

This paper makes three contributions:

1. The format design: representation-independent drop identity, the manifest/slab/drop
   layout, the profile ladder (fast to archive tier), format-aware transforms, and the
   seekable solid-group framing that bounds random-read decode work.
2. An evaluation method that treats reproducibility and published losses as part of the
   result: every measurement is stored as dated raw JSON with exact competitor flags and
   versions; a generated dashboard renders the data and names where LimniFS loses.
3. A measured record on public corpora (source trees, model weights, Silesia, enwik9) and
   three real layered/versioned workloads (OCI image layers, a crates.io package mirror, and
   Whisper-tiny in four serializations).

The 2026–2027 context is described in [docs/landscape-2027.md](../../landscape-2027.md):
compressed read-only filesystems have converged on similar primitives (DwarFS, EROFS,
composefs), lazy-pull image formats are measured on cold-start and cache behaviour, and
content-defined chunking is the shared substrate of backup and model-distribution systems.
The differentiator studied here is that identity survives recompression and re-serialization,
and that the evidence is published with its losses.

## 2. Background and related work

**Compressed read-only filesystems.** SquashFS is the default read-only root filesystem in
many embedded systems; EROFS is the performance-oriented kernel read-only filesystem and
the substrate of composefs (EROFS metadata plus a content-addressed store keyed by fs-verity
digest). DwarFS is the closest ratio competitor on source trees; it is
positional-identity (no content addressing) and has no remote/locator story. None of these
is a layered, content-addressed image with remote byte-range reads in the LimniFS sense.

**OCI lazy pull and image distribution.** SOCI, eStargz, Nydus, zstd:chunked and OverlayBD
trade cold time-to-first-response against deferred fetching and cache bounds. The 2026
literature moves from "does lazy pull help" to "which failure mode does it have": the
"Seekable OCI" study (arXiv 2607.06868), "The Lazy Pod That Lies" (arXiv 2608.19412) on
front-loaded versus deferred fetching and ~3.5× lazy-mount overhead, and "Why Kubernetes
Cannot Contain a Full Lazy-Pulling Cache" (arXiv 2611.11739) on unbounded node caches.
LimniFS's per-drop `BLAKE3(plaintext)` check makes partial-read verification structural
rather than an add-on; its TOC (`limni toc`) emits per-file compressed slab byte ranges.

**Content-addressed backup and CDC.** restic, Borg and Kopia share the CDC-chunker, pack
file, index and snapshot manifest shape. 2026 CDC work includes RecMaxCDC/RepMaxCDC, the
CDC benchmarking study (arXiv 2610.13704) and VectorCDC (ACM TOS 2026). A 2025 IACR
ePrint (2025/558) shows boundary-extraction attacks on plaintext content addressing — a
dedup oracle unless the store or boundary function is keyed. LimniFS is a filesystem
format (tree, POSIX metadata, random access, mount) on the same drop store rather than an
opaque backup repository.

**Format-aware compression.** OpenZL (arXiv 2605.09928) describes a graph of transforms
and codecs for typed data; Brotli 1.2.1's large-window extension (up to 1 GiB) is the
strongest text ratio baseline in our matrix; 7-Zip's LZMA2 settings remain the strongest
LZMA2 reference. LimniFS's typed transforms (CSV, numeric, PCM, metadata, model
containers, text/markup, float byte-shuffle) follow the same "exploit structure before
entropy coding" line, but run inside a content-addressed format with a per-profile
tournament.

**Model distribution.** Hugging Face Xet, ZipLLM (arXiv 2505.06252, NSDI'26), ModelPack and
tensor-level compression systems motivate content-defined dedup across checkpoints and
serializations. LimniFS's `ml-xform` canonicalizes safetensors / PyTorch zip / HDF5 tensor
containers to one byte-identical tensor stream (167 tensors, 151,053,665 B for Whisper-tiny)
while drop identity stays `BLAKE3(plaintext)` of the original container bytes.

## 3. Design

### 3.1 Identity plane

- **Drop.** The unit of content. `DropId = BLAKE3(plaintext)`; a `b3:<base32-lower-no-pad>`
  identifier derived from the uncompressed bytes only.
- **Chunking.** FastCDC cuts files into content-defined chunks; identical chunks collapse
  to one drop before compression, across files, snapshots and serializations.
- **Manifest.** A 16-byte `LMFS` header (three little-endian u16 versions), feature flags,
  metadata reference, slab index, optional EC/DMS, history, and an optional trailer (profile
  descriptor, dictionary section, delta linkage). The Merkle root is
  `BLAKE3("limnifs/v1" || ten 32-byte section hashes)`; the metadata slot hashes the
  uncompressed metadata blob.
- **Drop store.** Slabs are `LIM1`-headed files of 50-byte drop records plus a solid window
  (or seekable frames); sidecars are named by content (`slab-<ordinal>-<hash8>.bin`,
  `metadata-<hash8>.bin`).

### 3.2 Representation plane

- **Codec registry.** 20+ registered codecs (`0x00`–`0x38`): store, LZ4, ZSTD, XZ/LZMA2,
  Brotli, DEFLATE, Snappy, FLAC, RICEPP, FSST+Brotli, BCJ filters and typed transforms
  (`csv-xform`, `num-xform`, `pcm-xform`, `metadata-xform`, `ml-xform`, `text-xform`,
  `xml-xform`, `shuffle+xz`, `precomp-*`). Adding a codec is one file plus one registration.
- **Solid groups and seekable frames.** Consecutive drops compress together in up to 64 MiB
  solid groups (`max-ratio`); drops over 1 MiB can carry ~256 KiB (or 4 MiB) LMSK seekable
  frames so a cold 8 KiB read decodes one frame instead of the group. LMSK v2 adds per-frame
  BLAKE3 commitments.
- **Profile ladder.** `max-speed`, `balanced`, `web`, `max-ratio-fast`, `max-ratio`,
  `max-ratio-ultra`, `balanced-solid`, `max-ratio-blocks`, `max-ratio-seekable`/`archive`,
  `embedded`, `competitive`. `max-ratio` adds cross-group warm-start (#557), `xml-xform`
  (#568 item 2), `shuffle+xz` (#568) and 64 MiB solid groups; `max-ratio-seekable` trades
  +1.01 pp on the python corpus for a 0.06 s cold 8 KiB read (vs 1.14 s at 64 MiB groups).
- **Staged compression.** `limni deepen` recompresses a fast-written image under the target
  profile while keeping `DropId`s, metadata and slice maps unchanged.
- **Layers and vaults.** `limni layer` writes an image referencing a base's drops;
  successive-version vault snapshots share one slab namespace with a thin manifest per
  version.
- **Integrity, crypto, erasure.** Per-slab Reed-Solomon parity with offline repair; Ed25519
  and ML-DSA manifest signing behind feature flags; HPKE key wrap; LMSK v2 proof-of-replication
  spot checks; per-drop cryptographic erasure with a hash-chained audit log; timestamp
  anchoring. The format is frozen v1 with 235 SHA-256-pinned conformance vectors and a
  minimal independent reader.

## 4. Evaluation methodology

**Harness.** `limnifs-bench` runs each dataset through the LimniFS library and, when the
tools are on `PATH`, through external formats (`erofs` lz4hc, `squashfs` zstd-1,
`squashfs-zstd15`, `tar+zstd` = `tar --use-compress-program='zstd -1'`, `tar+xz -6`,
`dwarfs -l6`) with exact flags recorded in [benchmark-dashboard.md](../benchmark-dashboard.md).
`benchmarks/competitor_matrix.py` feeds the same `tar cf - <corpus>` stream to the strongest
same-class tools (`xz -9e --lzma2=dict=64MiB -T1`, `7z a -t7z -mx=9 -md=256m`,
`zstd --ultra -22 --long=31`, `brotli -q 11 --large_window=30`, optional `zpaq -m5`) and
counts compressed bytes without storing them. Results are raw JSON under
`benchmarks/scorecard/` and `benchmarks/matrix/`; `benchmarks/build_dashboard.py` renders the
dashboard and the canonical matrix, and `--check` detects drift.

**Datasets.** 14 synthetic/source/model datasets (`php`, `python`, `linux`, `gpt2`,
`whisper-tiny`, `resnet50`, `taxi-csv`, `csv-synthetic`, `fits-synthetic`, `wav-synthetic`,
`tiny-files`, `zeros`, `random`, `repetitive`), plus `silesia` and `enwik9` for the classic
corpora; three real workloads (OCI `python:3.12.{0,1,2}-slim-bookworm` layers, 30 crates.io
crates in 3 snapshots, Whisper-tiny in 4 serializations) with pinned digests.

**Accounting and timings.** LimniFS size = manifest + slab sidecars + metadata sidecar
(or vault cumulative including thin manifests and index/WAL); competitor size = image or
compressed stream bytes. Byte counts and ratios are exact; timings are single-host,
single-shot (or median of 3 for real-workload extract) and informational. The recorded
hosts are shared Apple Silicon dev machines (load 30–230 across sessions); timing authority
is the CI perf gates (`readperf`, `createperf`).

**Threats to validity.** Single machine, shared host, tool versions fixed at `xz 5.8.4`,
`7z 17.05`, `zstd 1.6.0`, `brotli 1.2.1`, `erofs-utils 1.9.4`; the strongest competitor
settings are a tar stream with one dictionary (favorable to a solid stream, not to
random-access reads); documented LimniFS rows come from dated sections and are not one
same-day re-run; raw JSON runs predate the 0.4.x transform wave. Section 5 reports both and
labels each date.

## 5. Results

### 5.1 Compression ratio against the shipped-default scorecard competitors

From the v0.3.88 snapshot (2026-12-22; `max-ratio` vs best competitor):

| Dataset | max-ratio | Best competitor | Tool |
|---|---:|---:|---|
| php | 8.5370% | 8.80% | tar+xz-6 |
| python | 20.5932% | 20.67% | tar+xz-6 |
| linux | 9.9708% | 10.35% | tar+xz-6 |
| gpt2 | 83.3523% | 83.69% | tar+xz-6 |
| whisper-tiny | 45.1627% | 45.27% | tar+xz-6 |
| resnet50 | 92.3061% | 92.51% | tar+xz-6 |
| taxi-csv | 11.7230% | 11.98% | tar+xz-6 |
| csv-synthetic | 0.0213% | 2.43% | tar+xz-6 |
| fits-synthetic | 25.3429% | 29.47% | tar+xz-6 |
| wav-synthetic | 0.0221% | 0.03% | tar+zstd-1 |
| tiny-files | 13.7341% | 34.59% | squashfs-zstd15 |
| zeros | 0.0006% | 0.00% | every tool (tie) |
| random | 100.0026% | 100.00% | squashfs (within 0.003 pp) |
| repetitive | 0.0023% | 0.01% | tar+zstd-1 |

Classic corpora: silesia 23.3570% vs tar+xz-6 23.3550% (a tie, 2026-12-24); enwik9 22.6899%
vs tar+xz-6 23.3402% and tar+zstd-19 23.5333% (2026-12-25). Later 0.4.9 rows: php 8.3726%,
python 20.1440%, enwik9 20.9589%, silesia 22.6421%, gpt2 77.4483%, whisper-tiny 43.0074%,
resnet50 85.1062%, linux 9.9167% (each dated and sourced in
[competitor-matrix.md](../competitor-matrix.md) §2 and the scorecard
`Engine 0.4.9 measurements` table).

### 5.2 Strong-competitor matrix (2026-12-28) — including the losses

Competitor columns are raw `competitor_matrix.py` measurements; `max-ratio` has a
matrix-date row and a latest 0.4.9 row (different dates/engines).

| Corpus | max-ratio (matrix date) | max-ratio (latest 0.4.9) | 7z -mx9 | xz -9e | brotli q11 lw | zstd -22 long | Best competitor | Result (latest) |
|---|---:|---:|---:|---:|---:|---:|---|---|
| enwik9 | 21.1822% | 20.9589% | 21.0644% | 21.3370% | 19.9103% | 21.1525% | brotli | **LOSS +1.0486 pp** |
| linux | 9.9171% | 9.9167% | 9.9638% | 9.9731% | 9.6155% | 10.0476% | brotli | **LOSS +0.3012 pp** |
| php | 8.4791% | 8.3726% | 8.3703% | 8.4420% | 8.2849% | 8.5900% | brotli | **LOSS +0.0877 pp** |
| python | 20.3317% | 20.1440% | 19.9454% | 20.0252% | 19.8659% | 20.2957% | brotli | **LOSS +0.2781 pp** |
| silesia | 23.2517% | 22.6421% | 22.9967% | 23.0099% | 23.3763% | 24.6634% | 7z | WIN −0.3546 pp |
| gpt2 | 77.4483% | 77.4483% | 81.8894% | 82.4094% | 83.3959% | 84.2894% | 7z | WIN −4.4411 pp |

At the matrix date the same rows were behind: silesia +0.2551 pp vs 7z, php +0.1942 pp,
python +0.4658 pp, enwik9 +1.2719 pp, linux +0.3016 pp vs brotli; gpt2 was −4.4411 pp.
**The gap is text:** brotli 1.2.1's 1 GiB context-mixing window cannot be matched by a
64 MiB solid-group window; per-group experiments (#640) showed reference brotli's 64 MiB
window is already at/above `xml-xform` + xz inside a group, so the corpus gap is
cross-group, not a missing per-group codec. Create cost is the other price: latest
`max-ratio` create CPU is 4,223 s (enwik9, #557 warm-start), 1,080 s (linux),
548 s (silesia), 537 s (gpt2), 323 s (whisper-tiny), 144 s (python), 116 s (php), 95 s
(resnet50), against `7z -mx9` wall times of 411.5 / 93.7 / 50.1 / 41.7 s
(enwik9 / silesia / php / python). The full table with exact bytes, wall times, flags and
versions is [competitor-matrix.md](../competitor-matrix.md).

### 5.3 Create, extract and random-access trade-offs

The 2026-12-14 raw baseline (engine v0.3.64-era, before the transform wave) is kept as the
dated raw record and shows 12 of 14 datasets where the best LimniFS profile lost on ratio to
the best competitor (e.g. php max-ratio 11.9686% vs tar+xz 8.7965%; the 0.4.9 rows above
show the later state). In the same raw cells `max-ratio` create was slower than tar+xz-6 on
php (2.3 vs 12.2 MB/s), python (2.2 vs 5.3) and linux (2.5 vs 12.1), and `max-ratio` extract
was slower on whisper-tiny (1.8 vs 127.8 MB/s), zeros (6.8 vs 451.6) and taxi-csv (51.3 vs
299.0). Later extract-parity passes brought instruction counts at or below `unsquashfs` on
all 12 catalog datasets (2026-12-21), while wall time stayed slightly behind on several
corpora (python 1.05×, php 1.04×, taxi-csv 1.06×; wins on whisper-tiny 0.70×, gpt2 0.73×,
resnet50 0.77×, repetitive 0.68×).

Random access is a deliberate trade: on the python corpus a cold 8 KiB read costs 1.14 s
CPU in `max-ratio` (64 MiB solid group), 0.41 s in `max-ratio-blocks` (32 MiB frames,
+0.25 pp), and 0.06 s in `max-ratio-seekable` (4 MiB frames, +1.01 pp); no frame size met
both ≤ 0.3 pp and ≤ 0.2 s targets at once (2026-12-28).

### 5.4 Real workloads

All three use engine `limni` 0.3.89, profile `balanced`, a shared Apple M1 Max (macOS
14.1.1, load average 85.96 at start); byte counts exact, timings informational
(`docs/real-workloads.md`, 2026-12-22).

**OCI image layers** (`python:3.12.{0,1,2}-slim-bookworm`, 368.97 MiB logical, 3 versions):
vault total 71.70 MiB = 19.43% of logical input; 38.7% less than three tar+zstd snapshots
(116.90 MiB), 53.2% less than three standalone images (153.31 MiB), 47.2% less than the
published OCI layer blobs (135.76 MiB); plaintext dedupe share 56.50%; update transfer
10.58 / 10.01 MiB vs 45.39 / 45.40 MiB full re-pull (4.3× / 4.5× smaller); extract
0.74–0.91 s vs 2.60–2.87 s tar+zstd. The path-based tar diff layer is smaller than the
vault update bytes (7.94 / 8.01 vs 10.58 / 10.01 MiB).

**Package mirror** (30 crates.io crates, 3 snapshots, 77.51 MiB): vault total 12.25 MiB =
15.81% of logical input; 11.8% less than three tar+zstd snapshots (13.89 MiB), 46.8% less
than three standalone images (23.01 MiB); plaintext dedupe 52.19%; updates 3.15 / 1.48 MiB
vs 9.19 / 3.83 MiB of changed files (66% / 61% less); extract 0.31 s vs 0.53–0.63 s full
tar. A path-based tar diff layer is smaller (1.68 / 0.78 MiB).

**ML model distribution** (Whisper-tiny in 4 serializations, 576.46 MiB): vault total
216.22 MiB = 37.51% of logical; 35.7% less than four tar+zstd archives (336.46 MiB), 60.8%
less than four standalone images (551.03 MiB); plaintext dedupe 61.09%; adding
`pytorch_model.bin` costs 7.90 MiB vs 84.1 MiB fresh (91% less), `flax_model.msgpack`
6.50 MiB (92% less), `tf_model.h5` 63.93 MiB (24% less); extract is slower than tar+zstd
(0.52–0.85 s vs 0.27–0.51 s). `ml-xform` canonicalization makes the three tensor
containers byte-identical (151,053,665 B) without changing drop identity.

## 6. Limitations and discussion

- **Text ratio** remains behind brotli 1.2.1's 1 GiB large window by 0.09–1.05 pp; the
  measured lever is cross-group context / a context-modelling coder, not a wider per-group
  codec (the 2026-12-31 `brotli-lw` evaluation showed the candidate never won on valid
  groups).
- **Create cost** of the ratio tier is high and grew with the transform and warm-start
  passes; the memory budget (`LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB`) bounds RSS, not time.
- **Random-read/ratio trade**: bounded reads at archive ratio cost ratio (+0.25 pp for 32 MiB
  frames, +1.01 pp for 4 MiB frames on python).
- **Fast-tier ratio**: `balanced` loses to the archive baselines on source and mixed corpora.
- **Evaluation scope**: single shared host, fixed tool versions, tar-stream competitor
  model, documented LimniFS rows from separate dated runs; lazy-pull head-to-heads
  (zstd:chunked, eStargz, Nydus, SOCI) and HF Xet-style CDC baselines are not yet measured.
- **Not claimed**: any unmeasured superlative; the numbers above are the dated record and
  the losses are part of it.

## 7. Conclusion

LimniFS shows that a filesystem image format can separate content identity from
representation and still compete on ratio and read paths: content-defined drops keyed by
`BLAKE3(plaintext)`, a Merkle-rooted manifest, solid groups, seekable frames and typed
transforms. Its measured record includes wins against the shipped-default competitors and
real layered workloads, and published losses against the strongest same-class tools and on
create cost/random reads. The format is frozen v1 with a public spec and conformance
vectors; the harness, raw JSON and dashboard make the evaluation reproducible.

## 8. Reproducibility and artifact availability

- Code and spec: `github.com/limnifs/limnifs`, `github.com/limnifs/spec`;
  Python reference reader `github.com/limnifs/limnifs-py`.
- Raw data: `benchmarks/scorecard/*.json`, `benchmarks/matrix/*.json`; dashboard
  [benchmark-dashboard.md](../benchmark-dashboard.md); matrix
  [competitor-matrix.md](../competitor-matrix.md).
- Reproduction: `bash benchmarks/run_it_yourself.sh --dry-run` and
  [reproduction.md](../reproduction.md); `python3 benchmarks/build_dashboard.py --check`.
- Case studies: [case-studies/](../case-studies/README.md) (reproducible workloads; no named
  customer studies yet).

## References

Selected sources from the 2026–2027 landscape memo ([docs/landscape-2027.md](../../landscape-2027.md)
§3, §8):

- Seekable OCI, arXiv 2607.06868. The Lazy Pod That Lies, arXiv 2608.19412. Why Kubernetes
  Cannot Contain a Full Lazy-Pulling Cache, arXiv 2611.11739.
- Benchmarking CDC Algorithms for Data Deduplication, arXiv 2610.13704. RecMaxCDC/RepMaxCDC
  (2026). VectorCDC, ACM TOS 2026. IACR ePrint 2025/558.
- OpenZL, arXiv 2605.09928. Brotli 1.2.1 (2026-10-21). zstd 1.6.0 (Nov 2026). 7-Zip 26.0x.
- ZipLLM, arXiv 2505.06252 (NSDI'26). Hugging Face Xet docs/blog. ModelPack.
- DwarFS releases v0.15.0 (2026-03) / v0.16.0 (2026-12-12); EROFS docs and LPC 2025 talk;
  composefs / composefs-rs; bootc PR #2205; Konflux ADR 0070.
- restic vs Borg vs Kopia 2026 comparison; RecMaxCDC/RepMaxCDC (Zenodo 2026-08-07).
