# Read-path performance — the dimensions users ask about

A compressed image format is chosen on four dimensions:

| dimension | question | how it is measured |
|---|---|---|
| **Disk footprint** | how much space does the image take? | total image bytes (manifest + slab sidecars + metadata sidecar) ÷ input bytes — see the [benchmark scorecard](benchmark-scorecard.md) |
| **Write (create)** | how long does it take to build? | `limni limn` wall / user CPU / instructions retired |
| **Sequential read** | how fast can I stream a file out? | `read_to_end` of one file through `ImageReader` (single thread, default caches) |
| **Random read** | how fast is an 8 KiB read at an arbitrary offset? | `FileReader::read_at` at uniformly random offsets, caches bypassed |

The scorecard covers disk footprint, create and extract. This page adds the two
read dimensions and the profile trade-off between them, measured with
`limnifs-bench readbench` (any image), `limnifs-bench readcompare` (monolithic
vs seekable fixture) and `limnifs-bench readperf` (canaries).

## How to read these numbers

- **Sequential read** — `ImageReader::open` + `read_to_end` of the named file,
  MB/s = input MiB ÷ wall seconds; `CPU MB/s` = input MiB ÷ CPU seconds.
  Wall time swings with host load (the measurement host ran at load average
  ~80–100); CPU time is the stable signal.
- **Random 8 KiB read** — 256 uniformly random offsets in the file,
  `FileReader::read_at(offset, buf[8192])` with a **cache-bypassed**
  `ReadConfig` (`cache_entries=1, cache_bytes=1, frame_cache_bytes=1`) so every
  window pays its real decode cost. Reported as **CPU µs per window** (median
  of 3 runs, 256 windows each; 32 windows for `max-ratio-fast`). Wall time on
  the loaded host was several times higher.
- **Warm** — the same windows after a sequential pass with the default caches
  (64 MiB drop cache, 32 MiB frame cache). For a file that fits (the 4.3 MB
  python sample) a repeat read is a memory hit (~1 µs); for a 548 MB file the
  cache is a small fraction of the working set, so warm ≈ cold.
- **Decode unit** — what one 8 KiB window has to decompress. The profile sets
  it: `max-speed` 4 KiB average chunks (LZ4/STORE), `balanced` 8 MiB zstd-6
  solid group (#637; 64 KiB average chunks before), `max-ratio-fast` 8 MiB
  zstd-19 solid group, `max-ratio` 64 MiB xz solid group (32 MiB until
  2026-12-26), `archive` / `max-ratio-blocks` one 4 MiB
  `precomp-deflate-lw` frame (text-class groups; a `brotli-lw` stream,
  or the precomp deflate-stream transform over `brotli-lw` for frames
  carrying ZIP/GZIP/PNG streams) or 2 MiB `shuffle+zstd` frame
  (weight-class groups) (#658), `max-ratio-seekable` one 4 MiB frame,
  and `web` / `embedded` keep
  small chunk decode units (32 KiB / 16 KiB average chunks; solid groups
  off). A small decode unit is fast to read randomly; a large one buys
  ratio.

## The profile trade-off — gpt2 `model.safetensors` (548,105,171 B / 522.7 MiB)

`limni limn <dataset> img.lim --profile P`, then
`limnifs-bench readbench img.lim --file /model.safetensors --windows 256 --warm-windows 256`.
Shared host, load ~80–100; disk bytes are exact.

| profile | image bytes | ratio | create user CPU | seq read (CPU) | 8 KiB random cold (CPU) | decode unit | create peak RSS |
|---|---:|---:|---:|---:|---:|---|---:|
| max-speed | 512,811,918 | 93.56% | 4.3 s | 653 MB/s (0.80 s CPU) | 72 µs | 4 KiB chunks | 2.45 GB |
| balanced | 498,597,581 | 90.97% | 1.76 s | 1855 MB/s (0.27 s CPU) | 415 µs | 8 MiB zstd-6 group (STORE chunks stay per-chunk) | 2.47 GB |
| max-ratio-fast | 462,019,589 | 84.29% | 12.5 s | 186 MB/s (2.81 s CPU) | 34 ms | 8 MiB zstd-19 group | 2.48 GB |
| max-ratio | 456,858,457 | 83.35% | 212.3 s | ~2 MB/s | 0.64 s (python sample; gpt2 wall 5.76 s) | 32 MiB xz group | 3.46 GB |

The `balanced` row was re-measured 2026-12-30 with the #637 solid-window
profile (8 MiB groups at ZSTD quality 6): the gpt2 weights are mostly
incompressible STORE chunks that stay per-chunk, so the image and create CPU
barely move (91.04% → 90.97%, 1.7 → 1.76 s), while the compressible bands
that now group raise the average cold 8 KiB window from 30 µs to 415 µs CPU.
The other rows predate #637 and use profiles it did not change.

The `max-ratio` row is the weights worst case, measured at the 32 MiB xz
groups that were the default until 2026-12-26: near-incompressible groups
decode at ~2 MB/s on one thread, so a single random 8 KiB read cost 0.6–1 s
of CPU (a 16-window gpt2 run measured 5.76 s wall per window at load ~100;
the python source sample measured 0.64 s CPU per window). Create wall on the
same loaded host was 4.1 / 1.2 / 7.7 / 132.6 s. Since the 64 MiB default the
same reads cost 1.14 s CPU on the python sample and 3.3 s CPU on gpt2
(16 windows), and the image is 456,812,225 B (83.34%).

## Source tree — python corpus (99,829,285 B; file `Python-3.12.0/Misc/svnmap.txt`, 4.3 MB)

| profile | image bytes | ratio | 8 KiB random cold (CPU) | warm |
|---|---:|---:|---:|---:|
| max-speed | 52,460,404 | 52.55% | 9 µs | 2 µs |
| balanced | 24,699,127 | 24.74% | 23.5 ms | 1 µs |
| max-ratio-fast | 23,954,046 | 24.00% | 20.9 ms | 1 µs |
| max-ratio | 20,558,033 | 20.59% | 641 ms | 1 µs |

The 4.3 MB file fits the default 64 MiB drop cache after a sequential pass, so
warm reads are memory hits. The `balanced` row was re-measured 2026-12-30 with
the #637 solid-window profile: the file now lives inside an 8 MiB zstd-6 group
(23.5 ms CPU per cold window, vs 634 µs on the pre-#637 64 KiB chunk path;
`web` keeps that chunk path). The other rows predate #637 and use profiles it
did not change.

## Why seekable frames — `limnifs-bench readcompare`

Monolithic (one codec stream) vs seekable LMSK container on the 19.5 MiB LZ4
fixture, 8 KiB windows:

| metric | monolithic | seekable (LMSK) |
|---|---:|---:|
| first 8 KiB window | 46.7 ms | 0.35 ms |
| cold windowed | 0.2 MB/s | 29.6 MB/s |
| warm windowed | 5687 MB/s | 5173 MB/s |
| sequential extract | 340 MB/s | 766 MB/s |
| frames decoded per window | — | 1.03 |
| image size | 7.57 MB | 7.60 MB |

## Canaries — `limnifs-bench readperf`

Synthetic LZ4 fixture (4 × 8 MiB): sequential extract **2543 MB/s** (gate
≥ 100), warm windowed 8 KiB **7988 MB/s** (gate ≥ 200).

## Frame size on the archive tier — seekable solid groups

`max-ratio` packs text into 64 MiB xz solid groups (32 MiB when the table
below was measured) and emits no seekable containers, so the decode unit — and the cost of a random read — is the
whole group. `defaults.seekable_solid_groups = true` with
`defaults.seekable_frame_bytes = N` emits each group as an LMSK container
of N-byte frames (#477; `limnifs-bench framewrite <tree> --out img.lim
--profile max-ratio --frame-bytes N --solid-groups`). Per-frame
independence costs ratio; in exchange a random read decodes one frame, and
reading one file inside a group decodes only its covering frames. Python
corpus (99,829,285 B), max-ratio, 16 windows on the 4.3 MB
`Misc/svnmap.txt`; CPU time, shared host:

| group framing | image bytes | ratio | create CPU | random 8 KiB (CPU) | seq read of the 4.3 MB file (CPU) |
|---|---:|---:|---:|---:|---:|
| 32 MiB solid (default until 2026-12-26) | 20,558,033 | 20.59% | 52.8 s | 0.79 s | 0.72 s |
| 64 MiB solid (default now) | 20,296,959 | 20.33% | 41–45 s | 1.14 s | 1.06 s |
| 8 MiB frames | 21,055,091 | 21.09% | 54.1 s | 0.19 s | 0.34 s |
| 4 MiB frames | 21,326,747 | 21.36% | 42.8 s | 0.14 s | 0.21 s |
| 2 MiB frames | 21,717,867 | 21.76% | 39.6 s | 0.071 s | 0.18 s |

Every profile keeps the default knobs, so default output is unchanged
(the new writer reproduces the v0.3.91 max-ratio python image
byte-for-byte; since omnizip 0.21.139, #525, the image total is the
same but the xz block header declares the real dictionary property, so
the slabs are a different — same-length — representation). Seekable
groups trade +0.5 to +1.2 pp of ratio for
4–11× cheaper random reads; create is no penalty at 2–4 MiB frames — the
group codec is picked on a frame-sized probe and only the frames are
encoded (#482), and the smaller per-frame dictionary more than offsets the
frame headers. `max-ratio-seekable` is the built-in profile with 4 MiB
frames (#481).

Create CPU after #525 (omnizip 0.21.139): the table's create-CPU column
was measured on the 0.21.135 pin; re-measured on a 10-core arm64 host at
load 53–69, two interleaved runs each, python max-ratio 50.1 s → 47.5 s
CPU and instructions 202.55e9 → 203.42e9 (+0.4%), max-ratio-seekable
38.8 s → 38.2 s and 210.64e9 → 212.57e9 (+0.9%) — the upstream
instruction/cycle win did not reproduce on this target (details and the
single-thread probe are in the
[scorecard](benchmark-scorecard.md#omnizip-lzma-021139-adoption--2026-12-26)).

## Archive-tier bounded random reads — per-class adaptive frames (#658, 2026-12-31)

`max-ratio`'s 64 MiB solid group is the archive tier's whole point and its
random-access penalty: a cold 8 KiB read decodes the whole group — 1.14 s CPU
on the python sample, 3.3 s on gpt2 weights. The frame-size sweep above
shows that no xz frame size meets both of the archive tier's read targets
(≤ 0.3 pp over `max-ratio` and ≤ 50 ms CPU per cold window): LZMA decodes at
~47–56 MB/s on source text and ~18 MB/s on shuffled weights, so a 50 ms
budget caps an xz frame at ~2 MiB (python) / ~1 MiB (gpt2), where the
per-frame LZMA resets cost +1 pp or more; 8 MiB xz frames already decode at
0.17 s CPU and +0.74 pp.

`archive` (and its historical name `max-ratio-blocks`) replaces the xz
frames with **per-class adaptive frames** inside each solid group's LMSK v2
container:

- **text-class** groups (`Text`/`Code`/`Sparse` majority) →
  `precomp-deflate-lw` (0x3A) in 4 MiB frames: a frame that carries
  verified RFC 1951 deflate streams (ZIP/whl entries, GZIP members, PNG
  `IDAT`) is encoded with the `precomp-deflate` (0x36) transform over a
  `brotli-lw` inner stream (its table + skeleton, raw decoded pool and
  metadata pool compressed as three separate `brotli-lw` streams), and
  every other frame is a raw `brotli-lw` (0x38, q11, WBITS 26) stream.
  Brotli's entropy coding is metablock-local, so frame independence is
  nearly free in ratio, and its decoder is ~4× faster than the LZMA
  decoder (omnizip ~180 MB/s vs ~47 MB/s on the python sample). The
  deflate transform matters because `max-ratio`'s group winner on
  python is `precomp-deflate` (the tree embeds PNGs, whl and zip
  archives whose deflate streams are opaque to the ratio codecs): a
  4 MiB frame's `brotli-lw` output matches or beats the `0x36` xz
  payload on those frames while decoding ~4× faster.
- **weight-class** (`Binary`) groups → `shuffle+zstd` (0x0E, the profile's
  zstd-19 reaching the inner stream) in 2 MiB frames. The byte shuffle
  supplies the weight structure and zstd decodes at >500 MB/s; on the gpt2
  groups `shuffle+zstd` is also *smaller* than `max-ratio`'s `shuffle+xz`.
- **LMSK v2** (per-frame BLAKE3 commitments): every ranged frame decode is
  independently verifiable, so the PoR-lite audit (`limni por
  challenge|respond|verify`) works on archive images; the 40-byte footer
  entries cost < 0.01 pp at these frame sizes. An archive image therefore
  needs a reader that knows LMSK v2 (limnifs-core ≥ 0.3.67) — the default
  writer output and `v1_freeze_pin` stay LMSK v1.

### Bounded subset readings (2027-01-01, deflate-aware frames)

`limnifs-bench framewrite` → `readbench` (8 cold windows, cache-bypassed)
on bounded trees — the host's whole-corpus writes are still cut off (see
the [scorecard](benchmark-scorecard.md#deflate-aware-archive-frames--python-ratio-gap-closed--2027-01-01-658)):
after the wave-1 table (which measured `archive` with plain `brotli-lw`
frames throughout and missed python by +1.54 / +1.95 pp), the text-class
frames now use `precomp-deflate-lw` (0x3A, above).

| tree (input B) | profile | image B | ratio | Δ vs max-ratio | create CPU | cold 8 KiB CPU |
|---|---|---:|---:|---:|---:|---:|
| python, 615-file stride sample (10,983,539) | `max-ratio` | 1,969,556 | 17.9319% | — | 17.56 s | 241.3 ms (0 frames) |
| python, 615-file stride sample | `archive` (0x3A / 0x0E, 4 MiB / 2 MiB, v2) | 1,999,393 | 18.2035% | **+0.2717 pp** | 32.44 s | **26.0 ms** (1.00 frames/window) |
| python, largest files (12,523,674) | `max-ratio` | 4,028,533 | 32.1673% | — | 26.84 s | 416.4 ms (0 frames) |
| python, largest files | `archive` | 4,046,241 | 32.3087% | **+0.1414 pp** | 34.38 s | **42.9 ms** (1.00 frames/window) |
| gpt2, 8 MiB slice (8,388,608) | `max-ratio` | 7,182,693 | 85.6244% | — | 5.63 s | 674.3 ms (0 frames) |
| gpt2, 8 MiB slice | `archive` | 7,167,301 | 85.4409% | **−0.1835 pp** | 0.34 s | **7.9 ms** (1.25 frames/window) |

- **Both bounded python trees are inside the ≤ 0.3 pp acceptance**
  (+0.27 pp and +0.14 pp); `gpt2` is still *smaller* than `max-ratio`
  (−0.18 pp bounded; −0.29 pp over the 17 group dumps).
- **Cold 8 KiB on the measured bounded-tree files is ≤ 50 ms CPU**:
  26.0 ms (py-rep `Lib/test/datetimetester.py`), 42.9 ms (py-sub
  `Misc/svnmap.txt`), 7.9 ms (gpt2), vs 241–674 ms for the whole-group
  `max-ratio` reads (9–85× cheaper).
- **Latency limit — deflate-transformed frames.** A frame that carries
  a transformed deflate stream decodes the whole transformed payload
  plus the byte-exact `PCD2` stream rebuild: a cold 8 KiB window in
  the py-rep PNG frame (`Doc/library/base64.rst` slice, the 332 KB PNG
  expands 63× to a 21 MB raster) costs **76.6 ms CPU**, and in the
  py-sub wheel frame (`Doc/data/python3.12.abi`, 308 wheel streams,
  1.03 MB deflate) **158.6 ms CPU**. The ≤ 50 ms budget therefore holds
  for text-class frames (including the files the bounded-tree readbench
  measures) but not for frames that carry a large transformed deflate
  stream; splitting deflate-bearing spans into sub-256 KiB frames (the
  measured 256 KiB wheel frames decode in 29–44 ms) is the follow-up.
- `limni verify --deep` is clean on all six images; two `archive`
  writes of the py-rep tree are byte-identical. `max-ratio-blocks` is
  `archive`'s layout (byte-identical image).

### Group-dump measurements

32 MiB plaintext solid-group dumps from `.scratch/454-xz-dict/groups`
(release build, 2026-12-31; shared host under heavy load — CPU time is the
stable column; a cold window decodes the one frame covering its range).

| input | codec / framing | ratio | Δ vs max-ratio codec | one cold window (decode CPU) |
|---|---|---:|---:|---:|
| python-00 (33,622,491 B) | `xml-xform` mono (max-ratio's pick) | 20.3459% | — | 0.554 s (whole group) |
| python-00 | `brotli-lw` q11 mono (#640, 0.21.158) | 20.3321% | −0.01 pp | — |
| python-00 (8 MiB slice) | `xml-xform` mono | 17.6983% | — | 0.133 s |
| python-00 (8 MiB slice) | `brotli-lw` mono | 18.3496% | +0.65 pp (slice-only) | 0.043 s |
| python-00 (8 MiB slice) | `brotli-lw` 8 MiB frame | 18.3498% | +0.00 pp vs its mono | 46.4 ms |
| python-00 (8 MiB slice) | `brotli-lw` 4 MiB frames | 18.4316% | +0.08 pp vs 8 MiB | 30.6 ms |
| python-00 (8 MiB slice) | `xz` mono / 4 MiB / 2 MiB frames | 18.3977 / 18.7417 / 19.1891% | +0.34 / +0.79 pp | 73 / 34.5 ms |
| python-00 (8 MiB slice) | `xml-xform` 4 MiB frames | 18.0973% | +0.40 pp vs mono | 86.0 ms |
| gpt2, 17 group dumps (548,105,171 B) | `shuffle+zstd`-19 mono | 77.1567% | −0.29 pp vs max-ratio's documented 77.4483% | 0.04 s per group |
| gpt2-00 (33,598,225 B) | `shuffle+zstd`-19 2 MiB / 4 MiB frames | 85.0609% / 85.0492% | −0.04 / −0.05 pp vs mono 85.0974% | 3.7 / 7.0 ms |
| gpt2-00 | `shuffle+xz` mono (max-ratio's pick) | 85.3766% | — | 1.79 s (whole group) |
| gpt2-00 (8 MiB slice) | `shuffle+brotli-lw` mono / 4 MiB frames | 84.2129% / 84.4066% | −1.2 pp vs shuffle+xz | 54 ms (4 MiB) |
| gpt2-00 (8 MiB slice) | `shuffle+zstd` mono / 2 MiB / 4 MiB frames | 85.4168% / 85.4239% / 85.4164% | frames ≈ mono | 2.1 / 5.7 ms |
| gpt2-00 (8 MiB slice) | `shuffle+xz` mono / 2 MiB / 4 MiB frames | 85.6091% / 85.7485% / 85.6519% | — | 114 / 222 ms |

- **Python** — `brotli-lw` mono matches `xml-xform` on the full 33.6 MB
  group (−0.01 pp) but loses ~0.65 pp on the first 8 MiB slice (content is
  transform-friendly there): the frame loss itself is tiny (+0.00 pp at
  8 MiB, +0.08 pp at 4 MiB on the slice), because brotli's context model
  resets per metablock anyway.
- **Update 2027-01-01:** with the #657 byte-exact zlib re-encoder in
  `precomp-deflate` (0x36), `precomp-deflate` mono now beats the recorded
  `xml-xform`/`brotli-lw` figures on these python dumps — python-00
  6,332,313 B (18.8336%), python-01 6,282,629 B (18.6738%), python-02
  4,169,737 B (15.3198%) — so `max-ratio`'s group winner on python is
  `precomp-deflate`. The `xml-xform` / `brotli-lw` rows above remain the
  reference for the frame-size deltas on transform-friendly content
  (they are what `archive`'s per-frame codec would fall back to without
  the deflate transform).
- **gpt2** — `shuffle+zstd`-19 beats `shuffle+xz` on all four groups
  measured directly (gpt2-00/01/08/16: −0.28 / −0.25 / −0.26 / −0.44 pp)
  and across all 17 dumps aggregated (77.1567% vs the documented 77.4483%
  `max-ratio`); 2 MiB frames cost < 0.01 pp against mono and decode in
  3.7 ms. `shuffle+brotli-lw` is ~1.2 pp smaller still (and 4 MiB frames
  decode at 54 ms) but encodes at ~15.7 s CPU per 8 MiB — not chosen.
- **Not chosen** — `shuffle+brotli-lw` as above; per-frame LMSK v2 BLAKE3
  verification adds ~0.5–1.5 ms to a frame decode (hash of the decoded
  frame) and 32 B/frame to the footer, both well inside the budget.

## Picking a profile

- **balanced** (default) — 8 MiB zstd-6 solid group decode unit (#637; one
  group decode per cold random window, ~22 ms CPU on the python sample, most
  weights chunks stay STORE per-chunk at ~0.5 ms): ratio within ~0.2 pp of
  `squashfs-zstd15` on silesia/php and below it on python/linux (silesia
  29.88%, php 11.42%, python 24.74%, linux 13.85%) at fast-tier create CPU.
  Use for mixed source/binary trees; choose `web` or `embedded` when a small
  random-read decode unit matters, or `balanced-solid` for a tighter
  fast-tier ratio (~2× create CPU).
- **max-ratio** — smallest disk, but a random read decodes a 64 MiB xz solid
  group (1.1 s CPU class; 0.6 s at the 32 MiB groups this table was measured
  at). Archive / cold tier: write fast with `balanced` and `limni deepen`
  later, or use `archive` for bounded reads at ~max-ratio size.
- **archive** / **max-ratio-blocks** — the archive tier with bounded random
  reads at `max-ratio` size (#658): text-class groups as 4 MiB
  `precomp-deflate-lw` frames (text frames ~26–43 ms CPU per cold 8 KiB
  read; a frame carrying a large transformed deflate stream costs
  77–159 ms — see the latency limit above), weight-class groups as 2 MiB
  `shuffle+zstd` frames (~4–8 ms CPU, smaller than
  `max-ratio`'s `shuffle+xz`); LMSK v2 containers (per-frame commitments,
  `limni por` works; needs a reader ≥ 0.3.67). Use this for virtual
  filesystems / lazy pull / cold archives with random reads.
- **max-ratio-seekable** — `max-ratio` with solid groups as 4 MiB LMSK v1
  frames (#481): the xz-frame trade point (python 21.36% / 0.14 s at the
  2026-12-28 measurement; now frames transform-codec winners too, #658).
- **max-ratio-fast** — 8 MiB zstd-19 groups, 20–34 ms random reads — in
  between.
- **balanced-solid** — `max-ratio-fast` (ZSTD-19 over 8 MiB solid groups) with
  metadata-xform at xz preset 1: fast-tier solid ratio (php 10.25%, python
  23.80%, linux 12.90%, silesia 28.04%) at ~2× `balanced`'s create CPU.
- **max-speed** — 4 KiB chunks, fastest create, largest image.
- **web** — `balanced` with a smaller decode unit (32 KiB avg chunks,
  4–128 KiB, plus 64 KiB seekable frames; solid groups off, fast chunk
  encoder ZSTD q2 / 40% short-circuit): the serving preset for
  static-site / web-asset trees (fast cold windows, fast create).
- **embedded** — tiny decode footprint for constrained readers (tebiki/tebako
  class): 16 KiB avg chunks (≤ 64 KiB drops), zstd Fastest / LZ4, categorizers
  and dictionaries off, 1 MiB drop cap, 64 KiB frames.

## Remote cold-start — sequential vs parallel prefetch, HTTP/1.1 vs HTTP/2 (#660)

The remote (manifest-only) read path fetches slab bytes over HTTP
range requests. `limnifs-bench remote` (the `remote` feature) measures
cold-start behaviour against local loopback HTTP/1.1 keep-alive and
HTTP/2 (h2c) range servers — no network, bounded data: a synthetic
3 MiB file packed into seekable `LMSK` frames (14 frames over 1 slab).
Each iteration opens a fresh reader (cold caches, fresh locator) and
times `open` → first 8 KiB window (`first_window_ms`,
bytes-on-first-read) → complete file read (`time_to_first_file_ms`).
`--latency-ms` delays every server response to model a WAN round trip.
The HTTP/2 rows use `HttpLocator::with_http2(true)` (features `http2`
/ `http2-tls`, CLI `--http2`): parallel prefetch fetches are
multiplexed as streams over one connection.

| configuration | first-window ms (min) | first-window B / req | to-first-file ms (min) | file bytes / req | connections |
|---|---:|---:|---:|---:|---:|
| `--latency-ms 0` HTTP/1.1 sequential (prefetch off) | 1.30 | 524,288 / 2 | 6.30 | 1,593,495 / 7 | 1 |
| `--latency-ms 0` HTTP/1.1 parallel prefetch, concurrency 4 | 3.01 | 1,593,495 / 7 | 12.42 | 1,593,495 / 7 | 3 |
| `--latency-ms 0` HTTP/2 sequential (prefetch off) | 0.69 | 524,288 / 2 | 3.16 | 1,593,495 / 7 | 1 |
| `--latency-ms 0` HTTP/2 parallel prefetch, concurrency 4 | 1.99 | 1,593,495 / 7 | 12.51 | 1,593,495 / 7 | 1 |
| `--latency-ms 100` HTTP/1.1 sequential (prefetch off) | 207.01 | 524,288 / 2 | 730.68 | 1,593,495 / 7 | 1 |
| `--latency-ms 100` HTTP/1.1 parallel prefetch, concurrency 4 | 420.64 | 1,593,495 / 7 | 456.94 | 1,593,495 / 7 | 3 |
| `--latency-ms 100` HTTP/2 sequential (prefetch off) | 202.96 | 524,288 / 2 | 718.07 | 1,593,495 / 7 | 1 |
| `--latency-ms 100` HTTP/2 parallel prefetch, concurrency 4 | 408.87 | 1,593,495 / 7 | 431.87 | 1,593,495 / 7 | 1 |

Min of 11 fresh-reader iterations on a shared host (the full
min/median tables for both transports and concurrency 1/2/4/8 are in
the scorecard). At a 100 ms simulated RTT, parallel prefetch
(concurrency 4) cuts time-to-first-file from 730.68 ms to 456.94 ms
over HTTP/1.1 (−37%) and to 431.87 ms over HTTP/2 (−41%) at identical
bytes and requests (1,593,495 B / 7) — the readahead is synchronous,
so it trades bytes-on-first-read (524,288 B → the whole slab) and
first-window latency for cache-hot follow-up reads. HTTP/2 does the
same 7 requests as concurrent streams on ONE connection (peak 3
in-flight) instead of 3 HTTP/1.1 keep-alive connections, and is the
fastest row by ~25 ms min / ~48 ms median at RTT. At 0 ms simulated
RTT the transports are at parity (numbers dominated by per-run
scheduling on the shared host) and thread-spawn overhead makes
parallel prefetch slower than sequential; the default stays
prefetch-off on HTTP/1.1.

Full tables and the HTTP/2 limits note are in
[`benchmark-scorecard.md`](benchmark-scorecard.md) ("Remote cold-start
— HTTP/2 multiplexing vs HTTP/1.1 — 2027-01-01 (#660)" and the
HTTP/1.1-tables section before it). The concurrency knob is
`RemoteFetchBudget::prefetch_concurrency` / `--prefetch-concurrency`
(default 4; `1` = sequential), paired with
`remote_prefetch_frames` / `--prefetch-frames` (default 0 = off).
## Recommendation table

| workload | profile | decode unit | cold 8 KiB (CPU) | ratio |
|---|---|---|---:|---|
| general mixed source/binary trees (default) | `balanced` | 8 MiB zstd-6 group | 23.5 ms (python) / 0.4 ms (gpt2 STORE) | python 24.74% |
| smallest archive, sequential reads | `max-ratio` | 64 MiB xz group | 1.1 s (python) / 3.3 s (gpt2) | python 20.14–20.35%, gpt2 77.45% |
| archive / virtual FS / lazy pull, bounded random reads | `archive` (= `max-ratio-blocks`) | 4 MiB `precomp-deflate-lw` frame (text) or 2 MiB `shuffle+zstd` frame (weights) | 26–43 ms (python text frames, bounded) / 77–159 ms (deflate-transformed frames) / 7.9 ms (gpt2) | python +0.27 / +0.14 pp, gpt2 −0.18 pp (bounded trees; −0.29 pp over the 17 gpt2 dumps) |
| xz-frame variant, 4 MiB LMSK v1 frames | `max-ratio-seekable` | 4 MiB frame | ~86 ms (python, xz) / ~222 ms (gpt2, shuffle+xz) | +0.4–1.0 pp vs `max-ratio` |
| static-site / web assets | `web` | 64 KiB zstd frame | ~µs–ms | balanced-class |
| constrained readers (tebiki/tebako) | `embedded` | 64 KiB frames, 16 KiB chunks | ~µs | fast-tier |
| fast create, decent ratio | `max-ratio-fast` / `balanced-solid` | 8 MiB zstd-19 group | 20–34 ms | python 24.0% / 23.8% |

## Reproduce

```sh
cargo build --release -p limni --features tar,sparse-index,xattr
cargo build --release -p limnifs-bench
./target/release/limni limn <dataset> img.lim --profile balanced
./target/release/limnifs-bench readbench img.lim --file /path/in/image --windows 256 --warm-windows 256
./target/release/limnifs-bench framewrite <tree> --out mr-4m/img.lim --profile max-ratio --frame-bytes 4194304 --solid-groups
./target/release/limnifs-bench readbench mr-4m/img.lim --file /path/in/image --windows 16
./target/release/limnifs-bench readcompare
./target/release/limnifs-bench readperf
```
