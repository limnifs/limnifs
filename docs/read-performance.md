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
  2026-12-26), and `web` / `embedded` keep small chunk decode units
  (32 KiB / 16 KiB average chunks; solid groups off). A small decode unit is
  fast to read randomly; a large one buys ratio.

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
  later, or use `archive` / `max-ratio-seekable` for bounded reads.
- **max-ratio-seekable** — `max-ratio` with solid groups as 4 MiB LMSK frames
  (#481): python 21.36% / 0.14 s random 8 KiB, between max-ratio-fast and
  max-ratio (table above).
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
- **archive** — the archive tier: `max-ratio-seekable` (smallest output with
  bounded random reads, 4 MiB frames).
- **embedded** — tiny decode footprint for constrained readers (tebiki/tebako
  class): 16 KiB avg chunks (≤ 64 KiB drops), zstd Fastest / LZ4, categorizers
  and dictionaries off, 1 MiB drop cap, 64 KiB frames.

## Remote cold-start — sequential vs parallel prefetch (#660)

The remote (manifest-only) read path fetches slab bytes over HTTP/1.1
range requests. `limnifs-bench remote` (the `remote` feature) measures
cold-start behaviour against a local loopback HTTP/1.1 range server —
no network, bounded data: a synthetic 3 MiB file packed into seekable
`LMSK` frames (12 frames over 1 slab). Each iteration opens a fresh
reader (cold caches) and times `open` → first 8 KiB window
(`first_window_ms`, bytes-on-first-read) → complete file read
(`time_to_first_file_ms`). `--latency-ms` delays every server response
to model a WAN round trip.

| configuration | first-window ms (min) | first-window B / req | to-first-file ms (min) | file bytes / req |
|---|---:|---:|---:|---:|
| `--latency-ms 0` sequential (prefetch off) | 1.67 | 524,288 / 2 | 4.97 | 1,593,495 / 7 |
| `--latency-ms 0` parallel prefetch, concurrency 4 | 3.46 | 1,593,495 / 7 | 20.93 | 1,593,495 / 7 |
| `--latency-ms 100` sequential (prefetch off) | 211.88 | 524,288 / 2 | 747.56 | 1,593,495 / 7 |
| `--latency-ms 100` parallel prefetch, concurrency 4 | 428.90 | 1,593,495 / 7 | 475.06 | 1,593,495 / 7 |

Min of 11 fresh-reader iterations on a shared host (load ~180–240; the
full min/median tables for concurrency 1/2/4/8 are in the scorecard).
At a 100 ms simulated RTT, parallel prefetch (concurrency 4) cuts
time-to-first-file from 747.56 ms to 475.06 ms (−36%) at identical
bytes and requests (1,593,495 B / 7) — the readahead is synchronous, so
it trades bytes-on-first-read (524,288 B → the whole slab) and
first-window latency for cache-hot follow-up reads. At 0 ms simulated
RTT the thread-spawn overhead makes parallel prefetch slower; the
default stays prefetch-off.

Full table (concurrency 1/2/4/8, `--json` stats) and the HTTP/2
deferral note are in
[`benchmark-scorecard.md`](benchmark-scorecard.md) ("Remote cold-start
— parallel ranged fetch, HTTP/1.1 vs HTTP/2 deferral", 2027-01-01).
The concurrency knob is `RemoteFetchBudget::prefetch_concurrency` /
`--prefetch-concurrency` (default 4; `1` = sequential), paired with
`remote_prefetch_frames` / `--prefetch-frames` (default 0 = off).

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
