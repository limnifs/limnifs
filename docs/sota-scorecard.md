# SOTA scorecard — 2026-12-14

Measured, not asserted: LimniFS against the formats a user would actually
choose between, on every dataset in the benchmark catalog, with the strong
settings each competitor ships. This document is the baseline for the
2027 program; the nightly job (`.github/workflows/sota-scorecard.yml`)
re-measures the synthetic half and fails on regression.

## Method

| | |
|---|---|
| Engine | `main` @ `a7a9fea` (v0.3.64 + #340 bounded whole-file baseline & honored `metadata_quality`, #341 harness) |
| Machine | macOS 14, arm64 (Apple Silicon), shared dev machine |
| Tooling | squashfs-tools (zstd), xz 5.8.4, zstd 1.6.0, erofs-utils 1.9.4 (lz4hc), DwarFS (`-l6`) |
| Iterations | 1 per measurement — **ratios are exact and reproducible; timings are single-shot and informational** (use CI perf gates for timing authority) |
| LimniFS profiles | max-speed, balanced, max-ratio-fast, max-ratio, competitive |
| Command | `limnifs-bench run --all --iterations 1 --profile max-speed,balanced,max-ratio-fast,max-ratio,competitive` |
| Raw run | [`benchmarks/sota/2026-12-14-macos-arm64.json`](../benchmarks/sota/2026-12-14-macos-arm64.json) |

The previous comparative record was 2026-08-27 (v0.3.9 era, four competitors,
squashfs at zstd-1 only, DwarFS extract non-functional). Everything below
supersedes it.

## Compression ratio (%, lower is better)

Best LimniFS profile vs best competitor per row; **bold** marks the
column minimum.

| Dataset | In (MB) | max-speed | balanced | max-ratio-fast | max-ratio | competitive | erofs (lz4hc) | squashfs (zstd-1) | tar+zstd-1 | dwarfs -l6 | squashfs-zstd15 | tar+xz-6 | Best LF | Best ext | Δ (pp) | Verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| php | 140.0 | 26.66 | 19.48 | 16.50 | 13.03 | 20.41 | 39.94 | 14.41 | 14.53 | 9.23 | 11.26 | **8.80** | 13.03 | 8.80 | +4.23 | GAP |
| python | 95.2 | 53.53 | 36.79 | 31.58 | 27.61 | 38.27 | 54.16 | 29.44 | 28.58 | 21.22 | 25.00 | **20.67** | 27.61 | 20.67 | +6.94 | GAP |
| linux | 1328.6 | 35.42 | 26.12 | 22.76 | 17.60 | 27.80 | 45.29 | 18.49 | 17.25 | 11.37 | 14.51 | **10.35** | 17.60 | 10.35 | +7.26 | GAP |
| gpt2 | 522.7 | 93.78 | 91.63 | 91.34 | 91.30 | 91.95 | 90.91 | 84.28 | 84.27 | 84.31 | 84.37 | **83.69** | 91.30 | 83.69 | +7.60 | GAP |
| whisper-tiny | 144.1 | 102.81 | 98.14 | 63.50 | 48.89 | 98.64 | 84.97 | 63.41 | 64.08 | 50.57 | 57.72 | **45.27** | 48.89 | 45.27 | +3.63 | GAP |
| resnet50 | 97.4 | 103.41 | 100.77 | 100.18 | 100.18 | 101.18 | 100.01 | 92.91 | 92.89 | 92.95 | 93.00 | **92.51** | 100.18 | 92.51 | +7.67 | GAP |
| taxi-csv | 359.3 | 43.32 | 33.77 | 20.14 | 12.04 | 34.83 | 23.73 | 20.50 | 19.17 | 12.33 | 15.90 | **11.98** | 12.04 | 11.98 | +0.06 | WIN |
| csv-synthetic | 20.3 | 44.37 | 34.65 | 15.18 | **0.04** | 36.53 | 30.27 | 16.35 | 4.79 | 3.59 | 15.89 | 2.43 | 0.04 | 2.43 | -2.40 | WIN |
| fits-synthetic | 47.7 | 93.20 | 90.72 | 80.33 | 32.09 | 90.94 | 86.01 | 90.18 | 85.69 | 46.29 | 48.31 | **29.47** | 32.09 | 29.47 | +2.62 | GAP |
| wav-synthetic | 23.8 | 85.00 | 100.13 | 100.04 | 1.15 | 100.14 | 0.66 | 3.39 | **0.03** | 0.10 | 3.39 | 0.03 | 1.15 | 0.03 | +1.12 | GAP |
| tiny-files | 0.9 | 136.68 | 46.08 | 83.88 | 41.57 | 46.08 | 471.50 | 43.24 | 47.58 | 53.43 | **34.59** | 38.17 | 41.57 | 34.59 | +6.98 | GAP |
| zeros | 100.0 | 0.06 | 0.00 | 0.00 | **0.00** | 0.00 | 0.55 | 0.00 | 0.00 | 0.04 | 0.00 | 0.02 | 0.00 | 0.00 | -0.00 | WIN |
| random | 100.0 | 103.05 | 100.69 | 100.18 | 100.18 | 101.05 | 100.02 | 100.00 | 100.00 | **100.00** | 100.00 | 100.01 | 100.18 | 100.00 | +0.18 | WIN |
| repetitive | 102.2 | 0.09 | 0.02 | 0.05 | 0.01 | 0.02 | 0.54 | 0.05 | **0.01** | 0.06 | 0.05 | 0.02 | 0.01 | 0.01 | +0.00 | tie |

## Create throughput (MB/s)

| Dataset | max-speed | balanced | max-ratio-fast | max-ratio | competitive | erofs (lz4hc) | squashfs (zstd-1) | tar+zstd-1 | dwarfs -l6 | squashfs-zstd15 | tar+xz-6 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| php | 79 | 54 | 57 | 3 | 54 | 94 | 167 | 70 | 6 | 50 | 12 |
| python | 253 | 75 | 91 | 3 | 96 | 171 | 348 | 132 | 3 | 25 | 4 |
| linux | 229 | 124 | 126 | 4 | 128 | 135 | 262 | 81 | 9 | 34 | 14 |
| gpt2 | 445 | 778 | 771 | 48 | 686 | 186 | 1471 | 391 | 29 | 122 | 12 |
| whisper-tiny | 358 | 497 | 108 | 3 | 271 | 293 | 1013 | 215 | 3 | 40 | 3 |
| resnet50 | 457 | 528 | 630 | 420 | 464 | 170 | 619 | 284 | 21 | 109 | 6 |
| taxi-csv | 509 | 474 | 149 | 3 | 315 | 87 | 1160 | 374 | 6 | 25 | 8 |
| csv-synthetic | 394 | 95 | 135 | 31 | 284 | 58 | 794 | 727 | 0 | 38 | 1 |
| fits-synthetic | 273 | 231 | 94 | 27 | 195 | 67 | 708 | 281 | 7 | 57 | 6 |
| wav-synthetic | 415 | 437 | 281 | 489 | 546 | 1024 | 673 | 392 | 139 | 576 | 67 |
| tiny-files | 0 | 0 | 0 | 0 | 1 | 0 | 1 | 0 | 0 | 1 | 0 |
| zeros | 1107 | 1445 | 2243 | 348 | 1883 | 4524 | 1799 | 1114 | 162 | 2248 | 214 |
| random | 488 | 467 | 753 | 730 | 465 | 19 | 1131 | 331 | 15 | 96 | 4 |
| repetitive | 831 | 2107 | 1974 | 31 | 1635 | 2776 | 2863 | 800 | 147 | 2201 | 232 |

## Extract throughput (MB/s)

| Dataset | max-speed | balanced | max-ratio-fast | max-ratio | competitive | erofs (lz4hc) | squashfs (zstd-1) | tar+zstd-1 | dwarfs -l6 | squashfs-zstd15 | tar+xz-6 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| php | 56 | 55 | 49 | 37 | 55 | 39 | 46 | 38 | 42 | 66 | 39 |
| python | 153 | 141 | 154 | 52 | 130 | 118 | 203 | 82 | 111 | 175 | 72 |
| linux | 30 | 38 | 36 | 26 | 34 | 78 | 135 | 77 | 91 | 116 | 76 |
| gpt2 | 498 | 537 | 830 | 98 | 535 | 1041 | 1283 | 485 | 622 | 1733 | 97 |
| whisper-tiny | 487 | 540 | 79 | 2 | 386 | 568 | 677 | 346 | 675 | 1043 | 116 |
| resnet50 | 623 | 602 | 1002 | 891 | 721 | 1162 | 1149 | 409 | 675 | 1206 | 56 |
| taxi-csv | 254 | 249 | 186 | 17 | 150 | 761 | 1175 | 484 | 944 | 622 | 407 |
| csv-synthetic | 328 | 289 | 185 | 97 | 236 | 1108 | 920 | 672 | 401 | 794 | 210 |
| fits-synthetic | 271 | 322 | 55 | 82 | 322 | 527 | 481 | 267 | 352 | 877 | 58 |
| wav-synthetic | 725 | 543 | 468 | 271 | 286 | 263 | 182 | 215 | 243 | 370 | 117 |
| tiny-files | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| zeros | 400 | 438 | 415 | 8 | 422 | 1224 | 1657 | 643 | 559 | 1516 | 59 |
| random | 511 | 629 | 882 | 808 | 528 | 1212 | 1166 | 574 | 1017 | 1588 | 192 |
| repetitive | 434 | 483 | 624 | 385 | 550 | 1303 | 1382 | 759 | 480 | 1079 | 410 |


## Findings — what this measured

### Where we hold or win

- **csv-synthetic: 0.04% vs 2.43% (tar+xz-6)** — the csv-xform typed transform
  (#334) is ~60× smaller than the best competitor. SOTA.
- **zeros / repetitive / random** — parity: best-in-class on maximally
  compressible inputs, +0.18 pp worst-case overhead on incompressible data.

### Ratio gaps (best LimniFS profile vs best competitor)

1. **Source trees, −4 to −7 pp** (php 13.03 vs 8.80, python 27.61 vs 20.67,
   linux 17.60 vs 10.35): the winners are `tar+xz-6` and `dwarfs -l6`. LZMA
   is absent from our tournament; our text class caps at Brotli q11 /
   ZSTD-19 / PPMd. The single largest ratio lever in the program.
2. **Model weights, −3.6 to −7.7 pp** (gpt2 91.30 vs 83.69, resnet50 100.18
   vs 92.51, whisper-tiny 48.89 vs 45.27): same cause on the binary class —
   xz's 64 MiB window finds cross-block repetition our 16 KiB chunks cannot.
3. **fits-synthetic, −2.6 pp** (32.09 vs 29.47): the sawtooth-ramp pixels
   need the byte-plane transform (num-xform, N2), not generic entropy.
4. **wav-synthetic: stored raw in balanced/max-speed (100.1%)** — PCM WAV
   has no magic signature, so its 16 KiB chunks fall through the entropy
   heuristic to incompressible→STORE, and the FLAC whole-file route is
   gated behind `max_drop_size: 0` (max-ratio only), where it reaches
   1.15% vs 0.03% for solid zstd on this degenerate sine.
5. **taxi-csv: tie at max-ratio (12.04 vs 11.98) but −16 pp in the fast
   tiers** (balanced 33.77 vs squashfs-zstd15 15.90): csv-xform is capped
   to whole-file drops, i.e. to `max-ratio` only.
6. **tiny-files, −7.0 pp at max-ratio (41.57 vs 34.59)**: with honest
   fidelity — we store nanosecond mtime/atime/ctime per file (high
   entropy), squashfs keeps second-resolution stamps. The remaining gap is
   structural; see the fidelity note below.
7. **max-speed explodes on tiny-files: 136.7%** — the metadata blob
   compressed with LZ4-q1 is larger than the input's entire logical size.
   Metadata needs a floor codec even in the fastest profile.

### Speed gaps

- **Create, fast tier**: `balanced` loses 2–5× to the zstd-1 tier on
  larger inputs (python 75 vs 348 MB/s, gpt2 778 vs 1471, taxi 474 vs
  1160) and beats the zstd-15 tier everywhere (php 54 vs 50, python 75
  vs 25, linux 124 vs 34, gpt2 778 vs 122).
- **The competitive squeeze is zstd-15, not zstd-1**: on php,
  `squashfs-zstd15` reaches 11.26% at 50 MB/s — a better ratio than
  `max-ratio-fast` (16.50% at 57 MB/s) and close to `max-ratio` (13.03%)
  at 17× its speed. Long-range matching over large solid blocks is what
  our 16–64 KiB chunk pipeline lacks.
- **Create, ratio tier**: `max-ratio` runs 3–31 MB/s on the real corpora
  (489 MB/s on the FLAC-routed WAV). The archive tier needs a wall-clock
  budget review once xz joins the tournament.
- **Extract, small-file trees**: linux extract 38 MB/s vs unsquashfs 135
  (3.5×). Per-file costs (create/chmod/utimes + per-file decode dispatch)
  dominate an 80k-file tree.

### Fidelity note

On tiny-files, the competitors compress less because they keep less:
second-resolution timestamps only. A fair comparison on equal fidelity has
no squashfs row — the honest statement is that we pay ~6 bytes/file for
nanosecond-precision mtime/atime/ctime that squashfs cannot represent.

## Program (from this baseline)

| # | Work item | Target | Tracked |
|---|---|---|---|
| 1 | LZMA/xz codec into the text+binary tournament (ratio tiers) | linux 17.60 → ≤ 12.0, gpt2 91.30 → ≤ 85.0 | N4 |
| 2 | csv-xform for large files (block-segmented, seekable frames) in every profile | taxi balanced 33.77 → ≤ 16.0 | N2 |
| 3 | num-xform byte-plane transform for FITS/numeric arrays | fits 32.09 → ≤ 25.0 | N2 |
| 4 | WAV: typed routing before the entropy heuristic + reach FLAC outside max-ratio | wav balanced 100.1 → ≤ 5.0 | N2 |
| 5 | Metadata floor codec in speed profiles (never expandable) | tiny-files max-speed 136.7 → ≤ 50.0 | N3 |
| 6 | Extract fast path for many-small-files trees | linux 38 → ≥ 90 MB/s | N3/N4 |
| 7 | Archive-tier create wall-clock budget | max-ratio ≥ 10 MB/s floor | N4 |

## Re-measurement cadence

- **Nightly** (`.github/workflows/sota-scorecard.yml`): synthetic datasets
  on CI, ratios gated against [`benchmarks/sota-baselines.toml`](../benchmarks/sota-baselines.toml).
- **Weekly**: real corpora (php, python, gpt2, whisper-tiny, resnet50,
  taxi-csv), informational, archived as artifacts.
- **Manual**: after any format or codec change, re-run the full suite
  locally and update this document plus the baselines.
