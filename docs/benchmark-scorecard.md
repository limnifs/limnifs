# Benchmark scorecard — 2026-12-14

Measured, not asserted: LimniFS against the formats a user would actually
choose between, on every dataset in the benchmark catalog, with the strong
settings each competitor ships. This document is the baseline for the
2027 program; the nightly job (`.github/workflows/benchmark-scorecard.yml`)
re-measures the synthetic half and fails on regression.

## Current snapshot — v0.3.88 final merged state (2026-12-22)

Best LimniFS profile (`max-ratio`) vs the best competitor per dataset,
`limni limn --profile max-ratio`, accounting = manifest + slabs +
metadata sidecar, `limni verify --deep` clean on all 14 images. This is
the merged state after the #440–#454 waves (v0.3.87–v0.3.88; v0.3.89 is
a compatibility release only, #457). The dated sections below are the
measurement log.

| Dataset | max-ratio | Best competitor | Tool | Verdict |
|---|---:|---:|---|---|
| php | 8.5370% | 8.80% | tar+xz-6 | WIN |
| python | 20.5932% | 20.67% | tar+xz-6 | WIN |
| linux | 9.9708% | 10.35% | tar+xz-6 | WIN |
| gpt2 | 83.3523% | 83.69% | tar+xz-6 | WIN |
| whisper-tiny | 45.1627% | 45.27% | tar+xz-6 | WIN |
| resnet50 | 92.3061% | 92.51% | tar+xz-6 | WIN |
| taxi-csv | 11.7230% | 11.98% | tar+xz-6 | WIN |
| csv-synthetic | 0.0213% | 2.43% | tar+xz-6 | WIN |
| fits-synthetic | 25.3429% | 29.47% | tar+xz-6 | WIN |
| wav-synthetic | 0.0221% | 0.03% | tar+zstd-1 | WIN |
| tiny-files | 13.7341% | 34.59% | squashfs-zstd15 | WIN |
| zeros | 0.0006% | 0.00% | every tool | tie |
| random | 100.0026% | 100.00% | squashfs | within 0.003 pp |
| repetitive | 0.0023% | 0.01% | tar+zstd-1 | WIN |

## Engine 0.4.9 measurements — latest per corpus (2026-12-30)

> The v0.3.88 snapshot above is kept as the historical baseline. Later
> profile work (`max-ratio-ultra`, `max-ratio-blocks`,
> `max-ratio-seekable`, `balanced-solid`, `web`, `archive`, `embedded`)
> and the v0.4.5–v0.4.9 codec/transform work moved `max-ratio` on every
> large corpus. The rows below are the latest exact `max-ratio` numbers
> recorded in the dated sections of this document (each row cites its
> source section); they are not one same-day re-run.

| Dataset | max-ratio (0.4.9) | Source section | Notes |
|---|---:|---|---|
| php | 8.3726% | #557 warm-start (2026-12-29) | 12,294,933 B over 146,847,088 B |
| python | 20.1440% | #557 warm-start (2026-12-29) | 20,109,609 B over 99,829,285 B |
| enwik9 | 20.9589% | #557 warm-start (2026-12-29) | 209,588,658 B over 1,000,000,000 B; ahead of `7z -mx9` 21.0644% and `xz -9e` 21.3370% |
| silesia | 22.6421% | #614 precomp-deflate v2 (2026-12-30) | 47,987,419 B over 211,938,580 B; `verify --deep` clean after #624 (v0.4.8) |
| gpt2 | 77.4483% | shuffle+xz (2026-12-28) | 424,497,913 B over 548,105,171 B |
| whisper-tiny | 43.0074% | shuffle+xz (2026-12-28) | 64,967,661 B over 151,061,672 B |
| resnet50 | 85.1062% | shuffle+xz (2026-12-28) | 86,942,695 B over 102,157,946 B |
| linux | 9.9167% | xml-xform (2026-12-28) | 134,222,553 B over 1,353,499,897 B regular-file bytes (symlink-target denominator correction in that section) |

Strong-reference context (competitor matrix 2026-12-28: tar stream fed
to the strongest same-class tool): reference brotli 1.2.1 `-q 11
--large_window=30` still leads on text (enwik9 19.9103%, linux 9.6155%,
python 19.8659%, php 8.2849%), and `7z -mx9 -md=256m` leads python
(19.9454%). Silesia and gpt2 are led by `max-ratio`.

## Method

| | |
|---|---|
| Engine | `main` @ `a7a9fea` (v0.3.64 + #340 bounded whole-file baseline & honored `metadata_quality`, #341 harness) |
| Machine | macOS 14, arm64 (Apple Silicon), shared dev machine |
| Tooling | squashfs-tools (zstd), xz 5.8.4, zstd 1.6.0, erofs-utils 1.9.4 (lz4hc), DwarFS (`-l6`) |
| Iterations | 1 per measurement — **ratios are exact and reproducible; timings are single-shot and informational** (use CI perf gates for timing authority) |
| LimniFS profiles | max-speed, balanced, max-ratio-fast, max-ratio, competitive |
| Command | `limnifs-bench run --all --iterations 1 --profile max-speed,balanced,max-ratio-fast,max-ratio,competitive` |
| Raw run | [`benchmarks/scorecard/2026-12-14-macos-arm64.json`](../benchmarks/scorecard/2026-12-14-macos-arm64.json) |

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
  (#334) is ~60× smaller than the best competitor.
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

| # | Work item | Target | Status (2026-12-14 evening) |
|---|---|---|---|
| 1 | LZMA/xz codec into the text+binary tournament (ratio tiers) | linux ≤ 12.0, gpt2 ≤ 85.0 | **Done** — php 9.83%, linux 11.62% (#352/#355), gpt2 83.68% (2026-12-17 weight-classifier band) |
| 2 | csv-xform for large files (row-aligned segments) in every profile | taxi balanced ≤ 16.0 | **Done** — taxi balanced 19.82 (from 33.77), csv-synthetic 0.04 |
| 3 | num-xform byte-plane transform for FITS/numeric arrays | fits ≤ 25.0 | **Done** — fits 25.34%, beats tar+xz-6 29.47% (2026-12-15 section) |
| 4 | WAV: typed routing + reach FLAC outside max-ratio | wav balanced ≤ 5.0 | **Done** — balanced 0.12 (from 100.13) |
| 5 | Metadata floor codec in speed profiles | tiny-files max-speed ≤ 50.0 | **Done** — 46.08 (from 136.68) |
| 6 | Extract fast path for many-small-files trees | linux ≥ 90 MB/s | **Done** — 153 MB/s (from 38) |
| 7 | Archive-tier create wall-clock budget | max-ratio ≥ 10 MB/s floor | **Done** — php 19.77 MB/s, linux 11.55 MB/s (post-#355 section) |

## Re-measurement cadence

- **Nightly** (`.github/workflows/benchmark-scorecard.yml`): synthetic datasets
  on CI, ratios gated against [`benchmarks/scorecard-baselines.toml`](../benchmarks/scorecard-baselines.toml).
- **Weekly**: real corpora (php, python, gpt2, whisper-tiny, resnet50,
  taxi-csv), informational, archived as artifacts.
- **Manual**: after any format or codec change, re-run the full suite
  locally and update this document plus the baselines.

## Re-measurement — 2026-12-14 (engine after #340–#346)

Same machine, same command, same competitors; engine at `main` @ `74a463c`
(csv-xform segmentation + whole-file routing + ZSTD self-check, xz in the
ratio tournaments, ZSTD metadata floor, indexed live-tree walk). Raw run:
[`benchmarks/scorecard/2026-12-14b-macos-arm64.json`](../benchmarks/scorecard/2026-12-14b-macos-arm64.json).

### LimniFS ratio (%), morning → evening, per profile

| Dataset | max-speed | balanced | max-ratio-fast | max-ratio | competitive |
|---|---|---|---|---|---|
| php | 26.66 → **25.07** ▼ | 19.48 → **19.46** ▼ | 16.50 → **15.03** ▼ | 13.03 → **11.97** ▼ | 20.41 → **20.39** ▼ |
| python | 53.53 → **52.82** ▼ | 36.79 → **36.84** ▲ | 31.58 → **28.49** ▼ | 27.61 → **26.80** ▼ | 38.27 → **38.29** ▲ |
| linux | 35.42 → **34.50** ▼ | 26.12 | 22.76 → **20.34** ▼ | 17.60 → **16.63** ▼ | 27.80 → **27.76** ▼ |
| gpt2 | 93.78 → **93.56** ▼ | 91.63 | 91.34 | 91.30 → **91.31** ▲ | 91.95 |
| whisper-tiny | 102.81 → **102.56** ▼ | 98.14 | 63.50 → **49.56** ▼ | 48.89 → **45.59** ▼ | 98.64 → **98.80** ▲ |
| resnet50 | 103.41 → **103.19** ▼ | 100.77 | 100.18 | 100.18 → **100.10** ▼ | 101.18 |
| taxi-csv | 43.32 → **43.15** ▼ | 33.77 → **19.82** ▼ | 20.14 → **19.82** ▼ | 12.04 → **15.13** ▲ | 34.83 → **19.82** ▼ |
| csv-synthetic | 44.37 → **44.24** ▼ | 34.65 → **0.07** ▼ | 15.18 → **0.07** ▼ | 0.04 → **0.02** ▼ | 36.53 → **0.07** ▼ |
| fits-synthetic | 93.20 → **92.96** ▼ | 90.72 → **32.09** ▼ | 80.33 → **32.09** ▼ | 32.09 | 90.94 → **32.09** ▼ |
| wav-synthetic | 85.00 → **84.92** ▼ | 100.13 → **1.71** ▼ | 100.04 → **1.71** ▼ | 1.15 → **0.12** ▼ | 100.14 → **1.71** ▼ |
| tiny-files | 136.68 → **46.08** ▼ | 46.08 | 83.88 | 41.57 | 46.08 |
| zeros | 0.06 → **0.01** ▼ | 0.00 | 0.00 | 0.00 | 0.00 |
| random | 103.05 → **102.79** ▼ | 100.69 | 100.18 | 100.18 → **100.13** ▼ | 101.05 |
| repetitive | 0.09 → **0.03** ▼ | 0.02 | 0.05 | 0.01 | 0.02 |

### Verdicts against the field (best LimniFS profile vs best competitor)

| Dataset | Best LF before | Best LF now | Best competitor | Δ now | Verdict |
|---|---:|---:|---:|---:|---|
| php | 13.03 | **11.97** | 8.80 | +3.17 | GAP +3.2 pp |
| python | 27.61 | **26.80** | 20.67 | +6.13 | GAP +6.1 pp |
| linux | 17.60 | **16.63** | 10.35 | +6.29 | GAP +6.3 pp |
| gpt2 | 91.30 | **91.31** | 83.69 | +7.61 | GAP +7.6 pp |
| whisper-tiny | 48.89 | **45.59** | 45.27 | +0.32 | WIN |
| resnet50 | 100.18 | **100.10** | 92.51 | +7.59 | GAP +7.6 pp |
| taxi-csv | 12.04 | **15.13** | 11.98 | +3.16 | GAP +3.2 pp |
| csv-synthetic | 0.04 | **0.02** | 2.43 | -2.41 | WIN |
| fits-synthetic | 32.09 | **32.09** | 29.47 | +2.62 | GAP +2.6 pp |
| wav-synthetic | 1.15 | **0.12** | 0.03 | +0.09 | tie |
| tiny-files | 41.57 | **41.57** | 34.59 | +6.98 | GAP +7.0 pp |
| zeros | 0.00 | **0.00** | 0.00 | -0.00 | WIN |
| random | 100.18 | **100.13** | 100.00 | +0.13 | WIN |
| repetitive | 0.01 | **0.01** | 0.01 | +0.00 | tie |

### Extract (MB/s, `balanced`)

| Dataset | before | after | unsquashfs |
|---|---:|---:|---:|
| php | 55 | **83** | 71 |
| python | 141 | **194** | 178 |
| linux | 38 | **153** | 133 |
| gpt2 | 537 | **706** | 1893 |
| whisper-tiny | 540 | **625** | 1342 |
| resnet50 | 602 | **678** | 1446 |
| taxi-csv | 249 | **64** | 1675 |
| csv-synthetic | 289 | **85** | 1157 |
| fits-synthetic | 322 | **153** | 900 |
| wav-synthetic | 543 | **381** | 796 |
| tiny-files | 0 | **0** | 0 |
| zeros | 438 | **190** | 1285 |
| random | 629 | **713** | 2117 |
| repetitive | 483 | **749** | 1286 |

### What moved, and what the measurement itself caught

- **csv-synthetic 34.65% → 0.04% (`balanced`)** and **taxi-csv 33.77% → 19.82%**: the typed CSV
  transform now reaches large files in every profile via row-aligned 4 MiB segment drops.
  `max-ratio` on taxi moves 12.04% → 15.13% by design: 360 bounded decode units instead of
  one 359 MB drop.
- **wav-synthetic 100.13% → 0.12% (`balanced`)**, **fits-synthetic 90.72% → 33.6%**: whole-file
  codecs (FLAC, RICEPP) had been silently discarded over the drop cap in every capped profile.
- **tiny-files at `max-speed` 136.68% → 46.08%**: ZSTD metadata floor for the speed profiles.
- **Source trees (`max-ratio`)**: php 13.03 → 11.97, linux 17.60 → 16.63, python 27.61 → 26.80
  with xz in the tournament. **whisper-tiny is now a WIN** (48.89 → 45.59 vs tar+xz-6 45.27).
- **linux extract 38 → 151 MB/s** (`balanced`): the live-tree walk indexed its metadata lookups
  (was quadratic, with a BLAKE3 re-hash per directory lookup).
- **Unchanged, by cause**: gpt2/resnet50 (long-range redundancy beyond chunk size), fits vs xz
  (byte-plane transform still to do), source trees vs `tar+xz-6` (single-stream 8 MiB windows).
- **Extract trade-offs on typed-transform datasets**: taxi-csv 249 → 64 MB/s and csv-synthetic
  289 → 85 MB/s under `balanced` — csv-xform decode reconstructs every cell (`to_string` per
  value, ~70 M cells for the taxi corpus); fits 322 → 153 (RICEPP), wav 543 → 381 (whole-file).
  Decode-side csv-xform is the next ratio-tier speed item. Single-shot timings (iterations = 1)
  carry noise — the `zeros` 438 → 190 swing is not attributable to any code path change.

**Measurement note.** CLI-pack sizes quoted during development (e.g. "php 9.73%") summed the
manifest and `slab-*` files only and omitted the external metadata sidecar; every number in this
document comes from `limnifs-bench`, which counts manifest + slabs + sidecar.


## Re-measurement — 2026-12-15 (post-#353–#358)

The transform/budget wave: `num-xform` codec `0x27` for FITS, the csv-xform
decode fast path, and the archive-tier create budget (#355). Same machine and
harness command; the host was shared with parallel cargo builds during
measurement, so the create timings below are ranges across runs (±30%).

### Rows that moved

| Measure | 2026-12-14 | 2026-12-15 | Note |
|---|---:|---:|---|
| fits-synthetic, `max-ratio` | 32.09% | **25.34%** | num-xform NXF1 byte/nibble-plane transform — beats tar+xz-6 (29.47%) by 4.1 pp: **WIN** |
| taxi-csv extract, `balanced` | 64 MB/s | **395 MiB/s** | csv-xform flat-column decode + batched parallel extract |
| php, `max-ratio` ratio | 11.97% | **12.0%** | tournament `{zstd-19, xz}`, xz preset 4 (+0.2 pp end-to-end) |
| php, `max-ratio` create | 67.8 s (2.3 MB/s) | **31.9–36.3 s (~4.4 MB/s)** | #355 budget, ~2× |
| linux, `max-ratio` ratio | 16.63% | **16.7%** | +0.2 pp end-to-end |
| linux, `max-ratio` create | 620.3 s (2.5 MB/s) | **335–389 s (~3.6–4.2 MB/s)** | ~1.6–1.85× |
| gpt2, `max-ratio` | 91.31% / — | 91.3% / 3.7 s | tournament cut measured 0.00 pp on gpt2 |

### Findings

- **fits-synthetic is a WIN.** num-xform's measured 25.34% sits ~0.3 pp above
  the corpus's information floor (the generator XORs 4 noise bits into each
  16-bit sample — exactly 25% of raw bits); RICEPP stays in competition and
  the best structural codec wins per file.
- **Archive-tier create ~2× faster at +0.5/+0.7 pp** (within the 1 pp budget):
  the max-ratio tournament is `{zstd-19, xz}`; lz4, lz4-hc, brotli, ppmd7 and
  bzip2 were probe-measured never-winners on php/linux/gpt2 text chunks. Two
  serial bottlenecks were also found and fixed: ppmd7's 256 MB arena
  allocation per call (dominant kernel sys-time source; filed
  omnizip/omnizip-rs#784) and the producer thread serially reading every
  inline-sized file (parallel prefetch; pipeline 28.2 → 18.2 s on php).
  bzip2's BWT is a comparison sort (~8–10× reference; #785) and the lzma
  encoder has no dict_size setter (#786).
- **The ≥10 MB/s create floor (#355) is not yet met** on either corpus — the
  remaining per-chunk cost is in omnizip encoder internals (zstd-19 context
  reuse, xz dictionary sizing). The issue is open with the analysis.
- **Long-range ratio gaps** (gpt2/resnet50/linux/php vs solid-window xz)
  remain unmeasured-candidate: the #352 probe (solid-window ceiling) is
  pending.

## Re-measurement — 2026-12-16 (post-#352 solid windows)

Long-range matching landed in `max-ratio` (#352, PR #368): eligible
chunk drops regroup into 16 MiB solid-window group drops (one tournament
stream per group; slice maps address sub-ranges via
`drop_byte_start`/`drop_byte_len`). Harness command:
`limnifs-bench run --datasets php,linux --iterations 1 --profile max-ratio`.
The host was heavily loaded during the run (load average > 100), so the
create timings are inflated — ratios are exact.

### Rows that moved

| Measure | 2026-12-15 | 2026-12-16 | Note |
|---|---:|---:|---|
| php, `max-ratio` ratio | 12.0% | **9.45%** | 16 MiB solid groups (+2.49 pp); gap to tar+xz-6 (8.80%) now 0.65 pp |
| linux, `max-ratio` ratio | 16.7% | **11.42%** | 16 MiB solid groups (+5.20 pp vs 16.62% baseline); gap to tar+xz-6 (10.35%) now 1.07 pp |
| php, `max-ratio` extract | 3 MB/s | **33 MB/s** (4.2 s) | scanless range-read extract fix (cache hit + `decoded_range_into` through chains) |
| linux, `max-ratio` extract | 4 MB/s | **38 MB/s** (35.4 s) | same; byte-identical to source (`diff -r`, 81,690 files) |
| php, `max-ratio` create | 31.9–36.3 s | 44.3 s (105.6 s under load) | regroup pass: decode + recompress whole corpus (~1.4–2×) |
| linux, `max-ratio` create | 335–389 s | ~650 s (probe; loaded harness run 3289 s) | same (~2×) |

### Findings

- **Source trees close most of the gap.** 16 MiB groups measure php
  11.94% → 9.45% and linux 16.62% → 11.42%. Beyond 16 MiB gains are
  marginal: 64 MiB groups measure 11.29% on linux (+0.14 pp) for 4× the
  decode unit; 4 MiB groups measure 9.61% php / 11.83% linux.
- **Model weights and specialist datasets are untouched.** gpt2
  91.29% → 91.28% (STORE-dominated weights stay standalone — its gap
  remains encoder strength, not window); fits-synthetic 25.34%
  (num-xform drop); wav-synthetic 0.117% (categorizer-claimed drop).
- **Read path fixed along the way.** `CachedSlabStore::plaintext_for`
  bypassed the cache (re-decoded every call, regression from a627da2)
  and `decode_slice` decoded + copied the whole drop per slice with slab
  chains not forwarding `decoded_range_into`; fixing both turned the
  16 MiB-group extract from >30 min (incomplete) into 35.4 s on linux
  and 4.2 s on php — faster than the per-chunk baseline despite the
  larger decode unit.
- **Trade.** `max-ratio` create is ~1.4–2× slower (single regroup pass)
  and a random file read decodes the covering 16 MiB group (archive
  tier). The ≥10 MB/s create floor (#355) remains open.

## Re-measurement — 2026-12-16 (post-#355 archive create budget)

`max-ratio` solid-group budget (#355): chunk drops destined for a solid
group skip the per-chunk tournament and are compressed once at group
time (deferred marker `CODEC_DEFERRED_SOLID`, plaintext retained);
group compression runs in parallel batches (re-sequenced by group
order, byte-identical output); the metadata blob moves from xz preset
9 to preset 1. Harness command:
`limnifs-bench run --datasets php,linux --iterations 1 --profile max-ratio`
(host load average ~40 during the run).

### Rows that moved

| Measure | Post-#352 | Post-#355 | Note |
|---|---:|---:|---|
| php, `max-ratio` create | 40.2–44.3 s (~3.2–3.5 MB/s) | **7.085 s (19.77 MB/s)** | floor 10 MB/s met; pipeline 17.6 s → 0.5–1.3 s, groups parallel |
| php, `max-ratio` ratio | 9.45% | **9.834%** | +0.38 pp (metadata xz-1; within 1 pp budget) |
| linux, `max-ratio` create | ~650 s (~2.0 MB/s) | **115.068 s (11.55 MB/s)** | floor 10 MB/s met |
| linux, `max-ratio` ratio | 11.42% | **11.622%** | +0.20 pp (within 1 pp budget) |
| php / linux `max-ratio` extract | 4.2 s / 35.4 s | 2.605 s / 16.327 s | representation unchanged (53.8 / 81.4 MB/s; verify byte-exact) |

### Findings

- **Double compression removed.** The pipeline used to run the
  `{zstd-19, xz}` tournament on every 128 KiB chunk, then decompress it
  in the solid-group pass and run the tournament again on the 16 MiB
  group. Deferring solid-eligible chunks skips the first pass entirely
  (php pipeline user+sys 133 s → 31 s).
- **Group compression parallelized.** The 8 php groups (6 xz, 2 zstd)
  compress in one rayon batch; linux runs 80+ groups in batches of
  `current_num_threads` (bounded memory), re-sequenced in group order so
  images stay byte-deterministic.
- **Metadata blob cost.** xz preset 1 on the 20 MB php metadata blob:
  0.87 s, 3,050,352 B (14.94%) vs 5.6–7.6 s at presets 6/9 (12.18%,
  2,486,140 B). It accounts for nearly the whole ratio delta (+0.38 pp
  on php; ~+0.2 pp on linux); presets 2/3 are slower (7.8–8.0 s) than
  6/9 in omnizip's tuner, and zstd-19 is 7.8 s at 12.79%.
- **Acceptance (#355): met.** `max-ratio` ≥ 10 MB/s on php and linux
  with ≤ 1 pp ratio cost, all determinism tests green. Peak RSS grows
  (php 3.2 GB, linux 5.4 GB) from retained plaintext until grouping.

## Re-measurement — 2026-12-17 (weight-classifier entropy band)

Classifier `Incompressible` threshold raised from 6.5 to 7.5 bits/byte:
the 6.5–7.5 band holds model-weight tensors (compressible 8–14%) while
uniform random/encrypted data stays ≥7.5 and keeps routing to STORE.
`omnizip-zstd` bumped 0.21.117 → 0.21.123 (omnizip#778 corrupt-frame
fix). `limni limn --profile max-ratio`; accounting = manifest + slabs +
metadata sidecar (bench-equivalent).

### Rows that moved

| Dataset | Before | After | Best competitor | Note |
|---|---:|---:|---:|---|
| gpt2 | 91.30% | **83.68%** | 83.69% | WIN — weight chunks now compressed (solid groups) |
| resnet50 | 100.18% | **92.55%** | 92.51% | parity (+0.04 pp) |
| whisper-tiny | 45.59% | **45.31%** | 45.27% | parity (+0.04 pp) |
| python | 26.80% | **23.25%** | 20.67% | solid-window close; gap 6.13 → 2.58 pp |
| random | 100.13% | 100.12% | 100.00% | unchanged (uniform random still STORE) |

### Findings

- **Model-weight gap closed.** gpt2 91.30 → 83.68% (−7.62 pp) beats the
  best competitor; resnet50 100.18 → 92.55% (−7.63 pp) and whisper-tiny
  45.59 → 45.31% reach parity. `max-ratio` create is slower on weights
  (archive tier: compression now runs on the 6.5–7.5 band), while
  `balanced` gpt2 is unchanged (91.56%, 2 s probe).
- **Python closes with solid windows.** max-ratio 26.80 → 23.25%
  (−3.55 pp), gap to tar+xz-6 (20.67%) down from +6.13 to +2.58 pp.
- **Taxi CSV: segmentation target probed, no change shipped.** csv-xform
  is best at the shipped 4 MiB target (15.1% on a 64 MiB prefix);
  larger targets degrade the columnar payload's ZSTD ratio (16 MiB 16.8%,
  32 MiB 16.6%, 64 MiB 16.8%). Plain chunking + solid groups with xz
  preset 4 gives 14.68%; on raw CSV, xz preset 4 is 14.6% vs preset 6
  12.1%, but preset 6 would break the #355 create floor on linux.
  Resolving the remaining +3.1 pp taxi gap needs a profile/class-aware
  xz-preset decision (owner trade-off).
- **omnizip-zstd 0.21.123** replaces the Better-band corrupt-frame
  exposure (#778); the write-side decode-back self-check stays as a
  guard.

## Fidelity-aware tiny-files comparison — 2026-12-17 (#382)

The +6.98 pp tiny-files gap (41.57% vs squashfs-zstd15 34.59%) is a
**fidelity** cost, not an encoding regression. The corpus is 50,000
18-byte files (900,000 B); every source file has a distinct nanosecond
mtime (~26 ns apart, all within the same wall-clock second).

Same `limni limn --profile max-ratio` build, accounting = manifest +
slabs + metadata sidecar:

| Variant | Timestamp fidelity | Output | Ratio vs 900 kB |
|---|---|---:|---:|
| LimniFS tiny-files (shipped) | full nanosecond mtime | 377,638 B | **41.96%** |
| LimniFS equal-fidelity replica | second-resolution mtime (same info squashfs stores) | 124,986 B | **13.89%** |
| squashfs-zstd15 | second-resolution mtime | 311,310 B | 34.59% |

- **Fair comparison.** At equal (second-resolution) timestamp fidelity
  LimniFS is **20.7 pp smaller** than squashfs-zstd15 (13.89% vs
  34.59%) on this corpus.
- **Formal structural floor.** Full-nanosecond fidelity costs
  **252,652 B = 28.07 pp** on the 900 kB corpus (50k unique ns
  timestamps vs all-same-second); LimniFS's equal-fidelity footprint is
  124,986 B vs squashfs's 311,310 B. The observed +6.98 pp gap is the
  net of the fidelity cost (+28.07 pp) and LimniFS's smaller
  equal-fidelity metadata (−20.7 pp); closing it without a fidelity
  change would require compacting the v1 fixed inode record (41 B) or
  timestamp encoding — a format-version change, not a codec knob.
  Metadata recompression alone was probed: xz-6 shrinks the 3,339,098 B
  raw blob 377,544 → 361,148 B (41.96 → 40.13%), still fidelity-bound.
- **Regression gate.** `benchmarks/scorecard-baselines.toml` gates the
  fidelity-honest tiny-files max-ratio row at 41.568% (5% tolerance);
  the equal-fidelity 13.89% figure is the fidelity-aware reference
  floor, not a gated baseline (the nightly tiny-files dataset keeps its
  real nanosecond mtimes; dropping timestamp precision to pass a ratio
  gate is forbidden by #382).

## Fast-tier tuning — 2026-12-17 (#384)

- **`max-ratio-fast` retuned** to ZSTD quality 19 over 8 MiB solid-window
  groups (deferred-compression path, deterministic; replaces Brotli q7 +
  64 KiB tournament + dictionaries). `limni limn --profile max-ratio-fast`:
  - python **24.74%** vs squashfs-zstd15 25.00% (was 31.58% / 28.49%)
  - linux **13.24%** vs squashfs-zstd15 14.51% (was 20.34% / 22.76%)
  - create time vs `balanced` on the shared host: python 1.7–2.3×,
    linux 92.7 s vs 34.5 s = **2.69×** (≤3× acceptance).
- **`balanced` chunks enlarged** 16 KiB → 64 KiB average (min 8 KiB,
  max 256 KiB): python ratio 36.49% → **36.06%** with faster create
  (~1.2× measured); routing/determinism unchanged.
- SquashFS parity rows remain in the scorecard tables; nightly
  baselines gate the synthetic rows unchanged.

## Re-measurement — 2026-12-17 (max-ratio xz-5 tier, #380)

`max-ratio`'s tournament now runs xz preset 5 first with a 40% ratio
short-circuit that skips the zstd-19 group pass on ratio-solved input
(source-tree groups sit at 11–17%); high-entropy binary groups (model
weights, xz > 40%) still compare both codecs. Measurement:
`limni limn --profile max-ratio` on the same dataset state, accounting =
manifest + slabs + metadata sidecar; ratios keep the bench denominator
convention (`dir_size`, which follows symlinked dirs: linux
1,393,643,174 B, php 146,847,088 B). Shared host under load ~125–145, so
user CPU is quoted alongside wall time.

### Rows that moved

| Measure | Before (v0.3.72) | After | Note |
|---|---:|---:|---|
| php, `max-ratio` ratio | 9.795% | **9.353%** | −0.44 pp; gap to tar+xz-6 1.03 → 0.55 pp |
| php, total bytes | 14,383,671 | **13,734,621** | −4.5% |
| php, user CPU | 22.40 s | **21.76 s** | −2.9% (wall 19.2 → 21.1 s, load noise) |
| linux, `max-ratio` ratio | 11.618% | **10.817%** | −0.80 pp; gap to tar+xz-6 1.27 → 0.47 pp |
| linux, total bytes | 161,913,804 | **150,753,866** | −6.9% |
| linux, user CPU | 396.72 s | **358.83 s** | −9.6% (wall 149.4 → 185.8 s, load noise; peak RSS 5.46 → 3.71 GB) |

### Findings

- **xz-5 beats xz-4 on the ratio tier.** Single-thread probes on a 16 MiB
  linux source sample (shared host, load ~140; times inflated, relative
  ordering only): xz-4 16.572% / 17.76 s, xz-5 15.688% / 24.24 s,
  xz-6 15.458% / 43.48 s, xz-2 15.410% / 54.13 s, zstd-19 18.040% /
  11.83 s. Level 5's `nice_match 32` finds longer matches than level 4's
  16.
- **The zstd-19 group pass was overhead on source trees.** Running xz
  first with a 40% short-circuit drops that pass on source groups
  (11–17% ratio), covering level 5's extra encode time: linux user CPU
  −9.6%, php −2.9%. Model-weight groups (xz > 40%) still run both
  codecs, so the v0.3.71 weight ratios hold.
- **Remaining gap to tar+xz-6:** php 9.353% vs 8.80% (+0.55 pp); linux
  10.817% vs 10.35% (+0.47 pp). The metadata blob stays at xz preset 1
  (php 3,050,140 B = 14.94% of the 20.4 MB raw blob; xz preset 3 gives
  12.05% = 2.46 MB) and every 16 MiB solid group resets the LZMA model;
  closing the rest needs metadata-quality compute outside the serial
  path — #380 remains open.
- **max-ratio vs balanced (#386):** the ratio tier stays CPU-bound in
  xz (linux 358.8 s user at load ~140); the ≤3× balanced target is not
  met by this change.

## Re-measurement — 2026-12-18 (metadata xz-5 overlapped with group pass, #380)

`max-ratio`'s metadata blob moves from xz preset 1 to preset 5 (20.4 MB
php blob: 14.94% / 0.80 s → 12.52% / 4.71 s; xz-6 12.18% / 5.77 s).
Because group ids are plaintext hashes, `apply_solid_groups` can finalise
the drop mapping and slice rewrites before compressing anything: it
encodes the metadata blob and starts its compression on a worker thread,
then runs the solid-group compression pass; `assemble` consumes the
precomputed (blob, compressed) pair instead of compressing serially.
Measurement: `limni limn --profile max-ratio`, accounting = manifest +
slabs + metadata sidecar; bench `dir_size` denominator; shared host
under load ~110–200 (wall timings not comparable across runs).

### Rows that moved

| Measure | v0.3.73 | After | Δ |
|---|---:|---:|---:|
| php, `max-ratio` ratio | 9.353% | **9.016%** | −0.34 pp |
| php, metadata blob | 3,050,140 | **2,555,724** | −16.2% |
| php, total bytes | 13,734,621 | **13,240,205** | −3.6% |
| linux, `max-ratio` ratio | 10.817% | **10.637%** | −0.18 pp |
| linux, metadata blob | 14,614,952 | **12,106,072** | −17.2% |
| linux, total bytes | 150,753,866 | **148,244,986** | −1.7% |

### Findings

- **Metadata was the largest remaining gap.** With the blob at xz preset
  5 the gap to tar+xz-6 is php 9.016% vs 8.80% (+0.22 pp, was +0.55)
  and linux 10.637% vs 10.35% (+0.29 pp, was +0.47). Both new images
  pass `limni verify --deep` (91 / 159 drops), and php is
  byte-identical across two runs.
- **Overlap hides the cost.** The xz-5 metadata pass adds 4.7 s CPU on
  php (~17 s on linux's 73.9 MB blob) but runs on its own thread
  concurrently with the solid-group batch (php ~5 s on 8 groups; 83
  groups on linux), so create wall time stays at the group-pass bound.
- **Still open (#380):** the rest is the per-16 MiB-group LZMA model
  reset and the group xz level (preset 6 on the 16 MiB linux sample:
  15.458% vs 15.688% at preset 5, at 1.8× the encode time).

## Re-measurement — 2026-12-18 (xz nice_match 64, #380)

`max-ratio` xz now runs preset 5 with `nice_match = 64` — a new
`codec_tunables.xz.nice_match` knob (0 = preset default, plumbed through
`CodecTunables.xz_nice_match` into the XZ codec). On the 16 MiB linux
source sample the match-finder chain depth is not the ratio lever
(24/32/48 produce identical output); `nice_match` is: n32 15.688%,
n48 15.530%, n64 15.458% (= the preset-6 tuning, at preset-5 chain).
Interleaved single-process timing: n32 min 9.46 s, n64 min 9.45 s
(medians inflated by host load spikes; real php workload user CPU
27.3 → 35.6 s). The metadata blob inherits the same nice_match through
`metadata_tunables`.

### Rows that moved

| Measure | v0.3.74 | After | Δ |
|---|---:|---:|---:|
| php, `max-ratio` ratio | 9.016% | **8.739%** | −0.28 pp (beats tar+xz-6 8.80% by 0.06 pp) |
| php, total bytes | 13,240,205 | **12,833,393** | −3.1% |
| linux, `max-ratio` ratio | 10.637% | **10.263%** | −0.37 pp (beats tar+xz-6 10.35% by 0.09 pp) |
| linux, total bytes | 148,244,986 | **143,028,602** | −3.5% |
| python, `max-ratio` ratio | 23.25% (v0.3.71) | **21.80%** | −1.45 pp; gap to tar+xz-6 20.67% still +1.13 pp |

### Findings

- **php and linux now beat tar+xz-6 at max-ratio.** php 8.739% vs
  8.80% (−0.06 pp), linux 10.263% vs 10.35% (−0.09 pp); both images
  `verify --deep` clean (91 / 159 drops). `nice_match` 64 also drops
  the php metadata blob 2,555,724 → 2,485,988 B and linux
  12,106,072 → 11,837,528 B.
- **python still trails** (21.80% vs 20.67%): 6.04 MB of its 96.7 MB
  plaintext is STORE (incompressible-classified chunks, 112 drops); the
  six xz solid groups hold 15,008,752 B / 90,527,421 B (16.58%). The
  remaining +1.13 pp is group-boundary resets / ordering against
  tar+xz-6's single stream.
- **Cost:** the nice_match 64 XZ step takes ~30% more user CPU on php
  (27.3 → 35.6 s); linux user 515 s in this run (v0.3.74 logged 406 s
  under heavier host load). The archive create floor and #386 are
  unchanged or slightly worse — #386 stays open.

## Re-measurement — 2026-12-18 (STORE compressibility probe + FLAC round-trip fix, #380)

Two changes found while chasing python's gap and validating with
`verify --deep`:

- The entropy classifier routed every ≥ 7.5 bits/byte chunk to STORE
  without trying a codec. python's 112 "incompressible" chunks average
  7.74 bits/byte yet ZSTD-fast compresses them to 90.2% and XZ to
  88.3%. A cheapest-level ZSTD probe (bounded 256 KiB; strictly-shrinks
  ⇒ Binary) now promotes them to the tournament / solid groups; uniform
  random data never shrinks and stays STORE.
- FLAC-routed WAV/AIFF drops lost their container: the payload was PCM
  only, so 5 of python's 127 drops failed `verify --deep` (and extract
  would emit headerless PCM). FLAC payloads now carry an LFL1 envelope
  (container prefix + trailing bytes + PCM length); PCM is padded to
  whole 256-sample blocks because omnizip-flac's partition-order picker
  does not require divisibility of partial blocks (its decoder then
  truncates the last frame; upstream omnizip-rs#831); decompress trims
  and compress runs a decode round-trip self-check.

### Rows that moved

| Measure | v0.3.75 | After | Δ |
|---|---:|---:|---:|
| python, `max-ratio` ratio | 21.80% | **20.882%** | −0.92 pp; gap to tar+xz-6 20.67% now +0.21 pp |
| python, total bytes | 21,766,623 | **20,845,808** | −4.23% |
| python, STORE drops | 112 (6.04 MB) | 56 (2.05 MB) | probe folds 6.04 MB into the solid groups |
| python, FLAC drops | 5 failed `verify --deep` | 69/69 drops match | envelope + padded blocks |

php / linux unchanged: their STORE chunks are magic-classified
Media/Compressed (JPEG/GIF/qt), not the entropy band, and they have no
FLAC drops (php 8.739%, linux 10.263%).

### Findings

- **Python gap narrowed to +0.21 pp** (20.882% vs tar+xz-6 20.67%).
  The remaining ~0.21 MB is the per-16 MiB solid-group model reset plus
  container/metadata representation.
- **Correctness:** `limni verify --deep` on python now passes (69 drops)
  — before this change 5 FLAC drops had content-hash mismatches since
  the FLAC categorizer was enabled; extraction emitted headerless PCM.
  FLAC drops keep the container bytes (envelope) and the wrapper
  self-checks every encode.

## Re-measurement — 2026-12-18 (xz lc 4 / pb 0 + 32 MiB solid groups, #380)

Two further `max-ratio` steps close the source-tree gap — all three
corpora now beat tar+xz-6.

- **XZ literal/position tuning**: `codec_tunables.xz.lc = 4`,
  `pb = 0` (new optional overrides plumbed as `CodecTunables.xz_lc` /
  `xz_pb`). On the 16 MiB linux sample 15.458% → 15.284% (−1.1%
  relative); higher `nice_match` (128/273) and BT4 measured worse.
- **Solid groups 16 → 32 MiB**: a single-stream probe of python's six
  16 MiB xz groups (94.55 MB plaintext) measured 338,688 B (0.34 pp of
  corpus) of LZMA model-reset loss at group boundaries (18,110,720 B
  in groups vs 17,772,032 B as one stream). Doubling the group to
  32 MiB (3 groups for python) recovers most of it.

### Rows that moved

| Measure | v0.3.75 | After | tar+xz-6 | Verdict |
|---|---:|---:|---:|---|
| php, `max-ratio` ratio | 8.739% | **8.608%** | 8.80% | WIN −0.19 pp |
| linux, `max-ratio` ratio | 10.263% | **10.037%** | 10.35% | WIN −0.31 pp |
| python, `max-ratio` ratio | 21.80% | **20.617%** | 20.67% | WIN −0.05 pp |

The lc/pb-only step measured php 8.7115% / python 20.832% before the
group-size change (linux unchanged measurement); the 32 MiB group is
what takes linux to 10.037% and python to 20.617%.

### Findings

- **#380 acceptance — ratio clause met.** All three source corpora beat
  tar+xz-6 at max-ratio: php 8.608% (was +1.03 pp behind), linux
  10.037% (was +1.27 pp), python 20.617% (was +6.94 pp at baseline).
  All three images verify `--deep` clean (56 / 121 / 66 drops).
- **Group-size cost**: php 16→32 MiB 83.2 s → 118.5 s on the loaded host
  (~1.42×, 5 groups instead of 8); the ≥10 MB/s create floor needs a
  quiet-host re-measure after this change (noted for #380/#386).
- **nice_match higher / BT4**: nice 128 (15.338%) and 273 (15.333%) are
  worse than 64 (15.284%); BT4 (20.032%) much worse — no further xz
  quality lever there.

## Re-measurement — 2026-12-19 (max-ratio solid-group work-stealing, #386)

Solid-group compression now runs as one work-stealing `par_iter` over
all groups instead of synchronised `chunks_mut(threads)` batches.
Per-group encode cost varies 7–20 s with compressibility, so the batch
barrier idled workers; the indexed collect re-sequences results by
group order, so output is byte-identical (identical image bytes, ratio
unchanged).

Measurement: `limni limn --profile max-ratio`, accounting = manifest +
slabs + metadata sidecar; shared host, load 45–85 (1-min load average at
start/end of each run). Interleaved base (origin/main) vs work-stealing
pairs, linux (ratio 10.037%, 139,878,130 B in every run):

| run | base wall | work-stealing wall | base user+sys | work-stealing user+sys |
|---|---:|---:|---:|---:|
| pair 1 | 236.8 s | 97.6 s | 543.5 s | 510.0 s |
| pair 2 | 174.8 s | 137.7 s | 525.1 s | 518.0 s |
| pair 3 | 146.5 s | 101.0 s | 511.1 s | 516.6 s |
| median | 174.8 s | **101.0 s** | 525.1 s | 516.6 s |

php (4 groups — a single batch, unaffected): ratio 8.6087% (12,641,576 B)
identical in all four runs; base 15.2/14.2 s wall, 35.1/35.4 s CPU vs
work-stealing 17.4/14.2 s wall, 35.8/35.0 s CPU — neutral.

linux wall improves ~1.7× (median; 1.27–2.43× per pair) and
instructions retired are neutral (−0.15%); user+sys CPU is ~2% lower on
average (526.6 → 514.9 s, within noise). Output is byte-identical
across all six linux runs and all four php runs (same file hashes);
`limni verify --deep` clean (121 / 56 drops). `solid_groups_round_trip`,
`reproducible_imaging`, `phase1_determinism` and the `config::profile`
tests pass. Ratio is unchanged at 10.037% (php 8.608%) — still beating
tar+xz-6 (10.35% / 8.80%).

### Investigated, not shipped: the ≤3× time target is still open

The ≤3× balanced create target remains unmet. The levers explored and
their measured trade (linux, same corpus), all rejected for blowing the
+1 pp ratio budget:

| xz `nice_match` | ratio | instructions retired |
|---:|---:|---:|
| 64 (shipped) | 10.037% | 3.27e12 |
| 32 | 10.412% | — (CPU 466 s at load 98) |
| 20 | 10.935% | 1.608e12 |
| 19 | 11.024% | 1.539e12 |
| 16 | 11.331% | 1.427e12 |

The Bt4 match-finder tree-walk depth is `16 + nice_len / 2` and the
walk is ~60% of encoder CPU (sampled profile:
`Bt4MatchFinder::find`/`tree_walk`), so `nice_match` is the xz speed
lever — but even nice 16 (11.33%, over the 1 pp budget) is ~6× balanced
in instructions retired. Also measured on representative 33.6 MB
groups: xz lazy chain-4 is ~8× cheaper but +3.5–4.5 pp; zstd-19 lands
at 13.7% on the solid groups at ~213 s CPU for the corpus (not cheaper
than xz); zstd-22 / brotli-11 / ppmd8 / bzip2 / zpaq / glza are slower
or worse; per-group n32/n16 tier mixes sit on the same ~8e-6 s/byte
frontier; 4–8 MiB dictionaries (xz block-parallel splits) cost 0.1–0.7 pp
on the compressible groups; 32 rayon threads cut loaded-host wall to
222 s but pushed RSS to 8.7 GB. Closing the remaining gap needs a
faster xz-class encoder.

## Re-measurement — 2026-12-19 (extract zero-copy + fast decode, small-file create diet — #383/#385)

All ratios are unchanged (max-ratio still beats tar+xz-6 on
php/linux/python: 8.608% / 10.037% / 20.617%). Solid-group work-stealing
(#386, PR #407) is recorded in the section above.

### Extract path (#383, PR #408)

- **Zero-copy slice seam** — `PlaintextSlice` + `SlabSource::slice_plaintext`:
  STORE drops borrow from the slab mmap; decoded/seekable drops skip
  redundant copies; the decoded-drop cache is only populated for drops
  referenced by more than one slice.
- **Decode-ahead pipeline** — files with ≥64 slices write batch N while
  rayon decodes batch N+1; single-slice batches skip the rayon bridge;
  mtime/mode stamped through the open handle.
- **Fast ZSTD decoder** (`codec::zstd_fast`) — same frame → block →
  literals → sequences loop via omnizip-zstd's public API with slice-copy
  sequence execution (replaces the per-byte `i % distance` match copy;
  ~3–5× on match-heavy payloads; upstream omnizip-rs#841).
- **Typed-transform decode** — num-xform parallel plane decode +
  block-parallel prefix sum; csv-xform lane gathers / direct integer
  rendering / parallel fill.
- **Gates** — new `limnifs-bench extractperf` (6 fixtures, wall + CPU
  floors) wired into the PR canary and the release perf gate.

Measured (balanced, interleaved A/B vs unsquashfs built with
`mksquashfs -comp zstd -Xcompression-level 1`, shared host load 70–175;
wall is scheduler-dominated — user+sys CPU is the comparable figure):

| Dataset | extract CPU s before → after | speed-up | vs unsquashfs (wall) |
|---|---:|---:|---|
| random | 0.131 → 0.058 | 2.26× | 1.21× |
| zeros | 0.045 → 0.025 | 1.80× | 1.28× |
| repetitive | 0.053 → 0.037 | 1.43× | 0.95× |
| gpt2 | 0.703 → 0.357 | 1.97× | 1.01× |
| whisper-tiny | 0.350 → 0.225 | 1.56× | 0.88× |
| resnet50 | 0.181 → 0.099 | 1.83× | 1.01× |
| fits-synthetic | 0.166 → 0.122 | 1.36× | 0.48× |
| wav-synthetic | 0.070 → 0.050 | 1.40× | 0.64× |
| csv-synthetic | 0.154 → 0.089 | 1.73× | 0.39× |
| taxi-csv | 3.965 → 2.902 | 1.37× | 0.20× |
| python | 1.357 → 1.172 | 1.16× | ~parity |
| php | 4.704 → 3.852 | 1.22× | 1.78× |

At or above unsquashfs (wall): random 1.21×, zeros 1.28×, gpt2 1.01×,
resnet50 1.01×, php 1.78×; close: whisper-tiny 0.88×, repetitive 0.95×,
python ~parity. Still below: fits-synthetic 0.48×, wav-synthetic 0.64×,
csv-synthetic 0.39×, taxi-csv 0.20× — those are now dominated by
codec-side decode (omnizip-zstd sequence decoding for csv-xform;
RICEPP/FLAC/whole-file decode for fits/wav). #383 stays open for those.

### Small-file create path (#385, PR #406)

Zero-copy stat path (`DirEntry::metadata`), inline prefetch folded into the
survey (same task as the stat), parallel directory-grouped inline hashing
with cached hashes, bounded rayon worker sizing, lazy dictionary training
(1 MiB sampled-plaintext floor), metadata encode pre-reserve, and a
`createperf` many-small-files canary (100 dirs × 50 files × 1 KiB,
2 MB/s CPU-time gate).

100k-file / 105 MB synthetic tree, `balanced`, CPU phase table (ms,
before → after): survey stat + inline prefetch 4,507 → 3,272–3,710;
fold 63 → 25; inline hash 363 → 181; metadata encode 169 → 29; metadata
compress 1,915 → 1,915–2,035; total 7,110 → 5,640–6,000.
Wall (interleaved, 3 runs each): median 11.87 → **6.37 s** (1.86×);
tiny-files 50k balanced 4.41 → 3.54 s; outputs byte-identical across
profiles/sizes. The ≤2.5 s acceptance remains unverified on quiet hardware
(the run was on a loaded host) — #385 stays open.

### Solid-group work-stealing (#386, PR #407)

See the preceding section: linux `max-ratio` wall median 174.8 s → 101.0 s
across three interleaved pairs (load 45–85), CPU neutral, ratio unchanged.
Investigated and not shipped: nice_match 64 → 19 (linux 11.024%,
+0.99 pp, −34% CPU — loses the tar+xz-6 win), nice 16/32, BT4,
zstd-19/22, lazy xz chain-4 — the ≤3× balanced target needs a faster
xz-class encoder; #386 stays open with this frontier.

## Re-measurement — 2026-12-19 (many-small-file create diet II — #385)

Second wave on #385 after #406. Two changes: the macOS survey now
enumerates directories with bulk `getattrlistbulk(2)` (name + lstat
data per batch; `ATTR_CMN_FILEID` is the `st_ino`-matching field —
`ATTR_CMN_OBJID` is per directory entry and differs for hard links)
and reads inline payloads via `openat` relative to the directory fd,
with `std::fs::read_dir` kept as the fallback on unsupported
filesystems and other OSes; and ZSTD metadata blobs ≥ 16 MiB in the
`Fast` quality band (3..=5) compress at `Fastest` (10× less CPU and
instructions for a content-dependent size delta), while smaller blobs
keep their configured level byte-for-byte. The metadata hash uses
BLAKE3 `update_rayon` above 1 MiB (same digest).

Host: macOS 14 arm64, 10 cores, shared machine at load average 60–130
throughout. Interleaved base (v0.3.77 = `origin/main`) vs new, 5
pairs, `balanced`, 100k-file / 105 MB synthesis tree:

| pair | base wall | new wall | base user+sys | new user+sys | base instr | new instr |
|---|---:|---:|---:|---:|---:|---:|
| 1 | 4.25 s | 2.79 s | 6.03 s | 5.74 s | 51.4e9 | 22.9e9 |
| 2 | 3.04 s | 3.12 s | 8.14 s | 5.57 s | 50.0e9 | 27.4e9 |
| 3 | 4.63 s | 2.92 s | 7.08 s | 5.13 s | 50.2e9 | 22.9e9 |
| 4 | 6.70 s | 2.66 s | 7.22 s | 4.04 s | 57.2e9 | 23.3e9 |
| 5 | 8.00 s | 3.48 s | 6.71 s | 3.70 s | 55.8e9 | 24.2e9 |
| **median** | **4.63 s** | **2.92 s** | **7.08 s** | **5.13 s** | **51.4e9** | **23.3e9** |

- **Wall target:** new wall 2.66–3.48 s on this loaded host (3 of 5
  runs under 3 s), vs base 3.04–8.00 s; instructions retired −55%,
  user CPU 2.52 → 0.66 s (sys CPU is syscall-bound and host-noisy,
  4.5 s median both). The ≤ 2.5 s acceptance was a quiet-host wall
  target; **verified 2026-12-19 with the official v0.3.78 release
  binary on the same 100k-file / 105 MB tree**: five runs at load
  average 86 → wall **1.83–2.06 s, median 1.93 s** (CPU 6.07 s
  median). `mksquashfs` on the same tree: 104.7–108.4 s wall → 54–56×
  faster (the ≤ mksquashfs/7 bar is met by a wide margin).
- **Output:** deterministic (5/5 runs identical manifest sha256
  `ad785d3addd0…`, metadata sidecar `7fd6a6d2b291…`, 1,939,760 B);
  `limni verify --deep` clean. The uncompressed metadata blob is
  unchanged (111,709,786 B); the merkle root changed
  (`b3:ijkouw3akvz3a4kksafbobxh4eee2geh5bzltzer5ffvcpikuy3a`) because
  the metadata compressed representation changed.
- **Sub-threshold trees byte-identical:** tiny-files 50k balanced
  manifest sha256 `2f5a24de021e…` identical to base, instructions
  15.1e9 → 14.3e9; mixed-tree (empty, 1 B, 4 KiB boundary, nested
  dirs, symlink, hardlink, duplicate inline) identical across
  `balanced`, `max-speed`, `max-write`, `max-ratio`, `competitive`.
- **Metadata tier ratio cost:** 100k tree 112 MB blob 2,005,591 →
  1,939,760 B (−3.3%, smaller); php 20.4 MB blob 3,251,020 →
  3,921,631 B (+20.6%, +0.67 MB ≈ +0.47 pp of the 27.9 MB balanced
  image); sub-threshold blobs unchanged (tiny-files 414,796 B; Python
  Lib 412,929 B; Include 67,357 B). PHP balanced ratio 19.48% → ~19.95%.
- **Phase table** (instrumented single runs, user+sys getrusage; the
  syscall-bound survey CPU varied 3.4–5.7 s across runs on this host):

| Phase | before (ms CPU) | after (ms CPU) | after wall |
|---|---:|---:|---:|
| survey (stat + inline prefetch) | 3,272–3,710 | 3,360–5,721* | 1,640–2,110 ms |
| shared_inline_table (hash) | 181 | 169–186 | 84–223 ms |
| metadata encode | 29 | 20–33 | 20–46 ms |
| metadata compress | 1,915–2,035 | 200–211 | 48–73 ms |
| metadata hash | ~75 (serial tail) | 69–76 (parallel) | 18–199 ms |

\* host-noise dominated: the survey's 100k × (openat + read + close)
syscalls are the remaining kernel-CPU floor; the bulk path removes the
100k `fstatat`s and `read_dir` per directory.

- **createperf** (release binary, loaded host): pack 302 MB/s (gate
  ≥ 50); many-small-files canary (5,000 × 1 KiB, balanced) 12.4 MB/s
  wall, **8.4 MB/s CPU** (7.5…8.4, spread 11%; gate ≥ 2.0 CPU MB/s) —
  up from 7.0 MB/s CPU at #406; 5,101 inodes, 0 slab bytes, 0 metadata
  sidecar bytes. Whole `createperf` run 4.45 s wall.

Levers evaluated and not shipped: overlapping metadata compression
with the survey/fold is impossible (the blob needs every inode), and
after the `Fastest` tier there is nothing left to overlap (211 ms CPU
across 8 workers); hashing inline payloads inside the survey would
not remove the 105 MB BLAKE3 work (170–186 ms CPU, already parallel)
and only saves the ~0.1 s phase barrier.

## Re-measurement — 2026-12-19 (extract parity, second wave — #383)

Second pass on the extract gap after #408 (v0.3.77). The remaining gap
was codec-side decode: `omnizip-zstd` sequence/literal decoding for
csv-xform, the num-xform re-interleave/prefix sum for fits, and the
zstd frame checksum / Huffman literals for wav. The wire format is
unchanged; extraction is byte-exact (`cmp` against all six corpora).

### What changed

- **In-tree fast zstd decode** (`codec::zstd_fast` / `zstd_seq` /
  `zstd_lit`) — the frame driver now replaces three hot paths with
  in-tree equivalents pinned byte-for-byte against the reference
  decoder by differential tests:
  - XXH64 frame checksum: unrolled 4-accumulator implementation
    bit-identical to `omnizip_zstd::xxhash::zstd_frame_checksum`
    (was ~4 instructions/byte).
  - Sequences (`zstd_seq`): one fused decode-and-execute loop over flat
    `PredefEntry` tables with the same bit-read order as the reference
    (OF → ML → conditional reload → LL, LL → ML → OF state updates
    skipped for the last sequence); slice-copy match execution; short
    matches copy byte-wise (LZ overlap semantics without a memmove call
    per sequence — the columnar csv stream averages ~18 bytes per
    sequence at ~33M sequences corpus-wide).
  - Literals (`zstd_lit`): compact `1 << tableLog` Huffman lookup with
    the inlined reverse bit reader, same 4-symbol-per-reload
    orchestration as the reference.
- **csv-xform decode** (`codec::transform_csv`) — single-pass column
  parse (row lengths accumulated while scanning the length-prefixed
  cells; per-range boundary cursors replace the per-row start vector);
  small-cell fixed-size word copies; direct small-int rendering;
  in-drop fill parallelism skipped when already on a rayon worker
  (extract already parallelises across drops). On the single-thread
  instruction measure the csv reassembly roughly halved.
- **num-xform decode** (`codec::transform_num`) — re-interleave over
  chunked iterators (no per-sample bounds checks/branches) and a
  read-only block-sum pass feeding a single offset+prefix write pass
  (was two write passes over the planes).
- **Gates** (`limnifs-bench extractperf`) — added an `lz4-chunks`
  fixture (one file, ~64 KiB binary LZ4 slices — the whisper-tiny
  shape) and raised the csv-xform / fits-xform / wav-seekable floors.

### Extract instructions retired (single-thread, min of 2; deterministic)

| Dataset | before | after | speed-up | unsquashfs |
|---|---:|---:|---:|---:|
| taxi-csv | 27.19 B | **15.71 B** | 1.73× | 3.95 B |
| csv-synthetic | 0.958 B | **0.523 B** | 1.83× | 0.299 B |
| fits-synthetic | 1.548 B | **0.499 B** | 3.10× | 0.546 B |
| wav-synthetic | 0.408 B | **0.208 B** | 1.96× | 0.073 B |
| whisper-tiny | 0.941 B | **0.930 B** | 1.01× | 1.576 B |
| repetitive | 0.329 B | **0.325 B** | 1.01× | 0.264 B |
| python | 7.14 B | **6.12 B** | 1.17× | 4.72 B |

`fits-synthetic` is now at instruction parity with unsquashfs
(0.499 B vs 0.546 B); whisper-tiny and repetitive (LZ4, untouched
decode) were already below unsquashfs. wav's remaining cost is mostly
the mandatory per-frame BLAKE3 verification (~55% of its instructions).

### Interleaved A/B vs unsquashfs (4 reps, min; shared host)

| Dataset | CPU s before → after | CPU speed-up | wall vs unsquashfs (before → after) | CPU ratio after/unsq |
|---|---:|---:|---:|---:|
| taxi-csv | 2.906 → 1.642 | 1.77× | 0.19× → **0.29×** | 3.60× |
| csv-synthetic | 0.094 → 0.055 | 1.70× | 0.52× → **0.59×** | 1.61× |
| fits-synthetic | 0.127 → 0.095 | 1.34× | 0.43× → **0.53×** | 1.28× |
| wav-synthetic | 0.047 → 0.033 | 1.42× | 0.63× → **0.70×** | 1.60× |
| whisper-tiny | 0.235 → 0.220 | 1.07× | 1.00× → **0.98×** | 1.02× |
| repetitive | 0.056 → 0.059 | ~1.0 | 1.72× → **1.33×** | 0.78× |
| python | 1.344 → 1.140 | 1.18× | 0.69× → **1.29×** | 1.61× |

Wall on this shared host is scheduler-dominated (load swings were large
between runs; the cpu-s columns and instruction counts are the stable
signals). Every dataset is still below unsquashfs wall except python,
repetitive and whisper-tiny. #383 stays open: taxi-csv is ~4× the
reference's instructions (csv-xform's 601 MB columnar payload vs the
377 MB output, ~33M sequences), and wav's BLAKE3 frame verification
alone is larger than unsquashfs' whole extract.

`limnifs-bench extractperf` passes all 7 fixtures (csv-xform 399 MB/s
wall / 310 MB/s CPU, fits-xform 156 / 158, wav-seekable 879 / 559,
lz4-chunks 1229 / 994 on the loaded host).

## Re-measurement — 2026-12-19 (omnizip-lzma 0.21.133 — faster BT4 walk, #386)

Bumps the LZMA chain of the omnizip dependency to 0.21.133
(`omnizip-lzma`, `omnizip-codecs`, `omnizip-filters`;
`omnizip-checksum`/`omnizip-crypto` follow in the lock), which carries
omnizip-rs #858 (answering #856): one 8-byte XOR resolves match
extension and tree direction in the BT4 walk, branchless left/right
update, slice-windowed match lengths, and a boxed fixed `opts` table;
plus two additive, opt-in `LzmaOptions` knobs — `block_size` (explicit
XZ block split, default 0 = `3 × dict_size`) and `depth` (BT4 walk
depth, default 0 = `16 + nice_match / 2`). Output is byte-identical to
0.21.117: same slab hashes, same 121 drops, 139,880,050 B total; a
4 MB group-20 slice compresses to identical bytes old vs new.

| linux max-ratio (v0.3.78 + 0.21.133) | before (0.21.117) | after |
|---|---:|---:|
| instructions retired | 3.225e12 | **2.721e12** (1.19×) |
| user+sys CPU | 545.6 s | 542.5 s (single runs, host-noisy) |
| cycles elapsed | 1.579e12 | 1.562e12 |
| total bytes / ratio | 139,880,050 B / 10.037% | 139,880,050 B / 10.037% |

The upstream answer to #856 (omnizip-rs #858): no xz-class encoder is
3× faster at ≤1 pp ratio cost — the BT4 optimal path is within ~10% of
C `xz 5.8.4` on the same input and the remaining cost is the algorithm
(one BT4 insert+walk per input byte, memory-latency bound: 7.13 walk
steps/byte). The new knobs sit on the same frontier (block_size 16 MiB:
+0.24 pp / 1.06× user CPU, 8 MiB: +0.63 pp / 1.23×; depth 16:
+0.35 pp / 1.1×). With the 1.19× instruction cut the gap to balanced
(2.38e11 instructions) is ~11.4×; the ≤3× acceptance still needs an
algorithm-level change (#386 stays open).

## Re-measurement — 2026-12-20 (extract parity, third pass — #383)

Third pass on the extract gap after v0.3.78 (#408/#412). The residual
cost sat in per-file syscalls (python), the shared LZ4 / small-drop
ZSTD decode paths, and the csv-xform row fill. The wire format is
unchanged; extraction is byte-exact (file bytes + modes + mtimes)
across all twelve catalog datasets.

### What changed

- **In-tree fast LZ4 block decoder** (`codec::lz4_fast`): the
  reference `omnizip-lz4` decoder copies match bytes one at a time
  through `Vec::push`; the in-tree decoder uses slice copies plus
  inline fixed-size copies for literals and short matches, pinned
  byte-for-byte against the reference by differential tests. This is
  where the catalog's binary/model corpora (gpt2/resnet50/whisper) and
  60% of python's plaintext live.
- **Shared fixed-size copy helpers** (`codec::fast_copy`): constant-
  length `extend_from_slice`/`extend_from_within` for literals and
  non-overlapping matches (2–16 bytes) so short runs compile to a few
  loads/stores instead of a `memmove` call per run (the columnar csv
  stream: 72% of sequences have zero literals, 99.8% of literals are
  ≤ 8 bytes, 52% of matches are 4–8 bytes).
- **ZSTD decode**:
  - output-capacity hint from the drop's `plaintext_len`, multi-frame
    streams decoded directly into one buffer (no per-frame buffer +
    copy / growth realloc), frame-boundary distance validation kept;
  - sequence tables padded to a fixed 512 entries (constant-bounded
    lookup index, no per-sequence slice-length clamp/bounds check) and
    the three repeat offsets kept in locals;
  - the Huffman literals path reads weights in-tree instead of
    building `omnizip-zstd`'s full `1 << 11` table per block, builds
    the compact lookup with a counting sort + slice fills, and uses a
    packed `u16` lookup entry.
- **csv-xform**: the extract shape (decode already on a parallel
  worker) uses a single-range streaming fill — no per-row `row_lens`
  table and no `row_offsets` prefix sum, body total accumulated while
  scanning columns; `write_i64_into` gains a 3–4 digit fast path
  (location ids etc.).
- **Extract driver**:
  - files grouped by parent directory (sorted, chunks of 64): the
    parent directory handle is opened once per group and files are
    created with `openat(2)` relative to it; a create-with-mode open
    lets the kernel's umask decide whether a chmod is needed at all,
    and on macOS mtime (+ mode when needed) ride one `fsetattrlist(2)`
    call instead of `set_times` + `fchmod`;
  - single-slice files decode and write directly (no `BufWriter`
    allocation/copy); reserved-meta xattr parsing skipped off Linux;
  - the many-group file phase runs on a scoped worker pool with a
    shared work counter instead of rayon's idle-spinning par_iter
    (honours `RAYON_NUM_THREADS`, so single-thread measurements stay
    single-thread); the decode-ahead pipeline uses a wider batch for
    small slices (~40 KiB LZ4 chunks) to amortise dispatch/channel
    handoff.
- **Gates** (`limnifs-bench extractperf`): added a `small-files`
  fixture (1,000 × 8 KiB files in 20 directories — the python shape);
  raised the csv-xform and lz4-chunks floors to lock in the gains.

### Extract instructions retired (single-thread, `RAYON_NUM_THREADS=1`)

| Dataset | base (v0.3.78) | new | speed-up |
|---|---:|---:|---:|
| taxi-csv | 15.823 B | **13.192 B** | 1.20× |
| csv-synthetic | 0.526 B | **0.456 B** | 1.15× |
| fits-synthetic | 0.508 B | **0.456 B** | 1.11× |
| wav-synthetic | 0.205 B | **0.202 B** | 1.01× |
| whisper-tiny | 1.003 B | **0.604 B** | 1.66× |
| repetitive | 0.326 B | **0.127 B** | 2.57× |
| python | 6.686 B | **5.087 B** | 1.31× |
| random | 0.329 B | **0.145 B** | 2.27× |
| zeros | 0.110 B | **0.111 B** | 1.00× |
| gpt2 | 2.486 B | **0.718 B** | 3.46× |
| resnet50 | 0.270 B | **0.143 B** | 1.89× |
| php | 20.736 B | **17.456 B** | 1.19× |

(`/usr/bin/time -l`; the retired-instruction counter includes kernel
syscall work and varied a few percent between runs on this shared
host, so treat the ratios as ±5%.)

### Interleaved A/B vs unsquashfs (2 reps, min; load 42–70)

Wall is scheduler-dominated on this shared host (some rows swing 30%+
across runs); CPU and instruction columns are the stable signals.

| Dataset | wall base | wall new | wall unsq | wall × vs unsq | CPU base | CPU new | CPU unsq | CPU × vs unsq |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| taxi-csv | 0.503 | 0.495 | 0.161 | 0.32× | 1.663 | 1.529 | 0.482 | 0.32× |
| csv-synthetic | 0.026 | 0.020 | 0.014 | 0.70× | 0.059 | 0.049 | 0.033 | 0.67× |
| fits-synthetic | 0.058 | 0.045 | 0.026 | 0.59× | 0.076 | 0.071 | 0.079 | 1.11× |
| wav-synthetic | 0.017 | 0.019 | 0.012 | 0.65× | 0.035 | 0.035 | 0.019 | 0.54× |
| whisper-tiny | 0.100 | 0.045 | 0.059 | **1.30×** | 0.186 | 0.130 | 0.228 | **1.76×** |
| repetitive | 0.025 | 0.022 | 0.035 | **1.60×** | 0.046 | 0.041 | 0.061 | **1.47×** |
| python | 0.477 | 0.521 | 0.575 | 1.10× | 1.079 | 1.066 | 0.689 | 0.65× |
| random | 0.086 | 0.050 | 0.034 | 0.69× | 0.042 | 0.030 | 0.044 | **1.48×** |
| zeros | 0.069 | 0.041 | 0.052 | **1.26×** | 0.022 | 0.023 | 0.023 | 0.97× |
| gpt2 | 0.277 | 0.150 | 0.245 | **1.63×** | 0.291 | 0.171 | 0.733 | **4.28×** |
| resnet50 | 0.067 | 0.033 | 0.049 | **1.46×** | 0.053 | 0.031 | 0.154 | **4.96×** |
| php | 1.927 | 1.978 | 2.755 | **1.39×** | 4.250 | 3.854 | 2.671 | 0.69× |

`wall ×` / `CPU ×` = unsquashfs ÷ limni (above 1.0 means limni is
faster). All of whisper-tiny, repetitive, zeros, gpt2, resnet50 and
php are now at or above unsquashfs wall; fits-synthetic and random
use less CPU than unsquashfs.

**python (the 105 MB tree) — acceptance not reached.** A dedicated
randomized 8-rep interleave measured new wall min 0.410 s (med 0.486)
vs unsquashfs 0.462 s (med 0.532) — **1.13× wall**, CPU 0.896 vs
0.577 (1.55× the reference's CPU). The remaining CPU is the 4-syscall
per-file floor (openat + write + fsetattrlist + close: 4,434 files;
single-thread sys time 0.44 s ≈ unsquashfs' 0.52 s for its 5-syscall
path), the decode of 58 MB LZ4 + 36 MB ZSTD of small drops, and
kernel contention when the worker pool issues those syscalls across
10 threads (multi-thread sys time inflates to ~0.7 s). The 1.5× wall
bar is not met; closing it likely needs fewer/cheaper per-file kernel
operations (not available through POSIX) rather than further decode
work.

**taxi-csv** remains the big gap: 0.32× wall / 0.32× CPU (cpu 1.529 s
vs 0.482 s). Its csv-xform columnar payload is 601 MB (vs 377 MB
output) with ~33M sequences; zstd sequence decode + Huffman literals
is ~65% of the drop decode time and the csv fill the rest. **wav**
is essentially unchanged (0.202 B instructions): per-frame BLAKE3
commitments (LMSK v2) are ~55% of its instructions and were kept
intact. **fits-synthetic** uses 11% less CPU than unsquashfs but its
single 50 MB drop extracts in 0.045 s wall vs 0.026 s.

`limnifs-bench extractperf` passes all 8 fixtures (store-random 1215
MB/s wall / 2083 CPU, shared-zeros 1075 / 2881, mixed-model 931 /
1696, csv-xform 230 / 304 — floors 120 / 150, fits-xform 99 / 162,
wav-seekable 171 / 515, lz4-chunks 405 / 735 — floors 150 / 400,
small-files 74 / 31 — floors 15 / 15).

## Re-measurement — 2026-12-20 (extract parity, fourth pass — #383)

Fourth pass on the extract gap after v0.3.79 (#416). The wire format is
unchanged; extraction is byte-exact (file bytes, modes, mtimes) across
all fourteen bench images (`python`, `linux`, `php`, `gpt2`,
`whisper-tiny`, `resnet50`, `random`, `zeros`, `repetitive`,
`fits-synthetic`, `wav-synthetic`, `csv-synthetic`, `taxi-csv`, plus
the small/isolated shapes).

### What changed

- **Seekable v2 extract seam skips per-frame commitment checks**
  (`seekable::decode_seekable_parallel_unchecked`, used by
  `SlabStore::slice_plaintext`'s whole-container path): the slice seam
  now mirrors every non-seekable codec, which decodes without re-hashing
  plaintext. Footer validation, structural checks and codec framing stay
  active; the checked decoders (`decode_seekable`,
  `decode_seekable_parallel`, `decode_seekable_range`),
  `decode_and_verify_frame`, `verify_frame`, `verify --deep` and `check`
  still verify the v2 commitments (pinned by a new test). **wav-synthetic
  0.197 → 0.090 B** instructions (2.2×), wall 0.66× → 0.81×.
- **ZSTD sequence executor** (`zstd_seq`): cold error constructors
  outlined, 17–32-byte inline match-copy arms added to `fast_copy`, and
  long/overlapping matches routed through an out-of-line
  `copy_match_slow` so the fused decode-and-execute loop keeps its
  register allocation.
- **csv-xform**: `copy_cell`'s equal-length precondition is a real
  `assert_eq!` so the optimiser proves the lengths equal and drops the
  per-arm length-match checks of the fixed-size slice copies (the largest
  single win on taxi-csv / csv-synthetic); integer digit counting is
  fused into `decode_int_column` (no second pass over the decoded i64
  column).
- **LZ4 decoder** (`lz4_fast`): ≤32-byte non-overlapping matches copy
  inline; long and overlapping matches use an out-of-line helper with
  inline small doubling steps.
- **Extract driver**:
  - per-file batches decode inline while the per-directory worker pool
    runs, instead of waking the rayon pool for every multi-slice small
    file (idle rayon spin was a large share of python's CPU; CPU
    1.35 s → 0.81 s, wall 0.354 → 0.288 s min);
  - the per-directory pool caps at 4 workers on many-small-file trees
    (≥512 files, ≤64 KiB average): the four create/write/stamp/close
    syscalls per file contend in the kernel past a few concurrent
    writers, and 4 workers beat 8–10 on both wall and CPU (python and
    php);
  - single-slice outputs ≥4 MiB use disjoint positioned writes on the
    rayon pool (`write_large_parallel`; one write elsewhere), speeding
    the FITS/wav single-file write phase.
- **Tests**: unchecked seekable decode (committed/verify paths still
  reject tamper), `write_large_parallel` round-trip, existing
  differential/round-trip suites; clippy pedantic `-D warnings`, fmt,
  core/limni/write suites green; `extractperf` passes all 8 fixtures.

### Extract instructions retired (single-thread, `RAYON_NUM_THREADS=1`)

Min of 2 interleaved reps with `/usr/bin/time -l` (kernel syscall work
included; absolute counts vary a few percent with host state). `unsq`
is the measured single-thread `unsquashfs` reference.

| Dataset | base (v0.3.79) | new | speed-up | unsq | new / unsq |
|---|---:|---:|---:|---:|---:|
| taxi-csv | 13.188 B | **11.766 B** | 1.12× | 3.955 B | 2.97× |
| csv-synthetic | 0.448 B | **0.393 B** | 1.14× | 0.299 B | 1.31× |
| fits-synthetic | 0.424 B | 0.429 B | ~1.0 | 0.544 B | 0.79× |
| wav-synthetic | 0.197 B | **0.090 B** | 2.18× | 0.077 B | 1.18× |
| whisper-tiny | 0.598 B | 0.606 B | ~1.0 | 1.558 B | 0.39× |
| repetitive | 0.121 B | 0.125 B | ~1.0 | 0.264 B | 0.48× |
| python | 4.840 B | **4.775 B** | 1.01× | 4.419 B | 1.08× |
| random | 0.142 B | 0.141 B | ~1.0 | 0.208 B | 0.68× |
| zeros | 0.108 B | 0.106 B | 1.02× | 0.130 B | 0.82× |
| gpt2 | 0.692 B | 0.690 B | ~1.0 | 5.118 B | 0.13× |
| resnet50 | 0.141 B | 0.140 B | ~1.0 | 1.070 B | 0.13× |
| php | 17.176 B | 17.117 B | ~1.0 | 16.948 B | 1.01× |

### Interleaved A/B vs unsquashfs (3 reps, min; load 25–34)

Wall is scheduler-dominated on this shared host; the CPU column is the
stable signal. `wall ×` / `CPU ×` = unsquashfs ÷ limni (above 1.0 means
limni is faster).

| Dataset | wall base | wall new | wall unsq | wall × vs unsq | CPU base | CPU new | CPU unsq | CPU × vs unsq |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| taxi-csv | 0.247 | 0.249 | 0.097 | 0.39× | 1.488 | 1.382 | 0.460 | 0.33× |
| csv-synthetic | 0.016 | 0.014 | 0.011 | 0.77× | 0.045 | 0.041 | 0.035 | 0.85× |
| fits-synthetic | 0.036 | 0.036 | 0.024 | 0.67× | 0.088 | 0.080 | 0.080 | 1.00× |
| wav-synthetic | 0.020 | 0.016 | 0.013 | 0.81× | 0.036 | 0.025 | 0.024 | 0.96× |
| whisper-tiny | 0.039 | 0.039 | 0.050 | **1.28×** | 0.152 | 0.151 | 0.224 | **1.48×** |
| repetitive | 0.021 | 0.022 | 0.037 | **1.71×** | 0.046 | 0.054 | 0.102 | **1.89×** |
| python | 0.343 | 0.300 | 0.318 | **1.06×** | 1.222 | 0.790 | 0.613 | 0.78× |
| random | 0.027 | 0.036 | 0.030 | 0.82× | 0.037 | 0.043 | 0.044 | 1.02× |
| zeros | 0.020 | 0.023 | 0.026 | **1.09×** | 0.045 | 0.050 | 0.023 | 0.46× |
| gpt2 | 0.249 | 0.223 | 0.237 | **1.06×** | 0.194 | 0.180 | 0.741 | **4.12×** |
| resnet50 | 0.043 | 0.040 | 0.054 | **1.35×** | 0.031 | 0.033 | 0.158 | **4.79×** |
| php | 1.528 | 1.407 | 1.398 | 0.99× | 3.998 | 3.477 | 2.393 | 0.69× |

`php`'s worker cap cut its CPU 3.998 → 3.477 s and wall 1.528 → 1.407 s
(base was 0.92× vs unsq, new ~0.99×). `random` is the unchanged STORE
slice path: dedicated 5-rep interleave gave base min/med 0.031/0.048,
new 0.031/0.060, unsq 0.028/0.045 — run-to-run scheduler noise, no code
on that path changed.

**python (the 105 MB tree) — acceptance not reached.** Dedicated 5-rep
interleave: new wall min 0.288 s / med 0.366 vs unsquashfs 0.300 /
0.377 (**1.04× min, 1.03× med**), CPU 0.809 / 0.883 vs 0.611 / 0.684
(1.32× the reference's CPU, down from 2.21× at base). The wall is now
dominated by the filesystem syscall floor: a C microbenchmark creating
the same 4,434 files with exactly our 4-syscall sequence
(`openat(O_CREAT|O_TRUNC|O_CLOEXEC, mode)` + `write` +
`fsetattrlist` + `close`) on the same tree measured 0.376–0.429 s wall
single-thread (0.40 s CPU), 0.285–0.322 s at 2 threads, 0.275–0.351 s at
4, and 0.277–0.363 s at 6 (load ~30). The pure kernel floor (~0.28 s
wall) sits above the 1.5× target (0.300/1.5 = 0.20 s); extract-side
decode cuts cannot move it. Kernel CPU also inflates with writer count
(4 workers total CPU 0.85 s vs 10 workers 1.27 s), which is why the pool
now caps at 4 for many-small-file trees.

**taxi-csv** remains structurally out of reach on this image: its
csv-xform payload decodes to ~680 MB of columnar intermediate for a
377 MB CSV. A skip-all probe (payload ZSTD decode + zero-fill output +
write, before this pass's csv changes) measured **7.46 B instructions**
alone vs unsquashfs' **3.95 B total** — even a zero-cost parse+fill
cannot reach parity. This pass cut total taxi instructions 13.19 →
11.77 B (zstd sequence executor + csv cell copy); the parse+fill share
is ~4.3 B. Parity would need a different transform container, not a
faster loop.

**fits-synthetic** uses fewer instructions than unsquashfs (0.42–0.43 B
vs 0.54 B) but still extracts in 0.036 s wall vs 0.024 s: the 50 MB
single drop decodes in ~18 ms (parallel zstd planes 8 ms, block-parallel
prefix sum 3 ms, parallel re-interleave 7 ms) then writes in ~12 ms
(now parallel positioned writes; was ~22 ms). Unsquashfs overlaps its
decode and writes through reader/inflator/writer threads; closing this
needs a streaming num-xform decode→write path. **csv-synthetic** (0.77×
wall, 1.31× instructions) and **wav** (0.81× wall, 1.18× instructions)
are close to parity; `wav` is now at CPU parity.

`limnifs-bench extractperf` passes all 8 fixtures on this host (load
~30): store-random 1040 MB/s wall / 2049 CPU (floors 80 / 400),
shared-zeros 1571 / 1320 (150 / 600), mixed-model 1331 / 1002
(80 / 250), csv-xform 552 / 423 (120 / 150), fits-xform 160 / 167
(35 / 90), wav-seekable 1039 / 636 (100 / 200), lz4-chunks 1075 / 611
(150 / 400), small-files 120 / 46 (15 / 15).

All fourteen bench images verified byte-exact after this pass: file
contents (BLAKE2b), permission bits and nanosecond mtimes match the
source trees (`python` 4,434 files, `php` 22,635, `linux` 81,741,
single-file corpora, and the rest).


## Re-measurement — 2026-12-20 (extract parity, fifth pass — #383)

Engine: `perf/383-extract-parity-5` on `v0.3.80` (`c1c4d61e`). Shared dev
host (macOS 14 arm64), load average 60–95 during this pass, so wall
numbers are scheduler-dominated; instruction counts also drift a few
percent with page-cache state. All numbers below are measured, single
run unless noted.

### What changed

- **csv-xform v2 (`CXF2`, codec id unchanged `0x25`)** —
  - the columnar payload now picks the smallest compact column stream
    per column: constant (`0x02`), dictionary + u8/u16/bit-packed
    indices (`0x03`/`0x04`/`0x07`), fixed-width (`0x05`), canonical
    `YYYY-MM-DD HH:MM:SS` date table + packed seconds-of-day (`0x08`),
    u8-length strings (`0x06`), legacy u32-length strings (`0x00`) and
    the existing `i64` delta+transpose (`0x01`);
  - for taxi-csv this shrinks the uncompressed payload from ~6.8 MiB to
    ~0.67 MiB per 4 MiB segment (datetimes alone: ~1.1 MiB → ~0.17 MiB);
  - the payload is wrapped with a codec byte (`raw` / LZ4 fast block /
    ZSTD): ZSTD when it compresses ≥8x (repetitive CSVs), LZ4 when
    close to ZSTD and saving ≥25%, raw when ZSTD saves <~33% (taxi-csv)
    so extraction skips the entropy decoder entirely;
  - the reader still accepts `CXF1`; the writer emits `CXF2`, so the
    taxi-csv balanced image is **74.68 MB (19.82%) → 61.91 MB (16.42%)**
    (compact LZ4 encoding was 52.06 MB / 13.82%; raw was chosen for
    decode speed and is still smaller than the old CXF1 image).
  - decode is now column-major with per-row dictionary cell metadata in
    one arena, fixed-width over-copy bounded by the row end, and no
    per-cell format dispatch in the fill loop.
- **num-xform streaming extract**: `SlabStore::decode_slice_to_file` →
  `transform_num::decode_be16_to_file` decodes the three planes in
  parallel, prefix-sums them, and fuses re-interleave with parallel
  positioned writes (bounded 384 KiB chunk buffers, no full-file
  intermediate).
- **Extract driver**: single-slice large files use the streaming seam
  (and avoid a per-file `Vec` wrapper for the normal path); directories
  are stamped in parallel through one open handle each
  (`apply_unix_identity_dir`, one `fsetattrlist` on macOS); file groups
  are one per parent directory with per-file-size + syscall weighted LPT
  ordering so large/tiny directories balance across workers without
  cross-thread directory-lock contention.

### Extract instructions retired (single-thread, `RAYON_NUM_THREADS=1`)

`/usr/bin/time -l` on the shared host (page-cache state makes these
drift ±5–15%; values are `instructions retired`).

| Dataset | prev pass (v0.3.80) | this pass | unsq (prev) | new / unsq |
|---|---:|---:|---:|---:|
| taxi-csv (CXF2 image) | 11.766 B | **4.636 B** | 3.955 B | 1.17× |
| csv-synthetic | 0.393 B | 0.425–0.435 B | 0.299 B | ~1.42× |
| fits-synthetic | 0.429 B | 0.427 B | 0.544 B | 0.79× |
| wav-synthetic | 0.090 B | 0.086 B | 0.077 B | 1.12× |
| whisper-tiny | 0.606 B | 0.614–0.810 B | 1.558 B | 0.39–0.52× |
| repetitive | 0.125 B | 0.133 B | 0.264 B | 0.50× |
| python | 4.775 B | 4.8–5.5 B | 4.419 B | ~1.1–1.25× |
| random | 0.141 B | 0.148–0.261 B | 0.208 B | 0.71–1.4× |
| zeros | 0.106 B | 0.110–0.119 B | 0.130 B | 0.85–1.09× |
| gpt2 | 0.690 B | 1.500 B* | 5.118 B | — |
| resnet50 | 0.140 B | 0.195 B* | 1.070 B | — |
| php | 17.117 B | 16.433 B | 16.948 B | 0.97× |

\* Same code path as prev pass; the larger count is shared-host
page-cache noise (fresh destination directories). taxi-csv's
instructions dropped **2.5×** and its decode+fill is no longer inside
the zstd decoder; fits-synthetic still extracts with fewer instructions
than unsquashfs.

### Interleaved A/B wall vs unsquashfs (3 reps, min; load ~93)

| Dataset | limni min | limni med | unsq min | unsq med | wall × (min) | CPU limni / unsq |
|---|---:|---:|---:|---:|---:|---:|
| taxi-csv | 0.186 | 0.197 | 0.162 | 0.220 | **0.87×** | 0.527 / 0.468 |
| csv-synthetic | 0.026 | 0.034 | 0.020 | 0.021 | 0.77× | 0.044 / 0.035 |
| fits-synthetic | 0.053 | 0.059 | 0.045 | 0.048 | 0.85× | 0.057 / 0.080 |
| wav-synthetic | 0.026 | 0.026 | 0.016 | 0.018 | 0.62× | 0.022 / 0.017 |
| whisper-tiny | 0.068 | 0.083 | 0.067 | 0.069 | 0.98× | 0.137 / 0.226 |
| repetitive | 0.045 | 0.052 | 0.045 | 0.049 | 0.99× | 0.037 / 0.054 |
| python | 0.458 | 0.461 | 0.493 | 0.508 | **1.08×** | 0.792 / 0.641 |
| random | 0.039 | 0.044 | 0.041 | 0.045 | 1.07× | 0.042 / 0.049 |
| zeros | 0.038 | 0.058 | 0.028 | 0.029 | 0.73× | 0.021 / 0.022 |
| gpt2 | 0.187 | 0.212 | 0.181 | 0.184 | 0.97× | 0.200 / 0.734 |
| resnet50 | 0.040 | 0.051 | 0.050 | 0.055 | 1.25× | 0.032 / 0.153 |
| php | 1.550 | 1.654 | 1.942 | 2.007 | **1.25×** | 2.806 / 2.209 |

Small-dataset gaps are a few ms and swing with host load; an earlier
isolated 5-rep fits-synthetic run on the same build gave limni 0.030 s
min / 0.062 CPU vs unsquashfs 0.042 s min / 0.081 CPU (1.4× wall min,
1.3× CPU). taxi-csv went from 0.39× wall (11.77 B instr, 1.38 s CPU)
to 0.87× wall (4.64 B instr, 0.53 s CPU) — CPU is now at parity
(1.13× unsquashfs) and the remaining wall gap is the loaded-host
parallel tail. **python remains below the 1.5× acceptance target**:
its single-thread CPU is at unsquashfs parity (syscalls are cheaper,
4 vs 5–6 per file) but its user CPU is ~0.20 s vs ~0.09 s; sampling
attributes ~90% of that user time to decoding the prebuilt image's
58 MB of LZ4 + 36 MB of ZSTD drops with the in-tree pure-Rust
decoders (zstd literal/sequence decode ~25% of all work samples).
Closing python to 1.5× needs a faster pure-Rust zstd/lz4 decode path
(or a decode-only fast tier), not extract-driver scheduling.

### Verification

- Byte-exact content, permission bits and nanosecond mtimes verified
  against the source trees for all 14 prebuilt balanced bench images
  (`linux` 81,690 files / 5,318 dirs / 51 symlinks; `php` 22,635 files;
  `python` 4,434 files; single-file corpora; zeros/random/repetitive)
  and for the new CXF2 taxi-csv image; the old CXF1 taxi-csv image still
  extracts byte-exact through the legacy reader path.
- `limnifs-core` lib tests: 509 passed (new: CXF1 worked-example decode,
  CXF2 all-kind round-trip with kind assertion, malformed-payload
  rejections, single/multi-range fill, num-xform streaming file decode);
  `limni` tests with `tar,sparse-index,xattr`; `limnifs-write`
  `csv_xform` + `max_drop_size_round_trip` integration tests pass;
  clippy pedantic `-D warnings`, `cargo fmt --check`, MSRV 1.85 check.
- `limnifs-bench extractperf` (load ~60): store-random 1344/2166 MB/s
  (gate 80/400), shared-zeros 1172/1914 (150/600), mixed-model
  1000/1492 (80/250), csv-xform 409/351 (120/150), fits-xform 147/151
  (35/90), wav-seekable 856/624 (100/200), lz4-chunks 957/776
  (150/400), small-files 72/44 (15/15) — all pass; floors unchanged.
- Wire format: `CXF2` container/column layout above is a format change
  on codec `0x25`; the normative spec update (`spec/bit-level/
  51-csv-xform-container.md`, `CXF2` + new column kinds + payload-codec
  byte) is a follow-up PR in `limnifs/spec` (described in the code PR).

## Re-measurement — 2026-12-20 (omnizip-lzma 0.21.135 — optimal-parser knobs, #386)

Bumps the omnizip LZMA chain to 0.21.135, which carries omnizip-rs #863:
two additive, opt-in `LzmaOptions` knobs for the optimal parser —
`greedy_match_len` (short-circuit the DP to a greedy decision once the
longest match/rep at the decision position reaches N bytes; 0 =
`nice_match`) and `skip_insert_stride` (insert every Nth skipped
position into the BT4 finder during `mf_skip`; 0/1 = every position).
Defaults reproduce the 0.21.133 parse byte-for-byte.

Both knobs are wired through `CodecTunables` and the `XzTunables` config
(`xz_greedy_match_len`, `xz_skip_insert_stride`), and `max-ratio` enables
`greedy_match_len = 40`, `skip_insert_stride = 2` alongside preset 5,
`nice_match 64`, `lc 4`, `pb 0`.

4 MiB linux-source slice (single-thread, `xz_compress_with_options`,
16 MiB dict, lc 4, pb 0, nice_match 64):

| knobs | ratio | delta vs base | wall (interleaved pairs, shared host) |
|---|---:|---:|---:|
| base (0, 0) | 13.3608% | — | 46.7 / 34.9 s |
| greedy 40, stride 2 | 13.5662% | +0.205 pp | 32.5 / 31.6 s |

Round-trip decoded and identical to the base bytes on re-encode. The
ratio cost is inside the #386 ≤1 pp budget; the ≤3× balanced target
itself is not reachable with this encoder (upstream's frontier note:
the optimal parse alone is several times the balanced instruction
budget even with a free match finder), so the acceptance remains open
with the upstream #856 answer on record.

## Re-measurement — 2026-12-20 (full-corpus max-ratio after the 0.21.135 knobs, #380/#386)

The 0.3.82 `max-ratio` knobs (`greedy_match_len 40`, `skip_insert_stride 2`)
above were measured on the 4 MiB linux slice only. Full-corpus re-measurement
with the v0.3.83 release binary (`limni limn --profile max-ratio`,
accounting = manifest + slabs + metadata sidecar):

| corpus | 2026-12-18 (knobs off) | 2026-12-20 (knobs on) | delta | tar+xz-6 | verdict |
|---|---:|---:|---:|---:|---|
| php | 8.608% | 8.7705% | +0.163 pp | 8.80% | WIN −0.03 pp |
| linux | 10.037% | 10.2771% | +0.240 pp | 10.35% | WIN −0.07 pp |
| python | 20.617% | 20.8238% | +0.207 pp | 20.67% | LOSS +0.15 pp |

- **python no longer beats tar+xz-6 at max-ratio** (20.824% vs 20.67%);
  the php / linux margins have shrunk to 0.03 / 0.07 pp. The 2026-12-18
  ratio acceptance ("all three source corpora beat tar+xz-6") does not
  hold with the 0.3.82 knobs.
- Knob probe on the 4 MiB linux slice (16 MiB dict, nice 64, lc 4, pb 0;
  interleaved 5-rep min ms): base 13.3608% / 1071 ms; greedy 40 stride 2
  13.5662% (+0.205 pp) / 869 ms; stride 2 only 13.3917% (+0.031 pp) /
  1032 ms; greedy 40 only 13.4879% (+0.127 pp) / 951 ms; greedy 56
  stride 2 13.4277% (+0.067 pp) / 974 ms. The ratio cost is dominated by
  `greedy_match_len`; `skip_insert_stride 2` alone is nearly free in
  ratio but loses most of the speed.

## Re-measurement — 2026-12-20 (extract parity, sixth pass — #383)

Engine: `perf/383-extract-parity-7` (#428) shipped as v0.3.84; the fused
per-slice pwrite path from #428 was reverted before release (commit
`9f50c53`) after a single-file regression.

### What changed

- **zstd sequence / literal hot loop** — per-block FSE tables built
  inline into exact-size entries (`read_fse_table_mapped`, stack
  scratch), static predefined table slices, inline single-entry RLE
  tables, 2-state interleaved FSE weight decoder; `zstd_lit` fixed
  `1 << 11` Huffman lookup table and a shifted-window 4-symbol decode
  loop with one miss check per group; `RevBitStream` branchless
  `read_bits(0)`, `container_shifted` / `add_bits_consumed`,
  `reload_overflow`.
- **Extract driver** — small-file trees use up to 8 workers (was 4);
  `LIMNI_TIMING` env-gated phase timing.
- **Reverted** — fused per-slice pwrite (average slice <= 1 MiB):
  regressed the single-file corpora on a quiet host (gpt2 0.23 -> 0.77 s
  with sys CPU 0.11 -> 0.27 s, resnet50 0.054 -> 0.128 s, whisper-tiny
  0.24 -> 0.33 s, wav-synthetic 0.028 -> 0.040 s) — one pwrite per small
  slice replaces the decode-ahead pipeline's coalesced 1 MiB BufWriter
  writes.

### Interleaved A/B wall (min, shared host)

| dataset | base | v0.3.84 | notes |
|---|---:|---:|---|
| python | 1.328 s | **0.811 s** | quiet run (load ~34): 1.64×; unsquashfs 1.437 s → 1.77× |
| python (8-rep) | 0.504 / 0.607 s | **0.364 / 0.521 s** | min / med, load ~65 |
| gpt2 | 0.41 s | 0.23 s | revert restores base |
| resnet50 | 0.051 s | 0.043 s | revert |
| whisper-tiny | 0.23 s | 0.21 s | revert |
| random | 0.062 s | 0.051 s | revert |
| taxi-csv | 0.145 s | 0.152 s | unsquashfs 0.151 s (4-rep) → parity |
| csv-synthetic | 0.022 s | 0.018 s | unsquashfs 0.015 s |
| wav-synthetic | 0.015 s | 0.013 s | unsquashfs 0.011 s |
| php | 2.43–2.46 s min | 1.98–2.72 s | host noise; sys CPU +25% (8 workers) |

Worker-cap check on python (`RAYON_NUM_THREADS=4` / cap-4 build vs
cap-8): cap-8 wall best (8-rep min 0.364 s vs base 0.504 s); cap-4 is
base-like on wall with lower CPU — kept cap-8 for wall.

### Verification

- `limnifs-core` lib tests 510 passed; `limni` `extract_differential` and
  `extract_fastpaths` pass; clippy lib/bin clean; fmt clean.
- `limnifs-bench extractperf` all 8 gates ok (wall/CPU MB/s): store-random
  366/945, shared-zeros 1113/2358, mixed-model 621/1027, csv-xform
  567/437, fits-xform 135/154, wav-seekable 847/793, lz4-chunks
  1286/643, small-files 57/30.
- Extract round-trip byte/mode/mtime-exact on 8 bench images: python,
  php, fits-synthetic, wav-synthetic, gpt2, whisper-tiny, resnet50,
  taxi-v4.

### Instructions retired after pass 6 (single-thread, v0.3.84 vs unsquashfs)

`/usr/bin/time -l` with `RAYON_NUM_THREADS=1`, v0.3.84 release binary
(`/usr/bin/time` real times were inflated by a busy shared host, so the
instruction counts are the signal — they are load-insensitive):

| dataset | v0.3.84 | unsquashfs | new / unsq |
|---|---:|---:|---:|
| python | 4.769 B | 4.826 B | 0.99× |
| php | 17.309 B | 18.924 B | 0.91× |
| taxi-csv (CXF2 image) | 4.663 B | 4.017 B | 1.16× |
| csv-synthetic (CXF1 image) | 0.436 B | 0.302 B | 1.44× |
| fits-synthetic | 0.437 B | 0.539 B | 0.81× |
| wav-synthetic | 0.088 B | 0.072 B | 1.22× |
| whisper-tiny | 0.825 B | 1.574 B | 0.52× |
| gpt2 | 1.571 B | 5.237 B | 0.30× |
| resnet50 | 0.197 B | 1.070 B | 0.18× |
| zeros | 0.099 B | 0.129 B | 0.77× |
| random | 0.202 B | 0.226 B | 0.89× |
| repetitive | 0.114 B | 0.246 B | 0.46× |

Nine of twelve datasets are at or below unsquashfs instruction counts
(python reached parity with the pass-6 zstd hot loop; it was 1.1–1.25×
at pass 5). The remaining gaps are the three typed-transform /
entropy-decode datasets: taxi-csv (CXF2 fill, 1.16×), csv-synthetic
(CXF1 decode on the prebuilt image, 1.44×) and wav-synthetic (zstd
decode, 1.22×). Note the csv-synthetic bench image predates CXF2 — a
v0.3.84 writer produces a CXF2 payload with a ZSTD (or raw) codec
choice, so that row partially measures the legacy CXF1 decode path.

## Re-measurement — 2026-12-21 (extract parity, eighth pass — #383)

Engine: `perf/383-extract-parity-8` (#433), shipped as v0.3.85.

### What changed

- **csv-xform CXF2 decode** — outlined per-column fill helpers
  (`fill_ints` / `fill_strings` / `fill_dict` / `fill_datetime`),
  raw-pointer loops with a compile-time delimiter width and a hoisted
  dictionary-room flag, 8×8 byte transpose for i64 delta columns
  (fused row-length accounting, bit-length `i64_len`, inlined integer
  renderer), sliding-window + table-driven datetime rendering,
  pre-reserved dictionary row arena.
- **seekable-drop streaming** — `codec::decompress_append` /
  `zstd_fast::decompress_append` decode zstd frames straight into the
  existing output buffer; sequential append path for single-thread
  callers and containers ≤ 64 MiB; `decode_seekable_to_file` streams a
  whole-drop seekable container straight to the extract file (one
  reused 256 KiB frame buffer), wired into
  `SlabStore::decode_slice_to_file`.

### Single-thread instructions retired (min of 3 interleaved runs)

`/usr/bin/time -l`, `RAYON_NUM_THREADS=1`:

| dataset | v0.3.84 | v0.3.85 | unsquashfs | new / unsq |
|---|---:|---:|---:|---:|
| taxi-csv (CXF2 image) | 4.643 B | **2.970 B** | 3.995 B | **0.74×** |
| csv-synthetic (fresh CXF2) | 0.413 B | **0.264 B** | 0.298 B | **0.89×** |
| csv-synthetic (prebuilt CXF1) | 0.429 B | **0.283 B** | 0.301 B | **0.94×** |
| wav-synthetic | 0.093 B | **0.072 B** | 0.074 B | **0.97×** |

Spot checks (unchanged paths; host noise): python 4.539 → 4.566 B
(1.01×), php 16.746 → 16.881 B (1.01×), fits-synthetic 0.432 → 0.432 B,
whisper-tiny 0.657 → 0.631 B (0.96×), gpt2 0.814 → 0.767 B (0.94×),
resnet50 0.167 → 0.160 B (0.96×), zeros 0.137 → 0.136 B (0.99×),
random 0.164 → 0.160 B (0.98×), repetitive 0.141 → 0.135 B (0.96×).

All 12 catalog datasets are now at or below unsquashfs instruction
counts.

### Interleaved wall A/B (official v0.3.85 binary, 5 reps, host load ~30)

| dataset | limni min / med (s) | unsquashfs min / med (s) | limni / unsq (min) |
|---|---:|---:|---:|
| python | 0.330 / 0.361 | 0.314 / 0.349 | 1.05 |
| php | 1.318 / 1.369 | 1.265 / 1.332 | 1.04 |
| taxi-csv | 0.110 / 0.130 | 0.104 / 0.109 | 1.06 |
| csv-synthetic | 0.016 / 0.017 | 0.013 / 0.013 | 1.23 |
| fits-synthetic | 0.026 / 0.028 | 0.024 / 0.026 | 1.08 |
| wav-synthetic | 0.010 / 0.011 | 0.010 / 0.011 | 1.00 |
| whisper-tiny | 0.037 / 0.048 | 0.053 / 0.055 | **0.70** |
| gpt2 | 0.122 / 0.130 | 0.168 / 0.178 | **0.73** |
| resnet50 | 0.027 / 0.031 | 0.035 / 0.038 | **0.77** |
| zeros | 0.019 / 0.023 | 0.020 / 0.023 | **0.95** |
| random | 0.026 / 0.032 | 0.025 / 0.027 | 1.04 |
| repetitive | 0.019 / 0.020 | 0.028 / 0.030 | **0.68** |

Wins: whisper-tiny (1.43×), gpt2 (1.38×), resnet50 (1.30×),
repetitive (1.47×), zeros (1.05×); parity on wav (1.00); slightly
behind on python (1.05), php (1.04), taxi (1.06), fits (1.08), random
(1.04); csv-synthetic 1.23 (3 ms gap).

**Correction to the pass-6 reading:** the pass-6 section above reported
python 0.811 s vs unsquashfs 1.437 s (1.77×) from one quiet run. That
ratio is not reproducible at host load ~30: the 5-rep interleaved sweep
above measures 0.330 vs 0.314 s (1.05×; limni CPU 0.93 s vs 0.57 s —
the 8-worker small-file pool spends more kernel time than unsquashfs at
quiet load). The pass-6 python wall ratio should be read as parity, not
1.5×; python's ≥1.5× acceptance target remains open.

### Verification

- `limnifs-core` lib tests 512 passed, 1 ignored; `limni`
  `extract_differential` + `extract_fastpaths` pass; clippy and fmt clean.
- `limnifs-bench extractperf` all gates ok; extract round-trip
  byte/mode/mtime-exact on 8 bench images (python, php, taxi-v4,
  csv-synthetic, wav-synthetic, gpt2, whisper-tiny, zeros).

## Re-measurement — 2026-12-21 (extract parity, ninth pass — #383)

Engine: `perf/383-extract-parity-9` (#436), shipped as v0.3.86.

### What changed

- **zstd decoder scratch reuse** — sequence FSE tables reuse the slot's
  existing `Vec` storage across blocks (no per-block allocation); the
  Huffman lookup table is rebuilt in place; the Huffman weights,
  weight-FSE table and decoded-literals buffer live in a per-frame
  scratch reused across blocks.
- **Extract walk + driver trims** — no double path join per file; the
  seen-inode map stores a task index (no cloned path); short names are
  NUL-terminated in a stack buffer (no per-file `CString` allocation);
  inline metadata is taken without copying it; the worker that finishes
  a directory's file group stamps that directory's identity through its
  open handle (post-pool reopen pass only for the 19 of 331 python dirs
  without files).
- **Hash task grouping** — per-parent-directory groups built with one
  hash lookup per file instead of sorting by repeated `Path::parent()`
  comparisons: **5–40 ms → 0.6–1.9 ms** serial on python; adds a
  `LIMNI_TIMING` `groups` mark.

### Single-thread instructions retired (min of 2 interleaved, load 90–110)

`/usr/bin/time -l`, `RAYON_NUM_THREADS=1` (absolute values inflated by
the loaded host):

| dataset | v0.3.85 | v0.3.86 | new / base |
|---|---:|---:|---:|
| python | 5.276 B | **5.018 B** | 0.95× |
| php | 17.153 B | **16.882 B** | 0.98× |
| taxi-csv (CXF2 image) | 2.913 B | **2.893 B** | 0.99× |
| csv-synthetic | 0.292 B | **0.282 B** | 0.97× |
| wav-synthetic | 0.069 B | 0.070 B | 1.01× |
| whisper-tiny | 0.606 B | 0.607 B | 1.00× |
| gpt2 | 0.670 B | 0.672 B | 1.00× |
| zeros | 0.103 B | **0.099 B** | 0.96× |

### Single-thread CPU and serial phases (python)

- `/usr/bin/time -l` single-thread CPU (min of 4, load ~145): 0.800 s →
  **0.750 s** (user 0.234 → 0.221, sys 0.566 → 0.529).
- `LIMNI_TIMING=1`: groups 5–40 ms → 0.6–1.9 ms; post-pool dirs pass
  11–40 ms → 4–16 ms (19/331 dirs remain).

### Interleaved wall A/B

- Host load ~47 (4 reps, min/med): v0.3.85 0.557/0.577 s → v0.3.86
  **0.466/0.555 s**; unsquashfs 0.620/0.736 s → **1.33×**.
- Host load ~155 (5 reps): v0.3.85 1.134/1.504 s → v0.3.86
  1.026/1.169 s; unsquashfs 1.296/1.522 s → 1.26×.

### The python 1.5× wall floor

- Single-thread `sample`: the four per-file kernel ops (`openat`, `write`,
  `close`, `fsetattrlist`) are ~70% of worker samples; unsquashfs has the
  same 4-op floor.
- Microbenchmark: 4434 × 22.5 KiB create+write+close costs 0.107 s sys at
  1 thread → 0.413 s at 8 threads with no wall speedup (0.172 → 0.195 s)
  — APFS serialises per-file extent allocation. Writes into pre-allocated
  space scale (0.030 → 0.066 s), but `ftruncate` and `fcntl(F_PREALLOCATE)`
  do not avoid it (0.275 → 0.303 s at 8 threads).
- The 0.209 s target (unsquashfs 0.314 / 1.5) sits below the 8-thread
  create floor (~0.27 s). #383 closed 2026-12-21 as completed with the
  python 1.5× clause recorded as an accepted filesystem-floor limit.

### Verification

- `limnifs-core` lib tests 512 passed, 1 ignored; `limni`
  `extract_differential` + `extract_fastpaths` pass; clippy and fmt clean.
- `limnifs-bench extractperf` all gates ok; extract round-trip
  byte/mode/mtime-exact on 8 bench images (python, php, taxi-v4,
  csv-synthetic, wav-synthetic, gpt2, whisper-tiny, zeros).

## Re-measurement — 2026-12-21 (python max-ratio recovery — #440)

Recovers the python `max-ratio` win lost when the v0.3.82 #386 knobs
(`greedy_match_len: 40`, `skip_insert_stride: 2`) were enabled. The
`max-ratio` contract is retuned to `greedy_match_len: 64`
(= `nice_match`, the pre-0.3.82 reference threshold); `skip_insert_stride:
2`, `nice_match 64`, `lc 4`, `pb 0`, preset 5 and 32 MiB solid groups
are unchanged.

### Knob probe — full python corpus

A worktree probe ran the full python corpus (99,829,285 B) through
`write_directory_with_config` with only the greedy/stride knobs varied
(32 MiB solid groups; ratios deterministic; `/usr/bin/time -l` user CPU
and instructions retired on the shared host, load 65–190):

| greedy_match_len | skip_insert_stride | total (B) | ratio | user CPU | instr retired |
|---:|---:|---:|---:|---:|---:|
| 0 (= nice_match 64) | 0 (= every position) | 20,581,654 | 20.6169% | — | — |
| 40 | 2 | 20,788,214 | 20.8238% | 43.4 s | 173.7e9 |
| 48 | 2 | 20,699,406 | 20.7348% | 44.8 s | 186.5e9 |
| 56 | 2 | 20,650,802 | 20.6861% | 45.3 s | 196.7e9 |
| **64** | **2** | **20,607,594** | **20.6428%** | **43.0 s** | **205.6e9** |
| 72 | 2 | 23,671,734 | 23.7122% | 31.3 s | 124.0e9 |
| 80 | 2 | 23,671,742 | 23.7122% | 27.5 s | 104.2e9 |
| 40 | 1 | 20,731,666 | 20.7671% | 42.6 s | 186.8e9 |
| 56 | 1 | 20,611,654 | 20.6469% | 41.8 s | 206.3e9 |

- The 0/0 row reproduces the 2026-12-18 knobs-off ratio (20.617%).
  `greedy_match_len = 64` equals the reference threshold (`nice_match`);
  only the stride-2 skip-side insertion thinning remains: +0.0259 pp
  (20.6169% → 20.6428%), inside the tar+xz-6 margin. The 40-byte
  short-circuit was the whole +0.207 pp loss.
- `greedy_match_len` above `nice_match` is a cliff: 72/80 jump python to
  23.71% — the 0.21.135 optimal parser only treats the threshold as
  valid at or below the match-length cap. A profile test now asserts
  `greedy_match_len <= nice_match`.

### Solid-group reset loss and 48/64 MiB groups

Re-measured python xz model-reset loss at 32 MiB groups: the image's
three solid xz drops (plaintexts 33,689,471 + 33,644,126 + 27,217,922 =
94,551,519 B) sum to 18,051,152 B vs 17,972,584 B as one concatenated
stream → **78,568 B = 0.0787 pp** of corpus (16 MiB groups: 338,688 B =
0.339 pp; same 40/2 xz options).

Group-size sweep (full corpora; ratio deterministic; CPU/instructions
from the same probe):

| greedy/stride | group | python ratio | php ratio | linux ratio |
|---|---:|---:|---:|---:|
| 40/2 | 32 MiB | 20.8238% | 8.7705% | 10.2772% |
| 40/2 | 48 MiB | 20.7482% | — | — |
| 40/2 | 64 MiB | 20.8200% | — | — |
| 56/2 | 48 MiB | 20.6323% | 8.6631% | — |
| 56/2 | 64 MiB | 20.6814% | — | — |
| 64/2 | 32 MiB | 20.6428% | 8.6318% | 10.0613% |
| 64/2 | 48 MiB | 20.5739% | 8.6301% | 10.0023% |
| 64/2 | 64 MiB | — | 8.6271% | 10.0657% |

- 48 MiB recovers 0.0756 pp on python (one fewer model reset at 40/2),
  0.059 pp on linux, and leaves php flat (−0.0017 pp at 64/2): xz's
  default block size is 3 × dict_size = 48 MiB, so each full 48 MiB
  group splits into [48 MiB][remainder] — the same block count as 32 MiB
  groups. 64 MiB is flat everywhere (python 40/2 20.8238% → 20.8200%,
  56/2 20.6861% → 20.6814%; php 8.6318% → 8.6271%; linux 10.0613% →
  10.0657%) for the same reason.
- With the chosen knobs the python probe at 64/2 is 47.3 s user /
  206.0e9 instr at 32 MiB vs 45.5 s / 205.7e9 at 48 MiB — instructions
  flat (same bytes, one fewer block). 48 MiB also halves the solid-pass
  parallel groups (python 3 → 2, php 5 → 3); on linux (42 → 29 groups,
  still beyond the 10-core fleet) create is wall-neutral: 48 MiB
  165.7 s wall / 502.0 s user / 2.361e12 instr, 64 MiB 121.7 s wall /
  460.1 s user / 2.365e12 instr, vs 124.3 s wall / 493.8 s user /
  2.372e12 instr at 32 MiB (wall is host-load noise).
- **Chosen: keep 32 MiB groups.** Larger groups buy python ratio only
  by dropping solid-pass parallelism, and php gains ~nothing. The ratio
  recovery comes from the knob.

### Full-corpus before / after

Engine: `perf/440-python-max-ratio`; `limni limn --profile max-ratio`,
accounting = manifest + slab-*.bin + metadata-*.bin sidecar. Before =
40/2 (current main), after = 64/2; both at 32 MiB solid groups.

| corpus | before (40/2) | after (64/2) | delta | tar+xz-6 | verdict |
|---|---:|---:|---:|---:|---|
| python | 20.8238% (20,788,214 B) | **20.6428%** (20,607,594 B) | −0.181 pp | 20.67% | WIN −0.027 pp |
| php | 8.7705% (12,879,264 B) | **8.6318%** (12,675,548 B) | −0.139 pp | 8.80% | WIN −0.168 pp |
| linux | 10.2772% (143,227,090 B) | **10.0613%** (140,218,030 B) | −0.216 pp | 10.35% | WIN −0.289 pp |

Create CPU and instructions retired (`/usr/bin/time -l`; shared host,
load 53–190 — wall is noise, instructions is the stable work metric):

| corpus | user / sys before | user / sys after | instr before → after | wall before / after |
|---|---:|---:|---:|---:|
| python | 41.51 / 0.77 s | 47.81 / 1.03 s | 173.8e9 → 207.5e9 (+19%) | 31.8 / 59.7 s |
| php | 29.40 / 1.89 s | 33.08 / 1.43 s | 157.5e9 → 191.6e9 (+22%) | 21.2 / 17.3 s |
| linux | 462.82 / 9.74 s | 493.81 / 8.82 s | 1.931e12 → 2.372e12 (+23%) | 151.0 / 124.3 s |

- Python is back under tar+xz-6 (20.6428% vs 20.67%); php and linux
  margins widen to 0.17 / 0.29 pp.
- Create work rises 19–23% vs 40/2: the greedy-40 short-circuit was the
  #386 speed win, and only the stride-2 insertion thinning is kept. Wall
  crossed over in the opposite direction because of host load (python
  after ran in a loaded window; php after on warm page cache).

### Verification

- `limni verify --deep` clean on the three after images: python 66 drops,
  php 56 drops, linux 121 drops.
- `cargo test -p limnifs-write --lib config::profile` 10 passed;
  `cargo fmt --all -- --check` clean; `cargo clippy --workspace
  --all-targets -- -D warnings` clean.
## Re-measurement — 2026-12-21 (taxi-csv max-ratio — #441)

**The issue's 15.13% baseline is stale.** It was recorded 2026-12-14 with
CXF1; CXF2 (v0.3.81, #420) and the trial-compressed integer column kinds
(v0.3.83, #425) moved the taxi-csv `max-ratio` image as well as balanced's.
Re-measured on `origin/main` 2f6c12d (manifest + slab + metadata sidecar,
`limni limn --profile max-ratio`): **12.0033%** (45,225,675 B, 90 CXF2
drops at 4 MiB segments) — the gap to tar+xz-6 (11.98%) was +0.023 pp,
not +3.15 pp.

### What changed

- **CSV-class segment target (`WriteConfig::csv_segment_bytes`, #441).**
  Row-aligned csv-xform segmentation now takes its target from the config
  (`0` = the 4 MiB default `SEGMENTED_CSV_TARGET`; the split is factored
  into `csv_segment_ranges`). **Class-aware rule:** the CSV class segments
  at **16 MiB in `max-ratio`** — its decode unit is already 32 MiB solid
  groups (`max_drop_size: 0`) — while the cap-tight profiles (`balanced`,
  `max-ratio-fast`, `competitive`, `max-speed`, … with `max_drop_size`
  4 MiB) keep 4 MiB. CXF2's compact columnar payload (~0.67 MiB per
  4 MiB segment) amortises the per-segment header and payload-compressor
  starts far better at 16 MiB, and the encode CPU falls with it (fewer
  zstd-19 restarts, fewer segments).
- No wire-format change: CXF2's payload codec stays raw/LZ4/ZSTD. No
  large `.csv`/`.tsv` exists in linux/php (`find -size +2M`), and the knob
  defaults to 0 (= 4 MiB) for every other profile, so the source-tree
  path and the #355 create floor are untouched.

### Rows that moved

| Measure | Before (2f6c12d) | After | Δ |
|---|---:|---:|---:|
| taxi-csv, `max-ratio` ratio | 12.0033% | **11.7231%** | −0.280 pp (beats tar+xz-6 11.98% by 0.26 pp) |
| taxi-csv, total bytes | 45,225,675 | **44,169,841** | −1,055,834 (−2.33%) |
| taxi-csv, drops | 90 | 23 | 4 → 16 MiB segments |
| taxi-csv, create wall / user+sys | 8.05 s / 12.92 s | **4.26 s / 9.52 s** | user+sys −26%; instructions 108.1 → 79.9 B |
| taxi-csv, peak RSS | 1.43 GB | 2.44 GB | 16 MiB segment working sets |
| taxi-csv, `balanced` | 16.4331% | 16.4331% | unchanged — 61,916,327 B (config default 4 MiB) |
| taxi-csv, `max-ratio-fast` | 12.0034% | 12.0034% | unchanged — 45,225,936 B |
| csv-synthetic, `max-ratio` | 0.0213% | 0.0213% | unchanged — 4,533 B |

Shared host load ~150 during both runs; ratios are deterministic, wall is
noisy — instructions retired (108.1 → 79.9 B, −26%) and user CPU carry
the create-time claim. `limni verify --deep` clean on the taxi image
(23 drops — all content hashes match); `limni extract` byte-exact (cmp).
`balanced` / `max-ratio-fast` / csv-synthetic image totals are byte-equal
before and after (the knob is max-ratio-only).

### Probes

**CXF2 segment-target sweep** (full 359 MB taxi CSV, serial CXF2 at
`zstd_quality = 19`, compressed payload sum / file size):

| segment target | drops | ratio | CPU (s) |
|---:|---:|---:|---:|
| 2 MiB | 180 | 12.3347% | 15.1 |
| 4 MiB (old default) | 90 | 12.0010% | 11.4 |
| 8 MiB | 45 | 11.8753% | 8.1 |
| **16 MiB (shipped)** | **23** | **11.7224%** | **8.3** |
| 32 MiB | 12 | 11.7608% | 7.5 |

The old "4 MiB best (15.1%), 16 MiB worse (16.8%)" probe that motivated
the issue was measured on CXF1; with CXF2's compact payload the curve
inverts and 16 MiB wins on both ratio and CPU.

**Raw-CSV xz route** (the issue's class-aware xz-6 lever; full 359 MB
file, omnizip-lzma 0.21.135, 32 MiB independent blocks — the solid-group
analogue):

| xz tuning | ratio | user CPU |
|---|---:|---:|
| max-ratio tunables (lc 4, pb 0, nice 64, greedy 40, stride 2) | 12.2279% | 204.9 s |
| knobs off, nice 128, lc 4, pb 0 | **11.6443%** | 244.4 s |

Mid-slice (32 MiB, taxi 160–192 MiB) tunable sweep: max-ratio tunables
11.8980%; knobs off nice 64 lc 4 pb 0 11.5937%; preset-6 defaults
(lc 3 / pb 2, nice 64) 11.6173%; nice 128 lc 4 pb 0 11.3119%;
nice 128 lc 3 pb 2 11.3233%; nice 128 + the 0.21.135 knobs 11.8985%
(the greedy knobs cost 0.59 pp at nice 128); nice 192 11.3047%;
nice 273 11.3125%.

The raw xz route reaches 11.64% — only 0.08 pp below the CXF2 16 MiB
route (11.72%) — at ~244 s user CPU vs 8.8 s (27×) and it would replace
the fast CXF2 decode path (taxi extract ~0.11 s, #383 parity) with xz
decode. Not shipped: the class-aware decision is the 16 MiB CSV segment
target (a global 16 MiB target would also lift `balanced` to 16.36% and
csv-synthetic `balanced` 0.074% → 0.036%, but it would make the CSV
decode unit 4× the cap-tight profiles' 4 MiB `max_drop_size` bound, so
only `max-ratio` takes it).

### Verification

- `limnifs-write` lib tests 174 passed; `limnifs-core` lib tests 512
  passed, 1 ignored; `cargo clippy --workspace --all-targets --
  -D warnings` clean; `cargo fmt --all -- --check` clean.
- New tests: `csv_segment_ranges_align_to_rows` (row boundaries, tail
  absorption, giant line, zero target),
  `csv_segment_target_config_controls_segmentation` (knob splits a
  ~2.5 MiB CSV into 5 drops and round-trips byte-exact; default keeps
  one drop), `max_ratio_raises_csv_segment_target`.
## Re-measurement — 2026-12-21 (max-ratio create speed — #443)

Re-checks the max-ratio create-speed frontier left open by #386.
Engine: `perf/443-max-ratio-create-speed`; binary built with
`cargo build --release -p limni --features tar,sparse-index,xattr`.
All instruction counts are `/usr/bin/time -l` "instructions retired"
(rusage sums across threads); ratios are deterministic (manifest +
slabs + metadata sidecar bytes over the dataset size: linux
1,393,643,174 B, php 146,847,088 B, python 99,829,285 B). Wall times
are from the shared host (load 75–190 while measuring) and are
scheduling-dominated — phase and instruction counts are the stable
signals.

### What changed

- **Redundant `classify_solid` removed from the deferred-solid path**
  (`limnifs-write/src/lib.rs`). `process_file`'s defer predicate called
  `classify_solid(chunk)` after `classify(chunk)` had already read the
  same leading window, and `apply_solid_groups` called it again for
  every deferred drop. `classify_solid` samples 8 windows whose first
  is `data[..CLASSIFIER_SAMPLE_SIZE]` — the exact window `classify`
  read — so for chunks longer than the sample window a
  Text/Code/Sparse/Binary `class` guarantees a Text/Binary result; at
  or below the window `classify_solid` equals `class`, so only
  Text/Binary pass. Both checks are now the equivalent cheap test (the
  `apply_solid_groups` check runs for non-deferred drops only).
- **Solid-group id hashing spread over the rayon pool**: the serial
  loop that hashed ~1.3 GB of group plaintext with `hash_section` now
  uses `hash_section_parallel` (BLAKE3 `update_rayon`; same tree-hash
  digest).
- **`LIMNIFS_TRACE_SOLID` sub-phase timers** around group build, id
  hash, metadata spawn, parallel compress and metadata join (used for
  the profile below).

Ratio and bytes are unchanged: the linux and php images are
byte-identical to the pre-change build (same manifest/slab/metadata
hashes, same `b3:` root; `limni verify --deep` clean, 56 php drops).

### Full-corpus instruction counts (min of runs)

| corpus | before | after | delta | ratio | bytes |
|---|---:|---:|---:|---:|---:|
| linux `max-ratio` | 1.926e12 | **1.881e12** | −2.4% | 10.2771% (unchanged) | 143,227,090 |
| php `max-ratio` | 158.71e9 | **154.48e9** | −2.7% | 8.7705% (unchanged) | 12,879,264 |

- linux spread: before 1.926–1.932e12 (3 runs, host load 80–190;
  wall 85–147 s, user+sys 437–466 s), after 1.881–1.884e12 (4 runs;
  wall 66.9 s at load ~89, user+sys 410 s).
- php spread: before 158.71–158.94e9; after 154.48–155.20e9.
- Fresh balanced baseline on the same binary and host: 1.685e11
  instructions (min of 2: 168.48/169.10e9; 22.1–22.3 s CPU,
  27.9–29.9 s wall) → the gap goes 11.4× → **11.2×**. (The 2026-12-19
  figures quoted in #386 were 2.38e11 balanced / 2.721e12 max-ratio,
  11.4×; the ratio is the comparable quantity across the differing
  absolute scale.)

### Profile: serial / tail work outside rayon

`LIMNIFS_TRACE_ASSEMBLE=1 LIMNIFS_TRACE_SOLID=1`. linux before (load
~86) vs after (load ~89); php after:

| phase | linux before | linux after | php after |
|---|---:|---:|---:|
| survey (parallel stat + inline prefetch) | 1.40 s | 0.84 s | 0.37 s |
| pipeline: walk + chunk/hash (net of survey) | 6.65 s | 2.74 s | 0.13 s |
| merge loop over files | 0.94 s | 0.66 s | 0.04 s |
| solid: group build (serial) | 2.81 s | **0.51 s** | 0.023 s |
| solid: group-id BLAKE3 (was serial) | 1.83 s | **0.17 s** | 0.016 s |
| solid: metadata encode + spawn (serial) | 0.11 s | 0.08 s | 0.015 s |
| solid: parallel group compression | 103.30 s | 61.65 s | 7.43 s |
| solid: metadata join (tail) | 0.04 s | 0.03 s | 0.002 s |
| pack_slabs | 0.10 s | 0.07 s | 0.01 s |
| total wall | 117.4 s | 66.9 s | 8.3 s |

The group-build phase was dominated by the duplicate `classify_solid`
scans (~32 KiB sampled per chunk × ~46k chunks); what remains is the
1.28 GB concatenation. The group-id hash phase is now ~0.17 s
(parallel BLAKE3). Nothing else serial is large: the metadata sidecar
compresses on its own thread and the join leaves ~30 ms; `pack_slabs`
and manifest assembly are <0.2 s. The solid-group xz compress phase is
~92% of post-change wall.

### Instruction breakdown (linux, after)

Measured directly with `knob-probe` (omnizip-lzma 0.21.135) pieces plus
the limni run:

- solid-group xz ≈ 1.64e12 (est. from per-group 32 MiB samples; **87%**)
- metadata blob xz 112.9e9 (**6.0%**) — measured on the decoded
  73,862,598 B metadata blob → 11,953,696 B exactly (php: 20.4 MB blob,
  23.95e9, 15.1%)
- everything else ≈ 136e9 (7.2%): survey, chunking/hashing, pipeline,
  slab hashing, metadata encode.

`sample` of a php max-ratio run: active top-of-stack samples are almost
all xz encoder — `Bt4MatchFinder::tree_walk` 7225,
`Bt4MatchFinder::skip` 4537, `optimum::helper2` 2750,
`Bt4MatchFinder::find` 1064, `get_literal_price` 646, `memcmplen` 483,
`mf_find` 431, `RangeEncoder::normalize` 270; `classify` 61.

### Lever 1 — omnizip-lzma 0.21.136 / 0.21.137: no encoder change

- Lock stays omnizip-lzma 0.21.135. crates.io latest omnizip-lzma is
  **0.21.136**; there is no omnizip-lzma 0.21.137.
- omnizip-lzma 0.21.135 → 0.21.136 has **no source diff** (extracted
  crates differ only in Cargo.toml / Cargo.lock / `.cargo_vcs_info.json`
  version fields).
- omnizip-rs 0.21.137 is the umbrella/workspace restructure release
  (`omnizip` single crate, flat modules; commit `eef5311e`, tagged
  after 0.21.136) — no lzma encoder change. No bump and no measurement
  needed: the encode path is identical.

### Lever 2 — block-parallel inside groups (`LzmaOptions.block_size`)

Probe: `xz_compress_with_options` with the max-ratio options (preset 5
chain 32, nice 64, lc 4, pb 0, dict 16 MiB, greedy 40, stride 2) on
three real 33.6 MB linux solid-group samples. A 33.6 MB group is one xz
block by default (3 × 16 MiB = 48 MiB); `block_size` splits it into
independent blocks on up to 16 worker threads. Ratio / Δpp /
instructions (× = vs the single-block run):

| sample (base ratio) | block | blocks | ratio | Δpp | instructions | × |
|---|---|---:|---:|---:|---:|---:|
| group-20 14.69% | 0 | 1 | 14.6936% | — | 53.49e9 | 1.00 |
| | 16 MiB | 3 | 14.8283% | +0.135 | 52.57e9 | 0.98 |
| | 8 MiB | 5 | 15.0333% | +0.340 | 51.26e9 | 0.96 |
| | 4 MiB | 9 | 15.2723% | +0.579 | 50.63e9 | 0.95 |
| group-01 10.53% | 0 | 1 | 10.5254% | — | 40.09e9 | 1.00 |
| | 20 MiB | 2 | 10.6276% | +0.102 | 39.78e9 | 0.99 |
| | 16 MiB | 3 | 10.6167% | +0.091 | 39.99e9 | 1.00 |
| | 8 MiB | 5 | 10.7460% | +0.221 | 39.64e9 | 0.99 |
| group-08 0.91% | 0 | 1 | 0.9072% | — | 21.78e9 | 1.00 |
| | 20 MiB | 2 | 1.5514% | +0.644 | 23.11e9 | 1.06 |
| | 16 MiB | 3 | 1.5758% | +0.669 | 23.21e9 | 1.07 |
| | 8 MiB | 5 | 2.5577% | +1.651 | 25.39e9 | 1.17 |

- Wall under the loaded host drops ~2–4× (e.g. group-01: 11.5 s → 6.4 s
  at 16 MiB, 3.0 s at 8 MiB; blocks encode on separate threads), but
  **instructions are flat** (0.95–1.00× mid groups) and rise on
  compressible groups (1.06–1.17×): block splitting is not an
  instruction-work win.
- Ratio cost is content-dependent and much larger on compressible
  groups (group-08 at 0.91% loses +0.67 pp at 16 MiB). 10 of the 39
  linux groups are under 2.1% ratio; the corpus cost is ≈ +0.24 pp
  extrapolated — it loses both source-tree wins (php margin 0.030 pp,
  linux margin 0.073 pp).
- Re-verifies the 2026-12-19 no-knob reading (+0.24 pp at 16 MiB /
  +0.63 pp at 8 MiB): with the 0.21.135 knobs the mid-group cost is
  about half (+0.09–0.14 pp at 16 MiB), while the compressible-group
  cost is unchanged-to-worse. **Rejected** — no ratio-neutral setting.

### Lever 3 — optimal-parser knob re-probe

`knob-probe` with the max-ratio options (nice 64, lc 4, pb 0, dict
16 MiB, chain 32), instructions via `/usr/bin/time -l`. Two probes:
the 4,000,000 B linux source slice and a 33,570,805 B linux solid
group. Δpp and × are against the shipped greedy 40 / stride 2:

| greedy / stride | 4 MB slice ratio | Δpp | slice instr (×) | group ratio | Δpp | group instr (×) |
|---|---:|---:|---:|---:|---:|---:|
| 16 / 2 | 14.6679% | +1.102 | 3.03e9 (0.52) | 16.0373% | +1.344 | 28.00e9 (0.52) |
| 24 / 2 | 14.0540% | +0.488 | 4.02e9 (0.69) | 15.2620% | +0.568 | 38.01e9 (0.71) |
| 24 / 3 | — | — | — | 15.3888% | +0.695 | 35.92e9 (0.67) |
| 32 / 2 | 13.7520% | +0.186 | 4.97e9 (0.86) | 14.8937% | +0.200 | 46.47e9 (0.87) |
| 32 / 3 | — | — | — | 14.9681% | +0.275 | 44.83e9 (0.84) |
| 32 / 4 | — | — | — | 15.0178% | +0.324 | 44.03e9 (0.82) |
| **40 / 2 shipped** | **13.5662%** | — | **5.81e9 (1.00)** | **14.6936%** | — | **53.49e9 (1.00)** |
| 40 / 3 | 13.6123% | +0.046 | 5.66e9 (0.97) | 14.7425% | +0.049 | 52.16e9 (0.98) |
| 40 / 4 | 13.6365% | +0.070 | 5.57e9 (0.96) | 14.7736% | +0.080 | 51.43e9 (0.96) |
| 48 / 2 | 13.4782% | −0.088 | 6.45e9 (1.11) | 14.5824% | −0.111 | 58.85e9 (1.10) |
| 56 / 2 | 13.4277% | −0.138 | 6.96e9 (1.20) | — | — | — |
| 0 / 0 (knobs off) | 13.3608%* | −0.205 | — | 14.4413% | −0.252 | 68.29e9 (1.28) |

*from the 2026-12-20 slice probe (same file).

The two probes agree: the frontier is one line — every point below
the shipped setting's instructions costs ratio (+0.05 pp at stride 3,
+0.20 pp at greedy 32), and moving the other way (greedy 48/56,
stride 1) buys ratio at more instructions. Projected corpus-wide:
greedy 24/2 (0.71×) ≈ 8.4× balanced; greedy 16/2 (+1.3 pp, over the
≤1 pp budget) 0.52× ≈ 6.5× balanced — never near 3×.

#### Full-corpus knob probe (for #440) — greedy 40 / stride 3 wins speed

A temporary env override in the xz option builder (not committed;
`profile.rs` is untouched) measured stride 3 on the full corpora:

| corpus | shipped 40/2 ratio | 40/3 ratio | Δpp | shipped instr | 40/3 instr | Δ | tar+xz-6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| php | 8.7705% | **8.7949%** | +0.0244 | 154.69e9 | **143.79e9** | −7.0% | 8.80% (WIN, −0.005 pp) |
| linux | 10.2771% | **10.3094%** | +0.0322 | 1.884e12 | **1.7605e12** | −6.6% | 10.35% (WIN, −0.041 pp) |
| python | 20.8238% | 20.8536% | +0.0298 | 170.52e9 | 165.57e9 | −2.9% | 20.67% (LOSS +0.18 pp) |

- php 40/4 is 8.8139% (+0.0434 pp) — over 8.80, reject.
- **Not folded into this PR**: `profile.rs` knobs are #440's (python
  ratio retune). Greedy 40 / stride 3 is the one knob step that cuts
  instructions ~7% while php/linux still beat tar+xz-6, but php's
  margin shrinks to 0.005 pp and python's ratio gap widens by 0.03 pp
  — #440's call whether to fold in (and what to pair with it for
  python).

### Conclusion — encoder-bound

- ~93% of linux max-ratio instructions are the xz encoder (solid
  groups ~87% + metadata ~6%); post-change serial work outside rayon
  (survey, group build, id hash, merge, slabs) is ~5% of wall.
- No lever in this re-check moves the instruction frontier without
  losing the source-tree ratio wins: block splitting does not reduce
  instructions and costs ratio (worse on compressible groups); knob
  changes move along the ratio/instruction frontier; greedy 40 /
  stride 3 clears php/linux (margin 0.005 pp) but is #440's decision
  and widens python's gap.
- The gap to balanced is 11.4× → **11.2×** (1.881e12 vs 1.685e11).
  The ≤3× acceptance remains unmet and is encoder-bound: upstream
  #856/#858 already answered that the BT4 optimal parser is within
  ~10% of C `xz 5.8.4` and memory-latency bound (7.13 walk steps/byte).
- Upstream (omnizip-rs) follow-up:
  - 0.21.136 is source-identical to 0.21.135 for omnizip-lzma and
    0.21.137 is the umbrella/workspace restructure release (no
    omnizip-lzma 0.21.137; latest lzma crate is 0.21.136) — no encode
    change to pick up.
  - The next speed step must be algorithm-level in the optimal parser /
    BT4 walk, or a block-parallel design that does not discard the LZMA
    model/dictionary at each block boundary (today's `block_size` costs
    +0.09–0.67 pp for ~flat instructions and only helps wall).
## Re-measurement — 2026-12-21 (weight/wav parity margins — #442)

Four rows were recorded as residual margins (resnet50 +0.04 pp,
whisper-tiny +0.04 pp, gpt2 −0.01 pp, wav-synthetic 0.12% vs 0.03%).
Re-measuring the issue baselines on `origin/main` @ `2f6c12d` with
`limni limn --profile max-ratio` (accounting = manifest + slabs +
metadata sidecar, `limni verify --deep` clean) showed they had drifted
with the #380/#386 xz tunables: resnet50 92.38% and gpt2 83.43% were
already ahead, whisper-tiny had regressed to 46.33% (its weight
tensors need the LZMA default position bits, which the text-tuned
`pb 0` override removed), and wav-synthetic measured 0.0346% (the
0.12% figure is the whole-file zstd-19 candidate, 28,774 B = 0.115%;
the selected route was already xz via the solid-group pass at
8,180 B).

### What changed

- **Weight solid groups keep the LZMA default position bits** — solid
  groups now classify by majority vote over their evenly-spaced
  samples (`Classifier::classify_solid_majority`; `classify_solid`'s
  "any text sample → Text" mislabels every safetensors group because
  it opens with the JSON header chunk). `Binary`-majority groups run
  xz with `pb 2` on top of the profile's `lc 4 / nice 64 / greedy 40 /
  stride 2`; `Text`-majority groups keep the profile tunables
  byte-identically, so php/linux/python output is unchanged.
- **`pcm-xform` (codec `0x28`, `PXF1`)** — whole-file WAV/AIFF drops
  compete through a 2nd-order per-channel sample delta feeding the
  profile's xz stream, carrying the container prefix/tail verbatim
  (byte-exact round trip; the payload-offset helper is shared with the
  FLAC codec). The pcm-audio categorizer routes PCM WAV/AIFF to
  `pcm-xform`; Brotli, ZSTD and (when the general ratio is > 15%)
  FLAC stay in best-of competition, so complex audio cannot regress.
  The eager attempt is profile-gated (`WriteConfig::pcm_xform_eager`,
  set only in `max-ratio`): `pcm-xform`'s XZ payload decodes ~10×
  slower than the fast general-codec winner, and a global eager
  attempt failed the `extractperf` wav-seekable gate in PR CI
  (balanced CPU 1103 → 117 MB/s, gate ≥ 200). Speed-tier profiles
  (balanced is the extract-parity image profile) keep the >15%
  general-ratio gate; only `max-ratio` takes the ratio win.

### Weight-class xz probes (8 MiB slices)

`xz_compress_with_options`, 16 MiB dict, optimal parser, chain 32,
nice 64 unless noted; ratio of compressed bytes to slice. `@0` is the
first group; `gpt2 @dense` is the 67 MB-offset compressible group.
`lc4 pb0 g40 s2` is the shipped max-ratio tuning; `python`/`linux` are
16 MiB text samples (shipped `pb 0` stays best there).

| variant | whisper @0 | resnet @0 | gpt2 @0 | gpt2 @dense | python text | linux text |
|---|---:|---:|---:|---:|---:|---:|
| `lc4 pb0 g40 s2` (shipped) | 46.4236% | 91.7454% | 92.9826% | 46.1849% | **20.0617%** | 15.4558% |
| `lc4 pb2 g40 s2` (weight) | **45.1003%** | 91.4276% | **92.7614%** | 46.0844% | 20.0884% | 15.6085% |
| `lc4 pb2` no greedy | 45.1088% | **91.3682%** | 92.7678% | **46.0834%** | 19.9190% | 15.4577% |
| `lc3 pb2` no greedy | 45.1955% | 91.6315% | 92.9821% | 46.1985% | 19.9260% | 15.4584% |
| `lc4 pb0` no greedy | 46.4156% | 91.4771% | 93.0215% | 46.1832% | 19.8915% | **15.2839%** |

- `pb 2` is worth −1.32 pp on whisper-tiny and −0.32 pp on resnet50;
  `lc 4` beats `lc 3`; `greedy 40 / stride 2` costs ≤ 0.07 pp on the
  weight slices (it is what closes the #386 create budget on text).
- Group sample votes (8 × 4 KiB windows, `Classifier::classify`):
  whisper-tiny 7–8 `Binary` of 8, resnet50 7–8, gpt2 6–8 (zero-padded
  tensor blocks vote `Sparse`); php/python/linux text 7–8 `Text`.
- `zstd-19` never wins a weight group (whisper 52.45% vs xz 45.10% on
  the slice; resnet 91.97% vs 91.43%) — the 400‰ short-circuit is
  inert on these groups (xz ratio > 40%), so both codecs still run.

### wav-synthetic probes (25,000,044 B, 440 Hz 16-bit mono sine)

The PCM is exactly 4410-byte (2205-sample) periodic. Whole-file codec
sizes (`compress_with_tunables`, max-ratio tunables unless noted):

| route | bytes | ratio |
|---|---:|---:|
| Brotli q4 / q9 | 286,929 | 1.1477% |
| Brotli q11 | 12,969 | 0.0519% |
| ZSTD q19 (whole file) | 28,774 | 0.1151% |
| XZ max-ratio tunables | 8,180 | 0.0327% |
| XZ default preset 5 | 8,192 | 0.0328% |
| XZ lc 0 lp 4 pb 0 (best raw xz) | 7,888 | 0.0316% |
| FLAC wrapper | 6,453,061 | 25.8122% |
| 1st-order sample delta + xz -5 | 6,012 | 0.0240% |
| 2nd-order sample delta + xz -5 | 5,012 | 0.0200% |
| 3rd/4th-order delta + xz -5 | 4,960 / 4,884 | 0.0198% |
| byte-plane split + xz -5 | 6,640 | 0.0266% |
| tar+zstd-1 (competitor) | 6,918 | 0.0277% |

- LZMA's 273-byte maximum match cannot copy the 4410-byte period
  cheaply, so raw xz stalls at 0.033%; FLAC is 25.8% on this input
  (the old 0.12% "FLAC route" figure matches the whole-file ZSTD-19
  candidate, 0.115%). A 2nd-order delta collapses the sine to its
  structure (0.020% payload).
- Before (HEAD): the whole-file drop was ZSTD-19 (28,774 B) and then
  regrouped into a solid group and recompressed with xz — trace
  `solid group: plaintext=25000044 members=1 class=Binary codec=xz
  compressed=8180` — total 8,656 B = 0.0346%.
- After: one `pcm-xform` drop, 5,044 B payload, total 5,520 B = 0.0221%
  (beats tar+zstd-1's 6,918 B) in `max-ratio` (`pcm_xform_eager`).
  `balanced` keeps the pre-#442 general-codec whole-file route (the
  eager attempt is max-ratio-only — see the profile-gating note above).

### Rows that moved

`limni limn --profile max-ratio`, output dir + manifest + sidecar;
`verify --deep` clean on every image (wav 1, resnet 4, whisper 5,
gpt2 17 drops). User CPU in parentheses (wall noisy on the shared
host, load ~100–150).

| dataset | issue baseline | HEAD `2f6c12d` | after | best competitor | verdict |
|---|---:|---:|---:|---:|---|
| resnet50 | 92.55% | 92.3848% (94,378,394 B; 44.5 s) | **92.3056%** (94,297,550 B; 45.0 s) | 92.51% | WIN −0.20 pp |
| whisper-tiny | 45.31% | 46.3296% (69,986,316 B; 282.9 s) | **45.1687%** (68,232,576 B; 273.5 s) | 45.27% | WIN −0.10 pp |
| gpt2 | 83.68% | 83.4324% (457,297,328 B; 214.4 s) | **83.3573%** (456,885,464 B; 203.6 s) | 83.69% | WIN −0.33 pp |
| wav-synthetic | 0.12% | 0.0346% (8,656 B; 0.40 s) | **0.0221%** (5,520 B; 0.67 s) | 0.03% (6,918 B tar+zstd-1) | WIN −0.006 pp |

### Regression checks

- `php` max-ratio: 12,879,264 B = **8.7705%** — byte-for-byte the
  2026-12-20 record (all 4 solid groups `Text` → profile tunables);
  `verify --deep` 56 drops clean.
- `fits-synthetic` 25.3429% and `csv-synthetic` 0.0213% unchanged;
  `verify --deep` clean.
- `wav-synthetic` max-ratio repeated twice → identical manifest and
  slab bytes (deterministic).
- `limnifs-core` lib tests 519 passed, 1 ignored; `limnifs-write` lib
  tests 174 passed (new `classify_solid_majority`, `pcm-xform`
  round-trip / width / AIFF / container tests, WAV routing test);
  `cargo fmt --all -- --check` and clippy clean.

## Re-measurement — 2026-12-22 (pcm-xform quality gate — #442 follow-up)

The merged #440–#443 state re-measured python at 20.6738%
(20,638,458 B): the eager pcm-xform attempt captured python's four
`Lib/test/audiodata` WAV/AIFF files (6–26 KiB, 66,980 B plaintext —
drops 66 → 70) as standalone pcm-xform drops at ~90% ratio. Those
drops are not tournament codecs, so the solid-group pass no longer
folds them (pre-#442 they were regrouped into the xz solid group,
~30 KB marginal vs 60.6 KB standalone).

Fix: `process_whole_file_drop` takes a pcm-xform result only when it
compresses below 50% of the plaintext (`spec_c.len() * 2 < data.len()`);
otherwise the generic winner stays and is regrouped as before.

| state | python total | ratio | drops | wav-synthetic |
|---|---:|---:|---:|---:|
| #440 + #443 state (`fb1ddbe`) | 20,607,594 | 20.6428% | 66 | — |
| merged #440–#443 (`ded7b53`) | 20,638,458 | 20.6738% | 70 | 5,520 (0.0221%) |
| + quality gate | 20,607,594 | 20.6428% | 66 | 5,520 (0.0221%) |

`limni verify --deep` clean on both images. Test:
`pcm_xform_quality_gate_keeps_general_codec_for_noisy_audio`.

## Re-measurement — 2026-12-22 (incompressible framing overhead — #451)

`random` (100 MiB uniform random, 104,857,600 B) at `max-ratio` was
100.1229% (104,986,444 B) against squashfs 100.00: 104,857,600 B of
stored payload plus **128,844 B** of framing — 1425 FastCDC drops
(avg 73.6 KiB) × (50 B DropRecord + 56 B SliceRef) + 2 × 56 B slab
headers + 57,482 B `img.lim` (57,244 B xz metadata blob + 238 B other
manifest).

#451 lever: `ChunkingConfig::incompressible_chunk_target` (bytes,
0 = off; `max-ratio` sets 4 MiB, every other profile keeps 0).
FastCDC boundaries and per-chunk classes are unchanged; only *runs
of adjacent chunks the classifier calls `Incompressible`* (high
entropy, no magic, ZSTD-fast probe does not shrink) coalesce into one
STORE drop of roughly the target size. Compressible chunks pass
through untouched, so images with no incompressible runs are
byte-identical.

Probe (`limni limn <dataset> <out>/img.lim --profile max-ratio`;
total = `img.lim` + `slab-*.bin` + `metadata-*.bin` sidecar):

| incompressible target | drops | slabs | slab framing | img.lim | total | ratio |
|---|---:|---:|---:|---:|---:|---:|
| off (before) | 1425 | 2 | 71,362 | 57,482 | 104,986,444 | 100.1229% |
| 1 MiB | 95 | 2 | 4,862 | 4,310 | 104,866,772 | 100.0087% |
| 4 MiB (shipped) | 25 | 2 | 1,362 | 1,458 | 104,860,420 | **100.0027%** |

Slab framing = 2 × 56 B slab headers + 50 B × drops. A 1 MiB target
cannot reach the 100.00% row: 95 drops cost 4,750 B of slab records
plus 3,040 B of irreducible 32 B DropIds inside the inline SliceRefs
(7,790 B) before any manifest structure — already above the 5,242 B
(0.005%) budget that rounds to 100.00%. The 4 MiB target lands at 25
drops: 100.0027%, displays 100.00% (squashfs parity, −0.12 pp).

Breakdown after (25 drops): slabs 104,858,962 B = 104,857,600
plaintext + 1,250 B drop records + 112 B slab headers; `img.lim`
1,458 B = 1,220 B xz metadata blob (raw 1,554 B = 25 × 56 B
SliceRefs + 2 inodes) + 238 B other manifest. Overhead 2,820 B.

Structural floor: with the v1 record/SliceRef shapes (a 32 B DropId
in both the 50 B DropRecord and the 56 B SliceRef) the floor at K
drops is ≈ 50K + 32K + 56S + ~450 B; at K=25 that is ≈ 2.6 KB
(100.0025%), 1,600 B of it DropIds. The measured 0.0027% is the
recorded floor. The sibling metadata-transform codec (#450) may
shrink the non-DropId SliceRef structure (24 B/slice raw = 600 B
here, ~200 B after xz) but cannot remove the DropIds without a format
change.

### Regression checks

- `zeros`, `repetitive`, `csv-synthetic`, `tiny-files`,
  `fits-synthetic`, `wav-synthetic`: byte-identical to the pre-#451
  baseline (manifest + slab bytes hash-equal); `verify --deep` clean.
- `php`: 12,675,548 → 12,674,930 B (8.6318% → 8.6314%, 56 → 55
  drops); `verify --deep` clean, extract byte-exact. `python`:
  20,607,594 → 20,605,796 B (20.6428% → 20.6410%, 66 → 49 drops);
  `verify --deep` clean, extract byte-exact. Both move only because
  same-class incompressible chunks coalesced; no compressible chunk
  changed.
- `random`: `verify --deep` clean (25 drops), extract byte-exact,
  repeated pack byte-identical.

Tests:
`coalesce_incompressible_chunks_merges_only_incompressible_runs`,
`incompressible_chunk_target_cuts_drops_and_leaves_compressible_images_identical`;
`cargo fmt --all -- --check` and clippy clean.
## Re-measurement — 2026-12-22 (extract wall margins — #452)

Engine: `perf/452-extract-wall` on v0.3.87 (`c0c9ff4`). Target: the six
sub-parity wall rows of pass 8 (csv-synthetic 1.23×, fits-synthetic
1.08×, taxi-csv 1.06×, python 1.05×, php 1.04×, random 1.04×). This
session ran on a heavily oversubscribed shared dev host (104 users,
1-minute load 320–470); every table below records its load.

### What changed

- **Packed dictionary index decode** (`limnifs-core/src/codec/transform_csv.rs`,
  `unpack_packed_column`) — `COL_DICT_PACKED` is 75% of taxi-csv's
  csv-xform parse time (15 dictionary columns × 38k rows per 4 MiB drop;
  per-kind `LIMNI_TIMING`). The per-row rolling 32-bit refill loop is
  replaced by a const-generic unpack for each index width 1..=16:
  `56 / BIT` values per unaligned 8-byte load, shift/mask off one
  register word (no per-value refill branch or rolling-buffer
  dependency), tail rows windowed per value. Validation is unchanged
  (`idx < n`). Test: `packed_dict_unpack_round_trips_every_bit_width`
  (all 16 widths, group boundary + tail).
- **Streamed large-slice decode-ahead** (`limni/src/main.rs`,
  `write_slices`) — for a single-file tree whose slices average
  > 128 KiB (taxi-csv: 90 × 4 MiB), each decoded slice is sent to the
  writer thread as soon as it finishes (tagged with its slice index,
  out of order); the writer re-sequences and writes in order. This
  removes the per-batch barrier of the previous pipeline (one
  descheduled worker used to stall the whole batch on a loaded host);
  a Condvar gate keeps workers within 2 × pool-width slices of the
  writer's progress so the reorder map stays bounded. Test:
  `extract_streamed_large_slices_are_byte_exact` (64..120 slices of
  > 128 KiB average, byte-exact round-trip through `limni extract`).
- **Balanced images rebuilt with the v0.3.87 writer** — the bench-work
  csv-synthetic image was a 2026-12-18 CXF1 image (payload 6.44 MB per
  4 MiB drop, 15,183 B slab); the current writer emits CXF2 (payload
  2.66 MB per drop, 15,250 B slab) — less than half the zstd payload
  and a 2-3× cheaper per-drop parse. The other ten images are
  byte-identical to bench-work (gpt2, python, taxi-v4, fits-synthetic,
  random, repetitive, resnet50, wav-synthetic, whisper-tiny, zeros);
  php's metadata sidecar is the same decompressed 20.4 MB blob
  compressed with the current metadata zstd tunables (3.25 MB →
  3.92 MB).

### Single-thread instructions retired

`RAYON_NUM_THREADS=1`, `/usr/bin/time -l`, min of 2 interleaved runs,
rebuilt images; host load 300–420 (absolute values inflated; ratios are
the stable signal).

| dataset | limni | unsquashfs | limni / unsq |
|---|---:|---:|---:|
| csv-synthetic | 0.256 B | 0.304 B | **0.84×** |
| fits-synthetic | 0.438 B | 0.553 B | **0.79×** |
| gpt2 | 0.726 B | 5.057 B | **0.14×** |
| php | 16.390 B | 18.907 B | **0.87×** |
| python | 4.429 B | 4.613 B | **0.96×** |
| random | 0.144 B | 0.204 B | **0.70×** |
| repetitive | 0.104 B | 0.227 B | **0.46×** |
| resnet50 | 0.134 B | 1.056 B | **0.13×** |
| taxi-csv | 2.696 B | 3.896 B | **0.69×** |
| wav-synthetic | 0.063 B | 0.071 B | **0.88×** |
| whisper-tiny | 0.593 B | 1.564 B | **0.38×** |
| zeros | 0.086 B | 0.125 B | **0.69×** |

All 12 catalog datasets stay at or below unsquashfs. taxi-csv drops
from 2.893 B (v0.3.86, pass 9) to 2.696 B with the packed-unpack +
streamed-pipeline changes (-6.8%); csv-synthetic moves from the CXF1
image's 0.283 B to CXF2's 0.256 B.

### Interleaved wall A/B (rebuilt balanced images, 5 reps)

Host load 320–414 (1-min average recorded before each dataset). At this
saturation the wall ratio of any single run is scheduler luck; the min
CPU column (user+sys across all threads) is the load-insensitive signal
— limni extracts at or below unsquashfs CPU on 11/12 rows here
(python's small-file pool spends more kernel time than unsquashfs's
single thread, as recorded in pass 8).

| dataset | load | limni min / med (s) | unsquashfs min / med (s) | limni / unsq (min) | min CPU limni / unsq (s) |
|---|---:|---:|---:|---:|---:|
| csv-synthetic | 320 | 0.064 / 0.092 | 0.067 / 0.147 | **0.96** | 0.032 / 0.033 |
| fits-synthetic | 320 | 0.245 / 0.341 | 0.064 / 0.154 | 3.83 | **0.059 / 0.078** |
| gpt2 | 323 | 0.753 / 1.365 | 1.846 / 2.150 | **0.41** | **0.155 / 0.701** |
| php | 336 | 4.597 / 5.492 | 11.162 / 12.792 | **0.41** | **2.138 / 2.265** |
| python | 343 | 1.410 / 3.672 | 3.586 / 5.219 | **0.39** | 0.691 / 0.610 |
| random | 414 | 0.172 / 0.486 | 0.271 / 0.358 | **0.63** | **0.034 / 0.051** |
| repetitive | 413 | 0.302 / 0.594 | 0.242 / 0.414 | 1.25 | **0.026 / 0.053** |
| resnet50 | 410 | 0.267 / 0.468 | 0.250 / 0.798 | 1.07 | **0.035 / 0.154** |
| taxi-csv | 405 | 0.902 / 1.136 | 0.713 / 0.956 | 1.27 | **0.388 / 0.460** |
| wav-synthetic | 408 | 0.094 / 0.192 | 0.092 / 0.105 | 1.02 | **0.012 / 0.016** |
| whisper-tiny | 408 | 0.987 / 1.348 | 0.372 / 0.728 | 2.65 | **0.132 / 0.220** |
| zeros | 403 | 0.112 / 0.208 | 0.075 / 0.151 | 1.49 | **0.021 / 0.023** |

Quieter windows measured during the same session (interleaved, min):

| window | load | rows (limni vs unsquashfs, min) |
|---|---:|---|
| v0.3.87 binary, prebuilt bench-work images, 5 reps | ~54 | csv-synthetic 0.021 vs 0.016 s (1.31× behind — CXF1 image), fits-synthetic 0.042 vs 0.044 s (**0.95×**), random 0.055 vs 0.052 s (1.06×), taxi-csv 0.220 vs 0.208 s (1.06×), python 0.466 vs 0.559 s (**0.83×**), php 1.470 vs 2.686 s (**0.55×**) |
| rebuilt CXF2 csv-synthetic image, 7 reps | ~90 | 0.027 vs 0.032 s (**0.84×**) |
| taxi-csv on this branch (streamed pipeline), 7 reps | ~175 | 0.360 vs 0.475 s (**0.76×**) |

### Pass-8 sub-parity rows, after

- **csv-synthetic** — closed by the image rebuild: the Dec-18 CXF1
  bench-work image is 1.31× behind on the v0.3.87 binary (load ~54);
  the CXF2 rebuild is 0.84× ahead, and instructions drop 0.283 →
  0.256 B. Rebuilding with the shipped writer is the honest state —
  pass 8 already recorded the fresh-CXF2 instruction row (0.264 B).
- **python / php** — already ahead on v0.3.87 (pass 9's serial-phase
  trims): 0.83× and 0.55× at load ~54; 0.39× and 0.41× at load ~340.
- **taxi-csv** — closed in code: the packed-dictionary unpack drops
  single-thread instructions 2.893 → 2.696 B (-6.8%) and min CPU
  0.466 → 0.388 s at load ~350 (0.84×); the streamed pipeline removes
  the batch barrier (0.76× at load ~175; 1.27× at load ~405 where the
  scheduler dominates). unsquashfs reads a 77 MB image and writes
  376 MB here; limni reads 62 MB and writes the same 376 MB with a
  quarter of the CPU.
- **fits-synthetic / random / repetitive / resnet50 / wav / zeros /
  whisper / gpt2** — parity or wins; their wall ratios at load 320-414
  flip with scheduler luck while min CPU stays at 0.13-0.91× of
  unsquashfs.

### Verification

- `limnifs-core` lib tests 520 passed, 1 ignored (incl. the new packed
  unpack round-trip test); `limni` `extract_fastpaths` (2 tests, incl.
  the new streamed-pipeline test) + `extract_differential` pass;
  `cargo fmt --all -- --check` clean; `cargo clippy --workspace
  --all-targets` clean.
- `limnifs-bench extractperf` — every CPU-throughput floor passes with
  1.6–6.3× margins in every attempt (fits-xform 146–155 vs 90,
  lz4-chunks 824–979 vs 400, shared-zeros 2676–2739 vs 600 MB/s CPU).
  The wall floors need a quiet host: at this session's load (320–470)
  individual canaries passed in different attempts (shared-zeros
  180–339 vs 150 MB/s, mixed-model 123–242 vs 80, csv-xform 228–394 vs
  120, wav-seekable 112–358 vs 100, small-files 15–37 vs 15) but no
  single run cleared all eight wall floors (fits-xform ≥ 35 MB/s and
  lz4-chunks ≥ 150 MB/s were never both met at this load; pass 9
  cleared all eight at load 90–110). The gate runs on clean CI runners
  (`benchmark.yml`, `release.yml`).
- Extract round-trip: csv-synthetic (CXF2) byte-exact against the
  dataset, php tree-exact (22,635 files / 484 dirs) with the rebuilt
  metadata sidecar, taxi-v4 byte-exact through the streamed pipeline.

## Re-measurement — 2026-12-22 (tiny-files metadata transform — #450)

The last ratio gap closes with `metadata-xform` (codec `0x29`, `MXF1`
container): a self-describing **lossless columnar transform** for the
layer-2 metadata blob, wired as `max-ratio`'s `metadata_codec`. The
decoder reconstructs the byte-exact v0.1 blob (`metadata_hash`
unchanged, blob layout untouched); metadata reference v2 already
carries an arbitrary codec id + `uncompressed_len`, so the manifest
layout does not change. Spec: limnifs/spec#40
(`bit-level/54-metadata-xform-container.md`).

### Probe — tiny-files metadata (v0.3.87 image)

Blob 3,339,098 B: 50,002 inodes (50,000 × 45 B = 41-byte fixed prefix +
4-byte shared-inline index; 2 × 73 B dirs), 2 dir nodes (the
50,000-entry `files/` node is 1,088,895 B). All 50,002 inodes have
`mtime == ctime`, uid 502, gid 20, nlink 1, modes 0644/0755; every
file's 18 B content is one shared-inline entry. 50,000 distinct
`mtime_ns` over 7.15 s (≈32.7 bits each); flat xz (max-ratio tunables)
= 365,196 B = 7.3 B/file.

| mtime column encoding (50,002 values, python lzma6) | bytes |
|---|---:|
| raw LE u64 column | 157,200 |
| byte-plane (8 lanes) | 125,564 |
| zigzag delta varint | 125,152 |
| **zigzag delta, fixed 8-byte lanes** | **115,960** |

Directory names (50,001 entries, 438,895 B): plain concat 16,196 B;
**front-coded suffix stream 408 B** (sorted decimal names expose a
trie). Front-coding loses 2–29 KB on php/python/linux (cross-node name
reuse wins there), so the container compares the XZ-compressed size of
the plain and front-coded name sections per blob (deterministic
choice). Further columns: inode numbers zigzag-delta varints (144 B vs
14,188 B raw column), `ctime == mtime` elided via one bitmap, shared
inline index column (136 B), dir-entry inode deltas (140 B).

Full columnar payload (front-coded): 1,350,143 B raw → lzma6 118,184 B
/ lc4+pb0 preset-6 122,764 B; shipped container 123,513 B wire (13-byte
`MXF1` header + max-ratio xz stream), img.lim 123,607 B incl. 94 B
manifest.

### Rows that moved

`limni limn --profile max-ratio`; total = img.lim + slab sidecars +
metadata sidecar; ratio = total / dir_size × 100. Ratios are
deterministic. Create cost is instructions retired (wall/user are noisy
on the shared host, load 150–470 during this run). Measured against the
v0.3.87 base (`c0c9ff4`); #451 (incompressible chunk coalescing) landed
on `main` afterwards and moves php/python/random totals independently —
the two levers touch disjoint columns/drops, this table is not
re-measured on the combined state.

| dataset | dir bytes | v0.3.87 | after | delta | create instructions |
|---|---:|---:|---:|---:|---|
| tiny-files | 900,000 | 365,290 B = 40.5878% | **123,607 B = 13.7341%** | −26.85 pp (beats squashfs-zstd15 34.59%) | 20.93e9 → 17.45e9 |
| php | 146,847,088 | 12,675,548 B = 8.6318% | **12,551,765 B = 8.5475%** | −0.084 pp | 187.55e9 → 186.24e9 |
| python | 99,829,285 | 20,607,594 B = 20.6428% | **20,577,759 B = 20.6129%** | −0.030 pp | 202.73e9 → 203.72e9 |
| linux | 1,393,179,806 | 140,218,030 B = 10.0646% | **139,683,719 B = 10.0263%** | −0.038 pp | 2324.12e9 → 2316.06e9 |
| resnet50 | 102,157,946 | 94,303,146 B = 92.3111% | 94,298,035 B = 92.3061% | −0.005 pp | 123.26e9 → 123.82e9 |
| gpt2 | 548,105,171 | 456,887,340 B = 83.3576% | 456,858,457 B = 83.3523% | −0.005 pp | 616.34e9 → 617.57e9 |
| whisper-tiny | 151,061,672 | 68,232,384 B = 45.1686% | 68,223,605 B = 45.1627% | −0.006 pp | 443.19e9 → 447.05e9 |
| taxi-csv | 376,777,385 | 44,169,841 B = 11.7231% | 44,169,714 B = 11.7230% | −127 B | 79.76e9 → 80.43e9 |
| fits-synthetic | 50,002,880 | 12,672,161 B = 25.3429% | 12,672,162 B = 25.3429% | +1 B | 22.27e9 → 22.29e9 |
| csv-synthetic | 21,269,389 | 4,533 B = 0.0213% | 4,534 B = 0.0213% | +1 B | 9.65e9 → 9.77e9 |
| wav-synthetic | 25,000,044 | 5,520 B = 0.0221% | 5,521 B = 0.0221% | +1 B | 6.19e9 → 6.31e9 |
| repetitive | 107,145,000 | 3,452 B = 0.0032% | 2,477 B = 0.0023% | −975 B | 3.57e9 → 3.61e9 |
| zeros | 104,857,600 | 1,360 B = 0.0013% | 645 B = 0.0006% | −715 B | 2.06e9 → 2.03e9 |
| random | 104,857,600 | 104,986,444 B = 100.1229% | 104,981,005 B = 100.1177% | −5,439 B | 5.23e9 → 5.28e9 |

The +1 B on fits/csv/wav-synthetic is the 13-byte `MXF1` header on a
2-inode metadata blob whose columnar XZ stream is only 12 B smaller
than plain xz; ratio unchanged at 4 decimals.

Metadata wire sizes: tiny-files 365,196 → 123,513 B; php sidecar
2,485,864 → 2,362,081 B; python inline 648,284 → 618,317 B; linux
sidecar 11,824,216 → 11,289,905 B. On php/python/linux the blob is
dominated by inline file bytes (18.3 / 2.7 / 64.8 MB), so the columnar
win on the inode-prefix / slice-map / directory-name columns is
diluted (php 20.4 MB blob → −123,783 B; linux 73.9 MB blob → −534,311
B; 39,696 slice-map inodes with 46,234 slices and 121 distinct drop
ids, 5,318 dir hashes 170 KB incompressible); on tiny-files it is the
whole game.

### Regression checks

- `limni verify --deep` clean on every measured image (tiny-files
  inline, php 56 drops, python 66, linux 121, resnet50 4, gpt2 17,
  whisper-tiny 5, taxi-csv 23, fits/csv/wav 1, zeros 1, random 1425,
  repetitive 1); `limni extract` of the tiny-files image → `diff -rq`
  against the source tree: 0 differences (50,000 files byte-exact);
  `uncompressed_len` identical to the v0.3.87 blobs and decode is
  byte-exact, so `metadata_hash` is unchanged.
- Other profiles are untouched by construction (only `max_ratio()`'s
  `metadata_codec` string changed): balanced, competitive, max-speed
  and max-ratio-fast outputs on a smoke tree are sha256-identical
  (img.lim + slab) to the pre-change binary's.
- The codec has a raw-XZ fallback mode inside the same container for
  any blob the columnar transform cannot reproduce exactly, so
  arbitrary inputs still round-trip.
- Tests: `limnifs-core` 529 passed, 1 ignored; `limnifs-write` 182
  passed (10 new `transform_metadata` unit tests + writer routing test
  `metadata_xform_packs_max_ratio_metadata_and_other_profiles_unchanged`);
  `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets -- -D warnings` clean.

## Re-measurement — 2026-12-22 (xz dictionary 32 MiB — #454)

max-ratio solid groups are 32 MiB, but the xz options inherit
`LzmaOptions::default()` → `dict_size` 16 MiB, capping match distance
at half the group. This probes a 32 MiB dictionary on real solid
groups, then ships it for the text-class groups where it is a
universal win (weight-class groups keep 16 MiB — see below).

### Group probe (dict 16 → 32 MiB, max-ratio tunables)

`xz_compress_with_options` with the max-ratio options (preset-5 chain
32, nice 64, greedy 64, stride 2, lc 4; pb 0 for text groups, pb 2 for
weight groups) on real ~33.6 MB solid groups dumped from the v0.3.87
max-ratio images. The dict-16 runs re-compress byte-exact to the
stored drop, validating that the probe replicates the pipeline. Δpp is
against the group plaintext; cost columns are `/usr/bin/time -l` per
run (instructions are load-independent):

| group (class) | dict 16 | dict 32 | Δpp | user CPU | instructions | peak RSS |
|---|---:|---:|---:|---:|---:|---:|
| php-00 (text) | 7.6541% | 7.6466% | −0.0075 | 6.68 → 8.25 s | 38.81e9 → 39.37e9 | 256 → 442 MB |
| python-00 (text) | 20.5790% | 20.5455% | −0.0335 | 18.57 → 21.43 s | 74.07e9 → 72.76e9 | 297 → 463 MB |
| linux-00 (text) | 19.5300% | 19.3829% | −0.1471 | 19.12 → 20.41 s | 71.30e9 → 70.49e9 | 293 → 462 MB |
| gpt2-00 (weight) | 91.9081% | 91.8215% | −0.0866 | 17.48 → 14.93 s | 51.14e9 → 46.39e9 | 309 → 481 MB |
| whisper-tiny-00 (weight) | 45.0232% | 45.0130% | −0.0102 | 44.08 → 46.94 s | 93.20e9 → 92.76e9 | 289 → 466 MB |

Every probed group improves. Instructions are flat-to-lower (longer
matches skip more optimal-parser work: gpt2 −9%, python −1.8%, linux
−1.1%); the standing cost is ~+175 MB peak RSS per concurrent encoder
(BT4 match-finder arrays scale with the dictionary). All dict-32
streams fail omnizip-lzma's stock decoder — see the decoder note
below.

### Weight-class groups keep 16 MiB (content-dependent)

A dict-32-everywhere run measured the weight rows directly:

| dataset | v0.3.87 | dict 32 on weights | Δ |
|---|---:|---:|---:|
| whisper-tiny | 68,232,384 (45.1686%) | 68,221,220 (45.1612%) | −0.0074 pp |
| resnet50 | 94,303,146 (92.3111%) | 94,303,326 (92.3113%) | **+0.0002 pp** |

resnet50's three weight groups moved −260 / −52 / +492 B (net +180 B):
dict 32 on model weights is content-dependent. The shipped change
therefore zeroes `xz_dict_mb` in the weight-class tunables (next to
#442's pb-2 override in `apply_solid_groups`) and applies 32 MiB to
text-class groups only — no dataset regresses. whisper-tiny, gpt2,
resnet50 and taxi-csv are byte-identical to v0.3.87 in the shipped
scope; every source-tree row improves.

### Full corpus (shipped scope: 32 MiB dict on text-class solid groups)

`limni limn --profile max-ratio`; total = image + slab-*.bin +
metadata-*.bin sidecar; ratio % = total / dir size. Ratios are
deterministic; the create-cost currency is `instructions retired`
(user CPU / wall are inflated on the shared host — these runs measured
at load ~450–500 versus ~100 for the v0.3.87 baselines).

| dataset | v0.3.87 | after | Δ | margin before → after | create instructions | peak RSS | verify --deep |
|---|---:|---:|---:|---:|---:|---:|---|
| php | 12,675,548 (8.6318%) | 12,658,644 (8.6203%) | −0.0115 pp | 0.168 → 0.180 pp | 187.55e9 → 188.82e9 | 1.22 → 2.02 GB | 56 drops clean |
| python | 20,607,594 (20.6428%) | 20,589,362 (20.6246%) | −0.0183 pp | 0.027 → 0.045 pp | 202.73e9 → 204.53e9 | 0.97 → 1.76 GB | 66 drops clean |
| linux | 140,218,030 (10.0646%) | 139,450,742 (10.0095%) | −0.0551 pp | 0.285 → 0.341 pp | 2,324.12e9 → 2,348.12e9 | 5.16 → 6.09 GB | 121 drops clean |
| whisper-tiny | 68,232,384 (45.1686%) | 68,232,384 (45.1686%) | 0 | 0.101 pp | 443.19e9 → 447.53e9 | 2.08 → 2.26 GB | 5 drops clean |
| gpt2 | 456,887,340 (83.3576%) | 456,887,340 (83.3576%) | 0 | 0.332 pp | 616.34e9 → 617.75e9 | 4.34 → 4.19 GB | 17 drops clean |
| resnet50 | 94,303,146 (92.3111%) | 94,303,146 (92.3111%) | 0 | 0.199 pp | 123.26e9 → 124.02e9 | 1.51 → 1.65 GB | 4 drops clean |
| taxi-csv | 44,169,841 (11.7231%) | 44,169,841 (11.7231%) | 0 | 0.257 pp | 79.76e9 → 79.78e9 | 2.41 → 2.54 GB | 23 drops clean |

Instructions rise ≤ +1.0% on every dataset (the weight rows' +0.2–1.0%
is xz-compressed metadata picking up the 32 MiB dictionary option, not
the unchanged weight groups). Small datasets byte-identical to
v0.3.87: fits-synthetic 12,672,161 B, csv-synthetic 4,533 B,
wav-synthetic 5,520 B (0.0221%), zeros 1,360 B.

### Decoder: omnizip-lzma ignores the declared dictionary

`xz_container::decode_block` parses the LZMA2 dictionary-size property
(it rejects codes > 40) and then discards it: the payload is decoded
through `decode_lzma2_stream`, hard-wired to
`decode_lzma2_stream_with_dict(input, 1 << 24)`. A 32 MiB-dict stream
therefore fails its own decoder — `Invalid distance: 18478482
(dictionary holds 16777216 bytes)` — while the identical payload
decodes exactly through `decode_lzma2_stream_with_dict(payload,
32 MiB)` (the decoder uses the size only as a distance bound; no
window allocation). The encoder has the matching defect:
`dict_size_to_lzma2_code` always writes dictionary code 40 (4 GiB − 1)
regardless of the actual dictionary. Filed upstream as omnizip-rs#884.

This PR ships a limnifs-core fallback (`xz_decode_with_declared_dict`),
tried only after the upstream decoder fails. It handles the container
shape omnizip-lzma produces — LZMA2-only filter chain, CRC32 or no
check — and validates what the upstream decoder validates: stream
header, block-header CRC32, declared sizes, block padding, block CRC32
check, index records and footer. 16 MiB streams (every other profile,
all older images) keep the upstream decode path. Regression tests
force a match more than 16 MiB back through the full codec: upstream
decode fails, the fallback round-trips, and a corrupted payload is
rejected; a profile test pins `max_ratio`'s 32 MiB dictionary and the
other profiles' default.

Shipped tests: `limnifs-core` lib 522 passed (1 ignored; +3 new
`codec::xz` tests), `limnifs-write` lib 182 passed (+1 new profile
test); `cargo fmt --all -- --check` and clippy clean.
## Re-measurement — 2026-12-22 (balanced create throughput — #453)

Re-measures the fast tier (`balanced`) against the squashfs zstd-1 tier
on `main` @ `c0c9ff4` (v0.3.87) and attacks the gap. The 2026-12-14
speed-gaps table predates #352/#380 (tournament/solid windows), #384
(64 KiB balanced chunks), #385 (metadata Fastest tier), #425/#441 (CXF2
csv-xform segmentation in `balanced` — taxi ratio 33.77% → 16.43%) and
#442/#443, so the baseline was re-measured first.

### Method

| | |
|---|---|
| Command | `PATH=/usr/bin:/bin limnifs-bench run --datasets php,python,gpt2,taxi-csv --iterations 1 --profile balanced`, then `--datasets linux` (competitor tools off `PATH` so only the LimniFS rows run) |
| Squashfs row | `mksquashfs <src> <img> -noappend -comp zstd -Xcompression-level 1 -no-progress` — the harness's own `squashfs` command — timed with `/usr/bin/time -l` |
| Ratio accounting | manifest + `slab-*.bin` + `metadata-*.bin` sidecar / `dir_size` (exact) |
| Host load | balanced run load 58–66 (10 cores, shared dev host); squashfs run 66–125; the profiling/ablation window 400–500. **Wall MB/s is load-depressed and not comparable to the 2026-12-14 table; user+sys CPU seconds and instructions retired are the comparisons** |
| Raw runs | [`benchmarks/scorecard/2026-12-22-balanced-4datasets.json`](../benchmarks/scorecard/2026-12-22-balanced-4datasets.json), [`benchmarks/scorecard/2026-12-22-balanced-linux.json`](../benchmarks/scorecard/2026-12-22-balanced-linux.json) |

### Re-measured balanced vs squashfs zstd-1 create (post-change)

| dataset | in (MiB) | balanced MB/s | balanced CPU s | balanced ratio | squashfs zstd-1 MB/s | squashfs CPU s | squashfs ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| php | 140.0 | 93.5 | 1.59 | 19.4417% | 25.6 | 1.78 | 14.25% |
| python | 95.2 | 47.0 | 1.84 | 35.6329% | 91.5 | 0.64 | 29.35% |
| linux | 1328.6 | 105.3 | 17.89 | 25.7783% | 59.9 | 9.53 | 18.96% |
| gpt2 | 522.7 | 740.4 | 2.13 | 91.0426% | 746.7 | 0.78 | 84.28% |
| taxi-csv | 359.3 | 47.0 | 7.61 | 16.4331% | 432.9 | 0.99 | 20.50% |

Both rows are under the same loaded host, one after the other (load rose
from ~60 to ~125 during the squashfs loop), so wall MB/s is noisy in
both directions — php's balanced create (93.5 MB/s at load 60) is
already above its 12-14 idle reading (54 MB/s) while squashfs's 5.47 s
is 6.5× its 12-14 reading (0.84 s). The CPU and instruction columns
below carry the comparison. Against the 2026-12-14 harness CPU seconds
(user+sys): php 3.65 → 1.59, python 2.24 → 1.84, linux 27.73 → 17.89,
gpt2 2.26 → 2.13; taxi 2.35 → 7.61 is the #441 csv-xform buy (ratio
33.77% → 16.43%).

### Profiling: where balanced create time went (`c0c9ff4`)

Phase trace (`LIMNIFS_TRACE_ASSEMBLE`) plus temporary counters for the
tournament (bytes/calls per codec, bypass, short-circuits) and the
dictionary pass, backed by back-to-back ablations on the same host
window:

- **Dictionary pass — pure cost, no output.** `balanced` collects up to
  1000 ZSTD chunk samples (14.1 MB php, 17.5 MB python, 9.5 MB linux),
  trains a 64 KiB `FrequencyTrainer` dictionary and validates it on an
  every-5th-sample holdout. The held-out gate rejected the dictionary
  on every measured corpus — projected holdout savings vs the section's
  own 64 KiB (`65,552 B`): php `57,880` (88%), python `50,290` (77%),
  linux `32,385` (49%) — and no dataset in the suite emits a dictionary
  section. Cost: php 18.34 → 13.63 e9 instructions (−25.7%), python
  23.17 → 17.71 (−23.6%), linux 172.83 → 168.11 (−2.7%). The mechanism
  itself works when a dictionary pays: a 14 MB / 3000-file synthetic
  shared-vocabulary corpus projects 67,205 > 65,552 and emits the
  dictionary (saving 66,537 B) — the fast tier just pays the trainer
  for a rejection on real corpora.
- **Brotli tournament pass.** The tournament is `store → lz4 → zstd →
  brotli` with a 40% short-circuit; the trailing Brotli q4 pass runs
  only where LZ4 and ZSTD both missed 40%: php 23 chunks / 0.4 MB,
  python 143 / 5.3 MB, linux 736 / 8.9 MB. Removing it changes total
  image bytes by +628 B (php), +941 B (python) and 0 B on every other
  dataset, for −3.0% / −1.9% / −2.0% of create instructions
  (php/python/linux ablation).
- **csv-xform encode (taxi-csv).** `balanced` sends the 376 MB taxi CSV
  through 90 × 4 MiB CXF2 segments. A 4 MiB segment spent ~73 ms: 21%
  column split (`Vec<Vec<&str>>` realloc + copy), 31% cell-dictionary
  HashMap (SipHash) over every cell, 24% trial zstd compressions for
  integer columns, 9% payload zstd, 7% canonical-i64 check
  (`parse::<i64>()` + `to_string()` per cell). Full taxi balanced
  create = 98.2e9 instructions / 9.95 s user CPU.
- **Metadata ZSTD band — measured, not taken.** `metadata_quality: 3`
  maps to ZSTD `Fast` (the optimal-parser band); blobs ≥ 16 MiB already
  step down to `Fastest` (#385). For python's 3.2 MB blob q3 costs
  2.73e9 instructions (11.8% of create) and buys 154 KB (+0.155 pp),
  but on tiny-files (50k inline files) q3 costs 4.0e9 (19.5%) and buys
  105 KB = **+11.7 pp** of its 46.1% ratio — outside the ≤ 0.5 pp
  budget. Left as is.
- **gpt2 / weight corpora.** The binary class bypasses the tournament
  (`skip_for_binary`) and goes straight to LZ4 (540.5 MB / 10,433
  chunks): 16.3e9 instructions total (~30 instr/byte) — chunk + BLAKE3
  + LZ4 + slab assembly. No profile-side lever applies; the remaining
  2× vs mksquashfs zstd-1 is the hash+chunk floor.

### Change

- `limnifs-write/src/config/profile.rs` `balanced()`:
  - tournament `store, lz4, zstd` (the trailing Brotli pass is off; the
    whole-file Brotli baseline for categorizer drops keeps
    `codec_tunables.brotli`);
  - `dictionaries.enabled = false` (the ratio-tier profiles keep
    trained dictionaries; custom profiles inherit `balanced`).
- `limnifs-core/src/codec/transform_csv.rs` — applies to every profile,
  **output byte-identical** (same chosen column kinds, entry order and
  payload; 4 MiB taxi segment: 698,418 B and FNV `fc20e50e4648f904` on
  both sides):
  - pre-size the per-column `Vec<&str>` from the row count (one newline
    scan instead of doubling reallocs);
  - allocation-free `parse_canonical_i64` — parity-tested against
    `parse::<i64>()` + `to_string() == cell` over the edge cases;
  - FxHash-style `EncodeHasher` for the encode-side lookup maps
    (dictionary entry order lives in a `Vec`; iteration order is never
    observed).
  - 4 MiB taxi segment: 687.76 → 537.11 e6 instructions (−21.9%).

### Before / after (balanced create)

Instructions retired via `/usr/bin/time -l`; php/python/gpt2 are an
interleaved old-config / new-config A/B in the same in-process harness
call (`write_directory_with_config`, load 436); linux/taxi-csv are
`limni limn --profile balanced` CLI runs (same scope both sides).

| dataset | before instr | after instr | Δ | before user | after user | before total B | after total B |
|---|---:|---:|---:|---:|---:|---:|---:|
| php | 18.349e9 | 13.035e9 | −29.0% | 1.46 s | 0.90 s | 28,549,118 | 28,549,746 (+628 B) |
| python | 23.143e9 | 17.401e9 | −24.8% | 2.49 s | 1.55 s | 35,571,130 | 35,572,071 (+941 B) |
| gpt2 | 16.056e9 | 15.464e9 | −3.7%* | 1.71 s | 1.76 s | 499,009,115 | 499,009,115 |
| linux | 172.83e9 | 166.60e9 | −3.6% | 14.12 s | 13.00 s | 359,138,447 | 359,138,447 |
| taxi-csv | 98.19e9 | 84.60e9 | −13.8% | 9.95 s | 7.23 s | 61,916,327 | 61,916,327 |

\* gpt2's profile is unchanged — the −3.7% is run noise (±2–4% on the
loaded host; the same spread shows on repeated baseline runs). The
same-session ablations split the php/python wins into dictionary
(−25.7% / −23.6%) and brotli (−3.0% / −1.9%); linux −2.7% / −2.0%.

### Ratio protection (14 scorecard datasets, `limni limn --profile balanced`)

| dataset | before | after | Δ |
|---|---:|---:|---:|
| php | 19.4414% | 19.4418% | +0.0004 pp (+628 B) |
| python | 35.6320% | 35.6329% | +0.0009 pp (+941 B) |
| linux | 25.7783% | 25.7783% | 0 |
| gpt2 | 91.0426% | 91.0426% | 0 |
| taxi-csv | 16.4331% | 16.4331% | 0 |
| csv-synthetic | 0.0743% | 0.0743% | 0 |
| fits-synthetic | 25.3428% | 25.3428% | 0 |
| wav-synthetic | 1.7193% | 1.7193% | 0 |
| tiny-files | 46.0989% | 46.0989% | 0 |
| zeros | 0.0024% | 0.0024% | 0 |
| random | 100.1730% | 100.1730% | 0 |
| repetitive | 0.0519% | 0.0519% | 0 |
| whisper-tiny | 95.6307% | 95.6307% | 0 |
| resnet50 | 100.1743% | 100.1743% | 0 |

Only the drops Brotli used to win move to ZSTD (php/python ≤ 1 KB
total); every other image is byte-identical, so the balanced extract
path is unchanged (and decodes faster where ZSTD replaces Brotli).

### Gates and tests

- `limnifs-bench createperf`: pack 328 MB/s (gate ≥ 50), many-small
  8.1 MB/s CPU (gate ≥ 2).
- `limnifs-bench extractperf`: all 8 canaries ok on both wall and CPU
  floors (csv-xform 332/468, lz4-chunks 316/874, small-files 113/45 …).
- `limnifs-bench readperf`: extract 3250 MB/s (≥ 100), windowed 5508
  MB/s (≥ 200).
- `limni verify --deep` clean: php 3369 drops, python 3241, linux
  49104, taxi-csv 90.
- `limnifs-core` lib 520 passed / 1 ignored; `limnifs-write` lib 182
  passed; `limnifs-write --tests` all passed (incl. `dict_round_trip`,
  `layer_dictionaries`, `csv_xform`); new tests
  `canonical_i64_parse_matches_parse_to_string`,
  `balanced_is_the_fast_tier_profile`.
- `cargo fmt --all -- --check` and `cargo clippy --workspace
  --all-targets -- -D warnings` clean.

## Re-measurement — 2026-12-22 (archive-tier create speed — #465)

Re-checks the `max-ratio` create-cost frontier on current `main`
(measured at f2e36ab; #469 `0a87d77` format-stability is read-path/docs
only) and removes one measured waste found while profiling: the
FSST+Brotli whole-file attempt. `max-ratio` ratios are
unchanged everywhere (php 8.5370%, python 20.5932%, linux 9.9708% —
images sha256-identical). All instruction counts are `/usr/bin/time -l`
"instructions retired" (rusage sums across threads); ratios are
deterministic: total = `img.lim` + `slab-*.bin` + `metadata-*.bin`
sidecar over `dir_size` (php 146,847,088 B, python 99,829,285 B, linux
1,393,179,806 B). Host load 49–234 throughout; wall is
scheduling-dominated and single-run instruction counts carry a ±2–3%
spread (the v0.3.88 snapshot's runs: php 190.56e9, python 207.46e9,
linux 2,367.37e9), so the change is evaluated with deterministic probe
deltas and byte-identical output checks.

### Baseline on current main (`limni limn --profile max-ratio`)

| corpus | total B | ratio | instructions | wall / user / sys s | host load |
|---|---:|---:|---:|---|---|
| php | 12,536,395 | 8.5370% | 187.05e9 | 97.0 / 30.9 / 1.9 | ~230 |
| python | 20,558,033 | 20.5932% | 212.37e9 | 52.6 / 42.4 / 2.7 | ~150–230 |
| linux | 138,910,551 | 9.9708% | 2,390.64e9 | 834.2 / 528.3 / 25.6 | 80–105 |

All three totals match the v0.3.88 snapshot exactly (the `v0.3.89`
release only touched LMSK defaults; `max-ratio` sets `seekable_v2:
false`). linux single-run instruction spread that day was
2,367–2,409e9 (v0.3.88 snapshot 2,367.37e9, this baseline 2,390.64e9,
the back-to-back A/B baseline below 2,408.66e9).

### Attribution — where the work is now

Probe-measured with the shipped `max-ratio` options on the dumped
solid-group plaintexts and the decoded metadata blobs
(`xz_compress_with_options`: preset 5, nice 64, lc 4, pb 0, greedy 64,
stride 2, dict 32 MiB; metadata-xform through
`compress_with_tunables`):

| corpus | piece | instructions | share |
|---|---|---:|---:|
| php | metadata-xform (20.41 MB blob → 19.23 MB payload) | 29.12e9 | 15.6% |
| | 4 solid xz groups (37.54 / 13.70 / 61.01 / 35.42e9) | 147.67e9 | 79.0% |
| | everything else | 10.26e9 | 5.5% |
| python | metadata-xform (3.20 MB blob → 2.87 MB payload) | 5.23e9 | 2.5% |
| | 3 solid xz groups (70.98 / 68.56 / 52.83e9) | 192.37e9 | 90.6% |
| | everything else | 14.77e9 | 7.0% |
| linux | metadata-xform (73.86 MB blob → 11.11 MB sidecar) | 133.78e9 | 5.6% |
| | FSST+Brotli attempts (81 JSON/CSV files >4 KiB) | 16.14e9 | 0.7% |
| | solid xz groups (39) + rest | ~2.24e12 | ~94% |

- php metadata-xform: the payload xz is 27.58e9; `choose_names` (xz
  probes of the plain and front-coded name sections to pick the
  smaller) + columnar encode is 1.54e9. python: payload xz 4.89e9,
  choose_names+encode 0.34e9. (python group 0 was probed on the #454
  dump — 33,622,491 B vs current 33,689,471 B, +0.2%; python-01/02
  sizes match the current groups exactly.)
- php "everything else" (10.26e9): survey 4.99e9 (kernel
  `getattrlistbulk`/`openat`/`read` on 23k files; 97% of survey
  samples are those syscalls — no code lever), pipeline 1.6–2.2e9,
  group build/hash/slice-rewrite 0.5–1.2e9, metadata encode + slab pack
  + manifest + CLI ~2e9. Phase-stop runs were repeated five times;
  rayon work-stealing swings them ±0.5e9.
- python "everything else" (14.77e9): survey 0.67e9; pipeline 8.5e9
  (whole-file categorizer drops on the corpus's JSON/TSV files — the
  FSST+Brotli attempt inside it is 4.05e9 — plus file I/O); group
  build/hash/rewrite ~0.7e9; post-prespawn encode/assemble ~4.9e9.
- linux: `LIMNIFS_TRACE_*` wall at load 80–105: compress 743.8 s of
  834.2 s (89%), pipeline 64.4 s, build 9.3 s, merge 7.2 s, hash
  5.1 s, survey 8.7 s, pack_slabs 1.1 s. Phase-stop instructions:
  survey 11.62e9, pipeline 83.78e9, build+hash+rewrite 3.4e9 (prespawn
  cumulative 98.77e9).
- #443's linux "everything else" (136e9) is now resolved: FSST+Brotli
  16.1e9, prefix 98.8e9, the rest is metadata encode + assemble.

### The local win — 85 FSST+Brotli attempts that never won

`process_whole_file_drop` tries the specialized whole-file codec when
the general-pass ratio is poor (>15%). For the `fsst+brotli`
categorizer (claimed `.json`/`.tsv`/`.csv` files) that attempt is
gated only on that ratio, so files where ZSTD-19 already beat Brotli
still run a full FSST symbol-table train + FSST + Brotli pass; the
composite is then compared against the ZSTD baseline and discarded.

Catalog scan of the 14 datasets (all 840 `.json`/`.tsv`/`.csv` files,
simulating `process_whole_file_drop`'s brotli-q11 / zstd-q19
selection):

- 455 files pass the 15% gate; **FSST never wins once (0/455)**.
- Files at or below the 4 KiB inline threshold never reach the
  categorizer; the 85 that actually reach the path are 81 linux
  JSON/CSV (1.49 MB) and 4 python JSON/TSV (0.48 MB) — all 85 have
  ZSTD as the general winner (the 59 brotli-winner gate files are all
  ≤104 B and inline).
- Batched probe of the FSST+Brotli pass on those 85 files:
  **20.19e9 instructions** (linux 16.14e9 over 81 files, python 4.05e9
  over 4 files; includes a fresh plain-Brotli baseline that the
  pipeline already had — removed work ~20.0e9); the same batch over
  all 455 gate candidates is 23.80e9.
- End-to-end flat-tree A/B (`limni limn --profile max-ratio` on the
  files' contents, before/after): python subset 6.14e9 → 2.12e9
  instructions (−4.02e9, −65%), linux subset 21.91e9 → 5.80e9
  (−16.11e9, −74%); `img.lim` + slab sha256 identical on both sides.

### Change

`limnifs-write/src/lib.rs`: the specialized-codec gate is factored
into `should_try_specialized_codec`. FSST+Brotli now additionally
requires Brotli to still be the general-pass winner
(`best_codec == CODEC_BROTLI`); the rest of the gate is unchanged
(15% ratio gate; RICEPP / CSV_XFORM / NUM_XFORM always tried;
PCM_XFORM eager or >15%; other codecs >15%). Because FSST lost on
every attempted file, the chosen codec and every output byte are
identical.

### Before / after (full corpora, `max-ratio`)

| corpus | before instr | after instr | Δ | total B before → after | ratio |
|---|---:|---:|---:|---|---:|
| php | 187.05e9 | 189.75e9 | +2.70e9 (no >4 KiB gate file; run spread) | 12,536,395 → 12,536,395 (byte-identical) | 8.5370% |
| python | 212.37e9 | 206.44e9 | −5.93e9 (−2.8%; probe-pinned removed work 4.05e9) | 20,558,033 → 20,558,033 (byte-identical) | 20.5932% |
| linux | 2,408.66e9 | 2,388.39e9 | −20.27e9 (−0.84%; probe-pinned removed work 16.14e9) | 138,910,551 → 138,910,551 (byte-identical) | 9.9708% |

Every image (`img.lim` + slabs + metadata sidecar) is sha256-identical
before/after on all three corpora. The linux row is a back-to-back
pair (load 85 → 58); CPU seconds were 489.9 → 543.4 s and wall
268.5 → 402.8 s for that pair — CPU/wall swing ±10% and the tail is
whichever xz group the work-stealing pool starts last under host load,
so instructions (and the probe) carry the result.

### Metadata-xform knob sweep (rejected — no ratio-neutral speed win)

Probe on the decoded metadata blobs (php 20,412,888 B, baseline
2,360,929 B / 29.12e9 instr; python 3,197,060 B, baseline 617,673 B /
5.23e9 instr; xz knobs over the profile tunables):

| variant | php bytes (Δ) | php instr | python bytes (Δ) | python instr |
|---|---:|---:|---:|---:|
| baseline lc4/pb0 (shipped) | 2,360,929 | 29.12e9 | 617,673 | 5.23e9 |
| lc3/pb2 (LZMA defaults) | 2,366,889 (+5,960) | 29.49e9 | 618,665 (+992) | 5.26e9 |
| lc3/pb0 | 2,362,085 (+1,156) | 29.22e9 | 617,281 (−392) | 5.28e9 |
| lc4/pb2 | 2,365,845 (+4,916) | 29.16e9 | 619,705 (+2,032) | 5.24e9 |
| stride 3 | 2,365,909 (+4,980) | 28.76e9 | 618,033 (+360) | 5.20e9 |
| dict 16 | 2,362,073 (+1,144) | 29.64e9 | 617,673 (0) | 5.11e9 |

- Shipped lc4/pb0 is the smallest and fastest on php; python's only
  Pareto step is dict 16 when the payload is under 16 MiB (its 2.87 MB
  payload fits, so no match is lost and the smaller BT4 arrays save
  2.3% of metadata instructions — 0.12e9 = 0.06% of python total, not
  worth a size-dependent special case).
- tiny-files metadata (3.34 MB blob): lc3/pb2 compresses 115,357 B vs
  the shipped 123,513 B (−8,156 B = −0.9 pp of the tiny-files image)
  for flat instructions (2.457e9 vs 2.463e9) — a ratio-only gain for a
  metadata-only dataset, not a create-speed lever; left unchanged.
- The solid-group knob frontier is unchanged from #443/#454
  (`greedy 64 / stride 2` at the python ratio cliff; block splitting
  costs +0.09–0.67 pp for ~flat instructions). Re-running the group
  probes reproduced #454's per-group costs; no new ratio-neutral knob
  exists.
- Solid-group scheduling: python builds 3 groups at 32 MiB (33.7 /
  33.6 / 27.2 MB plaintext) and php 4 (33.7 / 33.8 / 33.6 / 23.4 MB) —
  3–4 xz workers plus the metadata thread on 10 cores; the remaining
  cores are idle only because the xz stream is single-threaded (upstream
  #890 item 2). linux has 39 groups (>10 cores): the tail is bounded by
  the last-started group; a cost-ordered dispatch is a wall-only tweak
  that cannot be measured on this loaded host and was not shipped.
  Splitting a group to create parallelism costs ratio (rejected).

### Balanced vs squashfs zstd-1 re-check (#453 follow-up)

`limnifs-bench run --datasets php,python,linux --iterations 1 --profile
balanced` with `PATH=/usr/bin:/bin` (competitor rows skipped);
`/usr/bin/time -l limni limn --profile balanced` for instructions;
`squashfs` = `mksquashfs 4.7.5 <src> <img> -noappend -comp zstd
-Xcompression-level 1 -no-progress` timed with `/usr/bin/time -l`;
host load 70–90. Raw harness rows:
[`benchmarks/scorecard/2026-12-22-465-balanced-recheck.json`](../benchmarks/scorecard/2026-12-22-465-balanced-recheck.json).

| dataset | balanced CPU s (harness / CLI) | balanced instr | balanced ratio | squashfs CPU s | squashfs instr | squashfs ratio | instr ratio |
|---|---:|---:|---:|---:|---:|---:|---:|
| php | 0.82+0.89 / 0.85+1.16 | 14.01e9 | 19.4417% | 0.47+1.43 | 10.18e9 | 14.41% | 1.38× |
| python | 1.63+0.45 / 1.62+0.54 | 17.54e9 | 35.6329% | 0.34+0.35 | 4.20e9 | 29.44% | 4.18× |
| linux | 14.19+6.15 / 14.21+6.71 | 164.95e9 | 25.7783% | 4.40+6.66 | 63.31e9 | 18.49% | 2.61× |

- Instructions reproduce #453's post-change cut (13.04 / 17.40 /
  166.60e9) and the balanced ratios match its table exactly.
  Squashfs ratios reproduce the 2026-12-14 scorecard's squashfs
  zstd-1 column (14.41 / 29.44 / 18.49 — #453's table printed
  14.25 / 29.35 / 18.96 for its squashfs rows).
- Balanced is 1.06×/3.13×/1.89× squashfs in CPU seconds and
  1.38×/4.18×/2.61× in instructions, and 5.03/6.19/7.29 pp larger in
  ratio. Wall at load 70–90: balanced CLI 6.53 / 25.66 / 78.49 s,
  harness 4.55 / 16.58 / 49.25 s; squashfs 7.05 / 1.68 / 40.04 s —
  load-depressed, the 2026-12-14 quiet-host table remains the wall
  reference. No balanced change is in this PR.

### Conclusion

- `max-ratio` create is still xz-encoder-bound: solid groups are
  79% (php), 91% (python) and ~85% (linux) of instructions, plus
  metadata-xform 15.6% on php (payload xz 27.6e9). After removing the
  85 FSST+Brotli attempts (20.2e9 catalog-wide), the remaining
  non-encoder shares are survey/pipeline syscall and hashing work with
  no ratio-neutral lever.
- No knob moves the frontier without losing the source-tree ratio wins
  (#443/#454 re-confirmed; metadata-xform sweep above).
- The next create-speed step is upstream omnizip/omnizip-rs#890:
  optimal-parser / BT4 walk speed, or model-preserving block
  parallelism to use the idle cores on the 3–4-group corpora.
- Tests: new `specialized_codec_gate_skips_fsst_when_zstd_wins`,
  `limnifs-write` lib 187 passed; `cargo fmt --all -- --check` and
  `cargo clippy --workspace --all-targets -- -D warnings` clean.
## Real-workload benchmarks — 2026-12-22 (#466)

The scorecard above measures one-shot archive datasets. The workloads a team
adopts an image format for are layered and versioned. Full recipe, harness and
tables: [`docs/real-workloads.md`](real-workloads.md);
harness: `benchmarks/real_workloads.py` + `limnifs-bench realworkloads`.
Measured on Apple M1 Max (macOS 14.1.1, load avg 86), `limni` 0.3.89,
profile `balanced`, extract = median of 3; stored-byte accounting follows the
method above. All 10 standalone images are `limni verify --deep` clean; every
vault/layer/tar restore was verified against the source tree.

| Workload (real, pinned data) | Logical | Unique plaintext | Dedupe share | LimniFS vault total | Best baseline | Extract (vault vs baseline) |
|---|---:|---:|---:|---:|---|---|
| OCI layers — `python:3.12.{0,1,2}-slim-bookworm` (3 versions, 5 layers each) | 368.97 MiB | 160.49 MiB | 56.50% | **71.70 MiB** | 116.90 MiB tar+zstd full (135.76 MiB published OCI blobs) | 0.74–0.91 s vs 2.60–2.87 s |
| Package mirror — 30 crates.io crates, 29 real version bumps over 3 snapshots | 77.51 MiB | 37.06 MiB | 52.19% | **12.25 MiB** | 13.89 MiB tar+zstd full | 0.31 s vs 0.53–0.63 s |
| ML model distribution — Whisper-tiny in 4 serializations (safetensors / pytorch / tf / flax) | 576.46 MiB | 224.32 MiB | 61.09% | **216.22 MiB** | 336.46 MiB tar+zstd full | 0.52–0.85 s vs 0.27–0.51 s |

- **OCI updates**: vault new bytes 10.58 / 10.01 MiB per version vs 45.39 /
  45.40 MiB of published layer blobs (all layer digests change); the
  path-based tar diff baseline is 7.94 / 8.01 MiB. `write_layer` over the v0
  base: 10.57 / 14.48 MiB, extract 0.68 s vs 2.24–2.94 s layered tar.
- **Package updates**: 3.15 / 1.48 MiB vault new bytes vs 9.19 / 3.83 MiB of
  changed files (66% / 61% less) and 1.68 / 0.78 MiB path-diff tar.
- **Model download**: adding `pytorch_model.bin` costs 7.90 MiB instead of a
  84.1 MiB archive (91% less); `flax_model.msgpack` 6.50 MiB (92% less).
- **Dedupe fix found while measuring**: whole-file categorizer drops (ELF
  binaries → BCJ) bypassed `base_drop_index` and were re-emitted into every
  layer/vault slab (63 MiB of duplicated ELF drops per OCI version). Fixed in
  `limnifs-write` (`referenced_whole_file_drop`) with regression test
  `limnifs-write/tests/whole_file_base_dedupe.rs`; OCI vault total went
  129.9 → 71.7 MiB.
- Timings are single-host and informational (shared, loaded host); byte counts
  and `verify --deep` results are exact and reproducible with the pinned
  recipe.

## Read-path dimensions — 2026-12-23

A format is chosen on disk footprint, write (create), sequential read and
random read. The sections above cover disk footprint, create and extract;
this adds the read dimensions, measured with a new `limnifs-bench readbench`
(sequential `read_to_end` + cache-bypassed random 8 KiB `read_at`),
`limnifs-bench readcompare` and `limnifs-bench readperf`. Method, definitions
and the profile guide: [`docs/read-performance.md`](read-performance.md).

### Profile trade-off — gpt2 `model.safetensors` (548,105,171 B / 522.7 MiB)

`limni limn <dataset> img.lim --profile P`; `readbench --file /model.safetensors
--windows 256 --warm-windows 256` (32 for max-ratio-fast); shared host load
~80–100; disk bytes exact; CPU times median of 3 runs.

| profile | image bytes | ratio | create user CPU | seq read (CPU) | 8 KiB random, cold (CPU) | decode unit | create peak RSS |
|---|---:|---:|---:|---:|---:|---|---:|
| max-speed | 512,811,918 | 93.56% | 4.3 s | 653 MB/s (0.80 s CPU) | 72 µs | 4 KiB chunks | 2.45 GB |
| balanced | 499,009,115 | 91.04% | 1.7 s | 857 MB/s (0.61 s CPU) | 30 µs | 64 KiB chunks | 2.41 GB |
| max-ratio-fast | 462,019,589 | 84.29% | 12.5 s | 186 MB/s (2.81 s CPU) | 34 ms | 8 MiB zstd-19 group | 2.48 GB |
| max-ratio | 456,858,457 | 83.35% | 212.3 s | ~2 MB/s | 0.64 s (python sample; gpt2 wall 5.76 s) | 32 MiB xz group | 3.46 GB |

`max-ratio` weights worst case: near-incompressible 32 MiB xz groups decode at
~2 MB/s single-thread — 0.6–1 s CPU per random 8 KiB window (gpt2 16-window run:
5.76 s wall/window at load ~100; python source sample: 0.64 s CPU/window).
Create wall on that loaded host: 4.1 / 1.2 / 7.7 / 132.6 s.

### Source tree — python corpus (99,829,285 B; `Python-3.12.0/Misc/svnmap.txt`, 4.3 MB)

| profile | image bytes | ratio | 8 KiB random cold (CPU) | warm |
|---|---:|---:|---:|---:|
| max-speed | 52,460,404 | 52.55% | 9 µs | 2 µs |
| balanced | 35,572,071 | 35.63% | 634 µs | 1 µs |
| max-ratio-fast | 23,954,046 | 24.00% | 20.9 ms | 1 µs |
| max-ratio | 20,558,033 | 20.59% | 641 ms | 1 µs |

The 4.3 MB file fits the 64 MiB default drop cache after a sequential pass, so
warm reads are memory hits.

### `limnifs-bench readcompare` — monolithic vs seekable LMSK (19.5 MiB LZ4 fixture)

| metric | monolithic | seekable |
|---|---:|---:|
| first 8 KiB window | 46.7 ms | 0.35 ms |
| cold windowed | 0.2 MB/s | 29.6 MB/s |
| warm windowed | 5687 MB/s | 5173 MB/s |
| sequential extract | 340 MB/s | 766 MB/s |
| frames decoded / window | — | 1.03 |
| image size | 7.57 MB | 7.60 MB |

`limnifs-bench readperf`: extract 2543 MB/s (gate ≥ 100), windowed 8 KiB
7988 MB/s (gate ≥ 200).

## Archive-tier frame size — 2026-12-23 (#477)

Opt-in `defaults.seekable_solid_groups` + `defaults.seekable_frame_bytes`
(`limnifs-bench framewrite <tree> --out img.lim --profile max-ratio
--frame-bytes N --solid-groups`, then `readbench`). Python corpus
(99,829,285 B), max-ratio, 16 windows on the 4.3 MB `Misc/svnmap.txt`;
CPU time, shared host. Default knobs are byte-identical to v0.3.91.

| group framing | image bytes | ratio | create CPU | random 8 KiB | seq read of 4.3 MB file |
|---|---:|---:|---:|---:|---:|
| 32 MiB solid (default) | 20,558,033 | 20.59% | 52.8 s | 0.79 s | 0.72 s |
| 8 MiB frames | 21,055,091 | 21.09% | 54.1 s | 0.19 s | 0.34 s |
| 4 MiB frames | 21,326,747 | 21.36% | 42.8 s | 0.14 s | 0.21 s |
| 2 MiB frames | 21,717,867 | 21.76% | 39.6 s | 0.071 s | 0.18 s |

Create CPU is measured after the #482 frame-sized codec probe (the group
is never encoded monolithically first; image bytes are byte-identical to
the first framed measurements). `max-ratio-seekable` is the built-in
profile for the 4 MiB row (#481).

## Silesia corpus — 2026-12-24

The classic compression benchmark corpus joins the catalog (#490):
`silesia` (`https://mattmahoney.net/dc/silesia.zip`, 12 files, flat
tree) and `enwik9` (`https://mattmahoney.net/dc/enwik9.zip`, one
1,000,000,000 B XML file) are registered in `limnifs-bench` with pinned
SHA-256 archive hashes. Silesia is measured below; the full enwik9 run
is recorded in the next section (`## enwik9 — 2026-12-25`).

| | |
|---|---|
| Engine | `main` @ `9f4cd11` (v0.3.93), `limnifs-bench` release build |
| Machine | macOS 14, arm64 (Apple Silicon), shared dev machine, load ~80 |
| Command | `limnifs-bench run --datasets silesia --iterations 1 --profile max-ratio,max-ratio-seekable,balanced` |
| Raw run | [`benchmarks/scorecard/2026-12-24-silesia-macos-arm64.json`](../benchmarks/scorecard/2026-12-24-silesia-macos-arm64.json) |
| Denominator | bench `dir_size` over the extracted tree = **211,938,580 B** (12 files: `dickens`, `mozilla`, `mr`, `nci`, `ooffice`, `osdb`, `reymont`, `samba`, `sao`, `webster`, `x-ray`, `xml`) |
| Accounting | LimniFS: manifest + slab sidecars + metadata sidecar; competitors: image file size |
| Verify | `limni verify --deep` clean on all three images (max-ratio 12 drops, max-ratio-seekable 12 drops, balanced 3,553 drops); extraction byte-exact (`diff -r`) |

### Identity of the corpus

- `silesia.zip` — 67,633,896 B, sha256
  `7d1dd71bfecda66a0ca30d863ed031809f67ecf12717a60fe72c1cc39e28434e`.
  Fetched twice independently (https direct, and http → https redirect)
  and byte-identical (`cmp`); all 12 extracted files match the MD5s
  published on the Silesia page.
- `enwik9.zip` — 322,592,222 B, sha256
  `99cdb5ac84392252d3f0912ccedd195bc95bd80cbef3b0cdf2eee4ad9a3b7a51`
  (two independent fetches, `cmp` identical). The archive holds a single
  `enwik9` file of exactly 1,000,000,000 B. The full enwik9 measurement
  is recorded in the next section.

### Compression ratio (%, lower is better)

| Format | Exact bytes | Ratio |
|---|---:|---:|
| **LimniFS `max-ratio`** | **49,502,383** | **23.3570%** |
| tar+xz-6 | 49,498,264 | 23.3550% |
| LimniFS `max-ratio-seekable` | 51,251,729 | 24.1823% |
| dwarfs -l6 | 53,188,686 | 25.0963% |
| squashfs-zstd15 | 63,025,152 | 29.7375% |
| tar+zstd-1 | 73,310,424 | 34.5904% |
| squashfs (zstd-1) | 75,509,760 | 35.6281% |
| erofs (lz4hc) | 90,128,384 | 42.5257% |
| LimniFS `balanced` | 93,161,573 | 43.9569% |

### Verdict

- **`max-ratio` ties tar+xz-6**: 23.3570% vs 23.3550% (+0.0019 pp,
  +4,119 B) — the archive tier lands on the classic solid-xz baseline.
  It beats every other competitor: dwarfs -l6 25.10% (−1.74 pp),
  squashfs-zstd15 29.74% (−6.38 pp), tar+zstd-1 34.59% (−11.23 pp),
  squashfs 35.63% (−12.27 pp), erofs 42.53% (−19.17 pp).
- **`max-ratio-seekable`** costs +0.83 pp over `max-ratio` (24.1823%
  vs 23.3570%, +1,749,346 B) and still beats dwarfs -l6. Extract
  7.085 s vs 19.783 s for `max-ratio` (single-shot, loaded host).
- **`balanced` is a fast-tier loss**: 43.9569% vs squashfs 35.6281%
  (+8.33 pp) and tar+zstd-1 34.5904% (+9.37 pp). Same fast-tier shape
  as the source trees (per-64 KiB-chunk tournament, no long-range
  match), magnified here because `mozilla` + `nci` + `webster` +
  `samba` are ~70% of the corpus and carry most of the redundancy.
- **Create timings** are single-shot on the shared host (load ~80):
  `max-ratio` 60.2 s wall / 109.9 s user CPU, `max-ratio-seekable`
  30.0 s / 95.1 s, `balanced` 0.54 s / 1.7 s. Not a timing authority —
  ratios are exact and reproducible.

### Classic-corpus methodology notes

- The Silesia site's own table compresses the 12 files **individually**
  (7zip -mx=9 48,792,760 B; brotli -q11 50,297,179 B; bzip2 54,506,769 B;
  gzip -9 67,631,990 B). The scorecard baseline is a single tar stream
  compressed with xz -6 (8 MiB dictionary): 49,498,264 B was measured on
  this tree; a one-off `xz -9` on the same tar measured 48,783,032 B
  (23.02%), so the xz-6 dictionary is only ~0.34 pp behind xz-9 here.
- Silesia is a flat 12-file tree (no subdirectories); chunking,
  classification and directory metadata are exercised as on the other
  corpora. enwik9 differs: one 1 GB file, no directory tree, one
  chunk/drop stream — its run needs the single-file read path (already
  covered by gpt2/resnet50/whisper-tiny) and has no metadata
  amortisation. It is measured in the next section.

## enwik9 — 2026-12-25

The full enwik9 run (#513): the second classic compression corpus, one
1,000,000,000 B XML file — no directory tree, no cross-file dedup, a
single chunk/drop stream.

| | |
|---|---|
| Engine | `main` @ `a4b045d` (v0.3.94), `limni` (`tar,sparse-index,xattr`) + `limnifs-bench` release builds |
| Machine | macOS 14.1.1, arm64 (Apple M1 Max, 10 cores), shared dev machine, load ~39–230 during the runs |
| Command | `limnifs-bench framewrite <one-file tree> --out img.lim --profile P` (the file hardlinked into a one-file directory tree); baselines `tar -cf - enwik9 \| xz -6 -c \| wc -c` and `tar -cf - enwik9 \| zstd -19 -c \| wc -c`, wall + CPU via `/usr/bin/time -l` |
| Denominator | **1,000,000,000 B** (`enwik9`; the archive matched the pinned registry sha256) |
| Accounting | LimniFS: manifest + slab sidecars + metadata sidecar — metadata is inlined, so manifest + slabs, and the sum equals the `framewrite` total exactly; baselines: compressed tar-stream bytes |
| Verify | `limni verify --deep` clean on all three images (max-ratio 30 drops, max-ratio-seekable 30 drops, balanced 13,277 drops); `limni extract` + `diff -r` byte-exact on `max-ratio` (`cmp` identical) |

### Compression ratio (%, lower is better)

| Format | Exact bytes | Ratio |
|---|---:|---:|
| **LimniFS `max-ratio`** | **226,898,983** | **22.6899%** |
| tar+xz-6 | 233,402,428 | 23.3402% |
| tar+zstd-19 | 235,333,165 | 23.5333% |
| LimniFS `max-ratio-seekable` | 246,577,075 | 24.6577% |
| LimniFS `balanced` | 380,467,918 | 38.0468% |

### Create, verify and extract (single-shot, shared host)

| | image bytes | create wall | create CPU | `verify --deep` wall / CPU | create peak RSS |
|---|---:|---:|---:|---:|---:|
| LimniFS `balanced` | 380,467,918 | 9.5 s | 13.7 s | 2.4 s / 4.1 s | 2.60 GB |
| LimniFS `max-ratio-seekable` | 246,577,075 | 287.2 s | 548.0 s | 8.4 s / 18.7 s | 5.81 GB |
| LimniFS `max-ratio` | 226,898,983 | 386.6 s | 763.0 s | 13.5 s / 26.3 s | 5.55 GB |
| tar+xz-6 | 233,402,428 | 448.4 s | 684.0 s | — | 1.36 GB |
| tar+zstd-19 | 235,333,165 | 2558.5 s | 833.5 s | — | 0.36 GB |

Create CPU is the writer's own rusage (user + system, from
`framewrite`; `/usr/bin/time -l` agrees within 0.1 s). `limni extract`
of the `max-ratio` image: 246.8 s wall / 272.8 s CPU for the
1,000,000,000 B write; `diff -r` against the source tree clean (1.07 s
wall).

### Verdict

- **`max-ratio` beats both classic baselines**: 22.6899% vs tar+xz-6
  23.3402% (−0.6503 pp, −6,503,445 B) and tar+zstd-19 23.5333%
  (−0.8434 pp, −8,434,182 B). On Silesia the archive tier tied xz-6;
  on a single highly redundant XML stream the 32 MiB solid groups win.
- **`max-ratio-seekable`** costs +1.9678 pp over `max-ratio`
  (24.6577% vs 22.6899%, +19,678,092 B) and lands +1.3175 pp behind
  tar+xz-6 — the price of bounding the decode unit at one 4 MiB LMSK
  frame instead of a 32 MiB solid group.
- **`balanced`** is a fast-tier loss, as on every other corpus:
  38.0468% (+14.71 pp vs tar+xz-6) for a 9.5 s create.
- **Timings are informational only.** Single-shot on a host whose load
  climbed from ~39 to ~230 while the runs were in flight; the baselines
  overlapped the LimniFS creates, and the zstd-19 baseline (42.6 min
  wall, 833.5 s CPU) was starved hardest. Ratios are exact and
  reproducible.

### Single-file method notes

- **Chunking.** One file is one FastCDC chunk/drop stream with no
  cross-file dedup. `balanced` keeps 13,277 per-chunk drops (64 KiB
  class, tournament per chunk). `max-ratio` consolidates the stream
  into 30 solid groups — 32 MiB each, the last short — one xz stream
  per group, so the decode unit is a 32 MiB group. `max-ratio-seekable`
  emits the same 30 solid groups as 4 MiB LMSK frames, so a random
  read decodes one 4 MiB frame (the group codec is probed per frame,
  #482).
- **No tree, no metadata amortisation.** The manifest is 51,503 B
  (`max-ratio`) / 51,575 B (`max-ratio-seekable`) / 519,599 B
  (`balanced`, 13,277 slice records) with the metadata blob inlined —
  no `metadata-*.bin` sidecar. Slab sidecars: 4 (`max-ratio`), 5
  (`max-ratio-seekable`), 7 (`balanced`).
- **Baselines** are one `tar -cf - enwik9` stream (relative member name
  `enwik9`, ~10 KiB of tar headers/padding included) piped to `xz -6`
  and `zstd -19`; bytes are `wc -c` of the compressed stream, wall and
  CPU are `/usr/bin/time -l` around the whole pipeline.

## omnizip-lzma 0.21.139 adoption — 2026-12-26

Adopts the upstream xz encoder/decoder fixes (omnizip/omnizip-rs#884,
#890) and measures archive-tier create. Upstream merged its per-module
crates into a single `omnizip` crate with flat modules at 0.21.137 —
the per-module `omnizip-lzma` crate stops at 0.21.136 — so the release
carrying the fixes is `omnizip` 0.21.139 (`omnizip::lzma`). LimniFS
takes only the `lzma` module from the merged crate
(`default-features = false, features = ["lzma"]`); every other codec
keeps its per-module pin (`omnizip-codecs`/`-lz4`/…, raised to 0.21.136
in the same wave) and its output. The shipped pin is `omnizip` 0.21.144
(0.21.139 plus the 0.21.140–0.21.144 releases); the measurements in
this section are from 0.21.139.

### What changed in the bytes

| piece | change | bytes |
|---|---|---|
| optimal parser | `#[inline]` price/state helpers, BT4 `skip_walk` to the `bt_skip_func` shape (#890) | parse identical |
| xz block header | declares the real LZMA2 dictionary property (32 MiB → code 26, 4 MiB frame → code 20) instead of the constant code 40 (4 GiB − 1) | 1 property byte + header CRC32 per block |
| decoder | passes the declared dictionary to the LZMA2 decoder (#884); the limnifs-side #454 fallback decoder is removed | — |

Whole-image diff, python corpus `max-ratio` (0.21.135 → 0.21.139):
totals identical (20,558,033 B), 91 bytes differ — the manifest slab
index entry (hash + `slab-0-<hash8>.bin` name), the slab header hash,
and the three solid-group xz block headers (property `0x28` → `0x1a` +
CRC32). `max-ratio-seekable`: totals identical (21,326,747 B), 202
bytes differ (the 25 per-frame block headers, `0x28` → `0x14`, plus the
slab hash/name). No decoded byte changes: drop identity is
`BLAKE3(plaintext)` and is unchanged. The default profile
(store/lz4/zstd/brotli — no xz drops) is byte-identical, so
`v1_freeze_pin` passes. Cross-version: the after reader `verify --deep`
on the base image and the base reader `verify --deep` on the after
image both report 49/49 drops matching (the pre-0.21.139 reader
reaches the code-26 header through the #454 fallback); `limni extract`
+ `diff -r` on 4,434 files is clean.

### Create CPU — python corpus (99,829,285 B)

`limnifs-bench framewrite <tree> --out img.lim --profile P`; two
interleaved runs each on a 10-core arm64 macOS host at load 53–69
(shared; wall 48–269 s). CPU is `/usr/bin/time -l` user+sys (agrees
with the bench's printed cpu); instructions/cycles are rusage.

| profile | image B | create CPU before → after | Δ | instructions before → after | Δ | cycles before → after | Δ |
|---|---:|---:|---:|---:|---:|---:|---:|
| max-ratio | 20,558,033 | 50.09 → 47.52 s | −5.1% | 202.55 → 203.42e9 | +0.4% | 144.95 → 138.15e9 | −4.7% |
| max-ratio-seekable | 21,326,747 | 38.79 → 38.21 s | −1.5% | 210.64 → 212.57e9 | +0.9% | 112.76 → 111.31e9 | −1.3% |

Run-to-run spread on the shared host was 8% (CPU) and 6% (cycles) for
`max-ratio`, so the CPU/cycles deltas are inside the noise band; the
instruction counts are stable (±0.4%) and slightly *higher* after the
bump.

### Single-thread probe — 16 MiB python slice, max-ratio options

`xz_compress_with_options` on a 16 MiB slice of the corpus at the
max-ratio options (optimal parser, nice 64, lc 4, pb 0, greedy 64,
stride 2, dict 32 MiB), single thread, 3 interleaved reps:

| encoder | instructions | cycles | user s |
|---|---:|---:|---:|
| omnizip-lzma 0.21.135 (shipped) | 28.93e9 | 17.34e9 | 5.62 |
| omnizip 0.21.138 (merged, pre-fix) | 28.55e9 | 17.91e9 | — |
| omnizip 0.21.139 (adopted) | 29.21e9 | 17.88e9 | 5.81 |

0.21.135 → 0.21.139: instructions +1.0%, cycles +3.1%. Upstream
PR #892 reports −3.8% instructions / −7.1% cycles for the same A/B
(0.21.138 → 0.21.139) on x86_64; on this arm64 host that A/B runs
+2.3% instructions / −0.2% cycles. The speed-up is target-dependent
and does not reproduce here: the issue's create-CPU acceptance (#525)
is not met in instructions or cycles on this host. The #884 decoder
fix and the fallback removal stand on their own; the representation
change above is the cost side.

## max-ratio 64 MiB solid groups — 2026-12-26

`max-ratio` solid groups grow from 32 MiB to **64 MiB** and the
text-class xz dictionary follows (32 → 64 MiB). The last classic-corpus
tie becomes a win: silesia 23.2517% vs tar+xz-6 23.3550% (−0.1033 pp,
−218,855 B) — every registered corpus now beats its best competitor.

| | |
|---|---|
| Engine | this change on `main` @ `16243dc` (v0.4.2), `limnifs-bench` release build; `framewrite <tree> --profile max-ratio`, the 32 MiB column is the same binary with `--solid-group-bytes 33554432 --xz-dict-mb 32` on the pre-change writer (overshoot semantics) |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine, load 39–73 |
| Accounting | manifest + slab sidecars + metadata sidecar; denominators = the bench `dir_size` of each corpus (linux counts directory inodes) |
| Verify | `limnifs-write/tests/solid_group_ceiling.rs`: a ceiling-sized group reads back byte-exact through `ImageReader`; the 64 MiB images were also opened with `readbench` (below) |

### Two writer rules ship with it

- **A group never exceeds `solid_group_bytes`.** A member that would
  overflow the group opens the next one; the old writer overshot by up
  to one member. This is what keeps a 64 MiB group inside the reader's
  default drop ceiling (`DEFAULT_DROP_MAX_PLAINTEXT_BYTES`, spec
  `bit-level/31` rule 2) — a 64 MiB group plus one `FastCDC` chunk is
  rejected on read (`drop plaintext_len … exceeds ceiling 67108864`),
  found when `readbench` opened the first 64 MiB image. The rule also
  closes a latent case at the old size: a ≤ 64 MiB tournament-codec
  whole-file drop regrouped into a 32 MiB group could exceed the
  ceiling the same way. `solid_group_bytes` above the ceiling is now a
  config error instead of an unreadable image.
- Weight-class groups keep the LZMA default 16 MiB dictionary and pb 2
  (#442/#454); the 64 MiB dictionary applies to text-class groups.

### Compression ratio (%, lower is better)

| corpus | dir_size | `max-ratio` 32 MiB | `max-ratio` 64 MiB | Δ | ratio 32 → 64 MiB | vs tar+xz-6 |
|---|---:|---:|---:|---:|---|---|
| php | 146,847,088 | 12,536,279 | **12,451,271** | −85,008 | 8.5370 → **8.4791** | 8.80 (−0.32 pp) |
| python | 99,829,285 | 20,558,005 | **20,296,959** | −261,046 | 20.5932 → **20.3317** | 20.67 (−0.34 pp) |
| linux | 1,393,179,806 | 138,903,111 | **136,720,881** | −2,182,230 | 9.9702 → **9.8136** | 10.35 (−0.54 pp) |
| silesia | 211,938,580 | 49,502,383 | **49,279,409** | −222,974 | 23.3569 → **23.2517** | 49,498,264 = 23.3550 (−0.10 pp; was a tie) |
| enwik9 | 1,000,000,000 | 226,898,987 | **220,971,265** | −5,927,722 | 22.6899 → **22.0971** | 233,402,428 = 23.3402 (−1.24 pp) |
| gpt2 | 548,105,171 | 456,858,457 | **456,812,225** | −46,232 | 83.3523 → **83.3439** | 83.69 (−0.35 pp) |
| whisper-tiny | 151,061,672 | 68,223,605 | **68,214,361** | −9,244 | 45.1627 → **45.1566** | 45.27 (−0.11 pp) |
| resnet50 | 102,157,946 | 94,298,035 | 94,306,395 | +8,360 | 92.3061 → 92.3143 | 92.51 (−0.20 pp; weights, see below) |
| taxi-csv | 376,777,385 | 44,169,714 | 44,169,714 | 0 | 11.7230 → 11.7230 | 11.98 (−0.26 pp; csv-xform segments, unchanged) |

For scale: `xz -9` on the same silesia tar (64 MiB dictionary over the
whole 211 MB stream) is 48,783,032 B = 23.02%, still 0.23 pp ahead of
the 64 MiB groups; the scorecard baseline is the shipped `xz -6`
default, which `max-ratio` now beats on every corpus.

### Create cost, memory, read cost (single-shot, shared host)

| corpus | create CPU 32 → 64 MiB | peak RSS 32 → 64 MiB |
|---|---|---|
| php | 30.0 → 31.3–34.0 s | 2.06 → 2.17–2.20 GB |
| python | 39.6 → 41.0–44.6 s | 1.71 → 2.10–2.11 GB |
| linux | 504 → 519 s | 6.65 → 9.75–9.92 GB |
| silesia | 94.9 → 98.2 s | 2.70 → 2.83–2.85 GB |
| enwik9 | 706.8 → 817.6–820.3 s (**+16%**) | 5.76 → 8.64–9.01 GB |
| gpt2 | 205.6 → 207.8–209.6 s | 4.21 → 5.34–5.38 GB |

Create CPU is flat within the host's ±8% run spread except enwik9
(+16%: one 64 MiB-dictionary optimal parse per 64 MiB instead of two
32 MiB ones — the wider window costs more search per byte). Peak RSS
grows with the dictionary, ~0.4 GB per 10 cores on a 100 MB tree and
+3.1–3.3 GB on linux/enwik9; `RAYON_NUM_THREADS` bounds it linearly.

Read cost (`readbench`, python `Misc/svnmap.txt`, 4.3 MB): cold random
8 KiB 0.629 s CPU at 32 MiB → **1.143 s CPU** at 64 MiB; sequential read
of the file 0.61 → 1.06 s CPU — the decode unit doubled. `max-ratio`
remains the archive tier; `max-ratio-seekable` / `archive` keep 4 MiB
frames (python 21,326,719 → 21,316,159 B, −0.011 pp) for bounded reads.

### Collateral of the never-exceed rule (same binary, 32 MiB / 8 MiB)

| profile · corpus | overshoot (v0.4.2) | never-exceed | Δ |
|---|---:|---:|---:|
| max-ratio · python (32 MiB) | 20,558,005 | 20,558,561 | +556 B |
| max-ratio · silesia (32 MiB) | 49,502,383 | 49,579,551 | +77,168 B (+0.036 pp) |
| max-ratio-fast · python (8 MiB zstd-19) | 23,954,046 | 23,996,111 | +42,065 B (+0.042 pp) |

A group that closes one member early loses that member's cross-member
context; at 64 MiB the wider window more than pays for it (silesia
−0.105 pp net). The default profile has no solid groups — `v1_freeze_pin`
is untouched.

### 128 MiB probe (not shipped)

`--solid-group-bytes 134217728 --xz-dict-mb 128` (overshoot semantics,
pre-change writer): silesia 49,248,113 (23.2373%), python 20,139,757
(20.1742%) — but 3.6 GB peak RSS for a single 100 MB group encoder, and
above the reader's default drop ceiling, so it needs a memory-bounded
group pass and a ceiling decision first (tracked separately).

## max-ratio memory-bounded solid-group pass — 2026-12-27

#544 part 1: the solid-group pass takes a memory budget, so peak RSS
stops scaling with `cores × dictionary`. The pass compresses every
group in one work-stealing parallel pass with one LZMA encoder per
rayon thread; a BT4 match finder alone holds two `u32` tree entries per
dictionary byte (8 B per dictionary byte — 512 MiB at the 64 MiB
dictionary #543 shipped). `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` (MiB,
default 8192) caps how many group encoders run at once at
`budget / per-encoder estimate`.

| | |
|---|---|
| Engine | this change on `main` @ `b0a22b0` (v0.4.3), `limnifs-bench` release build; `framewrite <tree> --profile max-ratio` (64 MiB solid groups, 64 MiB text-class xz dictionary) with `RAYON_NUM_THREADS` unset (10) and `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` unset / 4096 / 2048 / 512 |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine, load 60–110 |
| Accounting | `/usr/bin/time -l`; CPU = user+sys seconds, RSS = maximum resident set size; image = manifest + slab sidecars + metadata sidecar |
| Verify | all rows byte-identical (below); `limnifs-write/tests/solid_group_memory_budget.rs` writes one tree at a one-encoder budget and at the default and compares every emitted byte |

### Per-encoder estimate

`solid_encoder_estimate_bytes(dict, group) = 10 B × dict + 2 B × group + 8 MiB`
— `10 B` is the BT4 `son` table (`2 × u32` per cyclic position =
8 B/dict byte, every page touched by `vec![EMPTY; n]`) plus the hash
table and probability models; `2 B × group` is the group plaintext the
pass holds plus the encoder's window copy; `8 MiB` is the range coder
and output buffer. The dictionary floor is the LZMA default 16 MiB,
which is also what weight-class groups keep (#454).

1-thread python sweep, peak RSS by dictionary size (64 MiB group, one
encoder at a time, `--xz-dict-mb` 16 / 32 / 64):

| xz dictionary | peak RSS (1 thread) |
|---|---:|
| 16 MiB | 0.786 GiB |
| 32 MiB | 0.862 GiB |
| 64 MiB | 1.354 GiB |

The model is fitted to the **marginal** cost, not to absolute RSS: from
the linux rows below, 9.09 GB at 10 encoders → 5.00 GB at 3 is
**0.58 GB per encoder** at a 64 MiB dictionary and group, while the
model gives **0.81 GB**. It over-predicts on purpose — an
under-prediction would silently reintroduce the unbounded peak — and
the headroom is free on a 10-core host: at the default 8192 MiB budget
the model admits 11 encoders, so nothing is capped at 10 cores either
way.

### Budget in effect (same binary, same tree)

| corpus | budget | encoders admitted | create CPU | wall | peak RSS |
|---|---:|---:|---:|---:|---:|
| linux (1.39 GB, 102 drops) | unset (8192) | 10 of 10 | 519.7 s | 136 s | 9.09 GB |
| linux | 4096 | 6 | 505.1 s | 126 s | **6.96 GB** |
| linux | 2048 | 3 | 521.9 s | 335 s | **5.00 GB** |
| python (100 MB, 48 drops) | unset (8192) | 10 of 10 | 49.1 s | 258 s | 2.30 GB |
| python | 4096 | 6 | 45.7 s | 62 s | 1.94 GB |
| python | 2048 | 3 | 49.4 s | 157 s | 1.93 GB |
| python | 512 | 1 | 48.1 s | 103 s | **1.87 GB** |

Create CPU is flat within the host's ±8% run spread in every row: the
budget bounds concurrency, not work. The trade is wall clock, and only
once the cap actually bites — on linux, 6 encoders is as fast as
uncapped (126 vs 136 s) while 3 encoders costs 2.5× wall (335 s), the
same per-encoder CPU spread #386 saw when it removed fixed batches.
Python forms only ~3 solid groups, so its cap barely binds (limit 3 and
limit 6 produce the same work) and its RSS spread is scheduling noise;
its 512 MiB row is the one true single-encoder measurement.

### Output is unchanged

Every row above wrote the same bytes. linux: manifest
`a1a14125a06be0215f90ebb308190db8`, 136,714,217 B, slab-0/1/2 +
`metadata-e3414548.bin`. python: manifest
`5cea159d32680d8277e8a3d9c9e2e76b`, 20,296,967 B, `slab-0-c7fdaf2b.bin`
(sha256 `64c9cc28b0e3fd8e836865aa8fcd49b5b54346a662404fdbc1dc967cb6fcb215`
for `img.lim`, `8ff0e6148c05b81c8ce3981bc746abb6372051d45db2e36da6c4802a58923a9e`
for the slab). The budget is a counting gate inside the pass's existing
`par_iter`, so the indexed collect still re-sequences results by group
order and rayon's work stealing is untouched.

The python and linux image sizes differ slightly from the v0.4.3
scorecard figures (+8 B on 20,296,959, −6,664 B on 136,720,881). That
drift is not the budget: the uncapped path is code-identical to the
pre-change pass — the gate admits all `threads` encoders at the default
budget, so no encoder ever waits — and every budget row above reproduces
the uncapped bytes exactly. The v0.4.3 figures were measured at
`omnizip` 0.21.139 and the release shipped the 0.21.144 pin (see
"omnizip-lzma 0.21.139 adoption — 2026-12-26").

A dedicated `rayon::ThreadPoolBuilder::new().num_threads(limit)` pool
under `install` was built and measured first and rejected: output
byte-identical, but it spawns threads for no gain and its python peak
RSS did not fall when capped — 2.50 GB at both 2048 and 4096 MiB against
1.94 GB uncapped with the same binary, while the gate's does (2.30 GB
uncapped → 1.87 GB at one encoder). Python's peak RSS has a ±0.36 GB
run-to-run spread on this host (the uncapped path measured 1.94 GB with
the pool binary and 2.30 GB with the gate binary), so the pool's apparent
*regression* is at the edge of noise; the decision rests on the gate
being free when the cap does not bind and the pool's cap having no
measurable effect.

## max-ratio-ultra — 2026-12-28

The opt-in `max-ratio-ultra` profile (#569): `max-ratio` with the xz step
at the `-9e` class — preset 9 (chain depth 48, the deepest omnizip's
tuning table exposes), `nice_match` 273, `greedy_match_len` 64,
`skip_insert_stride` 1 (every skipped position enters the BT4 finder;
`max-ratio` inserts every second one), `lc 4`, `pb 0`, 64 MiB dictionary.
Same 64 MiB solid groups, transforms, dictionaries and format; the
`zpaq` / `glza` codecs stay out of the tournament (`glza` is O(n²) and
cannot take a 64 MiB group; the phase-2 `zpaq` model is weaker than xz).

`limnifs-bench framewrite <tree> --profile <p>`, release build, 10-core
arm64 macOS (shared host), `RAYON_NUM_THREADS` unset, CPU = user+sys,
RSS = `/usr/bin/time -l` maximum resident set size. Accounting = manifest
+ slabs + metadata sidecar.

| corpus (input B) | profile | image B | ratio | wall | CPU | peak RSS |
|---|---|---:|---:|---:|---:|---:|
| php (146,847,088) | max-ratio | 12,451,331 | 8.4791% | 48.7 s | 35.1 s | 2.13 GB |
| php | max-ratio-ultra | 12,370,847 | **8.4243%** | 80.9 s | 45.1 s | 2.12 GB |
| python (99,829,285) | max-ratio | 20,296,967 | 20.3317% | 83.0 s | 48.6 s | 2.67 GB |
| python | max-ratio-ultra | 20,246,351 | **20.2810%** | 39.7 s | 47.9 s | 2.10 GB |

- **Gain: −0.055 pp on php (−0.65% relative), −0.051 pp on python
  (−0.25% relative).** Real but small: `max-ratio` already runs an
  optimal parser on a 64 MiB dictionary, so the `-9e` class mainly buys
  the longer `nice_match` search and the stride-1 insertion.
- **Cost: php create CPU 35.1 → 45.1 s (+28%); python CPU flat within
  the host's spread** (the wall figures are scheduling noise on the
  shared host — the python max-ratio run landed at 83 s wall while the
  ultra run took 39.7 s). Output bytes change; the decode path and the
  memory budget are identical to `max-ratio`.
## balanced-solid — fast-tier solid compression with the ratio metadata path — 2026-12-28

The `balanced-solid` profile (#559): `max-ratio-fast` (ZSTD-19 over
8 MiB solid-window groups, FastCover dictionaries) with the metadata
blob through `metadata-xform` at xz preset 1 — `max-ratio`'s metadata
path at its lightest preset. On the php corpus the metadata sidecar was
the fast tier's remaining gap: 3.90 MB under `max-ratio-fast`'s brotli
q7 against 2.91 MB under `metadata-xform` + xz-1, for identical slab
bytes.

`limnifs-bench framewrite <tree> --profile <p>`, release build,
10-core arm64 macOS (shared host, load average ~70 from other
sessions — wall figures are the minimum of three interleaved runs,
CPU is user+sys of that run). Accounting = manifest + slabs + metadata
sidecar.

| corpus (input B) | profile | image B | ratio | min wall | CPU |
|---|---|---:|---:|---:|---:|
| php (146,847,088) | balanced | 28,549,746 | 19.44% | 1.5 s | 1.9 s |
| php | max-ratio-fast | 16,273,336 | 11.08% | 1.70 s | 5.15 s |
| php | **balanced-solid** | 15,281,028 | **10.41%** | 2.70 s (54 MB/s) | 6.52 s |
| php reference | tar+zstd-15 | 14,726,051 | 10.03% | — | — |
| php reference | tar+zstd-19 | 13,174,752 | 8.97% | — | — |
| python (99,829,285) | balanced | 35,639,527 | 35.70% | 2.5 s | 1.4 s |
| python | max-ratio-fast | 24,003,201 | 24.04% | 2.00 s | 6.96 s |
| python | **balanced-solid** | 23,801,111 | **23.84%** | 1.90 s (53 MB/s) | 7.12 s |

- **php 10.41% at 54 MB/s** clears the issue's targets (≤ 12.5% at
  ≥ 45 MB/s) and sits between `squashfs-zstd15` (11.26% at 50 MB/s,
  v0.3.88 scorecard) and `tar+zstd-15` (10.03%); `max-ratio` itself is
  8.48% at ~3 MB/s.
- **Sidecar decomposition on php**: slab 12,369,371 B (identical for
  `max-ratio-fast` and `balanced-solid`), metadata 3,903,769 →
  2,911,461 B. The metadata pass runs on a worker thread beside the
  group pass, so its CPU (+1.4 s) only reaches the wall when it outlasts
  the groups — which is what the 1.70 → 2.70 s php wall shows.
- **python**: the metadata is inline (manifest 917,921 → 715,831 B),
  slab identical; wall is within the host's spread.
- Update-transfer rows (`docs/real-workloads.md`, OCI / crate mirror)
  are measured with `balanced` and were not re-run here: the vault
  write path would need `balanced-solid` selected to benefit — follow-up.

## max-ratio-blocks — the LMSK frame-size trade — 2026-12-28

The `max-ratio-blocks` profile (#555): `max-ratio` with each 64 MiB solid
group emitted as an LMSK container of two 32 MiB frames — the frame
footer is the block index, so a read decodes one frame instead of the
group and extract decodes frames in parallel. No format change: any
frame size decodes from the footer (#477).

`limnifs-bench framewrite --profile max-ratio --solid-groups
--frame-bytes N` on the python corpus (99,829,285 B) and `readbench
--file /Python-3.12.0/Modules/unicodename_db.h` (cold random 8 KiB
windows, 24 windows, caches bypassed), release build, 10-core arm64
macOS (shared host, loaded — wall times inflated; CPU is the stable
column).

| frame | image B | ratio | Δ vs max-ratio | cold 8 KiB CPU | image CPU |
|---|---:|---:|---:|---:|---:|
| none (`max-ratio`) | 20,296,967 | 20.3317% | — | 1.14 s | 48.6 s |
| 32 MiB (`max-ratio-blocks`) | 20,551,345 | **20.5865%** | **+0.25 pp** | **0.41 s** | 65.2 s |
| 16 MiB | 20,787,715 | 20.8232% | +0.49 pp | 0.28 s | 59.4 s |
| 8 MiB | 21,038,403 | 21.0743% | +0.74 pp | 0.17 s | 47.1 s |
| 4 MiB (`max-ratio-seekable`) | 21,310,035 | 21.3465% | +1.01 pp | 0.06 s | 39.9 s |

- The ratio cost is per-frame independence (each frame restarts the
  LZMA model) and grows smoothly as frames shrink; the cold read cost
  grows with frame size. No frame size meets both of the issue's
  targets at once (≤ 0.3 pp and ≤ 0.2 s CPU).
- `max-ratio-blocks` takes the ratio-first point: +0.25 pp on python
  for a 2.8× lower cold read; `max-ratio-seekable` stays the
  latency-first point.
- The readbench `seq read` figures for the framed images (2–16 MB/s)
  are per-file sequential reads through the frame path on the loaded
  host and are not comparable to the group-decode sequential path; not
  used for the verdict.

## text-xform — the word transform in the ratio tier — 2026-12-28 (#568)

`max-ratio`'s xz step now runs through `text-xform` (codec `0x32`,
`TXF1` container): the block's frequent words (`[A-Za-z0-9_]` runs of
2–64 bytes seen at least twice, at most 16,384 of them) become two-byte
codes ahead of the same xz stream — first byte `0x80..=0xBF` (word id)
or `0xC0..=0xFF` (`" "` + word id; a leading literal space is
swallowed), second byte the low id bits; bytes `0x00..=0x7E` stay
literal and `0x7F` escapes `0x7F` and `>= 0x80`. The dictionary is
emitted in lexicographic id order. Whether the word form pays is
content-dependent, so the encoder compresses **both** the word payload
and the plaintext with the profile's xz tunables and keeps the smaller
stream (the mode byte in the container says which): source trees and
Wikipedia XML win, prose word lists and binary weights fall back to the
raw stream at +13 B per drop.

| | |
|---|---|
| Engine | `limnifs-bench framewrite <tree> --profile max-ratio`, this change vs `main` @ `bbc522e` (v0.4.4 + #577), same host, both binaries release builds |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine — a competitor-matrix job (#556) ran alongside, so wall and CPU are inflated on both sides |
| Accounting | manifest + slab sidecars + metadata sidecar; enwik9 is the directory holding the single 1 GB file, both runs on the same input |

| corpus (input B) | main | text-xform | Δ | ratio | create CPU |
|---|---:|---:|---:|---|---|
| enwik9 (1,000,000,000) | 220,971,261 | **211,822,268** | −9,148,993 (−4.14% rel) | 22.0971% → **21.1822%** | 904 → 1,235 s |
| linux (1,393,179,806) | 136,720,881 | **134,228,213** | −2,492,668 (−1.82% rel) | 9.8136% → **9.6347%** | 559 → 872 s |
| php (146,847,088) | 12,451,331 | **12,312,185** | −139,146 (−1.12% rel) | 8.4791% → **8.3844%** | 35 → 55 s |
| python (99,829,285) | 20,296,967 | **20,137,893** | −159,074 (−0.78% rel) | 20.3317% → **20.1723%** | 49 → 81 s |
| silesia (211,938,580) | 49,279,409 | 49,279,461 | +52 (4 × 13 B headers) | 23.2517% → 23.2518% | 109 → 172 s |
| gpt2 (548,105,171) | 456,812,225 | 456,812,342 | +117 (9 × 13 B headers) | 83.3439% → 83.3439% | 217 → 222 s |

- **enwik9 −0.91 pp (−4.1% relative).** Wikipedia XML has a closed
  vocabulary — tag and attribute names, English words — so nearly
  every word is a dictionary code. On the strong-competitor matrix
  (#556) the image moves from 0.76 pp behind `xz -9e` (21.3370%) to
  0.15 pp ahead of it, 0.03 pp behind `zstd -22 --long=31` (21.1525%)
  and 0.12 pp behind `7z -mx9` (21.0644%).
- **linux −0.18 pp, python −0.16 pp, php −0.09 pp.** Source trees keep
  their directory vocabulary in the group dictionary; php lands within
  0.014 pp of `7z -mx9` (8.3703%).
- **silesia and gpt2 are neutral by construction**: where the word form
  loses (prose, word lists, numeric tables, weights) the both-streams
  choice takes the raw stream, and the only cost is the container
  header.
- **Cost is the second xz pass**: +37–67% create CPU on corpora whose
  groups carry a dictionary, +3% on gpt2 (weights form none). The
  decode path is unchanged — the token stream expands to the plaintext
  right after xz.
## Competitor matrix at the strongest same-class settings — 2026-12-28 (#556)

The competitor column of this scorecard is the shipped default
(`tar+xz-6`, `tar+zstd-1`). This section fixes the strong reference
points: `benchmarks/competitor_matrix.py` (Python stdlib) pipes the same
`tar cf - <corpus>` stream into each tool at its maximum same-class
settings, counts the compressed bytes without storing them, and reports
the ratio against the corpus's plaintext bytes (sum of regular files).

| | |
|---|---|
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine; wall times are single-shot |
| Tools | xz 5.8.4 (`-9e --lzma2=dict=64MiB -T1`) · 7-Zip 17.05 (`-mx=9 -md=256m`, archive mode) · zstd 1.6.0 (`--ultra -22 --long=31`) · brotli 1.2.1 (`-q 11 --large_window=30`, 1 GiB window) · zpaq (not installed, `n/a`) |
| Input | tar stream of the corpus directory — the same shape as the `tar+xz-6` baseline; the tools see one contiguous stream with one dictionary |
| LimniFS rows | the `max-ratio` / `max-ratio-ultra` images of the sections above (manifest + slabs + metadata sidecar) |

### Compression ratio (%, lower is better)

| corpus (plaintext B) | max-ratio | max-ratio-ultra | 7z -mx9 | xz -9e | brotli q11 lw | zstd -22 long | tar+xz-6 | best | gap, max-ratio → best |
|---|---:|---:|---:|---:|---:|---:|---:|---|---:|
| silesia (211,938,580) | 23.2517% | — | **22.9967%** | 23.0099% | 23.3763% | 24.6634% | 23.3550% | 7z | +540,562 B (+0.255 pp) |
| php (146,847,088) | 8.4791% | 8.4243% | 8.3703% | 8.4420% | **8.2849%** | 8.5900% | 8.80% | brotli | +285,176 B (+0.194 pp) |
| python (99,829,285) | 20.3317% | 20.2810% | 19.9454% | 20.0252% | **19.8659%** | 20.2957% | 20.67% | brotli | +465,004 B (+0.466 pp) |

Wall time on the same host: 7z 94 / 50 / 42 s, xz 162 / 58 / 118 s,
zstd 192 / 162 / 96 s, brotli 808 / 267 / 330 s (silesia / php / python);
`max-ratio` create wall 98 / 49 / 83 s, `max-ratio-ultra` 81 / 40 s
(php / python).

### Verdict

- **Against the shipped default, unchanged:** `max-ratio` beats
  `tar+xz-6` on all three corpora (−0.10 / −0.32 / −0.34 pp).
- **Against the strongest LZMA2 settings, `max-ratio` trails on every
  row:** +0.11 to +0.39 pp behind `7z -mx9` and +0.04 to +0.31 pp behind
  `xz -9e`. `max-ratio-ultra` closes the xz gap on php (−25,965 B,
  −0.02 pp) but not on python (+0.26 pp) and never the 7z gap. It beats
  `zstd -22 --long=31` on php and python; `max-ratio` beats it on silesia
  (−1.41 pp) and php (−0.11 pp) but not python (+0.04 pp).
- **brotli q11 with the 1 GiB window is the strongest tool on the two
  source-code corpora** (php, python) at 2.8–4.6× the wall time of
  `xz -9e` and 5.3–7.9× that of 7z; on the mixed silesia tree `max-ratio`
  beats it by 263,906 B. Its edge on source code is the context-mixing
  prefix coder, not the match finder — the lever it points at is a text
  transform ahead of LZMA (#568), not a deeper search.
- **Where the gap comes from.** A competitor spends its whole dictionary on
  one stream; `max-ratio` cuts the tree into FastCDC chunks grouped into
  ≤ 64 MiB solid groups (silesia is four groups), pays for content
  addressing, drop records, the manifest and Merkle structure, and keeps
  per-drop random access and verify. The entropy coder is the same
  `-9e`-class LZMA (omnizip). The gap is 1.1–2.3% of the image, and the
  program's ratio levers now target context across the boundaries it
  pays for: similarity-ordered packing (#565), a shared corpus
  dictionary (#564), cross-group seeding (#557), and text transforms
  (#568).

Reproduce with `python3 benchmarks/competitor_matrix.py <corpus-dir> …`
(`--json` for the raw rows; a tool missing from `PATH` prints `n/a`).

## shuffle+xz — the weight-class transform — 2026-12-28 (#568)

Model weights do not repeat as strings: an LZ match finder sees
near-random mantissas, and `max-ratio` landed at 92% of a safetensors
slice. `shuffle+xz` (codec `0x33`, the `0x0E` composite layout with the
profile's xz tunables reaching the inner stream) transposes the bytes by
position within the 4-byte item first: the exponent plane — small
weights share an exponent — compresses, the mantissa planes stay as
they are. A 16 MiB probe on three gpt2 slices: `xz -6` 92.2% → 84.4%
with the shuffle (−8.5% relative; `item_size` 2 gives −6.5%, 8 the same
as 4).

The codec is the second entry of `max-ratio`'s tournament
(`text-xform`, `shuffle+xz`, `zstd-19`). Groups that reach the 40%
short-circuit ratio on the first codec never reach it, so text trees are
untouched: php and silesia images are byte-identical to the text-xform
section above. Every weight group below picked `shuffle+xz`.

| | |
|---|---|
| Engine | `limnifs-bench framewrite <tree> --profile max-ratio`, this change vs the text-xform build (`main` + #582), same host, both release builds |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine |
| Accounting | manifest + slab sidecars + metadata sidecar |

| corpus (input B) | before | shuffle+xz | Δ | ratio | create CPU |
|---|---:|---:|---:|---|---|
| gpt2 (548,105,171) | 456,812,225 | **424,497,913** | −32,314,312 (−7.1% rel) | 83.3439 → **77.4483%** | 217 → 537 s |
| whisper-tiny (151,061,672) | 68,214,361 | **64,967,661** | −3,246,700 (−4.8% rel) | 45.1566 → **43.0074%** | — → 323 s |
| resnet50 (102,157,946) | 94,306,395 | **86,942,695** | −7,363,700 (−7.8% rel) | 92.3143 → **85.1062%** | — → 95 s |

- **gpt2 77.45%** clears the issue's ≤ 82.5% target by 5 pp; the row
  was the thinnest win on the scorecard (83.34% vs tar+xz-6 83.69%)
  and is now 6.2 pp ahead of that baseline.
- **Cost is the extra encoder pass on weight groups only**: gpt2 create
  CPU 217 → 537 s (three encodes per group — the raw xz of
  `text-xform`, the shuffled xz, zstd-19). Decode cost is unchanged
  (xz decode plus one byte transpose).
- `item_size` is fixed at 4 (float32 / int32). float16/bfloat16 weight
  files (`item_size` 2) and a per-group item-size probe are follow-ups.
  (Addressed in #634 — see the section below: the f16/bf16 measurement
  shows item_size 4 is already within 0.2% of the best size there, and
  the deterministic per-group probe selects item_size 8 for 8-byte
  element data.)

## Competitor matrix — enwik9, linux, gpt2 rows — 2026-12-28 (#556)

The three rows the first matrix table left measuring, same method and
host (`brotli -q 11 --large_window=30` alone ran 99 min on enwik9 and
56 min on linux). The LimniFS column is `max-ratio` on `main` after
#582 (`text-xform`) and #583 (`shuffle+xz`).

**Denominator correction.** `limnifs-bench`'s `dir_size` followed
symlinks (`entry.metadata()`), so the linux corpus's denominator in
this document (1,393,179,806 B) included 39,679,909 B of symlink
targets that neither LimniFS nor any archiver stores; the tree holds
**1,353,499,897 B** of regular files. Every earlier linux ratio here is
therefore 0.29 pp optimistic — `max-ratio`'s 9.8136% is 10.1013% on
the real input. `dir_size` now reads `symlink_metadata` and skips
links; the rows below use regular-file bytes.

| corpus (input B) | `max-ratio` | 7z -mx9 | xz -9e | brotli q11 lw | zstd -22 long | verdict |
|---|---:|---:|---:|---:|---:|---|
| enwik9 (1,000,000,000) | 211,822,268 = **21.1822%** | 210,644,341 = 21.0644% | 213,369,812 = 21.3370% | **199,102,769** = 19.9103% | 211,525,037 = 21.1525% | ahead of `xz -9e` by 1,547,544 B (−0.15 pp) and of the pre-wave image by 9,148,993 B; behind `zstd -22` by 297,231 B (+0.03 pp), `7z` by 1,177,927 B (+0.12 pp), brotli by 12,719,499 B (+1.27 pp) |
| linux (1,353,499,897) | 134,228,213 = **9.9171%** | 134,860,129 = 9.9638% | 134,986,300 = 9.9731% | **130,145,962** = 9.6155% | 135,994,773 = 10.0476% | ahead of `7z` by 631,916 B (−0.05 pp), `xz -9e` by 758,087 B (−0.06 pp), `zstd -22` by 1,766,560 B (−0.13 pp); behind brotli by 4,082,251 B (+0.30 pp) |
| gpt2 (548,105,171) | 424,497,913 = **77.4483%** | 448,840,309 = 81.8894% | 451,690,068 = 82.4094% | 457,097,389 = 83.3959% | 461,994,557 = 84.2894% | ahead of every tool by at least 24,342,396 B (−4.44 pp); the pre-wave image (456,812,225 B) trailed `7z` and `xz -9e` |

Wall time, same order (xz / 7z / zstd / brotli): enwik9 1,540 / 412 /
1,041 / 5,931 s; linux 1,198 / 163 / 659 / 3,385 s; gpt2 280 / 36 /
166 / 2,040 s. LimniFS create CPU: enwik9 1,235 s, linux 872 s, gpt2
537 s.

- After the wave `max-ratio` leads `7z -mx9` and `xz -9e` on linux,
  enwik9 (against xz) and gpt2, and the first table's rows moved too:
  php 8.3844% (within 0.014 pp of `7z`), python 20.1723% (now ahead of
  `zstd -22`, 0.15–0.31 pp behind `xz -9e`, `7z` and brotli), silesia
  unchanged at 23.2518%.
- brotli q11 large-window stays ahead on the text corpora (enwik9
  +1.27 pp, linux +0.30 pp) at 4–5× the wall time; its edge is the
  context-mixing coder, which the transforms do not replace.

## xml-xform — the markup-token transform in the ratio tier — 2026-12-28 (#568 item 2)

`max-ratio`'s xz step now runs through `xml-xform` (codec `0x34`, `XMF1`
container): `text-xform`'s word dictionary and two-byte word codes
unchanged, plus a second dictionary of frequent markup-shaped `<...>`
tag tokens (`<` optional `/`, name `[A-Za-z_][A-Za-z0-9_:.-]*`, then
`>`, `/>`, or whitespace plus printable attribute text up to the next
`>`, 3–256 bytes) as three-byte codes (`0x7F hi lo`, `hi <= 0x3F`, at
most 16,384 tags, `count >= 2` and `count × (len − 3) > len + 2`). The
encoder compresses three candidates with the profile's xz tunables and
keeps the smallest stream: the plaintext (`mode 1`), the word-only
payload (`mode 2` — the exact `TXF1` word payload `text-xform` emits)
and the word + tag payload (`mode 0`); ties keep the earlier candidate.
An input with no markup tokens therefore encodes exactly like
`text-xform` (same word payload bytes), and no input loses to plain xz
by more than the 13-byte container header. `text-xform` stays
registered (`0x32`) for images written by v0.4.5; the default profile
and `v1_freeze_pin` are untouched. Spec:
`bit-level/58-xml-xform-container.md` (limnifs/spec#51).

| | |
|---|---|
| Engine | `limnifs-bench framewrite <tree> --profile max-ratio`, this change vs clean `main` @ `190e2bc` (v0.4.5), same host, both release builds |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine |
| Accounting | manifest + slab sidecars + metadata sidecar |

| corpus (input B) | main | xml-xform | Δ | ratio | create CPU |
|---|---:|---:|---:|---|---|
| enwik9 (1,000,000,000) | 211,822,268 | **211,567,552** | −254,716 (−0.12% rel) | 21.1822% → **21.1568%** | 1,143 → 1,512 s |
| silesia (211,938,580) | 49,343,335 | **49,340,307** | −3,028 (−0.006% rel) | 23.2819% → **23.2805%** | 160 → 242 s |
| php (146,847,088) | 12,312,185 | 12,312,185 | 0 | 8.3844% | 50 → 67 s |
| python (99,829,285) | 20,137,893 | 20,137,893 | 0 | 20.1723% | 67 → 95 s |
| linux (1,353,499,897) | 134,228,213 | **134,222,553** | −5,660 (−0.004% rel) | 9.9171% → **9.9167%** | 808 → 1,080 s |

- **enwik9 −0.0255 pp (−0.12% relative).** Wikipedia XML carries 58
  distinct tags (`</id>`, `<id>`, `<page>`, `<title>`,
  `<text xml:space="preserve">`, …); they become three-byte codes in
  the second dictionary where the word form alone spelled them as `<` +
  word code + `>`. The image moves ahead of `xz -9e` (21.3370%) by
  1,802,260 B, to 42,515 B (+0.004 pp) behind `zstd -22 --long=31`
  (21.1525%) and 0.09 pp behind `7z -mx9` (21.0644%); brotli q11 stays
  at 19.9103%.
- **linux −5,660 B, two groups** (7,738,481 → 7,734,133 B on the
  best-changing group; the other groups kept the word-only payload
  with window sizes identical or within 24 B). **silesia −3,028 B, one
  group**: only the xml-bearing group uses the tag dictionary
  (382,493 → 379,465 B on the 4,596,247-byte group). The clean v0.4.5
  `main` baseline on silesia is 49,343,335 B (10 drops) — the
  49,279,461 B recorded for the #582/#583 rows came from a pre-#579
  binary (before the PE BCJ routing claimed the MZ-premiered `ooffice`
  whole-file, which moved it out of the text groups).
- **php and python are byte-identical**: their text groups took the
  word-only payload (`mode 2`), whose stream is `text-xform`'s byte for
  byte.
- **Cost is a third xz pass per group when tag tokens are present**
  (word-only + word + tag + raw; `text-xform` paid two): enwik9 create
  CPU 1,143 → 1,512 s (+32%), wall 219 → 270 s; php +17 s, python
  +28 s, silesia +53 s, linux +273 s. Groups without a word dictionary
  (model weights) still take one xz pass, as `text-xform` did.

Probes behind the shape (`xz -c -T1 --lzma2=preset=5,nice=64,lc=4,pb=0,dict=64MiB`,
same dictionary caps, payload sizes are the compressed payloads without
the 13-byte header):

| slice | plain xz | word-only | word + tags |
|---|---:|---:|---:|
| silesia `xml` (5,345,280 B) | 453,808 | 430,240 | **425,796** |
| enwik9 first 4 MiB | 1,177,660 | 1,154,804 | **1,154,304** |
| python corpus 4 MiB (gcc-xml fixtures) | 496,544 | 466,416 | **463,684** |
| php corpus 4 MiB | 450,284 | **437,984** | 438,324 |
| linux corpus 4 MiB | 702,104 | **703,372** | 705,400 |

The python slice wins big because it is full of XML test fixtures; the
php and linux slices lose ~0.08–0.29% relative to word-only (tag tokens
displacing word codes) — which is why the codec compresses the
word-only candidate and keeps it when the tag form does not win.

## Lazy-pull TOC — `limni toc` — 2026-12-28 (#561)

`limnifs_core::toc` + `limni toc <image> --out toc.json` emit the
lazy-pull index of an image (#561): per regular file, the exact
compressed slab byte ranges (`slab`, `offset`, `length`) a client must
fetch to reconstruct it, plus the drops' `drop_id`, codec, flags and
`plaintext_len`. `read_file_via_locator` fetches one range per covering
drop through a `Locator` (`HttpLocator`: one HTTP Range request each)
and verifies every window against its `DropId` before returning bytes;
without a TOC, `read_file_via_locator_or_image` falls back to the
manifest-only `ImageReader::open_manifest_only` path. Docs:
`docs/lazy-pull-toc.md`.

Workload: a `balanced` image of the `python` corpus tree
(99,829,285 B input) built with `limni limn` — manifest 929,132 B
(inline metadata) + one slab 34,710,406 B = **35,639,538 B image**,
4,434 files, 3,241 drops. Compact TOC JSON: **1,264,390 B** (3.5% of
the image). Bytes-on-first-file-read measured over the in-process HTTP
range server (`limnifs-core/tests/network_first.rs`, `toc_corpus_bench`,
served-byte counter), TOC route vs manifest-only route:

| file (size B, slices) | TOC route bytes | TOC requests | manifest-only bytes | Δ |
|---|---:|---:|---:|---:|
| `/Python-3.12.0/Misc/svnmap.txt` (4,289,021, 39) | **1,737,463** | 39 | 2,359,296 | −26% |
| `/Python-3.12.0/Parser/parser.c` (1,443,147, 7) | **148,803** | 7 | 786,432 | −81% |
| `/Python-3.12.0/Tools/build/smelly.py` (5,022, 1) | **1,979** | 1 | 524,288 | −99.6% |

- The TOC route fetches exactly the covering drop windows — no slab
  record-table page (256 KiB per slab), no 256 KiB page rounding. The
  manifest-only path pays one 256 KiB record-table page on open plus
  page-rounded drop windows (consecutive drop pages collapse under the
  `PagedBytes` cache, which is why the 4.3 MB file's manifest-only
  total is 9 pages rather than one per drop).
- Index size: the compact TOC (1,264,390 B) is 36% larger than the
  compressed manifest (929,132 B) — the manifest carries the
  zstd-compressed metadata blob, the TOC plain JSON. Counting the index
  once, the TOC route is still smaller for each file read above
  (svnmap.txt 3,001,853 vs 3,288,428 B; parser.c 1,413,193 vs
  1,715,564 B; smelly.py 1,266,369 vs 1,453,420 B); every later file
  read pays drop bytes only.
- **nydus / zstd:chunked not measured**: neither toolchain nor the OCI
  layer workload data (`docs/real-workloads.md` §1) was present on this
  host, so the table is the LimniFS-side measurement of the same
  bytes-on-first-file-read metric; the nydus / zstd:chunked rows are
  left for a host that carries them.

## Cross-group warm-start — LZMA preset-dictionary seeding in `max-ratio` — 2026-12-29 (#557)

`max-ratio`'s solid groups now compete **warm-started** from the
previous group's plaintext (#557). Each group after the first is also
compressed with the previous group's **canonical prefix view** as its
LZMA preset dictionary (liblzma `preset_dict` semantics: the dictionary
history is carried into the stream, the probability state resets at the
first LZMA2 chunk), and the smaller stream wins (ties keep the cold
stream). A warm winner marks its group drop with a `dict_id` and emits
the manifest's dictionary section as **version 3** — a prefix entry
`(codec_id, class_id, source_drop_id)` naming the source group drop.
Nothing extra is stored: the reader decodes the source group, verifies
`BLAKE3(plaintext) == drop_id`, derives the same canonical view (the
plaintext for `xz`; the word-payload view for `text-xform`; the
mode-2 word-only payload view for `xml-xform`; the byte-shuffle
filtered stream for `shuffle+xz`) and decodes the consumer with the
preset dictionary.

| | |
|---|---|
| Engine | `limnifs-bench framewrite <tree> --profile max-ratio`, this change vs clean `main` @ `be38ae3` (v0.4.6), same host, both release builds |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine |
| Accounting | manifest + slab sidecars + metadata sidecar |

| corpus (input B) | main | warm-start | Δ | ratio | create CPU |
|---|---:|---:|---:|---|---|
| enwik9 (1,000,000,000) | 211,567,552 | 209,588,658 | −1,978,894 (−0.94% rel) | 21.1568% → 20.9589% | 1,512 → 4,223 s |
| python (99,829,285) | 20,137,893 | 20,109,609 | −28,284 (−0.14% rel) | 20.1723% → 20.1440% | 95 → 144 s |
| php (146,847,088) | 12,312,185 | 12,294,933 | −17,252 (−0.14% rel) | 8.3844% → 8.3726% | 67 → 116 s |
| silesia (211,938,580) | 49,340,307 | 49,337,031 | −3,276 (−0.007% rel) | 23.2805% → 23.2789% | 242 → 548 s |

- **enwik9 −1,978,894 B (−0.94% relative, −0.1979 pp)** — the
  Wikipedia XML corpus repeats heavily across the 64 MiB group
  boundaries (shared templates and namespaces, the same markup
  skeleton), so 14 warm groups each save ~141 KB on average. At
  20.9589% the image now beats `7z -mx9` (21.0644%) by 0.11 pp and
  `xz -9e` (21.3370%) by 0.38 pp, and sits 0.19 pp behind
  `zstd -22 --long=31` (21.1525%) — the previous 21.1568% tied that
  zstd figure.

- **python −28,284 B (−0.14% relative, −0.0283 pp) and php −17,252 B
  (−0.14% relative, −0.0117 pp)** — the four-group python tree and the
  three-group php tree (64 MiB groups) both have 1–2 warm groups; the
  gain is per warm group ~14 KB / ~8.6 KB. Silesia's text groups barely
  share content across the 64 MiB boundaries (−3,276 B total, −0.0015
  pp) — the mixed corpus (`dickens` + `mozilla` + `mr` in group 0 …)
  has little to reuse from one group to the next, where enwik9's
  Wikipedia text repeats heavily.
- **Cost: one warm xz pass per warm group** — the cold winner's payload
  is re-compressed once with the prefix view (its match finder primed
  over the whole prefix) plus the canonical-view derivation. Measured
  create CPU: enwik9 1,512 → 4,223 s (×2.79), silesia 242 → 548 s
  (×2.26), python 95 → 144 s (×1.52), php 67 → 116 s (×1.73). Wall
  times on the shared host moved with it.
- **Decode cost.** A warm group's decode first decodes its source group
  (and derives the canonical view: `select_words` over the 64 MiB
  source for the transform codecs); the derived views are cached in a
  128 MiB working set and chains are depth-bounded at 64. Sequential
  extraction therefore pays roughly one extra source decode per warm
  group on first touch — the price of not storing the multi-MiB prefix
  — and random access needs that chain materialised. Measured on the
  silesia image with `limni verify --deep` (decodes every drop in
  parallel): v0.4.6 baseline image 1.49 s real / 3.29 s user, 277 MB
  peak RSS; warm image 2.85 s real / 6.04 s user, 414 MB peak RSS
  (×1.8 user CPU, ×1.5 peak RSS). `limni verify --deep`, `limni
  extract`, `limni deepen` and vault reads all decode warm groups;
  seekable-group profiles (`max-ratio-seekable`, `archive`,
  `max-ratio-blocks`) keep the no-seed mode.
- **Ties and cold fallback**: the warm candidate only replaces the cold
  stream when it is strictly smaller, and the cold encode of every
  candidate is unchanged — an image with no reusable cross-group
  content is byte-identical to the cold encode except for where the warm
  stream shaved bytes. Default profile and `v1_freeze_pin` untouched;
  old images (dictionary section v1/v2) read unchanged.

## Shared corpus dictionary — 2026-12-29 (#564)

`max-ratio` solid groups can be seeded from a caller-supplied reusable
corpus dictionary (`limni limn --profile max-ratio --corpus-dictionary
<blob>`; library
`limnifs_write::write_directory_with_config_and_profile_and_corpus_dictionary`):
every text-class group (`Text`/`Code`/`Sparse` majority) competes
warm-started from the dictionary beside the previous-group seed of
#557 — each prefix-capable tournament codec against the dictionary's
canonical prefix view, plus raw `xz` (0x03) against the dictionary
bytes themselves (covers raw-mode payloads and word lists that do not
coincide) — and the dictionary is emitted as a normal content-addressed
drop (`DropId = BLAKE3(bytes)`, compressed with the tournament,
`dict_id = NO_DICT`) with one 34-byte version-3 prefix entry per seeded
group **only when the aggregate saving pays for the drop plus
entries**. A dictionary that does not pay is rejected and the image is
byte-identical to a write without one. The candidate never changes the
baseline tournament's short-circuit choices.

| | |
|---|---|
| Engine | `limnifs-bench framewrite <tree> --profile max-ratio`, this change on `main` @ `e58a1fb` (v0.4.6 + #557 + #594), release build |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev machine, load 50–110 |
| Accounting | manifest + slab sidecars + metadata sidecar |

### Corpus dictionary on php (146,847,088 B)

Dictionary `php-dict-lines-2m.bin`: the 29,583 most frequent php source
lines (≥ 2 occurrences, 12–240 B, ranked by count × (len − 4)),
2,097,151 B of text; 65% of its line bytes occur verbatim in a 64 MiB
sorted-file php chunk.

| run | image | Δ | note |
|---|---:|---:|---|
| baseline (`max-ratio`) | 12,294,933 | — | matches the #557 row |
| `--corpus-dictionary php-dict-lines-2m.bin` | 12,294,933 | 0 | dictionary rejected by the pay gate |
| `--solid-group-bytes 36711772` (`total/4`) | 12,375,389 | +80,456 (+0.055 pp) | adaptive-sizing probe — regresses |

- **The dictionary candidate won on both php groups (66.96 MB and
  57.55 MB plaintext) but does not pay for itself.** `LIMNIFS_TRACE_SOLID=1`
  reports `seeded_groups=2 total_saving=17520 dict_stored=313805
  overhead=313925 accepted=false`: seeding the two groups saves
  17,520 B in total, the dictionary itself stores at 313,805 B
  (xml-xform), so the gate reverts both groups to their baseline
  streams and the image comes out byte-identical (same size:
  12,294,933 B, 53 drops; create wall 310 s / CPU 264 s vs the
  dictionary-free 200 s / 146 s on the loaded host — the extra
  candidates cost roughly one more xz pass per group). **The issue's
  ≥ 0.3 pp php acceptance is not reachable with a stored dictionary:**
  0.3 pp is 440,541 B — 25× the total saving the 2 MiB dictionary
  produces, and the dictionary's own stored size is 18× the saving.
- **Why: the dictionary's match value is bounded by its stored bytes.**
  A preset-dictionary match saves roughly the compressed cost of the
  matched bytes, and a group can match each dictionary line at most
  once (first occurrence; repetitions inside the group are already
  matched by the group's own history). The dictionary is stored in the
  same representation, so content that appears in two groups returns at
  most ~2× its stored bytes before distance/match-token overheads. On
  php the first group's baseline is cold (so the dictionary's whole
  gain lands there), while group 1's baseline is already warm-started
  from group 0 (#557) and the dictionary adds only what the previous
  group lacks — the two groups' total saving is 17,520 B against a
  313,805 B dictionary.
- **Probe** (sorted-file 16 / 32 / 64 MiB php chunks, max-ratio
  tunables): dictionary-warm xml-xform recovered 9,756 / 12,072 /
  9,796 B over its cold stream and raw xz-warm 31,184 / 39,744 B over
  its cold stream (32 MiB chunk: cold xml-xform 2,191,929 B, cold xz
  2,285,976 B, warm xz 2,246,232 B) — in every case below the cold
  xml-xform winner (by 41 KB on the 32 MiB chunk) and 10–30× below the
  313,805 B dictionary store. Warm streams round-trip byte-exact.

### Adaptive group size (issue #564 item 2) — not shipped

`min(64 MiB, total / 4)` on php is 36,711,772 B, which splits the
124.5 MB of grouped plaintext into 4 groups instead of 2 — *more* model
resets, not fewer. Measured: 12,375,389 B (+80,456 B, +0.055 pp) vs the
64 MiB groups' 12,294,933 B (55 drops). The 128 MiB probe recorded in
"max-ratio 64 MiB solid groups" bounds the opposite direction (larger
groups) at ~0.015 pp on silesia (0.16 pp on python, above the reader's
drop ceiling), and the #564 comment already declined the half as
no-win. Not shipped: `solid_group_bytes` stays the profile's 64 MiB.

### Synthetic acceptance coverage

`limnifs-write/tests/issue_564_corpus_dictionary.rs` builds a 3-group
closed-vocabulary fixture (every stream selects the same word list) in
which groups 0 and 2 share a 38 KiB boilerplate block and group 1 does
not — the adjacency gap leaves the dictionary something #557's
previous-group seed cannot supply. Dictionary = the shared block: the
dictionary candidate saves 7,952 B (3,976 B per seeded group) and
stores at 4,465 B (overhead 4,585 B) → accepted; the manifest's
version-3 prefix entries name the dictionary drop, every file reads
back byte-exact, every drop hashes to its `DropId`, the same dictionary
blob yields the same `DropId` in two images, compaction keeps the
dictionary drop (the carried v3 entry references it), vault prune
counts it live (`add_snapshot_with_dictionaries`), writes are
reproducible, and a non-paying dictionary is rejected byte-identically.

## precomp transforms — deflate-stream recompression and baseline JPEG — 2026-12-29 (#562)

Two container-level transforms join the `max-ratio` tournament:
`precomp-deflate` (codec `0x36`, `PCD1`) decodes RFC 1951 deflate
streams inside ZIP/JAR entries, GZIP members and PNG `IDAT` chunks to
raw bytes plus a columnar token-decision stream (block headers
verbatim; literal runs, one-byte length codes and distances in
separate regions) ahead of the profile's xz stream, and rebuilds each
original stream byte-for-byte on decode; `precomp-jpeg` (codec `0x37`,
`PCJ1`) decodes baseline sequential JPEG scans to quantized DCT
coefficient planes (per component, per zigzag band, sparse nonzero
runs) and re-emits the entropy-coded scan bit-exactly. Both transforms
re-encode their own description and require it to equal the original
bytes before accepting a stream, so every non-winning input keeps its
general-codec encoding. A `raw-image` categorizer claims whole PNG and
JPEG files; `precomp-*` drops stay standalone rather than folding into
mixed solid groups.

| | |
|---|---|
| Harness | codec-level: `compress_with_tunables` with `max-ratio`'s tunables (xz preset 5, nice 64, lc 4, pb 0, greedy 64, stride 2, 64 MiB dict) vs plain `xz` under the same tunables; whole-image check with `write_directory_with_config` (`max-ratio`) |
| Machine | macOS 14, arm64 (Apple Silicon, shared dev machine) |

### Mozilla JARs (silesia `mozilla`, `chrome/*.jar`)

| jar (input B) | xz | precomp-deflate | Δ vs xz |
|---|---:|---:|---:|
| US.jar (22,892) | 17,204 | 13,421 | **−22.0%** |
| pippki.jar (92,213) | 83,628 | 68,801 | **−17.7%** |
| classic.jar (291,073) | 214,740 | 178,441 | **−16.9%** |
| modern.jar (550,643) | 453,000 | 397,065 | **−12.4%** |
| forms.jar (21,390) | 18,848 | 16,641 | **−11.7%** |
| inspector.jar (191,085) | 155,156 | 145,181 | **−6.4%** |
| remaining 13 jars | — | — | −2.6% to −56.8% (loses; general codec kept) |

- **Why some jars lose**: the transform stores the exact parse (literal
  runs, length codes, distances) at ~2.6 raw bytes per deflate match.
  xz compresses that metadata to about what deflate's own Huffman
  coding spent on the same tokens (chatzilla.jar: raw payload xz
  68.3 KB + token metadata xz 69.0 KB vs the 97.7 KB deflate stream),
  so the transform only wins when LZMA compresses the decoded bytes
  much better than deflate did — many small streams with cross-stream
  redundancy (the winning jars). Across the whole mozilla corpus the
  token metadata is ~1.6 MB xz against a ~1.6 MB raw-payload gain, so
  the two cancel.

### Silesia `mozilla` in the `max-ratio` image

| | image (manifest + slab) |
|---|---:|
| baseline `max-ratio` image (same host) | 13,474,778 B |
| this change | 13,474,766 B (−12 B) |

The mozilla file lands in one 51 MiB solid group; `xml-xform` wins the
group (and short-circuits before the precomp codecs are reached), and
standalone the whole-file transform would lose ~1% against plain xz
(13.85 MB vs 13.71 MB) because of the metadata cost above. **The
acceptance target (mozilla ≥ 2% relative) is not met.**

### Baseline JPEG photo set (9 scaled desktop photos, baseline 4:2:0)

| | result |
|---|---|
| vs plain xz (same tunables) | 3 of 9 win: photo_8 **−11.6%**, photo_5 **−7.1%**, photo_3 −2.0%; the other 6 lose 1.6–21.9% and the writer keeps the general codec (`zstd-19`/Brotli whole-file baseline) |
| vs the original JPEG file | on the entries it wins, precomp output is 1.7–19.3% smaller than the untouched JPEG |
| progressive JPEGs | rejected (`no baseline JPEG found`); fall back to opaque bytes |

- **Why photo JPEGs win less than the lepton class**: the coefficient
  planes are plain zigzag-varint / nonzero-run streams ahead of xz;
  without a context-modelled arithmetic coder (lepton / JPEG XL) the
  wins are modest (≤ 11.6%) and only on some images. **The PNG/JPEG
  −10–20% acceptance band is only partly reached** (JPEG up to −11.6%
  on winning photos; PNG `IDAT` streams round-trip byte-exact but did
  not beat the general codec on the tested PNGs).

### What remains

- The token metadata is the limiting factor for deflate: exact-precomp
  gains need either a byte-exact re-encoder for the common zlib /
  Java Deflater encoders (recompress-and-verify — the classic precomp
  method) or a parse predictor that stores only deviations; the parse
  predictor lands in the #614 section below, and the byte-exact zlib
  re-encoder lands in the #657 section below.
- PNG `IDAT` streams are parsed and rebuilt byte-exactly (including
  streams split across consecutive chunks) but the sampled PNGs did
  not beat the general codec, and the intermediate-payload bound (4×
  plaintext + 1 MiB) rejects high-expansion PNGs by design.


## precomp-jpeg v2 — context-modelled arithmetic coding for baseline JPEG DCT coefficients — 2026-12-30 (#615)

`precomp-jpeg` (codec `0x37`) replaces the `PCJ1` zigzag-varint coefficient
planes on encode with a `PCJ2` payload carrying a context-modelled binary
arithmetic stream (lepton-class, clean-room, integer-only). `PCJ1` payloads
still decode byte-exactly; progressive and non-baseline JPEGs still fall
back to opaque bytes through the writer's general codecs.

### Model and payload

- Deterministic integer 32-bit range coder (12-bit fixed-point adaptive
  probabilities, fast-then-settling shift schedule); encoder and decoder
  share one context traversal (`precomp_jpeg_arith.rs`).
- Per component, blocks are visited in spatial grid raster order: MED DC
  prediction with residual-activity contexts; AC nonzero count first
  (6-bit binary tree conditioned on left/above nonzero counts), then per
  zigzag position zero/nonzero flags (zigzag band, remaining nonzero
  budget, left/above magnitude classes, previous-nonzero), sign
  (left/above signs) and unary-exponent + mantissa magnitudes (band ×
  neighbour magnitude classes).
- `PCJ2` payload: candidate table + skeleton (xz-compressed only when
  that shrinks it) + per candidate restart pad records and the arithmetic
  stream. The encoder verifies the stream decodes to the exact
  coefficients and keeps the smaller of the raw payload and the whole
  payload through xz (raw won on every photo); the existing bit-exact
  entropy re-encode gate is unchanged.

| | |
|---|---|
| Harness | codec-level: `compress_with_tunables` with `max-ratio`'s tunables (xz preset 5, nice 64, lc 4, pb 0, greedy 64, stride 2, 64 MiB dict) vs plain `xz` under the same tunables |
| Machine | macOS 14, arm64 (Apple Silicon, shared dev machine) |

### Baseline JPEG photo set (9 scaled desktop photos, baseline 4:2:0)

| photo (input B) | xz | PCJ2 | Δ vs xz | Δ vs original JPEG |
|---|---:|---:|---:|---:|
| photo_0.jpg (131,969) | 129,792 | 115,102 | −11.32% | −12.78% |
| photo_1.jpg (83,992) | 77,004 | 61,055 | −20.71% | −27.31% |
| photo_2.jpg (201,139) | 202,052 | 172,671 | −14.54% | −14.15% |
| photo_3.jpg (311,152) | 312,196 | 266,385 | −14.67% | −14.39% |
| photo_4.jpg (118,458) | 117,132 | 90,705 | −22.56% | −23.43% |
| photo_5.jpg (60,351) | 52,452 | 34,894 | −33.47% | −42.18% |
| photo_6.jpg (171,649) | 171,368 | 144,806 | −15.50% | −15.64% |
| photo_7.jpg (95,646) | 92,416 | 71,045 | −23.12% | −25.72% |
| photo_8.jpg (68,094) | 64,128 | 43,537 | −32.11% | −36.06% |
| **total (1,242,450)** | **1,218,540** | **1,000,200** | **−17.92%** | **−19.50%** |

- **9 of 9 photos beat plain xz**; per-photo mean Δ vs xz **−20.89%**
  (aggregate −17.92%), per-photo mean Δ vs the original JPEG **−23.52%**
  (aggregate −19.50%). **The ≥ 7/9 win and ≥ 10% average-gain acceptance
  targets are met.**
- Release-build encode time on the photo set: 48–153 ms per photo (plain
  xz 18–75 ms); decode 9–49 ms per photo (wall-clock on a shared dev
  machine, so it moves with host load). `PCJ2` raw mode was chosen on all
  9 photos (the xz-over-payload candidate never won).
- Progressive JPEGs were unchanged at #615 (`no baseline JPEG found`,
  fall back to opaque bytes); #636 adds progressive support (next
  subsection). `PCJ1` payload decode compatibility and byte-exact
  round-trips are covered by unit tests.

### Progressive JPEG support (`PCJ3`) — 2026-12-30 (#636)

`precomp-jpeg` now transforms progressive JPEGs (SOF2, 8-bit Huffman):
all scans are decoded to the final reconstructed quantized DCT
coefficient grids (spectral selection `Ss/Se`, successive approximation
`Ah/Al`, DC/AC scans, EOB runs), coded with the same context-modelled
arithmetic stream as baseline, and every scan slice is re-encoded
canonically (IJG/libjpeg-turbo EOB-run, refinement correction-bit and
restart padding decisions) under the bit-exact rebuild gate. Inputs
containing any progressive candidate emit the additive `PCJ3` container
(magic `PCJ3`, same 13-byte header as `PCJ2`; payload = candidate table
with per-candidate slice lists, skeleton, per-candidate arithmetic
coefficient stream and per-slice pad records); the decoder re-parses
the scan script from the skeleton and rebuilds each slice. Baseline-only
inputs still emit `PCJ2` byte-for-byte (`PCJ1`/`PCJ2` payloads keep
decoding).

| | |
|---|---|
| Harness | codec-level: `compress_with_tunables` with `max-ratio`'s tunables (xz preset 5, nice 64, lc 4, pb 0, greedy 64, stride 2, 64 MiB dict) vs plain `xz` under the same tunables; progressive set = the 9 baseline photos converted losslessly with `jpegtran -progressive -copy all` |
| Machine | macOS 14, arm64 (Apple Silicon, shared dev machine) |

| photo (input B) | xz | PCJ3 | Δ vs xz | Δ vs original JPEG |
|---|---:|---:|---:|---:|
| prog_0.jpg (125,453) | 124,420 | 115,184 | −7.42% | −8.19% |
| prog_1.jpg (74,871) | 73,168 | 61,208 | −16.35% | −18.25% |
| prog_2.jpg (193,186) | 193,912 | 172,800 | −10.89% | −10.55% |
| prog_3.jpg (294,638) | 295,784 | 266,481 | −9.91% | −9.56% |
| prog_4.jpg (109,751) | 109,868 | 90,796 | −17.36% | −17.27% |
| prog_5.jpg (50,853) | 46,636 | 34,977 | −25.00% | −31.22% |
| prog_6.jpg (163,879) | 163,220 | 144,926 | −11.21% | −11.57% |
| prog_7.jpg (84,257) | 83,020 | 71,153 | −14.29% | −15.55% |
| prog_8.jpg (57,491) | 54,864 | 43,557 | −20.61% | −24.24% |
| **total (1,154,379)** | **1,144,892** | **1,001,082** | **−12.56%** | **−13.28%** |

- **9 of 9 progressive photos beat plain xz**; per-photo mean Δ vs xz
  **−14.78%** (aggregate −12.56%), per-photo mean Δ vs the original JPEG
  **−16.27%** (aggregate −13.28%). The ≥ 70% win and positive aggregate
  gain acceptance targets are met. `PCJ3` raw mode won on all 9 photos.
- Progressive restart-marker photos (same encoding with
  `jpegtran -progressive -restart 2`): prog_restart_5 53,283 → 35,869 B
  and prog_restart_8 58,938 → 44,425 B (both xz-over-payload mode, byte-exact
  round-trip). The baseline 9-photo set is unchanged: still 9/9 PCJ2 win,
  1,000,200 B total, −17.92% vs xz / −19.50% vs original.
- Covered by unit tests: progressive round-trips (interleaved DC scans,
  single-component DC scans, AC first/refine scans, EOB runs, restarts,
  odd-dimension padded MCU grids, unsorted DHT HUFFVAL order), mixed
  baseline+progressive buffers, trailing bytes, PCJ1/PCJ2 compatibility,
  and corrupt/truncated progressive fallback. Arithmetic-coded and
  non-8-bit JPEG variants still fall back to opaque bytes.

## precomp-deflate v2 — parse-predictor metadata — 2026-12-30 (#614)

`precomp-deflate` (codec `0x36`) now emits the `PCD2` container. Each
accepted deflate stream picks, per stream, the smaller raw metadata
layout: the #562 exact columnar token streams (`PCD2` meta mode 0, the
`PCD1` layout) or a **parse predictor** (meta mode 1) that replays a
deterministic LZ77 parse over the decoded bytes and stores only the
deviations. The predictor is a port of zlib's `deflate_slow` at level
6 with the default `windowBits = 15` / `memLevel = 8` /
`Z_DEFAULT_STRATEGY` — the configuration Java's `Deflater` uses for
`ZipOutputStream` entries: 32 KiB window (`MAX_DIST = 32506`), 15-bit
three-byte hash with shift 5, hash chains capped at 128 candidates,
lazy matching (`good_length = 8`, `max_lazy = 16`, `nice_length = 128`),
length-3 matches past `TOO_FAR = 4096` discarded. Block headers
(BFINAL/BTYPE + dynamic Huffman header) stay verbatim; stored blocks
carry their bytes in the raw pool and fast-forward the predictor.
Matched tokens cost one gap increment; a mismatch stores a literal or
length/distance pair in columnar deviation regions (kinds, length
codes, distances) and resynchronises the predictor at the next token.
The byte-exact rebuild gate from #562 is unchanged: every accepted
stream is re-encoded from its stored description (through the same
predictor) and must equal the original bytes. `PCD1` payloads keep
decoding. The writer's tournament now also exempts the precomp codecs
from the 40% ratio short-circuit: previously a group that reached
≤40% under `xml-xform` skipped `precomp-deflate` entirely, which is
why the #562 `max-ratio` image was neutral.

| | |
|---|---|
| Harness | codec-level: `compress_with_tunables` with `max-ratio`'s tunables (xz preset 5, nice 64, lc 4, pb 0, greedy 64, stride 2, 64 MiB dict) vs plain `xz` under the same tunables; whole-image `limnifs-bench framewrite --profile max-ratio` on a single-file tree holding the silesia `mozilla` file (51,220,480 B, sha256 `657fc376…963b`) |
| Machine | macOS 14, arm64 (Apple Silicon, shared dev machine) |

### Mozilla JARs (silesia `mozilla`, `chrome/*.jar`)

19 jars, 2,310 deflate streams, 2,517,007 tokens. On the 2,303 streams
that select predictor mode the predicted token stream matches the
actual parse with **zero deviations**; 7 tiny streams keep the exact
layout. Per-jar sizes are the compressed container (codec-level, same
tunables as #562):

| jar (input B) | xz | precomp-deflate | Δ vs xz | meta: exact → predictor |
|---|---:|---:|---:|---:|
| US.jar (22,892) | 17,204 | 8,289 | **−51.8%** | 14,259 → 1,671 |
| chatzilla.jar (106,693) | 99,940 | 72,889 | **−27.1%** | 113,951 → 2,637 |
| classic.jar (291,073) | 214,740 | 138,073 | **−35.7%** | 111,878 → 12,986 |
| comm.jar (887,074) | 815,328 | 438,881 | **−46.2%** | 859,303 → 28,242 |
| content-packs.jar (3,576) | 3,316 | 3,157 | −4.8% | 2,938 → 199 |
| embed-sample.jar (10,934) | 9,220 | 6,421 | **−30.4%** | 8,404 → 880 |
| en-US.jar (683,232) | 610,828 | 420,017 | **−31.2%** | 511,615 → 27,965 |
| en-mac.jar (2,758) | 1,948 | 1,841 | −5.5% | 1,059 → 342 |
| en-unix.jar (4,680) | 2,960 | 2,505 | **−15.4%** | 1,644 → 524 |
| en-win.jar (3,855) | 2,520 | 2,077 | **−17.6%** | 1,379 → 419 |
| forms.jar (21,390) | 18,848 | 9,345 | **−50.4%** | 17,882 → 1,002 |
| help.jar (12,060) | 11,592 | 10,389 | −10.4% | 12,462 → 477 |
| inspector.jar (191,085) | 155,156 | 74,801 | **−51.8%** | 161,682 → 8,998 |
| messenger.jar (467,203) | 439,884 | 233,921 | **−46.8%** | 475,253 → 15,105 |
| modern.jar (550,643) | 453,000 | 353,985 | **−21.9%** | 135,772 → 13,238 |
| pipnss.jar (485) | 484 | 565 | +16.7% (kept as xz) | 185 → 58 |
| pippki.jar (92,213) | 83,628 | 34,009 | **−59.3%** | 73,597 → 4,785 |
| toolkit.jar (227,227) | 216,592 | 130,513 | **−39.7%** | 225,527 → 7,156 |
| venkman.jar (175,327) | 148,976 | 104,185 | **−30.1%** | 121,554 → 3,103 |
| **total** | **3,306,164** | **2,045,863** | **−38.1%** | **2,850,344 → 129,787 (−95.4%)** |

- Every jar except the 485-byte `pipnss.jar` beats plain xz (18/19;
  #562's exact metadata won 6/19), and the metadata pool shrinks by
  95.4% raw. `pipnss.jar` expands and the writer keeps the general
  codec (no regression).

### Standalone whole-file transform (silesia `mozilla` tar)

| | bytes | encode wall |
|---|---:|---:|
| plain xz (`max-ratio` tunables) | 13,711,412 | 30.3 s |
| precomp-deflate `PCD2` | **12,351,373** | 45.7 s |
| Δ vs plain xz | **−1,360,039 (−9.92%)** | |

This clears the standalone fallback bar (≤ 13.57 MB) by a wide margin:
#562's exact-token transform was 13.85 MB (~1% behind plain xz), so the
predictor removes about 1.5 MB. Decompressing the 12,351,373-byte
container reproduces the 51,220,480-byte file byte-for-byte.

### Silesia `mozilla` in the `max-ratio` image

| | image (manifest + slab) |
|---|---:|
| baseline `max-ratio` image (same host, before #614) | 13,474,766 B |
| this change | **12,171,130 B (−1,303,636 B, −9.67%)** |
| acceptance target (≤ 13,205,000 B) | **met** |

The file lands in one 51,121,208 B solid group (class `Binary`).
`xml-xform` runs first and reaches 13,371,697 B (26.2%, under the 40%
short-circuit); with the precomp-exempt short-circuit `precomp-deflate`
is still tried and wins the group at 12,083,521 B. `limni verify
--deep` is clean (5 drops, all content hashes match) and `/mozilla`
extracts with the original sha256.

- **Create cost**: the 51 MiB group runs both `xml-xform` and
  `precomp-deflate` xz passes — compress phase wall 91.3 s / CPU 62.8 s
  vs 54.4 s / 22.1 s before. On a 64 MiB group with no deflate or JPEG
  signatures the added scans cost 121.5 ms (`precomp-deflate`) + 63.1 ms
  (`precomp-jpeg`) and no xz pass.

### Full silesia (supplementary)

| | image |
|---|---:|
| recorded prior `max-ratio` silesia (#568 note / #557 warm image) | 49,340,307 B / 49,337,031 B |
| this change (211,938,580 B tree, 10 drops) | **47,987,419 B (−2.7% vs the #557 image)** |

The first group (67,083,287 B, containing the `mozilla` tar) is won by
`precomp-deflate` at 16,456,837 B (the old image's `text-xform` group
was 17,790,989 B); the other three groups stay with `xml-xform`.
Wall time was 651 s on the shared host. **Caveat (fixed in v0.4.8,
#624)**: `limni verify --deep` on this full-silesia image failed on the
last, warm-started `xml-xform` group with `xz decompress (prefixed)
failed: Invalid distance: 449863527` — a warm-start prefix decoder
defect (the resolved prefix view was derived twice), the same failure
recorded for #557's warm silesia image. #624 shipped in v0.4.8; the
warm silesia image now verifies clean (all content hashes match), and
the single-group `mozilla` image above verifies clean as well.

### What remains

- Resolved by #635 (15 zlib configurations: levels 1–9 default and
  levels 4–9 `Z_FILTERED`; see the #635 section below). Resolved by
  #657: the byte-exact zlib re-encoder (`PCD2` meta mode 2; see the
  #657 section below). libdeflate/miniz_oxide/zlib-ng parsers remain out
  of scope.
- Resolved by #635: PNG `IDAT` corpus tables are in the #635 section
  below.

## shuffle+xz item_size 2 / 4 / 8 — f16/bf16 vs f64/i64 — 2026-12-30 (#634)

Issue #634 asked whether the weight-class codec (`shuffle+xz`, 0x33)
should stop hard-coding `item_size` 4 for float16/bfloat16 (2-byte
elements) and 8-byte weights (float64 / int64), and choose the size per
group. Measured first, with the real codec and the `max-ratio`
weight-class group tunables (xz preset 5, nice_match 64, lc 4, pb 2,
greedy_match_len 64, skip_insert_stride 2, LZMA default 16 MiB
dictionary): `ByteShuffle::new(s)` + `compress_with_tunables(CODEC_XZ)`
for `s` in {2, 4, 8}, plain xz for reference, on 16 MiB windows and on
64 MiB windows (= one `max-ratio` solid group).

Inputs: the benchmark `whisper-tiny` and `gpt2` `model.safetensors`
(F32, read-only) converted to bf16 (top 16 bits) and f16 (IEEE half)
with recomputed headers (`whisper-tiny`: 75.5 MB; `gpt2`: 274.1 MB),
whisper-tiny converted to f64 (302.1 MB), a synthetic full-mantissa
f64 weight file (16 MiB: random 52-bit mantissa, exponent 1020–1023),
and synthetic int64 arrays (16 MiB each: token ids 0..50256, monotonic
millisecond timestamps, signed small ints).

### float16 / bfloat16 — item_size 4 is already the right size

| corpus | window | xz | s2 | s4 | s8 | s2 vs s4 | s8 vs s4 |
|---|---|---:|---:|---:|---:|---:|---:|
| whisper-tiny bf16 | 64 MiB group | 46,005,740 | 43,943,040 | 43,868,680 | **43,783,292** | +0.17% | −0.19% |
| whisper-tiny bf16 | 16 MiB × 5 | 52,057,872 | 49,858,744 | 49,796,524 | **49,710,976** | +0.13% | −0.17% |
| whisper-tiny f16 | 16 MiB × 5 | 65,936,488 | 63,243,920 | 63,182,972 | **63,068,820** | +0.10% | −0.18% |
| gpt2 bf16 | 64 MiB × 5 | 175,467,500 | **172,116,052** | 172,175,324 | 172,315,676 | −0.03% | +0.08% |
| gpt2 bf16 | 16 MiB × 17 | 175,619,428 | **172,181,912** | 172,335,852 | 172,525,224 | −0.09% | +0.11% |
| gpt2 f16 | 16 MiB × 17 | 222,381,612 | **213,841,596** | 213,925,620 | 214,001,764 | −0.04% | +0.04% |

The hypothesis that 2-byte elements want `item_size` 2 does not hold:
item_size 4 splits the even and odd 2-byte elements into separate lanes
(e0.lo, e0.hi, e1.lo, e1.hi), each lane is still a pure byte position,
and the exponent clustering survives. The best size flips by model
(whisper prefers 8, gpt2 prefers 2) but stays within ±0.2% of
item_size 4; even a per-window oracle gains only 0.37% (whisper bf16,
16 MiB windows), 0.10% (gpt2 bf16, 16 MiB), 0.05% (gpt2 bf16, 64 MiB)
and 0.04% (gpt2 f16, 16 MiB). Picking 2 by dtype (`F16`/`BF16`) would
make whisper-tiny *larger* than item_size 4. No change is made for
f16/bf16: the selector keeps item_size 4.

### float64 / int64 — item_size 8 wins clearly

| corpus | window | xz | s2 | s4 | s8 | s2 vs s4 | s8 vs s4 |
|---|---|---:|---:|---:|---:|---:|---:|
| whisper-tiny f64 (cast from f32) | 16 MiB × 19 | 68,341,552 | 68,125,220 | 67,321,580 | **64,005,736** | +1.19% | −4.93% |
| f64 full-mantissa weights | 16 MiB | 15,634,316 | 15,622,592 | 14,844,512 | **14,648,964** | +5.24% | −1.32% |
| int64 token ids 0..50256 | 16 MiB | 4,205,476 | 4,245,520 | 4,285,356 | **4,154,652** | −0.93% | −3.05% |
| int64 monotonic timestamps | 16 MiB | 2,150,144 | 2,372,168 | 2,002,600 | **1,711,816** | +18.45% | −14.52% |
| int64 small signed ints | 16 MiB | 3,152,448 | 3,454,492 | 3,659,696 | **3,255,784** | −5.61% | −11.04% |

item_size 4 interleaves the two 4-byte halves of each 8-byte element
into every lane (lane 0 gets byte 0 and byte 4, …), so the
sign/exponent lane never forms on its own; item_size 8 separates all
eight byte positions and records 1.3–14.5% relative gain over
item_size 4 (and beats plain xz by 6.3% on the full-mantissa f64 file
and whisper-tiny f64). Caveat: `max-ratio` short-circuits at 40%
after the first codec, so `shuffle+xz` only competes when plain xz is
above 40% — the bf16/f16 groups (69–87%) and full-mantissa f64 (93%)
qualify; f32-cast f64 (22.7% plain xz) and small-range int64 (13–25%)
short-circuit before it.

### Shipped selector (#634)

`shuffle_xz::choose_item_size(plaintext)` is a bounded order-0
lane-purity probe: up to four evenly spaced 64 KiB windows (256 KiB
sampled, plaintexts under 64 KiB keep item_size 4), exact integer
collision statistic per item size
`P(s) = Σ_lanes (Σ_byte c² − M) / (s · M · (M − 1))` (the unbiased
per-lane collision estimator, M samples per lane). 8 is selected only
when `P(8) ≥ 1.02 · P(4)`, else 4; item_size 2 is never selected
(merging 4's lanes into 2's cannot raise P — P(2) ≤ P(4) — and the xz
measurement above agrees). Measured separation: P(8)/P(4) 1.89 (f64
full-mantissa), 1.47 (f64 cast), 1.16–1.99 (int64) vs ≤ 1.004 (bf16),
≤ 1.001 (f32), ≤ 1.001 (text), ≤ 1.002 (random).

The same function derives the warm-start prefix view
(`codec::derive_prefix` → `shuffle_xz::prefix_view`), so writer and
reader agree on the source's item size; payloads that still select 4
derive the exact pre-#634 view (pinned by a fixture test), and
warm-started streams written with the legacy item_size-4 view still
decode through a fallback in `decompress_with_prefix_view` (the xz
block CRC32 rejects the wrong dictionary, then the legacy view is
re-derived from the shuffled source). The stream stays self-describing
(`[tag][item_size]`), so item_size 2/4/8 streams all decode with the
stock decoder. `max-ratio` images of 4-byte-element data (gpt2 f32)
are byte-unchanged. Container dtype headers are not required: the byte
probe recognises 8-byte element data in mid-file groups too.

## precomp-deflate predictor coverage — zlib levels 1–9, `Z_FILTERED`, PNG `IDAT` corpus — 2026-12-30 (#635)

`precomp-deflate` (`PCD2` meta mode 1) now selects among 15 zlib parse
predictors per stream instead of zlib `deflate_slow` level 6 only. The
`predictor_id` byte that already started the `PCD2` mode-1 metadata is
extended additively — id 1 stays zlib L6 so existing `PCD2` payloads
decode unchanged, and `PCD1` is untouched:

| id | zlib configuration | id | zlib configuration |
|---|---|---|---|
| 1 | L6 `deflate_slow` default (legacy) | 9 | L3 `deflate_fast` |
| 2 | L4 `deflate_slow` default | 10 | L4 `Z_FILTERED` |
| 3 | L5 `deflate_slow` default | 11 | L5 `Z_FILTERED` |
| 4 | L7 `deflate_slow` default | 12 | L6 `Z_FILTERED` (`libpng` default) |
| 5 | L8 `deflate_slow` default | 13 | L7 `Z_FILTERED` |
| 6 | L9 `deflate_slow` default | 14 | L8 `Z_FILTERED` |
| 7 | L1 `deflate_fast` | 15 | L9 `Z_FILTERED` |
| 8 | L2 `deflate_fast` | | |

The encoder tries the configurations in cost order with the `#614` L6
default first (a zero-deviation match short-circuits the search, so
streams it fully predicts produce identical metadata to #614). It keeps
the smallest metadata strictly below the exact layout, prunes each
candidate at the current byte bound, and abandons non-default
candidates once more than 32 deviations exceed `tokens_seen / 128`
(≈0.78 %), so a foreign encoder does not pay for fifteen full chain
searches. The byte-exact rebuild gate is unchanged. Python-`zlib`
raw-deflate fixtures (levels 1–9 default for two payloads; `Z_FILTERED`
levels 4–9 for the text payload and levels 6/9 for the mixed payload)
pin every configuration to zero deviations, predictor-mode selection
and byte-exact round-trip; Python's zlib streams match bundled zlib
1.4 byte-for-byte.

| | |
|---|---|
| Harness | codec-level: `compress_with_tunables` with `max-ratio`'s tunables (xz preset 5, nice 64, lc 4, pb 0, greedy 64, stride 2, 64 MiB dict) vs plain `xz` under the same tunables |
| Machine | macOS 14, arm64 (Apple Silicon, shared dev machine); timings are single-shot |

### Generated PNG corpus (Python `zlib`, `memLevel = 8`)

PNGs are 320×240 RGB with adaptive scanline filters and two `IDAT`
chunks: three images × {level 6, level 9, level 6 `Z_FILTERED`} plus
three more distinct images (grid level 9, UI level 6 filtered, photo2
level 6). Every stream selects predictor mode with zero deviations.

| png | orig | xz | precomp-deflate | Δ vs xz | predictor id |
|---|---:|---:|---:|---:|---:|
| gen_gradient_l6.png | 1,521 | 896 | 549 | **−38.73%** | 1 (L6) |
| gen_gradient_l9.png | 1,322 | 920 | 553 | **−39.89%** | 6 (L9) |
| gen_gradient_l6_filtered.png | 1,522 | 876 | 553 | **−36.87%** | 12 (L6 filtered) |
| gen_shapes_l6.png | 984 | 460 | 437 | **−5.00%** | 1 (L6) |
| gen_shapes_l9.png | 783 | 420 | 433 | +3.10% (kept as xz) | 6 (L9) |
| gen_shapes_l6_filtered.png | 984 | 460 | 437 | **−5.00%** | 1 (L6) |
| gen_photo_l6.png | 135,376 | 136,840 | 122,485 | **−10.49%** | 1 (L6) |
| gen_photo_l9.png | 135,376 | 136,840 | 122,485 | **−10.49%** | 1 (L6; same parse as L9) |
| gen_photo_l6_filtered.png | 143,326 | 141,104 | 122,973 | **−12.85%** | 12 (L6 filtered) |
| gen_grid_l9.png | 5,317 | 5,172 | 4,497 | **−13.05%** | 6 (L9) |
| gen_ui_l6_filtered.png | 1,241 | 780 | 549 | **−29.62%** | 1 (L6; same stream) |
| gen_photo2_l6.png | 128,386 | 129,896 | 117,021 | **−9.91%** | 1 (L6) |

- **Distinct-image concatenation** (6 PNGs, one encoding each:
  gradient L6, shapes L6, photo L6, grid L9, UI L6 filtered, photo2
  L6): 272,825 B → plain xz 273,676 B vs precomp-deflate **244,453 B
  (−10.68%)**; round-trip byte-exact, all 6 streams predictor mode
  with zero deviations (ids: 1×5, 6×1); encode 1.18 s, decode 0.44 s.
  Per-file sum over the same 6: xz 274,044 → precomp 245,538
  (−10.40%).
- 12-file matrix total: per-file sum 554,664 → 492,972 (−11.12%);
  concatenated 416,276 → 244,809 (−41.19%) is skewed by cross-file
  dedup because the corpus repeats the same pixels at L6/L9/filtered.
  Encode 14–141 ms per synthetic image.

### Existing PNGs on disk (PIL / zlib-ng)

8 PNGs from local scratch corpora (read-only): 1200×675 photo PNGs
and UI screenshots, produced by PIL which links zlib-ng 1.3.1 rather
than vanilla zlib. The zlib parse predictors either deviate from those
streams or the #562 anti-bomb bounds reject high-expansion images.

| png | orig | xz | precomp-deflate | Δ vs xz | result |
|---|---:|---:|---:|---:|---|
| photo_0.png | 785,804 | 794,084 | 950,341 | +19.68% | id 1, 115,902 deviations; writer keeps xz |
| photo_1.png | 745,640 | 754,664 | 1,016,593 | +34.71% | id 1, 142,070 deviations; writer keeps xz |
| photo_2.png | 1,216,800 | 1,230,352 | 1,446,309 | +17.55% | id 1, 159,995 deviations; writer keeps xz |
| shot-fixture.png | 175,182 | 171,000 | 114,329 | **−33.14%** | id 1, 6,022 deviations; 396 ms |
| shot-weight.png | 100,696 | 98,840 | 74,373 | **−24.75%** | id 1, 4,174 deviations; 234 ms |
| shot-ops.png | 219,653 | 209,760 | — | — | rejected: transformed payload 2,828,414 > 1,927,188 bound |
| wasm-demo-console-card.png | 56,228 | 52,568 | — | — | rejected: 2.41 MB raw > 1.50 MB scan raw budget |
| wasm-demo-verify-top.png | 330,535 | 326,212 | — | — | rejected: 3.84 MB raw > 3.69 MB scan raw budget |

- **Acceptance met**: two real screenshot PNGs beat plain `max-ratio`
  xz (**−33.14%** and **−24.75%**). Both are streams the default L6
  predictor reproduces with sparse deviations; the decoded pixels
  compress far better through xz than the deflate stream, and the
  deviating metadata (~15–23 KB) is small. Photos lose because their
  deviating metadata (544–704 KB) outweighs the xz gain on 2.43 MB raw
  (`max-ratio` keeps xz — no regression). The three rejected PNGs hit
  the existing #562 anti-bomb limits (4× plaintext + 1 MiB transformed
  payload; 8× + 1 MiB scan raw budget), not the predictor. The existing
  PNGs were left read-only in `.scratch/`.

### Mozilla JAR regression (19 jars)

Codec-level on the 19 silesia `mozilla` jars (3,754,400 B): plain xz
3,306,164 B, precomp-deflate **2,040,211 B (−38.29%)** — #614 recorded
2,045,863 B. All 2,354 accepted streams round-trip byte-exact; 2,347
use predictor mode (2,303 id 1, 42 id 12, 2 id 5) and 7 keep the exact
layout. Only three jars differ from the #614 table: venkman.jar
104,185 → 98,473 B (42 stored-PNG `IDAT` streams now predicted by the
`Z_FILTERED` L6 id 12), classic.jar 138,073 → 138,037 B, and
modern.jar 353,985 → 354,081 B; the other 16 jars are unchanged.
Encode 7–910 ms per jar on the shared host.

### What remains

- libdeflate, miniz_oxide and zlib-ng parse algorithms are still not
  modelled; streams from those encoders fall back to exact metadata or,
  where the default L6 predictor deviates sparsely, keep the id-1
  deviation layout. zlib streams the predictor reproduces with zero
  deviations now use the single-byte re-encoder metadata (`PCD2` meta
  mode 2, #657).
- No new container mode was needed: the configuration id fits in the
  existing metadata's leading `predictor_id` byte additively.
- High-expansion PNG corpora still hit the #562 intermediate-payload
  and scan-raw bounds; per-file grouping avoids this, while multi-PNG
  solid groups containing such images fall back to the general codec.

## balanced solid window — 8 MiB ZSTD-6 groups at the fast tier (#637) — 2026-12-30

`balanced` (the default fast tier) now folds eligible chunk drops into
8 MiB solid-window groups and compresses each group through the
tournament: the LZ4 probe, then ZSTD quality 6 (`Default` band — L6
strategy, 2 MiB window), with the 40% short-circuit disabled
(`short_circuit_threshold: 0`) so LZ4 on a group cannot skip the ZSTD
pass. The group size matches `max-ratio-fast` / `balanced-solid`.
Chunking (64 KiB average FastCDC), metadata (`zstd` q3), the LZ4
binary chunk codec, categorizers and dictionary policy are unchanged;
`web` and `embedded` pin solid grouping off and keep the pre-#637
chunk encoder (ZSTD q2, 40% short-circuit). The decode unit becomes
one 8 MiB group drop (as in `max-ratio-fast`); see
[read-performance.md](read-performance.md) for the read-side table.

Harness: fresh-process sweep driver calling
`write_directory_with_config` (accounting = manifest + slabs +
metadata sidecar, same as `framewrite`), release build, 10-core arm64
macOS shared dev host, 2026-12-30. The host ran at load average 70–110
during the sweep, so the wall column is the minimum of 3 fresh-process
runs and is still host-saturated — the CPU column (minimum user+sys of
the same runs) is the stable comparison (e.g. python's wall reads
8.08 s before vs 6.79 s after while CPU rises 2.19 s → 3.54 s). Every
profile/config produced identical image bytes across all three fresh
processes.

| corpus (input B) | profile | image B | ratio | min wall | CPU | CPU MB/s |
|---|---:|---:|---:|---:|---:|---:|
| php (146,847,088) | balanced (before, chunk only) | 28,308,257 | 19.2774% | 3.13 s | 2.22 s | 63.1 |
| php | **balanced (after: 8 MiB, q6, no short-circuit)** | 16,774,397 | **11.4230%** | 5.86 s | 3.24 s | 43.2 |
| php | balanced-solid | 15,045,506 | 10.2457% | 8.21 s | 6.10 s | 23.0 |
| python (99,829,285) | balanced (before, chunk only) | 35,587,608 | 35.6485% | 8.08 s | 2.19 s | 43.5 |
| python | **balanced (after)** | 24,699,116 | **24.7414%** | 6.79 s | 3.54 s | 26.9 |
| python | balanced-solid | 23,755,907 | 23.7965% | 12.58 s | 6.78 s | 14.0 |
| linux (1,353,499,897) | balanced (before, chunk only) | 359,138,447 | 26.5341% | 13.71 s | 13.83 s | 93.3 |
| linux | **balanced (after)** | 187,479,867 | **13.8515%** | 35.96 s | 29.28 s | 44.1 |
| linux | balanced-solid | 174,656,712 | 12.9041% | 53.57 s | 61.80 s | 20.9 |
| silesia (211,938,580) | balanced (before, chunk only) | 93,167,248 | 43.9596% | 1.28 s | 1.57 s | 128.7 |
| silesia | **balanced (after)** | 63,332,670 | **29.8826%** | 5.74 s | 5.04 s | 40.1 |
| silesia | balanced-solid | 59,426,867 | 28.0397% | 11.40 s | 13.99 s | 14.4 |

- **Against the 2026-12-14 scorecard references**: php 11.42% vs
  `squashfs-zstd15` 11.26% (+0.16 pp; `tar+zstd-1` 14.53%); python
  24.74% vs 25.00% (−0.26 pp; `tar+zstd-1` 28.58%); linux 13.85% vs
  14.51% (−0.66 pp; `tar+zstd-1` 17.25%); silesia 29.88% vs 29.7375%
  (+0.15 pp; `tar+zstd-1` 34.5904%, `squashfs (zstd-1)` 35.6281%,
  `dwarfs -l6` 25.0963%). All four corpora are within 0.2 pp of or
  below `squashfs-zstd15` — the #637 acceptance asked for silesia
  within ~+3 pp of it.
- **Create CPU cost**: 1.46× (php), 1.62× (python), 2.12× (linux),
  3.21× (silesia) the chunk-only profile — about 2× on the source
  trees — and roughly half of `balanced-solid`'s CPU (0.36–0.53×).
- **Level ladder** (same fresh-process harness, 3 runs each; 8 MiB
  groups, short-circuit off): quality 3 (`Fast`, L3) gives php
  12.4251% / python 26.6531% / linux 15.6166% / silesia 32.0001% at
  2.81 / 2.71 / 20.22 / 3.26 s CPU (13–31% less CPU than q6, silesia
  +2.27 pp over `squashfs-zstd15`); quality 12 (`Better`, L12 —
  `balanced-solid`'s ZSTD band without its `metadata-xform` and
  dictionary) gives 10.8272% / 23.9290% / 13.1557% / 28.7507% at
  6.74 / 7.91 / 81.16 / 14.10 s CPU (near `balanced-solid`'s ratio at
  `balanced-solid`'s CPU). Quality 6 is the knee. A 4/8/16 MiB
  group-size probe at q6 stayed within ±0.1 pp on php/python/silesia;
  8 MiB keeps the established fast-solid group size.
- **Recommendation**: keep `balanced` as the default for mixed
  source/binary trees (now solid-window ratio at fast-tier CPU); use
  `balanced-solid` when a tighter fast-tier ratio on source trees is
  worth ~2× the create CPU (ZSTD-19 + `metadata-xform`; php 10.25%,
  python 23.80%, linux 12.90%, silesia 28.04%); use `web` (32 KiB
  chunks, 64 KiB frames, solid groups off) or `embedded` when a small
  random-read decode unit matters; `max-ratio` / `archive` remain the
  smallest-output tier. The decode-unit trade for `balanced` is one
  8 MiB group drop per read (as `max-ratio-fast`).

## brotli-lw — the wide-window Brotli candidate evaluated for max-ratio-ultra (#640) — 2026-12-31

`brotli-lw` (codec `0x38`) is a standard Brotli stream using the RFC 7932
large-window extension (WBITS 25..=30; encoder default quality 11, WBITS 26
= 64 MiB — the `max-ratio` solid-group window). It is encoded and decoded
through the unified `omnizip` 0.21.155 `brotli` module (codec `0x04` stays
on the frozen `omnizip-brotli = "=0.21.117"` crate for the v1 freeze pin).
It is in **no built-in profile**: evaluated as a `max-ratio-ultra`
candidate it never beat `xml-xform` on a valid stream and the upstream
encoder produced an invalid stream on one 32 MiB group, so per the issue's
acceptance the candidate is documented and rejected from built-in profiles.
Codec `0x38` is registered and usable only via an explicit
`tournament.codecs` config entry (it is exempt from the 40% short-circuit
so a custom configuration naming it still runs it after `xml-xform` meets
the threshold). `max-ratio`, `max-ratio-ultra` and
`WriteConfig::default_v0_1` are unchanged from main. `brotli-lw` is a
single standard Brotli frame (no container), so old readers report `0x38`
as an unsupported codec.

Harness: release probe calling `limnifs_core::codec::compress_with_tunables`
for `brotli-lw` (flat quality 11 → WBITS 26 default), `xml-xform` with
`max-ratio` and `max-ratio-ultra` tunables, and reference `brotli 1.2.1`
(`-q 11 --large_window=26`, plus `--large_window=30` and `-w 24` spot
checks). 32 MiB solid-group payload dumps from `.scratch/454-xz-dict/groups`
(`php-00`, `python-00`, `linux-00`) and silesia files (dickens 10.2 MB,
xml 5.3 MB). Single-shot runs on a shared 10-core arm64 dev host whose
load average was 59–165 during the runs (dozens of concurrent cargo
builds/tests): **wall time is unusable** (e.g. php-00 `xml-xform` 51.6 s
wall for 15.7 s CPU); times below are process CPU (user+sys,
`/usr/bin/time -l`), decode CPU is measured in a separate process, and
peak RSS is the probe's maximum resident set size (includes the ~30 MB
input).

| corpus (input B) | method | output B | ratio | enc CPU | dec CPU | peak RSS |
|---|---:|---:|---:|---:|---:|---:|
| xml (5,345,280) | xml-xform max-ratio | 426,409 | 7.9773% | 2.37 s | 0.03 s | 194 MB |
| xml | xml-xform max-ratio-ultra | 425,345 | 7.9574% | 2.71 s | 0.03 s | 189 MB |
| xml | brotli-lw q11 w26 | 431,157 | 8.0661% | 5.92 s | 0.01 s | 332 MB |
| xml | brotli 1.2.1 q11 lw26 | 430,568 | 8.0551% | 5.92 s | 0.00 s | 145 MB |
| xml | brotli 1.2.1 q11 w24 | 430,566 | 8.0551% | 6.13 s | — | 152 MB |
| dickens (10,192,446) | xml-xform max-ratio | 2,694,461 | 26.4359% | 10.13 s | 0.18 s | 321 MB |
| dickens | xml-xform max-ratio-ultra | 2,694,741 | 26.4386% | 9.00 s | 0.19 s | 315 MB |
| dickens | brotli-lw q11 w26 | 2,827,715 | 27.7432% | 16.99 s | 0.05 s | 658 MB |
| dickens | brotli 1.2.1 q11 lw26 | 2,827,779 | 27.7439% | 17.92 s | 0.02 s | 310 MB |
| php-00 (33,691,726) | xml-xform max-ratio | 2,529,953 | 7.5091% | 15.72 s | 0.26 s | 1,079 MB |
| php-00 | xml-xform max-ratio-ultra | 2,520,333 | 7.4806% | 21.49 s | 0.24 s | 1,079 MB |
| php-00 | brotli-lw q11 w26 | 2,540,117 | 7.5393% | 65.48 s | 0.06 s | 3,040 MB |
| php-00 | brotli 1.2.1 q11 lw26 | 2,522,823 | 7.4880% | 30.88 s | 0.04 s | 485 MB |
| php-00 | brotli 1.2.1 q11 lw30 | 2,522,823 | 7.4880% | 31.48 s | — | 485 MB |
| php-00 | brotli 1.2.1 q11 w24 | 2,528,064 | 7.5035% | 29.61 s | — | 351 MB |
| python-00 (33,622,491) | xml-xform max-ratio | 6,840,793 | 20.3459% | 30.04 s | 0.54 s | 1,010 MB |
| python-00 | xml-xform max-ratio-ultra | 6,837,689 | 20.3367% | 35.23 s | 0.54 s | 1,002 MB |
| python-00 | brotli-lw q11 w26 (invalid stream) | 6,836,148 | 20.3321% | 80.67 s | — | 3,137 MB |
| python-00 | brotli 1.2.1 q11 lw26 | 6,832,698 | 20.3218% | 55.44 s | 0.08 s | 590 MB |
| linux-00 (33,558,134) | xml-xform max-ratio | 6,362,653 | 18.9601% | 32.60 s | 0.50 s | 995 MB |
| linux-00 | xml-xform max-ratio-ultra | 6,356,037 | 18.9404% | 35.70 s | 0.50 s | 1,018 MB |
| linux-00 | brotli-lw q11 w26 | 6,520,422 | 19.4302% | 100.04 s | 0.15 s | 3,474 MB |
| linux-00 | brotli 1.2.1 q11 lw26 | 6,514,973 | 19.4140% | 61.17 s | 0.08 s | 594 MB |

**python-00 `brotli-lw` is not a valid stream.** omnizip 0.21.155's q11
large-window encoder emitted 6,836,148 B that both decoders reject:
omnizip's own decoder returns `metablock overran mlen` and reference
`brotli -d --large_window=26` prints `corrupt input`. That stream would
have been 4,645 B smaller than `xml-xform` max-ratio (3,541 B smaller than
ultra) — the only measured group where the encoder candidate was the
smallest. The codec's encoder therefore verifies its output by decoding
it again and comparing the plaintext before returning; a failed check is
a candidate `Err`, so a custom-config tournament keeps its `xml-xform`
winner and never writes an undecodable `0x38` drop. The verification
decode is <1% of the q11 encode CPU. With the guard, `brotli-lw` fails on
python-00 and the tournament selects `xml-xform` (6,837,689 B with ultra
tunables).

**Fixed in omnizip 0.21.158 (omnizip-rs#959, #963).** The block-type switch
codes were stored in `u8`; the explicit code is `type + 2`, so with 255
command block types in chunk 1 of the python-00 encode, type 254's code 256
wrapped to 0 and desynchronised the decoder. The codes are now `u16`.
Re-encoding the same 33,622,491 B input with 0.21.158 yields a valid
**6,836,149 B** stream (one byte larger than the broken 0.21.155 output) that
round-trips through the omnizip decoder and reference
`brotli -d --large_window=26`. That is 1,540 B (−0.0046 pp) smaller than
`xml-xform` max-ratio-ultra (6,837,689 B) and 4,644 B smaller than max-ratio
(6,840,793 B) — still the only measured group where `brotli-lw` wins, and by
only 0.005 pp, while it loses by 0.030–1.307 pp on php-00/linux-00/dickens/xml.
`brotli-lw` therefore stays opt-in, in no built-in profile; the encoder
self-check guard is kept.

**Upstream bug characterization (omnizip 0.21.155, `brotli` feature).**
First 16 MiB of python-00: encodes and decodes. First 24 MiB: OK. First
32 MiB: `metablock overran mlen` in both decoders. 2 MiB and 8 MiB slices
with `BROTLI_CHUNK=1048576` (8 smaller metablocks): OK. php-00
(33,691,726 B, also three 16 MiB metablocks) is fine, so the failure is
content/parse-dependent, not a pure size threshold. `BROTLI_NO_MT=1`
produces byte-identical output with the same failure, so it is not the
multi-threaded chunk path.

- **Encoder parity when valid**: omnizip's size is close to reference
  brotli 1.2.1 at the same window: dickens −64 B (−0.002%), xml +589 B
  (+0.14%), linux-00 +5,449 B (+0.084%; upstream measured +0.085% at
  32 MiB), php-00 +17,294 B (+0.69%). Encoding CPU is 0.95× (dickens) to
  2.0× (php-00) reference and 2.1–3.1× `xml-xform` max-ratio on the
  32 MiB groups. Peak RSS is 3.0–3.5 GB for a 32 MiB group (~3×
  `xml-xform`'s 1.0–1.1 GB and ~5–6× reference brotli's 0.5–0.6 GB) and
  is not covered by the solid-group memory budget's xz-dictionary
  estimate — a custom-config write using `brotli-lw` on a multi-group
  tree must be run with `RAYON_NUM_THREADS` /
  `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` in mind. Reference `-w 24`
  (16 MiB, the standard Brotli maximum) on php-00
  is 2,528,064 B, so the 64 MiB window buys reference brotli 5,241 B
  (−0.016 pp) over 16 MiB on that group; `--large_window=30` (1 GiB) is
  byte-length-identical to lw26 on these inputs (all < 64 MiB) and on xml
  (5.3 MB) `-w 24` even edges lw26 by 2 header bytes.
- **It never wins on valid streams.** Against `xml-xform` max-ratio:
  php-00 +10,164 B (+0.030 pp), linux-00 +157,769 B (+0.470 pp), dickens
  +133,254 B (+1.307 pp), xml +4,748 B (+0.089 pp); against `xml-xform`
  max-ratio-ultra the deficits are larger. Reference brotli lw26 itself
  would only beat `xml-xform` max-ratio on php-00 (−7,130 B, −0.021 pp)
  and python-00 (−8,095 B, −0.024 pp), loses to ultra on php-00
  (+2,490 B) and python-00 (+4,991 B), and loses to ultra by 158,936 B
  (0.474 pp) on linux-00.
- **What it means vs the 2026-12-28 competitor matrix.** That matrix
  measured reference brotli `-q 11 --large_window=30` (1 GiB window) on
  whole-corpus tars (146 MB php, 99 MB python, 1 GB enwik9), where brotli
  led `max-ratio` by 0.09–1.05 pp. Inside `max-ratio`'s 64 MiB
  solid-group decode unit — and on the ~32 MiB dumps measured here — the
  window is bounded by the group, and `xml-xform` + xz (especially
  ultra's `-9e`-class preset) is already at or above reference brotli's
  64 MiB-window ratio on every measured group: ref-brotli vs `xml-xform`
  max-ratio is −0.021 pp (php-00), +0.454 pp (linux-00), −0.024 pp
  (python-00); versus ultra ref brotli is +0.007 pp behind (php-00),
  +0.015 pp ahead (python-00) and +0.474 pp behind (linux-00). The
  matrix's 0.3–1.05 pp corpus gap is therefore the 1 GiB window crossing
  solid-group boundaries plus whole-corpus tar framing, not something a
  64 MiB-window per-group codec can recover; enwik9 was not measured
  here (no enwik9 group dumps locally), and the same per-group ceiling
  applies to it. Per the issue's acceptance: measurements show the
  candidate never wins on valid streams, so it is documented and closed
  without adding it to any built-in profile (`max-ratio` and
  `max-ratio-ultra` are unchanged from main); codec `0x38` stays
  registered and is opt-in only via an explicit `tournament.codecs`
  config entry, and it does not close the corpus-level gap. A true
  wide-window comparison needs a cross-group/dictionary path rather than
  a wider per-group window.
- **References**: `brotli` CLI 1.2.1 (`/opt/homebrew/bin/brotli`);
  omnizip 0.21.155 `src/brotli/mod.rs` (`BrotliOptions { quality,
  window_size }`, `MAX_WINDOW_SIZE = 30`, decoder large-window support).
  Interop verified both ways on xml: reference CLI decodes our `0x38`
  stream (`brotli -d --large_window=26`) byte-exactly, and our `0x38`
  decoder decodes the reference lw26 stream byte-exactly.

## PPMd7 solid-group candidate and the text-ratio frontier — 2026-12-31 (#655)

`max-ratio` now runs the registered PPMd7 codec (`ppmd`, id `0x0C`) on
large solid groups: the group tournament tries it cold after
`xml-xform`, exempt from the 40% short-circuit, for a group of at least
8 MiB whose majority class is not binary (`Text` / `Code` / `Sparse`).
Chunks, seekable frames and small groups never run it
(`is_large_group_codec` / `large_group_codec_eligible` in
`limnifs-write/src/lib.rs`). It is the only codec this issue adds to a
built-in profile; `max-ratio`'s derived profiles inherit the list,
`WriteConfig::default_v0_1()` and `v1_freeze_pin` are unchanged.
PPMd8 (`0x12`) loses on every group measured (below) and is not added.

| | |
|---|---|
| Engine | `main` @ `be34f0a` (v0.4.14) + this change; release probes against `limnifs-core` |
| Machine | macOS 14, arm64 (Apple Silicon, 10 cores), shared dev host at load average 400–660; wall time is unusable, CPU is `/usr/bin/time -l` user+sys and RSS is the process peak |
| Baselines | recorded 0.4.9 `max-ratio` images (`enwik9.lim` 209,588,658 B, `php.lim` 12,294,933 B, `python.lim` 20,109,609 B, from #557) and the xml-xform linux image (`linux-after`, 134,222,553 B, from #568 and the 0.4.9 scorecard row) |
| Accounting | image = manifest + slab sidecars + metadata sidecar; group deltas are `ppmd7 − stored-stream` on the decoded group plaintext |
| Codec settings | PPMd7 order 8, 256 MiB budget (= `max-ratio`'s `ppmd7` tunables via `to_core_tunables`: `ppmd_order` = max(ppmd7 6, ppmd8 8) = 8, `ppmd7_budget` = 256 MiB) |

### Candidate probe on a 64 MiB text group (enwik9-00, 67,108,864 B)

Single-group codec probe (`compress_with_tunables` on the first 64 MiB
enwik9 slice), plus reference tools on the same slice / its word-only
payload:

| method | output B | ratio | enc user+sys CPU | peak RSS |
|---|---:|---:|---:|---:|
| `xml-xform` max-ratio (0x34) | 16,214,689 | 24.1618% | 128.04 + 5.30 s | 810 MB |
| PPMd7 o8 m256 (0x0C) | 14,898,913 | 22.2011% | 16.88 + 0.48 s | 338 MB |
| PPMd7 o16 m256 (0x0C) | 15,414,998 | 22.9701% | 20.55 + 1.44 s | 338 MB |
| PPMd8 o8 m128 (0x12) | 17,814,977 | 26.5464% | 110.87 + 3.57 s | 587 MB |
| 7z PPMd o8 mem256 (reference) | 14,899,029 (.7z archive) | — | 15.62 + 0.37 s | 275 MB |
| 7z PPMd o16 mem1g (reference) | 14,588,517 (.7z archive) | — | 20.52 + 0.95 s | 1,079 MB |
| 7z PPMd o16 mem512 on the word-only payload | 14,739,296 (.7z archive) | — | 14.38 + 0.52 s | 542 MB |
| reference xz max-ratio options on the word-only payload (38,901,710 B) | 16,220,632 | 24.1748% of slice | 27.07 + 0.82 s | 419 MB |

- **PPMd7 beats `xml-xform` by 1.96 pp on the slice** (14,898,913 vs
  16,214,689) and matches 7-Zip's PPMd7 size (14,899,029 archive
  includes the ~116 B 7z header) at 16.9 s CPU — cheaper than
  `xml-xform`'s 128 s, at 338 MB against its 810 MB. Order 16 with the
  256 MiB budget is worse (15,414,998): the arena is too small for the
  order-16 context tree (7-Zip's order 16 needed 1 GiB). PPMd8's
  standalone model loses badly (26.55%).
- PPMd on the word-only payload is worse than on plaintext (7-Zip
  order 16: 14,739,296 vs 14,588,517), so the candidate is raw PPMd7,
  not a transform + PPMd composite.

### Transform and warm-start probes (evaluated, not shipped)

Word-dictionary variants of the `xml-xform` word payload compressed
with reference `xz -c -T1 --lzma2=preset=5,nice=64,lc=4,pb=0,dict=64MiB`
on the enwik9-00 slice:

| word payload variant | payload B | xz B | Δ vs baseline |
|---|---:|---:|---:|
| baseline: 16,384 words, lexicographic ids, ranked by count | 38,901,710 | 16,220,632 | — |
| 32,512 words (16,384 two-byte + 16,128 three-byte `0x7F hi lo`), lex, count | 36,852,443 | 16,172,376 | −48,256 (−0.072 pp) |
| 16,384 words, frequency ids, ranked by count | 38,901,710 | 16,181,688 | −38,944 (−0.058 pp) |
| 16,384 words, frequency ids, ranked by saving | 38,524,077 | 16,142,200 | −78,432 (−0.117 pp) |
| 32,512-word mixed tier, frequency ids, ranked by saving | 36,750,644 | not completed | — |

None of these transform changes is shipped: the best measured delta is
−0.12 pp on one group, the 32,512-word extension needs a new container
format (an old reader rejects `0x7F hi` with `hi` 0x40..0x7E), and the
frequency-id ordering contradicts the spec's lexicographic dictionary
order. They were not measured on the other three corpora. A warm-start
prefix-dictionary 128 MiB probe (64 MiB gave 15,963,856 B on
`enwik9-01`'s word payload, 86.71 s CPU, 801 MB) was stopped before
the 128 MiB run finished; no result is claimed for it.

### Group-level candidate on the recorded max-ratio images

Each baseline solid-group drop was decoded (reader warm chains
included), compressed with PPMd7 at the max-ratio tunables, and compared
against the stored stream; the smaller stream wins.

**enwik9** (baseline 209,588,658 B, 15 groups, 14 warm-started in the
baseline): 13 of 15 groups measured, **all 13 win**:

| drop | stored B (baseline winner) | PPMd7 B | Δ B |
|---|---:|---:|---:|
| 38baab71 | 15,252,785 | 14,289,395 | −963,390 |
| 6c645e15 | 15,267,529 | 14,263,661 | −1,003,868 |
| d3bd82eb | 6,537,837 | 5,874,246 | −663,591 |
| a228e448 | 16,205,377 | 14,890,251 | −1,315,126 |
| a6ec3698 | 12,955,989 | 12,122,963 | −833,026 |
| 4ba7c4e9 | 15,945,313 | 14,817,698 | −1,127,615 |
| 0d11d93e | 13,528,413 | 12,617,579 | −910,834 |
| 9d5ea2c6 | 15,050,673 | 13,954,736 | −1,095,937 |
| 223c5371 | 15,717,693 | 14,645,868 | −1,071,825 |
| 9c8eab7f | 15,174,005 | 14,160,089 | −1,013,916 |
| 64a85c4c | 14,777,097 | 13,922,359 | −854,738 |
| 18943a7b | 15,934,473 | 14,798,618 | −1,135,855 |
| 879cdee0 | 8,728,353 | 7,814,491 | −913,862 |
| **13 measured** | | | **−12,903,583** |
| 275d6593 | 14,763,177 | not run | — |
| 45fb7698 | 13,697,501 | not run | — |

**Conservative enwik9 total** (the two unmeasured drops left unchanged;
manifest shrink ignored): 209,588,658 − 12,903,583 = **196,685,075 B =
19.6685%**. At the 13-group average win (−992,583 B) the two remaining
groups would bring it to ≈ 194.7 MB (19.47%). 12 of the 13 replaced
drops were warm-started, so the manifest's v3 dictionary section also
shrinks by 34 B per dropped entry (≤ 476 B).

**Other corpora** (summary; per-group rows in the scratch logs):

| corpus | baseline image B | eligible groups | measured | wins | Δ B |
|---|---:|---:|---:|---:|---:|
| enwik9 | 209,588,658 | 15 | 13 | 13 | −12,903,583 |
| php | 12,294,933 | 2 | 2 | 0 | 0 (loses by +889,213 / +1,296,525) |
| python | 20,109,609 | 2 | 2 | 0 | 0 (loses by +515,955 / +436,320) |
| linux (xml-xform image) | 134,222,553 | 20 | 18 | 1 | −32,727 (win 6208b11d; 17 losses) |
| silesia (557 image) | 49,337,031 | 4 | 0 | — | not run (3 of 4 groups classify Binary: skipped) |

- php: PPMd7 loses on both groups (group 0 5.5080% vs 4.1801%; group 1
  18.1884% vs 16.6000%). python: loses on both (group 0 19.9211% vs
  19.1519%; group 1 18.1884% vs 16.6000%).
- linux: the xmlbench `linux-after` image is the pre-warm #568 image
  (the 0.4.9 scorecard's linux row); 18 of 20 groups measured, PPMd7
  wins one by −32,727 B and loses 17 (2 groups not run). The 0.4.9+
  warm-start pass (#557) was never recorded for linux, so the
  current-engine baseline may be lower than 134,222,553 B; that delta
  is unmeasured here.
- Non-text rows: `classify_solid_majority` reads gpt2, whisper-tiny and
  resnet50 groups as `Binary`, so PPMd7 is skipped entirely and their
  output is byte-identical; silesia's 3 Binary groups are skipped and
  its 1 Text group competes with the smallest-stream-wins rule, so it
  cannot regress.

### Head-to-head on the four text corpora

Strongest same-class settings from the 2026-12-28 competitor matrix
(#556; `benchmarks/competitor_matrix.py`: tar stream, tools xz 5.8.4
`-9e --lzma2=dict=64MiB -T1`, 7-Zip 17.05 `-mx=9 -md=256m`, zstd 1.6.0
`--ultra -22 --long=31`, brotli 1.2.1 `-q 11 --large_window=30`; not
re-run today) against the corpus ratios:

| corpus | max-ratio (0.4.9) | max-ratio + PPMd7 | brotli q11 lw | 7z -mx9 | xz -9e | zstd -22 long | gap to best |
|---|---:|---:|---:|---:|---:|---:|---:|
| enwik9 | 20.9589% | **≤19.6685%** | 19.9103% | 21.0644% | 21.3370% | 21.1525% | **−0.24 pp (first)** |
| php | 8.3726% | 8.3726% | **8.2849%** | 8.3703% | 8.4420% | 8.5900% | +0.088 pp |
| python | 20.1440% | 20.1440% | **19.8659%** | 19.9454% | 20.0252% | 20.2957% | +0.278 pp |
| linux | 9.9167% | 9.9143% | **9.6155%** | 9.9638% | 9.9731% | 10.0476% | +0.299 pp |

- **enwik9: the winner.** The conservative total (two unmeasured groups
  unchanged) is 0.24 pp below brotli q11 lw, the strongest tool on all
  four corpora; 13 of 13 measured groups win and the per-group average
  projects ≈ 19.47%.
- **php:** unchanged and already within 0.2 pp of brotli (+0.088 pp):
  PPMd7 loses on both groups, so the tournament keeps `xml-xform`.
- **python and linux: documented losses.** python stays 0.278 pp behind
  brotli (PPMd7 loses both groups); linux is 0.299 pp behind on the
  latest recorded max-ratio row (the 0.4.5-era xml-xform image — the
  0.4.15 warm-start delta is unmeasured; PPMd7 wins 1 of 18 measured
  groups). No other measured candidate closed them: the word-transform
  variants moved enwik9 by ≤ 0.12 pp, and PPMd8 lost by 2.4 pp on the
  enwik9 slice.
- **Create CPU and memory.** A PPMd7 trial costs ~17 s CPU and 338 MB
  peak RSS per eligible 64 MiB group (measured 16.9 s on the enwik9
  slice) against `xml-xform`'s 128 s / 810 MB; the arena is
  `ppmd7.memory_budget_mb` (256 MiB) and the peak stays under the
  solid-group memory-budget model's per-encoder estimate (0.81 GB at a
  64 MiB dictionary), so the existing knobs bound it. The additive CPU
  on the 0.4.9 create-CPU rows is about +250 s on enwik9 (15 groups,
  4,223 s), +340 s on linux (20 groups), +20 s on php/python (2 groups
  each) — estimates from the per-group probes, not full `framewrite`
  runs: full-corpus create runs with the new profile and the two
  remaining enwik9 / two linux groups were not completed on this host
  (load average 400–660; the marathon probes were stopped for disk
  budget).
- **Unchanged:** `WriteConfig::default_v0_1()` output and
  `v1_freeze_pin` (green), MSRV 1.85, no dependency changes.

## format-aware transforms wave 2 — byte-exact zlib re-encoder, candidate go/no-go — 2026-12-31 (#657)

**Shipped: `precomp-deflate` (`0x36`, `PCD2` meta mode 2), the
byte-exact zlib re-encoder.** `precomp-deflate` still scans ZIP/GZIP/PNG
for RFC 1951 streams, but when the #635 parse predictor reproduces a
stream's whole token stream with zero deviations the encoder now runs a
complete zlib-equivalent DEFLATE encoder over the decoded bytes — the
same 15 zlib configurations (levels 1–9, levels 4–9 `Z_FILTERED`;
`windowBits = 15`, `memLevel = 8`), with zlib's block buffering (16 383
symbols), `trees.c` heap Huffman construction (`build_tree` /
`gen_bitlen` / `gen_codes`), code-length RLE (`scan_tree` / `send_tree`),
stored/static/dynamic block choice (`_tr_flush_block`) and 16-bit
LSB-first bit writer (`precomp_deflate_enc.rs`). The encoder selects
meta mode 2 only after re-encoding the decoded payload and comparing the
result byte-for-byte with the original stream; the per-stream metadata
collapses to a single `config_id` byte. All other streams keep the
predictor (`meta_mode = 1`) or exact (`meta_mode = 0`) layouts, `PCD1`
and existing `PCD2` payloads decode unchanged, and the writer falls back
to its normal codecs on any mismatch. The other candidates below were
measured and recorded with a go/no-go decision; none ships in this wave.

Method unless noted: codec-level with the `max-ratio` xz tunables
(preset 5, `nice` 64, `lc` 4, `pb` 0, `greedy_match_len` 64,
`skip_insert_stride` 2, 64 MiB dictionary) through the scratch probe
`m657` (release build, shared macOS arm64 host); every `precomp-deflate`
result was decoded with the same codec and compared to the input
byte-for-byte. CPU figures are `/usr/bin/time -l` user+sys where given,
or probe wall milliseconds on the shared host (contended; treat those as
relative).

### Mozilla JAR corpus — re-encoder vs the #635 predictor (19 jars, 3,754,400 B)

| jar | orig | xz | precomp | Δ vs xz | meta modes 0/1/2 | meta bytes 0/1/2 |
|---|---:|---:|---:|---:|---|---|
| US.jar | 22,892 | 17,204 | 6,825 | −60.33% | 0/0/26 | 0/0/26 |
| chatzilla.jar | 106,693 | 99,940 | 70,885 | −29.07% | 0/3/46 | 0/475/46 |
| classic.jar | 291,073 | 214,740 | 127,605 | −40.58% | 0/2/338 | 0/393/338 |
| comm.jar | 887,074 | 815,328 | 414,665 | −49.14% | 0/9/414 | 0/1,371/414 |
| content-packs.jar | 3,576 | 3,316 | 2,957 | −10.83% | 0/0/3 | 0/0/3 |
| embed-sample.jar | 10,934 | 9,220 | 5,561 | −39.69% | 0/0/13 | 0/0/13 |
| en-US.jar | 683,232 | 610,828 | 394,669 | −35.39% | 0/3/461 | 0/302/461 |
| en-mac.jar | 2,758 | 1,948 | 1,505 | −22.74% | 0/0/6 | 0/0/6 |
| en-unix.jar | 4,680 | 2,960 | 2,009 | −32.13% | 0/0/10 | 0/0/10 |
| en-win.jar | 3,855 | 2,520 | 1,681 | −33.29% | 0/0/9 | 0/0/9 |
| forms.jar | 21,390 | 18,848 | 8,373 | −55.58% | 0/0/18 | 0/0/18 |
| help.jar | 12,060 | 11,592 | 10,049 | −13.31% | 0/1/5 | 0/140/5 |
| inspector.jar | 191,085 | 155,156 | 67,033 | −56.80% | 0/0/147 | 0/0/147 |
| messenger.jar | 467,203 | 439,884 | 220,325 | −49.91% | 0/2/199 | 0/327/199 |
| modern.jar | 550,643 | 453,000 | 344,101 | −24.04% | 0/6/368 | 0/883/368 |
| pipnss.jar | 485 | 484 | 509 | +5.17% | 0/0/1 | 0/0/1 |
| pippki.jar | 92,213 | 83,628 | 29,521 | −64.70% | 0/0/65 | 0/0/65 |
| toolkit.jar | 227,227 | 216,592 | 123,885 | −42.80% | 0/1/96 | 0/153/96 |
| venkman.jar | 175,327 | 148,976 | 92,341 | −38.02% | 0/3/99 | 0/454/99 |
| **TOTAL** | **3,754,400** | **3,306,164** | **1,924,499** | **−41.79%** | **0/30/2,324** | **0/4,498/2,324** |

- **vs the #635 predictor** (recorded total 2,040,211 B): the
  re-encoder output is **1,924,499 B, −115,712 B (−5.67%)**. Of 2,354
  accepted streams, 2,324 (98.7%) now carry the single config-id byte;
  30 remain predictor mode (deviating tokens, 4,498 metadata bytes) and
  0 remain exact — the 7 exact-mode streams of the 4 jars that had them
  (chatzilla, en-US, en-win, toolkit) moved to mode 2 with the
  zero-config search slack; the other 15 jars have no exact-mode stream
  and are unchanged. Raw metadata across the corpus is 6,822 B total
  (4,498 predictor + 2,324 re-encoder); the #614 L6-only predictor
  layout recorded 129,787 B, and the #635 15-config predictor layout's
  recorded precomp output was 2,040,211 B.
- All 19 jars decode byte-exactly; every probe per-file result asserts
  `decompress(precomp) == input`.
- CPU (bounded re-run, `US.jar` + `classic.jar`, 313,965 B, `/usr/bin/time
  -l`): 0.25 s user + 0.03 s sys for xz baseline + precomp encode +
  decode in one process; the probe's contended wall fields were 4.2 s
  xz, 10.9 s precomp encode, 2.5 s decode on the shared host.

### Fixture parity (bounded sanity, 12 reference streams)

`precomp_deflate_reencode_fixtures.rs` pins Python-zlib raw streams
(`wbits = -15`, `memLevel = 8`): empty, 1/3/10/32-byte inputs at levels
4/6/9, 20 KB incompressible xorshift (stored blocks + 16 383-token block
boundary), 134 KB text at levels 1/6/9 and `Z_FILTERED` (multi-block
dynamic headers), 79 KB random/text mix, and a 6.4 MB periodic payload
(long matches crossing block flush boundaries). Every stream is
reproduced byte-for-byte by `encode_deflate_stream` (unit test); the
gzip-wrapped fixtures that pass the 64-byte threshold and the scanner's
bounded expansion budget (134 KB text at levels 1/6/9 and `Z_FILTERED`,
79 KB mix, 20 KB xorshift) select meta mode 2 through
`compress(CODEC_PRECOMP_DEFLATE, ...)` and round-trip byte-exactly. The
6.4 MB periodic stream exceeds the scanner's raw budget (by design) and
is covered by the direct encoder test; empty/tiny inputs are
direct-encoder-only too. The spec's appendix C.11 pins a 67-byte GZIP
input to a 149-byte PCD2 mode-2 container (`config_id = 1`).

### WOFF2 (Brotli-inside font tables) — NO-GO

Corpus: 7 system TrueType fonts converted with reference
`woff2_compress` (Brotli q11 **font mode**, lgwin 22, the WOFF2
default) — 1,458,424 B of WOFF2 total. The table stream is at
`[48 + directory .. + totalCompressedSize]`; decoding it with
`brotli -d` gives the font tables.

| font | WOFF2 | xz(WOFF2) | xz(directory + decoded tables) | Δ |
|---|---:|---:|---:|---:|
| Arial | 319,964 | 319,136 | 316,040 | −0.97% |
| Geneva | 213,260 | 211,868 | 207,416 | −2.10% |

Method: `xz -6 -T1` (the remaining 5 fonts not tabulated after the two
largest showed the same pattern). A transform would need the decoded
tables recompressed by the outer xz stream **and** the original Brotli
stream rebuilt byte-exactly. Two independent blockers:

- **Headroom is tiny**: xz on the decoded tables plus directory is only
  −0.97% / −2.10% vs xz on the WOFF2 file itself; the Brotli q11 font
  mode is already at or better than xz on this data.
- **No pure-Rust byte-exact Brotli re-encoder**: Python `brotli` 1.0.9
  `compress(raw, mode=MODE_FONT, quality=11, lgwin=22)` reproduces the
  WOFF2 stream byte-exactly (verified on Arial: 319,843 B), but the
  omnizip 0.21.158 encoder rejects `BrotliMode::Font`/WBITS 22
  (`Unsupported`; from-spec encoder emits generic WBITS 24 and different
  output). A precomp-style Brotli command/Huffman metadata layout would
  cost far more than the 1–2% headroom.
  Go/no-go: **no-go** (the headroom is zero once rebuild metadata is
  counted; decode-only recompression cannot be byte-exact).

### WebP lossless and JPEG XL lossless — NO-GO

Corpus: 9 local photo PNGs (8.7 MB) converted with `cwebp -lossless -z 6`
and `cjxl -d 0` (effort 7): 5,523,146 B of WebP lossless and 4,872,411 B
of JXL lossless. Method: `xz -1` on the files and on the 4-byte-per-pixel
RGBA rasters decoded from the same PNGs.

| | files | xz -1(files) | Δ | xz -1(RGBA) |
|---|---:|---:|---:|---:|
| WebP lossless | 5,523,146 | 5,521,832 | −0.02% | 10,093,736 (1.83×) |
| JPEG XL lossless | 4,872,411 | 4,873,264 | +0.02% | 10,093,736 (2.07×) |

- General xz sees essentially no entropy in either compressed format
  (slightly larger, header overhead), and the pixel-domain representation
  is ~2× larger — a general-codec transform has negative headroom.
- Byte-exact rebuilding would require re-encoding in the original VP8L
  bitstream (Huffman/LZ77 with color transforms) or JXL modular ANS
  stream; no pure-Rust lossless encoder exists (`image-webp` decode only;
  JXL modular encoder not ported).
  Go/no-go: **no-go** for this wave (no headroom via the general codec;
  a future lepton-class bitstream coder would be a separate project).

### SQLite page/record format — measured headroom, NOT SHIPPED (deferred)

Corpus: two deterministic synthetic databases built with `sqlite3`
(page_size 4096, `users`/`orders` with indexes; `app.sqlite` 3,211,264 B,
`events.sqlite` 5,382,144 B). Prototype transform (`sqlite_build_proto.py`):
on eligible leaf pages (cells packed from `cell_content_start` to page
end), split page skeleton (header + cell-pointer array) from cells,
parse each record's varint header and serial-type values, group rows by
value-class shape, and emit per-shape column streams (raw value bytes,
length varints, rowid varints) plus a one-byte per-cell shape-id stream.

| db | orig | prototype payload | xz -1(payload) | xz -1(orig) | Δ | xz -1 CPU |
|---|---:|---:|---:|---:|---:|---:|
| app.sqlite | 3,211,264 | 3,321,556 (683/784 pages, 62,206 cells) | 994,544 | 1,165,832 | −14.69% | 0.46 s vs 0.66 s |

- The full prototype payload includes the skeleton (583,663 B of page
  headers/pointer arrays/non-eligible pages); an earlier estimate that
  compressed only the column streams (excluding the skeleton) was
  −34.0%, which overstated the win. The simple prototype does not yet
  normalise integers (uniform width + delta) or omit per-row record
  headers — those are expected to widen the gap but are not counted.
  events.sqlite has the same shape (1,127/1,314 pages, 96,850 cells,
  5,565,964 B prototype payload) and was not xz-measured here.
- Not shipped in this wave: it needs a new codec id/container, spec
  document + conformance vector, a `file_categorizer` entry, and
  canonical-varint/overflow-chain rebuild gates — a full
  transform-sized change best done as its own issue with the measured
  headroom now recorded.

### Parquet column chunks — NO-GO (in scope)

Corpus: synthetic 60,000-row table (`id`, `name`, `email`, `created_at`,
`score`, `active`, `product`, `qty`, `price`, `status`) written by
pyarrow with `row_group_size=20000`, one file per codec:
`none` 4,292,051 B, `snappy` 2,210,660 B, `zstd` 1,608,197 B, `gzip`
1,537,114 B. Method: `xz -5` on each parquet file (and the raw-column xz
target = `none` file's xz, 1,041,264 B, 24.26%).

| parquet | file | xz -5(file) | ratio | with `precomp-deflate` (`0x36`) |
|---|---:|---:|---:|---:|
| none | 4,292,051 | 1,041,264 | 24.26% | — |
| gzip | 1,537,114 | 1,250,368 | 81.34% | **1,048,205 (−16.34% vs xz, 60 streams mode 2)** |
| zstd | 1,608,197 | 1,303,024 | 81.02% | — |
| snappy | 2,210,660 | 1,373,056 | 62.11% | — |

- The existing `precomp-deflate` scanner already handles Parquet GZIP
  pages (they are gzip members): codec-level probe on
  `orders_gzip.parquet` selected meta mode 2 for all 60 streams and
  reached **1,048,205 B**, −16.34% vs plain xz (1,252,932 B) and within
  0.7% of the raw-column xz target (1,041,264 B) — no new code needed.
- For Snappy/ZSTD files the remaining headroom is 1.25–1.37 MB → 1.04 MB
  (~20% before metadata), but a transform needs a Thrift
  compact-protocol footer parser, page/encoding decoding, and byte-exact
  rebuild of each column chunk's Snappy/ZSTD stream using pure-Rust
  encoders matching libsnappy/libzstd output (omnizip's encoders are
  independent implementations), the same blocker as precomp-zstd below.
  Go/no-go: **no-go** for this wave for the Snappy/ZSTD path; the GZIP
  path is already covered by shipped `0x36`.

### Precomp for ZSTD and Brotli streams — NO-GO

Bounded corpus: tar of four PHP 8.3 source files (`subset.tar`,
2,312,192 B; `Zend/zend_vm_execute.h`, `zend_vm_opcodes.h`,
`zend_language_parser.y`, `zend_language_scanner.l`); zstd `-9` →
127,963 B; brotli `-q 9` → 111,162 B; `xz --lzma2=preset=5,nice=64,
lc=4,pb=0,dict=64MiB` on the raw tar → 108,672 B.
A precomp transform would store the decoded bytes under xz plus metadata
to rebuild the original ZSTD/Brotli frame byte-for-byte:

| stream | file | xz(max-ratio, raw tar) | Δ vs compressed file | rebuild |
|---|---:|---:|---:|---|
| zstd -9 | 127,963 | 108,672 | −15.08% | full ZSTD frame tokens/FSE tables, or libzstd-exact encoder |
| brotli -q 9 | 111,162 | 108,672 | −2.24% | full Brotli commands/Huffman tables, or libbrotli-exact encoder |

- **Brotli**: xz on the raw bytes is only 2.24% smaller than the Brotli
  file — metadata for commands/Huffman tables (the precomp-deflate v1
  lesson) exceeds that immediately; and no pure-Rust Brotli re-encoder
  reproduces libbrotli q11 streams (WOFF2 measurement above).
- **ZSTD**: 15.08% headroom before metadata; a libzstd-produced frame's
  block literals/sequences/FSE tables would have to be stored (or
  reproduced by a byte-exact libzstd encoder; omnizip's ZSTD encoder is
  independent and does not match libzstd output). This is the same
  metadata-cost trade that made `PCD1` lose and needed the zlib
  re-encoder; no libzstd-exact encoder exists in pure Rust.
  Go/no-go: **no-go** for this wave (both measured; rebuild cost exceeds
  headroom).

### Zero-regression and verification

- `precomp-deflate` returns `Err("no deflate streams found")` for
  non-ZIP/GZIP/PNG inputs (`reencode_does_not_change_non_matching_data`
  test); the re-encoder path runs only after a stream parses, a
  zero-deviation predictor config exists, and its output compares equal
  to the original stream bytes. Every fallback (mode 1 predictor, mode 0
  exact) is unchanged; `PCD1` and old `PCD2` payloads decode byte-exactly.
- `cargo test -p limnifs-core --lib codec::precomp_deflate`: **33 passed,
  0 failed** — re-encode parity for 12 fixed zlib streams, multi-block /
  stored / filtered fixtures, container gzip round-trip, fail-closed on
  bad/truncated mode-2 metadata and wrong-length payloads, and an
  exhaustive truncation + single-byte-mutation sweep over a mode-2
  container.
- `cargo test -p limnifs-write --test v1_freeze_pin`: **1 passed** —
  `default_writer_output_is_frozen_for_v1` (default v1 writer output
  unchanged).
- `cargo test -p limnifs-write --test issue_562_precomp`: **2 passed** —
  the precomp transform writer integration reads back byte-exact and the
  choice is reproducible.
- `cargo fmt --all -- --check`: clean. `cargo clippy -p limnifs-core
  --lib`: clean (exit 0, no warnings). `cargo check --workspace`: clean
  (exit 0, 11m shared-host build).
## Archive-tier bounded random access — per-class adaptive LMSK frames — 2026-12-31 (#658)

Issue #658 asks for bounded random access at archive ratio: on python and
gpt2, `archive` / `max-ratio-blocks` within **≤ 0.3 pp** of `max-ratio`
and a cold 8 KiB read at **≤ 50 ms CPU** (single thread), `limni verify
--deep` clean, and the default writer output unchanged. The #555 section
above measured the pure xz frame-size curve (`max-ratio` python 20.3317% /
1.14 s; 32 MiB frames 20.5865% / 0.41 s; 4 MiB 21.3465% / 0.06 s): **no
xz frame size meets both targets**, because LZMA's per-frame ratio cost
grows as the frame shrinks while its decode speed stays ~47–56 MB/s on
source text and ~18 MB/s on shuffled weights (a 50 ms budget caps an xz
frame at ~2 MiB on python / ~1 MiB on gpt2, where per-frame resets cost
+1 pp or more).

### What changed

- **`archive` / `max-ratio-blocks`** (the latter now an alias of the
  former) emit each solid group as an **LMSK v2** container of per-class
  adaptive frames (#658):
  - text-class groups (`Text`/`Code`/`Sparse` majority) → `brotli-lw`
    (0x38, q11, WBITS 26) in **4 MiB** frames (`seekable_frame_bytes`);
    Brotli's metablock-local entropy coding makes the frame-size ratio
    cost a fraction of xz's, and the omnizip decoder is ~4× faster than
    LZMA's (~180 MB/s vs ~47 MB/s). 8 MiB text frames were measured first
    (46–53 ms cold window — over the 50 ms budget on some content) and
    reduced to 4 MiB (21–35 ms, +0.08 pp);
  - weight-class (`Binary` majority) groups → `shuffle+zstd` (0x0E, the
    profile's zstd-19 reaching the inner stream) in **2 MiB** frames
    (`frame_bytes / 2`, derived); zstd decodes at >500 MB/s, and
    byte-shuffled zstd is *smaller* than `max-ratio`'s `shuffle+xz` on
    weight data.
  - The choice is deterministic from the group's majority class
    (`seekable_solid_groups && seekable_v2`, as set by `archive`; no
    new public config field).
  - LMSK v2 per-frame BLAKE3 commitments make every ranged frame decode
    independently verifiable (PoR-lite `limni por` works on archive
    images); 32 B/frame is < 0.01 pp at these frame sizes. The global
    `defaults.seekable_v2` default stays `false` (major-release decision
    per `docs/format-stability.md`); only the opt-in `archive` profile
    emits v2. Archive images need a reader that knows LMSK v2 (≥ 0.3.67)
    and codec 0x38.
- **`shuffle+zstd` (0x0E)** now forwards the profile's zstd quality to
  its inner stream and picks its item size per plaintext like
  `shuffle+xz` (0x33). Same composite wire layout (`[filtered_len: u32
  LE][zstd]`, shuffle self-describing `[tag][item_size]`); existing
  images (item_size 4) decode unchanged and no profile used 0x0E before.
- **`is_seekable_codec`** now covers the stateless transforms/composites
  (`text-xform` 0x32, `shuffle+xz` 0x33, `xml-xform` 0x34,
  `brotli-lw` 0x38, `shuffle+zstd` 0x0E, `shuffle+lz4` 0x0A,
  `bitshuffle+lz4` 0x0F; `precomp-deflate`/`precomp-jpeg` stay
  group-level — they reject frames without a transformable stream). On
  main before this change a seekable-group profile whose frame-sized
  probe picked a transform codec (`xml-xform` in `max-ratio`'s tournament
  since #568, `shuffle+xz` for weights) fell back to an unframed
  monolithic group — `max-ratio-seekable` / `archive` / `max-ratio-blocks`
  emitted no LMSK containers at all on source trees and weights (a
  bounded `max-ratio-seekable` write of a 14 MB python subset on
  pre-change main produced a 4 MiB slab with no seekable frame layout).
  The probe winner is now framed at the configured frame size.
- **Parallel frame encode**: `encode_seekable*` encodes multi-frame
  containers of ≥ 4 MiB plaintext on the rayon pool with an indexed
  collect — byte-identical to the sequential loop (determinism unchanged).

### Group-dump measurements

32 MiB plaintext solid-group dumps from `.scratch/454-xz-dict/groups`
(release build, 2026-12-31; shared host under heavy load — CPU time is the
stable column). "Cold window" = decode of the single frame covering a
random offset; xz rows decode the frame with the stock `decompress` path.

| input | codec / framing | ratio | Δ vs max-ratio codec | one cold window (decode CPU) |
|---|---|---:|---:|---:|
| python-00 (33,622,491 B) | `xml-xform` mono (max-ratio's pick) | 20.3459% | — | 0.554 s (whole group) |
| python-00 | `brotli-lw` q11 mono (documented, 0.21.158 #640) | 20.3321% | −0.01 pp | — |
| python-00 (8 MiB slice) | `xml-xform` mono | 17.6983% | — | 0.133 s |
| python-00 (8 MiB slice) | `brotli-lw` mono | 18.3496% | +0.65 pp (slice-only, content-dependent) | 0.043 s |
| python-00 (8 MiB slice) | `brotli-lw` 8 MiB frame | 18.3498% | +0.00 pp vs its mono | **46.4 ms** |
| python-00 (8 MiB slice) | `brotli-lw` 4 MiB frames | 18.4316% | +0.08 pp vs 8 MiB | **30.6 ms** |
| python-00 (8 MiB slice) | `xz` mono / 4 MiB / 2 MiB frames | 18.3977 / 18.7417 / 19.1891% | +0.34 / +0.79 pp | 73 / 34.5 ms |
| python-00 (8 MiB slice) | `xml-xform` 4 MiB frames | 18.0973% | +0.40 pp vs mono | 86.0 ms |
| python-00 (8 MiB slice) | `text-xform` mono / 4 MiB frames | 17.7485 / 18.1551% | +0.41 pp | 84.7 ms |
| gpt2, 17 group dumps (548,105,171 B) | `shuffle+zstd`-19 mono | 77.1567% | **−0.29 pp** vs max-ratio's documented 77.4483% | 0.04 s per group |
| gpt2-00 (33,598,225 B) | `shuffle+zstd`-19 mono / 2 MiB / 4 MiB frames | 85.0974 / 85.0609 / 85.0492% | −0.04 / −0.05 pp vs mono | 3.7 / 7.0 ms |
| gpt2-00 | `shuffle+xz` mono (max-ratio's pick) | 85.3766% | — | 1.79 s (whole group) |
| gpt2-00 | `shuffle+xz` 4 MiB / 2 MiB frames | 85.6519 / 85.7485% | +0.28 / +0.37 pp | 222 / 114 ms |
| gpt2-00 (8 MiB slice) | `shuffle+zstd` mono / 2 MiB / 4 MiB frames | 85.4168 / 85.4239 / 85.4164% | frames ≈ mono | 2.1 / 5.7 ms |
| gpt2-00 (8 MiB slice) | `shuffle+brotli-lw` mono / 4 MiB frames | 84.2129 / 84.4066% | −1.2 pp vs shuffle+xz; encode 15.7 s/8 MiB | 54 ms (4 MiB) |

- **gpt2 `shuffle+zstd` beats `shuffle+xz` on every group measured
  directly** (gpt2-00/01/08/16: −0.28 / −0.25 / −0.26 / −0.44 pp) and
  across all 17 dumps (sum 422,899,607 B = 77.1567% of the 548,105,171 B
  input; the documented `max-ratio` image is 424,497,913 B = 77.4483%,
  including manifest/sidecar overhead the sum excludes). 2 MiB frames
  cost < 0.01 pp against mono and decode in 3.7 ms; 4 MiB frames 7.0 ms.
  (`max-ratio`'s tournament tries plain `zstd-19`, never shuffled zstd —
  that is why the weight groups picked `shuffle+xz`.)
- **python** — `brotli-lw` mono matches `xml-xform` on the full 33.6 MB
  group (−0.01 pp at equal xz-verbosity; `xml-xform` itself measures
  6,840,793 B = 20.3459% and the documented `brotli-lw` stream
  6,836,149 B = 20.3321% on the same dump) but loses 0.65 pp on the
  first 8 MiB slice, where the word/tag transform is strong. The
  frame-size loss is tiny: +0.00 pp at 8 MiB frames and +0.08 pp at
  4 MiB frames on the slice (vs +0.34 pp for 4 MiB `xz` frames and
  +0.40 pp for 4 MiB `xml-xform` frames), because brotli's entropy
  model resets per metablock anyway. 8 MiB frames decode in 46.4 ms
  CPU, 4 MiB in 30.6 ms.
- **Not chosen** — `shuffle+brotli-lw` is 1.2 pp smaller than
  `shuffle+xz` on gpt2 but encodes at ~15.7 s CPU per 8 MiB (~1,000 s
  for the corpus) and its 4 MiB frame decodes at 54 ms; `shuffle+zstd`
  is already smaller than `max-ratio` and 100× cheaper to encode/decode.
  LMSK v2 verification adds a BLAKE3 of the decoded frame (~1 ms per
  2 MiB) and 32 B/frame.

### Bounded subset images end-to-end

| tree (input B) | profile | image B | ratio | Δ vs max-ratio | create CPU | readbench cold 8 KiB CPU | frames/window |
|---|---:|---:|---:|---:|---:|---:|---:|
| python rep. 615 files (10,983,539) | `max-ratio` | 1,971,484 | 17.94% | — | 15.28 s | 206 ms (0 frames) | 0 |
| python rep. | `archive` (4 MiB `brotli-lw` / 2 MiB `shuffle+zstd`, v2) | 2,141,096 | 19.49% | **+1.54 pp** | 16.08 s | **21.4 ms** | 1.00 |
| python largest files (12,523,674) | `max-ratio` | 4,095,837 | 32.70% | — | 25.51 s | — | — |
| python largest files | `archive` (4 MiB text frames) | 4,340,380 | 34.66% | **+1.95 pp** | 19.72 s | **35.5 ms** | 1.00 |
| python largest files | `max-ratio-blocks` | 4,340,380 | 34.66% | +1.95 pp (byte-identical image to `archive`, 8 MiB-frame build 4,338,570 B) | 19.65 s | same | 1.00 |
| python largest files | `max-ratio-seekable` (4 MiB, precomp winner → monolithic) | 4,095,837 | 32.70% | 0.00 pp | 33.20 s | — | — |
| gpt2 8 MiB slice (8,388,608) | `max-ratio` | 7,182,693 | 85.62% | — | 5.83 s | — | — |
| gpt2 8 MiB slice | `archive` (2 MiB `shuffle+zstd`, v2) | 7,167,301 | 85.44% | **−0.18 pp** | 0.38 s | **7.3 ms** | 1.25 |
| gpt2 8 MiB slice | `max-ratio-blocks` | 7,167,301 | 85.44% | −0.18 pp (byte-identical to `archive`) | 0.38 s | same | 1.25 |
| gpt2 8 MiB slice | `max-ratio-seekable` (4 MiB `shuffle+xz`, v1, framed since #658) | 7,186,291 | 85.67% | +0.05 pp | 5.08 s | ~222 ms (probe) | 1.00 |
| python largest files | `archive` with 8 MiB text frames (earlier build) | 4,338,570 | 34.64% | +1.93 pp | 20.48 s | 52.7 ms (over 50 ms) | 1.00 |

- **Latency target met on both corpora**: with 4 MiB text frames, a cold
  8 KiB window costs 21.4 ms CPU (representative python tree) / 35.5 ms
  (largest-files python tree) / 7.3 ms (gpt2) — all ≤ 50 ms single
  thread, vs 206 ms–1.1 s for the whole-group `max-ratio` path. The 8 MiB
  text frames first tried cost 46–53 ms and were reduced to 4 MiB for
  margin (+0.08 pp).
- **gpt2 ratio target met with margin**: `archive` is 0.18 pp *smaller*
  than `max-ratio` on the bounded gpt2 tree (and 0.29 pp smaller over the
  17-dump aggregate) at 7.3 ms cold reads; `max-ratio-blocks` produces a
  byte-identical image.
- **python ratio target NOT met on the bounded trees (+1.54 / +1.95 pp)**.
  In both bounded trees `max-ratio`'s solid-group tournament picked
  `precomp-deflate` (the group carried a wheel/PNG deflate stream and/or
  `xml-xform` beat `brotli-lw` on transform-friendly text): on the
  representative 10.5 MB group `max-ratio` = 1,776,041 B vs `archive`
  `brotli-lw` = 1,945,653 B; on the largest-files 11.5 MB group
  3,301,289 B (`precomp-deflate`) vs 3,544,022 B (`brotli-lw`). On the
  full 33.6 MB python-00 group dump `brotli-lw` mono is 20.3321% vs
  `xml-xform` 20.3459% (−0.01 pp), so the gap is content-dependent: it
  appears when `max-ratio`'s group winner is `precomp-deflate` (not
  framable per frame — it rejects frames without deflate streams) or on
  text where the word/tag transform beats brotli. Closing python to
  ≤ 0.3 pp needs either a per-group probe that detects deflate-carrying
  content and falls back to a small-frame `xml-xform` (2 MiB frames ≈
  43 ms, +0.6–0.7 pp) or a new transform+brotli composite codec; both are
  follow-ups, not in this change.
- `limni verify --deep` is clean on all bounded images (1–7 drops each).
- `max-ratio`'s 0 frames for the representative python bounded image is
  the precomp-deflate monolithic group decode (whole 10.5 MB group).


### Limits

- The bench host was at load 500–650 with its data volume at 100%
  capacity during this measurement session; whole-corpus `framewrite`
  re-runs (python 99.8 MB, gpt2 548 MB) were stopped per coordinator
  instruction and are not reported here. Corpus-level statements above
  are the exact 17-dump gpt2 aggregate and the python-00 group dump plus
  the documented `max-ratio` whole-corpus numbers (#557 python 20.1440%,
  #568 gpt2 77.4483%); no fresh whole-corpus image total is claimed.
- The python 8 MiB-slice numbers are a bounded slice of python-00: its
  absolute ratio (17.7–18.3%) is not the corpus ratio; the slice is used
  only for the frame-size *delta* and per-frame decode CPU, which are
  data-scale independent.
## ML tensor-level dedup and delta — fine-tune, GGUF quantization and cross-container families — 2026-12-31 (#656)

Measured the opt-in tensor path (`ml-tensor-delta`, codec `0x39`;
[`docs/ml-tensor-dedup.md`](ml-tensor-dedup.md)) against the existing
byte-chunk writer (the CDC baseline) on real model families with the
`balanced` profile (the CLI default, the profile used by
[`docs/real-workloads.md`](real-workloads.md) §3). Harness:
`limnifs-bench mldedup` (`limnifs-bench/src/mldedup.rs`). Runs share the
host with other CI agents; wall times are inflated and wall/CPU ratios
are not meaningful — CPU time and RSS are reported.

Data (Hugging Face public repositories; sizes below; sha256 of each
downloaded file recorded with the run):

| Family | Files | Size |
|---|---|---:|
| Fine-tune / training checkpoints | `HuggingFaceTB/SmolLM2-135M-intermediate-checkpoints` `step-240000`, `step-480000`, `step-720000`, `step-960000` (`model.safetensors` each) | 269,060,552 B × 4 |
| GGUF quantization | `bartowski/SmolLM2-135M-Instruct-GGUF`: `f16` base (270,885,952), `Q8_0` (144,811,360), `Q6_K` (138,383,200), `Q5_K_M` (112,103,776), `Q4_K_M` (105,454,432), `Q4_0` (91,893,088) | 863,531,808 B |
| Cross-container | Whisper-tiny `model.safetensors` (151,061,672), `pytorch_model.bin` (151,095,027), `tf_model.h5` (151,253,960), one in-tree path | 453,410,659 B |

Snapshots are written at one in-tree path per family (the delta base is
the previous snapshot's same-path file). "Vault cumulative" = vault
directory bytes + thin manifests; each snapshot is restored through
`VaultSlabSource` and compared against the source tree by per-file
BLAKE3. "Layer" = one layer over the snapshot-0 standalone base image
(CDC: `write_layer`; tensor: `write_layer_with_ml_tensor_dedup`), with
every layer drop decoded and its BLAKE3 checked plus a per-file BLAKE3
read through the layer+base chain.

### Fine-tune family (4 snapshots)

| Snapshot | CDC vault new | tensor vault new | CDC cum | tensor cum |
|---|---:|---:|---:|---:|
| v0 step-240000 | 269,648,444 | 210,345,832 | 269,648,533 | 210,345,921 |
| v1 step-480000 | 269,640,961 | 193,838,484 | 539,289,494 | 404,184,405 |
| v2 step-720000 | 269,662,437 | 192,041,692 | 808,951,931 | 596,226,097 |
| v3 step-960000 | 269,645,888 | 190,883,978 | 1,078,597,819 | 787,110,075 |

- **Cumulative: 787,110,075 B vs CDC 1,078,597,819 B — 73.0% of CDC
  (−27.0%)**; update bytes v1–v3 576,764,154 B vs 808,949,286 B (71.3%).
- The base snapshot is already 78.0% of CDC: `balanced`'s chunk
  classifier routes these weight chunks through STORE (269.6 MB of
  ~269 MB stored), while the tensor path runs the profile tournament
  per tensor (zstd) over the same bytes.
- Delta snapshots are ~192–194 MB each: consecutive checkpoints
  240,000 training steps apart (~250 B tokens) have drifted far — in a
  sampled tensor 78–83% of bytes differ, and the byte-shuffled XOR
  residual compresses to ~71% of raw against ~73–74% for the raw
  tensor (a small delta gain; the rest of the win is the per-tensor
  tournament). Tight fine-tunes (same weights, small updates) would
  compress much further; the public checkpoint family is the
  conservative case available here.
- Restore verified byte-exact on all 4 snapshots (per-file BLAKE3
  digest match). Commit CPU 2.9 / 53.7 / 67.5 / 79.0 s; peak RSS 3.2 GiB
  (tensor path holds the base file plus per-tensor residuals) vs
  1.4 GiB (CDC). Restore 6.5 / 49.5 / 97.1 / 121.8 s (delta chains
  decode through the vault resolver).

### GGUF quantization family (6 snapshots: f16 base + 5 quantisations)

| Snapshot | CDC vault new | tensor vault new | CDC cum | tensor cum |
|---|---:|---:|---:|---:|
| v0 f16 | 270,653,731 | 207,155,795 | 270,653,820 | 207,155,884 |
| v1 Q8_0 | 143,487,337 | 10,056,306 | 414,141,157 | 217,212,190 |
| v2 Q6_K | 26,320,095 | 4,304,115 | 440,461,252 | 221,516,305 |
| v3 Q5_K_M | 71,673,050 | 13,864,812 | 512,134,302 | 235,381,117 |
| v4 Q4_K_M | 64,728,856 | 23,526,267 | 576,863,158 | 258,907,384 |
| v5 Q4_0 | 60,374,514 | 22,744,351 | 637,237,672 | 281,651,735 |

- **Cumulative: 281,651,735 B vs CDC 637,237,672 B — 44.2% of CDC
  (2.26× smaller)**; update bytes v1–v5 74,495,851 B vs 366,583,852 B
  (20.3%, 4.92× smaller).
- The f16 base is 197.56 MiB under the tensor path (per-tensor zstd)
  vs 258.12 MiB CDC; the 61 byte-identical F32 norm tensors are
  referenced (`CODEC_REFERENCED`) in every quantisation. Q6_K's 181
  Q8_0 tensors are exact `DropId` matches against Q8_0 (v2 adds only
  4.30 MB, 31 drops). The remaining quantised tensors use the
  quantization-aware delta (`MTD1` op 2): the Q8_0/Q5_0 predictors
  match the stored codes on 99.4% / 98.9% of elements (measured on
  `blk.0.attn_q.weight`), so the residuals are dominated by the
  verbatim block scale bytes. Q4_K_M adds 23.5 MB (183 new drops:
  166 Q5_0 + 16 Q4_K tensors, the shared Q8_0/Q6_K/F32 tensors
  referenced), Q4_0 22.7 MB (211 new drops: 207 Q4_0 + 3 Q4_1 +
  1 Q8_0 tensors).
- **Layer over the f16 base image** (`write_layer_with_ml_tensor_dedup`):
  cumulative 260,236,138 B vs CDC layer 858,158,163 B — 30.3% of CDC;
  layer update bytes 53,089,252 B vs 588,679,557 B (9.0%). All layer
  drops deep-verified (BLAKE3) and per-file digests matched.
- **Random access**: on the last snapshot's vault (268.5 MiB) a cold
  8 KiB window at a mid-file slice decoded in **3.19 ms** and touched
  **one covering tensor drop of 62,208 B** (a 110,592-element Q4_K
  tensor: 432 blocks × 144 B) — the decode unit is one tensor, not the
  snapshot. (Tensor and delta drops never join a solid group; drops
  are monolithic.)
- Commit CPU per snapshot 1.7 / 6.4 / 5.1 / 9.6 / 12.9 / 15.0 s
  (tensor) vs 4.2 s total (CDC, which stores the incompressible
  weights raw); peak RSS 2.4 GiB vs 1.3 GiB. Restore (per-file BLAKE3
  verified) 6.8 / 20.7 / 5.3 / 6.9 / 9.4 / 12.3 s.
- CLI deep verification: `limni verify --deep` on the tensor-path base
  image — `273 drops — all content hashes match`;
  `limni verify --deep --base base.lim layer1/layer.lim` — `273 drops
  — all content hashes match` (same for the whisper layer below, 168
  drops).

### Whisper-tiny cross-container family (3 snapshots)

| Snapshot | CDC vault new | tensor vault new | CDC cum | tensor cum |
|---|---:|---:|---:|---:|
| v0 safetensors | 144,579,518 | 82,714,400 | 144,579,607 | 82,714,489 |
| v1 pytorch_model.bin | 8,291,326 | 44,937 | 152,870,933 | 82,759,426 |
| v2 tf_model.h5 | 67,043,457 | 66,280 | 219,914,390 | 82,825,706 |

- **Cumulative: 82,825,706 B vs CDC 219,914,390 B — 37.7% of CDC
  (2.66× smaller)**; update bytes 111,217 B vs 75,334,783 B (0.15%).
- The safetensors base is 78.9 MiB (per-tensor tournament). The PyTorch
  serialization's tensors are byte-identical → all 167 referenced
  (`CODEC_REFERENCED`); only its ZIP literal segments are new (44,937
  B). The HDF5 `tf_model.h5` tensors are the same canonical weights
  with reversed axes → XOR delta against the base with the reverse-axes
  layout gives a zero residual (66,280 B of delta headers).
- **Layer over the base image**: 82,809,820 B cumulative vs CDC layer
  370,969,815 B — 22.3% of CDC; layer updates 100,959 B vs
  288,098,415 B. `limni verify --deep` on base (168 drops) and
  `--deep --base` on layer1 (168 drops): all content hashes match.
- Restore verified byte-exact for all 3 snapshots.

### What this does and does not establish

- On all three corpora the tensor path's vault cumulative and update
  bytes are below the CDC baseline (73.0% / 44.2% / 37.7% of CDC
  cumulative; 71.3% / 20.3% / 0.15% of CDC update bytes), with
  byte-exact restore and BLAKE3 deep verification.
- The quantization family is the strongest case: 4.92× smaller updates
  and a 30.3% layer footprint from the quantization-aware predictor;
  the cross-container case is near-zero updates for re-serialised
  weights.
- The fine-tune corpus is a pretraining-checkpoint family with large
  weight drift; the delta residual only contributes a few percent
  there, so most of the win is the per-tensor tournament compressing
  weight tensors that `balanced`'s byte-chunk path stores raw. No
  public tightly-related fine-tune family was available locally;
  the GGUF family is real data.
- Costs: the tensor path pays compression CPU (and up to ~2× RSS)
  where CDC stores incompressible chunks; wall times here are
  distorted by shared-host load (32-thread runs; single large tensors
  are the tail).
- Limits: ONNX is not parsed; GGUF names are not mapped to HF names
  (cross-family deltas only within one naming scheme); quant types
  without a predictor fall back to plain tensor drops; base resolution
  is local-chain only (no manifest-only remote base images).
## Remote cold-start — parallel ranged fetch, HTTP/1.1 vs HTTP/2 deferral — 2027-01-01 (#660)

`limnifs-bench remote` (`remote` feature) measures the manifest-only
remote read path against an in-process loopback HTTP/1.1 range server —
no external network, no external server. Fixture: a synthetic 3 MiB file
(each 32-byte xorshift block emitted twice; `zstd` tournament) packed by
`write_directory_with_config` into 1 slab of 1,593,495 B, 4 drops, all
4 seekable `LMSK` (~14 frames of 256 KiB). Each iteration opens a fresh
`ImageReader::open_manifest_only` (cold caches) and times, from the open
call: `open`, the first 8 KiB window read (`first_window_ms`, the
lazy-pull time-to-first-response) and a complete sequential read of the
file (`time_to_first_file_ms`). `--latency-ms L` delays every server
response by L ms to model a WAN round trip (a real sleep in the loopback
server thread). Reads use the normal manifest-only path — every
drop/frame is decoded and verified against its `DropId`, and the harness
compares the assembled bytes to the fixture (`verified = true` on every
row).

All rows share one manifest-only image and differ only in
`RemoteFetchBudget::remote_prefetch_frames` / `prefetch_concurrency`
(CLI `--prefetch-frames` / `--prefetch-concurrency`). `http1-sequential`
is the default (prefetch off, concurrency 1); the `prefetch-*` rows plan
up to 64 upcoming frames (the whole file) — footers parsed concurrently,
unique slab pages warmed once, planned frames decoded — bounded by the
concurrency (1 = serial, 2/4/8 = HTTP/1.1 keep-alive connections taken
from the locator pool).

11 fresh-reader iterations per scenario, min / median ms; host load
~180–240 (shared agent host with other builds running), so wall times
carry scheduling noise — `min` is the stable signal (the repo's
convention for shared-host A/B rows) and bytes / requests / peak
in-flight are exact server counters. Machine: macOS arm64. Raw JSON:
`benchmarks/scorecard/2027-01-01-remote-660-latency0.json`,
`benchmarks/scorecard/2027-01-01-remote-660-latency100.json`.

### Simulated RTT 100 ms per response — `--latency-ms 100`

| scenario | conc | open ms (min / median) | first-window ms (min / median) | bytes-on-first-read / req | to-first-file ms (min / median) | file bytes / req | peak in-flight |
|---|---:|---:|---:|---:|---:|---:|---:|
| `http1-sequential` | 1 | 108.43 / 111.82 | 211.88 / 218.31 | 524,288 / 2 | 747.56 / 760.46 | 1,593,495 / 7 | 1 |
| `http1-prefetch-serial` | 1 | 107.16 / 109.91 | 754.37 / 772.30 | 1,593,495 / 7 | 755.56 / 773.33 | 1,593,495 / 7 | 1 |
| `http1-prefetch-parallel-2` | 2 | 104.59 / 109.52 | 538.20 / 565.34 | 1,593,495 / 7 | 562.55 / 606.20 | 1,593,495 / 7 | 2 |
| `http1-prefetch-parallel-4` | 4 | 103.47 / 117.80 | 428.90 / 479.72 | 1,593,495 / 7 | 475.06 / 550.01 | 1,593,495 / 7 | 3 |
| `http1-prefetch-parallel-8` | 8 | 103.88 / 118.57 | 435.03 / 457.44 | 1,593,495 / 7 | 458.39 / 495.23 | 1,593,495 / 7 | 3 |

### Raw loopback, 0 ms — `--latency-ms 0`

| scenario | conc | open ms (min / median) | first-window ms (min / median) | bytes-on-first-read / req | to-first-file ms (min / median) | file bytes / req | peak in-flight |
|---|---:|---:|---:|---:|---:|---:|---:|
| `http1-sequential` | 1 | 0.93 / 2.04 | 1.67 / 3.00 | 524,288 / 2 | 4.97 / 8.76 | 1,593,495 / 7 | 1 |
| `http1-prefetch-serial` | 1 | 1.23 / 1.67 | 3.75 / 4.89 | 1,593,495 / 7 | 4.80 / 6.25 | 1,593,495 / 7 | 1 |
| `http1-prefetch-parallel-2` | 2 | 0.58 / 1.80 | 3.07 / 5.39 | 1,593,495 / 7 | 24.18 / 235.73 | 1,593,495 / 7 | 2 |
| `http1-prefetch-parallel-4` | 4 | 0.64 / 1.39 | 3.46 / 5.25 | 1,593,495 / 7 | 20.93 / 86.99 | 1,593,495 / 7 | 2 |
| `http1-prefetch-parallel-8` | 8 | 0.76 / 1.37 | 2.92 / 5.29 | 1,593,495 / 7 | 30.15 / 301.88 | 1,593,495 / 7 | 2 |

- **Bytes-on-first-read is the default's win.** With prefetch off,
  open + the first 8 KiB window fetch 524,288 B in 2 requests (the
  256 KiB record-table page plus one page covering the drop footer and
  covering frame); the prefetch configurations fetch 1,593,495 B
  (7 requests — the whole slab, each 256 KiB page once) before the
  first window returns, because `FileReader::read_at` runs prefetch
  synchronously before returning. Prefetch stays opt-in for that
  reason (`remote_prefetch_frames = 0` default).
- **Parallel prefetch cuts time-to-first-file at RTT.** At 100 ms RTT,
  sequential costs 747.56 ms (min) for the whole file (7 serialized
  round trips) vs parallel-4 475.06 ms (−36%) and parallel-8 458.39 ms
  (−39%). Serial prefetch is no faster than sequential (755.56 ms) —
  the win comes from the parallel HTTP/1.1 connections, not readahead
  alone. Dependencies set the floor: open → first-window footer/frame
  pages → parallel footer probes → parallel page warming ≈ 4–5 round
  trips.
- **Page dedup keeps parallel bytes identical.** Without the page-warming
  pass (deduplicating 256 KiB slab pages across frames sharing a page),
  concurrent frame fetches re-requested shared pages — an earlier run of
  this harness measured 10–11 requests and up to 2.64 MB for the same
  file. With it every configuration fetches the slab exactly once
  (1,593,495 B / 7 requests), and once frames are cached a repeated
  `read_at` re-plans no fetch units (0 requests).
- **At 0 ms simulated RTT parallel prefetch is slower** (min 20.93 ms
  vs 4.97 ms sequential): there is no round trip to hide, and each
  prefetch stage spawns scoped worker threads. Parallel prefetch is a
  latency-hiding trade for real (≥ a few ms) RTT; the default stays
  prefetch-off.
- **HTTP/2 multiplexing: evaluated, deferred.** `h2 0.4.21` (MIT, MSRV
  1.63) provides HTTP/2 framing but is an async engine: it needs an
  executor + async I/O integration (tokio `rt`/`net`/`time`/`io-util`,
  `tokio-util` codec, `bytes`, `http`, `futures-core`/`futures-sink`,
  `indexmap`, `slab`, `tracing`) and, for `https://`, async TLS with
  ALPN (`tokio-rustls`) — an async runtime inside the synchronous
  `std::net::TcpStream` + rustls `StreamOwned` transport, ~11 new crates
  behind the `http` feature, and a rewrite of the locator's connection
  model into a shared multiplexed connection bridged from sync callers
  (plus an in-process HTTP/2 test server such as `hyper`/`h2` server on
  tokio). That contradicts the transport's pure-std, synchronous,
  no-new-dependency design and the air-gapped default stance, so HTTP/2
  is deferred. What ships instead is parallel ranged fetch over N
  HTTP/1.1 keep-alive connections — the `prefetch_concurrency` knob
  above (default 4, `1` = sequential) — and the acceptance items
  "HTTP/1.1 vs HTTP/2 on the same image" and "local HTTP/2 server test"
  are replaced by these HTTP/1.1 sequential-vs-parallel tables and the
  in-process HTTP/1.1 tests (`network_first`, `locator_failover`,
  `remote_cache`, `cli_remote`, plus the `slab_cache` concurrency-bound
  test). An HTTP/2 follow-up would need a dedicated opt-in feature (or
  an async locator backend) with the dependency/MSRV review that
  implies. **Superseded the same day:** the opt-in `http2` / `http2-tls`
  features now implement HTTP/2 multiplexing behind a dedicated
  feature — see the next section, "Remote cold-start — HTTP/2
  multiplexing vs HTTP/1.1 — 2027-01-01 (#660)".

```sh
cargo run --release -p limnifs-bench --features remote -- remote \
  --size-kib 3072 --iterations 11 --latency-ms 100
cargo run --release -p limnifs-bench --features remote -- remote \
  --size-kib 3072 --iterations 11 --latency-ms 100 --json
```

## Remote cold-start — HTTP/2 multiplexing vs HTTP/1.1 — 2027-01-01 (#660)

The opt-in HTTP/2 transport (`limnifs-core/src/http2.rs`; `http2`
feature for cleartext h2c, `http2-tls` for ALPN `h2` over TLS;
`HttpLocator::with_http2(true)` / CLI `--http2`) is measured against
the HTTP/1.1 keep-alive transport on the same fixture and read path.
Same process as the previous section: `limnifs-bench remote` (`remote`
feature), a fresh `ImageReader::open_manifest_only` per iteration
(cold caches, fresh locator — one fresh connection per iteration), the
same synthetic 3 MiB file packed by `write_directory_with_config` into
1 slab of 1,593,495 B, 4 seekable drops, 14 `LMSK` frames (~7 ×
256 KiB range requests). Every read is decoded and verified against
its `DropId` (`verified = true` on every row; the assembled bytes
match the source fixture). `http1-*` rows talk to the loopback
HTTP/1.1 keep-alive range server, `http2-*` rows to the loopback
HTTP/2 range server (`h2` server side, h2c prior knowledge) through an
`HttpLocator::with_http2(true)` — same fixture bytes, same
manifest-only read path, same `--prefetch-frames` /
`--prefetch-concurrency` knobs; only the transport differs. 11
fresh-reader iterations per scenario, min / median ms; shared host, so
`min` is the stable signal; bytes, requests, peak in-flight streams
and connections are exact server counters. Machine: macOS arm64. Raw
JSON: `benchmarks/scorecard/2027-01-01-remote-660-http2-latency0.json`,
`benchmarks/scorecard/2027-01-01-remote-660-http2-latency100.json`.

### Simulated RTT 100 ms per response — `--latency-ms 100`

| scenario | conc | open ms (min / median) | first-window ms (min / median) | bytes-on-first-read / req | to-first-file ms (min / median) | file bytes / req | peak in-flight | connections |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `http1-sequential` | 1 | 102.36 / 110.92 | 207.01 / 217.39 | 524,288 / 2 | 730.68 / 755.10 | 1,593,495 / 7 | 1 | 1 |
| `http1-prefetch-serial` | 1 | 107.30 / 110.19 | 739.95 / 760.29 | 1,593,495 / 7 | 740.97 / 761.39 | 1,593,495 / 7 | 1 | 1 |
| `http1-prefetch-parallel-2` | 2 | 102.74 / 108.53 | 525.68 / 534.79 | 1,593,495 / 7 | 547.75 / 557.65 | 1,593,495 / 7 | 2 | 2 |
| `http1-prefetch-parallel-4` | 4 | 100.84 / 109.62 | 420.64 / 430.76 | 1,593,495 / 7 | 456.94 / 494.12 | 1,593,495 / 7 | 3 | 3 |
| `http1-prefetch-parallel-8` | 8 | 104.78 / 108.90 | 422.95 / 439.88 | 1,593,495 / 7 | 455.16 / 470.97 | 1,593,495 / 7 | 3 | 3 |
| `http2-sequential` | 1 | 101.72 / 103.20 | 202.96 / 207.35 | 524,288 / 2 | 718.07 / 729.56 | 1,593,495 / 7 | 1 | 1 |
| `http2-prefetch-serial` | 1 | 102.08 / 102.45 | 716.95 / 722.32 | 1,593,495 / 7 | 718.04 / 723.45 | 1,593,495 / 7 | 1 | 1 |
| `http2-prefetch-parallel-2` | 2 | 102.31 / 103.13 | 512.47 / 519.94 | 1,593,495 / 7 | 536.67 / 544.09 | 1,593,495 / 7 | 2 | 1 |
| `http2-prefetch-parallel-4` | 4 | 101.16 / 102.36 | 408.87 / 411.89 | 1,593,495 / 7 | 431.87 / 446.32 | 1,593,495 / 7 | 3 | 1 |
| `http2-prefetch-parallel-8` | 8 | 101.66 / 103.18 | 409.96 / 426.75 | 1,593,495 / 7 | 438.05 / 461.03 | 1,593,495 / 7 | 3 | 1 |

### Raw loopback, 0 ms — `--latency-ms 0`

| scenario | conc | open ms (min / median) | first-window ms (min / median) | bytes-on-first-read / req | to-first-file ms (min / median) | file bytes / req | peak in-flight | connections |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `http1-sequential` | 1 | 0.84 / 1.45 | 1.30 / 1.93 | 524,288 / 2 | 6.30 / 6.95 | 1,593,495 / 7 | 1 | 1 |
| `http1-prefetch-serial` | 1 | 0.69 / 1.23 | 4.55 / 5.88 | 1,593,495 / 7 | 5.75 / 7.22 | 1,593,495 / 7 | 1 | 1 |
| `http1-prefetch-parallel-2` | 2 | 1.29 / 1.84 | 4.13 / 5.45 | 1,593,495 / 7 | 26.52 / 37.27 | 1,593,495 / 7 | 2 | 2 |
| `http1-prefetch-parallel-4` | 4 | 0.37 / 1.59 | 3.01 / 3.88 | 1,593,495 / 7 | 12.42 / 17.06 | 1,593,495 / 7 | 2 | 3 |
| `http1-prefetch-parallel-8` | 8 | 0.52 / 0.84 | 2.83 / 3.59 | 1,593,495 / 7 | 13.65 / 20.21 | 1,593,495 / 7 | 2 | 3 |
| `http2-sequential` | 1 | 0.37 / 0.52 | 0.69 / 0.87 | 524,288 / 2 | 3.16 / 3.54 | 1,593,495 / 7 | 1 | 1 |
| `http2-prefetch-serial` | 1 | 0.60 / 1.06 | 3.30 / 5.57 | 1,593,495 / 7 | 4.35 / 6.68 | 1,593,495 / 7 | 1 | 1 |
| `http2-prefetch-parallel-2` | 2 | 0.44 / 0.88 | 2.14 / 4.24 | 1,593,495 / 7 | 9.62 / 27.67 | 1,593,495 / 7 | 1 | 1 |
| `http2-prefetch-parallel-4` | 4 | 0.53 / 1.26 | 1.99 / 3.38 | 1,593,495 / 7 | 12.51 / 19.19 | 1,593,495 / 7 | 1 | 1 |
| `http2-prefetch-parallel-8` | 8 | 0.58 / 1.23 | 2.27 / 4.35 | 1,593,495 / 7 | 13.10 / 40.47 | 1,593,495 / 7 | 1 | 1 |

- **One connection, same bytes and requests.** Every `http2-*` row
  uses a single connection (`connections = 1`) for all 7 range
  requests; the parallel `http1-*` rows open 2–3 keep-alive connections
  per iteration. Bytes and requests are identical across transports
  (sequential: 524,288 B / 2 requests on the first read; prefetch:
  1,593,495 B / 7 requests, the whole slab once). At 100 ms RTT the
  parallel rows reach `peak in-flight` 2–3 on the one HTTP/2
  connection, proving the ranged fetches are multiplexed as concurrent
  streams (at 0 ms responses complete before the next stream arrives,
  so `peak in-flight` stays 1 — there is no RTT to hide).
- **At RTT, HTTP/2 parallel prefetch is the fastest row.** At 100 ms
  RTT, `http2-prefetch-parallel-4` reaches the whole file in 431.87 ms
  (median 446.32 ms) vs `http1-prefetch-parallel-4` 456.94 ms (median
  494.12 ms) — −25.1 ms min (−5.5%) / −47.8 ms median at one
  connection instead of three; `http2-prefetch-parallel-8` is 438.05
  ms vs 455.16 ms for HTTP/1.1 parallel-8. Both transports cut the
  sequential 718–731 ms by 37–40% at RTT (the concurrency is what hides
  the round trips — open → first-window footer/frame pages → parallel
  footer probes → parallel page warming ≈ 4–5 round trips); HTTP/2
  does it on one connection, so it also avoids the extra TCP
  connection setup (3 loopback connections → 1) and their per-connection
  threads, which is most of the remaining min/median gap. Sequential
  HTTP/2 (718.07 ms min) and serial prefetch (718.04 ms) match HTTP/1.1
  within noise (730.68 / 740.97 ms) — seven serialized round trips
  either way.
- **At 0 ms the transports are at parity.** Raw loopback min/median
  numbers are dominated by per-run thread scheduling on the shared host
  (e.g. `http1-prefetch-parallel-2` min 26.52 ms vs
  `http2-prefetch-parallel-4` 12.51 ms; `http2-sequential` 3.16 ms vs
  `http1-sequential` 6.30 ms), not by transport work; there is no round
  trip to hide and the default stays prefetch-off and HTTP/1.1.
- **Limits.** HTTP/1.1 keep-alive remains the default transport; HTTP/2
  is opt-in per build (`http2`, `http2-tls`) and per locator
  (`with_http2(true)` / `--http2`). One connection per authority (no
  cross-process pool); servers must speak h2c prior knowledge for
  cleartext `http://` (a cleartext non-h2 server fails closed), while
  `https://` negotiates ALPN `h2`/`http/1.1` and falls back to the
  HTTP/1.1 transport when the server does not select `h2`. Request
  bodies are not streamed, so OCI registry PUTs stay on HTTP/1.1.
  Flow-control windows are 1 MiB per stream / 8 MiB per connection —
  the 256 KiB page/frame reads here fit in one window; a deliberately
  huge range read pays a WINDOW_UPDATE RTT per window. The fixture is
  loopback (no packet loss, no real WAN shaping, no TCP slow start),
  so this measures the transport's connection/multiplexing behaviour,
  not a wide-area network. In-process local HTTP/2 tests are
  `limnifs-core/tests/network_first_http2.rs` (multiplexed ranged
  GETs on one connection, response/header caps, truncated/reset
  bodies, reconnect, ALPN `h2`, HTTP/1.1 fallback, manifest-only
  prefetch on one connection).

```sh
cargo run --release -p limnifs-bench --features remote -- remote \
  --size-kib 3072 --iterations 11 --latency-ms 100
cargo run --release -p limnifs-bench --features remote -- remote \
  --size-kib 3072 --iterations 11 --latency-ms 0 --json
```

## OCI lazy-pull — TOC referrer and `.lim` artifacts (2027-01-01, #659)

`limnifs_core::oci` + `limni toc --oci-artifact [--layout DIR]` /
`limni push` / `limni pull` publish a `.lim` image as an **OCI
artifact** — no image conversion, no tar layer — with the lazy-pull TOC
attached as an **OCI 1.1 referrer** (`artifactType:
application/vnd.limnifs.toc.v1+json`, `subject` = the `.lim` image
manifest) and named by the `org.limnifs.toc.digest` / `.size` / `.name`
manifest annotations (the annotation/sidecar form). The registry client
covers Bearer/Basic/Docker-config/`LIMNI_REGISTRY_*` credentials,
optional SigV4 (`s3-auth`), blob dedup + `--mount-from`, the referrers
API with the `sha256-<hex>` tag fallback, retry on 429/5xx, and
fail-closed digest/size checks. Docs: `docs/oci-lazy-pull.md`.

**Workload.** The same `python` corpus tree as #561 (`Python-3.12.0`,
4,434 files, 99,829,285 B input) packed with the release `limni` built
from this branch (`--features http`), `limni limn <corpus-parent>
image.lim --profile balanced` (the profile documented for this
workload), 2027-01-01, macOS 14 arm64 shared dev host (loaded).

| quantity | bytes |
|---|---:|
| `.lim` manifest (inline metadata) | 822,597 |
| slab sidecar (`slab-0-9607f2a4.bin`, 105 drops) | 23,762,157 |
| **standalone image** | **24,584,754** |
| TOC blob (`toc.json`, 4,434 files, 105 drops, 1 slab) | 768,773 |
| `.lim` OCI image manifest (`artifactType` lim image) | 1,158 |
| TOC referrer manifest (`artifactType` TOC, `subject` = image manifest) | 886 |
| **OCI artifact total** (blobs + both manifests) | **25,355,571** |
| OCI layout total (`index.json` 565 + `oci-layout` 31 included) | 25,356,167 |

The OCI overhead over the standalone image is **770,817 B (+3.14%)**:
the TOC blob plus the two manifests (the referrers index adds 293 B at
push time). Root `1c5b19b8…5173b`; `limni verify --deep` clean (105
drops). Note: building *without* `--profile` (the `default_v0_1`
config: seekable drops + trained dictionaries) on this corpus produced
an image that failed its own `limni verify --deep` (9/2,485 drops:
seekable footer/trained-dictionary errors) — a pre-existing
writer/reader issue unrelated to #659, flagged separately; the image
measured here uses `--profile balanced`.

### Bytes on first file read and eager pull

Measured over the in-process OCI distribution mock registry
(`limni/tests/oci_cli.rs`, `oci_cli_lazy_pull_bench`: `limni push` →
`RegistryClient::pull_toc` → `RegistryClient::get_blob_range` →
`toc::read_file`, release build, served-byte counter in the mock;
first-file read = TOC blob + `.lim` manifest blob + OCI manifests /
referrers index + covering drop windows; every window is verified
against its `DropId`). Same-image manifest-only baseline from the #561
harness (`network_first.rs` `toc_corpus_bench`, manifest bytes in
memory, record-table page + page-rounded drop windows).

| file (size B, slices) | OCI lazy first-read B (requests) | marginal after TOC+manifests B | #561 TOC route B (requests) | manifest-only B (same image, + manifest) | eager `limni pull` B |
|---|---:|---:|---:|---:|---:|
| `/Python-3.12.0/Misc/svnmap.txt` (4,289,021, 39) | **6,346,633** (7, 2 ranges) | 4,752,926 | 4,752,926 (2) | 5,505,024 (+822,597 = 6,327,621) | 25,355,864 |
| `/Python-3.12.0/Parser/parser.c` (1,443,147, 7) | **2,861,788** (6, 1 range) | 1,268,081 | 1,268,081 (1) | 1,572,864 (+822,597 = 2,395,461) | 25,355,864 |
| `/Python-3.12.0/Tools/build/smelly.py` (5,022, 1) | **2,861,788** (6, 1 range) | 1,268,081 | 1,268,081 (1) | 1,572,864 (+822,597 = 2,395,461) | 25,355,864 |

- **Byte counts are exact; timing is loopback and single-run.** OCI
  lazy first-read is **4.0× smaller** than an eager pull for
  `svnmap.txt` (6.35 MB vs 25.36 MB) and **8.9× smaller** for
  `parser.c` / `smelly.py` (2.86 MB vs 25.36 MB); after the TOC blob
  and manifest blobs are cached (1,593,707 B = 768,773 TOC +
  822,597 `.lim` manifest + 2,337 manifests/referrers index), each
  later file pays only its covering drop windows — 5.3× / 20× smaller
  than eager.
- On this `balanced` image the drop windows come from shared solid-group
  drops (`parser.c` and `smelly.py` both map to the same 1,268,081 B
  drop; `svnmap.txt` spans two drops totalling 4,752,926 B). The OCI
  first-read for `svnmap.txt` is ~equal to the manifest-only route once
  the manifest fetch is counted (6,346,633 vs 6,327,621 B, +0.3%);
  for the small files it is +19.5% because the 768,773 B TOC blob is
  fetched on top of the 822,597 B manifest. After the TOC is cached the
  OCI route reads 19.4% fewer bytes than manifest-only (`parser.c` /
  `smelly.py`) and 13.7% fewer for `svnmap.txt`.
- **TTFR** (release build, localhost in-process mock registry, wall
  clock around `pull_toc` + `read_file`, single run): lazy first-file
  read **1,750 ms** (`svnmap.txt`, 7 requests), **833 ms**
  (`parser.c`, 6 requests), **1,127 ms** (`smelly.py`, 6 requests)
  versus **472 ms** for the eager pull of the whole 25.36 MB artifact
  (6 requests). On loopback the eager bulk transfer is faster in wall
  time; the lazy path trades bytes (4–9×) for 6 synchronous request
  round trips plus decode. Not a cold remote-registry TTFR.
- **Cache behaviour.** `limni pull` materializes the verified blobs on
  disk, so subsequent reads are local files with zero network bytes.
  A lazy client keeps the TOC + manifest blobs (~1.59 MB here) and the
  existing bounded drop/frame SIEVE caches (`ReadConfig`: 64 MiB /
  32 MiB) or the bounded persistent remote range cache (`--cache-dir`,
  `--cache-max-bytes` 256 MiB LRU; `cache_dir_serves_repeated_remote_cat_with_zero_requests`
  shows the repeat `cat --remote` makes zero requests). No unbounded
  node-level lazy cache is introduced, and this change adds no
  persistent cache for registry range reads (a repeated
  `get_blob_range` re-fetches unless the caller caches it).
- **Compared with #561's numbers** on the older image (35.6 MB, TOC
  1,264,390 B, 39 slices for `svnmap.txt`): that image predates #637
  solid-group `balanced` and the TOC-route rows there were drop-window
  only (1,737,463 / 148,803 / 1,979 B). The table above is a same-image
  comparison on the current engine.

### Competitor rows — not runnable on this host

zstd:chunked (containers/image + containers/storage), eStargz
(stargzify / ctr-remote), Nydus (nydusd / nydus-image) and SOCI
(soci-snapshotter) were **not measured**: none of those tools are
installed (`command -v nydusd nydus-image nerdctl ctr skopeo oras
stargzify soci-snapshotter` finds none), the Docker CLI is present but
no daemon is running (`~/.docker/run/docker.sock` absent), and the OCI
layer workload data of `docs/real-workloads.md` §1
(`python:3.12.{0,1,2}-slim-bookworm` layers) is not present locally.
This is the same limitation #561 recorded; no competitor numbers are
claimed for this workload.

Documented references only (from `docs/landscape-2027.md` §3.2 — NOT
measured on this host, different workloads and hardware, shown for
context): SOCI reports a 1.3 GB Python service pull 20 s → ~2.8 s
(Seekable OCI, arXiv 2607.06868) and ~55% completion reduction on a
30 GB TensorRT image; Nydus 350 s → 210 s (vLLM 8.3 GB) and 113 s →
17.9 s (PyTorch 3.6 GB) in a CNCF-HCM-2026 registry benchmark; eStargz
in a 2026 Kubernetes study Ready at 12–17 s then ~102–105 s on first
full read vs 72.4 s eager pull; and "The Lazy Pod That Lies" (arXiv
2608.19412) cold TTFR 16.9–17.6 s vs 24.5–573 s eager for 2–140 GB
with ~3.5× residual lazy-mount overhead.

**zstd:chunked compatibility.** Not emitted: `.lim` is not a tar layer.
The conversion path is the existing tar projection (`limni export-oci`
→ plain `application/vnd.oci.image.layer.v1.tar`, or `limni tar`)
handed to containers/image zstd:chunked compression (e.g.
Buildah/Podman) or an eStargz converter; those converters rewrite the
layer with tar-split/TOC metadata. Kubernetes Image Volumes (KEP-4639)
/ ModelPack can consume the `.lim` artifact read-only by its media
types and annotations (documented in `docs/oci-lazy-pull.md`); no
Kubernetes cluster was available to run an integration test.

## Deflate-aware archive frames — python ratio gap closed — 2027-01-01 (#658)

Issue #658 asks for bounded random access at archive ratio: on python
and gpt2, `archive` / `max-ratio-blocks` within **≤ 0.3 pp** of
`max-ratio` and a cold 8 KiB read at **≤ 50 ms CPU** (single thread),
`limni verify --deep` clean, and the default writer output unchanged.
The wave-1 change (previous section, 2026-12-31) framed text-class
groups with plain `brotli-lw` and met the gpt2 target (ratio −0.18 pp,
7.3 ms) but missed the bounded python trees by **+1.54 / +1.95 pp**:
`max-ratio`'s group winner on both bounded python trees is
`precomp-deflate` (0x36), which cannot be framed per frame because it
rejects frames without a transformable deflate stream, and on those
trees the gap is entirely the deflate-stream transform — the word/tag
transforms are a no-op there (`xml-xform` mono == `text-xform` mono ==
`xz` mono to within 0.001 pp on the py-rep group).

### Why the gap is deflate streams

The python tree embeds PNGs, zip/whl archives and gzip members. On the
bounded trees, `precomp-deflate`'s win is the decoded payload the
ratio codecs cannot see otherwise:

| group (plaintext B) | `precomp-deflate` mono (0x36) | `brotli-lw` mono | `xml-xform` mono | `xz` mono |
|---|---:|---:|---:|---:|
| py-rep (10,498,022; 1 PNG, 331,737 B IDAT -> 20.97 MB raster) | **1,774,113** | 1,904,488 | 1,907,089 | 1,907,076 |
| py-sub (11,470,731; 308 wheel streams, 1.03 MB deflate) | **3,249,085** | 3,553,426 | 3,537,221 | 3,537,208 |

The transform's win is also why a raw 4 MiB frame's `brotli-lw` size
does not match it: the 332 KB PNG's deflate bytes are opaque to
`brotli-lw` (the py-rep frame carrying it is 1,022,432 B) while the
decoded raster compresses to 114,012 B under `brotli-lw` (q11, WBITS
26; decode 16 ms for 21 MB). On the 32 MiB python group dumps
(probe, release build, max-ratio tunables) `precomp-deflate` mono is
the group winner too — python-00 6,332,313 B (18.8336%; prior recorded
`xml-xform` mono 6,840,793 B = 20.3459%), python-01 6,282,629 B
(18.6738%), python-02 4,169,737 B (15.3198%) — so the bounded-tree
gap is not a sampling artifact.

### What changed — codec `precomp-deflate-lw` (`0x3A`, `PDL1`)

A new archive frame codec: per frame, the `precomp-deflate` transform
(same ZIP/GZIP/PNG scanner and `PCD2` payload as 0x36) over a
`brotli-lw` inner stream, with a raw `brotli-lw` fallback.

- **Wire format `PDL1`:** magic `PDL1` (4 B) + mode u8 + `plaintext_len`
  u32 LE. Mode 0 = `brotli-lw` stream of the plaintext. Mode 1 = six
  u32 LE lengths (`head_len`, `raw_len`, `meta_len`, then their three
  compressed lengths) + three `brotli-lw` streams: `head` is the `PCD2`
  stream table + skeleton, `raw` the decoded deflate payload pool,
  `meta` the per-stream metadata pool. The decoder decompresses the
  regions and runs 0x36's payload decoder, so the transform is
  byte-exact and `DropId(plaintext)` is unchanged.
- **Region-split compression matters:** compressing the three regions
  as separate `brotli-lw` streams beats one stream over the whole
  payload — py-rep frame 0 880,398 B vs 887,589 B (−7,191 B), py-sub
  frame 0 1,067,591 B vs 1,078,205 B (−10,614 B).
- **Best-of guard:** when the transform fires the encoder also encodes
  plain `brotli-lw` and keeps the smaller (ties -> raw), so a stream
  that recompresses poorly (e.g. a photo PNG whose decoded raster is
  larger) can never make a frame bigger than the wave-1 `brotli-lw`
  frame. Deterministic.
- **Decode bound:** declared payload regions must sum to at most
  `8 × plaintext + 1 MiB`, capped at 256 MiB (a 4 MiB frame carrying
  the 63×-expanding PNG needs a 24.8 MiB payload = 5.9× the frame;
  the encoder's scanner keeps 0x36's anti-bomb 8× + 1 MiB raw budget).
- **Writer rule:** the adaptive text-class plan (`SeekablePolicy::
  adaptive_groups`, `solid_groups && v2`) now selects
  `CODEC_PRECOMP_DEFLATE_LW` with `seekable.frame_bytes` (4 MiB);
  weight-class groups stay `shuffle+zstd` (0x0E) in
  `binary_frame_bytes()` (2 MiB). No new public config field.
- `is_seekable_codec` includes `0x3A`; the `lmsk_frames` fuzz codec list
  adds it. `precomp-deflate` (0x36) is unchanged: its payload builder
  and decoder were refactored to share code but the 0x36 output is
  byte-identical (bounded py-rep max-ratio group 1,774,113 B, same as
  the pre-change probe).
- **Rejected alternatives (measured):**
  - *Unframed `precomp-deflate` group fallback (option a/d):* ratio
    = `max-ratio` exactly, but a cold 8 KiB read is the whole group —
    241.3 ms (py-rep) / 416.4 ms (py-sub) CPU, over the 50 ms budget.
  - *`precomp-deflate` xz-inner frames:* 4 MiB frame decode 165 ms
    (py-rep, xz 124 ms + rebuild 41 ms) / 218 ms (py-sub); py-rep total
    group 1,818,129 B = +0.40 pp (over budget), py-sub 3,282,903 B =
    +0.27 pp.
  - *`precomp-deflate-lw` without region split:* py-rep +0.335 pp
    (over the 0.3 pp budget by 3.8 KB); the region split brings it to
    +0.272 pp.
  - *`transform+brotli` composite for text only (option b):* the
    word/tag transform is a no-op on these groups (see table) and does
    not touch the deflate-stream gap (2.5–2.7 pp of the group).
  - *Larger text frames (option c):* 6 MiB brotli-lw frames save
    14,076 B on py-rep text (worst frame 35.2 ms) but py-sub's 4 MiB
    text frame already decodes in 47 ms CPU; a larger frame breaches
    the 50 ms budget. 8 MiB frames were already rejected in wave 1
    (46–53 ms). 2 MiB `xml-xform` frames (~43 ms) cost +0.6–0.7 pp on
    transform-friendly text and still cannot see deflate streams.
  - *`zstd` as the inner stream:* payload 1,020,855 B vs 887,589 B
    `brotli-lw` on py-rep frame 0 (decode 15 ms vs 36 ms); the +133 KB
    fails the ratio budget.
  - *`brotli-lw` over the PNG raster alone as its own frame:* the
    scanner's anti-bomb budget rejects a 332 KB block expanding 63×
    (needs ~2.5 MiB of frame plaintext), and the frame decode is
    still dominated by the transform rebuild.

### Bounded subset images end-to-end (2027-01-01)

`limnifs-bench framewrite <tree> --out img.lim --profile P` on the
wave-1 bounded trees (`/Users/mulgogi/src/limnifs/.scratch/658-random-access/bounded`),
then `limni verify --deep` and `limnifs-bench readbench --file <file>
--windows 8 --warm-windows 8` (release build, shared host, CPU column).

| tree (input B) | profile | image B | ratio | Δ vs max-ratio | create CPU | cold 8 KiB CPU | frames/window |
|---|---:|---:|---:|---:|---:|---:|---:|
| python 615-file stride sample (10,983,539) | `max-ratio` | 1,969,556 | 17.9319% | — | 17.56 s | 241.3 ms (`datetimetester.py`) | 0 |
| python 615-file stride sample | `archive` | 1,999,393 | 18.2035% | **+0.2717 pp** | 32.44 s | **26.0 ms** | 1.00 |
| python largest files (12,523,674) | `max-ratio` | 4,028,533 | 32.1673% | — | 26.84 s | 416.4 ms (`svnmap.txt`) | 0 |
| python largest files | `archive` | 4,046,241 | 32.3087% | **+0.1414 pp** | 34.38 s | **42.9 ms** | 1.00 |
| gpt2 8 MiB slice (8,388,608) | `max-ratio` | 7,182,693 | 85.6244% | — | 5.63 s | 674.3 ms | 0 |
| gpt2 8 MiB slice | `archive` | 7,167,301 | 85.4409% | **−0.1835 pp** | 0.34 s | **7.9 ms** | 1.25 |

Group drops: py-rep `max-ratio` 1,774,113 B (precomp-deflate) vs
`archive` 1,803,950 B (LMSK v2, 3 frames: frame 0 = 4,194,304 B of
text + the PNG, `precomp-deflate-lw` mode 1; frames 1–2 raw
`brotli-lw`); py-sub 3,249,085 B vs 3,266,793 B (frame 0 mode 1 with
308 transform streams); gpt2 7,181,408 B (`shuffle+xz`) vs 7,166,016 B
(`shuffle+zstd`, 2 MiB frames — unchanged from wave 1).

- **Ratio acceptance met on both bounded python trees** (+0.2717 pp
  and +0.1414 pp, ≤ 0.3 pp) and on gpt2 (−0.1835 pp).
- **Cold 8 KiB on the bounded-tree readbench files is ≤ 50 ms CPU**:
  26.0 ms (py-rep `Lib/test/datetimetester.py`, frame 1 text),
  42.9 ms (py-sub `Misc/svnmap.txt`, frames 1–2 text), 7.9 ms (gpt2) —
  vs 241–674 ms for the whole-group `max-ratio` path.
- **Latency limit — frames carrying a transformed deflate stream:**
  readbench on a file in the py-rep PNG frame (`Doc/library/base64.rst`,
  slice offset 507,886) measures **76.6 ms CPU** per cold 8 KiB window;
  a file in the py-sub wheel frame (`Doc/data/python3.12.abi` at
  offset 0) measures **158.6 ms CPU** (308 streams, 1.03 MB deflate,
  rebuild ~139 ms). These frames are the ones that buy the ratio
  parity; their cost is the `PCD2` byte-exact stream rebuild
  (`precomp_deflate_enc` zlib re-encoder, ~24 MB/s on source-like
  streams; the PNG raster rebuilds at ~512 MB/s but its frame also
  brotli-decodes the 21 MB raster). 256 KiB wheel sub-frames were
  measured for the follow-up: 29–44 ms decode and 726,732 B compressed
  (vs 1,067,591 B for the 4 MiB wheel frame's sections), i.e. a
  variable-frame writer that splits deflate-stream spans into
  ≤ 256 KiB frames is the route to a strict ≤ 50 ms bound everywhere;
  it needs its own encoder path and is not part of this change.
- `limni verify --deep`: **all content hashes match** on all six
  images (4 / 4 / 7 / 7 / 1 / 1 drops).
- Determinism: two `archive` framewrite runs of the py-rep tree
  produced byte-identical manifests (sha256 `a89ec53c…`) and slabs
  (`dc027191…`).
- Tests: `cargo test --release -p limnifs-core --lib precomp_deflate_lw`
  **3 passed** (raw-mode round-trip, transformed-mode round-trip with
  embedded gzip, corrupt headers); `-p limnifs-core --lib seekable`
  (includes `seekable_codec_classification` with 0x3A);
  `cargo test --release -p limnifs-write --test
  issue_658_adaptive_archive` **5 passed** (text-class frames are
  `precomp-deflate-lw` raw-mode brotli-lw; embedded-deflate frame
  transforms and beats raw `brotli-lw` by > 4 KB; weight-class frames
  `shuffle+zstd`; max-ratio-seekable frames xml-xform; policy/TOML;
  determinism; byte-exact round-trip; one-frame cold-window decode);
  `cargo test --release -p limnifs-write --test v1_freeze_pin`
  **1 passed**; `cargo fmt --all -- --check` clean; `cargo clippy` on
  `limnifs-core` and `limnifs-write` clean; `cargo check --workspace`
  clean. Old readers reject `0x3A` as an unsupported codec; only the
  opt-in `archive` profile emits it. Spec registry row for `0x3A`
  follows in the sibling spec repo (`registries/11-codec.md`).

### Limits

- The host remained heavily loaded (load average ~90 on 10 cores
  during the session); CPU times are the stable column, wall times
  are inflated. Whole-corpus python/gpt2 `framewrite` runs were not
  attempted; the bounded trees (10.98 MB / 12.52 MB / 8 MiB) and the
  32 MiB python dumps are the data reported, matching the wave-1
  methodology.
- The cold-window ≤ 50 ms bound holds for text-class frames and the
  measured bounded-tree files (26.0 / 42.9 ms) but not for frames
  carrying a large transformed deflate stream (76.6 / 158.6 ms); this
  is the documented trade for the python ratio parity and is bounded
  by the transform rebuild, not by cache state. The follow-up is
  variable frame sizing that splits deflate-stream spans into
  ≤ 256 KiB frames (measured 29–44 ms per 256 KiB wheel frame).
