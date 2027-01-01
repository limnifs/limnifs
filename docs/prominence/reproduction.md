# Independent reproduction guide

This guide is for a second person or machine re-running the LimniFS benchmark record from
scratch. It covers the harness, the exact commands, the expected outputs and a verification
checklist. Nothing here needs credentials or test data you cannot fetch: every dataset is
public and pinned.

**Status:** the commands below have been exercised in this repository (unit tests, dashboard
drift check, `--dry-run`, and the dated scorecard runs recorded in
[docs/benchmark-scorecard.md](../benchmark-scorecard.md)). An independent second-verifier
run was recorded on 2027-01-01 on a fresh clone of the wave-3 tree (commit `528f2b36`,
workspace 0.4.18) — see the [independent reproduction record](#5-independent-reproduction-record)
at the end for results, schema/ratio comparisons and the follow-up it found (#680).

## What is being reproduced

1. The raw `limnifs-bench` scorecard runs under
   [`benchmarks/scorecard/`](../../benchmarks/scorecard/): per dataset, per format (five built-in
   LimniFS profiles + the external formats `erofs`, `squashfs`, `tar+zstd`, `dwarfs`,
   `squashfs-zstd15`, `tar+xz`), per operation (`create`, `verify`, `extract`, `extract_one`),
   with exact bytes, ratios, wall/CPU time and peak RSS.
2. The strong-competitor matrix from
   [`benchmarks/competitor_matrix.py`](../../benchmarks/competitor_matrix.py): the same
   `tar cf -` stream piped through `xz -9e`, `7z -mx9`, `zstd --ultra -22 --long=31`,
   `brotli -q 11 --large_window=30` and optionally `zpaq -m5`; compressed bytes counted
   without storing the archive.
3. The rendered dashboard and the canonical matrix page, regenerated from that JSON.

## 1. Prerequisites

- Linux or macOS with enough disk for the corpora you choose. The scorecard catalog:
  14 synthetic/source/model datasets (`php`, `python`, `linux`, `gpt2`, `whisper-tiny`,
  `resnet50`, `taxi-csv`, `csv-synthetic`, `fits-synthetic`, `wav-synthetic`, `tiny-files`,
  `zeros`, `random`, `repetitive`) plus `silesia` and `enwik9` for the classic-corpus runs.
  `--quick` is the small smoke subset; `--all` is the full catalog (downloads ~1.5 GB of
  pinned archives on first run; the linux tree needs room for work images).
- Rust toolchain with the workspace MSRV (1.85). Build from the repository root.
- Python 3 for the benchmark scripts (standard library only).
- Competitor tools on `PATH` if you want their rows (missing tools are skipped and reported as
  `n/a`; the LimniFS rows always run):
  - scorecard formats: `mksquashfs`/`unsquashfs`, `mkfs.erofs`/`fsck.erofs`,
    `mkdwarfs`/`dwarfsextract`, `tar` + `xz`, `tar` + `zstd`
  - strong matrix: `xz` (5.8.4 in the record), `7z` (17.05; the script invokes `7z`, not
    `7zz`), `zstd` (1.6.0), `brotli` (1.2.1), `zpaq` (optional — not installed in the
    recorded run)

## 2. Exact commands

The scripted path echoes each command as it runs. It executes steps 1–4 and the dashboard
`--check` below; the unit tests (step 5) are run separately as part of the checklist:

```sh
bash benchmarks/run_it_yourself.sh --dry-run   # review the commands, runs nothing
bash benchmarks/run_it_yourself.sh             # build + run + rebuild the dashboard
```

What it executes, step by step:

```sh
# 1. build the harness and the CLI (shipped feature set)
cargo build --release -p limnifs-bench -p limni --features limni/tar,limni/sparse-index,limni/xattr

# 2. the raw scorecard (the command behind the dated runs)
cargo run --release -p limnifs-bench -- run --all --iterations 1 \
    --profile max-speed,balanced,max-ratio-fast,max-ratio,competitive
#    smaller scope: --datasets php,python   or   --quick

# 3. the strong-competitor matrix on corpus directories
#    (the harness caches datasets under .scratch/bench-datasets/<name>)
python3 benchmarks/competitor_matrix.py .scratch/bench-datasets/php .scratch/bench-datasets/python \
    --json .scratch/matrix-fresh/competitor-matrix-$(date +%F).json

# 4. rebuild the dashboard from the committed runs + the fresh raw results
python3 benchmarks/build_dashboard.py \
    --scorecard-dir benchmarks/scorecard \
    --scorecard-dir benchmarks/results \
    --out-dir .scratch/dashboard-out

# 5. confirm the committed artifacts still match a fresh build of the committed inputs
python3 benchmarks/build_dashboard.py --check

# then, separately (verification checklist):
python3 -m unittest discover -s benchmarks/tests -p "test_*.py"
```

The raw run writes `benchmarks/results/bench_<epoch>.json` and `.md` after every dataset (a
stalled run keeps everything measured so far). To roll a fresh raw run into the committed
record, copy the JSON to `benchmarks/scorecard/` and re-run `python3 benchmarks/build_dashboard.py`;
to roll in a fresh matrix, copy its JSON under `benchmarks/matrix/`. Nothing in the builder
writes into the raw directory by itself.

## 3. What to expect

- **Ratios and byte counts are exact and reproducible** for a given engine, corpus and
  profile — with one caveat found by the 2027-01-01 verifier: synthetic dataset trees whose
  file mtimes are generated from the current wall clock vary by ~0.5 KB between runs on
  `tiny-files` (metadata blob); two fresh trees measured the same ratio (54.5367%) while
  the committed 0.3.64 baseline is 46.0802% (engine drift; tracked in limnifs/limnifs#680).
  On a different machine, the same engine and pinned corpus should produce the same image
  bytes; if they do not, record the engine/commit and corpus difference.
- **Timings are single-host and informational.** The recorded runs were single-shot on a
  shared Apple Silicon machine with load varying from ~30 to ~230; wall time is not a timing
  authority. The CI perf gates (`readperf`, `createperf`) are the timing checks. Compare
  your numbers as relative shape, not absolute throughput.
- **Runtime:** a `--quick` balanced run with every competitor tool installed (including
  `mkdwarfs` on `csv-synthetic`) took 9m38s on the shared host; the release build took
  5m59s. If `cargo run` blocks on the shared `~/.cargo/.package-cache` lock, run the built
  `./target/release/limnifs-bench` directly with the same arguments.
- **A missing competitor is not a failure**: `limnifs-bench` skips a format whose tools are
  absent; `competitor_matrix.py` prints `n/a` for an uninstalled tool. The dashboard records
  `n/a` and `installed: false` rather than a number.
- **Exact flags and versions** for every format are in
  [benchmark-dashboard.md](benchmark-dashboard.md) §Formats, flags and versions and in
  [competitor-matrix.md](competitor-matrix.md). If your tool version differs, record the
  difference — the recorded versions are `xz 5.8.4`, `7z 17.05`, `zstd 1.6.0`,
  `brotli 1.2.1`, `erofs-utils 1.9.4`; the 2027-01-01 verifier host also reported
  `mksquashfs 4.7.5`, `mkdwarfs 0.15.6` and bsdtar/libarchive 3.5.3.
- **Expected dashboard shape**: the raw scorecard JSON has top-level keys `date`,
  `platform`, `iterations`, `results` and no `schema` field; the raw matrix JSON has
  `platform`, `tools`, `rows`. The generated dashboard outputs carry the schema identifiers
  (`benchmark-summary.json` → `limnifs-benchmark-summary/v1`; competitor matrix →
  `limnifs-competitor-matrix/v1`). `--check` exits 0 when the committed files match a fresh
  build; the unit tests pass (9 tests at the time of writing).

## 4. Independent-reproduction checklist (second person/machine)

Record one line per item with the date, machine, tool versions and a link to your output:

- [x] `bash benchmarks/run_it_yourself.sh --dry-run` exits 0 and the printed commands match
      this guide. (2027-01-01; guide's unittest step is not printed by the script — noted
      above and run separately.)
- [x] `python3 -m unittest discover -s benchmarks/tests -p "test_*.py"` passes. (9 tests,
      2027-01-01.)
- [x] `python3 benchmarks/build_dashboard.py --check` exits 0 on a fresh clone. (8 files up
      to date, 2027-01-01.)
- [x] `limnifs-bench run --quick --iterations 1 --profile ...` produces a JSON whose schema
      matches `benchmarks/scorecard/2026-12-14-macos-arm64.json` and whose LimniFS ratios
      agree with the committed baseline for the same engine/corpus. (Schema identical; six
      of seven balanced ratios match/improve the latest documented values; `tiny-files`
      54.5367% vs 46.0989% documented — filed as limnifs/limnifs#680.)
- [ ] A full or `--datasets php,python` run reproduces the LimniFS ratio column for the
      `max-ratio` profile within the engine's own reproducibility (byte-identical output) or
      documents the engine/commit difference. (Not run in the bounded 2027-01-01 quick
      reproduction; requires the full corpus/time budget.)
- [x] `competitor_matrix.py` on the same corpora reproduces the recorded tool rows (or
      records the different tool versions). (Small 739,660 B corpus; tools present except
      optional `zpaq` reported `n/a`; xz 5.8.4, 7z 17.05, zstd 1.6.0, brotli 1.2.1 match.)
- [ ] Your run's JSON is published (or linked) with the engine version, host, load and exact
      flags — then add a row to [docs/prominence/benchmark-dashboard.md](benchmark-dashboard.md)
      by adding the raw file and rebuilding, not by editing numbers. (Not done: the
      2027-01-01 quick run was a bounded verification on a heavily loaded shared host, not a
      published scorecard row.)

## 5. Independent reproduction record

- **Date:** 2027-01-01 (quick run 04:58–05:08 UTC).
- **Verifier:** independent second agent, fresh clone of
  `feat/wave-2027-3-final` at commit `528f2b36` (workspace 0.4.18), no edits to the
  repository.
- **Host:** macOS 14.1.1 (Darwin 23.1.0), Apple M1 Max arm64 (10 cores, 64 GiB), shared
  host with load average 119–190 during the run.
- **Tools:** rustc/cargo 1.98.0, Python 3.10.5, xz 5.8.4, 7z 17.05, zstd 1.6.0,
  brotli 1.2.1, mksquashfs 4.7.5, mkfs.erofs 1.9.4, mkdwarfs 0.15.6, zpaq absent.
- **Results:** checklist items 1–4 and 6 passed; the fresh quick run produced 105 rows over
  the 7 synthetic datasets with all six external formats and schema identical to the
  committed baseline. Balanced create ratios versus the latest documented 2026-12-22 values:
  fits 25.339% (25.343%), wav 1.703% (1.719%), csv 0.031% (0.074%), zeros 0.0015% (0.0024%),
  random 100.171% (100.173%), repetitive 0.0034% (0.0519%), tiny-files 54.537% (46.099% —
  the exception, tracked in limnifs/limnifs#680). The full-corpus `max-ratio` run and
  publishing a scorecard row were not performed in the bounded verification.

When the checklist is complete, note the verifier, date and machine in this file (or in the
issue) so the dashboard can carry an independent confirmation.
