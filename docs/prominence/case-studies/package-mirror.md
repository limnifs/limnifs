# Reproducible workload: package mirror (30 crates.io crates, 3 snapshots)

A versioned package-mirror workload: 30 real crates.io crates unpacked into three successive
mirror snapshots, where 29 crates version-bump between snapshots and the rest carry over.
The numbers that decide a mirror format are stored bytes across snapshots and the bytes
transferred per update. No customer is involved.

| | |
|---|---|
| Type | Reproducible workload |
| Adopter | n/a — reproducible workload |
| Published | 2027-01-01 |
| Measured | 2026-12-22 (source commit `96db0e86`), engine `limni` 0.3.89 + dedupe fix |
| Source | [docs/real-workloads.md](../../real-workloads.md) §2 (Package mirror) |
| Machine | Apple M1 Max (10 cores), macOS 14.1.1, arm64, shared dev machine — load average **85.96** at run start |
| Profile | `balanced` (the fast tier) |
| Accounting | LimniFS = manifest + slabs + metadata sidecar (standalone) / vault slabs + sidecars + index/WAL + thin manifests (vault cumulative); tar = archive file |
| Iterations | extract median of 3 runs (warm cache); single-host, **timings informational**, byte counts exact |

## Workload

30 crates.io crates, unpacked from their `.crate` archives into three mirror snapshots
(`<crate>/…` plus an `index.json`), all 59 `.crate` archives pinned by SHA-256 in
`benchmarks/real_workloads.py` (`CRATE_SHA`, 10.35 MB). Snapshot v0 holds the older release
of every crate; v1 bumps **19** crates to real newer releases; v2 bumps **10** more.

Crate set: aho-corasick, base64, bitflags, bytes, cc, clap_builder, flate2, getrandom,
hashbrown, indexmap, libc, memchr, nix, once_cell, proc-macro2, quote, rand, rayon, regex,
rustix, semver, serde, serde_json, sha2, smallvec, syn, thiserror, tokio, walkdir, tempfile.

## What was measured

| Snapshot | Input MiB | Unique plain new MiB | Standalone MiB | Vault new MiB | Vault cum MiB | Changed raw MiB | tar diff layer MiB | tar+zstd full MiB | vault extract s | tar extract s | layered tar s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| v0 | 25.50 | 25.27 | 7.58 | 7.62 | 7.62 | — | — | 4.56 | 0.31 | 0.63 | — |
| v1 (+19) | 25.96 | 8.63 | 7.70 | 3.15 | 10.77 | 9.19 | 1.68 | 4.66 | 0.31 | 0.53 | 0.65 |
| v2 (+10) | 26.05 | 3.15 | 7.73 | 1.48 | 12.25 | 3.83 | 0.78 | 4.67 | 0.31 | 0.56 | 0.78 |
| **Total** | **77.51** | **37.06** | **23.01** | **12.25** | | | | **13.89** | | | |

## Results

| Metric | LimniFS | Baseline | Delta |
|---|---:|---:|---:|
| Vault total (all 3 snapshots) | **12.25 MiB** (15.81% of 77.51 MiB logical) | 3 tar+zstd snapshots **13.89 MiB** | **11.8% less** |
| Vault vs 3 standalone images | 12.25 MiB | **23.01 MiB** | **46.8% less** |
| Plaintext dedupe share | 37.06 MiB unique | 77.51 MiB logical | **52.19%** |
| Update transfer v1 / v2 | 3.15 / 1.48 MiB | changed files 9.19 / 3.83 MiB | **66% / 61% less** |
| Extract (vault restore) | 0.31 s | full tar 0.53–0.63 s; layered tar 0.65–0.78 s | **≈2× faster** |

Vault breakdown: 10.57 MiB slabs, 1.63 MiB thin manifests (inline metadata), 58 KiB index/WAL.

## Where LimniFS loses / limits hit

- **A path-based tar diff layer compresses smaller than the vault update bytes**: 1.68 / 0.78
  MiB versus 3.15 / 1.48 MiB. `balanced`'s per-chunk window is smaller than a whole-stream
  zstd-3 and the changed files are small. The vault path also handles arbitrary snapshot
  retrieval without path diffing; the ratio-tier profiles close the ratio gap at higher
  create cost.
- **Standalone images are larger than a tar+zstd archive of the same snapshot** under
  `balanced` (7.58–7.73 vs 4.56–4.67 MiB): the fast tier is a speed/ratio trade; the win is
  the cross-version vault, not single-snapshot ratio.
- **Timings are single-host on a heavily loaded machine** (load average 85.96 at start);
  byte counts exact, timings informational.
- This is a reproducible workload, not a customer endorsement. Engine 0.3.89; re-measure on
  the current engine is the site evidence-refresh issue (`limnifs/limnifs.github.io#65`).

## Reproduction

```sh
cargo build --release -p limni --features tar,sparse-index,xattr
cargo build --release -p limnifs-bench
python3 benchmarks/real_workloads.py prepare   # downloads + verifies all pinned .crate files
python3 benchmarks/real_workloads.py run
python3 benchmarks/real_workloads.py verify
```
