# Reproducible workload: OCI image layers (`python:3.12.x-slim-bookworm`)

A layered container-image workload: three successive public Python slim images, compared
between a LimniFS vault (one shared drop store, a thin manifest per version), per-version
standalone `.lim` images, tar+zstd snapshots, path-diff tar layers, and the published OCI
layer blobs. No customer is involved; every input is public and pinned.

| | |
|---|---|
| Type | Reproducible workload |
| Adopter | n/a — reproducible workload |
| Published | 2027-01-01 |
| Measured | 2026-12-22 (source commit `96db0e86`), engine `limni` 0.3.89 + dedupe fix |
| Source | [docs/real-workloads.md](../../real-workloads.md) §1 (OCI image layers) |
| Machine | Apple M1 Max (10 cores), macOS 14.1.1, arm64, shared dev machine — load average **85.96** at run start |
| Profile | `balanced` (the fast tier; ratio tiers store less) |
| Accounting | standalone = manifest + slabs + metadata sidecar; vault cumulative = vault slabs + metadata sidecars + index/WAL + all thin manifests; tar = archive file; OCI = published layer blob bytes |
| Iterations | extract median of 3 runs (warm cache); single-host, **timings informational**, byte counts exact |

## Workload

Three releases of the public `python:3.12.x-slim-bookworm` image for `linux/amd64` from Docker
Hub (`registry-1.docker.io`, repository `library/python`), pinned by platform manifest digest:

| Version | Platform manifest digest | Layers | Published layer blobs |
|---|---|---:|---:|
| python:3.12.0-slim-bookworm | `sha256:8e216a21…` | 5 | 44.98 MiB |
| python:3.12.1-slim-bookworm | `sha256:edae18c4…` | 5 | 45.39 MiB |
| python:3.12.2-slim-bookworm | `sha256:ac212230…` | 5 | 45.40 MiB |

Logical input across the three versions: **368.97 MiB**. Full digests and the per-layer sizes
are in the `workloads.json` written by `benchmarks/real_workloads.py prepare`; the pinned tags
are in `benchmarks/real_workloads.py`.

## What was measured

| Version | Input MiB | Unique plain MiB | Standalone MiB | Vault new MiB | Vault cum MiB | `write_layer` MiB | tar+zstd full MiB | tar diff layer MiB | OCI blobs MiB | Extract: vault s | layer s | tar full s | tar layered s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 3.12.0 | 122.90 | 117.60 | 51.04 | 51.12 | 51.12 | — | 38.93 | — | 44.98 | 0.89 | — | 2.60 | — |
| 3.12.1 | 122.98 | 23.15 | 51.08 | 10.58 | 61.70 | 10.57 | 38.96 | 7.94 | 45.39 | 0.74 | 0.68 | 2.81 | 2.94 |
| 3.12.2 | 123.09 | 19.75 | 51.19 | 10.01 | 71.70 | 14.48 | 39.01 | 8.01 | 45.40 | 0.91 | 0.68 | 2.87 | 2.24 |
| **Total** | **368.97** | **160.49** | **153.31** | **71.70** | | | **116.90** | | **135.76** | | | | |

Extract of every restore was verified against the source tree (path-for-path content digest
for LimniFS; regular-file content multiset for tar because bsdtar on macOS NFD-normalizes
non-ASCII names).

## Results

| Metric | LimniFS | Baseline | Delta |
|---|---:|---:|---:|
| 3-version vault total | **71.70 MiB** (19.43% of 368.97 MiB logical) | 3 tar+zstd snapshots **116.90 MiB** | **38.7% less** |
| 3-version vault vs standalone images | 71.70 MiB | 3 standalone `.lim` **153.31 MiB** | **53.2% less** |
| 3-version vault vs published OCI blobs | 71.70 MiB | **135.76 MiB** | **47.2% less** |
| Plaintext dedupe share (independent of compression) | 160.49 MiB unique | 368.97 MiB logical | **56.50%** |
| Update transfer, v1 / v2 | 10.58 / 10.01 MiB | full re-pull 45.39 / 45.40 MiB | **4.3× / 4.5× smaller** |
| Vault write_layer over v0 base, v1 / v2 | 10.57 / 14.48 MiB | — | — |
| Extract (vault restore) | 0.74–0.91 s | tar+zstd full 2.60–2.87 s | **≈3–4× faster** |
| Extract (layer chain) | 0.68 s | layered tar 2.24–2.94 s | — |

The vault breakdown: 68.66 MiB slabs, 2.95 MiB metadata sidecars, 0.10 MiB index/WAL, 576 B
thin manifests.

## Where LimniFS loses / limits hit

- **The path-based tar diff layer is smaller than the vault update bytes**: 7.94 / 8.01 MiB
  versus 10.58 / 10.01 MiB of vault new bytes. Per-file zstd-3 compresses small changed text
  files better than `balanced`'s 64 KiB chunks. The vault path's advantage is arbitrary
  snapshot retrieval from one store without path diffing, not the smallest possible delta.
- **Published OCI layer blobs are smaller per version than a standalone image of that
  version** (44.98/45.39/45.40 vs 51.04/51.08/51.19 MiB, `balanced` profile) — the fast tier
  trades ratio for create speed; the ratio tiers (`max-ratio`, `archive`) store less at
  higher create cost.
- **Timings are single-host on a heavily loaded machine** (load average 85.96 at start);
  use them for relative shape, not absolute throughput.
- This is a reproducible workload, not a customer endorsement. Engine 0.3.89; a re-run on
  the current engine is the site evidence-refresh issue (`limnifs/limnifs.github.io#65`).

## Reproduction

```sh
cargo build --release -p limni --features tar,sparse-index,xattr
cargo build --release -p limnifs-bench
python3 benchmarks/real_workloads.py prepare   # downloads + verifies all pinned inputs
python3 benchmarks/real_workloads.py run
python3 benchmarks/real_workloads.py verify
```

The harness command:

```sh
limnifs-bench realworkloads \
  --data .scratch/real-workloads/data --work .scratch/real-workloads/work \
  --out  .scratch/real-workloads/out --extract-iters 3 --profile balanced
```
