# Reproducible workload: ML model distribution (Whisper-tiny in 4 serializations)

Four real serializations of OpenAI Whisper-tiny, distributed as a versioned set. The
question is how many bytes a model registry stores and a client downloads when the same
model arrives in a new container format. No customer is involved; every file is public and
pinned by SHA-256.

| | |
|---|---|
| Type | Reproducible workload |
| Adopter | n/a — reproducible workload |
| Published | 2027-01-01 |
| Measured | 2026-12-22 (source commit `96db0e86`), engine `limni` 0.3.89 + dedupe fix |
| Source | [docs/real-workloads.md](../../real-workloads.md) §3 (ML model distribution) |
| Machine | Apple M1 Max (10 cores), macOS 14.1.1, arm64, shared dev machine — load average **85.96** at run start |
| Profile | `balanced` (the fast tier) |
| Accounting | standalone = manifest + slabs + metadata sidecar; vault cumulative = vault slabs + metadata sidecars + index/WAL + thin manifests; tar = archive file |
| Iterations | extract median of 3 runs (warm cache); single-host, **timings informational**, byte counts exact |

## Workload

Four real serializations of OpenAI Whisper-tiny from
`https://huggingface.co/openai/whisper-tiny/resolve/main/`, all pinned by SHA-256 in
`benchmarks/real_workloads.py` (`MODEL_VARIANTS`):

| Variant | File | Bytes | SHA-256 |
|---|---|---:|---|
| v0 | `model.safetensors` | 151,061,672 | `7ebd0e69e78190ffe1438491fa05cc1f5c1aa3a4c4db3bc1723adbb551ea2395` |
| v1 | `pytorch_model.bin` | 151,095,027 | `9607f98a2b22d9e229ae43c52ecea79dcede9e0c5cfae67e8da6eda86d8aac1d` |
| v2 | `tf_model.h5` | 151,253,960 | `4144af98f9f31730fd565591248e046f56a6adbe1461d7306339769e09ec8ed0` |
| v3 | `flax_model.msgpack` | 151,048,591 | `a695f537d9f018eb43a9eb05bc22f4524351061bbf2890b2c01ac9b51b43ff4e` |

Logical input across the four variants: **576.46 MiB**.

## What was measured

| Variant | Input MiB | Unique plain new MiB | Standalone MiB | Vault new MiB | Vault cum MiB | tar+zstd full MiB | vault extract s | tar extract s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| v0 safetensors | 144.06 | 144.06 | 137.77 | 137.88 | 137.88 | 84.10 | 0.52 | 0.51 |
| v1 pytorch_model.bin | 144.10 | 8.06 | 137.78 | 7.90 | 145.78 | 84.11 | 0.82 | 0.30 |
| v2 tf_model.h5 | 144.25 | 65.60 | 137.75 | 63.93 | 209.72 | 84.14 | 0.85 | 0.47 |
| v3 flax_model.msgpack | 144.05 | 6.59 | 137.73 | 6.50 | 216.22 | 84.12 | 0.70 | 0.27 |
| **Total** | **576.46** | **224.32** | **551.03** | **216.22** | | **336.46** | | |

## Results

| Metric | LimniFS | Baseline | Delta |
|---|---:|---:|---:|
| Vault total (all 4 variants) | **216.22 MiB** (37.51% of 576.46 MiB logical) | 4 tar+zstd archives **336.46 MiB** | **35.7% less** |
| Vault vs 4 standalone `.lim` images | 216.22 MiB | **551.03 MiB** | **60.8% less** |
| Plaintext dedupe share | 224.32 MiB unique | 576.46 MiB logical | **61.09%** |
| Add `pytorch_model.bin` | 7.90 MiB | fresh archive 84.1 MiB | **91% less** |
| Add `flax_model.msgpack` | 6.50 MiB | fresh archive 84.12 MiB | **92% less** |
| Add `tf_model.h5` | 63.93 MiB | fresh archive 84.14 MiB | **24% less** |
| Canonical tensor stream (`ml-xform`, #560) | 151,053,665 B byte-identical across safetensors / PyTorch zip / HDF5 (167 tensors) | — | container round-trips are byte-exact |

`ml-xform` canonicalizes the representation (same tensor stream across containers) but drop
identity stays `BLAKE3(plaintext)` of the original container bytes, so the cross-serialization
dedupe above comes from content-defined chunking, not from canonicalization. See
[docs/ml-xform.md](../../ml-xform.md).

## Where LimniFS loses / limits hit

- **Extract is slower than tar+zstd** on these files: vault restore 0.52–0.85 s versus
  0.27–0.51 s for tar+zstd. A single large mostly-incompressible file pays per-drop
  decode/framing, and cross-variant dedupe does not reduce a single variant's decode work.
  The measured win is stored bytes and transfer, not extract time.
- **Standalone images are much larger than tar+zstd archives** under `balanced` (~137.7 MiB
  vs ~84.1 MiB per variant, ~85% of input): the fast tier stores model weights nearly raw. The
  ratio tier (`max-ratio`, with `shuffle+xz`) is the profile for weights — 77.45% on gpt2,
  43.01% on whisper-tiny, 85.11% on resnet50 (scorecard 2026-12-28) — at much higher create
  cost.
- **`tf_model.h5` shares less with the other containers** (63.93 MiB new vs 7.90 / 6.50 MiB):
  the serialization interleaves tensor data differently. The canonical stream (`ml-xform`)
  is the path to closing that; in 0.4.x it does not change drop identity.
- **Timings are single-host on a heavily loaded machine** (load average 85.96 at start);
  byte counts exact, timings informational.
- This is a reproducible workload, not a customer endorsement. Engine 0.3.89; re-measure on
  the current engine is the site evidence-refresh issue (`limnifs/limnifs.github.io#65`).

## Reproduction

```sh
cargo build --release -p limni --features tar,sparse-index,xattr
cargo build --release -p limnifs-bench
python3 benchmarks/real_workloads.py prepare   # downloads + verifies all pinned files
python3 benchmarks/real_workloads.py run
python3 benchmarks/real_workloads.py verify
```
