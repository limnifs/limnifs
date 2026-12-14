# fmt2 research spikes — go/no-go report (#322)

Time-boxed research spikes feeding limnium/limnium#11–#14. Run with:

```sh
cargo run --release -p limnifs-bench -- spikes
```

Every spike **round-trips or asserts correctness before reporting** —
these numbers come from working prototypes, not sketches. None of this
changes the v1 wire format; each go/no-go below is an owner decision.

Environment: Apple M-series laptop, release build, single run
(informational — the perf gates in `readperf`/`createperf` are the
enforced numbers).

## Spike 1 — VectorCDC (RAM hashless chunker) vs FastCDC

32 MiB synthetic corpus, 64 × 100-byte insertions (edit-resilience probe):

| Chunker | Throughput | Avg chunk | Dedup after 64 edits |
|---|---:|---:|---:|
| FastCDC (4×-unrolled gear, production) | 2.08 GB/s | 15,349 B | **94.14%** |
| RAM (hashless, 16-byte window max) | **23.89 GB/s** | 12,543 B | 58.54% |

- **Speed: GO-candidate.** 11.5× faster than the gear loop on this
  host (SIMD-friendly 16-byte max blocks; a `core::arch` port should
  hold this on SSE2/NEON).
- **Dedup: NO-GO as a drop-in.** −35.6 pp dedup on the edit probe —
  a hashless max-cut boundary is far more position-sensitive than gear
  hashing, so edits shift many downstream boundaries.
- **Verdict: conditional.** Worth pursuing ONLY behind a per-image
  chunker descriptor (fmt2) for write-hot/space-cold profiles where
  create throughput dominates and edit-heavy incremental streams are
  not the workload. NOT a default; the dedup regression is decisive
  for backup use.

## Spike 2 — Absolute-offset LZ (bounded dependency depth)

4 MiB synthetic code/log text; token stream with ABSOLUTE match
offsets and encoder-bounded depth ≤ 4; random reads decode by chasing
at most `depth` source spans:

| Layout | Size | vs monolithic | 32×(4K+16K) random reads |
|---|---:|---:|---:|
| Monolithic ZSTD | 107,945 B (2.57%) | — | (not random-accessible) |
| LMSK 256 KiB frames (production seekable) | 119,073 B (2.84%) | +10.3% | 31.8 ms (decodes a 256 KiB frame/read) |
| Abs-LZ depth≤4 | 2,884,622 B (68.8%) | +2572% | 147.4 ms; bytes touched = exactly 4K/16K |

- **Read granularity: GO.** A 4 KiB window touches exactly 4,096 bytes
  (vs 262,144 for LMSK) — the random-access amplification problem is
  genuinely solved by the layout.
- **Ratio: NO-GO with this prototype's entropy stage.** The naive
  token-stream wire format (7 bytes/match + ZSTD over tokens) loses
  25× vs monolithic. The paper's 1.63% overhead depends on an
  integrated range coder with context modeling — a much larger build.
- **Verdict: park.** Revisit only with a bit-level range coder budget
  (est. 3–4 weeks) AND a workload where 256 KiB-frame amplification
  is measured to matter (today's gates say it doesn't: 13 GB/s warm,
  98× cold-window win already shipped).

## Spike 3 — OpenZL-style typed transform graph (CSV delta+transpose)

100k-row synthetic telemetry CSV (4 i64 columns):

| Codec | Size | Ratio | enc | dec |
|---|---:|---:|---:|---:|
| Flat ZSTD | 720,113 B | 18.52% | 21.9 ms | — |
| Flat Brotli | 968,524 B | 24.90% | 21.8 ms | — |
| **Delta + byte-transpose + ZSTD** | **559 B** | **0.014%** | 17.4 ms | 21.4 ms |

- **Ratio: GO.** 1,288× smaller than flat ZSTD on this class — by far
  the largest single ratio win measured in any spike. The transform is
  a self-describing DAG (`parse → per-column delta → lane transpose →
  ZSTD`) that round-trips byte-exact.
- **Cost:** a typed parser per shape (CSV schemas, FITS tables) plus a
  small universal-decoder budget. Decode throughput is fine (21 ms for
  3.9 MB).
- **Verdict: GO to prototype** behind a classifier (numeric CSV/TSV
  detection) as an opt-in transform codec. This is the strongest
  fmt2 candidate on the board.

## Spike 4 — Neural cold-text codec feasibility

Ceiling baseline (2 MiB text, Brotli q11): **0.234 bits/byte**,
decode 1,202 MB/s.

- A 6–15M-param transformer must beat 0.164 bpb (−30%) to matter.
  Published Hutter-record-class models plausibly reach this on text,
  but at ~4–8 KB/s CPU (est.) or ~80 KB/s (Metal, est.) decode.
- **Verdict: cold-tier-only GO for a time-boxed candle prototype.**
  Strictly opt-in (`nn` feature), never on the default path, with a
  KV-cache checkpoint per 64 KiB frame so seek costs stay bounded.
  Kill criteria: < 15% ratio win vs Brotli q11 on held-out text at
  ≥ 30 KB/s Metal decode.

## Summary

| Spike | Verdict | Next |
|---|---|---|
| VectorCDC (RAM) | conditional | chunker descriptor (fmt2) only for write-hot profiles |
| Absolute-offset LZ | park | needs range-coder budget + measured 256 KiB-amplification pain |
| Transform graphs | **GO** | typed CSV/TSV transform codec prototype (opt-in) |
| Neural cold-text | cold-tier GO | candle prototype behind `nn` feature with kill criteria |

## ao-lz: fine random access via independent 16 KiB LZ units (PARKED, 2026-12-15)

Design: fixed 16 KiB units, each independently decodable; greedy
hash-chain LZ77 (matches confined to the unit, 4-byte min, 16 KiB
window) with a flag-group token stream entropy-coded by a from-scratch
adaptive order-0 range coder (canonical LZMA-style carryless
formulation). Container `AOL1` (magic, unit size, per-unit compressed
lengths); the unit covering offset x is x/unit_size — no offset table.
Reference implementation: `limnifs-core::codec::{ao_range, ao_lz}` —
correct, deterministic, round-trip-tested.

Gate: within 5% of zstd-Fast 256 KiB frames (the shipped seekable
container's entropy stage) at 16× finer granularity. Measured:

| input | zstd-256K frames | ao-lz-16K | delta |
|---|---:|---:|---:|
| snprintf.c (28 KB C) | 33.71% | 41.49% | +23.1% |
| basic_functions.c (64 KB C) | 28.59% | 37.07% | +29.7% |
| csv-synthetic (8 MB slice) | 14.32% | 29.02% | +102.7% |
| wav-synthetic (8 MB slice) | 1.69% | 31.27% | +1748.7% |

Verdict: **PARKED**. Closing the gap requires optimal parsing,
context-modeled literal/match coding and match-model statistics —
LZMA/zstd-class engineering with an uncertain endpoint against mature
competitors. The 2025 research this spike targeted (absolute-offset LZ
with a substitution-monoid decode, arXiv 2609.16731) achieves its
1.63% overhead with exactly that machinery; revisit only with budget
for a full entropy-stage build. Codec id `0x26` stays reserved but
unregistered.
