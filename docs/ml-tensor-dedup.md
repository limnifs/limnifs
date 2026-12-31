# `ml-tensor-dedup` — tensor-level ML dedup and delta (codec `0x39`, #656)

[`ml-xform`](ml-xform.md) (`0x35`) canonicalises a model container but
keeps the drop identity as `BLAKE3(original container bytes)`, so two
fine-tune siblings or two quantisations of one base store different
bytes even where their tensors are identical or nearly identical. This
page describes the additive, opt-in **tensor-level** path:

- model containers are split into **per-tensor content-addressed
  drops** (each segment's own stored bytes, one drop per tensor segment
  or literal segment), so identical tensors dedupe by `DropId` across
  files, snapshots, layers and vaults with the existing base-hit
  (`CODEC_REFERENCED`) machinery;
- changed tensors are encoded against the base snapshot's tensor drop as
  **`ml-tensor-delta`** (`0x39`, container `MTD1`) drops: byte-wise XOR,
  float-dtype conversion residual, or a **quantization-aware** residual
  for GGML block-quantised targets;
- literal segments (container headers) use the same codec's byte-XOR
  mode against the base file's literal segment.

The default writer never emits `0x39` drops; `v1_freeze_pin` and every
built-in profile are untouched. Old readers report `0x39` as an
unsupported codec (fail-closed). Spec: limnifs/spec PR
[#60](https://github.com/limnifs/spec/pull/60) (`bit-level/63`).

## Opt-in surface

Library (additive — no existing signature or `WriteConfig` field
changed, so the 0.4.x API stays compatible):

| Function | Base for delta |
|---|---|
| `limnifs_write::write_directory_with_ml_tensor_dedup(root, config, profile_name)` | none (dedup only) |
| `limnifs_write::write_layer_with_ml_tensor_dedup(base_image, root, config, profile_name)` | `base_image`'s same-path file |
| `limnifs_write::commit_vault_snapshot_with_ml_tensor_dedup(vault, root, prev_manifest, config)` | previous snapshot's same-path file |

CLI: `limni limn --ml-tensor …` and `limni layer --ml-tensor …`
(`limni verify --deep --base <base.lim> <layer.lim>` verifies layered
images whose delta drops reference base tensors).

Codec registration: `CODEC_ML_TENSOR_DELTA = 0x39`, name
`"ml-tensor-delta"`, in `CodecRegistry::default` and the writer's name
map. The codec is base-referenced: a bare `compress`/`decompress` on
`0x39` returns `UnsupportedFeature`; the real entry points are the
writer's encode helpers and `codec::decompress_with_base`.

## Writer: per-tensor drops

`limnifs_core::codec::transform_ml::tensor::file_segments(data)` parses
a container into a file-order segment list (literal byte ranges and
tensor descriptors: name, canonical shape, `TensorType`, layout,
extent) without copying tensor payloads:

- `safetensors`, PyTorch zip, HDF5: the existing `ml-xform` parsers
  (zero-copy after the #656 refactor; HDF5 `kernel` tensors keep their
  axis-reversed canonical payload out-of-line);
- **GGUF** (versions 2 and 3): header, key/value metadata (skipped
  generically, `general.alignment` honoured), tensor infos
  (`ne` dims reversed to canonical row-major shape, `ggml_type` id,
  data offset), 32-byte aligned data section. Plain GGML element types
  (F32/F16/BF16/F64/I8/I16/I32/I64) normalise to the standard dtype
  codes; quantised types stay `Ggml(id)` with the block layout table
  from `ggml.h`. Unknown types / bad extents / overlaps reject the
  container (normal chunking fallback). GGUF is **not** added to
  `ml-xform`'s `recognize`/`parse_container`, so default output is
  unchanged.

When the flag is on, `process_file` runs this path before the
categorizer/chunking pipeline. Each segment becomes one drop:

- plaintext = the segment's own stored bytes (the file's bytes for that
  range), so the file's slice map is one `whole_drop` slice per segment
  in file order — the reader and slice model are unchanged;
- if the drop id is in the write's base set (base image drops for
  `write_layer`, the vault registry for vault snapshots), the segment
  is emitted as a `CODEC_REFERENCED` hit (zero slab bytes; the slice
  references the base drop);
- otherwise a delta drop is attempted (below) and compared with a
  plain drop compressed through the profile's tournament (tensor drops
  use the weight-class xz tunables `pb=2`, default dictionary — the
  same override max-ratio's solid-group weight path uses); the smaller
  representation wins. A delta already under 1/8 of the raw segment is
  taken without running the tournament (CPU bound: delta snapshots do
  not compress every changed tensor in full only to lose the size
  comparison). When the tournament cannot shrink a segment it stores
  it (`CODEC_STORE`), exactly like the chunk path;
- files whose segments exceed the reader's default drop ceiling
  (`DEFAULT_DROP_MAX_PLAINTEXT_BYTES`, 128 MiB) or that do not parse
  fall through to the existing path unchanged (categorizer `ml-xform`
  for ≤ 64 MiB containers, else FastCDC chunking).

Tensor-path drops never join a solid group (in-memory marker), so a
tensor's decode unit stays that one drop. The literal/delta choice is
deterministic: the same tree + config + base produces byte-identical
manifests and slabs.

### Base selection and resolution

The base file is the **same relative path in the base snapshot**:

- `write_layer_*`: opened from `base_image` with `ImageReader` (base
  files decoded from the base image's slabs);
- `commit_vault_snapshot_*`: read from the previous snapshot's thin
  manifest through `VaultSlabSource` (dictionaries installed, vault
  slabs decoded);
- a standalone directory write has no base → no delta drops.

A base tensor is usable only when its drop (`BLAKE3(base stored
bytes)`) is present in the write's base set — i.e. the base snapshot
was itself written by the tensor path. Tensors are matched by canonical
name; a duplicate name in either file disables delta for that name.
Literal segments are matched by literal ordinal with equal length.

At decode the base drop id lives in the `MTD1` payload. The reader
resolves it through:

- its own store first (`SlabStore::plaintext_for`), which covers
  standalone images and base snapshots;
- a cross-slab resolver installed by `VaultSlabSource` (any vault slab)
  and by the CLI's layer read chain (`attach_chain_base_resolvers`:
  store `i` resolves from itself, then the later `--base` images);
- `limni verify --deep --base` builds the same chain for deep checks.

Base-decoding is bounded by a 64-hop depth guard (delta chains across
successive vault snapshots), the base plaintext is verified against
`BLAKE3(base) == base_drop_id` before use, and any failure fails closed
(`Corrupt`).

## Delta representation (`MTD1`, codec `0x39`)

```text
magic "MTD1" (4 B)
u8 mode (0 = tensor delta, 1 = byte XOR)
u32 plaintext_len (target drop plaintext length, LE)
u32 payload_len   (transformed payload length, LE)
xz stream of the payload (xz level: the profile's level, or 1 — the
fast lazy parser — when the profile leaves xz at its default 0)
```

Both modes carry `base_drop_id: [u8; 32]` first. All residuals are
computed in **canonical** tensor order; the decoder applies the target
layout (axis reversal for HDF5 `kernel` tensors) last, so a
cross-container base (e.g. safetensors base vs HDF5 target of the same
weights) yields a zero residual.

| Op | Applicable | Residual |
|---|---|---|
| `0` XOR | same dtype + shape | `target_canonical XOR base_canonical`, byte-plane shuffled by element width (2/4/8) for plain element types |
| `1` float convert | standard float → standard float, equal numel | `target_canonical XOR convert(base)` (f32↔f16/bf16/f64, round-to-nearest-even), byte-plane shuffled by target element width |
| `2` quantised | GGML quant target (Q4_0, Q4_1, Q5_0, Q5_1, Q8_0, Q4_K, Q5_K, Q6_K) from a dequantisable base (standard float or GGML quant), equal numel | per block: target header bytes verbatim, then target code bytes XOR codes predicted from the base's dequantised values using the target block's own scales/min |

**Quantisation-aware predictor.** The target block's scale header (for
Q4_0/Q5_0/Q8_0: `d`; for Q4_1/Q5_1: `d, m`; for Q4_K/Q5_K: `d, dmin,
scales[12]`; for Q6_K: `scales[16], d`) is stored verbatim in the
residual stream. The decoder (and encoder) dequantise the matching base
block to `f32` (mirroring ggml's reference `dequantize_row_*` layouts)
and quantise each element to the nearest code for the target's own
scales (clamped to the code range: 0..15 for Q4_0/Q4_1, 0..31 for
Q5_0/Q5_1, 1..31 for Q4_K/Q5_K `q - m`, −128..127 for Q8_0, −32..31
for Q6_K), packing the codes in the exact GGML block code layout (nibble
order, `qh` 5th-bit positions, Q6_K `ql/qh` split and per-half scale
indices). The XOR with the actual target codes is exact for any base;
prediction quality only affects compressed size. Base dequant supports
F32/F16/BF16/F64 and the eight quant types above.

Mode 1 (byte XOR) requires equal lengths; it is used for literal
segments (container headers, padding).

## Reading, random access and decode unit

- A file's slice map points at one drop per segment. Reading a window
  inside one tensor decodes **that one tensor drop** (or one 256 KiB
  LMSK frame if the drop were seekable — tensor/delta drops are emitted
  monolithic), never the whole image or the other tensors.
- The decode unit is therefore one segment drop: the covering tensor's
  plaintext (for the measured models the largest tensor is the
  token-embedding matrix; see the scorecard), or a literal/header drop.
- Drop identity and verification are unchanged: `DropId =
  BLAKE3(plaintext)` where plaintext is the segment's file bytes; every
  delta drop's reconstruction is checked against its `DropId` by the
  reader/verifier, and `limni verify --deep` (with `--base` for layers)
  decodes and re-hashes every stored drop.

## Measurements

Dated numbers live in [`docs/benchmark-scorecard.md`](benchmark-scorecard.md)
("ML tensor-level dedup and delta — fine-tune, GGUF quantization and
cross-container families — 2026-12-31 (#656)"). `balanced` profile,
real data: SmolLM2-135M training checkpoints (4 snapshots),
SmolLM2-135M-Instruct GGUF f16 + 5 quantisations, Whisper-tiny
safetensors/PyTorch/HDF5 at one path. Vault cumulative: 73.0% / 44.2%
/ 37.7% of the CDC baseline; quantization-family update bytes 20.3%
(4.92× smaller); cross-container update bytes 0.15%. All snapshots
restore byte-exact (BLAKE3); `limni verify --deep [--base]` reports
all content hashes match on the tensor-path images. Random access: an
8 KiB cold window decodes one covering tensor drop (62,208 B for the
sampled Q4_K tensor) rather than the 268.5 MiB snapshot.

## Limits

- **ONNX is not parsed.** The proposal lists it; no ONNX parser exists
  here, so ONNX files fall through to the normal chunk path. GGUF is
  parsed; `safetensors`, PyTorch zip and HDF5 reuse the `ml-xform`
  parsers.
- **Cross-format tensor names.** GGUF tensor names (`blk.0.attn_q.weight`)
  differ from Hugging Face names (`model.layers.0.self_attn.q_proj.weight`);
  no name mapping is applied, so a GGUF target deltas only against a
  GGUF base of the same naming scheme (the quantisation family). Cross-
  container deltas among `safetensors`/PyTorch/HDF5 work through the
  `ml-xform` canonical names.
- **GGUF quant types without a predictor** (IQ*/TQ*/MXFP4/Q2_K/Q3_K…)
  still split into per-tensor drops (block-size known) and dedupe by
  `DropId`, but their tensors fall back to ordinary tournament-compressed
  drops (no quant delta).
- **Base must be present at decode.** Delta drops are not self-contained:
  reading a layer's delta drop needs `--base` (or the vault) resolution.
  A manifest-only (remote paged) read resolves base drops only from the
  same image's slabs, not from a separate remote base image.
- **Not combined with sealed (encrypted) vault writes** or with
  `skip_chunking` (max-write profile), which keeps its speed contract.
  ZSTD dictionary training is disabled inside the opt-in entry points:
  a delta chain resolves base tensor drops across snapshots whose
  dictionary tables are snapshot-scoped, and tensor drops are
  weight-class data the dictionary pass has no history for (this also
  keeps the opt-in output dictionary-free and independent of the
  corpus).
- **Determinism:** base files are parsed deterministically, tensor
  order is the container's, delta choice is a pure function of the
  inputs and profile; repeat writes are byte-identical (tested).
- **CPU:** the residual xz stream uses the fast lazy-parser level
  (xz level 1) when the profile leaves xz at 0, and segments are
  encoded in parallel
  (rayon, re-sequenced by file order) — the same pool and ordering
  discipline as the chunk path.
