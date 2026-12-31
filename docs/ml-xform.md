# `ml-xform` — ML model-container canonicalization (codec `0x35`, #560)

`ml-xform` is a container-aware transform for model-weight files. It
parses `safetensors`, PyTorch zip (`pytorch_model.bin`) and HDF5
checkpoints (`tf_model.h5`), emits their tensors as a **canonical
tensor stream** — sorted by `(name, shape, dtype)` with one uniform
row-major layout, byte order and naming convention — and stores a
reconstruction section that lets decode restore the **exact** original
container bytes. The same weights serialized in different containers
produce byte-identical canonical tensor streams.

The transform is a representation, like `csv-xform`: the drop identity
stays `BLAKE3(plaintext)` of the original container bytes. Anything
that does not parse stores its input verbatim in `MODE_RAW`, so every
input round-trips byte-exactly.

- Codec id: `0x35` (`CODEC_ML_XFORM`), name `ml-xform`
- Container magic: `MLF1`
- Inner compressor: the profile's xz stream (`CODEC_XZ` with the
  caller's `CodecTunables`, as `text-xform` / `xml-xform` /
  `metadata-xform`)

## Container `MLF1`

```text
magic "MLF1" (4 B)
u8 mode (0 = canonical payload, 1 = raw payload)
u32 plaintext_len (original input length, LE)
u32 payload_len   (transformed payload length, LE)
xz stream of the payload (`payload_len` plaintext bytes, profile tunables)
```

`MODE_RAW` (mode 1) carries the original bytes in the same xz stream
when the input does not parse as a supported container. `plaintext_len`
must equal the drop record's `plaintext_len` on decode.

### Canonical payload (mode 0)

After the xz layer:

```text
u32 LE tensor_count
repeat tensor_count, sorted by (name, shape, dtype):
  u16 LE name_len, name bytes (UTF-8, canonical dotted name)
  u8 dtype code
  u8 rank
  rank × u64 LE dims            (canonical row-major shape)
  u64 LE payload_len
  payload_len bytes             (canonical layout)
u8 format id                     (1 = safetensors, 2 = PyTorch zip, 3 = HDF5)
u32 LE literal_len
literal_len bytes                (all non-tensor bytes, original file order)
u32 LE segment_count
repeat segment_count, covering the original file from byte 0:
  u8 kind (0 = literal, 1 = tensor)
  u64 LE len
  kind 0: u64 LE literal offset (into the literal blob)
  kind 1: u32 LE canonical tensor index, u8 layout (0 direct, 1 reverse-axes)
```

The **canonical tensor stream** is the leading section up to the end
of the last tensor payload. It depends only on the tensor set:
`limnifs_core::codec::transform_ml::canonical_tensor_stream(plaintext)`
returns it for any supported container (or `None` when the input does
not parse).

Dtype codes (stable wire values): `0 F32`, `1 F16`, `2 BF16`,
`3 F64`, `4 I64`, `5 I32`, `6 I16`, `7 I8`, `8 U8`, `9 U16`,
`10 U32`, `11 U64`, `12 BOOL`.

`layout = 1` records that the original container stored the tensor
with reversed axis order relative to the canonical layout (the
TensorFlow `kernel` convention, Keras `Dense`/`Conv` kernels). Decode
reverses the axes back when reconstructing the original bytes.

Decode validates the whole payload against `plaintext_len`: tensor
counts and segment counts are bounded by the payload length, every
literal and tensor range is bounds-checked, and the segment lengths
must sum to exactly `plaintext_len` before any output is allocated.

## Container parsers

All parsers treat the input as untrusted: fixed-width reads are
bounds-checked, counts are capped (`MAX_TENSORS` 1M, rank ≤ 32, name ≤
4096 bytes), and structural recursion (HDF5 groups, B-trees, object
header continuations) is cycle- and depth-bounded. Any anomaly makes
the parser return `None`, and the encoder falls back to `MODE_RAW`.

### safetensors (`FORMAT_SAFETENSORS = 1`)

8-byte LE header length, JSON header object (`dtype`, `shape`,
`data_offsets`; `__metadata__` ignored), data section at `8 +
header_len`. Tensor names are the JSON keys; the layout is already
canonical. Supported dtype strings: `F32`, `F16`, `BF16`, `F64`,
`I64`, `I32`, `I16`, `I8`, `U8`, `U16`, `U32`, `U64`, `BOOL`.
Overlapping or out-of-range data offsets, shape/offset length
mismatches and unsupported dtypes fall back to opaque bytes.

### PyTorch zip (`FORMAT_PYTORCH = 2`)

Stored (uncompressed) ZIP entries, parsed from the central directory.
`data.pkl` is evaluated by a restricted pickle VM covering the opcodes
standard `torch.save` state dicts use (`_rebuild_tensor_v2`,
`_rebuild_parameter`, `collections.OrderedDict`, the
`('storage', <StorageType>, key, 'cpu', numel)` persistent id).
`data/<key>` entries hold raw little-endian storage bytes. Tensor names
are the state-dict keys; dtype comes from the storage class
(`FloatStorage` → `F32`, `HalfStorage` → `F16`, `BFloat16Storage` →
`BF16`, `DoubleStorage` → `F64`, `LongStorage` → `I64`, `IntStorage` →
`I32`, `ShortStorage` → `I16`, `CharStorage` → `I8`, `ByteStorage` →
`U8`, `BoolStorage` → `BOOL`). Views must be row-major contiguous with
disjoint byte extents; an optional `byteorder` entry must say
`little`; any other opcode, compressed entry or shared storage extent
falls back to opaque bytes.

### HDF5 (`FORMAT_HDF5 = 3`)

Superblock version 0/1 (8-byte offsets and lengths, base address 0),
version-1 object headers including continuation messages (`0x10`),
old-style symbol-table groups (version-1 group B-tree → `SNOD` →
local heap names) and datasets with contiguous (layout class 1) or
compact (class 0) storage and float (`F16`/`F32`/`F64`) or fixed-point
(`I8`/`U8`/`I16`/`U16`/`I32`/`U32`/`I64`/`U64`) little-endian
datatypes. Superblock v2/v3, chunked datasets, big-endian datatypes,
unsupported datatype classes and other layouts leave the dataset's
bytes as literal data (the file still round-trips exactly); a file
with no parseable dataset falls back to `MODE_RAW`.

Name and layout normalization (`tf_model.h5` / TensorFlow checkpoints):

| HDF5 dataset path | Canonical name | Layout |
|---|---|---|
| `/model/<hub>/model/<rest>/kernel:0` | `model.<rest>.weight` | reverse axes |
| `/model/<hub>/model/<rest>/gamma:0` | `model.<rest>.weight` | direct |
| `/model/<hub>/model/<rest>/embeddings:0` | `model.<rest>.weight` | direct |
| `/model/<hub>/model/<rest>/beta:0` | `model.<rest>.bias` | direct |
| `/model/<hub>/model/<rest>/bias:0` | `model.<rest>.bias` | direct |
| `/model/<hub>/model/<rest>/weight:0` | `model.<rest>.weight` | direct |

The embedded `layers.0`-style path component stays intact when path
components are joined with `.` (a `model.decoder.layers.0.…` canonical
name). Paths that do not match the `/model/<hub>/model/…` prefix keep
their components joined with `.` without the `model.` anchor. `kernel`
datasets have their axes reversed (rank ≤ 1 is the identity, rank 2 is
a transpose, rank 3 reverses to `(2, 1, 0)`); decode reverses the axes
again to restore the original bytes exactly.

## Writer integration

- Registered as codec `0x35` (`ml-xform`) in `CodecRegistry::default`
  and in `WriteConfig::codec_registry` (`limnifs-write/src/config/mod.rs`).
- The built-in `ml-model` file categorizer
  (`limnifs-write/src/file_categorizer/ml_model.rs`) recognizes model
  containers from their content (safetensors JSON header, ZIP central
  directory with a stored `data.pkl`, HDF5 magic + supported
  superblock) for files of at least 4 KiB and routes them to
  `ml-xform`. The codec competes with the general whole-file baseline
  in `process_whole_file_drop`; the smaller representation wins.
- The whole-file claim respects the profile's `max_drop_size` and
  `WHOLE_FILE_MAX_SIZE` (64 MiB), so larger checkpoints fall through
  to the normal FastCDC chunk path (the whole-file drop cap stays
  64 MiB even though the reader's default plaintext ceiling is 128 MiB
  since #544 part 2). The default profile and `v1_freeze_pin` are
  untouched.

## Measurements — Whisper-tiny (`openai/whisper-tiny`)

Real pinned fixtures (sha256-verified as in `docs/real-workloads.md`
§3): `model.safetensors` (151,061,672 B), `pytorch_model.bin`
(151,095,027 B), `tf_model.h5` (151,253,960 B).

- All three parse into **167 tensors** (all `F32`, 151,042,560 bytes of
  tensor payload).
- `canonical_tensor_stream` is **byte-identical** across the three
  containers: 151,053,665 bytes (the tensor payloads plus 11,105 bytes
  of tensor metadata). The hdf5 container needs 66 `kernel` axis
  reversals; the other 101 tensors are direct.
- Byte-exact round trip: `MLF1` decode reconstructs each container
  byte-for-byte (verified on all three files with the gated test in
  `limnifs-core/tests/ml_xform_real_fixtures.rs`).
- With xz preset 1 (the gated test's fast tunables — the transform is
  tunable-independent), the `MLF1` stream is 74,661,905 B
  (49.425%) for `model.safetensors`, 74,666,713 B (49.417%) for
  `pytorch_model.bin` and 74,667,981 B (49.366%) for `tf_model.h5`.
  The ~2–6 KiB spread is the container-specific literal/reconstruction
  section; the canonical tensor stream inside is the same bytes. The
  default profile and `v1_freeze_pin` are untouched.

## Tensor-level dedup and delta (#656)

`ml-xform` canonicalises the representation only. The opt-in
tensor-level path (`docs/ml-tensor-dedup.md`, codec `0x39`,
`ml-tensor-delta`) splits a container into per-tensor content-addressed
drops (`transform_ml::tensor::file_segments`, which also parses GGUF)
and delta-encodes changed tensors against a base snapshot's tensor
drop. It reuses the parsers and canonical tensor rules described here;
the `ml-xform` codec, its container and the default writer output are
unchanged.

## Limits

- The transform canonicalizes the **representation**; drop identity is
  still `BLAKE3(plaintext)` of the original container bytes. Two
  serializations of the same weights therefore still have different
  drop ids. Reducing `tf_model.h5`'s *vault* new bytes from 63.93 MiB
  to ≤ 10 MiB needs chunk-level drop identities over the canonical
  stream (a format/identity change, explicitly out of scope per the
  issue's "chunk identity still BLAKE3 of the original plaintext").
  The canonical tensor stream is the foundation: identical streams
  mean a writer that chunks the canonical representation would emit
  identical drops across containers.
- HDF5 support covers the old-style (superblock v0/v1, object header
  v1, symbol-table group) layout of `tf_model.h5`; HDF5 v2/v3
  superblocks, chunked datasets and compressed filters fall back to
  literal bytes or opaque mode.
- PyTorch support covers stored ZIP entries and standard `torch.save`
  state dicts; compressed zips and non-contiguous views fall back to
  opaque bytes.
- `flax_model.msgpack` is not parsed (out of scope; it falls back to
  opaque bytes).
