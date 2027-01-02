# WASM ops — programmable operations over `.lim` images

`limnifs-wasm` (`@limnifs/limni-wasm`, #267, #494, #616) exposes
LimniFS images to browsers, edge workers, and JavaScript runtimes. It
carries three surfaces over the same in-memory reader (`limnifs_core`):

- the **reader** — an opened `WasmImage` handle (`openSingle` /
  `openPacked`, `listJson`, `statJson`, `readFile`, `readRange`);
- **ops** — five deterministic one-shot functions over image bytes:
  `list`, `cat`, `verify`, `stats`, `diff`;
- the **creator** — `ImageBuilder` (`addFile` / `addDir` / `finish`)
  → `CreatedImage` (`manifest`, `packedSlabs`, `merkleRoot`), which
  packs `(path, bytes)` entries into the exact image bytes the reader
  and ops accept.

Everything runs in memory: no filesystem, no threads, no shared mutable
state. A host supplies the `.lim` manifest bytes and the slab sidecars
packed as `[u32 LE count]([u32 LE len][slab bytes])*` — the same
`openPacked` bundle the reader accepts. Images must carry inline
metadata; external-metadata sidecars and cross-layer drop resolution
are out of scope (see [Limits](#limits)).

The full JS API reference and JSON shapes live in
[`limnifs-wasm/README.md`](../limnifs-wasm/README.md). The higher-level
JavaScript/TypeScript SDK (URL loading, TypeScript declarations, Node
entry, browser demo, packaging and npm trusted publishing) is documented
in [docs/wasm-sdk.md](wasm-sdk.md).

## Ops

| JS function | Input | Output |
|---|---|---|
| `list(manifest, packedSlabs)` | image | JSON `[{"path","size","kind"}]`, sorted by path, root omitted |
| `cat(manifest, packedSlabs, path)` | image + path | `Uint8Array` — full file plaintext |
| `verify(manifest, packedSlabs)` | image | JSON `{ok, error, merkle_root, extra_bytes, slabs, drops_verified, drops_failed, missing_drops, plaintext_bytes}` |
| `stats(manifest, packedSlabs)` | image | JSON drops/slabs/codecs summary + tree byte accounting |
| `diff(manifestA, packedSlabsA, manifestB, packedSlabsB)` | two images | JSON `{"added":[],"removed":[],"changed":[]}`, flat and sorted |

Semantics:

- **`verify`** recomputes the manifest `ManifestRoot` (the same
  `verify::manifest_root` the CLI uses), checks that every drop the
  metadata references exists in the slabs, and deep-verifies every
  stored drop (`BLAKE3(plaintext) == DropId`), sequentially — the
  library equivalent of `limni verify --deep`. It always returns the
  result object: parse failures are `ok: false` with an `error` string.
  Compare the returned `merkle_root` with a trusted root to detect
  manifest tampering.
- **`stats`** reuses `limnifs_core::query::stored_size_summary` and the
  parsed slab record tables — no drop is decompressed.
- **`diff`** compares content and mode, not timestamps: a regular file
  is equal iff its mode and content (inline bytes or slice map) are
  identical; symlinks compare by target; directories compare by mode
  only (child changes appear on the child paths).

Every list is sorted and every map-ordered accumulation goes through a
`BTreeMap`, so the same input bytes produce byte-identical output on
every platform: the ops are deterministic pure functions.

## Creator

`ImageBuilder` packs `(path, bytes)` entries in memory and returns
`CreatedImage` (`manifest`, `packedSlabs`, `merkleRoot`), feeding the
ops above directly:

```js
const builder = new ImageBuilder();         // default profile: max-speed
builder.addFile('hello.txt', bytes);
builder.addFile('sub/big.bin', big, 0o755, 42n); // optional mode, mtimeNs
builder.addDir('empty');
const { manifest, packedSlabs, merkleRoot } = builder.finish();
```

- **Deterministic**: entries are sorted by path (dirs, then files), the
  default mtime is the fixed epoch `0`, and no clock, randomness, or
  environment is read.
- **Profiles**: `max-speed` (default — LZ4 chunks and metadata) and
  `balanced` (ZSTD text / LZ4 binary chunks, categorizers cleared; the
  wasm creator pins the chunk fast encoder — ZSTD q2, 40% short-circuit —
  and solid groups off, because #637's 8 MiB solid-window groups allocate
  host-sized group buffers); `createProfiles()` returns both names as JSON.
  The metadata codec is pinned to LZ4 in both: ZSTD's ≥4 MiB `compress_mt`
  spawns threads and Brotli's encoder reads `Instant::now`, neither
  available on `wasm32-unknown-unknown`.
- **Errors** (JS strings): unknown profile, invalid/conflicting paths,
  duplicate file paths, and entry sets whose metadata would externalize
  above the ~1 MiB inline ceiling.
- **wasm-safe writer path**: `StreamWriter::add_file` chunks through the
  scalar FastCDC roll; rayon's `par_iter` in `assemble` takes the
  single-thread wasm fallback; assemble timers compile to `None` on
  wasm32; no categorizers, dictionaries, or solid groups run.

## Implementation

- `limnifs-wasm/src/ops.rs` — the pure op implementations and their
  tests (native, against `limnifs_write`-packed images and the native
  `ImageReader::open` path), plus `pack_slab_slices` / `unpack_slabs`.
- `limnifs-wasm/src/create.rs` — the pure creator (`create`,
  `ImageBuilder`'s `Builder`) and its native tests.
- `limnifs-wasm/src/lib.rs` — `wasm-bindgen` exports; the op wrappers
  are thin `JsValue` shims over `ops` / `create`.
- `limnifs-wasm/examples/make_smoke_fixture.rs` — builds the JS smoke
  fixture, including `served/a/` and `served/b/` (manifest + slab
  sidecars) for the SDK URL smoke.
- `limnifs-wasm/examples/browser-demo.html` — browser demo of the SDK
  (`open(url)`, local files, `ls`, `stat`, `cat`/ranged read, `verify`).
- `limnifs-wasm/js/smoke.cjs` — Node smoke test: list, cat (byte-exact),
  verify, stats, diff, the reader path (`openPacked`, `readFile`,
  `listJson`), and the creator round-trip (create → list → cat →
  verify, determinism, mode/mtime, profiles, errors) against the
  fixture.
- `limnifs-wasm/js/sdk-core.mjs`, `sdk.mjs`, `sdk-node.mjs`, `sdk.d.ts`,
  `prepare-pkg.mjs` — the JS SDK, its browser/bundler and Node entries,
  TypeScript declarations, and npm package preparation (#691).
- `limnifs-wasm/js/sdk-smoke.cjs` and `package-smoke.mjs` — Node smoke
  tests for the SDK core (URL/object/bundle/inline inputs, ranges) and
  for the packed npm tarball (exports map + Node condition).

## Brotli decode on wasm32

The frozen `omnizip-brotli` decoder reads the clock
(`std::time::Instant::now`) in its Huffman-table path, and
`Instant::now` is unimplemented on `wasm32-unknown-unknown` (it
panics) — every default-profile image compresses its inline metadata
with Brotli, so opening one in wasm would abort. Since omnizip 0.21.155
the unified `omnizip::brotli` decoder keeps its codec timers on an
inert clock on bare wasm, so `limnifs-core` enables the unified
`brotli` feature and decodes Brotli on `wasm32-unknown-unknown` through
`omnizip::brotli::BrotliCodec` (unified `Codec::decompress`); native
builds keep the `omnizip-brotli` decode path, and the third-party
`brotli-decompressor` dependency is gone. Brotli *encoding* stays
native-only: the reader never compresses and the creator emits only
LZ4/ZSTD/STORE (metadata pinned to LZ4); codec 0x04 compression stays
on the frozen `omnizip-brotli = "=0.21.117"` crate. Decode enforces the
drop's `plaintext_len`, and the unknown-length (`u32::MAX`) FSSTBrotli
intermediate keeps its 128 MiB ceiling.

## Bundle size

At 0.4.7 + #616, `cargo build -p limnifs-wasm --release --target
wasm32-unknown-unknown` (no `wasm-opt`) produces **3,659,397 bytes (3.5
MiB) raw, 1,307,121 bytes (1.25 MiB) gzip** — +339,981 / +103,306
bytes over 0.4.7 without the creator (3,319,416 raw / 1,203,815 gzip).
`wasm-pack --release` runs `wasm-opt` on top. The ops add no new
dependencies; the creator moves `limnifs-write` (already the crate's
dev-dependency) to a regular dependency; Brotli decode on wasm comes
from the unified `omnizip` crate's `brotli` feature (the wasm32-only
`brotli-decompressor` dependency was removed). No new external crate
or cargo feature was added.

## Verification

Native unit tests (`cargo test -p limnifs-wasm`) cover every op:
fixture packing via `limnifs_write::write_directory`, byte-exact `cat`
against the source and the native `ImageReader::open` reader, `verify`
on clean / corrupted-slab / missing-slab / malformed-manifest inputs,
`stats` and `diff` expectations, inline-only images (zero slabs),
determinism (repeated calls byte-identical), and error paths — plus the
creator: round-trip through `list` / `cat` / `verify` / `stats` and
`WasmImage`, determinism and input-order independence, empty set,
nested paths and explicit directories, a multi-chunk file, mode/mtime
overrides and the fixed default mtime `0`, both profiles, and error
paths including the inline-metadata ceiling.

`cargo check -p limnifs-wasm --target wasm32-unknown-unknown` plus the
Node smoke tests (`smoke.cjs`, `sdk-smoke.cjs`) and the packed npm
tarball smoke (`package-smoke.mjs`, against the web-target build after
`prepare-pkg.mjs` + `npm pack`) run in CI (`.github/workflows/ci.yml`,
`wasm` job); the release pipeline (`.github/workflows/wasm.yml`) runs
them again before publishing the npm package.

## Limits

- Inline metadata only (no external metadata sidecar bytes are passed
  to the wasm reader); the creator rejects entry sets whose metadata
  would externalize above the ~1 MiB inline ceiling.
- No layer/base-image resolution: drops must be in the supplied slab
  bundle; `verify` lists absent references in `missing_drops`.
- No vault keys or trained dictionaries: drops needing them fail to
  decode and are reported in `drops_failed`.
- The creator writes regular files and directories only (no symlinks,
  xattrs, encryption, or sparse images).
- No filesystem, no threads, no clock (wasm32 `Instant::now` is never
  called).
