# WASM ops — programmable operations over `.lim` images

`limnifs-wasm` (`@limnifs/limni-wasm`, #267, #494) exposes LimniFS
images to browsers, edge workers, and JavaScript runtimes. It carries
two surfaces over the same in-memory reader (`limnifs_core`):

- the **reader** — an opened `WasmImage` handle (`openSingle` /
  `openPacked`, `listJson`, `statJson`, `readFile`, `readRange`);
- **ops** — five deterministic one-shot functions over image bytes:
  `list`, `cat`, `verify`, `stats`, `diff`.

Everything runs in memory: no filesystem, no threads, no shared mutable
state. A host supplies the `.lim` manifest bytes and the slab sidecars
packed as `[u32 LE count]([u32 LE len][slab bytes])*` — the same
`openPacked` bundle the reader accepts. Images must carry inline
metadata; external-metadata sidecars and cross-layer drop resolution
are out of scope (see [Limits](#limits)).

The full JS API reference and JSON shapes live in
[`limnifs-wasm/README.md`](../limnifs-wasm/README.md).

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

## Implementation

- `limnifs-wasm/src/ops.rs` — the pure op implementations and their
  tests (native, against `limnifs_write`-packed images and the native
  `ImageReader::open` path).
- `limnifs-wasm/src/lib.rs` — `wasm-bindgen` exports; the op wrappers
  are thin `JsValue` shims over `ops`.
- `limnifs-wasm/examples/make_smoke_fixture.rs` — builds the JS smoke
  fixture.
- `limnifs-wasm/js/smoke.cjs` — Node smoke test: list, cat (byte-exact),
  verify, stats, diff, and the reader path (`openPacked`, `readFile`,
  `listJson`) against the fixture.

## Brotli decode on wasm32

The `omnizip-brotli` decoder reads the clock (`std::time::Instant::now`)
in its Huffman-table path, and `Instant::now` is unimplemented on
`wasm32-unknown-unknown` (it panics) — every default-profile image
compresses its inline metadata with Brotli, so opening one in wasm
would abort. On `wasm32` only, `limnifs-core` therefore decodes Brotli
through `brotli-decompressor` (pure Rust, no-std-capable, clock-free);
native builds keep the omnizip path. Brotli *encoding* is native-only
(the wasm ops never compress). The bounded decode enforces the drop's
`plaintext_len` and caps the unknown-length (`u32::MAX`) FSSTBrotli
intermediate, so a hostile stream cannot expand without limit.

## Bundle size

At v0.3.93, `cargo build -p limnifs-wasm --release --target
wasm32-unknown-unknown` (no `wasm-opt`) produces **3,465,110 bytes (3.3
MiB) raw, 1,164,185 bytes (1.1 MiB) gzip**. `wasm-pack --release` runs
`wasm-opt` on top. The ops add no new dependencies; the only added
dependency is `brotli-decompressor` under
`cfg(target_arch = "wasm32")` (see above).

## Verification

Native unit tests (`cargo test -p limnifs-wasm`) cover every op:
fixture packing via `limnifs_write::write_directory`, byte-exact `cat`
against the source and the native `ImageReader::open` reader, `verify`
on clean / corrupted-slab / missing-slab / malformed-manifest inputs,
`stats` and `diff` expectations, inline-only images (zero slabs),
determinism (repeated calls byte-identical), and error paths.

`cargo check -p limnifs-wasm --target wasm32-unknown-unknown` plus the
Node smoke test run in CI (`.github/workflows/ci.yml`, `wasm` job);
the release pipeline (`.github/workflows/wasm.yml`) runs them again
before publishing the npm package.

## Limits

- Inline metadata only (no external metadata sidecar bytes are passed
  to the wasm reader).
- No layer/base-image resolution: drops must be in the supplied slab
  bundle; `verify` lists absent references in `missing_drops`.
- No vault keys or trained dictionaries: drops needing them fail to
  decode and are reported in `drops_failed`.
- No filesystem, no threads.
