# limnifs-wasm — `@limnifs/limni-wasm`

WebAssembly bindings for reading, creating, verifying, and operating
on [LimniFS](../README.md) `.lim` images in browsers, edge workers, and
JavaScript runtimes.

Pure Rust, zero C dependencies, zero filesystem calls, zero threads:
the `wasm32-unknown-unknown` build never touches disk. The host loads
the manifest and slab sidecars as bytes and hands them in.

## Build

```sh
wasm-pack build limnifs-wasm --target web --release --scope limnifs
node limnifs-wasm/js/prepare-pkg.mjs limnifs-wasm/pkg
```

The npm package (`@limnifs/limni-wasm`) is prepared from the wasm-pack
output by `js/prepare-pkg.mjs` (adds the JS SDK files, npm name, `exports`
map, and checks the package version against the workspace `Cargo.toml`).
It is published by the tag pipeline (`.github/workflows/wasm.yml`); the
crate is `publish = false` on crates.io.

## JS SDK (#691)

The package root exports a worker-friendly SDK alongside the raw
wasm-bindgen surface. Both browser/bundler (`sdk.mjs`) and Node
(`sdk-node.mjs`, selected by the `node` export condition) entries
initialize WASM on import, so a plain ESM import works without a manual
`init()` call:

```js
import { open, ls, stat, cat, readRange, verify, close } from '@limnifs/limni-wasm';

const img = await open('https://cdn.example.com/images/demo.lim'); // manifest + sidecars
for (const entry of ls(img)) console.log(entry.kind, entry.size, entry.path);
console.log(stat(img, 'hello.txt'));
console.log(cat(img, 'hello.txt'));                                  // Uint8Array
console.log(cat(img, 'sub/big.bin', { offset: 4096, length: 512 })); // ranged
console.log(verify(img));                                            // parsed report
close(img);

// or bytes / object inputs
const img2 = await open({ manifest, packedSlabs });
const img3 = await open(packImage(manifest, slabs)); // bundled bytes
```

Full API, TypeScript declarations, URL/pack options, worker pattern,
browser demo (`examples/browser-demo.html`), npm trusted publishing
requirements, and limitations: [docs/wasm-sdk.md](../docs/wasm-sdk.md).

## Image inputs

Every entry point takes the same in-memory image representation:

- `manifest` — the `.lim` manifest bytes (inline metadata required;
  images whose metadata lives in an external sidecar are rejected with
  a clear error).
- `packedSlabs` — the slab sidecars in slab-ordinal order packed as
  `[u32 LE count]([u32 LE len][slab bytes])*`.

Layer images whose drops live in a base image are not resolvable by the
wasm reader: pass the base image's slabs too (concatenated) or operate
on self-contained images.

## Reader — `WasmImage`

```js
import { WasmImage, verifyManifest } from '@limnifs/limni-wasm';

const img = WasmImage.openPacked(manifest, packedSlabs);
img.merkleRoot;                         // "b3:..." recomputed ManifestRoot
img.listJson();                         // full stat entries as JSON
img.statJson('sub/big.bin');            // one entry
img.readFile('sub/big.bin');            // Uint8Array — full plaintext
img.readRange('sub/big.bin', 0, 4096);  // Uint8Array — bounded range
img.free();
```

| API | Returns |
|---|---|
| `WasmImage.openSingle(manifest, slab)` | image with zero or one slab (empty slice = inline-only) |
| `WasmImage.openPacked(manifest, packedSlabs)` | image from a length-prefixed slab bundle |
| `img.merkleRoot` | recomputed `ManifestRoot` (`b3:...`) |
| `img.listJson()` | JSON array of `{path, inode, mode, size, mtime_ns, kind}` |
| `img.statJson(path)` | JSON `{path, inode, mode, size, mtime_ns, kind}` |
| `img.readFile(path)` | `Uint8Array` — full file plaintext |
| `img.readRange(path, offset, len)` | `Uint8Array` — bounded range (seekable LMSK frames decode the covering window) |
| `verifyManifest(manifest)` | `ManifestRoot` string for a standalone manifest |

## Ops — deterministic one-shot functions

The ops take the image bytes directly and return plain JS values. They
carry no shared mutable state and are deterministic: the same inputs
produce byte-identical outputs on every platform (every list sorted,
JSON field order fixed by the result structs).

```js
import { list, cat, verify, stats, diff } from '@limnifs/limni-wasm';

const entries = JSON.parse(list(manifest, packedSlabs));
// [{"path":"hello.txt","size":20,"kind":"file"}, ...]

const bytes = cat(manifest, packedSlabs, 'hello.txt');   // Uint8Array

const report = JSON.parse(verify(manifest, packedSlabs));
if (!report.ok) console.error(report.drops_failed, report.missing_drops);

const summary = JSON.parse(stats(manifest, packedSlabs));

const changes = JSON.parse(diff(manifestA, packedSlabsA, manifestB, packedSlabsB));
// {"added":[...],"removed":[...],"changed":[...]}
```

### `list(manifest, packedSlabs)` → JSON string

Every live path (the root directory is omitted), sorted by path:
`{ "path": string, "size": number, "kind": "file" | "dir" | "symlink" | "other" }`.
`size` is the logical file size.

### `cat(manifest, packedSlabs, path)` → `Uint8Array`

Full plaintext of a regular file. Leading/trailing `/` are optional.
Throws a JS string error when the path is missing or non-regular.

### `verify(manifest, packedSlabs)` → JSON string

Recomputes the manifest Merkle root and deep-verifies every stored drop
(`BLAKE3(plaintext) == DropId`), sequentially. Always returns the
result object; parse failures come back as `ok: false` with an `error`
string:

```json
{
  "ok": true,
  "error": null,
  "merkle_root": "b3:...",
  "extra_bytes": 0,
  "slabs": 1,
  "drops_verified": 1,
  "drops_failed": [],
  "missing_drops": [],
  "plaintext_bytes": 120000
}
```

`ok` is true iff the manifest parsed with no unattributed trailing
bytes, every drop referenced by the metadata exists in the slabs, and
every stored drop hashed to its id. The root is *recomputed* from the
manifest bytes — compare `merkle_root` with a trusted `ManifestRoot` to
detect manifest tampering.

### `stats(manifest, packedSlabs)` → JSON string

Drops/slabs/codecs summary plus tree byte accounting. Touches only
parsed slab record tables — never decompresses a drop:

```json
{
  "merkle_root": "b3:...",
  "versions": {"drop_store": 1, "metadata": 1, "manifest": 1},
  "feature_flags": 0,
  "slab_index_entries": 1,
  "history_entries": 1,
  "slabs": 1,
  "slab_bytes": 841,
  "drops": 1,
  "unique_drops": 1,
  "unresolved_drops": 0,
  "logical_bytes": 120033,
  "unique_plaintext_bytes": 120033,
  "stored_bytes": 768,
  "inline_bytes": 33,
  "dedup_saved_bytes": 0,
  "regular_files": 5,
  "directories": 2,
  "symlinks": 0,
  "inline_files": 4,
  "codecs": [
    {"id": 1, "name": "lz4", "drops": 1, "plaintext_bytes": 120000, "stored_bytes": 735}
  ]
}
```

- `drops` — unique drop ids indexed across all slabs; `unique_drops` —
  drops referenced by the live tree.
- `slab_bytes` — physical slab bytes (headers, drop records, solid
  windows); `stored_bytes` — unique referenced drop compressed bytes +
  inline bytes (`limnifs_core::query::stored_size_summary`).
- `directories` includes the root directory.
- `codecs` — ascending by codec id, over the stored drops.

### `diff(manifestA, packedSlabsA, manifestB, packedSlabsB)` → JSON string

```json
{"added": ["new.txt"], "removed": ["gone.txt"], "changed": ["mod.txt"]}
```

Flat, sorted path lists. `changed` compares content and mode, not
timestamps: a regular file is equal iff its mode and content (inline
bytes or slice map) are identical; directories compare by mode only
(child changes are reported on the child paths).

## Creator — `ImageBuilder`

Build a `.lim` image in memory from `(path, bytes)` entries and feed
the result straight into the reader and the ops (#616):

```js
import { ImageBuilder, list, cat, verify } from '@limnifs/limni-wasm';

const builder = new ImageBuilder();          // default profile: 'max-speed'
builder.addFile('hello.txt', new TextEncoder().encode('hello\n'));
builder.addFile('sub/big.bin', bigBytes);    // nested paths create parent dirs
builder.addFile('exec.sh', script, 0o755, 42n); // optional mode, mtimeNs (BigInt)
builder.addDir('empty');                     // optional empty directory

const image = builder.finish();              // consumes the builder
const manifest = image.manifest;             // Uint8Array — .lim manifest bytes
const packedSlabs = image.packedSlabs;       // Uint8Array — openPacked bundle
image.merkleRoot;                            // "b3:..." ManifestRoot

JSON.parse(list(manifest, packedSlabs));     // [{path, size, kind}, ...]
cat(manifest, packedSlabs, 'hello.txt');     // Uint8Array
JSON.parse(verify(manifest, packedSlabs));   // {ok: true, ...}
```

| API | Returns |
|---|---|
| `new ImageBuilder(profile?)` | builder; `profile` is `"max-speed"` (default) or `"balanced"` |
| `builder.addFile(path, data, mode?, mtimeNs?)` | queues a regular file; `mode` = permission bits (default `0o644`), `mtimeNs` = BigInt nanoseconds (default `0`) |
| `builder.addDir(path, mode?, mtimeNs?)` | queues a directory — an empty directory, or a parent directory's mode/mtime override (default `0o755`, `0`) |
| `builder.finish()` | consumes the builder; returns a `CreatedImage` |
| `createProfiles()` | JSON array of profile names: `["max-speed","balanced"]` |
| `image.manifest` | `Uint8Array` — the `.lim` manifest bytes (fresh copy per access) |
| `image.packedSlabs` | `Uint8Array` — length-prefixed slab bundle, `openPacked` shape (fresh copy per access) |
| `image.merkleRoot` | the created image's `ManifestRoot` (`b3:...`) |

Determinism:

- Entries are packed in canonical order — directories sorted by path,
  then files sorted by path — so the `addFile` / `addDir` call order
  never changes the output.
- The default mtime is the fixed epoch `0`; no host clock, randomness,
  or environment variable is read.
- Profiles pin the metadata codec to LZ4. ZSTD's ≥4 MiB encoder runs
  `compress_mt` (spawns threads) and Brotli's encoder reads
  `Instant::now` (panics on `wasm32-unknown-unknown`); LZ4 is
  clock-free, thread-free, and byte-identical across targets. Chunk
  codecs are LZ4 (`max-speed`) or ZSTD text / LZ4 binary (`balanced`),
  bounded by the profile's `max_chunk_size`; no categorizers,
  dictionary training, or solid groups run.

`max-speed` (the default) writes LZ4 chunks and metadata — the fastest
create. `balanced` is the fast-tier ratio preset (ZSTD text, LZ4
binary) with its file categorizers cleared so only wasm-safe codecs
run.

Errors are thrown as JS strings: unknown profile, invalid or
conflicting paths (relative `/`-separated paths only — no leading or
trailing `/`, no `.`/`..` components, no `\`), duplicate file paths,
and images whose metadata would exceed the ~1 MiB inline ceiling (the
wasm reader accepts inline metadata only).

## Limits

- **Inline metadata only.** Images with an external metadata sidecar
  cannot be opened (the wasm reader takes manifest bytes only).
- **No layer resolution.** Drops must be present in the supplied slab
  bundle; `verify` reports misses as `missing_drops`.
- **No vault keys / dictionaries.** Drops that need a vault key or a
  trained dictionary from the manifest trailer fail to decode (same as
  `limni verify --deep` without them); `verify` reports them in
  `drops_failed`.
- **No threads, no filesystem, no clock** anywhere in the wasm paths.
  The creator profiles emit only STORE / LZ4 / ZSTD (`max-speed`,
  `balanced`) so no Brotli or XZ encoder runs, and the assemble timers
  compile out on wasm32.
- **Creator limits.** The creator writes regular files and directories
  (no symlinks, xattrs, encryption, or sparse/layer images) and
  rejects an entry set whose metadata would externalize to a sidecar
  (over ~1 MiB compressed): the wasm reader takes inline metadata only.
- **Brotli decode on wasm32** uses the unified `omnizip::brotli`
  decoder (the `brotli` feature, clock-free since omnizip 0.21.155).
  Brotli *encoding* stays native-only (the creator emits only
  LZ4/ZSTD/STORE and pins the metadata codec to LZ4; codec 0x04
  compression stays on the frozen `omnizip-brotli` 0.21.117 crate).

## Bundle size

Measured with `cargo build -p limnifs-wasm --release --target
wasm32-unknown-unknown` (no `wasm-opt`): **3,659,397 bytes (3.5 MiB)
raw, 1,307,121 bytes (1.25 MiB) gzip** at 0.4.7 + #616 — +339,981
bytes raw / +103,306 bytes gzip over 0.4.7 without the creator
(3,319,416 / 1,203,815). `wasm-pack --release` runs `wasm-opt` on top
of this artifact. The dependency set is `limnifs-core` +
`limnifs-format` + `limnifs-write` (creator) + `serde_json` +
`wasm-bindgen`, with Brotli decode from the unified `omnizip` crate's
`brotli` feature (the wasm32-only `brotli-decompressor` dependency was
removed); no new external crate or cargo feature was added for the
creator — `limnifs-write` was already a dev-dependency and moves to a
regular dependency.

## Tests

```sh
cargo test -p limnifs-wasm
cargo check -p limnifs-wasm --target wasm32-unknown-unknown
```

The native suite covers the ops, the reader, and the creator
(round-trip through `list` / `cat` / `verify` / `stats` / `WasmImage`,
determinism and input-order independence, empty set, nested paths and
explicit directories, a multi-chunk file, mode/mtime overrides and the
fixed default mtime `0`, both profiles, and error paths including the
inline-metadata ceiling).

JS smoke (Node ≥ 18; runs the compiled wasm against a generated fixture
and checks list / cat / verify / stats / diff, the reader path, and a
create → list → cat → verify round-trip plus determinism, mode/mtime,
balanced profile, and error paths), the SDK smoke (URL open over a local
HTTP server, object/bundle/inline inputs, range reads, pack helpers), and
the packed npm tarball smoke (exports map + Node condition):

```sh
wasm-pack build limnifs-wasm --target nodejs --dev --scope limnifs \
  --out-dir ../target/wasm-pkg-node
cargo run -p limnifs-wasm --example make_smoke_fixture -- target/wasm-smoke-fixture
node limnifs-wasm/js/smoke.cjs target/wasm-pkg-node target/wasm-smoke-fixture
node limnifs-wasm/js/sdk-smoke.cjs target/wasm-pkg-node target/wasm-smoke-fixture

wasm-pack build limnifs-wasm --target web --release --scope limnifs
node limnifs-wasm/js/prepare-pkg.mjs limnifs-wasm/pkg
npm pack ./limnifs-wasm/pkg --pack-destination target/npm-tarball
mkdir -p target/npm-smoke/node_modules/@limnifs/limni-wasm
tar -xzf target/npm-tarball/limnifs-limni-wasm-*.tgz \
  -C target/npm-smoke/node_modules/@limnifs/limni-wasm --strip-components=1
cp limnifs-wasm/js/package-smoke.mjs target/npm-smoke/package-smoke.mjs
node target/npm-smoke/package-smoke.mjs target/wasm-smoke-fixture
```

The same steps (plus `cargo test -p limnifs-wasm` and the wasm32 check)
run on every pull request in `.github/workflows/ci.yml` (`wasm` job),
which uploads the packed tarball as the `limnifs-wasm-npm` artifact; the
release pipeline (`.github/workflows/wasm.yml`) runs them again before
publishing the npm package. The browser demo is
`limnifs-wasm/examples/browser-demo.html` (see
[docs/wasm-sdk.md](../docs/wasm-sdk.md)).
