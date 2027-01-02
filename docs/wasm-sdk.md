# JavaScript / TypeScript SDK — `@limnifs/limni-wasm`

The official npm package for LimniFS (#691) wraps the `limnifs-wasm`
WebAssembly build with a small, worker-friendly JavaScript SDK for
browsers, bundlers, and Node.js. It lets a web app, dashboard, edge
worker, or Node service open a `.lim` image from bytes or a URL, list
and stat entries, read files (full or ranged), and deep-verify every
drop — with no native binary, filesystem, or network stack of its own.

The package is built from `limnifs-wasm` by
`.github/workflows/wasm.yml` and published by npm trusted publishing
(OIDC, no long-lived token). Its version is derived from the workspace
`Cargo.toml` version; `limnifs-wasm/js/prepare-pkg.mjs` fails packaging
if the wasm-pack `package.json` drifts from the workspace.

## Install

```sh
npm install @limnifs/limni-wasm
```

The package is ESM-only and ships:

- `sdk.mjs` — browser/bundler entry; initializes WASM on import;
- `sdk-node.mjs` — Node entry (selected by the `node` export condition);
  initializes from the packaged `.wasm` file without `fetch`;
- `raw-node.mjs` — Node `./raw` entry (same auto-init, raw bindings);
- `sdk-core.mjs` — pure SDK factory over injected wasm-bindgen bindings;
- `sdk.d.ts` — TypeScript declarations;
- `limnifs_wasm.js` / `limnifs_wasm_bg.wasm` / `limnifs_wasm.d.ts` —
  the wasm-bindgen web-target module (`./raw` subpath).

Node.js 18 or newer is required in Node; browsers need WebAssembly,
`fetch`, and top-level `await` (all current evergreen browsers).

## Quick start

```js
import { open, ls, stat, cat, readRange, verify, close } from '@limnifs/limni-wasm';

// 1. Open from a URL: fetches image.lim, reads its slab index, then
//    fetches each slab sidecar next to the manifest.
const img = await open('https://cdn.example.com/images/demo.lim');

console.log(img.merkleRoot);            // "b3:..." recomputed ManifestRoot
for (const entry of ls(img)) {
  console.log(entry.kind, entry.size, entry.path);
}
console.log(stat(img, 'sub/big.bin'));
console.log(cat(img, 'hello.txt'));      // Uint8Array — full plaintext
console.log(cat(img, 'sub/big.bin', { offset: 4096, length: 512 })); // ranged
console.log(readRange(img, 'sub/big.bin', 4096, 512));               // same range

const report = verify(img);              // parses the JSON verify report
if (!report.ok) console.error(report.error, report.drops_failed, report.missing_drops);
close(img);                              // free the WASM handle
```

The same import works in Node.js: the `node` export condition swaps in
`sdk-node.mjs`, which reads the packaged `.wasm` from disk and
initializes it automatically.

### Opening other inputs

```js
// 2. Manifest + packed slabs already in memory (e.g. from IndexedDB).
const img2 = await open({ manifest, packedSlabs });

// 2b. Or an array of slab Uint8Arrays in slab-ordinal order.
const img3 = await open({ manifest, slabs: [slab0, slab1] });

// 3. One self-describing bundle: "LMFSBND1" header + manifest + packed slabs.
import { packImage, packSlabs, unpackSlabs } from '@limnifs/limni-wasm';
const bundle = packImage(manifest, slabs);     // Uint8Array (or pass packedSlabs)
const img4 = await open(bundle);

// 4. A bare manifest (Uint8Array) — valid for inline-only images.
const img5 = await open(manifestBytes);

// 5. An already-open image (returns it unchanged).
const img6 = await open(img2);
```

`open(url, options)` accepts these options:

| Option | Meaning |
|---|---|
| `fetch` | Custom fetch implementation (default `globalThis.fetch`). |
| `baseUrl` | Base URL for resolving a relative manifest URL in browsers (default `location.href`). |
| `slabBaseUrl` | Base URL for slab sidecars (default: the manifest's final URL). |
| `slabUrls` | `Record<slabFileName, url>` overrides for individual sidecars (e.g. CDN buckets or signed URLs). |

In Node, a relative URL string needs an absolute base, so pass a full
`https://` URL or a `URL` object (or provide `baseUrl`). URL opening
downloads the whole manifest and every slab sidecar into WASM memory;
it does not issue HTTP range requests per file. The range-aware API
(`cat(path, { offset, length })`, `readRange`) is served from the
loaded slabs.

### Image handle

`open` returns a `LimniImage` object with both methods on the handle
and module-level function forms:

| Method | Result |
|---|---|
| `img.merkleRoot` | Recomputed `ManifestRoot` (`b3:...`) |
| `img.ls()` / `ls(img)` | `Entry[]` — every live path, sorted, root omitted |
| `img.stat(path)` / `stat(img, path)` | `StatEntry` — `{path, inode, mode, size, mtime_ns, kind}` |
| `img.cat(path, {offset?, length?})` | `Uint8Array` — full plaintext, or the covering range |
| `img.readRange(path, offset, length)` | `Uint8Array` — bounded range |
| `img.verify()` / `verify(img)` | Parsed `VerifyReport` (`ok`, `merkle_root`, `drops_verified`, `drops_failed`, `missing_drops`, …) |
| `img.free()` / `close(img)` | Free the WASM handle; further calls on `img` throw `image is closed` |
| `img[Symbol.dispose]()` | Same as `free()` when `Symbol.dispose` exists (`using` blocks) |
| `img.manifest`, `img.packedSlabs` | The bytes the image was opened from |
| `img.url`, `img.slabNames`, `img.source` | Origin metadata when opened from a URL/bundle/object |

`img.listJson()` / `img.statJson(path)` return the raw JSON strings used
by the wasm layer.

TypeScript types (`Entry`, `StatEntry`, `VerifyReport`, `LimniImage`,
`OpenOptions`, `ReadOptions`, …) are exported from `sdk.d.ts`.

### Raw wasm-bindgen surface

All existing wasm exports remain available from the package root (and
via `@limnifs/limni-wasm/raw`, whose `node` condition auto-initializes
in Node as well):

- `WasmImage.openPacked(manifest, packedSlabs)` / `openSingle(manifest, slab)`
- `ImageBuilder` → `finish()` → `CreatedImage`
- `list`, `stats`, `diff`, `createProfiles`, `slabNames`, `verifyManifest`
- legacy `cat(manifest, packedSlabs, path)` and
  `verify(manifest, packedSlabs)` (returns a JSON string)

`cat` and `verify` from the package root detect which form was called:
pass an open `LimniImage` for the SDK behavior, or manifest + packed slabs
bytes for the legacy raw behavior. `verifyManifest(manifest)` returns the
`ManifestRoot` string. `init` / `initSync` / the default export are the
wasm-bindgen initializers; both SDK entries already `await init()` on
import, so existing code that calls `await init()` continues to work.

Creating an image in the browser or Node:

```js
import { ImageBuilder, open, cat, verify } from '@limnifs/limni-wasm';

const builder = new ImageBuilder();                 // default: 'max-speed'
builder.addFile('hello.txt', new TextEncoder().encode('hello\n'));
builder.addFile('sub/big.bin', bigBytes, 0o755, 42n);
builder.addDir('empty');
const created = builder.finish();                   // consumes the builder
const manifest = created.manifest;
const packedSlabs = created.packedSlabs;
const root = created.merkleRoot;
created.free();

const img = await open({ manifest, packedSlabs });
console.log(root, verify(img).ok, cat(img, 'hello.txt'));
```

The creator is deterministic (fixed default mtime `0`, sorted paths, LZ4
metadata) and profiles are `max-speed` and `balanced`; see
[`limnifs-wasm/README.md`](../limnifs-wasm/README.md) for details.

## Workers

Import the package inside the worker so the WASM instance lives on the
worker thread:

```js
// image-worker.mjs
import { open, ls, cat, verify, close } from '@limnifs/limni-wasm';

self.onmessage = async ({ data }) => {
  const img = await open(data.url, { slabBaseUrl: data.slabBaseUrl });
  try {
    self.postMessage({
      root: img.merkleRoot,
      entries: ls(img),
      verified: verify(img).ok,
    });
    if (data.path) {
      const bytes = cat(img, data.path);
      self.postMessage(bytes, [bytes.buffer]);
    }
  } finally {
    close(img);
  }
};
```

`LimniImage` wraps a WASM pointer in plain JS state; it is not
structured-cloneable, so do not pass it across `postMessage` — open the
image inside the worker and send plain results/`Uint8Array`s back.

## Browser demo

[`limnifs-wasm/examples/browser-demo.html`](../limnifs-wasm/examples/browser-demo.html)
exercises `open(url)`, local-file `open({manifest, slabs})`, `ls`,
`stat`, `cat`/ranged read, and `verify` in a page:

```sh
wasm-pack build limnifs-wasm --target web --release --scope limnifs
node limnifs-wasm/js/prepare-pkg.mjs limnifs-wasm/pkg
cargo run -p limnifs-wasm --example make_smoke_fixture -- target/wasm-smoke-fixture
python3 -m http.server 8000
# open http://localhost:8000/limnifs-wasm/examples/browser-demo.html
```

The demo's default URL points at the generated
`target/wasm-smoke-fixture/served/a/image.lim`. For your own URL, serve
the manifest and slab sidecars from the same origin (or with CORS), and
serve `.wasm` as `application/wasm` so streaming instantiation is used.

## Building and testing locally

```sh
# Web package (browsers, bundlers, Node) + npm tarball
wasm-pack build limnifs-wasm --target web --release --scope limnifs
node limnifs-wasm/js/prepare-pkg.mjs limnifs-wasm/pkg
npm pack ./limnifs-wasm/pkg --pack-destination target/npm-tarball

# Node smoke of the wasm-pack nodejs target + SDK core
wasm-pack build limnifs-wasm --target nodejs --dev --scope limnifs \
  --out-dir target/wasm-pkg-node
cargo run -p limnifs-wasm --example make_smoke_fixture -- target/wasm-smoke-fixture
node limnifs-wasm/js/smoke.cjs target/wasm-pkg-node target/wasm-smoke-fixture
node limnifs-wasm/js/sdk-smoke.cjs target/wasm-pkg-node target/wasm-smoke-fixture

# Smoke the packed tarball through its exports map and node condition
mkdir -p target/npm-smoke/node_modules/@limnifs/limni-wasm
tar -xzf target/npm-tarball/limnifs-limni-wasm-*.tgz \
  -C target/npm-smoke/node_modules/@limnifs/limni-wasm --strip-components=1
cp limnifs-wasm/js/package-smoke.mjs target/npm-smoke/package-smoke.mjs
node target/npm-smoke/package-smoke.mjs target/wasm-smoke-fixture
```

CI (`.github/workflows/ci.yml`, `wasm` job) runs the native tests, the
wasm32 check, both Node smoke tests, and the web package build +
`npm pack` + packed-tarball smoke, uploading the tarball as the
`limnifs-wasm-npm` artifact. `.github/workflows/wasm.yml` builds the
same package on a release tag (or manual dispatch), uploads the
prepared package and tarball artifacts, and publishes to npm from
`publish-npm`.

## Publishing (owner requirements)

`.github/workflows/wasm.yml` uses **npm trusted publishing** (OIDC):
there is no `NPM_TOKEN` secret. One-time owner setup on npmjs.com:

1. Create/own the `@limnifs` scope and the `@limnifs/limni-wasm`
   package (first publish establishes it).
2. Configure the package's trusted publisher:
   - Provider: GitHub Actions
   - Organization / repository: `limnifs` / `limnifs`
   - Workflow filename: `wasm.yml`
   - Environment: leave empty (the workflow sets no environment)
3. Optionally require 2FA/automation settings; token-based publishing is
   not used by the workflow.

Publishing triggers:

- Push a plain `v*.*.*` release tag (not `limni-v*`); the tag pipeline
  builds, smoke-tests, and publishes if trusted publishing is configured.
- Or run the **Release WASM** workflow manually with `publish: true`.

Until trusted publishing is configured, the `build-wasm` job still
builds and uploads the package artifacts (`limnifs-wasm-pkg`,
`limnifs-wasm-npm`) for inspection/download; `publish-npm` fails only at
the npm OIDC exchange. Never commit a token to the repository.

## Limitations

- **Inline metadata only.** The wasm reader takes manifest bytes only;
  images whose metadata lives in an external `metadata-*.bin` sidecar
  are rejected with a clear error. The creator also refuses entry sets
  whose metadata would externalize above the ~1 MiB inline ceiling.
- **WASM memory.** The manifest and all slab sidecars are copied into the
  WASM linear memory; `open(url)` fetches full sidecars rather than
  issuing HTTP range requests. Free handles with `close(img)` to release
  memory; long-lived pages should close images they no longer need.
  Memory is bounded by the 32-bit WASM address space and available
  device memory, so multi-gigabyte images should be read with the native
  CLI/library or an external-metadata-aware client.
- **No layer resolution.** Drops from base images must be supplied in
  the slab bytes; `verify` reports missing drops.
- **No vault keys, dictionaries, or external transform keys.** Drops
  needing them fail to decode (`drops_failed`).
- **Creator scope.** `ImageBuilder` writes regular files and directories
  only (no symlinks, xattrs, encryption, sparse/layer images) with the
  deterministic `max-speed` or `balanced` profiles.
- **No threads, filesystem, or clock** in the wasm path; all math is
  single-threaded in-memory.
- **URL open needs CORS** for cross-origin manifests/sidecars, and
  sidecars are located from the manifest's local file locators
  (`slabNames`) relative to the manifest URL unless `slabBaseUrl` /
  `slabUrls` override them.
