// Browser / bundler entry point of the published `@limnifs/limni-wasm`
// package: the raw wasm-bindgen (web-target) surface plus the
// worker-friendly JS SDK (#691). Importing this module initializes the
// WASM instance once (top-level `await init()`); `init` is also
// re-exported for callers that prefer the explicit form.
//
// Node resolves the `node` package export condition to `sdk-node.mjs`,
// which initializes from the local `.wasm` file without `fetch`.

import init, * as bindings from "./limnifs_wasm.js";
import { createLimniFS, packImage, packSlabs, unpackSlabs } from "./sdk-core.mjs";

await init();

export * from "./limnifs_wasm.js";
export { default, default as init } from "./limnifs_wasm.js";

const sdk = createLimniFS(bindings);

export const open = sdk.open;
export const ls = sdk.ls;
export const stat = sdk.stat;
export const readRange = sdk.readRange;
export const close = sdk.close;
export const verifyManifest = sdk.verifyManifest;
export { createLimniFS, packImage, packSlabs, unpackSlabs };

/**
 * `cat(image, path, options)` for an open SDK image, or the legacy raw
 * `cat(manifest, packedSlabs, path)` when the first argument is bytes.
 */
export const cat = (imageOrManifest, pathOrPacked, maybePathOrOptions) => {
  if (
    imageOrManifest &&
    typeof imageOrManifest === "object" &&
    imageOrManifest.raw &&
    typeof imageOrManifest.cat === "function"
  ) {
    return imageOrManifest.cat(pathOrPacked, maybePathOrOptions);
  }
  return bindings.cat(imageOrManifest, pathOrPacked, maybePathOrOptions);
};

/**
 * `verify(image)` for an open SDK image, or the legacy raw
 * `verify(manifest, packedSlabs)` when the first argument is bytes.
 */
export const verify = (imageOrManifest, packedSlabs) => {
  if (
    imageOrManifest &&
    typeof imageOrManifest === "object" &&
    !(imageOrManifest instanceof Uint8Array) &&
    imageOrManifest.raw &&
    typeof imageOrManifest.verify === "function"
  ) {
    return imageOrManifest.verify();
  }
  return bindings.verify(imageOrManifest, packedSlabs);
};
