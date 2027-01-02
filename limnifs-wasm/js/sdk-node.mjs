// Node entry point of `@limnifs/limni-wasm` (`node` export condition):
// same API as `sdk.mjs`, but the WASM instance is initialized from the
// packaged `limnifs_wasm_bg.wasm` file instead of `fetch()`, so plain
// Node ESM (`import { open } from '@limnifs/limni-wasm'`) works without
// a bundler or an HTTP server.

import * as bindings from "./raw-node.mjs";
import { createLimniFS, packImage, packSlabs, unpackSlabs } from "./sdk-core.mjs";

export * from "./raw-node.mjs";
export { default, default as init } from "./raw-node.mjs";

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
