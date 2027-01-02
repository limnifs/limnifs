// Node entry for the raw wasm-bindgen (`./raw`) surface: initializes the
// packaged WASM file from disk and re-exports every generated binding.

import { readFile } from "node:fs/promises";
import init, * as bindings from "./limnifs_wasm.js";

const wasmBytes = await readFile(new URL("./limnifs_wasm_bg.wasm", import.meta.url));
await init({ module_or_path: wasmBytes });

export * from "./limnifs_wasm.js";
export { default, default as init } from "./limnifs_wasm.js";
