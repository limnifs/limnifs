// Prepare a wasm-pack output directory for npm packaging (#691):
// copy the JS SDK files into the package, set the npm name and
// exports, and verify the package version matches the workspace
// Cargo.toml version (wasm-pack derives it from version.workspace).
//
// Usage: node limnifs-wasm/js/prepare-pkg.mjs <pkg-dir>

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..", "..");
const pkgDir = path.resolve(process.argv[2] ?? "limnifs-wasm/pkg");

function workspaceVersion() {
  const text = fs.readFileSync(path.join(repoRoot, "Cargo.toml"), "utf8");
  const section = text.split(/^\[workspace\.package\]$/m)[1] ?? "";
  const match = section.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) throw new Error("workspace.package.version not found in Cargo.toml");
  return match[1];
}

const expected = workspaceVersion();
const pkgPath = path.join(pkgDir, "package.json");
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
if (pkg.version !== expected) {
  throw new Error(
    `package version drift: package.json has ${pkg.version}, workspace has ${expected}`,
  );
}
for (const file of [
  "sdk-core.mjs",
  "sdk.mjs",
  "sdk-node.mjs",
  "raw-node.mjs",
  "sdk.d.ts",
]) {
  fs.copyFileSync(path.join(here, file), path.join(pkgDir, file));
}
pkg.name = "@limnifs/limni-wasm";
pkg.type = "module";
pkg.description =
  "WebAssembly reader/creator bindings and JS SDK for LimniFS (.lim images in browsers, workers, and Node)";
pkg.main = "./sdk.mjs";
pkg.module = "./sdk.mjs";
pkg.types = "./sdk.d.ts";
pkg.exports = {
  ".": {
    types: "./sdk.d.ts",
    node: "./sdk-node.mjs",
    default: "./sdk.mjs",
  },
  "./sdk": {
    types: "./sdk.d.ts",
    node: "./sdk-node.mjs",
    default: "./sdk.mjs",
  },
  "./raw": {
    types: "./limnifs_wasm.d.ts",
    node: "./raw-node.mjs",
    default: "./limnifs_wasm.js",
  },
  "./sdk.d.ts": "./sdk.d.ts",
  "./package.json": "./package.json",
};
pkg.sideEffects = [
  "./sdk.mjs",
  "./sdk-node.mjs",
  "./raw-node.mjs",
  "./limnifs_wasm.js",
];
const files = new Set(pkg.files ?? []);
for (const file of [
  "sdk.mjs",
  "sdk-node.mjs",
  "sdk-core.mjs",
  "raw-node.mjs",
  "sdk.d.ts",
]) {
  files.add(file);
}
pkg.files = [...files];
fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
console.log(`prepared ${pkg.name}@${pkg.version} in ${pkgDir}`);
