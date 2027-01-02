// Smoke test for the packed `@limnifs/limni-wasm` npm tarball in Node.
//
// The packed tarball is extracted into
// <smoke-dir>/node_modules/@limnifs/limni-wasm and this file is copied to
// <smoke-dir>/, so the bare specifier below exercises the package's
// `exports` map, the `node` condition (sdk-node.mjs), and auto-init from
// the packaged wasm file.
//
// Usage (from <smoke-dir>):
//   node package-smoke.mjs <fixture-dir>

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

import * as limni from "@limnifs/limni-wasm";

const fixtureDir = path.resolve(process.argv[2] ?? "target/wasm-smoke-fixture");
const fixture = JSON.parse(fs.readFileSync(path.join(fixtureDir, "expect.json"), "utf8"));
const manifest = new Uint8Array(fs.readFileSync(path.join(fixtureDir, "a.lim")));
const packedSlabs = new Uint8Array(fs.readFileSync(path.join(fixtureDir, "a.packed")));

// --- SDK: open object -> ls / stat / cat / verify / close ---
const img = await limni.open({ manifest, packedSlabs });
try {
  assert.equal(img.merkleRoot, fixture.a_merkle_root);
  assert.deepEqual(
    limni.ls(img).map((entry) => entry.path),
    fixture.a_paths,
  );
  assert.equal(limni.stat(img, "hello.txt").size, Buffer.byteLength(fixture.hello));
  assert.equal(Buffer.from(limni.cat(img, "hello.txt")).toString("utf8"), fixture.hello);
  const range = limni.readRange(img, "sub/big.bin", 10, 32);
  assert.equal(range.length, 32);
  const report = limni.verify(img);
  assert.equal(report.ok, true, JSON.stringify(report));
  assert.equal(report.merkle_root, fixture.a_merkle_root);
} finally {
  limni.close(img);
}

// --- SDK: pack helpers + open(bytes) ---
const bundle = limni.packImage(manifest, limni.unpackSlabs(packedSlabs));
const fromBytes = await limni.open(bundle);
try {
  assert.equal(limni.verify(fromBytes).ok, true);
  assert.equal(
    Buffer.from(limni.cat(fromBytes, "hello.txt")).toString("utf8"),
    fixture.hello,
  );
} finally {
  limni.close(fromBytes);
}

// --- raw named exports coexist with the SDK ---
assert.equal(limni.verifyManifest(manifest), fixture.a_merkle_root);
assert.equal(JSON.parse(limni.list(manifest, packedSlabs)).length, fixture.a_paths.length);

// --- ./raw subpath resolves to the auto-initialized Node raw entry ---
const raw = await import("@limnifs/limni-wasm/raw");
assert.equal(raw.verifyManifest(manifest), fixture.a_merkle_root);
assert.equal(JSON.parse(raw.list(manifest, packedSlabs)).length, fixture.a_paths.length);

// --- raw creator -> SDK open of bare inline manifest ---
const builder = new limni.ImageBuilder();
builder.addFile("tiny.txt", new TextEncoder().encode("packed npm smoke"));
const created = builder.finish();
const createdManifest = created.manifest;
created.free();
const inline = await limni.open(createdManifest);
try {
  assert.equal(
    Buffer.from(limni.cat(inline, "tiny.txt")).toString("utf8"),
    "packed npm smoke",
  );
  assert.equal(inline.merkleRoot, limni.verifyManifest(createdManifest));
} finally {
  limni.close(inline);
}

console.log(
  `packed npm smoke OK: @limnifs/limni-wasm root=${fixture.a_merkle_root} ` +
    `paths=${fixture.a_paths.length} bundle=${bundle.length}B`,
);
