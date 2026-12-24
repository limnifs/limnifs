// JS smoke test for the limnifs-wasm ops (#494).
//
// Usage:
//   node limnifs-wasm/js/smoke.cjs <pkg-dir> <fixture-dir>
//
// <pkg-dir> is the output of
//   wasm-pack build limnifs-wasm --target nodejs --dev --scope limnifs \
//     --out-dir target/wasm-pkg-node
// <fixture-dir> is the output of
//   cargo run -p limnifs-wasm --example make_smoke_fixture -- <fixture-dir>
//
// Exercises the whole op surface from JS: list, cat, verify, stats,
// diff, plus the existing reader (openPacked / listJson / readFile)
// and checks every result against the fixture's expectations.

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

function main() {
  const [pkgDir, fixtureDir] = process.argv.slice(2);
  if (!pkgDir || !fixtureDir) {
    console.error('usage: node smoke.cjs <pkg-dir> <fixture-dir>');
    process.exit(2);
  }
  const wasm = require(path.resolve(pkgDir));
  const read = (name) => fs.readFileSync(path.join(path.resolve(fixtureDir), name));

  const aLim = read('a.lim');
  const aPacked = read('a.packed');
  const bLim = read('b.lim');
  const bPacked = read('b.packed');
  const big = read('big.bin');
  const expected = JSON.parse(read('expect.json').toString('utf8'));

  // --- list: paths + sizes, sorted, root omitted ---
  const listedRaw = wasm.list(aLim, aPacked);
  const listed = JSON.parse(listedRaw);
  assert.deepEqual(
    listed.map((e) => e.path),
    expected.a_paths,
    'list paths',
  );
  const helloEntry = listed.find((e) => e.path === 'hello.txt');
  assert.equal(helloEntry.size, Buffer.byteLength(expected.hello));
  assert.equal(helloEntry.kind, 'file');
  const bigEntry = listed.find((e) => e.path === 'sub/big.bin');
  assert.equal(bigEntry.size, big.byteLength);
  assert.equal(bigEntry.kind, 'file');
  assert.equal(listed.find((e) => e.path === 'sub').kind, 'dir');
  assert.equal(wasm.list(aLim, aPacked), listedRaw, 'list is deterministic');

  // --- cat: byte-exact against the source payloads ---
  const helloBytes = Buffer.from(wasm.cat(aLim, aPacked, 'hello.txt'));
  assert.equal(helloBytes.toString('utf8'), expected.hello);
  const bigBytes = Buffer.from(wasm.cat(aLim, aPacked, '/sub/big.bin'));
  assert.equal(Buffer.compare(bigBytes, big), 0, 'cat big.bin is byte-exact');
  assert.throws(
    () => wasm.cat(aLim, aPacked, 'missing.txt'),
    (err) => String(err).includes('missing.txt'),
    'cat of a missing path throws',
  );

  // --- verify: manifest root + every drop hash ---
  const verifiedRaw = wasm.verify(aLim, aPacked);
  const verified = JSON.parse(verifiedRaw);
  assert.equal(verified.ok, true, JSON.stringify(verified));
  assert.equal(verified.merkle_root, expected.a_merkle_root);
  assert.equal(verified.error, null);
  assert.equal(verified.extra_bytes, 0);
  assert.ok(verified.slabs >= 1);
  assert.ok(verified.drops_verified >= 1);
  assert.deepEqual(verified.drops_failed, []);
  assert.deepEqual(verified.missing_drops, []);
  assert.equal(wasm.verify(aLim, aPacked), verifiedRaw, 'verify is deterministic');

  // verify without slabs: the referenced drops are reported missing.
  const missing = JSON.parse(wasm.verify(aLim, Buffer.alloc(0)));
  assert.equal(missing.ok, false);
  assert.ok(missing.missing_drops.length > 0);
  // verify on a malformed manifest reports, not throws.
  const malformed = JSON.parse(wasm.verify(Buffer.from('not a manifest'), Buffer.alloc(0)));
  assert.equal(malformed.ok, false);
  assert.equal(typeof malformed.error, 'string');

  // --- stats: drops / slabs / codecs summary ---
  const statsRaw = wasm.stats(aLim, aPacked);
  const stats = JSON.parse(statsRaw);
  assert.equal(stats.merkle_root, expected.a_merkle_root);
  assert.ok(stats.slabs >= 1);
  assert.ok(stats.drops >= 1);
  assert.ok(stats.slab_bytes > 0);
  assert.equal(stats.logical_bytes, expected.logical_bytes_a);
  assert.equal(stats.regular_files, expected.file_count_a);
  assert.equal(stats.unresolved_drops, 0);
  assert.ok(Array.isArray(stats.codecs) && stats.codecs.length >= 1);
  for (const codec of stats.codecs) {
    assert.equal(typeof codec.id, 'number');
    assert.equal(typeof codec.name, 'string');
    assert.ok(codec.drops >= 1);
  }
  assert.equal(wasm.stats(aLim, aPacked), statsRaw, 'stats is deterministic');

  // --- diff: added / removed / changed paths ---
  const diffRaw = wasm.diff(aLim, aPacked, bLim, bPacked);
  const diff = JSON.parse(diffRaw);
  assert.deepEqual(diff.added, expected.diff_added);
  assert.deepEqual(diff.removed, expected.diff_removed);
  assert.deepEqual(diff.changed, expected.diff_changed);
  assert.equal(wasm.diff(aLim, aPacked, bLim, bPacked), diffRaw, 'diff is deterministic');
  const selfDiff = JSON.parse(wasm.diff(aLim, aPacked, aLim, aPacked));
  assert.deepEqual(selfDiff, { added: [], removed: [], changed: [] });

  // --- existing reader path agrees byte-for-byte ---
  assert.equal(wasm.verifyManifest(aLim), expected.a_merkle_root);
  const img = wasm.WasmImage.openPacked(aLim, aPacked);
  try {
    assert.equal(img.merkleRoot, expected.a_merkle_root);
    const readerHello = Buffer.from(img.readFile('hello.txt'));
    assert.equal(Buffer.compare(readerHello, helloBytes), 0, 'reader readFile == cat');
    const readerBig = Buffer.from(img.readFile('sub/big.bin'));
    assert.equal(Buffer.compare(readerBig, bigBytes), 0, 'reader readFile == cat (big)');
    const readerPaths = JSON.parse(img.listJson())
      .map((e) => e.path)
      .filter((p) => p !== '');
    assert.deepEqual(readerPaths, expected.a_paths, 'reader listJson == op list');
  } finally {
    img.free();
  }

  console.log(
    `JS smoke OK: list(${listed.length}) cat(${helloBytes.length}+${bigBytes.length}B) ` +
      `verify(${verified.drops_verified} drops) stats(${stats.slabs} slabs, ` +
      `${stats.codecs.length} codecs) diff(+${diff.added.length}/-${diff.removed.length}/` +
      `~${diff.changed.length})`,
  );
}

main();
