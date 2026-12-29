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
// diff, the reader (openPacked / listJson / readFile), and the
// in-memory image creator (#616: ImageBuilder -> finish -> list / cat /
// verify / stats / diff), checking every result against the fixture's
// expectations.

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

  // --- creator: deterministic in-memory image creation (#616) ---
  const encoder = new TextEncoder();
  const helloBytesUtf8 = encoder.encode(expected.hello);
  assert.equal(Buffer.compare(Buffer.from(helloBytesUtf8), helloBytes), 0);

  assert.deepEqual(
    JSON.parse(wasm.createProfiles()),
    ['max-speed', 'balanced'],
    'creator profiles',
  );

  function buildWith(profile) {
    const builder = new wasm.ImageBuilder(profile);
    builder.addFile('hello.txt', helloBytesUtf8);
    builder.addFile('sub/big.bin', big);
    const created = builder.finish();
    const built = {
      manifest: created.manifest,
      packedSlabs: created.packedSlabs,
      merkleRoot: created.merkleRoot,
    };
    created.free();
    return built;
  }

  const built = buildWith(undefined);
  const builtManifest = built.manifest;
  const builtPacked = built.packedSlabs;
  assert.ok(builtManifest instanceof Uint8Array && builtManifest.byteLength > 0);
  assert.ok(builtPacked instanceof Uint8Array && builtPacked.byteLength > 0);
  assert.equal(wasm.verifyManifest(builtManifest), built.merkleRoot);

  // create -> list
  const createdListed = JSON.parse(wasm.list(builtManifest, builtPacked));
  assert.deepEqual(
    createdListed.map((e) => e.path),
    ['hello.txt', 'sub', 'sub/big.bin'],
    'created list paths',
  );
  assert.equal(createdListed[0].size, Buffer.byteLength(expected.hello));
  assert.equal(createdListed[0].kind, 'file');
  assert.equal(createdListed[1].kind, 'dir');
  assert.equal(createdListed[2].size, big.byteLength);

  // create -> cat
  const createdHello = Buffer.from(wasm.cat(builtManifest, builtPacked, 'hello.txt'));
  assert.equal(Buffer.compare(createdHello, helloBytes), 0, 'created cat hello.txt');
  const createdBig = Buffer.from(wasm.cat(builtManifest, builtPacked, '/sub/big.bin'));
  assert.equal(Buffer.compare(createdBig, big), 0, 'created cat big.bin is byte-exact');

  // create -> verify
  const createdVerified = JSON.parse(wasm.verify(builtManifest, builtPacked));
  assert.equal(createdVerified.ok, true, JSON.stringify(createdVerified));
  assert.equal(createdVerified.merkle_root, built.merkleRoot);
  assert.equal(createdVerified.error, null);
  assert.equal(createdVerified.extra_bytes, 0);
  assert.ok(createdVerified.slabs >= 1);
  assert.ok(createdVerified.drops_verified >= 1);
  assert.deepEqual(createdVerified.drops_failed, []);
  assert.deepEqual(createdVerified.missing_drops, []);
  assert.equal(createdVerified.plaintext_bytes, big.byteLength);

  // create -> stats
  const createdStats = JSON.parse(wasm.stats(builtManifest, builtPacked));
  assert.equal(createdStats.merkle_root, built.merkleRoot);
  assert.equal(createdStats.regular_files, 2);
  assert.equal(createdStats.directories, 2);
  assert.equal(createdStats.logical_bytes, Buffer.byteLength(expected.hello) + big.byteLength);
  assert.equal(createdStats.unresolved_drops, 0);
  assert.ok(createdStats.slabs >= 1);

  // Created image opens in the reader path too.
  const createdReader = wasm.WasmImage.openPacked(builtManifest, builtPacked);
  try {
    assert.equal(createdReader.merkleRoot, built.merkleRoot);
    assert.equal(
      Buffer.compare(Buffer.from(createdReader.readFile('sub/big.bin')), big),
      0,
      'created reader readFile == cat',
    );
    const plain = JSON.parse(createdReader.statJson('hello.txt'));
    assert.equal(plain.mtime_ns, 0, 'default mtime is the fixed epoch 0');
    assert.equal(plain.mode & 0o7777, 0o644, 'default file mode is 0o644');
    const sub = JSON.parse(createdReader.statJson('sub'));
    assert.equal(sub.kind, 'dir');
    assert.equal(sub.mtime_ns, 0);
    assert.equal(sub.mode & 0o7777, 0o755);
  } finally {
    createdReader.free();
  }

  // Determinism: repeated builds are byte-identical, and entry order
  // does not change the output.
  const builtAgain = buildWith(undefined);
  assert.equal(
    Buffer.compare(Buffer.from(builtAgain.manifest), Buffer.from(builtManifest)),
    0,
    'create manifest is deterministic',
  );
  assert.equal(
    Buffer.compare(Buffer.from(builtAgain.packedSlabs), Buffer.from(builtPacked)),
    0,
    'create slab bundle is deterministic',
  );
  const reordered = new wasm.ImageBuilder();
  reordered.addFile('sub/big.bin', big);
  reordered.addFile('hello.txt', helloBytesUtf8);
  const reorderedImg = reordered.finish();
  const reorderedManifest = reorderedImg.manifest;
  const reorderedPacked = reorderedImg.packedSlabs;
  reorderedImg.free();
  assert.equal(
    Buffer.compare(Buffer.from(reorderedManifest), Buffer.from(builtManifest)),
    0,
    'entry order does not affect the manifest',
  );
  assert.equal(
    Buffer.compare(Buffer.from(reorderedPacked), Buffer.from(builtPacked)),
    0,
    'entry order does not affect the slabs',
  );

  // Explicit mode + mtimeNs (BigInt), plus an empty directory.
  const metaBuilder = new wasm.ImageBuilder();
  metaBuilder.addFile('exec.sh', encoder.encode('#!/bin/sh\n'), 0o755, 42n);
  metaBuilder.addFile('plain.txt', encoder.encode('plain'));
  metaBuilder.addDir('empty');
  const metaImg = metaBuilder.finish();
  const metaManifest = metaImg.manifest;
  const metaPacked = metaImg.packedSlabs;
  metaImg.free();
  const metaReader = wasm.WasmImage.openPacked(metaManifest, metaPacked);
  try {
    const exec = JSON.parse(metaReader.statJson('exec.sh'));
    assert.equal(exec.mtime_ns, 42);
    assert.equal(exec.mode & 0o7777, 0o755);
    const plain = JSON.parse(metaReader.statJson('plain.txt'));
    assert.equal(plain.mtime_ns, 0);
    assert.equal(plain.mode & 0o7777, 0o644);
    const empty = JSON.parse(metaReader.statJson('empty'));
    assert.equal(empty.kind, 'dir');
    assert.equal(empty.mtime_ns, 0);
    assert.equal(empty.mode & 0o7777, 0o755);
  } finally {
    metaReader.free();
  }
  const metaListed = JSON.parse(wasm.list(metaManifest, metaPacked));
  assert.deepEqual(
    metaListed.map((e) => e.path),
    ['empty', 'exec.sh', 'plain.txt'],
    'explicit dir and mode/mtime entries list',
  );
  assert.equal(JSON.parse(wasm.verify(metaManifest, metaPacked)).ok, true);

  // Balanced profile round-trips through verify and cat.
  const balanced = buildWith('balanced');
  assert.equal(
    JSON.parse(wasm.verify(balanced.manifest, balanced.packedSlabs)).ok,
    true,
    'balanced verify',
  );
  assert.equal(
    Buffer.compare(
      Buffer.from(wasm.cat(balanced.manifest, balanced.packedSlabs, 'sub/big.bin')),
      big,
    ),
    0,
    'balanced cat',
  );

  // Created image against itself is an empty diff; against the `meta`
  // image it reports exactly the path-set difference.
  const selfDiffCreated = JSON.parse(wasm.diff(builtManifest, builtPacked, builtManifest, builtPacked));
  assert.deepEqual(selfDiffCreated, { added: [], removed: [], changed: [] });
  const createdDiff = JSON.parse(wasm.diff(builtManifest, builtPacked, metaManifest, metaPacked));
  assert.deepEqual(createdDiff.added, ['empty', 'exec.sh', 'plain.txt']);
  assert.deepEqual(createdDiff.removed, ['hello.txt', 'sub', 'sub/big.bin']);
  assert.deepEqual(createdDiff.changed, []);

  // Error paths: unknown profile, duplicate path, invalid path.
  assert.throws(
    () => new wasm.ImageBuilder('max-ratio'),
    (err) => String(err).includes('unknown create profile'),
    'unknown profile throws',
  );
  const badBuilder = new wasm.ImageBuilder();
  badBuilder.addFile('a.txt', encoder.encode('one'));
  assert.throws(
    () => badBuilder.addFile('a.txt', encoder.encode('two')),
    (err) => String(err).includes('duplicate file path'),
    'duplicate path throws',
  );
  assert.throws(
    () => badBuilder.addFile('../escape', encoder.encode('x')),
    (err) => String(err).includes('invalid entry path'),
    'invalid path throws',
  );
  badBuilder.free();

  console.log(
    `JS smoke OK: list(${listed.length}) cat(${helloBytes.length}+${bigBytes.length}B) ` +
      `verify(${verified.drops_verified} drops) stats(${stats.slabs} slabs, ` +
      `${stats.codecs.length} codecs) diff(+${diff.added.length}/-${diff.removed.length}/` +
      `~${diff.changed.length}) create(${builtManifest.byteLength}B manifest, ` +
      `${builtPacked.byteLength}B slabs, ${createdVerified.drops_verified} drops)`,
  );
}

main();
