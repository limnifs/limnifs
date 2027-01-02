// Node smoke test for the LimniFS JS SDK (#691).
//
// Usage:
//   node limnifs-wasm/js/sdk-smoke.cjs <nodejs-pkg-dir> <fixture-dir>
//
// <nodejs-pkg-dir> is a wasm-pack `--target nodejs` build; <fixture-dir>
// is the output of `cargo run -p limnifs-wasm --example make_smoke_fixture`.
// Exercises open(url) over a local HTTP server, open(object), open(bundled
// bytes), open(bare inline manifest), ls, stat, cat (full + range), verify,
// and pack/unpack helpers.

'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

async function main() {
  const [pkgDir, fixtureDir] = process.argv.slice(2);
  if (!pkgDir || !fixtureDir) {
    console.error('usage: node sdk-smoke.cjs <nodejs-pkg-dir> <fixture-dir>');
    process.exit(2);
  }
  const bindings = require(path.resolve(pkgDir));
  const { createLimniFS } = await import(
    pathToFileURL(path.join(__dirname, 'sdk-core.mjs')).href
  );
  const sdk = createLimniFS(bindings);

  const fixture = path.resolve(fixtureDir);
  const read = (name) => new Uint8Array(fs.readFileSync(path.join(fixture, name)));
  const expected = JSON.parse(Buffer.from(read('expect.json')).toString('utf8'));
  const aLim = read('a.lim');
  const aPacked = read('a.packed');
  const big = read('big.bin');

  const servedRoot = path.join(fixture, 'served');
  const server = http.createServer((request, response) => {
    const rawPath = decodeURIComponent((request.url || '/').split('?')[0]);
    const relative = rawPath.replace(/^\/+/, '');
    const target = path.resolve(servedRoot, relative);
    if (target !== servedRoot && !target.startsWith(servedRoot + path.sep)) {
      response.writeHead(403);
      response.end();
      return;
    }
    fs.readFile(target, (error, data) => {
      if (error) {
        response.writeHead(404);
        response.end();
        return;
      }
      response.writeHead(200, { 'content-type': 'application/octet-stream' });
      response.end(data);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  try {
    // --- open(url): manifest + sidecars fetched from a local server ---
    const url = `http://127.0.0.1:${port}/a/image.lim`;
    const img = await sdk.open(url);
    try {
      assert.equal(img.merkleRoot, expected.a_merkle_root, 'open(url) root');
      assert.ok(img.slabNames.length >= 1, 'manifest slabNames resolved');
      assert.equal(img.url, url);
      const listed = sdk.ls(img);
      assert.deepEqual(
        listed.map((entry) => entry.path),
        expected.a_paths,
        'open(url) ls paths',
      );
      const st = sdk.stat(img, 'hello.txt');
      assert.equal(st.kind, 'file');
      assert.equal(st.size, Buffer.byteLength(expected.hello));
      const hello = sdk.cat(img, 'hello.txt');
      assert.equal(Buffer.from(hello).toString('utf8'), expected.hello);
      const fullBig = sdk.cat(img, '/sub/big.bin');
      assert.equal(Buffer.compare(Buffer.from(fullBig), Buffer.from(big)), 0);
      const window = sdk.cat(img, 'sub/big.bin', { offset: 1000, length: 128 });
      assert.equal(
        Buffer.compare(Buffer.from(window), Buffer.from(big.slice(1000, 1128))),
        0,
        'cat range window',
      );
      const range = sdk.readRange(img, 'sub/big.bin', 2000, 64);
      assert.equal(
        Buffer.compare(Buffer.from(range), Buffer.from(big.slice(2000, 2064))),
        0,
        'readRange',
      );
      const verified = sdk.verify(img);
      assert.equal(verified.ok, true, JSON.stringify(verified));
      assert.equal(verified.merkle_root, expected.a_merkle_root);
      assert.ok(verified.drops_verified >= 1);
      assert.throws(
        () => sdk.cat(img, 'missing.txt'),
        (error) => String(error).includes('missing.txt'),
      );
    } finally {
      sdk.close(img);
    }
    assert.throws(() => sdk.ls(img), (error) => String(error).includes('closed'));
    assert.throws(() => sdk.verify(img), (error) => String(error).includes('closed'));

    // --- open(object): manifest + packedSlabs ---
    const fromObject = await sdk.open({ manifest: aLim, packedSlabs: aPacked });
    try {
      assert.equal(fromObject.merkleRoot, expected.a_merkle_root);
      assert.equal(Buffer.from(sdk.cat(fromObject, 'hello.txt')).toString('utf8'), expected.hello);
      assert.equal(sdk.verify(fromObject).ok, true);
    } finally {
      sdk.close(fromObject);
    }

    // --- open(bytes): packed single-buffer bundle + pack helpers ---
    const slabs = sdk.unpackSlabs(aPacked);
    assert.ok(slabs.length >= 1);
    const bundle = sdk.packImage(aLim, slabs);
    const fromBytes = await sdk.open(bundle);
    try {
      assert.equal(fromBytes.merkleRoot, expected.a_merkle_root);
      assert.equal(
        Buffer.compare(Buffer.from(sdk.cat(fromBytes, 'sub/big.bin')), Buffer.from(big)),
        0,
      );
      assert.equal(sdk.verify(fromBytes).ok, true);
    } finally {
      sdk.close(fromBytes);
    }

    // --- open(bytes): bare inline-only manifest from the creator ---
    const encoder = new TextEncoder();
    const builder = new bindings.ImageBuilder();
    builder.addFile('tiny.txt', encoder.encode('tiny inline image'));
    const created = builder.finish();
    const manifest = created.manifest;
    created.free();
    const inline = await sdk.open(manifest);
    try {
      assert.equal(
        Buffer.from(sdk.cat(inline, 'tiny.txt')).toString('utf8'),
        'tiny inline image',
      );
      assert.equal(sdk.verify(inline).ok, true);
      assert.equal(sdk.verifyManifest(manifest), inline.merkleRoot);
    } finally {
      sdk.close(inline);
    }

    console.log(
      `SDK smoke OK: open(url) slabs=${fromObject.packedSlabs.length}B ` +
        `ls(${expected.a_paths.length}) cat(${expected.hello.length}+${big.length}B) ` +
        `verify(${expected.drops_verified ?? 'ok'}) bundle(${bundle.length}B) inline`,
    );
  } finally {
    server.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
