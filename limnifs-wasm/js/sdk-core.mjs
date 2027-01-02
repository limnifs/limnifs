// LimniFS JS SDK core — worker/browser/Node-friendly helpers over the
// limnifs-wasm bindings (#691). Pure ESM, no DOM APIs and no Node
// built-ins: only `fetch` (overridable) and the injected bindings.

const IMAGE_BUNDLE_MAGIC = [0x4c, 0x4d, 0x46, 0x53, 0x42, 0x4e, 0x44, 0x31]; // "LMFSBND1"

function toBytes(value, what) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new TypeError(`${what} must be a Uint8Array or ArrayBuffer`);
}

/** Pack slab byte arrays into the `[u32 count]([u32 len][bytes])*` format. */
export function packSlabs(slabs) {
  if (!Array.isArray(slabs)) throw new TypeError('slabs must be an array of Uint8Array');
  let total = 4;
  const parts = slabs.map((slab, index) => {
    const bytes = toBytes(slab, `slabs[${index}]`);
    total += 4 + bytes.length;
    return bytes;
  });
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint32(0, parts.length, true);
  let pos = 4;
  for (const bytes of parts) {
    view.setUint32(pos, bytes.length, true);
    pos += 4;
    out.set(bytes, pos);
    pos += bytes.length;
  }
  return out;
}

/** Unpack the `[u32 count]([u32 len][bytes])*` slab bundle. */
export function unpackSlabs(packed) {
  const bytes = toBytes(packed, 'packedSlabs');
  if (bytes.length < 4) throw new Error('packed slab bundle is truncated');
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const count = view.getUint32(0, true);
  let pos = 4;
  const slabs = [];
  for (let i = 0; i < count; i += 1) {
    if (pos + 4 > bytes.length) throw new Error('packed slab bundle is truncated');
    const len = view.getUint32(pos, true);
    pos += 4;
    if (pos + len > bytes.length) throw new Error('packed slab bundle is truncated');
    slabs.push(bytes.slice(pos, pos + len));
    pos += len;
  }
  return slabs;
}

/**
 * Pack a manifest + slabs into one self-describing byte bundle:
 * `"LMFSBND1" | u32 manifestLen LE | manifest | packedSlabs`.
 * `open(bytes)` accepts this bundle, or a bare manifest for inline-only images.
 */
export function packImage(manifest, slabs) {
  const manifestBytes = toBytes(manifest, 'manifest');
  const packed = Array.isArray(slabs) ? packSlabs(slabs) : toBytes(slabs, 'packedSlabs');
  const out = new Uint8Array(8 + 4 + manifestBytes.length + packed.length);
  out.set(IMAGE_BUNDLE_MAGIC, 0);
  new DataView(out.buffer).setUint32(8, manifestBytes.length, true);
  out.set(manifestBytes, 12);
  out.set(packed, 12 + manifestBytes.length);
  return out;
}

function isBundle(bytes) {
  return (
    bytes.length >= 8 &&
    IMAGE_BUNDLE_MAGIC.every((byte, index) => bytes[index] === byte)
  );
}

function parseBundle(bytes) {
  if (bytes.length < 12) throw new Error('image bundle is truncated');
  const manifestLen = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(8, true);
  const manifestEnd = 12 + manifestLen;
  if (manifestEnd > bytes.length) throw new Error('image bundle manifest is truncated');
  return {
    manifest: bytes.slice(12, manifestEnd),
    packedSlabs: bytes.slice(manifestEnd),
  };
}

function toOffset(value) {
  if (typeof value === 'bigint') {
    if (value < 0n) throw new RangeError('offset must be non-negative');
    return value;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError('offset must be a non-negative safe integer or bigint');
  }
  return BigInt(value);
}

function toLength(value) {
  const length = typeof value === 'bigint' ? Number(value) : value;
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new RangeError('length must be a non-negative safe integer');
  }
  return length;
}

function wrap(bindings, manifest, packedSlabs, meta) {
  const raw = bindings.WasmImage.openPacked(manifest, packedSlabs);
  let freed = false;
  const ensure = () => {
    if (freed) throw new Error('image is closed');
    return raw;
  };
  const readRange = (path, offset, length) => {
    const reader = ensure();
    return reader.readRange(path, toOffset(offset), toLength(length));
  };
  const image = {
    manifest,
    packedSlabs,
    raw,
    ...meta,
    merkleRoot: raw.merkleRoot,
    listJson: () => ensure().listJson(),
    statJson: (path) => ensure().statJson(path),
    ls: () =>
      JSON.parse(ensure().listJson()).filter((entry) => entry.path !== ''),
    stat: (path) => JSON.parse(ensure().statJson(path)),
    cat: (path, options = {}) => {
      const reader = ensure();
      if (options.offset !== undefined || options.length !== undefined) {
        const size = JSON.parse(reader.statJson(path)).size;
        const offset = options.offset ?? 0;
        const offsetNumber = Number(toOffset(offset));
        const length = options.length ?? Math.max(0, size - offsetNumber);
        return reader.readRange(path, toOffset(offset), toLength(length));
      }
      return reader.readFile(path);
    },
    readRange,
    verify: () => {
      ensure();
      return JSON.parse(bindings.verify(manifest, packedSlabs));
    },
    free: () => {
      if (!freed) {
        freed = true;
        raw.free();
      }
    },
  };
  if (typeof Symbol.dispose === 'symbol') {
    image[Symbol.dispose] = () => image.free();
  }
  return image;
}

async function fetchBytes(fetchFn, url, what) {
  const response = await fetchFn(url);
  if (!response.ok) {
    throw new Error(`${what} fetch failed: HTTP ${response.status} for ${url}`);
  }
  return new Uint8Array(await response.arrayBuffer());
}

async function openUrl(bindings, url, options) {
  const fetchFn = options.fetch ?? globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new Error('open(url) requires a fetch implementation (pass options.fetch)');
  }
  const baseHref = options.baseUrl ?? globalThis.location?.href;
  const manifestUrl = url instanceof URL ? url : new URL(url, baseHref);
  const manifest = await fetchBytes(fetchFn, manifestUrl.href, 'manifest');
  const slabNames = JSON.parse(bindings.slabNames(manifest));
  const slabBase = options.slabBaseUrl ?? manifestUrl.href;
  const slabs = await Promise.all(
    slabNames.map(async (name) => {
      const override = options.slabUrls?.[name];
      const slabUrl = new URL(override ?? name, slabBase);
      return fetchBytes(fetchFn, slabUrl.href, `slab ${name}`);
    }),
  );
  return wrap(bindings, manifest, packSlabs(slabs), {
    url: manifestUrl.href,
    slabNames,
  });
}

/**
 * Create an SDK view over an initialized limnifs-wasm bindings object
 * (`require('./pkg')` in Node, or `import * as bindings from
 * './limnifs_wasm.js'` in a bundler/browser). The returned functions
 * work in workers, browsers, and Node.
 */
export function createLimniFS(bindings) {
  if (!bindings || !bindings.WasmImage || typeof bindings.verify !== 'function') {
    throw new TypeError('createLimniFS requires the limnifs-wasm bindings');
  }

  async function open(input, options = {}) {
    const resolved = input && typeof input.then === 'function' ? await input : input;
    if (
      resolved &&
      typeof resolved === 'object' &&
      !(resolved instanceof Uint8Array) &&
      !(resolved instanceof ArrayBuffer) &&
      !ArrayBuffer.isView(resolved) &&
      typeof resolved.ls === 'function' &&
      resolved.raw
    ) {
      return resolved;
    }
    if (typeof resolved === 'string' || resolved instanceof URL) {
      return openUrl(bindings, resolved, options);
    }
    if (
      resolved instanceof Uint8Array ||
      resolved instanceof ArrayBuffer ||
      ArrayBuffer.isView(resolved)
    ) {
      const bytes = toBytes(resolved, 'image');
      if (isBundle(bytes)) {
        const { manifest, packedSlabs } = parseBundle(bytes);
        return wrap(bindings, manifest, packedSlabs, { source: 'bundle' });
      }
      // A bare manifest is a valid inline-only image.
      return wrap(bindings, bytes, packSlabs([]), { source: 'manifest' });
    }
    if (resolved && typeof resolved === 'object' && resolved.manifest != null) {
      const manifest = toBytes(resolved.manifest, 'manifest');
      let packedSlabs;
      if (resolved.packedSlabs != null) {
        packedSlabs = toBytes(resolved.packedSlabs, 'packedSlabs');
      } else {
        packedSlabs = packSlabs(resolved.slabs ?? []);
      }
      return wrap(bindings, manifest, packedSlabs, {
        source: resolved.url ?? 'object',
      });
    }
    throw new TypeError(
      'open expects a URL, image bytes, {manifest, packedSlabs|slabs}, or an open image',
    );
  }

  return {
    open,
    packImage,
    packSlabs,
    unpackSlabs,
    ls: (image) => image.ls(),
    stat: (image, path) => image.stat(path),
    cat: (image, path, options) => image.cat(path, options),
    readRange: (image, path, offset, length) => image.readRange(path, offset, length),
    verify: (image) => image.verify(),
    close: (image) => image.free(),
    verifyManifest: (manifest) => bindings.verifyManifest(toBytes(manifest, 'manifest')),
    /** Raw bindings passthrough for advanced callers (`WasmImage`, `ImageBuilder`, ...). */
    bindings,
  };
}
