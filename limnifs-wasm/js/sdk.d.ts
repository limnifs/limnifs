// TypeScript declarations for the `@limnifs/limni-wasm` JS SDK (#691).

export {
  default,
  default as init,
  initSync,
  CreatedImage,
  ImageBuilder,
  WasmImage,
  createProfiles,
  diff,
  list,
  slabNames,
  stats,
} from "./limnifs_wasm";

import type { WasmImage as RawWasmImage } from "./limnifs_wasm";

export interface Entry {
  path: string;
  inode: number;
  mode: number;
  size: number;
  mtime_ns: number;
  kind: string;
}

export interface StatEntry extends Entry {}

export interface VerifyReport {
  ok: boolean;
  error: string | null;
  merkle_root: string;
  extra_bytes: number;
  slabs: number;
  drops_verified: number;
  drops_failed: number[];
  missing_drops: number[];
  plaintext_bytes: number;
}

export interface OpenOptions {
  /** Fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof fetch;
  /** Base URL used to resolve a relative manifest URL in browsers. */
  baseUrl?: string;
  /** Base URL used to resolve slab sidecar names (default: manifest URL). */
  slabBaseUrl?: string;
  /** Per-sidecar URL overrides keyed by slab file name. */
  slabUrls?: Record<string, string>;
}

export interface ReadOptions {
  offset?: number | bigint;
  length?: number | bigint;
}

export interface OpenObjectInput {
  manifest: Uint8Array | ArrayBuffer;
  packedSlabs?: Uint8Array | ArrayBuffer;
  slabs?: Array<Uint8Array | ArrayBuffer>;
  url?: string;
}

export interface LimniImage {
  manifest: Uint8Array;
  packedSlabs: Uint8Array;
  raw: RawWasmImage;
  url?: string;
  slabNames?: string[];
  source?: string;
  merkleRoot: string;
  listJson(): string;
  statJson(path: string): string;
  ls(): Entry[];
  stat(path: string): StatEntry;
  cat(path: string, options?: ReadOptions): Uint8Array;
  readRange(path: string, offset: number | bigint, length: number | bigint): Uint8Array;
  verify(): VerifyReport;
  free(): void;
  [Symbol.dispose]?(): void;
}

export type OpenInput =
  | string
  | URL
  | Uint8Array
  | ArrayBuffer
  | OpenObjectInput
  | LimniImage;

export function open(input: OpenInput, options?: OpenOptions): Promise<LimniImage>;

export function ls(image: LimniImage): Entry[];
export function stat(image: LimniImage, path: string): StatEntry;
export function cat(image: LimniImage, path: string, options?: ReadOptions): Uint8Array;
export function cat(manifest: Uint8Array, packedSlabs: Uint8Array, path: string): Uint8Array;
export function readRange(
  image: LimniImage,
  path: string,
  offset: number | bigint,
  length: number | bigint,
): Uint8Array;
export function verify(image: LimniImage): VerifyReport;
export function verify(manifest: Uint8Array, packedSlabs: Uint8Array): string;
export function close(image: LimniImage): void;

export function packSlabs(slabs: Array<Uint8Array | ArrayBuffer>): Uint8Array;
export function unpackSlabs(packed: Uint8Array | ArrayBuffer): Uint8Array[];
export function packImage(
  manifest: Uint8Array | ArrayBuffer,
  slabs: Array<Uint8Array | ArrayBuffer> | Uint8Array | ArrayBuffer,
): Uint8Array;

export function verifyManifest(manifest: Uint8Array | ArrayBuffer): string;

export function createLimniFS(bindings: {
  WasmImage: typeof RawWasmImage;
  verify: (manifest: Uint8Array, packedSlabs: Uint8Array) => string;
  verifyManifest: (manifest: Uint8Array) => string;
  slabNames: (manifest: Uint8Array) => string;
}): {
  open: typeof open;
  packImage: typeof packImage;
  packSlabs: typeof packSlabs;
  unpackSlabs: typeof unpackSlabs;
  ls: typeof ls;
  stat: typeof stat;
  cat: typeof cat;
  readRange: typeof readRange;
  verify: typeof verify;
  close: typeof close;
  verifyManifest: typeof verifyManifest;
  bindings: unknown;
};
