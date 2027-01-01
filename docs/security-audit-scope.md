# Security audit scope and internal pre-audit

**Status:** internal pre-audit completed 2026-12-31 for v0.4.14 (`af210169`);
follow-up fixes 2027-01-01 (v0.4.21: F-13 closed, F-18 hardened — see §10);
external third-party audit still to be engaged (owner process, tracking
issue [#491](https://github.com/limnifs/limnifs/issues/491)).
**Audit target:** LimniFS v0.4.14 — workspace crates `limnifs-format`,
`limnifs-ocb3`, `limnifs-core`, `limnifs-write`, `limni`, plus the
`publish = false` `limnifs-reader`, `limnifs-conformance`, `limnifs-bench`
and `limnifs-wasm` crates and the `fuzz/` cargo-fuzz workspace.
**Normative format text:** [`limnifs/spec`](https://github.com/limnifs/spec)
(`bit-level/30`–`59`, `wire-format/`, `registries/`, `crypto/`);
`docs/format-spec.md` is the standalone index.

This document is the auditor package: what the system is, what is
attacker-controlled, where every parser and crypto operation lives, the
unsafe-code inventory, the conformance/fuzz/CI evidence, the results of
the automated checks run during this pre-audit, the findings register
(everything found in this pass, fixed or open), and a suggested engagement
checklist.

## 1. Purpose and status

LimniFS parses attacker-controlled bytes by design: an image manifest, its
slab sidecars, a malicious share, a MitM'd HTTP range response, a tampered
locator, an encrypted blob, or a CLI argument. The goal of the external
audit is to validate the fail-closed handling, memory/CPU bounds, and
cryptographic construction of that surface before a 1.0 format promise.

What this internal pass did:

- Read the parsers, codec dispatch, seekable-container decode, cache
  accounting, crypto modules, locator/remote transport and unsafe sites at
  `af210169`.
- Fixed the concrete findings that were safe to fix now in the same
  branch (`audit/491-internal-preaudit`); each fix has a regression test.
- Ran the automated checks in §9 and recorded exact outcomes.
- Left genuine product/spec decisions (wire ceilings, threat-model
  statements) in the open findings register (§10) rather than deciding
  them unilaterally.

Follow-up 2027-01-01 (v0.4.21): F-13 closed — the RFC 7253 Appendix A
AES-256/TAGLEN=128 known-answer vector is pinned in `limnifs-ocb3` and
in `limnifs-conformance/tests/ocb3_vectors.rs`; it caught a real
`initial_offset` nonce-window bug in `limnifs-ocb3` (fixed). F-18
hardened: XZ decodes through `xz_decompress_with_limit(expected_len)`,
Snappy validates its declared-length preamble before the decoder
allocates, Deflate64 and the other whole-`Vec` wrappers verify the
decoded length equals `expected_len` (`codec::check_expected_len`,
regression test `limnifs-core/tests/codec_expected_len.rs`). F-12
remains an owner/spec decision (see §10).

What is still required: engage an external auditor (owner), hand them this
document plus the repository and spec, receive and triage the report, and
link the result from `docs/` or the release note (acceptance criteria of
#491). No external audit has been performed yet.

## 2. System and asset overview

LimniFS is a content-addressed, compressed, immutable filesystem image
format: one `.lim` manifest plus content-named slab sidecars. Drop identity
is `BLAKE3(plaintext)`; codec, encryption and erasure coding are
representations, never identity. The `ManifestRoot` is
`BLAKE3("limnifs/v1" || ten 32-byte section hashes)`.

| Crate | Depends on | Role in the trust surface |
|---|---|---|
| `limnifs-format` | nothing | Wire primitives: `DropId`, `SlabId`, `ManifestRoot`, `Representation`, magics |
| `limnifs-ocb3` | nothing (`aes`, `cipher`) | Pure-Rust AES-256-OCB3 AEAD (RFC 7253) |
| `limnifs-core` | format, ocb3 | Manifest/slab parsers, Merkle root, slab/drop readers, SIEVE caches, codec registry, locators, crypto, `ImageReader`, vault |
| `limnifs-write` | format, core | Writer: FastCDC chunker, classifier/tournament, slab packing, manifest assembly, layers/RW/stream, tar/EROFS import |
| `limni` | core, write | CLI binary + VFS/FUSE front ends (`verify`, `extract`, `cat`, `tar`, `mount`, `seal`/`open`, `shamir-*`, …) |
| `limnifs-reader` | nothing but `blake3` + `omnizip` | Minimal independent reader proving spec implementability (`publish = false`) |
| `limnifs-conformance` | format, core | Declarative vectors, manifest builder, differential harness (`publish = false`) |
| `limnifs-bench` | core, write | Perf gates and scorecards (`publish = false`) |
| `limnifs-wasm` | core, write, format | WASM bindings |

Read path in one paragraph: `ImageReader::open`
(`limnifs-core/src/read.rs:252`) reads and parses the manifest
(`parse_manifest_header` → `parse_feature_flags_section` →
`parse_metadata_reference` → `parse_metadata_blob` → `parse_slab_index`),
opens or mmaps slab sidecars through `SlabStore`, and wraps the store in
`CachedSlabStore` (bounded decoded-drop cache + seekable-frame cache +
footer cache). `FileReader::read_at` walks only the intersecting
slices/drops; drops over 1 MiB are LMSK seekable containers whose frames
are decoded on demand. `limni verify --deep` and `limnifs_core::verify`
re-hash drop plaintexts against `DropId`; ordinary reads trust container
structure and decode errors but do not re-hash every drop (see §10,
F-14). Manifest-only mode (`open_manifest_only*`, `http` feature) resolves
slab ranges over `http://`/`https://`/`s3://`/`ipfs://` locators through
`PositionedReader` implementations under `RemoteFetchBudget`.

## 3. Trust boundaries and attacker-controlled inputs

| Input | Entry point | Primary code | Notes |
|---|---|---|---|
| Manifest bytes (`.lim`) | `ImageReader::open` / `from_parts`, CLI `verify`, `ls`, `extract`, `inspect`, vault adopt | `limnifs-core/src/{header,feature_flags,metadata_reference,slab_index,ec_params,dms_policy,history,delta_linkage,profile_descriptor,dictionary_section,slab_hints,vault}.rs`, `verify.rs` | All section parsers are fail-closed. Optional trailer sections are probed heuristically for Merkle-root parity (writer order); see `verify.rs::walk_trailer`. |
| Metadata blob | Inline in metadata reference v1/v2, or `file:metadata-*.bin` sidecar | `metadata_reference.rs`, `metadata.rs`, `inode.rs`, `directory_node.rs` | Inline payload ≤ 1 MiB on-wire; external sidecar has no ceiling (issue #191, intentional). |
| Slab sidecars (`LIM1`) | `SlabStore::load` / `load_mmap_in`, `ImageReader::from_parts`, remote `PagedSlab` | `slab.rs`, `drop_record.rs`, `slab_reader.rs`, `paged_slab.rs`, `slab_store.rs` | 56-byte header, 50-byte drop records, solid window; slab ceiling 64 MiB default; drop plaintext ceiling 128 MiB default; no ceiling override is wired to the reader today. |
| Seekable container (`LMSK` v1/v2) | Inside a drop window flagged seekable | `seekable.rs`, `slab_cache.rs` | Footer entry table parsed from the container end; frame count bounded by container length; frame decode via registry. |
| Locator URIs (`file:`, `http://`, `https://`, `s3://`, `ipfs://`, custom) | Slab index, metadata reference | `locator.rs`, `http_locator.rs`, `s3_locator.rs`, `ipfs_locator.rs`, `fetch.rs` | `file:` joins are flat-name-only (`local_sidecar_name`, CWE-22 gate). HTTP(S) request target/host are manifest-controlled and now reject control/space bytes. |
| Remote HTTP responses | Range reads over `PositionedReader` | `http_locator.rs`, `fetch.rs`, `paged_slab.rs`, `remote_cache.rs` | Body size, header line/block size, chunk size and `Content-Length` are bounded; `RemoteFetchBudget` bounds what is requested/charged (per-request 64 MiB, lifetime 1 GiB default). |
| Encrypted blobs / envelopes | Sealed drops, `.lkey` per-drop envelopes, `.limsig` sidecars | `vault_crypto.rs`, `key_wrap.rs`, `key_wrap_pq.rs`, `signing.rs`, `external_key.rs`, `aead_ops.rs` | AEAD tags fail closed; envelope/limsig parsers validate magic, version, lengths and UTF-8 before use. |
| Vault index checkpoint & WAL | `<vault>/` local files, `VaultIndex::deserialize`, WAL replay | `vault.rs` | Local state; treated as untrusted bytes (counted allocations are bounded before allocation). |
| Dictionary / warm-start prefix sections | Manifest trailer; `dict_id` in drop records | `dictionary_section.rs`, `slab_store.rs`, codec `zstd_dict`/`decompress_with_prefix` | Dictionary ≤ 1 MiB each (≤ 255 entries); prefix views cached under a 128 MiB byte cap; chain depth ≤ 64. |
| Codec streams inside drops / metadata | Every decompression | `limnifs-core/src/codec/mod.rs` + 40+ codec modules | See §5. |
| CLI arguments, paths, config (TOML) | `limni`, write config, categorizer rules | `limni/src/*.rs`, `limnifs-core/src/categorization_policy.rs`, `chunking_config.rs`, `compression_tournament_config.rs` | Extract entry names validated as one filesystem component (`live_tree.rs::validate_tree_name`, no `.`/`..`/separators/NUL); openat with `O_CLOEXEC`, no `O_NOFOLLOW` (see §10 F-15). |
| Unsafe/mmap boundaries | Slab open, tar import, write source read | `limnifs-core/src/read.rs`, `limnifs-core/src/slab_store.rs`, `limnifs-write/src/lib.rs`, `limni/src/main.rs` | §7. |

Explicit trust assumptions (reviewer should challenge them):

1. **Authenticity is separate from parsing.** The manifest content is
   untrusted bytes; `ManifestRoot` recomputation (`verify::manifest_root`)
   and `.limsig` verification are explicit operations. A `.limsig` embeds
   the signer public key; callers must apply their own key-trust policy.
2. **Ordinary reads do not re-hash drop plaintexts or slab content.**
   `verify`, `verify --deep`, `check`, `limni verify-sig` and the vault
   scrub paths verify identity; `cat`/`extract`/`mount` trust codec/container
   decoding and fail only on decode errors (F-14).
3. **Local sidecar files are assumed immutable while mapped.** mmap SAFETY
   comments acknowledge that an external truncator can cause SIGBUS; there
   is no in-process protection against a hostile concurrent writer.
4. **`file:` locators cannot escape the image directory**; remote locators
   can reach whatever host the manifest names (SSRF surface is inherent to
   manifest-only mode; budgeted but not host-allowlisted).
5. **Secrets are in process memory** unless the caller uses
   `external_key::ExternalKeyHandle` (hardware/OS key store). There is no
   `mlock`/`zeroize` crate in the tree (§6).

## 4. Parser and wire-format inventory

All manifest/slab parsers read through `ManifestCursor`
(`limnifs-core/src/cursor.rs`): `read_n` does a checked `pos + n` and
bounds check against the slice, returning `TooShort`/`Corrupt`; no
unchecked indexing on wire lengths. `limnifs-reader` has its own equivalent
`Cur` with the same `checked_add` + slice bounds discipline.

| Section / structure | Spec (limnifs/spec) | Parser entry point | Ceilings / bounds checked |
|---|---|---|---|
| Manifest header (16 B, `LMFS`) | `bit-level/35` | `header.rs` `parse_manifest_header` | reserved bytes zero; versions enforced by higher layer (`verify`, `ImageReader` require 1.1.1 via `verify`/read helpers) |
| Feature flags | `bit-level/36` | `feature_flags.rs` `parse_feature_flags_section` | count × 3 checked against remaining before allocation; unknown required flag → `UnsupportedFeature`; duplicates/0 id rejected |
| Metadata reference v1/v2 | `bit-level/38` | `metadata_reference.rs` `parse_metadata_reference` | per-locator URI ≤ 4 KiB; inline on-wire ≤ 1 MiB; v2 decompression must match `uncompressed_len`; **no ceiling on `uncompressed_len`** (F-12) |
| Locator entry / list | `bit-level/37` | `locator.rs` `parse_locator_entry_with_ceiling`, `parse_locator_entries_with_ceiling` | count pre-check (count × 4 ≤ remaining) before `Vec::with_capacity`; URI length min/max; UTF-8; RFC 3986 scheme |
| Slab index | `bit-level/39` | `slab_index.rs` `parse_slab_index_with_ceiling` | entry count pre-check (× 44 ≤ remaining); duplicate slab ids rejected; dense-ordinal contract enforced by both `ImageReader` paths (F-03) |
| EC params | `bit-level/43` | `ec_params.rs` `parse_ec_params` | override count pre-check; k/m ≤ 255, k+m ≤ 256 validated |
| DMS policy | `bit-level/44` | `dms_policy.rs` `parse_dms_policy` | share count must equal n (n ≤ 255); share_data ≤ 1 KiB, hint ≤ 4 KiB ceilings |
| History | `bit-level/40` | `history.rs` `parse_history_with_ceiling` | entry count pre-check (× 17 ≤ remaining); inputs buffered from `read_n` before `Vec::with_capacity`; params ≤ 4 KiB ceiling |
| Metadata blob | `bit-level/33`, `34`, `47` | `metadata.rs` `parse_metadata_blob_with_ceiling`; `inode.rs`; `directory_node.rs` | inode/dir-node counts pre-checked before allocation; per-inode xattr, slice-map, directory-entry counts pre-checked (F-01/F-02); inline data ≤ 4 KiB (`DEFAULT_INLINE_DATA_MAX_BYTES`); names UTF-8, no `/`/NUL, sorted, unique; slice map contiguous from 0 |
| Slab header | `bit-level/30` | `slab.rs` `parse_slab_header_with_ceiling` | total_length ≥ 56 and ≤ 64 MiB default; version 1; extended descriptors rejected |
| Drop record (50 B) | `bit-level/31` | `drop_record.rs` `parse_drop_record_with_ceiling` | plaintext_len ≤ 128 MiB default; slab/record AEAD+EC consistency; offset+len overflow check; dict_id/flags semantics |
| Slab record walk | `bit-level/30`, `31` | `slab_reader.rs` `parse_slab`; `paged_slab.rs` `parse_slab_record_table` | total_length == buffer length; record/window boundary derivation with checked u64 sums; records bounded by slab length |
| Seekable footer (LMSK v1/v2) | `bit-level/48` | `seekable.rs` `parse_footer_tail` / `parse_footer_suffix` / `parse_footer` | tail magic/version; frame_count × entry width checked and must fit container; lengths must sum to body; zero-length frame rejected in multi-frame containers; `starts` cumulative sum u64 |
| Profile descriptor | `bit-level/56` | `profile_descriptor.rs` `parse_profile_descriptor` | name length ≤ 64; bounded params |
| Dictionary section v1/v2/v3 | `bit-level/55` | `dictionary_section.rs` `parse_dictionary_section_any` | count ≤ 255; dict size ≤ 1 MiB; v2/v3 drop ids 32 B; prefix source codec validated |
| Slab hints | `bit-level/49` | `slab_hints.rs` `parse_slab_hints` | per-entry bounded; ids cross-checked against slab index in `verify.rs` |
| Vault ref | `bit-level/50` | `vault.rs` `parse_vault_ref` | exact 65-byte section, magic/version |
| Delta linkage | `bit-level/45` | `delta_linkage.rs` `parse_delta_linkage` | op count and tree-op sizes checked against remaining; Merkle-slot hashed by `verify.rs` |
| Encryption descriptor | `bit-level/32` | `encryption_descriptor.rs` `parse_encryption_descriptor` | fixed layout + bounded trailing data |
| Independent-reader parsers | `bit-level/30`–`39`, `46`–`48` | `limnifs-reader/src/{manifest,metadata,slabs,codec}.rs` | Same checked-cursor model; count allocations pre-checked against remaining; v1/v2 LMSK commitments verified |

Fail-closed properties enforced across these parsers (verified by
inspection and conformance negative vectors):

- Unknown versions, unknown required feature flags, reserved/duplicate
  flag ids, non-zero reserved bytes, unsorted/duplicate directory names,
  unknown file types/entry types, unknown codecs/AEADs/EC schemes →
  `UnsupportedFeature`/`Corrupt`, never a fallback guess.
- All length prefixes are checked against remaining bytes before any
  allocation (`checked_mul` + `remaining_len` pre-checks, added in this
  pass where missing — F-01, F-02, F-09).
- Every `Vec::with_capacity` / `HashMap::with_capacity` sized from wire
  data has either a byte-footprint pre-check or is bounded by a fixed
  ceiling (table above; exceptions listed in §10).
- `limnifs-core`'s slab decode path and `limnifs-reader` return errors,
  never panics, on malformed records; codec panics are caught by
  `codec::codec_call` and converted to `CoreError::Corrupt`.

## 5. Codec and decompression attack surface

The default registry (`limnifs-core/src/codec/mod.rs:595` `impl Default for
CodecRegistry`) registers **44 codec ids**: store, LZ4 / LZ4-HC, ZSTD,
XZ/LZMA2, Brotli, DEFLATE / libdeflate / DEFLATE64, Snappy, FLAC, Rice++,
FSST+Brotli, BLOSC2 shuffle/bitshuffle composites, ZPAQ, PPMd/PPMd8 GLZA,
BZip2, 12 BCJ composites, 8 typed transforms (CSV, num, PCM, metadata,
text, XML, ML, shuffle+XZ), 2 precomp transforms, and Brotli large-window
(see the two tables below for ids). Unknown or unregistered ids fail
closed with `UnsupportedFeature`. Registry dispatch is OCP: adding a
codec is one module + one registration; ids are wire format and never
renumbered.

| Group | Ids | Implementation | Notes for reviewer |
|---|---|---|---|
| Store / general | `0x00` store, `0x01` lz4, `0x13` lz4-hc, `0x02` zstd, `0x03` xz, `0x04` brotli, `0x05` deflate, `0x14` libdeflate, `0x06` snappy, `0x10` bzip2, `0x11` deflate64, `0x38` brotli-lw | in-tree wrappers over `omnizip` 0.21.158, pinned `omnizip-lz4` 0.21.136 / `omnizip-brotli` 0.21.117 / `omnizip-codecs` 0.21.136, plus the in-tree `lz4_fast` block decoder | `expected_len` must match exactly; ZSTD decode is the in-tree `zstd_fast` driver (differential-pinned to omnizip); XZ/DEFLATE/BZip2/Snappy/Deflate64 delegate to omnizip decoders |
| Content-specific / model codecs | `0x07` flac, `0x08` ricepp, `0x09` fsst+brotli, `0x0A` shuffle+lz4, `0x0E` shuffle+zstd, `0x0F` bitshuffle+lz4, `0x0B` zpaq, `0x0C` ppmd, `0x12` ppmd8, `0x0D` glza | `fsst_brotli`, `shuffle_*`, `bitshuffle_lz4`, `zpaq`, `ppmd`/`ppmd8`, `glza`, `flac`, `ricepp` | Row/column codecs not used by the default profile but reachable from any valid drop record id |
| Transform composites | `0x20`, `0x21`, `0x23`, `0x24`, `0x2A`–`0x31` (12 BCJ LZ4/ZSTD pairs); `0x25` csv-xform, `0x27` num-xform, `0x28` pcm-xform, `0x29` metadata-xform, `0x32` text-xform, `0x33` shuffle+xz, `0x34` xml-xform, `0x35` ml-xform | `bcj_composites`, `transform_csv`, `transform_num`, `transform_pcm`, `transform_metadata`, `transform_text`, `transform_xml`, `transform_ml`, `shuffle_xz` | Container parsers validate their own headers/counts; inner blobs decoded with the profile codec; CSV transform has the largest `unsafe` block (§7) |
| Precompression | `0x36` (PCD1/PCD2), `0x37` (PCJ1/2/3) | `precomp_deflate*`, `precomp_jpeg*` | Parsers for embedded deflate/JPEG structures; bounded block guards and exact rebuild verification; fuzzed via `slab_decode` as part of window decode |
| Seekable frames | LMSK v1/v2 | `seekable.rs` | Per-frame `uncomp_len` ≤ u32; total uncompressed must equal drop record `plaintext_len`; frame compressed lengths must sum to container body; v2 per-frame BLAKE3 verified on checked paths |
| Warm-start / dictionaries | ZSTD dict (`zstd_dict`), XZ/text/XML/shuffle-XZ prefix views | `limnifs-core/src/codec/zstd_dict.rs`, `xz::decompress_with_prefix`, `transform_*::decompress_with_prefix*` | Prefix views derived from a source drop (BLAKE3-checked) or dictionary section; cache capped at 128 MiB; chain depth ≤ 64; seekable drops cannot combine with a dictionary |

Bounds and defences added or confirmed in this pass:

- `MAX_DECOMPRESS_PREALLOC_BYTES` (128 MiB, `limnifs-core/src/codec/mod.rs`) caps every
  initial capacity hint/reserve derived from wire sizes: LZ4 block size
  prefix, ZSTD `capacity_hint` and frame `content_size` reserve, and the
  v2 metadata reference's declared `uncompressed_len`.
- `lz4_fast::decompress_block` now rejects a literal or match that would
  push output past the declared length the moment it is seen (before the
  copy), instead of expanding and checking at the end; `lz4::decompress_fast`
  rejects a `stored_len` that disagrees with `expected_len` before
  reserving memory.
- `decode_seekable*` enforces `footer.total_uncomp == expected_len`, frame
  length sums, and (checked paths) v2 frame commitments; the `_unchecked`
  extract path trusts structural framing exactly like every non-seekable
  codec (documented at the function).
- `codec_call` wraps every codec call in `catch_unwind` and maps a panic
  to `CoreError::Corrupt` (an unwind, not an abort; OOM aborts are still
  possible only where a codec allocates without a wire-length cap — see
  F-12/F-18).
- Per-drop plaintext ceiling is 128 MiB default (`DEFAULT_DROP_MAX_PLAINTEXT_BYTES`,
  raised from 64 MiB by #544); slab ceiling 64 MiB default; seekable
  frames default 256 KiB.

Residual risk for the auditor (F-18, updated 2027-01-01): the LZ4 and
ZSTD in-tree paths reject output past the declared length as it is
produced; XZ passes `expected_len` as the upstream output ceiling
(`xz_decompress_with_limit`); PPMd7/8 decode exactly the header-declared
size (which must equal `expected_len`); DEFLATE/libdeflate decode under
the upstream 1032×-input ratio cap. The Snappy wrapper validates the
block preamble against `expected_len` before the upstream decoder
allocates. Every codec wrapper verifies the decoded length equals
`expected_len` (`codec::check_expected_len`). Still residual: Brotli
(frozen `omnizip-brotli` and the unified `brotli-lw` decoder), BZip2,
ZPAQ, GLZA, FLAC, Rice++, the Deflate64 wire decoder and the warm-start
XZ prefix path decode a whole `Vec` before the caller can reject a
length mismatch; the external auditor should review these for
output-length caps or upstream-allocated dictionary sizes.

## 6. Cryptographic inventory

All primitives are pure Rust in default builds; `http-tls` is the only
feature that pulls C/asm (`aws-lc-rs`).

| Purpose | Primitive | Implementation / version | Where |
|---|---|---|---|
| AEAD (wired) | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) | `chacha20poly1305` 0.11.0 | `crypto.rs` `seal`/`open`; vault drop sealing (`vault_crypto.rs`), key-wrap AEAD, `.lkey` envelopes |
| AEAD registry | XChaCha20-Poly1305, AES-256-GCM, AES-256-OCB3 | `aead_ops.rs`; `aes-gcm` 0.11.0; `limnifs-ocb3` over `aes` 0.9.2 / `cipher` 0.5.3 | `AeadRegistry::default_registry` (public API; OCB3 also in `limnifs-ocb3` crate) |
| Key wrap v1 | X25519 + HKDF-SHA256 (local RFC 5869) + XChaCha20-Poly1305 | `x25519-dalek` 3.0.0; `hkdf.rs` over `sha2` 0.11.0; `hmac.rs` (RFC 2104) | `key_wrap.rs` (`key-wrap` feature) |
| Key wrap v2 (hybrid) | MLKEM768-X25519 + SHA3-256 combiner + HKDF + XChaCha20-Poly1305 | `fips203` 0.5.0, `sha3` 0.10.9, `x25519-dalek` 3.0.0 | `key_wrap_pq.rs` (`key-wrap-pq` feature) |
| Manifest signing | Ed25519 | `ed25519-dalek` 3.0.0 | `signing.rs` (`signing` feature) |
| Manifest signing | ML-DSA-65 / ML-DSA-87 (FIPS 204) | `fips204` 0.5.2 | `signing.rs` (`signing-mldsa` feature) |
| Secret sharing | Shamir over GF(2^8) (AES polynomial) | in-tree `shamir.rs` + `gf256.rs` | DMS policy shares |
| Erasure coding | Reed-Solomon over GF(2^8) | in-tree `reed_solomon.rs`, `erasure.rs`, `ec_repair.rs` | `.ec` parity; threshold validated k,m ≤ 255, k+m ≤ 256 |
| Hashing / identity | BLAKE3 (256-bit) | `blake3` 1.8.9 | DropId, slab hash, section hash, Merkle root, frame commitments |
| TLS (opt-in) | rustls 0.23.49 + aws-lc-rs 1.20.0 + webpki-roots 1.0.12 | `http-tls` feature only | `http_locator.rs` |
| CSPRNG | `getrandom` 0.4.3 (OS CSPRNG) | called by CLI keygen and `wrap_key_hybrid`; keygen/Shamir helpers otherwise take a caller RNG closure | `key_wrap_pq.rs`, `key_wrap.rs` tests, `limni` |
| Hashing helpers | SHA-256 / SHA-3 / SHAKE256 | `sha2` 0.11.0, `sha3` 0.10.9 | HKDF/HMAC, SigV4, hybrid KEM |

Key lifetimes and secret handling (factual):

- **Vault master key** (`VaultKey`, 32 bytes + AEAD id): cloned by value;
  `Debug` redacts. Used to derive per-drop key
  `BLAKE3-derive-key("limnifs vault drop key v1", master || drop_id)` and
  nonce `BLAKE3-derive-key("limnifs vault drop nonce v1", ...)[..24]`.
  `DropKeyring` holds per-drop secrets in a `HashMap`, `Debug`-redacted.
- **Per-drop secret** (cryptographic erasure): random 32-byte secret per
  drop, wrapped to recipients in `<vault>/drop-keys/...lkey`; destroying
  the envelope makes the drop undecryptable.
- **Key-wrapped master key**: v1 envelope = ephemeral X25519 public key +
  AEAD ciphertext; ephemeral key is fresh per wrap (`EphemeralSecret` from
  OS RNG). v2 hybrid envelope = ML-KEM-768 ct + X25519 ct + AEAD
  ciphertext under salt `limnifs-keywrap-v2`, AAD binding domain ||
  recipient ek || kem ct.
- **Signing keys**: Ed25519 (`SigningKeyPair`) and ML-DSA
  (`MlDsaKeyPair`); `PrivateKeyMaterial` Debug redacts; PKCS#8/PEM
  parsing bounded by key length. ML-DSA uses deterministic signing
  (`rnd = 0^32`, empty context); Ed25519 signs the raw 32-byte
  `ManifestRoot` (not the whole manifest — the root commits to all
  sections via Merkle).
- **External key handles** (`external_key.rs`): `ExternalKeyHandle`
  trait lets private keys stay in platform stores; the software reference
  (`SoftwareKeyHandle`) holds bytes in memory and redacts `Debug`.
- **`random_id()`** (`vault.rs`): vault id from time/pid/counter via
  splitmix64 — an identifier, not a secret or key. Reviewer should confirm
  nothing relies on it for unpredictability.
- **Nonce/IV discipline**: drop sealing derives a deterministic unique
  (key, nonce) per `(master, drop_id)`; per-drop-key sealing uses a
  per-drop random secret; key wrap derives key+nonce via HKDF from a fresh
  ECDH/hybrid shared secret with distinct salts for v1/v2; AEAD registry
  callers pass explicit nonces (XChaCha 24 B, AES-GCM/OCB 12 B). Re-sealing
  the same content under the same drop key is deterministic and produces
  identical ciphertext; a nonce must never be reused with a different
  plaintext under the same key (caller responsibility for `aead_ops`/`crypto`
  public APIs).
- **Zeroization**: no `zeroize` crate is a direct dependency. Manual
  `.fill(0)` clears transient seeds/randomness in `key_wrap_pq` and the
  OCB3 decrypt path zeroes the buffer on tag mismatch. Master keys,
  cloneable `VaultKey`, decoded plaintext `Vec<u8>` and key bytes are not
  zeroized on drop; no `mlock`/`mprotect`. Shamir share bytes and GF(2^8)
  arithmetic are not constant-time. OCB3 tag compare is constant-time.
- **OCB3 limits**: no product data path currently selects OCB3 — vault
  sealing accepts XChaCha20-Poly1305 only and `crypto::seal`/`open`
  support XChaCha20-Poly1305 + plaintext; OCB3 is exposed through the
  public `limnifs-ocb3` crate and the fallible `aead_ops` registry (and
  the `ocb3_decrypt` fuzz target). `limnifs-ocb3::MAX_INPUT_BYTES` =
  2^28 − 1 bytes; larger plaintext/AAD would index past the precomputed
  L-table. The fallible `aead_ops` wrappers now reject oversized input
  with `Corrupt` (F-11). `limnifs-ocb3` ships round-trip/tamper tests
  only, no RFC 7253 known-answer vectors (F-13).

## 7. Unsafe-code inventory

Workspace-wide, `Cargo.toml` sets `[workspace.lints.rust] unsafe_code =
"deny"`, and every member crate opts in with `[lints] workspace = true`.
`limnifs-ocb3`, `limnifs-conformance` and `limnifs-core` additionally carry
crate-level `#![forbid(unsafe_code)]`/`#![deny(unsafe_code)]`;
`limnifs-reader` carries `#![deny(unsafe_code)]`. (`limnifs-core/src/lib.rs`
also has `#![allow(warnings)]`; rustc still enforces the deny-level
`unsafe_code` lint — verified in this pass.)

Exceptions to the workspace lint:

- The `fuzz/` directory is an excluded cargo-fuzz workspace (`#![no_main]`
  targets) with no `unsafe` code in its targets.
- `limnifs-bench` (`publish = false`) silences the lint at module level in
  `limnifs-bench/src/main.rs:13`, `limnifs-bench/src/resource.rs:12`, `limnifs-bench/src/runners.rs:3`; the only
  `unsafe` blocks are `libc::getrusage` + `std::mem::zeroed` in
  `resource.rs:54-55` (process resource accounting).

Every `#[allow(unsafe_code)]` site in library/product code:

| Site (file:line) | Enclosing fn | Operation / SAFETY argument | Invariants to check |
|---|---|---|---|
| `limnifs-core/src/read.rs:805` | `open_local_slab` | `memmap2::Mmap::map` of a read-only slab file; mapping only read | File is read-only, image immutable; SIGBUS hazard if externally truncated (documented) |
| `limnifs-core/src/slab_store.rs:438`, `448` | `load_mmap_in` | mmap read-only slab; `madvise(MADV_WILLNEED)` prefetch on the valid region | Same + ptr/len match mmap; no mutation |
| `limnifs-core/src/live_tree.rs:572`, `575` | `init_creation_umask` | `libc::umask(0)` then restore, before worker threads start | No concurrent creation between the two calls; called once from main thread |
| `limnifs-core/src/live_tree.rs:657`, `664` | `create_extract_file` | `libc::openat(dir_fd, cname, O_WRONLY\|O_CREAT\|O_TRUNC\|O_CLOEXEC, perm)` and `File::from_raw_fd` | Name is NUL-terminated stack/heap buffer validated as one component; fd checked ≥ 0 then owned by `File`; dir fd alive |
| `limnifs-core/src/live_tree.rs:791` | `set_identity_apple` | `libc::fsetattrlist` with `attrlist` + packed `timespec`/mode stack buffer | Open fd; aligned struct; buffer size matches packed attributes |
| `limnifs-core/src/metadata_ext.rs:339`, `345` | `lget_xattr` (Linux) | `libc::lgetxattr` size query then read into `Vec` | CString path/name; buffer sized to queried size; truncate to `got` |
| `limnifs-core/src/metadata_ext.rs:389`, `400`, `402` | `linux_inode_flags` | `libc::open(..., O_NOFOLLOW)` + `ioctl(FS_IOC_GETFLAGS)` + `close` | fd checked; closed exactly once; no symlink following |
| `limnifs-core/src/metadata_ext.rs:426`, `438`, `445` | `restore_linux_flags` | `open(O_NOFOLLOW)` + `ioctl(FS_IOC_SETFLAGS)` + `close`; flags converted `i32` with overflow error | fd closed on all paths; error captured before close |
| `limnifs-core/src/metadata_ext.rs:476`, `483`, `487`, `496` | `capture_macos_acl` | `acl_get_link_np` / `acl_to_text` / `slice::from_raw_parts` / `acl_free` | Null checks on pointers; `len > 0` before slice; both text and acl freed |
| `limnifs-core/src/metadata_ext.rs:525` | `capture_windows_ads_and_sd` | `FindFirstStreamW` loop over ADS; wide string NUL-terminated | Handle closed with `FindClose`; `cStreamName` length bounded by struct |
| `limnifs-core/src/metadata_ext.rs:1072`, `1104` | `capture_from_path_reads_linux_acl_and_capability` (test fn) | `libc::setxattr` in test fixture | Test-only, local temp file |
| `limnifs-write/src/attrlist.rs:102`, `122` | `read_dir_bulk` | `getattrlistbulk` into aligned `Vec<u64>` buffer; byte view `from_raw_parts` of that buffer | fd alive; kernel writes ≤ `BULK_BUF_BYTES`; entry parsing bounds-checked against buffer length |
| `limnifs-write/src/attrlist.rs:355`, `367` | `open_at` | `libc::openat` + `File::from_raw_fd` | NUL-terminated name; fd ≥ 0 checked, ownership taken |
| `limnifs-write/src/lib.rs:2761` | `process_file` | `memmap2::Mmap::map` of a source file opened read-only | Source tree assumed immutable during write; mapping only read |
| `limnifs-write/src/solid_budget.rs:75` | `total_memory_bytes` | `libc::sysconf(_SC_PHYS_PAGES/_SC_PAGE_SIZE)` | Pure query, no caller memory |
| `limni/src/main.rs:3606` | `limn_from_tar` | `memmap2::Mmap::map` of a caller-owned tar file | Read-only file; external truncation SIGBUS documented |
| `limnifs-write/tests/metadata_superset.rs:185`, `204` | test fixture | `libc::setxattr` in test | Test-only |
| `limnifs-core/src/codec/transform_csv.rs:814` | `decode_int_column` | Unaligned 8-byte loads + 8×8 byte transpose into `vals`; writes prefix sums | `raw.len() == rows * 8`; `r + 8 <= rows`; `vals`/`row_lens` sized `rows`; endianness read_unaligned safe |
| `transform_csv.rs:1182` | `fill_dict` (fast path) | Raw-pointer fixed-width copy from payload into `chunk`, row metadata from `rows`/`positions`/`ends` | `room` means last dict entry start + W ≤ payload.len(), starts monotonic; `p + W <= end <= chunk.len()`; `len <= W`; positions advance by row layout sum; D char in row |
| `transform_csv.rs:1245` | `fill_strings` | Raw-pointer copy of length-prefixed strings into `chunk` | Parse pass validated every 4-byte prefix and cell range; `cur` stays in payload; positions + len + D within row |
| `transform_csv.rs:1368` | `fill_datetime` | (attribute on fn) Fixed 19-byte datetime write + delimiter via raw pointer | Same row-layout invariant as `fill_ints`; time table masked index (`m & 2047`, `s & 63`) |
| `transform_csv.rs:1464` | `copy_cell_raw` | `unsafe fn` fixed-size overlapping-free pointer copies for short cells | Preconditions documented in `# Safety`; callers ensure dst/src valid and non-overlapping |
| `transform_csv.rs:1544`, `1549`, `1569`, `1602`, `1646` | `collect_dict_rows` | `arena.as_mut_ptr().add(row_off)` and raw writes into reserved arena slots; `get_unchecked` over validated slices; `set_len` | Arena reserved for `row_count * dict_cols`; index validated `< n` before `metas.add(idx)`; bytes slice bounded; length only advanced on success; error mid-column leaves `Vec` unchanged |
| `transform_csv.rs:1792` | `fill_ints` | Raw-pointer canonical i64 decimal rendering into `chunk` | Row layout summed from `i64_len(v)`; positions/vals length n; `write_i64_raw` returns exact width |
| `transform_csv.rs:1816`, `1833`, `1867`, `1919` | `write_i64_raw`, `write_u64_prefix4`, `write_u64_raw`, `write_u64_long` | `unsafe fn` decimal renderers writing 1–19 bytes; `DEC_DIGITS.get_unchecked` indexed by <100 | `# Safety` documented at each fn: dst valid for `i64_len` / 4 bytes; digit table indices < 200; stack buffer 20 bytes |
| `transform_csv.rs:1957` | `write_i64_into` (test helper) | Calls `write_i64_raw` after asserting buffer length | Test-only; assertion precedes call |

Notes for the auditor: the `transform_csv` sites are the largest unsafe
surface and are reached from untrusted drop windows (codec `0x25`). Their
safety rests on the row-layout pre-pass in the same module (positions and
row lengths summed from validated cell lengths; chunk allocated to that
exact length) and on `room`/monotonic dictionary metadata. Several inner
blocks inside `collect_dict_rows` and `fill_dict` carry explanatory prose
comments rather than literal `// SAFETY:` markers; the invariants above
are the review checklist. `fill_dict`'s fallback path has an explicit
`s + W <= payload.len()` check; the fast path relies solely on `room`
(the parse-time monotonic-start invariant).

## 8. Conformance, fuzz and CI evidence

### 8.1 Conformance vectors and differential harness

- `limnifs-conformance` carries **235 declarative manifest vectors**,
  SHA-256 pinned in `limnifs-conformance/spec-vectors.sha256`
  (`limnifs-conformance/examples/spec_vectors.rs` regenerates them). Vector families:
  header versions, feature-flag combinations, metadata references,
  slab indexes, EC params, DMS policies, all history ops, optional
  trailers (profile/dictionary/delta), negative fail-closed vectors.
- Drop-record/slab-header vectors: `limnifs-conformance/tests/slab_record_vectors.rs`,
  `slab_v2_vectors.rs`; crypto vectors: `key_wrap_pq_vectors.rs`,
  `external_key_vectors.rs`; JSON schema/report vectors: `json_vectors.rs`.
- Differential harness: `limnifs-conformance/src/differential.rs`
  compares the Rust reader against the independent Python reference
  (`limnifs-py`) on generated and mutated manifests; runs in
  `.github/workflows/differential-gate.yml`
  (`LIMNIFS_RUN_DIFFERENTIAL=1`):
  `LIMNIFS_RUN_DIFFERENTIAL=1 cargo test -p limnifs-conformance`.
- Independent minimal reader: `limnifs-reader` re-implements parsing from
  the spec with no `limnifs-core` dependency; its tests round-trip images
  and verify roots/drop identities.
- Spec vector pins: `limnifs-conformance/tests/spec_vector_pins.rs` checks
  the generated manifest bytes against the SHA-256 file.

### 8.2 Fuzz targets

`fuzz/README.md` documents **18 cargo-fuzz targets** (17 from #572 plus
`codec_decode`, the 0.4 codecs/transforms decode-only harness from #667):

| Target | Path exercised |
|---|---|
| `manifest_header` | `parse_manifest_header` |
| `feature_flags` | `parse_feature_flags_section` |
| `metadata_reference` | `parse_metadata_reference` |
| `slab_index` | `parse_slab_index` |
| `history` | `parse_history` |
| `metadata_blob` | `parse_metadata_blob` (with DoS guards) |
| `slab_header` | `parse_slab_header` |
| `drop_record` | `parse_drop_record` |
| `locator_entry` | `parse_locator_entry` |
| `manifest_root` | `verify::manifest_root` (whole manifest incl. trailers) |
| `locator_entries` | `parse_locator_entries` |
| `profile_descriptor` | `parse_profile_descriptor` |
| `slab_decode` | `parse_slab` + bounded drop plaintext decode |
| `lmsk_frames` | LMSK v1/v2 footer parse, single-frame decode/verify, `decode_seekable*` (4 MiB plaintext cap) |
| `ocb3_decrypt` | OCB3 decrypt/tag verify and encrypt round-trip |
| `key_wrap_envelope` | `key_wrap::unwrap_key` over fuzzed `WrappedKey` |
| `remote_read` | `BoundedPositionedReader` + `parse_slab_record_table` + `PagedSlab::open` over a fuzzed `PositionedReader` |
| `codec_decode` | 0.4 codecs/transforms decode-only harness (`Codec::decompress` directly, no catch_unwind): precomp-deflate `PCD1`/`PCD2` (incl. forward mode 2), precomp-jpeg `PCJ1`/`PCJ2`/`PCJ3`, ml-xform `MLF1`, shuffle+xz, text/xform, xml-xform, brotli-lw |

Seeding: `.github/workflows/nightly-fuzz.yml` (daily 08:00 UTC, or
`workflow_dispatch` with `duration`, default 600 s) runs each target with
`-max_len=65536 -len_control=0 -dict=dictionaries/magic.dict`, after
running `cargo run -p limnifs-conformance --example dump_fuzz_seeds --
fuzz/corpus/<target>` (writes every conformance vector's manifest bytes
as `<name>.lim`). `fuzz/dictionaries/magic.dict` carries `LMFS`, `LIM1`,
`LMSK`, container magics (`TXF1`, `XMF1`, `MXF1`, `CXF1`, `CXF2`, `PXF1`,
`NXF1`), URI schemes. Crash artifacts are uploaded per target; triage
follows `SECURITY.md` (reproduce → minimize → add seed under `fuzz/seeds/`
and regression `#[test]` → fix root cause → only then merge). There is
currently no committed `fuzz/seeds/` directory; crash regression inputs
are kept as unit tests.

### 8.3 CI gates

- `.github/workflows/ci.yml`: **no-shims gate** (reusable workflow),
  **license scan** (`cargo-deny-action --workspace --all-features`),
  **Rust matrix** via the reusable `rust-ci.yml` workflow in the `limnifs/.github` repository, with **MSRV 1.85**
  (fmt, clippy, test, release-config build per repo CLAUDE.md), **semver
  checks** (`cargo semver-checks --workspace --all-features`), **Windows**
  native check + tests on x86_64 and arm64 (all features except `fuse`),
  **WASM** native tests + wasm32 check + Node smoke.
- `.github/workflows/nightly-fuzz.yml`: 18-target fuzz matrix (§8.2).
- `.github/workflows/differential-gate.yml`: cross-reader differential
  gate against `limnifs-py`.
- `.github/workflows/cross-version.yml`: older-reader compatibility gate.
- `.github/workflows/benchmark.yml`: hard perf gates — `readperf`
  (windowed ≥ 200 MB/s, extract ≥ 100 MB/s), `extractperf`, `createperf`
  (create ≥ 50 MB/s), `readcompare`, `bcj --dir /usr/bin`.
- `.github/workflows/e2e-tests.yml`: `limn → verify → verify --deep →
  inspect → ls → cat → extract → stat` smoke.
- `.github/workflows/{rustdoc,wasm,release,flac-corpus,benchmark-scorecard}.yml`
  and release-workspace license scan/SBOM on tag.

## 9. Automated check results (2026-12-31, v0.4.14)

Environment: macOS (Darwin 23.1.0, aarch64), rustc/cargo 1.94.0, nightly
toolchain available, `cargo-fuzz` 0.13.2, `cargo-deny` and `cargo-audit`
installed. All commands run from the audit worktree at `origin/main`
(`af210169`) plus the fixes in this branch.

| Check | Command | Result |
|---|---|---|
| License / bans / advisories / sources | `cargo deny check` | **pass** — `advisories ok, bans ok, licenses ok, sources ok` (exit 0; one `bans` warning for multiple `untrusted` 0.7.1/0.9.0 versions via aws-lc-rs/rustls-webpki; allowed license set in `deny.toml`: MIT, Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2/3, Unicode-3.0, CC0-1.0, ISC, CDLA-Permissive-2.0) |
| Vulnerability audit | `cargo audit` | **pass** — exit 0; 1712 advisories loaded, 191 crate dependencies scanned in `Cargo.lock`, no vulnerabilities reported |
| Dependency / license summary | `cargo tree --workspace --all-features --depth 1 -e normal`; `Cargo.lock` | 191 packages in the workspace lock (84 in `fuzz/Cargo.lock`, excluded workspace). Default core deps are pure Rust (`aes`, `aes-gcm`, `blake3`, `chacha20poly1305`, `ed25519-dalek`, `fips203`/`fips204` (opt-in), `getrandom`, `memmap2`, `omnizip*`, `rayon`, `serde*`, `sha2`, `sha3` (opt-in), `x25519-dalek` (opt-in)); C/asm only under opt-in `http-tls` (`aws-lc-rs` 1.20.0, `rustls` 0.23.49, `webpki-roots` 1.0.12). `fuser` 0.18.0 only under opt-in `fuse`. |
| Formatting | `cargo fmt --all -- --check` | **pass** (after fixes; exit 0) |
| Clippy | `cargo clippy -p limnifs-core -p limnifs-ocb3 --all-targets` | **pass** — exit 0, no diagnostics |
| Unit tests | `cargo test -p limnifs-core --lib --features http,key-wrap`; `cargo test -p limnifs-ocb3 --lib` | **pass** — 837 passed / 0 failed / 1 ignored and 13 passed / 0 failed |
| Fuzz build | `cd fuzz && cargo +nightly fuzz build` | **pass** — exit 0; all 17 targets built (release + sanitizer, 4m32s) |
| Fuzz smoke | short `cargo +nightly fuzz run <target>` (see §9.1) | **pass** — no crashes in smoke windows |
| Unsafe lint | workspace `unsafe_code = "deny"`; verified `#![allow(warnings)]` does not override it | confirmed |

Workspace-wide suites (`cargo test --workspace`, integration tests under
`limnifs-core/tests/`, Windows/WASM/differential/perf workflows) were not
re-run in this pass (host/time bounds); they remain CI gates and the
commands below reproduce them.

### 9.1 Final run log (2026-12-31, branch `audit/491-internal-preaudit`)

- `cargo deny check` — exit 0. Summary: `advisories ok, bans ok,
  licenses ok, sources ok`. Non-failing warning: duplicate `untrusted`
  0.7.1 / 0.9.0 via aws-lc-rs and rustls-webpki.
- `cargo audit` — exit 0. Loaded 1712 advisories, scanned 191 crate
  dependencies from `Cargo.lock`, no vulnerabilities reported.
- `cargo fmt --all -- --check` — exit 0.
- `cargo test -p limnifs-core --lib --features http,key-wrap` — exit 0:
  **837 passed; 0 failed; 1 ignored** (482 s). Includes the new
  regression tests: `rejects_shared_inline_count_without_room_before_allocating`,
  `rejects_xattr_count_without_room_before_allocating`,
  `rejects_slice_count_without_room_before_allocating`,
  `rejects_entry_count_without_room_before_allocating`,
  `from_parts_rejects_sparse_or_overflowing_slab_ordinals`,
  `content_length_above_response_cap_is_rejected_without_allocating`,
  `range_response_larger_than_requested_range_is_rejected`,
  `chunked_response_above_cap_is_rejected_before_allocating`,
  `eof_terminated_response_above_cap_is_rejected`,
  `oversized_header_line_is_rejected`,
  `parse_http_url_rejects_control_characters`,
  `rejects_mismatched_size_prefix_before_allocating`,
  `rejects_match_that_would_expand_past_declared_length`,
  `footer_cache_is_bounded_by_bytes_not_just_entries`,
  `checkpoint_rejects_locator_count_without_room_before_allocating`,
  `wal_frames_reject_huge_counts_without_room_before_allocating`,
  `keypair_debug_redacts_secret`. An initial run had one failing
  newly-added LZ4 test due to a malformed hand-built test input (the
  match-length extension was not terminated); the test input was fixed
  and the full suite re-run green.
- `cargo test -p limnifs-ocb3 --lib` — exit 0: **13 passed; 0 failed**.
- `cargo clippy -p limnifs-core -p limnifs-ocb3 --all-targets` — exit 0,
  no diagnostics.
- `cargo +nightly fuzz build` (in `fuzz/`) — exit 0; all 17 targets
  built (release + ASan/libFuzzer) in 4m32s.
- Fuzz smoke, `cargo +nightly fuzz run <target> -- -max_total_time=15
  -max_len=4096 -len_control=0 -dict=dictionaries/magic.dict` (fresh
  generated corpora — not conformance-seeded): `manifest_header` 2276
  runs, `metadata_blob` 2135 runs, `lmsk_frames` 3774 runs,
  `ocb3_decrypt` 46917 runs; all exit 0, no crash artifacts under
  `fuzz/artifacts/`. The other 13 targets were built but not run in this
  smoke pass; nightly CI runs all 17 for 10 minutes each.

Commands an auditor/runner should execute for a full reproduction:

```sh
cargo deny check
cargo audit
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo test --workspace --all-features          # Unix, needs FUSE dev files
cd fuzz
cargo +nightly fuzz build
for t in manifest_header feature_flags metadata_reference slab_index history \
         metadata_blob slab_header drop_record locator_entry manifest_root \
         locator_entries profile_descriptor slab_decode lmsk_frames \
         ocb3_decrypt key_wrap_envelope remote_read; do
  cargo run -p limnifs-conformance --example dump_fuzz_seeds -- "corpus/$t"
  cargo +nightly fuzz run "$t" -- -max_len=65536 -len_control=0 \
      -dict=dictionaries/magic.dict -max_total_time=600
done
```

## 10. Findings register

Severity is engineering judgement for triage, not a CVSS score. "Fixed"
items are in this branch with regression tests; "Open" items need a
decision or work outside this pass.

| ID | Severity | Finding | Location (v0.4.14) | Status |
|---|---|---|---|---|
| F-01 | High | `parse_metadata_blob_with_ceiling` allocated the shared-inline table with `Vec::with_capacity(shared_count_us)` from the untrusted u32 count with no remaining-length guard; a 12-byte metadata blob (`0,0,0xFFFFFFFF`) asks for ~103 GiB and aborts/OOMs. | `limnifs-core/src/metadata.rs:251` | **Fixed** — pre-check `shared_count × 4 ≤ remaining` before allocation; test `rejects_shared_inline_count_without_room_before_allocating` |
| F-02 | High | Three nested metadata counts allocated `Vec::with_capacity(count)` from wire u32 with no footprint pre-check: xattr count, slice-map count, directory-node entry count. Each has a known minimum entry width; same OOM/abort class as F-01. | `limnifs-core/src/inode.rs:207`, `inode.rs:305`, `limnifs-core/src/directory_node.rs:65` | **Fixed** — minimum-width checks (9 B xattr, 56 B slice, 13 B dir entry) before allocation; tests `rejects_xattr_count_without_room_before_allocating`, `rejects_slice_count_without_room_before_allocating`, `rejects_entry_count_without_room_before_allocating` |
| F-03 | High | `ImageReader::from_parts` sized its per-ordinal `Vec<Option<SlabSource>>` from `max(slab_index.ordinal + 1)`. A crafted manifest with ordinal `u64::MAX` overflows in `ordinal + 1` (debug panic) / wraps; an ordinal like `2^32` attempts a multi-GiB allocation and `.collect()` touches it. The manifest-only path already enforced dense 0..n ordinals; local `from_parts` did not. | `limnifs-core/src/read.rs:282-292`, `:299` | **Fixed** — sorted dense-ordinal check (same contract as manifest-only) before sizing; allocation sized by actual entry count; checked slot lookup replaces `expect`. Test `from_parts_rejects_sparse_or_overflowing_slab_ordinals` |
| F-04 | High | HTTP locator buffered unbounded response bodies: attacker-controlled `Content-Length` went straight to `vec![0u8; n]`, chunked chunks to `vec![0u8; chunk_size]`, length-less bodies to `read_to_end`, and header lines used unbounded `read_line`. A malicious/MitM'd server could abort/OOM the reader; the `RemoteFetchBudget` only bounded requested bytes, not the response. | `limnifs-core/src/http_locator.rs:907, 958, 963, 1008` | **Fixed** — `read_response` enforces header-line/header-block caps (16 KiB / 64 KiB), body cap 64 MiB (`MAX_RESPONSE_BODY_BYTES`, raisable via `with_max_response_bytes`), `206` body additionally capped at requested range length, error bodies at 64 KiB, chunk size/accumulation capped, `Content-Length` parse failure is an error, EOF bodies read via `take(limit+1)`. Tests: `content_length_above_response_cap_is_rejected_without_allocating`, `range_response_larger_than_requested_range_is_rejected`, `chunked_response_above_cap_is_rejected_before_allocating`, `eof_terminated_response_above_cap_is_rejected`, `oversized_header_line_is_rejected` |
| F-05 | Medium | HTTP request target/host from a manifest locator URI were written verbatim into `GET {path} HTTP/1.1\r\nHost: ...`; a locator URI containing CR/LF (or space) could inject headers or split the request line (CWE-93/113). `parse_locator_entry` validates scheme grammar only. | `limnifs-core/src/http_locator.rs:680` (`parse_http_url`) | **Fixed** — reject control bytes (`< 0x20`, `0x7f`) in authority and path and any space in the authority; a path space (legal in S3 keys) is percent-encoded as `%20` in the request line. Tests `parse_http_url_rejects_control_characters`, `parse_http_url_allows_space_in_path_and_request_line_encodes_it` |
| F-06 | Medium | LZ4 decode used the wire 4-byte size prefix directly as `Vec::with_capacity(stored_len)` before comparing against `expected_len` (4 GiB reserve from 4 bytes), and the block decoder checked the length only after producing output (small stream can expand past the declared length). | `limnifs-core/src/codec/lz4.rs:67-69`, `limnifs-core/src/codec/lz4_fast.rs:32` | **Fixed** — reject `stored_len != expected_len` before decode; LZ4 block decoder rejects a literal/match that would exceed the declared length as soon as it is read; capacity hint capped at `MAX_DECOMPRESS_PREALLOC_BYTES`. Tests `rejects_mismatched_size_prefix_before_allocating`, `rejects_match_that_would_expand_past_declared_length` |
| F-07 | Medium | ZSTD decoder reserved output capacity from wire values without a cap: `Vec::with_capacity(capacity_hint)` (v2 metadata `uncompressed_len` up to 4 GiB), `output.reserve(content_size)` from the frame header in `decode_frame_into`, and `with_capacity(prefix_len + content_size)` in the dictionary path. | `limnifs-core/src/codec/zstd_fast.rs:234, 246, 312-316, 382-391` | **Fixed** — all initial capacity/reserve hints capped at `MAX_DECOMPRESS_PREALLOC_BYTES` (128 MiB); real data still grows the buffer. |
| F-08 | Medium | Footer cache in `CachedSlabStore` was bounded only by 4096 entries, not bytes. A seekable footer costs ~16 B per 8-byte v1 entry (~2× the window it rides in), so 4096 hostile footers could retain GiBs (cache-accounting bypass). | `limnifs-core/src/slab_cache.rs:465-466, 945, 1396` | **Fixed** — `FooterCache` tracks `SeekFooter::heap_bytes()` against the configured frame-cache byte budget (default 32 MiB), clears wholesale on overflow, never caches a single oversized footer. Test `footer_cache_is_bounded_by_bytes_not_just_entries` |
| F-09 | Medium | `VaultIndex::deserialize` and WAL `apply_frame` called `Vec::with_capacity(locator_count/drop_count/dead_*)` and `HashMap::with_capacity(drop_count)` from file-supplied counts with no remaining-length guard (u64 drop count in the checkpoint). | `limnifs-core/src/vault.rs:588, 607, 1232, 1239, 1253, 1258, 1274, 1281` | **Fixed** — `ensure_count_fits` minimum-width guards at every counted allocation. Tests `checkpoint_rejects_locator_count_without_room_before_allocating`, `wal_frames_reject_huge_counts_without_room_before_allocating` |
| F-10 | Low | `key_wrap::KeyPair` derived `Debug`, printing the 32-byte X25519 secret scalar in `{kp:?}` (other key types already redact). | `limnifs-core/src/key_wrap.rs:95` | **Fixed** — custom `Debug` prints public key + `<redacted>`; test `keypair_debug_redacts_secret` |
| F-11 | Low (latent) | `limnifs-ocb3` precomputes 24 L-values; inputs ≥ 2^28 bytes (256 MiB) index past the table and panic. No product data path selects OCB3 today (public crate + `aead_ops` registry only; drop plaintext ceiling is 128 MiB), but the fallible AEAD registry accepted arbitrary lengths. | `limnifs-ocb3/src/lib.rs:58-59`; `limnifs-core/src/aead_ops.rs:180/206` | **Fixed (guard)** — exported `MAX_INPUT_BYTES`; `aead_ops` encrypt/decrypt reject oversized plaintext/AAD with `Corrupt`; doc comment corrected (was "≈1 GiB"). Direct `limnifs-ocb3` API still panics on oversized input by design (documented on the constant). |
| F-12 | Medium (open) | Metadata reference v2 inline `uncompressed_len` is unbounded (u32, up to 4 GiB) and the 1 MiB ceiling covers only on-wire bytes (spec `bit-level/38` says so explicitly). A ≤ 1 MiB compressed inline blob can demand a multi-GiB decode; writer output can legitimately inline metadata whose compressed form is ≤ threshold but uncompressed is larger, so a reader-side ceiling is a wire-format/spec decision. F-07 caps the initial reserve to 128 MiB, but actual expansion is still codec-driven. | `limnifs-core/src/metadata_reference.rs:179-260` | **Open** — owner/spec decision needed: cap `uncompressed_len` (and document/version it in `bit-level/38`) or define a maximum expansion ratio; recommend auditing codec output caps alongside (F-18) |
| F-13 | Informational | `limnifs-ocb3` has round-trip/tamper unit tests only — no independent RFC 7253 known-answer vectors (AES-256, 96-bit nonce) and no conformance vector exercising the OCB3 path in `limnifs-conformance`. OCB3 is not on a product data path today, but it is a published crate. | `limnifs-ocb3/src/lib.rs` tests; `limnifs-conformance/` | **Fixed (2027-01-01, v0.4.21)** — pinned the RFC 7253 Appendix A "wider variety of inputs" AES-256/TAGLEN=128 output (`D90EB8E9C977C88B79DD793D7FFA161C`) in `limnifs-ocb3` (`rfc7253_appendix_a_aes256_tag128_wide_variety_kat`) and through the `AeadRegistry` path in `limnifs-conformance/tests/ocb3_vectors.rs` (independently cross-checked against PyCryptodome `AES.MODE_OCB`). The vector exposed a real bug: `initial_offset` extracted the `Stretch[1+bottom..128+bottom]` window with the tail shifted by `64-bottom` while it was already placed in the high 64 bits, corrupting every nonce with non-zero `bottom` bits while self-consistent round-trips passed; fixed and KAT-verified. |
| F-14 | Informational (accepted) | Ordinary read paths (`cat`/`extract`/`mount`/`ImageReader`) do not recompute manifest root, slab BLAKE3, or drop BLAKE3; only `verify`, `verify --deep`, `check`, and vault scrub do. This is the documented design (content addressing is verified explicitly; decode errors fail closed). | `limnifs-core/src/verify.rs`, `read.rs`, `slab_store.rs` | **Accepted / document** — auditor should confirm the trust model matches caller expectations; consider documenting in the read API |
| F-15 | Informational (accepted) | mmap-backed slabs/tar/sources assume files are not concurrently truncated; an external truncator causes SIGBUS. `create_extract_file` uses `openat(O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC)` without `O_NOFOLLOW`, relying on `validate_tree_name` + directory-tree construction (no symlink path components) for traversal safety. | `read.rs:778-788`, `slab_store.rs:430-460`, `live_tree.rs:123-145, 649-666` | **Accepted** — documented in SAFETY comments; auditor to review the symlink/path argument |
| F-16 | Informational (accepted) | External metadata sidecars (`file:metadata-*.bin`) have no size ceiling by design (issue #191); inode counts are pre-checked against actual bytes after load, so parsing is bounded by the file's size. | `metadata_reference.rs::read_external_metadata` | **Accepted** — sidecar file size is the caller's bound |
| F-17 | Informational | `VaultIndex::new` generates `vault_id` via `random_id()` (time/pid/counter splitmix64), not a CSPRNG. It is used as an identifier; no key material derives from it. | `limnifs-core/src/vault.rs:710-724` | **Accepted** — confirm no security property depends on unpredictability; consider renaming/documenting |
| F-18 | Medium | Codec expansion bounds: beyond the LZ4/ZSTD hardening (F-06/F-07), third-party/in-tree decoders (XZ, Brotli, DEFLATE, BZip2, PPMd/PPMd8, transform/precomp inner blobs, seekable-frame totals up to footer-declared lengths) allocate output based on stream content before the final `expected_len` check. A crafted stream inside a legal drop can expand past the declared length before rejection. | `limnifs-core/src/codec/*.rs` (e.g. `xz.rs:50-72`, `brotli.rs`, `deflate.rs`, `ppmd*.rs`, `precomp_*`) | **Partially fixed (2027-01-01, v0.4.21)** — XZ decodes through `xz_decompress_with_limit(expected_len)` (upstream chunk/block declared-size checks reject a bomb before allocation; test `xz::tests::decompress_rejects_output_beyond_expected_len`); Snappy validates the untrusted uncompressed-length preamble varint equals `expected_len` before the upstream `Vec::with_capacity(declared)` (tests `snappy::tests::rejects_declared_length_mismatch_before_decode`, `rejects_truncated_preamble`); PPMd7/8 decode exactly the container-declared size (header must equal `expected_len`); DEFLATE/libdeflate are bounded by the upstream 1032×-input ratio cap; every wrapper now verifies decoded length equals `expected_len` via `codec::check_expected_len` (FLAC, FSST+Brotli, GLZA, ZPAQ, Rice++, Deflate64, composite/shuffle wrappers; test `limnifs-core/tests/codec_expected_len.rs`). Residual for auditor/upstream: Brotli (frozen `omnizip-brotli` and unified `brotli-lw`), BZip2, ZPAQ, GLZA, FLAC, Rice++, Deflate64 wire path and warm-start XZ prefix decode a whole `Vec` without a caller-supplied output cap. |

## 11. Suggested external-audit engagement checklist

**Scope items to assign** (mapped to issue #491):

1. Manifest/slab/seekable/metadata wire parsers — fail-closed and DoS
   bounds (`limnifs-core/src/{cursor,header,feature_flags,metadata_reference,slab_index,ec_params,dms_policy,history,metadata,inode,directory_node,slab,drop_record,slab_reader,paged_slab,seekable,verify}.rs`, plus `limnifs-reader`).
2. Codec/decompression surface — registry, 44 ids, warm-start prefix
   views, PCD/PCJ precomp containers, xz/lzma/brotli/zstd wrappers,
   per-frame LMSK decode; output caps and allocation behavior (F-12/F-18).
3. Crypto — AES-256-OCB3 (`limnifs-ocb3`, RFC 7253 vectors), X25519 /
   HPKE-shaped key wrap v1 and hybrid MLKEM768-X25519 v2, Ed25519 and
   ML-DSA signing / `.limsig` v1–v3, Shamir/GF(2^8), Reed-Solomon EC,
   key lifetimes, nonce discipline, secret Debug/zeroization facts (§6).
4. Reader safety — every `#[allow(unsafe_code)]` site (§7), mmap and
   `PositionedReader` invariants, symlink/path handling on extract/tar,
   `ManifestCursor` invariants, cache accounting (`slab_cache.rs`,
   `ReadConfig` budgets, footer/frame/drop caches, `PagedSlabSet`,
   remote budgets, HTTP response bounds).
5. Optional extensions — vault (`vault.rs`, `vault_crypto.rs`,
   per-drop key envelopes, erasure log), FUSE mount, WASM bindings,
   layer/overlay base resolution (`limni --base`).

**Deliverables to request:** written report with per-finding severity,
file:line, reproducer/input, and remediation guidance; re-test of fixes;
a statement of coverage and tools (static analysis, fuzzing, manual);
optional draft advisory text for any security issue; final public link
from `docs/` or release note.

**Access/materials to provide:** this repo at the audited tag/commit
(`af210169` / v0.4.14), sibling spec repo `limnifs/spec` (bit-level docs
+ registries + crypto notes), `limnifs-conformance` vectors and
`spec-vectors.sha256`, `fuzz/` targets + `magic.dict` + `dump_fuzz_seeds`
example, the CI workflow files, and this document. A built `limni` binary
(release feature set) for reproducers; a seeded fuzz corpus can be
generated with the example command.

**Time estimate hints** (non-binding, for budgeting): wire parsers and
cursor invariants 3–4 days; codec/decompression review 4–6 days; crypto
review and RFC vector validation 4–6 days; reader/unsafe/cache/remote
transport 3–4 days; optional vault/FUSE/WASM 1–2 days; report writing and
remediation re-test 2–3 days. A focused engagement of roughly 2–4
person-weeks is a reasonable starting estimate; the owner sets the final
scope and budget.

**Out of scope / upstream:** third-party `omnizip` codec internals (report
upstream through the owner, not directly), OS kernel/filesystem behavior,
FUSE library internals, and the Python reference reader `limnifs-py`
(separate repository) unless the owner includes it.
