# LimniFS v1 — the format specification

**Format version:** v1 (manifest header layers `1.1.1`)
**Normative text:** the [`limnifs/spec`](https://github.com/limnifs/spec) repository (multi-file, byte-level)
**Conformance vectors:** 235 vectors, SHA-256 pinned in [`limnifs-conformance/spec-vectors.sha256`](../limnifs-conformance/spec-vectors.sha256)
**Minimal independent reader:** [`limnifs-reader`](../limnifs-reader) — no dependency on `limnifs-core`
**Status:** v1 frozen (see below)

This is the standalone, versioned entry point to the LimniFS container
format. The byte-level normative text lives in `limnifs/spec`; this
document pins what "v1" means, indexes the normative documents,
cross-references every conformance vector to the section it exercises,
pins the vectors by SHA-256 with a one-command runner, and points at a
minimal independent reader that implements the specification without
the LimniFS engine. A third party can extract and verify a vault, or
an arbitrary standalone image, using only the spec, the vectors and the
reader.

An image is one `.lim` manifest plus content-named slab sidecars. Drop
identity is `DropId = BLAKE3(plaintext)` (`b3:<base32>` text form);
codec, encryption and erasure coding are representations of a drop,
never its identity. The `ManifestRoot` is
`BLAKE3("limnifs/v1" || ten 32-byte section hashes)` (spec §5.10).

## Frozen v1 declaration

The v1 wire format is frozen for the 1.x series (policy:
[`docs/format-stability.md`](format-stability.md), spec
[§17 Versioning policy](https://github.com/limnifs/spec/blob/main/versioning/17-versioning.md)):

- **The manifest header is closed.** The three header layer versions
  (`drop_store_version`, `metadata_version`, `manifest_version`) are
  fixed at **(1, 1, 1)**. A header-version bump is a 2.0 change.
- **Existing section layouts are closed.** Section order, field
  offsets, IDs and container footers on the default path stay as
  specified here and in `limnifs/spec`; IDs and field offsets are never
  reused.
- **New behaviour is opt-in only** (a registered feature-flag id and/or
  a configuration knob defaulting to off), leaving default writer
  output byte-identical. The default writer output is machine-checked
  by [`limnifs-write/tests/v1_freeze_pin.rs`](../limnifs-write/tests/v1_freeze_pin.rs).
- **The default writer output of every release is readable by every
  released reader** (cross-version gate).

## Version table

| Layer | Identifier | Version | Normative document |
|---|---|---|---|
| Manifest header | magic `LMFS`, 16 bytes | drop store 1 · metadata 1 · manifest 1 | [`bit-level/35`](https://github.com/limnifs/spec/blob/main/bit-level/35-manifest-header.md) |
| Feature flags section | section version byte | 1 | [`bit-level/36`](https://github.com/limnifs/spec/blob/main/bit-level/36-feature-flags.md) |
| Metadata reference | section version byte | 1 (verbatim payload) · 2 (compressed payload — current writers) | [`bit-level/38`](https://github.com/limnifs/spec/blob/main/bit-level/38-metadata-reference.md) |
| Slab index | section version byte | 1 | [`bit-level/39`](https://github.com/limnifs/spec/blob/main/bit-level/39-slab-index.md) |
| EC params | section version byte | 1 | [`bit-level/43`](https://github.com/limnifs/spec/blob/main/bit-level/43-ec-params.md) |
| DMS policy | section version byte | 1 | [`bit-level/44`](https://github.com/limnifs/spec/blob/main/bit-level/44-dms-policy.md) |
| History | section version byte | 1 | [`bit-level/40`](https://github.com/limnifs/spec/blob/main/bit-level/40-history.md) |
| Profile descriptor (trailer) | section version byte | 1 | [`bit-level/56`](https://github.com/limnifs/spec/blob/main/bit-level/56-profile-descriptor.md) |
| Dictionary section (trailer) | section version byte | 1 (inline) · 2 (content-addressed drop ids) · 3 (warm-start prefix sources) | [`bit-level/55`](https://github.com/limnifs/spec/blob/main/bit-level/55-dictionary-section.md), [`bit-level/59`](https://github.com/limnifs/spec/blob/main/bit-level/59-cross-group-prefix.md) |
| Delta linkage (trailer) | section version byte | 1 | [`bit-level/45`](https://github.com/limnifs/spec/blob/main/bit-level/45-delta-linkage.md) |
| Slab header | magic `LIM1`, 56 bytes | 1 | [`bit-level/30`](https://github.com/limnifs/spec/blob/main/bit-level/30-slab-header.md) |
| Drop record | 50 bytes | 1 (the 50-byte layout is the v1 layout) | [`bit-level/31`](https://github.com/limnifs/spec/blob/main/bit-level/31-drop-record.md) |
| Representation triple | `(codec, aead, ec)` | — | [`bit-level/32`](https://github.com/limnifs/spec/blob/main/bit-level/32-representation.md) |
| Seekable drop container | footer magic `LMSK` | 1 (default) · 2 (per-frame BLAKE3 commitments, opt-in) | [`bit-level/48`](https://github.com/limnifs/spec/blob/main/bit-level/48-seekable-container.md) |
| Metadata blob | `inode_count … dir_nodes … shared inline` | v0.1 | [`bit-level/47`](https://github.com/limnifs/spec/blob/main/bit-level/47-metadata-blob.md), [`33`](https://github.com/limnifs/spec/blob/main/bit-level/33-inode.md), [`34`](https://github.com/limnifs/spec/blob/main/bit-level/34-directory-node.md) |
| Codec ids | registry | `0x00`–`0x34` registered (see the registry) | [`registries/11-codec.md`](https://github.com/limnifs/spec/blob/main/registries/11-codec.md) |
| AEAD ids | registry | `0x00` plaintext, `0x01` XChaCha20-Poly1305, `0x02` OCB3-AES-256 | [`registries/10-aead.md`](https://github.com/limnifs/spec/blob/main/registries/10-aead.md) |
| Feature-flag ids | registry | see the registry | [`registries/14-feature-flags.md`](https://github.com/limnifs/spec/blob/main/registries/14-feature-flags.md) |
| Locator schemes | registry | `file:`, `http:`, `https:`, `s3:`, `ipfs:`, `limni-p2p:` | [`registries/12-locator.md`](https://github.com/limnifs/spec/blob/main/registries/12-locator.md) |
| Conformance vectors | `limnifs-conformance` `all_vectors()` | 235 vectors, SHA-256 pinned | [`limnifs-conformance/spec-vectors.sha256`](../limnifs-conformance/spec-vectors.sha256) |

## Normative documents (`limnifs/spec`)

| Area | Document | Content |
|---|---|---|
| Concepts | [`concepts/11-identity.md`](https://github.com/limnifs/spec/blob/main/concepts/11-identity.md) | §1 identity (`DropId`), Merkle root, determinism |
| Drop store | [`wire-format/21-drop-store.md`](https://github.com/limnifs/spec/blob/main/wire-format/21-drop-store.md) | §3 slab format, slab header, drop records, solid windows |
| Metadata | [`wire-format/22-metadata.md`](https://github.com/limnifs/spec/blob/main/wire-format/22-metadata.md) | §4 inodes, directory nodes, slice maps, xattrs |
| Manifest | [`wire-format/23-manifest.md`](https://github.com/limnifs/spec/blob/main/wire-format/23-manifest.md) | §5 header, sections, Merkle root, trailer |
| Cryptography | [`crypto/15-crypto.md`](https://github.com/limnifs/spec/blob/main/crypto/15-crypto.md), [`crypto/16-ec.md`](https://github.com/limnifs/spec/blob/main/crypto/16-ec.md) | §15 AEAD / key wrap, §16 Reed-Solomon EC |
| Versioning | [`versioning/17-versioning.md`](https://github.com/limnifs/spec/blob/main/versioning/17-versioning.md), [`18-unknown-flag.md`](https://github.com/limnifs/spec/blob/main/versioning/18-unknown-flag.md) | §17 versioning & compatibility policy, §18 unknown flags |
| Conformance | [`conformance/19-conformance.md`](https://github.com/limnifs/spec/blob/main/conformance/19-conformance.md) | §19 conformance classes and the reference oracle |
| Decisions | [`decisions/20-resolved.md`](https://github.com/limnifs/spec/blob/main/decisions/20-resolved.md), [`21-deferred.md`](https://github.com/limnifs/spec/blob/main/decisions/21-deferred.md) | resolved and deferred design points |
| Registries | [`registries/`](https://github.com/limnifs/spec/tree/main/registries) | §9–§14 id registries |
| Bit-level | [`bit-level/README.md`](https://github.com/limnifs/spec/blob/main/bit-level/README.md) | byte-offset tables for every structure: `30`–`31` slab header, drop record; `32` representation; `33` inode; `34` directory node; `35`–`40` manifest sections; `43`–`45` EC / DMS / delta linkage; `46` Merkle root; `47` metadata blob; `48` seekable container; `49` slab hints; `50` vault ref; `51`–`58` codec containers; `55` dictionary section; `56` profile descriptor; `59` cross-group prefix dictionaries |
| Worked examples | [`examples/22-worked-examples.md`](https://github.com/limnifs/spec/blob/main/examples/22-worked-examples.md) | §22 byte-level worked examples |

## Conformance vectors

The 235 conformance vectors are declarative `ManifestSpec`s in
[`limnifs-conformance/src/vectors.rs`](../limnifs-conformance/src/vectors.rs);
`ManifestBuilder::new(spec).build()` encodes each one into its wire
manifest bytes and computes the expected `ManifestRoot` and section
hashes. The harness re-verifies every vector through the reference
implementation (`limnifs_core::verify::manifest_root`), and the
differential harness compares the Rust and Python readers on the
differential subset.

**SHA-256 pins.** [`limnifs-conformance/spec-vectors.sha256`](../limnifs-conformance/spec-vectors.sha256)
lists `SHA-256  name` for the encoded manifest bytes of every vector.
Any change to a vector's bytes, or to the builder, is visible as a pin
mismatch.

**One-command runner** (from the repository root):

```sh
cargo run -p limnifs-conformance --example spec_vectors -- --verify
```

The example exits non-zero on any missing, extra or altered vector.
`--out DIR` additionally writes every vector's encoded manifest as
`DIR/<name>.lim` for another implementation to consume, and
`--write` regenerates the pin list (a deliberate, reviewed change:
vector bytes are format-level commitments).

### Cross-reference: section → vectors

| Spec section | Vector family (count) |
|---|---|
| §5.1 Manifest header | `minimal-v0-1`, `minimal-v0-1-with-flags`, `header-*` (13) |
| §5.2 Feature flags, §18 unknown-flag policy | `flag-*` (30), `flags-*` (14), `unknown-flag-*` (7) |
| §5.3 Metadata reference (v1/v2, inline, locators) | `metadata-*` (29), `inline-metadata-*` (14), `inlined-metadata-v0-1` |
| §5.4 Slab index | `slab-*` (34), `multi-slab-v0-1` |
| §5.6 EC params | `ec-params-*` (15) |
| §5.7 DMS policy | `dms-*` (16) |
| §5.9 History | `history-*` (35) |
| §5.11 Trailer (profile descriptor, dictionary section v1/v2/v3, delta linkage) | `trailer-*` (24) |
| §5.10 Merkle root | every vector: the harness recomputes the root and compares it to the builder's |
| §1.1 Identity (`DropId`) | `limnifs-format` tests and the `limnifs-core` codec/slab tests |

The vectors are manifest-level (the metadata blob is an opaque payload
with a committed hash); slab-, drop- and metadata-blob-level vectors
live in the unit/integration tests of `limnifs-core` and the reader
fixture described below.

## Minimal independent reader — `limnifs-reader`

[`limnifs-reader`](../limnifs-reader) is a small, read-only Rust crate
written from the specification only. It depends on **no LimniFS crate**
(`cargo tree -p limnifs-reader --depth 1` shows only `blake3` and the
`omnizip-*` decoder crates) and implements:

- the v1 manifest header, feature flags, metadata reference (v1/v2,
  inline or `file:` sidecar; the metadata blob's BLAKE3 is verified),
  slab index, EC params / DMS policy sized for the Merkle slot, and
  history — recomputing `ManifestRoot` from the ten slots;
- the metadata blob: inodes (all content handles, xattrs skipped),
  directory nodes (v1 leaf), the shared inline table, root
  identification and the path map;
- the 56-byte `LIM1` slab header, the 50-byte drop records and the
  solid window; the `SlabId.hash` content hash is verified;
- codec decode for store (`0x00`), lz4 (`0x01`), zstd (`0x02`) and xz
  (`0x03`), and the `LMSK` seekable container (v1 and v2, with the v2
  per-frame BLAKE3 commitments verified);
- per-drop identity: every drop decoded is checked for
  `BLAKE3(plaintext) == drop_id`;
- `Reader::open`, `Reader::from_parts`, `list`, `read_file`,
  `verify_all_drops`, `extract_all`.

Out of scope for the minimal reader (fails closed with
`Error::Unsupported`): delta images, AEAD-sealed or erasure-coded
slabs/drops, dictionary-aided drops (`dict_id != 0xFF`), multi-window
slabs, remote locators, codecs beyond the four above.

The reader's integration test opens a committed fixture image
(`limnifs-reader/tests/data/image.lim` + its slab, written with the
`balanced` profile: store/lz4/zstd drops, zstd metadata, inline and
slice-map files, a symlink) and asserts the tree listing, byte-exact
file reads, per-drop verification, extraction and tamper rejection.

```sh
cargo test -p limnifs-reader
```

## Implementing from the spec — checklist

1. Parse the required manifest sections in order and recompute
   `ManifestRoot = BLAKE3("limnifs/v1" || ten slots)` (§5.10); the
   metadata slot is `BLAKE3(uncompressed metadata blob)`, absent
   optional sections (`crypto_params`, `ec_params`, `dms_policy`,
   `delta_linkage`) contribute `BLAKE3("")`.
2. Decode the metadata blob (§4) and verify it against `metadata_hash`;
   identify the root directory inode (the one no entry references).
3. Parse each slab (`LIM1` header, 50-byte records, solid window) and
   verify `SlabId.hash` over the content after the 56-byte header.
4. Decode each drop (codec, LMSK container when `flags` bit 0 is set,
   AEAD when `aead != 0`), verify `BLAKE3(plaintext) == drop_id` and
   the decoded length equals `plaintext_len`.
5. Reconstruct files from their slice maps (`file_byte_start/end` →
   `drop_id` + `drop_byte_start/len`) or inline data; walk directories
   by `ContentHandle::Directory` hash = `BLAKE3(dir_node_bytes)`.
6. Run the vector pins above; decode the reader fixture; done.

## Crypto agility

Signature schemes sit behind explicit scheme ids (`.limsig` v2/v3
`SignScheme` ids, external-key algorithm ids, and the DSSE envelope for
provenance bundles), so adding a scheme is additive — no re-layout of
the wire format, no renumbering of existing ids.

- **Now**: Ed25519 (classical, scheme id 1) and ML-DSA-65/87 (FIPS 204,
  scheme ids 2/3, opt-in `signing-mldsa`). Provenance bundles
  (`docs/provenance.md`, #661) are algorithm-agnostic (DSSE) and sign
  with the same keys; both are deterministic.
- **Watch list**: SLH-DSA (FIPS 205, hash-based) and FN-DSA (FIPS 206,
  draft, lattice-based). Neither is implemented; a new scheme arrives
  as a new scheme id and PEM label.
- **Hybrid strategy**: during migration, sign with ML-DSA alongside
  Ed25519 (a `.limsig` per scheme plus a bundle, or one DSSE envelope
  carrying two signatures with distinct key ids) and require both
  verification passes until the classical path is retired. NIST IR
  8547 deprecates RSA/ECC-256 after 2030 and disallows them after 2035;
  CNSA 2.0 requires PQ support in new acquisitions from 2027-01-01 and
  exclusive use for software/firmware signing by 2030 — long-lived
  images should not rest on Ed25519 alone beyond that window.

Implementation notes: [docs/provenance.md](provenance.md).

## References

- [`docs/format-stability.md`](format-stability.md) — the
  implementation-facing compatibility policy and the v1 freeze.
- [`docs/api-stability.md`](api-stability.md) — the library API
  stability policy.
- [`limnifs/spec`](https://github.com/limnifs/spec) — the normative
  specification.
- [`limnifs-py`](https://github.com/limnifs/limnifs-py) — the Python
  reference reader (spec-sufficiency oracle, spec §19.2).
