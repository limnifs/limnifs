# Timestamp anchoring

`limni anchor` records an image's `ManifestRoot` in an
OpenTimestamps-shaped proof, and `limni anchor-verify` checks that
proof offline against a Bitcoin block header. Anchoring answers "did
this exact image exist before block N?" — the digest is committed
through an ops path to the block's merkle root, and the header's time
is the attested timestamp.

Anchoring is **external state**: the manifest is untouched, DropIds and
the Merkle root do not change, no feature flag is added, and the
default build gains no network code.

## CLI

```sh
# Record the ManifestRoot in a pending proof (default
# <image>.anchor.json; a .ots extension selects the OTS binary form).
limni anchor image.lim --out proof.json

# Build a complete Bitcoin block-header proof from an ops path, a
# block height, and an 80-byte block header (raw file, hex text file,
# or a 160-hex string):
limni anchor image.lim --out proof.json \
    --ops 'prepend:<hex>,sha256,sha256,append:<hex>,sha256,sha256' \
    --block-height 900000 --header block-header.hex

# Ops may also come from a comma/newline separated file:
limni anchor image.lim --out proof.json --ops-file ops.txt \
    --block-height 900000 --header block-header.hex

# Verify offline. The header is optional when the JSON proof embeds
# it; OTS proofs carry only the block height, so pass --header.
limni anchor-verify image.lim proof.json
limni anchor-verify image.lim proof.ots --header block-header.bin
```

`limni anchor` never contacts a calendar, node, or explorer. The ops
path / block header must come from outside (for example from a
timestamping authority or a Bitcoin node the operator runs).

### `limni verify` integration

`limni verify` checks for an anchor sidecar beside the image:
`<image>.anchor.json` first, then `<image>.anchor.ots`. When absent,
nothing changes. When present, the report gains an `anchor:` line
(`--json`: an `"anchor"` object with `status`, `proof`, and the
`merkle_root` / `block_height` / `block_time` fields when known):

| status | meaning |
|---|---|
| `verified` | digest == `ManifestRoot`, ops path reaches the block header's merkle root; block height and time reported |
| `path-verified` | digest == `ManifestRoot`, ops path reaches `merkle_root`, but no block header was available (OTS sidecar) |
| `pending` | digest == `ManifestRoot`, pending calendar attestation only |
| `failed` | malformed proof, digest mismatch, or path/header mismatch — `limni verify` exits 1 |

`limni anchor` defaults `--out` to `<image>.anchor.json`, so the
simplest workflow is `limni anchor image.lim` followed by
`limni verify image.lim`.

## Formats

Both formats encode the same model: a 32-byte digest, a flat ops chain,
and a final attestation.

### JSON — `limnifs-anchor-v1`

```json
{
  "format": "limnifs-anchor-v1",
  "digest_algorithm": "blake3",
  "digest": "<64 hex: ManifestRoot bytes>",
  "created": 1733000100,
  "ops": [
    { "op": "prepend", "arg": "<hex>" },
    { "op": "sha256" },
    { "op": "sha256" },
    { "op": "append", "arg": "<hex>" },
    { "op": "sha256" },
    { "op": "sha256" }
  ],
  "attestation": {
    "kind": "bitcoin-block-header",
    "height": 900000,
    "header": "<160 hex: the 80-byte block header, optional>"
  }
}
```

* `ops` tokens: `sha256`, `reverse`, `append:<hex>`, `prepend:<hex>`.
  `append`/`prepend` arguments must be 1..=4096 bytes; message and
  result lengths are capped at 4096 bytes (the OTS limits).
* `attestation.kind` is `bitcoin-block-header` (height, optional
  embedded header) or `pending` (optional `calendar` URI). A pending
  proof is a local stub: limni never contacts the URI, and the
  operator submits the commitment externally if a real calendar
  attestation is wanted (`--calendar` overrides the default
  `https://a.pool.opentimestamps.org`).
* `created` is informational only (proof creation time, Unix seconds);
  the trusted time is the block header's `time` field.

### OpenTimestamps binary subset (`.ots`)

A clean-room minimal writer/verifier for one digest, matching the OTS
1.0 serialization:

```
magic (31 bytes)  00 "OpenTimestamps" 00 00 "Proof" 00 bf 89 e2 e8 84 e8 92 94
version (1 byte)  01
hash op (1 byte)  08  (SHA-256; a 32-byte digest)
digest (32 bytes) ManifestRoot
ops chain         op tag + optional varbytes arg, per op
leaf             00 (attestation tag)
attestation       8-byte tag + varbytes(payload)
```

Ops: `sha256` = `0x08`, `append` = `0xf0` + varbytes(arg), `prepend` =
`0xf1` + varbytes(arg), `reverse` = `0xf2`. Attestations:
`bitcoin-block-header` = `0588960d73d71901` with
`varuint(height)` payload; `pending` = `83dfe30d2ef90c8e` with
`varbytes(uri)` payload. Varints are unsigned LEB128 (≤ 9 bytes);
varbytes are varuint-length-prefixed. A linear chain is written as
nested single-op timestamps, so no `0xff` continuation bytes appear.

## Verification rules

`limni anchor-verify` (and the `limni verify` sidecar check):

1. The proof's 32-byte `digest` must equal the image's recomputed
   `ManifestRoot` (`limnifs_core::verify::manifest_root`). Any change
   to the manifest changes the root and fails here.
2. `ops` are replayed from the digest and the result must be a 32-byte
   value (`merkle_root`).
3. For a `bitcoin-block-header` attestation: the effective block
   header is the `--header` argument if supplied, else the header
   embedded in the JSON proof (if both exist they must be identical).
   The header's merkle-root field must equal `merkle_root`. On success
   the report carries the attestation's `height` and the header's
   `time`.
4. Without a header the result is `path-verified` (OTS proofs never
   embed one); a `pending` proof stays `pending`.

The 80-byte header layout is the standard Bitcoin serialization:
`version` (u32 LE), `prev_block` (32), `merkle_root` (32, internal
byte order), `time` (u32 LE), `bits` (u32 LE), `nonce` (u32 LE).

## Interop limits

* **Digest semantics.** The OTS digest slot holds the raw 32-byte
  `ManifestRoot` (BLAKE3), not `SHA-256(image bytes)`. The OTS
  file-hash op byte is written as `0x08` because that is the OTS tag
  for a 32-byte digest, but stock OTS tooling recomputes the target
  file's SHA-256 and therefore will not match a `.lim` image.
  `limni anchor-verify` is the verifier for these proofs. A stock
  `.ots` proof for the same digest can be verified by limni only if it
  is in the linear subset below.
* **Shape.** Only a linear single-digest proof with a single
  final attestation is parsed. Timestamps with branches, multiple
  attestations, or attestations at intermediate nodes (which public
  calendars can emit) are rejected with a clear error rather than
  silently approximated.
* **Header location.** OTS's block-header attestation deliberately
  records only the block height; pass `--header` to `anchor-verify`.
  The JSON format may embed the 80-byte header so the proof is
  self-contained.
* **Header trust.** Offline verification checks that the ops path
  lands on the supplied header's merkle root and reports the header's
  time. It does not check proof-of-work, the previous-block chain, or
  that the header hash matches the named height — choose the header
  from a source you trust (or pin it). This mirrors how OTS clients
  verify against a local header database.
* **No submission.** There is no network path in the product. To
  obtain a real commitment, get the ops path + block height from an
  external timestamping authority and write them with `limni anchor
  --ops ... --block-height ...` (and `--header ...`).

JSON: the verification report `AnchorReport` / `AnchorStatus` derives `serde`; schema [`docs/schemas/anchor-report-v1.schema.json`](schemas/anchor-report-v1.schema.json), vectors `limnifs-conformance/vectors/anchor-report*.json`, overview [json-schemas.md](json-schemas.md).
