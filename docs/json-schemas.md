# JSON schemas for the engine document types (#591)

Every public proof, audit and report type that consumers serialize
uses **derived `serde`** (`Serialize` / `Deserialize`) — never a
hand-written JSON builder. All hashes, ids and byte payloads are
**lowercase hex strings**; non-UTF-8 data is hex; every document type
carries an explicit **version** (a `version` field or a tagged
`format`), and unknown versions fail closed.

The JSON Schema files live in [`docs/schemas/`](schemas/):

| Schema file | Version | Types (Rust module) |
|---|---|---|
| [`schemas/por-v1.schema.json`](schemas/por-v1.schema.json) | **v1** (`POR_JSON_VERSION = 1`) | `DropChallenge`, `FrameResponse`, `FrameLayout`, `PorVerdict`, and the versioned multi-drop `ChallengeSet` (`limnifs_core::por`) |
| [`schemas/selective-disclosure-v1.schema.json`](schemas/selective-disclosure-v1.schema.json) | **v1** (`PROOF_VERSION = 1`) | `Proof` (membership / predicate), `Predicate`, `VerifiedProof` (`limnifs_core::prove`) |
| [`schemas/anchor-report-v1.schema.json`](schemas/anchor-report-v1.schema.json) | **v1** | `AnchorReport` / `AnchorStatus` (`limnifs_core::anchor`); the anchor proof itself uses the `limnifs-anchor-v1` format ([anchoring.md](anchoring.md)) |
| [`schemas/erasure-v1.schema.json`](schemas/erasure-v1.schema.json) | **v1** | `ErasureRecord`, `ErasureAuditReport` (`limnifs_core::erasure`) |
| [`schemas/deep-repair-v1.schema.json`](schemas/deep-repair-v1.schema.json) | **v1** (`DEEP_REPAIR_JSON_VERSION = 1`) | `DeepRepairReport`, `SlabIssue` (`limnifs_core::deep_repair`) — see [deep-verify-repair.md](deep-verify-repair.md) |

## PoR documents (`limnifs_core::por`)

```json
// DropChallenge
{ "drop_id": "<64 hex>", "frame_count": 10, "indices": [5, 9] }
// FrameResponse
{ "index": 5, "plaintext": "<hex>" }
// FrameLayout
{ "codec": 1, "frame_count": 10 }
// PorVerdict
{ "verified": 2, "failed_frames": [], "plaintext_bytes": 8192 }
// ChallengeSet (versioned multi-drop challenge document)
{ "version": 1, "seed": "<64 hex>", "drops": [ DropChallenge, ... ] }
```

`ChallengeSet::validate()` fails closed (`UnsupportedFeature`) on any
`version != POR_JSON_VERSION`. `challenge_set(store, drop_ids, seed, n)`
builds the set from the same derivation as `challenge_drops`.

## Selective-disclosure documents (`limnifs_core::prove`)

`Proof` is internally tagged by `proof_type` (`membership` /
`predicate`); the membership form carries `version`, the bound
`root` (hex), the ten `section_hashes`, the path `witness`, the inode
statement and the revealed metadata chunks; the predicate form adds
`predicates` (tagged by `kind`: `size_le` `{ "max": N }` or
`hash_prefix` `{ "prefix": "<hex>" }`) and an optional `content_hash`.
`VerifiedProof` mirrors the same tag (`proof_type`) with the verifier's
outputs (`VerifiedMembership` / `VerifiedPredicate`). Unknown
`version` / `kind` / `proof_type` values are rejected by serde or by
the verify functions.

## Erasure documents (`limnifs_core::erasure`)

`ErasureRecord` (the audit-log body: `timestamp_unix`, `path`,
`drops` — array of 64-char hex ids — `removed`, `already_erased`,
`prev_hash`, `hash`) and `ErasureAuditReport` (`records`,
`erased_drops`, `remaining_key_envelopes`).

## Anchor verification report (`limnifs_core::anchor`)

`AnchorReport { digest, status }`, where `status` is tagged by
`status`: `pending`, `path_verified { merkle_root }`, or
`verified { merkle_root, block_height, block_time }`.

## Conformance vectors

Committed JSON vectors live in
[`limnifs-conformance/vectors/`](../limnifs-conformance/vectors/) and
are round-tripped by `limnifs-conformance/tests/json_vectors.rs`
(deserialize → re-serialize → equal JSON, plus PoR verdict
consistency). Regenerate them with:

```sh
cargo run -p limnifs-core --example dump_json_vectors -- limnifs-conformance/vectors
```

The example builds deterministic fixtures: an LMSK v2 image (single
2.5 MiB drop, 4 KiB frames) challenged through `challenge_set` /
`respond` / `verify_response`, a small image proved through
`prove_membership` / `prove_predicate` / `verify_membership` /
`verify_predicate`, plus fixed erasure and anchor-report values.
