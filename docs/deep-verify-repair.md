# Deep verify + repair (`limnifs_core::deep_repair`) (#592)

`deep_verify_and_repair(manifest_path, &options)` is the public
self-healing verification orchestrator over a standalone image: it
classifies every slab sidecar, verifies the drops (full image or a
deterministic sample) including every LMSK v2 frame commitment of a
verified seekable drop, and — only when repair is explicitly enabled —
rebuilds damaged slabs from their `.ec` Reed-Solomon parity sidecars
and re-verifies them.

```rust
use limnifs_core::deep_repair::{deep_verify_and_repair, DeepVerifyOptions};

// Read-only pass: detects and plans, writes nothing.
let plan = deep_verify_and_repair(Path::new("image.lim"), &DeepVerifyOptions::default())?;
println!("{} drops verified, {} issues", plan.drops_verified, plan.issues.len());

// Self-healing pass: repair damaged slabs from their parity sidecars.
let healed = deep_verify_and_repair(
    Path::new("image.lim"),
    &DeepVerifyOptions { repair: true, ..DeepVerifyOptions::default() },
)?;
assert!(healed.is_healthy());
```

## What it does

1. **Slab classification** — for each manifest slab-index entry (slab
   ordinal order) the local `file:` sidecar is read and classified:
   `missing` (file absent, or no `file:` locator), `truncated` (shorter
   than the length its 56-byte `LIM1` header declares), `corrupt`
   (unparseable, header id mismatch, or content hash != `SlabId.hash`).
2. **Drop verification** — every drop of the healthy slabs, in
   deterministic order (slab ordinal, then record order), is decoded
   and checked for `BLAKE3(plaintext) == drop_id`; LMSK v2 frames of
   verified seekable drops are checked by the seekable decode and
   counted (`frames_verified`). Dictionary-aided drops resolve through
   the image's dictionary section as usual.
   - **Full mode** (`sample: None`): every drop.
   - **Sampled mode** (`sample: Some((seed, count))`): `count` drops
     drawn by `verify::sample_plan(seed, drops, count)`.
   - A failure inside a hash-valid slab is reported as `drop_corrupt`
     (parity cannot rebuild a slab whose bytes hash correctly).
3. **Repair** (`options.repair == true` only) — for a `missing`,
   `truncated` or `corrupt` slab: read `<slab-file>.ec`
   (`SlabParitySet::deserialize`), run `ec_repair::repair_slab_bytes`
   (Reed-Solomon: up to `m` damaged shards of the `k + m` are
   reconstructed from the survivors), atomically replace the slab file
   and the updated parity sidecar, re-classify the rebuilt slab, and
   only then mark the issue `repaired`. No parity sidecar, unreadable
   parity, damage beyond `m` shards (or a missing slab when fewer than
   `k` shards survive) → `unrepairable` with a detail string; the
   damaged bytes are left untouched.

## Read-only by default

With `options.repair == false` the pass performs **no writes** — it
returns the same report with each issue's `status` set to `planned`.
The report is deterministic and serde-serializable; its JSON contract
follows [#591](json-schemas.md): a `version` field
(`DEEP_REPAIR_JSON_VERSION = 1`), lowercase-hex hashes and drop ids,
and issues in slab-ordinal order. Schema:
[`docs/schemas/deep-repair-v1.schema.json`](schemas/deep-repair-v1.schema.json);
vector: `limnifs-conformance/vectors/deep-repair-report.json`.

## Report vocabulary

| Field | Values |
|---|---|
| `problem` | `missing`, `truncated`, `corrupt`, `drop_corrupt` |
| `status` | `planned` (read-only pass), `repaired`, `unrepairable` |
| `reconstructed` | shard indices rebuilt (`0..k` data, `k..k+m` parity) |
| `failed_drops` | drop ids that failed verification in the slab |

`report.is_clean()` is true when the pass found no issue at all;
`report.is_healthy()` is true when no issue remains unaddressed
(clean, or every issue `repaired`).

## Notes

- The orchestrator is local-only (`file:` locators) and standalone-image
  only: remote locators, layers and sealed slabs are outside its scope
  (the per-slab classification will report them as issues).
- Repair is byte-exact (the rebuilt slab equals the original: the
  parity set records `orig_len` and per-shard BLAKE3 hashes), so
  drop ids and the manifest root are unchanged after a repair.
- Tests: `limnifs-core/tests/deep_repair.rs` (healthy EC image clean;
  corrupt slab detected read-only with no writes then repaired and the
  repaired slab byte-identical; damage beyond the parity budget
  unrepairable and untouched; missing parity sidecar; missing slab
  rebuilt from `k = m = 2` parity; sampled mode; LMSK v2 frame
  counting; JSON round-trip).
