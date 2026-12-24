# Proof-of-replication spot checks over LMSK v2

`limnifs_core::por` and `limni por` implement a deterministic
**spot-check proof-of-replication** over the per-frame BLAKE3
commitments that LMSK v2 seekable containers carry in their footer.
A verifier challenges a holder for a small sample of frames; the holder
returns only those frames' plaintexts; the verifier checks them against
the footer commitments without decoding (or downloading) the rest of
the drop.

> **Scope.** This is a spot check, not a full proof-of-replication
> protocol. LMSK v2 is opt-in (`WriteConfig::defaults.seekable_v2`;
> vault snapshots set it), the response is the full frame plaintext,
> and a pass proves possession *at challenge time*. See
> [Limits](#limits) below.

## What is committed

An LMSK v2 seekable container (spec `bit-level/48`, `seekable.rs`)
ends with a footer whose entries are 40 bytes each:

```text
footer := per frame (order):
            u32 uncomp_len
            u32 comp_len
            [u8; 32] frame_blake3     = BLAKE3(frame_plaintext)
          then the 10-byte tail:
            "LMSK" (4) | u16 version = 2 (2) | u32 frame_count (4)
```

`frame_blake3` is `BLAKE3` over the frame's full uncompressed
plaintext. Every reader already verifies it on a ranged read
(`SeekFooter::verify_frame_plaintext`), and a single frame can be
decoded and checked in isolation (`decode_and_verify_frame`,
`verify::verify_frame`) — the sub-drop audit unit.

Only LMSK **v2** drops have these commitments:

- The default writer emits LMSK **v1** (no per-frame hashes) so every
  released reader can decode it. v2 is opt-in via
  `WriteConfig::defaults.seekable_v2 = true` (vault snapshots enable
  it). Nothing in this document changes the default writer.
- Monolithic drops (no `DROP_FLAG_SEEKABLE`), sealed (AEAD) drops, and
  LMSK v1 containers are **not** challengeable at frame level; the
  helpers return `frame_layout == None` (or a `Corrupt` error for a
  direct `respond`/`verify_response` call).

## Protocol

### 1. Challenge

Both sides start from the same inputs: a 32-byte fresh seed, the
drop's `DropId`, the drop's `frame_count`, and `n` (frames per drop).

```text
domain = "limnifs/por/v1/challenge"
for counter = 0, 1, 2, ...:
    xof   = BLAKE3(domain || seed[32] || drop_id[32] || LE64(counter))
    raw   = first 8 bytes of the XOF stream
    index = LE64(raw) mod frame_count
    emit index if not already drawn
until min(n, frame_count) distinct indices are drawn
sort the result ascending
```

Properties:

- **Deterministic**: the same `(drop_id, frame_count, seed, n)` always
  yields the same set, so a challenge is reproducible and auditable.
- **Bound to the drop**: `drop_id` is inside the hash, so a challenge
  cannot be replayed against a different drop.
- **Fresh**: the seed must be generated unpredictably for each round.
  A seed known before the holder commits lets the holder precompute an
  answer; a seed revealed only at challenge time binds the answer to
  possession at that moment.
- **Bounded**: `n` is clamped to `frame_count`; a request for all
  frames returns `0..frame_count` directly.

### 2. Response

For each challenged index the holder decodes that frame alone from
the LMSK container (one frame decode per index — never a whole-drop
decode) and returns the frame's full uncompressed plaintext.

The response is bytes, not a smaller digest: `frame_blake3` is a plain
hash commitment, and there is no structure in it that would let a
verifier check a compact answer. (Echoing the commitment itself proves
nothing — any party has the footer.) Returning the frame plaintext
keeps the cost bounded by the sampled frames.

### 3. Verification

The verifier parses the drop's LMSK v2 footer (a header/table read;
**no frame decode**) and checks, for each response:

1. the response indices cover exactly the challenged indices (no
   missing, extra, or duplicate frames);
2. `plaintext.len() == footer.uncomp_len[i]`;
3. `BLAKE3(plaintext) == footer.frame_blake3[i]`.

A commitment or length mismatch is a verification failure
(`PorVerdict::failed_frames`); structural mismatches (a response for
an unchallenged frame, a missing frame, an LMSK v1 container) are
`CoreError::Corrupt`. Verification reads nothing from the container
except its footer, and `limnifs_core::seekable::frames_decoded()` does
not advance during a verify.

## Limits

This is **PoR-lite / spot-check PoR**, not a full PoR or PDP scheme:

- **Possession at challenge time, not retention.** A pass shows the
  holder could produce the sampled frames when challenged. It does not
  prove the data stayed stored between challenges, or that it is
  stored exclusively.
- **A holder that can re-fetch can still answer.** If the holder can
  obtain the frames from another replica after seeing the seed, it
  passes. Send the seed over a channel (or after a commitment) where
  the holder cannot fetch from elsewhere in time; that transport is
  out of scope here.
- **Probabilistic coverage.** Corrupt or missing frames can be missed
  with probability depending on `n` (see the table below). Sampling is
  without replacement within a challenge, so the miss probability is
  slightly below the with-replacement approximation shown.
- **No compact proof.** The verifier receives the sampled frame
  plaintexts in full. There is no Merkle/erasure-coded proof, no
  homomorphic commitment, and no audit of unsampled frames. Use
  `limni verify` / `limni verify --deep` for whole-drop integrity.
- **v2 only, opt-in.** LMSK v1, monolithic, and sealed drops have no
  frame commitments and are skipped by `challenge_drops` (and rejected
  by `respond` / `verify_response`). Because v2 is opt-in, a default
  image has nothing to challenge.
- **Per-drop sampling.** A file with several LMSK v2 drops receives
  `n` challenged frames *per drop* (not `n` total). Drops in the same
  file are challenged in file order.
- **Not confidential.** The response carries plaintext; encrypted
  (sealed) drops take a different read path and are not challengeable
  here.

## Sampling and budget policy for scrub

If a fraction `p` of a drop's frames are corrupt or missing and `n`
distinct frames are drawn, the probability of catching at least one is
approximately `1 - (1 - p)^n`. Solving for a target confidence `c`:
`n >= ln(1 - c) / ln(1 - p)`.

| bad frames `p` | `n = 4` | `n = 8` | `n = 16` | `n = 32` |
|---:|---:|---:|---:|---:|
| 5%  | 0.185 | 0.337 | 0.560 | 0.806 |
| 10% | 0.344 | 0.569 | 0.815 | 0.966 |
| 20% | 0.590 | 0.832 | 0.972 | 0.999 |
| 50% | 0.938 | 0.996 | ≈1    | ≈1    |

Budget:

- **Responder**: `n` frame decodes per challenged drop — at most
  `n × frame_bytes` plaintext (default 256 KiB/frame; writers may set
  `defaults.seekable_frame_bytes`) and the compressed bytes of those
  frames only.
- **Verifier**: footer parse per challenged drop (`frame_count × 40`
  bytes plus the 10-byte tail) and BLAKE3 over the returned plaintexts;
  zero frame decodes.
- **CLI transport**: the JSON response carries hex plaintext (2× the
  frame bytes), e.g. 8 × 256 KiB frames ≈ 4 MiB hex.
- **Scrub loop**: draw a fresh random 32-byte seed per run (never
  reuse a seed against a holder that has seen it), record the seed so
  a finding can be replayed, pick `n` from the table for the confidence
  you want, and turn any failed frame into a repair/re-fetch action.
  Rotating seeds accumulates coverage across runs.

## CLI

```console
$ limni por challenge image.lim --path /big.bin \
    --seed 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff \
    --n 8
por challenge: image.lim path="/big.bin"
  seed: 001122...
  n:    8
  drop b3:...  frames=9  indices=[0, 2, 3, 5, 6, 7, 8, ...]

$ limni por respond image.lim --path /big.bin --seed <hex> --n 8 > response.json

$ limni por verify image.lim --path /big.bin --seed <hex> --n 8 \
    --response response.json
por verify: image.lim path="/big.bin"
  drop b3:...  verified 8/8 frames
  status: OK
```

- `challenge` prints the drop id(s), frame count(s), and indices (add
  `--json` for a `limnifs-por-v1` challenge document).
- `respond` decodes only the challenged frames and prints the
  `limnifs-por-v1` response document (JSON) on stdout.
- `verify` checks the response and exits `0` on success, `1` on any
  mismatch. `--response -` reads the document from stdin; `--json`
  prints a verdict document (`ok`, per-drop `verified`/`failed`).
- All three derive the challenge from the same `(path, seed, n)`, so
  the challenge document does not need to be passed to `respond` or
  `verify`. `--n` must be at least 1.

JSON shapes:

```json
{
  "format": "limnifs-por-v1",
  "seed": "<64 hex>",
  "n": 8,
  "drops": [
    {"drop_id": "b3:...", "frame_count": 9, "indices": [0, 2, 5, 7]}
  ]
}
```

```json
{
  "format": "limnifs-por-v1",
  "seed": "<64 hex>",
  "n": 8,
  "drops": [
    {"drop_id": "b3:...", "frame_count": 9,
     "frames": [{"index": 0, "plaintext": "<hex>"}]}
  ]
}
```

## Library API

`limnifs_core::por`:

| Item | Purpose |
|---|---|
| `challenge(drop_id, frame_count, seed, n) -> Vec<u32>` | Deterministic, sorted, deduped frame indices. |
| `frame_layout(store, drop_id) -> Result<Option<FrameLayout>>` | `Some(codec, frame_count)` for an LMSK v2 drop; `None` for v1/monolithic/sealed. |
| `respond(store, drop_id, indices) -> Result<Vec<FrameResponse>>` | Holder: decode exactly the challenged frames. |
| `verify_response(store, drop_id, challenged, response) -> Result<PorVerdict>` | Verifier: footer commitments + BLAKE3 only. |
| `verify_frame_response(footer, response) -> Result<()>` | One-frame check; `Corrupt` on length/hash mismatch. |
| `challenge_drops(store, drop_ids, seed, n) -> Result<Vec<DropChallenge>>` | File-level: one `DropChallenge` per LMSK v2 drop. |

```rust
use limnifs_core::por;

let seed = [0x42u8; por::POR_SEED_LEN];          // fresh random bytes
let challenges = por::challenge_drops(&store, &drops, &seed, 8)?;
let c = &challenges[0];
let frames = por::respond(&store, c.drop_id.as_bytes(), &c.indices)?;
let verdict = por::verify_response(
    &store, c.drop_id.as_bytes(), &c.indices, &frames,
)?;
assert!(verdict.is_ok());
```

Tests: `limnifs-core/src/por.rs` (unit), `limnifs-core/tests/por_roundtrip.rs`
(real v2 image, decode count is exactly the challenged count),
`limni/tests/por_cli.rs` (CLI round trip + tamper).
