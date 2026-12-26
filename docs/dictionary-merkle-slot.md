# Dictionary section and the Merkle root — design note (issue #521, PART B)

**Status: decided — option D (content-addressed dictionary), implemented
in #533.** The owner's decision (2026-12-26): the dictionary becomes a
normal content-addressed drop and the dictionary section becomes an
index of drop ids. No new Merkle slot, no root-scheme change,
dictionary-free images byte-identical. The options analysis below is
kept as the historical record of the decision.

## Decision: D — content-addressed dictionary (#533)

### Wire — dictionary section v2

```
version (1) = 2 | dict_count (1)
per dict: codec_id (1) | class_id (1) | drop_id (32)      // no inline bytes
```

- Dictionary bytes are stored as a normal drop in a slab: plaintext =
  dictionary bytes, `DropId = BLAKE3(bytes)`, representation STORE
  (`dict_id = NO_DICT`) so it decodes standalone; it dedups by `DropId`
  like any content and sorts into the slab stream like any drop.
- **Commitment is transitive**:
  `ManifestRoot → slab_index → SlabId → slab bytes → dictionary drop
  record → DropId → BLAKE3(dict bytes)` on decode. A reader resolving
  a v2 entry verifies `BLAKE3(plaintext) == drop_id` and fails closed
  on a mismatch. Tampering the dictionary bytes fails that check;
  swapping two entries' drop ids makes dict-aided drops decode to the
  wrong dictionary, and their own `DropId = BLAKE3(plaintext)` check
  then fails. The section itself is an index (not root-committed) and
  needs no slot.
- **v1 (inline bytes) stays readable** for every existing image;
  readers switch on the version byte. Old readers on a v2 section fail
  closed (`UnsupportedFeature`).
- Dictionary-free images are byte-identical: section absent, drop
  records unchanged (`v1_freeze_pin` untouched).
- Spec: §5.13 + `bit-level/55-dictionary-section.md`
  (limnifs/spec#44).

### Why not the options below

D closes the identity gap without touching the ten-slot root, the
domain separator, `SectionHashProof`, or any released reader on
dictionary-free images. A′ (presence-keyed eleventh slot) would change
the root for every dictionary-bearing image (the default output for
≥ 1 MiB sampled corpora) and force a proof-format bump; B pays for the
same root churn with an implicit preimage boundary; C leaves unsigned
images uncovered. D turns the dictionary into content the existing
`DropId` commitment already covers.

## The gap (as analysed in #521)

The `ManifestRoot` is a flat `BLAKE3` over a 10-byte domain separator
and **ten** fixed 32-byte section slots (spec §5.10,
`bit-level/46-merkle-root.md`; code: `limnifs-core/src/merkle.rs`,
`limnifs-py/limnifs/merkle.py`):

```
ManifestRoot = BLAKE3("limnifs/v1" || metadata || format_header || feature_flags
                      || metadata_reference || slab_index || crypto_params
                      || ec_params || dms_policy || delta_linkage || history)
```

The trailing **dictionary section** — trained ZSTD dictionaries that
drop records reference through `dict_id` (byte 48 of the 50-byte drop
record) — has **no slot**. `verify::section_hashes_and_extra`
(`limnifs-core/src/verify.rs`) probes the optional trailer (profile
descriptor → dictionary → slab hints → vault ref → delta linkage, the
writer's emission order), *advances over* the dictionary bytes so the
delta probe still finds the tail, and hashes only the delta-linkage
section. Consequently two manifests whose ten sections are identical
but whose dictionary bytes differ share one `ManifestRoot`.

This is not opt-in output. `DEFAULT_DICT_ENABLED` is `true` and the
writer trains a dictionary whenever a class has at least
`MIN_DICT_TRAIN_BYTES` (1 MiB) of samples (subject to the
emit-only-if-it-pays gate), so a default-profile tree with a megabyte
or more of text/binary chunk samples can carry a dictionary section —
the cross-version gate fixture
(`.github/workflows/cross-version.yml`, a 3 MiB text file plus a
1.5 MiB random file) crosses the training floor.

### What the gap does and does not allow

- **Drop content stays anchored.** `DropId = BLAKE3(plaintext)`, so a
  drop decoded against a tampered or substituted dictionary fails its
  content hash on read and under `limni verify --deep`. The exposure is
  not silent plaintext substitution.
- **The root is not the image's unique identity.** Plain `limni verify`
  (ten sections only) passes on a manifest whose dictionary bytes were
  altered; the root — and therefore `.limsig` signatures, OpenTimestamps
  anchor proofs, selective-disclosure proofs (`SectionHashProof`
  carries the ten hashes), `delta_linkage.base_root`, and `VaultRef`
  chains — never covers the dictionary.
- **Spec gap.** §5.10 is ten slots by construction; §5.11 states slab
  hints have no slot *by design* ("placement advice"), but the
  dictionary section is only listed in the trailer order (§5.11) and
  has **no §5.x definition of its own** — the drop-record doc points
  `dict_id` at "§5.7", which is the DMS policy. Any amendment here
  should also add the missing dictionary-section definition.

## Options

### A. Dedicated 11th slot with a domain-separator bump

```
ManifestRoot = BLAKE3("limnifs/v2" || <ten slots> || H(dictionary_section | ""))
```

- **Wire:** no new bytes on disk; the *derivation* changes. That is
  still "changed meaning of an existing field" under
  `docs/format-stability.md` (the root is the signed/anchored value),
  i.e. format-affecting.
- **Versions:** the separator carries the layout version
  (`limnifs/v1` → `/v2`); the header layer versions can stay (1, 1, 1)
  because no section layout changes. `SectionHashProof` /
  `PROOF_VERSION` must be bumped to carry eleven hashes.
- **Reader compatibility:** every released reader (Rust ≤ 0.4.0,
  `limnifs-py`, shipped wasm bundles) computes the old root for
  **every** image — dictionary-free ones included, because the input
  width and separator change. Signatures, anchors and proofs made on
  one side fail verification on the other; `limni verify` reports
  different roots across versions; a layer written by an old writer
  over a new base anchors a `base_root` the new reader will not
  reproduce.
- **Cross-version gate:** stays **green** — the gate only extracts
  with old binaries and diffs. It does not compare roots, so a green
  gate says nothing about this class of change. If this option lands,
  the gate needs a root-equality step and `v1_freeze_pin` (which pins
  manifest/slab bytes, not roots, on a fixture too small to train a
  dictionary) needs a root assertion plus a dictionary-bearing fixture.
- **Blast radius:** spec §5.10 + `bit-level/46` + new dictionary
  section; ~230 conformance vectors' expected roots; `limnifs-py`;
  proof format v2; CHANGELOG `Compatibility:` entry.

**A′ — presence-keyed variant.** Keep the 330-byte `limnifs/v1`
preimage byte-identical for images **without** a dictionary, and use
an eleventh slot under a distinct separator only when the section is
present. Dictionary-free images keep their roots (freeze pin, every
existing image); dictionary-bearing images — default output for
≥ 1 MiB sampled corpora — still change root relative to every
released reader, so the readability-window question is *narrowed,
not removed*. Framing is explicit (a real slot), which is the main
advantage over B.

### B. Fold the dictionary bytes into an existing slot's preimage

Keep ten slots; redefine one slot as `H(section || dictionary)` when
a dictionary is present and leave it as `H(section)` when absent.

- **Wire:** unchanged width (330 bytes), no flag, no separator change.
- **Framing:** the concatenation has no internal boundary, so the rule
  must lean on a fixed-width section (the writer emits delta linkage
  last at exactly 37 bytes — the same fact the reader's tail probe
  already relies on). Tagging or length-prefixing the dictionary
  bytes inside the preimage removes the ambiguity but is then just
  A′'s presence-keying expressed through an existing slot's hash
  instead of a real slot. The `metadata` slot cannot be the target at
  all: it is the wire `metadata_hash` field (§5.3) readers validate
  the blob against.
- **Reader compatibility:** dictionary-free images agree with every
  released reader; dictionary-bearing images get a new root, so
  `.limsig`/anchor/proof verification splits by version for exactly
  the default-path image class that most often has a dictionary.
- **Cross-version gate:** green (extract-only), same caveat as A.
- **Verdict:** cheapest to code, worst to specify; a version-dependent
  root for default output with an implicit framing rule. Not
  recommended unless paired with an opt-in knob.

### C. Leave the root uncommitted; authenticate the dictionary out of band

Keep §5.10 exactly as frozen. For attested images, sign
`(ManifestRoot || H(dictionary_section))` through the existing
sigstore bundle path (`limni verify-sig --bundle`) or a detached
dictionary signature, and have `limni verify` report dictionary
commitment status the way it reports anchor status.

- **Wire / versions:** none; freeze untouched; readers unaffected;
  gate and pin untouched.
- **Coverage:** only signed/attested images. Unsigned images keep the
  same root for different dictionary bytes and plain `verify` keeps
  passing on an altered dictionary. Anchors (OTS commits to the root
  alone) stay uncovered unless the anchor digest also widens. The
  bundle format needs its own version.
- **Verdict:** zero-risk stopgap that does not close the spec gap.

## Comparison

| | A (11th slot, `/v2`) | A′ (presence-keyed) | B (fold into slot) | C (out-of-band) |
|---|---|---|---|---|
| Wire bytes | unchanged | unchanged | unchanged | unchanged |
| Root changes for dictionary-free images | **yes (all)** | no | no | no |
| Root changes for dictionary-bearing images | yes | yes | yes | no |
| Released readers agree on the root | none | all but dictionary-bearing | all but dictionary-bearing | all |
| Spec change | §5.10, bit-level/46, proof v2 | same | §5.10 (framing rule), proof unchanged | bundle spec only |
| Freeze policy | major / explicit pre-1.0 reset | pre-1.0 reset limited to dictionary-bearing images | format-affecting, default output | none |
| `v1_freeze_pin` | add root + dictionary fixture | add root + dictionary fixture | add root + dictionary fixture | unchanged |
| Cross-version gate | green but must gain a root check | same | same | unchanged |
| Closes the identity gap | fully | fully | fully, with implicit framing | signed images only |

## Recommendation (owner decision; superseded by option D, #533)

1. **Preferred: A′ (presence-keyed eleventh slot) landed deliberately
   before 1.0**, so the freeze starts from the fixed layout as #521's
   acceptance note proposes. One coordinated change: spec §5.10 +
   `bit-level/46` + a proper dictionary-section definition (and fix
   the `dict_id → §5.7` cross-reference), reader + writer hashing the
   section when present, `SectionHashProof` v2, conformance vectors
   regenerated with a dictionary-bearing vector, `limnifs-py`
   `merkle.py`, `v1_freeze_pin` asserting the root on a fixture that
   trains a dictionary, the cross-version gate extended with a
   root-equality step, and a `Compatibility:` entry stating that
   readers ≤ 0.4.0 compute a different root for dictionary-bearing
   images (`.limsig` and anchor proofs for those images must be made
   and verified by one rule).
2. **If any root churn before 1.0 is unacceptable: C now, A′ at 2.0.**
   Ship the bundle-level dictionary commitment as an interim, record
   the uncommitted dictionary in `docs/format-stability.md` as an
   accepted 1.x limitation, and schedule the slot for the major bump.
3. **Do not take B.** It buys nothing over A′ in compatibility and
   pays for it with an implicit preimage boundary on the one slot the
   tail-anchored delta probe depends on.
