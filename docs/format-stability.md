# Format stability and compatibility policy

LimniFS images outlive the release that wrote them, so every released
reader is a live decoder of images already in the field. The normative
policy lives in the spec:
[§17 Versioning policy — §17.5–§17.11](https://github.com/limnifs/spec/blob/main/versioning/17-versioning.md#175-release-versions-and-when-the-wire-format-may-change).
This page is the implementation-facing summary.

## The central invariant

> **The default writer output of every release MUST be readable by
> every released reader.**

"Readable" means verify, list, and byte-exact extract succeed. The
readability window is every release back to the oldest reader pinned in
the cross-version gate (currently `0.3.66`), and — once 1.0 ships — the
current and previous major versions.

## v1.0 wire-format freeze

1.0 turns the per-release policy below into a compatibility promise for
the whole 1.x series:

- **The manifest header is closed.** The three header layer versions
  (`drop_store_version`, `metadata_version`, `manifest_version`) are
  fixed at **(1, 1, 1)** for every 1.x release. A 1.x writer never
  emits another value; a header-version bump is a 2.0 change.
- **Existing section layouts are closed.** Every section the 1.x
  writer emits keeps its 1.0 layout, field offsets, and IDs: manifest
  order (header → feature flags → metadata reference → slab index →
  optional EC/DMS → history → optional trailer), the trailing optional
  trailer sections (profile descriptor, dictionary section, delta
  linkage), the `LIM1` slab header, the 50-byte drop record, and the
  container footers on the default path (LMSK v1; LMSK v2 stays
  opt-in). IDs and field offsets are never reused.
- **New format behaviour is opt-in only.** A capability 1.0 does not
  emit may be added during 1.x only behind a registered feature-flag id
  (spec §14 registry, `KNOWN_FEATURE_FLAGS` in
  `limnifs-core/src/feature_flags.rs`) and/or a configuration knob
  defaulting to off — leaving default writer output byte-identical.
  Anything that cannot be expressed that way waits for a major bump
  (2.0).
- **An opt-in default cannot flip in 1.x.** Turning an opt-in
  capability into the default (e.g. LMSK v2 via
  `defaults.seekable_v2`) requires the readability window to no longer
  include readers that cannot decode it — a major-release decision.

The freeze is machine-checked, not aspirational:
`limnifs-write/tests/v1_freeze_pin.rs` writes a canonical deterministic
fixture tree with `WriteConfig::default_v0_1()` under a pinned
`SOURCE_DATE_EPOCH` and canonicalized metadata, then fails if the
digest of any emitted byte stream (manifest, slabs, metadata sidecar)
changes. Updating those digests is a major-version event, not a routine
test refresh.

### Resolved: dictionary section v2 — content-addressed (#533)

The ten-slot root (§5.10) keeps **no** slot for the trailing dictionary
section; instead, the dictionary section is now **version 2**, an
index of content-addressed drop ids:

```
version (1) = 2 | dict_count (1)
per dict: codec_id (1) | class_id (1) | drop_id (32)      // no inline bytes
```

Each dictionary's bytes live in a normal drop (`DropId = BLAKE3(bytes)`,
STORE representation, `dict_id = NO_DICT`, deduplicated by `DropId`
like any content). The commitment is therefore transitive:

`ManifestRoot → slab_index → SlabId → slab bytes → dictionary drop
record → DropId → BLAKE3(dictionary bytes)`

A reader resolving a v2 entry through the loaded slab store verifies
`BLAKE3(plaintext) == drop_id` and fails closed (`Corrupt`) on a
mismatch, a missing drop, or a decode failure. Tampering the dictionary
bytes fails that check; swapping two entries' drop ids leaves each id
naming a real drop but makes dict-aided drops decode against the wrong
dictionary, failing their own `DropId` verification. The section is an
index, not root-committed (two manifests differing only in dictionary
section bytes share a root). The decision and analysis are in
[dictionary-merkle-slot.md](dictionary-merkle-slot.md); spec §5.13 +
`bit-level/55-dictionary-section.md` (limnifs/spec#44).

**Trailer dictionary section v2 (compatibility).**

- **Dictionary-free images are byte-identical.** The section is absent
  and no drop is added: `v1_freeze_pin` is untouched, the default
  output for a tree below the dictionary training floor is unchanged,
  and every released reader keeps reading it.
- **A dictionary-bearing image from this writer needs a v2-aware
  reader.** Tree with ≥ 1 MiB of sampled ZSTD-eligible chunks (default
  writer path, dictionaries enabled) emit the v2 section and a
  dictionary drop. Released readers ≤ 0.4.1 know only the v1 inline
  layout: they reject the section (`UnsupportedFeature` in
  `parse_dictionary_section`; `limni` records no dictionaries) and
  cannot decode the dict-aided drops. The reader knowledge lands in
  the same release as the writer change; the reader/writer pair moves
  together.
- **Version 1 (inline bytes) stays readable** for every existing
  image; readers switch on the section version byte and unknown
  versions fail closed (`UnsupportedFeature`).
- **Cross-version gate scope.** The gate builds with `--profile
  balanced` (dictionaries disabled), so its fixture carries no
  dictionary section and the pinned 0.3.66 / 0.3.87 readers are
  unaffected.

The library API compatibility contract for the published crates is
separate: [docs/api-stability.md](api-stability.md).

## Which releases may change the wire format

| Release | May change default writer output? | What is allowed |
|---|---|---|
| Patch (`0.3.89 → 0.3.90`) | No | Opt-in capabilities only: config knob default-off and/or optional feature flag; bug fixes that do not alter bytes/meaning for existing constructs |
| Minor (`0.3 → 0.4`) | No | Same as patch (LimniFS holds the default-output invariant across minors too) |
| Major (`1.0`, `0.x → 1.0`) | Yes | Header layer-version bumps (`drop_store_version`, `metadata_version`, `manifest_version`), new defaults, retirement after the readability window |

A header layer-version bump is a wire-format break by definition (§17.1,
§17.2) and belongs to a major release (or an explicitly opt-in
experimental path), never to a patch/minor default.

**Format-affecting** includes: header fields/reserved bits; any section
layout or version; mandatory section order; optional trailer sections an
older reader cannot skip safely; drop-record/slab-header layout;
container footer versions (LMSK, xform containers); registry additions
the default path emits; changed meaning of an existing field or ID.
Compression tuning at the same codec ID is not format-affecting as long
as every reader decodes both.

Format-affecting changes MUST be either:

1. **opt-in** — a configuration knob defaulting to off and/or an
   optional feature flag, leaving default output unchanged; or
2. **a layer/section version bump** in a major release.

## Feature flags vs versions

Feature flags negotiate optional capabilities; versions mark incompatible
layout changes. Never conflate them.

- The manifest feature-flags section (§5.2) lists `(flag_id, required)`
  referencing the spec §14 registry.
- The writer sets `required = 1` only when the image cannot be read
  correctly without the capability; advisory capabilities are optional.
- The reader's known-flag set is the §14 registry (`KNOWN_FEATURE_FLAGS`
  in `limnifs-core/src/feature_flags.rs`: EC `0x0001`, DMS `0x0002`,
  slab-hints `0x0003`, vault-ref `0x0004`, locator `0x0010–0x0014`,
  codec `0x0020–0x0022`, experimental `0x0100–0x0102`).
- **Unknown required flag** → `UnsupportedFeature(flag_id)`, refuse to
  open (spec §18.1). Enforced at parse time in
  `parse_feature_flags_section`, so `limni verify`, `ImageReader`, VFS,
  and vault paths all fail closed.
- **Unknown optional flag** → ignored; reading proceeds as if absent
  (spec §18.2).
- Other registries: unknown AEAD/codec makes the image unreadable;
  unknown locator scheme makes that slab unreadable; unknown classifier
  is ignored.

The writer currently emits only optional flags `0x0001`, `0x0002`,
`0x0003`, and the vault-ref flag `0x0004` (thin manifests).

## Deprecation and readability window

- Old images stay readable: released header layer versions, section
  versions, container versions, codec/AEAD/locator IDs, and feature
  flags remain readable through the readability window.
- IDs and field offsets are NEVER reused.
- Deprecation is additive (`status = deprecated`, new field + tombstone
  flag); registry rows are never deleted.
- Retirement happens only in a major release after the window closes,
  with a spec amendment and an explicit gate-reader change. Retiring
  readers reject with a structured error, never misparse.

## Cross-version reader gate

`.github/workflows/cross-version.yml` enforces the default-output
invariant on every PR and push to main:

- Builds the current `limni` release binary (`tar,sparse-index,xattr`).
- Writes a tree with drops > 1 MiB using `limni limn --profile balanced`
  (the default writer path; 1 MiB is the LMSK emission threshold).
- Extracts the image with each pinned previous-release binary from
  GitHub Releases and diffs byte-for-byte (`diff -r`) against the source.

Currently pinned readers: **0.3.66** (last release before LMSK v2; broke
in #457) and **0.3.87** (release before the gate landed).

- **Adding a reader**: when a release lands, pin the previous release
  tag in the same PR as the format-affecting change (or the release PR
  that makes it current).
- **Retiring a reader**: only when the readability window closes (major
  release) or by explicit spec amendment, with the reason stated in the
  PR. Never drop a reader to make a red gate pass.
- **Scope**: default writer output only. Opt-in formats
  (`defaults.seekable_v2`, vault snapshots, EC/DMS, non-default
  profiles) have their own tests.
- **What the gate does not check**: it compares extracted bytes, not
  the `ManifestRoot` an old reader reports for the image — a change to
  the root derivation leaves the gate green while old and new readers
  disagree on the root. It also does not exercise dictionary-bearing
  images (`--profile balanced` disables dictionaries): dictionary
  section v2 changes what a dictionary-bearing image needs from its
  reader (see the resolved item above), which is outside the gate's
  default-profile fixture.

## Changelog / compatibility note requirement

Every PR that changes bytes written, reader acceptance, a registry row,
or a section version MUST include:

1. A spec change in [limnifs/spec](https://github.com/limnifs/spec)
   updating the affected section/registry.
2. A `Compatibility:` entry in `CHANGELOG.md` under the releasing
   version: what changed on the wire, layer/section/flag involved,
   whether default writer output changed (it may not in patch/minor),
   the opt-in knob and its default, and the effect on older readers.
3. Tests: conformance vectors or unit tests for the new bytes/rejection;
   the cross-version gate must stay green without widening its pinned
   reader set.

## Worked example: #457 (LMSK v2 made default)

The seekable drop container footer (`bit-level/48`) has LMSK v1
(8 B/frame) and LMSK v2 (40 B/frame with per-frame BLAKE3 commitments,
added for frame-auditable vault drops). A reader decodes the footer
`version`; a v1-only reader fails the drop.

- v0.3.67 switched the writer to LMSK v2 unconditionally for > 1 MiB
  drops. No header version changed and no flag was added, so readers
  ≤ 0.3.66 could not decode those drops — a silent 0.3.x break.
- Under this policy, shipping v2 as an opt-in capability was legal; making
  it the **default** in a patch release was not.
- The fix (v0.3.89) restored LMSK v1 as the default, made v2 opt-in via
  `defaults.seekable_v2` (default `false`, `false` in every built-in
  profile; vault snapshots set it `true`), recorded v1-default/v2-opt-in
  in the spec, added the cross-version gate pinned to 0.3.66 and 0.3.87,
  and wrote the compatibility impact in `CHANGELOG.md`.
- Flipping LMSK v2 to the default is a major-release decision, only once
  the readability window no longer includes v1-only readers.
