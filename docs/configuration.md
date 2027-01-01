# Configuration reference

LimniFS's tuning surface lives in `WriteConfig`. Two ways to reach it:

- **CLI** — `limni limn --profile <name>` selects a built-in profile,
  with `--text-codec` and `--chunk-size` overrides.
- **Library** — `limnifs_write::write_directory_with_config` takes a
  full `WriteConfig`, deserializable from TOML. Every field below.

The TOML example shows every section with its defaults; omit what you
don't care about.

```toml
# Top-level reproducibility knobs (defaults shown; see below).
# source_date_epoch — unset by default; the SOURCE_DATE_EPOCH
#   environment variable is honored when this is absent.
normalize_metadata = false

[defaults]
text_codec = "brotli"          # codec for text-classified chunks
binary_codec = "lz4"           # codec for binary-classified chunks
metadata_codec = "brotli"      # metadata blob codec
metadata_quality = 5           # brotli quality (steps to 2 on large blobs)
metadata_externalize_threshold = 1024000  # 1 MiB − 24 KiB
shared_inline = true           # dedupe identical inline payloads
max_drop_size = 4194304        # whole-file drop cap (0 = unlimited)
seekable_drops = true          # emit LMSK seekable containers
seekable_v2 = false            # LMSK v2 per-frame commitments (opt-in; default LMSK v1)
# seekable_frame_bytes = 4194304  # frame size (unset = 256 KiB); see "Seekable containers"
seekable_solid_groups = false  # seekable solid-group drops (opt-in: costs ratio)
inline_threshold = 4096        # payloads this small inline into metadata

[tournament]
codecs = ["store", "lz4", "zstd", "brotli"]  # tried fast → slow
min_size_threshold = 256       # below this, use the class codec directly
skip_for_binary = true         # binary chunks skip the tournament
short_circuit_threshold = 250  # per-mille; accept once a codec hits 25%

[chunking]
name = "fastcdc"
avg_chunk_size = 262144
min_chunk_size = 65536
max_chunk_size = 1048576
incompressible_chunk_target = 0  # coalesce adjacent Incompressible chunks (max-ratio: 4 MiB)

[dictionaries]
enabled = true
min_class_size = 100           # drops needed before training
max_dict_size = 65536
trainer = "frequency"

# User categorizers run BEFORE the built-in registry (issue #196).
[[categorizers]]
name = "my-wav-rule"
extensions = [".wav"]
magic_bytes = ["52494646"]     # hex, optional
codec = "flac"
max_size = 0                   # 0 = unlimited
enabled = true

[codec_tunables.zstd]
quality = 2                    # see the tier map below

[codec_tunables.brotli]
quality = 11
window = 22

[codec_tunables.lzma]
lc = 3
lp = 0
pb = 2
dict_size_mb = 64
use_optimal_parser = true

[codec_tunables.bzip2]
block_size_kb = 900

[codec_tunables.ppmd7]
order = 6
memory_budget_mb = 256

[encryption]
aead = "chacha20-poly1305"
key_wrap = "x25519-hkdf"
```

## Seekable containers

Large general-codec drops (> 1 MiB plaintext; chunk drops > 256 KiB)
are stored as seekable containers of independent ~256 KiB frames — an
8 KiB read decodes one frame instead of the whole drop.

- `defaults.seekable_drops` (default `true`) — emit the container.
- `defaults.seekable_v2` (default `false`) — emit **LMSK v2**
  (40 B/frame footer with per-frame BLAKE3 commitments, frame-auditable
  for vault PoR-lite checks). The default is **LMSK v1** (8 B/frame, no
  commitments) — readable by every reader, including ≤ 0.3.66 (#457).
  Vault snapshots (`commit_vault_snapshot*`) set `seekable_v2 = true`
  themselves. This is an opt-in format-affecting knob: see
  [format-stability.md](format-stability.md) for the compatibility
  rules and the cross-version reader gate.
- `defaults.seekable_frame_bytes` (default unset = 256 KiB) — the
  uncompressed frame size (#477). The footer records every frame's
  length, so any size is decoded by every released reader without a
  format change; `0` is rejected at config validation. A larger frame
  keeps more cross-frame context (ratio) and makes a cold random read
  decode one whole frame. Drops not larger than one frame stay
  monolithic (a one-frame container adds a footer and no seekability).
  All profiles keep the 256 KiB default; the knob is for site-specific
  archive images. Measure before adopting — `limnifs-bench readbench`
  reports the per-window cost, and the numbers in
  [read-performance.md](read-performance.md) are the 256 KiB baseline.
- `defaults.seekable_solid_groups` (default `false`) — emit
  **solid-group drops** (`solid_group_bytes`) as seekable containers
  of `seekable_frame_bytes` frames (#477). A group's ratio comes from
  cross-drop context, so this trades ratio for bounded random reads on
  the archive tier; combined with `seekable_frame_bytes = 4194304` it
  turns a 64 MiB xz group into sixteen independently decodable 4 MiB
  frames. `archive` / `max-ratio-blocks` also set it; the other
  profiles keep unseekable groups.
- Per-class adaptive solid-group frames (`archive` / `max-ratio-blocks`,
  #658) — when a seekable solid group is also **LMSK v2**
  (`defaults.seekable_solid_groups = true` and `defaults.seekable_v2 =
  true`, as set by `archive`), each group's majority class picks the
  frame codec and size instead of a frame-sized tournament probe:
  - `Binary` (model-weight) groups → `shuffle+zstd` (0x0E) at the
    profile's zstd quality in `frame_bytes / 2` frames (2 MiB for the
    archive profile's 4 MiB frames); byte-shuffled zstd beats
    `shuffle+xz` on weight data (gpt2 group dumps: 77.16% vs 77.45%
    aggregate) and decodes at >500 MB/s.
  - text-class (`Text`/`Code`/`Sparse`) groups → `precomp-deflate-lw`
    (0x3A) at `seekable_frame_bytes` frames: a frame carrying verified
    deflate streams (ZIP/GZIP/PNG) gets the `precomp-deflate` (0x36)
    transform over `brotli-lw` (0x38, q11, WBITS 26) with the payload's
    three regions (table + skeleton, raw pool, metadata pool)
    compressed as separate `brotli-lw` streams; every other frame (or a
    transform that does not beat raw `brotli-lw`) is a raw `brotli-lw`
    stream. Brotli's metablock-local entropy coding makes the
    frame-size ratio cost a fraction of xz's, and its decoder is ~6×
    faster than LZMA. `precomp-deflate-lw` is the frame codec that
    closes the python ratio gap (bounded trees: +0.27 / +0.14 pp over
    `max-ratio`, text-frame cold 8 KiB 26–43 ms; frames carrying a
    large transformed deflate stream cost 77–159 ms — see
    `docs/benchmark-scorecard.md`, 2027-01-01).

  The rule is deterministic from the group bytes and derived from the
  existing `seekable_solid_groups` / `seekable_v2` / `seekable_frame_bytes`
  knobs (no separate toggle). `archive` sets 4 MiB text frames, 2 MiB
  binary frames, and LMSK v2.
- `defaults.seekable_v2` with `archive` — the archive profile emits
  **LMSK v2** containers (per-frame BLAKE3 commitments) so every ranged
  frame decode is independently verifiable and `limni por` works on
  archive images. An archive image needs a reader that knows LMSK v2
  (limnifs-core ≥ 0.3.67); the default writer output stays LMSK v1
  (see [format-stability.md](format-stability.md)).

## Solid-group memory budget

`solid_group_bytes > 0` (e.g. `max-ratio`'s 64 MiB groups) makes the
writer compress every group in one work-stealing parallel pass with one
LZMA encoder per rayon thread. Peak RSS therefore scales with
`cores × (dictionary + group plaintext)` — a BT4 match finder alone
holds 8 B per dictionary byte, so a 64 MiB dictionary is 512 MiB of
match finder per encoder. Measured on 10 cores: python 1.7 → 2.1 GB,
linux 6.65 → 9.8 GB, enwik9 5.76 → 9.0 GB.

```bash
LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB=4096 limni limn SRC out.lim --profile max-ratio
```

`LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` (MiB) caps how many group
encoders run at once. Since
[#663](https://github.com/limnifs/limnifs/issues/663) it is a **byte
budget**: each encoder reserves its own per-group estimate —
`10 B × dictionary + 2 B × group plaintext + 8 MiB` — where the
dictionary is the one its class actually uses: a weight-class group
keeps the LZMA default **16 MiB** dictionary (weight groups zero
`xz_dict_mb`), a text-class group uses the profile's dictionary
(`max-ratio`: 64 MiB) floored at the LZMA default, and the group term
is that group's own plaintext length. The formula was fitted from
measurement (0.81 GB against the 0.58 GB per-encoder marginal cost
measured on the linux corpus at a 64 MiB dictionary) and deliberately
over-predicts so it never under-predicts. A byte-budget gate inside
the pass's existing `par_iter` holds the extra encoders back while the
reserved total is at or above the budget (the encoder that crosses it
still enters, as the old count limit did), so rayon's work stealing and
the result re-sequencing by group order are untouched — **the output
bytes do not change**, only the concurrency.

**Default: half of the installed RAM, clamped to 2–8 GiB** (8192 MiB
when the RAM cannot be read, e.g. on Windows). An 8 GiB host gets 4096,
a 16 GiB host 8192, anything smaller than 4 GiB the 2048 floor. Per
64 MiB group: a **text-class** encoder estimates 776 MiB
(`10 × 64 + 2 × 64 + 8`), so 8192 admits 11 encoders (no cap on a
10-core host), 4096 admits 6 and 2048 admits 3; a **weight-class**
encoder estimates 296 MiB (`10 × 16 + 2 × 64 + 8`), so 8192 and 4096
both admit every core and 2048 admits 7 — the per-class estimate is
what makes the budget track the real footprint of each group instead
of charging weight groups for a 64 MiB dictionary they never allocate.
A partial last group is charged its own plaintext length.

- The knob bounds **this pass only**. `RAYON_NUM_THREADS` remains the
  manual override when the whole process must fit a memory envelope; the
  two compose (the effective limit is `min(budget admission, threads)`).
- Unset, empty, non-numeric, or `0` selects the default. A budget too
  small for even one encoder still admits one — the pass always makes
  progress.
- The reader's default per-drop plaintext ceiling
  (`DEFAULT_DROP_MAX_PLAINTEXT_BYTES`) is **128 MiB** since
  [#544](https://github.com/limnifs/limnifs/issues/544) part 2 (was
  64 MiB): `solid_group_bytes` accepts up to 128 MiB, and 128 MiB + 1
  is a config error. Built-in profiles are unchanged and keep 64 MiB
  groups (`max-ratio`), and `WriteConfig::default_v0_1()` still has
  solid groups off. The per-encoder estimate scales with the group:
  a 128 MiB group with a 128 MiB dictionary estimates 1544 MiB
  (`10 B × 128 MiB + 2 B × 128 MiB + 8 MiB`), so an 8192 MiB budget
  admits 5 encoders instead of 11; a 128 MiB weight-class group on the
  16 MiB dictionary estimates 424 MiB.
- **Compatibility of drops above 64 MiB.** Because a solid group is
  one drop on the wire, an image with drops above 64 MiB needs a
  reader with the raised ceiling (the release carrying this change).
  Readers through 0.4.13 reject such a drop as `Corrupt` (`drop
  plaintext_len … exceeds ceiling 67108864`). Readers with the raised
  ceiling decode every older image unchanged; the default writer
  output and built-in profiles emit no drop above 64 MiB.

## Create-cost tournament probe (#663)

`max-ratio` solid groups run the codec tournament over each group
(`xml-xform`, `shuffle+xz`, the `precomp-*` container scans, `zstd`).
After the 0.4 transform wave a model-weight group paid a full raw xz
pass (`xml-xform`), a full shuffled xz pass (`shuffle+xz`) and the
`zstd-19` pass even though the shuffled stream wins by 5–8 % relative —
gpt2 create CPU rose from 217 s to 537 s.

Since #663 the solid-group tournament first ranks the candidates on a
bounded deterministic sample of the group — 8 evenly spaced 128 KiB
windows, 1 MiB total (`limnifs_core::codec::probe::sample`) — and
drops a candidate from the full tournament only when its sample stream
is more than 4 % larger than the sample leader's. Codecs whose sample
fails to compress (the `precomp-*` signature scans on a group without
containers) stay in, and a transform codec (`xml-xform` / `text-xform`)
whose word/tag dictionary produces a payload shorter than the plaintext
is vetoed back in (`codec::transform_has_candidate`), because the
full-group dictionary gain cannot be predicted from a sample. The kept
codecs run the unchanged full encode loop — same inputs, same
tunables, same comparison and short-circuit order — so when the probe
ranks the same winner as the full comparison the output bytes are
identical to the unprobed tournament (bounded measurements: identical
on 32 MiB gpt2 and php corpus subtrees and on the 8/16 MiB weight
fixtures; see the #663 scorecard section). The probe only applies to solid groups of at least 4 MiB.

```bash
LIMNIFS_TOURNAMENT_PROBE=0 limni limn SRC out.lim --profile max-ratio
```

`LIMNIFS_TOURNAMENT_PROBE=0` (also `off`, `false`, `no`, `never`,
case-insensitive, surrounding whitespace ignored) disables the probe and
restores the full unprobed tournament for measurement and bisection;
unset or any other value keeps the probe on. It changes no format,
profile, or output byte for the same winner.

## Cross-group warm-start (`max-ratio`)

Each solid group after the first also competes **warm-started** from the
previous group's plaintext (#557): the group's xz stream is compressed
with the previous group's canonical prefix view as its LZMA preset
dictionary (liblzma `preset_dict` semantics: the dictionary history is
carried into the stream, the first LZMA2 chunk resets the probability
state), and the manifest's `dictionary_section` is emitted as **version
3** — a prefix entry names the previous group drop as the *source*
(`dict_id` on the consumer group drop, `codec_id` = the winning codec).

- The prefix is **not stored**: the reader decodes the source group,
  verifies `BLAKE3(plaintext) == drop_id` and re-derives the canonical
  view (the plaintext for `xz`, the word-payload view for
  `text-xform`/`xml-xform`, the shuffled stream at the source's
  per-group item size for `shuffle+xz`, #634).
  Decoding a warm-started group decodes its source group first —
  sequential extraction chains the groups; the derived view is cached
  in a bounded working set (128 MiB) so each source is decoded once
  per pass beyond the normal decode.
- The warm candidate only wins when its stream is smaller than the
  cold candidate (ties keep the cold stream), so a group never loses
  compression. Since [#663](https://github.com/limnifs/limnifs/issues/663)
  the transform codecs (`xml-xform`, `text-xform`) derive the warm
  candidate from the cold stream (`codec::warm_from_cold`): the cold
  winner's payload is recovered by decoding the cold stream and
  re-compressed once with the preset dictionary, instead of re-running
  the decoder's candidate tournament again. The stream is byte-identical
  to the old full warm encode; the warm pass now costs one decode plus
  one xz encode rather than another complete candidate comparison (see
  the `#663` scorecard section).
- `LIMNIFS_WARM_FAST=1` (also `true`, case-insensitive; default off —
  unset or any other value) routes the warm encode to omnizip
  0.21.155's opt-in `xz_compress_with_options_and_prefix_fast` API: the
  preset-dictionary prefix indexes every 8th position and skips the
  legacy strided replay. The output is deterministic and decodes with
  the same prefix through the existing reader path; it costs ~1.08×
  cold instructions / 1.13× user CPU (vs ~1.5× for the exact encoder)
  while keeping about half the cross-prefix byte saving. The default
  stays on the exact `xz_compress_with_options_and_prefix` API, whose
  output is byte-identical to omnizip 0.21.154.
- Seekable-group profiles (`max-ratio-seekable`, `archive`,
  `max-ratio-blocks`) keep the **no-seed** mode
  (`seekable_solid_groups`): frame independence and a seeded stream are
  not combinable, and a SEEKABLE drop MUST NOT carry a `dict_id`.
- Old images (dictionary section versions 1 and 2) are unchanged and
  still read; the default profile does no solid grouping, so
  `v1_freeze_pin` is untouched. `limni verify --deep`, `limni extract`,
  `limni deepen` and vault reads (`VaultSlabSource`) all resolve
  prefix entries. Spec: `bit-level/55-dictionary-section.md` (v3) and
  `bit-level/59-cross-group-prefix.md` (limnifs/spec#52).

## Shared corpus dictionary (`max-ratio`)

```bash
limni limn SRC out.lim --profile max-ratio --corpus-dictionary dict.bin
```

A reusable, content-addressed text dictionary shared across a family of
images (#564): the same blob can seed any number of `max-ratio` builds.

- **What it seeds.** Every text-class solid group (`Text`/`Code`/
  `Sparse` majority) competes warm-started from the dictionary, beside
  the previous-group seed of #557. Two independent candidates are
  tried: each tournament codec that has an xz layer compresses its
  winning payload with the dictionary's canonical prefix view
  (`xml-xform`/`text-xform` → the dictionary's word-payload view,
  `shuffle+xz` → the shuffled stream), and the raw `xz` codec (0x03)
  compresses the plaintext with the dictionary bytes themselves (the
  view `derive_prefix(CODEC_XZ, dict)` defines) — which is what covers
  payloads the word transform left in raw mode, and any dictionary
  whose word list does not coincide with the group's. The candidates
  never change the baseline tournament's short-circuit choices: a
  group keeps its cold or previous-group stream unless a
  dictionary-seeded stream is strictly smaller.
- **Stored only when it pays.** The dictionary is emitted only when the
  aggregate saving over the seeded groups' baseline streams exceeds the
  bytes it adds: the dictionary drop itself (a normal content-addressed
  drop, `DropId = BLAKE3(dictionary bytes)`, stored in its tournament
  representation — compressed — with `dict_id = NO_DICT` so it decodes
  standalone) plus one 34-byte version-3 prefix entry per seeded group
  (and the section header when it is the only dictionary content).
  Otherwise every group reverts to its baseline stream and the image is
  **byte-identical** to a write without a dictionary — supplying a
  dictionary can never make the image larger.
- **Content-addressed and shared.** Every image that accepted the same
  dictionary blob names the same `DropId`; readers resolve it through
  the image's own slabs, verify `BLAKE3(plaintext) == drop_id` and
  derive the same canonical prefix view before decoding the seeded
  groups (`limni verify --deep`, `limni extract`, `limni deepen` and
  vault reads all work). Compaction and vault prune count a kept
  image's version-3 prefix-source drops as referenced (#536 rules).
- **Limits.** The blob must fit the reader's default drop ceiling
  (`128 MiB` since #544 part 2, `DEFAULT_DROP_MAX_PLAINTEXT_BYTES`) — it
  is stored as one drop; a larger blob is rejected with an invalid-input
  error. A dictionary above 64 MiB (like any drop above 64 MiB) needs a
  reader with the raised ceiling; readers through 0.4.13 reject it.
  Seekable-group profiles (`max-ratio-seekable`, `archive`,
  `max-ratio-blocks`) ignore the dictionary (a SEEKABLE drop must not
  carry a `dict_id`), and profiles without solid groups have no groups
  to seed. `limni limn --from-tar` rejects the flag (the tar stream
  path has no solid groups).
- **Library entry point:**
  `limnifs_write::write_directory_with_config_and_profile_and_corpus_dictionary(root, &config, profile_name, Some(&dictionary))`.
- **Measured headroom.** On the `php` corpus the supplied dictionaries
  did not pay for themselves — see the scorecard's "Shared corpus
  dictionary — 2026-12-29 (#564)" section for the numbers (the
  dictionary's stored bytes dwarf the per-group saving the preset
  dictionary recovers on a 3.7–8.4% image).

## Timestamp resolution

```bash
LIMNIFS_TIMESTAMP_RESOLUTION=sec limni limn SRC out.lim
```

`LIMNIFS_TIMESTAMP_RESOLUTION=sec` (also `s`, `seconds`) records every
mtime truncated to whole seconds — the fidelity squashfs and most archive
formats keep — which drops the sub-second part from the metadata blob
(~6 bytes per file on the fidelity note of the scorecard). The default
(unset, `ns`, or anything unrecognized) keeps nanosecond precision. It is
an environment knob for the same reason as the memory budget: `WriteConfig`
is exhaustively constructible and a new field would break semver.
`SOURCE_DATE_EPOCH` / `source_date_epoch` pins already land on whole
seconds, so the two compose without conflict. Lossy by design.

## Reproducible imaging

Rebuilding an unchanged tree produces byte-identical image bytes when
the two top-level knobs are on — the property OCI-style write-once
registries and CI publish reruns need.

```toml
source_date_epoch = 1735689600   # seconds since the UNIX epoch
normalize_metadata = true
```

- **`source_date_epoch`** — every inode mtime is recorded as exactly
  this value (pin-to-epoch, never clamp), so checkout time cannot leak
  into the image. When the field is unset, the writer honors the
  `SOURCE_DATE_EPOCH` environment variable (the reproducible-builds
  ecosystem standard — `SOURCE_DATE_EPOCH=… limni limn …` just works);
  a set-but-malformed value is a named error, never silently ignored.
  With neither set, real host mtimes are recorded (the default).
- **`normalize_metadata`** — uid/gid become 0 and permission bits
  canonicalize: 0o755 for directories and for regular files with any
  exec bit, 0o777 for symlinks, 0o644 for other regular files.
  File-type bits are preserved; setuid/setgid/sticky are dropped.
  No-op off unix, where identity is already fixed.
The knobs govern filesystem-surveyed metadata (`write_directory*` and
`write_layer`, including the RW commit's staging walk). Stream entries
keep their caller-supplied `EntryMeta` verbatim — stream callers own
their metadata and can already pass fixed values.

## Built-in profiles

A profile selected through `limni limn --profile <name>` (and the
other `--profile` commands) records its name in the image's optional
profile-descriptor trailer section (spec §5.11) together with the
overhead layers active at write time; `limni inspect` reports it
(`profile: web (blake3, dedup, classify, verify)`). Library callers
get the same recording through the `*_with_profile` writer entry
points — `write_directory_with_config_and_profile`,
`write_layer_with_profile`, `StreamWriter::new_with_profile` — passing
the name (`Some("web")`); the name is clamped to the 64-byte wire cap
and the section carries no Merkle slot. `WriteConfig` carries no name
(adding a field would break exhaustive literals), so
`WriteConfig::from_profile` alone emits no descriptor.

| Profile | Optimizes | Notes |
|---|---|---|
| `balanced` (default) | all-round | 64 KiB average FastCDC chunks (8–256 KiB) folded into 8 MiB solid-window groups (#637): `{store, lz4, zstd}` tournament at ZSTD quality 6 (`Default` band, L6 strategy, 2 MiB window) with the 40% short-circuit off (`short_circuit_threshold: 0` — LZ4 on a group would otherwise skip the ZSTD pass), LZ4 binary chunk codec, no trained dictionaries, metadata `metadata-xform` at xz preset 1 (#680: the unified omnizip ZSTD Fast metadata floor compressed ~18% larger and pushed tiny-files balanced to 54.54%, over the 5% baseline gate; metadata-xform xz-1 restores and beats the old floor, the same metadata path `balanced-solid` uses). Measured (2026-12-30 scorecard): silesia 29.88% (within 0.15 pp of `squashfs-zstd15` 29.74%), php 11.42%, python 24.74%, linux 13.85% at ~2× the chunk-only create CPU and about half of `balanced-solid`'s. The decode unit is one 8 MiB group drop (as in `max-ratio-fast`): use `balanced-solid` for a tighter fast-tier ratio (ZSTD-19 over 8 MiB groups + `metadata-xform`, ~2× create CPU), `web` / `embedded` to keep a small chunk decode unit, and `max-ratio` for the smallest output |
| `web` | serving preset for static-site / web-asset trees | `balanced` with a smaller decode unit: 32 KiB average chunks (4–128 KiB) and 64 KiB seekable frames (`seekable_frame_bytes = 65536`); ZSTD text / LZ4 binary, no trained dictionaries, fast-tier create CPU; solid groups off (#637 — an 8 MiB group would defeat the 64 KiB decode unit) with the chunk fast encoder (ZSTD q2, 40% short-circuit) |
| `max-ratio-fast` | near-max ratio at balanced-class speed | ZSTD quality 19 over 8 MiB solid-window groups (deterministic deferred compression) |
| `max-ratio` | smallest output | cross-group warm-start (#557: each solid group after the first also competes warm-started from the previous group's plaintext via a dictionary-section v3 prefix entry; see "Cross-group warm-start"), `{xml-xform, shuffle+xz, precomp-deflate, precomp-jpeg, zstd-19}` tournament — `shuffle+xz` (0x33: byte-shuffle ahead of the tuned xz stream, `item_size` 4 for 4-byte elements and 8 for 8-byte elements chosen per group from the plaintext, #568/#634) competes for the weight bands the first codec cannot take below the short-circuit ratio — gpt2 83.34 → 77.45%, whisper-tiny 45.16 → 43.01%, resnet50 92.31 → 85.11%; text groups short-circuit before it; the precomp transforms (#562/#614: `precomp-deflate` 0x36 decodes ZIP/JAR/GZIP/PNG deflate streams to raw bytes + metadata — `PCD2` stores a zlib-level-6 parse predictor with a deviation stream, per-stream exact columnar token metadata as fallback; legacy `PCD1` payloads still decode — and `precomp-jpeg` 0x37 decodes baseline and progressive (SOF2) JPEG scans to DCT coefficient planes — both ahead of the tuned xz stream and byte-exact by verified rebuild, opaque fallback on anything they cannot reproduce) also compete for the STORE-class chunks (incompressible/compressed/media) and whole PNG/JPEG files claimed by the `raw-image` categorizer, and `precomp-*` drops stay standalone rather than folding into mixed solid groups — xz preset 5 with nice_match 64, lc 4, pb 0, greedy_match_len 64 (= nice_match) and skip_insert_stride 2, run through `xml-xform` (#568: `text-xform`'s word transform — the block's frequent `[A-Za-z0-9_]` words as two-byte codes ahead of the same xz stream — plus frequent markup-shaped `<...>` tag tokens as three-byte codes in a separate dictionary; the encoder compresses the raw, word-only and word+tag payloads and keeps the smallest, so prose, word lists and binaries pay only a 13-byte header, the word-only payload is `text-xform`'s byte for byte, and markup-heavy input gains — enwik9 21.1822 → 21.1568%, silesia 49,343,335 → 49,340,307 B, php and python byte-identical — at the cost of a third xz pass when tag tokens are present), ≤40% ratio short-circuits the zstd pass (#380/#386/#440; the precomp container transforms are exempt from the short-circuit, #614), all categorizers, 64 MiB solid-window groups with a 64 MiB xz dictionary for text-class groups (`solid_group_bytes`; chunks compressed once at group time, groups in parallel; decode unit becomes one group — silesia 23.28%, python 20.17%, linux 9.92% on regular-file bytes; a cold random 8 KiB read decodes the group, 1.1 s CPU on python; peak RSS ≈ 1 GB per core, bound it with `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` (see "Solid-group memory budget") or `RAYON_NUM_THREADS`; `solid_group_bytes` defaults to 64 MiB and may be configured up to the reader's 128 MiB default drop ceiling (drops above 64 MiB need a reader with the raised ceiling — readers ≤ 0.4.13 reject them)), metadata blob xz preset 5 compressed on a worker thread alongside the solid-group pass, no seekable containers |
| `max-ratio-ultra` | ratio-tier maximum (opt-in, slow create) | `max-ratio` with the xz step at the `-9e` class (#569): preset 9 (chain depth 48 — the deepest omnizip's tuning table exposes), `nice_match` 273, `greedy_match_len` 64, `skip_insert_stride` 1 (every skipped position enters the match finder), lc 4, pb 0, 64 MiB dictionary. Same 64 MiB solid groups, transforms and format as `max-ratio`; only the encoder works harder, so decode cost and the memory budget are unchanged. The registered `zpaq`/`glza` codecs stay out of the tournament: `glza` is O(n²) and cannot take a 64 MiB group, and the phase-2 `zpaq` model measures worse than xz on source text. The registered `brotli-lw` codec (0x38, q11, WBITS 26 = 64 MiB) is also in no built-in profile: it never beat `xml-xform` max-ratio/ultra on the measured groups and the upstream encoder produced an invalid stream on one 32 MiB group; it is opt-in only via an explicit `tournament.codecs = ["brotli-lw", ...]` entry (#640, see `docs/benchmark-scorecard.md`) |
| `balanced-solid` | fast-tier solid compression (#559) | `max-ratio-fast` (ZSTD-19 over 8 MiB solid-window groups, FastCover dictionaries) with the metadata blob through `metadata-xform` at xz preset 1 (`max-ratio`'s metadata path at its lightest preset): on php the metadata sidecar drops from 3.90 MB (zstd q3) to ~3.0 MB for the same slab bytes — fast-tier create speed with a ratio between `max-ratio-fast` and `max-ratio` |
| `max-ratio-blocks` | archive tier: bounded random reads at max-ratio size (#555, #658) | [`archive`] under its historical name: `max-ratio`'s solid groups emitted as LMSK v2 containers of per-class adaptive frames (see `archive`) |
| `archive` | archive tier: smallest output with bounded random reads (#485, #658) | `max-ratio` with each solid group emitted as an LMSK v2 container of per-class adaptive frames: **text-class** groups use `precomp-deflate-lw` (0x3A) in 4 MiB frames — a frame carrying verified deflate streams (ZIP/GZIP/PNG) gets the `precomp-deflate` (0x36) transform over `brotli-lw` (0x38, q11, WBITS 26) with its payload regions compressed as separate `brotli-lw` streams; otherwise raw `brotli-lw`; **weight-class** (`Binary`) groups use `shuffle+zstd` (0x0E, the profile's zstd-19 reaching the inner stream) in 2 MiB frames. Bounded trees (2027-01-01): python representative 615-file tree 17.9319% → 18.2035% (+0.2717 pp), python largest-files tree 32.1673% → 32.3087% (+0.1414 pp), cold 8 KiB 26.0 / 42.9 ms CPU on the measured text files; gpt2 8 MiB slice 85.6244% → 85.4409% (−0.1835 pp), 7.9 ms; gpt2 `shuffle+zstd` 77.16% aggregate across the 17 group dumps vs `max-ratio`'s `shuffle+xz` 77.45% (−0.29 pp). Frames carrying a large transformed deflate stream decode slower (77–159 ms — see `docs/benchmark-scorecard.md`). LMSK v2 commitments make ranged frame reads independently verifiable (`limni por`); an archive image needs a reader that knows LMSK v2 (limnifs-core ≥ 0.3.67) and codec 0x3A |
| `max-ratio-seekable` | archive tier with bounded random reads (#481) | `max-ratio` with `seekable_frame_bytes = 4194304` and `seekable_solid_groups = true`: each solid group is an LMSK v1 container of 4 MiB frames; the group codec is picked on a frame-sized probe (#482) so the group is never encoded monolithically first. Since #658 the probe winner is framed for every `is_seekable_codec` codec, including the `xml-xform` / `shuffle+xz` transform codecs (before #658 a xform winner fell back to an unframed group; `precomp-*` winners stay monolithic because they reject frames without a transformable stream) |
| `max-speed` | create throughput | Skip chunking, whole-file drops |
| `embedded` | tiny decode footprint for constrained readers (tebiki/tebako class) | `balanced` codec policy at low tiers (ZSTD Fastest q2 text, LZ4 binary, 40% chunk short-circuit), categorizers off (only store/lz4/zstd emitted), 16 KiB average chunks (2–64 KiB), `max_drop_size = 1048576`, 64 KiB seekable frames, no trained dictionaries, no solid groups |
| `competitive` | benchmark posture | Tournament-first |
| `max-read` / `max-write` | read / write path | Read: seekable everywhere |
| `max-write-rw` / `max-read-rw` / `balanced-rw` | RW layer variants | Staging-store tuned |

## Staged compression: write fast, deepen later

Write speed and archive ratio are decoupled. Pack with a fast profile
(LZ4 / balanced), then deepen the image in place later — at idle time,
after ingest, or before cold archival — without re-extracting the tree,
re-chunking, or changing identity.

```bash
# 1. Write fast (LZ4 drops)
limni limn ./project project.lim --profile max-speed

# 2. Deepen later: recompress every drop under max-ratio's
#    per-class policy (xz / zstd-19), in place
limni deepen project.lim --profile max-ratio

# 3. Verify — every drop still hashes to its (unchanged) DropId
limni verify project.lim --deep
limni history project.lim     # [0] build  [1] deepen
```

What deepening guarantees:

- **Identity unchanged.** A drop's `DropId` is `BLAKE3(plaintext)`;
  deepening decodes each drop, verifies that hash, recompresses the
  plaintext, and re-emits it under the same id. The metadata blob and
  every slice map are copied byte-for-byte — nothing about the tree
  changes.
- **Codec actually deepens.** Each drop's plaintext is classified and
  run through the target profile's codec policy (the same tournament
  the writer uses: `max-ratio` → `{xz, zstd-19}` with its tuned xz
  parameters, `max-ratio-fast` → zstd-19, `balanced` → zstd text /
  LZ4 binary, ...). A candidate replaces the existing representation
  only when it is **strictly smaller**; stored bytes never grow.
- **Reproducible.** The pass is deterministic: same manifest + slabs
  + profile produces byte-identical replacement slabs and manifest
  (the appended history entry uses timestamp 0). Re-deepening an
  already-deepened image emits byte-identical slabs and replaces
  nothing.
- **Valid by construction.** Replacement slabs use the writer's slab
  layout with content-derived locators (`slab-<ordinal>-<hash8>.bin`);
  the manifest's slab index and Merkle root are recomputed the same
  way `limni verify` derives them. A `deepen` entry is appended to the
  history with the source manifest root as its input and the profile
  name in its params. Trailer sections are preserved: profile
  descriptor, vault ref, delta linkage, and remapped slab hints; the
  dictionary section is kept only if a kept drop still uses it.
- **Cancel-safe.** New slab sidecars are written before the manifest
  is replaced; an interrupted deepen leaves the old image valid. The
  old slab sidecars (different content-derived names) become
  unreferenced and can be removed once the new image verifies.

When to trigger: on ingest completion, during idle windows, after a
burst of layers (deepen the merged/compacted image), or explicitly
before archival distribution. Readers never wait for deepening — they
are tier-agnostic and decode whatever representation each drop
carries. The library entry point is
`limnifs_write::deepen::deepen_image(manifest_bytes, slab_bytes, &config, Some(profile_name))`,
which returns the replacement manifest + slabs plus before/after drop,
codec, and stored-byte counts.

Deepening re-encodes plaintext slabs only; images with erasure-coding
parity sidecars (feature flag `0x0001`) or AEAD-sealed slabs are
rejected with an explicit error rather than rewritten.

## The zstd tier map

`codec_tunables.zstd.quality` maps to omnizip levels. Since omnizip
0.21.12, **every level ≥ L3 runs the optimal parser** — roughly 16×
slower at LimniFS chunk sizes for ~4% tighter output. The
`ZstdTunables` default (used by `max-speed`, `max-write`, `web`,
`embedded`, `competitive`, `max-read` and the RW profiles) therefore
sits at `quality = 2` (`Fastest`, L1/L2), the only fast tier left:

| quality | level | parser band |
|---|---|---|
| 0–2 | Fastest (L1/L2) | fast — **codec default** |
| 3–5 | Fast (L3/L4) | optimal parser |
| 6–11 | Default (L6) | optimal parser |
| 12–21 | Better (L12) | optimal parser |
| 22+ | Best (L22) | optimal parser |

Profile overrides are deliberate: `balanced` sets `quality = 6`
(`Default`) for its 8 MiB solid-window groups (#637; with no
solid groups `web` and `embedded` keep 2 and the 40% short-circuit),
`balanced-solid` / `max-ratio-fast` set 19 (`Better`), and
`max-ratio` sets 19 for the binary-band fallback. Raising a default
into the parser band is a conscious speed/ratio trade — measure with
the `createperf` canary
(`cargo run --release -p limnifs-bench -- createperf`). Each codec's
quality knob is independent (`zstd.quality` never reads brotli's
scale); a pinned test in `limnifs-core/src/codec/zstd.rs` guards the
map.

## Planning a build without writing

```bash
limni limn SRC --dry-run          # text report on stdout
limni limn SRC --dry-run --json   # machine-readable
```

`--dry-run` runs the writer's own survey walk, FastCDC chunking, seine
classification, and whole-file categorizer pass over the source tree
and prints the plan — no manifest, no sidecars, nothing written.
`--profile`, `--text-codec`, and `--chunk-size` apply as for a real
build; a second `<OUTPUT>` positional is accepted and ignored.

Reported: files/directories visited, inline files and bytes, total
input bytes, predicted unique drops (after in-tree dedup), and a
per-class tally with the codec *decision* for each class — `store`
(no compression attempted), a single codec name (tried, falling back
to store when it does not shrink the chunk), or
`tournament[lz4,zstd,brotli]` (every candidate tried, smallest wins).
Whole-file categorizer claims (e.g. the `pcm_audio` rule on `.wav`)
are listed separately with their category, files, drops, and codecs.

**Exact vs predicted.** Drop ids and counts are exact for the
configured chunker — `BLAKE3` over the chunked plaintext, the same ids
the writer dedups on (`limnifs-write::plan` has a test pinning the
plan against the written artifact's drop count). Codec decisions name
the candidates the writer will try; the tournament winner is only
known by compressing, which a dry run skips. The one approximation is
solid-window grouping (`solid_group_bytes > 0`, e.g. `max-ratio`): the
writer folds compressible chunks into group drops after
classification, so the final drop count is lower than the chunk-level
tally — the report flags this.

Library entry point: `limnifs_write::plan::plan_directory(root, &config)`
returns a `DryRunPlan`.

## Converting archives

```bash
limni convert tree.tar tree.lim
limni convert tree.tar.gz tree.lim   # or .tgz
```

`convert` detects the container by magic (extension as fallback) and
packs it through the same streaming path as `limni limn --from-tar`:
entries stage off the (mmap'd or gzip-decoded) archive and pack across
cores; nothing is materialised on disk. `--profile`, `--text-codec`,
`--chunk-size`, `--sign-key`, `--slab-uri-prefix`, and
`--manifest-only` apply as for `limn`. Requires the `tar` feature
(the release binaries ship it); without it the command still detects
formats and reports the missing feature.

`.tar.gz` / `.tgz` inputs are gzip-decoded in memory by a pure-Rust
RFC 1952 reader (`limni/src/gzip.rs`: header flags, raw inflate via
`omnizip-libdeflate`, CRC-32 and ISIZE trailer checks, concatenated
members). The decompressed tar is held in memory for the pack, so
prefer plain tar for multi-GB archives.

```bash
limni convert rootfs.squashfs rootfs.lim   # SquashFS 4.0
limni convert rootfs.dwarfs   rootfs.lim   # DwarFS 2.3–2.6 (Frozen2)
```

SquashFS and DwarFS inputs are read by pure-Rust readers
(`limni/src/squashfs.rs`, `limni/src/dwarfs.rs`) and streamed through
the same `StreamWriter`. SquashFS block compressors gzip (zlib), xz,
lz4 and zstd are supported; DwarFS section compressors none, zstd,
lzma (xz), lz4/lz4hc and brotli are supported. Paths, contents, modes,
owners, timestamps (SquashFS seconds; DwarFS at the image's time
resolution), symlinks, hard links and SquashFS xattrs are carried;
unsupported compressors, versions, malformed images, non-UTF-8 names
and device/FIFO/socket nodes are refused by name rather than dropped.
See [docs/interop.md](interop.md) for the full fidelity table and
limits.

## Composefs export

```bash
limni export-composefs image.lim out-dir
mount.composefs -o basedir=out-dir/objects out-dir/image.cfs /mnt
```

`export-composefs` is a pure-Rust composefs writer (no `mkcomposefs` on
PATH): `out-dir/image.cfs` is an EROFS metadata image in composefs
format version 1 — non-empty regular files > 64 bytes are overlayfs
metacopy entries carrying their fs-verity SHA-256 digest
(`trusted.overlay.metacopy`) and content-addressed redirect
(`trusted.overlay.redirect`, `/xx/<62 hex>`), small files are inlined —
and `out-dir/objects/xx/<62 hex>` holds the file contents, one file per
distinct digest. The output is deterministic. Objects are written mode
0644 without fs-verity enabled: the default mount does not verify them;
`-o verity` needs `fsverity enable` on the objects. See
[docs/interop.md](interop.md) for the on-disk layout and escaping
rules.

## Verifying images

```bash
limni verify image.lim          # manifest structure + report
limni verify image.lim --deep   # + every drop decompressed and
                                #   BLAKE3-checked against its
                                #   content-addressed id (one
                                #   extraction pass)
limni verify image.lim --deep --repair
                                # + heal BLAKE3-mismatching slabs
                                #   from their `.ec` parity sidecars
```

`verify --deep` is read-only by default. `--repair` is opt-in (it
mutates the image directory): when a slab's drops fail BLAKE3
verification and the image declares erasure coding (`limni limn
--ec-k/--ec-m`, which emits a `<slab>.ec` parity sidecar per slab),
it runs the same Reed-Solomon path as `limni repair`, rewrites the
slab and parity sidecars atomically (temp + rename), re-hashes the
repaired slab, and reports `repaired: N slab(s)` instead of failing.
A corrupted slab with no EC parity still fails. The pass is
idempotent; a healthy image is left untouched.
