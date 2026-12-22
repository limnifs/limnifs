# Configuration reference

LimniFS's tuning surface lives in `WriteConfig`. Two ways to reach it:

- **CLI** — `limni limn --profile <name>` selects one of nine built-in
  profiles, with `--text-codec` and `--chunk-size` overrides.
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

| Profile | Optimizes | Notes |
|---|---|---|
| `balanced` (default) | all-round | The v0.1 defaults; 64 KiB average chunks |
| `max-ratio-fast` | near-max ratio at balanced-class speed | ZSTD quality 19 over 8 MiB solid-window groups (deterministic deferred compression) |
| `max-ratio` | smallest output | `{xz, zstd-19}` tournament — xz preset 5 with nice_match 64, lc 4, pb 0, greedy_match_len 64 (= nice_match) and skip_insert_stride 2 first, ≤40% ratio short-circuits the zstd pass (#380/#386/#440), all categorizers, 32 MiB solid-window groups (`solid_group_bytes`; chunks compressed once at group time, groups in parallel; decode unit becomes one group), metadata blob xz preset 5 compressed on a worker thread alongside the solid-group pass, no seekable containers |
| `max-speed` | create throughput | Skip chunking, whole-file drops |
| `competitive` | benchmark posture | Tournament-first |
| `max-read` / `max-write` | read / write path | Read: seekable everywhere |
| `max-write-rw` / `max-read-rw` / `balanced-rw` | RW layer variants | Staging-store tuned |

## The zstd tier map

`codec_tunables.zstd.quality` maps to omnizip levels. Since omnizip
0.21.12, **every level ≥ L3 runs the optimal parser** — roughly 16×
slower at LimniFS chunk sizes for ~4% tighter output. The default
therefore sits at `quality = 2` (`Fastest`, L1/L2), the only fast
tier left:

| quality | level | parser band |
|---|---|---|
| 0–2 | Fastest (L1/L2) | fast — **default** |
| 3–5 | Fast (L3/L4) | optimal parser |
| 6–11 | Default (L6) | optimal parser |
| 12–21 | Better (L12) | optimal parser |
| 22+ | Best (L22) | optimal parser |

Raising the default into the parser band is a conscious speed/ratio
trade — measure with the `createperf` canary
(`cargo run --release -p limnifs-bench -- createperf`). The
`max-ratio` profile sets 19 deliberately. Each codec's quality knob
is independent (`zstd.quality` never reads brotli's scale); a pinned
test in `limnifs-core/src/codec/zstd.rs` guards the map.

## Verifying images

```bash
limni verify image.lim          # manifest structure + report
limni verify image.lim --deep   # + every drop decompressed and
                                #   BLAKE3-checked against its
                                #   content-addressed id (one
                                #   extraction pass)
```
