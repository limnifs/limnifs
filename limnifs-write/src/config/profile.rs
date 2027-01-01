//! Compression profiles — predefined codec strategies for different goals.
//!
//! A [`CompressionProfile`] bundles codec selection, parameters, tournament
//! behavior, and chunking into a single named configuration. Four built-in
//! profiles cover the main use cases; users can define custom profiles via
//! TOML.
//!
//! ## Built-in profiles
//!
//! | Profile | Goal | Create speed | Ratio | vs SquashFS | vs DwarFS |
//! |---------|------|-------------|-------|------------|-----------|
//! | `max-ratio` | Smallest output | Slow | Best | Wins ratio | Ties ratio |
//! | `max-speed` | Fastest create | Match SquashFS | OK | Ties speed | Wins speed |
//! | `balanced` | Good trade-off | Medium | Good | Wins ratio | Wins speed |
//! | `competitive` | Beat both | Fast | Best-of-both | **Wins both** | **Wins both** |
//!
//! ## Usage
//!
//! ```toml
//! # Use a built-in profile
//! profile = "competitive"
//!
//! # Or define a custom profile inline
//! [profile]
//! name = "my-custom"
//! text_codec = "brotli"
//! brotli_quality = 7
//! binary_codec = "lz4"
//! chunk_avg_size = 32768
//! tournament = "none"
//! ```

#![allow(warnings)]

use serde::{Deserialize, Serialize};

use crate::config::{
    ChunkingConfig, CodecTunables, Defaults, DictionaryConfig, EncryptionConfig, TournamentConfig,
    WriteConfig,
};

/// Built-in profile names.
pub const MAX_RATIO: &str = "max-ratio";
pub const MAX_RATIO_FAST: &str = "max-ratio-fast";
pub const MAX_RATIO_SEEKABLE: &str = "max-ratio-seekable";
pub const MAX_RATIO_ULTRA: &str = "max-ratio-ultra";
pub const BALANCED_SOLID: &str = "balanced-solid";
pub const MAX_RATIO_BLOCKS: &str = "max-ratio-blocks";
pub const MAX_SPEED: &str = "max-speed";
pub const BALANCED: &str = "balanced";
pub const COMPETITIVE: &str = "competitive";
pub const MAX_READ: &str = "max-read";
pub const MAX_WRITE: &str = "max-write";
pub const MAX_WRITE_RW: &str = "max-write-rw";
pub const MAX_READ_RW: &str = "max-read-rw";
pub const BALANCED_RW: &str = "balanced-rw";
/// Roadmap named presets (#485).
pub const WEB: &str = "web";
pub const ARCHIVE: &str = "archive";
pub const EMBEDDED: &str = "embedded";

/// Select a built-in profile by name. Returns a complete [`WriteConfig`]
/// configured for that profile's strategy.
#[must_use]
pub fn select(name: &str) -> Option<WriteConfig> {
    match name {
        MAX_RATIO => Some(max_ratio()),
        MAX_RATIO_FAST => Some(max_ratio_fast()),
        MAX_RATIO_SEEKABLE => Some(max_ratio_seekable()),
        MAX_RATIO_ULTRA => Some(max_ratio_ultra()),
        BALANCED_SOLID => Some(balanced_solid()),
        MAX_RATIO_BLOCKS => Some(max_ratio_blocks()),
        MAX_SPEED => Some(max_speed()),
        BALANCED => Some(balanced()),
        COMPETITIVE => Some(competitive()),
        MAX_READ => Some(max_read()),
        MAX_WRITE => Some(max_write()),
        MAX_WRITE_RW => Some(max_write_rw()),
        MAX_READ_RW => Some(max_read_rw()),
        BALANCED_RW => Some(balanced_rw()),
        WEB => Some(web()),
        ARCHIVE => Some(archive()),
        EMBEDDED => Some(embedded()),
        _ => None,
    }
}

/// Maximum compression ratio. Tries the ratio-tier tournament per
/// chunk, picks the smallest.
///
/// - Tournament: XZ preset 5 then ZSTD L19 — xz runs first and a ≤40%
///   ratio short-circuits the zstd pass (#380); codecs that never win
///   the final pick were cut from the tournament (#355). The xz step
///   runs through `xml-xform` (#568): frequent words become the same
///   two-byte codes `text-xform` defines and frequent `<...>` XML tag
///   tokens become three-byte codes in a separate dictionary ahead of
///   the same xz stream; the encoder keeps the smallest of the raw,
///   word-only and word + tag streams (the word-only payload is
///   `text-xform`'s byte for byte).
/// - Binary: same tournament (`skip_for_binary` off)
/// - Categorizers: all enabled (FLAC, Rice++, FSST+Brotli)
/// - Chunks: 128 KB average (better tournament amortisation)
/// - Whole-file max: unlimited (categorizer claims)
/// - CSV class (#441): large numeric CSVs segment at 16 MiB instead of
///   the 4 MiB default — CXF2's columnar payload amortises the
///   per-segment header and payload-compressor starts better (taxi-csv
///   12.00% → 11.72%, beating tar+xz-6 11.98%); the cap-tight profiles
///   keep 4 MiB
/// - Solid windows (#352): eligible chunk drops regroup into 64 MiB
///   shared-window drops — long-range matching for source trees
///   (+5.2 pp on linux, +2.5 pp on php at 16 MiB; #380 raised the
///   group to 32 MiB: php 8.71→8.61%, linux 10.26→10.04%, python
///   20.83→20.62%; 64 MiB: silesia 23.357→23.252%, python
///   20.593→20.332%, linux 9.970→9.814% — every corpus beats
///   tar+xz-6, silesia included); the decode unit becomes one group
///   drop (archive tier: create ~2× slower, random file reads decode
///   the covering group)
#[must_use]
pub fn max_ratio() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "brotli".into(),
            binary_codec: "zstd".into(),
            // #380: metadata blob through xz preset 5. The blob is final
            // once solid-group slice maps are rewritten, so its
            // compression runs on a worker thread alongside the
            // solid-group pass (see apply_solid_groups) instead of
            // serially in assemble. 20.4 MB php metadata: preset 1
            // 14.94% / 0.80 s, preset 5 12.52% / 4.71 s, preset 6 12.18%
            // / 5.77 s — the level-5 pass is hidden behind the ~5 s
            // group batch and removes ~0.34 pp from php.
            // Brotli q11 is superlinear here (31–58 s on php).
            // #450: the metadata blob takes the columnar transform
            // (`metadata-xform`, 0x29) — inode fixed-prefix columns
            // (delta inode numbers, zigzag-delta timestamps with
            // `ctime == mtime` elided, deduped slice drop-ids) and
            // directory-node columns, then the same xz stream the
            // "xz" metadata codec ran. The v0.1 blob layout and
            // `metadata_hash` are unchanged (decode is byte-exact).
            metadata_codec: "metadata-xform".into(),
            metadata_quality: 5,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            // Ratio over read-cost: keep whole-file categorizer
            // claims at any size (0 = unlimited) and monolithic (a
            // container's independent frames cost 1-3%).
            max_drop_size: 0,
            seekable_drops: false,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: crate::config::defaults::all_v0_1(),
        // 128 KiB average: with per-chunk xz this measured 9.73% on the
        // php corpus versus 10.24% at 64 KiB — and faster (fewer
        // tournament passes). Dedup granularity at the archive tier
        // leans on thin manifests + vault pruning rather than chunk
        // reuse.
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 131_072,
            min_chunk_size: 8192,
            max_chunk_size: 262_144,
            // #451: adjacent chunks the classifier calls `Incompressible`
            // (random/encrypted payloads stored verbatim) coalesce into
            // ~4 MiB STORE drops. FastCDC boundaries are unchanged and
            // compressible chunks are untouched; the merge only removes
            // fixed per-drop framing (50 B record + 56 B SliceRef) from
            // a payload no codec can shrink.
            incompressible_chunk_target: 4_194_304,
        },
        tournament: TournamentConfig {
            // #355 archive create budget: the ratio-tier tournament is
            // {xz, zstd-19}. Per-chunk measurement on the php, linux
            // and gpt2 corpora (200+ KiB text chunks) showed lz4,
            // lz4-hc, brotli (omnizip in-house encoder), ppmd7 and
            // bzip2 never produce the final winner on these trees while
            // costing ~230 ms of ~475 ms per chunk — ppmd7's 256 MB
            // per-call arena allocation was also the run's dominant
            // source of kernel sys time, and omnizip-bzip2's BWT is a
            // comparison sort (O(n log^2 n)). Dropping all five costs
            // +0.31 pp (php) / +0.09 pp (linux) / 0.00 pp (gpt2) of
            // ratio.
            // #380: xz-5 runs first and a 40% short-circuit skips the
            // zstd-19 pass on ratio-solved input (source-tree groups
            // sit at 11-17%); zstd still competes on the high-entropy
            // binary bands where xz cannot reach 40%, so model-weight
            // groups keep their tournament winner.
            // #568: the xz step runs through `xml-xform` — `text-xform`'s
            // word dictionary and word codes plus a second dictionary of
            // frequent `<...>` XML tag tokens (three-byte codes), ahead of
            // the same xz stream. The encoder keeps the smallest of the
            // raw, word-only and word + tag streams. Non-markup payloads
            // (raw mode) pay only the 13-byte container header.
            // #568 (item 3): `shuffle+xz` competes for the bands the
            // first codec cannot take below the short-circuit ratio —
            // model weights: the float32 byte planes compress where the
            // interleaved stream does not. Text groups short-circuit
            // before it, so it costs nothing there.
            // #614: the precomp container transforms are exempt from the
            // 40% short-circuit: a ratio-solved general codec can hide a
            // group that embeds deflate streams (silesia mozilla: the tar
            // reads as 26% to xml-xform while precomp-deflate v2 reaches
            // 23.6%), so they are still tried; groups without deflate or
            // JPEG signatures pay only the scan (~185 ms per 64 MiB).
            // #655: PPMd7 (`ppmd`, 0x0C) is the text-corpus PPM-class
            // candidate. On the 64 MiB enwik9 group 0 it measured
            // 14,898,913 B (22.2011%) against xml-xform's 16,214,689 B
            // (24.1618%) — −1.96 pp; it loses on source code (php-00
            // 9.2633% vs 7.5091%) where the LZMA transform matches
            // better. The group tournament therefore runs it only on
            // large (>= 8 MiB) solid groups of non-binary class, after
            // `xml-xform` (ties keep xml-xform), exempt from the 40%
            // short-circuit; the chunk and seekable-frame paths skip it.
            codecs: vec![
                "xml-xform".into(),
                "ppmd".into(),
                "shuffle+xz".into(),
                "precomp-deflate".into(),
                "precomp-jpeg".into(),
                "zstd".into(),
            ],
            min_size_threshold: 256,
            skip_for_binary: false,
            short_circuit_threshold: 400,
        },
        codec_tunables: CodecTunables {
            ppmd7: crate::config::Ppmd7Tunables {
                order: 6,
                memory_budget_mb: 256,
            },
            ppmd8: crate::config::Ppmd8Tunables {
                order: 8,
                memory_budget_mb: 128,
            },
            brotli: crate::config::BrotliTunables {
                quality: 11,
                window: 24,
            },
            // The profile's documented contract is "ZSTD L19
            // tournament" — quality 19 (optimal parser) is the
            // deliberate choice here; speed belongs to other
            // profiles.
            zstd: crate::config::ZstdTunables { quality: 19 },
            lzma: crate::config::LzmaTunables {
                lc: 3,
                lp: 0,
                pb: 2,
                dict_size_mb: 64,
                use_optimal_parser: true,
            },
            bzip2: crate::config::Bzip2Tunables { block_size_kb: 900 },
            // #380: xz preset 5 with overrides: nice_match 64 (preset-6
            // ratio at preset-5 chain; chain depth 24/32/48 does not
            // change output), lc 4 and pb 0 (literal context 4, no
            // position alignment: 16 MiB linux source sample 15.458%
            // -> 15.284%, -1.1% relative).
            // #386: omnizip-lzma 0.21.135 optimal-parser knobs, retuned
            // by #440. Skipped positions insert every 2nd byte into the
            // BT4 finder (`skip_insert_stride: 2`); the greedy
            // short-circuit threshold stays at the reference 64
            // (`greedy_match_len` = nice_match). On the full python
            // corpus the 40-byte short-circuit cost +0.207 pp (20.617%
            // → 20.824%, over tar+xz-6 20.67%); at 64 only the
            // stride-2 cost remains (+0.026 pp → 20.6428%, a win).
            // Never set `greedy_match_len` above `nice_match`: 72/80
            // collapse python to 23.71% on the 0.21.135 optimal parser.
            // #454: the xz dictionary spans the full solid-group window
            // for text-class groups (the 16 MiB LZMA default capped
            // match distance at half a 32 MiB group); it follows the
            // group size to 64 MiB (2026-12-26). Probe on real 33.6 MB
            // groups (dict 16 → 32): php 7.6541% → 7.6466% (−0.0075
            // pp), python 20.5790% → 20.5455% (−0.0335), linux 19.5300%
            // → 19.3829% (−0.1471), gpt2 91.9081% → 91.8215% (−0.0866),
            // whisper-tiny 45.0232% → 45.0130% (−0.0102) — every probed
            // group improves; instructions flat-to-lower (longer matches
            // skip parser work), ~+175 MB encoder peak RSS. Weight-class
            // groups keep the LZMA default (`apply_solid_groups` zeroes
            // `xz_dict_mb`): dict 32 is content-dependent on model
            // weights (full-corpus resnet50 +0.0002 pp). The decoder
            // honours the declared block dictionary (omnizip 0.21.139,
            // #525).
            xz: crate::config::XzTunables {
                preset: 5,
                nice_match: 64,
                lc: Some(4),
                pb: Some(0),
                greedy_match_len: 64,
                skip_insert_stride: 2,
                dict_size_mb: 64,
            },
        },
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: true,
            min_class_size: 50,
            max_dict_size: 131_072,
            trainer: "frequency".into(),
        },
        mode: crate::config::ImageMode::ReadOnly,
        write_codec: "lz4".into(),
        turnover_threshold: 0,
        skip_chunking: false,
        // #380: solid-window groups (was 16 MiB; #352: 4 MiB 11.83% /
        // 16 MiB 11.42% on linux). Each group boundary pays a fresh
        // LZMA model (~0.34 pp of corpus over python's 6 groups at
        // 16 MiB) — 32 MiB: php 8.71→8.61%, linux 10.26→10.04%, python
        // 20.83→20.62% (beats tar+xz-6 20.67%). 64 MiB (2026-12-26):
        // silesia 23.3569% → 23.2517% (49,502,383 → 49,279,409 B, ahead
        // of tar+xz-6 23.3550% — the last classic corpus where
        // max-ratio only tied), python 20.5932% → 20.3317%, linux
        // 9.9702% → 9.8136%, create CPU flat within the host's ±8%
        // spread (enwik9 +16%). Cost: the decode unit is one group (a
        // cold random 8 KiB read on python 0.63 → 1.14 s CPU) and peak
        // RSS grows with the dictionary (python 1.71 → 2.1 GB; linux
        // 6.7 → 9.8 GB) — bound it with RAYON_NUM_THREADS on small
        // machines. 128 MiB groups probe further (silesia 23.2373%,
        // python 20.1742%) at 3.6 GB peak RSS for a single 100 MB
        // group encoder; since #544 part 2 the reader's default drop
        // ceiling (128 MiB) admits them by config, but the profile
        // default stays at 64.
        solid_group_bytes: 64 * 1024 * 1024,
        // #441: the CSV class gets its own segment target. CXF2's compact
        // columnar payload amortises per-segment headers and payload
        // compressor starts better at 16 MiB than 4 MiB — taxi-csv
        // 12.00% → 11.72% (beats tar+xz-6 11.98%) with ~25% less create
        // cpu, and the 16 MiB segment stays inside max-ratio's 64 MiB
        // solid-group decode unit. The cap-tight profiles keep the
        // 4 MiB default (their max_drop_size bound).
        csv_segment_bytes: 16 * 1024 * 1024,
        // #442: the PCM delta transform is tried eagerly in max-ratio
        // (the general codecs already compress the synthetic sine well:
        // brotli 12,969 B vs pcm-xform 5,044 B). Speed-tier profiles
        // keep it behind the >15% general-ratio gate: its XZ payload
        // decodes ~10× slower than the brotli/zstd whole-file winner
        // (extractperf wav-seekable CPU 1103 → 117 MB/s if eager).
        pcm_xform_eager: true,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
    }
}

/// Archive-tier ratio with bounded random reads (#481): [`max_ratio`]
/// with its solid groups emitted as LMSK containers of 4 MiB frames
/// (`seekable_frame_bytes` + `seekable_solid_groups`, #477).
///
/// Measured on the python corpus (99,829,285 B): 21.36% vs 20.59% for
/// plain `max-ratio`, random 8 KiB 0.14 s CPU vs 0.79 s, sequential
/// read of a 4.3 MB file inside a group 0.21 s vs 0.72 s. Sits between
/// `max-ratio-fast` (24.00% / 20.9 ms) and `max-ratio` (20.59% / 0.79 s);
/// reads decode one 4 MiB frame instead of a 64 MiB group.
#[must_use]
pub fn max_ratio_seekable() -> WriteConfig {
    let mut cfg = max_ratio();
    cfg.defaults.seekable_frame_bytes = Some(4 * 1024 * 1024);
    cfg.defaults.seekable_solid_groups = true;
    cfg
}

/// Archive tier preset (#485, #658): [`max_ratio`]'s smallest-output
/// policy (xz preset 5 + zstd-19 tournament, 64 MiB solid groups,
/// metadata-xform) with each solid group emitted as an LMSK container
/// of per-class adaptive frames (#658):
///
/// - **text-class** groups (`Text`/`Code`/`Sparse` majority):
///   `precomp-deflate-lw` (0x3A) frames of `seekable_frame_bytes`
///   (4 MiB). A frame carrying verified deflate streams (ZIP/GZIP/PNG)
///   gets the `precomp-deflate` transform over a `brotli-lw` inner
///   stream, matching `max-ratio`'s `precomp-deflate` group winner at
///   Brotli decode speed (#658); every other frame is a raw
///   `brotli-lw` (0x38, q11, WBITS 26) stream. Brotli's
///   metablock-local entropy coding keeps the frame-size ratio cost to
///   a fraction of xz's and its decoder is ~4× faster than LZMA, so a
///   cold 8 KiB window in a text frame costs ~20-35 ms CPU instead of
///   the 1.1 s of a 64 MiB xz group (8 MiB frames measured 46-53 ms —
///   over the 50 ms budget on some content).
/// - **weight-class** (`Binary` majority) groups: `shuffle+zstd`
///   (0x0E, the profile's zstd-19 reaching the inner stream) frames of
///   `binary_frame_bytes()` (half the frame size, 2 MiB). Byte-shuffled zstd is
///   smaller than `shuffle+xz` on weight data (measured over the 17
///   gpt2 group dumps: 77.16% vs 77.45% aggregate) and decodes at
///   >500 MB/s (a 2 MiB frame is ~4 ms CPU).
///
/// The containers are LMSK v2 (per-frame BLAKE3 commitments, #361):
/// each ranged frame decode is independently verifiable (PoR-lite
/// `limni por challenge|verify` works on archive images) and the
/// 40-byte footer entries cost < 0.01 pp at these frame sizes. An
/// archive image is therefore readable by readers that know LMSK v2
/// (limnifs-core ≥ 0.3.67); the default writer output and
/// `v1_freeze_pin` are untouched.
#[must_use]
pub fn archive() -> WriteConfig {
    let mut cfg = max_ratio();
    cfg.defaults.seekable_solid_groups = true;
    cfg.defaults.seekable_frame_bytes = Some(4 * 1024 * 1024);
    cfg.defaults.seekable_v2 = true;
    cfg
}

/// Ratio-tier maximum (#569): [`max_ratio`] with its LZMA options pushed
/// to the xz `-9e` class. Everything else — 64 MiB solid groups, 64 MiB
/// text-class dictionary, transforms, dictionaries, metadata-xform — is
/// unchanged, so the two profiles share a decode path and a memory
/// profile; only the encoder works harder.
///
/// - `preset 9` selects the deepest chain omnizip's tuning table exposes
///   (48 — the table caps there for levels 6..=9; a `-9e` depth of 512
///   would need a new public tunable, which semver forbids adding to the
///   exhaustively constructible `CodecTunables`).
/// - `nice_match 273` (the LZMA maximum) with the greedy short-circuit
///   kept at 64: the optimal parser keeps searching for long matches
///   instead of accepting a 64-byte one (#380's speed trade, undone).
/// - `skip_insert_stride 1`: every skipped position enters the BT4
///   match finder (`max-ratio` inserts every second one, +0.026 pp on
///   python by #440's measurement).
/// - `lc 4 / pb 0` and the 64 MiB dictionary as in `max-ratio`.
///
/// The registered context-mixing and grammar codecs (`zpaq`, `glza`)
/// stay out of the tournament on purpose: omnizip's `glza` builds its
/// grammar in O(n²) and cannot take a 64 MiB group, and the phase-2
/// `zpaq` model (4 models + mixer) measures worse than xz on source
/// text — neither can win a smallest-output pick, so both would only
/// cost create time. A CM-class ratio tier needs a stronger model in
/// omnizip first (see the issue). The wide-window `brotli-lw` codec
/// (`0x38`, #640) is registered but in no built-in profile either: it
/// never beat `xml-xform` on the measured groups and the upstream
/// encoder produced an invalid stream on one 32 MiB group; custom
/// configs can add it via `tournament.codecs`.
#[must_use]
pub fn max_ratio_ultra() -> WriteConfig {
    let mut cfg = max_ratio();
    cfg.codec_tunables.xz = crate::config::XzTunables {
        preset: 9,
        nice_match: 273,
        lc: Some(4),
        pb: Some(0),
        greedy_match_len: 64,
        skip_insert_stride: 1,
        dict_size_mb: 64,
    };
    cfg
}

/// Block-indexed archive tier (#555, #658): [`archive`] under its
/// historical name — `max-ratio`'s solid groups emitted as LMSK
/// containers whose frame footer is the block index: a read decodes
/// the one frame covering its range instead of the whole group, and
/// extract decodes frames in parallel. Since #658 the frames are the
/// per-class adaptive layout [`archive`] uses (`brotli-lw` 4 MiB
/// frames for text-class groups, `shuffle+zstd` 2 MiB frames for
/// weight-class groups, LMSK v2): the earlier fixed 32 MiB xz frame
/// point (`+0.25 pp` ratio, 0.41 s cold read) is superseded — no
/// frame size of the xz path met both ≤ 0.3 pp and ≤ 50 ms, while
/// the adaptive codecs do. Any frame size still decodes on every
/// LMSK v1/v2 reader (#477).
#[must_use]
pub fn max_ratio_blocks() -> WriteConfig {
    archive()
}

/// Maximum speed. Single-codec per content class, no tournament.
/// Matches SquashFS LZ4 speed on binary data.
///
/// - Text: LZ4 (instant)
/// - Binary: LZ4 (instant)
/// - Categorizers: disabled (no FLAC, no Rice++)
/// - Tournament: none (classify once, compress once)
/// - Chunks: 4 KB (maximum parallelism)
#[must_use]
pub fn max_speed() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "lz4".into(),
            binary_codec: "lz4".into(),
            // Metadata floor: the blob compresses once, so ZSTD-Fastest
            // costs microseconds over LZ4 and never leaves small trees
            // storing their whole inode table raw (tiny-files at
            // max-speed measured 136.7% on LZ4-q1 metadata).
            metadata_codec: "zstd".into(),
            metadata_quality: 3,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: vec![],
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 4096,
            min_chunk_size: 512,
            max_chunk_size: 16_384,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into()],
            min_size_threshold: 0,
            skip_for_binary: true,
            short_circuit_threshold: 500,
        },
        codec_tunables: CodecTunables {
            brotli: crate::config::BrotliTunables {
                quality: 0,
                window: 10,
            },
            ..CodecTunables::default()
        },
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: false,
            min_class_size: 0,
            max_dict_size: 0,
            trainer: "frequency".into(),
        },
        mode: crate::config::ImageMode::ReadOnly,
        write_codec: "lz4".into(),
        turnover_threshold: 0,
        skip_chunking: false,
        solid_group_bytes: 0,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
    }
}

/// Balanced profile. Good ratio + fast create for general use (#281, #637):
///
/// - Solid windows (#637): eligible chunk drops regroup into 8 MiB
///   shared-window groups (the `max-ratio-fast` / `balanced-solid`
///   group size) and compress through the group tournament — ZSTD
///   quality 6 (`Default` band, L6 strategy, 2 MiB window) with LZ4
///   competing in front. Cross-file long-range redundancy in mixed
///   trees is what 64 KiB chunks cannot see: silesia 43.96% → 29.88%
///   (within 0.15 pp of `squashfs-zstd15` 29.74%), php 19.28% →
///   11.42%, python 35.65% → 24.74%, linux 26.53% → 13.85%, at ~2×
///   the create CPU of the chunk-only profile (still ~2× faster than
///   `balanced-solid`'s ZSTD-19). The decode unit becomes one 8 MiB
///   group drop, as in `max-ratio-fast`; `web` and `embedded` keep
///   solid grouping off for their smaller decode units.
/// - Text: ZSTD quality 6 behind an LZ4 probe (#453: the trailing
///   Brotli q4 pass was removed — it only ran on chunks ZSTD did not
///   short-circuit and won 1.6 KB across the scorecard corpus for
///   2–3% of create instructions)
/// - Binary: LZ4 (fast, skips the chunk tournament); binary chunk
///   drops still join the solid group pass alongside text chunks
/// - Tournament short-circuit: off (`0`) — the 40% threshold let LZ4
///   on a solid group accept and skip ZSTD (php 11.42% → 19.52% when
///   left at 400); with solid grouping the tournament runs only on
///   groups (chunk drops ≥ 8 KiB are deferred), so every group
///   compares LZ4 against ZSTD
/// - Dictionaries: off (#453) — held-out validation rejected the
///   trained dictionary on every measured corpus (php/python/linux
///   project 88% / 77% / 49% of the 64 KiB section overhead) while
///   training + validation cost 26% / 24% / 3% of create CPU; the
///   ratio-tier profiles keep trained dictionaries
/// - Metadata: flat xz preset 1 (#680). The unified omnizip ZSTD
///   `Fast` tier that the old `zstd` q3 metadata floor now selects
///   compresses metadata ~18% larger (tiny-files balanced 46.10% →
///   54.54%, over the 5% baseline gate). Flat `xz` at preset 1
///   restores (and beats) the old metadata floor within the fast band
///   (378,580 B on the tiny-files 3.34 MB metadata blob, 42.1% image
///   ratio) while keeping the default writer's metadata codec readable
///   by older readers (0x03; columnar `metadata-xform` 0x29 is opt-in
///   only and unsupported by older readers)
/// - Chunks: 64 KB average (#384)
#[must_use]
pub fn balanced() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "zstd".into(),
            binary_codec: "lz4".into(),
            metadata_codec: "xz".into(),
            metadata_quality: 1,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: crate::config::defaults::all_v0_1(),
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 65_536,
            min_chunk_size: 8192,
            max_chunk_size: 262_144,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into(), "zstd".into()],
            min_size_threshold: 8192,
            skip_for_binary: true,
            // #637: 0 disables the 40% short-circuit. On a solid group
            // LZ4 reaches ≤40% on source trees and would skip the ZSTD
            // pass (php 11.42% with the short-circuit off vs 19.52% at
            // 400). With solid grouping, chunks ≥ 8 KiB are deferred to
            // the group pass, so the tournament is the group encoder.
            short_circuit_threshold: 0,
        },
        codec_tunables: CodecTunables {
            brotli: crate::config::BrotliTunables {
                quality: 4,
                window: 22,
            },
            // #637: quality 6 = ZSTD Default band (L6 strategy, 2 MiB
            // window) — the fast-tier solid-group level: silesia
            // 29.88% / php 11.42% / python 24.74% / linux 13.85% at
            // about half the create CPU of `balanced-solid`'s 19
            // (e.g. php 3.5 s vs 6.2 s, linux 31.7 s vs 66.8 s).
            zstd: crate::config::ZstdTunables { quality: 6 },
            ..CodecTunables::default()
        },
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: false,
            min_class_size: 0,
            max_dict_size: 0,
            trainer: "frequency".into(),
        },
        mode: crate::config::ImageMode::ReadOnly,
        write_codec: "lz4".into(),
        turnover_threshold: 0,
        skip_chunking: false,
        // #637: 8 MiB solid-window groups (same group size as
        // `max-ratio-fast` / `balanced-solid`). A 4/8/16 MiB probe
        // at quality 6 stayed within ±0.1 pp on php/python/silesia;
        // 8 MiB keeps the established fast-solid group size.
        solid_group_bytes: 8 * 1024 * 1024,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
    }
}

/// Web / static-site serving preset (#485): [`balanced`] — the fast
/// tier (ZSTD text / LZ4 binary, no trained dictionaries) — with a
/// smaller decode unit:
///
/// - Chunks: 32 KiB average, 4–128 KiB (half of `balanced`'s 64–256 KiB)
///   so a cold window on a chunked asset decodes a smaller drop
/// - Seekable frames: 64 KiB (`seekable_frame_bytes`) instead of the
///   256 KiB default, so a framed whole-file drop decodes one 64 KiB
///   frame
/// - Solid groups: off (#637) — `balanced`'s 8 MiB solid-window groups
///   would make a cold window on a chunked asset decode the whole
///   group, defeating the serving preset's smaller decode unit
/// - Chunk encoder: ZSTD quality 2 behind the LZ4 probe with the 40%
///   short-circuit (#637) — the pre-solid fast chunk tier: without
///   solid groups there is no 8 MiB window for the quality-6 group
///   setting to amortise over, so the serving preset keeps fast-tier
///   create CPU
/// - Everything else (categorizers, dictionaries, defaults) is
///   `balanced` byte-for-byte: balanced-class ratio, fast-tier
///   create CPU
#[must_use]
pub fn web() -> WriteConfig {
    let mut cfg = balanced();
    cfg.chunking.avg_chunk_size = 32 * 1024;
    cfg.chunking.min_chunk_size = 4096;
    cfg.chunking.max_chunk_size = 131_072;
    cfg.defaults.seekable_frame_bytes = Some(64 * 1024);
    // #637: `balanced` gained 8 MiB solid-window groups at ZSTD
    // quality 6 with the 40% short-circuit off; the serving preset
    // keeps its small chunk decode unit and the fast chunk encoder.
    cfg.solid_group_bytes = 0;
    cfg.codec_tunables.zstd.quality = 2;
    cfg.tournament.short_circuit_threshold = 400;
    cfg
}

/// Embedded / constrained-reader preset (#485): tiny decode footprint
/// for tebiki/tebako-class runtimes.
///
/// - Base: [`balanced`] codec policy at the low tiers — ZSTD Fastest
///   (quality 2) for text, LZ4 for binary, ZSTD q3 metadata
/// - Categorizers: disabled — only store/lz4/zstd are ever emitted (no
///   bzip2, brotli, or transform decode paths)
/// - Chunks: 16 KiB average, 2–64 KiB — the largest chunk drop is
///   64 KiB, so every chunk decode is bounded by 64 KiB
/// - Whole-file drops: capped at 1 MiB (`max_drop_size`); with
///   categorizers off the chunk path emits only ≤ 64 KiB drops, and the
///   cap bounds any whole-file drop if a categorizer is re-enabled
/// - Seekable frames: 64 KiB (`seekable_frame_bytes`) — a framed drop
///   decodes a 64 KiB frame; with the 64 KiB chunk cap no container forms
/// - Dictionaries and solid groups: off
#[must_use]
pub fn embedded() -> WriteConfig {
    let mut cfg = balanced();
    cfg.categorizers = Vec::new();
    cfg.chunking = ChunkingConfig {
        name: "fastcdc".into(),
        avg_chunk_size: 16 * 1024,
        min_chunk_size: 2048,
        max_chunk_size: 65_536,
        incompressible_chunk_target: 0,
    };
    cfg.defaults.max_drop_size = 1024 * 1024;
    cfg.defaults.seekable_frame_bytes = Some(64 * 1024);
    // #637: `balanced` gained 8 MiB solid-window groups at ZSTD
    // quality 6 with the 40% short-circuit off; the embedded preset
    // keeps the chunk path and the low-tier fast encoder so every
    // decode unit stays bounded by the 64 KiB chunk cap.
    cfg.solid_group_bytes = 0;
    cfg.codec_tunables.zstd.quality = 2;
    cfg.tournament.short_circuit_threshold = 400;
    // #680: `balanced` moved to xz metadata; the embedded preset keeps
    // the low-tier ZSTD q3 metadata floor (no xz decode path).
    cfg.defaults.metadata_codec = "zstd".into();
    cfg.defaults.metadata_quality = 3;
    cfg
}

/// Fast-tier solid compression with `max-ratio`'s metadata encoding
/// (#559): [`max_ratio_fast`] — ZSTD-19 over 8 MiB solid-window groups —
/// plus the metadata blob through `metadata-xform` at xz preset 1
/// (`max-ratio`'s metadata path at its lightest preset). On the php
/// corpus the metadata sidecar is 3.90 MB under `max-ratio-fast`'s zstd
/// q3 and ~3.0 MB under `metadata-xform` + xz-1 for the same slab bytes,
/// closing the gap to `squashfs-zstd15` (11.26% at 50 MB/s) while
/// staying in the fast tier.
#[must_use]
pub fn balanced_solid() -> WriteConfig {
    let mut cfg = max_ratio_fast();
    cfg.defaults.metadata_codec = "metadata-xform".into();
    cfg.defaults.metadata_quality = 1;
    cfg
}

/// High-ratio ladder rung between `balanced` and `max-ratio` (#281/#283):
/// ZSTD-19 over 8 MiB solid-window groups (no PPMd/LZMA pass; ~3× the
/// time of `balanced`, closing the squashfs-zstd15 ratio gap on python
/// and linux: 24.74% vs 25.00%, 13.24% vs 14.51%).
#[must_use]
pub fn max_ratio_fast() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "brotli".into(),
            binary_codec: "zstd".into(),
            metadata_codec: "brotli".into(),
            metadata_quality: 7,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: crate::config::defaults::all_v0_1(),
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 65_536,
            min_chunk_size: 8192,
            max_chunk_size: 262_144,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["zstd".into()],
            min_size_threshold: 4096,
            skip_for_binary: false,
            short_circuit_threshold: 0,
        },
        codec_tunables: CodecTunables {
            brotli: crate::config::BrotliTunables {
                quality: 7,
                window: 22,
            },
            zstd: crate::config::ZstdTunables { quality: 19 },
            ..CodecTunables::default()
        },
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: true,
            min_class_size: 100,
            max_dict_size: 65_536,
            trainer: "fastcover".into(),
        },
        mode: crate::config::ImageMode::ReadOnly,
        write_codec: "zstd".into(),
        turnover_threshold: 0,
        skip_chunking: false,
        solid_group_bytes: 8 * 1024 * 1024,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
    }
}

/// Competitive profile — ZSTD for text, LZ4 for binary, no slow Brotli
/// tournament drag (#281).
#[must_use]
pub fn competitive() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "zstd".into(),
            binary_codec: "lz4".into(),
            metadata_codec: "zstd".into(),
            metadata_quality: 3,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: crate::config::defaults::all_v0_1(),
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 8192,
            min_chunk_size: 1024,
            max_chunk_size: 65_536,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into(), "zstd".into()],
            min_size_threshold: 4096,
            skip_for_binary: true,
            short_circuit_threshold: 450,
        },
        codec_tunables: CodecTunables {
            brotli: crate::config::BrotliTunables {
                quality: 5,
                window: 22,
            },
            ..CodecTunables::default()
        },
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: false,
            min_class_size: 0,
            max_dict_size: 0,
            trainer: "frequency".into(),
        },
        mode: crate::config::ImageMode::ReadOnly,
        write_codec: "lz4".into(),
        turnover_threshold: 0,
        skip_chunking: false,
        solid_group_bytes: 0,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
    }
}

/// Maximum read profile — optimized for read-heavy workloads (write
/// once, read many). Uses codecs with the best ratio that still
/// decompresses quickly. Write cost is amortised over many reads.
///
/// - Text/Binary: ZSTD L19 (best ratio among fast-decompress codecs;
///   ZSTD decompresses at ~1500 MB/s vs Brotli's ~500 MB/s)
/// - Metadata: ZSTD L19
/// - Categorizers: enabled (FLAC, Rice++ for best ratio per file type)
/// - Chunks: 64 KB (fewer drops = fewer slab lookups during extract)
/// - Inline threshold: 8192 (more inline = fewer slab reads)
#[must_use]
pub fn max_read() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "zstd".into(),
            binary_codec: "zstd".into(),
            metadata_codec: "zstd".into(),
            metadata_quality: 11,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: crate::config::defaults::all_v0_1(),
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 65_536,
            min_chunk_size: 8192,
            max_chunk_size: 262_144,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into(), "zstd".into(), "brotli".into()],
            min_size_threshold: 256,
            skip_for_binary: false,
            short_circuit_threshold: 200,
        },
        codec_tunables: CodecTunables {
            brotli: crate::config::BrotliTunables {
                quality: 11,
                window: 22,
            },
            lzma: crate::config::LzmaTunables {
                dict_size_mb: 64,
                use_optimal_parser: true,
                ..crate::config::LzmaTunables::default()
            },
            ..CodecTunables::default()
        },
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: true,
            min_class_size: 50,
            max_dict_size: 131_072,
            trainer: "frequency".into(),
        },
        mode: crate::config::ImageMode::ReadOnly,
        write_codec: "lz4".into(),
        turnover_threshold: 0,
        skip_chunking: false,
        solid_group_bytes: 0,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
    }
}

/// Maximum write profile — optimized for write-heavy workloads where
/// write latency matters more than ratio. Uses the fastest possible
/// compression (LZ4 at ~1 GB/s) and skips all categorization/tournament
/// overhead.
///
/// - Text/Binary/Metadata: LZ4 (fastest compress AND decompress)
/// - Categorizers: disabled (zero categorization overhead)
/// - Tournament: none (classify once, compress once)
/// - Chunks: 128 KB (minimal per-chunk overhead)
#[must_use]
pub fn max_write() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "lz4".into(),
            binary_codec: "lz4".into(),
            // Metadata floor: the blob compresses once, so ZSTD-Fastest
            // costs microseconds over LZ4 and never leaves small trees
            // storing their whole inode table raw (tiny-files at
            // max-speed measured 136.7% on LZ4-q1 metadata).
            metadata_codec: "zstd".into(),
            metadata_quality: 3,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: vec![],
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 131_072,
            min_chunk_size: 16_384,
            max_chunk_size: 524_288,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into()],
            min_size_threshold: 0,
            skip_for_binary: true,
            short_circuit_threshold: 500,
        },
        codec_tunables: CodecTunables::default(),
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: false,
            min_class_size: 0,
            max_dict_size: 0,
            trainer: "frequency".into(),
        },
        mode: crate::config::ImageMode::ReadOnly,
        write_codec: "lz4".into(),
        turnover_threshold: 0,
        skip_chunking: true,
        solid_group_bytes: 0,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
    }
}

/// Maximum write profile for RW images — optimized for write-heavy
/// live filesystems where write latency per operation matters most.
///
/// - Write codec: LZ4 (instant compress, minimal write latency)
/// - Turnover codec: ZSTD L12 (re-compaction with decent ratio)
/// - Mode: CopyOnWrite (fast updates, unreferenced blocks reclaimed)
/// - Chunks: 128 KB (minimal per-chunk overhead per write)
/// - Turnover threshold: 500 updates
#[must_use]
pub fn max_write_rw() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "lz4".into(),
            binary_codec: "lz4".into(),
            // Metadata floor: the blob compresses once, so ZSTD-Fastest
            // costs microseconds over LZ4 and never leaves small trees
            // storing their whole inode table raw (tiny-files at
            // max-speed measured 136.7% on LZ4-q1 metadata).
            metadata_codec: "zstd".into(),
            metadata_quality: 3,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: vec![],
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 131_072,
            min_chunk_size: 16_384,
            max_chunk_size: 524_288,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into()],
            min_size_threshold: 0,
            skip_for_binary: true,
            short_circuit_threshold: 500,
        },
        codec_tunables: CodecTunables::default(),
        mode: crate::config::ImageMode::ReadWrite(crate::config::RWMode::CopyOnWrite),
        write_codec: "lz4".into(),
        turnover_threshold: 500,
        skip_chunking: true,
        solid_group_bytes: 0,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: false,
            min_class_size: 0,
            max_dict_size: 0,
            trainer: "frequency".into(),
        },
    }
}

/// Maximum read profile for RW images — optimized for read-heavy
/// live filesystems where read throughput and integrity matter.
///
/// - Write codec: ZSTD L6 (good ratio, decent compress speed)
/// - Turnover codec: ZSTD L19 (best ratio for compaction)
/// - Mode: UpdateInPlace (full history for audit trail)
/// - Chunks: 64 KB (fewer drops to traverse during reads)
/// - Turnover threshold: 1000 updates
#[must_use]
pub fn max_read_rw() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "zstd".into(),
            binary_codec: "zstd".into(),
            metadata_codec: "zstd".into(),
            metadata_quality: 6,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: crate::config::defaults::all_v0_1(),
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 65_536,
            min_chunk_size: 8192,
            max_chunk_size: 262_144,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into(), "zstd".into(), "brotli".into()],
            min_size_threshold: 256,
            skip_for_binary: false,
            short_circuit_threshold: 200,
        },
        codec_tunables: CodecTunables {
            brotli: crate::config::BrotliTunables {
                quality: 11,
                window: 22,
            },
            ..CodecTunables::default()
        },
        mode: crate::config::ImageMode::ReadWrite(crate::config::RWMode::UpdateInPlace),
        write_codec: "zstd".into(),
        turnover_threshold: 1000,
        skip_chunking: false,
        solid_group_bytes: 0,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: true,
            min_class_size: 50,
            max_dict_size: 131_072,
            trainer: "frequency".into(),
        },
    }
}

/// Balanced RW profile — general-purpose read-write image.
///
/// - Write codec: ZSTD L1 (fast, decent ratio per write)
/// - Turnover codec: Brotli q5 (good ratio compaction)
/// - Mode: UpdateInPlace
/// - Chunks: 16 KB
/// - Turnover threshold: 1000 updates
#[must_use]
pub fn balanced_rw() -> WriteConfig {
    WriteConfig {
        defaults: Defaults {
            text_codec: "zstd".into(),
            binary_codec: "lz4".into(),
            metadata_codec: "zstd".into(),
            metadata_quality: 3,
            metadata_externalize_threshold: crate::METADATA_EXTERNALIZE_THRESHOLD,
            shared_inline: true,
            max_drop_size: crate::config::DEFAULT_MAX_DROP_SIZE,
            seekable_drops: true,
            seekable_v2: false,
            seekable_frame_bytes: None,
            seekable_solid_groups: false,
            inline_threshold: 4096,
        },
        categorizers: crate::config::defaults::all_v0_1(),
        chunking: ChunkingConfig {
            name: "fastcdc".into(),
            avg_chunk_size: 16_384,
            min_chunk_size: 2048,
            max_chunk_size: 65_536,
            incompressible_chunk_target: 0,
        },
        tournament: TournamentConfig {
            codecs: vec!["store".into(), "lz4".into(), "zstd".into()],
            min_size_threshold: 256,
            skip_for_binary: true,
            short_circuit_threshold: 250,
        },
        codec_tunables: CodecTunables {
            brotli: crate::config::BrotliTunables {
                quality: 5,
                window: 22,
            },
            ..CodecTunables::default()
        },
        mode: crate::config::ImageMode::ReadWrite(crate::config::RWMode::UpdateInPlace),
        write_codec: "zstd".into(),
        turnover_threshold: 1000,
        skip_chunking: false,
        solid_group_bytes: 0,
        csv_segment_bytes: 0,
        pcm_xform_eager: false,
        carry_forward: false,
        slab_hints: None,
        capture_extended_metadata: false,
        ec: None,
        dms: None,
        source_date_epoch: None,
        normalize_metadata: false,
        encryption: EncryptionConfig {
            aead: "chacha20-poly1305".into(),
            key_wrap: "x25519-hkdf".into(),
        },
        dictionaries: DictionaryConfig {
            enabled: true,
            min_class_size: 100,
            max_dict_size: 65_536,
            trainer: "frequency".into(),
        },
    }
}

/// TOML-representable profile selector. Either a built-in name or
/// an inline custom profile.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum ProfileSpec {
    /// Use a built-in profile by name.
    Preset(String),
    /// Define a custom profile inline.
    Custom(CustomProfile),
}

/// User-defined profile fields. Any field not specified inherits from
/// the `balanced` profile.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Default)]
pub struct CustomProfile {
    pub name: String,
    #[serde(default = "default_text")]
    pub text_codec: String,
    #[serde(default = "default_binary")]
    pub binary_codec: String,
    #[serde(default = "default_quality")]
    pub brotli_quality: u8,
    #[serde(default)]
    pub chunk_avg_size: u32,
    #[serde(default)]
    pub skip_tournament_for_binary: bool,
    #[serde(default = "default_true")]
    pub enable_flac: bool,
    #[serde(default = "default_true")]
    pub enable_ricepp: bool,
}

fn default_text() -> String {
    "brotli".into()
}
fn default_binary() -> String {
    "lz4".into()
}
fn default_quality() -> u8 {
    5
}
fn default_true() -> bool {
    true
}

/// Resolve a [`ProfileSpec`] into a concrete [`WriteConfig`].
pub fn resolve(spec: &ProfileSpec) -> Option<WriteConfig> {
    match spec {
        ProfileSpec::Preset(name) => select(name),
        ProfileSpec::Custom(custom) => {
            let mut config = balanced();
            if !custom.text_codec.is_empty() {
                config.defaults.text_codec = custom.text_codec.clone();
            }
            if !custom.binary_codec.is_empty() {
                config.defaults.binary_codec = custom.binary_codec.clone();
            }
            if custom.brotli_quality > 0 {
                config.codec_tunables.brotli.quality = custom.brotli_quality;
            }
            if custom.chunk_avg_size > 0 {
                config.chunking.avg_chunk_size = custom.chunk_avg_size;
            }
            config.tournament.skip_for_binary = custom.skip_tournament_for_binary;
            if !custom.enable_flac {
                config.categorizers.retain(|c| c.name != "pcm_audio");
            }
            if !custom.enable_ricepp {
                config.categorizers.retain(|c| c.name != "fits");
            }
            Some(config)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtins_resolve() {
        for name in [
            MAX_RATIO,
            MAX_RATIO_FAST,
            MAX_RATIO_SEEKABLE,
            MAX_SPEED,
            BALANCED,
            COMPETITIVE,
            MAX_READ,
            MAX_WRITE,
            MAX_WRITE_RW,
            MAX_READ_RW,
            BALANCED_RW,
            WEB,
            ARCHIVE,
            EMBEDDED,
        ] {
            let config = select(name).expect("profile exists");
            config.validate().expect("validates");
        }
    }

    #[test]
    fn brotli_lw_is_opt_in_only() {
        // #640: the brotli-lw codec (0x38) is registered and usable via
        // an explicit `tournament.codecs` entry, but no built-in profile
        // includes it: it never beat xml-xform on the measured groups
        // and the upstream encoder produced an invalid stream on one
        // 32 MiB group.
        for name in [
            MAX_RATIO,
            MAX_RATIO_FAST,
            MAX_RATIO_SEEKABLE,
            MAX_RATIO_ULTRA,
            BALANCED_SOLID,
            MAX_RATIO_BLOCKS,
            MAX_SPEED,
            BALANCED,
            COMPETITIVE,
            MAX_READ,
            MAX_WRITE,
            MAX_WRITE_RW,
            MAX_READ_RW,
            BALANCED_RW,
            WEB,
            ARCHIVE,
            EMBEDDED,
        ] {
            let cfg = select(name).expect("profile exists");
            assert!(
                !cfg.tournament.codecs.iter().any(|c| c == "brotli-lw"),
                "{name} must not include brotli-lw"
            );
        }
    }

    #[test]
    fn competitive_uses_lz4_for_binary() {
        let config = competitive();
        assert_eq!(config.binary_codec_id().unwrap(), 0x01); // LZ4
    }

    #[test]
    fn competitive_uses_zstd_for_text() {
        let config = competitive();
        assert_eq!(config.text_codec_id().unwrap(), 0x02); // ZSTD
    }

    #[test]
    fn max_speed_disables_categorizers() {
        let config = max_speed();
        assert!(config.categorizers.is_empty());
    }

    #[test]
    fn max_ratio_enables_ppmd() {
        let config = max_ratio();
        assert_eq!(config.codec_tunables.ppmd7.memory_budget_mb, 256);
        // #655: the PPMd7 candidate is in the ratio tournament and
        // resolves to codec 0x0C (order 8 from the profile's ppmd8
        // order, 256 MB budget).
        assert!(config.tournament.codecs.iter().any(|c| c == "ppmd"));
        let spec = crate::tournament_spec_from_config(&config).expect("spec");
        assert!(
            spec.codec_ids.contains(&limnifs_core::codec::CODEC_PPMD),
            "max-ratio resolves ppmd to CODEC_PPMD: {:?}",
            spec.codec_ids
        );
        let tunables = config.to_core_tunables();
        assert_eq!(tunables.ppmd_order, 8);
        assert_eq!(tunables.ppmd7_budget, 256 * 1024 * 1024);
    }

    #[test]
    fn max_ratio_runs_xz_through_xml_xform() {
        // #568: the ratio tier's xz step is the word + XML tag-token
        // transform, which compresses both the token payload and the
        // plaintext and keeps the smaller — plain `xz` is no longer a
        // separate candidate. #655: `ppmd` (PPMd7, 0x0C) competes after
        // it on large solid groups.
        for name in [MAX_RATIO, MAX_RATIO_SEEKABLE, MAX_RATIO_ULTRA] {
            let cfg = select(name).expect("profile exists");
            assert_eq!(
                cfg.tournament.codecs,
                vec![
                    "xml-xform".to_string(),
                    "ppmd".to_string(),
                    "shuffle+xz".to_string(),
                    "precomp-deflate".to_string(),
                    "precomp-jpeg".to_string(),
                    "zstd".to_string()
                ],
                "{name}"
            );
        }
        let registry = max_ratio().codec_registry().expect("registry");
        assert_eq!(registry.lookup_by_name("xml-xform"), Some(0x34));
        assert_eq!(registry.lookup_by_name("ppmd"), Some(0x0C));
        // #640: brotli-lw (0x38) resolves by name for custom
        // `tournament.codecs` entries, but is in no built-in profile.
        assert_eq!(registry.lookup_by_name("brotli-lw"), Some(0x38));
        assert_eq!(registry.lookup_by_id(0x38), Some("brotli-lw"));
        assert!(!select(MAX_RATIO_ULTRA)
            .expect("profile exists")
            .tournament
            .codecs
            .iter()
            .any(|c| c == "brotli-lw"));
        // `text-xform` stays registered (images written by v0.4.5 use 0x32).
        assert_eq!(registry.lookup_by_name("text-xform"), Some(0x32));
        // The default profile is untouched.
        let default = WriteConfig::default_v0_1();
        assert!(!default
            .tournament
            .codecs
            .iter()
            .any(|c| c == "xml-xform" || c == "text-xform"));
    }

    #[test]
    fn balanced_is_the_fast_tier_profile() {
        // #453: the trailing Brotli tournament pass won 1.6 KB across
        // the whole scorecard corpus (php 628 B, python 941 B, linux
        // 0 B) for 2–3% of create instructions, and the dictionary
        // pass was rejected by held-out validation on every measured
        // corpus while costing 26% / 24% / 3% of create CPU
        // (php/python/linux). Both are off in the fast tier.
        // #637: balanced gains an 8 MiB solid window compressed at
        // ZSTD quality 6 (Default band, L6 strategy) with the
        // tournament's 40% short-circuit disabled: on a solid group
        // LZ4 reaches ≤40% and would skip the ZSTD pass (php 19.52%
        // at 400 vs 11.42% at 0). ZSTD still competes behind the LZ4
        // probe, and no Brotli pass is added.
        let config = balanced();
        assert_eq!(
            config.tournament.codecs,
            vec!["store".to_string(), "lz4".to_string(), "zstd".to_string()],
            "balanced runs lz4 then zstd with no trailing brotli pass"
        );
        assert_eq!(
            config.tournament.short_circuit_threshold, 0,
            "the 40% short-circuit would let LZ4 on a solid group skip ZSTD"
        );
        assert_eq!(
            config.solid_group_bytes,
            8 * 1024 * 1024,
            "balanced compresses 8 MiB solid-window groups"
        );
        assert_eq!(
            config.codec_tunables.zstd.quality, 6,
            "balanced's solid groups use the ZSTD Default band (L6)"
        );
        assert!(
            !config.dictionaries.enabled,
            "balanced must not pay dictionary training (never accepted on the corpus)"
        );
        // The whole-file Brotli baseline keeps its tunables.
        assert_eq!(config.codec_tunables.brotli.quality, 4);
    }

    #[test]
    fn custom_profile_inherits_balanced() {
        let spec = ProfileSpec::Custom(CustomProfile {
            name: "test".into(),
            brotli_quality: 9,
            ..CustomProfile::default()
        });
        let config = resolve(&spec).expect("resolves");
        assert_eq!(config.codec_tunables.brotli.quality, 9);
        // Inherited from balanced
        assert_eq!(config.defaults.text_codec, balanced().defaults.text_codec);
    }

    #[test]
    fn max_ratio_fast_is_selectable_and_valid() {
        let cfg = select(MAX_RATIO_FAST).expect("max-ratio-fast exists");
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.defaults.text_codec, "brotli");
        assert_eq!(cfg.codec_tunables.brotli.quality, 7);
        assert!(cfg.defaults.seekable_drops);
    }

    #[test]
    fn ratio_profiles_compete_xz() {
        // The 2026-12-14 scorecard: xz absent from the tournament was
        // the single largest source-tree ratio gap (-4..-7 pp vs
        // tar+xz-6 and dwarfs). #380: xz runs FIRST at preset 5 and a
        // 40% short-circuit skips the zstd-19 pass on source-tree
        // groups; high-entropy binary groups still get the zstd
        // comparison. #568: the xz step runs through `xml-xform`,
        // which wraps the same tunables and falls back to the raw xz
        // stream where the token form loses.
        let mr = select(MAX_RATIO).expect("max-ratio exists");
        assert_eq!(
            mr.tournament.codecs,
            vec![
                "xml-xform".to_string(),
                "ppmd".to_string(),
                "shuffle+xz".to_string(),
                "precomp-deflate".to_string(),
                "precomp-jpeg".to_string(),
                "zstd".to_string()
            ],
            "max-ratio runs xz (through xml-xform) first, the PPMd7 group candidate (#655), shuffle+xz, the precomp container transforms (#562) and zstd as the binary-band fallbacks"
        );
        assert_eq!(mr.tournament.short_circuit_threshold, 400);
        assert_eq!(mr.codec_tunables.xz.preset, 5);
        assert_eq!(
            mr.codec_tunables.xz.nice_match, 64,
            "max-ratio xz uses nice_match 64: preset-6-class ratio at preset-5 time"
        );
        assert_eq!(mr.codec_tunables.xz.lc, Some(4));
        assert_eq!(mr.codec_tunables.xz.pb, Some(0));
        assert_eq!(
            mr.codec_tunables.xz.greedy_match_len, 64,
            "max-ratio keeps the reference greedy short-circuit threshold (= nice_match): \
             the 40-byte short-circuit (#386) pushed python max-ratio over tar+xz-6 (#440)"
        );
        assert_eq!(
            mr.codec_tunables.xz.skip_insert_stride, 2,
            "max-ratio thins skip-side BT4 insertions (#386)"
        );
        // max-ratio-fast closes the zstd-15 ladder rung with a single
        // ZSTD-19 encoder over 8 MiB solid groups (#384) — no per-chunk
        // xz pass (that is max-ratio's 3× slower path).
        let mrf = select(MAX_RATIO_FAST).expect("max-ratio-fast exists");
        assert_eq!(mrf.tournament.codecs, vec!["zstd".to_string()]);
        assert_eq!(mrf.codec_tunables.zstd.quality, 19);
        assert_eq!(mrf.tournament.short_circuit_threshold, 0);
    }

    #[test]
    fn max_ratio_groups_solid_windows() {
        let mr = select(MAX_RATIO).expect("max-ratio exists");
        assert_eq!(mr.solid_group_bytes, 64 * 1024 * 1024);
        let mrf = select(MAX_RATIO_FAST).expect("max-ratio-fast exists");
        assert_eq!(mrf.solid_group_bytes, 8 * 1024 * 1024);
        // `balanced` keeps its fast-tier 8 MiB solid window (#637);
        // the remaining profiles keep solid grouping off.
        for name in [MAX_SPEED, COMPETITIVE, MAX_READ, MAX_WRITE] {
            let cfg = select(name).expect("profile exists");
            assert_eq!(
                cfg.solid_group_bytes, 0,
                "{name} must keep solid grouping off"
            );
        }
    }

    #[test]
    fn balanced_solid_is_max_ratio_fast_with_the_ratio_metadata_path() {
        // #559: the fast-solid profile keeps max-ratio-fast's ZSTD-19
        // 8 MiB solid groups and takes max-ratio's metadata encoding at
        // its lightest preset.
        let fast = max_ratio_fast();
        let solid = select(BALANCED_SOLID).expect("balanced-solid exists");
        assert_eq!(solid.solid_group_bytes, fast.solid_group_bytes);
        assert_eq!(solid.tournament.codecs, fast.tournament.codecs);
        assert_eq!(solid.codec_tunables.zstd.quality, 19);
        assert_eq!(solid.defaults.metadata_codec, "metadata-xform");
        assert_eq!(solid.defaults.metadata_quality, 1);
        solid.validate().expect("balanced-solid validates");
        // max-ratio-fast itself is untouched.
        assert_eq!(fast.defaults.metadata_codec, "brotli");
        assert_eq!(fast.defaults.metadata_quality, 7);
    }

    #[test]
    fn balanced_uses_xz_preset_one_metadata_after_the_zstd_fast_regression() {
        // #680: the unified omnizip ZSTD Fast tier (q3) compresses the
        // metadata blob ~18% larger than the old floor (tiny-files
        // balanced 46.10% → 54.54%, over the 5% baseline gate).
        // balanced takes flat xz preset 1 metadata (378,580 B on the
        // 3.34 MB blob, 42.1% image ratio) — codec 0x03, which older
        // readers already decode — while its group codec stays ZSTD 6.
        let cfg = select(BALANCED).expect("balanced exists");
        assert_eq!(cfg.defaults.metadata_codec, "xz");
        assert_eq!(cfg.defaults.metadata_quality, 1);
        assert_eq!(cfg.codec_tunables.zstd.quality, 6);
        assert_eq!(cfg.solid_group_bytes, 8 * 1024 * 1024);
        cfg.validate().expect("balanced validates");
    }

    #[test]
    fn xz_greedy_match_len_never_exceeds_nice_match() {
        // omnizip-lzma 0.21.135: greedy_match_len above nice_match
        // leaves the optimal parser's DP in a degraded regime (full
        // python corpus 23.71% at 72/80 vs 20.62% at 64) — the knob is
        // only meaningful at or below the match-length cap (#440).
        for name in [
            MAX_SPEED,
            BALANCED,
            COMPETITIVE,
            MAX_READ,
            MAX_WRITE,
            MAX_RATIO,
            MAX_RATIO_FAST,
        ] {
            let cfg = select(name).expect("profile exists");
            let xz = cfg.codec_tunables.xz;
            if xz.greedy_match_len > 0 && xz.nice_match > 0 {
                assert!(
                    xz.greedy_match_len <= xz.nice_match,
                    "{name}: greedy_match_len {} exceeds nice_match {}",
                    xz.greedy_match_len,
                    xz.nice_match
                );
            }
        }
    }

    #[test]
    fn max_ratio_uses_64mib_xz_dictionary() {
        // #454: the dictionary spans the full solid-group window
        // (64 MiB since 2026-12-26, was 32). Every other profile keeps
        // the LZMA default (0 = 16 MiB).
        let mr = select(MAX_RATIO).expect("max-ratio exists");
        assert_eq!(mr.codec_tunables.xz.dict_size_mb, 64);
        assert_eq!(mr.to_core_tunables().xz_dict_mb, 64);
        for name in [
            MAX_RATIO_FAST,
            MAX_SPEED,
            BALANCED,
            COMPETITIVE,
            MAX_READ,
            MAX_WRITE,
        ] {
            let cfg = select(name).expect("profile exists");
            assert_eq!(
                cfg.codec_tunables.xz.dict_size_mb, 0,
                "{name} keeps the 16 MiB default"
            );
            assert_eq!(cfg.to_core_tunables().xz_dict_mb, 0);
        }
    }

    #[test]
    fn max_ratio_ultra_is_max_ratio_with_9e_class_lzma() {
        // #569: the ultra profile differs from max-ratio in the xz
        // tunables only — same groups, transforms, dictionary and format.
        let mr = max_ratio();
        let ultra = select(MAX_RATIO_ULTRA).expect("max-ratio-ultra exists");
        let xz = ultra.codec_tunables.xz.clone();
        assert_eq!(
            xz.preset, 9,
            "preset 9: the deepest chain the tuning table exposes"
        );
        assert_eq!(xz.nice_match, 273, "the LZMA maximum nice_match");
        assert_eq!(
            xz.skip_insert_stride, 1,
            "every skipped position enters the match finder"
        );
        assert_eq!(
            xz.greedy_match_len, 64,
            "the greedy short-circuit stays at max-ratio's 64"
        );
        assert_eq!((xz.lc, xz.pb), (Some(4), Some(0)));
        assert_eq!(
            xz.dict_size_mb, 64,
            "the 64 MiB text-class dictionary stays"
        );
        let core = ultra.to_core_tunables();
        assert_eq!(core.xz_level, 9);
        assert_eq!(core.xz_nice_match, 273);
        assert_eq!(core.xz_skip_insert_stride, 1);
        assert_eq!(
            ultra.tournament.codecs, mr.tournament.codecs,
            "same tournament (brotli-lw is opt-in only, #640)"
        );
        assert!(
            !ultra.tournament.codecs.iter().any(|c| c == "brotli-lw"),
            "max-ratio-ultra stays unchanged from main"
        );
        assert_eq!(
            ultra.solid_group_bytes, mr.solid_group_bytes,
            "same solid groups"
        );
        ultra.validate().expect("max-ratio-ultra validates");
        // max-ratio itself is untouched.
        assert_eq!(mr.codec_tunables.xz.preset, 5);
        assert_eq!(mr.codec_tunables.xz.nice_match, 64);
        assert_eq!(mr.codec_tunables.xz.skip_insert_stride, 2);
    }

    #[test]
    fn max_ratio_blocks_is_the_adaptive_archive_layout() {
        // #555/#658: max-ratio-blocks is `archive` under its historical
        // name — same encoder settings as max-ratio, with each solid
        // group an LMSK v2 container of per-class adaptive frames.
        let mr = max_ratio();
        let blocks = select(MAX_RATIO_BLOCKS).expect("max-ratio-blocks exists");
        let archive = select(ARCHIVE).expect("archive exists");
        assert_eq!(blocks, archive);
        assert_eq!(blocks.defaults.seekable_frame_bytes, Some(4 * 1024 * 1024));
        assert!(blocks.defaults.seekable_solid_groups);
        let blocks_policy = blocks.defaults.seekable_policy();
        assert!(blocks_policy.adaptive_groups());
        assert_eq!(blocks_policy.binary_frame_bytes(), 2 * 1024 * 1024);
        assert!(blocks.defaults.seekable_v2);
        assert_eq!(blocks.codec_tunables.xz.clone(), mr.codec_tunables.xz);
        assert_eq!(blocks.solid_group_bytes, mr.solid_group_bytes);
        assert_eq!(blocks.tournament.codecs, mr.tournament.codecs);
        blocks.validate().expect("max-ratio-blocks validates");
        // max-ratio keeps unseekable groups at the 256 KiB frame default.
        assert!(!mr.defaults.seekable_solid_groups);
        assert_eq!(mr.defaults.seekable_frame_bytes, None);
        assert!(!mr.defaults.seekable_policy().adaptive_groups());
    }

    #[test]
    fn max_ratio_raises_csv_segment_target() {
        // #441: the CSV class segments at 16 MiB in max-ratio (its
        // decode unit is already 64 MiB solid groups); the cap-tight
        // profiles keep the 4 MiB built-in default (0 = default).
        let mr = select(MAX_RATIO).expect("max-ratio exists");
        assert_eq!(mr.csv_segment_bytes, 16 * 1024 * 1024);
        assert_eq!(mr.csv_segment_target(), 16 * 1024 * 1024);
        for name in [
            MAX_RATIO_FAST,
            MAX_SPEED,
            BALANCED,
            COMPETITIVE,
            MAX_READ,
            MAX_WRITE,
        ] {
            let cfg = select(name).expect("profile exists");
            assert_eq!(cfg.csv_segment_bytes, 0, "{name} keeps the default target");
            assert_eq!(cfg.csv_segment_target(), crate::SEGMENTED_CSV_TARGET);
        }
    }

    #[test]
    fn max_ratio_eagerly_tries_pcm_xform() {
        // #442: max-ratio takes the pcm-xform ratio win on smooth PCM
        // regardless of the general-codec ratio; the other profiles
        // keep the >15% general-ratio gate (fast general decode).
        let mr = select(MAX_RATIO).expect("max-ratio exists");
        assert!(mr.pcm_xform_eager);
        for name in [
            MAX_RATIO_FAST,
            MAX_SPEED,
            BALANCED,
            COMPETITIVE,
            MAX_READ,
            MAX_WRITE,
        ] {
            let cfg = select(name).expect("profile exists");
            assert!(!cfg.pcm_xform_eager, "{name} keeps the general-ratio gate");
        }
    }

    #[test]
    fn max_ratio_seekable_is_framed_max_ratio() {
        // #481: the framed archive tier is max-ratio with 4 MiB seekable
        // solid groups; everything else is max-ratio byte-for-byte.
        let base = select(MAX_RATIO).expect("max-ratio exists");
        let framed = select(MAX_RATIO_SEEKABLE).expect("max-ratio-seekable exists");
        assert_eq!(
            framed.defaults.seekable_policy(),
            crate::config::SeekablePolicy {
                drops: false,
                v2: false,
                frame_bytes: 4 * 1024 * 1024,
                solid_groups: true,
            }
        );
        let mut stripped = framed.clone();
        stripped.defaults.seekable_frame_bytes = base.defaults.seekable_frame_bytes;
        stripped.defaults.seekable_solid_groups = base.defaults.seekable_solid_groups;
        assert_eq!(stripped, base, "only the two seekable knobs differ");
    }

    #[test]
    fn web_is_balanced_with_64kib_frames() {
        // #485: the serving preset is `balanced` with a smaller decode
        // unit — 32 KiB average chunks (4–128 KiB) and 64 KiB seekable
        // frames (4× smaller than the 256 KiB default). Everything else
        // is `balanced` byte-for-byte, so the ratio class and create
        // CPU stay at the fast tier.
        let base = select(BALANCED).expect("balanced exists");
        let web = select(WEB).expect("web exists");
        assert_eq!(
            web.defaults.seekable_policy(),
            crate::config::SeekablePolicy {
                drops: true,
                v2: false,
                frame_bytes: 64 * 1024,
                solid_groups: false,
            }
        );
        assert_eq!(web.chunking.avg_chunk_size, 32 * 1024);
        assert_eq!(web.chunking.min_chunk_size, 4096);
        assert_eq!(web.chunking.max_chunk_size, 131_072);
        assert_eq!(
            web.solid_group_bytes, 0,
            "web keeps solid grouping off: an 8 MiB group would defeat the 64 KiB decode unit"
        );
        assert_eq!(
            web.codec_tunables.zstd.quality, 2,
            "web keeps the fast chunk encoder without solid groups"
        );
        assert_eq!(
            web.tournament.short_circuit_threshold, 400,
            "web keeps the 40% chunk short-circuit"
        );
        let mut stripped = web.clone();
        stripped.defaults.seekable_frame_bytes = base.defaults.seekable_frame_bytes;
        stripped.chunking = base.chunking.clone();
        stripped.solid_group_bytes = base.solid_group_bytes;
        stripped.codec_tunables.zstd.quality = base.codec_tunables.zstd.quality;
        stripped.tournament.short_circuit_threshold = base.tournament.short_circuit_threshold;
        assert_eq!(
            stripped, base,
            "only the frame-size, chunk-size, solid-group and chunk-encoder knobs differ from balanced"
        );
    }

    #[test]
    fn archive_is_adaptive_framed_max_ratio() {
        // #658: the archive tier is max-ratio with per-class adaptive
        // LMSK v2 solid-group frames — only the seekable knobs differ
        // from max-ratio.
        let base = select(MAX_RATIO).expect("max-ratio exists");
        let archive = select(ARCHIVE).expect("archive exists");
        assert_eq!(
            archive.defaults.seekable_policy(),
            crate::config::SeekablePolicy {
                drops: false,
                v2: true,
                frame_bytes: 4 * 1024 * 1024,
                solid_groups: true,
            }
        );
        let mut stripped = archive.clone();
        stripped.defaults.seekable_frame_bytes = base.defaults.seekable_frame_bytes;
        stripped.defaults.seekable_solid_groups = base.defaults.seekable_solid_groups;
        stripped.defaults.seekable_v2 = base.defaults.seekable_v2;
        assert_eq!(stripped, base, "only the seekable knobs differ");
    }

    #[test]
    fn embedded_is_a_tiny_decode_footprint() {
        // #485: small drops/frames, LZ4/zstd low tiers, no dictionaries,
        // bounded whole-drop memory.
        let cfg = select(EMBEDDED).expect("embedded exists");
        assert_eq!(cfg.chunking.avg_chunk_size, 16 * 1024);
        assert_eq!(cfg.chunking.min_chunk_size, 2048);
        assert_eq!(cfg.chunking.max_chunk_size, 65_536);
        assert_eq!(cfg.chunking.incompressible_chunk_target, 0);
        assert_eq!(cfg.defaults.max_drop_size, 1024 * 1024);
        assert_eq!(cfg.defaults.seekable_frame_bytes, Some(64 * 1024));
        assert_eq!(cfg.defaults.seekable_policy().frame_bytes, 64 * 1024);
        assert!(!cfg.defaults.seekable_v2);
        assert_eq!(cfg.defaults.text_codec, "zstd");
        assert_eq!(cfg.defaults.binary_codec, "lz4");
        assert_eq!(cfg.defaults.metadata_codec, "zstd");
        assert_eq!(cfg.codec_tunables.zstd.quality, 2, "ZSTD Fastest tier");
        assert_eq!(
            cfg.tournament.short_circuit_threshold, 400,
            "embedded keeps the chunk fast-tier short-circuit (no solid groups)"
        );
        assert_eq!(
            cfg.tournament.codecs,
            vec!["store".to_string(), "lz4".to_string(), "zstd".to_string()],
            "only low-tier codecs, no brotli/xz excursions"
        );
        assert!(cfg.categorizers.is_empty(), "no categorizer decode paths");
        assert!(!cfg.dictionaries.enabled, "no trained dictionaries");
        assert_eq!(cfg.dictionaries.max_dict_size, 0);
        assert_eq!(cfg.solid_group_bytes, 0);
        assert_eq!(cfg.csv_segment_bytes, 0);
        assert!(!cfg.pcm_xform_eager);
    }
}
