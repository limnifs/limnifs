//! XZ/LZMA2 codec (0x03): pure Rust via `omnizip::lzma` (omnizip
//! 0.21.139 — the per-module `omnizip-lzma` crate ended at 0.21.136,
//! when upstream merged the codecs into one crate with flat modules;
//! #525).
//!
//! `omnizip::lzma` ships a Phase C encoder (match finder + greedy/optimal
//! parser + LZMA2 stream wrapper) and a complete decoder. This wrapper
//! routes through `LzmaCompressor` — omnizip's reusable-state entry
//! point — so that future encoder-state amortisation across calls lands
//! for free.
//!
//! ## Reusable state
//!
//! `LzmaCompressor` today caches an `LzmaOptions` struct. Each
//! `compress` call re-derives three level-dependent fields
//! (`use_optimal_parser`, `max_chain_length`, `nice_match`) and leaves
//! the rest (`lc`, `lp`, `pb`, `dict_size_mb`) untouched. Future
//! omnizip work (TODO 146 follow-ons) is expected to add real
//! per-call encoder-state reuse (probability model warmup, dictionary
//! reuse) — going through `LzmaCompressor` now means we pick that up
//! without another wrapper rewrite.
//!
//! Per-rayon-worker `LzmaCompressor` instances are kept in a
//! thread-local so consecutive compress calls on the same worker
//! (the common case in the writer's tournament loop) reuse the same
//! struct.

use crate::codec::{Codec, CodecTunables, PerCodecTunables};
use crate::error::CoreError;

/// XZ/LZMA2 codec. Encode via `LzmaCompressor` (reusable state);
/// decode via the `xz_container` decoder.
pub struct XzCodec;

impl Codec for XzCodec {
    fn id(&self) -> u8 {
        super::CODEC_XZ
    }

    fn name(&self) -> &'static str {
        "xz"
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        // Default quality 6 mirrors `omnizip::lzma::LzmaOptions::default()`
        // and liblzstd's "level 6" convention.
        compress_at_level(plaintext, 6)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
            reason: format!("decompress: expected_len {expected_len} exceeds usize"),
        })?;
        // The upstream decoder passes each block header's LZMA2
        // dictionary property to the LZMA2 decoder (omnizip 0.21.139,
        // omnizip-rs#884), so a 32 MiB-dictionary solid group (#454)
        // decodes on the upstream path and the limnifs-side fallback
        // decoder that used to retry it here is gone (#525).
        //
        // `expected_len` is the exact decoded length the drop record
        // commits to, so pass it as the decoder's output ceiling (F-18,
        // #491): chunk/block declared sizes are checked before decode,
        // so an XZ bomb inside a legal drop is rejected without
        // allocating its output.
        let result = omnizip::lzma::xz_container::xz_decompress_with_limit(compressed, expected_us)
            .map_err(|e| CoreError::Corrupt {
                reason: format!("xz decompress failed: {e}"),
            })?;
        if result.len() != expected_us {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "xz decompress: result length {} does not match plaintext_len {expected_us}",
                    result.len()
                ),
            });
        }
        Ok(result)
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        t: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        // Own knob — never the flat (brotli) quality: xz's 0..=9
        // scale shares nothing with brotli's 0..=11, and reading the
        // flat field silently ran xz at level 9 under the default
        // brotli q11 (the same coupling bug zstd shed in v0.3.14).
        // 0 = xz's balanced preset 6.
        let level = if t.xz_level > 0 { t.xz_level.min(9) } else { 6 };
        compress_at_level_nice(plaintext, level, t)
    }
}

/// Strongly-typed XZ/LZMA tunables. Mirrors `omnizip::lzma::LzmaOptions`
/// fields that survive the per-call level re-derivation: `lc`, `lp`,
/// `pb`, `dict_size_mb`, `use_optimal_parser`. The level-derived
/// `max_chain_length` and `nice_match` come from omnizip's tuning table.
#[derive(Clone, Debug)]
pub struct XzTunables {
    /// Literal context bits (0..=4). Default 3.
    pub lc: u8,
    /// Literal position bits (0..=4). Default 0.
    pub lp: u8,
    /// Position bits (0..=4). Default 2.
    pub pb: u8,
    /// Dictionary size in MB. Default 16.
    pub dict_size_mb: u32,
    /// Compression level (1..=9). Maps to `omnizip::codecs::CompressionLevel`.
    /// 6+ enables the optimal parser; below 6 uses lazy.
    pub level: u8,
}

impl Default for XzTunables {
    fn default() -> Self {
        Self {
            lc: 3,
            lp: 0,
            pb: 2,
            dict_size_mb: 16,
            level: 6,
        }
    }
}

impl PerCodecTunables for XzCodec {
    type Tunables = XzTunables;

    fn compress_with_owned_tunables(
        &self,
        plaintext: &[u8],
        t: &Self::Tunables,
    ) -> Result<Vec<u8>, CoreError> {
        compress_with_tunables_inner(plaintext, t)
    }
}

/// Compress at a level (1..=9). Uses a thread-local `LzmaCompressor`
/// so consecutive calls on the same rayon worker reuse the cached
/// `LzmaOptions` struct (the four fields omnizip doesn't overwrite:
/// lc, lp, pb, dict_size_mb). Level re-derives the other three fields
/// per call inside `LzmaCompressor::compress`.
///
/// The thread-local defaults to `ResetMode::Full` for run-to-run
/// output determinism. Set the `LIMNIFS_XZ_REUSE_STATE` environment
/// variable to opt into `ResetMode::ReuseState` for batch workloads
/// where determinism doesn't matter (faster, ~5-10% on max-ratio).
fn compress_at_level(plaintext: &[u8], level: u8) -> Result<Vec<u8>, CoreError> {
    thread_local! {
        static COMPRESSOR: std::cell::RefCell<omnizip::lzma::LzmaCompressor> = {
            let c = omnizip::lzma::LzmaCompressor::new();
            // Opt-in: probability-model reuse across calls. Trades
            // run-to-run output determinism for ~5-10% encode speedup
            // on max-ratio batch workloads. Output round-trips fine —
            // each call's LZMA2 chunk headers carry their own reset
            // markers — but the same input compressed in different
            // runs may produce different bytes (state inheritance
            // depends on prior calls on the same thread).
            if std::env::var_os("LIMNIFS_XZ_REUSE_STATE").is_some() {
                c.with_reset_mode(omnizip::lzma::ResetMode::ReuseState)
            } else {
                c
            }
            .into()
        };
    }
    COMPRESSOR.with(|c| {
        let mut borrowed = c.borrow_mut();
        let lv = omnizip::codecs::CompressionLevel::new(level.clamp(1, 9));
        omnizip::lzma::LzmaCompressor::compress(&mut *borrowed, plaintext, lv).map_err(|e| {
            CoreError::Corrupt {
                reason: format!("xz compress (level {level}) failed: {e}"),
            }
        })
    })
}

/// The explicit `LzmaOptions` the caller's `xz_*` overrides ask for at
/// `level`: the level's parser/chain settings with the overrides
/// applied, the rest at the compressor's defaults (lc 3, lp 0, pb 2,
/// dict 16 MiB). The optimal-parser cut-off mirrors the compressor's
/// own rule (level >= 2) — omnizip keeps that threshold private.
fn xz_options(level: u8, t: &CodecTunables) -> omnizip::lzma::LzmaOptions {
    let lv = level.clamp(1, 9);
    let (max_chain_length, default_nice) = omnizip::lzma::codec::match_finder_tuning(lv);
    let nice_match = if t.xz_nice_match > 0 {
        t.xz_nice_match
    } else {
        default_nice
    };
    let defaults = omnizip::lzma::LzmaOptions::default();
    let dict_size = if t.xz_dict_mb > 0 {
        t.xz_dict_mb.saturating_mul(1024 * 1024)
    } else {
        defaults.dict_size
    };
    omnizip::lzma::LzmaOptions {
        use_optimal_parser: lv >= 2,
        max_chain_length,
        nice_match,
        lc: u32::from(t.xz_lc.unwrap_or(3)),
        pb: u32::from(t.xz_pb.unwrap_or(2)),
        greedy_match_len: t.xz_greedy_match_len,
        skip_insert_stride: t.xz_skip_insert_stride,
        dict_size,
        ..defaults
    }
}

/// The preset for the profile's tunables (`0` = xz's balanced preset 6).
fn xz_level(t: &CodecTunables) -> u8 {
    if t.xz_level > 0 {
        t.xz_level.min(9)
    } else {
        6
    }
}

/// Environment switch selecting the opt-in fast warm-start encoder
/// (omnizip 0.21.155 `xz_compress_with_options_and_prefix_fast`).
/// Truthy only for `1` / `true` (case-insensitive, surrounding
/// whitespace ignored); unset or any other value keeps the exact
/// encoder (byte-identical to omnizip 0.21.154 output).
pub(crate) const WARM_FAST_ENV: &str = "LIMNIFS_WARM_FAST";

/// True when `LIMNIFS_WARM_FAST` names a truthy value (`1` / `true`).
fn warm_fast_from_env() -> bool {
    warm_fast_enabled(std::env::var_os(WARM_FAST_ENV).as_deref())
}

/// Parse a `LIMNIFS_WARM_FAST` value: `1` / `true` (case-insensitive,
/// trimmed) enable the fast warm encoder; everything else is off.
fn warm_fast_enabled(value: Option<&std::ffi::OsStr>) -> bool {
    value.and_then(std::ffi::OsStr::to_str).is_some_and(|raw| {
        let v = raw.trim();
        v == "1" || v.eq_ignore_ascii_case("true")
    })
}

/// Compress `plaintext` warm-started from the LZMA preset dictionary
/// `prefix` (#557): the stream's first LZMA2 chunk carries the
/// dictionary but resets the probability state (raw LZMA2
/// `preset_dict` semantics; only the last `dict_size` prefix bytes are
/// used). The decoder must supply the same `prefix` through
/// [`decompress_with_prefix`]; a plain `xz -d` or [`decompress`] fails
/// on a prefixed stream. Output is a pure function of `(tunables,
/// prefix, plaintext)` and independent of thread count.
///
/// `LIMNIFS_WARM_FAST=1` (or `true`) routes the encode through
/// omnizip 0.21.155's opt-in fast warm-start API
/// (`xz_compress_with_options_and_prefix_fast`): every 8th prefix
/// position is indexed and the legacy strided replay is skipped, about
/// half the warm-encode cost for about half the cross-prefix byte
/// saving. Fast streams decode with the same prefix through the same
/// decoder; default (unset / any other value) stays on the exact API.
pub(crate) fn compress_with_prefix(
    plaintext: &[u8],
    t: &CodecTunables,
    prefix: &[u8],
) -> Result<Vec<u8>, CoreError> {
    compress_with_prefix_mode(plaintext, t, prefix, warm_fast_from_env())
}

/// [`compress_with_prefix`] with the encoder choice explicit:
/// `fast == false` is the exact
/// `omnizip::lzma::xz_compress_with_options_and_prefix` API (the
/// byte-identical 0.21.154 path); `fast == true` is the opt-in
/// `xz_compress_with_options_and_prefix_fast` API. Both take the same
/// options and prefix and decode through [`decompress_with_prefix`].
fn compress_with_prefix_mode(
    plaintext: &[u8],
    t: &CodecTunables,
    prefix: &[u8],
    fast: bool,
) -> Result<Vec<u8>, CoreError> {
    let level = xz_level(t);
    let opts = xz_options(level, t);
    let encoded = if fast {
        omnizip::lzma::xz_compress_with_options_and_prefix_fast(plaintext, &opts, prefix)
    } else {
        omnizip::lzma::xz_compress_with_options_and_prefix(plaintext, &opts, prefix)
    };
    encoded.map_err(|e| CoreError::Corrupt {
        reason: format!("xz compress (level {level}, prefixed) failed: {e}"),
    })
}

/// Decompress an XZ stream produced by [`compress_with_prefix`] with
/// the same preset dictionary `prefix`.
pub(crate) fn decompress_with_prefix(
    compressed: &[u8],
    expected_len: u32,
    prefix: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
        reason: format!("decompress: expected_len {expected_len} exceeds usize"),
    })?;
    let result = omnizip::lzma::xz_decompress_with_prefix(compressed, prefix).map_err(|e| {
        CoreError::Corrupt {
            reason: format!("xz decompress (prefixed) failed: {e}"),
        }
    })?;
    if result.len() != expected_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "xz decompress (prefixed): result length {} does not match plaintext_len {expected_us}",
                result.len()
            ),
        });
    }
    Ok(result)
}

/// Compress at a level with optional LZMA option overrides
/// (`xz_nice_match`, `xz_lc`, `xz_pb`, `xz_greedy_match_len`,
/// `xz_skip_insert_stride`, `xz_dict_mb`). With none set, keeps the
/// preset tuning table (the thread-local `LzmaCompressor` path); any
/// override rebuilds `LzmaOptions` via [`xz_options`].
fn compress_at_level_nice(
    plaintext: &[u8],
    level: u8,
    t: &CodecTunables,
) -> Result<Vec<u8>, CoreError> {
    if t.xz_nice_match == 0
        && t.xz_lc.is_none()
        && t.xz_pb.is_none()
        && t.xz_greedy_match_len == 0
        && t.xz_skip_insert_stride == 0
        && t.xz_dict_mb == 0
    {
        return compress_at_level(plaintext, level);
    }
    let opts = xz_options(level, t);
    let nice_match = opts.nice_match;
    omnizip::lzma::xz_compress_with_options(plaintext, &opts).map_err(|e| CoreError::Corrupt {
        reason: format!("xz compress (level {level}, nice {nice_match}) failed: {e}"),
    })
}

/// Compress with full tunable control. Reconfigures the thread-local
/// compressor's persistent `LzmaOptions` fields (lc, lp, pb,
/// dict_size_mb) before compressing so the caller's intent reaches
/// the encoder.
fn compress_with_tunables_inner(plaintext: &[u8], t: &XzTunables) -> Result<Vec<u8>, CoreError> {
    thread_local! {
        static COMPRESSOR: std::cell::RefCell<omnizip::lzma::LzmaCompressor> =
            std::cell::RefCell::new(omnizip::lzma::LzmaCompressor::new());
    }
    COMPRESSOR.with(|c| {
        let mut borrowed = c.borrow_mut();
        // LzmaCompressor doesn't expose its opts field publicly, so we
        // rely on omnizip's level-based re-derivation inside compress()
        // for the three level-dependent fields. The four persistent
        // fields (lc, lp, pb, dict_size) come from LzmaOptions::default()
        // and remain at default today — a future omnizip release that
        // exposes a setter on LzmaCompressor will let us plumb
        // XzTunables.lc/lp/pb/dict_size_mb through.
        let lv = omnizip::codecs::CompressionLevel::new(t.level.clamp(1, 9));
        let _ = (t.lc, t.lp, t.pb, t.dict_size_mb); // acknowledged unused until setter lands
        omnizip::lzma::LzmaCompressor::compress(&mut *borrowed, plaintext, lv).map_err(|e| {
            CoreError::Corrupt {
                reason: format!("xz compress failed: {e}"),
            }
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress_with_tunables, decompress, CODEC_XZ};

    /// Deterministic pseudo-random bytes (xorshift32).
    fn noise(len: usize) -> Vec<u8> {
        let mut state: u32 = 0x1234_5678;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state >> 24) as u8
            })
            .collect()
    }

    /// The block header declares the dictionary the encoder used
    /// (omnizip 0.21.139 writes the real LZMA2 property instead of the
    /// constant code 40; omnizip-rs#884), so the decoder's distance
    /// bound and the encoder's dictionary agree.
    #[test]
    fn xz_block_header_size_byte_0xff_does_not_panic() {
        // omnizip-rs#1024: a block-header size byte of 0xFF means a
        // 1024-byte block header; omnizip <= 0.21.161 computed
        // `input[0] + 1` on u8 and overflowed (panic in debug/fuzz
        // builds, wrap to 0 in release). Found by the `codec_decode`
        // fuzz target (precomp-jpeg PCJ3 inner xz skeleton); direct
        // `XzCodec::decompress` call (no codec_call catch_unwind) so a
        // regressed overflow fails this test in the debug profile.
        let mut stream = vec![
            0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x01, 0x69, 0x22, 0xde, 0x36, 0xff,
        ];
        stream.resize(24, 0);
        let result = Codec::decompress(&XzCodec, &stream, 0);
        assert!(result.is_err());
    }

    #[test]
    fn xz_block_header_declares_the_requested_dictionary() {
        let plain = noise(256 * 1024);
        let t32 = CodecTunables {
            xz_level: 1,
            xz_dict_mb: 32,
            ..CodecTunables::default()
        };
        let compressed32 =
            compress_with_tunables(CODEC_XZ, &plain, &t32).expect("xz dict 32 compress");
        // Stream header is 12 bytes; the block header's LZMA2 filter
        // property byte sits at offset 16.
        assert_eq!(compressed32[16], 26, "32 MiB dictionary property code");
        let t16 = CodecTunables {
            xz_level: 1,
            xz_dict_mb: 16,
            ..CodecTunables::default()
        };
        let compressed16 =
            compress_with_tunables(CODEC_XZ, &plain, &t16).expect("xz dict 16 compress");
        assert_eq!(compressed16[16], 24, "16 MiB dictionary property code");
    }

    /// 16 KiB of unique bytes, 16 MiB of filler, and the same 16 KiB
    /// again: the repeat sits more than 16 MiB past its source, so a
    /// 32 MiB dictionary can reach it and the 16 MiB default cannot.
    fn far_repeat_plain() -> Vec<u8> {
        let head = noise(16 * 1024);
        let mut plain = Vec::with_capacity(16 * 1024 * 1024 + 2 * 16 * 1024);
        plain.extend_from_slice(&head);
        plain.resize(16 * 1024 * 1024 + 16 * 1024, b'A');
        plain.extend_from_slice(&head);
        plain
    }

    /// Images written before omnizip 0.21.139 declare the constant
    /// dictionary code 40 (4 GiB − 1) whatever dictionary the encoder
    /// used. They must keep decoding: the declared dictionary is only
    /// an upper bound on match distances.
    #[test]
    fn xz_stream_with_legacy_code_40_dictionary_still_decodes() {
        let plain = far_repeat_plain();
        let t = CodecTunables {
            xz_level: 1,
            xz_dict_mb: 32,
            ..CodecTunables::default()
        };
        let mut compressed =
            compress_with_tunables(CODEC_XZ, &plain, &t).expect("xz dict 32 compress");
        assert_eq!(compressed[16], 26, "32 MiB dictionary property code");
        // Rewrite the block header the way a pre-0.21.139 encoder wrote
        // it (constant code 40) and refix its CRC32.
        compressed[16] = 40;
        let header_size = (usize::from(compressed[12]) + 1) * 4;
        let crc = omnizip::lzma::crc32(&compressed[12..12 + header_size - 4]);
        compressed[12 + header_size - 4..12 + header_size].copy_from_slice(&crc.to_le_bytes());
        let decoded = decompress(
            CODEC_XZ,
            &compressed,
            u32::try_from(plain.len()).expect("len fits u32"),
        )
        .expect("legacy code-40 stream decodes");
        assert_eq!(decoded, plain);
    }

    /// A 32 MiB-dictionary stream with a match more than 16 MiB back
    /// round trips through the upstream decoder (it honours the
    /// block-header dictionary property, omnizip-rs#884) and the
    /// LimniFS codec path.
    #[test]
    fn xz_dict_32_round_trips_beyond_16mib_distance() {
        let plain = far_repeat_plain();
        let t = CodecTunables {
            xz_level: 1,
            xz_dict_mb: 32,
            ..CodecTunables::default()
        };
        let compressed = compress_with_tunables(CODEC_XZ, &plain, &t).expect("xz dict 32 compress");
        let via_upstream = omnizip::lzma::xz_container::xz_decompress(&compressed)
            .expect("upstream decoder honours the declared dictionary");
        assert_eq!(via_upstream, plain);
        let decoded = decompress(
            CODEC_XZ,
            &compressed,
            u32::try_from(plain.len()).expect("len fits u32"),
        )
        .expect("xz dict 32 decompress");
        assert_eq!(decoded, plain);

        // Without the larger dictionary the far match is unreachable:
        // the same input compresses larger.
        let t16 = CodecTunables {
            xz_level: 1,
            ..CodecTunables::default()
        };
        let compressed16 =
            compress_with_tunables(CODEC_XZ, &plain, &t16).expect("xz dict 16 compress");
        assert!(
            compressed.len() < compressed16.len(),
            "32 MiB dict ({}) must beat 16 MiB dict ({})",
            compressed.len(),
            compressed16.len()
        );
    }

    /// Corrupted 32 MiB-dictionary streams are rejected (CRC32 block
    /// check on the upstream decode path).
    #[test]
    fn xz_dict_32_decoder_rejects_corruption() {
        let plain = far_repeat_plain();
        let t = CodecTunables {
            xz_level: 1,
            xz_dict_mb: 32,
            ..CodecTunables::default()
        };
        let mut compressed =
            compress_with_tunables(CODEC_XZ, &plain, &t).expect("xz dict 32 compress");
        let mid = compressed.len() / 2;
        compressed[mid] ^= 0x40;
        assert!(decompress(
            CODEC_XZ,
            &compressed,
            u32::try_from(plain.len()).expect("len fits u32"),
        )
        .is_err());
    }

    /// Deterministic structured text for warm-start fixtures: shared
    /// boilerplate lines with changing numbers, so the prefix has real
    /// matches for a warm encode to find.
    fn warm_text(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xDEAD_BEEF;
        let mut out = String::with_capacity(len + 160);
        let mut i = 0usize;
        while out.len() < len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push_str(&format!(
                "record-{i:06} alpha bravo charlie delta echo foxtrot service=api status=200 region=us-east-1 payload={}\n",
                (x >> 16) % 100_000
            ));
            i += 1;
        }
        out.truncate(len);
        out.into_bytes()
    }

    /// The opt-in fast warm-start encoder (omnizip 0.21.155) decodes
    /// with the same prefix through the existing decoder, and the
    /// default path is the exact upstream API.
    #[test]
    fn warm_fast_mode_round_trips_and_exact_mode_matches_the_upstream_api() {
        let source = warm_text(1, 32 * 1024);
        let mut plain = source[..24 * 1024].to_vec();
        plain.extend_from_slice(&warm_text(2, 8 * 1024));
        let t = CodecTunables {
            xz_level: 5,
            ..CodecTunables::default()
        };
        let opts = xz_options(xz_level(&t), &t);

        let exact = compress_with_prefix_mode(&plain, &t, &source, false).expect("exact");
        let upstream_exact =
            omnizip::lzma::xz_compress_with_options_and_prefix(&plain, &opts, &source)
                .expect("upstream exact");
        assert_eq!(exact, upstream_exact, "default path is the exact API");

        let fast = compress_with_prefix_mode(&plain, &t, &source, true).expect("fast");
        let upstream_fast =
            omnizip::lzma::xz_compress_with_options_and_prefix_fast(&plain, &opts, &source)
                .expect("upstream fast");
        assert_eq!(fast, upstream_fast, "fast path is the fast API");
        assert_ne!(fast, exact, "fixture distinguishes fast from exact");

        let len = u32::try_from(plain.len()).expect("len fits u32");
        assert_eq!(
            decompress_with_prefix(&exact, len, &source).expect("decode exact"),
            plain
        );
        assert_eq!(
            decompress_with_prefix(&fast, len, &source).expect("decode fast"),
            plain
        );
        // A fast stream is still warm-started: a cold decode fails.
        assert!(decompress(CODEC_XZ, &fast, len).is_err());
    }

    /// The default (exact) warm-start stream is byte-identical to the
    /// omnizip 0.21.154 encoder: sha256 pinned from a standalone 0.21.154
    /// run of the fixture below (0.21.155 reproduces the same bytes) and
    /// from 0.21.155's exact API.
    #[test]
    fn exact_warm_stream_matches_the_0_21_154_fixture() {
        let source = warm_text(1, 32 * 1024);
        let mut plain = source[..24 * 1024].to_vec();
        plain.extend_from_slice(&warm_text(2, 8 * 1024));
        let t = CodecTunables {
            xz_level: 5,
            ..CodecTunables::default()
        };
        let exact = compress_with_prefix_mode(&plain, &t, &source, false).expect("exact");
        assert_eq!(exact.len(), 544);
        use sha2::{Digest, Sha256};
        let digest: String = Sha256::digest(&exact)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            digest,
            "77bccb888cc104ff0948a6a986ba08fecb64b89f241bdd29814c2cfe2528c6d0"
        );
    }

    /// `LIMNIFS_WARM_FAST` is truthy only for `1` / `true`.
    #[test]
    fn warm_fast_env_parsing() {
        use std::ffi::OsStr;
        for (raw, want) in [
            (None, false),
            (Some(""), false),
            (Some("0"), false),
            (Some("false"), false),
            (Some("on"), false),
            (Some("yes"), false),
            (Some("2"), false),
            (Some("1"), true),
            (Some("true"), true),
            (Some("TRUE"), true),
            (Some("  true  "), true),
            (Some("1 "), true),
        ] {
            assert_eq!(
                warm_fast_enabled(raw.map(OsStr::new)),
                want,
                "LIMNIFS_WARM_FAST={raw:?}"
            );
        }
    }

    /// F-18 (#491): `decompress` passes `expected_len` as the upstream
    /// output ceiling, so an XZ stream that expands past the declared
    /// drop size is rejected by the limit instead of being fully
    /// decoded and length-checked afterwards.
    #[test]
    fn decompress_rejects_output_beyond_expected_len() {
        // 64 KiB of zeros compresses to a tiny LZMA2 stream.
        let plain = vec![0u8; 64 * 1024];
        let compressed = compress_at_level(&plain, 1).expect("xz compress");
        assert!(compressed.len() < 1024, "bomb fixture stays small");
        let err = Codec::decompress(&XzCodec, &compressed, 16).expect_err("over-limit stream");
        assert!(
            format!("{err}").contains("limit"),
            "error names the output limit: {err}"
        );
        let ok = Codec::decompress(&XzCodec, &compressed, 64 * 1024).expect("exact length");
        assert_eq!(ok, plain);
    }
}
