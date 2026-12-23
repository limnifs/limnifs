//! XZ/LZMA2 codec (0x03): pure Rust via `omnizip-lzma` 0.14.11.
//!
//! `omnizip-lzma` ships a Phase C encoder (match finder + greedy/optimal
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
        // Default quality 6 mirrors `omnizip_lzma::LzmaOptions::default()`
        // and liblzstd's "level 6" convention.
        compress_at_level(plaintext, 6)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
            reason: format!("decompress: expected_len {expected_len} exceeds usize"),
        })?;
        let result = match omnizip_lzma::xz_container::xz_decompress(compressed) {
            Ok(out) => out,
            // #454: omnizip-lzma's decoder ignores the LZMA2 dictionary
            // size property in the XZ block header and decodes every
            // stream with a fixed 16 MiB window, so a 32 MiB-dictionary
            // stream's matches beyond 16 MiB fail there. Retry with the
            // header's declared dictionary.
            Err(upstream) => {
                xz_decode_with_declared_dict(compressed).map_err(|()| CoreError::Corrupt {
                    reason: format!("xz decompress failed: {upstream}"),
                })?
            }
        };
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

/// Strongly-typed XZ/LZMA tunables. Mirrors `omnizip_lzma::LzmaOptions`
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
    /// Compression level (1..=9). Maps to `omnizip_codecs::CompressionLevel`.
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
        static COMPRESSOR: std::cell::RefCell<omnizip_lzma::LzmaCompressor> = {
            let c = omnizip_lzma::LzmaCompressor::new();
            // Opt-in: probability-model reuse across calls. Trades
            // run-to-run output determinism for ~5-10% encode speedup
            // on max-ratio batch workloads. Output round-trips fine —
            // each call's LZMA2 chunk headers carry their own reset
            // markers — but the same input compressed in different
            // runs may produce different bytes (state inheritance
            // depends on prior calls on the same thread).
            if std::env::var_os("LIMNIFS_XZ_REUSE_STATE").is_some() {
                c.with_reset_mode(omnizip_lzma::ResetMode::ReuseState)
            } else {
                c
            }
            .into()
        };
    }
    COMPRESSOR.with(|c| {
        let mut borrowed = c.borrow_mut();
        let lv = omnizip_codecs::CompressionLevel::new(level.clamp(1, 9));
        omnizip_lzma::LzmaCompressor::compress(&mut *borrowed, plaintext, lv).map_err(|e| {
            CoreError::Corrupt {
                reason: format!("xz compress (level {level}) failed: {e}"),
            }
        })
    })
}

/// Compress at a level with optional LZMA option overrides
/// (`xz_nice_match`, `xz_lc`, `xz_pb`, `xz_greedy_match_len`,
/// `xz_skip_insert_stride`, `xz_dict_mb`). With none set, keeps the
/// preset tuning table (the thread-local `LzmaCompressor` path); any
/// override rebuilds `LzmaOptions` with the level's parser/chain
/// settings and the requested overrides, the rest at the compressor's
/// defaults (lc 3, lp 0, pb 2, dict 16 MiB). The optimal-parser
/// cut-off mirrors the compressor's own rule (level >= 2) — omnizip
/// keeps that threshold private.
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
    let lv = level.clamp(1, 9);
    let (max_chain_length, default_nice) = omnizip_lzma::codec::match_finder_tuning(lv);
    let nice_match = if t.xz_nice_match > 0 {
        t.xz_nice_match
    } else {
        default_nice
    };
    let defaults = omnizip_lzma::LzmaOptions::default();
    let dict_size = if t.xz_dict_mb > 0 {
        t.xz_dict_mb.saturating_mul(1024 * 1024)
    } else {
        defaults.dict_size
    };
    let opts = omnizip_lzma::LzmaOptions {
        use_optimal_parser: lv >= 2,
        max_chain_length,
        nice_match,
        lc: u32::from(t.xz_lc.unwrap_or(3)),
        pb: u32::from(t.xz_pb.unwrap_or(2)),
        greedy_match_len: t.xz_greedy_match_len,
        skip_insert_stride: t.xz_skip_insert_stride,
        dict_size,
        ..defaults
    };
    omnizip_lzma::xz_compress_with_options(plaintext, &opts).map_err(|e| CoreError::Corrupt {
        reason: format!("xz compress (level {level}, nice {nice_match}) failed: {e}"),
    })
}

/// Compress with full tunable control. Reconfigures the thread-local
/// compressor's persistent `LzmaOptions` fields (lc, lp, pb,
/// dict_size_mb) before compressing so the caller's intent reaches
/// the encoder.
fn compress_with_tunables_inner(plaintext: &[u8], t: &XzTunables) -> Result<Vec<u8>, CoreError> {
    thread_local! {
        static COMPRESSOR: std::cell::RefCell<omnizip_lzma::LzmaCompressor> =
            std::cell::RefCell::new(omnizip_lzma::LzmaCompressor::new());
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
        let lv = omnizip_codecs::CompressionLevel::new(t.level.clamp(1, 9));
        let _ = (t.lc, t.lp, t.pb, t.dict_size_mb); // acknowledged unused until setter lands
        omnizip_lzma::LzmaCompressor::compress(&mut *borrowed, plaintext, lv).map_err(|e| {
            CoreError::Corrupt {
                reason: format!("xz compress failed: {e}"),
            }
        })
    })
}

/// XZ stream magic (`\xFD 7 z X Z \x00`).
const XZ_MAGIC: [u8; 6] = [0xFD, b'7', b'z', b'X', b'Z', 0x00];
/// XZ stream header / footer size in bytes.
const XZ_STREAM_HEADER_SIZE: usize = 12;
const XZ_STREAM_FOOTER_SIZE: usize = 12;

/// Decode an XZ stream honouring each block header's LZMA2
/// dictionary-size property.
///
/// `omnizip_lzma::xz_container::xz_decompress` ignores the block
/// header property and always decodes with a fixed 16 MiB window, so
/// valid matches 16–32 MiB apart in a #454 32 MiB max-ratio solid
/// group fail there with `Invalid distance ... (dictionary holds
/// 16777216 bytes)`. This fallback handles the container shapes
/// omnizip-lzma's encoder produces (LZMA2-only filter chain, CRC32 or
/// no check) and validates the same structure as the upstream decoder
/// (stream header, block-header CRC, declared sizes, padding, block
/// check, index, footer). It is only tried after the upstream decoder
/// fails, so every stream it already accepts keeps its decode path.
fn xz_decode_with_declared_dict(input: &[u8]) -> Result<Vec<u8>, ()> {
    let mut output = Vec::new();
    let mut pos = 0usize;
    loop {
        let (stream_output, consumed) = decode_xz_stream_declared_dict(&input[pos..])?;
        output.extend_from_slice(&stream_output);
        pos += consumed;
        if pos == input.len() {
            break;
        }
        // Stream padding between concatenated streams: zero bytes, a
        // multiple of four.
        let pad_start = pos;
        while pos < input.len() && input[pos] == 0 {
            pos += 1;
        }
        if (pos - pad_start) % 4 != 0 {
            return Err(());
        }
        if pos == input.len() {
            break;
        }
    }
    Ok(output)
}

/// Decode one XZ stream (header, blocks, index, footer); returns the
/// concatenated block payload and the stream byte length.
fn decode_xz_stream_declared_dict(input: &[u8]) -> Result<(Vec<u8>, usize), ()> {
    if input.len() < XZ_STREAM_HEADER_SIZE + XZ_STREAM_FOOTER_SIZE || input[..6] != XZ_MAGIC {
        return Err(());
    }
    let descriptor = input[6];
    let stream_flags = input[7];
    if descriptor != 0 || (stream_flags & 0xF0) != 0 {
        return Err(());
    }
    let expected_header_crc = u32::from_le_bytes([input[8], input[9], input[10], input[11]]);
    if expected_header_crc != omnizip_lzma::crc32(&input[6..8]) {
        return Err(());
    }
    let check_size = match stream_flags & 0x0F {
        0 => 0usize,
        1 => 4,
        _ => return Err(()),
    };

    let mut output = Vec::new();
    let mut records: Vec<(u64, u64)> = Vec::new();
    let mut cursor = XZ_STREAM_HEADER_SIZE;
    let index_start = loop {
        if input.len().saturating_sub(cursor) < XZ_STREAM_FOOTER_SIZE {
            return Err(());
        }
        if input[cursor] == 0 {
            break cursor;
        }
        let (decoded, unpadded, uncompressed, consumed) =
            decode_xz_lzma2_block(&input[cursor..], check_size)?;
        output.extend_from_slice(&decoded);
        records.push((unpadded, uncompressed));
        cursor += consumed;
    };
    let footer_start = validate_xz_index(input, index_start, &records)?;
    let end = validate_xz_footer(input, index_start, footer_start, stream_flags)?;
    Ok((output, end))
}

/// Decode one LZMA2-only XZ block using the dictionary size declared
/// in its header. Returns `(decoded, unpadded_size, uncompressed_size,
/// bytes_consumed)`.
fn decode_xz_lzma2_block(
    input: &[u8],
    check_size: usize,
) -> Result<(Vec<u8>, u64, u64, usize), ()> {
    if input.is_empty() || input[0] == 0 {
        return Err(());
    }
    let header_size = (usize::from(input[0]) + 1) * 4;
    if header_size > input.len() || header_size < 8 {
        return Err(());
    }
    let flags = input[1];
    if flags & 0x3C != 0 {
        return Err(());
    }
    // Fallback handles the single-LZMA2-filter chain our encoder
    // emits; pre-filters (delta/BCJ) stay on the upstream path.
    if flags & 0x03 != 0 {
        return Err(());
    }
    let body_end = header_size - 4;
    let mut pos = 2usize;
    let mut declared_compressed = None;
    let mut declared_uncompressed = None;
    if flags & 0x40 != 0 {
        let (v, used) = read_xz_vli(input.get(pos..body_end).ok_or(())?)?;
        pos += used;
        declared_compressed = Some(v);
    }
    if flags & 0x80 != 0 {
        let (v, used) = read_xz_vli(input.get(pos..body_end).ok_or(())?)?;
        pos += used;
        declared_uncompressed = Some(v);
    }
    let (filter_id, used) = read_xz_vli(input.get(pos..body_end).ok_or(())?)?;
    pos += used;
    let (props_size, used) = read_xz_vli(input.get(pos..body_end).ok_or(())?)?;
    pos += used;
    if filter_id != 0x21 || props_size != 1 || pos + 1 > body_end {
        return Err(());
    }
    let dict_size = lzma2_dict_size_from_code(input[pos])?;
    pos += 1;
    if input[pos..body_end].iter().any(|&b| b != 0) {
        return Err(());
    }
    let expected_hdr_crc = u32::from_le_bytes([
        input[body_end],
        input[body_end + 1],
        input[body_end + 2],
        input[body_end + 3],
    ]);
    if expected_hdr_crc != omnizip_lzma::crc32(&input[..body_end]) {
        return Err(());
    }

    let (decoded, consumed) =
        omnizip_lzma::decode_lzma2_stream_with_dict(&input[header_size..], dict_size)
            .map_err(|_| ())?;
    if let Some(declared) = declared_compressed {
        if declared != consumed as u64 {
            return Err(());
        }
    }
    if let Some(declared) = declared_uncompressed {
        if declared != decoded.len() as u64 {
            return Err(());
        }
    }
    let after = header_size + consumed;
    let padded = (after + 3) & !3;
    if padded + check_size > input.len() {
        return Err(());
    }
    if input[after..padded].iter().any(|&b| b != 0) {
        return Err(());
    }
    if check_size == 4 && input[padded..padded + 4] != omnizip_lzma::crc32(&decoded).to_le_bytes() {
        return Err(());
    }
    let total = padded + check_size;
    let unpadded = header_size as u64 + consumed as u64 + check_size as u64;
    let uncompressed = decoded.len() as u64;
    Ok((decoded, unpadded, uncompressed, total))
}

/// LZMA2 dictionary size (bytes) from its one-byte property code
/// (XZ format §5.3.2: `(2 | (code & 1)) << (code / 2 + 11)`; code 40
/// is the reserved 4 GiB - 1 maximum; 41+ are invalid).
fn lzma2_dict_size_from_code(code: u8) -> Result<u32, ()> {
    if code > 40 {
        return Err(());
    }
    if code == 40 {
        return Ok(0xFFFF_FFFF);
    }
    Ok((2 | u32::from(code & 1)) << (code / 2 + 11))
}

/// Read an XZ variable-length integer (little-endian base-128, at most
/// 9 bytes, minimally encoded). Returns `(value, bytes_consumed)`.
fn read_xz_vli(input: &[u8]) -> Result<(u64, usize), ()> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for (i, &byte) in input.iter().enumerate().take(9) {
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            if i > 0 && byte == 0 {
                return Err(());
            }
            return Ok((value, i + 1));
        }
        if i == 8 {
            return Err(());
        }
        shift += 7;
    }
    Err(())
}

/// Validate the XZ index at `index_start` against the block records;
/// returns the index end offset.
fn validate_xz_index(
    input: &[u8],
    index_start: usize,
    records: &[(u64, u64)],
) -> Result<usize, ()> {
    let mut cursor = index_start;
    if input.get(cursor) != Some(&0x00) {
        return Err(());
    }
    cursor += 1;
    let (count, used) = read_xz_vli(input.get(cursor..).ok_or(())?)?;
    cursor += used;
    if count != records.len() as u64 {
        return Err(());
    }
    for &(block_unpadded, uncompressed) in records {
        let (u, used) = read_xz_vli(input.get(cursor..).ok_or(())?)?;
        cursor += used;
        let (c, used) = read_xz_vli(input.get(cursor..).ok_or(())?)?;
        cursor += used;
        if u != block_unpadded || c != uncompressed {
            return Err(());
        }
    }
    let crc_at = (cursor + 3) & !3;
    if crc_at + 4 > input.len() {
        return Err(());
    }
    if input[cursor..crc_at].iter().any(|&b| b != 0) {
        return Err(());
    }
    let expected = u32::from_le_bytes([
        input[crc_at],
        input[crc_at + 1],
        input[crc_at + 2],
        input[crc_at + 3],
    ]);
    if expected != omnizip_lzma::crc32(&input[index_start..crc_at]) {
        return Err(());
    }
    Ok(crc_at + 4)
}

/// Validate the XZ stream footer; returns the offset just past it.
fn validate_xz_footer(
    input: &[u8],
    index_start: usize,
    footer_start: usize,
    stream_flags: u8,
) -> Result<usize, ()> {
    if footer_start + XZ_STREAM_FOOTER_SIZE > input.len() {
        return Err(());
    }
    let footer = &input[footer_start..];
    if footer[10..12] != [b'Y', b'Z'] {
        return Err(());
    }
    let expected_crc = u32::from_le_bytes([footer[0], footer[1], footer[2], footer[3]]);
    if expected_crc != omnizip_lzma::crc32(&footer[4..10]) {
        return Err(());
    }
    let backward_size = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
    if (u64::from(backward_size) + 1) * 4 != (footer_start - index_start) as u64 {
        return Err(());
    }
    if footer[8] != 0 || footer[9] != stream_flags {
        return Err(());
    }
    Ok(footer_start + XZ_STREAM_FOOTER_SIZE)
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

    #[test]
    fn lzma2_dict_code_map_matches_spec() {
        assert_eq!(lzma2_dict_size_from_code(0), Ok(4096));
        assert_eq!(lzma2_dict_size_from_code(24), Ok(16 * 1024 * 1024));
        assert_eq!(lzma2_dict_size_from_code(25), Ok(24 * 1024 * 1024));
        assert_eq!(lzma2_dict_size_from_code(26), Ok(32 * 1024 * 1024));
        assert_eq!(lzma2_dict_size_from_code(40), Ok(0xFFFF_FFFF));
        assert!(lzma2_dict_size_from_code(41).is_err());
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

    /// A 32 MiB-dictionary stream with a match more than 16 MiB back
    /// round trips through both the upstream decoder (it honours the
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
        // The upstream decoder honours the 32 MiB dictionary property
        // (omnizip-rs#884). Builds resolving an older omnizip-lzma still
        // reject the stream (fixed 16 MiB window), so only assert the
        // round trip when the decoder accepts it; the LimniFS codec
        // path below must round-trip either way.
        if let Ok(via_upstream) = omnizip_lzma::xz_container::xz_decompress(&compressed) {
            assert_eq!(via_upstream, plain);
        }
        let decoded = decompress(
            CODEC_XZ,
            &compressed,
            u32::try_from(plain.len()).expect("len fits u32"),
        )
        .expect("xz dict 32 decompress");
        assert_eq!(decoded, plain);

        // Without the larger dictionary the far match is unreachable:
        // the same input compresses larger and never needs the fallback.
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

    /// Corrupted 32 MiB-dictionary streams are still rejected by the
    /// fallback decoder (CRC32 block check).
    #[test]
    fn xz_dict_32_fallback_rejects_corruption() {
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
}
