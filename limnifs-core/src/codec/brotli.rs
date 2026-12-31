//! Brotli codec (0x04): frame format via `omnizip-brotli`.
//!
//! Routes through the omnizip API end-to-end. As of omnizip 0.14.40 the
//! encoder is in-house (Phase C partial): quality 0–1 uses the fast
//! vendored path; quality 2–11 uses `compress_fragment`. Intermediate
//! quality levels do not yet differentiate ratio the way the C
//! reference does — see `docs/omnizip-proposals/brotli-phase-c.md`.
//!
//! The codec defaults to **quality 5** (fast path for the per-chunk
//! writer pipeline).
//!
//! Encoding (codec 0x04 compression) stays on the frozen
//! `omnizip-brotli = "=0.21.117"` crate so the v1 default-output freeze
//! pin is unchanged. Native decoding also uses that frozen crate; the
//! wasm32 decode path uses the unified `omnizip::brotli` decoder
//! (omnizip 0.21.155+, clock-free on `wasm32-unknown-unknown`).

use crate::codec::{Codec, CodecTunables, PerCodecTunables};
use crate::error::CoreError;

/// Brotli quality 5 — fast mode, the right default for the per-chunk
/// writer pipeline. Quality 11 is available via [`compress`] for
/// archival use; the codec registry's default encoder uses this
/// constant.
pub(crate) const DEFAULT_QUALITY: i32 = 5;

/// Strongly-typed Brotli tunables.
#[derive(Clone, Debug)]
pub struct BrotliTunables {
    /// Quality 0..=11 (higher = better ratio, slower).
    pub quality: i32,
}

impl Default for BrotliTunables {
    fn default() -> Self {
        Self {
            quality: DEFAULT_QUALITY,
        }
    }
}

/// Brotli codec. Encode at quality 5 by default; decode at any quality.
pub struct BrotliCodec;

impl Codec for BrotliCodec {
    fn id(&self) -> u8 {
        super::CODEC_BROTLI
    }

    fn name(&self) -> &'static str {
        "brotli"
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        compress(plaintext, DEFAULT_QUALITY)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        #[cfg(target_arch = "wasm32")]
        {
            decompress_wasm(compressed, expected_len)
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
                reason: format!("decompress: expected_len {expected_len} exceeds usize"),
            })?;
            let codec = omnizip_brotli::BrotliCodec;
            let result = omnizip_codecs::Codec::decompress(&codec, compressed, expected_len)
                .map_err(brotli_err)?;
            if result.len() != expected_us {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "brotli decompress: result length {} does not match plaintext_len {expected_us}",
                        result.len()
                    ),
                });
            }
            Ok(result)
        }
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        t: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        // quality is 0..=11 inclusive. Do NOT treat 0 as "unset" —
        // 0 is a valid Brotli quality (fastest/store-ish). Callers
        // that want the default leave CodecTunables::quality at the
        // Brotli default (5) via from_quality / Default.
        let q = i32::from(t.quality).clamp(0, 11);
        compress(plaintext, q)
    }
}

impl PerCodecTunables for BrotliCodec {
    type Tunables = BrotliTunables;

    fn compress_with_owned_tunables(
        &self,
        plaintext: &[u8],
        t: &Self::Tunables,
    ) -> Result<Vec<u8>, CoreError> {
        compress(plaintext, t.quality.clamp(0, 11))
    }
}

fn brotli_err(e: omnizip_codecs::OmnizipError) -> CoreError {
    CoreError::Corrupt {
        reason: format!("brotli: {e}"),
    }
}

/// Compress `plaintext` with Brotli at the given quality (0–11).
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if the Brotli encoder fails.
pub(crate) fn compress(plaintext: &[u8], quality: i32) -> Result<Vec<u8>, CoreError> {
    let codec = omnizip_brotli::BrotliCodec;
    let q = quality.clamp(0, 11) as u8;
    let level = omnizip_codecs::CompressionLevel::new(q);
    omnizip_codecs::Codec::compress(&codec, plaintext, level).map_err(brotli_err)
}

/// Decompress a Brotli stream. If `expected_len` is `u32::MAX`, the
/// underlying omnizip-brotli path performs its own length check.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if decompression fails or the
/// result length does not match `expected_len`.
pub(crate) fn decompress_at_quality(
    compressed: &[u8],
    expected_len: u32,
) -> Result<Vec<u8>, CoreError> {
    #[cfg(target_arch = "wasm32")]
    {
        decompress_wasm(compressed, expected_len)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let codec = omnizip_brotli::BrotliCodec;
        omnizip_codecs::Codec::decompress(&codec, compressed, expected_len).map_err(brotli_err)
    }
}

/// Output ceiling for the `expected_len == u32::MAX` ("length
/// unknown") sentinel on wasm32: a hostile stream must not expand
/// without bound.
#[cfg(target_arch = "wasm32")]
const WASM_UNKNOWN_LEN_CEILING: usize = 128 * 1024 * 1024;

/// Decode through the unified `omnizip::brotli` decoder (omnizip
/// 0.21.155+): `BrotliCodec` via the unified `Codec` trait. The
/// unified codec's timers sit on `crate::clock::Clock`, which is inert
/// on `wasm32-unknown-unknown`, so this path is clock-free there.
#[cfg(any(target_arch = "wasm32", test))]
fn decompress_unified(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    let codec = omnizip::brotli::BrotliCodec;
    omnizip::codecs::Codec::decompress(&codec, compressed, expected_len).map_err(unified_brotli_err)
}

/// Decode a Brotli stream whose output length is unknown, through the
/// same unified `omnizip::brotli` module decoder `BrotliCodec` uses,
/// bounded by `ceiling` bytes.
///
/// `Codec::decompress` requires an exact length, so the
/// `expected_len == u32::MAX` sentinel used by the FSST+Brotli wrapper
/// (`codec::fsst_brotli`) takes this length-agnostic path.
#[cfg(any(target_arch = "wasm32", test))]
fn decompress_unified_unknown_len(compressed: &[u8], ceiling: usize) -> Result<Vec<u8>, CoreError> {
    let decoded = omnizip::brotli::decoder::decode(compressed).map_err(|e| CoreError::Corrupt {
        reason: format!("brotli: {e}"),
    })?;
    if decoded.len() > ceiling {
        return Err(CoreError::Corrupt {
            reason: format!(
                "brotli decompress: output {} exceeds bound {ceiling}",
                decoded.len()
            ),
        });
    }
    Ok(decoded)
}

#[cfg(any(target_arch = "wasm32", test))]
fn unified_brotli_err(e: omnizip::codecs::OmnizipError) -> CoreError {
    CoreError::Corrupt {
        reason: format!("brotli: {e}"),
    }
}

/// Decode a Brotli stream on `wasm32-unknown-unknown`.
///
/// The frozen `omnizip-brotli` decoder reads the clock
/// (`Instant::now()`) in its Huffman-table path, which panics on that
/// target. Since omnizip 0.21.155 the unified `omnizip::brotli`
/// decoder is clock-free (`crate::clock::Clock` is inert on bare
/// wasm), so the wasm build decodes through the unified
/// `omnizip::brotli::BrotliCodec` via the unified `Codec::decompress`
/// — no third-party `brotli-decompressor` dependency.
///
/// `expected_len == u32::MAX` is the "length unknown" sentinel used by
/// the FSST+Brotli wrapper; the output is still bounded by
/// [`WASM_UNKNOWN_LEN_CEILING`].
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if decoding fails, the output
/// exceeds the bound, or (for a known length) it does not match
/// `expected_len`.
#[cfg(target_arch = "wasm32")]
fn decompress_wasm(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    if expected_len == u32::MAX {
        decompress_unified_unknown_len(compressed, WASM_UNKNOWN_LEN_CEILING)
    } else {
        decompress_unified(compressed, expected_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Structured text the brotli encoders actually compress.
    fn sample_text() -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..64u32 {
            out.extend_from_slice(
                format!(
                    "{{ \"id\": {i}, \"name\": \"limnifs\", \"tags\": [\"brotli\", \"codec\"], \"note\": \"the quick brown fox jumps over the lazy dog\" }}\n"
                )
                .as_bytes(),
            );
        }
        out
    }

    /// The unified `omnizip::brotli::BrotliCodec` decoder (the wasm32
    /// decode path) reads streams emitted by the frozen
    /// `omnizip-brotli = "=0.21.117"` encoder at every quality band the
    /// writer can select.
    #[test]
    fn unified_decoder_reads_frozen_encoder_streams_at_every_quality() {
        let plain = sample_text();
        let len = u32::try_from(plain.len()).expect("fits u32");
        for quality in [0, 1, 2, 5, 9, 11] {
            let compressed = compress(&plain, quality).expect("encode");
            let decoded =
                decompress_unified(&compressed, len).expect("unified decoder reads stream");
            assert_eq!(decoded, plain, "quality {quality}");
            // A wrong expected length is rejected.
            assert!(
                decompress_unified(&compressed, len + 1).is_err(),
                "quality {quality}: length mismatch rejected"
            );
        }
    }

    /// The length-unknown sentinel path (FSST+Brotli intermediate)
    /// decodes the same stream and enforces its output ceiling.
    #[test]
    fn unified_unknown_len_decoder_decodes_and_enforces_the_ceiling() {
        let plain = sample_text();
        let compressed = compress(&plain, DEFAULT_QUALITY).expect("encode");
        let decoded =
            decompress_unified_unknown_len(&compressed, plain.len()).expect("bounded decode");
        assert_eq!(decoded, plain);
        let err = decompress_unified_unknown_len(&compressed, plain.len() - 1)
            .expect_err("ceiling exceeded");
        assert!(matches!(err, CoreError::Corrupt { .. }));
    }

    /// omnizip 0.21.155's large-window Brotli (WBITS 25..=30) decodes
    /// through the unified decoder, so the wasm path accepts them.
    #[test]
    fn unified_decoder_reads_large_window_streams() {
        let plain = sample_text();
        let options = omnizip::brotli::BrotliOptions {
            quality: Some(5),
            window_size: Some(26),
            ..omnizip::brotli::BrotliOptions::default()
        };
        let compressed = omnizip::brotli::BrotliCodec::new()
            .compress_with_options(&plain, options)
            .expect("large-window encode");
        let (header, _) =
            omnizip::brotli::decoder::parse_frame_header(&compressed, 0).expect("header");
        assert_eq!(header.window_bits, 26);
        assert!(header.large_window);
        let decoded =
            decompress_unified(&compressed, u32::try_from(plain.len()).expect("fits u32"))
                .expect("large-window decode");
        assert_eq!(decoded, plain);
    }
}
