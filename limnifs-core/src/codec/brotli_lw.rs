//! Brotli large-window codec (`0x38`, `brotli-lw`): a standard Brotli
//! stream using the RFC 7932 large-window extension (WBITS 25..=30).
//!
//! Codec 0x04 (`brotli`) stays on the frozen `omnizip-brotli = "=0.21.117"`
//! crate for the v1 freeze pin; this codec routes through the unified
//! `omnizip` 0.21.155 `brotli` module instead (omnizip-rs#945). Its
//! encoder emits the 14-bit large-window frame header with the full
//! `(1 << WBITS) - 16` backward window and the large-window distance
//! alphabet; its decoder parses WBITS 25..=30 and is clock-free, so it
//! runs on `wasm32-unknown-unknown` as well as native targets.
//!
//! The default is quality 11 at window 26 (64 MiB) — the max-ratio
//! solid-group window, so a solid group can match from its first byte to
//! its last. The flat [`CodecTunables`] carries only the quality knob
//! (`quality`, clamped to 0..=11); callers that need a different window
//! use [`PerCodecTunables`] with [`BrotliLwTunables`].
//!
//! Old readers report codec `0x38` as an unsupported codec, as with the
//! `0x36` / `0x37` additions.

use crate::codec::{Codec, CodecTunables, PerCodecTunables};
use crate::error::CoreError;

/// Default Brotli quality: the reference encoder's maximum.
pub const DEFAULT_QUALITY: i32 = 11;

/// Default window size as `log2(bytes)`: WBITS 26 = 64 MiB, the
/// max-ratio solid-group window.
pub const DEFAULT_WINDOW: u8 = 26;

/// Smallest window size that selects the RFC 7932 large-window
/// extension (WBITS 25 = 32 MiB). The encoder only emits the standard
/// WBITS 24 (16 MiB) below this, which would make `brotli-lw` an alias
/// of `brotli` rather than the wide-window candidate.
pub const MIN_LARGE_WINDOW: u8 = 25;

/// Largest window size the large-window extension defines (WBITS 30 =
/// 1 GiB).
pub const MAX_LARGE_WINDOW: u8 = omnizip::brotli::MAX_WINDOW_SIZE;

/// Strongly-typed Brotli large-window tunables.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrotliLwTunables {
    /// Quality 0..=11 (higher = better ratio, slower).
    pub quality: i32,
    /// Window size as `log2(bytes)`, 25..=30 (32 MiB..=1 GiB).
    pub window: u8,
}

impl Default for BrotliLwTunables {
    fn default() -> Self {
        Self {
            quality: DEFAULT_QUALITY,
            window: DEFAULT_WINDOW,
        }
    }
}

/// Brotli large-window codec (`0x38`). Encode at quality 11 with a
/// 64 MiB window by default; decode any Brotli stream the unified
/// decoder accepts (standard WBITS 10..=24 and large-window 25..=30).
pub struct BrotliLwCodec;

impl Codec for BrotliLwCodec {
    fn id(&self) -> u8 {
        super::CODEC_BROTLI_LW
    }

    fn name(&self) -> &'static str {
        "brotli-lw"
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        compress(plaintext, DEFAULT_QUALITY, DEFAULT_WINDOW)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
            reason: format!("decompress: expected_len {expected_len} exceeds usize"),
        })?;
        let codec = omnizip::brotli::BrotliCodec::new();
        let result = omnizip::codecs::Codec::decompress(&codec, compressed, expected_len)
            .map_err(brotli_err)?;
        if result.len() != expected_us {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "brotli-lw decompress: result length {} does not match plaintext_len {expected_us}",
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
        // Only `quality` crosses the flat tunables struct; the window
        // stays the 64 MiB solid-group default. Like codec 0x04, 0 is a
        // valid quality (do not treat it as "unset").
        let q = i32::from(t.quality).clamp(0, 11);
        compress(plaintext, q, DEFAULT_WINDOW)
    }
}

impl PerCodecTunables for BrotliLwCodec {
    type Tunables = BrotliLwTunables;

    fn compress_with_owned_tunables(
        &self,
        plaintext: &[u8],
        t: &Self::Tunables,
    ) -> Result<Vec<u8>, CoreError> {
        compress(plaintext, t.quality.clamp(0, 11), t.window)
    }
}

fn brotli_err(e: omnizip::codecs::OmnizipError) -> CoreError {
    CoreError::Corrupt {
        reason: format!("brotli-lw: {e}"),
    }
}

/// Compress `plaintext` with the large-window Brotli encoder at
/// `quality` (clamped to 0..=11) and `window` (WBITS, 25..=30).
///
/// The encoder output is verified by decoding it again and comparing
/// against `plaintext` before returning: omnizip 0.21.155's q11
/// large-window encoder can emit an undecodable stream on some
/// multi-metablock inputs (> 16 MiB, "metablock overran mlen"). A
/// failed verification is a candidate failure (`Err`), so the writer
/// falls back to the other tournament codecs instead of writing a
/// drop the reader cannot decode. The decode is fast relative to q11
/// encoding (well under 1% of the encode time).
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if `window` is outside 25..=30, the
/// encoder rejects the options, or the emitted stream fails the
/// round-trip verification.
pub fn compress(plaintext: &[u8], quality: i32, window: u8) -> Result<Vec<u8>, CoreError> {
    if !(MIN_LARGE_WINDOW..=MAX_LARGE_WINDOW).contains(&window) {
        return Err(CoreError::Corrupt {
            reason: format!(
                "brotli-lw: window {window} outside the large-window range {MIN_LARGE_WINDOW}..={MAX_LARGE_WINDOW}"
            ),
        });
    }
    let options = omnizip::brotli::BrotliOptions {
        quality: Some(quality.clamp(0, 11)),
        window_size: Some(window),
        mode: omnizip::brotli::BrotliMode::Generic,
        custom_dictionary: None,
    };
    let compressed = omnizip::brotli::BrotliCodec::new()
        .compress_with_options(plaintext, options)
        .map_err(brotli_err)?;
    let check = omnizip::brotli::decoder::decode(&compressed).map_err(|e| CoreError::Corrupt {
        reason: format!("brotli-lw: encoder produced an undecodable stream: {e}"),
    })?;
    if check != plaintext {
        return Err(CoreError::Corrupt {
            reason: "brotli-lw: encoder output failed round-trip verification".into(),
        });
    }
    Ok(compressed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress as registry_compress, decompress, CODEC_BROTLI_LW};

    /// ~1 MiB of mixed word-like text with repeated phrases: enough to
    /// exercise the multi-metablock encoder at serviceable test speed.
    fn text_fixture(len: usize) -> Vec<u8> {
        let words = [
            "the",
            "quick",
            "brown",
            "fox",
            "jumps",
            "over",
            "lazy",
            "dog",
            "limnifs",
            "brotli",
            "window",
            "solid",
            "group",
            "manifest",
            "slab",
            "drop",
            "codec",
            "registry",
            "plaintext",
        ];
        let mut out = Vec::with_capacity(len);
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let w = words[(state as usize) % words.len()];
            out.extend_from_slice(w.as_bytes());
            out.push(if (state >> 32) & 7 == 0 { b'\n' } else { b' ' });
        }
        out.truncate(len);
        out
    }

    #[test]
    fn round_trips_at_default_window() {
        let data = text_fixture(64 * 1024);
        let compressed = compress(&data, DEFAULT_QUALITY, DEFAULT_WINDOW).expect("compress");
        let (hdr, _) = omnizip::brotli::decoder::parse_frame_header(&compressed, 0)
            .expect("frame header parses");
        assert!(
            hdr.large_window,
            "default output must use the large-window header"
        );
        assert_eq!(hdr.window_bits, DEFAULT_WINDOW);
        assert!(
            compressed.len() < data.len(),
            "brotli-lw should compress the text fixture: {} vs {}",
            compressed.len(),
            data.len()
        );
        let recovered = decompress(
            CODEC_BROTLI_LW,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("decompress");
        assert_eq!(recovered, data);
    }

    #[test]
    fn round_trips_1mib_fixture_at_lower_quality() {
        // ~1 MiB exercises the multi-metablock encoder without paying
        // q11's debug-build cost; the large-window header is still
        // emitted and the decoder reads the full stream back.
        let data = text_fixture(1 << 20);
        let codec = BrotliLwCodec;
        let tunables = BrotliLwTunables {
            quality: 5,
            window: DEFAULT_WINDOW,
        };
        let compressed = codec
            .compress_with_owned_tunables(&data, &tunables)
            .expect("compress");
        let (hdr, _) = omnizip::brotli::decoder::parse_frame_header(&compressed, 0)
            .expect("frame header parses");
        assert!(hdr.large_window);
        assert_eq!(hdr.window_bits, DEFAULT_WINDOW);
        assert!(compressed.len() < data.len());
        let recovered = codec
            .decompress(&compressed, u32::try_from(data.len()).expect("fits u32"))
            .expect("decompress");
        assert_eq!(recovered, data);
    }

    #[test]
    fn window_25_emits_large_window_header_and_round_trips() {
        // Window 25 (32 MiB) is the smallest large-window WBITS. A small
        // fixture is enough to pin header emission and the decoder path.
        let data = text_fixture(16 * 1024);
        let codec = BrotliLwCodec;
        let tunables = BrotliLwTunables {
            quality: 11,
            window: 25,
        };
        let compressed = codec
            .compress_with_owned_tunables(&data, &tunables)
            .expect("compress window 25");
        let (hdr, _) = omnizip::brotli::decoder::parse_frame_header(&compressed, 0)
            .expect("frame header parses");
        assert!(hdr.large_window);
        assert_eq!(hdr.window_bits, 25);
        let recovered = codec
            .decompress(&compressed, u32::try_from(data.len()).expect("fits u32"))
            .expect("decompress");
        assert_eq!(recovered, data);
    }

    #[test]
    fn registry_compress_and_decompress_round_trip() {
        let data = text_fixture(64 * 1024);
        let compressed = registry_compress(CODEC_BROTLI_LW, &data).expect("registry compress");
        let (hdr, _) = omnizip::brotli::decoder::parse_frame_header(&compressed, 0)
            .expect("frame header parses");
        assert!(hdr.large_window);
        assert_eq!(hdr.window_bits, DEFAULT_WINDOW);
        let recovered = decompress(
            CODEC_BROTLI_LW,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("registry decompress");
        assert_eq!(recovered, data);
    }

    #[test]
    fn tunables_are_deterministic() {
        let data = text_fixture(64 * 1024);
        let codec = BrotliLwCodec;
        let tunables = BrotliLwTunables {
            quality: 6,
            window: 26,
        };
        let a = codec
            .compress_with_owned_tunables(&data, &tunables)
            .expect("first");
        let b = codec
            .compress_with_owned_tunables(&data, &tunables)
            .expect("second");
        assert_eq!(a, b, "same input + tunables must produce identical bytes");

        // Flat quality flows through; the window stays the 64 MiB default.
        let q6 = CodecTunables::from_quality(6);
        let flat = codec.compress_with_tunables(&data, &q6).expect("flat");
        let (hdr, _) = omnizip::brotli::decoder::parse_frame_header(&flat, 0).expect("header");
        assert!(hdr.large_window);
        assert_eq!(hdr.window_bits, DEFAULT_WINDOW);
    }

    #[test]
    fn rejects_window_outside_large_window_range() {
        let data = b"brotli large-window parameter validation".repeat(64);
        for window in [0u8, 10, 24, 31, 40] {
            let err = compress(&data, 11, window).expect_err("window must be rejected");
            assert!(
                matches!(err, CoreError::Corrupt { ref reason } if reason.contains("large-window range")),
                "window {window}: got {err:?}"
            );
        }
    }

    #[test]
    fn decompress_rejects_length_mismatch() {
        let data = b"hello large-window brotli".repeat(16);
        let compressed = compress(&data, 11, DEFAULT_WINDOW).expect("compress");
        match decompress(CODEC_BROTLI_LW, &compressed, 99) {
            Err(CoreError::Corrupt { reason }) => {
                assert!(
                    reason.contains("does not match") || reason.contains("mismatch"),
                    "got: {reason}"
                );
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn decompress_rejects_garbage_and_truncated_streams() {
        let data = b"brotli large-window corrupt input test ".repeat(100);
        let compressed = compress(&data, 11, DEFAULT_WINDOW).expect("compress");
        let truncated = &compressed[..compressed.len() / 2];
        assert!(decompress(CODEC_BROTLI_LW, truncated, data.len() as u32).is_err());
        assert!(decompress(CODEC_BROTLI_LW, b"\x00\x00\x00", 100).is_err());
    }

    #[test]
    fn codec_id_and_name_are_wire_contract() {
        let codec = BrotliLwCodec;
        assert_eq!(codec.id(), 0x38);
        assert_eq!(codec.name(), "brotli-lw");
        assert_eq!(crate::codec::codec_name(0x38), Some("brotli-lw"));
    }
}
