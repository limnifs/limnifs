//! LZ4 codecs (0x01 fast, 0x13 high-compression) via `omnizip-lz4` 0.14.
//!
//! Both variants share the same block wire format (4-byte LE
//! original-size prefix + LZ4 block). Decode is identical; the
//! difference is the encoder:
//!
//! - **LZ4 fast** (0x01): hash-table match finder, greedy parsing.
//!   ~1 GB/s encode, moderate ratio.
//! - **LZ4 HC** (0x13): hash-chain match finder + lazy parsing with
//!   look-ahead (in-house omnizip-rs encoder, `omnizip-lz4 0.14.1`).
//!   2–3× better ratio at 5–10× slower encode. Decode speed identical.
//!
//! ## Why HC was dormant until 0.14.1
//!
//! `omnizip-lz4 0.13.1` shipped `Lz4HcCodec` whose body was identical
//! to `Lz4FastCodec` — both called `lz4_flex::compress_prepend_size`.
//! LimniFS filed proposal #1 (see `docs/omnizip-proposals/lz4-hc.md`)
//! and omnizip-rs implemented a real hash-chain HC encoder that
//! landed in 0.14.1.

use crate::codec::Codec;
use crate::error::CoreError;

/// LZ4 fast codec. Wraps `omnizip_lz4::Lz4FastCodec` (which in turn
/// wraps `lz4_flex::compress_prepend_size`).
pub struct Lz4Codec;

impl Codec for Lz4Codec {
    fn id(&self) -> u8 {
        super::CODEC_LZ4
    }

    fn name(&self) -> &'static str {
        "lz4"
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let codec = omnizip_lz4::Lz4FastCodec;
        omnizip_codecs::Codec::compress(
            &codec,
            plaintext,
            omnizip_codecs::CompressionLevel::default(),
        )
        .map_err(lz4_fast_err)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        // In-tree fast block decoder (slice match copies, see
        // `codec::lz4_fast`), pinned against omnizip-lz4's decoder.
        decompress_fast(compressed, expected_len).map_err(lz4_fast_err)
    }
}

/// Size-prefixed LZ4 fast block decode (4-byte LE length then block),
/// the same wire shape as `omnizip_lz4::Lz4FastCodec`'s `compress`.
fn decompress_fast(
    compressed: &[u8],
    expected_len: u32,
) -> Result<Vec<u8>, omnizip_codecs::OmnizipError> {
    let fail = |reason: String| omnizip_codecs::OmnizipError::DecodeFailed {
        codec: omnizip_codecs::CodecId::LZ4,
        reason,
    };
    if compressed.len() < 4 {
        return Err(fail("input too short for size prefix".into()));
    }
    let stored_len =
        u32::from_le_bytes([compressed[0], compressed[1], compressed[2], compressed[3]]) as usize;
    let expected_us = usize::try_from(expected_len)
        .map_err(|_| fail(format!("expected_len {expected_len} exceeds usize")))?;
    // Reject a size-prefix / drop-record disagreement before the block
    // decoder reserves output capacity from the prefix (a hostile
    // 4-byte prefix must not size the allocation).
    if stored_len != expected_us {
        return Err(omnizip_codecs::OmnizipError::LengthMismatch {
            codec: omnizip_codecs::CodecId::LZ4,
            expected: expected_len,
            actual: stored_len,
        });
    }
    let decoded = super::lz4_fast::decompress_block(&compressed[4..], expected_us)
        .map_err(|reason| fail(format!("lz4 block decode failed: {reason}")))?;
    if decoded.len() != expected_us {
        return Err(omnizip_codecs::OmnizipError::LengthMismatch {
            codec: omnizip_codecs::CodecId::LZ4,
            expected: expected_len,
            actual: decoded.len(),
        });
    }
    Ok(decoded)
}

fn lz4_fast_err(e: omnizip_codecs::OmnizipError) -> CoreError {
    CoreError::Corrupt {
        reason: format!("lz4: {e}"),
    }
}

/// LZ4 HC codec (0x13). Hash-chain match finder + lazy parsing.
///
/// Decode is byte-compatible with [`Lz4Codec`] (same wire format);
/// only the encoder differs.
pub struct Lz4HcCodec;

impl Codec for Lz4HcCodec {
    fn id(&self) -> u8 {
        super::CODEC_LZ4_HC
    }

    fn name(&self) -> &'static str {
        "lz4-hc"
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        // Delegate to omnizip-lz4 0.14.1's Lz4HcCodec, which wraps
        // the in-house hash-chain HC encoder.
        let codec = omnizip_lz4::Lz4HcCodec;
        omnizip_codecs::Codec::compress(
            &codec,
            plaintext,
            omnizip_codecs::CompressionLevel::default(),
        )
        .map_err(lz4_hc_err)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        // Same wire format as fast LZ4.
        decompress_fast(compressed, expected_len).map_err(lz4_hc_err)
    }
}

fn lz4_hc_err(e: omnizip_codecs::OmnizipError) -> CoreError {
    CoreError::Corrupt {
        reason: format!("lz4-hc: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_mismatched_size_prefix_before_allocating() {
        let data = b"hello";
        let compressed = Lz4Codec.compress(data).expect("compress");
        let mut bad = compressed.clone();
        bad[..4].copy_from_slice(&u32::MAX.to_le_bytes()); // lie: 4 GiB
        let err = Lz4Codec
            .decompress(&bad, u32::try_from(data.len()).expect("fits"))
            .expect_err("size-prefix mismatch must be rejected");
        assert!(
            err.to_string().contains("length") || err.to_string().contains("expected"),
            "got: {err}"
        );
    }

    #[test]
    fn rejects_match_that_would_expand_past_declared_length() {
        // 1 literal byte then an offset-1 match whose length runs past
        // the declared 16-byte plaintext: rejected the moment the match
        // length is read, before any match bytes are produced.
        let mut block = vec![0x1Fu8, b'a', 0x01, 0x00, 0xFF, 0x00];
        let mut compressed = 16u32.to_le_bytes().to_vec();
        compressed.extend_from_slice(&block);
        let err = Lz4Codec
            .decompress(&compressed, 16)
            .expect_err("over-long match must be rejected");
        assert!(
            err.to_string().contains("exceeds declared length"),
            "got: {err}"
        );
    }

    #[test]
    fn hc_beats_fast_on_non_rle_friendly_input() {
        // Mixed text where the HC match finder finds longer matches
        // than greedy fast LZ4.
        let mut input = Vec::new();
        let paragraph = b"the quick brown fox jumps over the lazy dog. ";
        let mut i = 0u32;
        while input.len() < 50_000 {
            input.extend_from_slice(format!("{i:04}: {paragraph:?}\n").as_bytes());
            i += 1;
        }
        let fast = Lz4Codec.compress(&input).expect("fast");
        let hc = Lz4HcCodec.compress(&input).expect("hc");
        assert!(
            hc.len() < fast.len(),
            "LZ4 HC ({}) should beat fast ({}) on mixed text",
            hc.len(),
            fast.len()
        );
    }

    #[test]
    fn hc_decodes_through_fast_decoder() {
        // Same wire format: HC output must decode through the fast decoder.
        let input = b"hello world. hello world. hello world.".repeat(20);
        let hc = Lz4HcCodec.compress(&input).expect("hc compress");
        let recovered = Lz4Codec
            .decompress(&hc, input.len() as u32)
            .expect("cross-decode");
        assert_eq!(recovered, input);
    }

    #[test]
    fn hc_round_trips() {
        let input = b"the quick brown fox jumps over the lazy dog. ".repeat(50);
        let hc = Lz4HcCodec.compress(&input).expect("hc");
        let recovered = Lz4HcCodec
            .decompress(&hc, input.len() as u32)
            .expect("decompress");
        assert_eq!(recovered, input);
    }
}
