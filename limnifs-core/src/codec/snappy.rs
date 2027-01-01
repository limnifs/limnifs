//! Snappy codec (0x06): Google's high-speed format via the `omnizip-snappy`
//! crate (wrapping the pure-Rust `snap` implementation).
//!
//! Snappy prioritises speed over ratio: encode and decode are both
//! ~500 MB/s, with moderate compression. Used in Parquet, ORC, Avro,
//! and `SQLite` WAL files. No compression levels.
//!
//! This is the first codec in limnifs that delegates to the omnizip-rs
//! workspace — the integration pattern for future codecs (LZMA, ZSTD)
//! once their omnizip-rs ports are complete.

use crate::codec::Codec;
use crate::error::CoreError;
use omnizip::codecs::Codec as OmnizipCodec;

/// Snappy codec. No compression levels.
pub struct SnappyCodec;

/// Read the Snappy block's leading uncompressed-length varint (7 bits
/// per byte, little-endian, high bit = continuation) without
/// allocating. Mirrors the preamble parse in omnizip's Snappy decoder so
/// the wrapper can reject a declared length that disagrees with the
/// drop record before the decoder sizes its output buffer from it.
fn declared_uncompressed_len(compressed: &[u8]) -> Option<u64> {
    let mut value = 0u64;
    for (i, &byte) in compressed.iter().take(10).enumerate() {
        value |= u64::from(byte & 0x7F) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

impl Codec for SnappyCodec {
    fn id(&self) -> u8 {
        super::CODEC_SNAPPY
    }

    fn name(&self) -> &'static str {
        "snappy"
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        let inner = omnizip::snappy::SnappyCodec;
        inner
            .compress(plaintext, omnizip::codecs::CompressionLevel::default())
            .map_err(|e| CoreError::Corrupt {
                reason: format!("snappy compress failed: {e}"),
            })
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        // F-18 (#491): the upstream decoder allocates its output buffer
        // from this untrusted varint before comparing it with
        // expected_len. Validate the preamble first so a crafted drop
        // cannot request a multi-GiB allocation.
        let declared = declared_uncompressed_len(compressed).ok_or_else(|| CoreError::Corrupt {
            reason: "snappy: truncated or invalid uncompressed-length preamble".into(),
        })?;
        if declared != u64::from(expected_len) {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "snappy decompress: declared uncompressed length {declared} does not match plaintext_len {expected_len}"
                ),
            });
        }
        let inner = omnizip::snappy::SnappyCodec;
        inner
            .decompress(compressed, expected_len)
            .map_err(|e| CoreError::Corrupt {
                reason: format!("snappy decompress failed: {e}"),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_text() {
        let data = b"the quick brown fox ".repeat(200);
        let codec = SnappyCodec;
        let compressed = codec.compress(&data).expect("compress");
        let expected = u32::try_from(data.len()).expect("small fixture");
        let out = codec.decompress(&compressed, expected).expect("decompress");
        assert_eq!(out, data);
    }

    /// F-18 (#491): a hostile preamble claiming a 1 TiB output must be
    /// rejected from the varint before the decoder allocates.
    #[test]
    fn rejects_declared_length_mismatch_before_decode() {
        // LEB128 for 1 << 40: five continuation bytes then 0x20.
        let bomb = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x20];
        let err = SnappyCodec
            .decompress(&bomb, 16)
            .expect_err("mismatched preamble");
        let msg = format!("{err}");
        assert!(
            msg.contains("declared uncompressed length"),
            "message names the preamble check: {msg}"
        );
        assert!(msg.contains("1099511627776"), "{msg}");
    }

    #[test]
    fn rejects_truncated_preamble() {
        let err = SnappyCodec
            .decompress(&[0x80, 0x80], 16)
            .expect_err("truncated preamble");
        assert!(format!("{err}").contains("preamble"));
    }
}
