//! Shuffle+XZ composite codec (id 0x33): byte-shuffle, then the
//! profile's XZ stream (#568, item 3).
//!
//! Float32 weights do not repeat as strings: an LZ match finder sees
//! near-random mantissas, and `xz` lands at ~92% of a safetensors
//! slice. Transposing the bytes by position within the 4-byte item
//! groups the exponent bytes, which cluster (small weights share an
//! exponent), into one plane and the mantissa bytes into three others;
//! `xz -6` on three 16 MiB gpt2 slices drops 92.2% → 84.4% (−8.5%
//! relative; `item_size` 2 gives −6.5%, 8 the same as 4).
//!
//! Wire format is the shared composite pipeline — `[filtered_len: u32
//! LE][xz(filtered_bytes)]`, with the shuffle's self-describing
//! `[tag][item_size]` prefix inside the filtered stream — so it
//! decodes with the same reader path as `shuffle+zstd` (0x0E). The
//! one difference from the generic [`FilterCodecComposite`] is that
//! this codec forwards the caller's tunables to the inner xz stream,
//! so the weight-class group settings (pb 2, the 16 MiB dictionary)
//! apply to the shuffled payload exactly as they apply to the plain
//! one.

use omnizip::filters::shuffle::ByteShuffle;
use omnizip::filters::Filter;

use crate::codec::composite;
use crate::codec::{Codec, CodecTunables, CoreError, CODEC_SHUFFLE_XZ, CODEC_XZ};

/// Below this the shuffle pass costs more than the xz stage saves.
const MIN_SHUFFLE_SIZE: usize = 512;

/// Byte-shuffle (`item_size` 4) + the tuned XZ stream.
pub struct ShuffleXzCodec {
    filter: ByteShuffle,
}

impl ShuffleXzCodec {
    /// `item_size` 4 (float32 / int32); the filter records it in its
    /// own prefix so the decoder needs no config.
    #[must_use]
    pub fn new() -> Self {
        Self {
            filter: ByteShuffle::new(4),
        }
    }
}

impl Default for ShuffleXzCodec {
    fn default() -> Self {
        Self::new()
    }
}

/// The canonical warm-start prefix view of `plaintext` (#557): the
/// shuffled stream the codec's inner xz stream reads (the byte-shuffle
/// output, its self-describing `[tag][item_size]` prefix included).
/// Deterministic from the bytes alone.
#[must_use]
pub fn prefix_view(plaintext: &[u8]) -> Vec<u8> {
    ByteShuffle::new(4).encode(plaintext)
}

/// Compress `plaintext` with the shuffled xz stream warm-started from
/// `prefix_view` (the source drop's [`prefix_view`] bytes).
pub fn compress_with_prefix_view(
    plaintext: &[u8],
    tunables: &CodecTunables,
    prefix_view: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let filtered = ByteShuffle::new(4).encode(plaintext);
    let inner = crate::codec::xz::compress_with_prefix(&filtered, tunables, prefix_view)?;
    composite::frame_filtered(filtered.len(), inner)
}

/// Decode a `shuffle+xz` container whose inner xz stream was
/// warm-started from `prefix_view`.
pub fn decompress_with_prefix_view(
    compressed: &[u8],
    expected_len: u32,
    prefix_view: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < 4 {
        return Err(CoreError::Corrupt {
            reason: "shuffle+xz: input too short for length prefix".into(),
        });
    }
    let filtered_len =
        u32::from_le_bytes([compressed[0], compressed[1], compressed[2], compressed[3]]);
    let filtered =
        crate::codec::xz::decompress_with_prefix(&compressed[4..], filtered_len, prefix_view)?;
    let plain = ByteShuffle::new(4).decode(&filtered);
    let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
        reason: format!("shuffle+xz: expected_len {expected_len} exceeds usize"),
    })?;
    if plain.len() != expected_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "shuffle+xz: decoded {} bytes, expected {expected_us}",
                plain.len()
            ),
        });
    }
    Ok(plain)
}

impl Codec for ShuffleXzCodec {
    fn id(&self) -> u8 {
        CODEC_SHUFFLE_XZ
    }

    fn name(&self) -> &'static str {
        "shuffle+xz"
    }

    fn min_compress_size(&self) -> usize {
        MIN_SHUFFLE_SIZE
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.compress_with_tunables(plaintext, &CodecTunables::default())
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        composite::filter_then_compress_with_tunables(plaintext, &self.filter, CODEC_XZ, tunables)
    }

    fn decompress(&self, compressed: &[u8], _expected_len: u32) -> Result<Vec<u8>, CoreError> {
        composite::decompress_then_filter(compressed, &self.filter, CODEC_XZ, "shuffle+xz")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress_with_tunables, decompress};

    /// Float32-looking payload: small values with clustered exponents
    /// and varying mantissas.
    fn weights(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // exponent in a narrow band around 125..=127, like |w| < 1
            let bytes = [
                (state & 0xFF) as u8,
                ((state >> 8) & 0xFF) as u8,
                (((state >> 16) & 0x07) | 0x20) as u8,
                (125 + (state >> 24) % 3) as u8,
            ];
            out.extend_from_slice(&bytes);
        }
        out.truncate(len);
        out
    }

    #[test]
    fn round_trips_byte_exact_and_beats_plain_xz_on_float32() {
        let plain = weights(512 * 1024 + 7 * 4);
        let compressed =
            compress_with_tunables(CODEC_SHUFFLE_XZ, &plain, &CodecTunables::default())
                .expect("compress");
        let back =
            decompress(CODEC_SHUFFLE_XZ, &compressed, plain.len() as u32).expect("decompress");
        assert_eq!(back, plain);
        let plain_xz =
            compress_with_tunables(CODEC_XZ, &plain, &CodecTunables::default()).expect("plain xz");
        assert!(
            compressed.len() < plain_xz.len(),
            "shuffled {} must beat plain xz {} on float32-like data",
            compressed.len(),
            plain_xz.len()
        );
    }

    #[test]
    fn the_inner_stream_follows_the_callers_tunables() {
        let plain = weights(256 * 1024);
        let tuned = CodecTunables {
            xz_dict_mb: 32,
            ..CodecTunables::default()
        };
        let compressed =
            compress_with_tunables(CODEC_SHUFFLE_XZ, &plain, &tuned).expect("compress");
        // Stream header 12 B, then the block header's dictionary
        // property byte at offset 16 of the inner xz stream, which
        // starts after the 4-byte filtered-length prefix.
        assert_eq!(compressed[4 + 16], 26, "32 MiB dictionary property code");
        assert_eq!(
            decompress(CODEC_SHUFFLE_XZ, &compressed, plain.len() as u32).expect("decompress"),
            plain
        );
    }

    #[test]
    fn truncated_input_is_rejected() {
        let plain = weights(4096);
        let compressed =
            compress_with_tunables(CODEC_SHUFFLE_XZ, &plain, &CodecTunables::default())
                .expect("compress");
        assert!(decompress(CODEC_SHUFFLE_XZ, &compressed[..3], plain.len() as u32).is_err());
        assert!(decompress(
            CODEC_SHUFFLE_XZ,
            &compressed[..compressed.len() - 4],
            plain.len() as u32
        )
        .is_err());
    }
}
