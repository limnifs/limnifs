//! Shuffle+ZSTD composite codec (id 0x0E): byte-shuffle then ZSTD.
//!
//! Same transposition idea as `shuffle+lz4`, with ZSTD's stronger
//! entropy stage for numeric arrays that LZ4's match finder handles
//! poorly. Wire format is the shared composite pipeline:
//! `[filtered_len: u32 LE][zstd(filtered_bytes)]`, with the shuffle's
//! self-describing `[tag][item_size]` prefix inside the filtered
//! stream. ZSTD decodes at >500 MB/s, so for byte-shuffled weight data
//! this codec reaches `shuffle+xz`-class ratio at ~30–100× the decode
//! speed of LZMA (#658).
//!
//! Unlike the generic [`FilterCodecComposite`](crate::codec::composite::FilterCodecComposite),
//! this codec forwards the caller's tunables to the inner zstd stream
//! (the `shuffle+xz` pattern), so a profile's
//! `codec_tunables.zstd.quality` — `max-ratio`'s 19 (`Better`) — reaches
//! it instead of the Fastest default. The item size is chosen per
//! plaintext exactly as `shuffle+xz` does ([`choose_item_size`]: 4 for
//! 4-byte elements, 8 for 8-byte element data), and the decoder reads
//! the item size from the stream's own `[tag][item_size]` header, so
//! every stream (old item_size-4 streams included) decodes unchanged.

use omnizip::filters::shuffle::ByteShuffle;
use omnizip::filters::Filter;

use crate::codec::composite;
use crate::codec::shuffle_xz::choose_item_size;
use crate::codec::{
    check_expected_len, Codec, CodecTunables, CoreError, CODEC_SHUFFLE_ZSTD, CODEC_ZSTD,
};

/// Below this the shuffle pass costs more than the zstd stage saves.
const MIN_SHUFFLE_SIZE: usize = 512;

/// Shuffle+ZSTD composite with the profile's zstd tunables reaching
/// the inner stream.
pub struct ShuffleZstdCodec;

impl ShuffleZstdCodec {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for ShuffleZstdCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl Codec for ShuffleZstdCodec {
    fn id(&self) -> u8 {
        CODEC_SHUFFLE_ZSTD
    }

    fn name(&self) -> &'static str {
        "shuffle+zstd"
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
        let filter = ByteShuffle::new(choose_item_size(plaintext));
        composite::filter_then_compress_with_tunables(plaintext, &filter, CODEC_ZSTD, tunables)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        // The filter's decode reads the item size from the filtered
        // stream's header, so one decoder handles 2, 4 and 8.
        let out = composite::decompress_then_filter(
            compressed,
            &ByteShuffle::new(4),
            CODEC_ZSTD,
            "shuffle+zstd",
        )?;
        check_expected_len("shuffle+zstd", out, expected_len)
    }
}

/// ByteShuffle + ZSTD.
#[must_use]
pub fn shuffle_zstd() -> ShuffleZstdCodec {
    ShuffleZstdCodec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress, decompress};

    fn weights(len: usize) -> Vec<u8> {
        // float16-looking payload: exponent bytes cluster, mantissas vary.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len / 2 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mantissa = (state & 0x03FF) as u16;
            let exponent = ((state >> 10) & 0x1F) as u16;
            let sign = ((state >> 15) & 1) as u16;
            let v = (sign << 15) | (exponent << 10) | mantissa;
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }

    #[test]
    fn round_trips_with_tunables() {
        let data = weights(2 * 1024 * 1024);
        let tunables = CodecTunables {
            zstd_quality: 19,
            ..CodecTunables::default()
        };
        let comp = ShuffleZstdCodec
            .compress_with_tunables(&data, &tunables)
            .expect("compress");
        let back = ShuffleZstdCodec
            .decompress(&comp, data.len() as u32)
            .expect("decompress");
        assert_eq!(back, data);
        // Deterministic: same input + tunables → identical bytes.
        let again = ShuffleZstdCodec
            .compress_with_tunables(&data, &tunables)
            .expect("compress again");
        assert_eq!(comp, again);
    }

    #[test]
    fn higher_quality_never_loses_to_fastest() {
        let data = weights(512 * 1024);
        let fast = compress(CODEC_SHUFFLE_ZSTD, &data).expect("fast");
        let q19 = ShuffleZstdCodec
            .compress_with_tunables(
                &data,
                &CodecTunables {
                    zstd_quality: 19,
                    ..CodecTunables::default()
                },
            )
            .expect("q19");
        assert!(
            q19.len() <= fast.len(),
            "q19 {} <= fastest {}",
            q19.len(),
            fast.len()
        );
        let back = decompress(CODEC_SHUFFLE_ZSTD, &q19, data.len() as u32).expect("decode q19");
        assert_eq!(back, data);
    }

    #[test]
    fn item_size_8_payload_round_trips() {
        // 8-byte elements: lane-purity probe selects item_size 8; the
        // stream's own header tells the decoder.
        let mut data = Vec::with_capacity(256 * 1024);
        for i in 0..32 * 1024u64 {
            let hi = (i % 16) << 8;
            let lo = i.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            data.extend_from_slice(&(hi | (lo & 0xFF)).to_be_bytes());
        }
        let comp = ShuffleZstdCodec
            .compress_with_tunables(&data, &CodecTunables::default())
            .expect("compress");
        let back = decompress(CODEC_SHUFFLE_ZSTD, &comp, data.len() as u32).expect("decode");
        assert_eq!(back, data);
    }
}
