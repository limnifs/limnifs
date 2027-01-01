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
//! # Per-group item size (#634)
//!
//! The item size is chosen per plaintext, deterministically from the
//! bytes alone ([`choose_item_size`]): `ByteShuffle::new(4)` for 4-byte
//! elements (float32 / int32 — unchanged for every payload that
//! selected 4 before) and 8 for 8-byte element data (float64 / int64),
//! where item_size 4 interleaves the two halves of each element into
//! every lane instead of separating the sign/exponent byte.
//!
//! The choice is a bounded order-0 lane-purity probe over up to four
//! evenly spaced 64 KiB windows: the collision statistic
//! `P(s) = Σ_lanes (Σ_byte c² − M) / (s · M · (M − 1))` (higher = more
//! concentrated byte distributions per lane) is computed in exact
//! integer arithmetic for item_size 4 and 8, and 8 is selected only
//! when it beats 4 by at least 2%. Measurement on converted bf16/f16
//! checkpoints (the premise of the issue) showed item_size 4 is
//! already within 0.2% of the best size: 4 splits even and odd 2-byte
//! elements into equal pure lanes, so item_size 2 is not a win
//! (whisper-tiny bf16 64 MiB group: s4 43,868,680 B vs s2 43,943,040 B
//! (+0.17%) vs s8 43,783,292 B (−0.19%); gpt2 bf16: s4 172,175,324 B
//! vs s2 172,116,052 B (−0.03%) vs s8 172,315,676 B (+0.08%)), while
//! float64/int64 data gains 3–15% from item_size 8 (whisper-tiny f64
//! 16 MiB windows: s8 −4.9% relative to s4; synthetic int64 −3.0% to
//! −14.5%). `item_size` 2 is therefore never selected (the statistic
//! cannot exceed item_size 4's: 4's lanes are disjoint supersets of
//! 2's) but remains decodable because the stream is self-describing.
//!
//! Wire format is the shared composite pipeline — `[filtered_len: u32
//! LE][xz(filtered_bytes)]`, with the shuffle's self-describing
//! `[tag][item_size]` prefix inside the filtered stream — so it
//! decodes with the same reader path as `shuffle+zstd` (0x0E) and a
//! stock decoder reads the item size (2, 4 or 8) from the stream. The
//! one difference from the generic [`FilterCodecComposite`] is that
//! this codec forwards the caller's tunables to the inner xz stream,
//! so the weight-class group settings (pb 2, the 16 MiB dictionary)
//! apply to the shuffled payload exactly as they apply to the plain
//! one.
//!
//! A warm-start prefix view ([`prefix_view`], dictionary section v3)
//! is the shuffled stream of the *source* plaintext at the source's
//! chosen item size: writer and reader derive it from the same source
//! bytes with the same function. `item_size` was always 4 before
//! #634, so an older image can carry a warm-started consumer whose
//! prefix view is the item_size-4 shuffle of a source that now picks
//! 8; [`decompress_with_prefix_view`] falls back to the re-derived
//! item_size-4 view when the stream does not decode with the current
//! one, keeping those images byte-exact.

use omnizip::filters::shuffle::ByteShuffle;
use omnizip::filters::Filter;

use crate::codec::composite;
use crate::codec::{
    check_expected_len, Codec, CodecTunables, CoreError, CODEC_SHUFFLE_XZ, CODEC_XZ,
};

/// Below this the shuffle pass costs more than the xz stage saves.
const MIN_SHUFFLE_SIZE: usize = 512;

/// Bytes sampled per probe window (multiple of 8 — item boundaries).
const PROBE_WINDOW_BYTES: usize = 64 * 1024;
/// Windows sampled per plaintext, evenly spaced.
const PROBE_WINDOWS: usize = 4;
/// Below this the lane-purity probe is too noisy to justify leaving
/// item_size 4 (and a payload this small gains nothing from it).
const MIN_PROBE_BYTES: usize = 64 * 1024;
/// Select item_size 8 only when its lane-purity statistic beats
/// item_size 4's by at least 2% (measured: non-8-byte-element data
/// stays within 0.5%, float64/int64 data is 1.16×–1.99×).
const EIGHT_BYTE_LANE_GAIN_PERCENT: u128 = 2;

/// Byte-shuffle + the tuned XZ stream. The item size is chosen per
/// plaintext ([`choose_item_size`]) and recorded in the stream's own
/// `[tag][item_size]` header, so the decoder needs no config.
pub struct ShuffleXzCodec;

impl ShuffleXzCodec {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Default for ShuffleXzCodec {
    fn default() -> Self {
        Self::new()
    }
}

/// Pick the byte-shuffle item size for `plaintext`: 8 for 8-byte
/// element data (float64 / int64), else 4.
///
/// Deterministic from the bytes alone (writer and reader derive the
/// same value for the same plaintext): a bounded order-0 lane-purity
/// probe over up to [`PROBE_WINDOWS`] evenly spaced windows of at most
/// [`PROBE_WINDOW_BYTES`] bytes, in exact integer arithmetic. Returns 4
/// for payloads under [`MIN_PROBE_BYTES`] and never returns 2 (see the
/// module docs).
#[must_use]
pub fn choose_item_size(plaintext: &[u8]) -> usize {
    let aligned = plaintext.len() / 8 * 8;
    if aligned < MIN_PROBE_BYTES {
        return 4;
    }
    let window = (aligned / PROBE_WINDOWS).min(PROBE_WINDOW_BYTES) / 8 * 8;
    if window == 0 {
        return 4;
    }
    let span = aligned - window;
    let mut counts4 = [[0u64; 256]; 4];
    let mut counts8 = [[0u64; 256]; 8];
    let mut sampled: u128 = 0;
    let step = span / (PROBE_WINDOWS - 1);
    for i in 0..PROBE_WINDOWS {
        // Evenly spaced across the plaintext; the last window ends at
        // the aligned end. `step * i` cannot overflow (i <= 2).
        let mut off = if i + 1 == PROBE_WINDOWS {
            span
        } else {
            step * i
        };
        off -= off % 8;
        let chunk = &plaintext[off..off + window];
        for item in chunk.chunks_exact(8) {
            for (pos, &byte) in item.iter().enumerate() {
                counts8[pos][usize::from(byte)] += 1;
            }
            // item_size 4 lanes merge byte positions (0,4), (1,5),
            // (2,6), (3,7): the two 4-byte halves of each 8-byte item
            // land in the same lane.
            counts4[0][usize::from(item[0])] += 1;
            counts4[0][usize::from(item[4])] += 1;
            counts4[1][usize::from(item[1])] += 1;
            counts4[1][usize::from(item[5])] += 1;
            counts4[2][usize::from(item[2])] += 1;
            counts4[2][usize::from(item[6])] += 1;
            counts4[3][usize::from(item[3])] += 1;
            counts4[3][usize::from(item[7])] += 1;
        }
        sampled += u128::try_from(window).unwrap_or(0);
    }
    if sampled <= 8 {
        return 4;
    }
    // Unbiased collision estimator per lane: (Σ_b c² − M) / (M·(M−1))
    // with M = sampled / s samples per lane. P(s) = A_s · s / (N·(N−s))
    // where A_s = Σ_lanes Σ_b c² − N and N = sampled bytes; comparing
    // P(8) ≥ (1 + gain) · P(4) cross-multiplies into exact integers.
    let sum4: u128 = counts4
        .iter()
        .flatten()
        .map(|&c| u128::from(c) * u128::from(c))
        .sum();
    let sum8: u128 = counts8
        .iter()
        .flatten()
        .map(|&c| u128::from(c) * u128::from(c))
        .sum();
    let a4 = sum4.saturating_sub(sampled);
    let a8 = sum8.saturating_sub(sampled);
    if a4 == 0 || a8 == 0 {
        return 4;
    }
    let lhs = a8 * 8 * (sampled - 4) * 100;
    let rhs = a4 * 4 * (sampled - 8) * (100 + EIGHT_BYTE_LANE_GAIN_PERCENT);
    if lhs >= rhs {
        8
    } else {
        4
    }
}

/// The canonical warm-start prefix view of `plaintext` (#557): the
/// shuffled stream the codec's inner xz stream reads (the byte-shuffle
/// output at [`choose_item_size`]'s item size, its self-describing
/// `[tag][item_size]` prefix included). Deterministic from the bytes
/// alone; payloads that select item_size 4 keep the exact view they
/// had before #634.
#[must_use]
pub fn prefix_view(plaintext: &[u8]) -> Vec<u8> {
    ByteShuffle::new(choose_item_size(plaintext)).encode(plaintext)
}

/// Compress `plaintext` with the shuffled xz stream warm-started from
/// `prefix_view` (the source drop's [`prefix_view`] bytes).
pub fn compress_with_prefix_view(
    plaintext: &[u8],
    tunables: &CodecTunables,
    prefix_view: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let filtered = ByteShuffle::new(choose_item_size(plaintext)).encode(plaintext);
    let inner = crate::codec::xz::compress_with_prefix(&filtered, tunables, prefix_view)?;
    composite::frame_filtered(filtered.len(), inner)
}

/// Undo a non-4 prefix view back to the legacy item_size-4 view: the
/// view is the shuffled source plaintext, so decode it and re-shuffle
/// at item_size 4 (what every writer emitted before #634). `None`
/// when `view` is already an item_size-4 stream (or not a byte-shuffle
/// stream at all — nothing to fall back to).
fn legacy_item_size_4_view(view: &[u8]) -> Option<Vec<u8>> {
    if view.len() < 2 || view[0] != 0 || view[1] != 8 {
        return None;
    }
    let source = ByteShuffle::new(8).decode(view);
    Some(ByteShuffle::new(4).encode(&source))
}

/// Decode a `shuffle+xz` container whose inner xz stream was
/// warm-started from `prefix_view`.
///
/// A stream written before #634 always used an item_size-4 prefix
/// view; if the current source plaintext selects item_size 8, the
/// stream fails to decode with that view and is retried once with the
/// legacy item_size-4 view re-derived from it (the xz block CRC32
/// rejects a wrong dictionary, so a successful decode is a real one).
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
    let inner = &compressed[4..];
    let filtered = match crate::codec::xz::decompress_with_prefix(inner, filtered_len, prefix_view)
    {
        Ok(filtered) => filtered,
        Err(err) => match legacy_item_size_4_view(prefix_view) {
            Some(legacy) => crate::codec::xz::decompress_with_prefix(inner, filtered_len, &legacy)
                .map_err(|_| err)?,
            None => return Err(err),
        },
    };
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
        let filter = ByteShuffle::new(choose_item_size(plaintext));
        composite::filter_then_compress_with_tunables(plaintext, &filter, CODEC_XZ, tunables)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        // The filter's decode reads the item size from the filtered
        // stream's header, so one decoder handles 2, 4 and 8.
        let out = composite::decompress_then_filter(
            compressed,
            &ByteShuffle::new(4),
            CODEC_XZ,
            "shuffle+xz",
        )?;
        check_expected_len("shuffle+xz", out, expected_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress_with_prefix, decompress_with_prefix, derive_prefix};
    use crate::codec::{compress_with_tunables, decompress, CodecTunables as Tunables, CODEC_XZ};

    /// xorshift64 stream (deterministic, no RNG dependency).
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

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

    /// Float64-looking payload cast from the float32 weight
    /// distribution (clustered sign/exponent byte in position 7).
    fn f64_weights(len: usize, seed: u64) -> Vec<u8> {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ seed);
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            let state = rng.next();
            let bits = [
                (state & 0xFF) as u8,
                ((state >> 8) & 0xFF) as u8,
                (((state >> 16) & 0x07) | 0x20) as u8,
                (125 + (state >> 24) % 3) as u8,
            ];
            let v = f32::from_bits(u32::from_le_bytes(bits));
            out.extend_from_slice(&f64::from(v).to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// int64 token-id-looking payload: small non-negative values.
    fn int64_ids(len: usize) -> Vec<u8> {
        let mut rng = Rng(0x1234_5678_9ABC_DEF0);
        let mut out = Vec::with_capacity(len + 8);
        while out.len() < len {
            let v = (rng.next() % 50_257) as i64;
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.truncate(len);
        out
    }

    /// float16/bfloat16-looking payload: 2-byte elements with a narrow
    /// clustered high byte and a full-entropy low byte.
    fn f16_weights(len: usize) -> Vec<u8> {
        let mut rng = Rng(0x0F16_0F16_0F16_0F16);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let state = rng.next();
            out.push((state & 0xFF) as u8);
            out.push((0x3C + (state >> 24) % 3) as u8);
        }
        out.truncate(len);
        out
    }

    /// Text-like payload: repeated lines with a shared vocabulary.
    fn text_payload(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len + 64);
        let mut i = 0usize;
        while out.len() < len {
            out.extend_from_slice(
                format!("line {i}: the quick brown fox jumps over the lazy dog\n").as_bytes(),
            );
            i += 1;
        }
        out.truncate(len);
        out
    }

    /// max-ratio weight-class group tunables (preset 5, lc 4, pb 2).
    fn weight_tunables() -> Tunables {
        Tunables {
            xz_level: 5,
            xz_nice_match: 64,
            xz_lc: Some(4),
            xz_pb: Some(2),
            xz_greedy_match_len: 64,
            xz_skip_insert_stride: 2,
            ..Tunables::default()
        }
    }

    /// Build a `shuffle+xz` container around a filtered stream exactly
    /// as the codec frames it (used to forge item_size 2/4/8 streams
    /// and pre-#634 item_size-4 warm streams).
    fn frame_filtered_xz(filtered: &[u8], tunables: &Tunables) -> Vec<u8> {
        let inner = compress_with_tunables(CODEC_XZ, filtered, tunables).expect("inner xz");
        composite::frame_filtered(filtered.len(), inner).expect("frame")
    }

    #[test]
    fn round_trips_byte_exact_and_beats_plain_xz_on_float32() {
        let plain = weights(512 * 1024 + 7 * 4);
        let compressed = compress_with_tunables(CODEC_SHUFFLE_XZ, &plain, &Tunables::default())
            .expect("compress");
        let back =
            decompress(CODEC_SHUFFLE_XZ, &compressed, plain.len() as u32).expect("decompress");
        assert_eq!(back, plain);
        let plain_xz =
            compress_with_tunables(CODEC_XZ, &plain, &Tunables::default()).expect("plain xz");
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
        let tuned = Tunables {
            xz_dict_mb: 32,
            ..Tunables::default()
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
        let compressed = compress_with_tunables(CODEC_SHUFFLE_XZ, &plain, &Tunables::default())
            .expect("compress");
        assert!(decompress(CODEC_SHUFFLE_XZ, &compressed[..3], plain.len() as u32).is_err());
        assert!(decompress(
            CODEC_SHUFFLE_XZ,
            &compressed[..compressed.len() - 4],
            plain.len() as u32
        )
        .is_err());
    }

    #[test]
    fn decodes_item_size_2_4_and_8_streams() {
        // The shuffle stream is self-describing: the stock decoder
        // reads the item size from its `[tag][item_size]` header, so
        // one codec id carries 2, 4 and 8. Include a partial tail.
        let mut rng = Rng(0xC0FF_EE00_1234_5678);
        let plain: Vec<u8> = (0..100_003).map(|_| (rng.next() & 0xFF) as u8).collect();
        let tunables = Tunables::default();
        for item_size in [2usize, 4, 8] {
            let filtered = ByteShuffle::new(item_size).encode(&plain);
            assert_eq!(filtered[1], u8::try_from(item_size).expect("fits u8"));
            let container = frame_filtered_xz(&filtered, &tunables);
            let back = decompress(CODEC_SHUFFLE_XZ, &container, plain.len() as u32)
                .expect("decode stream");
            assert_eq!(back, plain, "item_size {item_size} round trip");
        }
    }

    #[test]
    fn choose_item_size_picks_8_for_8_byte_elements_and_4_otherwise() {
        let f64_plain = f64_weights(256 * 1024, 1);
        let i64_plain = int64_ids(256 * 1024);
        assert_eq!(choose_item_size(&f64_plain), 8, "float64-like");
        assert_eq!(choose_item_size(&i64_plain), 8, "int64-like");
        assert_eq!(choose_item_size(&f64_plain), choose_item_size(&f64_plain));

        assert_eq!(choose_item_size(&weights(256 * 1024)), 4, "float32-like");
        assert_eq!(
            choose_item_size(&f16_weights(256 * 1024)),
            4,
            "f16/bf16-like"
        );
        assert_eq!(choose_item_size(&text_payload(256 * 1024)), 4, "text");
        let mut rng = Rng(0xDEAD_BEEF_CAFE_F00D);
        let random: Vec<u8> = (0..256 * 1024).map(|_| (rng.next() & 0xFF) as u8).collect();
        assert_eq!(choose_item_size(&random), 4, "random bytes");
        // Payloads below the probe floor keep the pre-#634 size.
        assert_eq!(choose_item_size(&f64_weights(1024, 2)), 4, "tiny payload");
        assert_eq!(choose_item_size(b""), 4, "empty");
    }

    #[test]
    fn item_size_8_compression_beats_item_size_4_and_plain_xz_on_float64() {
        let plain = f64_weights(128 * 1024 + 3 * 8, 7);
        let tunables = weight_tunables();
        let chosen = compress_with_tunables(CODEC_SHUFFLE_XZ, &plain, &tunables).expect("chosen");
        // The encode really emitted an item_size-8 shuffle stream.
        let filtered_len = u32::from_le_bytes([chosen[0], chosen[1], chosen[2], chosen[3]]);
        let filtered =
            crate::codec::decompress(CODEC_XZ, &chosen[4..], filtered_len).expect("inner xz");
        assert_eq!(filtered[1], 8, "chosen stream carries item_size 8");
        assert_eq!(filtered.len(), plain.len() + 2);
        let back = decompress(CODEC_SHUFFLE_XZ, &chosen, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);

        let filtered4 = ByteShuffle::new(4).encode(&plain);
        let at4 = frame_filtered_xz(&filtered4, &tunables);
        let plain_xz = compress_with_tunables(CODEC_XZ, &plain, &tunables).expect("plain xz");
        assert!(
            chosen.len() < at4.len(),
            "item_size 8 ({}) must beat item_size 4 ({}) on float64-like data",
            chosen.len(),
            at4.len()
        );
        assert!(
            chosen.len() < plain_xz.len(),
            "item_size 8 ({}) must beat plain xz ({}) on float64-like data",
            chosen.len(),
            plain_xz.len()
        );
    }

    #[test]
    fn prefix_view_is_unchanged_for_item_size_4_payloads() {
        // Byte-exact pinned fixture: the item_size-4 shuffle of
        // `limnifs-634-fixture` (header [0,4], four byte lanes of the
        // 16-byte body, then the 3-byte tail).
        assert_eq!(
            prefix_view(b"limnifs-634-fixture"),
            vec![
                0, 4, 108, 105, 54, 102, 105, 102, 51, 105, 109, 115, 52, 120, 110, 45, 45, 116,
                117, 114, 101
            ]
        );
        for plain in [
            weights(128 * 1024),
            f16_weights(128 * 1024),
            text_payload(128 * 1024),
        ] {
            assert_eq!(choose_item_size(&plain), 4);
            let view = prefix_view(&plain);
            assert_eq!(
                view,
                ByteShuffle::new(4).encode(&plain),
                "item_size-4 payloads keep the exact pre-#634 prefix view"
            );
            assert_eq!(view, prefix_view(&plain), "deterministic");
            assert_eq!(
                derive_prefix(CODEC_SHUFFLE_XZ, &plain).expect("derived view"),
                view,
                "derive_prefix agrees with prefix_view"
            );
        }
    }

    #[test]
    fn warm_start_round_trips_with_item_size_8_prefix_view() {
        let source = f64_weights(128 * 1024, 11);
        let mut target = source.clone();
        target.extend_from_slice(&f64_weights(32 * 1024, 12));
        let tunables = weight_tunables();
        let view = derive_prefix(CODEC_SHUFFLE_XZ, &source).expect("view");
        assert_eq!(view, prefix_view(&source));
        assert_eq!(view[1], 8, "float64 source derives an item_size-8 view");

        let compressed = compress_with_prefix(CODEC_SHUFFLE_XZ, &target, &tunables, &source)
            .expect("warm compress");
        let back = decompress_with_prefix(
            CODEC_SHUFFLE_XZ,
            &compressed,
            u32::try_from(target.len()).expect("fits u32"),
            &source,
        )
        .expect("warm decompress");
        assert_eq!(back, target);

        // A different source fails closed (no silent wrong bytes).
        let other = f64_weights(128 * 1024, 99);
        assert!(decompress_with_prefix(
            CODEC_SHUFFLE_XZ,
            &compressed,
            u32::try_from(target.len()).expect("fits u32"),
            &other,
        )
        .is_err());
    }

    #[test]
    fn legacy_item_size_4_warm_streams_still_decode() {
        // Pre-#634 writer: prefix view and target stream both used
        // item_size 4 even for an 8-byte-element source that now
        // selects 8.
        let source = f64_weights(128 * 1024, 21);
        let target = f64_weights(32 * 1024, 22);
        let tunables = weight_tunables();
        let legacy_view = ByteShuffle::new(4).encode(&source);
        let filtered_old = ByteShuffle::new(4).encode(&target);
        let inner = crate::codec::xz::compress_with_prefix(&filtered_old, &tunables, &legacy_view)
            .expect("legacy inner xz");
        let container = composite::frame_filtered(filtered_old.len(), inner).expect("frame");

        let new_view = prefix_view(&source);
        assert_eq!(new_view[1], 8, "the current derivation selects item_size 8");
        assert_ne!(new_view, legacy_view);

        let back = decompress_with_prefix_view(
            &container,
            u32::try_from(target.len()).expect("fits u32"),
            &new_view,
        )
        .expect("legacy warm stream decodes through the item_size-4 fallback");
        assert_eq!(back, target);
    }
}
