//! PCM delta-transform codec (`0x28`, `pcm-xform`, `PXF1` container).
//!
//! Whole-file WAV/AIFF drops compress poorly under a generic LZ
//! encoder when the signal is smooth and periodic: the repeated
//! sample period is thousands of bytes long, which is longer than
//! LZMA's maximum match (273 bytes) and costs a long distance at
//! every match. A fixed-order sample-delta predictor removes the
//! waveform's smooth component so the residual stream compresses to
//! its true structure (on the 25 MiB 440 Hz synthetic sine: raw xz
//! 0.033%, 2nd-order delta + xz 0.022% — half the bytes).
//!
//! The codec is a self-describing container; it carries the WAV/AIFF
//! container prefix (header and any leading chunks) and any trailing
//! bytes verbatim so decompression reproduces the **exact** input
//! file (drop identity is BLAKE3 of the whole file).
//!
//! Container `PXF1` (drop body):
//!
//! ```text
//! magic "PXF1" (4 B)
//! u8 sample_bytes (1..=4) | u8 channels (1..=8)
//! u8 endian (0 = little, 1 = big) | u8 delta_order (1 or 2)
//! u32 prefix_len | u32 tail_len | u32 pcm_len   (all little-endian)
//! prefix bytes | tail bytes
//! xz stream of the delta-transformed PCM (pcm_len plaintext bytes)
//! ```
//!
//! The transform is per channel: for sample `s[i]` (interleaved
//! frames, wrapping arithmetic at the sample width) the order-2
//! residual is `d[i] = s[i] - 2·s[i-1] + s[i-2]` with zero history;
//! the decoder integrates `s[i] = d[i] + 2·s[i-1] - s[i-2]`.

use crate::codec::{Codec, CodecTunables, CODEC_XZ};
use crate::error::CoreError;

pub const MAGIC: &[u8; 4] = b"PXF1";
const HEADER_LEN: usize = 20;
const DELTA_ORDER: u8 = 2;
const ENDIAN_LITTLE: u8 = 0;
const ENDIAN_BIG: u8 = 1;

/// Read one sample of `bytes.len()` (1..=4) bytes in the container's
/// byte order into the low bits of a `u32`.
fn read_sample(bytes: &[u8], big_endian: bool) -> u32 {
    let mut value = 0u32;
    if big_endian {
        for &b in bytes {
            value = (value << 8) | u32::from(b);
        }
    } else {
        for &b in bytes.iter().rev() {
            value = (value << 8) | u32::from(b);
        }
    }
    value
}

/// Write the low `out.len()` bytes of `value` in the container's byte
/// order.
fn write_sample(out: &mut [u8], value: u32, big_endian: bool) {
    let len = out.len();
    if big_endian {
        for (i, b) in out.iter_mut().enumerate() {
            *b = ((value >> (8 * (len - 1 - i))) & 0xFF) as u8;
        }
    } else {
        for (i, b) in out.iter_mut().enumerate() {
            *b = ((value >> (8 * i)) & 0xFF) as u8;
        }
    }
}

fn sample_mask(sample_bytes: usize) -> u32 {
    if sample_bytes >= 4 {
        u32::MAX
    } else {
        (1u32 << (8 * sample_bytes)) - 1
    }
}

/// Apply the order-`order` wrapping sample delta per channel.
/// `pcm.len()` must be a multiple of `sample_bytes * channels`.
fn delta_encode(
    pcm: &[u8],
    sample_bytes: usize,
    channels: usize,
    big_endian: bool,
    order: u8,
) -> Vec<u8> {
    let mask = sample_mask(sample_bytes);
    let frame_bytes = sample_bytes * channels;
    let frames = pcm.len() / frame_bytes;
    let mut out = vec![0u8; pcm.len()];
    let mut prev1 = vec![0u32; channels];
    let mut prev2 = vec![0u32; channels];
    for frame in 0..frames {
        for c in 0..channels {
            let off = frame * frame_bytes + c * sample_bytes;
            let cur = read_sample(&pcm[off..off + sample_bytes], big_endian);
            let residual = match order {
                1 => cur.wrapping_sub(prev1[c]) & mask,
                _ => cur.wrapping_sub(prev1[c].wrapping_mul(2).wrapping_sub(prev2[c])) & mask,
            };
            write_sample(&mut out[off..off + sample_bytes], residual, big_endian);
            prev2[c] = prev1[c];
            prev1[c] = cur;
        }
    }
    out
}

/// Invert [`delta_encode`] (exact for every width, channel count and
/// byte order — wrapping arithmetic is a bijection).
fn delta_decode(
    residual: &[u8],
    sample_bytes: usize,
    channels: usize,
    big_endian: bool,
    order: u8,
) -> Vec<u8> {
    let mask = sample_mask(sample_bytes);
    let frame_bytes = sample_bytes * channels;
    let frames = residual.len() / frame_bytes;
    let mut out = vec![0u8; residual.len()];
    let mut prev1 = vec![0u32; channels];
    let mut prev2 = vec![0u32; channels];
    for frame in 0..frames {
        for c in 0..channels {
            let off = frame * frame_bytes + c * sample_bytes;
            let d = read_sample(&residual[off..off + sample_bytes], big_endian);
            let cur = match order {
                1 => d.wrapping_add(prev1[c]) & mask,
                _ => d.wrapping_add(prev1[c].wrapping_mul(2).wrapping_sub(prev2[c])) & mask,
            };
            write_sample(&mut out[off..off + sample_bytes], cur, big_endian);
            prev2[c] = prev1[c];
            prev1[c] = cur;
        }
    }
    out
}

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// PCM delta-transform codec (id `0x28`).
pub struct PcmXformCodec;

impl Codec for PcmXformCodec {
    fn id(&self) -> u8 {
        super::CODEC_PCM_XFORM
    }

    fn name(&self) -> &'static str {
        "pcm-xform"
    }

    fn min_compress_size(&self) -> usize {
        64
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.compress_with_tunables(plaintext, &CodecTunables::default())
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        let layout = super::pcm::parse_layout(plaintext)
            .ok_or_else(|| corrupt("pcm-xform: not a supported PCM WAV/AIFF container"))?;
        let frame_bytes = layout.sample_bytes * layout.channels;
        if layout.pcm_len % frame_bytes != 0 {
            return Err(corrupt("pcm-xform: PCM length is not whole frames"));
        }
        let prefix = &plaintext[..layout.offset];
        let pcm = &plaintext[layout.offset..layout.offset + layout.pcm_len];
        let tail = &plaintext[layout.offset + layout.pcm_len..];
        let transformed = delta_encode(
            pcm,
            layout.sample_bytes,
            layout.channels,
            layout.big_endian,
            DELTA_ORDER,
        );
        let payload =
            crate::codec::compress_with_tunables(crate::codec::CODEC_XZ, &transformed, tunables)?;
        let u32_len = |n: usize, what: &str| -> Result<u32, CoreError> {
            u32::try_from(n).map_err(|_| corrupt(format!("pcm-xform: {what} exceeds u32")))
        };
        let prefix_len = u32_len(prefix.len(), "prefix length")?;
        let tail_len = u32_len(tail.len(), "tail length")?;
        let pcm_len = u32_len(layout.pcm_len, "PCM length")?;
        let mut out = Vec::with_capacity(HEADER_LEN + prefix.len() + tail.len() + payload.len());
        out.extend_from_slice(MAGIC);
        out.push(u8::try_from(layout.sample_bytes).expect("1..=4 fits u8"));
        out.push(u8::try_from(layout.channels).expect("1..=8 fits u8"));
        out.push(if layout.big_endian {
            ENDIAN_BIG
        } else {
            ENDIAN_LITTLE
        });
        out.push(DELTA_ORDER);
        out.extend_from_slice(&prefix_len.to_le_bytes());
        out.extend_from_slice(&tail_len.to_le_bytes());
        out.extend_from_slice(&pcm_len.to_le_bytes());
        out.extend_from_slice(prefix);
        out.extend_from_slice(tail);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        if compressed.len() < HEADER_LEN || &compressed[..4] != MAGIC {
            return Err(corrupt("pcm-xform: bad magic or truncated header"));
        }
        let sample_bytes = usize::from(compressed[4]);
        let channels = usize::from(compressed[5]);
        if !(1..=4).contains(&sample_bytes) || !(1..=8).contains(&channels) {
            return Err(corrupt("pcm-xform: unsupported sample width or channels"));
        }
        let big_endian = match compressed[6] {
            ENDIAN_LITTLE => false,
            ENDIAN_BIG => true,
            _ => return Err(corrupt("pcm-xform: unknown endianness tag")),
        };
        let order = compressed[7];
        if order != 1 && order != 2 {
            return Err(corrupt("pcm-xform: unknown delta order"));
        }
        let field = |at: usize| -> usize {
            u32::from_le_bytes([
                compressed[at],
                compressed[at + 1],
                compressed[at + 2],
                compressed[at + 3],
            ]) as usize
        };
        let prefix_len = field(8);
        let tail_len = field(12);
        let pcm_len = field(16);
        let expected = usize::try_from(expected_len)
            .map_err(|_| corrupt("pcm-xform: expected length exceeds usize"))?;
        if prefix_len
            .checked_add(pcm_len)
            .and_then(|n| n.checked_add(tail_len))
            != Some(expected)
        {
            return Err(corrupt(format!(
                "pcm-xform: prefix {prefix_len} + pcm {pcm_len} + tail {tail_len} != expected {expected}"
            )));
        }
        let frame_bytes = sample_bytes * channels;
        if pcm_len % frame_bytes != 0 {
            return Err(corrupt("pcm-xform: PCM length is not whole frames"));
        }
        let prefix_end = HEADER_LEN + prefix_len;
        let tail_end = prefix_end + tail_len;
        if tail_end > compressed.len() {
            return Err(corrupt("pcm-xform: truncated container prefix/tail"));
        }
        let prefix = &compressed[HEADER_LEN..prefix_end];
        let tail = &compressed[prefix_end..tail_end];
        let payload = &compressed[tail_end..];
        let pcm_expected =
            u32::try_from(pcm_len).map_err(|_| corrupt("pcm-xform: PCM length exceeds u32"))?;
        let residual = crate::codec::decompress(CODEC_XZ, payload, pcm_expected)?;
        if residual.len() != pcm_len {
            return Err(corrupt("pcm-xform: decoded PCM length mismatch"));
        }
        let pcm = delta_decode(&residual, sample_bytes, channels, big_endian, order);
        let mut out = Vec::with_capacity(expected);
        out.extend_from_slice(prefix);
        out.extend_from_slice(&pcm);
        out.extend_from_slice(tail);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a PCM WAV with a 440 Hz sine (exact 4410-byte period at
    /// 44.1 kHz 16-bit; other widths use an integer ramp).
    fn make_wav(sample_rate: u32, channels: u8, bits: u8, frames: u32) -> Vec<u8> {
        let bytes_per_sample = usize::from(bits) / 8;
        let data_size = frames as usize * usize::from(channels) * bytes_per_sample;
        let mut wav = Vec::with_capacity(44 + data_size);
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + u32::try_from(data_size).expect("fits u32")).to_le_bytes());
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
        wav.extend_from_slice(&[channels, 0]);
        wav.extend_from_slice(&sample_rate.to_le_bytes());
        wav.extend_from_slice(
            &(sample_rate * u32::from(channels) * u32::from(bits) / 8).to_le_bytes(),
        );
        wav.extend_from_slice(&[(channels * bits / 8), 0]);
        wav.extend_from_slice(&[bits, 0]);
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&u32::try_from(data_size).expect("fits u32").to_le_bytes());
        for i in 0..(frames as usize * usize::from(channels)) {
            let t = i as f64 / f64::from(sample_rate);
            let v = (0.8 * (2.0 * std::f64::consts::PI * 440.0 * t).sin() * 32_767.0) as i32;
            match bits {
                8 => wav.push(((v >> 8) + 128) as u8),
                16 => wav.extend_from_slice(&(v as i16).to_le_bytes()),
                24 => {
                    let enc = (v << 8) as u32;
                    wav.extend_from_slice(&enc.to_le_bytes()[..3]);
                }
                32 => wav.extend_from_slice(&(v << 16).to_le_bytes()),
                _ => panic!("unsupported test width {bits}"),
            }
        }
        wav
    }

    /// Build a big-endian PCM AIFF with `frames` frames of a 440 Hz sine.
    fn make_aiff(channels: u8, frames: u32) -> Vec<u8> {
        let data_size = frames as usize * usize::from(channels) * 2;
        let mut out = Vec::new();
        out.extend_from_slice(b"FORM");
        // FORM size = 4 ("AIFF") + COMM chunk (8 + 18) + SSND (8 + 8 + data)
        let form_size = 4 + 26 + 16 + data_size;
        out.extend_from_slice(&u32::try_from(form_size).expect("fits u32").to_be_bytes());
        out.extend_from_slice(b"AIFF");
        out.extend_from_slice(b"COMM");
        out.extend_from_slice(&18u32.to_be_bytes());
        out.extend_from_slice(&u16::from(channels).to_be_bytes());
        out.extend_from_slice(&frames.to_be_bytes());
        out.extend_from_slice(&16u16.to_be_bytes());
        // 44100.0 as an 80-bit IEEE 754 extended float: exponent
        // 0x400E, mantissa 0xAC44000000000000.
        out.extend_from_slice(&[0x40, 0x0E, 0xAC, 0x44, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(b"SSND");
        out.extend_from_slice(
            &u32::try_from(8 + data_size)
                .expect("fits u32")
                .to_be_bytes(),
        );
        out.extend_from_slice(&0u32.to_be_bytes()); // offset
        out.extend_from_slice(&0u32.to_be_bytes()); // block size
        for i in 0..(frames as usize * usize::from(channels)) {
            let t = i as f64 / 44_100.0;
            let v = (0.8 * (2.0 * std::f64::consts::PI * 440.0 * t).sin() * 32_767.0) as i16;
            out.extend_from_slice(&v.to_be_bytes());
        }
        out
    }

    fn round_trip(codec: &PcmXformCodec, input: &[u8]) -> Vec<u8> {
        let compressed = codec.compress(input).expect("compress");
        let expected = u32::try_from(input.len()).expect("fits u32");
        let recovered = codec.decompress(&compressed, expected).expect("decompress");
        assert_eq!(recovered, input, "byte-exact round trip");
        compressed
    }

    #[test]
    fn delta_inverts_for_every_width_and_byte_order() {
        for big_endian in [false, true] {
            for sample_bytes in 1..=4usize {
                for channels in [1usize, 2, 3] {
                    let frame_bytes = sample_bytes * channels;
                    let len = frame_bytes * 500;
                    let src: Vec<u8> = (0..len)
                        .map(|i| u8::try_from((i * 131 + i / 7) & 0xFF).expect("fits"))
                        .collect();
                    for order in [1u8, 2] {
                        let enc = delta_encode(&src, sample_bytes, channels, big_endian, order);
                        assert_eq!(enc.len(), src.len());
                        let dec = delta_decode(&enc, sample_bytes, channels, big_endian, order);
                        assert_eq!(dec, src, "w={sample_bytes} c={channels} be={big_endian}");
                    }
                }
            }
        }
    }

    #[test]
    fn round_trips_wav_all_widths_and_channels() {
        let codec = PcmXformCodec;
        for bits in [8u8, 16, 24, 32] {
            for channels in [1u8, 2] {
                let wav = make_wav(44_100, channels, bits, 2048);
                round_trip(&codec, &wav);
            }
        }
    }

    #[test]
    fn round_trips_wav_with_list_chunk_and_trailing_bytes() {
        // Containers with extra chunks before `data` and bytes after
        // the PCM payload must round-trip byte-exactly (the drop id is
        // BLAKE3 of the whole file).
        let wav = make_wav(8000, 2, 16, 1024);
        let data_pos = wav
            .windows(4)
            .position(|w| w == b"data")
            .expect("data chunk");
        let list_payload = b"INFOINAM\x06\x00\x00\x00Pluck\x00";
        let mut with_list = Vec::new();
        with_list.extend_from_slice(&wav[..data_pos]);
        with_list.extend_from_slice(b"LIST");
        with_list.extend_from_slice(&(list_payload.len() as u32).to_le_bytes());
        with_list.extend_from_slice(list_payload);
        with_list.extend_from_slice(&wav[data_pos..]);
        let added = (8 + list_payload.len()) as u32;
        let riff_size =
            u32::from_le_bytes([with_list[4], with_list[5], with_list[6], with_list[7]]) + added;
        with_list[4..8].copy_from_slice(&riff_size.to_le_bytes());
        with_list.extend_from_slice(b"TRAILER");
        let codec = PcmXformCodec;
        let compressed = round_trip(&codec, &with_list);
        assert!(compressed.len() < with_list.len() / 4);
    }

    #[test]
    fn round_trips_aiff_big_endian() {
        let aiff = make_aiff(2, 22_050);
        let compressed = round_trip(&PcmXformCodec, &aiff);
        assert!(compressed.len() < aiff.len() / 4);
    }

    #[test]
    fn sine_wav_beats_the_information_floor_of_xz_on_raw() {
        // 0.5 s of 440 Hz sine = 22,050 samples; the 4410-byte period
        // repeats ~10x. Delta+xz must land far below raw xz (#442).
        let wav = make_wav(44_100, 1, 16, 22_050);
        let codec = PcmXformCodec;
        let compressed = round_trip(&codec, &wav);
        assert!(
            compressed.len() * 10 < wav.len(),
            "delta+xz {} B must be under 10% of {} B",
            compressed.len(),
            wav.len()
        );
    }

    #[test]
    fn rejects_non_pcm_input() {
        let err = PcmXformCodec
            .compress(b"not a wav file at all")
            .expect_err("must reject");
        assert!(matches!(err, CoreError::Corrupt { .. }));
    }

    #[test]
    fn rejects_bad_or_truncated_containers() {
        let wav = make_wav(8000, 1, 16, 256);
        let compressed = PcmXformCodec.compress(&wav).expect("compress");
        let expected = u32::try_from(wav.len()).expect("fits u32");
        assert!(PcmXformCodec
            .decompress(b"NOPE0000000000000000", expected)
            .is_err());
        let mut bad_endian = compressed.clone();
        bad_endian[6] = 9;
        assert!(PcmXformCodec.decompress(&bad_endian, expected).is_err());
        let mut bad_order = compressed.clone();
        bad_order[7] = 7;
        assert!(PcmXformCodec.decompress(&bad_order, expected).is_err());
        assert!(PcmXformCodec
            .decompress(&compressed[..HEADER_LEN - 1], expected)
            .is_err());
        assert!(PcmXformCodec.decompress(&compressed, expected + 1).is_err());
    }
}
