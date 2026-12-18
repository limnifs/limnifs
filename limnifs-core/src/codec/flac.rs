//! FLAC codec (id 0x07): pure Rust via `omnizip-flac` 0.9.1+.
//!
//! `omnizip-flac` 0.9.1 ships a real encoder producing valid fLaC
//! bitstreams: CONSTANT/VERBATIM/FIXED subframe selection by
//! bit-cost, partitioned Rice residuals with optimal-k, CRC-8 header
//! + CRC-16 footer, STREAMINFO builder.
//!
//! ## Parameter passing
//!
//! FLAC requires the PCM parameters (`sample_rate`, channels,
//! `bits_per_sample`, endianness) before encoding. Our generic
//! `Codec::compress(plaintext)` trait has no slot for them, so this
//! wrapper **extracts params from the first bytes of `plaintext`**.
//! Categorizer-side: when routing a WAV/AIFF file through this codec,
//! the categorizer's `process_whole_file_drop` passes the ENTIRE
//! file (including WAV/AIFF container header) as `plaintext`. We
//! re-parse the header via `omnizip_flac::pcm_header::parse_wav` /
//! `parse_aiff` to recover params, then strip the header before
//! handing PCM samples to the encoder.
//!
//! Round-trips: this codec's compress output wraps the fLaC stream in
//! a small envelope carrying the original container prefix (RIFF/FORM
//! header and any chunks before the PCM payload) and any trailing
//! bytes, so `decompress` reproduces the **exact** input file — the
//! drop id is BLAKE3 of the whole file, and containers with LIST/INFO
//! chunks around the PCM data lost those bytes before.

use crate::codec::Codec;
use crate::codec::CODEC_FLAC;
use crate::error::CoreError;

/// Envelope magic. Layout (all lengths u32 LE):
/// `[magic][prefix_len][prefix][tail_len][tail][pcm_len][flac]`.
/// Legacy payloads (before the envelope) start with the fLaC stream
/// directly and are still decoded as PCM-only.
const ENVELOPE_MAGIC: &[u8; 4] = b"LFL1";

/// Power-of-two block size for the padded FLAC frames. `omnizip-flac`'s
/// partition-order picker can choose an order that does not divide a
/// partial block (block_size % 2^order != 0), producing a stream its
/// own decoder truncates. Padding the PCM to a multiple of a
/// power-of-two block keeps every block divisible by every candidate
/// partition order; `decompress` trims back to `pcm_len`.
const FLAC_BLOCK_SIZE: usize = 256;

fn envelope(prefix: &[u8], tail: &[u8], pcm_len: usize, flac: &[u8]) -> Result<Vec<u8>, CoreError> {
    let bad = |what: &str| CoreError::Corrupt {
        reason: format!("flac envelope: {what}"),
    };
    let plen = u32::try_from(prefix.len()).map_err(|_| bad("prefix too long"))?;
    let tlen = u32::try_from(tail.len()).map_err(|_| bad("tail too long"))?;
    let clen = u32::try_from(pcm_len).map_err(|_| bad("pcm length too long"))?;
    let mut out = Vec::with_capacity(4 + 4 + prefix.len() + 4 + tail.len() + 4 + flac.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&plen.to_le_bytes());
    out.extend_from_slice(prefix);
    out.extend_from_slice(&tlen.to_le_bytes());
    out.extend_from_slice(tail);
    out.extend_from_slice(&clen.to_le_bytes());
    out.extend_from_slice(flac);
    Ok(out)
}

type EnvelopeParts<'a> = (&'a [u8], &'a [u8], usize, &'a [u8]);

fn parse_envelope(bytes: &[u8]) -> Result<EnvelopeParts<'_>, CoreError> {
    let bad = |what: &str| CoreError::Corrupt {
        reason: format!("flac envelope: {what}"),
    };
    if bytes.len() < 16 {
        return Err(bad("too short"));
    }
    let plen = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let p0: usize = 8;
    let p1 = p0
        .checked_add(plen)
        .ok_or_else(|| bad("prefix length overflow"))?;
    if p1 + 4 > bytes.len() {
        return Err(bad("prefix out of range"));
    }
    let tlen =
        u32::from_le_bytes([bytes[p1], bytes[p1 + 1], bytes[p1 + 2], bytes[p1 + 3]]) as usize;
    let t0 = p1 + 4;
    let t1 = t0
        .checked_add(tlen)
        .ok_or_else(|| bad("tail length overflow"))?;
    if t1 + 4 > bytes.len() {
        return Err(bad("tail out of range"));
    }
    let clen =
        u32::from_le_bytes([bytes[t1], bytes[t1 + 1], bytes[t1 + 2], bytes[t1 + 3]]) as usize;
    let c0 = t1 + 4;
    Ok((&bytes[p0..p1], &bytes[t0..t1], clen, &bytes[c0..]))
}

/// FLAC codec. Encode and decode both via `omnizip-flac` 0.9.1+.
pub struct FlacCodec;

impl Codec for FlacCodec {
    fn id(&self) -> u8 {
        CODEC_FLAC
    }

    fn name(&self) -> &'static str {
        "flac"
    }

    fn min_compress_size(&self) -> usize {
        1024
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        // Try WAV then AIFF header parsing to extract PCM params.
        let params = omnizip_flac::pcm_header::parse_wav(plaintext)
            .or_else(|| omnizip_flac::pcm_header::parse_aiff(plaintext))
            .ok_or_else(|| CoreError::Corrupt {
                reason: "flac: input is not a recognised WAV/AIFF container".into(),
            })?;
        // Strip the container header; encoder wants raw PCM samples.
        let pcm_offset = pcm_payload_offset(plaintext);
        let pcm = &plaintext[pcm_offset..];
        let expected = params.total_bytes();
        if pcm.len() < expected {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "flac: PCM payload {} bytes < declared {} bytes",
                    pcm.len(),
                    expected
                ),
            });
        }
        let pcm = &pcm[..expected];
        let bytes_per_frame = params.bytes_per_frame();
        if bytes_per_frame == 0 {
            return Err(CoreError::Corrupt {
                reason: "flac: zero bytes per sample frame".into(),
            });
        }
        // Pad to full power-of-two blocks: the encoder's partition
        // order picker does not require block_size divisible by
        // 2^order, which breaks partial blocks (the decoder misparses
        // the truncated stream). Full 256-sample blocks are always
        // divisible by every candidate order.
        let frames = expected / bytes_per_frame;
        let padded_frames = frames
            .div_ceil(FLAC_BLOCK_SIZE)
            .max(1)
            .saturating_mul(FLAC_BLOCK_SIZE);
        let padded_len = padded_frames.saturating_mul(bytes_per_frame);
        let mut padded = Vec::with_capacity(padded_len);
        padded.extend_from_slice(pcm);
        padded.resize(padded_len, 0);
        let enc_params = omnizip_flac::PcmParams {
            sample_count: u32::try_from(padded_frames).map_err(|_| CoreError::Corrupt {
                reason: "flac: padded sample count exceeds u32".into(),
            })?,
            ..params
        };
        let flac = omnizip_flac::encoder::encode_stream_with_block_size(
            &padded,
            &enc_params,
            FLAC_BLOCK_SIZE,
        )
        .map_err(|reason| CoreError::Corrupt {
            reason: format!("flac: {reason}"),
        })?;
        // Self-check: the decoder must reproduce the padded PCM before
        // the payload is trusted. Drops are content-addressed; a lossy
        // codec output must surface as an error so callers fall back
        // to a general codec, never as silent bitrot.
        let decoded = omnizip_flac::decompress(&flac).map_err(flac_err)?;
        if decoded.len() != padded_len || &decoded[..expected] != pcm {
            return Err(CoreError::Corrupt {
                reason: "flac: round-trip self-check failed".into(),
            });
        }
        envelope(
            &plaintext[..pcm_offset],
            &plaintext[pcm_offset + expected..],
            expected,
            &flac,
        )
    }

    fn decompress(&self, compressed: &[u8], _expected_len: u32) -> Result<Vec<u8>, CoreError> {
        if compressed.starts_with(ENVELOPE_MAGIC) {
            let (prefix, tail, pcm_len, flac) = parse_envelope(compressed)?;
            let pcm = omnizip_flac::decompress(flac).map_err(flac_err)?;
            if pcm.len() < pcm_len {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "flac: decoded PCM {} bytes shorter than stored pcm_len {pcm_len}",
                        pcm.len()
                    ),
                });
            }
            let mut out = Vec::with_capacity(prefix.len() + pcm_len + tail.len());
            out.extend_from_slice(prefix);
            out.extend_from_slice(&pcm[..pcm_len]);
            out.extend_from_slice(tail);
            return Ok(out);
        }
        // Legacy payloads (pre-envelope) carried only PCM; decode as is.
        omnizip_flac::decompress(compressed).map_err(flac_err)
    }
}

fn flac_err(e: omnizip_codecs::OmnizipError) -> CoreError {
    CoreError::Corrupt {
        reason: format!("flac: {e}"),
    }
}

/// Find the byte offset of the PCM payload inside a WAV/AIFF file.
/// Walks the RIFF/FORM chunk headers until the data/sound chunk.
fn pcm_payload_offset(input: &[u8]) -> usize {
    if input.len() < 12 {
        return 0;
    }
    // RIFF (WAV): chunks after the 12-byte RIFF/WAVE header.
    if &input[0..4] == b"RIFF" && &input[8..12] == b"WAVE" {
        let mut off = 12;
        while off + 8 <= input.len() {
            let chunk_id = &input[off..off + 4];
            let size = u32::from_le_bytes([
                input[off + 4],
                input[off + 5],
                input[off + 6],
                input[off + 7],
            ]) as usize;
            let body = off + 8;
            if chunk_id == b"data" {
                return body;
            }
            off = body + size + (size & 1);
        }
    }
    // FORM (AIFF): chunks after the 12-byte FORM/AIFF header.
    if &input[0..4] == b"FORM" && &input[8..12] == b"AIFF" {
        let mut off = 12;
        while off + 8 <= input.len() {
            let chunk_id = &input[off..off + 4];
            let size = u32::from_be_bytes([
                input[off + 4],
                input[off + 5],
                input[off + 6],
                input[off + 7],
            ]) as usize;
            let body = off + 8;
            if chunk_id == b"SSND" {
                // SSND has a 8-byte offset+blockSize preamble before audio.
                return body + 8;
            }
            off = body + size + (size & 1);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal PCM WAV header + payload for testing.
    fn make_test_wav(sample_rate: u32, channels: u8, bits: u8, frames: u32) -> Vec<u8> {
        let data_size = frames as usize * channels as usize * bits as usize / 8;
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&(36 + data_size as u32).to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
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
        wav.extend_from_slice(&(data_size as u32).to_le_bytes());
        // Smoothly varying PCM samples (sine-like).
        for i in 0..(frames as usize * channels as usize) {
            let s = ((i as u32).wrapping_mul(7) & ((1u32 << bits) - 1)) as u16;
            if bits == 16 {
                wav.extend_from_slice(&s.to_le_bytes());
            } else {
                wav.push(s as u8);
            }
        }
        wav
    }

    #[test]
    fn round_trips_small_wav() {
        let wav = make_test_wav(8000, 1, 16, 4096);
        let c = FlacCodec;
        let compressed = c.compress(&wav).expect("compress");
        let recovered = c
            .decompress(&compressed, wav.len() as u32)
            .expect("decompress");
        assert_eq!(recovered, wav, "the whole WAV file must round-trip exactly");
    }

    #[test]
    fn round_trips_wav_with_list_chunk() {
        // WAV with a LIST/INFO chunk between fmt and data (as audacity
        // writes them): the container bytes must survive the round trip
        // — the drop id is BLAKE3 of the whole file.
        let wav = make_test_wav(8000, 2, 16, 1024);
        let data_pos = wav
            .windows(4)
            .position(|w| w == b"data")
            .expect("data chunk in fixture");
        let list_payload = b"INFOINAM\x06\x00\x00\x00Pluck\x00";
        let mut with_list = Vec::new();
        with_list.extend_from_slice(&wav[..data_pos]);
        with_list.extend_from_slice(b"LIST");
        with_list.extend_from_slice(&(list_payload.len() as u32).to_le_bytes());
        with_list.extend_from_slice(list_payload);
        with_list.extend_from_slice(&wav[data_pos..]);
        // Fix the RIFF size field for the added LIST chunk.
        let added = (4 + 4 + list_payload.len()) as u32;
        let riff_size =
            u32::from_le_bytes([with_list[4], with_list[5], with_list[6], with_list[7]]) + added;
        with_list[4..8].copy_from_slice(&riff_size.to_le_bytes());

        let c = FlacCodec;
        let compressed = c.compress(&with_list).expect("compress");
        let recovered = c
            .decompress(&compressed, with_list.len() as u32)
            .expect("decompress");
        assert_eq!(
            recovered, with_list,
            "container bytes (LIST chunk) must round-trip exactly"
        );
    }

    #[test]
    fn rejects_non_wav_input() {
        let c = FlacCodec;
        let result = c.compress(b"not a wav file at all");
        assert!(result.is_err());
    }

    use crate::codec::CodecTunables;

    /// FLAC has no tunables — every
    /// parameter is derived from the WAV/AIFF header. If FLAC ever
    /// gains a `compress_with_tunables` override, this test fails to
    /// remind the whole-file categorizer path (limnifs-write) to
    /// route through tunables accordingly.
    #[test]
    fn flac_ignores_tunables_by_default() {
        let wav = make_test_wav(44_100, 1, 16, 4096);
        let plain = FlacCodec.compress(&wav).expect("plain");
        let tuned = FlacCodec
            .compress_with_tunables(&wav, &CodecTunables::from_quality(11))
            .expect("tuned");
        assert_eq!(
            plain, tuned,
            "default routing: tunables must not change FLAC output"
        );
    }
}
