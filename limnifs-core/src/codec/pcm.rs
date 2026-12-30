//! Shared WAV/AIFF PCM container helpers for the audio codecs.
//!
//! Both the whole-stream FLAC encoder ([`super::flac`]) and the
//! `pcm-xform` delta transform ([`super::transform_pcm`]) need the
//! PCM payload's byte range inside a RIFF/WAVE or FORM/AIFF
//! container. The header parsers live in `omnizip-flac`; the payload
//! offset walk lives here so the two codecs cannot drift apart.

use omnizip::flac::pcm_header;

/// Byte layout of a PCM payload inside a WAV/AIFF container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PcmLayout {
    /// Offset of the first PCM sample byte in the container.
    pub offset: usize,
    /// PCM payload length in bytes (`frames × channels × sample_bytes`).
    pub pcm_len: usize,
    /// Bytes per sample (1..=4).
    pub sample_bytes: usize,
    /// Interleaved channel count (1..=8).
    pub channels: usize,
    /// True when samples are big-endian (AIFF/AIFC).
    pub big_endian: bool,
}

/// Parse a WAV/AIFF container and locate its PCM payload. Returns
/// `None` when the input is not a supported PCM container, the sample
/// format is outside the supported range (whole 8/16/24/32-bit
/// samples, 1..=8 channels), or the declared payload runs past the
/// buffer.
pub(crate) fn parse_layout(input: &[u8]) -> Option<PcmLayout> {
    let params = pcm_header::parse_wav(input).or_else(|| pcm_header::parse_aiff(input))?;
    let offset = payload_offset(input);
    let pcm_len = params.total_bytes();
    if pcm_len == 0 || offset.checked_add(pcm_len)? > input.len() {
        return None;
    }
    if params.bits_per_sample == 0 || params.bits_per_sample % 8 != 0 {
        return None;
    }
    let sample_bytes = usize::from(params.bits_per_sample) / 8;
    if !(1..=4).contains(&sample_bytes) {
        return None;
    }
    let channels = usize::from(params.channels);
    if channels == 0 || channels > 8 {
        return None;
    }
    Some(PcmLayout {
        offset,
        pcm_len,
        sample_bytes,
        channels,
        big_endian: matches!(params.endianness, pcm_header::Endianness::BigEndian),
    })
}

/// Find the byte offset of the PCM payload inside a WAV/AIFF file.
/// Walks the RIFF/FORM chunk headers until the data/sound chunk.
pub(crate) fn payload_offset(input: &[u8]) -> usize {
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
