//! Precomp deflate-stream transform over a Brotli large-window stream
//! (codec id `0x3A`, `precomp-deflate-lw`, #658).
//!
//! An archive-tier **frame codec** for text-class solid groups: each
//! frame is compressed with the [`super::precomp_deflate`] transform
//! (codec `0x36`'s ZIP/GZIP/PNG scanner and `PCD2` payload layout)
//! whose three payload regions are compressed as separate
//! [`super::brotli_lw`] streams (`0x38`), and a frame that carries no
//! transformable deflate stream — or whose transform does not beat
//! plain `brotli-lw` — is stored as a raw `brotli-lw` stream.
//!
//! Why a dedicated codec: the `archive` / `max-ratio-blocks` profile
//! emits each solid group as an LMSK container of frames so a cold
//! 8 KiB read decodes one frame. On source trees that embed ZIP/PNG
//! payloads (the python corpus), `max-ratio`'s group winner is
//! `precomp-deflate` (0x36), and its xz inner stream is both slow to
//! decode (~85 ms for a 4 MiB frame, 124 ms for a 25 MB PNG transform
//! payload) and slightly larger than `brotli-lw` on the transformed
//! payload. Compressing the transform's regions with `brotli-lw`
//! instead matches or beats `0x36`'s ratio while decoding the text
//! skeleton, the decoded raster pool and the metadata pool at Brotli
//! speed.
//!
//! ## Wire format
//!
//! ```text
//! magic "PDL1" (4 B)
//! u8 mode (0 = raw brotli-lw, 1 = deflate-stream transform)
//! u32 plaintext_len (LE)
//!
//! mode 0:
//!   brotli-lw stream of the plaintext
//!
//! mode 1:
//!   u32 head_len, raw_len, meta_len            (uncompressed section lengths)
//!   u32 head_comp_len, raw_comp_len, meta_comp_len
//!   head stream   brotli-lw of the PCD2 stream table + skeleton
//!   raw stream    brotli-lw of the decoded deflate payload pool
//!   meta stream   brotli-lw of the per-stream metadata pool
//! ```
//!
//! `head`, `raw` and `meta` are the three body regions of the `0x36`
//! `PCD2` payload; the decoder decompresses them and runs the same
//! payload decoder, so the transform is byte-exact and the drop's
//! `DropId` (BLAKE3 of the plaintext) is unchanged. Empty regions have
//! zero length and no stream bytes.
//!
//! The decoded payload length is bounded by
//! `max_frame_payload_len` of the expected plaintext (8× + 1 MiB,
//! capped at 256 MiB) — a 4 MiB frame carrying a 63×-expanding PNG
//! needs 24.8 MiB of payload, and the cap keeps the decoder allocation
//! finite. The encoder's scanner keeps `0x36`'s anti-bomb scan budget
//! (8× + 1 MiB raw bytes), so the transform only engages on frames
//! large enough to hold the decoded stream.
//!
//! Old readers report `0x3A` as an unsupported codec; only the opt-in
//! `archive` profile's text-class frames emit it.

use super::precomp_deflate;
use crate::codec::precomp_common::max_frame_payload_len;
use crate::codec::{
    compress_with_tunables, decompress, Codec, CodecTunables, CoreError, CODEC_BROTLI_LW,
};

/// Container magic: "pRecomp Deflate Lw" (`PDL1`).
const MAGIC: &[u8; 4] = b"PDL1";
/// Container mode: raw brotli-lw stream (no transform).
const MODE_RAW: u8 = 0;
/// Container mode: deflate-stream transform (`PCD2` payload regions).
const MODE_TRANSFORMED: u8 = 1;
/// Header length of the raw mode: magic (4) + mode (1) + plaintext_len (4).
const RAW_HEADER_LEN: usize = 9;
/// Header length of the transformed mode: raw header + six u32 section
/// lengths (24).
const TRANSFORM_HEADER_LEN: usize = RAW_HEADER_LEN + 24;

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// Compress one payload region with `brotli-lw`. Empty regions store
/// no stream bytes.
fn compress_section(section: &[u8], tunables: &CodecTunables) -> Result<Vec<u8>, CoreError> {
    if section.is_empty() {
        return Ok(Vec::new());
    }
    compress_with_tunables(CODEC_BROTLI_LW, section, tunables)
}

/// Decompress one payload region; `bytes` must be empty exactly when
/// `len` is zero.
fn decompress_section(bytes: &[u8], len: usize) -> Result<Vec<u8>, CoreError> {
    if len == 0 {
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        return Err(corrupt("precomp-deflate-lw: empty section with a stream"));
    }
    if bytes.is_empty() {
        return Err(corrupt("precomp-deflate-lw: missing section stream"));
    }
    let len_u32 = u32::try_from(len)
        .map_err(|_| corrupt("precomp-deflate-lw: section length exceeds u32"))?;
    decompress(CODEC_BROTLI_LW, bytes, len_u32)
}

fn u32_field(compressed: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([
        compressed[at],
        compressed[at + 1],
        compressed[at + 2],
        compressed[at + 3],
    ])
}

fn push_u32(out: &mut Vec<u8>, value: usize, what: &str) -> Result<(), CoreError> {
    let v = u32::try_from(value)
        .map_err(|_| corrupt(format!("precomp-deflate-lw: {what} exceeds u32")))?;
    out.extend_from_slice(&v.to_le_bytes());
    Ok(())
}

/// Raw-mode container: magic + mode 0 + plaintext_len + brotli-lw.
fn encode_raw(
    plaintext: &[u8],
    plaintext_len: u32,
    tunables: &CodecTunables,
) -> Result<Vec<u8>, CoreError> {
    let inner = compress_with_tunables(CODEC_BROTLI_LW, plaintext, tunables)?;
    let mut out = Vec::with_capacity(RAW_HEADER_LEN + inner.len());
    out.extend_from_slice(MAGIC);
    out.push(MODE_RAW);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Transformed-mode container for a frame that carries a transformable
/// deflate stream, or `None` when there is none (or the payload
/// exceeds the frame bound, or the transform does not beat raw
/// `brotli-lw`).
fn encode_transformed(
    plaintext: &[u8],
    plaintext_len: u32,
    tunables: &CodecTunables,
) -> Result<Option<Vec<u8>>, CoreError> {
    let payload = match precomp_deflate::transform_payload_for_frame(plaintext) {
        Ok(Some(payload)) => payload,
        // No transformable stream, or the transformed payload exceeds
        // the frame bound: the raw path is the answer, never an error.
        _ => return Ok(None),
    };
    let (head, raw, meta) = precomp_deflate::split_payload(&payload, plaintext.len())?;
    let head_c = compress_section(head, tunables)?;
    let raw_c = compress_section(raw, tunables)?;
    let meta_c = compress_section(meta, tunables)?;
    let mut out =
        Vec::with_capacity(TRANSFORM_HEADER_LEN + head_c.len() + raw_c.len() + meta_c.len());
    out.extend_from_slice(MAGIC);
    out.push(MODE_TRANSFORMED);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    push_u32(&mut out, head.len(), "head length")?;
    push_u32(&mut out, raw.len(), "raw length")?;
    push_u32(&mut out, meta.len(), "meta length")?;
    push_u32(&mut out, head_c.len(), "head compressed length")?;
    push_u32(&mut out, raw_c.len(), "raw compressed length")?;
    push_u32(&mut out, meta_c.len(), "meta compressed length")?;
    debug_assert_eq!(out.len(), TRANSFORM_HEADER_LEN);
    out.extend_from_slice(&head_c);
    out.extend_from_slice(&raw_c);
    out.extend_from_slice(&meta_c);
    Ok(Some(out))
}

/// See module docs for the container layout.
fn encode(plaintext: &[u8], tunables: &CodecTunables) -> Result<Vec<u8>, CoreError> {
    let plaintext_len = u32::try_from(plaintext.len())
        .map_err(|_| corrupt("precomp-deflate-lw: input exceeds u32"))?;
    if let Some(transformed) = encode_transformed(plaintext, plaintext_len, tunables)? {
        // Best-of: a stream that recompresses poorly (e.g. a photo PNG
        // whose decoded raster is larger) must not make the frame
        // larger than plain brotli-lw. Ties keep the raw frame.
        let raw = encode_raw(plaintext, plaintext_len, tunables)?;
        if transformed.len() < raw.len() {
            return Ok(transformed);
        }
        return Ok(raw);
    }
    encode_raw(plaintext, plaintext_len, tunables)
}

/// See module docs for the container layout.
fn decode(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < RAW_HEADER_LEN || &compressed[..4] != MAGIC {
        return Err(corrupt("precomp-deflate-lw: bad magic or truncated header"));
    }
    let mode = compressed[4];
    let plaintext_len = u32_field(compressed, 5);
    if plaintext_len != expected_len {
        return Err(corrupt(format!(
            "precomp-deflate-lw: container plaintext_len {plaintext_len} != expected {expected_len}"
        )));
    }
    let expected = usize::try_from(expected_len)
        .map_err(|_| corrupt("precomp-deflate-lw: expected length exceeds usize"))?;
    match mode {
        MODE_RAW => decompress(CODEC_BROTLI_LW, &compressed[RAW_HEADER_LEN..], expected_len),
        MODE_TRANSFORMED => {
            if compressed.len() < TRANSFORM_HEADER_LEN {
                return Err(corrupt("precomp-deflate-lw: truncated transformed header"));
            }
            let head_len = u32_field(compressed, RAW_HEADER_LEN) as usize;
            let raw_len = u32_field(compressed, RAW_HEADER_LEN + 4) as usize;
            let meta_len = u32_field(compressed, RAW_HEADER_LEN + 8) as usize;
            let head_comp = u32_field(compressed, RAW_HEADER_LEN + 12) as usize;
            let raw_comp = u32_field(compressed, RAW_HEADER_LEN + 16) as usize;
            let meta_comp = u32_field(compressed, RAW_HEADER_LEN + 20) as usize;
            let payload_len = head_len
                .checked_add(raw_len)
                .and_then(|v| v.checked_add(meta_len))
                .ok_or_else(|| corrupt("precomp-deflate-lw: payload length overflow"))?;
            let bound = max_frame_payload_len(expected);
            if payload_len > bound {
                return Err(corrupt(format!(
                    "precomp-deflate-lw: payload {payload_len} exceeds bound {bound}"
                )));
            }
            let mut at = TRANSFORM_HEADER_LEN;
            let mut take = |n: usize, what: &str| -> Result<&[u8], CoreError> {
                let end = at.checked_add(n).ok_or_else(|| {
                    corrupt(format!("precomp-deflate-lw: {what} length overflow"))
                })?;
                let bytes = compressed.get(at..end).ok_or_else(|| {
                    corrupt(format!("precomp-deflate-lw: truncated {what} stream"))
                })?;
                at = end;
                Ok(bytes)
            };
            let head_c = take(head_comp, "head")?;
            let raw_c = take(raw_comp, "raw")?;
            let meta_c = take(meta_comp, "meta")?;
            if at != compressed.len() {
                return Err(corrupt("precomp-deflate-lw: trailing bytes after sections"));
            }
            let head = decompress_section(head_c, head_len)?;
            let raw = decompress_section(raw_c, raw_len)?;
            let meta = decompress_section(meta_c, meta_len)?;
            precomp_deflate::decode_payload_parts(&head, &raw, &meta, expected)
        }
        other => Err(corrupt(format!(
            "precomp-deflate-lw: unknown container mode {other}"
        ))),
    }
}

/// Codec `0x3A` — precomp deflate-stream transform over `brotli-lw`,
/// with raw `brotli-lw` fallback (`precomp-deflate-lw`, #658).
pub struct PrecompDeflateLwCodec;

impl Codec for PrecompDeflateLwCodec {
    fn id(&self) -> u8 {
        super::CODEC_PRECOMP_DEFLATE_LW
    }

    fn name(&self) -> &'static str {
        "precomp-deflate-lw"
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.compress_with_tunables(plaintext, &CodecTunables::default())
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        encode(plaintext, tunables)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        decode(compressed, expected_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress, CODEC_DEFLATE, CODEC_PRECOMP_DEFLATE_LW};
    use std::fmt::Write as _;

    fn tunables() -> CodecTunables {
        CodecTunables {
            quality: 2,
            ..CodecTunables::default()
        }
    }

    /// A gzip member of `data`: RFC 1952 header + the `deflate` codec's
    /// raw RFC 1951 stream (zlib wrapper stripped) + CRC32/ISIZE.
    fn gzip_member(data: &[u8]) -> Vec<u8> {
        let zlib = compress_with_tunables(CODEC_DEFLATE, data, &tunables()).expect("deflate");
        let raw = &zlib[2..zlib.len() - 4];
        let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
        out.extend_from_slice(raw);
        out.extend_from_slice(&crate::codec::precomp_common::crc32(data).to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(data.len())
                .expect("fixture len fits u32")
                .to_le_bytes(),
        );
        out
    }

    /// Varied (not trivially periodic) source-like text, so deflate
    /// cannot reduce it to a few bytes.
    fn source_text(lines: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        let mut out = String::new();
        for i in 0..lines {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "    fn item_{i}(value_{} ) -> u{} {{ {} /* {} */ }}",
                state % 97,
                1 + i % 9,
                state % 100_003,
                (state >> 20) % 1000
            );
        }
        out.into_bytes()
    }

    #[test]
    fn raw_mode_round_trips_text() {
        let text = source_text(2_000, 0x1234_5678);
        let compressed = compress(CODEC_PRECOMP_DEFLATE_LW, &text).expect("compress");
        assert_eq!(compressed[4], MODE_RAW, "plain text takes the raw path");
        let back = decompress(CODEC_PRECOMP_DEFLATE_LW, &compressed, text.len() as u32)
            .expect("decompress");
        assert_eq!(back, text);
    }

    /// 40 KiB of source-like text repeated to `len` bytes: DEFLATE's
    /// 32 KiB window cannot match the copies (so its stream carries
    /// every copy's Huffman-coded bytes), while `brotli-lw`'s 64 MiB
    /// window matches them — the transform clearly beats raw
    /// `brotli-lw` on the frame that carries the stream.
    fn long_repeat_text(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut block = String::new();
        while block.len() < 40 * 1024 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let _ = writeln!(
                block,
                "    let value_{} = compute_{}(arg_{}, seed_{});",
                state % 4099,
                state % 37,
                (state >> 8) % 251,
                (state >> 16) % 10_007
            );
        }
        block.truncate(40 * 1024);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            out.extend_from_slice(block.as_bytes());
        }
        out.truncate(len);
        out
    }

    #[test]
    fn transformed_mode_round_trips_deflate_stream() {
        // Frame-sized text with an embedded gzip member: the transform
        // must engage and round-trip byte-exactly.
        let mut frame = source_text(2_000, 0x1234_5678);
        let member = gzip_member(&long_repeat_text(160 * 1024));
        frame.extend_from_slice(&member);
        frame.extend_from_slice(&source_text(1_000, 0x0BAD_F00D));
        let compressed = compress_with_tunables(CODEC_PRECOMP_DEFLATE_LW, &frame, &tunables())
            .expect("compress");
        assert_eq!(
            compressed[4], MODE_TRANSFORMED,
            "an embedded gzip member engages the transform"
        );
        let back = decompress(CODEC_PRECOMP_DEFLATE_LW, &compressed, frame.len() as u32)
            .expect("decompress");
        assert_eq!(back, frame);
    }

    #[test]
    fn corrupt_headers_rejected() {
        let text = source_text(500, 0x1111_2222);
        let compressed = compress(CODEC_PRECOMP_DEFLATE_LW, &text).expect("compress");
        // Truncations and a wrong expected length fail closed.
        for cut in [0usize, 3, 8] {
            assert!(decompress(CODEC_PRECOMP_DEFLATE_LW, &compressed[..cut], 10).is_err());
        }
        assert!(decompress(CODEC_PRECOMP_DEFLATE_LW, &compressed, text.len() as u32 + 1).is_err());
        let mut bad = compressed.clone();
        bad[0] = b'X';
        assert!(decompress(CODEC_PRECOMP_DEFLATE_LW, &bad, text.len() as u32).is_err());
        let mut bad_mode = compressed.clone();
        bad_mode[4] = 9;
        assert!(decompress(CODEC_PRECOMP_DEFLATE_LW, &bad_mode, text.len() as u32).is_err());
    }

    #[test]
    fn seekable_frames_split_stream_spans_into_bounded_frames() {
        // #679: a 4 MiB nominal frame carrying a deflate stream is split
        // into stream-aligned frames of at most 256 KiB plaintext while
        // long stream-free text runs stay in one large frame. Every
        // frame must still round-trip byte-exactly through LMSK v2.
        let mut data = vec![b'A'; 5 * 1024 * 1024];
        let member = gzip_member(&long_repeat_text(160 * 1024));
        let stream_len = member.len();
        let at = 1_500_000;
        data[at..at + stream_len].copy_from_slice(&member);
        assert!(
            stream_len <= 256 * 1024,
            "fixture stream fits the dense bound"
        );

        let container = crate::seekable::encode_seekable_v2_with_frame_size(
            CODEC_PRECOMP_DEFLATE_LW,
            &data,
            &tunables(),
            4 * 1024 * 1024,
        )
        .expect("encode seekable v2");
        let footer = crate::seekable::parse_seek_footer(&container).expect("footer");
        assert!(
            footer.uncomp_lens.len() >= 3,
            "stream-carrying frame is split while the text run stays whole"
        );
        assert!(
            footer.uncomp_lens.iter().any(|&len| len > 1024 * 1024),
            "stream-free text keeps a large frame"
        );
        let stream_len_u32 = u32::try_from(stream_len).expect("stream len fits u32");
        assert!(
            footer
                .uncomp_lens
                .iter()
                .any(|&len| len <= 256 * 1024 && len >= stream_len_u32),
            "stream frame is bounded by the dense limit: frames {:?}, stream {stream_len}",
            footer.uncomp_lens
        );
        let expected_len = u32::try_from(data.len()).expect("fixture len fits u32");
        let decoded =
            crate::seekable::decode_seekable(CODEC_PRECOMP_DEFLATE_LW, &container, expected_len)
                .expect("decode");
        assert_eq!(decoded, data);
    }
}
