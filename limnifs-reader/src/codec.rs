//! Codec decode dispatch for the minimal reader: store (`0x00`), lz4
//! (`0x01`), zstd (`0x02`), xz (`0x03`), and the `LMSK` seekable
//! container (v1/v2; `bit-level/48`).

use crate::{b3, corrupt, unsupported, Result};

/// Decode one codec stream (`compressed`) to `expected_len` bytes.
///
/// # Errors
/// [`crate::Error::Unsupported`] for a codec outside the minimal
/// subset, [`crate::Error::Corrupt`] when decoding fails or the length
/// differs from `expected_len`.
pub(crate) fn decode(codec_id: u8, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>> {
    let out = match codec_id {
        0x00 => compressed.to_vec(),
        0x01 => {
            use omnizip::codecs::Codec as _;
            omnizip::lz4::Lz4FastCodec
                .decompress(compressed, expected_len)
                .map_err(|e| corrupt(format!("lz4 decode failed: {e}")))?
        }
        0x02 => omnizip::zstd::decompress(compressed, expected_len)
            .map_err(|e| corrupt(format!("zstd decode failed: {e}")))?,
        0x03 => omnizip::lzma::xz_decompress(compressed)
            .map_err(|e| corrupt(format!("xz decode failed: {e}")))?,
        other => {
            return Err(unsupported(format!(
                "codec 0x{other:02X} is outside the minimal reader's subset (store, lz4, zstd, xz)"
            )));
        }
    };
    if out.len() != expected_len as usize {
        return Err(corrupt(format!(
            "codec 0x{codec_id:02X}: decoded {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(out)
}

/// Decode an `LMSK` seekable container (`bit-level/48`): independently
/// decodable frames followed by the footer index. Version 2 frame
/// commitments (`BLAKE3(frame_plaintext)`) are verified.
///
/// # Errors
/// [`crate::Error::Unsupported`] for an unknown container version or
/// frame codec, [`crate::Error::Corrupt`] on any structural or
/// commitment violation.
pub(crate) fn decode_seekable(
    codec_id: u8,
    container: &[u8],
    expected_len: u32,
) -> Result<Vec<u8>> {
    const TAIL_LEN: usize = 10;
    if container.len() < 18 {
        return Err(corrupt("LMSK container too small"));
    }
    let tail = &container[container.len() - TAIL_LEN..];
    if &tail[0..4] != b"LMSK" {
        return Err(corrupt("seekable container: missing LMSK footer magic"));
    }
    let version = u16::from_le_bytes([tail[4], tail[5]]);
    let frame_count = u32::from_le_bytes([tail[6], tail[7], tail[8], tail[9]]);
    let entry_width: usize = match version {
        1 => 8,
        2 => 40,
        other => {
            return Err(unsupported(format!("seekable container version {other}")));
        }
    };
    let table_len = (frame_count as usize)
        .checked_mul(entry_width)
        .ok_or_else(|| corrupt("seekable footer table overflows usize"))?;
    let footer_len = table_len
        .checked_add(TAIL_LEN)
        .ok_or_else(|| corrupt("seekable footer length overflows usize"))?;
    if footer_len > container.len() {
        return Err(corrupt("seekable footer table exceeds the container"));
    }
    let table_start = container.len() - footer_len;
    let frames_len = table_start;
    let mut pos = 0usize;
    let mut out: Vec<u8> = Vec::with_capacity(expected_len as usize);
    for i in 0..frame_count as usize {
        let entry = &container[table_start + i * entry_width..][..entry_width];
        let uncomp_len = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let comp_len = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        if comp_len == 0 && frame_count > 1 {
            return Err(corrupt("seekable container: zero-length frame"));
        }
        let end = pos
            .checked_add(comp_len as usize)
            .filter(|&e| e <= frames_len)
            .ok_or_else(|| corrupt("seekable frame extends past the frames region"))?;
        let plain = decode(codec_id, &container[pos..end], uncomp_len)?;
        if version == 2 {
            let mut frame_hash = [0u8; 32];
            frame_hash.copy_from_slice(&entry[8..40]);
            if b3(&plain) != frame_hash {
                return Err(corrupt(format!(
                    "seekable container: frame {i} does not hash to its commitment"
                )));
            }
        }
        out.extend_from_slice(&plain);
        pos = end;
    }
    if pos != frames_len {
        return Err(corrupt(
            "seekable container: frame lengths do not sum to the frames region",
        ));
    }
    if out.len() != expected_len as usize {
        return Err(corrupt(format!(
            "seekable container: decoded {} bytes, expected {expected_len}",
            out.len()
        )));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a store-codec LMSK container: frames' bytes are the frame
    /// payloads verbatim, followed by the footer table + 10-byte tail.
    fn lmsk_container(version: u16, frames: &[&[u8]], tamper_hash: bool) -> Vec<u8> {
        let mut out = Vec::new();
        for f in frames {
            out.extend_from_slice(f);
        }
        for f in frames {
            let len = u32::try_from(f.len()).expect("frame fits u32");
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            if version == 2 {
                let mut h = b3(f);
                if tamper_hash {
                    h[0] ^= 0xFF;
                }
                out.extend_from_slice(&h);
            }
        }
        out.extend_from_slice(b"LMSK");
        out.extend_from_slice(&version.to_le_bytes());
        let count = u32::try_from(frames.len()).expect("frame count fits u32");
        out.extend_from_slice(&count.to_le_bytes());
        out
    }

    #[test]
    fn lmsk_v1_and_v2_decode_in_order() {
        let frames: [&[u8]; 3] = [b"first frame ", b"second frame ", b"last"];
        let total: u32 =
            u32::try_from(frames.iter().map(|f| f.len()).sum::<usize>()).expect("total fits u32");
        for version in [1u16, 2] {
            let c = lmsk_container(version, &frames, false);
            let out = decode_seekable(0x00, &c, total).expect("decode");
            assert_eq!(out, b"first frame second frame last");
        }
    }

    #[test]
    fn lmsk_v2_frame_commitment_is_checked() {
        let frames: [&[u8]; 2] = [b"aaaa", b"bbbb"];
        let c = lmsk_container(2, &frames, true);
        let err = decode_seekable(0x00, &c, 8).expect_err("tampered commitment");
        assert!(matches!(err, crate::Error::Corrupt(_)), "{err}");
    }

    #[test]
    fn lmsk_rejects_bad_version_and_lengths() {
        let frames: [&[u8]; 2] = [b"aaaa", b"bbbb"];
        let mut c = lmsk_container(9, &frames, false);
        let err = decode_seekable(0x00, &c, 8).expect_err("bad version");
        assert!(matches!(err, crate::Error::Unsupported(_)), "{err}");
        c = lmsk_container(1, &frames, false);
        let err = decode_seekable(0x00, &c, 7).expect_err("length mismatch");
        assert!(matches!(err, crate::Error::Corrupt(_)), "{err}");
    }

    #[test]
    fn store_decode_checks_length() {
        assert_eq!(decode(0x00, b"abc", 3).expect("store"), b"abc");
        assert!(decode(0x00, b"abc", 4).is_err());
        assert!(matches!(
            decode(0x7F, b"x", 1),
            Err(crate::Error::Unsupported(_))
        ));
    }
}
