//! Pure-Rust gzip (RFC 1952) decoder for `limni convert`
//! (`.tar.gz` / `.tgz` inputs).
//!
//! RFC 1952 is a small wrapper around RFC 1951 DEFLATE: a variable
//! header, a raw deflate stream, and an 8-byte trailer (CRC-32 +
//! ISIZE). The deflate body is inflated by `omnizip-libdeflate`'s
//! pure-Rust `inflate_with_consumed` (the same in-house decoder the
//! `CODEC_DEFLATE` / `CODEC_LIBDEFLATE` paths use); header parsing,
//! concatenated-member walking, and the CRC-32 / ISIZE trailer checks
//! live here. No external gzip tool or C library is involved.

use omnizip::libdeflate::inflate::inflate_with_consumed;

/// Fixed part of a gzip member header: ID1 ID2 CM FLG MTIME(4) XFL OS.
const GZIP_HEADER_LEN: usize = 10;
/// gzip member trailer: CRC-32 (LE u32) + ISIZE (LE u32).
const GZIP_TRAILER_LEN: usize = 8;

/// Decompress every member of a gzip stream (concatenated members are
/// legal per RFC 1952 §2.2 and produced by `pigz` and friends).
///
/// # Errors
///
/// Returns a human-readable description of the first malformed header,
/// failing deflate payload, or CRC-32 / ISIZE mismatch.
pub fn decompress(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Err("gzip: empty input".to_owned());
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let (member, next) = decompress_member(input, pos)?;
        out.extend_from_slice(&member);
        pos = next;
    }
    Ok(out)
}

/// Decode one gzip member starting at `start`, returning its plaintext
/// and the offset of the next member (or the end of input).
fn decompress_member(input: &[u8], start: usize) -> Result<(Vec<u8>, usize), String> {
    if input.len().saturating_sub(start) < GZIP_HEADER_LEN {
        return Err("gzip: truncated header".to_owned());
    }
    if input[start] != 0x1f || input[start + 1] != 0x8b {
        return Err("gzip: bad magic".to_owned());
    }
    if input[start + 2] != 8 {
        return Err(format!(
            "gzip: unsupported compression method {}",
            input[start + 2]
        ));
    }
    let flags = input[start + 3];
    if flags & 0xe0 != 0 {
        return Err("gzip: reserved header flag bits set".to_owned());
    }
    let mut pos = start + GZIP_HEADER_LEN;
    // FEXTRA: 2-byte length then that many payload bytes.
    if flags & 0x04 != 0 {
        if input.len().saturating_sub(pos) < 2 {
            return Err("gzip: truncated FEXTRA length".to_owned());
        }
        let xlen = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
        pos = pos
            .checked_add(2 + xlen)
            .filter(|&p| p <= input.len())
            .ok_or_else(|| "gzip: truncated FEXTRA field".to_owned())?;
    }
    // FNAME / FCOMMENT: NUL-terminated strings.
    if flags & 0x08 != 0 {
        pos = skip_zero_terminated(input, pos, "FNAME")?;
    }
    if flags & 0x10 != 0 {
        pos = skip_zero_terminated(input, pos, "FCOMMENT")?;
    }
    // FHCRC: low 16 bits of the CRC-32 of the header up to this point.
    if flags & 0x02 != 0 {
        if input.len().saturating_sub(pos) < 2 {
            return Err("gzip: truncated FHCRC".to_owned());
        }
        let expected = u16::from_le_bytes([input[pos], input[pos + 1]]);
        let actual = u16::try_from(crc32_iso_hdlc(&input[start..pos]) & 0xffff).unwrap_or(0);
        if expected != actual {
            return Err("gzip: header CRC mismatch".to_owned());
        }
        pos += 2;
    }
    if pos >= input.len() {
        return Err("gzip: missing deflate payload".to_owned());
    }
    // Raw RFC 1951 deflate body; `inflate_with_consumed` stops at the
    // final block and reports where the trailer (or next member) starts.
    let (plain, consumed) = inflate_with_consumed(&input[pos..], input.len() - pos)
        .map_err(|e| format!("gzip: deflate payload: {e}"))?;
    if consumed == 0 {
        return Err("gzip: deflate payload consumed nothing".to_owned());
    }
    pos = pos
        .checked_add(consumed)
        .filter(|&p| p <= input.len())
        .ok_or_else(|| "gzip: deflate payload overran input".to_owned())?;
    if input.len().saturating_sub(pos) < GZIP_TRAILER_LEN {
        return Err("gzip: truncated trailer".to_owned());
    }
    let expected_crc =
        u32::from_le_bytes([input[pos], input[pos + 1], input[pos + 2], input[pos + 3]]);
    let expected_isize = u32::from_le_bytes([
        input[pos + 4],
        input[pos + 5],
        input[pos + 6],
        input[pos + 7],
    ]);
    let actual_crc = crc32_iso_hdlc(&plain);
    if actual_crc != expected_crc {
        return Err(format!(
            "gzip: CRC-32 mismatch (expected {expected_crc:08x}, got {actual_crc:08x})"
        ));
    }
    let actual_isize =
        u32::try_from(u64::try_from(plain.len()).unwrap_or(u64::MAX) % (1u64 << 32)).unwrap_or(0);
    if actual_isize != expected_isize {
        return Err(format!(
            "gzip: ISIZE mismatch (expected {expected_isize}, got {actual_isize})"
        ));
    }
    Ok((plain, pos + GZIP_TRAILER_LEN))
}

/// Advance past a NUL-terminated header string.
fn skip_zero_terminated(input: &[u8], pos: usize, field: &str) -> Result<usize, String> {
    let rest = input
        .get(pos..)
        .ok_or_else(|| format!("gzip: truncated {field} field"))?;
    let end = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("gzip: unterminated {field} field"))?;
    Ok(pos + end + 1)
}

/// CRC-32 (ISO-HDLC, the gzip/zlib variant: reflected polynomial
/// `0xEDB8_8320`, init and final XOR `0xFFFF_FFFF`).
fn crc32_iso_hdlc(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let lsb = crc & 1;
            crc >>= 1;
            if lsb != 0 {
                crc ^= 0xedb8_8320;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a gzip member for `data` using the pure-Rust raw deflate
    /// encoder, so the tests need no external gzip tool.
    fn gzip_member(data: &[u8], level: u8) -> Vec<u8> {
        let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];
        let body = omnizip::libdeflate::compress_raw(data, level).expect("raw deflate");
        out.extend_from_slice(&body);
        out.extend_from_slice(&crc32_iso_hdlc(data).to_le_bytes());
        let isize =
            u32::try_from(u64::try_from(data.len()).unwrap_or(0) % (1u64 << 32)).unwrap_or(0);
        out.extend_from_slice(&isize.to_le_bytes());
        out
    }

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32_iso_hdlc(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32_iso_hdlc(b""), 0);
    }

    #[test]
    fn round_trips_one_member() {
        let data: Vec<u8> = (0..40_000u32)
            .map(|i| {
                b"the quick brown fox jumps over the lazy dog\n"
                    [usize::try_from(i % 44).unwrap_or(0)]
            })
            .collect();
        let gz = gzip_member(&data, 6);
        assert_eq!(decompress(&gz).expect("decompress"), data);
    }

    #[test]
    fn round_trips_concatenated_members() {
        let mut gz = gzip_member(b"hello ", 6);
        gz.extend_from_slice(&gzip_member(b"world", 6));
        assert_eq!(decompress(&gz).expect("decompress"), b"hello world");
    }

    #[test]
    fn round_trips_with_fname_and_fextra() {
        let data = b"some payload to compress".repeat(10);
        let mut gz = vec![0x1f, 0x8b, 0x08, 0x08 | 0x04, 0, 0, 0, 0, 0x00, 0xff];
        // FEXTRA: 2-byte length + payload
        gz.extend_from_slice(&[3, 0, b'a', b'b', b'c']);
        // FNAME: NUL-terminated
        gz.extend_from_slice(b"name.tar\0");
        gz.extend_from_slice(&omnizip::libdeflate::compress_raw(&data, 6).expect("raw deflate"));
        gz.extend_from_slice(&crc32_iso_hdlc(&data).to_le_bytes());
        gz.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
        assert_eq!(decompress(&gz).expect("decompress"), data);
    }

    #[test]
    fn rejects_crc_mismatch() {
        let mut gz = gzip_member(b"hello world", 6);
        let n = gz.len();
        gz[n - 8] ^= 0xff;
        let err = decompress(&gz).expect_err("must reject bad CRC");
        assert!(err.contains("CRC-32"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_truncated_and_bad_magic() {
        assert!(decompress(&[]).is_err());
        assert!(decompress(&[0u8; 4]).is_err());
        assert!(decompress(b"not gzip at all, but long enough").is_err());
        let gz = gzip_member(b"hello world", 6);
        assert!(decompress(&gz[..gz.len() - 4]).is_err());
    }
}
