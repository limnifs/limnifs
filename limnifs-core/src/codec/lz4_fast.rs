//! Fast in-tree LZ4 block-format decoder.
//!
//! `omnizip-lz4`'s [`omnizip_lz4::block::decompress_block`] copies
//! match bytes one at a time through `Vec::push` (the same per-byte
//! shape the reference zstd sequence executor had): decoding a 256 KiB
//! binary frame takes ~8 instructions per output byte. This module
//! implements the same LZ4 block format (RFC-style spec, identical
//! structural validation and the same `expected_len` rule) with slice
//! copies: a non-overlapping match is one `extend_from_within`, an
//! overlapping match copies one period and doubles it.
//!
//! Output and error conditions are byte-identical to the reference
//! block decoder (pinned by differential tests below); the codec's
//! size-prefixed wrapper lives in [`super::lz4`].

/// Minimum match length (LZ4 spec).
const MIN_MATCH: usize = 4;

/// Decode one LZ4 block (no size prefix). `expected_len` is the
/// block's declared uncompressed length; the decoder never produces
/// more than `expected_len` bytes (an over-long token is rejected the
/// moment it is seen, so a tiny stream cannot expand past the declared
/// length) and the final length must match it exactly.
///
/// # Errors
///
/// Returns a short static reason on any malformed input, matching the
/// reference decoder's checks.
pub(crate) fn decompress_block(
    compressed: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(expected_len.min(super::MAX_DECOMPRESS_PREALLOC_BYTES));
    let mut i = 0usize;

    while i < compressed.len() {
        let token = compressed[i];
        i += 1;

        // Literal length.
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                if i >= compressed.len() {
                    return Err("literal length extends past input");
                }
                let b = compressed[i];
                i += 1;
                lit_len += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        if lit_len > expected_len.saturating_sub(out.len()) {
            return Err("decoded length exceeds declared length");
        }

        // Copy literals.
        if compressed.len() - i < lit_len {
            return Err("literal data extends past input");
        }
        super::fast_copy::append_short(&mut out, &compressed[i..i + lit_len]);
        i += lit_len;

        // If we've consumed all input, this was the last token (literal-only).
        if i >= compressed.len() {
            break;
        }

        // Match offset (2 bytes LE).
        if compressed.len() - i < 2 {
            return Err("match offset extends past input");
        }
        let offset = usize::from(compressed[i]) | (usize::from(compressed[i + 1]) << 8);
        i += 2;
        if offset == 0 {
            return Err("zero match offset");
        }
        if offset > out.len() {
            return Err("match offset beyond output");
        }

        // Match length.
        let mut match_len = usize::from(token & 0x0F);
        if match_len == 15 {
            loop {
                if i >= compressed.len() {
                    return Err("match length extends past input");
                }
                let b = compressed[i];
                i += 1;
                match_len += usize::from(b);
                if b != 255 {
                    break;
                }
            }
        }
        match_len += MIN_MATCH;
        if match_len > expected_len.saturating_sub(out.len()) {
            return Err("decoded length exceeds declared length");
        }

        let start = out.len() - offset;
        copy_match(&mut out, start, offset, match_len);
    }

    if out.len() != expected_len {
        return Err("decoded length mismatch");
    }
    Ok(out)
}

/// Copy `len` bytes from `start` back in `out`, repeating the period
/// of length `offset` when the match overlaps itself (LZ4 semantics).
#[inline(always)]
fn copy_match(out: &mut Vec<u8>, start: usize, offset: usize, len: usize) {
    if offset >= len && len <= 32 {
        super::fast_copy::copy_within_short(out, start, len);
        return;
    }
    copy_match_slow(out, start, offset, len);
}

#[inline(never)]
fn copy_match_slow(out: &mut Vec<u8>, start: usize, offset: usize, len: usize) {
    if offset >= len {
        out.extend_from_within(start..start + len);
        return;
    }
    if offset <= 32 {
        super::fast_copy::copy_within_short(out, start, offset);
    } else {
        out.extend_from_within(start..start + offset);
    }
    let mut written = offset;
    while written < len {
        let n = written.min(len - written);
        let src = out.len() - written;
        if n <= 32 {
            super::fast_copy::copy_within_short(out, src, n);
        } else {
            out.extend_from_within(src..src + n);
        }
        written += n;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(block: &[u8], expected: usize) -> Result<Vec<u8>, &'static str> {
        omnizip_lz4::block::decompress_block(block, expected)
    }

    #[test]
    fn matches_reference_on_round_trips() {
        let inputs: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"a".to_vec(),
            b"abcdefghij".to_vec(),
            b"the quick brown fox jumps over the lazy dog. ".repeat(400),
            (0..40_000u32)
                .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
                .collect(),
            // Long overlapping run + literal mix.
            {
                let mut v = b"seed".repeat(10);
                v.extend(std::iter::repeat_n(b'x', 2000));
                v.extend_from_slice(b"tail");
                v.extend(std::iter::repeat_n(0u8, 5000));
                v
            },
        ];
        for data in inputs {
            let block = omnizip_lz4::block::compress_block(&data);
            let fast = decompress_block(&block, data.len()).expect("fast decode");
            let want = reference(&block, data.len()).expect("reference decode");
            assert_eq!(fast, want, "len {}", data.len());
            assert_eq!(fast, data, "round trip len {}", data.len());
        }
    }

    #[test]
    fn error_cases_match_reference() {
        // Truncated literal, trailing token, zero offset, offset past
        // output, truncated match length: both decoders must reject.
        let cases: &[&[u8]] = &[
            &[0x10],
            &[0x40, b'a', b'b', b'c'],
            &[0x00, 0x01, 0x00],
            &[0x10, b'a', 0x02, 0x00, 0x04],
            &[0x10, b'a', 0x01, 0x00, 0xFF],
            &[0xF0, 0x10, b'a'],
        ];
        for block in cases {
            let fast = decompress_block(block, 0);
            let want = reference(block, 0);
            assert_eq!(
                fast.is_ok(),
                want.is_ok(),
                "agreement on {block:?}: fast={fast:?} ref={want:?}"
            );
        }
        // Expected-length mismatch is rejected like the reference.
        let block = omnizip_lz4::block::compress_block(b"hello hello hello hello");
        assert!(decompress_block(&block, 5).is_err());
        assert!(reference(&block, 5).is_err());
    }
}
