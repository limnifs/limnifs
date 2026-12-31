//! Fast ZSTD frame driver.
//!
//! `omnizip-zstd`'s reference sequence executor copies match bytes
//! one at a time through a per-byte modulo
//! (`output[src_start + i % distance]`), which costs ~10 cycles per
//! decoded byte on match-heavy streams: the 6.8 MiB csv-xform
//! columnar payload (compressed to 806 KiB) decodes at ~240 MB/s
//! through `omnizip::zstd::decompress`, and a 25 MiB seekable zstd
//! drop (429 KiB window) shows the same behaviour.
//!
//! This module drives the same frame → block → literals → sequences
//! loop as `omnizip::zstd::decompress`, replacing the per-decode hot
//! spots with in-tree equivalents that are pinned byte-for-byte
//! against the reference decoder:
//!
//! - **Huffman literals** ([`super::zstd_lit`]): compact `1 << tableLog`
//!   lookup, inlined reverse bit reader.
//! - **Sequences** ([`super::zstd_seq`]): one fused decode-and-execute
//!   loop over flat tables; slice-copy match copies (`distance >=
//!   match_length` is one slice copy, overlapping runs are doubled).
//! - **Frame checksum**: an unrolled pure-Rust XXH64 (bit-identical to
//!   `omnizip::zstd::xxhash::zstd_frame_checksum`).
//!
//! Output is byte-identical to `omnizip::zstd::decompress`; the
//! differential tests pin that across codec levels, checksummed
//! frames, multi-frame streams and literal/sequence-heavy payloads.

use omnizip::zstd::constants::{MAGIC_NUMBER, SKIPPABLE_MAGIC_BASE, SKIPPABLE_MAGIC_MASK};
use omnizip::zstd::{BlockHeader, FrameHeader, ZstdError};

use super::zstd_lit::{decode_literals_section, FastHuffman, LiteralScratch};
use super::zstd_seq::{decode_and_execute, FastSeqState, INITIAL_REPEAT_OFFSETS};

// ── Splitting / finalization primitives for XXH64 ─────────────────────
//
// The frame checksum over the decoded payload is a fixed cost on every
// checksummed frame; `omnizip::codecs::xxhash` reads its words through
// per-byte closures and costs ~4 instructions per byte. This is a
// straight-from-the-spec unrolled xxhash64 (RFC-style, same constants
// as `xxhash.h`) that keeps the four accumulators in registers over
// `chunks_exact(32)` stripes.
const PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn xxh_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(PRIME64_1)
}

#[inline]
fn xxh_merge_round(acc: u64, val: u64) -> u64 {
    let val = xxh_round(0, val);
    (acc ^ val).wrapping_mul(PRIME64_1).wrapping_add(PRIME64_4)
}

#[inline]
fn read_u64_le(chunk: &[u8]) -> u64 {
    u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"))
}

/// XXH64 with an explicit seed — bit-identical to
/// `omnizip::codecs::xxhash::xxhash64_seeded` (verified by the
/// differential test below).
pub(crate) fn xxhash64_seeded(data: &[u8], seed: u64) -> u64 {
    let len = data.len();
    let mut hash: u64;
    let tail_start: usize;

    if len >= 32 {
        let mut v1 = seed.wrapping_add(PRIME64_1).wrapping_add(PRIME64_2);
        let mut v2 = seed.wrapping_add(PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(PRIME64_1);

        let mut chunks = data.chunks_exact(32);
        for chunk in &mut chunks {
            v1 = xxh_round(v1, read_u64_le(&chunk[0..8]));
            v2 = xxh_round(v2, read_u64_le(&chunk[8..16]));
            v3 = xxh_round(v3, read_u64_le(&chunk[16..24]));
            v4 = xxh_round(v4, read_u64_le(&chunk[24..32]));
        }
        hash = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        hash = xxh_merge_round(hash, v1);
        hash = xxh_merge_round(hash, v2);
        hash = xxh_merge_round(hash, v3);
        hash = xxh_merge_round(hash, v4);
        tail_start = len - (len % 32);
    } else {
        hash = seed.wrapping_add(PRIME64_5);
        tail_start = 0;
    }

    hash = hash.wrapping_add(len as u64);

    let tail = &data[tail_start..];
    let mut i = 0usize;
    while i + 8 <= tail.len() {
        let k1 = xxh_round(0, read_u64_le(&tail[i..i + 8]));
        hash ^= k1;
        hash = hash
            .rotate_left(27)
            .wrapping_mul(PRIME64_1)
            .wrapping_add(PRIME64_4);
        i += 8;
    }
    if i + 4 <= tail.len() {
        let word = u32::from_le_bytes(tail[i..i + 4].try_into().expect("4-byte chunk"));
        hash ^= u64::from(word).wrapping_mul(PRIME64_1);
        hash = hash
            .rotate_left(23)
            .wrapping_mul(PRIME64_2)
            .wrapping_add(PRIME64_3);
        i += 4;
    }
    while i < tail.len() {
        hash ^= u64::from(tail[i]).wrapping_mul(PRIME64_5);
        hash = hash.rotate_left(11).wrapping_mul(PRIME64_1);
        i += 1;
    }

    hash ^= hash >> 33;
    hash = hash.wrapping_mul(PRIME64_2);
    hash ^= hash >> 29;
    hash = hash.wrapping_mul(PRIME64_3);
    hash ^= hash >> 32;
    hash
}

/// ZSTD frame checksum: the low 32 bits of `XXH64(data, 0)` (same
/// contract as `omnizip::zstd::xxhash::zstd_frame_checksum`).
#[inline]
pub(crate) fn zstd_frame_checksum(data: &[u8]) -> u32 {
    xxhash64_seeded(data, 0) as u32
}

fn corrupt(reason: String) -> ZstdError {
    ZstdError::Corrupt { reason }
}

/// Decompress a complete ZSTD stream (one or more concatenated
/// frames; skippable frames are skipped). Equivalent to
/// `omnizip::zstd::decompress` with the fast sequence executor.
///
/// # Errors
///
/// Returns [`ZstdError`] on any structural problem, matching the
/// reference decoder's contract.
pub fn decompress(compressed: &[u8]) -> Result<Vec<u8>, ZstdError> {
    decompress_with_prefix(compressed, &[])
}

/// Next frame kind in a concatenated ZSTD stream.
enum FrameKind<'a> {
    /// A real frame: the bytes after the 4-byte magic.
    Frame(&'a [u8]),
    /// A skippable frame: the bytes after it.
    Skipped(&'a [u8]),
    /// End of stream.
    End,
}

/// Classify the head of `remaining` (4-byte magic, skippable bodies).
fn next_frame(remaining: &[u8]) -> Result<FrameKind<'_>, ZstdError> {
    if remaining.len() < 4 {
        if remaining.is_empty() {
            return Ok(FrameKind::End);
        }
        return Err(corrupt(format!(
            "zstd: trailing {} bytes are not a complete magic",
            remaining.len()
        )));
    }
    let magic = u32::from_le_bytes([remaining[0], remaining[1], remaining[2], remaining[3]]);
    if (magic & SKIPPABLE_MAGIC_MASK) == SKIPPABLE_MAGIC_BASE {
        if remaining.len() < 8 {
            return Err(corrupt("zstd: truncated skippable frame".into()));
        }
        let size =
            u32::from_le_bytes([remaining[4], remaining[5], remaining[6], remaining[7]]) as usize;
        let end = 8usize
            .checked_add(size)
            .ok_or_else(|| corrupt(format!("zstd: skippable frame size {size} overflows")))?;
        if remaining.len() < end {
            return Err(corrupt("zstd: truncated skippable frame body".into()));
        }
        return Ok(FrameKind::Skipped(&remaining[end..]));
    }
    if magic != MAGIC_NUMBER {
        return Err(corrupt(format!("zstd: invalid ZSTD magic 0x{magic:08X}")));
    }
    Ok(FrameKind::Frame(&remaining[4..]))
}

/// Decompress a ZSTD stream whose matches may back-reference a
/// dictionary `prefix` (the raw dictionary content). The returned
/// bytes exclude the prefix.
///
/// # Errors
///
/// Returns [`ZstdError`] on any structural problem.
pub fn decompress_with_prefix(compressed: &[u8], prefix: &[u8]) -> Result<Vec<u8>, ZstdError> {
    decompress_with_capacity(compressed, prefix, 0)
}

/// Decompress with an output-size hint.
///
/// The hint only sizes the output buffer (avoiding repeated
/// reallocation while the stream grows); the decoded length is
/// whatever the frames declare. Without a prefix, every frame decodes
/// straight into the single output buffer — a multi-frame stream
/// (`compress_mt`) otherwise allocated a per-frame buffer and copied
/// it in on top of the growth reallocation. Match distances are
/// validated against the current frame's own output, so frames stay
/// independent exactly as the reference decoder decodes them.
///
/// # Errors
///
/// Returns [`ZstdError`] on any structural problem.
pub fn decompress_with_capacity(
    compressed: &[u8],
    prefix: &[u8],
    capacity_hint: usize,
) -> Result<Vec<u8>, ZstdError> {
    if prefix.is_empty() {
        let mut output: Vec<u8> =
            Vec::with_capacity(capacity_hint.min(super::MAX_DECOMPRESS_PREALLOC_BYTES));
        let mut remaining = compressed;
        loop {
            match next_frame(remaining)? {
                FrameKind::End => return Ok(output),
                FrameKind::Skipped(rest) => remaining = rest,
                FrameKind::Frame(body) => {
                    remaining = decode_frame_into(body, &mut output)?;
                }
            }
        }
    }
    let mut output: Vec<u8> = Vec::with_capacity(
        capacity_hint
            .min(super::MAX_DECOMPRESS_PREALLOC_BYTES)
            .saturating_add(prefix.len()),
    );
    let mut remaining = compressed;
    loop {
        match next_frame(remaining)? {
            FrameKind::End => break,
            FrameKind::Skipped(rest) => remaining = rest,
            FrameKind::Frame(body) => {
                let (frame_out, rest) = decode_frame(body, prefix)?;
                if output.is_empty() {
                    output = frame_out;
                } else {
                    output.extend_from_slice(&frame_out);
                }
                remaining = rest;
            }
        }
    }
    Ok(output)
}

/// Decode a complete zstd stream, appending its plaintext to
/// `output` (which may already hold an earlier frame's bytes: each
/// frame's matches stay inside its own appended range). Returns the
/// number of bytes appended.
///
/// # Errors
///
/// Returns [`ZstdError`] on any structural problem.
pub(crate) fn decompress_append(
    compressed: &[u8],
    output: &mut Vec<u8>,
) -> Result<usize, ZstdError> {
    let before = output.len();
    let mut remaining = compressed;
    loop {
        match next_frame(remaining)? {
            FrameKind::End => return Ok(output.len() - before),
            FrameKind::Skipped(rest) => remaining = rest,
            FrameKind::Frame(body) => {
                remaining = decode_frame_into(body, output)?;
            }
        }
    }
}

/// Decode one frame (starting just past the 4-byte magic) straight
/// into `output`. Returns the remaining input.
///
/// `output` may already hold earlier frames; matches are validated
/// against the bytes this frame produced (`min_valid` = the output
/// length at frame start), so a corrupt stream cannot reach across
/// frame boundaries into earlier frames' bytes.
fn decode_frame_into<'a>(input: &'a [u8], output: &mut Vec<u8>) -> Result<&'a [u8], ZstdError> {
    let (header, mut remaining) = FrameHeader::parse(input)?;
    let window_size = match (header.window_size, header.content_size) {
        (Some(size), _) => size,
        (None, Some(size)) => size,
        (None, None) => 128 * 1024,
    };
    let block_max_size = window_size.min(128 * 1024) as usize;
    if header.dictionary_id.is_some() {
        return Err(corrupt(format!(
            "zstd: frame requires dictionary 0x{:08X}",
            header.dictionary_id.unwrap_or(0)
        )));
    }
    if let Some(size) = header.content_size.and_then(|n| usize::try_from(n).ok()) {
        // Size the buffer for this frame up front when the frame
        // declares its content size; allocation still grows lazily if
        // the declaration is short. The wire-declared size is capped
        // before reserving so a tiny hostile frame cannot request a
        // multi-GiB allocation: no more than the blocks that fit in the
        // remaining input can produce (same bound as the reference
        // decoder, omnizip-rs PR #1013).
        let reachable = (remaining.len() / 4 + 1).saturating_mul(block_max_size);
        let size = size
            .min(reachable)
            .min(super::MAX_DECOMPRESS_PREALLOC_BYTES);
        let free = output.capacity().saturating_sub(output.len());
        if size > free {
            output.reserve(size - free);
        }
    }
    let frame_start = output.len();
    let mut state = FrameState::new();

    loop {
        let (block, after_block) = BlockHeader::parse(remaining)?;
        if block.is_reserved() {
            return Err(corrupt(format!(
                "zstd: reserved block type (raw=0x{:06X})",
                block.raw
            )));
        }
        remaining = decode_block(
            block,
            after_block,
            output,
            &mut state,
            block_max_size,
            frame_start,
        )?;
        if block.last_block {
            break;
        }
    }

    // RFC 8878 §3.1.1.1.5: when Frame_Content_Size is present it is
    // the exact regenerated size. Hardening parity with zstd 1.6 /
    // omnizip-rs PR #1013.
    if let Some(declared_len) = header.content_size {
        let decoded_len = output.len() - frame_start;
        if decoded_len as u64 != declared_len {
            return Err(corrupt(format!(
                "zstd: frame content size mismatch: header declares {declared_len} bytes, decoded {decoded_len}"
            )));
        }
    }

    if header.checksum_flag {
        if remaining.len() < 4 {
            return Err(corrupt("zstd: truncated frame checksum".into()));
        }
        let expected = u32::from_le_bytes([remaining[0], remaining[1], remaining[2], remaining[3]]);
        let actual = zstd_frame_checksum(&output[frame_start..]);
        if expected != actual {
            return Err(corrupt(format!(
                "zstd: frame checksum mismatch: stored {expected:#010X}, computed {actual:#010X}"
            )));
        }
        remaining = &remaining[4..];
    }

    Ok(remaining)
}

/// Decode one frame (starting just past the 4-byte magic). Returns
/// the frame's plaintext (excluding the dictionary prefix) and the
/// remaining input.
fn decode_frame<'a>(input: &'a [u8], prefix: &[u8]) -> Result<(Vec<u8>, &'a [u8]), ZstdError> {
    let (header, mut remaining) = FrameHeader::parse(input)?;
    // Block_Maximum_Size = min(Window_Size, 128 KB); for a
    // single-segment frame Window_Size is the Frame_Content_Size.
    let window_size = match (header.window_size, header.content_size) {
        (Some(size), _) => size,
        (None, Some(size)) => size,
        (None, None) => 128 * 1024,
    };
    let block_max_size = window_size.min(128 * 1024) as usize;
    if header.dictionary_id.is_some() {
        return Err(corrupt(format!(
            "zstd: frame requires dictionary 0x{:08X}",
            header.dictionary_id.unwrap_or(0)
        )));
    }
    let prefix_len = prefix.len();
    let reachable = (remaining.len() / 4 + 1).saturating_mul(block_max_size);
    let mut output: Vec<u8> = Vec::with_capacity(
        prefix_len.saturating_add(
            header
                .content_size
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0)
                .min(reachable)
                .min(super::MAX_DECOMPRESS_PREALLOC_BYTES),
        ),
    );
    output.extend_from_slice(prefix);
    let mut state = FrameState::new();

    loop {
        let (block, after_block) = BlockHeader::parse(remaining)?;
        if block.is_reserved() {
            return Err(corrupt(format!(
                "zstd: reserved block type (raw=0x{:06X})",
                block.raw
            )));
        }
        remaining = decode_block(
            block,
            after_block,
            &mut output,
            &mut state,
            block_max_size,
            0,
        )?;
        if block.last_block {
            break;
        }
    }

    // RFC 8878 §3.1.1.1.5: an advertised Frame_Content_Size must equal
    // the regenerated frame size (excluding the dictionary prefix).
    if let Some(declared_len) = header.content_size {
        let decoded_len = output.len() - prefix_len;
        if decoded_len as u64 != declared_len {
            return Err(corrupt(format!(
                "zstd: frame content size mismatch: header declares {declared_len} bytes, decoded {decoded_len}"
            )));
        }
    }

    if header.checksum_flag {
        if remaining.len() < 4 {
            return Err(corrupt("zstd: truncated frame checksum".into()));
        }
        let expected = u32::from_le_bytes([remaining[0], remaining[1], remaining[2], remaining[3]]);
        let actual = zstd_frame_checksum(&output[prefix_len..]);
        if expected != actual {
            return Err(corrupt(format!(
                "zstd: frame checksum mismatch: stored {expected:#010X}, computed {actual:#010X}"
            )));
        }
        remaining = &remaining[4..];
    }

    if prefix_len == 0 {
        Ok((output, remaining))
    } else {
        Ok((output.split_off(prefix_len), remaining))
    }
}

/// Per-frame decoder state carried across blocks: the Huffman literals
/// table (Compressed block -> Treeless repeat), the FSE sequence
/// tables, the repeat offsets, and the literals decode scratch. Held
/// across a frame's blocks so the per-block tables and literal buffers
/// reuse their allocations instead of allocating per block.
struct FrameState {
    previous_huffman_table: Option<FastHuffman>,
    fse_state: FastSeqState,
    repeat_offsets: [u32; 3],
    literals: LiteralScratch,
}

impl FrameState {
    fn new() -> Self {
        Self {
            previous_huffman_table: None,
            fse_state: FastSeqState::default(),
            repeat_offsets: INITIAL_REPEAT_OFFSETS,
            literals: LiteralScratch::default(),
        }
    }
}

fn decode_block<'a>(
    block: BlockHeader,
    input: &'a [u8],
    output: &mut Vec<u8>,
    state: &mut FrameState,
    block_max_size: usize,
    min_valid: usize,
) -> Result<&'a [u8], ZstdError> {
    if block.is_raw() {
        let size = block.block_size as usize;
        if size > block_max_size {
            return Err(corrupt(format!(
                "zstd: raw block size {size} exceeds Block_Maximum_Size {block_max_size}"
            )));
        }
        if input.len() < size {
            return Err(corrupt(format!(
                "zstd: truncated raw block: need {size} bytes, got {}",
                input.len()
            )));
        }
        output.extend_from_slice(&input[..size]);
        Ok(&input[size..])
    } else if block.is_rle() {
        let size = block.block_size as usize;
        if size > block_max_size {
            return Err(corrupt(format!(
                "zstd: RLE block size {size} exceeds Block_Maximum_Size {block_max_size}"
            )));
        }
        if input.is_empty() {
            return Err(corrupt(
                "zstd: truncated RLE block: missing repeated byte".into(),
            ));
        }
        let byte = input[0];
        output.resize(output.len() + size, byte);
        Ok(&input[1..])
    } else if block.is_compressed() {
        decode_compressed_block(block, input, output, state, block_max_size, min_valid)
    } else {
        Err(corrupt(format!(
            "zstd: reserved block type {}",
            block.block_type
        )))
    }
}

fn decode_compressed_block<'a>(
    block: BlockHeader,
    input: &'a [u8],
    output: &mut Vec<u8>,
    state: &mut FrameState,
    block_max_size: usize,
    min_valid: usize,
) -> Result<&'a [u8], ZstdError> {
    let block_end = block.block_size as usize;
    if input.len() < block_end {
        return Err(corrupt(format!(
            "zstd: truncated compressed block: header says {block_end}, got {}",
            input.len()
        )));
    }
    let block_input = &input[..block_end];
    let after_block = &input[block_end..];

    // 1. Literals section: decoded into the frame's scratch buffer,
    //    with the Huffman table carried forward to the next treeless
    //    block (or rebuilt in place over the previous table's buffer).
    let consumed = decode_literals_section(
        block_input,
        &mut state.previous_huffman_table,
        &mut state.literals,
    )?;
    let after_literals = &block_input[consumed..];

    // 2. Fused sequences decode + execute: same bit-read order as the
    //    reference, with flat tables, an inlined bit reader and slice
    //    match copies instead of the per-byte modulo loop.
    decode_and_execute(
        after_literals,
        &state.literals.literals,
        output,
        block_max_size,
        min_valid,
        &mut state.fse_state,
        &mut state.repeat_offsets,
    )?;

    Ok(after_block)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus() -> Vec<u8> {
        // Structured text with both long-range repeats and short
        // overlapping runs.
        let mut data = Vec::new();
        for i in 0..800u32 {
            data.extend_from_slice(
                format!(
                    "row {i},region=north,value={},note=aaaaaaaaaaaaaaaaaa\n",
                    i % 977
                )
                .as_bytes(),
            );
        }
        data.extend(std::iter::repeat(0u8).take(16 * 1024));
        data
    }

    #[test]
    fn matches_reference_decoder_across_levels() {
        let data = corpus();
        for level in [
            omnizip::zstd::ZstdLevel::Fastest,
            omnizip::zstd::ZstdLevel::Default,
            omnizip::zstd::ZstdLevel::Best,
        ] {
            let frame = omnizip::zstd::compress(&data, level).expect("compress");
            let fast = decompress(&frame).expect("fast decode");
            let reference =
                omnizip::zstd::decompress(&frame, data.len() as u32).expect("reference decode");
            assert_eq!(fast, data, "level {level:?}");
            assert_eq!(fast, reference, "differential vs reference at {level:?}");
        }
    }

    #[test]
    fn decodes_concatenated_and_skippable_frames() {
        let a = b"first frame payload ".repeat(100);
        let b = b"second frame payload ".repeat(100);
        let fa = omnizip::zstd::compress(&a, omnizip::zstd::ZstdLevel::Fastest).expect("a");
        let fb = omnizip::zstd::compress(&b, omnizip::zstd::ZstdLevel::Fastest).expect("b");
        let mut stream = Vec::new();
        stream.extend_from_slice(&fa);
        // A skippable frame between the two real frames.
        stream.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18]);
        stream.extend_from_slice(&4u32.to_le_bytes());
        stream.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        stream.extend_from_slice(&fb);
        let out = decompress(&stream).expect("decode");
        let mut expect = a.clone();
        expect.extend_from_slice(&b);
        assert_eq!(out, expect);
        assert_eq!(
            out,
            omnizip::zstd::decompress(&stream, 0).expect("reference")
        );
    }

    #[test]
    fn dict_prefix_back_references_resolve() {
        let dict: Vec<u8> =
            b"dictionary prefix: function test_case_99() { return 99; }\n".repeat(20);
        let dict_obj = omnizip::zstd::ZstdDictionary::from_raw(0, &dict);
        let plaintext = b"function test_case_99() { return 99; }\n".repeat(30);
        let frame = omnizip::zstd::compress_with_dict(
            &plaintext,
            omnizip::zstd::ZstdLevel::Fastest,
            &dict_obj,
        )
        .expect("compress with dict");
        let fast = decompress_with_prefix(&frame, &dict).expect("fast dict decode");
        assert_eq!(fast, plaintext);
        let reference = omnizip::zstd::decompress_with_dict(&frame, 0, &dict_obj).expect("ref");
        assert_eq!(fast, reference);
    }

    #[test]
    fn literal_heavy_payloads_match_reference() {
        // Skewed alphabet over several blocks: Huffman-coded literals
        // dominate, with treeless (repeat-table) blocks and a few
        // short matches mixed in.
        let mut state = 0x1234_5678_9ABC_DEF0u64;
        let mut data = Vec::with_capacity(300 * 1024);
        for i in 0..300 * 1024u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let b = (state >> 33) as u8;
            data.push(match b & 0x0F {
                0..=7 => b'a',
                8..=11 => b'b',
                12..=13 => b'c',
                14 => b'd',
                _ => (i & 0xFF) as u8,
            });
        }
        for level in [
            omnizip::zstd::ZstdLevel::Fastest,
            omnizip::zstd::ZstdLevel::Default,
            omnizip::zstd::ZstdLevel::Best,
        ] {
            let frame = omnizip::zstd::compress(&data, level).expect("compress");
            let fast = decompress(&frame).expect("fast decode");
            assert_eq!(fast, data, "level {level:?}");
            let reference =
                omnizip::zstd::decompress(&frame, data.len() as u32).expect("reference decode");
            assert_eq!(fast, reference, "differential vs reference at {level:?}");
        }
    }

    #[test]
    fn fast_xxhash64_matches_reference_across_lengths() {
        let mut state = 0x0DDB_AA11_5EEDu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let max = 4096usize;
        let data: Vec<u8> = (0..max).map(|_| (next() >> 56) as u8).collect();
        for len in 0..=max {
            let slice = &data[..len];
            for seed in [0u64, 1, 0x9E37_79B9_7F4A_7C15, u64::MAX] {
                assert_eq!(
                    xxhash64_seeded(slice, seed),
                    omnizip::zstd::xxhash::xxhash64_seeded(slice, seed),
                    "len {len} seed {seed:#x}"
                );
            }
            assert_eq!(
                zstd_frame_checksum(slice),
                omnizip::zstd::xxhash::zstd_frame_checksum(slice),
                "frame checksum len {len}"
            );
        }
        // Golden vector from the zstd repository (1 MiB of zeros).
        let zeros = vec![0u8; 1_048_576];
        assert_eq!(zstd_frame_checksum(&zeros), 0xE116_3EF1);
    }

    #[test]
    fn corrupt_distance_is_rejected() {
        // A frame whose only sequence references past the output
        // must fail rather than slice out of bounds; reuse the
        // reference decoder's oversized-block vector, which our
        // driver must reject on the block cap.
        let data: &[u8] = &[
            0x28, 0xb5, 0x2f, 0xfd, 0x28, 0x22, 0x55, 0x00, 0x00, 0x91, 0x00, 0xb5, 0x28, 0xa6,
            0x02, 0x23, 0x34, 0x81, 0x1b, 0xbf, 0xff, 0xf7, 0xd7, 0xdd, 0x00, 0xe4, 0x23, 0x34,
        ];
        assert!(decompress(data).is_err());
    }
    /// Raw/RLE single-block frame with a 1 KiB window (Block_Maximum_Size
    /// = 1024) and no declared content size.
    fn raw_block_frame(block_type: u32, block_size: u32, content: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
        let header = (block_size << 3) | (block_type << 1) | 1;
        frame.extend_from_slice(&header.to_le_bytes()[..3]);
        frame.extend_from_slice(content);
        frame
    }

    #[test]
    fn raw_and_rle_blocks_over_block_max_size_are_rejected() {
        // Block_Maximum_Size = min(Window_Size, 128 KiB) = 1024 here
        // (RFC 8878 §3.1.1.2; omnizip-rs PR #1013 parity).
        let err = decompress(&raw_block_frame(0, 2000, &[0u8; 2000])).expect_err("raw over cap");
        assert!(format!("{err}").contains("Block_Maximum_Size"), "{err}");
        let err = decompress(&raw_block_frame(1, 2000, &[0x61])).expect_err("rle over cap");
        assert!(format!("{err}").contains("Block_Maximum_Size"), "{err}");
        // At the cap is accepted.
        let frame = raw_block_frame(0, 1024, &[0x61u8; 1024]);
        assert_eq!(decompress(&frame).expect("raw at cap"), vec![0x61u8; 1024]);
    }

    #[test]
    fn frame_content_size_mismatch_is_rejected() {
        // Single-segment frame (FHD 0x20, single_segment=1, FCS_flag=0
        // -> 1-byte FCS) declaring 5 bytes around a 3-byte raw block.
        let mut frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 5];
        let header = (3u32 << 3) | 1;
        frame.extend_from_slice(&header.to_le_bytes()[..3]);
        frame.extend_from_slice(b"abc");
        let err = decompress(&frame).expect_err("FCS mismatch");
        assert!(format!("{err}").contains("content size mismatch"), "{err}");
        // Matching declaration decodes.
        let mut ok = vec![0x28, 0xB5, 0x2F, 0xFD, 0x20, 3];
        ok.extend_from_slice(&header.to_le_bytes()[..3]);
        ok.extend_from_slice(b"abc");
        assert_eq!(decompress(&ok).expect("matching FCS"), b"abc");
    }
}
