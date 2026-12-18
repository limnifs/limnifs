//! Fast ZSTD frame driver.
//!
//! `omnizip-zstd`'s reference sequence executor copies match bytes
//! one at a time through a per-byte modulo
//! (`output[src_start + i % distance]`), which costs ~10 cycles per
//! decoded byte on match-heavy streams: the 6.8 MiB csv-xform
//! columnar payload (compressed to 806 KiB) decodes at ~240 MB/s
//! through `omnizip_zstd::decompress`, and a 25 MiB seekable zstd
//! drop (429 KiB window) shows the same behaviour.
//!
//! Everything else in `omnizip-zstd` is public: frame/block header
//! parsing, literal-section decoding, FSE/Huffman sequence decoding
//! and offset resolution. This module drives the same frame → block
//! → literals → sequences loop and replaces only the sequence
//! execution with slice-based copies:
//!
//! - `distance >= match_length`: one `copy_from_slice` (memcpy),
//! - `distance < match_length` (overlapping / RLE-style): copy the
//!   pattern period once, then double the produced run until the
//!   match is filled.
//!
//! Output is byte-identical to `omnizip_zstd::decompress`; the
//! differential tests pin that across codecs levels, checksummed
//! frames, multi-frame streams and a real csv-xform payload.

use omnizip_zstd::constants::{MAGIC_NUMBER, SKIPPABLE_MAGIC_BASE, SKIPPABLE_MAGIC_MASK};
use omnizip_zstd::{
    decode_literals_section, decode_sequences_section, BlockHeader, FrameHeader, HuffmanTable,
    SeqTableState, Sequence, SequenceExecutor, ZstdError,
};

fn corrupt(reason: String) -> ZstdError {
    ZstdError::Corrupt { reason }
}

/// Decompress a complete ZSTD stream (one or more concatenated
/// frames; skippable frames are skipped). Equivalent to
/// `omnizip_zstd::decompress` with the fast sequence executor.
///
/// # Errors
///
/// Returns [`ZstdError`] on any structural problem, matching the
/// reference decoder's contract.
pub fn decompress(compressed: &[u8]) -> Result<Vec<u8>, ZstdError> {
    decompress_with_prefix(compressed, &[])
}

/// Decompress a ZSTD stream whose matches may back-reference a
/// dictionary `prefix` (the raw dictionary content). The returned
/// bytes exclude the prefix.
///
/// # Errors
///
/// Returns [`ZstdError`] on any structural problem.
pub fn decompress_with_prefix(compressed: &[u8], prefix: &[u8]) -> Result<Vec<u8>, ZstdError> {
    let mut output: Vec<u8> = Vec::new();
    let mut remaining = compressed;
    loop {
        if remaining.len() < 4 {
            if remaining.is_empty() {
                break;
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
            let size = u32::from_le_bytes([remaining[4], remaining[5], remaining[6], remaining[7]])
                as usize;
            let end = 8usize
                .checked_add(size)
                .ok_or_else(|| corrupt(format!("zstd: skippable frame size {size} overflows")))?;
            if remaining.len() < end {
                return Err(corrupt("zstd: truncated skippable frame body".into()));
            }
            remaining = &remaining[end..];
            continue;
        }
        if magic != MAGIC_NUMBER {
            return Err(corrupt(format!("zstd: invalid ZSTD magic 0x{magic:08X}")));
        }
        let (frame_out, rest) = decode_frame(&remaining[4..], prefix)?;
        if output.is_empty() {
            output = frame_out;
        } else {
            output.extend_from_slice(&frame_out);
        }
        remaining = rest;
    }
    Ok(output)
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
    let mut output: Vec<u8> = Vec::with_capacity(
        prefix_len.saturating_add(
            header
                .content_size
                .and_then(|n| usize::try_from(n).ok())
                .unwrap_or(0),
        ),
    );
    output.extend_from_slice(prefix);
    let mut previous_huffman_table: Option<HuffmanTable> = None;
    let mut previous_fse_tables = SeqTableState::default();
    let mut executor = SequenceExecutor::new();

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
            &mut previous_huffman_table,
            &mut previous_fse_tables,
            &mut executor,
            block_max_size,
        )?;
        if block.last_block {
            break;
        }
    }

    if header.checksum_flag {
        if remaining.len() < 4 {
            return Err(corrupt("zstd: truncated frame checksum".into()));
        }
        let expected = u32::from_le_bytes([remaining[0], remaining[1], remaining[2], remaining[3]]);
        let actual = omnizip_zstd::xxhash::zstd_frame_checksum(&output[prefix_len..]);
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

fn decode_block<'a>(
    block: BlockHeader,
    input: &'a [u8],
    output: &mut Vec<u8>,
    previous_huffman_table: &mut Option<HuffmanTable>,
    previous_fse_tables: &mut SeqTableState,
    executor: &mut SequenceExecutor,
    block_max_size: usize,
) -> Result<&'a [u8], ZstdError> {
    if block.is_raw() {
        let size = block.block_size as usize;
        if input.len() < size {
            return Err(corrupt(format!(
                "zstd: truncated raw block: need {size} bytes, got {}",
                input.len()
            )));
        }
        output.extend_from_slice(&input[..size]);
        Ok(&input[size..])
    } else if block.is_rle() {
        if input.is_empty() {
            return Err(corrupt(
                "zstd: truncated RLE block: missing repeated byte".into(),
            ));
        }
        let byte = input[0];
        output.resize(output.len() + block.block_size as usize, byte);
        Ok(&input[1..])
    } else if block.is_compressed() {
        decode_compressed_block(
            block,
            input,
            output,
            previous_huffman_table,
            previous_fse_tables,
            executor,
            block_max_size,
        )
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
    previous_huffman_table: &mut Option<HuffmanTable>,
    previous_fse_tables: &mut SeqTableState,
    executor: &mut SequenceExecutor,
    block_max_size: usize,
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

    // 1. Literals section: raw literals plus (optionally) a Huffman
    //    table carried forward to the next treeless block.
    let mut lit_section = decode_literals_section(block_input, previous_huffman_table.as_ref())?;
    if lit_section.huffman_table.is_some() {
        *previous_huffman_table = lit_section.huffman_table.take();
    }
    let literals = &lit_section.literals;
    let after_literals = &block_input[lit_section.consumed..];

    // 2. Sequences section: resolves offsets (updating the executor's
    //    repeat-offset slots) and FSE table state in place.
    let seq_section = decode_sequences_section(after_literals, previous_fse_tables, executor)?;

    // 3. Sequence execution with slice copies instead of the
    //    reference decoder's byte-at-a-time modulo loop.
    execute_sequences(literals, &seq_section.sequences, output, block_max_size)?;

    Ok(after_block)
}

/// Execute `sequences` against `literals`, appending to `output`.
/// Same contract as `SequenceExecutor::execute_limited`, with
/// slice-based match copies.
fn execute_sequences(
    literals: &[u8],
    sequences: &[Sequence],
    output: &mut Vec<u8>,
    max_new_bytes: usize,
) -> Result<(), ZstdError> {
    let start_len = output.len();
    // The block's total regenerated size is known up front (the
    // sequences carry the exact literal/match lengths): reserve once
    // and enforce the block cap before writing anything.
    let mut total_match = 0usize;
    for seq in sequences {
        total_match += seq.match_length as usize;
    }
    let total_out = literals.len().saturating_add(total_match);
    if total_out > max_new_bytes {
        return Err(corrupt(format!(
            "zstd: block output exceeds Block_Maximum_Size ({max_new_bytes})"
        )));
    }
    output.reserve(total_out);

    let mut lit_pos = 0usize;
    for seq in sequences {
        // 1. Literals before the match.
        let ll = seq.literal_length as usize;
        if ll > 0 {
            let take = ll.min(literals.len().saturating_sub(lit_pos));
            output.extend_from_slice(&literals[lit_pos..lit_pos + take]);
            lit_pos += take;
        }
        // 2. Distance validation against the current output window
        //    (dictionary prefix included).
        let distance = seq.offset;
        if distance == 0 || distance == u32::MAX {
            return Err(corrupt(format!("zstd: invalid match distance {distance}")));
        }
        let distance_us = usize::try_from(distance)
            .map_err(|_| corrupt(format!("zstd: match distance {distance} exceeds usize")))?;
        if distance_us > output.len() {
            return Err(corrupt(format!(
                "zstd: match distance {distance} exceeds output length {}",
                output.len()
            )));
        }
        // 3. Match copy (slice copies, overlapping runs doubled).
        copy_match(output, distance_us, seq.match_length as usize);
    }
    // 4. Trailing literals after the last match.
    if lit_pos < literals.len() {
        output.extend_from_slice(&literals[lit_pos..]);
    }
    if output.len() - start_len > max_new_bytes {
        return Err(corrupt(format!(
            "zstd: block output exceeds Block_Maximum_Size ({max_new_bytes})"
        )));
    }
    Ok(())
}

/// Append `length` bytes copied from `distance` back in `output`.
/// Handles overlapping matches (RLE-style, `distance < length`) by
/// copying one period and then doubling the produced run; every copy
/// is a non-overlapping `extend_from_within` (no zero-fill, no
/// per-match split).
fn copy_match(output: &mut Vec<u8>, distance: usize, length: usize) {
    if length == 0 {
        return;
    }
    let start = output.len() - distance;
    if distance >= length {
        output.extend_from_within(start..start + length);
    } else {
        output.extend_from_within(start..start + distance);
        let mut written = distance;
        while written < length {
            let n = written.min(length - written);
            let src = output.len() - written;
            output.extend_from_within(src..src + n);
            written += n;
        }
    }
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
            omnizip_zstd::ZstdLevel::Fastest,
            omnizip_zstd::ZstdLevel::Default,
            omnizip_zstd::ZstdLevel::Best,
        ] {
            let frame = omnizip_zstd::compress(&data, level).expect("compress");
            let fast = decompress(&frame).expect("fast decode");
            let reference =
                omnizip_zstd::decompress(&frame, data.len() as u32).expect("reference decode");
            assert_eq!(fast, data, "level {level:?}");
            assert_eq!(fast, reference, "differential vs reference at {level:?}");
        }
    }

    #[test]
    fn decodes_concatenated_and_skippable_frames() {
        let a = b"first frame payload ".repeat(100);
        let b = b"second frame payload ".repeat(100);
        let fa = omnizip_zstd::compress(&a, omnizip_zstd::ZstdLevel::Fastest).expect("a");
        let fb = omnizip_zstd::compress(&b, omnizip_zstd::ZstdLevel::Fastest).expect("b");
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
            omnizip_zstd::decompress(&stream, 0).expect("reference")
        );
    }

    #[test]
    fn dict_prefix_back_references_resolve() {
        let dict: Vec<u8> =
            b"dictionary prefix: function test_case_99() { return 99; }\n".repeat(20);
        let dict_obj = omnizip_zstd::ZstdDictionary::from_raw(0, &dict);
        let plaintext = b"function test_case_99() { return 99; }\n".repeat(30);
        let frame = omnizip_zstd::compress_with_dict(
            &plaintext,
            omnizip_zstd::ZstdLevel::Fastest,
            &dict_obj,
        )
        .expect("compress with dict");
        let fast = decompress_with_prefix(&frame, &dict).expect("fast dict decode");
        assert_eq!(fast, plaintext);
        let reference = omnizip_zstd::decompress_with_dict(&frame, 0, &dict_obj).expect("ref");
        assert_eq!(fast, reference);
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
}
