//! Fast in-tree ZSTD literals-section decoder (RFC 8878 §3.1.1.3.1).
//!
//! Replaces `omnizip_zstd::decode_literals_section` inside the
//! [`super::zstd_fast`] frame driver. The reference decoder builds a
//! `1 << 11`-entry lookup table, decodes each symbol through
//! `BitStream::peek_bits` (which saves and restores three reader
//! fields) and calls the non-inlined `BitStream::reload` after every
//! symbol or four-symbol group — ~150 instructions per literal byte on
//! Huffman-heavy blocks. This implementation parses the same section
//! header and weight encoding in-tree (avoiding the reference's
//! full `1 << 11` table build) and drives the symbol loop over a
//! compact `1 << tableLog` packed lookup table with the inlined
//! reverse bit reader from [`super::zstd_seq`].
//!
//! The symbol-loop orchestration mirrors the reference
//! `HuffmanDecoder::decode_into` exactly: while at least four symbols
//! remain and the full reload reports `Unfinished`, decode four
//! symbols between reloads; otherwise decode one symbol per reload.
//! Output is byte-identical to the reference path (the `zstd_fast`
//! differential tests pin it against `omnizip_zstd::decompress`).

use omnizip_zstd::constants::{
    LITERALS_BLOCK_COMPRESSED, LITERALS_BLOCK_RAW, LITERALS_BLOCK_RLE, LITERALS_BLOCK_TREELESS,
};
use omnizip_zstd::ZstdError;

use super::zstd_seq::RevBitStream;

/// Maximum number of distinct Huffman symbols ZSTD supports.
const HUF_SYMBOLVALUE_MAX: usize = 255;
/// Maximum Huffman code length ZSTD permits (`MAX_BITS`).
const HUF_TABLELOG_MAX: u8 = 11;
/// Fixed lookup array capacity (`1 << 11`): indexing a constant-size
/// array with the top-bits value (`& (LEN - 1)` is a no-op for any
/// `table_log <= 11`) lets the bounds check disappear from the symbol
/// loop, and keeps the table inline with no separate length field.
const HUF_LOOKUP_LEN: usize = 1 << 11;

/// A Huffman decode table: `1 << table_log` packed entries indexed by
/// the top `table_log` bits of the stream. Entry layout: low byte =
/// symbol, high byte = code length (0 = unassigned prefix).
pub(crate) struct FastHuffman {
    lookup: Box<[u16; HUF_LOOKUP_LEN]>,
    table_log: u32,
}

/// Reusable per-frame scratch for the literals decoder: the decoded
/// literals buffer handed to the sequence executor, the Huffman
/// weights scratch, and the FSE weight-table buffer. Kept across
/// blocks (and frames, via the caller) so per-block decoding does not
/// allocate once the buffers have reached their high-water mark.
pub(crate) struct LiteralScratch {
    /// Decoded literals of the current block.
    pub(crate) literals: Vec<u8>,
    /// Per-symbol Huffman weights ([`HUF_SYMBOLVALUE_MAX`] symbols plus
    /// the implied last weight).
    weights: [u8; HUF_SYMBOLVALUE_MAX + 1],
    /// FSE decode table for FSE-compressed weights.
    weight_table: Vec<super::zstd_seq::FseDecodedEntry>,
}

impl Default for LiteralScratch {
    fn default() -> Self {
        Self {
            literals: Vec::new(),
            weights: [0u8; HUF_SYMBOLVALUE_MAX + 1],
            weight_table: Vec::new(),
        }
    }
}

impl FastHuffman {
    /// Build the compact decode table from per-symbol weights, using
    /// the ZSTD weight-grouped DTable layout (same construction as the
    /// reference `build_zstd_lookup`, without expanding to `1 << 11`).
    /// Symbols are bucketed by weight with a counting sort and each
    /// symbol's run is filled with a slice fill.
    ///
    /// When `reuse` is supplied its lookup box is rebuilt in place
    /// (every reachable entry is overwritten), so a frame's sequence of
    /// compressed literals blocks does not allocate a fresh table.
    fn from_weights_into(weights: &[u8], reuse: Option<Self>) -> Result<Self, ZstdError> {
        let mut weight_total: u32 = 0;
        let mut counts = [0u16; 12];
        let mut max_weight = 0usize;
        for &w in weights {
            if w == 0 {
                continue;
            }
            if w > HUF_TABLELOG_MAX {
                return Err(ZstdError::Corrupt {
                    reason: format!("huffman weight {w} exceeds tableLog max"),
                });
            }
            let wu = usize::from(w);
            weight_total += (1u32 << wu) >> 1;
            counts[wu] += 1;
            max_weight = max_weight.max(wu);
        }
        if weight_total == 0 {
            return Err(ZstdError::Corrupt {
                reason: "huffman weights: no present symbols".into(),
            });
        }
        let table_log = if weight_total.is_power_of_two() {
            weight_total.ilog2()
        } else {
            weight_total.ilog2() + 1
        };
        if table_log > 11 {
            return Err(ZstdError::Corrupt {
                reason: format!("huffman tableLog {table_log} exceeds MAX_BITS 11"),
            });
        }
        let table_size = 1usize << table_log;
        let mut starts = [0usize; 13];
        for w in 1..=max_weight {
            starts[w + 1] = starts[w] + usize::from(counts[w]);
        }
        let mut cursor = starts;
        let mut order = [0u16; 256];
        for (sym, &w) in weights.iter().enumerate() {
            if w != 0 {
                let wu = usize::from(w);
                order[cursor[wu]] = sym as u16;
                cursor[wu] += 1;
            }
        }
        let mut lookup = match reuse {
            Some(table) => table.lookup,
            None => Box::new([0u16; HUF_LOOKUP_LEN]),
        };
        let mut pos = 0usize;
        for w in 1..=max_weight {
            let length = (table_log + 1 - u32::try_from(w).expect("w <= 11")) as u16;
            let entries_per_symbol = (1usize << w) >> 1;
            for &sym in &order[starts[w]..starts[w + 1]] {
                let entry = sym | (length << 8);
                let end = (pos + entries_per_symbol).min(table_size);
                if pos < end {
                    lookup[pos..end].fill(entry);
                    pos = end;
                }
            }
        }
        // A reused buffer may hold entries from a larger previous table
        // past this table's extent; clear them so an incomplete table
        // (weights that don't fill `table_size`) keeps the fresh-buffer
        // "unassigned" marker on every reachable entry.
        if pos < table_size {
            lookup[pos..table_size].fill(0);
        }
        Ok(Self { lookup, table_log })
    }

    /// Decode one symbol from `bs` (advances by the code length).
    #[inline(always)]
    fn decode(&self, bs: &mut RevBitStream<'_>) -> Result<u8, ZstdError> {
        let peek = (bs.peek_top(self.table_log) as usize) & (HUF_LOOKUP_LEN - 1);
        let entry = self.lookup[peek];
        let length = entry >> 8;
        if length == 0 {
            return Err(ZstdError::Corrupt {
                reason: format!(
                    "huffman lookup miss: peek={peek:#012b} (table has no code for this prefix)"
                ),
            });
        }
        bs.skip_bits(u32::from(length));
        Ok(entry as u8)
    }
}

/// Compute the implied last weight from the weights seen so far, using
/// the Kraft inequality: `sum(1 << w >> 1) == 1 << tableLog`.
/// Mirrors the reference `HUF_readStats_body` calculation.
fn implied_last_weight(weights: &[u8]) -> Result<u8, ZstdError> {
    let mut weight_total: u32 = 0;
    for &w in weights {
        if w > HUF_TABLELOG_MAX {
            return Err(ZstdError::Corrupt {
                reason: format!("huffman weight {w} exceeds tableLog max"),
            });
        }
        weight_total += (1u32 << w) >> 1;
    }
    if weight_total == 0 {
        return Err(ZstdError::Corrupt {
            reason: "huffman weights sum to 0".into(),
        });
    }
    let table_log = 32 - weight_total.leading_zeros();
    if table_log > u32::from(HUF_TABLELOG_MAX) {
        return Err(ZstdError::Corrupt {
            reason: format!("huffman tableLog {table_log} exceeds max"),
        });
    }
    let total = 1u32 << table_log;
    let rest = total - weight_total;
    if rest == 0 {
        return Err(ZstdError::Corrupt {
            reason: "huffman weights already sum to total; no implied weight needed".into(),
        });
    }
    if rest & (rest - 1) != 0 {
        return Err(ZstdError::Corrupt {
            reason: format!("huffman implied weight remainder {rest} is not a power of two"),
        });
    }
    let last_weight = 32 - rest.leading_zeros();
    if last_weight > u32::from(HUF_TABLELOG_MAX) {
        return Err(ZstdError::Corrupt {
            reason: format!("huffman implied weight {last_weight} exceeds max"),
        });
    }
    Ok(last_weight as u8)
}

/// Read the per-symbol Huffman weights from the head of `src` (same
/// wire format as the reference `HUF_readStats_body`: direct 4-bit
/// packing when `iSize >= 128`, FSE-compressed otherwise). Writes the
/// weights (including the implied last weight) into `weights` and
/// returns `(weight_count, bytes_consumed)`, without building a
/// decoding table.
fn read_huffman_weights(
    src: &[u8],
    weights: &mut [u8; HUF_SYMBOLVALUE_MAX + 1],
    weight_table: &mut Vec<super::zstd_seq::FseDecodedEntry>,
) -> Result<(usize, usize), ZstdError> {
    if src.is_empty() {
        return Err(ZstdError::Corrupt {
            reason: "empty huffman header".into(),
        });
    }
    let i_size = usize::from(src[0]);
    if i_size >= 128 {
        let o_size = i_size - 127;
        let packed_bytes = o_size.div_ceil(2);
        let needed = 1 + packed_bytes;
        if src.len() < needed {
            return Err(ZstdError::Corrupt {
                reason: format!(
                    "truncated direct huffman weights: need {needed} bytes, got {}",
                    src.len()
                ),
            });
        }
        let mut n = 0usize;
        for i in (0..o_size).step_by(2) {
            let byte = src[1 + i / 2];
            weights[n] = byte >> 4;
            n += 1;
            if i + 1 < o_size {
                weights[n] = byte & 0x0F;
                n += 1;
            }
        }
        let implied = implied_last_weight(&weights[..n])?;
        weights[n] = implied;
        Ok((n + 1, needed))
    } else {
        if 1 + i_size > src.len() {
            return Err(ZstdError::Corrupt {
                reason: format!("FSE weights: need {} bytes, got {}", 1 + i_size, src.len()),
            });
        }
        let ts = &src[1..=i_size];
        let (tb, log) = super::zstd_seq::read_fse_weight_table(ts, weight_table)?;
        let bs = &ts[tb..];
        let n = super::zstd_seq::decode_fse_weights_into(
            weight_table,
            log,
            bs,
            &mut weights[..HUF_SYMBOLVALUE_MAX],
        )?;
        let implied = implied_last_weight(&weights[..n])?;
        weights[n] = implied;
        Ok((n + 1, 1 + i_size))
    }
}

/// Decode a literals section at the head of `input`. Writes the
/// literal bytes into `scratch.literals`, installs the Huffman table
/// into `previous` when this block is a Compressed block (carried into
/// a following Treeless block, or rebuilt in place over the previous
/// table's storage), and returns the number of input bytes consumed.
pub(crate) fn decode_literals_section(
    input: &[u8],
    previous: &mut Option<FastHuffman>,
    scratch: &mut LiteralScratch,
) -> Result<usize, ZstdError> {
    if input.is_empty() {
        return Err(ZstdError::Corrupt {
            reason: "empty literals section".into(),
        });
    }
    let header0 = input[0];
    let block_type = header0 & 0x03;
    match block_type {
        LITERALS_BLOCK_RAW => {
            let (regen_size, header_size) = size_format_raw_rle(header0, input)?;
            let size = regen_size as usize;
            let end = header_size
                .checked_add(size)
                .ok_or_else(|| ZstdError::Corrupt {
                    reason: format!("raw literals size {size} overflows usize"),
                })?;
            if input.len() < end {
                return Err(ZstdError::Corrupt {
                    reason: format!(
                        "truncated raw literals: need {end} bytes, got {}",
                        input.len()
                    ),
                });
            }
            scratch.literals.clear();
            scratch.literals.extend_from_slice(&input[header_size..end]);
            Ok(end)
        }
        LITERALS_BLOCK_RLE => {
            let (regen_size, header_size) = size_format_raw_rle(header0, input)?;
            let needed = header_size
                .checked_add(1)
                .ok_or_else(|| ZstdError::Corrupt {
                    reason: format!("rle literals header size {header_size} overflows usize"),
                })?;
            if input.len() < needed {
                return Err(ZstdError::Corrupt {
                    reason: "truncated RLE literals: missing repeated byte".into(),
                });
            }
            scratch.literals.clear();
            scratch
                .literals
                .resize(regen_size as usize, input[header_size]);
            Ok(needed)
        }
        LITERALS_BLOCK_COMPRESSED => decode_compressed(input, previous, false, scratch),
        LITERALS_BLOCK_TREELESS => decode_compressed(input, previous, true, scratch),
        other => Err(ZstdError::Corrupt {
            reason: format!("invalid literals block type {other}"),
        }),
    }
}

/// Raw/RLE size formats (C reference `set_basic`/`set_rle`): the 2-bit
/// `lhlCode = (byte0 >> 2) & 3` selects the header layout.
fn size_format_raw_rle(header0: u8, input: &[u8]) -> Result<(u32, usize), ZstdError> {
    let lhl_code = (header0 >> 2) & 0x03;
    match lhl_code {
        0 | 2 => Ok((u32::from(header0 >> 3), 1)),
        1 => {
            if input.len() < 2 {
                return Err(ZstdError::Corrupt {
                    reason: "truncated 2-byte Raw/RLE literals header".into(),
                });
            }
            let lhc = u16::from_le_bytes([input[0], input[1]]);
            Ok((u32::from(lhc >> 4), 2))
        }
        _ => {
            if input.len() < 3 {
                return Err(ZstdError::Corrupt {
                    reason: "truncated 3-byte Raw/RLE literals header".into(),
                });
            }
            let lhc =
                u32::from(input[0]) | (u32::from(input[1]) << 8) | (u32::from(input[2]) << 16);
            Ok((lhc >> 4, 3))
        }
    }
}

fn decode_compressed(
    input: &[u8],
    previous: &mut Option<FastHuffman>,
    is_repeat: bool,
    scratch: &mut LiteralScratch,
) -> Result<usize, ZstdError> {
    if input.is_empty() {
        return Err(ZstdError::Corrupt {
            reason: "empty compressed literals header".into(),
        });
    }
    if is_repeat && previous.is_none() {
        return Err(ZstdError::Corrupt {
            reason: "treeless literals block requires a prior compressed block in the same frame"
                .into(),
        });
    }
    let header0 = input[0];
    let lhl_code = (header0 >> 2) & 0x03;

    let (lit_size, lit_c_size, lh_size, single_stream): (u32, u32, usize, bool) = match lhl_code {
        0 | 1 => {
            if input.len() < 3 {
                return Err(ZstdError::Corrupt {
                    reason: "truncated 3-byte compressed literals header".into(),
                });
            }
            let lhc = u32::from_le_bytes([input[0], input[1], input[2], 0]);
            ((lhc >> 4) & 0x3FF, (lhc >> 14) & 0x3FF, 3, lhl_code == 0)
        }
        2 => {
            if input.len() < 4 {
                return Err(ZstdError::Corrupt {
                    reason: "truncated 4-byte compressed literals header".into(),
                });
            }
            let lhc = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
            ((lhc >> 4) & 0x3FFF, lhc >> 18, 4, false)
        }
        _ => {
            if input.len() < 5 {
                return Err(ZstdError::Corrupt {
                    reason: "truncated 5-byte compressed literals header".into(),
                });
            }
            let low = u32::from_le_bytes([input[0], input[1], input[2], input[3]]);
            let high = u32::from(input[4]);
            let lhc = u64::from(low) | (u64::from(high) << 32);
            ((lhc >> 4) as u32 & 0x3FFFF, (lhc >> 22) as u32, 5, false)
        }
    };

    let lit_size_us = lit_size as usize;
    let lit_c_size_us = lit_c_size as usize;
    let needed = lh_size
        .checked_add(lit_c_size_us)
        .ok_or_else(|| ZstdError::Corrupt {
            reason: format!("compressed literals size {lit_c_size} overflows usize"),
        })?;
    if input.len() < needed {
        return Err(ZstdError::Corrupt {
            reason: format!(
                "truncated compressed literals: need {needed} bytes, got {}",
                input.len()
            ),
        });
    }
    let compressed = &input[lh_size..needed];

    if is_repeat {
        let table = previous.as_ref().expect("checked above");
        decode_literals_into(scratch, table, compressed, lit_size_us, single_stream)?;
    } else {
        let (weight_len, table_bytes) =
            read_huffman_weights(compressed, &mut scratch.weights, &mut scratch.weight_table)?;
        let table =
            FastHuffman::from_weights_into(&scratch.weights[..weight_len], previous.take())?;
        decode_literals_into(
            scratch,
            &table,
            &compressed[table_bytes..],
            lit_size_us,
            single_stream,
        )?;
        *previous = Some(table);
    }

    Ok(needed)
}

/// Decode `lit_size` literals into the scratch buffer through `table`.
fn decode_literals_into(
    scratch: &mut LiteralScratch,
    table: &FastHuffman,
    literal_data: &[u8],
    lit_size: usize,
    single_stream: bool,
) -> Result<(), ZstdError> {
    scratch.literals.clear();
    scratch.literals.resize(lit_size, 0);
    if single_stream {
        decode_stream(table, literal_data, &mut scratch.literals)
    } else {
        decode_four_stream(table, literal_data, &mut scratch.literals)
    }
}

/// Decode `out.len()` symbols from one reverse bitstream, mirroring
/// the reference `HuffmanDecoder::decode_into`: four symbols per full
/// reload while the stream reports `Unfinished`, then one symbol per
/// reload.
///
/// The four-symbol loop keeps the bit window in a locally shifted
/// register (`shifted = container << bits_consumed`, updated by a left
/// shift per symbol) and checks all four decoded lengths for a lookup
/// miss once, so each symbol costs a shift, a masked lookup and a
/// length add rather than a Result-returning call with per-symbol
/// bounds and miss branches.
fn decode_stream(table: &FastHuffman, src: &[u8], out: &mut [u8]) -> Result<(), ZstdError> {
    #[inline(always)]
    fn miss(peek: usize) -> ZstdError {
        ZstdError::Corrupt {
            reason: format!(
                "huffman lookup miss: peek={peek:#012b} (table has no code for this prefix)"
            ),
        }
    }
    let mut bs = RevBitStream::new(src);
    let lookup: &[u16; HUF_LOOKUP_LEN] = &table.lookup;
    let shift = 64 - table.table_log;
    let mask = HUF_LOOKUP_LEN - 1;
    let mut i = 0usize;
    while i + 4 <= out.len() && bs.reload_unfinished() {
        let mut cur = bs.container_shifted();
        let peek0 = ((cur >> shift) as usize) & mask;
        let e0 = lookup[peek0];
        cur <<= u32::from(e0 >> 8);
        let peek1 = ((cur >> shift) as usize) & mask;
        let e1 = lookup[peek1];
        cur <<= u32::from(e1 >> 8);
        let peek2 = ((cur >> shift) as usize) & mask;
        let e2 = lookup[peek2];
        cur <<= u32::from(e2 >> 8);
        let peek3 = ((cur >> shift) as usize) & mask;
        let e3 = lookup[peek3];
        if e0 < 256 || e1 < 256 || e2 < 256 || e3 < 256 {
            let entries = [e0, e1, e2, e3];
            let peeks = [peek0, peek1, peek2, peek3];
            let k = entries.iter().position(|&e| e < 256).unwrap_or(0);
            return Err(miss(peeks[k]));
        }
        out[i] = e0 as u8;
        out[i + 1] = e1 as u8;
        out[i + 2] = e2 as u8;
        out[i + 3] = e3 as u8;
        let total =
            u32::from(e0 >> 8) + u32::from(e1 >> 8) + u32::from(e2 >> 8) + u32::from(e3 >> 8);
        bs.add_bits_consumed(total);
        i += 4;
    }
    while i < out.len() {
        out[i] = table.decode(&mut bs)?;
        bs.reload();
        i += 1;
    }
    Ok(())
}

/// Four-stream Huffman decode: 6 bytes of jump-table then four
/// reverse bitstreams, each decoding one segment of the output.
fn decode_four_stream(table: &FastHuffman, src: &[u8], out: &mut [u8]) -> Result<(), ZstdError> {
    if src.len() < 10 {
        return Err(ZstdError::Corrupt {
            reason: "4-stream huffman literals too short (need ≥10 bytes)".into(),
        });
    }
    let length1 = u16::from_le_bytes([src[0], src[1]]) as usize;
    let length2 = u16::from_le_bytes([src[2], src[3]]) as usize;
    let length3 = u16::from_le_bytes([src[4], src[5]]) as usize;
    let total_stream_bytes = src.len() - 6;
    if length1 + length2 + length3 > total_stream_bytes {
        return Err(ZstdError::Corrupt {
            reason: "4-stream sizes exceed total".into(),
        });
    }
    let streams_data = &src[6..];
    let seg1 = &streams_data[..length1];
    let seg2 = &streams_data[length1..length1 + length2];
    let seg3 = &streams_data[length1 + length2..length1 + length2 + length3];
    let seg4 = &streams_data[length1 + length2 + length3..];

    let segment_size = out.len().div_ceil(4);
    let mut boundaries = [0usize; 5];
    for i in 1..4 {
        boundaries[i] = segment_size * i;
    }
    boundaries[4] = out.len();

    let segments = [seg1, seg2, seg3, seg4];
    for (i, seg) in segments.iter().enumerate() {
        let start = boundaries[i];
        let end = boundaries[i + 1];
        if start >= end {
            continue;
        }
        decode_stream(table, seg, &mut out[start..end])?;
    }
    Ok(())
}
