//! Fast in-tree ZSTD literals-section decoder (RFC 8878 §3.1.1.3.1).
//!
//! Replaces `omnizip_zstd::decode_literals_section` inside the
//! [`super::zstd_fast`] frame driver. The reference decoder builds a
//! `1 << 11`-entry lookup table, decodes each symbol through
//! `BitStream::peek_bits` (which saves and restores three reader
//! fields) and calls the non-inlined `BitStream::reload` after every
//! symbol or four-symbol group — ~150 instructions per literal byte on
//! Huffman-heavy blocks. This implementation keeps the same section
//! header parsing and Huffman table construction (via the public
//! `omnizip_zstd::huffman::weights::read_huffman_table`) and drives
//! the symbol loop over a compact `1 << tableLog` lookup table with
//! the inlined reverse bit reader from [`super::zstd_seq`].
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

/// One compact Huffman lookup entry: the decoded symbol and the code
/// length in bits.
#[derive(Clone, Copy)]
struct LitEntry {
    symbol: u8,
    length: u8,
}

/// A Huffman decode table: `1 << table_log` entries indexed by the
/// top `table_log` bits of the stream.
#[derive(Clone)]
pub(crate) struct FastHuffman {
    lookup: Vec<LitEntry>,
    table_log: u32,
}

impl FastHuffman {
    /// Build the compact decode table from per-symbol weights, using
    /// the ZSTD weight-grouped DTable layout (same construction as the
    /// reference `build_zstd_lookup`, without expanding to `1 << 11`).
    fn from_weights(weights: &[u8]) -> Result<Self, ZstdError> {
        let weight_total: u32 = weights
            .iter()
            .filter(|&&w| w > 0)
            .map(|&w| (1u32 << w) >> 1)
            .sum();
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
        let max_weight = weights.iter().copied().max().unwrap_or(0);
        let mut lookup = vec![
            LitEntry {
                symbol: 0,
                length: 0
            };
            table_size
        ];
        let mut pos = 0usize;
        for w in 1..=max_weight {
            let length = (table_log + 1 - u32::from(w)) as u8;
            let entries_per_symbol = (1usize << w) >> 1;
            for (sym, &sw) in weights.iter().enumerate() {
                if sw == w {
                    let entry = LitEntry {
                        symbol: sym as u8,
                        length,
                    };
                    for _ in 0..entries_per_symbol {
                        if pos < table_size {
                            lookup[pos] = entry;
                            pos += 1;
                        }
                    }
                }
            }
        }
        Ok(Self { lookup, table_log })
    }

    /// Decode one symbol from `bs` (advances by the code length).
    #[inline(always)]
    fn decode(&self, bs: &mut RevBitStream<'_>) -> Result<u8, ZstdError> {
        let peek = bs.peek_top(self.table_log) as usize;
        let entry = self.lookup[peek];
        if entry.length == 0 {
            return Err(ZstdError::Corrupt {
                reason: format!(
                    "huffman lookup miss: peek={peek:#012b} (table has no code for this prefix)"
                ),
            });
        }
        bs.skip_bits(u32::from(entry.length));
        Ok(entry.symbol)
    }
}

/// Decode a literals section at the head of `input`. Returns the
/// literal bytes, the Huffman table if this was a Compressed block
/// (to carry into a following Treeless block), and the number of
/// input bytes consumed.
pub(crate) fn decode_literals_section(
    input: &[u8],
    previous: Option<&FastHuffman>,
) -> Result<(Vec<u8>, Option<FastHuffman>, usize), ZstdError> {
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
            Ok((input[header_size..end].to_vec(), None, end))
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
            Ok((vec![input[header_size]; regen_size as usize], None, needed))
        }
        LITERALS_BLOCK_COMPRESSED => decode_compressed(input, None, false),
        LITERALS_BLOCK_TREELESS => decode_compressed(input, previous, true),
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
    previous: Option<&FastHuffman>,
    is_repeat: bool,
) -> Result<(Vec<u8>, Option<FastHuffman>, usize), ZstdError> {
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

    let table_storage: Option<FastHuffman>;
    let table: &FastHuffman;
    let table_bytes;
    if is_repeat {
        table = previous.expect("checked above");
        table_storage = None;
        table_bytes = 0;
    } else {
        let (huf, consumed) = omnizip_zstd::huffman::weights::read_huffman_table(compressed)?;
        table_storage = Some(FastHuffman::from_weights(huf.weights())?);
        table = table_storage.as_ref().expect("just set");
        table_bytes = consumed;
    }

    let literal_data = &compressed[table_bytes..];
    let mut literals = vec![0u8; lit_size_us];
    if single_stream {
        decode_stream(table, literal_data, &mut literals)?;
    } else {
        decode_four_stream(table, literal_data, &mut literals)?;
    }

    Ok((literals, table_storage, needed))
}

/// Decode `out.len()` symbols from one reverse bitstream, mirroring
/// the reference `HuffmanDecoder::decode_into`: four symbols per full
/// reload while the stream reports `Unfinished`, then one symbol per
/// reload.
fn decode_stream(table: &FastHuffman, src: &[u8], out: &mut [u8]) -> Result<(), ZstdError> {
    let mut bs = RevBitStream::new(src);
    let mut i = 0usize;
    while i + 4 <= out.len() && bs.reload_unfinished() {
        out[i] = table.decode(&mut bs)?;
        out[i + 1] = table.decode(&mut bs)?;
        out[i + 2] = table.decode(&mut bs)?;
        out[i + 3] = table.decode(&mut bs)?;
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
