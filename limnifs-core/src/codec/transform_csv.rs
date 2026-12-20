//! Typed CSV/TSV intra-file transform graph codec (`0x25`, `csv-xform`,
//! spec `registries/11-codec.md` — GO verdict from #322 / #283).
//!
//! Self-describing columnar transform DAG (OpenZL-style, arXiv 2510.03203):
//!
//! 1. Split UTF-8 CSV/TSV into header + uniform-width rows.
//! 2. Classify every column and encode it with the cheapest compact
//!    column stream:
//!    - a canonical `i64` column (round-trips through `to_string()`)
//!      as a delta + 8-lane byte-transpose stream (`0x01`);
//!    - a constant column as one stored cell (`0x02`);
//!    - a low-cardinality column as a dictionary + u8/u16 or
//!      bit-packed index stream (`0x03` / `0x04` / `0x07`);
//!    - a fixed-width column as packed rows (`0x05`);
//!    - a canonical `YYYY-MM-DD HH:MM:SS` column as date strings +
//!      17-bit packed seconds-of-day (`0x08`);
//!    - a variable string column as u8 lengths + bytes (`0x06`) or
//!      u32 length prefixes (`0x00`) when a cell exceeds 255 bytes.
//! 3. Compress the self-describing columnar payload with the chosen
//!    payload codec byte (raw, LZ4 fast block, or ZSTD).
//!
//! The writer emits the `CXF2` container (magic `CXF2`, `payload_len`
//! u32, payload codec u8, stream); the reader accepts both `CXF1`
//! (integer + length-prefixed string only, kept for existing images)
//! and `CXF2`.
//!
//! Non-CSV or non-numeric inputs are rejected quickly so the writer's
//! tournament falls through to general codecs without overhead.

use std::collections::HashMap;

use crate::codec::{Codec, CODEC_CSV_XFORM, CODEC_ZSTD};
use crate::error::CoreError;

const MAGIC_V1: &[u8; 4] = b"CXF1";
const MAGIC_V2: &[u8; 4] = b"CXF2";
/// CXF2 payload compression selector (byte 8 of the container).
const PAYLOAD_RAW: u8 = 0x00;
const PAYLOAD_LZ4: u8 = 0x01;
const PAYLOAD_ZSTD: u8 = 0x02;
const FLAG_CRLF: u8 = 0x01;
const FLAG_TRAILING_NL: u8 = 0x02;
const COL_STRING: u8 = 0x00;
const COL_I64_DELTA_TRANSPOSE: u8 = 0x01;
/// One cell repeated for every row: `u32 len | bytes`.
const COL_CONST: u8 = 0x02;
/// Dictionary + u8 indices: `u32 n (1..=256) | n×u32 len | bytes |
/// row_count×u8 index`.
const COL_DICT_U8: u8 = 0x03;
/// Dictionary + u16 indices: `u32 n (1..=65536) | n×u32 len | bytes |
/// row_count×u16 index`.
const COL_DICT_U16: u8 = 0x04;
/// Fixed-width cells: `u16 width (>= 1) | row_count×width bytes`.
const COL_FIXED: u8 = 0x05;
/// Variable strings, u8 lengths: `row_count×u8 len | bytes`.
const COL_LEN8: u8 = 0x06;
/// Dictionary + bit-packed indices: `u32 n (1..=65536) | n×u32 len |
/// bytes | u8 bits (1..=16) | ceil(row_count×bits/8) packed LSB-first |
/// 8 zero padding bytes`.
const COL_DICT_PACKED: u8 = 0x07;
/// Canonical `YYYY-MM-DD HH:MM:SS` timestamps: `u32 n_days |
/// n_days×10 date bytes | u8 bits (=17+day_bits) | ceil(row_count×bits/8)
/// packed (day_index<<17 | seconds_of_day) | 8 zero padding bytes`.
const COL_DATETIME_SEC: u8 = 0x08;
/// Fewest data rows a container may hold; writers that segment CSVs
/// must not produce a smaller tail segment.
pub const MIN_ROWS: usize = 8;
const MAX_COLS: usize = 256;
/// Largest dictionary the u16-index representation can address.
const MAX_DICT_U16: usize = 65_536;

/// Typed CSV/TSV columnar transform graph codec (`0x25`).
pub struct CsvXformCodec;

impl Codec for CsvXformCodec {
    fn id(&self) -> u8 {
        CODEC_CSV_XFORM
    }

    fn name(&self) -> &'static str {
        "csv-xform"
    }

    fn min_compress_size(&self) -> usize {
        1024
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        compress_inner(plaintext, 0)
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &crate::codec::CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        // The profile's ZSTD band drives the payload compression:
        // a ratio profile asks for long-window matching inside the
        // columnar payload, a speed profile keeps the fast band.
        compress_inner(plaintext, tunables.zstd_quality)
    }
    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        if compressed.len() < 8 {
            return Err(CoreError::Corrupt {
                reason: "csv-xform: bad magic or truncated header".into(),
            });
        }
        let (is_v2, payload_codec, payload_off) = if &compressed[..4] == MAGIC_V2 {
            if compressed.len() < 9 {
                return Err(CoreError::Corrupt {
                    reason: "csv-xform: bad magic or truncated header".into(),
                });
            }
            (true, compressed[8], 9usize)
        } else if &compressed[..4] == MAGIC_V1 {
            (false, PAYLOAD_ZSTD, 8usize)
        } else {
            return Err(CoreError::Corrupt {
                reason: "csv-xform: bad magic or truncated header".into(),
            });
        };
        let payload_len = u32::from_le_bytes(compressed[4..8].try_into().expect("4 bytes"));
        let stream = &compressed[payload_off..];
        let decoded_payload: Vec<u8>;
        let payload: &[u8] = if is_v2 {
            match payload_codec {
                PAYLOAD_RAW => {
                    if stream.len() != payload_len as usize {
                        return Err(CoreError::Corrupt {
                            reason: "csv-xform: raw payload length mismatch".into(),
                        });
                    }
                    stream
                }
                PAYLOAD_LZ4 => {
                    decoded_payload =
                        crate::codec::decompress(crate::codec::CODEC_LZ4, stream, payload_len)?;
                    &decoded_payload
                }
                PAYLOAD_ZSTD => {
                    decoded_payload = crate::codec::decompress(CODEC_ZSTD, stream, payload_len)?;
                    &decoded_payload
                }
                other => {
                    return Err(CoreError::Corrupt {
                        reason: format!("csv-xform: unknown payload codec 0x{other:02X}"),
                    });
                }
            }
        } else {
            decoded_payload = crate::codec::decompress(CODEC_ZSTD, stream, payload_len)?;
            &decoded_payload
        };

        // -- Header + column layout -----------------------------------
        let mut pos = 0usize;
        let flags = payload.first().copied().ok_or_else(|| CoreError::Corrupt {
            reason: "csv-xform: truncated payload".into(),
        })?;
        pos += 1;
        let delim = *payload.get(pos).ok_or_else(|| CoreError::Corrupt {
            reason: "csv-xform: truncated payload".into(),
        })?;
        pos += 1;
        let hlen = read_u32(payload, &mut pos)? as usize;
        let header = read_slice(payload, &mut pos, hlen)?;
        let col_count = read_u16(payload, &mut pos)? as usize;
        if col_count == 0 || col_count > MAX_COLS {
            return Err(CoreError::Corrupt {
                reason: format!("csv-xform: invalid column count {col_count}"),
            });
        }
        let row_count = read_u32(payload, &mut pos)? as usize;
        let col_kinds = read_slice(payload, &mut pos, col_count)?.to_vec();

        let eol: &[u8] = if flags & FLAG_CRLF != 0 {
            b"\r\n"
        } else {
            b"\n"
        };
        let trailing_nl = flags & FLAG_TRAILING_NL != 0;

        // Row ranges for the fill phase. When decode runs inside the
        // extract driver's parallel decode (a rayon worker, or the
        // extract driver's own worker pool), the fill is already
        // parallel across drops — splitting each drop again adds
        // join/spin overhead without more parallelism. Single-threaded
        // callers (cat, reads) keep the in-drop split.
        let workers = if rayon::current_thread_index().is_some()
            || crate::live_tree::parallel_decode_hint()
        {
            1
        } else {
            rayon::current_num_threads().max(2)
        };
        let rows_per_range = if workers <= 1 {
            row_count.max(1)
        } else {
            (row_count / workers).max(1)
        };
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        {
            let mut r0 = 0usize;
            while r0 < row_count {
                let r1 = (r0 + rows_per_range).min(row_count);
                ranges.push((r0, r1));
                r0 = r1;
            }
        }

        // -- Column decode --------------------------------------------
        // Every column stream is parsed once into compact per-row
        // descriptors (dictionary cell ranges, timestamp bit positions,
        // etc.) and the per-row output length is accumulated as we go;
        // the fill phase then writes each column with a tight
        // specialized loop (no per-cell format dispatch).
        let base_row_len = (eol.len() + col_count - 1) as u64;
        let mut row_lens = vec![base_row_len; row_count];
        if !is_v2 {
            for &kind in &col_kinds {
                if kind != COL_STRING && kind != COL_I64_DELTA_TRANSPOSE {
                    return Err(CoreError::Corrupt {
                        reason: format!("csv-xform: unknown column kind 0x{kind:02X}"),
                    });
                }
            }
        }
        let mut cols: Vec<DecodedCol> = Vec::with_capacity(col_count);
        let dict_cols = col_kinds
            .iter()
            .filter(|&&k| matches!(k, COL_DICT_U8 | COL_DICT_U16 | COL_DICT_PACKED))
            .count();
        let mut arena: Vec<u64> =
            Vec::with_capacity(row_count.checked_mul(dict_cols).ok_or_else(|| {
                CoreError::Corrupt {
                    reason: "csv-xform: decoded length overflow".into(),
                }
            })?);
        for &kind in &col_kinds {
            match kind {
                COL_I64_DELTA_TRANSPOSE => {
                    let lane_bytes =
                        row_count.checked_mul(8).ok_or_else(|| CoreError::Corrupt {
                            reason: "csv-xform: column byte size overflow".into(),
                        })?;
                    let raw = read_slice(payload, &mut pos, lane_bytes)?;
                    let vals = decode_int_column(raw, row_count)?;
                    for (rl, &v) in row_lens.iter_mut().zip(&vals) {
                        *rl += i64_len(v) as u64;
                    }
                    cols.push(DecodedCol::Ints(vals));
                }
                COL_STRING => {
                    let payload_len = payload.len();
                    let mut range_starts = Vec::with_capacity(ranges.len());
                    for &(r0, r1) in &ranges {
                        range_starts.push(u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                            reason: "csv-xform: payload exceeds u32".into(),
                        })?);
                        for rl in &mut row_lens[r0..r1] {
                            if payload_len - pos < 4 {
                                return Err(CoreError::Corrupt {
                                    reason: "csv-xform: truncated payload".into(),
                                });
                            }
                            let slen = u32::from_le_bytes(
                                payload[pos..pos + 4].try_into().expect("4 bytes"),
                            ) as usize;
                            pos += 4;
                            if payload_len - pos < slen {
                                return Err(CoreError::Corrupt {
                                    reason: "csv-xform: truncated payload".into(),
                                });
                            }
                            pos += slen;
                            *rl += slen as u64;
                        }
                    }
                    cols.push(DecodedCol::Strings { range_starts });
                }
                COL_CONST => {
                    let cell_len = read_u32(payload, &mut pos)? as usize;
                    let start = u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                        reason: "csv-xform: payload exceeds u32".into(),
                    })?;
                    read_slice(payload, &mut pos, cell_len)?;
                    let cell_len_u64 = cell_len as u64;
                    for rl in &mut row_lens {
                        *rl += cell_len_u64;
                    }
                    cols.push(DecodedCol::Const {
                        start,
                        len: cell_len as u32,
                    });
                }
                COL_FIXED => {
                    let width = usize::from(read_u16(payload, &mut pos)?);
                    if width == 0 {
                        return Err(CoreError::Corrupt {
                            reason: "csv-xform: zero fixed width".into(),
                        });
                    }
                    let start = u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                        reason: "csv-xform: payload exceeds u32".into(),
                    })?;
                    let column_bytes =
                        row_count
                            .checked_mul(width)
                            .ok_or_else(|| CoreError::Corrupt {
                                reason: "csv-xform: column byte size overflow".into(),
                            })?;
                    read_slice(payload, &mut pos, column_bytes)?;
                    for rl in &mut row_lens {
                        *rl += width as u64;
                    }
                    cols.push(DecodedCol::Fixed { start, width });
                }
                COL_LEN8 => {
                    let lens_start = u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                        reason: "csv-xform: payload exceeds u32".into(),
                    })?;
                    let lens = read_slice(payload, &mut pos, row_count)?;
                    let data_start = pos;
                    let mut range_starts = Vec::with_capacity(ranges.len());
                    let mut prefix = 0u64;
                    for &(r0, r1) in &ranges {
                        let at = data_start
                            .checked_add(usize::try_from(prefix).map_err(|_| {
                                CoreError::Corrupt {
                                    reason: "csv-xform: decoded length overflow".into(),
                                }
                            })?)
                            .ok_or_else(|| CoreError::Corrupt {
                                reason: "csv-xform: decoded length overflow".into(),
                            })?;
                        range_starts.push(u32::try_from(at).map_err(|_| CoreError::Corrupt {
                            reason: "csv-xform: payload exceeds u32".into(),
                        })?);
                        for (r, rl) in row_lens[r0..r1].iter_mut().enumerate() {
                            let slen = usize::from(lens[r0 + r]);
                            *rl += slen as u64;
                            prefix += slen as u64;
                        }
                    }
                    let data_len = usize::try_from(prefix).map_err(|_| CoreError::Corrupt {
                        reason: "csv-xform: decoded length overflow".into(),
                    })?;
                    let end =
                        data_start
                            .checked_add(data_len)
                            .ok_or_else(|| CoreError::Corrupt {
                                reason: "csv-xform: payload offset overflow".into(),
                            })?;
                    if end > payload.len() {
                        return Err(CoreError::Corrupt {
                            reason: "csv-xform: truncated payload".into(),
                        });
                    }
                    pos = end;
                    cols.push(DecodedCol::Len8 {
                        lens_start,
                        range_starts,
                    });
                }
                COL_DICT_U8 | COL_DICT_U16 | COL_DICT_PACKED => {
                    let (_n, metas, index_start, index_kind) = match kind {
                        COL_DICT_U8 => {
                            let n = read_u32(payload, &mut pos)? as usize;
                            if n == 0 || n > 256 {
                                return Err(CoreError::Corrupt {
                                    reason: format!("csv-xform: invalid dictionary size {n}"),
                                });
                            }
                            let metas = read_dict_metas(payload, &mut pos, n)?;
                            let index_start =
                                u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                                    reason: "csv-xform: payload exceeds u32".into(),
                                })?;
                            read_slice(payload, &mut pos, row_count)?;
                            (n, metas, index_start, DictIndexKind::U8)
                        }
                        COL_DICT_U16 => {
                            let n = read_u32(payload, &mut pos)? as usize;
                            if n == 0 || n > MAX_DICT_U16 {
                                return Err(CoreError::Corrupt {
                                    reason: format!("csv-xform: invalid dictionary size {n}"),
                                });
                            }
                            let metas = read_dict_metas(payload, &mut pos, n)?;
                            let index_start =
                                u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                                    reason: "csv-xform: payload exceeds u32".into(),
                                })?;
                            let bytes =
                                row_count.checked_mul(2).ok_or_else(|| CoreError::Corrupt {
                                    reason: "csv-xform: column byte size overflow".into(),
                                })?;
                            read_slice(payload, &mut pos, bytes)?;
                            (n, metas, index_start, DictIndexKind::U16)
                        }
                        _ => {
                            let n = read_u32(payload, &mut pos)? as usize;
                            if n == 0 || n > MAX_DICT_U16 {
                                return Err(CoreError::Corrupt {
                                    reason: format!("csv-xform: invalid dictionary size {n}"),
                                });
                            }
                            let metas = read_dict_metas(payload, &mut pos, n)?;
                            let bits = read_slice(payload, &mut pos, 1)?[0];
                            if bits == 0 || bits > 16 || n > (1usize << usize::from(bits)) {
                                return Err(CoreError::Corrupt {
                                    reason: format!(
                                        "csv-xform: invalid packed dictionary bits {bits}"
                                    ),
                                });
                            }
                            let packed_len = row_count
                                .checked_mul(usize::from(bits))
                                .ok_or_else(|| CoreError::Corrupt {
                                    reason: "csv-xform: column byte size overflow".into(),
                                })?
                                .div_ceil(8);
                            let index_start =
                                u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                                    reason: "csv-xform: payload exceeds u32".into(),
                                })?;
                            let bytes =
                                packed_len
                                    .checked_add(8)
                                    .ok_or_else(|| CoreError::Corrupt {
                                        reason: "csv-xform: column byte size overflow".into(),
                                    })?;
                            read_slice(payload, &mut pos, bytes)?;
                            (n, metas, index_start, DictIndexKind::Packed { bits })
                        }
                    };
                    let row_off = collect_dict_rows(
                        payload,
                        index_start as usize,
                        index_kind,
                        &metas,
                        &mut row_lens,
                        &mut arena,
                    )?;
                    let max_cell = metas
                        .iter()
                        .map(|&m| (m & 0xFFFF_FFFF) as u32)
                        .max()
                        .unwrap_or(0);
                    let col = if max_cell <= 4 {
                        DecodedCol::Dict4 { row_off }
                    } else if max_cell <= 8 {
                        DecodedCol::Dict8 { row_off }
                    } else if max_cell <= 16 {
                        DecodedCol::Dict16 { row_off }
                    } else if max_cell <= 32 {
                        DecodedCol::Dict32 { row_off }
                    } else {
                        DecodedCol::Dict { row_off }
                    };
                    cols.push(col);
                }
                COL_DATETIME_SEC => {
                    let n_days = read_u32(payload, &mut pos)? as usize;
                    if n_days == 0 || n_days > MAX_DICT_U16 {
                        return Err(CoreError::Corrupt {
                            reason: format!("csv-xform: invalid datetime day count {n_days}"),
                        });
                    }
                    let days_start = u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                        reason: "csv-xform: payload exceeds u32".into(),
                    })?;
                    let days = read_slice(payload, &mut pos, n_days * 10)?;
                    for day in days.chunks_exact(10) {
                        if day[4] != b'-' || day[7] != b'-' || !is_date_digits(day) {
                            return Err(CoreError::Corrupt {
                                reason: "csv-xform: invalid datetime date entry".into(),
                            });
                        }
                    }
                    let bits = read_slice(payload, &mut pos, 1)?[0];
                    if !(17..=33).contains(&bits) {
                        return Err(CoreError::Corrupt {
                            reason: format!("csv-xform: invalid datetime width {bits}"),
                        });
                    }
                    let day_bits = bits - 17;
                    if n_days > (1usize << usize::from(day_bits)) {
                        return Err(CoreError::Corrupt {
                            reason: "csv-xform: datetime day index does not fit".into(),
                        });
                    }
                    let packed_len = row_count
                        .checked_mul(usize::from(bits))
                        .ok_or_else(|| CoreError::Corrupt {
                            reason: "csv-xform: column byte size overflow".into(),
                        })?
                        .div_ceil(8);
                    let packed_start = u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                        reason: "csv-xform: payload exceeds u32".into(),
                    })?;
                    read_slice(
                        &payload,
                        &mut pos,
                        packed_len
                            .checked_add(8)
                            .ok_or_else(|| CoreError::Corrupt {
                                reason: "csv-xform: column byte size overflow".into(),
                            })?,
                    )?;
                    for rl in &mut row_lens {
                        *rl += 19;
                    }
                    cols.push(DecodedCol::DateTime {
                        days_start,
                        n_days,
                        packed_start,
                        bits,
                    });
                }
                other => {
                    return Err(CoreError::Corrupt {
                        reason: format!("csv-xform: unknown column kind 0x{other:02X}"),
                    });
                }
            }
        }
        if pos != payload.len() {
            return Err(CoreError::Corrupt {
                reason: "csv-xform: trailing bytes in payload".into(),
            });
        }

        // -- Row layout -----------------------------------------------
        // Row r is emitted as `eol` followed by its cells joined with
        // `delim`; a trailing `eol` follows the last row when the
        // FLAG_TRAILING_NL bit is set. Compute each row's offset within
        // the body and validate the reconstructed length.
        let mut row_offsets: Vec<u32> = Vec::with_capacity(row_count + 1);
        let mut total = 0u64;
        for &len in &row_lens {
            row_offsets.push(u32::try_from(total).map_err(|_| CoreError::Corrupt {
                reason: "csv-xform: decoded length overflow".into(),
            })?);
            total = total.checked_add(len).ok_or_else(|| CoreError::Corrupt {
                reason: "csv-xform: decoded length overflow".into(),
            })?;
        }
        row_offsets.push(u32::try_from(total).map_err(|_| CoreError::Corrupt {
            reason: "csv-xform: decoded length overflow".into(),
        })?);
        let total_usize = header.len() + total as usize + if trailing_nl { eol.len() } else { 0 };
        if total_usize != expected_len as usize {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "csv-xform: decoded length {} does not match expected {expected_len}",
                    header.len() + total as usize + if trailing_nl { eol.len() } else { 0 }
                ),
            });
        }

        // -- Assemble ---------------------------------------------------
        // Allocate the exact output, copy the header, then fill row
        // ranges over disjoint byte slices of the body (column-major:
        // one specialized loop per column).
        let mut out = vec![0u8; total_usize];
        out[..header.len()].copy_from_slice(header);
        let body = &mut out[header.len()..header.len() + total as usize];

        if ranges.len() == 1 {
            fill_range(
                body,
                &payload,
                &arena,
                &cols,
                &row_offsets,
                &ranges,
                0,
                eol,
                delim,
            )?;
        } else if ranges.len() > 1 {
            let mut parts: Vec<(&mut [u8], usize)> = Vec::with_capacity(ranges.len());
            let mut rest = body;
            for (ri, &(r0, r1)) in ranges.iter().enumerate() {
                let len = (row_offsets[r1] - row_offsets[r0]) as usize;
                let (chunk, tail) = rest.split_at_mut(len);
                rest = tail;
                parts.push((chunk, ri));
            }
            use rayon::prelude::*;
            parts.into_par_iter().try_for_each(|(chunk, ri)| {
                fill_range(
                    chunk,
                    payload,
                    &arena,
                    &cols,
                    &row_offsets,
                    &ranges,
                    ri,
                    eol,
                    delim,
                )
            })?;
        }

        if trailing_nl {
            out[total_usize - eol.len()..].copy_from_slice(eol);
        }
        Ok(out)
    }
}

/// Validate the fixed `YYYY-MM-DD` date byte layout (digits plus `-`).
fn is_date_digits(day: &[u8]) -> bool {
    day.iter().enumerate().all(|(i, &b)| {
        if i == 4 || i == 7 {
            b == b'-'
        } else {
            b.is_ascii_digit()
        }
    })
}

/// Read a dictionary's `n` u32 lengths and build packed
/// `(start << 32) | len` metadata for each entry, validating that the
/// dictionary byte area starting at `data_start` fits in the payload.
fn build_dict_metas(
    payload_len: usize,
    data_start: usize,
    lens_bytes: &[u8],
    n: usize,
) -> Result<(Vec<u64>, usize), CoreError> {
    let mut metas = Vec::with_capacity(n);
    let mut acc = 0u64;
    for i in 0..n {
        let len = u64::from(u32::from_le_bytes(
            lens_bytes[i * 4..i * 4 + 4].try_into().expect("4 bytes"),
        ));
        let start = u64::try_from(data_start)
            .unwrap_or(u64::MAX)
            .checked_add(acc)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| CoreError::Corrupt {
                reason: "csv-xform: payload exceeds u32".into(),
            })?;
        metas.push((u64::from(start) << 32) | len);
        acc = acc.checked_add(len).ok_or_else(|| CoreError::Corrupt {
            reason: "csv-xform: dictionary size overflow".into(),
        })?;
    }
    let data_len = usize::try_from(acc).map_err(|_| CoreError::Corrupt {
        reason: "csv-xform: dictionary size overflow".into(),
    })?;
    let data_end = data_start
        .checked_add(data_len)
        .ok_or_else(|| CoreError::Corrupt {
            reason: "csv-xform: payload offset overflow".into(),
        })?;
    if data_end > payload_len {
        return Err(CoreError::Corrupt {
            reason: "csv-xform: truncated payload".into(),
        });
    }
    Ok((metas, data_end))
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, CoreError> {
    let b = read_slice(buf, pos, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, CoreError> {
    let b = read_slice(buf, pos, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_slice<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], CoreError> {
    let end = pos.checked_add(n).ok_or_else(|| CoreError::Corrupt {
        reason: "csv-xform: offset overflow".into(),
    })?;
    let slice = buf.get(*pos..end).ok_or_else(|| CoreError::Corrupt {
        reason: "csv-xform: truncated payload".into(),
    })?;
    *pos = end;
    Ok(slice)
}

/// Prefix-sum one `COL_I64_DELTA_TRANSPOSE` column: 8 byte lanes of
/// wrapping deltas, lane-major in the payload. Gathers the 8 delta
/// bytes of 8 rows at a time from 8 lane u64 words (64 shifts per 8
/// rows instead of a byte-at-a-time transpose into a scratch matrix).
fn decode_int_column(raw: &[u8], rows: usize) -> Result<Vec<i64>, CoreError> {
    if raw.len() != rows * 8 {
        return Err(CoreError::Corrupt {
            reason: "csv-xform: truncated lane".into(),
        });
    }
    let mut vals = Vec::with_capacity(rows);
    let mut acc: i64 = 0;
    let lane_bytes = |lane: usize, r: usize| -> u8 { raw[lane * rows + r] };
    let mut r = 0usize;
    while r + 8 <= rows {
        let mut w = [0u64; 8];
        for (lane, word) in w.iter_mut().enumerate() {
            let off = lane * rows + r;
            *word = u64::from_le_bytes(raw[off..off + 8].try_into().expect("8 bytes"));
        }
        for k in 0..8 {
            let shift = k * 8;
            let delta = u64::from_le_bytes([
                (w[0] >> shift) as u8,
                (w[1] >> shift) as u8,
                (w[2] >> shift) as u8,
                (w[3] >> shift) as u8,
                (w[4] >> shift) as u8,
                (w[5] >> shift) as u8,
                (w[6] >> shift) as u8,
                (w[7] >> shift) as u8,
            ]);
            acc = acc.wrapping_add(delta as i64);
            vals.push(acc);
        }
        r += 8;
    }
    while r < rows {
        let delta = u64::from_le_bytes([
            lane_bytes(0, r),
            lane_bytes(1, r),
            lane_bytes(2, r),
            lane_bytes(3, r),
            lane_bytes(4, r),
            lane_bytes(5, r),
            lane_bytes(6, r),
            lane_bytes(7, r),
        ]);
        acc = acc.wrapping_add(delta as i64);
        vals.push(acc);
        r += 1;
    }
    Ok(vals)
}

/// Fill rows of one range into `chunk` (column-major: one specialized
/// loop per column). Row starts/ends come from `row_offsets`
/// (body-relative); each row's cells are written left to right with
/// the delimiter between columns. Short dictionary cells use a fixed
/// width move bounded by the row end so the overhang stays within the
/// row (later columns overwrite it).
#[allow(clippy::too_many_lines)]
fn fill_range(
    chunk: &mut [u8],
    payload: &[u8],
    arena: &[u64],
    cols: &[DecodedCol],
    row_offsets: &[u32],
    ranges: &[(usize, usize)],
    range_idx: usize,
    eol: &[u8],
    delim: u8,
) -> Result<(), CoreError> {
    let (r0, r1) = ranges[range_idx];
    let base = row_offsets[r0] as usize;
    let nr = r1 - r0;
    let eol_len = eol.len();
    let eol0 = eol.first().copied().unwrap_or(b'\n');
    let eol1 = eol.get(1).copied().unwrap_or(b'\n');
    let mut positions: Vec<usize> = Vec::with_capacity(nr);
    for &off in &row_offsets[r0..r1] {
        let start = off as usize - base;
        if eol_len == 1 {
            chunk[start] = eol0;
        } else {
            chunk[start] = eol0;
            chunk[start + 1] = eol1;
        }
        positions.push(start + eol_len);
    }
    let ends = &row_offsets[r0 + 1..=r1];
    let last_ci = cols.len().saturating_sub(1);
    for (ci, col) in cols.iter().enumerate() {
        let dlen = if ci == last_ci { 0 } else { 1 };
        match col {
            DecodedCol::Ints(vals) => {
                for (i, pos_slot) in positions.iter_mut().enumerate() {
                    let v = vals[r0 + i];
                    let p = *pos_slot;
                    let written = write_i64_into(&mut chunk[p..], v);
                    if dlen == 1 {
                        chunk[p + written] = delim;
                    }
                    *pos_slot = p + written + dlen;
                }
            }
            DecodedCol::Strings { range_starts } => {
                let mut cur = range_starts[range_idx] as usize;
                for pos_slot in &mut positions {
                    let len = u32::from_le_bytes(payload[cur..cur + 4].try_into().expect("4 bytes"))
                        as usize;
                    let s = cur + 4;
                    let p = *pos_slot;
                    copy_cell(&mut chunk[p..p + len], &payload[s..s + len]);
                    if dlen == 1 {
                        chunk[p + len] = delim;
                    }
                    *pos_slot = p + len + dlen;
                    cur = s + len;
                }
            }
            DecodedCol::Const { start, len } => {
                let len = *len as usize;
                let s = *start as usize;
                for pos_slot in &mut positions {
                    let p = *pos_slot;
                    copy_cell(&mut chunk[p..p + len], &payload[s..s + len]);
                    if dlen == 1 {
                        chunk[p + len] = delim;
                    }
                    *pos_slot = p + len + dlen;
                }
            }
            DecodedCol::Fixed { start, width } => {
                let width = *width;
                let start = *start as usize;
                for (i, pos_slot) in positions.iter_mut().enumerate() {
                    let s = start + (r0 + i) * width;
                    let p = *pos_slot;
                    copy_cell(&mut chunk[p..p + width], &payload[s..s + width]);
                    if dlen == 1 {
                        chunk[p + width] = delim;
                    }
                    *pos_slot = p + width + dlen;
                }
            }
            DecodedCol::Dict4 { row_off } => fill_dict::<4>(
                chunk,
                payload,
                &arena[row_off + r0..row_off + r1],
                &mut positions,
                ends,
                base,
                delim,
                dlen,
            ),
            DecodedCol::Dict8 { row_off } => fill_dict::<8>(
                chunk,
                payload,
                &arena[row_off + r0..row_off + r1],
                &mut positions,
                ends,
                base,
                delim,
                dlen,
            ),
            DecodedCol::Dict16 { row_off } => fill_dict::<16>(
                chunk,
                payload,
                &arena[row_off + r0..row_off + r1],
                &mut positions,
                ends,
                base,
                delim,
                dlen,
            ),
            DecodedCol::Dict32 { row_off } => fill_dict::<32>(
                chunk,
                payload,
                &arena[row_off + r0..row_off + r1],
                &mut positions,
                ends,
                base,
                delim,
                dlen,
            ),
            DecodedCol::Dict { row_off } => {
                for ((&meta, pos_slot), &end_abs) in arena[row_off + r0..row_off + r1]
                    .iter()
                    .zip(positions.iter_mut())
                    .zip(ends.iter())
                {
                    let s = (meta >> 32) as usize;
                    let len = (meta & 0xFFFF_FFFF) as usize;
                    let p = *pos_slot;
                    let end = end_abs as usize - base;
                    if p + len > end {
                        return Err(len_mismatch());
                    }
                    copy_cell(&mut chunk[p..p + len], &payload[s..s + len]);
                    if dlen == 1 {
                        chunk[p + len] = delim;
                    }
                    *pos_slot = p + len + dlen;
                }
            }
            DecodedCol::Len8 {
                lens_start,
                range_starts,
            } => {
                let mut cur = range_starts[range_idx] as usize;
                let lens_start = *lens_start as usize;
                for (i, pos_slot) in positions.iter_mut().enumerate() {
                    let len = usize::from(payload[lens_start + r0 + i]);
                    let p = *pos_slot;
                    copy_cell(&mut chunk[p..p + len], &payload[cur..cur + len]);
                    if dlen == 1 {
                        chunk[p + len] = delim;
                    }
                    *pos_slot = p + len + dlen;
                    cur += len;
                }
            }
            DecodedCol::DateTime {
                days_start,
                n_days,
                packed_start,
                bits,
            } => {
                let bits_u = usize::from(*bits);
                let days_start = *days_start as usize;
                let packed_start = *packed_start as usize;
                let mask = (1u64 << bits_u) - 1;
                for (i, pos_slot) in positions.iter_mut().enumerate() {
                    let r = r0 + i;
                    let bitpos = r * bits_u;
                    let off = packed_start + (bitpos >> 3);
                    let shift = (bitpos & 7) as u32;
                    let word =
                        u64::from_le_bytes(payload[off..off + 8].try_into().expect("8 bytes"));
                    let val = (word >> shift) & mask;
                    let sod = (val & 0x1FFFF) as usize;
                    let day = usize::try_from(val >> 17).unwrap_or(usize::MAX);
                    if day >= *n_days || sod >= 86_400 {
                        return Err(CoreError::Corrupt {
                            reason: "csv-xform: invalid datetime value".into(),
                        });
                    }
                    let p = *pos_slot;
                    let ds = days_start + day * 10;
                    chunk[p..p + 10].copy_from_slice(&payload[ds..ds + 10]);
                    chunk[p + 10] = b' ';
                    let h = sod / 3600;
                    let m = (sod % 3600) / 60;
                    let s = sod % 60;
                    let o = p + 11;
                    chunk[o] = DEC_DIGITS[2 * h];
                    chunk[o + 1] = DEC_DIGITS[2 * h + 1];
                    chunk[o + 2] = b':';
                    chunk[o + 3] = DEC_DIGITS[2 * m];
                    chunk[o + 4] = DEC_DIGITS[2 * m + 1];
                    chunk[o + 5] = b':';
                    chunk[o + 6] = DEC_DIGITS[2 * s];
                    chunk[o + 7] = DEC_DIGITS[2 * s + 1];
                    if dlen == 1 {
                        chunk[p + 19] = delim;
                    }
                    *pos_slot = p + 19 + dlen;
                }
            }
        }
    }
    Ok(())
}

/// Write dictionary cells of a column whose entries are at most `W`
/// bytes with a fixed `W`-byte move when the overhang stays inside
/// the current row (later columns overwrite it); fall back to an
/// exact copy near the row end or the payload tail.
#[inline]
fn fill_dict<const W: usize>(
    chunk: &mut [u8],
    payload: &[u8],
    rows: &[u64],
    positions: &mut [usize],
    ends: &[u32],
    base: usize,
    delim: u8,
    dlen: usize,
) {
    for ((&meta, pos_slot), &end_abs) in rows.iter().zip(positions.iter_mut()).zip(ends.iter()) {
        let s = (meta >> 32) as usize;
        let len = (meta & 0xFFFF_FFFF) as usize;
        let p = *pos_slot;
        let end = end_abs as usize - base;
        if p + W <= end && s + W <= payload.len() {
            chunk[p..p + W].copy_from_slice(&payload[s..s + W]);
        } else {
            copy_cell(&mut chunk[p..p + len], &payload[s..s + len]);
        }
        if dlen == 1 {
            chunk[p + len] = delim;
        }
        *pos_slot = p + len + dlen;
    }
}

fn len_mismatch() -> CoreError {
    CoreError::Corrupt {
        reason: "csv-xform: row layout does not match decoded length".into(),
    }
}

/// Copy `src` into `dst` (`dst.len() == src.len()`), using fixed-size
/// word moves for short cells so the hot fill loop does not pay a libc
/// `memcpy` call per small string. Short lengths (the common case:
/// single-digit amounts, flags, timestamps) are checked first.
#[inline]
fn copy_cell(dst: &mut [u8], src: &[u8]) {
    // Callers slice both sides to the same cell length; keeping this as
    // a real assert (not debug_assert) lets the optimiser prove the
    // lengths equal and drop the per-arm length-match checks that the
    // fixed-size slice copies would otherwise emit.
    assert_eq!(dst.len(), src.len());
    let n = src.len();
    if n < 8 {
        if n >= 4 {
            dst[..4].copy_from_slice(&src[..4]);
            dst[n - 4..].copy_from_slice(&src[n - 4..]);
        } else if n >= 2 {
            dst[..2].copy_from_slice(&src[..2]);
            dst[n - 2..].copy_from_slice(&src[n - 2..]);
        } else if n == 1 {
            dst[0] = src[0];
        }
    } else if n <= 32 {
        if n >= 16 {
            dst[..16].copy_from_slice(&src[..16]);
            dst[n - 16..].copy_from_slice(&src[n - 16..]);
        } else {
            dst[..8].copy_from_slice(&src[..8]);
            dst[n - 8..].copy_from_slice(&src[n - 8..]);
        }
    } else {
        dst.copy_from_slice(src);
    }
}

/// Index representation for a dictionary column while parsing.
#[derive(Clone, Copy)]
enum DictIndexKind {
    /// `row_count` u8 indices.
    U8,
    /// `row_count` u16 LE indices.
    U16,
    /// `row_count` LSB-first packed indices (`bits` wide), followed by
    /// 8 zero padding bytes.
    Packed { bits: u8 },
}

/// Resolve a dictionary column's per-row indices into per-row
/// `(start << 32) | len` metadata appended to the shared `arena`,
/// adding each cell's length to the row totals. Returns the arena
/// offset of the column's first row.
fn collect_dict_rows(
    payload: &[u8],
    index_start: usize,
    kind: DictIndexKind,
    metas: &[u64],
    row_lens: &mut [u64],
    arena: &mut Vec<u64>,
) -> Result<usize, CoreError> {
    let row_count = row_lens.len();
    let row_off = arena.len();
    let n = metas.len();
    match kind {
        DictIndexKind::U8 => {
            let bytes = &payload[index_start..index_start + row_count];
            for (&b, rl) in bytes.iter().zip(row_lens.iter_mut()) {
                let idx = usize::from(b);
                if idx >= n {
                    return Err(CoreError::Corrupt {
                        reason: "csv-xform: dictionary index out of range".into(),
                    });
                }
                let meta = metas[idx];
                *rl += meta & 0xFFFF_FFFF;
                arena.push(meta);
            }
        }
        DictIndexKind::U16 => {
            let bytes = &payload[index_start..index_start + row_count * 2];
            for (ch, rl) in bytes.chunks_exact(2).zip(row_lens.iter_mut()) {
                let idx = usize::from(u16::from_le_bytes([ch[0], ch[1]]));
                if idx >= n {
                    return Err(CoreError::Corrupt {
                        reason: "csv-xform: dictionary index out of range".into(),
                    });
                }
                let meta = metas[idx];
                *rl += meta & 0xFFFF_FFFF;
                arena.push(meta);
            }
        }
        DictIndexKind::Packed { bits } => {
            let bits_u = u32::from(bits);
            let mask = (1u64 << bits) - 1;
            let mut byte_pos = index_start;
            let mut buf = 0u64;
            let mut nbits = 0u32;
            for rl in row_lens.iter_mut() {
                if nbits < bits_u {
                    let word = u32::from_le_bytes(
                        payload[byte_pos..byte_pos + 4].try_into().expect("4 bytes"),
                    );
                    buf |= u64::from(word) << nbits;
                    byte_pos += 4;
                    nbits += 32;
                }
                let idx = (buf & mask) as usize;
                buf >>= bits_u;
                nbits -= bits_u;
                if idx >= n {
                    return Err(CoreError::Corrupt {
                        reason: "csv-xform: dictionary index out of range".into(),
                    });
                }
                let meta = metas[idx];
                *rl += meta & 0xFFFF_FFFF;
                arena.push(meta);
            }
        }
    }
    Ok(row_off)
}

/// Read a dictionary's `n` u32 lengths, its byte area, and return the
/// packed per-entry `(start << 32) | len` metadata.
fn read_dict_metas(payload: &[u8], pos: &mut usize, n: usize) -> Result<Vec<u64>, CoreError> {
    let lens_bytes = read_slice(
        payload,
        pos,
        n.checked_mul(4).ok_or_else(|| CoreError::Corrupt {
            reason: "csv-xform: dictionary size overflow".into(),
        })?,
    )?;
    let data_start = *pos;
    let (metas, data_end) = build_dict_metas(payload.len(), data_start, lens_bytes, n)?;
    *pos = data_end;
    Ok(metas)
}

/// A decoded column.
enum DecodedCol {
    /// Prefix-summed i64 values, one per row.
    Ints(Vec<i64>),
    /// Payload offsets of each fill range's first row cell (the cell's
    /// u32 length prefix sits at that offset, the bytes right after).
    Strings { range_starts: Vec<u32> },
    /// One repeated cell (`start`/`len` into the payload).
    Const { start: u32, len: u32 },
    /// `row_count` packed fixed-width cells starting at `start`.
    Fixed { start: u32, width: usize },
    /// Dictionary-coded cells resolved to per-row `(start << 32) | len`
    /// metadata in the shared `arena` at `row_off` (long cells).
    Dict { row_off: usize },
    /// Dictionary-coded cells whose entries are at most 4 bytes.
    Dict4 { row_off: usize },
    /// Dictionary-coded cells whose entries are at most 8 bytes.
    Dict8 { row_off: usize },
    /// Dictionary-coded cells whose entries are at most 16 bytes.
    Dict16 { row_off: usize },
    /// Dictionary-coded cells whose entries are at most 32 bytes.
    Dict32 { row_off: usize },
    /// u8-length strings: `row_count` length bytes at `lens_start`,
    /// then the cell bytes starting at each range's `range_starts`.
    Len8 {
        lens_start: u32,
        range_starts: Vec<u32>,
    },
    /// Packed `YYYY-MM-DD HH:MM:SS` timestamps: date strings at
    /// `days_start` (`n_days` × 10 bytes), packed `(day << 17) |
    /// seconds_of_day` values (`bits` wide) at `packed_start`.
    DateTime {
        days_start: u32,
        n_days: usize,
        packed_start: u32,
        bits: u8,
    },
}

/// Decimal digit count of `i64::to_string(v)`.
fn i64_len(v: i64) -> usize {
    let mag = v.unsigned_abs();
    // Magnitude ladder: the common small magnitudes resolve in a couple
    // of compares, unlike the full `ilog10` multiply chain.
    let digits = if mag < 10 {
        1
    } else if mag < 100 {
        2
    } else if mag < 1_000 {
        3
    } else if mag < 10_000 {
        4
    } else if mag < 100_000 {
        5
    } else if mag < 1_000_000 {
        6
    } else if mag < 10_000_000 {
        7
    } else if mag < 100_000_000 {
        8
    } else if mag < 1_000_000_000 {
        9
    } else if mag < 10_000_000_000 {
        10
    } else if mag < 100_000_000_000 {
        11
    } else if mag < 1_000_000_000_000 {
        12
    } else if mag < 10_000_000_000_000 {
        13
    } else if mag < 100_000_000_000_000 {
        14
    } else if mag < 1_000_000_000_000_000 {
        15
    } else if mag < 10_000_000_000_000_000 {
        16
    } else if mag < 100_000_000_000_000_000 {
        17
    } else if mag < 1_000_000_000_000_000_000 {
        18
    } else {
        19
    };
    digits + usize::from(v < 0)
}

const DEC_DIGITS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Write the canonical decimal rendering of `v` (identical to
/// `i64::to_string(v)`) into the start of `dst`; returns the number of
/// bytes written. Digits are emitted into a stack buffer from the end
/// so the length falls out of the loop without a separate digit-count
/// pass, then copied out.
fn write_i64_into(dst: &mut [u8], v: i64) -> usize {
    let mut n = v.unsigned_abs();
    // Common small magnitudes write directly into `dst` (no stack
    // buffer round trip, no copy call): most CSV integer columns are
    // tiny ids / counts.
    if n < 100 {
        let mut p = 0usize;
        if v < 0 {
            dst[0] = b'-';
            p = 1;
        }
        if n < 10 {
            dst[p] = b'0' + n as u8;
            return p + 1;
        }
        let d = n as usize;
        dst[p] = DEC_DIGITS[2 * d];
        dst[p + 1] = DEC_DIGITS[2 * d + 1];
        return p + 2;
    }
    // 3–4 digit magnitudes (location ids, counts) without the stack
    // buffer round trip: two-digit table lookups only.
    if n < 10_000 {
        let hi = (n / 100) as usize;
        let lo = (n % 100) as usize;
        let mut p = 0usize;
        if v < 0 {
            dst[0] = b'-';
            p = 1;
        }
        if hi >= 10 {
            dst[p] = DEC_DIGITS[2 * hi];
            dst[p + 1] = DEC_DIGITS[2 * hi + 1];
            p += 2;
        } else if hi > 0 {
            dst[p] = b'0' + hi as u8;
            p += 1;
        }
        dst[p] = DEC_DIGITS[2 * lo];
        dst[p + 1] = DEC_DIGITS[2 * lo + 1];
        return p + 2;
    }
    let mut buf = [0u8; 20];
    let mut p = 20usize;
    while n >= 100 {
        let d = (n % 100) as usize;
        n /= 100;
        p -= 2;
        buf[p] = DEC_DIGITS[2 * d];
        buf[p + 1] = DEC_DIGITS[2 * d + 1];
    }
    if n < 10 {
        p -= 1;
        buf[p] = b'0' + n as u8;
    } else {
        let d = n as usize;
        p -= 2;
        buf[p] = DEC_DIGITS[2 * d];
        buf[p + 1] = DEC_DIGITS[2 * d + 1];
    }
    if v < 0 {
        p -= 1;
        buf[p] = b'-';
    }
    let len = 20 - p;
    copy_cell(&mut dst[..len], &buf[p..]);
    len
}

/// Encode `plaintext` as a CXF2 container. The payload is compressed
/// with LZ4 (fast in-tree decode) when it is within 25% of ZSTD's
/// size, with ZSTD when the payload is highly compressible (ratio
/// profiles / repetitive CSVs), or stored raw when compression does
/// not shrink it.
fn compress_inner(plaintext: &[u8], zstd_quality: u8) -> Result<Vec<u8>, CoreError> {
    let text = std::str::from_utf8(plaintext).map_err(|_| CoreError::Corrupt {
        reason: "csv-xform: input is not UTF-8".into(),
    })?;
    // Detect line ending and trailing newline so decode reproduces
    // the exact original bytes.
    let crlf = text.contains("\r\n");
    let eol = if crlf { "\r\n" } else { "\n" };
    // Mixed line endings cannot be reproduced with one flag — reject.
    if crlf && text.replace("\r\n", "").contains('\n') {
        return Err(CoreError::Corrupt {
            reason: "csv-xform: mixed LF/CRLF line endings".into(),
        });
    }
    let (body, trailing_nl) = match text.strip_suffix(eol) {
        Some(stripped) => (stripped, true),
        None => (text, false),
    };
    let mut lines = body.split(eol);
    let Some(header) = lines.next() else {
        return Err(CoreError::Corrupt {
            reason: "csv-xform: empty input".into(),
        });
    };
    // Pick delimiter by header presence (comma preferred over tab).
    let delim = if header.contains(',') {
        b','
    } else if header.contains('\t') {
        b'\t'
    } else {
        return Err(CoreError::Corrupt {
            reason: "csv-xform: no comma or tab delimiter in header".into(),
        });
    };
    let delim_char = delim as char;
    let col_count = header.split(delim_char).count();
    if col_count == 0 || col_count > MAX_COLS {
        return Err(CoreError::Corrupt {
            reason: format!("csv-xform: unsupported column count {col_count}"),
        });
    }

    let mut columns: Vec<Vec<&str>> = (0..col_count).map(|_| Vec::new()).collect();
    let mut row_count = 0usize;
    for line in lines {
        let mut n = 0usize;
        for cell in line.split(delim_char) {
            if n >= col_count {
                return Err(CoreError::Corrupt {
                    reason: "csv-xform: ragged row (too many columns)".into(),
                });
            }
            columns[n].push(cell);
            n += 1;
        }
        if n != col_count {
            return Err(CoreError::Corrupt {
                reason: "csv-xform: ragged row (too few columns)".into(),
            });
        }
        row_count += 1;
    }
    if row_count < MIN_ROWS {
        return Err(CoreError::Corrupt {
            reason: format!("csv-xform: fewer than {MIN_ROWS} rows"),
        });
    }

    // Classify each column: canonical i64 (round-trips through
    // `to_string()` byte-for-byte) vs raw string column.
    let mut parsed_i64: Vec<Option<Vec<i64>>> = Vec::with_capacity(col_count);
    let mut numeric_cols = 0usize;
    for cells in &columns {
        let mut vals = Vec::with_capacity(row_count);
        let mut all_canonical = true;
        for &cell in cells {
            match cell.parse::<i64>() {
                Ok(v) if v.to_string() == cell => vals.push(v),
                _ => {
                    all_canonical = false;
                    break;
                }
            }
        }
        if all_canonical {
            parsed_i64.push(Some(vals));
            numeric_cols += 1;
        } else {
            parsed_i64.push(None);
        }
    }
    if numeric_cols == 0 {
        return Err(CoreError::Corrupt {
            reason: "csv-xform: no canonical integer columns (use general text codec)".into(),
        });
    }

    // Encode each column with the smallest compact stream.
    let mut col_kinds = Vec::with_capacity(col_count);
    let mut body = Vec::with_capacity(plaintext.len() / 4);
    for (c, cells) in columns.iter().enumerate() {
        let (kind, encoded) = encode_column_stream(cells, parsed_i64[c].as_deref())?;
        col_kinds.push(kind);
        body.extend_from_slice(&encoded);
    }

    // Assemble self-describing columnar payload.
    let mut payload = Vec::with_capacity(header.len() + col_count + body.len() + 16);
    let mut flags = 0u8;
    if crlf {
        flags |= FLAG_CRLF;
    }
    if trailing_nl {
        flags |= FLAG_TRAILING_NL;
    }
    payload.push(flags);
    payload.push(delim);
    payload.extend_from_slice(
        &u32::try_from(header.len())
            .map_err(|_| CoreError::Corrupt {
                reason: "csv-xform: header too large".into(),
            })?
            .to_le_bytes(),
    );
    payload.extend_from_slice(header.as_bytes());
    payload.extend_from_slice(
        &u16::try_from(col_count)
            .expect("col_count <= MAX_COLS")
            .to_le_bytes(),
    );
    payload.extend_from_slice(
        &u32::try_from(row_count)
            .map_err(|_| CoreError::Corrupt {
                reason: "csv-xform: row_count exceeds u32".into(),
            })?
            .to_le_bytes(),
    );
    payload.extend_from_slice(&col_kinds);
    payload.extend_from_slice(&body);

    let payload_len = u32::try_from(payload.len()).map_err(|_| CoreError::Corrupt {
        reason: "csv-xform: payload exceeds u32".into(),
    })?;
    let (payload_codec, stream) = encode_payload(&payload, zstd_quality)?;
    let mut out = Vec::with_capacity(9 + stream.len());
    out.extend_from_slice(MAGIC_V2);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.push(payload_codec);
    out.extend_from_slice(&stream);
    Ok(out)
}

/// Choose the payload compressed representation: ZSTD for highly
/// compressible payloads (or ratio-profile tunables), LZ4 when its
/// size is within 25% of ZSTD's for faster decode, raw when neither
/// shrinks the payload.
fn encode_payload(payload: &[u8], zstd_quality: u8) -> Result<(u8, Vec<u8>), CoreError> {
    let zstd = super::zstd::compress_at_quality(payload, zstd_quality)?;
    // Highly compressible payloads (and ratio-tier tunables) keep ZSTD
    // for its ratio advantage; their decode cost is small anyway.
    if zstd_quality > 2 || zstd.len() * 8 < payload.len() {
        if payload.len() < zstd.len() {
            return Ok((PAYLOAD_RAW, payload.to_vec()));
        }
        return Ok((PAYLOAD_ZSTD, zstd));
    }
    let lz4 = crate::codec::compress(crate::codec::CODEC_LZ4, payload)?;
    // Prefer LZ4's much faster decode when it is close to ZSTD's size
    // AND actually compresses the payload by a useful margin; otherwise
    // raw payload skips decode entirely when it is within 1.5x of ZSTD.
    if lz4.len() <= zstd.len() + zstd.len() / 4 && lz4.len() * 4 <= payload.len() * 3 {
        return Ok((PAYLOAD_LZ4, lz4));
    }
    if payload.len() <= zstd.len() || payload.len() * 2 <= zstd.len() * 3 {
        return Ok((PAYLOAD_RAW, payload.to_vec()));
    }
    Ok((PAYLOAD_ZSTD, zstd))
}

/// Smallest number of bits that can represent indices `0..n`.
fn bits_for(n: usize) -> u8 {
    if n <= 1 {
        0
    } else {
        u8::try_from(usize::BITS - (n - 1).leading_zeros()).expect("bits <= 32")
    }
}

/// Pack `values` LSB-first at `bits` each, appending 8 zero padding
/// bytes for safe over-reads.
fn pack_bitstream(
    values: impl Iterator<Item = u64>,
    count: usize,
    bits: u8,
) -> Result<Vec<u8>, CoreError> {
    let total_bits = u64::try_from(count)
        .map_err(|_| CoreError::Corrupt {
            reason: "csv-xform: column size overflow".into(),
        })?
        .checked_mul(u64::from(bits))
        .ok_or_else(|| CoreError::Corrupt {
            reason: "csv-xform: column size overflow".into(),
        })?;
    let packed_len = usize::try_from(total_bits.div_ceil(8)).map_err(|_| CoreError::Corrupt {
        reason: "csv-xform: column size overflow".into(),
    })?;
    let mut out = vec![0u8; packed_len + 8];
    let mut acc = 0u64;
    let mut ab = 0u32;
    let mut oi = 0usize;
    let bits_u = u32::from(bits);
    for v in values {
        acc |= v << ab;
        ab += bits_u;
        while ab >= 8 {
            out[oi] = acc as u8;
            oi += 1;
            acc >>= 8;
            ab -= 8;
        }
    }
    if ab > 0 {
        out[oi] = acc as u8;
    }
    Ok(out)
}

/// Encode a canonical `YYYY-MM-DD HH:MM:SS` timestamp column as a
/// date-string table plus 17-bit packed seconds-of-day (+ day index).
/// Returns `None` when any cell is not in that exact format.
fn encode_datetime_body(cells: &[&str]) -> Option<Result<Vec<u8>, CoreError>> {
    let row_count = cells.len();
    let mut days: Vec<&[u8]> = Vec::new();
    let mut day_map: HashMap<&[u8], usize> = HashMap::new();
    let mut day_idx = Vec::with_capacity(row_count);
    let mut secs = Vec::with_capacity(row_count);
    for &cell in cells {
        let b = cell.as_bytes();
        if b.len() != 19
            || b[4] != b'-'
            || b[7] != b'-'
            || b[10] != b' '
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        for (i, &c) in b.iter().enumerate() {
            if matches!(i, 4 | 7 | 10 | 13 | 16) {
                continue;
            }
            if !c.is_ascii_digit() {
                return None;
            }
        }
        let hh = u32::from(b[11] - b'0') * 10 + u32::from(b[12] - b'0');
        let mm = u32::from(b[14] - b'0') * 10 + u32::from(b[15] - b'0');
        let ss = u32::from(b[17] - b'0') * 10 + u32::from(b[18] - b'0');
        if hh > 23 || mm > 59 || ss > 59 {
            return None;
        }
        let d = &b[..10];
        let di = if let Some(&i) = day_map.get(d) {
            i
        } else {
            if days.len() >= MAX_DICT_U16 {
                return None;
            }
            let i = days.len();
            days.push(d);
            day_map.insert(d, i);
            i
        };
        day_idx.push(u64::try_from(di).expect("day count <= 65536"));
        secs.push(hh * 3600 + mm * 60 + ss);
    }
    let day_bits = bits_for(days.len());
    let bits = 17 + day_bits;
    let values = day_idx
        .into_iter()
        .zip(secs)
        .map(|(d, s): (u64, u32)| (d << 17) | u64::from(s));
    let packed = match pack_bitstream(values, row_count, bits) {
        Ok(p) => p,
        Err(e) => return Some(Err(e)),
    };
    let mut body = Vec::with_capacity(4 + days.len() * 10 + 1 + packed.len());
    body.extend_from_slice(
        &u32::try_from(days.len())
            .expect("day count <= 65536")
            .to_le_bytes(),
    );
    for d in &days {
        body.extend_from_slice(d);
    }
    body.push(bits);
    body.extend_from_slice(&packed);
    Some(Ok(body))
}

/// Delta + byte-transpose body of a canonical-integer column.
fn build_i64_delta_body(vals: &[i64]) -> Vec<u8> {
    let mut deltas = Vec::with_capacity(vals.len());
    let mut prev = 0i64;
    for &v in vals {
        deltas.push(v.wrapping_sub(prev));
        prev = v;
    }
    let mut body = Vec::with_capacity(vals.len() * 8);
    for lane in 0..8 {
        for &d in &deltas {
            body.push(d.to_le_bytes()[lane]);
        }
    }
    body
}

/// Fixed-width body: `u16 width`, then every cell verbatim.
fn build_fixed_body(cells: &[&str], first_len: usize) -> Result<Vec<u8>, CoreError> {
    let width = u16::try_from(first_len).map_err(|_| CoreError::Corrupt {
        reason: "csv-xform: fixed width exceeds u16".into(),
    })?;
    let mut body = Vec::with_capacity(2 + cells.len() * first_len);
    body.extend_from_slice(&width.to_le_bytes());
    for &cell in cells {
        body.extend_from_slice(cell.as_bytes());
    }
    Ok(body)
}

/// Dictionary body (`u32 n`, entry lengths, entry bytes, indices) for
/// the `dict u8` / `dict u16` / `dict packed` kinds.
fn build_dict_body(
    kind: u8,
    entries: &[&str],
    dict_indices: &[u32],
    dict_bits: u8,
) -> Result<Vec<u8>, CoreError> {
    let mut body = Vec::new();
    let n = u32::try_from(entries.len()).expect("dict <= 65536");
    body.extend_from_slice(&n.to_le_bytes());
    for entry in entries {
        let l = u32::try_from(entry.len()).map_err(|_| CoreError::Corrupt {
            reason: "csv-xform: cell length exceeds u32".into(),
        })?;
        body.extend_from_slice(&l.to_le_bytes());
    }
    for entry in entries {
        body.extend_from_slice(entry.as_bytes());
    }
    match kind {
        COL_DICT_U8 => {
            for &idx in dict_indices {
                body.push(u8::try_from(idx).expect("index < 256"));
            }
        }
        COL_DICT_U16 => {
            for &idx in dict_indices {
                body.extend_from_slice(&u16::try_from(idx).expect("index < 65536").to_le_bytes());
            }
        }
        _ => {
            body.push(dict_bits);
            let packed = pack_bitstream(
                dict_indices.iter().map(|&i| u64::from(i)),
                dict_indices.len(),
                dict_bits,
            )?;
            body.extend_from_slice(&packed);
        }
    }
    Ok(body)
}

/// Encode one column as the compact stream with the smallest raw byte
/// footprint (decode work tracks the decompressed payload size):
/// constant cell, packed fixed-width rows, compact datetime, dictionary
/// (+ byte/bit-packed indices), delta + byte-transpose `i64`, u8-length
/// strings, or u32-length strings.
///
/// Canonical-integer columns are picked by a trial compression instead:
/// their raw size is a poor predictor of the final payload size — the
/// 8-byte delta lanes compress far better than their width suggests,
/// while a decimal text stream (e.g. a fixed-width 6-digit counter) can
/// be the smaller stream raw and still compress far worse (csv-synthetic
/// balanced regressed 0.074% -> 6.74% when `fixed` won on raw size).
fn encode_column_stream(
    cells: &[&str],
    parsed_i64: Option<&[i64]>,
) -> Result<(u8, Vec<u8>), CoreError> {
    let row_count = cells.len();
    let first = cells[0];
    if cells.iter().all(|&c| c == first) {
        let len = u32::try_from(first.len()).map_err(|_| CoreError::Corrupt {
            reason: "csv-xform: cell length exceeds u32".into(),
        })?;
        let mut body = Vec::with_capacity(4 + first.len());
        body.extend_from_slice(&len.to_le_bytes());
        body.extend_from_slice(first.as_bytes());
        return Ok((COL_CONST, body));
    }

    let datetime_body = encode_datetime_body(cells).transpose()?;
    let first_len = first.len();
    let mut same_len = true;
    let mut max_len = first_len;
    let mut total_cell_bytes = 0usize;
    let mut map: HashMap<&str, u32> = HashMap::new();
    let mut entries: Vec<&str> = Vec::new();
    let mut dict_indices: Vec<u32> = Vec::with_capacity(row_count);
    let mut unique_bytes = 0usize;
    let mut dict_ok = true;
    for &cell in cells {
        let l = cell.len();
        total_cell_bytes += l;
        if l != first_len {
            same_len = false;
        }
        if l > max_len {
            max_len = l;
        }
        if dict_ok {
            if let Some(&idx) = map.get(cell) {
                dict_indices.push(idx);
            } else if entries.len() < MAX_DICT_U16 {
                let idx = u32::try_from(entries.len()).expect("dict capped at u16 capacity");
                entries.push(cell);
                unique_bytes += l;
                map.insert(cell, idx);
                dict_indices.push(idx);
            } else {
                dict_ok = false;
            }
        }
    }

    let string_size = 4 * row_count + total_cell_bytes;
    let len8_size = row_count + total_cell_bytes;
    let fixed_size = row_count * first_len;
    let dict_bits = bits_for(entries.len());
    let dict_index_bytes = if dict_bits == 8 {
        row_count
    } else if dict_bits == 16 {
        row_count * 2
    } else {
        (row_count * usize::from(dict_bits)).div_ceil(8) + 8
    };
    let dict_size = 4 + 4 * entries.len() + unique_bytes + dict_index_bytes;
    let dict_kind = if dict_bits == 8 {
        COL_DICT_U8
    } else if dict_bits == 16 {
        COL_DICT_U16
    } else {
        COL_DICT_PACKED
    };

    let trial_len = |body: &[u8]| -> Result<usize, CoreError> {
        Ok(super::zstd::compress_at_quality(body, 0)?.len())
    };

    let chosen = if let Some(vals) = parsed_i64 {
        let mut best_kind = COL_I64_DELTA_TRANSPOSE;
        let mut best_len = trial_len(&build_i64_delta_body(vals))?;
        if dict_ok {
            let len = trial_len(&build_dict_body(
                dict_kind,
                &entries,
                &dict_indices,
                dict_bits,
            )?)?;
            if len < best_len {
                best_kind = dict_kind;
                best_len = len;
            }
        }
        if same_len && first_len > 0 && first_len <= usize::from(u16::MAX) {
            let len = trial_len(&build_fixed_body(cells, first_len)?)?;
            if len < best_len {
                best_kind = COL_FIXED;
            }
        }
        best_kind
    } else {
        let mut candidates: Vec<(usize, u8, u8)> = vec![(string_size, 6, COL_STRING)];
        if max_len <= usize::from(u8::MAX) {
            candidates.push((len8_size, 5, COL_LEN8));
        }
        if let Some(ref dt) = datetime_body {
            candidates.push((dt.len(), 1, COL_DATETIME_SEC));
        }
        if same_len && first_len > 0 && first_len <= usize::from(u16::MAX) {
            candidates.push((fixed_size, 2, COL_FIXED));
        }
        if dict_ok {
            candidates.push((dict_size, 3, dict_kind));
        }
        candidates.sort_unstable_by_key(|&(size, prio, _)| (size, prio));
        candidates[0].2
    };

    let body = match chosen {
        COL_DATETIME_SEC => datetime_body.ok_or_else(|| CoreError::Corrupt {
            reason: "csv-xform: datetime body missing".into(),
        })?,
        COL_FIXED => build_fixed_body(cells, first_len)?,
        COL_DICT_U8 | COL_DICT_U16 | COL_DICT_PACKED => {
            build_dict_body(chosen, &entries, &dict_indices, dict_bits)?
        }
        COL_I64_DELTA_TRANSPOSE => {
            let vals = parsed_i64.ok_or_else(|| CoreError::Corrupt {
                reason: "csv-xform: integer column lost its parse".into(),
            })?;
            build_i64_delta_body(vals)
        }
        COL_LEN8 => {
            let mut body = Vec::with_capacity(len8_size);
            for &cell in cells {
                body.push(u8::try_from(cell.len()).expect("max_len <= 255"));
            }
            for &cell in cells {
                body.extend_from_slice(cell.as_bytes());
            }
            body
        }
        _ => {
            let mut body = Vec::with_capacity(string_size);
            for &cell in cells {
                let b = cell.as_bytes();
                body.extend_from_slice(
                    &u32::try_from(b.len())
                        .map_err(|_| CoreError::Corrupt {
                            reason: "csv-xform: cell length exceeds u32".into(),
                        })?
                        .to_le_bytes(),
                );
                body.extend_from_slice(b);
            }
            body
        }
    };
    Ok((chosen, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn telemetry_csv(rows: usize, crlf: bool, trailing_nl: bool) -> Vec<u8> {
        let eol = if crlf { "\r\n" } else { "\n" };
        let mut s = format!("ts_ns,seq,region,temp_mc,note{eol}");
        let mut ts: i64 = 1_700_000_000_000_000_000;
        let mut temp: i64 = 22_500;
        let regions = ["us-east-1", "us-west-2", "eu-central-1"];
        for r in 0..rows {
            ts += 1_000_000 + ((r as i64 * 17) % 97);
            temp += ((r as i64 % 5) - 2) * 3;
            let reg = regions[r % regions.len()];
            // Include a leading-zero string "007" in the note column to
            // prove non-canonical numeric strings stay string-typed and
            // round-trip byte-exact!
            s.push_str(&format!("{ts},{r},{reg},{temp},00{m}", m = r % 10));
            if r + 1 < rows || trailing_nl {
                s.push_str(eol);
            }
        }
        s.into_bytes()
    }

    /// Regression guard for omnizip-zstd `Better` corrupting columnar
    /// payloads ("match distance exceeds output length" on decode,
    /// single-thread and MT alike). The invariant: a segment either
    /// encodes cleanly or the decode-back self-check rejects it —
    /// never a silently corrupt frame. Needs a real corpus:
    ///
    /// ```text
    /// LIMNIFS_TAXI_CSV=/path/to/yellow_tripdata_2025-01.csv \
    ///   cargo test -p limnifs-core --lib -- --ignored never_emit_corrupt
    /// ```
    #[test]
    #[ignore = "needs LIMNIFS_TAXI_CSV (segment 75 of the TLC 2025-01 CSV triggers the omnizip-zstd Better bug)"] // TODO.impl/05-codec-tournament/omnizip-778-better-corpus-pin.md
    fn csv_segments_never_emit_corrupt_frames_at_high_quality() {
        let Ok(path) = std::env::var("LIMNIFS_TAXI_CSV") else {
            panic!("set LIMNIFS_TAXI_CSV to the TLC yellow_tripdata CSV");
        };
        let data = std::fs::read(path).expect("read corpus");
        let target = 4 * 1024 * 1024;
        let mut tunables = crate::codec::CodecTunables::default();
        tunables.zstd_quality = 19;
        let mut segments = 0usize;
        let mut guard_rejects = 0usize;
        let mut start = 0usize;
        while start < data.len() {
            let mut end = (start + target).min(data.len());
            if end < data.len() {
                if let Some(pos) = data[start..end].iter().rposition(|&b| b == b'\n') {
                    end = start + pos + 1;
                }
            }
            let seg = &data[start..end];
            let expected = u32::try_from(seg.len()).expect("segment fits u32");
            match crate::codec::compress_with_tunables(CODEC_CSV_XFORM, seg, &tunables) {
                Ok(encoded) => {
                    let decoded = crate::codec::decompress(CODEC_CSV_XFORM, &encoded, expected)
                        .expect("the self-check must never emit a corrupt frame");
                    assert_eq!(decoded.as_slice(), seg, "byte-exact round trip");
                }
                Err(_) => guard_rejects += 1,
            }
            segments += 1;
            start = end;
        }
        println!("{segments} segments, {guard_rejects} guard rejects");
    }

    #[test]
    fn mixed_csv_round_trips_byte_exact_and_crushes_flat_zstd() {
        for &(crlf, trailing_nl) in &[(false, true), (true, true), (false, false)] {
            let raw = telemetry_csv(2_000, crlf, trailing_nl);
            let encoded = crate::codec::compress(CODEC_CSV_XFORM, &raw).expect("compress");
            let flat_zstd = crate::codec::compress(CODEC_ZSTD, &raw).expect("zstd");
            assert!(
                encoded.len() * 5 < flat_zstd.len(),
                "csv-xform ({} B) must beat flat ZSTD ({} B) by >5x (crlf={crlf}, nl={trailing_nl})",
                encoded.len(),
                flat_zstd.len()
            );
            let decoded = crate::codec::decompress(
                CODEC_CSV_XFORM,
                &encoded,
                u32::try_from(raw.len()).unwrap(),
            )
            .expect("decompress");
            assert_eq!(decoded, raw);
        }
    }

    #[test]
    fn i64_rendering_matches_to_string_on_edges() {
        for v in [
            0i64,
            1,
            9,
            10,
            99,
            100,
            999,
            -1,
            -9,
            -10,
            -99,
            -100,
            i64::MAX,
            i64::MIN,
            i64::MAX - 1,
            i64::MIN + 1,
            1_000_000_000_000_000_000,
            -1_234_567_890,
        ]
        .into_iter()
        .chain(-100i64..=100)
        {
            let s = v.to_string();
            assert_eq!(i64_len(v), s.len(), "len of {v}");
            let mut buf = vec![b'\0'; s.len() + 4];
            let n = write_i64_into(&mut buf, v);
            assert_eq!(n, s.len(), "wrote len of {v}");
            assert_eq!(&buf[..n], s.as_bytes(), "rendering of {v}");
        }
    }

    #[test]
    fn copy_cell_matches_slice_copy_across_lengths() {
        let src: Vec<u8> = (0..64u8).collect();
        for n in 0..=48usize {
            for offset in [0usize, 3, 19] {
                let mut got = vec![0u8; n + offset];
                let mut want = vec![0u8; n + offset];
                copy_cell(&mut got[offset..], &src[..n]);
                want[offset..].copy_from_slice(&src[..n]);
                assert_eq!(got, want, "len {n} offset {offset}");
            }
        }
    }

    #[test]
    fn negative_and_extreme_ints_round_trip() {
        // Canonical i64 cell text: signed values exercise the zero
        // path and the 19/20-digit extremes.
        let mut csv = String::from("id,delta,note\n");
        csv.push_str("0,0,a\n");
        csv.push_str("-1,-9223372036854775808,b\n");
        csv.push_str("9223372036854775807,1,c\n");
        for i in 0..200 {
            csv.push_str(&format!("{},{},row{i}\n", -i, 1_000_000 - i * 37));
        }
        let raw = csv.into_bytes();
        let enc = crate::codec::compress(CODEC_CSV_XFORM, &raw).expect("compress");
        let dec =
            crate::codec::decompress(CODEC_CSV_XFORM, &enc, raw.len() as u32).expect("decompress");
        assert_eq!(dec, raw, "byte-exact round trip");
    }

    fn decode_cxf2_payload(enc: &[u8]) -> Vec<u8> {
        assert_eq!(&enc[..4], MAGIC_V2, "writer emits CXF2");
        let len = u32::from_le_bytes(enc[4..8].try_into().expect("4"));
        let stream = &enc[9..];
        match enc[8] {
            PAYLOAD_RAW => stream.to_vec(),
            PAYLOAD_LZ4 => {
                crate::codec::decompress(crate::codec::CODEC_LZ4, stream, len).expect("lz4")
            }
            PAYLOAD_ZSTD => crate::codec::decompress(CODEC_ZSTD, stream, len).expect("zstd"),
            other => panic!("payload codec {other:#x}"),
        }
    }

    #[test]
    fn cxf1_container_still_decodes_spec_worked_example() {
        // The worked example from spec 51-csv-xform-container.md:
        // 8 rows, two canonical-integer columns, 145-byte payload.
        let mut payload = Vec::new();
        payload.push(FLAG_TRAILING_NL);
        payload.push(b',');
        payload.extend_from_slice(&3u32.to_le_bytes());
        payload.extend_from_slice(b"a,b");
        payload.extend_from_slice(&2u16.to_le_bytes());
        payload.extend_from_slice(&8u32.to_le_bytes());
        payload.extend_from_slice(&[COL_I64_DELTA_TRANSPOSE; 2]);
        let a = [0i64, 1, 1, 1, 1, 1, 1, 1];
        let b = [5i64, 2, 4, -5, 0, 14, 1, -2];
        for vals in [&a, &b] {
            for lane in 0..8 {
                for &v in vals {
                    payload.push(v.to_le_bytes()[lane]);
                }
            }
        }
        assert_eq!(payload.len(), 145, "spec payload width");
        let zstd = crate::codec::compress(CODEC_ZSTD, &payload).expect("zstd payload");
        let mut container = Vec::new();
        container.extend_from_slice(MAGIC_V1);
        container.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        container.extend_from_slice(&zstd);
        let raw = b"a,b\n0,5\n1,7\n2,11\n3,6\n4,6\n5,20\n6,21\n7,19\n";
        let dec = crate::codec::decompress(CODEC_CSV_XFORM, &container, raw.len() as u32)
            .expect("CXF1 decode");
        assert_eq!(dec, raw.as_slice());
    }

    #[test]
    fn cxf2_chooses_and_round_trips_every_column_kind() {
        let header = "k,ts,small,wide,big,seq";
        let mut csv = String::from(header);
        csv.push('\n');
        let small = ["1.0", "2.5", "0.0", "-1.0", "3.25"];
        for i in 0..600usize {
            let total = 8 * 3600 + i * 7;
            let hh = total / 3600;
            let mm = (total % 3600) / 60;
            let ss = total % 60;
            let wide_i = i % 400;
            let wide = format!("label-{wide_i:04}-{}", "x".repeat(wide_i % 9));
            let big = format!(
                "item-{i:04}-{}{}",
                "abcdefghijklmnopqrstuvwxyz",
                "z".repeat(i % 5)
            );
            let seq = 1_000_000_000usize + i * 7;
            csv.push_str(&format!(
                "same,2025-01-01 {hh:02}:{mm:02}:{ss:02},{},{wide},{big},{seq}\n",
                small[i % small.len()]
            ));
        }
        let raw = csv.into_bytes();
        let enc = crate::codec::compress(CODEC_CSV_XFORM, &raw).expect("compress");
        let payload = decode_cxf2_payload(&enc);
        let kinds_off = 12 + header.len();
        assert_eq!(
            &payload[kinds_off..kinds_off + 6],
            &[
                COL_CONST,
                COL_DATETIME_SEC,
                COL_DICT_PACKED,
                COL_DICT_PACKED,
                COL_LEN8,
                COL_I64_DELTA_TRANSPOSE,
            ],
            "selected column kinds"
        );
        // Multi-range fill (no extract hint) and single-range fill (the
        // extract shape).
        let dec = crate::codec::decompress(CODEC_CSV_XFORM, &enc, raw.len() as u32)
            .expect("decompress multi-range");
        assert_eq!(dec, raw, "multi-range byte-exact");
        crate::live_tree::set_parallel_decode_hint(true);
        let dec = crate::codec::decompress(CODEC_CSV_XFORM, &enc, raw.len() as u32)
            .expect("decompress single-range");
        crate::live_tree::set_parallel_decode_hint(false);
        assert_eq!(dec, raw, "single-range byte-exact");
    }

    #[test]
    fn cxf2_int_column_kind_is_chosen_by_trial_compression() {
        // csv-synthetic shape: a 6-digit counter id (fixed-width decimal
        // text is smaller raw than the 8-byte delta lanes but compresses
        // far worse), plus a random 1..=200 id (taxi-csv PULocationID
        // shape, where the dictionary stream wins).
        let mut csv = String::from("id,loc\n");
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for i in 0..20_000usize {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            csv.push_str(&format!("{},{}\n", 100_000 + i, 1 + (state % 200)));
        }
        let raw = csv.into_bytes();
        let enc = crate::codec::compress(CODEC_CSV_XFORM, &raw).expect("compress");
        let payload = decode_cxf2_payload(&enc);
        let kinds_off = 12 + "id,loc".len();
        assert_eq!(
            &payload[kinds_off..kinds_off + 2],
            &[COL_I64_DELTA_TRANSPOSE, COL_DICT_U8],
            "selected integer column kinds"
        );
        let dec =
            crate::codec::decompress(CODEC_CSV_XFORM, &enc, raw.len() as u32).expect("decompress");
        assert_eq!(dec, raw, "byte-exact");
    }

    fn wrap_v2_raw(payload: &[u8], expected_len: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC_V2);
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.push(PAYLOAD_RAW);
        out.extend_from_slice(payload);
        let _ = expected_len;
        out
    }

    #[test]
    fn cxf2_rejects_malformed_payloads() {
        let mut header = Vec::new();
        header.push(FLAG_TRAILING_NL);
        header.push(b',');
        header.extend_from_slice(&3u32.to_le_bytes());
        header.extend_from_slice(b"a,b");
        header.extend_from_slice(&2u16.to_le_bytes());
        header.extend_from_slice(&8u32.to_le_bytes());
        header.extend_from_slice(&[COL_CONST, COL_DICT_PACKED]);

        // Invalid packed dictionary index (bits=2, n=2, all indices 3).
        let mut bad_index = header.clone();
        bad_index.extend_from_slice(&1u32.to_le_bytes());
        bad_index.push(b'1');
        bad_index.extend_from_slice(&2u32.to_le_bytes()); // n
        bad_index.extend_from_slice(&1u32.to_le_bytes());
        bad_index.extend_from_slice(&1u32.to_le_bytes());
        bad_index.extend_from_slice(b"xy");
        bad_index.push(2); // bits
        bad_index.extend_from_slice(&[0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(crate::codec::decompress(CODEC_CSV_XFORM, &wrap_v2_raw(&bad_index, 0), 0).is_err());

        // Unknown column kind.
        let mut bad_kind = header.clone();
        bad_kind[12 + 3] = 0x09;
        assert!(crate::codec::decompress(CODEC_CSV_XFORM, &wrap_v2_raw(&bad_kind, 0), 0).is_err());

        // Truncated payload and trailing byte after a valid payload.
        assert!(crate::codec::decompress(CODEC_CSV_XFORM, &wrap_v2_raw(&[2, b','], 0), 0).is_err());
        let csv = "a,b\n0,5\n1,7\n2,11\n3,6\n4,6\n5,20\n6,21\n7,19\n";
        let enc = crate::codec::compress(CODEC_CSV_XFORM, csv.as_bytes()).expect("compress");
        let mut payload = decode_cxf2_payload(&enc);
        payload.push(0);
        assert!(crate::codec::decompress(
            CODEC_CSV_XFORM,
            &wrap_v2_raw(&payload, csv.len() as u32),
            csv.len() as u32
        )
        .is_err());

        // Out-of-range seconds-of-day in a datetime column.
        let mut bad_dt = Vec::new();
        bad_dt.push(FLAG_TRAILING_NL);
        bad_dt.push(b',');
        bad_dt.extend_from_slice(&1u32.to_le_bytes());
        bad_dt.push(b'a');
        bad_dt.extend_from_slice(&1u16.to_le_bytes());
        bad_dt.extend_from_slice(&1u32.to_le_bytes());
        bad_dt.push(COL_DATETIME_SEC);
        bad_dt.extend_from_slice(&1u32.to_le_bytes()); // n_days
        bad_dt.extend_from_slice(b"2025-01-01");
        bad_dt.push(17);
        let packed = pack_bitstream(std::iter::once(90_000u64), 1, 17).expect("pack");
        bad_dt.extend_from_slice(&packed);
        let expected = 1 + 1 + 19 + 1; // header + eol + cell + trailing eol
        assert!(crate::codec::decompress(
            CODEC_CSV_XFORM,
            &wrap_v2_raw(&bad_dt, expected as u32),
            expected as u32
        )
        .is_err());

        // Bad magic.
        assert!(crate::codec::decompress(CODEC_CSV_XFORM, b"NOPE!0000", 0).is_err());
    }

    #[test]
    fn non_csv_and_text_only_csv_fail_fast() {
        assert!(crate::codec::compress(CODEC_CSV_XFORM, &[0xFF, 0xFE, 0x00, 0x01]).is_err());
        let no_ints = "a,b\nfoo,bar\n".repeat(20);
        assert!(crate::codec::compress(CODEC_CSV_XFORM, no_ints.as_bytes()).is_err());
    }
}
