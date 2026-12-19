//! Typed CSV/TSV intra-file transform graph codec (`0x25`, `csv-xform`,
//! spec `registries/11-codec.md` — GO verdict from #322 / #283).
//!
//! Self-describing columnar transform DAG (OpenZL-style, arXiv 2510.03203):
//!
//! 1. Split UTF-8 CSV/TSV into header + uniform-width rows.
//! 2. Classify every column: a column whose every cell parses as `i64`
//!    AND formats back identically (`v.to_string() == cell`, guaranteeing
//!    byte-exactness with zero `-0` or leading-zero drift) becomes a
//!    **delta + 8-lane byte-transpose** stream; every other column stays
//!    a length-prefixed per-column string stream.
//! 3. Compress the self-describing columnar payload with ZSTD.
//!
//! Non-CSV or non-numeric inputs are rejected quickly so the writer's
//! tournament falls through to general codecs without overhead.

use crate::codec::{Codec, CODEC_CSV_XFORM, CODEC_ZSTD};
use crate::error::CoreError;

const MAGIC: &[u8; 4] = b"CXF1";
const FLAG_CRLF: u8 = 0x01;
const FLAG_TRAILING_NL: u8 = 0x02;
const COL_STRING: u8 = 0x00;
const COL_I64_DELTA_TRANSPOSE: u8 = 0x01;
/// Fewest data rows a container may hold; writers that segment CSVs
/// must not produce a smaller tail segment.
pub const MIN_ROWS: usize = 8;
const MAX_COLS: usize = 256;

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
        if compressed.len() < 8 || &compressed[..4] != MAGIC {
            return Err(CoreError::Corrupt {
                reason: "csv-xform: bad magic or truncated header".into(),
            });
        }
        let payload_len = u32::from_le_bytes(compressed[4..8].try_into().expect("4 bytes"));
        let payload = crate::codec::decompress(CODEC_ZSTD, &compressed[8..], payload_len)?;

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
        let hlen = read_u32(&payload, &mut pos)? as usize;
        let header = read_slice(&payload, &mut pos, hlen)?;
        let col_count = read_u16(&payload, &mut pos)? as usize;
        if col_count == 0 || col_count > MAX_COLS {
            return Err(CoreError::Corrupt {
                reason: format!("csv-xform: invalid column count {col_count}"),
            });
        }
        let row_count = read_u32(&payload, &mut pos)? as usize;
        let col_kinds = read_slice(&payload, &mut pos, col_count)?.to_vec();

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
        // Integer columns are prefix-summed `i64`s; string cells stay in
        // the payload as length-prefixed bytes. The fill phase walks the
        // cells sequentially instead of storing a per-row start vector.
        //
        // Single-range fill (the extract shape: decode already runs on a
        // rayon worker, so the fill is one contiguous body): only the
        // body total is accumulated — no per-row `row_lens` table and no
        // `row_offsets` prefix sum. Multi-range (single-threaded callers)
        // keeps per-row lengths to split the body across ranges.
        let single_range = workers <= 1;
        let base_row_len = (eol.len() + col_count - 1) as u32;
        let mut row_lens = if single_range {
            Vec::new()
        } else {
            vec![base_row_len; row_count]
        };
        let mut single_total: u64 = if single_range {
            u64::from(base_row_len) * row_count as u64
        } else {
            0
        };
        let mut cols: Vec<DecodedCol> = Vec::with_capacity(col_count);
        for &kind in &col_kinds {
            match kind {
                COL_I64_DELTA_TRANSPOSE => {
                    let lane_bytes =
                        row_count.checked_mul(8).ok_or_else(|| CoreError::Corrupt {
                            reason: "csv-xform: column byte size overflow".into(),
                        })?;
                    let raw = read_slice(&payload, &mut pos, lane_bytes)?;
                    let (vals, digits) = decode_int_column(raw, row_count)?;
                    if single_range {
                        single_total += digits;
                    } else {
                        for (rl, &v) in row_lens.iter_mut().zip(&vals) {
                            *rl = rl.checked_add(i64_len(v) as u32).ok_or_else(|| {
                                CoreError::Corrupt {
                                    reason: "csv-xform: row length overflow".into(),
                                }
                            })?;
                        }
                    }
                    cols.push(DecodedCol::Ints(vals));
                }
                COL_STRING => {
                    let payload_len = payload.len();
                    if single_range {
                        let start = u32::try_from(pos).map_err(|_| CoreError::Corrupt {
                            reason: "csv-xform: payload exceeds u32".into(),
                        })?;
                        let mut skipped = 0u64;
                        for _ in 0..row_count {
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
                            skipped += slen as u64;
                        }
                        single_total += skipped;
                        cols.push(DecodedCol::Strings {
                            range_starts: vec![start],
                        });
                    } else {
                        let mut range_starts = Vec::with_capacity(ranges.len());
                        for &(r0, r1) in &ranges {
                            range_starts.push(u32::try_from(pos).map_err(|_| {
                                CoreError::Corrupt {
                                    reason: "csv-xform: payload exceeds u32".into(),
                                }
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
                                *rl = rl.checked_add(slen as u32).ok_or_else(|| {
                                    CoreError::Corrupt {
                                        reason: "csv-xform: row length overflow".into(),
                                    }
                                })?;
                            }
                        }
                        cols.push(DecodedCol::Strings { range_starts });
                    }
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

        if single_range {
            let total = u32::try_from(single_total).map_err(|_| CoreError::Corrupt {
                reason: "csv-xform: decoded length overflow".into(),
            })?;
            let total_usize =
                header.len() + total as usize + if trailing_nl { eol.len() } else { 0 };
            if total_usize != expected_len as usize {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "csv-xform: decoded length {} does not match expected {expected_len}",
                        total_usize
                    ),
                });
            }
            let mut out = vec![0u8; total_usize];
            out[..header.len()].copy_from_slice(header);
            let body = &mut out[header.len()..header.len() + total as usize];
            let single = [(0usize, row_count)];
            fill_rows(body, &payload, &cols, &single, 0, eol, delim);
            if trailing_nl {
                out[total_usize - eol.len()..].copy_from_slice(eol);
            }
            return Ok(out);
        }

        // -- Row layout -----------------------------------------------
        // Row r is emitted as `eol` followed by its cells joined with
        // `delim`; a trailing `eol` follows the last row when the
        // FLAG_TRAILING_NL bit is set. Compute each row's offset within
        // the body.
        let mut row_offsets: Vec<u32> = Vec::with_capacity(row_count + 1);
        let mut total = 0u32;
        for &len in &row_lens {
            row_offsets.push(total);
            total = total.checked_add(len).ok_or_else(|| CoreError::Corrupt {
                reason: "csv-xform: decoded length overflow".into(),
            })?;
        }
        row_offsets.push(total);
        let total_usize = header.len() + total as usize + if trailing_nl { eol.len() } else { 0 };
        if total_usize != expected_len as usize {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "csv-xform: decoded length {} does not match expected {expected_len}",
                    total_usize
                ),
            });
        }

        // -- Assemble ---------------------------------------------------
        // Allocate the exact output, copy the header, then fill row
        // ranges over disjoint byte slices of the body (no per-range
        // scratch buffers, no final concatenation copy).
        let mut out = vec![0u8; total_usize];
        out[..header.len()].copy_from_slice(header);
        let body = &mut out[header.len()..header.len() + total as usize];

        if ranges.len() == 1 {
            fill_rows(body, &payload, &cols, &ranges, 0, eol, delim);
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
            parts.into_par_iter().for_each(|(chunk, ri)| {
                fill_rows(chunk, &payload, &cols, &ranges, ri, eol, delim);
            });
        }

        if trailing_nl {
            out[total_usize - eol.len()..].copy_from_slice(eol);
        }
        Ok(out)
    }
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
fn decode_int_column(raw: &[u8], rows: usize) -> Result<(Vec<i64>, u64), CoreError> {
    if raw.len() != rows * 8 {
        return Err(CoreError::Corrupt {
            reason: "csv-xform: truncated lane".into(),
        });
    }
    let mut vals = Vec::with_capacity(rows);
    let mut acc: i64 = 0;
    let mut digits = 0u64;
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
            digits += i64_len(acc) as u64;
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
        digits += i64_len(acc) as u64;
        vals.push(acc);
        r += 1;
    }
    Ok((vals, digits))
}

/// Fill rows of range `ranges[range_idx]` into `chunk`, whose length
/// is the exact sum of those rows' assembled lengths. String-column
/// payload cursors start at the range boundary recorded during parsing
/// and advance sequentially through the length-prefixed cells.
fn fill_rows(
    chunk: &mut [u8],
    payload: &[u8],
    cols: &[DecodedCol],
    ranges: &[(usize, usize)],
    range_idx: usize,
    eol: &[u8],
    delim: u8,
) {
    let (r0, r1) = ranges[range_idx];
    // Per-column payload cursors for string columns (integer columns
    // carry 0 and never read it). Zipping the columns with their
    // cursors avoids an indexed bounds check per cell.
    let mut cursors: Vec<usize> = cols
        .iter()
        .map(|col| match col {
            DecodedCol::Ints(_) => 0,
            DecodedCol::Strings { range_starts } => range_starts[range_idx] as usize,
        })
        .collect();
    let eol_len = eol.len();
    let eol0 = eol.first().copied().unwrap_or(b'\n');
    let eol1 = eol.get(1).copied().unwrap_or(b'\n');
    let mut pos = 0usize;
    for r in r0..r1 {
        if eol_len == 1 {
            chunk[pos] = eol0;
            pos += 1;
        } else {
            chunk[pos] = eol0;
            chunk[pos + 1] = eol1;
            pos += 2;
        }
        let mut first = true;
        for (col, cur_slot) in cols.iter().zip(cursors.iter_mut()) {
            if !first {
                chunk[pos] = delim;
                pos += 1;
            }
            first = false;
            match col {
                DecodedCol::Ints(vals) => {
                    pos += write_i64_into(&mut chunk[pos..], vals[r]);
                }
                DecodedCol::Strings { .. } => {
                    let cur = *cur_slot;
                    let len = u32::from_le_bytes(payload[cur..cur + 4].try_into().expect("4 bytes"))
                        as usize;
                    let s = cur + 4;
                    copy_cell(&mut chunk[pos..pos + len], &payload[s..s + len]);
                    pos += len;
                    *cur_slot = s + len;
                }
            }
        }
    }
    debug_assert_eq!(pos, chunk.len());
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

/// A decoded column.
enum DecodedCol {
    /// Prefix-summed i64 values, one per row.
    Ints(Vec<i64>),
    /// Payload offsets of each fill range's first row cell (the cell's
    /// u32 length prefix sits at that offset, the bytes right after).
    Strings { range_starts: Vec<u32> },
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

/// Encode `plaintext` as a CXF1 container with the payload ZSTD at the
/// given tunables-band quality (0 = the Fastest default band).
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
    let mut col_kinds = vec![COL_STRING; col_count];
    let mut parsed_i64: Vec<Option<Vec<i64>>> = Vec::with_capacity(col_count);
    let mut numeric_cols = 0usize;
    for (c, cells) in columns.iter().enumerate() {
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
            col_kinds[c] = COL_I64_DELTA_TRANSPOSE;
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

    // Assemble self-describing columnar payload.
    let mut payload = Vec::with_capacity(plaintext.len() / 2 + 64);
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

    for c in 0..col_count {
        if let Some(ref vals) = parsed_i64[c] {
            let mut deltas = Vec::with_capacity(row_count);
            let mut prev = 0i64;
            for &v in vals {
                deltas.push(v.wrapping_sub(prev));
                prev = v;
            }
            for lane in 0..8 {
                for &d in &deltas {
                    payload.push(d.to_le_bytes()[lane]);
                }
            }
        } else {
            for &cell in &columns[c] {
                let b = cell.as_bytes();
                payload.extend_from_slice(
                    &u32::try_from(b.len())
                        .map_err(|_| CoreError::Corrupt {
                            reason: "csv-xform: cell length exceeds u32".into(),
                        })?
                        .to_le_bytes(),
                );
                payload.extend_from_slice(b);
            }
        }
    }

    let payload_len = u32::try_from(payload.len()).map_err(|_| CoreError::Corrupt {
        reason: "csv-xform: payload exceeds u32".into(),
    })?;
    let zstd_bytes = super::zstd::compress_at_quality(&payload, zstd_quality)?;
    let mut out = Vec::with_capacity(8 + zstd_bytes.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&zstd_bytes);
    Ok(out)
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

    #[test]
    fn non_csv_and_text_only_csv_fail_fast() {
        assert!(crate::codec::compress(CODEC_CSV_XFORM, &[0xFF, 0xFE, 0x00, 0x01]).is_err());
        let no_ints = "a,b\nfoo,bar\n".repeat(20);
        assert!(crate::codec::compress(CODEC_CSV_XFORM, no_ints.as_bytes()).is_err());
    }
}
