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

        let mut pos = 0usize;
        fn read<'a>(buf: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], CoreError> {
            let end = p.checked_add(n).ok_or_else(|| CoreError::Corrupt {
                reason: "csv-xform: offset overflow".into(),
            })?;
            let slice = buf.get(*p..end).ok_or_else(|| CoreError::Corrupt {
                reason: "csv-xform: truncated payload".into(),
            })?;
            *p = end;
            Ok(slice)
        }

        let flags = read(&payload, &mut pos, 1)?[0];
        let delim = read(&payload, &mut pos, 1)?[0];
        let hlen = u32::from_le_bytes(read(&payload, &mut pos, 4)?.try_into().expect("4")) as usize;
        let header = read(&payload, &mut pos, hlen)?;
        let col_count =
            u16::from_le_bytes(read(&payload, &mut pos, 2)?.try_into().expect("2")) as usize;
        if col_count == 0 || col_count > MAX_COLS {
            return Err(CoreError::Corrupt {
                reason: format!("csv-xform: invalid column count {col_count}"),
            });
        }
        let row_count =
            u32::from_le_bytes(read(&payload, &mut pos, 4)?.try_into().expect("4")) as usize;
        let col_kinds = read(&payload, &mut pos, col_count)?.to_vec();

        let mut cols: Vec<DecodedCol> = Vec::with_capacity(col_count);
        for &kind in &col_kinds {
            match kind {
                COL_I64_DELTA_TRANSPOSE => {
                    let lane_bytes =
                        row_count.checked_mul(8).ok_or_else(|| CoreError::Corrupt {
                            reason: "csv-xform: column byte size overflow".into(),
                        })?;
                    let raw = read(&payload, &mut pos, lane_bytes)?;
                    // De-transpose lane-major into row-major once
                    // (sequential reads, strided writes — 8× fewer
                    // write misses than the per-cell strided reads
                    // this replaces), then each row's 8 bytes are
                    // contiguous.
                    let mut matrix = vec![0u8; lane_bytes];
                    for lane in 0..8 {
                        let src = raw
                            .get(lane * row_count..(lane + 1) * row_count)
                            .ok_or_else(|| CoreError::Corrupt {
                                reason: "csv-xform: truncated lane".into(),
                            })?;
                        for r in 0..row_count {
                            matrix[r * 8 + lane] = src[r];
                        }
                    }
                    let mut vals = Vec::with_capacity(row_count);
                    let mut acc = 0i64;
                    for r in 0..row_count {
                        let b: [u8; 8] =
                            matrix[r * 8..r * 8 + 8].try_into().expect("row is 8 bytes");
                        acc = acc.wrapping_add(i64::from_le_bytes(b));
                        vals.push(acc);
                    }
                    // Render once into a flat buffer; reassembly only
                    // copies slices out of it.
                    let mut rendered = Vec::with_capacity(row_count * 3);
                    let mut offsets = Vec::with_capacity(row_count + 1);
                    offsets.push(0);
                    for &v in &vals {
                        write_i64_ascii(&mut rendered, v);
                        offsets.push(rendered.len());
                    }
                    cols.push(DecodedCol::Ints { rendered, offsets });
                }
                COL_STRING => {
                    let mut data = Vec::with_capacity(row_count * 4);
                    let mut offsets = Vec::with_capacity(row_count + 1);
                    offsets.push(0);
                    for _ in 0..row_count {
                        let slen =
                            u32::from_le_bytes(read(&payload, &mut pos, 4)?.try_into().expect("4"))
                                as usize;
                        data.extend_from_slice(read(&payload, &mut pos, slen)?);
                        offsets.push(data.len());
                    }
                    cols.push(DecodedCol::Strings { data, offsets });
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

        let eol: &[u8] = if flags & FLAG_CRLF != 0 {
            b"\r\n"
        } else {
            b"\n"
        };
        let mut out = Vec::with_capacity(expected_len as usize);
        out.extend_from_slice(header);
        // Row ranges reassemble in parallel: the payload is
        // lane/column-major, so each range reads disjoint contiguous
        // slices and renders into its own buffer; ranges concatenate.
        let workers = rayon::current_num_threads().max(2);
        let rows_per_range = (row_count / (workers * 4)).max(1);
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        {
            let mut r0 = 0usize;
            while r0 < row_count {
                let r1 = (r0 + rows_per_range).min(row_count);
                ranges.push((r0, r1));
                r0 = r1;
            }
        }
        use rayon::prelude::*;
        let rendered: Vec<Vec<u8>> = ranges
            .par_iter()
            .map(|&(r0, r1)| assemble_rows(&cols, r0, r1, eol, delim, col_count))
            .collect::<Result<Vec<_>, _>>()?;
        for piece in rendered {
            out.extend_from_slice(&piece);
        }
        if flags & FLAG_TRAILING_NL != 0 {
            out.extend_from_slice(eol);
        }
        if out.len() != expected_len as usize {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "csv-xform: decoded length {} does not match expected {expected_len}",
                    out.len()
                ),
            });
        }
        Ok(out)
    }
}

/// Render rows `r0..r1` of the decoded columns into a fresh buffer.
/// Each row is prefixed with `eol` and its cells joined with
/// `delim` — exactly what the sequential loop emitted, so ranges
/// concatenate byte-for-byte.
///
/// # Errors
/// Returns [`CoreError::Corrupt`] if a column slice is truncated.
fn assemble_rows(
    cols: &[DecodedCol],
    r0: usize,
    r1: usize,
    eol: &[u8],
    delim: u8,
    col_count: usize,
) -> Result<Vec<u8>, CoreError> {
    let mut piece = Vec::new();
    for r in r0..r1 {
        piece.extend_from_slice(eol);
        for (c, col) in cols.iter().enumerate() {
            if c > 0 {
                piece.push(delim);
            }
            match col {
                DecodedCol::Ints { rendered, offsets } => {
                    piece.extend_from_slice(&rendered[offsets[r]..offsets[r + 1]]);
                }
                DecodedCol::Strings { data, offsets } => {
                    piece.extend_from_slice(&data[offsets[r]..offsets[r + 1]]);
                }
            }
        }
        let _ = col_count;
    }
    Ok(piece)
}

/// A decoded column, in the flat per-row form reassembly consumes.
enum DecodedCol {
    /// Prefix-summed i64 values, pre-rendered to decimal bytes with a
    /// per-row offset table (`rendered[offsets[r]..offsets[r+1]]`) —
    /// reassembly becomes memcpy.
    Ints {
        rendered: Vec<u8>,
        offsets: Vec<usize>,
    },
    /// Flat concatenation of cell bytes with per-row offsets.
    Strings { data: Vec<u8>, offsets: Vec<usize> },
}

/// Append the canonical decimal rendering of `v` (identical to
/// `i64::to_string`) without allocating.
fn write_i64_ascii(out: &mut Vec<u8>, v: i64) {
    let negative = v < 0;
    // u64 magnitude avoids the i64::MIN branch: |i64::MIN| fits u64.
    let mut mag = v.unsigned_abs();
    let mut scratch = [0u8; 20];
    let mut i = scratch.len();
    loop {
        i -= 1;
        scratch[i] = b'0' + (mag % 10) as u8;
        mag /= 10;
        if mag == 0 {
            break;
        }
    }
    if negative {
        i -= 1;
        scratch[i] = b'-';
    }
    out.extend_from_slice(&scratch[i..]);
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
    fn non_csv_and_text_only_csv_fail_fast() {
        assert!(crate::codec::compress(CODEC_CSV_XFORM, &[0xFF, 0xFE, 0x00, 0x01]).is_err());
        let no_ints = "a,b\nfoo,bar\n".repeat(20);
        assert!(crate::codec::compress(CODEC_CSV_XFORM, no_ints.as_bytes()).is_err());
    }
}
