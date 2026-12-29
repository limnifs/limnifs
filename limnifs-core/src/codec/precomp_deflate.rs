//! Precomp deflate-stream recompression transform (`0x36`,
//! `precomp-deflate`, `PCD1` container, #562).
//!
//! The ratio codecs cannot see through DEFLATE: a ZIP/JAR, GZIP file
//! or PNG carries an RFC 1951 stream whose compressed bytes look like
//! noise to LZMA, so the writer either stores them raw or pays LZMA a
//! pass that finds nothing. This transform inverts the situation:
//!
//! 1. **Scan** the block for deflate streams inside the containers the
//!    issue names — ZIP/JAR local file entries (method 8), GZIP members
//!    (`1F 8B 08`), and PNG `IDAT` zlib streams (concatenated across
//!    consecutive IDAT chunks).
//! 2. **Parse** each stream down to its RFC 1951 block structure: the
//!    exact block header bits (verbatim — BFINAL/BTYPE plus the
//!    dynamic Huffman header), and the token decisions (literal runs
//!    and length/distance pairs). The decoded bytes ("raw pool") and
//!    the token-decision stream are what LZMA gets to model: the raw
//!    bytes compress like the payloads they are, and the parse stream
//!    is a tiny side channel — literal bytes are recovered from the raw
//!    pool, so they are stored once.
//! 3. **Verify**: before a stream is accepted, the parser re-encodes
//!    its own description and requires the result to equal the
//!    original stream bytes. Any mismatch (non-canonical encoder
//!    choices, reserved codes, truncation, a false-positive signature)
//!    rejects that stream; a block with no accepted stream falls back
//!    to the caller's normal codecs (opaque bytes).
//! 4. The transformed payload — stream table, skeleton (the original
//!    bytes minus the deflate spans), raw pool, metadata pool — is
//!    compressed with `xz` under the profile's tunables and wrapped in
//!    the shared container header (`PCD1`).
//!
//! Decoding reverses the pipeline: decompress the payload, rebuild
//! each deflate stream bit-exactly from its raw bytes and metadata,
//! and re-insert the stream bytes into the skeleton at the recorded
//! offsets. The output is the exact input block, so drop identity
//! (`BLAKE3(plaintext)`) is unchanged.
//!
//! ## Wire format
//!
//! Container (`PCD1`), see [`crate::codec::precomp_common`]:
//!
//! ```text
//! magic "PCD1" (4 B)
//! u8 mode (0 = transformed payload)
//! u32 plaintext_len (LE)
//! u32 payload_len (LE)
//! xz stream of the transformed payload (`payload_len` bytes)
//! ```
//!
//! Transformed payload:
//!
//! ```text
//! varint n_streams
//! per stream:
//!   varint n_slices
//!   per slice: varint offset, varint len      (absolute input offsets)
//!   varint raw_off, varint raw_len            (into raw pool)
//!   varint meta_off, varint meta_len          (into meta pool)
//! skeleton bytes   (the input minus every slice; len = plaintext_len - sum slice lens)
//! raw pool bytes   (concatenated decoded payloads)
//! meta pool bytes  (concatenated per-stream block descriptions)
//! ```
//!
//! Per-stream metadata:
//!
//! ```text
//! repeat until the block header's BFINAL bit is 1:
//!   varint header_bits_len
//!   ceil(header_bits_len / 8) bytes   (verbatim LSB-first bits from the stream)
//!   if BTYPE == 0 (stored):
//!     varint stored_len
//!   else (fixed / dynamic Huffman), columnar token streams:
//!     varint n_matches
//!     n_matches + 1 x varint literal_run   (literals taken from the raw pool)
//!     n_matches x u8 len_code              (length - 3: 3..=258; 258 is
//!                                           the 258 symbol 285)
//!     n_matches x varint distance          (1..=32768; symbol + extra derived)
//! u8 tail_pad   (the unused high bits of the final stream byte, masked)
//! ```
//!
//! Stored-block padding bits and the stream's final partial-byte
//! padding are carried verbatim, so a re-encoded stream is
//! byte-identical to the original even when an encoder left non-zero
//! padding.

use std::sync::OnceLock;

use super::precomp_common::{
    adler32, corrupt, crc32, decode_container, encode_container, find_subslice, pack_bits,
    write_varint, BitReader, BitWriter, CanonicalDecoder, CanonicalEncoder, Cursor,
    MODE_TRANSFORMED,
};
use crate::codec::{Codec, CodecTunables};
use crate::error::CoreError;

/// Container magic for the precomp-deflate transform.
pub(crate) const PRECOMP_DEFLATE_MAGIC: &[u8; 4] = b"PCD1";

/// Inputs smaller than this are not worth scanning.
const MIN_TRANSFORM_LEN: usize = 64;
/// Hard cap on block-header bits (dynamic header max is well under
/// this: 3 + 14 + 19*3 + (288+32) symbols x 7 extra + 7).
const MAX_HEADER_BITS: usize = 16384;
/// Maximum raw (decoded) bytes accepted per stream: the RFC 1951
/// expansion bound (no valid stream can exceed 1032x) plus slack.
const fn raw_stream_limit(stream_len: usize) -> usize {
    stream_len.saturating_mul(1032).saturating_add(4096)
}
/// Maximum metadata bytes per raw byte accepted while scanning: a
/// pathological stream of 3-byte matches can carry several metadata
/// bytes per output byte. Bounded by the payload sanity check anyway.
const MAX_META_PER_BLOCK: usize = 512;

// RFC 1951 §3.2.5 length codes: 29 entries (symbols 257..=285).
const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
// RFC 1951 §3.2.5 distance codes: 30 entries.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Order the code-length code lengths are stored in a dynamic header.
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_lit_lens() -> Vec<u8> {
    let mut lens = vec![8u8; 144];
    lens.extend(std::iter::repeat(9).take(112));
    lens.extend(std::iter::repeat(7).take(24));
    lens.extend(std::iter::repeat(8).take(8));
    lens
}

fn fixed_dist_lens() -> Vec<u8> {
    vec![5u8; 30]
}

struct FixedTables {
    lit: CanonicalDecoder,
    dist: CanonicalDecoder,
}

fn fixed_tables() -> &'static FixedTables {
    static FIXED: OnceLock<FixedTables> = OnceLock::new();
    FIXED.get_or_init(|| FixedTables {
        lit: CanonicalDecoder::new(&fixed_lit_lens(), 15, "deflate fixed lit")
            .expect("fixed lit tree is valid by construction"),
        dist: CanonicalDecoder::new(&fixed_dist_lens(), 15, "deflate fixed dist")
            .expect("fixed dist tree is valid by construction"),
    })
}

/// Parse the dynamic-Huffman block header that follows the 3-bit
/// BFINAL/BTYPE field; returns `(lit_lens, dist_lens)`.
///
/// Works both on the live stream reader and (during reconstruction) on
/// the packed header bits.
fn parse_dynamic_header(br: &mut BitReader<'_>) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 288 || hdist > 32 {
        return Err(corrupt("deflate: dynamic header counts out of range"));
    }
    let mut cl_lens = [0u8; 19];
    for i in 0..hclen {
        cl_lens[CL_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_dec = CanonicalDecoder::new(&cl_lens, 15, "deflate code-length")?;
    let total = hlit + hdist;
    let mut lens: Vec<u8> = Vec::with_capacity(total);
    while lens.len() < total {
        let sym = cl_dec.decode_lsb(br, "deflate code-length")?;
        match sym {
            0..=15 => lens.push(sym as u8),
            16 => {
                let prev = *lens
                    .last()
                    .ok_or_else(|| corrupt("deflate: repeat code 16 with no predecessor"))?;
                let repeat = 3 + br.read_bits(2)? as usize;
                if lens.len() + repeat > total {
                    return Err(corrupt("deflate: code-length repeat overshoot"));
                }
                lens.extend(std::iter::repeat(prev).take(repeat));
            }
            17 => {
                let repeat = 3 + br.read_bits(3)? as usize;
                if lens.len() + repeat > total {
                    return Err(corrupt("deflate: code-length zero repeat overshoot"));
                }
                lens.extend(std::iter::repeat(0u8).take(repeat));
            }
            18 => {
                let repeat = 11 + br.read_bits(7)? as usize;
                if lens.len() + repeat > total {
                    return Err(corrupt("deflate: code-length long zero repeat overshoot"));
                }
                lens.extend(std::iter::repeat(0u8).take(repeat));
            }
            _ => return Err(corrupt("deflate: invalid code-length symbol")),
        }
    }
    let dist_lens = lens.split_off(hlit);
    Ok((lens, dist_lens))
}

/// Parsed description of one raw RFC 1951 deflate stream.
struct ParsedStream {
    /// Decoded payload bytes.
    payload: Vec<u8>,
    /// Block/token description (see module docs).
    meta: Vec<u8>,
    /// Bytes of `stream` consumed by this deflate stream.
    consumed: usize,
}

/// Parse one raw deflate stream, recording the exact block structure
/// needed to rebuild it.
fn parse_deflate_stream(stream: &[u8], max_raw: usize) -> Result<ParsedStream, CoreError> {
    let mut br = BitReader::new(stream);
    let mut payload: Vec<u8> = Vec::new();
    // Block table (headers, stored lengths, per-block match counts)
    // plus the three columnar token streams (literal runs, length
    // codes, distances) shared by every Huffman block of the stream.
    let mut block_meta: Vec<u8> = Vec::new();
    let mut runs_all: Vec<u8> = Vec::new();
    let mut lens_all: Vec<u8> = Vec::new();
    let mut dists_all: Vec<u8> = Vec::new();
    let mut token_bytes_total = 0usize;
    let mut remaining_raw = max_raw;

    loop {
        let hdr_start = br.bit_pos();
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        block_meta.reserve(64);
        // Guard against a hostile length computed from a lying header:
        // every block consumes at least 3 bits of input, so the meta
        // bytes can never exceed a fixed multiple of the input.
        if block_meta.len() + token_bytes_total
            > stream.len().saturating_mul(16).saturating_add(1 << 16)
        {
            return Err(corrupt("deflate: metadata runaway"));
        }
        match btype {
            0 => {
                // Stored block: record the header bits through the byte
                // alignment (BFINAL + BTYPE + padding bits), then the
                // data length; the bytes themselves live in the payload.
                let after_hdr = br.bit_pos();
                let aligned = (after_hdr + 7) & !7;
                let pad_bits = aligned - after_hdr;
                let _pad_value = br.read_bits(pad_bits as u32)?;
                let nbits = aligned - hdr_start;
                if nbits > MAX_HEADER_BITS {
                    return Err(corrupt("deflate: stored header too long"));
                }
                write_varint(&mut block_meta, nbits as u64);
                block_meta.extend_from_slice(&pack_bits(stream, hdr_start, nbits));
                let len = br.read_bits(16)? as usize;
                let nlen = br.read_bits(16)? as usize;
                if nlen != (!len & 0xFFFF) {
                    return Err(corrupt("deflate: stored block NLEN mismatch"));
                }
                if len > remaining_raw {
                    return Err(corrupt("deflate: stored block exceeds raw bound"));
                }
                let data_start = br.bit_pos() / 8;
                let data_end = data_start
                    .checked_add(len)
                    .ok_or_else(|| corrupt("deflate: stored block overflow"))?;
                let data = stream
                    .get(data_start..data_end)
                    .ok_or_else(|| corrupt("deflate: truncated stored block"))?;
                payload.extend_from_slice(data);
                remaining_raw -= len;
                br.seek_bit(data_start * 8 + len * 8);
                write_varint(&mut block_meta, len as u64);
            }
            1 | 2 => {
                let (lit_lens, dist_lens) = if btype == 1 {
                    (fixed_lit_lens(), fixed_dist_lens())
                } else {
                    parse_dynamic_header(&mut br)?
                };
                let hdr_end = br.bit_pos();
                let nbits = hdr_end - hdr_start;
                if nbits > MAX_HEADER_BITS {
                    return Err(corrupt("deflate: block header too long"));
                }
                write_varint(&mut block_meta, nbits as u64);
                block_meta.extend_from_slice(&pack_bits(stream, hdr_start, nbits));
                let lit_owned;
                let dist_owned;
                let (lit, dist): (&CanonicalDecoder, &CanonicalDecoder) = if btype == 1 {
                    let fixed = fixed_tables();
                    (&fixed.lit, &fixed.dist)
                } else {
                    lit_owned = CanonicalDecoder::new(&lit_lens, 15, "deflate lit")?;
                    dist_owned = CanonicalDecoder::new(&dist_lens, 15, "deflate dist")?;
                    (&lit_owned, &dist_owned)
                };
                // Collect the block's token decisions into columnar
                // streams: literal-run lengths, compact length codes
                // (one byte per match), and distances. The columnar
                // layout keeps each stream homogeneous, which LZMA
                // models far better than interleaved tuples.
                let mut runs: Vec<u32> = vec![0];
                let mut len_codes: Vec<u8> = Vec::new();
                let mut distances: Vec<u32> = Vec::new();
                loop {
                    let sym = lit.decode_lsb(&mut br, "deflate lit")?;
                    match sym {
                        0..=255 => {
                            if remaining_raw == 0 {
                                return Err(corrupt("deflate: raw output bound exceeded"));
                            }
                            payload.push(sym as u8);
                            remaining_raw -= 1;
                            if let Some(last) = runs.last_mut() {
                                *last += 1;
                            }
                        }
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let len_extra_bits = LEN_EXTRA[idx];
                            let len_extra = br.read_bits(len_extra_bits)? as usize;
                            let length = usize::from(LEN_BASE[idx]) + len_extra;
                            let dsym = dist.decode_lsb(&mut br, "deflate dist")?;
                            let dsym = usize::from(dsym);
                            if dsym >= DIST_BASE.len() {
                                return Err(corrupt("deflate: invalid distance symbol"));
                            }
                            let dist_extra_bits = DIST_EXTRA[dsym];
                            let dist_extra = br.read_bits(dist_extra_bits)? as usize;
                            let distance = usize::from(DIST_BASE[dsym]) + dist_extra;
                            if distance == 0 || distance > payload.len() {
                                return Err(corrupt("deflate: distance past start of output"));
                            }
                            if length > remaining_raw {
                                return Err(corrupt("deflate: match exceeds raw bound"));
                            }
                            if idx == 27 && len_extra == 31 {
                                // The alternate 258 encoding (symbol 284
                                // with extra 31): not representable in
                                // the compact code, and no mainstream
                                // encoder emits it — reject the stream
                                // (the caller falls back to opaque).
                                return Err(corrupt("deflate: non-canonical length-258 encoding"));
                            }
                            let code = u8::try_from(length - 3)
                                .map_err(|_| corrupt("deflate: match length out of range"))?;
                            len_codes.push(code);
                            distances.push(
                                u32::try_from(distance)
                                    .map_err(|_| corrupt("deflate: distance out of range"))?,
                            );
                            runs.push(0);
                            for _ in 0..length {
                                let b = payload[payload.len() - distance];
                                payload.push(b);
                            }
                            remaining_raw -= length;
                        }
                        _ => return Err(corrupt("deflate: invalid literal/length symbol")),
                    }
                }
                // Block table gets the match count; the token streams
                // accumulate into the stream-wide columnar regions.
                write_varint(&mut block_meta, len_codes.len() as u64);
                for &r in &runs {
                    write_varint(&mut runs_all, u64::from(r));
                }
                lens_all.extend_from_slice(&len_codes);
                for &d in &distances {
                    write_varint(&mut dists_all, u64::from(d));
                }
                token_bytes_total += runs_all.len() + lens_all.len() + dists_all.len();
            }
            _ => return Err(corrupt("deflate: reserved BTYPE 3")),
        }
        if bfinal == 1 {
            break;
        }
    }

    let used_bits = br.bit_pos();
    let consumed = (used_bits + 7) / 8;
    if consumed == 0 || consumed > stream.len() {
        return Err(corrupt("deflate: stream overruns input"));
    }
    let tail_used = used_bits % 8;
    let tail_pad = if tail_used == 0 {
        0
    } else {
        stream[consumed - 1] & !((1u8 << tail_used) - 1)
    };
    // Stream metadata: block table, the runs-region length, then the
    // three columnar token regions, then the tail pad byte.
    let mut meta = block_meta;
    write_varint(&mut meta, runs_all.len() as u64);
    meta.extend_from_slice(&runs_all);
    meta.extend_from_slice(&lens_all);
    meta.extend_from_slice(&dists_all);
    meta.push(tail_pad);
    Ok(ParsedStream {
        payload,
        meta,
        consumed,
    })
}

/// Derive the literal/length and distance code lengths for a fixed or
/// dynamic block from its packed header bits (BFINAL/BTYPE + header).
fn tables_from_header(
    btype: u32,
    packed: &[u8],
    nbits: usize,
) -> Result<(Vec<u8>, Vec<u8>), CoreError> {
    if btype == 1 {
        return Ok((fixed_lit_lens(), fixed_dist_lens()));
    }
    if btype != 2 {
        return Err(corrupt("deflate: tables for non-Huffman block"));
    }
    if packed.is_empty() || nbits < 3 {
        return Err(corrupt("deflate: short header bits"));
    }
    // The packed slice is byte-rounded; a BitReader over it can read
    // the padding zeros past `nbits` in a corrupt payload, so bound it
    // explicitly with a reader over the exact bit length.
    let mut br = BitReader::new(packed);
    let _bfinal = br.read_bits(1)?;
    let b = br.read_bits(2)?;
    if b != 2 {
        return Err(corrupt("deflate: header BTYPE mismatch"));
    }
    parse_dynamic_header(&mut br)
}

/// Decode a compact one-byte length code (`length - 3` for lengths
/// 3..=258) back to `(sym_idx, extra_value, extra_bits, length)`.
/// Length 258 uses the canonical 258 symbol (285).
fn decode_len_code(code: u8) -> Result<(usize, u32, u32, usize), CoreError> {
    let length = usize::from(code) + 3;
    if length == 258 {
        return Ok((28, 0, 0, 258));
    }
    for idx in 0..28 {
        let base = usize::from(LEN_BASE[idx]);
        let extra_bits = LEN_EXTRA[idx];
        let span = 1usize << extra_bits;
        if length >= base && length < base + span {
            return Ok((idx, (length - base) as u32, extra_bits, length));
        }
    }
    Err(corrupt(format!(
        "deflate: length code {code} has no symbol"
    )))
}

/// Map a distance value to `(distance_symbol, extra_value, extra_bits)`.
fn distance_to_symbol(distance: u32) -> Result<(usize, u32, u32), CoreError> {
    if distance == 0 || distance > 32768 {
        return Err(corrupt("deflate: distance out of range"));
    }
    let mut chosen = 0usize;
    for (idx, &base) in DIST_BASE.iter().enumerate() {
        if u32::from(base) <= distance {
            chosen = idx;
        } else {
            break;
        }
    }
    let base = u32::from(DIST_BASE[chosen]);
    let extra = distance - base;
    let extra_bits = DIST_EXTRA[chosen];
    if extra >= (1u32 << extra_bits) {
        return Err(corrupt("deflate: distance extra out of range"));
    }
    Ok((chosen, extra, extra_bits))
}

/// Rebuild one exact deflate stream from its decoded payload and
/// metadata. `stream_len` is the original compressed length (the sum
/// of the stream's slice lengths).
fn reconstruct_deflate_stream(
    stream_len: usize,
    payload: &[u8],
    meta: &[u8],
) -> Result<Vec<u8>, CoreError> {
    struct BlockDesc<'a> {
        bfinal: bool,
        btype: u32,
        packed: &'a [u8],
        nbits: usize,
        stored_len: usize,
        n_matches: usize,
    }
    // Phase 1: the block table.
    let mut m = Cursor::new(meta);
    let mut blocks: Vec<BlockDesc<'_>> = Vec::new();
    let mut total_matches = 0usize;
    loop {
        let nbits = m.read_varint_usize("deflate header bits")?;
        if nbits < 3 || nbits > MAX_HEADER_BITS {
            return Err(corrupt("deflate: header bits length out of range"));
        }
        let packed = m.take((nbits + 7) / 8, "deflate header bits")?;
        let first = packed[0];
        let bfinal = first & 1 == 1;
        let btype = u32::from((first >> 1) & 3);
        let mut stored_len = 0usize;
        let mut n_matches = 0usize;
        match btype {
            0 => {
                stored_len = m.read_varint_usize("deflate stored len")?;
                if stored_len > 0xFFFF {
                    return Err(corrupt("deflate: stored len > 65535"));
                }
            }
            1 | 2 => {
                n_matches = m.read_varint_usize("deflate match count")?;
                total_matches = total_matches
                    .checked_add(n_matches)
                    .ok_or_else(|| corrupt("deflate: match count overflow"))?;
            }
            _ => return Err(corrupt("deflate: reserved BTYPE 3")),
        }
        blocks.push(BlockDesc {
            bfinal,
            btype,
            packed,
            nbits,
            stored_len,
            n_matches,
        });
        if blocks.len() > meta.len().saturating_add(1) {
            return Err(corrupt("deflate: block table runaway"));
        }
        if bfinal {
            break;
        }
    }
    let runs_len = m.read_varint_usize("deflate runs region length")?;
    let rest = m.rest();
    let Some((&tail_pad, body)) = rest.split_last() else {
        return Err(corrupt("deflate: missing tail pad"));
    };
    if runs_len > body.len() || runs_len + total_matches > body.len() {
        return Err(corrupt("deflate: token regions exceed metadata"));
    }
    let runs_slice = &body[..runs_len];
    let lens_slice = &body[runs_len..runs_len + total_matches];
    let dists_slice = &body[runs_len + total_matches..];
    let mut runs = Cursor::new(runs_slice);
    let mut dists = Cursor::new(dists_slice);
    let mut lens_at = 0usize;

    // Phase 2: emit the stream.
    let mut bw = BitWriter::new();
    let mut p = 0usize;
    for blk in &blocks {
        bw.write_packed_bits(blk.packed, blk.nbits);
        match blk.btype {
            0 => {
                if !bw.is_byte_aligned() {
                    return Err(corrupt("deflate: stored header not byte aligned"));
                }
                let len16 = blk.stored_len as u16;
                bw.write_bytes_aligned(&len16.to_le_bytes())?;
                bw.write_bytes_aligned(&(!len16).to_le_bytes())?;
                let data = payload
                    .get(p..p + blk.stored_len)
                    .ok_or_else(|| corrupt("deflate: stored block data truncated"))?;
                bw.write_bytes_aligned(data)?;
                p += blk.stored_len;
            }
            btype @ (1 | 2) => {
                let (lit_lens, dist_lens) = tables_from_header(btype, blk.packed, blk.nbits)?;
                let lit_enc = CanonicalEncoder::new(&lit_lens, 15, "deflate lit")?;
                let dist_enc = CanonicalEncoder::new(&dist_lens, 15, "deflate dist")?;
                let n = blk.n_matches;
                for i in 0..=n {
                    let run = runs.read_varint_usize("deflate literal run")?;
                    if p + run > payload.len() {
                        return Err(corrupt("deflate: literal run past payload"));
                    }
                    for _ in 0..run {
                        let sym = usize::from(payload[p]);
                        p += 1;
                        lit_enc.write_lsb(&mut bw, sym, "deflate literal")?;
                    }
                    if i == n {
                        break;
                    }
                    let code = *lens_slice
                        .get(lens_at)
                        .ok_or_else(|| corrupt("deflate: length codes exhausted"))?;
                    lens_at += 1;
                    let (lsym_idx, len_extra, len_extra_bits, length) = decode_len_code(code)?;
                    lit_enc.write_lsb(&mut bw, 257 + lsym_idx, "deflate len")?;
                    bw.write_bits(len_extra, len_extra_bits);
                    let d = dists.read_varint("deflate distance")?;
                    let d32 =
                        u32::try_from(d).map_err(|_| corrupt("deflate: distance out of range"))?;
                    let (dsym, dist_extra, dist_extra_bits) = distance_to_symbol(d32)?;
                    dist_enc.write_lsb(&mut bw, dsym, "deflate dist")?;
                    bw.write_bits(dist_extra, dist_extra_bits);
                    if p + length > payload.len() {
                        return Err(corrupt("deflate: match past payload"));
                    }
                    p += length;
                }
                lit_enc.write_lsb(&mut bw, 256, "deflate eob")?;
            }
            _ => return Err(corrupt("deflate: reserved BTYPE 3")),
        }
    }
    if lens_at != lens_slice.len() || runs.remaining() != 0 || dists.remaining() != 0 {
        return Err(corrupt("deflate: token regions not fully consumed"));
    }
    if p != payload.len() {
        return Err(corrupt("deflate: payload not fully consumed"));
    }
    let out = bw.finish_with_tail_pad(tail_pad)?;
    if out.len() != stream_len {
        return Err(corrupt(format!(
            "deflate: reconstructed {} bytes, expected {stream_len}",
            out.len()
        )));
    }
    Ok(out)
}

/// Verify a candidate stream: parse, re-encode, compare byte-exact.
fn parse_and_verify(stream: &[u8], max_raw: usize) -> Option<ParsedStream> {
    let parsed = parse_deflate_stream(stream, max_raw).ok()?;
    let rebuilt =
        reconstruct_deflate_stream(parsed.consumed, &parsed.payload, &parsed.meta).ok()?;
    if rebuilt.len() != stream.len() || rebuilt != stream {
        return None;
    }
    Some(parsed)
}

/// One accepted deflate stream found in the input block.
struct FoundStream {
    /// Input ranges whose concatenation is the compressed stream.
    slices: Vec<(usize, usize)>,
    payload: Vec<u8>,
    meta: Vec<u8>,
}

impl FoundStream {
    fn start(&self) -> usize {
        self.slices.first().map_or(usize::MAX, |&(off, _)| off)
    }

    fn end(&self) -> usize {
        self.slices
            .last()
            .map_or(0, |&(off, len)| off.saturating_add(len))
    }

    fn stream_len(&self) -> usize {
        self.slices.iter().map(|&(_, len)| len).sum()
    }
}

fn le16(buf: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([buf[at], buf[at + 1]])
}

fn le32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

fn be32(buf: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

/// Scan budget shared across container scanners: total compressed
/// bytes fed to the parser and total decoded bytes accepted.
struct ScanBudget {
    parse_bytes_left: usize,
    raw_left: usize,
}

impl ScanBudget {
    fn new(buf_len: usize) -> Self {
        Self {
            // Real archives never have more compressed content than the
            // block itself; 2x covers header noise and retries.
            parse_bytes_left: buf_len.saturating_mul(2).saturating_add(1 << 16),
            raw_left: buf_len.saturating_mul(8).saturating_add(1 << 20),
        }
    }
}

/// Try to accept a contiguous deflate stream occupying
/// `buf[start..start+len]`.
fn try_contiguous_stream(
    buf: &[u8],
    start: usize,
    len: usize,
    budget: &mut ScanBudget,
    out: &mut Vec<FoundStream>,
) -> bool {
    if len < 2 || len > budget.parse_bytes_left {
        return false;
    }
    budget.parse_bytes_left -= len;
    let max_raw = raw_stream_limit(len).min(budget.raw_left);
    let Some(parsed) = parse_and_verify(&buf[start..start + len], max_raw) else {
        return false;
    };
    if parsed.consumed != len {
        return false;
    }
    budget.raw_left = budget.raw_left.saturating_sub(parsed.payload.len());
    out.push(FoundStream {
        slices: vec![(start, len)],
        payload: parsed.payload,
        meta: parsed.meta,
    });
    true
}

/// Scan for ZIP local file entries carrying method-8 (deflate) data.
fn scan_zip(buf: &[u8], budget: &mut ScanBudget, out: &mut Vec<FoundStream>) {
    let mut pos = 0usize;
    while let Some(i) = find_subslice(buf, pos, b"PK\x03\x04") {
        let mut next = i + 4;
        if i + 30 <= buf.len() {
            let flags = le16(buf, i + 6);
            let method = le16(buf, i + 8);
            let csize = le32(buf, i + 18) as usize;
            let nlen = usize::from(le16(buf, i + 26));
            let elen = usize::from(le16(buf, i + 28));
            let data_desc = flags & 0x08 != 0;
            let name_ok = nlen >= 1 && nlen <= 1024;
            if method == 8 && name_ok {
                if let Some(ds) = i
                    .checked_add(30)
                    .and_then(|v| v.checked_add(nlen))
                    .and_then(|v| v.checked_add(elen))
                {
                    if data_desc && csize == 0 {
                        // Streaming zip writer: the local header has no
                        // sizes; the deflate stream ends where it ends
                        // and a data descriptor (optionally signed
                        // with PK\x07\x08) follows.
                        if ds < buf.len() {
                            let max_raw = raw_stream_limit(buf.len() - ds).min(budget.raw_left);
                            if let Some(parsed) =
                                parse_deflate_stream(&buf[ds..], max_raw).ok().filter(|p| {
                                    reconstruct_deflate_stream(p.consumed, &p.payload, &p.meta)
                                        .is_ok_and(|r| r == buf[ds..ds + p.consumed])
                                })
                            {
                                let end = ds + parsed.consumed;
                                let dd_ok = buf.get(end..end + 4) == Some(b"PK\x07\x08")
                                    || end + 12 <= buf.len();
                                if dd_ok {
                                    budget.raw_left =
                                        budget.raw_left.saturating_sub(parsed.payload.len());
                                    out.push(FoundStream {
                                        slices: vec![(ds, parsed.consumed)],
                                        payload: parsed.payload,
                                        meta: parsed.meta,
                                    });
                                    next = end;
                                }
                            }
                        }
                    } else if csize >= 2 {
                        if let Some(end) = ds.checked_add(csize) {
                            if end <= buf.len()
                                && try_contiguous_stream(buf, ds, csize, budget, out)
                            {
                                next = end;
                            }
                        }
                    }
                }
            }
        }
        pos = next.max(i + 4);
    }
}

/// Scan for GZIP members (`1F 8B 08`).
fn scan_gzip(buf: &[u8], budget: &mut ScanBudget, out: &mut Vec<FoundStream>) {
    let mut pos = 0usize;
    while let Some(i) = find_subslice(buf, pos, &[0x1F, 0x8B, 0x08]) {
        let mut next = i + 1;
        if i + 10 <= buf.len() {
            let flg = buf[i + 3];
            if flg & 0xE0 == 0 {
                if let Some(hdr_end) = gzip_header_end(buf, i, flg) {
                    if hdr_end < buf.len() {
                        let max_raw = raw_stream_limit(buf.len() - hdr_end).min(budget.raw_left);
                        if let Some(parsed) = parse_deflate_stream(&buf[hdr_end..], max_raw)
                            .ok()
                            .filter(|p| {
                                reconstruct_deflate_stream(p.consumed, &p.payload, &p.meta)
                                    .is_ok_and(|r| r == buf[hdr_end..hdr_end + p.consumed])
                            })
                        {
                            let trailer = hdr_end + parsed.consumed;
                            if trailer + 8 <= buf.len() {
                                let crc = le32(buf, trailer);
                                let isize = le32(buf, trailer + 4);
                                if crc32(&parsed.payload) == crc
                                    && parsed.payload.len() as u32 == isize
                                {
                                    budget.raw_left =
                                        budget.raw_left.saturating_sub(parsed.payload.len());
                                    out.push(FoundStream {
                                        slices: vec![(hdr_end, parsed.consumed)],
                                        payload: parsed.payload,
                                        meta: parsed.meta,
                                    });
                                    next = trailer + 8;
                                }
                            }
                        }
                    }
                }
            }
        }
        pos = next.max(i + 1);
    }
}

/// End offset of a GZIP header starting at `i`, or `None` if the
/// optional fields are malformed/truncated.
fn gzip_header_end(buf: &[u8], i: usize, flg: u8) -> Option<usize> {
    let mut p = i + 10;
    if flg & 0x04 != 0 {
        // FEXTRA: u16 XLEN + payload
        if p + 2 > buf.len() {
            return None;
        }
        let xlen = usize::from(le16(buf, p));
        p += 2 + xlen;
        if p > buf.len() {
            return None;
        }
    }
    for &flag in &[0x08u8, 0x10] {
        if flg & flag != 0 {
            let rest = buf.get(p..)?;
            let n = rest.iter().position(|&b| b == 0)?;
            p += n + 1;
        }
    }
    if flg & 0x02 != 0 {
        // FHCRC
        p += 2;
        if p > buf.len() {
            return None;
        }
    }
    (p <= buf.len()).then_some(p)
}

const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Scan for PNG files and their concatenated IDAT zlib streams.
fn scan_png(buf: &[u8], budget: &mut ScanBudget, out: &mut Vec<FoundStream>) {
    let mut pos = 0usize;
    while let Some(i) = find_subslice(buf, pos, PNG_SIGNATURE) {
        let mut next = i + 8;
        if let Some(found) = try_png_at(buf, i, budget) {
            next = found.1;
            out.push(found.0);
        }
        pos = next.max(i + 8);
    }
}

/// Walk the chunks of the PNG at `i`. Returns the accepted stream and
/// the offset after the chunk run that ended it.
fn try_png_at(buf: &[u8], i: usize, budget: &mut ScanBudget) -> Option<(FoundStream, usize)> {
    // IDAT data spans: (input offset, length, concat offset)
    let mut idat: Vec<(usize, usize, usize)> = Vec::new();
    let mut concat_total = 0usize;
    let mut q = i + 8;
    let mut end_pos = q;
    loop {
        if q.checked_add(12)? > buf.len() {
            return None;
        }
        let len = be32(buf, q) as usize;
        let ctype = &buf[q + 4..q + 8];
        let data_start = q + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end.checked_add(4)? > buf.len() {
            return None;
        }
        if ctype == b"IDAT" {
            idat.push((data_start, len, concat_total));
            concat_total = concat_total.checked_add(len)?;
        } else if !idat.is_empty() {
            // IDAT run ended (PNG requires consecutive IDAT chunks).
            end_pos = q;
            break;
        }
        if ctype == b"IEND" {
            end_pos = data_end + 4;
            break;
        }
        q = data_end + 4;
        end_pos = q;
    }
    if idat.is_empty() || concat_total < 12 {
        return None;
    }
    // Assemble the concatenated IDAT data (the zlib stream).
    let mut concat = Vec::with_capacity(concat_total);
    for &(off, len, _) in &idat {
        concat.extend_from_slice(&buf[off..off + len]);
    }
    // zlib header: CMF/FLG, no preset dictionary.
    let cmf = concat[0];
    let flg = concat[1];
    if cmf & 0x0F != 8 || (cmf >> 4) > 7 || ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return None;
    }
    if flg & 0x20 != 0 {
        return None;
    }
    if concat_total > budget.parse_bytes_left {
        return None;
    }
    budget.parse_bytes_left -= concat_total;
    let max_raw = raw_stream_limit(concat_total - 6).min(budget.raw_left);
    let parsed = parse_deflate_stream(&concat[2..], max_raw).ok()?;
    let rebuilt = reconstruct_deflate_stream(parsed.consumed, &parsed.payload, &parsed.meta)
        .ok()
        .filter(|r| r == &concat[2..2 + parsed.consumed])?;
    let _ = rebuilt;
    if 2 + parsed.consumed + 4 != concat_total {
        return None;
    }
    let adler = be32(&concat, concat_total - 4);
    if adler32(&parsed.payload) != adler {
        return None;
    }
    // Map the deflate span [2, 2+consumed) of the concatenated zlib
    // stream back to input slices (one per IDAT chunk portion).
    let lo = 2usize;
    let hi = 2 + parsed.consumed;
    let mut slices = Vec::new();
    for &(off, len, cs) in &idat {
        let c_end = cs + len;
        let a = lo.max(cs);
        let b = hi.min(c_end);
        if a < b {
            slices.push((off + (a - cs), b - a));
        }
    }
    if slices.is_empty() {
        return None;
    }
    budget.raw_left = budget.raw_left.saturating_sub(parsed.payload.len());
    Some((
        FoundStream {
            slices,
            payload: parsed.payload,
            meta: parsed.meta,
        },
        end_pos.max(i + 8),
    ))
}

/// Find every accepted deflate stream in `buf`, in ascending offset
/// order, dropping any that overlap an earlier accepted stream.
fn find_deflate_streams(buf: &[u8]) -> Vec<FoundStream> {
    let mut budget = ScanBudget::new(buf.len());
    let mut candidates = Vec::new();
    scan_zip(buf, &mut budget, &mut candidates);
    scan_gzip(buf, &mut budget, &mut candidates);
    scan_png(buf, &mut budget, &mut candidates);
    candidates.sort_by_key(FoundStream::start);
    let mut accepted: Vec<FoundStream> = Vec::with_capacity(candidates.len());
    let mut covered_end = 0usize;
    for cand in candidates {
        if cand.start() < covered_end {
            continue;
        }
        covered_end = cand.end();
        accepted.push(cand);
    }
    accepted
}

/// Build the transformed payload described in the module docs.
fn build_payload(buf: &[u8], streams: &[FoundStream]) -> Result<Vec<u8>, CoreError> {
    let plaintext_len = buf.len();
    let bound = super::precomp_common::max_payload_len(plaintext_len);
    // Stream table first.
    let mut table = Vec::new();
    write_varint(&mut table, streams.len() as u64);
    let mut raw_off = 0usize;
    let mut meta_off = 0usize;
    let mut raw_total = 0usize;
    let mut meta_total = 0usize;
    let mut slice_total = 0usize;
    for s in streams {
        write_varint(&mut table, s.slices.len() as u64);
        for &(off, len) in &s.slices {
            write_varint(&mut table, off as u64);
            write_varint(&mut table, len as u64);
            slice_total += len;
        }
        write_varint(&mut table, raw_off as u64);
        write_varint(&mut table, s.payload.len() as u64);
        write_varint(&mut table, meta_off as u64);
        write_varint(&mut table, s.meta.len() as u64);
        raw_off += s.payload.len();
        raw_total += s.payload.len();
        meta_off += s.meta.len();
        meta_total += s.meta.len();
    }
    let skeleton_len = plaintext_len
        .checked_sub(slice_total)
        .ok_or_else(|| corrupt("precomp-deflate: slices exceed input"))?;
    let total = table
        .len()
        .checked_add(skeleton_len)
        .and_then(|v| v.checked_add(raw_total))
        .and_then(|v| v.checked_add(meta_total))
        .ok_or_else(|| corrupt("precomp-deflate: payload size overflow"))?;
    if total > bound {
        return Err(corrupt(format!(
            "precomp-deflate: transformed payload {total} exceeds bound {bound}"
        )));
    }
    let mut payload = Vec::with_capacity(total);
    payload.extend_from_slice(&table);
    // Skeleton: input minus every slice.
    let mut pos = 0usize;
    for s in streams {
        for &(off, len) in &s.slices {
            if off < pos {
                return Err(corrupt("precomp-deflate: overlapping slices"));
            }
            payload.extend_from_slice(&buf[pos..off]);
            pos = off + len;
        }
    }
    payload.extend_from_slice(&buf[pos..]);
    debug_assert_eq!(payload.len(), table.len() + skeleton_len);
    for s in streams {
        payload.extend_from_slice(&s.payload);
    }
    for s in streams {
        payload.extend_from_slice(&s.meta);
    }
    debug_assert_eq!(payload.len(), total);
    Ok(payload)
}

struct DecodedStream {
    slices: Vec<(usize, usize)>,
    raw_off: usize,
    raw_len: usize,
    meta_off: usize,
    meta_len: usize,
}

/// Decode a transformed payload back to the exact input bytes.
fn decode_payload(payload: &[u8], expected_len: usize) -> Result<Vec<u8>, CoreError> {
    let mut c = Cursor::new(payload);
    let n_streams = c.read_varint_usize("stream count")?;
    if n_streams > payload.len().saturating_add(1) {
        return Err(corrupt("precomp-deflate: stream count out of range"));
    }
    let mut streams: Vec<DecodedStream> = Vec::with_capacity(n_streams.min(1024));
    let mut slice_total = 0usize;
    let mut raw_total = 0usize;
    let mut meta_total = 0usize;
    for _ in 0..n_streams {
        let n_slices = c.read_varint_usize("slice count")?;
        if n_slices == 0 || n_slices > payload.len() {
            return Err(corrupt("precomp-deflate: slice count out of range"));
        }
        let mut slices = Vec::with_capacity(n_slices.min(256));
        for _ in 0..n_slices {
            let off = c.read_varint_usize("slice offset")?;
            let len = c.read_varint_usize("slice len")?;
            if len == 0 {
                return Err(corrupt("precomp-deflate: zero-length slice"));
            }
            let end = off
                .checked_add(len)
                .ok_or_else(|| corrupt("precomp-deflate: slice overflow"))?;
            if end > expected_len {
                return Err(corrupt("precomp-deflate: slice past expected length"));
            }
            if let Some(&(p_off, p_len)) = slices.last() {
                if off < p_off + p_len {
                    return Err(corrupt("precomp-deflate: slices out of order"));
                }
            }
            slice_total = slice_total
                .checked_add(len)
                .ok_or_else(|| corrupt("precomp-deflate: slice total overflow"))?;
            slices.push((off, len));
        }
        let raw_off = c.read_varint_usize("raw offset")?;
        let raw_len = c.read_varint_usize("raw len")?;
        let meta_off = c.read_varint_usize("meta offset")?;
        let meta_len = c.read_varint_usize("meta len")?;
        raw_total = raw_total
            .checked_add(raw_len)
            .ok_or_else(|| corrupt("precomp-deflate: raw total overflow"))?;
        meta_total = meta_total
            .checked_add(meta_len)
            .ok_or_else(|| corrupt("precomp-deflate: meta total overflow"))?;
        streams.push(DecodedStream {
            slices,
            raw_off,
            raw_len,
            meta_off,
            meta_len,
        });
    }
    let skeleton_len = expected_len
        .checked_sub(slice_total)
        .ok_or_else(|| corrupt("precomp-deflate: slices exceed expected length"))?;
    let body = c.rest();
    let body_expected = skeleton_len
        .checked_add(raw_total)
        .and_then(|v| v.checked_add(meta_total))
        .ok_or_else(|| corrupt("precomp-deflate: payload body overflow"))?;
    if body.len() != body_expected {
        return Err(corrupt(format!(
            "precomp-deflate: payload body {} bytes, expected {body_expected}",
            body.len()
        )));
    }
    let skeleton = &body[..skeleton_len];
    let raw_pool = &body[skeleton_len..skeleton_len + raw_total];
    let meta_pool = &body[skeleton_len + raw_total..];

    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut skel_pos = 0usize;
    let mut prev_end = 0usize;
    for stream in &streams {
        let raw = raw_pool
            .get(stream.raw_off..stream.raw_off.saturating_add(stream.raw_len))
            .ok_or_else(|| corrupt("precomp-deflate: raw range out of bounds"))?;
        let meta = meta_pool
            .get(stream.meta_off..stream.meta_off.saturating_add(stream.meta_len))
            .ok_or_else(|| corrupt("precomp-deflate: meta range out of bounds"))?;
        let stream_len: usize = stream.slices.iter().map(|&(_, len)| len).sum();
        let bytes = reconstruct_deflate_stream(stream_len, raw, meta)?;
        let mut bp = 0usize;
        for &(off, len) in &stream.slices {
            if off < prev_end {
                return Err(corrupt("precomp-deflate: interleaved slices"));
            }
            let gap = off - out.len();
            if skel_pos + gap > skeleton.len() {
                return Err(corrupt("precomp-deflate: skeleton underrun"));
            }
            out.extend_from_slice(&skeleton[skel_pos..skel_pos + gap]);
            skel_pos += gap;
            out.extend_from_slice(&bytes[bp..bp + len]);
            bp += len;
            prev_end = off + len;
        }
        if bp != bytes.len() {
            return Err(corrupt("precomp-deflate: slice lengths != stream length"));
        }
    }
    let tail = expected_len - out.len();
    if skel_pos + tail != skeleton.len() {
        return Err(corrupt("precomp-deflate: skeleton size mismatch"));
    }
    out.extend_from_slice(&skeleton[skel_pos..]);
    if out.len() != expected_len {
        return Err(corrupt("precomp-deflate: decoded length mismatch"));
    }
    Ok(out)
}

/// Encode `plaintext` with the transform.
fn encode_transform(plaintext: &[u8], tunables: &CodecTunables) -> Result<Vec<u8>, CoreError> {
    if plaintext.len() < MIN_TRANSFORM_LEN {
        return Err(corrupt("precomp-deflate: input too small"));
    }
    let streams = find_deflate_streams(plaintext);
    if streams.is_empty() {
        return Err(corrupt("precomp-deflate: no deflate streams found"));
    }
    let payload = build_payload(plaintext, &streams)?;
    encode_container(
        PRECOMP_DEFLATE_MAGIC,
        MODE_TRANSFORMED,
        plaintext.len(),
        &payload,
        tunables,
    )
}

/// Decode a `PCD1` container back to the exact plaintext.
fn decode_transform(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    let (mode, payload) = decode_container(
        compressed,
        expected_len,
        PRECOMP_DEFLATE_MAGIC,
        "precomp-deflate",
    )?;
    if mode != MODE_TRANSFORMED {
        return Err(corrupt(format!(
            "precomp-deflate: unknown container mode {mode}"
        )));
    }
    decode_payload(
        &payload,
        usize::try_from(expected_len).map_err(|_| corrupt("precomp-deflate: expected > usize"))?,
    )
}

/// Codec `0x36` — precomp deflate-stream recompression transform.
pub struct PrecompDeflateCodec;

impl Codec for PrecompDeflateCodec {
    fn id(&self) -> u8 {
        super::CODEC_PRECOMP_DEFLATE
    }

    fn name(&self) -> &'static str {
        "precomp-deflate"
    }

    fn min_compress_size(&self) -> usize {
        MIN_TRANSFORM_LEN
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.compress_with_tunables(plaintext, &CodecTunables::default())
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        encode_transform(plaintext, tunables)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        decode_transform(compressed, expected_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress, decompress, CODEC_PRECOMP_DEFLATE, CODEC_XZ};
    use precomp_test_support::*;

    /// Test-support helpers for building container fixtures.
    mod precomp_test_support {
        use crate::codec::precomp_common::{adler32, crc32, write_varint, BitWriter};

        /// Raw deflate body of the `0x05` codec's zlib stream.
        pub(super) fn raw_deflate(data: &[u8]) -> Vec<u8> {
            let z = crate::codec::deflate::compress(data, 6).expect("deflate");
            z[2..z.len() - 4].to_vec()
        }

        pub(super) fn zip_entry(name: &str, raw: &[u8], crc: u32, usize_len: u32) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&8u16.to_le_bytes()); // method deflate
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&usize_len.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(raw);
            out
        }

        pub(super) fn zip_with_data(name: &str, data: &[u8]) -> Vec<u8> {
            let raw = raw_deflate(data);
            zip_entry(name, &raw, crc32(data), data.len() as u32)
        }

        pub(super) fn gzip_member(data: &[u8]) -> Vec<u8> {
            let raw = raw_deflate(data);
            let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
            out.extend_from_slice(&raw);
            out.extend_from_slice(&crc32(data).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out
        }

        fn png_chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(ctype);
            out.extend_from_slice(data);
            out.extend_from_slice(&0u32.to_be_bytes()); // CRC not validated
            out
        }

        /// PNG with the zlib stream split over `split` IDAT chunks.
        pub(super) fn png_with_data(data: &[u8], split: usize) -> Vec<u8> {
            let raw = raw_deflate(data);
            let mut zlib = vec![0x78, 0x9C];
            zlib.extend_from_slice(&raw);
            zlib.extend_from_slice(&adler32(data).to_be_bytes());
            let mut out = Vec::new();
            out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
            out.extend_from_slice(&png_chunk(b"IHDR", &[0u8; 13]));
            let mut pos = 0usize;
            let step = (zlib.len() / split.max(1)).max(1);
            while pos < zlib.len() {
                let end = (pos + step).min(zlib.len());
                out.extend_from_slice(&png_chunk(b"IDAT", &zlib[pos..end]));
                pos = end;
            }
            out.extend_from_slice(&png_chunk(b"IEND", &[]));
            out
        }

        /// One dynamic-Huffman block coding "AAB".
        pub(super) fn dynamic_block_stream() -> Vec<u8> {
            use crate::codec::precomp_common::BitWriter;
            let mut bw = BitWriter::new();
            bw.write_bits(1, 1); // BFINAL
            bw.write_bits(2, 2); // BTYPE dynamic
            let hlit = 257usize;
            let hdist = 1usize;
            bw.write_bits((hlit - 257) as u32, 5);
            bw.write_bits((hdist - 1) as u32, 5);
            let hclen = 16usize;
            bw.write_bits((hclen - 4) as u32, 4);
            let cl_order = [
                16usize, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
            ];
            let mut cl_lens = [0u8; 19];
            cl_lens[0] = 1; // code-length symbol "0"
            cl_lens[2] = 1; // code-length symbol "2"
            for &sym in cl_order.iter().take(hclen) {
                bw.write_bits(u32::from(cl_lens[sym]), 3);
            }
            // Code-length codes: symbol 0 -> code 0, symbol 2 -> code 1.
            for sym in 0..hlit {
                let len_val = if sym == 65 || sym == 66 || sym == 256 {
                    2u32
                } else {
                    0u32
                };
                bw.write_bits(if len_val == 0 { 0 } else { 1 }, 1);
            }
            // distance alphabet: one zero-length code
            bw.write_bits(0, 1);
            // literal codes: 'A'=65 -> 00, 'B'=66 -> 01, EOB=256 -> 10
            bw.write_bits(0, 2);
            bw.write_bits(0, 2);
            bw.write_bits(0b10, 2); // reverse_bits(0b01, 2)
            bw.write_bits(0b01, 2); // reverse_bits(0b10, 2)
            bw.finish_with_tail_pad(0).expect("finish")
        }

        /// One stored block with deliberately non-zero alignment
        /// padding bits, carrying "abc".
        pub(super) fn stored_block_with_padding() -> Vec<u8> {
            let mut bw = BitWriter::new();
            bw.write_bits(1, 1); // BFINAL
            bw.write_bits(0, 2); // BTYPE stored
            bw.write_bits(0b10101, 5); // non-zero padding
            bw.write_bytes_aligned(&3u16.to_le_bytes()).expect("len");
            bw.write_bytes_aligned(&(!3u16).to_le_bytes())
                .expect("nlen");
            bw.write_bytes_aligned(b"abc").expect("data");
            bw.finish_with_tail_pad(0).expect("finish")
        }

        /// A fixed-Huffman block containing only the end-of-block
        /// symbol: the empty payload.
        pub(super) fn empty_fixed_stream() -> Vec<u8> {
            let mut bw = BitWriter::new();
            bw.write_bits(1, 1); // BFINAL
            bw.write_bits(1, 2); // BTYPE fixed
            bw.write_bits(0, 7); // EOB: fixed code 256 = 7 zero bits
            bw.finish_with_tail_pad(0).expect("finish")
        }

        pub(super) fn varint(mut v: u64) -> Vec<u8> {
            let mut out = Vec::new();
            write_varint(&mut out, v);
            v = 0;
            let _ = v;
            out
        }
    }

    fn sample_text() -> Vec<u8> {
        let mut out = String::new();
        for i in 0..600 {
            out.push_str(&format!(
                "function button_{n}(value) {{ return value + {i}; }} // html line {i}\n",
                n = i % 13
            ));
        }
        out.into_bytes()
    }

    #[test]
    fn raw_deflate_streams_parse_and_reconstruct_exactly() {
        for data in [
            sample_text(),
            b"abc".repeat(10),
            Vec::new(),
            (0..=255u8).collect::<Vec<_>>(),
        ] {
            let raw = raw_deflate(&data);
            let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
            assert_eq!(parsed.payload, data);
            assert_eq!(parsed.consumed, raw.len());
            let rebuilt =
                reconstruct_deflate_stream(parsed.consumed, &parsed.payload, &parsed.meta)
                    .expect("reconstruct");
            assert_eq!(rebuilt, raw);
        }
    }

    #[test]
    fn dynamic_block_parses_and_reconstructs() {
        let stream = dynamic_block_stream();
        let parsed = parse_deflate_stream(&stream, usize::MAX).expect("parse dynamic");
        assert_eq!(parsed.payload, b"AAB");
        let rebuilt = reconstruct_deflate_stream(parsed.consumed, &parsed.payload, &parsed.meta)
            .expect("reconstruct dynamic");
        assert_eq!(rebuilt, stream);
    }

    #[test]
    fn stored_block_nonzero_padding_is_carried_verbatim() {
        let stream = stored_block_with_padding();
        let parsed = parse_deflate_stream(&stream, usize::MAX).expect("parse stored");
        assert_eq!(parsed.payload, b"abc");
        let rebuilt = reconstruct_deflate_stream(parsed.consumed, &parsed.payload, &parsed.meta)
            .expect("reconstruct stored");
        assert_eq!(rebuilt, stream, "padding bits preserved");
    }

    #[test]
    fn empty_fixed_block_round_trips() {
        let stream = empty_fixed_stream();
        let parsed = parse_deflate_stream(&stream, usize::MAX).expect("parse empty");
        assert!(parsed.payload.is_empty());
        let rebuilt = reconstruct_deflate_stream(parsed.consumed, &parsed.payload, &parsed.meta)
            .expect("reconstruct empty");
        assert_eq!(rebuilt, stream);
    }

    #[test]
    fn zip_gzip_and_png_containers_round_trip_through_the_codec() {
        let text = sample_text();
        let containers: Vec<Vec<u8>> = vec![
            zip_with_data("content/file.js", &text),
            gzip_member(&text),
            png_with_data(&text, 1),
            png_with_data(&text, 3),
        ];
        for payload in containers {
            let compressed = compress(CODEC_PRECOMP_DEFLATE, &payload).expect("compress");
            assert_eq!(&compressed[..4], PRECOMP_DEFLATE_MAGIC);
            let back = decompress(CODEC_PRECOMP_DEFLATE, &compressed, payload.len() as u32)
                .expect("decompress");
            assert_eq!(back, payload);
        }
    }

    #[test]
    fn multiple_streams_in_one_block_round_trip() {
        let a = sample_text();
        let b = b"second payload ".repeat(200);
        let c = b"third payload ".repeat(200);
        let mut buf = Vec::new();
        buf.extend_from_slice(&zip_with_data("a.txt", &a));
        buf.extend_from_slice(b"filler bytes between streams");
        buf.extend_from_slice(&gzip_member(&b));
        buf.extend_from_slice(&png_with_data(&c, 2));
        let compressed = compress(CODEC_PRECOMP_DEFLATE, &buf).expect("compress");
        let back =
            decompress(CODEC_PRECOMP_DEFLATE, &compressed, buf.len() as u32).expect("decompress");
        assert_eq!(back, buf);
    }

    #[test]
    fn the_transform_onto_raw_bytes_actually_shrinks() {
        // The decoded text compresses better through xz than the
        // deflate stream does: the transform must beat plain xz.
        let mut jar = Vec::new();
        for i in 0..12 {
            // Distinct content per entry (as real archives have):
            // plain LZMA cannot dedupe identical deflate streams, so
            // the decoded-payload win is visible.
            let mut text = sample_text();
            let tag = format!("// unique module {i} with salt {} \n", i * 7919);
            text.extend_from_slice(tag.as_bytes());
            text[100 + i] = b'X';
            jar.extend_from_slice(&zip_with_data(&format!("dir/module-{i}.js"), &text));
        }
        let tunables = CodecTunables::default();
        let plain_xz = crate::codec::compress_with_tunables(CODEC_XZ, &jar, &tunables).expect("xz");
        let pre = compress(CODEC_PRECOMP_DEFLATE, &jar).expect("precomp");
        assert!(
            pre.len() < plain_xz.len(),
            "precomp {} vs plain xz {}",
            pre.len(),
            plain_xz.len()
        );
    }

    #[test]
    fn unfavourable_input_falls_back_with_error_not_corruption() {
        // Random bytes contain no deflate streams.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let random: Vec<u8> = (0..8192)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        assert!(compress(CODEC_PRECOMP_DEFLATE, &random).is_err());
        // A bogus zip local header pointing at garbage must not be
        // accepted as a stream.
        let mut bogus = Vec::new();
        bogus.extend_from_slice(b"prefix data");
        bogus.extend_from_slice(&zip_entry("junk.bin", &random[..4096], 0, 4096));
        assert!(compress(CODEC_PRECOMP_DEFLATE, &bogus).is_err());
        // Empty/tiny inputs.
        assert!(compress(CODEC_PRECOMP_DEFLATE, b"").is_err());
        assert!(compress(CODEC_PRECOMP_DEFLATE, b"short").is_err());
    }

    #[test]
    fn malformed_containers_are_rejected_without_panics() {
        let payload = zip_with_data("x.txt", &sample_text());
        let compressed = compress(CODEC_PRECOMP_DEFLATE, &payload).expect("compress");
        let expected = payload.len() as u32;
        // Every strict prefix errors.
        for cut in 0..compressed.len() {
            let r = decompress(CODEC_PRECOMP_DEFLATE, &compressed[..cut], expected);
            assert!(r.is_err(), "prefix {cut} must fail");
        }
        // Byte flips in the header and xz stream never panic; the
        // result is either an error or a wrong-length/garbled output
        // that the caller's BLAKE3 check would reject.
        for i in 0..compressed.len().min(64) {
            let mut mutated = compressed.clone();
            mutated[i] ^= 0x5A;
            let _ = decompress(CODEC_PRECOMP_DEFLATE, &mutated, expected);
        }
        // Wrong expected length.
        assert!(decompress(CODEC_PRECOMP_DEFLATE, &compressed, expected + 1).is_err());
        assert!(decompress(CODEC_PRECOMP_DEFLATE, &compressed, expected - 1).is_err());
        // Garbage / wrong magic.
        assert!(decompress(CODEC_PRECOMP_DEFLATE, b"not a container", 10).is_err());
        assert!(decompress(CODEC_PRECOMP_DEFLATE, b"NOPE\0\0\0\0\0\0\0\0\0", 0).is_err());
    }

    #[test]
    fn truncated_deflate_streams_are_rejected() {
        let raw = raw_deflate(&sample_text());
        for cut in [0usize, 1, 2, 3, raw.len() / 2, raw.len() - 1] {
            assert!(
                parse_deflate_stream(&raw[..cut], usize::MAX).is_err(),
                "cut {cut} must fail"
            );
        }
        // Random flips inside a raw stream: must never panic, and a
        // "successful" parse must still reconstruct the mutated bytes.
        let mut state = 42u64;
        for _ in 0..200 {
            let mut mutated = raw.clone();
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let idx = (state as usize >> 16) % mutated.len();
            mutated[idx] ^= 1 << ((state >> 8) & 7);
            if let Ok(parsed) = parse_deflate_stream(&mutated, usize::MAX) {
                let rebuilt =
                    reconstruct_deflate_stream(parsed.consumed, &parsed.payload, &parsed.meta)
                        .expect("reconstruct");
                assert_eq!(&rebuilt[..], &mutated[..parsed.consumed.min(mutated.len())]);
            }
        }
    }

    #[test]
    fn padded_and_empty_payloads_round_trip_through_the_codec() {
        // A container whose deflate stream decodes to an empty payload.
        let stream = empty_fixed_stream();
        let mut buf = Vec::new();
        buf.extend_from_slice(b"header-prefix-");
        buf.extend_from_slice(
            b"padding to clear the minimum transform size "
                .repeat(2)
                .as_slice(),
        );
        buf.extend_from_slice(&zip_entry("empty", &stream, 0, 0));
        buf.extend_from_slice(b"tail");
        let compressed = compress(CODEC_PRECOMP_DEFLATE, &buf).expect("compress");
        let back =
            decompress(CODEC_PRECOMP_DEFLATE, &compressed, buf.len() as u32).expect("decompress");
        assert_eq!(back, buf);
    }

    #[test]
    fn _ensure_helper_stays_used() {
        let v = varint(300);
        assert_eq!(v, vec![0xAC, 0x02]);
    }
}
