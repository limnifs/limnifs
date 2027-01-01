//! Precomp deflate-stream recompression transform (`0x36`,
//! `precomp-deflate`, `PCD1`/`PCD2` containers, #562, #614).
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
//!    the token metadata are what LZMA gets to model: the raw bytes
//!    compress like the payloads they are, and the metadata is a tiny
//!    side channel — literal bytes are recovered from the raw pool, so
//!    they are stored once.
//!
//!    Two metadata layouts exist, selected per stream:
//!    - **exact** (`PCD1`, and `PCD2` meta mode 0): the columnar token
//!      streams described below;
//!    - **predictor** (`PCD2` meta mode 1, #614/#635): a deterministic
//!      zlib parse predictor replays over the decoded bytes and only
//!      the deviations from its token stream are stored. The encoder
//!      searches a bounded set of zlib configurations (levels 1–9,
//!      `deflate_fast` for 1–3 and `deflate_slow` for 4–9, plus
//!      `Z_FILTERED` for 4–9) and records the winning configuration
//!      id in the metadata's first byte. On zlib/Java `Deflater`
//!      streams this is typically a complete match and the metadata
//!      collapses to the verbatim block headers. See
//!      [`super::precomp_deflate_v2`] for the predictors and layout.
//!
//! 3. **Verify**: before a stream is accepted, the parser re-encodes
//!    its own description and requires the result to equal the
//!    original stream bytes. Any mismatch (non-canonical encoder
//!    choices, reserved codes, truncation, a false-positive signature)
//!    rejects that stream; a block with no accepted stream falls back
//!    to the caller's normal codecs (opaque bytes).
//! 4. The transformed payload — stream table, skeleton (the original
//!    bytes minus the deflate spans), raw pool, metadata pool — is
//!    compressed with `xz` under the profile's tunables and wrapped in
//!    the shared container header (`PCD2`; `PCD1` payloads from
//!    v0.4.7 keep decoding).
//!
//! Decoding reverses the pipeline: decompress the payload, rebuild
//! each deflate stream bit-exactly from its raw bytes and metadata,
//! and re-insert the stream bytes into the skeleton at the recorded
//! offsets. The output is the exact input block, so drop identity
//! (`BLAKE3(plaintext)`) is unchanged.
//!
//! ## Wire format
//!
//! Container, see [`crate::codec::precomp_common`]:
//!
//! ```text
//! magic "PCD2" (or "PCD1" for v0.4.7 payloads) (4 B)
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
//!   u8 meta_mode   (PCD2 only; PCD1 streams are always mode 0)
//!                  (0 = exact token streams, 1 = predictor deviations)
//! skeleton bytes   (the input minus every slice; len = plaintext_len - sum slice lens)
//! raw pool bytes   (concatenated decoded payloads)
//! meta pool bytes  (concatenated per-stream block descriptions)
//! ```
//!
//! Per-stream metadata, exact mode (`PCD1` / `PCD2` meta mode 0):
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
//! Per-stream metadata, predictor mode (`PCD2` meta mode 1), see
//! [`super::precomp_deflate_v2`].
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
use super::precomp_deflate_v2;
use crate::codec::{Codec, CodecTunables};
use crate::error::CoreError;

/// Container magic emitted by the encoder: predictor-capable `PCD2`
/// (#614). Each stream's metadata layout is selected by its mode byte.
pub(crate) const PRECOMP_DEFLATE_MAGIC: &[u8; 4] = b"PCD2";
/// Container magic of the v0.4.7 payloads (`#562`); still decoded.
const PRECOMP_DEFLATE_MAGIC_V1: &[u8; 4] = b"PCD1";
/// Per-stream metadata mode: exact token streams (`PCD1` layout).
const META_MODE_EXACT: u8 = 0;
/// Per-stream metadata mode: parse-predictor deviations (`PCD2`).
const META_MODE_PREDICTOR: u8 = 1;
/// Per-stream metadata mode: byte-exact zlib re-encoder (`PCD2`, #657).
const META_MODE_REENCODE: u8 = 2;

/// Inputs smaller than this are not worth scanning.
const MIN_TRANSFORM_LEN: usize = 64;
/// Hard cap on block-header bits (dynamic header max is well under
/// this: 3 + 14 + 19*3 + (288+32) symbols x 7 extra + 7).
pub(super) const MAX_HEADER_BITS: usize = 16384;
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
pub(super) const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
pub(super) const LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
// RFC 1951 §3.2.5 distance codes: 30 entries.
pub(super) const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
pub(super) const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Order the code-length code lengths are stored in a dynamic header.
pub(super) const CL_ORDER: [usize; 19] = [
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

/// One decoded token decision inside a Huffman block. Literal bytes
/// come from the decoded payload at the token's output position, so
/// the token only records the decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Token {
    Literal,
    Match { length: u16, distance: u16 },
}

impl Token {
    /// Output bytes covered by the token.
    pub(super) fn output_len(self) -> usize {
        match self {
            Token::Literal => 1,
            Token::Match { length, .. } => usize::from(length),
        }
    }
}

/// One RFC 1951 block of a parsed stream.
pub(super) struct ParsedBlock {
    /// 0 stored, 1 fixed Huffman, 2 dynamic Huffman.
    pub(super) btype: u32,
    /// Verbatim LSB-first header bits (BFINAL/BTYPE + dynamic header).
    pub(super) packed: Vec<u8>,
    pub(super) nbits: usize,
    /// Stored-block length (0 for Huffman blocks).
    pub(super) stored_len: usize,
    /// Token decisions (empty for stored blocks).
    pub(super) tokens: Vec<Token>,
}

/// Parsed description of one raw RFC 1951 deflate stream.
struct ParsedStream {
    /// Decoded payload bytes.
    payload: Vec<u8>,
    /// Block/token description (see module docs).
    meta: Vec<u8>,
    /// Layout of `meta`: [`META_MODE_EXACT`], [`META_MODE_PREDICTOR`]
    /// or [`META_MODE_REENCODE`].
    meta_mode: u8,
    /// Bytes of `stream` consumed by this deflate stream.
    consumed: usize,
}

/// Byte length of an unsigned LEB128 varint.
fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

/// Exact-token metadata size of one Huffman block's columnar streams:
/// `(runs_bytes, n_matches, dists_bytes)` (length codes are one byte
/// each). Mirrors what [`build_v1_meta`] writes.
fn token_stream_bytes(tokens: &[Token]) -> (usize, usize, usize) {
    let mut runs_bytes = 0usize;
    let mut n_matches = 0usize;
    let mut dists_bytes = 0usize;
    let mut run = 0u64;
    for &tok in tokens {
        match tok {
            Token::Literal => run += 1,
            Token::Match { distance, .. } => {
                runs_bytes += varint_len(run);
                run = 0;
                n_matches += 1;
                dists_bytes += varint_len(u64::from(distance));
            }
        }
    }
    runs_bytes += varint_len(run);
    (runs_bytes, n_matches, dists_bytes)
}

/// Build the `PCD1` exact-token metadata for a parsed stream.
fn build_v1_meta(blocks: &[ParsedBlock], tail_pad: u8) -> Result<Vec<u8>, CoreError> {
    let mut block_meta: Vec<u8> = Vec::new();
    let mut runs_all: Vec<u8> = Vec::new();
    let mut lens_all: Vec<u8> = Vec::new();
    let mut dists_all: Vec<u8> = Vec::new();
    for blk in blocks {
        write_varint(&mut block_meta, blk.nbits as u64);
        block_meta.extend_from_slice(&blk.packed);
        if blk.btype == 0 {
            write_varint(&mut block_meta, blk.stored_len as u64);
            continue;
        }
        let mut run = 0u64;
        let mut n_matches = 0usize;
        for &tok in &blk.tokens {
            match tok {
                Token::Literal => run += 1,
                Token::Match { length, distance } => {
                    write_varint(&mut runs_all, run);
                    run = 0;
                    lens_all.push(
                        u8::try_from(length - 3)
                            .map_err(|_| corrupt("deflate: match length out of range"))?,
                    );
                    write_varint(&mut dists_all, u64::from(distance));
                    n_matches += 1;
                }
            }
        }
        write_varint(&mut runs_all, run);
        write_varint(&mut block_meta, n_matches as u64);
    }
    // Stream metadata: block table, the runs-region length, then the
    // three columnar token regions, then the tail pad byte.
    let mut meta = block_meta;
    write_varint(&mut meta, runs_all.len() as u64);
    meta.extend_from_slice(&runs_all);
    meta.extend_from_slice(&lens_all);
    meta.extend_from_slice(&dists_all);
    meta.push(tail_pad);
    Ok(meta)
}

/// Parse one raw deflate stream, recording the exact block structure
/// needed to rebuild it.
fn parse_deflate_stream(stream: &[u8], max_raw: usize) -> Result<ParsedStream, CoreError> {
    parse_deflate_stream_inner(stream, max_raw, true)
}

/// Block structure parsed from one raw deflate stream.
struct ParsedBlocks {
    /// Decoded payload bytes.
    payload: Vec<u8>,
    blocks: Vec<ParsedBlock>,
    /// Bytes of `stream` consumed by this deflate stream.
    consumed: usize,
    /// Unused high bits of the final stream byte.
    tail_pad: u8,
}

/// Parse one raw deflate stream down to its block/token structure.
fn parse_deflate_blocks(stream: &[u8], max_raw: usize) -> Result<ParsedBlocks, CoreError> {
    let mut br = BitReader::new(stream);
    let mut payload: Vec<u8> = Vec::new();
    let mut blocks: Vec<ParsedBlock> = Vec::new();
    // Approximate exact-metadata bytes accumulated so far, kept for
    // the runaway guard below.
    let mut block_table_bytes = 0usize;
    let mut token_bytes_total = 0usize;
    let mut tokens_total = 0usize;
    let mut remaining_raw = max_raw;

    loop {
        let hdr_start = br.bit_pos();
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        // Guard against a hostile length computed from a lying header:
        // every block consumes at least 3 bits of input, so the meta
        // bytes can never exceed a fixed multiple of the input.
        if block_table_bytes + token_bytes_total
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
                let packed = pack_bits(stream, hdr_start, nbits);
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
                block_table_bytes +=
                    varint_len(nbits as u64) + packed.len() + varint_len(len as u64);
                blocks.push(ParsedBlock {
                    btype: 0,
                    packed,
                    nbits,
                    stored_len: len,
                    tokens: Vec::new(),
                });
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
                let packed = pack_bits(stream, hdr_start, nbits);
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
                let mut tokens: Vec<Token> = Vec::new();
                loop {
                    let sym = lit.decode_lsb(&mut br, "deflate lit")?;
                    match sym {
                        0..=255 => {
                            if remaining_raw == 0 {
                                return Err(corrupt("deflate: raw output bound exceeded"));
                            }
                            payload.push(sym as u8);
                            remaining_raw -= 1;
                            tokens.push(Token::Literal);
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
                            tokens.push(Token::Match {
                                length: u16::try_from(length)
                                    .map_err(|_| corrupt("deflate: match length out of range"))?,
                                distance: u16::try_from(distance)
                                    .map_err(|_| corrupt("deflate: distance out of range"))?,
                            });
                            for _ in 0..length {
                                let b = payload[payload.len() - distance];
                                payload.push(b);
                            }
                            remaining_raw -= length;
                        }
                        _ => return Err(corrupt("deflate: invalid literal/length symbol")),
                    }
                }
                // Every Huffman token consumes at least one bit of the
                // stream, so a valid parse can never exceed 8 tokens
                // per input byte; this bounds the token vector against
                // hostile single-bit-code streams (the metadata-bytes
                // guard above only accounts for columnar bytes).
                tokens_total = tokens_total
                    .checked_add(tokens.len())
                    .ok_or_else(|| corrupt("deflate: token count overflow"))?;
                if tokens_total > stream.len().saturating_mul(8).saturating_add(64) {
                    return Err(corrupt("deflate: token count runaway"));
                }
                let (runs_bytes, n_matches, dists_bytes) = token_stream_bytes(&tokens);
                block_table_bytes +=
                    varint_len(nbits as u64) + packed.len() + varint_len(n_matches as u64);
                token_bytes_total += runs_bytes + n_matches + dists_bytes;
                blocks.push(ParsedBlock {
                    btype,
                    packed,
                    nbits,
                    stored_len: 0,
                    tokens,
                });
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
    Ok(ParsedBlocks {
        payload,
        blocks,
        consumed,
        tail_pad,
    })
}

/// Parse core: `allow_predictor` selects whether the predictor-mode
/// metadata is built and considered for each stream (the encoder);
/// `false` forces the exact-token layout (`PCD1` compatibility tests).
fn parse_deflate_stream_inner(
    stream: &[u8],
    max_raw: usize,
    allow_predictor: bool,
) -> Result<ParsedStream, CoreError> {
    let ParsedBlocks {
        payload,
        blocks,
        consumed,
        tail_pad,
    } = parse_deflate_blocks(stream, max_raw)?;
    let v1_meta = build_v1_meta(&blocks, tail_pad)?;
    let (meta, meta_mode) = if allow_predictor {
        // #614/#635: try the parse-predictor configurations; keep the
        // smallest one only when it is strictly smaller in raw bytes
        // than the exact token layout.
        // The +1024 slack lets the zero-deviation search finish on
        // stored-block-only streams, where the predictor metadata can
        // be a few bytes larger than the exact metadata yet the
        // re-encoder metadata is a single byte. Mode 1 is still only
        // chosen when its metadata is strictly smaller than exact.
        let v2_limit = v1_meta.len().saturating_add(1024);
        let (v2_meta, zero_config) =
            precomp_deflate_v2::build_v2_meta_tracked(&payload, &blocks, tail_pad, v2_limit);
        // #657: when the predictor reproduced the token stream with
        // zero deviations, try the byte-exact zlib re-encoder. If its
        // output equals the original stream bytes, the metadata
        // collapses to the single configuration byte.
        if let Some(config) = zero_config {
            if let Ok(reencoded) =
                super::precomp_deflate_enc::encode_deflate_stream(&payload, config)
            {
                if reencoded.as_slice() == &stream[..consumed] {
                    return Ok(ParsedStream {
                        payload,
                        meta: vec![config.id],
                        meta_mode: META_MODE_REENCODE,
                        consumed,
                    });
                }
            }
        }
        match v2_meta {
            Some(v2_meta) if v2_meta.len() < v1_meta.len() => (v2_meta, META_MODE_PREDICTOR),
            _ => (v1_meta, META_MODE_EXACT),
        }
    } else {
        (v1_meta, META_MODE_EXACT)
    };
    Ok(ParsedStream {
        payload,
        meta,
        meta_mode,
        consumed,
    })
}

/// Rebuild one stream from its metadata in the given layout.
fn reconstruct_stream(
    stream_len: usize,
    payload: &[u8],
    meta: &[u8],
    meta_mode: u8,
) -> Result<Vec<u8>, CoreError> {
    match meta_mode {
        META_MODE_EXACT => reconstruct_deflate_stream(stream_len, payload, meta),
        META_MODE_PREDICTOR => precomp_deflate_v2::reconstruct_v2_stream(stream_len, payload, meta),
        META_MODE_REENCODE => {
            super::precomp_deflate_enc::reconstruct_reencoded(stream_len, payload, meta)
        }
        _ => Err(corrupt(format!(
            "deflate: unknown metadata mode {meta_mode}"
        ))),
    }
}

/// Derive the literal/length and distance code lengths for a fixed or
/// dynamic block from its packed header bits (BFINAL/BTYPE + header).
pub(super) fn tables_from_header(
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
pub(super) fn decode_len_code(code: u8) -> Result<(usize, u32, u32, usize), CoreError> {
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
pub(super) fn distance_to_symbol(distance: u32) -> Result<(usize, u32, u32), CoreError> {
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
    let rebuilt = reconstruct_stream(
        parsed.consumed,
        &parsed.payload,
        &parsed.meta,
        parsed.meta_mode,
    )
    .ok()?;
    if rebuilt.len() != stream.len() || rebuilt != stream {
        return None;
    }
    Some(parsed)
}

/// One accepted deflate stream found in the input block.
struct FoundStream {
    /// Input ranges whose concatenation is the compressed stream.
    slices: Vec<(usize, usize)>,
    /// Enclosing container bytes (`[start, end)`: ZIP local header,
    /// GZIP member including header/trailer, or PNG signature through
    /// the last IDAT chunk plus the next chunk header). A frame split
    /// must keep this envelope intact so the scanner can rediscover
    /// the stream (#679).
    envelope: (usize, usize),
    payload: Vec<u8>,
    meta: Vec<u8>,
    meta_mode: u8,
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
    envelope_start: usize,
    envelope_end: usize,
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
        envelope: (envelope_start, envelope_end),
        payload: parsed.payload,
        meta: parsed.meta,
        meta_mode: parsed.meta_mode,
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
                                    reconstruct_stream(p.consumed, &p.payload, &p.meta, p.meta_mode)
                                        .is_ok_and(|r| r == buf[ds..ds + p.consumed])
                                })
                            {
                                let end = ds + parsed.consumed;
                                let dd_ok = buf.get(end..end + 4) == Some(b"PK\x07\x08")
                                    || end + 12 <= buf.len();
                                if dd_ok {
                                    budget.raw_left =
                                        budget.raw_left.saturating_sub(parsed.payload.len());
                                    let descriptor_len =
                                        if buf.get(end..end + 4) == Some(b"PK\x07\x08") {
                                            16
                                        } else {
                                            12
                                        };
                                    out.push(FoundStream {
                                        slices: vec![(ds, parsed.consumed)],
                                        envelope: (
                                            i,
                                            end.saturating_add(descriptor_len).min(buf.len()),
                                        ),
                                        payload: parsed.payload,
                                        meta: parsed.meta,
                                        meta_mode: parsed.meta_mode,
                                    });
                                    next = end;
                                }
                            }
                        }
                    } else if csize >= 2 {
                        if let Some(end) = ds.checked_add(csize) {
                            if end <= buf.len()
                                && try_contiguous_stream(buf, ds, csize, i, end, budget, out)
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
                                reconstruct_stream(p.consumed, &p.payload, &p.meta, p.meta_mode)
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
                                        envelope: (i, trailer + 8),
                                        payload: parsed.payload,
                                        meta: parsed.meta,
                                        meta_mode: parsed.meta_mode,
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
    let rebuilt = reconstruct_stream(
        parsed.consumed,
        &parsed.payload,
        &parsed.meta,
        parsed.meta_mode,
    )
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
            envelope: (i, end_pos.saturating_add(12).min(buf.len())),
            payload: parsed.payload,
            meta: parsed.meta,
            meta_mode: parsed.meta_mode,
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

/// One stream-carrier span for seekable frame splitting (#679, #680).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FrameSplitSpan {
    /// Enclosing container range `[start, end)` in the frame plaintext.
    pub start: usize,
    pub end: usize,
    /// Decoded payload bytes contributed by the stream's transform
    /// (`raw` + `meta` pools).
    pub raw_plus_meta: usize,
    /// Compressed stream bytes within the frame (replaced by the raw
    /// pool in the transformed payload).
    pub slice_bytes: usize,
}

/// Byte spans of the accepted deflate streams inside `buf`, in
/// ascending order (see [`find_deflate_streams`], #679).
///
/// The seekable writer uses these spans to split a frame that carries
/// transformed deflate streams into small stream-aligned frames, so a
/// cold window never pays the rebuild cost of a whole 4 MiB frame.
/// The envelope covers the enclosing container bytes (ZIP local
/// header, GZIP member, PNG signature through the IDAT run) so a split
/// never cuts a stream envelope across frames; `raw_plus_meta` and
/// `slice_bytes` let the splitter keep a high-expansion stream's
/// frame large enough for `max_frame_payload_len`.
pub(crate) fn frame_split_spans(buf: &[u8]) -> Vec<FrameSplitSpan> {
    if buf.len() < MIN_TRANSFORM_LEN {
        return Vec::new();
    }
    let mut spans: Vec<FrameSplitSpan> = find_deflate_streams(buf)
        .iter()
        .map(|s| FrameSplitSpan {
            start: s.envelope.0,
            end: s.envelope.1,
            raw_plus_meta: s.payload.len().saturating_add(s.meta.len()),
            slice_bytes: s.stream_len(),
        })
        .collect();
    spans.sort_unstable_by_key(|s| s.start);
    let mut merged: Vec<FrameSplitSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        if let Some(last) = merged.last_mut() {
            if span.start < last.end {
                last.end = last.end.max(span.end);
                last.raw_plus_meta = last.raw_plus_meta.saturating_add(span.raw_plus_meta);
                last.slice_bytes = last.slice_bytes.saturating_add(span.slice_bytes);
                continue;
            }
        }
        merged.push(span);
    }
    merged
}

/// Build the transformed payload described in the module docs.
/// `with_modes` writes the `PCD2` per-stream metadata-mode byte; the
/// `PCD1` layout omits it (every stream is exact-token mode).
fn build_payload(
    buf: &[u8],
    streams: &[FoundStream],
    with_modes: bool,
) -> Result<Vec<u8>, CoreError> {
    let bound = super::precomp_common::max_payload_len(buf.len());
    build_payload_with_bound(buf, streams, with_modes, bound)
}

/// [`build_payload`] with an explicit payload bound (the frame codec
/// `0x3A` allows a wider bound than `0x36`; see
/// [`super::precomp_common::max_frame_payload_len`]).
fn build_payload_with_bound(
    buf: &[u8],
    streams: &[FoundStream],
    with_modes: bool,
    bound: usize,
) -> Result<Vec<u8>, CoreError> {
    let plaintext_len = buf.len();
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
        if with_modes {
            table.push(s.meta_mode);
        }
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
    meta_mode: u8,
}

/// Parsed stream table of a transformed payload (`PCD2` layout).
struct PayloadTable {
    streams: Vec<DecodedStream>,
    /// Bytes of skeleton (plaintext minus every slice).
    skeleton_len: usize,
    /// Total raw-pool bytes.
    raw_total: usize,
    /// Total metadata-pool bytes.
    meta_total: usize,
}

/// Parse the stream table at the start of `c` (leaving the cursor at
/// the first skeleton byte) and validate the slice ranges against
/// `expected_len`. `budget` bounds the stream/slice counts a crafted
/// payload can claim (the table's containing buffer length).
fn parse_payload_table(
    c: &mut Cursor<'_>,
    expected_len: usize,
    budget: usize,
    with_modes: bool,
) -> Result<PayloadTable, CoreError> {
    let n_streams = c.read_varint_usize("stream count")?;
    if n_streams > budget.saturating_add(1) {
        return Err(corrupt("precomp-deflate: stream count out of range"));
    }
    let mut streams: Vec<DecodedStream> = Vec::with_capacity(n_streams.min(1024));
    let mut slice_total = 0usize;
    let mut raw_total = 0usize;
    let mut meta_total = 0usize;
    for _ in 0..n_streams {
        let n_slices = c.read_varint_usize("slice count")?;
        if n_slices == 0 || n_slices > budget {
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
        let meta_mode = if with_modes {
            let mode = c.read_u8("stream metadata mode")?;
            if mode != META_MODE_EXACT && mode != META_MODE_PREDICTOR && mode != META_MODE_REENCODE
            {
                return Err(corrupt(format!(
                    "precomp-deflate: unknown stream metadata mode {mode}"
                )));
            }
            mode
        } else {
            META_MODE_EXACT
        };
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
            meta_mode,
        });
    }
    let skeleton_len = expected_len
        .checked_sub(slice_total)
        .ok_or_else(|| corrupt("precomp-deflate: slices exceed expected length"))?;
    Ok(PayloadTable {
        streams,
        skeleton_len,
        raw_total,
        meta_total,
    })
}

/// Reassemble the plaintext from a parsed table and the three payload
/// body regions (skeleton, raw pool, meta pool).
fn reconstruct_payload(
    table: &PayloadTable,
    skeleton: &[u8],
    raw_pool: &[u8],
    meta_pool: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, CoreError> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut skel_pos = 0usize;
    let mut prev_end = 0usize;
    for stream in &table.streams {
        let raw = raw_pool
            .get(stream.raw_off..stream.raw_off.saturating_add(stream.raw_len))
            .ok_or_else(|| corrupt("precomp-deflate: raw range out of bounds"))?;
        let meta = meta_pool
            .get(stream.meta_off..stream.meta_off.saturating_add(stream.meta_len))
            .ok_or_else(|| corrupt("precomp-deflate: meta range out of bounds"))?;
        let stream_len: usize = stream.slices.iter().map(|&(_, len)| len).sum();
        let bytes = reconstruct_stream(stream_len, raw, meta, stream.meta_mode)?;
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

/// Decode a transformed payload back to the exact input bytes.
/// `with_modes` reads the `PCD2` per-stream mode byte (`PCD1` payloads
/// carry no mode byte and are always exact-token mode 0).
fn decode_payload(
    payload: &[u8],
    expected_len: usize,
    with_modes: bool,
) -> Result<Vec<u8>, CoreError> {
    let mut c = Cursor::new(payload);
    let table = parse_payload_table(&mut c, expected_len, payload.len(), with_modes)?;
    let body = c.rest();
    let body_expected = table
        .skeleton_len
        .checked_add(table.raw_total)
        .and_then(|v| v.checked_add(table.meta_total))
        .ok_or_else(|| corrupt("precomp-deflate: payload body overflow"))?;
    if body.len() != body_expected {
        return Err(corrupt(format!(
            "precomp-deflate: payload body {} bytes, expected {body_expected}",
            body.len()
        )));
    }
    let skeleton = &body[..table.skeleton_len];
    let raw_pool = &body[table.skeleton_len..table.skeleton_len + table.raw_total];
    let meta_pool = &body[table.skeleton_len + table.raw_total..];
    reconstruct_payload(&table, skeleton, raw_pool, meta_pool, expected_len)
}

/// Decode a transformed payload (`PCD2` layout) whose three body
/// regions arrive as separate decompressed slices — the frame codec
/// (`0x3A`, `precomp-deflate-lw`) path (#658), which avoids
/// reassembling them into one buffer.
pub(crate) fn decode_payload_parts(
    head: &[u8],
    raw_pool: &[u8],
    meta_pool: &[u8],
    expected_len: usize,
) -> Result<Vec<u8>, CoreError> {
    let mut c = Cursor::new(head);
    let table = parse_payload_table(&mut c, expected_len, head.len(), true)?;
    let skeleton = c.rest();
    if skeleton.len() != table.skeleton_len {
        return Err(corrupt("precomp-deflate: skeleton section length mismatch"));
    }
    if raw_pool.len() != table.raw_total {
        return Err(corrupt("precomp-deflate: raw pool length mismatch"));
    }
    if meta_pool.len() != table.meta_total {
        return Err(corrupt("precomp-deflate: meta pool length mismatch"));
    }
    reconstruct_payload(&table, skeleton, raw_pool, meta_pool, expected_len)
}

/// Build the transformed payload for the frame codec (`0x3A`):
/// `Ok(None)` when `buf` holds no transformable deflate stream,
/// otherwise the same payload `0x36` produces under the wider frame
/// bound ([`super::precomp_common::max_frame_payload_len`]).
pub(crate) fn transform_payload_for_frame(buf: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
    if buf.len() < MIN_TRANSFORM_LEN {
        return Ok(None);
    }
    let streams = find_deflate_streams(buf);
    if streams.is_empty() {
        return Ok(None);
    }
    let bound = super::precomp_common::max_frame_payload_len(buf.len());
    build_payload_with_bound(buf, &streams, true, bound).map(Some)
}

/// Split a transformed payload (built by [`build_payload`]) into its
/// three body regions: `head` (the stream table + skeleton), the raw
/// pool (decoded deflate payload bytes), and the metadata pool. The
/// frame codec compresses the regions as separate streams (#658).
pub(crate) fn split_payload<'a>(
    payload: &'a [u8],
    expected_len: usize,
) -> Result<(&'a [u8], &'a [u8], &'a [u8]), CoreError> {
    let mut c = Cursor::new(payload);
    let table = parse_payload_table(&mut c, expected_len, payload.len(), true)?;
    let head_len = c
        .pos()
        .checked_add(table.skeleton_len)
        .ok_or_else(|| corrupt("precomp-deflate: head length overflow"))?;
    let raw_end = head_len
        .checked_add(table.raw_total)
        .ok_or_else(|| corrupt("precomp-deflate: raw pool overflow"))?;
    let meta_end = raw_end
        .checked_add(table.meta_total)
        .ok_or_else(|| corrupt("precomp-deflate: meta pool overflow"))?;
    if meta_end != payload.len() {
        return Err(corrupt(format!(
            "precomp-deflate: payload body {} bytes, expected {meta_end}",
            payload.len()
        )));
    }
    Ok((
        &payload[..head_len],
        &payload[head_len..raw_end],
        &payload[raw_end..meta_end],
    ))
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
    let payload = build_payload(plaintext, &streams, true)?;
    encode_container(
        PRECOMP_DEFLATE_MAGIC,
        MODE_TRANSFORMED,
        plaintext.len(),
        &payload,
        tunables,
    )
}

/// Decode a `PCD1`/`PCD2` container back to the exact plaintext.
fn decode_transform(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    let magic = compressed
        .get(..4)
        .ok_or_else(|| corrupt("precomp-deflate: bad magic or truncated header"))?;
    let (magic, with_modes): (&[u8; 4], bool) = if magic == PRECOMP_DEFLATE_MAGIC_V1 {
        (PRECOMP_DEFLATE_MAGIC_V1, false)
    } else if magic == PRECOMP_DEFLATE_MAGIC {
        (PRECOMP_DEFLATE_MAGIC, true)
    } else {
        return Err(corrupt("precomp-deflate: bad magic or truncated header"));
    };
    let (mode, payload) = decode_container(compressed, expected_len, magic, "precomp-deflate")?;
    if mode != MODE_TRANSFORMED {
        return Err(corrupt(format!(
            "precomp-deflate: unknown container mode {mode}"
        )));
    }
    decode_payload(
        &payload,
        usize::try_from(expected_len).map_err(|_| corrupt("precomp-deflate: expected > usize"))?,
        with_modes,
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
            let rebuilt = reconstruct_stream(
                parsed.consumed,
                &parsed.payload,
                &parsed.meta,
                parsed.meta_mode,
            )
            .expect("reconstruct");
            assert_eq!(rebuilt, raw);
        }
    }

    #[test]
    fn dynamic_block_parses_and_reconstructs() {
        let stream = dynamic_block_stream();
        let parsed = parse_deflate_stream(&stream, usize::MAX).expect("parse dynamic");
        assert_eq!(parsed.payload, b"AAB");
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct dynamic");
        assert_eq!(rebuilt, stream);
    }

    #[test]
    fn stored_block_nonzero_padding_is_carried_verbatim() {
        let stream = stored_block_with_padding();
        let parsed = parse_deflate_stream(&stream, usize::MAX).expect("parse stored");
        assert_eq!(parsed.payload, b"abc");
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct stored");
        assert_eq!(rebuilt, stream, "padding bits preserved");
    }

    #[test]
    fn empty_fixed_block_round_trips() {
        let stream = empty_fixed_stream();
        let parsed = parse_deflate_stream(&stream, usize::MAX).expect("parse empty");
        assert!(parsed.payload.is_empty());
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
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
                let rebuilt = reconstruct_stream(
                    parsed.consumed,
                    &parsed.payload,
                    &parsed.meta,
                    parsed.meta_mode,
                )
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

#[cfg(test)]
mod predictor_tests {
    use super::*;
    use crate::codec::precomp_common::{adler32, crc32, CanonicalEncoder};
    use crate::codec::precomp_deflate_fixtures::*;
    use crate::codec::precomp_deflate_v2::ZlibPredictor;
    use crate::codec::{compress, decompress, CODEC_PRECOMP_DEFLATE};

    /// Real zlib (level 6, raw deflate, default window/memLevel)
    /// output for [`zlib_l6_plaintext`], generated once offline so the
    /// predictor is checked against an encoder it did not derive from.
    const ZLIB_L6_RAW: &[u8] = &[
        0x85, 0xd7, 0xbb, 0x6a, 0x1c, 0x51, 0x10, 0x84, 0xe1, 0x5c, 0x4f, 0x71, 0x42, 0x19, 0x07,
        0x9a, 0xbe, 0xf7, 0xe0, 0x87, 0x71, 0x60, 0xb4, 0x20, 0x30, 0x6b, 0x10, 0x12, 0x08, 0x8c,
        0xde, 0x5d, 0xa1, 0x4e, 0x31, 0x50, 0x9d, 0x57, 0xf4, 0x7f, 0x3b, 0xb3, 0xd3, 0xb7, 0xf7,
        0xfb, 0x9f, 0xb7, 0x97, 0x7f, 0xf7, 0x75, 0xfb, 0x7d, 0x3c, 0x7e, 0xfc, 0x58, 0xff, 0xd7,
        0xeb, 0xf3, 0xdb, 0xfb, 0xeb, 0x7d, 0x7d, 0xac, 0x9f, 0xeb, 0xf8, 0xb5, 0x3e, 0xd7, 0xd3,
        0xd3, 0xfa, 0xfb, 0x72, 0x7f, 0x5e, 0xc7, 0xc3, 0xed, 0x7b, 0x2b, 0x97, 0xad, 0xec, 0x5b,
        0xd9, 0xb7, 0x7a, 0xd9, 0xea, 0xbe, 0xd5, 0x7d, 0x6b, 0x97, 0xad, 0xed, 0x5b, 0xdb, 0xb7,
        0x7e, 0xd9, 0xfa, 0xbe, 0xf5, 0x7d, 0x1b, 0x97, 0x6d, 0xec, 0xdb, 0xd8, 0xb7, 0x79, 0xd9,
        0xe6, 0xbe, 0xcd, 0x7d, 0x7b, 0x6d, 0x56, 0xfb, 0xb6, 0x78, 0xb3, 0xde, 0xb7, 0xcd, 0x9b,
        0x9d, 0xfb, 0xf6, 0xe4, 0xcd, 0x04, 0xe0, 0xe4, 0xe0, 0xd5, 0x04, 0xe9, 0x84, 0x77, 0x13,
        0xc0, 0x13, 0xe5, 0xe5, 0x04, 0xf8, 0xc4, 0x78, 0x3b, 0x01, 0x40, 0xf1, 0xe1, 0x17, 0x07,
        0x84, 0x12, 0xbc, 0x9f, 0x00, 0xa2, 0xe4, 0x50, 0x10, 0x18, 0xa5, 0x86, 0x82, 0x00, 0x29,
        0x3d, 0x14, 0x04, 0x4a, 0x39, 0x79, 0x41, 0x05, 0x4b, 0x3d, 0x78, 0x41, 0x05, 0x4b, 0x15,
        0x5e, 0x50, 0xf1, 0x41, 0xd4, 0xe1, 0xa9, 0x05, 0x4b, 0x35, 0x5e, 0x50, 0xc1, 0x52, 0x9d,
        0x17, 0x54, 0xb0, 0xd4, 0xe0, 0x05, 0x15, 0x2c, 0x35, 0x87, 0x82, 0x60, 0xa9, 0x35, 0x14,
        0x04, 0x4b, 0xed, 0xa1, 0x20, 0x58, 0xea, 0xc9, 0x0b, 0x1a, 0x58, 0xda, 0x31, 0xbc, 0xf9,
        0xc0, 0xd2, 0x84, 0x17, 0x34, 0xb0, 0x34, 0xe5, 0x05, 0x0d, 0x5f, 0xab, 0xc6, 0x0b, 0x1a,
        0x58, 0x9a, 0xf3, 0x82, 0x06, 0x96, 0x16, 0xbc, 0xa0, 0x81, 0xa5, 0xe5, 0x50, 0x10, 0x2c,
        0xad, 0x86, 0x82, 0x60, 0x69, 0x3d, 0x14, 0x04, 0x4b, 0x3b, 0x79, 0x41, 0x07, 0x4b, 0x3f,
        0x78, 0x41, 0x07, 0x4b, 0x17, 0x5e, 0xd0, 0xc1, 0xd2, 0x95, 0x17, 0x74, 0xb0, 0x74, 0xe3,
        0x05, 0x1d, 0xff, 0x24, 0x9d, 0x17, 0x74, 0xb0, 0xf4, 0xe0, 0x05, 0x1d, 0x2c, 0x3d, 0x87,
        0x82, 0x60, 0xe9, 0x35, 0x14, 0x04, 0x4b, 0xef, 0xa1, 0x20, 0x58, 0xfa, 0xc9, 0x0b, 0x06,
        0x58, 0xc6, 0xc1, 0x0b, 0x06, 0x58, 0x86, 0xf0, 0x82, 0x01, 0x96, 0xa1, 0xbc, 0x60, 0x80,
        0x65, 0x18, 0x2f, 0x18, 0x60, 0x19, 0xce, 0x0b, 0x06, 0x7e, 0xf2, 0x04, 0x2f, 0x18, 0x60,
        0x19, 0x39, 0x14, 0x04, 0xcb, 0xa8, 0xa1, 0x20, 0x58, 0x46, 0x0f, 0x05, 0xc1, 0x32, 0x4e,
        0x5e, 0x30, 0xc1, 0x32, 0x0f, 0x5e, 0x30, 0xc1, 0x32, 0x85, 0x17, 0x4c, 0xb0, 0x4c, 0xe5,
        0x05, 0x13, 0x2c, 0xd3, 0x78, 0xc1, 0x04, 0xcb, 0x74, 0x5e, 0x30, 0xc1, 0x32, 0x83, 0x17,
        0x4c, 0xfc, 0x80, 0xcd, 0xa1, 0x20, 0x58, 0x66, 0x0d, 0x05, 0xc1, 0x32, 0x7b, 0x28, 0x08,
        0x96, 0x79, 0xf2, 0x82, 0x05, 0x96, 0x35, 0x5c, 0x20, 0x05, 0x96, 0x35, 0xdc, 0x20, 0x05,
        0x96, 0x35, 0x5c, 0x21, 0x05, 0x96, 0x35, 0xdc, 0x21, 0x05, 0x96, 0x35, 0x5c, 0x22, 0x05,
        0x96, 0x35, 0xdc, 0x22, 0x05, 0x96, 0x35, 0x5d, 0x23, 0x78, 0x8e, 0x0c, 0xf7, 0x48, 0x81,
        0x65, 0x0d, 0x17, 0x49, 0x81, 0x65, 0x0d, 0x37, 0x49, 0x83, 0x65, 0x0f, 0x37, 0x49, 0x83,
        0x65, 0x0f, 0x37, 0x49, 0x83, 0x65, 0x0f, 0x37, 0x49, 0x83, 0x65, 0x0f, 0x37, 0x49, 0x83,
        0x65, 0x0f, 0x37, 0x49, 0x83, 0x65, 0x0f, 0x37, 0x49, 0x83, 0x65, 0x0f, 0x37, 0x49, 0x83,
        0x65, 0x0f, 0x37, 0x49, 0xe3, 0x71, 0x39, 0xdc, 0x24, 0x0d, 0x96, 0x7d, 0x3e, 0x7c, 0x01,
    ];

    fn zlib_l6_plaintext() -> Vec<u8> {
        let mut out = String::new();
        for i in 0..90 {
            out.push_str(&format!(
                "function f_{n}(x) {{ return x + {i}; }} // line {i}\n",
                n = i % 7
            ));
        }
        out.into_bytes()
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

    fn predicted_tokens(payload: &[u8]) -> Vec<Token> {
        let mut pred = ZlibPredictor::new(payload);
        let mut tokens = Vec::new();
        let mut pos = 0usize;
        while pos < payload.len() {
            let tok = pred.next_token().expect("predictor token");
            assert_eq!(pred.emitted_start(), pos);
            tokens.push(tok);
            pos += tok.output_len();
        }
        assert_eq!(pos, payload.len());
        tokens
    }

    fn emit_tokens(
        bw: &mut BitWriter,
        payload: &[u8],
        p: &mut usize,
        tokens: &[Token],
        lit: &CanonicalEncoder,
        dist: &CanonicalEncoder,
    ) {
        for &tok in tokens {
            match tok {
                Token::Literal => {
                    lit.write_lsb(bw, usize::from(payload[*p]), "lit")
                        .expect("lit");
                    *p += 1;
                }
                Token::Match { length, distance } => {
                    let code = u8::try_from(length - 3).expect("len code");
                    let (lsym, extra, ebits, len) = decode_len_code(code).expect("len code");
                    lit.write_lsb(bw, 257 + lsym, "len").expect("len");
                    bw.write_bits(extra, ebits);
                    let (dsym, dextra, dbits) =
                        distance_to_symbol(u32::from(distance)).expect("dist");
                    dist.write_lsb(bw, dsym, "dist").expect("dist");
                    bw.write_bits(dextra, dbits);
                    *p += len;
                }
            }
        }
    }

    fn fixed_encoders() -> (CanonicalEncoder, CanonicalEncoder) {
        (
            CanonicalEncoder::new(&fixed_lit_lens(), 15, "lit").expect("lit"),
            CanonicalEncoder::new(&fixed_dist_lens(), 15, "dist").expect("dist"),
        )
    }

    fn write_fixed_block(
        bw: &mut BitWriter,
        payload: &[u8],
        p: &mut usize,
        tokens: &[Token],
        bfinal: bool,
        lit: &CanonicalEncoder,
        dist: &CanonicalEncoder,
    ) {
        bw.write_bits(u32::from(bfinal), 1);
        bw.write_bits(1, 2);
        emit_tokens(bw, payload, p, tokens, lit, dist);
        lit.write_lsb(bw, 256, "eob").expect("eob");
    }

    fn write_stored_block(bw: &mut BitWriter, data: &[u8], bfinal: bool) {
        bw.write_bits(u32::from(bfinal), 1);
        bw.write_bits(0, 2);
        while !bw.is_byte_aligned() {
            bw.write_bit(0);
        }
        let len = u16::try_from(data.len()).expect("stored len");
        bw.write_bytes_aligned(&len.to_le_bytes()).expect("len");
        bw.write_bytes_aligned(&(!len).to_le_bytes()).expect("nlen");
        bw.write_bytes_aligned(data).expect("data");
    }

    /// Write a dynamic-Huffman block whose literal/length and distance
    /// alphabets both use 9-bit canonical codes over all 286 + 30
    /// symbols; the code-length alphabet carries symbols 0 and 9 at
    /// two bits each (`hclen = 7`).
    fn write_dynamic_block(
        bw: &mut BitWriter,
        payload: &[u8],
        p: &mut usize,
        tokens: &[Token],
        bfinal: bool,
    ) {
        let lit_lens = vec![9u8; 286];
        let dist_lens = vec![9u8; 30];
        let mut cl_lens = [0u8; 19];
        cl_lens[0] = 2;
        cl_lens[9] = 2;
        let cl_enc = CanonicalEncoder::new(&cl_lens, 15, "cl").expect("cl");
        bw.write_bits(u32::from(bfinal), 1);
        bw.write_bits(2, 2);
        bw.write_bits((286 - 257) as u32, 5);
        bw.write_bits((30 - 1) as u32, 5);
        bw.write_bits(7 - 4, 4);
        for &sym in CL_ORDER.iter().take(7) {
            bw.write_bits(u32::from(cl_lens[sym]), 3);
        }
        for _ in 0..286 {
            cl_enc.write_lsb(bw, 9, "cl").expect("cl");
        }
        for _ in 0..30 {
            cl_enc.write_lsb(bw, 9, "cl").expect("cl");
        }
        let lit = CanonicalEncoder::new(&lit_lens, 15, "lit").expect("lit");
        let dist = CanonicalEncoder::new(&dist_lens, 15, "dist").expect("dist");
        emit_tokens(bw, payload, p, tokens, &lit, &dist);
        lit.write_lsb(bw, 256, "eob").expect("eob");
    }

    fn v2_predictor_id(meta: &[u8]) -> u8 {
        let mut m = Cursor::new(meta);
        m.read_u8("predictor id").expect("id")
    }

    fn v2_mismatch_count(meta: &[u8]) -> usize {
        let mut m = Cursor::new(meta);
        let _ = m.read_u8("predictor id").expect("id");
        let mut total = 0usize;
        loop {
            let nbits = m.read_varint_usize("header bits").expect("nbits");
            let packed = m.take((nbits + 7) / 8, "header bits").expect("packed");
            let bfinal = packed[0] & 1 == 1;
            let btype = (packed[0] >> 1) & 3;
            match btype {
                0 => {
                    let _ = m.read_varint_usize("stored len").expect("stored");
                }
                1 | 2 => {
                    let _ = m.read_varint_usize("n tokens").expect("tokens");
                    total += m.read_varint_usize("n mismatches").expect("mismatches");
                }
                _ => panic!("bad btype in v2 meta"),
            }
            if bfinal {
                break;
            }
        }
        total
    }

    fn zip_entry(name: &str, raw: &[u8], crc: u32, plain_len: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&u32::try_from(raw.len()).expect("fits u32").to_le_bytes());
        out.extend_from_slice(&plain_len.to_le_bytes());
        out.extend_from_slice(&u16::try_from(name.len()).expect("fits u16").to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(raw);
        out
    }

    fn png_chunk(ctype: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(data.len()).expect("fits u32").to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        out.extend_from_slice(&0u32.to_be_bytes());
        out
    }

    fn png_with_raw_deflate(plain: &[u8], raw: &[u8], split: usize) -> Vec<u8> {
        let mut zlib = vec![0x78, 0x9C];
        zlib.extend_from_slice(raw);
        zlib.extend_from_slice(&adler32(plain).to_be_bytes());
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        out.extend_from_slice(&png_chunk(b"IHDR", &[0u8; 13]));
        let step = (zlib.len() / split.max(1)).max(1);
        let mut pos = 0usize;
        while pos < zlib.len() {
            let end = (pos + step).min(zlib.len());
            out.extend_from_slice(&png_chunk(b"IDAT", &zlib[pos..end]));
            pos = end;
        }
        out.extend_from_slice(&png_chunk(b"IEND", &[]));
        out
    }

    #[test]
    fn predictor_matches_real_zlib_level6_stream_exactly() {
        let plain = zlib_l6_plaintext();
        let parsed = parse_deflate_stream(ZLIB_L6_RAW, usize::MAX).expect("parse");
        assert_eq!(parsed.payload, plain);
        // #657: a zlib L6 stream the predictor reproduces with zero
        // deviations is re-encoded byte-exactly, so the metadata is the
        // single predictor-config byte.
        assert_eq!(parsed.meta_mode, META_MODE_REENCODE);
        assert_eq!(
            parsed.meta,
            vec![precomp_deflate_v2::PREDICTOR_ZLIB6],
            "level-6 streams carry the L6 config id"
        );
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct");
        assert_eq!(rebuilt, ZLIB_L6_RAW);
        let exact = parse_deflate_stream_inner(ZLIB_L6_RAW, usize::MAX, false).expect("exact");
        assert_eq!(exact.meta_mode, META_MODE_EXACT);
        assert!(
            parsed.meta.len() * 4 < exact.meta.len(),
            "re-encode meta {} vs exact {}",
            parsed.meta.len(),
            exact.meta.len()
        );

        // Through the codec, inside a ZIP, a GZIP member and a PNG with
        // the zlib stream split over three IDAT chunks.
        let zip = zip_entry(
            "a.js",
            ZLIB_L6_RAW,
            crc32(&plain),
            u32::try_from(plain.len()).expect("fits u32"),
        );
        let mut gzip = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
        gzip.extend_from_slice(ZLIB_L6_RAW);
        gzip.extend_from_slice(&crc32(&plain).to_le_bytes());
        gzip.extend_from_slice(&u32::try_from(plain.len()).expect("fits u32").to_le_bytes());
        let png = png_with_raw_deflate(&plain, ZLIB_L6_RAW, 3);
        for container in [zip, gzip, png] {
            let compressed = compress(CODEC_PRECOMP_DEFLATE, &container).expect("compress");
            assert_eq!(&compressed[..4], b"PCD2");
            let back = decompress(
                CODEC_PRECOMP_DEFLATE,
                &compressed,
                u32::try_from(container.len()).expect("fits u32"),
            )
            .expect("decompress");
            assert_eq!(back, container);
        }
    }

    #[test]
    fn predictor_match_fixed_and_multiblock_round_trip() {
        let payload = sample_text();
        let tokens = predicted_tokens(&payload);
        let split = tokens.len() / 2;
        let (lit, dist) = fixed_encoders();
        let mut bw = BitWriter::new();
        let mut p = 0usize;
        write_fixed_block(
            &mut bw,
            &payload,
            &mut p,
            &tokens[..split],
            false,
            &lit,
            &dist,
        );
        write_fixed_block(
            &mut bw,
            &payload,
            &mut p,
            &tokens[split..],
            true,
            &lit,
            &dist,
        );
        assert_eq!(p, payload.len());
        let raw = bw.finish_with_tail_pad(0).expect("finish");

        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.meta_mode, META_MODE_PREDICTOR);
        assert_eq!(v2_mismatch_count(&parsed.meta), 0);
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct");
        assert_eq!(rebuilt, raw);
    }

    #[test]
    fn predictor_mismatch_stream_round_trips_with_deviations() {
        let payload = sample_text();
        let tokens = predicted_tokens(&payload);
        // Replace one predicted match with a literal followed by the
        // shortened match; the decoded payload is unchanged but the
        // token decisions deviate from the prediction.
        let mut modified = Vec::with_capacity(tokens.len() + 1);
        let mut replaced = false;
        for &tok in &tokens {
            match tok {
                Token::Match { length, distance } if !replaced && length >= 4 => {
                    modified.push(Token::Literal);
                    modified.push(Token::Match {
                        length: length - 1,
                        distance,
                    });
                    replaced = true;
                }
                other => modified.push(other),
            }
        }
        assert!(replaced, "payload has a match of length >= 4");

        let (lit, dist) = fixed_encoders();
        let mut bw = BitWriter::new();
        let mut p = 0usize;
        write_fixed_block(&mut bw, &payload, &mut p, &modified, true, &lit, &dist);
        assert_eq!(p, payload.len());
        let raw = bw.finish_with_tail_pad(0).expect("finish");

        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.meta_mode, META_MODE_PREDICTOR);
        assert!(
            v2_mismatch_count(&parsed.meta) >= 1,
            "deviation stream records the altered token"
        );
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct");
        assert_eq!(rebuilt, raw);

        // Through the codec inside a ZIP container.
        let zip = zip_entry(
            "dev.js",
            &raw,
            crc32(&payload),
            u32::try_from(payload.len()).expect("fits u32"),
        );
        let compressed = compress(CODEC_PRECOMP_DEFLATE, &zip).expect("compress");
        let back = decompress(
            CODEC_PRECOMP_DEFLATE,
            &compressed,
            u32::try_from(zip.len()).expect("fits u32"),
        )
        .expect("decompress");
        assert_eq!(back, zip);
    }

    #[test]
    fn predictor_stored_and_fixed_blocks_round_trip() {
        let payload = sample_text();
        let mut pred = ZlibPredictor::new(&payload);
        let mut block1 = Vec::new();
        let mut p = 0usize;
        for _ in 0..40 {
            let tok = pred.next_token().expect("token");
            assert_eq!(pred.emitted_start(), p);
            block1.push(tok);
            p += tok.output_len();
        }
        // A stored block covering the next 37 raw bytes.
        let stored_len = 37usize;
        let stored = payload[p..p + stored_len].to_vec();
        p += stored_len;
        pred.skip_to(p);
        let mut block3 = Vec::new();
        while p < payload.len() {
            let tok = pred.next_token().expect("token");
            assert_eq!(pred.emitted_start(), p);
            block3.push(tok);
            p += tok.output_len();
        }
        assert_eq!(p, payload.len());

        let (lit, dist) = fixed_encoders();
        let mut bw = BitWriter::new();
        let mut wp = 0usize;
        write_fixed_block(&mut bw, &payload, &mut wp, &block1, false, &lit, &dist);
        assert_eq!(
            wp,
            payload.len() - stored_len - block3.iter().map(|t| t.output_len()).sum::<usize>()
        );
        write_stored_block(&mut bw, &stored, false);
        wp += stored_len;
        write_fixed_block(&mut bw, &payload, &mut wp, &block3, true, &lit, &dist);
        assert_eq!(wp, payload.len());
        let raw = bw.finish_with_tail_pad(0).expect("finish");

        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.meta_mode, META_MODE_PREDICTOR);
        assert_eq!(v2_mismatch_count(&parsed.meta), 0);
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct");
        assert_eq!(rebuilt, raw);
    }

    #[test]
    fn predictor_dynamic_block_round_trips() {
        let payload = sample_text();
        let tokens = predicted_tokens(&payload);
        let mut bw = BitWriter::new();
        let mut p = 0usize;
        write_dynamic_block(&mut bw, &payload, &mut p, &tokens, true);
        assert_eq!(p, payload.len());
        let raw = bw.finish_with_tail_pad(0).expect("finish");

        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.meta_mode, META_MODE_PREDICTOR);
        assert_eq!(v2_mismatch_count(&parsed.meta), 0);
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct");
        assert_eq!(rebuilt, raw);
    }

    #[test]
    fn exact_metadata_fallback_when_predictor_meta_is_larger() {
        // A stream that codes a repetitive payload as literals only:
        // the exact layout is one literal run; the predictor turns
        // every literal into a deviation, so the encoder keeps the
        // exact layout.
        let payload = sample_text();
        let tokens = vec![Token::Literal; payload.len()];
        let (lit, dist) = fixed_encoders();
        let mut bw = BitWriter::new();
        let mut p = 0usize;
        write_fixed_block(&mut bw, &payload, &mut p, &tokens, true, &lit, &dist);
        assert_eq!(p, payload.len());
        let raw = bw.finish_with_tail_pad(0).expect("finish");

        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        assert_eq!(parsed.payload, payload);
        assert_eq!(parsed.meta_mode, META_MODE_EXACT);
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct");
        assert_eq!(rebuilt, raw);
    }

    #[test]
    fn png_split_stream_selects_reencode_mode_and_round_trips() {
        let plain = zlib_l6_plaintext();
        let png = png_with_raw_deflate(&plain, ZLIB_L6_RAW, 3);
        let streams = find_deflate_streams(&png);
        assert_eq!(streams.len(), 1);
        assert_eq!(streams[0].meta_mode, META_MODE_REENCODE);
        let compressed = compress(CODEC_PRECOMP_DEFLATE, &png).expect("compress");
        let back = decompress(
            CODEC_PRECOMP_DEFLATE,
            &compressed,
            u32::try_from(png.len()).expect("fits u32"),
        )
        .expect("decompress");
        assert_eq!(back, png);
    }

    #[test]
    fn pcd1_payloads_still_decode() {
        let plain = zlib_l6_plaintext();
        let parsed =
            parse_deflate_stream_inner(ZLIB_L6_RAW, usize::MAX, false).expect("exact parse");
        assert_eq!(parsed.meta_mode, META_MODE_EXACT);
        let name = "legacy.js";
        let ds = 30 + name.len();
        let buf = zip_entry(
            name,
            ZLIB_L6_RAW,
            crc32(&plain),
            u32::try_from(plain.len()).expect("fits u32"),
        );
        let stream = FoundStream {
            slices: vec![(ds, ZLIB_L6_RAW.len())],
            envelope: (0, buf.len()),
            payload: parsed.payload,
            meta: parsed.meta,
            meta_mode: META_MODE_EXACT,
        };
        let payload =
            build_payload(&buf, std::slice::from_ref(&stream), false).expect("legacy payload");
        let container = encode_container(
            PRECOMP_DEFLATE_MAGIC_V1,
            MODE_TRANSFORMED,
            buf.len(),
            &payload,
            &CodecTunables::default(),
        )
        .expect("legacy container");
        assert_eq!(&container[..4], b"PCD1");
        let back = decompress(
            CODEC_PRECOMP_DEFLATE,
            &container,
            u32::try_from(buf.len()).expect("fits u32"),
        )
        .expect("decode legacy");
        assert_eq!(back, buf);
    }

    fn unhex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0, "even hex length");
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
            .collect()
    }

    const TEXT_LEVELS: [&str; 9] = [
        TEXT_L1, TEXT_L2, TEXT_L3, TEXT_L4, TEXT_L5, TEXT_L6, TEXT_L7, TEXT_L8, TEXT_L9,
    ];
    const MIXED_LEVELS: [&str; 9] = [
        MIXED_L1, MIXED_L2, MIXED_L3, MIXED_L4, MIXED_L5, MIXED_L6, MIXED_L7, MIXED_L8, MIXED_L9,
    ];
    const TEXT_FILTERED: [(u8, &str); 6] = [
        (4, TEXT_L4_FILTERED),
        (5, TEXT_L5_FILTERED),
        (6, TEXT_L6_FILTERED),
        (7, TEXT_L7_FILTERED),
        (8, TEXT_L8_FILTERED),
        (9, TEXT_L9_FILTERED),
    ];
    const MIXED_FILTERED: [(u8, &str); 2] = [(6, MIXED_L6_FILTERED), (9, MIXED_L9_FILTERED)];

    #[test]
    fn every_zlib_level_config_reproduces_real_zlib_streams() {
        let cases: [(&str, &[&str]); 2] =
            [(TEXT_PLAIN, &TEXT_LEVELS), (MIXED_PLAIN, &MIXED_LEVELS)];
        for (plain_hex, fixtures) in cases {
            let plain = unhex(plain_hex);
            for (i, raw_hex) in fixtures.iter().enumerate() {
                let level = u8::try_from(i + 1).expect("level fits u8");
                let raw = unhex(raw_hex);
                let parsed = parse_deflate_blocks(&raw, usize::MAX).expect("parse blocks");
                assert_eq!(parsed.payload, plain, "level {level} payload");
                assert_eq!(parsed.consumed, raw.len(), "level {level} consumed");
                let config = precomp_deflate_v2::zlib_config(level, false).expect("config");
                let built = precomp_deflate_v2::build_v2_meta_with_config(
                    &parsed.payload,
                    &parsed.blocks,
                    parsed.tail_pad,
                    config,
                    usize::MAX,
                )
                .expect("predictor metadata");
                assert!(
                    built.zero_deviations,
                    "zlib level {level} (predictor id {}) must reproduce the real zlib parse with zero deviations",
                    config.id
                );
                let rebuilt = precomp_deflate_v2::reconstruct_v2_stream(
                    raw.len(),
                    &parsed.payload,
                    &built.bytes,
                )
                .expect("reconstruct");
                assert_eq!(rebuilt, raw, "level {level} byte-exact rebuild");
            }
        }
    }

    #[test]
    fn zlib_levels_select_reencode_mode_and_shrink_metadata() {
        let cases: [(&str, &[&str]); 2] =
            [(TEXT_PLAIN, &TEXT_LEVELS), (MIXED_PLAIN, &MIXED_LEVELS)];
        for (plain_hex, fixtures) in cases {
            let plain = unhex(plain_hex);
            for (i, raw_hex) in fixtures.iter().enumerate() {
                let level = i + 1;
                let raw = unhex(raw_hex);
                let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
                assert_eq!(parsed.payload, plain);
                assert_eq!(parsed.meta_mode, META_MODE_REENCODE, "level {level}");
                let exact =
                    parse_deflate_stream_inner(&raw, usize::MAX, false).expect("exact parse");
                assert_eq!(exact.meta_mode, META_MODE_EXACT);
                assert!(
                    parsed.meta.len() < exact.meta.len(),
                    "level {level}: re-encode meta {} vs exact {}",
                    parsed.meta.len(),
                    exact.meta.len()
                );
                assert_eq!(
                    parsed.meta.len(),
                    1,
                    "level {level} carries one config byte"
                );
                let id = v2_predictor_id(&parsed.meta);
                assert!(
                    precomp_deflate_v2::config_by_id(id).is_some(),
                    "config id {id} must be registered"
                );
                let rebuilt = reconstruct_stream(
                    parsed.consumed,
                    &parsed.payload,
                    &parsed.meta,
                    parsed.meta_mode,
                )
                .expect("reconstruct");
                assert_eq!(rebuilt, raw, "level {level}");
            }
        }
    }

    #[test]
    fn zlib_filtered_predictor_reproduces_real_filtered_streams() {
        let cases: [(&str, &[(u8, &str)]); 2] =
            [(TEXT_PLAIN, &TEXT_FILTERED), (MIXED_PLAIN, &MIXED_FILTERED)];
        for (plain_hex, fixtures) in cases {
            let plain = unhex(plain_hex);
            for &(level, raw_hex) in fixtures {
                let raw = unhex(raw_hex);
                let parsed = parse_deflate_blocks(&raw, usize::MAX).expect("parse blocks");
                assert_eq!(parsed.payload, plain);
                let config = precomp_deflate_v2::zlib_config(level, true).expect("config");
                assert!(config.filtered);
                let built = precomp_deflate_v2::build_v2_meta_with_config(
                    &parsed.payload,
                    &parsed.blocks,
                    parsed.tail_pad,
                    config,
                    usize::MAX,
                )
                .expect("predictor metadata");
                assert!(
                    built.zero_deviations,
                    "filtered level {level} zero deviations"
                );
                let rebuilt = precomp_deflate_v2::reconstruct_v2_stream(
                    raw.len(),
                    &parsed.payload,
                    &built.bytes,
                )
                .expect("reconstruct");
                assert_eq!(rebuilt, raw, "filtered level {level} byte-exact rebuild");

                // The per-stream search keeps a Z_FILTERED configuration:
                // the default-strategy predictor finds short matches the
                // filtered encoder discarded, so it cannot reach zero
                // deviations. (Adjacent filtered levels can share the
                // same token stream on one payload, so the winner need
                // not be the same level's id.)
                let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
                assert_eq!(
                    parsed.meta_mode, META_MODE_REENCODE,
                    "filtered level {level}"
                );
                let chosen_id = v2_predictor_id(&parsed.meta);
                let chosen = precomp_deflate_v2::config_by_id(chosen_id).expect("registered id");
                assert!(
                    chosen.filtered,
                    "filtered level {level} must choose a Z_FILTERED config, got id {chosen_id}"
                );
                let rebuilt = reconstruct_stream(
                    parsed.consumed,
                    &parsed.payload,
                    &parsed.meta,
                    parsed.meta_mode,
                )
                .expect("reconstruct stream");
                assert_eq!(rebuilt, raw);
            }
        }
    }

    #[test]
    fn png_idat_streams_from_other_zlib_configs_round_trip() {
        let cases = [
            (TEXT_PLAIN, TEXT_L9),
            (TEXT_PLAIN, TEXT_L6_FILTERED),
            (MIXED_PLAIN, MIXED_L1),
        ];
        for (plain_hex, raw_hex) in cases {
            let plain = unhex(plain_hex);
            let raw = unhex(raw_hex);
            let png = png_with_raw_deflate(&plain, &raw, 3);
            let streams = find_deflate_streams(&png);
            assert_eq!(streams.len(), 1);
            assert_eq!(streams[0].meta_mode, META_MODE_REENCODE);
            let compressed = compress(CODEC_PRECOMP_DEFLATE, &png).expect("compress");
            let back = decompress(
                CODEC_PRECOMP_DEFLATE,
                &compressed,
                u32::try_from(png.len()).expect("fits u32"),
            )
            .expect("decompress");
            assert_eq!(back, png);
        }
    }

    #[test]
    fn predictor_meta_fails_closed_on_unknown_ids_and_truncation() {
        let raw = unhex(TEXT_L9);
        let parsed = parse_deflate_blocks(&raw, usize::MAX).expect("parse blocks");
        let config = precomp_deflate_v2::zlib_config(9, false).expect("config");
        let built = precomp_deflate_v2::build_v2_meta_with_config(
            &parsed.payload,
            &parsed.blocks,
            parsed.tail_pad,
            config,
            usize::MAX,
        )
        .expect("predictor metadata");
        let meta = &built.bytes;
        for bad in [0u8, 16, 17, 99, 255] {
            let mut mutated = meta.clone();
            mutated[0] = bad;
            let r = precomp_deflate_v2::reconstruct_v2_stream(
                parsed.consumed,
                &parsed.payload,
                &mutated,
            );
            assert!(r.is_err(), "predictor id {bad} must be rejected");
        }
        // Every strict prefix of a valid metadata blob must error, never panic.
        for cut in 0..meta.len() {
            let r = precomp_deflate_v2::reconstruct_v2_stream(
                parsed.consumed,
                &parsed.payload,
                &meta[..cut],
            );
            assert!(r.is_err(), "metadata prefix {cut} must fail");
        }
        // Swapping in any other registered predictor id cannot panic.
        for config in precomp_deflate_v2::PREDICTOR_CONFIGS {
            let mut mutated = meta.clone();
            mutated[0] = config.id;
            let _ = precomp_deflate_v2::reconstruct_v2_stream(
                parsed.consumed,
                &parsed.payload,
                &mutated,
            );
        }
    }

    #[test]
    fn reencode_meta_fails_closed_on_bad_config_ids_and_shapes() {
        let raw = unhex(TEXT_L9);
        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        assert_eq!(parsed.meta_mode, META_MODE_REENCODE);
        for bad in [0u8, 16, 17, 99, 255] {
            let r =
                reconstruct_stream(parsed.consumed, &parsed.payload, &[bad], META_MODE_REENCODE);
            assert!(r.is_err(), "config id {bad} must be rejected");
        }
        for malformed in [Vec::new(), vec![1, 2], vec![0, 0, 0]] {
            let r = reconstruct_stream(
                parsed.consumed,
                &parsed.payload,
                &malformed,
                META_MODE_REENCODE,
            );
            assert!(r.is_err(), "malformed reencode meta must be rejected");
        }
        // A payload that does not re-encode to the claimed stream length
        // must fail closed rather than return a short/long stream.
        let r = reconstruct_stream(
            parsed.consumed + 1,
            &parsed.payload,
            &parsed.meta,
            META_MODE_REENCODE,
        );
        assert!(r.is_err());
    }

    #[test]
    fn non_default_candidates_abort_on_dense_deviations() {
        // Literals-only stream: every predictor deviates on nearly every
        // token. The default L6 candidate keeps the #614 full evaluation;
        // the additional candidates abort through the mismatch-rate guard.
        let payload = sample_text();
        let tokens = vec![Token::Literal; payload.len()];
        let (lit, dist) = fixed_encoders();
        let mut bw = BitWriter::new();
        let mut p = 0usize;
        write_fixed_block(&mut bw, &payload, &mut p, &tokens, true, &lit, &dist);
        assert_eq!(p, payload.len());
        let raw = bw.finish_with_tail_pad(0).expect("finish");
        let parsed = parse_deflate_blocks(&raw, usize::MAX).expect("blocks");
        let zlib6 = precomp_deflate_v2::zlib_config(6, false).expect("zlib6 config");
        let zlib4 = precomp_deflate_v2::zlib_config(4, false).expect("zlib4 config");
        let dense = precomp_deflate_v2::build_v2_meta_with_config(
            &parsed.payload,
            &parsed.blocks,
            parsed.tail_pad,
            zlib6,
            usize::MAX,
        )
        .expect("default candidate keeps the full evaluation");
        assert!(!dense.zero_deviations);
        let aborted = precomp_deflate_v2::build_v2_meta_with_config(
            &parsed.payload,
            &parsed.blocks,
            parsed.tail_pad,
            zlib4,
            usize::MAX,
        );
        assert!(
            aborted.is_none(),
            "non-default candidates must abort on dense deviations"
        );
    }

    #[test]
    fn predictor_search_is_deterministic() {
        let plain = unhex(MIXED_PLAIN);
        let raw = unhex(MIXED_L9);
        let zip = zip_entry(
            "det.js",
            &raw,
            crc32(&plain),
            u32::try_from(plain.len()).expect("fits u32"),
        );
        let a = compress(CODEC_PRECOMP_DEFLATE, &zip).expect("compress a");
        let b = compress(CODEC_PRECOMP_DEFLATE, &zip).expect("compress b");
        assert_eq!(a, b);
        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        let reparsed = parse_deflate_stream(&raw, usize::MAX).expect("reparse");
        assert_eq!(parsed.meta, reparsed.meta);
        assert_eq!(parsed.meta_mode, META_MODE_REENCODE);
    }

    use crate::codec::precomp_deflate_reencode_fixtures as rf;

    fn reencode_text_lines(lines: usize) -> Vec<u8> {
        let mut s = String::new();
        for i in 0..lines {
            s.push_str(&format!(
                "function button_{}(value) {{ return value + {}; }} // html line {}\n",
                i % 13,
                i,
                i
            ));
        }
        s.into_bytes()
    }

    fn reencode_xorshift(n: usize) -> Vec<u8> {
        let mut s: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            out.push((s & 0xFF) as u8);
        }
        out
    }

    fn reencode_tiny(n: usize) -> Vec<u8> {
        (0..n).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect()
    }

    /// Check one reference stream end to end: the re-encoder with the
    /// expected zlib configuration must reproduce it byte-for-byte, and
    /// the parser must pick meta mode 2 with the one-byte config id.
    fn assert_reencode_fixture(
        name: &str,
        payload: &[u8],
        raw_hex: &str,
        level: u8,
        filtered: bool,
    ) {
        let raw = unhex(raw_hex);
        let config = precomp_deflate_v2::zlib_config(level, filtered).expect("config");
        let encoded = super::super::precomp_deflate_enc::encode_deflate_stream(payload, config)
            .expect("re-encode");
        assert_eq!(
            encoded, raw,
            "{name}: re-encode must match zlib byte-exactly"
        );
        let parsed = parse_deflate_stream(&raw, usize::MAX).expect("parse");
        assert_eq!(parsed.payload, payload, "{name}: payload");
        assert_eq!(parsed.consumed, raw.len(), "{name}: consumed");
        assert_eq!(parsed.meta_mode, META_MODE_REENCODE, "{name}: meta mode");
        assert_eq!(parsed.meta.len(), 1, "{name}: one config id byte");
        assert!(
            precomp_deflate_v2::config_by_id(parsed.meta[0]).is_some(),
            "{name}: config id registered"
        );
        let rebuilt = reconstruct_stream(
            parsed.consumed,
            &parsed.payload,
            &parsed.meta,
            parsed.meta_mode,
        )
        .expect("reconstruct");
        assert_eq!(rebuilt, raw, "{name}: byte-exact rebuild");
    }

    #[test]
    fn reencode_matches_real_zlib_streams_across_configs() {
        assert_reencode_fixture("empty_l6", &[], rf::EMPTY_L6, 6, false);
        assert_reencode_fixture("tiny1_l6", &reencode_tiny(1), rf::TINY1_L6, 6, false);
        assert_reencode_fixture("tiny3_l9", &reencode_tiny(3), rf::TINY3_L9, 9, false);
        assert_reencode_fixture("tiny10_l4", &reencode_tiny(10), rf::TINY10_L4, 4, false);
        assert_reencode_fixture("tiny32_l6", &reencode_tiny(32), rf::TINY32_L6, 6, false);
        let rand = reencode_xorshift(20_000);
        assert_reencode_fixture("rand20k_l6", &rand, rf::RAND20K_L6, 6, false);
    }

    #[test]
    fn reencode_matches_real_zlib_multiblock_streams() {
        let text = reencode_text_lines(2000);
        assert_eq!(text.len(), 134_240);
        assert_reencode_fixture("bigtext_l1", &text, rf::BIGTEXT_L1, 1, false);
        assert_reencode_fixture("bigtext_l6", &text, rf::BIGTEXT_L6, 6, false);
        assert_reencode_fixture("bigtext_l9", &text, rf::BIGTEXT_L9, 9, false);
        assert_reencode_fixture("bigtext_l6f", &text, rf::BIGTEXT_L6F, 6, true);
        let mut mixed = Vec::new();
        let chunk = reencode_xorshift(10_000);
        let lines = reencode_text_lines(150);
        for _ in 0..4 {
            mixed.extend_from_slice(&chunk);
            mixed.extend_from_slice(&lines);
        }
        assert_reencode_fixture("mixed_l6", &mixed, rf::MIXED_L6, 6, false);
        let periodic = b"AAAABBBBCCCCDDDD".repeat(400_000);
        assert_eq!(periodic.len(), 6_400_000);
        assert_reencode_fixture("periodic6m_l6", &periodic, rf::PERIODIC6M_L6, 6, false);
    }

    #[test]
    fn reencode_container_round_trip_multiblock_gzip() {
        let text = reencode_text_lines(2000);
        let raw = unhex(rf::BIGTEXT_L6);
        let mut gzip = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
        gzip.extend_from_slice(&raw);
        gzip.extend_from_slice(&crc32(&text).to_le_bytes());
        gzip.extend_from_slice(&u32::try_from(text.len()).expect("fits u32").to_le_bytes());
        let compressed = compress(CODEC_PRECOMP_DEFLATE, &gzip).expect("compress");
        assert_eq!(&compressed[..4], b"PCD2");
        let back = decompress(
            CODEC_PRECOMP_DEFLATE,
            &compressed,
            u32::try_from(gzip.len()).expect("fits u32"),
        )
        .expect("decompress");
        assert_eq!(back, gzip);
    }

    #[test]
    fn reencode_does_not_change_non_matching_data() {
        // Inputs with no deflate stream must still be rejected so the
        // writer falls back to its general codecs (zero regression).
        let data: Vec<u8> = (0..4096).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
        assert!(compress(CODEC_PRECOMP_DEFLATE, &data).is_err());
    }

    #[test]
    fn reencode_container_truncations_and_mutations_fail_closed() {
        // Smallest PCD2 mode-2 container: a gzip member carrying zlib's
        // empty raw DEFLATE stream (03 00), padded to the 64-byte
        // scanner threshold. Every truncation and single-byte mutation
        // must return an error (never panic, never a wrong answer).
        let mut gzip = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03];
        gzip.extend_from_slice(&unhex(rf::EMPTY_L6));
        gzip.extend_from_slice(&0u32.to_le_bytes());
        gzip.extend_from_slice(&0u32.to_le_bytes());
        gzip.resize(80, 0);
        let compressed = compress(CODEC_PRECOMP_DEFLATE, &gzip).expect("compress empty");
        assert_eq!(&compressed[..4], b"PCD2");
        let expected = u32::try_from(gzip.len()).expect("fits u32");
        for cut in 0..compressed.len() {
            let r = decompress(CODEC_PRECOMP_DEFLATE, &compressed[..cut], expected);
            assert!(r.is_err(), "truncation at {cut} must fail closed");
        }
        for i in 0..compressed.len() {
            for xor in [0x01u8, 0x40, 0x80, 0xFF] {
                let mut mutated = compressed.clone();
                mutated[i] ^= xor;
                let _ = decompress(CODEC_PRECOMP_DEFLATE, &mutated, expected);
            }
        }
        for wrong_len in [0u32, 1, 79, 81] {
            let r = decompress(CODEC_PRECOMP_DEFLATE, &compressed, wrong_len);
            assert!(r.is_err(), "wrong expected_len {wrong_len} must fail");
        }
    }
}
