//! Pure-Rust DwarFS reader for `limni convert`.
//!
//! Reads DwarFS images in the v2.3–v2.6 on-disk format as written by
//! `mkdwarfs` (upstream DwarFS 0.5–0.16, default "legacy-thrift" /
//! Frozen2 metadata):
//!
//! - the section stream: 64-byte section headers (magic `DWARFS`,
//!   version, SHA-512/256 slow hash, XXH3-64 fast hash, section number,
//!   type, compression, payload length) with `BLOCK`, `METADATA_V2_SCHEMA`,
//!   `METADATA_V2`, `HISTORY` and `SECTION_INDEX` sections;
//! - the Frozen2 metadata schema: the schema section is Apache-Thrift
//!   compact-protocol encoded (`Schema { layouts, root_layout,
//!   file_version = 1 }`); the metadata section is bit-packed Frozen2
//!   laid out by that schema, decoded schema-driven so unknown fields
//!   added by newer writers are skipped rather than misread;
//! - packed tables: delta-compressed chunk table / directory
//!   `first_entry` / shared-files table, compact string tables
//!   (`compact_names`, `compact_symlinks`) with optional FSST symbol
//!   coding, and the sparse-file hole encoding (`hole_block_index` +
//!   `large_hole_size`);
//! - section payload compression: none, zstd, lzma (xz container), lz4
//!   (raw block, also lz4hc), brotli. FLAC and Rice++ payloads are
//!   refused with a named error.
//!
//! Format references: DwarFS `doc/dwarfs-format.md`, the metadata
//! thrift schema (`thrift/metadata.thrift`), fbthrift's Frozen2 layout
//! and the Linux-visible DwarFS reader behaviour.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::rc::Rc;

/// Section header length in bytes.
const HEADER_LEN: usize = 64;
/// Section magic (`DWARFS`).
const MAGIC: &[u8; 6] = b"DWARFS";
/// Highest DwarFS minor version this reader accepts (2.5 written,
/// 2.6 accepted as backward-compatible per the format spec).
const MAX_MINOR: u8 = 6;
/// Lowest DwarFS minor version with the modern metadata layout
/// (`dir_entries` + `chunk_table`).
const MIN_MINOR: u8 = 3;

/// Section types.
const ST_BLOCK: u16 = 0;
const ST_METADATA_V2_SCHEMA: u16 = 7;
const ST_METADATA_V2: u16 = 8;
const ST_SECTION_INDEX: u16 = 9;
const ST_HISTORY: u16 = 10;

/// Compression algorithms.
const CA_NONE: u16 = 0;
const CA_LZMA: u16 = 1;
const CA_ZSTD: u16 = 2;
const CA_LZ4: u16 = 3;
const CA_LZ4HC: u16 = 4;
const CA_BROTLI: u16 = 5;
const CA_FLAC: u16 = 6;
const CA_RICEPP: u16 = 7;

/// Ceiling on a decompressed metadata schema section (sanity guard).
const MAX_SCHEMA_SIZE: usize = 64 * 1024 * 1024;
/// Ceiling on a decompressed metadata section (sanity guard).
const MAX_METADATA_SIZE: usize = 1024 * 1024 * 1024;
/// Ceiling on a single data block (sanity guard).
const MAX_BLOCK_SIZE: u32 = 1024 * 1024 * 1024;

/// DwarFS reader error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DwarFsError(String);

impl DwarFsError {
    fn new(reason: impl Into<String>) -> Self {
        Self(reason.into())
    }
}

impl fmt::Display for DwarFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DwarFsError {}

type Result<T> = std::result::Result<T, DwarFsError>;

fn err(what: &str, reason: impl Into<String>) -> DwarFsError {
    DwarFsError::new(format!("dwarfs: {what}: {}", reason.into()))
}

// ===========================================================================
// XXH3-64 (the section fast checksum), unseeded
// ===========================================================================

const XXH_PRIME32_1: u64 = 0x9E37_79B1;
const XXH_PRIME32_2: u64 = 0x85EB_CA77;
const XXH_PRIME32_3: u64 = 0xC2B2_AE3D;
const XXH_PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;
const PRIME_MX1: u64 = 0x1656_6791_9E37_79F9;
const PRIME_MX2: u64 = 0x9FB2_1C65_1E98_DF25;

const XXH3_SECRET: [u8; 192] = [
    0xb8, 0xfe, 0x6c, 0x39, 0x23, 0xa4, 0x4b, 0xbe, 0x7c, 0x01, 0x81, 0x2c, 0xf7, 0x21, 0xad, 0x1c,
    0xde, 0xd4, 0x6d, 0xe9, 0x83, 0x90, 0x97, 0xdb, 0x72, 0x40, 0xa4, 0xa4, 0xb7, 0xb3, 0x67, 0x1f,
    0xcb, 0x79, 0xe6, 0x4e, 0xcc, 0xc0, 0xe5, 0x78, 0x82, 0x5a, 0xd0, 0x7d, 0xcc, 0xff, 0x72, 0x21,
    0xb8, 0x08, 0x46, 0x74, 0xf7, 0x43, 0x24, 0x8e, 0xe0, 0x35, 0x90, 0xe6, 0x81, 0x3a, 0x26, 0x4c,
    0x3c, 0x28, 0x52, 0xbb, 0x91, 0xc3, 0x00, 0xcb, 0x88, 0xd0, 0x65, 0x8b, 0x1b, 0x53, 0x2e, 0xa3,
    0x71, 0x64, 0x48, 0x97, 0xa2, 0x0d, 0xf9, 0x4e, 0x38, 0x19, 0xef, 0x46, 0xa9, 0xde, 0xac, 0xd8,
    0xa8, 0xfa, 0x76, 0x3f, 0xe3, 0x9c, 0x34, 0x3f, 0xf9, 0xdc, 0xbb, 0xc7, 0xc7, 0x0b, 0x4f, 0x1d,
    0x8a, 0x51, 0xe0, 0x4b, 0xcd, 0xb4, 0x59, 0x31, 0xc8, 0x9f, 0x7e, 0xc9, 0xd9, 0x78, 0x73, 0x64,
    0xea, 0xc5, 0xac, 0x83, 0x34, 0xd3, 0xeb, 0xc3, 0xc5, 0x81, 0xa0, 0xff, 0xfa, 0x13, 0x63, 0xeb,
    0x17, 0x0d, 0xdd, 0x51, 0xb7, 0xf0, 0xda, 0x49, 0xd3, 0x16, 0x55, 0x26, 0x29, 0xd4, 0x68, 0x9e,
    0x2b, 0x16, 0xbe, 0x58, 0x7d, 0x47, 0xa1, 0xfc, 0x8f, 0xf8, 0xb8, 0xd1, 0x7a, 0xd0, 0x31, 0xce,
    0x45, 0xcb, 0x3a, 0x8f, 0x95, 0x16, 0x04, 0x28, 0xaf, 0xd7, 0xfb, 0xca, 0xbb, 0x4b, 0x40, 0x7e,
];

fn rd64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn sec(off: usize) -> u64 {
    rd64(&XXH3_SECRET, off)
}

fn mul128_fold64(lhs: u64, rhs: u64) -> u64 {
    let product = u128::from(lhs) * u128::from(rhs);
    (product as u64) ^ ((product >> 64) as u64)
}

fn xxh64_avalanche(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(XXH_PRIME64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(XXH_PRIME64_3);
    h ^ (h >> 32)
}

fn xxh3_avalanche(mut h: u64) -> u64 {
    h ^= h >> 37;
    h = h.wrapping_mul(PRIME_MX1);
    h ^ (h >> 32)
}

fn xxh3_rrmxmx(mut h: u64, len: u64) -> u64 {
    h ^= h.rotate_left(49) ^ h.rotate_left(24);
    h = h.wrapping_mul(PRIME_MX2);
    h ^= (h >> 35).wrapping_add(len);
    h = h.wrapping_mul(PRIME_MX2);
    h ^ (h >> 28)
}

fn xxh3_mix16b(input: &[u8], secret_off: usize) -> u64 {
    let lo = rd64(input, 0) ^ sec(secret_off);
    let hi = rd64(input, 8) ^ sec(secret_off + 8);
    mul128_fold64(lo, hi)
}

fn xxh3_len_0to16(input: &[u8]) -> u64 {
    let len = input.len();
    if len > 8 {
        let bitflip1 = sec(24) ^ sec(32);
        let bitflip2 = sec(40) ^ sec(48);
        let input_lo = rd64(input, 0) ^ bitflip1;
        let input_hi = rd64(input, len - 8) ^ bitflip2;
        let acc = (len as u64)
            .wrapping_add(input_lo.swap_bytes())
            .wrapping_add(input_hi)
            .wrapping_add(mul128_fold64(input_lo, input_hi));
        return xxh3_avalanche(acc);
    }
    if len >= 4 {
        let input1 = u64::from(rd32(input, 0));
        let input2 = u64::from(rd32(input, len - 4));
        let bitflip = sec(8) ^ sec(16);
        let input64 = input2.wrapping_add(input1 << 32);
        let keyed = input64 ^ bitflip;
        return xxh3_rrmxmx(keyed, len as u64);
    }
    if len > 0 {
        let c1 = u64::from(input[0]);
        let c2 = u64::from(input[len >> 1]);
        let c3 = u64::from(input[len - 1]);
        let combined = (c1 << 16) | (c2 << 24) | c3 | ((len as u64) << 8);
        let bitflip = u64::from(rd32(&XXH3_SECRET, 0) ^ rd32(&XXH3_SECRET, 4));
        return xxh64_avalanche(combined ^ bitflip);
    }
    xxh64_avalanche(sec(56) ^ sec(64))
}

fn xxh3_len_17to128(input: &[u8]) -> u64 {
    let len = input.len();
    let mut acc = (len as u64).wrapping_mul(XXH_PRIME64_1);
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = acc.wrapping_add(xxh3_mix16b(&input[48..], 96));
                acc = acc.wrapping_add(xxh3_mix16b(&input[len - 64..], 112));
            }
            acc = acc.wrapping_add(xxh3_mix16b(&input[32..], 64));
            acc = acc.wrapping_add(xxh3_mix16b(&input[len - 48..], 80));
        }
        acc = acc.wrapping_add(xxh3_mix16b(&input[16..], 32));
        acc = acc.wrapping_add(xxh3_mix16b(&input[len - 32..], 48));
    }
    acc = acc.wrapping_add(xxh3_mix16b(input, 0));
    acc = acc.wrapping_add(xxh3_mix16b(&input[len - 16..], 16));
    xxh3_avalanche(acc)
}

fn xxh3_len_129to240(input: &[u8]) -> u64 {
    let len = input.len();
    let mut acc = (len as u64).wrapping_mul(XXH_PRIME64_1);
    for i in 0..8 {
        acc = acc.wrapping_add(xxh3_mix16b(&input[16 * i..], 16 * i));
    }
    let mut acc_end = xxh3_mix16b(&input[len - 16..], 136 - 17);
    acc = xxh3_avalanche(acc);
    for i in 8..(len / 16) {
        acc_end = acc_end.wrapping_add(xxh3_mix16b(&input[16 * i..], 16 * (i - 8) + 3));
    }
    xxh3_avalanche(acc.wrapping_add(acc_end))
}

fn xxh3_accumulate_512(acc: &mut [u64; 8], input: &[u8], secret: &[u8]) {
    for lane in 0..8 {
        let data_val = rd64(input, lane * 8);
        let data_key = data_val ^ rd64(secret, lane * 8);
        acc[lane ^ 1] = acc[lane ^ 1].wrapping_add(data_val);
        acc[lane] =
            acc[lane].wrapping_add((u64::from(data_key as u32)).wrapping_mul(data_key >> 32));
    }
}

fn xxh3_scramble(acc: &mut [u64; 8], secret: &[u8]) {
    for lane in 0..8 {
        let key64 = rd64(secret, lane * 8);
        let mut acc64 = acc[lane];
        acc64 ^= acc64 >> 47;
        acc64 ^= key64;
        acc64 = acc64.wrapping_mul(XXH_PRIME32_1);
        acc[lane] = acc64;
    }
}

fn xxh3_long(input: &[u8]) -> u64 {
    const STRIPE_LEN: usize = 64;
    const SECRET_CONSUME_RATE: usize = 8;
    let secret_len = XXH3_SECRET.len();
    let nb_stripes_per_block = (secret_len - STRIPE_LEN) / SECRET_CONSUME_RATE;
    let block_len = STRIPE_LEN * nb_stripes_per_block;
    let len = input.len();
    let nb_blocks = (len - 1) / block_len;
    let mut acc: [u64; 8] = [
        XXH_PRIME32_3,
        XXH_PRIME64_1,
        XXH_PRIME64_2,
        XXH_PRIME64_3,
        XXH_PRIME64_4,
        XXH_PRIME32_2,
        XXH_PRIME64_5,
        XXH_PRIME32_1,
    ];
    for n in 0..nb_blocks {
        let block = &input[n * block_len..];
        for s in 0..nb_stripes_per_block {
            xxh3_accumulate_512(
                &mut acc,
                &block[s * STRIPE_LEN..],
                &XXH3_SECRET[s * SECRET_CONSUME_RATE..],
            );
        }
        xxh3_scramble(&mut acc, &XXH3_SECRET[secret_len - STRIPE_LEN..]);
    }
    let nb_stripes = ((len - 1) - block_len * nb_blocks) / STRIPE_LEN;
    let tail = &input[nb_blocks * block_len..];
    for s in 0..nb_stripes {
        xxh3_accumulate_512(
            &mut acc,
            &tail[s * STRIPE_LEN..],
            &XXH3_SECRET[s * SECRET_CONSUME_RATE..],
        );
    }
    let last = &input[len - STRIPE_LEN..];
    xxh3_accumulate_512(&mut acc, last, &XXH3_SECRET[secret_len - STRIPE_LEN - 7..]);
    let mut result = (len as u64).wrapping_mul(XXH_PRIME64_1);
    for i in 0..4 {
        let s = &XXH3_SECRET[11 + i * 16..];
        result = result.wrapping_add(mul128_fold64(
            acc[2 * i] ^ rd64(s, 0),
            acc[2 * i + 1] ^ rd64(s, 8),
        ));
    }
    xxh3_avalanche(result)
}

/// Unseeded XXH3-64, the DwarFS section fast checksum.
fn xxh3_64(input: &[u8]) -> u64 {
    let len = input.len();
    if len <= 16 {
        xxh3_len_0to16(input)
    } else if len <= 128 {
        xxh3_len_17to128(input)
    } else if len <= 240 {
        xxh3_len_129to240(input)
    } else {
        xxh3_long(input)
    }
}

// ===========================================================================
// Section headers and section payloads
// ===========================================================================

#[derive(Clone, Copy, Debug)]
struct SectionHeader {
    /// Absolute file offset of the section header.
    offset: u64,
    /// Section number as stored.
    number: u32,
    /// Section type.
    section_type: u16,
    /// Compression algorithm.
    compression: u16,
    /// Payload length (compressed size) in bytes.
    payload_size: u64,
    /// Stored fast checksum (XXH3-64 over the header tail + payload).
    fast_hash: [u8; 8],
}

fn compression_name(algo: u16) -> &'static str {
    match algo {
        CA_NONE => "none",
        CA_LZMA => "lzma",
        CA_ZSTD => "zstd",
        CA_LZ4 => "lz4",
        CA_LZ4HC => "lz4hc",
        CA_BROTLI => "brotli",
        CA_FLAC => "flac",
        CA_RICEPP => "ricepp",
        _ => "unknown",
    }
}

fn parse_section_header(data: &[u8], offset: usize) -> Result<SectionHeader> {
    if data.len().saturating_sub(offset) < HEADER_LEN {
        return Err(err("section", format!("header at {offset} is truncated")));
    }
    let h = &data[offset..offset + HEADER_LEN];
    if &h[0..6] != MAGIC {
        return Err(err(
            "section",
            format!("bad section magic at offset {offset}"),
        ));
    }
    let major = h[6];
    let minor = h[7];
    if major != 2 || !(MIN_MINOR..=MAX_MINOR).contains(&minor) {
        return Err(DwarFsError::new(format!(
            "dwarfs: unsupported DwarFS version {major}.{minor} \
             (supported: 2.{MIN_MINOR}..=2.{MAX_MINOR})"
        )));
    }
    let mut fast_hash = [0u8; 8];
    fast_hash.copy_from_slice(&h[40..48]);
    Ok(SectionHeader {
        offset: offset as u64,
        number: rd32(h, 48),
        section_type: u16::from_le_bytes([h[52], h[53]]),
        compression: u16::from_le_bytes([h[54], h[55]]),
        payload_size: rd64(h, 56),
        fast_hash,
    })
}

/// Scan the section stream from offset 0 to the end of the image,
/// checking every header's magic/version and payload bounds.
fn scan_sections(data: &[u8]) -> Result<Vec<SectionHeader>> {
    let mut sections = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let h = parse_section_header(data, off)?;
        let payload_end = off
            .checked_add(HEADER_LEN)
            .and_then(|v| v.checked_add(usize::try_from(h.payload_size).ok()?))
            .ok_or_else(|| err("section", "section payload length overflows"))?;
        if payload_end > data.len() {
            return Err(err(
                "section",
                format!("section {} payload runs past end of image", h.number),
            ));
        }
        sections.push(h);
        off = payload_end;
    }
    if off != data.len() {
        return Err(err(
            "section",
            "section stream does not end at end of image",
        ));
    }
    Ok(sections)
}

/// Decompress a section payload with the recorded algorithm, bounded
/// by `limit` output bytes.
fn decompress_section(algo: u16, payload: &[u8], limit: usize) -> Result<Vec<u8>> {
    let out = match algo {
        CA_NONE => {
            if payload.len() > limit {
                return Err(err(
                    "section",
                    format!(
                        "uncompressed payload {} exceeds limit {limit}",
                        payload.len()
                    ),
                ));
            }
            payload.to_vec()
        }
        CA_ZSTD => omnizip::zstd::decompress(payload, u32::try_from(limit).unwrap_or(u32::MAX))
            .map_err(|e| err("zstd", e.to_string()))?,
        CA_LZMA => omnizip::lzma::xz_decompress(payload).map_err(|e| err("lzma", e.to_string()))?,
        CA_LZ4 | CA_LZ4HC => {
            // DwarFS prefixes the raw LZ4 block with the uncompressed
            // size as a little-endian u32.
            let (prefix, block) = payload
                .split_at_checked(4)
                .ok_or_else(|| err("lz4", "payload is shorter than the size prefix"))?;
            let uncompressed =
                u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
            if uncompressed > limit {
                return Err(err(
                    "lz4",
                    format!("declared size {uncompressed} exceeds limit {limit}"),
                ));
            }
            omnizip::lz4::block::decompress_block(block, uncompressed).map_err(|e| err("lz4", e))?
        }
        CA_BROTLI => {
            // DwarFS prefixes the Brotli stream with a LEB128 varint
            // holding the uncompressed size.
            let mut pos = 0usize;
            let mut size = 0u64;
            let mut shift = 0u32;
            loop {
                let b = *payload
                    .get(pos)
                    .ok_or_else(|| err("brotli", "truncated uncompressed-size varint"))?;
                pos += 1;
                if shift >= 64 || (shift == 63 && b > 1) {
                    return Err(err("brotli", "uncompressed-size varint overflows u64"));
                }
                size |= u64::from(b & 0x7F) << shift;
                if b & 0x80 == 0 {
                    break;
                }
                shift += 7;
            }
            let declared = usize::try_from(size)
                .map_err(|_| err("brotli", "uncompressed size exceeds usize"))?;
            if declared > limit {
                return Err(err(
                    "brotli",
                    format!("declared size {declared} exceeds limit {limit}"),
                ));
            }
            let decoded =
                omnizip::brotli::decoder::decode(&payload[pos..]).map_err(|e| err("brotli", e))?;
            if decoded.len() != declared {
                return Err(err(
                    "brotli",
                    format!("decoded {} bytes, declared {declared}", decoded.len()),
                ));
            }
            decoded
        }
        other => {
            return Err(DwarFsError::new(format!(
                "dwarfs: section compression {} ({}) is not supported by the built-in reader",
                other,
                compression_name(other)
            )))
        }
    };
    if out.len() > limit {
        return Err(err(
            "section",
            format!("decompressed payload {} exceeds limit {limit}", out.len()),
        ));
    }
    Ok(out)
}

// ===========================================================================
// Schema: Apache Thrift compact protocol (fbthrift flavour)
// ===========================================================================

/// Compact-protocol value tags.
const CT_STOP: u8 = 0;
const CT_TRUE: u8 = 1;
const CT_FALSE: u8 = 2;
const CT_BYTE: u8 = 3;
const CT_I16: u8 = 4;
const CT_I32: u8 = 5;
const CT_I64: u8 = 6;
const CT_DOUBLE: u8 = 7;
const CT_BINARY: u8 = 8;
const CT_LIST: u8 = 9;
const CT_SET: u8 = 10;
const CT_MAP: u8 = 11;
const CT_STRUCT: u8 = 12;
const CT_FLOAT: u8 = 13;

struct Compact<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Compact<'a> {
    fn byte(&mut self) -> Result<u8> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| err("schema", "unexpected end of compact-protocol input"))?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| err("schema", "length overflow"))?;
        let out = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| err("schema", "truncated compact-protocol value"))?;
        self.pos = end;
        Ok(out)
    }

    fn varint(&mut self) -> Result<u64> {
        let mut x = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            x |= u64::from(b & 0x7F) << (7 * i);
            if b & 0x80 == 0 {
                return Ok(x);
            }
        }
        Err(err("schema", "varint is too long"))
    }

    fn zigzag(&mut self) -> Result<i64> {
        let x = self.varint()?;
        Ok(((x >> 1) as i64) ^ -((x & 1) as i64))
    }

    fn zigzag32(&mut self) -> Result<i32> {
        let x = self.varint()?;
        Ok(((x >> 1) as i32) ^ -((x & 1) as i32))
    }

    /// Read a struct's fields, calling `f` with the 1-based field id and
    /// the field's compact type nibble. `f` consumes the value (or
    /// calls `skip`).
    fn struct_fields(&mut self, mut f: impl FnMut(&mut Self, i16, u8) -> Result<()>) -> Result<()> {
        let mut field_id: i16 = 0;
        loop {
            let b = self.byte()?;
            if b == CT_STOP {
                return Ok(());
            }
            let delta = i16::from(b >> 4);
            let tag = b & 0x0F;
            field_id = if delta != 0 {
                field_id
                    .checked_add(delta)
                    .ok_or_else(|| err("schema", "field id overflow"))?
            } else {
                let id = self.zigzag()?;
                i16::try_from(id).map_err(|_| err("schema", "field id out of i16 range"))?
            };
            if tag > CT_FLOAT {
                return Err(err("schema", format!("invalid compact type tag {tag}")));
            }
            f(self, field_id, tag)?;
        }
    }

    /// Read a map header: `(len, key_type, value_type)`.
    fn map_header(&mut self) -> Result<(u32, u8, u8)> {
        let len = u32::try_from(self.varint()?).map_err(|_| err("schema", "map too long"))?;
        if len == 0 {
            return Ok((0, 0, 0));
        }
        // Every entry needs at least one byte of encoding; a length
        // above the remaining input is corrupt (and a DoS guard).
        if len as usize > self.buf.len().saturating_sub(self.pos) {
            return Err(err("schema", "map length exceeds input"));
        }
        let kv = self.byte()?;
        let ktype = kv >> 4;
        let vtype = kv & 0x0F;
        if ktype > CT_FLOAT || vtype > CT_FLOAT {
            return Err(err("schema", "invalid map key/value type"));
        }
        Ok((len, ktype, vtype))
    }

    /// Read a list/set header: `(len, element_type)`.
    fn list_header(&mut self) -> Result<(u32, u8)> {
        let b = self.byte()?;
        let size = u32::from(b >> 4);
        let etype = b & 0x0F;
        let len = if size == 0x0F {
            u32::try_from(self.varint()?).map_err(|_| err("schema", "list too long"))?
        } else {
            size
        };
        if len as usize > self.buf.len().saturating_sub(self.pos) {
            return Err(err("schema", "list length exceeds input"));
        }
        if etype > CT_FLOAT && len > 0 {
            return Err(err("schema", "invalid list element type"));
        }
        Ok((len, etype))
    }

    /// Skip one value of the given compact type. (Booleans inside
    /// containers are a full byte; struct-field booleans are carried by
    /// the type nibble itself.)
    fn skip(&mut self, tag: u8) -> Result<()> {
        match tag {
            CT_TRUE | CT_FALSE => Ok(()),
            CT_BYTE => {
                self.bytes(1)?;
                Ok(())
            }
            CT_I16 | CT_I32 | CT_I64 => {
                self.varint()?;
                Ok(())
            }
            CT_DOUBLE => {
                self.bytes(8)?;
                Ok(())
            }
            CT_FLOAT => {
                self.bytes(4)?;
                Ok(())
            }
            CT_BINARY => {
                let len = usize::try_from(self.varint()?)
                    .map_err(|_| err("schema", "binary length exceeds usize"))?;
                self.bytes(len)?;
                Ok(())
            }
            CT_LIST | CT_SET => {
                let (len, etype) = self.list_header()?;
                for _ in 0..len {
                    self.skip_in_container(etype)?;
                }
                Ok(())
            }
            CT_MAP => {
                let (len, ktype, vtype) = self.map_header()?;
                for _ in 0..len {
                    self.skip_in_container(ktype)?;
                    self.skip_in_container(vtype)?;
                }
                Ok(())
            }
            CT_STRUCT => self.struct_fields(|r, _, t| r.skip(t)),
            other => Err(err("schema", format!("cannot skip compact type {other}"))),
        }
    }

    fn skip_in_container(&mut self, tag: u8) -> Result<()> {
        if tag == CT_TRUE || tag == CT_FALSE {
            // Booleans inside containers are encoded as one byte.
            self.bytes(1)?;
            Ok(())
        } else {
            self.skip(tag)
        }
    }
}

/// One field of a Frozen2 schema layout.
#[derive(Clone, Copy, Debug)]
struct SchemaField {
    layout_id: i16,
    offset: i16,
}

impl SchemaField {
    /// Field bit offset relative to the enclosing struct start: a
    /// non-negative offset is in bytes, a negative offset is directly
    /// in bits.
    fn offset_bits(self) -> u64 {
        if self.offset >= 0 {
            (self.offset as i64 * 8) as u64
        } else {
            (-(i64::from(self.offset))) as u64
        }
    }
}

/// One Frozen2 schema layout.
#[derive(Clone, Debug, Default)]
struct SchemaLayout {
    bits: i16,
    fields: HashMap<i16, SchemaField>,
}

/// The Frozen2 schema parsed from the `METADATA_V2_SCHEMA` section.
#[derive(Clone, Debug)]
struct Schema {
    layouts: HashMap<i16, SchemaLayout>,
    root_layout: i16,
}

fn parse_schema(bytes: &[u8]) -> Result<Schema> {
    let mut r = Compact { buf: bytes, pos: 0 };
    let mut layouts: HashMap<i16, SchemaLayout> = HashMap::new();
    let mut root_layout: i16 = 0;
    let mut file_version: i32 = 0;
    r.struct_fields(|r, id, tag| match id {
        1 => {
            // relax_type_checks: bool (carried by the type nibble).
            if tag != CT_TRUE && tag != CT_FALSE {
                return Err(err("schema", "relax_type_checks is not a bool"));
            }
            Ok(())
        }
        2 => {
            let (len, ktype, vtype) = r.map_header()?;
            if len == 0 {
                return Ok(());
            }
            if ktype != CT_I16 || vtype != CT_STRUCT {
                return Err(err(
                    "schema",
                    format!("layouts map has unexpected types {ktype}/{vtype}"),
                ));
            }
            for _ in 0..len {
                let id = i16::try_from(r.zigzag()?)
                    .map_err(|_| err("schema", "layout id out of i16 range"))?;
                let layout = parse_schema_layout(r)?;
                layouts.insert(id, layout);
            }
            Ok(())
        }
        3 => {
            if tag != CT_I16 && tag != CT_I32 {
                return Err(err("schema", "root_layout is not an integer"));
            }
            root_layout = i16::try_from(r.zigzag()?)
                .map_err(|_| err("schema", "root_layout out of i16 range"))?;
            Ok(())
        }
        4 => {
            if tag != CT_I16 && tag != CT_I32 {
                return Err(err("schema", "file_version is not an integer"));
            }
            file_version = r.zigzag32()?;
            Ok(())
        }
        _ => r.skip(tag),
    })?;
    if r.pos != bytes.len() {
        return Err(err("schema", "trailing bytes after the schema struct"));
    }
    if file_version != 1 {
        return Err(err(
            "schema",
            format!("unsupported schema file_version {file_version}"),
        ));
    }
    if !layouts.contains_key(&root_layout) {
        return Err(err("schema", "root_layout is missing from layouts"));
    }
    validate_schema(&layouts)?;
    Ok(Schema {
        layouts,
        root_layout,
    })
}

fn parse_schema_layout(r: &mut Compact<'_>) -> Result<SchemaLayout> {
    let mut layout = SchemaLayout::default();
    r.struct_fields(|r, id, tag| match id {
        1 => {
            // size (i32) — informational.
            if tag != CT_I16 && tag != CT_I32 {
                return Err(err("schema", "layout size is not an integer"));
            }
            r.zigzag32()?;
            Ok(())
        }
        2 => {
            if tag != CT_I16 && tag != CT_I32 {
                return Err(err("schema", "layout bits is not an integer"));
            }
            layout.bits = i16::try_from(r.zigzag()?)
                .map_err(|_| err("schema", "layout bits out of i16 range"))?;
            Ok(())
        }
        3 => {
            let (len, ktype, vtype) = r.map_header()?;
            if len == 0 {
                return Ok(());
            }
            if ktype != CT_I16 || vtype != CT_STRUCT {
                return Err(err(
                    "schema",
                    format!("fields map has unexpected types {ktype}/{vtype}"),
                ));
            }
            for _ in 0..len {
                let id = i16::try_from(r.zigzag()?)
                    .map_err(|_| err("schema", "field id out of i16 range"))?;
                layout.fields.insert(id, parse_schema_field(r)?);
            }
            Ok(())
        }
        4 => {
            // type_name (string) — informational; validate the tag only.
            if tag != CT_BINARY {
                return Err(err("schema", "layout type_name is not a string"));
            }
            let len = usize::try_from(r.varint()?)
                .map_err(|_| err("schema", "type_name length exceeds usize"))?;
            r.bytes(len)?;
            Ok(())
        }
        _ => r.skip(tag),
    })?;
    Ok(layout)
}

fn parse_schema_field(r: &mut Compact<'_>) -> Result<SchemaField> {
    let mut layout_id: i16 = 0;
    let mut offset: i16 = 0;
    r.struct_fields(|r, id, tag| match id {
        1 => {
            if tag != CT_I16 && tag != CT_I32 {
                return Err(err("schema", "field layout_id is not an integer"));
            }
            layout_id = i16::try_from(r.zigzag()?)
                .map_err(|_| err("schema", "layout_id out of i16 range"))?;
            Ok(())
        }
        2 => {
            if tag != CT_I16 && tag != CT_I32 {
                return Err(err("schema", "field offset is not an integer"));
            }
            offset = i16::try_from(r.zigzag()?)
                .map_err(|_| err("schema", "field offset out of i16 range"))?;
            Ok(())
        }
        _ => r.skip(tag),
    })?;
    Ok(SchemaField { layout_id, offset })
}

/// Validate schema invariants: unique layout/field ids are by-map
/// construction; check width and offset bounds so decoding arithmetic
/// cannot overflow.
fn validate_schema(layouts: &HashMap<i16, SchemaLayout>) -> Result<()> {
    for (id, layout) in layouts {
        if layout.bits < 0 {
            return Err(err(
                "schema",
                format!("layout {id} has negative bit width {}", layout.bits),
            ));
        }
        if layout.fields.is_empty() && layout.bits > 64 {
            return Err(err(
                "schema",
                format!("primitive layout {id} is {} bits wide", layout.bits),
            ));
        }
        for (fid, field) in &layout.fields {
            let Some(fl) = layouts.get(&field.layout_id) else {
                return Err(err(
                    "schema",
                    format!(
                        "layout {id} field {fid} refers to missing layout {}",
                        field.layout_id
                    ),
                ));
            };
            if fl.bits < 0 {
                return Err(err("schema", "field layout has negative width"));
            }
            let off = field.offset_bits();
            let total = off
                .checked_add(fl.bits as u64)
                .filter(|&v| v <= u64::from(u16::MAX))
                .ok_or_else(|| err("schema", "field bit offset overflows"))?;
            let _ = total;
        }
    }
    Ok(())
}

// ===========================================================================
// Frozen2 value decoding driven by the schema
// ===========================================================================

#[derive(Clone, Copy)]
struct Pos<'a> {
    layout: Option<&'a SchemaLayout>,
    bit_offset: u64,
    storage_start: u64,
}

struct Frozen<'a> {
    schema: &'a Schema,
    bytes: &'a [u8],
}

impl<'a> Frozen<'a> {
    fn root(&self) -> Pos<'a> {
        Pos {
            layout: self.schema.layouts.get(&self.schema.root_layout),
            bit_offset: 0,
            storage_start: 0,
        }
    }

    fn field(&self, p: Pos<'a>, field_id: i16) -> Pos<'a> {
        match p.layout.and_then(|l| l.fields.get(&field_id)) {
            Some(field) => Pos {
                layout: self.schema.layouts.get(&field.layout_id),
                bit_offset: p.bit_offset + field.offset_bits(),
                storage_start: p.storage_start,
            },
            None => Pos {
                layout: None,
                bit_offset: p.bit_offset,
                storage_start: p.storage_start,
            },
        }
    }

    fn load_bit(&self, bit: u64) -> Result<bool> {
        let byte = usize::try_from(bit / 8).map_err(|_| err("frozen", "bit offset overflow"))?;
        let b = *self
            .bytes
            .get(byte)
            .ok_or_else(|| err("frozen", "bit read past end of metadata"))?;
        Ok((b >> (bit % 8)) & 1 != 0)
    }

    /// Read `bits` bits (1..=64) little-endian starting at `base_bit`.
    fn load_bits(&self, base_bit: u64, bits: u32) -> Result<u64> {
        if bits == 0 {
            return Ok(0);
        }
        if bits > 64 {
            return Err(err("frozen", "field wider than 64 bits"));
        }
        let byte =
            usize::try_from(base_bit / 8).map_err(|_| err("frozen", "bit offset overflow"))?;
        let bit_start = (base_bit % 8) as u32;
        let needed = ((bit_start + bits) as usize).div_ceil(8);
        let end = byte
            .checked_add(needed)
            .ok_or_else(|| err("frozen", "bit offset overflow"))?;
        let chunk = self
            .bytes
            .get(byte..end)
            .ok_or_else(|| err("frozen", "read past end of metadata"))?;
        let mut acc = 0u128;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= u128::from(b) << (8 * i);
        }
        let value = (acc >> bit_start) & ((1u128 << bits) - 1);
        u64::try_from(value).map_err(|_| err("frozen", "bit value overflow"))
    }

    fn read_uint(&self, p: Pos<'a>) -> Result<u64> {
        let Some(layout) = p.layout else {
            return Ok(0);
        };
        if !layout.fields.is_empty() {
            return Err(err(
                "frozen",
                "expected a primitive field, found a struct layout",
            ));
        }
        if layout.bits == 0 {
            return Ok(0);
        }
        let base = p
            .storage_start
            .checked_mul(8)
            .and_then(|v| v.checked_add(p.bit_offset))
            .ok_or_else(|| err("frozen", "bit offset overflow"))?;
        self.load_bits(base, u32::from(layout.bits as u16))
    }

    fn read_u32(&self, p: Pos<'a>) -> Result<u32> {
        let v = self.read_uint(p)?;
        u32::try_from(v).map_err(|_| err("frozen", "value exceeds u32"))
    }

    fn read_bool(&self, p: Pos<'a>) -> Result<bool> {
        let Some(layout) = p.layout else {
            return Ok(false);
        };
        if layout.bits == 0 {
            return Ok(false);
        }
        let base = p
            .storage_start
            .checked_mul(8)
            .and_then(|v| v.checked_add(p.bit_offset))
            .ok_or_else(|| err("frozen", "bit offset overflow"))?;
        self.load_bit(base)
    }

    fn read_bytes(&self, p: Pos<'a>) -> Result<&'a [u8]> {
        let dist = self.read_uint(self.field(p, 1))?;
        let len = self.read_uint(self.field(p, 2))?;
        let start = p
            .storage_start
            .checked_add(dist)
            .ok_or_else(|| err("frozen", "string offset overflow"))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| err("frozen", "string length overflow"))?;
        let start_usize =
            usize::try_from(start).map_err(|_| err("frozen", "string offset overflow"))?;
        let end_usize =
            usize::try_from(end).map_err(|_| err("frozen", "string length overflow"))?;
        self.bytes
            .get(start_usize..end_usize)
            .ok_or_else(|| err("frozen", "string lies outside the metadata section"))
    }

    /// Shared header decode for `list<T>` / `set<T>` / `map<K, V>`:
    /// returns `(element storage base, length, element layout)`.
    ///
    /// Frozen omits the element layout when every element is
    /// zero-width (e.g. a `shared_files_table` of all-zero indexes):
    /// the `item` field (id 3) is then absent, or present with
    /// `bits == 0`, and every element decodes as its type's zero
    /// value (0 / false / empty bytes).
    fn collection_parts(&self, p: Pos<'a>) -> Result<(u64, usize, Option<&'a SchemaLayout>)> {
        const MAX_ZERO_WIDTH_ELEMS: usize = 1 << 22;
        let dist = self.read_uint(self.field(p, 1))?;
        let len = self.read_uint(self.field(p, 2))?;
        let elem_layout = self.field(p, 3).layout;
        let base = p
            .storage_start
            .checked_add(dist)
            .ok_or_else(|| err("frozen", "collection offset overflow"))?;
        let len_usize =
            usize::try_from(len).map_err(|_| err("frozen", "collection length exceeds usize"))?;
        match elem_layout {
            Some(el) => {
                if el.bits < 0 {
                    return Err(err("frozen", "collection element has negative width"));
                }
                if el.bits == 0 {
                    // Zero-width elements: no bit stride, only the
                    // length field bounds the count. Guard against an
                    // adversarial count with no backing bytes.
                    if len_usize > MAX_ZERO_WIDTH_ELEMS {
                        return Err(err(
                            "frozen",
                            "zero-width collection length exceeds sanity bound",
                        ));
                    }
                } else {
                    let region_bits = (len as u64)
                        .checked_mul(el.bits as u64)
                        .ok_or_else(|| err("frozen", "collection size overflow"))?;
                    let end_bit = base
                        .checked_mul(8)
                        .and_then(|v| v.checked_add(region_bits))
                        .ok_or_else(|| err("frozen", "collection offset overflow"))?;
                    let data_bits = self.bytes.len() as u64 * 8;
                    if end_bit > data_bits {
                        return Err(err(
                            "frozen",
                            "collection elements lie outside the metadata section",
                        ));
                    }
                }
            }
            None => {
                // Absent item layout means zero-width elements.
                if len_usize > MAX_ZERO_WIDTH_ELEMS {
                    return Err(err(
                        "frozen",
                        "zero-width collection length exceeds sanity bound",
                    ));
                }
            }
        }
        Ok((base, len_usize, elem_layout))
    }

    fn read_list<T>(&self, p: Pos<'a>, mut f: impl FnMut(Pos<'a>) -> Result<T>) -> Result<Vec<T>> {
        let (base, len, elem_layout) = self.collection_parts(p)?;
        let mut elem = Pos {
            layout: elem_layout,
            bit_offset: 0,
            storage_start: base,
        };
        let mut out = Vec::with_capacity(len.min(4096));
        for _ in 0..len {
            out.push(f(elem)?);
            if let Some(el) = elem_layout {
                elem.bit_offset += el.bits as u64;
            }
        }
        Ok(out)
    }

    fn read_map<K, V>(
        &self,
        p: Pos<'a>,
        mut kf: impl FnMut(Pos<'a>) -> Result<K>,
        mut vf: impl FnMut(Pos<'a>) -> Result<V>,
    ) -> Result<Vec<(K, V)>> {
        let (base, len, entry_layout) = self.collection_parts(p)?;
        let mut entry = Pos {
            layout: entry_layout,
            bit_offset: 0,
            storage_start: base,
        };
        let mut out = Vec::with_capacity(len.min(4096));
        for _ in 0..len {
            let k = kf(self.field(entry, 1))?;
            let v = vf(self.field(entry, 2))?;
            out.push((k, v));
            if let Some(el) = entry_layout {
                entry.bit_offset += el.bits as u64;
            }
        }
        Ok(out)
    }

    fn read_optional<T>(
        &self,
        p: Pos<'a>,
        f: impl FnOnce(Pos<'a>) -> Result<T>,
    ) -> Result<Option<T>> {
        if !self.read_bool(self.field(p, 1))? {
            return Ok(None);
        }
        Ok(Some(f(self.field(p, 2))?))
    }

    fn read_string(&self, p: Pos<'a>) -> Result<Vec<u8>> {
        Ok(self.read_bytes(p)?.to_vec())
    }
}

// ===========================================================================
// FSST (Fast Static Symbol Table) decoder for compact string tables
// ===========================================================================

/// FSST symbol table decoder (format written by libfsst's `fsst_import`
/// / `fsst_export`). Symbols are 1..=8 bytes, codes 0..=254; 0xFF
/// escapes the next literal byte.
struct FsstDecoder {
    symbols: Vec<Vec<u8>>,
}

impl FsstDecoder {
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 17 {
            return Err(err("fsst", "symbol table is too short"));
        }
        let mut version = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
        // libfsst writes native-endian; the most-significant byte is
        // always zero while the least-significant is non-zero, so a
        // little-endian read with a zero low byte means big-endian.
        if version & 0xFF == 0 {
            version = version.swap_bytes();
        }
        const FSST_VERSION: u64 = 20_190_218;
        if version >> 32 != FSST_VERSION {
            return Err(err("fsst", "bad symbol table version"));
        }
        if bytes[8] & 1 != 0 {
            return Err(err("fsst", "zero-terminated mode is not supported"));
        }
        let histo: [u8; 8] = bytes[9..17].try_into().expect("8 bytes");
        let mut symbols = Vec::with_capacity(255);
        let mut pos = 17usize;
        // Symbol lengths are stored in the order 2,3,4,5,6,7,8,1.
        for step in 1..=8usize {
            let len = (step & 7) + 1;
            let count = usize::from(histo[step & 7]);
            for _ in 0..count {
                if symbols.len() >= 255 {
                    return Err(err("fsst", "too many symbols"));
                }
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| err("fsst", "symbol table length overflow"))?;
                let sym = bytes
                    .get(pos..end)
                    .ok_or_else(|| err("fsst", "truncated symbol table"))?;
                symbols.push(sym.to_vec());
                pos = end;
            }
        }
        Ok(Self { symbols })
    }

    fn decode(&self, input: &[u8]) -> Result<Vec<u8>> {
        if input.last() == Some(&0xFF) {
            return Err(err("fsst", "dangling escape byte"));
        }
        let mut out = Vec::with_capacity(input.len().saturating_mul(2));
        let mut i = 0usize;
        while i < input.len() {
            let b = input[i];
            if b < 0xFF {
                let sym = self
                    .symbols
                    .get(usize::from(b))
                    .ok_or_else(|| err("fsst", "code out of range"))?;
                out.extend_from_slice(sym);
                i += 1;
            } else {
                let lit = *input
                    .get(i + 1)
                    .ok_or_else(|| err("fsst", "dangling escape byte"))?;
                out.push(lit);
                i += 2;
            }
        }
        Ok(out)
    }
}

// ===========================================================================
// Metadata structures
// ===========================================================================

#[derive(Clone, Copy, Debug, Default)]
struct Chunk {
    block: u32,
    offset: u32,
    size: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct Directory {
    first_entry: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct InodeData {
    mode_index: u32,
    owner_index: u32,
    group_index: u32,
    mtime_offset: u64,
    mtime_subsec: u64,
    nlink_minus_one: u32,
}

#[derive(Clone, Copy, Debug, Default)]
struct DirEntry {
    name_index: u32,
    inode_num: u32,
}

#[derive(Clone, Debug, Default)]
struct FsOptions {
    mtime_only: bool,
    time_resolution_sec: u32,
    packed_chunk_table: bool,
    packed_directories: bool,
    packed_shared_files_table: bool,
    subsecond_resolution_nsec_multiplier: Option<u32>,
    has_btime: bool,
    inodes_have_nlink: bool,
}

#[derive(Clone, Debug, Default)]
struct RawStringTable {
    buffer: Vec<u8>,
    symtab: Option<Vec<u8>>,
    index: Vec<u32>,
    packed_index: bool,
}

/// Decoded string table: a concatenated buffer and boundary offsets
/// (`index.len() == count + 1`).
#[derive(Clone, Debug, Default)]
struct StringTable {
    buffer: Vec<u8>,
    index: Vec<u32>,
}

impl StringTable {
    fn get(&self, idx: u32) -> Result<&[u8]> {
        let i = idx as usize;
        let start = *self
            .index
            .get(i)
            .ok_or_else(|| err("names", format!("string index {idx} out of range")))?;
        let end = *self
            .index
            .get(i + 1)
            .ok_or_else(|| err("names", format!("string index {idx} out of range")))?;
        let start = start as usize;
        let end = end as usize;
        if start > end || end > self.buffer.len() {
            return Err(err("names", "string table index is out of range"));
        }
        Ok(&self.buffer[start..end])
    }

    fn len(&self) -> usize {
        self.index.len().saturating_sub(1)
    }
}

fn unpack_string_table(raw: &RawStringTable, loose: &[Vec<u8>], what: &str) -> Result<StringTable> {
    if raw.index.is_empty() && raw.buffer.is_empty() {
        // Compact table absent: build the normalized form from the
        // loose list<string>.
        let mut buffer = Vec::new();
        let mut index = Vec::with_capacity(loose.len() + 1);
        index.push(0u32);
        for s in loose {
            buffer.extend_from_slice(s);
            let pos = u32::try_from(buffer.len())
                .map_err(|_| err(what, "loose string table exceeds 4 GiB"))?;
            index.push(pos);
        }
        return Ok(StringTable { buffer, index });
    }
    let len = u32::try_from(raw.buffer.len())
        .map_err(|_| err(what, "string table buffer exceeds 4 GiB"))?;
    let mut index = raw.index.clone();
    if raw.packed_index {
        // Packed index stores deltas between consecutive offsets with
        // the first entry omitted: [0, 3, 7] packs as [3, 4].
        let mut sum = 0u32;
        for v in &mut index {
            let old = *v;
            *v = sum;
            sum = sum
                .checked_add(old)
                .filter(|&i| i <= len)
                .ok_or_else(|| err(what, "packed index is out of range"))?;
        }
        index.push(sum);
    } else {
        if index.windows(2).any(|w| w[0] > w[1]) {
            return Err(err(what, "string table index is not sorted"));
        }
        if let Some(&last) = index.last() {
            if last > len {
                return Err(err(what, "string table index exceeds buffer"));
            }
        }
        if index.is_empty() {
            index.push(0);
        }
    }
    let Some(symtab) = &raw.symtab else {
        return Ok(StringTable {
            buffer: raw.buffer.clone(),
            index,
        });
    };
    // FSST-compressed strings: each indexed slice is one encoded
    // symbol run; decode each and rebuild the buffer and boundaries.
    let dec = FsstDecoder::parse(symtab)?;
    let encoded = &raw.buffer;
    let mut out_buf = Vec::with_capacity(encoded.len() * 2);
    let mut out_index = Vec::with_capacity(index.len());
    out_index.push(0u32);
    for w in index.windows(2) {
        let (a, b) = (w[0] as usize, w[1] as usize);
        let sym = encoded
            .get(a..b)
            .ok_or_else(|| err(what, "fsst slice is out of range"))?;
        let decoded = dec.decode(sym)?;
        out_buf.extend_from_slice(&decoded);
        let pos = u32::try_from(out_buf.len())
            .map_err(|_| err(what, "decoded string table exceeds 4 GiB"))?;
        out_index.push(pos);
    }
    Ok(StringTable {
        buffer: out_buf,
        index: out_index,
    })
}

/// Decoded metadata plus unpacked tables.
struct Metadata {
    chunks: Vec<Chunk>,
    directories: Vec<Directory>,
    inodes: Vec<InodeData>,
    chunk_table: Vec<u32>,
    symlink_table: Vec<u32>,
    uids: Vec<u32>,
    gids: Vec<u32>,
    modes: Vec<u32>,
    names: StringTable,
    symlinks: StringTable,
    timestamp_base: u64,
    time_resolution_sec: u64,
    subsecond_multiplier: u64,
    mtime_only: bool,
    inodes_have_nlink: bool,
    block_size: u32,
    devices: Vec<u64>,
    dir_entries: Vec<DirEntry>,
    shared_files_table: Vec<u32>,
    hole_block_index: Option<u32>,
    large_hole_size: Option<Vec<u64>>,
}

fn read_chunk(f: &Frozen<'_>, p: Pos<'_>) -> Result<Chunk> {
    Ok(Chunk {
        block: f.read_u32(f.field(p, 1))?,
        offset: f.read_u32(f.field(p, 2))?,
        size: f.read_u32(f.field(p, 3))?,
    })
}

fn read_directory(f: &Frozen<'_>, p: Pos<'_>) -> Result<Directory> {
    // `parent_entry` (1) and `self_entry` (3) are not needed for a
    // name-driven walk; consuming only `first_entry` (2) leaves the
    // others untouched.
    Ok(Directory {
        first_entry: f.read_u32(f.field(p, 2))?,
    })
}

fn read_inode(f: &Frozen<'_>, p: Pos<'_>) -> Result<InodeData> {
    Ok(InodeData {
        mode_index: f.read_u32(f.field(p, 2))?,
        owner_index: f.read_u32(f.field(p, 4))?,
        group_index: f.read_u32(f.field(p, 5))?,
        mtime_offset: f.read_uint(f.field(p, 7))?,
        mtime_subsec: f.read_uint(f.field(p, 11))?,
        nlink_minus_one: f.read_u32(f.field(p, 14))?,
    })
}

fn read_dir_entry(f: &Frozen<'_>, p: Pos<'_>) -> Result<DirEntry> {
    Ok(DirEntry {
        name_index: f.read_u32(f.field(p, 1))?,
        inode_num: f.read_u32(f.field(p, 2))?,
    })
}

fn read_fs_options(f: &Frozen<'_>, p: Pos<'_>) -> Result<FsOptions> {
    Ok(FsOptions {
        mtime_only: f.read_bool(f.field(p, 1))?,
        time_resolution_sec: f
            .read_optional(f.field(p, 2), |q| f.read_u32(q))?
            .unwrap_or(1),
        packed_chunk_table: f.read_bool(f.field(p, 3))?,
        packed_directories: f.read_bool(f.field(p, 4))?,
        packed_shared_files_table: f.read_bool(f.field(p, 5))?,
        subsecond_resolution_nsec_multiplier: f.read_optional(f.field(p, 6), |q| f.read_u32(q))?,
        has_btime: f.read_bool(f.field(p, 7))?,
        inodes_have_nlink: f.read_bool(f.field(p, 8))?,
    })
}

fn read_string_table_raw(f: &Frozen<'_>, p: Pos<'_>) -> Result<RawStringTable> {
    Ok(RawStringTable {
        buffer: f.read_string(f.field(p, 1))?,
        symtab: f.read_optional(f.field(p, 2), |q| f.read_string(q))?,
        index: f.read_list(f.field(p, 3), |q| f.read_u32(q))?,
        packed_index: f.read_bool(f.field(p, 4))?,
    })
}

fn read_metadata(schema: &Schema, bytes: &[u8]) -> Result<Metadata> {
    let f = Frozen { schema, bytes };
    let root = f.root();

    let chunks = f.read_list(f.field(root, 1), |p| read_chunk(&f, p))?;
    let mut directories = f.read_list(f.field(root, 2), |p| read_directory(&f, p))?;
    let inodes = f.read_list(f.field(root, 3), |p| read_inode(&f, p))?;
    let mut chunk_table = f.read_list(f.field(root, 4), |p| f.read_u32(p))?;
    let symlink_table = f.read_list(f.field(root, 6), |p| f.read_u32(p))?;
    let uids = f.read_list(f.field(root, 7), |p| f.read_u32(p))?;
    let gids = f.read_list(f.field(root, 8), |p| f.read_u32(p))?;
    let modes = f.read_list(f.field(root, 9), |p| f.read_u32(p))?;
    let names_loose = f.read_list(f.field(root, 10), |p| f.read_string(p))?;
    let symlinks_loose = f.read_list(f.field(root, 11), |p| f.read_string(p))?;
    let timestamp_base = f.read_uint(f.field(root, 12))?;
    let block_size = f.read_u32(f.field(root, 15))?;
    let devices = f.read_optional(f.field(root, 17), |q| f.read_list(q, |p| f.read_uint(p)))?;
    let options = f.read_optional(f.field(root, 18), |q| read_fs_options(&f, q))?;
    let dir_entries = f
        .read_optional(f.field(root, 19), |q| {
            f.read_list(q, |p| read_dir_entry(&f, p))
        })?
        .unwrap_or_default();
    let mut shared_files_table =
        f.read_optional(f.field(root, 20), |q| f.read_list(q, |p| f.read_u32(p)))?;
    let compact_names = f.read_optional(f.field(root, 24), |q| read_string_table_raw(&f, q))?;
    let compact_symlinks = f.read_optional(f.field(root, 25), |q| read_string_table_raw(&f, q))?;
    let features = f
        .read_optional(f.field(root, 27), |q| f.read_list(q, |p| f.read_string(p)))?
        .unwrap_or_default();
    let hole_block_index = f.read_optional(f.field(root, 34), |q| f.read_u32(q))?;
    let large_hole_size =
        f.read_optional(f.field(root, 35), |q| f.read_list(q, |p| f.read_uint(p)))?;

    // Explicit future-incompatible features: only "sparsefiles" is
    // understood (and supported). Anything else is refused by name.
    for feat in &features {
        let name = String::from_utf8_lossy(feat);
        if name != "sparsefiles" {
            return Err(DwarFsError::new(format!(
                "dwarfs: image requires unsupported feature {name:?}"
            )));
        }
    }
    let devices = devices.unwrap_or_default();

    let opts = options.unwrap_or_else(|| FsOptions {
        time_resolution_sec: 1,
        ..FsOptions::default()
    });
    if opts.time_resolution_sec == 0 {
        return Err(err("options", "time_resolution_sec is zero"));
    }

    if opts.packed_chunk_table {
        let mut sum = 0u32;
        for c in &mut chunk_table {
            sum = sum
                .checked_add(*c)
                .ok_or_else(|| err("chunk_table", "packed chunk table overflows"))?;
            *c = sum;
        }
    }
    if opts.packed_directories {
        let mut sum = 0u32;
        for d in &mut directories {
            sum = sum
                .checked_add(d.first_entry)
                .ok_or_else(|| err("directories", "packed directory table overflows"))?;
            d.first_entry = sum;
        }
    }
    if let Some(shared) = shared_files_table.as_mut() {
        if opts.packed_shared_files_table {
            let mut unpacked = Vec::new();
            for (i, &cnt) in shared.iter().enumerate() {
                let dups =
                    u32::try_from(i + 2).map_err(|_| err("shared_files", "index overflow"))?;
                let n = cnt
                    .checked_mul(dups)
                    .ok_or_else(|| err("shared_files", "packed shared files overflow"))?;
                if unpacked.len() as u64 + u64::from(n) > inodes.len() as u64 {
                    return Err(err("shared_files", "packed shared files overflow"));
                }
                unpacked.extend(std::iter::repeat_n(i as u32, n as usize));
            }
            *shared = unpacked;
        }
    }

    if !names_loose.is_empty() && compact_names.is_some() {
        return Err(err("names", "both names and compact_names are present"));
    }
    if !symlinks_loose.is_empty() && compact_symlinks.is_some() {
        return Err(err(
            "symlinks",
            "both symlinks and compact_symlinks are present",
        ));
    }
    let names = match &compact_names {
        Some(tbl) => unpack_string_table(tbl, &[], "compact_names")?,
        None => unpack_string_table(&RawStringTable::default(), &names_loose, "names")?,
    };
    let symlinks = match &compact_symlinks {
        Some(tbl) => unpack_string_table(tbl, &[], "compact_symlinks")?,
        None => unpack_string_table(&RawStringTable::default(), &symlinks_loose, "symlinks")?,
    };

    if !(block_size.is_power_of_two() && block_size <= MAX_BLOCK_SIZE) {
        return Err(err("metadata", format!("invalid block_size {block_size}")));
    }

    Ok(Metadata {
        chunks,
        directories,
        inodes,
        chunk_table,
        symlink_table,
        uids,
        gids,
        modes,
        names,
        symlinks,
        timestamp_base,
        time_resolution_sec: u64::from(opts.time_resolution_sec),
        subsecond_multiplier: u64::from(opts.subsecond_resolution_nsec_multiplier.unwrap_or(0)),
        mtime_only: opts.mtime_only,
        inodes_have_nlink: opts.inodes_have_nlink,
        block_size,
        devices,
        dir_entries,
        shared_files_table: shared_files_table.unwrap_or_default(),
        hole_block_index,
        large_hole_size,
    })
}

// ===========================================================================
// Reader
// ===========================================================================

/// Inode class ranges after unpacking.
#[derive(Clone, Copy, Debug)]
struct InodeRanges {
    dir_cnt: u32,
    symlink_start: u32,
    unique_start: u32,
    shared_start: u32,
    device_start: u32,
    ipc_start: u32,
    unique_cnt: u32,
}

/// File content: a sequence of chunk slices / holes.
#[derive(Clone, Debug)]
pub struct FileData {
    chunks: Vec<FileChunk>,
    size: u64,
}

#[derive(Clone, Copy, Debug)]
enum FileChunk {
    Data { block: u32, offset: u32, size: u32 },
    Hole { size: u64 },
}

impl FileData {
    /// File size in bytes (sum of all chunks and holes).
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }
}

/// What a directory entry names.
#[derive(Clone, Debug)]
pub enum EntryType {
    /// A directory.
    Dir,
    /// A regular file whose content streams through
    /// [`DwarFs::file_reader`].
    File(FileData),
    /// A symbolic link target (raw bytes).
    Symlink {
        /// Raw target bytes.
        target: Vec<u8>,
    },
    /// A later name for an inode already seen at `target` (hard link).
    Hardlink {
        /// Path of the first occurrence in the walk.
        target: String,
    },
    /// A block or character device.
    Device {
        /// True for a character device.
        character: bool,
        /// Device number as stored by the image.
        rdev: u64,
    },
    /// A named pipe (FIFO).
    Fifo,
    /// A Unix domain socket.
    Socket,
}

/// One filesystem entry in walk order (parents before children,
/// directory children sorted by name bytes).
#[derive(Clone, Debug)]
pub struct Entry {
    /// `/`-separated path relative to the image root; empty for root.
    pub path: String,
    /// What the entry is.
    pub entry_type: EntryType,
    /// Unix mode (type bits + permissions).
    pub mode: u32,
    /// Owner uid.
    pub uid: u32,
    /// Owner gid.
    pub gid: u32,
    /// Modification time in nanoseconds since the Unix epoch.
    pub mtime_ns: u64,
    /// Hard-link count.
    pub nlink: u32,
}

/// DwarFS image reader over an in-memory (typically mmap'd) image.
pub struct DwarFs<'a> {
    data: &'a [u8],
    sections: Vec<SectionHeader>,
    meta: Metadata,
    ranges: InodeRanges,
    block_cache: RefCell<HashMap<u32, Rc<Vec<u8>>>>,
}

impl<'a> DwarFs<'a> {
    /// Open and decode a DwarFS image: scan the section stream, parse
    /// the Frozen2 schema and metadata, and unpack the packed tables.
    ///
    /// # Errors
    ///
    /// Returns [`DwarFsError`] for malformed images, unsupported
    /// versions, unsupported section compression, or unsupported
    /// feature flags.
    pub fn open(data: &'a [u8]) -> Result<Self> {
        let sections = scan_sections(data)?;
        let mut schema_off = None;
        let mut metadata_off = None;
        let mut block_count = 0usize;
        for (i, s) in sections.iter().enumerate() {
            match s.section_type {
                ST_METADATA_V2_SCHEMA => {
                    if schema_off.replace(i).is_some() {
                        return Err(err("section", "duplicate metadata schema section"));
                    }
                }
                ST_METADATA_V2 => {
                    if metadata_off.replace(i).is_some() {
                        return Err(err("section", "duplicate metadata section"));
                    }
                }
                ST_BLOCK => {
                    if schema_off.is_some() {
                        return Err(err("section", "block section after metadata sections"));
                    }
                    block_count += 1;
                }
                ST_SECTION_INDEX | ST_HISTORY => {}
                other => return Err(err("section", format!("unknown section type {other}"))),
            }
        }
        let schema_idx =
            schema_off.ok_or_else(|| err("section", "missing METADATA_V2_SCHEMA section"))?;
        let metadata_idx =
            metadata_off.ok_or_else(|| err("section", "missing METADATA_V2 section"))?;
        let _ = block_count;

        let schema_payload =
            read_section_payload(data, &sections[schema_idx], MAX_SCHEMA_SIZE, true)?;
        let schema = parse_schema(&schema_payload)?;
        let metadata_payload =
            read_section_payload(data, &sections[metadata_idx], MAX_METADATA_SIZE, true)?;
        let meta = read_metadata(&schema, &metadata_payload)?;

        let ranges = compute_ranges(&meta)?;
        let fs = Self {
            data,
            sections,
            meta,
            ranges,
            block_cache: RefCell::new(HashMap::new()),
        };
        fs.validate_metadata()?;
        Ok(fs)
    }

    fn validate_metadata(&self) -> Result<()> {
        let m = &self.meta;
        let blocks = self.sections.len() as u32;
        for (i, c) in m.chunks.iter().enumerate() {
            if m.hole_block_index == Some(c.block) {
                continue;
            }
            if c.block >= blocks {
                return Err(err(
                    "chunks",
                    format!("chunk {i} names unknown section {}", c.block),
                ));
            }
            if self.sections[c.block as usize].section_type != ST_BLOCK {
                return Err(err(
                    "chunks",
                    format!("chunk {i} block {} is not a BLOCK section", c.block),
                ));
            }
            let end = u64::from(c.offset) + u64::from(c.size);
            if end > u64::from(m.block_size) {
                return Err(err(
                    "chunks",
                    format!(
                        "chunk {i} range {}..{} exceeds block_size {}",
                        c.offset, c.size, m.block_size
                    ),
                ));
            }
        }
        let entries = m.dir_entries.len() as u32;
        for (i, d) in m.directories.iter().enumerate() {
            if d.first_entry > entries {
                return Err(err(
                    "directories",
                    format!(
                        "directory {i} first_entry {} exceeds dir_entries",
                        d.first_entry
                    ),
                ));
            }
        }
        if m.directories.len() < 2 {
            return Err(err("metadata", "missing directory table sentinel"));
        }
        for (i, d) in m.directories.windows(2).enumerate() {
            if d[0].first_entry > d[1].first_entry {
                return Err(err(
                    "directories",
                    format!("directory {i} entry range is not sorted"),
                ));
            }
        }
        for (i, ino) in m.inodes.iter().enumerate() {
            if ino.owner_index as usize >= m.uids.len() {
                return Err(err("inodes", format!("inode {i} owner_index out of range")));
            }
            if ino.group_index as usize >= m.gids.len() {
                return Err(err("inodes", format!("inode {i} group_index out of range")));
            }
            if ino.mode_index as usize >= m.modes.len() {
                return Err(err("inodes", format!("inode {i} mode_index out of range")));
            }
        }
        if m.dir_entries.is_empty() {
            return Err(err("metadata", "dir_entries is missing"));
        }
        if m.dir_entries[0].inode_num != 0 {
            return Err(err("metadata", "dir_entries[0] does not name the root"));
        }
        let inode_count = m.inodes.len() as u32;
        for (i, ent) in m.dir_entries.iter().enumerate().skip(1) {
            if ent.inode_num >= inode_count {
                return Err(err(
                    "dir_entries",
                    format!("entry {i} inode {} out of range", ent.inode_num),
                ));
            }
            if ent.name_index as usize >= m.names.len() {
                return Err(err(
                    "dir_entries",
                    format!("entry {i} name_index {} out of range", ent.name_index),
                ));
            }
        }
        let chunk_count = m.chunks.len() as u32;
        for (i, &c) in m.chunk_table.iter().enumerate() {
            if c > chunk_count {
                return Err(err(
                    "chunk_table",
                    format!("chunk_table[{i}] = {c} exceeds chunk count {chunk_count}"),
                ));
            }
        }
        let symlink_count = m.symlinks.len() as u32;
        for (i, &s) in m.symlink_table.iter().enumerate() {
            if s >= symlink_count {
                return Err(err(
                    "symlink_table",
                    format!("symlink_table[{i}] = {s} exceeds symlink count {symlink_count}"),
                ));
            }
        }
        Ok(())
    }

    fn mode_of(&self, inode: &InodeData) -> u32 {
        self.meta.modes[inode.mode_index as usize]
    }

    fn uid_of(&self, inode: &InodeData) -> u32 {
        self.meta.uids[inode.owner_index as usize]
    }

    fn gid_of(&self, inode: &InodeData) -> u32 {
        self.meta.gids[inode.group_index as usize]
    }

    /// Resolve an inode's mtime to nanoseconds since the Unix epoch.
    fn mtime_ns(&self, inode: &InodeData) -> Result<u64> {
        let m = &self.meta;
        let secs = m
            .timestamp_base
            .checked_add(inode.mtime_offset)
            .and_then(|v| v.checked_mul(m.time_resolution_sec))
            .ok_or_else(|| err("inodes", "mtime overflows"))?;
        let nsec = inode
            .mtime_subsec
            .checked_mul(m.subsecond_multiplier)
            .ok_or_else(|| err("inodes", "mtime nanoseconds overflow"))?;
        if nsec >= 1_000_000_000 {
            return Err(err("inodes", "mtime nanoseconds out of range"));
        }
        secs.checked_mul(1_000_000_000)
            .and_then(|v| v.checked_add(nsec))
            .ok_or_else(|| err("inodes", "mtime overflows nanoseconds"))
    }

    fn nlink_of(&self, inode: &InodeData) -> u32 {
        if self.meta.inodes_have_nlink {
            inode.nlink_minus_one.saturating_add(1)
        } else {
            1
        }
    }

    fn symlink_target(&self, inode_num: u32) -> Result<Vec<u8>> {
        let idx = inode_num
            .checked_sub(self.ranges.dir_cnt)
            .ok_or_else(|| err("symlink", "inode not in the symlink range"))?;
        let target_idx = *self
            .meta
            .symlink_table
            .get(idx as usize)
            .ok_or_else(|| err("symlink", "symlink table index out of range"))?;
        Ok(self.meta.symlinks.get(target_idx)?.to_vec())
    }

    fn device_rdev(&self, inode_num: u32) -> Result<u64> {
        let idx = inode_num
            .checked_sub(self.ranges.device_start)
            .ok_or_else(|| err("device", "inode not in the device range"))?;
        self.meta
            .devices
            .get(idx as usize)
            .copied()
            .ok_or_else(|| err("device", "device index out of range"))
    }

    fn file_chunks(&self, inode_num: u32) -> Result<FileData> {
        let m = &self.meta;
        let reg = inode_num
            .checked_sub(self.ranges.unique_start)
            .ok_or_else(|| err("file", "inode not in the file range"))?;
        let file_store_cnt = m.chunk_table.len().saturating_sub(1) as u32;
        let shared_store_cnt = m.shared_files_table.last().map_or(0, |v| v + 1);
        let unique_cnt = file_store_cnt
            .checked_sub(shared_store_cnt)
            .ok_or_else(|| err("file", "shared file table exceeds chunk table"))?;
        let chunk_index = if reg < unique_cnt {
            reg
        } else {
            let shared_idx = (reg - unique_cnt) as usize;
            let mapped = *m
                .shared_files_table
                .get(shared_idx)
                .ok_or_else(|| err("file", "shared file index out of range"))?;
            unique_cnt
                .checked_add(mapped)
                .ok_or_else(|| err("file", "chunk table index overflow"))?
        };
        let begin = *m
            .chunk_table
            .get(chunk_index as usize)
            .ok_or_else(|| err("file", "chunk table index out of range"))?;
        let end = m
            .chunk_table
            .get(chunk_index as usize + 1)
            .copied()
            .unwrap_or(m.chunks.len() as u32);
        if begin > end || end as usize > m.chunks.len() {
            return Err(err("file", "chunk range out of range"));
        }
        let mut chunks = Vec::with_capacity((end - begin) as usize);
        let mut size = 0u64;
        for c in &m.chunks[begin as usize..end as usize] {
            if m.hole_block_index == Some(c.block) {
                let hole = if c.offset != 0 {
                    u64::from(c.offset)
                } else {
                    m.large_hole_size
                        .as_ref()
                        .and_then(|v| v.get(c.size as usize).copied())
                        .ok_or_else(|| err("file", "large hole index out of range"))?
                };
                chunks.push(FileChunk::Hole { size: hole });
                size = size
                    .checked_add(hole)
                    .ok_or_else(|| err("file", "file size overflows"))?;
            } else {
                chunks.push(FileChunk::Data {
                    block: c.block,
                    offset: c.offset,
                    size: c.size,
                });
                size = size
                    .checked_add(u64::from(c.size))
                    .ok_or_else(|| err("file", "file size overflows"))?;
            }
        }
        Ok(FileData { chunks, size })
    }

    /// Walk the tree from the root, returning one [`Entry`] per path in
    /// pre-order with directory children sorted by name bytes. The root
    /// directory is the first entry (empty `path`).
    ///
    /// # Errors
    ///
    /// Returns [`DwarFsError`] for malformed metadata or non-UTF-8
    /// names.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut seen: HashMap<u32, String> = HashMap::new();
        let mut visited_dirs: Vec<u32> = Vec::new();
        self.walk_dir(0, "", &mut out, &mut seen, &mut visited_dirs)?;
        Ok(out)
    }

    fn dir_children(&self, dir_inode: u32) -> Result<Vec<(String, u32)>> {
        let m = &self.meta;
        let dir = m
            .directories
            .get(dir_inode as usize)
            .ok_or_else(|| err("directory", "inode out of directory table"))?;
        let next = m
            .directories
            .get(dir_inode as usize + 1)
            .ok_or_else(|| err("directory", "missing directory sentinel"))?;
        let start = dir.first_entry as usize;
        let end = next.first_entry as usize;
        if start > end || end > m.dir_entries.len() {
            return Err(err("directory", "entry range out of bounds"));
        }
        let mut children = Vec::with_capacity(end - start);
        for ent in &m.dir_entries[start..end] {
            let raw = m.names.get(ent.name_index)?;
            let name = std::str::from_utf8(raw)
                .map_err(|_| err("directory", "entry name is not UTF-8"))?;
            if name.is_empty()
                || name == "."
                || name == ".."
                || name.contains('/')
                || name.contains('\0')
            {
                return Err(err("directory", format!("invalid entry name {name:?}")));
            }
            children.push((name.to_owned(), ent.inode_num));
        }
        children.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        Ok(children)
    }

    fn walk_dir(
        &self,
        inode_num: u32,
        path: &str,
        out: &mut Vec<Entry>,
        seen: &mut HashMap<u32, String>,
        visited_dirs: &mut Vec<u32>,
    ) -> Result<()> {
        if visited_dirs.contains(&inode_num) {
            return Err(err("directory", format!("directory cycle at {path:?}")));
        }
        visited_dirs.push(inode_num);
        let inode = self
            .meta
            .inodes
            .get(inode_num as usize)
            .ok_or_else(|| err("inode", format!("inode {inode_num} missing")))?;
        out.push(Entry {
            path: path.to_owned(),
            entry_type: EntryType::Dir,
            mode: self.mode_of(inode),
            uid: self.uid_of(inode),
            gid: self.gid_of(inode),
            mtime_ns: self.mtime_ns(inode)?,
            nlink: self.nlink_of(inode),
        });
        for (name, ino) in self.dir_children(inode_num)? {
            let child_path = if path.is_empty() {
                name
            } else {
                format!("{path}/{name}")
            };
            let child = self
                .meta
                .inodes
                .get(ino as usize)
                .ok_or_else(|| err("inode", format!("inode {ino} missing")))?;
            if ino < self.ranges.dir_cnt {
                self.walk_dir(ino, &child_path, out, seen, visited_dirs)?;
                continue;
            }
            if let Some(first) = seen.get(&ino) {
                out.push(Entry {
                    path: child_path,
                    entry_type: EntryType::Hardlink {
                        target: first.clone(),
                    },
                    mode: self.mode_of(child),
                    uid: self.uid_of(child),
                    gid: self.gid_of(child),
                    mtime_ns: self.mtime_ns(child)?,
                    nlink: self.nlink_of(child),
                });
                continue;
            }
            seen.insert(ino, child_path.clone());
            let mode = self.mode_of(child);
            let entry_type = if ino < self.ranges.unique_start {
                EntryType::Symlink {
                    target: self.symlink_target(ino)?,
                }
            } else if ino < self.ranges.device_start {
                EntryType::File(self.file_chunks(ino)?)
            } else if ino < self.ranges.ipc_start {
                EntryType::Device {
                    character: mode & 0o170000 == 0o020000,
                    rdev: self.device_rdev(ino)?,
                }
            } else if mode & 0o170000 == 0o010000 {
                EntryType::Fifo
            } else {
                EntryType::Socket
            };
            out.push(Entry {
                path: child_path,
                entry_type,
                mode,
                uid: self.uid_of(child),
                gid: self.gid_of(child),
                mtime_ns: self.mtime_ns(child)?,
                nlink: self.nlink_of(child),
            });
        }
        Ok(())
    }

    /// Read and decompress block section `block` (cached).
    fn block(&self, block: u32) -> Result<Rc<Vec<u8>>> {
        if let Some(cached) = self.block_cache.borrow().get(&block) {
            return Ok(Rc::clone(cached));
        }
        let section = self
            .sections
            .get(block as usize)
            .ok_or_else(|| err("block", format!("block {block} out of range")))?;
        if section.section_type != ST_BLOCK {
            return Err(err(
                "block",
                format!("section {block} is not a BLOCK section"),
            ));
        }
        let payload =
            read_section_payload(self.data, section, self.meta.block_size as usize, false)?;
        let rc = Rc::new(payload);
        self.block_cache.borrow_mut().insert(block, Rc::clone(&rc));
        Ok(rc)
    }

    /// Open a streaming reader over a regular file's decoded bytes.
    #[must_use]
    pub fn file_reader(&'a self, data: &FileData) -> FileReader<'a> {
        FileReader {
            fs: self,
            chunks: data.chunks.clone(),
            next_chunk: 0,
            cur: Vec::new(),
            cur_pos: 0,
            pending_zeros: 0,
        }
    }
}

/// Read a section payload, validating the fast XXH3-64 checksum (and,
/// when `slow_hash`, the SHA-512/256 slow hash) before decompressing.
fn read_section_payload(
    data: &[u8],
    section: &SectionHeader,
    limit: usize,
    slow_hash: bool,
) -> Result<Vec<u8>> {
    let off = usize::try_from(section.offset)
        .map_err(|_| err("section", "section offset exceeds usize"))?;
    let payload_start = off
        .checked_add(HEADER_LEN)
        .ok_or_else(|| err("section", "section offset overflow"))?;
    let payload_len = usize::try_from(section.payload_size)
        .map_err(|_| err("section", "section payload length exceeds usize"))?;
    let payload_end = payload_start
        .checked_add(payload_len)
        .ok_or_else(|| err("section", "section payload length overflow"))?;
    let payload = data
        .get(payload_start..payload_end)
        .ok_or_else(|| err("section", "section payload lies outside the image"))?;

    // Fast hash covers the header tail from section_number (offset 48
    // within the header) through the payload.
    let hash_start = off
        .checked_add(48)
        .ok_or_else(|| err("section", "offset overflow"))?;
    let hash_input = data
        .get(hash_start..payload_end)
        .ok_or_else(|| err("section", "checksum range outside the image"))?;
    let computed = xxh3_64(hash_input).to_le_bytes();
    if computed != section.fast_hash {
        return Err(err(
            "section",
            format!("XXH3-64 checksum mismatch on section {}", section.number),
        ));
    }
    if slow_hash {
        use sha2::Digest;
        let slow_start = off
            .checked_add(40)
            .ok_or_else(|| err("section", "offset overflow"))?;
        let slow_input = data
            .get(slow_start..payload_end)
            .ok_or_else(|| err("section", "checksum range outside the image"))?;
        let digest = sha2::Sha512_256::digest(slow_input);
        let stored = data
            .get(off + 8..off + 40)
            .ok_or_else(|| err("section", "header truncated"))?;
        if digest.as_slice() != stored {
            return Err(err(
                "section",
                format!(
                    "SHA-512/256 checksum mismatch on section {}",
                    section.number
                ),
            ));
        }
    }
    decompress_section(section.compression, payload, limit)
}

fn compute_ranges(m: &Metadata) -> Result<InodeRanges> {
    let dir_cnt = u32::try_from(m.directories.len().saturating_sub(1))
        .map_err(|_| err("metadata", "directory count exceeds u32"))?;
    if dir_cnt < 1 {
        return Err(err("metadata", "missing root directory"));
    }
    let file_store_cnt = u32::try_from(m.chunk_table.len().saturating_sub(1))
        .map_err(|_| err("metadata", "chunk table too long"))?;
    let symlink_cnt = u32::try_from(m.symlink_table.len())
        .map_err(|_| err("metadata", "symlink table too long"))?;
    let shared_cnt = u32::try_from(m.shared_files_table.len())
        .map_err(|_| err("metadata", "shared files table too long"))?;
    let shared_store_cnt = m
        .shared_files_table
        .last()
        .copied()
        .map_or(Ok(0u32), |max_idx| {
            max_idx
                .checked_add(1)
                .ok_or_else(|| err("metadata", "shared files index overflow"))
        })?;
    let unique_cnt = file_store_cnt
        .checked_sub(shared_store_cnt)
        .ok_or_else(|| err("metadata", "invalid shared file count"))?;
    let unique_start = dir_cnt
        .checked_add(symlink_cnt)
        .ok_or_else(|| err("metadata", "inode ranges overflow"))?;
    let shared_start = unique_start
        .checked_add(unique_cnt)
        .ok_or_else(|| err("metadata", "inode ranges overflow"))?;
    let device_cnt =
        u32::try_from(m.devices.len()).map_err(|_| err("metadata", "device table too long"))?;
    let device_start = shared_start
        .checked_add(shared_cnt)
        .ok_or_else(|| err("metadata", "inode ranges overflow"))?;
    let ipc_start = device_start
        .checked_add(device_cnt)
        .ok_or_else(|| err("metadata", "inode ranges overflow"))?;
    if ipc_start as usize > m.inodes.len() {
        return Err(err(
            "metadata",
            "inodes table is shorter than the inode ranges",
        ));
    }
    Ok(InodeRanges {
        dir_cnt,
        symlink_start: dir_cnt,
        unique_start,
        shared_start,
        device_start,
        ipc_start,
        unique_cnt,
    })
}

/// Streaming reader over a DwarFS regular file: walks the chunk list,
/// decompressing block sections on demand (cached on the `DwarFs`
/// instance) and zero-filling sparse holes.
pub struct FileReader<'a> {
    fs: &'a DwarFs<'a>,
    chunks: Vec<FileChunk>,
    next_chunk: usize,
    cur: Vec<u8>,
    cur_pos: usize,
    pending_zeros: u64,
}

impl FileReader<'_> {
    fn refill(&mut self) -> Result<bool> {
        self.cur.clear();
        self.cur_pos = 0;
        if self.pending_zeros > 0 {
            let take = usize::try_from(self.pending_zeros.min(1 << 20)).expect("bounded");
            self.cur.resize(take, 0);
            self.pending_zeros -= take as u64;
            return Ok(true);
        }
        let Some(chunk) = self.chunks.get(self.next_chunk).copied() else {
            return Ok(false);
        };
        self.next_chunk += 1;
        match chunk {
            FileChunk::Hole { size } => {
                if size == 0 {
                    return self.refill();
                }
                let take = usize::try_from(size.min(1 << 20)).expect("bounded");
                self.cur.resize(take, 0);
                self.pending_zeros = size - take as u64;
                Ok(true)
            }
            FileChunk::Data {
                block,
                offset,
                size,
            } => {
                let data = self.fs.block(block)?;
                let start = offset as usize;
                let end = start
                    .checked_add(size as usize)
                    .ok_or_else(|| err("file", "chunk range overflow"))?;
                let bytes = data
                    .get(start..end)
                    .ok_or_else(|| err("file", "chunk lies outside its block"))?;
                self.cur.extend_from_slice(bytes);
                if self.cur.is_empty() {
                    return self.refill();
                }
                Ok(true)
            }
        }
    }
}

impl Read for FileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.cur_pos >= self.cur.len() {
            let more = self
                .refill()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if !more {
                return Ok(0);
            }
        }
        let n = (self.cur.len() - self.cur_pos).min(buf.len());
        buf[..n].copy_from_slice(&self.cur[self.cur_pos..self.cur_pos + n]);
        self.cur_pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xxh3_64_matches_reference_vectors() {
        assert_eq!(xxh3_64(b""), 0x2d06_8005_38d3_94c2);
        assert_eq!(xxh3_64(b"abc"), 0x78af_5f94_892f_3950);
        assert_eq!(xxh3_64(b"hello world"), 0xd447_b1ea_40e6_988b);
        assert_eq!(xxh3_64(b"abcd"), 0x6497_a96f_53a8_9890);
        assert_eq!(xxh3_64(b"abcdefghi"), 0xe0dd_e4fc_1745_90a0);
        assert_eq!(xxh3_64(b"0123456789abcdef"), 0x6443_9946_d8fa_212d);
        assert_eq!(xxh3_64(b"0123456789abcdefX"), 0x68c5_f45f_6111_61cf);
        let s128: Vec<u8> = (0..128u32).map(|i| i as u8).collect();
        assert_eq!(xxh3_64(&s128), 0x85c6_174c_7ff4_c46b);
        let s240: Vec<u8> = (0..240u32).map(|i| i as u8).collect();
        assert_eq!(xxh3_64(&s240), 0x375a_384d_957f_e865);
        let s241: Vec<u8> = (0..241u32).map(|i| i as u8).collect();
        assert_eq!(xxh3_64(&s241), 0x02e8_cd95_421c_6d02);
        let s1024: Vec<u8> = (0..1024u32).map(|i| ((i * 37 + 11) % 256) as u8).collect();
        assert_eq!(xxh3_64(&s1024), 0x7df7_f049_c0c1_ad73);
        let s10000: Vec<u8> = (0..10000u32).map(|i| ((i * 131 + 7) % 251) as u8).collect();
        assert_eq!(xxh3_64(&s10000), 0xd10d_ac35_4bdf_a721);
    }

    #[test]
    fn fsst_decodes_literal_and_symbol_codes() {
        // Hand-built symbol table: version 20190218 << 32 | 0xFF,
        // zero_terminated = 0, histogram: one 1-byte symbol, one
        // 2-byte symbol; symbol storage is ordered 2,3,...,8,1, so
        // the 2-byte symbol comes first.
        let mut tab = Vec::new();
        let magic: u64 = (20_190_218u64 << 32) | 0xFF;
        tab.extend_from_slice(&magic.to_le_bytes());
        tab.push(0);
        let mut histo = [0u8; 8];
        histo[0] = 1; // length 1 → histo[0]
        histo[1] = 1; // length 2 → histo[1]
        tab.extend_from_slice(&histo);
        tab.extend_from_slice(b"ab");
        tab.push(b'X');
        let dec = FsstDecoder::parse(&tab).expect("parse fsst table");
        // code 0 = "ab", code 1 = "X", 0xFF escapes a literal.
        assert_eq!(dec.decode(&[0, 1, 0xFF, b'!']).expect("decode"), b"abX!");
        assert!(dec.decode(&[0xFF]).is_err());
        assert!(dec.decode(&[2]).is_err());
    }

    #[test]
    fn rejects_non_dwarfs_input() {
        assert!(DwarFs::open(b"not a dwarfs image").is_err());
        assert!(DwarFs::open(&[0u8; 64]).is_err());
    }
}
