//! PARKED spike (2026-12-15, docs/fmt2-spike-results.md): correct and
//! deterministic, but measured 23–100%+ behind zstd-Fast frames on real
//! corpora — far beyond the 5% kill gate. Codec id 0x26 stays reserved
//! but unregistered; this module is the reference for a future attempt
//! (which needs optimal parsing + context-modeled entropy, LZMA-class).
//!
//! Fine-random-access LZ codec (`0x26`, `ao-lz`): the plaintext is cut
//! into fixed-size units; each unit is compressed INDEPENDENTLY with a
//! greedy LZ77 matcher (matches confined to the unit) whose token
//! stream is entropy-coded by the adaptive range coder
//! ([`super::ao_range`]). A windowed read decodes exactly one unit.
//!
//! Container `AOL1` (drop body):
//!
//! ```text
//! magic "AOL1" | unit_size u32le | (comp_len u32le | comp bytes) × n
//! ```
//!
//! Every unit except the last decodes to exactly `unit_size` bytes, so
//! the unit covering file offset `x` is unit `x / unit_size` and no
//! offset table is needed.

use super::ao_range::{Decoder as RangeDecoder, Encoder as RangeEncoder, Model, EOF_SYMBOL};
use super::{Codec, CoreError};

pub const MAGIC: &[u8; 4] = b"AOL1";
/// 16 KiB units: 16× finer random access than the seekable container's
/// 256 KiB frames.
pub const UNIT_SIZE: usize = 16 * 1024;
const MIN_MATCH: usize = 4;
const MAX_MATCH: usize = 63;
const MAX_DISTANCE: usize = 65535;

/// Compress one unit: greedy hash-chain LZ77 into a token byte
/// stream, then range-code the stream.
fn encode_unit(unit: &[u8]) -> Result<Vec<u8>, CoreError> {
    let mut tokens: Vec<u8> = Vec::with_capacity(unit.len() / 2);
    let mut flags: u8 = 0;
    let mut flag_pos: usize = usize::MAX;

    // 4-byte hash → most recent position (single slot keeps it simple
    // and fast; a chain would raise ratio at linear decode cost).
    let mut head = [usize::MAX; 1 << 16];
    let hash = |i: usize| -> usize {
        let v = u32::from_le_bytes([unit[i], unit[i + 1], unit[i + 2], unit[i + 3]]);
        ((v.wrapping_mul(0x9E37_79B1) >> 16) & 0xFFFF) as usize
    };

    let mut i = 0usize;
    // Tokens emitted since the current flag byte started; the bit
    // position IS this count — the decoder advances one bit per token.
    let mut in_group = 0usize;
    while i < unit.len() {
        if flag_pos == usize::MAX {
            flags = 0;
            in_group = 0;
            flag_pos = tokens.len();
            tokens.push(0); // placeholder for the flag byte
        }
        let bit = in_group;
        let mut matched = false;
        if i + MIN_MATCH <= unit.len() {
            let h = hash(i);
            let mut candidate = head[h];
            if candidate != usize::MAX && i - candidate <= MAX_DISTANCE {
                let max_len = (unit.len() - i).min(MAX_MATCH);
                let mut len = 0usize;
                while len < max_len && unit[candidate + len] == unit[i + len] {
                    len += 1;
                }
                if len >= MIN_MATCH {
                    let dist = i - candidate;
                    let dist_lo = (dist & 0xFF) as u8;
                    let dist_hi = ((dist >> 8) & 0xFF) as u8;
                    let len_code =
                        u8::try_from(len - MIN_MATCH).map_err(|_| CoreError::Corrupt {
                            reason: "ao-lz: match length overflow".into(),
                        })?;
                    flags |= 1 << bit;
                    tokens.push(len_code);
                    tokens.push(dist_lo);
                    tokens.push(dist_hi);
                    matched = true;
                    // Insert hash entries for the covered positions so
                    // later matches can find inside this match.
                    for j in i..i + len {
                        if j + MIN_MATCH <= unit.len() {
                            head[hash(j)] = j;
                        }
                    }
                    i += len;
                }
            }
            if !matched {
                head[h] = i;
            }
        }
        if !matched {
            tokens.push(unit[i]);
            i += 1;
        }
        in_group += 1;
        if in_group == 8 || i >= unit.len() {
            tokens[flag_pos] = flags;
            flag_pos = usize::MAX;
        }
    }

    let mut model = Model::new();
    let mut enc = RangeEncoder::new();
    for &b in &tokens {
        enc.encode(&mut model, usize::from(b));
    }
    enc.encode(&mut model, usize::from(EOF_SYMBOL));
    Ok(enc.finish())
}

/// Decompress one unit's token stream back to `expected` bytes.
fn decode_unit(compressed: &[u8], expected: usize) -> Result<Vec<u8>, CoreError> {
    let mut model = Model::new();
    let mut dec = RangeDecoder::new(compressed);
    let mut out = vec![0u8; expected];
    let mut flags = 0u8;
    let mut bit = 8u8;
    let mut o = 0usize;
    let mut next = |dec: &mut RangeDecoder<'_>, model: &mut Model| -> Result<u8, CoreError> {
        let symbol = dec.decode(model).ok_or_else(|| CoreError::Corrupt {
            reason: "ao-lz: token stream ended early".into(),
        })?;
        u8::try_from(symbol).map_err(|_| CoreError::Corrupt {
            reason: "ao-lz: token byte out of range".into(),
        })
    };
    while o < expected {
        if bit == 8 {
            flags = next(&mut dec, &mut model)?;
            bit = 0;
        }
        let is_match = flags & (1 << bit) != 0;
        bit += 1;
        if is_match {
            let len_code = usize::from(next(&mut dec, &mut model)?);
            let dist_lo = usize::from(next(&mut dec, &mut model)?);
            let dist_hi = usize::from(next(&mut dec, &mut model)?);
            let len = len_code + MIN_MATCH;
            let dist = dist_lo | (dist_hi << 8);
            if dist == 0 || dist > o || o + len > expected {
                return Err(CoreError::Corrupt {
                    reason: "ao-lz: match out of bounds".into(),
                });
            }
            let start = o - dist;
            for k in 0..len {
                out[o + k] = out[start + k];
            }
            o += len;
        } else {
            out[o] = next(&mut dec, &mut model)?;
            o += 1;
        }
    }
    // The stream must end here; anything more is a mismatch.
    Ok(out)
}

/// Container-level compress: unit the plaintext, encode each unit.
fn compress_ao(plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    let unit_count = plaintext.len().div_ceil(UNIT_SIZE);
    let mut out = Vec::with_capacity(plaintext.len() / 2 + 16);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(
        &u32::try_from(UNIT_SIZE)
            .expect("unit size fits u32")
            .to_le_bytes(),
    );
    for u in 0..unit_count {
        let unit = &plaintext[u * UNIT_SIZE..((u + 1) * UNIT_SIZE).min(plaintext.len())];
        let comp = encode_unit(unit)?;
        out.extend_from_slice(
            &u32::try_from(comp.len())
                .map_err(|_| CoreError::Corrupt {
                    reason: "ao-lz: unit exceeds u32".into(),
                })?
                .to_le_bytes(),
        );
        out.extend_from_slice(&comp);
    }
    Ok(out)
}

/// Container-level decompress: decode every unit in order.
fn decompress_ao(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < 8 || &compressed[..4] != MAGIC {
        return Err(CoreError::Corrupt {
            reason: "ao-lz: bad magic or truncated header".into(),
        });
    }
    let unit_size = usize::try_from(u32::from_le_bytes(compressed[4..8].try_into().expect("4")))
        .map_err(|_| CoreError::Corrupt {
            reason: "ao-lz: unit size overflow".into(),
        })?;
    if unit_size == 0 {
        return Err(CoreError::Corrupt {
            reason: "ao-lz: zero unit size".into(),
        });
    }
    let expected = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
        reason: "ao-lz: expected length overflow".into(),
    })?;
    let unit_count = expected.div_ceil(unit_size);
    let mut out = Vec::with_capacity(expected);
    let mut pos = 8usize;
    for u in 0..unit_count {
        let expected_unit = (expected - u * unit_size).min(unit_size);
        if pos + 4 > compressed.len() {
            return Err(CoreError::Corrupt {
                reason: "ao-lz: truncated unit table".into(),
            });
        }
        let comp_len = usize::try_from(u32::from_le_bytes(
            compressed[pos..pos + 4].try_into().expect("4"),
        ))
        .map_err(|_| CoreError::Corrupt {
            reason: "ao-lz: unit length overflow".into(),
        })?;
        pos += 4;
        let end = pos
            .checked_add(comp_len)
            .ok_or_else(|| CoreError::Corrupt {
                reason: "ao-lz: unit length overflow".into(),
            })?;
        let comp = compressed.get(pos..end).ok_or_else(|| CoreError::Corrupt {
            reason: "ao-lz: truncated unit".into(),
        })?;
        out.extend_from_slice(&decode_unit(comp, expected_unit)?);
        pos = end;
    }
    if out.len() != expected {
        return Err(CoreError::Corrupt {
            reason: format!("ao-lz: decoded {} bytes, expected {expected}", out.len()),
        });
    }
    Ok(out)
}

/// Codec `0x26`: fine random access LZ. `min_compress_size` keeps tiny
/// drops on the general codecs — a 4 KiB unit boundary would be pure
/// overhead there.
pub struct AoLzCodec;

impl Codec for AoLzCodec {
    fn id(&self) -> u8 {
        // PARKED spike (see docs/fmt2-spike-results.md): the codec id
        // 0x26 is reserved but unregistered — nothing may emit it.
        0x26
    }

    fn name(&self) -> &'static str {
        "ao-lz"
    }

    fn min_compress_size(&self) -> usize {
        UNIT_SIZE * 2
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        compress_ao(plaintext)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        decompress_ao(compressed, expected_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress, decompress, CODEC_STORE};

    fn corpus() -> Vec<u8> {
        // Text-ish with repeats at unit-crossing distances.
        let line = "The lake holds its content deep, and every byte is addressed by its hash.\n";
        let mut v = Vec::new();
        for i in 0..4000 {
            v.extend_from_slice(line.as_bytes());
            v.extend_from_slice(format!("line {i}\n").as_bytes());
        }
        v
    }

    #[test]
    fn round_trips_across_units() {
        let data = corpus();
        let enc = compress_ao(&data).expect("compress");
        let dec =
            decompress_ao(&enc, u32::try_from(data.len()).expect("fits")).expect("decompress");
        assert_eq!(dec, data);
        assert!(
            enc.len() < data.len() / 2,
            "repetitive corpus must halve ({} -> {})",
            data.len(),
            enc.len()
        );
    }

    #[test]
    fn codec_trait_round_trips_and_reports_ratio() {
        let data = corpus();
        let enc = compress(CODEC_AO_LZ, &data).expect("compress");
        let dec = decompress(CODEC_AO_LZ, &enc, u32::try_from(data.len()).expect("fits"))
            .expect("decode");
        assert_eq!(dec, data);
        let ratio = enc.len() as f64 / data.len() as f64;
        println!("ao-lz ratio on synthetic corpus: {ratio:.4}");
    }

    #[test]
    fn rejects_bad_magic() {
        assert!(decompress_ao(b"NOPE", 10).is_err());
        assert!(decompress_ao(b"", 10).is_err());
    }

    #[test]
    fn min_compress_size_is_two_units() {
        let codec = AoLzCodec;
        assert_eq!(codec.min_compress_size(), UNIT_SIZE * 2);
        assert_eq!(codec.id(), 0x26);
    }
}
