//! Typed numeric-array transform codec (`0x27`, `num-xform`) — the
//! FITS/numeric-array sibling of csv-xform (#301/#353). Self-describing
//! container: the original header bytes are embedded verbatim, the
//! sample array is split into **byte planes** (all high bytes, then all
//! low bytes for big-endian 16-bit), each plane ZSTD-compressed
//! independently. Byte-plane splitting collapses the cross-byte
//! distance that generic codecs cannot match.
//!
//! Container `NXF1` (drop body):
//!
//! ```text
//! magic "NXF1" | u8 format | u32 header_len | header bytes |
//! u32 sample_count | u8 tail_len | tail bytes |
//! u16 plane_count | (u32 zstd_len | zstd plane) × plane_count
//! ```
//!
//! The header is stored ZSTD-compressed (FITS headers are 2880 bytes
//! of mostly spaces). Planes are the transformed sample streams:
//! `format` 1 (big-endian 16-bit) → 3 planes `[Δhigh, Δlow_hi_nibble,
//! Δlow_lo_nibble]` — wrapping byte deltas of the high byte and of
//! each low-byte nibble, which separates the smooth ramp from XOR
//! noise so each plane compresses to its own entropy; `format` 0
//! (8-bit) → 1 plane `[Δsamples]`. Other formats are rejected so the
//! tournament falls back to RICEPP or general codecs.

use crate::codec::{Codec, CoreError};

pub const MAGIC: &[u8; 4] = b"NXF1";
const FORMAT_BE16: u16 = 1;
const FORMAT_U8: u16 = 0;

/// Split samples into transformed planes; `previous` seeds the
/// wrapping byte deltas (0 for the first sample).
fn planes_for(format: u16, data: &[u8], sample_count: usize) -> Vec<Vec<u8>> {
    let delta_byte = |plane: &mut Vec<u8>, prev: &mut u8| {
        // Forward wrapping deltas (b[i] − b[i−1], seed 0) — the
        // decoder prefix-sums in the same direction.
        for b in plane.iter_mut() {
            let cur = *b;
            *b = cur.wrapping_sub(*prev);
            *prev = cur;
        }
    };
    match format {
        FORMAT_U8 => {
            let mut plane = data[..sample_count].to_vec();
            let mut prev = 0u8;
            delta_byte(&mut plane, &mut prev);
            vec![plane]
        }
        FORMAT_BE16 => {
            let mut high = Vec::with_capacity(sample_count);
            // Nibble planes are PACKED two nibbles per byte before
            // delta+zstd: one-nibble-per-byte planes waste the byte's
            // high half and zstd cannot recover it (the low_lo plane
            // is pure noise at the corpus's information floor).
            let mut low_hi = Vec::with_capacity(sample_count.div_ceil(2));
            let mut low_lo = Vec::with_capacity(sample_count.div_ceil(2));
            for s in 0..sample_count {
                high.push(data[s * 2]);
                let hi_nib = (data[s * 2 + 1] >> 4) & 0x0F;
                let lo_nib = data[s * 2 + 1] & 0x0F;
                // Even sample's nibbles in the LOW halves, odd
                // sample's nibbles in the HIGH halves of the pair
                // byte.
                if s % 2 == 0 {
                    low_hi.push(hi_nib);
                    low_lo.push(lo_nib);
                } else {
                    *low_hi.last_mut().expect("pushed at even s") |= hi_nib << 4;
                    *low_lo.last_mut().expect("pushed at even s") |= lo_nib << 4;
                }
            }
            let mut prev = 0u8;
            delta_byte(&mut high, &mut prev);
            let mut prev = 0u8;
            delta_byte(&mut low_hi, &mut prev);
            let mut prev = 0u8;
            delta_byte(&mut low_lo, &mut prev);
            // The pair construction above already packs two samples
            // per byte; the deltas are linear so prefix-summing the
            // packed stream restores the packed values exactly.
            vec![high, low_hi, low_lo]
        }
        _ => Vec::new(),
    }
}

fn encode_inner(data: &[u8], format: u16, header_len: usize) -> Result<Vec<u8>, CoreError> {
    if header_len > data.len() {
        return Err(CoreError::Corrupt {
            reason: "num-xform: header longer than input".into(),
        });
    }
    let bytes_per_sample = match format {
        FORMAT_U8 => 1usize,
        FORMAT_BE16 => 2usize,
        _ => {
            return Err(CoreError::Corrupt {
                reason: "num-xform: unsupported sample format".into(),
            });
        }
    };
    let body = &data[header_len..];
    let sample_count = body.len() / bytes_per_sample;
    if sample_count == 0 {
        return Err(CoreError::Corrupt {
            reason: "num-xform: no samples".into(),
        });
    }
    // The input may have a partial trailing sample (padding); it is
    // carried verbatim as a tail so reconstruction is byte-exact.
    let tail = body.len() % bytes_per_sample;

    let planes = planes_for(format, body, sample_count);
    if planes.is_empty() {
        return Err(CoreError::Corrupt {
            reason: "num-xform: unsupported sample format".into(),
        });
    }

    let mut out = Vec::with_capacity(data.len() / 2 + 64);
    out.extend_from_slice(MAGIC);
    out.push(format as u8);
    let header_zstd = crate::codec::compress(crate::codec::CODEC_ZSTD, &data[..header_len])?;
    for len in [header_len, header_zstd.len()] {
        out.extend_from_slice(
            &u32::try_from(len)
                .map_err(|_| CoreError::Corrupt {
                    reason: "num-xform: header exceeds u32".into(),
                })?
                .to_le_bytes(),
        );
    }
    out.extend_from_slice(&header_zstd);
    out.extend_from_slice(
        &u32::try_from(sample_count)
            .map_err(|_| CoreError::Corrupt {
                reason: "num-xform: sample count exceeds u32".into(),
            })?
            .to_le_bytes(),
    );
    out.push(u8::try_from(tail).map_err(|_| CoreError::Corrupt {
        reason: "num-xform: tail exceeds u8".into(),
    })?);
    if tail > 0 {
        out.extend_from_slice(&body[sample_count * bytes_per_sample..]);
    }
    out.extend_from_slice(
        &u16::try_from(planes.len())
            .expect("plane count small")
            .to_le_bytes(),
    );
    for plane in &planes {
        let zstd = crate::codec::compress(crate::codec::CODEC_ZSTD, plane)?;
        out.extend_from_slice(
            &u32::try_from(zstd.len())
                .map_err(|_| CoreError::Corrupt {
                    reason: "num-xform: plane exceeds u32".into(),
                })?
                .to_le_bytes(),
        );
        out.extend_from_slice(&zstd);
    }
    Ok(out)
}

/// In-place wrapping prefix sum (u8) over `plane`. Large planes are
/// summed block-parallel: a read-only pass computes per-block totals,
/// then an offset-broadcast pass applies the exclusive block offset
/// and the local prefix sum in one walk (no separate write pass).
fn prefix_sum_plane(plane: &mut [u8]) {
    const BLOCK: usize = 32 * 1024;
    if plane.len() <= BLOCK {
        let mut prev = 0u8;
        for b in plane.iter_mut() {
            prev = prev.wrapping_add(*b);
            *b = prev;
        }
        return;
    }
    use rayon::prelude::*;
    let mut blocks: Vec<&mut [u8]> = plane.chunks_mut(BLOCK).collect();
    let sums: Vec<u8> = blocks
        .par_iter()
        .map(|blk| blk.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)))
        .collect();
    let mut acc = 0u8;
    let offsets: Vec<u8> = sums
        .iter()
        .map(|&s| {
            let o = acc;
            acc = acc.wrapping_add(s);
            o
        })
        .collect();
    blocks
        .par_iter_mut()
        .zip(offsets.par_iter())
        .for_each(|(blk, &off)| {
            let mut prev = off;
            for b in blk.iter_mut() {
                prev = prev.wrapping_add(*b);
                *b = prev;
            }
        });
}

fn decode_inner(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < 10 || &compressed[..4] != MAGIC {
        return Err(CoreError::Corrupt {
            reason: "num-xform: bad magic or truncated header".into(),
        });
    }
    let format = u16::from(compressed[4]);
    let bytes_per_sample = match format {
        FORMAT_U8 => 1usize,
        FORMAT_BE16 => 2usize,
        _ => {
            return Err(CoreError::Corrupt {
                reason: "num-xform: unknown sample format".into(),
            });
        }
    };
    let mut pos = 5usize;
    let mut take = |n: usize| -> Result<&[u8], CoreError> {
        let end = pos.checked_add(n).ok_or_else(|| CoreError::Corrupt {
            reason: "num-xform: offset overflow".into(),
        })?;
        let s = compressed.get(pos..end).ok_or_else(|| CoreError::Corrupt {
            reason: "num-xform: truncated container".into(),
        })?;
        pos = end;
        Ok(s)
    };
    let header_raw_len = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
    let header_zstd_len = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
    let header_zstd = take(header_zstd_len)?.to_vec();
    let header = crate::codec::decompress(
        crate::codec::CODEC_ZSTD,
        &header_zstd,
        u32::try_from(header_raw_len).map_err(|_| CoreError::Corrupt {
            reason: "num-xform: header length overflow".into(),
        })?,
    )
    .map_err(|_| CoreError::Corrupt {
        reason: "num-xform: header decompress failed".into(),
    })?;
    let header_len = header.len();
    let sample_count = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
    let tail = usize::from(take(1)?[0]);
    let tail_bytes = take(tail)?.to_vec();
    let plane_count = usize::from(u16::from_le_bytes(take(2)?.try_into().expect("2")));
    let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
        reason: "num-xform: expected length overflow".into(),
    })?;
    if header_len + sample_count * bytes_per_sample + tail != expected_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "num-xform: header {} + {} samples ({} B/sample) + tail {} != expected {expected_us}",
                header_len, sample_count, bytes_per_sample, tail
            ),
        });
    }

    // Read every plane's zstd frame, then decode + prefix-sum them in
    // parallel: the inverse byte-delta is a per-byte dependency chain
    // over ~50 MiB on this corpus, and the three planes are
    // independent.
    let mut specs: Vec<(&[u8], u32)> = Vec::with_capacity(plane_count);
    for _ in 0..plane_count {
        let plane_len = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
        let zstd = take(plane_len)?;
        // Nibble planes are already paired two samples per byte at
        // construction; full planes carry one byte per sample.
        let plane_bound = match format {
            FORMAT_BE16 if !specs.is_empty() => sample_count.div_ceil(2),
            _ => sample_count,
        };
        specs.push((
            zstd,
            u32::try_from(plane_bound).map_err(|_| CoreError::Corrupt {
                reason: "num-xform: sample count overflow".into(),
            })?,
        ));
    }
    if pos != compressed.len() {
        return Err(CoreError::Corrupt {
            reason: "num-xform: trailing bytes after planes".into(),
        });
    }
    use rayon::prelude::*;
    let mut planes: Vec<Vec<u8>> = specs
        .into_par_iter()
        .map(|(zstd, bound)| crate::codec::decompress(crate::codec::CODEC_ZSTD, zstd, bound))
        .collect::<Result<Vec<_>, CoreError>>()?;
    // Invert the wrapping byte deltas (prefix-sum; `prev` tracks the
    // reconstructed byte, not the delta). For paired nibble planes
    // this runs on the PACKED bytes — the deltas were taken on packed
    // bytes too, so the nibbles stay in place.
    planes
        .par_iter_mut()
        .for_each(|plane| prefix_sum_plane(plane));

    let mut out = vec![0u8; expected_us];
    out[..header_len].copy_from_slice(&header);
    match (format, planes.as_slice()) {
        (FORMAT_U8, [plane]) if plane.len() == sample_count => {
            out[header_len..header_len + sample_count].copy_from_slice(plane);
        }
        (FORMAT_BE16, [high, low_hi, low_lo]) => {
            let pairs = sample_count.div_ceil(2);
            if low_hi.len() != pairs || low_lo.len() != pairs {
                return Err(CoreError::Corrupt {
                    reason: "num-xform: paired plane length mismatch".into(),
                });
            }
            if high.len() != sample_count {
                return Err(CoreError::Corrupt {
                    reason: "num-xform: high plane length mismatch".into(),
                });
            }
            let body = &mut out[header_len..header_len + sample_count * 2];
            // Re-interleave sample pairs in parallel over output
            // chunks (chunk boundaries align to pair boundaries; the
            // final chunk may hold one trailing even sample when
            // `sample_count` is odd). Chunked iterators keep every
            // load/store in bounds without per-sample checks.
            const CHUNK_SAMPLES: usize = 32 * 1024;
            body.par_chunks_mut(CHUNK_SAMPLES * 2)
                .enumerate()
                .for_each(|(ci, chunk)| {
                    let s0 = ci * CHUNK_SAMPLES;
                    let n = chunk.len() / 2;
                    let pair0 = s0 / 2;
                    let full_pairs = n / 2;
                    let hi_pairs = &high[s0..s0 + full_pairs * 2];
                    let lo_hi_s = &low_hi[pair0..pair0 + full_pairs];
                    let lo_lo_s = &low_lo[pair0..pair0 + full_pairs];
                    for (((o4, h2), &ph), &pl) in chunk[..full_pairs * 4]
                        .chunks_exact_mut(4)
                        .zip(hi_pairs.chunks_exact(2))
                        .zip(lo_hi_s.iter())
                        .zip(lo_lo_s.iter())
                    {
                        o4[0] = h2[0];
                        o4[1] = ((ph & 0x0F) << 4) | (pl & 0x0F);
                        o4[2] = h2[1];
                        o4[3] = (ph & 0xF0) | (pl >> 4);
                    }
                    if n % 2 == 1 {
                        // One trailing even sample (only possible in the
                        // final chunk when `sample_count` is odd).
                        let j = n - 1;
                        let pair = pair0 + full_pairs;
                        let ph = low_hi[pair];
                        let pl = low_lo[pair];
                        chunk[j * 2] = high[s0 + j];
                        chunk[j * 2 + 1] = ((ph & 0x0F) << 4) | (pl & 0x0F);
                    }
                });
        }
        _ => {
            return Err(CoreError::Corrupt {
                reason: "num-xform: plane layout does not match format".into(),
            });
        }
    }
    if tail > 0 {
        out[header_len + sample_count * bytes_per_sample..][..tail].copy_from_slice(&tail_bytes);
    }
    if out.len() != expected_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "num-xform: reconstructed {} bytes, expected {expected_us}",
                out.len()
            ),
        });
    }
    Ok(out)
}

/// Stream a BE16 `NXF1` container straight into `file`: decode the
/// three byte planes in parallel, prefix-sum them, then fuse the
/// re-interleave with parallel positioned writes (bounded buffers, no
/// full-file intermediate). Returns `Ok(false)` (having written
/// nothing) when the container is not the 3-plane BE16 shape so the
/// caller falls back to the regular decode path.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] on a malformed container or write
/// failure.
#[cfg(unix)]
pub fn decode_be16_to_file(
    compressed: &[u8],
    expected_len: u32,
    file: &std::fs::File,
) -> Result<bool, CoreError> {
    use std::os::unix::fs::FileExt as _;
    if compressed.len() < 10 || &compressed[..4] != MAGIC {
        return Err(CoreError::Corrupt {
            reason: "num-xform: bad magic or truncated header".into(),
        });
    }
    if u16::from(compressed[4]) != FORMAT_BE16 {
        return Ok(false);
    }
    let mut pos = 5usize;
    let mut take = |n: usize| -> Result<&[u8], CoreError> {
        let end = pos.checked_add(n).ok_or_else(|| CoreError::Corrupt {
            reason: "num-xform: offset overflow".into(),
        })?;
        let s = compressed.get(pos..end).ok_or_else(|| CoreError::Corrupt {
            reason: "num-xform: truncated container".into(),
        })?;
        pos = end;
        Ok(s)
    };
    let header_raw_len = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
    let header_zstd_len = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
    let header_zstd = take(header_zstd_len)?;
    let sample_count = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
    let tail = usize::from(take(1)?[0]);
    let tail_bytes = take(tail)?;
    let plane_count = usize::from(u16::from_le_bytes(take(2)?.try_into().expect("2")));
    if plane_count != 3 {
        return Ok(false);
    }
    let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
        reason: "num-xform: expected length overflow".into(),
    })?;
    let data_bytes = sample_count
        .checked_mul(2)
        .ok_or_else(|| CoreError::Corrupt {
            reason: "num-xform: sample count overflow".into(),
        })?;
    if header_raw_len + data_bytes + tail != expected_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "num-xform: header {} + {} samples + tail {} != expected {expected_us}",
                header_raw_len, sample_count, tail
            ),
        });
    }
    let pairs = sample_count.div_ceil(2);
    let bounds = [sample_count, pairs, pairs];
    let mut specs: Vec<(&[u8], u32)> = Vec::with_capacity(3);
    for &bound in &bounds {
        let plane_len = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
        let zstd = take(plane_len)?;
        specs.push((
            zstd,
            u32::try_from(bound).map_err(|_| CoreError::Corrupt {
                reason: "num-xform: sample count overflow".into(),
            })?,
        ));
    }
    if pos != compressed.len() {
        return Err(CoreError::Corrupt {
            reason: "num-xform: trailing bytes after planes".into(),
        });
    }
    let header = crate::codec::decompress(
        crate::codec::CODEC_ZSTD,
        header_zstd,
        u32::try_from(header_raw_len).map_err(|_| CoreError::Corrupt {
            reason: "num-xform: header length overflow".into(),
        })?,
    )?;
    use rayon::prelude::*;
    let planes: Vec<Vec<u8>> = specs
        .into_par_iter()
        .map(|(zstd, bound)| crate::codec::decompress(crate::codec::CODEC_ZSTD, zstd, bound))
        .collect::<Result<Vec<_>, CoreError>>()?;
    if header.len() != header_raw_len
        || planes[0].len() != sample_count
        || planes[1].len() != pairs
        || planes[2].len() != pairs
    {
        return Err(CoreError::Corrupt {
            reason: "num-xform: plane layout does not match format".into(),
        });
    }
    let mut planes = planes;
    planes
        .par_iter_mut()
        .for_each(|plane| prefix_sum_plane(plane));
    let mut it = planes.into_iter();
    let high = it.next().expect("3 planes");
    let low_hi = it.next().expect("3 planes");
    let low_lo = it.next().expect("3 planes");
    let io_err = |e: std::io::Error| CoreError::Corrupt {
        reason: format!("num-xform: write failed: {e}"),
    };
    if !header.is_empty() {
        file.write_all_at(&header, 0).map_err(&io_err)?;
    }
    let base_offset = header.len() as u64;
    const CHUNK_SAMPLES: usize = 192 * 1024;
    let chunks = sample_count.div_ceil(CHUNK_SAMPLES);
    (0..chunks)
        .into_par_iter()
        .try_for_each(|ci| -> Result<(), CoreError> {
            let s0 = ci * CHUNK_SAMPLES;
            let n = (sample_count - s0).min(CHUNK_SAMPLES);
            let mut buf = vec![0u8; n * 2];
            let full_pairs = n / 2;
            let hi_pairs = &high[s0..s0 + full_pairs * 2];
            let lo_hi_s = &low_hi[s0 / 2..s0 / 2 + full_pairs];
            let lo_lo_s = &low_lo[s0 / 2..s0 / 2 + full_pairs];
            for (((o4, h2), &ph), &pl) in buf[..full_pairs * 4]
                .chunks_exact_mut(4)
                .zip(hi_pairs.chunks_exact(2))
                .zip(lo_hi_s.iter())
                .zip(lo_lo_s.iter())
            {
                o4[0] = h2[0];
                o4[1] = ((ph & 0x0F) << 4) | (pl & 0x0F);
                o4[2] = h2[1];
                o4[3] = (ph & 0xF0) | (pl >> 4);
            }
            if n % 2 == 1 {
                let j = n - 1;
                let pair = s0 / 2 + full_pairs;
                let ph = low_hi[pair];
                let pl = low_lo[pair];
                buf[j * 2] = high[s0 + j];
                buf[j * 2 + 1] = ((ph & 0x0F) << 4) | (pl & 0x0F);
            }
            file.write_all_at(&buf, base_offset + (s0 as u64) * 2)
                .map_err(&io_err)
        })?;
    if tail > 0 {
        file.write_all_at(tail_bytes, base_offset + (sample_count as u64) * 2)
            .map_err(&io_err)?;
    }
    Ok(true)
}

/// Derive the container parameters from a FITS header scan: returns
/// `(header_len, format)` when the file is a supported FITS image
/// (`BITPIX` 8 or 16; FITS samples are big-endian).
#[must_use]
pub fn fits_layout(data: &[u8], bitpix: i32, naxis1: u32, naxis2: u32) -> Option<(usize, u16)> {
    let bytes_per_sample = match bitpix {
        8 => 1usize,
        16 => 2usize,
        _ => return None,
    };
    let pixels = u64::from(naxis1) * u64::from(naxis2);
    let data_bytes = pixels.checked_mul(bytes_per_sample as u64)?;
    let header_len = data.len().checked_sub(usize::try_from(data_bytes).ok()?)?;
    Some((header_len, if bytes_per_sample == 1 { 0 } else { 1 }))
}

/// Codec `0x27`: typed numeric-array byte-plane transform. Registered;
/// the FITS categorizer claims with this id and the whole-file
/// tournament also keeps RICEPP in competition (best of the two
/// structural codecs wins per file).
pub struct NxXformCodec;

impl Codec for NxXformCodec {
    fn id(&self) -> u8 {
        super::CODEC_NUM_XFORM
    }

    fn name(&self) -> &'static str {
        "num-xform"
    }

    fn min_compress_size(&self) -> usize {
        4096
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        // Without a FITS header scan there is no header/data boundary;
        // the tournament passes this codec only categorizer-claimed
        // files, where the layout is provided via codec params (see
        // the writer). Direct callers get the no-header layout: the
        // whole input is the sample array.
        encode_inner(plaintext, FORMAT_BE16, 0)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        decode_inner(compressed, expected_len)
    }
}

/// Layout-aware compress used by the writer: `header_len` bytes are
/// carried verbatim and the rest is treated as `format` samples.
///
/// # Errors
/// Returns [`CoreError::Corrupt`] for unsupported formats or sizes.
pub fn compress_with_layout(
    data: &[u8],
    format: u16,
    header_len: usize,
) -> Result<Vec<u8>, CoreError> {
    encode_inner(data, format, header_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::CODEC_ZSTD;

    /// A minimal FITS-shaped buffer: 2880-byte space-padded header
    /// (`BITPIX 16`, `NAXIS1 64`, `NAXIS2 64`) + BE16 pixels with a
    /// smooth gradient — smooth enough that byte planes collapse.
    fn fits_buffer(pixels: usize) -> Vec<u8> {
        let header_len = 2880usize;
        let mut data = vec![b' '; header_len];
        let mut put = |off: usize, rec: &str| {
            let b = rec.as_bytes();
            data[off..off + b.len()].copy_from_slice(b);
        };
        put(0, "SIMPLE  =                    T");
        put(80, "BITPIX  =                   16");
        put(160, "NAXIS   =                    2");
        put(240, "NAXIS1  =                   64");
        put(320, "NAXIS2  =                    64");
        put(400, "END");
        // Mirrors the bench generator (datasets.rs fits-synthetic):
        // smooth ramp base with 4-bit noise in the low bits.
        let mut state = 0x1234_5678u64;
        for i in 0..pixels {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let base = ((i as u64) / 8) & 0xFFFF;
            let noise = (state >> 56) & 0x0F;
            let value = (base ^ noise) & 0xFFFF;
            data.push((value >> 8) as u8);
            data.push(value as u8);
        }
        data
    }

    fn layout_of(data: &[u8]) -> (usize, u16) {
        fits_layout(data, 16, 64, 64).expect("supported fits")
    }

    #[test]
    fn fits_round_trips_byte_exact_and_collapses_planes() {
        let data = fits_buffer(64 * 64);
        let (header_len, format) = layout_of(&data);
        let enc = compress_with_layout(&data, format, header_len).expect("compress");
        let dec = NxXformCodec
            .decompress(&enc, u32::try_from(data.len()).expect("fits"))
            .expect("decode");
        assert_eq!(dec, data, "byte-exact round trip");
        let flat_zstd = crate::codec::compress(CODEC_ZSTD, &data).expect("zstd");
        assert!(
            enc.len() < flat_zstd.len(),
            "plane split must beat flat ZSTD ({} vs {})",
            enc.len(),
            flat_zstd.len()
        );
    }

    #[test]
    fn gradient_fits_lands_well_under_the_field() {
        let data = fits_buffer(64 * 64);
        let (header_len, format) = layout_of(&data);
        let enc = compress_with_layout(&data, format, header_len).expect("compress");
        let ratio = enc.len() as f64 / data.len() as f64 * 100.0;
        println!("num-xform ratio on gradient FITS: {ratio:.2}%");
        assert!(ratio < 25.0, "acceptance: ≤ 25% (measured {ratio:.2}%)");
    }

    #[test]
    fn odd_sample_count_and_chunk_crossing_round_trip() {
        // > CHUNK_SAMPLES (32 KiB) with an odd sample count and a
        // trailing odd byte: exercises the parallel re-interleave's
        // chunk boundaries, the odd final sample, and the tail.
        let samples = 33_001usize;
        let mut data = Vec::with_capacity(samples * 2 + 1);
        for s in 0..samples {
            let v = ((s / 8) ^ (s * 7)) & 0xFFFF;
            data.push((v >> 8) as u8);
            data.push(v as u8);
        }
        data.push(0x5Au8); // partial trailing sample carried as tail
        let enc = encode_inner(&data, FORMAT_BE16, 0).expect("encode");
        let dec = decode_inner(&enc, u32::try_from(data.len()).expect("len")).expect("decode");
        assert_eq!(dec, data, "byte-exact round trip");

        // 8-bit single-plane format, parallel interleave is a copy.
        let mut bytes = Vec::with_capacity(40_000);
        for s in 0..40_000usize {
            bytes.push(((s / 4) ^ (s * 3)) as u8);
        }
        let enc = encode_inner(&bytes, FORMAT_U8, 0).expect("encode u8");
        let dec = decode_inner(&enc, u32::try_from(bytes.len()).expect("len")).expect("decode u8");
        assert_eq!(dec, bytes);
    }

    #[test]
    fn rejects_unknown_sample_format() {
        let mut data = vec![b'N', b'X', b'F', b'1'];
        data.push(9); // unknown format
        data.extend_from_slice(&0u32.to_le_bytes());
        assert!(decode_inner(&data, 0).is_err());
    }

    #[test]
    fn bad_magic_is_rejected() {
        assert!(decode_inner(b"NOPE!", 0).is_err());
        assert!(decode_inner(b"", 10).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn streaming_be16_to_file_matches_full_decode() {
        let data = fits_buffer(64 * 64);
        let (header_len, format) = layout_of(&data);
        let enc = compress_with_layout(&data, format, header_len).expect("compress");
        let path = std::env::temp_dir().join(format!(
            "limnifs-numxform-stream-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let file = std::fs::File::create(&path).expect("create");
        let handled = decode_be16_to_file(&enc, data.len() as u32, &file).expect("stream");
        assert!(handled, "BE16 container handled");
        drop(file);
        let got = std::fs::read(&path).expect("read");
        assert_eq!(got, data, "streamed output byte-exact");
        let _ = std::fs::remove_file(&path);

        // Non-BE16 containers decline the fast path (fallback).
        let u8_enc = encode_inner(&[0u8; 64], FORMAT_U8, 0).expect("u8 encode");
        let file = std::fs::File::create(&path).expect("create");
        let handled = decode_be16_to_file(&u8_enc, 64, &file).expect("u8 stream");
        assert!(!handled, "U8 container falls back");
        drop(file);
        let _ = std::fs::remove_file(&path);
    }
}
