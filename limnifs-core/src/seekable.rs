//! Seekable drop container (slab format v2).
//!
//! Prior art: the zstd Seekable Format — independent frames plus a
//! trailing index — and Fuchsia BlobFS seek-table reads. A drop whose
//! plaintext is large cannot serve a cold random read without
//! decompressing the whole payload: tebako measured ~48 GiB of wasted
//! decode reading a 19.5 MiB file through 8 KiB windows (limnifs#192).
//!
//! The container is codec-agnostic: every frame is an independently
//! decodable stream of one codec covering one contiguous plaintext
//! sub-range, and a footer indexes them.
//!
//! ```text
//! container := frame* footer
//! frame      := independently-decodable codec stream covering one
//!               contiguous uncompressed sub-range
//! footer     := per frame (order): u32 uncomp_len, u32 comp_len,
//!               then a fixed 12-byte tail:
//!               magic "LMSK", u16 version=1, u32 frame_count
//! ```
//!
//! `plaintext_range` decompresses only the frames covering the
//! requested window (binary search on cumulative uncompressed
//! offsets), so a cold 8 KiB read on a 19.5 MiB drop costs at most
//! one 256 KiB frame.

use std::sync::atomic::{AtomicU64, Ordering};

use rayon::prelude::*;

use crate::codec::{self, CodecTunables};
use crate::error::CoreError;

/// Process-wide count of container frames decompressed. Windowed-read
/// canaries assert cold random reads touch a
/// bounded number of frames instead of the whole drop.
static FRAMES_DECODED: AtomicU64 = AtomicU64::new(0);

/// Frames decompressed since process start (see [`FRAMES_DECODED`]).
#[must_use]
pub fn frames_decoded() -> u64 {
    FRAMES_DECODED.load(Ordering::Relaxed)
}

/// Count one frame decode performed outside this module (the
/// frame-cached range path in `slab_cache` decodes frames directly).
pub(crate) fn count_frame_decode() {
    FRAMES_DECODED.fetch_add(1, Ordering::Relaxed);
}

/// Cache key for one frame of one drop: BLAKE3(drop_id ‖ frame_index).
#[must_use]
pub fn frame_key(drop_id: &[u8; 32], frame_index: u32) -> [u8; 32] {
    let mut buf = [0u8; 36];
    buf[..32].copy_from_slice(drop_id);
    buf[32..36].copy_from_slice(&frame_index.to_le_bytes());
    crate::merkle::hash_section(&buf)
}

/// Magic trailing every seekable container footer.
pub const SEEKABLE_MAGIC: [u8; 4] = *b"LMSK";

/// Container layout version (8-byte footer entries, no per-frame hash).
pub const SEEKABLE_VERSION: u16 = 1;

/// Container layout version 2: 40-byte footer entries carrying a
/// per-frame `BLAKE3(plaintext)` commitment (spec `bit-level/48`,
/// LMSK v2) so a single ranged frame decode is independently
/// verifiable — the sub-drop audit unit for PoR-lite checks.
pub const SEEKABLE_VERSION_V2: u16 = 2;

/// Per-frame entry width in bytes (v1: 8, v2: 40).
pub const FOOTER_ENTRY_LEN_V1: usize = 8;
pub const FOOTER_ENTRY_LEN_V2: usize = 40;

/// Fixed footer tail: magic (4) + version (2) + frame_count (4).
/// The count lives in the tail (fixed distance from the container's
/// end) so the footer can be parsed back-to-front without knowing
/// the frame count up front — same trick as zstd's seekable footer.
const FOOTER_TAIL_LEN: usize = 10;

/// Containers up to this plaintext size decode sequentially into one
/// output buffer even on a multi-threaded pool.
const SEQUENTIAL_APPEND_MAX: usize = 64 * 1024 * 1024;

/// Default uncompressed frame size (writer-side only). Matches the zstd
/// seekable format's recommended frame size: large enough that
/// per-frame codec overhead is amortised, small enough that a cold
/// random read stays cheap. Not a wire constant — the footer carries
/// every frame's length, so writers may choose another size
/// ([`encode_seekable_with_frame_size`], #477) and every reader decodes it.
pub const SEEKABLE_FRAME_SIZE: usize = 256 * 1024;

/// Writer emission threshold: drops whose plaintext exceeds this
/// length are encoded as containers (when their codec is
/// [`is_seekable_codec`]).
pub const SEEKABLE_EMISSION_THRESHOLD: usize = 1024 * 1024;

/// Drop-record flag: the window bytes are a seekable container.
pub const DROP_FLAG_SEEKABLE: u8 = 0x01;

/// Can this codec's output be split into independent frames?
///
/// General stream codecs (LZ4, ZSTD, XZ, Brotli, Deflate, Snappy,
/// PPMd, bzip2, ...) encode any sub-range standalone, so a container
/// of them is seekable. Stateless transforms and composites (byte
/// shuffle, bitshuffle, word/tag transforms, `brotli-lw`,
/// `precomp-deflate-lw`) are seekable too: each frame is a fresh
/// `compress_with_tunables(codec, frame)` call whose output decodes
/// standalone (the transform metadata — word/tag dictionaries, shuffle
/// item size, deflate-stream transform payload — lives inside that
/// frame's stream), so the ratio-tier codecs `max-ratio` picks per
/// solid group frame at the configured frame size instead of falling
/// back to a monolithic group (#658).
///
/// Excluded:
/// - STORE — already trivially seekable, frames would add overhead;
/// - FLAC / RICEPP / GLZA — whole-stream models (audio/entropy
///   coders that need the complete input);
/// - FSST+Brotli — trained-dictionary composite whose win comes from
///   cross-stream shared state (and seekable drops carry
///   `dict_id = NO_DICT`);
/// - `precomp-deflate` / `precomp-jpeg` — container transforms that
///   reject inputs without a transformable stream, so an arbitrary
///   frame cannot be encoded with them (a group-level winner keeps a
///   monolithic group).
#[must_use]
pub fn is_seekable_codec(codec_id: u8) -> bool {
    matches!(
        codec_id,
        codec::CODEC_LZ4
            | codec::CODEC_LZ4_HC
            | codec::CODEC_ZSTD
            | codec::CODEC_XZ
            | codec::CODEC_BROTLI
            | codec::CODEC_DEFLATE
            | codec::CODEC_SNAPPY
            | codec::CODEC_BZIP2
            | codec::CODEC_PPMD
            | codec::CODEC_PPMD8
            | codec::CODEC_LIBDEFLATE
            | codec::CODEC_DEFLATE64
            | codec::CODEC_BLOSC2_SHUFFLE_LZ4
            | codec::CODEC_SHUFFLE_ZSTD
            | codec::CODEC_BITSHUFFLE_LZ4
            | codec::CODEC_TEXT_XFORM
            | codec::CODEC_SHUFFLE_XZ
            | codec::CODEC_XML_XFORM
            | codec::CODEC_BROTLI_LW
            | codec::CODEC_PRECOMP_DEFLATE_LW
    )
}

/// Encode `plaintext` as a seekable container of `codec_id` frames.
///
/// Frames are fixed at [`SEEKABLE_FRAME_SIZE`] uncompressed bytes
/// (the last frame may be shorter); the drop's `DropId` still hashes
/// the full plaintext, so dedup is unaffected.
///
/// # Errors
///
/// Propagates codec compression errors.
pub fn encode_seekable(
    codec_id: u8,
    plaintext: &[u8],
    tunables: &CodecTunables,
) -> Result<Vec<u8>, CoreError> {
    encode_seekable_with_frame_size(codec_id, plaintext, tunables, SEEKABLE_FRAME_SIZE)
}

/// [`encode_seekable`] with an explicit uncompressed frame size.
///
/// The footer records every frame's uncompressed and compressed
/// length, so any frame size decodes on every LMSK v1 reader — the
/// constant is only the writer's default (#477). A larger frame spends
/// random-read cost (one frame per window) to keep cross-frame context
/// (ratio); the last frame may be shorter.
///
/// # Errors
///
/// Propagates codec compression errors; [`CoreError::Corrupt`] when
/// `frame_size` is zero or exceeds `u32`.
pub fn encode_seekable_with_frame_size(
    codec_id: u8,
    plaintext: &[u8],
    tunables: &CodecTunables,
    frame_size: usize,
) -> Result<Vec<u8>, CoreError> {
    encode_container(codec_id, plaintext, tunables, frame_size, false)
}

/// Encode `plaintext` as an **LMSK v2** seekable container with
/// per-frame `BLAKE3(frame_plaintext)` commitments in the footer
/// (40 bytes per frame entry, spec `bit-level/48`). Readers verify
/// every decoded frame's hash automatically — catching single-frame
/// bitrot on a ranged GET or PoR-lite spot check without downloading
/// the rest of the drop.
///
/// # Errors
///
/// Propagates codec compression errors.
pub fn encode_seekable_v2(
    codec_id: u8,
    plaintext: &[u8],
    tunables: &CodecTunables,
) -> Result<Vec<u8>, CoreError> {
    encode_seekable_v2_with_frame_size(codec_id, plaintext, tunables, SEEKABLE_FRAME_SIZE)
}

/// [`encode_seekable_v2`] with an explicit uncompressed frame size
/// (see [`encode_seekable_with_frame_size`]).
///
/// # Errors
///
/// Propagates codec compression errors; [`CoreError::Corrupt`] when
/// `frame_size` is zero or exceeds `u32`.
pub fn encode_seekable_v2_with_frame_size(
    codec_id: u8,
    plaintext: &[u8],
    tunables: &CodecTunables,
    frame_size: usize,
) -> Result<Vec<u8>, CoreError> {
    encode_container(codec_id, plaintext, tunables, frame_size, true)
}

/// Containers whose plaintext reaches this size encode their frames on
/// the rayon pool (`encode_container`); smaller ones stay sequential.
/// Determinism is unaffected: each frame is an independent pure
/// function of its plaintext bytes and the per-frame tunables, and the
/// indexed parallel collect re-sequences results by frame order.
const PARALLEL_FRAME_ENCODE_MIN: usize = 4 * 1024 * 1024;

/// Compress one LMSK frame and (for v2 containers) compute its
/// `BLAKE3(plaintext)` commitment.
fn encode_one_frame(
    codec_id: u8,
    frame: &[u8],
    tunables: &CodecTunables,
    v2: bool,
) -> Result<(Vec<u8>, Option<[u8; 32]>), CoreError> {
    let compressed = codec::compress_with_tunables(codec_id, frame, tunables)?;
    let hash = if v2 {
        Some(crate::merkle::hash_section(frame))
    } else {
        None
    };
    Ok((compressed, hash))
}

/// Maximum plaintext length of an `archive` (`precomp-deflate-lw`,
/// codec `0x3A`) frame that carries deflate streams (#679): a cold
/// 8 KiB window on such a frame must rebuild only a bounded number of
/// streams to stay under the 50 ms CPU budget. Frames without streams
/// keep the nominal profile frame size.
const PRECOMP_DEFLATE_LW_DENSE_FRAME_BYTES: usize = 256 * 1024;

/// Maximum plaintext length of a merged stream-free text frame for
/// codec `0x3A` (#679): 13/8 of the nominal profile frame size (6.5 MiB
/// for the archive profile's 4 MiB frames). Splitting a nominal frame
/// around a deflate stream leaves adjacent pure-text frames; merging
/// them back up to this bound recovers Brotli ratio lost at the split
/// boundary while keeping the cold 8 KiB decode under the 50 ms CPU
/// budget (measured 29 ms for a 6.3 MiB py-rep text frame and 47 ms for
/// a 5.2 MiB py-sub text frame). A smaller configured frame size keeps
/// a proportionally smaller cap (512 KiB test frames stay unmerged).
fn text_merge_max_bytes(frame_size: usize) -> usize {
    frame_size.saturating_mul(13) / 8
}

/// Minimum frame plaintext length that satisfies `max_frame_payload_len`
/// for a frame carrying streams whose transformed pools total
/// `raw_plus_meta` after replacing `slice_bytes` of plaintext (#679):
/// the transformed payload is `raw_plus_meta + (frame_len - slice_bytes)`
/// and must be `<= 8 × frame_len + 1 MiB`, i.e.
/// `frame_len >= (raw_plus_meta - slice_bytes - 1 MiB) / 7`. The 64 KiB
/// margin covers the stream table.
fn min_frame_len_for_payload(raw_plus_meta: usize, slice_bytes: usize) -> usize {
    let excess = raw_plus_meta
        .saturating_sub(slice_bytes)
        .saturating_sub(1 << 20);
    if excess == 0 {
        0
    } else {
        excess.div_ceil(7).saturating_add(64 * 1024)
    }
}

/// Split `plaintext` into seekable frame ranges for codec `0x3A`
/// (`precomp-deflate-lw`, #679).
///
/// Frames without a transformable deflate stream stay at the nominal
/// profile frame size (large Brotli frames preserve ratio on text).
/// Inside a nominal frame that contains streams, long stream-free
/// runs stay in one large frame, sets of streams are grouped into
/// stream-aligned frames of at most
/// [`PRECOMP_DEFLATE_LW_DENSE_FRAME_BYTES`] plaintext bytes, and a
/// stream whose decoded transform payload needs a larger frame keeps
/// enough following stream-free text to satisfy the payload bound
/// (otherwise the transform would fall back to raw `brotli-lw` and
/// lose the deflate ratio win). Adjacent stream-free frames are then
/// merged greedily up to
/// [`PRECOMP_DEFLATE_LW_TEXT_MERGE_MAX_BYTES`] to recover the Brotli
/// ratio lost at split boundaries.
fn precomp_deflate_lw_frame_ranges(plaintext: &[u8], frame_size: usize) -> Vec<(usize, usize)> {
    let mut raw_ranges: Vec<(usize, usize, bool)> = Vec::new();
    let mut base = 0usize;
    for nom in plaintext.chunks(frame_size) {
        let spans = crate::codec::precomp_deflate::frame_split_spans(nom);
        if spans.is_empty() {
            raw_ranges.push((base, base + nom.len(), true));
            base += nom.len();
            continue;
        }
        let limit = frame_size.min(PRECOMP_DEFLATE_LW_DENSE_FRAME_BYTES);
        let mut pos = 0usize;
        let mut idx = 0usize;
        while pos < nom.len() {
            while idx < spans.len() && spans[idx].end <= pos {
                idx += 1;
            }
            if idx >= spans.len() {
                raw_ranges.push((base + pos, base + nom.len(), true));
                break;
            }
            let start = spans[idx].start;
            if start > pos && start - pos >= limit {
                // A long stream-free gap keeps the large Brotli frame.
                raw_ranges.push((base + pos, base + start, true));
                pos = start;
                continue;
            }
            // Group consecutive streams into stream-aligned frames of
            // at most `limit` plaintext bytes (including any small
            // leading gap).
            let group_start = pos;
            let max_end = group_start + limit;
            let mut group_end = spans[idx].end;
            let mut group_raw = spans[idx].raw_plus_meta;
            let mut group_slices = spans[idx].slice_bytes;
            let mut next = idx + 1;
            while next < spans.len() && spans[next].end <= max_end {
                group_end = spans[next].end;
                group_raw = group_raw.saturating_add(spans[next].raw_plus_meta);
                group_slices = group_slices.saturating_add(spans[next].slice_bytes);
                next += 1;
            }
            let group_len = group_end - group_start;
            let required = min_frame_len_for_payload(group_raw, group_slices);
            let mut frame_end = group_end;
            let mut next_idx = next;
            if required > group_len {
                // Give the frame enough trailing stream-free text to fit
                // its transformed payload bound; failing that, absorb
                // the rest of the nominal frame.
                let boundary = spans.get(next).map_or(nom.len(), |s| s.start);
                if boundary.saturating_sub(group_start) >= required {
                    frame_end = boundary;
                } else {
                    frame_end = nom.len();
                    next_idx = spans.len();
                }
            }
            raw_ranges.push((base + group_start, base + frame_end, false));
            pos = frame_end;
            idx = next_idx;
        }
        base += nom.len();
    }
    let merge_cap = text_merge_max_bytes(frame_size);
    let mut merged: Vec<(usize, usize, bool)> = Vec::with_capacity(raw_ranges.len());
    for (start, end, text_only) in raw_ranges {
        if let Some(last) = merged.last_mut() {
            if last.2 && text_only && end.saturating_sub(last.0) <= merge_cap {
                last.1 = end;
                continue;
            }
        }
        merged.push((start, end, text_only));
    }
    merged.into_iter().map(|(s, e, _)| (s, e)).collect()
}

fn encode_container(
    codec_id: u8,
    plaintext: &[u8],
    tunables: &CodecTunables,
    frame_size: usize,
    v2: bool,
) -> Result<Vec<u8>, CoreError> {
    if frame_size == 0 || u32::try_from(frame_size).is_err() {
        return Err(CoreError::Corrupt {
            reason: format!("seekable frame size {frame_size} is zero or exceeds u32"),
        });
    }
    let chunks: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[][..]]
    } else if codec_id == codec::CODEC_PRECOMP_DEFLATE_LW {
        precomp_deflate_lw_frame_ranges(plaintext, frame_size)
            .into_iter()
            .map(|(start, end)| &plaintext[start..end])
            .collect()
    } else {
        plaintext.chunks(frame_size).collect()
    };
    let frame_count = chunks.len();
    let entry_len = if v2 {
        FOOTER_ENTRY_LEN_V2
    } else {
        FOOTER_ENTRY_LEN_V1
    };
    let frame_tunables = frame_scoped_tunables(tunables, frame_size);
    // Frames are independent, so multi-frame containers can encode them
    // on the rayon pool. Results are re-sequenced by frame index (an
    // indexed `collect`), so the container bytes are identical to the
    // sequential loop — determinism is unchanged. Small containers stay
    // sequential: the fan-out overhead outweighs the work there.
    let encoded: Vec<Result<(Vec<u8>, Option<[u8; 32]>), CoreError>> =
        if frame_count >= 2 && plaintext.len() >= PARALLEL_FRAME_ENCODE_MIN {
            chunks
                .par_iter()
                .map(|frame| encode_one_frame(codec_id, frame, &frame_tunables, v2))
                .collect()
        } else {
            chunks
                .iter()
                .map(|frame| encode_one_frame(codec_id, frame, &frame_tunables, v2))
                .collect()
        };
    let mut out = Vec::with_capacity(plaintext.len() / 2 + frame_count * entry_len);
    let mut comp_lens = Vec::with_capacity(frame_count);
    let mut hashes = Vec::with_capacity(if v2 { frame_count } else { 0 });
    for result in encoded {
        let (compressed, hash) = result?;
        comp_lens.push(
            u32::try_from(compressed.len()).map_err(|_| CoreError::Corrupt {
                reason: "seekable frame compressed length exceeds u32".into(),
            })?,
        );
        if v2 {
            hashes.push(hash.expect("v2 frame hash computed"));
        }
        out.extend_from_slice(&compressed);
    }
    let body_len = out.len();
    for (i, (frame, comp_len)) in chunks.iter().zip(&comp_lens).enumerate() {
        out.extend_from_slice(
            &u32::try_from(frame.len())
                .expect("frame plaintext fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(&comp_len.to_le_bytes());
        if v2 {
            out.extend_from_slice(&hashes[i]);
        }
    }
    out.extend_from_slice(&SEEKABLE_MAGIC);
    let version_bytes = if v2 {
        SEEKABLE_VERSION_V2.to_le_bytes()
    } else {
        SEEKABLE_VERSION.to_le_bytes()
    };
    out.extend_from_slice(&version_bytes);
    out.extend_from_slice(
        &u32::try_from(frame_count)
            .expect("frame count fits u32")
            .to_le_bytes(),
    );
    debug_assert_eq!(
        body_len + frame_count * entry_len + FOOTER_TAIL_LEN,
        out.len()
    );
    Ok(out)
}

/// Tunables scoped to one frame. A frame's match history never exceeds
/// the frame, so an explicitly set xz dictionary larger than the frame
/// buys nothing and costs the encoder a setup proportional to the
/// dictionary on every frame (#477: +70% create CPU on 4 MiB frames
/// under a 32 MiB dictionary). Clamps `xz_dict_mb` up to the frame
/// size in whole MiB; the compressed stream is unchanged, only the xz
/// header's dictionary property shrinks. An unset dictionary (codec
/// default) is left alone.
fn frame_scoped_tunables(tunables: &CodecTunables, frame_size: usize) -> CodecTunables {
    let mut scoped = tunables.clone();
    const MIB: usize = 1024 * 1024;
    if scoped.xz_dict_mb > 0 && (scoped.xz_dict_mb as usize) * MIB > frame_size {
        scoped.xz_dict_mb = u32::try_from(frame_size.div_ceil(MIB)).unwrap_or(1);
    }
    scoped
}

/// Parsed container footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeekFooter {
    /// Uncompressed length of each frame, in order.
    pub uncomp_lens: Vec<u32>,
    /// Compressed length of each frame, in order.
    pub comp_lens: Vec<u32>,
    /// Per-frame BLAKE3 commitments (v2 only; empty for v1).
    pub frame_hashes: Vec<[u8; 32]>,
    /// Container layout version (1 or 2).
    pub version: u16,
    /// Cumulative uncompressed offset at the START of frame `i`
    /// (`starts[i]`), plus the total as the final entry. Precomputed
    /// once at parse time so the hot windowed-read path (footer is
    /// memoized per drop) pays no per-window allocation or scan to
    /// locate the covering frame.
    starts: Vec<u64>,
    /// Cached `starts[len]` — the drop's plaintext length.
    total_uncomp: u64,
}

impl SeekFooter {
    /// Cumulative uncompressed offset at the START of frame `i`.
    #[must_use]
    pub fn uncomp_offset(&self, i: usize) -> u64 {
        self.starts[i.min(self.starts.len() - 1)]
    }

    /// Total uncompressed length.
    #[must_use]
    pub const fn total_uncomp(&self) -> u64 {
        self.total_uncomp
    }

    /// Total compressed length of all frames (footer excluded).
    #[must_use]
    pub fn total_comp(&self) -> u64 {
        self.comp_lens.iter().map(|&l| u64::from(l)).sum()
    }

    /// Approximate heap footprint of this footer in bytes (its three
    /// vectors plus the cumulative-offset table). Used by the reader's
    /// footer cache to keep its byte budget honest: a hostile
    /// container's footer can be ~2x the size of the window that
    /// carries it, so a count-only cap is not a memory bound.
    #[must_use]
    pub fn heap_bytes(&self) -> usize {
        self.uncomp_lens.len() * std::mem::size_of::<u32>()
            + self.comp_lens.len() * std::mem::size_of::<u32>()
            + self.frame_hashes.len() * std::mem::size_of::<[u8; 32]>()
            + self.starts.len() * std::mem::size_of::<u64>()
    }

    /// Index of the first frame whose plaintext range crosses `off`
    /// (the frame containing `off`). O(log n) over the precomputed
    /// cumulative starts — no allocation.
    #[must_use]
    pub fn frame_containing(&self, off: u64) -> usize {
        self.starts.partition_point(|&s| s <= off).saturating_sub(1)
    }

    /// Cumulative compressed offset of frame `i`'s bytes in the
    /// container (sum of the compressed lengths before it).
    #[must_use]
    pub fn compressed_offset_of(&self, i: usize) -> usize {
        self.comp_lens[..i].iter().map(|&l| l as usize).sum()
    }

    /// Number of frames in this container.
    #[must_use]
    pub fn frame_count(&self) -> usize {
        self.uncomp_lens.len()
    }

    /// Expected `BLAKE3(plaintext)` commitment for frame `i` (v2
    /// containers only; `None` for v1).
    #[must_use]
    pub fn frame_hash(&self, i: usize) -> Option<&[u8; 32]> {
        self.frame_hashes.get(i)
    }

    /// Check `decoded` against frame `i`'s BLAKE3 commitment when this
    /// is an LMSK v2 container. No-op for v1.
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] on frame hash mismatch.
    pub fn verify_frame_plaintext(&self, i: usize, decoded: &[u8]) -> Result<(), CoreError> {
        if let Some(expected) = self.frame_hashes.get(i) {
            let actual = crate::merkle::hash_section(decoded);
            if &actual != expected {
                return Err(CoreError::Corrupt {
                    reason: format!("seekable container v2: frame {i} BLAKE3 commitment mismatch"),
                });
            }
        }
        Ok(())
    }
}

/// Public wrapper for parsing a seekable container's footer (v1 or v2)
/// — used by sub-drop PoR-lite audits (`verify::verify_frame`).
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] on invalid magic, version, or table
/// consistency failure.
pub fn parse_seek_footer(container: &[u8]) -> Result<SeekFooter, CoreError> {
    parse_footer(container)
}

/// Decode and commitment-verify a single frame `frame_index` from a
/// seekable container without touching any other frame. For v2
/// containers, verifies `BLAKE3(plaintext) == footer.frame_hashes[frame_index]`.
///
/// # Errors
///
/// [`CoreError::Corrupt`] when `frame_index` is out of range, decoding
/// fails, or the v2 frame hash mismatches.
pub fn decode_and_verify_frame(
    codec_id: u8,
    container: &[u8],
    frame_index: usize,
) -> Result<Vec<u8>, CoreError> {
    let footer = parse_footer(container)?;
    if frame_index >= footer.uncomp_lens.len() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable frame {frame_index} out of range (frame_count {})",
                footer.uncomp_lens.len()
            ),
        });
    }
    let comp_pos = footer.compressed_offset_of(frame_index);
    let comp_len = footer.comp_lens[frame_index] as usize;
    let uncomp_len = footer.uncomp_lens[frame_index];
    let frame = &container[comp_pos..comp_pos + comp_len];
    FRAMES_DECODED.fetch_add(1, Ordering::Relaxed);
    let decoded = codec::decompress(codec_id, frame, uncomp_len)?;
    footer.verify_frame_plaintext(frame_index, &decoded)?;
    Ok(decoded)
}

/// The 10-byte fixed footer tail, decoded: per-frame entry width and
/// frame count. Lets a ranged reader (manifest-only / network-first)
/// learn the footer size from the last 10 bytes of the window without
/// fetching the frame table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FooterTail {
    pub frame_count: usize,
    pub entry_len: usize,
}

/// Parse the fixed 10-byte footer tail (the last bytes of a container).
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the tail is not 10 bytes, the magic is
/// not `LMSK`, or the version is unsupported.
pub(crate) fn parse_footer_tail(tail: &[u8]) -> Result<FooterTail, CoreError> {
    let corrupt = |reason: String| CoreError::Corrupt {
        reason: format!("seekable container: {reason}"),
    };
    if tail.len() != FOOTER_TAIL_LEN {
        return Err(corrupt(format!(
            "footer tail length {} (expected {FOOTER_TAIL_LEN})",
            tail.len()
        )));
    }
    if tail[..4] != SEEKABLE_MAGIC {
        return Err(corrupt("footer magic is not LMSK".into()));
    }
    let version = u16::from_le_bytes([tail[4], tail[5]]);
    let entry_len = match version {
        SEEKABLE_VERSION => FOOTER_ENTRY_LEN_V1,
        SEEKABLE_VERSION_V2 => FOOTER_ENTRY_LEN_V2,
        other => {
            return Err(corrupt(format!(
                "footer version {other} (supported: {SEEKABLE_VERSION}, {SEEKABLE_VERSION_V2})"
            )))
        }
    };
    let frame_count = u32::from_le_bytes([tail[6], tail[7], tail[8], tail[9]]) as usize;
    Ok(FooterTail {
        frame_count,
        entry_len,
    })
}

/// Total footer byte length (frame entry table + 10-byte tail) implied
/// by `tail`, checked against the container's byte length.
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the entry table overflows or the footer
/// would not fit in `container_len` bytes.
pub(crate) fn footer_len_from_tail(
    container_len: u64,
    tail: &FooterTail,
) -> Result<u64, CoreError> {
    let corrupt = |reason: String| CoreError::Corrupt {
        reason: format!("seekable container: {reason}"),
    };
    let table_size = tail
        .frame_count
        .checked_mul(tail.entry_len)
        .ok_or_else(|| corrupt("frame_count overflows entry table size".into()))?;
    let footer_len = u64::try_from(table_size)
        .ok()
        .and_then(|table| table.checked_add(FOOTER_TAIL_LEN as u64))
        .ok_or_else(|| corrupt("frame_count overflows entry table size".into()))?;
    if footer_len > container_len {
        return Err(corrupt(format!(
            "frame_count {} overruns container length {container_len}",
            tail.frame_count
        )));
    }
    Ok(footer_len)
}

/// Parse a footer from its exact bytes (entry table followed by the
/// 10-byte tail) plus the container's total byte length. The ranged
/// (network) counterpart of [`parse_seek_footer`], which reads the same
/// structure out of a resident container.
///
/// # Errors
///
/// Same as [`parse_seek_footer`].
pub(crate) fn parse_footer_suffix(
    container_len: u64,
    footer: &[u8],
) -> Result<SeekFooter, CoreError> {
    let corrupt = |reason: String| CoreError::Corrupt {
        reason: format!("seekable container: {reason}"),
    };
    if footer.len() < FOOTER_TAIL_LEN {
        return Err(corrupt(format!(
            "footer length {} is below the {FOOTER_TAIL_LEN}-byte tail",
            footer.len()
        )));
    }
    let tail = &footer[footer.len() - FOOTER_TAIL_LEN..];
    let info = parse_footer_tail(tail)?;
    let footer_len = footer_len_from_tail(container_len, &info)?;
    if u64::try_from(footer.len()).ok() != Some(footer_len) {
        return Err(corrupt(format!(
            "footer length {} does not match the tail-declared size {footer_len}",
            footer.len()
        )));
    }
    let frame_count = info.frame_count;
    let entry_len = info.entry_len;
    let table = &footer[..footer.len() - FOOTER_TAIL_LEN];
    let mut uncomp_lens = Vec::with_capacity(frame_count);
    let mut comp_lens = Vec::with_capacity(frame_count);
    let mut frame_hashes = Vec::with_capacity(if entry_len == FOOTER_ENTRY_LEN_V2 {
        frame_count
    } else {
        0
    });
    for i in 0..frame_count {
        let e = i * entry_len;
        uncomp_lens.push(u32::from_le_bytes([
            table[e],
            table[e + 1],
            table[e + 2],
            table[e + 3],
        ]));
        comp_lens.push(u32::from_le_bytes([
            table[e + 4],
            table[e + 5],
            table[e + 6],
            table[e + 7],
        ]));
        if entry_len == FOOTER_ENTRY_LEN_V2 {
            let mut h = [0u8; 32];
            h.copy_from_slice(&table[e + 8..e + 40]);
            frame_hashes.push(h);
        }
    }
    let mut starts = Vec::with_capacity(uncomp_lens.len() + 1);
    let mut acc = 0u64;
    for &l in &uncomp_lens {
        starts.push(acc);
        acc += u64::from(l);
    }
    starts.push(acc);
    let total_uncomp = acc;
    let footer = SeekFooter {
        uncomp_lens,
        comp_lens,
        frame_hashes,
        version: if entry_len == FOOTER_ENTRY_LEN_V2 {
            SEEKABLE_VERSION_V2
        } else {
            SEEKABLE_VERSION
        },
        starts,
        total_uncomp,
    };
    let body_len = container_len - footer_len;
    if footer.total_comp() != body_len {
        return Err(corrupt(format!(
            "frame lengths sum to {} compressed bytes but container has {}",
            footer.total_comp(),
            body_len
        )));
    }
    if footer.uncomp_lens.iter().any(|&l| l == 0) && footer.uncomp_lens.len() > 1 {
        return Err(corrupt("zero-length frame in multi-frame container".into()));
    }
    Ok(footer)
}

/// Parse the footer at the end of `container`.
///
/// # Errors
///
/// - [`CoreError::Corrupt`] when the magic/version is wrong, the
///   lengths overflow, or the footer size is inconsistent with the
///   container length.
pub(crate) fn parse_footer(container: &[u8]) -> Result<SeekFooter, CoreError> {
    let corrupt = |reason: String| CoreError::Corrupt {
        reason: format!("seekable container: {reason}"),
    };
    if container.len() < 8 + FOOTER_TAIL_LEN {
        return Err(corrupt(format!(
            "length {} too small for one frame entry + footer",
            container.len()
        )));
    }
    let tail = &container[container.len() - FOOTER_TAIL_LEN..];
    let info = parse_footer_tail(tail)?;
    let container_len = u64::try_from(container.len())
        .map_err(|_| corrupt("container length exceeds u64".into()))?;
    let footer_len = footer_len_from_tail(container_len, &info)?;
    let footer_len_us =
        usize::try_from(footer_len).map_err(|_| corrupt("footer length exceeds usize".into()))?;
    parse_footer_suffix(container_len, &container[container.len() - footer_len_us..])
}

/// Decompress the whole container.
///
/// # Errors
///
/// - [`CoreError::Corrupt`] on footer inconsistency (including
///   `expected_len` mismatch) or frame decode failure.
/// - [`CoreError::UnsupportedFeature`] for unknown codecs.
pub fn decode_seekable(
    codec_id: u8,
    container: &[u8],
    expected_len: u32,
) -> Result<Vec<u8>, CoreError> {
    decode_seekable_impl(codec_id, container, expected_len, true)
}

/// Sequential whole-container decode with optional per-frame
/// commitment verification (see [`decode_seekable_parallel_unchecked`]).
fn decode_seekable_impl(
    codec_id: u8,
    container: &[u8],
    expected_len: u32,
    verify: bool,
) -> Result<Vec<u8>, CoreError> {
    let footer = parse_footer(container)?;
    if footer.total_uncomp() != u64::from(expected_len) {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: frames cover {} plaintext bytes, drop record says {expected_len}",
                footer.total_uncomp()
            ),
        });
    }
    let mut out = Vec::with_capacity(expected_len as usize);
    let mut pos = 0usize;
    for (i, &comp_len) in footer.comp_lens.iter().enumerate() {
        let frame = &container[pos..pos + comp_len as usize];
        FRAMES_DECODED.fetch_add(1, Ordering::Relaxed);
        let decoded = codec::decompress(codec_id, frame, footer.uncomp_lens[i])?;
        if verify {
            footer.verify_frame_plaintext(i, &decoded)?;
        }
        out.extend_from_slice(&decoded);
        pos += comp_len as usize;
    }
    Ok(out)
}

/// Decompress a whole seekable container with frame-parallel decode.
///
/// The frame table already gives independent compressed frames over
/// disjoint plaintext ranges, so a full-container decode (extract of
/// a whole-file drop) can spread them over the rayon pool. Output is
/// byte-identical to [`decode_seekable`]; small containers fall back
/// to the sequential loop.
///
/// # Errors
///
/// Same as [`decode_seekable`]: footer inconsistency, frame decode
/// failure, or a v2 frame commitment mismatch.
pub fn decode_seekable_parallel(
    codec_id: u8,
    container: &[u8],
    expected_len: u32,
) -> Result<Vec<u8>, CoreError> {
    decode_seekable_parallel_impl(codec_id, container, expected_len, true)
}

/// Whole-container frame-parallel decode without per-frame BLAKE3
/// commitment checks.
///
/// The extraction read seam ([`crate::slab_source::SlabSource::slice_plaintext`])
/// uses this, matching every non-seekable codec: decoding an image on
/// extract trusts the container structure and codec framing and does
/// not re-hash the plaintext (drop identity is verified by
/// `verify --deep` / `check`, whose paths go through the checked
/// [`decode_seekable`] / [`decode_seekable_parallel`] /
/// [`decode_and_verify_frame`]). Frame decode errors still fail
/// closed, and output is byte-identical to the checked path.
///
/// # Errors
///
/// Same as [`decode_seekable_parallel`] minus the commitment-mismatch
/// error.
pub fn decode_seekable_parallel_unchecked(
    codec_id: u8,
    container: &[u8],
    expected_len: u32,
) -> Result<Vec<u8>, CoreError> {
    decode_seekable_parallel_impl(codec_id, container, expected_len, false)
}

/// Shared implementation for the checked/unchecked parallel decoders.
fn decode_seekable_parallel_impl(
    codec_id: u8,
    container: &[u8],
    expected_len: u32,
    verify: bool,
) -> Result<Vec<u8>, CoreError> {
    let footer = parse_footer(container)?;
    if footer.total_uncomp() != u64::from(expected_len) {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: frames cover {} plaintext bytes, drop record says {expected_len}",
                footer.total_uncomp()
            ),
        });
    }
    let frame_count = footer.comp_lens.len();
    if frame_count < 4 {
        return decode_seekable_impl(codec_id, container, expected_len, verify);
    }
    // Single-threaded callers — and small containers on any pool —
    // decode frame after frame straight into the one output buffer
    // (zstd frames append in place): no per-frame Vec allocation, no
    // concatenation copy. Below the threshold the per-frame vector
    // and copy overhead of the parallel path outweighs the frame
    // parallelism (measured: a 25 MiB 96-frame drop extracts faster
    // through this path than through the rayon fan-out).
    if rayon::current_num_threads() <= 1 || expected_len as usize <= SEQUENTIAL_APPEND_MAX {
        let mut out: Vec<u8> = Vec::with_capacity(expected_len as usize);
        let mut pos = 0usize;
        for i in 0..frame_count {
            let comp_len = footer.comp_lens[i] as usize;
            let frame = &container[pos..pos + comp_len];
            FRAMES_DECODED.fetch_add(1, Ordering::Relaxed);
            let start = out.len();
            crate::codec::decompress_append(codec_id, frame, footer.uncomp_lens[i], &mut out)?;
            if verify {
                footer.verify_frame_plaintext(i, &out[start..])?;
            }
            pos += comp_len;
        }
        return Ok(out);
    }
    let mut offsets = Vec::with_capacity(frame_count);
    let mut pos = 0usize;
    for &comp_len in &footer.comp_lens {
        offsets.push(pos);
        pos += comp_len as usize;
    }
    use rayon::prelude::*;
    let frames: Vec<Vec<u8>> = (0..frame_count)
        .into_par_iter()
        .map(|i| -> Result<Vec<u8>, CoreError> {
            let comp_len = footer.comp_lens[i] as usize;
            let frame = &container[offsets[i]..offsets[i] + comp_len];
            FRAMES_DECODED.fetch_add(1, Ordering::Relaxed);
            let decoded = codec::decompress(codec_id, frame, footer.uncomp_lens[i])?;
            if verify {
                footer.verify_frame_plaintext(i, &decoded)?;
            }
            Ok(decoded)
        })
        .collect::<Result<Vec<_>, CoreError>>()?;
    let mut out = Vec::with_capacity(expected_len as usize);
    for frame in frames {
        out.extend_from_slice(&frame);
    }
    Ok(out)
}

/// Streaming decode of a whole seekable container straight into
/// `file` (sequential `write`s from one reused frame buffer),
/// avoiding materialising the full plaintext for a whole-file drop.
/// Frame structure is validated exactly as in
/// [`decode_seekable_parallel_unchecked`]: codec framing (including
/// any zstd frame checksum) is checked; the per-frame BLAKE3
/// commitments are not (extract's seam trusts container structure and
/// drop identity, like every other codec's extract read).
///
/// Returns `Ok(true)` when the container was decoded and written.
///
/// # Errors
///
/// Same as [`decode_seekable_parallel_unchecked`], plus an I/O error
/// reported as [`CoreError::Corrupt`].
pub fn decode_seekable_to_file(
    codec_id: u8,
    container: &[u8],
    expected_len: u32,
    file: &std::fs::File,
) -> Result<bool, CoreError> {
    use std::io::Write as _;
    let footer = parse_footer(container)?;
    if footer.total_uncomp() != u64::from(expected_len) {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable container: frames cover {} plaintext bytes, drop record says {expected_len}",
                footer.total_uncomp()
            ),
        });
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut pos = 0usize;
    let mut written = 0u64;
    let mut out = file;
    for i in 0..footer.comp_lens.len() {
        let comp_len = footer.comp_lens[i] as usize;
        let frame = &container[pos..pos + comp_len];
        FRAMES_DECODED.fetch_add(1, Ordering::Relaxed);
        buf.clear();
        crate::codec::decompress_append(codec_id, frame, footer.uncomp_lens[i], &mut buf)?;
        out.write_all(&buf).map_err(|e| CoreError::Corrupt {
            reason: format!("seekable: write failed: {e}"),
        })?;
        written += buf.len() as u64;
        pos += comp_len;
    }
    if written != u64::from(expected_len) {
        return Err(CoreError::Corrupt {
            reason: format!("seekable container: wrote {written} bytes, expected {expected_len}"),
        });
    }
    Ok(true)
}

/// Decompress only the frames covering `[off, off+len)` of the
/// plaintext. Edge frames are decoded whole and sliced, so the cost
/// of any windowed read is bounded by the frames it touches — a cold
/// 8 KiB read decompresses at most one 256 KiB frame.
///
/// `off + len` must not exceed the drop's plaintext length (the
/// caller clamps via the slice map).
///
/// # Errors
///
/// Inherits [`decode_seekable`] errors.
pub fn decode_seekable_range(
    codec_id: u8,
    container: &[u8],
    off: u64,
    len: usize,
) -> Result<Vec<u8>, CoreError> {
    let footer = parse_footer(container)?;
    let total = footer.total_uncomp();
    if off > total || off + len as u64 > total {
        return Err(CoreError::Corrupt {
            reason: format!(
                "seekable range [{off}, {}) outside plaintext length {total}",
                off + len as u64
            ),
        });
    }
    let first = footer.frame_containing(off);

    let mut out = Vec::with_capacity(len);
    let mut comp_pos = footer.compressed_offset_of(first);
    let mut cum = footer.uncomp_offset(first);
    for i in first..footer.uncomp_lens.len() {
        let uncomp_len = footer.uncomp_lens[i];
        let comp_len = footer.comp_lens[i] as usize;
        let frame = &container[comp_pos..comp_pos + comp_len];
        FRAMES_DECODED.fetch_add(1, Ordering::Relaxed);
        let decoded = codec::decompress(codec_id, frame, uncomp_len)?;
        footer.verify_frame_plaintext(i, &decoded)?;
        let slice_from = off.saturating_sub(cum) as usize;
        let slice_to = ((off + len as u64) - cum).min(u64::from(uncomp_len)) as usize;
        out.extend_from_slice(&decoded[slice_from..slice_to]);
        if cum + u64::from(uncomp_len) >= off + len as u64 {
            break;
        }
        comp_pos += comp_len;
        cum += u64::from(uncomp_len);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tunables() -> CodecTunables {
        CodecTunables::default()
    }

    fn payload(len: usize) -> Vec<u8> {
        let mut state = 0x0123_4567_89AB_CDEFu64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect()
    }

    #[test]
    fn round_trip_full() {
        let pt = payload(700 * 1024); // 3 frames at 256 KiB
        let container = encode_seekable(codec::CODEC_LZ4, &pt, &tunables()).expect("encode");
        let decoded =
            decode_seekable(codec::CODEC_LZ4, &container, pt.len() as u32).expect("decode");
        assert_eq!(decoded, pt);
        let footer = parse_footer(&container).expect("footer");
        assert_eq!(footer.uncomp_lens.len(), 3);
        assert_eq!(footer.uncomp_lens[0] as usize, SEEKABLE_FRAME_SIZE);
    }

    #[test]
    fn explicit_frame_size_lays_out_frames_and_range_reads() {
        let frame = 4 * 1024 * 1024;
        let pt = payload(2 * frame + 1234);
        let container = encode_seekable_with_frame_size(codec::CODEC_ZSTD, &pt, &tunables(), frame)
            .expect("encode");
        let footer = parse_footer(&container).expect("footer");
        assert_eq!(footer.version, SEEKABLE_VERSION);
        assert_eq!(footer.uncomp_lens, vec![frame as u32, frame as u32, 1234]);
        assert_eq!(
            decode_seekable(codec::CODEC_ZSTD, &container, pt.len() as u32).expect("decode"),
            pt
        );
        for (off, len) in [
            (frame - 8, 16),      // straddles frames 0/1
            (frame + 4096, 8192), // inside frame 1 only
            (2 * frame, 1234),    // the short tail frame
        ] {
            assert_eq!(
                decode_seekable_range(codec::CODEC_ZSTD, &container, off as u64, len)
                    .expect("range"),
                pt[off..off + len],
                "off={off} len={len}"
            );
        }
    }

    #[test]
    fn explicit_frame_size_v2_keeps_per_frame_commitments() {
        let frame = 3 * 1024 * 1024;
        let pt = payload(frame + 777);
        let container =
            encode_seekable_v2_with_frame_size(codec::CODEC_ZSTD, &pt, &tunables(), frame)
                .expect("encode v2");
        let footer = parse_seek_footer(&container).expect("footer v2");
        assert_eq!(footer.version, SEEKABLE_VERSION_V2);
        assert_eq!(footer.frame_count(), 2);
        assert_eq!(footer.uncomp_lens, vec![frame as u32, 777]);
        assert_eq!(
            footer.frame_hashes[0],
            crate::merkle::hash_section(&pt[..frame])
        );
        assert_eq!(
            decode_seekable_range(codec::CODEC_ZSTD, &container, frame as u64, 777).expect("tail"),
            pt[frame..]
        );
    }

    #[test]
    fn default_encoders_delegate_at_the_default_frame_size() {
        let pt = payload(1024 * 1024 + 5);
        for codec_id in [codec::CODEC_LZ4, codec::CODEC_ZSTD, codec::CODEC_XZ] {
            assert_eq!(
                encode_seekable(codec_id, &pt, &tunables()),
                encode_seekable_with_frame_size(codec_id, &pt, &tunables(), SEEKABLE_FRAME_SIZE),
                "v1 codec {codec_id}"
            );
            assert_eq!(
                encode_seekable_v2(codec_id, &pt, &tunables()),
                encode_seekable_v2_with_frame_size(codec_id, &pt, &tunables(), SEEKABLE_FRAME_SIZE),
                "v2 codec {codec_id}"
            );
        }
    }

    #[test]
    fn out_of_range_frame_size_is_rejected() {
        let pt = payload(4096);
        for bad in [0usize, u32::MAX as usize + 1] {
            assert!(matches!(
                encode_seekable_with_frame_size(codec::CODEC_LZ4, &pt, &tunables(), bad),
                Err(CoreError::Corrupt { .. })
            ));
            assert!(matches!(
                encode_seekable_v2_with_frame_size(codec::CODEC_LZ4, &pt, &tunables(), bad),
                Err(CoreError::Corrupt { .. })
            ));
        }
    }

    #[test]
    fn frame_scoped_tunables_clamp_only_an_explicit_oversized_xz_dict() {
        const MIB: usize = 1024 * 1024;
        let mut t = CodecTunables {
            xz_dict_mb: 32,
            ..CodecTunables::default()
        };
        assert_eq!(frame_scoped_tunables(&t, 4 * MIB).xz_dict_mb, 4);
        assert_eq!(
            frame_scoped_tunables(&t, 4 * MIB + 1).xz_dict_mb,
            5,
            "ceil keeps the dictionary at least one frame"
        );
        assert_eq!(
            frame_scoped_tunables(&t, 64 * MIB).xz_dict_mb,
            32,
            "never grows the dictionary"
        );
        assert_eq!(
            frame_scoped_tunables(&t, 256 * 1024).xz_dict_mb,
            1,
            "whole-MiB floor"
        );
        t.xz_dict_mb = 0;
        assert_eq!(
            frame_scoped_tunables(&t, 256 * 1024).xz_dict_mb,
            0,
            "codec-default dictionary untouched"
        );

        // xz frames encoded under the clamp decode byte-exact, whole
        // and ranged.
        let mut t32 = CodecTunables {
            xz_dict_mb: 32,
            ..CodecTunables::default()
        };
        t32.xz_nice_match = 64;
        let pt = payload(1024 * 1024 + 5);
        let container = encode_seekable_with_frame_size(codec::CODEC_XZ, &pt, &t32, 512 * 1024)
            .expect("encode xz frames");
        let footer = parse_footer(&container).expect("footer");
        assert_eq!(footer.frame_count(), 3);
        assert_eq!(
            decode_seekable(codec::CODEC_XZ, &container, pt.len() as u32).expect("decode"),
            pt
        );
        assert_eq!(
            decode_seekable_range(codec::CODEC_XZ, &container, 512 * 1024, 8192).expect("range"),
            pt[512 * 1024..512 * 1024 + 8192]
        );
    }

    #[test]
    fn stream_to_file_matches_container_plaintext() {
        let pt = payload(1200 * 1024); // 5 frames
        let container = encode_seekable(codec::CODEC_ZSTD, &pt, &tunables()).expect("encode");
        let tmp = tempfile::NamedTempFile::new().expect("temp file");
        let file = tmp.reopen().expect("reopen");
        let handled =
            decode_seekable_to_file(codec::CODEC_ZSTD, &container, pt.len() as u32, &file)
                .expect("stream to file");
        assert!(handled);
        drop(file);
        let got = std::fs::read(tmp.path()).expect("read back");
        assert_eq!(got, pt);
    }

    #[test]
    fn range_reads_match_payload() {
        let pt = payload(600 * 1024);
        let container = encode_seekable(codec::CODEC_ZSTD, &pt, &tunables()).expect("encode");
        // Cold single-frame window, cross-frame window, edge windows.
        for (off, len) in [
            (0usize, 8usize),
            (100 * 1024, 4096),
            (250 * 1024, 300 * 1024), // spans frames 0..2
            (599 * 1024, 1024),
        ] {
            let got = decode_seekable_range(codec::CODEC_ZSTD, &container, off as u64, len)
                .expect("range");
            assert_eq!(got, pt[off..off + len], "off={off} len={len}");
        }
    }

    #[test]
    fn lmsk_v2_round_trips_and_detects_single_frame_bitrot() {
        let pt = payload(700 * 1024); // 3 frames at 256 KiB
        let container = encode_seekable_v2(codec::CODEC_LZ4, &pt, &tunables()).expect("encode v2");
        let footer = parse_seek_footer(&container).expect("footer v2");
        assert_eq!(footer.version, SEEKABLE_VERSION_V2);
        assert_eq!(footer.frame_count(), 3);
        assert_eq!(footer.frame_hashes.len(), 3);

        // Full decode & ranged decode match plaintext.
        let full =
            decode_seekable(codec::CODEC_LZ4, &container, pt.len() as u32).expect("decode full");
        assert_eq!(full, pt);
        let win = decode_seekable_range(codec::CODEC_LZ4, &container, 300 * 1024, 4096)
            .expect("range v2");
        assert_eq!(win, pt[300 * 1024..300 * 1024 + 4096]);

        // Single-frame PoR-lite audit verifies frame 1 and decodes
        // EXACTLY frame 1's bytes (NB: do not assert the process-wide
        // frames_decoded() delta — it is shared across parallel test
        // threads and scheduling-dependent).
        let len = crate::verify::verify_frame(codec::CODEC_LZ4, &container, 1).expect("frame 1");
        assert_eq!(len, SEEKABLE_FRAME_SIZE as u64);
        // Decoded plaintext must equal frame 1's slice, proving only
        // frame 1's range was touched.
        assert_eq!(
            decode_and_verify_frame(codec::CODEC_LZ4, &container, 1).expect("frame 1 raw"),
            pt[SEEKABLE_FRAME_SIZE..2 * SEEKABLE_FRAME_SIZE]
        );

        // Tamper with frame 1's stored commitment hash -> frame 1 fails,
        // frame 0 and frame 2 still verify independently!
        let mut tampered = container.clone();
        let table_start = tampered.len() - FOOTER_TAIL_LEN - 3 * FOOTER_ENTRY_LEN_V2;
        tampered[table_start + FOOTER_ENTRY_LEN_V2 + 8] ^= 0xFF;

        assert!(
            crate::verify::verify_frame(codec::CODEC_LZ4, &tampered, 0).is_ok(),
            "untampered frame 0 must still verify"
        );
        assert!(
            crate::verify::verify_frame(codec::CODEC_LZ4, &tampered, 1).is_err(),
            "tampered frame 1 commitment must fail"
        );
        assert!(
            decode_seekable_range(codec::CODEC_LZ4, &tampered, 300 * 1024, 4096).is_err(),
            "ranged read touching tampered frame 1 must fail"
        );
        assert!(
            decode_seekable_range(codec::CODEC_LZ4, &tampered, 0, 4096).is_ok(),
            "ranged read in untampered frame 0 succeeds"
        );

        let audit = crate::verify::verify_sampled_frames(codec::CODEC_LZ4, &tampered, 7, 3)
            .expect("sampled audit");
        assert!(!audit.is_ok());
        assert_eq!(audit.failed_frames, vec![1]);
        assert_eq!(audit.verified, 2);

        // v1 container is explicitly rejected by verify_frame (no commitments).
        let v1 = encode_seekable(codec::CODEC_LZ4, &pt, &tunables()).expect("encode v1");
        assert!(crate::verify::verify_frame(codec::CODEC_LZ4, &v1, 0).is_err());
    }

    #[test]
    fn parallel_decode_matches_sequential_and_rejects_tamper() {
        let pt = payload(900 * 1024); // 4 frames at 256 KiB
        let container = encode_seekable_v2(codec::CODEC_ZSTD, &pt, &tunables()).expect("encode v2");
        let footer = parse_footer(&container).expect("footer");
        assert!(footer.frame_count() >= 4, "needs the frame-parallel path");
        let seq = decode_seekable(codec::CODEC_ZSTD, &container, pt.len() as u32).expect("seq");
        let par =
            decode_seekable_parallel(codec::CODEC_ZSTD, &container, pt.len() as u32).expect("par");
        assert_eq!(seq, pt);
        assert_eq!(par, pt, "parallel decode is byte-identical");

        // A tampered frame commitment must still fail the parallel
        // decode (per-frame verification runs on every worker).
        let mut tampered = container.clone();
        let table_start =
            tampered.len() - FOOTER_TAIL_LEN - footer.frame_count() * FOOTER_ENTRY_LEN_V2;
        tampered[table_start + 8] ^= 0xFF;
        assert!(decode_seekable_parallel(codec::CODEC_ZSTD, &tampered, pt.len() as u32).is_err());
    }

    #[test]
    fn unchecked_parallel_decode_skips_commitments_only() {
        let pt = payload(900 * 1024); // 4 frames → frame-parallel path
        let container = encode_seekable_v2(codec::CODEC_ZSTD, &pt, &tunables()).expect("encode v2");
        let footer = parse_footer(&container).expect("footer");
        assert!(footer.frame_count() >= 4, "needs the frame-parallel path");

        // Byte-identical to the checked decoder on an untampered container.
        let unchecked =
            decode_seekable_parallel_unchecked(codec::CODEC_ZSTD, &container, pt.len() as u32)
                .expect("unchecked decode");
        assert_eq!(unchecked, pt);

        // A tampered commitment is ignored by the unchecked (extract
        // seam) decoder, while the checked decoder and the frame audit
        // still reject it.
        let mut tampered = container.clone();
        let table_start =
            tampered.len() - FOOTER_TAIL_LEN - footer.frame_count() * FOOTER_ENTRY_LEN_V2;
        tampered[table_start + 8] ^= 0xFF;
        assert!(
            decode_seekable_parallel(codec::CODEC_ZSTD, &tampered, pt.len() as u32).is_err(),
            "checked parallel decode must reject a tampered commitment"
        );
        let raw = decode_seekable_parallel_unchecked(codec::CODEC_ZSTD, &tampered, pt.len() as u32)
            .expect("unchecked decode skips the commitment pass");
        assert_eq!(raw, pt, "plaintext bytes still decode");
        assert!(
            crate::verify::verify_frame(codec::CODEC_ZSTD, &tampered, 0).is_err(),
            "verify_frame must still catch the tampered frame"
        );
    }

    #[test]
    fn parallel_decode_falls_back_for_small_containers() {
        let pt = payload(1000); // one frame
        let container = encode_seekable(codec::CODEC_LZ4, &pt, &tunables()).expect("encode");
        let par =
            decode_seekable_parallel(codec::CODEC_LZ4, &container, pt.len() as u32).expect("par");
        assert_eq!(par, pt);
    }

    #[test]
    fn bad_magic_rejected() {
        let pt = payload(10);
        let mut container = encode_seekable(codec::CODEC_LZ4, &pt, &tunables()).expect("encode");
        let last = container.len() - 1;
        container[last] ^= 0xFF;
        assert!(decode_seekable(codec::CODEC_LZ4, &container, 10).is_err());
    }

    #[test]
    fn length_mismatch_rejected() {
        let pt = payload(10);
        let container = encode_seekable(codec::CODEC_LZ4, &pt, &tunables()).expect("encode");
        assert!(decode_seekable(codec::CODEC_LZ4, &container, 11).is_err());
    }

    #[test]
    fn seekable_codec_classification() {
        assert!(is_seekable_codec(codec::CODEC_LZ4));
        assert!(is_seekable_codec(codec::CODEC_ZSTD));
        assert!(is_seekable_codec(codec::CODEC_BROTLI));
        assert!(!is_seekable_codec(codec::CODEC_STORE));
        assert!(!is_seekable_codec(codec::CODEC_FLAC));
        assert!(!is_seekable_codec(codec::CODEC_RICEPP));
        assert!(!is_seekable_codec(codec::CODEC_FSST_BROTLI));
        // #658: stateless transforms / composites are seekable — each
        // frame is an independent `compress_with_tunables` stream.
        for id in [
            codec::CODEC_BLOSC2_SHUFFLE_LZ4,
            codec::CODEC_SHUFFLE_ZSTD,
            codec::CODEC_BITSHUFFLE_LZ4,
            codec::CODEC_TEXT_XFORM,
            codec::CODEC_SHUFFLE_XZ,
            codec::CODEC_XML_XFORM,
            codec::CODEC_BROTLI_LW,
            codec::CODEC_PRECOMP_DEFLATE_LW,
        ] {
            assert!(is_seekable_codec(id), "codec 0x{id:02X} is seekable");
        }
    }
}
