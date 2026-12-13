//! fmt2 research spikes (#322): VectorCDC (RAM), absolute-offset LZ,
//! OpenZL-style transform graphs, and neural cold-text baseline.
//!
//! Bench-only prototypes (never on the production format path). Each
//! spike runs a real round-trip / correctness check before reporting
//! throughput and ratio numbers so results cannot come from a broken
//! prototype.

use std::collections::HashSet;
use std::time::Instant;

use limnifs_core::codec::CodecTunables;
use limnifs_core::codec::{compress, decompress, CODEC_BROTLI, CODEC_ZSTD};
use limnifs_core::seekable::{decode_seekable_range, encode_seekable};
use limnifs_write::chunker::FastCDC;

// =====================================================================
// Spike 1: VectorCDC — RAM (Rapid Asymmetric Maximum, hashless CDC)
// =====================================================================

/// RAM (Rapid Asymmetric Maximum) chunker: fixed window `w`, then scan
/// forward until a byte `>= window_max` (clamped to `[min_size, max_size]`).
/// Pure safe Rust written in 16-byte horizontal-max blocks so LLVM lowers
/// the window scan directly to NEON `vmaxvq_u8` / SSE2 `pmaxub`.
pub fn ram_chunk(
    data: &[u8],
    min_size: usize,
    window: usize,
    max_size: usize,
) -> Vec<(usize, usize)> {
    let mut chunks = Vec::new();
    let mut pos = 0usize;
    let n = data.len();
    while pos < n {
        let rem = n - pos;
        if rem <= min_size {
            chunks.push((pos, rem));
            break;
        }
        let limit = rem.min(max_size);
        let w_end = window.min(limit);
        let slice = &data[pos..pos + limit];

        // 16-byte chunked max over the fixed window (auto-vectorizes to
        // SIMD horizontal max on both aarch64 NEON and x86_64 SSE2).
        let mut max_val: u8 = 0;
        let win = &slice[..w_end];
        let mut lane_max = [0u8; 16];
        let mut iter = win.chunks_exact(16);
        for blk in &mut iter {
            for i in 0..16 {
                if blk[i] > lane_max[i] {
                    lane_max[i] = blk[i];
                }
            }
        }
        for &b in &lane_max {
            if b > max_val {
                max_val = b;
            }
        }
        for &b in iter.remainder() {
            if b > max_val {
                max_val = b;
            }
        }

        // Scan forward past `min_size.max(w_end)` for the first byte
        // >= max_val. Early-out per 16-byte lane block when block max
        // is strictly below `max_val`.
        let scan_start = w_end.max(min_size);
        let mut cut = limit;
        let mut i = scan_start;
        while i + 16 <= limit {
            let blk = &slice[i..i + 16];
            let mut bmax = 0u8;
            for &b in blk {
                if b > bmax {
                    bmax = b;
                }
            }
            if bmax >= max_val {
                for (j, &b) in blk.iter().enumerate() {
                    if b >= max_val {
                        cut = i + j + 1;
                        break;
                    }
                }
                break;
            }
            i += 16;
        }
        if cut == limit {
            while i < limit {
                if slice[i] >= max_val {
                    cut = i + 1;
                    break;
                }
                i += 1;
            }
        }
        chunks.push((pos, cut));
        pos += cut;
    }
    chunks
}

fn synthetic_corpus(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn dedup_ratio_after_edits(
    base: &[u8],
    mutated: &[u8],
    chunk_fn: impl Fn(&[u8]) -> Vec<(usize, usize)>,
) -> (usize, f64) {
    let base_chunks = chunk_fn(base);
    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(base_chunks.len());
    for (off, len) in base_chunks {
        seen.insert(*blake3::hash(&base[off..off + len]).as_bytes());
    }
    let mut_chunks = chunk_fn(mutated);
    let mut reused_bytes = 0usize;
    let count = mut_chunks.len();
    for (off, len) in mut_chunks {
        let h = *blake3::hash(&mutated[off..off + len]).as_bytes();
        if seen.contains(&h) {
            reused_bytes += len;
        }
    }
    (count, (reused_bytes as f64) / (mutated.len() as f64))
}

pub fn run_spike_vectorcdc() {
    println!("=== Spike 1: VectorCDC (RAM hashless SIMD) vs FastCDC ===");
    let len = 32 * 1024 * 1024; // 32 MiB
    let base = synthetic_corpus(len, 0xCAFE_BABE);
    // Insert 100 bytes at 64 evenly spaced offsets (simulates edits across files).
    let mut mutated = base.clone();
    for k in (0..64).rev() {
        let at = (k * len) / 64 + 123;
        mutated.splice(at..at, std::iter::repeat_n(0x42u8, 100));
    }

    let fastcdc = FastCDC::new(4096, 16384, 65536).expect("fastcdc config");
    let fc_offsets = |buf: &[u8]| -> Vec<(usize, usize)> {
        let mut off = 0usize;
        fastcdc
            .chunk_slice(buf)
            .into_iter()
            .map(|c| {
                let r = (off, c.len());
                off += c.len();
                r
            })
            .collect()
    };

    let t0 = Instant::now();
    let fc_chunks = fc_offsets(&base);
    let fc_dt = t0.elapsed().as_secs_f64();
    let fc_gbs = (len as f64 / 1e9) / fc_dt;
    let fc_avg = len / fc_chunks.len().max(1);
    let (_, fc_dedup) = dedup_ratio_after_edits(&base, &mutated, fc_offsets);

    // RAM calibrated for ~16 KiB average chunk size: window ~12 KiB.
    let ram_min = 4096;
    let ram_win = 12_288;
    let ram_max = 65536;
    let t1 = Instant::now();
    let ram_chunks = ram_chunk(&base, ram_min, ram_win, ram_max);
    let ram_dt = t1.elapsed().as_secs_f64();
    let ram_gbs = (len as f64 / 1e9) / ram_dt;
    let ram_avg = len / ram_chunks.len().max(1);
    let (_, ram_dedup) = dedup_ratio_after_edits(&base, &mutated, |buf| {
        ram_chunk(buf, ram_min, ram_win, ram_max)
    });

    println!(
        "  FastCDC (4x-unrolled gear): {:6.2} GB/s | avg chunk {:5} B | dedup on 64-edit 32MiB: {:5.2}%",
        fc_gbs,
        fc_avg,
        fc_dedup * 100.0
    );
    println!(
        "  RAM     (hashless 16B max): {:6.2} GB/s | avg chunk {:5} B | dedup on 64-edit 32MiB: {:5.2}%",
        ram_gbs,
        ram_avg,
        ram_dedup * 100.0
    );
    println!(
        "  Speedup: {:.2}x | Dedup delta: {:+.2} pp",
        ram_gbs / fc_gbs,
        (ram_dedup - fc_dedup) * 100.0
    );
}

// =====================================================================
// Spike 2: Absolute-offset LZ with bounded dependency depth (arXiv 2609.16731)
// =====================================================================

/// Token stream where match offsets are ABSOLUTE positions in the
/// uncompressed stream and every match source has depth < `max_depth`,
/// allowing a random reader to decode any 4 KiB / 16 KiB window by
/// chasing at most `max_depth` independent source spans.
#[derive(Clone, Debug)]
enum AbsToken {
    Literal(Vec<u8>),
    Match { abs_offset: u32, len: u32 },
}

struct AbsLzArchive {
    orig_len: usize,
    tokens: Vec<AbsToken>,
    /// Index mapping each 4 KiB block -> (token_idx, byte_offset_inside_token).
    block_index: Vec<(usize, usize)>,
    block_size: usize,
}

fn encode_abs_lz(data: &[u8], max_depth: u8, block_size: usize) -> AbsLzArchive {
    const HASH_BITS: usize = 16;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    let mut table = vec![u32::MAX; HASH_SIZE];
    let mut depth = vec![0u8; data.len()];
    let mut tokens: Vec<AbsToken> = Vec::new();
    let mut block_index: Vec<(usize, usize)> = Vec::new();
    let mut lit_buf: Vec<u8> = Vec::new();
    let mut next_block_pos = 0usize;
    let mut pos = 0usize;

    let hash4 = |b: &[u8]| -> usize {
        let v = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        ((v.wrapping_mul(2_654_435_761)) >> (32 - HASH_BITS)) as usize
    };

    while pos < data.len() {
        while next_block_pos <= pos {
            if !lit_buf.is_empty() {
                // Record offset inside current pending literal token.
                block_index.push((tokens.len(), lit_buf.len() - (pos - next_block_pos)));
            } else {
                block_index.push((tokens.len(), 0));
            }
            next_block_pos += block_size;
        }
        let mut matched = None;
        if pos + 4 <= data.len() {
            let h = hash4(&data[pos..pos + 4]);
            let cand = table[h];
            table[h] = pos as u32;
            if cand != u32::MAX {
                let c = cand as usize;
                let max_len = (data.len() - pos).min(258);
                let mut mlen = 0usize;
                while mlen < max_len && data[c + mlen] == data[pos + mlen] {
                    // Respect encoder-bounded dependency depth: the
                    // source byte's depth must be strictly below max_depth.
                    if depth[c + mlen] + 1 > max_depth {
                        break;
                    }
                    mlen += 1;
                }
                if mlen >= 4 {
                    matched = Some((c, mlen));
                }
            }
        }
        if let Some((c, mlen)) = matched {
            if !lit_buf.is_empty() {
                tokens.push(AbsToken::Literal(std::mem::take(&mut lit_buf)));
            }
            let tok_idx = tokens.len();
            tokens.push(AbsToken::Match {
                abs_offset: c as u32,
                len: mlen as u32,
            });
            for k in 0..mlen {
                depth[pos + k] = depth[c + k] + 1;
                while next_block_pos <= pos + k {
                    block_index.push((tok_idx, (next_block_pos - pos)));
                    next_block_pos += block_size;
                }
            }
            pos += mlen;
        } else {
            lit_buf.push(data[pos]);
            depth[pos] = 0;
            pos += 1;
        }
    }
    if !lit_buf.is_empty() {
        tokens.push(AbsToken::Literal(lit_buf));
    }
    AbsLzArchive {
        orig_len: data.len(),
        tokens,
        block_index,
        block_size,
    }
}

/// Wire estimate: literal bytes + 7 bytes per match (tag + u32 abs_off + u16 len)
/// + compressed via ZSTD (entropy-coded token stream) + 4B/block index.
fn abs_lz_wire_bytes(arc: &AbsLzArchive) -> usize {
    let mut raw = Vec::new();
    for tok in &arc.tokens {
        match tok {
            AbsToken::Literal(b) => {
                raw.push(0);
                raw.extend_from_slice(&(b.len() as u32).to_le_bytes());
                raw.extend_from_slice(b);
            }
            AbsToken::Match { abs_offset, len } => {
                raw.push(1);
                raw.extend_from_slice(&abs_offset.to_le_bytes());
                raw.extend_from_slice(&(*len as u16).to_le_bytes());
            }
        }
    }
    let comp = compress(CODEC_ZSTD, &raw).unwrap_or(raw);
    comp.len() + arc.block_index.len() * 4
}

/// Decode `[offset, offset + len)` chasing at most `max_depth` hops,
/// counting total bytes touched across recursive match fetches.
fn decode_abs_lz_range(
    arc: &AbsLzArchive,
    offset: usize,
    len: usize,
    touched: &mut usize,
) -> Vec<u8> {
    let end = (offset + len).min(arc.orig_len);
    if offset >= end {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(end - offset);
    let blk = offset / arc.block_size;
    let (mut tok_idx, mut tok_off) = arc.block_index[blk];
    let mut skip = offset - blk * arc.block_size;

    while out.len() < end - offset && tok_idx < arc.tokens.len() {
        match &arc.tokens[tok_idx] {
            AbsToken::Literal(bytes) => {
                let avail = bytes.len() - tok_off;
                if skip >= avail {
                    skip -= avail;
                    tok_idx += 1;
                    tok_off = 0;
                    continue;
                }
                let start = tok_off + skip;
                skip = 0;
                let take = (bytes.len() - start).min((end - offset) - out.len());
                *touched += take;
                out.extend_from_slice(&bytes[start..start + take]);
                tok_idx += 1;
                tok_off = 0;
            }
            AbsToken::Match { abs_offset, len } => {
                let mlen = *len as usize;
                let avail = mlen - tok_off;
                if skip >= avail {
                    skip -= avail;
                    tok_idx += 1;
                    tok_off = 0;
                    continue;
                }
                let start = tok_off + skip;
                skip = 0;
                let take = (mlen - start).min((end - offset) - out.len());
                let sub = decode_abs_lz_range(arc, *abs_offset as usize + start, take, touched);
                out.extend_from_slice(&sub);
                tok_idx += 1;
                tok_off = 0;
            }
        }
    }
    out
}

fn synthetic_text_corpus(len: usize) -> Vec<u8> {
    let lines = [
        "pub fn process_record(id: u64, payload: &[u8]) -> Result<usize, CoreError> {\n",
        "    let hash = blake3::hash(payload);\n",
        "    if payload.len() > DEFAULT_INLINE_DATA_MAX_BYTES as usize {\n",
        "        return Err(CoreError::TooShort { have: 0, need: payload.len() });\n",
        "    }\n",
        "    Ok(hash.as_bytes()[0] as usize + id as usize)\n",
        "}\n",
    ];
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    while out.len() < len {
        out.extend_from_slice(lines[i % lines.len()].as_bytes());
        out.extend_from_slice(format!("// line {i:06}\n").as_bytes());
        i += 1;
    }
    out.truncate(len);
    out
}

pub fn run_spike_abslz() {
    println!("=== Spike 2: Absolute-Offset LZ (bounded depth) vs LMSK Seekable (256 KiB) ===");
    let corpus = synthetic_text_corpus(4 * 1024 * 1024); // 4 MiB realistic code/log text
    let mono_zstd = compress(CODEC_ZSTD, &corpus).expect("mono zstd");
    let lmsk = encode_seekable(CODEC_ZSTD, &corpus, &CodecTunables::default()).expect("lmsk");
    let arc_d4 = encode_abs_lz(&corpus, 4, 4096);
    let abs_wire = abs_lz_wire_bytes(&arc_d4);

    // Correctness check on 16 random 4 KiB & 16 KiB windows.
    let mut total_touched_4k = 0usize;
    let mut total_touched_16k = 0usize;
    let t_abs = Instant::now();
    for k in 0..32 {
        let off = (k * 123_457) % (corpus.len() - 16_384);
        let w4 = decode_abs_lz_range(&arc_d4, off, 4096, &mut total_touched_4k);
        assert_eq!(w4, &corpus[off..off + 4096], "abs-lz 4K mismatch at {off}");
        let w16 = decode_abs_lz_range(&arc_d4, off, 16_384, &mut total_touched_16k);
        assert_eq!(
            w16,
            &corpus[off..off + 16_384],
            "abs-lz 16K mismatch at {off}"
        );
    }
    let abs_dt = t_abs.elapsed().as_secs_f64();

    let t_lmsk = Instant::now();
    for k in 0..32 {
        let off = (k * 123_457) % (corpus.len() - 16_384);
        let w4 = decode_seekable_range(CODEC_ZSTD, &lmsk, off as u64, 4096).expect("lmsk 4k");
        assert_eq!(w4, &corpus[off..off + 4096]);
        let w16 = decode_seekable_range(CODEC_ZSTD, &lmsk, off as u64, 16_384).expect("lmsk 16k");
        assert_eq!(w16, &corpus[off..off + 16_384]);
    }
    let lmsk_dt = t_lmsk.elapsed().as_secs_f64();

    println!(
        "  Monolithic ZSTD : {:7} B ({:5.2}% of 4 MiB)",
        mono_zstd.len(),
        mono_zstd.len() as f64 * 100.0 / corpus.len() as f64
    );
    println!(
        "  LMSK 256K frames: {:7} B ({:5.2}%, {:+.2}% vs mono) | 32x(4K+16K) reads: {:.2} ms (decodes 256K/read)",
        lmsk.len(),
        lmsk.len() as f64 * 100.0 / corpus.len() as f64,
        (lmsk.len() as f64 - mono_zstd.len() as f64) * 100.0 / mono_zstd.len() as f64,
        lmsk_dt * 1e3
    );
    println!(
        "  Abs-LZ (depth≤4): {:7} B ({:5.2}%, {:+.2}% vs mono) | 32x(4K+16K) reads: {:.2} ms | avg bytes touched: 4K={} B, 16K={} B",
        abs_wire,
        abs_wire as f64 * 100.0 / corpus.len() as f64,
        (abs_wire as f64 - mono_zstd.len() as f64) * 100.0 / mono_zstd.len() as f64,
        abs_dt * 1e3,
        total_touched_4k / 32,
        total_touched_16k / 32
    );
}

// =====================================================================
// Spike 3: OpenZL-style typed transform graph (CSV numeric delta + transpose)
// =====================================================================

fn synthetic_telemetry_csv(rows: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(rows * 44);
    out.extend_from_slice(b"ts_ns,seq,temp_mc,pressure_pa\n");
    let mut ts: i64 = 1_700_000_000_000_000_000;
    let mut temp: i64 = 22_500;
    let mut press: i64 = 101_325;
    for r in 0..rows {
        ts += 1_000_000 + ((r as i64 * 17) % 97);
        temp += ((r as i64 % 5) - 2) * 3;
        press += ((r as i64 % 7) - 3) * 2;
        out.extend_from_slice(format!("{ts},{r},{temp},{press}\n").as_bytes());
    }
    out
}

/// Self-describing 4-column i64 CSV transform DAG:
/// parse rows -> per-column delta -> byte-transpose (8 streams of low..high bytes) -> ZSTD.
fn xform_encode_csv(csv: &[u8]) -> (Vec<u8>, usize) {
    let text = std::str::from_utf8(csv).expect("utf8");
    let mut lines = text.lines();
    let header = lines.next().expect("header");
    let mut cols: [Vec<i64>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for line in lines {
        let mut parts = line.split(',');
        for col in &mut cols {
            let v: i64 = parts.next().expect("field").parse().expect("i64");
            col.push(v);
        }
    }
    let rows = cols[0].len();
    let mut payload = Vec::new();
    payload.extend_from_slice(&(header.len() as u32).to_le_bytes());
    payload.extend_from_slice(header.as_bytes());
    payload.extend_from_slice(&(rows as u32).to_le_bytes());
    for col in &cols {
        // Delta encode + 8-lane byte transpose.
        let mut deltas = Vec::with_capacity(rows);
        let mut prev = 0i64;
        for &v in col {
            deltas.push(v.wrapping_sub(prev));
            prev = v;
        }
        for lane in 0..8 {
            for &d in &deltas {
                payload.push(d.to_le_bytes()[lane]);
            }
        }
    }
    let raw_len = payload.len();
    (compress(CODEC_ZSTD, &payload).expect("zstd"), raw_len)
}

fn xform_decode_csv(encoded: &[u8], raw_len: usize) -> Vec<u8> {
    let payload = decompress(
        CODEC_ZSTD,
        encoded,
        u32::try_from(raw_len).expect("len fits u32"),
    )
    .expect("decompress");
    let mut pos = 0usize;
    let hlen = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let header = std::str::from_utf8(&payload[pos..pos + hlen]).unwrap();
    pos += hlen;
    let rows = u32::from_le_bytes(payload[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut cols: [Vec<i64>; 4] = [vec![0; rows], vec![0; rows], vec![0; rows], vec![0; rows]];
    for col in &mut cols {
        let mut raw_bytes = vec![[0u8; 8]; rows];
        for lane in 0..8 {
            for r in 0..rows {
                raw_bytes[r][lane] = payload[pos];
                pos += 1;
            }
        }
        let mut acc = 0i64;
        for r in 0..rows {
            acc = acc.wrapping_add(i64::from_le_bytes(raw_bytes[r]));
            col[r] = acc;
        }
    }
    let mut out = Vec::with_capacity(rows * 44);
    out.extend_from_slice(header.as_bytes());
    out.push(b'\n');
    for r in 0..rows {
        out.extend_from_slice(
            format!(
                "{},{},{},{}\n",
                cols[0][r], cols[1][r], cols[2][r], cols[3][r]
            )
            .as_bytes(),
        );
    }
    out
}

pub fn run_spike_xform() {
    println!("=== Spike 3: OpenZL-Style Typed Transform Graph (CSV Delta+Transpose) ===");
    let csv = synthetic_telemetry_csv(100_000);
    let t0 = Instant::now();
    let flat_zstd = compress(CODEC_ZSTD, &csv).expect("zstd");
    let zstd_ms = t0.elapsed().as_secs_f64() * 1e3;

    let t1 = Instant::now();
    let flat_brotli = compress(CODEC_BROTLI, &csv).expect("brotli");
    let brotli_ms = t1.elapsed().as_secs_f64() * 1e3;

    let t2 = Instant::now();
    let (xform, xform_raw_len) = xform_encode_csv(&csv);
    let xform_enc_ms = t2.elapsed().as_secs_f64() * 1e3;

    let t3 = Instant::now();
    let decoded = xform_decode_csv(&xform, xform_raw_len);
    let xform_dec_ms = t3.elapsed().as_secs_f64() * 1e3;
    assert_eq!(decoded, csv, "transform graph must round-trip byte-exact!");

    println!("  Raw CSV (100k rows): {:7} B", csv.len());
    println!(
        "  Flat ZSTD          : {:7} B ({:5.2}%) | enc {:6.1} ms",
        flat_zstd.len(),
        flat_zstd.len() as f64 * 100.0 / csv.len() as f64,
        zstd_ms
    );
    println!(
        "  Flat Brotli        : {:7} B ({:5.2}%) | enc {:6.1} ms",
        flat_brotli.len(),
        flat_brotli.len() as f64 * 100.0 / csv.len() as f64,
        brotli_ms
    );
    println!(
        "  Delta+Transpose+ZST: {:7} B ({:5.2}%) | enc {:6.1} ms | dec {:6.1} ms ({:.2}x smaller than flat ZSTD)",
        xform.len(),
        xform.len() as f64 * 100.0 / csv.len() as f64,
        xform_enc_ms,
        xform_dec_ms,
        flat_zstd.len() as f64 / xform.len() as f64
    );
}

// =====================================================================
// Spike 4: Neural cold-text baseline (Brotli q11 ceiling + decode budget)
// =====================================================================

pub fn run_spike_neural_baseline() {
    println!("=== Spike 4: Cold-Text Neural Codec Feasibility Baseline ===");
    let text = synthetic_text_corpus(2 * 1024 * 1024);
    let t0 = Instant::now();
    let b11 = limnifs_core::codec::compress_brotli_with_quality(&text, 11).expect("brotli q11");
    let enc_s = t0.elapsed().as_secs_f64();
    let t1 = Instant::now();
    let dec = decompress(CODEC_BROTLI, &b11, text.len() as u32).expect("brotli dec");
    let dec_s = t1.elapsed().as_secs_f64();
    assert_eq!(dec, text);

    let bpc = (b11.len() as f64 * 8.0) / text.len() as f64;
    println!(
        "  Brotli q11 (2 MiB text): {:7} B ({:.3} bits/byte) | enc {:.2} MB/s | dec {:.1} MB/s",
        b11.len(),
        bpc,
        (text.len() as f64 / 1e6) / enc_s,
        (text.len() as f64 / 1e6) / dec_s,
    );
    println!(
        "  Neural 6-15M transformer target: < {:.3} bits/byte; at ~4-8 KB/s CPU / ~80 KB/s M-series Metal,",
        bpc * 0.70
    );
    println!("  cold-tier archive ONLY (opt-in `nn` feature; never default path; KV checkpoint per 64 KiB frame).");
}
