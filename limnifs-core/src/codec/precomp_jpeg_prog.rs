//! Progressive JPEG (SOF2) scan support for the `PCJ3`
//! precomp-jpeg payload (#636).
//!
//! `precomp-jpeg` originally transformed only baseline sequential
//! scans (one SOS, `Ss=0 Se=63 Ah=0 Al=0`). Progressive JPEGs split the
//! same quantized DCT coefficients across several Huffman-coded scans
//! (spectral selection `Ss/Se`, successive approximation `Ah/Al`, DC
//! and AC scans, end-of-band runs). This module decodes every scan down
//! to the final reconstructed quantized coefficient grids (the same
//! coefficients a progressive JPEG decoder ends up with), and
//! re-encodes each scan canonically from those coefficients so the
//! original entropy bytes can be rebuilt bit-exactly.
//!
//! The canonical re-encode mirrors the Independent JPEG Group /
//! libjpeg-turbo progressive entropy coder's decisions on the
//! bitstream (EOB-run accumulation and flush thresholds, refinement
//! correction-bit buffering, restart padding), because the bit-exact
//! rebuild gate compares the rebuilt scan byte for byte against the
//! original: any encoder whose canonical choices differ simply fails
//! the gate and the file falls back to opaque bytes.
//!
//! Nothing here trusts the input: every marker, table, run and
//! coefficient index is bounds-checked, allocations are bounded by the
//! input size and the scan decoders are capped by the entropy data
//! they consume, so a corrupt or truncated progressive JPEG turns
//! into `CoreError::Corrupt` (or is rejected by the candidate finder)
//! and never panics.

use super::precomp_common::{
    corrupt, jpeg_decode_symbol, validate_code_lengths, CanonicalDecoder, CanonicalEncoder,
    JpegBitReader, MsbBitWriter,
};
use super::precomp_jpeg::{extend_bits, magnitude, read_u16_be, FrameComp, ScanComp};
use super::precomp_jpeg_arith::BlockGrid;
use crate::error::CoreError;

/// Maximum number of DCT blocks (per component grid) the progressive
/// parser will allocate for one candidate. A 64 MiB whole-file JPEG can
/// legitimately hold a few million blocks; anything past this bound is
/// rejected instead of allocating hundreds of megabytes of coefficient
/// grids from a crafted header.
pub(super) const MAX_PROGRESSIVE_BLOCKS: usize = 2_000_000;

/// Largest coefficient grid block count accepted for an input of
/// `plaintext_len` bytes: a valid JPEG spends at least a few bits per
/// block on its DC scan, so `16 * len + 64 KiB` blocks is generous,
/// and the absolute ceiling keeps crafted files from driving memory
/// use unbounded.
#[must_use]
pub(super) fn block_budget(plaintext_len: usize) -> usize {
    plaintext_len
        .saturating_mul(16)
        .saturating_add(1 << 16)
        .min(MAX_PROGRESSIVE_BLOCKS)
}

/// Maximum number of scans in one progressive JPEG.
const MAX_SCANS: usize = 1024;
/// Maximum markers walked in one frame / scan-header parse.
const MAX_MARKERS: usize = 100_000;
/// Largest coefficient magnitude the arithmetic coder accepts (matches
/// `precomp_jpeg_arith::MAX_MAGNITUDE`; duplicated here as a guard for
/// the scan decoder).
const MAX_COEF: i32 = 1 << 20;
/// libjpeg-turbo AC-refinement correction-bit buffer constants: the
/// buffer holds `MAX_CORR_BITS` bits and is flushed once `BE` exceeds
/// `MAX_CORR_BITS - DCTSIZE2 + 1` (`Mcu`-sized headroom for the next
/// block's correction bits). Matching these keeps the bitstream
/// identical to the reference encoder.
const MAX_CORR_BITS: usize = 1000;
const CORR_BITS_FLUSH: usize = MAX_CORR_BITS - 64 + 1;

/// Frame header of a progressive JPEG (SOF2, 8-bit, Huffman).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FrameInfo {
    pub(super) width: usize,
    pub(super) height: usize,
    pub(super) comps: Vec<FrameComp>,
    pub(super) max_h: usize,
    pub(super) max_v: usize,
}

/// Per-component block geometry derived from SOF.
#[derive(Clone, Copy, Debug)]
pub(super) struct CompGeom {
    /// Real blocks across / down the component (non-interleaved scan
    /// extent and the picture proper).
    pub(super) real_w: usize,
    pub(super) real_h: usize,
    /// Padded block grid (rounded up to the component's sampling
    /// factors, matching libjpeg's virtual coefficient array).
    pub(super) pad_w: usize,
    pub(super) pad_h: usize,
}

impl CompGeom {
    fn grid(&self) -> BlockGrid {
        BlockGrid {
            w: self.pad_w,
            h: self.pad_h,
        }
    }

    fn blocks(&self) -> Result<usize, CoreError> {
        self.pad_w
            .checked_mul(self.pad_h)
            .ok_or_else(|| corrupt("precomp-jpeg: progressive block grid overflow"))
    }
}

/// Parse a SOF2 segment body (already stripped of the 2-byte length)
/// into a [`FrameInfo`].
fn parse_sof2(seg: &[u8]) -> Result<FrameInfo, CoreError> {
    if seg.len() < 6 {
        return Err(corrupt("precomp-jpeg: SOF2 length too short"));
    }
    let precision = seg[0];
    if precision != 8 {
        return Err(corrupt("precomp-jpeg: only 8-bit precision is supported"));
    }
    let height = (usize::from(seg[1]) << 8) | usize::from(seg[2]);
    let width = (usize::from(seg[3]) << 8) | usize::from(seg[4]);
    let nf = usize::from(seg[5]);
    if nf == 0 || nf > 4 || seg.len() != 6 + nf * 3 {
        return Err(corrupt("precomp-jpeg: bad SOF2 component count"));
    }
    if width == 0 || height == 0 {
        return Err(corrupt("precomp-jpeg: zero frame dimension"));
    }
    let mut comps = Vec::with_capacity(nf);
    let mut max_h = 0usize;
    let mut max_v = 0usize;
    for i in 0..nf {
        let id = seg[6 + i * 3];
        let hv = seg[7 + i * 3];
        let h = usize::from(hv >> 4);
        let v = usize::from(hv & 0x0F);
        if !(1..=4).contains(&h) || !(1..=4).contains(&v) {
            return Err(corrupt("precomp-jpeg: sampling factor out of range"));
        }
        if comps.iter().any(|c: &FrameComp| c.id == id) {
            return Err(corrupt("precomp-jpeg: duplicate component id"));
        }
        max_h = max_h.max(h);
        max_v = max_v.max(v);
        comps.push(FrameComp { id, h, v });
    }
    Ok(FrameInfo {
        width,
        height,
        comps,
        max_h,
        max_v,
    })
}

/// Derive each component's real and padded block geometry.
fn comp_geoms(frame: &FrameInfo) -> Result<Vec<CompGeom>, CoreError> {
    let mcu_cols = frame.width.div_ceil(8 * frame.max_h);
    let mcu_rows = frame.height.div_ceil(8 * frame.max_v);
    let mut out = Vec::with_capacity(frame.comps.len());
    for comp in &frame.comps {
        let real_w = frame
            .width
            .checked_mul(comp.h)
            .ok_or_else(|| corrupt("precomp-jpeg: component width overflow"))?
            .div_ceil(8 * frame.max_h);
        let real_h = frame
            .height
            .checked_mul(comp.v)
            .ok_or_else(|| corrupt("precomp-jpeg: component height overflow"))?
            .div_ceil(8 * frame.max_v);
        let pad_w = mcu_cols
            .checked_mul(comp.h)
            .ok_or_else(|| corrupt("precomp-jpeg: padded width overflow"))?;
        let pad_h = mcu_rows
            .checked_mul(comp.v)
            .ok_or_else(|| corrupt("precomp-jpeg: padded height overflow"))?;
        if pad_w < real_w || pad_h < real_h || real_w == 0 || real_h == 0 {
            return Err(corrupt("precomp-jpeg: inconsistent component geometry"));
        }
        out.push(CompGeom {
            real_w,
            real_h,
            pad_w,
            pad_h,
        });
    }
    Ok(out)
}

/// Padded block grids per frame component, in frame component order.
pub(super) fn grids_for(frame: &FrameInfo) -> Result<Vec<BlockGrid>, CoreError> {
    Ok(comp_geoms(frame)?
        .iter()
        .map(CompGeom::grid)
        .collect::<Vec<_>>())
}

/// Total padded blocks across all components.
fn total_blocks(comps: &[CompGeom]) -> Result<usize, CoreError> {
    let mut total = 0usize;
    for cg in comps {
        total = total
            .checked_add(cg.blocks()?)
            .ok_or_else(|| corrupt("precomp-jpeg: block total overflow"))?;
    }
    Ok(total)
}

/// A JPEG Huffman table that preserves the DHT's HUFFVAL order.
///
/// Progressive libjpeg-turbo output can list symbols of one code length
/// out of numeric order (the standard assigns canonical codes in the
/// order the symbols appear in HUFFVAL, not by symbol value). The
/// baseline `CanonicalDecoder`/`CanonicalEncoder` index symbols by
/// value, so this table stores the DHT list order as a synthetic
/// symbol space: position `p` in the HUFFVAL list is the canonical
/// symbol index, and `sym_at_pos`/`pos_of_sym` translate to and from
/// the real symbol byte.
#[derive(Clone, Debug)]
pub(super) struct ProgHuffTable {
    sym_at_pos: Vec<u8>,
    pos_of_sym: [u16; 256],
    lens_by_pos: Vec<u8>,
}

const NO_POS: u16 = u16::MAX;

impl ProgHuffTable {
    fn build_decoder(&self) -> Result<CanonicalDecoder, CoreError> {
        CanonicalDecoder::new(&self.lens_by_pos, 16, "jpeg huff")
    }

    fn build_encoder(&self) -> Result<CanonicalEncoder, CoreError> {
        CanonicalEncoder::new(&self.lens_by_pos, 16, "jpeg huff")
    }

    fn pos_of(&self, sym: u8) -> Option<usize> {
        let p = self.pos_of_sym[usize::from(sym)];
        if p == NO_POS {
            None
        } else {
            Some(usize::from(p))
        }
    }
}

/// Decoder over a [`ProgHuffTable`] returning real symbol values.
struct ProgDec<'a> {
    dec: CanonicalDecoder,
    table: &'a ProgHuffTable,
}

impl ProgDec<'_> {
    fn decode(&self, br: &mut JpegBitReader<'_>, what: &str) -> Result<u8, CoreError> {
        let pos = usize::from(jpeg_decode_symbol(&self.dec, br, what)?);
        self.table
            .sym_at_pos
            .get(pos)
            .copied()
            .ok_or_else(|| corrupt("precomp-jpeg: huffman symbol index"))
    }
}

/// Encoder over a [`ProgHuffTable`] taking real symbol values.
struct ProgEnc<'a> {
    enc: CanonicalEncoder,
    table: &'a ProgHuffTable,
}

impl ProgEnc<'_> {
    fn write_msb(&self, bw: &mut MsbBitWriter, sym: u8, what: &str) -> Result<(), CoreError> {
        let pos = self
            .table
            .pos_of(sym)
            .ok_or_else(|| corrupt(format!("precomp: {what} symbol {sym} not in tree")))?;
        self.enc.write_msb(bw, pos, what)
    }
}

/// Parse one DHT segment body into progressive Huffman tables,
/// preserving HUFFVAL order per code length.
fn parse_dht_prog(
    seg: &[u8],
    dc: &mut [Option<ProgHuffTable>; 4],
    ac: &mut [Option<ProgHuffTable>; 4],
) -> Result<(), CoreError> {
    let mut pos = 0usize;
    while pos < seg.len() {
        let tcth = *seg
            .get(pos)
            .ok_or_else(|| corrupt("precomp-jpeg: truncated DHT"))?;
        pos += 1;
        let class = tcth >> 4;
        let id = usize::from(tcth & 0x0F);
        if class > 1 || id > 3 {
            return Err(corrupt("precomp-jpeg: DHT table class/id out of range"));
        }
        let counts = seg
            .get(pos..pos + 16)
            .ok_or_else(|| corrupt("precomp-jpeg: truncated DHT counts"))?;
        pos += 16;
        let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
        if total == 0 || total > 256 {
            return Err(corrupt("precomp-jpeg: DHT symbol count out of range"));
        }
        let symbols = seg
            .get(pos..pos + total)
            .ok_or_else(|| corrupt("precomp-jpeg: truncated DHT symbols"))?;
        pos += total;
        let mut pos_of_sym = [NO_POS; 256];
        let mut sym_at_pos = Vec::with_capacity(total);
        let mut lens_by_pos = Vec::with_capacity(total);
        let mut si = 0usize;
        for (li, &count) in counts.iter().enumerate() {
            let len = (li + 1) as u8;
            for _ in 0..count {
                let sym = symbols[si];
                si += 1;
                if pos_of_sym[usize::from(sym)] != NO_POS {
                    return Err(corrupt("precomp-jpeg: duplicate DHT symbol"));
                }
                let p = u16::try_from(sym_at_pos.len())
                    .map_err(|_| corrupt("precomp-jpeg: DHT position overflow"))?;
                pos_of_sym[usize::from(sym)] = p;
                sym_at_pos.push(sym);
                lens_by_pos.push(len);
            }
        }
        validate_code_lengths(&lens_by_pos, 16, "jpeg dht")?;
        let table = ProgHuffTable {
            sym_at_pos,
            pos_of_sym,
            lens_by_pos,
        };
        if class == 0 {
            dc[id] = Some(table);
        } else {
            ac[id] = Some(table);
        }
    }
    Ok(())
}

/// Parsed SOS header parameters for a progressive scan.
#[derive(Clone, Debug)]
pub(super) struct ProgScanCtx {
    pub(super) scan_comps: Vec<ScanComp>,
    pub(super) ss: usize,
    pub(super) se: usize,
    pub(super) ah: u32,
    pub(super) al: u32,
    pub(super) restart_interval: usize,
    pub(super) dc_tables: [Option<ProgHuffTable>; 4],
    pub(super) ac_tables: [Option<ProgHuffTable>; 4],
    pub(super) entropy_start: usize,
}

impl ProgScanCtx {
    fn is_dc(&self) -> bool {
        self.ss == 0
    }
}

/// Parse a progressive SOS segment body against `frame`.
#[allow(clippy::type_complexity)]
fn parse_sos_progressive(
    seg: &[u8],
    frame: &FrameInfo,
) -> Result<(Vec<ScanComp>, usize, usize, u32, u32), CoreError> {
    if seg.is_empty() {
        return Err(corrupt("precomp-jpeg: empty SOS"));
    }
    let ns = usize::from(seg[0]);
    if ns == 0 || ns > frame.comps.len() {
        return Err(corrupt("precomp-jpeg: bad scan component count"));
    }
    if seg.len() != 1 + ns * 2 + 3 {
        return Err(corrupt("precomp-jpeg: SOS length mismatch"));
    }
    let mut scan_comps = Vec::with_capacity(ns);
    for i in 0..ns {
        let cs = seg[1 + i * 2];
        let tdta = seg[2 + i * 2];
        let frame_idx = frame
            .comps
            .iter()
            .position(|c| c.id == cs)
            .ok_or_else(|| corrupt("precomp-jpeg: scan component not in SOF"))?;
        if scan_comps
            .iter()
            .any(|sc: &ScanComp| sc.frame_idx == frame_idx)
        {
            return Err(corrupt("precomp-jpeg: duplicate scan component"));
        }
        let dc_tab = usize::from(tdta >> 4);
        let ac_tab = usize::from(tdta & 0x0F);
        if dc_tab > 3 || ac_tab > 3 {
            return Err(corrupt("precomp-jpeg: scan table id out of range"));
        }
        scan_comps.push(ScanComp {
            frame_idx,
            dc_tab,
            ac_tab,
        });
    }
    let ss = usize::from(seg[1 + ns * 2]);
    let se = usize::from(seg[2 + ns * 2]);
    let ahal = seg[3 + ns * 2];
    let ah = u32::from(ahal >> 4);
    let al = u32::from(ahal & 0x0F);
    if ss == 0 {
        if se != 0 {
            return Err(corrupt("precomp-jpeg: progressive DC scan with Se != 0"));
        }
    } else {
        if ns != 1 {
            return Err(corrupt(
                "precomp-jpeg: progressive AC scan must be single-component",
            ));
        }
        if ss > se || se > 63 {
            return Err(corrupt("precomp-jpeg: progressive AC band out of range"));
        }
    }
    if al > 13 {
        return Err(corrupt("precomp-jpeg: progressive Al out of range"));
    }
    if ah != 0 && ah != al + 1 {
        return Err(corrupt(
            "precomp-jpeg: progressive refinement requires Ah = Al + 1",
        ));
    }
    Ok((scan_comps, ss, se, ah, al))
}

/// Verify the Huffman tables needed by a scan are present.
fn check_scan_tables(scan: &ProgScanCtx) -> Result<(), CoreError> {
    if scan.is_dc() {
        if scan.ah == 0 {
            for sc in &scan.scan_comps {
                if scan.dc_tables[sc.dc_tab].is_none() {
                    return Err(corrupt("precomp-jpeg: missing DC Huffman table"));
                }
            }
        }
    } else {
        let sc = &scan.scan_comps[0];
        if scan.ac_tables[sc.ac_tab].is_none() {
            return Err(corrupt("precomp-jpeg: missing AC Huffman table"));
        }
    }
    Ok(())
}

/// Scan-order to full padded block-grid mapping for one progressive
/// scan.
#[derive(Clone, Debug)]
enum ScanMap {
    Interleaved {
        grid: BlockGrid,
        mcu_cols: usize,
        h_blocks: usize,
        v_blocks: usize,
    },
    Raster {
        grid: BlockGrid,
        real_w: usize,
    },
}

impl ScanMap {
    fn to_grid(&self, scan_block: usize) -> Option<usize> {
        match *self {
            ScanMap::Interleaved {
                grid,
                mcu_cols,
                h_blocks,
                v_blocks,
            } => {
                let per = h_blocks * v_blocks;
                if mcu_cols == 0 || per == 0 {
                    return None;
                }
                let mcu = scan_block / per;
                let rem = scan_block % per;
                let by = rem / h_blocks;
                let bx = rem % h_blocks;
                let r = mcu / mcu_cols;
                let c = mcu % mcu_cols;
                let idx = (r * v_blocks + by) * grid.w + c * h_blocks + bx;
                if idx < grid.blocks()? {
                    Some(idx)
                } else {
                    None
                }
            }
            ScanMap::Raster { grid, real_w } => {
                if real_w == 0 {
                    return None;
                }
                let row = scan_block / real_w;
                let col = scan_block % real_w;
                if row >= grid.h || col >= grid.w {
                    return None;
                }
                Some(row * grid.w + col)
            }
        }
    }
}

/// Geometry of one progressive scan: the per-scan-component block
/// order maps, MCU count and restart segmentation.
struct ScanGeom {
    maps: Vec<ScanMap>,
    blocks_per_mcu: Vec<usize>,
    total_mcus: usize,
    n_segments: usize,
    restart_interval: usize,
}

impl ScanGeom {
    fn block_grid_index(&self, si: usize, mcu: usize, block: usize) -> Result<usize, CoreError> {
        let per = self.blocks_per_mcu[si];
        let scan_block = mcu
            .checked_mul(per)
            .and_then(|v| v.checked_add(block))
            .ok_or_else(|| corrupt("precomp-jpeg: scan block index overflow"))?;
        self.maps[si]
            .to_grid(scan_block)
            .ok_or_else(|| corrupt("precomp-jpeg: scan block out of grid"))
    }
}

fn build_scan_geom(
    frame: &FrameInfo,
    comps: &[CompGeom],
    scan: &ProgScanCtx,
) -> Result<ScanGeom, CoreError> {
    let ns = scan.scan_comps.len();
    if ns == 0 || ns > comps.len() || comps.len() != frame.comps.len() {
        return Err(corrupt("precomp-jpeg: bad scan component geometry"));
    }
    let mut maps = Vec::with_capacity(ns);
    let mut blocks_per_mcu = Vec::with_capacity(ns);
    let total_mcus;
    if ns > 1 {
        if !scan.is_dc() {
            return Err(corrupt(
                "precomp-jpeg: progressive AC scan must be single-component",
            ));
        }
        let mcu_cols = frame.width.div_ceil(8 * frame.max_h);
        let mcu_rows = frame.height.div_ceil(8 * frame.max_v);
        total_mcus = mcu_cols
            .checked_mul(mcu_rows)
            .ok_or_else(|| corrupt("precomp-jpeg: MCU count overflow"))?;
        for sc in &scan.scan_comps {
            let comp = &frame.comps[sc.frame_idx];
            let cg = &comps[sc.frame_idx];
            let per = comp
                .h
                .checked_mul(comp.v)
                .ok_or_else(|| corrupt("precomp-jpeg: block count overflow"))?;
            if cg.pad_w != mcu_cols * comp.h || cg.pad_h != mcu_rows * comp.v {
                return Err(corrupt("precomp-jpeg: component grid mismatch"));
            }
            maps.push(ScanMap::Interleaved {
                grid: cg.grid(),
                mcu_cols,
                h_blocks: comp.h,
                v_blocks: comp.v,
            });
            blocks_per_mcu.push(per);
        }
    } else {
        let sc = &scan.scan_comps[0];
        let cg = &comps[sc.frame_idx];
        total_mcus = cg
            .real_w
            .checked_mul(cg.real_h)
            .ok_or_else(|| corrupt("precomp-jpeg: block count overflow"))?;
        maps.push(ScanMap::Raster {
            grid: cg.grid(),
            real_w: cg.real_w,
        });
        blocks_per_mcu.push(1);
    }
    let restart_interval = scan.restart_interval;
    let n_segments = if restart_interval > 0 && total_mcus > 0 {
        total_mcus.div_ceil(restart_interval)
    } else {
        1
    };
    Ok(ScanGeom {
        maps,
        blocks_per_mcu,
        total_mcus,
        n_segments,
        restart_interval,
    })
}

fn read_bits_checked(br: &mut JpegBitReader<'_>, n: u32) -> Result<u32, CoreError> {
    if n == 0 {
        return Ok(0);
    }
    br.read_bits(n)
        .map_err(|_| corrupt("precomp-jpeg: truncated progressive scan"))
}

fn shift_coef(v: i32, al: u32) -> Result<i32, CoreError> {
    // al <= 13 (validated at SOS parse).
    let factor = 1i32
        .checked_shl(al)
        .ok_or_else(|| corrupt("precomp-jpeg: point transform overflow"))?;
    v.checked_mul(factor)
        .ok_or_else(|| corrupt("precomp-jpeg: point transform overflow"))
}

/// Check a reconstructed coefficient magnitude stays within the bound
/// the arithmetic coder can represent (and the scan re-encoder can
/// code without overflowing shift/magnitude arithmetic).
fn check_coef_bound(v: i32) -> Result<(), CoreError> {
    if v.unsigned_abs() > MAX_COEF as u32 {
        return Err(corrupt("precomp-jpeg: coefficient magnitude out of range"));
    }
    Ok(())
}

/// Decode one progressive scan's entropy data, updating `coefs` in
/// place (full padded grids in zigzag coefficient order). Returns the
/// per-restart-segment padding records and the number of entropy bytes
/// consumed.
fn decode_scan(
    data: &[u8],
    frame: &FrameInfo,
    comps: &[CompGeom],
    scan: &ProgScanCtx,
    coefs: &mut [Vec<i32>],
) -> Result<(Vec<(u8, u8)>, usize), CoreError> {
    check_scan_tables(scan)?;
    let geom = build_scan_geom(frame, comps, scan)?;
    let ns = scan.scan_comps.len();
    let mut br = JpegBitReader::new(data);
    let mut pads: Vec<(u8, u8)> = Vec::with_capacity(geom.n_segments.min(1024));
    let mut dc_pred = vec![0i32; ns];
    let mut seg_idx = 0usize;
    let al = scan.al;
    let factor = 1i32
        .checked_shl(al)
        .ok_or_else(|| corrupt("precomp-jpeg: point transform overflow"))?;

    // Per-scan-component DC decoders (DC first only).
    let mut dc_dec: Vec<ProgDec<'_>> = Vec::new();
    let mut ac_dec: Option<ProgDec<'_>> = None;
    if scan.is_dc() {
        if scan.ah == 0 {
            for sc in &scan.scan_comps {
                let tbl = scan.dc_tables[sc.dc_tab]
                    .as_ref()
                    .ok_or_else(|| corrupt("precomp-jpeg: missing DC Huffman table"))?;
                dc_dec.push(ProgDec {
                    dec: tbl.build_decoder()?,
                    table: tbl,
                });
            }
        }
    } else {
        let sc = &scan.scan_comps[0];
        let tbl = scan.ac_tables[sc.ac_tab]
            .as_ref()
            .ok_or_else(|| corrupt("precomp-jpeg: missing AC Huffman table"))?;
        ac_dec = Some(ProgDec {
            dec: tbl.build_decoder()?,
            table: tbl,
        });
    }

    let mut eobrun = 0usize;

    for mcu in 0..geom.total_mcus {
        if geom.restart_interval > 0 && mcu > 0 && mcu % geom.restart_interval == 0 {
            let (pb, pv) = br.align();
            pads.push((pb as u8, pv));
            br.consume_restart(seg_idx % 8)?;
            seg_idx += 1;
            dc_pred.fill(0);
            eobrun = 0;
        }
        match (scan.is_dc(), scan.ah == 0) {
            (true, true) => {
                // DC first scan.
                for si in 0..ns {
                    let sc = &scan.scan_comps[si];
                    let ci = sc.frame_idx;
                    let per = geom.blocks_per_mcu[si];
                    for b in 0..per {
                        let g = geom.block_grid_index(si, mcu, b)?;
                        let idx = g * 64;
                        let s = u32::from(dc_dec[si].decode(&mut br, "jpeg dc")?);
                        if s > 11 {
                            return Err(corrupt("precomp-jpeg: DC category > 11"));
                        }
                        let bits = if s > 0 {
                            read_bits_checked(&mut br, s)?
                        } else {
                            0
                        };
                        let diff = i64::from(extend_bits(bits, s));
                        let pred = i64::from(dc_pred[si])
                            .checked_add(diff)
                            .ok_or_else(|| corrupt("precomp-jpeg: DC predictor overflow"))?;
                        let pred = i32::try_from(pred)
                            .map_err(|_| corrupt("precomp-jpeg: DC predictor overflow"))?;
                        dc_pred[si] = pred;
                        let v = pred
                            .checked_mul(factor)
                            .ok_or_else(|| corrupt("precomp-jpeg: DC point transform overflow"))?;
                        check_coef_bound(v)?;
                        coefs[ci][idx] = v;
                    }
                }
            }
            (true, false) => {
                // DC successive-approximation refinement: one bit per
                // block, OR-ed into the low bit of the two's-complement
                // DC value.
                let p1 = factor;
                for si in 0..ns {
                    let ci = scan.scan_comps[si].frame_idx;
                    let per = geom.blocks_per_mcu[si];
                    for b in 0..per {
                        let g = geom.block_grid_index(si, mcu, b)?;
                        let bit = read_bits_checked(&mut br, 1)?;
                        if bit != 0 {
                            let idx = g * 64;
                            coefs[ci][idx] |= p1;
                            check_coef_bound(coefs[ci][idx])?;
                        }
                    }
                }
            }
            (false, true) => {
                // AC first scan.
                let ci = scan.scan_comps[0].frame_idx;
                let ac = ac_dec.as_ref().expect("AC decoder built");
                if eobrun > 0 {
                    eobrun -= 1;
                    continue;
                }
                let g = geom.block_grid_index(0, mcu, 0)?;
                let base = g * 64;
                let block = &mut coefs[ci][base..base + 64];
                let mut k = scan.ss;
                while k <= scan.se {
                    let rs = u32::from(ac.decode(&mut br, "jpeg ac")?);
                    let r = (rs >> 4) as usize;
                    let size = rs & 15;
                    if size != 0 {
                        k = k
                            .checked_add(r)
                            .ok_or_else(|| corrupt("precomp-jpeg: AC run overflow"))?;
                        if k > scan.se || k > 63 {
                            return Err(corrupt("precomp-jpeg: AC run past band end"));
                        }
                        let bits = read_bits_checked(&mut br, size)?;
                        let v = extend_bits(bits, size);
                        let shifted = shift_coef(v, al)?;
                        check_coef_bound(shifted)?;
                        block[k] = shifted;
                        k += 1;
                    } else if r == 15 {
                        // ZRL: skip 16 zero coefficients. As in the
                        // reference decoder, a ZRL that runs past Se
                        // simply ends the band.
                        k = k
                            .checked_add(16)
                            .ok_or_else(|| corrupt("precomp-jpeg: AC run overflow"))?;
                    } else {
                        // EOBr: run length is 2^r + appended bits.
                        eobrun = 1usize << r;
                        if r > 0 {
                            eobrun += read_bits_checked(&mut br, r as u32)? as usize;
                        }
                        eobrun -= 1;
                        break;
                    }
                }
            }
            (false, false) => {
                // AC successive-approximation refinement scan.
                let ci = scan.scan_comps[0].frame_idx;
                let ac = ac_dec.as_ref().expect("AC decoder built");
                let p1 = 1i32
                    .checked_shl(al)
                    .ok_or_else(|| corrupt("precomp-jpeg: point transform overflow"))?;
                let m1 = -p1;
                let g = geom.block_grid_index(0, mcu, 0)?;
                let base = g * 64;
                let block = &mut coefs[ci][base..base + 64];
                let mut k = scan.ss;
                if eobrun == 0 {
                    while k <= scan.se {
                        let rs = u32::from(ac.decode(&mut br, "jpeg ac")?);
                        let r = (rs >> 4) as usize;
                        let size = rs & 15;
                        let mut new_val: Option<i32> = None;
                        if size != 0 {
                            if size != 1 {
                                return Err(corrupt(
                                    "precomp-jpeg: AC refinement symbol size != 1",
                                ));
                            }
                            let sign = read_bits_checked(&mut br, 1)?;
                            new_val = Some(if sign != 0 { p1 } else { m1 });
                        } else if r != 15 {
                            eobrun = 1usize << r;
                            if r > 0 {
                                eobrun += read_bits_checked(&mut br, r as u32)? as usize;
                            }
                            break;
                        }
                        // Advance over already-nonzero coefficients
                        // (reading one correction bit each) and r
                        // still-zero positions.
                        let mut run = r;
                        loop {
                            if k > scan.se {
                                break;
                            }
                            if block[k] != 0 {
                                let bit = read_bits_checked(&mut br, 1)?;
                                if bit != 0 && (block[k] & p1) == 0 {
                                    if block[k] >= 0 {
                                        block[k] = block[k].checked_add(p1).ok_or_else(|| {
                                            corrupt("precomp-jpeg: AC refinement overflow")
                                        })?;
                                    } else {
                                        block[k] = block[k].checked_add(m1).ok_or_else(|| {
                                            corrupt("precomp-jpeg: AC refinement overflow")
                                        })?;
                                    }
                                    check_coef_bound(block[k])?;
                                }
                            } else {
                                if run == 0 {
                                    break;
                                }
                                run -= 1;
                            }
                            k += 1;
                        }
                        if let Some(v) = new_val {
                            if k > scan.se {
                                return Err(corrupt("precomp-jpeg: AC refinement run past band"));
                            }
                            block[k] = v;
                        }
                        k += 1;
                    }
                }
                if eobrun > 0 {
                    while k <= scan.se {
                        if block[k] != 0 {
                            let bit = read_bits_checked(&mut br, 1)?;
                            if bit != 0 && (block[k] & p1) == 0 {
                                if block[k] >= 0 {
                                    block[k] = block[k].checked_add(p1).ok_or_else(|| {
                                        corrupt("precomp-jpeg: AC refinement overflow")
                                    })?;
                                } else {
                                    block[k] = block[k].checked_add(m1).ok_or_else(|| {
                                        corrupt("precomp-jpeg: AC refinement overflow")
                                    })?;
                                }
                                check_coef_bound(block[k])?;
                            }
                        }
                        k += 1;
                    }
                    eobrun -= 1;
                }
            }
        }
    }
    let (pb, pv) = br.align();
    pads.push((pb as u8, pv));
    if pads.len() != geom.n_segments {
        return Err(corrupt("precomp-jpeg: restart segment count mismatch"));
    }
    Ok((pads, br.byte_pos()))
}

/// Emit raw bits from a pending correction-bit buffer.
fn emit_buffered_bits(bw: &mut MsbBitWriter, bits: &mut Vec<u8>) {
    for &b in bits.iter() {
        bw.write_bits_msb(u32::from(b), 1);
    }
    bits.clear();
}

/// Encode one progressive scan canonically from the reconstructed
/// coefficient grids, matching the IJG/libjpeg-turbo progressive
/// entropy coder's decisions, and applying the recorded per-segment
/// padding bits.
pub(super) fn encode_scan(
    frame: &FrameInfo,
    scan: &ProgScanCtx,
    coefs: &[Vec<i32>],
    pads: &[(u8, u8)],
) -> Result<Vec<u8>, CoreError> {
    check_scan_tables(scan)?;
    let comps = comp_geoms(frame)?;
    if coefs.len() != comps.len() {
        return Err(corrupt(
            "precomp-jpeg: coefficient component count mismatch",
        ));
    }
    for (ci, cg) in comps.iter().enumerate() {
        let want = cg
            .blocks()?
            .checked_mul(64)
            .ok_or_else(|| corrupt("precomp-jpeg: coefficient count overflow"))?;
        if coefs[ci].len() != want {
            return Err(corrupt("precomp-jpeg: coefficient plane size mismatch"));
        }
    }
    let geom = build_scan_geom(frame, &comps, scan)?;
    if pads.len() != geom.n_segments {
        return Err(corrupt("precomp-jpeg: pad record count mismatch"));
    }
    let ns = scan.scan_comps.len();
    let al = scan.al;

    // Encoders.
    let mut dc_enc: Vec<ProgEnc<'_>> = Vec::new();
    let mut ac_enc: Option<ProgEnc<'_>> = None;
    if scan.is_dc() {
        if scan.ah == 0 {
            for sc in &scan.scan_comps {
                let tbl = scan.dc_tables[sc.dc_tab]
                    .as_ref()
                    .ok_or_else(|| corrupt("precomp-jpeg: missing DC Huffman table"))?;
                dc_enc.push(ProgEnc {
                    enc: tbl.build_encoder()?,
                    table: tbl,
                });
            }
        }
    } else {
        let sc = &scan.scan_comps[0];
        let tbl = scan.ac_tables[sc.ac_tab]
            .as_ref()
            .ok_or_else(|| corrupt("precomp-jpeg: missing AC Huffman table"))?;
        ac_enc = Some(ProgEnc {
            enc: tbl.build_encoder()?,
            table: tbl,
        });
    }

    let mut bw = MsbBitWriter::new();
    let mut dc_pred = vec![0i32; ns];
    let mut seg_idx = 0usize;
    let mut eobrun: u32 = 0;
    // AC-refinement pending correction bits (the `BE` buffer in the
    // reference encoder): bits that belong to the pending EOB run and
    // are emitted right after the EOB-run symbol. `br_bits` holds the
    // current block's correction bits collected before the next
    // symbol/ZRL or block end.
    let mut pending_bits: Vec<u8> = Vec::with_capacity(MAX_CORR_BITS);
    let mut br_bits: Vec<u8> = Vec::with_capacity(64);

    // Emit the pending EOB-run symbol (and its buffered correction bits).
    macro_rules! emit_eobrun {
        () => {{
            if eobrun > 0 {
                let nbits = 31 - eobrun.leading_zeros();
                if nbits > 14 {
                    return Err(corrupt("precomp-jpeg: EOB run too long"));
                }
                if let Some(enc) = ac_enc.as_ref() {
                    let sym = u8::try_from((nbits as usize) << 4)
                        .map_err(|_| corrupt("precomp-jpeg: EOB run symbol overflow"))?;
                    enc.write_msb(&mut bw, sym, "jpeg ac eobrun")?;
                }
                if nbits > 0 {
                    bw.write_bits_msb(eobrun & ((1u32 << nbits) - 1), nbits);
                }
                eobrun = 0;
                emit_buffered_bits(&mut bw, &mut pending_bits);
            }
        }};
    }

    macro_rules! do_restart {
        () => {{
            if !scan.is_dc() {
                emit_eobrun!();
            }
            let (pb, pv) = *pads
                .get(seg_idx)
                .ok_or_else(|| corrupt("precomp-jpeg: missing pad record"))?;
            bw.flush_with_pad(u32::from(pb), pv)?;
            bw.push_marker(0xD0 + (seg_idx % 8) as u8)?;
            seg_idx += 1;
            if scan.is_dc() {
                dc_pred.fill(0);
            } else {
                eobrun = 0;
                pending_bits.clear();
                br_bits.clear();
            }
        }};
    }

    match (scan.is_dc(), scan.ah == 0) {
        (true, true) => {
            // DC first scan.
            for mcu in 0..geom.total_mcus {
                if geom.restart_interval > 0 && mcu > 0 && mcu % geom.restart_interval == 0 {
                    do_restart!();
                }
                for si in 0..ns {
                    let ci = scan.scan_comps[si].frame_idx;
                    let per = geom.blocks_per_mcu[si];
                    for b in 0..per {
                        let g = geom.block_grid_index(si, mcu, b)?;
                        let dc = coefs[ci][g * 64];
                        let dc_shifted = dc >> al;
                        let diff = dc_shifted
                            .checked_sub(dc_pred[si])
                            .ok_or_else(|| corrupt("precomp-jpeg: DC diff overflow"))?;
                        dc_pred[si] = dc_shifted;
                        let (size, bits) = magnitude(diff);
                        if size > 15 {
                            return Err(corrupt("precomp-jpeg: DC category too large"));
                        }
                        let sym = u8::try_from(size)
                            .map_err(|_| corrupt("precomp-jpeg: DC symbol overflow"))?;
                        dc_enc[si].write_msb(&mut bw, sym, "jpeg dc")?;
                        if size > 0 {
                            bw.write_bits_msb(bits, size);
                        }
                    }
                }
            }
        }
        (true, false) => {
            // DC refinement scan: emit the Al-th bit of each DC value.
            for mcu in 0..geom.total_mcus {
                if geom.restart_interval > 0 && mcu > 0 && mcu % geom.restart_interval == 0 {
                    do_restart!();
                }
                for si in 0..ns {
                    let ci = scan.scan_comps[si].frame_idx;
                    let per = geom.blocks_per_mcu[si];
                    for b in 0..per {
                        let g = geom.block_grid_index(si, mcu, b)?;
                        let dc = coefs[ci][g * 64];
                        let bit = ((dc >> al) & 1) as u32;
                        bw.write_bits_msb(bit, 1);
                    }
                }
            }
        }
        (false, true) => {
            // AC first scan.
            let ci = scan.scan_comps[0].frame_idx;
            let enc = ac_enc
                .as_ref()
                .ok_or_else(|| corrupt("precomp-jpeg: missing AC Huffman table"))?;
            let sl = scan.se - scan.ss + 1;
            let mut sig: Vec<(usize, i32)> = Vec::with_capacity(64);
            for mcu in 0..geom.total_mcus {
                if geom.restart_interval > 0 && mcu > 0 && mcu % geom.restart_interval == 0 {
                    do_restart!();
                }
                let g = geom.block_grid_index(0, mcu, 0)?;
                let block = &coefs[ci][g * 64..g * 64 + 64];
                sig.clear();
                for (off, k) in (scan.ss..=scan.se).enumerate() {
                    let c = block[k];
                    let absval = c.unsigned_abs() >> al;
                    if absval != 0 {
                        let val = if c < 0 {
                            -i32::try_from(absval)
                                .map_err(|_| corrupt("precomp-jpeg: coefficient overflow"))?
                        } else {
                            i32::try_from(absval)
                                .map_err(|_| corrupt("precomp-jpeg: coefficient overflow"))?
                        };
                        sig.push((off, val));
                    }
                }
                if !sig.is_empty() && eobrun > 0 {
                    emit_eobrun!();
                }
                let mut r = 0usize;
                let mut prev: isize = -1;
                for &(off, val) in &sig {
                    r += (off as isize - prev - 1) as usize;
                    prev = off as isize;
                    while r > 15 {
                        enc.write_msb(&mut bw, 0xF0, "jpeg ac zrl")?;
                        r -= 16;
                    }
                    let (size, bits) = magnitude(val);
                    if size == 0 || size > 15 {
                        return Err(corrupt("precomp-jpeg: AC category out of range"));
                    }
                    let sym = u8::try_from((r << 4) | size as usize)
                        .map_err(|_| corrupt("precomp-jpeg: AC symbol overflow"))?;
                    enc.write_msb(&mut bw, sym, "jpeg ac")?;
                    bw.write_bits_msb(bits, size);
                    r = 0;
                }
                let trailing = match sig.last() {
                    Some(&(off, _)) => sl - (off + 1),
                    None => sl,
                };
                if trailing > 0 {
                    eobrun += 1;
                    if eobrun == 0x7FFF {
                        emit_eobrun!();
                    }
                }
            }
        }
        (false, false) => {
            // AC refinement scan.
            let ci = scan.scan_comps[0].frame_idx;
            let enc = ac_enc
                .as_ref()
                .ok_or_else(|| corrupt("precomp-jpeg: missing AC Huffman table"))?;
            let sl = scan.se - scan.ss + 1;
            // (offset in band, |coef| >> Al, sign bit 1=positive,
            // was-newly-nonzero flag is absval == 1)
            let mut sig: Vec<(usize, u32, u8)> = Vec::with_capacity(64);
            for mcu in 0..geom.total_mcus {
                if geom.restart_interval > 0 && mcu > 0 && mcu % geom.restart_interval == 0 {
                    do_restart!();
                }
                let g = geom.block_grid_index(0, mcu, 0)?;
                let block = &coefs[ci][g * 64..g * 64 + 64];
                sig.clear();
                let mut eob: usize = 0;
                for (off, k) in (scan.ss..=scan.se).enumerate() {
                    let c = block[k];
                    let absval = c.unsigned_abs() >> al;
                    if absval > MAX_COEF as u32 {
                        return Err(corrupt("precomp-jpeg: coefficient too large"));
                    }
                    if absval != 0 {
                        sig.push((off, absval, u8::from(c >= 0)));
                        if absval == 1 {
                            eob = off;
                        }
                    }
                }
                let mut r = 0usize;
                let mut prev: isize = -1;
                for &(off, absval, sign_bit) in &sig {
                    r += (off as isize - prev - 1) as usize;
                    prev = off as isize;
                    // Emit any required ZRLs, but not if they can be
                    // folded into the pending EOB run (the reference
                    // encoder's `cabsvalue <= EOBPTR` test).
                    while r > 15 && off <= eob {
                        emit_eobrun!();
                        enc.write_msb(&mut bw, 0xF0, "jpeg ac zrl")?;
                        emit_buffered_bits(&mut bw, &mut br_bits);
                        r -= 16;
                    }
                    if absval > 1 {
                        // Previously nonzero: buffer one correction bit.
                        br_bits.push((absval & 1) as u8);
                        continue;
                    }
                    // Newly nonzero coefficient.
                    emit_eobrun!();
                    let sym = u8::try_from((r << 4) + 1)
                        .map_err(|_| corrupt("precomp-jpeg: AC refine symbol overflow"))?;
                    enc.write_msb(&mut bw, sym, "jpeg ac refine")?;
                    bw.write_bits_msb(u32::from(sign_bit), 1);
                    emit_buffered_bits(&mut bw, &mut br_bits);
                    r = 0;
                }
                let trailing = match sig.last() {
                    Some(&(off, _, _)) => sl - (off + 1),
                    None => sl,
                };
                r += trailing;
                if r > 0 || !br_bits.is_empty() {
                    eobrun += 1;
                    pending_bits.extend_from_slice(&br_bits);
                    br_bits.clear();
                    if eobrun == 0x7FFF || pending_bits.len() > CORR_BITS_FLUSH {
                        emit_eobrun!();
                    }
                }
                if pending_bits.len() > MAX_CORR_BITS {
                    return Err(corrupt("precomp-jpeg: correction bit buffer overflow"));
                }
            }
        }
    }
    if !scan.is_dc() {
        emit_eobrun!();
    }
    let (pb, pv) = *pads
        .get(seg_idx)
        .ok_or_else(|| corrupt("precomp-jpeg: missing pad record"))?;
    bw.flush_with_pad(u32::from(pb), pv)?;
    if seg_idx + 1 != pads.len() {
        return Err(corrupt("precomp-jpeg: restart segment count mismatch"));
    }
    Ok(bw.into_bytes())
}

/// One accepted progressive JPEG candidate.
pub(super) struct ProgFound {
    pub(super) soi: usize,
    /// Offset just past the parsed frame (after EOI, or end of input).
    pub(super) end: usize,
    /// Entropy slice `(offset, len)` per scan, in scan order.
    pub(super) slices: Vec<(usize, usize)>,
    /// Padded block grids per frame component.
    pub(super) grids: Vec<BlockGrid>,
    /// Per frame component coefficient grids (padded block raster
    /// order, 64 zigzag coefficients per block).
    pub(super) coefs: Vec<Vec<i32>>,
    /// Per scan: restart-segment padding records.
    pub(super) pads: Vec<Vec<(u8, u8)>>,
}

/// Parse and decode a progressive JPEG candidate whose SOI is at
/// `soi`, then verify the canonical re-encode reproduces every scan
/// slice byte-for-byte. Returns `None` on any unsupported feature,
/// malformed input or rebuild mismatch (the caller falls back).
pub(super) fn try_progressive_at(buf: &[u8], soi: usize) -> Option<ProgFound> {
    parse_and_verify(buf, soi).ok()
}

fn parse_and_verify(buf: &[u8], soi: usize) -> Result<ProgFound, CoreError> {
    if buf.get(soi..soi + 2) != Some(&[0xFF, 0xD8]) {
        return Err(corrupt("precomp-jpeg: missing SOI"));
    }
    let mut pos = soi + 2;
    let mut frame: Option<FrameInfo> = None;
    let mut comps: Vec<CompGeom> = Vec::new();
    let mut coefs: Vec<Vec<i32>> = Vec::new();
    let mut dc_tables: [Option<ProgHuffTable>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<ProgHuffTable>; 4] = [None, None, None, None];
    let mut restart_interval = 0usize;
    let mut scans: Vec<ProgScanCtx> = Vec::new();
    let mut slices: Vec<(usize, usize)> = Vec::new();
    let mut pads: Vec<Vec<(u8, u8)>> = Vec::new();
    let mut end_pos = buf.len();
    let mut completed = false;

    for _marker in 0..MAX_MARKERS {
        if pos == buf.len() {
            if frame.is_some() && !scans.is_empty() {
                end_pos = pos;
                completed = true;
                break;
            }
            return Err(corrupt("precomp-jpeg: truncated progressive JPEG"));
        }
        if buf.get(pos) != Some(&0xFF) {
            return Err(corrupt("precomp-jpeg: expected marker"));
        }
        while buf.get(pos) == Some(&0xFF) && buf.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let code = *buf
            .get(pos + 1)
            .ok_or_else(|| corrupt("precomp-jpeg: truncated marker"))?;
        pos += 2;
        match code {
            0xD8 => return Err(corrupt("precomp-jpeg: duplicate SOI")),
            0xD9 => {
                if frame.is_none() || scans.is_empty() {
                    return Err(corrupt("precomp-jpeg: EOI before scan"));
                }
                end_pos = pos;
                completed = true;
                break;
            }
            0x01 | 0xD0..=0xD7 => {}
            0xDA => {
                let fr = frame
                    .as_ref()
                    .ok_or_else(|| corrupt("precomp-jpeg: SOS before SOF"))?;
                let seg_len = read_u16_be(buf, pos, "SOS length")?;
                if seg_len < 6 {
                    return Err(corrupt("precomp-jpeg: SOS length too short"));
                }
                let seg = buf
                    .get(pos + 2..pos + seg_len)
                    .ok_or_else(|| corrupt("precomp-jpeg: truncated SOS"))?;
                let (scan_comps, ss, se, ah, al) = parse_sos_progressive(seg, fr)?;
                let entropy_start = pos + seg_len;
                if entropy_start > buf.len() {
                    return Err(corrupt("precomp-jpeg: SOS past buffer end"));
                }
                let ctx = ProgScanCtx {
                    scan_comps,
                    ss,
                    se,
                    ah,
                    al,
                    restart_interval,
                    dc_tables: dc_tables.clone(),
                    ac_tables: ac_tables.clone(),
                    entropy_start,
                };
                check_scan_tables(&ctx)?;
                let (scan_pads, consumed) =
                    decode_scan(&buf[entropy_start..], fr, &comps, &ctx, &mut coefs)?;
                if consumed == 0 {
                    return Err(corrupt("precomp-jpeg: empty progressive scan"));
                }
                let after = entropy_start
                    .checked_add(consumed)
                    .ok_or_else(|| corrupt("precomp-jpeg: scan length overflow"))?;
                if after > buf.len() {
                    return Err(corrupt("precomp-jpeg: scan past buffer end"));
                }
                if after < buf.len() && buf[after] != 0xFF {
                    return Err(corrupt("precomp-jpeg: scan does not end at a marker"));
                }
                if scans.len() >= MAX_SCANS {
                    return Err(corrupt("precomp-jpeg: too many scans"));
                }
                scans.push(ctx);
                slices.push((entropy_start, consumed));
                pads.push(scan_pads);
                pos = after;
            }
            0xC2 => {
                if frame.is_some() {
                    return Err(corrupt("precomp-jpeg: duplicate SOF2"));
                }
                let seg_len = read_u16_be(buf, pos, "SOF2 length")?;
                if seg_len < 8 {
                    return Err(corrupt("precomp-jpeg: SOF2 length too short"));
                }
                let seg = buf
                    .get(pos + 2..pos + seg_len)
                    .ok_or_else(|| corrupt("precomp-jpeg: truncated SOF2"))?;
                let fr = parse_sof2(seg)?;
                let cg = comp_geoms(&fr)?;
                let blocks = total_blocks(&cg)?;
                if blocks > block_budget(buf.len()) {
                    return Err(corrupt(
                        "precomp-jpeg: progressive block count exceeds input",
                    ));
                }
                let mut comp_coefs = Vec::with_capacity(cg.len());
                for c in &cg {
                    let len = c
                        .blocks()?
                        .checked_mul(64)
                        .ok_or_else(|| corrupt("precomp-jpeg: coefficient count overflow"))?;
                    comp_coefs.push(vec![0i32; len]);
                }
                frame = Some(fr);
                comps = cg;
                coefs = comp_coefs;
                pos += seg_len;
            }
            0xC4 => {
                let seg_len = read_u16_be(buf, pos, "DHT length")?;
                if seg_len < 2 {
                    return Err(corrupt("precomp-jpeg: DHT length too short"));
                }
                let seg = buf
                    .get(pos + 2..pos + seg_len)
                    .ok_or_else(|| corrupt("precomp-jpeg: truncated DHT"))?;
                parse_dht_prog(seg, &mut dc_tables, &mut ac_tables)?;
                pos += seg_len;
            }
            0xDD => {
                let seg_len = read_u16_be(buf, pos, "DRI length")?;
                if seg_len != 4 {
                    return Err(corrupt("precomp-jpeg: DRI length"));
                }
                restart_interval = read_u16_be(buf, pos + 2, "DRI interval")?;
                pos += seg_len;
            }
            0xDB | 0xDC | 0xDE | 0xDF | 0xE0..=0xEF | 0xFE => {
                let seg_len = read_u16_be(buf, pos, "marker segment length")?;
                if seg_len < 2 {
                    return Err(corrupt("precomp-jpeg: segment length too short"));
                }
                if pos + seg_len > buf.len() {
                    return Err(corrupt("precomp-jpeg: segment past buffer end"));
                }
                pos += seg_len;
            }
            _ => {
                return Err(corrupt(format!(
                    "precomp-jpeg: unsupported progressive marker 0x{code:02X}"
                )))
            }
        }
    }

    if !completed {
        return Err(corrupt("precomp-jpeg: marker limit exceeded"));
    }
    let fr = frame.ok_or_else(|| corrupt("precomp-jpeg: missing SOF2"))?;
    if scans.is_empty() {
        return Err(corrupt("precomp-jpeg: no scans"));
    }
    // Verify the canonical rebuild of every scan slice is byte-exact.
    for (si, scan) in scans.iter().enumerate() {
        let (off, len) = slices[si];
        let rebuilt = encode_scan(&fr, scan, &coefs, &pads[si])?;
        if rebuilt.len() != len || rebuilt != buf[off..off + len] {
            return Err(corrupt("precomp-jpeg: progressive scan rebuild mismatch"));
        }
    }
    let grids = comp_geoms(&fr)?
        .iter()
        .map(CompGeom::grid)
        .collect::<Vec<_>>();
    let last_slice_end = slices.last().map_or(soi, |&(o, l)| o + l);
    Ok(ProgFound {
        soi,
        end: end_pos.max(last_slice_end),
        slices,
        grids,
        coefs,
        pads,
    })
}

/// Parse the progressive frame + the scan context for `target`-th
/// scan from `buf` (which must contain the bytes up to that scan's
/// entropy start), skipping the already-rebuilt earlier entropy slices
/// using `slices` (their original `(offset, len)` positions). Used by
/// the `PCJ3` decoder to recover the scan script and Huffman tables
/// from the rebuilt skeleton prefix.
pub(super) fn parse_scan_at(
    buf: &[u8],
    soi: usize,
    slices: &[(usize, usize)],
    target: usize,
) -> Result<(FrameInfo, ProgScanCtx), CoreError> {
    if buf.get(soi..soi + 2) != Some(&[0xFF, 0xD8]) {
        return Err(corrupt("precomp-jpeg: missing SOI"));
    }
    if target >= slices.len() {
        return Err(corrupt("precomp-jpeg: scan target out of range"));
    }
    let mut pos = soi + 2;
    let mut frame: Option<FrameInfo> = None;
    let mut dc_tables: [Option<ProgHuffTable>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<ProgHuffTable>; 4] = [None, None, None, None];
    let mut restart_interval = 0usize;
    let mut scan_idx = 0usize;
    for _marker in 0..MAX_MARKERS {
        if pos == buf.len() {
            return Err(corrupt("precomp-jpeg: truncated progressive header"));
        }
        if buf.get(pos) != Some(&0xFF) {
            return Err(corrupt("precomp-jpeg: expected marker"));
        }
        while buf.get(pos) == Some(&0xFF) && buf.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        let code = *buf
            .get(pos + 1)
            .ok_or_else(|| corrupt("precomp-jpeg: truncated marker"))?;
        pos += 2;
        match code {
            0xD8 => return Err(corrupt("precomp-jpeg: duplicate SOI")),
            0xD9 => return Err(corrupt("precomp-jpeg: EOI before target scan")),
            0x01 | 0xD0..=0xD7 => {}
            0xDA => {
                let fr = frame
                    .as_ref()
                    .ok_or_else(|| corrupt("precomp-jpeg: SOS before SOF"))?;
                let seg_len = read_u16_be(buf, pos, "SOS length")?;
                if seg_len < 6 {
                    return Err(corrupt("precomp-jpeg: SOS length too short"));
                }
                let seg = buf
                    .get(pos + 2..pos + seg_len)
                    .ok_or_else(|| corrupt("precomp-jpeg: truncated SOS"))?;
                let (scan_comps, ss, se, ah, al) = parse_sos_progressive(seg, fr)?;
                let entropy_start = pos + seg_len;
                if entropy_start > buf.len() {
                    return Err(corrupt("precomp-jpeg: SOS past buffer end"));
                }
                let (exp_off, exp_len) = slices[scan_idx];
                if entropy_start != exp_off {
                    return Err(corrupt("precomp-jpeg: scan header ends off slice"));
                }
                let ctx = ProgScanCtx {
                    scan_comps,
                    ss,
                    se,
                    ah,
                    al,
                    restart_interval,
                    dc_tables: dc_tables.clone(),
                    ac_tables: ac_tables.clone(),
                    entropy_start,
                };
                check_scan_tables(&ctx)?;
                if scan_idx == target {
                    return Ok((fr.clone(), ctx));
                }
                let next = exp_off
                    .checked_add(exp_len)
                    .ok_or_else(|| corrupt("precomp-jpeg: slice overflow"))?;
                if next > buf.len() {
                    return Err(corrupt("precomp-jpeg: slice past buffer end"));
                }
                pos = next;
                scan_idx += 1;
            }
            0xC2 => {
                if frame.is_some() {
                    return Err(corrupt("precomp-jpeg: duplicate SOF2"));
                }
                let seg_len = read_u16_be(buf, pos, "SOF2 length")?;
                if seg_len < 8 {
                    return Err(corrupt("precomp-jpeg: SOF2 length too short"));
                }
                let seg = buf
                    .get(pos + 2..pos + seg_len)
                    .ok_or_else(|| corrupt("precomp-jpeg: truncated SOF2"))?;
                frame = Some(parse_sof2(seg)?);
                pos += seg_len;
            }
            0xC4 => {
                let seg_len = read_u16_be(buf, pos, "DHT length")?;
                if seg_len < 2 {
                    return Err(corrupt("precomp-jpeg: DHT length too short"));
                }
                let seg = buf
                    .get(pos + 2..pos + seg_len)
                    .ok_or_else(|| corrupt("precomp-jpeg: truncated DHT"))?;
                parse_dht_prog(seg, &mut dc_tables, &mut ac_tables)?;
                pos += seg_len;
            }
            0xDD => {
                let seg_len = read_u16_be(buf, pos, "DRI length")?;
                if seg_len != 4 {
                    return Err(corrupt("precomp-jpeg: DRI length"));
                }
                restart_interval = read_u16_be(buf, pos + 2, "DRI interval")?;
                pos += seg_len;
            }
            0xDB | 0xDC | 0xDE | 0xDF | 0xE0..=0xEF | 0xFE => {
                let seg_len = read_u16_be(buf, pos, "marker segment length")?;
                if seg_len < 2 {
                    return Err(corrupt("precomp-jpeg: segment length too short"));
                }
                if pos + seg_len > buf.len() {
                    return Err(corrupt("precomp-jpeg: segment past buffer end"));
                }
                pos += seg_len;
            }
            _ => {
                return Err(corrupt(format!(
                    "precomp-jpeg: unsupported progressive marker 0x{code:02X}"
                )))
            }
        }
    }
    Err(corrupt("precomp-jpeg: marker limit exceeded"))
}
