//! Tensor-level descriptors for the ML model path (#656).
//!
//! [`file_segments`] parses one supported model container
//! (`safetensors`, PyTorch zip, HDF5, GGUF) into a flat file-order
//! segment list — literal byte ranges and canonical tensor descriptors
//! — without copying tensor payloads. The writer's opt-in tensor path
//! turns each segment into its own content-addressed drop (see
//! [`super::tensor_delta`] for the delta representation), so identical
//! tensors dedupe by `DropId` and a tensor-level delta can reference
//! the base model's tensor drops.
//!
//! This module also carries the GGML block layouts, the dequantisers
//! and the quantization-aware value predictions the delta codec uses.
//! The formulas mirror ggml's reference `dequantize_row_*` functions
//! (`ggml/src/ggml-quants.c`).
//!
//! Nothing here is wired into `ml-xform`'s default `recognize` /
//! `parse_container`: GGUF is only reachable through this opt-in path.

use super::gguf;
use super::{
    checked_numel, hdf5, parse_container, reverse_axes, safetensors, torch_zip, DtypeCode, Layout,
    SegmentKind,
};

/// Container format identifiers in the tensor-level segment list.
pub const FORMAT_GGUF: u8 = 4;

/// Canonical tensor element type: the `ml-xform` standard dtype codes
/// plus GGUF's block-quantised element types (`Ggml(<ggml type id>)`).
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum TensorType {
    F32,
    F16,
    Bf16,
    F64,
    I64,
    I32,
    I16,
    I8,
    U8,
    U16,
    U32,
    U64,
    Bool,
    /// A GGML element type (`ggml_type` id): plain and block-quantised
    /// types alike. Only ids with a known block layout parse.
    Ggml(u32),
}

/// Elements and bytes per storage block of one tensor element type.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BlockLayout {
    pub elems: u64,
    pub bytes: u64,
}

impl TensorType {
    /// Build from the `ml-xform` standard dtype code.
    pub(super) const fn from_dtype_code(code: DtypeCode) -> Self {
        match code {
            DtypeCode::F32 => Self::F32,
            DtypeCode::F16 => Self::F16,
            DtypeCode::Bf16 => Self::Bf16,
            DtypeCode::F64 => Self::F64,
            DtypeCode::I64 => Self::I64,
            DtypeCode::I32 => Self::I32,
            DtypeCode::I16 => Self::I16,
            DtypeCode::I8 => Self::I8,
            DtypeCode::U8 => Self::U8,
            DtypeCode::U16 => Self::U16,
            DtypeCode::U32 => Self::U32,
            DtypeCode::U64 => Self::U64,
            DtypeCode::Bool => Self::Bool,
        }
    }

    /// Stable wire code used inside the `MTD1` delta payload: `0..=12`
    /// for the standard dtypes, `0x80 | id` for GGML types.
    #[must_use]
    pub const fn wire_code(self) -> Option<u8> {
        Some(match self {
            Self::F32 => 0,
            Self::F16 => 1,
            Self::Bf16 => 2,
            Self::F64 => 3,
            Self::I64 => 4,
            Self::I32 => 5,
            Self::I16 => 6,
            Self::I8 => 7,
            Self::U8 => 8,
            Self::U16 => 9,
            Self::U32 => 10,
            Self::U64 => 11,
            Self::Bool => 12,
            Self::Ggml(id) if id < 0x80 => 0x80 | (id as u8),
            Self::Ggml(_) => return None,
        })
    }

    /// Inverse of [`Self::wire_code`].
    #[must_use]
    pub const fn from_wire(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::F32,
            1 => Self::F16,
            2 => Self::Bf16,
            3 => Self::F64,
            4 => Self::I64,
            5 => Self::I32,
            6 => Self::I16,
            7 => Self::I8,
            8 => Self::U8,
            9 => Self::U16,
            10 => Self::U32,
            11 => Self::U64,
            12 => Self::Bool,
            c if c >= 0x80 => Self::Ggml((c & 0x7F) as u32),
            _ => return None,
        })
    }

    /// Block layout of one element / storage block, when known.
    #[must_use]
    pub fn block_layout(self) -> Option<BlockLayout> {
        Some(match self {
            Self::F32 | Self::I32 | Self::U32 => BlockLayout { elems: 1, bytes: 4 },
            Self::F16 | Self::Bf16 | Self::I16 | Self::U16 => BlockLayout { elems: 1, bytes: 2 },
            Self::F64 | Self::I64 | Self::U64 => BlockLayout { elems: 1, bytes: 8 },
            Self::I8 | Self::U8 | Self::Bool => BlockLayout { elems: 1, bytes: 1 },
            Self::Ggml(id) => ggml_block_layout(id)?,
        })
    }

    /// Byte length of a tensor with `numel` elements, checked.
    #[must_use]
    pub fn checked_bytes(self, numel: u64) -> Option<usize> {
        let block = self.block_layout()?;
        if block.elems == 0 || numel % block.elems != 0 {
            return None;
        }
        let bytes = (numel / block.elems).checked_mul(block.bytes)?;
        usize::try_from(bytes).ok()
    }

    /// Element width in bytes for the plain (unquantised) element
    /// types — the byte-shuffle lane width for XOR deltas. `None` for
    /// block-quantised types.
    #[must_use]
    pub fn plain_elem_size(self) -> Option<usize> {
        match self {
            Self::Ggml(id) => gguf::ggml_plain_dtype(id).map(|d| d.elem_size()),
            other => {
                let block = other.block_layout()?;
                if block.elems == 1 {
                    usize::try_from(block.bytes).ok()
                } else {
                    None
                }
            }
        }
    }

    /// True for the float element types.
    #[must_use]
    pub const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F16 | Self::Bf16 | Self::F64)
    }
}

/// Block layout (`elems`, `bytes`) of a GGML element type id, or
/// `None` for ids outside the known table.
#[must_use]
pub(super) fn ggml_block_layout(ggml_type: u32) -> Option<BlockLayout> {
    let (elems, bytes) = match ggml_type {
        0 => (1, 4),     // F32
        1 => (1, 2),     // F16
        2 => (32, 18),   // Q4_0
        3 => (32, 20),   // Q4_1
        6 => (32, 22),   // Q5_0
        7 => (32, 24),   // Q5_1
        8 => (32, 34),   // Q8_0
        9 => (32, 36),   // Q8_1
        10 => (256, 84), // Q2_K
        11 => (256, 110),
        12 => (256, 144), // Q4_K
        13 => (256, 176), // Q5_K
        14 => (256, 210), // Q6_K
        15 => (256, 292), // Q8_K
        16 => (256, 66),  // IQ2_XXS
        17 => (256, 74),  // IQ2_XS
        18 => (256, 98),  // IQ3_XXS
        19 => (256, 50),  // IQ1_S
        20 => (32, 18),   // IQ4_NL
        21 => (256, 110), // IQ3_S
        22 => (256, 82),  // IQ2_S
        23 => (256, 136), // IQ4_XS
        24 => (1, 1),     // I8
        25 => (1, 2),     // I16
        26 => (1, 4),     // I32
        27 => (1, 8),     // I64
        28 => (1, 8),     // F64
        29 => (256, 56),  // IQ1_M
        30 => (1, 2),     // BF16
        34 => (256, 54),  // TQ1_0
        35 => (256, 66),  // TQ2_0
        39 => (32, 17),   // MXFP4
        _ => return None,
    };
    Some(BlockLayout { elems, bytes })
}

/// One tensor of a container in canonical form.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TensorDesc {
    /// Canonical dotted tensor name.
    pub name: String,
    pub dtype: TensorType,
    /// Canonical row-major shape.
    pub shape: Vec<u64>,
    /// How the container stored this tensor's bytes.
    pub layout: Layout,
    /// File byte range holding the tensor's stored bytes.
    pub extent: (usize, usize),
}

impl TensorDesc {
    /// Number of elements, checked.
    #[must_use]
    pub fn numel(&self) -> Option<u64> {
        checked_numel(&self.shape)
    }

    /// Stored bytes (the file's own bytes for this tensor).
    #[must_use]
    pub fn stored<'a>(&self, data: &'a [u8]) -> Option<&'a [u8]> {
        data.get(self.extent.0..self.extent.1)
    }

    /// Canonical payload bytes: stored bytes when the layout is
    /// [`Layout::Direct`], axis-reversed when the container stored the
    /// tensor in reversed axis order (HDF5 `kernel` datasets).
    #[must_use]
    pub fn canonical(&self, data: &[u8]) -> Option<Vec<u8>> {
        let stored = self.stored(data)?;
        match self.layout {
            Layout::Direct => Some(stored.to_vec()),
            Layout::ReverseAxes => {
                let elem = elem_size_for_layout(self.dtype, Layout::ReverseAxes)?;
                let stored_shape: Vec<u64> = self.shape.iter().rev().copied().collect();
                reverse_axes(stored, &stored_shape, elem)
            }
        }
    }

    /// Canonical payload byte length, checked against the shape.
    #[must_use]
    pub fn checked_len(&self) -> Option<usize> {
        let numel = self.numel()?;
        let expected = self.dtype.checked_bytes(numel)?;
        if expected != self.extent.1.checked_sub(self.extent.0)? {
            return None;
        }
        Some(expected)
    }
}

/// One file-order segment of a container: a literal byte range or a
/// reference into [`FileSegments::tensors`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum SegmentSpan {
    Literal { start: usize, end: usize },
    Tensor { index: usize },
}

/// A model container split into file-order segments plus its tensor
/// descriptors. The segments cover the file from byte 0 to its end.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileSegments {
    pub format: u8,
    pub tensors: Vec<TensorDesc>,
    pub segments: Vec<SegmentSpan>,
}

/// Parse `data` as one of the supported model containers into a
/// file-order segment list. `None` when the input does not parse (the
/// caller falls back to its normal path).
#[must_use]
pub fn file_segments(data: &[u8]) -> Option<FileSegments> {
    if data.get(..4) == Some(b"GGUF".as_slice()) {
        return gguf::parse(data);
    }
    if !(hdf5::sniff(data)
        || (data.starts_with(b"PK\x03\x04") && torch_zip::sniff(data))
        || safetensors::sniff(data))
    {
        return None;
    }
    let parsed = parse_container(data)?;
    let mut tensors: Vec<TensorDesc> = Vec::with_capacity(parsed.tensors.len());
    for t in &parsed.tensors {
        let dtype = TensorType::from_dtype_code(t.dtype);
        if t.payload_len() != dtype.checked_bytes(checked_numel(&t.shape)?)? {
            return None;
        }
        tensors.push(TensorDesc {
            name: t.name.clone(),
            dtype,
            shape: t.shape.clone(),
            layout: t.layout,
            extent: t.extent,
        });
    }
    let mut segments: Vec<SegmentSpan> = Vec::with_capacity(parsed.segments.len());
    let mut pos = 0usize;
    for seg in &parsed.segments {
        let end = pos.checked_add(seg.len)?;
        match seg.kind {
            SegmentKind::Literal { .. } => {
                if seg.len > 0 {
                    segments.push(SegmentSpan::Literal { start: pos, end });
                }
            }
            SegmentKind::Tensor { index } => {
                let t = tensors.get(index)?;
                if t.extent != (pos, end) {
                    return None;
                }
                if seg.len > 0 {
                    segments.push(SegmentSpan::Tensor { index });
                }
            }
        }
        pos = end;
    }
    if pos != data.len() {
        return None;
    }
    Some(FileSegments {
        format: parsed.format,
        tensors,
        segments,
    })
}

/// True when `data` looks like a supported model container (cheap
/// header sniff: no payload validation).
#[must_use]
pub fn is_tensor_container(data: &[u8]) -> bool {
    data.get(..4) == Some(b"GGUF".as_slice()) && gguf::parse(data).is_some()
        || hdf5::sniff(data)
        || (data.starts_with(b"PK\x03\x04") && torch_zip::sniff(data))
        || safetensors::sniff(data)
}

// --- IEEE float conversions (no std f16 on the MSRV) ---

/// Decode an IEEE 754 binary16 bit pattern to `f32`.
#[must_use]
pub(super) fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits >> 15) << 31;
    let exp = u32::from((bits >> 10) & 0x1F);
    let mant = u32::from(bits & 0x3FF);
    let out = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            let mut m = mant;
            let mut e: i32 = 113; // 127 - 15 + 1
            while m & 0x400 == 0 {
                m <<= 1;
                e -= 1;
            }
            sign | ((e as u32) << 23) | ((m & 0x3FF) << 13)
        }
    } else if exp == 0x1F {
        sign | 0x7F80_0000 | (mant << 13)
    } else {
        sign | ((exp + 112) << 23) | (mant << 13)
    };
    f32::from_bits(out)
}

/// Encode an `f32` as IEEE 754 binary16 (round-to-nearest-even).
#[must_use]
pub(super) fn f32_to_f16_bits(v: f32) -> u16 {
    let bits = v.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let mant = bits & 0x007F_FFFF;
    let raw_exp = (bits >> 23) & 0xFF;
    if raw_exp == 0xFF {
        return if mant != 0 {
            let m = ((mant >> 13) as u16) & 0x3FF;
            sign | 0x7E00 | m.max(1)
        } else {
            sign | 0x7C00
        };
    }
    let mut exp = raw_exp as i32 - 127 + 15;
    if exp >= 31 {
        return sign | 0x7C00;
    }
    if exp <= 0 {
        if exp < -10 {
            return sign;
        }
        let m = mant | 0x0080_0000;
        let shift = (14 - exp) as u32;
        let half = 1u32 << (shift - 1);
        let lsb = (m >> shift) & 1;
        let rounded = (m + half - 1 + lsb) >> shift;
        return sign | (rounded as u16);
    }
    let half = 1u32 << 12;
    let lsb = (mant >> 13) & 1;
    let mut m = mant + half - 1 + lsb;
    if m & 0x0080_0000 != 0 {
        m = 0;
        exp += 1;
        if exp >= 31 {
            return sign | 0x7C00;
        }
    }
    sign | ((exp as u16) << 10) | ((m >> 13) as u16)
}

/// Decode a bfloat16 bit pattern to `f32` (zero-extend the low half).
#[must_use]
pub(super) fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// Encode an `f32` as bfloat16 (round-to-nearest-even).
#[must_use]
pub(super) fn f32_to_bf16_bits(v: f32) -> u16 {
    let bits = v.to_bits();
    if v.is_nan() {
        return ((bits >> 16) as u16) | 0x0040;
    }
    let lsb = (bits >> 16) & 1;
    (bits.wrapping_add(0x7FFF + lsb) >> 16) as u16
}

fn read_f16_le(bytes: &[u8], off: usize) -> f32 {
    f16_to_f32(u16::from_le_bytes([bytes[off], bytes[off + 1]]))
}

/// Dequantise (or plain-decode) one tensor's canonical bytes into the
/// element values as `f32`, in canonical element order. Supports the
/// standard float types and the GGML quant types the delta codec
/// predicts (Q4_0, Q8_0, Q4_K, Q5_K, Q6_K).
pub(super) fn dequant_to_f32(dtype: TensorType, bytes: &[u8], numel: u64) -> Option<Vec<f32>> {
    let block = dtype.block_layout()?;
    if block.elems == 0 || numel % block.elems != 0 {
        return None;
    }
    let blocks = usize::try_from(numel / block.elems).ok()?;
    let expect = blocks.checked_mul(usize::try_from(block.bytes).ok()?)?;
    if bytes.len() != expect {
        return None;
    }
    let mut out = Vec::with_capacity(usize::try_from(numel).ok()?);
    match dtype {
        TensorType::F32 => {
            for chunk in bytes.chunks_exact(4) {
                out.push(f32::from_le_bytes(chunk.try_into().ok()?));
            }
        }
        TensorType::F16 => {
            for chunk in bytes.chunks_exact(2) {
                out.push(f16_to_f32(u16::from_le_bytes(chunk.try_into().ok()?)));
            }
        }
        TensorType::Bf16 => {
            for chunk in bytes.chunks_exact(2) {
                out.push(bf16_to_f32(u16::from_le_bytes(chunk.try_into().ok()?)));
            }
        }
        TensorType::F64 => {
            for chunk in bytes.chunks_exact(8) {
                out.push(f64::from_le_bytes(chunk.try_into().ok()?) as f32);
            }
        }
        TensorType::Ggml(id) => match id {
            0 => dequant_f32_ggml(bytes, &mut out),
            1 => dequant_f16_ggml(bytes, &mut out),
            30 => dequant_bf16_ggml(bytes, &mut out),
            28 => dequant_f64_ggml(bytes, &mut out),
            2 => dequant_q4_0(bytes, &mut out),
            3 => dequant_q4_1(bytes, &mut out),
            6 => dequant_q5_0(bytes, &mut out),
            7 => dequant_q5_1(bytes, &mut out),
            8 => dequant_q8_0(bytes, &mut out),
            12 => dequant_q4_k(bytes, &mut out),
            13 => dequant_q5_k(bytes, &mut out),
            14 => dequant_q6_k(bytes, &mut out),
            _ => return None,
        },
        _ => return None,
    }
    if out.len() != usize::try_from(numel).ok()? {
        return None;
    }
    Some(out)
}

fn dequant_f32_ggml(bytes: &[u8], out: &mut Vec<f32>) {
    for chunk in bytes.chunks_exact(4) {
        out.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
    }
}

fn dequant_f16_ggml(bytes: &[u8], out: &mut Vec<f32>) {
    for chunk in bytes.chunks_exact(2) {
        out.push(f16_to_f32(u16::from_le_bytes([chunk[0], chunk[1]])));
    }
}

fn dequant_bf16_ggml(bytes: &[u8], out: &mut Vec<f32>) {
    for chunk in bytes.chunks_exact(2) {
        out.push(bf16_to_f32(u16::from_le_bytes([chunk[0], chunk[1]])));
    }
}

fn dequant_f64_ggml(bytes: &[u8], out: &mut Vec<f32>) {
    for chunk in bytes.chunks_exact(8) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        out.push(f64::from_le_bytes(b) as f32);
    }
}

fn dequant_q4_0(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(18) {
        let d = read_f16_le(blk, 0);
        for j in 0..16 {
            let q = blk[2 + j];
            out.push((i32::from(q & 0x0F) - 8) as f32 * d);
        }
        for j in 0..16 {
            let q = blk[2 + j];
            out.push((i32::from(q >> 4) - 8) as f32 * d);
        }
    }
}

fn dequant_q8_0(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(34) {
        let d = read_f16_le(blk, 0);
        for &q in &blk[2..34] {
            out.push((q as i8) as f32 * d);
        }
    }
}

fn dequant_q4_1(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(20) {
        let d = read_f16_le(blk, 0);
        let m = read_f16_le(blk, 2);
        for j in 0..16 {
            let b = blk[4 + j];
            out.push((b & 0x0F) as f32 * d + m);
        }
        for j in 0..16 {
            let b = blk[4 + j];
            out.push((b >> 4) as f32 * d + m);
        }
    }
}

/// The 32-bit high-bit mask of a Q5_0 / Q5_1 block: bit `i` holds the
/// 5th bit of element `i`.
fn q5_high_bits(qh: &[u8]) -> u32 {
    u32::from_le_bytes([qh[0], qh[1], qh[2], qh[3]])
}

fn dequant_q5_0(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(22) {
        let d = read_f16_le(blk, 0);
        let qh = q5_high_bits(&blk[2..6]);
        let qs = &blk[6..22];
        let mut lo = [0f32; 16];
        let mut hi = [0f32; 16];
        for j in 0..16 {
            let xh_0 = u32::from((qh >> j) & 1) * 16;
            let xh_1 = u32::from((qh >> (j + 16)) & 1) * 16;
            let x0 = (i32::from(qs[j] & 0x0F) | xh_0 as i32) - 16;
            let x1 = (i32::from(qs[j] >> 4) | xh_1 as i32) - 16;
            lo[j] = x0 as f32 * d;
            hi[j] = x1 as f32 * d;
        }
        out.extend_from_slice(&lo);
        out.extend_from_slice(&hi);
    }
}

fn dequant_q5_1(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(24) {
        let d = read_f16_le(blk, 0);
        let m = read_f16_le(blk, 2);
        let qh = q5_high_bits(&blk[4..8]);
        let qs = &blk[8..24];
        let mut lo = [0f32; 16];
        let mut hi = [0f32; 16];
        for j in 0..16 {
            let xh_0 = u32::from((qh >> j) & 1) * 16;
            let xh_1 = u32::from((qh >> (j + 16)) & 1) * 16;
            let x0 = i32::from(qs[j] & 0x0F) | xh_0 as i32;
            let x1 = i32::from(qs[j] >> 4) | xh_1 as i32;
            lo[j] = x0 as f32 * d + m;
            hi[j] = x1 as f32 * d + m;
        }
        out.extend_from_slice(&lo);
        out.extend_from_slice(&hi);
    }
}

/// Unpack a 6-bit quantised scale/min pair `j` from the 12-byte
/// `scales` array (ggml `get_scale_min_k4`).
fn get_scale_min_k4(j: usize, q: &[u8]) -> (u8, u8) {
    if j < 4 {
        (q[j] & 63, q[j + 4] & 63)
    } else {
        (
            (q[j + 4] & 0xF) | ((q[j - 4] >> 6) << 4),
            (q[j + 4] >> 4) | ((q[j] >> 6) << 4),
        )
    }
}

fn dequant_q4_k(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(144) {
        let d = read_f16_le(blk, 0);
        let dmin = read_f16_le(blk, 2);
        let scales = &blk[4..16];
        let qs = &blk[16..144];
        let mut is = 0usize;
        for g in 0..4 {
            let (sc0, m0) = get_scale_min_k4(is, scales);
            let (sc1, m1) = get_scale_min_k4(is + 1, scales);
            let d1 = d * sc0 as f32;
            let min1 = dmin * m0 as f32;
            let d2 = d * sc1 as f32;
            let min2 = dmin * m1 as f32;
            let q = &qs[g * 32..g * 32 + 32];
            for &b in q {
                out.push(d1 * (b & 0x0F) as f32 - min1);
            }
            for &b in q {
                out.push(d2 * (b >> 4) as f32 - min2);
            }
            is += 2;
        }
    }
}

fn dequant_q5_k(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(176) {
        let d = read_f16_le(blk, 0);
        let dmin = read_f16_le(blk, 2);
        let scales = &blk[4..16];
        let qh = &blk[16..48];
        let qs = &blk[48..176];
        let mut is = 0usize;
        let mut u1: u8 = 1;
        let mut u2: u8 = 2;
        for g in 0..4 {
            let (sc0, m0) = get_scale_min_k4(is, scales);
            let (sc1, m1) = get_scale_min_k4(is + 1, scales);
            let d1 = d * sc0 as f32;
            let min1 = dmin * m0 as f32;
            let d2 = d * sc1 as f32;
            let min2 = dmin * m1 as f32;
            let q = &qs[g * 32..g * 32 + 32];
            for (l, &b) in q.iter().enumerate() {
                let hi = i32::from(qh[l] & u1 != 0) << 4;
                out.push(d1 * (i32::from(b & 0x0F) + hi) as f32 - min1);
            }
            for (l, &b) in q.iter().enumerate() {
                let hi = i32::from(qh[l] & u2 != 0) << 4;
                out.push(d2 * (i32::from(b >> 4) + hi) as f32 - min2);
            }
            is += 2;
            u1 <<= 2;
            u2 <<= 2;
        }
    }
}

fn dequant_q6_k(bytes: &[u8], out: &mut Vec<f32>) {
    for blk in bytes.chunks_exact(210) {
        let ql = &blk[0..128];
        let qh = &blk[128..192];
        let scales = &blk[192..208];
        let d = read_f16_le(blk, 208);
        for n in 0..2usize {
            let l_off = n * 64;
            let h_off = n * 32;
            let sc_off = n * 8;
            let mut buf = [0f32; 128];
            for l in 0..32usize {
                let is = l / 16;
                let qh_l = i32::from(qh[h_off + l]);
                let q1 = ((i32::from(ql[l_off + l]) & 0xF) | ((qh_l & 3) << 4)) - 32;
                let q2 = ((i32::from(ql[l_off + l + 32]) & 0xF) | (((qh_l >> 2) & 3) << 4)) - 32;
                let q3 = ((i32::from(ql[l_off + l]) >> 4) | (((qh_l >> 4) & 3) << 4)) - 32;
                let q4 = ((i32::from(ql[l_off + l + 32]) >> 4) | (((qh_l >> 6) & 3) << 4)) - 32;
                let sc = |i: usize| (scales[sc_off + i] as i8) as f32;
                buf[l] = d * sc(is) * q1 as f32;
                buf[l + 32] = d * sc(is + 2) * q2 as f32;
                buf[l + 64] = d * sc(is + 4) * q3 as f32;
                buf[l + 96] = d * sc(is + 6) * q4 as f32;
            }
            out.extend_from_slice(&buf);
        }
    }
}

/// Elementwise float dtype conversion of a canonical payload
/// (`base` → `target`), both standard float types. Returns the target
/// canonical bytes.
pub(super) fn float_convert(
    base: TensorType,
    base_bytes: &[u8],
    target: TensorType,
    numel: u64,
) -> Option<Vec<u8>> {
    let base_block = base.block_layout()?;
    if base_block.elems != 1 || !base.is_float() || !target.is_float() {
        return None;
    }
    let numel_us = usize::try_from(numel).ok()?;
    let mut vals: Vec<f64> = Vec::with_capacity(numel_us);
    match base {
        TensorType::F32 => {
            if base_bytes.len() != numel_us.checked_mul(4)? {
                return None;
            }
            for chunk in base_bytes.chunks_exact(4) {
                vals.push(f64::from(f32::from_le_bytes(chunk.try_into().ok()?)));
            }
        }
        TensorType::F64 => {
            if base_bytes.len() != numel_us.checked_mul(8)? {
                return None;
            }
            for chunk in base_bytes.chunks_exact(8) {
                vals.push(f64::from_le_bytes(chunk.try_into().ok()?));
            }
        }
        TensorType::F16 => {
            if base_bytes.len() != numel_us.checked_mul(2)? {
                return None;
            }
            for chunk in base_bytes.chunks_exact(2) {
                vals.push(f64::from(f16_to_f32(u16::from_le_bytes(
                    chunk.try_into().ok()?,
                ))));
            }
        }
        TensorType::Bf16 => {
            if base_bytes.len() != numel_us.checked_mul(2)? {
                return None;
            }
            for chunk in base_bytes.chunks_exact(2) {
                vals.push(f64::from(bf16_to_f32(u16::from_le_bytes(
                    chunk.try_into().ok()?,
                ))));
            }
        }
        _ => return None,
    }
    let mut out = Vec::with_capacity(target.checked_bytes(numel)?);
    match target {
        TensorType::F32 => {
            for v in vals {
                out.extend_from_slice(&(v as f32).to_le_bytes());
            }
        }
        TensorType::F64 => {
            for v in vals {
                out.extend_from_slice(&v.to_le_bytes());
            }
        }
        TensorType::F16 => {
            for v in vals {
                out.extend_from_slice(&f32_to_f16_bits(v as f32).to_le_bytes());
            }
        }
        TensorType::Bf16 => {
            for v in vals {
                out.extend_from_slice(&f32_to_bf16_bits(v as f32).to_le_bytes());
            }
        }
        _ => return None,
    }
    Some(out)
}

fn round_clamp(v: f32, lo: f32, hi: f32) -> f32 {
    if !v.is_finite() {
        return lo;
    }
    v.round().clamp(lo, hi)
}

/// Length of a block's header bytes for a GGML quant target type:
/// the scale fields the predictor reads, stored verbatim in the
/// residual stream.
#[must_use]
pub(super) fn quant_header_len(dtype: TensorType) -> Option<usize> {
    Some(match dtype {
        TensorType::Ggml(2) => 2,   // Q4_0: d
        TensorType::Ggml(3) => 4,   // Q4_1: d, m
        TensorType::Ggml(6) => 2,   // Q5_0: d
        TensorType::Ggml(7) => 4,   // Q5_1: d, m
        TensorType::Ggml(8) => 2,   // Q8_0: d
        TensorType::Ggml(12) => 16, // Q4_K: d, dmin, scales[12]
        TensorType::Ggml(13) => 16, // Q5_K: d, dmin, scales[12]
        TensorType::Ggml(14) => 18, // Q6_K: scales[16], d
        _ => return None,
    })
}

/// Predict one quantised target block's code bytes from the base
/// values of the same block and the target block's own header bytes.
/// `header` is exactly [`quant_header_len`] bytes; `base_vals` has
/// `block.elems` elements. Returns `block.bytes - header.len()` bytes
/// laid out exactly as the GGML storage block's code array.
pub(super) fn quant_predict_block(
    target: TensorType,
    header: &[u8],
    base_vals: &[f32],
) -> Option<Vec<u8>> {
    let id = match target {
        TensorType::Ggml(id) => id,
        _ => return None,
    };
    Some(match id {
        2 => predict_q4_0(header, base_vals),
        3 => predict_q4_1(header, base_vals),
        6 => predict_q5_0(header, base_vals),
        7 => predict_q5_1(header, base_vals),
        8 => predict_q8_0(header, base_vals),
        12 => predict_q4_k(header, base_vals),
        13 => predict_q5_k(header, base_vals),
        14 => predict_q6_k(header, base_vals),
        _ => return None,
    })
}

fn predict_q4_0(header: &[u8], base: &[f32]) -> Vec<u8> {
    let d = read_f16_le(header, 0);
    let mut qs = vec![0u8; 16];
    if d != 0.0 && d.is_finite() {
        for j in 0..16 {
            let lo = round_clamp(base[j] / d + 8.0, 0.0, 15.0) as u8;
            let hi = round_clamp(base[j + 16] / d + 8.0, 0.0, 15.0) as u8;
            qs[j] = lo | (hi << 4);
        }
    }
    qs
}

fn predict_q8_0(header: &[u8], base: &[f32]) -> Vec<u8> {
    let d = read_f16_le(header, 0);
    let mut qs = vec![0u8; 32];
    if d != 0.0 && d.is_finite() {
        for (i, &y) in base.iter().enumerate() {
            qs[i] = round_clamp(y / d, -128.0, 127.0) as i8 as u8;
        }
    }
    qs
}

fn predict_q4_1(header: &[u8], base: &[f32]) -> Vec<u8> {
    let d = read_f16_le(header, 0);
    let m = read_f16_le(header, 2);
    let mut qs = vec![0u8; 16];
    if d != 0.0 && d.is_finite() {
        for j in 0..16 {
            let lo = round_clamp((base[j] - m) / d, 0.0, 15.0) as u8;
            let hi = round_clamp((base[j + 16] - m) / d, 0.0, 15.0) as u8;
            qs[j] = lo | (hi << 4);
        }
    }
    qs
}

fn pack_q5_codes(codes: &[u8; 32]) -> Vec<u8> {
    let mut qh = [0u8; 4];
    for (i, &q) in codes.iter().enumerate() {
        if q & 0x10 != 0 {
            qh[i / 8] |= 1 << (i % 8);
        }
    }
    let mut qs = [0u8; 16];
    for j in 0..16 {
        qs[j] = (codes[j] & 0x0F) | ((codes[j + 16] & 0x0F) << 4);
    }
    let mut out = Vec::with_capacity(20);
    out.extend_from_slice(&qh);
    out.extend_from_slice(&qs);
    out
}

fn predict_q5_0(header: &[u8], base: &[f32]) -> Vec<u8> {
    let d = read_f16_le(header, 0);
    let mut codes = [0u8; 32];
    if d != 0.0 && d.is_finite() {
        for (i, &y) in base.iter().enumerate() {
            codes[i] = round_clamp(y / d + 16.0, 0.0, 31.0) as u8;
        }
    }
    pack_q5_codes(&codes)
}

fn predict_q5_1(header: &[u8], base: &[f32]) -> Vec<u8> {
    let d = read_f16_le(header, 0);
    let m = read_f16_le(header, 2);
    let mut codes = [0u8; 32];
    if d != 0.0 && d.is_finite() {
        for (i, &y) in base.iter().enumerate() {
            codes[i] = round_clamp((y - m) / d, 0.0, 31.0) as u8;
        }
    }
    pack_q5_codes(&codes)
}

fn sub_block_scale_min(scales: &[u8], is: usize, d: f32, dmin: f32) -> (f32, f32) {
    let (sc, m) = get_scale_min_k4(is, scales);
    (d * f32::from(sc), dmin * f32::from(m))
}

fn predict_q4_k(header: &[u8], base: &[f32]) -> Vec<u8> {
    let d = read_f16_le(header, 0);
    let dmin = read_f16_le(header, 2);
    let scales = &header[4..16];
    let mut qs = vec![0u8; 128];
    for g in 0..4 {
        let (d1, m1) = sub_block_scale_min(scales, 2 * g, d, dmin);
        let (d2, m2) = sub_block_scale_min(scales, 2 * g + 1, d, dmin);
        for l in 0..32 {
            let ylo = base[g * 64 + l];
            let yhi = base[g * 64 + 32 + l];
            let lo = if d1 != 0.0 && d1.is_finite() {
                round_clamp((ylo + m1) / d1, 0.0, 15.0) as u8
            } else {
                0
            };
            let hi = if d2 != 0.0 && d2.is_finite() {
                round_clamp((yhi + m2) / d2, 0.0, 15.0) as u8
            } else {
                0
            };
            qs[g * 32 + l] = lo | (hi << 4);
        }
    }
    qs
}

fn predict_q5_k(header: &[u8], base: &[f32]) -> Vec<u8> {
    let d = read_f16_le(header, 0);
    let dmin = read_f16_le(header, 2);
    let scales = &header[4..16];
    let mut qh = vec![0u8; 32];
    let mut qs = vec![0u8; 128];
    for g in 0..4 {
        let (d1, m1) = sub_block_scale_min(scales, 2 * g, d, dmin);
        let (d2, m2) = sub_block_scale_min(scales, 2 * g + 1, d, dmin);
        let bit_lo = 1u8 << (2 * g);
        let bit_hi = 1u8 << (2 * g + 1);
        for l in 0..32 {
            let ylo = base[g * 64 + l];
            let yhi = base[g * 64 + 32 + l];
            let lo = if d1 != 0.0 && d1.is_finite() {
                round_clamp((ylo + m1) / d1, 0.0, 31.0) as u8
            } else {
                0
            };
            let hi = if d2 != 0.0 && d2.is_finite() {
                round_clamp((yhi + m2) / d2, 0.0, 31.0) as u8
            } else {
                0
            };
            if lo & 0x10 != 0 {
                qh[l] |= bit_lo;
            }
            if hi & 0x10 != 0 {
                qh[l] |= bit_hi;
            }
            qs[g * 32 + l] = (lo & 0x0F) | ((hi & 0x0F) << 4);
        }
    }
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(&qh);
    out.extend_from_slice(&qs);
    out
}

fn predict_q6_k(header: &[u8], base: &[f32]) -> Vec<u8> {
    let scales = &header[0..16];
    let d = read_f16_le(header, 16);
    let mut ql = vec![0u8; 128];
    let mut qh = vec![0u8; 64];
    for n in 0..2 {
        let l_off = n * 64;
        let h_off = n * 32;
        let sc_off = n * 8;
        for l in 0..32 {
            let is = l / 16;
            let sc = |i: usize| (scales[sc_off + i] as i8) as f32 * d;
            let pred = |y: f32, s: f32| -> u8 {
                if s != 0.0 && s.is_finite() {
                    round_clamp(y / s + 32.0, 0.0, 63.0) as u8
                } else {
                    32
                }
            };
            let u1 = pred(base[n * 128 + l], sc(is));
            let u2 = pred(base[n * 128 + l + 32], sc(is + 2));
            let u3 = pred(base[n * 128 + l + 64], sc(is + 4));
            let u4 = pred(base[n * 128 + l + 96], sc(is + 6));
            ql[l_off + l] = (u1 & 0x0F) | ((u3 & 0x0F) << 4);
            ql[l_off + l + 32] = (u2 & 0x0F) | ((u4 & 0x0F) << 4);
            qh[h_off + l] = ((u1 >> 4) & 3)
                | (((u2 >> 4) & 3) << 2)
                | (((u3 >> 4) & 3) << 4)
                | (((u4 >> 4) & 3) << 6);
        }
    }
    let mut out = Vec::with_capacity(192);
    out.extend_from_slice(&ql);
    out.extend_from_slice(&qh);
    out
}

/// In-place byte-plane shuffle: transpose `bytes` as `items` lanes of
/// `item_size` bytes so equal byte positions become contiguous runs.
/// Returns `None` when the length is not a multiple of `item_size`.
pub(super) fn shuffle_bytes(bytes: &[u8], item_size: usize) -> Option<Vec<u8>> {
    if item_size <= 1 || bytes.len() % item_size != 0 {
        return None;
    }
    let n = bytes.len() / item_size;
    let mut out = vec![0u8; bytes.len()];
    for i in 0..n {
        for j in 0..item_size {
            out[j * n + i] = bytes[i * item_size + j];
        }
    }
    Some(out)
}

/// Inverse of [`shuffle_bytes`].
pub(super) fn unshuffle_bytes(bytes: &[u8], item_size: usize) -> Option<Vec<u8>> {
    if item_size <= 1 || bytes.len() % item_size != 0 {
        return None;
    }
    let n = bytes.len() / item_size;
    let mut out = vec![0u8; bytes.len()];
    for i in 0..n {
        for j in 0..item_size {
            out[i * item_size + j] = bytes[j * n + i];
        }
    }
    Some(out)
}

/// Reverse the axis order of a canonical tensor payload back to the
/// stored order (the same involution as `reverse_axes`).
pub(super) fn apply_layout(
    canonical: &[u8],
    layout: Layout,
    shape: &[u64],
    elem: Option<usize>,
) -> Option<Vec<u8>> {
    match layout {
        Layout::Direct => Some(canonical.to_vec()),
        Layout::ReverseAxes => reverse_axes(canonical, shape, elem?),
    }
}

/// Whether [`dequant_to_f32`] supports this type.
#[must_use]
pub(super) fn dequant_supported(dtype: TensorType) -> bool {
    match dtype {
        TensorType::F32 | TensorType::F16 | TensorType::Bf16 | TensorType::F64 => true,
        TensorType::Ggml(id) => matches!(id, 0 | 1 | 2 | 3 | 6 | 7 | 8 | 12 | 13 | 14 | 28 | 30),
        _ => false,
    }
}

/// Element byte width when the payload may be axis-reversed (standard
/// dtypes only; GGML block-quantised types are always
/// [`Layout::Direct`]).
pub(super) fn elem_size_for_layout(dtype: TensorType, layout: Layout) -> Option<usize> {
    match dtype {
        TensorType::Ggml(id) => match layout {
            Layout::Direct => gguf::ggml_plain_dtype(id).map(|d| d.elem_size()),
            Layout::ReverseAxes => None,
        },
        _ => Some(usize::try_from(dtype.block_layout()?.bytes).ok()?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::transform_ml::gguf::test_support as gguf_t;

    #[test]
    fn f16_round_trips_known_values() {
        for (bits, v) in [
            (0x0000u16, 0.0f32),
            (0x8000, -0.0),
            (0x3C00, 1.0),
            (0xBC00, -1.0),
            (0x7BFF, 65504.0),
            (0x0001, 2f32.powi(-24)),
            (0x0400, 2f32.powi(-14)),
        ] {
            assert_eq!(f16_to_f32(bits), v, "bits {bits:#06x}");
        }
        for v in [
            0.0f32,
            1.0,
            -1.5,
            0.125,
            65504.0,
            1e-5,
            std::f32::consts::PI,
        ] {
            let bits = f32_to_f16_bits(v);
            let back = f16_to_f32(bits);
            assert!(
                (back - v).abs() <= v.abs() * 1e-3 + 1e-7,
                "{v} -> {bits:#06x} -> {back}"
            );
        }
        assert_eq!(f32_to_f16_bits(65520.0), 0x7C00);
        assert_eq!(f32_to_f16_bits(1e-9), 0x0000);
    }

    #[test]
    fn bf16_round_trips_known_values() {
        assert_eq!(bf16_to_f32(0x3F80), 1.0);
        assert_eq!(bf16_to_f32(0xBF80), -1.0);
        assert_eq!(f32_to_bf16_bits(1.0), 0x3F80);
        assert_eq!(f32_to_bf16_bits(-2.0), 0xC000);
    }

    #[test]
    fn q4_0_dequant_matches_reference_layout() {
        // d = 1.0 (f16 0x3C00); qs[0] = 0x9A -> low nibble 0xA (10 -> 2),
        // high nibble 0x9 (9 -> 1); qs[1] = 0x08 -> low 8 (0), high 0 (-8).
        let mut blk = vec![0u8; 18];
        blk[0..2].copy_from_slice(&0x3C00u16.to_le_bytes());
        blk[2] = 0x9A;
        blk[3] = 0x08;
        let vals = dequant_to_f32(TensorType::Ggml(2), &blk, 32).expect("q4_0");
        assert_eq!(vals[0], 2.0);
        assert_eq!(vals[1], 0.0);
        assert_eq!(vals[16], 1.0);
        assert_eq!(vals[17], -8.0);
    }

    #[test]
    fn q8_0_dequant_matches_reference_layout() {
        let mut blk = vec![0u8; 34];
        blk[0..2].copy_from_slice(&0x3C00u16.to_le_bytes());
        blk[2] = 127;
        blk[3] = 0x80; // -128
        let vals = dequant_to_f32(TensorType::Ggml(8), &blk, 32).expect("q8_0");
        assert_eq!(vals[0], 127.0);
        assert_eq!(vals[1], -128.0);
    }

    #[test]
    fn quant_predict_block_round_trips_q4_0_shape() {
        // Predict codes for base values that are exact quantised points:
        // y[j] = d * (q - 8); the predicted nibbles must reproduce q.
        let d = 0.5f32;
        let mut header = vec![0u8; 2];
        header.copy_from_slice(&f32_to_f16_bits(d).to_le_bytes());
        let qs: Vec<u8> = (0..16)
            .map(|j| ((j % 16) as u8) | (((15 - j % 16) as u8) << 4))
            .collect();
        let blk = [&header[..], &qs[..]].concat();
        let base = dequant_to_f32(TensorType::Ggml(2), &blk, 32).expect("dequant");
        let pred = quant_predict_block(TensorType::Ggml(2), &header, &base).expect("pred");
        assert_eq!(pred, qs);
    }

    #[test]
    fn q4_k_scale_min_unpack_matches_reference() {
        // j < 4 reads low 6 bits of scales[j] / scales[j+4].
        let mut scales = [0u8; 12];
        scales[0] = 0b11_000101;
        scales[4] = 0b10_000011;
        assert_eq!(get_scale_min_k4(0, &scales), (5, 3));
        // j >= 4: d = (q[j+4] & 0xF) | ((q[j-4] >> 6) << 4),
        //         m = (q[j+4] >> 4) | ((q[j] >> 6) << 4).
        scales[8] = 0b0001_0000;
        let (d, m) = get_scale_min_k4(4, &scales);
        assert_eq!(d, 0 | (3 << 4));
        assert_eq!(m, 1 | (2 << 4));
    }

    #[test]
    fn gguf_file_segments_round_trip_extents() {
        // Two F32 tensors of 4 elements each (16 bytes) in a GGUF v3 file.
        let p0: Vec<u8> = (0..16u8).collect();
        let p1: Vec<u8> = (100..116u8).collect();
        let data = gguf_t::build(&[("a.weight", &[4], 0, &p0), ("b.weight", &[2, 2], 0, &p1)]);
        let segs = file_segments(&data).expect("gguf segments");
        assert_eq!(segs.format, FORMAT_GGUF);
        assert_eq!(segs.tensors.len(), 2);
        // GGML plain element types normalise to the standard codes.
        assert_eq!(segs.tensors[0].dtype, TensorType::F32);
        assert_eq!(segs.tensors[0].shape, vec![4]);
        assert_eq!(segs.tensors[0].stored(&data), Some(&p0[..]));
        assert_eq!(segs.tensors[1].shape, vec![2, 2]);
        assert_eq!(segs.tensors[1].stored(&data), Some(&p1[..]));
        // Segments cover the whole file, in order.
        let mut pos = 0usize;
        for seg in &segs.segments {
            match *seg {
                SegmentSpan::Literal { start, end } => {
                    assert_eq!(start, pos);
                    pos = end;
                }
                SegmentSpan::Tensor { index } => {
                    let t = &segs.tensors[index];
                    assert_eq!(t.extent.0, pos);
                    pos = t.extent.1;
                }
            }
        }
        assert_eq!(pos, data.len());
    }

    #[test]
    fn byte_shuffle_round_trips() {
        let data: Vec<u8> = (0..64u8).collect();
        let sh = shuffle_bytes(&data, 4).expect("shuffle");
        assert_eq!(unshuffle_bytes(&sh, 4).expect("unshuffle"), data);
    }
}

/// Deterministic quantisers for tests: build GGML blocks from
/// float values the same way the reference `quantize_row_*`
/// functions do (using the stored f16 scale for the step, so the
/// predictor reproduces the codes exactly).
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    pub(crate) fn f16_bits(v: f32) -> u16 {
        f32_to_f16_bits(v)
    }

    pub(crate) fn synthetic_q8_0_block(vals: &[f32]) -> Vec<u8> {
        assert_eq!(vals.len() % 32, 0);
        let mut out = Vec::with_capacity(vals.len() / 32 * 34);
        for blk in vals.chunks_exact(32) {
            let amax = blk.iter().fold(0f32, |a, &v| a.max(v.abs()));
            let d = amax / 127.0;
            let d16 = f32_to_f16_bits(d);
            let d = f16_to_f32(d16);
            out.extend_from_slice(&d16.to_le_bytes());
            for &v in blk {
                let q = if d != 0.0 {
                    (v / d).round().clamp(-128.0, 127.0)
                } else {
                    0.0
                };
                out.push(q as i8 as u8);
            }
        }
        out
    }

    pub(crate) fn synthetic_q4_0_block(vals: &[f32]) -> Vec<u8> {
        assert_eq!(vals.len() % 32, 0);
        let mut out = Vec::with_capacity(vals.len() / 32 * 18);
        for blk in vals.chunks_exact(32) {
            let amax = blk.iter().fold(0f32, |a, &v| a.max(v.abs()));
            let d = amax / 8.0;
            let d16 = f32_to_f16_bits(d);
            let d = f16_to_f32(d16);
            out.extend_from_slice(&d16.to_le_bytes());
            let mut qs = [0u8; 16];
            for j in 0..16 {
                let lo = if d != 0.0 {
                    (blk[j] / d).round().clamp(-8.0, 7.0) + 8.0
                } else {
                    8.0
                } as u8;
                let hi = if d != 0.0 {
                    (blk[j + 16] / d).round().clamp(-8.0, 7.0) + 8.0
                } else {
                    8.0
                } as u8;
                qs[j] = lo | (hi << 4);
            }
            out.extend_from_slice(&qs);
        }
        out
    }
}
