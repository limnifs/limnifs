//! ML model-container canonicalization transform codec (`0x35`,
//! `ml-xform`, `MLF1` container, #560).
//!
//! Model weights are distributed in several container formats that
//! interleave the same tensor payloads differently: `safetensors`
//! (JSON header + one contiguous data buffer), PyTorch's zip
//! serialization (`data.pkl` + raw `data/N` storage entries), and
//! TensorFlow's HDF5 checkpoints (`tf_model.h5`: dataset object
//! headers + contiguous dataset payloads). Two serializations of the
//! same checkpoint therefore share few content-defined chunk
//! boundaries even though every tensor payload is byte-identical (or
//! axis-reversed) once normalized, so cross-serialization dedupe is
//! weak.
//!
//! This codec parses the container, extracts its tensors, and emits
//! them as a **canonical tensor stream**: tensors sorted by
//! `(name, shape, dtype)` with a uniform row-major layout, byte-order
//! and naming convention, followed by a reconstruction section that
//! describes where each tensor's bytes lived in the original file (and
//! which literal bytes sat between them). The same weights in
//! different containers produce byte-identical canonical tensor
//! streams. Decode reverses the transform and reconstructs the
//! **exact** original container bytes (the drop identity stays
//! `BLAKE3(plaintext)` — the transform is a representation, like
//! `csv-xform`).
//!
//! Anything that does not parse — unknown magic, unsupported dtype or
//! layout, overlapping extents, corrupt headers, truncated input,
//! anything unexpected — is stored verbatim in `MODE_RAW`: the input
//! bytes inside the same container, so any input round-trips
//! byte-exactly. Parsing treats the input as untrusted: every length
//! and offset is bounds-checked, allocations are bounded by the
//! declared payload, and recursion (HDF5 groups, B-trees, object
//! header continuations) is depth- and cycle-bounded.
//!
//! Container `MLF1`:
//!
//! ```text
//! magic "MLF1" (4 B)
//! u8 mode (0 = canonical payload, 1 = raw payload)
//! u32 plaintext_len (original input length, LE)
//! u32 payload_len   (transformed payload length, LE)
//! xz stream of the payload (`payload_len` plaintext bytes, profile tunables)
//! ```
//!
//! Canonical payload (mode 0), after the xz layer:
//!
//! ```text
//! u32 LE tensor_count
//! repeat tensor_count (sorted by name, shape, dtype):
//!   u16 LE name_len, name bytes (UTF-8, canonical dotted name)
//!   u8 dtype code (see DtypeCode)
//!   u8 rank, rank × u64 LE dims (canonical row-major shape)
//!   u64 LE payload_len, payload_len bytes (canonical layout)
//! u8 format id (1 = safetensors, 2 = PyTorch zip, 3 = HDF5)
//! u32 LE literal_len, literal_len bytes (all non-tensor bytes, file order)
//! u32 LE segment_count
//! repeat segment_count (covering the original file from byte 0):
//!   u8 kind (0 = literal, 1 = tensor)
//!   u64 LE len
//!   kind 0: u64 LE literal offset
//!   kind 1: u32 LE canonical tensor index, u8 layout (0 direct, 1 reverse-axes)
//! ```
//!
//! The *canonical tensor stream* is the leading section up to the end
//! of the last tensor payload: a pure function of the tensor set.
//! `layout = 1` records that the original container stored the tensor
//! with reversed axis order relative to the canonical layout (the
//! TensorFlow/HDF5 `kernel` convention); decode reverses the axes back
//! when reconstructing the original bytes.
//!
//! Container parsers (all in this module):
//!
//! - **safetensors** — 8-byte LE header length, JSON header, data
//!   section; `F32`/`F16`/`BF16`/`F64`/`I64`/`I32`/`I16`/`I8`/`U8`/
//!   `U16`/`U32`/`U64`/`BOOL`; names are the JSON keys; layout is
//!   already canonical.
//! - **PyTorch zip** — stored (uncompressed) ZIP entries, a restricted
//!   protocol-2..5 pickle VM for `data.pkl` (`_rebuild_tensor_v2` /
//!   `_rebuild_parameter` `state_dict`), `data/N` storage entries;
//!   tensor names are the state-dict keys, dtype from the storage
//!   class; storage must be little-endian and row-major contiguous.
//! - **HDF5** — superblock v0/v1, version-1 object headers (including
//!   continuation messages), symbol-table groups (v1 B-tree + SNOD +
//!   local heap), contiguous and compact datasets with float /
//!   fixed-point dtypes. Dataset paths are normalized to dotted model
//!   names (`/model/<hub>/model/<rest>/kernel:0` →
//!   `model.<rest>.weight`; `gamma`/`embeddings` → `weight`, `beta` →
//!   `bias`), and `kernel` datasets have reversed axes canonicalized
//!   into the row-major orientation `PyTorch`/`safetensors` use.
//!   Datasets that are chunked, big-endian, or of an unsupported dtype
//!   are left as literal bytes (still round-trip exactly); a container
//!   with no parseable dataset falls back to `MODE_RAW`.

mod gguf;
mod hdf5;
mod safetensors;
pub mod tensor;
pub mod tensor_delta;
mod torch_zip;

use crate::codec::{Codec, CodecTunables, CODEC_XZ};
use crate::error::CoreError;

const MAGIC: &[u8; 4] = b"MLF1";
const HEADER_LEN: usize = 13;
const MODE_CANONICAL: u8 = 0;
const MODE_RAW: u8 = 1;

/// Container format identifiers in the reconstruction section.
pub const FORMAT_SAFETENSORS: u8 = 1;
pub const FORMAT_PYTORCH: u8 = 2;
pub const FORMAT_HDF5: u8 = 3;

/// Longest canonical tensor name accepted (`safetensors` header keys,
/// `PyTorch` state-dict keys, normalized HDF5 paths).
const MAX_NAME_LEN: usize = 4096;
/// Longest tensor rank accepted (dims per tensor).
const MAX_RANK: usize = 32;
/// Most tensors accepted in one parsed container.
const MAX_TENSORS: usize = 1 << 20;
/// Cap on the canonical payload relative to the plaintext beyond the
/// 2x factor: container metadata (names, dims, segments) is small.
const PAYLOAD_OVERHEAD_SLACK: usize = 4 * 1024 * 1024;

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// Canonical dtype codes (stable wire values). The element size is the
/// canonical byte width of one element.
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
pub(super) enum DtypeCode {
    F32 = 0,
    F16 = 1,
    Bf16 = 2,
    F64 = 3,
    I64 = 4,
    I32 = 5,
    I16 = 6,
    I8 = 7,
    U8 = 8,
    U16 = 9,
    U32 = 10,
    U64 = 11,
    Bool = 12,
}

impl DtypeCode {
    pub(super) const fn code(self) -> u8 {
        self as u8
    }

    pub(super) const fn elem_size(self) -> usize {
        match self {
            Self::F32 | Self::I32 | Self::U32 => 4,
            Self::F16 | Self::Bf16 | Self::I16 | Self::U16 => 2,
            Self::F64 | Self::I64 | Self::U64 => 8,
            Self::I8 | Self::U8 | Self::Bool => 1,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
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
            _ => return None,
        })
    }
}

/// How the canonical tensor payload maps back to the container's
/// stored byte order.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Layout {
    /// Canonical payload bytes are the original storage bytes.
    Direct = 0,
    /// The container stored reversed axes (TensorFlow `kernel`
    /// convention); decode reverses the axes to recover the original.
    ReverseAxes = 1,
}

/// Where a parsed tensor's canonical payload bytes live.
pub(super) enum TensorPayload {
    /// The canonical payload is the file's own bytes at `extent`
    /// (direct layout: `safetensors`, `PyTorch` zip, `HDF5` non-kernel).
    Extent,
    /// The canonical payload is held out-of-line (HDF5 `kernel`
    /// datasets after axis reversal).
    Owned(Vec<u8>),
}

/// One tensor parsed out of a container, already in canonical shape and
/// byte order.
pub(super) struct ParsedTensor {
    pub(super) name: String,
    pub(super) dtype: DtypeCode,
    /// Canonical (row-major, `PyTorch`/`safetensors`) shape.
    pub(super) shape: Vec<u64>,
    /// Where the canonical payload bytes live.
    pub(super) payload: TensorPayload,
    pub(super) layout: Layout,
    /// Original file byte range holding this tensor's stored bytes.
    pub(super) extent: (usize, usize),
}

impl ParsedTensor {
    /// Canonical payload bytes, given the container's bytes.
    pub(super) fn payload<'a>(&'a self, data: &'a [u8]) -> &'a [u8] {
        match &self.payload {
            TensorPayload::Extent => &data[self.extent.0..self.extent.1],
            TensorPayload::Owned(v) => v,
        }
    }

    /// Length of the canonical payload in bytes.
    pub(super) fn payload_len(&self) -> usize {
        match &self.payload {
            TensorPayload::Extent => self.extent.1 - self.extent.0,
            TensorPayload::Owned(v) => v.len(),
        }
    }
}

pub(super) enum SegmentKind {
    Literal { offset: usize },
    Tensor { index: usize },
}

pub(super) struct Segment {
    pub(super) len: usize,
    pub(super) kind: SegmentKind,
}

/// A parsed container on its way to the canonical payload: the tensors
/// (pre-sort), the literal bytes, and the file-order reconstruction
/// plan referencing tensor indices.
pub(super) struct ParsedContainer {
    pub(super) format: u8,
    pub(super) tensors: Vec<ParsedTensor>,
    pub(super) literals: Vec<u8>,
    pub(super) segments: Vec<Segment>,
}

/// Product of `dims`, checked for overflow.
pub(super) fn checked_numel(dims: &[u64]) -> Option<u64> {
    dims.iter().try_fold(1u64, |acc, &d| acc.checked_mul(d))
}

/// Original byte length of a tensor with canonical shape `shape` and
/// element size `elem` (same under axis reversal).
pub(super) fn checked_payload_len(shape: &[u64], elem: usize) -> Option<usize> {
    let numel = checked_numel(shape)?;
    let bytes = numel.checked_mul(u64::try_from(elem).ok()?)?;
    usize::try_from(bytes).ok()
}

/// Build the file-order reconstruction plan from tensor extents:
/// every byte of `data` is covered exactly once by a literal segment
/// or a tensor segment. Returns `None` when extents overlap, exceed
/// `data`, or disagree with the tensor payload length.
pub(super) fn plan_from_extents(
    format: u8,
    tensors: Vec<ParsedTensor>,
    data: &[u8],
) -> Option<ParsedContainer> {
    if tensors.is_empty() || tensors.len() > MAX_TENSORS {
        return None;
    }
    let mut order: Vec<usize> = (0..tensors.len()).collect();
    order.sort_by_key(|&i| (tensors[i].extent.0, tensors[i].extent.1));
    let mut pos = 0usize;
    let mut literals: Vec<u8> = Vec::new();
    let mut segments: Vec<Segment> = Vec::new();
    for &i in &order {
        let t = &tensors[i];
        let (start, end) = t.extent;
        if start > end || end > data.len() || t.payload_len() != end - start {
            return None;
        }
        if start == end {
            // Zero-length tensor: canonical entry, no file bytes.
            continue;
        }
        if start < pos {
            return None;
        }
        if start > pos {
            let offset = literals.len();
            literals.extend_from_slice(&data[pos..start]);
            segments.push(Segment {
                len: start - pos,
                kind: SegmentKind::Literal { offset },
            });
        }
        segments.push(Segment {
            len: end - start,
            kind: SegmentKind::Tensor { index: i },
        });
        pos = end;
    }
    if pos < data.len() {
        let offset = literals.len();
        literals.extend_from_slice(&data[pos..]);
        segments.push(Segment {
            len: data.len() - pos,
            kind: SegmentKind::Literal { offset },
        });
    }
    Some(ParsedContainer {
        format,
        tensors,
        literals,
        segments,
    })
}

/// Reverse the axis order of a row-major tensor payload (an
/// involution: rank ≤ 1 is the identity, rank 2 is a transpose, rank 3
/// reverses to `(2, 1, 0)`). `shape` is the tensor's own shape;
/// `elem` is the element byte width. Returns `None` on overflow or a
/// length mismatch.
fn reverse_axes(src: &[u8], shape: &[u64], elem: usize) -> Option<Vec<u8>> {
    let rank = shape.len();
    if rank <= 1 {
        return Some(src.to_vec());
    }
    let total_u64 = checked_numel(shape)?;
    let total = usize::try_from(total_u64).ok()?;
    if total.checked_mul(elem)? != src.len() {
        return None;
    }
    if total == 0 {
        return Some(Vec::new());
    }
    // Out shape is `shape` reversed; compute out strides (elements).
    // For a source multi-index (i0, ..., i_{r-1}), output multi-index is
    // (i_{r-1}, ..., i0) and its linear offset is
    // sum_a idx[a] * out_strides[r - 1 - a].
    let mut out_strides = vec![1u64; rank];
    for a in (0..rank - 1).rev() {
        out_strides[a] = out_strides[a + 1].checked_mul(shape[rank - 2 - a])?;
    }
    let mut out = vec![0u8; src.len()];
    let mut idx = vec![0u64; rank];
    for lin in 0..total_u64 {
        let mut olin = 0u64;
        for a in 0..rank {
            olin = olin.checked_add(idx[a].checked_mul(out_strides[rank - 1 - a])?)?;
        }
        let s = usize::try_from(lin).ok()?.checked_mul(elem)?;
        let o = usize::try_from(olin).ok()?.checked_mul(elem)?;
        out[o..o + elem].copy_from_slice(&src[s..s + elem]);
        // Increment the row-major source multi-index.
        for a in (0..rank).rev() {
            idx[a] += 1;
            if idx[a] < shape[a] {
                break;
            }
            idx[a] = 0;
        }
    }
    Some(out)
}

/// Recognise the container format of `data` from its leading bytes and
/// headers, without parsing tensor payloads. Used by the writer's file
/// categorizer as the cheap routing signal.
#[must_use]
pub fn recognize(data: &[u8]) -> Option<u8> {
    if hdf5::sniff(data) {
        return Some(FORMAT_HDF5);
    }
    if data.starts_with(b"PK\x03\x04") {
        return if torch_zip::sniff(data) {
            Some(FORMAT_PYTORCH)
        } else {
            None
        };
    }
    if safetensors::sniff(data) {
        return Some(FORMAT_SAFETENSORS);
    }
    None
}

/// Parse `data` as one of the supported model containers.
fn parse_container(data: &[u8]) -> Option<ParsedContainer> {
    if hdf5::sniff(data) {
        return hdf5::parse(data);
    }
    if data.starts_with(b"PK\x03\x04") && torch_zip::sniff(data) {
        return torch_zip::parse(data);
    }
    safetensors::parse(data)
}

/// Build the canonical payload (canonical tensor stream followed by
/// the reconstruction section). Returns `(payload, canonical_stream_len)`.
fn build_payload(parsed: &ParsedContainer, data: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut order: Vec<usize> = (0..parsed.tensors.len()).collect();
    order.sort_by(|&a, &b| {
        let ta = &parsed.tensors[a];
        let tb = &parsed.tensors[b];
        ta.name
            .as_bytes()
            .cmp(tb.name.as_bytes())
            .then_with(|| ta.shape.cmp(&tb.shape))
            .then_with(|| ta.dtype.code().cmp(&tb.dtype.code()))
    });
    // Duplicate canonical triples would make the stream ambiguous.
    for pair in order.windows(2) {
        let a = &parsed.tensors[pair[0]];
        let b = &parsed.tensors[pair[1]];
        if a.name == b.name && a.shape == b.shape && a.dtype == b.dtype {
            return None;
        }
    }
    let mut canon_index = vec![0u32; parsed.tensors.len()];
    let mut out = Vec::with_capacity(parsed.literals.len() + 64 * parsed.tensors.len());
    out.extend_from_slice(
        &u32::try_from(order.len())
            .ok()
            .filter(|&n| usize::try_from(n).is_ok_and(|x| x <= MAX_TENSORS))?
            .to_le_bytes(),
    );
    for (ci, &ti) in order.iter().enumerate() {
        canon_index[ti] = u32::try_from(ci).ok()?;
        let t = &parsed.tensors[ti];
        let name = t.name.as_bytes();
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return None;
        }
        out.extend_from_slice(&u16::try_from(name.len()).ok()?.to_le_bytes());
        out.extend_from_slice(name);
        out.push(t.dtype.code());
        if t.shape.len() > MAX_RANK {
            return None;
        }
        out.push(u8::try_from(t.shape.len()).ok()?);
        for &d in &t.shape {
            out.extend_from_slice(&d.to_le_bytes());
        }
        let payload = t.payload(data);
        if payload.len() != checked_payload_len(&t.shape, t.dtype.elem_size())? {
            return None;
        }
        out.extend_from_slice(&u64::try_from(payload.len()).ok()?.to_le_bytes());
        out.extend_from_slice(payload);
    }
    let canonical_len = out.len();
    out.push(parsed.format);
    out.extend_from_slice(&u32::try_from(parsed.literals.len()).ok()?.to_le_bytes());
    out.extend_from_slice(&parsed.literals);
    out.extend_from_slice(&u32::try_from(parsed.segments.len()).ok()?.to_le_bytes());
    for seg in &parsed.segments {
        let len = u64::try_from(seg.len).ok()?;
        match seg.kind {
            SegmentKind::Literal { offset } => {
                out.push(0);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&u64::try_from(offset).ok()?.to_le_bytes());
            }
            SegmentKind::Tensor { index } => {
                out.push(1);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&canon_index[index].to_le_bytes());
                out.push(parsed.tensors[index].layout as u8);
            }
        }
    }
    Some((out, canonical_len))
}

/// The canonical tensor stream of a model container: the leading
/// section of the `MLF1` canonical payload (tensor count + sorted
/// tensor descriptors and payloads). Identical weights in different
/// containers yield byte-identical streams. `None` when `plaintext`
/// does not parse as a supported container.
#[must_use]
pub fn canonical_tensor_stream(plaintext: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_container(plaintext)?;
    let (mut payload, canonical_len) = build_payload(&parsed, plaintext)?;
    payload.truncate(canonical_len);
    Some(payload)
}

/// Check a canonical payload built from `plaintext`, returning a clone
/// of the canonical tensor stream when the container parses.
fn encode_container(
    plaintext: &[u8],
    tunables: &CodecTunables,
) -> Result<Option<Vec<u8>>, CoreError> {
    let Some(parsed) = parse_container(plaintext) else {
        return Ok(None);
    };
    let Some((payload, _)) = build_payload(&parsed, plaintext) else {
        return Ok(None);
    };
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| corrupt("ml-xform: payload exceeds u32"))?;
    let compressed = crate::codec::compress_with_tunables(CODEC_XZ, &payload, tunables)?;
    let plaintext_len =
        u32::try_from(plaintext.len()).map_err(|_| corrupt("ml-xform: input exceeds u32"))?;
    let mut out = Vec::with_capacity(HEADER_LEN + compressed.len());
    out.extend_from_slice(MAGIC);
    out.push(MODE_CANONICAL);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&compressed);
    Ok(Some(out))
}

fn encode_raw(plaintext: &[u8], tunables: &CodecTunables) -> Result<Vec<u8>, CoreError> {
    let plaintext_len =
        u32::try_from(plaintext.len()).map_err(|_| corrupt("ml-xform: input exceeds u32"))?;
    let compressed = crate::codec::compress_with_tunables(CODEC_XZ, plaintext, tunables)?;
    let mut out = Vec::with_capacity(HEADER_LEN + compressed.len());
    out.extend_from_slice(MAGIC);
    out.push(MODE_RAW);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&compressed);
    Ok(out)
}

fn encode_inner(plaintext: &[u8], tunables: &CodecTunables) -> Result<Vec<u8>, CoreError> {
    match encode_container(plaintext, tunables)? {
        Some(out) => Ok(out),
        None => encode_raw(plaintext, tunables),
    }
}

/// Bounded cursor over the decompressed canonical payload.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| corrupt("ml-xform: payload offset overflow"))?;
        let bytes = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| corrupt("ml-xform: truncated payload"))?;
        self.pos = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, CoreError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, CoreError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| corrupt("ml-xform: short u16"))?;
        Ok(u16::from_le_bytes(b))
    }

    fn u32(&mut self) -> Result<u32, CoreError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| corrupt("ml-xform: short u32"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, CoreError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| corrupt("ml-xform: short u64"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

struct DecTensor<'a> {
    dtype: DtypeCode,
    shape: Vec<u64>,
    payload: &'a [u8],
}

fn decode_payload(payload: &[u8], expected: usize) -> Result<Vec<u8>, CoreError> {
    let mut cur = Cursor::new(payload);
    let tensor_count = cur.u32()? as usize;
    if tensor_count > MAX_TENSORS || tensor_count > payload.len() / 8 + 1 {
        return Err(corrupt(format!(
            "ml-xform: tensor count {tensor_count} out of range"
        )));
    }
    let mut tensors: Vec<DecTensor<'_>> = Vec::with_capacity(tensor_count);
    for _ in 0..tensor_count {
        let name_len = cur.u16()? as usize;
        if name_len == 0 || name_len > MAX_NAME_LEN {
            return Err(corrupt(format!(
                "ml-xform: tensor name length {name_len} out of range"
            )));
        }
        // Name bytes are validated for UTF-8 but otherwise opaque.
        std::str::from_utf8(cur.take(name_len)?)
            .map_err(|_| corrupt("ml-xform: tensor name is not UTF-8"))?;
        let dtype = DtypeCode::from_code(cur.u8()?)
            .ok_or_else(|| corrupt("ml-xform: unknown dtype code"))?;
        let rank = cur.u8()? as usize;
        if rank > MAX_RANK {
            return Err(corrupt(format!("ml-xform: rank {rank} out of range")));
        }
        let mut shape = Vec::with_capacity(rank);
        for _ in 0..rank {
            shape.push(cur.u64()?);
        }
        let payload_len = cur.u64()?;
        let payload_len = usize::try_from(payload_len)
            .map_err(|_| corrupt("ml-xform: tensor payload length exceeds usize"))?;
        if checked_payload_len(&shape, dtype.elem_size()) != Some(payload_len) {
            return Err(corrupt("ml-xform: tensor shape/length mismatch"));
        }
        let data = cur.take(payload_len)?;
        tensors.push(DecTensor {
            dtype,
            shape,
            payload: data,
        });
    }
    let format = cur.u8()?;
    if !(FORMAT_SAFETENSORS..=FORMAT_HDF5).contains(&format) {
        return Err(corrupt(format!("ml-xform: unknown format id {format}")));
    }
    let literal_len = cur.u32()? as usize;
    let literals = cur.take(literal_len)?;
    let segment_count = cur.u32()? as usize;
    if segment_count > payload.len() / 9 + 1 {
        return Err(corrupt(format!(
            "ml-xform: segment count {segment_count} out of range"
        )));
    }
    let mut total: usize = 0;
    let mut parsed_segments: Vec<(u64, u64, u64, u64)> = Vec::with_capacity(segment_count);
    // (kind, len, arg0, arg1)
    for _ in 0..segment_count {
        let kind = cur.u8()?;
        let len = cur.u64()?;
        let len_us =
            usize::try_from(len).map_err(|_| corrupt("ml-xform: segment length exceeds usize"))?;
        let (arg0, arg1) = match kind {
            0 => (cur.u64()?, 0),
            1 => (u64::from(cur.u32()?), u64::from(cur.u8()?)),
            other => {
                return Err(corrupt(format!("ml-xform: unknown segment kind {other}")));
            }
        };
        total = total
            .checked_add(len_us)
            .ok_or_else(|| corrupt("ml-xform: total length overflow"))?;
        parsed_segments.push((u64::from(kind), len, arg0, arg1));
    }
    if total != expected {
        return Err(corrupt(format!(
            "ml-xform: segments cover {total} bytes, expected {expected}"
        )));
    }
    let mut out = Vec::with_capacity(expected);
    for (kind, len, arg0, arg1) in parsed_segments {
        let len_us = usize::try_from(len).map_err(|_| corrupt("ml-xform: segment length"))?;
        if kind == 0 {
            let offset = usize::try_from(arg0)
                .map_err(|_| corrupt("ml-xform: literal offset exceeds usize"))?;
            let end = offset
                .checked_add(len_us)
                .ok_or_else(|| corrupt("ml-xform: literal range overflow"))?;
            let slice = literals
                .get(offset..end)
                .ok_or_else(|| corrupt("ml-xform: literal range out of bounds"))?;
            out.extend_from_slice(slice);
        } else {
            let index = usize::try_from(arg0)
                .map_err(|_| corrupt("ml-xform: tensor index exceeds usize"))?;
            let tensor = tensors
                .get(index)
                .ok_or_else(|| corrupt(format!("ml-xform: tensor id {index} out of range")))?;
            if tensor.payload.len() != len_us {
                return Err(corrupt("ml-xform: tensor segment length mismatch"));
            }
            match arg1 {
                0 => out.extend_from_slice(tensor.payload),
                1 => {
                    let reversed =
                        reverse_axes(tensor.payload, &tensor.shape, tensor.dtype.elem_size())
                            .ok_or_else(|| corrupt("ml-xform: axis reversal overflow"))?;
                    if reversed.len() != len_us {
                        return Err(corrupt("ml-xform: reversed tensor length mismatch"));
                    }
                    out.extend_from_slice(&reversed);
                }
                other => {
                    return Err(corrupt(format!("ml-xform: unknown layout {other}")));
                }
            }
        }
        if out.len() > expected {
            return Err(corrupt("ml-xform: output exceeds plaintext_len"));
        }
    }
    if out.len() != expected {
        return Err(corrupt(format!(
            "ml-xform: decoded {} bytes, expected {expected}",
            out.len()
        )));
    }
    Ok(out)
}

fn decode_inner(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < HEADER_LEN || &compressed[..4] != MAGIC {
        return Err(corrupt("ml-xform: bad magic or truncated header"));
    }
    let mode = compressed[4];
    let plaintext_len =
        u32::from_le_bytes([compressed[5], compressed[6], compressed[7], compressed[8]]);
    let payload_len = u32::from_le_bytes([
        compressed[9],
        compressed[10],
        compressed[11],
        compressed[12],
    ]);
    if plaintext_len != expected_len {
        return Err(corrupt(format!(
            "ml-xform: container plaintext_len {plaintext_len} != expected {expected_len}"
        )));
    }
    let expected = usize::try_from(expected_len)
        .map_err(|_| corrupt("ml-xform: expected length exceeds usize"))?;
    let payload_len_us = usize::try_from(payload_len)
        .map_err(|_| corrupt("ml-xform: payload length exceeds usize"))?;
    match mode {
        MODE_RAW => {
            if payload_len != plaintext_len {
                return Err(corrupt("ml-xform: raw payload length != plaintext_len"));
            }
            let out = crate::codec::decompress(CODEC_XZ, &compressed[HEADER_LEN..], payload_len)?;
            if out.len() != expected {
                return Err(corrupt(format!(
                    "ml-xform: raw payload {} bytes != expected {expected}",
                    out.len()
                )));
            }
            Ok(out)
        }
        MODE_CANONICAL => {
            // The canonical payload is the plaintext's tensor bytes
            // plus a small reconstruction section; bound the declared
            // length before handing it to the decompressor.
            let sanity = expected
                .saturating_mul(2)
                .saturating_add(PAYLOAD_OVERHEAD_SLACK);
            if payload_len_us > sanity {
                return Err(corrupt(format!(
                    "ml-xform: payload_len {payload_len_us} out of range for expected {expected}"
                )));
            }
            let payload =
                crate::codec::decompress(CODEC_XZ, &compressed[HEADER_LEN..], payload_len)?;
            decode_payload(&payload, expected)
        }
        other => Err(corrupt(format!("ml-xform: unknown mode {other}"))),
    }
}

/// Codec `0x35` — ML model-container canonicalization transform over
/// the profile's xz stream.
pub struct MlXformCodec;

impl Codec for MlXformCodec {
    fn id(&self) -> u8 {
        super::CODEC_ML_XFORM
    }

    fn name(&self) -> &'static str {
        "ml-xform"
    }

    fn min_compress_size(&self) -> usize {
        256
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.compress_with_tunables(plaintext, &CodecTunables::default())
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        encode_inner(plaintext, tunables)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        decode_inner(compressed, expected_len)
    }
}

#[cfg(test)]
mod tests {
    use super::hdf5::test_support as h5t;
    use super::safetensors::test_support as stt;
    use super::torch_zip::test_support as txt;
    use super::*;
    use crate::codec::{compress_with_tunables, decompress, CODEC_ML_XFORM};

    fn sample_payload(seed: u8, shape: &[u64]) -> Vec<u8> {
        let n = checked_numel(shape).expect("numel") as usize * 4;
        let mut out = Vec::with_capacity(n);
        let mut state = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        for i in 0..n {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // Mix in a per-block pattern so the data compresses a little.
            out.push(((state as u8) & 0x3F) ^ (i as u8 & 0x0F));
        }
        out
    }

    /// Logical canonical tensors shared by the three formats.
    fn logical_tensors() -> Vec<(&'static str, Vec<u64>, Vec<u8>)> {
        vec![
            (
                "model.encoder.fc.weight",
                vec![3, 2],
                sample_payload(1, &[3, 2]),
            ),
            ("model.encoder.fc.bias", vec![3], sample_payload(2, &[3])),
            (
                "model.decoder.embed.weight",
                vec![4, 2],
                sample_payload(3, &[4, 2]),
            ),
            (
                "model.decoder.conv.weight",
                vec![2, 3, 4],
                sample_payload(4, &[2, 3, 4]),
            ),
            (
                "model.decoder.norm.weight",
                vec![2],
                sample_payload(5, &[2]),
            ),
        ]
    }

    fn build_safetensors() -> Vec<u8> {
        let logical = logical_tensors();
        let entries: Vec<(&str, &[u64], &[u8])> = logical
            .iter()
            .map(|(n, s, p)| (*n, s.as_slice(), p.as_slice()))
            .collect();
        stt::build(&entries)
    }

    fn build_torch() -> Vec<u8> {
        let logical = logical_tensors();
        let entries: Vec<(&str, &[u64], &[u8])> = logical
            .iter()
            .map(|(n, s, p)| (*n, s.as_slice(), p.as_slice()))
            .collect();
        txt::build_state_dict(&entries)
    }

    fn build_hdf5() -> Vec<u8> {
        let logical = logical_tensors();
        // Tensor 0 (fc.weight) is stored as a Keras kernel: reversed axes.
        // Tensor 2 (embed.weight) is stored as embeddings (direct).
        // Tensor 3 (conv.weight) is stored as a 3-D kernel: reversed axes.
        // Tensor 1/4 are biases/norms (direct).
        let fc_raw = reverse_axes(&logical[0].2, &logical[0].1, 4).expect("reverse fc");
        let fc_dims: Vec<u64> = logical[0].1.iter().rev().copied().collect();
        let conv_raw = reverse_axes(&logical[3].2, &logical[3].1, 4).expect("reverse conv");
        let conv_dims: Vec<u64> = logical[3].1.iter().rev().copied().collect();
        let tensors = [
            h5t::H5Tensor {
                path: "encoder/fc/kernel:0",
                dims: &fc_dims,
                payload: &fc_raw,
            },
            h5t::H5Tensor {
                path: "encoder/fc/bias:0",
                dims: &logical[1].1,
                payload: &logical[1].2,
            },
            h5t::H5Tensor {
                path: "decoder/embed/embeddings:0",
                dims: &logical[2].1,
                payload: &logical[2].2,
            },
            h5t::H5Tensor {
                path: "decoder/conv/kernel:0",
                dims: &conv_dims,
                payload: &conv_raw,
            },
            h5t::H5Tensor {
                path: "decoder/norm/gamma:0",
                dims: &logical[4].1,
                payload: &logical[4].2,
            },
        ];
        h5t::build(&tensors)
    }

    fn codec_round_trip(plain: &[u8]) -> Vec<u8> {
        let compressed = compress_with_tunables(CODEC_ML_XFORM, plain, &CodecTunables::default())
            .expect("compress");
        assert_eq!(&compressed[..4], MAGIC);
        decompress(CODEC_ML_XFORM, &compressed, plain.len() as u32).expect("decompress")
    }

    #[test]
    fn reverse_axes_is_an_involution() {
        for shape in [vec![1u64], vec![3, 2], vec![2, 3, 4], vec![2, 1, 3, 2]] {
            let n = checked_numel(&shape).expect("numel") as usize * 4;
            let src: Vec<u8> = (0..n).map(|i| (i * 37 % 251) as u8).collect();
            let once = reverse_axes(&src, &shape, 4).expect("reverse");
            assert_eq!(once.len(), src.len());
            let rev_shape: Vec<u64> = shape.iter().rev().copied().collect();
            let twice = reverse_axes(&once, &rev_shape, 4).expect("reverse back");
            assert_eq!(twice, src);
        }
    }

    #[test]
    fn safetensors_round_trips_through_the_codec() {
        let plain = build_safetensors();
        let compressed = compress_with_tunables(CODEC_ML_XFORM, &plain, &CodecTunables::default())
            .expect("compress");
        assert_eq!(&compressed[..4], MAGIC);
        assert_eq!(
            compressed[4], MODE_CANONICAL,
            "valid model must canonicalize"
        );
        let back = decompress(CODEC_ML_XFORM, &compressed, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);
    }

    #[test]
    fn torch_zip_round_trips_through_the_codec() {
        let plain = build_torch();
        let compressed = compress_with_tunables(CODEC_ML_XFORM, &plain, &CodecTunables::default())
            .expect("compress");
        assert_eq!(compressed[4], MODE_CANONICAL, "torch zip must canonicalize");
        let back = decompress(CODEC_ML_XFORM, &compressed, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);
    }

    #[test]
    fn hdf5_round_trips_through_the_codec() {
        let plain = build_hdf5();
        let compressed = compress_with_tunables(CODEC_ML_XFORM, &plain, &CodecTunables::default())
            .expect("compress");
        assert_eq!(compressed[4], MODE_CANONICAL, "hdf5 must canonicalize");
        let back = decompress(CODEC_ML_XFORM, &compressed, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);
    }

    #[test]
    fn canonical_stream_is_identical_across_containers() {
        let st = canonical_tensor_stream(&build_safetensors()).expect("safetensors stream");
        let tor = canonical_tensor_stream(&build_torch()).expect("torch stream");
        let h5 = canonical_tensor_stream(&build_hdf5()).expect("hdf5 stream");
        assert_eq!(st, tor, "safetensors and torch canonical streams match");
        assert_eq!(st, h5, "safetensors and hdf5 canonical streams match");
        // The stream starts with the sorted tensor table; the first
        // name is the lexicographically smallest ("model.decoder...").
        assert_eq!(&st[..4], &5u32.to_le_bytes());
    }

    #[test]
    fn canonical_stream_ignores_tensor_order_in_the_container() {
        let entries = [
            ("b.weight", &[2u64, 2][..], &sample_payload(9, &[2, 2])[..]),
            ("a.weight", &[2u64][..], &sample_payload(8, &[2])[..]),
            ("c.bias", &[2u64, 3][..], &sample_payload(7, &[2, 3])[..]),
        ];
        let forward = stt::build(&entries);
        let reversed_entries = [entries[2], entries[1], entries[0]];
        let reversed = stt::build(&reversed_entries);
        assert_ne!(forward, reversed);
        let a = canonical_tensor_stream(&forward).expect("a");
        let b = canonical_tensor_stream(&reversed).expect("b");
        assert_eq!(a, b);
    }

    #[test]
    fn recognize_identifies_each_container() {
        assert_eq!(recognize(&build_safetensors()), Some(FORMAT_SAFETENSORS));
        assert_eq!(recognize(&build_torch()), Some(FORMAT_PYTORCH));
        assert_eq!(recognize(&build_hdf5()), Some(FORMAT_HDF5));
        assert_eq!(recognize(b"not a model container"), None);
        assert_eq!(recognize(&[]), None);
    }

    #[test]
    fn malformed_inputs_fall_back_to_opaque_bytes() {
        let mut cases: Vec<Vec<u8>> = Vec::new();
        cases.push(Vec::new());
        cases.push(b"hello world".to_vec());
        // Truncated safetensors headers.
        let st = build_safetensors();
        for cut in [1, 4, 8, 12, st.len() / 2] {
            cases.push(st[..st.len().min(cut)].to_vec());
        }
        // Bad safetensors JSON and overlapping data offsets.
        let mut bad_header = Vec::new();
        bad_header.extend_from_slice(&30u64.to_le_bytes());
        bad_header.extend_from_slice(b"{\"a\":{\"dtype\":\"F32\",\"shap");
        cases.push(bad_header);
        let overlap = b"{\"a\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4]},\
                        \"b\":{\"dtype\":\"F32\",\"shape\":[1],\"data_offsets\":[0,4]}}";
        let mut overlapping = Vec::new();
        overlapping.extend_from_slice(&(overlap.len() as u64).to_le_bytes());
        overlapping.extend_from_slice(overlap);
        overlapping.extend_from_slice(&[0u8; 8]);
        cases.push(overlapping);
        // Truncated torch zip and bad pickle.
        let tor = build_torch();
        cases.push(tor[..tor.len() / 2].to_vec());
        cases.push(b"PK\x03\x04garbage".to_vec());
        // Truncated and corrupted hdf5.
        let h5 = build_hdf5();
        cases.push(h5[..h5.len() / 2].to_vec());
        let mut bad_h5 = h5.clone();
        bad_h5[8] = 9; // unknown superblock version
        cases.push(bad_h5);
        let mut bad_h5_root = h5.clone();
        bad_h5_root[64..72].copy_from_slice(&u64::MAX.to_le_bytes());
        cases.push(bad_h5_root);

        for case in cases {
            let compressed =
                compress_with_tunables(CODEC_ML_XFORM, &case, &CodecTunables::default())
                    .expect("compress never fails on input");
            assert_eq!(&compressed[..4], MAGIC);
            let back = decompress(CODEC_ML_XFORM, &compressed, case.len() as u32).expect("decode");
            assert_eq!(back, case, "malformed input round-trips verbatim");
        }
    }

    #[test]
    fn unsupported_dtype_falls_back_to_raw() {
        // A valid safetensors header naming an unsupported dtype.
        let header = b"{\"a\":{\"dtype\":\"F8_E4M3\",\"shape\":[4],\"data_offsets\":[0,4]}}";
        let mut plain = Vec::new();
        plain.extend_from_slice(&(header.len() as u64).to_le_bytes());
        plain.extend_from_slice(header);
        plain.extend_from_slice(&[1, 2, 3, 4]);
        let compressed = compress_with_tunables(CODEC_ML_XFORM, &plain, &CodecTunables::default())
            .expect("compress");
        assert_eq!(compressed[4], MODE_RAW);
        assert_eq!(
            decompress(CODEC_ML_XFORM, &compressed, plain.len() as u32).expect("decode"),
            plain
        );
    }

    #[test]
    fn mutation_fuzz_round_trips_without_panics() {
        let bases = [build_safetensors(), build_torch(), build_hdf5()];
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for base in &bases {
            for round in 0..120u32 {
                let mut m = base.clone();
                let mutations = 1 + (next() % 4) as usize;
                for _ in 0..mutations {
                    let idx = (next() as usize) % m.len();
                    let kind = next() % 4;
                    match kind {
                        0 => m[idx] ^= 0x01 << (next() % 8),
                        1 => m[idx] = next() as u8,
                        2 => m[idx] = 0xFF,
                        _ => m[idx] = 0,
                    }
                }
                if round % 17 == 0 {
                    let cut = 1 + (next() as usize) % m.len();
                    m.truncate(cut);
                }
                let compressed =
                    compress_with_tunables(CODEC_ML_XFORM, &m, &CodecTunables::default())
                        .expect("compress must not fail");
                assert_eq!(&compressed[..4], MAGIC);
                let back = decompress(CODEC_ML_XFORM, &compressed, m.len() as u32)
                    .expect("decode must round-trip mutated input");
                assert_eq!(back, m, "mutation round {round}");
            }
        }
    }

    #[test]
    fn decode_rejects_truncated_and_malformed_containers() {
        let plain = build_safetensors();
        let compressed = compress_with_tunables(CODEC_ML_XFORM, &plain, &CodecTunables::default())
            .expect("compress");
        // Truncated compressed stream.
        assert!(decode_inner(&compressed[..compressed.len() - 5], plain.len() as u32).is_err());
        // Wrong expected length.
        assert!(decode_inner(&compressed, plain.len() as u32 + 1).is_err());
        // Bad magic.
        let mut bad = compressed.clone();
        bad[0] = b'Y';
        assert!(decode_inner(&bad, plain.len() as u32).is_err());
        // Unknown mode.
        let mut bad_mode = compressed.clone();
        bad_mode[4] = 9;
        assert!(decode_inner(&bad_mode, plain.len() as u32).is_err());
        // Sanity bound: payload_len far larger than plaintext.
        let mut bad_len = compressed.clone();
        bad_len[9..13].copy_from_slice(&(plain.len() as u32 + 128 * 1024 * 1024).to_le_bytes());
        assert!(decode_inner(&bad_len, plain.len() as u32).is_err());

        // Craft a valid container whose canonical payload is malformed:
        // an absurd tensor count.
        let bad_payload = vec![0xFFu8; 32];
        let xz = crate::codec::compress_with_tunables(
            crate::codec::CODEC_XZ,
            &bad_payload,
            &CodecTunables::default(),
        )
        .expect("xz");
        let mut crafted = Vec::new();
        crafted.extend_from_slice(MAGIC);
        crafted.push(MODE_CANONICAL);
        crafted.extend_from_slice(&4u32.to_le_bytes());
        crafted.extend_from_slice(&(bad_payload.len() as u32).to_le_bytes());
        crafted.extend_from_slice(&xz);
        assert!(decode_inner(&crafted, 4).is_err());
    }

    #[test]
    fn codec_is_registered_with_name_and_id() {
        assert_eq!(CODEC_ML_XFORM, 0x35);
        assert_eq!(crate::codec::codec_name(CODEC_ML_XFORM), Some("ml-xform"));
    }
}
