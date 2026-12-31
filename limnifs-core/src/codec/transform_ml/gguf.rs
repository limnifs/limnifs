//! GGUF container parser for the tensor-level ML path (#656).
//!
//! GGUF (llama.cpp's model format) is a flat binary container: a
//! header, a key/value metadata table, one tensor-info record per
//! tensor (name, dimensions, GGML element type, data offset), and a
//! contiguous data section holding the raw (frequently block-quantised)
//! tensor payloads. Tensor offsets are relative to the start of the
//! data section, which is aligned to 32 bytes by default
//! (`general.alignment` overrides it).
//!
//! This parser extracts only the tensor descriptors and the file-order
//! layout (`FileSegments`); payloads stay in the input buffer (zero
//! copy). It is part of the opt-in tensor-level path: it is NOT wired
//! into `ml-xform`'s `recognize`/`parse_container`, so default writer
//! output is unchanged.
//!
//! Versions 2 and 3 share the layout parsed here. The input is treated
//! as untrusted: every read is bounds-checked, counts are bounded by
//! the remaining input length (and by `MAX_TENSORS`), nested arrays are
//! depth-bounded, and any anomaly makes the parser return `None`
//! (the writer falls back to its normal chunking path).

use super::tensor::{
    ggml_block_layout, FileSegments, SegmentSpan, TensorDesc, TensorType, FORMAT_GGUF,
};
use super::{checked_numel, DtypeCode, Layout, MAX_NAME_LEN, MAX_RANK, MAX_TENSORS};

const MAGIC: &[u8; 4] = b"GGUF";
const DEFAULT_ALIGNMENT: u64 = 32;
const MAX_ALIGNMENT: u64 = 1 << 20;
const MAX_ARRAY_DEPTH: usize = 8;

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let bytes = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self.take(4)?.try_into().ok()?;
        Some(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Option<u64> {
        let b: [u8; 8] = self.take(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(b))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u64()?).ok()?;
        self.take(len)
    }

    fn skip_value(&mut self, value_type: u32, depth: usize) -> Option<()> {
        match value_type {
            0 | 1 | 7 => {
                self.take(1)?;
            }
            2 | 3 => {
                self.take(2)?;
            }
            4 | 5 | 6 => {
                self.take(4)?;
            }
            10 | 11 | 12 => {
                self.take(8)?;
            }
            8 => {
                let _ = self.string()?;
            }
            9 => {
                if depth >= MAX_ARRAY_DEPTH {
                    return None;
                }
                let elem_type = self.u32()?;
                let count = self.u64()?;
                // Each element occupies at least one byte; bound the
                // count before looping.
                let count_us = usize::try_from(count).ok()?;
                if count_us > self.remaining() {
                    return None;
                }
                for _ in 0..count_us {
                    self.skip_value(elem_type, depth + 1)?;
                }
            }
            _ => return None,
        }
        Some(())
    }
}

/// Split a validated GGUF header + tensor-info table from the tensor
/// data section. Returns the file-order segments and tensor
/// descriptors.
///
/// `None` on any unsupported version, unknown element type (one
/// without a known block layout), truncation, overlapping tensor
/// extents, or an unaligned/out-of-range data section.
pub(super) fn parse(data: &[u8]) -> Option<FileSegments> {
    if data.get(..4) != Some(MAGIC.as_slice()) {
        return None;
    }
    let mut cur = Cursor::new(data);
    cur.take(4)?;
    let version = cur.u32()?;
    if version != 2 && version != 3 {
        return None;
    }
    let tensor_count = cur.u64()?;
    let kv_count = cur.u64()?;
    let tensor_count_us = usize::try_from(tensor_count).ok()?;
    if tensor_count_us == 0 || tensor_count_us > MAX_TENSORS {
        return None;
    }
    let kv_count_us = usize::try_from(kv_count).ok()?;
    if kv_count_us > cur.remaining() {
        return None;
    }
    let mut alignment = DEFAULT_ALIGNMENT;
    for _ in 0..kv_count_us {
        let key = cur.string()?;
        let value_type = cur.u32()?;
        if key == b"general.alignment" && value_type == 4 {
            let a = u64::from(cur.u32()?);
            if a == 0 || a > MAX_ALIGNMENT || !a.is_power_of_two() {
                return None;
            }
            alignment = a;
            continue;
        }
        cur.skip_value(value_type, 0)?;
    }
    let mut infos: Vec<(String, Vec<u64>, u32, u64)> = Vec::with_capacity(tensor_count_us);
    for _ in 0..tensor_count_us {
        let name_bytes = cur.string()?;
        if name_bytes.is_empty() || name_bytes.len() > MAX_NAME_LEN {
            return None;
        }
        let name = std::str::from_utf8(name_bytes).ok()?;
        let n_dims = cur.u32()?;
        let n_dims_us = usize::try_from(n_dims).ok()?;
        if n_dims_us == 0 || n_dims_us > MAX_RANK {
            return None;
        }
        let mut dims = Vec::with_capacity(n_dims_us);
        for _ in 0..n_dims_us {
            dims.push(cur.u64()?);
        }
        let ggml_type = cur.u32()?;
        let offset = cur.u64()?;
        infos.push((name.to_owned(), dims, ggml_type, offset));
    }
    // The data section begins at the next alignment boundary after
    // the tensor-info table.
    let header_end = cur.pos;
    let alignment_us = usize::try_from(alignment).ok()?;
    let data_start = align_up(header_end, alignment_us)?;
    if data_start > data.len() {
        return None;
    }

    // Resolve each tensor's byte length and validate extents.
    let mut tensors: Vec<TensorDesc> = Vec::with_capacity(infos.len());
    let mut spans: Vec<(usize, usize, usize)> = Vec::with_capacity(infos.len());
    for (name, dims, ggml_type, offset) in infos {
        let block = ggml_block_layout(ggml_type)?;
        // Plain element types normalise to the standard dtype (the
        // stored bytes are identical little-endian values), so GGUF
        // F16/F32/BF16 tensors match their safetensors siblings by
        // type and can serve as delta bases for quantised tensors.
        let dtype = match ggml_plain_dtype(ggml_type) {
            Some(d) => TensorType::from_dtype_code(d),
            None => TensorType::Ggml(ggml_type),
        };
        // GGUF dims are fastest-varying-first; the canonical shape is
        // the reversed (row-major, PyTorch/safetensors) order.
        let shape: Vec<u64> = dims.iter().rev().copied().collect();
        let numel = checked_numel(&shape)?;
        if numel % block.elems != 0 {
            return None;
        }
        let blocks = numel / block.elems;
        let byte_len_u64 = blocks.checked_mul(block.bytes)?;
        let byte_len = usize::try_from(byte_len_u64).ok()?;
        let offset_us = usize::try_from(offset).ok()?;
        let start = data_start.checked_add(offset_us)?;
        let end = start.checked_add(byte_len)?;
        if end > data.len() {
            return None;
        }
        let index = tensors.len();
        tensors.push(TensorDesc {
            name,
            dtype,
            shape,
            layout: Layout::Direct,
            extent: (start, end),
        });
        if byte_len > 0 {
            spans.push((start, end, index));
        }
    }
    // Plan file-order segments: header/info bytes and inter-tensor
    // padding are literal segments; tensors are emitted in extent
    // order. Overlapping or unaligned extents reject the container.
    spans.sort_unstable_by_key(|&(start, end, _)| (start, end));
    let mut segments: Vec<SegmentSpan> = Vec::with_capacity(spans.len() * 2 + 1);
    let mut pos = 0usize;
    for (start, end, index) in spans {
        if start < pos {
            return None;
        }
        if start > pos {
            segments.push(SegmentSpan::Literal {
                start: pos,
                end: start,
            });
        }
        segments.push(SegmentSpan::Tensor { index });
        pos = end;
    }
    if pos < data.len() {
        segments.push(SegmentSpan::Literal {
            start: pos,
            end: data.len(),
        });
    }
    Some(FileSegments {
        format: FORMAT_GGUF,
        tensors,
        segments,
    })
}

fn align_up(value: usize, alignment: usize) -> Option<usize> {
    let rem = value % alignment;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - rem)
    }
}

/// Map a GGML type id to the canonical standard dtype when it is a
/// plain (unquantised) element type (F32/F16/BF16/F64/I8/I16/I32/I64);
/// `None` for block-quantised types.
pub(super) fn ggml_plain_dtype(ggml_type: u32) -> Option<DtypeCode> {
    Some(match ggml_type {
        0 => DtypeCode::F32,
        1 => DtypeCode::F16,
        24 => DtypeCode::I8,
        25 => DtypeCode::I16,
        26 => DtypeCode::I32,
        27 => DtypeCode::I64,
        28 => DtypeCode::F64,
        30 => DtypeCode::Bf16,
        _ => return None,
    })
}

#[cfg(test)]
pub(super) mod test_support {
    /// Build a minimal GGUF v3 file from `(name, dims, ggml_type,
    /// payload)` entries in file order. `dims` are the canonical
    /// (row-major) dims; they are reversed into GGUF's fastest-varying
    /// -first order on the wire. Payloads are aligned to 32 bytes.
    pub(crate) fn build(entries: &[(&str, &[u64], u32, &[u8])]) -> Vec<u8> {
        let align = |v: usize| v.div_ceil(32) * 32;
        let mut data = Vec::new();
        let mut offsets = Vec::with_capacity(entries.len());
        for (_, _, _, payload) in entries {
            let pad = align(data.len()) - data.len();
            data.extend(std::iter::repeat_n(0u8, pad));
            offsets.push(data.len() as u64);
            data.extend_from_slice(payload);
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"GGUF");
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes()); // one KV: general.alignment
        let key = b"general.alignment";
        out.extend_from_slice(&(key.len() as u64).to_le_bytes());
        out.extend_from_slice(key);
        out.extend_from_slice(&4u32.to_le_bytes()); // UINT32
        out.extend_from_slice(&32u32.to_le_bytes()); // alignment 32
        for ((name, dims, ggml_type, _), offset) in entries.iter().zip(&offsets) {
            out.extend_from_slice(&(name.len() as u64).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&(dims.len() as u32).to_le_bytes());
            for d in dims.iter().rev() {
                out.extend_from_slice(&d.to_le_bytes());
            }
            out.extend_from_slice(&ggml_type.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
        }
        let data_start = align(out.len());
        out.resize(data_start, 0);
        out.extend_from_slice(&data);
        out
    }
}
