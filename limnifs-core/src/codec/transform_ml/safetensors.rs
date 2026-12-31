//! safetensors container parser for `ml-xform` (#560).
//!
//! Layout: 8-byte little-endian header length, a JSON header object
//! mapping each tensor name to `{"dtype": "...", "shape": [...],
//! "data_offsets": [begin, end]}` (plus an optional `__metadata__`
//! object), then the contiguous data section at offset
//! `8 + header_len`. Tensor names are already the canonical dotted
//! model names, and the data section is row-major little-endian, so
//! the parsed tensors need no layout normalization.

use super::{
    checked_payload_len, plan_from_extents, DtypeCode, Layout, ParsedContainer, ParsedTensor,
    TensorPayload, FORMAT_SAFETENSORS, MAX_NAME_LEN, MAX_RANK, MAX_TENSORS,
};
use serde_json::Value;

/// Header length cap (bounded by the input length as well).
const MAX_HEADER_LEN: u64 = 64 * 1024 * 1024;

struct TensorInfo {
    name: String,
    dtype: DtypeCode,
    shape: Vec<u64>,
    begin: u64,
    end: u64,
}

fn dtype_from_str(s: &str) -> Option<DtypeCode> {
    Some(match s {
        "F32" => DtypeCode::F32,
        "F16" => DtypeCode::F16,
        "BF16" => DtypeCode::Bf16,
        "F64" => DtypeCode::F64,
        "I64" => DtypeCode::I64,
        "I32" => DtypeCode::I32,
        "I16" => DtypeCode::I16,
        "I8" => DtypeCode::I8,
        "U8" => DtypeCode::U8,
        "U16" => DtypeCode::U16,
        "U32" => DtypeCode::U32,
        "U64" => DtypeCode::U64,
        "BOOL" => DtypeCode::Bool,
        _ => return None,
    })
}

/// Parse the 8-byte header length and JSON header. Returns the data
/// section's start offset and one info entry per tensor.
fn parse_header(data: &[u8]) -> Option<(usize, Vec<TensorInfo>)> {
    if data.len() < 8 {
        return None;
    }
    let header_len = u64::from_le_bytes(data[..8].try_into().ok()?);
    if header_len < 2 || header_len > MAX_HEADER_LEN {
        return None;
    }
    // The JSON header is an object: the first byte after the length
    // must be `{`. Cheap reject for arbitrary binary before the JSON
    // parse (the categorizer sniffs every file in a tree).
    if data.get(8) != Some(&b'{') {
        return None;
    }
    let header_len_us = usize::try_from(header_len).ok()?;
    let data_start = 8usize.checked_add(header_len_us)?;
    if data_start > data.len() {
        return None;
    }
    let header: Value = serde_json::from_slice(&data[8..data_start]).ok()?;
    let obj = header.as_object()?;
    let mut tensors = Vec::new();
    for (name, entry) in obj {
        if name == "__metadata__" {
            continue;
        }
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return None;
        }
        let entry = entry.as_object()?;
        let dtype = dtype_from_str(entry.get("dtype")?.as_str()?)?;
        let shape_val = entry.get("shape")?.as_array()?;
        if shape_val.len() > MAX_RANK {
            return None;
        }
        let mut shape = Vec::with_capacity(shape_val.len());
        for dim in shape_val {
            shape.push(dim.as_u64()?);
        }
        let offsets = entry.get("data_offsets")?.as_array()?;
        if offsets.len() != 2 {
            return None;
        }
        let begin = offsets[0].as_u64()?;
        let end = offsets[1].as_u64()?;
        if begin > end {
            return None;
        }
        let len = usize::try_from(end - begin).ok()?;
        if checked_payload_len(&shape, dtype.elem_size())? != len {
            return None;
        }
        if tensors.len() >= MAX_TENSORS {
            return None;
        }
        tensors.push(TensorInfo {
            name: name.clone(),
            dtype,
            shape,
            begin,
            end,
        });
    }
    if tensors.is_empty() {
        return None;
    }
    Some((data_start, tensors))
}

/// Cheap detection: the header parses, has at least one tensor, and its
/// data offsets lie inside the buffer.
pub(super) fn sniff(data: &[u8]) -> bool {
    let Some((data_start, tensors)) = parse_header(data) else {
        return false;
    };
    let data_len = data.len() - data_start;
    tensors.iter().all(|t| {
        t.end <= data_len as u64
            && usize::try_from(t.end)
                .ok()
                .and_then(|end| data_start.checked_add(end))
                .is_some_and(|end| end <= data.len())
    })
}

pub(super) fn parse(data: &[u8]) -> Option<ParsedContainer> {
    let (data_start, infos) = parse_header(data)?;
    let data_len = data.len() - data_start;
    let mut tensors = Vec::with_capacity(infos.len());
    for info in infos {
        if info.end > data_len as u64 {
            return None;
        }
        let start = data_start.checked_add(usize::try_from(info.begin).ok()?)?;
        let end = data_start.checked_add(usize::try_from(info.end).ok()?)?;
        if data.get(start..end).is_none() {
            return None;
        }
        tensors.push(ParsedTensor {
            name: info.name,
            dtype: info.dtype,
            shape: info.shape,
            payload: TensorPayload::Extent,
            layout: Layout::Direct,
            extent: (start, end),
        });
    }
    plan_from_extents(FORMAT_SAFETENSORS, tensors, data)
}

#[cfg(test)]
pub(super) mod test_support {
    /// Build a minimal safetensors file from `(name, shape, payload)`
    /// entries. All entries are F32. Entries may be given in any order.
    pub(crate) fn build(entries: &[(&str, &[u64], &[u8])]) -> Vec<u8> {
        let mut header = String::from("{");
        let mut offset = 0usize;
        for (i, (name, shape, payload)) in entries.iter().enumerate() {
            if i > 0 {
                header.push(',');
            }
            let dims = shape
                .iter()
                .map(|d| d.to_string())
                .collect::<Vec<_>>()
                .join(",");
            header.push_str(&format!(
                "\"{name}\":{{\"dtype\":\"F32\",\"shape\":[{dims}],\"data_offsets\":[{offset},{}]}}",
                offset + payload.len()
            ));
            offset += payload.len();
        }
        header.push('}');
        let mut out = Vec::new();
        out.extend_from_slice(&(header.len() as u64).to_le_bytes());
        out.extend_from_slice(header.as_bytes());
        for (_, _, payload) in entries {
            out.extend_from_slice(payload);
        }
        out
    }
}
