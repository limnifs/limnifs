//! HDF5 container parser for `ml-xform` (#560).
//!
//! Reads the subset of the HDF5 file format TensorFlow checkpoints
//! (`tf_model.h5`) use: superblock version 0/1 (8-byte offsets and
//! lengths, base address 0), version-1 object headers with
//! continuation messages, old-style groups (version-1 group B-tree →
//! symbol table nodes → local heap names) and datasets with contiguous
//! or compact storage and floating-point / fixed-point datatypes.
//!
//! Dataset paths are normalized into canonical model names and the
//! TensorFlow `kernel` axis convention is reversed into the
//! `PyTorch`/`safetensors` row-major layout:
//!
//! - a path of the shape `/model/<hub-name>/model/<rest>/<leaf>:0`
//!   becomes `model.<rest>.<mapped leaf>`;
//! - leaves map `kernel` → `weight`, `gamma` → `weight`, `embeddings`
//!   → `weight`, `beta` → `bias` (other leaves keep their name);
//! - `kernel` datasets are stored with reversed axis order (Keras
//!   `Dense`/`Conv` kernels) and are canonicalized by reversing them
//!   back to row-major; decode reverses again.
//!
//! Datasets that are chunked, big-endian, or use a datatype we do not
//! canonicalize are simply left as literal bytes (the file still
//! round-trips exactly); a file with no canonicalizable dataset falls
//! back to opaque bytes.

use std::collections::HashSet;

use super::{
    checked_payload_len, plan_from_extents, reverse_axes, DtypeCode, Layout, ParsedContainer,
    ParsedTensor, TensorPayload, FORMAT_HDF5, MAX_NAME_LEN, MAX_RANK, MAX_TENSORS,
};

const SIG: &[u8; 8] = b"\x89HDF\r\n\x1a\n";
/// Undefined address sentinel in HDF5.
const UNDEFINED: u64 = u64::MAX;
const MAX_OH_MESSAGES: usize = 4096;
const MAX_OH_REGIONS: usize = 64;
const MAX_GROUPS: usize = 1 << 20;
const MAX_BTREE_NODES: usize = 1 << 20;
const MAX_DEPTH: usize = 64;
const MAX_NAME_BYTES: usize = 4096;

fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Superblock fields needed to reach the root group.
struct Superblock {
    root_oh: u64,
}

fn parse_superblock(data: &[u8]) -> Option<Superblock> {
    if !data.starts_with(SIG) || data.len() < 96 {
        return None;
    }
    let version = data[8];
    // Only superblock v0/v1 (old-style object headers and groups).
    if version > 1 {
        return None;
    }
    if data[13] != 8 || data[14] != 8 {
        return None;
    }
    let base = if version == 0 {
        le64(data, 24)?
    } else {
        le64(data, 28)?
    };
    if base != 0 {
        return None;
    }
    let root_entry = if version == 0 { 56 } else { 60 };
    let root_oh = le64(data, root_entry + 8)?;
    let root_oh = usize::try_from(root_oh).ok()?;
    if root_oh.checked_add(16)? > data.len() {
        return None;
    }
    Some(Superblock {
        root_oh: root_oh as u64,
    })
}

/// Cheap detection: HDF5 magic, a supported superblock version, and a
/// root object header address inside the buffer.
pub(super) fn sniff(data: &[u8]) -> bool {
    parse_superblock(data).is_some()
}

struct Message<'a> {
    mtype: u16,
    payload: &'a [u8],
    /// File offset of `payload`'s first byte.
    data_offset: usize,
}

fn slice_at(data: &[u8], addr: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(addr).ok()?;
    let len = usize::try_from(len).ok()?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

/// Read every message of a version-1 object header, following
/// continuation messages (bounded, cycle-checked).
fn oh_messages<'a>(data: &'a [u8], addr: u64) -> Option<Vec<Message<'a>>> {
    let head = slice_at(data, addr, 16)?;
    if head[0] != 1 {
        return None;
    }
    let oh_size = le32(head, 8)? as u64;
    let mut regions: Vec<(u64, u64)> = vec![(addr.checked_add(16)?, oh_size)];
    let mut seen: HashSet<u64> = HashSet::new();
    let mut messages: Vec<Message<'a>> = Vec::new();
    let mut ri = 0usize;
    while ri < regions.len() {
        if ri > MAX_OH_REGIONS {
            return None;
        }
        let (region_addr, region_len) = regions[ri];
        ri += 1;
        if !seen.insert(region_addr) {
            return None;
        }
        let region = slice_at(data, region_addr, region_len)?;
        let mut p = 0usize;
        while p + 8 <= region.len() {
            let mtype = le16(region, p)?;
            let msize = usize::from(le16(region, p + 2)?);
            let payload_start = p + 8;
            let payload_end = payload_start.checked_add(msize)?;
            let payload = region.get(payload_start..payload_end)?;
            if messages.len() >= MAX_OH_MESSAGES {
                return None;
            }
            messages.push(Message {
                mtype,
                payload,
                data_offset: usize::try_from(region_addr)
                    .ok()?
                    .checked_add(payload_start)?,
            });
            if mtype == 0x10 && msize >= 16 {
                let cont_addr = le64(payload, 0)?;
                let cont_len = le64(payload, 8)?;
                regions.push((cont_addr, cont_len));
            }
            // Message bodies are padded to an 8-byte boundary.
            let padded = (msize + 7) & !7;
            p = payload_start.checked_add(padded)?;
        }
    }
    Some(messages)
}

/// Read a NUL-terminated name from a local heap.
fn heap_name(data: &[u8], heap_addr: u64, off: u64) -> Option<String> {
    let h = slice_at(data, heap_addr, 32)?;
    if &h[..4] != b"HEAP" {
        return None;
    }
    let seg_size = le64(h, 8)?;
    let seg_addr = le64(h, 24)?;
    if off >= seg_size {
        return None;
    }
    let start = seg_addr.checked_add(off)?;
    let span = seg_size.checked_sub(off)?.min(MAX_NAME_BYTES as u64 + 1);
    let region = slice_at(data, start, span)?;
    let nul = region.iter().position(|&b| b == 0)?;
    if nul == 0 || nul > MAX_NAME_BYTES {
        return None;
    }
    std::str::from_utf8(&region[..nul]).ok().map(str::to_owned)
}

/// One symbol-table entry: `(name, object header address)`.
fn group_children(data: &[u8], oh_addr: u64) -> Option<Vec<(String, u64)>> {
    let messages = oh_messages(data, oh_addr)?;
    let st = messages.iter().find(|m| m.mtype == 0x11)?;
    if st.payload.len() < 16 {
        return None;
    }
    let btree_addr = le64(st.payload, 0)?;
    let heap_addr = le64(st.payload, 8)?;
    let mut out = Vec::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut stack: Vec<u64> = vec![btree_addr];
    let mut nodes = 0usize;
    while let Some(node_addr) = stack.pop() {
        if nodes >= MAX_BTREE_NODES {
            return None;
        }
        nodes += 1;
        if !visited.insert(node_addr) {
            return None;
        }
        let node = slice_at(data, node_addr, 24)?;
        if &node[..4] != b"TREE" || node[4] != 0 {
            return None;
        }
        let level = node[5];
        let n = usize::from(le16(node, 6)?);
        let entries_len = n.checked_mul(16)?;
        let entries = slice_at(
            data,
            node_addr.checked_add(24)?,
            u64::try_from(entries_len).ok()?,
        )?;
        let mut children = Vec::with_capacity(n);
        for i in 0..n {
            let key = le64(entries, i * 16)?;
            let child = le64(entries, i * 16 + 8)?;
            children.push((key, child));
        }
        let _final_key = slice_at(
            data,
            node_addr.checked_add(24 + u64::try_from(entries_len).ok()?)?,
            8,
        )?;
        if level == 0 {
            for (heap_off, snod_addr) in children {
                let snod = slice_at(data, snod_addr, 8)?;
                if &snod[..4] != b"SNOD" {
                    return None;
                }
                let count = usize::from(le16(snod, 6)?);
                let _ = heap_off;
                for k in 0..count {
                    let entry_addr = snod_addr
                        .checked_add(8)?
                        .checked_add(u64::try_from(k.checked_mul(40)?).ok()?)?;
                    let entry = slice_at(data, entry_addr, 40)?;
                    let name_off = le64(entry, 0)?;
                    let oh = le64(entry, 8)?;
                    let name = heap_name(data, heap_addr, name_off)?;
                    if out.len() >= MAX_GROUPS {
                        return None;
                    }
                    out.push((name, oh));
                }
            }
        } else {
            for (_key, child) in children {
                stack.push(child);
            }
        }
    }
    Some(out)
}

/// Canonical dtype from an HDF5 datatype message.
fn dataset_dtype(payload: &[u8]) -> Option<DtypeCode> {
    if payload.len() < 8 {
        return None;
    }
    let class = payload[0] & 0x0F;
    let bitfield = payload[1];
    let big_endian = bitfield & 0x01 != 0;
    if big_endian {
        return None;
    }
    let size = le32(payload, 4)?;
    match class {
        // Floating point.
        1 => match size {
            2 => Some(DtypeCode::F16),
            4 => Some(DtypeCode::F32),
            8 => Some(DtypeCode::F64),
            _ => None,
        },
        // Fixed point.
        0 => {
            let signed = bitfield & 0x08 != 0;
            match (size, signed) {
                (1, true) => Some(DtypeCode::I8),
                (1, false) => Some(DtypeCode::U8),
                (2, true) => Some(DtypeCode::I16),
                (2, false) => Some(DtypeCode::U16),
                (4, true) => Some(DtypeCode::I32),
                (4, false) => Some(DtypeCode::U32),
                (8, true) => Some(DtypeCode::I64),
                (8, false) => Some(DtypeCode::U64),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Dataspace dims from an HDF5 dataspace message.
fn dataset_shape(payload: &[u8]) -> Option<Vec<u64>> {
    if payload.len() < 4 {
        return None;
    }
    let version = payload[0];
    let rank = usize::from(payload[1]);
    if rank > MAX_RANK {
        return None;
    }
    let dims_start: usize = match version {
        1 => 8,
        2 => 4,
        _ => return None,
    };
    let dims_end = dims_start.checked_add(rank.checked_mul(8)?)?;
    if dims_end > payload.len() {
        return None;
    }
    let mut dims = Vec::with_capacity(rank);
    for i in 0..rank {
        dims.push(le64(payload, dims_start + i * 8)?);
    }
    Some(dims)
}

struct LayoutInfo {
    /// File extent of the stored bytes (for compact layouts, inside the
    /// object header message).
    extent: Option<(usize, usize)>,
}

/// Data layout message for contiguous (class 1) or compact (class 0)
/// storage. Chunked layouts return `None`.
fn dataset_layout(msg: &Message<'_>, byte_len: usize) -> Option<LayoutInfo> {
    let p = msg.payload;
    if p.len() < 2 || p[0] != 3 {
        return None;
    }
    match p[1] {
        // Compact: u16 size + inline bytes.
        0 => {
            let size = usize::from(le16(p, 2)?);
            let bytes = p.get(4..4 + size)?;
            if bytes.len() != byte_len {
                return None;
            }
            let start = msg.data_offset.checked_add(4)?;
            Some(LayoutInfo {
                extent: Some((start, start.checked_add(size)?)),
            })
        }
        // Contiguous: address + size.
        1 => {
            if p.len() < 18 {
                return None;
            }
            let addr = le64(p, 2)?;
            let size = le64(p, 10)?;
            if size != u64::try_from(byte_len).ok()? {
                return None;
            }
            if addr == UNDEFINED {
                return if size == 0 {
                    Some(LayoutInfo {
                        extent: Some((0, 0)),
                    })
                } else {
                    None
                };
            }
            let start = usize::try_from(addr).ok()?;
            let end = start.checked_add(byte_len)?;
            Some(LayoutInfo {
                extent: Some((start, end)),
            })
        }
        _ => None,
    }
}

/// Normalize an HDF5 dataset path into `(canonical name, kernel)`.
fn canonical_name(path: &str) -> Option<(String, bool)> {
    let comps: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if comps.is_empty() || comps.iter().any(|c| c.is_empty()) {
        return None;
    }
    let last = comps[comps.len() - 1];
    let leaf_raw = last.strip_suffix(":0").unwrap_or(last);
    let kernel = leaf_raw == "kernel";
    let leaf = match leaf_raw {
        "kernel" | "gamma" | "embeddings" => "weight",
        "beta" => "bias",
        other => other,
    };
    let mut parts: Vec<&str> = comps[..comps.len() - 1].to_vec();
    let tf_model_prefix = parts.len() >= 3 && parts[0] == "model" && parts[2] == "model";
    if tf_model_prefix {
        // Drop /model/<hub>/model/ and anchor at `model.`.
        parts.drain(..3);
        parts.push(leaf);
        let name = if parts.is_empty() {
            "model".to_owned()
        } else {
            format!("model.{}", parts.join("."))
        };
        if name.len() > MAX_NAME_LEN {
            return None;
        }
        Some((name, kernel))
    } else {
        let mut all: Vec<&str> = comps[..comps.len() - 1].to_vec();
        all.push(leaf);
        let name = all.join(".");
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return None;
        }
        Some((name, kernel))
    }
}

/// Convert one dataset's object header into a parsed tensor, or `None`
/// when its layout/datatype is not canonicalizable (the bytes stay
/// literal).
fn dataset_tensor(data: &[u8], oh_addr: u64, path: &str) -> Option<Option<ParsedTensor>> {
    let messages = oh_messages(data, oh_addr)?;
    let dataspace = messages.iter().find(|m| m.mtype == 0x0001);
    let datatype = messages.iter().find(|m| m.mtype == 0x0003);
    let layout = messages.iter().find(|m| m.mtype == 0x0008);
    let (Some(dataspace), Some(datatype), Some(layout)) = (dataspace, datatype, layout) else {
        // Not a dataset (group or other object).
        return Some(None);
    };
    let Some(shape) = dataset_shape(dataspace.payload) else {
        return Some(None);
    };
    let Some(dtype) = dataset_dtype(datatype.payload) else {
        return Some(None);
    };
    if shape.len() > MAX_RANK {
        return Some(None);
    }
    let Some(byte_len) = checked_payload_len(&shape, dtype.elem_size()) else {
        return Some(None);
    };
    let Some(layout) = dataset_layout(layout, byte_len) else {
        return Some(None);
    };
    let Some((start, end)) = layout.extent else {
        return Some(None);
    };
    let raw = data.get(start..end)?;
    let (name, kernel) = match canonical_name(path) {
        Some(v) => v,
        None => return Some(None),
    };
    let (canon_shape, payload, tensor_layout) = if kernel {
        let payload = reverse_axes(raw, &shape, dtype.elem_size())?;
        let canon_shape = shape.iter().rev().copied().collect();
        (
            canon_shape,
            TensorPayload::Owned(payload),
            Layout::ReverseAxes,
        )
    } else {
        (shape, TensorPayload::Extent, Layout::Direct)
    };
    Some(Some(ParsedTensor {
        name,
        dtype,
        shape: canon_shape,
        payload,
        layout: tensor_layout,
        extent: (start, end),
    }))
}

pub(super) fn parse(data: &[u8]) -> Option<ParsedContainer> {
    let sb = parse_superblock(data)?;
    let mut stack: Vec<(u64, String, usize)> = vec![(sb.root_oh, String::new(), 0)];
    let mut visited: HashSet<u64> = HashSet::new();
    let mut nodes = 0usize;
    let mut tensors: Vec<ParsedTensor> = Vec::new();
    while let Some((oh_addr, path, depth)) = stack.pop() {
        if depth > MAX_DEPTH || !visited.insert(oh_addr) {
            continue;
        }
        nodes += 1;
        if nodes > MAX_GROUPS {
            return None;
        }
        if let Some(children) = group_children(data, oh_addr) {
            // Group: push children (reverse for deterministic order;
            // order does not affect the canonical stream).
            for (name, child_oh) in children.into_iter().rev() {
                if name.len() > MAX_NAME_BYTES
                    || path.len() + name.len() + 1 > MAX_NAME_LEN.saturating_mul(4)
                {
                    continue;
                }
                let child_path = format!("{path}/{name}");
                // The child may be a dataset (handled when popped by
                // checking its messages) or another group.
                stack.push((child_oh, child_path, depth + 1));
            }
            continue;
        }
        // Not a group: try a dataset.
        match dataset_tensor(data, oh_addr, &path) {
            Some(Some(tensor)) => {
                if tensors.len() >= MAX_TENSORS {
                    return None;
                }
                tensors.push(tensor);
            }
            Some(None) => {}
            None => return None,
        }
    }
    if tensors.is_empty() {
        return None;
    }
    plan_from_extents(FORMAT_HDF5, tensors, data)
}

#[cfg(test)]
pub(super) mod test_support {
    //! Tiny HDF5 v0/v1 writer for tests: superblock v0, version-1
    //! object headers, symbol-table groups (heap + SNOD + level-0
    //! group B-tree), contiguous float32 datasets.

    use super::{SIG, UNDEFINED};

    /// Append `bytes`, padding to an 8-byte boundary first.
    fn pad_to_8(out: &mut Vec<u8>) {
        while out.len() % 8 != 0 {
            out.push(0);
        }
    }

    fn put_u16(out: &mut Vec<u8>, v: u16) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u32(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    fn put_u64(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    /// Serialize one object header (version 1) containing `messages`
    /// (already encoded as payload byte vectors) at the end of `out`.
    fn object_header(out: &mut Vec<u8>, msgs: &[(u16, Vec<u8>)]) -> u64 {
        pad_to_8(out);
        let addr = out.len() as u64;
        let mut body: Vec<u8> = Vec::new();
        for (mtype, payload) in msgs {
            put_u16(&mut body, *mtype);
            put_u16(&mut body, payload.len() as u16);
            body.push(0);
            body.extend_from_slice(&[0, 0, 0]);
            body.extend_from_slice(payload);
            while body.len() % 8 != 0 {
                body.push(0);
            }
        }
        let mut head = vec![1u8, 0];
        put_u16(&mut head, msgs.len() as u16);
        put_u32(&mut head, 1); // reference count
        put_u32(&mut head, body.len() as u32);
        put_u32(&mut head, 0); // reserved
        out.extend_from_slice(&head);
        out.extend_from_slice(&body);
        addr
    }

    fn local_heap(out: &mut Vec<u8>, names: &[&str]) -> (u64, Vec<u64>) {
        let mut data = Vec::new();
        let mut offsets = Vec::with_capacity(names.len());
        for name in names {
            offsets.push(data.len() as u64);
            data.extend_from_slice(name.as_bytes());
            data.push(0);
        }
        pad_to_8(out);
        let heap_addr = out.len() as u64;
        pad_to_8(&mut data);
        // Header written first, then the data segment.
        let mut header = Vec::new();
        header.extend_from_slice(b"HEAP");
        header.push(0);
        header.extend_from_slice(&[0, 0, 0]);
        put_u64(&mut header, data.len() as u64);
        put_u64(&mut header, 1); // free-list head (unused)
        let data_addr = heap_addr + 32;
        put_u64(&mut header, data_addr);
        out.extend_from_slice(&header);
        out.extend_from_slice(&data);
        (heap_addr, offsets)
    }

    fn snod(out: &mut Vec<u8>, entries: &[(u64, u64)]) -> u64 {
        pad_to_8(out);
        let addr = out.len() as u64;
        out.extend_from_slice(b"SNOD");
        out.push(1);
        out.push(0);
        put_u16(out, entries.len() as u16);
        for (name_off, oh) in entries {
            put_u64(out, *name_off);
            put_u64(out, *oh);
            put_u32(out, 0);
            put_u32(out, 0);
            out.extend_from_slice(&[0u8; 16]);
        }
        addr
    }

    fn group_btree(out: &mut Vec<u8>, snod_addr: u64) -> u64 {
        pad_to_8(out);
        let addr = out.len() as u64;
        out.extend_from_slice(b"TREE");
        out.push(0); // node type: group
        out.push(0); // level 0 → children are SNODs
        put_u16(out, 1);
        put_u64(out, UNDEFINED); // left sibling
        put_u64(out, UNDEFINED); // right sibling
        put_u64(out, 0); // key (heap offset)
        put_u64(out, snod_addr);
        put_u64(out, 0); // final key
        addr
    }

    fn dataset(out: &mut Vec<u8>, dims: &[u64], payload: &[u8]) -> u64 {
        pad_to_8(out);
        let data_addr = out.len() as u64;
        out.extend_from_slice(payload);
        // Dataspace v1.
        let mut ds = vec![1u8, dims.len() as u8, 0, 0, 0, 0, 0, 0];
        for d in dims {
            put_u64(&mut ds, *d);
        }
        // Float32 little-endian datatype.
        let dt = vec![0x11u8, 0x20, 0x1f, 0x00, 0x04, 0x00, 0x00, 0x00];
        // Contiguous data layout v3.
        let mut lay = vec![3u8, 1u8];
        put_u64(&mut lay, data_addr);
        put_u64(&mut lay, payload.len() as u64);
        object_header(out, &[(0x0001, ds), (0x0003, dt), (0x0008, lay)])
    }

    pub(crate) struct H5Tensor<'a> {
        /// Dataset path relative to the hub root, e.g.
        /// `decoder/embed/embeddings:0` (the full file path is
        /// `/model/tf_test_1/model/<path>`).
        pub(crate) path: &'a str,
        /// Original (file-order) dims.
        pub(crate) dims: &'a [u64],
        /// Original (file-order) payload bytes.
        pub(crate) payload: &'a [u8],
    }

    enum Node {
        Group(Vec<(String, Node)>),
        Dataset(usize),
    }

    fn insert(root: &mut Vec<(String, Node)>, path: &str, index: usize) {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        fn rec(children: &mut Vec<(String, Node)>, comps: &[&str], index: usize) {
            if comps.len() == 1 {
                children.push((comps[0].to_owned(), Node::Dataset(index)));
                return;
            }
            let head = comps[0];
            if let Some((_, Node::Group(children))) = children.iter_mut().find(|(n, _)| n == head) {
                rec(children, &comps[1..], index);
            } else {
                let mut new_children = Vec::new();
                rec(&mut new_children, &comps[1..], index);
                children.push((head.to_owned(), Node::Group(new_children)));
            }
        }
        rec(root, &comps, index);
    }

    fn emit_children(
        out: &mut Vec<u8>,
        children: &[(String, Node)],
        tensors: &[H5Tensor<'_>],
    ) -> Vec<(String, u64)> {
        let mut entries = Vec::with_capacity(children.len());
        for (name, node) in children {
            let oh = match node {
                Node::Dataset(i) => {
                    let t = &tensors[*i];
                    dataset(out, t.dims, t.payload)
                }
                Node::Group(kids) => {
                    let child_entries = emit_children(out, kids, tensors);
                    build_group_oh(out, &child_entries)
                }
            };
            entries.push((name.clone(), oh));
        }
        entries
    }

    fn build_group_oh(out: &mut Vec<u8>, entries: &[(String, u64)]) -> u64 {
        let names: Vec<&str> = entries.iter().map(|(n, _)| n.as_str()).collect();
        let (heap_addr, offsets) = local_heap(out, &names);
        let snod_entries: Vec<(u64, u64)> = offsets
            .iter()
            .zip(entries.iter())
            .map(|(off, (_, oh))| (*off, *oh))
            .collect();
        let snod_addr = snod(out, &snod_entries);
        let bt_addr = group_btree(out, snod_addr);
        let mut st = Vec::new();
        put_u64(&mut st, bt_addr);
        put_u64(&mut st, heap_addr);
        object_header(out, &[(0x0011, st)])
    }

    /// Build a complete `tf_model.h5`-shaped file whose datasets live
    /// under `/model/tf_test_1/model/`.
    pub(crate) fn build(tensors: &[H5Tensor<'_>]) -> Vec<u8> {
        let mut out = vec![0u8; 96]; // superblock placeholder (v0)
                                     // Root → model → tf_test_1 → model → hub children.
        let mut hub: Vec<(String, Node)> = Vec::new();
        for (i, t) in tensors.iter().enumerate() {
            insert(&mut hub, t.path, i);
        }
        let hub_entries = emit_children(&mut out, &hub, tensors);
        let hub_oh = build_group_oh(&mut out, &hub_entries);
        let model_entries = vec![("model".to_owned(), hub_oh)];
        let model_oh = build_group_oh(&mut out, &model_entries);
        let tf_entries = vec![("tf_test_1".to_owned(), model_oh)];
        let tf_oh = build_group_oh(&mut out, &tf_entries);
        let root_entries = vec![("model".to_owned(), tf_oh)];
        let root_oh = build_group_oh(&mut out, &root_entries);
        // Fill the superblock (version 0).
        let eof = out.len() as u64;
        let sb = &mut out[..96];
        sb[..8].copy_from_slice(SIG);
        sb[8] = 0; // superblock version
        sb[9] = 0;
        sb[10] = 0;
        sb[11] = 0;
        sb[12] = 0;
        sb[13] = 8; // size of offsets
        sb[14] = 8; // size of lengths
        sb[15] = 0;
        sb[16..18].copy_from_slice(&4u16.to_le_bytes()); // group leaf K
        sb[18..20].copy_from_slice(&16u16.to_le_bytes()); // group internal K
        sb[24..32].copy_from_slice(&0u64.to_le_bytes()); // base address
        sb[32..40].copy_from_slice(&UNDEFINED.to_le_bytes()); // free space
        sb[40..48].copy_from_slice(&eof.to_le_bytes()); // eof
        sb[48..56].copy_from_slice(&UNDEFINED.to_le_bytes()); // driver info
        sb[56..64].copy_from_slice(&0u64.to_le_bytes()); // link name offset
        sb[64..72].copy_from_slice(&root_oh.to_le_bytes()); // object header addr
        sb[72..76].copy_from_slice(&0u32.to_le_bytes()); // cache type
        out
    }
}
