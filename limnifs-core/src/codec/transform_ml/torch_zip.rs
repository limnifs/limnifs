//! PyTorch zip (`pytorch_model.bin`) parser for `ml-xform` (#560).
//!
//! PyTorch's zip serialization stores a model `state_dict` as stored
//! (uncompressed) ZIP entries: `archive/data.pkl` (a pickle protocol 2
//! dict mapping tensor names to `torch._utils._rebuild_tensor_v2`
//! calls that reference storage keys), `archive/data/<key>` (raw
//! little-endian storage bytes), and `archive/version`. Tensor
//! metadata comes from a small pickle VM that handles only the opcodes
//! standard `torch.save` state dicts use; any other opcode, non-stored
//! entry, shared storage extent or non-contiguous view makes the file
//! fall back to opaque bytes.

use std::collections::HashMap;

use super::{
    checked_numel, checked_payload_len, plan_from_extents, DtypeCode, Layout, ParsedContainer,
    ParsedTensor, FORMAT_PYTORCH, MAX_NAME_LEN, MAX_RANK, MAX_TENSORS,
};

const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const CD_SIG: &[u8; 4] = b"PK\x01\x02";
const LOCAL_SIG: &[u8; 4] = b"PK\x03\x04";
const MAX_ZIP_ENTRIES: usize = 1 << 20;
const MAX_PKL_BYTES: usize = 64 * 1024 * 1024;

struct ZipEntry {
    name: String,
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    local_offset: u32,
}

fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Parse the ZIP central directory. Requires a single-disk, non-zip64
/// archive.
fn parse_zip(data: &[u8]) -> Option<Vec<ZipEntry>> {
    if data.len() < 22 {
        return None;
    }
    let scan_start = data.len().saturating_sub(22 + 65_535);
    let mut eocd = None;
    for pos in (scan_start..=data.len() - 22).rev() {
        if &data[pos..pos + 4] == EOCD_SIG {
            let comment_len = usize::from(le16(data, pos + 20)?);
            if pos + 22 + comment_len == data.len() {
                eocd = Some(pos);
                break;
            }
        }
    }
    let eocd = eocd?;
    let disk = le16(data, eocd + 4)?;
    let cd_disk = le16(data, eocd + 6)?;
    let entries_disk = le16(data, eocd + 8)?;
    let entries_total = le16(data, eocd + 10)?;
    let cd_size = le32(data, eocd + 12)?;
    let cd_offset = le32(data, eocd + 16)?;
    if disk != 0 || cd_disk != 0 || entries_disk != entries_total {
        return None;
    }
    if entries_total == u16::MAX || cd_size == u32::MAX || cd_offset == u32::MAX {
        return None;
    }
    let count = usize::from(entries_total);
    if count == 0 || count > MAX_ZIP_ENTRIES {
        return None;
    }
    let cd_start = usize::try_from(cd_offset).ok()?;
    let cd_len = usize::try_from(cd_size).ok()?;
    let cd_end = cd_start.checked_add(cd_len)?;
    if cd_end > data.len() {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    let mut p = cd_start;
    for _ in 0..count {
        if p + 46 > cd_end || &data[p..p + 4] != CD_SIG {
            return None;
        }
        let method = le16(data, p + 10)?;
        let comp_size = le32(data, p + 20)?;
        let uncomp_size = le32(data, p + 24)?;
        let name_len = usize::from(le16(data, p + 28)?);
        let extra_len = usize::from(le16(data, p + 30)?);
        let comment_len = usize::from(le16(data, p + 32)?);
        let local_offset = le32(data, p + 42)?;
        let name_start = p + 46;
        let name_end = name_start.checked_add(name_len)?;
        let name_bytes = data.get(name_start..name_end)?;
        let name = std::str::from_utf8(name_bytes).ok()?.to_owned();
        p = name_end.checked_add(extra_len)?.checked_add(comment_len)?;
        if p > cd_end {
            return None;
        }
        entries.push(ZipEntry {
            name,
            method,
            comp_size,
            uncomp_size,
            local_offset,
        });
    }
    if p != cd_end {
        return None;
    }
    Some(entries)
}

/// File byte range holding a stored entry's data, or `None` when the
/// entry is compressed (or is a zip64/data-descriptor entry we do not
/// slice) or its local header is malformed.
fn entry_data_range(data: &[u8], entry: &ZipEntry) -> Option<(usize, usize)> {
    if entry.method != 0 || entry.comp_size != entry.uncomp_size {
        return None;
    }
    let local = usize::try_from(entry.local_offset).ok()?;
    if local + 30 > data.len() || &data[local..local + 4] != LOCAL_SIG {
        return None;
    }
    let name_len = usize::from(le16(data, local + 26)?);
    let extra_len = usize::from(le16(data, local + 28)?);
    let start = local
        .checked_add(30)?
        .checked_add(name_len)?
        .checked_add(extra_len)?;
    let size = usize::try_from(entry.comp_size).ok()?;
    let end = start.checked_add(size)?;
    if end > data.len() {
        return None;
    }
    Some((start, end))
}

fn find_entry<'a>(entries: &'a [ZipEntry], name: &str) -> Option<&'a ZipEntry> {
    entries.iter().find(|e| e.name == name)
}

/// Name of the pickle entry and the data prefix (everything before
/// `data.pkl`).
fn pickle_entry(entries: &[ZipEntry]) -> Option<(&ZipEntry, String)> {
    for e in entries {
        if let Some(prefix) = e.name.strip_suffix("data.pkl") {
            return Some((e, prefix.to_owned()));
        }
    }
    None
}

/// Cheap detection: a ZIP central directory with a stored `data.pkl`
/// entry whose data range is valid.
pub(super) fn sniff(data: &[u8]) -> bool {
    let Some(entries) = parse_zip(data) else {
        return false;
    };
    let Some((pkl, _)) = pickle_entry(&entries) else {
        return false;
    };
    entry_data_range(data, pkl).is_some()
}

// ---------------------------------------------------------------------------
// Restricted pickle VM
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
struct StorageRef {
    dtype: Option<DtypeCode>,
    key: String,
    numel: u64,
}

#[derive(Clone, Debug, PartialEq)]
struct TensorRef {
    storage: StorageRef,
    offset: u64,
    size: Vec<u64>,
    stride: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq)]
enum PVal {
    Other,
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    Tuple(Vec<PVal>),
    List(Vec<PVal>),
    Dict(Vec<(PVal, PVal)>),
    Global { module: String, name: String },
    Storage(StorageRef),
    Tensor(TensorRef),
}

enum Item {
    Val(PVal),
    Mark,
}

struct Pickle<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Pickle<'a> {
    fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn line(&mut self) -> Option<&'a [u8]> {
        let rest = self.buf.get(self.pos..)?;
        let nl = rest.iter().position(|&b| b == b'\n')?;
        let line = &rest[..nl];
        self.pos += nl + 1;
        Some(line)
    }
}

fn pop_val(stack: &mut Vec<Item>) -> Option<PVal> {
    match stack.pop()? {
        Item::Val(v) => Some(v),
        Item::Mark => {
            stack.push(Item::Mark);
            None
        }
    }
}

fn pop_to_mark(stack: &mut Vec<Item>) -> Option<Vec<PVal>> {
    let mut items = Vec::new();
    loop {
        match stack.pop()? {
            Item::Val(v) => items.push(v),
            Item::Mark => break,
        }
    }
    items.reverse();
    Some(items)
}

fn as_int(v: &PVal) -> Option<i64> {
    match v {
        PVal::Int(i) => Some(*i),
        _ => None,
    }
}

fn as_shape(v: &PVal) -> Option<Vec<u64>> {
    match v {
        PVal::Tuple(items) => {
            if items.len() > MAX_RANK {
                return None;
            }
            let mut out = Vec::with_capacity(items.len());
            for it in items {
                let n = as_int(it)?;
                out.push(u64::try_from(n).ok()?);
            }
            Some(out)
        }
        _ => None,
    }
}

fn torch_storage_dtype(name: &str) -> Option<Option<DtypeCode>> {
    Some(match name {
        "FloatStorage" => Some(DtypeCode::F32),
        "HalfStorage" => Some(DtypeCode::F16),
        "BFloat16Storage" => Some(DtypeCode::Bf16),
        "DoubleStorage" => Some(DtypeCode::F64),
        "LongStorage" => Some(DtypeCode::I64),
        "IntStorage" => Some(DtypeCode::I32),
        "ShortStorage" => Some(DtypeCode::I16),
        "CharStorage" => Some(DtypeCode::I8),
        "ByteStorage" => Some(DtypeCode::U8),
        "BoolStorage" => Some(DtypeCode::Bool),
        "UntypedStorage" => None,
        _ => return None,
    })
}

fn persistent_id(v: PVal) -> PVal {
    let PVal::Tuple(items) = v else {
        return PVal::Other;
    };
    if items.len() < 5 {
        return PVal::Other;
    }
    let (PVal::Str(tag), PVal::Global { name, .. }, PVal::Str(key), PVal::Int(numel)) =
        (&items[0], &items[1], &items[2], &items[4])
    else {
        return PVal::Other;
    };
    if tag != "storage" {
        return PVal::Other;
    }
    let Ok(numel) = u64::try_from(*numel) else {
        return PVal::Other;
    };
    let Some(dtype) = torch_storage_dtype(name) else {
        return PVal::Other;
    };
    PVal::Storage(StorageRef {
        dtype,
        key: key.clone(),
        numel,
    })
}

fn reduce_val(callable: PVal, args: PVal) -> PVal {
    let PVal::Global { module, name } = callable else {
        return PVal::Other;
    };
    let args = match args {
        PVal::Tuple(items) => items,
        _ => return PVal::Other,
    };
    match name.as_str() {
        "_rebuild_tensor_v2" => {
            if args.len() < 4 {
                return PVal::Other;
            }
            let PVal::Storage(storage) = &args[0] else {
                return PVal::Other;
            };
            let Some(offset) = as_int(&args[1]).and_then(|n| u64::try_from(n).ok()) else {
                return PVal::Other;
            };
            let Some(size) = as_shape(&args[2]) else {
                return PVal::Other;
            };
            let Some(stride) = as_shape(&args[3]) else {
                return PVal::Other;
            };
            if size.len() != stride.len() {
                return PVal::Other;
            }
            PVal::Tensor(TensorRef {
                storage: storage.clone(),
                offset,
                size,
                stride,
            })
        }
        "_rebuild_parameter" | "_rebuild_parameter_with_state" => match args.first() {
            Some(PVal::Tensor(t)) => PVal::Tensor(t.clone()),
            _ => PVal::Other,
        },
        "OrderedDict" if module == "collections" => match args.first() {
            None => PVal::Dict(Vec::new()),
            Some(PVal::Dict(d)) => PVal::Dict(d.clone()),
            _ => PVal::Other,
        },
        _ => PVal::Other,
    }
}

fn dict_set(dict: &mut Vec<(PVal, PVal)>, key: PVal, value: PVal) {
    if let Some(slot) = dict.iter_mut().find(|(k, _)| *k == key) {
        slot.1 = value;
    } else {
        dict.push((key, value));
    }
}

/// Run the restricted pickle VM and return the final stack top.
fn run_pickle(buf: &[u8]) -> Option<PVal> {
    let mut p = Pickle { buf, pos: 0 };
    let mut stack: Vec<Item> = Vec::new();
    let mut memo: HashMap<u32, PVal> = HashMap::new();
    loop {
        if p.pos > buf.len() {
            return None;
        }
        let op = p.u8()?;
        match op {
            // PROTO
            0x80 => {
                let v = p.u8()?;
                if v > 5 {
                    return None;
                }
            }
            // FRAME
            0x95 => {
                p.take(8)?;
            }
            // STOP
            0x2e => break,
            // MARK
            0x28 => stack.push(Item::Mark),
            // POP
            0x30 => {
                pop_val(&mut stack)?;
            }
            // POP_MARK
            0x31 => {
                pop_to_mark(&mut stack)?;
            }
            // DUP
            0x32 => {
                let v = pop_val(&mut stack)?;
                stack.push(Item::Val(v.clone()));
                stack.push(Item::Val(v));
            }
            // NONE / NEWTRUE / NEWFALSE
            0x4e => stack.push(Item::Val(PVal::None)),
            0x88 => stack.push(Item::Val(PVal::Bool(true))),
            0x89 => stack.push(Item::Val(PVal::Bool(false))),
            // BININT / BININT1 / BININT2
            0x4a => {
                let b: [u8; 4] = p.take(4)?.try_into().ok()?;
                stack.push(Item::Val(PVal::Int(i64::from(i32::from_le_bytes(b)))));
            }
            0x4b => {
                let b = p.u8()?;
                stack.push(Item::Val(PVal::Int(i64::from(b))));
            }
            0x4d => {
                let v = le16(p.buf, p.pos)?;
                p.pos += 2;
                stack.push(Item::Val(PVal::Int(i64::from(v))));
            }
            // INT / LONG (text)
            0x49 | 0x4c => {
                let line = p.line()?;
                let s = std::str::from_utf8(line).ok()?;
                stack.push(Item::Val(PVal::Int(s.parse().ok()?)));
            }
            // LONG1 / LONG4
            0x8a => {
                let n = usize::from(p.u8()?);
                let bytes = p.take(n)?;
                if n > 8 {
                    stack.push(Item::Val(PVal::Other));
                } else {
                    let mut v: i64 = if bytes.last().is_some_and(|&b| b & 0x80 != 0) {
                        -1
                    } else {
                        0
                    };
                    for &b in bytes.iter().rev() {
                        v = (v << 8) | i64::from(b);
                    }
                    stack.push(Item::Val(PVal::Int(v)));
                }
            }
            0x8b => {
                let b: [u8; 4] = p.take(4)?.try_into().ok()?;
                let n = usize::try_from(u32::from_le_bytes(b)).ok()?;
                p.take(n)?;
                stack.push(Item::Val(PVal::Other));
            }
            // BINFLOAT
            0x47 => {
                let b: [u8; 8] = p.take(8)?.try_into().ok()?;
                stack.push(Item::Val(PVal::Float(f64::from_be_bytes(b))));
            }
            // BINUNICODE / SHORT_BINUNICODE / BINUNICODE8
            0x58 => {
                let b: [u8; 4] = p.take(4)?.try_into().ok()?;
                let n = usize::try_from(u32::from_le_bytes(b)).ok()?;
                let s = std::str::from_utf8(p.take(n)?).ok()?.to_owned();
                stack.push(Item::Val(PVal::Str(s)));
            }
            0x8c => {
                let n = usize::from(p.u8()?);
                let s = std::str::from_utf8(p.take(n)?).ok()?.to_owned();
                stack.push(Item::Val(PVal::Str(s)));
            }
            0x8d => {
                let b: [u8; 8] = p.take(8)?.try_into().ok()?;
                let n = usize::try_from(u64::from_le_bytes(b)).ok()?;
                let s = std::str::from_utf8(p.take(n)?).ok()?.to_owned();
                stack.push(Item::Val(PVal::Str(s)));
            }
            // BINBYTES / SHORT_BINBYTES / BINBYTES8
            0x42 => {
                let b: [u8; 4] = p.take(4)?.try_into().ok()?;
                let n = usize::try_from(u32::from_le_bytes(b)).ok()?;
                stack.push(Item::Val(PVal::Bytes(p.take(n)?.to_vec())));
            }
            0x43 => {
                let n = usize::from(p.u8()?);
                stack.push(Item::Val(PVal::Bytes(p.take(n)?.to_vec())));
            }
            0x8e => {
                let b: [u8; 8] = p.take(8)?.try_into().ok()?;
                let n = usize::try_from(u64::from_le_bytes(b)).ok()?;
                stack.push(Item::Val(PVal::Bytes(p.take(n)?.to_vec())));
            }
            // BINSTRING / SHORT_BINSTRING (python 2 strings)
            0x54 => {
                let b: [u8; 4] = p.take(4)?.try_into().ok()?;
                let n = usize::try_from(u32::from_le_bytes(b)).ok()?;
                stack.push(Item::Val(PVal::Bytes(p.take(n)?.to_vec())));
            }
            0x55 => {
                let n = usize::from(p.u8()?);
                stack.push(Item::Val(PVal::Bytes(p.take(n)?.to_vec())));
            }
            // EMPTY_TUPLE / TUPLE / TUPLE1 / TUPLE2 / TUPLE3
            0x29 => stack.push(Item::Val(PVal::Tuple(Vec::new()))),
            0x74 => {
                let items = pop_to_mark(&mut stack)?;
                stack.push(Item::Val(PVal::Tuple(items)));
            }
            0x85..=0x87 => {
                let n = usize::from(op - 0x84);
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(pop_val(&mut stack)?);
                }
                items.reverse();
                stack.push(Item::Val(PVal::Tuple(items)));
            }
            // EMPTY_LIST / LIST / APPEND / APPENDS
            0x5d => stack.push(Item::Val(PVal::List(Vec::new()))),
            0x6c => {
                let items = pop_to_mark(&mut stack)?;
                stack.push(Item::Val(PVal::List(items)));
            }
            0x61 => {
                let v = pop_val(&mut stack)?;
                match stack.last_mut() {
                    Some(Item::Val(PVal::List(list))) => list.push(v),
                    _ => return None,
                }
            }
            0x65 => {
                let mut items = pop_to_mark(&mut stack)?;
                match stack.last_mut() {
                    Some(Item::Val(PVal::List(list))) => list.append(&mut items),
                    _ => return None,
                }
            }
            // EMPTY_DICT / DICT / SETITEM / SETITEMS
            0x7d => stack.push(Item::Val(PVal::Dict(Vec::new()))),
            0x64 => {
                let items = pop_to_mark(&mut stack)?;
                if items.len() % 2 != 0 {
                    return None;
                }
                let mut dict = Vec::with_capacity(items.len() / 2);
                let mut it = items.into_iter();
                while let (Some(k), Some(v)) = (it.next(), it.next()) {
                    dict_set(&mut dict, k, v);
                }
                stack.push(Item::Val(PVal::Dict(dict)));
            }
            0x73 => {
                let v = pop_val(&mut stack)?;
                let k = pop_val(&mut stack)?;
                match stack.last_mut() {
                    Some(Item::Val(PVal::Dict(dict))) => dict_set(dict, k, v),
                    _ => return None,
                }
            }
            0x75 => {
                let items = pop_to_mark(&mut stack)?;
                if items.len() % 2 != 0 {
                    return None;
                }
                match stack.last_mut() {
                    Some(Item::Val(PVal::Dict(dict))) => {
                        let mut it = items.into_iter();
                        while let (Some(k), Some(v)) = (it.next(), it.next()) {
                            dict_set(dict, k, v);
                        }
                    }
                    _ => return None,
                }
            }
            // GLOBAL / STACK_GLOBAL
            0x63 => {
                let module = std::str::from_utf8(p.line()?).ok()?.to_owned();
                let name = std::str::from_utf8(p.line()?).ok()?.to_owned();
                stack.push(Item::Val(PVal::Global { module, name }));
            }
            0x93 => {
                let Some(PVal::Str(name)) = pop_val(&mut stack) else {
                    return None;
                };
                let Some(PVal::Str(module)) = pop_val(&mut stack) else {
                    return None;
                };
                stack.push(Item::Val(PVal::Global { module, name }));
            }
            // REDUCE
            0x52 => {
                let args = pop_val(&mut stack)?;
                let callable = pop_val(&mut stack)?;
                stack.push(Item::Val(reduce_val(callable, args)));
            }
            // BUILD
            0x62 => {
                let _state = pop_val(&mut stack)?;
            }
            // NEWOBJ
            0x81 => {
                let _args = pop_val(&mut stack)?;
                let _cls = pop_val(&mut stack)?;
                stack.push(Item::Val(PVal::Other));
            }
            // BINPERSID / PERSID
            0x51 => {
                let id = pop_val(&mut stack)?;
                stack.push(Item::Val(persistent_id(id)));
            }
            0x50 => {
                let _ = p.line()?;
                stack.push(Item::Val(PVal::Other));
            }
            // BINPUT / LONG_BINPUT / MEMOIZE
            0x71 => {
                let idx = u32::from(p.u8()?);
                let Some(Item::Val(v)) = stack.last() else {
                    return None;
                };
                memo.insert(idx, v.clone());
            }
            0x72 => {
                let b: [u8; 4] = p.take(4)?.try_into().ok()?;
                let idx = u32::from_le_bytes(b);
                let Some(Item::Val(v)) = stack.last() else {
                    return None;
                };
                memo.insert(idx, v.clone());
            }
            0x94 => {
                let idx = u32::try_from(memo.len()).ok()?;
                let Some(Item::Val(v)) = stack.last() else {
                    return None;
                };
                memo.insert(idx, v.clone());
            }
            // BINGET / LONG_BINGET
            0x68 => {
                let idx = u32::from(p.u8()?);
                stack.push(Item::Val(memo.get(&idx)?.clone()));
            }
            0x6a => {
                let b: [u8; 4] = p.take(4)?.try_into().ok()?;
                let idx = u32::from_le_bytes(b);
                stack.push(Item::Val(memo.get(&idx)?.clone()));
            }
            _ => return None,
        }
    }
    // The pickle result is the top non-mark stack value.
    stack.into_iter().rev().find_map(|it| match it {
        Item::Val(v) => Some(v),
        Item::Mark => None,
    })
}

/// Parse the PyTorch zip container into a reconstruction plan.
pub(super) fn parse(data: &[u8]) -> Option<ParsedContainer> {
    let entries = parse_zip(data)?;
    let (pkl_entry, prefix) = pickle_entry(&entries)?;
    let (pkl_start, pkl_end) = entry_data_range(data, pkl_entry)?;
    if pkl_end - pkl_start > MAX_PKL_BYTES {
        return None;
    }
    // Optional big-endian marker: only little-endian containers parse.
    if let Some(bo) = find_entry(&entries, &format!("{prefix}byteorder")) {
        let (s, e) = entry_data_range(data, bo)?;
        if data[s..e].trim_ascii() != b"little" {
            return None;
        }
    }
    let state = run_pickle(data.get(pkl_start..pkl_end)?)?;
    let PVal::Dict(entries_map) = state else {
        return None;
    };
    if entries_map.is_empty() || entries_map.len() > MAX_TENSORS {
        return None;
    }
    // Resolve storage entries on demand.
    let storage_entry =
        |key: &str| -> Option<&ZipEntry> { find_entry(&entries, &format!("{prefix}data/{key}")) };
    let mut tensors: Vec<ParsedTensor> = Vec::with_capacity(entries_map.len());
    for (key, value) in entries_map {
        let PVal::Str(name) = key else {
            return None;
        };
        let PVal::Tensor(t) = value else {
            // Non-tensor state entries stay literal bytes.
            continue;
        };
        if name.is_empty() || name.len() > MAX_NAME_LEN || tensors.len() >= MAX_TENSORS {
            return None;
        }
        let dtype = t.storage.dtype?;
        let elem = dtype.elem_size();
        let entry = storage_entry(&t.storage.key)?;
        let (st_start, st_end) = entry_data_range(data, entry)?;
        let storage_bytes = usize::try_from(t.storage.numel).ok()?.checked_mul(elem)?;
        if st_end - st_start != storage_bytes {
            return None;
        }
        // Row-major contiguous view check.
        let numel = checked_numel(&t.size)?;
        let mut expected_stride = vec![1u64; t.size.len()];
        for a in (0..t.size.len().saturating_sub(1)).rev() {
            expected_stride[a] = expected_stride[a + 1].checked_mul(t.size[a + 1])?;
        }
        // Ignore strides on size-1 dimensions (torch may leave them 0/odd).
        for a in 0..t.size.len() {
            if t.size[a] > 1 && t.stride[a] != expected_stride[a] {
                return None;
            }
        }
        let byte_len = checked_payload_len(&t.size, elem)?;
        if u64::try_from(byte_len).ok()? != numel.checked_mul(elem as u64)? {
            return None;
        }
        let elem_offset = usize::try_from(t.offset).ok()?.checked_mul(elem)?;
        let rel_end = elem_offset.checked_add(byte_len)?;
        if rel_end > storage_bytes {
            return None;
        }
        let start = st_start.checked_add(elem_offset)?;
        let end = start.checked_add(byte_len)?;
        tensors.push(ParsedTensor {
            name: name.clone(),
            dtype,
            shape: t.size.clone(),
            payload: data.get(start..end)?.to_vec(),
            layout: Layout::Direct,
            extent: (start, end),
        });
    }
    if tensors.is_empty() {
        return None;
    }
    plan_from_extents(FORMAT_PYTORCH, tensors, data)
}

#[cfg(test)]
pub(super) mod test_support {
    use super::DtypeCode;

    /// Minimal stored-ZIP writer: local headers + central directory +
    /// EOCD. Entry names and payloads are written verbatim.
    pub(crate) fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, payload) in entries {
            let local_offset = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0u16.to_le_bytes()); // date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc (unchecked)
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(payload);
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes()); // made by
            central.extend_from_slice(&20u16.to_le_bytes()); // needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&0u16.to_le_bytes()); // method
            central.extend_from_slice(&0u16.to_le_bytes()); // time
            central.extend_from_slice(&0u16.to_le_bytes()); // date
            central.extend_from_slice(&0u32.to_le_bytes()); // crc
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend_from_slice(&central);
        let cd_size = (out.len() - cd_offset as usize) as u32;
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    fn storage_name(dtype: DtypeCode) -> &'static str {
        match dtype {
            DtypeCode::F32 => "FloatStorage",
            DtypeCode::F16 => "HalfStorage",
            DtypeCode::Bf16 => "BFloat16Storage",
            DtypeCode::F64 => "DoubleStorage",
            DtypeCode::I64 => "LongStorage",
            DtypeCode::I32 => "IntStorage",
            DtypeCode::I16 => "ShortStorage",
            DtypeCode::I8 => "CharStorage",
            DtypeCode::U8 => "ByteStorage",
            DtypeCode::Bool => "BoolStorage",
            _ => "FloatStorage",
        }
    }

    /// Build a `pytorch_model.bin`-shaped zip from tensors: each tensor
    /// gets its own storage entry `archive/data/<i>`. All tensors are
    /// F32 (protocol 2 pickle, mirroring `torch.save`).
    pub(crate) fn build_state_dict(entries: &[(&str, &[u64], &[u8])]) -> Vec<u8> {
        let mut pkl: Vec<u8> = vec![0x80, 0x02, 0x7d]; // PROTO 2, EMPTY_DICT
        pkl.push(0x28); // MARK
        let mut zip_entries: Vec<(String, Vec<u8>)> = Vec::new();
        for (i, (name, shape, payload)) in entries.iter().enumerate() {
            let key = i.to_string();
            pkl.push(0x58); // BINUNICODE
            pkl.extend_from_slice(&(name.len() as u32).to_le_bytes());
            pkl.extend_from_slice(name.as_bytes());
            // GLOBAL torch._utils _rebuild_tensor_v2
            pkl.push(0x63);
            pkl.extend_from_slice(b"torch._utils\n_rebuild_tensor_v2\n");
            pkl.push(0x28); // MARK args
            pkl.push(0x28); // MARK persistent-id tuple
            pkl.push(0x58);
            pkl.extend_from_slice(&7u32.to_le_bytes());
            pkl.extend_from_slice(b"storage");
            pkl.push(0x63);
            pkl.extend_from_slice(format!("torch\n{}\n", storage_name(DtypeCode::F32)).as_bytes());
            pkl.push(0x58);
            pkl.extend_from_slice(&(key.len() as u32).to_le_bytes());
            pkl.extend_from_slice(key.as_bytes());
            pkl.push(0x58);
            pkl.extend_from_slice(&3u32.to_le_bytes());
            pkl.extend_from_slice(b"cpu");
            pkl.push(0x4a); // BININT numel
            let numel: u32 = shape.iter().product::<u64>() as u32;
            pkl.extend_from_slice(&numel.to_le_bytes());
            pkl.push(0x74); // TUPLE (persistent id)
            pkl.push(0x51); // BINPERSID
            pkl.push(0x4b); // BININT1 offset 0
            pkl.push(0);
            // size tuple
            push_int_tuple(&mut pkl, shape);
            // stride tuple (row-major contiguous)
            let mut stride = vec![1u64; shape.len()];
            for a in (0..shape.len().saturating_sub(1)).rev() {
                stride[a] = stride[a + 1] * shape[a + 1];
            }
            push_int_tuple(&mut pkl, &stride);
            pkl.push(0x89); // NEWFALSE requires_grad
            pkl.push(0x63); // GLOBAL collections OrderedDict
            pkl.extend_from_slice(b"collections\nOrderedDict\n");
            pkl.push(0x29); // EMPTY_TUPLE
            pkl.push(0x52); // REDUCE
            pkl.push(0x74); // TUPLE (args)
            pkl.push(0x52); // REDUCE
            zip_entries.push((format!("archive/data/{key}"), payload.to_vec()));
        }
        pkl.push(0x75); // SETITEMS
        pkl.push(0x2e); // STOP
        let mut all: Vec<(String, Vec<u8>)> = vec![("archive/data.pkl".to_owned(), pkl)];
        all.extend(zip_entries);
        all.push(("archive/version".to_owned(), b"3\n".to_vec()));
        let refs: Vec<(&str, &[u8])> = all
            .iter()
            .map(|(name, data)| (name.as_str(), data.as_slice()))
            .collect();
        build_zip(&refs)
    }

    fn push_int_tuple(pkl: &mut Vec<u8>, dims: &[u64]) {
        for &d in dims {
            pkl.push(0x4a); // BININT
            pkl.extend_from_slice(&(d as u32).to_le_bytes());
        }
        match dims.len() {
            0 => pkl.push(0x29), // EMPTY_TUPLE
            1 => pkl.push(0x85), // TUPLE1
            2 => pkl.push(0x86), // TUPLE2
            3 => pkl.push(0x87), // TUPLE3
            _ => {
                pkl.push(0x28); // MARK not usable here: items already pushed
                                // Not reached by fixtures; keep the fixture simple.
                unreachable!("fixture shapes are rank <= 3");
            }
        }
    }
}
