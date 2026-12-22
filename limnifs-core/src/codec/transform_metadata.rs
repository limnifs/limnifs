//! Metadata-blob columnar transform codec (`0x29`, `metadata-xform`,
//! `MXF1` container).
//!
//! The layer-2 metadata blob ([`crate::metadata`], spec
//! `bit-level/47-metadata-blob.md`) packs every inode's 41-byte fixed
//! prefix row-wise, interleaved with its content handle, then the
//! directory nodes, then the shared inline table. A generic LZ
//! encoder sees one long stream where a constant (uid, gid, nlink,
//! mode, ctime copy) sits next to a high-entropy column (nanosecond
//! timestamps, drop hashes, file names) in every record, so it cannot
//! model either column well. On the tiny-files corpus (50,002 inodes,
//! 3.34 MB blob) xz lands at 365 KB — 58 bits per file for a 32.7-bit
//! timestamp field (#450).
//!
//! This codec is a **lossless, self-describing** transform: it parses
//! the blob, splits it into typed columns (delta-encoded inode
//! numbers, zigzag-delta timestamps, `ctime == mtime` bitmap, deduped
//! drop-id table, front-coded or plain directory names chosen by
//! compressed size, …), concatenates the columns, and runs the
//! profile's XZ stream over that payload. Decompression reconstructs
//! the **exact** original blob bytes — `metadata_hash` is
//! `BLAKE3(blob)` and stays unchanged, and the blob layout remains the
//! v0.1 layout of `bit-level/47-metadata-blob.md`.
//!
//! Container `MXF1` (metadata reference inline/external payload):
//!
//! ```text
//! magic "MXF1" (4 B)
//! u8 mode (0 = columnar payload, 1 = raw blob payload)
//! u32 plaintext_len (uncompressed metadata blob length, LE)
//! u32 payload_len   (uncompressed transformed payload length, LE)
//! xz stream of the payload (`payload_len` plaintext bytes)
//! ```
//!
//! Mode 1 is the fallback used when the input does not parse as a
//! metadata blob this transform can reproduce exactly (unknown file
//! type, non-contiguous slice map, directory node version ≠ 1,
//! trailing bytes): the blob is passed through XZ verbatim inside the
//! same container, so any input round-trips byte-exactly. The writer's
//! `metadata_codec = "metadata-xform"` knob (max-ratio) feeds this
//! codec through the same `compress_with_tunables` dispatch as the
//! plain `xz` codec, so the XZ knobs (`preset`, `nice_match`, `lc`,
//! `pb`, …) keep driving the inner stream.

use crate::codec::{Codec, CodecTunables, CODEC_XZ};
use crate::cursor::ManifestCursor;
use crate::error::CoreError;
use crate::inode::{
    INODE_FLAG_ATIME, INODE_FLAG_HAS_XATTRS, INODE_FLAG_INLINE_DATA, INODE_FLAG_SHARED_INLINE,
    S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG, S_IFSOCK,
};

pub const MAGIC: &[u8; 4] = b"MXF1";
const HEADER_LEN: usize = 13;
const MODE_COLUMNAR: u8 = 0;
const MODE_RAW: u8 = 1;

/// Payload header bit: the blob carried a shared inline table after
/// the directory nodes.
const MFLAG_SHARED_TABLE: u8 = 0x01;
/// Payload header bit: every inode has `ctime_ns == mtime_ns`, so no
/// ctime bitset / delta column is present.
const MFLAG_CTIME_ALL_EQUAL: u8 = 0x02;
/// Payload header bit: directory names are front-coded
/// (prefix-len stream + suffix-len stream + suffix bytes).
const MFLAG_NAMES_FRONT_CODED: u8 = 0x04;
/// Payload header bit: every slice's `drop_byte_len` equals its file
/// slice length, so no explicit drop-len column is present.
const MFLAG_DROP_LEN_EQ_SLICE_LEN: u8 = 0x08;

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

// ---------------------------------------------------------------------------
// varint / zigzag helpers
// ---------------------------------------------------------------------------

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn zigzag(value: i64) -> u64 {
    ((value as u64) << 1) ^ ((value >> 63) as u64)
}

fn unzigzag(value: u64) -> i64 {
    ((value >> 1) as i64) ^ -((value & 1) as i64)
}

/// Zigzag of the wrapping delta `cur − prev` — bijective over all u64
/// pairs (the wrapping difference is reinterpreted as i64 bits).
fn delta_zz(cur: u64, prev: u64) -> u64 {
    zigzag(cur.wrapping_sub(prev) as i64)
}

fn undo_delta_zz(z: u64, prev: u64) -> u64 {
    prev.wrapping_add(unzigzag(z) as u64)
}

// ---------------------------------------------------------------------------
// Parsed view of the metadata blob (borrows ranges of the input)
// ---------------------------------------------------------------------------

struct ParsedSlice {
    file_end: u64,
    drop_id: [u8; 32],
    drop_start: u32,
    drop_len: u32,
}

enum Handle<'a> {
    SharedInline(u32),
    Inline(&'a [u8]),
    Slices(Vec<ParsedSlice>),
    Directory([u8; 32]),
    Symlink(&'a [u8]),
    Device(u64),
    Pipe(u64),
}

struct ParsedInode<'a> {
    number: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: u64,
    ctime: u64,
    nlink: u32,
    flags: u8,
    atime: Option<u64>,
    xattr_raw: Option<&'a [u8]>,
    handle: Handle<'a>,
}

struct ParsedDirEntry<'a> {
    name: &'a [u8],
    inode_number: u64,
    entry_type: u8,
}

struct ParsedDirNode<'a> {
    entries: Vec<ParsedDirEntry<'a>>,
}

struct ParsedBlob<'a> {
    inodes: Vec<ParsedInode<'a>>,
    dir_nodes: Vec<ParsedDirNode<'a>>,
    shared: Option<Vec<&'a [u8]>>,
}

/// Parse the metadata blob into the transform's column view, mirroring
/// the v0.1 wire layout of `bit-level/47-metadata-blob.md` +
/// `33-inode.md` + `34-directory-node.md` + the trailing shared inline
/// table. Rejects anything the transform cannot re-emit byte-exactly
/// (the codec then falls back to [`MODE_RAW`]).
fn parse_blob<'a>(blob: &'a [u8]) -> Result<ParsedBlob<'a>, CoreError> {
    let mut c = ManifestCursor::new(blob);
    let inode_count =
        usize::try_from(c.read_u32_le()?).map_err(|_| corrupt("inode count > usize"))?;
    // Every inode record carries the 41-byte fixed prefix; reject a
    // count that cannot fit before allocating.
    if inode_count > c.remaining_len() / 41 {
        return Err(corrupt("metadata-xform: inode_count exceeds blob"));
    }
    let mut inodes = Vec::with_capacity(inode_count);
    for _ in 0..inode_count {
        let number = c.read_u64_le()?;
        let mode = c.read_u32_le()?;
        let uid = c.read_u32_le()?;
        let gid = c.read_u32_le()?;
        let mtime = c.read_u64_le()?;
        let ctime = c.read_u64_le()?;
        let nlink = c.read_u32_le()?;
        let flags = c.read_u8()?;
        let atime = if flags & INODE_FLAG_ATIME != 0 {
            Some(c.read_u64_le()?)
        } else {
            None
        };
        let xattr_raw = if flags & INODE_FLAG_HAS_XATTRS != 0 {
            let start = c.position();
            let count = usize::try_from(c.read_u32_le()?)
                .map_err(|_| corrupt("metadata-xform: xattr_count > usize"))?;
            for _ in 0..count {
                let _namespace = c.read_u8()?;
                let key_len = usize::try_from(c.read_u32_le()?)
                    .map_err(|_| corrupt("metadata-xform: xattr key_len > usize"))?;
                c.skip(key_len)?;
                let value_len = usize::try_from(c.read_u32_le()?)
                    .map_err(|_| corrupt("metadata-xform: xattr value_len > usize"))?;
                c.skip(value_len)?;
            }
            Some(&blob[start..c.position()])
        } else {
            None
        };
        let file_type = mode & S_IFMT;
        let handle = match file_type {
            S_IFREG => {
                if flags & INODE_FLAG_SHARED_INLINE != 0 {
                    Handle::SharedInline(c.read_u32_le()?)
                } else if flags & INODE_FLAG_INLINE_DATA != 0 {
                    let len = usize::try_from(c.read_u32_le()?)
                        .map_err(|_| corrupt("metadata-xform: inline len > usize"))?;
                    Handle::Inline(c.read_n(len)?)
                } else {
                    let count = usize::try_from(c.read_u32_le()?)
                        .map_err(|_| corrupt("metadata-xform: slice_count > usize"))?;
                    if count > c.remaining_len() / 56 {
                        return Err(corrupt("metadata-xform: slice_count exceeds blob"));
                    }
                    let mut slices = Vec::with_capacity(count);
                    let mut expected_start = 0u64;
                    for _ in 0..count {
                        let file_start = c.read_u64_le()?;
                        let file_end = c.read_u64_le()?;
                        // Contiguity from byte 0 + start < end (the
                        // parse_inode validation); the transform derives
                        // file_start from the running total, so anything
                        // else falls back to raw.
                        if file_start != expected_start || file_start >= file_end {
                            return Err(corrupt(
                                "metadata-xform: non-contiguous or inverted slice map",
                            ));
                        }
                        let drop_id_bytes = c.read_n(32)?;
                        let mut drop_id = [0u8; 32];
                        drop_id.copy_from_slice(drop_id_bytes);
                        let drop_start = c.read_u32_le()?;
                        let drop_len = c.read_u32_le()?;
                        expected_start = file_end;
                        slices.push(ParsedSlice {
                            file_end,
                            drop_id,
                            drop_start,
                            drop_len,
                        });
                    }
                    Handle::Slices(slices)
                }
            }
            S_IFDIR => {
                let hash_bytes = c.read_n(32)?;
                let mut hash = [0u8; 32];
                hash.copy_from_slice(hash_bytes);
                Handle::Directory(hash)
            }
            S_IFLNK => {
                let len = usize::try_from(c.read_u32_le()?)
                    .map_err(|_| corrupt("metadata-xform: symlink len > usize"))?;
                Handle::Symlink(c.read_n(len)?)
            }
            S_IFBLK | S_IFCHR => Handle::Device(c.read_u64_le()?),
            S_IFIFO | S_IFSOCK => Handle::Pipe(c.read_u64_le()?),
            _ => return Err(corrupt("metadata-xform: unknown file type")),
        };
        inodes.push(ParsedInode {
            number,
            mode,
            uid,
            gid,
            mtime,
            ctime,
            nlink,
            flags,
            atime,
            xattr_raw,
            handle,
        });
    }

    let dir_node_count =
        usize::try_from(c.read_u32_le()?).map_err(|_| corrupt("dir node count > usize"))?;
    // Each node needs at least 5 bytes (version + entry_count).
    if dir_node_count > c.remaining_len() / 5 {
        return Err(corrupt("metadata-xform: dir_node_count exceeds blob"));
    }
    let mut dir_nodes = Vec::with_capacity(dir_node_count);
    for _ in 0..dir_node_count {
        let version = c.read_u8()?;
        if version != 1 {
            return Err(corrupt("metadata-xform: unknown directory node version"));
        }
        let entry_count =
            usize::try_from(c.read_u32_le()?).map_err(|_| corrupt("entry count > usize"))?;
        // Minimum entry width: name_len(4) + inode(8) + type(1).
        if entry_count > c.remaining_len() / 13 {
            return Err(corrupt("metadata-xform: entry_count exceeds blob"));
        }
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let name_len =
                usize::try_from(c.read_u32_le()?).map_err(|_| corrupt("name_len > usize"))?;
            let name = c.read_n(name_len)?;
            let inode_number = c.read_u64_le()?;
            let entry_type = c.read_u8()?;
            entries.push(ParsedDirEntry {
                name,
                inode_number,
                entry_type,
            });
        }
        dir_nodes.push(ParsedDirNode { entries });
    }

    let shared = if c.remaining_len() == 0 {
        None
    } else if c.remaining_len() >= 4 {
        let count =
            usize::try_from(c.read_u32_le()?).map_err(|_| corrupt("shared count > usize"))?;
        if count > c.remaining_len() / 4 {
            return Err(corrupt("metadata-xform: shared_count exceeds blob"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let len =
                usize::try_from(c.read_u32_le()?).map_err(|_| corrupt("shared len > usize"))?;
            entries.push(c.read_n(len)?);
        }
        if c.remaining_len() != 0 {
            return Err(corrupt("metadata-xform: trailing bytes after shared table"));
        }
        Some(entries)
    } else {
        return Err(corrupt("metadata-xform: trailing partial shared table"));
    };

    Ok(ParsedBlob {
        inodes,
        dir_nodes,
        shared,
    })
}

// ---------------------------------------------------------------------------
// Row/column classification helpers (shared by encoder and decoder)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum RegKind {
    NotRegular,
    Shared,
    Inline,
    Slices,
}

fn reg_kind(mode: u32, flags: u8) -> RegKind {
    if mode & S_IFMT != S_IFREG {
        RegKind::NotRegular
    } else if flags & INODE_FLAG_SHARED_INLINE != 0 {
        RegKind::Shared
    } else if flags & INODE_FLAG_INLINE_DATA != 0 {
        RegKind::Inline
    } else {
        RegKind::Slices
    }
}

fn slice_lengths_match_drop_lens(slices: &[ParsedSlice]) -> bool {
    let mut start = 0u64;
    for s in slices {
        if s.drop_len as u64 != s.file_end - start {
            return false;
        }
        start = s.file_end;
    }
    true
}

// ---------------------------------------------------------------------------
// Encoder
// ---------------------------------------------------------------------------

/// Directory-name encodings, concatenated column sections:
/// - plain: `E × varint name_len` then all name bytes;
/// - front-coded: `E × varint prefix_len` (common prefix with the
///   previous name in the same node), `E × varint suffix_len`, then
///   all suffix bytes.
fn names_plain(nodes: &[ParsedDirNode<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for node in nodes {
        for entry in &node.entries {
            write_varint(&mut out, entry.name.len() as u64);
        }
    }
    // Names data is appended after the whole length column so the
    // length varints stay adjacent for the entropy coder.
    for node in nodes {
        for entry in &node.entries {
            out.extend_from_slice(entry.name);
        }
    }
    out
}

fn names_front_coded(nodes: &[ParsedDirNode<'_>]) -> Vec<u8> {
    let mut prefix_lens = Vec::new();
    let mut suffix_lens = Vec::new();
    let mut suffixes = Vec::new();
    for node in nodes {
        let mut prev: &[u8] = &[];
        for entry in &node.entries {
            let name = entry.name;
            let max_prefix = prev.len().min(name.len());
            let mut prefix = 0usize;
            while prefix < max_prefix && prev[prefix] == name[prefix] {
                prefix += 1;
            }
            write_varint(&mut prefix_lens, prefix as u64);
            write_varint(&mut suffix_lens, (name.len() - prefix) as u64);
            suffixes.extend_from_slice(&name[prefix..]);
            prev = name;
        }
    }
    let mut out = Vec::with_capacity(prefix_lens.len() + suffix_lens.len() + suffixes.len());
    out.extend_from_slice(&prefix_lens);
    out.extend_from_slice(&suffix_lens);
    out.extend_from_slice(&suffixes);
    out
}

/// Choose the directory-name encoding with the smaller XZ-compressed
/// size under the caller's tunables (deterministic: same input +
/// tunables picks the same encoding; ties go to plain).
fn choose_names<'a>(p: &ParsedBlob<'a>, tunables: &CodecTunables) -> (bool, Vec<u8>) {
    let entry_total: usize = p.dir_nodes.iter().map(|n| n.entries.len()).sum();
    if entry_total == 0 {
        return (false, Vec::new());
    }
    let plain = names_plain(&p.dir_nodes);
    let front = names_front_coded(&p.dir_nodes);
    let plain_len = crate::codec::compress_with_tunables(CODEC_XZ, &plain, tunables)
        .map_or(usize::MAX, |v| v.len());
    let front_len = crate::codec::compress_with_tunables(CODEC_XZ, &front, tunables)
        .map_or(usize::MAX, |v| v.len());
    if front_len < plain_len {
        (true, front)
    } else {
        (false, plain)
    }
}

fn encode_payload(p: &ParsedBlob<'_>, tunables: &CodecTunables) -> Vec<u8> {
    let n = p.inodes.len();
    let dn = p.dir_nodes.len();

    let ctime_all_equal = p.inodes.iter().all(|i| i.ctime == i.mtime);
    let mut drop_len_eq = true;
    for inode in &p.inodes {
        if let Handle::Slices(slices) = &inode.handle {
            if !slice_lengths_match_drop_lens(slices) {
                drop_len_eq = false;
            }
        }
    }
    let (front_coded, names_section) = choose_names(p, tunables);

    let mut meta_flags = 0u8;
    if p.shared.is_some() {
        meta_flags |= MFLAG_SHARED_TABLE;
    }
    if ctime_all_equal {
        meta_flags |= MFLAG_CTIME_ALL_EQUAL;
    }
    if front_coded {
        meta_flags |= MFLAG_NAMES_FRONT_CODED;
    }
    if drop_len_eq {
        meta_flags |= MFLAG_DROP_LEN_EQ_SLICE_LEN;
    }

    // Rough payload capacity: one byte per original blob byte is a
    // safe upper-ish guide (scaling down avoids a large overalloc).
    let mut out = Vec::new();
    out.extend_from_slice(
        &u32::try_from(n)
            .expect("inode_count fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(
        &u32::try_from(dn)
            .expect("dir_node_count fits u32")
            .to_le_bytes(),
    );
    out.push(meta_flags);
    out.push(0);
    out.reserve(p.inodes.len() * 12 + names_section.len() * 2);

    // flags column
    for inode in &p.inodes {
        out.push(inode.flags);
    }
    // inode number: zigzag delta varint, seeded 0
    let mut prev = 0u64;
    for inode in &p.inodes {
        write_varint(&mut out, delta_zz(inode.number, prev));
        prev = inode.number;
    }
    // scalar columns
    for inode in &p.inodes {
        write_varint(&mut out, u64::from(inode.mode));
    }
    for inode in &p.inodes {
        write_varint(&mut out, u64::from(inode.uid));
    }
    for inode in &p.inodes {
        write_varint(&mut out, u64::from(inode.gid));
    }
    for inode in &p.inodes {
        write_varint(&mut out, u64::from(inode.nlink));
    }
    // mtime: fixed-width 8-byte zigzag delta column (byte-aligned
    // lanes compress better than varints for timestamp streams)
    let mut prev = 0u64;
    for inode in &p.inodes {
        out.extend_from_slice(&delta_zz(inode.mtime, prev).to_le_bytes());
        prev = inode.mtime;
    }
    // ctime: bitmap of `ctime != mtime` + fixed-width zigzag delta
    // against mtime for the differing rows (omitted entirely when all
    // rows agree).
    if !ctime_all_equal {
        let mut bits = vec![0u8; n.div_ceil(8)];
        for (idx, inode) in p.inodes.iter().enumerate() {
            if inode.ctime != inode.mtime {
                bits[idx >> 3] |= 1 << (idx & 7);
            }
        }
        out.extend_from_slice(&bits);
        for inode in &p.inodes {
            if inode.ctime != inode.mtime {
                out.extend_from_slice(&delta_zz(inode.ctime, inode.mtime).to_le_bytes());
            }
        }
    }
    // atime: fixed-width zigzag delta against mtime (presence from the
    // ATIME_PRESENT flag bit)
    for inode in &p.inodes {
        if let Some(atime) = inode.atime {
            out.extend_from_slice(&delta_zz(atime, inode.mtime).to_le_bytes());
        }
    }
    // xattr blocks: length column then concatenated raw block bytes
    for inode in &p.inodes {
        if let Some(raw) = inode.xattr_raw {
            write_varint(&mut out, raw.len() as u64);
        }
    }
    for inode in &p.inodes {
        if let Some(raw) = inode.xattr_raw {
            out.extend_from_slice(raw);
        }
    }
    // content handles, column per wire shape
    for inode in &p.inodes {
        if let (RegKind::Shared, Handle::SharedInline(idx)) =
            (reg_kind(inode.mode, inode.flags), &inode.handle)
        {
            write_varint(&mut out, u64::from(*idx));
        }
    }
    for inode in &p.inodes {
        if let (RegKind::Inline, Handle::Inline(data)) =
            (reg_kind(inode.mode, inode.flags), &inode.handle)
        {
            write_varint(&mut out, data.len() as u64);
        }
    }
    for inode in &p.inodes {
        if let (RegKind::Inline, Handle::Inline(data)) =
            (reg_kind(inode.mode, inode.flags), &inode.handle)
        {
            out.extend_from_slice(data);
        }
    }
    // slice maps: counts, file slice lengths, deduped drop-id table +
    // index column, drop_start column, optional drop_len column.
    let mut slice_total = 0usize;
    for inode in &p.inodes {
        if let (RegKind::Slices, Handle::Slices(slices)) =
            (reg_kind(inode.mode, inode.flags), &inode.handle)
        {
            write_varint(&mut out, slices.len() as u64);
            slice_total += slices.len();
        }
    }
    if slice_total > 0 {
        for inode in &p.inodes {
            if let (RegKind::Slices, Handle::Slices(slices)) =
                (reg_kind(inode.mode, inode.flags), &inode.handle)
            {
                let mut start = 0u64;
                for s in slices {
                    write_varint(&mut out, s.file_end - start);
                    start = s.file_end;
                }
            }
        }
        // Drop-id table in first-occurrence order (deterministic),
        // then the per-slice index column.
        let mut table: Vec<[u8; 32]> = Vec::new();
        let mut map: std::collections::HashMap<[u8; 32], u32> = std::collections::HashMap::new();
        let mut idxs: Vec<u32> = Vec::with_capacity(slice_total);
        for inode in &p.inodes {
            if let (RegKind::Slices, Handle::Slices(slices)) =
                (reg_kind(inode.mode, inode.flags), &inode.handle)
            {
                for s in slices {
                    let idx = match map.get(&s.drop_id) {
                        Some(&idx) => idx,
                        None => {
                            let idx = u32::try_from(table.len()).expect("drop table fits u32");
                            table.push(s.drop_id);
                            map.insert(s.drop_id, idx);
                            idx
                        }
                    };
                    idxs.push(idx);
                }
            }
        }
        write_varint(&mut out, table.len() as u64);
        for id in &table {
            out.extend_from_slice(id);
        }
        for idx in &idxs {
            write_varint(&mut out, u64::from(*idx));
        }
        // drop_start fixed u32 column (byte-aligned lanes beat varints
        // on the measured corpora)
        for inode in &p.inodes {
            if let (RegKind::Slices, Handle::Slices(slices)) =
                (reg_kind(inode.mode, inode.flags), &inode.handle)
            {
                for s in slices {
                    out.extend_from_slice(&s.drop_start.to_le_bytes());
                }
            }
        }
        if !drop_len_eq {
            for inode in &p.inodes {
                if let (RegKind::Slices, Handle::Slices(slices)) =
                    (reg_kind(inode.mode, inode.flags), &inode.handle)
                {
                    for s in slices {
                        write_varint(&mut out, u64::from(s.drop_len));
                    }
                }
            }
        }
    }
    // directory content-handle hashes
    for inode in &p.inodes {
        if let Handle::Directory(hash) = &inode.handle {
            out.extend_from_slice(hash);
        }
    }
    // symlink targets: lengths then bytes
    for inode in &p.inodes {
        if let Handle::Symlink(target) = &inode.handle {
            write_varint(&mut out, target.len() as u64);
        }
    }
    for inode in &p.inodes {
        if let Handle::Symlink(target) = &inode.handle {
            out.extend_from_slice(target);
        }
    }
    // devices and pipes (interleaved in inode order)
    for inode in &p.inodes {
        match &inode.handle {
            Handle::Device(v) | Handle::Pipe(v) => write_varint(&mut out, *v),
            _ => {}
        }
    }
    // directory nodes: entry counts, names, inode numbers (per-node
    // zigzag delta), entry types
    for node in &p.dir_nodes {
        write_varint(&mut out, node.entries.len() as u64);
    }
    out.extend_from_slice(&names_section);
    for node in &p.dir_nodes {
        let mut prev = 0u64;
        for entry in &node.entries {
            write_varint(&mut out, delta_zz(entry.inode_number, prev));
            prev = entry.inode_number;
        }
    }
    for node in &p.dir_nodes {
        for entry in &node.entries {
            out.push(entry.entry_type);
        }
    }
    // shared inline table: count, lengths, bytes
    if let Some(shared) = &p.shared {
        write_varint(&mut out, shared.len() as u64);
        for entry in shared {
            write_varint(&mut out, entry.len() as u64);
        }
        for entry in shared {
            out.extend_from_slice(entry);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

struct PayloadReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> PayloadReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_u8(&mut self) -> Result<u8, CoreError> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| corrupt("metadata-xform: payload truncated"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_u32_le(&mut self) -> Result<u32, CoreError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| corrupt("metadata-xform: payload offset overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| corrupt("metadata-xform: payload truncated"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_varint(&mut self) -> Result<u64, CoreError> {
        let mut result = 0u64;
        for i in 0..10u32 {
            let byte = self.read_u8()?;
            let low = u64::from(byte & 0x7F);
            if i == 9 && (byte & 0x80 != 0 || low > 1) {
                return Err(corrupt("metadata-xform: varint overflow"));
            }
            result |= low << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(result);
            }
        }
        Err(corrupt("metadata-xform: varint too long"))
    }

    fn read_varints(&mut self, count: usize) -> Result<Vec<u64>, CoreError> {
        // Each varint occupies at least one byte: reject counts that
        // cannot fit before allocating.
        if count > self.remaining() {
            return Err(corrupt("metadata-xform: column count exceeds payload"));
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_varint()?);
        }
        Ok(out)
    }

    fn read_u32_varints(&mut self, count: usize) -> Result<Vec<u32>, CoreError> {
        let values = self.read_varints(count)?;
        let mut out = Vec::with_capacity(values.len());
        for value in values {
            out.push(
                u32::try_from(value).map_err(|_| corrupt("metadata-xform: value exceeds u32"))?,
            );
        }
        Ok(out)
    }

    fn read_usize_varints(&mut self, count: usize) -> Result<Vec<usize>, CoreError> {
        let values = self.read_varints(count)?;
        let mut out = Vec::with_capacity(values.len());
        for value in values {
            out.push(
                usize::try_from(value)
                    .map_err(|_| corrupt("metadata-xform: length exceeds usize"))?,
            );
        }
        Ok(out)
    }
}

/// Sum a length column, rejecting `usize` overflow; the caller then
/// checks the total against `remaining()`.
fn checked_sum(lengths: &[usize]) -> Result<usize, CoreError> {
    let mut total = 0usize;
    for &len in lengths {
        total = total
            .checked_add(len)
            .ok_or_else(|| corrupt("metadata-xform: length sum overflow"))?;
    }
    Ok(total)
}

fn checked_mul(a: usize, b: usize) -> Result<usize, CoreError> {
    a.checked_mul(b)
        .ok_or_else(|| corrupt("metadata-xform: size overflow"))
}

fn decode_payload(payload: &[u8], expected: usize) -> Result<Vec<u8>, CoreError> {
    let mut r = PayloadReader::new(payload);
    let n_u32 = r.read_u32_le()?;
    let dn_u32 = r.read_u32_le()?;
    let meta_flags = r.read_u8()?;
    let reserved = r.read_u8()?;
    if reserved != 0 {
        return Err(corrupt("metadata-xform: reserved header byte nonzero"));
    }
    let n = usize::try_from(n_u32).map_err(|_| corrupt("metadata-xform: inode count > usize"))?;
    let dn =
        usize::try_from(dn_u32).map_err(|_| corrupt("metadata-xform: dir node count > usize"))?;

    // flags
    let flags = r.read_bytes(n)?.to_vec();

    // inode numbers (zigzag delta varints seeded 0)
    if n > r.remaining() {
        return Err(corrupt("metadata-xform: inode count exceeds payload"));
    }
    let mut numbers = Vec::with_capacity(n);
    let mut prev = 0u64;
    for _ in 0..n {
        prev = undo_delta_zz(r.read_varint()?, prev);
        numbers.push(prev);
    }
    let modes = r.read_u32_varints(n)?;
    let uids = r.read_u32_varints(n)?;
    let gids = r.read_u32_varints(n)?;
    let nlinks = r.read_u32_varints(n)?;

    // mtime fixed-width delta column
    if checked_mul(n, 8)? > r.remaining() {
        return Err(corrupt("metadata-xform: mtime column exceeds payload"));
    }
    let mut mtimes = Vec::with_capacity(n);
    let mut prev = 0u64;
    for _ in 0..n {
        let bytes = r.read_bytes(8)?;
        let z = u64::from_le_bytes(bytes.try_into().expect("8-byte slice"));
        prev = undo_delta_zz(z, prev);
        mtimes.push(prev);
    }

    // ctime: equal to mtime unless the bitmap bit is set
    let mut ctimes = mtimes.clone();
    if meta_flags & MFLAG_CTIME_ALL_EQUAL == 0 {
        let bitset_len = n.div_ceil(8);
        let bits = r.read_bytes(bitset_len)?.to_vec();
        for (idx, ctime) in ctimes.iter_mut().enumerate() {
            if bits[idx >> 3] & (1 << (idx & 7)) != 0 {
                let bytes = r.read_bytes(8)?;
                let z = u64::from_le_bytes(bytes.try_into().expect("8-byte slice"));
                *ctime = mtimes[idx].wrapping_add(unzigzag(z) as u64);
            }
        }
    }

    // atime deltas
    let atime_count = flags.iter().filter(|&&f| f & INODE_FLAG_ATIME != 0).count();
    if checked_mul(atime_count, 8)? > r.remaining() {
        return Err(corrupt("metadata-xform: atime column exceeds payload"));
    }
    let mut atimes = vec![0u64; n];
    for (idx, slot) in atimes.iter_mut().enumerate() {
        if flags[idx] & INODE_FLAG_ATIME != 0 {
            let bytes = r.read_bytes(8)?;
            let z = u64::from_le_bytes(bytes.try_into().expect("8-byte slice"));
            *slot = mtimes[idx].wrapping_add(unzigzag(z) as u64);
        }
    }

    // xattr blocks
    let xattr_count = flags
        .iter()
        .filter(|&&f| f & INODE_FLAG_HAS_XATTRS != 0)
        .count();
    let xattr_lens = r.read_usize_varints(xattr_count)?;
    let xattr_total = checked_sum(&xattr_lens)?;
    if xattr_total > r.remaining() {
        return Err(corrupt("metadata-xform: xattr data exceeds payload"));
    }
    let xattr_data = r.read_bytes(xattr_total)?;

    // content-handle columns: counts derived from modes + flags
    let mut shared_inodes = 0usize;
    let mut inline_inodes = 0usize;
    let mut slice_inodes = 0usize;
    let mut dir_inodes = 0usize;
    let mut symlink_inodes = 0usize;
    let mut dev_pipe_inodes = 0usize;
    for idx in 0..n {
        match reg_kind(modes[idx], flags[idx]) {
            RegKind::Shared => shared_inodes += 1,
            RegKind::Inline => inline_inodes += 1,
            RegKind::Slices => slice_inodes += 1,
            RegKind::NotRegular => match modes[idx] & S_IFMT {
                S_IFDIR => dir_inodes += 1,
                S_IFLNK => symlink_inodes += 1,
                S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK => dev_pipe_inodes += 1,
                _ => return Err(corrupt("metadata-xform: unknown file type in payload")),
            },
        }
    }
    let shared_idxs = r.read_u32_varints(shared_inodes)?;
    let inline_lens = r.read_usize_varints(inline_inodes)?;
    let inline_total = checked_sum(&inline_lens)?;
    if inline_total > r.remaining() {
        return Err(corrupt("metadata-xform: inline data exceeds payload"));
    }
    let inline_data = r.read_bytes(inline_total)?;

    // slice maps
    let slice_counts = r.read_usize_varints(slice_inodes)?;
    let mut slice_total = 0usize;
    for &c in &slice_counts {
        slice_total = slice_total
            .checked_add(c)
            .ok_or_else(|| corrupt("metadata-xform: slice total overflow"))?;
    }
    let mut slice_lens: Vec<u64> = Vec::new();
    let mut drop_table: &[u8] = &[];
    let mut drop_idx: Vec<u32> = Vec::new();
    let mut drop_starts: Vec<u32> = Vec::new();
    let mut drop_lens: Option<Vec<u32>> = None;
    if slice_total > 0 {
        slice_lens = r.read_varints(slice_total)?;
        let drop_count = usize::try_from(r.read_varint()?)
            .map_err(|_| corrupt("metadata-xform: drop id count > usize"))?;
        let table_bytes = checked_mul(drop_count, 32)?;
        if table_bytes > r.remaining() {
            return Err(corrupt("metadata-xform: drop id table exceeds payload"));
        }
        drop_table = r.read_bytes(table_bytes)?;
        drop_idx = r.read_u32_varints(slice_total)?;
        for &idx in &drop_idx {
            if idx as usize >= drop_count {
                return Err(corrupt("metadata-xform: drop id index out of range"));
            }
        }
        let start_bytes = checked_mul(slice_total, 4)?;
        if start_bytes > r.remaining() {
            return Err(corrupt("metadata-xform: drop_start column exceeds payload"));
        }
        let mut starts = Vec::with_capacity(slice_total);
        for _ in 0..slice_total {
            starts.push(r.read_u32_le()?);
        }
        drop_starts = starts;
        if meta_flags & MFLAG_DROP_LEN_EQ_SLICE_LEN == 0 {
            drop_lens = Some(r.read_u32_varints(slice_total)?);
        }
    }

    // directory node hashes
    let dir_hash_bytes = checked_mul(dir_inodes, 32)?;
    if dir_hash_bytes > r.remaining() {
        return Err(corrupt("metadata-xform: dir hashes exceed payload"));
    }
    let dir_hashes = r.read_bytes(dir_hash_bytes)?;

    // symlink targets
    let symlink_lens = r.read_usize_varints(symlink_inodes)?;
    let symlink_total = checked_sum(&symlink_lens)?;
    if symlink_total > r.remaining() {
        return Err(corrupt("metadata-xform: symlink data exceeds payload"));
    }
    let symlink_data = r.read_bytes(symlink_total)?;

    // devices / pipes
    let dev_vals = r.read_varints(dev_pipe_inodes)?;

    // directory nodes
    let entry_counts = r.read_usize_varints(dn)?;
    let mut entry_total = 0usize;
    for &c in &entry_counts {
        entry_total = entry_total
            .checked_add(c)
            .ok_or_else(|| corrupt("metadata-xform: entry total overflow"))?;
    }
    if entry_total > r.remaining() {
        return Err(corrupt("metadata-xform: entry count exceeds payload"));
    }
    let front_coded = meta_flags & MFLAG_NAMES_FRONT_CODED != 0;
    let mut name_lens: Vec<usize> = Vec::new();
    let mut prefix_lens: Vec<usize> = Vec::new();
    let mut suffix_lens: Vec<usize> = Vec::new();
    let mut names_data: &[u8] = &[];
    if front_coded {
        prefix_lens = r.read_usize_varints(entry_total)?;
        suffix_lens = r.read_usize_varints(entry_total)?;
        let suffix_total = checked_sum(&suffix_lens)?;
        if suffix_total > r.remaining() {
            return Err(corrupt("metadata-xform: name suffixes exceed payload"));
        }
        names_data = r.read_bytes(suffix_total)?;
    } else {
        name_lens = r.read_usize_varints(entry_total)?;
        let names_total = checked_sum(&name_lens)?;
        if names_total > r.remaining() {
            return Err(corrupt("metadata-xform: names exceed payload"));
        }
        names_data = r.read_bytes(names_total)?;
    }
    // dir entry inode numbers: per-node zigzag delta varints
    if entry_total > r.remaining() {
        return Err(corrupt("metadata-xform: dir inode column exceeds payload"));
    }
    let mut dir_inos = Vec::with_capacity(entry_total);
    for &c in &entry_counts {
        let mut prev = 0u64;
        for _ in 0..c {
            prev = undo_delta_zz(r.read_varint()?, prev);
            dir_inos.push(prev);
        }
    }
    let dir_types = r.read_bytes(entry_total)?.to_vec();

    // shared inline table
    let shared_table = if meta_flags & MFLAG_SHARED_TABLE != 0 {
        let count = usize::try_from(r.read_varint()?)
            .map_err(|_| corrupt("metadata-xform: shared count > usize"))?;
        let lens = r.read_usize_varints(count)?;
        let total = checked_sum(&lens)?;
        if total > r.remaining() {
            return Err(corrupt("metadata-xform: shared data exceeds payload"));
        }
        let data = r.read_bytes(total)?;
        Some((lens, data))
    } else {
        None
    };

    if r.remaining() != 0 {
        return Err(corrupt("metadata-xform: trailing bytes after payload"));
    }

    // ---- rebuild the exact v0.1 metadata blob ----
    let mut out = Vec::with_capacity(expected.min(payload.len().saturating_mul(4)));
    out.extend_from_slice(&n_u32.to_le_bytes());
    let mut shared_pos = 0usize;
    let mut inline_pos = 0usize;
    let mut inline_off = 0usize;
    let mut xattr_pos = 0usize;
    let mut xattr_off = 0usize;
    let mut slice_inode_pos = 0usize;
    let mut slice_pos = 0usize;
    let mut dir_pos = 0usize;
    let mut sym_pos = 0usize;
    let mut sym_off = 0usize;
    let mut dev_pos = 0usize;
    for idx in 0..n {
        out.extend_from_slice(&numbers[idx].to_le_bytes());
        out.extend_from_slice(&modes[idx].to_le_bytes());
        out.extend_from_slice(&uids[idx].to_le_bytes());
        out.extend_from_slice(&gids[idx].to_le_bytes());
        out.extend_from_slice(&mtimes[idx].to_le_bytes());
        out.extend_from_slice(&ctimes[idx].to_le_bytes());
        out.extend_from_slice(&nlinks[idx].to_le_bytes());
        out.push(flags[idx]);
        if flags[idx] & INODE_FLAG_ATIME != 0 {
            out.extend_from_slice(&atimes[idx].to_le_bytes());
        }
        if flags[idx] & INODE_FLAG_HAS_XATTRS != 0 {
            let len = *xattr_lens
                .get(xattr_pos)
                .ok_or_else(|| corrupt("metadata-xform: xattr length underrun"))?;
            let end = xattr_off
                .checked_add(len)
                .ok_or_else(|| corrupt("metadata-xform: xattr offset overflow"))?;
            let block = xattr_data
                .get(xattr_off..end)
                .ok_or_else(|| corrupt("metadata-xform: xattr data underrun"))?;
            out.extend_from_slice(block);
            xattr_pos += 1;
            xattr_off = end;
        }
        match reg_kind(modes[idx], flags[idx]) {
            RegKind::Shared => {
                let v = *shared_idxs
                    .get(shared_pos)
                    .ok_or_else(|| corrupt("metadata-xform: shared index underrun"))?;
                out.extend_from_slice(&v.to_le_bytes());
                shared_pos += 1;
            }
            RegKind::Inline => {
                let len = *inline_lens
                    .get(inline_pos)
                    .ok_or_else(|| corrupt("metadata-xform: inline length underrun"))?;
                let end = inline_off
                    .checked_add(len)
                    .ok_or_else(|| corrupt("metadata-xform: inline offset overflow"))?;
                let data = inline_data
                    .get(inline_off..end)
                    .ok_or_else(|| corrupt("metadata-xform: inline data underrun"))?;
                let len_u32 = u32::try_from(len)
                    .map_err(|_| corrupt("metadata-xform: inline length exceeds u32"))?;
                out.extend_from_slice(&len_u32.to_le_bytes());
                out.extend_from_slice(data);
                inline_pos += 1;
                inline_off = end;
            }
            RegKind::Slices => {
                let count = *slice_counts
                    .get(slice_inode_pos)
                    .ok_or_else(|| corrupt("metadata-xform: slice count underrun"))?;
                let count_u32 = u32::try_from(count)
                    .map_err(|_| corrupt("metadata-xform: slice count exceeds u32"))?;
                out.extend_from_slice(&count_u32.to_le_bytes());
                slice_inode_pos += 1;
                let mut file_start = 0u64;
                for _ in 0..count {
                    let len = *slice_lens
                        .get(slice_pos)
                        .ok_or_else(|| corrupt("metadata-xform: slice length underrun"))?;
                    let file_end = file_start
                        .checked_add(len)
                        .ok_or_else(|| corrupt("metadata-xform: slice end overflow"))?;
                    out.extend_from_slice(&file_start.to_le_bytes());
                    out.extend_from_slice(&file_end.to_le_bytes());
                    let di = *drop_idx
                        .get(slice_pos)
                        .ok_or_else(|| corrupt("metadata-xform: drop index underrun"))?
                        as usize;
                    let dbytes = drop_table
                        .get(di * 32..di * 32 + 32)
                        .ok_or_else(|| corrupt("metadata-xform: drop id table underrun"))?;
                    out.extend_from_slice(dbytes);
                    let ds = *drop_starts
                        .get(slice_pos)
                        .ok_or_else(|| corrupt("metadata-xform: drop_start underrun"))?;
                    out.extend_from_slice(&ds.to_le_bytes());
                    let dl = match &drop_lens {
                        Some(lens) => *lens
                            .get(slice_pos)
                            .ok_or_else(|| corrupt("metadata-xform: drop_len underrun"))?,
                        None => u32::try_from(len)
                            .map_err(|_| corrupt("metadata-xform: derived drop_len exceeds u32"))?,
                    };
                    out.extend_from_slice(&dl.to_le_bytes());
                    file_start = file_end;
                    slice_pos += 1;
                }
            }
            RegKind::NotRegular => match modes[idx] & S_IFMT {
                S_IFDIR => {
                    let off = dir_pos * 32;
                    let hash = dir_hashes
                        .get(off..off + 32)
                        .ok_or_else(|| corrupt("metadata-xform: dir hash underrun"))?;
                    out.extend_from_slice(hash);
                    dir_pos += 1;
                }
                S_IFLNK => {
                    let len = *symlink_lens
                        .get(sym_pos)
                        .ok_or_else(|| corrupt("metadata-xform: symlink length underrun"))?;
                    let end = sym_off
                        .checked_add(len)
                        .ok_or_else(|| corrupt("metadata-xform: symlink offset overflow"))?;
                    let target = symlink_data
                        .get(sym_off..end)
                        .ok_or_else(|| corrupt("metadata-xform: symlink data underrun"))?;
                    let len_u32 = u32::try_from(len)
                        .map_err(|_| corrupt("metadata-xform: symlink length exceeds u32"))?;
                    out.extend_from_slice(&len_u32.to_le_bytes());
                    out.extend_from_slice(target);
                    sym_pos += 1;
                    sym_off = end;
                }
                S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK => {
                    let v = *dev_vals
                        .get(dev_pos)
                        .ok_or_else(|| corrupt("metadata-xform: device value underrun"))?;
                    out.extend_from_slice(&v.to_le_bytes());
                    dev_pos += 1;
                }
                _ => return Err(corrupt("metadata-xform: unknown file type in payload")),
            },
        }
    }
    out.extend_from_slice(&dn_u32.to_le_bytes());

    // directory nodes
    let mut ino_pos = 0usize;
    let mut name_off = 0usize;
    let mut name_buf: Vec<u8> = Vec::new();
    for &count in &entry_counts {
        out.push(1u8); // node_version
        let count_u32 =
            u32::try_from(count).map_err(|_| corrupt("metadata-xform: entry count exceeds u32"))?;
        out.extend_from_slice(&count_u32.to_le_bytes());
        name_buf.clear();
        for _ in 0..count {
            if front_coded {
                let prefix = *prefix_lens
                    .get(ino_pos)
                    .ok_or_else(|| corrupt("metadata-xform: name prefix underrun"))?;
                let suffix = *suffix_lens
                    .get(ino_pos)
                    .ok_or_else(|| corrupt("metadata-xform: name suffix underrun"))?;
                if prefix > name_buf.len() {
                    return Err(corrupt("metadata-xform: name prefix out of range"));
                }
                let end = name_off
                    .checked_add(suffix)
                    .ok_or_else(|| corrupt("metadata-xform: name offset overflow"))?;
                let tail = names_data
                    .get(name_off..end)
                    .ok_or_else(|| corrupt("metadata-xform: name suffix underrun"))?;
                name_buf.truncate(prefix);
                name_buf.extend_from_slice(tail);
                name_off = end;
                let len_u32 = u32::try_from(name_buf.len())
                    .map_err(|_| corrupt("metadata-xform: name exceeds u32"))?;
                out.extend_from_slice(&len_u32.to_le_bytes());
                out.extend_from_slice(&name_buf);
            } else {
                let len = *name_lens
                    .get(ino_pos)
                    .ok_or_else(|| corrupt("metadata-xform: name length underrun"))?;
                let end = name_off
                    .checked_add(len)
                    .ok_or_else(|| corrupt("metadata-xform: name offset overflow"))?;
                let name = names_data
                    .get(name_off..end)
                    .ok_or_else(|| corrupt("metadata-xform: name data underrun"))?;
                let len_u32 =
                    u32::try_from(len).map_err(|_| corrupt("metadata-xform: name exceeds u32"))?;
                out.extend_from_slice(&len_u32.to_le_bytes());
                out.extend_from_slice(name);
                name_off = end;
            }
            let ino = *dir_inos
                .get(ino_pos)
                .ok_or_else(|| corrupt("metadata-xform: dir inode underrun"))?;
            out.extend_from_slice(&ino.to_le_bytes());
            let entry_type = *dir_types
                .get(ino_pos)
                .ok_or_else(|| corrupt("metadata-xform: entry type underrun"))?;
            out.push(entry_type);
            ino_pos += 1;
        }
    }

    // shared inline table
    if let Some((lens, data)) = shared_table {
        let count_u32 = u32::try_from(lens.len())
            .map_err(|_| corrupt("metadata-xform: shared count exceeds u32"))?;
        out.extend_from_slice(&count_u32.to_le_bytes());
        let mut off = 0usize;
        for &len in &lens {
            let end = off
                .checked_add(len)
                .ok_or_else(|| corrupt("metadata-xform: shared offset overflow"))?;
            let entry = data
                .get(off..end)
                .ok_or_else(|| corrupt("metadata-xform: shared data underrun"))?;
            let len_u32 = u32::try_from(len)
                .map_err(|_| corrupt("metadata-xform: shared length exceeds u32"))?;
            out.extend_from_slice(&len_u32.to_le_bytes());
            out.extend_from_slice(entry);
            off = end;
        }
    }

    if out.len() != expected {
        return Err(corrupt(format!(
            "metadata-xform: reconstructed {} bytes, expected {expected}",
            out.len()
        )));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Container
// ---------------------------------------------------------------------------

fn encode_inner(plaintext: &[u8], tunables: &CodecTunables) -> Result<Vec<u8>, CoreError> {
    let plaintext_len =
        u32::try_from(plaintext.len()).map_err(|_| corrupt("metadata-xform: input exceeds u32"))?;
    let (mode, payload) = match parse_blob(plaintext) {
        Ok(parsed) => (MODE_COLUMNAR, encode_payload(&parsed, tunables)),
        Err(_) => (MODE_RAW, plaintext.to_vec()),
    };
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| corrupt("metadata-xform: payload exceeds u32"))?;
    let compressed = crate::codec::compress_with_tunables(CODEC_XZ, &payload, tunables)?;
    let mut out = Vec::with_capacity(HEADER_LEN + compressed.len());
    out.extend_from_slice(MAGIC);
    out.push(mode);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&compressed);
    Ok(out)
}

fn decode_inner(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < HEADER_LEN || &compressed[..4] != MAGIC {
        return Err(corrupt("metadata-xform: bad magic or truncated header"));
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
            "metadata-xform: container plaintext_len {plaintext_len} != expected {expected_len}"
        )));
    }
    let expected = usize::try_from(expected_len)
        .map_err(|_| corrupt("metadata-xform: expected length exceeds usize"))?;
    let payload_len_us = usize::try_from(payload_len)
        .map_err(|_| corrupt("metadata-xform: payload length exceeds usize"))?;
    // Sanity bound: the columnar payload is at most ~1.2× the blob
    // (varints replace the 41-byte prefix; raw mode is 1×). Reject an
    // absurd declared length before handing it to the decoder.
    if payload_len_us > expected.saturating_mul(2).saturating_add(65536) {
        return Err(corrupt(format!(
            "metadata-xform: payload_len {payload_len_us} out of range for expected {expected}"
        )));
    }
    let payload = crate::codec::decompress(CODEC_XZ, &compressed[HEADER_LEN..], payload_len)?;
    match mode {
        MODE_COLUMNAR => decode_payload(&payload, expected),
        MODE_RAW => {
            if payload.len() != expected {
                return Err(corrupt(format!(
                    "metadata-xform: raw payload {} bytes != expected {expected}",
                    payload.len()
                )));
            }
            Ok(payload)
        }
        _ => Err(corrupt("metadata-xform: unknown container mode")),
    }
}

/// Metadata-blob columnar transform codec (id `0x29`).
pub struct MetadataXformCodec;

impl Codec for MetadataXformCodec {
    fn id(&self) -> u8 {
        super::CODEC_METADATA_XFORM
    }

    fn name(&self) -> &'static str {
        "metadata-xform"
    }

    fn min_compress_size(&self) -> usize {
        64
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress_with_tunables, decompress};
    use crate::inode::{ContentHandle, Inode};
    use crate::metadata::parse_metadata_blob;

    fn put_inode_fixed(
        out: &mut Vec<u8>,
        number: u64,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: u64,
        ctime: u64,
        nlink: u32,
        flags: u8,
    ) {
        out.extend_from_slice(&number.to_le_bytes());
        out.extend_from_slice(&mode.to_le_bytes());
        out.extend_from_slice(&uid.to_le_bytes());
        out.extend_from_slice(&gid.to_le_bytes());
        out.extend_from_slice(&mtime.to_le_bytes());
        out.extend_from_slice(&ctime.to_le_bytes());
        out.extend_from_slice(&nlink.to_le_bytes());
        out.push(flags);
    }

    /// Build a metadata blob with two inline regular files (one with
    /// xattrs, one differing ctime), a symlink, a device, and a root
    /// directory node with sorted entries.
    fn sample_blob(ctime_equal: bool) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&4u32.to_le_bytes()); // inode_count

        // inode 1: regular file, inline data, xattrs
        put_inode_fixed(
            &mut blob,
            1,
            S_IFREG | 0o644,
            501,
            20,
            1_700_000_000_000_000_111,
            if ctime_equal {
                1_700_000_000_000_000_111
            } else {
                1_700_000_000_000_000_999
            },
            1,
            INODE_FLAG_INLINE_DATA | INODE_FLAG_HAS_XATTRS,
        );
        let xattrs: Vec<(u8, &str, &[u8])> = vec![
            (0x00, "user.one", b"alpha"),
            (0x02, "limnifs.meta.birthtime", &[1, 2, 3, 4, 5, 6, 7, 8]),
        ];
        blob.extend_from_slice(&(xattrs.len() as u32).to_le_bytes());
        for (ns, key, value) in &xattrs {
            blob.push(*ns);
            blob.extend_from_slice(&(key.len() as u32).to_le_bytes());
            blob.extend_from_slice(key.as_bytes());
            blob.extend_from_slice(&(value.len() as u32).to_le_bytes());
            blob.extend_from_slice(value);
        }
        blob.extend_from_slice(&5u32.to_le_bytes());
        blob.extend_from_slice(b"hello");

        // inode 2: regular file, inline data, no xattrs
        put_inode_fixed(
            &mut blob,
            2,
            S_IFREG | 0o600,
            501,
            20,
            1_700_000_000_000_000_222,
            if ctime_equal {
                1_700_000_000_000_000_222
            } else {
                1_700_000_000_000_000_222
            },
            1,
            INODE_FLAG_INLINE_DATA,
        );
        blob.extend_from_slice(&0u32.to_le_bytes());

        // inode 3: symlink
        put_inode_fixed(
            &mut blob,
            3,
            S_IFLNK | 0o777,
            501,
            20,
            1_700_000_000_000_000_333,
            1_700_000_000_000_000_333,
            1,
            0,
        );
        blob.extend_from_slice(&7u32.to_le_bytes());
        blob.extend_from_slice(b"target1");

        // inode 4: root directory
        put_inode_fixed(
            &mut blob,
            4,
            S_IFDIR | 0o755,
            501,
            20,
            1_700_000_000_000_000_444,
            1_700_000_000_000_000_444,
            2,
            0,
        );
        let mut dir_node = Vec::new();
        dir_node.push(1u8);
        dir_node.extend_from_slice(&3u32.to_le_bytes());
        for (name, ino, et) in [("a.txt", 1u64, 1u8), ("b.txt", 2, 1), ("link", 3, 3)] {
            dir_node.extend_from_slice(&(name.len() as u32).to_le_bytes());
            dir_node.extend_from_slice(name.as_bytes());
            dir_node.extend_from_slice(&ino.to_le_bytes());
            dir_node.push(et);
        }
        let dir_hash = crate::merkle::hash_section(&dir_node);
        blob.extend_from_slice(&dir_hash);

        blob.extend_from_slice(&1u32.to_le_bytes()); // dir_node_count
        blob.extend_from_slice(&dir_node);
        blob
    }

    /// Slice-map + shared-inline + directory-race blob.
    fn slice_blob() -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&3u32.to_le_bytes()); // inode_count

        // inode 10: regular, shared inline idx 0
        put_inode_fixed(
            &mut blob,
            10,
            S_IFREG | 0o644,
            0,
            0,
            5,
            5,
            1,
            INODE_FLAG_INLINE_DATA | INODE_FLAG_SHARED_INLINE,
        );
        blob.extend_from_slice(&0u32.to_le_bytes());

        // inode 11: regular, slice map with two contiguous slices
        put_inode_fixed(&mut blob, 11, S_IFREG | 0o644, 0, 0, 6, 7, 1, 0);
        blob.extend_from_slice(&2u32.to_le_bytes());
        let drop_a = [0xAAu8; 32];
        let drop_b = [0xBBu8; 32];
        for (start, end, drop, dstart, dlen) in [
            (0u64, 100u64, drop_a, 0u32, 100u32),
            (100u64, 250u64, drop_a, 100u32, 150u32),
        ] {
            blob.extend_from_slice(&start.to_le_bytes());
            blob.extend_from_slice(&end.to_le_bytes());
            blob.extend_from_slice(&drop);
            blob.extend_from_slice(&dstart.to_le_bytes());
            blob.extend_from_slice(&dlen.to_le_bytes());
        }

        // inode 12: root dir
        put_inode_fixed(&mut blob, 12, S_IFDIR | 0o755, 0, 0, 8, 8, 2, 0);
        blob.extend_from_slice(&[0x33u8; 32]);

        blob.extend_from_slice(&1u32.to_le_bytes()); // dir_node_count
        let mut dir_node = Vec::new();
        dir_node.push(1u8);
        dir_node.extend_from_slice(&2u32.to_le_bytes());
        for (name, ino, et) in [("blob.bin", 11u64, 1u8), ("tiny.txt", 10, 1)] {
            dir_node.extend_from_slice(&(name.len() as u32).to_le_bytes());
            dir_node.extend_from_slice(name.as_bytes());
            dir_node.extend_from_slice(&ino.to_le_bytes());
            dir_node.push(et);
        }
        blob.extend_from_slice(&dir_node);

        // shared inline table (one entry, matching inode 10)
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&5u32.to_le_bytes());
        blob.extend_from_slice(b"shared");
        blob
    }

    fn round_trip(blob: &[u8]) -> Vec<u8> {
        let codec = MetadataXformCodec;
        let compressed = codec.compress(blob).expect("compress");
        let recovered = decompress(
            crate::codec::CODEC_METADATA_XFORM,
            &compressed,
            u32::try_from(blob.len()).expect("fits u32"),
        )
        .expect("decompress");
        assert_eq!(recovered, blob, "byte-exact round trip");
        compressed
    }

    #[test]
    fn round_trips_sample_blob_with_xattrs_and_ctime_variants() {
        let equal = sample_blob(true);
        let compressed = round_trip(&equal);
        assert!(compressed.len() < equal.len(), "sample compresses");
        let differing = sample_blob(false);
        round_trip(&differing);
        // The parsed view agrees with the core parser.
        let mut cursor = ManifestCursor::new(&equal);
        let parsed = parse_metadata_blob(&mut cursor).expect("core parse");
        assert_eq!(parsed.inodes.len(), 4);
        assert!(matches!(
            parsed.inodes[0].content_handle,
            ContentHandle::InlineData(_)
        ));
        assert_eq!(parsed.inodes[0].xattrs.len(), 2);
    }

    #[test]
    fn round_trips_slice_maps_shared_inline_and_drop_len_mismatch() {
        let blob = slice_blob();
        let compressed = round_trip(&blob);
        assert!(
            compressed.windows(4).any(|w| w == MAGIC),
            "container magic present"
        );
        // Break the drop_len == slice_len invariant on one slice: the
        // explicit drop-len column path must round-trip too.
        let mut mismatched = blob.clone();
        // Locate the first slice's drop_len (the last 4 bytes before the
        // second slice's file_start = 100). Simpler: rebuild by flipping
        // the second slice's drop_len in the encoded blob.
        let mut fixed = mismatched.clone();
        let pos = fixed
            .windows(8)
            .position(|w| w == 250u64.to_le_bytes())
            .expect("second slice end");
        // second slice: [start 8][end 8][drop id 32][drop_start 4][drop_len 4]
        let dl_pos = pos + 8 + 32 + 4 + 4;
        fixed[dl_pos..dl_pos + 4].copy_from_slice(&149u32.to_le_bytes());
        mismatched = fixed;
        round_trip(&mismatched);
    }

    #[test]
    fn round_trips_front_coded_and_plain_names() {
        // Many sorted numeric names trigger the front-coded choice;
        // repeated names across nodes favor plain. Build both and
        // round-trip.
        let mut blob = Vec::new();
        let n = 400u32;
        blob.extend_from_slice(&(n + 1).to_le_bytes());
        for i in 0..n {
            put_inode_fixed(
                &mut blob,
                u64::from(i) + 1,
                S_IFREG | 0o644,
                0,
                0,
                1_700_000_000_000_000_000 + u64::from(i) * 65_537,
                1_700_000_000_000_000_000 + u64::from(i) * 65_537,
                1,
                INODE_FLAG_INLINE_DATA,
            );
            blob.extend_from_slice(&0u32.to_le_bytes());
        }
        put_inode_fixed(
            &mut blob,
            u64::from(n) + 1,
            S_IFDIR | 0o755,
            0,
            0,
            0,
            0,
            2,
            0,
        );
        let mut dir_node = Vec::new();
        dir_node.push(1u8);
        dir_node.extend_from_slice(&n.to_le_bytes());
        let mut names: Vec<String> = (0..n).map(|i| format!("{i}.txt")).collect();
        names.sort();
        for (i, name) in names.iter().enumerate() {
            dir_node.extend_from_slice(&(name.len() as u32).to_le_bytes());
            dir_node.extend_from_slice(name.as_bytes());
            dir_node.extend_from_slice(&(u64::try_from(i).unwrap() + 1).to_le_bytes());
            dir_node.push(1u8);
        }
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&dir_node);
        let compressed = round_trip(&blob);
        // The compressed container should be far smaller than the raw
        // blob: the timestamp + name columns compress to a fraction.
        assert!(
            compressed.len() < blob.len() / 4,
            "{} vs {}",
            compressed.len(),
            blob.len()
        );
    }

    #[test]
    fn raw_mode_round_trips_unparseable_input() {
        // Not a metadata blob at all: falls back to MODE_RAW and still
        // round-trips byte-exact through the XZ stream.
        let input = b"definitely not a metadata blob".repeat(20);
        let codec = MetadataXformCodec;
        let compressed = codec.compress(&input).expect("compress");
        assert_eq!(compressed[4], MODE_RAW);
        let recovered = codec
            .decompress(&compressed, u32::try_from(input.len()).expect("fits"))
            .expect("decompress");
        assert_eq!(recovered, input);
    }

    #[test]
    fn empty_blob_round_trips() {
        let blob = [0u8; 8]; // inode_count 0, dir_node_count 0
        round_trip(&blob);
    }

    #[test]
    fn rejects_malformed_container() {
        let blob = sample_blob(true);
        let compressed = MetadataXformCodec.compress(&blob).expect("compress");
        let expected = u32::try_from(blob.len()).expect("fits");
        assert!(MetadataXformCodec
            .decompress(b"NOPE0000000000000", expected)
            .is_err());
        assert!(MetadataXformCodec
            .decompress(&compressed[..HEADER_LEN - 1], expected)
            .is_err());
        assert!(MetadataXformCodec
            .decompress(&compressed, expected + 1)
            .is_err());
        let mut bad_mode = compressed.clone();
        bad_mode[4] = 9;
        assert!(MetadataXformCodec.decompress(&bad_mode, expected).is_err());
    }

    #[test]
    fn min_compress_size_and_id_and_name() {
        let codec = MetadataXformCodec;
        assert_eq!(codec.id(), super::super::CODEC_METADATA_XFORM);
        assert_eq!(codec.name(), "metadata-xform");
        assert_eq!(codec.id(), 0x29);
    }

    #[test]
    fn timestamp_column_compresses_well() {
        // 2,000 files with distinct nanosecond mtimes in traversal
        // order, spaced by a small repeating delta pattern (the
        // tiny-files corpus shape: ~65 µs steps, few distinct deltas):
        // the columnar payload must compress far below the raw
        // metadata blob (the #450 lever).
        let mut blob = Vec::new();
        let n = 2_000u32;
        blob.extend_from_slice(&(n + 1).to_le_bytes());
        let mut t = 1_797_174_884_000_000_000u64;
        for i in 0..n {
            let delta = 65_000 + u64::from((i * 37) % 16) * 97;
            t = t.wrapping_add(delta);
            put_inode_fixed(
                &mut blob,
                u64::from(i) + 2,
                S_IFREG | 0o644,
                502,
                20,
                t,
                t,
                1,
                INODE_FLAG_INLINE_DATA,
            );
            blob.extend_from_slice(&4u32.to_le_bytes());
            blob.extend_from_slice(b"abc\n");
        }
        put_inode_fixed(&mut blob, 1, S_IFDIR | 0o755, 502, 20, t, t, 2, 0);
        blob.extend_from_slice(&[0u8; 32]); // directory node hash
        let mut dir_node = Vec::new();
        dir_node.push(1u8);
        dir_node.extend_from_slice(&n.to_le_bytes());
        for i in 0..n {
            let name = format!("{i}.txt");
            dir_node.extend_from_slice(&(name.len() as u32).to_le_bytes());
            dir_node.extend_from_slice(name.as_bytes());
            dir_node.extend_from_slice(&(u64::from(i) + 2).to_le_bytes());
            dir_node.push(1u8);
        }
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&dir_node);
        let compressed = round_trip(&blob);
        let flat_xz = compress_with_tunables(
            crate::codec::CODEC_XZ,
            &blob,
            &CodecTunables::from_quality(5),
        )
        .expect("xz");
        assert!(
            compressed.len() < flat_xz.len() / 2,
            "metadata-xform {} B must beat flat xz {} B by >2x",
            compressed.len(),
            flat_xz.len()
        );
    }

    #[test]
    fn deterministic_same_input_same_bytes() {
        let blob = sample_blob(false);
        let codec = MetadataXformCodec;
        let a = codec.compress(&blob).expect("a");
        let b = codec.compress(&blob).expect("b");
        assert_eq!(a, b);
    }

    #[test]
    fn preserves_parsed_inode_fields() {
        let blob = sample_blob(false);
        let compressed = MetadataXformCodec.compress(&blob).expect("compress");
        let recovered = MetadataXformCodec
            .decompress(&compressed, u32::try_from(blob.len()).expect("fits"))
            .expect("decompress");
        let mut c1 = ManifestCursor::new(&blob);
        let mut c2 = ManifestCursor::new(&recovered);
        let b1 = parse_metadata_blob(&mut c1).expect("parse original");
        let b2 = parse_metadata_blob(&mut c2).expect("parse recovered");
        assert_eq!(b1, b2);
        let _: Vec<Inode> = b1.inodes;
    }
}
