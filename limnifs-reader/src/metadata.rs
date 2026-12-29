//! Metadata blob parsing: inodes, directory nodes and the shared
//! inline table (wire-format §4; `bit-level/33`, `34`, `47`).

use std::collections::{BTreeMap, HashMap};

use crate::{b3, corrupt, unsupported, Cur, Result};

pub(crate) const S_IFMT: u32 = 0xF000;
pub(crate) const S_IFREG: u32 = 0x8000;
pub(crate) const S_IFDIR: u32 = 0x4000;
pub(crate) const S_IFLNK: u32 = 0xA000;
pub(crate) const S_IFBLK: u32 = 0x6000;
pub(crate) const S_IFCHR: u32 = 0x2000;
pub(crate) const S_IFIFO: u32 = 0x1000;
pub(crate) const S_IFSOCK: u32 = 0xC000;

const FLAG_ATIME: u8 = 0x01;
const FLAG_HAS_XATTRS: u8 = 0x02;
const FLAG_INLINE_DATA: u8 = 0x04;
const FLAG_SHARED_INLINE: u8 = 0x08;
const FLAG_RESERVED: u8 = 0xF0;

/// Default inline-data ceiling (spec §4.3).
const MAX_INLINE_BYTES: u32 = 4 * 1024;

/// One slice of a regular file: a byte range inside a drop's plaintext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceRef {
    /// Start offset in the file (inclusive).
    pub file_byte_start: u64,
    /// End offset in the file (exclusive).
    pub file_byte_end: u64,
    /// The drop carrying these bytes.
    pub drop_id: [u8; 32],
    /// Start offset inside the drop's plaintext.
    pub drop_byte_start: u32,
    /// Length inside the drop's plaintext.
    pub drop_byte_len: u32,
}

/// Type-dependent inode content handle (§4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// Regular file stored inline in the inode.
    Inline(Vec<u8>),
    /// Regular file content is the shared inline table entry at this
    /// index; [`Metadata::parse`] resolves it to [`Content::Inline`].
    SharedInline(u32),
    /// Regular file stored as a slice map over drops.
    Slices(Vec<SliceRef>),
    /// Directory: the `BLAKE3` of its directory node's wire bytes.
    Directory([u8; 32]),
    /// Symlink target (relative, UTF-8).
    Symlink(String),
    /// Device / pipe / socket (identifier only).
    Special,
}

/// One inode record (§4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    /// Inode number (unique within the image).
    pub number: u64,
    /// POSIX mode bits (file type + permissions).
    pub mode: u32,
    /// Owner uid.
    pub uid: u32,
    /// Owner gid.
    pub gid: u32,
    /// Modification time, ns since the Unix epoch.
    pub mtime_ns: u64,
    /// Inode change time, ns since the Unix epoch.
    pub ctime_ns: u64,
    /// Hard-link count.
    pub nlink: u32,
    /// Content handle.
    pub content: Content,
}

/// One directory entry (`DirEntry` in `bit-level/34`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name (one path component).
    pub name: String,
    /// Referenced inode number.
    pub inode_number: u64,
    /// `1` file, `2` directory, `3` symlink, `4` special.
    pub entry_type: u8,
}

/// One directory node (`bit-level/34`, leaf v1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirNode {
    /// Entries in lexicographic name order.
    pub entries: Vec<DirEntry>,
}

/// Parsed metadata blob (§4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Metadata {
    /// Every inode record.
    pub inodes: Vec<Inode>,
    /// Every directory node record.
    pub dir_nodes: Vec<DirNode>,
}

impl Metadata {
    /// Parse a metadata blob (`[inode_count][inodes][dir_node_count]
    /// [dir_nodes][shared_inline_count?][shared inline entries]`).
    ///
    /// # Errors
    /// [`crate::Error::Corrupt`] on any structural violation,
    /// [`crate::Error::Unsupported`] for a directory node version
    /// other than 1.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self> {
        let mut cur = Cur::new(bytes);
        let inode_count = cur.u32()?;
        if inode_count as usize > cur.remaining() / 42 {
            return Err(corrupt("inode count exceeds the metadata blob size"));
        }
        let mut inodes = Vec::with_capacity(inode_count as usize);
        for _ in 0..inode_count {
            inodes.push(parse_inode(&mut cur)?);
        }
        let dir_node_count = cur.u32()?;
        if dir_node_count as usize > cur.remaining() / 5 {
            return Err(corrupt(
                "directory node count exceeds the metadata blob size",
            ));
        }
        let mut dir_nodes = Vec::with_capacity(dir_node_count as usize);
        for _ in 0..dir_node_count {
            dir_nodes.push(parse_dir_node(&mut cur)?);
        }
        // Shared inline table (present when bytes remain; §4.3).
        if cur.remaining() >= 4 {
            let shared_count = cur.u32()?;
            if shared_count as usize > cur.remaining() / 4 {
                return Err(corrupt("shared inline count exceeds the blob size"));
            }
            let mut table: Vec<Vec<u8>> = Vec::with_capacity(shared_count as usize);
            for _ in 0..shared_count {
                let len = cur.u32()?;
                if len > MAX_INLINE_BYTES {
                    return Err(corrupt(format!(
                        "shared inline entry length {len} exceeds the inline ceiling"
                    )));
                }
                table.push(cur.take(len as usize)?.to_vec());
            }
            for inode in &mut inodes {
                if let Content::SharedInline(index) = inode.content {
                    let data = table.get(index as usize).ok_or_else(|| {
                        corrupt(format!(
                            "inode {}: shared inline index {index} out of range ({} entries)",
                            inode.number,
                            table.len()
                        ))
                    })?;
                    inode.content = Content::Inline(data.clone());
                }
            }
        }
        if inodes
            .iter()
            .any(|i| matches!(i.content, Content::SharedInline(_)))
        {
            return Err(corrupt(
                "shared inline reference without a shared inline table",
            ));
        }
        Ok(Self { inodes, dir_nodes })
    }

    /// Look up an inode by number.
    #[must_use]
    pub fn inode(&self, number: u64) -> Option<&Inode> {
        self.inodes.iter().find(|i| i.number == number)
    }

    /// Hash a directory node's wire bytes (the value a directory
    /// inode's `Content::Directory` carries).
    ///
    /// # Panics
    /// Panics if the entry count or a name length exceeds `u32`
    /// (unreachable for any parsed directory node).
    #[must_use]
    pub fn dir_node_hash(entries: &[DirEntry]) -> [u8; 32] {
        let mut bytes = Vec::new();
        bytes.push(1u8);
        let count = u32::try_from(entries.len()).expect("entry count fits u32");
        bytes.extend_from_slice(&count.to_le_bytes());
        for e in entries {
            let name_len = u32::try_from(e.name.len()).expect("name fits u32");
            bytes.extend_from_slice(&name_len.to_le_bytes());
            bytes.extend_from_slice(e.name.as_bytes());
            bytes.extend_from_slice(&e.inode_number.to_le_bytes());
            bytes.push(e.entry_type);
        }
        b3(&bytes)
    }

    /// The root directory inode: the unique directory inode whose number
    /// no directory entry references.
    #[must_use]
    pub fn root_inode_number(&self) -> Option<u64> {
        let mut referenced = std::collections::HashSet::new();
        for node in &self.dir_nodes {
            for e in &node.entries {
                referenced.insert(e.inode_number);
            }
        }
        let mut it = self
            .inodes
            .iter()
            .filter(|i| i.mode & S_IFMT == S_IFDIR && !referenced.contains(&i.number));
        let first = it.next()?;
        it.next().is_none().then_some(first.number)
    }

    /// Walk the directory tree from `root` and return every canonical
    /// path → inode number (`/` for the root).
    pub(crate) fn path_map(&self, root: u64) -> Result<BTreeMap<String, u64>> {
        let mut by_hash: HashMap<[u8; 32], &DirNode> = HashMap::new();
        for node in &self.dir_nodes {
            by_hash.insert(Self::dir_node_hash(&node.entries), node);
        }
        let mut out = BTreeMap::new();
        let mut queue: Vec<(u64, String)> = vec![(root, "/".to_string())];
        let mut seen = std::collections::HashSet::new();
        while let Some((inode_number, path)) = queue.pop() {
            if !seen.insert(inode_number) {
                return Err(corrupt(format!(
                    "directory cycle: inode {inode_number} reached twice"
                )));
            }
            out.insert(path.clone(), inode_number);
            let inode = self
                .inode(inode_number)
                .ok_or_else(|| corrupt(format!("referenced inode {inode_number} missing")))?;
            if let Content::Directory(hash) = &inode.content {
                let node = by_hash.get(hash).ok_or_else(|| {
                    corrupt(format!(
                        "directory inode {inode_number}: no directory node hashes to its hash"
                    ))
                })?;
                for e in &node.entries {
                    let child_path = if path == "/" {
                        format!("/{}", e.name)
                    } else {
                        format!("{path}/{}", e.name)
                    };
                    queue.push((e.inode_number, child_path));
                }
            }
        }
        Ok(out)
    }
}

#[allow(clippy::too_many_lines)]
fn parse_inode(cur: &mut Cur<'_>) -> Result<Inode> {
    let number = cur.u64()?;
    let mode = cur.u32()?;
    let uid = cur.u32()?;
    let gid = cur.u32()?;
    let mtime_ns = cur.u64()?;
    let ctime_ns = cur.u64()?;
    let nlink = cur.u32()?;
    let flags = cur.u8()?;
    if flags & FLAG_RESERVED != 0 {
        return Err(corrupt(format!(
            "inode {number}: reserved flag bits 0x{flags:02X}"
        )));
    }
    if flags & FLAG_ATIME != 0 {
        cur.u64()?;
    }
    if flags & FLAG_HAS_XATTRS != 0 {
        let count = cur.u32()?;
        for _ in 0..count {
            let namespace = cur.u8()?;
            if namespace > 0x03 {
                return Err(corrupt(format!(
                    "xattr namespace 0x{namespace:02X} out of range"
                )));
            }
            let key_len = cur.u32()? as usize;
            let key = cur.take(key_len)?;
            std::str::from_utf8(key).map_err(|_| corrupt("xattr key not UTF-8"))?;
            if key.contains(&0) {
                return Err(corrupt("xattr key contains NUL"));
            }
            let value_len = cur.u32()? as usize;
            cur.take(value_len)?;
        }
    }
    let content = match mode & S_IFMT {
        S_IFREG => {
            if flags & FLAG_SHARED_INLINE != 0 {
                // u32 index into the shared inline table at the end of
                // the blob; resolved after the table is parsed.
                Content::SharedInline(cur.u32()?)
            } else if flags & FLAG_INLINE_DATA != 0 {
                let len = cur.u32()?;
                if len > MAX_INLINE_BYTES {
                    return Err(corrupt(format!(
                        "inode {number}: inline_data_len {len} exceeds ceiling"
                    )));
                }
                Content::Inline(cur.take(len as usize)?.to_vec())
            } else {
                let count = cur.u32()?;
                if count as usize > cur.remaining() / 56 {
                    return Err(corrupt("slice count exceeds remaining bytes"));
                }
                let mut slices = Vec::with_capacity(count as usize);
                let mut expected: u64 = 0;
                for _ in 0..count {
                    let file_byte_start = cur.u64()?;
                    let file_byte_end = cur.u64()?;
                    if file_byte_start >= file_byte_end {
                        return Err(corrupt(format!("inode {number}: slice start >= end")));
                    }
                    if file_byte_start != expected {
                        return Err(corrupt(format!("inode {number}: slice map not contiguous")));
                    }
                    expected = file_byte_end;
                    let drop_id = cur.arr32()?;
                    let drop_byte_start = cur.u32()?;
                    let drop_byte_len = cur.u32()?;
                    slices.push(SliceRef {
                        file_byte_start,
                        file_byte_end,
                        drop_id,
                        drop_byte_start,
                        drop_byte_len,
                    });
                }
                Content::Slices(slices)
            }
        }
        S_IFDIR => Content::Directory(cur.arr32()?),
        S_IFLNK => {
            let len = cur.u32()? as usize;
            let bytes = cur.take(len)?;
            let target =
                std::str::from_utf8(bytes).map_err(|_| corrupt("symlink target not UTF-8"))?;
            Content::Symlink(target.to_string())
        }
        S_IFBLK | S_IFCHR | S_IFIFO | S_IFSOCK => {
            cur.u64()?;
            Content::Special
        }
        other => {
            return Err(corrupt(format!(
                "inode {number}: unknown file type 0x{other:04X}"
            )));
        }
    };
    Ok(Inode {
        number,
        mode,
        uid,
        gid,
        mtime_ns,
        ctime_ns,
        nlink,
        content,
    })
}

fn parse_dir_node(cur: &mut Cur<'_>) -> Result<DirNode> {
    let version = cur.u8()?;
    if version != 1 {
        return Err(unsupported(format!("directory node version {version}")));
    }
    let count = cur.u32()?;
    if count as usize > cur.remaining() / 13 {
        return Err(corrupt("directory node entry count exceeds section size"));
    }
    let mut entries = Vec::with_capacity(count as usize);
    let mut prev: Option<String> = None;
    for _ in 0..count {
        let name_len = cur.u32()? as usize;
        let name_bytes = cur.take(name_len)?;
        if name_bytes.is_empty() || name_bytes.contains(&0) || name_bytes.contains(&b'/') {
            return Err(corrupt("invalid directory entry name"));
        }
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| corrupt("directory entry name not UTF-8"))?
            .to_string();
        if let Some(p) = &prev {
            if p.as_str() >= name.as_str() {
                return Err(corrupt(format!(
                    "directory entries not sorted: {p:?} then {name:?}"
                )));
            }
        }
        prev = Some(name.clone());
        let inode_number = cur.u64()?;
        let entry_type = cur.u8()?;
        if !matches!(entry_type, 1..=4) {
            return Err(corrupt(format!(
                "directory entry type 0x{entry_type:02X} invalid"
            )));
        }
        entries.push(DirEntry {
            name,
            inode_number,
            entry_type,
        });
    }
    Ok(DirNode { entries })
}
