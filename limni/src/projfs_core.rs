//! Windows ProjFS projection primitives — pure Rust, compiled and
//! unit-tested on every host so the projection semantics are covered
//! on macOS/Linux CI and on the Windows runner without a ProjFS
//! driver.
//!
//! The `#[cfg(all(windows, feature = "mount-windows"))]` FFI layer in
//! `projfs.rs` is a thin translation of these functions into the
//! `ProjectedFSLib.dll` callbacks (`PRJ_GET_PLACEHOLDER_INFO_CB`,
//! `PRJ_GET_FILE_DATA_CB`, directory enumeration, security).
//!
//! ## Path model
//!
//! ProjFS hands the provider paths relative to the virtualization root
//! (`\`, `\dir\file`). [`parse_windows_path`] splits and validates
//! them with Windows rules: `.`/`..`, NUL, control characters and
//! `<>:"/\|?*` are rejected, as are trailing dots/spaces and reserved
//! DOS device names, and components longer than 255 UTF-16 code units.
//! Lookup matches names case-insensitively (ASCII folding) after an
//! exact match fails, mirroring NTFS semantics on a case-sensitive
//! LimniFS tree.
//!
//! ## What is preserved
//!
//! - Directory structure and names representable on Windows.
//! - Regular file content (byte-exact, random access by offset).
//! - Read-only attribute on files; directory attribute on directories.
//! - Timestamps: `mtime` is exposed as creation/access/write/change
//!   time (the image has no separate atime/ctime; `vfs.rs` already
//!   reports `mtime` for all three POSIX timestamps).
//! - Symlinks project as small regular files whose content is the
//!   link target (ProjFS reparse-point presentation is a follow-up).
//!
//! Not represented on Windows: POSIX permission bits beyond the
//! read-only attribute, ownership (`uid`/`gid`), extended attributes
//! (including ADS), and hard-link identity (each name is its own
//! placeholder; `nlink` is not surfaced).

#![forbid(unsafe_code)]

use crate::mount_core::{MountAttr, MountError, MountFs, NAME_MAX};
use crate::vfs::VfsType;

/// Windows `FILE_ATTRIBUTE_READONLY`.
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
/// Windows `FILE_ATTRIBUTE_DIRECTORY`.
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
/// Windows `FILE_ATTRIBUTE_REPARSE_POINT` (reserved for symlink
/// projection; not set by this layer yet).
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// 100 ns ticks between the Windows FILETIME epoch (1601-01-01 UTC)
/// and the Unix epoch (1970-01-01 UTC).
pub const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
pub const HR_FILE_NOT_FOUND: i32 = 0x8007_0002u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND)`.
pub const HR_PATH_NOT_FOUND: i32 = 0x8007_0003u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)`.
pub const HR_ACCESS_DENIED: i32 = 0x8007_0005u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER)`.
pub const HR_INVALID_PARAMETER: i32 = 0x8007_0057u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_INVALID_NAME)`.
pub const HR_INVALID_NAME: i32 = 0x8007_007B_u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_DIRECTORY)` — "the directory name is
/// invalid", Windows' counterpart of `ENOTDIR`.
pub const HR_DIRECTORY: i32 = 0x8007_010Bu32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_IO_DEVICE)`.
pub const HR_IO_DEVICE: i32 = 0x8007_045Du32 as i32;

/// Projection-level error; [`ProjectionError::hresult`] is the exact
/// value the ProjFS callback layer returns to `ProjectedFSLib`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionError {
    NotFound,
    NotDirectory,
    IsDirectory,
    InvalidPath,
    Io(String),
}

impl ProjectionError {
    /// The Windows HRESULT the FFI callback returns for this error.
    #[must_use]
    pub const fn hresult(&self) -> i32 {
        match self {
            Self::NotFound => HR_FILE_NOT_FOUND,
            Self::NotDirectory => HR_DIRECTORY,
            Self::IsDirectory => HR_ACCESS_DENIED,
            Self::InvalidPath => HR_INVALID_NAME,
            Self::Io(_) => HR_IO_DEVICE,
        }
    }

    /// The HRESULT for any attempted mutation of the read-only
    /// projection (ProjFS notification callback).
    #[must_use]
    pub const fn mutation_denied_hresult() -> i32 {
        HR_ACCESS_DENIED
    }
}

impl From<MountError> for ProjectionError {
    fn from(error: MountError) -> Self {
        match error {
            MountError::NotFound => Self::NotFound,
            MountError::NotDirectory => Self::NotDirectory,
            MountError::IsDirectory => Self::IsDirectory,
            MountError::InvalidInput | MountError::NameTooLong => Self::InvalidPath,
            MountError::NoXattr => Self::NotFound,
            MountError::Io(reason) => Self::Io(reason),
        }
    }
}

/// Convert Unix nanoseconds to a Windows FILETIME (100 ns ticks since
/// 1601-01-01 UTC), saturating at `i64::MAX` for absurd timestamps.
#[must_use]
pub fn unix_ns_to_filetime(ns: u64) -> i64 {
    let ticks = i64::try_from(ns / 100).unwrap_or(i64::MAX);
    ticks.saturating_add(FILETIME_UNIX_EPOCH)
}

/// Whether a metadata name can be represented as a Windows path
/// component: non-empty, at most [`NAME_MAX`] UTF-16 code units, no
/// NUL/control characters, none of `<>:"/\|?*` (which also excludes
/// ADS `:` names), no trailing dot or space, and not a reserved DOS
/// device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`,
/// `LPT1`-`LPT9`, with or without an extension).
#[must_use]
pub fn is_windows_name_representable(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.encode_utf16().count() > NAME_MAX {
        return false;
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return false;
    }
    if name.chars().any(|c| {
        matches!(
            c,
            '\0' | '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'
        ) || (c as u32) < 0x20
    }) {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Split a ProjFS callback path (`\dir\file`, or `\` for the root)
/// into validated components. Rejects `.`/`..`, empty components
/// (double or trailing separators), NUL and names Windows cannot
/// represent.
///
/// # Errors
///
/// [`ProjectionError::InvalidPath`] for any rejected path.
pub fn parse_windows_path(raw: &str) -> Result<Vec<String>, ProjectionError> {
    let trimmed = raw.strip_prefix('\\').unwrap_or(raw);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut components = Vec::new();
    for component in trimmed.split('\\') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || !is_windows_name_representable(component)
        {
            return Err(ProjectionError::InvalidPath);
        }
        components.push(component.to_owned());
    }
    Ok(components)
}

/// A ProjFS placeholder descriptor: the values a provider hands back
/// from `PRJ_GET_PLACEHOLDER_INFO_CB` (the FFI layer adds the fixed
/// struct fields and `PRJ_PLACEHOLDER_VERSION_INFO`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PlaceholderInfo {
    pub is_directory: bool,
    pub file_size: u64,
    pub creation_time: i64,
    pub last_access_time: i64,
    pub last_write_time: i64,
    pub change_time: i64,
    pub file_attributes: u32,
}

impl PlaceholderInfo {
    /// Derive placeholder metadata from normalized mount attributes.
    /// Directories carry `FILE_ATTRIBUTE_DIRECTORY`; every other
    /// inode is a read-only file (`FILE_ATTRIBUTE_READONLY`), which is
    /// what makes Windows clients treat the projection as read-only.
    #[must_use]
    pub fn from_attr(attr: &MountAttr) -> Self {
        let is_directory = attr.is_dir();
        let filetime = unix_ns_to_filetime(attr.mtime_ns);
        let file_attributes = if is_directory {
            FILE_ATTRIBUTE_DIRECTORY
        } else {
            FILE_ATTRIBUTE_READONLY
        };
        Self {
            is_directory,
            file_size: attr.size,
            creation_time: filetime,
            last_access_time: filetime,
            last_write_time: filetime,
            change_time: filetime,
            file_attributes,
        }
    }
}

/// One entry of a projected directory, as handed to
/// `PrjFillDirEntryBuffer`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnumEntry {
    pub name: String,
    pub info: PlaceholderInfo,
}

/// Windows wildcard match with the `PrjFileNameMatch` semantics for
/// the patterns Explorer and `dir` issue: `*` matches any run of
/// characters, `?` matches one character, comparison is ASCII
/// case-insensitive.
#[must_use]
pub fn filename_match(name: &str, pattern: &str) -> bool {
    let name: Vec<char> = name.chars().map(|c| c.to_ascii_lowercase()).collect();
    let pattern: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    // Greedy match with backtracking to the most recent `*`.
    let (mut n, mut p) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            n += 1;
            p += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if let Some(star_pos) = star {
            p = star_pos + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// Resumable directory-enumeration session for one ProjFS
/// enumeration id.
///
/// ProjFS associates a session's callbacks by `enumerationId`. The
/// provider snapshots the directory listing when the session starts,
/// captures the optional wildcard `searchExpression` on the first
/// callback (or when `PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN` is set),
/// and hands entries out one at a time so a full `PrjFillDirEntryBuffer`
/// can retry without losing an entry.
pub struct EnumerationSession {
    entries: Vec<EnumEntry>,
    filter: Option<String>,
    position: usize,
    started: bool,
}

impl EnumerationSession {
    /// Start a session over a directory snapshot.
    #[must_use]
    pub fn new(entries: Vec<EnumEntry>) -> Self {
        Self {
            entries,
            filter: None,
            position: 0,
            started: false,
        }
    }

    /// Capture the search expression on the first callback of the
    /// session, or re-capture and rewind when `restart` is set.
    pub fn begin(&mut self, search_expression: Option<&str>, restart: bool) {
        if !self.started || restart {
            self.filter = search_expression.map(str::to_owned);
            self.position = 0;
            self.started = true;
        }
    }

    /// The next entry matching the session filter, without consuming
    /// it. Non-matching entries are skipped permanently. The caller
    /// hands the entry to `PrjFillDirEntryBuffer` and then calls
    /// [`EnumerationSession::commit`]; if the buffer is full the entry
    /// is offered again on the next callback.
    pub fn next_entry(&mut self) -> Option<EnumEntry> {
        loop {
            let entry = self.entries.get(self.position)?;
            if self
                .filter
                .as_deref()
                .is_none_or(|pattern| filename_match(&entry.name, pattern))
            {
                return Some(entry.clone());
            }
            self.position += 1;
        }
    }

    /// Consume the entry last returned by
    /// [`EnumerationSession::next_entry`].
    pub fn commit(&mut self) {
        if self.position < self.entries.len() {
            self.position += 1;
        }
    }

    /// Whether every matching entry has been committed.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.started
            && !self.entries[self.position.min(self.entries.len())..]
                .iter()
                .any(|entry| {
                    self.filter
                        .as_deref()
                        .is_none_or(|pattern| filename_match(&entry.name, pattern))
                })
    }
}

/// A ProjFS projection over a [`MountFs`].
pub struct Projection {
    fs: MountFs,
}

impl Projection {
    /// Wrap a mount adapter.
    #[must_use]
    pub const fn new(fs: MountFs) -> Self {
        Self { fs }
    }

    /// Borrow the underlying mount adapter.
    #[must_use]
    pub const fn fs(&self) -> &MountFs {
        &self.fs
    }

    /// Case-insensitive (ASCII) directory lookup: exact match first,
    /// then a scan folding ASCII case — Windows callers may open
    /// `\A.TXT` for a stored `a.txt`.
    fn lookup_component(&self, parent: u64, wanted: &str) -> Result<MountAttr, ProjectionError> {
        match self.fs.lookup(parent, wanted) {
            Ok(attr) => Ok(attr),
            Err(MountError::NotFound) => {
                let folded = wanted.to_ascii_lowercase();
                for entry in self.fs.readdir(parent).map_err(ProjectionError::from)? {
                    if entry.name.to_ascii_lowercase() == folded {
                        return self.fs.getattr(entry.ino).map_err(ProjectionError::from);
                    }
                }
                Err(ProjectionError::NotFound)
            }
            Err(other) => Err(other.into()),
        }
    }

    /// Resolve a ProjFS path to normalized attributes.
    ///
    /// # Errors
    ///
    /// [`ProjectionError::InvalidPath`] for malformed paths,
    /// [`ProjectionError::NotFound`] for missing components,
    /// [`ProjectionError::NotDirectory`] when an intermediate
    /// component is not a directory.
    pub fn resolve(&self, windows_path: &str) -> Result<MountAttr, ProjectionError> {
        let components = parse_windows_path(windows_path)?;
        let mut current = self.fs.root();
        let mut attr = self.fs.getattr(current).map_err(ProjectionError::from)?;
        let mut iter = components.iter().peekable();
        while let Some(component) = iter.next() {
            attr = self.lookup_component(current, component)?;
            if iter.peek().is_some() && !attr.is_dir() {
                return Err(ProjectionError::NotDirectory);
            }
            current = attr.ino;
        }
        Ok(attr)
    }

    /// Placeholder metadata for `windows_path`
    /// (`PRJ_GET_PLACEHOLDER_INFO_CB`).
    ///
    /// # Errors
    ///
    /// As [`Projection::resolve`].
    pub fn placeholder_info(&self, windows_path: &str) -> Result<PlaceholderInfo, ProjectionError> {
        self.resolve(windows_path)
            .map(|attr| PlaceholderInfo::from_attr(&attr))
    }

    /// Directory listing for `windows_path`
    /// (`PRJ_GET_DIRECTORY_ENUMERATION_CB`). Entries whose names
    /// Windows cannot represent are omitted; `.` and `..` are supplied
    /// by ProjFS, not here.
    ///
    /// # Errors
    ///
    /// [`ProjectionError::NotDirectory`] if the path is not a
    /// directory, otherwise as [`Projection::resolve`].
    pub fn directory_entries(&self, windows_path: &str) -> Result<Vec<EnumEntry>, ProjectionError> {
        let attr = self.resolve(windows_path)?;
        if !attr.is_dir() {
            return Err(ProjectionError::NotDirectory);
        }
        let children = self.fs.readdir(attr.ino).map_err(ProjectionError::from)?;
        let mut out = Vec::with_capacity(children.len());
        for child in children {
            if !is_windows_name_representable(&child.name) {
                continue;
            }
            let child_attr = self.fs.getattr(child.ino).map_err(ProjectionError::from)?;
            out.push(EnumEntry {
                name: child.name,
                info: PlaceholderInfo::from_attr(&child_attr),
            });
        }
        Ok(out)
    }

    /// File content for `windows_path` at `offset`, up to `length`
    /// bytes (`PRJ_GET_FILE_DATA_CB`). A range that runs past EOF
    /// returns the bytes that exist; an offset at or past EOF returns
    /// an empty vector. Symlinks yield their target bytes.
    ///
    /// # Errors
    ///
    /// [`ProjectionError::IsDirectory`] for a directory, otherwise as
    /// [`Projection::resolve`].
    pub fn file_data(
        &self,
        windows_path: &str,
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, ProjectionError> {
        let attr = self.resolve(windows_path)?;
        if attr.kind == VfsType::Directory {
            return Err(ProjectionError::IsDirectory);
        }
        let length = usize::try_from(length).unwrap_or(usize::MAX);
        self.fs
            .read(attr.ino, offset, length)
            .map_err(ProjectionError::from)
    }

    /// The read-only security descriptor for `windows_path`
    /// (`PRJ_GET_SECURITY_BY_NAME_CB`). Validates that the path exists
    /// first.
    ///
    /// # Errors
    ///
    /// As [`Projection::resolve`].
    pub fn security_descriptor(&self, windows_path: &str) -> Result<Vec<u8>, ProjectionError> {
        let _ = self.resolve(windows_path)?;
        Ok(read_only_security_descriptor())
    }
}

/// Minimal self-relative security descriptor for every projected
/// inode: owner and group `NT AUTHORITY\SYSTEM` (`S-1-5-18`), one
/// `ACCESS_ALLOWED` DACL ACE granting `Everyone` (`S-1-1-0`)
/// `FILE_GENERIC_READ` (read data, attributes, EA, read control,
/// synchronize). The projection is read-only, so no write right is
/// granted.
#[must_use]
pub fn read_only_security_descriptor() -> Vec<u8> {
    // SID S-1-5-18: revision 1, one sub-authority, authority 5, RID 18.
    const SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    // SID S-1-1-0: revision 1, one sub-authority, authority 1, RID 0.
    const WORLD_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    // STANDARD_RIGHTS_READ | FILE_READ_DATA | FILE_READ_ATTRIBUTES |
    // FILE_READ_EA | SYNCHRONIZE.
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    const SD_HEADER_LEN: u32 = 20;
    const ACE_LEN: u32 = 4 + 4 + 12; // header + access mask + SID
    const DACL_LEN: u32 = 8 + ACE_LEN;

    let owner_offset = SD_HEADER_LEN;
    let group_offset = owner_offset + 12;
    let dacl_offset = group_offset + 12;

    let mut sd = Vec::with_capacity((dacl_offset + DACL_LEN) as usize);
    // SECURITY_DESCRIPTOR: Revision, Sbz1, Control, Owner, Group, Sacl, Dacl.
    sd.push(1);
    sd.push(0);
    // SE_SELF_RELATIVE (0x8000) | SE_DACL_PRESENT (0x0004).
    sd.extend_from_slice(&0x8004u16.to_le_bytes());
    sd.extend_from_slice(&owner_offset.to_le_bytes());
    sd.extend_from_slice(&group_offset.to_le_bytes());
    sd.extend_from_slice(&0u32.to_le_bytes());
    sd.extend_from_slice(&dacl_offset.to_le_bytes());
    sd.extend_from_slice(&SYSTEM_SID);
    sd.extend_from_slice(&SYSTEM_SID);
    // ACL: AclRevision=2, Sbz1, AclSize (WORD), AceCount=1, Sbz2.
    sd.push(2);
    sd.push(0);
    sd.extend_from_slice(&u16::try_from(DACL_LEN).unwrap_or(u16::MAX).to_le_bytes());
    sd.extend_from_slice(&1u16.to_le_bytes());
    sd.extend_from_slice(&0u16.to_le_bytes());
    // ACCESS_ALLOWED_ACE: AceType=0, AceFlags=0, AceSize (WORD), Mask, SID.
    sd.push(0);
    sd.push(0);
    sd.extend_from_slice(&u16::try_from(ACE_LEN).unwrap_or(u16::MAX).to_le_bytes());
    sd.extend_from_slice(&FILE_GENERIC_READ.to_le_bytes());
    sd.extend_from_slice(&WORLD_SID);
    debug_assert_eq!(sd.len(), 72);
    sd
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixture::{
        big_bytes, build_fixture, A_TEXT, BIG_LEN, B_TEXT, LINK_TARGET, MTIME_NS,
    };
    use crate::vfs::Vfs;

    fn projection() -> (Projection, crate::test_fixture::Fixture) {
        let fixture = build_fixture("projfs");
        let vfs = Vfs::open(&fixture.image).expect("open image");
        (Projection::new(MountFs::new(vfs)), fixture)
    }

    #[test]
    fn path_parser_accepts_projfs_paths() {
        assert_eq!(parse_windows_path("\\").unwrap(), Vec::<String>::new());
        assert_eq!(parse_windows_path("").unwrap(), Vec::<String>::new());
        assert_eq!(parse_windows_path("\\a.txt").unwrap(), vec!["a.txt"]);
        assert_eq!(
            parse_windows_path("\\sub\\b.txt").unwrap(),
            vec!["sub", "b.txt"]
        );
        assert_eq!(
            parse_windows_path("sub\\b.txt").unwrap(),
            vec!["sub", "b.txt"]
        );
        assert_eq!(parse_windows_path("\\a b.txt").unwrap(), vec!["a b.txt"]);
        assert_eq!(
            parse_windows_path("\\caf\u{e9}.txt").unwrap(),
            vec!["caf\u{e9}.txt"]
        );
    }

    #[test]
    fn path_parser_rejects_traversal_and_invalid_names() {
        for bad in [
            "\\\\a",
            "\\a\\",
            "\\a\\\\b",
            "\\.",
            "\\..",
            "\\a\\..\\b",
            "\\a\\.",
            "\\a\0b",
            "\\a:b",
            "\\a/b",
            "\\a\\b:c",
            "\\a*b",
            "\\a?b",
            "\\a\"b",
            "\\a<b",
            "\\a>b",
            "\\a|b",
            "\\a\\b\u{1}",
            "\\trailing ",
            "\\trailing.",
            "\\CON",
            "\\con",
            "\\NUL.txt",
            "\\com1.log",
            "\\LPT9",
        ] {
            assert_eq!(
                parse_windows_path(bad),
                Err(ProjectionError::InvalidPath),
                "path {bad:?} must be rejected"
            );
        }
        let long = format!("\\{}", "x".repeat(NAME_MAX + 1));
        assert_eq!(parse_windows_path(&long), Err(ProjectionError::InvalidPath));
        // Not reserved: a prefix containing a reserved name is fine.
        assert_eq!(parse_windows_path("\\conx").unwrap(), vec!["conx"]);
        assert_eq!(parse_windows_path("\\COM10").unwrap(), vec!["COM10"]);
    }

    #[test]
    fn windows_name_representability() {
        assert!(is_windows_name_representable("a.txt"));
        assert!(is_windows_name_representable("sub"));
        assert!(is_windows_name_representable(".hidden"));
        assert!(!is_windows_name_representable(""));
        assert!(!is_windows_name_representable("."));
        assert!(!is_windows_name_representable(".."));
        assert!(!is_windows_name_representable("a."));
        assert!(!is_windows_name_representable("a "));
        assert!(!is_windows_name_representable("a:b"));
        assert!(!is_windows_name_representable("aux"));
        assert!(!is_windows_name_representable(
            "x".repeat(NAME_MAX + 1).as_str()
        ));
        // 255 UTF-16 code units is the limit; a 255-byte ASCII name fits.
        assert!(is_windows_name_representable(&"x".repeat(NAME_MAX)));
    }

    #[test]
    fn filetime_conversion_anchors_at_1601_and_unix_epoch() {
        assert_eq!(unix_ns_to_filetime(0), FILETIME_UNIX_EPOCH);
        assert_eq!(
            unix_ns_to_filetime(1_000_000_000),
            FILETIME_UNIX_EPOCH + 10_000_000
        );
        assert_eq!(unix_ns_to_filetime(MTIME_NS), 133_444_736_000_000_000);
        // Sub-100ns remainder truncates.
        assert_eq!(unix_ns_to_filetime(99), FILETIME_UNIX_EPOCH);
        // The full u64 range still fits i64 ticks without overflow.
        assert!(unix_ns_to_filetime(u64::MAX) > unix_ns_to_filetime(MTIME_NS));
    }

    #[test]
    fn placeholder_info_maps_attrs_and_times() {
        let (proj, _fixture) = projection();
        let root = proj.placeholder_info("\\").expect("root info");
        assert!(root.is_directory);
        assert_eq!(root.file_attributes, FILE_ATTRIBUTE_DIRECTORY);
        assert_eq!(root.file_size, 0);

        let a = proj.placeholder_info("\\a.txt").expect("a.txt info");
        assert!(!a.is_directory);
        assert_eq!(a.file_size, A_TEXT.len() as u64);
        assert_eq!(a.file_attributes, FILE_ATTRIBUTE_READONLY);
        assert_eq!(a.last_write_time, unix_ns_to_filetime(MTIME_NS));
        assert_eq!(a.creation_time, a.last_write_time);
        assert_eq!(a.change_time, a.last_write_time);
        assert_eq!(a.last_access_time, a.last_write_time);

        let sub = proj.placeholder_info("\\sub").expect("sub info");
        assert!(sub.is_directory);
        assert_eq!(sub.file_attributes, FILE_ATTRIBUTE_DIRECTORY);

        let big = proj.placeholder_info("\\big.bin").expect("big info");
        assert_eq!(big.file_size, BIG_LEN as u64);
        assert!(!big.is_directory);

        // Symlinks project as small read-only files holding the target.
        let link = proj.placeholder_info("\\link").expect("link info");
        assert!(!link.is_directory);
        assert_eq!(link.file_attributes, FILE_ATTRIBUTE_READONLY);
        assert_eq!(link.file_size, LINK_TARGET.len() as u64);
    }

    #[test]
    fn resolve_is_case_insensitive_after_exact_match() {
        let (proj, _fixture) = projection();
        assert_eq!(
            proj.placeholder_info("\\A.TXT").expect("a.txt info"),
            proj.placeholder_info("\\a.txt").expect("a.txt info")
        );
        assert_eq!(
            proj.placeholder_info("\\SUB\\B.TXT")
                .expect("b.txt info")
                .file_size,
            B_TEXT.len() as u64
        );
        assert_eq!(
            proj.placeholder_info("\\nope"),
            Err(ProjectionError::NotFound)
        );
        assert_eq!(
            proj.placeholder_info("\\a.txt\\child"),
            Err(ProjectionError::NotDirectory)
        );
        assert_eq!(
            proj.placeholder_info("\\..\\a.txt"),
            Err(ProjectionError::InvalidPath)
        );
    }

    #[test]
    fn directory_enumeration_lists_representable_children() {
        let (proj, _fixture) = projection();
        let entries = proj.directory_entries("\\").expect("root listing");
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "big.bin", "emptydir", "link", "sub"]);
        let a = entries.iter().find(|e| e.name == "a.txt").expect("a.txt");
        assert_eq!(a.info.file_size, A_TEXT.len() as u64);
        assert_eq!(a.info.file_attributes, FILE_ATTRIBUTE_READONLY);
        let sub = entries.iter().find(|e| e.name == "sub").expect("sub");
        assert!(sub.info.is_directory);

        let sub_entries = proj.directory_entries("\\sub").expect("sub listing");
        assert_eq!(sub_entries.len(), 1);
        assert_eq!(sub_entries[0].name, "b.txt");
        assert_eq!(sub_entries[0].info.file_size, B_TEXT.len() as u64);

        assert!(proj
            .directory_entries("\\emptydir")
            .expect("empty")
            .is_empty());
        assert_eq!(
            proj.directory_entries("\\a.txt"),
            Err(ProjectionError::NotDirectory)
        );
        assert_eq!(
            proj.directory_entries("\\missing"),
            Err(ProjectionError::NotFound)
        );
    }

    #[test]
    fn file_data_serves_windows_and_clamps_at_eof() {
        let (proj, _fixture) = projection();
        assert_eq!(
            proj.file_data("\\a.txt", 0, 64).expect("a"),
            A_TEXT.to_vec()
        );
        assert_eq!(proj.file_data("\\a.txt", 1, 3).expect("a window"), b"ell");
        assert_eq!(proj.file_data("\\a.txt", 3, 64).expect("a tail"), b"lo");
        assert_eq!(proj.file_data("\\a.txt", 5, 64).expect("a eof"), b"");
        assert_eq!(proj.file_data("\\a.txt", 99, 1).expect("a past eof"), b"");
        assert_eq!(proj.file_data("\\sub\\b.txt", 0, 64).expect("b"), B_TEXT);
        // Case-insensitive path reaches the same content.
        assert_eq!(proj.file_data("\\A.TXT", 0, 64).expect("A"), A_TEXT);
        // Symlink content is the target path.
        assert_eq!(proj.file_data("\\link", 0, 64).expect("link"), b"a.txt");

        let big = proj.file_data("\\big.bin", 0, 16).expect("big head");
        let expected = big_bytes();
        assert_eq!(big, &expected[..16]);
        let tail = proj
            .file_data("\\big.bin", (BIG_LEN - 9) as u64, 64)
            .expect("big tail");
        assert_eq!(tail, &expected[BIG_LEN - 9..]);
        let mut state = 0x0BAD_5EED_1234_5678u64;
        for _ in 0..12 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let offset = state % (BIG_LEN as u64 + 64);
            let len = (state % 8192) as u32;
            let got = proj.file_data("\\big.bin", offset, len).expect("window");
            let start = (offset as usize).min(BIG_LEN);
            let end = start.saturating_add(len as usize).min(BIG_LEN);
            assert_eq!(got, &expected[start..end], "offset={offset} len={len}");
        }
    }

    #[test]
    fn file_data_rejects_directories_and_missing_paths() {
        let (proj, _fixture) = projection();
        assert_eq!(
            proj.file_data("\\", 0, 10),
            Err(ProjectionError::IsDirectory)
        );
        assert_eq!(
            proj.file_data("\\sub", 0, 10),
            Err(ProjectionError::IsDirectory)
        );
        assert_eq!(
            proj.file_data("\\nope", 0, 10),
            Err(ProjectionError::NotFound)
        );
        assert_eq!(
            proj.file_data("\\..\\a.txt", 0, 10),
            Err(ProjectionError::InvalidPath)
        );
    }

    #[test]
    fn security_descriptor_is_self_relative_and_read_only() {
        let (proj, _fixture) = projection();
        let sd = proj.security_descriptor("\\a.txt").expect("sd");
        assert_eq!(sd, read_only_security_descriptor());
        assert_eq!(sd.len(), 72);
        // Header.
        assert_eq!(sd[0], 1, "revision");
        assert_eq!(u16::from_le_bytes([sd[2], sd[3]]), 0x8004);
        let owner = u32::from_le_bytes([sd[4], sd[5], sd[6], sd[7]]) as usize;
        let group = u32::from_le_bytes([sd[8], sd[9], sd[10], sd[11]]) as usize;
        let sacl = u32::from_le_bytes([sd[12], sd[13], sd[14], sd[15]]);
        let dacl = u32::from_le_bytes([sd[16], sd[17], sd[18], sd[19]]) as usize;
        assert_eq!((owner, group, sacl, dacl), (20, 32, 0, 44));
        // Offsets must land inside the descriptor and on the expected SIDs.
        assert_eq!(
            &sd[owner..owner + 12],
            &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]
        );
        assert_eq!(
            &sd[group..group + 12],
            &[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]
        );
        // DACL: revision 2, size 28, one ACE.
        assert_eq!(sd[dacl], 2);
        assert_eq!(u16::from_le_bytes([sd[dacl + 2], sd[dacl + 3]]), 28);
        assert_eq!(u16::from_le_bytes([sd[dacl + 4], sd[dacl + 5]]), 1);
        // ACE: ACCESS_ALLOWED, size 20, FILE_GENERIC_READ, Everyone.
        let ace = dacl + 8;
        assert_eq!(sd[ace], 0);
        assert_eq!(u16::from_le_bytes([sd[ace + 2], sd[ace + 3]]), 20);
        assert_eq!(
            u32::from_le_bytes([sd[ace + 4], sd[ace + 5], sd[ace + 6], sd[ace + 7]]),
            0x0012_0089
        );
        assert_eq!(
            &sd[ace + 8..ace + 20],
            &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]
        );

        // Every existing path (directories too) answers the same descriptor.
        assert_eq!(proj.security_descriptor("\\").expect("root sd"), sd);
        assert_eq!(
            proj.security_descriptor("\\missing"),
            Err(ProjectionError::NotFound)
        );
    }

    #[test]
    fn windows_unrepresentable_names_are_hidden_from_projection() {
        let (proj, _fixture) = projection();
        // The image stores `bad:name.txt`; ProjFS cannot name a colon.
        assert_eq!(
            proj.placeholder_info("\\bad:name.txt"),
            Err(ProjectionError::InvalidPath)
        );
        let entries = proj.directory_entries("\\").expect("root listing");
        assert!(
            entries
                .iter()
                .all(|e| e.name != crate::test_fixture::COLON_NAME),
            "colon name must be filtered out of the enumeration"
        );
        // The underlying mount adapter still serves it (FUSE/WebDAV can).
        let raw = proj
            .fs()
            .lookup(proj.fs().root(), crate::test_fixture::COLON_NAME);
        assert!(raw.is_ok());
    }

    #[test]
    fn wildcard_filename_match_follows_windows_semantics() {
        assert!(filename_match("a.txt", "*"));
        assert!(filename_match("a.txt", "*.*"));
        assert!(filename_match("a.txt", "*.TXT"));
        assert!(filename_match("A.TXT", "*.txt"));
        assert!(filename_match("a.txt", "a????"));
        assert!(filename_match("abc", "a*c"));
        assert!(filename_match("abc", "*b*"));
        assert!(filename_match("abc", "abc"));
        assert!(filename_match("", "*"));
        assert!(filename_match("abc", "***c"));
        assert!(!filename_match("abc", "ab"));
        assert!(!filename_match("abc", "?"));
        assert!(!filename_match("abc", "a?d"));
        assert!(!filename_match("abc", ""));
        assert!(!filename_match("", "?"));
        // Backtracking: an early `*` must absorb characters for a later `?`.
        assert!(filename_match("axbxc", "*?x?*"));
        assert!(!filename_match("axbxc", "*?y?*"));
    }

    fn session_entries(names: &[&str]) -> Vec<EnumEntry> {
        names
            .iter()
            .map(|name| EnumEntry {
                name: (*name).to_owned(),
                info: PlaceholderInfo {
                    is_directory: false,
                    file_size: 0,
                    creation_time: 0,
                    last_access_time: 0,
                    last_write_time: 0,
                    change_time: 0,
                    file_attributes: FILE_ATTRIBUTE_READONLY,
                },
            })
            .collect()
    }

    #[test]
    fn enumeration_session_pages_and_retries_without_loss() {
        let mut session = EnumerationSession::new(session_entries(&["a.txt", "b.txt", "c.txt"]));
        assert!(!session.is_exhausted());
        session.begin(None, false);
        // First call: buffer fits two entries, third attempt "fails" and
        // is not committed — the session is not exhausted.
        let mut delivered = Vec::new();
        for _ in 0..2 {
            let entry = session.next_entry().expect("entry");
            delivered.push(entry.name);
            session.commit();
        }
        let retry = session.next_entry().expect("third offered");
        assert_eq!(retry.name, "c.txt");
        assert!(!session.is_exhausted(), "uncommitted entry is not consumed");
        // Next callback: the same entry is offered again, then committed.
        let again = session.next_entry().expect("retried");
        assert_eq!(again.name, "c.txt");
        session.commit();
        assert!(session.next_entry().is_none());
        assert!(session.is_exhausted());
        assert_eq!(delivered, vec!["a.txt", "b.txt"]);
    }

    #[test]
    fn enumeration_session_filters_and_restarts() {
        let mut session = EnumerationSession::new(session_entries(&["a.txt", "b.log", "c.txt"]));
        // Filter captured on the first call.
        session.begin(Some("*.TXT"), false);
        let mut seen = Vec::new();
        while let Some(entry) = session.next_entry() {
            seen.push(entry.name);
            session.commit();
        }
        assert_eq!(seen, vec!["a.txt", "c.txt"]);
        assert!(session.is_exhausted());
        // Restart rewinds and re-captures the filter.
        session.begin(Some("*.log"), true);
        let mut restarted = Vec::new();
        while let Some(entry) = session.next_entry() {
            restarted.push(entry.name);
            session.commit();
        }
        assert_eq!(restarted, vec!["b.log"]);
        // Without restart, a new search expression is ignored.
        session.begin(Some("*.txt"), false);
        assert!(session.next_entry().is_none());
    }

    #[test]
    fn errors_map_to_stable_hresults() {
        assert_eq!(ProjectionError::NotFound.hresult() as u32, 0x8007_0002);
        assert_eq!(ProjectionError::NotDirectory.hresult() as u32, 0x8007_010B);
        assert_eq!(ProjectionError::IsDirectory.hresult() as u32, 0x8007_0005);
        assert_eq!(ProjectionError::InvalidPath.hresult() as u32, 0x8007_007B);
        assert_eq!(
            ProjectionError::Io(String::new()).hresult() as u32,
            0x8007_045D
        );
        assert_eq!(
            ProjectionError::mutation_denied_hresult() as u32,
            0x8007_0005
        );
        // HRESULTs are negative (failure) SEVERITY_ERROR values.
        for err in [
            ProjectionError::NotFound,
            ProjectionError::NotDirectory,
            ProjectionError::IsDirectory,
            ProjectionError::InvalidPath,
        ] {
            assert!(err.hresult() < 0);
        }
    }
}
