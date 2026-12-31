//! Archive-format detection for `limni convert`.
//!
//! Detection is magic-first (gzip, `SquashFS`, `DwarFS`, ustar tar), with
//! the file extension as a fallback for tar archives whose magic is
//! absent (very old v7 tars) or for images named by suffix.

use std::io::Read;
use std::path::Path;

/// Prefix length read for detection: covers the ustar magic at offset
/// 257 (the 263rd byte is the last one inspected).
const DETECT_PREFIX_LEN: usize = 512;

/// Archive container formats `limni convert` recognizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// Uncompressed POSIX/GNU tar archive.
    Tar,
    /// gzip-compressed tar archive (`.tar.gz`, `.tgz`).
    TarGz,
    /// `SquashFS` 4.0 image (read by `squashfs.rs` in a build with the
    /// `tar` feature).
    SquashFs,
    /// `DwarFS` image (read by `dwarfs.rs` in a build with the `tar`
    /// feature).
    DwarFs,
}

impl ArchiveFormat {
    /// Human name of the detected format.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::SquashFs => "squashfs",
            Self::DwarFs => "dwarfs",
        }
    }
}

/// Detect the archive format of `path` from its leading bytes (magic
/// first, extension as fallback). `Ok(None)` when the input matches
/// no known archive container.
///
/// # Errors
///
/// Returns the underlying I/O error when the file cannot be opened or
/// read.
pub fn detect(path: &Path) -> std::io::Result<Option<ArchiveFormat>> {
    let mut file = std::fs::File::open(path)?;
    let mut head = Vec::with_capacity(DETECT_PREFIX_LEN);
    file.by_ref()
        .take(u64::try_from(DETECT_PREFIX_LEN).unwrap_or(u64::MAX))
        .read_to_end(&mut head)?;
    Ok(detect_bytes(&head, path))
}

/// Pure byte-level detection: `head` is the file prefix (up to 512
/// bytes); `path` supplies the extension fallback. The name is
/// lowercased before the suffix checks, so the comparisons are
/// intentionally case-sensitive.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
#[must_use]
pub fn detect_bytes(head: &[u8], path: &Path) -> Option<ArchiveFormat> {
    // Magic first.
    if head.len() >= 2 && head[0] == 0x1f && head[1] == 0x8b {
        return Some(ArchiveFormat::TarGz);
    }
    // SquashFS: little-endian "hsqs" (v4 on disk) or big-endian "sqsh".
    if head.starts_with(b"hsqs") || head.starts_with(b"sqsh") {
        return Some(ArchiveFormat::SquashFs);
    }
    // DwarFS section header magic.
    if head.starts_with(b"DWARFS") {
        return Some(ArchiveFormat::DwarFs);
    }
    // POSIX tar: "ustar" at offset 257.
    if head.len() >= 263 && &head[257..262] == b"ustar" {
        return Some(ArchiveFormat::Tar);
    }
    // Extension fallback.
    let name = path
        .file_name()
        .and_then(|n| n.to_str())?
        .to_ascii_lowercase();
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        return Some(ArchiveFormat::TarGz);
    }
    if name.ends_with(".tar") {
        return Some(ArchiveFormat::Tar);
    }
    if name.ends_with(".squashfs") || name.ends_with(".sqfs") {
        return Some(ArchiveFormat::SquashFs);
    }
    if name.ends_with(".dwarfs") {
        return Some(ArchiveFormat::DwarFs);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(name: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(name)
    }

    #[test]
    fn detects_by_magic() {
        assert_eq!(
            detect_bytes(&[0x1f, 0x8b, 0x08, 0x00], &path("archive.bin")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            detect_bytes(b"hsqsxx", &path("image.bin")),
            Some(ArchiveFormat::SquashFs)
        );
        assert_eq!(
            detect_bytes(b"DWARFS\x00", &path("image.bin")),
            Some(ArchiveFormat::DwarFs)
        );
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(
            detect_bytes(&tar, &path("archive.bin")),
            Some(ArchiveFormat::Tar)
        );
    }

    #[test]
    fn detects_by_extension_fallback() {
        assert_eq!(
            detect_bytes(&[], &path("archive.tar")),
            Some(ArchiveFormat::Tar)
        );
        assert_eq!(
            detect_bytes(&[], &path("archive.tar.gz")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            detect_bytes(&[], &path("ARCHIVE.TGZ")),
            Some(ArchiveFormat::TarGz)
        );
        assert_eq!(
            detect_bytes(&[], &path("root.sqfs")),
            Some(ArchiveFormat::SquashFs)
        );
        assert_eq!(
            detect_bytes(&[], &path("root.dwarfs")),
            Some(ArchiveFormat::DwarFs)
        );
        assert_eq!(detect_bytes(&[], &path("notes.txt")), None);
        assert_eq!(detect_bytes(&[], &path("")), None);
    }
}
