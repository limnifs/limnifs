//! Opened-image state and the operations over it.
//!
//! An image is opened in one of two modes:
//!
//! - `ImageInner::Full` — manifest, metadata and every declared local
//!   slab sidecar loaded (the [`ImageReader`] path). Metadata queries,
//!   content reads, extraction and deep verification are available.
//! - `ImageInner::ManifestOnly` — the manifest and its metadata parsed
//!   (inline or external sidecar) but at least one declared slab sidecar
//!   is absent next to the manifest (a manifest-only / network-first
//!   image). Metadata queries and manifest verification work; content
//!   operations return `LIMNIFS_ERR_UNSUPPORTED`.
//!
//! Metadata queries (`list`, `stat`) always read the parsed metadata blob
//! (`limnifs_core::query::path_map`), so they work identically in both
//! modes. Content reads go through [`ImageReader::file`] and
//! `FileReader::read_at`, which decode only the drops a window covers.

use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::live_tree::{self, LiveTreeSink};
use limnifs_core::query;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, parse_slab_index, read_external_metadata, verify, CoreError,
    ManifestCursor, MetadataBlob,
};
use limnifs_format::DropId;
use serde::Serialize;

use crate::error::FfiError;

/// An opened image handle behind the `limnifs_image *` opaque pointer.
pub struct LimnifsImage {
    inner: ImageInner,
    /// Recomputed `ManifestRoot` text (`b3:...`) as a C string; borrowed
    /// by `limnifs_image_merkle_root` for the lifetime of the handle.
    merkle_root: CString,
    slab_count: usize,
}

enum ImageInner {
    Full(Box<ImageReader>),
    ManifestOnly { blob: MetadataBlob, root_inode: u64 },
}

/// Parsed manifest-side state needed before deciding the open mode.
struct ManifestSummary {
    blob: MetadataBlob,
    root_inode: u64,
    slab_count: usize,
    /// True when at least one slab declared by the manifest has no
    /// local sidecar next to the manifest.
    missing_local_slabs: bool,
}

/// Parse the manifest's metadata (inline or external sidecar) and
/// inspect the slab index's local sidecar presence.
fn parse_manifest_summary(
    manifest: &[u8],
    manifest_path: &Path,
) -> Result<ManifestSummary, CoreError> {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor)?;
    parse_feature_flags_section(&mut cursor)?;
    let mut meta_ref = parse_metadata_reference(&mut cursor)?;
    let slab_index = parse_slab_index(&mut cursor)?;
    let image_dir = manifest_path.parent().unwrap_or_else(|| Path::new("."));
    let missing_local_slabs = slab_index.entries.iter().any(|entry| {
        !entry.locators.iter().any(|locator| {
            limnifs_core::locator::local_sidecar_name(&locator.uri)
                .is_ok_and(|name| image_dir.join(name).exists())
        })
    });
    let blob_wire: Vec<u8> = match meta_ref.inline_metadata.take() {
        Some(inline) => inline,
        None => read_external_metadata(&meta_ref, manifest_path)?,
    };
    let mut blob_cursor = ManifestCursor::new(&blob_wire);
    let blob = parse_metadata_blob(&mut blob_cursor)?;
    let root_inode = blob.root_inode_number().ok_or_else(|| CoreError::Corrupt {
        reason: "metadata blob: could not identify a unique root directory inode".into(),
    })?;
    if blob.inode_by_number(root_inode).is_none() {
        return Err(CoreError::Corrupt {
            reason: format!("metadata blob: root inode {root_inode} missing"),
        });
    }
    Ok(ManifestSummary {
        blob,
        root_inode,
        slab_count: slab_index.len(),
        missing_local_slabs,
    })
}

/// Open the image whose manifest is at `path`.
///
/// The manifest is read once to recompute its Merkle root and parse the
/// metadata; when every declared slab sidecar is present the full
/// [`ImageReader`] is opened over the same path, otherwise the image
/// opens in manifest-only mode.
pub fn open_image(path: &str) -> Result<LimnifsImage, FfiError> {
    let manifest_path = PathBuf::from(path);
    let manifest =
        std::fs::read(&manifest_path).map_err(|e| FfiError::io(format!("read {path}: {e}")))?;
    let report = verify::manifest_root(&manifest).map_err(FfiError::from)?;
    let merkle_root = CString::new(report.root.to_string())
        .map_err(|_| FfiError::corrupt("manifest root contained an interior NUL byte"))?;
    let summary = parse_manifest_summary(&manifest, &manifest_path).map_err(FfiError::from)?;
    let inner = if summary.missing_local_slabs {
        ImageInner::ManifestOnly {
            blob: summary.blob,
            root_inode: summary.root_inode,
        }
    } else {
        match ImageReader::open(&manifest_path, ReadConfig::default()) {
            Ok(reader) => ImageInner::Full(Box::new(reader)),
            Err(err) => return Err(FfiError::from(err)),
        }
    };
    Ok(LimnifsImage {
        inner,
        merkle_root,
        slab_count: summary.slab_count,
    })
}

/// Borrowed `ManifestRoot` text; valid for the lifetime of the handle.
pub fn merkle_root_ptr(image: &LimnifsImage) -> *const std::os::raw::c_char {
    image.merkle_root.as_ptr()
}

/// True when the image opened without its local slab sidecars.
pub const fn is_manifest_only(image: &LimnifsImage) -> bool {
    matches!(image.inner, ImageInner::ManifestOnly { .. })
}

/// One JSON list/stat entry (shape shared with the wasm bindings).
#[derive(Serialize)]
struct FfiEntry {
    path: String,
    inode: u64,
    mode: u32,
    size: u64,
    mtime_ns: u64,
    kind: &'static str,
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn entry_kind(mode: u32) -> &'static str {
    if query::is_directory(mode) {
        "dir"
    } else if query::is_symlink(mode) {
        "symlink"
    } else if query::is_regular_file(mode) {
        "file"
    } else {
        "other"
    }
}

impl FfiEntry {
    fn from_path_entry(path: String, entry: &query::PathEntry) -> Self {
        Self {
            path,
            inode: entry.inode_number,
            mode: entry.mode,
            size: entry.size,
            mtime_ns: entry.mtime_ns,
            kind: entry_kind(entry.mode),
        }
    }
}

/// JSON deep-verification report.
#[derive(Serialize)]
struct DeepVerifyReport {
    ok: bool,
    merkle_root: String,
    slabs: usize,
    drops_verified: u64,
    drops_failed: Vec<String>,
    missing_drops: Vec<String>,
    plaintext_bytes: u64,
}

fn zeroed_vec(len: usize, context: &str) -> Result<Vec<u8>, FfiError> {
    let mut buf: Vec<u8> = Vec::new();
    buf.try_reserve_exact(len)
        .map_err(|_| FfiError::alloc(format!("cannot allocate {len} bytes for {context}")))?;
    buf.resize(len, 0);
    Ok(buf)
}

fn read_all_bytes(reader: &ImageReader, path: &str) -> Result<Vec<u8>, FfiError> {
    let file = reader.file(path).map_err(FfiError::from)?;
    let size = file.size();
    let size_us = usize::try_from(size).map_err(|_| {
        FfiError::alloc(format!(
            "file {path:?} size {size} exceeds addressable memory"
        ))
    })?;
    let mut buf = zeroed_vec(size_us, &format!("file {path:?}"))?;
    let mut filled = 0usize;
    while filled < size_us {
        let n = file
            .read_at(filled as u64, &mut buf[filled..])
            .map_err(FfiError::from)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    if filled != size_us {
        return Err(FfiError::corrupt(format!(
            "short read for {path:?}: got {filled} of {size_us} bytes"
        )));
    }
    Ok(buf)
}

fn read_range_bytes(
    reader: &ImageReader,
    path: &str,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, FfiError> {
    let file = reader.file(path).map_err(FfiError::from)?;
    let size = file.size();
    if length == 0 || offset >= size {
        return Ok(Vec::new());
    }
    let remaining = size - offset;
    let want = if remaining > length as u64 {
        length
    } else {
        usize::try_from(remaining).unwrap_or(length)
    };
    if want == 0 {
        return Ok(Vec::new());
    }
    let mut buf = zeroed_vec(want, &format!("range of {path:?}"))?;
    let mut filled = 0usize;
    while filled < want {
        let n = file
            .read_at(offset + filled as u64, &mut buf[filled..])
            .map_err(FfiError::from)?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

fn core_io(err: &std::io::Error) -> CoreError {
    CoreError::Corrupt {
        reason: format!("extract: I/O error: {err}"),
    }
}

/// Relative path (from `walk_live_tree`'s hand-off) as the `/`-separated
/// spelling [`ImageReader::file`] resolves.
fn tree_rel_path(abs_path: &Path) -> String {
    abs_path.to_string_lossy().replace('\\', "/")
}

/// Live-tree sink that writes the image tree under `root`: directories
/// pre-order, regular files streamed through the opened reader (hardlinks
/// linked to the first name), symlinks recreated best effort, directory
/// identity (mode, mtime) applied after children are written.
struct ExtractSink<'a> {
    root: &'a Path,
    reader: &'a ImageReader,
    seen: HashMap<u64, PathBuf>,
    links: Vec<(PathBuf, PathBuf)>,
    dirs: Vec<(PathBuf, u32, u64)>,
}

impl ExtractSink<'_> {
    fn finish(self) -> Result<(), FfiError> {
        for (link_path, first_path) in self.links {
            if std::fs::hard_link(&first_path, &link_path).is_err() {
                std::fs::copy(&first_path, &link_path).map_err(|e| {
                    FfiError::io(format!(
                        "copy {} -> {}: {e}",
                        first_path.display(),
                        link_path.display()
                    ))
                })?;
            }
        }
        for (path, mode, mtime_ns) in self.dirs.iter().rev() {
            live_tree::apply_unix_identity_dir(path, *mode, *mtime_ns);
        }
        Ok(())
    }
}

impl LiveTreeSink for ExtractSink<'_> {
    fn on_directory(&mut self, abs_path: &Path) -> Result<(), CoreError> {
        std::fs::create_dir_all(self.root.join(abs_path)).map_err(|e| core_io(&e))
    }

    fn on_directory_inode(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let path = self.root.join(abs_path);
        std::fs::create_dir_all(&path).map_err(|e| core_io(&e))?;
        self.dirs.push((path, inode.mode, inode.mtime_ns));
        Ok(())
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        let path = self.root.join(abs_path);
        if let Some(first) = self.seen.get(&inode.number) {
            self.links.push((path, first.clone()));
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| core_io(&e))?;
        }
        self.seen.insert(inode.number, path.clone());
        let rel = tree_rel_path(abs_path);
        let mut source = self.reader.file(&rel)?;
        let file = std::fs::File::create(&path).map_err(|e| core_io(&e))?;
        let mut out = std::io::BufWriter::new(file);
        std::io::copy(&mut source, &mut out).map_err(|e| core_io(&e))?;
        out.flush().map_err(|e| core_io(&e))?;
        drop(out);
        live_tree::apply_unix_identity(&path, inode.mode, inode.mtime_ns);
        Ok(())
    }

    fn on_symlink(&mut self, abs_path: &Path, target: &str) -> Result<(), CoreError> {
        let path = self.root.join(abs_path);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, &path).map_err(|e| core_io(&e))?;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs as win_fs;
            if win_fs::symlink_file(target, &path)
                .or_else(|_| win_fs::symlink_dir(target, &path))
                .is_err()
            {
                return Err(CoreError::Corrupt {
                    reason: format!("extract: could not create symlink {}", path.display()),
                });
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, target);
        }
        Ok(())
    }
}

impl LimnifsImage {
    fn metadata(&self) -> (&MetadataBlob, u64) {
        match &self.inner {
            ImageInner::Full(reader) => (reader.metadata_blob(), reader.root_inode_number()),
            ImageInner::ManifestOnly { blob, root_inode } => (blob, *root_inode),
        }
    }

    fn reader(&self) -> Result<&ImageReader, FfiError> {
        match &self.inner {
            ImageInner::Full(reader) => Ok(reader.as_ref()),
            ImageInner::ManifestOnly { .. } => Err(FfiError::unsupported(
                "image was opened in manifest-only mode: slab sidecars are not present next to the manifest, so content operations are unavailable",
            )),
        }
    }

    fn merkle_root_text(&self) -> String {
        self.merkle_root.to_string_lossy().into_owned()
    }

    /// JSON array of every live path (root directory omitted), sorted by
    /// the normalized forward-slash path.
    pub fn list_json(&self) -> Result<String, FfiError> {
        let (blob, root_inode) = self.metadata();
        let map = query::path_map(blob, root_inode).map_err(FfiError::from)?;
        let mut entries: Vec<FfiEntry> = map
            .into_iter()
            .filter(|(path, _)| !path.as_os_str().is_empty())
            .map(|(path, entry)| FfiEntry::from_path_entry(normalize_path(&path), &entry))
            .collect();
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        serde_json::to_string(&entries)
            .map_err(|e| FfiError::corrupt(format!("serialize list: {e}")))
    }

    /// JSON object for one path; `LIMNIFS_ERR_NOT_FOUND` when absent.
    pub fn stat_json(&self, path: &str) -> Result<String, FfiError> {
        let (blob, root_inode) = self.metadata();
        let trimmed = path.trim_start_matches('/').trim_end_matches('/');
        let map = query::path_map(blob, root_inode).map_err(FfiError::from)?;
        let entry = map
            .get(Path::new(trimmed))
            .ok_or_else(|| FfiError::not_found(format!("path not found: {path}")))?;
        let out = FfiEntry::from_path_entry(normalize_path(Path::new(trimmed)), entry);
        serde_json::to_string(&out).map_err(|e| FfiError::corrupt(format!("serialize stat: {e}")))
    }

    /// Full plaintext of a regular file.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, FfiError> {
        let reader = self.reader()?;
        read_all_bytes(reader, path)
    }

    /// Bounded byte range of a regular file.
    pub fn read_range(&self, path: &str, offset: u64, length: usize) -> Result<Vec<u8>, FfiError> {
        let reader = self.reader()?;
        read_range_bytes(reader, path, offset, length)
    }

    /// Extract the whole live tree under `dest`.
    pub fn extract_to(&self, dest: &Path) -> Result<(), FfiError> {
        let reader = self.reader()?;
        let (blob, root_inode) = self.metadata();
        std::fs::create_dir_all(dest)
            .map_err(|e| FfiError::io(format!("create {}: {e}", dest.display())))?;
        let mut sink = ExtractSink {
            root: dest,
            reader,
            seen: HashMap::new(),
            links: Vec::new(),
            dirs: Vec::new(),
        };
        live_tree::walk_live_tree(blob, root_inode, &mut sink).map_err(FfiError::from)?;
        sink.finish()
    }

    /// Extract one regular file to `dest`.
    pub fn extract_file_to(&self, path: &str, dest: &Path) -> Result<(), FfiError> {
        let reader = self.reader()?;
        let (blob, root_inode) = self.metadata();
        let trimmed = path.trim_start_matches('/').trim_end_matches('/');
        let map = query::path_map(blob, root_inode).map_err(FfiError::from)?;
        let entry = map
            .get(Path::new(trimmed))
            .ok_or_else(|| FfiError::not_found(format!("path not found: {path}")))?;
        if !query::is_regular_file(entry.mode) {
            return Err(FfiError::corrupt(format!("{path:?}: not a regular file")));
        }
        let mut source = reader.file(path).map_err(FfiError::from)?;
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| FfiError::io(format!("create {}: {e}", parent.display())))?;
            }
        }
        let file = std::fs::File::create(dest)
            .map_err(|e| FfiError::io(format!("create {}: {e}", dest.display())))?;
        let mut out = std::io::BufWriter::new(file);
        std::io::copy(&mut source, &mut out)
            .map_err(|e| FfiError::io(format!("write {}: {e}", dest.display())))?;
        out.flush()
            .map_err(|e| FfiError::io(format!("flush {}: {e}", dest.display())))?;
        drop(out);
        live_tree::apply_unix_identity(dest, entry.mode, entry.mtime_ns);
        Ok(())
    }

    /// Deep verification report as JSON (see `include/limnifs.h`).
    pub fn verify_deep_json(&self) -> Result<String, FfiError> {
        let reader = self.reader()?;
        let (blob, _root_inode) = self.metadata();
        // Every slice-referenced drop must exist in the slabs.
        let mut missing: BTreeSet<String> = BTreeSet::new();
        for inode in &blob.inodes {
            if let ContentHandle::SliceMap(slices) = &inode.content_handle {
                for slice in slices {
                    if !reader.contains_drop(slice.drop_id.as_bytes()) {
                        missing.insert(slice.drop_id.to_text());
                    }
                }
            }
        }
        // Every stored drop must decode and hash to its DropId.
        let mut verified: u64 = 0;
        let mut failed: Vec<String> = Vec::new();
        let mut plaintext_bytes: u64 = 0;
        for raw in reader.drop_ids() {
            let id = DropId::from_bytes(raw);
            match reader.decoded(&raw) {
                Some(Ok(bytes)) => {
                    let actual = limnifs_core::merkle::hash_section(&bytes);
                    if actual == raw {
                        verified += 1;
                        plaintext_bytes += bytes.len() as u64;
                    } else {
                        failed.push(format!(
                            "{id}: content hash mismatch (computed {})",
                            DropId::from_bytes(actual).to_text()
                        ));
                    }
                }
                Some(Err(err)) => failed.push(format!("{id}: {err}")),
                None => failed.push(format!("{id}: drop absent from every slab")),
            }
        }
        let missing_drops: Vec<String> = missing.into_iter().collect();
        failed.sort();
        let report = DeepVerifyReport {
            ok: failed.is_empty() && missing_drops.is_empty(),
            merkle_root: self.merkle_root_text(),
            slabs: self.slab_count,
            drops_verified: verified,
            drops_failed: failed,
            missing_drops,
            plaintext_bytes,
        };
        serde_json::to_string(&report)
            .map_err(|e| FfiError::corrupt(format!("serialize verify report: {e}")))
    }
}
