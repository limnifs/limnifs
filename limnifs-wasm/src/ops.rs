//! Pure programmable operations over in-memory `.lim` images (#494).
//!
//! Every operation is a deterministic mapping from input bytes to
//! output bytes: no filesystem access, no threads, no shared mutable
//! state. The `wasm-bindgen` exports in [`crate`] are thin `JsValue`
//! wrappers around these functions.
//!
//! Inputs use the same in-memory image representation as
//! [`crate::WasmImage::from_slices`]: manifest bytes with **inline**
//! metadata, plus a packed slab bundle
//! `[u32 LE count]([u32 LE len][slab bytes])*` — exactly what
//! [`crate::WasmImage::open_packed`] accepts.
//!
//! Determinism: every list is sorted, every map-ordered result is
//! accumulated into a `BTreeMap`, and JSON field order is fixed by the
//! struct definitions — the same inputs produce byte-identical output
//! on every platform.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use limnifs_core::codec::codec_name;
use limnifs_core::inode::{ContentHandle, Inode};
use limnifs_core::live_tree::{walk_live_tree, LiveTreeSink};
use limnifs_core::query;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::verify as core_verify;
use limnifs_core::{
    parse_dms_policy, parse_ec_params, parse_feature_flags_section, parse_history,
    parse_manifest_header, parse_metadata_blob, parse_metadata_reference, parse_slab_index,
    CoreError, ManifestCursor, ManifestHeader, MetadataBlob, FEATURE_FLAG_DMS, FEATURE_FLAG_EC,
};
use limnifs_format::DropId;
use serde::Serialize;

/// Normalize a platform path to forward slashes (the JS/wasm
/// convention — [`limnifs_core::query::path_map`] keys carry the host
/// separator, `\` on Windows).
#[must_use]
pub fn normalize_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// Directory-entry kind label shared by the reader entries and the
/// [`list`] op.
#[must_use]
pub fn entry_kind(mode: u32) -> &'static str {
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

/// Borrow the slab bodies from a packed slab bundle
/// `[u32 LE count]([u32 LE len][slab bytes])*`.
///
/// # Errors
///
/// Returns an error string on truncated input or a count that exceeds
/// the buffer.
pub fn unpack_slab_slices(packed: &[u8]) -> Result<Vec<&[u8]>, String> {
    if packed.is_empty() {
        return Ok(Vec::new());
    }
    let Some(head) = packed.first_chunk::<4>() else {
        return Err("packed slabs: truncated count".into());
    };
    let count = u32::from_le_bytes(*head) as usize;
    let mut pos = 4usize;
    if packed.len().saturating_sub(pos) < count.saturating_mul(4) {
        return Err("packed slabs: count exceeds buffer".into());
    }
    let mut slabs = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(len_bytes) = packed.get(pos..).and_then(<[u8]>::first_chunk::<4>) else {
            return Err("packed slabs: truncated slab length".into());
        };
        let len = u32::from_le_bytes(*len_bytes) as usize;
        pos += 4;
        let end = pos
            .checked_add(len)
            .ok_or("packed slabs: slab length overflow")?;
        let Some(body) = packed.get(pos..end) else {
            return Err("packed slabs: truncated slab body".into());
        };
        pos = end;
        slabs.push(body);
    }
    Ok(slabs)
}

/// Unpack a length-prefixed slab bundle into owned slab buffers.
///
/// # Errors
///
/// Returns an error string on truncated input or a count that exceeds
/// the buffer.
pub fn unpack_slabs(packed: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    Ok(unpack_slab_slices(packed)?
        .into_iter()
        .map(<[u8]>::to_vec)
        .collect())
}

/// Pack slab buffers into the length-prefixed bundle shape
/// `[u32 LE count]([u32 LE len][slab bytes])*` — the inverse of
/// [`unpack_slab_slices`], and the shape `openPacked` and every op
/// accept.
///
/// # Panics
///
/// Panics if the slab count or a slab's length exceeds `u32::MAX`
/// (writer-produced slabs are capped far below that).
#[must_use]
pub fn pack_slab_slices(slabs: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        &u32::try_from(slabs.len())
            .expect("slab count fits u32")
            .to_le_bytes(),
    );
    for slab in slabs {
        out.extend_from_slice(
            &u32::try_from(slab.len())
                .expect("slab length fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(slab);
    }
    out
}

/// Manifest essentials the ops read (inline metadata only, like
/// [`ImageReader::from_memory`]).
struct ManifestInfo {
    header: ManifestHeader,
    feature_flag_count: usize,
    blob: MetadataBlob,
    root_inode: u64,
    slab_index_len: usize,
    history_len: usize,
}

/// Parse the required manifest sections through history, then the
/// inlined metadata blob and its root inode.
fn parse_manifest(manifest: &[u8]) -> Result<ManifestInfo, String> {
    let mut cursor = ManifestCursor::new(manifest);
    let header = parse_manifest_header(&mut cursor).map_err(|e| e.to_string())?;
    let flags = parse_feature_flags_section(&mut cursor).map_err(|e| e.to_string())?;
    let meta_ref = parse_metadata_reference(&mut cursor).map_err(|e| e.to_string())?;
    let slab_index = parse_slab_index(&mut cursor).map_err(|e| e.to_string())?;
    // Advance past the flag-gated EC/DMS sections so `parse_history`
    // starts at the right offset (mirrors `core_verify::manifest_root` and
    // the CLI's manifest reader).
    if flags.is_required(FEATURE_FLAG_EC) || flags.get(FEATURE_FLAG_EC).is_some() {
        parse_ec_params(&mut cursor).map_err(|e| e.to_string())?;
    }
    if flags.is_required(FEATURE_FLAG_DMS) || flags.get(FEATURE_FLAG_DMS).is_some() {
        parse_dms_policy(&mut cursor).map_err(|e| e.to_string())?;
    }
    let history = parse_history(&mut cursor).map_err(|e| e.to_string())?;
    let inline = meta_ref.inline_metadata.as_deref().ok_or_else(|| {
        "image has external metadata; the wasm ops require inline metadata".to_string()
    })?;
    let mut blob_cursor = ManifestCursor::new(inline);
    let blob = parse_metadata_blob(&mut blob_cursor).map_err(|e| e.to_string())?;
    let root_inode = blob
        .root_inode_number()
        .ok_or_else(|| "metadata blob: no unique root directory inode".to_string())?;
    if blob.inode_by_number(root_inode).is_none() {
        return Err(format!("metadata blob: root inode {root_inode} missing"));
    }
    Ok(ManifestInfo {
        header,
        feature_flag_count: flags.len(),
        blob,
        root_inode,
        slab_index_len: slab_index.len(),
        history_len: history.len(),
    })
}

/// One entry of the [`list`] result: path, logical size, and kind.
#[derive(Clone, Debug, Serialize)]
pub struct ListEntry {
    pub path: String,
    pub size: u64,
    pub kind: &'static str,
}

fn list_from_info(info: &ManifestInfo) -> Result<Vec<ListEntry>, String> {
    let map = query::path_map(&info.blob, info.root_inode).map_err(|e| e.to_string())?;
    let mut entries: Vec<ListEntry> = map
        .into_iter()
        // The root directory is the empty path — listing shows the
        // paths *inside* the image.
        .filter(|(path, _)| !path.as_os_str().is_empty())
        .map(|(path, e)| ListEntry {
            path: normalize_path(&path),
            size: e.size,
            kind: entry_kind(e.mode),
        })
        .collect();
    // `path_map` iterates in host-path order; re-sort by the
    // normalized (forward-slash) path so Windows and Unix agree.
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

/// List every live path in the image with its logical size:
/// `[{"path","size","kind"}]`, sorted by path (the root directory is
/// omitted).
///
/// # Errors
///
/// Returns an error string on malformed manifest/slab bundle or
/// corrupt metadata.
pub fn list(manifest: &[u8], packed_slabs: &[u8]) -> Result<String, String> {
    // `list` reads only metadata, but the bundle shape is still
    // validated so every op rejects the same malformed inputs.
    let _ = unpack_slab_slices(packed_slabs)?;
    let info = parse_manifest(manifest)?;
    let entries = list_from_info(&info)?;
    serde_json::to_string(&entries).map_err(|e| e.to_string())
}

/// Read a regular file's full plaintext bytes through an open
/// [`ImageReader`].
pub(crate) fn read_file_bytes(reader: &ImageReader, path: &str) -> Result<Vec<u8>, String> {
    let mut file = reader.file(path).map_err(|e| e.to_string())?;
    let mut out = Vec::with_capacity(usize::try_from(file.size()).unwrap_or(0));
    file.read_to_end(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Read a regular file's full plaintext bytes: `cat(image, path)`.
///
/// # Errors
///
/// Returns an error string if the path is missing, non-regular,
/// corrupt, or the manifest/slab bundle is malformed.
pub fn cat(manifest: &[u8], packed_slabs: &[u8], path: &str) -> Result<Vec<u8>, String> {
    let slabs = unpack_slabs(packed_slabs)?;
    let reader = ImageReader::from_memory(manifest, slabs, ReadConfig::default())
        .map_err(|e| e.to_string())?;
    read_file_bytes(&reader, path)
}

/// Result of [`verify`].
#[derive(Clone, Debug, Serialize)]
pub struct VerifyResult {
    /// True iff the manifest parsed, its `ManifestRoot` recomputed,
    /// every referenced drop exists in the slabs, every stored drop
    /// hashed to its `DropId`, and no unattributed manifest bytes
    /// remain.
    pub ok: bool,
    /// First failure reason when the manifest, metadata, or slabs
    /// could not be parsed (`null` otherwise).
    pub error: Option<String>,
    /// Recomputed `ManifestRoot` (`b3:...`), when the manifest parsed.
    pub merkle_root: Option<String>,
    /// Manifest bytes after the history section that no known section
    /// accounted for. Non-zero makes `ok` false.
    pub extra_bytes: usize,
    /// Slab buffers parsed from the bundle.
    pub slabs: usize,
    /// Stored drops whose decoded plaintext hashed to their drop id.
    pub drops_verified: usize,
    /// Drop ids (text form) that failed decode or hash verification,
    /// sorted.
    pub drops_failed: Vec<String>,
    /// Drop ids referenced by the metadata but absent from the slabs,
    /// sorted.
    pub missing_drops: Vec<String>,
    /// Plaintext bytes hashed during the deep pass.
    pub plaintext_bytes: u64,
}

impl VerifyResult {
    fn empty() -> Self {
        Self {
            ok: false,
            error: None,
            merkle_root: None,
            extra_bytes: 0,
            slabs: 0,
            drops_verified: 0,
            drops_failed: Vec::new(),
            missing_drops: Vec::new(),
            plaintext_bytes: 0,
        }
    }
}

/// Verify an image: recompute the manifest Merkle root, check every
/// drop referenced by the metadata exists, and deep-verify every
/// stored drop (`BLAKE3(plaintext) == DropId`).
///
/// Follows `limni verify --deep`'s checks, sequentially (no threads).
/// The returned JSON always has the [`VerifyResult`] shape; parse
/// failures are reported as `ok: false` with an `error` string rather
/// than thrown.
///
/// The root is *recomputed* from the manifest bytes; compare the
/// returned `merkle_root` with a trusted `ManifestRoot` to detect
/// manifest tampering.
///
/// # Errors
///
/// Returns an error string only if the result cannot be serialized.
pub fn verify(manifest: &[u8], packed_slabs: &[u8]) -> Result<String, String> {
    let result = verify_inner(manifest, packed_slabs);
    serde_json::to_string(&result).map_err(|e| e.to_string())
}

fn verify_inner(manifest: &[u8], packed_slabs: &[u8]) -> VerifyResult {
    let mut result = VerifyResult::empty();
    let report = match core_verify::manifest_root(manifest) {
        Ok(report) => report,
        Err(e) => {
            result.error = Some(e.to_string());
            return result;
        }
    };
    result.merkle_root = Some(report.root.to_string());
    result.extra_bytes = report.extra_bytes_remaining;

    let info = match parse_manifest(manifest) {
        Ok(info) => info,
        Err(e) => {
            result.error = Some(e);
            return result;
        }
    };
    let slabs = match unpack_slabs(packed_slabs) {
        Ok(slabs) => slabs,
        Err(e) => {
            result.error = Some(e);
            return result;
        }
    };
    let store = match SlabStore::from_bytes(slabs) {
        Ok(store) => store,
        Err(e) => {
            result.error = Some(e.to_string());
            return result;
        }
    };
    result.slabs = store.slab_count();

    // (1) Every drop referenced by the metadata must exist in a slab.
    let mut missing: std::collections::BTreeSet<[u8; 32]> = std::collections::BTreeSet::new();
    for inode in &info.blob.inodes {
        if let ContentHandle::SliceMap(slices) = &inode.content_handle {
            for slice in slices {
                if !store.contains(slice.drop_id.as_bytes()) {
                    missing.insert(*slice.drop_id.as_bytes());
                }
            }
        }
    }
    result.missing_drops = missing
        .iter()
        .map(|id| DropId::from_bytes(*id).to_text())
        .collect();

    // (2) Every stored drop's plaintext must hash to its drop id.
    // Sort the ids first: `drop_index_keys` iterates a HashMap, and
    // sorting makes the failure list deterministic.
    let mut ids: Vec<[u8; 32]> = store.drop_index_keys().copied().collect();
    ids.sort_unstable();
    let drop_ids: Vec<DropId> = ids.iter().map(|id| DropId::from_bytes(*id)).collect();
    let drops = core_verify::verify_drops(&store, &drop_ids);
    result.drops_verified = drops.verified;
    result.drops_failed = drops.failed.iter().map(|d| d.to_text()).collect();
    result.plaintext_bytes = drops.plaintext_bytes;

    result.ok = result.extra_bytes == 0
        && result.missing_drops.is_empty()
        && result.drops_failed.is_empty();
    result
}

/// Wire-format version triple of the manifest header.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Versions {
    pub drop_store: u16,
    pub metadata: u16,
    pub manifest: u16,
}

/// One codec's share of the stored drops.
#[derive(Clone, Debug, Serialize)]
pub struct CodecStats {
    /// Wire codec id (`DropRecord::representation.codec`).
    pub id: u8,
    /// Registered codec name, or `"unknown"` for an unregistered id.
    pub name: String,
    /// Drops stored with this codec.
    pub drops: u64,
    /// Sum of those drops' plaintext lengths.
    pub plaintext_bytes: u64,
    /// Sum of those drops' compressed lengths in their solid windows.
    pub stored_bytes: u64,
}

/// Result of [`stats`].
#[derive(Clone, Debug, Serialize)]
pub struct Stats {
    pub merkle_root: String,
    pub versions: Versions,
    pub feature_flags: usize,
    pub slab_index_entries: usize,
    pub history_entries: usize,
    pub slabs: usize,
    /// Total physical slab bytes (headers, drop records, solid windows).
    pub slab_bytes: u64,
    /// Unique drop ids indexed across all slabs.
    pub drops: usize,
    /// Drops referenced by the live tree.
    pub unique_drops: u64,
    /// Drops referenced by the live tree but absent from the slabs.
    pub unresolved_drops: u64,
    pub logical_bytes: u64,
    pub unique_plaintext_bytes: u64,
    pub stored_bytes: u64,
    pub inline_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub regular_files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub inline_files: u64,
    /// Per-codec breakdown of the stored drops, ascending by codec id.
    pub codecs: Vec<CodecStats>,
}

#[derive(Default)]
struct CodecAcc {
    drops: u64,
    plaintext_bytes: u64,
    stored_bytes: u64,
}

fn stats_inner(manifest: &[u8], packed_slabs: &[u8]) -> Result<Stats, String> {
    let slabs = unpack_slabs(packed_slabs)?;
    let info = parse_manifest(manifest)?;
    let report = core_verify::manifest_root(manifest).map_err(|e| e.to_string())?;
    let store = SlabStore::from_bytes(slabs).map_err(|e| e.to_string())?;

    let slabs_count = store.slab_count();
    let slab_bytes: u64 = (0..slabs_count)
        .filter_map(|ordinal| store.slab(ordinal))
        .map(|bytes| bytes.len() as u64)
        .sum();

    let mut codec_acc: BTreeMap<u8, CodecAcc> = BTreeMap::new();
    for id in store.drop_index_keys() {
        if let Some((record, _slab_id)) = store.drop_record(id) {
            let acc = codec_acc.entry(record.representation.codec).or_default();
            acc.drops += 1;
            acc.plaintext_bytes += u64::from(record.plaintext_len);
            acc.stored_bytes += u64::from(record.len_in_window);
        }
    }
    let codecs = codec_acc
        .into_iter()
        .map(|(id, acc)| CodecStats {
            id,
            name: codec_name(id).unwrap_or("unknown").to_string(),
            drops: acc.drops,
            plaintext_bytes: acc.plaintext_bytes,
            stored_bytes: acc.stored_bytes,
        })
        .collect();

    let hints = core_verify::slab_hints_from_manifest(manifest)
        .ok()
        .flatten();
    let summary = query::stored_size_summary(&info.blob, info.root_inode, &store, hints.as_ref())
        .map_err(|e| e.to_string())?;
    let tree = summary.tree;

    Ok(Stats {
        merkle_root: report.root.to_string(),
        versions: Versions {
            drop_store: info.header.drop_store_version,
            metadata: info.header.metadata_version,
            manifest: info.header.manifest_version,
        },
        feature_flags: info.feature_flag_count,
        slab_index_entries: info.slab_index_len,
        history_entries: info.history_len,
        slabs: slabs_count,
        slab_bytes,
        drops: store.drop_count(),
        unique_drops: tree.unique_drops,
        unresolved_drops: summary.unresolved_drops,
        logical_bytes: tree.logical_bytes,
        unique_plaintext_bytes: summary.unique_plaintext_bytes,
        stored_bytes: summary.stored_bytes,
        inline_bytes: summary.inline_bytes,
        dedup_saved_bytes: summary.dedup_saved_bytes,
        regular_files: tree.regular_files,
        directories: tree.directories,
        symlinks: tree.symlinks,
        inline_files: tree.inline_files,
        codecs,
    })
}

/// Summarize an image: drops, slabs, and codecs, plus the tree's
/// logical/dedup/stored byte accounting.
///
/// Touches only parsed slab record tables — never decompresses a
/// drop.
///
/// # Errors
///
/// Returns an error string on malformed manifest/slab bundle or
/// corrupt metadata.
pub fn stats(manifest: &[u8], packed_slabs: &[u8]) -> Result<String, String> {
    let stats = stats_inner(manifest, packed_slabs)?;
    serde_json::to_string(&stats).map_err(|e| e.to_string())
}

/// Result of [`diff`]: flat, sorted path lists.
#[derive(Clone, Debug, Serialize)]
pub struct DiffResult {
    /// Paths present only in image B.
    pub added: Vec<String>,
    /// Paths present only in image A.
    pub removed: Vec<String>,
    /// Paths present in both whose type, mode, or content differs.
    pub changed: Vec<String>,
}

/// Content identity of an inode for [`diff`]. Directories compare by
/// type only (child changes are reported on the child paths, not on
/// every ancestor directory); everything else compares by content:
/// inline bytes, slice map, symlink target, device/pipe id.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ContentId {
    Directory,
    Inline(Vec<u8>),
    SharedInline(usize),
    Slices(Vec<limnifs_core::SliceRef>),
    Symlink(String),
    Device(u64),
    Pipe(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fingerprint {
    mode: u32,
    content: ContentId,
}

fn fingerprint(inode: &Inode) -> Fingerprint {
    let content = match &inode.content_handle {
        ContentHandle::Directory(_) => ContentId::Directory,
        ContentHandle::InlineData(data) => ContentId::Inline(data.clone()),
        ContentHandle::SharedInline(index) => ContentId::SharedInline(*index),
        ContentHandle::SliceMap(slices) => ContentId::Slices(slices.clone()),
        ContentHandle::Symlink(target) => ContentId::Symlink(target.clone()),
        ContentHandle::Device(device) => ContentId::Device(*device),
        ContentHandle::Pipe(pipe) => ContentId::Pipe(*pipe),
    };
    Fingerprint {
        mode: inode.mode,
        content,
    }
}

/// Collects one fingerprint per live path (root omitted).
struct FingerprintSink {
    tree: BTreeMap<String, Fingerprint>,
}

impl FingerprintSink {
    fn record(&mut self, path: &Path, inode: &Inode) {
        let key = normalize_path(path);
        if !key.is_empty() {
            self.tree.insert(key, fingerprint(inode));
        }
    }
}

impl LiveTreeSink for FingerprintSink {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_directory_inode(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.record(abs_path, inode);
        Ok(())
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.record(abs_path, inode);
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_symlink_inode(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
        _target: &str,
    ) -> Result<(), CoreError> {
        self.record(abs_path, inode);
        Ok(())
    }
}

fn fingerprint_map(
    blob: &MetadataBlob,
    root_inode: u64,
) -> Result<BTreeMap<String, Fingerprint>, String> {
    let mut sink = FingerprintSink {
        tree: BTreeMap::new(),
    };
    walk_live_tree(blob, root_inode, &mut sink).map_err(|e| e.to_string())?;
    Ok(sink.tree)
}

/// Diff two images by path: `{"added":[],"removed":[],"changed":[]}`
/// (flat, sorted).
///
/// "Changed" compares content and mode, not timestamps: a regular
/// file is equal iff its mode, inline bytes or slice map, or symlink
/// target are identical. Only metadata is read — slab bytes are
/// validated for bundle shape but never decoded.
///
/// # Errors
///
/// Returns an error string on malformed manifest/slab bundle or
/// corrupt metadata.
pub fn diff(
    manifest_a: &[u8],
    packed_slabs_a: &[u8],
    manifest_b: &[u8],
    packed_slabs_b: &[u8],
) -> Result<String, String> {
    let _ = unpack_slab_slices(packed_slabs_a)?;
    let _ = unpack_slab_slices(packed_slabs_b)?;
    let info_a = parse_manifest(manifest_a)?;
    let info_b = parse_manifest(manifest_b)?;
    let map_a = fingerprint_map(&info_a.blob, info_a.root_inode)?;
    let map_b = fingerprint_map(&info_b.blob, info_b.root_inode)?;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (path, fp_a) in &map_a {
        match map_b.get(path) {
            None => removed.push(path.clone()),
            Some(fp_b) if fp_b != fp_a => changed.push(path.clone()),
            Some(_) => {}
        }
    }
    for path in map_b.keys() {
        if !map_a.contains_key(path) {
            added.push(path.clone());
        }
    }
    let result = DiffResult {
        added,
        removed,
        changed,
    };
    serde_json::to_string(&result).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::locator::local_sidecar_name;
    use limnifs_core::read::ReadConfig;
    use limnifs_write::WriteArtifact;
    use std::path::PathBuf;

    fn pack_slabs(slabs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(
            &u32::try_from(slabs.len())
                .expect("slab count fits u32")
                .to_le_bytes(),
        );
        for slab in slabs {
            out.extend_from_slice(
                &u32::try_from(slab.len())
                    .expect("slab length fits u32")
                    .to_le_bytes(),
            );
            out.extend_from_slice(slab);
        }
        out
    }

    fn artifact_slabs(artifact: &WriteArtifact) -> Vec<Vec<u8>> {
        artifact.slabs.iter().map(|s| s.bytes.clone()).collect()
    }

    fn packed_for(artifact: &WriteArtifact) -> Vec<u8> {
        pack_slabs(&artifact_slabs(artifact))
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("limnifs-wasm-ops-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn parse_json(s: &str) -> serde_json::Value {
        serde_json::from_str(s).expect("valid json")
    }

    fn big_blob() -> Vec<u8> {
        (0..120_000usize)
            .map(|i| u8::try_from((i * 19 + 5) % 251).expect("mod 251 fits u8"))
            .collect()
    }

    /// Materialize an artifact as an on-disk image and open it with
    /// the native `ImageReader::open` path (the reference reader).
    fn open_native(artifact: &WriteArtifact, dir: &Path) -> ImageReader {
        let manifest_path = dir.join("image.lim");
        std::fs::write(&manifest_path, &artifact.bytes).expect("write manifest");
        for slab in &artifact.slabs {
            let name = local_sidecar_name(&slab.locator).expect("sidecar name");
            std::fs::write(dir.join(name), &slab.bytes).expect("write slab");
        }
        ImageReader::open(&manifest_path, ReadConfig::default()).expect("native open")
    }

    /// Shared fixture: `hello.txt` (inline) + `sub/big.bin` (a 120000-byte
    /// slice-backed file). Returns (dir, artifact, packed slabs, big).
    fn basic_fixture(tag: &str) -> (PathBuf, WriteArtifact, Vec<u8>, Vec<u8>) {
        let dir = temp_dir(tag);
        std::fs::create_dir_all(dir.join("sub")).expect("mkdir sub");
        let big = big_blob();
        std::fs::write(dir.join("hello.txt"), b"hello from wasm ops").expect("write small");
        std::fs::write(dir.join("sub/big.bin"), &big).expect("write big");
        let artifact = limnifs_write::write_directory(&dir).expect("pack");
        let packed = packed_for(&artifact);
        (dir, artifact, packed, big)
    }

    #[test]
    fn ops_list_and_cat_match_native_reader() {
        let (dir, artifact, packed, big) = basic_fixture("basic-list");

        // list: sorted paths with sizes and kinds; root omitted.
        let listed = parse_json(&list(&artifact.bytes, &packed).expect("list"));
        let entries = listed.as_array().expect("array");
        let paths: Vec<&str> = entries
            .iter()
            .map(|e| e["path"].as_str().expect("path"))
            .collect();
        assert_eq!(paths, ["hello.txt", "sub", "sub/big.bin"]);
        let mut sorted = paths.clone();
        sorted.sort_unstable();
        assert_eq!(paths, sorted, "list output is sorted");
        assert_eq!(entries[0]["size"], 19);
        assert_eq!(entries[0]["kind"], "file");
        assert_eq!(entries[1]["kind"], "dir");
        assert_eq!(entries[2]["size"], 120_000);

        // cat: byte-exact against the source and the native reader.
        assert_eq!(
            cat(&artifact.bytes, &packed, "hello.txt").expect("cat small"),
            b"hello from wasm ops"
        );
        assert_eq!(
            cat(&artifact.bytes, &packed, "/sub/big.bin").expect("cat big"),
            big
        );
        let native = open_native(&artifact, &dir);
        let mut native_big = Vec::new();
        native
            .file("sub/big.bin")
            .expect("native file")
            .read_to_end(&mut native_big)
            .expect("native read");
        assert_eq!(
            cat(&artifact.bytes, &packed, "sub/big.bin").expect("cat big"),
            native_big
        );

        // Determinism: repeated calls return byte-identical output.
        assert_eq!(
            list(&artifact.bytes, &packed).expect("list"),
            list(&artifact.bytes, &packed).expect("list")
        );
        assert_eq!(
            cat(&artifact.bytes, &packed, "sub/big.bin").expect("cat"),
            big
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ops_verify_and_stats_match_writer() {
        let (dir, artifact, packed, _big) = basic_fixture("basic-verify");

        // verify: ok, recomputed root matches the writer's.
        let verified = parse_json(&verify(&artifact.bytes, &packed).expect("verify"));
        assert_eq!(verified["ok"], true, "verify result: {verified}");
        assert_eq!(
            verified["merkle_root"].as_str().expect("root"),
            artifact.merkle_root.to_string()
        );
        assert_eq!(verified["error"], serde_json::Value::Null);
        assert_eq!(verified["extra_bytes"], 0);
        assert_eq!(verified["slabs"], artifact.slabs.len());
        assert_eq!(verified["drops_verified"], artifact.drop_count);
        assert!(
            verified["drops_failed"]
                .as_array()
                .expect("failed")
                .is_empty(),
            "no failed drops"
        );
        assert!(
            verified["missing_drops"]
                .as_array()
                .expect("missing")
                .is_empty(),
            "no missing drops"
        );
        assert_eq!(verified["plaintext_bytes"], 120_000);

        // stats: slabs, drops, codecs, and tree accounting.
        let stats_json = stats(&artifact.bytes, &packed).expect("stats");
        let st = parse_json(&stats_json);
        assert_eq!(
            st["merkle_root"].as_str().expect("root"),
            artifact.merkle_root.to_string()
        );
        assert_eq!(st["slabs"], artifact.slabs.len());
        assert_eq!(st["drops"], artifact.drop_count);
        assert_eq!(
            st["slab_bytes"].as_u64().expect("slab_bytes"),
            artifact
                .slabs
                .iter()
                .map(|s| s.bytes.len() as u64)
                .sum::<u64>()
        );
        assert_eq!(st["regular_files"], 2);
        // Directories include the root directory (root + `sub`).
        assert_eq!(st["directories"], 2);
        assert_eq!(st["symlinks"], 0);
        assert_eq!(st["inline_files"], 1);
        assert_eq!(st["logical_bytes"].as_u64().expect("logical"), 120_000 + 19);
        assert_eq!(st["unique_drops"], artifact.drop_count as u64);
        assert_eq!(st["unresolved_drops"], 0);
        let codecs = st["codecs"].as_array().expect("codecs");
        assert!(!codecs.is_empty(), "codec summary present");
        let codec_drops: u64 = codecs
            .iter()
            .map(|c| c["drops"].as_u64().expect("drops"))
            .sum();
        assert_eq!(codec_drops, artifact.drop_count as u64);
        assert!(codecs
            .iter()
            .all(|c| !c["name"].as_str().expect("name").is_empty()));
        // codecs are ascending by id
        let ids: Vec<u64> = codecs
            .iter()
            .map(|c| c["id"].as_u64().expect("id"))
            .collect();
        let mut sorted_ids = ids.clone();
        sorted_ids.sort_unstable();
        assert_eq!(ids, sorted_ids);

        // Determinism: repeated calls return byte-identical output.
        assert_eq!(stats(&artifact.bytes, &packed).expect("stats"), stats_json);
        assert_eq!(
            verify(&artifact.bytes, &packed).expect("verify"),
            verify(&artifact.bytes, &packed).expect("verify")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_reports_corrupt_slab_and_missing_drops() {
        let dir = temp_dir("corrupt");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let payload: Vec<u8> = (0..50_000usize)
            .map(|i| u8::try_from(i % 251).expect("u8"))
            .collect();
        std::fs::write(dir.join("data.bin"), &payload).expect("write");
        let artifact = limnifs_write::write_directory(&dir).expect("pack");
        let slabs = artifact_slabs(&artifact);

        // Clean verify is ok first.
        let clean = parse_json(&verify(&artifact.bytes, &packed_for(&artifact)).expect("verify"));
        assert_eq!(clean["ok"], true, "{clean}");

        // Flip a byte in the first slab's solid window: the drop either
        // fails to decode or its plaintext hash no longer matches.
        let mut bad_slabs = slabs.clone();
        let window = limnifs_core::parse_slab(&bad_slabs[0])
            .expect("parse slab")
            .solid_window_offset();
        bad_slabs[0][window] ^= 0xFF;
        let corrupted =
            parse_json(&verify(&artifact.bytes, &pack_slabs(&bad_slabs)).expect("verify corrupt"));
        assert_eq!(corrupted["ok"], false, "{corrupted}");
        assert_eq!(corrupted["error"], serde_json::Value::Null, "{corrupted}");
        assert!(
            !corrupted["drops_failed"]
                .as_array()
                .expect("failed")
                .is_empty(),
            "corruption reported"
        );
        assert_eq!(corrupted["drops_verified"], 0);

        // Missing slab: referenced drops are reported, not panicked on.
        let missing =
            parse_json(&verify(&artifact.bytes, &pack_slabs(&[])).expect("verify missing"));
        assert_eq!(missing["ok"], false);
        assert!(
            !missing["missing_drops"]
                .as_array()
                .expect("missing")
                .is_empty(),
            "missing slabs reported"
        );

        // Malformed manifest: reported as ok:false with an error, not thrown.
        let malformed = parse_json(&verify(b"not a manifest", &pack_slabs(&[])).expect("verify"));
        assert_eq!(malformed["ok"], false);
        assert!(
            !malformed["error"].as_str().expect("error").is_empty(),
            "error message present"
        );
        assert!(malformed["merkle_root"].is_null());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_reports_added_removed_and_changed_paths() {
        let dir_a = temp_dir("diff-a");
        let dir_b = temp_dir("diff-b");
        for (dir, files) in [
            (
                &dir_a,
                vec![
                    ("a.txt", "unchanged"),
                    ("gone.txt", "removed"),
                    ("mod.txt", "v1"),
                    ("keep/move.txt", "same"),
                ],
            ),
            (
                &dir_b,
                vec![
                    ("a.txt", "unchanged"),
                    ("mod.txt", "v2-changed"),
                    ("new.txt", "added"),
                    ("keep/move.txt", "same"),
                    ("keep/extra.txt", "added nested"),
                ],
            ),
        ] {
            for (path, content) in files {
                let full = dir.join(path);
                if let Some(parent) = full.parent() {
                    std::fs::create_dir_all(parent).expect("mkdir");
                }
                std::fs::write(full, content).expect("write");
            }
        }
        let art_a = limnifs_write::write_directory(&dir_a).expect("pack a");
        let art_b = limnifs_write::write_directory(&dir_b).expect("pack b");
        let pa = packed_for(&art_a);
        let pb = packed_for(&art_b);

        let result = parse_json(&diff(&art_a.bytes, &pa, &art_b.bytes, &pb).expect("diff"));
        assert_eq!(
            result["added"],
            serde_json::json!(["keep/extra.txt", "new.txt"])
        );
        assert_eq!(result["removed"], serde_json::json!(["gone.txt"]));
        assert_eq!(result["changed"], serde_json::json!(["mod.txt"]));

        // Diffing an image against itself is empty.
        let same = parse_json(&diff(&art_a.bytes, &pa, &art_a.bytes, &pa).expect("diff self"));
        assert_eq!(same["added"], serde_json::json!([]));
        assert_eq!(same["removed"], serde_json::json!([]));
        assert_eq!(same["changed"], serde_json::json!([]));

        // Determinism.
        assert_eq!(
            diff(&art_a.bytes, &pa, &art_b.bytes, &pb).expect("diff"),
            diff(&art_a.bytes, &pa, &art_b.bytes, &pb).expect("diff")
        );

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[test]
    fn ops_handle_inline_only_image_and_reject_bad_inputs() {
        // Small inline-only tree: no slabs at all.
        let dir = temp_dir("inline-only");
        std::fs::write(dir.join("tiny.txt"), b"tiny").expect("write");
        let artifact = limnifs_write::write_directory(&dir).expect("pack");
        assert!(artifact.slabs.is_empty(), "small files stay inline");
        let packed = pack_slabs(&[]);

        let listed = parse_json(&list(&artifact.bytes, &packed).expect("list"));
        assert_eq!(listed[0]["path"], "tiny.txt");
        assert_eq!(
            cat(&artifact.bytes, &packed, "tiny.txt").expect("cat"),
            b"tiny"
        );
        let verified = parse_json(&verify(&artifact.bytes, &packed).expect("verify"));
        assert_eq!(verified["ok"], true, "{verified}");
        assert_eq!(verified["slabs"], 0);
        assert_eq!(verified["drops_verified"], 0);
        let st = parse_json(&stats(&artifact.bytes, &packed).expect("stats"));
        assert_eq!(st["slabs"], 0);
        assert_eq!(st["drops"], 0);
        assert_eq!(st["inline_files"], 1);
        assert_eq!(st["codecs"], serde_json::json!([]));

        // Error paths.
        assert!(cat(&artifact.bytes, &packed, "missing.txt").is_err());
        assert!(cat(&artifact.bytes, &packed, "").is_err());
        assert!(list(b"not a manifest", &packed).is_err());
        assert!(list(&artifact.bytes, b"\x01").is_err(), "truncated bundle");
        assert!(stats(&artifact.bytes, b"\x01").is_err());
        assert!(diff(&artifact.bytes, &packed, b"junk", &packed).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpack_slab_slices_matches_owned_unpack() {
        let slabs = vec![vec![1u8, 2, 3], vec![], vec![4u8; 10]];
        let packed = pack_slabs(&slabs);
        let sliced = unpack_slab_slices(&packed).expect("slices");
        assert_eq!(sliced, slabs.iter().map(Vec::as_slice).collect::<Vec<_>>());
        assert_eq!(unpack_slabs(&packed).expect("owned"), slabs);
        assert!(unpack_slab_slices(&packed[..3]).is_err());
        assert!(unpack_slab_slices(&[255, 255, 255, 255]).is_err());
    }
}
