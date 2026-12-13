//! Derived manifest indexes: path maps, drop reverse index, and size
//! accounting over a parsed [`MetadataBlob`].
//!
//! Everything here is pure in-memory over already-parsed data — no I/O,
//! no slab access — so callers (the incremental writer's stat-prefilter,
//! near-duplicate clustering, refcount walks, GUI explorers) build their
//! indexes without touching slab bytes. Allocations are proportional to
//! the manifest, which the parsers already bound with DoS ceilings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use limnifs_format::DropId;

use crate::error::CoreError;
use crate::inode::{ContentHandle, Inode, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::live_tree::{walk_live_tree, LiveTreeSink};
use crate::metadata::MetadataBlob;

/// One live-tree path and the stat-relevant fields of its inode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PathEntry {
    pub inode_number: u64,
    pub mode: u32,
    /// Logical bytes for regular files; 0 for directories and symlinks.
    pub size: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

impl PathEntry {
    /// The carry-forward comparison key.
    #[must_use]
    pub fn stat_tuple(&self) -> StatTuple {
        StatTuple {
            size: self.size,
            mtime_ns: self.mtime_ns,
            ctime_ns: self.ctime_ns,
        }
    }
}

/// The stat tuple two snapshots are compared on. A regular file whose
/// tuple is unchanged between snapshots is a carry-forward candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StatTuple {
    pub size: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

/// Logical file size from the inode's content handle: inline bytes, or
/// the end of the last slice (slices cover the file contiguously).
#[must_use]
pub fn logical_size(inode: &Inode) -> u64 {
    match &inode.content_handle {
        ContentHandle::InlineData(bytes) => bytes.len() as u64,
        ContentHandle::SliceMap(slices) => slices.last().map_or(0, |s| s.file_byte_end),
        ContentHandle::SharedInline(_) | ContentHandle::Directory(_) => 0,
        ContentHandle::Device(_) | ContentHandle::Pipe(_) | ContentHandle::Symlink(_) => 0,
    }
}

/// Ordered, de-duplicated drop ids a regular file is built from, in
/// file (slice) order. Inline files have none. This is the input to
/// overlap-based near-duplicate clustering.
#[must_use]
pub fn file_drops(inode: &Inode) -> Vec<DropId> {
    let ContentHandle::SliceMap(slices) = &inode.content_handle else {
        return Vec::new();
    };
    let mut out: Vec<DropId> = Vec::new();
    for slice in slices {
        if !out.contains(&slice.drop_id) {
            out.push(slice.drop_id);
        }
    }
    out
}

/// Shared-chunk count and Jaccard overlap of two files' drop sets —
/// `(n, 1.0)` for identical chunk sets, `(0, 0.0)` for nothing in
/// common. Files that share content-defined chunks are variants
/// (re-save, truncation, edit) even when no byte range matches exactly.
#[must_use]
pub fn drop_overlap(a: &[DropId], b: &[DropId]) -> (usize, f64) {
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let large_set: HashSet<&DropId> = large.iter().collect();
    let shared = small.iter().filter(|d| large_set.contains(*d)).count();
    let union = a.len() + b.len() - shared;
    let jaccard = if union == 0 {
        0.0
    } else {
        shared as f64 / union as f64
    };
    (shared, jaccard)
}

/// Build `{path → entry}` for every live path under `root_inode`,
/// sorted by path for deterministic iteration. The root directory has
/// the empty path. Hardlinks appear once per path, all pointing at the
/// same inode number.
///
/// # Errors
///
/// Propagates [`walk_live_tree`]'s structural corruption errors.
pub fn path_map(
    blob: &MetadataBlob,
    root_inode: u64,
) -> Result<BTreeMap<PathBuf, PathEntry>, CoreError> {
    let mut sink = PathMapSink {
        map: BTreeMap::new(),
    };
    walk_live_tree(blob, root_inode, &mut sink)?;
    Ok(sink.map)
}

struct PathMapSink {
    map: BTreeMap<PathBuf, PathEntry>,
}

impl PathMapSink {
    fn record(&mut self, abs_path: &Path, inode: &Inode) {
        self.map.insert(
            abs_path.to_path_buf(),
            PathEntry {
                inode_number: inode.number,
                mode: inode.mode,
                size: logical_size(inode),
                mtime_ns: inode.mtime_ns,
                ctime_ns: inode.ctime_ns,
            },
        );
    }
}

impl LiveTreeSink for PathMapSink {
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

/// Reverse index: which live files reference each drop. The substrate
/// for refcount walks, near-duplicate clustering, and "where does this
/// chunk live" queries.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReverseIndex {
    by_drop: HashMap<DropId, BTreeSet<u64>>,
    inode_paths: HashMap<u64, Vec<PathBuf>>,
}

impl ReverseIndex {
    /// Build from a live tree. Hardlinked inodes accumulate every path.
    ///
    /// # Errors
    ///
    /// Propagates [`walk_live_tree`]'s structural corruption errors.
    pub fn build(blob: &MetadataBlob, root_inode: u64) -> Result<Self, CoreError> {
        let mut sink = ReverseSink {
            index: Self::default(),
        };
        walk_live_tree(blob, root_inode, &mut sink)?;
        Ok(sink.index)
    }

    /// Inode numbers of regular files containing `drop_id`, ascending.
    #[must_use]
    pub fn inodes_with(&self, drop_id: &DropId) -> Vec<u64> {
        self.by_drop
            .get(drop_id)
            .map_or_else(Vec::new, |set| set.iter().copied().collect())
    }

    /// Live paths of an inode, sorted (more than one for hardlinks).
    #[must_use]
    pub fn paths_of(&self, inode_number: u64) -> &[PathBuf] {
        static EMPTY: [PathBuf; 0] = [];
        self.inode_paths
            .get(&inode_number)
            .map_or(&EMPTY, Vec::as_slice)
    }

    /// Number of distinct drops referenced by the live tree.
    #[must_use]
    pub fn drop_count(&self) -> usize {
        self.by_drop.len()
    }
}

struct ReverseSink {
    index: ReverseIndex,
}

impl LiveTreeSink for ReverseSink {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.index
            .inode_paths
            .entry(inode.number)
            .or_default()
            .push(abs_path.to_path_buf());
        for drop in file_drops(inode) {
            self.index
                .by_drop
                .entry(drop)
                .or_default()
                .insert(inode.number);
        }
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Logical and structural totals for a live tree. Stored bytes need
/// slab-side lengths and are deliberately not estimated here.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SizeSummary {
    pub regular_files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub inline_files: u64,
    pub logical_bytes: u64,
    pub unique_drops: u64,
}

/// Summarize a live tree. Deterministic (no hash-ordered output).
///
/// # Errors
///
/// Propagates [`walk_live_tree`]'s structural corruption errors.
pub fn size_summary(blob: &MetadataBlob, root_inode: u64) -> Result<SizeSummary, CoreError> {
    let mut sink = SummarySink {
        summary: SizeSummary::default(),
        drops: BTreeSet::new(),
    };
    walk_live_tree(blob, root_inode, &mut sink)?;
    sink.summary.unique_drops = sink.drops.len() as u64;
    Ok(sink.summary)
}

struct SummarySink {
    summary: SizeSummary,
    drops: BTreeSet<DropId>,
}

impl LiveTreeSink for SummarySink {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        self.summary.directories += 1;
        Ok(())
    }

    fn on_regular_file(&mut self, _abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.summary.regular_files += 1;
        self.summary.logical_bytes += logical_size(inode);
        match &inode.content_handle {
            ContentHandle::InlineData(_) | ContentHandle::SharedInline(_) => {
                self.summary.inline_files += 1;
            }
            ContentHandle::SliceMap(_) => {
                self.drops.extend(file_drops(inode));
            }
            ContentHandle::Directory(_) | ContentHandle::Device(_) | ContentHandle::Pipe(_) => {}
            ContentHandle::Symlink(_) => {}
        }
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        self.summary.symlinks += 1;
        Ok(())
    }
}

/// Exact stored-bytes accounting for a live tree joined against a
/// [`crate::slab_store::SlabStore`] and optional [`crate::slab_hints::SlabHints`]:
/// logical vs unique-plaintext vs compressed stored bytes, with
/// per-codec and per-storage-tier breakdowns. Touches only parsed
/// slab record tables — never decompresses any drop payload.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StoredSizeSummary {
    pub tree: SizeSummary,
    /// Sum of inline file bytes stored in the metadata blob (before
    /// metadata-blob compression).
    pub inline_bytes: u64,
    /// Sum of unique drop plaintext lengths + inline bytes.
    pub unique_plaintext_bytes: u64,
    /// Sum of unique drop compressed lengths in slabs + inline bytes.
    pub stored_bytes: u64,
    /// Logical bytes saved by deduplication (same drop referenced by
    /// multiple files or slices).
    pub dedup_saved_bytes: u64,
    /// Stored bytes grouped by wire codec id (`DropRecord::representation.codec`).
    pub per_codec_stored: BTreeMap<u8, u64>,
    /// Stored bytes grouped by storage class (`slab_hints` constants;
    /// unhinted slabs default to [`crate::slab_hints::STORAGE_CLASS_HOT`]).
    pub per_tier_stored: BTreeMap<u8, u64>,
    /// Drops referenced by the tree that were absent from `store`
    /// (e.g., a layer evaluated without its base chain).
    pub unresolved_drops: u64,
}

/// Compute exact stored-bytes accounting for `blob` rooted at
/// `root_inode` against `store` and optional `hints`.
///
/// # Errors
///
/// Propagates [`walk_live_tree`]'s structural corruption errors.
pub fn stored_size_summary(
    blob: &MetadataBlob,
    root_inode: u64,
    store: &crate::slab_store::SlabStore,
    hints: Option<&crate::slab_hints::SlabHints>,
) -> Result<StoredSizeSummary, CoreError> {
    let mut sink = StoredSink {
        tree: SizeSummary::default(),
        inline_bytes: 0,
        seen_inline_inodes: HashSet::new(),
        drops: BTreeSet::new(),
    };
    walk_live_tree(blob, root_inode, &mut sink)?;
    sink.tree.unique_drops = sink.drops.len() as u64;

    let mut unique_drop_plaintext: u64 = 0;
    let mut stored_drop_bytes: u64 = 0;
    let mut per_codec_stored: BTreeMap<u8, u64> = BTreeMap::new();
    let mut per_tier_stored: BTreeMap<u8, u64> = BTreeMap::new();
    let mut unresolved_drops: u64 = 0;

    for drop_id in &sink.drops {
        match store.drop_record(drop_id.as_bytes()) {
            Some((record, slab_id)) => {
                let comp = u64::from(record.len_in_window);
                unique_drop_plaintext += u64::from(record.plaintext_len);
                stored_drop_bytes += comp;
                *per_codec_stored
                    .entry(record.representation.codec)
                    .or_insert(0) += comp;
                let tier = hints
                    .and_then(|h| h.storage_class(&slab_id))
                    .unwrap_or(crate::slab_hints::STORAGE_CLASS_HOT);
                *per_tier_stored.entry(tier).or_insert(0) += comp;
            }
            None => {
                unresolved_drops += 1;
            }
        }
    }

    let unique_plaintext_bytes = unique_drop_plaintext + sink.inline_bytes;
    let stored_bytes = stored_drop_bytes + sink.inline_bytes;
    let dedup_saved_bytes = sink
        .tree
        .logical_bytes
        .saturating_sub(unique_plaintext_bytes);

    Ok(StoredSizeSummary {
        tree: sink.tree,
        inline_bytes: sink.inline_bytes,
        unique_plaintext_bytes,
        stored_bytes,
        dedup_saved_bytes,
        per_codec_stored,
        per_tier_stored,
        unresolved_drops,
    })
}

struct StoredSink {
    tree: SizeSummary,
    inline_bytes: u64,
    seen_inline_inodes: HashSet<u64>,
    drops: BTreeSet<DropId>,
}

impl LiveTreeSink for StoredSink {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        self.tree.directories += 1;
        Ok(())
    }

    fn on_regular_file(&mut self, _abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.tree.regular_files += 1;
        let sz = logical_size(inode);
        self.tree.logical_bytes += sz;
        match &inode.content_handle {
            ContentHandle::InlineData(_) | ContentHandle::SharedInline(_) => {
                self.tree.inline_files += 1;
                if self.seen_inline_inodes.insert(inode.number) {
                    self.inline_bytes += sz;
                }
            }
            ContentHandle::SliceMap(_) => {
                self.drops.extend(file_drops(inode));
            }
            ContentHandle::Directory(_)
            | ContentHandle::Device(_)
            | ContentHandle::Pipe(_)
            | ContentHandle::Symlink(_) => {}
        }
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        self.tree.symlinks += 1;
        Ok(())
    }
}

/// True for regular-file modes.
#[must_use]
pub fn is_regular_file(mode: u32) -> bool {
    mode & S_IFMT == S_IFREG
}

/// True for directory modes.
#[must_use]
pub fn is_directory(mode: u32) -> bool {
    mode & S_IFMT == S_IFDIR
}

/// True for symlink modes.
#[must_use]
pub fn is_symlink(mode: u32) -> bool {
    mode & S_IFMT == S_IFLNK
}

/// A previous snapshot's content for one regular file, keyed for
/// stat-based carry-forward: when the live file's `(size, mtime_ns,
/// ctime_ns)` matches, the new snapshot may reference this content
/// without reading a byte of the file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CarryEntry {
    pub size: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
    pub content: ContentHandle,
}

impl CarryEntry {
    /// True when a live file with this stat tuple can reference the
    /// previous content instead of being re-read.
    #[must_use]
    pub fn matches(&self, size: u64, mtime_ns: u64, ctime_ns: u64) -> bool {
        self.size == size && self.mtime_ns == mtime_ns && self.ctime_ns == ctime_ns
    }
}

/// Carry-forward index for a snapshot: `{path → previous content}` for
/// every regular file in the live tree. The incremental writer consults
/// it before touching a file.
///
/// # Errors
///
/// Propagates [`walk_live_tree`]'s structural corruption errors.
pub fn carry_map(
    blob: &MetadataBlob,
    root_inode: u64,
) -> Result<BTreeMap<PathBuf, CarryEntry>, CoreError> {
    let mut sink = CarrySink {
        map: BTreeMap::new(),
    };
    walk_live_tree(blob, root_inode, &mut sink)?;
    Ok(sink.map)
}

struct CarrySink {
    map: BTreeMap<PathBuf, CarryEntry>,
}

impl LiveTreeSink for CarrySink {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        Ok(())
    }

    fn on_regular_file(&mut self, abs_path: &Path, inode: &Inode) -> Result<(), CoreError> {
        self.map.insert(
            abs_path.to_path_buf(),
            CarryEntry {
                size: logical_size(inode),
                mtime_ns: inode.mtime_ns,
                ctime_ns: inode.ctime_ns,
                content: inode.content_handle.clone(),
            },
        );
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
        parse_metadata_reference, ManifestCursor,
    };

    /// Parse a written image's manifest into its metadata blob + root.
    fn parse(artifact: &limnifs_write::WriteArtifact) -> (MetadataBlob, u64) {
        let mut cursor = ManifestCursor::new(&artifact.bytes);
        parse_manifest_header(&mut cursor).expect("header");
        parse_feature_flags_section(&mut cursor).expect("flags");
        let meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
        let blob_bytes: Vec<u8> = if let Some(inline) = meta_ref.inline_metadata.as_deref() {
            inline.to_vec()
        } else {
            artifact
                .metadata_sidecar
                .as_ref()
                .expect("inline metadata in this test")
                .bytes
                .clone()
        };
        let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes)).expect("blob");
        let root = blob.root_inode_number().expect("root");
        (blob, root)
    }

    fn fixture_tree(dir: &Path) {
        std::fs::create_dir_all(dir.join("sub")).expect("mkdir");
        std::fs::write(dir.join("a.txt"), b"hello").expect("a");
        std::fs::write(dir.join("big.bin"), vec![7u8; 102_400]).expect("big");
        std::fs::write(dir.join("sub/nested.txt"), b"nested content").expect("nested");
        #[cfg(unix)]
        {
            std::fs::hard_link(dir.join("a.txt"), dir.join("hard.txt")).expect("hardlink");
            std::os::unix::fs::symlink("a.txt", dir.join("link")).expect("symlink");
        }
    }

    /// Unique per-call directory: the clock alone is not enough —
    /// parallel test threads resolve `now()` to the same nanosecond.
    fn unique_dir(prefix: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn written() -> (limnifs_write::WriteArtifact, MetadataBlob, u64) {
        let dir = unique_dir("limnifs-query");
        fixture_tree(&dir);
        let artifact = limnifs_write::write_directory(&dir).expect("write");
        let (blob, root) = parse(&artifact);
        (artifact, blob, root)
    }

    #[test]
    fn path_map_covers_every_live_path() {
        let (_artifact, blob, root) = written();
        let map = path_map(&blob, root).expect("map");
        let mut keys = vec!["", "a.txt", "big.bin", "sub", "sub/nested.txt"];
        #[cfg(unix)]
        keys.extend(["hard.txt", "link"]);
        for key in keys {
            assert!(map.contains_key(Path::new(key)), "missing {key:?}");
        }
        assert_eq!(map[Path::new("a.txt")].size, 5);
        assert_eq!(map[Path::new("big.bin")].size, 102_400);
        #[cfg(unix)]
        {
            assert_eq!(
                map[Path::new("a.txt")].size,
                map[Path::new("hard.txt")].size
            );
            assert!(is_symlink(map[Path::new("link")].mode));
        }
        assert!(is_directory(map[Path::new("")].mode));
        assert!(is_regular_file(map[Path::new("big.bin")].mode));
    }

    #[test]
    fn file_drops_and_overlap() {
        let (_artifact, blob, root) = written();
        let map = path_map(&blob, root).expect("map");
        let big = blob
            .inode_by_number(map[Path::new("big.bin")].inode_number)
            .expect("big inode");
        let small = blob
            .inode_by_number(map[Path::new("a.txt")].inode_number)
            .expect("small inode");
        let big_drops = file_drops(big);
        assert!(!big_drops.is_empty(), "slab-backed file must have drops");
        assert!(file_drops(small).is_empty(), "inline file has no drops");
        assert_eq!(drop_overlap(&big_drops, &big_drops), (big_drops.len(), 1.0));
        let other = [limnifs_format::DropId::from_bytes([9u8; 32]); 1];
        assert_eq!(drop_overlap(&big_drops, &other), (0, 0.0));
    }

    #[test]
    fn reverse_index_resolves_drops_and_hardlink_paths() {
        let (_artifact, blob, root) = written();
        let index = ReverseIndex::build(&blob, root).expect("reverse");
        let map = path_map(&blob, root).expect("map");
        let big_ino = map[Path::new("big.bin")].inode_number;
        let big = blob.inode_by_number(big_ino).expect("big");
        let drop = file_drops(big)[0];
        assert_eq!(index.inodes_with(&drop), vec![big_ino]);
        assert_eq!(index.paths_of(big_ino), &[PathBuf::from("big.bin")]);
        #[cfg(unix)]
        {
            let a_ino = map[Path::new("a.txt")].inode_number;
            let mut paths = index.paths_of(a_ino).to_vec();
            paths.sort();
            assert_eq!(
                paths,
                vec![PathBuf::from("a.txt"), PathBuf::from("hard.txt")]
            );
        }
        assert_eq!(index.drop_count(), 1);
    }

    #[test]
    fn size_summary_counts_types_and_bytes() {
        let (_artifact, blob, root) = written();
        let summary = size_summary(&blob, root).expect("summary");
        let expected_logical = 5 + 102_400 + "nested content".len() as u64;
        #[cfg(unix)]
        let expected_logical = expected_logical + 5; // hard.txt path
        assert_eq!(summary.logical_bytes, expected_logical);
        assert_eq!(summary.directories, 2);
        assert_eq!(summary.unique_drops, 1);
        #[cfg(unix)]
        {
            assert_eq!(summary.regular_files, 4);
            assert_eq!(summary.symlinks, 1);
            assert_eq!(summary.inline_files, 3);
        }
    }

    #[test]
    fn stored_size_summary_accounts_compressed_dedup_codec_and_tier() {
        let dir = unique_dir("limnifs-query-stored");
        std::fs::create_dir_all(&dir).expect("mkdir");
        // Two identical compressible 100 KiB files -> dedup saves 100 KiB
        // and compression shrinks the single drop well below 100 KiB.
        let payload = vec![b'A'; 100_000];
        std::fs::write(dir.join("dup1.bin"), &payload).expect("dup1");
        std::fs::write(dir.join("dup2.bin"), &payload).expect("dup2");
        std::fs::write(dir.join("small.txt"), b"tiny").expect("small");

        let artifact = limnifs_write::write_directory(&dir).expect("write");
        let (blob, root) = parse(&artifact);
        let store = crate::slab_store::SlabStore::from_bytes(
            artifact.slabs.iter().map(|s| s.bytes.clone()).collect(),
        )
        .expect("store");
        let hints = crate::slab_hints::SlabHints {
            entries: artifact
                .slabs
                .iter()
                .map(|s| crate::slab_hints::SlabHintEntry {
                    slab_id: s.id,
                    storage_class: crate::slab_hints::STORAGE_CLASS_COLD,
                    role: crate::slab_hints::ROLE_DATA,
                    slab_len: s.bytes.len() as u64,
                    hint: "glacier:us-west-2".into(),
                })
                .collect(),
        };

        let stored = stored_size_summary(&blob, root, &store, Some(&hints)).expect("stored");
        assert_eq!(stored.unresolved_drops, 0);
        assert_eq!(stored.tree.logical_bytes, 200_004);
        assert_eq!(stored.inline_bytes, 4);
        assert_eq!(stored.unique_plaintext_bytes, 100_004);
        assert_eq!(stored.dedup_saved_bytes, 100_000);
        assert!(
            stored.stored_bytes < 5_000,
            "compressible drop must store far smaller than plaintext (got {})",
            stored.stored_bytes
        );
        let codec_sum: u64 = stored.per_codec_stored.values().sum();
        let tier_sum: u64 = stored.per_tier_stored.values().sum();
        assert_eq!(codec_sum + stored.inline_bytes, stored.stored_bytes);
        assert_eq!(tier_sum + stored.inline_bytes, stored.stored_bytes);
        assert_eq!(
            stored
                .per_tier_stored
                .get(&crate::slab_hints::STORAGE_CLASS_COLD)
                .copied(),
            Some(tier_sum)
        );
    }
}
