//! Opt-in tensor-level ML dedup/delta writer path (#656).
//!
//! When enabled by [`crate::write_directory_with_ml_tensor_dedup`],
//! [`crate::write_layer_with_ml_tensor_dedup`] or
//! [`crate::commit_vault_snapshot_with_ml_tensor_dedup`], a recognised
//! model container is split into **per-tensor content-addressed drops**:
//! each file-order segment (`safetensors`/PyTorch/HDF5/GGUF) becomes one
//! normal drop whose plaintext is the segment's own stored bytes, and
//! the file's slice map references them in order. Identical tensors
//! therefore dedupe by `DropId` across files, snapshots, vaults and
//! layered images with no special machinery — the existing base-hit
//! (`CODEC_REFERENCED`) path skips them.
//!
//! Changed tensors whose base drop is present in the write's base set
//! (the layer/vault base resolution) are encoded against the base
//! tensor's drop as `ml-tensor-delta` (`0x39`, `MTD1`) drops:
//! byte-wise XOR for same-type tensors, float-conversion residual for
//! dtype changes, and a quantization-aware residual for GGML
//! quantised targets, all computed in canonical tensor order so a
//! cross-container base (e.g. HDF5 axis-reversed kernels) still
//! matches. Literal segments (container headers) use the same codec's
//! byte-XOR mode against the base file's literal segment.
//!
//! Every candidate is compared against a plain drop compressed through
//! the profile's tournament; the smaller representation wins, so the
//! path can never do worse than storing the tensor as an ordinary drop.
//! The decode unit is one tensor drop (random access preserved: a
//! single tensor/file window decodes only the covering drop). Files
//! that do not parse, or that have a segment above the reader's default
//! drop ceiling (128 MiB), fall through to the existing categorizer /
//! chunking path unchanged.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::codec::transform_ml::tensor::{file_segments, FileSegments, SegmentSpan};
use limnifs_core::codec::transform_ml::tensor_delta::{
    choose_op, encode_byte_xor, encode_tensor_delta,
};
use limnifs_core::codec::{CodecTunables, CODEC_ML_TENSOR_DELTA, CODEC_REFERENCED};
use limnifs_core::drop_record::DEFAULT_DROP_MAX_PLAINTEXT_BYTES;
use limnifs_core::merkle::hash_section;

use crate::{
    compress_group_with_tournament, BaseDropSet, ChunkedFileResult, PendingSlice, RawDrop,
    TournamentSpec,
};

/// Supplies the base snapshot's file bytes for one tree path — the
/// delta reference at encode time. `path` is the path as the writer
/// walked it (the write root joined with the in-tree components).
/// Without a provider the tensor path still splits files into
/// per-tensor drops (dedup only, no delta).
pub(crate) trait BaseModelProvider: Send + Sync {
    fn base_file(&self, path: &Path) -> Option<Vec<u8>>;
}

/// Base model provider over a base `.lim` image (`write_layer`).
pub(crate) struct ImageBaseModels {
    reader: limnifs_core::read::ImageReader,
    /// Write root the walked paths are relative to.
    root: PathBuf,
}

impl ImageBaseModels {
    /// Open `base_image` for base-file reads rooted at `root`. `None`
    /// when the image cannot be opened (the tensor path then proceeds
    /// without delta).
    pub(crate) fn open(base_image: &Path, root: &Path) -> Option<Self> {
        let reader = limnifs_core::read::ImageReader::open(
            base_image,
            limnifs_core::read::ReadConfig::default(),
        )
        .ok()?;
        Some(Self {
            reader,
            root: root.to_path_buf(),
        })
    }
}

impl BaseModelProvider for ImageBaseModels {
    fn base_file(&self, path: &Path) -> Option<Vec<u8>> {
        let rel = path.strip_prefix(&self.root).ok()?;
        let rel = rel.to_str()?.replace('\\', "/");
        let key = if rel.starts_with('/') {
            rel
        } else {
            format!("/{rel}")
        };
        let file = self.reader.file(&key).ok()?;
        let len = usize::try_from(file.size()).ok()?;
        let mut buf = vec![0u8; len];
        let mut done = 0usize;
        while done < len {
            let n = file
                .read_at(u64::try_from(done).ok()?, &mut buf[done..])
                .ok()?;
            if n == 0 {
                return None;
            }
            done += n;
        }
        Some(buf)
    }
}

/// Base model provider over a vault snapshot manifest: file bytes are
/// decoded from the vault's slabs through a `VaultSlabSource`.
pub(crate) struct VaultBaseModels {
    by_path: HashMap<PathBuf, u64>,
    blob: limnifs_core::MetadataBlob,
    source: limnifs_core::vault::VaultSlabSource,
    /// Write root the walked paths are relative to.
    root: PathBuf,
}

impl VaultBaseModels {
    /// Build over the previous vault snapshot's thin manifest, rooted
    /// at `root`. `None` when the manifest does not parse (no delta,
    /// split only).
    pub(crate) fn from_manifest(
        index: Arc<limnifs_core::vault::VaultIndex>,
        dir: &Path,
        manifest: &[u8],
        root: &Path,
    ) -> Option<Self> {
        let mut cursor = limnifs_core::ManifestCursor::new(manifest);
        limnifs_core::parse_manifest_header(&mut cursor).ok()?;
        limnifs_core::parse_feature_flags_section(&mut cursor).ok()?;
        let mut meta_ref = limnifs_core::parse_metadata_reference(&mut cursor).ok()?;
        let blob_bytes: Vec<u8> = match meta_ref.inline_metadata.take() {
            Some(inline) => inline,
            None => limnifs_core::read_external_metadata(
                &meta_ref,
                &dir.join(limnifs_core::vault::VAULT_INDEX_FILE),
            )
            .ok()?,
        };
        let blob =
            limnifs_core::parse_metadata_blob(&mut limnifs_core::ManifestCursor::new(&blob_bytes))
                .ok()?;
        let root_inode = blob.root_inode_number()?;
        let map = limnifs_core::query::path_map(&blob, root_inode).ok()?;
        let by_path = map
            .into_iter()
            .map(|(path, entry)| (path, entry.inode_number))
            .collect();
        let source =
            limnifs_core::vault::VaultSlabSource::for_manifest(index, dir, manifest).ok()?;
        Some(Self {
            by_path,
            blob,
            source,
            root: root.to_path_buf(),
        })
    }
}

impl BaseModelProvider for VaultBaseModels {
    fn base_file(&self, path: &Path) -> Option<Vec<u8>> {
        let rel = path.strip_prefix(&self.root).ok()?;
        let inode_no = *self.by_path.get(rel)?;
        let inode = self.blob.inode_by_number(inode_no)?;
        limnifs_core::live_tree::file_plaintext(&inode, Some(&self.source)).ok()
    }
}

/// A parsed base model file held for the duration of one target encode.
struct BaseFile {
    bytes: Vec<u8>,
    segs: FileSegments,
    /// Tensor name → index; `None` marks a duplicate name (ambiguous).
    by_name: HashMap<String, Option<usize>>,
    /// File-order literal segment ranges.
    literals: Vec<(usize, usize)>,
}

impl BaseFile {
    fn new(bytes: Vec<u8>, segs: FileSegments) -> Self {
        let mut by_name: HashMap<String, Option<usize>> = HashMap::new();
        for (i, t) in segs.tensors.iter().enumerate() {
            by_name
                .entry(t.name.clone())
                .and_modify(|e| *e = None)
                .or_insert(Some(i));
        }
        let literals = segs
            .segments
            .iter()
            .filter_map(|s| match *s {
                SegmentSpan::Literal { start, end } => Some((start, end)),
                SegmentSpan::Tensor { .. } => None,
            })
            .collect();
        Self {
            bytes,
            segs,
            by_name,
            literals,
        }
    }
}

/// Compress one plain (absolute) segment drop through the profile's
/// tournament.
fn compress_plain(
    data: &[u8],
    text_codec: u8,
    tunables: &CodecTunables,
    tournament: &TournamentSpec,
) -> (u8, Vec<u8>) {
    let (codec, compressed, _warm, _fallback) = compress_group_with_tournament(
        data,
        crate::classifier::Class::Binary,
        text_codec,
        tunables,
        tournament,
        None,
        None,
    );
    (codec, compressed.to_vec())
}

/// Try to encode one segment as an `ml-tensor-delta` drop against the
/// base file. `None` when no base is available, the base drop is not
/// in the base set, or the pair has no delta representation.
fn try_delta(
    is_tensor: bool,
    tensor_index: usize,
    literal_index: usize,
    plaintext: &[u8],
    segs: &FileSegments,
    base: Option<&BaseFile>,
    base_drop_index: Option<&dyn BaseDropSet>,
    tunables: &CodecTunables,
) -> Option<Vec<u8>> {
    let base = base?;
    let index = base_drop_index?;
    if is_tensor {
        let t = segs.tensors.get(tensor_index)?;
        let bi = (*base.by_name.get(&t.name)?)?;
        let bt = base.segs.tensors.get(bi)?;
        let base_stored = bt.stored(&base.bytes)?;
        let base_id = hash_section(base_stored);
        if !index.base_contains(&base_id) {
            return None;
        }
        if base_stored == plaintext {
            return None;
        }
        choose_op(bt.dtype, &bt.shape, t.dtype, &t.shape)?;
        encode_tensor_delta(
            plaintext,
            t.dtype,
            &t.shape,
            t.layout,
            &base_id,
            bt.dtype,
            &bt.shape,
            bt.layout,
            base_stored,
            tunables,
        )
        .ok()
        .flatten()
    } else {
        let (bs, be) = *base.literals.get(literal_index)?;
        if be.checked_sub(bs)? != plaintext.len() {
            return None;
        }
        let base_lit = base.bytes.get(bs..be)?;
        let base_id = hash_section(base_lit);
        if !index.base_contains(&base_id) {
            return None;
        }
        if base_lit == plaintext {
            return None;
        }
        encode_byte_xor(plaintext, &base_id, base_lit, tunables)
            .ok()
            .flatten()
    }
}

/// Split a recognised model container into per-tensor drops (with
/// optional delta drops against the base snapshot's same-path file).
/// `None` when `data` is not a supported container, a segment exceeds
/// the reader's default drop ceiling, or any structural check fails —
/// the caller then runs the normal chunking/categorizer path.
pub(crate) fn process_ml_tensor_file(
    rel_path: &Path,
    data: &[u8],
    base_models: Option<&dyn BaseModelProvider>,
    base_drop_index: Option<&dyn BaseDropSet>,
    tunables: &CodecTunables,
    text_codec: u8,
    tournament: &TournamentSpec,
) -> Option<ChunkedFileResult> {
    let segs = file_segments(data)?;
    let max_drop = usize::try_from(DEFAULT_DROP_MAX_PLAINTEXT_BYTES).ok()?;
    for seg in &segs.segments {
        let len = match *seg {
            SegmentSpan::Literal { start, end } => end.checked_sub(start)?,
            SegmentSpan::Tensor { index } => segs.tensors.get(index)?.checked_len()?,
        };
        if len == 0 || len > max_drop {
            return None;
        }
    }
    let base = base_models
        .and_then(|provider| provider.base_file(rel_path))
        .and_then(|bytes| {
            let base_segs = file_segments(&bytes)?;
            Some(BaseFile::new(bytes, base_segs))
        });

    // Weight-class xz tunables for tensor drops, matching the weight
    // solid-group path (#442/#454): the profile's lc4/pb0 overrides are
    // text-tuned; model weights want the LZMA default pb=2 and no
    // raised dictionary.
    let mut weight_tunables = tunables.clone();
    if weight_tunables.xz_pb != Some(2) {
        weight_tunables.xz_pb = Some(2);
    }
    weight_tunables.xz_dict_mb = 0;

    // One job per segment, in file order: (is_tensor, tensor index,
    // literal index, start, end).
    let mut jobs: Vec<(bool, usize, usize, usize, usize)> = Vec::with_capacity(segs.segments.len());
    let mut literal_index = 0usize;
    for &seg in &segs.segments {
        match seg {
            SegmentSpan::Literal { start, end } => {
                jobs.push((false, 0, literal_index, start, end));
                literal_index += 1;
            }
            SegmentSpan::Tensor { index } => {
                let t = segs.tensors.get(index)?;
                jobs.push((true, index, 0, t.extent.0, t.extent.1));
            }
        }
    }
    // Segments are independent: encode them in parallel (rayon, the
    // same pool as the chunk path) and re-sequence in file order — the
    // emitted drops and slices are identical to a sequential pass.
    use rayon::prelude::*;
    let encoded: Vec<Option<(RawDrop, PendingSlice)>> = jobs
        .par_iter()
        .map(
            |&(is_tensor, tensor_index, literal_index_for_seg, start, end)| {
                let bytes = data.get(start..end)?;
                let drop_id = hash_section(bytes);
                let start_u64 = u64::try_from(start).ok()?;
                let end_u64 = u64::try_from(end).ok()?;
                if base_drop_index.is_some_and(|index| index.base_contains(&drop_id)) {
                    return Some((
                        (drop_id, Vec::new(), Vec::new().into(), CODEC_REFERENCED, 0),
                        PendingSlice::whole_drop(drop_id, start_u64, end_u64),
                    ));
                }
                let mut delta = try_delta(
                    is_tensor,
                    tensor_index,
                    literal_index_for_seg,
                    bytes,
                    &segs,
                    base.as_ref(),
                    base_drop_index,
                    tunables,
                );
                // CPU bound: a delta already under 1/8 of the raw segment is
                // taken without running the tournament. Deferring the
                // tournament to delta snapshots would compress every changed
                // tensor in full (the profile's whole codec set) only to
                // lose the size comparison; a delta that small wins by a
                // wide margin on model-weight data.
                if delta
                    .as_ref()
                    .is_some_and(|d| d.len().saturating_mul(8) < bytes.len())
                {
                    let d = delta.take()?;
                    return Some((
                        (drop_id, bytes.to_vec(), d.into(), CODEC_ML_TENSOR_DELTA, 0),
                        PendingSlice::whole_drop(drop_id, start_u64, end_u64),
                    ));
                }
                let plain_tun = if is_tensor {
                    &weight_tunables
                } else {
                    tunables
                };
                let (plain_codec, plain_compressed) =
                    compress_plain(bytes, text_codec, plain_tun, tournament);
                let (codec, compressed) = match delta {
                    Some(d) if d.len() < plain_compressed.len() => (CODEC_ML_TENSOR_DELTA, d),
                    _ => (plain_codec, plain_compressed),
                };
                Some((
                    (drop_id, bytes.to_vec(), compressed.into(), codec, 0),
                    PendingSlice::whole_drop(drop_id, start_u64, end_u64),
                ))
            },
        )
        .collect();
    let mut drops: Vec<RawDrop> = Vec::with_capacity(encoded.len());
    let mut slices: Vec<PendingSlice> = Vec::with_capacity(encoded.len());
    for pair in encoded {
        let (drop, slice) = pair?;
        drops.push(drop);
        slices.push(slice);
    }
    Some(ChunkedFileResult {
        drops,
        slices,
        tensor_drops: true,
    })
}
