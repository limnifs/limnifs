//! Tensor-level ML dedup/delta (#656) in the writer: synthetic
//! fine-tune (safetensors) and GGUF-quantization families written
//! through the opt-in `*_with_ml_tensor_dedup` entry points.
//!
//! Covers:
//! - per-tensor drops: changed tensors emit `ml-tensor-delta` (0x39)
//!   drops, unchanged tensors are referenced / deduped by `DropId`;
//! - byte-exact restore through `VaultSlabSource` (vault snapshots)
//!   and the layer+base slab chain (`write_layer`), with every drop's
//!   BLAKE3 commitment verified;
//! - deterministic repeat writes;
//! - the default writer path is untouched (no 0x39 drops without the
//!   opt-in entry point).

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnifs_core::codec::CODEC_ML_TENSOR_DELTA;
use limnifs_core::live_tree::{file_plaintext, walk_live_tree, LiveTreeSink};
use limnifs_core::slab_reader::parse_slab;
use limnifs_core::slab_source::{ChainedSlabSource, SlabSource};
use limnifs_core::slab_store::{attach_chain_base_resolvers, SlabStore};
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore, VAULT_INDEX_FILE};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, Inode, ManifestCursor,
};
use limnifs_write::{
    commit_vault_snapshot_with_ml_tensor_dedup, profile, write_directory_with_config,
    write_directory_with_ml_tensor_dedup, write_layer_with_ml_tensor_dedup, WriteArtifact,
    WriteConfig,
};

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("limnifs-ml-tensor-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn fast_config() -> WriteConfig {
    let mut cfg = profile::max_ratio();
    cfg.codec_tunables.brotli.quality = 1;
    cfg.codec_tunables.zstd.quality = 2;
    cfg.dictionaries.enabled = false;
    cfg
}

fn low(v: u64) -> u8 {
    u8::try_from(v & 0xFF).unwrap_or(0)
}

/// Deterministic float32 weights: narrow exponent band, full-entropy
/// mantissa (like real model weights).
fn weights(seed: u64, elems: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(elems * 4);
    for _ in 0..elems {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(low(state));
        out.push(low(state >> 8));
        out.push(low(state >> 16));
        out.push(low(0x3C + (state >> 24) % 3));
    }
    out
}

/// Flip low mantissa bits of every `stride`-th element: a small
/// "fine-tune step" (every byte changes little, exponents stay).
fn perturb(mut data: Vec<u8>, stride: usize) -> Vec<u8> {
    for i in (0..data.len() / 4).step_by(stride) {
        data[i * 4] ^= 0x01;
        data[i * 4 + 1] ^= 0x02;
    }
    data
}

/// Build a safetensors file from `(name, elems, payload)` entries.
fn safetensors(entries: &[(&str, usize, &[u8])]) -> Vec<u8> {
    let mut header = String::from("{");
    let mut total = 0usize;
    for (i, (name, elems, payload)) in entries.iter().enumerate() {
        if i > 0 {
            header.push(',');
        }
        let _ = write!(
            header,
            "\"{name}\":{{\"dtype\":\"F32\",\"shape\":[{elems}],\"data_offsets\":[{total},{}]}}",
            total + payload.len()
        );
        total += payload.len();
    }
    header.push('}');
    let mut out = Vec::new();
    out.extend_from_slice(&(header.len() as u64).to_le_bytes());
    out.extend_from_slice(header.as_bytes());
    for (_, _, payload) in entries {
        out.extend_from_slice(payload);
    }
    out
}

fn family_tree(dir: &Path, entries: &[(&str, usize, Vec<u8>)]) {
    std::fs::create_dir_all(dir).expect("mkdir");
    let refs: Vec<(&str, usize, &[u8])> = entries
        .iter()
        .map(|(n, e, p)| (*n, *e, p.as_slice()))
        .collect();
    std::fs::write(dir.join("model.safetensors"), safetensors(&refs)).expect("write model");
}

/// Count drop-record codecs across all slabs in a directory.
fn slab_codec_counts(dir: &Path) -> BTreeMap<u8, usize> {
    let mut counts = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("slab-") {
            continue;
        }
        let bytes = std::fs::read(entry.path()).expect("read slab");
        let view = parse_slab(&bytes).expect("parse slab");
        for rec in view.drop_records() {
            *counts.entry(rec.representation.codec).or_insert(0) += 1;
        }
    }
    counts
}

struct CollectSink {
    files: Vec<(String, Inode)>,
}
impl LiveTreeSink for CollectSink {
    fn on_directory(&mut self, _: &Path) -> Result<(), limnifs_core::CoreError> {
        Ok(())
    }
    fn on_directory_inode(&mut self, _: &Path, _: &Inode) -> Result<(), limnifs_core::CoreError> {
        Ok(())
    }
    fn on_regular_file(
        &mut self,
        abs_path: &Path,
        inode: &Inode,
    ) -> Result<(), limnifs_core::CoreError> {
        self.files
            .push((abs_path.to_string_lossy().into_owned(), inode.clone()));
        Ok(())
    }
    fn on_symlink(&mut self, _: &Path, _: &str) -> Result<(), limnifs_core::CoreError> {
        Ok(())
    }
    fn on_symlink_inode(
        &mut self,
        _: &Path,
        _: &Inode,
        _: &str,
    ) -> Result<(), limnifs_core::CoreError> {
        Ok(())
    }
}

fn manifest_blob_and_root(manifest: &[u8]) -> (limnifs_core::MetadataBlob, u64) {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let mut meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let blob_bytes = meta_ref.inline_metadata.take().expect("inline metadata");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes)).expect("blob");
    let root = blob.root_inode_number().expect("root");
    (blob, root)
}

fn vault_restore_file(
    manifest: &[u8],
    _anchor: &Path,
    index: &std::sync::Arc<VaultIndex>,
    vault_dir: &Path,
    path: &str,
) -> Vec<u8> {
    let (blob, root) = manifest_blob_and_root(manifest);
    let source = VaultSlabSource::for_manifest(std::sync::Arc::clone(index), vault_dir, manifest)
        .expect("vault source");
    let mut sink = CollectSink { files: Vec::new() };
    walk_live_tree(&blob, root, &mut sink).expect("walk");
    for (p, inode) in sink.files {
        if p.trim_start_matches('/') == path.trim_start_matches('/') {
            return file_plaintext(&inode, Some(&source)).expect("read file");
        }
    }
    panic!("file {path} not found in snapshot");
}

fn load_store(image: &Path) -> SlabStore {
    let bytes = std::fs::read(image).expect("manifest");
    let mut cursor = ManifestCursor::new(&bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("meta ref");
    let slab_index = limnifs_core::parse_slab_index(&mut cursor).expect("slab index");
    SlabStore::load_mmap(image, &slab_index).expect("store")
}

fn materialize(art: &WriteArtifact, dir: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir image");
    let image = dir.join(name);
    std::fs::write(&image, &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let n = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("name");
        std::fs::write(dir.join(n), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let n = limnifs_core::locator::local_sidecar_name(&side.locator).expect("name");
        std::fs::write(dir.join(n), &side.bytes).expect("sidecar");
    }
    image
}

/// Total size of the `slab-*` sidecars in `dir`.
fn slab_only_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    for e in std::fs::read_dir(dir).expect("rd").flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("slab-") {
            if let Ok(m) = e.metadata() {
                total += m.len();
            }
        }
    }
    total
}

#[test]
fn vault_finetune_family_dedups_and_deltas_byte_exact() {
    let temp = workdir("vault-finetune");
    let base_entries: Vec<(&str, usize, Vec<u8>)> = vec![
        ("model.embed.weight", 2048, weights(1, 2048)),
        ("model.layers.0.q_proj.weight", 2048, weights(2, 2048)),
        ("model.layers.0.norm.weight", 128, weights(3, 128)),
    ];
    let snap0 = temp.join("s0");
    family_tree(&snap0, &base_entries);
    // Step 1: all tensors drift slightly except the unchanged norm.
    let step1: Vec<(&str, usize, Vec<u8>)> = base_entries
        .iter()
        .map(|(n, e, p)| {
            if n.contains("norm") {
                (*n, *e, p.clone())
            } else {
                (*n, *e, perturb(p.clone(), 2))
            }
        })
        .collect();
    let snap1 = temp.join("s1");
    family_tree(&snap1, &step1);
    let step2: Vec<(&str, usize, Vec<u8>)> = step1
        .iter()
        .map(|(n, e, p)| {
            if n.contains("norm") {
                (*n, *e, p.clone())
            } else {
                (*n, *e, perturb(p.clone(), 3))
            }
        })
        .collect();
    let snap2 = temp.join("s2");
    family_tree(&snap2, &step2);

    let cfg = fast_config();
    let vault_dir = temp.join("vault");
    let mut vault = VaultStore::open(&vault_dir).expect("vault");
    let s0 =
        commit_vault_snapshot_with_ml_tensor_dedup(&mut vault, &snap0, None, &cfg).expect("s0");
    let s1 = commit_vault_snapshot_with_ml_tensor_dedup(
        &mut vault,
        &snap1,
        Some(&s0.thin_manifest),
        &cfg,
    )
    .expect("s1");
    let s2 = commit_vault_snapshot_with_ml_tensor_dedup(
        &mut vault,
        &snap2,
        Some(&s1.thin_manifest),
        &cfg,
    )
    .expect("s2");
    // Snapshot 0 stores the absolute tensors; later snapshots only add
    // delta/literal drops. The new drop count must drop sharply and the
    // delta representation must be present in the vault slabs.
    assert!(
        s1.new_drops <= s0.new_drops,
        "s1 adds {} drops vs s0 {}",
        s1.new_drops,
        s0.new_drops
    );
    let codecs = slab_codec_counts(&vault_dir);
    assert!(
        codecs.get(&CODEC_ML_TENSOR_DELTA).copied().unwrap_or(0) > 0,
        "delta codec drops expected in the vault slabs: {codecs:?}"
    );
    assert!(
        !codecs.contains_key(&limnifs_core::codec::CODEC_ML_XFORM),
        "tensor path does not use ml-xform: {codecs:?}"
    );

    // Restore every snapshot byte-exact through VaultSlabSource.
    let index = std::sync::Arc::new(
        VaultIndex::deserialize(&vault.index.serialize()).expect("idx roundtrip"),
    );
    let anchor = vault_dir.join(VAULT_INDEX_FILE);
    for (snap, manifest, src) in [
        (&snap0, &s0.thin_manifest, &snap0),
        (&snap1, &s1.thin_manifest, &snap1),
        (&snap2, &s2.thin_manifest, &snap2),
    ] {
        let got = vault_restore_file(manifest, &anchor, &index, &vault_dir, "model.safetensors");
        let want = std::fs::read(src.join("model.safetensors")).expect("read src");
        assert_eq!(got.len(), want.len(), "{}", snap.display());
        assert!(got == want, "{}: restored bytes differ", snap.display());
    }
}

#[test]
fn layer_over_base_uses_delta_drops_and_reads_back() {
    let temp = workdir("layer");
    let base_entries: Vec<(&str, usize, Vec<u8>)> = vec![
        ("model.a.weight", 4096, weights(10, 4096)),
        ("model.b.weight", 2048, weights(11, 2048)),
    ];
    let base_src = temp.join("base-src");
    family_tree(&base_src, &base_entries);
    let tuned: Vec<(&str, usize, Vec<u8>)> = base_entries
        .iter()
        .map(|(n, e, p)| (*n, *e, perturb(p.clone(), 4)))
        .collect();
    let tuned_src = temp.join("tuned-src");
    family_tree(&tuned_src, &tuned);

    let cfg = fast_config();
    let base_art = write_directory_with_ml_tensor_dedup(&base_src, &cfg, None).expect("base");
    let base_image = materialize(&base_art, &temp.join("base-img"), "base.lim");

    let layer =
        write_layer_with_ml_tensor_dedup(&base_image, &tuned_src, &cfg, None).expect("layer");
    let layer_codecs = layer
        .slabs
        .iter()
        .flat_map(|s| {
            parse_slab(&s.bytes)
                .expect("parse layer slab")
                .drop_records()
                .iter()
                .map(|r| r.representation.codec)
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    assert!(
        layer_codecs.contains(&CODEC_ML_TENSOR_DELTA),
        "layer should carry delta drops: {layer_codecs:?}"
    );
    // The changed tensors are delta drops; literal header unchanged →
    // the layer must be far smaller than the base image's slabs.
    let layer_bytes: u64 = layer.slabs.iter().map(|s| s.bytes.len() as u64).sum();
    let base_bytes: u64 = base_art.slabs.iter().map(|s| s.bytes.len() as u64).sum();
    assert!(
        layer_bytes * 4 < base_bytes,
        "delta layer {layer_bytes} B not much smaller than base {base_bytes} B"
    );

    // Determinism: a second identical write is byte-identical.
    let layer2 =
        write_layer_with_ml_tensor_dedup(&base_image, &tuned_src, &cfg, None).expect("layer2");
    assert_eq!(layer.bytes, layer2.bytes, "manifest deterministic");
    assert_eq!(layer.slabs.len(), layer2.slabs.len());
    for (a, b) in layer.slabs.iter().zip(&layer2.slabs) {
        assert_eq!(a.bytes, b.bytes, "slabs deterministic");
    }

    // Read the layer file through the layer+base chain: byte-exact and
    // every layer drop verifies against its DropId.
    let layer_image = materialize(&layer, &temp.join("layer-img"), "layer.lim");
    let layer_store = load_store(&layer_image);
    let base_store = load_store(&base_image);
    // Deep check of every layer drop via the attached resolvers.
    let stores = attach_chain_base_resolvers(vec![layer_store, base_store]);
    for id in stores[0].drop_index_keys() {
        let plain = stores[0]
            .plaintext_for(id)
            .expect("drop present")
            .expect("drop decodes");
        assert_eq!(limnifs_core::merkle::hash_section(&plain), *id, "drop hash");
    }
    let chain = ChainedSlabSource::new(vec![&stores[0] as &dyn SlabSource, &stores[1]]);
    let manifest = std::fs::read(&layer_image).expect("manifest");
    let (blob, root) = manifest_blob_and_root(&manifest);
    let mut sink = CollectSink { files: Vec::new() };
    walk_live_tree(&blob, root, &mut sink).expect("walk layer");
    assert_eq!(sink.files.len(), 1);
    let got = file_plaintext(&sink.files[0].1, Some(&chain)).expect("read layer file");
    let want = std::fs::read(tuned_src.join("model.safetensors")).expect("read src");
    assert!(got == want, "layer file reads back byte-exact");
}

#[test]
fn default_writer_path_emits_no_delta_codec() {
    let temp = workdir("default");
    let entries = vec![
        ("model.a.weight", 1024, weights(21, 1024)),
        ("model.b.weight", 1024, weights(22, 1024)),
    ];
    let src = temp.join("src");
    family_tree(&src, &entries);
    let cfg = fast_config();
    let art = write_directory_with_config(&src, &cfg).expect("default write");
    let mut saw_delta = false;
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse");
        for rec in view.drop_records() {
            if rec.representation.codec == CODEC_ML_TENSOR_DELTA {
                saw_delta = true;
            }
        }
    }
    assert!(!saw_delta, "default writer must not emit 0x39 drops");
}

// --- synthetic GGUF quantization family ---

fn f16_bits(v: f32) -> u16 {
    let bits = v.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let mant = bits & 0x007F_FFFF;
    let raw_exp = (bits >> 23) & 0xFF;
    if raw_exp == 0xFF {
        return if mant != 0 {
            sign | 0x7E00
        } else {
            sign | 0x7C00
        };
    }
    let mut exp = raw_exp as i32 - 127 + 15;
    if exp >= 31 {
        return sign | 0x7C00;
    }
    if exp <= 0 {
        if exp < -10 {
            return sign;
        }
        let m = mant | 0x0080_0000;
        let shift = (14 - exp) as u32;
        let half = 1u32 << (shift - 1);
        let lsb = (m >> shift) & 1;
        return sign | ((m + half - 1 + lsb) >> shift) as u16;
    }
    let half = 1u32 << 12;
    let lsb = (mant >> 13) & 1;
    let mut m = mant + half - 1 + lsb;
    if m & 0x0080_0000 != 0 {
        m = 0;
        exp += 1;
        if exp >= 31 {
            return sign | 0x7C00;
        }
    }
    sign | ((exp as u16) << 10) | ((m >> 13) as u16)
}

/// Build a minimal GGUF v3 file from `(name, canonical_dims, ggml_type,
/// payload)` entries with 32-byte alignment.
fn gguf(entries: &[(&str, &[u64], u32, &[u8])]) -> Vec<u8> {
    let align = |v: usize| v.div_ceil(32) * 32;
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for (_, _, _, payload) in entries {
        let pad = align(data.len()) - data.len();
        data.extend(std::iter::repeat_n(0u8, pad));
        offsets.push(data.len() as u64);
        data.extend_from_slice(payload);
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"GGUF");
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    let key = b"general.alignment";
    out.extend_from_slice(&(key.len() as u64).to_le_bytes());
    out.extend_from_slice(key);
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&32u32.to_le_bytes());
    for ((name, dims, ty, _), off) in entries.iter().zip(&offsets) {
        out.extend_from_slice(&(name.len() as u64).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(dims.len() as u32).to_le_bytes());
        for d in dims.iter().rev() {
            out.extend_from_slice(&d.to_le_bytes());
        }
        out.extend_from_slice(&ty.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
    }
    let start = align(out.len());
    out.resize(start, 0);
    out.extend_from_slice(&data);
    out
}

/// Quantise fixed-step integer signals exactly: element values are
/// `q_i * step` (exactly representable in f16), so a `Q8_0` / `Q4_0` block
/// with scale `step` predicts its codes from the f16 base exactly.
fn f16_signal(qs: &[i32], step: f32) -> Vec<u8> {
    let mut out = Vec::with_capacity(qs.len() * 2);
    for q in qs {
        out.extend_from_slice(&f16_bits(*q as f32 * step).to_le_bytes());
    }
    out
}

fn q8_0_from_signal(qs: &[i32], step: f32) -> Vec<u8> {
    let mut out = Vec::new();
    for blk in qs.chunks_exact(32) {
        out.extend_from_slice(&f16_bits(step).to_le_bytes());
        for q in blk {
            out.push(*q as i8 as u8);
        }
    }
    out
}

fn q4_0_from_signal(qs: &[i32], step: f32) -> Vec<u8> {
    let mut out = Vec::new();
    for blk in qs.chunks_exact(32) {
        out.extend_from_slice(&f16_bits(step).to_le_bytes());
        for j in 0..16 {
            let lo = (blk[j] + 8) as u8;
            let hi = (blk[j + 16] + 8) as u8;
            out.push(lo | (hi << 4));
        }
    }
    out
}

#[test]
fn gguf_quantization_family_deltas_against_f16_base() {
    let temp = workdir("gguf-quant");
    // Two 1024-element tensors: `a` quantised to Q8_0, `b` to Q4_0, and
    // an unchanged f16 `norm` shared by every file.
    // Sizes above the 4 KiB inline threshold, so the files reach the
    // chunk/tensor writer path. Pseudo-random (non-periodic) integer
    // signals: the base f16 file is high-entropy, while the quantised
    // file is predicted exactly from it.
    let mut st = 0x243F_6A88_85A3_08D3u64;
    let mut next = || {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        st
    };
    let qa: Vec<i32> = (0..16384).map(|_| (next() % 255) as i32 - 127).collect();
    let qb: Vec<i32> = (0..16384).map(|_| (next() % 16) as i32 - 8).collect();
    let norm: Vec<i32> = (0..256).map(|_| (next() % 16) as i32 - 8).collect();
    let step_a = 0.03125f32; // 2^-5 exact f16
    let step_b = 0.03125f32;
    let step_n = 0.03125f32;
    let a_f16 = f16_signal(&qa, step_a);
    let b_f16 = f16_signal(&qb, step_b);
    let n_f16 = f16_signal(&norm, step_n);
    let a_q8 = q8_0_from_signal(&qa, step_a);
    let b_q4 = q4_0_from_signal(&qb, step_b);

    let base_dir = temp.join("s0");
    std::fs::create_dir_all(&base_dir).expect("mkdir");
    std::fs::write(
        base_dir.join("model.gguf"),
        gguf(&[
            ("a.weight", &[16384], 1, &a_f16),
            ("b.weight", &[16384], 1, &b_f16),
            ("norm.weight", &[256], 1, &n_f16),
        ]),
    )
    .expect("write base gguf");
    let quant_dir = temp.join("s1");
    std::fs::create_dir_all(&quant_dir).expect("mkdir");
    std::fs::write(
        quant_dir.join("model.gguf"),
        gguf(&[
            ("a.weight", &[16384], 8, &a_q8),
            ("b.weight", &[16384], 2, &b_q4),
            ("norm.weight", &[256], 1, &n_f16),
        ]),
    )
    .expect("write quant gguf");

    let cfg = fast_config();
    let vault_dir = temp.join("vault");
    let mut vault = VaultStore::open(&vault_dir).expect("vault");
    let s0 = commit_vault_snapshot_with_ml_tensor_dedup(&mut vault, &base_dir, None, &cfg)
        .expect("base snapshot");
    let base_slabs = slab_only_bytes(&vault_dir);
    let s1 = commit_vault_snapshot_with_ml_tensor_dedup(
        &mut vault,
        &quant_dir,
        Some(&s0.thin_manifest),
        &cfg,
    )
    .expect("quant snapshot");
    let quant_slabs = slab_only_bytes(&vault_dir) - base_slabs;
    // Prediction from the f16 base makes the residual (near) zero: the
    // quant snapshot's slab bytes must be far smaller than the base
    // snapshot's.
    assert!(
        quant_slabs * 4 < base_slabs,
        "quant delta slabs {quant_slabs} vs base slabs {base_slabs}"
    );
    assert!(
        s1.new_drops <= s0.new_drops,
        "quant snapshot adds {} drops vs base {}",
        s1.new_drops,
        s0.new_drops
    );
    let codecs = slab_codec_counts(&vault_dir);
    assert!(
        codecs.get(&CODEC_ML_TENSOR_DELTA).copied().unwrap_or(0) > 0,
        "quant delta codec expected: {codecs:?}"
    );
    // Restore the quant snapshot byte-exact.
    let index = std::sync::Arc::new(
        VaultIndex::deserialize(&vault.index.serialize()).expect("idx roundtrip"),
    );
    let anchor = vault_dir.join(VAULT_INDEX_FILE);
    let got = vault_restore_file(&s1.thin_manifest, &anchor, &index, &vault_dir, "model.gguf");
    let want = std::fs::read(quant_dir.join("model.gguf")).expect("read quant gguf");
    assert!(got == want, "quant gguf restored byte-exact");
}
