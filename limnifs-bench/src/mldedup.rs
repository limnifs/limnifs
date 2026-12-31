//! ML tensor-level dedup/delta benchmark (#656).
//!
//! Measures the opt-in tensor path (`write_directory_with_ml_tensor_dedup`,
//! `write_layer_with_ml_tensor_dedup`,
//! `commit_vault_snapshot_with_ml_tensor_dedup`) against the existing
//! byte-chunk CDC path on a prepared ML corpus:
//!
//! - `finetune/step-*/model.safetensors`: related training checkpoints
//!   (same tensor schema, weights drifted slightly) — the fine-tune
//!   delta case.
//! - `quant/*.gguf`: GGUF quantisations of one base model — the
//!   quantization family case (f16 base first, then Q8_0 / Q6_K /
//!   Q5_K_M / Q4_K_M / Q4_0).
//! - optional `whisper/` with three serialisations of one checkpoint —
//!   the cross-container dedup case.
//!
//! For each corpus it reports vault new/cumulative bytes, layer bytes,
//! commit wall/CPU/RSS, restore verification (file-level BLAKE3 tree
//! digest), a deep drop-hash verification of every emitted image, and
//! the random-access decode unit (the covering drop's plaintext size
//! for an 8 KiB window).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use limnifs_core::dictionary_section::ParsedDictionarySection;
use limnifs_core::live_tree::{file_plaintext, walk_live_tree, LiveTreeSink};
use limnifs_core::slab_source::{ChainedSlabSource, SlabSource};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore, VAULT_INDEX_FILE};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, read_external_metadata, ContentHandle, Inode, ManifestCursor,
    MetadataBlob, SlabIndex,
};
use limnifs_write::{
    commit_vault_snapshot, commit_vault_snapshot_with_ml_tensor_dedup, write_directory_with_config,
    write_directory_with_ml_tensor_dedup, write_layer, write_layer_with_ml_tensor_dedup,
    WriteArtifact, WriteConfig,
};
use serde::Serialize;

use crate::resource::ResourceSnapshot;

/// Benchmark options.
pub struct Options {
    pub data: PathBuf,
    pub work: PathBuf,
    pub out: Option<PathBuf>,
    pub profile: String,
    pub corpus: Option<Vec<String>>,
    pub extract_iters: usize,
}

#[derive(Serialize, Clone, Default)]
struct Row {
    label: String,
    input_bytes: u64,
    new_bytes: u64,
    manifest_bytes: u64,
    cumulative_bytes: u64,
    new_drops: u64,
    new_slabs: u64,
    commit_wall_secs: f64,
    commit_cpu_secs: f64,
    peak_rss_bytes: u64,
    restore_secs: f64,
    restore_ok: bool,
}

#[derive(Serialize)]
struct CorpusResult {
    name: String,
    mode: String,
    snapshots: Vec<Row>,
    total_new_bytes: u64,
    total_input_bytes: u64,
}

#[derive(Serialize)]
struct RandomAccessRow {
    corpus: String,
    snapshot: String,
    file: String,
    window_bytes: usize,
    covering_drop_plaintext_bytes: u64,
    cold_decode_secs: f64,
    total_snapshot_bytes: u64,
}

#[derive(Serialize)]
struct Report {
    date: String,
    profile: String,
    vault: Vec<CorpusResult>,
    layer: Vec<CorpusResult>,
    random_access: Vec<RandomAccessRow>,
    notes: Vec<String>,
}

pub fn run(opts: &Options) -> Result<(), String> {
    let config = WriteConfig::from_profile(&opts.profile)
        .ok_or_else(|| format!("unknown profile {}", opts.profile))?;
    let corpora = stage_corpora(opts)?;
    let mut report = Report {
        date: "2026-12-31".into(),
        profile: opts.profile.clone(),
        vault: Vec::new(),
        layer: Vec::new(),
        random_access: Vec::new(),
        notes: Vec::new(),
    };
    let only = |name: &str| {
        opts.corpus
            .as_ref()
            .is_none_or(|list| list.iter().any(|c| c == name))
    };
    for (name, snaps) in &corpora {
        if !only(name) {
            continue;
        }
        println!("\n=== corpus {name}: {} snapshots ===", snaps.len());
        for (mode, tensor) in [("cdc", false), ("tensor-delta", true)] {
            let rows = measure_vault(opts, name, snaps, &config, tensor)?;
            let total_new: u64 = rows.iter().map(|r| r.new_bytes).sum();
            let total_input: u64 = rows.iter().map(|r| r.input_bytes).sum();
            print_rows(mode, &rows);
            report.vault.push(CorpusResult {
                name: name.clone(),
                mode: mode.into(),
                snapshots: rows,
                total_new_bytes: total_new,
                total_input_bytes: total_input,
            });
        }
        for (mode, tensor) in [("cdc", false), ("tensor-delta", true)] {
            let rows = measure_layer(opts, name, snaps, &config, tensor)?;
            let total_new: u64 = rows.iter().map(|r| r.new_bytes).sum();
            let total_input: u64 = rows.iter().map(|r| r.input_bytes).sum();
            print_rows(&format!("layer/{mode}"), &rows);
            report.layer.push(CorpusResult {
                name: name.clone(),
                mode: mode.into(),
                snapshots: rows,
                total_new_bytes: total_new,
                total_input_bytes: total_input,
            });
        }
        if let Some(row) = measure_random_access(opts, name, snaps, &config)? {
            println!(
                "random-access: {} {} window {} B decodes one tensor drop of {} B in {:.3} ms (snapshot {:.1} MiB)",
                row.corpus, row.file, row.window_bytes, row.covering_drop_plaintext_bytes,
                row.cold_decode_secs * 1000.0, row.total_snapshot_bytes as f64 / 1048576.0
            );
            report.random_access.push(row);
        }
    }
    report.notes.push(
        "CDC = existing byte-chunk path (commit_vault_snapshot / write_layer); tensor-delta = *_with_ml_tensor_dedup".into(),
    );
    report.notes.push(
        "Vault cumulative = vault directory bytes + thin manifests; restore verified by per-file BLAKE3 tree digest".into(),
    );
    report.notes.push(
        "Layer = layer over snapshot 0 base image; deep drop verification decodes every layer drop and checks BLAKE3".into(),
    );
    let out_dir = opts.out.clone().unwrap_or_else(|| opts.work.join("out"));
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("mkdir out: {e}"))?;
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    std::fs::write(out_dir.join("ml-dedup.json"), json).map_err(|e| e.to_string())?;
    println!("\nwrote {}", out_dir.join("ml-dedup.json").display());
    Ok(())
}

fn print_rows(mode: &str, rows: &[Row]) {
    println!("  [{mode}]");
    for r in rows {
        println!(
            "    {:<28} in {:>9} B  new {:>9} B  man {:>7} B  cum {:>10} B  drops {:>4}  wall {:.2}s cpu {:.2}s rss {:.0} MiB  restore {:.3}s ok={}",
            r.label, r.input_bytes, r.new_bytes, r.manifest_bytes, r.cumulative_bytes,
            r.new_drops, r.commit_wall_secs, r.commit_cpu_secs,
            r.peak_rss_bytes as f64 / 1048576.0, r.restore_secs, r.restore_ok
        );
    }
}

/// Stage corpora as snapshot directories with a stable in-tree file name
/// so the path-keyed base lookup finds the previous snapshot's model.
fn stage_corpora(opts: &Options) -> Result<BTreeMap<String, Vec<PathBuf>>, String> {
    let stage = opts.work.join("stage");
    let mut out: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    let link = |src: &Path, dst: &Path| -> Result<(), String> {
        std::fs::create_dir_all(dst.parent().unwrap_or(dst))
            .map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
        if dst.exists() {
            let _ = std::fs::remove_file(dst);
        }
        std::fs::hard_link(src, dst)
            .or_else(|_| std::fs::copy(src, dst).map(|_| ()))
            .map_err(|e| format!("link {} -> {}: {e}", src.display(), dst.display()))?;
        Ok(())
    };
    // Fine-tune family: data/finetune/step-*/model.safetensors
    let ft = opts.data.join("finetune");
    if ft.is_dir() {
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(&ft)
            .map_err(|e| format!("read {}: {e}", ft.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.is_dir() && p.join("model.safetensors").is_file())
            .collect();
        dirs.sort();
        let mut snaps = Vec::new();
        for (i, dir) in dirs.iter().enumerate() {
            let dst = stage.join("finetune").join(format!("s{i}"));
            link(
                &dir.join("model.safetensors"),
                &dst.join("model.safetensors"),
            )?;
            snaps.push(dst);
        }
        if !snaps.is_empty() {
            out.insert("finetune".into(), snaps);
        }
    }
    // Quantization family: data/quant/*.gguf, precision order (f16 base
    // first, then Q8_0, Q6_K, Q5_K_M, Q4_K_M, Q4_0).
    let qd = opts.data.join("quant");
    if qd.is_dir() {
        let order = ["f16", "Q8_0", "Q6_K", "Q5_K_M", "Q4_K_M", "Q4_0"];
        let mut snaps = Vec::new();
        for key in order {
            let mut found: Option<PathBuf> = None;
            if let Ok(rd) = std::fs::read_dir(&qd) {
                for e in rd.flatten() {
                    let p = e.path();
                    let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if !name.ends_with(".gguf") || name.starts_with("ggmlorg") {
                        continue;
                    }
                    if name.ends_with(&format!("-{key}.gguf"))
                        || name.ends_with(&format!("-{key}.GGUF"))
                    {
                        found = Some(p);
                        break;
                    }
                }
            }
            if let Some(src) = found {
                let dst = stage.join("quant").join(format!("s{}", snaps.len()));
                link(&src, &dst.join("model.gguf"))?;
                snaps.push(dst);
            }
        }
        if !snaps.is_empty() {
            out.insert("quant".into(), snaps);
        }
    }
    // Optional whisper cross-container family.
    let wd = opts.data.join("whisper");
    if wd.is_dir() {
        let mut snaps = Vec::new();
        for name in ["model.safetensors", "pytorch_model.bin", "tf_model.h5"] {
            let src = wd.join(name);
            if src.is_file() {
                let dst = stage.join("whisper").join(format!("s{}", snaps.len()));
                link(&src, &dst.join("model.safetensors"))?;
                snaps.push(dst);
            }
        }
        if !snaps.is_empty() {
            out.insert("whisper".into(), snaps);
        }
    }
    Ok(out)
}

fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if let Ok(m) = e.metadata() {
                if m.is_file() {
                    total += m.len();
                }
            }
        }
    }
    total
}

fn snapshot_input_bytes(dir: &Path) -> u64 {
    dir_bytes(dir)
}

/// Per-file BLAKE3 tree digest: relative path → (len, hex hash).
fn tree_digest_entries(root: &Path) -> Result<BTreeMap<String, (u64, String)>, String> {
    let mut out = BTreeMap::new();
    fn walk(
        root: &Path,
        dir: &Path,
        out: &mut BTreeMap<String, (u64, String)>,
    ) -> Result<(), String> {
        let rd = std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for e in rd {
            let e = e.map_err(|e| e.to_string())?;
            let p = e.path();
            let meta = e.metadata().map_err(|e| e.to_string())?;
            if meta.is_dir() {
                walk(root, &p, out)?;
            } else if meta.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned();
                let bytes = std::fs::read(&p).map_err(|e| e.to_string())?;
                let h = blake3::hash(&bytes);
                out.insert(rel, (bytes.len() as u64, h.to_hex().to_string()));
            }
        }
        Ok(())
    }
    walk(root, root, &mut out)?;
    Ok(out)
}

fn parse_manifest_blob(manifest: &[u8], anchor: &Path) -> Result<(MetadataBlob, u64), String> {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).map_err(|e| format!("header: {e}"))?;
    parse_feature_flags_section(&mut cursor).map_err(|e| format!("flags: {e}"))?;
    let mut meta_ref =
        parse_metadata_reference(&mut cursor).map_err(|e| format!("meta ref: {e}"))?;
    let blob_bytes: Vec<u8> = match meta_ref.inline_metadata.take() {
        Some(inline) => inline,
        None => read_external_metadata(&meta_ref, anchor).map_err(|e| format!("ext meta: {e}"))?,
    };
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes))
        .map_err(|e| format!("metadata blob: {e}"))?;
    let root = blob.root_inode_number().ok_or("no root inode")?;
    Ok((blob, root))
}

struct CollectSink {
    files: Vec<(String, Inode)>,
}

impl LiveTreeSink for CollectSink {
    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), limnifs_core::CoreError> {
        Ok(())
    }
    fn on_directory_inode(
        &mut self,
        _abs_path: &Path,
        _inode: &Inode,
    ) -> Result<(), limnifs_core::CoreError> {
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
    fn on_symlink(
        &mut self,
        _abs_path: &Path,
        _target: &str,
    ) -> Result<(), limnifs_core::CoreError> {
        Ok(())
    }
    fn on_symlink_inode(
        &mut self,
        _abs_path: &Path,
        _inode: &Inode,
        _target: &str,
    ) -> Result<(), limnifs_core::CoreError> {
        Ok(())
    }
}

fn vault_restore_digest(
    thin_manifest: &[u8],
    anchor: &Path,
    index: &Arc<VaultIndex>,
    vault_dir: &Path,
) -> Result<BTreeMap<String, (u64, String)>, String> {
    let (blob, root) = parse_manifest_blob(thin_manifest, anchor)?;
    let source = VaultSlabSource::for_manifest(Arc::clone(index), vault_dir, thin_manifest)
        .map_err(|e| format!("vault source: {e}"))?;
    let mut sink = CollectSink { files: Vec::new() };
    walk_live_tree(&blob, root, &mut sink).map_err(|e| format!("walk: {e}"))?;
    let mut out = BTreeMap::new();
    for (path, inode) in sink.files {
        let rel = path.trim_start_matches('/').to_owned();
        let data = file_plaintext(&inode, Some(&source)).map_err(|e| format!("read {rel}: {e}"))?;
        let h = blake3::hash(&data);
        out.insert(rel, (data.len() as u64, h.to_hex().to_string()));
    }
    Ok(out)
}

fn measure_vault(
    opts: &Options,
    corpus: &str,
    snaps: &[PathBuf],
    config: &WriteConfig,
    tensor: bool,
) -> Result<Vec<Row>, String> {
    let vault_dir = opts
        .work
        .join(if tensor { "vault-tensor" } else { "vault-cdc" })
        .join(corpus);
    if vault_dir.exists() {
        std::fs::remove_dir_all(&vault_dir)
            .map_err(|e| format!("rm {}: {e}", vault_dir.display()))?;
    }
    let mut vault = VaultStore::open(&vault_dir).map_err(|e| format!("open vault: {e}"))?;
    let mut prev_thin: Option<Vec<u8>> = None;
    let mut manifests: Vec<Vec<u8>> = Vec::new();
    let mut rows: Vec<Row> = Vec::new();
    let mut cumulative_manifests = 0u64;
    for (i, snap_dir) in snaps.iter().enumerate() {
        let before = dir_bytes(&vault_dir);
        let res_before = ResourceSnapshot::now();
        let t0 = Instant::now();
        let snap = if tensor {
            commit_vault_snapshot_with_ml_tensor_dedup(
                &mut vault,
                snap_dir,
                prev_thin.as_deref(),
                config,
            )
        } else {
            commit_vault_snapshot(&mut vault, snap_dir, prev_thin.as_deref(), config)
        }
        .map_err(|e| format!("{corpus} snap {i}: vault commit: {e}"))?;
        let wall = t0.elapsed().as_secs_f64();
        let res_after = ResourceSnapshot::now();
        let after = dir_bytes(&vault_dir);
        let manifest_bytes = snap.thin_manifest.len() as u64;
        let new_bytes = after.saturating_sub(before).saturating_add(manifest_bytes);
        cumulative_manifests += manifest_bytes;
        let cumulative = after.saturating_add(cumulative_manifests);
        rows.push(Row {
            label: format!("{corpus}/v{i}"),
            input_bytes: snapshot_input_bytes(snap_dir),
            new_bytes,
            manifest_bytes,
            cumulative_bytes: cumulative,
            new_drops: snap.new_drops as u64,
            new_slabs: snap.new_slabs as u64,
            commit_wall_secs: wall,
            commit_cpu_secs: (res_after.user_secs + res_after.system_secs)
                - (res_before.user_secs + res_before.system_secs),
            peak_rss_bytes: res_after.rss_bytes,
            restore_secs: 0.0,
            restore_ok: false,
        });
        manifests.push(snap.thin_manifest.clone());
        prev_thin = Some(snap.thin_manifest);
    }
    // Persist the thin manifests for the random-access measurement.
    let mdir = opts
        .work
        .join(if tensor {
            "vault-tensor-manifests"
        } else {
            "vault-cdc-manifests"
        })
        .join(corpus);
    std::fs::create_dir_all(&mdir).map_err(|e| format!("mkdir manifests: {e}"))?;
    for (i, m) in manifests.iter().enumerate() {
        std::fs::write(mdir.join(format!("v{i}.manifest")), m)
            .map_err(|e| format!("write manifest: {e}"))?;
    }
    let index_bytes = vault.index.serialize();
    let index = Arc::new(VaultIndex::deserialize(&index_bytes).map_err(|e| format!("idx: {e}"))?);
    let anchor = vault_dir.join(VAULT_INDEX_FILE);
    for (i, snap_dir) in snaps.iter().enumerate() {
        let want = tree_digest_entries(snap_dir)?;
        let t0 = Instant::now();
        let got = vault_restore_digest(&manifests[i], &anchor, &index, &vault_dir)?;
        let secs = t0.elapsed().as_secs_f64();
        rows[i].restore_secs = secs;
        rows[i].restore_ok = got == want;
        if got != want {
            return Err(format!("{corpus} v{i}: vault restore digest mismatch"));
        }
    }
    Ok(rows)
}

fn materialize(art: &WriteArtifact, dir: &Path, name: &str) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir: {e}"))?;
    let image = dir.join(name);
    std::fs::write(&image, &art.bytes).map_err(|e| format!("manifest: {e}"))?;
    for slab in &art.slabs {
        let n = limnifs_core::locator::local_sidecar_name(&slab.locator)
            .map_err(|e| format!("slab name: {e}"))?;
        std::fs::write(dir.join(n), &slab.bytes).map_err(|e| format!("slab: {e}"))?;
    }
    if let Some(side) = &art.metadata_sidecar {
        let n = limnifs_core::locator::local_sidecar_name(&side.locator)
            .map_err(|e| format!("meta name: {e}"))?;
        std::fs::write(dir.join(n), &side.bytes).map_err(|e| format!("sidecar: {e}"))?;
    }
    Ok(image)
}

fn artifact_bytes(art: &WriteArtifact) -> u64 {
    art.bytes.len() as u64
        + art.slabs.iter().map(|s| s.bytes.len() as u64).sum::<u64>()
        + art
            .metadata_sidecar
            .as_ref()
            .map_or(0, |s| s.bytes.len() as u64)
}

/// Load an image manifest + slab store for deep verification.
fn load_image_store(image: &Path) -> Result<(SlabStore, Option<ParsedDictionarySection>), String> {
    let bytes = std::fs::read(image).map_err(|e| format!("read {}: {e}", image.display()))?;
    let mut cursor = ManifestCursor::new(&bytes);
    parse_manifest_header(&mut cursor).map_err(|e| format!("header: {e}"))?;
    parse_feature_flags_section(&mut cursor).map_err(|e| format!("flags: {e}"))?;
    parse_metadata_reference(&mut cursor).map_err(|e| format!("meta ref: {e}"))?;
    let slab_index: SlabIndex =
        limnifs_core::parse_slab_index(&mut cursor).map_err(|e| format!("slab idx: {e}"))?;
    let store = SlabStore::load_mmap(image, &slab_index).map_err(|e| format!("store: {e}"))?;
    let dict = limnifs_core::verify::dictionary_section_from_manifest(&bytes)
        .map_err(|e| format!("dict: {e}"))?;
    Ok((store, dict))
}

fn install_store_dicts(
    stores: &mut [SlabStore],
    sections: &[Option<ParsedDictionarySection>],
) -> Result<(), String> {
    for i in 0..stores.len() {
        let Some(Some(section)) = sections.get(i) else {
            continue;
        };
        let entries =
            limnifs_core::dictionary_section::resolve_dictionary_entries(section, &|drop_id| {
                stores[i..].iter().find_map(|s| s.plaintext_for(drop_id))
            })
            .map_err(|e| format!("resolve dicts: {e}"))?;
        let map: std::collections::HashMap<u8, Vec<u8>> =
            entries.into_iter().map(|d| (d.class_id, d.data)).collect();
        stores[i].set_dictionaries(map);
    }
    Ok(())
}

fn measure_layer(
    opts: &Options,
    corpus: &str,
    snaps: &[PathBuf],
    config: &WriteConfig,
    tensor: bool,
) -> Result<Vec<Row>, String> {
    let root_dir = opts
        .work
        .join(if tensor { "layer-tensor" } else { "layer-cdc" })
        .join(corpus);
    if root_dir.exists() {
        std::fs::remove_dir_all(&root_dir)
            .map_err(|e| format!("rm {}: {e}", root_dir.display()))?;
    }
    // Snapshot 0: standalone base image.
    let base_art = if tensor {
        write_directory_with_ml_tensor_dedup(&snaps[0], config, None)
    } else {
        write_directory_with_config(&snaps[0], config)
    }
    .map_err(|e| format!("{corpus} base image: {e}"))?;
    let base_dir = root_dir.join("base");
    let base_image = materialize(&base_art, &base_dir, "base.lim")?;
    let base_bytes = artifact_bytes(&base_art);
    // Deep-verify the standalone base image.
    deep_verify_image(&base_image, &[])?;
    let mut rows = vec![Row {
        label: format!("{corpus}/base"),
        input_bytes: snapshot_input_bytes(&snaps[0]),
        new_bytes: base_bytes,
        manifest_bytes: base_art.bytes.len() as u64,
        cumulative_bytes: base_bytes,
        new_drops: base_art.drop_count as u64,
        new_slabs: base_art.slabs.len() as u64,
        commit_wall_secs: 0.0,
        commit_cpu_secs: 0.0,
        peak_rss_bytes: 0,
        restore_secs: 0.0,
        restore_ok: true,
    }];
    let mut cumulative = base_bytes;
    for (i, snap_dir) in snaps.iter().enumerate().skip(1) {
        let store_bytes = {
            let res_before = ResourceSnapshot::now();
            let t0 = Instant::now();
            let art = if tensor {
                write_layer_with_ml_tensor_dedup(&base_image, snap_dir, config, None)
            } else {
                write_layer(&base_image, snap_dir, config)
            }
            .map_err(|e| format!("{corpus} layer {i}: {e}"))?;
            let wall = t0.elapsed().as_secs_f64();
            let res_after = ResourceSnapshot::now();
            let layer_dir = root_dir.join(format!("layer{i}"));
            let layer_image = materialize(&art, &layer_dir, "layer.lim")?;
            // Deep verification: decode every layer drop (base drops
            // resolved through the base image) and check BLAKE3; then
            // read each file through the layer+base chain.
            let ok = deep_verify_image(&layer_image, std::slice::from_ref(&base_image))?;
            let digest_ok = layer_file_digest(&layer_image, &base_image, snap_dir)?;
            if !ok || !digest_ok {
                return Err(format!("{corpus} layer {i}: verification failed"));
            }
            let bytes = artifact_bytes(&art);
            rows.push(Row {
                label: format!("{corpus}/layer{i}"),
                input_bytes: snapshot_input_bytes(snap_dir),
                new_bytes: bytes,
                manifest_bytes: art.bytes.len() as u64,
                cumulative_bytes: 0,
                new_drops: art.drop_count as u64,
                new_slabs: art.slabs.len() as u64,
                commit_wall_secs: wall,
                commit_cpu_secs: (res_after.user_secs + res_after.system_secs)
                    - (res_before.user_secs + res_before.system_secs),
                peak_rss_bytes: res_after.rss_bytes,
                restore_secs: 0.0,
                restore_ok: true,
            });
            bytes
        };
        cumulative += store_bytes;
        rows.last_mut().expect("row").cumulative_bytes = cumulative;
    }
    Ok(rows)
}

/// Decode every drop of `image` (with optional base images attached),
/// check `BLAKE3(plaintext) == DropId`. Returns `Ok(true)` on success.
fn deep_verify_image(image: &Path, bases: &[PathBuf]) -> Result<bool, String> {
    let (image_store, image_dict) = load_image_store(image)?;
    let mut stores = vec![image_store];
    let mut sections = vec![image_dict];
    for base in bases {
        let (store, dict) = load_image_store(base)?;
        stores.push(store);
        sections.push(dict);
    }
    install_store_dicts(&mut stores, &sections)?;
    let stores = limnifs_core::slab_store::attach_chain_base_resolvers(stores);
    let image_ids: Vec<[u8; 32]> = stores[0].drop_index_keys().copied().collect();
    for id in &image_ids {
        match stores[0].plaintext_for(id) {
            None => return Err(format!("drop {:02x?} missing", &id[..4])),
            Some(Err(e)) => return Err(format!("drop {:02x?}: {e}", &id[..4])),
            Some(Ok(plain)) => {
                if limnifs_core::merkle::hash_section(&plain) != *id {
                    return Err(format!("drop {:02x?}: content hash mismatch", &id[..4]));
                }
            }
        }
    }
    Ok(true)
}

/// Read each file of a layer through the layer+base slab chain and
/// compare its BLAKE3 with the source directory's file.
fn layer_file_digest(layer: &Path, base: &Path, source_dir: &Path) -> Result<bool, String> {
    let manifest = std::fs::read(layer).map_err(|e| e.to_string())?;
    let anchor = layer.parent().unwrap_or_else(|| Path::new("."));
    let (blob, root) = parse_manifest_blob(&manifest, anchor)?;
    let (layer_store, layer_dict) = load_image_store(layer)?;
    let (base_store, base_dict) = load_image_store(base)?;
    let mut stores = vec![layer_store, base_store];
    install_store_dicts(&mut stores, &[layer_dict, base_dict])?;
    let stores = limnifs_core::slab_store::attach_chain_base_resolvers(stores);
    let chain = ChainedSlabSource::new(vec![&stores[0] as &dyn SlabSource, &stores[1]]);
    let mut sink = CollectSink { files: Vec::new() };
    walk_live_tree(&blob, root, &mut sink).map_err(|e| format!("walk layer: {e}"))?;
    let want = tree_digest_entries(source_dir)?;
    let mut got = BTreeMap::new();
    for (path, inode) in sink.files {
        let rel = path.trim_start_matches('/').to_owned();
        let data = file_plaintext(&inode, Some(&chain)).map_err(|e| format!("read {rel}: {e}"))?;
        let h = blake3::hash(&data);
        got.insert(rel, (data.len() as u64, h.to_hex().to_string()));
    }
    Ok(got == want)
}

/// Cold single-window read from the tensor vault: pick the last
/// snapshot's manifest, find a file's middle tensor slice, decode an
/// 8 KiB window through a fresh vault source, and report the covering
/// drop's plaintext length (the decode unit).
fn measure_random_access(
    opts: &Options,
    corpus: &str,
    snaps: &[PathBuf],
    config: &WriteConfig,
) -> Result<Option<RandomAccessRow>, String> {
    let _ = config;
    let vault_dir = opts.work.join("vault-tensor").join(corpus);
    let mdir = opts.work.join("vault-tensor-manifests").join(corpus);
    if !vault_dir.is_dir() || !mdir.is_dir() || snaps.len() < 2 {
        return Ok(None);
    }
    let last = snaps.len() - 1;
    let manifest = std::fs::read(mdir.join(format!("v{last}.manifest")))
        .map_err(|e| format!("read manifest: {e}"))?;
    let vault = VaultStore::open(&vault_dir).map_err(|e| format!("open vault: {e}"))?;
    let index_bytes = vault.index.serialize();
    let index = Arc::new(VaultIndex::deserialize(&index_bytes).map_err(|e| format!("idx: {e}"))?);
    let anchor = vault_dir.join(VAULT_INDEX_FILE);
    let (blob, _root) = parse_manifest_blob(&manifest, &anchor)?;
    // Find a slice-backed regular file with at least one tensor slice.
    let mut chosen: Option<(String, limnifs_core::inode::SliceRef)> = None;
    for inode in &blob.inodes {
        if let ContentHandle::SliceMap(slices) = &inode.content_handle {
            if let Some(slice) = slices.get(slices.len() / 2) {
                if u64::from(slice.drop_byte_len) > 8192 && slice.drop_byte_len > 0 {
                    chosen = Some((format!("inode {}", inode.number), *slice));
                    break;
                }
            }
        }
    }
    let Some((file, slice)) = chosen else {
        return Ok(None);
    };
    let drop_off = u64::from(slice.drop_byte_start) + u64::from(slice.drop_byte_len) / 2;
    // Fresh source per iteration (cold: no cached decoded drops).
    let mut best: Option<(f64, usize)> = None;
    for _ in 0..3 {
        let source = VaultSlabSource::for_manifest(Arc::clone(&index), &vault_dir, &manifest)
            .map_err(|e| format!("vault source: {e}"))?;
        let t0 = Instant::now();
        let got = source
            .slice_plaintext(slice.drop_id.as_bytes(), drop_off, 8192)
            .ok_or("slice missing")?
            .map_err(|e| format!("slice decode: {e}"))?;
        let secs = t0.elapsed().as_secs_f64();
        if got.len() != 8192 {
            return Err(format!("short window: {}", got.len()));
        }
        if best.is_none_or(|(b, _)| secs < b) {
            best = Some((secs, got.len()));
        }
    }
    let total = dir_bytes(&vault_dir);
    Ok(Some(RandomAccessRow {
        corpus: corpus.to_owned(),
        snapshot: format!("v{last}"),
        file,
        window_bytes: 8192,
        covering_drop_plaintext_bytes: u64::from(slice.drop_byte_len),
        cold_decode_secs: best.map_or(0.0, |(s, _)| s),
        total_snapshot_bytes: total,
    }))
}
