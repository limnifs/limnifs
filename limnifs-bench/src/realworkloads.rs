//! Real-workload benchmark (#466): layered/versioned workloads.
//!
//! The scorecard measures one-shot archive datasets. This mode measures
//! the workloads an outside team actually adopts an image format for —
//! successive versions of a container image, a package mirror, and a
//! model distribution — where cross-version dedupe, per-update transfer
//! bytes, and extract wall time are the numbers that matter.
//!
//! Data is prepared by `benchmarks/real_workloads.py` (pinned downloads +
//! layout, provenance in `<data>/workloads.json`). This module reads that
//! layout and measures, per version:
//!
//! - standalone `limni limn`-equivalent image (`write_directory_with_config`)
//! - flat-vault snapshot (`commit_vault_snapshot`) — the successive-version
//!   path: one shared slab namespace, thin manifest per version
//! - `write_layer` image over the v0 base (OCI categories)
//! - tar+zstd-19 full-snapshot baseline and per-update diff-layer baseline
//! - extract wall for every path, verified against the source tree digest

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use limnifs_core::live_tree::{file_plaintext, walk_live_tree, ParallelExtractSink};
use limnifs_core::slab_source::{ChainedSlabSource, SlabSource};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::vault::{VaultIndex, VaultSlabSource, VaultStore, VAULT_INDEX_FILE};
use limnifs_core::{
    parse_dms_policy, parse_ec_params, parse_feature_flags_section, parse_history,
    parse_manifest_header, parse_metadata_blob, parse_metadata_reference, parse_slab_index,
    ManifestCursor, MetadataBlob, SlabIndex,
};
use limnifs_write::{
    commit_vault_snapshot, write_directory_with_config, write_layer, WriteArtifact, WriteConfig,
};
use serde::{Deserialize, Serialize};

const TAR_ZSTD_PROGRAM: &str = "zstd -3 -T0 -q";
const TAR_ZSTD_DECOMPRESS: &str = "zstd -d -q";

#[derive(Deserialize, Clone, Debug)]
pub struct LayerBlob {
    pub digest: String,
    pub size: u64,
}

#[derive(Deserialize, Clone, Debug, Default)]
pub struct VersionSpec {
    pub label: String,
    pub dir: String,
    #[serde(default)]
    pub layers: Vec<LayerBlob>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, Default)]
struct Workloads {
    #[serde(default)]
    oci: Vec<VersionSpec>,
    #[serde(default)]
    packages: Vec<VersionSpec>,
    #[serde(default)]
    models: Vec<VersionSpec>,
}

#[derive(Serialize, Clone, Default)]
pub struct VersionResult {
    pub label: String,
    pub logical_bytes: u64,
    pub files: u64,
    pub tree_digest: String,
    /// Distinct plaintext bytes newly introduced by this version (drops +
    /// inline data not present in any earlier version).
    pub plain_new_bytes: u64,
    /// Distinct plaintext bytes across this and all earlier versions.
    pub plain_unique_cumulative: u64,

    // standalone image (one .lim per version, self-contained)
    pub single_image_bytes: u64,
    pub single_manifest_bytes: u64,
    pub single_create_secs: f64,

    // flat-vault snapshot (successive versions share one vault)
    pub vault_new_bytes: u64,
    pub vault_manifest_bytes: u64,
    pub vault_cumulative_bytes: u64,
    pub vault_new_drops: u64,
    pub vault_new_slabs: u64,
    pub vault_commit_secs: f64,
    pub vault_extract_secs: f64,
    pub vault_extract_ok: bool,

    // OCI layer over the v0 base image (`write_layer`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer_manifest_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer_new_slabs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer_create_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer_extract_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layer_extract_ok: Option<bool>,

    // baselines
    pub tar_zstd_bytes: u64,
    pub tar_zstd_create_secs: f64,
    pub tar_zstd_extract_secs: f64,
    pub tar_zstd_extract_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_file_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_tar_zstd_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff_create_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layered_tar_extract_secs: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub layered_tar_extract_ok: Option<bool>,

    // OCI published layer blobs (tar+gzip as served by the registry)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oci_layer_blob_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oci_layer_update_bytes: Option<u64>,
}

#[derive(Serialize, Clone)]
pub struct CategoryResult {
    pub category: String,
    pub profile: String,
    pub extract_iters: usize,
    pub versions: Vec<VersionResult>,
    pub total_logical_bytes: u64,
    pub total_unique_plaintext_bytes: u64,
    pub plaintext_dedupe_share: f64,
    pub single_image_total_bytes: u64,
    pub tar_zstd_total_bytes: u64,
    pub vault_slab_bytes: u64,
    pub vault_metadata_bytes: u64,
    pub vault_index_bytes: u64,
    pub vault_thin_manifests_bytes: u64,
    pub vault_total_bytes: u64,
    pub vault_dedupe_share: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oci_layer_blob_total_bytes: Option<u64>,
    pub notes: Vec<String>,
}

#[derive(Serialize)]
pub struct Report {
    pub started_unix: u64,
    pub platform: String,
    pub arch: String,
    pub profile: String,
    pub extract_iters: usize,
    pub uptime: String,
    pub categories: Vec<CategoryResult>,
}

pub struct Options {
    pub data_dir: PathBuf,
    pub work_dir: PathBuf,
    pub out_dir: PathBuf,
    pub category: Option<Vec<String>>,
    pub extract_iters: usize,
    pub profile: String,
}

pub fn run(opts: &Options) -> Result<Report, String> {
    let raw = std::fs::read_to_string(opts.data_dir.join("workloads.json"))
        .map_err(|e| format!("read {}/workloads.json: {e}", opts.data_dir.display()))?;
    let workloads: Workloads =
        serde_json::from_str(&raw).map_err(|e| format!("parse workloads.json: {e}"))?;

    let cfg = limnifs_write::profile::select(&opts.profile)
        .ok_or_else(|| format!("unknown profile: {}", opts.profile))?;

    std::fs::create_dir_all(&opts.work_dir).map_err(|e| format!("mkdir work: {e}"))?;
    std::fs::create_dir_all(&opts.out_dir).map_err(|e| format!("mkdir out: {e}"))?;

    let wanted = |name: &str| -> bool {
        match &opts.category {
            None => true,
            Some(list) => list.iter().any(|c| c == name),
        }
    };

    let mut categories = Vec::new();
    for (name, specs, do_layers) in [
        ("oci", &workloads.oci, true),
        ("packages", &workloads.packages, false),
        ("models", &workloads.models, false),
    ] {
        if !wanted(name) || specs.is_empty() {
            continue;
        }
        let cat = run_category(name, specs, opts, &cfg, do_layers)?;
        let md = render_category_markdown(&cat);
        print!("{md}");
        categories.push(cat);
    }

    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let uptime = Command::new("uptime")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let report = Report {
        started_unix,
        platform: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        profile: opts.profile.clone(),
        extract_iters: opts.extract_iters,
        uptime,
        categories,
    };
    let json = serde_json::to_string_pretty(&report).map_err(|e| format!("serialize: {e}"))?;
    std::fs::write(opts.out_dir.join("real-workloads.json"), json)
        .map_err(|e| format!("write json: {e}"))?;
    let md = render_report_markdown(&report);
    std::fs::write(opts.out_dir.join("real-workloads.md"), md)
        .map_err(|e| format!("write md: {e}"))?;
    Ok(report)
}

fn run_category(
    category: &str,
    specs: &[VersionSpec],
    opts: &Options,
    base_cfg: &WriteConfig,
    do_layers: bool,
) -> Result<CategoryResult, String> {
    let work = opts.work_dir.join(category);
    if work.exists() {
        std::fs::remove_dir_all(&work).map_err(|e| format!("clean {}: {e}", work.display()))?;
    }
    std::fs::create_dir_all(&work).map_err(|e| format!("mkdir {}: {e}", work.display()))?;

    let mut rows: Vec<VersionResult> = Vec::with_capacity(specs.len());
    let mut digests: Vec<String> = Vec::with_capacity(specs.len());
    let mut entries_prev: Option<BTreeMap<String, (u64, [u8; 32])>> = None;
    let mut diff_archives: Vec<Option<PathBuf>> = Vec::with_capacity(specs.len());
    let mut deletions: Vec<Vec<String>> = Vec::with_capacity(specs.len());

    // --- Per-version: logical bytes, digest, standalone image, tar+zstd ---
    for (i, spec) in specs.iter().enumerate() {
        let root = opts.data_dir.join(&spec.dir);
        if !root.is_dir() {
            return Err(format!("version dir missing: {}", root.display()));
        }
        let entries = tree_entries(&root)?;
        let logical_bytes: u64 = entries.values().map(|(sz, _)| *sz).sum();
        let digest = entries_digest(&entries);
        let content_digest = regular_content_multiset_digest(&root)?;
        let files = entries.len() as u64;

        // Standalone image (`limni limn` equivalent) — kept on disk so the
        // verify step can run `limni verify --deep` on it.
        let t0 = Instant::now();
        let artifact = write_directory_with_config(&root, base_cfg)
            .map_err(|e| format!("{category} v{i}: standalone write: {e}"))?;
        let single_create_secs = t0.elapsed().as_secs_f64();
        let single_manifest_bytes = artifact.bytes.len() as u64;
        let single_image_bytes = artifact_total_bytes(&artifact);
        let single_path = work.join(format!("standalone-v{i}.lim"));
        write_artifact_files(&artifact, &single_path)?;

        // tar+zstd-19 full snapshot.
        let tar_out = work.join(format!("snapshot-v{i}.tar.zst"));
        let tar_create = tar_zstd_create(&root, &tar_out)?;
        let tar_zstd_bytes = file_len(&tar_out)?;
        let tar_extract =
            timed_tar_extract(&tar_out, &work.join("restore-tar"), opts.extract_iters)?;
        // bsdtar on macOS normalizes non-ASCII names to NFD when writing the
        // archive, so the tar-baseline round-trip check compares the content
        // multiset (sizes + hashes), independent of path spelling. The
        // LimniFS paths below are checked path-for-path.
        let tar_extract_ok = regular_content_multiset_digest(&work.join("restore-tar"))
            .map(|d| d == content_digest)
            .unwrap_or(false);

        // Diff vs previous version: changed/added paths + deletions.
        let (diff_file_bytes, diff_tar_bytes, diff_create_secs, diff_archive, deleted) =
            if let Some(prev) = &entries_prev {
                let mut changed: Vec<String> = Vec::new();
                for (path, cur) in &entries {
                    match prev.get(path) {
                        Some(p) if p == cur => {}
                        _ => changed.push(path.clone()),
                    }
                }
                let mut deleted: Vec<String> = prev
                    .keys()
                    .filter(|p| !entries.contains_key(*p))
                    .cloned()
                    .collect();
                deleted.sort();
                let diff_file_bytes: u64 = changed.iter().map(|p| entries[p].0).sum();
                if let Some(p) = changed.iter().find(|p| p.contains('\n')) {
                    return Err(format!("unsupported newline in path: {p:?}"));
                }
                let list = work.join(format!("diff-v{i}.list"));
                std::fs::write(&list, changed.join("\n"))
                    .map_err(|e| format!("write diff list: {e}"))?;
                let archive = work.join(format!("diff-v{i}.tar.zst"));
                let create_secs = if changed.is_empty() {
                    0.0
                } else {
                    tar_zstd_create_from_list(&root, &list, &archive)?
                };
                let bytes = if changed.is_empty() {
                    0
                } else {
                    file_len(&archive)?
                };
                (
                    Some(diff_file_bytes),
                    Some(bytes),
                    Some(create_secs),
                    if changed.is_empty() {
                        None
                    } else {
                        Some(archive)
                    },
                    deleted,
                )
            } else {
                (None, None, None, None, Vec::new())
            };
        diff_archives.push(diff_archive);
        deletions.push(deleted);

        let (layered_secs, layered_ok) = if i > 0 {
            let full0 = work.join("snapshot-v0.tar.zst");
            let mut secs = Vec::with_capacity(opts.extract_iters);
            let dest = work.join("restore-layer");
            for _ in 0..opts.extract_iters {
                if dest.exists() {
                    std::fs::remove_dir_all(&dest).map_err(|e| format!("rm dest: {e}"))?;
                }
                let start = Instant::now();
                tar_zstd_extract(&full0, &dest)?;
                for j in 1..=i {
                    if let Some(archive) = &diff_archives[j] {
                        tar_zstd_extract(archive, &dest)?;
                    }
                    for del in &deletions[j] {
                        let target = dest.join(del);
                        let _ = std::fs::remove_file(&target);
                    }
                }
                secs.push(start.elapsed().as_secs_f64());
            }
            let ok = regular_content_multiset_digest(&dest)
                .map(|d| d == content_digest)
                .unwrap_or(false);
            (Some(median(&secs)), Some(ok))
        } else {
            (None, None)
        };

        // OCI published layer blobs (as served by the registry).
        let (oci_blob, oci_update) = if spec.layers.is_empty() {
            (None, None)
        } else {
            let total: u64 = spec.layers.iter().map(|l| l.size).sum();
            let update = if i == 0 {
                total
            } else {
                let prev_set: HashSet<&str> = specs[i - 1]
                    .layers
                    .iter()
                    .map(|l| l.digest.as_str())
                    .collect();
                spec.layers
                    .iter()
                    .filter(|l| !prev_set.contains(l.digest.as_str()))
                    .map(|l| l.size)
                    .sum()
            };
            (Some(total), Some(update))
        };

        rows.push(VersionResult {
            label: spec.label.clone(),
            logical_bytes,
            files,
            tree_digest: digest.clone(),
            plain_new_bytes: 0,
            plain_unique_cumulative: 0,
            single_image_bytes,
            single_manifest_bytes,
            single_create_secs,
            vault_new_bytes: 0,
            vault_manifest_bytes: 0,
            vault_cumulative_bytes: 0,
            vault_new_drops: 0,
            vault_new_slabs: 0,
            vault_commit_secs: 0.0,
            vault_extract_secs: 0.0,
            vault_extract_ok: false,
            layer_bytes: None,
            layer_manifest_bytes: None,
            layer_new_slabs: None,
            layer_create_secs: None,
            layer_extract_secs: None,
            layer_extract_ok: None,
            tar_zstd_bytes,
            tar_zstd_create_secs: tar_create.as_secs_f64(),
            tar_zstd_extract_secs: tar_extract,
            tar_zstd_extract_ok: tar_extract_ok,
            diff_file_bytes,
            diff_tar_zstd_bytes: diff_tar_bytes,
            diff_create_secs,
            layered_tar_extract_secs: layered_secs,
            layered_tar_extract_ok: layered_ok,
            oci_layer_blob_bytes: oci_blob,
            oci_layer_update_bytes: oci_update,
        });
        digests.push(digest);
        entries_prev = Some(entries);
    }

    // --- Flat-vault snapshots across all versions (successive versions) ---
    let vault_dir = work.join("vault");
    let mut vault = VaultStore::open(&vault_dir).map_err(|e| format!("open vault: {e}"))?;
    let mut vault_cfg = base_cfg.clone();
    vault_cfg.carry_forward = true;
    let mut prev_thin: Option<Vec<u8>> = None;
    let mut thin_manifests: Vec<Vec<u8>> = Vec::with_capacity(specs.len());
    let mut cumulative_manifests = 0u64;
    // (new_bytes, manifest_bytes, cumulative_total, new_drops, new_slabs, commit_secs)
    let mut vault_rows: Vec<(u64, u64, u64, u64, u64, f64)> = Vec::new();
    for (i, spec) in specs.iter().enumerate() {
        let root = opts.data_dir.join(&spec.dir);
        let before = dir_file_bytes(&vault_dir)?;
        let t0 = Instant::now();
        let snap = commit_vault_snapshot(&mut vault, &root, prev_thin.as_deref(), &vault_cfg)
            .map_err(|e| format!("{category} v{i}: vault commit: {e}"))?;
        let commit_secs = t0.elapsed().as_secs_f64();
        let after = dir_file_bytes(&vault_dir)?;
        let manifest_bytes = snap.thin_manifest.len() as u64;
        let new_bytes = after.saturating_sub(before).saturating_add(manifest_bytes);
        cumulative_manifests += manifest_bytes;
        let cumulative = after.saturating_add(cumulative_manifests);
        vault_rows.push((
            new_bytes,
            manifest_bytes,
            cumulative,
            snap.new_drops as u64,
            snap.new_slabs as u64,
            commit_secs,
        ));
        thin_manifests.push(snap.thin_manifest);
        prev_thin = thin_manifests.last().cloned();
    }
    let index_bytes = vault.index.serialize();
    let vault_index = VaultIndex::deserialize(&index_bytes)
        .map_err(|e| format!("vault index round-trip: {e}"))?;
    let index_arc = Arc::new(vault_index);
    let vault_dir_final = dir_file_bytes(&vault_dir)?;

    // Distinct plaintext accounting (dedupe proper, compression-independent):
    // every drop id / inline content appears once in the unique set across
    // all snapshots.
    {
        let anchor = vault_dir.join(VAULT_INDEX_FILE);
        let mut seen: std::collections::HashMap<[u8; 32], u64> = std::collections::HashMap::new();
        for (i, thin) in thin_manifests.iter().enumerate() {
            let parsed = parse_manifest(thin, &anchor)?;
            let map = content_map(&parsed.blob);
            let mut new_bytes = 0u64;
            for (key, len) in map {
                if !seen.contains_key(&key) {
                    seen.insert(key, len);
                    new_bytes += len;
                }
            }
            let cumulative: u64 = seen.values().sum();
            rows[i].plain_new_bytes = new_bytes;
            rows[i].plain_unique_cumulative = cumulative;
        }
    }

    for (i, spec) in specs.iter().enumerate() {
        let (new_bytes, manifest_bytes, cumulative, new_drops, new_slabs, commit_secs) =
            vault_rows[i];
        let anchor = vault_dir.join(VAULT_INDEX_FILE);
        let mut secs = Vec::with_capacity(opts.extract_iters);
        let dest = work.join(format!("restore-vault-v{i}"));
        for _ in 0..opts.extract_iters {
            if dest.exists() {
                std::fs::remove_dir_all(&dest).map_err(|e| format!("rm dest: {e}"))?;
            }
            std::fs::create_dir_all(&dest).map_err(|e| format!("mkdir dest: {e}"))?;
            let start = Instant::now();
            let parsed = parse_manifest(&thin_manifests[i], &anchor)?;
            // Dictionary-aware vault read (#536): resolve the snapshot's
            // dictionary section (v2 entries name dictionary drops in the
            // vault slabs) before reading any dict-aided drop.
            let source = VaultSlabSource::for_manifest(
                Arc::clone(&index_arc),
                &vault_dir,
                &thin_manifests[i],
            )
            .map_err(|e| format!("vault dictionaries: {e}"))?;
            extract_blob(
                &parsed.blob,
                parsed.root,
                Some(&source as &dyn SlabSource),
                &dest,
            )?;
            secs.push(start.elapsed().as_secs_f64());
        }
        let ok = tree_digest(&dest)?
            .map(|(_, _, d)| d == digests[i])
            .unwrap_or(false);
        let row = &mut rows[i];
        row.vault_new_bytes = new_bytes;
        row.vault_manifest_bytes = manifest_bytes;
        row.vault_cumulative_bytes = cumulative;
        row.vault_new_drops = new_drops;
        row.vault_new_slabs = new_slabs;
        row.vault_commit_secs = commit_secs;
        row.vault_extract_secs = median(&secs);
        row.vault_extract_ok = ok;
    }
    drop(vault);

    // --- OCI layer path: `write_layer` over the v0 base image ---
    if do_layers && !specs.is_empty() {
        let base_path = work.join("standalone-v0.lim");
        for i in 1..specs.len() {
            let root = opts.data_dir.join(&specs[i].dir);
            let t0 = Instant::now();
            let artifact = write_layer(&base_path, &root, base_cfg)
                .map_err(|e| format!("{category} v{i}: write_layer: {e}"))?;
            let create_secs = t0.elapsed().as_secs_f64();
            let layer_path = work.join(format!("layer-v{i}.lim"));
            write_artifact_files(&artifact, &layer_path)?;
            let layer_bytes = artifact_total_bytes(&artifact);
            let layer_manifest_bytes = artifact.bytes.len() as u64;
            let layer_new_slabs = artifact.slabs.len() as u64;

            let mut secs = Vec::with_capacity(opts.extract_iters);
            let dest = work.join(format!("restore-layer-v{i}"));
            for _ in 0..opts.extract_iters {
                if dest.exists() {
                    std::fs::remove_dir_all(&dest).map_err(|e| format!("rm dest: {e}"))?;
                }
                std::fs::create_dir_all(&dest).map_err(|e| format!("mkdir dest: {e}"))?;
                let start = Instant::now();
                let layer_bytes_file =
                    std::fs::read(&layer_path).map_err(|e| format!("read layer: {e}"))?;
                let layer_manifest = parse_manifest(&layer_bytes_file, &layer_path)?;
                let base_bytes_file =
                    std::fs::read(&base_path).map_err(|e| format!("read base: {e}"))?;
                let base_manifest = parse_manifest(&base_bytes_file, &base_path)?;
                let layer_store = load_slab_store(&layer_path, &layer_manifest)?;
                let base_store = load_slab_store(&base_path, &base_manifest)?;
                let chain = ChainedSlabSource::new(vec![
                    &layer_store as &dyn SlabSource,
                    &base_store as &dyn SlabSource,
                ]);
                extract_blob(
                    &layer_manifest.blob,
                    layer_manifest.root,
                    Some(&chain as &dyn SlabSource),
                    &dest,
                )?;
                secs.push(start.elapsed().as_secs_f64());
            }
            let ok = tree_digest(&dest)?
                .map(|(_, _, d)| d == digests[i])
                .unwrap_or(false);
            let row = &mut rows[i];
            row.layer_bytes = Some(layer_bytes);
            row.layer_manifest_bytes = Some(layer_manifest_bytes);
            row.layer_new_slabs = Some(layer_new_slabs);
            row.layer_create_secs = Some(create_secs);
            row.layer_extract_secs = Some(median(&secs));
            row.layer_extract_ok = Some(ok);
        }
    }

    // --- Vault byte breakdown ---
    let (vault_slab_bytes, vault_metadata_bytes, vault_index_bytes) = vault_breakdown(&vault_dir)?;
    let vault_thin_manifests_bytes = cumulative_manifests;
    let vault_total_bytes = vault_dir_final.saturating_add(cumulative_manifests);
    let total_logical_bytes: u64 = rows.iter().map(|r| r.logical_bytes).sum();
    let total_unique_plaintext_bytes: u64 = rows.last().map_or(0, |r| r.plain_unique_cumulative);
    let plaintext_dedupe_share = if total_logical_bytes > 0 {
        1.0 - (total_unique_plaintext_bytes as f64 / total_logical_bytes as f64)
    } else {
        0.0
    };
    let vault_dedupe_share = if total_logical_bytes > 0 {
        1.0 - (vault_total_bytes as f64 / total_logical_bytes as f64)
    } else {
        0.0
    };
    let single_image_total_bytes: u64 = rows.iter().map(|r| r.single_image_bytes).sum();
    let tar_zstd_total_bytes: u64 = rows.iter().map(|r| r.tar_zstd_bytes).sum();
    let oci_layer_blob_total_bytes = if rows.iter().any(|r| r.oci_layer_blob_bytes.is_some()) {
        Some(
            rows.iter()
                .map(|r| r.oci_layer_blob_bytes.unwrap_or(0))
                .sum(),
        )
    } else {
        None
    };

    let mut notes = Vec::new();
    notes.push("vault snapshots: commit_vault_snapshot with carry_forward=true; thin manifest + vault slabs/sidecars/wal counted".into());
    notes.push("tar+zstd baseline: bsdtar + zstd -3 -T0; diff layers = changed/added paths vs previous version".into());
    notes.push("tar round-trip verified over regular-file contents (bsdtar on macOS NFD-normalizes non-ASCII names and symlink targets); LimniFS extracts verified path-for-path plus content".into());
    if do_layers {
        notes.push(
            "layers: write_layer(base=standalone-v0.lim, root=version_i); extract over v0 base"
                .into(),
        );
    }

    Ok(CategoryResult {
        category: category.to_string(),
        profile: opts.profile.clone(),
        extract_iters: opts.extract_iters,
        versions: rows,
        total_logical_bytes,
        total_unique_plaintext_bytes,
        plaintext_dedupe_share,
        single_image_total_bytes,
        tar_zstd_total_bytes,
        vault_slab_bytes,
        vault_metadata_bytes,
        vault_index_bytes,
        vault_thin_manifests_bytes,
        vault_total_bytes,
        vault_dedupe_share,
        oci_layer_blob_total_bytes,
        notes,
    })
}

// --- manifest parsing / extraction ---

struct ParsedManifest {
    blob: MetadataBlob,
    root: u64,
    slab_index: SlabIndex,
    dict_section: Option<limnifs_core::dictionary_section::ParsedDictionarySection>,
}

fn parse_manifest(manifest_bytes: &[u8], anchor: &Path) -> Result<ParsedManifest, String> {
    let mut cursor = ManifestCursor::new(manifest_bytes);
    parse_manifest_header(&mut cursor).map_err(|e| format!("header: {e}"))?;
    let flags = parse_feature_flags_section(&mut cursor).map_err(|e| format!("flags: {e}"))?;
    let mut meta_ref =
        parse_metadata_reference(&mut cursor).map_err(|e| format!("metadata ref: {e}"))?;
    let blob_bytes: Vec<u8> = match meta_ref.inline_metadata.take() {
        Some(inline) => inline,
        None => limnifs_core::read_external_metadata(&meta_ref, anchor)
            .map_err(|e| format!("external metadata: {e}"))?,
    };
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes))
        .map_err(|e| format!("metadata blob: {e}"))?;
    let slab_index = parse_slab_index(&mut cursor).map_err(|e| format!("slab index: {e}"))?;
    if flags.is_required(0x0001) || flags.get(0x0001).is_some() {
        let _ = parse_ec_params(&mut cursor);
    }
    if flags.is_required(0x0002) || flags.get(0x0002).is_some() {
        let _ = parse_dms_policy(&mut cursor);
    }
    let _ = parse_history(&mut cursor);
    // Dictionary section (v1 inline or v2 content-addressed drop ids):
    // found through the shared trailer walk so both layouts and both
    // versions are picked up (#536).
    let dict_section =
        limnifs_core::verify::dictionary_section_from_manifest(manifest_bytes).unwrap_or(None);
    let root = blob
        .root_inode_number()
        .ok_or_else(|| "metadata blob: no root inode".to_string())?;
    Ok(ParsedManifest {
        blob,
        root,
        slab_index,
        dict_section,
    })
}

fn load_slab_store(image: &Path, parsed: &ParsedManifest) -> Result<SlabStore, String> {
    let mut store = SlabStore::load_mmap(image, &parsed.slab_index)
        .map_err(|e| format!("load slabs for {}: {e}", image.display()))?;
    if let Some(section) = &parsed.dict_section {
        // v1 installs inline bytes; v2 resolves its dictionary drops
        // through the loaded store, verifying their DropIds (#536).
        limnifs_core::dictionary_section::install_dictionaries(&mut store, section)
            .map_err(|e| format!("install dictionaries for {}: {e}", image.display()))?;
    }
    Ok(store)
}

/// Distinct content identities in a metadata blob: DropId → plaintext len
/// for slice-backed data, hashed inline content for inline files.
fn content_map(blob: &MetadataBlob) -> BTreeMap<[u8; 32], u64> {
    let mut map = BTreeMap::new();
    for inode in &blob.inodes {
        match &inode.content_handle {
            limnifs_core::ContentHandle::SliceMap(slices) => {
                for s in slices {
                    map.insert(*s.drop_id.as_bytes(), u64::from(s.drop_byte_len));
                }
            }
            limnifs_core::ContentHandle::InlineData(data) => {
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"InlineData");
                hasher.update(data);
                map.insert(*hasher.finalize().as_bytes(), data.len() as u64);
            }
            _ => {}
        }
    }
    map
}

/// Extract a parsed metadata tree to `dest`, decoding files in parallel.
/// Returns total regular-file bytes written.
fn extract_blob(
    blob: &MetadataBlob,
    root: u64,
    source: Option<&dyn SlabSource>,
    dest: &Path,
) -> Result<u64, String> {
    let mut sink = ParallelExtractSink::new(dest);
    walk_live_tree(blob, root, &mut sink).map_err(|e| format!("walk live tree: {e}"))?;
    use rayon::prelude::*;
    let tasks = &sink.tasks;
    let total: u64 = tasks
        .par_iter()
        .map(|(path, inode)| -> Result<u64, String> {
            let data = file_plaintext(inode, source)
                .map_err(|e| format!("decode {}: {e}", path.display()))?;
            std::fs::write(path, &data).map_err(|e| format!("write {}: {e}", path.display()))?;
            Ok(data.len() as u64)
        })
        .try_reduce(|| 0u64, |a, b| Ok(a + b))?;
    for (new, target) in &sink.links {
        if std::fs::hard_link(target, new).is_err() {
            std::fs::copy(target, new)
                .map_err(|e| format!("hardlink copy {}: {e}", new.display()))?;
        }
    }
    Ok(total)
}

// --- artifact accounting / writing ---

fn artifact_total_bytes(a: &WriteArtifact) -> u64 {
    let mut total = a.bytes.len() as u64;
    for slab in &a.slabs {
        total += slab.bytes.len() as u64;
    }
    if let Some(sidecar) = &a.metadata_sidecar {
        total += sidecar.bytes.len() as u64;
    }
    for parity in &a.ec_parity {
        total += parity.bytes.len() as u64;
    }
    total
}

fn sidecar_name(locator: &str) -> &str {
    locator.rsplit(['/', ':']).next().unwrap_or(locator)
}

fn write_artifact_files(a: &WriteArtifact, image_path: &Path) -> Result<(), String> {
    let dir = image_path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    std::fs::write(image_path, &a.bytes).map_err(|e| format!("write image: {e}"))?;
    for slab in &a.slabs {
        let p = dir.join(sidecar_name(&slab.locator));
        std::fs::write(&p, &slab.bytes).map_err(|e| format!("write slab {}: {e}", p.display()))?;
    }
    if let Some(sidecar) = &a.metadata_sidecar {
        let p = dir.join(sidecar_name(&sidecar.locator));
        std::fs::write(&p, &sidecar.bytes)
            .map_err(|e| format!("write metadata sidecar {}: {e}", p.display()))?;
    }
    for parity in &a.ec_parity {
        let p = dir.join(sidecar_name(&parity.locator));
        std::fs::write(&p, &parity.bytes).map_err(|e| format!("write ec parity: {e}"))?;
    }
    Ok(())
}

// --- tree digests / diffs ---

fn blake3_hex(bytes: &[u8]) -> [u8; 32] {
    *blake3::hash(bytes).as_bytes()
}

/// Relative-path → (size, content hash) map for regular files and symlinks.
fn tree_entries(root: &Path) -> Result<BTreeMap<String, (u64, [u8; 32])>, String> {
    fn walk(
        root: &Path,
        dir: &Path,
        out: &mut BTreeMap<String, (u64, [u8; 32])>,
    ) -> Result<(), String> {
        let rd = std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in rd {
            let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("stat: {e}"))?;
            if meta.is_dir() {
                walk(root, &path, out)?;
            } else if meta.file_type().is_symlink() {
                let target = std::fs::read_link(&path).map_err(|e| format!("read_link: {e}"))?;
                let bytes = target.to_string_lossy().into_owned().into_bytes();
                let rel = rel_path(root, &path);
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"L");
                hasher.update(&bytes);
                out.insert(rel, (bytes.len() as u64, *hasher.finalize().as_bytes()));
            } else if meta.is_file() {
                let content =
                    std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                let rel = rel_path(root, &path);
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"F");
                hasher.update(&content);
                out.insert(rel, (content.len() as u64, *hasher.finalize().as_bytes()));
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}

fn rel_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn entries_digest(entries: &BTreeMap<String, (u64, [u8; 32])>) -> String {
    let mut hasher = blake3::Hasher::new();
    for (path, (size, hash)) in entries {
        hasher.update(path.as_bytes());
        hasher.update(b"\0");
        hasher.update(&size.to_le_bytes());
        hasher.update(hash);
    }
    hex32(&hasher.finalize())
}

/// Path-spelling-insensitive content identity for regular files: hash of
/// the sorted multiset of (size, content hash) pairs. Used to verify the
/// tar baseline round-trip (bsdtar on macOS NFD-normalizes non-ASCII names
/// and symlink targets; LimniFS extracts are checked path-for-path).
fn regular_content_multiset_digest(root: &Path) -> Result<String, String> {
    fn walk(dir: &Path, out: &mut Vec<(u64, [u8; 32])>) -> Result<(), String> {
        let rd = std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
        for entry in rd {
            let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path).map_err(|e| format!("stat: {e}"))?;
            if meta.is_dir() {
                walk(&path, out)?;
            } else if meta.is_file() {
                let content =
                    std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"F");
                hasher.update(&content);
                out.push((content.len() as u64, *hasher.finalize().as_bytes()));
            }
        }
        Ok(())
    }
    let mut vals = Vec::new();
    if !root.is_dir() {
        return Ok("missing".into());
    }
    walk(root, &mut vals)?;
    vals.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    for (size, hash) in vals {
        hasher.update(&size.to_le_bytes());
        hasher.update(&hash);
    }
    Ok(hex32(&hasher.finalize()))
}

fn tree_digest(root: &Path) -> Result<Option<(u64, u64, String)>, String> {
    if !root.is_dir() {
        return Ok(None);
    }
    let entries = tree_entries(root)?;
    let bytes: u64 = entries.values().map(|(s, _)| *s).sum();
    Ok(Some((
        entries.len() as u64,
        bytes,
        entries_digest(&entries),
    )))
}

fn hex32(h: &blake3::Hash) -> String {
    let mut s = String::with_capacity(64);
    for b in h.as_bytes() {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

// --- tar+zstd baseline helpers ---

fn tar_zstd_create(src: &Path, out: &Path) -> Result<Duration, String> {
    let start = Instant::now();
    let output = Command::new("tar")
        .arg("-cf")
        .arg(out)
        .arg(format!("--use-compress-program={TAR_ZSTD_PROGRAM}"))
        .arg("-C")
        .arg(src)
        .arg(".")
        .output()
        .map_err(|e| format!("spawn tar: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "tar create failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(start.elapsed())
}

fn tar_zstd_create_from_list(src: &Path, list: &Path, out: &Path) -> Result<f64, String> {
    let start = Instant::now();
    let lister = list
        .to_str()
        .ok_or_else(|| "non-utf8 list path".to_string())?;
    let status = Command::new("tar")
        .arg("-cf")
        .arg(out)
        .arg(format!("--use-compress-program={TAR_ZSTD_PROGRAM}"))
        .arg("-C")
        .arg(src)
        .arg("-T")
        .arg(lister)
        .output()
        .map_err(|e| format!("spawn tar: {e}"))?;
    if !status.status.success() {
        return Err(format!(
            "tar diff create failed: {}",
            String::from_utf8_lossy(&status.stderr)
        ));
    }
    Ok(start.elapsed().as_secs_f64())
}

fn tar_zstd_extract(archive: &Path, dest: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dest).map_err(|e| format!("mkdir extract dest: {e}"))?;
    let output = Command::new("tar")
        .arg("-xf")
        .arg(archive)
        .arg(format!("--use-compress-program={TAR_ZSTD_DECOMPRESS}"))
        .arg("-C")
        .arg(dest)
        .output()
        .map_err(|e| format!("spawn tar: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "tar extract failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn timed_tar_extract(archive: &Path, dest: &Path, iters: usize) -> Result<f64, String> {
    let mut secs = Vec::with_capacity(iters.max(1));
    for _ in 0..iters.max(1) {
        if dest.exists() {
            std::fs::remove_dir_all(dest).map_err(|e| format!("rm dest: {e}"))?;
        }
        let start = Instant::now();
        tar_zstd_extract(archive, dest)?;
        secs.push(start.elapsed().as_secs_f64());
    }
    Ok(median(&secs))
}

// --- small helpers ---

fn file_len(path: &Path) -> Result<u64, String> {
    std::fs::metadata(path)
        .map(|m| m.len())
        .map_err(|e| format!("stat {}: {e}", path.display()))
}

fn dir_file_bytes(dir: &Path) -> Result<u64, String> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut total = 0u64;
    let rd = std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let meta = entry
            .metadata()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        if meta.is_file() {
            total += meta.len();
        }
    }
    Ok(total)
}

fn vault_breakdown(dir: &Path) -> Result<(u64, u64, u64), String> {
    let mut slabs = 0u64;
    let mut metadata = 0u64;
    let mut index = 0u64;
    let rd = std::fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("dir entry: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = entry
            .metadata()
            .map_err(|e| format!("stat {}: {e}", entry.path().display()))?;
        if !meta.is_file() {
            continue;
        }
        if name.starts_with("slab-") {
            slabs += meta.len();
        } else if name.starts_with("metadata-") {
            metadata += meta.len();
        } else {
            index += meta.len();
        }
    }
    Ok((slabs, metadata, index))
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[mid]
    }
}

// --- markdown rendering ---

const MIB: f64 = 1_048_576.0;

fn mib(bytes: u64) -> String {
    format!("{:.2}", bytes as f64 / MIB)
}

fn pct(num: u64, den: u64) -> String {
    if den == 0 {
        "—".into()
    } else {
        format!("{:.2}%", num as f64 / den as f64 * 100.0)
    }
}

fn render_category_markdown(cat: &CategoryResult) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "\n## {}\n\n",
        match cat.category.as_str() {
            "oci" => "OCI image layers",
            "packages" => "Package mirror",
            "models" => "ML model distribution",
            other => other,
        }
    ));
    out.push_str(&format!(
        "Input {} MiB over {} versions; profile `{}`; extract median of {} runs.\n\n",
        mib(cat.total_logical_bytes),
        cat.versions.len(),
        cat.profile,
        cat.extract_iters
    ));
    out.push_str("| Version | Input MiB | Standalone image MiB | Vault new MiB | Vault cum MiB | Vault extract s | Tar+zstd MiB | Tar extract s |\n");
    out.push_str("|---|---:|---:|---:|---:|---:|---:|---:|\n");
    for v in &cat.versions {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {:.2} | {} | {:.2} |\n",
            v.label,
            mib(v.logical_bytes),
            mib(v.single_image_bytes),
            mib(v.vault_new_bytes),
            mib(v.vault_cumulative_bytes),
            v.vault_extract_secs,
            mib(v.tar_zstd_bytes),
            v.tar_zstd_extract_secs,
        ));
    }
    out.push_str(&format!(
        "\nTotals: logical {} MiB, unique plaintext {} MiB (dedupe share {:.2}%), standalone images {} MiB, tar+zstd {} MiB, vault total {} MiB ({:.2}% of logical).\n",
        mib(cat.total_logical_bytes),
        mib(cat.total_unique_plaintext_bytes),
        cat.plaintext_dedupe_share * 100.0,
        mib(cat.single_image_total_bytes),
        mib(cat.tar_zstd_total_bytes),
        mib(cat.vault_total_bytes),
        (1.0 - cat.vault_dedupe_share) * 100.0
    ));
    out
}

fn render_report_markdown(report: &Report) -> String {
    let mut out = String::new();
    out.push_str("# Real-workload benchmark results (generated)\n");
    out.push_str(&format!(
        "\nStarted unix {} · {} {} · profile `{}` · extract median of {} runs\n\nHost load: {}\n",
        report.started_unix,
        report.platform,
        report.arch,
        report.profile,
        report.extract_iters,
        report.uptime
    ));
    for cat in &report.categories {
        out.push_str(&render_category_markdown(cat));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "limnifs-realworkloads-{name}-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("mkdir");
        p
    }

    fn pseudo(seed: u32, len: usize) -> Vec<u8> {
        let mut x = seed;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            out.push((x >> 24) as u8);
        }
        out
    }

    fn which(tool: &str) -> bool {
        std::env::var_os("PATH")
            .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(tool).is_file()))
    }

    #[test]
    fn tree_digest_and_diff_detect_change_and_delete() {
        let work = tmpdir("diff");
        let a = work.join("a");
        let b = work.join("b");
        std::fs::create_dir_all(a.join("sub")).unwrap();
        std::fs::create_dir_all(b.join("sub")).unwrap();
        std::fs::write(a.join("keep.txt"), b"same").unwrap();
        std::fs::write(b.join("keep.txt"), b"same").unwrap();
        std::fs::write(a.join("sub/x.txt"), b"old").unwrap();
        std::fs::write(b.join("sub/x.txt"), b"new").unwrap();
        std::fs::write(a.join("gone.txt"), b"bye").unwrap();
        std::fs::write(b.join("added.txt"), b"hi").unwrap();

        let ea = tree_entries(&a).unwrap();
        let eb = tree_entries(&b).unwrap();
        assert_eq!(ea.get("keep.txt"), eb.get("keep.txt"));
        assert_ne!(ea.get("sub/x.txt"), eb.get("sub/x.txt"));
        assert!(ea.contains_key("gone.txt") && !eb.contains_key("gone.txt"));
        assert!(!ea.contains_key("added.txt") && eb.contains_key("added.txt"));
        assert_ne!(entries_digest(&ea), entries_digest(&eb));
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn vault_and_layer_round_trip_tiny_versions() {
        let work = tmpdir("e2e");
        let data = work.join("data");
        let v0 = data.join("v0");
        let v1 = data.join("v1");
        std::fs::create_dir_all(v0.join("sub")).unwrap();
        std::fs::create_dir_all(v1.join("sub")).unwrap();
        let shared = pseudo(7, 200_000);
        let changed0 = pseudo(11, 150_000);
        let changed1 = pseudo(13, 150_000);
        std::fs::write(v0.join("shared.bin"), &shared).unwrap();
        std::fs::write(v1.join("shared.bin"), &shared).unwrap();
        std::fs::write(v0.join("sub/changed.bin"), &changed0).unwrap();
        std::fs::write(v1.join("sub/changed.bin"), &changed1).unwrap();
        std::fs::write(v1.join("new.txt"), b"new in v1").unwrap();

        let cfg = limnifs_write::profile::select("balanced").unwrap();
        let d0 = tree_digest(&v0).unwrap().unwrap().2;

        // Vault: commit v0 then v1, extract both.
        let vault_dir = work.join("vault");
        let mut vault = VaultStore::open(&vault_dir).unwrap();
        let mut vcfg = cfg.clone();
        vcfg.carry_forward = true;
        let s0 = commit_vault_snapshot(&mut vault, &v0, None, &vcfg).unwrap();
        let s1 = commit_vault_snapshot(&mut vault, &v1, Some(&s0.thin_manifest), &vcfg).unwrap();
        assert!(s0.new_drops >= 1);
        assert!(s1.new_drops >= 1, "changed file must add drops");
        let index = Arc::new(VaultIndex::deserialize(&vault.index.serialize()).unwrap());
        let anchor = vault_dir.join(VAULT_INDEX_FILE);
        for (thin, source_root, digest) in [
            (&s0.thin_manifest, &v0, &d0),
            (
                &s1.thin_manifest,
                &v1,
                &tree_digest(&v1).unwrap().unwrap().2,
            ),
        ] {
            let parsed = parse_manifest(thin, &anchor).unwrap();
            let source =
                VaultSlabSource::for_manifest(Arc::clone(&index), &vault_dir, thin).unwrap();
            let dest = work.join(format!("extract-{}", parsed.root));
            extract_blob(
                &parsed.blob,
                parsed.root,
                Some(&source as &dyn SlabSource),
                &dest,
            )
            .unwrap();
            assert_eq!(
                &tree_digest(&dest).unwrap().unwrap().2,
                digest,
                "vault extract mismatch"
            );
            assert_eq!(
                tree_entries(&dest).unwrap(),
                tree_entries(source_root).unwrap()
            );
        }
        drop(vault);

        // Layer over v0.
        let base_path = work.join("images/base.lim");
        let base_artifact = write_directory_with_config(&v0, &cfg).unwrap();
        write_artifact_files(&base_artifact, &base_path).unwrap();
        let layer_artifact = write_layer(&base_path, &v1, &cfg).unwrap();
        let layer_path = work.join("images/layer.lim");
        write_artifact_files(&layer_artifact, &layer_path).unwrap();
        assert!(artifact_total_bytes(&layer_artifact) < artifact_total_bytes(&base_artifact));

        let layer_bytes = std::fs::read(&layer_path).unwrap();
        let layer_manifest = parse_manifest(&layer_bytes, &layer_path).unwrap();
        let base_bytes = std::fs::read(&base_path).unwrap();
        let base_manifest = parse_manifest(&base_bytes, &base_path).unwrap();
        let layer_store = load_slab_store(&layer_path, &layer_manifest).unwrap();
        let base_store = load_slab_store(&base_path, &base_manifest).unwrap();
        let chain = ChainedSlabSource::new(vec![
            &layer_store as &dyn SlabSource,
            &base_store as &dyn SlabSource,
        ]);
        let dest = work.join("extract-layer");
        extract_blob(
            &layer_manifest.blob,
            layer_manifest.root,
            Some(&chain as &dyn SlabSource),
            &dest,
        )
        .unwrap();
        assert_eq!(tree_entries(&dest).unwrap(), tree_entries(&v1).unwrap());
        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn tar_zstd_round_trip_matches_source() {
        if !which("tar") || !which("zstd") {
            return;
        }
        let work = tmpdir("tar");
        let src = work.join("src");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"hello world\n").unwrap();
        std::fs::write(src.join("sub/b.bin"), pseudo(99, 20_000)).unwrap();
        let archive = work.join("snap.tar.zst");
        tar_zstd_create(&src, &archive).unwrap();
        assert!(file_len(&archive).unwrap() > 0);
        let dest = work.join("dest");
        tar_zstd_extract(&archive, &dest).unwrap();
        assert_eq!(
            entries_digest(&tree_entries(&src).unwrap()),
            entries_digest(&tree_entries(&dest).unwrap())
        );
        let _ = std::fs::remove_dir_all(&work);
    }
}
