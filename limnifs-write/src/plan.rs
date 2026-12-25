//! Dry-run planning: walk + chunk + classify without writing anything.
//!
//! [`plan_directory`] runs the same survey/fold tree walk as
//! [`crate::write_directory_with_config`], then predicts the drops the
//! writer would emit — `FastCDC` chunking, BLAKE3 drop ids, in-tree
//! dedup — and the per-class codec decisions the writer's policy would
//! make, skipping compression and assembly entirely.
//!
//! **Exact vs predicted.** Drop ids and counts are exact for the walked
//! tree under the given config: chunking is deterministic and drop ids
//! are `BLAKE3(plaintext)` (the same ids the writer dedups on). Codec
//! *decisions* name the candidate(s) the writer will try, not the
//! winner: the tournament winner (and whether a single codec shrinks a
//! chunk at all) is only known after compressing, which a dry run
//! deliberately does not do. `store` means the writer will not attempt
//! compression at all.
//!
//! Known approximation: when `solid_group_bytes > 0` the writer folds
//! compressible chunks into solid-window group drops after
//! classification; the plan reports the pre-grouping chunk drops and
//! sets [`DryRunPlan::solid_groups`].

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use limnifs_core::codec::{
    codec_name, CODEC_CSV_XFORM, CODEC_FLAC, CODEC_NUM_XFORM, CODEC_PCM_XFORM, CODEC_RICEPP,
    CODEC_STORE,
};
use rayon::prelude::*;

use crate::chunker::Chunker;
use crate::classifier::{Class, Classifier};
use crate::config::{CodecRegistry, WriteConfig};
use crate::file_categorizer::{self, Categorization, FileCategorizer};
use crate::{
    chunker_from_config, coalesce_incompressible_chunks, csv_segment_ranges, hash_section,
    tournament_spec_from_config, MetadataPolicy, PendingContent, PendingFile, TournamentSpec,
    WriteContext, WriteError, SEGMENTED_CSV_MIN_FILE, WHOLE_FILE_MAX_SIZE,
};

/// Per-content-class prediction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassPlan {
    /// Unique drops in this class (after in-tree dedup).
    pub drops: u64,
    /// Total plaintext bytes of those unique drops.
    pub bytes: u64,
    /// Decision label -> unique-drop count. Labels name what the writer
    /// tries for the chunk: `store` (no compression), a single codec
    /// name (falls back to store when the codec does not shrink the
    /// chunk), or `tournament[a,b,...]` (smallest candidate wins,
    /// store when none shrinks).
    pub decisions: BTreeMap<String, u64>,
}

/// Whole-file categorizer prediction (files claimed before chunking).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CategoryPlan {
    /// Files claimed by categorizers in this category.
    pub files: u64,
    /// Unique drops those files produced (after in-tree dedup).
    pub drops: u64,
    /// Plaintext bytes of the claimed files.
    pub bytes: u64,
    /// Codec name -> files claimed with it.
    pub codecs: BTreeMap<String, u64>,
}

/// Result of a dry-run plan over a directory tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DryRunPlan {
    /// Regular files visited (inline + chunked; hardlink duplicates
    /// share one inode and count once, matching the writer).
    pub files: u64,
    /// Directories visited.
    pub dirs: u64,
    /// Files at or below the inline threshold (no drop).
    pub inline_files: u64,
    /// Plaintext bytes of those inline files.
    pub inline_bytes: u64,
    /// All regular-file bytes in the tree (inline + chunked input).
    pub total_input_bytes: u64,
    /// Bytes fed to chunkers / whole-file categorizers.
    pub chunked_input_bytes: u64,
    /// Predicted unique drops (BLAKE3 ids, deduped across the tree).
    pub predicted_drops: u64,
    /// Plaintext bytes across the unique drops.
    pub unique_drop_bytes: u64,
    /// Drop references that dedup away (total chunks − unique drops).
    pub duplicate_drops: u64,
    /// True when `solid_group_bytes > 0`: the writer folds compressible
    /// chunks into solid-window group drops after classification, so
    /// the final drop count will be lower than the chunk-level tally.
    pub solid_groups: bool,
    /// Per-class prediction keyed by class name (`text`, `binary`, ...).
    pub classes: BTreeMap<String, ClassPlan>,
    /// Whole-file categorizer claims keyed by category name.
    pub categories: BTreeMap<String, CategoryPlan>,
}

/// Dry-run a directory build: walk, chunk, classify, and categorize
/// exactly as the writer would, returning the predicted drops and
/// codec decisions. Writes nothing.
///
/// # Errors
///
/// Returns [`WriteError`] on walk/read failures or an invalid config
/// (chunking parameters, codec registry), matching the corresponding
/// error from [`crate::write_directory_with_config`].
pub fn plan_directory(root: &Path, config: &WriteConfig) -> Result<DryRunPlan, WriteError> {
    let mut ctx = WriteContext::new();
    ctx.metadata_policy = MetadataPolicy::resolve(config)?;
    ctx.inline_threshold = config.defaults.inline_threshold as usize;
    ctx.metadata_externalize_threshold = config.defaults.metadata_externalize_threshold;
    ctx.emit_shared_inline = config.defaults.shared_inline;
    ctx.categorizers_disabled = config.categorizers.is_empty();
    ctx.rw_mode = matches!(config.mode, crate::config::ImageMode::ReadWrite(_));
    ctx.auto_turnover = config.turnover_threshold > 0;
    // No pending_sink: deferred files accumulate in ctx.pending_files.
    let _root_inode_number = ctx.walk(root)?;

    let mut plan = DryRunPlan {
        files: u64::try_from(ctx.file_count).unwrap_or(u64::MAX),
        dirs: u64::try_from(ctx.dir_count).unwrap_or(u64::MAX),
        solid_groups: config.solid_group_bytes > 0,
        ..DryRunPlan::default()
    };
    for inode in &ctx.inodes {
        if let PendingContent::Inline(data) = &inode.content {
            plan.inline_files += 1;
            plan.inline_bytes += u64::try_from(data.len()).unwrap_or(u64::MAX);
        }
    }
    let pending = std::mem::take(&mut ctx.pending_files);
    plan.chunked_input_bytes = pending.iter().map(|pf| pf.file_len).sum();
    plan.total_input_bytes = plan.inline_bytes + plan.chunked_input_bytes;

    let chunker = chunker_from_config(config)?;
    let registry = config
        .codec_registry()
        .map_err(|e| WriteError::Io(std::io::Error::other(format!("codec registry: {e}"))))?;
    let tournament = tournament_spec_from_config(config)?;
    let plan_ctx = PlanContext {
        config,
        chunker: &chunker,
        classifier: Classifier,
        text_codec: config.text_codec_id().unwrap_or(0x04),
        binary_codec: config.binary_codec_id().unwrap_or(0x01),
        tournament: &tournament,
        registry: &registry,
    };

    // Per-file planning is CPU-bound (hashing + classification) and
    // order-independent; the per-file results are merged in walk order
    // below so the tally is deterministic.
    let file_plans: Vec<Result<FilePlan, WriteError>> = pending
        .par_iter()
        .map(|pf| plan_file(pf, &plan_ctx))
        .collect();

    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    for file_plan in file_plans {
        let file_plan = file_plan?;
        if let Some(claim) = &file_plan.category {
            let entry = plan.categories.entry(claim.category.clone()).or_default();
            entry.files += 1;
            entry.bytes += claim.bytes;
            *entry.codecs.entry(claim.codec.clone()).or_insert(0) += 1;
        }
        for drop in file_plan.drops {
            if !seen.insert(drop.id) {
                plan.duplicate_drops += 1;
                continue;
            }
            plan.predicted_drops += 1;
            plan.unique_drop_bytes += drop.bytes;
            if let Some(class) = drop.class {
                let entry = plan.classes.entry(class.to_owned()).or_default();
                entry.drops += 1;
                entry.bytes += drop.bytes;
                *entry.decisions.entry(drop.decision).or_insert(0) += 1;
            } else if let Some(claim) = &file_plan.category {
                plan.categories
                    .entry(claim.category.clone())
                    .or_default()
                    .drops += 1;
            }
        }
    }
    Ok(plan)
}

/// `(path, data)` handles shared by every per-file decision.
struct PlanContext<'a> {
    config: &'a WriteConfig,
    chunker: &'a dyn Chunker,
    classifier: Classifier,
    text_codec: u8,
    binary_codec: u8,
    tournament: &'a TournamentSpec,
    registry: &'a CodecRegistry,
}

/// One predicted drop.
struct PlannedDrop {
    id: [u8; 32],
    bytes: u64,
    /// Classifier class name for chunk-path drops; `None` for
    /// whole-file categorizer drops (not run through the classifier).
    class: Option<&'static str>,
    /// Codec decision label.
    decision: String,
}

/// Whole-file categorizer claim for one file.
struct CategoryClaim {
    category: String,
    codec: String,
    bytes: u64,
}

/// Per-file plan: the drops plus an optional categorizer claim.
struct FilePlan {
    drops: Vec<PlannedDrop>,
    category: Option<CategoryClaim>,
}

/// Predict one deferred (over-inline-threshold) file's drops and codec
/// decisions, mirroring the branch order of the writer's `process_file`:
/// `skip_chunking` whole-file drop → user config categorizer → built-in
/// categorizer registry → `FastCDC` chunking + per-chunk classification.
fn plan_file(pf: &PendingFile, ctx: &PlanContext<'_>) -> Result<FilePlan, WriteError> {
    let data = std::fs::read(&pf.path)?;
    let file_len = data.len();
    let bytes_of = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);

    // skip_chunking (max-write class profiles): whole file is one drop.
    if ctx.config.skip_chunking && file_len > ctx.config.defaults.inline_threshold as usize {
        let class = ctx.classifier.classify(&data);
        let preferred = match class {
            Class::Binary => ctx.binary_codec,
            _ => ctx.text_codec,
        };
        return Ok(FilePlan {
            drops: vec![PlannedDrop {
                id: hash_section(&data),
                bytes: bytes_of(file_len),
                class: Some(class.as_str()),
                decision: codec_label(ctx.registry, preferred),
            }],
            category: None,
        });
    }

    if !ctx.config.categorizers.is_empty() {
        // User config rules run before the built-in registry (issue #196).
        let config_cat = file_categorizer::ConfigCategorizer::new(ctx.config.categorizers.clone());
        if let Some(cat) = config_cat.categorize(&pf.path, &data) {
            if let Some(codec_id) = file_categorizer::resolve_config_categorization(
                &cat,
                &ctx.config.categorizers,
                &|name| ctx.registry.lookup_by_name(name),
            ) {
                // Name the rule (`config:pcm_audio`) rather than the
                // generic "config" category so distinct rules stay distinct.
                let category = config_rule_name(&cat)
                    .map(|rule| format!("config:{rule}"))
                    .unwrap_or_else(|| cat.category.to_owned());
                if let Some(plan) = claimed_plan(&data, &category, codec_id, ctx) {
                    return Ok(plan);
                }
            }
        }
        if let Some(cat) = file_categorizer::default_registry().categorize(&pf.path, &data) {
            if let Some(plan) = claimed_plan(&data, cat.category, cat.codec_id, ctx) {
                return Ok(plan);
            }
        }
    }

    let incompressible_chunk_target = ctx.config.chunking.incompressible_chunk_target as usize;
    let chunks: Vec<(&[u8], Option<Class>)> = if incompressible_chunk_target > 0 {
        coalesce_incompressible_chunks(
            &data,
            ctx.chunker.chunk_slice(&data),
            ctx.classifier,
            incompressible_chunk_target,
        )
        .into_iter()
        .map(|(chunk, class)| (chunk, Some(class)))
        .collect()
    } else {
        ctx.chunker
            .chunk_slice(&data)
            .into_iter()
            .map(|chunk| (chunk, None))
            .collect()
    };

    let drops = chunks
        .into_iter()
        .map(|(chunk, class)| {
            let class = class.unwrap_or_else(|| ctx.classifier.classify(chunk));
            PlannedDrop {
                id: hash_section(chunk),
                bytes: bytes_of(chunk.len()),
                class: Some(class.as_str()),
                decision: chunk_decision(
                    class,
                    chunk.len(),
                    ctx.text_codec,
                    ctx.binary_codec,
                    ctx.tournament,
                    ctx.registry,
                ),
            }
        })
        .collect();
    Ok(FilePlan {
        drops,
        category: None,
    })
}

/// Plan a whole-file categorizer claim, mirroring the writer's caps and
/// CSV segmentation. `None` when the claim does not apply (over the
/// drop caps), letting the caller fall through to the next branch.
fn claimed_plan(
    data: &[u8],
    category: &str,
    codec_id: u8,
    ctx: &PlanContext<'_>,
) -> Option<FilePlan> {
    let file_len = data.len();
    let bytes_of = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
    let decision = codec_label(ctx.registry, codec_id);
    let needs_whole_file = matches!(
        codec_id,
        CODEC_FLAC | CODEC_RICEPP | CODEC_NUM_XFORM | CODEC_PCM_XFORM
    );
    let max_drop_size = ctx.config.defaults.max_drop_size as usize;
    let within_cap = max_drop_size == 0 || file_len <= max_drop_size;
    let claim = CategoryClaim {
        category: category.to_owned(),
        codec: decision.clone(),
        bytes: bytes_of(file_len),
    };
    // Same gate as the writer: whole-file codecs bypass the drop cap;
    // everything else must be within it and under the whole-file ceiling.
    if needs_whole_file || (within_cap && file_len <= WHOLE_FILE_MAX_SIZE) {
        return Some(FilePlan {
            drops: vec![PlannedDrop {
                id: hash_section(data),
                bytes: bytes_of(file_len),
                class: None,
                decision,
            }],
            category: Some(claim),
        });
    }
    if codec_id == CODEC_CSV_XFORM && file_len > SEGMENTED_CSV_MIN_FILE {
        // Segmented csv-xform: one drop per row-aligned segment.
        let drops = csv_segment_ranges(data, ctx.config.csv_segment_target())
            .into_iter()
            .map(|(start, end)| {
                let segment = &data[start..end];
                PlannedDrop {
                    id: hash_section(segment),
                    bytes: bytes_of(segment.len()),
                    class: None,
                    decision: decision.clone(),
                }
            })
            .collect();
        return Some(FilePlan {
            drops,
            category: Some(claim),
        });
    }
    None
}

/// The codec *policy* decision for one chunk, mirroring the branch order
/// of the writer's `compress_chunk_with_tournament`: class → preferred
/// codec, `store` for compressed/media/incompressible classes,
/// binary skip, small-chunk threshold, else the tournament candidate
/// list. The tournament winner is decided by compressing.
fn chunk_decision(
    class: Class,
    len: usize,
    text_codec: u8,
    binary_codec: u8,
    tournament: &TournamentSpec,
    registry: &CodecRegistry,
) -> String {
    let preferred = match class {
        Class::Binary => binary_codec,
        Class::Text | Class::Code | Class::Sparse => text_codec,
        _ => CODEC_STORE,
    };
    if preferred == CODEC_STORE {
        return "store".to_owned();
    }
    if class == Class::Binary && tournament.skip_for_binary {
        return codec_label(registry, preferred);
    }
    if len < tournament.min_size {
        return codec_label(registry, preferred);
    }
    let candidates: Vec<String> = tournament
        .codec_ids
        .iter()
        .copied()
        .filter(|&id| id != CODEC_STORE)
        .map(|id| codec_label(registry, id))
        .collect();
    if candidates.is_empty() {
        return "store".to_owned();
    }
    format!("tournament[{}]", candidates.join(","))
}

/// Human codec name for a codec id: the config's registry first, then
/// the core default registry, then the numeric id.
fn codec_label(registry: &CodecRegistry, id: u8) -> String {
    registry
        .lookup_by_id(id)
        .map(str::to_owned)
        .or_else(|| codec_name(id).map(str::to_owned))
        .unwrap_or_else(|| format!("0x{id:02x}"))
}

/// The `[[categorizers]]` rule behind a config-rule claim. Rule
/// claims carry the rule name length-prefixed in `codec_params` (see
/// `file_categorizer::ConfigCategorizer`).
fn config_rule_name(cat: &Categorization) -> Option<&str> {
    if cat.codec_params.len() < 5 {
        return None;
    }
    let len = usize::try_from(u32::from_le_bytes(cat.codec_params[..4].try_into().ok()?)).ok()?;
    std::str::from_utf8(cat.codec_params.get(4..4 + len)?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "limnifs-plan-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir scratch");
        dir
    }

    /// Deterministic pseudo-random bytes (LCG): high entropy, no magic,
    /// so the classifier routes them to `Incompressible` → `store`.
    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                u8::try_from(state >> 56).unwrap_or(0)
            })
            .collect()
    }

    fn sample_tree(root: &Path) {
        std::fs::create_dir_all(root.join("sub")).expect("mkdir sub");
        std::fs::write(root.join("tiny.txt"), b"inline, no drop").expect("tiny");
        // Text well over the inline threshold: one or more text chunks.
        std::fs::write(
            root.join("sub").join(" readme.txt".trim()),
            "the quick brown fox jumps over the lazy dog\n".repeat(10_000),
        )
        .expect("text");
        std::fs::write(root.join("noise.bin"), pseudo_random(150_000, 7)).expect("noise");
        // Two identical files share every drop: the second dedups away.
        let shared = pseudo_random(9_000, 99);
        std::fs::write(root.join("dup-a.bin"), &shared).expect("dup a");
        std::fs::write(root.join("dup-b.bin"), &shared).expect("dup b");
    }

    #[test]
    fn predicted_drops_match_the_written_artifact() {
        let root = scratch("parity");
        sample_tree(&root);
        let config = WriteConfig::default_v0_1();

        let plan = plan_directory(&root, &config).expect("plan");
        let artifact = crate::write_directory_with_config(&root, &config).expect("write");

        assert_eq!(
            plan.files,
            u64::try_from(artifact.file_count).unwrap_or(u64::MAX)
        );
        assert_eq!(
            plan.dirs,
            u64::try_from(artifact.dir_count).unwrap_or(u64::MAX)
        );
        assert_eq!(
            plan.predicted_drops,
            u64::try_from(artifact.drop_count).unwrap_or(u64::MAX),
            "predicted unique drops must equal the writer's drop count"
        );
        assert_eq!(plan.inline_files, 1, "tiny.txt is the only inline file");
        assert_eq!(plan.inline_bytes, 15);
        assert_eq!(
            plan.duplicate_drops, 1,
            "dup-b.bin dedups against dup-a.bin"
        );
        assert_eq!(plan.solid_groups, false);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn classes_and_decisions_follow_the_writer_policy() {
        let root = scratch("classes");
        sample_tree(&root);
        let config = WriteConfig::default_v0_1();
        let plan = plan_directory(&root, &config).expect("plan");

        let text = plan.classes.get("text").expect("text class present");
        assert!(text.drops >= 1);
        // Chunks ≥ the tournament minimum run the tournament list;
        // the label names the candidates, never the winner.
        let text_decisions: Vec<&str> = text.decisions.keys().map(String::as_str).collect();
        assert!(
            text_decisions
                .iter()
                .any(|d| d.starts_with("tournament[") || *d == "brotli"),
            "unexpected text decisions: {text_decisions:?}"
        );
        let incompressible = plan
            .classes
            .get("incompressible")
            .expect("incompressible class present");
        assert!(
            incompressible.decisions.len() == 1 && incompressible.decisions.contains_key("store"),
            "incompressible chunks are stored, never compressed: {:?}",
            incompressible.decisions
        );
        let sum: u64 = plan.classes.values().map(|c| c.drops).sum();
        assert_eq!(
            sum, plan.predicted_drops,
            "every drop lands in exactly one class"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn solid_group_profiles_flag_the_approximation() {
        let root = scratch("solid");
        sample_tree(&root);
        let config = WriteConfig::from_profile("max-ratio").expect("profile");
        let plan = plan_directory(&root, &config).expect("plan");
        assert!(
            config.solid_group_bytes > 0,
            "max-ratio groups solid windows"
        );
        assert!(plan.solid_groups, "the plan flags the pre-grouping tally");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn whole_file_categorizer_claims_are_counted() {
        let root = scratch("categorizer");
        // A WAV file over the inline threshold is claimed whole by the
        // built-in pcm_audio categorizer (profiles with categorizers on).
        let mut wav = b"RIFF".to_vec();
        wav.extend_from_slice(&[0u8; 4]);
        wav.extend_from_slice(b"WAVEfmt ");
        wav.extend_from_slice(&[
            16, 0, 0, 0, 1, 0, 1, 0, 0x44, 0xac, 0, 0, 0x88, 0x58, 0x01, 0, 2, 0, 16, 0,
        ]);
        wav.extend_from_slice(b"data");
        let samples = pseudo_random(20_000, 3);
        let len = u32::try_from(samples.len()).unwrap_or(0);
        wav.extend_from_slice(&len.to_le_bytes());
        wav.extend_from_slice(&samples);
        std::fs::write(root.join("tone.wav"), &wav).expect("wav");
        let config = WriteConfig::from_profile("balanced").expect("profile");
        let plan = plan_directory(&root, &config).expect("plan");
        // `balanced` ships the `pcm_audio` config rule, which runs before
        // the built-in registry; the plan names the rule, not "config".
        assert!(
            plan.categories.contains_key("config:pcm_audio"),
            "expected the pcm_audio claim, got {:?}",
            plan.categories.keys().collect::<Vec<_>>()
        );
        assert_eq!(plan.predicted_drops, 1, "one whole-file drop");
        let _ = std::fs::remove_dir_all(&root);
    }
}
