//! The solid-group pass's memory budget (`LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB`,
//! #544) bounds how many group encoders run at once — nothing else.
//!
//! Peak RSS of the group pass used to scale with `cores × dictionary`,
//! because `apply_solid_groups` ran one LZMA encoder per rayon thread.
//! The budget caps that concurrency, so this test pins the property
//! that makes the knob safe to ship: a tree with several solid groups
//! writes byte-identical manifest, slab, and metadata bytes with the
//! budget forcing a single encoder and with the default budget.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

const MIB: usize = 1024 * 1024;

/// Environment variables are process-global; hold the lock for the
/// whole set → write → read cycle so a parallel test cannot observe
/// another test's value.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "limnifs-solid-group-memory-budget-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// LZ4-only tournament so the debug test stays fast; no seekable
/// containers, so every drop over the 1 MiB chunk maximum is a group.
fn fast_config(group_bytes: u32) -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg.defaults.metadata_codec = "lz4".into();
    cfg.defaults.seekable_drops = false;
    cfg.tournament.codecs = vec!["store".into(), "lz4".into()];
    cfg.solid_group_bytes = group_bytes;
    cfg
}

/// `files` text files of `file_bytes` each; compressible, non-periodic
/// so `FastCDC` cuts normal chunks.
fn stage(root: &Path, files: usize, file_bytes: usize) {
    std::fs::create_dir_all(root).expect("mkdir src");
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    for f in 0..files {
        let mut data = Vec::with_capacity(file_bytes + 128);
        let mut line = 0u64;
        while data.len() < file_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.extend_from_slice(
                format!("file {f} line {line:07} seed {state:016x} the quick brown fox\n")
                    .as_bytes(),
            );
            line += 1;
        }
        data.truncate(file_bytes);
        std::fs::write(root.join(format!("part-{f:03}.txt")), &data).expect("write");
    }
}

/// Every byte the writer emits, in a stable order: the manifest, then
/// each slab's locator and bytes, then the metadata sidecar.
fn artifact_bytes(art: &WriteArtifact) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![("manifest".to_string(), art.bytes.clone())];
    for slab in &art.slabs {
        out.push((slab.locator.clone(), slab.bytes.clone()));
    }
    if let Some(side) = &art.metadata_sidecar {
        out.push((side.locator.clone(), side.bytes.clone()));
    }
    out
}

fn total_bytes(art: &WriteArtifact) -> usize {
    artifact_bytes(art)
        .into_iter()
        .map(|(_, bytes)| bytes.len())
        .sum()
}

fn group_count(art: &WriteArtifact) -> usize {
    art.slabs
        .iter()
        .map(|slab| {
            let view = limnifs_core::slab_reader::parse_slab(&slab.bytes).expect("parse slab");
            view.drop_records()
                .iter()
                .filter(|record| u64::from(record.plaintext_len) > MIB as u64)
                .count()
        })
        .sum()
}

fn write(src: &Path, cfg: &WriteConfig) -> WriteArtifact {
    write_directory_with_config(src, cfg).expect("write")
}

#[test]
fn a_one_encoder_budget_writes_byte_identical_output() {
    let _guard = ENV_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let temp = workdir("identical");
    let src = temp.join("src");
    // 12 files × 3 MiB with a 2 MiB group size: comfortably more groups
    // than one encoder can chew through, and small enough to stay fast.
    stage(&src, 12, 3 * MIB);
    let cfg = fast_config(2 * 1024 * 1024);

    std::env::remove_var("LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB");
    let default_budget = write(&src, &cfg);
    assert!(
        group_count(&default_budget) >= 4,
        "the tree must form several solid groups for this test to mean anything"
    );

    // 1 MiB is far below one encoder's estimate, so the limit clamps to
    // a single encoder.
    std::env::set_var("LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB", "1");
    let one_encoder = write(&src, &cfg);

    // An unparsable value falls back to the default budget.
    std::env::set_var("LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB", "not-a-number");
    let invalid = write(&src, &cfg);
    std::env::remove_var("LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB");

    assert_eq!(
        total_bytes(&default_budget),
        total_bytes(&one_encoder),
        "a one-encoder budget must not change the image size"
    );
    assert_eq!(
        artifact_bytes(&default_budget),
        artifact_bytes(&one_encoder),
        "a one-encoder budget must not change one byte of the output"
    );
    assert_eq!(
        artifact_bytes(&default_budget),
        artifact_bytes(&invalid),
        "an invalid budget value must behave like the default"
    );

    let _ = std::fs::remove_dir_all(&temp);
}
