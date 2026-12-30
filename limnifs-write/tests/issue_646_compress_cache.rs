//! #646: the writer's per-worker `COMPRESS_CACHE` must not leak across
//! writes in the same process/thread.
//!
//! The cache maps `DropId` -> compressed bytes; its entries depend on
//! the write's codec settings. Before the fix, a second
//! `write_directory_with_config` call in the same process reused the
//! first call's compressed bytes for identical chunks — a different
//! profile produced the previous profile's output. The cache is now
//! scoped to one top-level write (epoch), so writing profile A then
//! profile B on the same single-thread runtime yields the same B
//! artifact as writing B alone.

use std::fmt::Write as _;

use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

const PIN: u64 = 1_700_000_000;

fn stage_tree(root: &std::path::Path) {
    std::fs::create_dir_all(root).expect("mkdir");
    let mut body = String::new();
    let mut line = 0u32;
    while body.len() < 1_200_000 {
        writeln!(
            body,
            "line {line:06}: the quick brown fox jumps over the lazy dog 0123456789"
        )
        .expect("write to String cannot fail");
        line += 1;
    }
    std::fs::write(root.join("corpus.txt"), body.as_bytes()).expect("write corpus");
}

fn config_for(text_codec: &str) -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1().with_text_codec(text_codec);
    // Force the preferred-text-codec path for every chunk so the two
    // configs compress the same chunks with different codecs (the
    // cache key ignores the codec before #646's fix).
    cfg.tournament.min_size_threshold = 1_000_000_000;
    cfg.with_source_date_epoch(PIN).with_normalized_metadata()
}

fn parts(art: &WriteArtifact) -> Vec<Vec<u8>> {
    let mut out = vec![art.bytes.clone()];
    out.extend(art.slabs.iter().map(|s| s.bytes.clone()));
    out
}

#[test]
fn compress_cache_is_scoped_to_one_write() {
    let base = std::env::temp_dir().join(format!("limnifs-646-cache-{}", std::process::id()));
    let tree = base.join("tree");
    stage_tree(&tree);

    let cfg_a = config_for("zstd");
    let cfg_b = config_for("brotli");

    // Reference: B written alone on a fresh single-thread runtime.
    let fresh = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("pool");
    let b_alone = fresh
        .install(|| write_directory_with_config(&tree, &cfg_b))
        .expect("write B alone");

    // A then B on the SAME single worker thread: on the pre-fix code
    // the thread-local cache from A answers B's chunk lookups.
    let same_thread = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("pool");
    let (a, b) = same_thread.install(|| {
        let a = write_directory_with_config(&tree, &cfg_a).expect("write A");
        let b = write_directory_with_config(&tree, &cfg_b).expect("write B");
        (a, b)
    });

    assert_ne!(
        parts(&a),
        parts(&b_alone),
        "the two configs must produce different compressed bytes for this test to mean anything"
    );
    assert_eq!(
        parts(&b),
        parts(&b_alone),
        "writing B after A on the same thread must equal writing B alone (#646)"
    );

    // A written after B on the same thread must also equal A alone.
    let fresh2 = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("pool");
    let a_alone = fresh2
        .install(|| write_directory_with_config(&tree, &cfg_a))
        .expect("write A alone");
    let same_thread2 = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .expect("pool");
    let (b2, a2) = same_thread2.install(|| {
        let b = write_directory_with_config(&tree, &cfg_b).expect("write B");
        let a = write_directory_with_config(&tree, &cfg_a).expect("write A");
        (b, a)
    });
    assert_eq!(parts(&b2), parts(&b_alone), "B then B must match B alone");
    assert_eq!(parts(&a2), parts(&a_alone), "A after B must match A alone");

    std::fs::remove_dir_all(&base).ok();
}
