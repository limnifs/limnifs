//! #536 — compaction / turnover of a dictionary-bearing image.
//!
//! `compact_image` (and `turnover::run`, which wraps it) used to lose
//! both halves of the dictionary pair: it re-encoded every drop record
//! with `dict_id = NO_DICT` and dropped the manifest's dictionary
//! section, so a compacted dictionary image could not decode its
//! dict-aided drops at all — and a version-2 section's dictionary drops
//! were pruned as unreferenced. Compaction now carries `dict_id`, keeps
//! the dictionary drops referenced, and copies the section verbatim:
//! the compacted image verifies (`--deep`), extracts byte-exact, and
//! `limni gc` reports it clean.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use limnifs_core::dictionary_section::{DictionaryEntry, ParsedDictionarySection};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_write::{turnover, write_directory_with_config, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limni-dict-compaction-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Log-like text with shared vocabulary (same corpus shape as
/// `limnifs-write/tests/dict_section_v2.rs`, which is known to train).
fn text_content(i: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    const SERVICES: [&str; 4] = ["api", "auth", "billing", "search"];
    let mut out = String::with_capacity(24 * 1024);
    let mut line = 0usize;
    while out.len() < 24 * 1024 {
        let _ = writeln!(
            out,
            "2026-12-{:02}T09:{:02}:{:02}.{:06} service={} req_id=req-{}-{} status={} bytes={} region=us-east-1",
            line % 28 + 1,
            line % 60,
            (line * 7) % 60,
            (line * 991) % 1_000_000,
            SERVICES[i % SERVICES.len()],
            i,
            line,
            200 + (line % 3) * 100,
            (line * 997) % 50_000,
        );
        line += 1;
    }
    out.into_bytes()
}

fn shared_binary_block() -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    let mut out = Vec::with_capacity(3 * 1024);
    while out.len() < 3 * 1024 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push(u8::try_from((x >> 24) & 0x0F).expect("fits u8") | 0x80);
    }
    out
}

fn binary_content(i: usize) -> Vec<u8> {
    let mut out = shared_binary_block();
    let mut n = u32::try_from(i + 1).expect("fits u32");
    while out.len() < 12 * 1024 {
        n ^= n << 13;
        n ^= n >> 17;
        n ^= n << 5;
        out.push(u8::try_from((n >> 24) & 0x0F).expect("fits u8") | 0x80);
        out.extend_from_slice(&[0x01, 0x02, 0xFE]);
    }
    out
}

fn stage_corpus(root: &Path) -> HashMap<String, Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir corpus");
    let mut expected = HashMap::new();
    for i in 0..60 {
        let content = text_content(i);
        let name = format!("text-{i:03}.txt");
        std::fs::write(root.join(&name), &content).expect("write text");
        expected.insert(format!("/{name}"), content);
    }
    for i in 0..60 {
        let content = binary_content(i);
        let name = format!("bin-{i:03}.dat");
        std::fs::write(root.join(&name), &content).expect("write binary");
        expected.insert(format!("/{name}"), content);
    }
    expected
}

fn dict_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.defaults.text_codec = "zstd".into();
    cfg.defaults.binary_codec = "zstd".into();
    cfg.tournament.codecs = vec!["zstd".to_owned()];
    cfg.dictionaries.enabled = true;
    cfg.dictionaries.min_class_size = 20;
    cfg.dictionaries.max_dict_size = 4096;
    cfg
}

fn section_of(manifest: &[u8]) -> ParsedDictionarySection {
    limnifs_core::verify::dictionary_section_from_manifest(manifest)
        .expect("manifest walk")
        .expect("dictionary section present")
}

fn dict_ids(section: &ParsedDictionarySection) -> Vec<[u8; 32]> {
    section
        .entries()
        .into_iter()
        .map(|entry| match entry {
            DictionaryEntry::ByDropId { drop_id, .. } => *drop_id,
            DictionaryEntry::Inline { .. } => panic!("expected a v2 drop-id entry"),
        })
        .collect()
}

/// `drop_id → dict_id` for every record in a slab.
fn slab_dict_ids(slab: &[u8]) -> HashMap<[u8; 32], u8> {
    let view = limnifs_core::parse_slab(slab).expect("parse slab");
    view.drop_records()
        .iter()
        .map(|record| (*record.drop_id.as_bytes(), record.dict_id))
        .collect()
}

fn read_file_bytes(reader: &ImageReader, path: &str) -> Vec<u8> {
    let file = reader.file(path).expect("file");
    let mut buf = vec![0u8; usize::try_from(file.size()).expect("size fits usize")];
    let mut done = 0usize;
    while done < buf.len() {
        let n = file
            .read_at(u64::try_from(done).expect("fits u64"), &mut buf[done..])
            .expect("read");
        assert!(n > 0, "unexpected EOF at {done}");
        done += n;
    }
    buf
}

fn run(args: &[&OsStr]) -> std::process::Output {
    let out = Command::new(env!("CARGO_BIN_EXE_limni"))
        .args(args)
        .output()
        .expect("run limni");
    assert!(
        out.status.success(),
        "limni {:?} failed:\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Write a compacted image to disk. The rebuilt slab index points at
/// `file:slab-0.bin`, so the compacted slab takes that name.
fn write_compacted(dir: &Path, manifest: &[u8], slab: &[u8]) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir image dir");
    let image = dir.join("compacted.lim");
    std::fs::write(&image, manifest).expect("manifest");
    std::fs::write(dir.join("slab-0.bin"), slab).expect("slab");
    image
}

#[test]
fn compaction_keeps_the_dictionary_section_and_its_drops() {
    let temp = workdir("compact");
    let src = temp.join("src");
    let expected = stage_corpus(&src);
    let artifact = write_directory_with_config(&src, &dict_config()).expect("write dict image");
    let section = section_of(&artifact.bytes);
    let source_dict_drops = dict_ids(&section);
    assert_eq!(section.version(), 2);
    assert!(
        !source_dict_drops.is_empty(),
        "fixture must train a dictionary"
    );
    let slab_bytes = artifact.slab_bytes().expect("fixture is single-slab");
    let source_records = slab_dict_ids(slab_bytes);
    let dict_aided: Vec<[u8; 32]> = source_records
        .iter()
        .filter(|(_, id)| **id != limnifs_core::drop_record::NO_DICT)
        .map(|(drop_id, _)| *drop_id)
        .collect();
    assert!(
        !dict_aided.is_empty(),
        "fixture must contain dictionary-aided drops"
    );

    let result =
        limnifs_write::compaction::compact_image(&artifact.bytes, slab_bytes).expect("compact");
    let compacted_slab = result.slab_bytes.as_deref().expect("compacted slab");
    let compacted_records = slab_dict_ids(compacted_slab);

    // 1. The dictionary section survives byte-for-byte in meaning: same
    //    version, same drop ids in the same order.
    let compacted_section = section_of(&result.manifest_bytes);
    assert_eq!(compacted_section.version(), 2);
    assert_eq!(
        dict_ids(&compacted_section),
        source_dict_drops,
        "the section's drop ids must survive the rewrite"
    );

    // 2. Every dictionary drop is still in the compacted slab, and no
    //    drop lost its dict_id.
    for id in &source_dict_drops {
        assert!(
            compacted_records.contains_key(id),
            "dictionary drop must not be pruned"
        );
    }
    for (drop_id, dict_id) in &source_records {
        assert_eq!(
            compacted_records.get(drop_id),
            Some(dict_id),
            "dict_id must be carried through for {drop_id:?}"
        );
    }

    // 3. Reader/writer Merkle parity: the dictionary section has no
    //    Merkle slot, so the root is the one compaction computed.
    let report = limnifs_core::verify::manifest_root(&result.manifest_bytes).expect("root");
    assert_eq!(report.root, result.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0, "trailer fully consumed");

    // 4. `turnover::run` is the same operation (it wraps compact_image).
    let turned = turnover::run(&artifact.bytes, slab_bytes).expect("turnover");
    assert_eq!(turned.manifest_bytes, result.manifest_bytes);
    assert_eq!(turned.slab_bytes, result.slab_bytes);

    // 5. The compacted image reads byte-exact through ImageReader.
    let image = write_compacted(&temp.join("image"), &result.manifest_bytes, compacted_slab);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open compacted");
    for (path, bytes) in &expected {
        assert_eq!(
            &read_file_bytes(&reader, path),
            bytes,
            "compacted round trip {path}"
        );
    }

    // 6. CLI: verify --deep hashes every drop clean (dictionary drops
    //    included, dict-aided drops decoded through the carried section).
    let deep = run(&[
        OsStr::new("verify"),
        OsStr::new("--deep"),
        image.as_os_str(),
    ]);
    let deep_stdout = String::from_utf8_lossy(&deep.stdout);
    assert!(
        deep_stdout.contains("all content hashes match"),
        "verify --deep on the compacted image: {deep_stdout}"
    );

    // 7. CLI: extract is byte-exact.
    let dest = temp.join("extracted");
    run(&[OsStr::new("extract"), image.as_os_str(), dest.as_os_str()]);
    for (path, bytes) in &expected {
        let got = std::fs::read(dest.join(path.trim_start_matches('/')))
            .unwrap_or_else(|e| panic!("extracted {path} missing: {e}"));
        assert_eq!(&got, bytes, "extract byte-exact {path}");
    }

    // 8. CLI: gc reports the compacted image clean — the dictionary
    //    drops are referenced, not garbage.
    let gc = run(&[OsStr::new("gc"), image.as_os_str()]);
    let gc_stdout = String::from_utf8_lossy(&gc.stdout);
    assert!(
        gc_stdout.contains("status: clean (no garbage)"),
        "gc must treat dictionary drops as referenced: {gc_stdout}"
    );

    let _ = std::fs::remove_dir_all(&temp);
}

/// Compaction is idempotent on a dictionary-bearing image: compacting
/// the compacted image reproduces the same manifest and slab bytes, so
/// the carried section and its drops reach a fixed point instead of
/// drifting (or being dropped) on every turnover.
#[test]
fn compaction_is_idempotent_on_a_dictionary_image() {
    let temp = workdir("idempotent");
    let src = temp.join("src");
    let expected = stage_corpus(&src);
    let artifact = write_directory_with_config(&src, &dict_config()).expect("write dict image");
    let slab_bytes = artifact.slab_bytes().expect("fixture is single-slab");

    let first = limnifs_write::compaction::compact_image(&artifact.bytes, slab_bytes)
        .expect("first compaction");
    let second = limnifs_write::compaction::compact_image(
        &first.manifest_bytes,
        first.slab_bytes.as_deref().expect("compacted slab"),
    )
    .expect("second compaction");

    assert_eq!(
        first.manifest_bytes, second.manifest_bytes,
        "compaction must reach a fixed point on the manifest"
    );
    assert_eq!(
        first.slab_bytes, second.slab_bytes,
        "compaction must reach a fixed point on the slab"
    );
    assert_eq!(
        second.reclaimed_drops, 0,
        "nothing is left to reclaim after the first pass"
    );
    assert_eq!(
        dict_ids(&section_of(&second.manifest_bytes)),
        dict_ids(&section_of(&artifact.bytes)),
        "the dictionary drop ids are stable across turnovers"
    );

    let image = write_compacted(
        &temp.join("image"),
        &second.manifest_bytes,
        second.slab_bytes.as_deref().expect("slab"),
    );
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (path, bytes) in &expected {
        assert_eq!(
            &read_file_bytes(&reader, path),
            bytes,
            "twice-compacted round trip {path}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp);
}

/// Pin the fixture helper used above: a `WriteArtifact` from the same
/// corpus always carries a v2 section, so the tests cannot silently
/// degrade into dictionary-free cases.
#[test]
fn fixture_always_trains_a_v2_dictionary() {
    let temp = workdir("fixture");
    let src = temp.join("src");
    stage_corpus(&src);
    let artifact = write_directory_with_config(&src, &dict_config()).expect("write");
    let section = section_of(&artifact.bytes);
    assert_eq!(section.version(), 2);
    assert!(
        !dict_ids(&section).is_empty(),
        "the corpus must train at least one dictionary"
    );
    assert!(
        artifact.slab_bytes().is_some(),
        "the corpus must land in a single slab for the compaction API"
    );
    let _ = std::fs::remove_dir_all(&temp);
}
