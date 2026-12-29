//! #564 — shared cross-image corpus dictionary.
//!
//! A caller-supplied corpus dictionary (a reusable multi-MB text blob
//! shared across a family of images) competes as an independent
//! LZMA preset-dictionary warm start for every text-class solid group
//! (`max-ratio` family). When its aggregate saving over the baseline
//! streams exceeds the bytes it adds to the image, the dictionary is
//! stored as a normal content-addressed drop (`DropId = BLAKE3(bytes)`,
//! compressed with the tournament, `dict_id = NO_DICT`) and the
//! manifest's dictionary section (version 3) names it as the prefix
//! source of each seeded group. A dictionary that does not pay for
//! itself is rejected and the image is byte-identical to a write
//! without one.
//!
//! Covered: the seeded write reads back byte-exact (and every drop
//! hashes to its `DropId`), writes stay reproducible, the dictionary
//! drop is content-addressed and shared between two images, rejection
//! restores the baseline bytes, and compaction / vault-prune treat the
//! dictionary drop as referenced (#536 rules).

use std::path::{Path, PathBuf};

use limnifs_core::dictionary_section::{DictionaryEntry, ParsedDictionarySection};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{hash_section, verify};
use limnifs_write::{
    profile, write_directory_with_config_and_profile_and_corpus_dictionary, WriteArtifact,
    WriteConfig,
};

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "limnifs-564-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Closed word vocabulary shared by every line of the fixture. All
/// words are five letters (so the word-transform's selection rule
/// keeps every one of them in every stream) and every stream selects
/// the same lexicographic word list — the word-code ids line up, so
/// the fixture exercises the transform codec's canonical prefix view
/// the same way a real shared corpus does.
const WORDS: [&str; 24] = [
    "alpha", "amber", "birch", "cedar", "cobalt", "delta", "ember", "fable", "flint", "glyph",
    "grove", "haven", "ivory", "jewel", "karma", "lever", "mocha", "noble", "olive", "prism",
    "quart", "raven", "sable", "tulip",
];

/// One line of `words_per_line` vocabulary words, deterministic in
/// `(seed, index)`.
fn vocab_line(seed: u64, index: u64, words_per_line: usize) -> String {
    let mut state = seed
        .wrapping_add(index.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_mul(0xBF58_476D_1CE4_E5B9)
        | 1;
    let mut out = String::with_capacity(words_per_line * 8 + 1);
    for _ in 0..words_per_line {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let pick = usize::try_from(state % 24).expect("mod fits");
        out.push_str(WORDS[pick]);
        out.push(' ');
    }
    out.push('\n');
    out
}

/// Lines in the shared boilerplate block: 64 long lines (~38 KiB).
const SHARED_LINES: u64 = 64;
/// Words per line: long enough that a word-token match against the
/// dictionary is far longer than its distance/length code.
const WORDS_PER_LINE: usize = 100;
/// Unique lines per group (interleaved with the shared block).
const UNIQUE_LINES: u64 = 64;

/// The shared boilerplate block — the corpus dictionary content.
fn shared_block() -> Vec<u8> {
    let mut out = String::new();
    for i in 0..SHARED_LINES {
        out.push_str(&vocab_line(0x51A2_E000, i, WORDS_PER_LINE));
    }
    out.into_bytes()
}

/// One group's file: `with_shared` interleaves the shared boilerplate
/// block with group-unique lines (same vocabulary, different word
/// sequences), so no chunk is identical across groups while the
/// selected groups all contain the shared block.
fn family_group_text(seed: u64, with_shared: bool) -> Vec<u8> {
    let mut out = String::new();
    for i in 0..UNIQUE_LINES {
        if with_shared {
            out.push_str(&vocab_line(0x51A2_E000, i % SHARED_LINES, WORDS_PER_LINE));
        }
        out.push_str(&vocab_line(seed, i, WORDS_PER_LINE));
    }
    out.into_bytes()
}

/// Three solid groups. Group 0 and group 2 carry the shared block;
/// group 1 is unrelated. The adjacency gap is what leaves the corpus
/// dictionary something to add: #557's previous-group seed would hand
/// the shared block from group 0 to a neighbouring group 1 for free,
/// while group 2 (behind the unrelated group 1) can only reach it
/// through the shared dictionary.
fn scene(root: &Path, prefix: &str) -> Vec<Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir src");
    let mut expected = Vec::with_capacity(3);
    for g in 0..3u64 {
        let data = family_group_text(0xA000_0000 + g + 1, g != 1);
        std::fs::write(root.join(format!("{prefix}-{g:02}.txt")), &data).expect("write");
        expected.push(data);
    }
    expected
}

fn small_group_config() -> WriteConfig {
    let mut cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    // One file per group: 64 -shared- + 64 unique lines (~77 KiB each)
    // exceeds this, so each file forms its own solid group.
    cfg.solid_group_bytes = 96 * 1024;
    cfg.codec_tunables.xz.dict_size_mb = 16;
    cfg
}

fn total_bytes(art: &WriteArtifact) -> usize {
    art.bytes.len()
        + art.slabs.iter().map(|s| s.bytes.len()).sum::<usize>()
        + art.metadata_sidecar.as_ref().map_or(0, |s| s.bytes.len())
}

fn write_with_dict(src: &Path, cfg: &WriteConfig, dict: Option<&[u8]>) -> WriteArtifact {
    write_directory_with_config_and_profile_and_corpus_dictionary(src, cfg, None, dict)
        .expect("write")
}

fn materialize(dir: &Path, art: &WriteArtifact) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir image");
    let image = dir.join("image.lim");
    std::fs::write(&image, &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat sidecar");
        std::fs::write(dir.join(name), &side.bytes).expect("sidecar");
    }
    image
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

fn dictionary_section(manifest: &[u8]) -> Option<ParsedDictionarySection> {
    verify::dictionary_section_from_manifest(manifest).expect("manifest walk")
}

/// Every drop record in the artifact's slabs: `(drop_id, dict_id, codec)`.
fn drop_records(art: &WriteArtifact) -> Vec<([u8; 32], u8, u8)> {
    let mut out = Vec::new();
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        for record in view.drop_records() {
            out.push((
                *record.drop_id.as_bytes(),
                record.dict_id,
                record.representation.codec,
            ));
        }
    }
    out
}

#[test]
fn corpus_dictionary_seeds_text_groups_and_reads_back() {
    let temp = workdir("roundtrip");
    let src = temp.join("src");
    let expected = scene(&src, "group");
    let cfg = small_group_config();
    let dict = shared_block();
    let dict_id = hash_section(&dict);

    let baseline = write_with_dict(&src, &cfg, None);
    let seeded = write_with_dict(&src, &cfg, Some(&dict));

    // 1. The dictionary paid for itself: the image is strictly smaller.
    assert!(
        total_bytes(&seeded) < total_bytes(&baseline),
        "seeded image {} B must beat baseline {} B",
        total_bytes(&seeded),
        total_bytes(&baseline)
    );

    // 2. The manifest carries a version-3 dictionary section with a
    //    prefix entry naming the dictionary drop as the source.
    let section = dictionary_section(&seeded.bytes).expect("dictionary section emitted");
    assert!(section.has_prefix_sources(), "prefix entries present");
    let ParsedDictionarySection::ByDropId(entries) = &section else {
        panic!("expected drop-id entries, got {section:?}");
    };
    let mut encoded = Vec::new();
    limnifs_core::dictionary_section::encode_dictionary_section_v3(entries, &mut encoded);
    assert!(
        seeded
            .bytes
            .windows(encoded.len())
            .any(|w| w == encoded.as_slice()),
        "manifest carries the version-3 dictionary section"
    );
    let names_dict = entries
        .iter()
        .any(|e| e.drop_id == dict_id && limnifs_core::codec::supports_prefix(e.codec_id));
    assert!(
        names_dict,
        "a prefix entry names the corpus dictionary drop"
    );

    // 3. The dictionary drop is a normal content-addressed drop: its
    //    plaintext hashes to the referenced DropId, it decodes
    //    standalone (NO_DICT), and its representation is not STORE
    //    (a multi-MB text dictionary is stored compressed).
    let records = drop_records(&seeded);
    let (_, dict_record_id, dict_codec) = records
        .iter()
        .find(|(id, _, _)| *id == dict_id)
        .copied()
        .expect("dictionary drop present in a slab");
    assert_eq!(
        dict_record_id,
        limnifs_core::drop_record::NO_DICT,
        "the dictionary drop decodes standalone"
    );
    assert_ne!(
        dict_codec,
        limnifs_core::codec::CODEC_STORE,
        "the dictionary drop is stored compressed, not plain"
    );

    // 4. Every seeded group's drop carries a dict_id whose entry names
    //    the dictionary drop; no prefix entry is left without a
    //    consumer group drop.
    let mut seeded_groups = 0usize;
    for entry in entries.iter().filter(|e| e.drop_id == dict_id) {
        assert!(limnifs_core::codec::supports_prefix(entry.codec_id));
        let has_consumer = records
            .iter()
            .any(|(_, dict_id, codec)| *dict_id == entry.class_id && *codec == entry.codec_id);
        assert!(
            has_consumer,
            "prefix entry class {} has a consumer group drop",
            entry.class_id
        );
        seeded_groups += 1;
    }
    assert!(
        seeded_groups >= 1,
        "at least one group seeded by the dictionary"
    );

    // 5. The image reads back byte-exact through ImageReader, and every
    //    drop (warm-started groups and the dictionary drop included)
    //    hashes to its DropId.
    let image = materialize(&temp.join("image"), &seeded);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/group-{i:02}.txt"));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
    assert_eq!(
        verify::manifest_root(&seeded.bytes).expect("root").root,
        seeded.merkle_root
    );
    let mut store = SlabStore::from_bytes(seeded.slabs.iter().map(|s| s.bytes.clone()).collect())
        .expect("store");
    if let Some(section) = dictionary_section(&seeded.bytes) {
        limnifs_core::dictionary_section::install_dictionaries(&mut store, &section)
            .expect("install dictionaries");
    }
    for id in &store.drop_index_keys().copied().collect::<Vec<_>>() {
        let plain = store
            .plaintext_for(id)
            .expect("drop present")
            .expect("decode");
        assert_eq!(limnifs_core::hash_section(&plain), *id, "drop verifies");
    }
    let dict_plain = store
        .plaintext_for(&dict_id)
        .expect("dictionary drop indexed")
        .expect("dictionary drop decodes");
    assert_eq!(dict_plain, dict, "dictionary drop plaintext round-trips");
}

#[test]
fn corpus_dictionary_write_is_reproducible() {
    let temp = workdir("reproducible");
    let src = temp.join("src");
    scene(&src, "group");
    let cfg = small_group_config();
    let dict = shared_block();
    let a = write_with_dict(&src, &cfg, Some(&dict));
    let b = write_with_dict(&src, &cfg, Some(&dict));
    assert_eq!(a.bytes, b.bytes, "manifest byte-identical");
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (x, y) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(x.bytes, y.bytes, "slab bytes byte-identical");
    }
    // The dictionary image differs from the dictionary-free one: the
    // seeding is really exercised.
    let without = write_with_dict(&src, &cfg, None);
    assert_ne!(
        a.bytes, without.bytes,
        "dictionary seeding changed the image"
    );
}

#[test]
fn a_dictionary_that_does_not_pay_is_rejected_byte_identically() {
    let temp = workdir("reject");
    let src = temp.join("src");
    scene(&src, "group");
    let cfg = small_group_config();

    // A dictionary unrelated to the corpus (a deterministic high-entropy
    // blob — nothing to match, and expensive to store).
    let mut noise = vec![0u8; 32 * 1024];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    for b in &mut noise {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = u8::try_from((state >> 24) & 0xFF).expect("fits u8");
    }

    let baseline = write_with_dict(&src, &cfg, None);
    let rejected = write_with_dict(&src, &cfg, Some(&noise));
    assert_eq!(
        rejected.bytes, baseline.bytes,
        "a non-paying dictionary must leave the manifest byte-identical to the baseline"
    );
    assert_eq!(rejected.slabs.len(), baseline.slabs.len());
    for (a, b) in rejected.slabs.iter().zip(baseline.slabs.iter()) {
        assert_eq!(a.bytes, b.bytes, "slab bytes identical to the baseline");
    }
    assert!(
        dictionary_section(&rejected.bytes).is_none_or(|s| !s.has_prefix_sources()),
        "no prefix entry may reference a rejected dictionary"
    );
}

#[test]
fn corpus_dictionary_drop_is_shared_across_images() {
    let temp = workdir("shared");
    let dict = shared_block();
    let dict_id = hash_section(&dict);
    let cfg = small_group_config();

    let src_a = temp.join("src-a");
    let expected_a = scene(&src_a, "group");
    let src_b = temp.join("src-b");
    // A different image from the same family: other group seeds, the
    // same shared boilerplate block.
    let mut expected_b = Vec::new();
    std::fs::create_dir_all(&src_b).expect("mkdir");
    for g in 0..3u64 {
        let data = family_group_text(0xB000_0000 + g + 1, g != 1);
        std::fs::write(src_b.join(format!("other-{g:02}.txt")), &data).expect("write");
        expected_b.push(data);
    }

    let a = write_with_dict(&src_a, &cfg, Some(&dict));
    let b = write_with_dict(&src_b, &cfg, Some(&dict));

    // Both images store the same content-addressed dictionary drop and
    // both sections name the same DropId as a prefix source.
    for (name, art) in [("a", &a), ("b", &b)] {
        let records = drop_records(art);
        assert!(
            records.iter().any(|(id, _, _)| *id == dict_id),
            "image {name} carries the shared dictionary drop"
        );
        let section = dictionary_section(&art.bytes).expect("section");
        let entries = section.entries();
        assert!(
            entries.iter().any(|e| match e {
                DictionaryEntry::ByDropId {
                    codec_id, drop_id, ..
                } => **drop_id == dict_id && limnifs_core::codec::supports_prefix(*codec_id),
                DictionaryEntry::Inline { .. } => false,
            }),
            "image {name} names the shared dictionary drop"
        );
    }

    // Each image reads back byte-exact.
    for (name, art, expected, prefix) in [
        ("a", &a, &expected_a, "group"),
        ("b", &b, &expected_b, "other"),
    ] {
        let image = materialize(&temp.join(format!("image-{name}")), art);
        let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
        for (i, want) in expected.iter().enumerate() {
            let got = read_file_bytes(&reader, &format!("/{prefix}-{i:02}.txt"));
            assert_eq!(&got, want, "image {name} file {i} reads back byte-exact");
        }
    }
}

#[test]
fn compaction_keeps_the_corpus_dictionary_drop() {
    let temp = workdir("compact");
    let src = temp.join("src");
    let expected = scene(&src, "group");
    let cfg = small_group_config();
    let dict = shared_block();
    let dict_id = hash_section(&dict);
    let art = write_with_dict(&src, &cfg, Some(&dict));
    assert_eq!(
        art.slabs.len(),
        1,
        "small synthetic image packs into one slab for compaction"
    );

    let compacted =
        limnifs_write::compaction::compact_image(&art.bytes, &art.slabs[0].bytes).expect("compact");
    assert_eq!(
        compacted.reclaimed_drops, 0,
        "a clean image compacts without reclaiming drops"
    );
    // The dictionary drop is referenced by the carried version-3
    // section even though no inode slice points at it (#536 rules).
    let view = parse_slab(compacted.slab_bytes.as_deref().expect("slab bytes")).expect("parse");
    let dict_record = view
        .drop_records()
        .iter()
        .find(|r| *r.drop_id.as_bytes() == dict_id)
        .expect("compaction kept the dictionary drop");
    assert_eq!(dict_record.dict_id, limnifs_core::drop_record::NO_DICT);

    // The compacted image still installs the section, decodes every
    // dictionary-seeded group and reads every file byte-exact.
    let section = dictionary_section(&compacted.manifest_bytes).expect("section kept");
    assert!(section.has_prefix_sources(), "v3 prefix entries survive");
    let mut store = SlabStore::from_bytes(vec![compacted.slab_bytes.clone().expect("slab bytes")])
        .expect("store");
    limnifs_core::dictionary_section::install_dictionaries(&mut store, &section).expect("install");
    for id in &store.drop_index_keys().copied().collect::<Vec<_>>() {
        let plain = store.plaintext_for(id).expect("present").expect("decode");
        assert_eq!(
            limnifs_core::hash_section(&plain),
            *id,
            "drop verifies after compaction"
        );
    }
    let compacted_art_dir = temp.join("compacted-image");
    std::fs::create_dir_all(&compacted_art_dir).expect("mkdir");
    let compacted_image = compacted_art_dir.join("image.lim");
    std::fs::write(&compacted_image, &compacted.manifest_bytes).expect("manifest");
    let compacted_slab_name = limnifs_core::locator::local_sidecar_name("file:slab-0.bin")
        .expect("compacted slab locator");
    std::fs::write(
        compacted_art_dir.join(compacted_slab_name),
        compacted.slab_bytes.as_deref().expect("slab bytes"),
    )
    .expect("slab");
    let reader =
        ImageReader::open(&compacted_image, ReadConfig::default()).expect("open compacted");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/group-{i:02}.txt"));
        assert_eq!(&got, want, "compacted file {i} reads back byte-exact");
    }
}

#[test]
fn vault_prune_counts_the_corpus_dictionary_drop_as_live() {
    use limnifs_core::drop_registry::DropRegistry;
    use limnifs_core::vault::{VaultIndex, VaultReverseIndex};

    let temp = workdir("prune");
    let src = temp.join("src");
    let expected = scene(&src, "group");
    let cfg = small_group_config();
    let dict = shared_block();
    let dict_id = hash_section(&dict);
    let art = write_with_dict(&src, &cfg, Some(&dict));
    let image = materialize(&temp.join("image"), &art);

    // A kept snapshot's version-3 prefix source drops count as live
    // content (#536 rules): add_snapshot_with_dictionaries records
    // every drop-id entry, prefix sources included.
    let mut index = VaultIndex::new();
    let adopted = limnifs_core::vault::adopt_manifest(&image, &mut index).expect("adopt");
    let section = dictionary_section(&adopted.thin_manifest).expect("section survives adoption");
    assert!(section.has_prefix_sources());
    assert!(
        index.contains(&dict_id),
        "the adopted vault index holds the dictionary drop"
    );

    let mut cursor = limnifs_core::ManifestCursor::new(&adopted.thin_manifest);
    limnifs_core::parse_manifest_header(&mut cursor).expect("header");
    limnifs_core::parse_feature_flags_section(&mut cursor).expect("flags");
    let meta_ref = limnifs_core::parse_metadata_reference(&mut cursor).expect("meta ref");
    let raw = meta_ref.inline_metadata.expect("inline metadata");
    let blob = limnifs_core::parse_metadata_blob(&mut limnifs_core::ManifestCursor::new(&raw))
        .expect("blob");
    let root = blob.root_inode_number().expect("root");

    let snapshot_id = *adopted.merkle_root.as_bytes();
    let mut rev = VaultReverseIndex::default();
    rev.add_snapshot_with_dictionaries(snapshot_id, &blob, root, Some(&section))
        .expect("reverse index");
    assert!(
        rev.snapshot_dictionaries(0).contains(&dict_id),
        "the reverse index records the dictionary drop"
    );
    let plan = rev.prune_plan(&index, &[snapshot_id]);
    assert!(
        !plan.dead_drops.contains(&dict_id),
        "a kept snapshot's dictionary drop must not be pruned"
    );

    // The vault source decodes every seeded group and reads the files
    // back byte-exact.
    let source = limnifs_core::vault::VaultSlabSource::for_manifest(
        std::sync::Arc::new(index),
        image.parent().expect("image dir"),
        &adopted.thin_manifest,
    )
    .expect("resolve snapshot dictionaries");
    let map = limnifs_core::query::path_map(&blob, root).expect("path map");
    for (i, want) in expected.iter().enumerate() {
        let name = format!("group-{i:02}.txt");
        let inode_number = map
            .get(Path::new(&name))
            .unwrap_or_else(|| panic!("path {name}"))
            .inode_number;
        let inode = blob.inode_by_number(inode_number).expect("inode");
        let got = limnifs_core::live_tree::file_plaintext(inode, Some(&source))
            .expect("read through vault");
        assert_eq!(&got, want, "vault read byte-exact at {name}");
    }
}
