//! #557 — cross-group LZMA preset-dictionary seeding.
//!
//! A `max-ratio` write of a multi-group corpus seeds each solid group
//! after the first with the previous group's plaintext as the LZMA
//! preset dictionary: the group drop carries a `dict_id` and the
//! manifest's dictionary section is version 3 (a prefix entry names
//! the source group drop). The reader resolves the prefix lazily from
//! the source drop's plaintext (BLAKE3-verified) and decodes every
//! file back byte-exact. Writes stay reproducible, and a tampered
//! section fails closed.

use std::path::{Path, PathBuf};

use limnifs_core::dictionary_section::ParsedDictionarySection;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_core::verify;
use limnifs_write::{profile, write_directory_with_config, WriteArtifact, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "limnifs-557-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Text with a large shared vocabulary and per-group drift: the
/// groups are distinct (their chunk `DropId`s differ, so they are not
/// deduplicated) but share the vocabulary's frequency profile — the
/// word dictionaries match, so the warm-started token stream finds
/// matches in the previous group's payload (enwik9-like).
fn group_text(seed: u64, bytes: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    let vocab: Vec<String> = (0..4096).map(|i| format!("term{i:04x}")).collect();
    let tags = [
        "<PAGE>", "<TITLE>", "<NOTE>", "<TEXT>", "</PAGE>", "</TITLE>", "</NOTE>",
    ];
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = String::with_capacity(bytes + 256);
    let mut line = 0usize;
    while out.len() < bytes {
        let first = next();
        let second = next();
        // Product distribution: small indices (the common words) are
        // sampled more often, like natural text.
        let pick = |value: u64| -> &str {
            &vocab[usize::try_from((value % 64) * ((value >> 6) % 64)).unwrap_or(0)]
        };
        let tag = tags[usize::try_from(first % 7).unwrap_or(0)];
        let _ = writeln!(
            out,
            "{tag} {w1} {w2} {w3} {w4} {w5} id={line} {w6} {w7} {w8} {w9} {w10} {tag}",
            w1 = pick(first >> 8),
            w2 = pick(second),
            w3 = pick(second >> 8),
            w4 = pick(first >> 20),
            w5 = pick(second >> 16),
            w6 = pick(first >> 32),
            w7 = pick(second >> 24),
            w8 = pick(first >> 40),
            w9 = pick(second >> 32),
            w10 = pick(next()),
        );
        line += 1;
    }
    out.truncate(bytes);
    out.into_bytes()
}

fn scene(root: &Path, groups: usize, group_bytes: usize) -> Vec<Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir src");
    let mut expected = Vec::with_capacity(groups);
    for g in 0..groups {
        let data = group_text(u64::try_from(g + 1).expect("seed"), group_bytes);
        std::fs::write(root.join(format!("group-{g:02}.txt")), &data).expect("write");
        expected.push(data);
    }
    expected
}

fn small_group_config() -> WriteConfig {
    let mut cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    cfg.solid_group_bytes = 256 * 1024;
    // Short-circuit ratio: keep the tournament to the xz-family codec
    // (xml-xform) so the warm-start competition is exercised quickly.
    cfg.codec_tunables.xz.dict_size_mb = 16;
    cfg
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

#[test]
fn multi_group_write_emits_v3_prefix_entries_and_reads_back() {
    let temp = workdir("roundtrip");
    let src = temp.join("src");
    let expected = scene(&src, 3, 250 * 1024);
    let cfg = small_group_config();
    let art = write_directory_with_config(&src, &cfg).expect("write");

    let section = dictionary_section(&art.bytes).expect("dictionary section emitted");
    assert!(
        section.has_prefix_sources(),
        "at least one warm-start prefix entry"
    );
    let ParsedDictionarySection::ByDropId(entries) = &section else {
        panic!("expected drop-id entries, got {section:?}");
    };
    // The section bytes carry the version-3 tag (re-encode and find).
    let mut encoded = Vec::new();
    limnifs_core::dictionary_section::encode_dictionary_section_v3(entries, &mut encoded);
    assert!(
        art.bytes
            .windows(encoded.len())
            .any(|w| w == encoded.as_slice()),
        "manifest carries the version-3 dictionary section"
    );
    // Every prefix entry names a drop that exists in the image's slabs.
    let mut drop_ids: Vec<[u8; 32]> = Vec::new();
    let mut warm_drops: Vec<u8> = Vec::new();
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        for record in view.drop_records() {
            drop_ids.push(*record.drop_id.as_bytes());
            if record.dict_id != limnifs_core::drop_record::NO_DICT {
                warm_drops.push(record.dict_id);
                assert_eq!(record.flags & limnifs_core::seekable::DROP_FLAG_SEEKABLE, 0);
            }
        }
    }
    let mut prefix_entries = 0usize;
    for entry in entries {
        if entry.codec_id == limnifs_core::codec::CODEC_ZSTD {
            continue;
        }
        prefix_entries += 1;
        assert!(
            limnifs_core::codec::supports_prefix(entry.codec_id),
            "entry codec 0x{:02X} is prefix-capable",
            entry.codec_id
        );
        assert!(
            drop_ids.contains(&entry.drop_id),
            "prefix source drop is present in the image"
        );
    }
    assert!(
        prefix_entries >= 1,
        "warm-start groups were seeded: {prefix_entries}"
    );
    assert!(!warm_drops.is_empty(), "a group drop carries a dict_id");

    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/group-{i:02}.txt"));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
    // A full verification pass also decodes the warm drops.
    let report = verify::manifest_root(&art.bytes).expect("root");
    assert_eq!(report.root, art.merkle_root);
    let mut store = limnifs_core::slab_store::SlabStore::from_bytes(
        art.slabs.iter().map(|s| s.bytes.clone()).collect(),
    )
    .expect("store");
    if let Some(section) = dictionary_section(&art.bytes) {
        limnifs_core::dictionary_section::install_dictionaries(&mut store, &section)
            .expect("install dictionaries");
    }
    for id in &drop_ids {
        let plain = store
            .plaintext_for(id)
            .expect("drop present")
            .expect("decode");
        assert_eq!(limnifs_core::hash_section(&plain), *id);
    }
}

#[test]
fn warm_start_write_is_reproducible() {
    let temp = workdir("reproducible");
    let src = temp.join("src");
    scene(&src, 2, 200 * 1024);
    let cfg = small_group_config();
    let a = write_directory_with_config(&src, &cfg).expect("write a");
    let b = write_directory_with_config(&src, &cfg).expect("write b");
    assert_eq!(a.bytes, b.bytes, "manifest byte-identical");
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (x, y) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(x.bytes, y.bytes, "slab bytes byte-identical");
    }
}

#[test]
fn a_single_group_emits_no_prefix_entries() {
    let temp = workdir("single");
    let src = temp.join("src");
    scene(&src, 1, 64 * 1024);
    let cfg = small_group_config();
    let art = write_directory_with_config(&src, &cfg).expect("write");
    if let Some(section) = dictionary_section(&art.bytes) {
        assert!(
            !section.has_prefix_sources(),
            "a single group cannot be warm-started"
        );
    }
}

#[test]
fn adopted_manifest_reads_warm_groups_through_vault_source() {
    use std::sync::Arc;

    use limnifs_core::vault::{adopt_manifest, VaultIndex, VaultSlabSource};
    use limnifs_core::{
        parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
        parse_metadata_reference, parse_slab_index, ManifestCursor,
    };

    let temp = workdir("vault");
    let src = temp.join("src");
    let expected = scene(&src, 3, 250 * 1024);
    let cfg = small_group_config();
    let art = write_directory_with_config(&src, &cfg).expect("write");
    let image = materialize(&temp.join("image"), &art);
    let image_dir = image.parent().expect("image dir").to_path_buf();

    // Adopt the warm-group image into a vault: the thin manifest keeps
    // the version-3 dictionary section and the slabs stay in place.
    let mut index = VaultIndex::new();
    let adopted = adopt_manifest(&image, &mut index).expect("adopt");
    let section = dictionary_section(&adopted.thin_manifest).expect("v3 section survives adoption");
    assert!(section.has_prefix_sources());

    let mut cursor = ManifestCursor::new(&adopted.thin_manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    assert!(slab_index.is_empty(), "thin manifest");
    let raw = meta_ref.inline_metadata.expect("inline metadata");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw)).expect("blob");
    let root = blob.root_inode_number().expect("root");

    let source = VaultSlabSource::for_manifest(Arc::new(index), &image_dir, &adopted.thin_manifest)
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
        assert_eq!(&got, want, "vault read must be byte-exact at {name}");
    }
}

#[test]
fn deepen_reads_warm_groups_through_prefix_sources() {
    let temp = workdir("deepen");
    let src = temp.join("src");
    let expected = scene(&src, 3, 250 * 1024);
    let cfg = small_group_config();
    let art = write_directory_with_config(&src, &cfg).expect("write");
    let slabs: Vec<Vec<u8>> = art.slabs.iter().map(|s| s.bytes.clone()).collect();
    let slab_refs: Vec<&[u8]> = slabs.iter().map(Vec::as_slice).collect();
    let target = profile::select(profile::MAX_SPEED).expect("max-speed profile");
    let result =
        limnifs_write::deepen::deepen_image(&art.bytes, &slab_refs, &target, Some("max-speed"))
            .expect("deepen decodes the warm-started groups");
    let mut deepened = art.clone();
    deepened.bytes = result.manifest_bytes;
    deepened.slabs = result.slabs;
    let image = materialize(&temp.join("image"), &deepened);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open deepened");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/group-{i:02}.txt"));
        assert_eq!(&got, want, "deepened file {i} reads back byte-exact");
    }
}

#[test]
fn tampering_a_prefix_source_fails_closed() {
    let temp = workdir("tamper");
    let src = temp.join("src");
    let expected = scene(&src, 3, 250 * 1024);
    let cfg = small_group_config();
    let art = write_directory_with_config(&src, &cfg).expect("write");
    let section = dictionary_section(&art.bytes).expect("section");
    let ParsedDictionarySection::ByDropId(entries) = &section else {
        panic!("expected drop-id entries");
    };
    let idx = entries
        .iter()
        .position(|e| limnifs_core::codec::supports_prefix(e.codec_id))
        .expect("prefix entry");

    // Locate the section bytes by re-encoding the parsed entries (the
    // section has no Merkle slot, so flipping a source drop id leaves
    // the manifest root unchanged — the read must fail closed at the
    // missing source drop).
    let mut encoded = Vec::new();
    limnifs_core::dictionary_section::encode_dictionary_section_v3(entries, &mut encoded);
    let start = art
        .bytes
        .windows(encoded.len())
        .position(|w| w == encoded.as_slice())
        .expect("section bytes present in the manifest");
    let mut tampered = art.bytes.clone();
    // entry layout: codec_id(1) class_id(1) drop_id(32)
    tampered[start + 2 + idx * 34 + 2] ^= 0xFF;
    let mut tampered_art = art.clone();
    tampered_art.bytes = tampered;
    let image = materialize(&temp.join("tampered"), &tampered_art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    // The source drop id no longer resolves: decoding the warm group
    // must fail (fail closed), not return garbage.
    let mut failed = false;
    for (i, _) in expected.iter().enumerate() {
        let file = reader.file(&format!("/group-{i:02}.txt")).expect("file");
        let size = usize::try_from(file.size()).expect("size fits usize");
        let mut buf = vec![0u8; size];
        let mut done = 0usize;
        while done < buf.len() {
            match file.read_at(u64::try_from(done).expect("fits u64"), &mut buf[done..]) {
                Ok(n) if n > 0 => done += n,
                Ok(_) => break,
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            break;
        }
    }
    assert!(failed, "tampered prefix source fails the read");
}
