//! #533 — dictionary section v2: content-addressed dictionaries.
//!
//! The writer emits each trained dictionary as a normal drop
//! (plaintext = dictionary bytes, `DropId = BLAKE3(bytes)`, STORE,
//! `dict_id = NO_DICT`) and the manifest's dictionary section becomes
//! version 2: `version = 2 | dict_count | per dict: codec_id |
//! class_id | drop_id`. The commitment is transitive —
//! `ManifestRoot → slab_index → SlabId → slab bytes → dictionary drop
//! record → DropId → BLAKE3(dictionary bytes)` — and readers resolve v2
//! entries through the loaded slab store, verifying the `DropId`.
//! Version 1 (inline bytes) stays readable.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use limnifs_core::dictionary_section::{self, DictionaryEntry, ParsedDictionarySection};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::verify;
use limnifs_core::{
    hash_section, parse_feature_flags_section, parse_history, parse_manifest_header,
    parse_metadata_reference, parse_slab, parse_slab_index, CoreError, ManifestCursor,
};
use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let p = std::env::temp_dir().join(format!(
        "limnifs-dict-v2-{name}-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Log-like text with shared vocabulary (moderate internal
/// compressibility — the shape a trained dictionary pays on).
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

/// Shared 3 KiB non-printable binary block, identical across files:
/// 16-symbol alphabet (entropy ~4 bits, high bit set, no magic) so
/// the classifier lands on `Binary` and a trained dictionary pays by
/// matching the whole block in one reference.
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

/// Binary file = the shared block plus a per-file varied tail so every
/// file has a distinct `DropId`.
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

/// ZSTD-only writer config with dictionaries enabled and a low
/// training floor (the corpus is ~2 MiB sampled plaintext, above the
/// 1 MiB `MIN_DICT_TRAIN_BYTES` gate).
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

fn write_artifact_to(artifact: &WriteArtifact, manifest_path: &Path) {
    let dir = manifest_path.parent().expect("parent");
    std::fs::write(manifest_path, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar
            .locator
            .rsplit(['/', ':'])
            .next()
            .expect("metadata name");
        std::fs::write(dir.join(name), &sidecar.bytes).expect("metadata sidecar");
    }
}

fn build_image(
    temp: &Path,
    name: &str,
    cfg: &WriteConfig,
) -> (WriteArtifact, PathBuf, HashMap<String, Vec<u8>>) {
    let src = temp.join(format!("{name}-src"));
    let expected = stage_corpus(&src);
    let artifact = write_directory_with_config(&src, cfg).expect("write dictionary image");
    let image_dir = temp.join(format!("{name}-image"));
    std::fs::create_dir_all(&image_dir).expect("mkdir image dir");
    let manifest_path = image_dir.join("image.lim");
    write_artifact_to(&artifact, &manifest_path);
    (artifact, manifest_path, expected)
}

fn parse_section(manifest: &[u8]) -> ParsedDictionarySection {
    verify::dictionary_section_from_manifest(manifest)
        .expect("manifest walk")
        .expect("dictionary section present")
}

fn slab_index_of(manifest: &[u8]) -> limnifs_core::SlabIndex {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("meta_ref");
    parse_slab_index(&mut cursor).expect("slab_index")
}

/// Offset where the optional trailer begins on the default writer
/// path (right after history; no profile descriptor / EC / DMS).
fn trailer_offset(manifest: &[u8]) -> usize {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).expect("header");
    let flags = parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("meta_ref");
    parse_slab_index(&mut cursor).expect("slab_index");
    if flags.is_required(0x0001) || flags.get(0x0001).is_some() {
        let _ = limnifs_core::parse_ec_params(&mut cursor);
    }
    if flags.is_required(0x0002) || flags.get(0x0002).is_some() {
        let _ = limnifs_core::parse_dms_policy(&mut cursor);
    }
    let _ = parse_history(&mut cursor).expect("history");
    cursor.position()
}

fn drop_id_of(entry: &DictionaryEntry<'_>) -> [u8; 32] {
    match entry {
        DictionaryEntry::ByDropId { drop_id, .. } => **drop_id,
        DictionaryEntry::Inline { .. } => panic!("expected a v2 drop-id entry"),
    }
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

#[test]
fn dictionary_section_v2_is_content_addressed_and_reads_back() {
    let temp = workdir("roundtrip");
    let cfg = dict_config();
    let (artifact, manifest_path, expected) = build_image(&temp, "main", &cfg);

    // 1. The section is v2: (codec_id, class_id, drop_id) per dict,
    //    no inline bytes. Both trained classes (text, binary) list.
    let section = parse_section(&artifact.bytes);
    assert_eq!(section.version(), 2, "writer emits dictionary section v2");
    assert!(
        matches!(section, ParsedDictionarySection::ByDropId(_)),
        "v2 section carries drop ids, not inline bytes"
    );
    let entries = section.entries();
    assert_eq!(entries.len(), 2, "text + binary dictionaries");

    // 2. Each entry's drop exists in a slab, is a standalone STORE
    //    drop (dict_id = NO_DICT), and DropId == BLAKE3(dict bytes).
    let slab_index = slab_index_of(&artifact.bytes);
    let mut store = SlabStore::load_mmap(&manifest_path, &slab_index).expect("load store");
    for entry in &entries {
        let DictionaryEntry::ByDropId {
            codec_id, drop_id, ..
        } = *entry
        else {
            panic!("expected v2 entry, got {entry:?}");
        };
        assert_eq!(codec_id, limnifs_core::codec::CODEC_ZSTD);
        let (record, _slab_id) = store
            .drop_record(drop_id)
            .expect("dictionary drop exists in a slab");
        assert_eq!(
            record.dict_id,
            limnifs_core::drop_record::NO_DICT,
            "dictionary drop must decode standalone"
        );
        assert_eq!(
            record.representation.codec,
            limnifs_core::codec::CODEC_STORE,
            "dictionary drop is stored plain"
        );
        let plaintext = store
            .plaintext_for(drop_id)
            .expect("present")
            .expect("decodes");
        assert_eq!(
            hash_section(&plaintext),
            *drop_id,
            "DropId must equal BLAKE3(dictionary bytes)"
        );
    }

    // 3. Shared resolver + installer resolve v2 entries through the
    //    loaded store (DropId verified).
    let resolved =
        dictionary_section::resolve_dictionary_entries(&section, &|id| store.plaintext_for(id))
            .expect("resolve v2 entries");
    assert_eq!(resolved.len(), 2);
    dictionary_section::install_dictionaries(&mut store, &section).expect("install dicts");
    assert_eq!(store.dictionary_count(), 2);

    // 4. Every drop in the slabs verifies against its DropId (the
    //    verify --deep invariant), dictionary drops included, and the
    //    image really contains dictionary-aided drops.
    let ids: Vec<[u8; 32]> = store.drop_index_keys().copied().collect();
    let mut dict_aided = 0usize;
    for id in &ids {
        let (record, _) = store.drop_record(id).expect("indexed record");
        if record.dict_id != limnifs_core::drop_record::NO_DICT {
            dict_aided += 1;
        }
        let plaintext = store.plaintext_for(id).expect("present").expect("decodes");
        assert_eq!(
            hash_section(&plaintext),
            *id,
            "drop plaintext must hash to its DropId"
        );
    }
    assert!(dict_aided > 0, "image must contain dictionary-aided drops");

    // 5. Reader/writer Merkle parity: the section is an index with no
    //    Merkle slot — the root is unchanged and equals the writer's.
    assert_eq!(
        verify::manifest_root(&artifact.bytes).expect("root").root,
        artifact.merkle_root
    );

    // 6. A reader that resolves the v2 section from the slab store
    //    (ImageReader::open) reads every file byte-exact.
    let reader =
        ImageReader::open(&manifest_path, ReadConfig::default()).expect("ImageReader::open");
    for (path, bytes) in &expected {
        assert_eq!(&read_file_bytes(&reader, path), bytes, "round trip {path}");
    }

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn dictionary_image_write_is_deterministic() {
    let temp = workdir("determinism");
    let cfg = dict_config();
    let src = temp.join("src");
    let _expected = stage_corpus(&src);
    let first = write_directory_with_config(&src, &cfg).expect("first write");
    let second = write_directory_with_config(&src, &cfg).expect("second write");
    assert_eq!(
        first.bytes, second.bytes,
        "manifest bytes must be reproducible"
    );
    assert_eq!(first.slabs.len(), second.slabs.len(), "slab count");
    for (a, b) in first.slabs.iter().zip(second.slabs.iter()) {
        assert_eq!(a.id, b.id, "slab ids deterministic");
        assert_eq!(a.bytes, b.bytes, "slab bytes deterministic");
    }
    // Determinism is exercised on the dictionary-drop emission path:
    // the corpus is above the training floor, so the v2 section and
    // its drops are part of the compared bytes.
    let section = parse_section(&first.bytes);
    assert_eq!(section.version(), 2);
    assert!(
        !section.is_empty(),
        "written image carries the dictionary section"
    );

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn tampered_dictionary_drop_fails_closed() {
    let temp = workdir("tamper-drop");
    let cfg = dict_config();
    let (artifact, manifest_path, _expected) = build_image(&temp, "tamper", &cfg);
    let section = parse_section(&artifact.bytes);
    let entries = section.entries();
    let drop_id = drop_id_of(&entries[0]);

    let slab_index = slab_index_of(&artifact.bytes);
    let store = SlabStore::load_mmap(&manifest_path, &slab_index).expect("load store");
    let (record, slab_id) = store.drop_record(&drop_id).expect("dictionary drop record");
    let offset_in_window = record.offset_in_window;
    let len_in_window = record.len_in_window;
    // Windows refuses writes to a file with an open mapping (error
    // 1224), so the slab must be unmapped before it is rewritten.
    drop(store);

    // Flip one stored byte of the dictionary drop (a STORE drop, so
    // the stored window is the dictionary plaintext).
    let slab = artifact
        .slabs
        .iter()
        .find(|s| s.id == slab_id)
        .expect("owning slab");
    let mut slab_bytes = slab.bytes.clone();
    let view = parse_slab(&slab_bytes).expect("parse slab");
    let at = view.solid_window_offset() + usize::try_from(offset_in_window).expect("fits usize");
    assert!(at + usize::try_from(len_in_window).expect("fits usize") <= slab_bytes.len());
    slab_bytes[at] ^= 0x01;
    let slab_name = slab.locator.rsplit(['/', ':']).next().expect("slab name");
    std::fs::write(
        manifest_path.parent().expect("dir").join(slab_name),
        &slab_bytes,
    )
    .expect("rewrite slab");

    // The reader's dictionary install resolves the drop and verifies
    // BLAKE3(plaintext) == drop_id — the flipped byte breaks it.
    let mut store = SlabStore::load_mmap(&manifest_path, &slab_index).expect("reload store");
    let err = dictionary_section::install_dictionaries(&mut store, &section)
        .expect_err("tampered dictionary drop must fail closed");
    let CoreError::Corrupt { reason } = err else {
        panic!("expected Corrupt, got {err:?}");
    };
    assert!(
        reason.contains("commitment mismatch"),
        "expected a DropId commitment mismatch, got: {reason}"
    );
    drop(store);

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn swapped_dictionary_drop_ids_fail_closed() {
    let temp = workdir("swap");
    let cfg = dict_config();
    let (artifact, manifest_path, expected) = build_image(&temp, "swap", &cfg);
    let section = parse_section(&artifact.bytes);
    let entries = section.entries();
    assert_eq!(entries.len(), 2, "need two dictionaries to swap");
    let a_id = drop_id_of(&entries[0]);
    let b_id = drop_id_of(&entries[1]);
    assert_ne!(a_id, b_id, "the two trained dictionaries must differ");

    // Swap the two v2 entries' drop ids inside the manifest section.
    // The section is NOT root-committed, so this leaves the root (and
    // signature/anchor) untouched — the drop-level commitment is what
    // must catch it.
    let start = trailer_offset(&artifact.bytes);
    let mut tampered = artifact.bytes.clone();
    assert_eq!(
        tampered[start],
        limnifs_core::dictionary_section::DICTIONARY_SECTION_VERSION_V2
    );
    // Layout: version(1) count(1) then per entry codec(1) class(1) drop_id(32).
    tampered[start + 4..start + 36].copy_from_slice(&b_id);
    tampered[start + 38..start + 70].copy_from_slice(&a_id);
    std::fs::write(&manifest_path, &tampered).expect("write tampered manifest");

    let tampered_section = parse_section(&tampered);
    let slab_index = slab_index_of(&tampered);
    let mut store = SlabStore::load_mmap(&manifest_path, &slab_index).expect("load store");
    // Each swapped id still names a real drop whose bytes hash to it,
    // so the dictionary DropId check itself passes.
    dictionary_section::install_dictionaries(&mut store, &tampered_section)
        .expect("swapped ids still verify against the drops they name");

    // Dictionary-aided drops now decode against the wrong dictionary:
    // either the decode errors, or the plaintext no longer hashes to
    // its own DropId (verify --deep fails closed).
    let ids: Vec<[u8; 32]> = store.drop_index_keys().copied().collect();
    let mut checked = 0usize;
    for id in &ids {
        let (record, _) = store.drop_record(id).expect("record");
        if record.dict_id == limnifs_core::drop_record::NO_DICT {
            continue;
        }
        if let Ok(plaintext) = store.plaintext_for(id).expect("present") {
            assert_ne!(
                hash_section(&plaintext),
                *id,
                "swapped dictionaries must not decode a drop to valid plaintext"
            );
        }
        checked += 1;
    }
    assert!(checked > 0, "expected dictionary-aided drops");

    // The untampered image still reads every file byte-exact (the
    // failure above is caused by the swap alone): rewrite the clean
    // manifest and read it.
    let clean_dir = temp.join("clean-image");
    std::fs::create_dir_all(&clean_dir).expect("mkdir");
    let clean_manifest = clean_dir.join("image.lim");
    write_artifact_to(&artifact, &clean_manifest);
    let clean_reader = ImageReader::open(&clean_manifest, ReadConfig::default()).expect("open");
    for (path, bytes) in &expected {
        assert_eq!(
            &read_file_bytes(&clean_reader, path),
            bytes,
            "untampered round trip {path}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn v1_inline_dictionary_section_still_installs() {
    let temp = workdir("v1");
    let cfg = dict_config();
    let (artifact, manifest_path, expected) = build_image(&temp, "v1", &cfg);
    let section = parse_section(&artifact.bytes);

    // Resolve the v2 entries to concrete dictionary bytes, then
    // hand-build a v1 (inline) section from them.
    let slab_index = slab_index_of(&artifact.bytes);
    let store = SlabStore::load_mmap(&manifest_path, &slab_index).expect("load store");
    let dicts =
        dictionary_section::resolve_dictionary_entries(&section, &|id| store.plaintext_for(id))
            .expect("resolve v2 entries");
    assert_eq!(dicts.len(), 2);
    let v1 = limnifs_core::dictionary_section::DictionarySection {
        version: limnifs_core::dictionary_section::DICTIONARY_SECTION_VERSION,
        dicts,
    };
    let mut v1_bytes = Vec::new();
    limnifs_core::dictionary_section::encode_dictionary_section(&v1, &mut v1_bytes);

    // v1 parsing is unchanged byte-for-byte: the legacy v1 parser
    // round-trips the hand-built section exactly.
    let mut cursor = ManifestCursor::new(&v1_bytes);
    let parsed_v1 = limnifs_core::dictionary_section::parse_dictionary_section(&mut cursor)
        .expect("v1 section parses");
    assert_eq!(parsed_v1, v1);
    assert_eq!(cursor.position(), v1_bytes.len());

    // Splice the v1 section in place of the v2 section (the
    // dictionary section is the manifest tail on the default path).
    let start = trailer_offset(&artifact.bytes);
    let mut v1_manifest = artifact.bytes[..start].to_vec();
    v1_manifest.extend_from_slice(&v1_bytes);
    std::fs::write(&manifest_path, &v1_manifest).expect("write v1 manifest");

    let parsed = parse_section(&v1_manifest);
    assert_eq!(parsed.version(), 1, "reader sees the v1 inline section");
    assert!(
        matches!(parsed, ParsedDictionarySection::Inline(_)),
        "v1 section parses as inline entries"
    );
    assert_eq!(parsed.len(), 2);

    // The reader still installs it and decodes every file byte-exact.
    let mut store = SlabStore::load_mmap(&manifest_path, &slab_index).expect("reload store");
    dictionary_section::install_dictionaries(&mut store, &parsed).expect("install v1 dicts");
    assert_eq!(store.dictionary_count(), 2);
    let reader = ImageReader::open(&manifest_path, ReadConfig::default()).expect("open v1 image");
    for (path, bytes) in &expected {
        assert_eq!(
            &read_file_bytes(&reader, path),
            bytes,
            "v1 round trip {path}"
        );
    }

    // Dictionary section bytes (either version) carry no Merkle slot:
    // the root is unchanged by the splice.
    assert_eq!(
        verify::manifest_root(&v1_manifest).expect("root").root,
        artifact.merkle_root
    );

    let _ = std::fs::remove_dir_all(&temp);
}
