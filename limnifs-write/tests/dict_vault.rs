//! #536 — flat-vault reads of dictionary-bearing snapshots.
//!
//! A snapshot's dictionary section survives `rewrite_as_thin` verbatim,
//! and a version-2 section names ordinary content-addressed drops that
//! live in the vault's own slabs (registered like any other drop). This
//! covers the read side: `VaultSlabSource` resolves those entries out of
//! the vault, verifies `BLAKE3(bytes) == drop_id`, installs the table
//! into every slab store it opens, and dict-aided drops decode. Also
//! covered: a refcount prune keeps a kept snapshot's dictionary drops.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::dictionary_section::{DictionaryEntry, ParsedDictionarySection};
use limnifs_core::drop_registry::DropRegistry;
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::slab_source::SlabSource;
use limnifs_core::vault::{VaultReverseIndex, VaultSlabSource, VaultStore};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, parse_slab, parse_slab_index, query, verify, ManifestCursor,
    MetadataBlob,
};
use limnifs_write::{commit_vault_snapshot, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-dict-vault-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Log-like text with shared vocabulary (same corpus shape as
/// `dict_section_v2.rs`, which is known to train a dictionary).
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

/// Shared 3 KiB non-printable binary block, identical across files
/// (same corpus shape as `dict_section_v2.rs`).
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
        expected.insert(name, content);
    }
    for i in 0..60 {
        let content = binary_content(i);
        let name = format!("bin-{i:03}.dat");
        std::fs::write(root.join(&name), &content).expect("write binary");
        expected.insert(name, content);
    }
    expected
}

/// ZSTD-only vault config with dictionaries enabled and a low training
/// floor (the corpus is ~2 MiB sampled plaintext, above the 1 MiB
/// `MIN_DICT_TRAIN_BYTES` gate).
fn dict_vault_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.defaults.text_codec = "zstd".into();
    cfg.defaults.binary_codec = "zstd".into();
    cfg.tournament.codecs = vec!["zstd".to_owned()];
    cfg.dictionaries.enabled = true;
    cfg.dictionaries.min_class_size = 20;
    cfg.dictionaries.max_dict_size = 4096;
    cfg
}

/// Thin manifest: empty slab index, inline metadata (the vault holds the
/// slabs and the metadata sidecar is written next to them).
fn parse_thin_blob(manifest: &[u8]) -> (MetadataBlob, u64) {
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    assert!(
        slab_index.is_empty(),
        "thin manifest must carry an empty slab index"
    );
    let raw = meta_ref.inline_metadata.expect("inline metadata");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&raw)).expect("blob");
    let root = blob.root_inode_number().expect("root");
    (blob, root)
}

fn dictionary_section_of(manifest: &[u8]) -> ParsedDictionarySection {
    verify::dictionary_section_from_manifest(manifest)
        .expect("manifest walk")
        .expect("thin manifest carries the dictionary section")
}

fn dictionary_drop_ids(section: &ParsedDictionarySection) -> Vec<[u8; 32]> {
    section
        .entries()
        .into_iter()
        .map(|entry| match entry {
            DictionaryEntry::ByDropId { drop_id, .. } => *drop_id,
            DictionaryEntry::Inline { .. } => panic!("expected a v2 drop-id entry"),
        })
        .collect()
}

/// Every `(drop_id, dict_id)` record across the vault's slabs, read
/// straight off disk (the vault sidecars stay ordinary slabs).
fn vault_drop_records(vault: &VaultStore, dir: &Path) -> Vec<([u8; 32], u8)> {
    let mut out = Vec::new();
    for slab_id in vault.index.slab_ids() {
        let record = vault.index.slab_record(&slab_id).expect("slab record");
        let name = local_sidecar_name(&record.locators[0]).expect("local locator");
        let bytes = std::fs::read(dir.join(name)).expect("slab sidecar");
        let view = parse_slab(&bytes).expect("parse vault slab");
        for drop in view.drop_records() {
            out.push((*drop.drop_id.as_bytes(), drop.dict_id));
        }
    }
    out
}

fn file_plaintext(source: &VaultSlabSource, blob: &MetadataBlob, root: u64, file: &str) -> Vec<u8> {
    let map = query::path_map(blob, root).expect("path map");
    let inode_number = map.get(Path::new(file)).expect("path").inode_number;
    let inode = blob.inode_by_number(inode_number).expect("inode");
    limnifs_core::live_tree::file_plaintext(inode, Some(source)).expect("read through vault")
}

/// One committed dictionary-bearing vault snapshot, plus the derived
/// facts the tests assert against.
struct VaultFixture {
    work: PathBuf,
    vault_dir: PathBuf,
    thin_manifest: Vec<u8>,
    snapshot_id: [u8; 32],
    section: ParsedDictionarySection,
    /// The snapshot's dictionary drop ids (dictionary section v2).
    dict_drops: Vec<[u8; 32]>,
    /// Vault drops whose record carries a `dict_id` (the ones that need
    /// the resolved table to decode).
    dict_aided: Vec<[u8; 32]>,
    /// Every `(drop_id, dict_id)` in the vault's slabs.
    records: Vec<([u8; 32], u8)>,
    blob: MetadataBlob,
    root: u64,
    expected: HashMap<String, Vec<u8>>,
}

impl VaultFixture {
    /// Commit the corpus into a fresh vault and checkpoint it.
    fn build(name: &str) -> Self {
        let work = workdir(name);
        let vault_dir = work.join("vault");
        let tree = work.join("tree");
        let expected = stage_corpus(&tree);

        let mut vault = VaultStore::open(&vault_dir).expect("open vault");
        let snap =
            commit_vault_snapshot(&mut vault, &tree, None, &dict_vault_config()).expect("snapshot");
        vault.checkpoint().expect("checkpoint");
        drop(vault);

        // The thin manifest still carries the dictionary section (the
        // trailer survives `rewrite_as_thin` verbatim), as v2 drop ids.
        let section = dictionary_section_of(&snap.thin_manifest);
        assert_eq!(section.version(), 2, "vault snapshot keeps a v2 section");
        let dict_drops = dictionary_drop_ids(&section);
        assert!(!dict_drops.is_empty(), "snapshot must train a dictionary");
        let (blob, root) = parse_thin_blob(&snap.thin_manifest);

        let reopened = VaultStore::open(&vault_dir).expect("reopen vault");
        let records = vault_drop_records(&reopened, &vault_dir);
        // Every dictionary drop is a normal vault drop: registered in the
        // index, and present in a vault slab as a standalone NO_DICT drop.
        for id in &dict_drops {
            let record = records
                .iter()
                .find(|(drop_id, _)| drop_id == id)
                .unwrap_or_else(|| panic!("dictionary drop must live in a vault slab"));
            assert_eq!(
                record.1,
                limnifs_core::drop_record::NO_DICT,
                "dictionary drop decodes standalone"
            );
            assert!(
                reopened.index.contains(id),
                "dictionary drop is registered like any slab drop"
            );
        }
        let dict_aided: Vec<[u8; 32]> = records
            .iter()
            .filter(|(_, dict_id)| *dict_id != limnifs_core::drop_record::NO_DICT)
            .map(|(drop_id, _)| *drop_id)
            .collect();
        assert!(
            !dict_aided.is_empty(),
            "the vault snapshot must contain dictionary-aided drops"
        );

        Self {
            work,
            vault_dir,
            thin_manifest: snap.thin_manifest,
            snapshot_id: *snap.merkle_root.as_bytes(),
            section,
            dict_drops,
            dict_aided,
            records,
            blob,
            root,
            expected,
        }
    }

    fn store(&self) -> VaultStore {
        VaultStore::open(&self.vault_dir).expect("reopen vault")
    }

    fn index(&self) -> Arc<limnifs_core::vault::VaultIndex> {
        Arc::new(
            limnifs_core::vault::VaultIndex::deserialize(&self.store().index.serialize())
                .expect("round-trip index"),
        )
    }

    fn cleanup(&self) {
        let _ = std::fs::remove_dir_all(&self.work);
    }
}

#[test]
fn vault_snapshot_decodes_dict_aided_drops() {
    let fixture = VaultFixture::build("read");
    let index = fixture.index();

    // Dictionary-free source (the pre-#536 behaviour): a dict-aided drop
    // is present but cannot decode — it fails closed instead of
    // returning garbage.
    let bare = VaultSlabSource::new(Arc::clone(&index), &fixture.vault_dir);
    let bare_read = bare
        .plaintext_for(&fixture.dict_aided[0])
        .expect("drop is in the vault");
    let err = bare_read.expect_err("no dictionary table installed");
    assert!(
        err.to_string().contains("no dictionary_section provided"),
        "unexpected error: {err}"
    );

    // `for_manifest` resolves the v2 entries out of the vault's own
    // slabs (DropId verified) and installs the table.
    let source = VaultSlabSource::for_manifest(
        Arc::clone(&index),
        &fixture.vault_dir,
        &fixture.thin_manifest,
    )
    .expect("resolve snapshot dictionaries");
    assert_eq!(source.dictionary_count(), fixture.section.len());

    // Every file extracts byte-exact through the vault source — the
    // dictionary-aided ones included.
    for (name, bytes) in &fixture.expected {
        assert_eq!(
            &file_plaintext(&source, &fixture.blob, fixture.root, name),
            bytes,
            "vault read must be byte-exact at {name}"
        );
    }

    // `verify --deep` invariant through the vault source: every drop in
    // the snapshot decodes and hashes to its own DropId.
    for (drop_id, _) in &fixture.records {
        limnifs_core::verify::verify_drop(&source, &limnifs_format::DropId::from_bytes(*drop_id))
            .expect("every vault drop verifies");
    }

    fixture.cleanup();
}

#[test]
fn vault_prune_keeps_a_snapshot_dictionary_drops() {
    let fixture = VaultFixture::build("prune");
    let mut store = fixture.store();

    // A dictionary-aware reverse index counts the snapshot's dictionary
    // drops as referenced, so a prune that keeps the snapshot keeps them.
    let mut rev = VaultReverseIndex::default();
    rev.add_snapshot_with_dictionaries(
        fixture.snapshot_id,
        &fixture.blob,
        fixture.root,
        Some(&fixture.section),
    )
    .expect("reverse index");
    for id in &fixture.dict_drops {
        assert!(
            rev.snapshot_dictionaries(0).contains(id),
            "the reverse index records the snapshot's dictionary drops"
        );
    }
    let plan = rev.prune_plan(&store.index, &[fixture.snapshot_id]);
    for id in &fixture.dict_drops {
        assert!(
            !plan.dead_drops.contains(id),
            "a kept snapshot's dictionary drop must not be pruned"
        );
    }

    // Without the dictionary section the same walk plans the dictionary
    // drops dead — which is why `add_snapshot_with_dictionaries` exists.
    let mut naive = VaultReverseIndex::default();
    naive
        .add_snapshot(fixture.snapshot_id, &fixture.blob, fixture.root)
        .expect("reverse index without dictionaries");
    let naive_plan = naive.prune_plan(&store.index, &[fixture.snapshot_id]);
    assert!(
        fixture
            .dict_drops
            .iter()
            .any(|id| naive_plan.dead_drops.contains(id)),
        "a section-unaware refcount walk prunes the dictionary drops"
    );

    // Committing the dictionary-aware plan leaves the snapshot readable.
    store
        .apply_prune(&plan.dead_drops, &plan.dead_slabs)
        .expect("commit prune");
    for id in &fixture.dict_drops {
        assert!(store.index.contains(id), "dictionary drop survived prune");
    }
    let index = Arc::new(
        limnifs_core::vault::VaultIndex::deserialize(&store.index.serialize())
            .expect("round-trip index"),
    );
    let after_prune =
        VaultSlabSource::for_manifest(index, &fixture.vault_dir, &fixture.thin_manifest)
            .expect("resolve after prune");
    for (name, bytes) in &fixture.expected {
        assert_eq!(
            &file_plaintext(&after_prune, &fixture.blob, fixture.root, name),
            bytes,
            "post-prune vault read must be byte-exact at {name}"
        );
    }

    fixture.cleanup();
}

/// A tampered vault dictionary drop fails closed on install: the v2
/// entry's `DropId` is checked against `BLAKE3(plaintext)` before any
/// dictionary reaches a slab store.
#[test]
fn tampered_vault_dictionary_drop_fails_closed() {
    let fixture = VaultFixture::build("tamper");
    let target = fixture.dict_drops[0];

    // Flip one byte of the dictionary drop's stored window (a STORE drop,
    // so the window IS the dictionary plaintext).
    let store = fixture.store();
    let slab_id = store
        .index
        .slab_of(&target)
        .expect("dictionary drop is registered");
    let record = store.index.slab_record(&slab_id).expect("slab record");
    let name = local_sidecar_name(&record.locators[0]).expect("local locator");
    let path = fixture.vault_dir.join(name);
    let mut bytes = std::fs::read(&path).expect("slab sidecar");
    let view = parse_slab(&bytes).expect("parse slab");
    let drop = view
        .drop_records()
        .iter()
        .find(|d| d.drop_id.as_bytes() == &target)
        .expect("dictionary drop record");
    let at =
        view.solid_window_offset() + usize::try_from(drop.offset_in_window).expect("fits usize");
    bytes[at] ^= 0x01;
    std::fs::write(&path, &bytes).expect("rewrite slab");

    let index = fixture.index();
    let Err(err) = VaultSlabSource::for_manifest(index, &fixture.vault_dir, &fixture.thin_manifest)
    else {
        panic!("tampered dictionary drop must fail closed");
    };
    assert!(
        err.to_string().contains("commitment mismatch"),
        "expected a DropId commitment mismatch, got: {err}"
    );

    fixture.cleanup();
}
