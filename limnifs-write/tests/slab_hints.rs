//! Slab-hints integration (#319, spec §5.11): tiered placement hints
//! round-trip through the writer/reader, survive layering, and keep
//! v1 Merkle-root parity unchanged.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use limnifs_core::slab_source::SlabSource;
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab_index,
    verify, ManifestCursor, SlabHintEntry, FEATURE_FLAG_SLAB_HINTS, ROLE_DATA, ROLE_PARITY,
    STORAGE_CLASS_COLD, STORAGE_CLASS_WARM,
};
use limnifs_write::slab_hints::SlabHintClassifier;
use limnifs_write::{write_directory_with_config, write_layer, WriteArtifact, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limnifs-hints-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn write_artifact(artifact: &WriteArtifact, manifest: &Path) {
    let dir = manifest.parent().expect("parent");
    std::fs::write(manifest, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
}

fn pseudorandom(seed: u32, len: usize) -> Vec<u8> {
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

#[test]
fn tiered_image_round_trips_and_declares_optional_flag() {
    let work = workdir("tiered");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("a.bin"), pseudorandom(1, 120_000)).expect("a");
    std::fs::write(tree.join("b.bin"), pseudorandom(2, 120_000)).expect("b");

    let mut cfg = WriteConfig::default_v0_1();
    cfg.slab_hints = Some(SlabHintClassifier(Arc::new(|slab_id, len| {
        Some(SlabHintEntry {
            slab_id: *slab_id,
            storage_class: STORAGE_CLASS_COLD,
            role: ROLE_DATA,
            slab_len: len,
            hint: "glacier-deep:us-west-2".into(),
        })
    })));
    let artifact = write_directory_with_config(&tree, &cfg).expect("write");
    let manifest = work.join("image.lim");
    write_artifact(&artifact, &manifest);

    // Feature flag 0x0003 is declared OPTIONAL (so v1 readers skip
    // the hints section without failing).
    let mut cursor = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    let flags = parse_feature_flags_section(&mut cursor).expect("flags");
    let flag = flags.get(FEATURE_FLAG_SLAB_HINTS).expect("flag 0x0003");
    assert!(
        !flag.required,
        "slab-hints flag must be optional for v1 compat"
    );

    // Merkle root matches writer bit-for-bit, zero extra bytes.
    let report = verify::manifest_root(&artifact.bytes).expect("root");
    assert_eq!(report.root, artifact.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);

    // Hints round-trip verbatim.
    let hints = verify::slab_hints_from_manifest(&artifact.bytes)
        .expect("walk")
        .expect("hints");
    assert_eq!(hints.len(), artifact.slabs.len());
    for (slab, entry) in artifact.slabs.iter().zip(&hints.entries) {
        assert_eq!(entry.slab_id, slab.id);
        assert_eq!(entry.storage_class, STORAGE_CLASS_COLD);
        assert_eq!(entry.role, ROLE_DATA);
        assert_eq!(entry.slab_len, slab.bytes.len() as u64);
        assert_eq!(entry.hint, "glacier-deep:us-west-2");
        assert!(entry.is_restore_required());
    }

    // SlabStore answers read_range and storage_class.
    parse_metadata_reference(&mut cursor).expect("meta");
    let index = parse_slab_index(&mut cursor).expect("index");
    let mut store = SlabStore::load_mmap(&manifest, &index).expect("store");
    store.set_hints(hints);
    let s0 = &artifact.slabs[0];
    assert_eq!(store.storage_class(&s0.id), Some(STORAGE_CLASS_COLD));
    let win = store
        .read_range(&s0.id, 0, 4)
        .expect("supported")
        .expect("read");
    assert_eq!(win, b"LIM1");
}

#[test]
fn hints_survive_layering_and_keep_delta_root_parity() {
    let work = workdir("layer");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join("base.bin"), pseudorandom(11, 150_000)).expect("base");

    // Base image: annotated as cold / glacier.
    let mut base_cfg = WriteConfig::default_v0_1();
    base_cfg.slab_hints = Some(SlabHintClassifier(Arc::new(|slab_id, len| {
        Some(SlabHintEntry {
            slab_id: *slab_id,
            storage_class: STORAGE_CLASS_COLD,
            role: ROLE_DATA,
            slab_len: len,
            hint: "glacier:eu-central-1".into(),
        })
    })));
    let base = write_directory_with_config(&tree, &base_cfg).expect("base write");
    let base_path = work.join("base.lim");
    write_artifact(&base, &base_path);

    // Layer: add a new file, classify new slabs as warm / parity-tag.
    std::fs::write(tree.join("added.bin"), pseudorandom(22, 150_000)).expect("added");
    let mut layer_cfg = WriteConfig::default_v0_1();
    layer_cfg.carry_forward = true;
    layer_cfg.slab_hints = Some(SlabHintClassifier(Arc::new(|slab_id, len| {
        Some(SlabHintEntry {
            slab_id: *slab_id,
            storage_class: STORAGE_CLASS_WARM,
            role: ROLE_PARITY,
            slab_len: len,
            hint: "s3-ia:us-east-1".into(),
        })
    })));
    let layer = write_layer(&base_path, &tree, &layer_cfg).expect("layer write");

    // Delta-linkage stays at the manifest tail, so root matches writer
    // exactly even with slab hints sitting before delta.
    let report = verify::manifest_root(&layer.bytes).expect("layer root");
    assert_eq!(report.root, layer.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);

    // Verify BOTH the layer's fresh slab AND the carried base slab
    // appear in the layer's slab-hints trailer.
    let mut cursor = ManifestCursor::new(&layer.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    let flags = parse_feature_flags_section(&mut cursor).expect("flags");
    assert!(flags.get(FEATURE_FLAG_SLAB_HINTS).is_some());
    parse_metadata_reference(&mut cursor).expect("meta");
    parse_slab_index(&mut cursor).expect("index");
    limnifs_core::parse_history(&mut cursor).expect("history");
    let trailer = &layer.bytes[cursor.position()..];
    let mut tcur = ManifestCursor::new(trailer);
    let parsed = limnifs_core::parse_slab_hints(&mut tcur).expect("layer hints");

    let base_sid = base.slabs[0].id;
    let layer_sid = layer.slabs[0].id;
    assert_ne!(base_sid, layer_sid, "distinct slabs");
    let base_entry = parsed.find(&base_sid).expect("base hint carried");
    assert_eq!(base_entry.storage_class, STORAGE_CLASS_COLD);
    assert_eq!(base_entry.hint, "glacier:eu-central-1");

    let layer_entry = parsed.find(&layer_sid).expect("layer hint present");
    assert_eq!(layer_entry.storage_class, STORAGE_CLASS_WARM);
    assert_eq!(layer_entry.role, ROLE_PARITY);
    assert_eq!(layer_entry.hint, "s3-ia:us-east-1");
}
