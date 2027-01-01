//! Issue #467: staged compression — the automatic deepen pass.
//!
//! These tests pin the deepen contract: an LZ4-written image deepened
//! under `max-ratio` gets xz/zstd drops with the same `DropId`s, the
//! metadata and slice maps keep resolving (byte-exact read-back), the
//! manifest root recomputes cleanly, a `HistoryOp::Deepen` entry is
//! appended, and the pass is deterministic and slab-idempotent.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use limnifs_core::codec::{CODEC_LZ4, CODEC_TEXT_XFORM, CODEC_XML_XFORM, CODEC_XZ, CODEC_ZSTD};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::{
    parse_feature_flags_section, parse_history, parse_manifest_header, parse_metadata_reference,
    parse_slab, parse_slab_index, verify, HistoryOp, ManifestCursor, SlabHintEntry,
    FEATURE_FLAG_SLAB_HINTS, ROLE_DATA, STORAGE_CLASS_COLD,
};
use limnifs_write::deepen::{deepen_image, DeepenError};
use limnifs_write::slab_hints::SlabHintClassifier;
use limnifs_write::{profile, write_directory_with_config, write_layer, WriteArtifact};

/// Disambiguates scratch dirs created in the same clock tick by parallel tests.
static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnifs-deepen-src-{tag}-{}-{}-{}",
        std::process::id(),
        SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir src");
    dir
}

fn text_file(tag: usize, bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes);
    let mut i = 0usize;
    while out.len() < bytes {
        let line = format!(
            "line {i} of file {tag}: the quick brown fox jumps over the lazy dog {}\n",
            i.wrapping_mul(2_654_435_761) % 10_007
        );
        out.extend_from_slice(line.as_bytes());
        i += 1;
    }
    out.truncate(bytes);
    out
}

fn slab_vecs(art: &WriteArtifact) -> Vec<Vec<u8>> {
    art.slabs.iter().map(|s| s.bytes.clone()).collect()
}

fn refs(slabs: &[Vec<u8>]) -> Vec<&[u8]> {
    slabs.iter().map(Vec::as_slice).collect()
}

fn drop_ids(slabs: &[Vec<u8>]) -> Vec<[u8; 32]> {
    let mut ids = Vec::new();
    for bytes in slabs {
        let view = parse_slab(bytes).expect("slab parses");
        for record in view.drop_records() {
            ids.push(*record.drop_id.as_bytes());
        }
    }
    ids
}

fn codec_ids(slabs: &[Vec<u8>]) -> Vec<u8> {
    let mut codecs = Vec::new();
    for bytes in slabs {
        let view = parse_slab(bytes).expect("slab parses");
        for record in view.drop_records() {
            codecs.push(record.representation.codec);
        }
    }
    codecs
}

fn build_fast_image(payload: &[u8]) -> WriteArtifact {
    let src = scratch("fast");
    std::fs::write(src.join("doc.txt"), payload).expect("write doc");
    let art = write_directory_with_config(&src, &profile::max_speed()).expect("fast write");
    let _ = std::fs::remove_dir_all(&src);
    art
}

fn materialize(
    manifest: &[u8],
    slabs: &[limnifs_write::SlabArtifact],
    tag: &str,
) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnifs-deepen-img-{tag}-{}-{}-{}",
        std::process::id(),
        SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir img");
    std::fs::write(dir.join("image.lim"), manifest).expect("manifest");
    for slab in slabs {
        let name =
            limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    dir.join("image.lim")
}

#[test]
fn deepen_lz4_image_replaces_codecs_and_keeps_identity() {
    let payload = text_file(1, 256 * 1024);
    let art = build_fast_image(&payload);
    let before_slabs = slab_vecs(&art);
    let before_codecs = codec_ids(&before_slabs);
    assert!(
        before_codecs.iter().all(|&c| c == CODEC_LZ4),
        "max-speed write must produce LZ4 drops, got {before_codecs:?}"
    );
    let before_ids = drop_ids(&before_slabs);

    let target = profile::max_ratio();
    let result = deepen_image(&art.bytes, &refs(&before_slabs), &target, Some("max-ratio"))
        .expect("deepen succeeds");

    // Identity: same DropIds, same order.
    let after_slabs: Vec<Vec<u8>> = result.slabs.iter().map(|s| s.bytes.clone()).collect();
    assert_eq!(
        before_ids,
        drop_ids(&after_slabs),
        "DropIds must not change"
    );

    // Codec actually changes: LZ4 -> xz/zstd with fewer stored bytes
    // (#568: max-ratio's xz step is the xml-xform container).
    let after_codecs = codec_ids(&after_slabs);
    assert!(
        after_codecs.iter().all(|&c| c == CODEC_XZ
            || c == CODEC_TEXT_XFORM
            || c == CODEC_XML_XFORM
            || c == CODEC_ZSTD),
        "deepened drops must be xz, text-xform, xml-xform or zstd, got {after_codecs:?}"
    );
    assert!(result.recompressed_drops > 0);
    assert!(
        result.stored_bytes_after < result.stored_bytes_before,
        "stored bytes must shrink: {} -> {}",
        result.stored_bytes_before,
        result.stored_bytes_after
    );

    // Every stored drop still decodes to a plaintext that hashes to
    // its DropId.
    for bytes in &after_slabs {
        let view = parse_slab(bytes).expect("new slab parses");
        for record in view.drop_records() {
            let plaintext = view
                .plaintext_for(record.drop_id.as_bytes())
                .expect("drop present")
                .expect("drop decodes");
            assert_eq!(
                limnifs_core::hash_section(&plaintext),
                *record.drop_id.as_bytes(),
                "plaintext must hash to the unchanged DropId"
            );
        }
    }

    // Manifest root recomputes exactly and has no trailing garbage.
    let report = verify::manifest_root(&result.manifest_bytes).expect("root");
    assert_eq!(report.root, result.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);

    // A `Deepen` history entry is appended after the build entry,
    // carrying the source root as its input and the profile name.
    let mut cursor = ManifestCursor::new(&result.manifest_bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("metadata ref");
    parse_slab_index(&mut cursor).expect("slab index");
    let history = parse_history(&mut cursor).expect("history");
    assert_eq!(history.entries.len(), 2);
    assert_eq!(history.entries[0].op, HistoryOp::Build);
    assert_eq!(history.entries[1].op, HistoryOp::Deepen);
    assert_eq!(history.entries[1].inputs, vec![result.previous_root]);
    assert_eq!(history.entries[1].params, b"max-ratio");
    assert_eq!(history.entries[1].timestamp_ns, 0);
    assert_eq!(
        result.previous_root,
        verify::manifest_root(&art.bytes).expect("source root").root
    );

    // Metadata blob is untouched: read the file back through the
    // reader and compare bytes end to end (proves slice maps and
    // content handles still resolve after the re-encode).
    let image = materialize(&result.manifest_bytes, &result.slabs, "roundtrip");
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open deepened");
    let mut file = reader.file("/doc.txt").expect("file");
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut out).expect("read");
    assert_eq!(out, payload, "deepened image reads back byte-exact");
    let _ = std::fs::remove_dir_all(image.parent().expect("parent"));
}

#[test]
fn deepen_is_deterministic_and_slab_idempotent() {
    let payload = text_file(2, 128 * 1024);
    let art = build_fast_image(&payload);
    let before_slabs = slab_vecs(&art);
    let target = profile::max_ratio();

    let a = deepen_image(&art.bytes, &refs(&before_slabs), &target, Some("max-ratio"))
        .expect("deepen a");
    let b = deepen_image(&art.bytes, &refs(&before_slabs), &target, Some("max-ratio"))
        .expect("deepen b");
    assert_eq!(a.manifest_bytes, b.manifest_bytes, "manifest deterministic");
    assert_eq!(a.merkle_root, b.merkle_root);
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (sa, sb) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(sa.id, sb.id);
        assert_eq!(sa.locator, sb.locator);
        assert_eq!(sa.bytes, sb.bytes, "slab deterministic");
    }

    // Re-deepening an already-deepened image at the same target
    // replaces nothing and emits byte-identical slabs.
    let deeper_slabs: Vec<Vec<u8>> = a.slabs.iter().map(|s| s.bytes.clone()).collect();
    let c = deepen_image(
        &a.manifest_bytes,
        &refs(&deeper_slabs),
        &target,
        Some("max-ratio"),
    )
    .expect("re-deepen");
    assert_eq!(c.recompressed_drops, 0, "second pass replaces nothing");
    assert_eq!(c.stored_bytes_after, c.stored_bytes_before);
    assert_eq!(c.slabs.len(), a.slabs.len());
    for (sa, sc) in a.slabs.iter().zip(c.slabs.iter()) {
        assert_eq!(sa.bytes, sc.bytes, "re-deepened slabs byte-identical");
    }
}

#[test]
fn deepen_rejects_slab_mismatch_and_count_mismatch() {
    let art_a = build_fast_image(&text_file(3, 64 * 1024));
    let art_b = build_fast_image(&text_file(4, 64 * 1024));
    let target = profile::max_ratio();

    let slabs_b = slab_vecs(&art_b);
    let err = deepen_image(&art_a.bytes, &refs(&slabs_b), &target, Some("max-ratio"))
        .expect_err("foreign slab must be rejected");
    assert!(
        matches!(err, DeepenError::SlabMismatch { .. }),
        "expected SlabMismatch, got {err}"
    );

    let err = deepen_image(&art_a.bytes, &[], &target, Some("max-ratio"))
        .expect_err("missing slab must be rejected");
    assert!(
        matches!(err, DeepenError::SlabCountMismatch { .. }),
        "expected SlabCountMismatch, got {err}"
    );
}

#[test]
fn deepen_remaps_slab_hints_to_new_slab_ids() {
    let src = scratch("hints");
    std::fs::write(src.join("doc.txt"), text_file(5, 96 * 1024)).expect("write doc");
    let mut cfg = profile::max_speed();
    cfg.slab_hints = Some(SlabHintClassifier(Arc::new(|slab_id, len| {
        Some(SlabHintEntry {
            slab_id: *slab_id,
            storage_class: STORAGE_CLASS_COLD,
            role: ROLE_DATA,
            slab_len: len,
            hint: "glacier-deep:us-west-2".into(),
        })
    })));
    let art = write_directory_with_config(&src, &cfg).expect("write with hints");
    let _ = std::fs::remove_dir_all(&src);
    let before_slabs = slab_vecs(&art);

    let result = deepen_image(
        &art.bytes,
        &refs(&before_slabs),
        &profile::max_ratio(),
        Some("max-ratio"),
    )
    .expect("deepen hinted image");

    let report = verify::manifest_root(&result.manifest_bytes).expect("root");
    assert_eq!(report.root, result.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);

    // Hints flag and section survive, remapped to the new slab id/length.
    let mut cursor = ManifestCursor::new(&result.manifest_bytes);
    parse_manifest_header(&mut cursor).expect("header");
    let flags = parse_feature_flags_section(&mut cursor).expect("flags");
    assert!(
        flags.get(FEATURE_FLAG_SLAB_HINTS).is_some(),
        "hints flag kept"
    );
    let hints = verify::slab_hints_from_manifest(&result.manifest_bytes)
        .expect("hints walk")
        .expect("hints section present");
    assert_eq!(hints.len(), result.slabs.len());
    assert_eq!(
        hints.entries[0].slab_id, result.slabs[0].id,
        "slab id remapped"
    );
    assert_eq!(
        hints.entries[0].slab_len,
        result.slabs[0].bytes.len() as u64,
        "slab length refreshed"
    );
    assert_eq!(hints.entries[0].hint, "glacier-deep:us-west-2");
}

#[test]
fn deepen_preserves_layer_delta_linkage_trailer() {
    let work = scratch("layer");
    let base_dir = work.join("base");
    let layer_dir = work.join("layer");
    std::fs::create_dir_all(&base_dir).expect("base dir");
    std::fs::create_dir_all(&layer_dir).expect("layer dir");
    std::fs::write(base_dir.join("base.txt"), text_file(6, 64 * 1024)).expect("base file");
    std::fs::write(layer_dir.join("base.txt"), text_file(6, 64 * 1024)).expect("base copy");
    std::fs::write(layer_dir.join("new.txt"), text_file(8, 48 * 1024)).expect("new file");

    let cfg = profile::max_speed();
    let base_art = write_directory_with_config(&base_dir, &cfg).expect("base write");
    let base_image = work.join("base.lim");
    std::fs::write(&base_image, &base_art.bytes).expect("base manifest");
    for slab in &base_art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("slab name");
        std::fs::write(work.join(name), &slab.bytes).expect("base slab");
    }
    let layer_art = write_layer(&base_image, &layer_dir, &cfg).expect("layer write");
    let layer_slabs = slab_vecs(&layer_art);
    let delta_tail = layer_art.bytes[layer_art.bytes.len() - 37..].to_vec();

    let result = deepen_image(
        &layer_art.bytes,
        &refs(&layer_slabs),
        &profile::max_ratio(),
        Some("max-ratio"),
    )
    .expect("deepen layer");

    let report = verify::manifest_root(&result.manifest_bytes).expect("root");
    assert_eq!(report.root, result.merkle_root);
    assert_eq!(report.extra_bytes_remaining, 0);
    assert_eq!(
        &result.manifest_bytes[result.manifest_bytes.len() - 37..],
        &delta_tail[..],
        "delta linkage tail preserved verbatim"
    );
    let _ = std::fs::remove_dir_all(&work);
}
