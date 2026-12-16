//! #352 spike: solid-window group drops (`solid_group_bytes`).
//!
//! Eligible monolithic chunk drops are concatenated into shared-window
//! groups, compressed as one solid stream, and slice maps rewritten to
//! address sub-ranges of the group drop (`drop_byte_start` /
//! `drop_byte_len`). These tests pin the end-to-end contract: byte-exact
//! round trips through both read paths, determinism, and drop collapse.

use limnifs_core::read::{extract_file, ImageReader, ReadConfig};
use limnifs_write::{write_directory_with_config, WriteConfig};

fn scratch(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnifs-solid-src-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir src");
    dir
}

fn materialize(art: &limnifs_write::WriteArtifact) -> std::path::PathBuf {
    let img = std::env::temp_dir().join(format!(
        "limnifs-solid-img-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    std::fs::create_dir_all(&img).expect("mkdir img");
    std::fs::write(img.join("image.lim"), &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name =
            limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab name");
        std::fs::write(img.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name =
            limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat metadata name");
        std::fs::write(img.join(name), &side.bytes).expect("metadata sidecar");
    }
    img.join("image.lim")
}

fn text_file(tag: usize, bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes);
    let mut i = 0usize;
    while out.len() < bytes {
        let line = format!(
            "line {i} of file {tag}: the quick brown fox jumps over the lazy dog {}\n",
            i.wrapping_mul(2654435761) % 10_007
        );
        out.extend_from_slice(line.as_bytes());
        i += 1;
    }
    out.truncate(bytes);
    out
}

fn parse_blob(art: &limnifs_write::WriteArtifact) -> limnifs_core::MetadataBlob {
    use limnifs_core::{
        parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
        parse_metadata_reference, ManifestCursor,
    };
    let mut cursor = ManifestCursor::new(&art.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let meta_ref = parse_metadata_reference(&mut cursor).expect("meta_ref");
    let blob_bytes = meta_ref.inline_metadata.unwrap_or_default();
    let mut blob_cursor = ManifestCursor::new(&blob_bytes);
    parse_metadata_blob(&mut blob_cursor).expect("blob")
}

fn solid_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.defaults.seekable_drops = false;
    cfg.solid_group_bytes = 100_000; // ~2.5 files per group
    cfg
}

#[test]
fn solid_groups_round_trip_through_both_read_paths() {
    let src = scratch("roundtrip");
    let mut files = Vec::new();
    for i in 0..5usize {
        let data = text_file(i, 40_000);
        std::fs::write(src.join(format!("f{i}.txt")), &data).expect("write");
        files.push((format!("/f{i}.txt"), data));
    }

    let art = write_directory_with_config(&src, &solid_config()).expect("write");
    assert_eq!(
        art.drop_count, 2,
        "solid grouping must collapse the 5 per-file drops into 2 groups, got {}",
        art.drop_count
    );
    // The grouped slices must address sub-ranges of their group drop.
    let blob = parse_blob(&art);
    let mut nonzero = false;
    for inode in &blob.inodes {
        if let limnifs_core::ContentHandle::SliceMap(slices) = &inode.content_handle {
            for slice in slices {
                if slice.drop_byte_start > 0 {
                    nonzero = true;
                }
            }
        }
    }
    assert!(
        nonzero,
        "grouped slice maps must carry nonzero drop_byte_start"
    );

    let image = materialize(&art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (path, data) in &files {
        // Full read (windowed read path).
        let mut file = reader.file(path).expect("file");
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut out).expect("read");
        assert_eq!(&out, data, "{path} full read");

        // Windowed read into the middle of a group-shared slice.
        let off = 20_001usize;
        let mut window = vec![0u8; 4096];
        let file = reader.file(path).expect("file");
        let n = file.read_at(off as u64, &mut window).expect("read_at");
        assert_eq!(&window[..n], &data[off..off + n], "{path} window");

        // Parallel extract path.
        let mut extracted = Vec::new();
        extract_file(&image, path, &mut extracted, ReadConfig::default()).expect("extract");
        assert_eq!(&extracted, data, "{path} extract_file");
    }
}

#[test]
fn solid_groups_are_deterministic() {
    let src = scratch("determinism");
    for i in 0..4usize {
        std::fs::write(src.join(format!("f{i}.txt")), text_file(i, 30_000)).expect("write");
    }
    let a = write_directory_with_config(&src, &solid_config()).expect("write a");
    let b = write_directory_with_config(&src, &solid_config()).expect("write b");
    assert_eq!(a.bytes, b.bytes, "manifest deterministic");
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (sa, sb) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(sa.bytes, sb.bytes, "slab deterministic");
    }
}

#[test]
fn solid_group_off_keeps_one_drop_per_chunk() {
    let src = scratch("off");
    for i in 0..4usize {
        std::fs::write(src.join(format!("f{i}.txt")), text_file(i, 30_000)).expect("write");
    }
    let mut cfg = solid_config();
    cfg.solid_group_bytes = 0;
    let art = write_directory_with_config(&src, &cfg).expect("write");
    assert_eq!(art.drop_count, 4, "grouping off: one drop per chunk");
}
