//! #352 spike: solid-window group drops (`solid_group_bytes`).
//!
//! Eligible monolithic chunk drops are concatenated into shared-window
//! groups, compressed as one solid stream, and slice maps rewritten to
//! address sub-ranges of the group drop (`drop_byte_start` /
//! `drop_byte_len`). These tests pin the end-to-end contract: byte-exact
//! round trips through both read paths, determinism, and drop collapse.

#![allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]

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
            i.wrapping_mul(2_654_435_761) % 10_007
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
    // Two 40 KB files per group; a member that would overflow the cap
    // opens the next group, so five files form 2 + 2 + 1.
    cfg.solid_group_bytes = 100_000;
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
        art.drop_count, 3,
        "solid grouping must collapse the 5 per-file drops into 3 groups (2 + 2 + 1, never \
         over solid_group_bytes), got {}",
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

/// #637: the `balanced` profile itself folds chunk drops into 8 MiB
/// solid-window groups — a small text tree collapses into one group
/// drop and reads back byte-exact through the windowed read path.
#[test]
fn balanced_profile_folds_drops_into_solid_groups_and_round_trips() {
    let src = scratch("balanced");
    let mut files = Vec::new();
    for i in 0..4usize {
        let data = text_file(i, 120_000);
        std::fs::write(src.join(format!("f{i}.txt")), &data).expect("write");
        files.push((format!("/f{i}.txt"), data));
    }
    let cfg = limnifs_write::profile::balanced();
    assert_eq!(cfg.solid_group_bytes, 8 * 1024 * 1024);
    let art = write_directory_with_config(&src, &cfg).expect("write");
    assert_eq!(
        art.drop_count, 1,
        "four 120 KB text files must fold into one 8 MiB solid group drop, got {}",
        art.drop_count
    );
    let image = materialize(&art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (path, data) in &files {
        let mut file = reader.file(path).expect("file");
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut file, &mut out).expect("read");
        assert_eq!(&out, data, "{path} full read");
        let off = 20_001usize;
        let mut window = vec![0u8; 4096];
        let file = reader.file(path).expect("file");
        let n = file.read_at(off as u64, &mut window).expect("read_at");
        assert_eq!(&window[..n], &data[off..off + n], "{path} window");
    }
}

/// A pure sine PCM wave compresses extremely well through a generic
/// codec yet its byte entropy classifies as Incompressible. Such a
/// claimed whole-file drop must stay standalone when grouping is on —
/// regrouping it would classify the group STORE and destroy its ratio.
#[test]
fn sine_pcm_claimed_drop_stays_standalone_under_grouping() {
    let src = scratch("sine");
    let header_len = 44usize;
    let data_size = 512 * 1024usize;
    let mut wav = Vec::with_capacity(header_len + data_size);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&u32::try_from(36 + data_size).unwrap().to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&[1, 0]);
    wav.extend_from_slice(&44_100u32.to_le_bytes());
    wav.extend_from_slice(&88_200u32.to_le_bytes());
    wav.extend_from_slice(&[2, 0, 16, 0]);
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&u32::try_from(data_size).unwrap().to_le_bytes());
    let samples = data_size / 2;
    for i in 0..samples {
        let t = i as f64 / 44_100.0;
        let v = ((t * 2.0 * std::f64::consts::PI * 440.0).sin() * 0.8 * 26_000.0) as i16;
        wav.extend_from_slice(&v.to_le_bytes());
    }
    assert_eq!(wav.len(), header_len + data_size);
    std::fs::write(src.join("audio.wav"), &wav).expect("write wav");

    let mut cfg = solid_config();
    cfg.dictionaries.enabled = false;
    cfg.categorizers
        .push(limnifs_write::config::CategorizerConfig {
            name: "wav-zstd".into(),
            extensions: vec!["wav".into()],
            magic_bytes: Vec::new(),
            codec: "zstd".into(),
            max_size: None,
            enabled: true,
        });
    let baseline = write_directory_with_config(&src, &cfg).expect("baseline write");
    assert_eq!(baseline.drop_count, 1, "categorizer claims the whole file");

    cfg.solid_group_bytes = 100_000;
    let grouped = write_directory_with_config(&src, &cfg).expect("grouped write");
    assert_eq!(
        grouped.drop_count, 1,
        "claimed sine drop must stay standalone, not join a group"
    );
    assert_eq!(grouped.bytes, baseline.bytes, "manifest unchanged");
    for (a, b) in grouped.slabs.iter().zip(baseline.slabs.iter()) {
        assert_eq!(a.bytes, b.bytes, "slab unchanged (ratio preserved)");
    }
}

/// Slices of several files share one group drop: the cached store must
/// decode each group once (not once per slice) and the slab chain must
/// forward the ranged-read fast path. Regression for the per-slice
/// re-decode that made extracting a 16 MiB-group image ~50x slower.
#[test]
fn shared_group_drop_decodes_once_across_files() {
    let src = scratch("cache");
    for i in 0..5usize {
        std::fs::write(src.join(format!("f{i}.txt")), text_file(i, 40_000)).expect("write");
    }
    let art = write_directory_with_config(&src, &solid_config()).expect("write");
    assert_eq!(art.drop_count, 3, "three group drops (2 + 2 + 1 files)");
    let blob = parse_blob(&art);
    let slab_bytes: Vec<Vec<u8>> = art.slabs.iter().map(|s| s.bytes.clone()).collect();

    let store =
        limnifs_core::slab_store::SlabStore::from_bytes(slab_bytes.clone()).expect("slab store");
    let cached = limnifs_core::slab_cache::CachedSlabStore::with_default_capacity(store);
    let mut decoded = 0usize;
    for inode in &blob.inodes {
        if matches!(
            inode.content_handle,
            limnifs_core::ContentHandle::SliceMap(_)
        ) {
            let pt = limnifs_core::live_tree::file_plaintext(inode, Some(&cached))
                .expect("file decodes");
            assert_eq!(pt.len(), 40_000, "file decodes to its full content");
            decoded += 1;
        }
    }
    assert_eq!(decoded, 5, "five files decoded");
    let stats = cached.cache_stats();
    assert_eq!(stats.misses, 3, "each group drop decoded once: {stats:?}");
    assert!(
        stats.hits >= 2,
        "remaining slices reuse the cached group: {stats:?}"
    );

    // The slab chain must reach the cached store's ranged fast path.
    let store = limnifs_core::slab_store::SlabStore::from_bytes(slab_bytes).expect("slab store");
    let chain = limnifs_core::slab_source::OwnedSlabChain::new(vec![Box::new(
        limnifs_core::slab_cache::CachedSlabStore::with_default_capacity(store),
    )]);
    for inode in &blob.inodes {
        if matches!(
            inode.content_handle,
            limnifs_core::ContentHandle::SliceMap(_)
        ) {
            let pt = limnifs_core::live_tree::file_plaintext(inode, Some(&chain))
                .expect("chain file decodes");
            assert_eq!(pt.len(), 40_000, "chain decodes the full content");
        }
    }
}
