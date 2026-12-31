//! #477: `defaults.seekable_frame_bytes` chooses the uncompressed
//! LMSK frame size. The footer carries every frame's length, so a
//! non-default size decodes on every reader; the default (unset)
//! stays 256 KiB and keeps default writer output byte-identical.

use std::path::{Path, PathBuf};

use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::seekable::{
    frames_decoded, parse_seek_footer, DROP_FLAG_SEEKABLE, SEEKABLE_FRAME_SIZE,
};
use limnifs_write::config::{CategorizerConfig, SeekablePolicy};
use limnifs_write::{write_directory_with_config, WriteConfig};

const MIB: usize = 1024 * 1024;
const MIB_U32: u32 = 1024 * 1024;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnifs-477-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn text_payload(len: usize) -> Vec<u8> {
    let mut out = String::with_capacity(len + 128);
    let mut line = 0usize;
    while out.len() < len {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "2026-12-23 service=api line={line} status={} bytes={}",
            200 + (line % 3) * 100,
            (line * 997) % 50_000
        );
        line += 1;
    }
    out.truncate(len);
    out.into_bytes()
}

fn config(frame_bytes: Option<u32>) -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "zstd".into();
    cfg.defaults.binary_codec = "zstd".into();
    cfg.defaults.seekable_frame_bytes = frame_bytes;
    // Claim the payload as one whole-file drop (no chunking) so the
    // container's frame layout is directly observable.
    cfg.defaults.max_drop_size = 0;
    cfg.categorizers.push(CategorizerConfig {
        name: "whole-file-bin".into(),
        extensions: vec!["bin".into()],
        magic_bytes: Vec::new(),
        codec: "zstd".into(),
        max_size: None,
        enabled: true,
    });
    cfg
}

fn write_image(work: &Path, cfg: &WriteConfig, len: usize) -> (PathBuf, Vec<u8>) {
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let payload = text_payload(len);
    std::fs::write(tree.join("large.bin"), &payload).expect("write");
    let art = write_directory_with_config(&tree, cfg).expect("write");
    std::fs::write(work.join("image.lim"), &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name =
            limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab name");
        std::fs::write(work.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name =
            limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat metadata name");
        std::fs::write(work.join(name), &side.bytes).expect("metadata sidecar");
    }
    (work.join("image.lim"), payload)
}

fn seekable_footer_of(work: &Path) -> limnifs_core::seekable::SeekFooter {
    for entry in std::fs::read_dir(work).expect("dir").flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("bin") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(view) = limnifs_core::parse_slab(&bytes) else {
            continue;
        };
        for rec in view.drop_records() {
            if rec.flags & DROP_FLAG_SEEKABLE == 0 {
                continue;
            }
            let start = view.solid_window_offset() + rec.offset_in_window as usize;
            let end = start + rec.len_in_window as usize;
            return parse_seek_footer(&bytes[start..end]).expect("footer");
        }
    }
    panic!("no seekable drop in {}", work.display());
}

#[test]
fn unset_knob_keeps_256_kib_frames() {
    let work = scratch("default");
    let cfg = config(None);
    assert_eq!(
        cfg.defaults.seekable_policy(),
        SeekablePolicy {
            drops: true,
            v2: false,
            frame_bytes: SEEKABLE_FRAME_SIZE,
            solid_groups: false,
            adaptive_groups: false,
            binary_frame_bytes: SEEKABLE_FRAME_SIZE,
        }
    );
    let _ = write_image(&work, &cfg, 3 * MIB);
    let footer = seekable_footer_of(&work);
    assert_eq!(footer.frame_count(), 12);
    assert_eq!(footer.uncomp_lens[0] as usize, SEEKABLE_FRAME_SIZE);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn frame_bytes_knob_sets_the_frame_layout() {
    let work = scratch("frames");
    let cfg = config(Some(4 * 1024 * 1024u32));
    let (image, payload) = write_image(&work, &cfg, 9 * MIB);
    let footer = seekable_footer_of(&work);
    assert_eq!(footer.version, limnifs_core::seekable::SEEKABLE_VERSION);
    assert_eq!(footer.uncomp_lens, vec![4 * MIB_U32, 4 * MIB_U32, MIB_U32]);

    // A window inside the second frame decodes exactly one frame; a
    // full read is byte-exact through the stock reader.
    let cold = ReadConfig {
        cache_entries: 1,
        cache_bytes: 1,
        parallel_decode: false,
        frame_cache_bytes: 1,
    };
    let reader = ImageReader::open(&image, cold).expect("open");
    let file = reader.file("/large.bin").expect("file");
    let mut window = vec![0u8; 8192];
    let before = frames_decoded();
    let n = file
        .read_at((4 * MIB + 123) as u64, &mut window)
        .expect("read_at");
    assert_eq!(n, 8192);
    assert_eq!(frames_decoded() - before, 1, "one 4 MiB frame per window");
    assert_eq!(&window[..], &payload[4 * MIB + 123..4 * MIB + 123 + 8192]);

    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    let mut file = reader.file("/large.bin").expect("file");
    let mut out = Vec::with_capacity(payload.len());
    std::io::Read::read_to_end(&mut file, &mut out).expect("read");
    assert_eq!(out, payload);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn drops_shorter_than_one_frame_stay_monolithic() {
    let work = scratch("short");
    let cfg = config(Some(4 * 1024 * 1024u32));
    let _ = write_image(&work, &cfg, 3 * MIB);
    for entry in std::fs::read_dir(&work).expect("dir").flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("bin") {
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let Ok(view) = limnifs_core::parse_slab(&bytes) else {
            continue;
        };
        for rec in view.drop_records() {
            assert_eq!(
                rec.flags & DROP_FLAG_SEEKABLE,
                0,
                "a drop under one frame gains no seekability from a container"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn zero_frame_bytes_is_a_config_error() {
    let cfg = config(Some(0));
    match cfg.validate() {
        Err(limnifs_write::config::error::ConfigError::InvalidValue { field, .. }) => {
            assert_eq!(field, "defaults.seekable_frame_bytes");
        }
        other => panic!("expected InvalidValue for seekable_frame_bytes = 0, got {other:?}"),
    }
    let work = scratch("toml");
    let path = work.join("cfg.toml");
    config(Some(4 * 1024 * 1024u32))
        .write_to_toml(&path)
        .expect("toml write");
    let parsed = WriteConfig::from_toml(&path).expect("toml load");
    assert_eq!(parsed.defaults.seekable_frame_bytes, Some(4 * 1024 * 1024));
    config(Some(0))
        .write_to_toml(&path)
        .expect("toml write of invalid value");
    assert!(
        WriteConfig::from_toml(&path).is_err(),
        "loading seekable_frame_bytes = 0 must fail validation"
    );
    let _ = std::fs::remove_dir_all(&work);
}

fn group_tree(work: &Path) -> (std::path::PathBuf, Vec<(String, Vec<u8>)>) {
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let mut files = Vec::new();
    for i in 0..6usize {
        let data = text_payload(700 * 1024 + i * 4096);
        std::fs::write(tree.join(format!("f{i}.txt")), &data).expect("write");
        files.push((format!("/f{i}.txt"), data));
    }
    (tree, files)
}

fn materialize(work: &Path, art: &limnifs_write::WriteArtifact) -> PathBuf {
    std::fs::write(work.join("image.lim"), &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name =
            limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab name");
        std::fs::write(work.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name =
            limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat metadata name");
        std::fs::write(work.join(name), &side.bytes).expect("metadata sidecar");
    }
    work.join("image.lim")
}

/// Footers of every seekable drop in the artifact's slabs.
fn seekable_footers(art: &limnifs_write::WriteArtifact) -> Vec<limnifs_core::seekable::SeekFooter> {
    let mut out = Vec::new();
    for slab in &art.slabs {
        let Ok(view) = limnifs_core::parse_slab(&slab.bytes) else {
            continue;
        };
        for rec in view.drop_records() {
            if rec.flags & DROP_FLAG_SEEKABLE == 0 {
                continue;
            }
            let start = view.solid_window_offset() + rec.offset_in_window as usize;
            let end = start + rec.len_in_window as usize;
            out.push(parse_seek_footer(&slab.bytes[start..end]).expect("footer"));
        }
    }
    out
}

#[test]
fn solid_groups_are_seekable_only_when_opted_in() {
    let work = scratch("groups");
    let (tree, files) = group_tree(&work);
    let mut cfg = config(None);
    cfg.solid_group_bytes = 2 * MIB_U32;
    cfg.defaults.seekable_drops = false;

    // Default: group drops stay one monolithic solid stream.
    let art = write_directory_with_config(&tree, &cfg).expect("write");
    assert!(
        seekable_footers(&art).is_empty(),
        "default profiles must keep solid groups monolithic"
    );

    // Opt-in: group drops become seekable containers at the frame size.
    cfg.defaults.seekable_solid_groups = true;
    let art = write_directory_with_config(&tree, &cfg).expect("write");
    let footers = seekable_footers(&art);
    assert!(
        !footers.is_empty(),
        "seekable_solid_groups must emit seekable group drops"
    );
    for footer in &footers {
        assert!(footer.frame_count() >= 2, "groups here span several frames");
        assert_eq!(footer.uncomp_lens[0] as usize, SEEKABLE_FRAME_SIZE);
    }

    let image = materialize(&work, &art);
    let cold = ReadConfig {
        cache_entries: 1,
        cache_bytes: 1,
        parallel_decode: false,
        frame_cache_bytes: 1,
    };
    let reader = ImageReader::open(&image, cold).expect("open");
    for (path, data) in &files {
        let mut file = reader.file(path).expect("file");
        let mut out = Vec::with_capacity(data.len());
        std::io::Read::read_to_end(&mut file, &mut out).expect("read");
        assert_eq!(&out, data, "{path}");
    }
    let file = reader.file("/f3.txt").expect("file");
    let mut window = vec![0u8; 8192];
    let before = frames_decoded();
    let n = file.read_at(300 * 1024, &mut window).expect("read_at");
    assert_eq!(n, 8192);
    assert_eq!(frames_decoded() - before, 1, "one frame per window");
    let _ = std::fs::remove_dir_all(&work);
}
