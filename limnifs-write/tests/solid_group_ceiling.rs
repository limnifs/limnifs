//! Solid groups never exceed `solid_group_bytes`, and the knob is bounded
//! by the reader's default drop ceiling (spec `bit-level/31` rule 2,
//! `DEFAULT_DROP_MAX_PLAINTEXT_BYTES` = 64 MiB).
//!
//! `max-ratio` writes 64 MiB groups. Before the close-before-overflow
//! rule a group overshot its size by up to one member (a 64 MiB group
//! plus one `FastCDC` chunk), and the stock reader rejected the image
//! (`drop plaintext_len … exceeds ceiling`). Groups now close at the
//! member that would overflow them, and a knob above the ceiling is a
//! config error instead of an unreadable image.

use std::path::{Path, PathBuf};

use limnifs_core::drop_record::DEFAULT_DROP_MAX_PLAINTEXT_BYTES;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_write::config::error::ConfigError;
use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

const MIB: usize = 1024 * 1024;

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "limnifs-solid-group-ceiling-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// LZ4-only tournament so the debug test stays fast; no seekable
/// containers, so every drop over the 1 MiB chunk maximum is a group.
fn fast_config(group_bytes: u32) -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg.defaults.metadata_codec = "lz4".into();
    cfg.defaults.seekable_drops = false;
    cfg.tournament.codecs = vec!["store".into(), "lz4".into()];
    cfg.solid_group_bytes = group_bytes;
    cfg
}

/// `files` text files of `file_bytes` each; compressible, non-periodic
/// so `FastCDC` cuts normal chunks. Returns the expected contents.
fn stage(root: &Path, files: usize, file_bytes: usize) -> Vec<Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir src");
    let mut expected = Vec::with_capacity(files);
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    for f in 0..files {
        let mut data = Vec::with_capacity(file_bytes + 128);
        let mut line = 0u64;
        while data.len() < file_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.extend_from_slice(
                format!("file {f} line {line:07} seed {state:016x} the quick brown fox\n")
                    .as_bytes(),
            );
            line += 1;
        }
        data.truncate(file_bytes);
        std::fs::write(root.join(format!("part-{f:03}.txt")), &data).expect("write");
        expected.push(data);
    }
    expected
}

/// `plaintext_len` of every drop record in the artifact's slabs.
fn plaintext_lens(art: &WriteArtifact) -> Vec<u64> {
    let mut lens = Vec::new();
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        for record in view.drop_records() {
            lens.push(u64::from(record.plaintext_len));
        }
    }
    lens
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

#[test]
fn group_size_above_the_reader_ceiling_is_a_config_error() {
    let mut cfg = fast_config(0);
    cfg.solid_group_bytes = 64 * 1024 * 1024;
    cfg.validate()
        .expect("a 64 MiB group is exactly the ceiling");
    cfg.solid_group_bytes = 0;
    cfg.validate().expect("0 disables grouping");
    cfg.solid_group_bytes = 64 * 1024 * 1024 + 1;
    match cfg.validate() {
        Err(ConfigError::InvalidValue { field, reason }) => {
            assert_eq!(field, "solid_group_bytes");
            assert!(
                reason.contains("drop ceiling"),
                "reason names the reader ceiling: {reason}"
            );
        }
        other => panic!("expected InvalidValue for a 64 MiB + 1 group, got {other:?}"),
    }
}

#[test]
fn groups_never_exceed_the_configured_size() {
    let temp = workdir("cap");
    let src = temp.join("src");
    stage(&src, 12, 3 * MIB + 12_345);
    let group_bytes = 10_000_000u32;
    let art = write_directory_with_config(&src, &fast_config(group_bytes)).expect("write");

    let groups: Vec<u64> = plaintext_lens(&art)
        .into_iter()
        .filter(|len| *len > MIB as u64)
        .collect();
    assert!(
        groups.len() >= 3,
        "36 MB of chunks forms at least three 10 MB groups: {groups:?}"
    );
    for len in &groups {
        assert!(
            *len <= u64::from(group_bytes),
            "group plaintext_len {len} exceeds solid_group_bytes {group_bytes}"
        );
    }

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn a_full_size_group_at_the_reader_ceiling_reads_back() {
    let temp = workdir("ceiling");
    let src = temp.join("src");
    let expected = stage(&src, 24, 3 * MIB);
    let art = write_directory_with_config(
        &src,
        &fast_config(u32::try_from(DEFAULT_DROP_MAX_PLAINTEXT_BYTES).expect("fits u32")),
    )
    .expect("write");

    let groups: Vec<u64> = plaintext_lens(&art)
        .into_iter()
        .filter(|len| *len > MIB as u64)
        .collect();
    let largest = groups.iter().max().copied().expect("a group exists");
    assert!(
        largest <= DEFAULT_DROP_MAX_PLAINTEXT_BYTES,
        "the largest group ({largest}) must fit the reader's default ceiling"
    );
    assert!(
        largest > DEFAULT_DROP_MAX_PLAINTEXT_BYTES - MIB as u64,
        "and it fills the group up to one chunk of the ceiling: {largest}"
    );

    // The stock reader opens the image and reads a file out of a
    // ceiling-sized group.
    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    assert_eq!(
        read_file_bytes(&reader, "/part-007.txt"),
        expected[7],
        "byte-exact read through a 64 MiB group"
    );
    drop(reader);

    let _ = std::fs::remove_dir_all(&temp);
}
