//! `shuffle+xz` (codec `0x33`, #634) per-group item size in the
//! `max-ratio` tournament: float64-like weights (8-byte elements) are
//! packed through the shuffled xz stream at `item_size` 8, read back
//! byte-exact through `ImageReader`, and a second write of the same
//! tree is byte-identical.

use std::path::{Path, PathBuf};

use limnifs_core::codec::CODEC_SHUFFLE_XZ;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_write::{profile, write_directory_with_config, WriteArtifact};

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("limnifs-shuffle-i8-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Float64-like payload with a full 52-bit mantissa and a clustered
/// exponent (|w| in [0.0625, 1)): plain xz lands above the 40%
/// short-circuit, so `shuffle+xz` competes in the tournament, and the
/// byte-position lanes favour `item_size` 8 over 4.
fn f64_weights(seed: usize, len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ ((seed as u64 + 1).wrapping_mul(0x9E37_79B9));
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let mantissa = state & ((1u64 << 52) - 1);
        let exponent = 1020 + ((state >> 52) % 4);
        let sign = ((state >> 56) & 1) << 63;
        let bits = sign | (exponent << 52) | mantissa;
        out.extend_from_slice(&bits.to_le_bytes());
    }
    out.truncate(len - len % 8);
    out
}

fn stage(root: &Path, files: usize, file_bytes: usize) -> Vec<Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir src");
    let mut expected = Vec::with_capacity(files);
    for f in 0..files {
        let data = f64_weights(f, file_bytes);
        std::fs::write(root.join(format!("layer-{f:02}.bin")), &data).expect("write");
        expected.push(data);
    }
    expected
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
fn max_ratio_packs_float64_weights_through_shuffle_xz_and_reads_them_back() {
    let temp = workdir("roundtrip");
    let src = temp.join("src");
    let files = 4;
    let expected = stage(&src, files, 300 * 1024);
    let cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    let art = write_directory_with_config(&src, &cfg).expect("write");

    let mut codecs = Vec::new();
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        for record in view.drop_records() {
            codecs.push((record.representation.codec, u64::from(record.plaintext_len)));
        }
    }
    assert!(
        codecs
            .iter()
            .any(|&(codec, len)| codec == CODEC_SHUFFLE_XZ && len > 512 * 1024),
        "the float64 weight group is a shuffle+xz drop: {codecs:?}"
    );

    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/layer-{i:02}.bin"));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
}

#[test]
fn the_float64_shuffled_choice_is_reproducible() {
    let temp = workdir("reproducible");
    let src = temp.join("src");
    stage(&src, 3, 256 * 1024);
    let cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    let a = write_directory_with_config(&src, &cfg).expect("write a");
    let b = write_directory_with_config(&src, &cfg).expect("write b");
    assert_eq!(a.bytes, b.bytes, "manifest is byte-identical");
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (x, y) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(x.bytes, y.bytes, "slab bytes are byte-identical");
    }
}

#[test]
fn multi_group_float64_solid_groups_read_back() {
    // Small solid groups so the float64 payloads split across several
    // group drops (later groups compete warm-started from the
    // previous group's item_size-8 prefix view) and the reader must
    // decode every group byte-exact.
    let temp = workdir("multi-group");
    let src = temp.join("src");
    let expected = stage(&src, 3, 250 * 1024);
    let mut cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    cfg.solid_group_bytes = 256 * 1024;
    let art = write_directory_with_config(&src, &cfg).expect("write");

    let mut shuffled = 0usize;
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        for record in view.drop_records() {
            if record.representation.codec == CODEC_SHUFFLE_XZ {
                shuffled += 1;
            }
        }
    }
    assert!(
        shuffled >= 1,
        "float64 groups are packed through shuffle+xz"
    );

    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/layer-{i:02}.bin"));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
}
