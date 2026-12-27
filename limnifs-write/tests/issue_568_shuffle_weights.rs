//! `shuffle+xz` (codec `0x33`, #568 item 3) in the `max-ratio`
//! tournament: float32-like weight files come out through the shuffled
//! xz stream, read back byte-exact through `ImageReader`, and a second
//! write of the same tree is byte-identical.

use std::path::{Path, PathBuf};

use limnifs_core::codec::CODEC_SHUFFLE_XZ;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_write::{profile, write_directory_with_config, WriteArtifact};

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("limnifs-shuffle-xz-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn low_byte(v: u64) -> u8 {
    u8::try_from(v & 0xFF).unwrap_or(0)
}

/// Float32-like payload: clustered exponents, varying mantissas.
fn weights(seed: usize, len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ ((seed as u64 + 1).wrapping_mul(0x9E37_79B9));
    let mut out = Vec::with_capacity(len + 4);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        // float32 little-endian: three full-entropy mantissa/sign
        // bytes and one exponent byte in a narrow band (the real
        // weight statistics the shuffle exploits).
        out.extend_from_slice(&[
            low_byte(state),
            low_byte(state >> 8),
            low_byte(state >> 16),
            low_byte(0x3C + (state >> 24) % 3),
        ]);
    }
    out.truncate(len - len % 4);
    out
}

fn stage(root: &Path, files: usize, file_bytes: usize) -> Vec<Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir src");
    let mut expected = Vec::with_capacity(files);
    for f in 0..files {
        let data = weights(f, file_bytes);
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
fn max_ratio_packs_float32_weights_through_shuffle_xz_and_reads_them_back() {
    let temp = workdir("roundtrip");
    let src = temp.join("src");
    let files = 6;
    let expected = stage(&src, files, 400 * 1024);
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
        "the weight group is a shuffle+xz drop: {codecs:?}"
    );

    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/layer-{i:02}.bin"));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
}

#[test]
fn the_shuffled_choice_is_reproducible() {
    let temp = workdir("reproducible");
    let src = temp.join("src");
    stage(&src, 4, 300 * 1024);
    let cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    let a = write_directory_with_config(&src, &cfg).expect("write a");
    let b = write_directory_with_config(&src, &cfg).expect("write b");
    assert_eq!(a.bytes, b.bytes, "manifest is byte-identical");
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (x, y) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(x.bytes, y.bytes, "slab bytes are byte-identical");
    }
}
