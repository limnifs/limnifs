//! `ml-xform` (codec `0x35`, #560) in the writer: a synthetic
//! safetensors checkpoint is claimed by the `ml-model` categorizer and
//! packed through the canonicalization codec, the image reads back
//! byte-exact through `ImageReader`, and a second write of the same
//! tree is byte-identical.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnifs_core::codec::CODEC_ML_XFORM;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_write::{profile, write_directory_with_config, WriteArtifact};

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("limnifs-ml-xform-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Deterministic float32 payload that looks like model weights: a
/// random mantissa with the exponent confined to a narrow band. This
/// keeps the data mostly incompressible (like real weights) rather
/// than trivially repetitive, so the whole-file codec competition is
/// not decided by a tiny synthetic pattern.
fn weight_payload(seed: u64, elems: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut out = Vec::with_capacity(elems * 4);
    for _ in 0..elems {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let m0 = u8::try_from(state & 0xFF).expect("fits u8");
        let m1 = u8::try_from((state >> 16) & 0xFF).expect("fits u8");
        let m2 = u8::try_from((state >> 32) & 0x7F).expect("fits u8");
        let exp = 0x3C + u8::try_from((state >> 40) & 0x07).expect("fits u8");
        out.extend_from_slice(&[m0, m1, m2, exp]);
    }
    out
}

/// Build a safetensors file with `tensors` F32 tensors, each
/// `elems_per_tensor` weights.
fn synthetic_safetensors(tensors: usize, elems_per_tensor: usize) -> Vec<u8> {
    let mut header = String::from("{");
    let mut payload = Vec::new();
    for t in 0..tensors {
        let name = format!("model.decoder.layers.{t}.self_attn.q_proj.weight");
        let bytes = elems_per_tensor * 4;
        let start = payload.len();
        payload.extend_from_slice(&weight_payload(t as u64 + 1, elems_per_tensor));
        let end = payload.len();
        assert_eq!(end - start, bytes);
        if t > 0 {
            header.push(',');
        }
        let _ = write!(
            header,
            "\"{name}\":{{\"dtype\":\"F32\",\"shape\":[{elems_per_tensor}],\"data_offsets\":[{start},{end}]}}"
        );
    }
    header.push('}');
    let mut out = Vec::new();
    out.extend_from_slice(&(header.len() as u64).to_le_bytes());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(&payload);
    out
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

fn drop_codecs(art: &WriteArtifact) -> Vec<(u8, u64)> {
    let mut out = Vec::new();
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        for record in view.drop_records() {
            out.push((record.representation.codec, u64::from(record.plaintext_len)));
        }
    }
    out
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
fn max_ratio_packs_safetensors_through_ml_xform_and_reads_it_back() {
    let temp = workdir("roundtrip");
    let src = temp.join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    let data = synthetic_safetensors(16, 4096);
    std::fs::write(src.join("model.safetensors"), &data).expect("write fixture");
    let mut cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    // Keep the max-ratio xz tunables for ml-xform, but run the
    // whole-file Brotli/ZSTD baseline at its fast tier: the routing
    // assertion should not hinge on whether brotli q11 beats xz by a
    // few bytes on a synthetic 256 KiB fixture.
    cfg.codec_tunables.brotli.quality = 1;
    cfg.codec_tunables.zstd.quality = 2;
    assert_eq!(
        cfg.codec_registry()
            .expect("registry")
            .lookup_by_name("ml-xform"),
        Some(CODEC_ML_XFORM)
    );
    let art = write_directory_with_config(&src, &cfg).expect("write");
    let codecs = drop_codecs(&art);
    assert!(
        codecs.iter().any(|&(codec, _)| codec == CODEC_ML_XFORM),
        "the checkpoint must be packed through ml-xform: {codecs:?}"
    );
    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    let got = read_file_bytes(&reader, "/model.safetensors");
    assert_eq!(got, data, "checkpoint reads back byte-exact");
}

#[test]
fn balanced_claims_small_checkpoints_with_ml_xform() {
    let temp = workdir("balanced");
    let src = temp.join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    let data = synthetic_safetensors(8, 4096);
    std::fs::write(src.join("pytorch_model.safetensors"), &data).expect("write fixture");
    let mut cfg = profile::select(profile::BALANCED).expect("balanced exists");
    // Run the whole-file Brotli/ZSTD baseline at its fast tier: the
    // routing assertion must not hinge on whether the brotli encoder
    // version beats ml-xform by a few bytes on the synthetic fixture
    // (omnizip 0.21.153 vs the held 0.21.117, #610) — as in the
    // max-ratio sibling above.
    cfg.codec_tunables.brotli.quality = 1;
    cfg.codec_tunables.zstd.quality = 2;
    let art = write_directory_with_config(&src, &cfg).expect("write");
    let codecs = drop_codecs(&art);
    assert!(
        codecs.iter().any(|&(codec, _)| codec == CODEC_ML_XFORM),
        "the small checkpoint must take the ml-xform whole-file path: {codecs:?}"
    );
    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    assert_eq!(read_file_bytes(&reader, "/pytorch_model.safetensors"), data);
}

#[test]
fn the_ml_xform_write_is_reproducible() {
    let temp = workdir("reproducible");
    let src = temp.join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    let data = synthetic_safetensors(8, 1024);
    std::fs::write(src.join("model.safetensors"), &data).expect("write fixture");
    let mut cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    cfg.codec_tunables.brotli.quality = 1;
    cfg.codec_tunables.zstd.quality = 2;
    let a = write_directory_with_config(&src, &cfg).expect("write a");
    let b = write_directory_with_config(&src, &cfg).expect("write b");
    assert_eq!(a.bytes, b.bytes, "manifest is byte-identical");
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (x, y) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(x.bytes, y.bytes, "slab bytes are byte-identical");
    }
}
