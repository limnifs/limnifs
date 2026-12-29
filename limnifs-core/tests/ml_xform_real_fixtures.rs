//! Real-fixture checks for `ml-xform` (codec `0x35`, #560).
//!
//! Skipped unless `LIMNIFS_ML_FIXTURES_DIR` names a directory holding
//! the pinned Whisper-tiny serializations (`model.safetensors`,
//! `pytorch_model.bin`, `tf_model.h5`; see `benchmarks/real_workloads.py`).
//! `LIMNIFS_ML_FIXTURES_ROUNDTRIP=1` additionally runs the full
//! compress/decompress round trip (slow in debug builds).

use limnifs_core::codec::transform_ml::{
    canonical_tensor_stream, recognize, FORMAT_HDF5, FORMAT_PYTORCH, FORMAT_SAFETENSORS,
};
use limnifs_core::codec::{compress_with_tunables, decompress, CodecTunables, CODEC_ML_XFORM};

fn fixtures_dir() -> Option<std::path::PathBuf> {
    let dir = std::env::var_os("LIMNIFS_ML_FIXTURES_DIR")?;
    let dir = std::path::PathBuf::from(dir);
    if dir.join("model.safetensors").is_file()
        && dir.join("pytorch_model.bin").is_file()
        && dir.join("tf_model.h5").is_file()
    {
        Some(dir)
    } else {
        None
    }
}

#[test]
fn real_containers_share_one_canonical_stream() {
    let Some(dir) = fixtures_dir() else {
        return;
    };
    let st = std::fs::read(dir.join("model.safetensors")).expect("read safetensors");
    let tor = std::fs::read(dir.join("pytorch_model.bin")).expect("read torch");
    let h5 = std::fs::read(dir.join("tf_model.h5")).expect("read hdf5");
    assert_eq!(recognize(&st), Some(FORMAT_SAFETENSORS));
    assert_eq!(recognize(&tor), Some(FORMAT_PYTORCH));
    assert_eq!(recognize(&h5), Some(FORMAT_HDF5));
    let a = canonical_tensor_stream(&st).expect("safetensors canonical stream");
    let b = canonical_tensor_stream(&tor).expect("torch canonical stream");
    let c = canonical_tensor_stream(&h5).expect("hdf5 canonical stream");
    assert_eq!(a.len(), b.len());
    assert_eq!(a.len(), c.len());
    assert!(a == b, "safetensors and torch canonical streams differ");
    assert!(a == c, "safetensors and hdf5 canonical streams differ");
}

#[test]
fn real_containers_round_trip_byte_exact() {
    if std::env::var_os("LIMNIFS_ML_FIXTURES_ROUNDTRIP").is_none() {
        return;
    }
    let Some(dir) = fixtures_dir() else {
        return;
    };
    // Fast xz preset (1) for the 151 MB real fixtures: the transform is
    // tunable-independent; this keeps the test a few seconds instead of
    // minutes of optimal-parser CPU.
    let tunables = CodecTunables {
        xz_level: 1,
        ..CodecTunables::default()
    };
    for name in ["model.safetensors", "pytorch_model.bin", "tf_model.h5"] {
        let plain = std::fs::read(dir.join(name)).expect("read fixture");
        let t0 = std::time::Instant::now();
        let compressed =
            compress_with_tunables(CODEC_ML_XFORM, &plain, &tunables).expect("compress");
        let t_compress = t0.elapsed();
        assert_eq!(&compressed[..4], b"MLF1", "{name}: envelope magic");
        assert_eq!(compressed[4], 0, "{name}: canonical mode");
        let t1 = std::time::Instant::now();
        let plain_len = u32::try_from(plain.len()).expect("plaintext length fits u32");
        let back = decompress(CODEC_ML_XFORM, &compressed, plain_len).expect("decode");
        eprintln!(
            "{name}: compress {t_compress:?}, decompress {:?}",
            t1.elapsed()
        );
        assert_eq!(back.len(), plain.len(), "{name}: length");
        assert!(back == plain, "{name}: byte-exact round trip");
        let permille = compressed.len() * 1000 / plain.len();
        eprintln!(
            "{name}: plaintext {} B → ml-xform (xz preset 1) {} B ({}.{:03}%)",
            plain.len(),
            compressed.len(),
            permille / 10,
            permille % 10 * 100
        );
    }
}
