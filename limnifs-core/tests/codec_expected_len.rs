//! Codec `decompress` length-contract regression tests (F-18, #491).
//!
//! Every registered codec must verify that its decoded output equals
//! the drop record's declared `plaintext_len` (`expected_len`). The
//! wrappers whose upstream decoders return a whole `Vec` without that
//! check now route through `codec::check_expected_len`; this test
//! compresses one fixture per wrapped codec and asserts a mismatched
//! `expected_len` is rejected.

use limnifs_core::codec::{
    compress, decompress, CODEC_BCJ_X86_ZSTD, CODEC_BLOSC2_SHUFFLE_LZ4, CODEC_DEFLATE64,
    CODEC_FLAC, CODEC_FSST_BROTLI, CODEC_GLZA, CODEC_RICEPP, CODEC_SHUFFLE_XZ, CODEC_SHUFFLE_ZSTD,
    CODEC_ZPAQ,
};

fn wav_fixture() -> Vec<u8> {
    let frames = 1024u32;
    let data_len = frames * 2;
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_len).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.extend_from_slice(&16000u32.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    for i in 0..frames {
        let sample = ((i.wrapping_mul(7)) & 0xFFFF) as u16;
        wav.extend_from_slice(&sample.to_le_bytes());
    }
    wav
}

#[test]
fn wrapped_codecs_reject_wrong_expected_len() {
    let text: Vec<u8> = b"the quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(4096)
        .collect();
    let even: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let small = b"limnifs fsst small fixture".to_vec();
    let wav = wav_fixture();

    let cases: [(u8, &str, &[u8]); 9] = [
        (CODEC_DEFLATE64, "deflate64", &text),
        (CODEC_FLAC, "flac", &wav),
        (CODEC_RICEPP, "ricepp", &even),
        (CODEC_FSST_BROTLI, "fsst+brotli", &small),
        (CODEC_BLOSC2_SHUFFLE_LZ4, "shuffle+lz4", &even),
        (CODEC_ZPAQ, "zpaq", &text),
        (CODEC_GLZA, "glza", &text),
        (CODEC_SHUFFLE_ZSTD, "shuffle+zstd", &even),
        (CODEC_SHUFFLE_XZ, "shuffle+xz", &even),
    ];

    for (id, name, payload) in cases {
        let compressed = compress(id, payload).unwrap_or_else(|e| panic!("{name} compress: {e}"));
        let expected = u32::try_from(payload.len()).expect("small fixture");
        let decoded = decompress(id, &compressed, expected)
            .unwrap_or_else(|e| panic!("{name} decompress at exact length: {e}"));
        assert_eq!(decoded, payload, "{name} round-trip");

        let wrong = expected + 1;
        let err = decompress(id, &compressed, wrong)
            .expect_err(&format!("{name} must reject expected_len {wrong}"));
        let msg = format!("{err}");
        assert!(
            msg.contains("does not match plaintext_len") || msg.contains("length mismatch"),
            "{name} error names the mismatch: {msg}"
        );
    }

    // One generic FilterCodecComposite instance path too.
    let payload = &even;
    let compressed = compress(CODEC_BCJ_X86_ZSTD, payload).expect("bcj-x86+zstd compress");
    let expected = u32::try_from(payload.len()).expect("small fixture");
    let decoded = decompress(CODEC_BCJ_X86_ZSTD, &compressed, expected).expect("exact length");
    assert_eq!(&decoded, payload);
    assert!(decompress(CODEC_BCJ_X86_ZSTD, &compressed, expected + 1).is_err());
}
