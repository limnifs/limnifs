//! `LIMNIFS_WARM_FAST`: opt-in fast warm-start xz encode (omnizip
//! 0.21.155 `xz_compress_with_options_and_prefix_fast`).
//!
//! Fast-mode warm streams decode with the same prefix through the
//! existing `decompress_with_prefix` / `decompress_with_prefix_view`
//! paths for every prefix-capable codec; unset and non-truthy values
//! keep the exact encoder byte-for-byte.

use std::ffi::OsString;

use limnifs_core::codec::{
    compress_with_prefix, decompress_with_prefix, CodecTunables, CODEC_SHUFFLE_XZ,
    CODEC_TEXT_XFORM, CODEC_XML_XFORM, CODEC_XZ,
};

/// Sets `LIMNIFS_WARM_FAST` for the duration of a scope and restores
/// the previous value on drop.
struct WarmFastEnv(Option<OsString>);

impl WarmFastEnv {
    fn set(value: Option<&str>) -> Self {
        let previous = std::env::var_os("LIMNIFS_WARM_FAST");
        match value {
            Some(v) => std::env::set_var("LIMNIFS_WARM_FAST", v),
            None => std::env::remove_var("LIMNIFS_WARM_FAST"),
        }
        Self(previous)
    }
}

impl Drop for WarmFastEnv {
    fn drop(&mut self) {
        match &self.0 {
            Some(v) => std::env::set_var("LIMNIFS_WARM_FAST", v),
            None => std::env::remove_var("LIMNIFS_WARM_FAST"),
        }
    }
}

/// Text with a shared vocabulary; enough repeated lines that a
/// warm-started stream finds prefix matches.
fn text(seed: u64, len: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x1234_5678;
    let mut out = String::with_capacity(len + 128);
    let mut i = 0usize;
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let word = [
            "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
        ][(x % 7) as usize];
        let _ = writeln!(
            out,
            "item-{i} {word} service=api status=200 region=us-east-1 payload={}",
            (x >> 16) % 100_000
        );
        i += 1;
    }
    out.truncate(len);
    out.into_bytes()
}

fn tunables() -> CodecTunables {
    CodecTunables {
        xz_level: 5,
        xz_nice_match: 64,
        xz_lc: Some(4),
        xz_pb: Some(0),
        xz_greedy_match_len: 64,
        xz_skip_insert_stride: 2,
        xz_dict_mb: 16,
        ..CodecTunables::default()
    }
}

#[test]
fn warm_fast_env_round_trips_every_prefix_codec_and_defaults_off() {
    let source = text(11, 32 * 1024);
    let mut plain = source[..24 * 1024].to_vec();
    plain.extend_from_slice(&text(12, 8 * 1024));
    let t = tunables();
    let len = u32::try_from(plain.len()).expect("fits u32");
    let codecs = [
        CODEC_XZ,
        CODEC_TEXT_XFORM,
        CODEC_SHUFFLE_XZ,
        CODEC_XML_XFORM,
    ];

    // Default-off: unset and every non-truthy value take the exact
    // encoder, byte-identical output.
    let baseline: Vec<Vec<u8>> = {
        let _env = WarmFastEnv::set(None);
        codecs
            .iter()
            .map(|&codec| compress_with_prefix(codec, &plain, &t, &source).expect("exact"))
            .collect()
    };
    for value in ["0", "false", "on", "yes", ""] {
        let _env = WarmFastEnv::set(Some(value));
        for (codec, expected) in codecs.iter().zip(&baseline) {
            let got = compress_with_prefix(*codec, &plain, &t, &source).expect("compress");
            assert_eq!(
                &got, expected,
                "codec 0x{codec:02X}: LIMNIFS_WARM_FAST={value:?} keeps exact output"
            );
        }
    }

    // Fast mode: the xz stream differs from exact on this repeated
    // fixture, and every codec's fast stream decodes with the same
    // prefix through the existing decoder (including the *_prefix_view
    // codecs' wrappers).
    let _env = WarmFastEnv::set(Some("1"));
    for (codec, exact) in codecs.iter().zip(&baseline) {
        let fast = compress_with_prefix(*codec, &plain, &t, &source).expect("fast compress");
        let back = decompress_with_prefix(*codec, &fast, len, &source).expect("fast decode");
        assert_eq!(back, plain, "codec 0x{codec:02X}: fast round trip");
        if *codec == CODEC_XZ {
            assert_ne!(
                &fast, exact,
                "fast xz stream differs from exact on repeated source text"
            );
        }
    }
}
