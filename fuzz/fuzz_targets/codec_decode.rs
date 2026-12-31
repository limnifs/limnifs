//! Decode-only harness for the 0.4 codecs/transforms (`codec_decode`).
//!
//! Calls each codec's `Codec::decompress` directly (not through
//! `CodecRegistry::decompress`, whose `codec_call` catches a panic and
//! turns it into `Err(Corrupt)`) so a panic anywhere in a decoder is a
//! fuzz failure — the no-panic assertion the production wrapper would
//! otherwise hide. Expected output length comes from the input and is
//! capped so a fuzzed length cannot force a huge allocation.
//!
//! Input layout:
//!
//! ```text
//! byte 0      codec selector (index into `CODECS`, modulo)
//! bytes 1..5  expected_len, u32 LE (<= MAX_PLAINTEXT)
//! bytes 5..   compressed stream behind that codec
//! ```
//!
//! `CODECS` covers the codecs added in the 0.4 wave: precomp-deflate
//! (`PCD1`/`PCD2`), precomp-jpeg (`PCJ1`/`PCJ2`/`PCJ3`), ml-xform
//! (`MLF1`), shuffle+xz, text-xform, xml-xform and brotli-lw.

#![no_main]

use libfuzzer_sys::fuzz_target;
use limnifs_core::codec::brotli_lw::BrotliLwCodec;
use limnifs_core::codec::precomp_deflate::PrecompDeflateCodec;
use limnifs_core::codec::precomp_jpeg::PrecompJpegCodec;
use limnifs_core::codec::shuffle_xz::ShuffleXzCodec;
use limnifs_core::codec::transform_ml::MlXformCodec;
use limnifs_core::codec::transform_text::TextXformCodec;
use limnifs_core::codec::transform_xml::XmlXformCodec;
use limnifs_core::codec::Codec;

/// Keep in sync with `codec_decode` in
/// `limnifs-conformance/src/fuzz_seeds.rs` (seed generator).
pub const CODECS: [u8; 7] = [
    0x36, // precomp-deflate
    0x37, // precomp-jpeg
    0x35, // ml-xform
    0x33, // shuffle+xz
    0x32, // text-xform
    0x34, // xml-xform
    0x38, // brotli-lw
];

/// Cap on the plaintext a fuzzed header may ask the decoder to produce.
const MAX_PLAINTEXT: u32 = 1024 * 1024;

fn codec_for(selector: u8) -> &'static dyn Codec {
    match usize::from(selector) % CODECS.len() {
        0 => &PrecompDeflateCodec,
        1 => &PrecompJpegCodec,
        2 => &MlXformCodec,
        3 => &ShuffleXzCodec,
        4 => &TextXformCodec,
        5 => &XmlXformCodec,
        _ => &BrotliLwCodec,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let codec = codec_for(data[0]);
    let expected_len = u32::from_le_bytes([data[1], data[2], data[3], data[4]]);
    if expected_len > MAX_PLAINTEXT {
        return;
    }
    let compressed = &data[5..];
    // Direct call: no `catch_unwind`; a panic aborts the fuzzer.
    let _ = codec.decompress(compressed, expected_len);
});
