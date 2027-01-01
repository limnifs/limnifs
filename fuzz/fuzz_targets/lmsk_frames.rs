//! Fuzz target for LMSK v1/v2 seekable containers: footer parsing and
//! single-frame decode + per-frame commitment verification.

#![no_main]

use libfuzzer_sys::fuzz_target;
use limnifs_core::seekable::{
    decode_and_verify_frame, decode_seekable, decode_seekable_range, parse_seek_footer,
};

/// Codec ids a seekable container may carry. The reader does not
/// reject a codec outside `is_seekable_codec` in a seekable-flagged
/// drop record, so the 0.4 transforms (and brotli-lw / precomp-deflate-lw)
/// are reachable LMSK frame codecs from a malicious image; include them
/// alongside the writer's seekable set.
///
/// Keep in sync with `LMSK_FRAMES_CODECS` in
/// `limnifs-conformance/src/fuzz_seeds.rs` (seed selector byte is the
/// index into this array).
const CODECS: [u8; 23] = [
    0x01, 0x13, 0x02, 0x03, 0x04, 0x05, 0x06, 0x10, 0x0C, 0x12, 0x14, 0x11, 0x32, 0x33, 0x34,
    0x35, 0x36, 0x37, 0x38, 0x0A, 0x0E, 0x0F, 0x3A,
];
/// Cap on the plaintext a fuzzed footer may ask the decoder to produce
/// (a fuzzed footer can declare gigabytes).
const MAX_PLAINTEXT: u64 = 4 * 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let codec = CODECS[usize::from(data[0]) % CODECS.len()];
    let container = &data[1..];
    let Ok(footer) = parse_seek_footer(container) else {
        return;
    };
    let total = footer.total_uncomp();
    if total > MAX_PLAINTEXT || footer.uncomp_lens.is_empty() {
        return;
    }
    let frame_index = usize::from(data[1]) % footer.uncomp_lens.len();
    let _ = decode_and_verify_frame(codec, container, frame_index);
    let _ = limnifs_core::verify::verify_frame(codec, container, frame_index);
    if let Ok(len) = u32::try_from(total) {
        let _ = decode_seekable(codec, container, len);
    }
    let range_off = u64::from(data[1]) % (total + 1);
    let _ = decode_seekable_range(codec, container, range_off, usize::from(data[0]));
});
