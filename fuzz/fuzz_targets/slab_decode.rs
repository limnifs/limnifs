//! Fuzz target for full slab decoding (`parse_slab`: header, drop
//! records, solid window) plus bounded drop plaintext decode.

#![no_main]

use libfuzzer_sys::fuzz_target;
use limnifs_core::parse_slab;

/// Cap on the plaintext a fuzzed drop record may ask the decoder to
/// produce (a fuzzed record can declare more).
const MAX_PLAINTEXT: u32 = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    let Ok(view) = parse_slab(data) else {
        return;
    };
    for record in view.drop_records() {
        if record.plaintext_len <= MAX_PLAINTEXT && record.solid_window_index == 0 {
            let _ = view.plaintext_for(record.drop_id.as_bytes());
        }
    }
});
