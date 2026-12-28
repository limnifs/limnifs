//! Fuzz target for `parse_locator_entries` (a count-prefixed list of
//! locator URIs, as the slab index and metadata reference carry).

#![no_main]

use libfuzzer_sys::fuzz_target;
use limnifs_core::{parse_locator_entries, ManifestCursor};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let count = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let mut cursor = ManifestCursor::new(&data[4..]);
    let _ = parse_locator_entries(&mut cursor, count);
    // And the same bytes with the default 4-byte count interpretation
    // reversed (big-endian) — exercises the count guard from both sides.
    let count_be = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let mut cursor = ManifestCursor::new(&data[4..]);
    let _ = parse_locator_entries(&mut cursor, count_be);
});
