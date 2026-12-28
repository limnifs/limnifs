//! Fuzz target for `parse_profile_descriptor` (the profile-name trailer
//! section emitted by `limni --profile`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use limnifs_core::{profile_descriptor::parse_profile_descriptor, ManifestCursor};

fuzz_target!(|data: &[u8]| {
    let mut cursor = ManifestCursor::new(data);
    let _ = parse_profile_descriptor(&mut cursor);
});
