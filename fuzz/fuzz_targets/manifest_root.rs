//! Fuzz target for whole-manifest decoding: section parsing + Merkle
//! root recomputation (`limnifs_core::verify::manifest_root`), including
//! the trailing profile-descriptor / dictionary / delta trailers.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = limnifs_core::verify::manifest_root(data);
});
