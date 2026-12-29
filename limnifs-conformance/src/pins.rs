//! SHA-256 pins of the encoded conformance-vector manifests (#571).
//!
//! [`PINS_FILE`] (`spec-vectors.sha256`, beside this crate's
//! `Cargo.toml`) pins the wire bytes of every [`all_vectors`] manifest:
//! one `<sha256>  <name>` line per vector, sorted by vector name. The
//! `spec_vectors` example regenerates or verifies the file, and
//! `tests/spec_vector_pins.rs` checks it on every test run.

use sha2::{Digest, Sha256};

use crate::builder::ManifestBuilder;
use crate::vectors::all_vectors;

/// File name of the committed pin list, in the crate root.
pub const PINS_FILE: &str = "spec-vectors.sha256";

/// One conformance vector: its name, encoded manifest bytes and the
/// SHA-256 of those bytes.
#[derive(Clone, Debug)]
pub struct VectorPin {
    /// Vector name (`all_vectors()`).
    pub name: String,
    /// `ManifestBuilder::new(spec).build().bytes`.
    pub bytes: Vec<u8>,
    /// Lowercase hex SHA-256 of `bytes`.
    pub sha256: String,
}

/// Every conformance vector with its encoded manifest and SHA-256,
/// sorted by vector name.
#[must_use]
pub fn vector_pins() -> Vec<VectorPin> {
    let mut vectors = all_vectors();
    vectors.sort_by(|a, b| a.name.cmp(b.name));
    vectors
        .into_iter()
        .map(|vector| {
            let bytes = ManifestBuilder::new(vector.spec).build().bytes;
            let sha256 = hex(&Sha256::digest(&bytes));
            VectorPin {
                name: vector.name.to_string(),
                bytes,
                sha256,
            }
        })
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
