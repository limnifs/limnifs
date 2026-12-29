//! The committed conformance-vector pin list must match the vectors'
//! encoded manifest bytes (#571).
//!
//! `cargo run -p limnifs-conformance --example spec_vectors -- --verify`
//! is the one-command runner; this test runs the same comparison as
//! part of `cargo test --workspace`.

use std::fmt::Write as _;
use std::path::PathBuf;

use limnifs_conformance::pins::{vector_pins, PINS_FILE};

#[test]
fn committed_pins_match_the_vectors() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(PINS_FILE);
    let committed =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let committed: String = committed
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .fold(String::new(), |mut acc, line| {
            let _ = writeln!(acc, "{line}");
            acc
        });
    let pins = vector_pins();
    let mut expected = String::new();
    for pin in &pins {
        let _ = writeln!(expected, "{}  {}", pin.sha256, pin.name);
    }
    assert_eq!(
        committed.lines().count(),
        pins.len(),
        "pin count differs from all_vectors() ({} pins)",
        pins.len()
    );
    assert_eq!(
        committed, expected,
        "spec-vectors.sha256 is stale: regenerate with \
         `cargo run -p limnifs-conformance --example spec_vectors -- --write`"
    );
}
