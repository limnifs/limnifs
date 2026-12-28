//! Dump the conformance vectors' encoded manifest bytes as a fuzz seed
//! corpus (issue #572): writes `<out_dir>/<vector>.lim` for every
//! `vectors::all_vectors()` entry.
//!
//! Usage: `cargo run -p limnifs-conformance --example dump_fuzz_seeds -- fuzz/corpus/<target>`

use std::path::PathBuf;

use limnifs_conformance::builder::ManifestBuilder;
use limnifs_conformance::vectors::all_vectors;

fn main() {
    let out = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("fuzz/corpus"));
    std::fs::create_dir_all(&out).expect("create seed dir");
    let mut written = 0usize;
    for vector in all_vectors() {
        let artifact = ManifestBuilder::new(vector.spec.clone()).build();
        let name = vector.name.replace('/', "_");
        std::fs::write(out.join(format!("{name}.lim")), &artifact.bytes).expect("write seed");
        written += 1;
    }
    eprintln!("wrote {written} seed manifests to {}", out.display());
}
