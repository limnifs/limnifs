//! Dump the conformance vectors' encoded manifest bytes as a fuzz seed
//! corpus (issue #572): writes `<out_dir>/<vector>.lim` for every
//! `vectors::all_vectors()` entry.
//!
//! For the decode targets that consume codec/container inputs
//! (`codec_decode`, `slab_decode`, `lmsk_frames`, `metadata_blob`,
//! issue #667) the out-dir name selects the target's structured seed
//! corpus from [`limnifs_conformance::fuzz_seeds::target_seeds`]
//! instead.
//!
//! Usage: `cargo run -p limnifs-conformance --example dump_fuzz_seeds -- fuzz/corpus/<target>`

use std::path::PathBuf;

use limnifs_conformance::builder::ManifestBuilder;
use limnifs_conformance::fuzz_seeds::target_seeds;
use limnifs_conformance::vectors::all_vectors;

fn main() {
    let out = std::env::args()
        .nth(1)
        .map_or_else(|| PathBuf::from("fuzz/corpus"), PathBuf::from);
    std::fs::create_dir_all(&out).expect("create seed dir");
    let target = out
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let mut written = 0usize;
    if let Some(seeds) = target_seeds(target) {
        for seed in seeds {
            std::fs::write(out.join(&seed.name), &seed.bytes).expect("write seed");
            written += 1;
        }
        eprintln!("wrote {written} {target} seeds to {}", out.display());
        return;
    }
    for vector in all_vectors() {
        let artifact = ManifestBuilder::new(vector.spec.clone()).build();
        let name = vector.name.replace('/', "_");
        std::fs::write(out.join(format!("{name}.lim")), &artifact.bytes).expect("write seed");
        written += 1;
    }
    eprintln!("wrote {written} seed manifests to {}", out.display());
}
