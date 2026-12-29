//! Pin and verify the conformance vectors (#571).
//!
//! Builds every `vectors::all_vectors()` manifest with the reference
//! builder and reports the SHA-256 of its encoded bytes — the pin the
//! spec document (`docs/format-spec.md`) references. The committed
//! pin list is `limnifs-conformance/spec-vectors.sha256`.
//!
//! Usage:
//!   cargo run -p limnifs-conformance --example spec_vectors
//!   cargo run -p limnifs-conformance --example spec_vectors -- --verify
//!   cargo run -p limnifs-conformance --example spec_vectors -- --write
//!   cargo run -p limnifs-conformance --example spec_vectors -- --out DIR
//!
//! `--verify` exits non-zero on any mismatch (a missing, extra or
//! altered vector); `--write` regenerates the pin list; `--out DIR`
//! also writes each vector's encoded manifest as `<name>.lim` for
//! another implementation to consume.

use std::fmt::Write as _;
use std::path::PathBuf;

use limnifs_conformance::builder::ManifestBuilder;
use limnifs_conformance::vectors::all_vectors;
use sha2::{Digest, Sha256};

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verify = args.iter().any(|a| a == "--verify");
    let write = args.iter().any(|a| a == "--write");
    let out_dir = args
        .windows(2)
        .find(|w| w[0] == "--out")
        .map(|w| PathBuf::from(&w[1]));
    let pins_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("spec-vectors.sha256");

    let mut vectors = all_vectors();
    vectors.sort_by(|a, b| a.name.cmp(&b.name));
    let mut pins: Vec<(String, String)> = Vec::with_capacity(vectors.len());
    for vector in &vectors {
        let artifact = ManifestBuilder::new(vector.spec.clone()).build();
        pins.push((
            hex(&Sha256::digest(&artifact.bytes)),
            vector.name.to_string(),
        ));
        if let Some(dir) = &out_dir {
            std::fs::create_dir_all(dir).expect("create out dir");
            let file = dir.join(format!("{}.lim", vector.name.replace('/', "_")));
            std::fs::write(file, &artifact.bytes).expect("write vector");
        }
    }

    if write {
        let mut text = String::new();
        let _ = writeln!(
            text,
            "# LimniFS conformance vector pins (#571): SHA-256 of each vector's encoded manifest."
        );
        let _ = writeln!(
            text,
            "# Regenerate with: cargo run -p limnifs-conformance --example spec_vectors -- --write"
        );
        for (digest, name) in &pins {
            let _ = writeln!(text, "{digest}  {name}");
        }
        std::fs::write(&pins_path, text).expect("write pin file");
        eprintln!(
            "wrote {} vector pins to {}",
            pins.len(),
            pins_path.display()
        );
        return;
    }

    if verify {
        let expected = std::fs::read_to_string(&pins_path).unwrap_or_else(|e| {
            eprintln!("cannot read {}: {e}", pins_path.display());
            std::process::exit(1);
        });
        let mut want: Vec<(String, String)> = Vec::new();
        for line in expected.lines() {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let (digest, name) = line.split_once("  ").expect("pin line: <sha256>  <name>");
            want.push((digest.to_string(), name.to_string()));
        }
        want.sort();
        let mut got = pins.clone();
        got.sort();
        if got == want {
            println!("{} vector pins verified", got.len());
            return;
        }
        let missing: Vec<&String> = want
            .iter()
            .filter(|(_, n)| !got.iter().any(|(_, g)| g == n))
            .map(|(_, n)| n)
            .collect();
        let extra: Vec<&String> = got
            .iter()
            .filter(|(_, n)| !want.iter().any(|(_, w)| w == n))
            .map(|(_, n)| n)
            .collect();
        let altered: Vec<&String> = want
            .iter()
            .filter(|(d, n)| got.iter().any(|(gd, gn)| gn == n && gd != d))
            .map(|(_, n)| n)
            .collect();
        eprintln!(
            "vector pins mismatch: {} missing, {} extra, {} altered",
            missing.len(),
            extra.len(),
            altered.len()
        );
        for n in missing {
            eprintln!("  missing: {n}");
        }
        for n in extra {
            eprintln!("  extra: {n}");
        }
        for n in altered {
            eprintln!("  altered: {n}");
        }
        std::process::exit(1);
    }

    for (digest, name) in &pins {
        println!("{digest}  {name}");
    }
}
