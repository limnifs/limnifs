//! Generate the JS smoke fixture for the wasm ops (`#494`).
//!
//! Usage:
//! `cargo run -p limnifs-wasm --example make_smoke_fixture -- <out-dir>`
//!
//! Writes `<out-dir>/a.lim` + `a.packed`, `b.lim` + `b.packed`,
//! `big.bin` (the expected bytes of `sub/big.bin`), `expect.json`, and
//! `served/{a,b}/` (manifest + sidecar files) for the SDK URL smoke.
//! `limnifs-wasm/js/smoke.cjs` consumes the directory from Node.

use std::path::{Path, PathBuf};

use serde::Serialize;

const HELLO: &str = "hello from wasm ops\n";

fn pack_slabs(slabs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        &u32::try_from(slabs.len())
            .expect("slab count fits u32")
            .to_le_bytes(),
    );
    for slab in slabs {
        out.extend_from_slice(
            &u32::try_from(slab.len())
                .expect("slab length fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(slab);
    }
    out
}

fn big_blob() -> Vec<u8> {
    (0..120_000usize)
        .map(|i| u8::try_from((i * 19 + 5) % 251).expect("mod 251 fits u8"))
        .collect()
}

fn write_tree(root: &Path, files: &[(&str, &[u8])]) {
    std::fs::create_dir_all(root).expect("mkdir root");
    for (path, content) in files {
        let full = root.join(path);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("mkdir parent");
        }
        std::fs::write(full, content).expect("write file");
    }
}

fn write_served(out: &Path, tag: &str, artifact: &limnifs_write::WriteArtifact) {
    let served = out.join("served").join(tag);
    std::fs::create_dir_all(&served).expect("mkdir served");
    std::fs::write(served.join("image.lim"), &artifact.bytes).expect("write served manifest");
    for slab in &artifact.slabs {
        let name =
            limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab locator");
        std::fs::write(served.join(name), &slab.bytes).expect("write served slab");
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&sidecar.locator)
            .expect("flat metadata locator");
        std::fs::write(served.join(name), &sidecar.bytes).expect("write served metadata");
    }
}

#[derive(Serialize)]
struct Expected {
    a_paths: Vec<String>,
    b_paths: Vec<String>,
    a_merkle_root: String,
    b_merkle_root: String,
    diff_added: Vec<String>,
    diff_removed: Vec<String>,
    diff_changed: Vec<String>,
    hello: String,
    logical_bytes_a: u64,
    file_count_a: usize,
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .map_or_else(|| PathBuf::from("target/wasm-smoke-fixture"), PathBuf::from);
    std::fs::create_dir_all(&out).expect("mkdir out");

    let big = big_blob();
    let a_files: Vec<(&str, &[u8])> = vec![
        ("gone.txt", b"removed"),
        ("hello.txt", HELLO.as_bytes()),
        ("keep.txt", b"keep"),
        ("mod.txt", b"v1"),
        ("sub/big.bin", big.as_slice()),
    ];
    let b_files: Vec<(&str, &[u8])> = vec![
        ("hello.txt", HELLO.as_bytes()),
        ("keep.txt", b"keep"),
        ("mod.txt", b"v2"),
        ("new.txt", b"new"),
        ("sub/big.bin", big.as_slice()),
    ];

    let work = std::env::temp_dir().join(format!("limnifs-wasm-smoke-src-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    write_tree(&work.join("a"), &a_files);
    write_tree(&work.join("b"), &b_files);
    let art_a = limnifs_write::write_directory(&work.join("a")).expect("pack a");
    let art_b = limnifs_write::write_directory(&work.join("b")).expect("pack b");
    let _ = std::fs::remove_dir_all(&work);

    std::fs::write(out.join("a.lim"), &art_a.bytes).expect("write a.lim");
    std::fs::write(
        out.join("a.packed"),
        pack_slabs(
            &art_a
                .slabs
                .iter()
                .map(|s| s.bytes.clone())
                .collect::<Vec<_>>(),
        ),
    )
    .expect("write a.packed");
    std::fs::write(out.join("b.lim"), &art_b.bytes).expect("write b.lim");
    std::fs::write(
        out.join("b.packed"),
        pack_slabs(
            &art_b
                .slabs
                .iter()
                .map(|s| s.bytes.clone())
                .collect::<Vec<_>>(),
        ),
    )
    .expect("write b.packed");
    std::fs::write(out.join("big.bin"), &big).expect("write big.bin");
    // URL-loading fixture: a manifest plus its slab sidecars in a
    // subdirectory, so the SDK's open(url) can fetch them over HTTP.
    write_served(&out, "a", &art_a);
    write_served(&out, "b", &art_b);

    let expected = Expected {
        a_paths: vec![
            "gone.txt".into(),
            "hello.txt".into(),
            "keep.txt".into(),
            "mod.txt".into(),
            "sub".into(),
            "sub/big.bin".into(),
        ],
        b_paths: vec![
            "hello.txt".into(),
            "keep.txt".into(),
            "mod.txt".into(),
            "new.txt".into(),
            "sub".into(),
            "sub/big.bin".into(),
        ],
        a_merkle_root: art_a.merkle_root.to_string(),
        b_merkle_root: art_b.merkle_root.to_string(),
        diff_added: vec!["new.txt".into()],
        diff_removed: vec!["gone.txt".into()],
        diff_changed: vec!["mod.txt".into()],
        hello: HELLO.to_string(),
        logical_bytes_a: a_files.iter().map(|(_, c)| c.len() as u64).sum(),
        file_count_a: a_files.len(),
    };
    std::fs::write(
        out.join("expect.json"),
        serde_json::to_string_pretty(&expected).expect("serialize"),
    )
    .expect("write expect.json");

    println!(
        "smoke fixture written to {} (a root {}, b root {})",
        out.display(),
        expected.a_merkle_root,
        expected.b_merkle_root
    );
}
