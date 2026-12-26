//! #533 — CLI end-to-end over a dictionary-bearing image: the writer
//! emits dictionary section v2 (content-addressed dictionary drops);
//! `limni verify --deep` is clean, `extract`/`cat` read byte-exact
//! through the v2 dictionary resolution, `limni verify --json` reports
//! the writer's root, and `limni gc` treats the dictionary drops as
//! live content.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limni-dict-v2-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// Log-like text with shared vocabulary (same corpus shape as
/// `limnifs-write/tests/dict_section_v2.rs`).
fn text_content(i: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    const SERVICES: [&str; 4] = ["api", "auth", "billing", "search"];
    let mut out = String::with_capacity(24 * 1024);
    let mut line = 0usize;
    while out.len() < 24 * 1024 {
        let _ = writeln!(
            out,
            "2026-12-{:02}T09:{:02}:{:02}.{:06} service={} req_id=req-{}-{} status={} bytes={} region=us-east-1",
            line % 28 + 1,
            line % 60,
            (line * 7) % 60,
            (line * 991) % 1_000_000,
            SERVICES[i % SERVICES.len()],
            i,
            line,
            200 + (line % 3) * 100,
            (line * 997) % 50_000,
        );
        line += 1;
    }
    out.into_bytes()
}

/// Shared 3 KiB non-printable binary block, identical across files
/// (same corpus shape as `limnifs-write/tests/dict_section_v2.rs`).
fn shared_binary_block() -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    let mut out = Vec::with_capacity(3 * 1024);
    while out.len() < 3 * 1024 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        out.push(u8::try_from((x >> 24) & 0x0F).expect("fits u8") | 0x80);
    }
    out
}

fn binary_content(i: usize) -> Vec<u8> {
    let mut out = shared_binary_block();
    let mut n = u32::try_from(i + 1).expect("fits u32");
    while out.len() < 12 * 1024 {
        n ^= n << 13;
        n ^= n >> 17;
        n ^= n << 5;
        out.push(u8::try_from((n >> 24) & 0x0F).expect("fits u8") | 0x80);
        out.extend_from_slice(&[0x01, 0x02, 0xFE]);
    }
    out
}

fn stage_corpus(root: &Path) -> HashMap<String, Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir corpus");
    let mut expected = HashMap::new();
    for i in 0..60 {
        let content = text_content(i);
        let name = format!("text-{i:03}.txt");
        std::fs::write(root.join(&name), &content).expect("write text");
        expected.insert(name, content);
    }
    for i in 0..60 {
        let content = binary_content(i);
        let name = format!("bin-{i:03}.dat");
        std::fs::write(root.join(&name), &content).expect("write binary");
        expected.insert(name, content);
    }
    expected
}

fn dict_config() -> WriteConfig {
    let mut cfg = WriteConfig::default_v0_1();
    cfg.defaults.text_codec = "zstd".into();
    cfg.defaults.binary_codec = "zstd".into();
    cfg.tournament.codecs = vec!["zstd".to_owned()];
    cfg.dictionaries.enabled = true;
    cfg.dictionaries.min_class_size = 20;
    cfg.dictionaries.max_dict_size = 4096;
    cfg
}

fn write_files(artifact: &WriteArtifact, manifest: &Path) {
    let dir = manifest.parent().expect("parent");
    std::fs::write(manifest, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar
            .locator
            .rsplit(['/', ':'])
            .next()
            .expect("metadata name");
        std::fs::write(dir.join(name), &sidecar.bytes).expect("metadata sidecar");
    }
}

fn limni() -> &'static str {
    env!("CARGO_BIN_EXE_limni")
}

fn run(args: &[&OsStr]) -> std::process::Output {
    let out = Command::new(limni())
        .args(args)
        .output()
        .expect("run limni");
    assert!(
        out.status.success(),
        "limni {:?} failed:\nstdout:\n{}\nstderr:\n{}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
fn cli_verify_deep_extract_cat_gc_on_dictionary_image() {
    let temp = workdir("cli");
    let src = temp.join("src");
    let expected = stage_corpus(&src);
    let cfg = dict_config();
    let artifact = write_directory_with_config(&src, &cfg).expect("write dictionary image");
    // The fixture must actually carry a dictionary (else this test
    // poses no v2 question at all).
    assert!(
        limnifs_core::verify::dictionary_section_from_manifest(&artifact.bytes)
            .expect("manifest walk")
            .is_some_and(|s| !s.is_empty()),
        "fixture must carry a dictionary section"
    );

    let image_dir = temp.join("image");
    std::fs::create_dir_all(&image_dir).expect("mkdir image dir");
    let image = image_dir.join("image.lim");
    write_files(&artifact, &image);

    // 1. verify --deep: every drop (dictionary drops included) decodes
    //    and hashes to its DropId; dict-aided drops decode through the
    //    v2 section resolved from the slab store.
    let deep = run(&[
        OsStr::new("verify"),
        OsStr::new("--deep"),
        image.as_os_str(),
    ]);
    let deep_stdout = String::from_utf8_lossy(&deep.stdout);
    assert!(
        deep_stdout.contains("all content hashes match"),
        "verify --deep output: {deep_stdout}"
    );

    // 2. verify --json reports the writer's MerkleRoot (the v2
    //    dictionary section is an index with no Merkle slot).
    let json = run(&[
        OsStr::new("verify"),
        OsStr::new("--json"),
        image.as_os_str(),
    ]);
    let json_stdout = String::from_utf8_lossy(&json.stdout);
    let needle = "\"merkle_root\":\"";
    let start = json_stdout
        .find(needle)
        .unwrap_or_else(|| panic!("no merkle_root in verify --json output: {json_stdout}"));
    let rest = &json_stdout[start + needle.len()..];
    let end = rest.find('"').expect("closing quote");
    assert_eq!(
        &rest[..end],
        artifact.merkle_root.to_text(),
        "CLI root must equal the writer's root"
    );

    // 3. extract is byte-exact.
    let dest = temp.join("extracted");
    run(&[OsStr::new("extract"), image.as_os_str(), dest.as_os_str()]);
    for (name, bytes) in &expected {
        let got = std::fs::read(dest.join(name))
            .unwrap_or_else(|e| panic!("extracted {name} missing: {e}"));
        assert_eq!(&got, bytes, "extract byte-exact {name}");
    }

    // 4. cat streams a dict-aided file byte-exact (both classes).
    for name in ["text-000.txt", "bin-000.dat"] {
        let cat = run(&[
            OsStr::new("cat"),
            image.as_os_str(),
            OsStr::new(&format!("/{name}")),
        ]);
        assert_eq!(cat.stdout, expected[name], "cat byte-exact {name}");
    }

    // 5. gc: the dictionary drops are live content, not garbage.
    let gc = run(&[OsStr::new("gc"), image.as_os_str()]);
    let gc_stdout = String::from_utf8_lossy(&gc.stdout);
    assert!(
        gc_stdout.contains("status: clean (no garbage)"),
        "gc must treat dictionary drops as referenced: {gc_stdout}"
    );

    let _ = std::fs::remove_dir_all(&temp);
}
