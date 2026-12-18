//! Extraction fast-path regression: images built from the shapes the
//! extract pipeline special-cases — incompressible STORE drops
//! (zero-copy slab slices), deduplicated drops referenced by many
//! slices (the shared decoded-drop cache), inline files, and a large
//! compressible single-chunk file — must extract byte-exact through
//! `limni extract`.

use std::path::{Path, PathBuf};

use limnifs_write::{write_directory_with_config, WriteConfig};

fn xorshift(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn collect(dir: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(p: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let Ok(entries) = std::fs::read_dir(p) else {
            return;
        };
        let mut names: Vec<_> = entries.flatten().collect();
        names.sort_by_key(std::fs::DirEntry::file_name);
        for e in names {
            let path = e.path();
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                walk(&path, base, out);
            } else if path.is_file() {
                out.push((rel, std::fs::read(&path).unwrap_or_default()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out
}

fn build_image(src: &Path, cfg: &WriteConfig) -> (PathBuf, Vec<(String, Vec<u8>)>) {
    let _ = std::fs::remove_dir_all(src);
    std::fs::create_dir_all(src.join("nested/deep")).expect("mkdir");
    std::fs::write(src.join("random.bin"), xorshift(1_500_000, 0x1234_5678)).expect("write");
    std::fs::write(src.join("zeros.bin"), vec![0u8; 4 * 1024 * 1024]).expect("write");
    let mut pattern = Vec::with_capacity(2 * 1024 * 1024);
    while pattern.len() < 2 * 1024 * 1024 {
        pattern.extend_from_slice(b"the quick brown fox jumps over the lazy dog\n");
    }
    pattern.truncate(2 * 1024 * 1024);
    std::fs::write(src.join("pattern.txt"), &pattern).expect("write");
    std::fs::write(src.join("nested/deep/small.txt"), b"inline payload\n").expect("write");

    let expected = collect(src);
    let art = write_directory_with_config(src, cfg).expect("pack");

    let dir = src.with_file_name(format!(
        "img-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir img");
    for slab in &art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("sidecar name");
        std::fs::write(dir.join(name), &side.bytes).expect("sidecar");
    }
    let manifest = dir.join("image.lim");
    std::fs::write(&manifest, &art.bytes).expect("manifest");
    (manifest, expected)
}

#[test]
fn extract_fastpaths_are_byte_exact() {
    let base = std::env::temp_dir().join(format!(
        "limni-extract-fastpaths-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let src = base.join("src");
    // A larger chunk size so the compressible files land in big single
    // drops; incompressible chunks stay STORE drops.
    let cfg = WriteConfig::default_v0_1().with_chunk_size(512 * 1024);
    let (manifest, expected) = build_image(&src, &cfg);

    let dest = base.join("out");
    let out = std::process::Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("bin"))
        .args(["extract"])
        .arg(&manifest)
        .arg(&dest)
        .output()
        .expect("spawn limni extract");
    assert!(
        out.status.success(),
        "limni extract failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let got = collect(&dest);
    assert_eq!(got, expected, "extracted tree must be byte-identical");
    let _ = std::fs::remove_dir_all(&base);
}
