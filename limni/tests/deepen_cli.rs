//! Issue #467: `limni deepen <image> --profile <name>` end to end.
//!
//! Builds a fast (LZ4) image, deepens it through the CLI, then checks
//! `limni verify --deep` is clean, `limni history` records the deepen
//! op, `limni cat` reads the file back byte-exact, and the drop
//! identities / codecs changed as expected.

use limnifs_core::codec::{CODEC_LZ4, CODEC_TEXT_XFORM, CODEC_XML_XFORM, CODEC_XZ, CODEC_ZSTD};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, parse_slab,
    parse_slab_index, ManifestCursor,
};
use limnifs_write::{profile, write_directory_with_config, WriteConfig};

fn text_file(tag: usize, bytes: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes);
    let mut i = 0usize;
    while out.len() < bytes {
        let line = format!(
            "line {i} of file {tag}: the quick brown fox jumps over the lazy dog {}\n",
            i.wrapping_mul(2_654_435_761) % 10_007
        );
        out.extend_from_slice(line.as_bytes());
        i += 1;
    }
    out.truncate(bytes);
    out
}

fn build_image(tag: &str, config: &WriteConfig, payload: &[u8]) -> std::path::PathBuf {
    let src = std::env::temp_dir().join(format!("limni-deepen-src-{tag}-{}", std::process::id()));
    let dir = std::env::temp_dir().join(format!("limni-deepen-img-{tag}-{}", std::process::id()));
    for d in [&src, &dir] {
        let _ = std::fs::remove_dir_all(d);
        std::fs::create_dir_all(d).expect("mkdir");
    }
    std::fs::write(src.join("doc.txt"), payload).expect("write doc");
    let art = write_directory_with_config(&src, config).expect("pack");
    std::fs::write(dir.join("image.lim"), &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat sidecar");
        std::fs::write(dir.join(name), &side.bytes).expect("metadata");
    }
    let _ = std::fs::remove_dir_all(&src);
    dir.join("image.lim")
}

/// (drop ids, codecs, slab sidecar paths) from the on-disk image.
fn inspect_image(image: &std::path::Path) -> (Vec<[u8; 32]>, Vec<u8>, Vec<std::path::PathBuf>) {
    let manifest = std::fs::read(image).expect("read manifest");
    let mut cursor = ManifestCursor::new(&manifest);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    parse_metadata_reference(&mut cursor).expect("meta ref");
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    let parent = image.parent().expect("parent");
    let mut ids = Vec::new();
    let mut codecs = Vec::new();
    let mut paths = Vec::new();
    for entry in &slab_index.entries {
        let locator = &entry.locators[0];
        let name = limnifs_core::locator::local_sidecar_name(&locator.uri).expect("flat slab");
        let path = parent.join(name);
        let bytes = std::fs::read(&path).expect("read slab");
        let view = parse_slab(&bytes).expect("slab parses");
        for record in view.drop_records() {
            ids.push(*record.drop_id.as_bytes());
            codecs.push(record.representation.codec);
        }
        paths.push(path);
    }
    (ids, codecs, paths)
}

fn limni(args: &[&str]) -> std::process::Output {
    std::process::Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("bin"))
        .args(args)
        .output()
        .expect("spawn limni")
}

#[test]
fn deepen_cli_round_trip_verify_and_history() {
    let payload = text_file(7, 128 * 1024);
    let image = build_image("cli", &profile::max_speed(), &payload);
    let image_str = image.to_str().expect("utf8 path");

    let (before_ids, before_codecs, _old_slabs) = inspect_image(&image);
    assert!(!before_ids.is_empty(), "fast image must have slab drops");
    assert!(
        before_codecs.iter().all(|&c| c == CODEC_LZ4),
        "max-speed image should be LZ4, got {before_codecs:?}"
    );

    let out = limni(&["deepen", image_str, "--profile", "max-ratio"]);
    assert!(
        out.status.success(),
        "deepen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("deepened:"), "stdout: {stdout}");
    assert!(stdout.contains("recompressed"), "stdout: {stdout}");

    // Identity unchanged; codecs deepened.
    let (after_ids, after_codecs, _new_slabs) = inspect_image(&image);
    assert_eq!(before_ids, after_ids, "DropIds must not change");
    assert!(
        after_codecs.iter().all(|&c| c == CODEC_XZ
            || c == CODEC_TEXT_XFORM
            || c == CODEC_XML_XFORM
            || c == CODEC_ZSTD),
        "deepened drops should be xz/text-xform/xml-xform/zstd, got {after_codecs:?}"
    );

    // `limni verify --deep` is clean on the deepened image.
    let out = limni(&["verify", image_str, "--deep"]);
    assert!(
        out.status.success(),
        "verify --deep failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("all content hashes match"),
        "verify --deep output: {}",
        String::from_utf8_lossy(&out.stdout)
    );

    // History records build + deepen.
    let out = limni(&["history", image_str]);
    assert!(
        out.status.success(),
        "history failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hist = String::from_utf8_lossy(&out.stdout);
    assert!(hist.contains("2 history entries"), "history: {hist}");
    assert!(hist.contains("deepen"), "history: {hist}");

    // The file still reads back byte-exact through the normal CLI.
    let out = limni(&["cat", image_str, "/doc.txt"]);
    assert!(
        out.status.success(),
        "cat failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.stdout, payload, "cat must return the original bytes");
}
