//! Integration tests for the CLI conveniences (#524): `limni completions`,
//! `limni limn --dry-run` (+ `--json`), and `limni convert`.
//!
//! Lives in `tests/` so `CARGO_BIN_EXE_limni` is set.

use std::path::{Path, PathBuf};
use std::process::Command;

fn limni() -> Command {
    Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("CARGO_BIN_EXE_limni"))
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limni-cli-524-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir scratch");
    dir
}

/// A small tree with one inline file, one text file, and one
/// incompressible file (pseudo-random, deterministic).
fn sample_tree(root: &Path) {
    std::fs::create_dir_all(root.join("sub")).expect("mkdir sub");
    std::fs::write(root.join("tiny.txt"), b"inline").expect("tiny");
    std::fs::write(
        root.join("sub").join("readme.txt"),
        "the quick brown fox jumps over the lazy dog\n".repeat(4_000),
    )
    .expect("text");
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let noise: Vec<u8> = (0..70_000)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u8::try_from(state >> 56).unwrap_or(0)
        })
        .collect();
    std::fs::write(root.join("noise.bin"), noise).expect("noise");
}

fn run(args: &[&str]) -> std::process::Output {
    limni()
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("spawn limni {args:?}: {e}"))
}

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// First `label: <n>` integer on a line of CLI output.
fn labelled_count(text: &str, label: &str) -> u64 {
    let line = text
        .lines()
        .find(|l| l.contains(&format!("{label}: ")))
        .unwrap_or_else(|| panic!("no line with '{label}: ' in:\n{text}"));
    let after = line.split(&format!("{label}: ")).nth(1).expect("split");
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse()
        .unwrap_or_else(|e| panic!("parse '{label}' from {line:?}: {e}"))
}

#[test]
fn completions_emit_scripts_for_every_shell() {
    let bash = run(&["completions", "bash"]);
    assert!(bash.status.success(), "bash: {}", stderr(&bash));
    assert!(
        stdout(&bash).contains("_limni"),
        "bash script defines the _limni completion function"
    );
    let zsh = run(&["completions", "zsh"]);
    assert!(zsh.status.success(), "zsh: {}", stderr(&zsh));
    assert!(
        stdout(&zsh).contains("#compdef limni"),
        "zsh script declares #compdef limni"
    );
    let fish = run(&["completions", "fish"]);
    assert!(fish.status.success(), "fish: {}", stderr(&fish));
    assert!(
        stdout(&fish).contains("complete -c limni"),
        "fish script registers limni completions"
    );
    // The generated scripts are derived from the live clap tree, so
    // the new subcommands are completable.
    assert!(stdout(&bash).contains("completions"));
    assert!(stdout(&bash).contains("convert"));

    let bad = run(&["completions", "powershell"]);
    assert_eq!(bad.status.code(), Some(2), "unknown shell is a usage error");
}

#[test]
fn dry_run_writes_nothing_and_matches_the_real_build() {
    let dir = scratch("dry-run");
    let src = dir.join("src");
    sample_tree(&src);
    let before: Vec<_> = walk(&dir)
        .into_iter()
        .filter(|p| p.starts_with(&src))
        .collect();

    let out = run(&[
        "limn",
        src.to_str().expect("utf8"),
        dir.join("out.lim").to_str().expect("utf8"),
        "--dry-run",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("dry run:"), "{text}");
    assert!(text.contains("nothing written"), "{text}");
    assert!(text.contains("predicted drops:"), "{text}");
    assert!(text.contains("per-class codec decisions:"), "{text}");
    assert!(text.contains("incompressible"), "{text}");
    assert!(text.contains("store"), "{text}");

    // Nothing was written next to the (ignored) output path, and the
    // source tree is untouched.
    let after: Vec<_> = walk(&dir)
        .into_iter()
        .filter(|p| p.starts_with(&src))
        .collect();
    assert_eq!(before, after, "source tree unchanged");
    assert!(
        !dir.join("out.lim").exists(),
        "dry run must not write the manifest"
    );
    assert!(
        walk(&dir)
            .iter()
            .all(|p| p.starts_with(&src) || p == &src || p == &dir),
        "no sidecars written: {:?}",
        walk(&dir)
    );
    let predicted = labelled_count(&text, "predicted drops");
    let total = labelled_count(&text, "input bytes");
    let src_bytes: u64 = ["tiny.txt", "sub/readme.txt", "noise.bin"]
        .iter()
        .map(|f| std::fs::metadata(src.join(f)).expect("meta").len())
        .sum();
    assert_eq!(
        total, src_bytes,
        "total input bytes is the tree's file bytes"
    );

    // The real build under the same config emits exactly that many drops.
    let real = run(&[
        "limn",
        src.to_str().expect("utf8"),
        dir.join("real.lim").to_str().expect("utf8"),
    ]);
    assert!(real.status.success(), "stderr: {}", stderr(&real));
    assert_eq!(
        labelled_count(&stdout(&real), "drops"),
        predicted,
        "predicted drop count equals the written image's drop count"
    );
    let verify = run(&[
        "verify",
        dir.join("real.lim").to_str().expect("utf8"),
        "--deep",
    ]);
    assert!(verify.status.success(), "stderr: {}", stderr(&verify));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_json_reports_the_plan() {
    let dir = scratch("dry-run-json");
    let src = dir.join("src");
    sample_tree(&src);
    let out = run(&["limn", src.to_str().expect("utf8"), "--dry-run", "--json"]);
    assert!(out.status.success(), "stderr: {}", stderr(&out));
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("dry-run --json emits valid JSON");
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["files"], 3, "three regular files: {v}");
    assert_eq!(v["dirs"], 2, "root + sub: {v}");
    assert_eq!(v["inline_files"], 1, "tiny.txt: {v}");
    assert_eq!(v["inline_bytes"], 6);
    assert_eq!(v["duplicate_drops"], 0);
    assert_eq!(v["solid_groups"], false);
    assert!(v["predicted_drops"].as_u64().unwrap_or(0) >= 2, "{v}");
    assert!(v["total_input_bytes"].as_u64().unwrap_or(0) > 70_000, "{v}");
    assert!(
        v["classes"]["text"]["drops"].as_u64().unwrap_or(0) >= 1,
        "text class tallied: {v}"
    );
    assert!(
        v["classes"]["incompressible"]["decisions"]["store"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "incompressible chunks are stored: {v}"
    );
    assert!(
        !v["notes"].as_array().expect("notes").is_empty(),
        "exactness notes present: {v}"
    );
    assert!(
        !dir.join("out.lim").exists()
            && walk(&dir)
                .iter()
                .all(|p| p.starts_with(&src) || p == &src || p == &dir),
        "JSON dry run writes nothing: {:?}",
        walk(&dir)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn json_requires_dry_run() {
    let dir = scratch("json-requires");
    let src = dir.join("src");
    sample_tree(&src);
    let out = run(&["limn", src.to_str().expect("utf8"), "--json"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "--json without --dry-run is a usage error: {}",
        stderr(&out)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "tar")]
#[test]
fn dry_run_rejects_from_tar_with_a_clear_message() {
    let dir = scratch("dry-run-tar");
    let out = run(&[
        "limn",
        "--from-tar",
        dir.join("x.tar").to_str().expect("utf8"),
        dir.join("out.lim").to_str().expect("utf8"),
        "--dry-run",
    ]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("directory sources only"),
        "stderr: {}",
        stderr(&out)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every path under `root` (depth-first, excluding `root` itself's
/// children only — includes `root`).
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![root.to_path_buf()];
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path.clone());
            }
            out.push(path);
        }
    }
    out.sort();
    out
}

#[cfg(feature = "tar")]
mod convert_tests {
    use super::*;

    /// Build a ustar (GNU-header) tar in memory: the same fixture shape
    /// as `tar_stream.rs`, with explicit entry names and no `./` prefix
    /// (the stream writer rejects `.` path components, like real tars).
    fn tar_bytes(src: &Path) -> Vec<u8> {
        let readme = std::fs::read(src.join("sub").join("readme.txt")).expect("readme");
        let noise = std::fs::read(src.join("noise.bin")).expect("noise");
        let mut builder = tar::Builder::new(Vec::new());
        add_file(&mut builder, "tiny.txt", b"inline");
        add_dir(&mut builder, "sub");
        add_file(&mut builder, "sub/readme.txt", &readme);
        add_file(&mut builder, "noise.bin", &noise);
        builder.into_inner().expect("tar bytes")
    }

    fn add_file(builder: &mut tar::Builder<Vec<u8>>, name: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(u64::try_from(data.len()).unwrap_or(0));
        header.set_mode(0o644);
        header.set_mtime(1_700_000_000);
        builder
            .append_data(&mut header, name, data)
            .expect("append file");
    }

    fn add_dir(builder: &mut tar::Builder<Vec<u8>>, name: &str) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
        builder
            .append_data(&mut header, format!("{name}/"), std::io::empty())
            .expect("append dir");
    }

    /// A gzip member whose deflate body is stored (uncompressed) blocks
    /// — enough to exercise the decoder without an external gzip tool.
    fn gzip_stored(data: &[u8]) -> Vec<u8> {
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xffff_ffffu32;
            for &b in data {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    let lsb = crc & 1;
                    crc >>= 1;
                    if lsb != 0 {
                        crc ^= 0xedb8_8320;
                    }
                }
            }
            !crc
        }
        let mut out = vec![0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff];
        let mut rest = data;
        while !rest.is_empty() {
            let n = rest.len().min(65_535);
            let (block, tail) = rest.split_at(n);
            rest = tail;
            let final_block = u8::from(rest.is_empty());
            let len = u16::try_from(n).unwrap_or(0);
            out.push(final_block); // BFINAL, BTYPE=00 (stored)
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(block);
        }
        out.extend_from_slice(&crc32(data).to_le_bytes());
        let isize =
            u32::try_from(u64::try_from(data.len()).unwrap_or(0) % (1u64 << 32)).unwrap_or(0);
        out.extend_from_slice(&isize.to_le_bytes());
        out
    }

    fn deep_verify(image: &Path) {
        let out = run(&["verify", image.to_str().expect("utf8"), "--deep"]);
        assert!(out.status.success(), "verify --deep: {}", stderr(&out));
    }

    #[test]
    fn convert_packs_a_tar_by_magic_and_deep_verifies() {
        let dir = scratch("convert-tar");
        let src = dir.join("src");
        sample_tree(&src);
        // No .tar extension: detection must come from the ustar magic.
        let archive = dir.join("blob.dat");
        std::fs::write(&archive, tar_bytes(&src)).expect("write tar");
        let image = dir.join("out.lim");
        let out = run(&[
            "convert",
            archive.to_str().expect("utf8"),
            image.to_str().expect("utf8"),
        ]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert!(image.exists(), "manifest written");
        deep_verify(&image);
        let cat = run(&["cat", image.to_str().expect("utf8"), "tiny.txt"]);
        assert!(cat.status.success(), "stderr: {}", stderr(&cat));
        assert_eq!(cat.stdout, b"inline");
        let big = run(&["cat", image.to_str().expect("utf8"), "sub/readme.txt"]);
        assert!(big.status.success(), "stderr: {}", stderr(&big));
        assert_eq!(
            big.stdout,
            std::fs::read(src.join("sub").join("readme.txt")).expect("readme"),
            "text entry round-trips byte-exact"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_packs_a_tar_gz_and_tgz_and_deep_verifies() {
        let dir = scratch("convert-tgz");
        let src = dir.join("src");
        sample_tree(&src);
        let tar = tar_bytes(&src);
        for name in ["tree.tar.gz", "tree.tgz"] {
            let archive = dir.join(name);
            std::fs::write(&archive, gzip_stored(&tar)).expect("write tgz");
            let image = dir.join(format!("{}.lim", name.trim_start_matches("tree.")));
            let out = run(&[
                "convert",
                archive.to_str().expect("utf8"),
                image.to_str().expect("utf8"),
            ]);
            assert!(out.status.success(), "{name}: {}", stderr(&out));
            assert!(image.exists(), "{name}: manifest written");
            deep_verify(&image);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_rejects_malformed_squashfs_dwarfs_and_unknown_inputs() {
        let dir = scratch("convert-reject");
        let squashfs = dir.join("root.squashfs");
        let mut sq = b"hsqs".to_vec();
        sq.extend_from_slice(&[0u8; 512]);
        std::fs::write(&squashfs, &sq).expect("squashfs");
        let dwarfs = dir.join("root.dwarfs");
        let mut dw = b"DWARFS".to_vec();
        dw.extend_from_slice(&[0u8; 512]);
        std::fs::write(&dwarfs, &dw).expect("dwarfs");
        let unknown = dir.join("notes.txt");
        std::fs::write(&unknown, b"just text, not an archive at all").expect("text");

        for (input, needle) in [
            (&squashfs, "squashfs:"),
            (&dwarfs, "dwarfs:"),
            (&unknown, "unrecognized archive format"),
        ] {
            let image = dir.join("never.lim");
            let out = run(&[
                "convert",
                input.to_str().expect("utf8"),
                image.to_str().expect("utf8"),
            ]);
            assert!(
                !out.status.success(),
                "{} must be rejected",
                input.display()
            );
            assert_eq!(out.status.code(), Some(1));
            let err = stderr(&out);
            assert!(err.contains(needle), "{needle:?} missing from: {err}");
            assert!(!image.exists(), "no output for rejected input");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_packs_a_squashfs_image() {
        let dir = scratch("convert-squashfs");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("interop")
            .join("squashfs-gzip.squashfs");
        let image = dir.join("out.lim");
        let out = run(&[
            "convert",
            fixture.to_str().expect("utf8"),
            image.to_str().expect("utf8"),
        ]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert!(image.exists(), "manifest written");
        deep_verify(&image);
        let cat = run(&["cat", image.to_str().expect("utf8"), "README.txt"]);
        assert!(cat.status.success(), "stderr: {}", stderr(&cat));
        assert!(cat.stdout.starts_with(b"LimniFS interop fixture"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_packs_a_dwarfs_image() {
        let dir = scratch("convert-dwarfs");
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("interop")
            .join("dwarfs-zstd.dwarfs");
        let image = dir.join("out.lim");
        let out = run(&[
            "convert",
            fixture.to_str().expect("utf8"),
            image.to_str().expect("utf8"),
        ]);
        assert!(out.status.success(), "stderr: {}", stderr(&out));
        assert!(image.exists(), "manifest written");
        deep_verify(&image);
        let cat = run(&["cat", image.to_str().expect("utf8"), "tiny.txt"]);
        assert!(cat.status.success(), "stderr: {}", stderr(&cat));
        assert_eq!(cat.stdout, b"tiny\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_rejects_a_corrupt_gzip_payload() {
        let dir = scratch("convert-corrupt");
        let src = dir.join("src");
        sample_tree(&src);
        let mut gz = gzip_stored(&tar_bytes(&src));
        // Flip a byte in the stored payload: the CRC-32 must catch it.
        let mid = gz.len() / 2;
        gz[mid] ^= 0x5a;
        let archive = dir.join("tree.tgz");
        std::fs::write(&archive, &gz).expect("write tgz");
        let image = dir.join("out.lim");
        let out = run(&[
            "convert",
            archive.to_str().expect("utf8"),
            image.to_str().expect("utf8"),
        ]);
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(
            err.contains("gzip:") || err.contains("tar"),
            "decode failure surfaces: {err}"
        );
        assert!(!image.exists(), "no output for a corrupt archive");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Without the `tar` feature, detection still runs (so SquashFS /
/// DwarFS get the precise message) and tar-family inputs report the
/// missing feature instead of failing obscurely.
#[cfg(not(feature = "tar"))]
mod convert_without_tar_tests {
    use super::*;

    #[test]
    fn convert_reports_the_missing_tar_feature_for_tar_inputs() {
        let dir = scratch("convert-no-tar");
        let mut tar = vec![0u8; 1024];
        tar[257..262].copy_from_slice(b"ustar");
        let archive = dir.join("tree.tar");
        std::fs::write(&archive, &tar).expect("write tar");
        let image = dir.join("out.lim");
        let out = run(&[
            "convert",
            archive.to_str().expect("utf8"),
            image.to_str().expect("utf8"),
        ]);
        assert!(!out.status.success());
        let err = stderr(&out);
        assert!(err.contains("`tar` feature"), "stderr: {err}");
        assert!(!image.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn convert_reports_the_missing_tar_feature_for_all_archive_formats() {
        let dir = scratch("convert-no-tar-formats");
        let squashfs = dir.join("root.squashfs");
        std::fs::write(&squashfs, [b"hsqs".as_slice(), &[0u8; 64]].concat()).expect("squashfs");
        let dwarfs = dir.join("root.dwarfs");
        std::fs::write(&dwarfs, [b"DWARFS".as_slice(), &[0u8; 64]].concat()).expect("dwarfs");
        for (input, needle) in [(&squashfs, "squashfs"), (&dwarfs, "dwarfs")] {
            let out = run(&[
                "convert",
                input.to_str().expect("utf8"),
                dir.join("out.lim").to_str().expect("utf8"),
            ]);
            assert!(!out.status.success());
            let err = stderr(&out);
            assert!(err.contains(needle), "{needle:?} missing from: {err}");
            assert!(err.contains("`tar` feature"), "names the feature: {err}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
