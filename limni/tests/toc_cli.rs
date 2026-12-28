//! Integration test: `limni toc <image>` emits the lazy-pull TOC and
//! the emitted TOC reads files back through a locator.

use limnifs_core::fetch::FileLocator;
use limnifs_core::toc::{read_file_via_locator, Toc, TOC_FORMAT};
use limnifs_write::{write_directory_with_config, WriteConfig};
use std::path::PathBuf;
use std::process::Command;

const INLINE: &[u8] = b"inline small file\n";

fn big_content() -> Vec<u8> {
    (0..200_000)
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect()
}

fn bin() -> String {
    std::env::var("CARGO_BIN_EXE_limni").expect("bin")
}

struct Fixture {
    dir: PathBuf,
    image: PathBuf,
    img_dir: PathBuf,
}

impl Fixture {
    fn build(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("limni-toc-cli-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("src");
        let img_dir = dir.join("img");
        std::fs::create_dir_all(src.join("sub")).expect("mkdir src");
        std::fs::create_dir_all(&img_dir).expect("mkdir img");
        std::fs::write(src.join("small.txt"), INLINE).expect("write small");
        std::fs::write(src.join("big.bin"), big_content()).expect("write big");
        std::fs::write(src.join("sub").join("nested.txt"), b"nested content here\n")
            .expect("write nested");

        let mut config = WriteConfig::default_v0_1();
        config.defaults.text_codec = "lz4".into();
        config.defaults.binary_codec = "lz4".into();
        let artifact = write_directory_with_config(&src, &config).expect("pack");
        let image = img_dir.join("image.lim");
        std::fs::write(&image, &artifact.bytes).expect("manifest");
        for slab in &artifact.slabs {
            let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("slab name");
            std::fs::write(img_dir.join(name), &slab.bytes).expect("slab");
        }
        if let Some(side) = &artifact.metadata_sidecar {
            let name =
                limnifs_core::locator::local_sidecar_name(&side.locator).expect("sidecar name");
            std::fs::write(img_dir.join(name), &side.bytes).expect("metadata sidecar");
        }
        Fixture {
            dir,
            image,
            img_dir,
        }
    }
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("spawn limni")
}

#[test]
fn toc_cli_emits_a_working_toc() {
    let fx = Fixture::build("emit");
    let toc_path = fx.dir.join("toc.json");
    let out = run(&[
        "toc",
        fx.image.to_str().unwrap(),
        "--out",
        toc_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "toc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("wrote TOC"), "got: {stdout}");

    let text = std::fs::read_to_string(&toc_path).expect("toc file");
    let toc = Toc::from_json(&text).expect("parse toc");
    assert_eq!(toc.format, TOC_FORMAT);
    assert!(toc.file("/big.bin").is_some());
    assert!(toc.file("/sub/nested.txt").is_some());
    let small = toc.file("/small.txt").expect("small file listed");
    assert!(small.inline, "inline file flagged");

    // The emitted TOC drives the reader: fetch the covering ranges from
    // the image directory through a FileLocator and rebuild the file.
    let locator = FileLocator::new(&fx.img_dir);
    let got = read_file_via_locator(&toc, "/big.bin", &locator, "file:").expect("read via toc");
    assert_eq!(got, big_content());

    // Stdout mode (no --out) prints the JSON.
    let out = run(&["toc", fx.image.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "toc stdout failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid TOC JSON on stdout");
    assert_eq!(value["format"], TOC_FORMAT);
    assert_eq!(toc.root, value["root"].as_str().expect("root hex"));

    // A missing image fails closed.
    let out = run(&["toc", fx.dir.join("nope.lim").to_str().unwrap()]);
    assert!(!out.status.success());
}
