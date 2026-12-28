//! Integration test: `limni prove`, `prove-verify`, `prove-range` and
//! `verify-range` end to end.

use limnifs_write::{write_directory_with_config, WriteConfig};
use std::path::PathBuf;
use std::process::Command;

const VISIBLE: &[u8] = b"hello visible world\n";
const SECRET: &[u8] = b"secret bytes\n";
const BIG_LEN: usize = 20_000;

fn big_content() -> Vec<u8> {
    (0..BIG_LEN)
        .map(|i| u8::try_from((i * 73 + 11) % 251).unwrap())
        .collect()
}

fn pad_content() -> Vec<u8> {
    (0..3000)
        .map(|i| u8::try_from((i * 31 + 7) % 251).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn bin() -> String {
    std::env::var("CARGO_BIN_EXE_limni").expect("bin")
}

struct Fixture {
    dir: PathBuf,
    image: PathBuf,
    root_hex: String,
}

impl Fixture {
    fn build(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("limni-prove-cli-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let src = dir.join("src");
        let img_dir = dir.join("img");
        std::fs::create_dir_all(src.join("sub")).expect("mkdir src");
        std::fs::create_dir_all(&img_dir).expect("mkdir img");
        std::fs::write(src.join("visible.txt"), VISIBLE).expect("write visible");
        std::fs::write(src.join("sub").join("secret.txt"), SECRET).expect("write secret");
        std::fs::write(src.join("pad.bin"), pad_content()).expect("write pad");
        std::fs::write(src.join("big.bin"), big_content()).expect("write big");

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
            root_hex: hex(artifact.merkle_root.as_bytes()),
        }
    }
}

fn run(args: &[&str]) -> std::process::Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("spawn limni")
}

fn slice_range(content: &[u8], offset: u64, length: u64) -> &[u8] {
    let start = usize::try_from(offset).expect("offset fits usize");
    let end = usize::try_from(offset + length).expect("range end fits usize");
    &content[start..end]
}

#[test]
fn prove_and_verify_round_trip() {
    let fx = Fixture::build("membership");
    let proof_path = fx.dir.join("proof.json");
    let out = run(&[
        "prove",
        fx.image.to_str().unwrap(),
        "--path",
        "/visible.txt",
        "--out",
        proof_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "prove failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proof_text = std::fs::read_to_string(&proof_path).expect("proof file");
    let value: serde_json::Value = serde_json::from_str(&proof_text).expect("valid proof JSON");
    assert_eq!(value["proof_type"], "membership");
    assert_eq!(value["path"], "/visible.txt");
    assert!(!proof_text.contains("secret.txt"), "other path leaked");

    // Verify against the writer's root (hex form).
    let out = run(&[
        "prove-verify",
        proof_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
    ]);
    assert!(
        out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("proof verified: membership"),
        "got: {stdout}"
    );
    assert!(stdout.contains("/visible.txt"), "got: {stdout}");

    // Verify without --root (internal consistency, root printed).
    let out = run(&["prove-verify", proof_path.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("proof verified: membership"),
        "got: {stdout}"
    );

    // Wrong root must fail.
    let out = run(&[
        "prove-verify",
        proof_path.to_str().unwrap(),
        "--root",
        &"00".repeat(32),
    ]);
    assert!(!out.status.success(), "wrong root should fail verification");

    // Tampered proof must fail.
    let mut tampered: serde_json::Value = value.clone();
    tampered["path"] = serde_json::Value::String("/sub/secret.txt".to_owned());
    let tampered_path = fx.dir.join("tampered.json");
    std::fs::write(&tampered_path, serde_json::to_string(&tampered).unwrap()).expect("write");
    let out = run(&[
        "prove-verify",
        tampered_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
    ]);
    assert!(!out.status.success(), "tampered path should fail");

    // Tampered chunk data must fail.
    let mut tampered_data: serde_json::Value = value;
    let chunk = tampered_data["chunks"][0]["data"]
        .as_str()
        .unwrap()
        .to_owned();
    let flipped = if chunk.starts_with('0') { "1" } else { "0" };
    tampered_data["chunks"][0]["data"] =
        serde_json::Value::String(format!("{flipped}{}", &chunk[1..]));
    let tampered_path = fx.dir.join("tampered-data.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_string(&tampered_data).unwrap(),
    )
    .expect("write");
    let out = run(&[
        "prove-verify",
        tampered_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
    ]);
    assert!(!out.status.success(), "tampered chunk should fail");
}

#[test]
fn predicate_proof_round_trip() {
    let fx = Fixture::build("predicate");
    let big = big_content();
    let digest = limnifs_core::hash_section(&big);
    let prefix = hex(&digest[..4]);

    let out = run(&[
        "prove",
        fx.image.to_str().unwrap(),
        "--path",
        "/big.bin",
        "--predicate",
        "size<=20000",
        "--predicate",
        &format!("hash-prefix={prefix}"),
    ]);
    assert!(
        out.status.success(),
        "prove predicate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proof_text = String::from_utf8(out.stdout).expect("utf8 stdout");
    let value: serde_json::Value = serde_json::from_str(&proof_text).expect("valid proof JSON");
    assert_eq!(value["proof_type"], "predicate");
    assert_eq!(value["membership"]["path"], "/big.bin");
    assert_eq!(value["predicates"].as_array().unwrap().len(), 2);

    let proof_path = fx.dir.join("predicate.json");
    std::fs::write(&proof_path, &proof_text).expect("write proof");
    let out = run(&[
        "prove-verify",
        proof_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
    ]);
    assert!(
        out.status.success(),
        "verify predicate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("proof verified: predicate"),
        "got: {stdout}"
    );
    assert!(stdout.contains("holds:    size<=20000"), "got: {stdout}");

    // A predicate that does not hold is refused at generation.
    let out = run(&[
        "prove",
        fx.image.to_str().unwrap(),
        "--path",
        "/visible.txt",
        "--predicate",
        "size<=1",
    ]);
    assert!(
        !out.status.success(),
        "false predicate should not emit a proof"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn range_proof_round_trip() {
    let fx = Fixture::build("range");
    let big = big_content();
    let offset: u64 = 1234;
    let length: u64 = 4321;
    let proof_path = fx.dir.join("range.json");
    let out = run(&[
        "prove-range",
        fx.image.to_str().unwrap(),
        "--path",
        "/big.bin",
        "--offset",
        &offset.to_string(),
        "--length",
        &length.to_string(),
        "--out",
        proof_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "prove-range failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proof_text = std::fs::read_to_string(&proof_path).expect("range proof file");
    let value: serde_json::Value = serde_json::from_str(&proof_text).expect("valid proof JSON");
    assert_eq!(value["membership"]["path"], "/big.bin");
    assert_eq!(value["offset"], offset);
    assert_eq!(value["length"], length);
    assert_ne!(value["drops"].as_array().expect("drops").len(), 0);
    assert!(!proof_text.contains("secret.txt"), "other path leaked");

    // Verify against the writer's root and write the verified bytes out.
    let bytes_path = fx.dir.join("range.bin");
    let out = run(&[
        "verify-range",
        proof_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
        "--out",
        bytes_path.to_str().unwrap(),
        "--offset",
        &offset.to_string(),
        "--length",
        &length.to_string(),
    ]);
    assert!(
        out.status.success(),
        "verify-range failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("proof verified: range"), "got: {stdout}");
    assert!(stdout.contains("/big.bin"), "got: {stdout}");
    let verified = std::fs::read(&bytes_path).expect("verified bytes");
    assert_eq!(verified, slice_range(&big, offset, length));

    // Without --root the proof is checked for internal consistency.
    let out = run(&["verify-range", proof_path.to_str().unwrap()]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("proof verified: range"), "got: {stdout}");

    // A pinned offset or length that disagrees with the proof fails closed.
    let out = run(&[
        "verify-range",
        proof_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
        "--offset",
        "9",
    ]);
    assert!(!out.status.success(), "wrong offset pin should fail");
    let out = run(&[
        "verify-range",
        proof_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
        "--length",
        "9",
    ]);
    assert!(!out.status.success(), "wrong length pin should fail");

    // Wrong root fails.
    let out = run(&[
        "verify-range",
        proof_path.to_str().unwrap(),
        "--root",
        &"00".repeat(32),
    ]);
    assert!(!out.status.success(), "wrong root should fail");

    // Tampered drop chunk fails.
    let mut tampered: serde_json::Value = value.clone();
    let chunk = tampered["drops"][0]["chunks"][0]["data"]
        .as_str()
        .unwrap()
        .to_owned();
    let flipped = if chunk.starts_with('0') { "1" } else { "0" };
    tampered["drops"][0]["chunks"][0]["data"] =
        serde_json::Value::String(format!("{flipped}{}", &chunk[1..]));
    let tampered_path = fx.dir.join("tampered-range.json");
    std::fs::write(&tampered_path, serde_json::to_string(&tampered).unwrap()).expect("write");
    let out = run(&[
        "verify-range",
        tampered_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
    ]);
    assert!(!out.status.success(), "tampered chunk should fail");

    // A shifted offset no longer matches the revealed chunks.
    let mut tampered_off: serde_json::Value = value;
    tampered_off["offset"] = serde_json::Value::from(15_000u64);
    let tampered_path = fx.dir.join("tampered-offset.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_string(&tampered_off).unwrap(),
    )
    .expect("write");
    let out = run(&[
        "verify-range",
        tampered_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
    ]);
    assert!(!out.status.success(), "tampered offset should fail");
}

#[test]
fn inline_range_proof_round_trip() {
    let fx = Fixture::build("inline-range");
    let out = run(&[
        "prove-range",
        fx.image.to_str().unwrap(),
        "--path",
        "/visible.txt",
        "--offset",
        "6",
        "--length",
        "7",
    ]);
    assert!(
        out.status.success(),
        "prove-range failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let proof_text = String::from_utf8(out.stdout).expect("utf8 stdout");
    let value: serde_json::Value = serde_json::from_str(&proof_text).expect("valid proof JSON");
    assert_eq!(value["membership"]["path"], "/visible.txt");
    assert_eq!(value["drops"].as_array().expect("drops").len(), 0);

    let proof_path = fx.dir.join("inline-range.json");
    std::fs::write(&proof_path, &proof_text).expect("write proof");
    let bytes_path = fx.dir.join("inline-range.bin");
    let out = run(&[
        "verify-range",
        proof_path.to_str().unwrap(),
        "--root",
        &fx.root_hex,
        "--out",
        bytes_path.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "verify-range failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read(&bytes_path).expect("verified bytes"),
        &VISIBLE[6..13]
    );
}
