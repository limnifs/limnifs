//! CLI end-to-end tests for #495: `limni anchor` / `limni anchor-verify`
//! and the `limni verify` anchor-sidecar reporting.
//!
//! Each test builds a fixture merkle path from the image's
//! `ManifestRoot` to a synthetic 80-byte Bitcoin block header, so the
//! whole proof round trip runs offline.

use std::path::PathBuf;
use std::process::Command;

use limnifs_core::anchor::{hex_encode, AnchorOp, BitcoinHeader, OTS_MAGIC};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limni-anchor-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn sha256d(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut both = Vec::with_capacity(left.len() + right.len());
    both.extend_from_slice(left);
    both.extend_from_slice(right);
    let first = AnchorOp::Sha256.apply(&both).expect("sha256");
    let second = AnchorOp::Sha256.apply(&first).expect("sha256d");
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

struct Fixture {
    work: PathBuf,
    image: PathBuf,
    digest: [u8; 32],
    ops_spec: String,
    header: BitcoinHeader,
    header_hex_path: PathBuf,
    header_raw_path: PathBuf,
}

/// Image + fixture merkle path: leaf 1 is the image `ManifestRoot`,
/// parents are `SHA256d(left || right)`, and the block header carries
/// the root.
fn fixture(name: &str) -> Fixture {
    let work = workdir(name);
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("hello.txt"), b"anchor cli test").expect("hello");
    let artifact = limnifs_write::write_directory(&src).expect("pack");
    let image = work.join("image.lim");
    std::fs::write(&image, &artifact.bytes).expect("write image");
    let digest = *artifact.merkle_root.as_bytes();

    let left = [0x11u8; 32];
    let right = [0x22u8; 32];
    let far = [0x33u8; 32];
    let node01 = sha256d(&left, &digest);
    let node23 = sha256d(&right, &far);
    let root = sha256d(&node01, &node23);
    let ops = [
        AnchorOp::Prepend(left.to_vec()),
        AnchorOp::Sha256,
        AnchorOp::Sha256,
        AnchorOp::Append(node23.to_vec()),
        AnchorOp::Sha256,
        AnchorOp::Sha256,
    ];
    let ops_spec = ops.iter().map(AnchorOp::spec).collect::<Vec<_>>().join(",");
    let header = BitcoinHeader {
        version: 0x2000_0000,
        prev_block: [0x44; 32],
        merkle_root: root,
        time: 1_733_000_000,
        bits: 0x1d00_ffff,
        nonce: 7,
    };
    let header_hex_path = work.join("header.hex");
    std::fs::write(&header_hex_path, header.to_hex()).expect("header hex");
    let header_raw_path = work.join("header.bin");
    std::fs::write(&header_raw_path, header.to_bytes()).expect("header raw");
    Fixture {
        work,
        image,
        digest,
        ops_spec,
        header,
        header_hex_path,
        header_raw_path,
    }
}

fn limni() -> Command {
    Command::new(env!("CARGO_BIN_EXE_limni"))
}

#[test]
fn json_anchor_round_trips_with_embedded_header_and_rejects_tampering() {
    let f = fixture("json");
    let proof = f.work.join("proof.json");
    let ops_file = f.work.join("ops.txt");
    std::fs::write(&ops_file, f.ops_spec.replace(',', "\n")).expect("ops file");

    let out = limni()
        .arg("anchor")
        .arg(&f.image)
        .arg("--out")
        .arg(&proof)
        .arg("--ops-file")
        .arg(&ops_file)
        .args(["--block-height", "900000"])
        .arg("--header")
        .arg(&f.header_hex_path)
        .output()
        .expect("run anchor");
    assert!(
        out.status.success(),
        "anchor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = std::fs::read_to_string(&proof).expect("proof");
    assert!(text.contains("\"format\": \"limnifs-anchor-v1\""), "{text}");
    assert!(text.contains(&hex_encode(&f.digest)), "{text}");
    assert!(text.contains(&hex_encode(&f.header.merkle_root)), "{text}");

    // Verification with the embedded header (no --header argument).
    let out = limni()
        .arg("anchor-verify")
        .arg(&f.image)
        .arg(&proof)
        .output()
        .expect("run anchor-verify");
    assert!(
        out.status.success(),
        "anchor-verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("verified against Bitcoin block header"),
        "{stdout}"
    );
    assert!(stdout.contains("900000"), "{stdout}");
    assert!(stdout.contains("1733000000"), "{stdout}");

    // Supplying the same header as a raw file on the command line agrees.
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&proof)
        .arg("--header")
        .arg(&f.header_raw_path)
        .output()
        .expect("run anchor-verify --header");
    assert!(out.status.success());

    // A different header supplied for a proof that embeds one conflicts.
    let mut bad = f.header;
    bad.time += 1;
    let bad_path = f.work.join("conflict.bin");
    std::fs::write(&bad_path, bad.to_bytes()).expect("bad header");
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&proof)
        .arg("--header")
        .arg(&bad_path)
        .output()
        .expect("run anchor-verify conflict");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("differs from the header embedded"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Tampered digest in the proof fails against the image.
    let mut value: serde_json::Value = serde_json::from_str(&text).expect("json");
    value["digest"] = serde_json::Value::String("00".repeat(32));
    let tampered = f.work.join("tampered.json");
    std::fs::write(&tampered, serde_json::to_string(&value).unwrap()).expect("tampered");
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&tampered)
        .output()
        .expect("run anchor-verify tampered");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not match the image ManifestRoot"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn ots_anchor_round_trips_and_needs_a_supplied_header() {
    let f = fixture("ots");
    let proof = f.work.join("proof.ots");

    let out = limni()
        .arg("anchor")
        .arg(&f.image)
        .arg("--out")
        .arg(&proof)
        .args(["--ops", &f.ops_spec, "--block-height", "900000"])
        .arg("--header")
        .arg(&f.header_raw_path)
        .output()
        .expect("run anchor --out proof.ots");
    assert!(
        out.status.success(),
        "anchor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = std::fs::read(&proof).expect("proof");
    assert!(
        bytes.starts_with(OTS_MAGIC),
        "expected OTS magic prefix, got {:02x?}",
        &bytes[..8.min(bytes.len())]
    );

    // No header: the ops path verifies to a merkle root, exit success.
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&proof)
        .output()
        .expect("run anchor-verify without header");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("path verified"), "{stdout}");
    assert!(stdout.contains("no block header"), "{stdout}");

    // Raw 80-byte header file: full verification with block time.
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&proof)
        .arg("--header")
        .arg(&f.header_raw_path)
        .output()
        .expect("run anchor-verify with raw header");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("verified against Bitcoin block header"),
        "{stdout}"
    );
    assert!(stdout.contains("900000"), "{stdout}");
    assert!(stdout.contains("1733000000"), "{stdout}");

    // Hex string header form works the same.
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&proof)
        .arg("--header")
        .arg(f.header.to_hex())
        .output()
        .expect("run anchor-verify with hex header");
    assert!(out.status.success());

    // A header with a different merkle root fails verification.
    let mut bad = f.header;
    bad.merkle_root[0] ^= 0x01;
    let bad_path = f.work.join("bad-header.bin");
    std::fs::write(&bad_path, bad.to_bytes()).expect("bad header");
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&proof)
        .arg("--header")
        .arg(&bad_path)
        .output()
        .expect("run anchor-verify bad header");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("merkle root"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // An image with different content has a different ManifestRoot.
    let other_src = f.work.join("other-src");
    std::fs::create_dir_all(&other_src).expect("other src");
    std::fs::write(other_src.join("hello.txt"), b"different content").expect("other file");
    let other = limnifs_write::write_directory(&other_src).expect("pack other");
    let other_image = f.work.join("other.lim");
    std::fs::write(&other_image, &other.bytes).expect("other image");
    let out = limni()
        .args(["anchor-verify"])
        .arg(&other_image)
        .arg(&proof)
        .arg("--header")
        .arg(&f.header_raw_path)
        .output()
        .expect("run anchor-verify other image");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not match the image ManifestRoot"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn pending_anchor_and_verify_sidecar_reporting() {
    let f = fixture("sidecar");

    // Default output path is `<image>.anchor.json`: a pending proof.
    let out = limni()
        .arg("anchor")
        .arg(&f.image)
        .output()
        .expect("run anchor default out");
    assert!(
        out.status.success(),
        "anchor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut sidecar = f.image.as_os_str().to_os_string();
    sidecar.push(".anchor.json");
    let sidecar = PathBuf::from(sidecar);
    assert!(
        sidecar.is_file(),
        "default proof {} missing",
        sidecar.display()
    );

    // anchor-verify reports pending, exit success.
    let out = limni()
        .args(["anchor-verify"])
        .arg(&f.image)
        .arg(&sidecar)
        .output()
        .expect("run anchor-verify pending");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pending"), "{stdout}");

    // `limni verify` reports the anchor status when the sidecar sits
    // next to the image (human + JSON).
    let out = limni()
        .arg("verify")
        .arg(&f.image)
        .output()
        .expect("verify");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("anchor:"), "{stdout}");
    assert!(stdout.contains("pending"), "{stdout}");

    let out = limni()
        .arg("verify")
        .arg(&f.image)
        .arg("--json")
        .output()
        .expect("verify --json");
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verify --json parses");
    assert_eq!(v["anchor"]["status"], "pending");
    assert!(
        v["anchor"]["proof"]
            .as_str()
            .is_some_and(|p| p.ends_with(".anchor.json")),
        "{v}"
    );

    // An image with no sidecar reports no anchor at all (never required).
    let plain_dir = workdir("sidecar-plain");
    let plain = plain_dir.join("plain.lim");
    std::fs::copy(&f.image, &plain).expect("copy image");
    let out = limni()
        .arg("verify")
        .arg(&plain)
        .output()
        .expect("verify plain");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("anchor:"), "{stdout}");
    let out = limni()
        .arg("verify")
        .arg(&plain)
        .arg("--json")
        .output()
        .expect("verify plain --json");
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verify --json parses");
    assert!(v.get("anchor").is_none(), "{v}");

    // A full Bitcoin-attested proof written to the default sidecar
    // name upgrades the report to `verified`.
    let out = limni()
        .arg("anchor")
        .arg(&f.image)
        .args(["--ops", &f.ops_spec, "--block-height", "900000"])
        .arg("--header")
        .arg(&f.header_hex_path)
        .output()
        .expect("run anchor attested");
    assert!(
        out.status.success(),
        "anchor failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = limni()
        .arg("verify")
        .arg(&f.image)
        .output()
        .expect("verify");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("anchor:"), "{stdout}");
    assert!(stdout.contains("verified"), "{stdout}");
    assert!(stdout.contains("900000"), "{stdout}");

    let out = limni()
        .arg("verify")
        .arg(&f.image)
        .arg("--json")
        .output()
        .expect("verify --json");
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verify --json parses");
    assert_eq!(v["anchor"]["status"], "verified");
    assert_eq!(v["anchor"]["block_height"], 900_000);
    assert_eq!(v["anchor"]["block_time"], 1_733_000_000u32);

    // Tamper the sidecar's digest: verify reports failure and exits 1.
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sidecar).unwrap()).expect("json");
    value["digest"] = serde_json::Value::String("ab".repeat(32));
    std::fs::write(&sidecar, serde_json::to_string(&value).unwrap()).expect("tamper sidecar");
    let out = limni()
        .arg("verify")
        .arg(&f.image)
        .output()
        .expect("verify");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("anchor check failed"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("FAILED"));

    // An OTS sidecar beside the image is discovered too (path-only:
    // OTS proofs do not embed the header).
    let proof_ots = f.work.join("to-ots.ots");
    let out = limni()
        .arg("anchor")
        .arg(&f.image)
        .arg("--out")
        .arg(&proof_ots)
        .args(["--ops", &f.ops_spec, "--block-height", "900000"])
        .output()
        .expect("anchor ots");
    assert!(out.status.success());
    let ots_dir = workdir("sidecar-ots");
    let ots_image = ots_dir.join("img.lim");
    std::fs::copy(&f.image, &ots_image).expect("copy");
    let mut ots_name = ots_image.as_os_str().to_os_string();
    ots_name.push(".anchor.ots");
    std::fs::copy(&proof_ots, PathBuf::from(&ots_name)).expect("place ots sidecar");
    let out = limni()
        .arg("verify")
        .arg(&ots_image)
        .output()
        .expect("verify ots");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("anchor:"), "{stdout}");
    assert!(stdout.contains("path verified"), "{stdout}");
}
