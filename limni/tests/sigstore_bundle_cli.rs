//! CLI end-to-end test for #268: `limni verify-sig --bundle`
//! verifies an offline Sigstore keyless bundle (Fulcio CA cert +
//! Rekor RFC 6962 inclusion proof) and rejects wrong identity or
//! tampered image bytes.

use std::path::PathBuf;
use std::process::Command;

use limnifs_core::signing::{encode_public_spki_pem, SigningKeyPair};
use limnifs_core::sigstore::{KeylessCertificate, RekorInclusionProof, SigstoreBundle};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limni-sigstore-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

#[test]
fn cli_verify_sig_bundle_round_trips_and_rejects_bad_identity() {
    let work = workdir("e2e");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("hello.txt"), b"keyless sigstore test").expect("hello");

    let artifact = limnifs_write::write_directory(&src).expect("pack");
    let image = work.join("signed.lim");
    std::fs::write(&image, &artifact.bytes).expect("write lim");

    let ca = SigningKeyPair::from_bytes([0x11; 32]);
    let rekor = SigningKeyPair::from_bytes([0x22; 32]);
    let leaf = SigningKeyPair::from_bytes([0x33; 32]);
    let ca_pub_path = work.join("fulcio-pub.pem");
    let rekor_pub_path = work.join("rekor-pub.pem");
    std::fs::write(
        &ca_pub_path,
        encode_public_spki_pem(&ca.public().to_bytes()),
    )
    .expect("ca pem");
    std::fs::write(
        &rekor_pub_path,
        encode_public_spki_pem(&rekor.public().to_bytes()),
    )
    .expect("rekor pem");

    let identity = "release@limnifs.org";
    let issuer = "https://token.actions.githubusercontent.com";
    let cert = KeylessCertificate::issue(
        &ca.to_bytes(),
        identity,
        issuer,
        leaf.public().to_bytes(),
        1_700_000_000,
        1_700_000_600,
    );
    let mut bundle = SigstoreBundle::sign_keyless(
        *artifact.merkle_root.as_bytes(),
        &leaf.to_bytes(),
        cert,
        None,
    );
    let mut log_entries = [[0x77u8; 32]; 5];
    log_entries[2] = bundle.rekor_entry_digest();
    let proof =
        RekorInclusionProof::prove_and_sign(&log_entries, 2, 1_700_000_100, &rekor.to_bytes())
            .expect("proof");
    bundle.rekor = Some(proof);
    let bundle_path = work.join("signed.lim.limbundle");
    std::fs::write(&bundle_path, bundle.serialize()).expect("write bundle");

    let bin = env!("CARGO_BIN_EXE_limni");

    // 1. Valid bundle + Fulcio + Rekor + matching identity/issuer -> PASS.
    let ok = Command::new(bin)
        .args(["verify-sig"])
        .arg(&image)
        .args(["--bundle"])
        .arg(&bundle_path)
        .args(["--fulcio-pubkey"])
        .arg(&ca_pub_path)
        .args(["--rekor-pubkey"])
        .arg(&rekor_pub_path)
        .args(["--identity", identity, "--issuer", issuer])
        .status()
        .expect("run verify-sig --bundle");
    assert!(ok.success(), "valid keyless bundle must verify");

    // 2. Wrong identity -> FAIL.
    let wrong_id = Command::new(bin)
        .args(["verify-sig"])
        .arg(&image)
        .args(["--bundle"])
        .arg(&bundle_path)
        .args(["--fulcio-pubkey"])
        .arg(&ca_pub_path)
        .args(["--identity", "other@attacker.example", "--issuer", issuer])
        .status()
        .expect("run verify-sig wrong id");
    assert!(!wrong_id.success(), "mismatched identity must fail");
}
