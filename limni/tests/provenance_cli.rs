//! CLI end-to-end tests for #661: Sigstore-format provenance bundles
//! (DSSE + in-toto statement), `limni limn --sign-bundle`,
//! `limni provenance` / `verify-provenance`, `limni verify-sig
//! --bundle <sigstore.json>`, `limni attest-release`, and OCI
//! referrer attachment via `limni export-oci --bundle`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use limnifs_core::provenance::{
    base64_decode, sha256_hex, verify_dsse_bundle_json, verify_subject_bytes, SigstoreJsonBundle,
    Statement, VerifyOptions, PREDICATE_TYPE_IMAGE_PROVENANCE_V1,
    PREDICATE_TYPE_SLSA_PROVENANCE_V1, SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
};

const PIN: &str = "1700000000";

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "limni-provenance-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("mkdir");
    path
}

fn limni() -> Command {
    Command::new(env!("CARGO_BIN_EXE_limni"))
}

fn run(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = limni();
    command.args(args);
    for (key, value) in envs {
        command.env(key, value);
    }
    command.output().expect("run limni")
}

fn assert_ok(output: &Output, what: &str) {
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_fail(output: &Output, what: &str) {
    assert!(
        !output.status.success(),
        "{what} unexpectedly succeeded:\nstdout: {}",
        String::from_utf8_lossy(&output.stdout)
    );
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn make_src(dir: &Path) -> PathBuf {
    let src = dir.join("src");
    std::fs::create_dir_all(src.join("sub")).expect("src");
    std::fs::write(src.join("hello.txt"), b"provenance cli test\n").expect("hello");
    std::fs::write(src.join("sub").join("second.bin"), vec![0x5Au8; 4096]).expect("second");
    src
}

fn keygen(dir: &Path) -> (PathBuf, PathBuf) {
    let out = run(&["sign-keygen", "--out-dir", path_str(dir)], &[]);
    assert_ok(&out, "sign-keygen");
    (dir.join("signing.pem"), dir.join("signing-pub.pem"))
}

fn parse_bundle(path: &Path) -> (SigstoreJsonBundle, Statement) {
    let text = std::fs::read_to_string(path).expect("read bundle");
    let bundle = SigstoreJsonBundle::from_json(&text).expect("parse bundle");
    let statement = bundle.statement_payload().expect("statement payload");
    (bundle, statement)
}

#[allow(clippy::too_many_lines)]
#[test]
fn cli_limn_sign_bundle_round_trips_deterministically() {
    let work = workdir("limn-sign-bundle");
    let src = make_src(&work);
    let keys = work.join("keys");
    std::fs::create_dir_all(&keys).expect("keys");
    let (private, public) = keygen(&keys);
    let image = work.join("out.lim");
    let bundle_path = work.join("out.lim.sigstore.json");

    let args = [
        "limn",
        path_str(&src),
        path_str(&image),
        "--profile",
        "balanced",
        "--sign-bundle",
        path_str(&private),
    ];
    let out = run(&args, &[("SOURCE_DATE_EPOCH", PIN)]);
    assert_ok(&out, "limn --sign-bundle");
    assert!(bundle_path.exists(), "bundle sidecar written");

    let bundle_text = std::fs::read_to_string(&bundle_path).expect("bundle text");
    let (bundle, statement) = parse_bundle(&bundle_path);
    assert_eq!(bundle.media_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);
    let envelope = bundle.dsse_envelope.as_ref().expect("dsseEnvelope");
    assert_eq!(envelope.payload_type, "application/vnd.in-toto+json");
    assert_eq!(envelope.signatures.len(), 1);
    assert!(
        envelope.signatures[0].keyid.is_empty(),
        "DSSE keyid is empty on emit (cosign/sigstore-go interop)"
    );
    assert!(bundle
        .verification_material
        .as_ref()
        .unwrap()
        .public_key
        .as_ref()
        .unwrap()
        .hint
        .starts_with("Ed25519:"));

    // Statement subject + predicate match the written image.
    let image_bytes = std::fs::read(&image).expect("image bytes");
    let root = limnifs_core::verify::manifest_root(&image_bytes)
        .expect("recompute root")
        .root;
    let root_hex = limnifs_core::anchor::hex_encode(root.as_bytes());
    assert_eq!(statement.predicate_type, PREDICATE_TYPE_IMAGE_PROVENANCE_V1);
    assert_eq!(statement.subject.len(), 1);
    assert_eq!(statement.subject[0].name, "out.lim");
    assert_eq!(
        statement.subject[0]
            .digest
            .get("sha256")
            .map(String::as_str),
        Some(sha256_hex(&image_bytes).as_str())
    );
    assert_eq!(
        statement.predicate["manifestRoot"].as_str(),
        Some(root_hex.as_str())
    );
    assert_eq!(
        statement.predicate["manifestSha256"].as_str(),
        Some(sha256_hex(&image_bytes).as_str())
    );
    assert_eq!(
        statement.predicate["manifestSize"].as_u64(),
        Some(image_bytes.len() as u64)
    );
    assert_eq!(statement.predicate["fileCount"].as_u64(), Some(2));
    assert_eq!(
        statement.predicate["reproducibleBuild"]["sourceDateEpoch"].as_u64(),
        Some(1_700_000_000)
    );
    assert_eq!(
        statement.predicate["reproducibleBuild"]["metadataNormalized"].as_bool(),
        Some(false)
    );

    // Deterministic: a second identical build produces identical bytes
    // (same output path => same subject name; SOURCE_DATE_EPOCH pins
    // metadata; Ed25519 signing is deterministic).
    let out = run(&args, &[("SOURCE_DATE_EPOCH", PIN)]);
    assert_ok(&out, "limn --sign-bundle again");
    let again = std::fs::read_to_string(&bundle_path).expect("bundle text again");
    assert_eq!(again, bundle_text, "bundle bytes are deterministic");

    // verify-sig --bundle auto-detects the JSON bundle and verifies
    // the signature, subject digest, and recomputed ManifestRoot.
    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&bundle_path),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_ok(&out, "verify-sig --bundle <sigstore.json>");

    // Keyless flags are rejected for JSON bundles (key-based only).
    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&bundle_path),
            "--pubkey",
            path_str(&public),
            "--fulcio-pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_fail(&out, "verify-sig keyless flags on JSON bundle");

    // Wrong key fails.
    let other = work.join("other-keys");
    std::fs::create_dir_all(&other).expect("other keys");
    let (_, other_public) = keygen(&other);
    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&bundle_path),
            "--pubkey",
            path_str(&other_public),
        ],
        &[],
    );
    assert_fail(&out, "verify-sig with wrong key");

    // Tampered manifest byte fails the recomputed-root check.
    let mut tampered = image_bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    std::fs::write(&image, &tampered).expect("write tampered image");
    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&bundle_path),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_fail(&out, "verify-sig with tampered image");
    std::fs::write(&image, &image_bytes).expect("restore image");

    // Tampered signature fails.
    let mut tampered_bundle = bundle.clone();
    let sig = base64_decode(&tampered_bundle.dsse_envelope.as_ref().unwrap().signatures[0].sig)
        .expect("sig");
    let mut bad_sig = sig;
    bad_sig[0] ^= 0xFF;
    tampered_bundle.dsse_envelope.as_mut().unwrap().signatures[0].sig =
        limnifs_core::provenance::base64_encode(&bad_sig);
    let tampered_path = work.join("tampered.sigstore.json");
    std::fs::write(
        &tampered_path,
        tampered_bundle.to_json().expect("tampered json"),
    )
    .expect("write tampered bundle");
    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&tampered_path),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_fail(&out, "verify-sig with tampered signature");

    // verify-provenance: generic checker with JSON output.
    let out = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&image),
            "--pubkey",
            path_str(&public),
            "--json",
        ],
        &[],
    );
    assert_ok(&out, "verify-provenance --json");
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("verify-provenance JSON");
    assert_eq!(report["verified"], serde_json::json!(true));
    assert_eq!(
        report["predicateType"],
        serde_json::json!(PREDICATE_TYPE_IMAGE_PROVENANCE_V1)
    );
    assert_eq!(report["manifestRoot"], serde_json::json!(root_hex));
    assert_eq!(report["tlogEntries"], serde_json::json!(0));
    assert_eq!(report["tlogVerified"], serde_json::json!(false));

    // Wrong expected predicate type fails.
    let out = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&image),
            "--pubkey",
            path_str(&public),
            "--predicate-type",
            PREDICATE_TYPE_SLSA_PROVENANCE_V1,
        ],
        &[],
    );
    assert_fail(&out, "verify-provenance with wrong predicate type");

    // verify-provenance on a non-image subject with a ManifestRoot
    // predicate must fail (the recorded root cannot be recomputed).
    let not_an_image = work.join("not-an-image.lim");
    std::fs::write(&not_an_image, b"not a lim manifest").expect("write");
    let out = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&not_an_image),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_fail(&out, "verify-provenance with non-image subject");

    std::fs::remove_dir_all(&work).ok();
}

#[allow(clippy::too_many_lines)]
#[test]
fn cli_provenance_command_emits_image_and_slsa_bundles() {
    let work = workdir("provenance-cmd");
    let src = make_src(&work);
    let keys = work.join("keys");
    std::fs::create_dir_all(&keys).expect("keys");
    let (private, public) = keygen(&keys);
    let image = work.join("image.lim");
    let out = run(
        &[
            "limn",
            path_str(&src),
            path_str(&image),
            "--profile",
            "balanced",
        ],
        &[("SOURCE_DATE_EPOCH", PIN)],
    );
    assert_ok(&out, "limn");
    let image_bytes = std::fs::read(&image).expect("image bytes");
    let root = limnifs_core::verify::manifest_root(&image_bytes)
        .expect("root")
        .root;
    let root_hex = limnifs_core::anchor::hex_encode(root.as_bytes());

    // Image provenance predicate with a source input.
    let bundle_path = work.join("provenance.sigstore.json");
    let out = run(
        &[
            "provenance",
            path_str(&image),
            "--sign-key",
            path_str(&private),
            "--out",
            path_str(&bundle_path),
            "--source-uri",
            "git+https://github.com/limnifs/limnifs",
            "--source-digest",
            "gitCommit:0123456789abcdef0123456789abcdef01234567",
            "--metadata-normalized",
        ],
        &[("SOURCE_DATE_EPOCH", PIN)],
    );
    assert_ok(&out, "provenance");
    let (bundle, statement) = parse_bundle(&bundle_path);
    assert_eq!(bundle.media_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);
    assert_eq!(statement.predicate_type, PREDICATE_TYPE_IMAGE_PROVENANCE_V1);
    assert_eq!(statement.subject[0].name, "image.lim");
    assert_eq!(
        statement.predicate["manifestRoot"].as_str(),
        Some(root_hex.as_str())
    );
    assert_eq!(statement.predicate["fileCount"].as_u64(), Some(2));
    assert_eq!(
        statement.predicate["reproducibleBuild"]["sourceDateEpoch"].as_u64(),
        Some(1_700_000_000)
    );
    assert_eq!(
        statement.predicate["reproducibleBuild"]["metadataNormalized"].as_bool(),
        Some(true)
    );
    assert_eq!(
        statement.predicate["sourceInputs"][0]["uri"].as_str(),
        Some("git+https://github.com/limnifs/limnifs")
    );
    assert_eq!(
        statement.predicate["sourceInputs"][0]["digest"]["gitCommit"].as_str(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    // The emitted bundle verifies with the library verifier too.
    let pem = std::fs::read_to_string(&public).expect("pub pem");
    let verified = verify_dsse_bundle_json(
        &std::fs::read_to_string(&bundle_path).unwrap(),
        &pem,
        &VerifyOptions::default(),
    )
    .expect("library verify");
    assert_eq!(verified.scheme.name(), "Ed25519");
    assert_eq!(verified.subject_count, 1);

    // SLSA Provenance v1 predicate for the same image.
    let slsa_path = work.join("slsa.sigstore.json");
    let out = run(
        &[
            "provenance",
            path_str(&image),
            "--sign-key",
            path_str(&private),
            "--out",
            path_str(&slsa_path),
            "--predicate",
            "slsa",
            "--builder-id",
            "https://example.test/builder",
            "--invocation-id",
            "inv-42",
            "--source-uri",
            "git+https://github.com/limnifs/limnifs",
            "--source-digest",
            "gitCommit:0123456789abcdef0123456789abcdef01234567",
        ],
        &[("SOURCE_DATE_EPOCH", PIN)],
    );
    assert_ok(&out, "provenance --predicate slsa");
    let (_, slsa_statement) = parse_bundle(&slsa_path);
    assert_eq!(
        slsa_statement.predicate_type,
        PREDICATE_TYPE_SLSA_PROVENANCE_V1
    );
    let predicate = &slsa_statement.predicate;
    assert_eq!(
        predicate["buildDefinition"]["buildType"].as_str(),
        Some("https://limnifs.org/build/limni-limn/v1")
    );
    assert_eq!(
        predicate["buildDefinition"]["externalParameters"]["manifestRoot"].as_str(),
        Some(root_hex.as_str())
    );
    assert_eq!(
        predicate["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"].as_str(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(
        predicate["runDetails"]["builder"]["id"].as_str(),
        Some("https://example.test/builder")
    );
    assert_eq!(
        predicate["runDetails"]["metadata"]["invocationId"].as_str(),
        Some("inv-42")
    );

    // The SLSA image bundle verifies through verify-sig too (root
    // binding lives in buildDefinition.externalParameters.manifestRoot).
    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&slsa_path),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_ok(&out, "verify-sig --bundle slsa");

    // Builder flags with the image predicate are rejected.
    let out = run(
        &[
            "provenance",
            path_str(&image),
            "--sign-key",
            path_str(&private),
            "--builder-id",
            "https://example.test/builder",
        ],
        &[],
    );
    assert_fail(&out, "provenance --builder-id with image predicate");

    // `limn --sign-bundle --bundle-predicate slsa` emits a SLSA
    // bundle directly from the build.
    let slsa_image = work.join("slsa-image.lim");
    let out = run(
        &[
            "limn",
            path_str(&src),
            path_str(&slsa_image),
            "--profile",
            "balanced",
            "--sign-bundle",
            path_str(&private),
            "--bundle-predicate",
            "slsa",
        ],
        &[("SOURCE_DATE_EPOCH", PIN)],
    );
    assert_ok(&out, "limn --sign-bundle --bundle-predicate slsa");
    let (_, limn_slsa) = parse_bundle(&work.join("slsa-image.lim.sigstore.json"));
    assert_eq!(limn_slsa.predicate_type, PREDICATE_TYPE_SLSA_PROVENANCE_V1);
    assert_eq!(
        limn_slsa.predicate["runDetails"]["builder"]["id"].as_str(),
        Some("https://limnifs.org/limni")
    );

    std::fs::remove_dir_all(&work).ok();
}

#[allow(clippy::too_many_lines)]
#[test]
fn cli_attest_release_attests_every_artifact() {
    let work = workdir("attest-release");
    let keys = work.join("keys");
    std::fs::create_dir_all(&keys).expect("keys");
    let (private, public) = keygen(&keys);
    let dist = work.join("dist");
    std::fs::create_dir_all(dist.join("nested")).expect("dist");
    std::fs::write(dist.join("limni-v0.0.1-x86_64.tar.gz"), b"tarball bytes").expect("tar");
    std::fs::write(dist.join("sbom.cdx.json"), b"{\"bomFormat\":\"CycloneDX\"}").expect("sbom");
    std::fs::write(dist.join("nested").join("notes.txt"), b"nested").expect("nested");
    let bundle_path = dist.join("provenance.sigstore.json");

    let args = [
        "attest-release",
        "--dist",
        path_str(&dist),
        "--sign-key",
        path_str(&private),
        "--tag",
        "limni-v0.0.1",
        "--version",
        "0.0.1",
        "--commit",
        "0123456789abcdef0123456789abcdef01234567",
        "--invocation-id",
        "run-99",
        "--command",
        "cargo build --release --locked --target <TARGET> --bin limni",
        "--source-uri",
        "git+https://github.com/limnifs/limnifs",
        "--source-digest",
        "gitCommit:0123456789abcdef0123456789abcdef01234567",
        "--build-reproduced",
        "true",
    ];
    let out = run(&args, &[("SOURCE_DATE_EPOCH", PIN)]);
    assert_ok(&out, "attest-release");
    assert!(bundle_path.exists(), "default output written inside dist");

    let bundle_text = std::fs::read_to_string(&bundle_path).expect("bundle");
    let (bundle, statement) = parse_bundle(&bundle_path);
    assert_eq!(bundle.media_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);
    assert_eq!(statement.predicate_type, PREDICATE_TYPE_SLSA_PROVENANCE_V1);
    let names: Vec<&str> = statement
        .subject
        .iter()
        .map(|subject| subject.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "limni-v0.0.1-x86_64.tar.gz",
            "nested/notes.txt",
            "sbom.cdx.json"
        ],
        "subjects are every file under --dist, sorted, excluding the output"
    );
    let predicate = &statement.predicate;
    assert_eq!(
        predicate["buildDefinition"]["buildType"].as_str(),
        Some("https://limnifs.org/build/limni-release/v1")
    );
    let external = &predicate["buildDefinition"]["externalParameters"];
    assert_eq!(external["tag"].as_str(), Some("limni-v0.0.1"));
    assert_eq!(external["version"].as_str(), Some("0.0.1"));
    assert_eq!(
        external["commit"].as_str(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(external["buildReproduced"].as_bool(), Some(true));
    assert_eq!(
        external["recipe"]["sourceDateEpoch"].as_u64(),
        Some(1_700_000_000)
    );
    assert_eq!(
        external["recipe"]["command"].as_str(),
        Some("cargo build --release --locked --target <TARGET> --bin limni")
    );
    assert_eq!(
        predicate["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"].as_str(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
    assert_eq!(
        predicate["runDetails"]["builder"]["id"].as_str(),
        Some("https://github.com/limnifs/limnifs/.github/workflows/release.yml")
    );
    assert_eq!(
        predicate["runDetails"]["metadata"]["invocationId"].as_str(),
        Some("run-99")
    );

    // Deterministic: rerun gives byte-identical output (the bundle file
    // is excluded from subjects, so it does not feed back in).
    let out = run(&args, &[("SOURCE_DATE_EPOCH", PIN)]);
    assert_ok(&out, "attest-release again");
    assert_eq!(
        std::fs::read_to_string(&bundle_path).expect("bundle again"),
        bundle_text
    );

    // Every subject verifies individually. Multi-subject statements
    // match by subject name; `--subject-name` names nested entries.
    for (name, file) in [
        (
            "limni-v0.0.1-x86_64.tar.gz",
            dist.join("limni-v0.0.1-x86_64.tar.gz"),
        ),
        ("sbom.cdx.json", dist.join("sbom.cdx.json")),
        ("nested/notes.txt", dist.join("nested").join("notes.txt")),
    ] {
        let out = run(
            &[
                "verify-provenance",
                path_str(&bundle_path),
                path_str(&file),
                "--pubkey",
                path_str(&public),
                "--subject-name",
                name,
            ],
            &[],
        );
        assert_ok(&out, &format!("verify-provenance {name}"));
    }
    // A nested basename does not match its relative subject name
    // unless `--subject-name` is supplied.
    let out = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&dist.join("nested").join("notes.txt")),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_fail(&out, "nested basename without --subject-name");

    // Tampered release artifact fails subject verification.
    std::fs::write(dist.join("sbom.cdx.json"), b"tampered").expect("tamper");
    let out = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&dist.join("sbom.cdx.json")),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_fail(&out, "verify-provenance with tampered artifact");

    std::fs::remove_dir_all(&work).ok();
}

#[cfg(feature = "tar")]
#[test]
fn cli_export_oci_attaches_bundle_referrer() {
    let work = workdir("oci-referrer");
    let src = make_src(&work);
    let keys = work.join("keys");
    std::fs::create_dir_all(&keys).expect("keys");
    let (private, _public) = keygen(&keys);
    let image = work.join("image.lim");
    let out = run(
        &[
            "limn",
            path_str(&src),
            path_str(&image),
            "--profile",
            "balanced",
            "--sign-bundle",
            path_str(&private),
        ],
        &[("SOURCE_DATE_EPOCH", PIN)],
    );
    assert_ok(&out, "limn --sign-bundle");
    let bundle_path = work.join("image.lim.sigstore.json");
    let bundle_bytes = std::fs::read(&bundle_path).expect("bundle bytes");

    let layout = work.join("oci");
    let out = run(
        &[
            "export-oci",
            path_str(&image),
            path_str(&layout),
            "--bundle",
            path_str(&bundle_path),
        ],
        &[],
    );
    assert_ok(&out, "export-oci --bundle");

    let index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(layout.join("index.json")).expect("index"))
            .expect("index json");
    let manifests = index["manifests"].as_array().expect("manifests");
    assert_eq!(manifests.len(), 2, "image manifest + referrer manifest");
    let image_digest = manifests[0]["digest"].as_str().expect("image digest");
    let referrer_digest = manifests[1]["digest"]
        .as_str()
        .expect("referrer digest")
        .strip_prefix("sha256:")
        .expect("sha256 prefix");
    let image_hex = image_digest.strip_prefix("sha256:").expect("sha256 prefix");
    let image_manifest =
        std::fs::read(layout.join("blobs/sha256").join(image_hex)).expect("image manifest blob");
    assert_eq!(
        sha256_hex(&image_manifest),
        image_hex,
        "subject digest is the OCI image manifest digest"
    );

    let referrer_bytes =
        std::fs::read(layout.join("blobs/sha256").join(referrer_digest)).expect("referrer blob");
    assert_eq!(sha256_hex(&referrer_bytes), referrer_digest);
    let referrer: limnifs_core::oci_referrer::OciReferrerManifest =
        serde_json::from_slice(&referrer_bytes).expect("referrer manifest");
    assert_eq!(
        referrer.artifact_type,
        "application/vnd.dev.sigstore.bundle.v0.3+json"
    );
    assert_eq!(referrer.subject.digest, image_digest);
    assert_eq!(
        referrer.subject.media_type,
        limnifs_core::oci_referrer::OCI_IMAGE_MANIFEST_MEDIA_TYPE
    );
    assert_eq!(referrer.subject.size, image_manifest.len() as u64);
    assert_eq!(referrer.layers.len(), 1);
    assert_eq!(
        referrer.layers[0].digest,
        format!("sha256:{}", sha256_hex(&bundle_bytes))
    );
    let layer_hex = referrer.layers[0]
        .digest
        .strip_prefix("sha256:")
        .expect("prefix");
    assert_eq!(
        std::fs::read(layout.join("blobs/sha256").join(layer_hex)).expect("layer blob"),
        bundle_bytes
    );
    assert_eq!(
        referrer.config.digest,
        limnifs_core::oci_referrer::OCI_EMPTY_CONFIG_DIGEST
    );
    let config_hex = referrer
        .config
        .digest
        .strip_prefix("sha256:")
        .expect("prefix");
    assert_eq!(
        std::fs::read(layout.join("blobs/sha256").join(config_hex)).expect("config blob"),
        limnifs_core::oci_referrer::OCI_EMPTY_CONFIG_BYTES
    );

    std::fs::remove_dir_all(&work).ok();
}

#[test]
fn committed_provenance_bundle_vector_round_trips() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../limnifs-conformance/vectors/provenance-bundle.json");
    // Normalize CRLF so a Windows checkout (autocrlf) compares the
    // same bytes the serializer emits.
    let text = std::fs::read_to_string(&path)
        .expect("read vector")
        .replace("\r\n", "\n");

    // The committed bytes are exactly what our serializer emits.
    let bundle = SigstoreJsonBundle::from_json(&text).expect("parse vector");
    assert_eq!(bundle.to_json().expect("re-serialize"), text);
    assert_eq!(bundle.media_type, SIGSTORE_BUNDLE_MEDIA_TYPE_V03);

    // The signature verifies with the public key of the fixed seed
    // [0x22; 32] (RFC 8032 Ed25519, independently generated vector).
    let keypair = limnifs_core::signing::SigningKeyPair::from_bytes([0x22; 32]);
    let public_pem = limnifs_core::signing::encode_public_key_pem(
        limnifs_core::signing::SignScheme::Ed25519,
        keypair.public().as_bytes(),
    )
    .expect("public pem");
    let verified = verify_dsse_bundle_json(&text, &public_pem, &VerifyOptions::default())
        .expect("verify committed vector");
    assert_eq!(verified.scheme.name(), "Ed25519");
    assert_eq!(verified.predicate_type, PREDICATE_TYPE_IMAGE_PROVENANCE_V1);

    let statement = &verified.statement;
    assert_eq!(statement.subject.len(), 1);
    assert_eq!(statement.subject[0].name, "image.lim");
    let manifest = b"limnifs provenance vector manifest\n";
    verify_subject_bytes(statement, Some("image.lim"), manifest).expect("subject digest");
    assert_eq!(
        statement.predicate["manifestRoot"].as_str(),
        Some("4242424242424242424242424242424242424242424242424242424242424242")
    );
    assert_eq!(statement.predicate["manifestSize"].as_u64(), Some(35));
    assert_eq!(
        statement.predicate["reproducibleBuild"]["sourceDateEpoch"].as_u64(),
        Some(1_700_000_000)
    );
    assert_eq!(
        statement.predicate["sourceInputs"][0]["digest"]["gitCommit"].as_str(),
        Some("0123456789abcdef0123456789abcdef01234567")
    );
}

#[cfg(feature = "signing-mldsa")]
#[test]
fn cli_mldsa_sigstore_bundle_round_trips() {
    let work = workdir("mldsa-bundle");
    let src = make_src(&work);
    let keys = work.join("keys");
    std::fs::create_dir_all(&keys).expect("keys");
    let out = run(
        &[
            "sign-keygen",
            "--out-dir",
            path_str(&keys),
            "--scheme",
            "mldsa",
        ],
        &[],
    );
    assert_ok(&out, "sign-keygen --scheme mldsa");
    let private = keys.join("signing-ml-dsa-65.pem");
    let public = keys.join("signing-ml-dsa-65-pub.pem");
    assert!(private.exists() && public.exists());

    let image = work.join("out.lim");
    let out = run(
        &[
            "limn",
            path_str(&src),
            path_str(&image),
            "--profile",
            "balanced",
            "--sign-bundle",
            path_str(&private),
        ],
        &[("SOURCE_DATE_EPOCH", PIN)],
    );
    assert_ok(&out, "limn --sign-bundle --scheme mldsa");
    let bundle_path = work.join("out.lim.sigstore.json");
    let (bundle, _statement) = parse_bundle(&bundle_path);
    let hint = &bundle
        .verification_material
        .as_ref()
        .unwrap()
        .public_key
        .as_ref()
        .unwrap()
        .hint;
    assert!(hint.starts_with("ML-DSA-65:"), "hint {hint}");
    assert_eq!(
        bundle.dsse_envelope.as_ref().unwrap().signatures[0].keyid,
        ""
    );

    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&bundle_path),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_ok(&out, "verify-sig --bundle mldsa");

    // Tampered signature fails.
    let mut tampered = bundle;
    let sig =
        base64_decode(&tampered.dsse_envelope.as_ref().unwrap().signatures[0].sig).expect("sig");
    let mut bad = sig;
    bad[0] ^= 0x01;
    tampered.dsse_envelope.as_mut().unwrap().signatures[0].sig =
        limnifs_core::provenance::base64_encode(&bad);
    let tampered_path = work.join("tampered.sigstore.json");
    std::fs::write(&tampered_path, tampered.to_json().expect("json")).expect("write");
    let out = run(
        &[
            "verify-sig",
            path_str(&image),
            "--bundle",
            path_str(&tampered_path),
            "--pubkey",
            path_str(&public),
        ],
        &[],
    );
    assert_fail(&out, "verify-sig mldsa tampered signature");

    std::fs::remove_dir_all(&work).ok();
}
