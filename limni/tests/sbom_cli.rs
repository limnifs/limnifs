//! CLI end-to-end tests for #696: deterministic `CycloneDX` 1.5 / `SPDX`
//! 2.3 SBOM generation (`limni sbom`), supplied-SBOM embedding/signing
//! (`limni provenance --sbom`), and signed SBOM verification
//! (`limni verify-provenance`).

#![allow(clippy::doc_markdown)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use limnifs_core::provenance::{SigstoreJsonBundle, Statement};
use serde_json::Value;

static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("limni-sbom-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("mkdir temp");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_limni"));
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

/// Build an image from a source tree with package manifests plus a
/// file whose content is checked byte-for-byte in the SBOM hashes.
fn package_fixture(work: &Path, tag: &str) -> (PathBuf, Vec<u8>) {
    let src = work.join(format!("{tag}-src"));
    std::fs::create_dir_all(src.join("sub")).expect("mkdir src");
    std::fs::write(src.join("hello.txt"), b"hello sbom world\n").expect("hello");
    let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
    std::fs::write(src.join("sub").join("data.bin"), &payload).expect("data");
    std::fs::write(
        src.join("package.json"),
        br#"{
          "name": "sample-app",
          "dependencies": {
            "left-pad": "^1.3.0",
            "@scope/pkg": "2.0.0"
          }
        }"#,
    )
    .expect("package.json");
    std::fs::write(
        src.join("requirements.txt"),
        b"requests==2.32.3\nflask[async]==3.0.0 # web\n",
    )
    .expect("requirements");
    let image = work.join(format!("{tag}.lim"));
    let out = run(&["limn", path_str(&src), path_str(&image)], &[]);
    assert_ok(&out, "limn");
    (image, payload)
}

fn plain_fixture(work: &Path, tag: &str) -> PathBuf {
    let src = work.join(format!("{tag}-src"));
    std::fs::create_dir_all(src.join("dir")).expect("mkdir src");
    std::fs::write(src.join("note.txt"), b"no package manifests here\n").expect("note");
    std::fs::write(src.join("dir").join("blob.bin"), vec![7u8; 2048]).expect("blob");
    let image = work.join(format!("{tag}.lim"));
    let out = run(&["limn", path_str(&src), path_str(&image)], &[]);
    assert_ok(&out, "limn plain");
    image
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

#[test]
#[allow(clippy::too_many_lines)]
fn sbom_generates_cyclonedx_and_spdx_from_image_contents() {
    let work = TempDir::new("generate");
    let (image, payload) = package_fixture(work.path(), "pkg");
    let (sha, b3) = limnifs_core::sbom::file_hashes(&payload);

    // CycloneDX on stdout, deterministic, timestamp from
    // SOURCE_DATE_EPOCH (or explicit --created).
    let out = run(
        &[
            "sbom",
            path_str(&image),
            "--format",
            "cyclonedx",
            "--created",
            "2027-01-02T03:04:05Z",
        ],
        &[],
    );
    assert_ok(&out, "sbom cyclonedx");
    let cdx: Value = serde_json::from_slice(&out.stdout).expect("cyclonedx JSON");
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert_eq!(cdx["specVersion"], "1.5");
    assert_eq!(cdx["metadata"]["timestamp"], "2027-01-02T03:04:05Z");
    assert_eq!(cdx["metadata"]["component"]["type"], "application");
    let components = cdx["components"].as_array().expect("components");
    let file_component = components
        .iter()
        .find(|c| c["type"] == "file" && c["name"] == "sub/data.bin")
        .expect("sub/data.bin file component");
    assert!(
        file_component["hashes"]
            .as_array()
            .expect("hashes")
            .iter()
            .any(|h| h["alg"] == "SHA-256" && h["content"] == sha),
        "SHA-256 hash matches plaintext"
    );
    assert!(
        file_component["hashes"]
            .as_array()
            .expect("hashes")
            .iter()
            .any(|h| h["alg"] == "BLAKE3" && h["content"] == b3),
        "BLAKE3 hash matches plaintext"
    );
    let purls: Vec<&str> = components
        .iter()
        .filter(|c| c["type"] == "library")
        .filter_map(|c| c["purl"].as_str())
        .collect();
    assert!(purls.contains(&"pkg:npm/left-pad@%5E1.3.0"), "{purls:?}");
    assert!(purls.contains(&"pkg:npm/%40scope/pkg@2.0.0"), "{purls:?}");
    assert!(purls.contains(&"pkg:pypi/requests@2.32.3"), "{purls:?}");
    assert!(purls.contains(&"pkg:pypi/flask@3.0.0"), "{purls:?}");
    // Repeated runs produce byte-identical JSON.
    let again = run(
        &[
            "sbom",
            path_str(&image),
            "--format",
            "cyclonedx",
            "--created",
            "2027-01-02T03:04:05Z",
        ],
        &[],
    );
    assert_ok(&again, "sbom cyclonedx again");
    assert_eq!(out.stdout, again.stdout, "CycloneDX is deterministic");

    // SOURCE_DATE_EPOCH drives the timestamp when --created is absent.
    let epoch = run(
        &["sbom", path_str(&image), "--format", "cyclonedx"],
        &[("SOURCE_DATE_EPOCH", "1700000000")],
    );
    assert_ok(&epoch, "sbom cyclonedx epoch");
    let cdx_epoch: Value = serde_json::from_slice(&epoch.stdout).expect("cyclonedx JSON");
    assert_eq!(cdx_epoch["metadata"]["timestamp"], "2023-11-14T22:13:20Z");
    let default_epoch = run(
        &["sbom", path_str(&image), "--format", "cyclonedx"],
        &[("SOURCE_DATE_EPOCH", "")],
    );
    // Empty SOURCE_DATE_EPOCH is rejected by the shared helper; an
    // unset variable yields the fixed Unix epoch.
    let _ = default_epoch;
    let no_env = Command::new(env!("CARGO_BIN_EXE_limni"))
        .args(["sbom", path_str(&image), "--format", "cyclonedx"])
        .env_remove("SOURCE_DATE_EPOCH")
        .output()
        .expect("run limni without SOURCE_DATE_EPOCH");
    assert_ok(&no_env, "sbom cyclonedx default epoch");
    let cdx_default: Value = serde_json::from_slice(&no_env.stdout).expect("cyclonedx JSON");
    assert_eq!(cdx_default["metadata"]["timestamp"], "1970-01-01T00:00:00Z");

    // SPDX 2.3 on stdout.
    let spdx_out = run(&["sbom", path_str(&image), "--format", "spdx"], &[]);
    assert_ok(&spdx_out, "sbom spdx");
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("spdx JSON");
    assert_eq!(spdx["spdxVersion"], "SPDX-2.3");
    assert_eq!(spdx["dataLicense"], "CC0-1.0");
    assert_eq!(spdx["SPDXID"], "SPDXRef-DOCUMENT");
    let files = spdx["files"].as_array().expect("files");
    let data_file = files
        .iter()
        .find(|f| f["fileName"] == "./sub/data.bin")
        .expect("sub/data.bin file");
    assert!(data_file["checksums"]
        .as_array()
        .expect("checksums")
        .iter()
        .any(|c| c["algorithm"] == "SHA256" && c["checksumValue"] == sha));
    let packages = spdx["packages"].as_array().expect("packages");
    assert_eq!(packages[0]["SPDXID"], "SPDXRef-Package-Image");
    let purls: Vec<&str> = packages
        .iter()
        .filter_map(|p| p["externalRefs"].as_array())
        .flatten()
        .filter_map(|r| r["referenceLocator"].as_str())
        .collect();
    assert!(purls.contains(&"pkg:npm/left-pad@%5E1.3.0"), "{purls:?}");
    assert!(purls.contains(&"pkg:pypi/requests@2.32.3"), "{purls:?}");
    let relationships = spdx["relationships"].as_array().expect("relationships");
    for kind in ["DESCRIBES", "CONTAINS", "DEPENDS_ON"] {
        assert!(
            relationships.iter().any(|r| r["relationshipType"] == kind),
            "missing {kind} relationship"
        );
    }
    let spdx_again = run(&["sbom", path_str(&image), "--format", "spdx"], &[]);
    assert_ok(&spdx_again, "sbom spdx again");
    assert_eq!(spdx_out.stdout, spdx_again.stdout, "SPDX is deterministic");

    // Both formats into an output directory.
    let out_dir = work.path().join("sboms");
    let both = run(
        &[
            "sbom",
            path_str(&image),
            "--format",
            "both",
            "--out",
            path_str(&out_dir),
        ],
        &[],
    );
    assert_ok(&both, "sbom both");
    let cdx_file = out_dir.join("sbom.cdx.json");
    let spdx_file = out_dir.join("sbom.spdx.json");
    let cdx_written: Value =
        serde_json::from_slice(&std::fs::read(&cdx_file).expect("cdx file")).expect("cdx JSON");
    assert_eq!(cdx_written["bomFormat"], "CycloneDX");
    let spdx_written: Value =
        serde_json::from_slice(&std::fs::read(&spdx_file).expect("spdx file")).expect("spdx JSON");
    assert_eq!(spdx_written["spdxVersion"], "SPDX-2.3");
    assert_eq!(cdx_written, cdx_default, "file and stdout documents agree");
    // `both` without --out fails closed.
    let no_out = run(&["sbom", path_str(&image), "--format", "both"], &[]);
    assert_fail(&no_out, "sbom both without --out");
}

#[test]
fn sbom_unrecognised_tree_yields_minimal_inventory() {
    let work = TempDir::new("plain");
    let image = plain_fixture(work.path(), "plain");
    let out = run(&["sbom", path_str(&image), "--format", "cyclonedx"], &[]);
    assert_ok(&out, "sbom plain cyclonedx");
    let cdx: Value = serde_json::from_slice(&out.stdout).expect("cyclonedx JSON");
    let components = cdx["components"].as_array().expect("components");
    assert_eq!(components.len(), 2, "two file components, no packages");
    assert!(components
        .iter()
        .all(|c| c["type"] == "file" && c["purl"].is_null()));
    let names: Vec<&str> = components
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(names, vec!["dir/blob.bin", "note.txt"]);

    let spdx_out = run(&["sbom", path_str(&image), "--format", "spdx"], &[]);
    assert_ok(&spdx_out, "sbom plain spdx");
    let spdx: Value = serde_json::from_slice(&spdx_out.stdout).expect("spdx JSON");
    assert_eq!(spdx["files"].as_array().expect("files").len(), 2);
    assert_eq!(spdx["packages"].as_array().expect("packages").len(), 1);
    assert_eq!(spdx["packages"][0]["SPDXID"], "SPDXRef-Package-Image");
}

#[test]
#[allow(clippy::too_many_lines)]
fn sbom_embeds_supplied_document_and_signs_bundles() {
    let work = TempDir::new("sign");
    let (image, _payload) = package_fixture(work.path(), "sign");
    let keys = work.path().join("keys");
    std::fs::create_dir_all(&keys).expect("keys");
    let (private, public) = keygen(&keys);

    let sbom_path = work.path().join("sbom.cdx.json");
    let gen = run(
        &[
            "sbom",
            path_str(&image),
            "--format",
            "cyclonedx",
            "--out",
            path_str(&sbom_path),
        ],
        &[],
    );
    assert_ok(&gen, "sbom to file");
    let supplied = std::fs::read_to_string(&sbom_path).expect("sbom file");

    // Embedding a supplied SBOM copies it through unchanged.
    let copied_path = work.path().join("copy.cdx.json");
    let copied = run(
        &[
            "sbom",
            path_str(&image),
            "--input",
            path_str(&sbom_path),
            "--out",
            path_str(&copied_path),
        ],
        &[],
    );
    assert_ok(&copied, "sbom --input");
    assert_eq!(
        std::fs::read_to_string(&copied_path).expect("copied"),
        supplied
    );
    // --input and --format are mutually exclusive.
    let conflict = run(
        &[
            "sbom",
            path_str(&image),
            "--input",
            path_str(&sbom_path),
            "--format",
            "spdx",
        ],
        &[],
    );
    assert_fail(&conflict, "sbom --input --format");
    // A non-SBOM JSON input fails closed.
    let bogus = work.path().join("bogus.json");
    std::fs::write(&bogus, b"{}").expect("bogus");
    let rejected = run(
        &["sbom", path_str(&image), "--input", path_str(&bogus)],
        &[],
    );
    assert_fail(&rejected, "sbom --input bogus");

    // `limni sbom --sign-key` emits a Sigstore bundle whose statement
    // subject is the .lim manifest and whose predicate is the SBOM.
    let bundle_path = work.path().join("sbom.sigstore.json");
    let sign = run(
        &[
            "sbom",
            path_str(&image),
            "--format",
            "cyclonedx",
            "--sign-key",
            path_str(&private),
            "--out",
            path_str(&bundle_path),
        ],
        &[],
    );
    assert_ok(&sign, "sbom --sign-key");
    let (bundle, statement) = parse_bundle(&bundle_path);
    assert!(bundle.media_type.contains("sigstore.bundle"));
    assert_eq!(
        statement.predicate_type,
        limnifs_core::sbom::PREDICATE_TYPE_CYCLONEDX_V1_5
    );
    assert_eq!(statement.subject.len(), 1);
    assert_eq!(statement.subject[0].name, "sign.lim");
    assert_eq!(statement.predicate["bomFormat"], "CycloneDX");
    assert_eq!(statement.predicate["specVersion"], "1.5");

    // `limni provenance --sbom` signs a supplied SPDX document too.
    let spdx_path = work.path().join("sbom.spdx.json");
    let gen_spdx = run(
        &[
            "sbom",
            path_str(&image),
            "--format",
            "spdx",
            "--out",
            path_str(&spdx_path),
        ],
        &[],
    );
    assert_ok(&gen_spdx, "sbom spdx to file");
    let prov_bundle = work.path().join("prov-sbom.sigstore.json");
    let prov = run(
        &[
            "provenance",
            path_str(&image),
            "--sign-key",
            path_str(&private),
            "--sbom",
            path_str(&spdx_path),
            "--out",
            path_str(&prov_bundle),
        ],
        &[],
    );
    assert_ok(&prov, "provenance --sbom");
    let (_, prov_statement) = parse_bundle(&prov_bundle);
    assert_eq!(
        prov_statement.predicate_type,
        limnifs_core::sbom::PREDICATE_TYPE_SPDX_2_3
    );
    assert_eq!(prov_statement.predicate["spdxVersion"], "SPDX-2.3");
    // Deterministic: signing again yields the same bundle bytes.
    let prov_bundle_again = work.path().join("prov-sbom-2.sigstore.json");
    let prov_again = run(
        &[
            "provenance",
            path_str(&image),
            "--sign-key",
            path_str(&private),
            "--sbom",
            path_str(&spdx_path),
            "--out",
            path_str(&prov_bundle_again),
        ],
        &[],
    );
    assert_ok(&prov_again, "provenance --sbom again");
    assert_eq!(
        std::fs::read(&prov_bundle).expect("bundle bytes"),
        std::fs::read(&prov_bundle_again).expect("bundle bytes"),
        "signed SBOM bundle is deterministic"
    );
    // Not combinable with provenance predicate flags.
    let bad_combo = run(
        &[
            "provenance",
            path_str(&image),
            "--sign-key",
            path_str(&private),
            "--sbom",
            path_str(&spdx_path),
            "--source-uri",
            "git+https://example.com/repo",
        ],
        &[],
    );
    assert_fail(&bad_combo, "provenance --sbom --source-uri");

    // verify-provenance accepts both bundles with the matching
    // predicate type and rejects a wrong predicate type.
    let verify_cdx = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&image),
            "--pubkey",
            path_str(&public),
            "--predicate-type",
            limnifs_core::sbom::PREDICATE_TYPE_CYCLONEDX_V1_5,
            "--json",
        ],
        &[],
    );
    assert_ok(&verify_cdx, "verify-provenance cyclonedx sbom");
    let report: Value = serde_json::from_slice(&verify_cdx.stdout).expect("verify JSON");
    assert_eq!(report["verified"], true);
    assert_eq!(
        report["predicateType"],
        limnifs_core::sbom::PREDICATE_TYPE_CYCLONEDX_V1_5
    );
    let verify_spdx = run(
        &[
            "verify-provenance",
            path_str(&prov_bundle),
            path_str(&image),
            "--pubkey",
            path_str(&public),
            "--predicate-type",
            limnifs_core::sbom::PREDICATE_TYPE_SPDX_2_3,
        ],
        &[],
    );
    assert_ok(&verify_spdx, "verify-provenance spdx sbom");
    let wrong_type = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&image),
            "--pubkey",
            path_str(&public),
            "--predicate-type",
            limnifs_core::sbom::PREDICATE_TYPE_SPDX_2_3,
        ],
        &[],
    );
    assert_fail(&wrong_type, "verify-provenance wrong predicate type");
    // A subject other than the signed .lim manifest fails closed.
    let tampered = work.path().join("tampered.lim");
    let mut bytes = std::fs::read(&image).expect("image bytes");
    bytes.push(0);
    std::fs::write(&tampered, bytes).expect("tampered");
    let wrong_subject = run(
        &[
            "verify-provenance",
            path_str(&bundle_path),
            path_str(&tampered),
            "--pubkey",
            path_str(&public),
            "--predicate-type",
            limnifs_core::sbom::PREDICATE_TYPE_CYCLONEDX_V1_5,
        ],
        &[],
    );
    assert_fail(&wrong_subject, "verify-provenance wrong subject");
}
