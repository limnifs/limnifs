//! #538 — `limni limn --profile <name>` records the profile in the
//! manifest's optional profile-descriptor trailer; `limni inspect`
//! reports it (text and JSON) and `limni verify --deep` is unaffected.
//! A profile-less build emits no descriptor and `inspect` reports none.

use std::path::{Path, PathBuf};
use std::process::Command;

fn limni() -> Command {
    Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("bin"))
}

fn run(cmd: &mut Command) -> std::process::Output {
    let out = cmd.output().expect("spawn limni");
    assert!(
        out.status.success(),
        "limni failed: {}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "limni-inspect-profile-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn stage(root: &Path) {
    std::fs::create_dir_all(root).expect("mkdir src");
    std::fs::write(root.join("a.txt"), "hello limnifs\n".repeat(50)).expect("write");
    std::fs::write(root.join("b.bin"), vec![7u8; 16 * 1024]).expect("write");
}

#[test]
fn inspect_reports_the_write_profile() {
    let temp = workdir("named");
    let src = temp.join("src");
    stage(&src);
    let img = temp.join("image.lim");

    run(limni()
        .args(["limn"])
        .arg(&src)
        .arg(&img)
        .args(["--profile", "web"]));

    let inspected = run(limni().args(["inspect"]).arg(&img));
    let text = String::from_utf8_lossy(&inspected.stdout);
    assert!(
        text.contains("profile: web (blake3, dedup, "),
        "inspect text reports the profile and its layers:\n{text}"
    );

    let json = run(limni().args(["inspect"]).arg(&img).arg("--json"));
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).expect("valid JSON");
    assert_eq!(v["profile"]["name"], "web");
    assert_eq!(v["profile"]["blake3_hashing"], true);
    assert_eq!(v["profile"]["cross_file_dedup"], true);
    assert_eq!(v["profile"]["integrity_verify"], true);
    assert_eq!(v["profile"]["read_write"], false);

    run(limni().args(["verify"]).arg(&img).arg("--deep"));

    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn inspect_reports_no_profile_for_a_default_write() {
    let temp = workdir("default");
    let src = temp.join("src");
    stage(&src);
    let img = temp.join("image.lim");

    run(limni().args(["limn"]).arg(&src).arg(&img));

    let inspected = run(limni().args(["inspect"]).arg(&img));
    let text = String::from_utf8_lossy(&inspected.stdout);
    assert!(
        !text.contains("profile:"),
        "a profile-less image reports no profile:\n{text}"
    );

    let json = run(limni().args(["inspect"]).arg(&img).arg("--json"));
    let v: serde_json::Value = serde_json::from_slice(&json.stdout).expect("valid JSON");
    assert!(v["profile"].is_null(), "profile is null: {v}");

    let _ = std::fs::remove_dir_all(&temp);
}
