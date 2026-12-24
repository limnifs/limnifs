//! Issue #492: self-healing `limni verify --deep --repair`.
//!
//! Builds a Reed-Solomon (k=4, m=2) image via `limni limn`, corrupts
//! one data shard byte in a slab sidecar, then checks:
//!   - `verify --deep` (default) fails and leaves the slab untouched;
//!   - `verify --deep --repair` reconstructs the slab from its `.ec`
//!     parity sidecar, reports `repaired: 1 slab(s)`, and succeeds;
//!   - a subsequent `verify --deep` is clean.
//!
//! A second test corrupts a non-EC image and asserts `--repair` still
//! reports corruption (there is nothing to repair from).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limni-selfheal-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn limni(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_limni"))
        .args(args)
        .output()
        .expect("run limni")
}

fn slab_sidecar(work: &Path) -> PathBuf {
    std::fs::read_dir(work)
        .expect("read_dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("bin"))
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("slab-"))
        })
        .expect("slab sidecar present")
}

fn ec_sidecar_for(slab: &Path) -> PathBuf {
    let name = slab.file_name().expect("slab name").to_str().expect("utf8");
    slab.with_file_name(format!("{name}.ec"))
}

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 29 + 7) % 251).expect("mod 251 fits u8"))
        .collect()
}

fn corrupt_mid_slab(slab: &Path) -> Vec<u8> {
    let mut bytes = std::fs::read(slab).expect("read slab");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(slab, &bytes).expect("write corrupt slab");
    bytes
}

#[test]
fn cli_verify_deep_repair_heals_corrupt_ec_slab() {
    let work = workdir("ec");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    let data = payload(180_000);
    std::fs::write(src.join("data.bin"), &data).expect("write payload");
    std::fs::write(src.join("note.txt"), b"hello ec").expect("write note");

    let image = work.join("ec.lim");
    let image_str = image.to_str().expect("utf8 image path");
    let limn = limni(&[
        "limn",
        "--ec-k",
        "4",
        "--ec-m",
        "2",
        src.to_str().expect("utf8 src path"),
        image_str,
    ]);
    assert!(
        limn.status.success(),
        "limni limn --ec-k 4 --ec-m 2 failed: {}",
        String::from_utf8_lossy(&limn.stderr)
    );

    let slab_path = slab_sidecar(&work);
    let ec_path = ec_sidecar_for(&slab_path);
    assert!(ec_path.exists(), ".ec parity sidecar must exist");
    let healthy = std::fs::read(&slab_path).expect("read healthy slab");
    let corrupt_bytes = corrupt_mid_slab(&slab_path);

    // Default verify stays read-only and reports the corruption.
    let plain = limni(&["verify", "--deep", image_str]);
    assert!(
        !plain.status.success(),
        "corrupted slab must fail plain verify --deep"
    );
    assert_eq!(
        std::fs::read(&slab_path).expect("read slab"),
        corrupt_bytes,
        "verify --deep without --repair must not mutate the slab"
    );

    // `--repair` heals from the `.ec` parity sidecar, then re-hashes.
    let healed = limni(&["verify", "--deep", "--repair", image_str]);
    let stdout = String::from_utf8_lossy(&healed.stdout);
    let stderr = String::from_utf8_lossy(&healed.stderr);
    assert!(
        healed.status.success(),
        "verify --deep --repair must succeed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("repaired: 1 slab(s)"),
        "expected repaired count in output: {stdout}"
    );
    assert_eq!(
        std::fs::read(&slab_path).expect("read slab"),
        healthy,
        "repaired slab must be byte-exact to the original"
    );

    // A clean image verifies clean, and a second --repair is a no-op.
    let clean = limni(&["verify", "--deep", image_str]);
    assert!(
        clean.status.success(),
        "repaired image must pass verify --deep: {}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let again = limni(&["verify", "--deep", "--repair", image_str]);
    assert!(
        again.status.success(),
        "second --repair pass on a healthy image must succeed: {}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert!(
        !String::from_utf8_lossy(&again.stdout).contains("repaired:"),
        "healthy image must not report repairs: {}",
        String::from_utf8_lossy(&again.stdout)
    );

    // Repaired image extracts byte-exact.
    let out = work.join("out");
    let ext = limni(&["extract", image_str, out.to_str().expect("utf8 out path")]);
    assert!(
        ext.status.success(),
        "extract after repair failed: {}",
        String::from_utf8_lossy(&ext.stderr)
    );
    assert_eq!(std::fs::read(out.join("data.bin")).expect("read"), data);
    assert_eq!(
        std::fs::read(out.join("note.txt")).expect("read"),
        b"hello ec"
    );
}

#[test]
fn cli_verify_deep_repair_without_ec_still_fails() {
    let work = workdir("noec");
    let src = work.join("src");
    std::fs::create_dir_all(&src).expect("src");
    std::fs::write(src.join("data.bin"), payload(180_000)).expect("write payload");

    let image = work.join("plain.lim");
    let image_str = image.to_str().expect("utf8 image path");
    let limn = limni(&["limn", src.to_str().expect("utf8 src path"), image_str]);
    assert!(
        limn.status.success(),
        "limni limn failed: {}",
        String::from_utf8_lossy(&limn.stderr)
    );

    let slab_path = slab_sidecar(&work);
    assert!(
        !ec_sidecar_for(&slab_path).exists(),
        "non-EC image must not ship a .ec sidecar"
    );
    let corrupt_bytes = corrupt_mid_slab(&slab_path);

    // No EC data: `--repair` cannot heal, so the corruption is still
    // reported and the slab is left untouched.
    let result = limni(&["verify", "--deep", "--repair", image_str]);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        !result.status.success(),
        "corruption without EC must still fail verify --deep --repair"
    );
    assert!(
        stderr.contains("no erasure coding"),
        "expected a no-EC note in stderr: {stderr}"
    );
    assert!(
        !ec_sidecar_for(&slab_path).exists(),
        "verify --repair must not invent a .ec sidecar"
    );
    assert_eq!(
        std::fs::read(&slab_path).expect("read slab"),
        corrupt_bytes,
        "verify --repair without EC must not mutate the slab"
    );
}
