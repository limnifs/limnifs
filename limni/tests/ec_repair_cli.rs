//! CLI end-to-end test for #270: `limni limn --ec-k 4 --ec-m 2`,
//! corrupt slab bytes on disk, `limni repair` recovers byte-exact,
//! then `limni verify --deep` and `limni extract` succeed.

use std::path::PathBuf;
use std::process::Command;

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!("limni-ec-cli-{name}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

#[test]
fn cli_limn_ec_corrupt_repair_verify_and_extract() {
    let work = workdir("e2e");
    let src = work.join("src");
    let out = work.join("out");
    std::fs::create_dir_all(&src).expect("src");
    let payload: Vec<u8> = (0..180_000usize)
        .map(|i| u8::try_from((i * 29 + 7) % 251).expect("mod 251 fits u8"))
        .collect();
    std::fs::write(src.join("data.bin"), &payload).expect("write payload");
    std::fs::write(src.join("note.txt"), b"hello ec").expect("write note");

    let image = work.join("ec.lim");
    let bin = env!("CARGO_BIN_EXE_limni");

    // 1. Pack with RS(4, 2).
    let status = Command::new(bin)
        .args(["limn", "--ec-k", "4", "--ec-m", "2"])
        .arg(&src)
        .arg(&image)
        .status()
        .expect("run limni limn");
    assert!(status.success(), "limni limn --ec-k 4 --ec-m 2 failed");

    // 2. Find the slab and flip bytes in the middle (bitrot).
    let slab_path = std::fs::read_dir(&work)
        .expect("read_dir")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.extension().is_some_and(|e| e.eq_ignore_ascii_case("bin"))
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("slab-"))
        })
        .expect("slab sidecar present");
    let ec_path = work.join(format!(
        "{}.ec",
        slab_path.file_name().unwrap().to_str().unwrap()
    ));
    assert!(ec_path.exists(), ".ec parity sidecar must exist");

    let mut bytes = std::fs::read(&slab_path).expect("read slab");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(&slab_path, &bytes).expect("corrupt slab");

    // 3. `limni check` detects the corruption.
    let bad = Command::new(bin)
        .arg("check")
        .arg(&image)
        .status()
        .expect("run limni check");
    assert!(!bad.success(), "corrupted slab must fail limni check");

    // 4. `limni repair` reconstructs the slab offline.
    let rep = Command::new(bin)
        .arg("repair")
        .arg(&image)
        .status()
        .expect("run limni repair");
    assert!(rep.success(), "limni repair must succeed");

    // 5. `limni verify --deep` and `limni extract` succeed byte-for-byte.
    let ok = Command::new(bin)
        .args(["verify", "--deep"])
        .arg(&image)
        .status()
        .expect("run limni verify --deep");
    assert!(ok.success(), "repaired image must pass verify --deep");

    let ext = Command::new(bin)
        .arg("extract")
        .arg(&image)
        .arg(&out)
        .status()
        .expect("run limni extract");
    assert!(ext.success(), "repaired image must extract cleanly");
    assert_eq!(std::fs::read(out.join("data.bin")).expect("read"), payload);
    assert_eq!(
        std::fs::read(out.join("note.txt")).expect("read"),
        b"hello ec"
    );
}
