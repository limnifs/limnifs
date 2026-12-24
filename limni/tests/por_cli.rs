//! CLI round trip for `limni por challenge|respond|verify` over a real
//! LMSK v2 image (writer `defaults.seekable_v2 = true`).

use std::path::PathBuf;
use std::process::Command;

fn workdir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limni-por-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn xorshift_compressible(bytes: usize) -> Vec<u8> {
    let mut state = 0x0123_4567_89AB_CDEFu64;
    let mut out = Vec::with_capacity(bytes);
    while out.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&[state.to_le_bytes()[7]; 8]);
    }
    out.truncate(bytes);
    out
}

fn build_v2_image() -> (PathBuf, PathBuf) {
    let dir = workdir("image");
    let tree = dir.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let big = xorshift_compressible(8 * 256 * 1024 + 1234);
    std::fs::write(tree.join("big.bin"), &big).expect("big");

    let mut cfg = limnifs_write::WriteConfig::default_v0_1();
    cfg.skip_chunking = true;
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg.defaults.seekable_v2 = true;
    let art = limnifs_write::write_directory_with_config(&tree, &cfg).expect("write");
    let image = dir.join("image.lim");
    std::fs::write(&image, &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("metadata name");
        std::fs::write(dir.join(name), &side.bytes).expect("metadata");
    }
    (dir, image)
}

fn limni(args: &[&str]) -> std::process::Output {
    Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("limni binary"))
        .args(args)
        .output()
        .expect("spawn limni")
}

#[test]
#[allow(clippy::too_many_lines)]
fn por_cli_round_trip_and_tamper_detection() {
    let (dir, image) = build_v2_image();
    let image_s = image.to_str().expect("utf8 image path");
    let seed = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    // 1. challenge
    let out = limni(&[
        "por",
        "challenge",
        image_s,
        "--path",
        "/big.bin",
        "--seed",
        seed,
        "--n",
        "3",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "challenge failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let challenge: serde_json::Value = serde_json::from_slice(&out.stdout).expect("challenge json");
    assert_eq!(challenge["format"], "limnifs-por-v1");
    assert_eq!(challenge["n"], 3);
    let drops = challenge["drops"].as_array().expect("drops");
    assert_eq!(drops.len(), 1);
    assert_eq!(drops[0]["frame_count"], 9);
    let indices: Vec<u64> = drops[0]["indices"]
        .as_array()
        .expect("indices")
        .iter()
        .map(|v| v.as_u64().expect("index"))
        .collect();
    assert_eq!(indices.len(), 3);
    assert!(indices.windows(2).all(|w| w[0] < w[1]), "sorted unique");

    // 2. respond → response document (JSON on stdout)
    let out = limni(&[
        "por", "respond", image_s, "--path", "/big.bin", "--seed", seed, "--n", "3",
    ]);
    assert!(
        out.status.success(),
        "respond failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let response_path = dir.join("response.json");
    std::fs::write(&response_path, &out.stdout).expect("write response");
    let response: serde_json::Value = serde_json::from_slice(&out.stdout).expect("response json");
    assert_eq!(response["format"], "limnifs-por-v1");
    let rframes = response["drops"][0]["frames"].as_array().expect("frames");
    assert_eq!(rframes.len(), 3, "one response per challenged frame");

    // 3. verify (good response)
    let out = limni(&[
        "por",
        "verify",
        image_s,
        "--path",
        "/big.bin",
        "--seed",
        seed,
        "--n",
        "3",
        "--response",
        response_path.to_str().expect("utf8 response path"),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let verdict: serde_json::Value = serde_json::from_slice(&out.stdout).expect("verify json");
    assert_eq!(verdict["ok"], true);
    assert_eq!(verdict["drops"][0]["verified"], 3);
    assert_eq!(
        verdict["drops"][0]["failed"]
            .as_array()
            .expect("failed")
            .len(),
        0
    );

    // 4. tamper one frame's plaintext → verify must fail and name it.
    let mut tampered: serde_json::Value = response.clone();
    let hex = tampered["drops"][0]["frames"][0]["plaintext"]
        .as_str()
        .expect("plaintext hex")
        .to_owned();
    let first = if hex.starts_with('0') { '1' } else { '0' };
    let mutated = format!("{first}{}", &hex[1..]);
    tampered["drops"][0]["frames"][0]["plaintext"] = serde_json::Value::String(mutated);
    let tampered_path = dir.join("tampered.json");
    std::fs::write(&tampered_path, serde_json::to_vec(&tampered).expect("json"))
        .expect("write tampered");
    let out = limni(&[
        "por",
        "verify",
        image_s,
        "--path",
        "/big.bin",
        "--seed",
        seed,
        "--n",
        "3",
        "--response",
        tampered_path.to_str().expect("utf8 tampered path"),
        "--json",
    ]);
    assert!(!out.status.success(), "tampered response must fail verify");
    let verdict: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("verify JSON still printed");
    assert_eq!(verdict["ok"], false);
    let failed = verdict["drops"][0]["failed"].as_array().expect("failed");
    assert_eq!(failed.len(), 1);
    let first_index = rframes[0]["index"].as_u64().expect("index");
    assert_eq!(failed[0].as_u64(), Some(first_index));

    // 5. a response for a different seed is rejected outright.
    let out = limni(&[
        "por",
        "verify",
        image_s,
        "--path",
        "/big.bin",
        "--seed",
        "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
        "--n",
        "3",
        "--response",
        response_path.to_str().expect("utf8 response path"),
    ]);
    assert!(!out.status.success(), "seed mismatch must fail verify");

    let _ = std::fs::remove_dir_all(&dir);
}
