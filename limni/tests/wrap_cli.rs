//! Integration test for `limni wrap` / `limni rotate` (#570): classic
//! X25519 envelopes (v1) and, with the `key-wrap-pq` feature, hybrid
//! X25519 + ML-KEM-768 envelopes (v2, `--pq`).

use std::path::{Path, PathBuf};
use std::process::Command;

use limnifs_core::aead::AEAD_XCHACHA20_POLY1305;
use limnifs_core::key_wrap::KeyPair;
use limnifs_core::vault_crypto::{
    envelope_file_size, load_vault_key_with_identity, vault_key_envelope_version, VaultKey,
};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limni-wrap-cli-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn limni(args: &[&str]) -> std::process::Output {
    Command::new(std::env::var("CARGO_BIN_EXE_limni").expect("bin"))
        .args(args)
        .output()
        .expect("spawn limni")
}

fn assert_success(out: &std::process::Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn vault_path(vault: &Path) -> &str {
    vault.to_str().expect("utf8 vault path")
}

#[test]
fn wrap_and_rotate_classic_x25519_envelopes() {
    let work = workdir("classic");
    let vault = work.join("vault");
    let master = [0x42u8; 32];
    let alice = KeyPair::from_secret_bytes([0x11; 32]);
    let bob = KeyPair::from_secret_bytes([0x22; 32]);
    let alice_pub = hex(alice.public().as_bytes());
    let bob_pub = hex(bob.public().as_bytes());

    let out = limni(&[
        "wrap",
        vault_path(&vault),
        "--key",
        &hex(&master),
        "--recipient",
        &alice_pub,
        "--json",
    ]);
    assert_success(&out, "wrap");
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("wrap --json");
    assert_eq!(doc["version"], 1);
    assert_eq!(doc["scheme"], "X25519");
    assert_eq!(doc["recipients"], 1);
    assert_eq!(
        doc["bytes"].as_u64().expect("bytes"),
        u64::try_from(envelope_file_size(1)).expect("fits u64")
    );
    let expected = VaultKey::from_master(master, AEAD_XCHACHA20_POLY1305).expect("key");
    assert_eq!(vault_key_envelope_version(&vault).expect("version"), 1);
    assert_eq!(
        load_vault_key_with_identity(&vault, &alice).expect("alice unwraps"),
        expected
    );

    // Rotate to Bob only: Alice's envelope is gone, Bob's unwraps.
    let out = limni(&[
        "rotate",
        vault_path(&vault),
        "--identity",
        &hex(&alice.secret_bytes()),
        "--recipient",
        &bob_pub,
    ]);
    assert_success(&out, "rotate");
    assert!(load_vault_key_with_identity(&vault, &alice).is_err());
    assert_eq!(
        load_vault_key_with_identity(&vault, &bob).expect("bob unwraps"),
        expected
    );

    // A wrong identity cannot rotate.
    let out = limni(&[
        "rotate",
        vault_path(&vault),
        "--identity",
        &hex(&alice.secret_bytes()),
        "--recipient",
        &alice_pub,
    ]);
    assert!(
        !out.status.success(),
        "rotate with a non-recipient identity must fail"
    );

    let _ = std::fs::remove_dir_all(&work);
}

#[cfg(feature = "key-wrap-pq")]
mod pq {
    use super::*;
    use limnifs_core::key_wrap_pq::HybridKeyPair;
    use limnifs_core::vault_crypto::{
        envelope_file_size_hybrid, load_vault_key_with_hybrid_identity,
    };
    use limnifs_core::CoreError;

    #[test]
    fn wrap_and_rotate_hybrid_envelopes() {
        let work = workdir("pq");
        let vault = work.join("vault");
        let master = [0x5Au8; 32];
        let alice = HybridKeyPair::from_seed(&[0x21; 32]).expect("alice");
        let bob = HybridKeyPair::from_seed(&[0x22; 32]).expect("bob");
        let alice_pub = hex(&alice.public_key().to_bytes());
        let bob_pub = hex(&bob.public_key().to_bytes());

        let out = limni(&[
            "wrap",
            vault_path(&vault),
            "--key",
            &hex(&master),
            "--recipient",
            &alice_pub,
            "--pq",
            "--json",
        ]);
        assert_success(&out, "wrap --pq");
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("wrap --json");
        assert_eq!(doc["version"], 2);
        assert_eq!(doc["scheme"], "hybrid X25519 + ML-KEM-768");
        assert_eq!(doc["recipients"], 1);
        assert_eq!(
            doc["bytes"].as_u64().expect("bytes"),
            u64::try_from(envelope_file_size_hybrid(1)).expect("fits u64")
        );
        assert_eq!(vault_key_envelope_version(&vault).expect("version"), 2);

        let expected = VaultKey::from_master(master, AEAD_XCHACHA20_POLY1305).expect("key");
        assert_eq!(
            load_vault_key_with_hybrid_identity(&vault, &alice).expect("alice unwraps"),
            expected
        );

        // A classic (v1-only path) reader rejects the version-2 file
        // with a clean version error.
        let classic = KeyPair::from_secret_bytes([0x21; 32]);
        match load_vault_key_with_identity(&vault, &classic) {
            Err(CoreError::UnsupportedFeature { feature }) => {
                assert!(feature.contains("version 2"), "{feature}");
            }
            other => panic!("expected UnsupportedFeature version 2, got {other:?}"),
        }

        // Rotate --pq with the hybrid seed identity to Bob.
        let out = limni(&[
            "rotate",
            vault_path(&vault),
            "--identity",
            &hex(&alice.seed()),
            "--recipient",
            &bob_pub,
            "--pq",
        ]);
        assert_success(&out, "rotate --pq");
        assert_eq!(vault_key_envelope_version(&vault).expect("version"), 2);
        assert!(load_vault_key_with_hybrid_identity(&vault, &alice).is_err());
        assert_eq!(
            load_vault_key_with_hybrid_identity(&vault, &bob).expect("bob unwraps"),
            expected
        );

        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn rotate_upgrades_a_v1_file_to_hybrid_envelopes() {
        let work = workdir("upgrade");
        let vault = work.join("vault");
        let master = [0x77u8; 32];
        let classic = KeyPair::from_secret_bytes([0x31; 32]);
        let hybrid = HybridKeyPair::from_seed(&[0x41; 32]).expect("hybrid");

        // Version 1 file addressed to the classic identity.
        let out = limni(&[
            "wrap",
            vault_path(&vault),
            "--key",
            &hex(&master),
            "--recipient",
            &hex(classic.public().as_bytes()),
        ]);
        assert_success(&out, "wrap v1");
        assert_eq!(vault_key_envelope_version(&vault).expect("version"), 1);

        // Upgrade: the source file is v1 so --identity is the classic
        // X25519 secret; the --pq output writes hybrid recipients.
        let out = limni(&[
            "rotate",
            vault_path(&vault),
            "--identity",
            &hex(&classic.secret_bytes()),
            "--recipient",
            &hex(&hybrid.public_key().to_bytes()),
            "--pq",
        ]);
        assert_success(&out, "rotate v1 -> pq");
        assert_eq!(vault_key_envelope_version(&vault).expect("version"), 2);
        let expected = VaultKey::from_master(master, AEAD_XCHACHA20_POLY1305).expect("key");
        assert_eq!(
            load_vault_key_with_hybrid_identity(&vault, &hybrid).expect("hybrid unwraps"),
            expected
        );

        let _ = std::fs::remove_dir_all(&work);
    }

    #[test]
    fn pq_flag_rejects_malformed_recipient_keys() {
        let work = workdir("bad-pq");
        let vault = work.join("vault");
        let out = limni(&[
            "wrap",
            vault_path(&vault),
            "--key",
            &hex(&[0x11u8; 32]),
            "--recipient",
            "not-hex",
            "--pq",
        ]);
        assert!(!out.status.success(), "malformed --pq recipient must fail");
        let _ = std::fs::remove_dir_all(&work);
    }
}
