//! AES-256-OCB3 (AEAD 0x03, RFC 7253) conformance vectors.
//!
//! Pins the published RFC 7253 Appendix A "wider variety of inputs"
//! result for the parameter set `LimniFS` registers: AES-256 with a
//! 128-bit tag and 96-bit nonces. The RFC's 16 illustrative tuples
//! use AES-128 and are therefore out of scope for `limnifs-ocb3`,
//! which implements AES-256 only; the wide-variety algorithm is the
//! RFC's independent AES-256/TAGLEN=128 check value.
//!
//! Exercised through the same `AeadRegistry` entry the product wires
//! (`AEAD_AES_256_OCB = 0x03`), so this covers the `limnifs-core`
//! adapter as well as the `limnifs-ocb3` primitive. This vector is
//! finding F-13 in `docs/security-audit-scope.md`.

use limnifs_core::aead::AEAD_AES_256_OCB;
use limnifs_core::aead_ops::AeadRegistry;

/// RFC 7253 Appendix A: `num2str(value, 96)` as 12 big-endian bytes.
fn nonce96(value: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[8..].copy_from_slice(&value.to_be_bytes());
    nonce
}

#[test]
fn rfc7253_appendix_a_aes256_ocb_taglen128_known_answer() {
    // K = zeros(KEYLEN-8) || num2str(TAGLEN,8):
    // KEYLEN = 256 bits (32 bytes), TAGLEN = 128.
    let mut key = [0u8; 32];
    key[24..].copy_from_slice(&128u64.to_be_bytes());

    let registry = AeadRegistry::default_registry();
    let ocb = registry
        .get(AEAD_AES_256_OCB)
        .expect("AEAD 0x03 registered");

    // RFC 7253 Appendix A wide-variety algorithm.
    let mut ciphertext = Vec::new();
    for i in 0u32..128 {
        // S = zeros(8i) is i zero bytes (zeros(n) counts bits).
        let s = vec![0u8; i as usize];

        let out = ocb
            .encrypt(&key, &nonce96(3 * i + 1), &s, &s)
            .expect("encrypt (A=S, P=S)");
        ciphertext.extend_from_slice(&out);

        let out = ocb
            .encrypt(&key, &nonce96(3 * i + 2), &[], &s)
            .expect("encrypt (A=empty, P=S)");
        ciphertext.extend_from_slice(&out);

        let out = ocb
            .encrypt(&key, &nonce96(3 * i + 3), &s, &[])
            .expect("encrypt (A=S, P=empty)");
        ciphertext.extend_from_slice(&out);
    }
    assert_eq!(ciphertext.len(), 22_400, "RFC 7253 C length for TAGLEN=128");

    // Final OCB-ENCRYPT with empty plaintext and A = C returns the
    // 128-bit tag; the registry encrypt output is plaintext || tag.
    let tag = ocb
        .encrypt(&key, &nonce96(385), &ciphertext, &[])
        .expect("final encrypt (A=C, P=empty)");

    // RFC 7253 Appendix A:
    // AEAD_AES_256_OCB_TAGLEN128 Output: D90EB8E9C977C88B79DD793D7FFA161C
    let expected: [u8; 16] = [
        0xD9, 0x0E, 0xB8, 0xE9, 0xC9, 0x77, 0xC8, 0x8B, 0x79, 0xDD, 0x79, 0x3D, 0x7F, 0xFA, 0x16,
        0x1C,
    ];
    assert_eq!(tag.as_slice(), &expected);

    // Decrypt path: the tag authenticates the 22,400-byte AAD and
    // recovers the empty plaintext.
    let plaintext = ocb
        .decrypt(&key, &nonce96(385), &ciphertext, &tag)
        .expect("tag verifies");
    assert_eq!(plaintext, [] as [u8; 0]);
}

#[test]
fn aes256_ocb_round_trips_with_associated_data_and_rejects_tampering() {
    let key = [0x42u8; 32];
    let nonce = nonce96(7);
    let registry = AeadRegistry::default_registry();
    let ocb = registry
        .get(AEAD_AES_256_OCB)
        .expect("AEAD 0x03 registered");

    let plaintext = b"limnifs ocb3 conformance payload".repeat(3);
    let aad = b"drop header";

    let sealed = ocb.encrypt(&key, &nonce, aad, &plaintext).expect("encrypt");
    assert_eq!(sealed.len(), plaintext.len() + 16);
    let opened = ocb.decrypt(&key, &nonce, aad, &sealed).expect("decrypt");
    assert_eq!(opened, plaintext);

    // Wrong associated data fails authentication.
    assert!(ocb.decrypt(&key, &nonce, b"other aad", &sealed).is_err());

    // Flipping a ciphertext byte fails authentication.
    let mut tampered = sealed.clone();
    tampered[0] ^= 0x80;
    assert!(ocb.decrypt(&key, &nonce, aad, &tampered).is_err());
}
