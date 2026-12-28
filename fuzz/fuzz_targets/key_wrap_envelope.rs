//! Fuzz target for the X25519 key-wrap envelope decode path: the
//! recipient secret and the attacker-supplied `WrappedKey`
//! (ephemeral public key + AEAD-sealed master key) are fuzzed;
//! `unwrap_key` must reject wrong keys / tampered ciphertext and never
//! panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use limnifs_core::key_wrap::{unwrap_key, WrappedKey};

fuzz_target!(|data: &[u8]| {
    // recipient secret (32) | ephemeral public key (32) | ciphertext (rest)
    if data.len() < 64 {
        return;
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&data[..32]);
    let mut ephemeral_public = [0u8; 32];
    ephemeral_public.copy_from_slice(&data[32..64]);
    let envelope = WrappedKey {
        ephemeral_public,
        ciphertext: data[64..].to_vec(),
    };
    let _ = unwrap_key(&secret, &envelope);
});
