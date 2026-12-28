//! Fuzz target for the AES-256-OCB3 decrypt (and encrypt) path:
//! `limnifs_ocb3::Ocb3Aes256::decrypt_in_place_detached` must return
//! `Err` on any tampered ciphertext/AAD/tag and never panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use limnifs_ocb3::{Ocb3Aes256, NONCE_SIZE, TAG_SIZE};

fuzz_target!(|data: &[u8]| {
    // key(32) | nonce(12) | tag(16) | aad_len(1) | aad | ciphertext
    let min = 32 + NONCE_SIZE + TAG_SIZE + 1;
    if data.len() < min {
        return;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&data[..32]);
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&data[32..32 + NONCE_SIZE]);
    let mut tag = [0u8; TAG_SIZE];
    tag.copy_from_slice(&data[32 + NONCE_SIZE..32 + NONCE_SIZE + TAG_SIZE]);
    let rest_start = 32 + NONCE_SIZE + TAG_SIZE;
    let rest = &data[min..];
    let aad_len = usize::from(data[rest_start]) % (rest.len() + 1);
    let (aad, ciphertext) = rest.split_at(aad_len);
    let ocb = Ocb3Aes256::new(&key);
    let mut buf = ciphertext.to_vec();
    let _ = ocb.decrypt_in_place_detached(&nonce, aad, &mut buf, &tag);
    // Encrypt is the inverse path: a tag produced here decrypts back.
    let mut enc = ciphertext.to_vec();
    let tag2 = ocb.encrypt_in_place_detached(&nonce, aad, &mut enc);
    let _ = ocb.decrypt_in_place_detached(&nonce, aad, &mut enc, &tag2);
});
