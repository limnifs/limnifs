//! Shared HMAC-SHA256 (RFC 2104) over `sha2::Sha256`.
//!
//! One implementation for the two consumers:
//!
//! - AWS SigV4 request signing (`s3-auth`, `sigv4`); its public
//!   `sigv4::hmac_sha256` wraps this function.
//! - RFC 5869 HKDF-SHA256 in [`crate::hkdf`] (`key-wrap`).
//!
//! Implemented directly on `sha2` so the `hmac` crate — and with it
//! `hmac 0.13` → `digest`'s `mac` feature → `ctutils`, which has no
//! MSRV-1.85 release without RUSTSEC-2026-0385 — stays out of the
//! dependency tree (#542).

use sha2::{Digest, Sha256};

/// The HMAC-SHA256 block size in bytes.
const HMAC_BLOCK_SIZE: usize = 64;

/// Compute HMAC-SHA256 (RFC 2104) over `data` with `key`.
///
/// Keys longer than the 64-byte block size are hashed first; shorter
/// keys are zero-padded to the block size.
#[must_use]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; HMAC_BLOCK_SIZE];
    if key.len() > HMAC_BLOCK_SIZE {
        let digest = Sha256::digest(key);
        block[..digest.len()].copy_from_slice(&digest);
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36u8; HMAC_BLOCK_SIZE];
    let mut outer_pad = [0x5cu8; HMAC_BLOCK_SIZE];
    for i in 0..HMAC_BLOCK_SIZE {
        inner_pad[i] ^= block[i];
        outer_pad[i] ^= block[i];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}
