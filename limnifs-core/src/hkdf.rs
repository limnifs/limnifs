//! RFC 5869 HKDF-SHA256 extract-and-expand, local to `limnifs-core`.
//!
//! Replaces the `hkdf` crate for `key-wrap` (#542): `hkdf 0.13` requires
//! `hmac 0.13`, which enables `digest`'s `mac` feature and pulls
//! `ctutils`, and no `ctutils` release is usable at MSRV 1.85 (0.4.2 is
//! RUSTSEC-2026-0385, 0.4.4+ declare rust-version 1.87).
//!
//! - [`extract`] is HKDF-Extract (RFC 5869 §2.2):
//!   `PRK = HMAC-SHA256(salt, IKM)`, with `salt` defaulting to
//!   `HashLen` (32) zero bytes when empty.
//! - [`expand`] is HKDF-Expand (RFC 5869 §2.3):
//!   `T(0) = ""`, `T(i) = HMAC-SHA256(PRK, T(i-1) || info || i)` for
//!   `i = 1..=N`, and `OKM` is `T(1) || ... || T(N)` truncated to `L`
//!   bytes.
//!
//! Both functions use the shared HMAC-SHA256 helper in [`crate::hmac`].

use crate::hmac::hmac_sha256;

/// SHA-256 output length in bytes (RFC 5869 `HashLen`).
const HASH_LEN: usize = 32;

/// Maximum HKDF-Expand output length (`255 * HashLen`, RFC 5869 §2.3).
pub(crate) const MAX_OKM_LEN: usize = 255 * HASH_LEN;

/// The requested HKDF-Expand output exceeds [`MAX_OKM_LEN`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InvalidLength;

/// HKDF-Extract (RFC 5869 §2.2): `PRK = HMAC-SHA256(salt, IKM)`.
///
/// An empty `salt` is treated as `HashLen` zero bytes, per RFC 5869
/// §2.2 ("if not provided, it is set to a string of HashLen zeros").
#[must_use]
pub(crate) fn extract(salt: &[u8], ikm: &[u8]) -> [u8; HASH_LEN] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; HASH_LEN], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// HKDF-Expand (RFC 5869 §2.3) with SHA-256.
///
/// Fills `okm` with the first `okm.len()` bytes of
/// `T(1) || T(2) || ...`, where `T(i) = HMAC-SHA256(prk, T(i-1) || info || i)`.
///
/// # Errors
///
/// Returns [`InvalidLength`] when `okm.len() > 255 * 32`.
pub(crate) fn expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> Result<(), InvalidLength> {
    if okm.len() > MAX_OKM_LEN {
        return Err(InvalidLength);
    }
    let mut previous = [0u8; HASH_LEN];
    let mut input = Vec::with_capacity(HASH_LEN + info.len() + 1);
    for (block_index, chunk) in okm.chunks_mut(HASH_LEN).enumerate() {
        let counter = u8::try_from(block_index + 1).map_err(|_| InvalidLength)?;
        input.clear();
        if block_index > 0 {
            input.extend_from_slice(&previous);
        }
        input.extend_from_slice(info);
        input.push(counter);
        previous = hmac_sha256(prk, &input);
        chunk.copy_from_slice(&previous[..chunk.len()]);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::serde_hex::{decode, encode};

    /// RFC 5869 Appendix A test cases 1–3 (SHA-256).
    #[test]
    fn rfc5869_sha256_test_vectors() {
        let cases = [
            (
                // Case 1: basic test case with SHA-256.
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "000102030405060708090a0b0c",
                "f0f1f2f3f4f5f6f7f8f9",
                "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            ),
            (
                // Case 2: longer inputs/outputs with SHA-256.
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
                "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
                "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
                "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
            ),
            (
                // Case 3: zero-length salt/info with SHA-256.
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "",
                "",
                "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            ),
        ];
        for (ikm, salt, info, expected_prk, expected_okm) in cases {
            let ikm = decode(ikm).expect("ikm hex");
            let salt = decode(salt).expect("salt hex");
            let info = decode(info).expect("info hex");
            let expected_okm = decode(expected_okm).expect("okm hex");

            let prk = extract(&salt, &ikm);
            assert_eq!(encode(&prk), expected_prk, "PRK mismatch");

            let mut okm = vec![0u8; expected_okm.len()];
            expand(&prk, &info, &mut okm).expect("expand");
            assert_eq!(okm, expected_okm, "OKM mismatch");
        }
    }

    #[test]
    fn expand_rejects_output_over_255_blocks() {
        let prk = extract(b"salt", b"ikm");
        let mut too_long = vec![0u8; MAX_OKM_LEN + 1];
        assert_eq!(expand(&prk, b"info", &mut too_long), Err(InvalidLength));
        let mut at_limit = vec![0u8; MAX_OKM_LEN];
        assert!(expand(&prk, b"info", &mut at_limit).is_ok());
    }
}
