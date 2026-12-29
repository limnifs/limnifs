//! Vault-level client-side encryption (#369).
//!
//! A vault is sealed with a 32-byte [`VaultKey`]. Every drop payload is
//! AEAD-sealed (XChaCha20-Poly1305) with a per-drop key and nonce
//! derived from the master key and the drop id:
//!
//! ```text
//! key   = BLAKE3-derive-key("limnifs vault drop key v1",   master || drop_id)
//! nonce = BLAKE3-derive-key("limnifs vault drop nonce v1", master || drop_id)[0..24]
//! aad   = "limnifs/vault-drop/v1" || drop_id
//! ct    = AEAD.seal(key, nonce, aad, compressed_payload)
//! ```
//!
//! The drop id is content-addressed over the *plaintext* and is
//! independent of slab packing, so the derivation is stable across
//! snapshots (a drop encrypted once decrypts the same way from any
//! snapshot's vault index). Transplanting ciphertext to another drop id
//! changes the derived key, nonce and AAD — the AEAD tag fails.
//!
//! The master key is distributed to recipients as HPKE (X25519) key
//! envelopes in `<vault>/vault.key`. Rotation rewraps only that tiny
//! envelope file — no slab bytes are touched. Envelope functions
//! require the `key-wrap` feature.
//!
//! ## Envelope versions (#570)
//!
//! Both `<vault>/vault.key` (`LVKE`) and the per-drop `.lkey` files
//! (`LDKE`) carry a version byte after the magic:
//!
//! * **Version 1** — X25519-only envelopes (`crate::key_wrap`):
//!   per recipient `pubkey(32) || ephemeral(32) || len(4) ||
//!   wrapped(48)`.
//! * **Version 2** — hybrid X25519 + ML-KEM-768 envelopes
//!   (`crate::key_wrap_pq`, feature `key-wrap-pq`): per recipient
//!   `hybrid_ek(1216) || kem_ct(1120) || len(4) || wrapped(48)`
//!   (`2388` bytes), where `hybrid_ek = ek_PQ || ek_T` and
//!   `kem_ct = ct_PQ || ct_T` (`MLKEM768-X25519`).
//!
//! Readers built without `key-wrap-pq` reject a version-2 file with
//! [`CoreError::UnsupportedFeature`] naming the envelope version —
//! never a silent failure — while version-1 files stay readable by
//! every reader. Readers built with `key-wrap-pq` accept both
//! versions ([`load_vault_key_with_hybrid_identity`],
//! [`load_drop_keyring_with_hybrid_identity`]); the classic
//! identities reject version 2 with the same version error.
//!
//! ## Per-drop key envelopes and cryptographic erasure (#498)
//!
//! Vault-level encryption derives every drop key from one master, so
//! destroying a single file's key would require rotating the master and
//! re-encrypting everything else. Per-drop key envelopes give each drop
//! its own random 32-byte secret — sealed with the same
//! `seal_drop`/`open_drop` derivation, using that secret in place of the
//! master — wrapped to recipients with the same HPKE construction and
//! stored at `<vault>/drop-keys/<hex[..2]>/<hex>.lkey` (magic `LDKE`).
//! Deleting one `.lkey` file destroys the only copy of that drop's
//! secret, leaving its ciphertext in the slabs permanently unreadable
//! while every other drop still opens. [`crate::erasure`] owns the
//! erase workflow and its hash-chained audit log.

use std::path::{Path, PathBuf};

use crate::aead::AEAD_XCHACHA20_POLY1305;
use crate::error::CoreError;

/// Vault key-envelope file name inside a vault directory.
pub const VAULT_KEY_FILE: &str = "vault.key";

/// Directory inside a vault holding per-drop key envelope files (#498).
pub const DROP_KEYS_DIR: &str = "drop-keys";

const DROP_KEY_CONTEXT: &str = "limnifs vault drop key v1";
const DROP_NONCE_CONTEXT: &str = "limnifs vault drop nonce v1";
const DROP_AAD_DOMAIN: &[u8] = b"limnifs/vault-drop/v1";

const ENVELOPE_MAGIC: &[u8; 4] = b"LVKE";
/// Envelope-file version byte for X25519-only (v1) envelopes.
pub const ENVELOPE_VERSION_V1: u8 = 1;
/// Envelope-file version byte for hybrid X25519 + ML-KEM-768 (v2)
/// envelopes (`key-wrap-pq`).
pub const ENVELOPE_VERSION_HYBRID: u8 = 2;
const ENVELOPE_VERSION: u8 = ENVELOPE_VERSION_V1;

/// Magic for one drop's key-envelope file (`LDKE`).
const DROP_ENVELOPE_MAGIC: &[u8; 4] = b"LDKE";
const DROP_ENVELOPE_VERSION: u8 = ENVELOPE_VERSION_V1;

/// A vault master key plus the AEAD id its drops are sealed with.
///
/// `Debug` redacts the key bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct VaultKey {
    master: [u8; 32],
    aead_id: u8,
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultKey")
            .field("aead_id", &self.aead_id)
            .field("master", &"<redacted>")
            .finish()
    }
}

impl VaultKey {
    /// Build a vault key from caller-supplied master bytes and AEAD id.
    ///
    /// # Errors
    ///
    /// [`CoreError::UnsupportedFeature`] when `aead_id` is not a
    /// supported sealing AEAD (currently `0x01`
    /// XChaCha20-Poly1305).
    pub fn from_master(master: [u8; 32], aead_id: u8) -> Result<Self, CoreError> {
        if aead_id != AEAD_XCHACHA20_POLY1305 {
            return Err(CoreError::UnsupportedFeature {
                feature: format!(
                    "vault key AEAD 0x{aead_id:02X} (supported: 0x01 XChaCha20-Poly1305)"
                ),
            });
        }
        Ok(Self { master, aead_id })
    }

    /// Generate a fresh vault key from caller-owned entropy (the same
    /// pattern as the key-wrap and Shamir helpers).
    ///
    /// # Errors
    ///
    /// Propagates the RNG error; unsupported AEAD never occurs (the
    /// default is the mandatory baseline).
    pub fn generate(
        mut rng: impl FnMut(&mut [u8]) -> Result<(), CoreError>,
    ) -> Result<Self, CoreError> {
        let mut master = [0u8; 32];
        rng(&mut master)?;
        Self::from_master(master, AEAD_XCHACHA20_POLY1305)
    }

    /// The AEAD id sealed drops carry in their representation.
    #[must_use]
    pub const fn aead_id(&self) -> u8 {
        self.aead_id
    }
}

/// Lower-case hex encoding for drop-id file names.
fn drop_id_hex(drop_id: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in drop_id {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Path of the per-drop key envelope file for `drop_id`:
/// `<vault_dir>/drop-keys/<hex[..2]>/<hex>.lkey` (sharded by the first
/// byte's hex so large vaults keep directory entries bounded).
#[must_use]
pub fn drop_key_path(vault_dir: &Path, drop_id: &[u8; 32]) -> PathBuf {
    let hex = drop_id_hex(drop_id);
    vault_dir
        .join(DROP_KEYS_DIR)
        .join(&hex[..2])
        .join(format!("{hex}.lkey"))
}

/// An unwrapped set of per-drop keys, keyed by drop id (#498).
///
/// Each drop sealed with per-drop key envelopes has its own 32-byte
/// secret; [`DropKeyring::key_for`] returns it as a [`VaultKey`] so the
/// existing [`open_drop`] derivation applies unchanged. A drop whose
/// key envelope has been destroyed is simply absent — that is exactly
/// what makes cryptographic erasure work. `Debug` redacts all keys.
#[derive(Clone, Default)]
pub struct DropKeyring {
    keys: std::collections::HashMap<[u8; 32], VaultKey>,
}

impl std::fmt::Debug for DropKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropKeyring")
            .field("drops", &self.keys.len())
            .field("keys", &"<redacted>")
            .finish()
    }
}

impl DropKeyring {
    /// Empty keyring.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register the key for `drop_id`.
    pub fn insert(&mut self, drop_id: [u8; 32], key: VaultKey) {
        self.keys.insert(drop_id, key);
    }

    /// The key for `drop_id`, if its envelope is present.
    #[must_use]
    pub fn key_for(&self, drop_id: &[u8; 32]) -> Option<&VaultKey> {
        self.keys.get(drop_id)
    }

    /// Whether `drop_id` has a key in this ring.
    #[must_use]
    pub fn contains(&self, drop_id: &[u8; 32]) -> bool {
        self.keys.contains_key(drop_id)
    }

    /// Number of drop keys held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when no drop keys are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Every drop id present in the ring (arbitrary order).
    pub fn drop_ids(&self) -> impl Iterator<Item = &[u8; 32]> {
        self.keys.keys()
    }
}

/// Remove the per-drop key envelope for `drop_id`, returning its raw
/// bytes if it existed (`None` means it was already absent).
///
/// This is the destruction primitive behind [`crate::erasure`]: the
/// envelope holds the only copy of that drop's secret, so removing the
/// file makes the drop's ciphertext permanently unreadable. Idempotent.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on I/O failure other than `NotFound`.
pub fn remove_drop_key_envelope(
    vault_dir: &Path,
    drop_id: &[u8; 32],
) -> Result<Option<Vec<u8>>, CoreError> {
    let path = drop_key_path(vault_dir, drop_id);
    match std::fs::read(&path) {
        Ok(bytes) => {
            std::fs::remove_file(&path).map_err(key_io)?;
            Ok(Some(bytes))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(key_io(e)),
    }
}

fn derive_drop_key(key: &VaultKey, drop_id: &[u8; 32]) -> [u8; 32] {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(&key.master);
    material[32..].copy_from_slice(drop_id);
    blake3::derive_key(DROP_KEY_CONTEXT, &material)
}

fn derive_drop_nonce(key: &VaultKey, drop_id: &[u8; 32]) -> [u8; 24] {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(&key.master);
    material[32..].copy_from_slice(drop_id);
    let full = blake3::derive_key(DROP_NONCE_CONTEXT, &material);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&full[..24]);
    nonce
}

fn drop_aad(drop_id: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(DROP_AAD_DOMAIN.len() + 32);
    aad.extend_from_slice(DROP_AAD_DOMAIN);
    aad.extend_from_slice(drop_id);
    aad
}

/// Seal one drop's compressed payload with the vault key, deriving the
/// per-drop key, nonce and AAD from `drop_id`.
///
/// # Errors
///
/// [`CoreError`] if the AEAD operation fails.
pub fn seal_drop(
    key: &VaultKey,
    drop_id: &[u8; 32],
    compressed: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let drop_key = derive_drop_key(key, drop_id);
    let nonce = derive_drop_nonce(key, drop_id);
    let aad = drop_aad(drop_id);
    crate::crypto::seal(key.aead_id, &drop_key, &nonce, compressed, &aad)
}

/// Open one drop's sealed payload. `aead_id` comes from the drop record
/// and must agree with the key's AEAD id.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on wrong key, tampered ciphertext, or an AEAD
/// id mismatch.
pub fn open_drop(
    key: &VaultKey,
    aead_id: u8,
    drop_id: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if aead_id != key.aead_id {
        return Err(CoreError::Corrupt {
            reason: format!(
                "sealed drop AEAD 0x{aead_id:02X} does not match vault key AEAD 0x{:02X}",
                key.aead_id
            ),
        });
    }
    let drop_key = derive_drop_key(key, drop_id);
    let nonce = derive_drop_nonce(key, drop_id);
    let aad = drop_aad(drop_id);
    crate::crypto::open(aead_id, &drop_key, &nonce, ciphertext, &aad).map_err(|e| {
        CoreError::Corrupt {
            reason: format!("vault drop open failed: {e}"),
        }
    })
}

/// Serialized envelope-file size for `recipients` recipients (used by
/// callers/tests to confirm rotation stays tiny — it never depends on
/// vault size).
#[must_use]
pub const fn envelope_file_size(recipients: usize) -> usize {
    // magic(4) + version(1) + aead_id(1) + count(4) + checksum(32)
    // + per recipient: pubkey(32) + ephemeral(32) + len(4) + wrapped(48)
    42 + recipients * (32 + 32 + 4 + 48)
}

/// Bytes per hybrid (version 2) recipient record excluding the wrapped
/// ciphertext: `hybrid_ek(1216) + kem_ct(1120) + wrapped_len(4)`.
#[cfg(feature = "key-wrap-pq")]
const HYBRID_RECORD_PREFIX_LEN: usize =
    crate::key_wrap_pq::HYBRID_ENCAPS_KEY_LEN + crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN + 4;

/// Serialized `vault.key` size for `recipients` hybrid recipients
/// (envelope version 2). Never depends on vault size.
#[cfg(feature = "key-wrap-pq")]
#[must_use]
pub const fn envelope_file_size_hybrid(recipients: usize) -> usize {
    // magic(4) + version(1) + aead_id(1) + count(4) + checksum(32)
    // + per recipient: hybrid_ek(1216) + kem_ct(1120) + len(4) + wrapped(48)
    42 + recipients * (HYBRID_RECORD_PREFIX_LEN + 48)
}

/// The envelope version byte of `<dir>/vault.key` (`1` = X25519,
/// `2` = hybrid X25519 + ML-KEM-768).
///
/// # Errors
///
/// [`CoreError::Corrupt`] for a missing or truncated file or a bad
/// magic.
pub fn vault_key_envelope_version(dir: &Path) -> Result<u8, CoreError> {
    let bytes = std::fs::read(dir.join(VAULT_KEY_FILE)).map_err(key_io)?;
    if bytes.len() < 5 || &bytes[..4] != ENVELOPE_MAGIC {
        return Err(CoreError::Corrupt {
            reason: "vault.key: bad magic or truncated header".into(),
        });
    }
    Ok(bytes[4])
}

/// Verify the trailing 32-byte BLAKE3 checksum over `bytes`.
#[cfg(feature = "key-wrap")]
fn verify_envelope_checksum(bytes: &[u8], label: &str) -> Result<(), CoreError> {
    let body_len = bytes.len() - 32;
    let expected = &bytes[body_len..];
    let actual = blake3::hash(&bytes[..body_len]);
    if actual.as_bytes() != expected {
        return Err(CoreError::Corrupt {
            reason: format!("{label}: checksum mismatch"),
        });
    }
    Ok(())
}

/// Parsed `vault.key` contents, by envelope version.
#[cfg(feature = "key-wrap")]
enum VaultEnvelopes {
    X25519 {
        aead_id: u8,
        wrapped: Vec<crate::key_wrap::WrappedKey>,
    },
    #[cfg(feature = "key-wrap-pq")]
    Hybrid {
        aead_id: u8,
        wrapped: Vec<crate::key_wrap_pq::HybridWrappedKey>,
    },
}

/// Serialize the v1 key envelope file for `recipients` (raw X25519
/// public keys). Requires the `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] if `recipients` is empty or a key-wrap
/// operation fails.
#[cfg(feature = "key-wrap")]
fn encode_envelopes(key: &VaultKey, recipients: &[[u8; 32]]) -> Result<Vec<u8>, CoreError> {
    if recipients.is_empty() {
        return Err(CoreError::Corrupt {
            reason: "vault.key: at least one recipient is required".into(),
        });
    }
    let mut out = Vec::with_capacity(envelope_file_size(recipients.len()));
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION);
    out.push(key.aead_id);
    out.extend_from_slice(
        &u32::try_from(recipients.len())
            .expect("recipient count fits u32")
            .to_le_bytes(),
    );
    for recipient in recipients {
        let public = x25519_dalek::PublicKey::from(*recipient);
        let wrapped =
            crate::key_wrap::wrap_key(&public, &key.master).map_err(|e| CoreError::Corrupt {
                reason: format!("vault.key: key wrap failed: {e}"),
            })?;
        out.extend_from_slice(recipient);
        out.extend_from_slice(&wrapped.ephemeral_public);
        out.extend_from_slice(
            &u32::try_from(wrapped.ciphertext.len())
                .expect("wrapped key length fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(&wrapped.ciphertext);
    }
    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    Ok(out)
}

/// Serialize the v2 (hybrid) key envelope file for `recipients`
/// (`MLKEM768-X25519` public keys). Requires the `key-wrap-pq`
/// feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] if `recipients` is empty or a hybrid key-wrap
/// operation fails.
#[cfg(feature = "key-wrap-pq")]
fn encode_envelopes_hybrid(
    key: &VaultKey,
    recipients: &[crate::key_wrap_pq::HybridPublicKey],
) -> Result<Vec<u8>, CoreError> {
    if recipients.is_empty() {
        return Err(CoreError::Corrupt {
            reason: "vault.key: at least one recipient is required".into(),
        });
    }
    let mut out = Vec::with_capacity(envelope_file_size_hybrid(recipients.len()));
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION_HYBRID);
    out.push(key.aead_id);
    out.extend_from_slice(
        &u32::try_from(recipients.len())
            .expect("recipient count fits u32")
            .to_le_bytes(),
    );
    for recipient in recipients {
        let wrapped = crate::key_wrap_pq::wrap_key_hybrid(recipient, &key.master).map_err(|e| {
            CoreError::Corrupt {
                reason: format!("vault.key: hybrid key wrap failed: {e}"),
            }
        })?;
        out.extend_from_slice(&recipient.to_bytes());
        out.extend_from_slice(&wrapped.kem_ciphertext);
        out.extend_from_slice(
            &u32::try_from(wrapped.ciphertext.len())
                .expect("wrapped key length fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(&wrapped.ciphertext);
    }
    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    Ok(out)
}

/// Parse and validate the envelope file bytes (v1 X25519 and, with
/// `key-wrap-pq`, v2 hybrid). Requires the `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] for bad magic/checksum or truncation;
/// [`CoreError::UnsupportedFeature`] for an unknown envelope version.
#[cfg(feature = "key-wrap")]
fn decode_envelopes(bytes: &[u8]) -> Result<VaultEnvelopes, CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 4;
    if bytes.len() < HEADER + 32 || &bytes[..4] != ENVELOPE_MAGIC {
        return Err(CoreError::Corrupt {
            reason: "vault.key: bad magic or truncated header".into(),
        });
    }
    match bytes[4] {
        ENVELOPE_VERSION_V1 => decode_v1_envelopes(bytes),
        #[cfg(feature = "key-wrap-pq")]
        ENVELOPE_VERSION_HYBRID => decode_hybrid_envelopes(bytes),
        other => Err(CoreError::UnsupportedFeature {
            feature: format!("vault.key envelope version {other}"),
        }),
    }
}

/// Decode a version-1 (X25519) `vault.key` file.
#[cfg(feature = "key-wrap")]
fn decode_v1_envelopes(bytes: &[u8]) -> Result<VaultEnvelopes, CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 4;
    verify_envelope_checksum(bytes, "vault.key")?;
    let aead_id = bytes[5];
    let count = usize::try_from(u32::from_le_bytes(
        bytes[6..10].try_into().expect("4 bytes"),
    ))
    .map_err(|_| CoreError::Corrupt {
        reason: "vault.key: recipient count exceeds usize".into(),
    })?;
    let body_len = bytes.len() - 32;
    let mut pos = HEADER;
    let mut wrapped =
        Vec::with_capacity(count.min(body_len.saturating_sub(HEADER) / (32 + 32 + 4)));
    for _ in 0..count {
        if pos + 32 + 32 + 4 > body_len {
            return Err(CoreError::Corrupt {
                reason: "vault.key: truncated envelope".into(),
            });
        }
        pos += 32; // recipient public key (informational)
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let len = usize::try_from(u32::from_le_bytes(
            bytes[pos..pos + 4].try_into().expect("4 bytes"),
        ))
        .map_err(|_| CoreError::Corrupt {
            reason: "vault.key: wrapped key length exceeds usize".into(),
        })?;
        pos += 4;
        if pos + len > body_len {
            return Err(CoreError::Corrupt {
                reason: "vault.key: truncated wrapped key".into(),
            });
        }
        let ciphertext = bytes[pos..pos + len].to_vec();
        pos += len;
        wrapped.push(crate::key_wrap::WrappedKey {
            ephemeral_public,
            ciphertext,
        });
    }
    if pos != body_len {
        return Err(CoreError::Corrupt {
            reason: "vault.key: trailing bytes after envelopes".into(),
        });
    }
    Ok(VaultEnvelopes::X25519 { aead_id, wrapped })
}

/// Decode a version-2 (hybrid X25519 + ML-KEM-768) `vault.key` file.
#[cfg(feature = "key-wrap-pq")]
fn decode_hybrid_envelopes(bytes: &[u8]) -> Result<VaultEnvelopes, CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 4;
    verify_envelope_checksum(bytes, "vault.key")?;
    let aead_id = bytes[5];
    let count = usize::try_from(u32::from_le_bytes(
        bytes[6..10].try_into().expect("4 bytes"),
    ))
    .map_err(|_| CoreError::Corrupt {
        reason: "vault.key: recipient count exceeds usize".into(),
    })?;
    let body_len = bytes.len() - 32;
    let mut pos = HEADER;
    let mut wrapped =
        Vec::with_capacity(count.min(body_len.saturating_sub(HEADER) / HYBRID_RECORD_PREFIX_LEN));
    for _ in 0..count {
        if pos + HYBRID_RECORD_PREFIX_LEN > body_len {
            return Err(CoreError::Corrupt {
                reason: "vault.key: truncated envelope".into(),
            });
        }
        let ek = &bytes[pos..pos + crate::key_wrap_pq::HYBRID_ENCAPS_KEY_LEN];
        crate::key_wrap_pq::HybridPublicKey::from_bytes(ek).map_err(|e| CoreError::Corrupt {
            reason: format!("vault.key: recipient key: {e}"),
        })?;
        pos += crate::key_wrap_pq::HYBRID_ENCAPS_KEY_LEN;
        let kem_ciphertext =
            bytes[pos..pos + crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN].to_vec();
        pos += crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN;
        let len = usize::try_from(u32::from_le_bytes(
            bytes[pos..pos + 4].try_into().expect("4 bytes"),
        ))
        .map_err(|_| CoreError::Corrupt {
            reason: "vault.key: wrapped key length exceeds usize".into(),
        })?;
        pos += 4;
        if pos + len > body_len {
            return Err(CoreError::Corrupt {
                reason: "vault.key: truncated wrapped key".into(),
            });
        }
        let ciphertext = bytes[pos..pos + len].to_vec();
        pos += len;
        wrapped.push(crate::key_wrap_pq::HybridWrappedKey {
            kem_ciphertext,
            ciphertext,
        });
    }
    if pos != body_len {
        return Err(CoreError::Corrupt {
            reason: "vault.key: trailing bytes after envelopes".into(),
        });
    }
    Ok(VaultEnvelopes::Hybrid { aead_id, wrapped })
}

/// Write `<dir>/vault.key` wrapping `key` to `recipients` (raw X25519
/// public keys). Atomic (temp file → sync → rename). Requires the
/// `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError`] on empty recipients, key-wrap failure, or I/O.
#[cfg(feature = "key-wrap")]
pub fn write_vault_key_envelopes(
    dir: &Path,
    key: &VaultKey,
    recipients: &[[u8; 32]],
) -> Result<usize, CoreError> {
    let bytes = encode_envelopes(key, recipients)?;
    let tmp = dir.join(format!("{VAULT_KEY_FILE}.tmp"));
    std::fs::write(&tmp, &bytes).map_err(key_io)?;
    std::fs::rename(&tmp, dir.join(VAULT_KEY_FILE)).map_err(key_io)?;
    Ok(bytes.len())
}

/// Write `<dir>/vault.key` wrapping `key` to hybrid `recipients`
/// (`MLKEM768-X25519` public keys, envelope version 2). Atomic (temp
/// file → rename). Requires the `key-wrap-pq` feature.
///
/// # Errors
///
/// [`CoreError`] on empty recipients, hybrid key-wrap failure, or I/O.
#[cfg(feature = "key-wrap-pq")]
pub fn write_vault_key_envelopes_hybrid(
    dir: &Path,
    key: &VaultKey,
    recipients: &[crate::key_wrap_pq::HybridPublicKey],
) -> Result<usize, CoreError> {
    let bytes = encode_envelopes_hybrid(key, recipients)?;
    let tmp = dir.join(format!("{VAULT_KEY_FILE}.tmp"));
    std::fs::write(&tmp, &bytes).map_err(key_io)?;
    std::fs::rename(&tmp, dir.join(VAULT_KEY_FILE)).map_err(key_io)?;
    Ok(bytes.len())
}

/// Load `<dir>/vault.key` and unwrap the master key with a classic
/// X25519 `identity`. Version-1 files are unwrapped as before; a
/// version-2 (hybrid) file is rejected with a clean version error
/// ([`CoreError::UnsupportedFeature`]) — unwrap it with
/// [`load_vault_key_with_hybrid_identity`]. Requires the `key-wrap`
/// feature.
///
/// # Errors
///
/// [`CoreError`] for a missing/corrupt file, a hybrid (version 2)
/// envelope file, or an identity that matches no envelope.
#[cfg(feature = "key-wrap")]
pub fn load_vault_key_with_identity(
    dir: &Path,
    identity: &crate::key_wrap::KeyPair,
) -> Result<VaultKey, CoreError> {
    let bytes = std::fs::read(dir.join(VAULT_KEY_FILE)).map_err(key_io)?;
    match decode_envelopes(&bytes)? {
        VaultEnvelopes::X25519 { aead_id, wrapped } => {
            let secret = identity.secret_bytes();
            for envelope in &wrapped {
                if let Ok(master) = crate::key_wrap::unwrap_key(&secret, envelope) {
                    if master.len() == 32 {
                        let mut master_bytes = [0u8; 32];
                        master_bytes.copy_from_slice(&master);
                        return VaultKey::from_master(master_bytes, aead_id);
                    }
                }
            }
            Err(CoreError::Corrupt {
                reason: "vault.key: no envelope matches this identity".into(),
            })
        }
        #[cfg(feature = "key-wrap-pq")]
        VaultEnvelopes::Hybrid { .. } => Err(CoreError::UnsupportedFeature {
            feature: format!(
                "vault.key envelope version {ENVELOPE_VERSION_HYBRID} (hybrid X25519 + ML-KEM-768; unwrap with a hybrid identity)"
            ),
        }),
    }
}

/// Load `<dir>/vault.key` and unwrap the master key with a hybrid
/// (`MLKEM768-X25519`) `identity`. Accepts both envelope versions: a
/// version-1 X25519 envelope addressed to the identity's X25519 half
/// (`x25519_public_key`) unwraps through the classical DH, a
/// version-2 envelope unwraps through the hybrid KEM. Requires the
/// `key-wrap-pq` feature.
///
/// # Errors
///
/// [`CoreError`] for a missing/corrupt file, an unknown envelope
/// version, or an identity that matches no envelope.
#[cfg(feature = "key-wrap-pq")]
pub fn load_vault_key_with_hybrid_identity(
    dir: &Path,
    identity: &crate::key_wrap_pq::HybridKeyPair,
) -> Result<VaultKey, CoreError> {
    let bytes = std::fs::read(dir.join(VAULT_KEY_FILE)).map_err(key_io)?;
    match decode_envelopes(&bytes)? {
        VaultEnvelopes::X25519 { aead_id, wrapped } => {
            let secret = identity.x25519_secret_bytes();
            for envelope in &wrapped {
                if let Ok(master) = crate::key_wrap::unwrap_key(&secret, envelope) {
                    if master.len() == 32 {
                        let mut master_bytes = [0u8; 32];
                        master_bytes.copy_from_slice(&master);
                        return VaultKey::from_master(master_bytes, aead_id);
                    }
                }
            }
            Err(CoreError::Corrupt {
                reason: "vault.key: no envelope matches this identity".into(),
            })
        }
        VaultEnvelopes::Hybrid { aead_id, wrapped } => {
            for envelope in &wrapped {
                if let Ok(master) = crate::key_wrap_pq::unwrap_key_hybrid(identity, envelope) {
                    if master.len() == 32 {
                        let mut master_bytes = [0u8; 32];
                        master_bytes.copy_from_slice(&master);
                        return VaultKey::from_master(master_bytes, aead_id);
                    }
                }
            }
            Err(CoreError::Corrupt {
                reason: "vault.key: no envelope matches this identity".into(),
            })
        }
    }
}

/// Rewrap the vault key envelopes to `new_recipients` using `identity`
/// to unwrap the current master key. Only `<dir>/vault.key` is
/// rewritten — no slab bytes are read or touched. Requires the
/// `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError`] on unwrap failure (wrong identity) or I/O.
#[cfg(feature = "key-wrap")]
pub fn rewrap_vault_key_envelopes(
    dir: &Path,
    identity: &crate::key_wrap::KeyPair,
    new_recipients: &[[u8; 32]],
) -> Result<usize, CoreError> {
    let key = load_vault_key_with_identity(dir, identity)?;
    write_vault_key_envelopes(dir, &key, new_recipients)
}

/// Rewrap the vault key envelopes to hybrid `new_recipients`
/// (envelope version 2) using a hybrid `identity` to unwrap the current
/// master key (version 1 or 2). Only `<dir>/vault.key` is rewritten —
/// no slab bytes are read or touched. Requires the `key-wrap-pq`
/// feature.
///
/// # Errors
///
/// [`CoreError`] on unwrap failure (wrong identity) or I/O.
#[cfg(feature = "key-wrap-pq")]
pub fn rewrap_vault_key_envelopes_hybrid(
    dir: &Path,
    identity: &crate::key_wrap_pq::HybridKeyPair,
    new_recipients: &[crate::key_wrap_pq::HybridPublicKey],
) -> Result<usize, CoreError> {
    let key = load_vault_key_with_hybrid_identity(dir, identity)?;
    write_vault_key_envelopes_hybrid(dir, &key, new_recipients)
}

/// Serialized size of one per-drop key envelope file for `recipients`
/// recipients: `magic(4) + version(1) + aead_id(1) + drop_id(32) +
/// count(4) + checksum(32) + recipients * (pubkey 32 + ephemeral 32 +
/// len 4 + wrapped 48)`.
#[must_use]
pub const fn drop_envelope_file_size(recipients: usize) -> usize {
    74 + recipients * (32 + 32 + 4 + 48)
}

/// Serialized size of one hybrid (envelope version 2) per-drop key
/// envelope file for `recipients` hybrid recipients.
#[cfg(feature = "key-wrap-pq")]
#[must_use]
pub const fn drop_envelope_file_size_hybrid(recipients: usize) -> usize {
    74 + recipients * (HYBRID_RECORD_PREFIX_LEN + 48)
}

/// Serialize one drop's key envelope file: the drop id, sealing AEAD
/// id, and the per-drop secret wrapped to each recipient. Requires the
/// `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on empty recipients or key-wrap failure.
#[cfg(feature = "key-wrap")]
fn encode_drop_key_envelopes(
    drop_id: &[u8; 32],
    key: &VaultKey,
    recipients: &[[u8; 32]],
) -> Result<Vec<u8>, CoreError> {
    if recipients.is_empty() {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: at least one recipient is required".into(),
        });
    }
    let mut out = Vec::with_capacity(drop_envelope_file_size(recipients.len()));
    out.extend_from_slice(DROP_ENVELOPE_MAGIC);
    out.push(DROP_ENVELOPE_VERSION);
    out.push(key.aead_id);
    out.extend_from_slice(drop_id);
    out.extend_from_slice(
        &u32::try_from(recipients.len())
            .expect("recipient count fits u32")
            .to_le_bytes(),
    );
    for recipient in recipients {
        let public = x25519_dalek::PublicKey::from(*recipient);
        let wrapped =
            crate::key_wrap::wrap_key(&public, &key.master).map_err(|e| CoreError::Corrupt {
                reason: format!("drop key envelope: key wrap failed: {e}"),
            })?;
        out.extend_from_slice(recipient);
        out.extend_from_slice(&wrapped.ephemeral_public);
        out.extend_from_slice(
            &u32::try_from(wrapped.ciphertext.len())
                .expect("wrapped key length fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(&wrapped.ciphertext);
    }
    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    Ok(out)
}

/// Serialize the v2 (hybrid) per-drop key envelope file: the drop id,
/// sealing AEAD id, and the per-drop secret wrapped to each hybrid
/// recipient. Requires the `key-wrap-pq` feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on empty recipients or hybrid key-wrap
/// failure.
#[cfg(feature = "key-wrap-pq")]
fn encode_drop_key_envelopes_hybrid(
    drop_id: &[u8; 32],
    key: &VaultKey,
    recipients: &[crate::key_wrap_pq::HybridPublicKey],
) -> Result<Vec<u8>, CoreError> {
    if recipients.is_empty() {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: at least one recipient is required".into(),
        });
    }
    let mut out = Vec::with_capacity(drop_envelope_file_size_hybrid(recipients.len()));
    out.extend_from_slice(DROP_ENVELOPE_MAGIC);
    out.push(ENVELOPE_VERSION_HYBRID);
    out.push(key.aead_id);
    out.extend_from_slice(drop_id);
    out.extend_from_slice(
        &u32::try_from(recipients.len())
            .expect("recipient count fits u32")
            .to_le_bytes(),
    );
    for recipient in recipients {
        let wrapped = crate::key_wrap_pq::wrap_key_hybrid(recipient, &key.master).map_err(|e| {
            CoreError::Corrupt {
                reason: format!("drop key envelope: hybrid key wrap failed: {e}"),
            }
        })?;
        out.extend_from_slice(&recipient.to_bytes());
        out.extend_from_slice(&wrapped.kem_ciphertext);
        out.extend_from_slice(
            &u32::try_from(wrapped.ciphertext.len())
                .expect("wrapped key length fits u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(&wrapped.ciphertext);
    }
    let checksum = blake3::hash(&out);
    out.extend_from_slice(checksum.as_bytes());
    Ok(out)
}

/// Parsed per-drop key envelope contents, by envelope version.
#[cfg(feature = "key-wrap")]
enum DropEnvelopes {
    X25519 {
        aead_id: u8,
        wrapped: Vec<crate::key_wrap::WrappedKey>,
    },
    #[cfg(feature = "key-wrap-pq")]
    Hybrid {
        aead_id: u8,
        wrapped: Vec<crate::key_wrap_pq::HybridWrappedKey>,
    },
}

/// Parse a per-drop key envelope file, returning `(drop_id, parsed
/// envelopes)`. Accepts version 1 (X25519) and, with `key-wrap-pq`,
/// version 2 (hybrid). Requires the `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] for bad magic/checksum or truncation;
/// [`CoreError::UnsupportedFeature`] for unknown versions.
#[cfg(feature = "key-wrap")]
fn decode_drop_key_envelopes(bytes: &[u8]) -> Result<([u8; 32], DropEnvelopes), CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 32 + 4;
    if bytes.len() < HEADER + 32 || &bytes[..4] != DROP_ENVELOPE_MAGIC {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: bad magic or truncated header".into(),
        });
    }
    match bytes[4] {
        DROP_ENVELOPE_VERSION => decode_drop_key_envelopes_v1(bytes),
        #[cfg(feature = "key-wrap-pq")]
        ENVELOPE_VERSION_HYBRID => decode_drop_key_envelopes_hybrid(bytes),
        other => Err(CoreError::UnsupportedFeature {
            feature: format!("drop key envelope version {other}"),
        }),
    }
}

/// Decode a version-1 (X25519) per-drop key envelope file.
#[cfg(feature = "key-wrap")]
fn decode_drop_key_envelopes_v1(bytes: &[u8]) -> Result<([u8; 32], DropEnvelopes), CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 32 + 4;
    verify_envelope_checksum(bytes, "drop key envelope")?;
    let aead_id = bytes[5];
    let mut drop_id = [0u8; 32];
    drop_id.copy_from_slice(&bytes[6..38]);
    let count = usize::try_from(u32::from_le_bytes(
        bytes[38..42].try_into().expect("4 bytes"),
    ))
    .map_err(|_| CoreError::Corrupt {
        reason: "drop key envelope: recipient count exceeds usize".into(),
    })?;
    let body_len = bytes.len() - 32;
    let mut pos = HEADER;
    let mut wrapped =
        Vec::with_capacity(count.min(body_len.saturating_sub(HEADER) / (32 + 32 + 4)));
    for _ in 0..count {
        if pos + 32 + 32 + 4 > body_len {
            return Err(CoreError::Corrupt {
                reason: "drop key envelope: truncated envelope".into(),
            });
        }
        pos += 32; // recipient public key (informational)
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
        let len = usize::try_from(u32::from_le_bytes(
            bytes[pos..pos + 4].try_into().expect("4 bytes"),
        ))
        .map_err(|_| CoreError::Corrupt {
            reason: "drop key envelope: wrapped key length exceeds usize".into(),
        })?;
        pos += 4;
        if pos + len > body_len {
            return Err(CoreError::Corrupt {
                reason: "drop key envelope: truncated wrapped key".into(),
            });
        }
        let ciphertext = bytes[pos..pos + len].to_vec();
        pos += len;
        wrapped.push(crate::key_wrap::WrappedKey {
            ephemeral_public,
            ciphertext,
        });
    }
    if pos != body_len {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: trailing bytes after envelopes".into(),
        });
    }
    Ok((drop_id, DropEnvelopes::X25519 { aead_id, wrapped }))
}

/// Decode a version-2 (hybrid X25519 + ML-KEM-768) per-drop key
/// envelope file.
#[cfg(feature = "key-wrap-pq")]
fn decode_drop_key_envelopes_hybrid(bytes: &[u8]) -> Result<([u8; 32], DropEnvelopes), CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 32 + 4;
    verify_envelope_checksum(bytes, "drop key envelope")?;
    let aead_id = bytes[5];
    let mut drop_id = [0u8; 32];
    drop_id.copy_from_slice(&bytes[6..38]);
    let count = usize::try_from(u32::from_le_bytes(
        bytes[38..42].try_into().expect("4 bytes"),
    ))
    .map_err(|_| CoreError::Corrupt {
        reason: "drop key envelope: recipient count exceeds usize".into(),
    })?;
    let body_len = bytes.len() - 32;
    let mut pos = HEADER;
    let mut wrapped =
        Vec::with_capacity(count.min(body_len.saturating_sub(HEADER) / HYBRID_RECORD_PREFIX_LEN));
    for _ in 0..count {
        if pos + HYBRID_RECORD_PREFIX_LEN > body_len {
            return Err(CoreError::Corrupt {
                reason: "drop key envelope: truncated envelope".into(),
            });
        }
        let ek = &bytes[pos..pos + crate::key_wrap_pq::HYBRID_ENCAPS_KEY_LEN];
        crate::key_wrap_pq::HybridPublicKey::from_bytes(ek).map_err(|e| CoreError::Corrupt {
            reason: format!("drop key envelope: recipient key: {e}"),
        })?;
        pos += crate::key_wrap_pq::HYBRID_ENCAPS_KEY_LEN;
        let kem_ciphertext =
            bytes[pos..pos + crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN].to_vec();
        pos += crate::key_wrap_pq::HYBRID_KEM_CIPHERTEXT_LEN;
        let len = usize::try_from(u32::from_le_bytes(
            bytes[pos..pos + 4].try_into().expect("4 bytes"),
        ))
        .map_err(|_| CoreError::Corrupt {
            reason: "drop key envelope: wrapped key length exceeds usize".into(),
        })?;
        pos += 4;
        if pos + len > body_len {
            return Err(CoreError::Corrupt {
                reason: "drop key envelope: truncated wrapped key".into(),
            });
        }
        let ciphertext = bytes[pos..pos + len].to_vec();
        pos += len;
        wrapped.push(crate::key_wrap_pq::HybridWrappedKey {
            kem_ciphertext,
            ciphertext,
        });
    }
    if pos != body_len {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: trailing bytes after envelopes".into(),
        });
    }
    Ok((drop_id, DropEnvelopes::Hybrid { aead_id, wrapped }))
}

/// Unwrap the first version-1 envelope that authenticates with the raw
/// X25519 `secret`.
#[cfg(feature = "key-wrap")]
fn unwrap_first_x25519_secret(
    secret: &[u8; 32],
    aead_id: u8,
    wrapped: &[crate::key_wrap::WrappedKey],
) -> Result<VaultKey, CoreError> {
    for envelope in wrapped {
        if let Ok(master) = crate::key_wrap::unwrap_key(secret, envelope) {
            if master.len() == 32 {
                let mut master_bytes = [0u8; 32];
                master_bytes.copy_from_slice(&master);
                return VaultKey::from_master(master_bytes, aead_id);
            }
        }
    }
    Err(CoreError::Corrupt {
        reason: "drop key envelope: no envelope matches this identity".into(),
    })
}

/// Unwrap the first version-1 envelope that authenticates with `identity`.
#[cfg(feature = "key-wrap")]
fn unwrap_first_envelope(
    identity: &crate::key_wrap::KeyPair,
    aead_id: u8,
    wrapped: &[crate::key_wrap::WrappedKey],
) -> Result<VaultKey, CoreError> {
    unwrap_first_x25519_secret(&identity.secret_bytes(), aead_id, wrapped)
}

/// Unwrap the first version-2 (hybrid) envelope that authenticates
/// with a hybrid identity.
#[cfg(feature = "key-wrap-pq")]
fn unwrap_first_hybrid_envelope(
    identity: &crate::key_wrap_pq::HybridKeyPair,
    aead_id: u8,
    wrapped: &[crate::key_wrap_pq::HybridWrappedKey],
) -> Result<VaultKey, CoreError> {
    for envelope in wrapped {
        if let Ok(master) = crate::key_wrap_pq::unwrap_key_hybrid(identity, envelope) {
            if master.len() == 32 {
                let mut master_bytes = [0u8; 32];
                master_bytes.copy_from_slice(&master);
                return VaultKey::from_master(master_bytes, aead_id);
            }
        }
    }
    Err(CoreError::Corrupt {
        reason: "drop key envelope: no envelope matches this identity".into(),
    })
}

/// Atomically write `bytes` to `path` (create parent directories,
/// temp file → rename).
#[cfg(feature = "key-wrap")]
fn write_envelope_file(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(key_io)?;
    }
    let mut tmp = path.to_path_buf().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, bytes).map_err(key_io)?;
    std::fs::rename(&tmp, path).map_err(key_io)?;
    Ok(())
}

/// Write the per-drop key envelope for `drop_id` into
/// `<vault_dir>/drop-keys/...`, wrapping the drop's secret to
/// `recipients`. Atomic (temp file → rename). Requires the `key-wrap`
/// feature.
///
/// # Errors
///
/// [`CoreError`] on empty recipients, key-wrap failure, or I/O.
#[cfg(feature = "key-wrap")]
pub fn write_drop_key_envelope(
    vault_dir: &Path,
    drop_id: &[u8; 32],
    key: &VaultKey,
    recipients: &[[u8; 32]],
) -> Result<usize, CoreError> {
    let bytes = encode_drop_key_envelopes(drop_id, key, recipients)?;
    write_envelope_file(&drop_key_path(vault_dir, drop_id), &bytes)?;
    Ok(bytes.len())
}

/// Write the hybrid (version 2) per-drop key envelope for `drop_id`
/// into `<vault_dir>/drop-keys/...`, wrapping the drop's secret to
/// hybrid `recipients`. Atomic (temp file → rename). Requires the
/// `key-wrap-pq` feature.
///
/// # Errors
///
/// [`CoreError`] on empty recipients, hybrid key-wrap failure, or I/O.
#[cfg(feature = "key-wrap-pq")]
pub fn write_drop_key_envelope_hybrid(
    vault_dir: &Path,
    drop_id: &[u8; 32],
    key: &VaultKey,
    recipients: &[crate::key_wrap_pq::HybridPublicKey],
) -> Result<usize, CoreError> {
    let bytes = encode_drop_key_envelopes_hybrid(drop_id, key, recipients)?;
    write_envelope_file(&drop_key_path(vault_dir, drop_id), &bytes)?;
    Ok(bytes.len())
}

/// Load one drop's key envelope and unwrap the drop secret with a
/// classic X25519 `identity`. A version-2 (hybrid) file is rejected
/// with a clean version error ([`CoreError::UnsupportedFeature`]).
/// Requires the `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError`] for a missing/corrupt file, a hybrid (version 2)
/// envelope file, a file whose embedded drop id differs from
/// `drop_id`, or an identity that matches no envelope.
#[cfg(feature = "key-wrap")]
pub fn load_drop_key_with_identity(
    vault_dir: &Path,
    drop_id: &[u8; 32],
    identity: &crate::key_wrap::KeyPair,
) -> Result<VaultKey, CoreError> {
    let bytes = std::fs::read(drop_key_path(vault_dir, drop_id)).map_err(key_io)?;
    let (embedded_drop, envelopes) = decode_drop_key_envelopes(&bytes)?;
    if &embedded_drop != drop_id {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: embedded drop id does not match requested drop".into(),
        });
    }
    match envelopes {
        DropEnvelopes::X25519 { aead_id, wrapped } => {
            unwrap_first_envelope(identity, aead_id, &wrapped)
        }
        #[cfg(feature = "key-wrap-pq")]
        DropEnvelopes::Hybrid { .. } => Err(CoreError::UnsupportedFeature {
            feature: format!(
                "drop key envelope version {ENVELOPE_VERSION_HYBRID} (hybrid X25519 + ML-KEM-768; load with a hybrid identity)"
            ),
        }),
    }
}

/// Load one drop's key envelope and unwrap the drop secret with a
/// hybrid (`MLKEM768-X25519`) `identity`. Accepts both envelope
/// versions (version 1 through the identity's X25519 half). Requires
/// the `key-wrap-pq` feature.
///
/// # Errors
///
/// [`CoreError`] for a missing/corrupt file, an unknown envelope
/// version, a file whose embedded drop id differs from `drop_id`, or
/// an identity that matches no envelope.
#[cfg(feature = "key-wrap-pq")]
pub fn load_drop_key_with_hybrid_identity(
    vault_dir: &Path,
    drop_id: &[u8; 32],
    identity: &crate::key_wrap_pq::HybridKeyPair,
) -> Result<VaultKey, CoreError> {
    let bytes = std::fs::read(drop_key_path(vault_dir, drop_id)).map_err(key_io)?;
    let (embedded_drop, envelopes) = decode_drop_key_envelopes(&bytes)?;
    if &embedded_drop != drop_id {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: embedded drop id does not match requested drop".into(),
        });
    }
    match envelopes {
        DropEnvelopes::X25519 { aead_id, wrapped } => {
            unwrap_first_x25519_secret(&identity.x25519_secret_bytes(), aead_id, &wrapped)
        }
        DropEnvelopes::Hybrid { aead_id, wrapped } => {
            unwrap_first_hybrid_envelope(identity, aead_id, &wrapped)
        }
    }
}

/// Check that an `.lkey` file name matches its embedded drop id.
#[cfg(feature = "key-wrap")]
fn check_drop_key_file_name(path: &Path, drop_id: &[u8; 32]) -> Result<(), CoreError> {
    let expected_stem = drop_id_hex(drop_id);
    if path.file_stem().and_then(|s| s.to_str()) != Some(expected_stem.as_str()) {
        return Err(CoreError::Corrupt {
            reason: format!(
                "drop key envelope {}: file name does not match embedded drop id",
                path.display()
            ),
        });
    }
    Ok(())
}

/// Visit every `.lkey` file under `<vault_dir>/drop-keys/` (sharded
/// directories included). A missing `drop-keys/` directory visits
/// nothing.
#[cfg(feature = "key-wrap")]
fn walk_drop_key_files(
    vault_dir: &Path,
    mut on_file: impl FnMut(&Path, &[u8]) -> Result<(), CoreError>,
) -> Result<(), CoreError> {
    let root = vault_dir.join(DROP_KEYS_DIR);
    if !root.is_dir() {
        return Ok(());
    }
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).map_err(key_io)? {
            let entry = entry.map_err(key_io)?;
            let path = entry.path();
            if entry.file_type().map_err(key_io)?.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("lkey") {
                continue;
            }
            let bytes = std::fs::read(&path).map_err(key_io)?;
            on_file(&path, &bytes)?;
        }
    }
    Ok(())
}

/// Load every per-drop key envelope under `<vault_dir>/drop-keys/` and
/// unwrap each with a classic X25519 `identity`. A missing
/// `drop-keys/` directory yields an empty ring (unsealed / master-key
/// vault). A version-2 (hybrid) file is rejected with a clean version
/// error. Requires the `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError`] for any corrupt envelope file, a hybrid (version 2)
/// file, a filename that does not match the embedded drop id, or an
/// identity that cannot unwrap one of the envelopes.
#[cfg(feature = "key-wrap")]
pub fn load_drop_keyring_with_identity(
    vault_dir: &Path,
    identity: &crate::key_wrap::KeyPair,
) -> Result<DropKeyring, CoreError> {
    let mut ring = DropKeyring::new();
    walk_drop_key_files(vault_dir, |path, bytes| {
        let (drop_id, envelopes) = decode_drop_key_envelopes(bytes)?;
        check_drop_key_file_name(path, &drop_id)?;
        let key = match envelopes {
            DropEnvelopes::X25519 { aead_id, wrapped } => {
                unwrap_first_envelope(identity, aead_id, &wrapped)?
            }
            #[cfg(feature = "key-wrap-pq")]
            DropEnvelopes::Hybrid { .. } => {
                return Err(CoreError::UnsupportedFeature {
                    feature: format!(
                        "drop key envelope version {ENVELOPE_VERSION_HYBRID} (hybrid X25519 + ML-KEM-768; load with a hybrid identity)"
                    ),
                });
            }
        };
        ring.insert(drop_id, key);
        Ok(())
    })?;
    Ok(ring)
}

/// Load every per-drop key envelope under `<vault_dir>/drop-keys/` and
/// unwrap each with a hybrid (`MLKEM768-X25519`) `identity`. Accepts
/// both envelope versions (version 1 through the identity's X25519
/// half). Requires the `key-wrap-pq` feature.
///
/// # Errors
///
/// [`CoreError`] for any corrupt envelope file, an unknown envelope
/// version, a filename that does not match the embedded drop id, or an
/// identity that cannot unwrap one of the envelopes.
#[cfg(feature = "key-wrap-pq")]
pub fn load_drop_keyring_with_hybrid_identity(
    vault_dir: &Path,
    identity: &crate::key_wrap_pq::HybridKeyPair,
) -> Result<DropKeyring, CoreError> {
    let x25519_secret = identity.x25519_secret_bytes();
    let mut ring = DropKeyring::new();
    walk_drop_key_files(vault_dir, |path, bytes| {
        let (drop_id, envelopes) = decode_drop_key_envelopes(bytes)?;
        check_drop_key_file_name(path, &drop_id)?;
        let key = match envelopes {
            DropEnvelopes::X25519 { aead_id, wrapped } => {
                unwrap_first_x25519_secret(&x25519_secret, aead_id, &wrapped)?
            }
            DropEnvelopes::Hybrid { aead_id, wrapped } => {
                unwrap_first_hybrid_envelope(identity, aead_id, &wrapped)?
            }
        };
        ring.insert(drop_id, key);
        Ok(())
    })?;
    Ok(ring)
}

fn key_io(e: std::io::Error) -> CoreError {
    CoreError::Corrupt {
        reason: format!("vault key I/O: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drop_id(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn key() -> VaultKey {
        VaultKey::from_master([0x42; 32], AEAD_XCHACHA20_POLY1305).expect("key")
    }

    #[test]
    fn seal_then_open_round_trips() {
        let k = key();
        let payload = b"compressed drop bytes .........";
        let ct = seal_drop(&k, &drop_id(1), payload).expect("seal");
        assert_ne!(ct.as_slice(), payload.as_slice());
        let pt = open_drop(&k, k.aead_id(), &drop_id(1), &ct).expect("open");
        assert_eq!(pt, payload);
    }

    #[test]
    fn tampered_ciphertext_or_drop_id_fails() {
        let k = key();
        let ct = seal_drop(&k, &drop_id(1), b"payload").expect("seal");
        let mut tampered = ct.clone();
        tampered[0] ^= 0xFF;
        assert!(open_drop(&k, k.aead_id(), &drop_id(1), &tampered).is_err());
        assert!(open_drop(&k, k.aead_id(), &drop_id(2), &ct).is_err());
        let other = VaultKey::from_master([0x24; 32], k.aead_id()).expect("other");
        assert!(open_drop(&other, k.aead_id(), &drop_id(1), &ct).is_err());
    }

    #[test]
    fn sealing_is_deterministic_and_domain_separated() {
        let k = key();
        let a = seal_drop(&k, &drop_id(1), b"same").expect("a");
        let b = seal_drop(&k, &drop_id(1), b"same").expect("b");
        assert_eq!(a, b, "deterministic for immutable content");
        let c = seal_drop(&k, &drop_id(2), b"same").expect("c");
        assert_ne!(a, c, "distinct drop ids get distinct keys/nonces");
    }

    #[test]
    fn unsupported_aead_rejected() {
        assert!(VaultKey::from_master([0; 32], 0x00).is_err());
        assert!(VaultKey::from_master([0; 32], 0x02).is_err());
    }

    #[test]
    fn envelope_file_size_is_constant_in_vault_size() {
        assert_eq!(envelope_file_size(0), 42);
        assert_eq!(envelope_file_size(2), 42 + 2 * 116);
        assert!(envelope_file_size(100) < 1024 * 1024);
    }

    #[cfg(feature = "key-wrap")]
    fn keypair(seed: u8) -> crate::key_wrap::KeyPair {
        crate::key_wrap::KeyPair::from_secret_bytes([seed; 32])
    }

    #[cfg(feature = "key-wrap")]
    fn pubkey_bytes(kp: &crate::key_wrap::KeyPair) -> [u8; 32] {
        kp.public().to_bytes()
    }

    #[cfg(feature = "key-wrap")]
    fn tempdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "limnifs-vkcrypt-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |x| x.subsec_nanos())
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn envelopes_round_trip_only_for_listed_recipients() {
        let dir = tempdir("env");
        let key = VaultKey::from_master([0x77; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = keypair(0x11);
        let bob = keypair(0x22);
        let carol = keypair(0x33);
        let size =
            write_vault_key_envelopes(&dir, &key, &[pubkey_bytes(&alice), pubkey_bytes(&bob)])
                .expect("write envelopes");
        assert_eq!(size, envelope_file_size(2));
        assert_eq!(
            std::fs::metadata(dir.join(VAULT_KEY_FILE))
                .expect("meta")
                .len() as usize,
            size
        );
        let loaded = load_vault_key_with_identity(&dir, &alice).expect("alice unwraps");
        assert_eq!(loaded, key);
        let loaded = load_vault_key_with_identity(&dir, &bob).expect("bob unwraps");
        assert_eq!(loaded, key);
        assert!(
            load_vault_key_with_identity(&dir, &carol).is_err(),
            "unlisted identity must not unwrap"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn rotation_rewraps_envelopes_only() {
        let dir = tempdir("rot");
        let key = VaultKey::from_master([0x55; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = keypair(0x44);
        let bob = keypair(0x56);
        let carol = keypair(0x67);
        let before = write_vault_key_envelopes(&dir, &key, &[pubkey_bytes(&alice)]).expect("w");
        assert!(before < 4096);
        let after =
            rewrap_vault_key_envelopes(&dir, &alice, &[pubkey_bytes(&bob), pubkey_bytes(&carol)])
                .expect("rewrap");
        assert!(after < 4096, "rotation rewraps only the tiny envelope file");
        assert!(load_vault_key_with_identity(&dir, &alice).is_err());
        assert_eq!(load_vault_key_with_identity(&dir, &bob).expect("bob"), key);
        assert_eq!(
            load_vault_key_with_identity(&dir, &carol).expect("carol"),
            key
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn tampered_envelope_file_fails() {
        let dir = tempdir("bad");
        let key = VaultKey::from_master([0x55; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = keypair(0x44);
        write_vault_key_envelopes(&dir, &key, &[pubkey_bytes(&alice)]).expect("w");
        let path = dir.join(VAULT_KEY_FILE);
        let mut bytes = std::fs::read(&path).expect("read");
        bytes[10] ^= 0xFF;
        std::fs::write(&path, &bytes).expect("write");
        assert!(load_vault_key_with_identity(&dir, &alice).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap-pq")]
    fn hybrid_keypair(seed: u8) -> crate::key_wrap_pq::HybridKeyPair {
        crate::key_wrap_pq::HybridKeyPair::from_seed(&[seed; 32]).expect("hybrid keypair")
    }

    #[cfg(feature = "key-wrap-pq")]
    #[test]
    fn hybrid_envelope_sizes_are_constant_in_vault_size() {
        assert_eq!(envelope_file_size_hybrid(0), 42);
        assert_eq!(envelope_file_size_hybrid(2), 42 + 2 * 2388);
        assert_eq!(drop_envelope_file_size_hybrid(1), 74 + 2388);
        assert!(envelope_file_size_hybrid(100) < 1024 * 1024);
    }

    #[cfg(feature = "key-wrap-pq")]
    #[test]
    fn hybrid_envelopes_round_trip_and_classic_reader_gets_version_error() {
        let dir = tempdir("hyb");
        let key = VaultKey::from_master([0x77; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = hybrid_keypair(0x11);
        let bob = hybrid_keypair(0x22);
        let carol = hybrid_keypair(0x33);
        let size =
            write_vault_key_envelopes_hybrid(&dir, &key, &[alice.public_key(), bob.public_key()])
                .expect("write hybrid");
        assert_eq!(size, envelope_file_size_hybrid(2));
        assert_eq!(
            std::fs::metadata(dir.join(VAULT_KEY_FILE))
                .expect("meta")
                .len() as usize,
            size
        );
        assert_eq!(
            vault_key_envelope_version(&dir).expect("version"),
            ENVELOPE_VERSION_HYBRID
        );
        let raw = std::fs::read(dir.join(VAULT_KEY_FILE)).expect("raw");
        assert_eq!(&raw[..5], b"LVKE\x02");
        assert_eq!(
            load_vault_key_with_hybrid_identity(&dir, &alice).expect("alice"),
            key
        );
        assert_eq!(
            load_vault_key_with_hybrid_identity(&dir, &bob).expect("bob"),
            key
        );
        assert!(load_vault_key_with_hybrid_identity(&dir, &carol).is_err());
        // A classic (v1-only) reader rejects the hybrid file cleanly
        // with a version error, never a silent failure.
        let classic = keypair(0x11);
        match load_vault_key_with_identity(&dir, &classic) {
            Err(CoreError::UnsupportedFeature { feature }) => {
                assert!(feature.contains("version 2"), "{feature}");
            }
            other => panic!("expected UnsupportedFeature version 2, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap-pq")]
    #[test]
    fn hybrid_identity_unwraps_v1_envelopes() {
        let dir = tempdir("hyb-v1");
        let key = VaultKey::from_master([0x66; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = hybrid_keypair(0x44);
        write_vault_key_envelopes(&dir, &key, &[alice.x25519_public_key()]).expect("write v1");
        assert_eq!(
            vault_key_envelope_version(&dir).expect("version"),
            ENVELOPE_VERSION_V1
        );
        // New (hybrid) reader unwraps the old version through the
        // identity's X25519 half.
        assert_eq!(
            load_vault_key_with_hybrid_identity(&dir, &alice).expect("hybrid reads v1"),
            key
        );
        // Classic path with the same raw X25519 secret still reads it.
        let classic = crate::key_wrap::KeyPair::from_secret_bytes(alice.x25519_secret_bytes());
        assert_eq!(
            load_vault_key_with_identity(&dir, &classic).expect("classic reads v1"),
            key
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap-pq")]
    #[test]
    fn hybrid_rotation_rewraps_envelopes_only() {
        let dir = tempdir("hyb-rot");
        let key = VaultKey::from_master([0x55; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = hybrid_keypair(0x44);
        let bob = hybrid_keypair(0x56);
        let carol = hybrid_keypair(0x67);
        let before =
            write_vault_key_envelopes_hybrid(&dir, &key, &[alice.public_key()]).expect("w");
        assert!(before < 4096);
        let after = rewrap_vault_key_envelopes_hybrid(
            &dir,
            &alice,
            &[bob.public_key(), carol.public_key()],
        )
        .expect("rewrap");
        assert_eq!(after, envelope_file_size_hybrid(2));
        assert!(after < 8192, "rotation rewraps only the tiny envelope file");
        assert_eq!(
            vault_key_envelope_version(&dir).expect("version"),
            ENVELOPE_VERSION_HYBRID
        );
        assert!(load_vault_key_with_hybrid_identity(&dir, &alice).is_err());
        assert_eq!(
            load_vault_key_with_hybrid_identity(&dir, &bob).expect("bob"),
            key
        );
        assert_eq!(
            load_vault_key_with_hybrid_identity(&dir, &carol).expect("carol"),
            key
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap")]
    #[test]
    fn unknown_envelope_version_rejected() {
        let dir = tempdir("ver3");
        let mut bytes = vec![0u8; 42];
        bytes[..4].copy_from_slice(b"LVKE");
        bytes[4] = 3;
        std::fs::write(dir.join(VAULT_KEY_FILE), &bytes).expect("write");
        assert_eq!(vault_key_envelope_version(&dir).expect("version"), 3);
        let alice = keypair(0x11);
        match load_vault_key_with_identity(&dir, &alice) {
            Err(CoreError::UnsupportedFeature { feature }) => {
                assert!(feature.contains("version 3"), "{feature}");
            }
            other => panic!("expected UnsupportedFeature version 3, got {other:?}"),
        }
        #[cfg(feature = "key-wrap-pq")]
        {
            let alice_h = hybrid_keypair(0x11);
            match load_vault_key_with_hybrid_identity(&dir, &alice_h) {
                Err(CoreError::UnsupportedFeature { feature }) => {
                    assert!(feature.contains("version 3"), "{feature}");
                }
                other => panic!("expected UnsupportedFeature version 3, got {other:?}"),
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap-pq")]
    #[test]
    fn hybrid_drop_key_envelopes_round_trip_and_version_error() {
        let dir = tempdir("hyb-drop");
        let key = VaultKey::from_master([0x88; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = hybrid_keypair(0x21);
        let bob = hybrid_keypair(0x32);
        let drop = drop_id(9);
        let size = write_drop_key_envelope_hybrid(&dir, &drop, &key, &[alice.public_key()])
            .expect("write hybrid drop envelope");
        assert_eq!(size, drop_envelope_file_size_hybrid(1));
        let raw = std::fs::read(drop_key_path(&dir, &drop)).expect("raw");
        assert_eq!(&raw[..5], b"LDKE\x02");
        assert_eq!(
            load_drop_key_with_hybrid_identity(&dir, &drop, &alice).expect("alice"),
            key
        );
        assert!(load_drop_key_with_hybrid_identity(&dir, &drop, &bob).is_err());
        // Classic readers get a clean version error for the hybrid
        // envelope file.
        let classic = keypair(0x21);
        match load_drop_key_with_identity(&dir, &drop, &classic) {
            Err(CoreError::UnsupportedFeature { feature }) => {
                assert!(feature.contains("version 2"), "{feature}");
            }
            other => panic!("expected UnsupportedFeature version 2, got {other:?}"),
        }
        match load_drop_keyring_with_identity(&dir, &classic) {
            Err(CoreError::UnsupportedFeature { feature }) => {
                assert!(feature.contains("version 2"), "{feature}");
            }
            other => panic!("expected UnsupportedFeature version 2, got {other:?}"),
        }
        // The hybrid ring loader reads the hybrid envelopes.
        let ring = load_drop_keyring_with_hybrid_identity(&dir, &alice).expect("ring");
        assert_eq!(ring.len(), 1);
        assert_eq!(ring.key_for(&drop), Some(&key));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "key-wrap-pq")]
    #[test]
    fn hybrid_identity_reads_v1_drop_key_envelopes() {
        let dir = tempdir("hyb-drop-v1");
        let key = VaultKey::from_master([0x99; 32], AEAD_XCHACHA20_POLY1305).expect("key");
        let alice = hybrid_keypair(0x5A);
        let drop_a = drop_id(1);
        let drop_b = drop_id(2);
        write_drop_key_envelope(&dir, &drop_a, &key, &[alice.x25519_public_key()])
            .expect("envelope a");
        write_drop_key_envelope(&dir, &drop_b, &key, &[alice.x25519_public_key()])
            .expect("envelope b");
        let raw = std::fs::read(drop_key_path(&dir, &drop_a)).expect("raw");
        assert_eq!(&raw[..5], b"LDKE\x01");
        assert_eq!(
            load_drop_key_with_hybrid_identity(&dir, &drop_a, &alice).expect("a"),
            key
        );
        let ring = load_drop_keyring_with_hybrid_identity(&dir, &alice).expect("ring");
        assert_eq!(ring.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
