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
const ENVELOPE_VERSION: u8 = 1;

/// Magic for one drop's key-envelope file (`LDKE`).
const DROP_ENVELOPE_MAGIC: &[u8; 4] = b"LDKE";
const DROP_ENVELOPE_VERSION: u8 = 1;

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

/// Serialize the key envelope file for `recipients` (raw X25519 public
/// keys). Requires the `key-wrap` feature.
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

/// Parse and validate the envelope file bytes. Requires the
/// `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] for bad magic/version/checksum or truncation.
#[cfg(feature = "key-wrap")]
fn decode_envelopes(
    bytes: &[u8],
) -> Result<(u8, Vec<[u8; 32]>, Vec<crate::key_wrap::WrappedKey>), CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 4;
    if bytes.len() < HEADER + 32 || &bytes[..4] != ENVELOPE_MAGIC {
        return Err(CoreError::Corrupt {
            reason: "vault.key: bad magic or truncated header".into(),
        });
    }
    if bytes[4] != ENVELOPE_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("vault.key envelope version {}", bytes[4]),
        });
    }
    let body_len = bytes.len() - 32;
    let expected = &bytes[body_len..];
    let actual = blake3::hash(&bytes[..body_len]);
    if actual.as_bytes() != expected {
        return Err(CoreError::Corrupt {
            reason: "vault.key: checksum mismatch".into(),
        });
    }
    let aead_id = bytes[5];
    let count = usize::try_from(u32::from_le_bytes(
        bytes[6..10].try_into().expect("4 bytes"),
    ))
    .map_err(|_| CoreError::Corrupt {
        reason: "vault.key: recipient count exceeds usize".into(),
    })?;
    let mut pos = HEADER;
    let mut recipients = Vec::with_capacity(count);
    let mut wrapped = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 32 + 32 + 4 > body_len {
            return Err(CoreError::Corrupt {
                reason: "vault.key: truncated envelope".into(),
            });
        }
        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&bytes[pos..pos + 32]);
        pos += 32;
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
        recipients.push(recipient);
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
    Ok((aead_id, recipients, wrapped))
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

/// Load `<dir>/vault.key` and unwrap the master key with `identity`.
/// The first envelope that authenticates wins; an identity holding no
/// envelope fails with [`CoreError::Corrupt`]. Requires the `key-wrap`
/// feature.
///
/// # Errors
///
/// [`CoreError`] for a missing/corrupt file or an identity that matches
/// no envelope.
#[cfg(feature = "key-wrap")]
pub fn load_vault_key_with_identity(
    dir: &Path,
    identity: &crate::key_wrap::KeyPair,
) -> Result<VaultKey, CoreError> {
    let bytes = std::fs::read(dir.join(VAULT_KEY_FILE)).map_err(key_io)?;
    let (aead_id, _recipients, wrapped) = decode_envelopes(&bytes)?;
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

/// Serialized size of one per-drop key envelope file for `recipients`
/// recipients: `magic(4) + version(1) + aead_id(1) + drop_id(32) +
/// count(4) + checksum(32) + recipients * (pubkey 32 + ephemeral 32 +
/// len 4 + wrapped 48)`.
#[must_use]
pub const fn drop_envelope_file_size(recipients: usize) -> usize {
    74 + recipients * (32 + 32 + 4 + 48)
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

/// Parse a per-drop key envelope file, returning `(drop_id, aead_id,
/// wrapped envelopes)`. Requires the `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError::Corrupt`] for bad magic/version/checksum or
/// truncation; [`CoreError::UnsupportedFeature`] for unknown versions.
#[cfg(feature = "key-wrap")]
fn decode_drop_key_envelopes(
    bytes: &[u8],
) -> Result<([u8; 32], u8, Vec<crate::key_wrap::WrappedKey>), CoreError> {
    const HEADER: usize = 4 + 1 + 1 + 32 + 4;
    if bytes.len() < HEADER + 32 || &bytes[..4] != DROP_ENVELOPE_MAGIC {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: bad magic or truncated header".into(),
        });
    }
    if bytes[4] != DROP_ENVELOPE_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("drop key envelope version {}", bytes[4]),
        });
    }
    let body_len = bytes.len() - 32;
    let expected = &bytes[body_len..];
    let actual = blake3::hash(&bytes[..body_len]);
    if actual.as_bytes() != expected {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: checksum mismatch".into(),
        });
    }
    let aead_id = bytes[5];
    let mut drop_id = [0u8; 32];
    drop_id.copy_from_slice(&bytes[6..38]);
    let count = usize::try_from(u32::from_le_bytes(
        bytes[38..42].try_into().expect("4 bytes"),
    ))
    .map_err(|_| CoreError::Corrupt {
        reason: "drop key envelope: recipient count exceeds usize".into(),
    })?;
    let mut pos = HEADER;
    let mut wrapped = Vec::with_capacity(count);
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
    Ok((drop_id, aead_id, wrapped))
}

/// Unwrap the first envelope that authenticates with `identity`.
#[cfg(feature = "key-wrap")]
fn unwrap_first_envelope(
    identity: &crate::key_wrap::KeyPair,
    aead_id: u8,
    wrapped: &[crate::key_wrap::WrappedKey],
) -> Result<VaultKey, CoreError> {
    let secret = identity.secret_bytes();
    for envelope in wrapped {
        if let Ok(master) = crate::key_wrap::unwrap_key(&secret, envelope) {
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
    let path = drop_key_path(vault_dir, drop_id);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(key_io)?;
    }
    let mut tmp = path.clone().into_os_string();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, &bytes).map_err(key_io)?;
    std::fs::rename(&tmp, &path).map_err(key_io)?;
    Ok(bytes.len())
}

/// Load one drop's key envelope and unwrap the drop secret with
/// `identity`. Requires the `key-wrap` feature.
///
/// # Errors
///
/// [`CoreError`] for a missing/corrupt file, a file whose embedded drop
/// id differs from `drop_id`, or an identity that matches no envelope.
#[cfg(feature = "key-wrap")]
pub fn load_drop_key_with_identity(
    vault_dir: &Path,
    drop_id: &[u8; 32],
    identity: &crate::key_wrap::KeyPair,
) -> Result<VaultKey, CoreError> {
    let bytes = std::fs::read(drop_key_path(vault_dir, drop_id)).map_err(key_io)?;
    let (embedded_drop, aead_id, wrapped) = decode_drop_key_envelopes(&bytes)?;
    if &embedded_drop != drop_id {
        return Err(CoreError::Corrupt {
            reason: "drop key envelope: embedded drop id does not match requested drop".into(),
        });
    }
    unwrap_first_envelope(identity, aead_id, &wrapped)
}

/// Load every per-drop key envelope under `<vault_dir>/drop-keys/` and
/// unwrap each with `identity`. A missing `drop-keys/` directory yields
/// an empty ring (unsealed / master-key vault). Requires the `key-wrap`
/// feature.
///
/// # Errors
///
/// [`CoreError`] for any corrupt envelope file, a filename that does
/// not match the embedded drop id, or an identity that cannot unwrap
/// one of the envelopes.
#[cfg(feature = "key-wrap")]
pub fn load_drop_keyring_with_identity(
    vault_dir: &Path,
    identity: &crate::key_wrap::KeyPair,
) -> Result<DropKeyring, CoreError> {
    let root = vault_dir.join(DROP_KEYS_DIR);
    let mut ring = DropKeyring::new();
    if !root.is_dir() {
        return Ok(ring);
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
            let (drop_id, aead_id, wrapped) = decode_drop_key_envelopes(&bytes)?;
            let expected_stem = drop_id_hex(&drop_id);
            if path.file_stem().and_then(|s| s.to_str()) != Some(expected_stem.as_str()) {
                return Err(CoreError::Corrupt {
                    reason: format!(
                        "drop key envelope {}: file name does not match embedded drop id",
                        path.display()
                    ),
                });
            }
            let key = unwrap_first_envelope(identity, aead_id, &wrapped)?;
            ring.insert(drop_id, key);
        }
    }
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
}
