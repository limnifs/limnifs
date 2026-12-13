//! Keyless Sigstore-model bundle signing & offline verification (#268).
//!
//! Pairs ephemeral Ed25519 leaf keys with:
//! 1. A CA-signed identity certificate (`KeylessCertificate`, Fulcio
//!    model) binding `(subject_identity, oidc_issuer, leaf_public_key,
//!    validity_window)`.
//! 2. An optional transparency-log inclusion proof
//!    (`RekorInclusionProof`, Rekor / RFC 6962 Merkle model) proving the
//!    signature was logged at `integrated_time ∈ [not_before, not_after]`
//!    against a signed log checkpoint.
//!
//! Verification is **100% offline / air-gapped**: the bundle carries
//! the certificate and optional inclusion proof; the verifier supplies
//! only the pinned trust root (`TrustRoot`) and expected OIDC
//! `(identity, issuer)` policy. Zero network calls, zero extra crypto
//! crates (pure Rust over `ed25519-dalek` + `blake3`).

#![cfg(feature = "signing")]

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::signing::SignError;

/// Wire magic for a `.limbundle` Sigstore keyless bundle.
pub const BUNDLE_MAGIC: &[u8; 4] = b"LMSB";
/// Current bundle wire version.
pub const BUNDLE_VERSION: u8 = 1;

const CERT_DOMAIN: &[u8] = b"limnifs/sigstore/cert/v1";
const CHECKPOINT_DOMAIN: &[u8] = b"limnifs/sigstore/rekor-checkpoint/v1";
const ENTRY_DOMAIN: &[u8] = b"limnifs/sigstore/rekor-entry/v1";

/// Short-lived CA-signed identity certificate (Fulcio model).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeylessCertificate {
    /// Subject identity (e.g., email or GitHub Actions workflow URI).
    pub subject_identity: String,
    /// OIDC token issuer URL (e.g., `https://token.actions.githubusercontent.com`).
    pub oidc_issuer: String,
    /// Ephemeral Ed25519 leaf public key authorized to sign the image.
    pub leaf_public_key: [u8; 32],
    /// Validity start (Unix seconds, inclusive).
    pub not_before: u64,
    /// Validity end (Unix seconds, inclusive).
    pub not_after: u64,
    /// CA Ed25519 signature over the canonical certificate payload.
    pub ca_signature: [u8; 64],
}

impl KeylessCertificate {
    /// Canonical byte payload signed by the CA.
    #[must_use]
    pub fn canonical_tbs(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            CERT_DOMAIN.len() + 64 + self.subject_identity.len() + self.oidc_issuer.len(),
        );
        out.extend_from_slice(CERT_DOMAIN);
        write_len_bytes(&mut out, self.subject_identity.as_bytes());
        write_len_bytes(&mut out, self.oidc_issuer.as_bytes());
        out.extend_from_slice(&self.leaf_public_key);
        out.extend_from_slice(&self.not_before.to_le_bytes());
        out.extend_from_slice(&self.not_after.to_le_bytes());
        out
    }

    /// Issue and sign a certificate with a CA Ed25519 private key.
    #[must_use]
    pub fn issue(
        ca_secret: &[u8; 32],
        subject_identity: impl Into<String>,
        oidc_issuer: impl Into<String>,
        leaf_public_key: [u8; 32],
        not_before: u64,
        not_after: u64,
    ) -> Self {
        let mut cert = Self {
            subject_identity: subject_identity.into(),
            oidc_issuer: oidc_issuer.into(),
            leaf_public_key,
            not_before,
            not_after,
            ca_signature: [0u8; 64],
        };
        let sk = SigningKey::from_bytes(ca_secret);
        let sig = sk.sign(&cert.canonical_tbs());
        cert.ca_signature = sig.to_bytes();
        cert
    }

    /// Verify the CA signature against `ca_public_key`.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] if the key or signature is invalid.
    pub fn verify_ca(&self, ca_public_key: &[u8; 32]) -> Result<(), SignError> {
        if self.not_after < self.not_before {
            return Err(SignError::Crypto(
                "certificate validity window is inverted".into(),
            ));
        }
        let vk = VerifyingKey::from_bytes(ca_public_key)
            .map_err(|e| SignError::Crypto(format!("invalid CA public key: {e}")))?;
        let sig = Signature::from_bytes(&self.ca_signature);
        vk.verify(&self.canonical_tbs(), &sig)
            .map_err(|e| SignError::Crypto(format!("CA certificate signature invalid: {e}")))
    }
}

/// Transparency-log inclusion proof (Rekor / RFC 6962 Merkle tree).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RekorInclusionProof {
    /// 0-based leaf index in the transparency log.
    pub log_index: u64,
    /// Tree size at the signed checkpoint (`log_index < tree_size`).
    pub tree_size: u64,
    /// Timestamp (Unix seconds) when the log integrated this entry.
    pub integrated_time: u64,
    /// Merkle root of the log at `tree_size`.
    pub root_hash: [u8; 32],
    /// Audit sibling hashes from leaf toward root.
    pub audit_path: Vec<[u8; 32]>,
    /// Log operator Ed25519 signature over `(tree_size, root_hash, integrated_time)`.
    pub checkpoint_signature: [u8; 64],
}

impl RekorInclusionProof {
    /// Canonical checkpoint bytes signed by the transparency log key.
    #[must_use]
    pub fn canonical_checkpoint(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + 8 + 32 + 8);
        out.extend_from_slice(CHECKPOINT_DOMAIN);
        out.extend_from_slice(&self.tree_size.to_le_bytes());
        out.extend_from_slice(&self.root_hash);
        out.extend_from_slice(&self.integrated_time.to_le_bytes());
        out
    }

    /// Build a valid inclusion proof for `leaf_index` in a transparency
    /// log whose leaves are `entries` (each already a 32-byte entry
    /// digest) and sign the resulting checkpoint with `rekor_secret`.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] if `leaf_index >= entries.len()`.
    pub fn prove_and_sign(
        entries: &[[u8; 32]],
        leaf_index: usize,
        integrated_time: u64,
        rekor_secret: &[u8; 32],
    ) -> Result<Self, SignError> {
        if leaf_index >= entries.len() {
            return Err(SignError::Crypto("leaf_index out of bounds".into()));
        }
        let mut level: Vec<[u8; 32]> = entries.iter().map(merkle_leaf).collect();
        let mut idx = leaf_index;
        let mut audit_path = Vec::new();
        while level.len() > 1 {
            let sibling = if idx % 2 == 0 {
                if idx + 1 < level.len() {
                    Some(level[idx + 1])
                } else {
                    None
                }
            } else {
                Some(level[idx - 1])
            };
            if let Some(sib) = sibling {
                audit_path.push(sib);
            }
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                if i + 1 < level.len() {
                    next.push(merkle_node(&level[i], &level[i + 1]));
                } else {
                    next.push(level[i]);
                }
                i += 2;
            }
            level = next;
            idx /= 2;
        }
        let root_hash = level[0];
        let mut proof = Self {
            log_index: leaf_index as u64,
            tree_size: entries.len() as u64,
            integrated_time,
            root_hash,
            audit_path,
            checkpoint_signature: [0u8; 64],
        };
        let sk = SigningKey::from_bytes(rekor_secret);
        proof.checkpoint_signature = sk.sign(&proof.canonical_checkpoint()).to_bytes();
        Ok(proof)
    }

    /// Verify the Merkle inclusion proof for `entry_digest` and check
    /// the log checkpoint signature against `rekor_public_key`.
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] on bad index, mismatched root, or
    /// invalid checkpoint signature.
    pub fn verify(
        &self,
        entry_digest: &[u8; 32],
        rekor_public_key: &[u8; 32],
    ) -> Result<(), SignError> {
        if self.tree_size == 0 || self.log_index >= self.tree_size {
            return Err(SignError::Crypto(
                "rekor proof: log_index >= tree_size".into(),
            ));
        }
        // Verify checkpoint signature first.
        let vk = VerifyingKey::from_bytes(rekor_public_key)
            .map_err(|e| SignError::Crypto(format!("invalid Rekor public key: {e}")))?;
        let sig = Signature::from_bytes(&self.checkpoint_signature);
        vk.verify(&self.canonical_checkpoint(), &sig)
            .map_err(|e| SignError::Crypto(format!("Rekor checkpoint signature invalid: {e}")))?;

        // Recompute root by folding audit_path along the binary path of log_index.
        let mut cur = merkle_leaf(entry_digest);
        let mut idx = self.log_index;
        let mut last = self.tree_size - 1;
        let mut path_iter = self.audit_path.iter();
        while last > 0 {
            if idx % 2 == 1 {
                let sib = path_iter.next().ok_or_else(|| {
                    SignError::Crypto("rekor proof: audit path truncated (left sibling)".into())
                })?;
                cur = merkle_node(sib, &cur);
            } else if idx < last {
                let sib = path_iter.next().ok_or_else(|| {
                    SignError::Crypto("rekor proof: audit path truncated (right sibling)".into())
                })?;
                cur = merkle_node(&cur, sib);
            }
            idx /= 2;
            last /= 2;
        }
        if path_iter.next().is_some() {
            return Err(SignError::Crypto(
                "rekor proof: extra unused hashes in audit path".into(),
            ));
        }
        if cur != self.root_hash {
            return Err(SignError::Crypto(
                "rekor proof: computed Merkle root does not match signed checkpoint".into(),
            ));
        }
        Ok(())
    }
}

fn merkle_leaf(digest: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x00]);
    h.update(digest);
    *h.finalize().as_bytes()
}

fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Complete offline-verifiable Sigstore keyless bundle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigstoreBundle {
    pub manifest_root: [u8; 32],
    pub signature: [u8; 64],
    pub certificate: KeylessCertificate,
    pub rekor: Option<RekorInclusionProof>,
}

impl SigstoreBundle {
    /// Entry digest committed to the transparency log:
    /// `BLAKE3(ENTRY_DOMAIN || manifest_root || signature || cert_tbs || cert_sig)`.
    #[must_use]
    pub fn rekor_entry_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(ENTRY_DOMAIN);
        h.update(&self.manifest_root);
        h.update(&self.signature);
        h.update(&self.certificate.canonical_tbs());
        h.update(&self.certificate.ca_signature);
        *h.finalize().as_bytes()
    }

    /// Sign `manifest_root` with an ephemeral leaf key paired with
    /// `certificate` (and optional `rekor` inclusion proof).
    #[must_use]
    pub fn sign_keyless(
        manifest_root: [u8; 32],
        leaf_secret: &[u8; 32],
        certificate: KeylessCertificate,
        rekor: Option<RekorInclusionProof>,
    ) -> Self {
        let sk = SigningKey::from_bytes(leaf_secret);
        let signature = sk.sign(&manifest_root).to_bytes();
        Self {
            manifest_root,
            signature,
            certificate,
            rekor,
        }
    }

    /// Deterministic binary serialization (`LMSB` v1).
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(BUNDLE_MAGIC);
        out.push(BUNDLE_VERSION);
        out.extend_from_slice(&self.manifest_root);
        out.extend_from_slice(&self.signature);
        write_len_bytes(&mut out, self.certificate.subject_identity.as_bytes());
        write_len_bytes(&mut out, self.certificate.oidc_issuer.as_bytes());
        out.extend_from_slice(&self.certificate.leaf_public_key);
        out.extend_from_slice(&self.certificate.not_before.to_le_bytes());
        out.extend_from_slice(&self.certificate.not_after.to_le_bytes());
        out.extend_from_slice(&self.certificate.ca_signature);
        match &self.rekor {
            None => out.push(0),
            Some(r) => {
                out.push(1);
                out.extend_from_slice(&r.log_index.to_le_bytes());
                out.extend_from_slice(&r.tree_size.to_le_bytes());
                out.extend_from_slice(&r.integrated_time.to_le_bytes());
                out.extend_from_slice(&r.root_hash);
                out.extend_from_slice(
                    &u32::try_from(r.audit_path.len())
                        .expect("audit path fits u32")
                        .to_le_bytes(),
                );
                for h in &r.audit_path {
                    out.extend_from_slice(h);
                }
                out.extend_from_slice(&r.checkpoint_signature);
            }
        }
        out
    }

    /// Deserialize a bundle produced by [`Self::serialize`].
    ///
    /// # Errors
    ///
    /// Returns [`SignError::Crypto`] on bad magic, unknown version, or
    /// truncated bytes.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, SignError> {
        let mut pos = 0usize;
        let magic = take(bytes, &mut pos, 4)?;
        if magic != BUNDLE_MAGIC {
            return Err(SignError::Crypto("sigstore bundle: bad magic".into()));
        }
        let ver = take(bytes, &mut pos, 1)?[0];
        if ver != BUNDLE_VERSION {
            return Err(SignError::Crypto(format!(
                "sigstore bundle: unsupported version {ver}"
            )));
        }
        let manifest_root = take_32(bytes, &mut pos)?;
        let signature = take_64(bytes, &mut pos)?;
        let subject_identity = take_string(bytes, &mut pos)?;
        let oidc_issuer = take_string(bytes, &mut pos)?;
        let leaf_public_key = take_32(bytes, &mut pos)?;
        let not_before = take_u64(bytes, &mut pos)?;
        let not_after = take_u64(bytes, &mut pos)?;
        let ca_signature = take_64(bytes, &mut pos)?;
        let certificate = KeylessCertificate {
            subject_identity,
            oidc_issuer,
            leaf_public_key,
            not_before,
            not_after,
            ca_signature,
        };
        let has_rekor = take(bytes, &mut pos, 1)?[0];
        let rekor = match has_rekor {
            0 => None,
            1 => {
                let log_index = take_u64(bytes, &mut pos)?;
                let tree_size = take_u64(bytes, &mut pos)?;
                let integrated_time = take_u64(bytes, &mut pos)?;
                let root_hash = take_32(bytes, &mut pos)?;
                let path_len = take_u32(bytes, &mut pos)? as usize;
                if path_len > 64 {
                    return Err(SignError::Crypto(
                        "sigstore bundle: audit path exceeds depth ceiling 64".into(),
                    ));
                }
                let mut audit_path = Vec::with_capacity(path_len);
                for _ in 0..path_len {
                    audit_path.push(take_32(bytes, &mut pos)?);
                }
                let checkpoint_signature = take_64(bytes, &mut pos)?;
                Some(RekorInclusionProof {
                    log_index,
                    tree_size,
                    integrated_time,
                    root_hash,
                    audit_path,
                    checkpoint_signature,
                })
            }
            other => {
                return Err(SignError::Crypto(format!(
                    "sigstore bundle: invalid rekor marker {other}"
                )));
            }
        };
        if pos != bytes.len() {
            return Err(SignError::Crypto(
                "sigstore bundle: trailing bytes after end".into(),
            ));
        }
        Ok(Self {
            manifest_root,
            signature,
            certificate,
            rekor,
        })
    }
}

/// Pinned offline trust anchor for keyless bundle verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TrustRoot {
    /// Trusted Fulcio-style CA Ed25519 public key.
    pub fulcio_root_key: [u8; 32],
    /// Optional trusted Rekor transparency-log Ed25519 public key.
    pub rekor_log_key: Option<[u8; 32]>,
}

/// Identity policy enforced by [`verify_bundle`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationPolicy {
    pub expected_identity: String,
    pub expected_issuer: String,
    /// When true, verification fails if no valid Rekor inclusion proof
    /// (with `integrated_time` inside the certificate's validity
    /// window) is present.
    pub require_rekor: bool,
}

/// Summary returned on successful keyless verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedKeyless {
    pub identity: String,
    pub issuer: String,
    pub rekor_verified: bool,
    pub integrated_time: Option<u64>,
}

/// Verify a [`SigstoreBundle`] completely offline against
/// `expected_root`, `trust`, and `policy`.
///
/// # Errors
///
/// Returns [`SignError::Crypto`] if the root, CA signature, identity,
/// issuer, leaf signature, validity window, or Rekor inclusion proof
/// fails verification.
pub fn verify_bundle(
    bundle: &SigstoreBundle,
    expected_root: &[u8; 32],
    trust: &TrustRoot,
    policy: &VerificationPolicy,
) -> Result<VerifiedKeyless, SignError> {
    if &bundle.manifest_root != expected_root {
        return Err(SignError::Crypto(
            "sigstore verify: bundle manifest_root does not match image".into(),
        ));
    }
    bundle.certificate.verify_ca(&trust.fulcio_root_key)?;
    if bundle.certificate.subject_identity != policy.expected_identity {
        return Err(SignError::Crypto(format!(
            "sigstore verify: identity mismatch (got {:?}, expected {:?})",
            bundle.certificate.subject_identity, policy.expected_identity
        )));
    }
    if bundle.certificate.oidc_issuer != policy.expected_issuer {
        return Err(SignError::Crypto(format!(
            "sigstore verify: issuer mismatch (got {:?}, expected {:?})",
            bundle.certificate.oidc_issuer, policy.expected_issuer
        )));
    }
    let leaf_vk = VerifyingKey::from_bytes(&bundle.certificate.leaf_public_key)
        .map_err(|e| SignError::Crypto(format!("invalid leaf public key: {e}")))?;
    let sig = Signature::from_bytes(&bundle.signature);
    leaf_vk
        .verify(&bundle.manifest_root, &sig)
        .map_err(|e| SignError::Crypto(format!("leaf signature over ManifestRoot invalid: {e}")))?;

    let (rekor_verified, integrated_time) = match (&bundle.rekor, &trust.rekor_log_key) {
        (Some(proof), Some(rekor_key)) => {
            if proof.integrated_time < bundle.certificate.not_before
                || proof.integrated_time > bundle.certificate.not_after
            {
                return Err(SignError::Crypto(format!(
                    "sigstore verify: Rekor integrated_time {} outside cert window [{}..={}]",
                    proof.integrated_time,
                    bundle.certificate.not_before,
                    bundle.certificate.not_after
                )));
            }
            proof.verify(&bundle.rekor_entry_digest(), rekor_key)?;
            (true, Some(proof.integrated_time))
        }
        (None, _) if policy.require_rekor => {
            return Err(SignError::Crypto(
                "sigstore verify: policy requires Rekor inclusion proof, bundle has none".into(),
            ));
        }
        (Some(_), None) if policy.require_rekor => {
            return Err(SignError::Crypto(
                "sigstore verify: policy requires Rekor verification, no Rekor trust key supplied"
                    .into(),
            ));
        }
        _ => (false, None),
    };

    Ok(VerifiedKeyless {
        identity: bundle.certificate.subject_identity.clone(),
        issuer: bundle.certificate.oidc_issuer.clone(),
        rekor_verified,
        integrated_time,
    })
}

fn write_len_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(
        &u32::try_from(data.len())
            .expect("field length fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(data);
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], SignError> {
    let end = pos
        .checked_add(n)
        .ok_or_else(|| SignError::Crypto("sigstore bundle: offset overflow".into()))?;
    let slice = bytes
        .get(*pos..end)
        .ok_or_else(|| SignError::Crypto("sigstore bundle: truncated".into()))?;
    *pos = end;
    Ok(slice)
}

fn take_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, SignError> {
    Ok(u32::from_le_bytes(
        take(bytes, pos, 4)?.try_into().expect("4"),
    ))
}

fn take_u64(bytes: &[u8], pos: &mut usize) -> Result<u64, SignError> {
    Ok(u64::from_le_bytes(
        take(bytes, pos, 8)?.try_into().expect("8"),
    ))
}

fn take_32(bytes: &[u8], pos: &mut usize) -> Result<[u8; 32], SignError> {
    let mut out = [0u8; 32];
    out.copy_from_slice(take(bytes, pos, 32)?);
    Ok(out)
}

fn take_64(bytes: &[u8], pos: &mut usize) -> Result<[u8; 64], SignError> {
    let mut out = [0u8; 64];
    out.copy_from_slice(take(bytes, pos, 64)?);
    Ok(out)
}

fn take_string(bytes: &[u8], pos: &mut usize) -> Result<String, SignError> {
    let len = take_u32(bytes, pos)? as usize;
    if len > 4096 {
        return Err(SignError::Crypto(
            "sigstore bundle: string exceeds 4 KiB ceiling".into(),
        ));
    }
    let raw = take(bytes, pos, len)?;
    String::from_utf8(raw.to_vec())
        .map_err(|_| SignError::Crypto("sigstore bundle: non-UTF-8 string".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> ([u8; 32], [u8; 32]) {
        let secret = [seed; 32];
        let pubkey = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
        (secret, pubkey)
    }

    #[test]
    fn keyless_bundle_with_rekor_inclusion_verifies_offline_and_catches_tampering() {
        let (ca_sk, ca_pk) = key(0x11);
        let (rekor_sk, rekor_pk) = key(0x22);
        let (leaf_sk, leaf_pk) = key(0x33);
        let root = [0xAA; 32];

        let cert = KeylessCertificate::issue(
            &ca_sk,
            "https://github.com/limnifs/limnifs/.github/workflows/release.yml@refs/tags/v0.3.64",
            "https://token.actions.githubusercontent.com",
            leaf_pk,
            1_700_000_000,
            1_700_000_600,
        );
        let mut bundle = SigstoreBundle::sign_keyless(root, &leaf_sk, cert, None);

        // Log 7 entries in a transparency tree; prove entry #4 (our bundle).
        let mut entries = [[0x55u8; 32]; 7];
        entries[4] = bundle.rekor_entry_digest();
        let proof = RekorInclusionProof::prove_and_sign(&entries, 4, 1_700_000_120, &rekor_sk)
            .expect("proof");
        bundle.rekor = Some(proof);

        // Wire round-trip.
        let wire = bundle.serialize();
        let decoded = SigstoreBundle::deserialize(&wire).expect("deserialize");
        assert_eq!(decoded, bundle);

        let trust = TrustRoot {
            fulcio_root_key: ca_pk,
            rekor_log_key: Some(rekor_pk),
        };
        let policy = VerificationPolicy {
            expected_identity:
                "https://github.com/limnifs/limnifs/.github/workflows/release.yml@refs/tags/v0.3.64"
                    .into(),
            expected_issuer: "https://token.actions.githubusercontent.com".into(),
            require_rekor: true,
        };

        let verified = verify_bundle(&decoded, &root, &trust, &policy).expect("verify ok");
        assert!(verified.rekor_verified);
        assert_eq!(verified.integrated_time, Some(1_700_000_120));

        // 1. Wrong manifest root -> rejected.
        assert!(verify_bundle(&decoded, &[0xBB; 32], &trust, &policy).is_err());

        // 2. Wrong expected identity -> rejected.
        let mut bad_policy = policy.clone();
        bad_policy.expected_identity = "attacker@evil.example".into();
        assert!(verify_bundle(&decoded, &root, &trust, &bad_policy).is_err());

        // 3. Untrusted CA root -> rejected.
        let (_, wrong_ca_pk) = key(0x99);
        let bad_trust = TrustRoot {
            fulcio_root_key: wrong_ca_pk,
            rekor_log_key: Some(rekor_pk),
        };
        assert!(verify_bundle(&decoded, &root, &bad_trust, &policy).is_err());

        // 4. Tampered Rekor audit path -> rejected.
        let mut bad_rekor = decoded.clone();
        bad_rekor.rekor.as_mut().unwrap().audit_path[0][0] ^= 0xFF;
        assert!(verify_bundle(&bad_rekor, &root, &trust, &policy).is_err());

        // 5. Rekor timestamp outside short-lived cert window -> rejected.
        let expired_proof =
            RekorInclusionProof::prove_and_sign(&entries, 4, 1_700_009_999, &rekor_sk)
                .expect("exp");
        let mut expired = decoded.clone();
        expired.rekor = Some(expired_proof);
        assert!(verify_bundle(&expired, &root, &trust, &policy).is_err());

        // 6. Air-gapped cert-only verification (require_rekor = false) works without Rekor.
        let mut cert_only = decoded;
        cert_only.rekor = None;
        let mut offline_policy = policy;
        offline_policy.require_rekor = false;
        let v = verify_bundle(&cert_only, &root, &trust, &offline_policy).expect("offline ok");
        assert!(!v.rekor_verified);
    }
}
