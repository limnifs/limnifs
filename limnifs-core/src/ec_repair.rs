//! Slab erasure-coding repair — reconstruct missing shards from
//! surviving ones and re-emit them to the caller.
//!
//! ## Design
//!
//! Thin orchestration layer over [`crate::reed_solomon`]. The heavy
//! lifting (matrix inversion, Lagrange interpolation in GF(2^8))
//! lives in `reed_solomon.rs`. This module wires Reed-Solomon to the
//! slab domain: a slab is a `(k+m)`-shard erasure-coded blob; some
//! shards are missing (erased); repair reconstructs them.
//!
//! ## Algorithm
//!
//! 1. Caller supplies the surviving shards (with their indices) and
//!    the slab's `(k, m)` parameters.
//! 2. [`repair_shards`] runs Reed-Solomon decode to recover the `k`
//!    original data shards.
//! 3. Re-encodes parity via [`crate::reed_solomon::encode`].
//! 4. Returns the full `(k+m)`-shard set: originals + reconstructed.
//!
//! ## Repair is offline
//!
//! Repair is a background/CLI operation, never on the hot read path.
//! Reads fail over to surviving shards transparently; repair only
//! runs when the operator decides redundancy is too low.
//!
//! ## Identity preservation
//!
//! Repair reconstructs byte-exact original shards, so `DropId`s stay
//! stable across repair cycles. The acceptance criterion "image
//! remains fully readable with m shards absent" follows directly.
//!
//! See task `07-ec-repair.md`.

use crate::reed_solomon::{self, RsError};

/// A slab with some shards possibly missing.
#[derive(Clone, Debug)]
pub struct DegradedSlab<'a> {
    /// Slab data shards (length k). `None` = erasure.
    pub data_shards: Vec<Option<&'a [u8]>>,
    /// Slab parity shards (length m). `None` = erasure.
    pub parity_shards: Vec<Option<&'a [u8]>>,
    /// Original k parameter.
    pub k: usize,
    /// Original m parameter.
    pub m: usize,
}

/// Result of a repair operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairResult {
    /// All reconstructed data shards (length k, in original order).
    pub data_shards: Vec<Vec<u8>>,
    /// All reconstructed parity shards (length m, in original order).
    pub parity_shards: Vec<Vec<u8>>,
    /// Indices of shards that were missing and got reconstructed
    /// (mix of data and parity).
    pub reconstructed: Vec<usize>,
}

/// Errors from [`repair_shards`].
#[derive(Debug)]
pub enum RepairError {
    /// Wraps a Reed-Solomon error.
    Rs(RsError),
    /// `data_shards.len() != k` or `parity_shards.len() != m`.
    WrongArity { expected: usize, actual: usize },
    /// Surviving shards disagree on length.
    InconsistentShardLen,
}

impl std::fmt::Display for RepairError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rs(e) => write!(f, "repair: Reed-Solomon failure: {e}"),
            Self::WrongArity { expected, actual } => {
                write!(f, "repair: expected {expected} shards, got {actual}")
            }
            Self::InconsistentShardLen => write!(f, "repair: surviving shards disagree on length"),
        }
    }
}

impl std::error::Error for RepairError {}

impl From<RsError> for RepairError {
    fn from(e: RsError) -> Self {
        Self::Rs(e)
    }
}

/// Repair a degraded slab: reconstruct missing shards.
///
/// Accepts the surviving data and parity shards. Returns the full
/// `(k+m)`-shard set plus the list of reconstructed indices.
///
/// # Errors
///
/// See [`RepairError`] variants.
pub fn repair_shards(degraded: &DegradedSlab<'_>) -> Result<RepairResult, RepairError> {
    if degraded.data_shards.len() != degraded.k {
        return Err(RepairError::WrongArity {
            expected: degraded.k,
            actual: degraded.data_shards.len(),
        });
    }
    if degraded.parity_shards.len() != degraded.m {
        return Err(RepairError::WrongArity {
            expected: degraded.m,
            actual: degraded.parity_shards.len(),
        });
    }

    // Build the (k+m)-slot vector for reed_solomon::decode.
    let mut slots: Vec<Option<&[u8]>> = Vec::with_capacity(degraded.k + degraded.m);
    for s in &degraded.data_shards {
        slots.push(*s);
    }
    for s in &degraded.parity_shards {
        slots.push(*s);
    }

    // Record which slots were missing.
    let missing: Vec<usize> = slots
        .iter()
        .enumerate()
        .filter_map(|(i, s)| if s.is_none() { Some(i) } else { None })
        .collect();

    // Decode recovers the original k data shards.
    let data = reed_solomon::decode(&slots, degraded.k, degraded.m)?;

    // Re-encode to recover parity (in case any parity shards were missing).
    let data_refs: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let full = reed_solomon::encode(&data_refs, degraded.k, degraded.m)?;

    let mut parity_shards = Vec::with_capacity(degraded.m);
    for p in full.iter().skip(degraded.k) {
        parity_shards.push(p.clone());
    }

    Ok(RepairResult {
        data_shards: data,
        parity_shards,
        reconstructed: missing,
    })
}

/// Wire magic for a `.ec` slab parity bundle sidecar (`LMEC`, v1).
pub const SLAB_PARITY_MAGIC: &[u8; 4] = b"LMEC";
/// Current `.ec` slab parity bundle version.
pub const SLAB_PARITY_VERSION: u8 = 1;

/// Per-slab Reed-Solomon parity bundle: holds the `m` parity shards
/// plus BLAKE3 hashes for all `k + m` shards so offline repair can
/// pinpoint bitrot inside any data or parity shard without relying on
/// OS-level erasure signals.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlabParitySet {
    pub slab_id: limnifs_format::SlabId,
    pub k: u8,
    pub m: u8,
    /// Original unpadded byte length of the slab file.
    pub orig_len: u64,
    /// Uniform byte length of every data and parity shard.
    pub shard_len: usize,
    /// BLAKE3 hash of each shard (`0..k` data shards, `k..k+m` parity).
    pub shard_hashes: Vec<[u8; 32]>,
    /// The `m` parity shard payloads (each `shard_len` bytes).
    pub parity_shards: Vec<Vec<u8>>,
}

impl SlabParitySet {
    /// Encode `slab_bytes` into `k` zero-padded data shards + `m`
    /// Reed-Solomon parity shards and record all `k + m` shard hashes.
    ///
    /// # Errors
    ///
    /// Returns [`RepairError`] if `(k, m)` is invalid for Reed-Solomon.
    pub fn encode(
        slab_id: limnifs_format::SlabId,
        slab_bytes: &[u8],
        k: u8,
        m: u8,
    ) -> Result<Self, RepairError> {
        let ku = usize::from(k);
        let mu = usize::from(m);
        if ku == 0 {
            return Err(RepairError::Rs(RsError::InvalidDataShardCount { k: ku }));
        }
        if mu == 0 {
            return Err(RepairError::Rs(RsError::InvalidParityShardCount { m: mu }));
        }
        if ku + mu > 255 {
            return Err(RepairError::Rs(RsError::TooManyShards { k: ku, m: mu }));
        }
        let shard_len = slab_bytes.len().div_ceil(ku).max(1);
        let mut data_owned: Vec<Vec<u8>> = Vec::with_capacity(ku);
        for i in 0..ku {
            let start = (i * shard_len).min(slab_bytes.len());
            let end = ((i + 1) * shard_len).min(slab_bytes.len());
            let mut shard = vec![0u8; shard_len];
            shard[..end - start].copy_from_slice(&slab_bytes[start..end]);
            data_owned.push(shard);
        }
        let data_refs: Vec<&[u8]> = data_owned.iter().map(Vec::as_slice).collect();
        let all = reed_solomon::encode(&data_refs, ku, mu)?;
        let shard_hashes: Vec<[u8; 32]> = all.iter().map(|s| *blake3::hash(s).as_bytes()).collect();
        let parity_shards: Vec<Vec<u8>> = all.into_iter().skip(ku).collect();
        Ok(Self {
            slab_id,
            k,
            m,
            orig_len: u64::try_from(slab_bytes.len()).unwrap_or(u64::MAX),
            shard_len,
            shard_hashes,
            parity_shards,
        })
    }

    /// Serialize into a self-verifying `.ec` sidecar byte image.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            64 + self.shard_hashes.len() * 32 + self.parity_shards.len() * self.shard_len,
        );
        out.extend_from_slice(SLAB_PARITY_MAGIC);
        out.push(SLAB_PARITY_VERSION);
        out.extend_from_slice(&self.slab_id.to_bytes());
        out.push(self.k);
        out.push(self.m);
        out.extend_from_slice(&self.orig_len.to_le_bytes());
        out.extend_from_slice(
            &u32::try_from(self.shard_len)
                .expect("shard len fits u32")
                .to_le_bytes(),
        );
        for h in &self.shard_hashes {
            out.extend_from_slice(h);
        }
        for p in &self.parity_shards {
            out.extend_from_slice(p);
        }
        out
    }

    /// Deserialize a `.ec` sidecar byte image.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::CoreError`] on bad magic, version, or truncation.
    pub fn deserialize(bytes: &[u8]) -> Result<Self, crate::error::CoreError> {
        use crate::error::CoreError;
        const FIXED: usize = 4 + 1 + 40 + 1 + 1 + 8 + 4;
        if bytes.len() < FIXED || &bytes[..4] != SLAB_PARITY_MAGIC {
            return Err(CoreError::Corrupt {
                reason: "ec sidecar: bad magic or truncated header".into(),
            });
        }
        if bytes[4] != SLAB_PARITY_VERSION {
            return Err(CoreError::UnsupportedFeature {
                feature: format!("ec sidecar version {}", bytes[4]),
            });
        }
        let mut id_raw = [0u8; 40];
        id_raw.copy_from_slice(&bytes[5..45]);
        let slab_id = limnifs_format::SlabId::from_bytes(&id_raw);
        let k = bytes[45];
        let m = bytes[46];
        let ku = usize::from(k);
        let mu = usize::from(m);
        if ku == 0 || mu == 0 || ku + mu > 255 {
            return Err(CoreError::Corrupt {
                reason: format!("ec sidecar: invalid (k={k}, m={m})"),
            });
        }
        let orig_len = u64::from_le_bytes(bytes[47..55].try_into().expect("8 bytes"));
        let shard_len = u32::from_le_bytes(bytes[55..59].try_into().expect("4 bytes")) as usize;
        let hashes_bytes = (ku + mu)
            .checked_mul(32)
            .ok_or_else(|| CoreError::Corrupt {
                reason: "ec sidecar: shard hash table overflow".into(),
            })?;
        let parity_bytes = mu
            .checked_mul(shard_len)
            .ok_or_else(|| CoreError::Corrupt {
                reason: "ec sidecar: parity table overflow".into(),
            })?;
        let need = FIXED
            .checked_add(hashes_bytes)
            .and_then(|v| v.checked_add(parity_bytes))
            .ok_or_else(|| CoreError::Corrupt {
                reason: "ec sidecar: total size overflow".into(),
            })?;
        if bytes.len() < need {
            return Err(CoreError::TooShort {
                have: bytes.len(),
                need,
            });
        }
        let mut pos = FIXED;
        let mut shard_hashes = Vec::with_capacity(ku + mu);
        for _ in 0..(ku + mu) {
            let mut h = [0u8; 32];
            h.copy_from_slice(&bytes[pos..pos + 32]);
            shard_hashes.push(h);
            pos += 32;
        }
        let mut parity_shards = Vec::with_capacity(mu);
        for _ in 0..mu {
            parity_shards.push(bytes[pos..pos + shard_len].to_vec());
            pos += shard_len;
        }
        Ok(Self {
            slab_id,
            k,
            m,
            orig_len,
            shard_len,
            shard_hashes,
            parity_shards,
        })
    }
}

/// Outcome of verifying and (if needed) repairing a slab container
/// against its [`SlabParitySet`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlabRepairOutcome {
    /// Byte-exact healthy slab container.
    pub slab_bytes: Vec<u8>,
    /// Updated parity bundle (with any corrupted parity shards repaired).
    pub parity: SlabParitySet,
    /// Indices of shards (`0..k` data, `k..k+m` parity) that were
    /// corrupt or missing and got reconstructed. Empty = slab was healthy.
    pub reconstructed: Vec<usize>,
}

/// Verify `slab_bytes` (or `None` if the slab file is missing) against
/// `parity` and reconstruct up to `m` corrupt/missing shards via
/// Reed-Solomon.
///
/// # Errors
///
/// Returns [`RepairError`] if more than `m` shards are corrupt/missing.
pub fn repair_slab_bytes(
    slab_bytes: Option<&[u8]>,
    parity: &SlabParitySet,
) -> Result<SlabRepairOutcome, RepairError> {
    let ku = usize::from(parity.k);
    let mu = usize::from(parity.m);
    let sl = parity.shard_len;

    // Slice the (possibly degraded/truncated) slab into k candidate
    // data shards and check each against its stored BLAKE3 hash.
    let mut owned_data: Vec<Option<Vec<u8>>> = Vec::with_capacity(ku);
    for i in 0..ku {
        let candidate = slab_bytes.and_then(|raw| {
            let start = i * sl;
            if start >= raw.len() {
                return None;
            }
            let end = ((i + 1) * sl).min(raw.len());
            let mut buf = vec![0u8; sl];
            buf[..end - start].copy_from_slice(&raw[start..end]);
            // Verify against the recorded shard hash (catches bitrot
            // AND truncation).
            if blake3::hash(&buf).as_bytes() == &parity.shard_hashes[i] {
                Some(buf)
            } else {
                None
            }
        });
        owned_data.push(candidate);
    }

    let mut parity_opts: Vec<Option<&[u8]>> = Vec::with_capacity(mu);
    for j in 0..mu {
        let p = &parity.parity_shards[j];
        if p.len() == sl && blake3::hash(p).as_bytes() == &parity.shard_hashes[ku + j] {
            parity_opts.push(Some(p.as_slice()));
        } else {
            parity_opts.push(None);
        }
    }

    let data_opts: Vec<Option<&[u8]>> = owned_data.iter().map(|o| o.as_deref()).collect();
    let degraded = DegradedSlab {
        data_shards: data_opts,
        parity_shards: parity_opts,
        k: ku,
        m: mu,
    };
    let repaired = repair_shards(&degraded)?;

    let orig_len = usize::try_from(parity.orig_len).unwrap_or(ku * sl);
    let mut rebuilt = Vec::with_capacity(ku * sl);
    for shard in &repaired.data_shards {
        rebuilt.extend_from_slice(shard);
    }
    rebuilt.truncate(orig_len);

    let mut updated_parity = parity.clone();
    updated_parity.parity_shards = repaired.parity_shards;

    Ok(SlabRepairOutcome {
        slab_bytes: rebuilt,
        parity: updated_parity,
        reconstructed: repaired.reconstructed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_shards(k: usize, len: usize) -> Vec<Vec<u8>> {
        (0..k)
            .map(|i| {
                let base = u8::try_from(i).unwrap_or(0);
                (0..len)
                    .map(|j| base.wrapping_add(u8::try_from(j).unwrap_or(0)))
                    .collect()
            })
            .collect()
    }

    fn as_refs(data: &[Vec<u8>]) -> Vec<&[u8]> {
        data.iter().map(Vec::as_slice).collect()
    }

    #[test]
    fn repair_one_missing_data_shard() {
        let k = 4;
        let m = 2;
        let original = sample_shards(k, 32);
        let encoded = reed_solomon::encode(&as_refs(&original), k, m).unwrap();

        // Lose data shard 2.
        let data_shards: Vec<Option<&[u8]>> = (0..k)
            .map(|i| {
                if i == 2 {
                    None
                } else {
                    Some(encoded[i].as_slice())
                }
            })
            .collect();
        let parity_shards: Vec<Option<&[u8]>> =
            (k..k + m).map(|i| Some(encoded[i].as_slice())).collect();

        let degraded = DegradedSlab {
            data_shards,
            parity_shards,
            k,
            m,
        };
        let repair = repair_shards(&degraded).unwrap();
        assert_eq!(repair.data_shards, original);
        // Parity matches the freshly encoded set.
        for i in 0..m {
            assert_eq!(repair.parity_shards[i], encoded[k + i]);
        }
        assert_eq!(repair.reconstructed, vec![2]);
    }

    #[test]
    fn repair_two_missing_parity_shards() {
        let k = 3;
        let m = 3;
        let original = sample_shards(k, 16);
        let encoded = reed_solomon::encode(&as_refs(&original), k, m).unwrap();

        // All data present, lose parities 0 and 2 (indices k and k+2).
        let data_shards: Vec<Option<&[u8]>> = (0..k).map(|i| Some(encoded[i].as_slice())).collect();
        let parity_shards: Vec<Option<&[u8]>> = (0..m)
            .map(|i| {
                if i == 0 || i == 2 {
                    None
                } else {
                    Some(encoded[k + i].as_slice())
                }
            })
            .collect();

        let degraded = DegradedSlab {
            data_shards,
            parity_shards,
            k,
            m,
        };
        let repair = repair_shards(&degraded).unwrap();
        assert_eq!(repair.data_shards, original);
        for i in 0..m {
            assert_eq!(repair.parity_shards[i], encoded[k + i]);
        }
        // Parities k+0 and k+2 were reconstructed.
        assert_eq!(repair.reconstructed, vec![k, k + 2]);
    }

    #[test]
    fn repair_m_missing_shards_image_still_readable() {
        // The acceptance criterion: image remains fully readable
        // with m shards absent.
        let k = 4;
        let m = 2;
        let original = sample_shards(k, 64);
        let encoded = reed_solomon::encode(&as_refs(&original), k, m).unwrap();

        // Lose 2 shards (1 data + 1 parity). Reader has 4 surviving shards.
        let data_shards: Vec<Option<&[u8]>> = (0..k)
            .map(|i| {
                if i == 1 {
                    None
                } else {
                    Some(encoded[i].as_slice())
                }
            })
            .collect();
        let parity_shards: Vec<Option<&[u8]>> = (k..k + m)
            .map(|i| {
                if i == k + 1 {
                    None
                } else {
                    Some(encoded[i].as_slice())
                }
            })
            .collect();

        let degraded = DegradedSlab {
            data_shards,
            parity_shards,
            k,
            m,
        };
        let repair = repair_shards(&degraded).unwrap();
        // Reconstructed data shards equal the originals byte-for-byte.
        assert_eq!(repair.data_shards, original);
        assert_eq!(repair.reconstructed.len(), m);
    }

    #[test]
    fn repair_too_many_erasures_fails() {
        let k = 4;
        let m = 2;
        let original = sample_shards(k, 32);
        let encoded = reed_solomon::encode(&as_refs(&original), k, m).unwrap();

        // Lose 3 shards (only 3 survive). Cannot repair.
        let data_shards: Vec<Option<&[u8]>> = (0..k)
            .map(|i| {
                if i < 3 {
                    None
                } else {
                    Some(encoded[i].as_slice())
                }
            })
            .collect();
        let parity_shards: Vec<Option<&[u8]>> =
            (k..k + m).map(|i| Some(encoded[i].as_slice())).collect();

        let degraded = DegradedSlab {
            data_shards,
            parity_shards,
            k,
            m,
        };
        let err = repair_shards(&degraded).unwrap_err();
        assert!(matches!(
            err,
            RepairError::Rs(RsError::InsufficientShards { .. })
        ));
    }

    #[test]
    fn repair_no_erasures_is_identity() {
        let k = 3;
        let m = 2;
        let original = sample_shards(k, 16);
        let encoded = reed_solomon::encode(&as_refs(&original), k, m).unwrap();

        let data_shards: Vec<Option<&[u8]>> = (0..k).map(|i| Some(encoded[i].as_slice())).collect();
        let parity_shards: Vec<Option<&[u8]>> =
            (k..k + m).map(|i| Some(encoded[i].as_slice())).collect();

        let degraded = DegradedSlab {
            data_shards,
            parity_shards,
            k,
            m,
        };
        let repair = repair_shards(&degraded).unwrap();
        assert_eq!(repair.data_shards, original);
        for i in 0..m {
            assert_eq!(repair.parity_shards[i], encoded[k + i]);
        }
        assert!(
            repair.reconstructed.is_empty(),
            "no reconstructions when nothing was missing"
        );
    }

    #[test]
    fn repair_wrong_arity_rejected() {
        let k = 4;
        let m = 2;
        let original = sample_shards(k, 16);
        let encoded = reed_solomon::encode(&as_refs(&original), k, m).unwrap();
        // Pass 5 data shards instead of 4.
        let data_shards: Vec<Option<&[u8]>> = (0..=k)
            .map(|i| Some(encoded[i.min(k + m - 1)].as_slice()))
            .collect();
        let parity_shards: Vec<Option<&[u8]>> =
            (k..k + m).map(|i| Some(encoded[i].as_slice())).collect();

        let degraded = DegradedSlab {
            data_shards,
            parity_shards,
            k,
            m,
        };
        let err = repair_shards(&degraded).unwrap_err();
        assert!(matches!(err, RepairError::WrongArity { .. }));
    }

    #[test]
    fn repair_preserves_drop_ids() {
        // Identity rule: reconstructed shards have the same DropIds
        // as the originals.
        let k = 5;
        let m = 3;
        let original = sample_shards(k, 32);
        let encoded = reed_solomon::encode(&as_refs(&original), k, m).unwrap();

        // Lose data shards 0 and 2, parity 1.
        let data_shards: Vec<Option<&[u8]>> = (0..k)
            .map(|i| {
                if i == 0 || i == 2 {
                    None
                } else {
                    Some(encoded[i].as_slice())
                }
            })
            .collect();
        let parity_shards: Vec<Option<&[u8]>> = (k..k + m)
            .map(|i| {
                if i == k + 1 {
                    None
                } else {
                    Some(encoded[i].as_slice())
                }
            })
            .collect();

        let degraded = DegradedSlab {
            data_shards,
            parity_shards,
            k,
            m,
        };
        let repair = repair_shards(&degraded).unwrap();
        // Every reconstructed data shard's BLAKE3 matches the original.
        for (i, shard) in repair.data_shards.iter().enumerate() {
            let orig_hash = blake3::hash(&original[i]);
            let repaired_hash = blake3::hash(shard);
            assert_eq!(orig_hash, repaired_hash, "data shard {i} DropId mismatch");
        }
    }

    #[test]
    fn slab_parity_encode_serialize_and_repair_two_corrupt_shards() {
        let sid = limnifs_format::SlabId::new(3, [0xAB; 32]);
        let original: Vec<u8> = (0..13_579usize)
            .map(|i| ((i * 37 + 11) % 251) as u8)
            .collect();
        let parity = SlabParitySet::encode(sid, &original, 4, 2).expect("encode");
        let wire = parity.serialize();
        let decoded = SlabParitySet::deserialize(&wire).expect("deserialize");
        assert_eq!(decoded, parity);

        // Healthy slab: zero shards reconstructed.
        let healthy = repair_slab_bytes(Some(&original), &decoded).expect("healthy");
        assert!(healthy.reconstructed.is_empty());
        assert_eq!(healthy.slab_bytes, original);

        // Flip bytes in TWO distinct data shards (0 and 2) -> both reconstructed.
        let mut corrupt = original.clone();
        corrupt[5] ^= 0xFF;
        corrupt[decoded.shard_len * 2 + 17] ^= 0xAA;
        let repaired = repair_slab_bytes(Some(&corrupt), &decoded).expect("repair 2");
        assert_eq!(repaired.reconstructed, vec![0, 2]);
        assert_eq!(repaired.slab_bytes, original);

        // Truncate the tail shard (shard 3) -> reconstructed byte-exact.
        let truncated = &original[..decoded.shard_len * 3 + 10];
        let repaired_trunc = repair_slab_bytes(Some(truncated), &decoded).expect("repair trunc");
        assert_eq!(repaired_trunc.reconstructed, vec![3]);
        assert_eq!(repaired_trunc.slab_bytes, original);

        // Corrupt 3 data shards (> m=2) -> unrecoverable error.
        let mut too_bad = original.clone();
        too_bad[0] ^= 1;
        too_bad[decoded.shard_len] ^= 1;
        too_bad[decoded.shard_len * 2] ^= 1;
        assert!(repair_slab_bytes(Some(&too_bad), &decoded).is_err());
    }
}
