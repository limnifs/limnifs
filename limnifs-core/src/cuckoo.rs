//! Deletable approximate-membership: a 4-way bucket cuckoo filter.
//!
//! The vault drop registry (`crate::vault`) answers "is this drop
//! maybe in the vault?" in O(1) without touching the exact map, and —
//! unlike a Bloom filter — DELETES entries when prune removes drops:
//! a Bloom can only grow, so a pruned vault would keep answering
//! "present" forever. Cuckoo deletion removes the fingerprint itself,
//! so after a prune commit a deleted item's slot is gone.
//!
//! Partial-key cuckoo hashing (Fan et al., 2014) with an even-modulus
//! additive involution so bucket counts do NOT suffer power-of-two
//! rounding waste: for an even bucket count `M` and an odd
//! fingerprint hash `h < M`, `alt(b, fp) = (h + M - b) mod M` is an
//! exact involution (`alt(alt(b, fp), fp) == b`) and NEVER self-loops
//! (`2*b` is even while `h` is odd). That keeps compact (4-bit)
//! footprint at ≈ 4.35 bits/drop for ANY population size, not only
//! powers of two.
//!
//! Semantics:
//! - `contains` may false-positive (≈ `2 * 4 * load / (2^bits - 1)`);
//!   it NEVER false-negatives while the item is resident.
//! - `insert` rolls back its kick trail if it hits `MAX_KICKS`, so a
//!   `false` return leaves the filter 100% unchanged (no silently
//!   dropped victim).
//! - `delete` removes one matching fingerprint; callers only delete
//!   items known resident (the vault prunes by exact-map refcount).

use crate::error::CoreError;

/// Slots per bucket. 4 is the standard operating point (Fan et al.).
const BUCKET_SIZE: usize = 4;
/// Max kick relocations before rolling back and reporting full.
const MAX_KICKS: usize = 500;
/// Target load factor: capacity sized so the population stays under
/// this fraction of slots.
const TARGET_LOAD: f64 = 0.92;

/// Fingerprint width in bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FingerprintWidth {
    /// 8-bit fingerprints, one byte per slot (≈ 8.7 bits/drop; FPP
    /// ≤ 3.1% at full load).
    Standard,
    /// 4-bit fingerprints packed two per byte (≈ 4.35 bits/drop;
    /// false positives cost one exact-map probe).
    Compact,
}

impl FingerprintWidth {
    const fn bits(self) -> u32 {
        match self {
            Self::Standard => 8,
            Self::Compact => 4,
        }
    }

    /// Stored bytes per BUCKET (all slots packed).
    const fn bucket_bytes(self) -> usize {
        match self {
            Self::Standard => BUCKET_SIZE,
            Self::Compact => BUCKET_SIZE / 2,
        }
    }
}

/// A deletable cuckoo filter over 32-byte ids.
#[derive(Clone, Debug)]
pub struct CuckooFilter {
    /// Bucket array. Standard width: one byte per slot. Compact: two
    /// 4-bit slots per byte, low nibble = even slot.
    buckets: Vec<u8>,
    /// Even bucket count (≥ 2).
    bucket_count: usize,
    width: FingerprintWidth,
    count: u64,
}

impl CuckooFilter {
    /// Build for an expected `expected_items` population, sizing the
    /// even bucket count for the target load without power-of-two
    /// waste.
    #[must_use]
    pub fn with_capacity(expected_items: usize, width: FingerprintWidth) -> Self {
        let expected_items = expected_items.max(BUCKET_SIZE);
        let raw_buckets = ((expected_items as f64 / TARGET_LOAD).ceil() as usize)
            .div_ceil(BUCKET_SIZE)
            .max(2);
        // Round up to an even bucket count so the additive involution
        // never self-loops.
        let bucket_count = if raw_buckets % 2 == 0 {
            raw_buckets
        } else {
            raw_buckets + 1
        };
        Self {
            buckets: vec![0; bucket_count * width.bucket_bytes()],
            bucket_count,
            width,
            count: 0,
        }
    }

    /// Number of inserted items (exact count, not probabilistic).
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.count
    }

    /// True when nothing has been inserted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Approximate false-positive rate at the current load:
    /// `1 - (1 - 1 / (2^bits - 1))^(2 * BUCKET_SIZE * load)`.
    #[must_use]
    pub fn approx_false_positive_rate(&self) -> f64 {
        let non_zero = (1u32 << self.width.bits()) - 1;
        let load = self.count as f64 / (self.bucket_count * BUCKET_SIZE) as f64;
        1.0 - (1.0 - 1.0 / f64::from(non_zero)).powf((2 * BUCKET_SIZE) as f64 * load)
    }

    /// Measured stored bits per inserted item.
    #[must_use]
    pub fn bits_per_item(&self) -> f64 {
        if self.count == 0 {
            return 0.0;
        }
        (self.buckets.len() as f64 * 8.0) / self.count as f64
    }

    /// Insert `drop_id`. Returns false when the table is full; on
    /// `false`, the kick trail is rolled back so membership is 100%
    /// unchanged and no resident item is dropped.
    pub fn insert(&mut self, drop_id: &[u8; 32]) -> bool {
        let (fp, i1) = (self.fingerprint_of(drop_id), self.primary_bucket(drop_id));
        let i2 = self.alt_bucket(i1, fp);
        if self.place(fp, i1) || self.place(fp, i2) {
            self.count += 1;
            return true;
        }
        let mut rng = splitmix64(u64::from_le_bytes(
            drop_id[0..8].try_into().expect("8 bytes"),
        ));
        let mut cur_fp = fp;
        let mut cur_bucket = if rng % 2 == 0 { i1 } else { i2 };
        let mut trail: Vec<(usize, usize, u8)> = Vec::new();
        for _ in 0..MAX_KICKS {
            let slot_idx = (rng as usize) % BUCKET_SIZE;
            let evicted = self.swap(cur_bucket, slot_idx, cur_fp);
            trail.push((cur_bucket, slot_idx, evicted));
            cur_fp = evicted;
            let alt = self.alt_bucket(cur_bucket, cur_fp);
            if self.place(cur_fp, alt) {
                self.count += 1;
                return true;
            }
            cur_bucket = alt;
            rng = splitmix64(rng);
        }
        // Full: restore every kicked slot in reverse order so no
        // resident item is lost.
        for &(bucket, slot_idx, original) in trail.iter().rev() {
            self.set_slot(bucket, slot_idx, original);
        }
        false
    }

    /// Probably present. False only when `drop_id` is not resident;
    /// true MAY be a width-determined false positive.
    #[must_use]
    pub fn contains(&self, drop_id: &[u8; 32]) -> bool {
        let (fp, i1) = (self.fingerprint_of(drop_id), self.primary_bucket(drop_id));
        let i2 = self.alt_bucket(i1, fp);
        self.bucket_has(i1, fp) || self.bucket_has(i2, fp)
    }

    /// Delete one fingerprint for `drop_id`. Returns false when no
    /// matching fingerprint sat in either candidate bucket.
    pub fn delete(&mut self, drop_id: &[u8; 32]) -> bool {
        let (fp, i1) = (self.fingerprint_of(drop_id), self.primary_bucket(drop_id));
        let i2 = self.alt_bucket(i1, fp);
        for bucket in [i1, i2] {
            for slot in 0..BUCKET_SIZE {
                if self.get_slot(bucket, slot) == fp {
                    self.set_slot(bucket, slot, 0);
                    self.count -= 1;
                    return true;
                }
            }
        }
        false
    }

    /// Flat checkpoint image: header + packed bucket array.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.buckets.len() + 24);
        out.extend_from_slice(b"LVCF");
        out.push(1); // format version
        out.push(self.width.bits() as u8);
        out.extend_from_slice(
            &u64::try_from(self.bucket_count)
                .expect("bucket count fits u64")
                .to_le_bytes(),
        );
        out.extend_from_slice(&self.count.to_le_bytes());
        out.extend_from_slice(&self.buckets);
        out
    }

    /// Load a checkpoint produced by [`CuckooFilter::serialize`].
    ///
    /// # Errors
    ///
    /// [`CoreError::Corrupt`] for bad magic, unknown version/width, an
    /// odd/zero bucket count, or a payload length mismatch.
    pub fn load(bytes: &[u8]) -> Result<Self, CoreError> {
        const HEADER: usize = 4 + 1 + 1 + 8 + 8;
        if bytes.len() < HEADER || &bytes[0..4] != b"LVCF" {
            return Err(CoreError::Corrupt {
                reason: "cuckoo filter: bad magic or truncated header".into(),
            });
        }
        if bytes[4] != 1 {
            return Err(CoreError::UnsupportedFeature {
                feature: format!("cuckoo filter format version {}", bytes[4]),
            });
        }
        let width = match bytes[5] {
            8 => FingerprintWidth::Standard,
            4 => FingerprintWidth::Compact,
            other => {
                return Err(CoreError::Corrupt {
                    reason: format!("cuckoo filter: unknown fingerprint width {other}"),
                })
            }
        };
        let bucket_count = usize::try_from(u64::from_le_bytes(
            bytes[6..14].try_into().expect("8 bytes"),
        ))
        .map_err(|_| CoreError::Corrupt {
            reason: "cuckoo filter: bucket count exceeds usize".into(),
        })?;
        if bucket_count < 2 || bucket_count % 2 != 0 {
            return Err(CoreError::Corrupt {
                reason: format!("cuckoo filter: bucket count {bucket_count} must be even >= 2"),
            });
        }
        let count = u64::from_le_bytes(bytes[14..22].try_into().expect("8 bytes"));
        let payload = &bytes[HEADER..];
        if payload.len() != bucket_count * width.bucket_bytes() {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "cuckoo filter: {} buckets need {} payload bytes, got {}",
                    bucket_count,
                    bucket_count * width.bucket_bytes(),
                    payload.len()
                ),
            });
        }
        Ok(Self {
            buckets: payload.to_vec(),
            bucket_count,
            width,
            count,
        })
    }

    fn place(&mut self, fp: u8, bucket: usize) -> bool {
        for slot in 0..BUCKET_SIZE {
            if self.get_slot(bucket, slot) == 0 {
                self.set_slot(bucket, slot, fp);
                return true;
            }
        }
        false
    }

    fn bucket_has(&self, bucket: usize, fp: u8) -> bool {
        (0..BUCKET_SIZE).any(|slot| self.get_slot(bucket, slot) == fp)
    }

    fn swap(&mut self, bucket: usize, slot_idx: usize, new_fp: u8) -> u8 {
        let old = self.get_slot(bucket, slot_idx);
        self.set_slot(bucket, slot_idx, new_fp);
        old
    }

    fn get_slot(&self, bucket: usize, slot: usize) -> u8 {
        match self.width {
            FingerprintWidth::Standard => self.buckets[bucket * BUCKET_SIZE + slot],
            FingerprintWidth::Compact => {
                let byte = self.buckets[bucket * BUCKET_SIZE / 2 + slot / 2];
                if slot % 2 == 0 {
                    byte & 0x0F
                } else {
                    byte >> 4
                }
            }
        }
    }

    fn set_slot(&mut self, bucket: usize, slot: usize, fp: u8) {
        let idx = match self.width {
            FingerprintWidth::Standard => bucket * BUCKET_SIZE + slot,
            FingerprintWidth::Compact => bucket * BUCKET_SIZE / 2 + slot / 2,
        };
        match self.width {
            FingerprintWidth::Standard => self.buckets[idx] = fp,
            FingerprintWidth::Compact => {
                if slot % 2 == 0 {
                    self.buckets[idx] = (self.buckets[idx] & 0xF0) | (fp & 0x0F);
                } else {
                    self.buckets[idx] = (self.buckets[idx] & 0x0F) | (fp << 4);
                }
            }
        }
    }

    fn fingerprint_of(&self, drop_id: &[u8; 32]) -> u8 {
        // Deterministic across toolchains/platforms (DefaultHasher is
        // NOT stable across Rust versions, which would break persisted
        // checkpoints).
        let h = hash_id_lanes(drop_id, 0xA24B_AED4_963E_E407);
        let v = match self.width {
            FingerprintWidth::Standard => (h & 0xFF) as u8,
            FingerprintWidth::Compact => ((h >> 8) & 0x0F) as u8,
        };
        if v == 0 {
            1
        } else {
            v
        }
    }

    fn primary_bucket(&self, drop_id: &[u8; 32]) -> usize {
        let h = hash_id_lanes(drop_id, 0x9FB2_1C65_1E98_DF25);
        (h as usize) % self.bucket_count
    }

    /// Even-modulus additive involution: for even `M = bucket_count`
    /// and odd `h < M`, `alt(b) = (h + M - b) % M` satisfies
    /// `alt(alt(b)) == b` and `alt(b) != b` (since `2*b` is even and
    /// `h` is odd).
    fn alt_bucket(&self, bucket: usize, fp: u8) -> usize {
        let m = self.bucket_count;
        let h = ((splitmix64(u64::from(fp)) as usize) % m) | 1;
        debug_assert!(h < m);
        (h + m - bucket) % m
    }
}

fn hash_id_lanes(drop_id: &[u8; 32], seed: u64) -> u64 {
    let mut acc = seed;
    for chunk in drop_id.chunks_exact(8) {
        let lane = u64::from_le_bytes(chunk.try_into().expect("8 bytes"));
        acc = splitmix64(acc ^ lane);
    }
    acc
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u64) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..8].copy_from_slice(&n.to_le_bytes());
        b[8..16].copy_from_slice(&splitmix64(n).to_le_bytes());
        b
    }

    #[test]
    fn alt_bucket_is_a_fixed_point_free_involution() {
        for width in [FingerprintWidth::Standard, FingerprintWidth::Compact] {
            let filter = CuckooFilter::with_capacity(1_000, width);
            for b in [0usize, 1, 7, filter.bucket_count - 1] {
                for fp in [1u8, 2, 0x0F, 0xAB] {
                    let alt = filter.alt_bucket(b, fp);
                    assert_ne!(alt, b, "alt must never self-loop");
                    assert_eq!(filter.alt_bucket(alt, fp), b, "alt must be an involution");
                }
            }
        }
    }

    #[test]
    fn insert_contains_delete_round_trip() {
        for width in [FingerprintWidth::Standard, FingerprintWidth::Compact] {
            let mut filter = CuckooFilter::with_capacity(10_000, width);
            let ids: Vec<[u8; 32]> = (0u64..5_000).map(id).collect();
            for id_ in &ids {
                assert!(filter.insert(id_), "insert must succeed under target load");
            }
            assert_eq!(filter.len(), 5_000);
            for id_ in &ids {
                assert!(filter.contains(id_), "no false negatives ({width:?})");
            }
            // Delete half; resident half has ZERO false negatives;
            // deleted half answers false except at the filter's FPP.
            for id_ in &ids[..2_500] {
                assert!(filter.delete(id_));
            }
            assert_eq!(filter.len(), 2_500);
            for id_ in &ids[2_500..] {
                assert!(filter.contains(id_), "resident item lost after delete");
            }
            // Delete the rest: filter is empty and ZERO items report
            // present (the exact post-prune guarantee).
            for id_ in &ids[2_500..] {
                assert!(filter.delete(id_));
            }
            assert!(filter.is_empty());
            for id_ in &ids {
                assert!(!filter.contains(id_), "empty filter must answer false");
            }
        }
    }

    #[test]
    fn false_positive_rate_matches_theory() {
        let mut filter = CuckooFilter::with_capacity(10_000, FingerprintWidth::Standard);
        for n in 0u64..5_000 {
            assert!(filter.insert(&id(n * 2)));
        }
        // Theoretical FPP at ~46% load, 8-bit fingerprints: ~1.4%.
        let absent_count = 5_000u64;
        let fps = (0..absent_count)
            .filter(|n| filter.contains(&id(n * 2 + 1)))
            .count();
        let measured = fps as f64 / absent_count as f64;
        assert!(
            measured < 0.03,
            "8-bit cuckoo FPP {measured:.4} out of expected range ({fps}/{absent_count})"
        );
    }

    #[test]
    fn serialize_load_round_trip() {
        for width in [FingerprintWidth::Standard, FingerprintWidth::Compact] {
            let mut filter = CuckooFilter::with_capacity(4_096, width);
            let ids: Vec<[u8; 32]> = (0u64..2_000).map(id).collect();
            for id_ in &ids {
                filter.insert(id_);
            }
            let bytes = filter.serialize();
            let loaded = CuckooFilter::load(&bytes).expect("load");
            assert_eq!(loaded.len(), filter.len());
            for id_ in &ids {
                assert!(loaded.contains(id_));
            }
            assert_eq!(loaded.width, width);
            assert_eq!(loaded.bucket_count, filter.bucket_count);
        }
    }

    #[test]
    fn load_rejects_corrupt_checkpoints() {
        assert!(CuckooFilter::load(b"").is_err());
        assert!(CuckooFilter::load(b"XXXX").is_err());
        let mut filter = CuckooFilter::with_capacity(64, FingerprintWidth::Standard);
        filter.insert(&id(1));
        let mut bytes = filter.serialize();
        bytes[4] = 9; // unknown version
        assert!(matches!(
            CuckooFilter::load(&bytes),
            Err(CoreError::UnsupportedFeature { .. })
        ));
        let mut bytes = filter.serialize();
        bytes[5] = 3; // unknown width
        assert!(matches!(
            CuckooFilter::load(&bytes),
            Err(CoreError::Corrupt { .. })
        ));
        let mut bytes = filter.serialize();
        bytes[6] = 3; // odd bucket count
        assert!(matches!(
            CuckooFilter::load(&bytes),
            Err(CoreError::Corrupt { .. })
        ));
        let mut bytes = filter.serialize();
        bytes.truncate(bytes.len() - 1);
        assert!(matches!(
            CuckooFilter::load(&bytes),
            Err(CoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn compact_footprint_meets_four_bit_budget_at_one_million_drops() {
        // #316 acceptance: 1M drops at ~4 bits/drop. Even-modulus
        // sizing avoids power-of-two doubling waste.
        let mut filter = CuckooFilter::with_capacity(1_000_000, FingerprintWidth::Compact);
        let mut inserted = 0u64;
        for i in 0..1_000_000u64 {
            if !filter.insert(&id(i)) {
                break;
            }
            inserted += 1;
        }
        assert!(
            inserted >= 900_000,
            "expected >=90% fill before kick ceiling, got {inserted}"
        );
        let bits = filter.bits_per_item();
        assert!(
            bits <= 5.0,
            "compact footprint {bits:.2} bits/item exceeds budget ({inserted} items)"
        );
        // Zero false negatives across the resident set.
        for i in (0..inserted).step_by(997) {
            assert!(filter.contains(&id(i)));
        }
        // Delete half; resident half stays intact.
        for i in 0..inserted / 2 {
            assert!(filter.delete(&id(i)));
        }
        for i in (inserted / 2..inserted).step_by(997) {
            assert!(filter.contains(&id(i)));
        }
    }

    #[test]
    fn full_table_insert_rolls_back_without_dropping_any_resident() {
        let mut filter = CuckooFilter::with_capacity(2_000, FingerprintWidth::Standard);
        let mut ids = Vec::new();
        let mut n = 0u64;
        loop {
            let candidate = id(n);
            if !filter.insert(&candidate) {
                break;
            }
            ids.push(candidate);
            n += 1;
            assert!(n < 10_000, "sanity cap");
        }
        assert!(
            ids.len() > 1_800,
            "expected high fill before full, got {}",
            ids.len()
        );
        // The failed insert MUST have rolled back cleanly: every
        // previously inserted item is still present.
        for (i, id_) in ids.iter().enumerate() {
            assert!(
                filter.contains(id_),
                "resident item {i} lost on full rollback"
            );
        }
    }
}
