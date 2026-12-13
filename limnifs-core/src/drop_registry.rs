//! `DropRegistry` trait — the drop-membership and drop-to-slab index
//! shared by standalone slab stores, sparse Bloom bases, and flat
//! vaults (#316).
//!
//! Separating membership/location lookup from byte decoding lets the
//! writer skip drops that already live in a vault (O(1) via cuckoo +
//! exact map), lets readers resolve any drop in a 10,000-snapshot
//! vault without walking a delta chain, and lets GC/refcount walks
//! iterate the full drop set without opening slab files.

use limnifs_format::SlabId;

/// Read-only view of a set of drops and which slab holds each drop.
///
/// `Send + Sync` so parallel writer workers and concurrent readers
/// share one registry behind an `Arc`.
pub trait DropRegistry: Send + Sync {
    /// True iff `drop_id` is currently resident in the registry.
    /// Implementations fronted by a probabilistic filter MUST fall
    /// through to an exact source on probable hits so this answer is
    /// exact (no false positives or false negatives).
    #[must_use]
    fn contains(&self, drop_id: &[u8; 32]) -> bool {
        self.slab_of(drop_id).is_some()
    }

    /// Which slab currently stores `drop_id`, or `None` if absent.
    #[must_use]
    fn slab_of(&self, drop_id: &[u8; 32]) -> Option<SlabId>;

    /// Total distinct drops currently indexed.
    #[must_use]
    fn drop_count(&self) -> usize;

    /// Visit every `(drop_id, slab_id)` pair in the registry. Used by
    /// GC/refcount walks and vault checkpoints. Order is unspecified.
    fn for_each_drop(&self, f: &mut dyn FnMut(&[u8; 32], SlabId));
}
