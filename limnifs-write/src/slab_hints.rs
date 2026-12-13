//! Slab-hints emission (spec §5.11) — the write-side counterpart of
//! `limnifs_core::slab_hints`.
//!
//! A caller supplies a [`SlabHintFn`]; the writer calls it once per
//! packed slab (ordinal order) and emits the annotated entries as the
//! manifest's slab-hints trailer section with feature flag `0x0003`.
//! Layer writes additionally re-emit the base image's hint entries so
//! hints for delta-reachable base slabs survive layering.

use limnifs_core::SlabHintEntry;
use limnifs_format::SlabId;

pub use limnifs_core::{
    ROLE_DATA, ROLE_MANIFEST, ROLE_PARITY, STORAGE_CLASS_COLD, STORAGE_CLASS_HOT,
    STORAGE_CLASS_WARM,
};

/// Per-slab hint classifier. Receives the slab's id and its packed
/// byte length; returning `None` leaves the slab unhinted (treated as
/// hot/local). Entries whose hint exceeds 255 bytes are rejected by
/// the writer with [`crate::error::WriteError`].
pub type SlabHintFn = dyn Fn(&SlabId, u64) -> Option<SlabHintEntry> + Send + Sync;

/// [`WriteConfig`]-carrier for a [`SlabHintFn`] — a newtype so the
/// config's `Debug`/`PartialEq`/`Eq` derives survive the unsized
/// callback (functions compare by allocation identity).
#[derive(Clone)]
pub struct SlabHintClassifier(pub std::sync::Arc<SlabHintFn>);

impl std::fmt::Debug for SlabHintClassifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlabHintClassifier(<fn>)")
    }
}

impl PartialEq for SlabHintClassifier {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SlabHintClassifier {}

/// A slab-hint entry for `slab_id` with the conventional defaults
/// (hot, data role) — the common case for tiering callbacks that only
/// decide a class.
#[must_use]
pub fn hint_entry(slab_id: &SlabId, slab_len: u64, storage_class: u8, hint: &str) -> SlabHintEntry {
    SlabHintEntry {
        slab_id: *slab_id,
        storage_class,
        role: ROLE_DATA,
        slab_len,
        hint: hint.to_owned(),
    }
}
/// Build the hint entries for freshly packed slabs, in ordinal order.
#[must_use]
pub fn build_hint_entries(
    classifier: &SlabHintFn,
    slabs: &[crate::SlabArtifact],
) -> Vec<SlabHintEntry> {
    let mut out = Vec::new();
    for slab in slabs {
        if let Some(entry) = classifier(&slab.id, slab.bytes.len() as u64) {
            out.push(entry);
        }
    }
    out.sort_by(|a, b| {
        (&a.slab_id.ordinal, &a.slab_id.hash).cmp(&(&b.slab_id.ordinal, &b.slab_id.hash))
    });
    out
}

/// Merge freshly-built entries with hints carried from a base image
/// (layer writes). Base entries whose slab is re-declared locally
/// yield to the fresh entry; the result is sorted for deterministic
/// emission.
#[must_use]
pub fn merge_with_base(fresh: Vec<SlabHintEntry>, base: Vec<SlabHintEntry>) -> Vec<SlabHintEntry> {
    let mut out = fresh;
    for entry in base {
        if !out.iter().any(|e| e.slab_id == entry.slab_id) {
            out.push(entry);
        }
    }
    out.sort_by(|a, b| {
        (&a.slab_id.ordinal, &a.slab_id.hash).cmp(&(&b.slab_id.ordinal, &b.slab_id.hash))
    });
    out
}

/// True when `class` is one of the registry constants (hot/warm/cold).
/// Unknown values are legal on the wire (forward-compat) but a writer
/// emitting one is almost certainly a bug, so the writer rejects them.
#[must_use]
pub const fn is_known_storage_class(class: u8) -> bool {
    matches!(
        class,
        STORAGE_CLASS_HOT | limnifs_core::STORAGE_CLASS_WARM | limnifs_core::STORAGE_CLASS_COLD
    )
}
