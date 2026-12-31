//! Slab source trait — abstraction over how slab bytes are accessed.
//!
//! Today only [`MmapSlabSource`] is wired (sync, mmap-backed). The
//! trait exists so alternative sources (remote paged readers, batched
//! local sources) can slot in behind the same interface without
//! touching callers.
//!
//! The trait is intentionally NOT `async` to keep the dependency
//! graph clean (no `tokio` / `async-trait`); a batched source can
//! still present a sync surface that submits and waits internally.

use std::ops::Deref;

use crate::error::CoreError;
use crate::slab_store::SlabStore;

/// Plaintext bytes for one slice of a drop, as returned by
/// [`SlabSource::slice_plaintext`]: borrowed straight from the slab
/// mapping when the drop is stored uncompressed (`CODEC_STORE` —
/// zero copy), or an owned decoded buffer.
#[derive(Debug)]
pub enum PlaintextSlice<'a> {
    /// A sub-slice of the slab mapping (uncompressed STORE drop).
    Borrowed(&'a [u8]),
    /// A decoded buffer.
    Owned(Vec<u8>),
    /// A sub-range of a shared decoded drop (cache hit: an `Arc`
    /// refcount bump instead of a copy).
    Shared {
        arc: std::sync::Arc<[u8]>,
        start: usize,
        len: usize,
    },
}

impl Deref for PlaintextSlice<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(v) => v,
            Self::Shared { arc, start, len } => &arc[*start..*start + *len],
        }
    }
}

impl PlaintextSlice<'_> {
    /// Borrow the bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        self
    }

    /// Consume into an owned buffer (copies when borrowed/shared).
    #[must_use]
    pub fn into_owned(self) -> Vec<u8> {
        match self {
            Self::Borrowed(b) => b.to_vec(),
            Self::Owned(v) => v,
            Self::Shared { arc, start, len } => arc[start..start + len].to_vec(),
        }
    }
}

/// Behaviour every slab source implements.
///
/// `Send + Sync` so the source can be shared across rayon workers
/// (parallel extract, parallel `cat-multi`).
pub trait SlabSource: Send + Sync {
    /// Fetch the plaintext of `drop_id` into an owned `Vec<u8>`.
    ///
    /// Returns:
    /// - `None` if no slab contains this drop.
    /// - `Some(Err(..))` if the slab is corrupt or the codec is unsupported.
    /// - `Some(Ok(bytes))` on success.
    #[must_use]
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>>;

    /// Zero-copy ranged decode: write the plaintext bytes at
    /// `[off, off + buf.len())` of `drop_id` directly into `buf`,
    /// returning how many were filled (`0` past the drop's end).
    ///
    /// Returns:
    /// - `None` if no slab contains this drop.
    /// - `Some(Err(..))` if the drop fails to decode.
    /// - `Some(Ok(n))` with `n <= buf.len()` on success.
    ///
    /// The default decodes the whole drop and copies the window —
    /// correct for every source. Seekable-aware sources (the
    /// decoded-drop cache) override it to decode only the frames
    /// the window covers, which is what makes deep-offset reads
    /// cheap (`limni cat --offset`, FUSE random access).
    fn decoded_range_into(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        buf: &mut [u8],
    ) -> Option<Result<usize, CoreError>> {
        if buf.is_empty() {
            return Some(Ok(0));
        }
        match self.plaintext_for(drop_id) {
            None => None,
            Some(Err(e)) => Some(Err(e)),
            Some(Ok(full)) => {
                let total = full.len() as u64;
                Some(if off >= total {
                    Ok(0)
                } else {
                    let avail = usize::try_from(total - off).unwrap_or(0).min(buf.len());
                    buf[..avail].copy_from_slice(&full[off as usize..off as usize + avail]);
                    Ok(avail)
                })
            }
        }
    }

    /// Plaintext bytes for the sub-range `[off, off + len)` of
    /// `drop_id`.
    ///
    /// The default allocates a `len`-byte buffer and calls
    /// [`Self::decoded_range_into`]. Sources that can hand out the
    /// bytes without a decode (a `CODEC_STORE` drop is a sub-slice of
    /// the slab mapping) or decode the whole drop into an owned
    /// buffer at once override this to avoid the intermediate copy.
    ///
    /// Returns `None` if no slab contains this drop. `Some(Ok(p))`
    /// carries at most `min(len, available)` bytes — a short read,
    /// left for the caller to report as an out-of-range slice.
    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<PlaintextSlice<'a>, CoreError>> {
        let mut buf = vec![0u8; len];
        match self.decoded_range_into(drop_id, off, &mut buf)? {
            Ok(n) => {
                buf.truncate(n);
                Some(Ok(PlaintextSlice::Owned(buf)))
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Optional extract fast path: decode the whole slice `[off,
    /// off + len)` of `drop_id` straight into `file` at its final
    /// offsets (the file is freshly created at offset 0). Sources and
    /// codecs with no streaming decoder return `None` so the caller
    /// falls back to [`Self::slice_plaintext`]; `Some(Ok(true))` means
    /// the file now holds the bytes, `Some(Ok(false))` means nothing
    /// was written (fallback), `Some(Err(..))` reports corruption.
    #[must_use]
    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        let _ = (drop_id, off, len, file);
        None
    }

    /// Number of slabs in the source.
    #[must_use]
    fn slab_count(&self) -> usize;

    /// Number of unique drops indexed across all slabs.
    #[must_use]
    fn drop_count(&self) -> usize;

    /// Raw slab bytes `[off, off + len)` of the slab container named
    /// by `slab_id` — the range-read surface for slow or archival
    /// sources (HTTP Range, S3 GetObject with Range, restored
    /// Glacier objects). Sources that cannot address slabs by id
    /// return `None` (the capability is absent, not an error);
    /// `off` past the slab end yields an empty `Vec`; the window is
    /// clamped to the slab's end.
    ///
    /// The default returns `None` (no slab-keyed addressing).
    fn read_range(
        &self,
        slab_id: &limnifs_format::SlabId,
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        let _ = (slab_id, off, len);
        None
    }

    /// The slab-hints storage class (`slab_hints` module constants)
    /// for `slab_id`, when the source knows the manifest's hints.
    /// `None` = unhinted or unknown (treat as hot/local).
    fn storage_class(&self, slab_id: &limnifs_format::SlabId) -> Option<u8> {
        let _ = slab_id;
        None
    }
}

/// Synchronous mmap-backed slab source. Wraps a [`SlabStore`] and
/// delegates every method. Today this is the only production impl;
/// future Linux builds can add `IoUringSlabSource` behind a feature
/// flag and callers don't change.
pub struct MmapSlabSource {
    inner: SlabStore,
}

impl MmapSlabSource {
    /// Wrap an existing SlabStore. The store typically comes from
    /// `SlabStore::load_mmap(manifest_path, slab_index)`.
    #[must_use]
    pub fn new(inner: SlabStore) -> Self {
        Self { inner }
    }

    /// Borrow the underlying SlabStore for callers that need its
    /// richer API (e.g. `set_dictionaries`).
    #[must_use]
    pub fn inner(&self) -> &SlabStore {
        &self.inner
    }

    /// Mutably borrow the underlying SlabStore (e.g. to call
    /// `set_dictionaries`).
    pub fn inner_mut(&mut self) -> &mut SlabStore {
        &mut self.inner
    }
}

/// [`SlabSource`] forwarding for a shared [`SlabStore`] handle (a
/// member of a base-resolved chain, #656).
impl SlabSource for std::sync::Arc<SlabStore> {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        (**self).plaintext_for(drop_id)
    }

    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<PlaintextSlice<'a>, CoreError>> {
        (**self).slice_plaintext(drop_id, off, len)
    }

    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        (**self).decode_slice_to_file(drop_id, off, len, file)
    }

    fn slab_count(&self) -> usize {
        (**self).slab_count()
    }

    fn drop_count(&self) -> usize {
        (**self).drop_count()
    }

    fn read_range(
        &self,
        slab_id: &limnifs_format::SlabId,
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        (**self).read_range(slab_id, off, len)
    }

    fn storage_class(&self, slab_id: &limnifs_format::SlabId) -> Option<u8> {
        (**self).storage_class(slab_id)
    }
}

/// A [`SlabSource`] that consults a chain of stores in order —
/// the layer's local slabs first, then each base. This is the read
/// side of `write_layer`: drops the layer only references resolve
/// from the base images' slabs.
pub struct ChainedSlabSource<'a> {
    chain: Vec<&'a dyn SlabSource>,
}

impl<'a> ChainedSlabSource<'a> {
    /// Build from local-first stores. An empty chain answers `None`
    /// for everything.
    #[must_use]
    pub fn new(chain: Vec<&'a dyn SlabSource>) -> Self {
        Self { chain }
    }
}

/// The owning form of [`ChainedSlabChain`]-style resolution: stores
/// loaded on demand (image slabs first, then each base image's,
/// innermost first), boxed into one chain. CLI commands and other
/// callers that build their store set at runtime use this; callers
/// holding stores on the stack use [`ChainedSlabSource`].
pub struct OwnedSlabChain {
    sources: Vec<Box<dyn SlabSource>>,
}

impl OwnedSlabChain {
    /// Build from local-first stores. An empty chain answers `None`
    /// for everything.
    #[must_use]
    pub fn new(sources: Vec<Box<dyn SlabSource>>) -> Self {
        Self { sources }
    }

    /// True when no stores were supplied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty()
    }
}

impl SlabSource for OwnedSlabChain {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        self.sources.iter().find_map(|s| s.plaintext_for(drop_id))
    }
    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<PlaintextSlice<'a>, CoreError>> {
        self.sources
            .iter()
            .find_map(|s| s.slice_plaintext(drop_id, off, len))
    }
    /// Dispatch the ranged read to the source that owns the drop —
    /// the cached store's overrides (cache hit slicing; seekable
    /// frame decode) are reached through the chain instead of the
    /// default whole-drop decode-and-copy.
    fn decoded_range_into(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        buf: &mut [u8],
    ) -> Option<Result<usize, CoreError>> {
        self.sources
            .iter()
            .find_map(|s| s.decoded_range_into(drop_id, off, buf))
    }
    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        self.sources
            .iter()
            .find_map(|s| s.decode_slice_to_file(drop_id, off, len, file))
    }
    fn slab_count(&self) -> usize {
        self.sources.iter().map(|s| s.slab_count()).sum()
    }
    fn drop_count(&self) -> usize {
        self.sources.iter().map(|s| s.drop_count()).sum()
    }
}

impl SlabSource for ChainedSlabSource<'_> {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        self.chain.iter().find_map(|s| s.plaintext_for(drop_id))
    }
    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<PlaintextSlice<'a>, CoreError>> {
        self.chain
            .iter()
            .find_map(|s| s.slice_plaintext(drop_id, off, len))
    }
    fn decoded_range_into(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        buf: &mut [u8],
    ) -> Option<Result<usize, CoreError>> {
        self.chain
            .iter()
            .find_map(|s| s.decoded_range_into(drop_id, off, buf))
    }
    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        self.chain
            .iter()
            .find_map(|s| s.decode_slice_to_file(drop_id, off, len, file))
    }
    fn slab_count(&self) -> usize {
        self.chain.iter().map(|s| s.slab_count()).sum()
    }
    fn drop_count(&self) -> usize {
        self.chain.iter().map(|s| s.drop_count()).sum()
    }
}

impl SlabSource for MmapSlabSource {
    fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        self.inner.plaintext_for(drop_id)
    }
    fn slice_plaintext<'a>(
        &'a self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<PlaintextSlice<'a>, CoreError>> {
        self.inner.slice_plaintext(drop_id, off, len)
    }

    fn decode_slice_to_file(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
        file: &std::fs::File,
    ) -> Option<Result<bool, CoreError>> {
        self.inner.decode_slice_to_file(drop_id, off, len, file)
    }

    fn slab_count(&self) -> usize {
        self.inner.slab_count()
    }

    fn drop_count(&self) -> usize {
        self.inner.drop_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Smoke test: MmapSlabSource delegates correctly to a fresh
    /// SlabStore. The full SlabStore round-trip is exercised in
    /// slab_store.rs and slab_cache.rs.
    #[test]
    fn mmap_source_delegates_to_inner() {
        let store = SlabStore::default();
        let source = MmapSlabSource::new(store);
        assert_eq!(source.slab_count(), 0);
        assert_eq!(source.drop_count(), 0);
        // No slabs → no drops resolvable.
        let drop_id = [0u8; 32];
        assert!(source.plaintext_for(&drop_id).is_none());
    }
}
