//! Fuzz target for `RemoteFetchBudget`-guarded remote range reads: a
//! fuzzed `PositionedReader` (serving the fuzz input) behind
//! `BoundedPositionedReader`, driving `parse_slab_record_table` and
//! `PagedSlab::open` + paged reads. Every over-budget request must fail
//! closed before reaching the inner reader.

#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use limnifs_core::paged_slab::{
    BoundedPositionedReader, FetchBudget, PagedSlab, PositionedReader, PAGED_PAGE_SIZE,
};
use limnifs_core::{parse_slab_record_table, CoreError};

/// The fuzzed "remote": serves slices of the fuzz input (owned, so
/// the reader is `'static`) and never returns more bytes than requested.
struct FuzzSource {
    data: Vec<u8>,
}

impl PositionedReader for FuzzSource {
    fn read_at(&self, offset: u64, len: usize) -> Result<Vec<u8>, CoreError> {
        let start = usize::try_from(offset.min(self.data.len() as u64)).unwrap_or(self.data.len());
        let end = start.saturating_add(len).min(self.data.len());
        Ok(self.data[start..end].to_vec())
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 6 {
        return;
    }
    let max_fetch = usize::from(u16::from_le_bytes([data[0], data[1]])) + 1;
    let max_total = u64::from(u32::from_le_bytes([data[2], data[3], data[4], data[5]]));
    let payload = &data[6..];
    let budget = Arc::new(FetchBudget::new(max_fetch, max_total));
    let source: Arc<dyn PositionedReader> = Arc::new(FuzzSource {
        data: payload.to_vec(),
    });
    let bounded: Arc<dyn PositionedReader> =
        Arc::new(BoundedPositionedReader::new(source, Arc::clone(&budget)));

    let _ = parse_slab_record_table(&*bounded);
    let _ = bounded.read_at(u64::from(data[0]) * PAGED_PAGE_SIZE, usize::from(data[1]));
    if let Ok(slab) = PagedSlab::open(Arc::clone(&bounded)) {
        let _ = slab.byte_len();
        let _ = slab.drop_records().len();
        let _ = slab.read_at(0, usize::from(data[0]) % 4096);
    }
});
