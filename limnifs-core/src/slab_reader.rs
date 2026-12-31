//! Slab reader — locates and extracts a drop's plaintext from a slab.
//!
//! The slab layout (spec §3.1) is:
//!
//! ```text
//! +---------------------------------+
//! | SlabHeader (fixed, 56 bytes)    |
//! +---------------------------------+
//! | DropRecord[0..n]                |   ← 48 bytes each
//! +---------------------------------+
//! | SolidWindow[0..m]               |   ← concatenated drop plaintexts
//! +---------------------------------+
//! | ECShards (optional)             |
//! +---------------------------------+
//! ```
//!
//! The slab header does not carry an explicit `drop_count`; readers
//! derive it by walking records until the cursor would enter the
//! solid window. The stop condition for a store-codec slab (the only
//! kind the v0.1 writer emits) is:
//!
//! ```text
//! cursor_position + Σ plaintext_len_so_far == total_length
//! ```
//!
//! At that point the remaining bytes are the solid window, and each
//! record's `(offset_in_window, len_in_window)` is an absolute byte
//! range inside it.

use crate::cursor::ManifestCursor;
use crate::drop_record::{parse_drop_record, DropRecord, DROP_RECORD_LEN};
use crate::error::CoreError;
use crate::slab::{parse_slab_header, SlabHeader};

/// Parsed slab: header + drop records + view onto the solid window.
///
/// `bytes` borrows the underlying slab buffer for lifetime `'a`. The
/// `plaintext_for` accessor returns slices that borrow from `bytes`,
/// so callers can keep those slices around as long as the slab buffer
/// itself stays alive.
#[derive(Debug, Clone)]
pub struct SlabView<'a> {
    bytes: &'a [u8],
    header: SlabHeader,
    drop_records: Vec<DropRecord>,
    solid_window_start: usize,
}

impl SlabView<'_> {
    /// The slab header.
    #[must_use]
    pub const fn header(&self) -> SlabHeader {
        self.header
    }

    /// All drop records in this slab, in declaration order.
    #[must_use]
    pub fn drop_records(&self) -> &[DropRecord] {
        &self.drop_records
    }

    /// Byte offset where the solid window begins (i.e. immediately
    /// after the last drop record). Useful for diagnostics.
    #[must_use]
    pub const fn solid_window_offset(&self) -> usize {
        self.solid_window_start
    }

    /// Find a drop record by its `DropId`. Linear scan.
    #[must_use]
    pub fn find_record(&self, drop_id: &[u8; 32]) -> Option<&DropRecord> {
        self.drop_records
            .iter()
            .find(|r| r.drop_id.as_bytes() == drop_id)
    }

    /// Return the plaintext bytes for `drop_id`, or `None` if no drop
    /// in this slab carries that id.
    ///
    /// Supports both store (0x00) and LZ4 (0x01) codecs. LZ4 drops
    /// are decompressed on read. Non-plaintext AEADs and non-zero
    /// `solid_window_index` are still rejected (v0.1 limitations).
    ///
    /// Returns owned bytes (not a borrowed slice) because LZ4
    /// decompression produces new data that does not live in the slab
    /// buffer.
    ///
    /// # Errors
    ///
    /// - [`CoreError::UnsupportedFeature`] if the drop uses an unknown
    ///   codec, a non-plaintext AEAD, or a non-zero `solid_window_index`.
    /// - [`CoreError::Corrupt`] if the slice would extend past the slab
    ///   or decompression fails.
    #[must_use]
    pub fn plaintext_for(&self, drop_id: &[u8; 32]) -> Option<Result<Vec<u8>, CoreError>> {
        self.plaintext_for_with_dict_lookup(drop_id, &|_| None)
    }

    /// Same as [`plaintext_for`](Self::plaintext_for) but with a
    /// callback to resolve `dict_id` → dictionary bytes. Used by
    /// `SlabStore` when the manifest's `dictionary_section` is
    /// populated. For drops with `dict_id == NO_DICT` (0xFF), the
    /// callback is not consulted.
    ///
    /// The callback returns the raw dictionary bytes for the given
    /// dict_id, or `None` if the dict is unknown (which makes the
    /// drop undecodable).
    #[must_use]
    pub fn plaintext_for_with_dict_lookup(
        &self,
        drop_id: &[u8; 32],
        dict_lookup: &dyn Fn(u8) -> Option<Vec<u8>>,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        self.plaintext_for_with_lookups(drop_id, dict_lookup, &|_| None)
    }

    /// [`SlabView::plaintext_for_with_dict_lookup`] plus a base-drop
    /// lookup for base-referenced codecs (`ml-tensor-delta`, #656).
    pub fn plaintext_for_with_lookups(
        &self,
        drop_id: &[u8; 32],
        dict_lookup: &dyn Fn(u8) -> Option<Vec<u8>>,
        base_lookup: &dyn Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>>,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        let record = self.find_record(drop_id)?;
        if let Err(e) = check_drop_readable(record) {
            return Some(Err(e));
        }
        let offset = usize::try_from(record.offset_in_window).ok()?;
        let len = usize::try_from(record.len_in_window).ok()?;
        let start = self.solid_window_start.checked_add(offset)?;
        let end = start.checked_add(len)?;
        if end > self.bytes.len() {
            return Some(Err(CoreError::Corrupt {
                reason: format!(
                    "drop range [{start}..{end}] extends past slab length {}",
                    self.bytes.len()
                ),
            }));
        }
        Some(decode_drop_bytes(
            record,
            &self.bytes[start..end],
            dict_lookup,
            base_lookup,
        ))
    }

    /// Decompress only the plaintext bytes at `[off, off+len)` of
    /// `drop_id`.
    ///
    /// Seekable (slab v2) drops decode only the covering container
    /// frames — a cold 8 KiB window costs at most one 256 KiB frame.
    /// Non-seekable drops decode the full payload and slice (the
    /// caller-side cache makes repeat windows cheap; see
    /// `crate::slab_cache`).
    ///
    /// Returns `None` if no drop in this slab carries that id.
    /// `off + len` beyond the drop's plaintext is `Corrupt`.
    #[must_use]
    pub fn plaintext_range(
        &self,
        drop_id: &[u8; 32],
        off: u64,
        len: usize,
    ) -> Option<Result<Vec<u8>, CoreError>> {
        let record = self.find_record(drop_id)?;
        if record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0 {
            let (offset, end) = match self.drop_window_bounds(record) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let raw = &self.bytes[offset..end];
            return Some(crate::seekable::decode_seekable_range(
                record.representation.codec,
                raw,
                off,
                len,
            ));
        }
        // Non-seekable: full decode + slice.
        let plaintext = self.plaintext_for(drop_id)?;
        Some(match plaintext {
            Ok(bytes) => {
                let total = bytes.len() as u64;
                if off > total || off + len as u64 > total {
                    Err(CoreError::Corrupt {
                        reason: format!(
                            "drop range [{off}, {}) outside plaintext length {total}",
                            off + len as u64
                        ),
                    })
                } else {
                    Ok(bytes[off as usize..off as usize + len].to_vec())
                }
            }
            Err(e) => Err(e),
        })
    }

    /// Resolve a record's byte range inside the slab buffer.
    fn drop_window_bounds(&self, record: &DropRecord) -> Result<(usize, usize), CoreError> {
        let offset = usize::try_from(record.offset_in_window).map_err(|_| CoreError::Corrupt {
            reason: "drop offset_in_window exceeds usize".into(),
        })?;
        let len = usize::try_from(record.len_in_window).map_err(|_| CoreError::Corrupt {
            reason: "drop len_in_window exceeds usize".into(),
        })?;
        let start =
            self.solid_window_start
                .checked_add(offset)
                .ok_or_else(|| CoreError::Corrupt {
                    reason: "drop window start overflows usize".into(),
                })?;
        let end = start.checked_add(len).ok_or_else(|| CoreError::Corrupt {
            reason: "drop window end overflows usize".into(),
        })?;
        if end > self.bytes.len() {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "drop range [{start}..{end}] extends past slab length {}",
                    self.bytes.len()
                ),
            });
        }
        Ok((start, end))
    }
}

/// The record-level readability gates every drop reader applies before
/// locating bytes: a non-plaintext AEAD and a non-zero
/// `solid_window_index` are post-v0.1 features. Shared by
/// [`SlabView`] (byte-slice slabs) and
/// [`crate::paged_slab::PagedSlab`] (positioned-reader slabs) so the
/// two never drift.
pub(crate) fn check_drop_readable(record: &DropRecord) -> Result<(), CoreError> {
    if record.representation.aead != 0x00 {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "drop aead 0x{:02X} (only plaintext/0x00 supported in v0.1)",
                record.representation.aead
            ),
        });
    }
    if record.solid_window_index != 0 {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "solid_window_index {} (only single-window slabs supported in v0.1)",
                record.solid_window_index
            ),
        });
    }
    Ok(())
}

/// Decode the located bytes of one drop: the codec dispatch — the
/// seekable path for [`crate::seekable::DROP_FLAG_SEEKABLE`] records,
/// the dictionary-aware ZSTD path when the record names a `dict_id`.
/// Shared by [`SlabView`] and [`crate::paged_slab::PagedSlab`].
pub(crate) fn decode_drop_bytes(
    record: &DropRecord,
    raw: &[u8],
    dict_lookup: &dyn Fn(u8) -> Option<Vec<u8>>,
    base_lookup: &dyn Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>>,
) -> Result<Vec<u8>, CoreError> {
    if record.flags & crate::seekable::DROP_FLAG_SEEKABLE != 0 {
        if record.dict_id != crate::drop_record::NO_DICT {
            return Err(CoreError::UnsupportedFeature {
                feature: "seekable drop with trained dictionary (not combinable)".into(),
            });
        }
        return crate::seekable::decode_seekable(
            record.representation.codec,
            raw,
            record.plaintext_len,
        );
    }
    if record.dict_id == crate::drop_record::NO_DICT {
        crate::codec::decompress_with_base(
            record.representation.codec,
            raw,
            record.plaintext_len,
            base_lookup,
        )
    } else {
        // Dictionary-compressed drop: resolve the dictionary entry
        // (trained ZSTD dictionary or warm-start prefix view) and use
        // the codec's dictionary decode path.
        let Some(dict_bytes) = dict_lookup(record.dict_id) else {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "drop references dict_id 0x{:02X} but no dictionary_section provided or resolvable prefix source",
                    record.dict_id
                ),
            });
        };
        crate::codec::decompress_with_resolved_dictionary(
            record.representation.codec,
            raw,
            record.plaintext_len,
            &dict_bytes,
        )
    }
}

/// Parse a slab into a [`SlabView`] that exposes drop records and
/// plaintext lookups.
///
/// Walks every drop record to derive the solid-window boundary. Only
/// store-codec plaintext slabs (the kind the v0.1 writer emits) are
/// supported; a slab whose records' `plaintext_len` values do not sum
/// to the trailing byte count is rejected as `Corrupt`.
///
/// # Errors
///
/// - Inherits errors from [`parse_slab_header`] and [`parse_drop_record`].
/// - [`CoreError::Corrupt`] if the drop-record / solid-window boundary
///   cannot be derived consistently.
pub fn parse_slab(bytes: &[u8]) -> Result<SlabView<'_>, CoreError> {
    let mut cursor = ManifestCursor::new(bytes);
    let header = parse_slab_header(&mut cursor)?;
    let total_length = usize::try_from(header.total_length).map_err(|_| CoreError::Corrupt {
        reason: format!("slab total_length {} exceeds usize", header.total_length),
    })?;
    if total_length != bytes.len() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "slab total_length {total_length} does not match buffer length {}",
                bytes.len()
            ),
        });
    }

    let mut drop_records: Vec<DropRecord> = Vec::new();
    let mut window_len_sum: u64 = 0;
    loop {
        let cursor_pos = u64::try_from(cursor.position()).map_err(|_| CoreError::Corrupt {
            reason: format!("slab cursor position {} exceeds u64", cursor.position()),
        })?;
        let remaining_after_cursor =
            header
                .total_length
                .checked_sub(cursor_pos)
                .ok_or_else(|| CoreError::Corrupt {
                    reason: format!(
                        "slab cursor position {cursor_pos} past total_length {}",
                        header.total_length
                    ),
                })?;
        if remaining_after_cursor == window_len_sum {
            break;
        }
        if remaining_after_cursor < window_len_sum {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "slab drop records overran solid window: cursor_pos={cursor_pos}, window_sum={window_len_sum}, total_length={}",
                    header.total_length
                ),
            });
        }
        let trailing = remaining_after_cursor - window_len_sum;
        if trailing < u64::try_from(DROP_RECORD_LEN).unwrap_or(u64::MAX) {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "slab has {trailing} trailing bytes that are neither a full drop record ({DROP_RECORD_LEN}B) nor accounted for by the solid window"
                ),
            });
        }
        let record = parse_drop_record(&mut cursor, &header)?;
        window_len_sum = window_len_sum
            .checked_add(u64::from(record.len_in_window))
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!(
                    "slab drop len_in_window sum overflow at record {}",
                    drop_records.len()
                ),
            })?;
        drop_records.push(record);
    }

    let solid_window_start = cursor.position();
    Ok(SlabView {
        bytes,
        header,
        drop_records,
        solid_window_start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slab::SLAB_HEADER_LEN;
    use limnifs_format::DropId;

    fn make_slab(drops: &[(&[u8; 32], &[u8])]) -> Vec<u8> {
        let mut drop_records = Vec::new();
        let mut solid_window = Vec::new();
        for (id, plaintext) in drops {
            let plaintext_len = u32::try_from(plaintext.len()).unwrap();
            let offset_in_window = u32::try_from(solid_window.len()).unwrap();
            drop_records.extend_from_slice(*id);
            drop_records.extend_from_slice(&plaintext_len.to_le_bytes());
            drop_records.extend_from_slice(&[0x00, 0x00, 0x00]); // representation: store, plaintext, no EC
            drop_records.push(0x00); // solid_window_index
            drop_records.extend_from_slice(&offset_in_window.to_le_bytes());
            drop_records.extend_from_slice(&plaintext_len.to_le_bytes());
            drop_records.push(crate::drop_record::NO_DICT); // dict_id: no dictionary
            drop_records.push(0x00); // flags
            solid_window.extend_from_slice(plaintext);
        }
        let slab_content = [&drop_records[..], &solid_window[..]].concat();
        let total_length = u64::try_from(SLAB_HEADER_LEN + slab_content.len()).unwrap();
        let mut bytes = Vec::with_capacity(usize::try_from(total_length).expect("fits usize"));
        bytes.extend_from_slice(b"LIM1");
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes()); // ordinal
        bytes.extend_from_slice(&[0u8; 32]); // hash
        bytes.extend_from_slice(&total_length.to_le_bytes());
        bytes.push(0x00); // ec_descriptor
        bytes.push(0x00); // crypto_hint
        bytes.extend_from_slice(&slab_content);
        bytes
    }

    #[test]
    fn parses_empty_slab() {
        let bytes = make_slab(&[]);
        let view = parse_slab(&bytes).expect("empty slab parses");
        assert_eq!(view.drop_records().len(), 0);
    }

    #[test]
    fn parses_single_drop() {
        let id = [0xAA; 32];
        let plaintext = b"hello world";
        let bytes = make_slab(&[(&id, plaintext)]);
        let view = parse_slab(&bytes).expect("single-drop slab parses");
        assert_eq!(view.drop_records().len(), 1);
        let got = view
            .plaintext_for(&id)
            .expect("drop present")
            .expect("store codec ok");
        assert_eq!(got, plaintext);
    }

    #[test]
    fn parses_multiple_drops() {
        let id1 = [0x11; 32];
        let id2 = [0x22; 32];
        let id3 = [0x33; 32];
        let p1 = b"first drop plaintext";
        let p2 = b"second";
        let p3 = b"third drop is longer than the others combined";
        let bytes = make_slab(&[(&id1, p1), (&id2, p2), (&id3, p3)]);
        let view = parse_slab(&bytes).expect("multi-drop slab parses");
        assert_eq!(view.drop_records().len(), 3);
        assert_eq!(
            view.plaintext_for(&id1)
                .expect("drop 1 present")
                .expect("store codec ok"),
            p1
        );
        assert_eq!(
            view.plaintext_for(&id2)
                .expect("drop 2 present")
                .expect("store codec ok"),
            p2
        );
        assert_eq!(
            view.plaintext_for(&id3)
                .expect("drop 3 present")
                .expect("store codec ok"),
            p3
        );
    }

    #[test]
    fn missing_drop_returns_none() {
        let id = [0xAA; 32];
        let bytes = make_slab(&[(&id, b"data")]);
        let view = parse_slab(&bytes).expect("slab parses");
        let missing = DropId::from_bytes([0xBB; 32]);
        assert!(view.plaintext_for(missing.as_bytes()).is_none());
    }

    #[test]
    fn rejects_buffer_length_mismatch() {
        let id = [0xAA; 32];
        let mut bytes = make_slab(&[(&id, b"data")]);
        bytes.truncate(bytes.len() - 1);
        match parse_slab(&bytes) {
            Err(CoreError::Corrupt { reason }) => {
                assert!(
                    reason.contains("does not match buffer length"),
                    "got: {reason}"
                );
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn slab_from_writer_round_trips() {
        // Build a slab using the writer's encoding helper and verify
        // the reader can extract plaintexts.
        let id1 = [0x11; 32];
        let id2 = [0x22; 32];
        let p1 = vec![0xAB; 4096];
        let p2 = vec![0xCD; 1024];
        let bytes = make_slab(&[(&id1, &p1), (&id2, &p2)]);
        let view = parse_slab(&bytes).expect("writer-style slab parses");
        assert_eq!(view.drop_records().len(), 2);
        assert_eq!(
            view.plaintext_for(&id1)
                .expect("drop 1 present")
                .expect("ok"),
            &p1[..]
        );
        assert_eq!(
            view.plaintext_for(&id2)
                .expect("drop 2 present")
                .expect("ok"),
            &p2[..]
        );
    }

    /// #624: a warm-started drop decodes through the store-resolved
    /// prefix view exactly once. When a source's candidate-word set
    /// exceeds `MAX_WORDS`, the truncated words stay literal in the
    /// first view and become the second derivation's dictionary —
    /// `derive_prefix(xml-xform, view) != view`. Passing the derived
    /// view to `decompress_with_dictionary` (which derives again)
    /// produced a different preset dictionary and a corrupt-stream
    /// error; the resolved-entry path consumes the view as-is.
    #[test]
    fn warm_started_drop_decodes_with_resolved_prefix_view() {
        use crate::codec::{
            compress_with_prefix, decompress, derive_prefix, CodecTunables, CODEC_XML_XFORM,
        };
        // 20 000 distinct candidate words, each twice: the first
        // derivation keeps 16 384 (MAX_WORDS), the rest stay literal.
        let mut source = String::new();
        for i in 0..20_000u32 {
            let w = format!("w{i:07}");
            source.push_str(&w);
            source.push(' ');
            source.push_str(&w);
            source.push('\n');
        }
        let source = source.into_bytes();
        let view = derive_prefix(CODEC_XML_XFORM, &source).expect("xml view");
        assert_ne!(view, source);
        assert_ne!(
            derive_prefix(CODEC_XML_XFORM, &view).expect("second view"),
            view,
            "fixture must have a non-idempotent prefix view"
        );

        // A second group sharing the source's vocabulary and order,
        // with every 100th line perturbed: the prefix dictionary covers
        // almost all of the payload, so the warm-stream candidate wins
        // over the cold stream.
        let mut plain = String::new();
        for i in 0..20_000u32 {
            let w = format!("w{i:07}");
            plain.push_str(&w);
            if i % 100 == 0 {
                plain.push_str(" pad");
            }
            plain.push(' ');
            plain.push_str(&w);
            plain.push('\n');
        }
        let plain = plain.into_bytes();
        assert_ne!(plain, source);
        let tunables = CodecTunables {
            xz_level: 1,
            xz_dict_mb: 16,
            ..CodecTunables::default()
        };
        let compressed = compress_with_prefix(CODEC_XML_XFORM, &plain, &tunables, &source)
            .expect("warm compress");
        let plain_len = u32::try_from(plain.len()).expect("fits u32");
        assert!(
            decompress(CODEC_XML_XFORM, &compressed, plain_len).is_err(),
            "the fixture must select the warm (prefixed) stream candidate"
        );

        let record = DropRecord {
            drop_id: DropId::from_bytes([0x42; 32]),
            plaintext_len: plain_len,
            representation: limnifs_format::Representation::new(CODEC_XML_XFORM, 0, 0),
            solid_window_index: 0,
            offset_in_window: 0,
            len_in_window: u32::try_from(compressed.len()).expect("fits u32"),
            dict_id: 2,
            flags: 0,
        };
        let decoded = decode_drop_bytes(
            &record,
            &compressed,
            &|id| (id == 2).then(|| view.clone()),
            &|_| None,
        )
        .expect("warm drop decodes through the resolved prefix view");
        assert_eq!(decoded, plain);
    }
}
