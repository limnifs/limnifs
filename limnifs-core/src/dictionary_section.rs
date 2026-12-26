//! Dictionary section manifest module.
//!
//! Stores trained compression dictionaries (currently ZSTD) so the
//! reader can reconstruct dict-aided decompression without external
//! configuration. Each dictionary is keyed by a `dict_id` (0..254)
//! that [`DropRecord::dict_id`][crate::drop_record::DropRecord] references.
//!
//! ## Wire format — version 1 (inline bytes)
//!
//! ```text
//! +---+---+---+---+---+
//! | version (1) = 1 | dict_count (1) |
//! +---+---+---+---+---+
//! per dict:
//!   codec_id (1) | class_id (1) | dict_len (4 LE) | dict_data (dict_len)
//! ```
//!
//! ## Wire format — version 2 (content-addressed, issue #533)
//!
//! ```text
//! | version (1) = 2 | dict_count (1) |
//! per dict: codec_id (1) | class_id (1) | drop_id (32)      // no inline bytes
//! ```
//!
//! Version 2 stores each dictionary as a normal content-addressed drop
//! in a slab: plaintext = the dictionary bytes, `DropId = BLAKE3(bytes)`,
//! STORE representation, `dict_id = NO_DICT` (so it decodes standalone).
//! The section is an index of drop ids; the commitment is transitive —
//! `ManifestRoot → slab_index → SlabId → slab bytes → dictionary drop
//! record → DropId → BLAKE3(dictionary bytes)` — and is verified when
//! the drop is read ([`resolve_dictionary_entries`] /
//! [`install_dictionaries`]). Tampering the dictionary bytes fails the
//! `DropId` check; swapping two entries' drop ids makes the dict-aided
//! drops decode against the wrong dictionary and fail their own
//! `DropId` verification. Version 1 stays readable; readers switch on
//! the version byte and unknown versions fail closed.

use std::collections::HashMap;

use limnifs_format::DropId;

use crate::cursor::ManifestCursor;
use crate::error::CoreError;
use crate::merkle::hash_section;
use crate::slab_store::SlabStore;

pub const DICTIONARY_SECTION_VERSION: u8 = 1;
/// Section version 2: dictionary entries reference content-addressed
/// drops by [`DropId`] instead of carrying inline bytes.
pub const DICTIONARY_SECTION_VERSION_V2: u8 = 2;
const MAX_DICT_COUNT: u8 = 255;
const MAX_DICT_SIZE: u32 = 1024 * 1024;

/// Sentinel `dict_id` meaning "no dictionary". Matches the default
/// `dict_id` in [`crate::drop_record::DropRecord`].
pub const NO_DICT: u8 = 0xFF;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DictionarySection {
    pub version: u8,
    pub dicts: Vec<Dictionary>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dictionary {
    pub codec_id: u8,
    pub class_id: u8,
    pub data: Vec<u8>,
}

/// One dictionary entry in a version-2 section: the dictionary's bytes
/// live in a normal content-addressed drop whose `DropId` is `BLAKE3`
/// over those bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DictionaryRef {
    pub codec_id: u8,
    pub class_id: u8,
    pub drop_id: [u8; 32],
}

/// Parsed dictionary section of either wire version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedDictionarySection {
    /// Version 1: dictionaries stored inline in the manifest.
    Inline(DictionarySection),
    /// Version 2: dictionaries stored as content-addressed drops.
    ByDropId(Vec<DictionaryRef>),
}

/// Version-agnostic view of one dictionary entry, returned by
/// [`ParsedDictionarySection::entry`] / [`ParsedDictionarySection::entries`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DictionaryEntry<'a> {
    /// Version 1: `data` holds the inline dictionary bytes.
    Inline {
        codec_id: u8,
        class_id: u8,
        data: &'a [u8],
    },
    /// Version 2: `drop_id` names the dictionary drop.
    ByDropId {
        codec_id: u8,
        class_id: u8,
        drop_id: &'a [u8; 32],
    },
}

impl ParsedDictionarySection {
    /// The wire version this section was parsed from (1 or 2).
    #[must_use]
    pub fn version(&self) -> u8 {
        match self {
            Self::Inline(section) => section.version,
            Self::ByDropId(_) => DICTIONARY_SECTION_VERSION_V2,
        }
    }

    /// Number of dictionary entries.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Inline(section) => section.dicts.len(),
            Self::ByDropId(dicts) => dicts.len(),
        }
    }

    /// True when the section carries no dictionary entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Shared accessor: entry `index` as a version-agnostic
    /// [`DictionaryEntry`], or `None` when out of range.
    #[must_use]
    pub fn entry(&self, index: usize) -> Option<DictionaryEntry<'_>> {
        match self {
            Self::Inline(section) => section.dicts.get(index).map(|d| DictionaryEntry::Inline {
                codec_id: d.codec_id,
                class_id: d.class_id,
                data: &d.data,
            }),
            Self::ByDropId(dicts) => dicts.get(index).map(|d| DictionaryEntry::ByDropId {
                codec_id: d.codec_id,
                class_id: d.class_id,
                drop_id: &d.drop_id,
            }),
        }
    }

    /// Every entry in section order.
    #[must_use]
    pub fn entries(&self) -> Vec<DictionaryEntry<'_>> {
        (0..self.len()).filter_map(|i| self.entry(i)).collect()
    }
}

fn parse_v1_entries(cursor: &mut ManifestCursor<'_>) -> Result<Vec<Dictionary>, CoreError> {
    let dict_count = cursor.read_u8()?;
    let mut dicts = Vec::with_capacity(usize::from(dict_count));

    for _ in 0..dict_count {
        let codec_id = cursor.read_u8()?;
        let class_id = cursor.read_u8()?;
        let dict_len = cursor.read_u32_le()?;
        if dict_len > MAX_DICT_SIZE {
            return Err(CoreError::Corrupt {
                reason: format!("dictionary len {dict_len} exceeds cap {MAX_DICT_SIZE}"),
            });
        }
        let data = cursor
            .read_n(usize::try_from(dict_len).unwrap_or(0))?
            .to_vec();
        dicts.push(Dictionary {
            codec_id,
            class_id,
            data,
        });
    }

    Ok(dicts)
}

fn parse_v2_entries(cursor: &mut ManifestCursor<'_>) -> Result<Vec<DictionaryRef>, CoreError> {
    let dict_count = cursor.read_u8()?;
    let mut dicts = Vec::with_capacity(usize::from(dict_count));

    for _ in 0..dict_count {
        let codec_id = cursor.read_u8()?;
        let class_id = cursor.read_u8()?;
        let bytes = cursor.read_n(32)?;
        let mut drop_id = [0u8; 32];
        drop_id.copy_from_slice(bytes);
        dicts.push(DictionaryRef {
            codec_id,
            class_id,
            drop_id,
        });
    }

    Ok(dicts)
}

/// Parse a **version-1** (inline) dictionary section.
///
/// Version 2 sections are rejected by this parser with
/// [`CoreError::UnsupportedFeature`] (the pre-v2 behaviour); use
/// [`parse_dictionary_section_any`] to parse either version.
///
/// # Errors
/// [`CoreError::UnsupportedFeature`] for any version other than 1,
/// [`CoreError::Corrupt`] for a dictionary longer than the 1 MiB cap,
/// and [`CoreError::TooShort`] on truncated input.
pub fn parse_dictionary_section(
    cursor: &mut ManifestCursor<'_>,
) -> Result<DictionarySection, CoreError> {
    let section_version = cursor.read_u8()?;
    if section_version != DICTIONARY_SECTION_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "dictionary_section version {section_version} (supported: {DICTIONARY_SECTION_VERSION})"
            ),
        });
    }
    let dicts = parse_v1_entries(cursor)?;
    Ok(DictionarySection {
        version: section_version,
        dicts,
    })
}

/// Parse a dictionary section of either wire version: version 1
/// (inline bytes) or version 2 (content-addressed drop ids). Unknown
/// versions fail closed with [`CoreError::UnsupportedFeature`].
///
/// # Errors
/// [`CoreError::UnsupportedFeature`] for a version other than 1 or 2,
/// [`CoreError::Corrupt`] for a version-1 dictionary longer than the
/// 1 MiB cap, and [`CoreError::TooShort`] on truncated input.
pub fn parse_dictionary_section_any(
    cursor: &mut ManifestCursor<'_>,
) -> Result<ParsedDictionarySection, CoreError> {
    let section_version = cursor.read_u8()?;
    match section_version {
        DICTIONARY_SECTION_VERSION => {
            let dicts = parse_v1_entries(cursor)?;
            Ok(ParsedDictionarySection::Inline(DictionarySection {
                version: section_version,
                dicts,
            }))
        }
        DICTIONARY_SECTION_VERSION_V2 => {
            let dicts = parse_v2_entries(cursor)?;
            Ok(ParsedDictionarySection::ByDropId(dicts))
        }
        other => Err(CoreError::UnsupportedFeature {
            feature: format!(
                "dictionary_section version {other} (supported: {DICTIONARY_SECTION_VERSION}, {DICTIONARY_SECTION_VERSION_V2})"
            ),
        }),
    }
}

/// Encode a version-1 (inline) dictionary section. Writes the version
/// byte from [`DICTIONARY_SECTION_VERSION`] regardless of
/// `section.version`.
pub fn encode_dictionary_section(section: &DictionarySection, out: &mut Vec<u8>) {
    out.push(DICTIONARY_SECTION_VERSION);
    let count = u8::try_from(section.dicts.len()).unwrap_or(MAX_DICT_COUNT);
    out.push(count);

    for dict in &section.dicts {
        out.push(dict.codec_id);
        out.push(dict.class_id);
        let len = u32::try_from(dict.data.len()).unwrap_or(MAX_DICT_SIZE);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&dict.data);
    }
}

/// Encode a version-2 (content-addressed) dictionary section:
/// `[version: u8 = 2][dict_count: u8]` then per dictionary
/// `[codec_id: u8][class_id: u8][drop_id: 32]`.
pub fn encode_dictionary_section_v2(dicts: &[DictionaryRef], out: &mut Vec<u8>) {
    out.push(DICTIONARY_SECTION_VERSION_V2);
    let count = u8::try_from(dicts.len()).unwrap_or(MAX_DICT_COUNT);
    out.push(count);

    for dict in dicts {
        out.push(dict.codec_id);
        out.push(dict.class_id);
        out.extend_from_slice(&dict.drop_id);
    }
}

/// Resolve every entry of `section` to inline dictionary bytes.
///
/// Version-1 entries are inline and pass through unchanged.
/// Version-2 entries name a dictionary drop: `lookup` must decode that
/// drop from the loaded slab store (the dictionary drop is a standalone
/// `NO_DICT` drop), and the plaintext is then verified against the
/// entry's `drop_id` — `BLAKE3(plaintext) == drop_id`. A missing drop,
/// a decode failure, or a hash mismatch fails closed with
/// [`CoreError::Corrupt`].
///
/// # Errors
/// [`CoreError::Corrupt`] when a version-2 dictionary drop is missing,
/// cannot be decoded, or fails its `DropId` verification; decode
/// errors from `lookup` are propagated wrapped with drop context.
pub fn resolve_dictionary_entries(
    section: &ParsedDictionarySection,
    lookup: &dyn Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>>,
) -> Result<Vec<Dictionary>, CoreError> {
    let mut out = Vec::with_capacity(section.len());
    for entry in section.entries() {
        match entry {
            DictionaryEntry::Inline {
                codec_id,
                class_id,
                data,
            } => out.push(Dictionary {
                codec_id,
                class_id,
                data: data.to_vec(),
            }),
            DictionaryEntry::ByDropId {
                codec_id,
                class_id,
                drop_id,
            } => {
                let label = format!(
                    "dictionary drop {} (codec 0x{codec_id:02X}, class {class_id})",
                    DropId::from_bytes(*drop_id).to_text()
                );
                let bytes = match lookup(drop_id) {
                    Some(Ok(bytes)) => bytes,
                    Some(Err(e)) => {
                        return Err(CoreError::Corrupt {
                            reason: format!("{label}: decode failed: {e}"),
                        });
                    }
                    None => {
                        return Err(CoreError::Corrupt {
                            reason: format!("{label}: not present in any slab"),
                        });
                    }
                };
                let actual = hash_section(&bytes);
                if actual != *drop_id {
                    return Err(CoreError::Corrupt {
                        reason: format!(
                            "{label}: commitment mismatch — BLAKE3(plaintext) = {}, section entry references {}",
                            DropId::from_bytes(actual).to_text(),
                            DropId::from_bytes(*drop_id).to_text(),
                        ),
                    });
                }
                out.push(Dictionary {
                    codec_id,
                    class_id,
                    data: bytes,
                });
            }
        }
    }
    Ok(out)
}

/// Resolve `section` against `store` and install the dictionaries
/// (`dict_id` = `class_id` → dictionary bytes) into it.
///
/// Version-2 entries are resolved through `store` itself, so the store
/// must already be loaded when this runs. A dictionary drop carries
/// `dict_id = NO_DICT` and decodes standalone, so no dictionaries need
/// to be installed beforehand. Version-1 entries install unchanged.
///
/// # Errors
/// Fails closed with [`CoreError::Corrupt`] when a version-2 dictionary
/// drop is missing, cannot be decoded, or fails its `DropId`
/// verification.
pub fn install_dictionaries(
    store: &mut SlabStore,
    section: &ParsedDictionarySection,
) -> Result<(), CoreError> {
    let entries = resolve_dictionary_entries(section, &|drop_id| store.plaintext_for(drop_id))?;
    let map: HashMap<u8, Vec<u8>> = entries.into_iter().map(|d| (d.class_id, d.data)).collect();
    store.set_dictionaries(map);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let original = DictionarySection {
            version: DICTIONARY_SECTION_VERSION,
            dicts: vec![
                Dictionary {
                    codec_id: 0x02, // ZSTD
                    class_id: 0x00, // text
                    data: vec![0x42; 1024],
                },
                Dictionary {
                    codec_id: 0x02,
                    class_id: 0x01, // code
                    data: vec![0x55; 512],
                },
            ],
        };
        let mut encoded = Vec::new();
        encode_dictionary_section(&original, &mut encoded);

        let mut cursor = ManifestCursor::new(&encoded);
        let parsed = parse_dictionary_section(&mut cursor).expect("parse");
        assert_eq!(parsed, original);
    }

    #[test]
    fn round_trip_empty() {
        let original = DictionarySection {
            version: DICTIONARY_SECTION_VERSION,
            dicts: vec![],
        };
        let mut encoded = Vec::new();
        encode_dictionary_section(&original, &mut encoded);

        let mut cursor = ManifestCursor::new(&encoded);
        let parsed = parse_dictionary_section(&mut cursor).expect("parse");
        assert_eq!(parsed, original);
    }

    #[test]
    fn rejects_oversized_dict() {
        let mut encoded = vec![DICTIONARY_SECTION_VERSION, 1, 0x02, 0x00];
        encoded.extend_from_slice(&(MAX_DICT_SIZE + 1).to_le_bytes());
        let mut cursor = ManifestCursor::new(&encoded);
        assert!(parse_dictionary_section(&mut cursor).is_err());
    }

    #[test]
    fn no_dict_sentinel() {
        assert_eq!(NO_DICT, 0xFF);
    }

    #[test]
    fn v2_round_trip() {
        let dicts = vec![
            DictionaryRef {
                codec_id: 0x02,
                class_id: 0x00,
                drop_id: [0x11; 32],
            },
            DictionaryRef {
                codec_id: 0x02,
                class_id: 0x01,
                drop_id: [0x22; 32],
            },
        ];
        let mut encoded = Vec::new();
        encode_dictionary_section_v2(&dicts, &mut encoded);
        assert_eq!(encoded.len(), 2 + dicts.len() * 34);
        assert_eq!(encoded[0], DICTIONARY_SECTION_VERSION_V2);

        let mut cursor = ManifestCursor::new(&encoded);
        let parsed = parse_dictionary_section_any(&mut cursor).expect("parse v2");
        assert_eq!(parsed, ParsedDictionarySection::ByDropId(dicts));
        assert_eq!(parsed.version(), 2);
        assert_eq!(parsed.len(), 2);
        assert_eq!(cursor.position(), encoded.len());

        // The v1-only parser rejects a v2 section fail-closed.
        let mut cursor = ManifestCursor::new(&encoded);
        let err = parse_dictionary_section(&mut cursor).expect_err("v1 parser rejects v2");
        assert!(matches!(err, CoreError::UnsupportedFeature { .. }));
    }

    #[test]
    fn v2_round_trip_empty() {
        let mut encoded = Vec::new();
        encode_dictionary_section_v2(&[], &mut encoded);
        assert_eq!(encoded, vec![DICTIONARY_SECTION_VERSION_V2, 0]);
        let mut cursor = ManifestCursor::new(&encoded);
        let parsed = parse_dictionary_section_any(&mut cursor).expect("parse");
        assert!(parsed.is_empty(), "empty section parses with no dicts");
        assert_eq!(parsed.version(), 2);
    }

    #[test]
    fn v2_truncated_fails() {
        let dicts = vec![DictionaryRef {
            codec_id: 0x02,
            class_id: 0x00,
            drop_id: [0x33; 32],
        }];
        let mut encoded = Vec::new();
        encode_dictionary_section_v2(&dicts, &mut encoded);
        encoded.truncate(encoded.len() - 1);
        let mut cursor = ManifestCursor::new(&encoded);
        assert!(parse_dictionary_section_any(&mut cursor).is_err());
    }

    #[test]
    fn any_parses_v1_unchanged() {
        let original = DictionarySection {
            version: DICTIONARY_SECTION_VERSION,
            dicts: vec![Dictionary {
                codec_id: 0x02,
                class_id: 0x00,
                data: vec![0x42; 64],
            }],
        };
        let mut encoded = Vec::new();
        encode_dictionary_section(&original, &mut encoded);

        let mut cursor = ManifestCursor::new(&encoded);
        let parsed = parse_dictionary_section_any(&mut cursor).expect("parse v1");
        assert_eq!(parsed, ParsedDictionarySection::Inline(original));
        assert_eq!(parsed.version(), 1);
        assert_eq!(parsed.len(), 1);
        assert_eq!(cursor.position(), encoded.len());

        // Shared accessor view.
        let entries = parsed.entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0],
            DictionaryEntry::Inline {
                codec_id: 0x02,
                class_id: 0x00,
                data: &vec![0x42; 64],
            }
        );
    }

    #[test]
    fn unknown_version_fails_closed() {
        for version in [0u8, 3, 255] {
            let encoded = vec![version, 0];
            let mut cursor = ManifestCursor::new(&encoded);
            let err = parse_dictionary_section_any(&mut cursor).expect_err("unknown version");
            assert!(
                matches!(err, CoreError::UnsupportedFeature { .. }),
                "version {version} must fail closed"
            );
        }
    }

    #[test]
    fn resolve_v1_passes_inline_bytes_through() {
        let section = ParsedDictionarySection::Inline(DictionarySection {
            version: DICTIONARY_SECTION_VERSION,
            dicts: vec![Dictionary {
                codec_id: 0x02,
                class_id: 0x00,
                data: vec![0xAB; 16],
            }],
        });
        let resolved = resolve_dictionary_entries(&section, &|_| {
            panic!("v1 sections must not consult the slab store")
        })
        .expect("resolve v1");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].class_id, 0);
        assert_eq!(resolved[0].codec_id, 0x02);
        assert_eq!(resolved[0].data, vec![0xAB; 16]);
    }

    #[test]
    fn resolve_v2_verifies_drop_id() {
        let dict_bytes = b"a trained dictionary".to_vec();
        let drop_id = hash_section(&dict_bytes);
        let section = ParsedDictionarySection::ByDropId(vec![DictionaryRef {
            codec_id: 0x02,
            class_id: 0x01,
            drop_id,
        }]);

        // Good lookup: bytes hash to the referenced drop id.
        let resolved = resolve_dictionary_entries(&section, &|id| {
            assert_eq!(id, &drop_id);
            Some(Ok(dict_bytes.clone()))
        })
        .expect("resolve v2");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].class_id, 0x01);
        assert_eq!(resolved[0].data, dict_bytes);

        // Tampered bytes: hash mismatch fails closed.
        let err = resolve_dictionary_entries(&section, &|_| Some(Ok(b"tampered".to_vec())))
            .expect_err("tampered dictionary must fail");
        let CoreError::Corrupt { reason } = err else {
            panic!("expected Corrupt, got {err:?}");
        };
        assert!(
            reason.contains("commitment mismatch"),
            "unexpected reason: {reason}"
        );

        // Missing drop fails closed.
        let err = resolve_dictionary_entries(&section, &|_| None).expect_err("missing drop");
        assert!(matches!(err, CoreError::Corrupt { .. }));
    }
}
