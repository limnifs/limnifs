//! Slab hints section (spec §5.11, `bit-level/49-slab-hints.md`).
//!
//! Per-slab placement metadata that does not affect content identity:
//! storage class (hot/warm/cold), slab role (data/parity/manifest),
//! expected slab byte length, and an advisory placement note. Tiered
//! storage products use these hints to place slabs across providers
//! and tiers and to orchestrate cold restores.
//!
//! The section lives in the manifest's optional trailer, between the
//! dictionary section and delta linkage, and carries **no Merkle
//! slot**: two manifests differing only in hints share the same root,
//! and v1 readers (whose tail-anchored delta probe still finds delta
//! linkage at the manifest tail) skip the bytes entirely.

use crate::cursor::ManifestCursor;
use crate::error::CoreError;
use limnifs_format::SlabId;

/// Current layout version of this section.
pub const SLAB_HINTS_SECTION_VERSION: u8 = 1;

/// Feature-flag id declaring this section (optional, spec §14).
pub const FEATURE_FLAG_SLAB_HINTS: u16 = 0x0003;

/// Width of the fixed prefix (version byte + u32 LE count).
pub const PREFIX_LEN: usize = 5;

/// Width of the per-entry fixed part: slab_id (40) + class (1) +
/// role (1) + slab_len (8) + hint_len (1).
pub const ENTRY_FIXED_LEN: usize = 51;

/// Storage classes (advisory; readers MUST accept unknown values).
pub const STORAGE_CLASS_HOT: u8 = 0x00;
pub const STORAGE_CLASS_WARM: u8 = 0x01;
pub const STORAGE_CLASS_COLD: u8 = 0x02;

/// Slab roles (advisory; readers MUST accept unknown values).
pub const ROLE_DATA: u8 = 0x00;
pub const ROLE_PARITY: u8 = 0x01;
pub const ROLE_MANIFEST: u8 = 0x02;

/// True when the storage class requires an asynchronous restore
/// before its bytes are readable.
#[must_use]
pub fn is_restore_required(storage_class: u8) -> bool {
    storage_class == STORAGE_CLASS_COLD
}

/// Placement hints for one slab.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlabHintEntry {
    pub slab_id: SlabId,
    pub storage_class: u8,
    pub role: u8,
    /// Expected total byte length of the slab container (advisory).
    pub slab_len: u64,
    /// Advisory placement note (UTF-8, at most 255 bytes).
    pub hint: String,
}

impl SlabHintEntry {
    #[must_use]
    pub const fn is_restore_required(&self) -> bool {
        self.storage_class == STORAGE_CLASS_COLD
    }
}

/// Parsed slab hints section.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SlabHints {
    pub entries: Vec<SlabHintEntry>,
}

impl SlabHints {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Hints for `slab_id`, if present.
    #[must_use]
    pub fn find(&self, slab_id: &SlabId) -> Option<&SlabHintEntry> {
        self.entries.iter().find(|entry| &entry.slab_id == slab_id)
    }

    /// Storage class for `slab_id`; `None` when unhinted (treat as hot).
    #[must_use]
    pub fn storage_class(&self, slab_id: &SlabId) -> Option<u8> {
        self.find(slab_id).map(|entry| entry.storage_class)
    }
}

/// Encode the section in wire order (slab ordinal ascending is the
/// writer's contract; the parser accepts any order).
///
/// # Panics
///
/// Never panics for hint lengths ≤ 255 bytes; longer hints panic via
/// the u8 cast — [`SlabHintEntry`] construction must enforce the cap.
pub fn encode_slab_hints(hints: &SlabHints, out: &mut Vec<u8>) {
    out.push(SLAB_HINTS_SECTION_VERSION);
    out.extend_from_slice(
        &u32::try_from(hints.entries.len())
            .expect("hint count fits u32")
            .to_le_bytes(),
    );
    for entry in &hints.entries {
        out.extend_from_slice(&entry.slab_id.to_bytes());
        out.push(entry.storage_class);
        out.push(entry.role);
        out.extend_from_slice(&entry.slab_len.to_le_bytes());
        let hint = entry.hint.as_bytes();
        out.push(u8::try_from(hint.len()).expect("placement hint must be at most 255 bytes"));
        out.extend_from_slice(hint);
    }
}

/// Parse the slab hints section from the cursor's current position.
///
/// # Errors
///
/// - [`CoreError::UnsupportedFeature`] if `section_version` is not 1.
/// - [`CoreError::Corrupt`] if a `slab_id` appears more than once.
/// - Inherits cursor bounds errors.
pub fn parse_slab_hints(cursor: &mut ManifestCursor<'_>) -> Result<SlabHints, CoreError> {
    let section_version = cursor.read_u8()?;
    if section_version != SLAB_HINTS_SECTION_VERSION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "slab_hints section version {section_version} (supported: {SLAB_HINTS_SECTION_VERSION})"
            ),
        });
    }
    let raw_count = cursor.read_u32_le()?;
    let entry_count = usize::try_from(raw_count).map_err(|_| CoreError::Corrupt {
        reason: format!("slab_hints entry count {raw_count} exceeds usize"),
    })?;
    // DoS check: every entry needs at least ENTRY_FIXED_LEN bytes
    // before any hint bodies. Reject before allocating.
    let min_section_size =
        entry_count
            .checked_mul(ENTRY_FIXED_LEN)
            .ok_or_else(|| CoreError::Corrupt {
                reason: format!("slab_hints entry count {entry_count} overflows usize"),
            })?;
    if cursor.remaining_len() < min_section_size {
        return Err(CoreError::TooShort {
            have: cursor.remaining_len(),
            need: min_section_size,
        });
    }
    let mut entries = Vec::with_capacity(entry_count);
    for index in 0..entry_count {
        let ordinal = cursor.read_u64_le()?;
        let hash_bytes = cursor.read_n(32)?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(hash_bytes);
        let slab_id = SlabId::new(ordinal, hash);
        if entries
            .iter()
            .any(|existing: &SlabHintEntry| existing.slab_id == slab_id)
        {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "slab_hints entry {index}: duplicate slab_id (ordinal {}, hash {})",
                    slab_id.ordinal,
                    slab_id
                        .hash
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                ),
            });
        }
        let storage_class = cursor.read_u8()?;
        let role = cursor.read_u8()?;
        let slab_len = cursor.read_u64_le()?;
        let hint_len = cursor.read_u8()?;
        let hint_bytes = cursor.read_n(usize::from(hint_len))?;
        let hint = String::from_utf8(hint_bytes.to_vec()).map_err(|_| CoreError::Corrupt {
            reason: format!("slab_hints entry {index}: placement hint is not UTF-8"),
        })?;
        entries.push(SlabHintEntry {
            slab_id,
            storage_class,
            role,
            slab_len,
            hint,
        });
    }
    Ok(SlabHints { entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(ordinal: u64) -> SlabId {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&ordinal.to_le_bytes());
        SlabId::new(ordinal, hash)
    }

    fn entry(ordinal: u64, class: u8, role: u8, hint: &str) -> SlabHintEntry {
        SlabHintEntry {
            slab_id: sid(ordinal),
            storage_class: class,
            role,
            slab_len: 100_000 + ordinal,
            hint: hint.to_owned(),
        }
    }

    #[test]
    fn encode_parse_round_trip() {
        let hints = SlabHints {
            entries: vec![
                entry(0, STORAGE_CLASS_HOT, ROLE_DATA, ""),
                entry(1, STORAGE_CLASS_COLD, ROLE_PARITY, "glacier-deep:us-west-2"),
                entry(2, STORAGE_CLASS_WARM, ROLE_MANIFEST, "s3:us-east-1"),
            ],
        };
        let mut wire = Vec::new();
        encode_slab_hints(&hints, &mut wire);
        let parsed = parse_slab_hints(&mut ManifestCursor::new(&wire)).expect("parse");
        assert_eq!(parsed, hints);
        assert_eq!(parsed.len(), 3);
        assert!(parsed.find(&sid(1)).expect("entry").is_restore_required());
        assert!(!is_restore_required(STORAGE_CLASS_WARM));
        assert_eq!(parsed.storage_class(&sid(2)), Some(STORAGE_CLASS_WARM));
        assert_eq!(parsed.storage_class(&sid(9)), None);
    }

    #[test]
    fn unknown_class_and_role_values_are_accepted() {
        let mut wire = Vec::new();
        wire.push(SLAB_HINTS_SECTION_VERSION);
        wire.extend_from_slice(&1u32.to_le_bytes());
        wire.extend_from_slice(&sid(7).to_bytes());
        wire.push(0x7F); // unknown class
        wire.push(0x55); // unknown role
        wire.extend_from_slice(&42u64.to_le_bytes());
        wire.push(0);
        let parsed = parse_slab_hints(&mut ManifestCursor::new(&wire)).expect("parse");
        assert_eq!(parsed.entries[0].storage_class, 0x7F);
        assert_eq!(parsed.entries[0].role, 0x55);
    }

    #[test]
    fn wrong_version_and_duplicates_are_rejected() {
        let mut wire = Vec::new();
        wire.push(SLAB_HINTS_SECTION_VERSION + 1);
        wire.extend_from_slice(&0u32.to_le_bytes());
        assert!(matches!(
            parse_slab_hints(&mut ManifestCursor::new(&wire)),
            Err(CoreError::UnsupportedFeature { .. })
        ));

        let hints = SlabHints {
            entries: vec![
                entry(3, STORAGE_CLASS_HOT, ROLE_DATA, "a"),
                entry(3, STORAGE_CLASS_COLD, ROLE_DATA, "b"),
            ],
        };
        let mut wire = Vec::new();
        encode_slab_hints(&hints, &mut wire);
        assert!(matches!(
            parse_slab_hints(&mut ManifestCursor::new(&wire)),
            Err(CoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn truncated_entries_are_rejected() {
        let hints = SlabHints {
            entries: vec![entry(0, STORAGE_CLASS_HOT, ROLE_DATA, "hello")],
        };
        let mut wire = Vec::new();
        encode_slab_hints(&hints, &mut wire);
        for cut in [0, 3, wire.len() - 1] {
            assert!(
                parse_slab_hints(&mut ManifestCursor::new(&wire[..cut])).is_err(),
                "truncation at {cut} must fail"
            );
        }
    }
}
