//! Manifest builder: declarative spec → wire bytes + computed `ManifestRoot`.
//!
//! Each `*Spec` is a declarative description of one section. The
//! [`ManifestBuilder`] encodes them in the spec's fixed section order
//! (header → feature flags → metadata reference → slab index → history
//! for v0.1 required sections; optional sections are absent and use
//! `BLAKE3("")` in their Merkle slot per the spec convention).
//!
//! The builder is the generator side of the conformance suite. It uses
//! [`limnifs_core::compute_merkle_root`] to derive each vector's
//! expected `ManifestRoot`. The harness side never links the reader —
//! it parses the bytes the builder produced and asserts identity.

#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

use limnifs_core::{compute_merkle_root, hash_empty_section, hash_section, SectionHashes};
use limnifs_format::{ManifestRoot, SlabId};

/// Declarative description of a complete v0.1 manifest (required
/// sections only — optional sections like crypto/EC/DMS/delta are
/// absent in v0.1 plaintext non-delta images).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestSpec {
    pub header: HeaderSpec,
    pub feature_flags: Vec<FeatureFlagSpec>,
    pub metadata_reference: MetadataReferenceSpec,
    pub slab_index: Vec<SlabIndexEntrySpec>,
    pub ec_params: Option<EcParamsSpec>,
    pub dms_policy: Option<DmsPolicySpec>,
    pub history: Vec<HistoryEntrySpec>,
    /// Optional trailer: profile descriptor emitted after history.
    /// `None` omits the section (pre-trailer byte layout is unchanged).
    pub profile_descriptor: Option<ProfileDescriptorSpec>,
    /// Optional trailer: dictionary section emitted after the profile
    /// descriptor and before delta linkage.
    pub dictionary_section: Option<DictionarySectionSpec>,
    /// Optional trailer: delta linkage emitted last (its bytes feed
    /// the `delta_linkage` Merkle slot; the other trailer sections
    /// have no Merkle slot).
    pub delta_linkage: Option<DeltaLinkageSpec>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeaderSpec {
    pub drop_store_version: u16,
    pub metadata_version: u16,
    pub manifest_version: u16,
}

impl HeaderSpec {
    /// The current v0.1 header versions: all layers at version 1.
    #[must_use]
    pub const fn current() -> Self {
        Self {
            drop_store_version: 1,
            metadata_version: 1,
            manifest_version: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FeatureFlagSpec {
    pub flag_id: u16,
    pub required: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MetadataReferenceSpec {
    /// Metadata blob fetched via one or more external locators. The
    /// caller supplies the metadata blob's BLAKE3 hash directly
    /// (`metadata_hash = BLAKE3(metadata_blob)`); the builder does
    /// not recompute it (the blob's bytes live elsewhere).
    External {
        metadata_hash: [u8; 32],
        locators: Vec<String>,
    },
    /// Metadata blob inlined into the section. The builder computes
    /// `metadata_hash = BLAKE3(metadata_blob)` from the supplied bytes.
    Inlined { metadata: Vec<u8> },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SlabIndexEntrySpec {
    pub slab_id: SlabId,
    pub locators: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EcOverrideSpec {
    pub slab_id: SlabId,
    pub k: u8,
    pub m: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EcParamsSpec {
    pub k: u8,
    pub m: u8,
    pub polynomial: u16,
    pub overrides: Vec<EcOverrideSpec>,
}

impl EcParamsSpec {
    /// Convenience: default `(k, m)` with the canonical AES polynomial
    /// and no per-slab overrides.
    #[must_use]
    pub fn new(k: u8, m: u8) -> Self {
        Self {
            k,
            m,
            polynomial: limnifs_core::DEFAULT_EC_POLYNOMIAL,
            overrides: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShareRecordSpec {
    pub custodian_id: String,
    pub share_data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DmsPolicySpec {
    pub k: u8,
    pub n: u8,
    pub shares: Vec<ShareRecordSpec>,
    pub reconstruction_hint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryEntrySpec {
    pub op: HistoryOpSpec,
    pub timestamp_ns: u64,
    pub inputs: Vec<ManifestRoot>,
    pub params: Vec<u8>,
}

/// Mirror of [`limnifs_core::HistoryOp`] for declarative specs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryOpSpec {
    Build,
    Delta,
    Flatten,
    Turnover,
    Deepen,
}

impl HistoryOpSpec {
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Build => 0x01,
            Self::Delta => 0x02,
            Self::Flatten => 0x03,
            Self::Turnover => 0x04,
            Self::Deepen => 0x05,
        }
    }
}

/// Declarative profile descriptor section (optional trailer).
///
/// Wire form: version 1, `name_len` (u8; `0` = no name, otherwise at
/// most 64 bytes), name bytes, then a flag byte (bit 0 BLAKE3, bit 1
/// dedup, bit 2 classification, bit 3 integrity verify, bit 4 RW,
/// bit 5 auto-turnover). The section has **no Merkle slot**.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ProfileDescriptorSpec {
    /// Profile name. Must be at most 64 bytes; the parser treats `None`
    /// and an empty string as "no name".
    pub profile_name: Option<String>,
    pub blake3_hashing: bool,
    pub cross_file_dedup: bool,
    pub content_classification: bool,
    pub integrity_verify: bool,
    pub read_write: bool,
    pub auto_turnover: bool,
}

impl ProfileDescriptorSpec {
    /// Writer-default flags: BLAKE3, dedup, classification and
    /// integrity verify on; RW and auto-turnover off.
    #[must_use]
    pub fn with_default_flags(profile_name: Option<&str>) -> Self {
        Self {
            profile_name: profile_name.map(str::to_owned),
            blake3_hashing: true,
            cross_file_dedup: true,
            content_classification: true,
            integrity_verify: true,
            read_write: false,
            auto_turnover: false,
        }
    }
}

/// One dictionary entry in a [`DictionarySectionSpec`].
///
/// `data` must be at most 1 MiB (the parser's per-dictionary cap).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DictionarySpec {
    pub codec_id: u8,
    pub class_id: u8,
    pub data: Vec<u8>,
}

/// One content-addressed dictionary entry in a version-2
/// [`DictionarySectionSpec`]: the dictionary's bytes live in a normal
/// drop whose `DropId` (`BLAKE3` of the dictionary bytes) is `drop_id`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DictionaryDropSpec {
    pub codec_id: u8,
    pub class_id: u8,
    pub drop_id: [u8; 32],
}

/// Declarative dictionary section (optional trailer).
///
/// Wire form version 1 (when `drops` is empty): `[version = 1][dict_count]`
/// then per dictionary `codec_id`, `class_id`, `data_len` (u32 LE), `data`.
///
/// Wire form version 2 (when `drops` is non-empty and every entry's
/// `codec_id` is `0x02` ZSTD): `[version = 2][dict_count]` then per
/// dictionary `codec_id`, `class_id`, `drop_id` (32 bytes) — no inline
/// bytes.
///
/// Wire form version 3 (when `drops` holds a warm-start prefix entry —
/// `codec_id` in `0x03`/`0x32`/`0x33`/`0x34`, #557): the same 34-byte
/// entries; ZSTD entries are trained dictionaries, prefix entries name
/// the source drop whose plaintext's canonical prefix view is the
/// consumer's LZMA preset dictionary. `dicts` and `drops` are mutually
/// exclusive.
///
/// The section has **no Merkle slot** (v2 entries commit to their
/// dictionary bytes transitively through the drop's `DropId`; v3
/// prefix entries commit to the source drop's `DropId` the same way).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DictionarySectionSpec {
    /// Version-1 inline entries (empty for a version-2/3 section).
    pub dicts: Vec<DictionarySpec>,
    /// Version-2/3 content-addressed entries (empty for a version-1 section).
    pub drops: Vec<DictionaryDropSpec>,
}

/// Mirror of [`limnifs_core::delta_linkage::TreeOpKind`] for specs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreeOpKindSpec {
    Add,
    Remove,
    Replace,
}

impl TreeOpKindSpec {
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Add => 0x01,
            Self::Remove => 0x02,
            Self::Replace => 0x03,
        }
    }
}

/// One delta tree operation.
///
/// `inode_number` is required for `Add`/`Replace` and must be `None`
/// for `Remove` (the wire form has no inode field for `Remove`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TreeOpSpec {
    pub kind: TreeOpKindSpec,
    pub path: String,
    pub inode_number: Option<u64>,
}

/// Declarative delta linkage section (optional trailer).
///
/// Wire form: version 1, `base_root` (32 bytes), `tree_op_count`
/// (u32 LE), then operations. Unlike the profile descriptor and
/// dictionary sections, delta linkage feeds the `delta_linkage`
/// Merkle slot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeltaLinkageSpec {
    pub base_root: ManifestRoot,
    pub tree_ops: Vec<TreeOpSpec>,
}

/// Builder that encodes a [`ManifestSpec`] into wire bytes and
/// derives its expected `ManifestRoot`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestBuilder {
    spec: ManifestSpec,
}

impl ManifestBuilder {
    #[must_use]
    pub const fn new(spec: ManifestSpec) -> Self {
        Self { spec }
    }

    /// Encode the spec into wire bytes plus the computed
    /// `ManifestRoot` and the section hashes that fed the computation.
    #[must_use]
    pub fn build(&self) -> ManifestArtifact {
        let mut bytes = Vec::new();
        let header_start = bytes.len();
        self.encode_header(&mut bytes);
        let header_end = bytes.len();

        let flags_start = bytes.len();
        self.encode_feature_flags(&mut bytes);
        let flags_end = bytes.len();

        let meta_ref_start = bytes.len();
        let metadata_hash = self.encode_metadata_reference(&mut bytes);
        let meta_ref_end = bytes.len();

        let slab_index_start = bytes.len();
        self.encode_slab_index(&mut bytes);
        let slab_index_end = bytes.len();

        let ec_params_start = bytes.len();
        let has_ec = self.encode_ec_params(&mut bytes);
        let ec_params_end = bytes.len();

        let dms_policy_start = bytes.len();
        let has_dms = self.encode_dms_policy(&mut bytes);
        let dms_policy_end = bytes.len();

        let history_start = bytes.len();
        self.encode_history(&mut bytes);
        let history_end = bytes.len();

        // Optional trailer in writer order: profile descriptor →
        // dictionary section → delta linkage. Only delta linkage has a
        // Merkle slot; the other two sections are unhashed by design.
        self.encode_profile_descriptor(&mut bytes);
        self.encode_dictionary_section(&mut bytes);
        let delta_start = bytes.len();
        let has_delta = self.encode_delta_linkage(&mut bytes);
        let delta_end = bytes.len();

        let hashes = SectionHashes {
            metadata: metadata_hash,
            format_header: hash_section(&bytes[header_start..header_end]),
            feature_flags: hash_section(&bytes[flags_start..flags_end]),
            metadata_reference: hash_section(&bytes[meta_ref_start..meta_ref_end]),
            slab_index: hash_section(&bytes[slab_index_start..slab_index_end]),
            crypto_params: hash_empty_section(),
            ec_params: if has_ec {
                hash_section(&bytes[ec_params_start..ec_params_end])
            } else {
                hash_empty_section()
            },
            dms_policy: if has_dms {
                hash_section(&bytes[dms_policy_start..dms_policy_end])
            } else {
                hash_empty_section()
            },
            delta_linkage: if has_delta {
                hash_section(&bytes[delta_start..delta_end])
            } else {
                hash_empty_section()
            },
            history: hash_section(&bytes[history_start..history_end]),
        };
        let merkle_root = compute_merkle_root(&hashes);
        ManifestArtifact {
            bytes,
            merkle_root,
            section_hashes: hashes,
        }
    }

    fn encode_header(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(b"LMFS");
        out.extend_from_slice(&self.spec.header.drop_store_version.to_le_bytes());
        out.extend_from_slice(&self.spec.header.metadata_version.to_le_bytes());
        out.extend_from_slice(&self.spec.header.manifest_version.to_le_bytes());
        // 6 reserved zero bytes per spec §5.1.
        out.extend_from_slice(&[0u8; 6]);
    }

    fn encode_feature_flags(&self, out: &mut Vec<u8>) {
        out.push(limnifs_core::FEATURE_FLAGS_SECTION_VERSION);
        let count = u32::try_from(self.spec.feature_flags.len()).expect("flag count fits u32");
        out.extend_from_slice(&count.to_le_bytes());
        for flag in &self.spec.feature_flags {
            out.extend_from_slice(&flag.flag_id.to_le_bytes());
            out.push(u8::from(flag.required));
        }
    }

    /// Encode the metadata reference section. Returns the
    /// `metadata_hash` value used (so the caller can place it in the
    /// `metadata` slot of [`SectionHashes`] without re-parsing).
    fn encode_metadata_reference(&self, out: &mut Vec<u8>) -> [u8; 32] {
        out.push(limnifs_core::METADATA_REFERENCE_SECTION_VERSION);
        let (metadata_hash, locators, inline) = match &self.spec.metadata_reference {
            MetadataReferenceSpec::External {
                metadata_hash,
                locators,
            } => (*metadata_hash, locators.clone(), None),
            MetadataReferenceSpec::Inlined { metadata } => {
                (hash_section(metadata), Vec::new(), Some(metadata.clone()))
            }
        };
        out.extend_from_slice(&metadata_hash);
        let locator_count = u32::try_from(locators.len()).expect("locator count fits u32");
        out.extend_from_slice(&locator_count.to_le_bytes());
        for locator in &locators {
            encode_locator(out, locator);
        }
        match inline {
            None => out.extend_from_slice(&0u32.to_le_bytes()),
            Some(blob) => {
                let len = u32::try_from(blob.len()).expect("inline metadata fits u32");
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(&blob);
            }
        }
        metadata_hash
    }

    fn encode_slab_index(&self, out: &mut Vec<u8>) {
        out.push(limnifs_core::SLAB_INDEX_SECTION_VERSION);
        let count = u32::try_from(self.spec.slab_index.len()).expect("slab count fits u32");
        out.extend_from_slice(&count.to_le_bytes());
        for entry in &self.spec.slab_index {
            let slab_bytes = entry.slab_id.to_bytes();
            out.extend_from_slice(&slab_bytes);
            let locator_count =
                u32::try_from(entry.locators.len()).expect("locator count fits u32");
            out.extend_from_slice(&locator_count.to_le_bytes());
            for locator in &entry.locators {
                encode_locator(out, locator);
            }
        }
    }

    /// Encode the EC params section when present. Returns `true` iff
    /// bytes were emitted (the section is present), `false` otherwise
    /// (the section is absent — the caller will use `hash_empty_section`
    /// for the Merkle slot).
    fn encode_ec_params(&self, out: &mut Vec<u8>) -> bool {
        let Some(params) = &self.spec.ec_params else {
            return false;
        };
        out.push(limnifs_core::EC_PARAMS_SECTION_VERSION);
        out.push(params.k);
        out.push(params.m);
        out.extend_from_slice(&params.polynomial.to_le_bytes());
        let count = u32::try_from(params.overrides.len()).expect("override count fits u32");
        out.extend_from_slice(&count.to_le_bytes());
        for ov in &params.overrides {
            let slab_bytes = ov.slab_id.to_bytes();
            out.extend_from_slice(&slab_bytes);
            out.push(ov.k);
            out.push(ov.m);
        }
        true
    }

    /// Encode the DMS policy section when present. Returns `true` iff
    /// bytes were emitted, `false` otherwise.
    fn encode_dms_policy(&self, out: &mut Vec<u8>) -> bool {
        let Some(policy) = &self.spec.dms_policy else {
            return false;
        };
        out.push(limnifs_core::DMS_POLICY_SECTION_VERSION);
        out.push(limnifs_core::DMS_SCHEME_SHAMIR);
        out.push(policy.k);
        out.push(policy.n);
        let count = u32::try_from(policy.shares.len()).expect("share count fits u32");
        out.extend_from_slice(&count.to_le_bytes());
        for share in &policy.shares {
            let cid = share.custodian_id.as_bytes();
            let cid_len = u32::try_from(cid.len()).expect("custodian_id len fits u32");
            out.extend_from_slice(&cid_len.to_le_bytes());
            out.extend_from_slice(cid);
            let sd_len = u32::try_from(share.share_data.len()).expect("share_data len fits u32");
            out.extend_from_slice(&sd_len.to_le_bytes());
            out.extend_from_slice(&share.share_data);
        }
        match &policy.reconstruction_hint {
            None => out.extend_from_slice(&0u32.to_le_bytes()),
            Some(hint) => {
                let bytes = hint.as_bytes();
                let len = u32::try_from(bytes.len()).expect("hint len fits u32");
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes);
            }
        }
        true
    }

    fn encode_profile_descriptor(&self, out: &mut Vec<u8>) {
        let Some(desc) = &self.spec.profile_descriptor else {
            return;
        };
        out.push(limnifs_core::profile_descriptor::PROFILE_DESCRIPTOR_SECTION_VERSION);
        let name = desc.profile_name.as_deref().unwrap_or("");
        let name_bytes = name.as_bytes();
        assert!(
            name_bytes.len() <= 64,
            "profile descriptor name must be at most 64 bytes"
        );
        out.push(u8::try_from(name_bytes.len()).expect("profile name fits u8"));
        out.extend_from_slice(name_bytes);
        let mut flags = 0u8;
        if desc.blake3_hashing {
            flags |= 0x01;
        }
        if desc.cross_file_dedup {
            flags |= 0x02;
        }
        if desc.content_classification {
            flags |= 0x04;
        }
        if desc.integrity_verify {
            flags |= 0x08;
        }
        if desc.read_write {
            flags |= 0x10;
        }
        if desc.auto_turnover {
            flags |= 0x20;
        }
        out.push(flags);
    }

    fn encode_dictionary_section(&self, out: &mut Vec<u8>) {
        let Some(section) = &self.spec.dictionary_section else {
            return;
        };
        if !section.drops.is_empty() {
            assert!(
                section.dicts.is_empty(),
                "a dictionary section is either v1 inline entries or v2/v3 drop-id entries, not both"
            );
            // Version 3 whenever a warm-start prefix entry is present
            // (a non-ZSTD codec id, #557); ZSTD-only stays version 2.
            let v3 = section
                .drops
                .iter()
                .any(|d| d.codec_id != limnifs_core::codec::CODEC_ZSTD);
            out.push(if v3 {
                limnifs_core::dictionary_section::DICTIONARY_SECTION_VERSION_V3
            } else {
                limnifs_core::dictionary_section::DICTIONARY_SECTION_VERSION_V2
            });
            out.push(u8::try_from(section.drops.len()).expect("dictionary count fits u8"));
            for entry in &section.drops {
                out.push(entry.codec_id);
                out.push(entry.class_id);
                out.extend_from_slice(&entry.drop_id);
            }
            return;
        }
        out.push(limnifs_core::dictionary_section::DICTIONARY_SECTION_VERSION);
        out.push(u8::try_from(section.dicts.len()).expect("dictionary count fits u8"));
        for dict in &section.dicts {
            assert!(
                dict.data.len() <= 1024 * 1024,
                "dictionary data must be at most 1 MiB"
            );
            out.push(dict.codec_id);
            out.push(dict.class_id);
            let len = u32::try_from(dict.data.len()).expect("dictionary len fits u32");
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&dict.data);
        }
    }

    /// Encode the delta-linkage section when present. Returns `true`
    /// iff bytes were emitted (the caller feeds the section's hash
    /// into the `delta_linkage` Merkle slot).
    fn encode_delta_linkage(&self, out: &mut Vec<u8>) -> bool {
        let Some(delta) = &self.spec.delta_linkage else {
            return false;
        };
        out.push(limnifs_core::delta_linkage::DELTA_LINKAGE_SECTION_VERSION);
        out.extend_from_slice(delta.base_root.as_bytes());
        let count = u32::try_from(delta.tree_ops.len()).expect("tree op count fits u32");
        out.extend_from_slice(&count.to_le_bytes());
        for op in &delta.tree_ops {
            out.push(op.kind.to_byte());
            let path_bytes = op.path.as_bytes();
            let path_len = u32::try_from(path_bytes.len()).expect("tree op path fits u32");
            out.extend_from_slice(&path_len.to_le_bytes());
            out.extend_from_slice(path_bytes);
            match op.kind {
                TreeOpKindSpec::Remove => {
                    assert!(
                        op.inode_number.is_none(),
                        "Remove tree op must not carry an inode_number"
                    );
                }
                TreeOpKindSpec::Add | TreeOpKindSpec::Replace => {
                    let inode = op
                        .inode_number
                        .expect("Add/Replace tree op requires an inode_number");
                    out.extend_from_slice(&inode.to_le_bytes());
                }
            }
        }
        true
    }

    fn encode_history(&self, out: &mut Vec<u8>) {
        out.push(limnifs_core::HISTORY_SECTION_VERSION);
        let count = u32::try_from(self.spec.history.len()).expect("history count fits u32");
        out.extend_from_slice(&count.to_le_bytes());
        for entry in &self.spec.history {
            out.push(entry.op.to_byte());
            out.extend_from_slice(&entry.timestamp_ns.to_le_bytes());
            let input_count = u32::try_from(entry.inputs.len()).expect("input count fits u32");
            out.extend_from_slice(&input_count.to_le_bytes());
            for input in &entry.inputs {
                out.extend_from_slice(input.as_bytes());
            }
            let params_len = u32::try_from(entry.params.len()).expect("params len fits u32");
            out.extend_from_slice(&params_len.to_le_bytes());
            out.extend_from_slice(&entry.params);
        }
    }
}

fn encode_locator(out: &mut Vec<u8>, uri: &str) {
    let bytes = uri.as_bytes();
    let len = u32::try_from(bytes.len()).expect("locator URI fits u32");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Output of [`ManifestBuilder::build`]: the wire bytes plus the
/// expected `ManifestRoot` and the section hashes that produced it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestArtifact {
    pub bytes: Vec<u8>,
    pub merkle_root: ManifestRoot,
    pub section_hashes: SectionHashes,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_spec_current_is_v1() {
        let h = HeaderSpec::current();
        assert_eq!(h.drop_store_version, 1);
        assert_eq!(h.metadata_version, 1);
        assert_eq!(h.manifest_version, 1);
    }

    #[test]
    fn history_op_spec_byte_values_match_spec() {
        assert_eq!(HistoryOpSpec::Build.to_byte(), 0x01);
        assert_eq!(HistoryOpSpec::Delta.to_byte(), 0x02);
        assert_eq!(HistoryOpSpec::Flatten.to_byte(), 0x03);
        assert_eq!(HistoryOpSpec::Turnover.to_byte(), 0x04);
        assert_eq!(HistoryOpSpec::Deepen.to_byte(), 0x05);
    }

    #[test]
    fn build_empty_inputs_produces_valid_bytes() {
        // Construct a minimal spec with zero entries everywhere they
        // are allowed to be zero (flags, slab_index) — except history
        // which must have >= 1 entry per spec.
        let spec = ManifestSpec {
            header: HeaderSpec::current(),
            feature_flags: Vec::new(),
            metadata_reference: MetadataReferenceSpec::External {
                metadata_hash: [0xAA; 32],
                locators: vec!["file:///m.bin".into()],
            },
            slab_index: Vec::new(),
            ec_params: None,
            dms_policy: None,
            history: vec![HistoryEntrySpec {
                op: HistoryOpSpec::Build,
                timestamp_ns: 0,
                inputs: Vec::new(),
                params: Vec::new(),
            }],
            profile_descriptor: None,
            dictionary_section: None,
            delta_linkage: None,
        };
        let artifact = ManifestBuilder::new(spec).build();
        // Header (16) + flags (5) + meta_ref (1 + 32 + 4 + 4 + 23 + 4 = 68) + slab_index (5) + history (1 + 4 + 1 + 8 + 4 + 4 = 22) = 116
        // locator URI "file:///m.bin" is 13 bytes; prefix is 4. So 13 + 4 = 17.
        // meta_ref total = 1 + 32 + 4 + 4 + 13 + 4 = 58
        // Total: 16 + 5 + 58 + 5 + 22 = 106
        assert_eq!(artifact.bytes.len(), 106);
        assert_ne!(artifact.merkle_root.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn build_inlined_metadata_hashes_the_blob() {
        let blob = vec![0xBB; 64];
        let expected_hash = hash_section(&blob);
        let spec = ManifestSpec {
            header: HeaderSpec::current(),
            feature_flags: Vec::new(),
            metadata_reference: MetadataReferenceSpec::Inlined { metadata: blob },
            slab_index: Vec::new(),
            ec_params: None,
            dms_policy: None,
            history: vec![HistoryEntrySpec {
                op: HistoryOpSpec::Build,
                timestamp_ns: 0,
                inputs: Vec::new(),
                params: Vec::new(),
            }],
            profile_descriptor: None,
            dictionary_section: None,
            delta_linkage: None,
        };
        let artifact = ManifestBuilder::new(spec).build();
        assert_eq!(artifact.section_hashes.metadata, expected_hash);
    }

    #[test]
    fn build_is_deterministic_for_same_spec() {
        let spec = ManifestSpec {
            header: HeaderSpec::current(),
            feature_flags: vec![FeatureFlagSpec {
                flag_id: 0x0001,
                required: true,
            }],
            metadata_reference: MetadataReferenceSpec::External {
                metadata_hash: [0x11; 32],
                locators: vec!["file:///m.bin".into()],
            },
            slab_index: vec![SlabIndexEntrySpec {
                slab_id: SlabId::new(7, [0x22; 32]),
                locators: vec!["file:///s.bin".into()],
            }],
            ec_params: None,
            dms_policy: None,
            history: vec![HistoryEntrySpec {
                op: HistoryOpSpec::Build,
                timestamp_ns: 0,
                inputs: Vec::new(),
                params: Vec::new(),
            }],
            profile_descriptor: None,
            dictionary_section: None,
            delta_linkage: None,
        };
        let a1 = ManifestBuilder::new(spec.clone()).build();
        let a2 = ManifestBuilder::new(spec).build();
        assert_eq!(a1.bytes, a2.bytes);
        assert_eq!(a1.merkle_root, a2.merkle_root);
    }
}
