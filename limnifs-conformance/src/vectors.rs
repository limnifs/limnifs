//! Declarative test vectors.
//!
//! Each vector is a [`crate::ManifestSpec`] plus a human-readable
//! name and description. Vectors are declarative — the
//! [`crate::builder`] encodes them into wire bytes; the
//! [`crate::harness`] parses those bytes back and asserts identity
//! with the vector's computed `ManifestRoot`.
//!
//! The suite is organised into families: header versions, feature
//! flag combinations (every `KNOWN_FEATURE_FLAGS` entry, groups and
//! unknown-optional flags), metadata reference variants (locator
//! forms, checksums, inline sizes), slab index entries (counts,
//! ordinals, locator forms), EC params, DMS policies, history
//! entries (every `HistoryOp`, timestamps, inputs, params, chains),
//! and optional trailer sections (profile descriptor, dictionary
//! section, delta linkage).
//!
//! Add new vectors by appending here. The harness auto-discovers
//! every vector returned by [`all_vectors`].

#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

use crate::builder::{
    DeltaLinkageSpec, DictionaryDropSpec, DictionarySectionSpec, DictionarySpec, DmsPolicySpec,
    EcOverrideSpec, EcParamsSpec, FeatureFlagSpec, HeaderSpec, HistoryEntrySpec, HistoryOpSpec,
    ManifestSpec, MetadataReferenceSpec, ProfileDescriptorSpec, ShareRecordSpec,
    SlabIndexEntrySpec, TreeOpKindSpec, TreeOpSpec,
};
use limnifs_core::{hash_section, KNOWN_FEATURE_FLAGS};
use limnifs_format::{ManifestRoot, SlabId};

/// A named test vector.
#[derive(Clone, Debug)]
pub struct Vector {
    /// Short identifier used in test names and CI logs. Kebab-case.
    pub name: &'static str,
    /// Human-readable description of what the vector exercises.
    pub description: &'static str,
    /// The declarative manifest spec.
    pub spec: ManifestSpec,
}

/// Smallest valid v0.1 plaintext non-delta image.
///
/// - Header: all three layers at version 1.
/// - Feature flags: empty.
/// - Metadata reference: external, single `file:` locator.
/// - Slab index: single slab, single `file:` locator.
/// - History: single `build` entry with timestamp 0 (deterministic
///   mode per §1.4).
///
/// No optional sections (crypto/EC/DMS/delta). This is the
/// minimum-viable image that any conformant v0.1 reader MUST parse
/// and verify.
#[must_use]
pub fn minimal_v0_1() -> Vector {
    Vector {
        name: "minimal-v0-1",
        description: "Smallest valid v0.1 plaintext non-delta image",
        spec: minimal_spec(),
    }
}

fn minimal_spec() -> ManifestSpec {
    ManifestSpec {
        header: HeaderSpec::current(),
        feature_flags: Vec::new(),
        metadata_reference: MetadataReferenceSpec::External {
            metadata_hash: [0xAA; 32],
            locators: vec!["file:///var/lib/limnifs/metadata.bin".into()],
        },
        slab_index: vec![SlabIndexEntrySpec {
            slab_id: SlabId::new(0, [0u8; 32]),
            locators: vec!["file:///var/lib/limnifs/slab-0.bin".into()],
        }],
        ec_params: None,
        dms_policy: None,
        history: vec![build_entry()],
        profile_descriptor: None,
        dictionary_section: None,
        delta_linkage: None,
    }
}

fn build_entry() -> HistoryEntrySpec {
    HistoryEntrySpec {
        op: HistoryOpSpec::Build,
        timestamp_ns: 0,
        inputs: Vec::new(),
        params: Vec::new(),
    }
}

/// Base spec whose metadata hash is derived from the vector name, so
/// every family vector has a distinct metadata checksum (and thus a
/// distinct Merkle root) unless a vector deliberately overrides it.
fn seeded_spec(name: &str) -> ManifestSpec {
    let mut spec = minimal_spec();
    spec.metadata_reference = MetadataReferenceSpec::External {
        metadata_hash: hash_section(name.as_bytes()),
        locators: vec!["file:///var/lib/limnifs/metadata.bin".into()],
    };
    spec
}

/// Like [`minimal_v0_1`] but declares `https:` (required) and `zstd`
/// (optional) in the feature flags. These are locator/codec flags
/// that do NOT signal optional section presence, so no EC/DMS/crypto
/// sections are emitted. Slab index still has one entry.
#[must_use]
pub fn minimal_v0_1_with_flags() -> Vector {
    let mut vector = minimal_v0_1();
    vector.name = "minimal-v0-1-with-flags";
    vector.description = "Minimal image declaring https (required) and zstd (optional)";
    vector.spec.feature_flags = vec![
        FeatureFlagSpec {
            flag_id: 0x0012,
            required: true,
        },
        FeatureFlagSpec {
            flag_id: 0x0020,
            required: false,
        },
    ];
    vector
}

/// Catalog of every vector the harness runs. Add new vectors here.
#[must_use]
pub fn all_vectors() -> Vec<Vector> {
    let mut vectors = vec![
        minimal_v0_1(),
        minimal_v0_1_with_flags(),
        ec_params_v0_1(),
        dms_policy_v0_1(),
        inlined_metadata_v0_1(),
        multi_slab_v0_1(),
    ];
    vectors.extend(header_vectors());
    vectors.extend(feature_flag_vectors());
    vectors.extend(metadata_reference_vectors());
    vectors.extend(slab_index_vectors());
    vectors.extend(ec_params_vectors());
    vectors.extend(dms_policy_vectors());
    vectors.extend(history_vectors());
    vectors.extend(trailer_vectors());
    vectors
}

/// Subset of vectors that BOTH the Rust AND Python readers can parse.
/// The differential test iterates over this list; the Rust-only
/// harness iterates over [`all_vectors`].
///
/// Both readers support the required sections (including EC params
/// and DMS policy), so those vectors are included. Vectors carrying
/// the optional post-history trailer (profile descriptor, dictionary
/// section, delta linkage) are Rust-only for now: the Python reader
/// does not yet parse the trailer or feed the delta-linkage slot into
/// its Merkle root. Two CLI-level constraints also exclude vectors:
/// `limni verify` reads at most 1 MiB of a manifest, so inline blobs
/// that push the file over that budget are excluded; and the
/// differential rejection test flips the final byte expecting a
/// rejection, which holds when the final history entry has empty
/// params (the flipped byte lands in `params_len`).
#[must_use]
pub fn differential_vectors() -> Vec<Vector> {
    all_vectors()
        .into_iter()
        .filter(|vector| is_differential_candidate(&vector.spec))
        .collect()
}

fn is_differential_candidate(spec: &ManifestSpec) -> bool {
    if spec.profile_descriptor.is_some()
        || spec.dictionary_section.is_some()
        || spec.delta_linkage.is_some()
    {
        return false;
    }
    if let MetadataReferenceSpec::Inlined { metadata } = &spec.metadata_reference {
        // Leave room for the section framing inside limni verify's
        // 1 MiB read budget (VERIFY_READ_BUDGET in limni/src/main.rs).
        if metadata.len() + 1024 > 1024 * 1024 {
            return false;
        }
    }
    spec.history
        .last()
        .is_some_and(|entry| entry.params.is_empty())
}

/// v0.1 image with EC params section present (Reed-Solomon 4+2).
#[must_use]
pub fn ec_params_v0_1() -> Vector {
    let mut spec = minimal_v0_1().spec;
    // Declare EC as a required feature flag.
    spec.feature_flags = vec![FeatureFlagSpec {
        flag_id: 0x0001,
        required: true,
    }];
    spec.ec_params = Some(EcParamsSpec::new(4, 2));
    Vector {
        name: "ec-params-v0-1",
        description: "v0.1 image with Reed-Solomon EC (4, 2)",
        spec,
    }
}

/// v0.1 image with DMS policy section present (2-of-3 Shamir).
#[must_use]
pub fn dms_policy_v0_1() -> Vector {
    let mut spec = minimal_v0_1().spec;
    spec.feature_flags = vec![FeatureFlagSpec {
        flag_id: 0x0002,
        required: true,
    }];
    spec.dms_policy = Some(DmsPolicySpec {
        k: 2,
        n: 3,
        shares: vec![
            ShareRecordSpec {
                custodian_id: "alice".into(),
                share_data: vec![0xAA; 32],
            },
            ShareRecordSpec {
                custodian_id: "bob".into(),
                share_data: vec![0xBB; 32],
            },
            ShareRecordSpec {
                custodian_id: "carol".into(),
                share_data: vec![0xCC; 32],
            },
        ],
        reconstruction_hint: Some("Contact legal for assembly.".into()),
    });
    Vector {
        name: "dms-policy-v0-1",
        description: "v0.1 image with Shamir 2-of-3 DMS policy",
        spec,
    }
}

/// v0.1 image with inlined metadata blob instead of external locators.
#[must_use]
pub fn inlined_metadata_v0_1() -> Vector {
    let mut spec = minimal_v0_1().spec;
    spec.metadata_reference = MetadataReferenceSpec::Inlined {
        metadata: vec![0xCC; 128],
    };
    Vector {
        name: "inlined-metadata-v0-1",
        description: "v0.1 image with 128-byte inlined metadata blob",
        spec,
    }
}

/// v0.1 image with three slabs in the index, each mirrored to file and https.
#[must_use]
pub fn multi_slab_v0_1() -> Vector {
    let mut spec = minimal_v0_1().spec;
    spec.slab_index = vec![
        SlabIndexEntrySpec {
            slab_id: SlabId::new(0, [0x01; 32]),
            locators: vec![
                "file:///var/lib/limnifs/slab-0.bin".into(),
                "https://cdn/slab-0.bin".into(),
            ],
        },
        SlabIndexEntrySpec {
            slab_id: SlabId::new(1, [0x02; 32]),
            locators: vec![
                "file:///var/lib/limnifs/slab-1.bin".into(),
                "https://cdn/slab-1.bin".into(),
            ],
        },
        SlabIndexEntrySpec {
            slab_id: SlabId::new(2, [0x03; 32]),
            locators: vec![
                "file:///var/lib/limnifs/slab-2.bin".into(),
                "https://cdn/slab-2.bin".into(),
            ],
        },
    ];
    Vector {
        name: "multi-slab-v0-1",
        description: "v0.1 image with 3 mirrored slabs",
        spec,
    }
}

// ---------------------------------------------------------------------------
// Header version family
// ---------------------------------------------------------------------------

const HEADER_CASES: &[(&str, &str, u16, u16, u16)] = &[
    (
        "header-drop-store-zero",
        "Header with drop_store_version 0 (structurally valid)",
        0,
        1,
        1,
    ),
    (
        "header-drop-store-two",
        "Header with drop_store_version 2",
        2,
        1,
        1,
    ),
    (
        "header-drop-store-max",
        "Header with drop_store_version u16::MAX",
        u16::MAX,
        1,
        1,
    ),
    (
        "header-metadata-zero",
        "Header with metadata_version 0",
        1,
        0,
        1,
    ),
    (
        "header-metadata-two",
        "Header with metadata_version 2",
        1,
        2,
        1,
    ),
    (
        "header-metadata-max",
        "Header with metadata_version u16::MAX",
        1,
        u16::MAX,
        1,
    ),
    (
        "header-manifest-zero",
        "Header with manifest_version 0",
        1,
        1,
        0,
    ),
    (
        "header-manifest-two",
        "Header with manifest_version 2",
        1,
        1,
        2,
    ),
    (
        "header-manifest-max",
        "Header with manifest_version u16::MAX",
        1,
        1,
        u16::MAX,
    ),
    (
        "header-all-zero",
        "Header with all three versions 0",
        0,
        0,
        0,
    ),
    (
        "header-all-max",
        "Header with all three versions u16::MAX",
        u16::MAX,
        u16::MAX,
        u16::MAX,
    ),
    (
        "header-mixed-versions",
        "Header with mixed versions (2, 3, 4)",
        2,
        3,
        4,
    ),
    (
        "header-mixed-versions-boundary",
        "Header with mixed versions (0, 1, u16::MAX)",
        0,
        1,
        u16::MAX,
    ),
];

fn header_vectors() -> Vec<Vector> {
    HEADER_CASES
        .iter()
        .map(|&(name, description, drop_store, metadata, manifest)| {
            let mut spec = seeded_spec(name);
            spec.header = HeaderSpec {
                drop_store_version: drop_store,
                metadata_version: metadata,
                manifest_version: manifest,
            };
            Vector {
                name,
                description,
                spec,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Feature flag family
// ---------------------------------------------------------------------------

const KNOWN_FLAG_CASES: &[(u16, &str, &str, &str, &str)] = &[
    (
        0x0001,
        "flag-0001-ec-optional",
        "Known feature flag 0x0001 (EC) declared optional with EC params",
        "flag-0001-ec-required",
        "Known feature flag 0x0001 (EC) declared required with EC params",
    ),
    (
        0x0002,
        "flag-0002-dms-optional",
        "Known feature flag 0x0002 (DMS) declared optional with DMS policy",
        "flag-0002-dms-required",
        "Known feature flag 0x0002 (DMS) declared required with DMS policy",
    ),
    (
        0x0003,
        "flag-0003-slab-hints-optional",
        "Known feature flag 0x0003 (slab-hints) declared optional",
        "flag-0003-slab-hints-required",
        "Known feature flag 0x0003 (slab-hints) declared required",
    ),
    (
        0x0004,
        "flag-0004-vault-ref-optional",
        "Known feature flag 0x0004 (vault-ref) declared optional",
        "flag-0004-vault-ref-required",
        "Known feature flag 0x0004 (vault-ref) declared required",
    ),
    (
        0x0010,
        "flag-0010-file-locator-optional",
        "Known feature flag 0x0010 (file: locator) declared optional",
        "flag-0010-file-locator-required",
        "Known feature flag 0x0010 (file: locator) declared required",
    ),
    (
        0x0011,
        "flag-0011-http-locator-optional",
        "Known feature flag 0x0011 (http: locator) declared optional",
        "flag-0011-http-locator-required",
        "Known feature flag 0x0011 (http: locator) declared required",
    ),
    (
        0x0012,
        "flag-0012-https-locator-optional",
        "Known feature flag 0x0012 (https: locator) declared optional",
        "flag-0012-https-locator-required",
        "Known feature flag 0x0012 (https: locator) declared required",
    ),
    (
        0x0013,
        "flag-0013-s3-locator-optional",
        "Known feature flag 0x0013 (s3: locator) declared optional",
        "flag-0013-s3-locator-required",
        "Known feature flag 0x0013 (s3: locator) declared required",
    ),
    (
        0x0014,
        "flag-0014-ipfs-locator-optional",
        "Known feature flag 0x0014 (ipfs: locator) declared optional",
        "flag-0014-ipfs-locator-required",
        "Known feature flag 0x0014 (ipfs: locator) declared required",
    ),
    (
        0x0020,
        "flag-0020-zstd-codec-optional",
        "Known feature flag 0x0020 (zstd codec) declared optional",
        "flag-0020-zstd-codec-required",
        "Known feature flag 0x0020 (zstd codec) declared required",
    ),
    (
        0x0021,
        "flag-0021-lzma-codec-optional",
        "Known feature flag 0x0021 (lzma codec) declared optional",
        "flag-0021-lzma-codec-required",
        "Known feature flag 0x0021 (lzma codec) declared required",
    ),
    (
        0x0022,
        "flag-0022-brotli-codec-optional",
        "Known feature flag 0x0022 (brotli codec) declared optional",
        "flag-0022-brotli-codec-required",
        "Known feature flag 0x0022 (brotli codec) declared required",
    ),
    (
        0x0100,
        "flag-0100-solid-blocks-v2-optional",
        "Known feature flag 0x0100 (solid-blocks-v2) declared optional",
        "flag-0100-solid-blocks-v2-required",
        "Known feature flag 0x0100 (solid-blocks-v2) declared required",
    ),
    (
        0x0101,
        "flag-0101-rename-ops-optional",
        "Known feature flag 0x0101 (rename-ops) declared optional",
        "flag-0101-rename-ops-required",
        "Known feature flag 0x0101 (rename-ops) declared required",
    ),
    (
        0x0102,
        "flag-0102-dms-time-lock-optional",
        "Known feature flag 0x0102 (dms-time-lock) declared optional",
        "flag-0102-dms-time-lock-required",
        "Known feature flag 0x0102 (dms-time-lock) declared required",
    ),
];

fn default_ec_params() -> EcParamsSpec {
    EcParamsSpec::new(4, 2)
}

fn default_dms_policy() -> DmsPolicySpec {
    DmsPolicySpec {
        k: 2,
        n: 3,
        shares: vec![
            ShareRecordSpec {
                custodian_id: "alice".into(),
                share_data: vec![0xAA; 32],
            },
            ShareRecordSpec {
                custodian_id: "bob".into(),
                share_data: vec![0xBB; 32],
            },
            ShareRecordSpec {
                custodian_id: "carol".into(),
                share_data: vec![0xCC; 32],
            },
        ],
        reconstruction_hint: Some("Contact legal for assembly.".into()),
    }
}

/// Add the EC/DMS section a flag-gated manifest must carry so the
/// harness can walk past the optional section.
fn apply_gated_sections(spec: &mut ManifestSpec) {
    let has_ec = spec.feature_flags.iter().any(|flag| flag.flag_id == 0x0001);
    let has_dms = spec.feature_flags.iter().any(|flag| flag.flag_id == 0x0002);
    if has_ec && spec.ec_params.is_none() {
        spec.ec_params = Some(default_ec_params());
    }
    if has_dms && spec.dms_policy.is_none() {
        spec.dms_policy = Some(default_dms_policy());
    }
}

fn push_flag_group(
    out: &mut Vec<Vector>,
    name: &'static str,
    description: &'static str,
    ids: &[u16],
    required: bool,
) {
    let mut spec = seeded_spec(name);
    spec.feature_flags = ids
        .iter()
        .map(|&flag_id| FeatureFlagSpec { flag_id, required })
        .collect();
    apply_gated_sections(&mut spec);
    out.push(Vector {
        name,
        description,
        spec,
    });
}

const UNKNOWN_OPTIONAL_CASES: &[(u16, &str, &str)] = &[
    (
        0x0042,
        "unknown-flag-0042-optional",
        "Unknown optional feature flag 0x0042 is ignored (§18.2)",
    ),
    (
        0x0005,
        "unknown-flag-0005-optional",
        "Unknown optional feature flag 0x0005 is ignored (§18.2)",
    ),
    (
        0x01FF,
        "unknown-flag-01ff-optional",
        "Unknown optional feature flag 0x01FF is ignored (§18.2)",
    ),
    (
        0x0200,
        "unknown-flag-0200-optional",
        "Unknown optional feature flag 0x0200 is ignored (§18.2)",
    ),
    (
        0xFFFF,
        "unknown-flag-ffff-optional",
        "Unknown optional feature flag 0xFFFF is ignored (§18.2)",
    ),
];

#[allow(clippy::too_many_lines)]
fn feature_flag_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    for &(flag_id, optional_name, optional_desc, required_name, required_desc) in KNOWN_FLAG_CASES {
        for (name, description, required) in [
            (optional_name, optional_desc, false),
            (required_name, required_desc, true),
        ] {
            let mut spec = seeded_spec(name);
            spec.feature_flags = vec![FeatureFlagSpec { flag_id, required }];
            apply_gated_sections(&mut spec);
            out.push(Vector {
                name,
                description,
                spec,
            });
        }
    }

    let all_known: Vec<u16> = KNOWN_FEATURE_FLAGS.to_vec();
    let all_known_reversed: Vec<u16> = all_known.iter().rev().copied().collect();
    push_flag_group(
        &mut out,
        "flags-all-known-optional",
        "Every KNOWN_FEATURE_FLAGS id declared optional",
        &all_known,
        false,
    );
    push_flag_group(
        &mut out,
        "flags-all-known-required",
        "Every KNOWN_FEATURE_FLAGS id declared required",
        &all_known,
        true,
    );
    push_flag_group(
        &mut out,
        "flags-all-known-reversed-optional",
        "Every KNOWN_FEATURE_FLAGS id in reverse order, optional",
        &all_known_reversed,
        false,
    );
    push_flag_group(
        &mut out,
        "flags-locator-all-optional",
        "All five locator flags (0x0010-0x0014) declared optional",
        &[0x0010, 0x0011, 0x0012, 0x0013, 0x0014],
        false,
    );
    push_flag_group(
        &mut out,
        "flags-locator-all-required",
        "All five locator flags (0x0010-0x0014) declared required",
        &[0x0010, 0x0011, 0x0012, 0x0013, 0x0014],
        true,
    );
    push_flag_group(
        &mut out,
        "flags-codec-all-optional",
        "All codec flags (0x0020-0x0022) declared optional",
        &[0x0020, 0x0021, 0x0022],
        false,
    );
    push_flag_group(
        &mut out,
        "flags-codec-all-required",
        "All codec flags (0x0020-0x0022) declared required",
        &[0x0020, 0x0021, 0x0022],
        true,
    );
    push_flag_group(
        &mut out,
        "flags-experimental-all-optional",
        "All experimental flags (0x0100-0x0102) declared optional",
        &[0x0100, 0x0101, 0x0102],
        false,
    );
    push_flag_group(
        &mut out,
        "flags-experimental-all-required",
        "All experimental flags (0x0100-0x0102) declared required",
        &[0x0100, 0x0101, 0x0102],
        true,
    );
    push_flag_group(
        &mut out,
        "flags-standard-group-optional",
        "Standard non-section flags declared optional",
        &[
            0x0003, 0x0004, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0020, 0x0021, 0x0022,
        ],
        false,
    );
    push_flag_group(
        &mut out,
        "flags-standard-group-required",
        "Standard non-section flags declared required",
        &[
            0x0003, 0x0004, 0x0010, 0x0011, 0x0012, 0x0013, 0x0014, 0x0020, 0x0021, 0x0022,
        ],
        true,
    );
    push_flag_group(
        &mut out,
        "flags-ec-dms-pair-optional",
        "EC and DMS flags declared optional with both sections present",
        &[0x0001, 0x0002],
        false,
    );
    push_flag_group(
        &mut out,
        "flags-ec-dms-pair-required",
        "EC and DMS flags declared required with both sections present",
        &[0x0001, 0x0002],
        true,
    );

    let mut mixed = seeded_spec("flags-mixed-required-optional");
    mixed.feature_flags = vec![
        FeatureFlagSpec {
            flag_id: 0x0001,
            required: true,
        },
        FeatureFlagSpec {
            flag_id: 0x0002,
            required: false,
        },
        FeatureFlagSpec {
            flag_id: 0x0012,
            required: false,
        },
        FeatureFlagSpec {
            flag_id: 0x0020,
            required: true,
        },
        FeatureFlagSpec {
            flag_id: 0x0100,
            required: false,
        },
    ];
    apply_gated_sections(&mut mixed);
    out.push(Vector {
        name: "flags-mixed-required-optional",
        description: "Mixed required and optional known feature flags",
        spec: mixed,
    });

    for &(flag_id, name, description) in UNKNOWN_OPTIONAL_CASES {
        let mut spec = seeded_spec(name);
        spec.feature_flags = vec![FeatureFlagSpec {
            flag_id,
            required: false,
        }];
        out.push(Vector {
            name,
            description,
            spec,
        });
    }

    let mut multiple_unknown = seeded_spec("unknown-flag-multiple-optional");
    multiple_unknown.feature_flags = vec![
        FeatureFlagSpec {
            flag_id: 0x0042,
            required: false,
        },
        FeatureFlagSpec {
            flag_id: 0x0200,
            required: false,
        },
    ];
    out.push(Vector {
        name: "unknown-flag-multiple-optional",
        description: "Two unknown optional flags are both ignored (§18.2)",
        spec: multiple_unknown,
    });

    let mut mixed_unknown = seeded_spec("unknown-flag-mixed-with-known");
    mixed_unknown.feature_flags = vec![
        FeatureFlagSpec {
            flag_id: 0x0005,
            required: false,
        },
        FeatureFlagSpec {
            flag_id: 0x0012,
            required: false,
        },
        FeatureFlagSpec {
            flag_id: 0x0042,
            required: false,
        },
    ];
    out.push(Vector {
        name: "unknown-flag-mixed-with-known",
        description: "Unknown optional flags mixed with a known flag",
        spec: mixed_unknown,
    });

    out
}

// ---------------------------------------------------------------------------
// Metadata reference family
// ---------------------------------------------------------------------------

fn metadata_locator_vector(
    name: &'static str,
    description: &'static str,
    locators: Vec<String>,
) -> Vector {
    let mut spec = seeded_spec(name);
    spec.metadata_reference = MetadataReferenceSpec::External {
        metadata_hash: hash_section(name.as_bytes()),
        locators,
    };
    Vector {
        name,
        description,
        spec,
    }
}

#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn metadata_locator_vectors() -> Vec<Vector> {
    const SINGLE: &[(&str, &str, &str)] = &[
        (
            "metadata-locator-file",
            "External metadata with a flat file: locator",
            "file:metadata.bin",
        ),
        (
            "metadata-locator-http",
            "External metadata with an http: locator",
            "http://mirror.example.com/metadata.bin",
        ),
        (
            "metadata-locator-https",
            "External metadata with an https: locator",
            "https://cdn.example.com/metadata.bin",
        ),
        (
            "metadata-locator-s3",
            "External metadata with an s3: locator and query",
            "s3://bucket-name/metadata.bin?region=us-east-1",
        ),
        (
            "metadata-locator-ipfs",
            "External metadata with an ipfs: locator",
            "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
        ),
        (
            "metadata-locator-limni-p2p",
            "External metadata with a limni-p2p: locator",
            "limni-p2p://12D3KooWabc/metadata",
        ),
        (
            "metadata-locator-scheme-grammar",
            "External metadata with an RFC 3986 scheme using + and -",
            "weird+scheme.v2-x:payload",
        ),
    ];
    let mut out: Vec<Vector> = SINGLE
        .iter()
        .map(|&(name, description, uri)| {
            metadata_locator_vector(name, description, vec![uri.to_owned()])
        })
        .collect();
    out.push(metadata_locator_vector(
        "metadata-locator-min-length",
        "External metadata with the 4-byte minimum locator",
        vec!["a:bc".into()],
    ));
    out.push(metadata_locator_vector(
        "metadata-locator-max-length",
        "External metadata with a 4096-byte locator (ceiling)",
        vec![format!("file:///{}", "a".repeat(4088))],
    ));
    out.push(metadata_locator_vector(
        "metadata-locator-length-255",
        "External metadata with a 255-byte locator",
        vec![format!("file:{}", "x".repeat(250))],
    ));
    out.push(metadata_locator_vector(
        "metadata-locator-utf8",
        "External metadata with a UTF-8 locator",
        vec!["file:///données/métadonnées.bin".into()],
    ));

    const MIRRORED: &[(&str, &str, &[&str])] = &[
        (
            "metadata-locators-mirrored-2",
            "External metadata mirrored to file: and https:",
            &["file:metadata.bin", "https://cdn.example.com/metadata.bin"],
        ),
        (
            "metadata-locators-mirrored-3",
            "External metadata mirrored to three schemes",
            &[
                "file:metadata.bin",
                "http://mirror.example.com/metadata.bin",
                "https://cdn.example.com/metadata.bin",
            ],
        ),
        (
            "metadata-locators-mirrored-4",
            "External metadata mirrored to four schemes",
            &[
                "file:metadata.bin",
                "s3://bucket/metadata.bin",
                "ipfs://bafymetadata",
                "https://cdn.example.com/metadata.bin",
            ],
        ),
        (
            "metadata-locators-mirrored-5",
            "External metadata mirrored to all five locator schemes",
            &[
                "file:metadata.bin",
                "http://mirror.example.com/metadata.bin",
                "https://cdn.example.com/metadata.bin",
                "s3://bucket/metadata.bin",
                "ipfs://bafymetadata",
            ],
        ),
        (
            "metadata-locators-same-scheme-file-2",
            "External metadata with two file: locators",
            &["file:a.bin", "file:b.bin"],
        ),
        (
            "metadata-locators-same-scheme-https-3",
            "External metadata with three https: locators",
            &[
                "https://a.example/m.bin",
                "https://b.example/m.bin",
                "https://c.example/m.bin",
            ],
        ),
        (
            "metadata-locators-many-8",
            "External metadata with eight mixed locators",
            &[
                "file:a.bin",
                "http://a.example/m",
                "https://a.example/m",
                "s3://a/m",
                "ipfs://a",
                "file:b.bin",
                "https://b.example/m",
                "limni-p2p://node/m",
            ],
        ),
        (
            "metadata-locators-order-swapped",
            "External metadata with https: before file:",
            &["https://cdn.example.com/metadata.bin", "file:metadata.bin"],
        ),
    ];
    for &(name, description, uris) in MIRRORED {
        out.push(metadata_locator_vector(
            name,
            description,
            uris.iter().map(|uri| (*uri).to_owned()).collect(),
        ));
    }
    out
}

fn push_checksum_vector(
    out: &mut Vec<Vector>,
    name: &'static str,
    description: &'static str,
    metadata_hash: [u8; 32],
) {
    let mut spec = minimal_spec();
    spec.metadata_reference = MetadataReferenceSpec::External {
        metadata_hash,
        locators: vec!["file:///var/lib/limnifs/metadata.bin".into()],
    };
    out.push(Vector {
        name,
        description,
        spec,
    });
}

fn pattern_hash(seed: u8, step: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        let offset = u8::try_from(index).expect("hash index < 32");
        *byte = seed.wrapping_add(offset.wrapping_mul(step));
    }
    out
}

fn metadata_checksum_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    let mut single_first = [0u8; 32];
    single_first[0] = 0x01;
    let mut single_last = [0u8; 32];
    single_last[31] = 0x80;
    let mut alternating = [0u8; 32];
    for (index, byte) in alternating.iter_mut().enumerate() {
        if index % 2 == 0 {
            *byte = 0xFF;
        }
    }
    let mut half_ff = [0u8; 32];
    for byte in &mut half_ff[..16] {
        *byte = 0xFF;
    }
    push_checksum_vector(
        &mut out,
        "metadata-checksum-zero",
        "External metadata with an all-zero metadata hash",
        [0x00; 32],
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-ones",
        "External metadata with an all-0xFF metadata hash",
        [0xFF; 32],
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-single-bit-first",
        "External metadata with one low bit in the first hash byte",
        single_first,
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-single-bit-last",
        "External metadata with one high bit in the last hash byte",
        single_last,
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-pattern-ascending",
        "External metadata with an ascending metadata hash pattern",
        pattern_hash(0, 1),
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-pattern-descending",
        "External metadata with a descending metadata hash pattern",
        pattern_hash(255, 255),
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-pattern-alternating",
        "External metadata with an alternating 0x00/0xFF metadata hash",
        alternating,
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-blake3-known",
        "External metadata whose hash is BLAKE3 of a known blob",
        hash_section(b"limnifs conformance metadata blob"),
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-all-5a",
        "External metadata with an all-0x5A metadata hash",
        [0x5A; 32],
    );
    push_checksum_vector(
        &mut out,
        "metadata-checksum-half-ff",
        "External metadata with the first half 0xFF and second half zero",
        half_ff,
    );
    out
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = u32::from(seed).wrapping_mul(0x9E37_79B1).wrapping_add(1);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out.push((state >> 24) as u8);
    }
    out.truncate(len);
    out
}

fn inlined_metadata_vector(
    name: &'static str,
    description: &'static str,
    metadata: Vec<u8>,
) -> Vector {
    let mut spec = minimal_spec();
    spec.metadata_reference = MetadataReferenceSpec::Inlined { metadata };
    Vector {
        name,
        description,
        spec,
    }
}

fn inline_metadata_vectors() -> Vec<Vector> {
    const SIZES: &[(&str, &str, usize, u8)] = &[
        (
            "inline-metadata-1-byte",
            "Inline metadata blob of 1 byte",
            1,
            0x11,
        ),
        (
            "inline-metadata-2-bytes",
            "Inline metadata blob of 2 bytes",
            2,
            0x12,
        ),
        (
            "inline-metadata-63-bytes",
            "Inline metadata blob of 63 bytes",
            63,
            0x13,
        ),
        (
            "inline-metadata-64-bytes",
            "Inline metadata blob of 64 bytes",
            64,
            0x14,
        ),
        (
            "inline-metadata-127-bytes",
            "Inline metadata blob of 127 bytes",
            127,
            0x15,
        ),
        (
            "inline-metadata-128-bytes-distinct",
            "128-byte inline metadata blob with distinct content",
            128,
            0xDD,
        ),
        (
            "inline-metadata-255-bytes",
            "Inline metadata blob of 255 bytes",
            255,
            0x16,
        ),
        (
            "inline-metadata-256-bytes",
            "Inline metadata blob of 256 bytes",
            256,
            0x17,
        ),
        (
            "inline-metadata-1024-bytes",
            "Inline metadata blob of 1024 bytes",
            1024,
            0x18,
        ),
        (
            "inline-metadata-4096-bytes",
            "Inline metadata blob of 4096 bytes",
            4096,
            0x19,
        ),
        (
            "inline-metadata-65536-bytes",
            "Inline metadata blob of 65536 bytes",
            65536,
            0x1A,
        ),
    ];
    let mut out: Vec<Vector> = SIZES
        .iter()
        .map(|&(name, description, len, seed)| {
            inlined_metadata_vector(name, description, pattern_bytes(len, seed))
        })
        .collect();
    out.push(inlined_metadata_vector(
        "inline-metadata-ceiling-minus-one",
        "Inline metadata at 1 MiB - 1 byte",
        vec![0xEE; 1_048_575],
    ));
    out.push(inlined_metadata_vector(
        "inline-metadata-ceiling-exact",
        "Inline metadata at the exact 1 MiB ceiling",
        vec![0xED; 1_048_576],
    ));
    out.push(inlined_metadata_vector(
        "inline-metadata-binary-pattern-256",
        "Inline metadata carrying bytes 0x00..=0xFF",
        (0..=255u8).collect(),
    ));
    out
}

fn metadata_reference_vectors() -> Vec<Vector> {
    let mut out = metadata_locator_vectors();
    out.extend(metadata_checksum_vectors());
    out.extend(inline_metadata_vectors());
    out
}

// ---------------------------------------------------------------------------
// Slab index family
// ---------------------------------------------------------------------------

fn slab_hash(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        let offset = u8::try_from(index).expect("hash index < 32");
        *byte = seed.wrapping_add(offset.wrapping_mul(7));
    }
    out
}

fn slab_entry(ordinal: u64, hash: [u8; 32], locators: Vec<String>) -> SlabIndexEntrySpec {
    SlabIndexEntrySpec {
        slab_id: SlabId::new(ordinal, hash),
        locators,
    }
}

fn slab_index_vector(
    name: &'static str,
    description: &'static str,
    entries: Vec<SlabIndexEntrySpec>,
) -> Vector {
    let mut spec = seeded_spec(name);
    spec.slab_index = entries;
    Vector {
        name,
        description,
        spec,
    }
}

fn one_slab_locator_vector(
    name: &'static str,
    description: &'static str,
    locators: Vec<String>,
) -> Vector {
    slab_index_vector(
        name,
        description,
        vec![slab_entry(0, hash_section(name.as_bytes()), locators)],
    )
}

#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn slab_index_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    out.push(one_slab_locator_vector(
        "slab-count-1-https",
        "Single slab served over https:",
        vec!["https://cdn.example.com/slab-0.bin".into()],
    ));
    const COUNTS: &[(&str, &str, usize)] = &[
        ("slab-count-2", "Two slabs in the index", 2),
        ("slab-count-4", "Four slabs in the index", 4),
        ("slab-count-5", "Five slabs in the index", 5),
        ("slab-count-8", "Eight slabs in the index", 8),
        ("slab-count-16", "Sixteen slabs in the index", 16),
        ("slab-count-32", "Thirty-two slabs in the index", 32),
        ("slab-count-64", "Sixty-four slabs in the index", 64),
        ("slab-count-100", "One hundred slabs in the index", 100),
    ];
    for &(name, description, count) in COUNTS {
        let entries = (0..count)
            .map(|index| {
                let ordinal = u64::try_from(index).expect("slab index fits u64");
                let hash = slab_hash(u8::try_from(index % 251).expect("mod 251 fits u8") + 1);
                slab_entry(
                    ordinal,
                    hash,
                    vec![format!("file:///var/lib/limnifs/slab-{index}.bin")],
                )
            })
            .collect();
        out.push(slab_index_vector(name, description, entries));
    }

    out.push(slab_index_vector(
        "slab-ordinal-zero-new",
        "Single slab with ordinal 0 and a non-zero hash",
        vec![slab_entry(
            0,
            slab_hash(0x21),
            vec!["file:slab-0.bin".into()],
        )],
    ));
    out.push(slab_index_vector(
        "slab-ordinal-one",
        "Single slab with ordinal 1",
        vec![slab_entry(
            1,
            slab_hash(0x22),
            vec!["file:slab-1.bin".into()],
        )],
    ));
    out.push(slab_index_vector(
        "slab-ordinal-max",
        "Single slab with ordinal u64::MAX",
        vec![slab_entry(
            u64::MAX,
            slab_hash(0x23),
            vec!["file:slab-max.bin".into()],
        )],
    ));
    out.push(slab_index_vector(
        "slab-ordinals-sparse",
        "Three slabs with sparse ordinals (0, 1000, u64::MAX)",
        vec![
            slab_entry(0, slab_hash(0x24), vec!["file:slab-0.bin".into()]),
            slab_entry(1000, slab_hash(0x25), vec!["file:slab-1000.bin".into()]),
            slab_entry(u64::MAX, slab_hash(0x26), vec!["file:slab-max.bin".into()]),
        ],
    ));
    out.push(slab_index_vector(
        "slab-same-hash-different-ordinals",
        "Two slabs sharing a hash but with distinct ordinals",
        vec![
            slab_entry(0, [0x77; 32], vec!["file:slab-0.bin".into()]),
            slab_entry(1, [0x77; 32], vec!["file:slab-1.bin".into()]),
        ],
    ));
    out.push(slab_index_vector(
        "slab-same-ordinal-different-hashes",
        "Two slabs sharing an ordinal but with distinct hashes",
        vec![
            slab_entry(7, slab_hash(0x31), vec!["file:slab-a.bin".into()]),
            slab_entry(7, slab_hash(0x32), vec!["file:slab-b.bin".into()]),
        ],
    ));
    out.push(slab_index_vector(
        "slab-ordinals-descending",
        "Five slabs listed in descending ordinal order",
        (1..=5)
            .rev()
            .map(|ordinal| {
                slab_entry(
                    ordinal,
                    slab_hash(u8::try_from(ordinal).expect("ordinal fits u8") + 0x40),
                    vec![format!("file:slab-{ordinal}.bin")],
                )
            })
            .collect(),
    ));
    out.push(slab_index_vector(
        "slab-ordinal-large-set",
        "Four slabs with ordinals starting at 1,000,000",
        (0..4)
            .map(|offset| {
                slab_entry(
                    1_000_000 + offset,
                    slab_hash(0x50 + u8::try_from(offset).expect("offset fits u8")),
                    vec![format!("file:slab-{offset}.bin")],
                )
            })
            .collect(),
    ));

    out.push(slab_index_vector(
        "slab-hash-ones",
        "Single slab with an all-0xFF content hash",
        vec![slab_entry(0, [0xFF; 32], vec!["file:slab-0.bin".into()])],
    ));
    let ascending_hash: [u8; 32] =
        std::array::from_fn(|index| u8::try_from(index).expect("index < 32"));
    out.push(slab_index_vector(
        "slab-hash-pattern-ascending",
        "Single slab with an ascending hash pattern",
        vec![slab_entry(
            0,
            ascending_hash,
            vec!["file:slab-0.bin".into()],
        )],
    ));
    out.push(slab_index_vector(
        "slab-hash-blake3",
        "Single slab whose hash is BLAKE3 of a known label",
        vec![slab_entry(
            0,
            hash_section(b"slab content"),
            vec!["file:slab-0.bin".into()],
        )],
    ));
    let mut single_bit = [0u8; 32];
    single_bit[0] = 0x01;
    out.push(slab_index_vector(
        "slab-hash-single-bit-first",
        "Single slab with one low bit in the first hash byte",
        vec![slab_entry(0, single_bit, vec!["file:slab-0.bin".into()])],
    ));

    out.push(one_slab_locator_vector(
        "slab-locator-file-flat",
        "Slab with a flat file: locator",
        vec!["file:slab-0.bin".into()],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-http",
        "Slab with an http: locator",
        vec!["http://mirror.example.com/slab-0.bin".into()],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-https",
        "Slab with an https: locator",
        vec!["https://cdn.example.com/slab-0.bin".into()],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-s3",
        "Slab with an s3: locator and query",
        vec!["s3://bucket/slab-0.bin?region=us-east-1".into()],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-ipfs",
        "Slab with an ipfs: locator",
        vec![
            "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/slab-0.bin".into(),
        ],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-limni-p2p",
        "Slab with a limni-p2p: locator",
        vec!["limni-p2p://12D3KooWabc/slab-0".into()],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-min-length",
        "Slab with the 4-byte minimum locator",
        vec!["s:ab".into()],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-max-length",
        "Slab with a 4096-byte locator (ceiling)",
        vec![format!("file:///{}", "a".repeat(4088))],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-length-255",
        "Slab with a 255-byte locator",
        vec![format!("file:{}", "x".repeat(250))],
    ));
    out.push(one_slab_locator_vector(
        "slab-locator-utf8",
        "Slab with a UTF-8 locator",
        vec!["file:///données/slab.bin".into()],
    ));
    out.push(one_slab_locator_vector(
        "slab-locators-same-scheme-mixed",
        "One slab with two file: and two https: locators",
        vec![
            "file:slab-0.bin".into(),
            "file:slab-0-mirror.bin".into(),
            "https://a.example/slab-0.bin".into(),
            "https://b.example/slab-0.bin".into(),
        ],
    ));
    out.push(one_slab_locator_vector(
        "slab-locators-order-swapped",
        "One slab with https: listed before file:",
        vec![
            "https://cdn.example.com/slab-0.bin".into(),
            "file:slab-0.bin".into(),
        ],
    ));
    out.push(slab_index_vector(
        "slab-locators-mixed-per-slab",
        "Two slabs each mirrored to four locator schemes",
        vec![
            slab_entry(
                0,
                slab_hash(0x61),
                vec![
                    "file:slab-0.bin".into(),
                    "http://a.example/slab-0.bin".into(),
                    "https://a.example/slab-0.bin".into(),
                    "s3://bucket/slab-0.bin".into(),
                ],
            ),
            slab_entry(
                1,
                slab_hash(0x62),
                vec![
                    "file:slab-1.bin".into(),
                    "http://a.example/slab-1.bin".into(),
                    "https://a.example/slab-1.bin".into(),
                    "ipfs://bafyslab-1.bin".into(),
                ],
            ),
        ],
    ));
    out
}

// ---------------------------------------------------------------------------
// EC params family
// ---------------------------------------------------------------------------

fn ec_vector(
    name: &'static str,
    description: &'static str,
    required: bool,
    ec: EcParamsSpec,
) -> Vector {
    let mut spec = seeded_spec(name);
    spec.feature_flags = vec![FeatureFlagSpec {
        flag_id: 0x0001,
        required,
    }];
    spec.ec_params = Some(ec);
    Vector {
        name,
        description,
        spec,
    }
}

#[allow(clippy::too_many_lines, clippy::items_after_statements)]
fn ec_params_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    out.push(ec_vector(
        "ec-params-flag-optional",
        "EC params (4, 2) with the EC flag declared optional",
        false,
        EcParamsSpec::new(4, 2),
    ));
    const KM_CASES: &[(&str, &str, u8, u8)] = &[
        (
            "ec-params-k1-m1",
            "EC params (1, 1) — smallest shard counts",
            1,
            1,
        ),
        ("ec-params-k2-m1", "EC params (2, 1)", 2, 1),
        ("ec-params-k1-m2", "EC params (1, 2)", 1, 2),
        ("ec-params-k3-m1", "EC params (3, 1)", 3, 1),
        ("ec-params-k8-m4", "EC params (8, 4)", 8, 4),
        ("ec-params-k10-m4", "EC params (10, 4)", 10, 4),
        (
            "ec-params-k127-m128",
            "EC params (127, 128) — exactly 255 shards",
            127,
            128,
        ),
        (
            "ec-params-k254-m1",
            "EC params (254, 1) — largest k",
            254,
            1,
        ),
        (
            "ec-params-k1-m254",
            "EC params (1, 254) — largest m",
            1,
            254,
        ),
    ];
    for &(name, description, k, m) in KM_CASES {
        out.push(ec_vector(name, description, true, EcParamsSpec::new(k, m)));
    }

    let mut one_override = EcParamsSpec::new(4, 2);
    one_override.overrides.push(EcOverrideSpec {
        slab_id: SlabId::new(0, [0u8; 32]),
        k: 3,
        m: 2,
    });
    out.push(ec_vector(
        "ec-params-override-one",
        "EC params (4, 2) with one per-slab override (3, 2)",
        true,
        one_override,
    ));

    let mut three_overrides = EcParamsSpec::new(4, 2);
    let slab_ids: Vec<SlabId> = (0..3)
        .map(|index| {
            SlabId::new(
                index,
                slab_hash(0x70 + u8::try_from(index).expect("index fits u8")),
            )
        })
        .collect();
    let mut three_spec = seeded_spec("ec-params-overrides-three");
    three_spec.feature_flags = vec![FeatureFlagSpec {
        flag_id: 0x0001,
        required: true,
    }];
    three_spec.slab_index = slab_ids
        .iter()
        .enumerate()
        .map(|(index, id)| slab_entry(id.ordinal, id.hash, vec![format!("file:slab-{index}.bin")]))
        .collect();
    for (index, id) in slab_ids.iter().enumerate() {
        three_overrides.overrides.push(EcOverrideSpec {
            slab_id: *id,
            k: u8::try_from(2 + index).expect("override k fits u8"),
            m: 2,
        });
    }
    three_spec.ec_params = Some(three_overrides);
    out.push(Vector {
        name: "ec-params-overrides-three",
        description: "EC params (4, 2) with three per-slab overrides",
        spec: three_spec,
    });

    let mut boundary_override = EcParamsSpec::new(4, 2);
    boundary_override.overrides.push(EcOverrideSpec {
        slab_id: SlabId::new(0, slab_hash(0x71)),
        k: 254,
        m: 1,
    });
    out.push(ec_vector(
        "ec-params-override-boundary",
        "EC params with a per-slab override at k=254, m=1",
        true,
        boundary_override,
    ));

    let mut many = EcParamsSpec::new(4, 2);
    let mut many_spec = seeded_spec("ec-params-many-overrides-10");
    many_spec.feature_flags = vec![FeatureFlagSpec {
        flag_id: 0x0001,
        required: true,
    }];
    let many_ids: Vec<SlabId> = (0..10)
        .map(|index| {
            SlabId::new(
                index,
                slab_hash(0x80 + u8::try_from(index).expect("index fits u8")),
            )
        })
        .collect();
    many_spec.slab_index = many_ids
        .iter()
        .enumerate()
        .map(|(index, id)| slab_entry(id.ordinal, id.hash, vec![format!("file:slab-{index}.bin")]))
        .collect();
    for (index, id) in many_ids.iter().enumerate() {
        many.overrides.push(EcOverrideSpec {
            slab_id: *id,
            k: u8::try_from(2 + (index % 4)).expect("override k fits u8"),
            m: 1,
        });
    }
    many_spec.ec_params = Some(many);
    out.push(Vector {
        name: "ec-params-many-overrides-10",
        description: "EC params with ten per-slab overrides",
        spec: many_spec,
    });
    out
}

// ---------------------------------------------------------------------------
// DMS policy family
// ---------------------------------------------------------------------------

fn share(custodian_id: &str, byte: u8, len: usize) -> ShareRecordSpec {
    ShareRecordSpec {
        custodian_id: custodian_id.to_owned(),
        share_data: vec![byte; len],
    }
}

fn dms_vector(
    name: &'static str,
    description: &'static str,
    required: bool,
    policy: DmsPolicySpec,
) -> Vector {
    let mut spec = seeded_spec(name);
    spec.feature_flags = vec![FeatureFlagSpec {
        flag_id: 0x0002,
        required,
    }];
    spec.dms_policy = Some(policy);
    Vector {
        name,
        description,
        spec,
    }
}

fn make_dms(
    k: u8,
    shares: Vec<ShareRecordSpec>,
    reconstruction_hint: Option<String>,
) -> DmsPolicySpec {
    let n = u8::try_from(shares.len()).expect("share count fits u8");
    DmsPolicySpec {
        k,
        n,
        shares,
        reconstruction_hint,
    }
}

#[allow(clippy::too_many_lines)]
fn dms_policy_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    out.push(dms_vector(
        "dms-1-of-1",
        "DMS 1-of-1 policy with one share",
        true,
        make_dms(1, vec![share("alice", 0xAA, 32)], None),
    ));
    out.push(dms_vector(
        "dms-1-of-2",
        "DMS 1-of-2 policy with two shares",
        true,
        make_dms(
            1,
            vec![share("alice", 0xAA, 32), share("bob", 0xBB, 32)],
            Some("one of two custodians".into()),
        ),
    ));
    out.push(dms_vector(
        "dms-2-of-2",
        "DMS 2-of-2 policy with two shares",
        true,
        make_dms(
            2,
            vec![share("alice", 0xAA, 32), share("bob", 0xBB, 32)],
            Some("both custodians required".into()),
        ),
    ));
    out.push(dms_vector(
        "dms-3-of-5",
        "DMS 3-of-5 policy with five shares",
        true,
        make_dms(
            3,
            vec![
                share("alice", 0x01, 32),
                share("bob", 0x02, 32),
                share("carol", 0x03, 32),
                share("dave", 0x04, 32),
                share("erin", 0x05, 32),
            ],
            Some("three of five custodians".into()),
        ),
    ));
    out.push(dms_vector(
        "dms-5-of-5",
        "DMS 5-of-5 policy with five shares",
        true,
        make_dms(
            5,
            (0..5)
                .map(|index| {
                    share(
                        &format!("custodian-{index}"),
                        u8::try_from(index + 1).expect("share index fits u8"),
                        32,
                    )
                })
                .collect(),
            None,
        ),
    ));
    out.push(dms_vector(
        "dms-2-of-3-flag-optional",
        "DMS 2-of-3 policy with the DMS flag declared optional",
        false,
        default_dms_policy(),
    ));
    out.push(dms_vector(
        "dms-share-data-1-byte",
        "DMS policy with a 1-byte share payload",
        true,
        make_dms(1, vec![share("alice", 0x01, 1)], None),
    ));
    out.push(dms_vector(
        "dms-share-data-1024-bytes",
        "DMS policy with a 1024-byte share payload (ceiling)",
        true,
        make_dms(1, vec![share("alice", 0xAB, 1024)], None),
    ));
    out.push(dms_vector(
        "dms-hint-none",
        "DMS policy without a reconstruction hint",
        true,
        make_dms(
            2,
            vec![share("alice", 0xAA, 32), share("bob", 0xBB, 32)],
            None,
        ),
    ));
    out.push(dms_vector(
        "dms-hint-4096-bytes",
        "DMS policy with a 4096-byte reconstruction hint (ceiling)",
        true,
        make_dms(1, vec![share("alice", 0xAA, 32)], Some("a".repeat(4096))),
    ));
    out.push(dms_vector(
        "dms-custodian-id-4096-bytes",
        "DMS policy with a 4096-byte custodian id (ceiling)",
        true,
        make_dms(
            1,
            vec![ShareRecordSpec {
                custodian_id: "a".repeat(4096),
                share_data: vec![0x01],
            }],
            None,
        ),
    ));
    out.push(dms_vector(
        "dms-custodian-unicode",
        "DMS policy with UTF-8 custodian ids",
        true,
        make_dms(
            2,
            vec![share("álice", 0xAA, 32), share("bøb", 0xBB, 32)],
            None,
        ),
    ));
    out.push(dms_vector(
        "dms-many-shares-16",
        "DMS 8-of-16 policy with sixteen shares",
        true,
        make_dms(
            8,
            (0..16)
                .map(|index| {
                    share(
                        &format!("c{index}"),
                        u8::try_from(index).expect("share index fits u8"),
                        32,
                    )
                })
                .collect(),
            None,
        ),
    ));
    out.push(dms_vector(
        "dms-max-shares-255",
        "DMS 128-of-255 policy at the maximum share count",
        true,
        make_dms(
            128,
            (0..255)
                .map(|index| {
                    share(
                        &format!("c{index}"),
                        u8::try_from(index).expect("share index fits u8"),
                        1,
                    )
                })
                .collect(),
            None,
        ),
    ));
    out.push(dms_vector(
        "dms-distinct-share-sizes",
        "DMS policy with shares of 1, 33 and 1024 bytes",
        true,
        make_dms(
            1,
            vec![
                share("alice", 0x11, 1),
                share("bob", 0x22, 33),
                share("carol", 0x33, 1024),
            ],
            None,
        ),
    ));
    out
}

// ---------------------------------------------------------------------------
// History family
// ---------------------------------------------------------------------------

fn root(byte: u8) -> ManifestRoot {
    ManifestRoot::from_bytes([byte; 32])
}

fn history_entry(
    op: HistoryOpSpec,
    timestamp_ns: u64,
    inputs: Vec<ManifestRoot>,
    params: Vec<u8>,
) -> HistoryEntrySpec {
    HistoryEntrySpec {
        op,
        timestamp_ns,
        inputs,
        params,
    }
}

fn history_vector(
    name: &'static str,
    description: &'static str,
    entries: Vec<HistoryEntrySpec>,
) -> Vector {
    let mut spec = seeded_spec(name);
    spec.history = entries;
    Vector {
        name,
        description,
        spec,
    }
}

const TIMESTAMP_CASES: &[(&str, &str, u64)] = &[
    (
        "history-timestamp-1",
        "Build history with timestamp 1 ns",
        1,
    ),
    (
        "history-timestamp-one-second",
        "Build history with timestamp 1 second",
        1_000_000_000,
    ),
    (
        "history-timestamp-2024-ns",
        "Build history with timestamp 1_735_000_000_000_000_000 ns",
        1_735_000_000_000_000_000,
    ),
    (
        "history-timestamp-u32-max",
        "Build history with timestamp u32::MAX",
        u32::MAX as u64,
    ),
    (
        "history-timestamp-u32-max-plus-one",
        "Build history with timestamp u32::MAX + 1",
        (u32::MAX as u64) + 1,
    ),
    (
        "history-timestamp-i64-max",
        "Build history with timestamp i64::MAX",
        9_223_372_036_854_775_807,
    ),
    (
        "history-timestamp-u64-max",
        "Build history with timestamp u64::MAX",
        u64::MAX,
    ),
    (
        "history-timestamp-alternating-bits",
        "Build history with alternating 0xAAAA_AAAA_AAAA_AAAA timestamp",
        0xAAAA_AAAA_AAAA_AAAA,
    ),
];

#[allow(
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::vec_init_then_push
)]
fn history_vectors() -> Vec<Vector> {
    let mut out = Vec::new();

    out.push(history_vector(
        "history-op-build-params",
        "Build history entry carrying FastCDC params",
        vec![history_entry(
            HistoryOpSpec::Build,
            7,
            Vec::new(),
            b"fastcdc:64K".to_vec(),
        )],
    ));
    out.push(history_vector(
        "history-op-delta",
        "Single delta history entry with one parent input",
        vec![history_entry(
            HistoryOpSpec::Delta,
            1_735_000_000_000_000_000,
            vec![root(0x11)],
            b"diff-alg=1".to_vec(),
        )],
    ));
    out.push(history_vector(
        "history-op-flatten",
        "Single flatten history entry with two inputs",
        vec![history_entry(
            HistoryOpSpec::Flatten,
            1_000,
            vec![root(0x21), root(0x22)],
            Vec::new(),
        )],
    ));
    out.push(history_vector(
        "history-op-turnover",
        "Single turnover history entry with maximum timestamp",
        vec![history_entry(
            HistoryOpSpec::Turnover,
            u64::MAX,
            vec![root(0x31)],
            b"turnover-policy".to_vec(),
        )],
    ));
    out.push(history_vector(
        "history-op-deepen",
        "Single deepen history entry",
        vec![history_entry(
            HistoryOpSpec::Deepen,
            42,
            vec![root(0x41)],
            b"max-ratio".to_vec(),
        )],
    ));

    for &(name, description, timestamp_ns) in TIMESTAMP_CASES {
        out.push(history_vector(
            name,
            description,
            vec![history_entry(
                HistoryOpSpec::Build,
                timestamp_ns,
                Vec::new(),
                Vec::new(),
            )],
        ));
    }

    out.push(history_vector(
        "history-inputs-one",
        "Delta history entry with one parent input",
        vec![history_entry(
            HistoryOpSpec::Delta,
            0,
            vec![root(0x11)],
            Vec::new(),
        )],
    ));
    out.push(history_vector(
        "history-inputs-two",
        "Flatten history entry with two inputs",
        vec![history_entry(
            HistoryOpSpec::Flatten,
            0,
            vec![root(0x11), root(0x22)],
            Vec::new(),
        )],
    ));
    out.push(history_vector(
        "history-inputs-three",
        "Flatten history entry with three inputs",
        vec![history_entry(
            HistoryOpSpec::Flatten,
            0,
            vec![root(0x11), root(0x22), root(0x33)],
            Vec::new(),
        )],
    ));
    out.push(history_vector(
        "history-inputs-eight",
        "Turnover history entry with eight inputs",
        vec![history_entry(
            HistoryOpSpec::Turnover,
            0,
            (1..=8u8).map(root).collect(),
            Vec::new(),
        )],
    ));
    out.push(history_vector(
        "history-inputs-duplicate",
        "Flatten history entry with a duplicated input root",
        vec![history_entry(
            HistoryOpSpec::Flatten,
            0,
            vec![root(0x44), root(0x44)],
            Vec::new(),
        )],
    ));
    out.push(history_vector(
        "history-inputs-extremes",
        "Flatten history entry with all-zero and all-0xFF inputs",
        vec![history_entry(
            HistoryOpSpec::Flatten,
            0,
            vec![root(0x00), root(0xFF)],
            Vec::new(),
        )],
    ));

    const PARAMS_CASES: &[(&str, &str, usize, u8)] = &[
        (
            "history-params-1-byte",
            "Build history with 1-byte params",
            1,
            0x42,
        ),
        (
            "history-params-16-bytes",
            "Build history with 16-byte params",
            16,
            0x11,
        ),
        (
            "history-params-64-bytes",
            "Build history with 64-byte params",
            64,
            0x22,
        ),
        (
            "history-params-255-bytes",
            "Build history with 255-byte params",
            255,
            0x33,
        ),
        (
            "history-params-256-bytes",
            "Build history with 256-byte params",
            256,
            0x44,
        ),
        (
            "history-params-4095-bytes",
            "Build history with 4095-byte params",
            4095,
            0x55,
        ),
        (
            "history-params-4096-bytes-ceiling",
            "Build history with 4096-byte params (ceiling)",
            4096,
            0x66,
        ),
    ];
    for &(name, description, len, byte) in PARAMS_CASES {
        out.push(history_vector(
            name,
            description,
            vec![history_entry(
                HistoryOpSpec::Build,
                0,
                Vec::new(),
                vec![byte; len],
            )],
        ));
    }

    out.push(history_vector(
        "history-two-entries-build-deepen",
        "History chain: build then deepen",
        vec![
            build_entry(),
            history_entry(
                HistoryOpSpec::Deepen,
                1_000,
                vec![root(0x11)],
                vec![0xDD; 16],
            ),
        ],
    ));
    out.push(history_vector(
        "history-three-entries-build-delta-flatten",
        "History chain: build, delta, flatten",
        vec![
            build_entry(),
            history_entry(HistoryOpSpec::Delta, 10, vec![root(0x11)], b"d".to_vec()),
            history_entry(
                HistoryOpSpec::Flatten,
                20,
                vec![root(0x22), root(0x33)],
                b"f".to_vec(),
            ),
        ],
    ));
    out.push(history_vector(
        "history-all-ops",
        "History chain containing every HistoryOp variant",
        vec![
            build_entry(),
            history_entry(HistoryOpSpec::Delta, 10, vec![root(0x11)], b"d".to_vec()),
            history_entry(
                HistoryOpSpec::Flatten,
                20,
                vec![root(0x22), root(0x33)],
                b"f".to_vec(),
            ),
            history_entry(HistoryOpSpec::Turnover, 30, vec![root(0x44)], b"t".to_vec()),
            history_entry(HistoryOpSpec::Deepen, 40, vec![root(0x55)], b"p".to_vec()),
        ],
    ));
    out.push(history_vector(
        "history-chain-ten",
        "History chain of ten entries",
        history_chain(10),
    ));
    out.push(history_vector(
        "history-chain-thirty-two",
        "History chain of thirty-two entries",
        history_chain(32),
    ));
    out.push(history_vector(
        "history-chain-hundred",
        "History chain of one hundred entries",
        history_chain(100),
    ));
    out.push(history_vector(
        "history-repeated-deepen",
        "History chain with three repeated deepen entries",
        (0..3)
            .map(|index| history_entry(HistoryOpSpec::Deepen, index, vec![root(0x11)], Vec::new()))
            .collect(),
    ));
    out.push(history_vector(
        "history-mixed-timestamps-descending",
        "History entries with descending timestamps",
        vec![
            history_entry(HistoryOpSpec::Build, 3_000, Vec::new(), Vec::new()),
            history_entry(HistoryOpSpec::Delta, 2_000, vec![root(0x11)], Vec::new()),
            history_entry(HistoryOpSpec::Flatten, 1_000, vec![root(0x22)], Vec::new()),
            history_entry(HistoryOpSpec::Turnover, 0, vec![root(0x33)], Vec::new()),
        ],
    ));
    out.push(history_vector(
        "history-two-entries-each-with-inputs",
        "Two history entries that both carry two inputs",
        vec![
            history_entry(
                HistoryOpSpec::Flatten,
                10,
                vec![root(0x11), root(0x22)],
                Vec::new(),
            ),
            history_entry(
                HistoryOpSpec::Turnover,
                20,
                vec![root(0x33), root(0x44)],
                Vec::new(),
            ),
        ],
    ));

    out
}

fn history_chain(count: usize) -> Vec<HistoryEntrySpec> {
    let mut entries = Vec::with_capacity(count);
    if count == 0 {
        return entries;
    }
    entries.push(build_entry());
    for index in 1..count {
        entries.push(history_entry(
            HistoryOpSpec::Deepen,
            u64::try_from(index).expect("chain index fits u64"),
            vec![root(0x11)],
            Vec::new(),
        ));
    }
    entries
}

// ---------------------------------------------------------------------------
// Trailer family (profile descriptor, dictionary section, delta linkage)
// ---------------------------------------------------------------------------

fn trailer_vector(name: &'static str, description: &'static str) -> Vector {
    Vector {
        name,
        description,
        spec: seeded_spec(name),
    }
}

fn profile_with_defaults(name: Option<&str>) -> ProfileDescriptorSpec {
    ProfileDescriptorSpec::with_default_flags(name)
}

fn dictionary_one() -> DictionarySectionSpec {
    DictionarySectionSpec {
        dicts: vec![DictionarySpec {
            codec_id: 0x02,
            class_id: 0x00,
            data: pattern_bytes(1024, 0x42),
        }],
        drops: Vec::new(),
    }
}

/// Version-2 content-addressed dictionary section with one entry: the
/// dictionary bytes live in a drop whose `DropId` is `BLAKE3` of them.
fn dictionary_v2_one() -> DictionarySectionSpec {
    DictionarySectionSpec {
        dicts: Vec::new(),
        drops: vec![DictionaryDropSpec {
            codec_id: 0x02,
            class_id: 0x00,
            drop_id: hash_section(b"limnifs-conformance-dictionary-v2-text"),
        }],
    }
}

#[allow(clippy::too_many_lines)]
fn trailer_vectors() -> Vec<Vector> {
    let mut out = Vec::new();

    let mut basic = trailer_vector(
        "trailer-profile-basic",
        "Trailer with a named profile descriptor",
    );
    basic.spec.profile_descriptor = Some(profile_with_defaults(Some("balanced")));
    out.push(basic);

    let mut no_name = trailer_vector(
        "trailer-profile-no-name",
        "Trailer with an unnamed profile descriptor",
    );
    no_name.spec.profile_descriptor = Some(profile_with_defaults(None));
    out.push(no_name);

    let mut rw = trailer_vector(
        "trailer-profile-rw-auto-turnover",
        "Profile descriptor with all feature flags off and RW/auto-turnover on",
    );
    rw.spec.profile_descriptor = Some(ProfileDescriptorSpec {
        profile_name: Some("max-write-rw".into()),
        blake3_hashing: false,
        cross_file_dedup: false,
        content_classification: false,
        integrity_verify: false,
        read_write: true,
        auto_turnover: true,
    });
    out.push(rw);

    let max_name = "p".repeat(64);
    let mut max_len = trailer_vector(
        "trailer-profile-name-max-64",
        "Profile descriptor with a 64-byte name (parser cap)",
    );
    max_len.spec.profile_descriptor = Some(profile_with_defaults(Some(&max_name)));
    out.push(max_len);

    let mut all_flags = trailer_vector(
        "trailer-profile-all-flags",
        "Profile descriptor with all six flag bits set",
    );
    all_flags.spec.profile_descriptor = Some(ProfileDescriptorSpec {
        profile_name: Some("competitive".into()),
        blake3_hashing: true,
        cross_file_dedup: true,
        content_classification: true,
        integrity_verify: true,
        read_write: true,
        auto_turnover: true,
    });
    out.push(all_flags);

    let mut empty_dict = trailer_vector(
        "trailer-dictionary-empty",
        "Trailer with an empty dictionary section",
    );
    empty_dict.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: Vec::new(),
        drops: Vec::new(),
    });
    out.push(empty_dict);

    let mut one_dict = trailer_vector("trailer-dictionary-one", "Trailer with one zstd dictionary");
    one_dict.spec.dictionary_section = Some(dictionary_one());
    out.push(one_dict);

    let mut two_dicts = trailer_vector("trailer-dictionary-two", "Trailer with two dictionaries");
    two_dicts.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: vec![
            DictionarySpec {
                codec_id: 0x02,
                class_id: 0x00,
                data: pattern_bytes(512, 0x51),
            },
            DictionarySpec {
                codec_id: 0x04,
                class_id: 0x01,
                data: pattern_bytes(256, 0x52),
            },
        ],
        drops: Vec::new(),
    });
    out.push(two_dicts);

    let mut three_dicts = trailer_vector(
        "trailer-dictionary-three",
        "Trailer with three dictionaries",
    );
    three_dicts.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: vec![
            DictionarySpec {
                codec_id: 0x02,
                class_id: 0x00,
                data: pattern_bytes(128, 0x61),
            },
            DictionarySpec {
                codec_id: 0x01,
                class_id: 0x01,
                data: pattern_bytes(64, 0x62),
            },
            DictionarySpec {
                codec_id: 0x04,
                class_id: 0x02,
                data: pattern_bytes(32, 0x63),
            },
        ],
        drops: Vec::new(),
    });
    out.push(three_dicts);

    let mut empty_data = trailer_vector(
        "trailer-dictionary-empty-data",
        "Dictionary section with zero-length dictionary data",
    );
    empty_data.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: vec![DictionarySpec {
            codec_id: 0x02,
            class_id: 0x00,
            data: Vec::new(),
        }],
        drops: Vec::new(),
    });
    out.push(empty_data);

    let mut codec_ids = trailer_vector(
        "trailer-dictionary-codec-ids",
        "Dictionary section spanning several codec ids",
    );
    codec_ids.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: vec![
            DictionarySpec {
                codec_id: 0x00,
                class_id: 0x00,
                data: pattern_bytes(16, 0x71),
            },
            DictionarySpec {
                codec_id: 0x01,
                class_id: 0x01,
                data: pattern_bytes(16, 0x72),
            },
            DictionarySpec {
                codec_id: 0x02,
                class_id: 0x02,
                data: pattern_bytes(16, 0x73),
            },
            DictionarySpec {
                codec_id: 0x29,
                class_id: 0x03,
                data: pattern_bytes(16, 0x74),
            },
        ],
        drops: Vec::new(),
    });
    out.push(codec_ids);

    let mut v2_one = trailer_vector(
        "trailer-dictionary-v2-one",
        "Trailer with a version-2 content-addressed dictionary section (one entry)",
    );
    v2_one.spec.dictionary_section = Some(dictionary_v2_one());
    out.push(v2_one);

    let mut v2_two = trailer_vector(
        "trailer-dictionary-v2-two",
        "Trailer with a version-2 content-addressed dictionary section (two entries)",
    );
    v2_two.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: Vec::new(),
        drops: vec![
            DictionaryDropSpec {
                codec_id: 0x02,
                class_id: 0x00,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v2-text-2"),
            },
            DictionaryDropSpec {
                codec_id: 0x02,
                class_id: 0x01,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v2-binary-2"),
            },
        ],
    });
    out.push(v2_two);

    let mut v2_profile_delta = trailer_vector(
        "trailer-dictionary-v2-profile-delta",
        "Version-2 dictionary section between a profile descriptor and delta linkage",
    );
    v2_profile_delta.spec.profile_descriptor = Some(profile_with_defaults(Some("balanced")));
    v2_profile_delta.spec.dictionary_section = Some(dictionary_v2_one());
    v2_profile_delta.spec.delta_linkage = Some(DeltaLinkageSpec {
        base_root: root(0xFE),
        tree_ops: Vec::new(),
    });
    out.push(v2_profile_delta);

    // Version-3 dictionary sections (#557): the same 34-byte entry
    // layout as version 2; a ZSTD entry (codec 0x02) is a trained
    // dictionary drop, a prefix-capable codec entry (0x03 xz, 0x32
    // text-xform, 0x33 shuffle+xz, 0x34 xml-xform) names the source
    // drop whose plaintext's canonical prefix view is the consumer
    // group's LZMA preset dictionary.
    let mut v3_mixed = trailer_vector(
        "trailer-dictionary-v3-mixed",
        "Version-3 dictionary section: one ZSTD trained entry plus one xml-xform warm-start prefix entry",
    );
    v3_mixed.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: Vec::new(),
        drops: vec![
            DictionaryDropSpec {
                codec_id: 0x02,
                class_id: 0x00,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v3-text"),
            },
            DictionaryDropSpec {
                codec_id: 0x34,
                class_id: 0x02,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v3-prefix-source"),
            },
        ],
    });
    out.push(v3_mixed);

    let mut v3_prefix_codecs = trailer_vector(
        "trailer-dictionary-v3-prefix-codecs",
        "Version-3 dictionary section with a warm-start prefix entry for every prefix-capable codec (xz, text-xform, shuffle+xz, xml-xform)",
    );
    v3_prefix_codecs.spec.dictionary_section = Some(DictionarySectionSpec {
        dicts: Vec::new(),
        drops: vec![
            DictionaryDropSpec {
                codec_id: 0x03,
                class_id: 0x02,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v3-prefix-xz"),
            },
            DictionaryDropSpec {
                codec_id: 0x32,
                class_id: 0x03,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v3-prefix-text"),
            },
            DictionaryDropSpec {
                codec_id: 0x33,
                class_id: 0x04,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v3-prefix-shuffle"),
            },
            DictionaryDropSpec {
                codec_id: 0x34,
                class_id: 0x05,
                drop_id: hash_section(b"limnifs-conformance-dictionary-v3-prefix-xml"),
            },
        ],
    });
    out.push(v3_prefix_codecs);

    let mut delta_minimal = trailer_vector(
        "trailer-delta-minimal",
        "Trailer with a delta linkage and no tree ops",
    );
    delta_minimal.spec.delta_linkage = Some(DeltaLinkageSpec {
        base_root: root(0xAB),
        tree_ops: Vec::new(),
    });
    out.push(delta_minimal);

    let mut delta_profile = trailer_vector(
        "trailer-delta-with-profile",
        "Profile descriptor followed by a delta linkage",
    );
    delta_profile.spec.profile_descriptor = Some(profile_with_defaults(Some("layer")));
    delta_profile.spec.delta_linkage = Some(DeltaLinkageSpec {
        base_root: root(0xFF),
        tree_ops: Vec::new(),
    });
    out.push(delta_profile);

    let tree_op_cases: &[(&str, &str, TreeOpSpec)] = &[
        (
            "trailer-delta-tree-op-add",
            "Delta linkage with an Add tree op",
            TreeOpSpec {
                kind: TreeOpKindSpec::Add,
                path: "usr/bin/newtool".into(),
                inode_number: Some(42),
            },
        ),
        (
            "trailer-delta-tree-op-remove",
            "Delta linkage with a Remove tree op",
            TreeOpSpec {
                kind: TreeOpKindSpec::Remove,
                path: "usr/bin/oldtool".into(),
                inode_number: None,
            },
        ),
        (
            "trailer-delta-tree-op-replace",
            "Delta linkage with a Replace tree op",
            TreeOpSpec {
                kind: TreeOpKindSpec::Replace,
                path: "etc/config".into(),
                inode_number: Some(7),
            },
        ),
    ];
    for (name, description, op) in tree_op_cases {
        let mut vector = trailer_vector(name, description);
        vector.spec.profile_descriptor = Some(profile_with_defaults(Some("layer")));
        vector.spec.delta_linkage = Some(DeltaLinkageSpec {
            base_root: root(0xFF),
            tree_ops: vec![op.clone()],
        });
        out.push(vector);
    }

    let mut all_tree_ops = trailer_vector(
        "trailer-delta-all-tree-ops",
        "Delta linkage carrying Add, Remove and Replace tree ops",
    );
    all_tree_ops.spec.profile_descriptor = Some(profile_with_defaults(Some("layer")));
    all_tree_ops.spec.delta_linkage = Some(DeltaLinkageSpec {
        base_root: root(0xFF),
        tree_ops: vec![
            TreeOpSpec {
                kind: TreeOpKindSpec::Add,
                path: "usr/bin/newtool".into(),
                inode_number: Some(42),
            },
            TreeOpSpec {
                kind: TreeOpKindSpec::Remove,
                path: "usr/bin/oldtool".into(),
                inode_number: None,
            },
            TreeOpSpec {
                kind: TreeOpKindSpec::Replace,
                path: "etc/config".into(),
                inode_number: Some(7),
            },
            TreeOpSpec {
                kind: TreeOpKindSpec::Add,
                path: "données/é".into(),
                inode_number: Some(100),
            },
        ],
    });
    out.push(all_tree_ops);

    let mut profile_dict = trailer_vector(
        "trailer-profile-dictionary",
        "Profile descriptor followed by a dictionary section",
    );
    profile_dict.spec.profile_descriptor = Some(profile_with_defaults(Some("balanced")));
    profile_dict.spec.dictionary_section = Some(dictionary_one());
    out.push(profile_dict);

    let mut all_three = trailer_vector(
        "trailer-profile-dictionary-delta",
        "Trailer with profile descriptor, dictionary section and delta linkage",
    );
    all_three.spec.profile_descriptor = Some(profile_with_defaults(Some("balanced")));
    all_three.spec.dictionary_section = Some(dictionary_one());
    all_three.spec.delta_linkage = Some(DeltaLinkageSpec {
        base_root: root(0xFF),
        tree_ops: Vec::new(),
    });
    out.push(all_three);

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_v0_1_has_build_history_entry() {
        let v = minimal_v0_1();
        assert_eq!(v.spec.history.len(), 1);
        assert_eq!(v.spec.history[0].op, HistoryOpSpec::Build);
    }

    #[test]
    fn minimal_v0_1_with_flags_declares_two_flags() {
        let v = minimal_v0_1_with_flags();
        assert_eq!(v.spec.feature_flags.len(), 2);
        assert!(v.spec.feature_flags[0].required);
        assert!(!v.spec.feature_flags[1].required);
    }

    #[test]
    fn all_vectors_have_at_least_one_history_entry() {
        // Spec invariant: every image has at least the build entry.
        for vector in all_vectors() {
            assert!(
                !vector.spec.history.is_empty(),
                "vector {} has no history entries",
                vector.name
            );
        }
    }

    #[test]
    fn all_vector_names_are_unique() {
        let names: Vec<_> = all_vectors().into_iter().map(|v| v.name).collect();
        let unique: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(names.len(), unique.len(), "duplicate vector names");
    }

    #[test]
    fn all_vectors_have_unique_merkle_roots() {
        // Two declaratively distinct vectors must produce distinct
        // ManifestRoots (otherwise the Merkle formula is broken).
        let mut roots: std::collections::HashSet<_> = std::collections::HashSet::new();
        for vector in all_vectors() {
            let artifact = crate::builder::ManifestBuilder::new(vector.spec.clone()).build();
            assert!(
                roots.insert(artifact.merkle_root),
                "vector {} produced a Merkle root already seen",
                vector.name
            );
        }
    }

    #[test]
    fn all_vectors_floor_is_one_hundred() {
        let count = all_vectors().len();
        assert!(
            count >= 100,
            "conformance suite must carry at least 100 vectors, found {count}"
        );
    }

    #[test]
    fn known_feature_flag_registry_is_fully_covered() {
        let vectors = all_vectors();
        for &flag_id in KNOWN_FEATURE_FLAGS {
            assert!(
                vectors.iter().any(|vector| vector
                    .spec
                    .feature_flags
                    .iter()
                    .any(|flag| flag.flag_id == flag_id)),
                "no vector declares known feature flag 0x{flag_id:04X}"
            );
        }
    }

    #[test]
    fn every_history_op_variant_is_covered() {
        let vectors = all_vectors();
        for op in [
            HistoryOpSpec::Build,
            HistoryOpSpec::Delta,
            HistoryOpSpec::Flatten,
            HistoryOpSpec::Turnover,
            HistoryOpSpec::Deepen,
        ] {
            assert!(
                vectors
                    .iter()
                    .any(|vector| vector.spec.history.iter().any(|entry| entry.op == op)),
                "no vector carries history op {op:?}"
            );
        }
    }

    #[test]
    fn every_trailer_section_is_covered() {
        let vectors = all_vectors();
        assert!(vectors
            .iter()
            .any(|vector| vector.spec.profile_descriptor.is_some()));
        assert!(vectors
            .iter()
            .any(|vector| vector.spec.dictionary_section.is_some()));
        assert!(vectors
            .iter()
            .filter_map(|vector| vector.spec.dictionary_section.as_ref())
            .any(|section| !section.dicts.is_empty()));
        assert!(vectors
            .iter()
            .filter_map(|vector| vector.spec.dictionary_section.as_ref())
            .any(|section| !section.drops.is_empty()));
        assert!(vectors
            .iter()
            .any(|vector| vector.spec.delta_linkage.is_some()));
    }

    #[test]
    fn differential_vectors_are_a_subset_of_all_vectors() {
        let all = all_vectors().len();
        let differential = differential_vectors().len();
        assert!(differential <= all);
        assert!(differential > 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn negative_vectors_fail_closed() {
        let mut cases: Vec<Vector> = Vec::new();

        let mut unknown_required = seeded_spec("negative-unknown-required-flag");
        unknown_required.feature_flags = vec![FeatureFlagSpec {
            flag_id: 0x0042,
            required: true,
        }];
        cases.push(Vector {
            name: "negative-unknown-required-flag",
            description: "Unknown required flag must fail closed",
            spec: unknown_required,
        });

        let mut zero_flag = seeded_spec("negative-zero-flag-id");
        zero_flag.feature_flags = vec![FeatureFlagSpec {
            flag_id: 0x0000,
            required: false,
        }];
        cases.push(Vector {
            name: "negative-zero-flag-id",
            description: "Reserved flag id 0x0000 must fail",
            spec: zero_flag,
        });

        let mut duplicate_flag = seeded_spec("negative-duplicate-flag-id");
        duplicate_flag.feature_flags = vec![
            FeatureFlagSpec {
                flag_id: 0x0012,
                required: false,
            },
            FeatureFlagSpec {
                flag_id: 0x0012,
                required: true,
            },
        ];
        cases.push(Vector {
            name: "negative-duplicate-flag-id",
            description: "Duplicate feature-flag ids must fail",
            spec: duplicate_flag,
        });

        let mut empty_history = seeded_spec("negative-empty-history");
        empty_history.history = Vec::new();
        cases.push(Vector {
            name: "negative-empty-history",
            description: "Empty history section must fail",
            spec: empty_history,
        });

        let mut oversized_params = seeded_spec("negative-history-params-oversized");
        oversized_params.history = vec![history_entry(
            HistoryOpSpec::Build,
            0,
            Vec::new(),
            vec![0xEE; 4097],
        )];
        cases.push(Vector {
            name: "negative-history-params-oversized",
            description: "History params above the 4 KiB ceiling must fail",
            spec: oversized_params,
        });

        let mut no_metadata_source = seeded_spec("negative-empty-metadata-reference");
        no_metadata_source.metadata_reference = MetadataReferenceSpec::External {
            metadata_hash: [0u8; 32],
            locators: Vec::new(),
        };
        cases.push(Vector {
            name: "negative-empty-metadata-reference",
            description: "Metadata reference with no locator and no inline blob must fail",
            spec: no_metadata_source,
        });

        let mut oversized_inline = seeded_spec("negative-inline-metadata-oversized");
        oversized_inline.metadata_reference = MetadataReferenceSpec::Inlined {
            metadata: vec![0u8; 1_048_577],
        };
        cases.push(Vector {
            name: "negative-inline-metadata-oversized",
            description: "Inline metadata above 1 MiB must fail",
            spec: oversized_inline,
        });

        let mut zero_locators = seeded_spec("negative-slab-zero-locators");
        zero_locators.slab_index = vec![SlabIndexEntrySpec {
            slab_id: SlabId::new(0, [0u8; 32]),
            locators: Vec::new(),
        }];
        cases.push(Vector {
            name: "negative-slab-zero-locators",
            description: "Slab entry with zero locators must fail",
            spec: zero_locators,
        });

        let mut duplicate_slab = seeded_spec("negative-duplicate-slab-id");
        let duplicate_entry = slab_entry(0, slab_hash(0x11), vec!["file:slab-0.bin".into()]);
        duplicate_slab.slab_index = vec![duplicate_entry.clone(), duplicate_entry];
        cases.push(Vector {
            name: "negative-duplicate-slab-id",
            description: "Duplicate slab_id entries must fail",
            spec: duplicate_slab,
        });

        let mut bad_locator = seeded_spec("negative-locator-missing-colon");
        bad_locator.metadata_reference = MetadataReferenceSpec::External {
            metadata_hash: [0u8; 32],
            locators: vec!["abcde".into()],
        };
        cases.push(Vector {
            name: "negative-locator-missing-colon",
            description: "Locator without a scheme separator must fail",
            spec: bad_locator,
        });

        let mut short_locator = seeded_spec("negative-locator-too-short");
        short_locator.metadata_reference = MetadataReferenceSpec::External {
            metadata_hash: [0u8; 32],
            locators: vec!["a:b".into()],
        };
        cases.push(Vector {
            name: "negative-locator-too-short",
            description: "Locator below the 4-byte minimum must fail",
            spec: short_locator,
        });

        let mut long_locator = seeded_spec("negative-locator-too-long");
        long_locator.metadata_reference = MetadataReferenceSpec::External {
            metadata_hash: [0u8; 32],
            locators: vec![format!("file:///{}", "a".repeat(4090))],
        };
        cases.push(Vector {
            name: "negative-locator-too-long",
            description: "Locator above the 4 KiB ceiling must fail",
            spec: long_locator,
        });

        let mut ec_zero_k = seeded_spec("negative-ec-params-zero-k");
        ec_zero_k.feature_flags = vec![FeatureFlagSpec {
            flag_id: 0x0001,
            required: true,
        }];
        ec_zero_k.ec_params = Some(EcParamsSpec::new(0, 2));
        cases.push(Vector {
            name: "negative-ec-params-zero-k",
            description: "EC params with k = 0 must fail",
            spec: ec_zero_k,
        });

        let mut ec_too_many_shards = seeded_spec("negative-ec-params-too-many-shards");
        ec_too_many_shards.feature_flags = vec![FeatureFlagSpec {
            flag_id: 0x0001,
            required: true,
        }];
        ec_too_many_shards.ec_params = Some(EcParamsSpec::new(200, 100));
        cases.push(Vector {
            name: "negative-ec-params-too-many-shards",
            description: "EC params with k + m > 255 must fail",
            spec: ec_too_many_shards,
        });

        let mut dms_k_over_n = seeded_spec("negative-dms-k-over-n");
        dms_k_over_n.feature_flags = vec![FeatureFlagSpec {
            flag_id: 0x0002,
            required: true,
        }];
        dms_k_over_n.dms_policy = Some(DmsPolicySpec {
            k: 3,
            n: 2,
            shares: vec![share("alice", 0xAA, 32), share("bob", 0xBB, 32)],
            reconstruction_hint: None,
        });
        cases.push(Vector {
            name: "negative-dms-k-over-n",
            description: "DMS policy with k > n must fail",
            spec: dms_k_over_n,
        });

        let mut dms_share_mismatch = seeded_spec("negative-dms-share-count-mismatch");
        dms_share_mismatch.feature_flags = vec![FeatureFlagSpec {
            flag_id: 0x0002,
            required: true,
        }];
        dms_share_mismatch.dms_policy = Some(DmsPolicySpec {
            k: 2,
            n: 3,
            shares: vec![share("alice", 0xAA, 32), share("bob", 0xBB, 32)],
            reconstruction_hint: None,
        });
        cases.push(Vector {
            name: "negative-dms-share-count-mismatch",
            description: "DMS policy whose share count differs from n must fail",
            spec: dms_share_mismatch,
        });

        for vector in cases {
            let result = crate::harness::try_round_trip(&vector);
            assert!(
                result.is_err(),
                "negative vector {} unexpectedly round-tripped",
                vector.name
            );
        }
    }
}
