//! `LimniFS` conformance suite.
//!
//! Declarative test vectors plus a [`builder`] that encodes them into
//! valid `.lim` byte sequences. Each vector names its expected
//! [`limnifs_format::ManifestRoot`] so a pass means identity-level
//! agreement, not just "didn't crash".
//!
//! ## Layout
//!
//! | Module | Owns |
//! |---|---|
//! | [`builder`] | Manifest encoder: declarative spec → wire bytes + `ManifestRoot` |
//! | [`vectors`] | The declarative vectors themselves |
//! | [`harness`] | Round-trip harness: encode → parse → assert identity |
//!
//! ## Vector families
//!
//! [`vectors::all_vectors`] carries 200+ declarative manifest vectors:
//! header version boundaries, feature-flag combinations (every
//! `KNOWN_FEATURE_FLAGS` id as optional and required, plus groups and
//! unknown-optional flags), metadata reference locator/checksum/inline
//! variants, slab index counts and ordinals, EC params and per-slab
//! overrides, DMS policies, every `HistoryOp` with timestamp/input/params/
//! chain boundaries, and the optional trailer sections (profile
//! descriptor, dictionary section, delta linkage). Drop-record and
//! slab-header vectors live in `tests/slab_record_vectors.rs` (codec ids
//! `0x00..=0x29`, record and header boundaries); negative manifest
//! vectors assert fail-closed rejection.
//!
//! ## Black-box invariant
//!
//! The conformance harness never links the reader-under-test as a
//! library — it speaks the format only. The [`builder`] DOES depend
//! on `limnifs-core` (it uses `compute_merkle_root` to derive expected
//! outputs), but that is the generator side, not the verification side.
//! Future third-party adapters plug in by reading the same fixture
//! bytes; they never share code with the generator.

#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

pub mod builder;
pub mod differential;
pub mod fuzz_seeds;
pub mod harness;
pub mod pins;
pub mod vectors;

pub use builder::{ManifestArtifact, ManifestBuilder, ManifestSpec};
pub use differential::{
    differential_metadata, differential_rejection, differential_root, run_limni_py, run_limni_rust,
    should_run, CliReport, Mutation, DIFFERENTIAL_ENV_VAR,
};
pub use vectors::minimal_v0_1;
