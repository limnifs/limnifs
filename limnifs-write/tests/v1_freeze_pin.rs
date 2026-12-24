//! v1.0 wire-format freeze pin (#487, `docs/format-stability.md`).
//!
//! The 1.x series promises that the default writer output for a fixed
//! input tree is byte-identical across releases: the manifest header
//! layer versions (1, 1, 1) and every section layout the default path
//! emits are frozen. New format behaviour must be opt-in behind a
//! registered feature flag (spec §14) or wait for a major bump.
//!
//! This test is that promise, machine-checked: it writes one canonical
//! fixture tree with [`WriteConfig::default_v0_1()`] under a pinned
//! `SOURCE_DATE_EPOCH` and canonicalized metadata (uid/gid zeroed,
//! permission bits normalized — the same reproducibility knobs as
//! `reproducible_imaging.rs`), then hashes every emitted byte stream
//! (manifest, each slab in ordinal order, the metadata sidecar if any).
//!
//! **Do not update the expected digests to make this test pass.** A
//! mismatch means default writer output changed, which under the v1
//! freeze is a major-version event: either revert the change, or gate
//! it behind an opt-in flag / config knob, or land it together with an
//! explicit major-version bump and a spec amendment.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use limnifs_core::{parse_manifest_header, ManifestCursor};
use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

/// Fixed `SOURCE_DATE_EPOCH` (2023-11-14T22:13:20Z): every inode mtime
/// is pinned to exactly this value, so the host clock never enters the
/// output.
const PIN: u64 = 1_700_000_000;

/// Fixture domain tag for the combined digest, so the hash cannot be
/// confused with any other `BLAKE3` use in the format.
const PIN_DOMAIN: &[u8] = b"limnifs/v1-freeze-pin\0";

/// `BLAKE3` of the manifest bytes (`limnifs_core::hash_section`).
const EXPECTED_MANIFEST_DIGEST: &str =
    "285d104653f5a36cb74769fe136dc77be13f2b73282ae52729e7bcc8caf51aa2";

/// `BLAKE3` over the length-prefixed slab byte streams, in slab-ordinal
/// order.
const EXPECTED_SLABS_DIGEST: &str =
    "6484b205a6ecf0fe4e93829ec2f43d3a5ef02ee35d7de688e8efe848acfd2a9f";

/// `BLAKE3` over the domain-tagged, length-prefixed concatenation of
/// manifest, slabs, and metadata sidecar — the whole-image pin.
const EXPECTED_ARTIFACT_DIGEST: &str =
    "d3c456dff0100c8a45e90bd96bf553efa4bc0a70d670eb24a3bf36344699b399";

fn make_workdir(name: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let p = std::env::temp_dir().join(format!(
        "limnifs-v1-freeze-{name}-{}-{nonce}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// One canonical fixture tree. Plain files and directories only — no
/// symlinks, hardlinks, or executable bits — so the tree images
/// identically on unix and non-unix hosts, and it covers both the
/// inline and slab writer paths:
///
/// - `README.txt` / `empty`: small files stay inline in the metadata
///   blob (length 0 exercises the empty-content path);
/// - `docs/notes.txt`: > `INLINE_THRESHOLD` text, so it becomes a slab
///   drop classified as text;
/// - `bin/blob.bin`: > `INLINE_THRESHOLD` patterned bytes, so it
///   becomes a slab drop classified as binary.
fn stage_canonical_tree(root: &Path) {
    std::fs::create_dir_all(root.join("bin")).expect("mkdir bin");
    std::fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    std::fs::write(root.join("README.txt"), b"limnifs v1 freeze fixture\n").expect("write readme");
    std::fs::write(root.join("empty"), b"").expect("write empty");

    let mut notes = Vec::new();
    for line in 0..200u32 {
        notes.extend_from_slice(
            format!("line {line:03}: the quick brown fox jumps over the lazy dog\n").as_bytes(),
        );
    }
    assert!(notes.len() > limnifs_write::INLINE_THRESHOLD);
    std::fs::write(root.join("docs").join("notes.txt"), &notes).expect("write notes");

    let blob: Vec<u8> = (0..9000u32).map(|i| (i % 233) as u8).collect();
    std::fs::write(root.join("bin").join("blob.bin"), &blob).expect("write blob");
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").expect("write to String cannot fail");
    }
    out
}

/// Length-prefixed `BLAKE3` chain over `parts`, domain-tagged so no two
/// different part sequences can produce the same input bytes.
fn chain_digest(parts: &[&[u8]]) -> String {
    let mut buf = Vec::new();
    buf.extend_from_slice(PIN_DOMAIN);
    for part in parts {
        buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
        buf.extend_from_slice(part);
    }
    hex(&limnifs_core::hash_section(&buf))
}

fn artifact_parts(art: &WriteArtifact) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = vec![&art.bytes];
    parts.extend(art.slabs.iter().map(|s| s.bytes.as_slice()));
    if let Some(sidecar) = &art.metadata_sidecar {
        parts.push(&sidecar.bytes);
    }
    parts
}

#[test]
fn default_writer_output_is_frozen_for_v1() {
    let base = make_workdir("canonical");
    let tree = base.join("tree");
    stage_canonical_tree(&tree);

    // `WriteConfig::default_v0_1()` is the default writer path. The
    // two reproducibility knobs pin every recorded mtime to PIN (the
    // `SOURCE_DATE_EPOCH` pin; the config field wins over the env var)
    // and canonicalize uid/gid/mode so the bytes depend on content
    // alone, not on the host's clock, user, or umask.
    let config = WriteConfig::default_v0_1()
        .with_source_date_epoch(PIN)
        .with_normalized_metadata();
    let art = write_directory_with_config(&tree, &config).expect("pack canonical tree");

    // Fixture shape: metadata stays inline (small tree), and the two
    // > INLINE_THRESHOLD files land in a slab.
    assert!(
        art.metadata_sidecar.is_none(),
        "canonical fixture must keep metadata inline"
    );
    assert!(
        !art.slabs.is_empty(),
        "canonical fixture must exercise the slab path"
    );

    // The frozen manifest header: (drop_store, metadata, manifest) = (1, 1, 1).
    let mut cursor = ManifestCursor::new(&art.bytes);
    let header = parse_manifest_header(&mut cursor).expect("parse manifest header");
    assert_eq!(
        (
            header.drop_store_version,
            header.metadata_version,
            header.manifest_version
        ),
        (1, 1, 1),
        "the v1.0 freeze closes the manifest header at (1, 1, 1) — see docs/format-stability.md"
    );

    let manifest = hex(&limnifs_core::hash_section(&art.bytes));
    let slabs = chain_digest(
        &art.slabs
            .iter()
            .map(|s| s.bytes.as_slice())
            .collect::<Vec<_>>(),
    );
    let artifact = chain_digest(&artifact_parts(&art));

    assert_eq!(
        manifest, EXPECTED_MANIFEST_DIGEST,
        "default writer manifest bytes changed (v1 freeze, #487).\n\
         actual manifest digest: {manifest}\n\
         The 1.x manifest header (1,1,1) and section layouts are frozen;\n\
         a format change must be opt-in behind a registered feature flag\n\
         or wait for a major bump — see docs/format-stability.md."
    );
    assert_eq!(
        slabs, EXPECTED_SLABS_DIGEST,
        "default writer slab bytes changed (v1 freeze, #487).\n\
         actual slabs digest: {slabs}\n\
         The 1.x slab header and drop-record layout are frozen; a format\n\
         change must be opt-in behind a registered feature flag or wait\n\
         for a major bump — see docs/format-stability.md."
    );
    assert_eq!(
        artifact, EXPECTED_ARTIFACT_DIGEST,
        "default writer output changed (v1 freeze, #487).\n\
         actual artifact digest: {artifact}\n\
         Every emitted stream (manifest + slabs + metadata sidecar) is\n\
         frozen for the 1.x series — see docs/format-stability.md."
    );

    let _ = std::fs::remove_dir_all(&base);
}
