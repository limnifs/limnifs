//! Integration tests for proof-carrying range reads (`limnifs_core::prove`,
//! issue #563): build a real image with the writer, generate range proofs,
//! and verify them against the manifest root alone — including every
//! tamper case on the drop-chunk / membership chain.

use limnifs_core::prove::{
    prove_membership, prove_range, verify_range, ContentStatement, DropProof, Hash32,
    SliceStatement, PROOF_VERSION,
};
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, CoreError,
    ManifestCursor, ManifestRoot,
};
use limnifs_write::{write_directory_with_config, WriteConfig};

const INLINE: &[u8] = b"hello inline range world\n";
const SHARED: &[u8] = b"shared inline duplicate content\n";
const BIG_LEN: usize = 1_500_000;

fn big_content() -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(BIG_LEN);
    for _ in 0..BIG_LEN {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(u8::try_from((state >> 24) & 0xFF).unwrap());
    }
    out
}

struct Image {
    manifest: Vec<u8>,
    blob: Vec<u8>,
    root: ManifestRoot,
    reader: ImageReader,
    big: Vec<u8>,
}

fn build_image() -> Image {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = tmp.path();
    std::fs::create_dir_all(src.join("sub")).expect("mkdir sub");
    std::fs::write(src.join("small.txt"), INLINE).expect("write small");
    std::fs::write(src.join("dup-a.txt"), SHARED).expect("write dup-a");
    std::fs::write(src.join("dup-b.txt"), SHARED).expect("write dup-b");
    let big = big_content();
    std::fs::write(src.join("big.bin"), &big).expect("write big");

    let mut config = WriteConfig::default_v0_1();
    config.defaults.text_codec = "lz4".into();
    config.defaults.binary_codec = "lz4".into();
    let artifact = write_directory_with_config(src, &config).expect("pack");

    let mut cursor = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let mut meta_ref = parse_metadata_reference(&mut cursor).expect("metadata ref");
    let blob = meta_ref
        .inline_metadata
        .take()
        .expect("test image has inline metadata");
    let reader = ImageReader::from_memory(
        &artifact.bytes,
        artifact.slabs.iter().map(|s| s.bytes.clone()).collect(),
        ReadConfig::default(),
    )
    .expect("in-memory reader");

    Image {
        manifest: artifact.bytes,
        blob,
        root: artifact.merkle_root,
        reader,
        big,
    }
}

fn fetch_drop(image: &Image) -> impl Fn(&[u8; 32]) -> Result<Vec<u8>, CoreError> + '_ {
    move |drop_id| match image.reader.decoded(drop_id) {
        Some(Ok(bytes)) => Ok(bytes.to_vec()),
        Some(Err(source)) => Err(source),
        None => Err(CoreError::Corrupt {
            reason: "drop missing from every slab".into(),
        }),
    }
}

fn slice_statements(image: &Image, path: &str) -> Vec<SliceStatement> {
    let membership = prove_membership(&image.manifest, &image.blob, path).expect("membership");
    match membership.inode.content {
        ContentStatement::Slices { slices } => slices,
        other @ ContentStatement::Inline { .. } => {
            panic!("expected a slices statement, got {other:?}")
        }
    }
}

fn slice_range(content: &[u8], offset: u64, length: u64) -> &[u8] {
    let start = usize::try_from(offset).expect("offset fits usize");
    let end = usize::try_from(offset + length).expect("range end fits usize");
    &content[start..end]
}

#[test]
fn inline_range_proof_returns_the_committed_bytes() {
    let image = build_image();
    let never = |_: &[u8; 32]| -> Result<Vec<u8>, CoreError> {
        Err(CoreError::Corrupt {
            reason: "inline range must not fetch a drop".into(),
        })
    };
    let proof =
        prove_range(&image.manifest, &image.blob, "/small.txt", 6, 6, &never).expect("prove");
    assert_eq!(proof.version, PROOF_VERSION);
    assert_eq!(proof.drops.len(), 0);
    assert_eq!(proof.declared_root(), image.root);
    let verified = verify_range(image.root, &proof).expect("verify");
    assert_eq!(verified.bytes, &INLINE[6..12]);
    assert_eq!(verified.offset, 6);
    assert_eq!(verified.length, 6);
    assert_eq!(verified.membership.path, "/small.txt");

    // Whole content, an empty range, and an empty range at EOF.
    let whole = prove_range(
        &image.manifest,
        &image.blob,
        "/small.txt",
        0,
        INLINE.len() as u64,
        &never,
    )
    .expect("prove whole");
    assert_eq!(
        verify_range(image.root, &whole)
            .expect("verify whole")
            .bytes,
        INLINE
    );
    let empty =
        prove_range(&image.manifest, &image.blob, "/small.txt", 5, 0, &never).expect("empty");
    assert_eq!(
        verify_range(image.root, &empty)
            .expect("verify empty")
            .bytes
            .len(),
        0
    );
    let at_eof = prove_range(
        &image.manifest,
        &image.blob,
        "/small.txt",
        INLINE.len() as u64,
        0,
        &never,
    )
    .expect("eof");
    assert_eq!(
        verify_range(image.root, &at_eof)
            .expect("verify eof")
            .bytes
            .len(),
        0
    );

    // Ranges past EOF and overflowing ranges are refused at generation.
    assert!(prove_range(
        &image.manifest,
        &image.blob,
        "/small.txt",
        INLINE.len() as u64,
        1,
        &never
    )
    .is_err());
    assert!(prove_range(
        &image.manifest,
        &image.blob,
        "/small.txt",
        u64::MAX,
        1,
        &never
    )
    .is_err());

    // An inline proof carrying any drop proof is rejected.
    let mut bad = proof.clone();
    bad.drops.push(DropProof {
        drop_id: "b3:not-a-real-drop".into(),
        plaintext_len: 0,
        chunks: Vec::new(),
    });
    assert!(verify_range(image.root, &bad).is_err(), "inline drop proof");

    // Tampered membership chunk data still fails.
    let mut bad = proof.clone();
    bad.membership.chunks[0].data[0] ^= 0x01;
    assert!(
        verify_range(image.root, &bad).is_err(),
        "metadata chunk tamper"
    );

    // Bounds are re-checked at verification time.
    let mut bad = proof.clone();
    bad.length = INLINE.len() as u64 + 100;
    assert!(verify_range(image.root, &bad).is_err(), "length past EOF");
    let mut bad = proof.clone();
    bad.offset = u64::MAX;
    assert!(verify_range(image.root, &bad).is_err(), "offset overflow");

    // Wrong version and wrong root fail closed.
    let mut bad = proof.clone();
    bad.version = PROOF_VERSION + 1;
    assert!(verify_range(image.root, &bad).is_err(), "version");
    assert!(
        verify_range(ManifestRoot::from_bytes([0xABu8; 32]), &proof).is_err(),
        "wrong root"
    );
}

#[test]
fn shared_inline_range_proof_verifies() {
    let image = build_image();
    let never = |_: &[u8; 32]| -> Result<Vec<u8>, CoreError> {
        Err(CoreError::Corrupt {
            reason: "shared-inline range must not fetch a drop".into(),
        })
    };
    let proof =
        prove_range(&image.manifest, &image.blob, "/dup-b.txt", 7, 10, &never).expect("prove");
    assert!(proof.membership.witness.shared_inline.is_some());
    assert_eq!(proof.drops.len(), 0);
    let verified = verify_range(image.root, &proof).expect("verify");
    assert_eq!(verified.bytes, &SHARED[7..17]);
}

#[test]
fn slice_range_proofs_verify_across_chunks_and_slices() {
    let image = build_image();
    let fetch = fetch_drop(&image);
    let slices = slice_statements(&image, "/big.bin");
    assert!(
        slices.len() >= 2,
        "test file must span several slices, got {}",
        slices.len()
    );
    assert_eq!(slices.last().unwrap().file_byte_end, BIG_LEN as u64);

    let first_end = slices[0].file_byte_end;
    let cases: [(u64, u64); 8] = [
        (0, 1),
        (100, 5_000),             // interior of slice 0, crosses 1 KiB chunks
        (900, 300),               // crosses a 1 KiB chunk boundary
        (first_end - 300, 2_000), // crosses the first slice boundary
        (first_end - 1, 2),       // one byte on each side of the boundary
        (first_end, 1),           // first byte of slice 1
        (BIG_LEN as u64 - 1, 1),  // last byte
        (0, BIG_LEN as u64),      // whole file
    ];
    for (offset, length) in cases {
        let proof = prove_range(
            &image.manifest,
            &image.blob,
            "/big.bin",
            offset,
            length,
            &fetch,
        )
        .unwrap_or_else(|e| panic!("prove [{offset}, +{length}): {e}"));
        assert!(
            !proof.drops.is_empty(),
            "range [{offset}, +{length}) has drops"
        );
        let verified = verify_range(image.root, &proof)
            .unwrap_or_else(|e| panic!("verify [{offset}, +{length}): {e}"));
        assert_eq!(
            verified.bytes,
            slice_range(&image.big, offset, length),
            "range [{offset}, +{length})"
        );
        assert_eq!(verified.offset, offset);
        assert_eq!(verified.length, length);
        assert_eq!(verified.membership.path, "/big.bin");
    }

    // A small range reveals only the covering 1 KiB leaf chunks of its
    // covering drop — never the whole drop plaintext.
    let small =
        prove_range(&image.manifest, &image.blob, "/big.bin", 100, 5_000, &fetch).expect("prove");
    let revealed: usize = small
        .drops
        .iter()
        .flat_map(|d| d.chunks.iter())
        .map(|c| c.data.len())
        .sum();
    assert_eq!(revealed, 5 * 1024, "chunks 0..=4 cover bytes 100..5100");
    let drop_total: u64 = small.drops.iter().map(|d| d.plaintext_len).sum();
    assert!(
        revealed as u64 * 4 < drop_total,
        "small range revealed {revealed} of {drop_total} drop bytes"
    );

    // A zero-length range needs no drop proofs and verifies empty.
    let zero =
        prove_range(&image.manifest, &image.blob, "/big.bin", 123_456, 0, &fetch).expect("zero");
    assert_eq!(zero.drops.len(), 0);
    assert_eq!(
        verify_range(image.root, &zero)
            .expect("verify zero")
            .bytes
            .len(),
        0
    );

    // Ranges past EOF are refused at generation.
    assert!(prove_range(
        &image.manifest,
        &image.blob,
        "/big.bin",
        BIG_LEN as u64,
        1,
        &fetch
    )
    .is_err());
}

#[test]
fn prove_range_rejects_mismatched_or_missing_drop_plaintext() {
    let image = build_image();
    let bogus = |_: &[u8; 32]| -> Result<Vec<u8>, CoreError> { Ok(b"not the drop".to_vec()) };
    assert!(
        prove_range(&image.manifest, &image.blob, "/big.bin", 0, 100, &bogus).is_err(),
        "mismatched plaintext must be rejected"
    );
    let missing = |_: &[u8; 32]| -> Result<Vec<u8>, CoreError> {
        Err(CoreError::Corrupt {
            reason: "no such drop".into(),
        })
    };
    assert!(
        prove_range(&image.manifest, &image.blob, "/big.bin", 0, 100, &missing).is_err(),
        "missing plaintext must be rejected"
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn tampered_range_proofs_fail_closed() {
    let image = build_image();
    let fetch = fetch_drop(&image);
    let slices = slice_statements(&image, "/big.bin");
    let boundary = slices[0].file_byte_end;
    // The range crosses the slice boundary, so the proof carries drop
    // proofs for at least two distinct drops.
    let offset = boundary - 500;
    let length = 1_000;
    let base = prove_range(
        &image.manifest,
        &image.blob,
        "/big.bin",
        offset,
        length,
        &fetch,
    )
    .expect("prove");
    assert!(
        verify_range(image.root, &base).is_ok(),
        "untampered proof must verify"
    );
    assert!(base.drops.len() >= 2, "expected >= 2 covering drops");
    assert_eq!(
        verify_range(image.root, &base).unwrap().bytes,
        slice_range(&image.big, offset, length)
    );
    assert!(
        !base.drops[0].chunks[0].siblings.is_empty(),
        "a drop over 1 KiB has sibling chaining values"
    );

    // 1. Flip a byte in a revealed drop chunk (first and last).
    let mut bad = base.clone();
    bad.drops[0].chunks[0].data[0] ^= 0x01;
    assert!(
        verify_range(image.root, &bad).is_err(),
        "first chunk data flip"
    );
    let mut bad = base.clone();
    let last_drop = bad.drops.len() - 1;
    let last_chunk = bad.drops[last_drop].chunks.len() - 1;
    bad.drops[last_drop].chunks[last_chunk].data[0] ^= 0x01;
    assert!(
        verify_range(image.root, &bad).is_err(),
        "last chunk data flip"
    );

    // 2. Tamper with a sibling CV, drop one, or truncate the chunk bytes.
    let mut bad = base.clone();
    bad.drops[0].chunks[0].siblings[0] = Hash32::from([0u8; 32]);
    assert!(verify_range(image.root, &bad).is_err(), "sibling tamper");
    let mut bad = base.clone();
    bad.drops[0].chunks[0].siblings.pop();
    assert!(verify_range(image.root, &bad).is_err(), "missing sibling");
    let mut bad = base.clone();
    bad.drops[0].chunks[0].data.pop();
    assert!(verify_range(image.root, &bad).is_err(), "truncated chunk");

    // 3. Alter the claimed drop plaintext length.
    let base_len = base.drops[0].plaintext_len;
    for alt in [base_len + 1, base_len - 1, base_len * 2] {
        let mut bad = base.clone();
        bad.drops[0].plaintext_len = alt;
        assert!(
            verify_range(image.root, &bad).is_err(),
            "plaintext_len {alt} must fail"
        );
    }

    // 4. Swap the drop IDs between the two drop proofs.
    let mut bad = base.clone();
    let id0 = bad.drops[0].drop_id.clone();
    bad.drops[0].drop_id = bad.drops[1].drop_id.clone();
    bad.drops[1].drop_id = id0;
    assert!(verify_range(image.root, &bad).is_err(), "swapped drop ids");

    // 5. Rename a drop ID: the committed slice's drop is left unproved.
    let mut bad = base.clone();
    bad.drops[0].drop_id = "b3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
    assert!(verify_range(image.root, &bad).is_err(), "renamed drop id");

    // 6. Missing drop proof.
    let mut bad = base.clone();
    bad.drops.pop();
    assert!(
        verify_range(image.root, &bad).is_err(),
        "missing drop proof"
    );

    // 7. Extra drop proof: splice the tail drop into a head-range proof.
    let head = prove_range(&image.manifest, &image.blob, "/big.bin", 0, 10, &fetch).expect("head");
    let tail = prove_range(
        &image.manifest,
        &image.blob,
        "/big.bin",
        BIG_LEN as u64 - 10,
        10,
        &fetch,
    )
    .expect("tail");
    let mut bad = head.clone();
    bad.drops.extend(tail.drops.clone());
    assert!(verify_range(image.root, &bad).is_err(), "extra drop proof");

    // 8. Duplicate drop proof.
    let mut bad = head.clone();
    let dup = bad.drops[0].clone();
    bad.drops.push(dup);
    assert!(
        verify_range(image.root, &bad).is_err(),
        "duplicate drop proof"
    );

    // 9. Drop a revealed chunk: the range is no longer covered.
    let mut bad = base.clone();
    bad.drops[0].chunks.pop();
    assert!(verify_range(image.root, &bad).is_err(), "missing chunk");

    // 10. Shift the declared offset away from the revealed chunks.
    let mut bad = base.clone();
    bad.offset = BIG_LEN as u64 - length - 10;
    assert!(verify_range(image.root, &bad).is_err(), "offset tamper");

    // 11. Grow the declared length past the covered bytes / past EOF.
    let mut bad = base.clone();
    bad.length = length + 1_000_000;
    assert!(
        verify_range(image.root, &bad).is_err(),
        "length past coverage"
    );
    let mut bad = base.clone();
    bad.length = BIG_LEN as u64 + 1 - bad.offset;
    assert!(verify_range(image.root, &bad).is_err(), "length past EOF");

    // 12. Membership tampering still fails closed.
    let mut bad = base.clone();
    bad.membership.path = "/small.txt".to_owned();
    assert!(verify_range(image.root, &bad).is_err(), "path tamper");
    let mut bad = base.clone();
    bad.membership.chunks[0].data[0] ^= 0x01;
    assert!(
        verify_range(image.root, &bad).is_err(),
        "membership chunk tamper"
    );

    // 13. Wrong root and wrong version.
    assert!(
        verify_range(ManifestRoot::from_bytes([0xEEu8; 32]), &base).is_err(),
        "wrong root"
    );
    let mut bad = base.clone();
    bad.version = PROOF_VERSION + 1;
    assert!(verify_range(image.root, &bad).is_err(), "wrong version");
}
