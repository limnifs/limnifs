//! End-to-end proof-of-replication spot check on a real LMSK v2 image
//! written with `defaults.seekable_v2 = true`.
//!
//! One test per process: the `frames_decoded` counter is process-wide,
//! so a single test in its own integration-test binary makes the exact
//! decode-count assertions deterministic.

use std::path::{Path, PathBuf};

use limnifs_core::por;
use limnifs_core::seekable;
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, parse_slab_index, read_external_metadata, ManifestCursor,
};
use limnifs_format::DropId;
use limnifs_write::{write_directory_with_config, WriteConfig};

fn workdir(tag: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("limnifs-por-{tag}-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

/// Low-entropy payload: one fresh byte per 8, so LZ4 compresses it and
/// the writer takes the seekable-container path rather than STORE.
fn xorshift_compressible(bytes: usize) -> Vec<u8> {
    let mut state = 0x0123_4567_89AB_CDEFu64;
    let mut out = Vec::with_capacity(bytes);
    while out.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&[state.to_le_bytes()[7]; 8]);
    }
    out.truncate(bytes);
    out
}

/// Write the image and return `(dir, image path, file drop ids)`.
fn build_v2_image() -> (PathBuf, PathBuf, Vec<DropId>) {
    let dir = workdir("roundtrip");
    let tree = dir.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");
    let big = xorshift_compressible(8 * 256 * 1024 + 1234);
    std::fs::write(tree.join("big.bin"), &big).expect("write big");

    let mut cfg = WriteConfig::default_v0_1();
    cfg.skip_chunking = true;
    cfg.dictionaries.enabled = false;
    cfg.defaults.text_codec = "lz4".into();
    cfg.defaults.binary_codec = "lz4".into();
    cfg.defaults.seekable_v2 = true;

    let art = write_directory_with_config(&tree, &cfg).expect("write");
    let image = dir.join("image.lim");
    std::fs::write(&image, &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("metadata name");
        std::fs::write(dir.join(name), &side.bytes).expect("metadata");
    }

    let manifest_bytes = std::fs::read(&image).expect("read manifest");
    let mut cursor = ManifestCursor::new(&manifest_bytes);
    let _ = parse_manifest_header(&mut cursor).expect("header");
    let _ = parse_feature_flags_section(&mut cursor).expect("flags");
    let meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let blob_bytes = match meta_ref.inline_metadata.clone() {
        Some(inline) => inline,
        None => read_external_metadata(&meta_ref, &image).expect("external metadata"),
    };
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&blob_bytes)).expect("blob");
    let root = blob.root_inode_number().expect("root");
    let _ = parse_slab_index(&mut cursor).expect("slab index");

    let map = limnifs_core::query::path_map(&blob, root).expect("path map");
    let inode_number = map.get(Path::new("big.bin")).expect("big.bin").inode_number;
    let inode = blob.inode_by_number(inode_number).expect("inode");
    let drops = limnifs_core::query::file_drops(inode);
    assert!(!drops.is_empty(), "big.bin must have a drop");
    (dir, image, drops)
}

fn open_store(image: &Path) -> SlabStore {
    let manifest_bytes = std::fs::read(image).expect("read manifest");
    let mut cursor = ManifestCursor::new(&manifest_bytes);
    let _ = parse_manifest_header(&mut cursor).expect("header");
    let _ = parse_feature_flags_section(&mut cursor).expect("flags");
    let _ = parse_metadata_reference(&mut cursor).expect("meta ref");
    let slab_index = parse_slab_index(&mut cursor).expect("slab index");
    SlabStore::load_mmap(image, &slab_index).expect("store")
}

#[test]
fn por_round_trip_decodes_only_the_challenged_frames() {
    let (dir, image, drops) = build_v2_image();
    let store = open_store(&image);
    let seed = [0x5Au8; por::POR_SEED_LEN];

    // 1. Challenge: footer parses only, no frame decode.
    let before = seekable::frames_decoded();
    let challenges = por::challenge_drops(&store, &drops, &seed, 5).expect("challenges");
    assert_eq!(
        seekable::frames_decoded() - before,
        0,
        "challenge must not decode frames"
    );
    assert_eq!(challenges.len(), 1, "big.bin is one LMSK v2 drop");
    let c = &challenges[0];
    assert_eq!(c.frame_count, 9, "8 full 256 KiB frames + short tail");
    assert_eq!(c.indices.len(), 5);
    assert_eq!(
        c.indices,
        por::challenge(c.drop_id.as_bytes(), c.frame_count, &seed, 5)
    );
    assert!(c.indices.windows(2).all(|w| w[0] < w[1]));
    assert!(c.indices.iter().all(|&i| i < c.frame_count));

    // 2. Respond: decodes EXACTLY the challenged count (one decode per
    // challenged frame), each checked against its footer commitment.
    let before = seekable::frames_decoded();
    let response = por::respond(&store, c.drop_id.as_bytes(), &c.indices).expect("respond");
    assert_eq!(
        seekable::frames_decoded() - before,
        c.indices.len() as u64,
        "respond decodes exactly the challenged frames"
    );
    assert_eq!(response.len(), c.indices.len());

    // 3. Verify: footer commitments + returned plaintext only, never a
    // frame decode.
    let before = seekable::frames_decoded();
    let verdict =
        por::verify_response(&store, c.drop_id.as_bytes(), &c.indices, &response).expect("verify");
    assert_eq!(
        seekable::frames_decoded() - before,
        0,
        "verify must not decode frames"
    );
    assert!(verdict.is_ok());
    assert_eq!(verdict.verified, c.indices.len());
    assert!(verdict.failed_frames.is_empty(), "all responses verified");

    // 4. A tampered response fails on exactly the tampered frame.
    let mut tampered = response.clone();
    tampered[0].plaintext[0] ^= 0xFF;
    let before = seekable::frames_decoded();
    let bad =
        por::verify_response(&store, c.drop_id.as_bytes(), &c.indices, &tampered).expect("verdict");
    assert!(!bad.is_ok());
    assert_eq!(bad.failed_frames, vec![response[0].index]);
    assert_eq!(bad.verified, response.len() - 1);
    assert_eq!(
        seekable::frames_decoded() - before,
        0,
        "failed verify must not decode frames"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
