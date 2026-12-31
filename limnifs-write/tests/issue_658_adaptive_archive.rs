//! #658: per-class adaptive seekable archive frames.
//!
//! `archive` / `max-ratio-blocks` encode each solid group as an LMSK v2
//! container of adaptive frames: `brotli-lw` (0x38) frames for
//! text-class groups and `shuffle+zstd` (0x0E) frames for weight-class
//! (`Binary`) groups. The tests scale the frame sizes and brotli
//! quality down so they stay fast; they pin the codec choice, the
//! frame layout, LMSK v2 commitments, determinism, round-trip and the
//! bounded cold-window decode (one frame per 8 KiB window).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::seekable::{
    frames_decoded, parse_seek_footer, DROP_FLAG_SEEKABLE, SEEKABLE_VERSION_V2,
};
use limnifs_write::config::{SeekablePolicy, XzTunables};
use limnifs_write::{profile, write_directory_with_config, WriteConfig};

static TEST_LOCK: Mutex<()> = Mutex::new(());

const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;
const KIB_U32: u32 = 1024;
const MIB_U32: u32 = 1024 * 1024;

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "limnifs-658-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

/// ASCII text lines — `Class::Text`, highly compressible.
fn text_payload(len: usize) -> Vec<u8> {
    let mut out = String::with_capacity(len + 128);
    let mut line = 0usize;
    while out.len() < len {
        use std::fmt::Write as _;
        let _ = writeln!(
            out,
            "2026-12-31 archive service=limni line={line} status={} bytes={}",
            200 + (line % 3) * 100,
            (line * 997) % 50_000
        );
        line += 1;
    }
    out.truncate(len);
    out.into_bytes()
}

/// float16-looking weight bytes: a small high-byte set over pseudorandom
/// low bytes — entropy ≈ 5 bits/byte (< 7.5), printable ratio < 0.85,
/// so the classifier calls it `Binary` (and the solid group majority
/// vote agrees).
fn weight_payload(len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len);
    let mut i = 0usize;
    while out.len() + 2 <= len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let hi = 0x3E + u8::try_from(i % 4).expect("mod 4 fits u8"); // '>', '?', '@', 'A'
        out.push(hi);
        out.push((state & 0xFF) as u8);
        i += 1;
    }
    out.resize(len, 0);
    out
}

/// Archive profile with small frames and a fast brotli quality so the
/// test stays quick. The codec/frame-size rule is what is pinned.
fn scaled_archive() -> WriteConfig {
    let mut cfg = profile::archive();
    cfg.defaults.seekable_frame_bytes = Some(512 * KIB_U32);
    cfg.codec_tunables.brotli.quality = 2;
    cfg.dictionaries.enabled = false;
    // Fixed metadata timestamps: the determinism assertion rewrites the
    // tree, so the file mtimes must not enter the metadata blob.
    cfg.source_date_epoch = Some(1_700_000_000);
    cfg.validate().expect("scaled archive config validates");
    cfg
}

struct Written {
    dir: PathBuf,
    manifest: Vec<u8>,
    slabs: Vec<Vec<u8>>,
}

fn write_image(work: &Path, cfg: &WriteConfig, name: &str, payload: &[u8]) -> Written {
    let tree = work.join(format!("tree-{name}"));
    std::fs::create_dir_all(&tree).expect("tree");
    std::fs::write(tree.join(name), payload).expect("payload");
    let art = write_directory_with_config(&tree, cfg).expect("write");
    let dir = work.join(format!("img-{name}"));
    std::fs::create_dir_all(&dir).expect("image dir");
    let manifest_path = dir.join("image.lim");
    std::fs::write(&manifest_path, &art.bytes).expect("manifest");
    let mut slabs = Vec::new();
    for slab in &art.slabs {
        let side =
            limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab name");
        std::fs::write(dir.join(side), &slab.bytes).expect("slab");
        slabs.push(slab.bytes.clone());
    }
    if let Some(side) = &art.metadata_sidecar {
        let name =
            limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat metadata name");
        std::fs::write(dir.join(name), &side.bytes).expect("metadata sidecar");
    }
    Written {
        dir,
        manifest: art.bytes,
        slabs,
    }
}

/// The single seekable drop in the image: `(codec, footer)`.
fn seekable_drop(w: &Written) -> (u8, limnifs_core::seekable::SeekFooter) {
    let mut found = Vec::new();
    for bytes in &w.slabs {
        let Ok(view) = limnifs_core::parse_slab(bytes) else {
            continue;
        };
        for rec in view.drop_records() {
            if rec.flags & DROP_FLAG_SEEKABLE == 0 {
                continue;
            }
            let start = view.solid_window_offset() + rec.offset_in_window as usize;
            let end = start + rec.len_in_window as usize;
            let footer = parse_seek_footer(&bytes[start..end]).expect("seekable footer");
            found.push((rec.representation.codec, footer));
        }
    }
    assert_eq!(found.len(), 1, "expected exactly one seekable drop");
    found.pop().expect("one seekable drop")
}

fn assert_cold_window_decodes_one_frame(
    w: &Written,
    path: &str,
    payload: &[u8],
    offset: usize,
    window: usize,
) {
    let cold = ReadConfig {
        cache_entries: 1,
        cache_bytes: 1,
        parallel_decode: false,
        frame_cache_bytes: 1,
    };
    let reader = ImageReader::open(&w.dir.join("image.lim"), cold).expect("open cold");
    let file = reader.file(path).expect("file");
    let mut buf = vec![0u8; window];
    let before = frames_decoded();
    let n = file.read_at(offset as u64, &mut buf).expect("read_at");
    assert_eq!(n, window);
    assert_eq!(&buf[..], &payload[offset..offset + window]);
    // One frame covers the window. When the window straddles a chunk-slice
    // boundary the cache-bypassed reader decodes that same frame once per
    // slice (the second read hits the frame cache in the default config), so
    // the bound is "at most twice the covering frame", never the whole group.
    let decoded = frames_decoded() - before;
    assert!(
        (1..=2).contains(&decoded),
        "a cold window inside one frame decodes only that frame (got {decoded})"
    );
}

#[test]
fn text_group_uses_brotli_lw_v2_frames() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let work = scratch("text");
    let payload = text_payload(5 * MIB / 2); // 2.5 MiB = 5 × 512 KiB frames
    let cfg = scaled_archive();
    let w = write_image(&work, &cfg, "text.txt", &payload);

    let (codec, footer) = seekable_drop(&w);
    assert_eq!(codec, limnifs_core::codec::CODEC_BROTLI_LW);
    assert_eq!(footer.version, SEEKABLE_VERSION_V2, "archive is LMSK v2");
    assert_eq!(footer.frame_count(), 5);
    assert_eq!(
        footer.uncomp_lens,
        vec![512 * KIB_U32; 5],
        "text-class frames are seekable_frame_bytes (512 KiB in the scaled config)"
    );
    assert_eq!(
        footer.frame_hashes.len(),
        5,
        "v2 carries one BLAKE3 commitment per frame"
    );

    // Full read is byte-exact through the stock reader.
    let reader = ImageReader::open(&w.dir.join("image.lim"), ReadConfig::default()).expect("open");
    let mut file = reader.file("/text.txt").expect("file");
    let mut out = Vec::with_capacity(payload.len());
    std::io::Read::read_to_end(&mut file, &mut out).expect("read");
    assert_eq!(out, payload);

    // Cold window in the middle frame: one frame decode, exact bytes.
    assert_cold_window_decodes_one_frame(&w, "/text.txt", &payload, 700 * KIB, 8192);

    // Determinism: the same tree + config produces byte-identical output.
    let w2 = write_image(&scratch("text2"), &cfg, "text.txt", &payload);
    assert_eq!(w.manifest, w2.manifest, "manifest bytes identical");
    assert_eq!(w.slabs, w2.slabs, "slab bytes identical");
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn weight_group_uses_shuffle_zstd_v2_frames() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let work = scratch("weights");
    let payload = weight_payload(5 * MIB / 2); // 2.5 MiB = 10 × 256 KiB frames
    let cfg = scaled_archive();
    let w = write_image(&work, &cfg, "weights.bin", &payload);

    let (codec, footer) = seekable_drop(&w);
    assert_eq!(codec, limnifs_core::codec::CODEC_SHUFFLE_ZSTD);
    assert_eq!(footer.version, SEEKABLE_VERSION_V2);
    assert_eq!(footer.frame_count(), 10);
    assert_eq!(
        footer.uncomp_lens,
        vec![256 * KIB_U32; 10],
        "Binary-class frames are half the frame size (256 KiB scaled)"
    );

    let reader = ImageReader::open(&w.dir.join("image.lim"), ReadConfig::default()).expect("open");
    let mut file = reader.file("/weights.bin").expect("file");
    let mut out = Vec::with_capacity(payload.len());
    std::io::Read::read_to_end(&mut file, &mut out).expect("read");
    assert_eq!(out, payload);

    assert_cold_window_decodes_one_frame(&w, "/weights.bin", &payload, 400 * KIB, 8192);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn max_ratio_seekable_frames_transform_codecs() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // #658: the pre-existing seekable-group path probes the group with
    // the profile tournament; a transform-codec winner (xml-xform,
    // 0x34) is now framable instead of falling back to a monolithic
    // group (is_seekable_codec), so max-ratio-seekable frames it at
    // its configured frame size.
    let work = scratch("xform");
    let payload = text_payload(5 * MIB / 2); // 2.5 MiB = 1 + 1 + 0.5 MiB frames
    let mut cfg = profile::max_ratio();
    cfg.defaults.seekable_solid_groups = true;
    cfg.defaults.seekable_frame_bytes = Some(MIB_U32);
    cfg.dictionaries.enabled = false;
    // Fast xz knobs: the transform winner and the frame layout are what
    // this test pins, not the ratio.
    cfg.codec_tunables.xz = XzTunables {
        preset: 1,
        nice_match: 8,
        lc: Some(3),
        pb: Some(0),
        greedy_match_len: 8,
        skip_insert_stride: 2,
        dict_size_mb: 4,
    };
    cfg.validate().expect("config validates");
    let w = write_image(&work, &cfg, "text.txt", &payload);

    let (codec, footer) = seekable_drop(&w);
    assert_eq!(codec, limnifs_core::codec::CODEC_XML_XFORM);
    assert_eq!(footer.version, limnifs_core::seekable::SEEKABLE_VERSION);
    assert_eq!(
        footer.uncomp_lens,
        vec![MIB_U32, MIB_U32, u32::try_from(MIB / 2).expect("fits u32")]
    );

    let reader = ImageReader::open(&w.dir.join("image.lim"), ReadConfig::default()).expect("open");
    let mut file = reader.file("/text.txt").expect("file");
    let mut out = Vec::with_capacity(payload.len());
    std::io::Read::read_to_end(&mut file, &mut out).expect("read");
    assert_eq!(out, payload);
    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn archive_seekable_policy_and_validation() {
    let _guard = TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let archive = profile::select("archive").expect("archive exists");
    let blocks = profile::select("max-ratio-blocks").expect("max-ratio-blocks exists");
    assert_eq!(archive, blocks, "max-ratio-blocks is archive's layout");
    assert_eq!(
        archive.defaults.seekable_policy(),
        SeekablePolicy {
            drops: false,
            v2: true,
            frame_bytes: 4 * MIB,
            solid_groups: true,
        }
    );
    let policy = archive.defaults.seekable_policy();
    assert!(policy.adaptive_groups());
    assert_eq!(policy.binary_frame_bytes(), 2 * MIB);

    // TOML round-trip carries the seekable knobs; a config without
    // them deserializes with the defaults off (backward-compatible).
    let work = scratch("toml");
    let path = work.join("archive.toml");
    archive.write_to_toml(&path).expect("toml write");
    let parsed = WriteConfig::from_toml(&path).expect("toml load");
    assert_eq!(parsed, archive);
    let _ = std::fs::remove_dir_all(&work);
}
