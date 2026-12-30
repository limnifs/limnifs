//! #633 — similarity gate on the cross-group warm-start pass.
//!
//! `max-ratio` tries a warm-started stream for every solid group after
//! the first (#557), seeded with the previous group's plaintext. This
//! gate only pays for that second encode when adjacent groups share
//! enough content (`limnifs_write::warm_gate`):
//!
//! - groups sharing boilerplate / vocabulary open the gate: the warm
//!   stream is produced, the dictionary section names the previous
//!   group drop as a prefix source, and the output is byte-identical
//!   to the legacy always-warm (`LIMNIFS_WARM_GATE=1`) write;
//! - groups whose only shared content is a few tiny blocks below the
//!   break-even threshold skip the warm pass: the image is
//!   byte-identical to the cold-only (`LIMNIFS_WARM_GATE=0`) write and
//!   carries no prefix entry — while the always-warm write proves the
//!   warm candidate would have won on the same fixture.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use limnifs_core::dictionary_section::ParsedDictionarySection;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_core::verify;
use limnifs_write::{profile, write_directory_with_config, WriteArtifact, WriteConfig};

/// Serializes tests that mutate `LIMNIFS_WARM_GATE`.
fn env_lock() -> MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sets `LIMNIFS_WARM_GATE` for the duration of a scope and restores
/// the previous value on drop.
struct WarmGateEnv(Option<OsString>);

impl WarmGateEnv {
    fn set(value: Option<&str>) -> Self {
        let previous = std::env::var_os("LIMNIFS_WARM_GATE");
        match value {
            Some(v) => std::env::set_var("LIMNIFS_WARM_GATE", v),
            None => std::env::remove_var("LIMNIFS_WARM_GATE"),
        }
        Self(previous)
    }
}

impl Drop for WarmGateEnv {
    fn drop(&mut self) {
        match &self.0 {
            Some(v) => std::env::set_var("LIMNIFS_WARM_GATE", v),
            None => std::env::remove_var("LIMNIFS_WARM_GATE"),
        }
    }
}

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "limnifs-633-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// File size just below `GROUP_BYTES` with `GROUP_BYTES - size <
/// min_chunk_size`, so the next file's first chunk cannot join the
/// group: two files form exactly two solid groups.
const GROUP_BYTES: usize = 256 * 1024;
const FILE_BYTES: usize = GROUP_BYTES - 4096;

fn small_group_config() -> WriteConfig {
    let mut cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    cfg.solid_group_bytes = u32::try_from(GROUP_BYTES).expect("fits u32");
    // Keep the xz dictionary small so the fixture writes stay quick.
    cfg.codec_tunables.xz.dict_size_mb = 16;
    cfg
}

/// Text with a shared vocabulary and per-group drift (the #557
/// fixture): distinct groups that share words, markup and templates,
/// so the warm-start candidate wins on the second group.
fn shared_group_text(seed: u64, bytes: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    let vocab: Vec<String> = (0..4096).map(|i| format!("term{i:04x}")).collect();
    let tags = [
        "<PAGE>", "<TITLE>", "<NOTE>", "<TEXT>", "</PAGE>", "</TITLE>", "</NOTE>",
    ];
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = String::with_capacity(bytes + 256);
    let mut line = 0usize;
    while out.len() < bytes {
        let first = next();
        let second = next();
        let pick = |value: u64| -> &str {
            &vocab[usize::try_from((value % 64) * ((value >> 6) % 64)).unwrap_or(0)]
        };
        let tag = tags[usize::try_from(first % 7).unwrap_or(0)];
        let _ = writeln!(
            out,
            "{tag} {w1} {w2} {w3} {w4} {w5} id={line} {w6} {w7} {w8} {w9} {w10} {tag}",
            w1 = pick(first >> 8),
            w2 = pick(second),
            w3 = pick(second >> 8),
            w4 = pick(first >> 20),
            w5 = pick(second >> 16),
            w6 = pick(first >> 32),
            w7 = pick(second >> 24),
            w8 = pick(first >> 40),
            w9 = pick(second >> 32),
            w10 = pick(next()),
        );
        line += 1;
    }
    out.truncate(bytes);
    out.into_bytes()
}

/// 64 bytes of deterministic punctuation-only ASCII: literal bytes in
/// the word transforms, incompressible enough (~39 B cold) that a
/// warm-start match against the previous group pays.
fn punctuation_block(seed: u64) -> Vec<u8> {
    const SYMBOLS: &[u8] = b"!@#$%^&*()-=+[]{};:,.?|/~\\";
    let mut state = seed | 1;
    (0..64)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            SYMBOLS[usize::try_from(state % SYMBOLS.len() as u64).unwrap_or(0)]
        })
        .collect()
}

/// Text from a per-seed vocabulary and per-seed markup tags: two
/// groups share no 16-byte k-grams in their generated text. `blocks`
/// overwrites a few `(offset, bytes)` spans with content identical
/// across groups.
fn disjoint_group_text(seed: u64, bytes: usize, blocks: &[(usize, Vec<u8>)]) -> Vec<u8> {
    use std::fmt::Write as _;
    let vocab: Vec<String> = (0..4096).map(|i| format!("q{seed}w{i:04x}")).collect();
    let tags: Vec<String> = (0..7).map(|i| format!("<Q{seed}T{i}>")).collect();
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xC3C3_3C3C;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut out = String::with_capacity(bytes + 256);
    let mut line = 0usize;
    while out.len() < bytes {
        let first = next();
        let second = next();
        let pick = |value: u64| -> &str {
            &vocab[usize::try_from((value % 64) * ((value >> 6) % 64)).unwrap_or(0)]
        };
        let tag = &tags[usize::try_from(first % 7).unwrap_or(0)];
        let _ = writeln!(
            out,
            "{tag} {w1} {w2} {w3} {w4} {w5} id={line} {w6} {w7} {w8} {w9} {w10} {tag}",
            w1 = pick(first >> 8),
            w2 = pick(second),
            w3 = pick(second >> 8),
            w4 = pick(first >> 20),
            w5 = pick(second >> 16),
            w6 = pick(first >> 32),
            w7 = pick(second >> 24),
            w8 = pick(first >> 40),
            w9 = pick(second >> 32),
            w10 = pick(next()),
        );
        line += 1;
    }
    let mut out = out.into_bytes();
    out.truncate(bytes);
    for (offset, block) in blocks {
        out[*offset..*offset + block.len()].copy_from_slice(block);
    }
    out
}

/// Shared punctuation blocks at offsets that are multiples of the
/// sketch stride (`FILE_BYTES` / 4096 = 63): each block contributes one
/// shared sampled k-gram (~250–320 B estimated shared in total, below
/// the ~500 B estimated-shared threshold for this pair).
fn tiny_shared_blocks() -> Vec<(usize, Vec<u8>)> {
    [63_000usize, 126_000, 189_000, 252_000]
        .into_iter()
        .enumerate()
        .map(|(i, offset)| {
            let seed = 0xABCD_EF00u64 ^ (i as u64).wrapping_mul(0x9E37_79B9);
            (offset, punctuation_block(seed))
        })
        .collect()
}

fn dictionary_section(manifest: &[u8]) -> Option<ParsedDictionarySection> {
    verify::dictionary_section_from_manifest(manifest).expect("manifest walk")
}

fn has_prefix_source(art: &WriteArtifact) -> bool {
    dictionary_section(&art.bytes).is_some_and(|s| s.has_prefix_sources())
}

fn warm_drop_exists(art: &WriteArtifact) -> bool {
    art.slabs.iter().any(|slab| {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        view.drop_records()
            .iter()
            .any(|record| record.dict_id != limnifs_core::drop_record::NO_DICT)
    })
}

fn artifact_bytes_equal(a: &WriteArtifact, b: &WriteArtifact) -> bool {
    a.bytes == b.bytes
        && a.slabs.len() == b.slabs.len()
        && a.slabs
            .iter()
            .zip(b.slabs.iter())
            .all(|(x, y)| x.bytes == y.bytes)
        && a.metadata_sidecar.as_ref().map(|s| s.bytes.as_slice())
            == b.metadata_sidecar.as_ref().map(|s| s.bytes.as_slice())
}

fn total_bytes(art: &WriteArtifact) -> usize {
    art.bytes.len()
        + art.slabs.iter().map(|s| s.bytes.len()).sum::<usize>()
        + art.metadata_sidecar.as_ref().map_or(0, |s| s.bytes.len())
}

fn materialize(dir: &Path, art: &WriteArtifact) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir image");
    let image = dir.join("image.lim");
    std::fs::write(&image, &art.bytes).expect("manifest");
    for slab in &art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("flat slab");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("flat sidecar");
        std::fs::write(dir.join(name), &side.bytes).expect("sidecar");
    }
    image
}

fn read_file_bytes(reader: &ImageReader, path: &str) -> Vec<u8> {
    let file = reader.file(path).expect("file");
    let mut buf = vec![0u8; usize::try_from(file.size()).expect("size fits usize")];
    let mut done = 0usize;
    while done < buf.len() {
        let n = file
            .read_at(u64::try_from(done).expect("fits u64"), &mut buf[done..])
            .expect("read");
        assert!(n > 0, "unexpected EOF at {done}");
        done += n;
    }
    buf
}

fn write_two_group_fixture(name: &str, a: &[u8], b: &[u8]) -> (PathBuf, PathBuf) {
    let temp = workdir(name);
    let src = temp.join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("a.txt"), a).expect("write a");
    std::fs::write(src.join("b.txt"), b).expect("write b");
    (temp, src)
}

/// One write with `LIMNIFS_WARM_GATE` set to `value` (`None` = unset,
/// the default similarity gate).
fn write_with_gate(value: Option<&str>, src: &Path, cfg: &WriteConfig) -> WriteArtifact {
    let _env = WarmGateEnv::set(value);
    write_directory_with_config(src, cfg).expect("write")
}

#[test]
fn shared_boilerplate_opens_the_gate_and_matches_the_legacy_warm_image() {
    let _lock = env_lock();
    let a = shared_group_text(1, FILE_BYTES);
    let b = shared_group_text(2, FILE_BYTES);
    let expected = [a.clone(), b.clone()];
    let (temp, src) = write_two_group_fixture("shared", &a, &b);
    let cfg = small_group_config();

    let auto = write_with_gate(None, &src, &cfg);
    assert!(
        has_prefix_source(&auto),
        "shared boilerplate must open the gate and emit a prefix entry"
    );
    assert!(
        warm_drop_exists(&auto),
        "the warm-started group drop carries a dict_id"
    );

    // Gate open: output is byte-identical to the legacy always-warm write.
    let legacy = write_with_gate(Some("1"), &src, &cfg);
    assert!(
        artifact_bytes_equal(&auto, &legacy),
        "gate-open output must equal the always-warm output byte for byte"
    );

    // The never-warm write is the cold baseline and carries no prefix.
    let cold = write_with_gate(Some("0"), &src, &cfg);
    assert!(
        !has_prefix_source(&cold),
        "cold-only write has no prefix entry"
    );
    assert!(total_bytes(&auto) < total_bytes(&cold));

    let image = materialize(&temp.join("image"), &auto);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/{}", ["a.txt", "b.txt"][i]));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn tiny_shared_blocks_skip_the_warm_pass_and_match_the_cold_image() {
    let _lock = env_lock();
    let blocks = tiny_shared_blocks();
    let a = disjoint_group_text(1, FILE_BYTES, &blocks);
    let b = disjoint_group_text(2, FILE_BYTES, &blocks);
    let (temp, src) = write_two_group_fixture("tiny-share", &a, &b);
    let cfg = small_group_config();

    // Default: the similarity gate skips the warm pass (the shared
    // blocks are far below the break-even).
    let auto = write_with_gate(None, &src, &cfg);
    assert!(
        !has_prefix_source(&auto),
        "a tiny share must not emit a warm-start prefix entry"
    );
    assert!(
        !warm_drop_exists(&auto),
        "no group drop may carry a dict_id when the gate skips"
    );

    // Skipped warm pass == cold-only write, byte for byte.
    let cold = write_with_gate(Some("0"), &src, &cfg);
    assert!(
        artifact_bytes_equal(&auto, &cold),
        "a skipped warm pass must leave the image byte-identical to cold-only"
    );

    // Always-warm proves the warm candidate would have won on this
    // fixture: the gate is what skipped it, not a losing candidate.
    let legacy = write_with_gate(Some("1"), &src, &cfg);
    assert!(
        has_prefix_source(&legacy),
        "the forced warm pass must produce a prefix entry on the same fixture"
    );
    assert!(
        warm_drop_exists(&legacy),
        "the forced warm pass must win a group drop on the same fixture"
    );
    assert!(
        total_bytes(&legacy) < total_bytes(&auto),
        "the forced warm image must be smaller than the cold/gated image"
    );

    // The gated image still reads back byte-exact.
    let image = materialize(&temp.join("image"), &auto);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in [(0, &a), (1, &b)] {
        let got = read_file_bytes(&reader, &format!("/{}", ["a.txt", "b.txt"][i]));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
    let _ = std::fs::remove_dir_all(&temp);
}

#[test]
fn disjoint_groups_skip_the_warm_pass() {
    let _lock = env_lock();
    let a = disjoint_group_text(3, FILE_BYTES, &[]);
    let b = disjoint_group_text(4, FILE_BYTES, &[]);
    let (temp, src) = write_two_group_fixture("disjoint", &a, &b);
    let cfg = small_group_config();

    let auto = write_with_gate(None, &src, &cfg);
    assert!(
        !has_prefix_source(&auto),
        "groups sharing no content must not emit a warm-start prefix entry"
    );
    assert!(
        !warm_drop_exists(&auto),
        "no group drop may carry a dict_id when the gate skips"
    );

    let cold = write_with_gate(Some("0"), &src, &cfg);
    assert!(
        artifact_bytes_equal(&auto, &cold),
        "a skipped warm pass must leave the image byte-identical to cold-only"
    );
    let _ = std::fs::remove_dir_all(&temp);
}
