//! Integration tests for the lazy-pull TOC (`limnifs_core::toc`, #561):
//! build real images with the writer, build the TOC, reconstruct files
//! from the exact slab byte ranges it names, and check the tamper and
//! fallback behaviour.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use limnifs_core::fetch::{Locator, LocatorError};
use limnifs_core::locator::local_sidecar_name;
use limnifs_core::metadata::parse_metadata_blob;
use limnifs_core::toc::{build_toc, read_file, read_file_via_locator, Toc, TOC_FORMAT};
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_reference, CoreError,
    ManifestCursor,
};
use limnifs_write::{write_directory_with_config, WriteArtifact, WriteConfig};

fn patterned_text(len: usize, seed: u64) -> Vec<u8> {
    const WORDS: [&[u8]; 8] = [
        b"limnifs",
        b"manifest",
        b"lazy",
        b"pull",
        b"slab",
        b"range",
        b"window",
        b"toc",
    ];
    let mut state = 0x1234_5678_9ABC_DEF0u64 ^ seed;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(WORDS[usize::try_from(state & 7).unwrap()]);
        out.push(if state & 8 == 0 { b' ' } else { b'\n' });
    }
    out.truncate(len);
    out
}

fn xorshift_block(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

struct Image {
    manifest: Vec<u8>,
    blob: Vec<u8>,
    root_inode: u64,
    root_hex: String,
    slabs: Vec<Vec<u8>>,
    slab_names: Vec<String>,
}

fn build_image(config: &WriteConfig, files: &[(&str, &[u8])]) -> Image {
    let src = tempfile::tempdir().expect("src tempdir");
    for (name, bytes) in files {
        let path = src.path().join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(&path, bytes).expect("write source");
    }
    let artifact = write_directory_with_config(src.path(), config).expect("write image");
    from_artifact(&artifact)
}

fn from_artifact(artifact: &WriteArtifact) -> Image {
    let mut cursor = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut cursor).expect("header");
    parse_feature_flags_section(&mut cursor).expect("flags");
    let mut meta_ref = parse_metadata_reference(&mut cursor).expect("meta ref");
    let blob = match meta_ref.inline_metadata.take() {
        Some(inline) => inline,
        None => artifact
            .metadata_sidecar
            .as_ref()
            .expect("external metadata sidecar")
            .bytes
            .clone(),
    };
    let slabs = artifact.slabs.iter().map(|s| s.bytes.clone()).collect();
    let slab_names = artifact
        .slabs
        .iter()
        .map(|s| {
            local_sidecar_name(&s.locator)
                .expect("flat slab locator")
                .to_owned()
        })
        .collect();
    let mut root_hex = String::new();
    for byte in artifact.merkle_root.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(root_hex, "{byte:02x}");
    }
    Image {
        manifest: artifact.bytes.clone(),
        blob,
        root_inode: artifact.root_inode_number,
        root_hex,
        slabs,
        slab_names,
    }
}

fn toc_for(image: &Image) -> Toc {
    let blob = parse_metadata_blob(&mut ManifestCursor::new(&image.blob)).expect("blob parse");
    let slab_refs: Vec<&[u8]> = image.slabs.iter().map(Vec::as_slice).collect();
    build_toc(&image.manifest, &blob, image.root_inode, &slab_refs).expect("build toc")
}

fn fetch_from_image(image: &Image, drop: &limnifs_core::TocDrop) -> Result<Vec<u8>, CoreError> {
    let slab = image
        .slabs
        .get(drop.slab as usize)
        .ok_or_else(|| CoreError::Corrupt {
            reason: "slab index out of range".into(),
        })?;
    let start = usize::try_from(drop.offset).map_err(|_| CoreError::Corrupt {
        reason: "offset exceeds usize".into(),
    })?;
    let end = start
        .checked_add(
            usize::try_from(drop.length).map_err(|_| CoreError::Corrupt {
                reason: "length exceeds usize".into(),
            })?,
        )
        .filter(|&e| e <= slab.len())
        .ok_or_else(|| CoreError::Corrupt {
            reason: "drop range exceeds slab".into(),
        })?;
    Ok(slab[start..end].to_vec())
}

fn source_files() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("tiny.txt", b"inline content".to_vec()),
        ("hello.txt", patterned_text(8 * 1024, 1)),
        ("big.txt", patterned_text(2_500_000, 2)),
        (
            "noise.bin",
            xorshift_block(1_200_000, 0x0BAD_F00D_DEAD_BEEF),
        ),
        ("sub/nested.txt", patterned_text(200_000, 3)),
    ]
}

#[test]
fn toc_reconstructs_every_file_from_its_slab_ranges() {
    let files = source_files();
    let src: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect();
    let image = build_image(&WriteConfig::default_v0_1(), &src);
    let toc = toc_for(&image);

    assert_eq!(toc.format, TOC_FORMAT);
    assert_eq!(toc.root, image.root_hex, "TOC binds the image root");
    let names: Vec<String> = toc.slabs.iter().map(|s| s.name.clone()).collect();
    assert_eq!(names, image.slab_names);

    for (name, want) in &src {
        let file = toc.file(name).expect("file indexed");
        let path = format!("/{name}");
        if *name == "tiny.txt" {
            assert!(file.inline, "small file is inline");
            assert_eq!(file.slices.len(), 0);
            let err = read_file(&toc, &path, &mut |_, _| {
                Err(CoreError::Corrupt {
                    reason: "inline file must not fetch".into(),
                })
            })
            .unwrap_err();
            assert!(
                matches!(err, CoreError::UnsupportedFeature { .. }),
                "inline files are refused by the TOC reader"
            );
            continue;
        }
        assert!(!file.inline, "{name} is slice-backed");
        assert_eq!(file.size, want.len() as u64);
        let mut fetched: Vec<(u32, u64, u64)> = Vec::new();
        let got = read_file(&toc, &path, &mut |_toc, drop| {
            fetched.push((drop.slab, drop.offset, drop.length));
            fetch_from_image(&image, drop)
        })
        .expect("read via toc");
        assert_eq!(&got, want, "{name} byte-exact");
        let mut seen = HashSet::new();
        for key in &fetched {
            assert!(seen.insert(*key), "drop fetched twice for {name}");
        }
        let want_drops: HashSet<u32> = file.slices.iter().map(|s| s.drop).collect();
        assert_eq!(fetched.len(), want_drops.len());
    }

    // JSON round-trips exactly; a wrong format tag is rejected.
    let json = toc.to_json().expect("serialize");
    assert_eq!(Toc::from_json(&json).expect("parse"), toc);
    let tampered = json.replace(TOC_FORMAT, "limnifs-toc-v0");
    assert!(Toc::from_json(&tampered).is_err());
}

#[test]
fn toc_reads_solid_group_drops_and_shared_drops() {
    // Solid groups: several text files share one group drop (one drop
    // referenced by many slices).
    let mut cfg = WriteConfig::default_v0_1();
    cfg.solid_group_bytes = 200 * 1024;
    let files: Vec<(&str, Vec<u8>)> = vec![
        ("a.txt", patterned_text(60_000, 11)),
        ("b.txt", patterned_text(60_000, 12)),
        ("c.txt", patterned_text(60_000, 13)),
        ("d.txt", patterned_text(60_000, 14)),
    ];
    let src: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (*n, b.as_slice())).collect();
    let image = build_image(&cfg, &src);
    let toc = toc_for(&image);
    assert!(
        toc.drops.len() < 4,
        "solid-group members share drops, got {} drops",
        toc.drops.len()
    );
    let referenced: HashSet<u32> = toc
        .files
        .iter()
        .flat_map(|f| f.slices.iter().map(|s| s.drop))
        .collect();
    assert!(
        referenced.len() < 4,
        "at least two files slice into the same group drop"
    );
    for (name, want) in &src {
        let got = read_file(&toc, &format!("/{name}"), &mut |_t, drop| {
            fetch_from_image(&image, drop)
        })
        .expect("read via toc");
        assert_eq!(&got, want, "{name} byte-exact");
    }
}

struct MemLocator {
    files: HashMap<String, Vec<u8>>,
    calls: Mutex<Vec<(String, u64, u64)>>,
}

impl Locator for MemLocator {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, LocatorError> {
        self.files.get(uri).cloned().ok_or(LocatorError::NotFound)
    }

    fn fetch_range(&self, uri: &str, offset: u64, length: u64) -> Result<Vec<u8>, LocatorError> {
        self.calls
            .lock()
            .expect("calls lock")
            .push((uri.to_owned(), offset, length));
        let data = self.files.get(uri).ok_or(LocatorError::NotFound)?;
        let start = usize::try_from(offset.min(data.len() as u64)).expect("start fits");
        let end = usize::try_from((offset + length).min(data.len() as u64)).expect("end fits");
        Ok(data[start..end].to_vec())
    }

    fn scheme(&self) -> &'static str {
        "http"
    }
}

#[test]
fn toc_locator_reader_requests_exactly_the_named_ranges() {
    let files = source_files();
    let src: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect();
    let image = build_image(&WriteConfig::default_v0_1(), &src);
    let toc = toc_for(&image);
    let prefix = "http://example.invalid/slabs";
    let mut remote: HashMap<String, Vec<u8>> = HashMap::new();
    for (name, bytes) in image.slab_names.iter().zip(image.slabs.iter()) {
        remote.insert(format!("{prefix}/{name}"), bytes.clone());
    }
    let locator = MemLocator {
        files: remote,
        calls: Mutex::new(Vec::new()),
    };

    let big = files
        .iter()
        .find(|(name, _)| *name == "big.txt")
        .expect("big.txt fixture")
        .1
        .clone();
    let got = read_file_via_locator(&toc, "/big.txt", &locator, prefix).expect("read");
    assert_eq!(got, big);

    let file = toc.file("/big.txt").expect("file");
    let drop_indices: HashSet<u32> = file.slices.iter().map(|s| s.drop).collect();
    let mut expected: Vec<(String, u64, u64)> = drop_indices
        .iter()
        .map(|&i| {
            let drop = &toc.drops[i as usize];
            (
                format!("{prefix}/{}", toc.slabs[drop.slab as usize].name),
                drop.offset,
                drop.length,
            )
        })
        .collect();
    expected.sort();
    let mut calls = locator.calls.lock().expect("calls").clone();
    calls.sort();
    assert_eq!(calls, expected, "one exact range request per covering drop");

    // A short response (a server that ignores the range) fails closed.
    let mut small: HashMap<String, Vec<u8>> = HashMap::new();
    for name in &image.slab_names {
        small.insert(format!("{prefix}/{name}"), Vec::new());
    }
    let broken = MemLocator {
        files: small,
        calls: Mutex::new(Vec::new()),
    };
    assert!(read_file_via_locator(&toc, "/big.txt", &broken, prefix).is_err());
}

#[test]
fn tampered_toc_and_windows_fail_closed() {
    let files = source_files();
    let src: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(name, bytes)| (*name, bytes.as_slice()))
        .collect();
    let image = build_image(&WriteConfig::default_v0_1(), &src);
    let toc = toc_for(&image);
    let path = "/big.txt";
    let drop_idx = toc.file(path).expect("file").slices[0].drop as usize;
    assert!(read_file(&toc, path, &mut |_t, d| fetch_from_image(&image, d)).is_ok());

    // Flipped window byte.
    let mut flipped = false;
    let got = read_file(&toc, path, &mut |_t, d| {
        let mut raw = fetch_from_image(&image, d)?;
        if !flipped {
            raw[0] ^= 0x01;
            flipped = true;
        }
        Ok(raw)
    });
    assert!(got.is_err(), "flipped drop window byte must fail");

    // Wrong drop id.
    let mut bad = toc.clone();
    bad.drops[drop_idx].drop_id = "b3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
    assert!(read_file(&bad, path, &mut |_t, d| fetch_from_image(&image, d)).is_err());

    // Wrong codec id.
    let mut bad = toc.clone();
    bad.drops[drop_idx].codec = 0x7E;
    assert!(read_file(&bad, path, &mut |_t, d| fetch_from_image(&image, d)).is_err());

    // Shifted window (right length, wrong bytes).
    let mut bad = toc.clone();
    bad.drops[drop_idx].offset += 1;
    assert!(read_file(&bad, path, &mut |_t, d| {
        let want = usize::try_from(d.length).expect("length fits");
        let mut raw = fetch_from_image(&image, d)?;
        raw.resize(want, 0);
        Ok(raw)
    })
    .is_err());

    // Wrong declared length.
    let mut bad = toc.clone();
    bad.drops[drop_idx].length += 1;
    assert!(read_file(&bad, path, &mut |_t, d| fetch_from_image(&image, d)).is_err());

    // Unknown path.
    assert!(read_file(&toc, "/nope.txt", &mut |_t, d| fetch_from_image(&image, d)).is_err());
}
