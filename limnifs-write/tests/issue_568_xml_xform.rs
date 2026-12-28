//! `xml-xform` (codec `0x34`, #568 item 2) in the `max-ratio`
//! tournament: XML trees come out through the word + `<...>` tag-token
//! transform, the image reads back byte-exact through `ImageReader`,
//! and a second write of the same tree is byte-identical (the
//! dictionary and the both-streams choice are pure functions of the
//! input).

use std::path::{Path, PathBuf};

use limnifs_core::codec::CODEC_XML_XFORM;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_reader::parse_slab;
use limnifs_write::{profile, write_directory_with_config, WriteArtifact};

fn workdir(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("limnifs-xml-xform-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

/// XML-like markup: a recurring tag vocabulary (`<ATOM>`, `<NAME>`,
/// `<UNITS UNITS="Kelvin">`, ...) around per-file variation, so the
/// tag-token dictionary pays for itself.
fn stage_xml(root: &Path, files: usize, file_bytes: usize) -> Vec<Vec<u8>> {
    std::fs::create_dir_all(root).expect("mkdir src");
    let tags = [
        "ATOM", "NAME", "SYMBOL", "WEIGHT", "NUMBER", "STATE", "POINT", "DENSITY",
    ];
    let mut expected = Vec::with_capacity(files);
    for f in 0..files {
        let mut data = Vec::with_capacity(file_bytes + 256);
        data.extend_from_slice(b"<?xml version=\"1.0\"?>\n<PERIODIC_TABLE>\n");
        let mut i = 0usize;
        while data.len() < file_bytes {
            let tag = tags[(f + i) % tags.len()];
            let value = (f * 97 + i * 13) % 10_000;
            data.extend_from_slice(
                format!(
                    "  <ATOM><{tag}>Element_{n}</{tag}><UNITS UNITS=\"Kelvin\">{value}</UNITS>\
                     <NOTE>the quick brown fox jumps over the lazy dog {value}</NOTE></ATOM>\n",
                    n = i % 50,
                )
                .as_bytes(),
            );
            i += 1;
        }
        data.truncate(file_bytes);
        std::fs::write(root.join(format!("table-{f:03}.xml")), &data).expect("write");
        expected.push(data);
    }
    expected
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

fn drop_codecs(art: &WriteArtifact) -> Vec<(u8, u64)> {
    let mut out = Vec::new();
    for slab in &art.slabs {
        let view = parse_slab(&slab.bytes).expect("parse slab");
        for record in view.drop_records() {
            out.push((record.representation.codec, u64::from(record.plaintext_len)));
        }
    }
    out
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

#[test]
fn max_ratio_packs_xml_through_xml_xform_and_reads_it_back() {
    let temp = workdir("roundtrip");
    let src = temp.join("src");
    let files = 20;
    let expected = stage_xml(&src, files, 64 * 1024);
    let cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    assert_eq!(
        cfg.codec_registry()
            .expect("registry")
            .lookup_by_name("xml-xform"),
        Some(CODEC_XML_XFORM)
    );
    let art = write_directory_with_config(&src, &cfg).expect("write");

    let codecs = drop_codecs(&art);
    let transformed: Vec<u64> = codecs
        .iter()
        .filter(|(codec, _)| *codec == CODEC_XML_XFORM)
        .map(|(_, len)| *len)
        .collect();
    assert!(
        transformed.iter().any(|&len| len > 1024 * 1024),
        "the solid group of ~1.3 MiB of XML is an xml-xform drop: {codecs:?}"
    );

    let image = materialize(&temp.join("image"), &art);
    let reader = ImageReader::open(&image, ReadConfig::default()).expect("open");
    for (i, want) in expected.iter().enumerate() {
        let got = read_file_bytes(&reader, &format!("/table-{i:03}.xml"));
        assert_eq!(&got, want, "file {i} reads back byte-exact");
    }
}

#[test]
fn the_xml_token_choice_is_reproducible() {
    let temp = workdir("reproducible");
    let src = temp.join("src");
    stage_xml(&src, 8, 40 * 1024);
    let cfg = profile::select(profile::MAX_RATIO).expect("max-ratio exists");
    let a = write_directory_with_config(&src, &cfg).expect("write a");
    let b = write_directory_with_config(&src, &cfg).expect("write b");
    assert_eq!(a.bytes, b.bytes, "manifest is byte-identical");
    assert_eq!(a.slabs.len(), b.slabs.len());
    for (x, y) in a.slabs.iter().zip(b.slabs.iter()) {
        assert_eq!(x.bytes, y.bytes, "slab bytes are byte-identical");
    }
}
