//! End-to-end test for codec `0x25` (`csv-xform`): writing a numeric
//! telemetry CSV tree automatically selects `CODEC_CSV_XFORM`, shrinks
//! far below flat ZSTD/Brotli, and reads back byte-exact via `ImageReader`.

use std::io::Read;
use std::path::PathBuf;

use limnifs_core::codec::CODEC_CSV_XFORM;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::slab_store::SlabStore;
use limnifs_core::{
    parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
    parse_metadata_reference, parse_slab_index, query, ManifestCursor,
};
use limnifs_write::{profile, write_directory_with_config};

fn workdir(name: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "limnifs-csv-xform-{name}-{}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
}

#[test]
fn telemetry_csv_selects_csv_xform_and_round_trips_byte_exact() {
    let work = workdir("e2e");
    let tree = work.join("tree");
    std::fs::create_dir_all(&tree).expect("tree");

    let mut csv = String::from("ts_ns,seq,temp_mc,pressure_pa\n");
    let mut ts: i64 = 1_700_000_000_000_000_000;
    let mut temp: i64 = 22_500;
    let mut press: i64 = 101_325;
    for r in 0..10_000i64 {
        ts += 1_000_000 + ((r * 17) % 97);
        temp += ((r % 5) - 2) * 3;
        press += ((r % 7) - 3) * 2;
        csv.push_str(&ts.to_string());
        csv.push(',');
        csv.push_str(&r.to_string());
        csv.push(',');
        csv.push_str(&temp.to_string());
        csv.push(',');
        csv.push_str(&press.to_string());
        csv.push('\n');
    }
    let raw = csv.into_bytes();
    std::fs::write(tree.join("sensors.csv"), &raw).expect("write csv");

    let artifact = write_directory_with_config(&tree, &profile::balanced()).expect("write");
    let manifest = work.join("image.lim");
    std::fs::write(&manifest, &artifact.bytes).expect("manifest");
    for slab in &artifact.slabs {
        let name = slab.locator.rsplit(['/', ':']).next().expect("name");
        std::fs::write(work.join(name), &slab.bytes).expect("slab");
    }

    // Verify stored_size_summary shows CODEC_CSV_XFORM won!
    let mut c = ManifestCursor::new(&artifact.bytes);
    parse_manifest_header(&mut c).expect("h");
    parse_feature_flags_section(&mut c).expect("f");
    let mr = parse_metadata_reference(&mut c).expect("mr");
    let index = parse_slab_index(&mut c).expect("idx");
    let blob = parse_metadata_blob(&mut ManifestCursor::new(
        mr.inline_metadata.as_deref().expect("inline"),
    ))
    .expect("blob");
    let root = blob.root_inode_number().expect("root");
    let store = SlabStore::load_mmap(&manifest, &index).expect("store");
    let summary = query::stored_size_summary(&blob, root, &store, None).expect("summary");
    assert!(
        summary.per_codec_stored.contains_key(&CODEC_CSV_XFORM),
        "numeric CSV must select CODEC_CSV_XFORM (got codecs: {:?})",
        summary.per_codec_stored
    );
    assert!(
        summary.stored_bytes < 5_000,
        "csv-xform must compress 388 KB telemetry CSV under 5 KB (got {} B)",
        summary.stored_bytes
    );

    // Byte-exact read-back through ImageReader.
    let reader = ImageReader::open(&manifest, ReadConfig::default()).expect("open");
    let mut f = reader.file("sensors.csv").expect("file");
    let mut back = Vec::new();
    f.read_to_end(&mut back).expect("read");
    assert_eq!(back, raw);
}
