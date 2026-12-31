//! Drop-record and slab-header conformance vectors.
//!
//! Complements the manifest-level vectors in `src/vectors.rs` with the
//! drop-store wire layer: every registry codec id `0x00..=0x29` as a
//! drop-record representation, plaintext-length and offset/length
//! boundaries, record flags, dictionary ids, slab-vs-record AEAD/EC
//! consistency, and slab-header version/length boundaries. Records are
//! encoded declaratively on the wire and parsed back through
//! `limnifs_core::parse_drop_record` / `parse_slab_header`.

use limnifs_core::codec;
use limnifs_core::drop_record::{
    parse_drop_record, parse_drop_record_with_ceiling, DropRecord,
    DEFAULT_DROP_MAX_PLAINTEXT_BYTES, DROP_RECORD_LEN, NO_DICT,
};
use limnifs_core::seekable::DROP_FLAG_SEEKABLE;
use limnifs_core::slab::{
    parse_slab_header, parse_slab_header_with_ceiling, SlabHeader, CRYPTO_HINT_EXTENDED,
    DEFAULT_SLAB_MAX_BYTES, EC_DESCRIPTOR_EXTENDED, SLAB_FORMAT_VERSION, SLAB_HEADER_LEN,
};
use limnifs_core::ManifestCursor;
use limnifs_format::{DropId, Representation, SlabId, SLAB_MAGIC};

fn plaintext_slab() -> SlabHeader {
    SlabHeader {
        format_version: SLAB_FORMAT_VERSION,
        slab_id: SlabId::new(0, [0u8; 32]),
        total_length: 4096,
        ec_descriptor: 0x00,
        crypto_hint: 0x00,
    }
}

fn sealed_ec_slab() -> SlabHeader {
    SlabHeader {
        format_version: SLAB_FORMAT_VERSION,
        slab_id: SlabId::new(0, [0u8; 32]),
        total_length: 16_384,
        ec_descriptor: 0x01,
        crypto_hint: 0x01,
    }
}

fn encode_slab_header(header: &SlabHeader) -> [u8; SLAB_HEADER_LEN] {
    let mut out = [0u8; SLAB_HEADER_LEN];
    out[..4].copy_from_slice(&SLAB_MAGIC);
    out[4..6].copy_from_slice(&header.format_version.to_le_bytes());
    out[6..46].copy_from_slice(&header.slab_id.to_bytes());
    out[46..54].copy_from_slice(&header.total_length.to_le_bytes());
    out[54] = header.ec_descriptor;
    out[55] = header.crypto_hint;
    out
}

fn encode_drop_record(record: &DropRecord) -> [u8; DROP_RECORD_LEN] {
    let mut bytes = [0u8; DROP_RECORD_LEN];
    bytes[..32].copy_from_slice(record.drop_id.as_bytes());
    bytes[32..36].copy_from_slice(&record.plaintext_len.to_le_bytes());
    bytes[36..39].copy_from_slice(&record.representation.to_bytes());
    bytes[39] = record.solid_window_index;
    bytes[40..44].copy_from_slice(&record.offset_in_window.to_le_bytes());
    bytes[44..48].copy_from_slice(&record.len_in_window.to_le_bytes());
    bytes[48] = record.dict_id;
    bytes[49] = record.flags;
    bytes
}

fn record_for(codec_id: u8) -> DropRecord {
    DropRecord {
        drop_id: DropId::from_bytes([0x55; 32]),
        plaintext_len: 1024,
        representation: Representation::new(codec_id, 0x00, 0x00),
        solid_window_index: 0,
        offset_in_window: 0,
        len_in_window: 1024,
        dict_id: NO_DICT,
        flags: 0,
    }
}

/// Codec registry ids `0x00..=0x29` (42 entries) as drop-record
/// representations. Parsing is structural: codec-specific decode is a
/// separate layer, but the registry id must round-trip verbatim.
#[test]
fn codec_ids_0x00_through_0x29_round_trip_as_drop_records() {
    let slab = plaintext_slab();
    let codec_ids: Vec<u8> = (0x00..=0x29).collect();
    assert_eq!(codec_ids.len(), 42, "codec registry range 0x00..=0x29");
    for codec_id in codec_ids {
        let record = record_for(codec_id);
        let bytes = encode_drop_record(&record);
        let mut cursor = ManifestCursor::new(&bytes);
        let parsed = parse_drop_record(&mut cursor, &slab)
            .unwrap_or_else(|error| panic!("codec 0x{codec_id:02X}: {error}"));
        assert_eq!(parsed, record);
        assert_eq!(parsed.representation.codec, codec_id);
        assert_eq!(cursor.position(), DROP_RECORD_LEN);
    }
}

#[test]
fn drop_record_plaintext_len_boundaries() {
    let slab = plaintext_slab();
    let ceiling =
        u32::try_from(DEFAULT_DROP_MAX_PLAINTEXT_BYTES).expect("128 MiB default ceiling fits u32");
    let old_ceiling = 64 * 1024 * 1024u32;
    // #544 part 2 raised the default ceiling from 64 MiB to 128 MiB, so
    // lengths between the old and new ceilings now parse under the
    // default. Records are encoded on the wire only; nothing allocates
    // plaintext of these sizes.
    for len in [
        0u32,
        1,
        63,
        64,
        4096,
        65_536,
        1_048_576,
        old_ceiling,
        old_ceiling + 1,
        96 * 1024 * 1024,
        ceiling - 1,
        ceiling,
    ] {
        let mut record = record_for(codec::CODEC_STORE);
        record.plaintext_len = len;
        record.len_in_window = len;
        let bytes = encode_drop_record(&record);
        let mut cursor = ManifestCursor::new(&bytes);
        let parsed = parse_drop_record(&mut cursor, &slab)
            .unwrap_or_else(|error| panic!("plaintext_len {len}: {error}"));
        assert_eq!(parsed.plaintext_len, len);
    }
}

#[test]
fn drop_record_plaintext_len_above_ceiling_rejected() {
    let slab = plaintext_slab();
    let mut record = record_for(codec::CODEC_STORE);
    record.plaintext_len =
        u32::try_from(DEFAULT_DROP_MAX_PLAINTEXT_BYTES).expect("ceiling fits u32") + 1;
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_drop_record(&mut cursor, &slab).is_err());
}

#[test]
fn drop_record_custom_plaintext_ceiling() {
    let slab = plaintext_slab();
    let mut record = record_for(codec::CODEC_STORE);
    record.plaintext_len = 1024;
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    let parsed = parse_drop_record_with_ceiling(&mut cursor, &slab, 1024)
        .expect("exactly at custom ceiling is accepted");
    assert_eq!(parsed.plaintext_len, 1024);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_drop_record_with_ceiling(&mut cursor, &slab, 1023).is_err());
}

#[test]
fn drop_record_offset_and_len_boundaries() {
    let slab = plaintext_slab();
    let mut record = record_for(codec::CODEC_STORE);

    record.offset_in_window = u32::MAX;
    record.len_in_window = 0;
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    let parsed = parse_drop_record(&mut cursor, &slab).expect("max offset + zero len fits u32");
    assert_eq!(parsed.offset_in_window, u32::MAX);
    assert_eq!(parsed.len_in_window, 0);

    record.offset_in_window = u32::MAX;
    record.len_in_window = 1;
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_drop_record(&mut cursor, &slab).is_err());

    record.offset_in_window = 0;
    record.len_in_window = u32::MAX;
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_drop_record(&mut cursor, &slab).is_ok());
}

#[test]
fn drop_record_flags_and_dict_ids_round_trip() {
    let slab = plaintext_slab();
    for (flags, dict_id) in [
        (0x00, NO_DICT),
        (DROP_FLAG_SEEKABLE, NO_DICT),
        (0x00, 0x00),
        (0x00, 0x01),
        (0x00, 0xFE),
    ] {
        let mut record = record_for(codec::CODEC_LZ4);
        record.flags = flags;
        record.dict_id = dict_id;
        let bytes = encode_drop_record(&record);
        let mut cursor = ManifestCursor::new(&bytes);
        let parsed = parse_drop_record(&mut cursor, &slab)
            .unwrap_or_else(|error| panic!("flags 0x{flags:02X} dict 0x{dict_id:02X}: {error}"));
        assert_eq!(parsed.flags, flags);
        assert_eq!(parsed.dict_id, dict_id);
    }
}

#[test]
fn drop_record_solid_window_index_boundaries() {
    let slab = plaintext_slab();
    let mut record = record_for(codec::CODEC_STORE);
    for index in [0u8, 1, 127, 255] {
        record.solid_window_index = index;
        let bytes = encode_drop_record(&record);
        let mut cursor = ManifestCursor::new(&bytes);
        let parsed = parse_drop_record(&mut cursor, &slab)
            .unwrap_or_else(|error| panic!("window index {index}: {error}"));
        assert_eq!(parsed.solid_window_index, index);
    }
}

#[test]
fn drop_record_representation_aead_and_ec_consistency() {
    let plain = plaintext_slab();
    let sealed = sealed_ec_slab();

    // Nonzero AEAD in a plaintext slab is rejected.
    let mut record = record_for(codec::CODEC_LZ4);
    record.representation = Representation::new(codec::CODEC_LZ4, 0x01, 0x00);
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_drop_record(&mut cursor, &plain).is_err());

    // Nonzero EC in a no-EC slab is rejected.
    record.representation = Representation::new(codec::CODEC_LZ4, 0x00, 0x01);
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_drop_record(&mut cursor, &plain).is_err());

    // A sealed + EC slab accepts aead=1, ec=1.
    record.representation = Representation::new(codec::CODEC_LZ4, 0x01, 0x01);
    let bytes = encode_drop_record(&record);
    let mut cursor = ManifestCursor::new(&bytes);
    let parsed = parse_drop_record(&mut cursor, &sealed).expect("sealed EC slab accepts");
    assert_eq!(parsed, record);
}

#[test]
fn slab_header_v1_and_boundary_lengths() {
    let samples = [
        SlabHeader {
            format_version: SLAB_FORMAT_VERSION,
            slab_id: SlabId::new(0, [0u8; 32]),
            total_length: u64::try_from(SLAB_HEADER_LEN).expect("header fits u64"),
            ec_descriptor: 0x00,
            crypto_hint: 0x00,
        },
        SlabHeader {
            format_version: SLAB_FORMAT_VERSION,
            slab_id: SlabId::new(7, [0xAA; 32]),
            total_length: DEFAULT_SLAB_MAX_BYTES,
            ec_descriptor: 0x01,
            crypto_hint: 0x01,
        },
        SlabHeader {
            format_version: SLAB_FORMAT_VERSION,
            slab_id: SlabId::new(u64::MAX, [0xFF; 32]),
            total_length: 16_384,
            ec_descriptor: 0x02,
            crypto_hint: 0x02,
        },
    ];
    for sample in samples {
        let bytes = encode_slab_header(&sample);
        let mut cursor = ManifestCursor::new(&bytes);
        let parsed = parse_slab_header(&mut cursor).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(parsed, sample);
        assert_eq!(cursor.position(), SLAB_HEADER_LEN);
    }
}

#[test]
fn slab_header_rejects_boundary_violations() {
    let mut bytes = encode_slab_header(&plaintext_slab());

    // Bad magic.
    let mut bad_magic = bytes;
    bad_magic[0] = b'X';
    let mut cursor = ManifestCursor::new(&bad_magic);
    assert!(parse_slab_header(&mut cursor).is_err());

    // Unsupported format versions.
    for version in [0u16, 2, u16::MAX] {
        let mut bad = plaintext_slab();
        bad.format_version = version;
        bytes = encode_slab_header(&bad);
        let mut cursor = ManifestCursor::new(&bytes);
        assert!(parse_slab_header(&mut cursor).is_err());
    }

    // total_length below the header width.
    let mut short = plaintext_slab();
    short.total_length = u64::try_from(SLAB_HEADER_LEN).expect("fits") - 1;
    bytes = encode_slab_header(&short);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_slab_header(&mut cursor).is_err());

    // total_length above the default 64 MiB ceiling.
    let mut huge = plaintext_slab();
    huge.total_length = DEFAULT_SLAB_MAX_BYTES + 1;
    bytes = encode_slab_header(&huge);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_slab_header(&mut cursor).is_err());

    // A caller-supplied ceiling accepts the oversized header.
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_slab_header_with_ceiling(&mut cursor, DEFAULT_SLAB_MAX_BYTES + 1).is_ok());

    // Extended descriptors are rejected in v1.
    let mut extended_ec = plaintext_slab();
    extended_ec.ec_descriptor = EC_DESCRIPTOR_EXTENDED;
    bytes = encode_slab_header(&extended_ec);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_slab_header(&mut cursor).is_err());

    let mut extended_crypto = plaintext_slab();
    extended_crypto.crypto_hint = CRYPTO_HINT_EXTENDED;
    bytes = encode_slab_header(&extended_crypto);
    let mut cursor = ManifestCursor::new(&bytes);
    assert!(parse_slab_header(&mut cursor).is_err());
}
