//! #557 — cross-group LZMA preset-dictionary seeding: the codec-level
//! prefix API and the version-3 dictionary section.
//!
//! `codec::compress_with_prefix` warm-starts a codec's inner xz
//! stream from the canonical prefix view of a *source* plaintext
//! (`codec::derive_prefix`); `codec::decompress_with_prefix` re-derives
//! the same view from the same source bytes. The version-3 dictionary
//! section (`dictionary_section`) carries the reference: a prefix entry
//! (`codec_id` in 0x03/0x32/0x33/0x34) names the source drop; a ZSTD
//! entry keeps version-2 dictionary semantics.

use limnifs_core::codec::{
    compress_with_prefix, compress_with_tunables, decompress_with_prefix, derive_prefix,
    supports_prefix, CodecTunables, CODEC_SHUFFLE_XZ, CODEC_TEXT_XFORM, CODEC_XML_XFORM, CODEC_XZ,
    CODEC_ZSTD,
};
use limnifs_core::dictionary_section::{
    encode_dictionary_section_v3, parse_dictionary_section_any, parse_dictionary_section_versioned,
    resolve_dictionary_section, DictionaryRef, ParsedDictionarySection, PrefixSource,
    DICTIONARY_SECTION_VERSION_V3,
};
use limnifs_core::{hash_section, CoreError, ManifestCursor};

/// Text with a shared vocabulary: enough words for the word
/// dictionary to exist, and content that repeats between `seed` 0 and
/// 1 so a warm-started stream has matches to find in the prefix.
fn text(seed: u64, len: usize) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x1234_5678;
    let mut out = String::with_capacity(len + 128);
    let mut i = 0usize;
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let word = [
            "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
        ][(x % 7) as usize];
        let tag = [
            "<PAGE>", "<TITLE>", "<NOTE>", "<TEXT>", "</PAGE>", "</TITLE>", "</NOTE>",
        ][((x >> 8) % 7) as usize];
        let _ = writeln!(
            out,
            "{tag} item-{i} {word} service=api status=200 region=us-east-1 payload={} {tag}",
            (x >> 16) % 100_000
        );
        i += 1;
    }
    out.truncate(len);
    out.into_bytes()
}

fn tunables() -> CodecTunables {
    CodecTunables {
        xz_level: 5,
        xz_nice_match: 64,
        xz_lc: Some(4),
        xz_pb: Some(0),
        xz_greedy_match_len: 64,
        xz_skip_insert_stride: 2,
        xz_dict_mb: 16,
        ..CodecTunables::default()
    }
}

#[test]
fn prefix_capable_codecs_are_exactly_the_xz_family() {
    assert!(supports_prefix(CODEC_XZ));
    assert!(supports_prefix(CODEC_TEXT_XFORM));
    assert!(supports_prefix(CODEC_SHUFFLE_XZ));
    assert!(supports_prefix(CODEC_XML_XFORM));
    assert!(!supports_prefix(CODEC_ZSTD));
    assert!(!supports_prefix(limnifs_core::codec::CODEC_STORE));
    assert!(derive_prefix(CODEC_ZSTD, b"x").is_none());
}

#[test]
fn derive_prefix_is_deterministic_and_codec_specific() {
    let src = text(7, 8192);
    for codec in [
        CODEC_XZ,
        CODEC_TEXT_XFORM,
        CODEC_SHUFFLE_XZ,
        CODEC_XML_XFORM,
    ] {
        let a = derive_prefix(codec, &src).expect("prefix view");
        let b = derive_prefix(codec, &src).expect("prefix view");
        assert_eq!(a, b, "codec 0x{codec:02X}: deterministic");
    }
    // The xz view is the plaintext itself; the transforms are not.
    assert_eq!(derive_prefix(CODEC_XZ, &src).expect("xz view"), src);
    assert_ne!(derive_prefix(CODEC_XML_XFORM, &src).expect("xml view"), src);
    // Short inputs (< the transform floor) fall back to the plaintext
    // for the transform codecs; shuffle+xz always shuffles (the view
    // is the self-describing filtered stream, two header bytes longer).
    let tiny = b"abc abc abc";
    for codec in [CODEC_XZ, CODEC_TEXT_XFORM, CODEC_XML_XFORM] {
        assert_eq!(
            derive_prefix(codec, tiny).expect("view"),
            tiny,
            "codec 0x{codec:02X}: short input view is the plaintext"
        );
    }
    assert_eq!(
        derive_prefix(CODEC_SHUFFLE_XZ, tiny).expect("view").len(),
        tiny.len() + 2,
        "shuffle+xz view carries the [tag][item_size] prefix"
    );
}

#[test]
fn every_prefix_capable_codec_round_trips_with_a_prefix() {
    let source = text(11, 16 * 1024);
    // The payload repeats the source's shapes with different numbers.
    let plain = text(11, 24 * 1024);
    let t = tunables();
    for codec in [
        CODEC_XZ,
        CODEC_TEXT_XFORM,
        CODEC_SHUFFLE_XZ,
        CODEC_XML_XFORM,
    ] {
        let compressed = compress_with_prefix(codec, &plain, &t, &source).expect("prefix compress");
        let back = decompress_with_prefix(
            codec,
            &compressed,
            u32::try_from(plain.len()).expect("fits u32"),
            &source,
        )
        .expect("prefix decompress");
        assert_eq!(back, plain, "codec 0x{codec:02X}: round trip");
    }
}

#[test]
fn warm_start_wins_when_the_group_repeats_the_source() {
    let source = text(21, 16 * 1024);
    // The group repeats the source's lines mostly verbatim.
    let mut plain = source.clone();
    plain.extend_from_slice(&text(22, 4096));
    let t = tunables();
    for codec in [
        CODEC_XZ,
        CODEC_TEXT_XFORM,
        CODEC_SHUFFLE_XZ,
        CODEC_XML_XFORM,
    ] {
        let cold = compress_with_tunables(codec, &plain, &t).expect("cold");
        let warm = compress_with_prefix(codec, &plain, &t, &source).expect("warm");
        assert!(
            warm.len() < cold.len(),
            "codec 0x{codec:02X}: warm {} < cold {}",
            warm.len(),
            cold.len()
        );
    }
}

#[test]
fn a_warm_stream_needs_its_own_prefix() {
    let source = text(31, 16 * 1024);
    let plain = text(31, 16 * 1024);
    let other = text(32, 16 * 1024);
    let t = tunables();
    let codec = CODEC_XML_XFORM;
    let warmed = compress_with_prefix(codec, &plain, &t, &source).expect("compress");
    let len = u32::try_from(plain.len()).expect("fits u32");
    // The wrong prefix must fail closed (the first LZMA2 chunk is a
    // reset-level-2 chunk the cold decoder rejects; with a wrong
    // dictionary the decoded bytes cannot match either).
    assert!(
        decompress_with_prefix(codec, &warmed, len, &other).is_err(),
        "wrong prefix fails"
    );
    // The cold decoder (empty prefix) rejects a warmed stream.
    assert!(
        limnifs_core::codec::decompress(codec, &warmed, len).is_err(),
        "cold decode of a warm stream fails"
    );
}

#[test]
fn dictionary_section_v3_round_trips_and_classifies_entries() {
    let zstd_drop = hash_section(b"zstd-trained-dictionary-bytes");
    let source_drop = hash_section(b"previous-group-plaintext");
    let entries = vec![
        DictionaryRef {
            codec_id: CODEC_ZSTD,
            class_id: 0,
            drop_id: zstd_drop,
        },
        DictionaryRef {
            codec_id: CODEC_XML_XFORM,
            class_id: 2,
            drop_id: source_drop,
        },
    ];
    let mut bytes = Vec::new();
    encode_dictionary_section_v3(&entries, &mut bytes);
    assert_eq!(bytes[0], DICTIONARY_SECTION_VERSION_V3);
    assert_eq!(bytes[1], 2);
    assert_eq!(bytes.len(), 2 + 34 * 2);

    let (version, parsed) =
        parse_dictionary_section_versioned(&mut ManifestCursor::new(&bytes)).expect("parse");
    assert_eq!(version, 3);
    assert_eq!(parsed.version(), 2, "v3 parses to the v2 entry shape");
    assert_eq!(parsed.len(), 2);
    assert!(parsed.has_prefix_sources());
    assert!(matches!(parsed, ParsedDictionarySection::ByDropId(_)));
    // `parse_dictionary_section_any` yields the same section.
    let via_any = parse_dictionary_section_any(&mut ManifestCursor::new(&bytes)).expect("parse");
    assert_eq!(via_any, parsed);

    let resolved = resolve_dictionary_section(&parsed, &|id| {
        if *id == zstd_drop {
            Some(Ok(b"zstd-trained-dictionary-bytes".to_vec()))
        } else {
            None
        }
    })
    .expect("resolve");
    assert_eq!(resolved.dictionaries.len(), 1);
    assert_eq!(resolved.dictionaries[0].codec_id, CODEC_ZSTD);
    assert_eq!(
        resolved.dictionaries[0].data,
        b"zstd-trained-dictionary-bytes"
    );
    assert_eq!(
        resolved.prefix_sources,
        vec![PrefixSource {
            codec_id: CODEC_XML_XFORM,
            class_id: 2,
            source_drop_id: source_drop,
        }]
    );
}

#[test]
fn dictionary_section_v3_rejects_unknown_entry_codecs() {
    let entries = vec![DictionaryRef {
        codec_id: CODEC_ZSTD + 0x40,
        class_id: 2,
        drop_id: hash_section(b"x"),
    }];
    let mut bytes = Vec::new();
    encode_dictionary_section_v3(&entries, &mut bytes);
    let parsed = parse_dictionary_section_any(&mut ManifestCursor::new(&bytes)).expect("parse");
    let err = resolve_dictionary_section(&parsed, &|_| None).expect_err("unknown codec");
    assert!(
        matches!(err, CoreError::UnsupportedFeature { .. }),
        "expected UnsupportedFeature, got {err:?}"
    );
}

#[test]
fn dictionary_section_v3_zstd_entry_still_verifies_the_drop_id() {
    let drop_id = hash_section(b"dict-bytes");
    let entries = vec![DictionaryRef {
        codec_id: CODEC_ZSTD,
        class_id: 0,
        drop_id,
    }];
    let mut bytes = Vec::new();
    encode_dictionary_section_v3(&entries, &mut bytes);
    let parsed = parse_dictionary_section_any(&mut ManifestCursor::new(&bytes)).expect("parse");
    // Tampered drop bytes fail the commitment check.
    let err = resolve_dictionary_section(&parsed, &|_| Some(Ok(b"tampered".to_vec())))
        .expect_err("hash mismatch");
    assert!(matches!(err, CoreError::Corrupt { .. }));
    // Missing drop fails closed.
    let err = resolve_dictionary_section(&parsed, &|_| None).expect_err("missing drop");
    assert!(matches!(err, CoreError::Corrupt { .. }));
}
