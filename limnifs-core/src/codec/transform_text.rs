//! Text word-replacing transform codec (`0x32`, `text-xform`, `TXF1`
//! container, #568).
//!
//! A generic LZ encoder spends its matches on bytes: a common word
//! (`function`, `return`, ` the `) is matched, or its characters are
//! coded one literal at a time. This codec replaces the most frequent
//! words of the block with two-byte codes ahead of the profile's xz
//! stream (the XWRT idea):
//!
//! - bytes `0x00..=0x7E` are literals;
//! - `0x7F` escapes a literal byte `0x7F` or `>= 0x80` (`0x7F 0x7F`
//!   and `0x7F <byte>`);
//! - `0x80..=0xBF` + one more byte is a word id `0..=16383`;
//! - `0xC0..=0xFF` + one more byte is `" " +` word id `0..=16383` —
//!   a literal space already emitted is retracted.
//!
//! Every code is two aligned bytes whose first byte has 128 values (the
//! high half of the id space, and the space flag), so the xz literal
//! model learns `P(first byte | context)` and `P(second byte | first)`
//! the same way it learns text bytes. The dictionary is emitted in
//! lexicographic id order (adjacent ids share stems), so it compresses
//! itself and the id stream keeps prefix locality.
//!
//! The transform is lossless and self-describing: decompression
//! reconstructs the exact input bytes, so drop identity
//! (`BLAKE3(plaintext)`) is unchanged. Whether it pays is
//! content-dependent — source code gains about 1% over plain xz,
//! prose and word lists lose about 3% — so when a dictionary exists
//! the encoder compresses both the word payload and the plaintext
//! with the caller's tunables and keeps the smaller stream. An input
//! that does not take the word form is stored in `MODE_RAW` (the
//! original bytes in the same xz stream), so the codec never loses to
//! plain xz by more than the 13-byte container header; the price is a
//! second xz pass on every block that has a dictionary.
//!
//! Container `TXF1`:
//!
//! ```text
//! magic "TXF1" (4 B)
//! u8 mode (0 = word-replaced payload, 1 = raw payload)
//! u32 plaintext_len (original input length, LE)
//! u32 payload_len   (transformed payload length, LE)
//! xz stream of the payload (`payload_len` plaintext bytes, profile tunables)
//! ```
//!
//! Word-replaced payload (mode 0), after the xz layer:
//!
//! ```text
//! u32 LE word_count (<= 16384)
//! repeat word_count: u16 LE len, len bytes   (ASCII word bytes, id = position)
//! token stream (rules above)
//! ```
//!
//! A word is a maximal run of `[A-Za-z0-9_]` bytes, length 2..=64,
//! seen at least twice. Words are kept only when the estimated saving
//! `count * (len - 2)` exceeds the `len + 2` dictionary entry; the
//! kept words are ranked by count to pick at most 16384, then emitted
//! lexicographically.

use std::collections::HashMap;

use crate::codec::{Codec, CodecTunables, CODEC_XZ};
use crate::error::CoreError;

const MAGIC: &[u8; 4] = b"TXF1";
const HEADER_LEN: usize = 13;
const MODE_WORDS: u8 = 0;
const MODE_RAW: u8 = 1;
/// Escape byte for literal bytes `0x7F` and `>= 0x80`.
const ESCAPE: u8 = 0x7F;
/// First byte of a plain word code (`0x80..=0xBF`).
const CODE_PLAIN_BASE: u8 = 0x80;
/// First byte of a space-swallowing word code (`0xC0..=0xFF`).
const CODE_SPACE_BASE: u8 = 0xC0;
/// 64 first-byte values x 256 second-byte values.
const MAX_WORDS: usize = 64 * 256;
/// Shortest word the transform counts.
const MIN_WORD_LEN: usize = 2;
/// Longest word considered for the dictionary.
const MAX_WORD_LEN: usize = 64;
/// A word seen once only pays for its entry by accident.
const MIN_WORD_COUNT: u32 = 2;
/// Inputs shorter than this go straight to `MODE_RAW`.
const MIN_TRANSFORM_LEN: usize = 512;
/// Code length of every word code.
const CODE_LEN: i64 = 2;

/// `true` for the ASCII word bytes `[A-Za-z0-9_]`.
#[must_use]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// Dictionary for `plain`: the words whose substitution pays for its
/// dictionary entry, at most [`MAX_WORDS`] of them, in lexicographic
/// id order.
fn select_words(plain: &[u8]) -> Vec<&[u8]> {
    let mut counts: HashMap<&[u8], u32> = HashMap::new();
    let mut i = 0;
    while i < plain.len() {
        if is_word_byte(plain[i]) {
            let start = i;
            while i < plain.len() && is_word_byte(plain[i]) {
                i += 1;
            }
            let word = &plain[start..i];
            if (MIN_WORD_LEN..=MAX_WORD_LEN).contains(&word.len()) {
                *counts.entry(word).or_insert(0) += 1;
            }
        } else {
            i += 1;
        }
    }
    let mut candidates: Vec<(&[u8], u32)> = counts
        .into_iter()
        .filter(|&(word, count)| {
            count >= MIN_WORD_COUNT && {
                let word_len = i64::try_from(word.len()).unwrap_or(i64::MAX);
                i64::from(count) * (word_len - CODE_LEN) - (word_len + 2) > 0
            }
        })
        .collect();
    if candidates.len() > MAX_WORDS {
        // Keep the most frequent words; ties broken lexicographically
        // so the cut is deterministic.
        candidates.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        candidates.truncate(MAX_WORDS);
    }
    candidates.sort_unstable_by(|a, b| a.0.cmp(b.0));
    candidates.into_iter().map(|(word, _)| word).collect()
}

fn push_literal_byte(out: &mut Vec<u8>, b: u8) {
    if b < ESCAPE {
        out.push(b);
    } else {
        out.push(ESCAPE);
        out.push(b);
    }
}

/// Encode `plain` with the word dictionary `words` (mode-0 payload).
/// Returns `(dict_len, payload)` where `payload[..dict_len]` is the
/// dictionary section and the rest is the token stream.
fn encode_words(plain: &[u8], words: &[&[u8]]) -> (usize, Vec<u8>) {
    let mut index: HashMap<&[u8], usize> = HashMap::with_capacity(words.len() * 2);
    for (id, word) in words.iter().enumerate() {
        index.insert(word, id);
    }
    let mut out = Vec::with_capacity(plain.len());
    out.extend_from_slice(&(u32::try_from(words.len()).unwrap_or(u32::MAX)).to_le_bytes());
    for word in words {
        out.extend_from_slice(&(u16::try_from(word.len()).unwrap_or(u16::MAX)).to_le_bytes());
        out.extend_from_slice(word);
    }
    let dict_len = out.len();
    let mut last_literal_space = false;
    let mut i = 0;
    while i < plain.len() {
        let b = plain[i];
        if is_word_byte(b) {
            let start = i;
            while i < plain.len() && is_word_byte(plain[i]) {
                i += 1;
            }
            let word = &plain[start..i];
            if let Some(&id) = index.get(word) {
                let hi = u8::try_from(id >> 8).unwrap_or(63);
                let lo = u8::try_from(id & 0xFF).unwrap_or(255);
                if last_literal_space {
                    out.pop();
                    out.push(CODE_SPACE_BASE + hi);
                } else {
                    out.push(CODE_PLAIN_BASE + hi);
                }
                out.push(lo);
            } else {
                for &c in word {
                    push_literal_byte(&mut out, c);
                }
            }
            last_literal_space = false;
        } else {
            push_literal_byte(&mut out, b);
            last_literal_space = b == b' ';
            i += 1;
        }
    }
    (dict_len, out)
}

/// Bounded slice read from a payload.
fn take<'a>(payload: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], CoreError> {
    let end = p
        .checked_add(n)
        .ok_or_else(|| corrupt("text-xform: payload offset overflow"))?;
    let bytes = payload
        .get(*p..end)
        .ok_or_else(|| corrupt("text-xform: truncated payload"))?;
    *p = end;
    Ok(bytes)
}

fn append_word(
    out: &mut Vec<u8>,
    words: &[&[u8]],
    id: usize,
    expected: usize,
) -> Result<(), CoreError> {
    let word = words
        .get(id)
        .ok_or_else(|| corrupt(format!("text-xform: word id {id} out of range")))?;
    if out.len() + word.len() > expected {
        return Err(corrupt("text-xform: output exceeds plaintext_len"));
    }
    out.extend_from_slice(word);
    Ok(())
}

fn push_checked(out: &mut Vec<u8>, b: u8, expected: usize) -> Result<(), CoreError> {
    if out.len() >= expected {
        return Err(corrupt("text-xform: output exceeds plaintext_len"));
    }
    out.push(b);
    Ok(())
}

/// Decode a mode-0 payload back to the exact plaintext.
fn decode_words(payload: &[u8], expected: usize) -> Result<Vec<u8>, CoreError> {
    let mut p = 0usize;
    let count = u32::from_le_bytes(
        take(payload, &mut p, 4)?
            .try_into()
            .map_err(|_| corrupt("text-xform: short word count"))?,
    ) as usize;
    if count > MAX_WORDS {
        return Err(corrupt(format!(
            "text-xform: word count {count} exceeds {MAX_WORDS}"
        )));
    }
    let mut words: Vec<&[u8]> = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u16::from_le_bytes(
            take(payload, &mut p, 2)?
                .try_into()
                .map_err(|_| corrupt("text-xform: short word length"))?,
        ) as usize;
        if !(MIN_WORD_LEN..=MAX_WORD_LEN).contains(&len) {
            return Err(corrupt(format!(
                "text-xform: word length {len} out of range"
            )));
        }
        let word = take(payload, &mut p, len)?;
        if !word.iter().all(|&b| is_word_byte(b)) {
            return Err(corrupt("text-xform: non-word byte in dictionary word"));
        }
        words.push(word);
    }
    let mut out = Vec::with_capacity(expected);
    while p < payload.len() {
        let b = payload[p];
        p += 1;
        if b < ESCAPE {
            push_checked(&mut out, b, expected)?;
        } else if b == ESCAPE {
            let y = take(payload, &mut p, 1)?[0];
            if y < ESCAPE {
                return Err(corrupt(format!("text-xform: bad escape {y:#x}")));
            }
            push_checked(&mut out, y, expected)?;
        } else {
            let lo = take(payload, &mut p, 1)?[0];
            if b < CODE_SPACE_BASE {
                let id = usize::from(b - CODE_PLAIN_BASE) * 256 + usize::from(lo);
                append_word(&mut out, &words, id, expected)?;
            } else {
                push_checked(&mut out, b' ', expected)?;
                let id = usize::from(b - CODE_SPACE_BASE) * 256 + usize::from(lo);
                append_word(&mut out, &words, id, expected)?;
            }
        }
    }
    if out.len() != expected {
        return Err(corrupt(format!(
            "text-xform: decoded {} bytes, expected {expected}",
            out.len()
        )));
    }
    Ok(out)
}

/// Encode `plain` as a `TXF1` container: the word-replaced payload
/// and the plaintext are both compressed with the caller's tunables
/// when a dictionary exists, and the smaller stream wins. So the
/// codec is never worse than plain xz by more than the 13-byte
/// container header, whatever the content (prose and word lists lose
/// ~3% to the word form; source code gains ~1%): no content
/// heuristic, the compressor decides.
/// The canonical warm-start prefix view of `plaintext` (#557): the
/// mode-0 word payload the container carries when a word dictionary
/// exists, else the plaintext itself. Deterministic from the bytes
/// alone, so the writer and the reader derive identical preset
/// dictionaries from a source drop's plaintext.
#[must_use]
pub fn prefix_view(plaintext: &[u8]) -> Vec<u8> {
    if plaintext.len() >= MIN_TRANSFORM_LEN {
        let words = select_words(plaintext);
        if !words.is_empty() {
            let (_, payload) = encode_words(plaintext, &words);
            return payload;
        }
    }
    plaintext.to_vec()
}

/// True when the word transform produces a candidate payload shorter
/// than `plaintext` (the condition under which the encoder compresses
/// it at all). Pure transform, no xz pass — used by the writer's
/// tournament probe to veto skipping a transform codec (#663).
#[must_use]
pub fn has_transform_candidate(plaintext: &[u8]) -> bool {
    if plaintext.len() < MIN_TRANSFORM_LEN {
        return false;
    }
    let words = select_words(plaintext);
    if words.is_empty() {
        return false;
    }
    let (_, words_payload) = encode_words(plaintext, &words);
    words_payload.len() < plaintext.len()
}

fn encode_inner_with_view(
    plaintext: &[u8],
    tunables: &CodecTunables,
    prefix_view: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let plaintext_len =
        u32::try_from(plaintext.len()).map_err(|_| corrupt("text-xform: input exceeds u32"))?;
    let words = if plaintext.len() >= MIN_TRANSFORM_LEN {
        select_words(plaintext)
    } else {
        Vec::new()
    };
    let compress = |data: &[u8]| crate::codec::compress_with_tunables(CODEC_XZ, data, tunables);
    // The cold winner's payload is kept for the warm-start retry: with a
    // `prefix_view` it is re-compressed once with the preset dictionary
    // and kept when smaller (one extra xz pass, not one per candidate).
    let mut transformed: Option<Vec<u8>> = None;
    let (mode, payload_len, mut compressed) = if words.is_empty() {
        let compressed = compress(plaintext)?;
        (MODE_RAW, plaintext.len(), compressed)
    } else {
        let (_, words_payload) = encode_words(plaintext, &words);
        if words_payload.len() >= plaintext.len() {
            let compressed = compress(plaintext)?;
            (MODE_RAW, plaintext.len(), compressed)
        } else {
            let word_stream = compress(&words_payload)?;
            let raw_stream = compress(plaintext)?;
            if word_stream.len() < raw_stream.len() {
                let payload_len = words_payload.len();
                transformed = Some(words_payload);
                (MODE_WORDS, payload_len, word_stream)
            } else {
                (MODE_RAW, plaintext.len(), raw_stream)
            }
        }
    };
    if let Some(view) = prefix_view {
        let payload_for_warm: &[u8] = match mode {
            MODE_WORDS => transformed.as_deref().unwrap_or(plaintext),
            _ => plaintext,
        };
        let warm = crate::codec::xz::compress_with_prefix(payload_for_warm, tunables, view)?;
        if warm.len() < compressed.len() {
            compressed = warm;
        }
    }
    let payload_len =
        u32::try_from(payload_len).map_err(|_| corrupt("text-xform: payload exceeds u32"))?;
    let mut out = Vec::with_capacity(HEADER_LEN + compressed.len());
    out.extend_from_slice(MAGIC);
    out.push(mode);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&compressed);
    Ok(out)
}

fn encode_inner(plaintext: &[u8], tunables: &CodecTunables) -> Result<Vec<u8>, CoreError> {
    encode_inner_with_view(plaintext, tunables, None)
}

/// The warm-started counterpart of a cold `TXF1` stream (#663): decodes
/// the cold stream's winning payload and re-compresses it once with the
/// preset dictionary, exactly as [`compress_with_prefix_view`] does when
/// the cold winner is the same candidate. `None` when the cold stream
/// stays the winner.
pub(crate) fn warm_from_cold(
    cold: &[u8],
    tunables: &CodecTunables,
    prefix_view: &[u8],
) -> Result<Option<Vec<u8>>, CoreError> {
    if cold.len() < HEADER_LEN || &cold[..4] != MAGIC {
        return Err(corrupt("text-xform: bad magic or truncated header"));
    }
    let mode = cold[4];
    let plaintext_len = u32::from_le_bytes([cold[5], cold[6], cold[7], cold[8]]);
    let payload_len = u32::from_le_bytes([cold[9], cold[10], cold[11], cold[12]]);
    let stream = &cold[HEADER_LEN..];
    let payload = crate::codec::decompress(CODEC_XZ, stream, payload_len)?;
    let warm = crate::codec::xz::compress_with_prefix(&payload, tunables, prefix_view)?;
    if warm.len() >= stream.len() {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(HEADER_LEN + warm.len());
    out.extend_from_slice(MAGIC);
    out.push(mode);
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&payload_len.to_le_bytes());
    out.extend_from_slice(&warm);
    Ok(Some(out))
}

fn decode_inner_with_view(
    compressed: &[u8],
    expected_len: u32,
    prefix_view: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    if compressed.len() < HEADER_LEN || &compressed[..4] != MAGIC {
        return Err(corrupt("text-xform: bad magic or truncated header"));
    }
    let mode = compressed[4];
    let plaintext_len =
        u32::from_le_bytes([compressed[5], compressed[6], compressed[7], compressed[8]]);
    let payload_len = u32::from_le_bytes([
        compressed[9],
        compressed[10],
        compressed[11],
        compressed[12],
    ]);
    if plaintext_len != expected_len {
        return Err(corrupt(format!(
            "text-xform: container plaintext_len {plaintext_len} != expected {expected_len}"
        )));
    }
    let expected = usize::try_from(expected_len)
        .map_err(|_| corrupt("text-xform: expected length exceeds usize"))?;
    let payload_len_us = usize::try_from(payload_len)
        .map_err(|_| corrupt("text-xform: payload length exceeds usize"))?;
    // The word payload can be smaller than the plaintext (that is the
    // point) but never larger than 2x + a full dictionary (16384 words
    // x 66 B). Bound the declared length before handing it to the
    // decoder.
    let sanity = expected
        .saturating_mul(2)
        .saturating_add(MAX_WORDS * (MAX_WORD_LEN + 2))
        .saturating_add(4096);
    if payload_len_us > sanity {
        return Err(corrupt(format!(
            "text-xform: payload_len {payload_len_us} out of range for expected {expected}"
        )));
    }
    let payload = match prefix_view {
        Some(view) => {
            crate::codec::xz::decompress_with_prefix(&compressed[HEADER_LEN..], payload_len, view)?
        }
        None => crate::codec::decompress(CODEC_XZ, &compressed[HEADER_LEN..], payload_len)?,
    };
    match mode {
        MODE_WORDS => decode_words(&payload, expected),
        MODE_RAW => {
            if payload.len() != expected {
                return Err(corrupt(format!(
                    "text-xform: raw payload {} bytes != expected {expected}",
                    payload.len()
                )));
            }
            Ok(payload)
        }
        other => Err(corrupt(format!("text-xform: unknown mode {other}"))),
    }
}

fn decode_inner(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    decode_inner_with_view(compressed, expected_len, None)
}

/// Encode `plaintext` as a `TXF1` container whose inner xz stream is
/// warm-started from `prefix_view` (the source drop's [`prefix_view`]
/// bytes).
pub fn compress_with_prefix_view(
    plaintext: &[u8],
    tunables: &CodecTunables,
    prefix_view: &[u8],
) -> Result<Vec<u8>, CoreError> {
    encode_inner_with_view(plaintext, tunables, Some(prefix_view))
}

/// Decode a `TXF1` container whose inner xz stream was warm-started
/// from `prefix_view`.
pub fn decompress_with_prefix_view(
    compressed: &[u8],
    expected_len: u32,
    prefix_view: &[u8],
) -> Result<Vec<u8>, CoreError> {
    decode_inner_with_view(compressed, expected_len, Some(prefix_view))
}

/// Codec `0x32` — word-replacing text transform over the profile's xz stream.
pub struct TextXformCodec;

impl Codec for TextXformCodec {
    fn id(&self) -> u8 {
        super::CODEC_TEXT_XFORM
    }

    fn name(&self) -> &'static str {
        "text-xform"
    }

    fn min_compress_size(&self) -> usize {
        256
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.compress_with_tunables(plaintext, &CodecTunables::default())
    }

    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        encode_inner(plaintext, tunables)
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        decode_inner(compressed, expected_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{compress_with_tunables, decompress, CODEC_TEXT_XFORM};

    fn sample_text() -> Vec<u8> {
        let mut out = String::new();
        for i in 0..400 {
            out.push_str(&format!(
                "    if (function_{n} < {i} && return_value != crate_name) return the function;\n",
                n = i % 17,
            ));
            if i % 7 == 0 {
                out.push_str("  /* zend_string *value = zval_get_string(&input); */\n");
            }
            if i % 11 == 0 {
                out.push_str("The  quick   brown fox\tjumps\n\nover the lazy dog.\n");
            }
        }
        out.into_bytes()
    }

    #[test]
    fn text_round_trips_through_the_codec() {
        let plain = sample_text();
        let compressed =
            compress_with_tunables(CODEC_TEXT_XFORM, &plain, &CodecTunables::default())
                .expect("compress");
        assert_eq!(&compressed[..4], MAGIC);
        assert_eq!(
            compressed[4], MODE_WORDS,
            "sample text must take the word path"
        );
        let back =
            decompress(CODEC_TEXT_XFORM, &compressed, plain.len() as u32).expect("decompress");
        assert_eq!(back, plain);
    }

    #[test]
    fn word_payload_shrinks_the_input() {
        let plain = sample_text();
        let words = select_words(&plain);
        assert!(!words.is_empty());
        let (_, payload) = encode_words(&plain, &words);
        assert!(
            payload.len() < plain.len(),
            "payload {} vs plain {}",
            payload.len(),
            plain.len()
        );
        assert_eq!(decode_words(&payload, plain.len()).expect("decode"), plain);
    }

    #[test]
    fn escape_bytes_and_non_ascii_round_trip() {
        let mut plain = Vec::new();
        for i in 0..300 {
            plain.extend_from_slice(b"the function returns");
            plain.push(0x7F);
            plain.extend_from_slice(" \u{00e9}t\u{00e9} \u{4e2d}\u{6587} word".as_bytes());
            plain.extend_from_slice(format!(" value_{i}\n").as_bytes());
            plain.push(0xFF);
        }
        let words = select_words(&plain);
        assert!(!words.is_empty());
        let (_, payload) = encode_words(&plain, &words);
        assert_eq!(decode_words(&payload, plain.len()).expect("decode"), plain);
        let compressed = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        let back = decode_inner(&compressed, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);
    }

    #[test]
    fn space_swallowing_round_trips_at_word_boundaries() {
        let mut plain = Vec::new();
        for _ in 0..80 {
            plain.extend_from_slice(b"the  the the,the (the) the-the\n");
        }
        let words = select_words(&plain);
        let (_, payload) = encode_words(&plain, &words);
        assert_eq!(decode_words(&payload, plain.len()).expect("decode"), plain);
    }

    #[test]
    fn binary_input_falls_back_to_raw_identical_bytes() {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut plain = vec![0u8; 8192];
        for b in &mut plain {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = state as u8;
        }
        let compressed = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        assert_eq!(&compressed[..4], MAGIC);
        assert_eq!(compressed[4], MODE_RAW);
        let back = decode_inner(&compressed, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);
    }

    #[test]
    fn empty_and_tiny_inputs_round_trip() {
        for plain in [&b""[..], b"a", b"the the the", b"return; return; return;"] {
            let compressed = encode_inner(plain, &CodecTunables::default()).expect("encode");
            let back = decode_inner(&compressed, plain.len() as u32).expect("decode");
            assert_eq!(back, plain);
        }
    }

    #[test]
    fn encoding_is_deterministic() {
        let plain = sample_text();
        let a = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        let b = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        assert_eq!(a, b);
    }

    #[test]
    fn decode_rejects_truncation_bad_ids_and_length_mismatch() {
        let plain = sample_text();
        let compressed = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        // Truncated compressed stream.
        assert!(decode_inner(&compressed[..compressed.len() - 5], plain.len() as u32).is_err());
        // Wrong expected length.
        assert!(decode_inner(&compressed, plain.len() as u32 + 1).is_err());
        // Bad magic.
        let mut bad = compressed.clone();
        bad[0] = b'X';
        assert!(decode_inner(&bad, plain.len() as u32).is_err());
        // Mode-0 payload with an out-of-range word id.
        let payload = vec![CODE_PLAIN_BASE, 1];
        let mut header = Vec::new();
        header.extend_from_slice(MAGIC);
        header.push(MODE_WORDS);
        header.extend_from_slice(&4u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&payload);
        assert!(decode_words(&payload, 4).is_err());
        assert!(decode_inner(&header, 4).is_err());
        // Bad escape byte.
        assert!(decode_words(&[0, 0, 0, 0, ESCAPE, 0x05], 2).is_err());
    }
    #[test]
    fn warm_from_cold_matches_the_full_warm_encode() {
        let plain = sample_text();
        let source = sample_text();
        let view = prefix_view(&source);
        let tunables = CodecTunables::default();
        let cold = encode_inner_with_view(&plain, &tunables, None).expect("cold");
        let full_warm = encode_inner_with_view(&plain, &tunables, Some(&view)).expect("warm");
        let derived = warm_from_cold(&cold, &tunables, &view).expect("derive");
        if full_warm == cold {
            assert!(derived.is_none(), "no warm stream smaller than cold");
        } else {
            assert_eq!(
                derived.as_deref(),
                Some(full_warm.as_slice()),
                "the derived warm container must equal the full warm encode"
            );
        }
    }

    #[test]
    fn has_transform_candidate_tracks_the_payload_length_gate() {
        assert!(
            has_transform_candidate(&sample_text()),
            "repeated words shrink the word payload"
        );
        let mut state = 0x663u64;
        let mut binary = Vec::with_capacity(4096);
        while binary.len() < 4096 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            binary.extend_from_slice(&state.to_le_bytes());
        }
        assert!(!has_transform_candidate(&binary));
        assert!(!has_transform_candidate(b"tiny"));
    }
}
