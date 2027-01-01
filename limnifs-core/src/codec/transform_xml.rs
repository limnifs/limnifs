//! XML markup-token transform codec (`0x34`, `xml-xform`, `XMF1`
//! container, #568 item 2).
//!
//! A companion to `text-xform` (`0x32`): the block's frequent words
//! become the same two-byte codes `text-xform` defines, and frequent
//! **XML markup tokens** (`<name ...>` — a `<` through its closing
//! `>`) become three-byte codes in a separate dictionary, both ahead
//! of the profile's xz stream. The word dictionary and the word token
//! codes are identical to `text-xform`'s, so a block without markup
//! tokens gets `text-xform`'s word stream byte for byte.
//!
//! Token stream:
//!
//! - bytes `0x00..=0x7E` are literals;
//! - `0x7F 0x7F` is a literal `0x7F`, `0x7F <b>` (`b >= 0x80`) a
//!   literal `b`;
//! - `0x7F <hi> <lo>` with `hi` in `0x00..=0x3F` is tag id
//!   `hi × 256 + lo` (0..=16383) — three bytes;
//! - `0x80..=0xBF` + one more byte is word id `0..=16383`;
//! - `0xC0..=0xFF` + one more byte is `" " +` word id — a literal
//!   space already emitted is retracted.
//!
//! A *word* is a maximal run of `[A-Za-z0-9_]` bytes, length 2..=64
//! (the `text-xform` definition, counted over the whole input). A
//! *tag token* is a markup-shaped span: `<` (optionally `/`), a name
//! `[A-Za-z_][A-Za-z0-9_:.-]*`, then `>`, `/>`, or whitespace plus
//! printable attribute text up to the next `>`, length 3..=256. Plain
//! `<` text (`a < b`, `<?php`, C `< b && c >`) is not a tag token.
//! Word candidates are kept when `count >= 2` and
//! `count * (len - 2) > len + 2` (as in `text-xform`); tag candidates
//! when `count >= 2` and `count * (len - 3) > len + 2`. Each
//! dictionary holds at most 16,384 entries, ranked by count (ties
//! lexicographic), emitted in lexicographic id order.
//!
//! Whether the token form pays is content-dependent (markup-dense
//! XML gains; source trees can prefer the word-only stream), so the
//! encoder compresses **three** candidates with the caller's tunables
//! and keeps the smallest stream: the plaintext (`mode 1`), the
//! word-only payload (`mode 2` — the exact `TXF1` word payload
//! `text-xform` emits), and the word + tag-token payload (`mode 0`).
//! Ties keep the earlier candidate. An input with no markup tokens
//! pays for two xz passes only and, when the word stream wins, is
//! byte-identical to `text-xform`'s payload; one with markup tokens
//! pays for three. The container never loses to plain xz by more than
//! the 13-byte header.
//!
//! Container `XMF1`:
//!
//! ```text
//! magic "XMF1" (4 B)
//! u8 mode (0 = word+tag payload, 1 = raw payload, 2 = word-only payload)
//! u32 plaintext_len (original input length, LE)
//! u32 payload_len   (transformed payload length, LE)
//! xz stream of the payload (`payload_len` plaintext bytes, profile tunables)
//! ```
//!
//! Word-only payload (mode 2), after the xz layer — the `TXF1` word
//! payload:
//!
//! ```text
//! u32 LE word_count (<= 16384)
//! repeat word_count: u16 LE len, len bytes   (ASCII word bytes, id = position)
//! token stream (word/literal rules only; `0x7F hi` with `hi <= 0x3F` invalid)
//! ```
//!
//! Word + tag payload (mode 0), after the xz layer:
//!
//! ```text
//! u32 LE word_count (<= 16384)
//! repeat word_count: u16 LE len, len bytes   (ASCII word bytes, id = position)
//! u32 LE tag_count (<= 16384)
//! repeat tag_count: u16 LE len, len bytes    (markup-shaped tag, id = position)
//! token stream (rules above)
//! ```

use std::collections::HashMap;

use crate::codec::{Codec, CodecTunables, CODEC_XZ};
use crate::error::CoreError;

const MAGIC: &[u8; 4] = b"XMF1";
const HEADER_LEN: usize = 13;
const MODE_TOKENS: u8 = 0;
const MODE_RAW: u8 = 1;
// A word-only payload (no tag dictionary section): the exact `TXF1`
// word payload `text-xform` emits, so the word candidate compresses
// identically to `text-xform`'s output.
const MODE_WORDS: u8 = 2;
/// Escape byte for literal bytes `0x7F` and `>= 0x80`, and the first
/// byte of a three-byte tag code.
const ESCAPE: u8 = 0x7F;
/// Highest second byte of a tag code (`0x7F hi lo`): `hi` in
/// `0x00..=0x3F` selects 64 × 256 = 16,384 tag ids.
const TAG_CODE_HI_MAX: u8 = 0x3F;
/// First byte of a plain word code (`0x80..=0xBF`).
const CODE_PLAIN_BASE: u8 = 0x80;
/// First byte of a space-swallowing word code (`0xC0..=0xFF`).
const CODE_SPACE_BASE: u8 = 0xC0;
/// 64 first-byte values x 256 second-byte values, per dictionary.
const MAX_WORDS: usize = 64 * 256;
const MAX_TAGS: usize = 64 * 256;
/// Shortest word the transform counts.
const MIN_WORD_LEN: usize = 2;
/// Longest word considered for the dictionary.
const MAX_WORD_LEN: usize = 64;
/// Shortest tag token (`<a>`): the `<>` pair alone is not a tag.
const MIN_TAG_LEN: usize = 3;
/// Longest tag token considered for the dictionary.
const MAX_TAG_LEN: usize = 256;
/// A token seen once only pays for its entry by accident.
const MIN_TOKEN_COUNT: u32 = 2;
/// Inputs shorter than this go straight to `MODE_RAW`.
const MIN_TRANSFORM_LEN: usize = 512;
/// Code length of a word code.
const CODE_LEN: i64 = 2;
/// Code length of a tag code (`0x7F hi lo`).
const TAG_CODE_LEN: i64 = 3;

/// `true` for the ASCII word bytes `[A-Za-z0-9_]`.
#[must_use]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_tag_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b':' | b'.' | b'-')
}

fn is_tag_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// End offset of the markup-shaped tag token that starts at `start`
/// (a `<`): `<name>`, `</name>`, `<name/>`, or `<name ...>` with
/// printable attribute text up to the closing `>`, within
/// `MIN_TAG_LEN..=MAX_TAG_LEN` bytes.
fn tag_end(plain: &[u8], start: usize) -> Option<usize> {
    let limit = start.saturating_add(MAX_TAG_LEN).min(plain.len());
    let mut j = start + 1;
    if j < limit && plain[j] == b'/' {
        j += 1;
    }
    if j >= limit || !is_tag_name_start(plain[j]) {
        return None;
    }
    while j < limit && is_tag_name_byte(plain[j]) {
        j += 1;
    }
    if j < limit && plain[j] == b'>' {
        return (j + 1 - start >= MIN_TAG_LEN).then_some(j + 1);
    }
    if j + 1 < limit && plain[j] == b'/' && plain[j + 1] == b'>' {
        return Some(j + 2);
    }
    if j >= limit || !is_tag_ws(plain[j]) {
        return None;
    }
    let mut k = j;
    while k < limit && plain[k] != b'>' {
        let b = plain[k];
        if b < 0x20 && !is_tag_ws(b) {
            return None;
        }
        if b == b'<' {
            return None;
        }
        k += 1;
    }
    (k < limit).then_some(k + 1)
}

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// `true` when `token` is a well-formed markup-shaped tag token.
fn is_valid_tag(token: &[u8]) -> bool {
    token.len() >= MIN_TAG_LEN && tag_end(token, 0) == Some(token.len())
}

/// Word dictionary for `plain`: the words whose substitution pays for
/// their dictionary entry, at most [`MAX_WORDS`] of them, in
/// lexicographic id order (the `text-xform` selection).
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
            count >= MIN_TOKEN_COUNT && {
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

/// Tag-token dictionary for `plain`: the markup-shaped `<...>` spans
/// whose three-byte-code substitution pays for their dictionary
/// entry, at most [`MAX_TAGS`] of them, in lexicographic id order.
fn select_tags(plain: &[u8]) -> Vec<&[u8]> {
    let mut counts: HashMap<&[u8], u32> = HashMap::new();
    let mut i = 0;
    while i < plain.len() {
        if plain[i] == b'<' {
            if let Some(end) = tag_end(plain, i) {
                *counts.entry(&plain[i..end]).or_insert(0) += 1;
                i = end;
                continue;
            }
        }
        i += 1;
    }
    let mut candidates: Vec<(&[u8], u32)> = counts
        .into_iter()
        .filter(|&(tag, count)| {
            count >= MIN_TOKEN_COUNT && {
                let tag_len = i64::try_from(tag.len()).unwrap_or(i64::MAX);
                i64::from(count) * (tag_len - TAG_CODE_LEN) - (tag_len + 2) > 0
            }
        })
        .collect();
    if candidates.len() > MAX_TAGS {
        candidates.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        candidates.truncate(MAX_TAGS);
    }
    candidates.sort_unstable_by(|a, b| a.0.cmp(b.0));
    candidates.into_iter().map(|(tag, _)| tag).collect()
}

fn push_literal_byte(out: &mut Vec<u8>, b: u8) {
    if b < ESCAPE {
        out.push(b);
    } else {
        out.push(ESCAPE);
        out.push(b);
    }
}

/// Emit the two-byte word code for `id`, retracting a literal space
/// just emitted when `last_literal_space` is set.
fn emit_word_code(out: &mut Vec<u8>, id: usize, last_literal_space: bool) {
    let hi = u8::try_from(id >> 8).unwrap_or(63);
    let lo = u8::try_from(id & 0xFF).unwrap_or(255);
    if last_literal_space {
        out.pop();
        out.push(CODE_SPACE_BASE + hi);
    } else {
        out.push(CODE_PLAIN_BASE + hi);
    }
    out.push(lo);
}

/// Emit the three-byte tag code `0x7F hi lo` for `id` (0..=16383).
fn emit_tag_code(out: &mut Vec<u8>, id: usize) {
    let hi = u8::try_from(id >> 8).unwrap_or(0);
    let lo = u8::try_from(id & 0xFF).unwrap_or(255);
    out.push(ESCAPE);
    out.push(hi);
    out.push(lo);
}

fn push_dictionary(out: &mut Vec<u8>, entries: &[&[u8]]) -> Result<(), CoreError> {
    out.extend_from_slice(
        &u32::try_from(entries.len())
            .map_err(|_| corrupt("xml-xform: dictionary exceeds u32"))?
            .to_le_bytes(),
    );
    for entry in entries {
        out.extend_from_slice(
            &u16::try_from(entry.len())
                .map_err(|_| corrupt("xml-xform: token exceeds u16"))?
                .to_le_bytes(),
        );
        out.extend_from_slice(entry);
    }
    Ok(())
}

/// Encode `plain` with the word dictionary and (when `tags` is `Some`)
/// the tag dictionary. Returns `(dict_len, payload)` where
/// `payload[..dict_len]` is the dictionary section and the rest is
/// the token stream.
///
/// `tags == None` writes no tag dictionary section and emits the exact
/// `TXF1` word payload (`text-xform`'s mode-0 payload, byte for byte).
fn encode_tokens(
    plain: &[u8],
    words: &[&[u8]],
    tags: Option<&[&[u8]]>,
) -> Result<(usize, Vec<u8>), CoreError> {
    let mut word_index: HashMap<&[u8], usize> = HashMap::with_capacity(words.len() * 2);
    for (id, word) in words.iter().enumerate() {
        word_index.insert(word, id);
    }
    let mut tag_index: HashMap<&[u8], usize> = HashMap::new();
    if let Some(tags) = tags {
        for (id, tag) in tags.iter().enumerate() {
            tag_index.insert(tag, id);
        }
    }
    let mut out = Vec::with_capacity(plain.len());
    push_dictionary(&mut out, words)?;
    if tags.is_some() {
        push_dictionary(&mut out, tags.unwrap_or(&[]))?;
    }
    let dict_len = out.len();
    let mut last_literal_space = false;
    let mut i = 0;
    while i < plain.len() {
        let b = plain[i];
        if b == b'<' && !tag_index.is_empty() {
            if let Some(end) = tag_end(plain, i) {
                if let Some(&id) = tag_index.get(&plain[i..end]) {
                    emit_tag_code(&mut out, id);
                    i = end;
                    last_literal_space = false;
                    continue;
                }
            }
        }
        if is_word_byte(b) {
            let start = i;
            while i < plain.len() && is_word_byte(plain[i]) {
                i += 1;
            }
            let word = &plain[start..i];
            if let Some(&id) = word_index.get(word) {
                emit_word_code(&mut out, id, last_literal_space);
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
    Ok((dict_len, out))
}

/// Bounded slice read from a payload.
fn take<'a>(payload: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], CoreError> {
    let end = p
        .checked_add(n)
        .ok_or_else(|| corrupt("xml-xform: payload offset overflow"))?;
    let bytes = payload
        .get(*p..end)
        .ok_or_else(|| corrupt("xml-xform: truncated payload"))?;
    *p = end;
    Ok(bytes)
}

fn append_entry(
    out: &mut Vec<u8>,
    entries: &[&[u8]],
    id: usize,
    expected: usize,
    kind: &str,
) -> Result<(), CoreError> {
    let entry = entries
        .get(id)
        .ok_or_else(|| corrupt(format!("xml-xform: {kind} id {id} out of range")))?;
    if out.len() + entry.len() > expected {
        return Err(corrupt("xml-xform: output exceeds plaintext_len"));
    }
    out.extend_from_slice(entry);
    Ok(())
}

fn push_checked(out: &mut Vec<u8>, b: u8, expected: usize) -> Result<(), CoreError> {
    if out.len() >= expected {
        return Err(corrupt("xml-xform: output exceeds plaintext_len"));
    }
    out.push(b);
    Ok(())
}

/// Read one dictionary section: `u32 count` then `count` length-prefixed
/// entries accepted by `valid`.
fn read_dictionary<'a>(
    payload: &'a [u8],
    p: &mut usize,
    max_entries: usize,
    valid: impl Fn(&[u8]) -> bool,
    kind: &str,
) -> Result<Vec<&'a [u8]>, CoreError> {
    let count = u32::from_le_bytes(
        take(payload, p, 4)?
            .try_into()
            .map_err(|_| corrupt("xml-xform: short dictionary count"))?,
    ) as usize;
    if count > max_entries {
        return Err(corrupt(format!(
            "xml-xform: {kind} count {count} exceeds {max_entries}"
        )));
    }
    let mut entries: Vec<&[u8]> = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u16::from_le_bytes(
            take(payload, p, 2)?
                .try_into()
                .map_err(|_| corrupt("xml-xform: short entry length"))?,
        ) as usize;
        if !(MIN_WORD_LEN..=MAX_TAG_LEN).contains(&len) {
            return Err(corrupt(format!(
                "xml-xform: {kind} length {len} out of range"
            )));
        }
        let entry = take(payload, p, len)?;
        if !valid(entry) {
            return Err(corrupt(format!("xml-xform: invalid {kind} token")));
        }
        entries.push(entry);
    }
    Ok(entries)
}

/// Decode a token payload back to the exact plaintext. `with_tags`
/// selects the mode-0 layout (word dictionary, tag dictionary, token
/// stream with tag codes); without it the payload is the `TXF1` word
/// payload (mode 2: word dictionary, token stream, no tag codes).
fn decode_tokens(payload: &[u8], expected: usize, with_tags: bool) -> Result<Vec<u8>, CoreError> {
    let mut p = 0usize;
    let is_word = |token: &[u8]| {
        (MIN_WORD_LEN..=MAX_WORD_LEN).contains(&token.len())
            && token.iter().all(|&b| is_word_byte(b))
    };
    let words = read_dictionary(payload, &mut p, MAX_WORDS, is_word, "word")?;
    let tags = if with_tags {
        read_dictionary(payload, &mut p, MAX_TAGS, is_valid_tag, "tag")?
    } else {
        Vec::new()
    };
    let mut out = Vec::with_capacity(expected);
    while p < payload.len() {
        let b = payload[p];
        p += 1;
        if b < ESCAPE {
            push_checked(&mut out, b, expected)?;
        } else if b == ESCAPE {
            let y = take(payload, &mut p, 1)?[0];
            if with_tags && y <= TAG_CODE_HI_MAX {
                let lo = take(payload, &mut p, 1)?[0];
                let id = usize::from(y) * 256 + usize::from(lo);
                append_entry(&mut out, &tags, id, expected, "tag")?;
            } else if y < ESCAPE {
                return Err(corrupt(format!("xml-xform: bad escape {y:#x}")));
            } else {
                push_checked(&mut out, y, expected)?;
            }
        } else {
            let lo = take(payload, &mut p, 1)?[0];
            if b < CODE_SPACE_BASE {
                let id = usize::from(b - CODE_PLAIN_BASE) * 256 + usize::from(lo);
                append_entry(&mut out, &words, id, expected, "word")?;
            } else {
                push_checked(&mut out, b' ', expected)?;
                let id = usize::from(b - CODE_SPACE_BASE) * 256 + usize::from(lo);
                append_entry(&mut out, &words, id, expected, "word")?;
            }
        }
    }
    if out.len() != expected {
        return Err(corrupt(format!(
            "xml-xform: decoded {} bytes, expected {expected}",
            out.len()
        )));
    }
    Ok(out)
}

/// The canonical warm-start prefix view of `plaintext` (#557): the
/// mode-2 word-only payload the container carries when a word
/// dictionary exists, else the plaintext itself. Deterministic from
/// the bytes alone (no container state), so the writer and the reader
/// derive identical preset dictionaries from a source drop's
/// plaintext.
#[must_use]
pub fn prefix_view(plaintext: &[u8]) -> Vec<u8> {
    if plaintext.len() >= MIN_TRANSFORM_LEN {
        let words = select_words(plaintext);
        if !words.is_empty() {
            if let Ok((_, payload)) = encode_tokens(plaintext, &words, None) {
                return payload;
            }
        }
    }
    plaintext.to_vec()
}

/// True when the XML transform produces any candidate payload shorter
/// than `plaintext` — the condition under which the encoder compresses
/// a transform candidate at all (#568). Pure transform: scans the input
/// for the word and tag dictionaries and builds the token payload(s),
/// with no xz pass.
///
/// The writer's solid-group tournament probe (#663) uses this to veto
/// skipping `xml-xform`: a bounded sample cannot predict the gain of a
/// word/tag dictionary built from the full group, so a transform codec
/// with a real candidate always competes in the full tournament.
#[must_use]
pub fn has_transform_candidate(plaintext: &[u8]) -> bool {
    if plaintext.len() < MIN_TRANSFORM_LEN {
        return false;
    }
    let (words, tags) = (select_words(plaintext), select_tags(plaintext));
    if !words.is_empty() {
        if let Ok((_, payload)) = encode_tokens(plaintext, &words, None) {
            if payload.len() < plaintext.len() {
                return true;
            }
        }
    }
    if !tags.is_empty() {
        if let Ok((_, payload)) = encode_tokens(plaintext, &words, Some(&tags)) {
            if payload.len() < plaintext.len() {
                return true;
            }
        }
    }
    false
}

/// Encode `plaintext` as an `XMF1` container.
///
/// Three candidates are compressed with the caller's tunables and the
/// smallest stream wins: the plaintext (`mode 1`), the word-only
/// payload (`mode 2` — the exact `TXF1` word payload `text-xform`
/// emits), and the word + tag-token payload (`mode 0`). A tie keeps
/// the earlier candidate, so an input with no markup tokens behaves
/// exactly like `text-xform` and no input can come out larger than
/// plain xz plus the 13-byte container header.
///
/// With `prefix_view` set, the winning candidate's payload is
/// re-compressed once with that LZMA preset dictionary
/// ([`crate::codec::xz::compress_with_prefix`], #557) and kept when
/// smaller — one extra xz pass, not one per candidate.
fn encode_inner_with_view(
    plaintext: &[u8],
    tunables: &CodecTunables,
    prefix_view: Option<&[u8]>,
) -> Result<Vec<u8>, CoreError> {
    let plaintext_len =
        u32::try_from(plaintext.len()).map_err(|_| corrupt("xml-xform: input exceeds u32"))?;
    let (words, tags) = if plaintext.len() >= MIN_TRANSFORM_LEN {
        (select_words(plaintext), select_tags(plaintext))
    } else {
        (Vec::new(), Vec::new())
    };
    let compress = |data: &[u8]| crate::codec::compress_with_tunables(CODEC_XZ, data, tunables);
    let mut best = (MODE_RAW, plaintext.len(), compress(plaintext)?);
    // Winning candidate payloads, kept for the warm-start retry.
    let mut words_payload: Option<Vec<u8>> = None;
    let mut tags_payload: Option<Vec<u8>> = None;
    if !words.is_empty() {
        let (_, payload) = encode_tokens(plaintext, &words, None)?;
        if payload.len() < plaintext.len() {
            let compressed = compress(&payload)?;
            if compressed.len() < best.2.len() {
                best = (MODE_WORDS, payload.len(), compressed);
                words_payload = Some(payload);
            }
        }
    }
    if !tags.is_empty() {
        let (_, payload) = encode_tokens(plaintext, &words, Some(&tags))?;
        if payload.len() < plaintext.len() {
            let compressed = compress(&payload)?;
            if compressed.len() < best.2.len() {
                best = (MODE_TOKENS, payload.len(), compressed);
                tags_payload = Some(payload);
            }
        }
    }
    if let Some(view) = prefix_view {
        let payload_for_warm: &[u8] = match best.0 {
            MODE_WORDS => words_payload.as_deref().unwrap_or(plaintext),
            MODE_TOKENS => tags_payload.as_deref().unwrap_or(plaintext),
            _ => plaintext,
        };
        let warm = crate::codec::xz::compress_with_prefix(payload_for_warm, tunables, view)?;
        if warm.len() < best.2.len() {
            best.2 = warm;
        }
    }
    let (mode, payload_len, compressed) = best;
    let payload_len =
        u32::try_from(payload_len).map_err(|_| corrupt("xml-xform: payload exceeds u32"))?;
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

/// The warm-started counterpart of a cold `XMF1` stream (#663).
///
/// The cold tournament already picked the winning candidate payload; the
/// warm pass re-compresses *that* payload with the preset dictionary and
/// keeps the warm stream when it is strictly smaller than the cold one.
/// Decoding the cold stream recovers the payload byte-exactly, so the
/// result is the exact stream [`compress_with_prefix_view`] produces
/// with the same `prefix_view` — without repeating the candidate xz
/// passes or the word/tag dictionaries. `None` when the cold stream
/// stays the winner.
pub(crate) fn warm_from_cold(
    cold: &[u8],
    tunables: &CodecTunables,
    prefix_view: &[u8],
) -> Result<Option<Vec<u8>>, CoreError> {
    if cold.len() < HEADER_LEN || &cold[..4] != MAGIC {
        return Err(corrupt("xml-xform: bad magic or truncated header"));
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
        return Err(corrupt("xml-xform: bad magic or truncated header"));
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
            "xml-xform: container plaintext_len {plaintext_len} != expected {expected_len}"
        )));
    }
    let expected = usize::try_from(expected_len)
        .map_err(|_| corrupt("xml-xform: expected length exceeds usize"))?;
    let payload_len_us = usize::try_from(payload_len)
        .map_err(|_| corrupt("xml-xform: payload length exceeds usize"))?;
    // The token payload can be smaller than the plaintext (that is the
    // point) but never larger than 2x + both full dictionaries (16384
    // words x 66 B + 16384 tags x 258 B). Bound the declared length
    // before handing it to the decoder.
    let sanity = expected
        .saturating_mul(2)
        .saturating_add(MAX_WORDS * (MAX_WORD_LEN + 2))
        .saturating_add(MAX_TAGS * (MAX_TAG_LEN + 2))
        .saturating_add(4096);
    if payload_len_us > sanity {
        return Err(corrupt(format!(
            "xml-xform: payload_len {payload_len_us} out of range for expected {expected}"
        )));
    }
    let payload = match prefix_view {
        Some(view) => {
            crate::codec::xz::decompress_with_prefix(&compressed[HEADER_LEN..], payload_len, view)?
        }
        None => crate::codec::decompress(CODEC_XZ, &compressed[HEADER_LEN..], payload_len)?,
    };
    match mode {
        MODE_TOKENS => decode_tokens(&payload, expected, true),
        MODE_WORDS => decode_tokens(&payload, expected, false),
        MODE_RAW => {
            if payload.len() != expected {
                return Err(corrupt(format!(
                    "xml-xform: raw payload {} bytes != expected {expected}",
                    payload.len()
                )));
            }
            Ok(payload)
        }
        other => Err(corrupt(format!("xml-xform: unknown mode {other}"))),
    }
}

fn decode_inner(compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
    decode_inner_with_view(compressed, expected_len, None)
}

/// Encode `plaintext` as an `XMF1` container whose inner xz stream is
/// warm-started from `prefix_view` (the source drop's
/// [`prefix_view`] bytes; see [`crate::codec::compress_with_prefix`]).
pub fn compress_with_prefix_view(
    plaintext: &[u8],
    tunables: &CodecTunables,
    prefix_view: &[u8],
) -> Result<Vec<u8>, CoreError> {
    encode_inner_with_view(plaintext, tunables, Some(prefix_view))
}

/// Decode an `XMF1` container whose inner xz stream was warm-started
/// from `prefix_view`.
pub fn decompress_with_prefix_view(
    compressed: &[u8],
    expected_len: u32,
    prefix_view: &[u8],
) -> Result<Vec<u8>, CoreError> {
    decode_inner_with_view(compressed, expected_len, Some(prefix_view))
}

/// Codec `0x34` — word + XML markup-token transform over the profile's
/// xz stream.
pub struct XmlXformCodec;

impl Codec for XmlXformCodec {
    fn id(&self) -> u8 {
        super::CODEC_XML_XFORM
    }

    fn name(&self) -> &'static str {
        "xml-xform"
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
    use crate::codec::{compress_with_tunables, decompress, CODEC_TEXT_XFORM, CODEC_XML_XFORM};

    fn sample_xml() -> Vec<u8> {
        let mut out = String::new();
        for i in 0..120 {
            out.push_str(&format!(
                "<ATOM><NAME>Element_{n}</NAME><ATOMIC_WEIGHT>{w}</ATOMIC_WEIGHT><SYMBOL>E{i}</SYMBOL></ATOM>\n",
                n = i % 23,
                w = 100 + i,
            ));
            if i % 5 == 0 {
                out.push_str("<BOILING_POINT UNITS=\"Kelvin\">3470</BOILING_POINT>\n");
            }
            if i % 7 == 0 {
                out.push_str(
                    "  <DESCRIPTION>The quick brown fox jumps over the lazy dog.</DESCRIPTION>\n",
                );
            }
        }
        out.into_bytes()
    }

    #[test]
    fn xml_round_trips_through_the_codec() {
        let plain = sample_xml();
        let compressed = compress_with_tunables(CODEC_XML_XFORM, &plain, &CodecTunables::default())
            .expect("compress");
        assert_eq!(&compressed[..4], MAGIC);
        assert_eq!(
            compressed[4], MODE_TOKENS,
            "sample XML must take the token path"
        );
        let back =
            decompress(CODEC_XML_XFORM, &compressed, plain.len() as u32).expect("decompress");
        assert_eq!(back, plain);
    }

    #[test]
    fn tag_tokens_enter_the_dictionary_and_shrink_markup() {
        let plain = sample_xml();
        let words = select_words(&plain);
        let tags = select_tags(&plain);
        assert!(
            tags.iter().any(|t| *t == b"<ATOM>"),
            "the repeated <ATOM> tag must be a tag-dictionary token"
        );
        assert!(tags.iter().any(|t| *t == b"</NAME>"));
        assert!(tags.iter().any(|t| *t == b"<NAME>"));
        assert!(!words.is_empty(), "words are still in the word dictionary");
        let (_, payload) = encode_tokens(&plain, &words, Some(&tags)).expect("encode");
        assert!(
            payload.len() < plain.len(),
            "payload {} vs plain {}",
            payload.len(),
            plain.len()
        );
        assert_eq!(
            decode_tokens(&payload, plain.len(), true).expect("decode"),
            plain
        );
    }

    #[test]
    fn word_only_input_encodes_like_text_xform() {
        // Source text with no markup: the tag dictionary stays empty and
        // the word-only payload is byte-identical to text-xform's TXF1
        // word payload, so the two containers differ only in the magic
        // and mode byte.
        let plain = {
            let mut out = String::new();
            for i in 0..300 {
                out.push_str(&format!(
                    "    if (function_{n} < {i} && return_value != crate_name) return the function;\n",
                    n = i % 17,
                ));
            }
            out.into_bytes()
        };
        let words = select_words(&plain);
        let tags = select_tags(&plain);
        assert!(tags.is_empty(), "no markup-shaped tags in source text");
        let (_, payload) = encode_tokens(&plain, &words, None).expect("encode");
        assert_eq!(
            decode_tokens(&payload, plain.len(), false).expect("decode"),
            plain
        );
        let xml = compress_with_tunables(CODEC_XML_XFORM, &plain, &CodecTunables::default())
            .expect("xml-xform");
        let text = compress_with_tunables(CODEC_TEXT_XFORM, &plain, &CodecTunables::default())
            .expect("text-xform");
        assert_eq!(&xml[..4], MAGIC);
        assert_eq!(xml[4], MODE_WORDS, "no markup tokens: word-only mode");
        assert_eq!(&text[..4], b"TXF1");
        assert_eq!(text[4], 0, "text-xform word mode");
        assert_eq!(
            &xml[13..],
            &text[13..],
            "the word payload is identical to text-xform's"
        );
        assert_eq!(
            decompress(CODEC_XML_XFORM, &xml, plain.len() as u32).expect("decode"),
            plain
        );
    }

    #[test]
    fn tags_only_input_round_trips() {
        // Pure markup (no words outside tags): the tag dictionary alone
        // must carry it.
        let mut plain = Vec::new();
        for i in 0..500 {
            plain.extend_from_slice(b"<ITEM><ROW></ROW><CELL x=\"1\"/></ITEM>");
            if i % 9 == 0 {
                plain.push(b'\n');
            }
        }
        let words = select_words(&plain);
        let tags = select_tags(&plain);
        assert!(tags.iter().any(|t| *t == b"<ITEM>"));
        assert!(tags.iter().any(|t| *t == b"<CELL x=\"1\"/>"));
        let (_, payload) = encode_tokens(&plain, &words, Some(&tags)).expect("encode");
        assert_eq!(
            decode_tokens(&payload, plain.len(), true).expect("decode"),
            plain
        );
    }

    #[test]
    fn escape_bytes_and_non_ascii_round_trip() {
        let mut plain = Vec::new();
        for i in 0..100 {
            plain.extend_from_slice(b"<P>the function returns</P>");
            plain.push(0x7F);
            plain.extend_from_slice(" \u{00e9}t\u{00e9} \u{4e2d}\u{6587} word".as_bytes());
            plain.extend_from_slice(format!(" <T>value_{i}</T>\n").as_bytes());
            plain.push(0xFF);
        }
        let words = select_words(&plain);
        let tags = select_tags(&plain);
        assert!(!tags.is_empty());
        let (_, payload) = encode_tokens(&plain, &words, Some(&tags)).expect("encode");
        assert_eq!(
            decode_tokens(&payload, plain.len(), true).expect("decode"),
            plain
        );
        let compressed = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        let back = decode_inner(&compressed, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);
    }

    #[test]
    fn space_swallowing_round_trips_at_word_boundaries() {
        let mut plain = Vec::new();
        for _ in 0..80 {
            plain.extend_from_slice(b"the  the <ATOM>the</ATOM>,<BODY> the (the) the-the\n");
        }
        let words = select_words(&plain);
        let tags = select_tags(&plain);
        assert!(tags.iter().any(|t| *t == b"<ATOM>"));
        let (_, payload) = encode_tokens(&plain, &words, Some(&tags)).expect("encode");
        assert_eq!(
            decode_tokens(&payload, plain.len(), true).expect("decode"),
            plain
        );
    }

    #[test]
    fn binary_input_falls_back_to_raw_identical_bytes() {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut plain = vec![0u8; 8192];
        for b in &mut plain {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = u8::try_from(state & 0xFF).unwrap();
        }
        let compressed = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        assert_eq!(&compressed[..4], MAGIC);
        assert_eq!(compressed[4], MODE_RAW);
        let back = decode_inner(&compressed, plain.len() as u32).expect("decode");
        assert_eq!(back, plain);
    }

    #[test]
    fn empty_and_tiny_inputs_round_trip() {
        for plain in [
            &b""[..],
            b"a",
            b"<A><A><A>",
            b"the the the",
            b"return; return; return;",
        ] {
            let compressed = encode_inner(plain, &CodecTunables::default()).expect("encode");
            let back = decode_inner(&compressed, plain.len() as u32).expect("decode");
            assert_eq!(back, plain);
        }
    }

    #[test]
    fn overlong_tag_span_is_not_a_token() {
        // A `<` .. `>` span longer than MAX_TAG_LEN is literal text.
        let mut plain = Vec::new();
        for _ in 0..20 {
            plain.push(b'<');
            plain.extend(std::iter::repeat(b'a').take(MAX_TAG_LEN));
            plain.push(b'>');
            plain.extend_from_slice(b"<BODY>x</BODY>\n");
        }
        let tags = select_tags(&plain);
        assert!(!tags.iter().any(|t| t.starts_with(b"<a")));
        assert!(tags.iter().any(|t| *t == b"<BODY>"));
        let words = select_words(&plain);
        let (_, payload) = encode_tokens(&plain, &words, Some(&tags)).expect("encode");
        assert_eq!(
            decode_tokens(&payload, plain.len(), true).expect("decode"),
            plain
        );
    }

    #[test]
    fn non_markup_less_than_spans_are_not_tags() {
        // `a < b && c > d` and `<?php ...` are not markup-shaped.
        let mut plain = Vec::new();
        for i in 0..200 {
            plain.extend_from_slice(format!("if (a_{i} < b && c > d) {{ x = y; }}\n").as_bytes());
            plain.extend_from_slice(b"<?php echo $x; ?>\n");
        }
        let tags = select_tags(&plain);
        assert!(tags.is_empty(), "no markup-shaped tags: {tags:?}");
    }

    #[test]
    fn encoding_is_deterministic() {
        let plain = sample_xml();
        let a = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        let b = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        assert_eq!(a, b);
    }

    #[test]
    fn decode_rejects_truncation_bad_ids_and_length_mismatch() {
        let plain = sample_xml();
        let compressed = encode_inner(&plain, &CodecTunables::default()).expect("encode");
        // Truncated compressed stream.
        assert!(decode_inner(&compressed[..compressed.len() - 5], plain.len() as u32).is_err());
        // Wrong expected length.
        assert!(decode_inner(&compressed, plain.len() as u32 + 1).is_err());
        // Bad magic.
        let mut bad = compressed.clone();
        bad[0] = b'Y';
        assert!(decode_inner(&bad, plain.len() as u32).is_err());
        // Mode-0 payload with an out-of-range word id.
        let payload = vec![CODE_PLAIN_BASE, 1];
        let mut header = Vec::new();
        header.extend_from_slice(MAGIC);
        header.push(MODE_TOKENS);
        header.extend_from_slice(&4u32.to_le_bytes());
        header.extend_from_slice(&0u32.to_le_bytes());
        header.extend_from_slice(&payload);
        assert!(decode_tokens(&payload, 4, true).is_err());
        assert!(decode_inner(&header, 4).is_err());
        // Bad escape byte.
        assert!(decode_tokens(&[0, 0, 0, 0, 0, 0, 0, 0, ESCAPE, 0x55], 2, true).is_err());
        assert!(decode_tokens(&[0, 0, 0, 0, 0, 0, 0, 0, ESCAPE, 0x55], 2, false).is_err());
        // Dictionary token that is not a word run or a markup-shaped tag.
        let mut bad_word_dict = Vec::new();
        bad_word_dict.extend_from_slice(&1u32.to_le_bytes());
        bad_word_dict.extend_from_slice(&4u16.to_le_bytes());
        bad_word_dict.extend_from_slice(b"<a>b");
        assert!(decode_tokens(&bad_word_dict, 8, true).is_err());
        let mut bad_tag_dict = Vec::new();
        bad_tag_dict.extend_from_slice(&0u32.to_le_bytes());
        bad_tag_dict.extend_from_slice(&1u32.to_le_bytes());
        bad_tag_dict.extend_from_slice(&5u16.to_le_bytes());
        bad_tag_dict.extend_from_slice(b"<a>b>");
        assert!(decode_tokens(&bad_tag_dict, 8, true).is_err());
    }

    #[test]
    fn warm_from_cold_matches_the_full_warm_encode() {
        let plain = sample_xml();
        let source = {
            let mut out = sample_xml();
            while out.len() < 48 * 1024 {
                out.extend_from_slice(&sample_xml());
            }
            out
        };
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
            let back = decode_inner_with_view(
                derived.as_deref().expect("warm present"),
                plain.len() as u32,
                Some(&view),
            )
            .expect("decode");
            assert_eq!(back, plain);
        }
        assert!(
            warm_from_cold(b"bogus", &tunables, &view).is_err(),
            "a malformed cold stream is an error, not silent success"
        );
    }

    #[test]
    fn has_transform_candidate_tracks_the_payload_length_gate() {
        assert!(
            has_transform_candidate(&sample_xml()),
            "markup with repeated words/tags has a shorter transform payload"
        );
        // High-entropy bytes with no repeated words: escaping makes the
        // token payload longer than the plaintext, so no candidate.
        let mut state = 0x663u64;
        let mut binary = Vec::with_capacity(4096);
        while binary.len() < 4096 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            binary.extend_from_slice(&state.to_le_bytes());
        }
        assert!(
            !has_transform_candidate(&binary),
            "random binary has no shorter transform payload"
        );
        assert!(!has_transform_candidate(b"tiny"));
    }
}
