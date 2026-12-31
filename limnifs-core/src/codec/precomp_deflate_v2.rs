//! Parse-predictor mode for `precomp-deflate` (`PCD2`, #614, #635).
//!
//! The `#562` `PCD1` payload stores the exact token decisions of every
//! Huffman block (literal runs, length codes, distances), which costs
//! about as much after `xz` as the raw decoded bytes save. This module
//! implements the alternative the issue calls for: a deterministic
//! LZ77 parse predictor run over the already-decoded output bytes, with
//! only the deviations from the prediction stored.
//!
//! ## Predictors
//!
//! [`ZlibPredictor`] is a faithful port of `zlib`'s two greedy
//! parse loops with the default `windowBits = 15`, `memLevel = 8`
//! (32 KiB window, `MAX_DIST = 32506`, 15-bit three-byte hash with
//! shift 5, hash chains indexed modulo the window):
//!
//! - `deflate_slow` (levels 4–9, lazy matching): `configuration_table`
//!   entries `(good_length, max_lazy, nice_length, max_chain)` of
//!   `(4,4,16,16)` (L4), `(8,16,32,32)` (L5), `(8,16,128,128)` (L6,
//!   the `#614` predictor — what Java's `Deflater` uses for
//!   `ZipOutputStream` entries), `(8,32,128,256)` (L7),
//!   `(32,128,258,1024)` (L8), `(32,258,258,4096)` (L9);
//! - `deflate_fast` (levels 1–3, no lazy matching): `(4,4,8,4)`
//!   (L1), `(4,5,16,8)` (L2), `(4,6,32,32)` (L3), where `max_lazy` is
//!   also the match length up to which the strings inside a match are
//!   inserted into the hash table;
//! - the `Z_FILTERED` strategy for levels 4–9, which additionally
//!   discards matches of length ≤ 5 (`libpng`'s default strategy).
//!
//! Length-3 matches farther than `TOO_FAR = 4096` are discarded, and
//! the canonical 258 length symbol is used. [`PREDICTOR_CONFIGS`]
//! assigns each configuration a wire id: id 1 is zlib level 6
//! (`deflate_slow`, default strategy) and stays stable so `PCD2`
//! payloads written by v0.4.8+ keep decoding; the remaining ids cover
//! levels 4/5/7/8/9 default, levels 1–3 `deflate_fast`, and levels
//! 4–9 `Z_FILTERED`. Ids are append-only wire format.
//!
//! The predictor tokenizes the full decoded payload of a stream. Both
//! the encoder and the decoder hold that payload (the raw pool), so
//! neither needs to look past bytes it has not produced yet. At each
//! actual token the parser compares the predicted token with the
//! token recorded in the stream:
//!
//! - **match**: a run-length gap is incremented — no payload bytes are
//!   stored for a predicted token;
//! - **mismatch**: the gap is emitted and the actual token is stored
//!   in the deviation columns (kind, compact length code, distance).
//!   The predictor is then resynchronised at the next output position
//!   with an empty lazy state and the hash chains covering the
//!   positions before it.
//!
//! Stored blocks carry their bytes in the raw pool and no tokens; the
//! predictor is fast-forwarded over them (hash chains still cover the
//! stored bytes, as zlib's parser did before choosing to store the
//! block). Block headers (BFINAL/BTYPE + dynamic Huffman header bits)
//! stay verbatim, exactly as in `PCD1`, so the block structure and
//! Huffman tables are never predicted.
//!
//! ## `PCD2` per-stream metadata (`meta_mode = 1`)
//!
//! ```text
//! u8 predictor_id                  (see `PREDICTOR_CONFIGS`; 1 = zlib L6)
//! repeat until the block header's BFINAL bit is 1:
//!   varint header_bits_len
//!   ceil(header_bits_len / 8) bytes   (verbatim LSB-first bits)
//!   if BTYPE == 0 (stored):
//!     varint stored_len
//!   else (fixed / dynamic Huffman):
//!     varint n_tokens
//!     varint n_mismatches
//! varint gaps_len
//! varint kinds_len
//! varint lens_len
//! gaps_len bytes     varints: matched tokens before each mismatch
//! kinds_len bytes    one byte per mismatch: 0 literal, 1 match
//! lens_len bytes     one byte per match mismatch: length - 3
//! (rest) bytes       varints: distance per match mismatch (1..=32768)
//! u8 tail_pad        (unused high bits of the final stream byte)
//! ```
//!
//! Per Huffman block the mismatch positions are `gap_0`,
//! `pos_i + 1 + gap_i`, ... so a fully-predicted block appends zero
//! deviation bytes. The per-stream mode byte in the `PCD2` stream table
//! selects this layout (`1`) or the exact `PCD1` token layout (`0`).
//!
//! ## Encoder search
//!
//! The encoder runs a bounded multi-configuration search per stream:
//! it tries the configurations in [`PREDICTOR_SEARCH_ORDER`] (cost
//! order, the `#614` L6 default first) and keeps the smallest metadata
//! that is strictly smaller than both the exact layout and the
//! incumbent. Each candidate is aborted as soon as its metadata reaches
//! the current bound; non-default candidates are also abandoned once
//! their deviations outpace the mismatch-rate guard (see
//! [`MISMATCH_RATE_DIVISOR`]), and a candidate that reproduces the
//! whole token stream with zero deviations short-circuits the search:
//! no other configuration can beat the header-only metadata for the
//! same block table. The result is deterministic: same stream, same
//! metadata. The byte-exact rebuild gate in
//! [`super::precomp_deflate`] is unchanged.

use super::precomp_common::{corrupt, write_varint, BitWriter, CanonicalEncoder, Cursor};
use super::precomp_deflate::{
    decode_len_code, distance_to_symbol, tables_from_header, ParsedBlock, Token, MAX_HEADER_BITS,
};
use crate::error::CoreError;

/// Predictor id: zlib `deflate_slow` level 6, default window/memLevel
/// and `Z_DEFAULT_STRATEGY` (the `#614` predictor).
pub(super) const PREDICTOR_ZLIB6: u8 = 1;
/// Other default-strategy `deflate_slow` levels.
const PREDICTOR_ZLIB4: u8 = 2;
const PREDICTOR_ZLIB5: u8 = 3;
const PREDICTOR_ZLIB7: u8 = 4;
const PREDICTOR_ZLIB8: u8 = 5;
const PREDICTOR_ZLIB9: u8 = 6;
/// `deflate_fast` levels 1–3.
const PREDICTOR_ZLIB1_FAST: u8 = 7;
const PREDICTOR_ZLIB2_FAST: u8 = 8;
const PREDICTOR_ZLIB3_FAST: u8 = 9;
/// `deflate_slow` levels 4–9 with the `Z_FILTERED` strategy.
const PREDICTOR_ZLIB4_FILTERED: u8 = 10;
const PREDICTOR_ZLIB5_FILTERED: u8 = 11;
const PREDICTOR_ZLIB6_FILTERED: u8 = 12;
const PREDICTOR_ZLIB7_FILTERED: u8 = 13;
const PREDICTOR_ZLIB8_FILTERED: u8 = 14;
const PREDICTOR_ZLIB9_FILTERED: u8 = 15;

/// RFC 1951 minimum / maximum match lengths.
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
/// zlib `MAX_DIST = w_size - MIN_LOOKAHEAD = 32768 - 262`.
const MAX_DIST: usize = 32_506;
/// zlib `TOO_FAR`: length-3 matches farther than this are discarded.
const TOO_FAR: usize = 4096;
/// zlib `w_mask` / hash table size for `memLevel = 8` (`hash_bits = 15`).
const W_MASK: usize = 0x7FFF;
const HASH_SIZE: usize = 1 << 15;
/// Sentinel "no position" in the hash tables.
const NIL: i64 = -1;

/// Which zlib parse loop a predictor configuration ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ParserKind {
    /// zlib `deflate_slow`: lazy matching (levels 4–9).
    Slow,
    /// zlib `deflate_fast`: greedy matching, no lazy evaluation
    /// (levels 1–3).
    Fast,
}

/// One zlib parser configuration the predictor can replay.
#[derive(Clone, Copy, Debug)]
pub(super) struct PredictorConfig {
    /// Wire predictor id (stored as the first metadata byte).
    pub(super) id: u8,
    /// zlib `good_match`: chain depth is divided by four once the
    /// pending match is at least this long.
    pub(super) good_len: usize,
    /// zlib `max_lazy_match` (`deflate_slow`: do not search when the
    /// pending match is at least this long; `deflate_fast`: also the
    /// `max_insert_length` cap for inserting strings inside a match).
    pub(super) max_lazy: usize,
    /// zlib `nice_match`: stop the chain walk at a match this long.
    pub(super) nice_len: usize,
    /// zlib `max_chain_length`: hash-chain candidates per search.
    pub(super) max_chain: usize,
    pub(super) parser: ParserKind,
    /// zlib `Z_FILTERED`: discard matches of length ≤ 5.
    pub(super) filtered: bool,
}

const fn slow_config(
    id: u8,
    good_len: usize,
    max_lazy: usize,
    nice_len: usize,
    max_chain: usize,
    filtered: bool,
) -> PredictorConfig {
    PredictorConfig {
        id,
        good_len,
        max_lazy,
        nice_len,
        max_chain,
        parser: ParserKind::Slow,
        filtered,
    }
}

const fn fast_config(
    id: u8,
    good_len: usize,
    max_lazy: usize,
    nice_len: usize,
    max_chain: usize,
) -> PredictorConfig {
    PredictorConfig {
        id,
        good_len,
        max_lazy,
        nice_len,
        max_chain,
        parser: ParserKind::Fast,
        filtered: false,
    }
}

/// Every predictor configuration, keyed by wire id. The parameter
/// sets are zlib's `configuration_table` (`deflate.c`) for
/// `windowBits = 15`, `memLevel = 8`; ids are append-only.
pub(super) static PREDICTOR_CONFIGS: [PredictorConfig; 15] = [
    slow_config(PREDICTOR_ZLIB6, 8, 16, 128, 128, false),
    slow_config(PREDICTOR_ZLIB4, 4, 4, 16, 16, false),
    slow_config(PREDICTOR_ZLIB5, 8, 16, 32, 32, false),
    slow_config(PREDICTOR_ZLIB7, 8, 32, 128, 256, false),
    slow_config(PREDICTOR_ZLIB8, 32, 128, 258, 1024, false),
    slow_config(PREDICTOR_ZLIB9, 32, 258, 258, 4096, false),
    fast_config(PREDICTOR_ZLIB1_FAST, 4, 4, 8, 4),
    fast_config(PREDICTOR_ZLIB2_FAST, 4, 5, 16, 8),
    fast_config(PREDICTOR_ZLIB3_FAST, 4, 6, 32, 32),
    slow_config(PREDICTOR_ZLIB4_FILTERED, 4, 4, 16, 16, true),
    slow_config(PREDICTOR_ZLIB5_FILTERED, 8, 16, 32, 32, true),
    slow_config(PREDICTOR_ZLIB6_FILTERED, 8, 16, 128, 128, true),
    slow_config(PREDICTOR_ZLIB7_FILTERED, 8, 32, 128, 256, true),
    slow_config(PREDICTOR_ZLIB8_FILTERED, 32, 128, 258, 1024, true),
    slow_config(PREDICTOR_ZLIB9_FILTERED, 32, 258, 258, 4096, true),
];

/// Order the encoder tries configurations in: the `#614` default
/// (zlib L6 default strategy) keeps its full evaluation first, then
/// the common other producers (`libpng`'s L6 `Z_FILTERED`, the cheap
/// `deflate_fast` levels, then the remaining `deflate_slow` levels in
/// increasing chain cost) so a zero-deviation match short-circuits the
/// search before an expensive candidate runs. The default L6 config
/// stays first so a stream it fully predicts (the `#614` corpus) never
/// pays for another candidate.
const PREDICTOR_SEARCH_ORDER: [u8; 15] = [
    PREDICTOR_ZLIB6,
    PREDICTOR_ZLIB6_FILTERED,
    PREDICTOR_ZLIB1_FAST,
    PREDICTOR_ZLIB2_FAST,
    PREDICTOR_ZLIB3_FAST,
    PREDICTOR_ZLIB4,
    PREDICTOR_ZLIB4_FILTERED,
    PREDICTOR_ZLIB5,
    PREDICTOR_ZLIB5_FILTERED,
    PREDICTOR_ZLIB7,
    PREDICTOR_ZLIB7_FILTERED,
    PREDICTOR_ZLIB8,
    PREDICTOR_ZLIB8_FILTERED,
    PREDICTOR_ZLIB9,
    PREDICTOR_ZLIB9_FILTERED,
];

/// Non-default predictor candidates tolerate a short burst of
/// deviations before the rate guard applies.
const MISMATCH_GRACE: u64 = 32;
/// Rate denominator for the non-default candidate guard: once past
/// [`MISMATCH_GRACE`], a candidate whose mismatches exceed
/// `tokens_seen / MISMATCH_RATE_DIVISOR` (≈0.78%) cannot plausibly be
/// the stream's parser and is abandoned, bounding the multi-config
/// search on streams from foreign encoders (zlib-ng, libdeflate,
/// miniz). The default zlib L6 candidate (id 1) keeps the `#614` full
/// evaluation, so streams it predicts with sparse deviations (e.g.
/// `zlib-ng` PNG IDATs, ~5% deviations on a 1.5 MiB payload) still get
/// the predictor layout when that metadata is smaller than exact.
const MISMATCH_RATE_DIVISOR: u64 = 128;

/// Look up a predictor configuration by wire id.
pub(super) fn config_by_id(id: u8) -> Option<&'static PredictorConfig> {
    PREDICTOR_CONFIGS.iter().find(|config| config.id == id)
}

/// The configuration matching a zlib compression level and strategy.
/// `Z_FILTERED` only changes `deflate_slow` (levels 4–9); zlib's
/// `deflate_fast` ignores the strategy, so levels 1–3 return the
/// default-strategy fast configuration.
pub(super) fn zlib_config(level: u8, filtered: bool) -> Option<&'static PredictorConfig> {
    let id = match level {
        1 => PREDICTOR_ZLIB1_FAST,
        2 => PREDICTOR_ZLIB2_FAST,
        3 => PREDICTOR_ZLIB3_FAST,
        4 if filtered => PREDICTOR_ZLIB4_FILTERED,
        4 => PREDICTOR_ZLIB4,
        5 if filtered => PREDICTOR_ZLIB5_FILTERED,
        5 => PREDICTOR_ZLIB5,
        6 if filtered => PREDICTOR_ZLIB6_FILTERED,
        6 => PREDICTOR_ZLIB6,
        7 if filtered => PREDICTOR_ZLIB7_FILTERED,
        7 => PREDICTOR_ZLIB7,
        8 if filtered => PREDICTOR_ZLIB8_FILTERED,
        8 => PREDICTOR_ZLIB8,
        9 if filtered => PREDICTOR_ZLIB9_FILTERED,
        9 => PREDICTOR_ZLIB9,
        _ => return None,
    };
    config_by_id(id)
}

/// One undo record for a hash-chain insertion, so a mismatch against
/// an actual token can rewind the positions the predictor inserted at
/// or past that token's end.
#[derive(Clone, Copy)]
struct InsertUndo {
    hash: usize,
    old_head: i64,
    slot: usize,
    old_prev: i64,
    pos: usize,
}

/// Deterministic LZ77 parse predictor: a port of zlib's `deflate_slow`
/// or `deflate_fast` parser for one [`PredictorConfig`]. Positions are
/// absolute payload offsets; `NIL` is `-1`.
pub(super) struct ZlibPredictor<'a> {
    config: &'static PredictorConfig,
    data: &'a [u8],
    n: usize,
    /// zlib `strstart`: next position the parser loop inspects. After
    /// a token is emitted the slow loop can sit one position ahead of
    /// the token's end (the lazy look-ahead), so `strstart` is not
    /// always the next token's start; `emitted_start` records that.
    strstart: usize,
    match_length: usize,
    prev_length: usize,
    match_start: i64,
    prev_match: i64,
    match_available: bool,
    head: Vec<i64>,
    prev: Vec<i64>,
    /// Slow parser: every position `< inserted_upto` has been inserted
    /// into the hash chains (when it had three bytes available). The
    /// fast parser inserts eagerly and leaves holes for matches longer
    /// than `max_lazy`, exactly as zlib does, so it does not use this.
    inserted_upto: usize,
    /// Hash insertions made since the last token boundary, in increasing
    /// position order; a mismatch rewinds the entries at or past the new
    /// position.
    undo: Vec<InsertUndo>,
    emitted_start: usize,
}

impl<'a> ZlibPredictor<'a> {
    /// Predictor for the default `#614` configuration (zlib level 6).
    #[must_use]
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self::with_config(
            data,
            config_by_id(PREDICTOR_ZLIB6).expect("zlib6 predictor config is registered"),
        )
    }

    /// Predictor for one explicit configuration.
    #[must_use]
    pub(super) fn with_config(data: &'a [u8], config: &'static PredictorConfig) -> Self {
        Self {
            config,
            data,
            n: data.len(),
            strstart: 0,
            match_length: MIN_MATCH - 1,
            prev_length: MIN_MATCH - 1,
            match_start: NIL,
            prev_match: NIL,
            match_available: false,
            head: vec![NIL; HASH_SIZE],
            prev: vec![NIL; HASH_SIZE],
            inserted_upto: 0,
            undo: Vec::new(),
            emitted_start: 0,
        }
    }

    /// Output position of the token returned by the last
    /// [`Self::next_token`] call (for debug assertions and callers that
    /// want to cross-check alignment).
    #[must_use]
    pub(super) fn emitted_start(&self) -> usize {
        self.emitted_start
    }

    /// zlib hash of the three bytes at `p` (`hash_shift = 5`,
    /// `hash_mask = 0x7fff`).
    fn hash_at(&self, p: usize) -> usize {
        let d = self.data;
        ((usize::from(d[p]) << 10) ^ (usize::from(d[p + 1]) << 5) ^ usize::from(d[p + 2])) & W_MASK
    }

    /// zlib's `INSERT_STRING`: insert position `q` at the head of its
    /// hash chain and return the previous head. The caller guarantees
    /// `q + MIN_MATCH <= n`.
    fn insert_one(&mut self, q: usize) -> i64 {
        debug_assert!(q + MIN_MATCH <= self.n);
        let hash = self.hash_at(q);
        let old_head = self.head[hash];
        let slot = q & W_MASK;
        let old_prev = self.prev[slot];
        self.prev[slot] = old_head;
        self.head[hash] = q as i64;
        self.undo.push(InsertUndo {
            hash,
            old_head,
            slot,
            old_prev,
            pos: q,
        });
        old_head
    }

    /// Slow parser: insert positions up to and including `p` into the
    /// hash chains, in increasing order, and return the chain head that
    /// was at position `p`'s hash before inserting `p` (zlib's
    /// `match_head`).
    fn insert_upto(&mut self, p: usize) -> i64 {
        let mut old_for_p = NIL;
        while self.inserted_upto <= p {
            let q = self.inserted_upto;
            self.inserted_upto += 1;
            if q + MIN_MATCH <= self.n {
                let old_head = self.insert_one(q);
                if q == p {
                    old_for_p = old_head;
                }
            }
        }
        old_for_p
    }

    /// Rewind hash insertions at or past `new_pos` (in reverse insertion
    /// order so every restored head / `prev` slot is exact). Entries
    /// before `new_pos` are committed and dropped from the undo log.
    fn rollback_to(&mut self, new_pos: usize) {
        while let Some(&u) = self.undo.last() {
            if u.pos < new_pos {
                break;
            }
            self.undo.pop();
            self.head[u.hash] = u.old_head;
            self.prev[u.slot] = u.old_prev;
            self.inserted_upto = self.inserted_upto.min(u.pos);
        }
        self.undo.clear();
    }

    /// zlib's `longest_match`: walk the hash chain from `cur_match` and
    /// return `(match_length, match_start)`, starting from
    /// `best_len_init` (zlib's `prev_length`) so only strictly longer
    /// matches count.
    fn longest_match(
        &mut self,
        p: usize,
        mut cur_match: i64,
        best_len_init: usize,
    ) -> (usize, i64) {
        let d = self.data;
        let n = self.n;
        let mut best_len = best_len_init;
        let maxl = MAX_MATCH.min(n - p);
        let mut match_start = self.match_start;
        if best_len >= maxl {
            return (best_len.min(n - p), match_start);
        }
        let mut chain_length = self.config.max_chain;
        if best_len_init >= self.config.good_len {
            chain_length >>= 2;
        }
        let nice_match = self.config.nice_len.min(n - p);
        let limit: i64 = if p > MAX_DIST {
            (p - MAX_DIST) as i64
        } else {
            0
        };
        loop {
            let cm = cur_match as usize;
            // zlib's quick reject compares bytes at best_len/best_len-1
            // and 0/1; a candidate can only improve on `best_len` when
            // those agree and the common prefix past them is longer.
            if d[cm + best_len] == d[p + best_len]
                && d[cm + best_len - 1] == d[p + best_len - 1]
                && d[cm] == d[p]
                && d[cm + 1] == d[p + 1]
            {
                let mut len = 2;
                while len < maxl && d[cm + len] == d[p + len] {
                    len += 1;
                }
                if len > best_len {
                    match_start = cur_match;
                    best_len = len;
                    if len >= nice_match {
                        break;
                    }
                }
            }
            cur_match = self.prev[cm & W_MASK];
            if cur_match <= limit {
                break;
            }
            chain_length -= 1;
            if chain_length == 0 {
                break;
            }
        }
        (best_len.min(n - p), match_start)
    }

    /// Emit the next predicted token starting at the position the
    /// previous call ended at (or the start of the payload). Returns
    /// `None` once the payload is fully tokenized.
    // The loop bodies mirror zlib's `deflate_slow` / `deflate_fast`
    // line by line; the `as` casts are bounded by the payload length
    // (<= u32::MAX, see the `deflate` wrapper module) and the return
    // type.
    pub(super) fn next_token(&mut self) -> Option<Token> {
        // A token that reached this call matched (a mismatch resyncs
        // and rolls back first), so pending insertions are committed.
        self.undo.clear();
        match self.config.parser {
            ParserKind::Slow => self.next_token_slow(),
            ParserKind::Fast => self.next_token_fast(),
        }
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )]
    fn next_token_slow(&mut self) -> Option<Token> {
        let n = self.n;
        loop {
            let p = self.strstart;
            if p >= n {
                if self.match_available {
                    self.match_available = false;
                    self.emitted_start = p - 1;
                    return Some(Token::Literal);
                }
                return None;
            }
            let mut hash_head: i64 = NIL;
            if n - p >= MIN_MATCH {
                hash_head = self.insert_upto(p);
            }
            self.prev_length = self.match_length;
            self.prev_match = self.match_start;
            self.match_length = MIN_MATCH - 1;
            if hash_head > 0 && self.prev_length < self.config.max_lazy {
                let hh = hash_head as usize;
                if p - hh <= MAX_DIST {
                    let (len, start) = self.longest_match(p, hash_head, self.prev_length);
                    self.match_length = len;
                    self.match_start = start;
                    // zlib: discard matches of length <= 5 under
                    // Z_FILTERED; under the default strategy discard a
                    // length-3 match farther than TOO_FAR.
                    if self.match_length <= 5
                        && (self.config.filtered
                            || (self.match_length == MIN_MATCH
                                && self.match_start >= 0
                                && p - self.match_start as usize > TOO_FAR))
                    {
                        self.match_length = MIN_MATCH - 1;
                    }
                }
            }
            if self.prev_length >= MIN_MATCH && self.match_length <= self.prev_length {
                let length = self.prev_length;
                let start_pos = p - 1;
                let distance = start_pos as i64 - self.prev_match;
                debug_assert!(distance > 0 && distance <= MAX_DIST as i64);
                self.strstart = start_pos + length;
                self.match_available = false;
                self.match_length = MIN_MATCH - 1;
                self.emitted_start = start_pos;
                return Some(Token::Match {
                    length: length as u16,
                    distance: distance as u16,
                });
            } else if self.match_available {
                // Emit the pending literal at p - 1; the search result
                // at p stays as the pending match for the next step.
                self.strstart = p + 1;
                self.emitted_start = p - 1;
                return Some(Token::Literal);
            } else {
                // Nothing pending: advance one position and wait for
                // the next iteration to decide.
                self.match_available = true;
                self.strstart = p + 1;
            }
        }
    }

    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )]
    fn next_token_fast(&mut self) -> Option<Token> {
        let n = self.n;
        let p = self.strstart;
        if p >= n {
            return None;
        }
        // zlib `INSERT_STRING` at `strstart`, then longest match with
        // `prev_length` fixed at MIN_MATCH-1 in the fast parser.
        let mut hash_head: i64 = NIL;
        if n - p >= MIN_MATCH {
            hash_head = self.insert_one(p);
        }
        if hash_head > 0 {
            let hh = hash_head as usize;
            if p - hh <= MAX_DIST {
                let (len, start) = self.longest_match(p, hash_head, MIN_MATCH - 1);
                self.match_length = len;
                self.match_start = start;
            }
        }
        if self.match_length >= MIN_MATCH {
            let length = self.match_length;
            let distance = p as i64 - self.match_start;
            debug_assert!(distance > 0 && distance <= MAX_DIST as i64);
            let lookahead_after = n - p - length;
            // zlib inserts the strings inside a match only while the
            // match is at most `max_insert_length` (= `max_lazy_match`)
            // and at least MIN_MATCH bytes follow it.
            if length <= self.config.max_lazy && lookahead_after >= MIN_MATCH {
                for q in (p + 1)..(p + length) {
                    self.insert_one(q);
                }
            }
            self.match_length = 0;
            self.strstart = p + length;
            self.emitted_start = p;
            Some(Token::Match {
                length: length as u16,
                distance: distance as u16,
            })
        } else {
            self.match_length = MIN_MATCH - 1;
            self.strstart = p + 1;
            self.emitted_start = p;
            Some(Token::Literal)
        }
    }

    /// Resynchronise after an actual token that differs from the
    /// prediction: the predictor continues at `new_pos` with an empty
    /// lazy state, and the hash chains cover the positions before it
    /// exactly once.
    pub(super) fn resync(&mut self, new_pos: usize) {
        self.rollback_to(new_pos);
        self.skip_to(new_pos);
    }

    /// Fast-forward past a stored block (its bytes are not tokenized):
    /// the lazy state is cleared and the positions are inserted into
    /// the hash chains on the next search, as zlib's parser inserted
    /// them before choosing to store the block.
    pub(super) fn skip_to(&mut self, new_pos: usize) {
        self.rollback_to(new_pos);
        self.strstart = new_pos;
        self.match_available = false;
        self.match_length = MIN_MATCH - 1;
        self.prev_length = MIN_MATCH - 1;
        self.match_start = NIL;
        self.prev_match = NIL;
    }
}

/// Token output length in bytes (1 for a literal).
fn token_len(tok: Token) -> usize {
    match tok {
        Token::Literal => 1,
        Token::Match { length, .. } => usize::from(length),
    }
}

/// Predictor-mode metadata for one stream under one configuration.
pub(super) struct V2Meta {
    pub(super) bytes: Vec<u8>,
    /// True when every predicted token matched the recorded stream;
    /// the metadata is then the minimum possible for its block table.
    pub(super) zero_deviations: bool,
}

/// Build the predictor-mode metadata for one parsed stream under
/// `config`. Returns `None` if the predictor cannot reproduce this
/// token sequence, if the payload is not fully consumed, or once the
/// metadata exceeds `limit` bytes.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub(super) fn build_v2_meta_with_config(
    payload: &[u8],
    blocks: &[ParsedBlock],
    tail_pad: u8,
    config: &'static PredictorConfig,
    limit: usize,
) -> Option<V2Meta> {
    let mut pred = ZlibPredictor::with_config(payload, config);
    let mut block_table: Vec<u8> = Vec::new();
    let mut gaps: Vec<u8> = Vec::new();
    let mut kinds: Vec<u8> = Vec::new();
    let mut lens: Vec<u8> = Vec::new();
    let mut dists: Vec<u8> = Vec::new();
    let mut any_mismatch = false;
    let mut tokens_seen = 0u64;
    let mut p = 0usize;
    for blk in blocks {
        write_varint(&mut block_table, blk.nbits as u64);
        block_table.extend_from_slice(&blk.packed);
        if blk.btype == 0 {
            write_varint(&mut block_table, blk.stored_len as u64);
            p = p.checked_add(blk.stored_len)?;
            if p > payload.len() {
                return None;
            }
            pred.skip_to(p);
        } else {
            let mut n_mismatches = 0u64;
            let mut gap = 0u64;
            for &tok in &blk.tokens {
                let predicted = pred.next_token()?;
                debug_assert_eq!(pred.emitted_start(), p);
                tokens_seen += 1;
                if predicted == tok {
                    gap += 1;
                } else {
                    any_mismatch = true;
                    n_mismatches += 1;
                    // Bounded search: non-default candidates whose
                    // deviations outpace the rate guard are abandoned
                    // early (see MISMATCH_RATE_DIVISOR).
                    if config.id != PREDICTOR_ZLIB6
                        && n_mismatches > MISMATCH_GRACE
                        && n_mismatches * MISMATCH_RATE_DIVISOR > tokens_seen
                    {
                        return None;
                    }
                    write_varint(&mut gaps, gap);
                    gap = 0;
                    match tok {
                        Token::Literal => kinds.push(0),
                        Token::Match { length, distance } => {
                            kinds.push(1);
                            lens.push(u8::try_from(length - 3).ok()?);
                            write_varint(&mut dists, u64::from(distance));
                        }
                    }
                    let new_pos = p.checked_add(token_len(tok))?;
                    pred.resync(new_pos);
                }
                p += token_len(tok);
                if p > payload.len() {
                    return None;
                }
                if block_table.len() + gaps.len() + kinds.len() + lens.len() + dists.len() > limit {
                    return None;
                }
            }
            write_varint(&mut block_table, blk.tokens.len() as u64);
            write_varint(&mut block_table, n_mismatches);
        }
        if block_table.len() + gaps.len() + kinds.len() + lens.len() + dists.len() > limit {
            return None;
        }
    }
    if p != payload.len() {
        return None;
    }
    let mut meta = Vec::with_capacity(
        block_table.len() + gaps.len() + kinds.len() + lens.len() + dists.len() + 16,
    );
    meta.push(config.id);
    meta.extend_from_slice(&block_table);
    write_varint(&mut meta, gaps.len() as u64);
    write_varint(&mut meta, kinds.len() as u64);
    write_varint(&mut meta, lens.len() as u64);
    meta.extend_from_slice(&gaps);
    meta.extend_from_slice(&kinds);
    meta.extend_from_slice(&lens);
    meta.extend_from_slice(&dists);
    meta.push(tail_pad);
    if meta.len() > limit {
        return None;
    }
    Some(V2Meta {
        bytes: meta,
        zero_deviations: !any_mismatch,
    })
}

/// Bounded multi-config search: try [`PREDICTOR_SEARCH_ORDER`] and
/// return the smallest predictor-mode metadata strictly smaller than
/// `limit` bytes (the exact-token layout size), or `None` when no
/// configuration fits. A configuration that reproduces the whole token
/// stream with zero deviations ends the search.
pub(super) fn build_v2_meta(
    payload: &[u8],
    blocks: &[ParsedBlock],
    tail_pad: u8,
    limit: usize,
) -> Option<Vec<u8>> {
    build_v2_meta_tracked(payload, blocks, tail_pad, limit).0
}

/// Like [`build_v2_meta`], and also returns the configuration that
/// reproduced the whole token stream with zero deviations (if the
/// search found one). The encoder uses it to attempt the byte-exact
/// zlib re-encoder (`PCD2` meta mode 2, #657).
pub(super) fn build_v2_meta_tracked(
    payload: &[u8],
    blocks: &[ParsedBlock],
    tail_pad: u8,
    limit: usize,
) -> (Option<Vec<u8>>, Option<&'static PredictorConfig>) {
    let mut best: Option<Vec<u8>> = None;
    for &id in &PREDICTOR_SEARCH_ORDER {
        let config = config_by_id(id).expect("predictor search order id is registered");
        // Strict improvement only: the incumbent wins ties (and the
        // exact layout wins when `limit` is the ceiling).
        let ceiling = best.as_ref().map_or(limit, Vec::len);
        let Some(bound) = ceiling.checked_sub(1) else {
            break;
        };
        if let Some(found) = build_v2_meta_with_config(payload, blocks, tail_pad, config, bound) {
            let zero = found.zero_deviations;
            best = Some(found.bytes);
            if zero {
                return (best, Some(config));
            }
        }
    }
    (best, None)
}

/// Rebuild one exact deflate stream from its decoded payload and
/// predictor-mode metadata (`PCD2` meta mode 1).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
pub(super) fn reconstruct_v2_stream(
    stream_len: usize,
    payload: &[u8],
    meta: &[u8],
) -> Result<Vec<u8>, CoreError> {
    struct BlockDesc<'a> {
        btype: u32,
        packed: &'a [u8],
        nbits: usize,
        stored_len: usize,
        n_tokens: usize,
        n_mismatches: usize,
    }
    // Phase 1: predictor id and the block table.
    let mut m = Cursor::new(meta);
    let predictor_id = m.read_u8("deflate predictor id")?;
    let Some(config) = config_by_id(predictor_id) else {
        return Err(corrupt(format!(
            "deflate: unknown parse predictor {predictor_id}"
        )));
    };
    let mut blocks: Vec<BlockDesc<'_>> = Vec::new();
    let mut total_tokens = 0usize;
    loop {
        let nbits = m.read_varint_usize("deflate header bits")?;
        if nbits < 3 || nbits > MAX_HEADER_BITS {
            return Err(corrupt("deflate: header bits length out of range"));
        }
        let packed = m.take((nbits + 7) / 8, "deflate header bits")?;
        let first = packed[0];
        let bfinal = first & 1 == 1;
        let btype = u32::from((first >> 1) & 3);
        let mut stored_len = 0usize;
        let mut n_tokens = 0usize;
        let mut n_mismatches = 0usize;
        match btype {
            0 => {
                stored_len = m.read_varint_usize("deflate stored len")?;
                if stored_len > 0xFFFF {
                    return Err(corrupt("deflate: stored len > 65535"));
                }
            }
            1 | 2 => {
                n_tokens = m.read_varint_usize("deflate token count")?;
                n_mismatches = m.read_varint_usize("deflate mismatch count")?;
                if n_mismatches > n_tokens {
                    return Err(corrupt("deflate: mismatch count exceeds token count"));
                }
                total_tokens = total_tokens
                    .checked_add(n_tokens)
                    .ok_or_else(|| corrupt("deflate: token count overflow"))?;
                // Every token covers at least one output byte.
                if total_tokens > payload.len() {
                    return Err(corrupt("deflate: token count exceeds payload"));
                }
            }
            _ => return Err(corrupt("deflate: reserved BTYPE 3")),
        }
        blocks.push(BlockDesc {
            btype,
            packed,
            nbits,
            stored_len,
            n_tokens,
            n_mismatches,
        });
        if blocks.len() > meta.len().saturating_add(1) {
            return Err(corrupt("deflate: block table runaway"));
        }
        if bfinal {
            break;
        }
    }
    let gaps_len = m.read_varint_usize("deflate gaps length")?;
    let kinds_len = m.read_varint_usize("deflate kinds length")?;
    let lens_len = m.read_varint_usize("deflate lens length")?;
    let rest = m.rest();
    let Some((&tail_pad, body)) = rest.split_last() else {
        return Err(corrupt("deflate: missing tail pad"));
    };
    let kinds_at = gaps_len
        .checked_add(kinds_len)
        .ok_or_else(|| corrupt("deflate: deviation region overflow"))?;
    let lens_at = kinds_at
        .checked_add(lens_len)
        .ok_or_else(|| corrupt("deflate: deviation region overflow"))?;
    if lens_at > body.len() {
        return Err(corrupt("deflate: deviation regions exceed metadata"));
    }
    let gaps_slice = &body[..gaps_len];
    let kinds_slice = &body[gaps_len..kinds_at];
    let lens_slice = &body[kinds_at..lens_at];
    let dists_slice = &body[lens_at..];
    let mut gaps = Cursor::new(gaps_slice);
    let mut dists = Cursor::new(dists_slice);
    let mut kind_at = 0usize;
    let mut lens_at = 0usize;

    // Phase 2: emit the stream, replaying the predictor for every
    // Huffman-block token.
    let mut pred = ZlibPredictor::with_config(payload, config);
    let mut bw = BitWriter::new();
    let mut p = 0usize;
    for blk in &blocks {
        bw.write_packed_bits(blk.packed, blk.nbits);
        match blk.btype {
            0 => {
                if !bw.is_byte_aligned() {
                    return Err(corrupt("deflate: stored header not byte aligned"));
                }
                let len16 = blk.stored_len as u16;
                bw.write_bytes_aligned(&len16.to_le_bytes())?;
                bw.write_bytes_aligned(&(!len16).to_le_bytes())?;
                let data = payload
                    .get(p..p + blk.stored_len)
                    .ok_or_else(|| corrupt("deflate: stored block data truncated"))?;
                bw.write_bytes_aligned(data)?;
                p += blk.stored_len;
                pred.skip_to(p);
            }
            btype @ (1 | 2) => {
                let (lit_lens, dist_lens) = tables_from_header(btype, blk.packed, blk.nbits)?;
                let lit_enc = CanonicalEncoder::new(&lit_lens, 15, "deflate lit")?;
                let dist_enc = CanonicalEncoder::new(&dist_lens, 15, "deflate dist")?;
                // Resolve the block's mismatch token indices from the
                // gap stream: gap_0 matched tokens before mismatch 0.
                let mut mismatches: Vec<usize> = Vec::new();
                let mut cursor = 0usize;
                for _ in 0..blk.n_mismatches {
                    let gap = gaps.read_varint_usize("deflate gap")?;
                    let pos = cursor
                        .checked_add(gap)
                        .ok_or_else(|| corrupt("deflate: gap overflow"))?;
                    if pos >= blk.n_tokens {
                        return Err(corrupt("deflate: mismatch past block end"));
                    }
                    mismatches.push(pos);
                    cursor = pos + 1;
                }
                let mut mi = 0usize;
                for token_index in 0..blk.n_tokens {
                    let predicted = pred
                        .next_token()
                        .ok_or_else(|| corrupt("deflate: predictor ran past payload"))?;
                    debug_assert_eq!(pred.emitted_start(), p);
                    let is_mismatch = mi < mismatches.len() && mismatches[mi] == token_index;
                    let actual = if is_mismatch {
                        mi += 1;
                        let kind = *kinds_slice
                            .get(kind_at)
                            .ok_or_else(|| corrupt("deflate: mismatch kinds exhausted"))?;
                        kind_at += 1;
                        match kind {
                            0 => Token::Literal,
                            1 => {
                                let code = *lens_slice
                                    .get(lens_at)
                                    .ok_or_else(|| corrupt("deflate: length codes exhausted"))?;
                                lens_at += 1;
                                let (_, _, _, length) = decode_len_code(code)?;
                                let d = dists.read_varint("deflate distance")?;
                                let d32 = u32::try_from(d)
                                    .map_err(|_| corrupt("deflate: distance out of range"))?;
                                if d32 == 0 || d32 > 32768 {
                                    return Err(corrupt("deflate: distance out of range"));
                                }
                                Token::Match {
                                    length: length as u16,
                                    distance: d32 as u16,
                                }
                            }
                            _ => return Err(corrupt("deflate: invalid mismatch kind")),
                        }
                    } else {
                        predicted
                    };
                    match actual {
                        Token::Literal => {
                            let &sym = payload
                                .get(p)
                                .ok_or_else(|| corrupt("deflate: literal past payload"))?;
                            lit_enc.write_lsb(&mut bw, usize::from(sym), "deflate literal")?;
                            p += 1;
                        }
                        Token::Match { length, distance } => {
                            let code = u8::try_from(length - 3)
                                .map_err(|_| corrupt("deflate: match length out of range"))?;
                            let (lsym_idx, len_extra, len_extra_bits, length_us) =
                                decode_len_code(code)?;
                            let (dsym, dist_extra, dist_extra_bits) =
                                distance_to_symbol(u32::from(distance))?;
                            lit_enc.write_lsb(&mut bw, 257 + lsym_idx, "deflate len")?;
                            bw.write_bits(len_extra, len_extra_bits);
                            dist_enc.write_lsb(&mut bw, dsym, "deflate dist")?;
                            bw.write_bits(dist_extra, dist_extra_bits);
                            if p + length_us > payload.len() {
                                return Err(corrupt("deflate: match past payload"));
                            }
                            p += length_us;
                        }
                    }
                    if is_mismatch {
                        pred.resync(p);
                    }
                }
                lit_enc.write_lsb(&mut bw, 256, "deflate eob")?;
            }
            _ => return Err(corrupt("deflate: reserved BTYPE 3")),
        }
    }
    if kind_at != kinds_slice.len()
        || lens_at != lens_slice.len()
        || gaps.remaining() != 0
        || dists.remaining() != 0
    {
        return Err(corrupt("deflate: deviation regions not fully consumed"));
    }
    if p != payload.len() {
        return Err(corrupt("deflate: payload not fully consumed"));
    }
    let out = bw.finish_with_tail_pad(tail_pad)?;
    if out.len() != stream_len {
        return Err(corrupt(format!(
            "deflate: reconstructed {} bytes, expected {stream_len}",
            out.len()
        )));
    }
    Ok(out)
}
