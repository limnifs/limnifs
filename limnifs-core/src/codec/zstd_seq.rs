//! Fast in-tree ZSTD sequences-section decoder (fused decode + execute).
//!
//! `omnizip-zstd`'s [`omnizip::zstd::sequences::decode_sequences_section`]
//! favours clarity over per-sequence cost: three enum-matched table
//! lookups with clamped indexing, non-inlined `BitStream::reload` /
//! `load_container` calls, and a materialized `Vec<Sequence>` that the
//! executor then walks a second time. On small-sequence payloads the
//! per-sequence overhead dominates the frame decode — the csv-xform
//! columnar stream averages ~18 output bytes per sequence and the taxi
//! corpus carries ~33M sequences — so the reference path's per-sequence
//! bookkeeping is a large share of extract CPU.
//!
//! This module implements the same RFC 8878 §3.1.1.3.2 sequence decode
//! as a single fused decode-and-execute loop over flat
//! [`PredefEntry`] tables and an inlined reverse bit reader. Every bit
//! read happens in the same order and count as the reference (and the C
//! implementation): symbol lookups consume no bits; extra bits are read
//! in OF → ML → LL order with the reference's conditional container
//! reload between ML and LL when the sequence's extra bits can exceed
//! the 64-bit window; state updates run LL → ML → OF and are skipped
//! for the last sequence.
//!
//! Per-block tables are exact-size (no padding, no per-table heap fill
//! beyond the entries themselves; RLE tables are a single inline
//! entry) and post-sequence copies use inline fixed-size copies for
//! short literals and matches instead of a `memmove` call per sequence.
//!
//! Output is byte-identical to the reference path (`zstd_fast`'s
//! differential tests pin it against `omnizip::zstd::decompress`).

use omnizip::zstd::constants::{
    DEFAULT_REPEAT_OFFSETS, MODE_FSE, MODE_PREDEFINED, MODE_REPEAT, MODE_RLE,
};
use omnizip::zstd::predef_tables::{
    PredefEntry, LL_ACCURACY_LOG, LL_PREDEF, ML_ACCURACY_LOG, ML_PREDEF, OF_ACCURACY_LOG, OF_PREDEF,
};
use omnizip::zstd::ZstdError;

/// RFC 8878 literal-length code → base value.
const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
/// RFC 8878 literal-length code → extra bits.
const LL_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];
/// RFC 8878 match-length code → base value.
const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
/// RFC 8878 match-length code → extra bits.
const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];
/// RFC 8878 offset code → base value.
const OF_BASE: [u32; 32] = [
    0, 1, 1, 5, 13, 29, 61, 125, 253, 509, 1021, 2045, 4093, 8189, 16381, 32765, 65533, 131069,
    262141, 524285, 1048573, 2097149, 4194301, 8388605, 16777213, 33554429, 67108861, 134217725,
    268435453, 536870909, 1073741821, 2147483645,
];
/// RFC 8878 offset code → extra bits.
const OF_BITS: [u8; 32] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
    26, 27, 28, 29, 30, 31,
];

/// Zero-padded 256-entry copies of the base/bits tables so FSE table
/// construction maps any u8 symbol with one constant-bounded load (no
/// per-cell range branch); out-of-range symbols map to base 0 / 0 extra
/// bits, matching the reference clamp.
const fn pad_base(src: &[u32]) -> [u32; 256] {
    let mut out = [0u32; 256];
    let mut i = 0;
    while i < src.len() {
        out[i] = src[i];
        i += 1;
    }
    out
}
const fn pad_bits(src: &[u8]) -> [u8; 256] {
    let mut out = [0u8; 256];
    let mut i = 0;
    while i < src.len() {
        out[i] = src[i];
        i += 1;
    }
    out
}
const LL_BASE_PAD: [u32; 256] = pad_base(&LL_BASE);
const LL_BITS_PAD: [u8; 256] = pad_bits(&LL_BITS);
const ML_BASE_PAD: [u32; 256] = pad_base(&ML_BASE);
const ML_BITS_PAD: [u8; 256] = pad_bits(&ML_BITS);
const OF_BASE_PAD: [u32; 256] = pad_base(&OF_BASE);
const OF_BITS_PAD: [u8; 256] = pad_bits(&OF_BITS);

fn padded_tables(kind: PredefKind) -> (&'static [u32; 256], &'static [u8; 256]) {
    match kind {
        PredefKind::Ll => (&LL_BASE_PAD, &LL_BITS_PAD),
        PredefKind::Of => (&OF_BASE_PAD, &OF_BITS_PAD),
        PredefKind::Ml => (&ML_BASE_PAD, &ML_BITS_PAD),
    }
}

fn corrupt(reason: String) -> ZstdError {
    ZstdError::Corrupt { reason }
}

#[cold]
#[inline(never)]
fn corrupt_ml(ml: u32) -> ZstdError {
    corrupt(format!("zstd: match length {ml} below minimum 3"))
}

#[cold]
#[inline(never)]
fn corrupt_budget(max_new_bytes: usize) -> ZstdError {
    corrupt(format!(
        "zstd: block output exceeds Block_Maximum_Size ({max_new_bytes})"
    ))
}

#[cold]
#[inline(never)]
fn corrupt_offset(offset: u32) -> ZstdError {
    corrupt(format!("zstd: invalid match distance {offset}"))
}

#[cold]
#[inline(never)]
fn corrupt_distance(offset: u32, out_len: usize) -> ZstdError {
    corrupt(format!(
        "zstd: match distance {offset} exceeds output length {out_len}"
    ))
}

/// Maximum FSE decode table size for ZSTD sequence and Huffman-weight
/// tables (accuracy log 9 → 512 entries).
const MAX_TABLE_SIZE: usize = 512;

/// One FSE decode-table entry (symbol, bits to read for the next state,
/// state baseline).
#[derive(Clone, Copy)]
pub(crate) struct FseDecodedEntry {
    pub(crate) symbol: u8,
    pub(crate) num_bits: u8,
    pub(crate) baseline: u32,
}

/// Parse an FSE table header from `src` (RFC 8878 §3.1.1.3.2.1
/// normalized-counts format) and build its decode table inline:
/// `map(symbol, baseline, num_bits)` turns each table cell into the
/// caller's entry type in table order.
///
/// Same algorithm and error contract as `omnizip::zstd::fse::read_fse_table`
/// + `Table::build`, but with stack scratch arrays and a single output
/// buffer instead of intermediate `counts` / `table_symbol` /
/// `states` vectors, so the per-block fixed cost on small frames drops
/// sharply. `out`'s allocation is reused (cleared, then refilled) so a
/// frame's per-block sequence tables do not allocate once the buffer
/// has reached the table size.
#[allow(clippy::items_after_statements)]
fn read_fse_table_mapped_into<T, F>(
    out: &mut Vec<T>,
    src: &[u8],
    map: F,
) -> Result<(usize, u8), ZstdError>
where
    F: Fn(u8, u32, u8) -> T,
{
    if src.len() < 4 {
        return Err(corrupt("FSE bitstream needs at least 4 bytes".into()));
    }
    // Inline bit reader for the normalized-counts header, mirroring the
    // reference `FSE_readNCount_body` refill semantics.
    struct HeaderReader<'a> {
        src: &'a [u8],
        byte_pos: usize,
        bit_window: u32,
        bit_count: u32,
    }
    impl HeaderReader<'_> {
        fn refill(&mut self, extra_bits: u32) -> Result<(), ZstdError> {
            self.bit_count += extra_bits;
            let advance = (self.bit_count >> 3) as usize;
            if self.byte_pos + advance + 4 > self.src.len() {
                // Trailing run: clamp to the last 4 bytes (C reference).
                if self.src.len() < 4 {
                    return Err(corrupt("FSE bitstream truncated mid-refill".into()));
                }
                let new_pos = self.src.len() - 4;
                let consumed = (new_pos as i64 - self.byte_pos as i64) * 8;
                self.bit_count = (self.bit_count as i64 - consumed) as u32 & 31;
                self.byte_pos = new_pos;
            } else {
                self.byte_pos += advance;
                self.bit_count &= 7;
            }
            let b = &self.src[self.byte_pos..self.byte_pos + 4];
            self.bit_window = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) >> self.bit_count;
            Ok(())
        }

        #[inline]
        fn skip_bits(&mut self, n: u32) -> Result<(), ZstdError> {
            if n == 0 {
                Ok(())
            } else {
                self.refill(n)
            }
        }

        #[inline]
        const fn peek(&self) -> u32 {
            self.bit_window
        }

        fn bytes_consumed(&self) -> usize {
            self.byte_pos + ((self.bit_count + 7) >> 3) as usize
        }
    }

    let mut br = HeaderReader {
        src,
        byte_pos: 0,
        bit_window: u32::from_le_bytes([src[0], src[1], src[2], src[3]]),
        bit_count: 0,
    };

    // tableLog: 4-bit field, biased by FSE_MIN_ACCURACY_LOG (5).
    let table_log_raw = (br.peek() & 0xF) as u8;
    let table_log = table_log_raw
        .checked_add(5)
        .ok_or_else(|| corrupt("FSE tableLog overflow".into()))?;
    if table_log > 9 {
        return Err(corrupt(format!("FSE tableLog {table_log} exceeds max 9")));
    }
    br.skip_bits(4)?;

    let mut remaining: i32 = (1 << table_log) + 1;
    let mut threshold: i32 = 1 << table_log;
    let mut nb_bits: u32 = u32::from(table_log) + 1;

    let mut counts = [0i16; 256];
    let mut charnum: usize = 0;
    let mut previous0 = false;

    loop {
        if previous0 {
            // Count 2-bit repeat codes (0b11 = "skip 3 more zeros").
            // Every iteration consumes 24 bits and advances `charnum`
            // by 36 symbols; a malformed stream whose window stays
            // all-ones/all-zeros after the refill clamp must fail once
            // the alphabet is exhausted rather than loop forever
            // (same guard as omnizip-rs#998 / PR #1013).
            let inverted = !br.peek() | 0x8000_0000;
            let mut repeats = inverted.trailing_zeros() >> 1;
            while repeats >= 12 {
                charnum = charnum.saturating_add(3 * 12).min(256);
                if charnum > 255 {
                    return Err(corrupt(
                        "FSE table: zero run exceeds the 256-symbol alphabet".to_string(),
                    ));
                }
                br.skip_bits(2 * 12)?;
                repeats = (!br.peek() | 0x8000_0000).trailing_zeros() >> 1;
            }
            charnum = charnum.saturating_add(3 * repeats as usize).min(256);
            br.skip_bits(2 * repeats)?;

            // Final repeat which isn't 0b11.
            let tail = br.peek() & 3;
            charnum = charnum.saturating_add(tail as usize).min(256);
            br.skip_bits(2)?;

            if charnum > 255 {
                return Err(corrupt(format!(
                    "FSE table: charnum {charnum} exceeds alphabet"
                )));
            }
            previous0 = false;
            continue;
        }

        let max = (2 * threshold - 1) - remaining;
        let masked = br.peek() as i32 & (threshold - 1);
        let count: i32;
        if masked < max {
            count = masked;
            br.skip_bits(nb_bits - 1)?;
        } else {
            let raw = br.peek() as i32 & (2 * threshold - 1);
            let mut c = raw;
            if c >= threshold {
                c -= max;
            }
            count = c;
            br.skip_bits(nb_bits)?;
        }

        let actual_count = count - 1;
        if actual_count >= 0 {
            remaining -= actual_count;
        } else {
            remaining += actual_count; // actual_count == -1
        }
        if charnum < counts.len() {
            counts[charnum] = actual_count as i16;
        }
        charnum += 1;
        previous0 = actual_count == 0;

        if remaining < threshold {
            if remaining <= 1 {
                break;
            }
            let high = (remaining as u32).ilog2();
            nb_bits = high + 1;
            threshold = 1 << high;
        }
        if charnum > 255 {
            break;
        }
    }

    if remaining != 1 {
        return Err(corrupt(format!(
            "FSE table: remaining={remaining} (expected 1)"
        )));
    }
    if charnum == 0 {
        return Err(corrupt("FSE table: empty alphabet".into()));
    }
    let distribution = &counts[..charnum.min(counts.len())];

    // Build the decode table (same spread/state algorithm as the
    // reference `FSE_buildDTable_internal` / `Table::build`).
    let table_size = 1usize << table_log;
    let step = (table_size >> 1) + (table_size >> 3) + 3;
    let mask = table_size - 1;

    let mut table_symbol = [0xFFFFu16; MAX_TABLE_SIZE];
    let mut high_threshold = table_size - 1;
    for (symbol, &freq) in distribution.iter().enumerate() {
        if freq == -1 {
            table_symbol[high_threshold] = symbol as u16;
            if high_threshold == 0 {
                return Err(corrupt("FSE high_threshold underflow".into()));
            }
            high_threshold -= 1;
        }
    }
    let mut position = 0usize;
    for (symbol, &freq) in distribution.iter().enumerate() {
        if freq <= 0 {
            continue;
        }
        for _ in 0..freq {
            table_symbol[position] = symbol as u16;
            position = (position + step) & mask;
            while position > high_threshold {
                position = (position + step) & mask;
            }
        }
    }

    let mut symbol_next = [0u32; 256];
    for (symbol, &freq) in distribution.iter().enumerate() {
        if freq == 0 {
            continue;
        }
        symbol_next[symbol] = if freq == -1 || freq == 1 {
            1
        } else {
            freq as u32
        };
    }

    out.clear();
    out.reserve(table_size);
    for &symbol_u16 in &table_symbol[..table_size] {
        let symbol = u8::try_from(symbol_u16).unwrap_or(0);
        let next_state = symbol_next[usize::from(symbol)];
        symbol_next[usize::from(symbol)] += 1;
        let highbit = if next_state == 0 {
            0
        } else {
            next_state.ilog2()
        };
        let nb = u32::from(table_log) - highbit;
        let baseline = (next_state << nb).wrapping_sub(table_size as u32);
        out.push(map(symbol, baseline, nb as u8));
    }
    let consumed = br.bytes_consumed().min(src.len());
    Ok((consumed, table_log))
}

/// Build the Huffman-weights FSE decode table from its header at the
/// head of `src` (used by [`super::zstd_lit`]). Fills `out` (reusing
/// its allocation) and returns the header bytes consumed and the
/// table's accuracy log.
pub(crate) fn read_fse_weight_table(
    src: &[u8],
    out: &mut Vec<FseDecodedEntry>,
) -> Result<(usize, u8), ZstdError> {
    read_fse_table_mapped_into(out, src, |symbol, baseline, num_bits| FseDecodedEntry {
        symbol,
        num_bits,
        baseline,
    })
}

/// One sequence table: predefined (static `'static` slice),
/// a single-entry RLE (inline, no allocation), or a dynamically-built
/// FSE table (exact-size entries).
struct SeqTable {
    entries: SeqEntries,
    log: u8,
}

enum SeqEntries {
    Static(&'static [PredefEntry]),
    Rle(PredefEntry),
    Owned(Vec<PredefEntry>),
}

impl SeqTable {
    /// Table entries and the largest valid index (the reference clamps
    /// out-of-range states to the last entry).
    #[inline]
    fn view(&self) -> (&[PredefEntry], u32) {
        match &self.entries {
            SeqEntries::Static(entries) => (entries, (entries.len() - 1) as u32),
            SeqEntries::Owned(entries) => (entries, (entries.len().saturating_sub(1)) as u32),
            SeqEntries::Rle(entry) => (std::slice::from_ref(entry), 0),
        }
    }
}

fn predef_slice(kind: PredefKind) -> &'static [PredefEntry] {
    match kind {
        PredefKind::Ll => &LL_PREDEF,
        PredefKind::Of => &OF_PREDEF,
        PredefKind::Ml => &ML_PREDEF,
    }
}

/// Per-frame sequence-table state for `Repeat_Mode` (RFC 8878
/// §3.1.1.3.2): the last table each symbol type used in a compressed
/// block with sequences. Reset at frame start.
#[derive(Default)]
pub(crate) struct FastSeqState {
    ll: Option<SeqTable>,
    of: Option<SeqTable>,
    ml: Option<SeqTable>,
}

/// Which of the three predefined distributions a table uses.
#[derive(Clone, Copy)]
pub(crate) enum PredefKind {
    Ll,
    Of,
    Ml,
}

/// Build the table for `mode` into `slot`, keeping it for a later
/// `MODE_REPEAT`. Mirrors the reference `get_table` exactly, including
/// the RLE symbol range checks and the FSE-table symbol → code-table
/// mapping (out-of-range symbols clamp to base 0 / 0 extra bits).
fn get_table(
    mode: u8,
    predef: PredefKind,
    accuracy_log: u8,
    cursor: &mut &[u8],
    base_table: &[u32],
    bits_table: &[u8],
    slot: &mut Option<SeqTable>,
) -> Result<(), ZstdError> {
    match mode {
        MODE_PREDEFINED => {
            *slot = Some(SeqTable {
                entries: SeqEntries::Static(predef_slice(predef)),
                log: accuracy_log,
            });
        }
        MODE_RLE => {
            if cursor.is_empty() {
                return Err(corrupt("RLE mode: missing symbol byte".into()));
            }
            let symbol = cursor[0];
            *cursor = &cursor[1..];
            let symbol_us = usize::from(symbol);
            if symbol_us >= base_table.len() || symbol_us >= bits_table.len() {
                return Err(corrupt(format!("RLE mode: symbol {symbol} out of range")));
            }
            let entry = PredefEntry {
                next_state: 0,
                nb_add_bits: bits_table[symbol_us],
                nb_bits: 0,
                base_val: base_table[symbol_us],
            };
            *slot = Some(SeqTable {
                entries: SeqEntries::Rle(entry),
                log: 0,
            });
        }
        MODE_FSE => {
            let (base_pad, bits_pad) = padded_tables(predef);
            // Reuse the previous owned table's buffer when there is
            // one: the slot is about to be replaced anyway, and a
            // frame's blocks tend to use tables of the same accuracy
            // log, so this turns the per-block table build into a
            // clear + refill with no allocator traffic.
            let mut entries = match slot.take() {
                Some(SeqTable {
                    entries: SeqEntries::Owned(entries),
                    ..
                }) => entries,
                _ => Vec::new(),
            };
            let (consumed, log) =
                read_fse_table_mapped_into(&mut entries, cursor, |sym, baseline, nb| {
                    let sym_us = usize::from(sym);
                    PredefEntry {
                        next_state: baseline as u16,
                        nb_add_bits: bits_pad[sym_us],
                        nb_bits: nb,
                        base_val: base_pad[sym_us],
                    }
                })?;
            *cursor = &cursor[consumed..];
            *slot = Some(SeqTable {
                entries: SeqEntries::Owned(entries),
                log,
            });
        }
        MODE_REPEAT => {
            if slot.is_none() {
                return Err(corrupt(
                    "repeat mode without a previous sequence table".into(),
                ));
            }
        }
        _ => return Err(corrupt(format!("invalid sequence table mode: {mode}"))),
    };
    Ok(())
}

/// Decode a 2-state interleaved FSE stream (Huffman-weights encoding,
/// RFC 8878 §4.1.1) with the reference termination semantics: decode
/// pairs of states until the reverse bit reader reports overflow, then
/// emit one final symbol from the other state. `out` bounds the
/// output on corrupt input; returns the number of weights written.
pub(crate) fn decode_fse_weights_into(
    table: &[FseDecodedEntry],
    accuracy_log: u8,
    bitstream: &[u8],
    out: &mut [u8],
) -> Result<usize, ZstdError> {
    let mut br = RevBitStream::new(bitstream);
    let log = u32::from(accuracy_log);
    let mut s1 = br.read_bits(log);
    br.reload();
    let mut s2 = br.read_bits(log);
    br.reload();
    let max_output = out.len();
    let mut len = 0usize;
    let last = table.len().saturating_sub(1) as u32;
    let entry = |s: u32| -> Result<FseDecodedEntry, ZstdError> {
        table
            .get((s.min(last)) as usize)
            .copied()
            .ok_or_else(|| corrupt("FSE weight table is empty".into()))
    };
    loop {
        if len >= max_output {
            return Err(corrupt(format!(
                "FSE decode exceeded max_output {max_output}"
            )));
        }
        let e1 = entry(s1)?;
        let extra1 = br.read_bits(u32::from(e1.num_bits));
        out[len] = e1.symbol;
        len += 1;
        s1 = e1.baseline + extra1;

        if br.reload_overflow() {
            if len >= max_output {
                return Err(corrupt(format!(
                    "FSE decode exceeded max_output {max_output}"
                )));
            }
            let e2 = entry(s2)?;
            out[len] = e2.symbol;
            len += 1;
            break;
        }

        if len >= max_output {
            return Err(corrupt(format!(
                "FSE decode exceeded max_output {max_output}"
            )));
        }
        let e2 = entry(s2)?;
        let extra2 = br.read_bits(u32::from(e2.num_bits));
        out[len] = e2.symbol;
        len += 1;
        s2 = e2.baseline + extra2;

        if br.reload_overflow() {
            if len >= max_output {
                return Err(corrupt(format!(
                    "FSE decode exceeded max_output {max_output}"
                )));
            }
            let e1b = entry(s1)?;
            out[len] = e1b.symbol;
            len += 1;
            break;
        }
    }
    Ok(len)
}

/// Decode the sequence count (1–3 bytes per RFC §3.1.1.3.2.1).
fn read_sequence_count(input: &[u8]) -> Result<(u32, &[u8]), ZstdError> {
    if input.is_empty() {
        return Err(corrupt("empty sequences section".into()));
    }
    let b0 = u32::from(input[0]);
    if b0 < 0x80 {
        return Ok((b0, &input[1..]));
    }
    if b0 == 0xFF {
        if input.len() < 3 {
            return Err(corrupt("truncated 3-byte sequence count".into()));
        }
        let n = u32::from(u16::from_le_bytes([input[1], input[2]])) + 0x7F00;
        return Ok((n, &input[3..]));
    }
    if input.len() < 2 {
        return Err(corrupt("truncated 2-byte sequence count".into()));
    }
    let b1 = u32::from(input[1]);
    Ok((((b0 - 0x80) << 8) + b1, &input[2..]))
}

/// Reverse-direction FSE bit reader with the same container/reload
/// semantics as the reference `BitStream` (`BIT_DStream` in the C
/// implementation), with the hot operations inlined into the sequence
/// loop.
pub(crate) struct RevBitStream<'a> {
    data: &'a [u8],
    /// Index of the byte holding bits 0–7 of `container` (the low end).
    ptr: usize,
    container: u64,
    bits_consumed: u32,
}

impl<'a> RevBitStream<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        let n = data.len();
        let last = u32::from(*data.last().unwrap_or(&0));
        // End mark: trailing zero bits in the last byte.
        let end_mark = if last > 0 { 8 - last.ilog2() } else { 0 };
        let (ptr, container, bits_consumed) = if n >= 8 {
            let p = n - 8;
            (
                p,
                u64::from_le_bytes(data[p..p + 8].try_into().expect("8-byte window")),
                end_mark,
            )
        } else {
            let mut c: u64 = 0;
            for (i, &b) in data.iter().enumerate() {
                c |= u64::from(b) << (i * 8);
            }
            (0, c, end_mark + (8u32.saturating_sub(n as u32)) * 8)
        };
        Self {
            data,
            ptr,
            container,
            bits_consumed,
        }
    }

    /// Read `count` bits (`count <= 63`; callers pass 0 for "no bits").
    /// Branchless for `count == 0` (the common case for LL/ML extra
    /// bits): the zero count masks the result to 0 and consumes nothing.
    #[inline(always)]
    fn read_bits(&mut self, count: u32) -> u32 {
        let shift_left = self.bits_consumed & 63;
        let value = (self.container << shift_left) >> ((64 - count) & 63);
        self.bits_consumed += count;
        (value as u32) & 0u32.wrapping_sub(u32::from(count != 0))
    }

    /// Peek the top `bits` bits of the unread stream without consuming
    /// them (`bits` in 1..=63).
    #[inline(always)]
    pub(crate) fn peek_top(&self, bits: u32) -> u32 {
        let shift_left = self.bits_consumed & 63;
        ((self.container << shift_left) >> (64 - bits)) as u32
    }

    /// Consume `count` bits without reading them.
    #[inline(always)]
    pub(crate) fn skip_bits(&mut self, count: u32) {
        self.bits_consumed += count;
    }

    /// Container shifted so its next unread bit sits at the top: the
    /// Huffman fast loop peeks `container_shifted() >> (64 - table_log)`
    /// and shifts the value left as it consumes codes, saving the
    /// per-symbol shift recomputation. Callers guarantee
    /// `bits_consumed + consumed_bits < 64` while using the shifted
    /// value (the four-symbol loop reloads after at most 44 bits from a
    /// sub-8-bit remainder), so no wrap-around is possible.
    #[inline(always)]
    pub(crate) fn container_shifted(&self) -> u64 {
        self.container << (self.bits_consumed & 63)
    }

    /// Account for bits consumed via [`Self::container_shifted`] without
    /// re-reading the container.
    #[inline(always)]
    pub(crate) fn add_bits_consumed(&mut self, count: u32) {
        self.bits_consumed += count;
    }

    /// Reload the container after enough bits have been consumed —
    /// the four-branch `BIT_reloadDStream` logic.
    #[inline(always)]
    pub(crate) fn reload(&mut self) {
        if self.bits_consumed < 8 {
            return;
        }
        // limitPtr = start + sizeof(container) = 8.
        if self.ptr >= 8 {
            let bytes_consumed = (self.bits_consumed >> 3) as usize;
            self.ptr = self.ptr.saturating_sub(bytes_consumed);
            self.bits_consumed &= 7;
            self.load_container();
            return;
        }
        if self.ptr == 0 {
            return;
        }
        let nb_bytes = (self.bits_consumed >> 3) as usize;
        let actual = nb_bytes.min(self.ptr);
        self.ptr -= actual;
        self.bits_consumed -= (actual as u32) * 8;
        self.load_container();
    }

    #[inline(always)]
    fn load_container(&mut self) {
        let p = self.ptr;
        if p + 8 <= self.data.len() {
            self.container = u64::from_le_bytes(self.data[p..p + 8].try_into().expect("8 bytes"));
        } else {
            let mut c: u64 = 0;
            for (i, &b) in self.data[p..].iter().enumerate() {
                c |= u64::from(b) << (i * 8);
            }
            self.container = c;
        }
    }

    /// Full reload mirroring `BitStream::reload_status` for the
    /// `Overflow` / non-`Overflow` split used by the interleaved FSE
    /// stream decoder (Huffman weights): overflow happens only when
    /// more than 64 bits were consumed from the current container.
    #[inline]
    pub(crate) fn reload_overflow(&mut self) -> bool {
        if self.bits_consumed > 64 {
            return true;
        }
        if self.ptr >= 8 {
            let bytes_consumed = (self.bits_consumed >> 3) as usize;
            self.ptr = self.ptr.saturating_sub(bytes_consumed);
            self.bits_consumed &= 7;
            self.load_container();
            return false;
        }
        if self.ptr == 0 {
            return false;
        }
        let nb_bytes = (self.bits_consumed >> 3) as usize;
        let actual = nb_bytes.min(self.ptr);
        self.ptr -= actual;
        self.bits_consumed -= (actual as u32) * 8;
        self.load_container();
        false
    }

    /// Full reload returning whether the reference `BIT_reloadDStream`
    /// status is `Unfinished` (i.e. at least 57 fresh bits remain in
    /// the container). Mirrors `omnizip::zstd::BitStream::reload_status`
    /// for the `Unfinished` / non-`Unfinished` split used by the
    /// literals decoder.
    #[inline]
    pub(crate) fn reload_unfinished(&mut self) -> bool {
        if self.bits_consumed > 64 {
            return false;
        }
        if self.ptr >= 8 {
            let bytes_consumed = (self.bits_consumed >> 3) as usize;
            self.ptr = self.ptr.saturating_sub(bytes_consumed);
            self.bits_consumed &= 7;
            self.load_container();
            return true;
        }
        if self.ptr == 0 {
            return false;
        }
        let nb_bytes = (self.bits_consumed >> 3) as usize;
        let actual = nb_bytes.min(self.ptr);
        self.ptr -= actual;
        self.bits_consumed -= (actual as u32) * 8;
        self.load_container();
        actual == nb_bytes
    }
}

/// Resolve a match offset using the reference `ofBits`/`ll0` logic
/// (repeat-offset rotation included), updating `prev` in place.
#[inline]
fn resolve_offset(
    prev: &mut [u32; 3],
    of_base: u32,
    of_bits: u8,
    ll_base_is_zero: bool,
    bs: &mut RevBitStream<'_>,
) -> u32 {
    let ll0 = u32::from(ll_base_is_zero);
    if of_bits > 1 {
        // offset = ofBase + read(ofBits); rotate normally.
        let offset = of_base + bs.read_bits(u32::from(of_bits));
        prev[2] = prev[1];
        prev[1] = prev[0];
        prev[0] = offset;
        offset
    } else if of_bits == 0 {
        // offset = prevOffset[ll0]; conditional slot-1 shuffle.
        let offset = prev[ll0 as usize];
        if ll0 == 1 {
            prev[1] = prev[0];
            prev[0] = offset;
        }
        offset
    } else {
        // ofBits == 1: offset = ofBase + ll0 + read(1).
        let mut offset = of_base + ll0 + bs.read_bits(1);
        let mut temp = if offset == 1 {
            prev[1]
        } else if offset == 3 {
            prev[0].saturating_sub(1)
        } else if offset >= 2 {
            prev[2]
        } else {
            prev[0]
        };
        if temp == 0 {
            temp = u32::MAX;
        }
        if offset != 1 {
            prev[2] = prev[1];
        }
        prev[1] = prev[0];
        prev[0] = temp;
        offset = temp;
        offset
    }
}

/// Append `length` bytes copied from `distance` back in `output`.
/// Short non-overlapping matches (the overwhelming majority — 70% of
/// the taxi corpus's matches are ≤ 16 bytes and 95% ≤ 32) use the
/// inline fixed-size copy so the fused sequence loop stays small;
/// long and overlapping runs go through an out-of-line helper so
/// their branches and `memmove` paths do not bloat the hot loop's
/// register allocation.
#[inline(always)]
fn copy_match(output: &mut Vec<u8>, distance: usize, length: usize) {
    if length == 0 {
        return;
    }
    let start = output.len() - distance;
    if distance >= length && length <= 32 {
        super::fast_copy::copy_within_short(output, start, length);
        return;
    }
    copy_match_slow(output, start, distance, length);
}

#[inline(never)]
fn copy_match_slow(output: &mut Vec<u8>, start: usize, distance: usize, length: usize) {
    if distance >= length {
        output.extend_from_within(start..start + length);
        return;
    }
    // Overlapping run: repeat the period by doubling, using the inline
    // fixed-size copy for the small leading doubling steps and
    // `extend_from_within` for the large tail.
    if distance <= 32 {
        super::fast_copy::copy_within_short(output, start, distance);
    } else {
        output.extend_from_within(start..start + distance);
    }
    let mut written = distance;
    while written < length {
        let n = written.min(length - written);
        let src = output.len() - written;
        if n <= 32 {
            super::fast_copy::copy_within_short(output, src, n);
        } else {
            output.extend_from_within(src..src + n);
        }
        written += n;
    }
}

/// Decode a sequences section and immediately execute it against
/// `literals`, appending the block's output to `output`.
///
/// `state` carries the repeat-mode FSE tables across blocks in the
/// same frame; `repeat_offsets` carries the three repeat-offset slots
/// (initialised to `[1, 4, 8]` at frame start). `max_new_bytes` bounds
/// the bytes this block may append (`Block_Maximum_Size`). Match
/// distances may only reach back to `min_valid` within `output` (the
/// start of the current frame, or 0 when a dictionary prefix sits at
/// the front of `output`).
///
/// # Errors
///
/// Returns [`ZstdError::Corrupt`] on any structural problem, matching
/// the reference decoder's contract.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_and_execute(
    input: &[u8],
    literals: &[u8],
    output: &mut Vec<u8>,
    max_new_bytes: usize,
    min_valid: usize,
    state: &mut FastSeqState,
    repeat_offsets: &mut [u32; 3],
) -> Result<(), ZstdError> {
    let (num_sequences, after_count) = read_sequence_count(input)?;

    if num_sequences == 0 {
        if literals.len() > max_new_bytes {
            return Err(corrupt(format!(
                "zstd: block output exceeds Block_Maximum_Size ({max_new_bytes})"
            )));
        }
        output.extend_from_slice(literals);
        return Ok(());
    }

    if after_count.is_empty() {
        return Err(corrupt(
            "truncated sequences section: missing modes byte".into(),
        ));
    }
    let modes = after_count[0];
    let ll_mode = (modes >> 6) & 0x03;
    let of_mode = (modes >> 4) & 0x03;
    let ml_mode = (modes >> 2) & 0x03;
    let mut cursor = &after_count[1..];

    get_table(
        ll_mode,
        PredefKind::Ll,
        LL_ACCURACY_LOG,
        &mut cursor,
        &LL_BASE,
        &LL_BITS,
        &mut state.ll,
    )?;
    get_table(
        of_mode,
        PredefKind::Of,
        OF_ACCURACY_LOG,
        &mut cursor,
        &OF_BASE,
        &OF_BITS,
        &mut state.of,
    )?;
    get_table(
        ml_mode,
        PredefKind::Ml,
        ML_ACCURACY_LOG,
        &mut cursor,
        &ML_BASE,
        &ML_BITS,
        &mut state.ml,
    )?;

    let mut bs = RevBitStream::new(cursor);
    let ll_tbl = state.ll.as_ref().expect("ll table set by get_table");
    let of_tbl = state.of.as_ref().expect("of table set by get_table");
    let ml_tbl = state.ml.as_ref().expect("ml table set by get_table");
    let (ll_entries, ll_max) = ll_tbl.view();
    let (of_entries, of_max) = of_tbl.view();
    let (ml_entries, ml_max) = ml_tbl.view();

    // Init FSE states in the reference order LL, OF, ML.
    let mut ll_state = bs.read_bits(u32::from(ll_tbl.log));
    bs.reload();
    let mut of_state = bs.read_bits(u32::from(of_tbl.log));
    bs.reload();
    let mut ml_state = bs.read_bits(u32::from(ml_tbl.log));
    bs.reload();

    let mut lit_pos = 0usize;
    let mut remaining = max_new_bytes;
    // Keep the three repeat offsets in a local array across the loop;
    // the caller's slice stays untouched until the block succeeds.
    let mut prev = *repeat_offsets;
    for seq_idx in 0..num_sequences {
        let is_last = seq_idx == num_sequences - 1;

        // (a) Symbol lookups — no bits consumed. Out-of-range states
        // clamp to the last entry, matching the reference's
        // `state.min(table_len - 1)`.
        let ll_e = ll_entries[ll_state.min(ll_max) as usize];
        let of_e = of_entries[of_state.min(of_max) as usize];
        let ml_e = ml_entries[ml_state.min(ml_max) as usize];

        // (b) Offset resolution (may read 0, 1 or nb_add_bits bits).
        let ll0 = ll_e.base_val == 0;
        let offset = resolve_offset(&mut prev, of_e.base_val, of_e.nb_add_bits, ll0, &mut bs);

        // (c) ML extra bits, then (conditional reload), then LL extra.
        let match_length = ml_e.base_val + bs.read_bits(u32::from(ml_e.nb_add_bits));
        let total_bits =
            u32::from(ll_e.nb_add_bits) + u32::from(ml_e.nb_add_bits) + u32::from(of_e.nb_add_bits);
        if total_bits >= 31 {
            bs.reload();
        }
        let literal_length = ll_e.base_val + bs.read_bits(u32::from(ll_e.nb_add_bits));

        // (d) State updates — order LL, ML, OF; skipped for the last
        // sequence.
        if !is_last {
            ll_state = u32::from(ll_e.next_state) + bs.read_bits(u32::from(ll_e.nb_bits));
            ml_state = u32::from(ml_e.next_state) + bs.read_bits(u32::from(ml_e.nb_bits));
            of_state = u32::from(of_e.next_state) + bs.read_bits(u32::from(of_e.nb_bits));
            bs.reload();
        }

        // (e) Execute: literals then match.
        // A match length below the format's minimum (3) can only come
        // from an out-of-range FSE symbol on a corrupt stream; reject
        // it so a malformed count cannot spin without producing output.
        if match_length < 3 {
            return Err(corrupt_ml(match_length));
        }
        let ll = literal_length as usize;
        let ml = match_length as usize;
        let take = ll.min(literals.len().saturating_sub(lit_pos));
        let need = take.saturating_add(ml);
        if need > remaining {
            return Err(corrupt_budget(max_new_bytes));
        }
        remaining -= need;
        if take != 0 {
            let src = &literals[lit_pos..lit_pos + take];
            lit_pos += take;
            super::fast_copy::append_short(output, src);
        }
        if offset == 0 || offset == u32::MAX {
            return Err(corrupt_offset(offset));
        }
        let distance_us = usize::try_from(offset)
            .map_err(|_| corrupt(format!("zstd: match distance {offset} exceeds usize")))?;
        if distance_us > output.len() - min_valid {
            return Err(corrupt_distance(offset, output.len() - min_valid));
        }
        copy_match(output, distance_us, ml);
    }

    // Trailing literals after the last match.
    if lit_pos < literals.len() {
        let rest = literals.len() - lit_pos;
        if rest > remaining {
            return Err(corrupt(format!(
                "zstd: block output exceeds Block_Maximum_Size ({max_new_bytes})"
            )));
        }
        output.extend_from_slice(&literals[lit_pos..]);
    }
    *repeat_offsets = prev;
    Ok(())
}

/// The frame-start repeat offsets (`[1, 4, 8]`).
pub(crate) const INITIAL_REPEAT_OFFSETS: [u32; 3] = DEFAULT_REPEAT_OFFSETS;

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_weights(src: &[u8]) -> Result<(usize, u8), ZstdError> {
        let mut out: Vec<FseDecodedEntry> = Vec::new();
        read_fse_weight_table(src, &mut out)
    }

    #[test]
    fn fse_zero_run_terminates_with_error() {
        // Regression (omnizip-rs#998 / PR #1013, CVE review #667): a
        // malformed FSE normalized-counts header whose refill window
        // stays all-zero/all-ones made the `previous0` 2-bit repeat
        // loop recompute `repeats = 16` forever after the refill clamp
        // — an infinite loop (DoS) reachable from a crafted frame's
        // Huffman weights or sequences section. It must fail once the
        // 256-symbol alphabet is exhausted.
        assert!(parse_weights(&[0x10, 0, 0, 0, 0, 0, 0, 0]).is_err());
        let mut long = vec![0x10u8];
        long.resize(32, 0);
        assert!(parse_weights(&long).is_err());
    }

    #[test]
    fn fse_tables_from_real_frames_still_parse() {
        // The bound must not reject legitimate tables: every level's
        // encoder emits FSE-compressed literals/sequences.
        let data = b"the quick brown fox jumps over the lazy dog; ".repeat(64);
        for level in [
            omnizip::zstd::ZstdLevel::Fastest,
            omnizip::zstd::ZstdLevel::Default,
            omnizip::zstd::ZstdLevel::Best,
        ] {
            let frame = omnizip::zstd::compress(&data, level).expect("compress");
            let decoded = crate::codec::zstd_fast::decompress(&frame).expect("decode");
            assert_eq!(decoded, data, "level {level:?}");
        }
    }
}
