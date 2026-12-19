//! Fast in-tree ZSTD sequences-section decoder (fused decode + execute).
//!
//! `omnizip-zstd`'s [`omnizip_zstd::sequences::decode_sequences_section`]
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
//! Output is byte-identical to the reference path (`zstd_fast`'s
//! differential tests pin it against `omnizip_zstd::decompress`).

use std::rc::Rc;

use omnizip_zstd::constants::{
    DEFAULT_REPEAT_OFFSETS, MODE_FSE, MODE_PREDEFINED, MODE_REPEAT, MODE_RLE,
};
use omnizip_zstd::predef_tables::{
    PredefEntry, LL_ACCURACY_LOG, LL_PREDEF, ML_ACCURACY_LOG, ML_PREDEF, OF_ACCURACY_LOG, OF_PREDEF,
};
use omnizip_zstd::ZstdError;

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

fn corrupt(reason: String) -> ZstdError {
    ZstdError::Corrupt { reason }
}

/// One sequence table: predefined (borrowed from the RFC constants),
/// a dynamically-built FSE table, or a single-entry RLE table.
#[derive(Clone)]
struct SeqTable {
    entries: SeqEntries,
    log: u8,
}

#[derive(Clone)]
enum SeqEntries {
    Predef(&'static [PredefEntry]),
    Owned(Rc<[PredefEntry]>),
    Rle([PredefEntry; 1]),
}

impl SeqTable {
    #[inline]
    fn entries(&self) -> &[PredefEntry] {
        match &self.entries {
            SeqEntries::Predef(entries) => entries,
            SeqEntries::Owned(entries) => entries,
            SeqEntries::Rle(entry) => entry,
        }
    }
}

/// Per-frame sequence-table state for `Repeat_Mode` (RFC 8878
/// §3.1.1.3.2): the last table each symbol type used in a compressed
/// block with sequences. Reset at frame start.
#[derive(Default, Clone)]
pub(crate) struct FastSeqState {
    ll: Option<SeqTable>,
    of: Option<SeqTable>,
    ml: Option<SeqTable>,
}

/// Build a table for `mode`, recording it in `previous` for a later
/// `MODE_REPEAT`. Mirrors the reference `get_table` exactly, including
/// the RLE symbol range checks and the FSE-table symbol → code-table
/// mapping (out-of-range symbols clamp to base 0 / 0 extra bits).
fn get_table(
    mode: u8,
    predef: &'static [PredefEntry],
    accuracy_log: u8,
    cursor: &mut &[u8],
    base_table: &[u32],
    bits_table: &[u8],
    previous: &mut Option<SeqTable>,
) -> Result<SeqTable, ZstdError> {
    let table = match mode {
        MODE_PREDEFINED => SeqTable {
            entries: SeqEntries::Predef(predef),
            log: accuracy_log,
        },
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
            SeqTable {
                entries: SeqEntries::Rle([PredefEntry {
                    next_state: 0,
                    nb_add_bits: bits_table[symbol_us],
                    nb_bits: 0,
                    base_val: base_table[symbol_us],
                }]),
                log: 0,
            }
        }
        MODE_FSE => {
            let (dtable, consumed) = omnizip_zstd::fse::read_fse_table(cursor)?;
            *cursor = &cursor[consumed..];
            let size = dtable.size();
            let mut entries = Vec::with_capacity(size);
            for i in 0..size {
                let fs = dtable.state(i);
                let sym = usize::from(fs.symbol);
                entries.push(PredefEntry {
                    next_state: fs.baseline as u16,
                    nb_add_bits: if sym < bits_table.len() {
                        bits_table[sym]
                    } else {
                        0
                    },
                    nb_bits: fs.num_bits,
                    base_val: if sym < base_table.len() {
                        base_table[sym]
                    } else {
                        0
                    },
                });
            }
            SeqTable {
                entries: SeqEntries::Owned(entries.into_boxed_slice().into()),
                log: dtable.accuracy_log(),
            }
        }
        MODE_REPEAT => match previous {
            Some(table) => table.clone(),
            None => {
                return Err(corrupt(
                    "repeat mode without a previous sequence table".into(),
                ))
            }
        },
        _ => return Err(corrupt(format!("invalid sequence table mode: {mode}"))),
    };
    *previous = Some(table.clone());
    Ok(table)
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
    #[inline(always)]
    fn read_bits(&mut self, count: u32) -> u32 {
        if count == 0 {
            return 0;
        }
        let shift_left = self.bits_consumed & 63;
        let value = (self.container << shift_left) >> (64 - count);
        self.bits_consumed += count;
        value as u32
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

    /// Full reload returning whether the reference `BIT_reloadDStream`
    /// status is `Unfinished` (i.e. at least 57 fresh bits remain in
    /// the container). Mirrors `omnizip_zstd::BitStream::reload_status`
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

/// Append `length` bytes copied from `distance` back in `output`,
/// handling overlapping matches by copying one period and doubling.
/// Short matches copy byte-by-byte (which also implements the LZ
/// overlap semantics directly) to avoid a libc memmove call per
/// sequence — the columnar csv stream averages ~18 bytes per match.
#[inline]
fn copy_match(output: &mut Vec<u8>, distance: usize, length: usize) {
    if length == 0 {
        return;
    }
    let start = output.len() - distance;
    if length <= 8 {
        for i in 0..length {
            let b = output[start + i];
            output.push(b);
        }
    } else if distance >= length {
        output.extend_from_within(start..start + length);
    } else {
        output.extend_from_within(start..start + distance);
        let mut written = distance;
        while written < length {
            let n = written.min(length - written);
            let src = output.len() - written;
            output.extend_from_within(src..src + n);
            written += n;
        }
    }
}

/// Decode a sequences section and immediately execute it against
/// `literals`, appending the block's output to `output`.
///
/// `state` carries the repeat-mode FSE tables across blocks in the
/// same frame; `repeat_offsets` carries the three repeat-offset slots
/// (initialised to `[1, 4, 8]` at frame start). `max_new_bytes` bounds
/// the bytes this block may append (`Block_Maximum_Size`).
///
/// # Errors
///
/// Returns [`ZstdError::Corrupt`] on any structural problem, matching
/// the reference decoder's contract.
#[inline(never)]
pub(crate) fn decode_and_execute(
    input: &[u8],
    literals: &[u8],
    output: &mut Vec<u8>,
    max_new_bytes: usize,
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

    let ll_tbl = get_table(
        ll_mode,
        &LL_PREDEF,
        LL_ACCURACY_LOG,
        &mut cursor,
        &LL_BASE,
        &LL_BITS,
        &mut state.ll,
    )?;
    let of_tbl = get_table(
        of_mode,
        &OF_PREDEF,
        OF_ACCURACY_LOG,
        &mut cursor,
        &OF_BASE,
        &OF_BITS,
        &mut state.of,
    )?;
    let ml_tbl = get_table(
        ml_mode,
        &ML_PREDEF,
        ML_ACCURACY_LOG,
        &mut cursor,
        &ML_BASE,
        &ML_BITS,
        &mut state.ml,
    )?;

    let mut bs = RevBitStream::new(cursor);
    let ll_entries = ll_tbl.entries();
    let of_entries = of_tbl.entries();
    let ml_entries = ml_tbl.entries();
    let ll_last = ll_entries.len() - 1;
    let of_last = of_entries.len() - 1;
    let ml_last = ml_entries.len() - 1;

    // Init FSE states in the reference order LL, OF, ML.
    let mut ll_state = bs.read_bits(u32::from(ll_tbl.log));
    bs.reload();
    let mut of_state = bs.read_bits(u32::from(of_tbl.log));
    bs.reload();
    let mut ml_state = bs.read_bits(u32::from(ml_tbl.log));
    bs.reload();

    let mut lit_pos = 0usize;
    let mut remaining = max_new_bytes;
    let prev = repeat_offsets;
    for seq_idx in 0..num_sequences {
        let is_last = seq_idx == num_sequences - 1;

        // (a) Symbol lookups — no bits consumed.
        let ll_e = ll_entries[(ll_state as usize).min(ll_last)];
        let of_e = of_entries[(of_state as usize).min(of_last)];
        let ml_e = ml_entries[(ml_state as usize).min(ml_last)];

        // (b) Offset resolution (may read 0, 1 or nb_add_bits bits).
        let ll0 = ll_e.base_val == 0;
        let offset = resolve_offset(prev, of_e.base_val, of_e.nb_add_bits, ll0, &mut bs);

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
            return Err(corrupt(format!(
                "zstd: match length {match_length} below minimum 3"
            )));
        }
        let ll = literal_length as usize;
        let ml = match_length as usize;
        let take = ll.min(literals.len().saturating_sub(lit_pos));
        let need = take.saturating_add(ml);
        if need > remaining {
            return Err(corrupt(format!(
                "zstd: block output exceeds Block_Maximum_Size ({max_new_bytes})"
            )));
        }
        remaining -= need;
        if take == 1 {
            output.push(literals[lit_pos]);
            lit_pos += 1;
        } else if take > 1 {
            output.extend_from_slice(&literals[lit_pos..lit_pos + take]);
            lit_pos += take;
        }
        if offset == 0 || offset == u32::MAX {
            return Err(corrupt(format!("zstd: invalid match distance {offset}")));
        }
        let distance_us = usize::try_from(offset)
            .map_err(|_| corrupt(format!("zstd: match distance {offset} exceeds usize")))?;
        if distance_us > output.len() {
            return Err(corrupt(format!(
                "zstd: match distance {offset} exceeds output length {}",
                output.len()
            )));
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
    Ok(())
}

/// The frame-start repeat offsets (`[1, 4, 8]`).
pub(crate) const INITIAL_REPEAT_OFFSETS: [u32; 3] = DEFAULT_REPEAT_OFFSETS;
