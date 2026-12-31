//! Shared helpers for the precomp transform codecs (`0x36`
//! `precomp-deflate`, `0x37` `precomp-jpeg`, #562).
//!
//! Both transforms are "container-aware recompressors": they find
//! compressed payloads (deflate streams inside ZIP/GZIP/PNG, or the
//! entropy-coded scans of a JPEG file), decode them to an intermediate
//! representation that the ratio codec (`xz`, the profile's tunables)
//! can model better, and record the metadata needed to rebuild the
//! original bytes exactly on decode. This module holds the pieces both
//! codecs share:
//!
//! - bounded varint / cursor / bit I/O primitives (deflate is LSB-first
//!   bit packed; JPEG is MSB-first — each codec drives the bit writer
//!   in its own order through the same small writer),
//! - canonical Huffman decode/encode tables (RFC 1951 §3.2.2 canonical
//!   order; JPEG's DHT tables use the same canonical construction),
//! - the outer `[magic][mode][plaintext_len][payload_len][xz stream]`
//!   container shared by both transforms (the same layout family as
//!   `text-xform`'s `TXF1`),
//! - crc32 / adler32 checks used to validate container streams.
//!
//! Everything here is pure, deterministic, and bounds-checked:
//! untrusted input turns into `CoreError::Corrupt`, never a panic or an
//! unbounded allocation.

use crate::codec::{CodecTunables, CODEC_XZ};
use crate::error::CoreError;

/// Shared container header length: magic (4) + mode (1) +
/// plaintext_len (4) + payload_len (4).
pub(crate) const CONTAINER_HEADER_LEN: usize = 13;

/// Mode byte for a fully transformed payload.
pub(crate) const MODE_TRANSFORMED: u8 = 0;
/// Mode byte for a raw payload (the original bytes in the xz stream).
pub(crate) const MODE_RAW: u8 = 1;

pub(crate) fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

/// Upper bound on the transformed payload size for a drop of
/// `expected_len` plaintext bytes. The decoder enforces the same bound
/// on the container header, so a crafted image cannot make the reader
/// allocate an arbitrary `payload_len`. Encoders reject transforms
/// whose intermediate payload exceeds it (such a transform would not
/// pay for itself anyway).
#[must_use]
pub(crate) fn max_payload_len(expected_len: usize) -> usize {
    expected_len
        .saturating_mul(4)
        .saturating_add(1 << 20)
        .min(u32::MAX as usize)
}

/// Upper bound on the transformed payload size for the frame codec
/// (`0x3A`, `precomp-deflate-lw`) of `expected_len` plaintext bytes:
/// 8× the frame plaintext + 1 MiB, capped at 256 MiB.
///
/// Wider than [`max_payload_len`] (0x36's 4× + 1 MiB) because a frame
/// may carry a high-expansion deflate stream: the 332 KB
/// `kde_example.png` in the python tree decodes to a 21 MB raster and
/// its 4 MiB frame's transformed payload is 24.8 MiB (5.9× the frame).
/// The bound stays finite for the decoder: at most 8× + 1 MiB is
/// allocated, capped at 256 MiB (a 64 MiB frame), and the encoder's
/// scan budget allows at most the same raw pool bytes.
#[must_use]
pub(crate) fn max_frame_payload_len(expected_len: usize) -> usize {
    expected_len
        .saturating_mul(8)
        .saturating_add(1 << 20)
        .min(256 * 1024 * 1024)
}

/// Append an unsigned LEB128 varint.
pub(crate) fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

/// Bounded read cursor over a byte slice.
pub(crate) struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[must_use]
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    #[must_use]
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    #[must_use]
    pub(crate) fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    #[must_use]
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    pub(crate) fn read_u8(&mut self, what: &str) -> Result<u8, CoreError> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| corrupt(format!("precomp: truncated {what}")))?;
        self.pos += 1;
        Ok(b)
    }

    pub(crate) fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], CoreError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| corrupt(format!("precomp: {what} length overflow")))?;
        let bytes = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| corrupt(format!("precomp: truncated {what}")))?;
        self.pos = end;
        Ok(bytes)
    }

    /// Read an unsigned LEB128 varint (at most 10 bytes, no overflow).
    pub(crate) fn read_varint(&mut self, what: &str) -> Result<u64, CoreError> {
        let mut value: u64 = 0;
        let mut shift = 0u32;
        for _ in 0..10 {
            let byte = self.read_u8(what)?;
            let part = u64::from(byte & 0x7F);
            if shift >= 64 || (shift == 63 && part > 1) {
                return Err(corrupt(format!("precomp: {what} varint overflow")));
            }
            value |= part << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err(corrupt(format!("precomp: {what} varint too long")))
    }

    pub(crate) fn read_varint_usize(&mut self, what: &str) -> Result<usize, CoreError> {
        let v = self.read_varint(what)?;
        usize::try_from(v).map_err(|_| corrupt(format!("precomp: {what} exceeds usize")))
    }
}

/// LSB-first bit reader for RFC 1951 DEFLATE streams. Tracks the exact
/// bit position so block headers can be copied verbatim.
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    #[must_use]
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    #[must_use]
    pub(crate) fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    pub(crate) fn seek_bit(&mut self, bit_pos: usize) {
        self.bit_pos = bit_pos;
    }

    /// Read `n` bits (0..=16), LSB-first from the stream.
    pub(crate) fn read_bits(&mut self, n: u32) -> Result<u32, CoreError> {
        if n == 0 {
            return Ok(0);
        }
        if n > 16 {
            return Err(corrupt("precomp: internal bit read > 16"));
        }
        let end = self.bit_pos + n as usize;
        if end > self.data.len().saturating_mul(8) {
            return Err(corrupt("precomp: deflate stream truncated"));
        }
        let mut value = 0u32;
        for i in 0..n {
            let bp = self.bit_pos + i as usize;
            let bit = (self.data[bp >> 3] >> (bp & 7)) & 1;
            value |= u32::from(bit) << i;
        }
        self.bit_pos = end;
        Ok(value)
    }

    /// Read one bit (0/1).
    pub(crate) fn read_bit(&mut self) -> Result<u32, CoreError> {
        self.read_bits(1)
    }
}

/// LSB-first bit writer producing the byte stream of a DEFLATE stream.
pub(crate) struct BitWriter {
    out: Vec<u8>,
    bit_len: usize,
}

impl BitWriter {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            out: Vec::new(),
            bit_len: 0,
        }
    }

    #[must_use]
    pub(crate) fn bit_len(&self) -> usize {
        self.bit_len
    }

    #[must_use]
    pub(crate) fn is_byte_aligned(&self) -> bool {
        self.bit_len % 8 == 0
    }

    /// Write `n` low bits of `value`, LSB-first.
    pub(crate) fn write_bits(&mut self, value: u32, n: u32) {
        for i in 0..n {
            self.write_bit((value >> i) & 1);
        }
    }

    pub(crate) fn write_bit(&mut self, bit: u32) {
        let byte_index = self.bit_len >> 3;
        if byte_index == self.out.len() {
            self.out.push(0);
        }
        if bit & 1 != 0 {
            self.out[byte_index] |= 1 << (self.bit_len & 7);
        }
        self.bit_len += 1;
    }

    /// Copy `nbits` bits verbatim from an LSB-first bit-packed slice
    /// (as produced by [`pack_bits`]).
    pub(crate) fn write_packed_bits(&mut self, packed: &[u8], nbits: usize) {
        for i in 0..nbits {
            let bit = (packed[i >> 3] >> (i & 7)) & 1;
            self.write_bit(u32::from(bit));
        }
    }

    /// Append whole bytes; the writer must be byte-aligned first.
    pub(crate) fn write_bytes_aligned(&mut self, bytes: &[u8]) -> Result<(), CoreError> {
        if !self.is_byte_aligned() {
            return Err(corrupt("precomp: internal unaligned byte write"));
        }
        self.out.extend_from_slice(bytes);
        self.bit_len += bytes.len() * 8;
        Ok(())
    }

    /// Finish the stream: if the last byte is partial, its remaining
    /// high bits must equal `tail_pad` (masked to the free bits).
    pub(crate) fn finish_with_tail_pad(mut self, tail_pad: u8) -> Result<Vec<u8>, CoreError> {
        let used = self.bit_len & 7;
        if used != 0 {
            let last = self
                .out
                .last_mut()
                .ok_or_else(|| corrupt("precomp: tail"))?;
            if tail_pad & ((1u8 << used) - 1) != 0 {
                return Err(corrupt("precomp: tail padding overlaps data bits"));
            }
            *last |= tail_pad;
        } else if tail_pad != 0 {
            return Err(corrupt("precomp: non-zero tail padding on aligned stream"));
        }
        Ok(self.out)
    }

    /// Total stream length in bytes for the bits written so far.
    #[must_use]
    pub(crate) fn byte_len_so_far(&self) -> usize {
        (self.bit_len + 7) / 8
    }
}

/// Pack the first `nbits` bits starting at absolute bit position
/// `start` of `data` into an LSB-first byte vector.
#[must_use]
pub(crate) fn pack_bits(data: &[u8], start: usize, nbits: usize) -> Vec<u8> {
    let mut out = vec![0u8; (nbits + 7) / 8];
    for i in 0..nbits {
        let bp = start + i;
        let bit = (data[bp >> 3] >> (bp & 7)) & 1;
        out[i >> 3] |= bit << (i & 7);
    }
    out
}

/// Reverse the low `n` bits of `value`.
#[must_use]
pub(crate) fn reverse_bits(value: u32, n: u8) -> u32 {
    let mut v = value;
    let mut r = 0u32;
    for _ in 0..n {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    r
}

/// Maximum Huffman code length anywhere in the precomp transforms:
/// RFC 1951 allows 15, JPEG allows 16.
pub(crate) const MAX_CODE_BITS: u8 = 16;
/// Number of slots in the per-length histograms (`0..=16`).
const HUFF_TABLE_LEN: usize = MAX_CODE_BITS as usize + 1;

/// Validate a canonical Huffman code-length vector: no length above
/// `max_bits` and the tree must not be over-subscribed. An all-zero
/// vector is an empty tree (legal for the DEFLATE distance alphabet).
pub(crate) fn validate_code_lengths(
    lens: &[u8],
    max_bits: u8,
    what: &str,
) -> Result<(), CoreError> {
    debug_assert!(max_bits <= MAX_CODE_BITS);
    let mut bl_count = [0u32; HUFF_TABLE_LEN];
    for &len in lens {
        if len > max_bits {
            return Err(corrupt(format!(
                "precomp: {what} code length {len} > {max_bits}"
            )));
        }
        if len > 0 {
            bl_count[usize::from(len)] += 1;
        }
    }
    let mut left: i32 = 1;
    for &count in bl_count.iter().skip(1).take(usize::from(max_bits)) {
        left <<= 1;
        left -= count as i32;
        if left < 0 {
            return Err(corrupt(format!(
                "precomp: {what} Huffman tree over-subscribed"
            )));
        }
    }
    Ok(())
}

/// Canonical Huffman decoder (RFC 1951 §3.2.2 ordering; the same
/// bit-at-a-time algorithm works for JPEG's MSB-first DHT codes when
/// the caller feeds bits MSB-first into [`CanonicalDecoder::decode_msb`]).
pub(crate) struct CanonicalDecoder {
    /// `count[len]` = number of codes of that length.
    count: [u32; HUFF_TABLE_LEN],
    /// Symbols in canonical order.
    symbols: Vec<u16>,
    max_len: u8,
}

impl CanonicalDecoder {
    pub(crate) fn new(lens: &[u8], max_bits: u8, what: &str) -> Result<Self, CoreError> {
        validate_code_lengths(lens, max_bits, what)?;
        let mut count = [0u32; HUFF_TABLE_LEN];
        for &len in lens {
            if len > 0 {
                count[usize::from(len)] += 1;
            }
        }
        let mut offsets = [0usize; HUFF_TABLE_LEN];
        let mut total = 0usize;
        for len in 1..=usize::from(MAX_CODE_BITS) {
            offsets[len] = total;
            total += count[len] as usize;
        }
        let mut symbols = vec![0u16; total];
        let mut next = offsets;
        let mut max_len = 0u8;
        for (sym, &len) in lens.iter().enumerate() {
            if len > 0 {
                symbols[next[usize::from(len)]] = u16::try_from(sym)
                    .map_err(|_| corrupt(format!("precomp: {what} symbol overflow")))?;
                next[usize::from(len)] += 1;
                max_len = max_len.max(len);
            }
        }
        Ok(Self {
            count,
            symbols,
            max_len,
        })
    }

    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// Decode one DEFLATE (LSB-first) Huffman symbol.
    pub(crate) fn decode_lsb(&self, br: &mut BitReader<'_>, what: &str) -> Result<u16, CoreError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..=self.max_len {
            code |= br.read_bits(1)? as i32;
            let count = self.count[usize::from(len)] as i32;
            if code - count < first {
                let si = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(si)
                    .copied()
                    .ok_or_else(|| corrupt(format!("precomp: {what} decode index")));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(corrupt(format!("precomp: {what} invalid Huffman code")))
    }
}

/// Canonical Huffman encoder: symbol -> bit pattern to write for the
/// codec's bit order.
///
/// `codes[sym]` stores `(reversed canonical code, length)` — the value
/// to hand to an LSB-first [`BitWriter`] via `write_bits(value, len)`.
/// JPEG (MSB-first) callers write the canonical code MSB-first with
/// [`CanonicalEncoder::write_msb`].
pub(crate) struct CanonicalEncoder {
    codes: Vec<(u32, u8)>,
}

impl CanonicalEncoder {
    pub(crate) fn new(lens: &[u8], max_bits: u8, what: &str) -> Result<Self, CoreError> {
        validate_code_lengths(lens, max_bits, what)?;
        let mut bl_count = [0u32; HUFF_TABLE_LEN];
        for &len in lens {
            if len > 0 {
                bl_count[usize::from(len)] += 1;
            }
        }
        let mut next_code = [0u32; HUFF_TABLE_LEN];
        let mut code = 0u32;
        for bits in 1..=usize::from(MAX_CODE_BITS) {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let mut codes = vec![(0u32, 0u8); lens.len()];
        for (sym, &len) in lens.iter().enumerate() {
            if len > 0 {
                let c = next_code[usize::from(len)];
                next_code[usize::from(len)] += 1;
                codes[sym] = (c, len);
            }
        }
        Ok(Self { codes })
    }

    /// Write the symbol's Huffman code LSB-first (DEFLATE order).
    pub(crate) fn write_lsb(
        &self,
        bw: &mut BitWriter,
        sym: usize,
        what: &str,
    ) -> Result<(), CoreError> {
        let &(canonical, len) = self
            .codes
            .get(sym)
            .filter(|&&(_, len)| len > 0)
            .ok_or_else(|| corrupt(format!("precomp: {what} symbol {sym} not in tree")))?;
        bw.write_bits(reverse_bits(canonical, len), u32::from(len));
        Ok(())
    }

    /// Write the symbol's Huffman code MSB-first (JPEG order).
    pub(crate) fn write_msb(
        &self,
        bw: &mut MsbBitWriter,
        sym: usize,
        what: &str,
    ) -> Result<(), CoreError> {
        let &(canonical, len) = self
            .codes
            .get(sym)
            .filter(|&&(_, len)| len > 0)
            .ok_or_else(|| corrupt(format!("precomp: {what} symbol {sym} not in tree")))?;
        bw.write_bits_msb(canonical, u32::from(len));
        Ok(())
    }
}

/// MSB-first bit accumulator used by the JPEG entropy coder: JPEG
/// codes are a plain MSB-first bit stream with 0xFF byte stuffing.
pub(crate) struct MsbBitWriter {
    out: Vec<u8>,
    /// Bits pending in the low `nbits` of `acc` (unused high bits 0).
    acc: u32,
    nbits: u32,
    /// Total bits written (for pad-record validation).
    total_bits: usize,
}

impl MsbBitWriter {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            out: Vec::new(),
            acc: 0,
            nbits: 0,
            total_bits: 0,
        }
    }

    /// Write the low `n` bits of `value`, most-significant bit first.
    pub(crate) fn write_bits_msb(&mut self, value: u32, n: u32) {
        if n == 0 {
            return;
        }
        let masked = value & ((1u64 << n) - 1) as u32;
        self.acc = (self.acc << n) | masked;
        self.nbits += n;
        self.total_bits += n as usize;
        while self.nbits >= 8 {
            let shift = self.nbits - 8;
            let byte = ((self.acc >> shift) & 0xFF) as u8;
            self.nbits -= 8;
            self.acc &= (1u32 << self.nbits) - 1;
            self.out.push(byte);
            if byte == 0xFF {
                self.out.push(0x00); // byte stuffing
            }
        }
    }

    #[must_use]
    pub(crate) fn bits_pending(&self) -> u32 {
        self.nbits
    }

    /// Flush the current partial byte using the recorded padding bits.
    /// `pad_bits` is the number of free bits in the partial byte and
    /// `pad_value` their value (MSB-first in the low `pad_bits` bits).
    pub(crate) fn flush_with_pad(&mut self, pad_bits: u32, pad_value: u8) -> Result<(), CoreError> {
        if self.nbits > 7 {
            return Err(corrupt("precomp: jpeg writer not near boundary"));
        }
        let free = (8 - self.nbits) & 7;
        if free != pad_bits {
            return Err(corrupt("precomp: jpeg pad count mismatch"));
        }
        if u32::from(pad_value) >= (1u32 << pad_bits) && pad_bits > 0 {
            return Err(corrupt("precomp: jpeg pad value out of range"));
        }
        self.write_bits_msb(u32::from(pad_value), pad_bits);
        self.acc = 0;
        self.nbits = 0;
        Ok(())
    }

    /// Append a raw marker byte pair (0xFF, code) at a byte boundary.
    pub(crate) fn push_marker(&mut self, code: u8) -> Result<(), CoreError> {
        if self.nbits != 0 {
            return Err(corrupt("precomp: jpeg marker not byte aligned"));
        }
        self.out.push(0xFF);
        self.out.push(code);
        Ok(())
    }

    #[must_use]
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.out
    }
}

/// MSB-first bit reader for JPEG entropy data with 0xFF unstuffing and
/// restart-marker recognition.
pub(crate) struct JpegBitReader<'a> {
    data: &'a [u8],
    /// offset of the next unread data byte
    pos: usize,
    acc: u32,
    nbits: u32,
    /// absolute bit position of the next bit to be read within the
    /// *stuffed-less* bit stream (used for pad accounting)
    total_bits: usize,
}

/// Why a JPEG entropy bit read stopped early.
pub(crate) enum JpegBit<'a> {
    /// A marker (0xFF code) starts at `offset` (the position of the
    /// 0xFF byte); no more data bits are available.
    Marker { offset: usize, code: u8 },
    /// Input ended.
    End,
    #[allow(dead_code)]
    Unused(std::marker::PhantomData<&'a ()>),
}

impl<'a> JpegBitReader<'a> {
    #[must_use]
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            acc: 0,
            nbits: 0,
            total_bits: 0,
        }
    }

    /// Offset of the next unconsumed byte in `data` (after
    /// [`Self::align`] this is the byte after the entropy segment).
    #[must_use]
    pub(crate) fn byte_pos(&self) -> usize {
        // Whole buffered bytes are still unconsumed input; only a
        // partial (< 8 bit) buffer can hold read bits.
        self.pos - (self.nbits / 8) as usize
    }

    #[must_use]
    pub(crate) fn bits_pending(&self) -> u32 {
        self.nbits
    }

    #[must_use]
    pub(crate) fn total_bits_read(&self) -> usize {
        self.total_bits
    }

    /// Ensure at least `n` (<= 16) bits are buffered, loading only as
    /// many bytes as needed so a following marker is never consumed.
    fn ensure(&mut self, n: u32) -> Result<(), JpegBit<'a>> {
        while self.nbits < n {
            let Some(&byte) = self.data.get(self.pos) else {
                return Err(JpegBit::End);
            };
            if byte == 0xFF {
                match self.data.get(self.pos + 1) {
                    Some(0x00) => {
                        // stuffed 0xFF data byte
                        self.acc = (self.acc << 8) | 0xFF;
                        self.nbits += 8;
                        self.pos += 2;
                    }
                    Some(&code) => {
                        return Err(JpegBit::Marker {
                            offset: self.pos,
                            code,
                        });
                    }
                    None => return Err(JpegBit::End),
                }
            } else {
                self.acc = (self.acc << 8) | u32::from(byte);
                self.nbits += 8;
                self.pos += 1;
            }
        }
        Ok(())
    }

    /// Read one bit.
    pub(crate) fn read_bit(&mut self) -> Result<u32, JpegBit<'a>> {
        self.ensure(1)?;
        self.nbits -= 1;
        let bit = (self.acc >> self.nbits) & 1;
        self.acc &= (1u32 << self.nbits) - 1;
        self.total_bits += 1;
        Ok(bit)
    }

    /// Read `n` bits MSB-first (n <= 16).
    pub(crate) fn read_bits(&mut self, n: u32) -> Result<u32, JpegBit<'a>> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        self.nbits -= n;
        let v = (self.acc >> self.nbits) & ((1u32 << n) - 1);
        self.acc &= (1u32 << self.nbits) - 1;
        self.total_bits += n as usize;
        Ok(v)
    }

    /// Align to a byte boundary, returning `(pad_bits, pad_value)` of
    /// the bits skipped (the pending bits of the current byte).
    pub(crate) fn align(&mut self) -> (u32, u8) {
        let pad_bits = self.nbits & 7;
        if pad_bits == 0 {
            self.nbits = 0;
            self.acc = 0;
            return (0, 0);
        }
        let mask = (1u32 << pad_bits) - 1;
        let value = (self.acc & mask) as u8;
        self.nbits -= pad_bits;
        self.acc &= (1u32 << self.nbits) - 1;
        (pad_bits, value)
    }

    /// Look at the next byte without consuming, when the buffer is
    /// empty (after [`Self::align`]).
    #[must_use]
    pub(crate) fn next_byte(&self) -> Option<u8> {
        if self.nbits == 0 {
            self.data.get(self.pos).copied()
        } else {
            None
        }
    }

    /// Consume a restart marker `FF D0+index` at the current position.
    /// Requires the reader to be byte aligned with an empty bit
    /// buffer (after [`Self::align`]).
    pub(crate) fn consume_restart(&mut self, index: usize) -> Result<(), CoreError> {
        if self.nbits != 0 {
            return Err(corrupt("precomp: jpeg restart not byte aligned"));
        }
        let marker = 0xD0 + (index & 7) as u8;
        if self.data.get(self.pos) != Some(&0xFF) || self.data.get(self.pos + 1) != Some(&marker) {
            return Err(corrupt("precomp: jpeg expected restart marker"));
        }
        self.pos += 2;
        Ok(())
    }
}

/// Canonical decode of one MSB-first JPEG Huffman symbol.
pub(crate) fn jpeg_decode_symbol(
    decoder: &CanonicalDecoder,
    br: &mut JpegBitReader<'_>,
    what: &str,
) -> Result<u16, CoreError> {
    let mut code: i32 = 0;
    let mut first: i32 = 0;
    let mut index: i32 = 0;
    let max_len = decoder.max_len;
    for len in 1..=max_len {
        let bit = br
            .read_bit()
            .map_err(|_| corrupt(format!("precomp: {what} entropy data truncated")))?;
        code |= bit as i32;
        let count = decoder.count[usize::from(len)] as i32;
        if code - count < first {
            let si = (index + (code - first)) as usize;
            return decoder
                .symbols
                .get(si)
                .copied()
                .ok_or_else(|| corrupt(format!("precomp: {what} symbol index")));
        }
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    Err(corrupt(format!("precomp: {what} invalid Huffman code")))
}

/// The shared outer container: `magic` 4 bytes, `mode` u8,
/// `plaintext_len` u32 LE, `payload_len` u32 LE, then the xz stream of
/// the payload under the caller's tunables.
pub(crate) fn encode_container(
    magic: &[u8; 4],
    mode: u8,
    plaintext_len: usize,
    payload: &[u8],
    tunables: &CodecTunables,
) -> Result<Vec<u8>, CoreError> {
    let plaintext_u32 =
        u32::try_from(plaintext_len).map_err(|_| corrupt("precomp: plaintext exceeds u32"))?;
    let payload_u32 =
        u32::try_from(payload.len()).map_err(|_| corrupt("precomp: payload exceeds u32"))?;
    let inner = crate::codec::compress_with_tunables(CODEC_XZ, payload, tunables)?;
    let mut out = Vec::with_capacity(CONTAINER_HEADER_LEN + inner.len());
    out.extend_from_slice(magic);
    out.push(mode);
    out.extend_from_slice(&plaintext_u32.to_le_bytes());
    out.extend_from_slice(&payload_u32.to_le_bytes());
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Decode the shared outer container: magic / mode / lengths checked
/// against `expected_len` and the payload bound, then the xz stream.
pub(crate) fn decode_container(
    compressed: &[u8],
    expected_len: u32,
    magic: &[u8; 4],
    label: &str,
) -> Result<(u8, Vec<u8>), CoreError> {
    if compressed.len() < CONTAINER_HEADER_LEN || &compressed[..4] != magic {
        return Err(corrupt(format!("{label}: bad magic or truncated header")));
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
            "{label}: container plaintext_len {plaintext_len} != expected {expected_len}"
        )));
    }
    let expected_us =
        usize::try_from(expected_len).map_err(|_| corrupt(format!("{label}: expected > usize")))?;
    let payload_us =
        usize::try_from(payload_len).map_err(|_| corrupt(format!("{label}: payload > usize")))?;
    if payload_us > max_payload_len(expected_us) {
        return Err(corrupt(format!(
            "{label}: payload_len {payload_us} exceeds bound for expected {expected_us}"
        )));
    }
    let payload =
        crate::codec::decompress(CODEC_XZ, &compressed[CONTAINER_HEADER_LEN..], payload_len)?;
    Ok((mode, payload))
}

/// CRC-32 (IEEE 802.3 / zlib / gzip polynomial 0xEDB88320).
#[must_use]
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Adler-32 checksum (RFC 1950 §9).
#[must_use]
pub(crate) fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Find the next occurrence of `needle` in `haystack` at or after
/// `from`. Returns the absolute offset.
#[must_use]
pub(crate) fn find_subslice(haystack: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || from >= haystack.len() || needle.len() > haystack.len() - from {
        return None;
    }
    let last = haystack.len() - needle.len();
    let first = needle[0];
    let mut i = from;
    while i <= last {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}
