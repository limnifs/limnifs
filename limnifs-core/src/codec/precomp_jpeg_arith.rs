//! Context-modelled binary arithmetic coder for the `PCJ2` precomp-jpeg
//! payload (#615).
//!
//! The `PCJ1` payload stores quantized DCT coefficients as zigzag-varint
//! planes ahead of the profile's xz stream. xz sees the planes as
//! sparse byte streams and cannot model the 2-D correlation between
//! neighbouring 8x8 blocks or between zigzag positions; this module
//! replaces the planes with a lepton-class context model driving a
//! deterministic integer binary range coder.
//!
//! Everything is integer-only and byte-reproducible: probabilities are
//! 12-bit fixed-point values adapted with integer shifts, the range
//! coder is the classic 32-bit carry-propagating binary arithmetic coder
//! (LZMA family), and the context tables are flat vectors with no
//! iteration-order dependence. Encoder and decoder share the traversal
//! code: a [`BitCoder`] abstracts "write this bit" vs "read this bit",
//! so the context arithmetic cannot drift between the two sides.
//!
//! ## Model
//!
//! Coefficients are visited per component in spatial block-grid raster
//! order (so the left and above blocks are always already coded):
//!
//! - **DC**: a MED predictor over the left / above / above-left blocks;
//!   the residual is coded as zero flag, sign and magnitude with the
//!   activity context `(log2(|left residual|), log2(|above residual|))`.
//! - **AC**: the block's nonzero count `n` is coded first with a 6-bit
//!   binary tree conditioned on the neighbours' nonzero counts. Then
//!   the 63 zigzag positions are scanned; while `n` nonzeros remain,
//!   each position codes a zero/nonzero flag (skipped when forced)
//!   conditioned on the zigzag band, the remaining nonzero budget, the
//!   left and above same-position magnitudes and whether the previous
//!   coefficient was nonzero. A nonzero coefficient codes its sign
//!   (conditioned on the left/above signs at the same position) and
//!   its magnitude: a unary exponent (`floor(log2)`) contexted on the
//!   zigzag band and the left/above magnitude classes, then the
//!   mantissa bits contexted on `(exponent, bit position)`.
//!
//! All magnitudes are bounded (`MAX_MAGNITUDE`): a coefficient stream
//! that decodes beyond the bound flags a fault instead of overflowing,
//! and the decoder caps total model decisions relative to the input
//! length so a corrupt payload cannot drive unbounded CPU.

use super::precomp_common::corrupt;
use crate::error::CoreError;

/// Bits of probability precision in the range coder.
const PROB_BITS: u32 = 12;
/// Probability scale (1.0).
const PROB_TOTAL: u32 = 1 << PROB_BITS;
/// Initial probability (0.5), as the probability of a zero bit.
const PROB_HALF: u16 = (PROB_TOTAL / 2) as u16;
/// Largest magnitude any coefficient residual may take. Valid baseline
/// JPEG coefficients are bounded far below this (8-bit DCT coefficients
/// quantized by q >= 1 stay within a few thousand); a stream decoding
/// past the bound is corrupt.
const MAX_MAGNITUDE: u32 = 1 << 20;

/// Zigzag band groups for context selection (`k / 8`, k = 1..=63).
const N_BANDS: usize = 8;
/// Magnitude classes per neighbour: 0, 1, 2-3, 4-7, >= 8.
const N_CLASS: usize = 5;
/// Joint left/above class contexts.
const N_NCTX: usize = N_CLASS * N_CLASS;
/// Buckets of the remaining-nonzero budget.
const N_REM: usize = 8;
/// Contexted unary exponent levels; deeper exponents share the last
/// level (they are extremely rare).
const EXP_LEVELS: usize = 8;
/// Mantissa contexts: `min(exponent, 7) * 8 + min(bit position, 7)`.
const MANT_CTX: usize = 64;
/// Binary-tree nodes for the 6-bit nonzero-count value.
const COUNT_TREE: usize = 64;

/// Spatial geometry of one scan component's block grid.
#[derive(Clone, Copy, Debug)]
pub(crate) struct BlockGrid {
    /// Blocks per grid row.
    pub(crate) w: usize,
    /// Number of grid rows.
    pub(crate) h: usize,
}

impl BlockGrid {
    #[must_use]
    pub(crate) fn blocks(&self) -> Option<usize> {
        self.w.checked_mul(self.h)
    }
}

/// Adaptive binary probability: `p` is the probability of a zero bit in
/// 12-bit fixed point, `n` the observation count driving the update
/// rate (fast at first, settling at a 1/32 exponential average).
#[derive(Clone, Copy)]
struct Prob {
    p: u16,
    n: u16,
}

impl Prob {
    const fn new() -> Self {
        Self { p: PROB_HALF, n: 0 }
    }

    #[inline]
    fn rate(&self) -> u32 {
        match self.n {
            0..=1 => 2,
            2..=5 => 3,
            6..=21 => 4,
            _ => 5,
        }
    }

    #[inline]
    fn update(&mut self, bit: u32) {
        let p = u32::from(self.p);
        let next = if bit == 0 {
            p + ((PROB_TOTAL - p) >> self.rate())
        } else {
            p - (p >> self.rate())
        };
        // Keep the probability strictly inside (0, 1) so the coded
        // interval always has room for both symbols.
        self.p = u16::try_from(next.clamp(1, PROB_TOTAL - 1)).unwrap_or(PROB_HALF);
        self.n = self.n.saturating_add(1).min(64);
    }
}

/// 32-bit range encoder (LZMA family). `low` accumulates up to a carry;
/// pending `0xFF` bytes are buffered by `cache_size` so a carry can
/// ripple through them.
struct RangeEncoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
}

impl RangeEncoder {
    fn new() -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
        }
    }

    #[inline]
    fn encode_bit(&mut self, prob0: u16, bit: u32) {
        let bound = (self.range >> PROB_BITS) * u32::from(prob0);
        if bit == 0 {
            self.range = bound;
        } else {
            self.low += u64::from(bound);
            self.range -= bound;
        }
        while self.range < (1 << 24) {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn shift_low(&mut self) {
        let low32 = u32::try_from(self.low & 0xFFFF_FFFF).unwrap_or(0);
        let carry = u32::try_from(self.low >> 32).unwrap_or(0);
        if low32 < 0xFF00_0000 || carry != 0 {
            let mut temp = self.cache;
            let carry = u8::try_from(carry).unwrap_or(0);
            loop {
                self.out.push(temp.wrapping_add(carry));
                temp = 0xFF;
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
            }
            self.cache = u8::try_from(low32 >> 24).unwrap_or(0);
        }
        self.cache_size += 1;
        self.low = u64::from(low32 << 8);
    }

    fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

/// 32-bit range decoder matching [`RangeEncoder`]. Reading past the end
/// of the stream yields zero bytes and counts as an overread: the
/// encoder's five-byte flush supplies exactly the lookahead the decoder
/// consumes on a valid stream, so any overread means the stream was
/// truncated or corrupt and [`DecodeCoder`] faults.
struct RangeDecoder<'a> {
    data: &'a [u8],
    pos: usize,
    code: u32,
    range: u32,
    overread: usize,
}

impl<'a> RangeDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut d = Self {
            data,
            pos: 0,
            code: 0,
            range: u32::MAX,
            overread: 0,
        };
        for _ in 0..5 {
            d.code = (d.code << 8) | u32::from(d.next_byte());
        }
        d
    }

    #[inline]
    fn next_byte(&mut self) -> u8 {
        if let Some(&b) = self.data.get(self.pos) {
            self.pos += 1;
            b
        } else {
            self.overread += 1;
            0
        }
    }

    #[inline]
    fn decode_bit(&mut self, prob0: u16) -> u32 {
        let bound = (self.range >> PROB_BITS) * u32::from(prob0);
        let bit;
        if self.code < bound {
            bit = 0;
            self.range = bound;
        } else {
            bit = 1;
            self.code -= bound;
            self.range -= bound;
        }
        while self.range < (1 << 24) {
            self.range <<= 8;
            self.code = (self.code << 8) | u32::from(self.next_byte());
        }
        bit
    }
}

/// Bit-level coding abstraction shared by the encoder and decoder
/// traversal: `bit` writes `bit_if_encode` (encode) or reads a bit
/// (decode) and returns the bit; `give` returns its argument on the
/// encode side and zero on the decode side so model code can compute
/// value-dependent bits without branching on direction.
trait BitCoder {
    fn bit(&mut self, model: &mut Prob, bit_if_encode: u32) -> u32;
    fn give<F: FnOnce() -> u32>(&self, value: F) -> u32;
    fn is_encode(&self) -> bool;
    fn flag_fault(&mut self) {}
    fn faulted(&self) -> bool {
        false
    }
}

struct EncodeCoder {
    rc: RangeEncoder,
}

impl EncodeCoder {
    fn new() -> Self {
        Self {
            rc: RangeEncoder::new(),
        }
    }
}

impl BitCoder for EncodeCoder {
    #[inline]
    fn bit(&mut self, model: &mut Prob, bit_if_encode: u32) -> u32 {
        let bit = bit_if_encode & 1;
        self.rc.encode_bit(model.p, bit);
        model.update(bit);
        bit
    }

    fn give<F: FnOnce() -> u32>(&self, value: F) -> u32 {
        value()
    }

    fn is_encode(&self) -> bool {
        true
    }
}

struct DecodeCoder<'a> {
    rc: RangeDecoder<'a>,
    decisions: usize,
    max_decisions: usize,
    fault: bool,
}

impl<'a> DecodeCoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        let max_decisions = data
            .len()
            .saturating_mul(8)
            .saturating_mul(64)
            .saturating_add(1 << 20);
        Self {
            rc: RangeDecoder::new(data),
            decisions: 0,
            max_decisions,
            fault: false,
        }
    }
}

impl BitCoder for DecodeCoder<'_> {
    fn bit(&mut self, model: &mut Prob, _bit_if_encode: u32) -> u32 {
        if self.fault {
            return 0;
        }
        if self.decisions >= self.max_decisions {
            self.fault = true;
            return 0;
        }
        self.decisions += 1;
        let bit = self.rc.decode_bit(model.p);
        model.update(bit);
        if self.rc.overread > 0 {
            self.fault = true;
            return 0;
        }
        bit
    }

    fn give<F: FnOnce() -> u32>(&self, _value: F) -> u32 {
        0
    }

    fn is_encode(&self) -> bool {
        false
    }

    fn flag_fault(&mut self) {
        self.fault = true;
    }

    fn faulted(&self) -> bool {
        self.fault
    }
}

/// All context probabilities for one scan component.
struct Models {
    /// Zero/nonzero flag for AC positions.
    nz: Vec<Prob>,
    /// AC unary magnitude exponent.
    exp: Vec<Prob>,
    /// AC mantissa bits.
    mant: Vec<Prob>,
    /// AC sign.
    sign: Vec<Prob>,
    /// Block nonzero-count binary tree.
    n_tree: Vec<Prob>,
    /// DC residual zero flag.
    dc_nz: Vec<Prob>,
    /// DC residual sign.
    dc_sign: Vec<Prob>,
    /// DC residual unary exponent.
    dc_exp: Vec<Prob>,
    /// DC residual mantissa.
    dc_mant: Vec<Prob>,
}

impl Models {
    fn new() -> Self {
        Self {
            nz: vec![Prob::new(); N_BANDS * N_REM * N_NCTX * 2],
            exp: vec![Prob::new(); N_BANDS * N_NCTX * EXP_LEVELS],
            mant: vec![Prob::new(); MANT_CTX],
            sign: vec![Prob::new(); N_BANDS * 9],
            n_tree: vec![Prob::new(); 25 * COUNT_TREE],
            dc_nz: vec![Prob::new(); 64],
            dc_sign: vec![Prob::new(); 9],
            dc_exp: vec![Prob::new(); 64 * EXP_LEVELS],
            dc_mant: vec![Prob::new(); MANT_CTX],
        }
    }
}

fn band_of(k: usize) -> usize {
    (k / 8).min(N_BANDS - 1)
}

/// Magnitude class of a signed coefficient value (0..=4).
fn class_of(v: i32) -> usize {
    class_of_mag(v.unsigned_abs())
}

/// Magnitude class of an absolute value (0..=4).
fn class_of_mag(a: u32) -> usize {
    if a == 0 {
        0
    } else if a == 1 {
        1
    } else if a <= 3 {
        2
    } else if a <= 7 {
        3
    } else {
        4
    }
}

fn rem_bucket(rem: usize) -> usize {
    match rem {
        1 => 0,
        2 => 1,
        3 => 2,
        4 => 3,
        5..=6 => 4,
        7..=8 => 5,
        9..=12 => 6,
        _ => 7,
    }
}

fn count_bucket(n: usize) -> usize {
    match n {
        0 => 0,
        1..=2 => 1,
        3..=5 => 2,
        6..=10 => 3,
        _ => 4,
    }
}

/// Sign code for neighbour context: 0 zero/absent, 1 positive, 2 negative.
fn sign_code(v: i32) -> usize {
    if v > 0 {
        1
    } else if v < 0 {
        2
    } else {
        0
    }
}

/// `1 + floor(log2(a))` capped at 7 (0 for zero) — used for DC activity.
fn log_bucket(a: u32) -> usize {
    if a == 0 {
        0
    } else {
        let bits = 32 - a.leading_zeros();
        usize::try_from(bits).unwrap_or(7).min(7)
    }
}

fn dc_activity(left_res: Option<i32>, above_res: Option<i32>) -> usize {
    let l = left_res.map_or(0, |v| log_bucket(v.unsigned_abs()));
    let a = above_res.map_or(0, |v| log_bucket(v.unsigned_abs()));
    l * 8 + a
}

/// Median-edge DC predictor over left / above / above-left.
fn predict_dc(left: Option<i32>, above: Option<i32>, above_left: Option<i32>) -> Option<i32> {
    let pred = match (left, above) {
        (Some(l), Some(a)) => match above_left {
            Some(al) => {
                let (l, a, al) = (i64::from(l), i64::from(a), i64::from(al));
                let pred = if al >= l.max(a) {
                    l.min(a)
                } else if al <= l.min(a) {
                    l.max(a)
                } else {
                    l + a - al
                };
                pred
            }
            None => (i64::from(l) + i64::from(a)) / 2,
        },
        (Some(l), None) => i64::from(l),
        (None, Some(a)) => i64::from(a),
        (None, None) => 0,
    };
    i32::try_from(pred).ok()
}

/// Code a positive magnitude (`>= 1`): unary exponent plus mantissa.
/// `exp_ctx` selects the exponent context row; `enc_mag` is the value
/// on the encode side and zero on the decode side.
fn code_magnitude<C: BitCoder>(
    coder: &mut C,
    exp: &mut [Prob],
    mant: &mut [Prob],
    exp_ctx: usize,
    enc_mag: u32,
) -> u32 {
    // Unary exponent: bit i answers "is floor(log2(mag)) > i?".
    let enc_e = coder.give(|| 31 - enc_mag.leading_zeros());
    let mut e: u32 = 0;
    loop {
        let level = usize::try_from(e)
            .unwrap_or(EXP_LEVELS - 1)
            .min(EXP_LEVELS - 1);
        let want = coder.give(|| u32::from(enc_e > e));
        let more = coder.bit(&mut exp[exp_ctx * EXP_LEVELS + level], want);
        if more == 0 {
            break;
        }
        e += 1;
        if e >= 31 {
            coder.flag_fault();
            break;
        }
    }
    // Mantissa: the `e` bits below the implicit leading one.
    let enc_mant = coder.give(|| enc_mag.wrapping_sub(1u32 << e));
    let mut decoded = 0u32;
    let exp_idx = usize::try_from(e).unwrap_or(7).min(7);
    for pos in 0..e {
        let shift = e - 1 - pos;
        let want = coder.give(|| (enc_mant >> shift) & 1);
        let pidx = usize::try_from(pos).unwrap_or(7).min(7);
        let bit = coder.bit(&mut mant[exp_idx * 8 + pidx], want);
        decoded = (decoded << 1) | bit;
    }
    let mag = (1u32 << e) | decoded;
    if mag > MAX_MAGNITUDE {
        coder.flag_fault();
    }
    mag
}

/// Code one component's block grid. `coefs` is a flat `blocks * 64`
/// array in grid order: on the encode side it holds the input
/// coefficients (for read); on the decode side it starts zeroed and is
/// filled as blocks are decoded.
fn code_component<C: BitCoder>(coder: &mut C, grid: BlockGrid, coefs: &mut [i32]) {
    let mut models = Models::new();
    let blocks = grid.w * grid.h;
    let mut residuals = vec![0i32; blocks];
    let mut nz_counts = vec![0u8; blocks];
    let mut cur = [0i32; 64];
    for bi in 0..blocks {
        let row = bi / grid.w;
        let col = bi % grid.w;
        let base = bi * 64;
        if coder.is_encode() {
            cur.copy_from_slice(&coefs[base..base + 64]);
        } else {
            cur = [0i32; 64];
        }
        let left_base = if col > 0 { Some(base - 64) } else { None };
        let above_base = if row > 0 {
            Some(base - grid.w * 64)
        } else {
            None
        };
        let above_left_base = if col > 0 && row > 0 {
            Some(base - grid.w * 64 - 64)
        } else {
            None
        };

        // --- DC ---
        let left_dc = left_base.map(|b| coefs[b]);
        let above_dc = above_base.map(|b| coefs[b]);
        let above_left_dc = above_left_base.map(|b| coefs[b]);
        let pred = predict_dc(left_dc, above_dc, above_left_dc).unwrap_or_else(|| {
            coder.flag_fault();
            0
        });
        let left_res = left_base.map(|b| residuals[bi - 1]);
        let above_res = above_base.map(|b| residuals[bi - grid.w]);
        let act = dc_activity(left_res, above_res);
        let dc_nz_want = coder.give(|| u32::from(cur[0] != pred));
        let dc_nz = coder.bit(&mut models.dc_nz[act], dc_nz_want);
        let mut residual = 0i64;
        if dc_nz == 1 {
            let sign_ctx = sign_code(left_res.unwrap_or(0)) * 3 + sign_code(above_res.unwrap_or(0));
            let sign_want = coder.give(|| u32::from(cur[0] < pred));
            let neg = coder.bit(&mut models.dc_sign[sign_ctx], sign_want);
            let mag_want = coder.give(|| cur[0].wrapping_sub(pred).unsigned_abs());
            let mag = code_magnitude(
                coder,
                &mut models.dc_exp,
                &mut models.dc_mant,
                act,
                mag_want,
            );
            residual = if neg == 1 {
                -i64::from(mag)
            } else {
                i64::from(mag)
            };
        }
        let dc = match i32::try_from(i64::from(pred) + residual) {
            Ok(v) => v,
            Err(_) => {
                coder.flag_fault();
                0
            }
        };
        cur[0] = dc;
        residuals[bi] = i32::try_from(residual).unwrap_or(0);

        // --- AC: count of nonzeros (0..=63), 6-bit tree ---
        let enc_n = coder.give(|| cur[1..64].iter().filter(|&&v| v != 0).count() as u32);
        let count_ctx = count_bucket(left_base.map_or(0, |b| usize::from(nz_counts[bi - 1]))) * 5
            + count_bucket(above_base.map_or(0, |b| usize::from(nz_counts[bi - grid.w])));
        let mut n: usize = 0;
        let mut node = 1usize;
        for bit_pos in (0..6).rev() {
            let want = coder.give(|| (enc_n >> bit_pos) & 1);
            let bit = coder.bit(&mut models.n_tree[count_ctx * COUNT_TREE + node], want);
            node = node * 2 + usize::try_from(bit).unwrap_or(0);
            n = (n << 1) | usize::try_from(bit).unwrap_or(0);
        }
        nz_counts[bi] = u8::try_from(n).unwrap_or(63);

        // --- AC coefficients ---
        let mut remaining = n;
        let mut prev_nonzero = false;
        for k in 1..64usize {
            if remaining == 0 {
                break;
            }
            let slots_left = 64 - k;
            if remaining > slots_left {
                coder.flag_fault();
                break;
            }
            let band = band_of(k);
            let left_val = left_base.map_or(0, |b| coefs[b + k]);
            let above_val = above_base.map_or(0, |b| coefs[b + k]);
            let lclass = class_of(left_val);
            let aclass = class_of(above_val);
            let nctx = lclass * N_CLASS + aclass;
            let nonzero = if remaining == slots_left {
                1
            } else {
                let rem_b = rem_bucket(remaining);
                let ctx =
                    (((band * N_REM + rem_b) * N_NCTX + nctx) * 2) + usize::from(prev_nonzero);
                let want = coder.give(|| u32::from(cur[k] != 0));
                coder.bit(&mut models.nz[ctx], want)
            };
            if nonzero == 0 {
                prev_nonzero = false;
                continue;
            }
            let sctx = sign_code(left_val) * 3 + sign_code(above_val);
            let sign_want = coder.give(|| u32::from(cur[k] < 0));
            let neg = coder.bit(&mut models.sign[band * 9 + sctx], sign_want);
            let mag_want = coder.give(|| cur[k].unsigned_abs());
            let exp_ctx = band * N_NCTX + nctx;
            let mag = code_magnitude(coder, &mut models.exp, &mut models.mant, exp_ctx, mag_want);
            let v = i32::try_from(mag).map_or(0, |m| if neg == 1 { -m } else { m });
            cur[k] = v;
            prev_nonzero = true;
            remaining -= 1;
        }

        if coder.faulted() {
            return;
        }
        coefs[base..base + 64].copy_from_slice(&cur);
    }
}

/// Encode per-component coefficient grids to an arithmetic-coded stream.
pub(crate) fn encode(coefs: &[Vec<i32>], grids: &[BlockGrid]) -> Result<Vec<u8>, CoreError> {
    if coefs.len() != grids.len() {
        return Err(corrupt("precomp-jpeg: arith component count mismatch"));
    }
    let mut work = Vec::with_capacity(coefs.len());
    for (si, grid) in grids.iter().enumerate() {
        let blocks = grid
            .blocks()
            .ok_or_else(|| corrupt("precomp-jpeg: arith grid overflow"))?;
        let want = blocks
            .checked_mul(64)
            .ok_or_else(|| corrupt("precomp-jpeg: arith coefficient count overflow"))?;
        if coefs[si].len() != want {
            return Err(corrupt(
                "precomp-jpeg: arith coefficient plane size mismatch",
            ));
        }
        work.push(coefs[si].clone());
    }
    let mut coder = EncodeCoder::new();
    for (si, grid) in grids.iter().enumerate() {
        code_component(&mut coder, *grid, &mut work[si]);
    }
    Ok(coder.rc.finish())
}

/// Decode an arithmetic-coded stream into per-component coefficient
/// grids (flat `blocks * 64` arrays in grid order).
pub(crate) fn decode(data: &[u8], grids: &[BlockGrid]) -> Result<Vec<Vec<i32>>, CoreError> {
    let mut out = Vec::with_capacity(grids.len());
    for grid in grids {
        let blocks = grid
            .blocks()
            .ok_or_else(|| corrupt("precomp-jpeg: arith grid overflow"))?;
        let len = blocks
            .checked_mul(64)
            .ok_or_else(|| corrupt("precomp-jpeg: arith coefficient count overflow"))?;
        out.push(vec![0i32; len]);
    }
    let mut coder = DecodeCoder::new(data);
    for (si, grid) in grids.iter().enumerate() {
        code_component(&mut coder, *grid, &mut out[si]);
        if coder.faulted() {
            return Err(corrupt("precomp-jpeg: arith stream rejected"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a bit sequence through the raw range coder and decode it
    /// back with fresh probability models.
    fn roundtrip_bits(bits: &[u32]) -> (Vec<u8>, Vec<u32>) {
        let mut enc = RangeEncoder::new();
        let mut probs = vec![Prob::new(); 8];
        for (i, &bit) in bits.iter().enumerate() {
            let idx = i % probs.len();
            enc.encode_bit(probs[idx].p, bit);
            probs[idx].update(bit);
        }
        let bytes = enc.finish();
        let mut dec = RangeDecoder::new(&bytes);
        let mut probs = vec![Prob::new(); 8];
        let mut out = Vec::with_capacity(bits.len());
        for i in 0..bits.len() {
            let idx = i % probs.len();
            let bit = dec.decode_bit(probs[idx].p);
            probs[idx].update(bit);
            out.push(bit);
        }
        (bytes, out)
    }

    #[test]
    fn range_coder_round_trips_arbitrary_bits() {
        let bits: Vec<u32> = (0..5000)
            .map(|i| u32::from((i * 37 + 11) % 7 < 3))
            .collect();
        let (bytes, out) = roundtrip_bits(&bits);
        assert_eq!(out, bits);
        assert!(!bytes.is_empty());
        // Deterministic: the same bits produce the same stream.
        let (again, _) = roundtrip_bits(&bits);
        assert_eq!(again, bytes);
    }

    #[test]
    fn range_coder_handles_extreme_probabilities() {
        let mut enc = RangeEncoder::new();
        let mut p = Prob::new();
        for _ in 0..500 {
            enc.encode_bit(p.p, 0);
            p.update(0);
        }
        for _ in 0..50 {
            enc.encode_bit(p.p, 1);
            p.update(1);
        }
        let bytes = enc.finish();
        let mut dec = RangeDecoder::new(&bytes);
        let mut p = Prob::new();
        for _ in 0..500 {
            let b = dec.decode_bit(p.p);
            assert_eq!(b, 0);
            p.update(b);
        }
        for _ in 0..50 {
            let b = dec.decode_bit(p.p);
            assert_eq!(b, 1);
            p.update(b);
        }
    }

    #[test]
    fn probability_stays_inside_open_interval() {
        let mut p = Prob::new();
        for _ in 0..10_000 {
            p.update(0);
            assert!(p.p >= 1 && p.p <= PROB_TOTAL as u16 - 1);
        }
        for _ in 0..10_000 {
            p.update(1);
            assert!(p.p >= 1 && p.p <= PROB_TOTAL as u16 - 1);
        }
    }

    fn synthetic_grids() -> (Vec<Vec<i32>>, Vec<BlockGrid>) {
        let grid = BlockGrid { w: 6, h: 5 };
        let blocks = grid.w * grid.h;
        let mut coefs = vec![vec![0i32; blocks * 64]];
        // Mix sparse blocks, all-zero blocks and large tails.
        for b in 0..blocks {
            coefs[0][b * 64] = (b as i32 * 17) % 90 - 40;
            if b % 3 == 0 {
                continue;
            }
            for k in 1..64 {
                if (b * 7 + k * 13) % 11 == 0 {
                    coefs[0][b * 64 + k] = ((k * 5 + b) % 21) as i32 - 10;
                }
            }
            coefs[0][b * 64 + 1] = 1;
        }
        (coefs, vec![grid])
    }

    #[test]
    fn coefficient_model_round_trips() {
        let (coefs, grids) = synthetic_grids();
        let bytes = encode(&coefs, &grids).expect("encode");
        let back = decode(&bytes, &grids).expect("decode");
        assert_eq!(back, coefs);
        // Deterministic output.
        let again = encode(&coefs, &grids).expect("encode again");
        assert_eq!(again, bytes);
    }

    #[test]
    fn all_zero_blocks_are_tiny_and_round_trip() {
        let grid = BlockGrid { w: 16, h: 16 };
        let coefs = vec![vec![0i32; grid.w * grid.h * 64]];
        let bytes = encode(&coefs, &grids_for(grid)).expect("encode");
        let back = decode(&bytes, &grids_for(grid)).expect("decode");
        assert_eq!(back, coefs);
        // An all-zero grid compresses far below one byte per block.
        assert!(
            bytes.len() < grid.w * grid.h / 8,
            "got {} bytes",
            bytes.len()
        );
    }

    fn grids_for(grid: BlockGrid) -> Vec<BlockGrid> {
        vec![grid]
    }

    #[test]
    fn zero_count_and_large_magnitudes_round_trip() {
        let grid = BlockGrid { w: 2, h: 1 };
        let mut coefs = vec![vec![0i32; 2 * 64]];
        coefs[0][64] = 1024; // block 1 DC
        coefs[0][64 + 1] = -2047;
        coefs[0][64 + 63] = 2047;
        coefs[0][0] = -512;
        coefs[0][2] = 1;
        let grids = vec![grid];
        let bytes = encode(&coefs, &grids).expect("encode");
        let back = decode(&bytes, &grids).expect("decode");
        assert_eq!(back, coefs);
    }

    #[test]
    fn context_helpers_bucket_boundaries() {
        assert_eq!(band_of(1), 0);
        assert_eq!(band_of(7), 0);
        assert_eq!(band_of(8), 1);
        assert_eq!(band_of(63), 7);
        assert_eq!(class_of(0), 0);
        assert_eq!(class_of(1), 1);
        assert_eq!(class_of(-1), 1);
        assert_eq!(class_of(3), 2);
        assert_eq!(class_of(-3), 2);
        assert_eq!(class_of(4), 3);
        assert_eq!(class_of(7), 3);
        assert_eq!(class_of(8), 4);
        assert_eq!(class_of(-2047), 4);
        assert_eq!(rem_bucket(1), 0);
        assert_eq!(rem_bucket(4), 3);
        assert_eq!(rem_bucket(6), 4);
        assert_eq!(rem_bucket(8), 5);
        assert_eq!(rem_bucket(9), 6);
        assert_eq!(rem_bucket(13), 7);
        assert_eq!(count_bucket(0), 0);
        assert_eq!(count_bucket(2), 1);
        assert_eq!(count_bucket(5), 2);
        assert_eq!(count_bucket(10), 3);
        assert_eq!(count_bucket(11), 4);
    }

    #[test]
    fn probability_adaptation_is_deterministic_fixed_point() {
        let mut p = Prob::new();
        assert_eq!(p.p, PROB_HALF);
        // n=0: rate 2; 2048 + (4096 - 2048) / 4 = 2560.
        p.update(0);
        assert_eq!(p.p, 2560);
        // n=1: rate 2; 2560 + (4096 - 2560) / 4 = 2944.
        p.update(0);
        assert_eq!(p.p, 2944);
        // n=2: rate 3; 2944 + (4096 - 2944) / 8 = 3088.
        p.update(0);
        assert_eq!(p.p, 3088);
        // A one bit pulls the probability back down deterministically.
        p.update(1);
        assert_eq!(p.p, 3088 - (3088 >> 3));
    }

    #[test]
    fn truncated_stream_faults_without_panicking() {
        let (coefs, grids) = synthetic_grids();
        let bytes = encode(&coefs, &grids).expect("encode");
        for cut in 0..bytes.len() {
            let _ = decode(&bytes[..cut], &grids);
        }
        // Mutated bytes never panic.
        for i in 0..bytes.len().min(64) {
            let mut m = bytes.clone();
            m[i] ^= 0x5A;
            let _ = decode(&m, &grids);
        }
    }
}
