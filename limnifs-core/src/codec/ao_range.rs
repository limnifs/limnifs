//! Adaptive order-0 range coder — the entropy stage of the
//! fine-random-access LZ (`ao-lz`). Canonical LZMA-style carryless
//! formulation: a 64-bit `low` register (carry lives above bit 32), a
//! 32-bit `range`, an `0x00` pad byte at the head of the stream, and
//! per-symbol adaptive frequencies. Integer-only, deterministic.

pub const SYMBOLS: usize = 256 + 1; // 256 byte values + EOF
pub const EOF_SYMBOL: u16 = 256;

const TOP: u32 = 1 << 24;

/// Adaptive frequency model over [`SYMBOLS`]. Frequencies start at 1
/// and halve when the total crosses [`TOP`], so adaptation never
/// overflows and recent symbols keep influence.
pub struct Model {
    freq: [u32; SYMBOLS],
    cumulative: [u32; SYMBOLS + 1],
    total: u32,
}

impl Model {
    #[must_use]
    pub fn new() -> Self {
        let mut freq = [0u32; SYMBOLS];
        freq.fill(1);
        let mut cumulative = [0u32; SYMBOLS + 1];
        for i in 0..SYMBOLS {
            cumulative[i + 1] = cumulative[i] + freq[i];
        }
        Self {
            freq,
            cumulative,
            total: u32::try_from(SYMBOLS).expect("SYMBOLS fits u32"),
        }
    }

    /// Cumulative low/high bounds and the symbol's frequency.
    #[must_use]
    pub fn range(&self, symbol: usize) -> (u32, u32, u32) {
        (
            self.cumulative[symbol],
            self.cumulative[symbol + 1],
            self.freq[symbol],
        )
    }

    /// Symbol whose cumulative range contains `scaled_value`.
    #[must_use]
    pub fn symbol_for(&self, scaled_value: u32) -> usize {
        let mut lo = 0usize;
        let mut hi = SYMBOLS;
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if self.cumulative[mid] <= scaled_value {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        lo
    }

    /// Bump one symbol's count, rescaling when the total grows too big.
    pub fn update(&mut self, symbol: usize) {
        self.freq[symbol] += 1;
        self.total += 1;
        for i in symbol + 1..=SYMBOLS {
            self.cumulative[i] += 1;
        }
        if self.total > TOP {
            self.total = 0;
            let mut acc = 0u32;
            for i in 0..SYMBOLS {
                self.freq[i] = self.freq[i].div_ceil(2).max(1);
                acc += self.freq[i];
                self.cumulative[i + 1] = acc;
            }
            self.total = acc;
        }
    }
}

impl Default for Model {
    fn default() -> Self {
        Self::new()
    }
}

/// LZMA-style range encoder.
pub struct Encoder {
    low: u64,
    range: u32,
    cache: u8,
    cache_size: u64,
    out: Vec<u8>,
}

impl Encoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            low: 0,
            range: u32::MAX,
            cache: 0,
            cache_size: 1,
            out: Vec::new(),
        }
    }

    /// Canonical shift: bytes emerge oldest-first; carries accumulate
    /// in `low`'s bits above 32 and propagate into the first non-FF
    /// pending byte.
    fn shift_low(&mut self) {
        if (self.low as u32) < 0xFF00_0000 || (self.low >> 32) != 0 {
            let carry = (self.low >> 32) as u8;
            let mut temp = self.cache;
            loop {
                self.out.push(temp.wrapping_add(carry));
                self.cache_size -= 1;
                if self.cache_size == 0 {
                    break;
                }
                temp = 0xFF;
            }
            self.cache = (self.low >> 24) as u8;
        }
        self.cache_size += 1;
        self.low = (self.low << 8) & 0xFFFF_FFFF;
        self.range <<= 8;
    }

    /// # Panics
    ///
    /// Cannot panic: `low_freq <= total` is a model invariant, so the
    /// `range_by_total * low_freq` product always fits in `u32`.
    pub fn encode(&mut self, model: &mut Model, symbol: usize) {
        let (low_freq, _high_freq, freq) = model.range(symbol);
        let range_by_total = u64::from(self.range) / u64::from(model.total);
        self.low += range_by_total * u64::from(low_freq);
        self.range = u32::try_from(range_by_total * u64::from(freq)).expect("product fits u32");
        model.update(symbol);
        while self.range < TOP {
            self.shift_low();
        }
    }

    /// Debug probe for differential tracing (not part of the API).
    #[doc(hidden)]
    #[must_use]
    pub fn debug_state(&self) -> (u64, u32, u8, u64) {
        (self.low, self.range, self.cache, self.cache_size)
    }

    /// Finish the stream: flush every pending byte.
    #[must_use]
    pub fn finish(mut self) -> Vec<u8> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.out
    }
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

/// Mirror of [`Encoder`]. The stream's first byte is the encoder's
/// always-zero initial cache; `new` skips it before priming `code`.
pub struct Decoder<'a> {
    range: u32,
    code: u32,
    input: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    #[must_use]
    pub fn new(input: &'a [u8]) -> Self {
        let mut d = Self {
            range: u32::MAX,
            code: 0,
            input,
            pos: 1, // skip the pad byte
        };
        for _ in 0..4 {
            d.next_byte_into_code();
        }
        d
    }

    /// Debug probe for differential tracing (not part of the API).
    #[doc(hidden)]
    #[must_use]
    pub fn debug_state(&self) -> (u32, u32, usize) {
        (self.code, self.range, self.pos)
    }

    fn next_byte_into_code(&mut self) {
        let byte = u32::from(self.input.get(self.pos).copied().unwrap_or(0));
        self.pos += 1;
        self.code = (self.code << 8) | byte;
    }

    pub fn decode(&mut self, model: &mut Model) -> Option<usize> {
        // Mirror of the encoder's division; `range >= TOP > total`
        // holds at every symbol boundary, so the quotient is >= 1.
        let range_by_total = u32::try_from(u64::from(self.range) / u64::from(model.total)).ok()?;
        let scaled = self.code / range_by_total;
        let symbol = model.symbol_for(scaled);
        let (low_freq, _high_freq, freq) = model.range(symbol);
        self.code -= range_by_total * low_freq;
        self.range = range_by_total * freq;
        model.update(symbol);
        while self.range < TOP {
            self.next_byte_into_code();
            self.range <<= 8;
        }
        Some(symbol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(data: &[u8]) {
        let mut model = Model::new();
        let mut enc = Encoder::new();
        for &b in data {
            enc.encode(&mut model, usize::from(b));
        }
        enc.encode(&mut model, usize::from(EOF_SYMBOL));
        let encoded = enc.finish();

        let mut model = Model::new();
        let mut dec = Decoder::new(&encoded);
        let mut out = Vec::with_capacity(data.len());
        while let Some(symbol) = dec.decode(&mut model) {
            if symbol == usize::from(EOF_SYMBOL) {
                break;
            }
            out.push(u8::try_from(symbol).expect("byte"));
        }
        assert_eq!(out, data, "round trip");
    }

    #[test]
    fn round_trips_text() {
        round_trip(
            b"the quick brown fox jumps over the lazy dog."
                .repeat(40)
                .as_slice(),
        );
    }

    #[test]
    fn round_trips_binary() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + (i >> 8)) as u8).collect();
        round_trip(&data);
    }

    #[test]
    fn round_trips_empty() {
        round_trip(b"");
    }

    #[test]
    fn round_trips_all_byte_values() {
        let data: Vec<u8> = (0..=255u16)
            .map(|b| b as u8)
            .chain((0..2000).map(|i| (i * 31) as u8))
            .collect();
        round_trip(&data);
    }

    #[test]
    fn compresses_redundant_input() {
        let data = b"A".repeat(4000);
        let mut model = Model::new();
        let mut enc = Encoder::new();
        for &b in &data {
            enc.encode(&mut model, usize::from(b));
        }
        enc.encode(&mut model, usize::from(EOF_SYMBOL));
        let encoded = enc.finish();
        assert!(
            encoded.len() * 4 < data.len(),
            "4000 identical bytes must collapse ({} B -> {} B)",
            data.len(),
            encoded.len()
        );
    }
}
