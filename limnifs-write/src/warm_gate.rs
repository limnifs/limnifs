//! Similarity gate for the cross-group warm-start pass (#633).
//!
//! `max-ratio` tries a warm-started stream for every solid group after
//! the first (#557): the group is compressed cold and again with the
//! previous group's canonical prefix view as the LZMA preset
//! dictionary, and the smaller stream wins. The second encode costs
//! roughly one more group encode, which only pays when the two groups
//! share enough plaintext. On silesia (groups mixing unrelated
//! content classes) the pass burned +306 s CPU for 3,276 B; on enwik9
//! (repeated Wikipedia templates across the 64 MiB boundaries) it
//! saved ~141 KB per warm group.
//!
//! This module keeps the warm pass only when the previous group and
//! the current group are similar enough to pay for it. Each group's
//! plaintext is sketched once with 16-byte k-gram hashes sampled at
//! `SAMPLE_TARGET` evenly spaced positions (fixed stride
//! `len / SAMPLE_TARGET`, no randomness, no clock), the sorted unique
//! hashes are intersected with the previous group's, and the shared
//! fraction is scaled by the current group's length:
//!
//! ```text
//! estimated_shared_bytes = shared_samples / current_samples * current_len
//! projected_saving       = estimated_shared_bytes / PROJECTED_SAVING_DIVISOR
//! break_even_saving      = max(1, (prev_len + cur_len) / WARM_WORK_BYTES_PER_SAVING_BYTE)
//! warm start iff projected_saving >= break_even_saving
//! ```
//!
//! Calibration (adjacent group dumps, adaptive stride `len / 4096`:
//! 16 KiB at 64 MiB, 8 KiB at 32 MiB):
//!
//! - Realized warm savings track ~6.4–7.8% of the sketch's shared-byte
//!   estimate: enwik9 saved 1,978,894 B over ~31.0 MB estimated
//!   (6.4%), python 28,284 B over ~415 KB (6.8%), silesia 3,276 B over
//!   ~42 KB (7.8%). `PROJECTED_SAVING_DIVISOR = 8` (12.5%) is the
//!   calibrated ratio, rounded up slightly.
//! - The warm pass costs about one extra group encode, whose work is
//!   linear in the kept prefix view plus the current group
//!   (`omnizip` `compress_with_prefix`: the prefix tail up to the LZMA
//!   dictionary size + the input). A break-even saving of ~16 KiB for
//!   a 64 MiB + 64 MiB pair is 16 KiB per 128 MiB of work, i.e.
//!   `WARM_WORK_BYTES_PER_SAVING_BYTE = 8192`.
//! - Combined: the gate needs estimated shared bytes of
//!   `(prev_len + cur_len) / 1024` (128 KiB for a pair of 64 MiB
//!   groups), and scales linearly with smaller groups (500 B for a
//!   250 KiB + 250 KiB pair).
//!
//! Measured sketch statistics on adjacent group dumps:
//!
//! | corpus | pairs | sample hits | estimated shared | gate |
//! |---|---|---:|---:|---|
//! | enwik9 (64 MiB groups) | 14 | 37–597 | 0.6–10.9 MB | open 14/14 |
//! | silesia (64 MiB groups) | 3 | 1 | 2.7–21 KB | skip 3/3 |
//! | python (32 MiB groups) | 2 | 26–27 | 178–227 KB | open 2/2 |
//! | php (32 MiB groups) | 3 | 11–51 | 65 KB–4.4 MB | open 3/3 |
//! | linux (32 MiB groups) | 38 | 6–332 | 18 KB–4.5 MB | open 36/38 |
//! | gpt2 (32 MiB groups) | 16 | 0–3 | 0–38 KB | skip 16/16 |
//! | whisper-tiny (32 MiB groups) | 4 | 0 | 0 | skip 4/4 |
//!
//! enwik9 keeps every warm group (minimum estimate 609 KB against a
//! 128 KiB threshold, a 4.6× margin); silesia's unrelated groups stay
//! 3.5–6× below it. The sketch only decides whether the warm candidate
//! is *tried*: when the gate opens, the previous group's plaintext is
//! passed through exactly as before, so the warm stream and the
//! cold-vs-warm comparison are byte-identical (#557 output preserved).
//!
//! `LIMNIFS_WARM_GATE` overrides the gate for measurement: unset /
//! `auto` uses the similarity gate; `0` / `off` disables the
//! previous-group warm pass entirely; `1` / `on` bypasses the gate
//! (the legacy #557 always-warm behaviour).

/// k-gram length sampled from each group's plaintext.
pub(crate) const GRAM_LEN: usize = 16;

/// Target number of sampled k-gram positions per group. The stride is
/// `(len / SAMPLE_TARGET).max(1)`, so a 64 MiB group samples ~4,096
/// 16-byte k-grams (16 KiB stride); a group below 8 KiB samples every
/// position.
pub(crate) const SAMPLE_TARGET: usize = 4096;

/// Share of the sketch's estimated shared plaintext bytes expected to
/// show up as compressed-stream saving (calibrated at 6.4–7.8%).
pub(crate) const PROJECTED_SAVING_DIVISOR: u64 = 8;

/// Bytes of warm-encode work (previous prefix-view bytes + current
/// group bytes) per byte of break-even saving: a 64 MiB + 64 MiB pair
/// breaks even at 16 KiB of saved output.
pub(crate) const WARM_WORK_BYTES_PER_SAVING_BYTE: u64 = 8192;

/// Environment knob overriding the similarity gate.
pub(crate) const WARM_GATE_ENV: &str = "LIMNIFS_WARM_GATE";

/// How the previous-group warm pass is gated for a write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WarmGateMode {
    /// Similarity gate (default): warm only when the projected saving
    /// exceeds the break-even.
    Auto,
    /// Always try the warm pass (legacy #557 behaviour).
    Always,
    /// Never try the previous-group warm pass (cold-only).
    Never,
}

/// The gate mode named by `LIMNIFS_WARM_GATE` (read once per solid
/// pass). Unset, empty, or unrecognised values fall back to [`Auto`]:
/// `0`/`off`/`false`/`never` disable the warm pass, `1`/`on`/`true`/
/// `always` bypass the gate.
pub(crate) fn mode_from_env() -> WarmGateMode {
    std::env::var(WARM_GATE_ENV)
        .ok()
        .map_or(WarmGateMode::Auto, |raw| parse_mode(&raw))
}

fn parse_mode(raw: &str) -> WarmGateMode {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "off" | "false" | "no" | "never" => WarmGateMode::Never,
        "1" | "on" | "true" | "yes" | "always" => WarmGateMode::Always,
        _ => WarmGateMode::Auto,
    }
}

/// Deterministic content sketch of one solid group's plaintext.
///
/// `hashes` is the sorted, deduplicated set of 64-bit hashes of the
/// 16-byte k-grams at the sampled positions; duplicates (long runs of
/// one k-gram) collapse so a shared zero-fill run cannot dominate the
/// estimate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sketch {
    hashes: Vec<u64>,
    plaintext_len: usize,
}

impl Sketch {
    /// Sketch `data`: hash the 16-byte k-gram at positions
    /// `0, stride, 2*stride, ...` with `stride = max(1, len / 4096)`,
    /// then sort and deduplicate. A pure function of the bytes.
    pub(crate) fn build(data: &[u8]) -> Self {
        let mut hashes = Vec::new();
        if data.len() >= GRAM_LEN {
            let stride = (data.len() / SAMPLE_TARGET).max(1);
            let span = data.len() - GRAM_LEN;
            let mut pos = 0usize;
            loop {
                let gram: [u8; GRAM_LEN] = data[pos..pos + GRAM_LEN]
                    .try_into()
                    .expect("k-gram slice is GRAM_LEN bytes");
                hashes.push(gram_hash(&gram));
                match pos.checked_add(stride) {
                    Some(next) if next <= span => pos = next,
                    _ => break,
                }
            }
            hashes.sort_unstable();
            hashes.dedup();
        }
        Self {
            hashes,
            plaintext_len: data.len(),
        }
    }

    /// Number of distinct sampled k-grams in the sketch.
    #[cfg(test)]
    fn sample_count(&self) -> usize {
        self.hashes.len()
    }

    /// Number of distinct sampled k-grams shared with `other`.
    fn shared_samples(&self, other: &Sketch) -> usize {
        let (a, b) = (&self.hashes, &other.hashes);
        let (mut i, mut j, mut n) = (0usize, 0usize, 0usize);
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    n += 1;
                    i += 1;
                    j += 1;
                }
            }
        }
        n
    }

    /// Directional shared-bytes estimate: the fraction of `self`'s
    /// distinct sampled k-grams present in `other`, scaled by `self`'s
    /// plaintext length.
    pub(crate) fn estimated_shared_bytes(&self, other: &Sketch) -> u64 {
        if self.hashes.is_empty() || self.plaintext_len == 0 {
            return 0;
        }
        let shared = u64::try_from(self.shared_samples(other)).unwrap_or(u64::MAX);
        let samples = u64::try_from(self.hashes.len()).unwrap_or(u64::MAX);
        let len = u64::try_from(self.plaintext_len).unwrap_or(u64::MAX);
        shared.saturating_mul(len) / samples.max(1)
    }
}

/// True when the previous group and the current group are similar
/// enough for the warm pass to pay for itself (see the module docs
/// for the calibration).
pub(crate) fn should_warm(previous: &Sketch, current: &Sketch) -> bool {
    let estimated_shared = current.estimated_shared_bytes(previous);
    let projected_saving = estimated_shared / PROJECTED_SAVING_DIVISOR;
    let work = u64::try_from(previous.plaintext_len)
        .unwrap_or(u64::MAX)
        .saturating_add(u64::try_from(current.plaintext_len).unwrap_or(u64::MAX));
    let break_even = (work / WARM_WORK_BYTES_PER_SAVING_BYTE).max(1);
    projected_saving >= break_even
}

/// 64-bit hash of a 16-byte k-gram: fold the two little-endian words
/// and finish with the splitmix64 finalizer (fixed constants, portable,
/// no `std` hasher random state).
fn gram_hash(gram: &[u8; GRAM_LEN]) -> u64 {
    let lo = u64::from_le_bytes(gram[..8].try_into().expect("8-byte half"));
    let hi = u64::from_le_bytes(gram[8..].try_into().expect("8-byte half"));
    mix64(lo ^ hi.rotate_left(32))
}

fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic pseudo-random bytes (xorshift64).
    fn noise(seed: u64, len: usize) -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(u8::try_from((state >> 24) & 0xFF).expect("byte"));
        }
        out
    }

    #[test]
    fn identical_plaintext_is_fully_shared() {
        let a = noise(1, 1 << 20);
        let b = a.clone();
        let sa = Sketch::build(&a);
        let sb = Sketch::build(&b);
        assert_eq!(sa, sb, "identical bytes sketch identically");
        assert_eq!(sb.estimated_shared_bytes(&sa), a.len() as u64);
        assert!(should_warm(&sa, &sb), "identical groups open the gate");
    }

    #[test]
    fn disjoint_plaintext_shares_nothing() {
        let a = noise(2, 1 << 20);
        let b = noise(3, 1 << 20);
        let sa = Sketch::build(&a);
        let sb = Sketch::build(&b);
        assert_eq!(sb.estimated_shared_bytes(&sa), 0);
        assert!(!should_warm(&sa, &sb), "disjoint groups close the gate");
    }

    #[test]
    fn sketch_is_deterministic() {
        let data = noise(4, 300_000);
        let first = Sketch::build(&data);
        let second = Sketch::build(&data);
        assert_eq!(first, second);
        assert_eq!(first.hashes, second.hashes);
    }

    #[test]
    fn sample_count_is_bounded() {
        for len in [64usize, 4096, 8191, 8192, 100_000, 1 << 20] {
            let s = Sketch::build(&noise(5, len));
            assert!(
                s.sample_count() <= 2 * SAMPLE_TARGET,
                "len {len} produced {} samples",
                s.sample_count()
            );
            assert!(s.sample_count() > 0, "len {len} sampled nothing");
        }
        // A constant group collapses to one distinct k-gram.
        let constant = Sketch::build(&vec![0u8; 1 << 20]);
        assert_eq!(constant.sample_count(), 1);
    }

    #[test]
    fn shared_quarter_opens_the_gate() {
        // Two 1 MiB groups sharing their first 256 KiB at the same
        // offsets: the estimated shared bytes land on the copied
        // region and the gate opens.
        const LEN: usize = 1 << 20;
        let a = noise(6, LEN);
        let mut b = noise(7, LEN);
        b[..LEN / 4].copy_from_slice(&a[..LEN / 4]);
        let sa = Sketch::build(&a);
        let sb = Sketch::build(&b);
        let estimated = sb.estimated_shared_bytes(&sa);
        let expected = (LEN / 4) as u64;
        assert!(
            estimated.abs_diff(expected) <= expected / 4,
            "estimated shared {estimated} B should be near {expected} B"
        );
        assert!(should_warm(&sa, &sb), "shared content opens the gate");
    }

    #[test]
    fn repeated_shared_boilerplate_opens_the_gate() {
        // Two 1 MiB groups that share a diverse 256-byte boilerplate
        // block every 2 KiB (12.5% of the plaintext) among independent
        // noise: separate shared k-grams, not one repeated pattern.
        const LEN: usize = 1 << 20;
        const BLOCK: usize = 256;
        const PERIOD: usize = 2048;
        let boilerplate = noise(8, (LEN / PERIOD) * BLOCK);
        let mut a = noise(9, LEN);
        let mut b = noise(10, LEN);
        for (j, off) in (0..LEN).step_by(PERIOD).enumerate() {
            let block = &boilerplate[j * BLOCK..(j + 1) * BLOCK];
            a[off..off + BLOCK].copy_from_slice(block);
            b[off..off + BLOCK].copy_from_slice(block);
        }
        let sa = Sketch::build(&a);
        let sb = Sketch::build(&b);
        let estimated = sb.estimated_shared_bytes(&sa);
        let expected = (LEN / PERIOD * BLOCK) as u64;
        assert!(
            estimated >= expected / 2 && estimated <= expected * 2,
            "estimated shared {estimated} B should be near {expected} B"
        );
        assert!(should_warm(&sa, &sb), "shared boilerplate opens the gate");
    }

    #[test]
    fn a_single_tiny_shared_block_stays_below_the_gate() {
        // Two 1 MiB groups sharing one 16-byte k-gram: the projected
        // saving (a few dozen bytes) is far below the 256-byte
        // break-even of a 2 MiB pair.
        let mut a = noise(11, 1 << 20);
        let mut b = noise(12, 1 << 20);
        let shared = noise(13, 16);
        a[0..16].copy_from_slice(&shared);
        b[0..16].copy_from_slice(&shared);
        let sa = Sketch::build(&a);
        let sb = Sketch::build(&b);
        let estimated = sb.estimated_shared_bytes(&sa);
        assert!(
            estimated <= 1024,
            "a 16-byte share estimates ~256 B, got {estimated}"
        );
        assert!(
            !should_warm(&sa, &sb),
            "a tiny share must not pay for a warm pass"
        );
    }

    #[test]
    fn tiny_and_empty_inputs_never_open() {
        assert!(!should_warm(&Sketch::build(&[]), &Sketch::build(&[])));
        assert!(!should_warm(
            &Sketch::build(b"short"),
            &Sketch::build(b"short")
        ));
        let a = Sketch::build(b"0123456789abcdef");
        let b = Sketch::build(b"0123456789abcdef");
        assert_eq!(a, b);
        assert!(
            should_warm(&a, &b),
            "a shared 16-byte group is fully shared"
        );
    }

    #[test]
    fn parse_mode_reads_the_env_overrides() {
        assert_eq!(parse_mode(""), WarmGateMode::Auto);
        assert_eq!(parse_mode("auto"), WarmGateMode::Auto);
        assert_eq!(parse_mode("weird"), WarmGateMode::Auto);
        assert_eq!(parse_mode("0"), WarmGateMode::Never);
        assert_eq!(parse_mode("off"), WarmGateMode::Never);
        assert_eq!(parse_mode(" FALSE "), WarmGateMode::Never);
        assert_eq!(parse_mode("1"), WarmGateMode::Always);
        assert_eq!(parse_mode("on"), WarmGateMode::Always);
        assert_eq!(parse_mode("Always"), WarmGateMode::Always);
    }
}
