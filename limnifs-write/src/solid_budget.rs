//! Memory budget for the solid-group compression pass (#544).
//!
//! `apply_solid_groups` compresses every group in one work-stealing
//! parallel pass, so peak RSS scales with `cores × (dictionary + group
//! plaintext)`: one BT4 match finder per rayon thread, each holding two
//! `u32` tree entries per dictionary byte (8 B per dictionary byte — a
//! 64 MiB dictionary is 512 MiB of `son` table alone) plus the group's
//! plaintext and output. On a 10-core host that is linux 6.65 → 9.8 GB
//! and enwik9 5.76 → 9.0 GB when the groups grew to 64 MiB.
//!
//! `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` caps how many group encoders
//! run at once. It bounds concurrency only — results are still
//! re-sequenced by group order, so the output bytes are unchanged.
//! `RAYON_NUM_THREADS` stays the manual override (it bounds the whole
//! process, not just this pass).
//!
//! # Per-group byte budget (#663)
//!
//! The gate is a byte budget, not a fixed encoder count: each encoder
//! acquires its own estimate ([`solid_encoder_estimate_bytes`]) for the
//! dictionary its class actually uses — a weight-class group keeps the
//! LZMA default 16 MiB dictionary, while a text-class group uses the
//! profile's dictionary (64 MiB for `max-ratio`) — and the group's own
//! plaintext length. Weight groups therefore no longer reserve as much
//! as text groups, so a mixed corpus admits more encoders at the same
//! budget (and the estimate tracks the real encoder footprint). One
//! encoder is always admitted, even when a single estimate exceeds the
//! whole budget.
//!
//! When the knob is unset the budget follows the machine: half of the
//! installed RAM, clamped to `2..=8 GiB` (#553). A fixed 8 GiB default
//! admitted 11 encoders on every host — 9 GB of peak RSS on a 10-core
//! machine, more than a 16 GB laptop can spare.

/// Budget ceiling: 8 GiB, also the default when the installed RAM
/// cannot be read.
pub(crate) const DEFAULT_MEMORY_BUDGET_MIB: u64 = 8192;

/// Floor of the RAM-derived default: below this the pass would hold a
/// single encoder on hosts that still have room for more.
pub(crate) const MIN_AUTO_BUDGET_MIB: u64 = 2048;

/// Environment knob: the solid-group pass's memory budget in MiB.
/// Empty, unset, non-numeric, or zero falls back to the RAM-derived
/// default.
pub(crate) const MEMORY_BUDGET_ENV: &str = "LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB";

/// The LZMA default dictionary (`LzmaOptions::default().dict_size`),
/// which a `xz_dict_mb` of 0 selects — the floor of the pass's
/// dictionary size.
pub(crate) const LZMA_DEFAULT_DICT_MIB: u32 = 16;

/// Serializes tests that mutate process-global environment variables.
#[cfg(test)]
pub(crate) fn env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const MIB: usize = 1024 * 1024;

/// The pass's memory budget in bytes, read once per pass.
pub(crate) fn memory_budget_bytes() -> usize {
    let mib = std::env::var_os(MEMORY_BUDGET_ENV)
        .and_then(|raw| raw.to_str().and_then(|s| s.trim().parse::<u64>().ok()))
        .filter(|mib| *mib > 0)
        .unwrap_or_else(default_budget_mib);
    usize::try_from(mib.saturating_mul(1024 * 1024)).unwrap_or(usize::MAX)
}

/// The budget when the knob is unset: half of the installed RAM,
/// clamped to `MIN_AUTO_BUDGET_MIB..=DEFAULT_MEMORY_BUDGET_MIB`; the
/// ceiling when the RAM cannot be read.
pub(crate) fn default_budget_mib() -> u64 {
    total_memory_bytes().map_or(DEFAULT_MEMORY_BUDGET_MIB, auto_budget_mib)
}

/// Half of `total_bytes` in MiB, clamped to the floor and ceiling.
pub(crate) fn auto_budget_mib(total_bytes: u64) -> u64 {
    (total_bytes / 2 / (1024 * 1024)).clamp(MIN_AUTO_BUDGET_MIB, DEFAULT_MEMORY_BUDGET_MIB)
}

/// Installed RAM in bytes (`sysconf(_SC_PHYS_PAGES) × sysconf(_SC_PAGE_SIZE)`).
#[cfg(unix)]
pub(crate) fn total_memory_bytes() -> Option<u64> {
    #[allow(unsafe_code)]
    // SAFETY: `sysconf` is a libc property query taking an integer
    // constant and touching no memory owned by the caller; both calls
    // are async-signal-safe and have no preconditions.
    let (pages, page_size) = unsafe {
        (
            libc::sysconf(libc::_SC_PHYS_PAGES),
            libc::sysconf(libc::_SC_PAGE_SIZE),
        )
    };
    match (u64::try_from(pages), u64::try_from(page_size)) {
        (Ok(pages), Ok(page_size)) if pages > 0 && page_size > 0 => {
            Some(pages.saturating_mul(page_size))
        }
        _ => None,
    }
}

/// No libc `sysconf` on this platform: the budget keeps its ceiling.
#[cfg(not(unix))]
pub(crate) fn total_memory_bytes() -> Option<u64> {
    None
}

/// Conservative bytes resident per concurrently-running group encoder.
///
/// Fitted from measured peak RSS (see `docs/benchmark-scorecard.md`,
/// "max-ratio memory-bounded solid-group pass — 2026-12-27"). The BT4
/// `son` table alone is 8 B per dictionary byte and dominates; the
/// marginal cost measured on linux at a 64 MiB dictionary and group is
/// **0.58 GB per encoder** (9.09 GB at 10 encoders → 5.00 GB at 3), while
/// this model gives 0.81 GB. It deliberately over-predicts rather than
/// fitting tightly: an under-prediction silently reintroduces the
/// unbounded peak this module exists to remove, and the extra headroom
/// costs nothing on a 10-core host (the default budget admits 11
/// encoders either way).
pub(crate) fn solid_encoder_estimate_bytes(dict_bytes: usize, group_bytes: usize) -> usize {
    // 8 B per dictionary byte is the BT4 `son` table (`2 × u32` per
    // cyclic position, `dict_size.max(4096)` entries); the extra 2 B
    // covers the hash table and the LZMA probability models.
    const PER_DICT_BYTE: usize = 10;
    // The group plaintext plus the encoder's copy of the window.
    const PER_GROUP_BYTE: usize = 2;
    // Probability models, range coder, output buffer.
    const FIXED: usize = 8 * MIB;
    dict_bytes
        .saturating_mul(PER_DICT_BYTE)
        .saturating_add(group_bytes.saturating_mul(PER_GROUP_BYTE))
        .saturating_add(FIXED)
}

/// The encoded-byte budget for one group encoder: the dictionary its
/// class actually uses (`LZMA_DEFAULT_DICT_MIB` for weight-class groups,
/// the profile's `xz_dict_mb` — floored at the LZMA default — otherwise)
/// and the group's plaintext length.
pub(crate) fn group_encoder_estimate_bytes(
    weight_class: bool,
    profile_dict_mib: u32,
    group_plaintext_bytes: usize,
) -> usize {
    let dict_mib = if weight_class {
        LZMA_DEFAULT_DICT_MIB
    } else {
        profile_dict_mib.max(LZMA_DEFAULT_DICT_MIB)
    };
    let dict_bytes = usize::try_from(dict_mib)
        .unwrap_or(usize::MAX)
        .saturating_mul(MIB);
    solid_encoder_estimate_bytes(dict_bytes, group_plaintext_bytes)
}

/// Byte-budget gate over the solid-group pass: the estimates of the
/// encoders inside it at any moment sum to at most `budget` (the first
/// encoder is always admitted, even when its own estimate exceeds the
/// budget).
///
/// A gate rather than a smaller rayon pool: the pass stays on the global
/// pool, so no threads are created, nothing changes when the budget does
/// not bind, and rayon's work stealing is untouched (fixed batches would
/// bring back #386's per-batch barrier). Parking a worker on the gate is
/// safe because the pass is the only rayon work in flight — the metadata
/// blob compresses on a `std` thread — so no parked worker ever holds
/// work another one needs.
pub(crate) struct ByteBudgetGate {
    budget: usize,
    held: std::sync::Mutex<usize>,
    released: std::sync::Condvar,
}

impl ByteBudgetGate {
    pub(crate) fn new(budget: usize) -> Self {
        Self {
            budget,
            held: std::sync::Mutex::new(0),
            released: std::sync::Condvar::new(),
        }
    }

    /// Block until `need` more budget bytes fit. The guard releases its
    /// reservation on drop, so a panicking encoder cannot leak it.
    pub(crate) fn acquire(&self, need: usize) -> BudgetGuard<'_> {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Admit while the reserved total is still below the budget: the
        // encoder that crosses it still enters (as the pre-#663 count
        // limit did with `budget.div_ceil(per_encoder)`), and the next
        // one waits until a reservation is released.
        while *held > 0 && *held >= self.budget {
            held = self
                .released
                .wait(held)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *held = held.saturating_add(need);
        BudgetGuard { gate: self, need }
    }
}

/// One held encoder reservation; released on drop.
pub(crate) struct BudgetGuard<'a> {
    gate: &'a ByteBudgetGate,
    need: usize,
}

impl Drop for BudgetGuard<'_> {
    fn drop(&mut self) {
        let mut held = self
            .gate
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *held = held.saturating_sub(self.need);
        drop(held);
        self.gate.released.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: usize = 1024 * MIB;

    #[test]
    fn byte_gate_admits_until_the_budget_binds() {
        let gate = ByteBudgetGate::new(3 * 1_000);
        let a = gate.acquire(1_000);
        let b = gate.acquire(1_000);
        let c = gate.acquire(1_000);
        // A fourth reservation of 1000 must wait: spawn a thread that
        // releases one slot and check it then proceeds.
        let handle = std::thread::scope(|scope| {
            let gate_ref = &gate;
            let waiter = scope.spawn(move || {
                let d = gate_ref.acquire(1_000);
                d.need
            });
            std::thread::sleep(std::time::Duration::from_millis(20));
            drop(a);
            waiter.join().expect("waiter joins")
        });
        assert_eq!(handle, 1_000);
        drop(b);
        drop(c);
    }

    #[test]
    fn byte_gate_always_admits_the_first_encoder() {
        let gate = ByteBudgetGate::new(1);
        let _only = gate.acquire(usize::MAX / 2);
    }

    #[test]
    fn per_group_estimate_follows_the_class_dictionary() {
        // Weight-class groups keep the 16 MiB LZMA default; text-class
        // groups use the profile's dictionary (64 MiB for max-ratio).
        let weight = group_encoder_estimate_bytes(true, 64, 64 * MIB);
        let text = group_encoder_estimate_bytes(false, 64, 64 * MIB);
        assert!(weight < text, "weight estimate {weight} < text {text}");
        assert_eq!(weight, group_encoder_estimate_bytes(true, 16, 64 * MIB));
        assert_eq!(
            group_encoder_estimate_bytes(false, 0, 64 * MIB),
            group_encoder_estimate_bytes(false, LZMA_DEFAULT_DICT_MIB, 64 * MIB),
            "a zero profile dictionary floors at the LZMA default"
        );
        // A partial group plaintext is charged its own length.
        let small = group_encoder_estimate_bytes(false, 64, 8 * MIB);
        assert!(small < text);
    }

    #[test]
    fn estimate_grows_with_dictionary_and_group() {
        let small = solid_encoder_estimate_bytes(16 * MIB, 16 * MIB);
        let wide_dict = solid_encoder_estimate_bytes(64 * MIB, 16 * MIB);
        let wide_group = solid_encoder_estimate_bytes(16 * MIB, 64 * MIB);
        assert!(
            wide_dict > small,
            "a wider dictionary must cost more: {wide_dict} vs {small}"
        );
        assert!(
            wide_group > small,
            "a larger group must cost more: {wide_group} vs {small}"
        );
        // The BT4 `son` table alone is 8 B per dictionary byte; the
        // estimate has to stay above it or it under-predicts.
        assert!(
            solid_encoder_estimate_bytes(64 * MIB, 0) > 8 * 64 * MIB,
            "the estimate must cover the BT4 son table"
        );
        // …and above the group plaintext the pass holds per encoder.
        assert!(
            solid_encoder_estimate_bytes(0, 64 * MIB) > 64 * MIB,
            "the estimate must cover the group plaintext"
        );
    }

    #[test]
    fn estimate_saturates_rather_than_wrapping() {
        let huge = solid_encoder_estimate_bytes(usize::MAX, usize::MAX);
        assert_eq!(huge, usize::MAX, "saturation, not wrap-around");
        assert_eq!(
            group_encoder_estimate_bytes(false, u32::MAX, usize::MAX),
            usize::MAX,
            "an unsatisfiable estimate saturates"
        );
    }

    #[test]
    fn auto_budget_is_half_the_ram_between_the_floor_and_the_ceiling() {
        let gib = 1024 * 1024 * 1024u64;
        assert_eq!(
            auto_budget_mib(0),
            MIN_AUTO_BUDGET_MIB,
            "no reading → the floor"
        );
        assert_eq!(
            auto_budget_mib(2 * gib),
            MIN_AUTO_BUDGET_MIB,
            "a 2 GiB host sits at the floor"
        );
        assert_eq!(
            auto_budget_mib(4 * gib),
            MIN_AUTO_BUDGET_MIB,
            "a 4 GiB host gets 2 GiB"
        );
        assert_eq!(auto_budget_mib(8 * gib), 4096, "an 8 GiB host gets 4 GiB");
        assert_eq!(auto_budget_mib(12 * gib), 6144, "a 12 GiB host gets 6 GiB");
        assert_eq!(
            auto_budget_mib(16 * gib),
            DEFAULT_MEMORY_BUDGET_MIB,
            "a 16 GiB host hits the ceiling"
        );
        assert_eq!(
            auto_budget_mib(u64::MAX),
            DEFAULT_MEMORY_BUDGET_MIB,
            "saturation at the ceiling, never a wrap"
        );
    }

    #[test]
    fn default_budget_stays_inside_the_clamp_on_this_host() {
        let mib = default_budget_mib();
        assert!(
            (MIN_AUTO_BUDGET_MIB..=DEFAULT_MEMORY_BUDGET_MIB).contains(&mib),
            "the RAM-derived default {mib} MiB left the clamp"
        );
        if let Some(total) = total_memory_bytes() {
            assert_eq!(
                mib,
                auto_budget_mib(total),
                "the default must follow the installed RAM"
            );
        }
    }

    #[test]
    fn budget_env_parses_mib_and_falls_back_on_invalid_values() {
        // Environment variables are process-global: hold the lock so a
        // concurrent test cannot observe a half-written value.
        let _guard = crate::solid_budget::env_lock();
        std::env::remove_var(MEMORY_BUDGET_ENV);
        let default_mib = usize::try_from(default_budget_mib()).unwrap();
        assert_eq!(
            memory_budget_bytes() / MIB,
            default_mib,
            "unset → the RAM-derived default"
        );

        std::env::set_var(MEMORY_BUDGET_ENV, "2048");
        assert_eq!(memory_budget_bytes(), 2 * GIB, "a numeric value is MiB");

        std::env::set_var(MEMORY_BUDGET_ENV, "  4096 ");
        assert_eq!(
            memory_budget_bytes(),
            4 * GIB,
            "surrounding space is trimmed"
        );

        for invalid in ["", "0", "abc", "-1", "1.5", "99999999999999999999"] {
            std::env::set_var(MEMORY_BUDGET_ENV, invalid);
            assert_eq!(
                memory_budget_bytes() / MIB,
                default_mib,
                "{invalid:?} must fall back to the default"
            );
        }
        std::env::remove_var(MEMORY_BUDGET_ENV);
    }
}
