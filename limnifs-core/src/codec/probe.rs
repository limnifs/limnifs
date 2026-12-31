//! Deterministic bounded sampling for tournament candidate probes (#663).
//!
//! The ratio-tier solid-group tournament can try several expensive
//! encoders on one group (`xml-xform`'s up to three xz candidates,
//! `shuffle+xz`'s xz pass, `zstd-19`). A full encode of every candidate
//! is what made `max-ratio` create CPU 537 s on gpt2 after the 0.4
//! transform wave: weight groups paid for a raw xz pass and a shuffled
//! xz pass even though the probe shows one candidate clearly ahead.
//!
//! The probes here are **pure functions of the bytes** — no clock, no
//! randomness, no thread count — so the writer stays reproducible: a
//! candidate is skipped only when a bounded deterministic sample says it
//! is clearly behind the sample's leader, and the candidates that are
//! encoded in full get exactly the tunables and input the unprobed
//! tournament would have given them. When the probe ranks the same
//! candidate first as the full comparison, the output is byte-identical.
//!
//! `LIMNIFS_TOURNAMENT_PROBE=0` (also `off`/`false`/`no`/`never`, case-
//! insensitive, surrounding whitespace ignored) disables every probe and
//! restores the full-tournament behaviour for measurement and bisection;
//! unset or any other value keeps the probes on.

/// Environment knob disabling the deterministic candidate probes.
/// Unset, empty, or any value other than the explicit false spellings
/// below keeps the probes enabled.
pub const PROBE_ENV: &str = "LIMNIFS_TOURNAMENT_PROBE";

/// True when `LIMNIFS_TOURNAMENT_PROBE` explicitly disables the probes
/// (`0`, `off`, `false`, `no`, `never`, case-insensitive).
#[must_use]
pub fn disabled_from_env() -> bool {
    std::env::var_os(PROBE_ENV)
        .and_then(|raw| raw.to_str().map(str::to_owned))
        .is_some_and(|raw| is_disabled_value(&raw))
}

/// Parse one `LIMNIFS_TOURNAMENT_PROBE` value: only the explicit false
/// spellings disable the probes; everything else keeps them on.
#[must_use]
pub fn is_disabled_value(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "off" | "false" | "no" | "never"
    )
}

/// A deterministic bounded sample of `data`: `windows` evenly spaced
/// windows of `bytes / windows` bytes, concatenated in ascending offset
/// order.
///
/// Window `i` starts at `i * (len - window) / (windows - 1)`, so the
/// sample spans the whole input (first window at offset 0, last window
/// ending at the input's end) and is a pure function of `(data, bytes,
/// windows)`. Small inputs (`data.len() <= bytes`, `bytes == 0`,
/// `windows < 2`, or a zero-width window) return `data` unchanged —
/// the probe then equals a full encode and can never misrank.
#[must_use]
pub fn sample(data: &[u8], bytes: usize, windows: usize) -> Vec<u8> {
    if bytes == 0 || windows < 2 || data.len() <= bytes {
        return data.to_vec();
    }
    let window = bytes / windows;
    if window == 0 || data.len() <= window {
        return data.to_vec();
    }
    let span = data.len() - window;
    let mut out = Vec::with_capacity(window * windows);
    for i in 0..windows {
        let start = i * span / (windows - 1);
        out.extend_from_slice(&data[start..start + window]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ramp(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn sample_is_deterministic_and_bounded() {
        let data = ramp(10_000);
        let a = sample(&data, 1_000, 8);
        let b = sample(&data, 1_000, 8);
        assert_eq!(a, b, "the sample is a pure function of the input");
        assert_eq!(a.len(), 1_000, "sample size is bytes rounded to windows");
    }

    #[test]
    fn sample_spans_first_and_last_windows() {
        let data = ramp(10_000);
        let s = sample(&data, 800, 8);
        assert_eq!(&s[..100], &data[..100], "first window starts at 0");
        assert_eq!(
            &s[700..],
            &data[9_900..10_000],
            "last window ends at the input end"
        );
    }

    #[test]
    fn small_inputs_are_returned_unchanged() {
        let data = ramp(512);
        assert_eq!(sample(&data, 1_024, 8), data);
        assert_eq!(sample(&data, 512, 8), data);
        assert_eq!(sample(&data, 0, 8), data);
        assert_eq!(sample(&data, 1_000, 1), data);
        assert_eq!(sample(&data, 7, 8), data, "zero-width window falls back");
    }

    #[test]
    fn sample_handles_empty_input() {
        assert!(sample(&[], 1_024, 8).is_empty());
    }

    #[test]
    fn env_value_parsing_only_false_spellings_disable() {
        for raw in ["0", "off", "OFF", " false ", "No", "never"] {
            assert!(is_disabled_value(raw), "{raw:?} must disable the probes");
        }
        for raw in ["", "1", "on", "true", "yes", "always", "auto", "banana"] {
            assert!(!is_disabled_value(raw), "{raw:?} must keep the probes on");
        }
    }
}
