//! Deterministic candidate probe for the solid-group tournament (#663).
//!
//! After the 0.4 transform wave a `max-ratio` solid group pays for every
//! codec in the tournament: on model-weight groups `xml-xform` (raw xz),
//! `shuffle+xz` (shuffled xz) and `zstd-19` all run in full, though the
//! shuffled stream wins by 5–8 % relative and the other two encodes are
//! wasted CPU (gpt2 create CPU 217 → 537 s after `shuffle+xz` shipped).
//!
//! [`probe_sizes`] compresses one bounded deterministic sample of the
//! group (8 evenly spaced 128 KiB windows, 1 MiB total, see
//! [`limnifs_core::codec::probe::sample`]) with each tournament codec
//! and reports the sample stream sizes. A codec is dropped only when
//! its sample stream is more than [`MARGIN_PERMILLE`] larger than the
//! best sample stream; codecs whose sample fails to compress (or whose
//! probe errors) stay in. The kept codecs then run the *unchanged* full
//! encode loop — same inputs, same tunables, same comparison and
//! short-circuit order — so whenever the probe ranks the same winner as
//! the full comparison (measured: 4 MiB mid slices of the php, python,
//! linux, gpt2 and whisper-tiny group dumps, and bounded php / python /
//! linux / gpt2 corpus subtrees), the output bytes are identical to the
//! unprobed tournament.
//!
//! The probe only runs for groups at or above `min_group_bytes`
//! ([`MIN_GROUP_BYTES`]), so small groups and the unit tests that pin
//! their bytes keep the full tournament. `LIMNIFS_TOURNAMENT_PROBE=0`
//! disables the probe everywhere (see
//! [`limnifs_core::codec::probe::PROBE_ENV`]).

use limnifs_core::codec::probe;
use limnifs_core::codec::{compress_with_tunables, CodecTunables};

/// Groups smaller than this do not probe (every candidate is encoded in
/// full, unchanged pre-#663 behaviour).
pub(crate) const MIN_GROUP_BYTES: usize = 4 * 1024 * 1024;

/// Total bytes in the probe sample (8 evenly spaced 128 KiB windows).
pub(crate) const SAMPLE_BYTES: usize = 1024 * 1024;

/// Evenly spaced windows in the probe sample.
pub(crate) const SAMPLE_WINDOWS: usize = 8;

/// A candidate is dropped only when its probe stream is more than this
/// many permille (4.0 %) larger than the best probe stream. The
/// weight-group gaps that must be detected are 6.5–8.7 % relative
/// (gpt2 `xml-xform` 93.4 % vs `shuffle+xz` 86.0 % on a 16 MiB
/// fixture; resnet50 92.3 → 85.1 %), while the closest mis-ranking
/// case measured (a synthetic xorshift weight stream whose raw xz
/// gains long-range adaptation between the 1 MiB sample and the 8 MiB
/// full group) puts the wrong candidate only 3.76 % ahead on the
/// sample — inside the margin, so both compete in full and the full
/// tournament's winner is kept.
pub(crate) const MARGIN_PERMILLE: usize = 40;

/// Probe thresholds. [`DEFAULT_LIMITS`] is the production configuration;
/// the unit tests pass tiny limits so they can exercise the sampled
/// path on debug-build-sized inputs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProbeLimits {
    pub(crate) min_group_bytes: usize,
    pub(crate) sample_bytes: usize,
    pub(crate) windows: usize,
    pub(crate) margin_permille: usize,
}

pub(crate) const DEFAULT_LIMITS: ProbeLimits = ProbeLimits {
    min_group_bytes: MIN_GROUP_BYTES,
    sample_bytes: SAMPLE_BYTES,
    windows: SAMPLE_WINDOWS,
    margin_permille: MARGIN_PERMILLE,
};

/// Probe compressed size for one candidate. `None` when the codec
/// errored on the sample or did not shrink it (no evidence against it —
/// the candidate stays in the full tournament).
#[must_use]
pub(crate) fn probe_size(codec_id: u8, sample: &[u8], tunables: &CodecTunables) -> Option<usize> {
    compress_with_tunables(codec_id, sample, tunables)
        .ok()
        .filter(|compressed| compressed.len() < sample.len())
        .map(|compressed| compressed.len())
}

/// The per-codec probe sizes for `sample`, in `codec_ids` order.
#[must_use]
pub(crate) fn probe_sizes(
    codec_ids: &[u8],
    sample: &[u8],
    tunables: &CodecTunables,
) -> Vec<Option<usize>> {
    codec_ids
        .iter()
        .map(|&codec_id| {
            if codec_id == limnifs_core::codec::CODEC_STORE {
                None
            } else {
                probe_size(codec_id, sample, tunables)
            }
        })
        .collect()
}

/// Smallest valid probe size in `sizes` (the sample leader).
#[must_use]
pub(crate) fn best_probe(sizes: &[Option<usize>]) -> Option<usize> {
    sizes.iter().flatten().min().copied()
}

/// Whether a candidate with probe size `size` (or no valid probe) stays
/// in the full tournament: everything except a candidate whose probe
/// stream exceeds the leader's by more than `margin_permille`.
#[must_use]
pub(crate) fn candidate_kept(
    size: Option<usize>,
    best: Option<usize>,
    margin_permille: usize,
) -> bool {
    match (size, best) {
        (Some(size), Some(best)) => {
            size.saturating_mul(1000) <= best.saturating_mul(1000 + margin_permille)
        }
        // No valid probe for this codec, or no leader at all: keep it.
        _ => true,
    }
}

/// A deterministic probe sample of `chunk` under `limits`.
#[must_use]
pub(crate) fn sample_for(chunk: &[u8], limits: ProbeLimits) -> Vec<u8> {
    probe::sample(chunk, limits.sample_bytes, limits.windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn margin_keeps_close_candidates_and_drops_far_ones() {
        let best = Some(1_000_000);
        assert!(
            candidate_kept(Some(1_000_000), best, MARGIN_PERMILLE),
            "the leader stays"
        );
        assert!(
            candidate_kept(Some(1_040_000), best, MARGIN_PERMILLE),
            "exactly at the 4% margin stays"
        );
        assert!(
            !candidate_kept(Some(1_040_001), best, MARGIN_PERMILLE),
            "past the margin is dropped"
        );
        assert!(
            candidate_kept(None, best, MARGIN_PERMILLE),
            "a failed probe is no evidence against the codec"
        );
        assert!(
            candidate_kept(Some(10), None, MARGIN_PERMILLE),
            "no leader keeps everything"
        );
        assert!(candidate_kept(None, None, MARGIN_PERMILLE));
    }

    #[test]
    fn margin_matches_the_weight_and_text_gaps() {
        // gpt2-00 4 MiB slice: shuffle+xz 85.32 % vs xml-xform 92.16 %
        // (8.0 % relative) and zstd 92.83 % (8.8 %) — both clearly out.
        let best = Some(3_578_764);
        assert!(!candidate_kept(Some(3_865_505), best, MARGIN_PERMILLE));
        assert!(!candidate_kept(Some(3_893_667), best, MARGIN_PERMILLE));
        // whisper-tiny-00 slice: shuffle+xz 43.04 % vs xml-xform
        // 45.46 % (5.6 % relative) — out; the 4.8 % full-corpus margin
        // is the tightest winning gap measured.
        let best = Some(1_805_132);
        assert!(!candidate_kept(Some(1_906_713), best, MARGIN_PERMILLE));
        // Synthetic xorshift weight stream, 1 MiB probe sample: the
        // sample ranks shuffle+xz 3.76 % ahead of xml-xform although
        // the full 8 MiB stream favours raw xz — inside the margin, so
        // both stay in the full tournament.
        let best = Some(694_100);
        assert!(candidate_kept(Some(720_221), best, MARGIN_PERMILLE));
        // php slice: xml-xform 3.42 % is the leader; nothing close.
        let best = Some(143_481);
        assert!(candidate_kept(Some(143_481), best, MARGIN_PERMILLE));
        assert!(!candidate_kept(Some(207_268), best, MARGIN_PERMILLE));
    }

    #[test]
    fn best_probe_ignores_missing_sizes() {
        assert_eq!(best_probe(&[None, Some(50), Some(20)]), Some(20));
        assert_eq!(best_probe(&[None, None]), None);
        assert_eq!(best_probe(&[]), None);
    }

    #[test]
    fn probe_sizes_skip_store_and_score_the_rest() {
        let sample = vec![0xABu8; 64 * 1024];
        let tunables = CodecTunables::default();
        // STORE never probes; the other codec scores a repeated sample.
        let sizes = probe_sizes(
            &[
                limnifs_core::codec::CODEC_STORE,
                limnifs_core::codec::CODEC_ZSTD,
            ],
            &sample,
            &tunables,
        );
        assert_eq!(sizes[0], None);
        assert!(sizes[1].is_some(), "zstd shrinks the repeated sample");
    }
}
