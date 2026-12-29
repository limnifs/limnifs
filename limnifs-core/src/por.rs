//! Proof-of-replication (PoR) spot checks over LMSK v2 frame
//! commitments.
//!
//! An LMSK v2 seekable container (spec `bit-level/48`, [`crate::seekable`])
//! carries a per-frame `BLAKE3(frame_plaintext)` commitment in its
//! footer (`frame_blake3`). That turns one frame into an independently
//! auditable unit: a verifier who holds the container footer can
//! challenge a holder for specific frames and check the returned
//! plaintext against the committed hash without decoding — or
//! downloading — the rest of the drop.
//!
//! ## Protocol
//!
//! 1. **Challenge.** [`challenge`] derives `n` distinct frame indices
//!    from a fresh 32-byte seed:
//!
//!    ```text
//!    for counter = 0, 1, ...:
//!        raw   = BLAKE3("limnifs/por/v1/challenge" || seed || drop_id
//!                       || LE64(counter))[..8]
//!        index = LE64(raw) mod frame_count
//!        keep if not already drawn
//!    ```
//!
//!    The result is returned sorted ascending; the same
//!    `(drop_id, frame_count, seed, n)` always yields the same set.
//! 2. **Response.** [`respond`] decodes ONLY the challenged frames
//!    (one frame decode per index, via
//!    [`crate::seekable::decode_and_verify_frame`]) and returns each
//!    frame's plaintext.
//! 3. **Verify.** [`verify_response`] parses the drop's LMSK v2 footer
//!    and checks every returned plaintext against
//!    `footer.frame_hashes[i]` (`BLAKE3(plaintext) == frame_blake3`).
//!    No frame is decoded.
//!
//! ## Scope and limits
//!
//! This is a **spot check**, not a full proof-of-replication:
//!
//! - LMSK v2 is opt-in (`WriteConfig::defaults.seekable_v2`; vault
//!   snapshots set it). The default writer emits LMSK v1, which has no
//!   per-frame commitments and cannot be challenged at frame level —
//!   nor can monolithic drops or sealed (AEAD) drops.
//! - The response is the full frame plaintext. A plain hash
//!   commitment has no structure that makes a smaller answer
//!   checkable, so the verifier must receive the frame it is
//!   checking. That is still bounded by the challenged frames only
//!   (default 256 KiB each), never the whole drop.
//! - A pass proves possession *at challenge time* against an
//!   unpredictable seed. It does not prove exclusive storage, does not
//!   prevent a holder from fetching the frames from another replica
//!   after seeing the challenge, and makes no retention-over-time
//!   claim. There is no erasure coding and no proof compression.
//! - Coverage is probabilistic: see the sampling policy in
//!   `docs/por.md`.

use std::collections::HashSet;

use limnifs_format::DropId;
use serde::{Deserialize, Serialize};

use crate::drop_record::DropRecord;
use crate::error::CoreError;
use crate::seekable::{
    decode_and_verify_frame, parse_seek_footer, SeekFooter, DROP_FLAG_SEEKABLE, SEEKABLE_VERSION_V2,
};
use crate::slab_store::SlabStore;

/// Length in bytes of a PoR challenge seed.
pub const POR_SEED_LEN: usize = 32;

/// A PoR challenge seed: 32 fresh, unpredictable bytes per challenge.
pub type PorSeed = [u8; POR_SEED_LEN];

/// Domain separator for deterministic challenge derivation.
const CHALLENGE_DOMAIN: &[u8] = b"limnifs/por/v1/challenge";

/// Version of the PoR JSON documents ([`ChallengeSet`]; #591).
pub const POR_JSON_VERSION: u8 = 1;

/// One frame's answer to a challenge: its index and plaintext bytes.
///
/// JSON (`serde_json`): `{"index": <u32>, "plaintext": "<hex>"}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FrameResponse {
    /// The challenged frame index.
    pub index: u32,
    /// The frame's full uncompressed plaintext (hex in JSON).
    #[serde(with = "crate::serde_hex::hex_bytes")]
    pub plaintext: Vec<u8>,
}

/// The LMSK v2 frame layout of a stored drop.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FrameLayout {
    /// Codec of the container's frames.
    pub codec: u8,
    /// Number of frames in the container.
    pub frame_count: u32,
}

/// One drop's challenge in a file-level challenge set.
///
/// JSON (`serde_json`): `{"drop_id": "<64 hex>", "frame_count": <u32>,
/// "indices": [<u32>, ...]}`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DropChallenge {
    /// The challenged drop (hex in JSON).
    #[serde(with = "crate::serde_hex::drop_id_hex")]
    pub drop_id: DropId,
    /// Number of frames in the drop's LMSK v2 container.
    pub frame_count: u32,
    /// Challenged frame indices, ascending and unique.
    pub indices: Vec<u32>,
}

/// Outcome of verifying one drop's response.
///
/// JSON (`serde_json`): `{"verified": <n>, "failed_frames": [...],
/// "plaintext_bytes": <n>}`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PorVerdict {
    /// Frames whose plaintext matched the footer commitment and
    /// committed length.
    pub verified: usize,
    /// Indices of frames whose commitment or length did not match.
    pub failed_frames: Vec<u32>,
    /// Plaintext bytes verified across the passing frames.
    pub plaintext_bytes: u64,
}

/// A verifier's multi-drop challenge document: the fresh seed plus one
/// [`DropChallenge`] per challenged drop.
///
/// This is the versioned PoR challenge document (`POR_JSON_VERSION`);
/// [`ChallengeSet::validate`] fails closed on an unknown version.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ChallengeSet {
    /// Document version ([`POR_JSON_VERSION`]).
    pub version: u8,
    /// The 32-byte challenge seed (hex in JSON).
    #[serde(with = "crate::serde_hex::hex_array32")]
    pub seed: PorSeed,
    /// One challenge per challenged LMSK v2 drop, in request order.
    pub drops: Vec<DropChallenge>,
}

impl ChallengeSet {
    /// Build a challenge set around `seed` and its per-drop challenges.
    #[must_use]
    pub fn new(seed: PorSeed, drops: Vec<DropChallenge>) -> Self {
        Self {
            version: POR_JSON_VERSION,
            seed,
            drops,
        }
    }

    /// Validate the document version; fails closed (`UnsupportedFeature`)
    /// on any version other than [`POR_JSON_VERSION`].
    ///
    /// # Errors
    /// [`CoreError::UnsupportedFeature`] for an unknown version.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != POR_JSON_VERSION {
            return Err(CoreError::UnsupportedFeature {
                feature: format!("por challenge set version {}", self.version),
            });
        }
        Ok(())
    }
}

impl PorVerdict {
    /// True when every challenged frame verified.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.failed_frames.is_empty()
    }
}

/// Deterministically derive `n` distinct frame indices for `drop_id`
/// from a fresh 32-byte `seed`.
///
/// Each draw is the first 8 bytes of the BLAKE3 XOF over
/// `"limnifs/por/v1/challenge" || seed || drop_id || LE64(counter)`,
/// reduced modulo `frame_count`; duplicates are skipped. The returned
/// indices are unique, in range, and sorted ascending.
///
/// `n` is clamped to `frame_count`; an empty challenge is returned for
/// `n == 0` or `frame_count == 0`.
#[must_use]
pub fn challenge(drop_id: &[u8; 32], frame_count: u32, seed: &PorSeed, n: usize) -> Vec<u32> {
    if frame_count == 0 || n == 0 {
        return Vec::new();
    }
    let frames = frame_count as usize;
    let want = n.min(frames);
    if want == frames {
        // Every frame is challenged; skip the coupon-collector walk.
        return (0..frame_count).collect();
    }
    let mut seen: HashSet<u32> = HashSet::with_capacity(want);
    let mut out: Vec<u32> = Vec::with_capacity(want);
    let mut counter: u64 = 0;
    while out.len() < want {
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHALLENGE_DOMAIN);
        hasher.update(seed);
        hasher.update(drop_id);
        hasher.update(&counter.to_le_bytes());
        let mut raw = [0u8; 8];
        hasher.finalize_xof().fill(&mut raw);
        let index = (u64::from_le_bytes(raw) % u64::from(frame_count)) as u32;
        if seen.insert(index) {
            out.push(index);
        }
        counter += 1;
    }
    out.sort_unstable();
    out
}

/// Parse the LMSK footer of `drop_id`'s stored window and return its
/// frame layout when it is an LMSK v2 container.
///
/// Returns `Ok(None)` for a drop that cannot be challenged at frame
/// level: a monolithic drop (no `DROP_FLAG_SEEKABLE`), a sealed (AEAD)
/// drop, or an LMSK v1 container (v1 has no per-frame commitments).
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the drop is absent from `store` or its
/// container footer is malformed.
pub fn frame_layout(
    store: &SlabStore,
    drop_id: &[u8; 32],
) -> Result<Option<FrameLayout>, CoreError> {
    let Some((raw, record)) = store.raw_window(drop_id) else {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: drop {} absent from slab store",
                DropId::from_bytes(*drop_id).to_text()
            ),
        });
    };
    if record.flags & DROP_FLAG_SEEKABLE == 0 || record.representation.aead != 0 {
        return Ok(None);
    }
    let footer = parse_seek_footer(raw)?;
    if footer.version < SEEKABLE_VERSION_V2 {
        return Ok(None);
    }
    Ok(Some(FrameLayout {
        codec: record.representation.codec,
        frame_count: u32::try_from(footer.frame_count()).map_err(|_| CoreError::Corrupt {
            reason: "por: seekable frame count exceeds u32".into(),
        })?,
    }))
}

/// Holder side: decode only the challenged frames of `drop_id` and
/// return their plaintexts.
///
/// Exactly one frame is decoded per index (the bounded-decode point of
/// the protocol); every decoded frame is checked against its footer
/// commitment by [`decode_and_verify_frame`].
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the drop is absent, not a seekable
/// container, not LMSK v2, an index is out of range, or a decoded
/// frame fails its commitment check.
pub fn respond(
    store: &SlabStore,
    drop_id: &[u8; 32],
    indices: &[u32],
) -> Result<Vec<FrameResponse>, CoreError> {
    let Some((raw, record)) = store.raw_window(drop_id) else {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: drop {} absent from slab store",
                DropId::from_bytes(*drop_id).to_text()
            ),
        });
    };
    let container = seekable_container(raw, record, drop_id)?;
    let footer = parse_seek_footer(container)?;
    let codec = record.representation.codec;
    let mut frames = Vec::with_capacity(indices.len());
    for &index in indices {
        let frame = usize::try_from(index).map_err(|_| CoreError::Corrupt {
            reason: format!("por: frame index {index} does not fit usize"),
        })?;
        if frame >= footer.frame_count() {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "por: frame {index} out of range (drop has {} frames)",
                    footer.frame_count()
                ),
            });
        }
        let plaintext = decode_and_verify_frame(codec, container, frame)?;
        frames.push(FrameResponse { index, plaintext });
    }
    Ok(frames)
}

/// Verify one frame response against a parsed LMSK v2 footer.
///
/// Checks the committed uncompressed length and
/// `BLAKE3(plaintext) == footer.frame_hashes[index]`.
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the footer carries no per-frame
/// commitments (LMSK v1), the index is out of range, the plaintext
/// length does not match the committed frame length, or the BLAKE3
/// commitment mismatches.
pub fn verify_frame_response(
    footer: &SeekFooter,
    response: &FrameResponse,
) -> Result<(), CoreError> {
    let index = usize::try_from(response.index).map_err(|_| CoreError::Corrupt {
        reason: format!("por: frame index {} does not fit usize", response.index),
    })?;
    if footer.version < SEEKABLE_VERSION_V2 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: seekable container version {} carries no per-frame BLAKE3 commitments (need LMSK v2)",
                footer.version
            ),
        });
    }
    if index >= footer.frame_count() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: frame {} out of range (drop has {} frames)",
                response.index,
                footer.frame_count()
            ),
        });
    }
    if footer.frame_hash(index).is_none() {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: frame {} has no commitment (need LMSK v2)",
                response.index
            ),
        });
    }
    let expected_len = footer.uncomp_lens[index] as usize;
    if response.plaintext.len() != expected_len {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: frame {} plaintext length {} != committed frame length {expected_len}",
                response.index,
                response.plaintext.len()
            ),
        });
    }
    footer.verify_frame_plaintext(index, &response.plaintext)
}

/// Verifier side: check `response` against the LMSK v2 footer
/// commitments of `drop_id` for the challenged `indices`.
///
/// The response must answer every challenged index exactly once (no
/// missing, extra, or duplicate frames); structural problems return
/// [`CoreError::Corrupt`]. A frame whose plaintext fails the committed
/// length or BLAKE3 hash is recorded in [`PorVerdict::failed_frames`]
/// so a caller reports the full finding; [`PorVerdict::is_ok`] is
/// false in that case.
///
/// No frame is decoded: the check reads the footer table and hashes
/// the supplied plaintexts only.
///
/// # Errors
///
/// [`CoreError::Corrupt`] when the drop is absent, not LMSK v2, the
/// response does not cover exactly the challenged indices, or a
/// response index is out of range.
pub fn verify_response(
    store: &SlabStore,
    drop_id: &[u8; 32],
    challenged: &[u32],
    response: &[FrameResponse],
) -> Result<PorVerdict, CoreError> {
    let Some((raw, _record)) = store.raw_window(drop_id) else {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: drop {} absent from slab store",
                DropId::from_bytes(*drop_id).to_text()
            ),
        });
    };
    let footer = parse_seek_footer(raw)?;
    if footer.version < SEEKABLE_VERSION_V2 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: seekable container version {} carries no per-frame BLAKE3 commitments (need LMSK v2)",
                footer.version
            ),
        });
    }

    let expected: HashSet<u32> = challenged.iter().copied().collect();
    for &index in &expected {
        if index as usize >= footer.frame_count() {
            return Err(CoreError::Corrupt {
                reason: format!(
                    "por: challenged frame {index} out of range (drop has {} frames)",
                    footer.frame_count()
                ),
            });
        }
    }
    let mut seen: HashSet<u32> = HashSet::with_capacity(response.len());
    for frame in response {
        if !expected.contains(&frame.index) {
            return Err(CoreError::Corrupt {
                reason: format!("por: response includes unchallenged frame {}", frame.index),
            });
        }
        if !seen.insert(frame.index) {
            return Err(CoreError::Corrupt {
                reason: format!("por: duplicate response for frame {}", frame.index),
            });
        }
    }
    for &index in &expected {
        if !seen.contains(&index) {
            return Err(CoreError::Corrupt {
                reason: format!("por: response omits challenged frame {index}"),
            });
        }
    }

    let mut verdict = PorVerdict::default();
    for frame in response {
        match verify_frame_response(&footer, frame) {
            Ok(()) => {
                verdict.verified += 1;
                verdict.plaintext_bytes += frame.plaintext.len() as u64;
            }
            Err(_) => verdict.failed_frames.push(frame.index),
        }
    }
    verdict.failed_frames.sort_unstable();
    Ok(verdict)
}

/// Derive a challenge for every LMSK v2 drop in `drop_ids`, in order.
///
/// Drops that cannot be challenged at frame level (monolithic, sealed,
/// LMSK v1) are skipped. Returns an empty vector when no drop in
/// `drop_ids` is LMSK v2.
///
/// # Errors
///
/// [`CoreError::Corrupt`] when a drop is absent from `store` or its
/// container footer is malformed.
pub fn challenge_drops(
    store: &SlabStore,
    drop_ids: &[DropId],
    seed: &PorSeed,
    n: usize,
) -> Result<Vec<DropChallenge>, CoreError> {
    let mut out = Vec::new();
    for drop_id in drop_ids {
        if let Some(layout) = frame_layout(store, drop_id.as_bytes())? {
            out.push(DropChallenge {
                drop_id: *drop_id,
                frame_count: layout.frame_count,
                indices: challenge(drop_id.as_bytes(), layout.frame_count, seed, n),
            });
        }
    }
    Ok(out)
}

/// Derive a versioned [`ChallengeSet`] for `drop_ids` from `seed`.
///
/// The challenge-set document of the PoR protocol: the same derivation
/// as [`challenge_drops`], wrapped with the seed and the document
/// version.
///
/// # Errors
///
/// [`CoreError::Corrupt`] when a drop is absent from `store` or its
/// container footer is malformed.
pub fn challenge_set(
    store: &SlabStore,
    drop_ids: &[DropId],
    seed: &PorSeed,
    n: usize,
) -> Result<ChallengeSet, CoreError> {
    let drops = challenge_drops(store, drop_ids, seed, n)?;
    Ok(ChallengeSet::new(*seed, drops))
}

/// Validate that a stored drop's window is a challengeable LMSK
/// container and return the container bytes.
fn seekable_container<'a>(
    raw: &'a [u8],
    record: &DropRecord,
    drop_id: &[u8; 32],
) -> Result<&'a [u8], CoreError> {
    let text = DropId::from_bytes(*drop_id).to_text();
    if record.flags & DROP_FLAG_SEEKABLE == 0 {
        return Err(CoreError::Corrupt {
            reason: format!("por: drop {text} is not a seekable LMSK container"),
        });
    }
    if record.representation.aead != 0 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: drop {text} is sealed (AEAD); frame-level PoR needs a plaintext LMSK v2 container"
            ),
        });
    }
    let footer = parse_seek_footer(raw)?;
    if footer.version < SEEKABLE_VERSION_V2 {
        return Err(CoreError::Corrupt {
            reason: format!(
                "por: drop {text} is LMSK v{}; per-frame commitments require LMSK v2 (opt-in via defaults.seekable_v2)",
                footer.version
            ),
        });
    }
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{self, CodecTunables};
    use crate::seekable::{encode_seekable, encode_seekable_v2, SEEKABLE_FRAME_SIZE};

    fn payload(len: usize) -> Vec<u8> {
        let mut state = 0x0123_4567_89AB_CDEFu64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect()
    }

    fn tunables() -> CodecTunables {
        CodecTunables::default()
    }

    fn hash(bytes: &[u8]) -> [u8; 32] {
        crate::merkle::hash_section(bytes)
    }

    /// Build a one-drop slab store whose drop is an LMSK container
    /// (v1 or v2) around `pt`.
    fn container_store(codec_id: u8, pt: &[u8], v2: bool) -> (SlabStore, [u8; 32]) {
        let container = if v2 {
            encode_seekable_v2(codec_id, pt, &tunables()).expect("encode v2")
        } else {
            encode_seekable(codec_id, pt, &tunables()).expect("encode v1")
        };
        let drop_id = hash(pt);
        let mut slab = Vec::new();
        slab.extend_from_slice(b"LIM1");
        slab.extend_from_slice(&1u16.to_le_bytes());
        slab.extend_from_slice(&[0u8; 8]);
        slab.extend_from_slice(&drop_id);
        let total_len: u64 = 56 + 50 + container.len() as u64;
        slab.extend_from_slice(&total_len.to_le_bytes());
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&drop_id);
        slab.extend_from_slice(&(pt.len() as u32).to_le_bytes());
        slab.push(codec_id);
        slab.push(0x00);
        slab.push(0x00);
        slab.push(0x00);
        slab.extend_from_slice(&0u32.to_le_bytes());
        slab.extend_from_slice(&u32::try_from(container.len()).expect("fits").to_le_bytes());
        slab.push(crate::drop_record::NO_DICT);
        slab.push(DROP_FLAG_SEEKABLE);
        slab.extend_from_slice(&container);
        let store = SlabStore::from_bytes(vec![slab]).expect("slab parses");
        (store, drop_id)
    }

    #[test]
    fn challenge_is_deterministic_sorted_unique_and_bounded() {
        let drop_id = hash(b"a drop");
        let seed = [7u8; POR_SEED_LEN];
        let a = challenge(&drop_id, 100, &seed, 10);
        assert_eq!(a.len(), 10);
        assert_eq!(a, challenge(&drop_id, 100, &seed, 10));
        assert!(a.windows(2).all(|w| w[0] < w[1]), "sorted + unique");
        assert!(a.iter().all(|&i| i < 100), "in range");
        assert_ne!(a, challenge(&drop_id, 100, &[8u8; POR_SEED_LEN], 10));
        assert_ne!(a, challenge(&hash(b"another drop"), 100, &seed, 10));
        assert_ne!(a, challenge(&drop_id, 101, &seed, 10));

        // n clamps to the frame count: the full frame set.
        assert_eq!(challenge(&drop_id, 5, &seed, 50), vec![0, 1, 2, 3, 4]);
        assert_eq!(challenge(&drop_id, 5, &seed, 5), vec![0, 1, 2, 3, 4]);
        // Degenerate inputs yield an empty challenge.
        assert!(challenge(&drop_id, 0, &seed, 10).is_empty());
        assert!(challenge(&drop_id, 10, &seed, 0).is_empty());
    }

    #[test]
    fn challenge_draws_are_spread_and_repeatable() {
        let drop_id = hash(b"spread");
        let seed = [42u8; POR_SEED_LEN];
        let mut counts = std::collections::HashMap::new();
        for s in 0..32u8 {
            let mut seed = seed;
            seed[0] = s;
            for i in challenge(&drop_id, 16, &seed, 4) {
                *counts.entry(i).or_insert(0usize) += 1;
            }
        }
        // Every index is reachable across seeds (no starvation).
        assert_eq!(counts.len(), 16);
    }

    #[test]
    fn round_trip_respond_and_verify_v2() {
        // 2 MiB + 1234 → 9 frames (8 full + short tail) at the default
        // 256 KiB frame size.
        let pt = payload(8 * SEEKABLE_FRAME_SIZE + 1234);
        let (store, drop_id) = container_store(codec::CODEC_LZ4, &pt, true);

        let layout = frame_layout(&store, &drop_id)
            .expect("layout")
            .expect("v2 layout");
        assert_eq!(layout.codec, codec::CODEC_LZ4);
        assert_eq!(layout.frame_count, 9);

        let seed = [0xAB; POR_SEED_LEN];
        let indices = challenge(&drop_id, layout.frame_count, &seed, 4);
        assert_eq!(indices.len(), 4);

        let response = respond(&store, &drop_id, &indices).expect("respond");
        assert_eq!(response.len(), indices.len());
        for frame in &response {
            let start = frame.index as usize * SEEKABLE_FRAME_SIZE;
            let end = (start + SEEKABLE_FRAME_SIZE).min(pt.len());
            assert_eq!(
                &frame.plaintext[..],
                &pt[start..end],
                "frame {}",
                frame.index
            );
        }

        let verdict =
            verify_response(&store, &drop_id, &indices, &response).expect("verify response");
        assert!(verdict.is_ok());
        assert_eq!(verdict.verified, indices.len());
        assert!(verdict.failed_frames.is_empty());
        assert_eq!(
            verdict.plaintext_bytes as usize,
            response.iter().map(|f| f.plaintext.len()).sum::<usize>()
        );

        // Tamper one frame's plaintext: only that frame fails.
        let mut tampered = response.clone();
        let bad_index = tampered[0].index;
        tampered[0].plaintext[0] ^= 0xFF;
        let bad = verify_response(&store, &drop_id, &indices, &tampered).expect("verdict");
        assert!(!bad.is_ok());
        assert_eq!(bad.verified, indices.len() - 1);
        assert_eq!(bad.failed_frames, vec![bad_index]);

        // Truncated plaintext fails the committed-length check.
        let mut short = response.clone();
        short[0].plaintext.pop();
        let bad_len = verify_response(&store, &drop_id, &indices, &short).expect("verdict");
        assert_eq!(bad_len.failed_frames, vec![bad_index]);

        // A response answering a different index set is rejected.
        let mut swapped = response.clone();
        swapped[0].index = (0..layout.frame_count)
            .find(|i| !indices.contains(i))
            .expect("unchallenged index");
        assert!(matches!(
            verify_response(&store, &drop_id, &indices, &swapped),
            Err(CoreError::Corrupt { .. })
        ));

        // Missing and duplicate answers are rejected.
        assert!(matches!(
            verify_response(&store, &drop_id, &indices, &response[..3]),
            Err(CoreError::Corrupt { .. })
        ));
        let mut dup = response.clone();
        dup.push(response[0].clone());
        assert!(matches!(
            verify_response(&store, &drop_id, &indices, &dup),
            Err(CoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn single_frame_verification_reports_commitment_mismatch() {
        let pt = payload(SEEKABLE_FRAME_SIZE + 17);
        let (store, drop_id) = container_store(codec::CODEC_LZ4, &pt, true);
        let (raw, _) = store.raw_window(&drop_id).expect("window");
        let footer = parse_seek_footer(raw).expect("footer");

        let good = FrameResponse {
            index: 0,
            plaintext: pt[..SEEKABLE_FRAME_SIZE].to_vec(),
        };
        assert!(verify_frame_response(&footer, &good).is_ok());

        let mut bad = good.clone();
        bad.plaintext[100] ^= 0x01;
        assert!(matches!(
            verify_frame_response(&footer, &bad),
            Err(CoreError::Corrupt { .. })
        ));

        let short = FrameResponse {
            index: 0,
            plaintext: good.plaintext[..100].to_vec(),
        };
        assert!(matches!(
            verify_frame_response(&footer, &short),
            Err(CoreError::Corrupt { .. })
        ));

        let out_of_range = FrameResponse {
            index: 99,
            plaintext: Vec::new(),
        };
        assert!(matches!(
            verify_frame_response(&footer, &out_of_range),
            Err(CoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn lmsk_v1_and_non_seekable_drops_are_not_challengeable() {
        let pt = payload(SEEKABLE_FRAME_SIZE + 100);
        let (v1_store, v1_id) = container_store(codec::CODEC_LZ4, &pt, false);
        assert_eq!(frame_layout(&v1_store, &v1_id).expect("layout"), None);
        assert!(matches!(
            respond(&v1_store, &v1_id, &[0]),
            Err(CoreError::Corrupt { .. })
        ));
        assert!(matches!(
            verify_response(&v1_store, &v1_id, &[0], &[]),
            Err(CoreError::Corrupt { .. })
        ));
        assert!(challenge_drops(
            &v1_store,
            &[DropId::from_bytes(v1_id)],
            &[0u8; POR_SEED_LEN],
            1
        )
        .expect("challenges")
        .is_empty());

        assert!(matches!(
            frame_layout(&v1_store, &[9u8; 32]),
            Err(CoreError::Corrupt { .. })
        ));
        assert!(matches!(
            respond(&v1_store, &v1_id, &[99]),
            Err(CoreError::Corrupt { .. })
        ));
    }

    #[test]
    fn challenge_drops_covers_each_v2_drop_in_order() {
        let pt_a = payload(SEEKABLE_FRAME_SIZE + 5);
        let pt_b = payload(3 * SEEKABLE_FRAME_SIZE + 5);
        let (store_a, id_a) = container_store(codec::CODEC_LZ4, &pt_a, true);
        // A second drop in the same store: build one store from a
        // two-drop slab by starting from the first store's slab bytes
        // is not exposed, so build the second store separately and
        // exercise the single-drop shape directly.
        let (store_b, id_b) = container_store(codec::CODEC_ZSTD, &pt_b, true);
        let seed = [3u8; POR_SEED_LEN];
        let ca = challenge_drops(&store_a, &[DropId::from_bytes(id_a)], &seed, 2).expect("a");
        assert_eq!(ca.len(), 1);
        assert_eq!(ca[0].frame_count, 2);
        assert_eq!(ca[0].indices, challenge(&id_a, 2, &seed, 2));
        let cb = challenge_drops(&store_b, &[DropId::from_bytes(id_b)], &seed, 2).expect("b");
        assert_eq!(cb.len(), 1);
        assert_eq!(cb[0].frame_count, 4);
        assert_eq!(cb[0].indices, challenge(&id_b, 4, &seed, 2));
    }

    #[test]
    fn json_round_trips_por_types() {
        let drop_id = DropId::from_bytes([0xAB; 32]);
        let challenge = DropChallenge {
            drop_id,
            frame_count: 12,
            indices: vec![1, 5, 9],
        };
        let text = serde_json::to_string(&challenge).expect("serialize challenge");
        assert!(text.contains("\"drop_id\":\"abababababab"), "{text}");
        assert_eq!(
            serde_json::from_str::<DropChallenge>(&text).expect("deserialize challenge"),
            challenge
        );

        let response = FrameResponse {
            index: 5,
            plaintext: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        let text = serde_json::to_string(&response).expect("serialize response");
        assert!(text.contains("\"plaintext\":\"deadbeef\""), "{text}");
        assert_eq!(
            serde_json::from_str::<FrameResponse>(&text).expect("deserialize response"),
            response
        );

        let layout = FrameLayout {
            codec: 2,
            frame_count: 4,
        };
        let text = serde_json::to_string(&layout).expect("serialize layout");
        assert_eq!(
            serde_json::from_str::<FrameLayout>(&text).expect("deserialize layout"),
            layout
        );

        let verdict = PorVerdict {
            verified: 2,
            failed_frames: vec![7],
            plaintext_bytes: 524_288,
        };
        let text = serde_json::to_string(&verdict).expect("serialize verdict");
        assert_eq!(
            serde_json::from_str::<PorVerdict>(&text).expect("deserialize verdict"),
            verdict
        );

        let set = ChallengeSet::new([0x11; 32], vec![challenge]);
        set.validate().expect("current version validates");
        let text = serde_json::to_string(&set).expect("serialize challenge set");
        assert!(text.contains("\"version\":1"), "{text}");
        assert_eq!(
            serde_json::from_str::<ChallengeSet>(&text).expect("deserialize challenge set"),
            set
        );
        let mut future = set.clone();
        future.version = 9;
        assert!(matches!(
            future.validate(),
            Err(CoreError::UnsupportedFeature { .. })
        ));
    }
}
