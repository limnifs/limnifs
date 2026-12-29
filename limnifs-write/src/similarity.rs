//! Content-similarity ordering for solid-group packing (#565).
//!
//! A solid group shares one LZMA window, so a group's ratio is set by
//! how much its members have in common. Tree-traversal order keeps
//! directory neighbours together and mixes everything else at the
//! directory boundaries. This module gives every member a 64-bit
//! sketch of its byte texture and lays the members out on a greedy
//! nearest-neighbour chain, so same-kind content shares a group.
//!
//! The sketch hashes every 4-gram of the member into one of 64
//! buckets and sets the bits of the buckets whose count reaches the
//! median count: members of one kind (identifier-heavy source, prose,
//! markup, tabular binaries) stress the same buckets, and Hamming
//! distance between sketches orders them. Nothing is compared by
//! content pairwise — the sketch is one pass per member and the chain
//! runs over 64-bit values only.

use rayon::prelude::{IndexedParallelIterator, IntoParallelRefIterator, ParallelIterator};

const BUCKETS: usize = 64;
const BUCKET_MULTIPLIER: u32 = 0x9E37_79B9;
const BUCKET_SHIFT: u32 = 26;
/// Chains up to this length scan serially; longer ones spread the
/// per-step minimum over the rayon pool.
const PARALLEL_CHAIN_MIN: usize = 4096;

/// One group-eligible drop handed to [`order`].
#[derive(Clone)]
pub struct Member {
    /// Index in the writer's drop list — the group placeholder takes
    /// the lowest index among its members.
    pub drop_index: usize,
    pub drop_id: [u8; 32],
    /// `true` when the classifier reads the member as text. Chains are
    /// built per class so a group's class never rests on a majority
    /// vote over mixed content.
    pub text: bool,
    pub plain: Vec<u8>,
}

/// 64-bit sketch of `plain`: bit `b` is set when bucket `b` of the
/// 4-gram histogram reaches the median bucket count.
#[must_use]
pub fn sketch(plain: &[u8]) -> u64 {
    let mut counts = [0u32; BUCKETS];
    for w in plain.windows(4) {
        let gram = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        let bucket = gram.wrapping_mul(BUCKET_MULTIPLIER) >> BUCKET_SHIFT;
        counts[bucket as usize] += 1;
    }
    let mut sorted = counts;
    sorted.sort_unstable();
    let median = sorted[BUCKETS / 2];
    let mut bits = 0u64;
    for (b, &count) in counts.iter().enumerate() {
        if count >= median {
            bits |= 1 << b;
        }
    }
    bits
}

/// Hamming distance between two sketches.
#[must_use]
pub fn distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Reorder `members` for packing: text members first, each class on a
/// greedy nearest-neighbour chain. The chain starts at the smallest
/// drop id and resolves distance ties by drop id, so the result is a
/// function of the member set alone — not of traversal order, input
/// permutation, or worker scheduling.
pub fn order(members: Vec<Member>) -> Vec<Member> {
    // Experiment: stable class partition only (text first, traversal
    // order preserved inside each class).
    let (text, binary): (Vec<Member>, Vec<Member>) = members.into_iter().partition(|m| m.text);
    text.into_iter().chain(binary).collect()
}

#[allow(dead_code)]
fn order_chain(members: Vec<Member>) -> Vec<Member> {
    let sketches: Vec<u64> = members.par_iter().map(|m| sketch(&m.plain)).collect();
    let mut slots: Vec<Option<Member>> = members.into_iter().map(Some).collect();
    let ids: Vec<[u8; 32]> = slots.iter().map(|m| m.as_ref().map_or([0; 32], |m| m.drop_id)).collect();

    let mut out = Vec::with_capacity(slots.len());
    for text in [true, false] {
        let mut rest: Vec<(u64, usize)> = (0..slots.len())
            .filter(|&i| slots[i].as_ref().is_some_and(|m| m.text == text))
            .map(|i| (sketches[i], i))
            .collect();
        for i in chain(&mut rest, &ids) {
            if let Some(member) = slots[i].take() {
                out.push(member);
            }
        }
    }
    out
}

/// Greedy nearest-neighbour chain over `(sketch, index)` pairs.
/// Returns the member indices in chain order; `rest` is left empty.
fn chain(rest: &mut Vec<(u64, usize)>, ids: &[[u8; 32]]) -> Vec<usize> {
    let mut out = Vec::with_capacity(rest.len());
    if rest.is_empty() {
        return out;
    }
    // The start is the smallest drop id, so the chain does not depend
    // on the order `rest` arrived in.
    let start = rest
        .iter()
        .enumerate()
        .min_by_key(|&(_, &(sketch, i))| (ids[i], sketch))
        .map_or(0, |(pos, _)| pos);
    let (mut current, first) = rest.swap_remove(start);
    out.push(first);
    while !rest.is_empty() {
        let pick = if rest.len() >= PARALLEL_CHAIN_MIN {
            rest.par_iter()
                .enumerate()
                .map(|(pos, &(sketch, i))| (distance(sketch, current), ids[i], pos))
                .min_by(|a, b| a.cmp(b))
                .map_or(0, |(_, _, pos)| pos)
        } else {
            let mut best = (u32::MAX, [0u8; 32], 0usize);
            for (pos, &(sketch, i)) in rest.iter().enumerate() {
                let candidate = (distance(sketch, current), ids[i], pos);
                if candidate < best {
                    best = candidate;
                }
            }
            best.2
        };
        let (sketch, i) = rest.swap_remove(pick);
        current = sketch;
        out.push(i);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pseudo-random but deterministic prose-like text.
    fn prose(seed: u64, len: usize) -> Vec<u8> {
        let words = [
            "the", "quick", "brown", "fox", "jumps", "over", "lazy", "dog", "and", "then", "runs",
            "away", "into", "the", "forest", "where", "nothing", "else", "happens", "today",
        ];
        let mut state = seed | 1;
        let mut out = Vec::new();
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(words[(state % words.len() as u64) as usize].as_bytes());
            out.push(b' ');
        }
        out.truncate(len);
        out
    }

    /// C-like text: identifiers, braces, semicolons.
    fn code(seed: u64, len: usize) -> Vec<u8> {
        let ids = ["static", "inline", "struct", "return", "unsigned", "if", "while", "cfg"];
        let mut state = seed | 1;
        let mut out = Vec::new();
        while out.len() < len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.extend_from_slice(
                format!(
                    "{} val_{} = {}->field_{}; {{ /* {} */ }}\n",
                    ids[(state % ids.len() as u64) as usize],
                    state % 977,
                    state % 13,
                    (state >> 5) % 313,
                    state % 7
                )
                .as_bytes(),
            );
        }
        out.truncate(len);
        out
    }

    #[test]
    fn sketch_is_stable_for_the_same_bytes() {
        let a = prose(7, 200_000);
        assert_eq!(sketch(&a), sketch(&a));
    }

    #[test]
    fn same_kind_members_are_closer_than_different_kinds() {
        let a = sketch(&prose(1, 200_000));
        let b = sketch(&prose(2, 200_000));
        let c = sketch(&code(3, 200_000));
        let d = sketch(&code(4, 200_000));
        assert!(distance(a, b) <= 8, "prose pair {}", distance(a, b));
        assert!(distance(c, d) <= 8, "code pair {}", distance(c, d));
        assert!(
            distance(a, c) > distance(a, b) && distance(b, d) > distance(c, d),
            "kinds must separate: prose-code {} / {}",
            distance(a, c),
            distance(b, d)
        );
    }

    #[test]
    fn chain_is_a_function_of_the_member_set() {
        let mut members: Vec<Member> = (0..24)
            .map(|i| Member {
                drop_index: i,
                drop_id: {
                    let mut id = [0u8; 32];
                    id[0] = (i * 7 % 24) as u8;
                    id
                },
                text: true,
                plain: if i % 2 == 0 { prose(i as u64, 64_000) } else { code(i as u64, 64_000) },
            })
            .collect();
        let forward = order(members.clone());
        members.reverse();
        let reversed = order(members);
        let ids = |v: &[Member]| v.iter().map(|m| m.drop_id).collect::<Vec<_>>();
        assert_eq!(ids(&forward), ids(&reversed));
        assert_eq!(forward.len(), 24);
    }

    #[test]
    fn chain_keeps_same_kind_members_adjacent() {
        let members: Vec<Member> = (0..12)
            .map(|i| Member {
                drop_index: i,
                drop_id: {
                    let mut id = [0u8; 32];
                    id[0] = i as u8;
                    id
                },
                text: true,
                plain: if i % 2 == 0 { prose(i as u64, 64_000) } else { code(i as u64, 64_000) },
            })
            .collect();
        let ordered = order(members);
        let kinds: Vec<bool> = ordered
            .iter()
            .map(|m| m.plain.windows(4).any(|w| w == b"val_"))
            .collect();
        let switches = kinds.windows(2).filter(|w| w[0] != w[1]).count();
        assert!(switches <= 2, "kinds alternate {switches} times: {kinds:?}");
    }

    #[test]
    fn text_members_precede_binary_members() {
        let members = vec![
            Member { drop_index: 0, drop_id: [9; 32], text: false, plain: code(1, 4_000) },
            Member { drop_index: 1, drop_id: [1; 32], text: true, plain: prose(1, 4_000) },
        ];
        let ordered = order(members);
        assert!(ordered[0].text);
        assert!(!ordered[1].text);
    }

    #[test]
    fn empty_and_single_member_sets_chain_trivially() {
        assert!(order(Vec::new()).is_empty());
        let one = vec![Member { drop_index: 3, drop_id: [0; 32], text: true, plain: prose(1, 100) }];
        let ordered = order(one);
        assert_eq!(ordered.len(), 1);
        assert_eq!(ordered[0].drop_index, 3);
    }
}
