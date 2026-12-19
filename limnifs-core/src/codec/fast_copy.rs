//! Shared fixed-size inline copy helpers for the in-tree decoders.
//!
//! The zstd sequence executor and the LZ4 block decoder both append
//! many short runs to a `Vec<u8>` (columnar-csv literals, LZ4 tokens).
//! A runtime-length `extend_from_slice` / `extend_from_within` lowers to
//! a libc `memmove` call per run; matching on the length with a
//! constant-sized array lets the copy compile to a few loads/stores
//! and keeps the caller's decoder state in registers (no call-clobber
//! spills).

/// Append a literal run, specialising the common 1–16 byte lengths.
#[inline(always)]
pub(crate) fn append_short(output: &mut Vec<u8>, src: &[u8]) {
    match src.len() {
        0 => {}
        1 => output.push(src[0]),
        2 => output.extend_from_slice(&src[..2]),
        3 => output.extend_from_slice(&src[..3]),
        4 => output.extend_from_slice(&src[..4]),
        5 => output.extend_from_slice(&src[..5]),
        6 => output.extend_from_slice(&src[..6]),
        7 => output.extend_from_slice(&src[..7]),
        8 => output.extend_from_slice(&src[..8]),
        9 => output.extend_from_slice(&src[..9]),
        10 => output.extend_from_slice(&src[..10]),
        11 => output.extend_from_slice(&src[..11]),
        12 => output.extend_from_slice(&src[..12]),
        13 => output.extend_from_slice(&src[..13]),
        14 => output.extend_from_slice(&src[..14]),
        15 => output.extend_from_slice(&src[..15]),
        16 => output.extend_from_slice(&src[..16]),
        _ => output.extend_from_slice(src),
    }
}

/// Append `length` bytes copied from `start` back in `output` (a
/// non-overlapping match of 2–16 bytes) with an inline fixed-size
/// copy: read the bytes out of `output` into a stack array, then
/// append the constant-length array.
#[inline(always)]
pub(crate) fn copy_within_short(output: &mut Vec<u8>, start: usize, length: usize) {
    macro_rules! arm {
        ($n:literal) => {{
            let b: [u8; $n] = output[start..start + $n]
                .try_into()
                .expect(concat!($n, " bytes"));
            output.extend_from_slice(&b);
        }};
    }
    match length {
        1 => {
            let b = output[start];
            output.push(b);
        }
        2 => arm!(2),
        3 => arm!(3),
        4 => arm!(4),
        5 => arm!(5),
        6 => arm!(6),
        7 => arm!(7),
        8 => arm!(8),
        9 => arm!(9),
        10 => arm!(10),
        11 => arm!(11),
        12 => arm!(12),
        13 => arm!(13),
        14 => arm!(14),
        15 => arm!(15),
        16 => arm!(16),
        17 => arm!(17),
        18 => arm!(18),
        19 => arm!(19),
        20 => arm!(20),
        21 => arm!(21),
        22 => arm!(22),
        23 => arm!(23),
        24 => arm!(24),
        25 => arm!(25),
        26 => arm!(26),
        27 => arm!(27),
        28 => arm!(28),
        29 => arm!(29),
        30 => arm!(30),
        31 => arm!(31),
        32 => arm!(32),
        _ => output.extend_from_within(start..start + length),
    }
}
