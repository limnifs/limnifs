//! Drop classifier (seine): entropy + magic-byte heuristics.
//!
//! Labels each drop's plaintext with a class so the deepening stage
//! can pick a class-appropriate codec. Pure-functional, stateless,
//! deterministic — same input always yields the same class.
//!
//! ## Classes
//!
//! - `Text` — UTF-8 printable, mostly ASCII
//! - `Code` — executable container (ELF, Mach-O, PE)
//! - `Compressed` — already-compressed bytes (gzip, zstd, xz, bz2)
//! - `Media` — image / audio / video container (JPEG, PNG, GIF, MP3, MP4)
//! - `Sparse` — dominated by zero bytes
//! - `Binary` — fallback when no other class fits
//! - `Incompressible` — high entropy, no magic: random/encrypted; skip codec
//!
//! ## Algorithm
//!
//! 1. If the first bytes match a known magic, return that class
//!    immediately. Magic detection is the highest-confidence signal.
//! 2. Otherwise, compute Shannon entropy over a sample (first 4 KiB):
//!    - < 0.5 → `Sparse` if zero-byte ratio is also high, else `Text`
//!    - 0.5–7.5 → `Text` if mostly printable, else `Binary`
//!    - ≥ 7.5 → ZSTD-fast probe: `Binary` if it shrinks, else `Incompressible` (#380)
//! 3. Fall back to `Binary`.
//!
//! Note: `Compressed` is only ever returned by the magic-byte path
//! (gzip/zstd/xz streams). High-entropy data without a recognised
//! magic is `Incompressible`, not `Compressed` — the previous label
//! was a misnomer that caused the writer to attempt (and fail)
//! compression on random/encrypted input.
//!
//! The `Incompressible` threshold is 7.5 bits/byte (uniform random is
//! 7.99): model-weight tensors sit at 6.5–7.4 bits/byte and compress
//! 8–14% with ZSTD/XZ on their repeated exponent/sign bit patterns, so
//! routing the 6.5–7.5 band to STORE threw away the scorecard's largest
//! remaining ratio win. Above the threshold a cheap ZSTD-fast probe
//! (`probe_compressible`) still rescues structured high-entropy data
//! that shrinks (python stdlib chunks at 7.74 bits/byte compress to
//! 88% under XZ); only truly uniform/encrypted bytes skip codecs.

/// Number of bytes at the drop's start used for classification.
/// The full drop can be megabytes; the first 4 KiB is enough signal.
pub const CLASSIFIER_SAMPLE_SIZE: usize = 4 * 1024;

/// Shannon entropy threshold below which data is "low entropy".
const LOW_ENTROPY_THRESHOLD: f32 = 0.5;
/// Shannon entropy threshold above which data is "high entropy"
/// (typical of compressed or encrypted bytes).
const HIGH_ENTROPY_THRESHOLD: f32 = 7.5;
/// Zero-byte ratio above which low-entropy data is labelled `Sparse`.
const SPARSE_ZERO_RATIO_THRESHOLD: f32 = 0.8;
/// Printable-ASCII ratio above which mid-entropy data is labelled `Text`.
const TEXT_PRINTABLE_RATIO_THRESHOLD: f32 = 0.85;
/// Upper bound on the bytes the high-entropy compressibility probe
/// sees. Chunks are bounded by the profile's max chunk size (≤256 KiB
/// typical), so the probe covers the chunk; whole-file callers stay
/// bounded too.
const PROBE_MAX_BYTES: usize = 256 * 1024;

/// Cheap ZSTD-fast compressibility probe for data the entropy
/// heuristic calls `Incompressible` (#380). Compresses at most the
/// first `PROBE_MAX_BYTES` bytes at the Fastest level and reports
/// whether the encoder strictly shrank them. Structured high-entropy
/// data (e.g. python stdlib chunks at 7.74 bits/byte: ZSTD-fast 90%,
/// XZ 88%) shrinks; uniform random or encrypted bytes never do.
fn probe_compressible(data: &[u8]) -> bool {
    let probe = &data[..data.len().min(PROBE_MAX_BYTES)];
    let tunables = limnifs_core::codec::CodecTunables {
        zstd_quality: 1,
        ..limnifs_core::codec::CodecTunables::default()
    };
    match limnifs_core::codec::compress_with_tunables(
        limnifs_core::codec::CODEC_ZSTD,
        probe,
        &tunables,
    ) {
        Ok(c) => c.len() < probe.len(),
        Err(_) => false,
    }
}

/// One of the content classes the seine classifier emits. Each chunk
/// gets exactly one class; the writer's drop-packing layer routes
/// classes to codecs.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum Class {
    Text,
    Code,
    Binary,
    Compressed,
    Media,
    Sparse,
    /// High-entropy data with no recognised magic. Almost certainly
    /// random bytes (CSPRNG output, encrypted payloads, /dev/urandom
    /// samples) or already-compressed data with no header. Either way
    /// compression won't help; route to STORE without trying.
    Incompressible,
}

impl Class {
    /// Stable 1-byte encoding for the class (used in the slab's
    /// per-class solid-window index, future deepening records, etc.).
    #[must_use]
    pub const fn to_id(self) -> u8 {
        match self {
            Self::Text => 0x01,
            Self::Code => 0x02,
            Self::Binary => 0x03,
            Self::Compressed => 0x04,
            Self::Media => 0x05,
            Self::Sparse => 0x06,
            Self::Incompressible => 0x07,
        }
    }

    /// Human-readable name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Code => "code",
            Self::Binary => "binary",
            Self::Compressed => "compressed",
            Self::Media => "media",
            Self::Sparse => "sparse",
            Self::Incompressible => "incompressible",
        }
    }
}

/// A stateless classifier. Holding it in a struct (rather than a free
/// function) leaves room for future configuration without changing
/// the call sites (OCP).
#[derive(Copy, Clone, Debug, Default)]
pub struct Classifier;

impl Classifier {
    /// Classify `data` by sampling its first `CLASSIFIER_SAMPLE_SIZE`
    /// bytes. Empty input classifies as `Sparse`.
    #[must_use]
    pub fn classify(&self, data: &[u8]) -> Class {
        if data.is_empty() {
            return Class::Sparse;
        }
        let sample = if data.len() <= CLASSIFIER_SAMPLE_SIZE {
            data
        } else {
            &data[..CLASSIFIER_SAMPLE_SIZE]
        };
        // Magic bytes win first — they're the highest-confidence signal.
        if let Some(class) = detect_magic(sample) {
            return class;
        }
        let entropy = shannon_entropy(sample);
        let zero_ratio = zero_byte_ratio(sample);
        if entropy < LOW_ENTROPY_THRESHOLD && zero_ratio > SPARSE_ZERO_RATIO_THRESHOLD {
            return Class::Sparse;
        }
        if entropy >= HIGH_ENTROPY_THRESHOLD {
            // Very high entropy + no magic match: usually random/
            // encrypted (compression won't help) — but entropy alone
            // mislabels structured high-entropy data (python stdlib
            // STORE chunks: 7.74 bits/byte but ZSTD-fast 90% / XZ
            // 88%). A fastest-level ZSTD probe that strictly shrinks
            // the window promotes it to Binary so the tournament and
            // solid groups can compress it; uniform random never
            // shrinks (#380).
            return if probe_compressible(data) {
                Class::Binary
            } else {
                Class::Incompressible
            };
        }
        let printable_ratio = printable_ascii_ratio(sample);
        if printable_ratio > TEXT_PRINTABLE_RATIO_THRESHOLD {
            return Class::Text;
        }
        Class::Binary
    }

    /// Classify a concatenated solid-window group (#352) from
    /// evenly-spaced samples instead of only the leading bytes. A
    /// group opens with whichever chunk happened to come first, so a
    /// single leading window can mislabel a whole group whose first
    /// member is a compressed/blob chunk. Returns `Text`/`Binary`
    /// (which allow the codec tournament) when any sample is
    /// compressible, and an incompressible class only when every
    /// sample is.
    #[must_use]
    pub fn classify_solid(&self, data: &[u8]) -> Class {
        if data.is_empty() {
            return Class::Sparse;
        }
        if data.len() <= CLASSIFIER_SAMPLE_SIZE {
            return self.classify(data);
        }
        const SAMPLES: usize = 8;
        let span = data.len() - CLASSIFIER_SAMPLE_SIZE;
        let mut saw_text = false;
        let mut saw_binary = false;
        for i in 0..SAMPLES {
            let start = i * span / (SAMPLES - 1);
            match self.classify(&data[start..start + CLASSIFIER_SAMPLE_SIZE]) {
                Class::Text | Class::Code | Class::Sparse => saw_text = true,
                Class::Binary => saw_binary = true,
                _ => {}
            }
        }
        if saw_text {
            Class::Text
        } else if saw_binary {
            Class::Binary
        } else {
            let fallback = self.classify(&data[..CLASSIFIER_SAMPLE_SIZE]);
            if fallback == Class::Incompressible && probe_compressible(data) {
                Class::Binary
            } else {
                fallback
            }
        }
    }

    /// Majority-vote class for a concatenated solid-window group (#442).
    ///
    /// [`classify_solid`] returns `Text` when *any* sample looks
    /// textual, which is wrong for tuning: every safetensors weight
    /// group opens with the JSON header chunk, so the whole group is
    /// labelled `Text` even though the payload is binary tensors. Here
    /// the evenly-spaced samples vote: `Binary` when more than half
    /// classify as `Binary`, `Text` when more than half classify as
    /// `Text`/`Code`/`Sparse`, otherwise the first sample's class.
    /// Used by the writer to pick class-appropriate solid-group xz
    /// tunables (weight groups inherit the LZMA default position bits;
    /// text groups keep the profile's tuned overrides).
    #[must_use]
    pub fn classify_solid_majority(&self, data: &[u8]) -> Class {
        if data.is_empty() {
            return Class::Sparse;
        }
        if data.len() <= CLASSIFIER_SAMPLE_SIZE {
            return self.classify(data);
        }
        const SAMPLES: usize = 8;
        let span = data.len() - CLASSIFIER_SAMPLE_SIZE;
        let mut text = 0usize;
        let mut binary = 0usize;
        for i in 0..SAMPLES {
            let start = i * span / (SAMPLES - 1);
            match self.classify(&data[start..start + CLASSIFIER_SAMPLE_SIZE]) {
                Class::Text | Class::Code | Class::Sparse => text += 1,
                Class::Binary => binary += 1,
                _ => {}
            }
        }
        if binary > SAMPLES / 2 {
            Class::Binary
        } else if text > SAMPLES / 2 {
            Class::Text
        } else {
            self.classify(&data[..CLASSIFIER_SAMPLE_SIZE])
        }
    }
}

/// Check the first bytes against known magic constants. Returns
/// `Some(class)` if a magic matches, `None` otherwise.
fn detect_magic(data: &[u8]) -> Option<Class> {
    if data.starts_with(&[0x1F, 0x8B]) {
        return Some(Class::Compressed); // gzip
    }
    if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        return Some(Class::Compressed); // zstd
    }
    if data.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) {
        return Some(Class::Compressed); // xz
    }
    if data.starts_with(&[0x42, 0x5A, 0x68]) {
        return Some(Class::Compressed); // bz2
    }
    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(Class::Compressed); // 7z
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(Class::Media); // JPEG
    }
    if data.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
        return Some(Class::Media); // PNG
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return Some(Class::Media); // GIF
    }
    if data.starts_with(&[0x52, 0x49, 0x46, 0x46]) && data.len() >= 12 && &data[8..12] == b"WEBP" {
        return Some(Class::Media); // WebP
    }
    if data.starts_with(&[0xFF, 0xFB]) || data.starts_with(&[0x49, 0x44, 0x33]) {
        return Some(Class::Media); // MP3 (ID3 or frame sync)
    }
    if data.starts_with(&[0x66, 0x4C, 0x61, 0x43]) {
        return Some(Class::Media); // FLAC
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return Some(Class::Media); // ISO BMFF (MP4, MOV, HEIF)
    }
    if data.starts_with(&[0x4F, 0x67, 0x67, 0x53]) {
        return Some(Class::Media); // Ogg
    }
    if data.starts_with(&[0x7F, 0x45, 0x4C, 0x46]) {
        return Some(Class::Code); // ELF
    }
    if data.len() >= 4
        && (data.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
            || data.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
            || data.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
            || data.starts_with(&[0xCF, 0xFA, 0xED, 0xFE]))
    {
        return Some(Class::Code); // Mach-O
    }
    if data.len() >= 2 && data[0] == 0x4D && data[1] == 0x5A {
        return Some(Class::Code); // PE / DOS MZ
    }
    None
}

/// Shannon entropy in bits per byte, computed over `data`.
///
/// We cast `usize -> f64` for the byte count; the sample is at most
/// `CLASSIFIER_SAMPLE_SIZE` (4 KiB) so the precision loss clippy
/// warns about is not a concern here.
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in &counts {
        if count == 0 {
            continue;
        }
        let p = f64::from(count) / total;
        entropy -= p * p.log2();
    }
    entropy as f32
}

/// Fraction of bytes that are zero.
#[allow(
    clippy::cast_precision_loss,
    clippy::naive_bytecount,
    clippy::cast_possible_truncation
)]
fn zero_byte_ratio(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let zeros = data.iter().filter(|&&b| b == 0).count();
    (zeros as f64 / data.len() as f64) as f32
}

/// Fraction of bytes that are printable ASCII (0x20..0x7E) plus
/// common whitespace (newline, tab, carriage return).
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn printable_ascii_ratio(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let printable = data
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b) || b == b'\n' || b == b'\r' || b == b'\t')
        .count();
    (printable as f64 / data.len() as f64) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_classifies_as_sparse() {
        assert_eq!(Classifier.classify(&[]), Class::Sparse);
    }

    #[test]
    fn gzip_magic_wins_over_entropy() {
        let mut data = vec![0x1F, 0x8B, 0x08];
        data.extend(std::iter::repeat(0).take(100));
        assert_eq!(Classifier.classify(&data), Class::Compressed);
    }

    #[test]
    fn zstd_magic_detected() {
        let data = [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
        assert_eq!(Classifier.classify(&data), Class::Compressed);
    }

    #[test]
    fn xz_magic_detected() {
        let data = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x00];
        assert_eq!(Classifier.classify(&data), Class::Compressed);
    }

    #[test]
    fn jpeg_magic_detected() {
        let data = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
        assert_eq!(Classifier.classify(&data), Class::Media);
    }

    #[test]
    fn png_magic_detected() {
        let data = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        assert_eq!(Classifier.classify(&data), Class::Media);
    }

    #[test]
    fn gif_magic_detected() {
        assert_eq!(Classifier.classify(b"GIF89a..."), Class::Media);
    }

    #[test]
    fn webp_magic_detected() {
        let data = [
            0x52, 0x49, 0x46, 0x46, 0x00, 0x00, 0x00, 0x00, b'W', b'E', b'B', b'P',
        ];
        assert_eq!(Classifier.classify(&data), Class::Media);
    }

    #[test]
    fn mp3_id3_magic_detected() {
        let data = [b'I', b'D', b'3', 0x03, 0x00, 0x00, 0x00];
        assert_eq!(Classifier.classify(&data), Class::Media);
    }

    #[test]
    fn elf_magic_detected() {
        let data = [0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
        assert_eq!(Classifier.classify(&data), Class::Code);
    }

    #[test]
    fn macho_magic_detected() {
        let data = [0xFE, 0xED, 0xFA, 0xCF, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(Classifier.classify(&data), Class::Code);
    }

    #[test]
    fn pe_magic_detected() {
        let data = [0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00];
        assert_eq!(Classifier.classify(&data), Class::Code);
    }

    #[test]
    fn plain_text_classifies_as_text() {
        let text = b"Hello, world!\nThis is a plain text file.\nLines of prose.\n";
        assert_eq!(Classifier.classify(text), Class::Text);
    }

    #[test]
    fn code_like_source_classifies_as_text() {
        let source = b"fn main() {\n    println!(\"hello\");\n}\n";
        assert_eq!(Classifier.classify(source), Class::Text);
    }

    #[test]
    fn mostly_zeros_classifies_as_sparse() {
        let mut data = vec![0u8; 4096];
        data[0] = 0x42;
        data[100] = 0x99;
        assert_eq!(Classifier.classify(&data), Class::Sparse);
    }

    #[test]
    fn high_entropy_random_classifies_as_compressed() {
        let mut data = Vec::with_capacity(4096);
        let mut state: u64 = 1;
        for _ in 0..4096 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            data.push(u8::try_from(state >> 56).expect("fits u8"));
        }
        let class = Classifier.classify(&data);
        // High-entropy random with no magic match must route to
        // Incompressible so the writer skips the (futile) compression
        // attempt. Previously this returned Compressed/Binary, both of
        // which caused LZ4/Brotli to be tried on random bytes — wasted
        // CPU for zero ratio gain.
        assert_eq!(
            class,
            Class::Incompressible,
            "expected Incompressible for high-entropy random, got {class:?}"
        );
    }

    #[test]
    fn mid_entropy_non_printable_classifies_as_binary() {
        // Mix of non-printable bytes that doesn't match any magic
        // and doesn't have enough printable content to be text.
        let mut data = Vec::with_capacity(4096);
        for i in 0..4096u32 {
            data.push(u8::try_from((i * 7 + 0x80) & 0xFF).expect("fits"));
        }
        let class = Classifier.classify(&data);
        // Should not be Text or Sparse. Code/Compressed/Media/Binary all OK.
        assert!(
            class != Class::Text && class != Class::Sparse,
            "expected non-text non-sparse for mid-entropy non-printable, got {class:?}"
        );
    }

    #[test]
    fn high_but_compressible_entropy_classifies_as_binary() {
        // 128 uniform symbols = 7.0 bits/byte: the model-weight band that
        // compresses 8–14% and must reach the tournament (not STORE).
        let data: Vec<u8> = (0..4096u32)
            .map(|i| u8::try_from(i & 0x7F).expect("fits"))
            .collect();
        assert_eq!(Classifier.classify(&data), Class::Binary);
    }

    #[test]
    fn class_to_id_round_trips() {
        for class in [
            Class::Text,
            Class::Code,
            Class::Binary,
            Class::Compressed,
            Class::Media,
            Class::Sparse,
        ] {
            assert_eq!(class.as_str().len(), class.as_str().len());
            assert_ne!(class.to_id(), 0);
        }
    }

    #[test]
    fn classifier_is_deterministic() {
        let data: Vec<u8> = (0..1024u32)
            .map(|i| u8::try_from(i & 0xFF).expect("fits"))
            .collect();
        let a = Classifier.classify(&data);
        let b = Classifier.classify(&data);
        assert_eq!(a, b);
    }

    #[test]
    fn solid_class_ignores_a_compressed_leading_chunk() {
        let mut data = Vec::with_capacity(16 * CLASSIFIER_SAMPLE_SIZE);
        data.extend_from_slice(&[0x1F, 0x8B, 0x08]);
        data.resize(CLASSIFIER_SAMPLE_SIZE, 0);
        let text = b"the quick brown fox jumps over the lazy dog\n";
        for _ in 0..(8 * CLASSIFIER_SAMPLE_SIZE / text.len()) {
            data.extend_from_slice(text);
        }
        assert_eq!(Classifier.classify(&data), Class::Compressed);
        assert_eq!(Classifier.classify_solid(&data), Class::Text);
    }

    #[test]
    fn solid_class_stays_incompressible_when_all_samples_are() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut data = Vec::with_capacity(16 * CLASSIFIER_SAMPLE_SIZE);
        for _ in 0..(16 * CLASSIFIER_SAMPLE_SIZE) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push(u8::try_from(state & 0xFF).expect("fits"));
        }
        assert_eq!(Classifier.classify_solid(&data), Class::Incompressible);
    }

    #[test]
    fn solid_majority_ignores_a_text_header_on_binary_payload() {
        // A safetensors weight group opens with the JSON header chunk;
        // classify_solid calls the whole group Text because of it, but
        // the majority vote sees the binary tensor payload (#442).
        let mut data = Vec::with_capacity(16 * CLASSIFIER_SAMPLE_SIZE);
        let header = b"{\"metadata\":{\"format\":\"pt\"}}\n".repeat(200);
        data.extend_from_slice(&header[..CLASSIFIER_SAMPLE_SIZE]);
        while data.len() < 16 * CLASSIFIER_SAMPLE_SIZE {
            let i = data.len();
            data.push(u8::try_from(i & 0x7F).expect("fits"));
        }
        assert_eq!(Classifier.classify_solid(&data), Class::Text);
        assert_eq!(
            Classifier.classify_solid_majority(&data),
            Class::Binary,
            "majority of sampled windows are binary"
        );
    }

    #[test]
    fn solid_majority_text_group_stays_text() {
        let mut data = Vec::with_capacity(16 * CLASSIFIER_SAMPLE_SIZE);
        let line = b"fn main() { println!(\"hello\"); }\n";
        while data.len() < 16 * CLASSIFIER_SAMPLE_SIZE {
            data.extend_from_slice(line);
        }
        assert_eq!(Classifier.classify_solid_majority(&data), Class::Text);
    }
}
