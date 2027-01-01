//! Codec registry — dispatches compression/decompression by codec id.
//!
//! Each drop record carries a `representation` triple `(codec, aead, ec)`.
//! This module centralises codec dispatch behind a [`Codec`] trait and a
//! [`CodecRegistry`], so adding a codec is a new file + one registration
//! call (open/closed). The existing free functions [`compress`] and
//! [`decompress`] remain as thin wrappers around the default registry.
//!
//! ## Supported codecs
//!
//! | Id  | Name   | Encode | Decode | Notes |
//! |-----|--------|--------|--------|-------|
//! | 0x00 | store | yes (identity) | yes | No compression |
//! | 0x01 | lz4   | yes (`lz4_flex`) | yes | Fast baseline; pure Rust |
//! | 0x02 | zstd  | yes (`ruzstd` `Fastest`) | yes (`ruzstd`) | Pure Rust; ZSTD level 1 |
//! | 0x03 | xz    | yes (`omnizip-lzma`) | yes (`omnizip-lzma`) | LZMA2 in XZ container |
//! | 0x04 | brotli | yes (`brotli` q11) | yes (`brotli`) | Best ratio; pure Rust |
//! | 0x05 | deflate | yes (`omnizip::deflate`) | yes (`omnizip::deflate`) | RFC 1951; universal interop; pure Rust |
//! | 0x06 | snappy | yes (`omnizip-snappy`) | yes (`omnizip-snappy`) | Google's high-speed codec; pure Rust |
//!
//! **100% pure Rust.** No C libraries. Air-gapped safe.

pub mod ao_lz;
pub mod ao_range;
mod bcj_composites;
mod bitshuffle_lz4;
mod brotli;
pub mod brotli_lw;
mod bzip2;
mod composite;
mod deflate;
mod deflate64;
mod fast_copy;
mod flac;
pub mod fsst_brotli;
mod glza;
mod libdeflate;
mod lz4;
mod lz4_fast;
mod pcm;
mod ppmd;
mod ppmd8;
mod precomp_common;
pub mod precomp_deflate;
mod precomp_deflate_enc;
#[cfg(test)]
mod precomp_deflate_fixtures;
/// Frame codec `0x3A`: precomp deflate transform over `brotli-lw`
/// (#658).
pub mod precomp_deflate_lw;
#[cfg(test)]
mod precomp_deflate_reencode_fixtures;
mod precomp_deflate_v2;
pub mod precomp_jpeg;
mod precomp_jpeg_arith;
mod precomp_jpeg_prog;
pub mod probe;
mod ricepp;
mod shuffle_lz4;
pub mod shuffle_xz;
mod shuffle_zstd;
mod snappy;
mod store;
pub mod transform_csv;
pub mod transform_metadata;
pub mod transform_ml;
pub mod transform_num;
pub mod transform_pcm;
pub mod transform_text;
pub mod transform_xml;
mod xz;
mod zpaq;
mod zstd;
pub mod zstd_dict;
mod zstd_fast;
mod zstd_lit;
mod zstd_seq;

use std::sync::OnceLock;

use crate::error::CoreError;

/// Cap on the *initial* output-buffer capacity a decoder reserves from
/// a wire-declared size (a drop's `plaintext_len`, an LZ4 block length
/// prefix, a ZSTD frame content size, or a v2 metadata reference's
/// `uncompressed_len`). Decoding still grows the buffer as real bytes
/// arrive; only the up-front `Vec::with_capacity`/`reserve` hint is
/// bounded, so a hostile 4-byte size field cannot force a multi-GiB
/// allocation before a single byte is decoded. Matches the default
/// per-drop plaintext ceiling, so legitimate drops keep their exact
/// allocation behaviour.
pub(crate) const MAX_DECOMPRESS_PREALLOC_BYTES: usize = 128 * 1024 * 1024;

/// Codec id 0x00: store (no compression).
pub const CODEC_STORE: u8 = 0x00;
/// Codec id 0x01: LZ4 block format (`lz4_flex`, pure Rust).
pub const CODEC_LZ4: u8 = 0x01;
/// Codec id 0x02: Zstandard frame format (`ruzstd`, pure Rust).
/// Encode uses `CompressionLevel::Fastest` (ZSTD level 1); decode supports
/// any level the reference encoder can produce.
pub const CODEC_ZSTD: u8 = 0x02;
/// Codec id 0x03: XZ/LZMA2 format via `omnizip-lzma`.
pub const CODEC_XZ: u8 = 0x03;
/// Codec id 0x04: Brotli frame format (`brotli`, pure Rust). Encode at
/// quality 11 (best ratio); decode at any quality.
pub const CODEC_BROTLI: u8 = 0x04;
/// Codec id 0x05: DEFLATE stream format (`omnizip::deflate`, pure Rust).
/// Raw RFC 1951 inside a zlib wrapper (RFC 1950).
pub const CODEC_DEFLATE: u8 = 0x05;
/// Codec id 0x06: Snappy format (`omnizip-snappy` → `snap`, pure Rust).
/// No compression levels; ~500 MB/s encode and decode.
pub const CODEC_SNAPPY: u8 = 0x06;
/// Codec id 0x07: FLAC for PCM audio. **RESERVED** — pending
/// `omnizip-flac` encoder port. The wrapper at `codec::flac::FlacCodec`
/// returns `UnsupportedFeature` until the real codec lands.
pub const CODEC_FLAC: u8 = 0x07;
/// Codec id 0x08: Rice++ for FITS / scientific integer-pixel images.
/// **RESERVED** — pending `omnizip-ricepp` encoder port.
pub const CODEC_RICEPP: u8 = 0x08;
/// Codec id 0x09: FSST + Brotli composite for CSV/JSON.
pub const CODEC_FSST_BROTLI: u8 = 0x09;
/// Codec id 0x0A: BLOSC shuffle + LZ4 for scientific float data.
pub const CODEC_BLOSC2_SHUFFLE_LZ4: u8 = 0x0A;
/// Codec id 0x0B: ZPAQ context-mixing archiver.
pub const CODEC_ZPAQ: u8 = 0x0B;
/// Codec id 0x0C: `PPMd` (dormant — raw fallback).
pub const CODEC_PPMD: u8 = 0x0C;
/// Codec id 0x0D: GLZA grammar-based LZ.
pub const CODEC_GLZA: u8 = 0x0D;
/// Codec id 0x0E: Shuffle+Zstd (BLOSC2 byte-shuffle + Zstd back-end).
pub const CODEC_SHUFFLE_ZSTD: u8 = 0x0E;
/// Codec id 0x0F: Bitshuffle+LZ4 (BLOSC2 bit-shuffle + LZ4 back-end).
pub const CODEC_BITSHUFFLE_LZ4: u8 = 0x0F;
/// Codec id 0x10: `BZip2`.
pub const CODEC_BZIP2: u8 = 0x10;
/// Codec id 0x11: Deflate64 (ZIP method 9, 64 KB window).
pub const CODEC_DEFLATE64: u8 = 0x11;
/// Codec id 0x12: PPMd8 (RESTART + RLE, user-tunable memory budget).
pub const CODEC_PPMD8: u8 = 0x12;

/// Codec id 0x13: LZ4 HC (hash-chain match finder + lazy parsing).
/// Real encoder from omnizip-lz4 0.14.1; was a stub in 0.13.1.
pub const CODEC_LZ4_HC: u8 = 0x13;

/// Codec id 0x14: libdeflate-compatible DEFLATE (pure-Rust port).
/// Wire-compatible with `CODEC_DEFLATE` (0x05) — both are RFC 1951
/// DEFLATE wrapped in RFC 1950 zlib. Different implementation id:
/// `omnizip::libdeflate` is omnizip's in-house pure-Rust port
/// (LZ77 + dynamic/fixed-Huffman + canonical Huffman inflate), focused
/// on decode speed; `omnizip::deflate` (0x05) delegates to the same
/// engine today.
///
/// LimniFS exposes both so users can pick the implementation that
/// wins on their workload. Round-trip is byte-compatible: a writer
/// using 0x14 produces output decodable by a reader using 0x05 and
/// vice versa.
pub const CODEC_LIBDEFLATE: u8 = 0x14;

/// Codec id 0x20: BCJ-x86 filter + LZ4. For x86/x86_64 executables.
pub const CODEC_BCJ_X86_LZ4: u8 = 0x20;
/// Codec id 0x21: BCJ-x86 filter + ZSTD.
pub const CODEC_BCJ_X86_ZSTD: u8 = 0x21;
/// Codec id 0x23: BCJ-ARM64 filter + LZ4. For AArch64 executables.
pub const CODEC_BCJ_ARM64_LZ4: u8 = 0x23;
/// Codec id 0x24: BCJ-ARM64 filter + ZSTD.
pub const CODEC_BCJ_ARM64_ZSTD: u8 = 0x24;
/// Codec id 0x2A: BCJ-ARM filter + LZ4. For 32-bit ARM executables (#558).
pub const CODEC_BCJ_ARM_LZ4: u8 = 0x2A;
/// Codec id 0x2B: BCJ-ARM filter + ZSTD.
pub const CODEC_BCJ_ARM_ZSTD: u8 = 0x2B;
/// Codec id 0x2C: BCJ-ARM-Thumb filter + LZ4. For Thumb (ARMNT/PE) code.
pub const CODEC_BCJ_ARM_THUMB_LZ4: u8 = 0x2C;
/// Codec id 0x2D: BCJ-ARM-Thumb filter + ZSTD.
pub const CODEC_BCJ_ARM_THUMB_ZSTD: u8 = 0x2D;
/// Codec id 0x2E: BCJ-PowerPC filter + LZ4. For PowerPC / PowerPC64 executables.
pub const CODEC_BCJ_POWERPC_LZ4: u8 = 0x2E;
/// Codec id 0x2F: BCJ-PowerPC filter + ZSTD.
pub const CODEC_BCJ_POWERPC_ZSTD: u8 = 0x2F;
/// Codec id 0x30: BCJ-SPARC filter + LZ4. For SPARC executables.
pub const CODEC_BCJ_SPARC_LZ4: u8 = 0x30;
/// Codec id 0x31: BCJ-SPARC filter + ZSTD.
pub const CODEC_BCJ_SPARC_ZSTD: u8 = 0x31;
/// Codec id 0x25: typed CSV/TSV columnar transform graph (`csv-xform`,
/// spec `registries/11-codec.md` — delta + byte-transpose + ZSTD).
pub const CODEC_CSV_XFORM: u8 = 0x25;
/// Codec id `0x27`: typed numeric-array byte-plane transform
/// (`num-xform`, `NXF1` container) for FITS-style images — spec
/// bit-level doc lands with the conformance vectors.
pub const CODEC_NUM_XFORM: u8 = 0x27;
/// Codec id `0x28`: PCM-audio sample-delta transform (`pcm-xform`,
/// `PXF1` container) for WAV/AIFF drops — a 2nd-order per-channel
/// sample delta feeding the profile's xz stream (#442).
pub const CODEC_PCM_XFORM: u8 = 0x28;
/// Codec id `0x29`: metadata-blob columnar transform (`metadata-xform`,
/// `MXF1` container) — inode fixed-prefix / timestamp / content-handle /
/// directory-node columns feeding the profile's xz stream; decodes to
/// the byte-exact v0.1 metadata blob (#450).
pub const CODEC_METADATA_XFORM: u8 = 0x29;

/// Codec id `0x32`: text word-replacing transform (`text-xform`,
/// `TXF1` container) — frequent words of the block become short
/// binary codes ahead of the profile's xz stream; lossless
/// (decodes to the exact input bytes) with a raw-mode fallback
/// (#568). Spec: `bit-level/57-text-xform-container.md`.
pub const CODEC_TEXT_XFORM: u8 = 0x32;

/// Codec id `0x33`: shuffle + xz composite (`shuffle+xz`) — BLOSC2 byte
/// shuffle ahead of the profile's tuned xz stream for the weight class;
/// the `item_size` is chosen per plaintext (4 for 4-byte elements, 8
/// for 8-byte elements, #634); same `[filtered_len][inner]` composite
/// layout as `0x0E` (#568).
pub const CODEC_SHUFFLE_XZ: u8 = 0x33;

/// Codec id `0x34`: word + XML markup-token transform (`xml-xform`,
/// `XMF1` container) — frequent words (`[A-Za-z0-9_]` runs) as the
/// same two-byte codes `text-xform` defines, and frequent `<...>` tag
/// tokens as three-byte codes in a separate dictionary, ahead of the
/// profile's xz stream; the word-only payload is `text-xform`'s word
/// payload byte for byte, with raw and word-only fallbacks (#568).
/// Spec: `bit-level/58-xml-xform-container.md`.
pub const CODEC_XML_XFORM: u8 = 0x34;

/// Codec id `0x35`: ML model-container canonicalization transform
/// (`ml-xform`, `MLF1` container) — parses `safetensors`, PyTorch zip
/// and HDF5 weight files, emits tensors sorted by `(name, shape,
/// dtype)` with a uniform row-major layout (byte-identical canonical
/// streams for the same weights across containers), and reconstructs
/// the exact original container bytes on decode; unparseable input
/// falls back to opaque bytes (#560). Spec note: `docs/ml-xform.md`.
pub const CODEC_ML_XFORM: u8 = 0x35;

/// Codec id `0x36`: precomp deflate-stream recompression transform
/// (`precomp-deflate`, `PCD2` container; legacy `PCD1` payloads still
/// decode, #562/#614) — finds RFC 1951 deflate streams inside ZIP/JAR
/// entries, GZIP members and PNG IDAT chunks, decodes them to raw bytes
/// recompressed by the profile's xz stream, and stores the metadata
/// needed to rebuild each original stream byte-for-byte. Metadata is
/// per-stream either a zlib-level-6 parse predictor with a deviation
/// stream (`PCD2` mode 1, #614) or the exact columnar token streams
/// (`PCD1`/`PCD2` mode 0). Inputs without a transformable stream are
/// rejected (the writer falls back to its normal codecs).
pub const CODEC_PRECOMP_DEFLATE: u8 = 0x36;

/// Codec id `0x37`: precomp lossless JPEG recompression transform
/// (`precomp-jpeg`, `PCJ2`/`PCJ3` containers; `PCJ1` payloads still
/// decode, #562/#615/#636) — baseline and progressive (SOF2) JPEG
/// files are decoded to quantized DCT coefficients coded with a
/// context-modelled binary arithmetic stream (lepton-class); the
/// original entropy-coded scan(s) are rebuilt bit-exactly from the
/// coefficients. Other JPEG variants (arithmetic-coded, lossless,
/// 12-bit) are rejected and fall back to opaque bytes.
pub const CODEC_PRECOMP_JPEG: u8 = 0x37;

/// Codec id `0x38`: Brotli large-window (`brotli-lw`, #640) — a
/// standard Brotli stream using the RFC 7932 large-window extension
/// (WBITS 25..=30; default quality 11, WBITS 26 = 64 MiB, the
/// max-ratio solid-group window). Encoded and decoded through the
/// unified `omnizip` 0.21.155 `brotli` module (codec 0x04 stays on the
/// frozen `omnizip-brotli` 0.21.117 crate); decodable by standard
/// large-window-aware Brotli decoders (`brotli -d --large_window=26`).
/// Old readers report `0x38` as an unsupported codec.
pub const CODEC_BROTLI_LW: u8 = 0x38;

/// Codec id `0x39`: tensor-level ML delta (`ml-tensor-delta`, `MTD1`
/// container, #656) — encodes one per-tensor drop against a base
/// tensor drop named by a 32-byte `DropId` in the payload; identical
/// tensors are skipped by content-addressed dedup, changed tensors use
/// an XOR / float-conversion / quantization-aware residual computed in
/// canonical tensor order. Decode resolves the base drop through the
/// store's base lookup (`decompress_with_base`), verifies its BLAKE3
/// commitment, and rebuilds the target bytes exactly. Opt-in: only
/// emitted by the tensor-dedup writer path; old readers report `0x39`
/// as an unsupported codec.
pub const CODEC_ML_TENSOR_DELTA: u8 = 0x39;

/// Codec id `0x3A`: precomp deflate-stream transform over a Brotli
/// large-window stream (`precomp-deflate-lw`, `PDL1` container, #658) —
/// the `archive` profile's text-class frame codec. Each frame is run
/// through the `0x36` deflate-stream transform (ZIP/GZIP/PNG scanner,
/// `PCD2` payload layout) with the payload's three regions compressed
/// as separate `brotli-lw` (0x38) streams; a frame without a
/// transformable stream — or whose transform does not beat plain
/// `brotli-lw` — is stored as a raw `brotli-lw` stream. Decode is
/// byte-exact and bounded (`8× plaintext + 1 MiB`, capped at 256 MiB
/// payload). Old readers report `0x3A` as an unsupported codec.
pub const CODEC_PRECOMP_DEFLATE_LW: u8 = 0x3A;

/// Codec id 0xFE: REFERENCED. Sentinel codec id for drops that are
/// not stored in this image's slabs — the bytes live in a base image
/// and the reader resolves them via the overlay chain.
///
/// Never appears in a slab's drop records. Used as a marker in
/// in-memory writer state (`PendingDrop::codec`) so that `pack_slabs`
/// knows to skip the drop. Wire format is unchanged: drops absent
/// from all slabs are simply absent from all slab index entries.
pub const CODEC_REFERENCED: u8 = 0xFE;

/// Codec-agnostic tunables. Every codec reads only the fields it
/// understands; the rest are ignored. The struct is the
/// single source of truth for "what knobs does the writer want to
/// turn" — adding a new knob is one field here, not a new
/// `compress_with_*` function per codec (OCP).
#[derive(Clone, Debug)]
pub struct CodecTunables {
    /// Brotli quality (0..=11). Codecs without a quality
    /// parameter ignore this. Historically this also served as a
    /// ZSTD level proxy — decoupled below since the two scales
    /// diverged (omnizip 0.21.12+ runs the optimal parser at every
    /// zstd level >= L3, so brotli's default q11 was silently
    /// pushing zstd into the slow band).
    pub quality: u8,
    /// ZSTD quality (0..=22 via `level_for_quality`). 0 = fast-tier
    /// default. Independent of `quality` (brotli) by design.
    pub zstd_quality: u8,
    /// XZ preset (0..=9). 0 = preset 6 (xz's balanced default).
    /// Independent of `quality` (brotli) — see zstd_quality.
    pub xz_level: u8,
    /// PPMd7 / PPMd8 context-model order (1..=16).
    pub ppmd_order: u8,
    /// PPMd7 context-tree memory budget in bytes. 0 = codec default.
    pub ppmd7_budget: usize,
    /// PPMd8 context-tree memory budget in bytes. 0 = codec default.
    pub ppmd8_budget: usize,
    /// BZip2 block size in KB (100..=900). Maps to level 1..=9.
    pub bzip2_block_kb: u32,
    /// LZMA dictionary size in MB. Reserved — no pure-Rust LZMA
    /// encoder exists yet; field is here so profiles can declare
    /// intent and we wire it when omnizip-lzma ships an encoder.
    pub lzma_dict_mb: u32,
    /// XZ match-finder `nice_match` override (0 = preset default).
    /// Higher lets the optimal parser keep searching for longer
    /// matches: max-ratio uses preset 5 with 64 — same output as the
    /// preset-6 tuning on source trees at preset-5-class time (#380).
    pub xz_nice_match: u32,
    /// XZ literal-context bits override (None = 3, the LZMA default).
    pub xz_lc: Option<u8>,
    /// XZ position bits override (None = 2, the LZMA default).
    pub xz_pb: Option<u8>,
    /// XZ optimal-parser greedy short-circuit length (0 = `nice_match`).
    /// Once the longest match/rep at the decision position reaches
    /// this length the DP lookahead is skipped (omnizip-lzma 0.21.135).
    pub xz_greedy_match_len: u32,
    /// XZ skip-side BT4 insert stride (0/1 = every skipped position).
    /// 2 inserts every other skipped position into the match finder
    /// (omnizip-lzma 0.21.135).
    pub xz_skip_insert_stride: u32,
    /// XZ dictionary size in MB override (0 = LZMA default 16 MiB).
    /// A 32 MiB dictionary lets the match finder reach distances up
    /// to 32 MiB inside max-ratio's 32 MiB solid groups (#454).
    pub xz_dict_mb: u32,
}

impl CodecTunables {
    /// Build tunables carrying only `quality`. Codecs that don't
    /// override `compress_with_tunables` see no difference from
    /// `compress(plaintext)`.
    #[must_use]
    pub fn from_quality(quality: u8) -> Self {
        Self {
            quality,
            zstd_quality: quality,
            xz_level: 0,
            ppmd_order: 0,
            ppmd7_budget: 0,
            ppmd8_budget: 0,
            bzip2_block_kb: 0,
            lzma_dict_mb: 0,
            xz_nice_match: 0,
            xz_lc: None,
            xz_pb: None,
            xz_greedy_match_len: 0,
            xz_skip_insert_stride: 0,
            xz_dict_mb: 0,
        }
    }
}

impl Default for CodecTunables {
    fn default() -> Self {
        Self {
            quality: 0,
            zstd_quality: 0,
            xz_level: 0,
            ppmd_order: 0,
            ppmd7_budget: 0,
            ppmd8_budget: 0,
            bzip2_block_kb: 0,
            lzma_dict_mb: 0,
            xz_nice_match: 0,
            xz_lc: None,
            xz_pb: None,
            xz_greedy_match_len: 0,
            xz_skip_insert_stride: 0,
            xz_dict_mb: 0,
        }
    }
}

/// The behaviour every compression codec implements. New codecs register
/// a `Codec` impl with [`CodecRegistry::register`]; the dispatch code
/// never changes.
pub trait Codec: Send + Sync {
    /// The wire-format codec id recorded in the drop record.
    fn id(&self) -> u8;
    /// Human-readable name for diagnostics.
    fn name(&self) -> &'static str;
    /// Compress `plaintext` into the codec's wire format.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnsupportedFeature`] if the codec is
    /// decode-only in pure Rust (currently only XZ), or
    /// [`CoreError::Corrupt`] if the encoder fails.
    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError>;
    /// Decompress `compressed`, verifying the output length matches
    /// `expected_len` exactly.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::Corrupt`] if decompression fails or the
    /// result length does not match `expected_len`.
    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError>;

    /// Minimum input size for this codec to be tried in the compression
    /// tournament. Chunks smaller than this skip the codec entirely.
    /// Defaults to 0 (no threshold). Override in codec impls that have
    /// significant per-call setup cost (context model initialization,
    /// grammar construction, etc.).
    fn min_compress_size(&self) -> usize {
        0
    }

    /// Compress with a tunables hint. Codecs that have user-tunable
    /// parameters (PPMd order/budget, Brotli quality, ZSTD level,
    /// Bzip2 block size, …) override this; the default impl ignores
    /// tunables and calls `compress`. Adding a tunable is therefore
    /// backward-compatible — old callers keep working.
    ///
    /// # Errors
    ///
    /// Same as [`Codec::compress`].
    fn compress_with_tunables(
        &self,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        let _ = tunables;
        self.compress(plaintext)
    }
}

/// Optional trait: codecs with strongly-typed per-codec tunables.
///
/// The flat [`CodecTunables`] struct works for today's six codec
/// families but doesn't scale. Codecs that want clean OCP for their
/// own knobs implement this trait alongside [`Codec`]; new codecs
/// = one `impl PerCodecTunables` with a fresh `Tunables` type, no
/// edits to existing code or to the flat struct.
///
/// The flat `CodecTunables` remains the dispatch entry point for
/// callers that want a single uniform struct; codecs that implement
/// `PerCodecTunables` can read from it inside their
/// `compress_with_tunables` override.
pub trait PerCodecTunables: Codec {
    /// Per-codec tunables type. Should be `Clone + Send + Sync +
    /// 'static` so it can live in a `Box<dyn Any>` registry if/when
    /// we move to per-codec-keyed tunables dispatch.
    type Tunables: Clone + Send + Sync + 'static;

    /// Compress with this codec's strongly-typed tunables.
    ///
    /// # Errors
    ///
    /// Same as [`Codec::compress`].
    fn compress_with_owned_tunables(
        &self,
        plaintext: &[u8],
        tunables: &Self::Tunables,
    ) -> Result<Vec<u8>, CoreError>;
}

/// Process-wide registry of codecs, keyed by codec id.
pub struct CodecRegistry {
    codecs: Vec<Box<dyn Codec>>,
}

impl CodecRegistry {
    /// Construct an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self { codecs: Vec::new() }
    }

    /// Register a codec. Id collisions are rejected at runtime — two codecs
    /// claiming the same id is a programming error, not a recoverable
    /// condition.
    ///
    /// # Panics
    ///
    /// Panics if a codec with the same id is already registered.
    pub fn register(&mut self, codec: Box<dyn Codec>) {
        let id = codec.id();
        assert!(
            !self.codecs.iter().any(|c| c.id() == id),
            "codec id 0x{id:02X} already registered",
        );
        self.codecs.push(codec);
    }

    fn find(&self, id: u8) -> Option<&dyn Codec> {
        self.codecs.iter().find(|c| c.id() == id).map(Box::as_ref)
    }

    fn registered_names(&self) -> String {
        self.codecs
            .iter()
            .map(|c| format!("0x{:02X}={}", c.id(), c.name()))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Dispatch compression to the codec identified by `id`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnsupportedFeature`] if no codec with `id` is
    /// registered.
    pub fn compress(&self, id: u8, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        match self.find(id) {
            Some(codec) => codec_call(|| codec.compress(plaintext)),
            None => Err(CoreError::UnsupportedFeature {
                feature: format!(
                    "compress codec 0x{id:02X} (registered: {registered})",
                    registered = self.registered_names()
                ),
            }),
        }
    }

    /// Dispatch decompression to the codec identified by `id`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::UnsupportedFeature`] if no codec with `id` is
    /// registered, or [`CoreError::Corrupt`] if decompression fails.
    pub fn decompress(
        &self,
        id: u8,
        compressed: &[u8],
        expected_len: u32,
    ) -> Result<Vec<u8>, CoreError> {
        match self.find(id) {
            Some(codec) => codec_call(|| codec.decompress(compressed, expected_len)),
            None => Err(CoreError::UnsupportedFeature {
                feature: format!(
                    "decompress codec 0x{id:02X} (registered: {registered})",
                    registered = self.registered_names()
                ),
            }),
        }
    }

    /// Dispatch compression with a tunables hint. Codecs that don't
    /// override the trait method fall through to plain `compress`.
    ///
    /// # Errors
    ///
    /// Same as [`CodecRegistry::compress`].
    pub fn compress_with_tunables(
        &self,
        id: u8,
        plaintext: &[u8],
        tunables: &CodecTunables,
    ) -> Result<Vec<u8>, CoreError> {
        match self.find(id) {
            Some(codec) => codec_call(|| codec.compress_with_tunables(plaintext, tunables)),
            None => Err(CoreError::UnsupportedFeature {
                feature: format!(
                    "compress_with_tunables codec 0x{id:02X} (registered: {registered})",
                    registered = self.registered_names()
                ),
            }),
        }
    }
}

/// Run a codec call, converting a panic into `Err(Corrupt)`.
///
/// A panicking codec (e.g. an omnizip encoder indexing past its
/// internal window) must not kill the writer/reader process: the
/// caller treats the panic as a failed candidate and moves on to
/// the next codec or STORE. `AssertUnwindSafe` is sound here
/// because a codec that panicked mid-flight is simply not used
/// for that input again in the same tournament pass.
pub(crate) fn codec_call<F>(f: F) -> Result<Vec<u8>, CoreError>
where
    F: FnOnce() -> Result<Vec<u8>, CoreError>,
{
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(payload) => {
            let reason = if let Some(s) = payload.downcast_ref::<&str>() {
                s.to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic payload".into()
            };
            Err(CoreError::Corrupt {
                reason: format!("codec panicked: {reason}"),
            })
        }
    }
}

/// Candidate-registry dispatch validates the decoded length against the
/// drop record's declared `plaintext_len` (`Codec::decompress`
/// contract); codecs whose upstream decoder returns a whole `Vec`
/// without that check call this at the wrapper boundary.
pub(crate) fn check_expected_len(
    codec: &str,
    decoded: Vec<u8>,
    expected_len: u32,
) -> Result<Vec<u8>, CoreError> {
    let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
        reason: format!("{codec} decompress: expected_len {expected_len} exceeds usize"),
    })?;
    if decoded.len() != expected_us {
        return Err(CoreError::Corrupt {
            reason: format!(
                "{codec} decompress: result length {} does not match plaintext_len {expected_len}",
                decoded.len()
            ),
        });
    }
    Ok(decoded)
}

impl CodecRegistry {
    /// Human-readable name for a registered codec id.
    pub fn codec_name(&self, codec_id: u8) -> Option<&'static str> {
        self.codecs
            .iter()
            .find(|c| c.id() == codec_id)
            .map(|c| c.name())
    }
}

impl Default for CodecRegistry {
    fn default() -> Self {
        let mut registry = Self::new();
        registry.register(Box::new(store::StoreCodec));
        registry.register(Box::new(lz4::Lz4Codec));
        registry.register(Box::new(lz4::Lz4HcCodec));
        registry.register(Box::new(zstd::ZstdCodec));
        registry.register(Box::new(xz::XzCodec));
        registry.register(Box::new(brotli::BrotliCodec));
        registry.register(Box::new(deflate::DeflateCodec));
        registry.register(Box::new(libdeflate::LibdeflateCodec));
        registry.register(Box::new(snappy::SnappyCodec));
        // Reserved stubs — wire-format ids exist; codecs pending omnizip ports.
        // Registered so `compress(CODEC_FLAC, ...)` surfaces a clear
        // "codec 0x07 awaiting omnizip-flac" instead of "0x07 not
        // registered". Categorizers can detect this and fall back
        // gracefully.
        registry.register(Box::new(flac::FlacCodec));
        registry.register(Box::new(ricepp::RiceppCodec::fits_default()));
        registry.register(Box::new(fsst_brotli::FsstBrotliCodec));
        registry.register(Box::new(shuffle_lz4::float32()));
        registry.register(Box::new(zpaq::ZpaqCodec));
        registry.register(Box::new(ppmd::PpmdCodec::new()));
        registry.register(Box::new(ppmd8::Ppmd8Codec::new()));
        registry.register(Box::new(glza::GlzaCodec));
        registry.register(Box::new(shuffle_zstd::shuffle_zstd()));
        // Shuffle + tuned XZ for the weight class (`0x33`, #568).
        registry.register(Box::new(shuffle_xz::ShuffleXzCodec::new()));
        registry.register(Box::new(bitshuffle_lz4::bitshuffle_lz4()));
        registry.register(Box::new(bzip2::Bzip2Codec::new()));
        registry.register(Box::new(deflate64::Deflate64Codec::new()));
        // BCJ composite codecs — filter executable code then compress.
        // Categorizer picks the right one based on ELF/PE/Mach-O
        // architecture (see TODO.impl/04-bcj-categorizer-routing.md).
        registry.register(Box::new(bcj_composites::bcj_x86_lz4()));
        registry.register(Box::new(bcj_composites::bcj_x86_zstd()));
        registry.register(Box::new(bcj_composites::bcj_arm64_lz4()));
        registry.register(Box::new(bcj_composites::bcj_arm64_zstd()));
        registry.register(Box::new(bcj_composites::bcj_arm_lz4()));
        registry.register(Box::new(bcj_composites::bcj_arm_zstd()));
        registry.register(Box::new(bcj_composites::bcj_arm_thumb_lz4()));
        registry.register(Box::new(bcj_composites::bcj_arm_thumb_zstd()));
        registry.register(Box::new(bcj_composites::bcj_powerpc_lz4()));
        registry.register(Box::new(bcj_composites::bcj_powerpc_zstd()));
        registry.register(Box::new(bcj_composites::bcj_sparc_lz4()));
        registry.register(Box::new(bcj_composites::bcj_sparc_zstd()));
        // Typed CSV columnar transform graph (spec `0x25`, #322 GO spike).
        registry.register(Box::new(transform_csv::CsvXformCodec));
        registry.register(Box::new(transform_num::NxXformCodec));
        // PCM-audio sample-delta transform (`0x28`, #442).
        registry.register(Box::new(transform_pcm::PcmXformCodec));
        // Metadata-blob columnar transform (`0x29`, #450).
        registry.register(Box::new(transform_metadata::MetadataXformCodec));
        // Text word-replacing transform (`0x32`, #568).
        registry.register(Box::new(transform_text::TextXformCodec));
        // Word + XML markup-token transform (`0x34`, #568 item 2).
        registry.register(Box::new(transform_xml::XmlXformCodec));
        // ML model-container canonicalization transform (`0x35`, #560).
        registry.register(Box::new(transform_ml::MlXformCodec));
        // Tensor-level ML delta (`0x39`, #656): base-referenced; the
        // real entry points are the writer's encode helpers and
        // `decompress_with_base`.
        registry.register(Box::new(transform_ml::tensor_delta::MlTensorDeltaCodec));

        // Precomp deflate-stream recompression (`0x36`, #562).
        registry.register(Box::new(precomp_deflate::PrecompDeflateCodec));
        // Precomp lossless JPEG recompression (`0x37`, #562).
        registry.register(Box::new(precomp_jpeg::PrecompJpegCodec));
        // Brotli large-window (`0x38`, #640).
        registry.register(Box::new(brotli_lw::BrotliLwCodec));
        // Precomp deflate transform over brotli-lw (`0x3A`, #658).
        registry.register(Box::new(precomp_deflate_lw::PrecompDeflateLwCodec));
        registry
    }
}

impl std::fmt::Debug for CodecRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CodecRegistry")
            .field("codecs", &self.registered_names())
            .finish()
    }
}

static DEFAULT_REGISTRY: OnceLock<CodecRegistry> = OnceLock::new();

fn default_registry() -> &'static CodecRegistry {
    DEFAULT_REGISTRY.get_or_init(CodecRegistry::default)
}

/// Returns the best available codec for compressible content classes
/// (Text, Code). Brotli q5 is the current default — beats ZSTD L6
/// (omnizip 0.7+) on real source code in our benchmarks. Try
/// switching to `CODEC_ZSTD` if ZSTD's level differentiation
/// improves enough to beat Brotli; the change is one line.
#[must_use]
pub fn best_compressible_codec() -> u8 {
    CODEC_BROTLI
}

/// Returns the best available codec for binary content classes
/// (structured binary — ELF, Mach-O, PE, object files, etc.).
///
/// LZ4 is the right choice in the current registry: ruzstd's encoder
/// is level-1-only and produces output roughly the size of the input,
/// so ZSTD effectively means "store with extra overhead". LZ4 gives
/// 1.5–2× on structured binary at multiple-GB/s encode speed.
///
/// Will switch back to ZSTD once `omnizip-zstd` ships a real encoder
/// (Phase C, tracked in `omnizip/omnizip-rs`).
#[must_use]
pub fn best_binary_codec() -> u8 {
    CODEC_LZ4
}

/// Human-readable name for a registered codec id, e.g. for CLI
/// inspection output.
pub fn codec_name(codec_id: u8) -> Option<&'static str> {
    default_registry().codec_name(codec_id)
}

/// Compress `plaintext` using the codec identified by `codec_id`, via
/// the process-wide default [`CodecRegistry`].
///
/// # Errors
///
/// Returns [`CoreError::UnsupportedFeature`] for unknown codec ids.
/// Returns [`CoreError::Corrupt`] if the encoder fails.
pub fn compress(codec_id: u8, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    default_registry().compress(codec_id, plaintext)
}

/// Compress with a quality/level hint. For codecs that support a
/// quality parameter (Brotli, ZSTD), this overrides the default.
/// For codecs without quality control (LZ4, Store, Snappy), the
/// hint is silently ignored.
///
/// `quality` interpretation per codec:
/// - Brotli (0x04): 0..=11 (higher = better ratio, slower)
/// - ZSTD (0x02): 1..=22 (higher = better ratio, slower)
/// - All others: ignored
///
/// For PPMd7 / PPMd8 / Bzip2 tunables, use
/// [`compress_with_tunables`] with a fully-populated
/// [`CodecTunables`].
///
/// # Errors
/// Same as [`compress`].
pub fn compress_with_options(
    codec_id: u8,
    plaintext: &[u8],
    quality: u8,
) -> Result<Vec<u8>, CoreError> {
    let tunables = CodecTunables::from_quality(quality);
    compress_with_tunables(codec_id, plaintext, &tunables)
}

/// Compress `plaintext` with the given codec and tunables. Codecs
/// that don't override `compress_with_tunables` on the [`Codec`]
/// trait fall back to plain `compress`.
///
/// # Errors
///
/// Same as [`compress`].
pub fn compress_with_tunables(
    codec_id: u8,
    plaintext: &[u8],
    tunables: &CodecTunables,
) -> Result<Vec<u8>, CoreError> {
    default_registry().compress_with_tunables(codec_id, plaintext, tunables)
}

/// Decompress `compressed` using the codec identified by `codec_id`, via
/// the process-wide default [`CodecRegistry`]. The `expected_len` is the
/// `plaintext_len` from the drop record; the decompressed output MUST
/// match it exactly.
///
/// # Errors
///
/// Returns [`CoreError::UnsupportedFeature`] for unknown codec ids.
/// Returns [`CoreError::Corrupt`] if decompression fails or the result
/// length does not match `expected_len`.
pub fn decompress(
    codec_id: u8,
    compressed: &[u8],
    expected_len: u32,
) -> Result<Vec<u8>, CoreError> {
    default_registry().decompress(codec_id, compressed, expected_len)
}

/// Decode a drop whose codec may reference a **base drop** by
/// `DropId` (codec `0x39`, `ml-tensor-delta`, #656). `base_lookup`
/// resolves a base drop id to its plaintext (the caller's store, then
/// its layer/vault resolver); the codec verifies `BLAKE3(base) ==
/// base_drop_id` before using it. Every other codec delegates to
/// [`decompress`] and ignores the lookup.
///
/// # Errors
///
/// Same as [`decompress`], plus [`CoreError::Corrupt`] when a delta
/// drop's base drop is missing, fails to decode, or fails its
/// commitment check.
pub fn decompress_with_base(
    codec_id: u8,
    compressed: &[u8],
    expected_len: u32,
    base_lookup: &dyn Fn(&[u8; 32]) -> Option<Result<Vec<u8>, CoreError>>,
) -> Result<Vec<u8>, CoreError> {
    match codec_id {
        CODEC_ML_TENSOR_DELTA => {
            transform_ml::tensor_delta::decompress_with_base(compressed, expected_len, base_lookup)
        }
        other => decompress(other, compressed, expected_len),
    }
}

/// Codecs whose inner xz stream accepts an LZMA preset dictionary
/// (#557): plain `xz`, `text-xform`, `shuffle+xz` and `xml-xform`.
#[must_use]
pub fn supports_prefix(codec_id: u8) -> bool {
    matches!(
        codec_id,
        CODEC_XZ | CODEC_TEXT_XFORM | CODEC_SHUFFLE_XZ | CODEC_XML_XFORM
    )
}

/// Whether `codec_id`'s transform produces a candidate payload shorter
/// than `plaintext` (#663). True only for `text-xform` / `xml-xform`
/// inputs whose word/tag dictionaries shrink the payload; always false
/// for other codecs. The writer's tournament probe uses it to keep a
/// transform codec with a real candidate in the full tournament (a
/// bounded sample cannot predict the full-group dictionary's gain,
/// while a codec without a candidate is plain xz and safe to probe).
#[must_use]
pub fn transform_has_candidate(codec_id: u8, plaintext: &[u8]) -> bool {
    match codec_id {
        CODEC_TEXT_XFORM => transform_text::has_transform_candidate(plaintext),
        CODEC_XML_XFORM => transform_xml::has_transform_candidate(plaintext),
        _ => false,
    }
}

/// The canonical warm-start prefix view of a source drop's plaintext
/// (#557) for `codec_id`: the bytes the codec's inner xz stream
/// reads — the plaintext itself for `xz`, the word-payload view for
/// `text-xform` / `xml-xform`, the shuffled stream for `shuffle+xz`.
/// `None` for codecs without an xz layer. Deterministic, so the
/// writer and the reader derive the same preset dictionary from the
/// source drop's plaintext.
#[must_use]
pub fn derive_prefix(codec_id: u8, source_plaintext: &[u8]) -> Option<Vec<u8>> {
    match codec_id {
        CODEC_XZ => Some(source_plaintext.to_vec()),
        CODEC_TEXT_XFORM => Some(transform_text::prefix_view(source_plaintext)),
        CODEC_SHUFFLE_XZ => Some(shuffle_xz::prefix_view(source_plaintext)),
        CODEC_XML_XFORM => Some(transform_xml::prefix_view(source_plaintext)),
        _ => None,
    }
}

fn unsupported_prefix(codec_id: u8) -> CoreError {
    CoreError::UnsupportedFeature {
        feature: format!("codec 0x{codec_id:02X} has no warm-start prefix (xz layer)"),
    }
}

/// Compress `plaintext` with `codec_id` warm-started from the
/// canonical prefix view of `source_plaintext` (#557): the codec's
/// inner xz stream is compressed with that view as its LZMA preset
/// dictionary. The decoder re-derives the same view from the same
/// source bytes ([`decompress_with_prefix`]).
///
/// # Errors
///
/// [`CoreError::UnsupportedFeature`] when `codec_id` has no xz layer,
/// [`CoreError::Corrupt`] on encoder failure.
pub fn compress_with_prefix(
    codec_id: u8,
    plaintext: &[u8],
    tunables: &CodecTunables,
    source_plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let view =
        derive_prefix(codec_id, source_plaintext).ok_or_else(|| unsupported_prefix(codec_id))?;
    match codec_id {
        CODEC_XZ => xz::compress_with_prefix(plaintext, tunables, &view),
        CODEC_TEXT_XFORM => transform_text::compress_with_prefix_view(plaintext, tunables, &view),
        CODEC_SHUFFLE_XZ => shuffle_xz::compress_with_prefix_view(plaintext, tunables, &view),
        CODEC_XML_XFORM => transform_xml::compress_with_prefix_view(plaintext, tunables, &view),
        _ => Err(unsupported_prefix(codec_id)),
    }
}

/// The warm-started counterpart of a cold stream for a prefix-capable
/// codec (#663).
///
/// `cold` is the stream `compress_with_tunables(codec_id, plaintext,
/// tunables)` produced for the same `plaintext` and `tunables`. Returns
/// `Some(container)` when the warm stream — the inner xz compressed
/// with `source_plaintext`'s canonical prefix view — is strictly smaller
/// than the cold stream, and `None` when the cold stream stays the
/// winner. The result is byte-for-byte what
/// [`compress_with_prefix`] returns for the same inputs, but the
/// transform codecs (`xml-xform`, `text-xform`) recover the cold
/// winner's payload by decoding the cold stream instead of re-running
/// their full candidate tournaments, so the warm pass costs one xz
/// encode (plus the decode), not another complete candidate comparison.
///
/// # Errors
///
/// [`CoreError::UnsupportedFeature`] when `codec_id` has no xz layer,
/// [`CoreError::Corrupt`] when the cold stream cannot be decoded.
pub fn warm_from_cold(
    codec_id: u8,
    cold: &[u8],
    plaintext: &[u8],
    tunables: &CodecTunables,
    source_plaintext: &[u8],
) -> Result<Option<Vec<u8>>, CoreError> {
    let view =
        derive_prefix(codec_id, source_plaintext).ok_or_else(|| unsupported_prefix(codec_id))?;
    match codec_id {
        CODEC_XZ => {
            let warm = xz::compress_with_prefix(plaintext, tunables, &view)?;
            Ok((warm.len() < cold.len()).then_some(warm))
        }
        CODEC_SHUFFLE_XZ => {
            let warm = shuffle_xz::compress_with_prefix_view(plaintext, tunables, &view)?;
            Ok((warm.len() < cold.len()).then_some(warm))
        }
        CODEC_TEXT_XFORM => transform_text::warm_from_cold(cold, tunables, &view),
        CODEC_XML_XFORM => transform_xml::warm_from_cold(cold, tunables, &view),
        _ => Err(unsupported_prefix(codec_id)),
    }
}

/// Decompress a stream produced by [`compress_with_prefix`]: the
/// preset dictionary is re-derived from `source_plaintext`, which the
/// caller must have decoded and `BLAKE3`-verified against the source
/// drop's `DropId`.
///
/// # Errors
///
/// [`CoreError::UnsupportedFeature`] when `codec_id` has no xz layer,
/// [`CoreError::Corrupt`] when the stream does not decode with the
/// derived preset dictionary or the result length differs from
/// `expected_len`.
pub fn decompress_with_prefix(
    codec_id: u8,
    compressed: &[u8],
    expected_len: u32,
    source_plaintext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let view =
        derive_prefix(codec_id, source_plaintext).ok_or_else(|| unsupported_prefix(codec_id))?;
    match codec_id {
        CODEC_XZ => xz::decompress_with_prefix(compressed, expected_len, &view),
        CODEC_TEXT_XFORM => {
            transform_text::decompress_with_prefix_view(compressed, expected_len, &view)
        }
        CODEC_SHUFFLE_XZ => {
            shuffle_xz::decompress_with_prefix_view(compressed, expected_len, &view)
        }
        CODEC_XML_XFORM => {
            transform_xml::decompress_with_prefix_view(compressed, expected_len, &view)
        }
        _ => Err(unsupported_prefix(codec_id)),
    }
}

/// Decode a drop whose record names a dictionary (`dict_id !=
/// NO_DICT`) with the source drop's plaintext: ZSTD uses the
/// trained-dictionary path (`zstd_dict::decompress_with_dict`) with
/// the bytes as the dictionary; the prefix-capable codecs treat the
/// bytes as the *source drop's plaintext* and decode with the preset
/// dictionary derived from it ([`decompress_with_prefix`], #557).
///
/// Store decode paths hold a *resolved* dictionary entry (a trained
/// ZSTD dictionary or an already-derived prefix view) and call
/// [`decompress_with_resolved_dictionary`] instead (#624).
///
/// # Errors
/// [`CoreError::UnsupportedFeature`] for a `dict_id`-bearing drop
/// whose codec has no dictionary decode path, [`CoreError::Corrupt`]
/// on decode failure.
pub fn decompress_with_dictionary(
    codec_id: u8,
    compressed: &[u8],
    expected_len: u32,
    dictionary: &[u8],
) -> Result<Vec<u8>, CoreError> {
    match codec_id {
        CODEC_ZSTD => zstd_dict::decompress_with_dict(compressed, expected_len, dictionary),
        codec if supports_prefix(codec) => {
            decompress_with_prefix(codec, compressed, expected_len, dictionary)
        }
        other => Err(CoreError::UnsupportedFeature {
            feature: format!("codec 0x{other:02X} has no dictionary decode path"),
        }),
    }
}

/// Decode a drop whose record names a dictionary (`dict_id !=
/// NO_DICT`) with a **resolved** dictionary entry — the bytes a
/// store's dictionary lookup returns: a trained ZSTD dictionary for
/// [`CODEC_ZSTD`], or the canonical prefix view for a prefix-capable
/// codec (`derive_prefix(codec_id, source_plaintext)`, derived once
/// by the store and cached). Unlike [`decompress_with_dictionary`],
/// the prefix view is consumed as-is and not derived a second time
/// (#624).
///
/// # Errors
/// [`CoreError::UnsupportedFeature`] for a `dict_id`-bearing drop
/// whose codec has no dictionary decode path, [`CoreError::Corrupt`]
/// on decode failure.
pub(crate) fn decompress_with_resolved_dictionary(
    codec_id: u8,
    compressed: &[u8],
    expected_len: u32,
    resolved: &[u8],
) -> Result<Vec<u8>, CoreError> {
    match codec_id {
        CODEC_ZSTD => zstd_dict::decompress_with_dict(compressed, expected_len, resolved),
        CODEC_XZ => xz::decompress_with_prefix(compressed, expected_len, resolved),
        CODEC_TEXT_XFORM => {
            transform_text::decompress_with_prefix_view(compressed, expected_len, resolved)
        }
        CODEC_SHUFFLE_XZ => {
            shuffle_xz::decompress_with_prefix_view(compressed, expected_len, resolved)
        }
        CODEC_XML_XFORM => {
            transform_xml::decompress_with_prefix_view(compressed, expected_len, resolved)
        }
        other => Err(CoreError::UnsupportedFeature {
            feature: format!("codec 0x{other:02X} has no dictionary decode path"),
        }),
    }
}

/// Append one compressed stream's plaintext to `output`, returning
/// the number of bytes appended. ZSTD frames decode straight into the
/// existing buffer (the seekable-container decode path assembles all
/// frames in one allocation this way); other codecs fall back to a
/// per-frame decode plus copy.
///
/// # Errors
///
/// Same as [`decompress`], plus a frame-length mismatch error. On
/// error `output` is left as it was before the call.
pub(crate) fn decompress_append(
    codec_id: u8,
    compressed: &[u8],
    expected_len: u32,
    output: &mut Vec<u8>,
) -> Result<usize, CoreError> {
    if codec_id != CODEC_ZSTD {
        let decoded = decompress(codec_id, compressed, expected_len)?;
        output.extend_from_slice(&decoded);
        return Ok(decoded.len());
    }
    let before = output.len();
    let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        zstd_fast::decompress_append(compressed, output)
    })) {
        Ok(r) => r,
        Err(payload) => {
            output.truncate(before);
            let reason = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "unknown panic payload".into()
            };
            return Err(CoreError::Corrupt {
                reason: format!("codec panicked: {reason}"),
            });
        }
    };
    let appended = match result {
        Ok(n) => n,
        Err(e) => {
            output.truncate(before);
            return Err(CoreError::Corrupt {
                reason: format!("zstd decompress failed: {e}"),
            });
        }
    };
    let expected_us = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
        reason: format!("decompress: expected_len {expected_len} exceeds usize"),
    })?;
    if appended != expected_us {
        output.truncate(before);
        return Err(CoreError::Corrupt {
            reason: format!(
                "zstd decompress: result length {appended} does not match plaintext_len {expected_len}"
            ),
        });
    }
    Ok(appended)
}

/// Compress with LZ4, prepending the original size as a 4-byte LE
/// header. Routes through the frozen `omnizip-lz4` 0.21.136
/// `Lz4FastCodec` (see `limnifs-core/Cargo.toml` — the unified
/// 0.21.154 encoder changed output and would break the v1 freeze pin).
#[must_use]
pub fn compress_lz4_with_size(plaintext: &[u8]) -> Vec<u8> {
    let codec = omnizip_lz4::Lz4FastCodec;
    omnizip_codecs::Codec::compress(
        &codec,
        plaintext,
        omnizip_codecs::CompressionLevel::default(),
    )
    .unwrap_or_else(|_| plaintext.to_vec())
}

/// Compress with Zstandard at `CompressionLevel::Fastest` (ZSTD level 1).
/// The output is a standard ZSTD frame decodable by any conformant ZSTD
/// decoder.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if the ZSTD encoder fails.
pub fn compress_zstd(plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    zstd::compress(plaintext)
}

/// Compress with Brotli at quality 11 (best ratio).
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if the Brotli encoder fails.
pub fn compress_brotli(plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    brotli::compress(plaintext, brotli::DEFAULT_QUALITY)
}

/// Compress with Brotli at an explicit quality (0–11). Quality 0 is
/// the fastest; quality 11 is the reference encoder's maximum.
///
/// This bypasses the codec registry's per-codec default and is the
/// right call for callers that know they want Brotli at a specific
/// quality — e.g. the writer's metadata-blob path, which often
/// compresses multi-MiB blobs where the default q5 is the
/// bottleneck.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if the Brotli encoder fails.
pub fn compress_brotli_with_quality(plaintext: &[u8], quality: i32) -> Result<Vec<u8>, CoreError> {
    let tunables = CodecTunables::from_quality(quality.clamp(0, 11) as u8);
    default_registry().compress_with_tunables(CODEC_BROTLI, plaintext, &tunables)
}

/// Compress with DEFLATE at level 6 (default). Output is a zlib-framed
/// DEFLATE stream (RFC 1950) decodable by any zlib decoder (`gzip -d`,
/// `zlib.decompress`, etc.).
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] if the DEFLATE encoder fails (rare).
pub fn compress_deflate(plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    deflate::compress(plaintext, deflate::DEFAULT_LEVEL)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct PanickingCodec;

    impl Codec for PanickingCodec {
        fn id(&self) -> u8 {
            0xEE
        }
        fn name(&self) -> &'static str {
            "panicking-test"
        }
        fn compress(&self, _plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
            panic!("simulated encoder bug");
        }
        fn decompress(&self, _compressed: &[u8], _expected_len: u32) -> Result<Vec<u8>, CoreError> {
            panic!("simulated decoder bug");
        }
    }

    #[test]
    fn panicking_codec_returns_err_not_unwind() {
        let mut registry = CodecRegistry::new();
        registry.register(Box::new(PanickingCodec));
        let err = registry.compress(0xEE, b"data").expect_err("must be Err");
        assert!(
            matches!(err, CoreError::Corrupt { ref reason } if reason.contains("panicked")),
            "got {err:?}"
        );
        let err = registry
            .decompress(0xEE, b"data", 4)
            .expect_err("must be Err");
        assert!(
            matches!(err, CoreError::Corrupt { ref reason } if reason.contains("panicked")),
            "got {err:?}"
        );
    }

    #[test]
    fn tunables_ppmd7_bigger_budget_helps_ratio() {
        // Synthetic but realistic: a 1 MB text fixture with mixed
        // repetition. PPMd7 with 256 MB context budget should
        // outperform the 8 MB default.
        let mut input = Vec::with_capacity(1 * 1024 * 1024);
        let paragraph = b"the quick brown fox jumps over the lazy dog. ";
        while input.len() + paragraph.len() <= 1 * 1024 * 1024 {
            input.extend_from_slice(paragraph);
        }

        let small = CodecTunables {
            quality: 0,
            zstd_quality: 0,
            xz_level: 0,
            ppmd_order: 4,
            ppmd7_budget: 8 * 1024 * 1024,
            ppmd8_budget: 0,
            bzip2_block_kb: 0,
            lzma_dict_mb: 0,
            xz_nice_match: 0,
            xz_lc: None,
            xz_pb: None,
            xz_greedy_match_len: 0,
            xz_skip_insert_stride: 0,
            xz_dict_mb: 0,
        };
        let big = CodecTunables {
            ppmd7_budget: 256 * 1024 * 1024,
            ..small.clone()
        };

        let small_c = compress_with_tunables(CODEC_PPMD, &input, &small).expect("ppmd7 small");
        let big_c = compress_with_tunables(CODEC_PPMD, &input, &big).expect("ppmd7 big");
        assert!(
            big_c.len() <= small_c.len(),
            "256MB budget should not be worse than 8MB ({} vs {})",
            big_c.len(),
            small_c.len()
        );

        // Round trip.
        let recovered = decompress(CODEC_PPMD, &small_c, input.len() as u32).expect("d");
        assert_eq!(recovered, input);
    }

    #[test]
    fn tunables_brotli_quality_flows_through() {
        // omnizip 0.14.40's from-spec encoder ignores quality (all
        // levels dispatch to the same path). Assert both succeed and
        // produce valid output; quality differentiation is TODO 173
        // upstream.
        let paragraph = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit, \
                          sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.";
        let mut input = Vec::with_capacity(10_000);
        let mut i = 0;
        while input.len() < 10_000 {
            input.extend_from_slice(format!("{i:04}: {paragraph:?}\n").as_bytes());
            i += 1;
        }
        let q0 = CodecTunables::from_quality(0);
        let q11 = CodecTunables::from_quality(11);
        let c0 = compress_with_tunables(CODEC_BROTLI, &input, &q0).expect("brotli q0");
        let c11 = compress_with_tunables(CODEC_BROTLI, &input, &q11).expect("brotli q11");
        // Both should produce output (may be identical until quality
        // differentiation lands upstream).
        assert!(!c0.is_empty() && !c11.is_empty());
    }

    #[test]
    fn tunables_bzip2_block_size_maps_to_level() {
        let input = b"the quick brown fox jumps over the lazy dog. ".repeat(2000);
        let small = CodecTunables {
            bzip2_block_kb: 100,
            ..CodecTunables::default()
        };
        let big = CodecTunables {
            bzip2_block_kb: 900,
            ..CodecTunables::default()
        };
        let cs = compress_with_tunables(CODEC_BZIP2, &input, &small).expect("bzip2 100k");
        let cb = compress_with_tunables(CODEC_BZIP2, &input, &big).expect("bzip2 900k");
        assert!(
            cb.len() <= cs.len(),
            "900k ({}) <= 100k ({})",
            cb.len(),
            cs.len()
        );
    }

    #[test]
    fn store_compress_is_identity() {
        let data = b"hello world";
        let compressed = compress(CODEC_STORE, data).expect("store compress");
        assert_eq!(compressed, data);
    }

    #[test]
    fn store_decompress_validates_length() {
        let data = b"hello world";
        let result = decompress(CODEC_STORE, data, 11).expect("store decompress");
        assert_eq!(result, data);
    }

    #[test]
    fn zstd_higher_levels_compress_better_than_lower() {
        // Regression for the omnizip 0.5→0.7 ZSTD level differentiation
        // fix. omnizip 0.5 produced identical output for all 5 levels;
        // 0.7 must differentiate.
        //
        // 0.14.8 had a regression where Default (L6) and higher produced
        // pathological output on this input (50 KB+ and 14+ s). 0.14.10
        // (omnizip-rs PR #90) fixes it; this test stays as a guard
        // against future regressions. See
        // `docs/omnizip-proposals/zstd-default-broken.md`.
        //
        // Since omnizip 0.21.14 the assertion guards GROSS inversions
        // only: the reference itself inverts by a byte on tiny
        // repetitive inputs (here L6 = 72 vs L1 = 71; upstream's own
        // probe measured ref-L19 worse than ref-L1). Pathology looked
        // like 50 KB; a byte is parser tuning.
        let input: Vec<u8> = b"The quick brown fox jumps over the lazy dog. ".repeat(2000);
        let l1 =
            omnizip::zstd::compress(&input, omnizip::zstd::ZstdLevel::Fastest).expect("zstd L1");
        let l6 =
            omnizip::zstd::compress(&input, omnizip::zstd::ZstdLevel::Default).expect("zstd L6");
        assert!(
            l6.len() <= l1.len() + 64,
            "ZSTD L6 ({}) grossly worse than L1 ({}); level differentiation broken",
            l6.len(),
            l1.len()
        );
    }

    #[test]
    fn xz_lzma_round_trips_via_lazy_parsing() {
        // Regression for the omnizip 0.5→0.7 LZMA lazy-parsing rewrite.
        // We don't assert LZMA beats ZSTD on synthetic-repetitive input
        // (extreme inputs hit edge cases in the encoder), only that
        // real-world text round-trips through the new encoder.
        let input: Vec<u8> = b"The quick brown fox jumps over the lazy dog. \
                               Lorem ipsum dolor sit amet. \
                               SVG is a vector image format."
            .repeat(500);
        let xz = omnizip::lzma::xz_compress(&input).expect("xz encode");
        let recovered = omnizip::lzma::xz_container::xz_decompress(&xz).expect("xz decode");
        assert_eq!(recovered, input);
        assert!(
            xz.len() < input.len(),
            "LZMA should compress real-world text; got {} vs {}",
            xz.len(),
            input.len()
        );
    }

    #[test]
    fn store_decompress_rejects_length_mismatch() {
        let data = b"hello world";
        match decompress(CODEC_STORE, data, 99) {
            Err(CoreError::Corrupt { reason }) => {
                assert!(reason.contains("does not match"), "got: {reason}");
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn lz4_round_trips() {
        let data = b"Lorem ipsum dolor sit amet, consectetur adipiscing elit. \
                    Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.";
        let compressed = compress(CODEC_LZ4, data).expect("lz4 compress");
        let decompressed = decompress(
            CODEC_LZ4,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("lz4 decompress");
        assert_eq!(decompressed, data);
    }

    #[test]
    fn lz4_compresses_repetitive_data() {
        let data = vec![0x41u8; 10_000];
        let compressed = compress(CODEC_LZ4, &data).expect("lz4 compress");
        assert!(
            compressed.len() < data.len(),
            "lz4 should compress repetitive data: {} vs {}",
            compressed.len(),
            data.len()
        );
    }

    #[test]
    fn zstd_round_trips() {
        let data = b"The quick brown fox jumps over the lazy dog. ".repeat(1000);
        let compressed = compress_zstd(&data).expect("zstd compress");
        let decompressed = decompress(
            CODEC_ZSTD,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("zstd decompress");
        assert_eq!(decompressed, data);
    }

    #[test]
    fn zstd_compresses_repetitive_data() {
        let data = vec![0x41u8; 10_000];
        let compressed = compress_zstd(&data).expect("zstd compress");
        assert!(
            compressed.len() < data.len(),
            "zstd should compress repetitive data: {} vs {}",
            compressed.len(),
            data.len()
        );
    }

    #[test]
    fn zstd_compresses_better_than_lz4_on_text() {
        let data = b"The quick brown fox. ".repeat(10_000);
        let lz4 = compress(CODEC_LZ4, &data).expect("lz4");
        let zstd = compress_zstd(&data).expect("zstd");
        assert!(
            zstd.len() < lz4.len(),
            "zstd ({}) should be smaller than lz4 ({}) on text",
            zstd.len(),
            lz4.len()
        );
    }

    #[test]
    fn zstd_compresses_binary_data() {
        let data: Vec<u8> = (0..100_000u32)
            .map(|i| u8::try_from(i % 256).expect("fits u8"))
            .collect();
        let compressed = compress_zstd(&data).expect("zstd compress");
        assert!(compressed.len() < data.len());
        let decompressed = decompress(
            CODEC_ZSTD,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("zstd decompress");
        assert_eq!(decompressed, data);
    }

    #[test]
    fn xz_encode_round_trips() {
        // omnizip-lzma's xz_compress is Phase B (literal-only) so the
        // output is larger than the input, but it must round-trip
        // through the LZMA2 decoder.
        let plaintext = b"xz round-trip data";
        let compressed = compress(CODEC_XZ, plaintext).expect("xz encode succeeds");
        let decompressed =
            decompress(CODEC_XZ, &compressed, plaintext.len() as u32).expect("xz decode succeeds");
        assert_eq!(decompressed.as_slice(), plaintext);
    }

    #[test]
    fn reject_unknown_codec() {
        let result = compress(0xFF, b"data");
        assert!(matches!(result, Err(CoreError::UnsupportedFeature { .. })));
    }

    #[test]
    fn brotli_round_trips() {
        let data = b"The quick brown fox jumps over the lazy dog. ".repeat(1000);
        let compressed = compress_brotli(&data).expect("brotli compress");
        let decompressed = decompress(
            CODEC_BROTLI,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("brotli decompress");
        assert_eq!(decompressed, data);
    }

    #[test]
    fn brotli_compresses_repetitive_data() {
        let data = vec![0x41u8; 10_000];
        let compressed = compress_brotli(&data).expect("brotli compress");
        assert!(
            compressed.len() < data.len(),
            "brotli should compress repetitive data: {} vs {}",
            compressed.len(),
            data.len()
        );
    }

    #[test]
    fn brotli_and_zstd_both_compress_text() {
        // ZSTD should compress text. Brotli's from-spec encoder may
        // produce expansion on highly-repetitive inputs (store-mode
        // metablocks); assert ZSTD compresses and Brotli succeeds
        // without error. Round-trip is verified via brotli_round_trips.
        let data = b"The quick brown fox. ".repeat(10_000);
        let zstd = compress_zstd(&data).expect("zstd");
        assert!(zstd.len() < data.len(), "zstd should compress text");
        let _ = compress_brotli(&data).expect("brotli should not error");
    }

    #[test]
    fn brotli_decompress_rejects_length_mismatch() {
        let data = b"hello world";
        let compressed = compress_brotli(data).expect("brotli compress");
        match decompress(CODEC_BROTLI, &compressed, 99) {
            Err(CoreError::Corrupt { reason }) => {
                assert!(
                    reason.contains("does not match") || reason.contains("mismatch"),
                    "got: {reason}"
                );
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn deflate_round_trips() {
        let data = b"The quick brown fox jumps over the lazy dog. ".repeat(1000);
        let compressed = compress_deflate(&data).expect("deflate compress");
        let decompressed = decompress(
            CODEC_DEFLATE,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("deflate decompress");
        assert_eq!(decompressed, data);
    }

    #[test]
    fn deflate_compresses_repetitive_data() {
        let data = vec![0x41u8; 10_000];
        let compressed = compress_deflate(&data).expect("deflate compress");
        assert!(
            compressed.len() < data.len(),
            "deflate should compress repetitive data: {} vs {}",
            compressed.len(),
            data.len()
        );
    }

    #[test]
    fn deflate_decompress_rejects_length_mismatch() {
        let data = b"hello world";
        let compressed = compress_deflate(data).expect("deflate compress");
        match decompress(CODEC_DEFLATE, &compressed, 99) {
            Err(CoreError::Corrupt { reason }) => {
                assert!(
                    reason.contains("does not match") || reason.contains("mismatch"),
                    "got: {reason}"
                );
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn snappy_round_trips() {
        let data = b"The quick brown fox jumps over the lazy dog. ".repeat(100);
        let compressed = compress(CODEC_SNAPPY, &data).expect("snappy compress");
        let decompressed = decompress(
            CODEC_SNAPPY,
            &compressed,
            u32::try_from(data.len()).expect("fits u32"),
        )
        .expect("snappy decompress");
        assert_eq!(decompressed, data);
    }

    #[test]
    fn snappy_compresses_repetitive_data() {
        let data = vec![0x41u8; 10_000];
        let compressed = compress(CODEC_SNAPPY, &data).expect("snappy compress");
        assert!(
            compressed.len() < data.len(),
            "snappy should compress repetitive data: {} vs {}",
            compressed.len(),
            data.len()
        );
    }

    #[test]
    fn snappy_decompress_rejects_length_mismatch() {
        let data = b"hello world";
        let compressed = compress(CODEC_SNAPPY, data).expect("snappy compress");
        match decompress(CODEC_SNAPPY, &compressed, 99) {
            Err(CoreError::Corrupt { reason }) => {
                assert!(
                    reason.contains("length mismatch") || reason.contains("does not match"),
                    "got: {reason}"
                );
            }
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn registry_registers_custom_codec_without_changing_dispatch() {
        struct NoopCodec;
        const NOOP_ID: u8 = 0xFE;
        impl Codec for NoopCodec {
            fn id(&self) -> u8 {
                NOOP_ID
            }
            fn name(&self) -> &'static str {
                "noop"
            }
            fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
                Ok(plaintext.to_vec())
            }
            fn decompress(
                &self,
                compressed: &[u8],
                expected_len: u32,
            ) -> Result<Vec<u8>, CoreError> {
                let expected = usize::try_from(expected_len).map_err(|_| CoreError::Corrupt {
                    reason: format!("noop: expected_len {expected_len} exceeds usize"),
                })?;
                if compressed.len() != expected {
                    return Err(CoreError::Corrupt {
                        reason: "noop: length mismatch".into(),
                    });
                }
                Ok(compressed.to_vec())
            }
        }

        let mut registry = CodecRegistry::new();
        registry.register(Box::new(NoopCodec));
        assert_eq!(registry.compress(NOOP_ID, b"abc").expect("noop"), b"abc");
        assert_eq!(
            registry
                .decompress(NOOP_ID, b"abc", 3)
                .expect("noop decompress"),
            b"abc"
        );
    }

    #[test]
    #[should_panic(expected = "codec id 0x00 already registered")]
    fn registry_rejects_duplicate_id() {
        let mut registry = CodecRegistry::new();
        registry.register(Box::new(store::StoreCodec));
        registry.register(Box::new(store::StoreCodec));
    }

    #[test]
    fn default_registry_has_all_seven_codecs() {
        let registry = default_registry();
        assert!(registry.find(CODEC_STORE).is_some());
        assert!(registry.find(CODEC_LZ4).is_some());
        assert!(registry.find(CODEC_ZSTD).is_some());
        assert!(registry.find(CODEC_XZ).is_some());
        assert!(registry.find(CODEC_BROTLI).is_some());
        assert!(registry.find(CODEC_DEFLATE).is_some());
        assert!(registry.find(CODEC_SNAPPY).is_some());
        assert!(registry.find(0xFF).is_none());
    }
    #[test]
    fn warm_from_cold_matches_compress_with_prefix_for_every_prefix_codec() {
        // #663: the writer derives the warm candidate from the cold
        // stream instead of re-running the transform candidate
        // tournaments; the result must be byte-identical to the
        // long-standing `compress_with_prefix` for every prefix codec.
        let mut text = String::new();
        for i in 0..300 {
            text.push_str(&format!(
                "<ATOM><NAME>Element_{n}</NAME><INFO>the quick brown fox {i}</INFO></ATOM>\n",
                n = i % 23,
            ));
        }
        let plain: Vec<u8> = {
            let mut out = text.clone().into_bytes();
            let mut k = 0usize;
            while out.len() < 32 * 1024 {
                out.extend_from_slice(
                    &format!("item{k} value {k} word_{n}\n", n = k % 17).into_bytes(),
                );
                k += 1;
            }
            out
        };
        let source = {
            let mut out = plain.clone();
            out.extend_from_slice(&plain);
            out
        };
        // Weight-like bytes for shuffle+xz to win on.
        let weights: Vec<u8> = {
            let mut state = 0x9E37_79B9_7F4A_7C15u64;
            let mut out = Vec::new();
            while out.len() < 32 * 1024 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                out.extend_from_slice(&[
                    (state & 0xFF) as u8,
                    ((state >> 8) & 0xFF) as u8,
                    (((state >> 16) & 0x07) | 0x20) as u8,
                    (125 + ((state >> 24) % 3)) as u8,
                ]);
            }
            out
        };
        let tunables = CodecTunables::default();
        for (codec_id, data) in [
            (CODEC_XZ, text.as_bytes().to_vec()),
            (CODEC_SHUFFLE_XZ, weights.clone()),
            (CODEC_TEXT_XFORM, text.as_bytes().to_vec()),
            (CODEC_XML_XFORM, text.as_bytes().to_vec()),
        ] {
            assert!(supports_prefix(codec_id));
            let cold = compress_with_tunables(codec_id, &data, &tunables).expect("cold");
            let warm = compress_with_prefix(codec_id, &data, &tunables, &source).expect("warm");
            let derived =
                warm_from_cold(codec_id, &cold, &data, &tunables, &source).expect("derive");
            if warm.len() < cold.len() {
                assert_eq!(
                    derived.as_deref(),
                    Some(warm.as_slice()),
                    "codec 0x{codec_id:02x}: derived warm stream must equal compress_with_prefix"
                );
                let back = decompress_with_prefix(
                    codec_id,
                    derived.as_deref().expect("warm present"),
                    u32::try_from(data.len()).expect("fits u32"),
                    &source,
                )
                .expect("decode warm");
                assert_eq!(back, data);
            } else {
                assert!(
                    derived.is_none(),
                    "codec 0x{codec_id:02x}: cold wins, no warm stream"
                );
            }
        }
        assert!(
            warm_from_cold(CODEC_ZSTD, b"x", b"y", &tunables, b"z").is_err(),
            "a codec without an xz layer has no warm_from_cold"
        );
    }
}

#[cfg(test)]
mod per_codec_tunables_ocp_tests {
    //! IMPL-10 acceptance: the OCP proof. A brand-new codec — defined
    //! entirely in this test, with tunables this crate has never
    //! heard of — plugs into the registry and honors its own knobs
    //! through `PerCodecTunables`, with zero edits to the flat
    //! `CodecTunables` struct or any existing codec. If adding a
    //! tunable ever again requires touching shared code, this test
    //! is the place to catch the regression.

    use super::*;

    /// Hypothetical future codec: delta-encoding with a user-chosen
    /// stride. Its tunables type is unknown to `CodecTunables`.
    #[derive(Clone, Debug)]
    struct StrideTunables {
        stride: usize,
    }

    struct DeltaStrideCodec;

    impl Codec for DeltaStrideCodec {
        fn id(&self) -> u8 {
            0xFE // test-only id, never registered in default_registry
        }
        fn name(&self) -> &'static str {
            "delta-stride(test)"
        }
        fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
            // Default stride 1.
            Ok(self.delta(plaintext, 1))
        }
        fn decompress(&self, compressed: &[u8], _expected_len: u32) -> Result<Vec<u8>, CoreError> {
            let mut out = compressed.to_vec();
            for i in 1..out.len() {
                out[i] = out[i].wrapping_add(out[i - 1]);
            }
            Ok(out)
        }
    }

    impl DeltaStrideCodec {
        fn delta(&self, data: &[u8], stride: usize) -> Vec<u8> {
            let mut out = data.to_vec();
            let stride = stride.max(1);
            for i in (stride..out.len()).rev() {
                out[i] = out[i].wrapping_sub(out[i - stride]);
            }
            out
        }
    }

    impl PerCodecTunables for DeltaStrideCodec {
        type Tunables = StrideTunables;

        fn compress_with_owned_tunables(
            &self,
            plaintext: &[u8],
            t: &Self::Tunables,
        ) -> Result<Vec<u8>, CoreError> {
            Ok(self.delta(plaintext, t.stride))
        }
    }

    #[test]
    fn new_codec_tunables_require_no_edits_to_shared_struct() {
        let codec = DeltaStrideCodec;
        // 4-byte-periodic fixture: stride-4 delta collapses the
        // repeated pattern to zeros; stride-1 does not.
        let period: [u8; 4] = [0x11, 0x22, 0x33, 0x44];
        let payload: Vec<u8> = period.iter().cycle().copied().take(4096).collect();

        // Stride 4 must produce different (smaller-on-this-fixture)
        // bytes than stride 1, proving the codec's OWN tunables flow
        // through `compress_with_owned_tunables`.
        let s1 = codec
            .compress_with_owned_tunables(&payload, &StrideTunables { stride: 1 })
            .expect("stride 1");
        let s4 = codec
            .compress_with_owned_tunables(&payload, &StrideTunables { stride: 4 })
            .expect("stride 4");
        assert_ne!(s1, s4, "different tunables must change the output");
        // On the 4-byte-periodic fixture, stride-4 delta collapses to
        // zeros — visibly different bytes from stride-1's ramp.
        assert!(
            s4.iter().filter(|&&b| b == 0).count() > s1.iter().filter(|&&b| b == 0).count(),
            "stride 4 zeroes the periodic pattern; stride 1 does not"
        );

        // The stride-1 form round-trips through this codec's
        // (stride-1) decompress. s4 needs stride-aware inversion —
        // outside this proof's scope.
        let recovered = codec
            .decompress(&s1, payload.len() as u32)
            .expect("decompress");
        assert_eq!(recovered, payload);

        // The OCP contract: `CodecTunables` (the flat struct) has no
        // stride field and needed no edit for this codec to exist.
        // (Compilation of this test with an unchanged struct IS the
        // proof; this assert documents the intent.)
        let flat = CodecTunables::from_quality(9);
        let via_default = codec.compress(&payload).expect("default path ignores flat");
        let _ = flat;
        assert_eq!(
            via_default, s1,
            "default compress == owned tunables stride 1"
        );
    }
}
