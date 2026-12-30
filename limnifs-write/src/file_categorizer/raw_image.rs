//! Raw image categorizer — routes PNG and JPEG files to the precomp
//! transforms (`precomp-deflate` `0x35`, `precomp-jpeg` `0x36`, #562).
//!
//! Image files are poor fits for the generic codecs on the chunk path:
//! a JPEG's entropy-coded scan and a PNG's `IDAT` zlib stream look
//! like noise to LZMA, and the chunk classifier labels whole images
//! `Media` (a STORE class), so a chunked image would be stored raw.
//! Claiming the whole file lets the precomp transforms see the entire
//! container: `precomp-deflate` decodes the PNG zlib stream and
//! `precomp-jpeg` decodes the baseline JPEG DCT coefficients, both
//! ahead of the profile's xz stream (the general Brotli/ZSTD winner
//! stays in competition and the smallest encoding wins).
//!
//! The claim is pure magic-byte detection — the codecs reject any
//! variant they cannot rebuild byte-exactly (arithmetic-coded scans,
//! 12-bit PNGs, …) and the general codec wins for those files, so the
//! categorizer never has to parse deeply.
//!
//! Detection:
//! - PNG (`\x89PNG\r\n\x1a\n`) → `precomp-deflate` (`IDAT` stream);
//! - JPEG (`FF D8 FF`) → `precomp-jpeg` (baseline and progressive
//!   Huffman scans).

use std::path::Path;

use super::{Categorization, FileCategorizer};
use limnifs_core::codec::{CODEC_PRECOMP_DEFLATE, CODEC_PRECOMP_JPEG};

/// Precomp image routing enabled (see #562). Flip to `false` to
/// restore plain generic-codec routing for PNG/JPEG files.
const PRECOMP_IMAGE_ENABLED: bool = true;

/// Smallest file worth a whole-file claim: below this the per-drop
/// framing and transform header outweigh any gain (and files at or
/// below the inline threshold never reach the categorizer anyway).
const MIN_IMAGE_SIZE: usize = 1024;

/// PNG signature.
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

pub struct RawImageCategorizer;

impl FileCategorizer for RawImageCategorizer {
    fn name(&self) -> &'static str {
        "raw-image"
    }

    fn categories(&self) -> &'static [&'static str] {
        &["image/png", "image/jpeg"]
    }

    fn first_byte_hint(&self) -> Option<&'static [u8]> {
        Some(&[0x89, 0xFF])
    }

    fn categorize(&self, _path: &Path, data: &[u8]) -> Option<Categorization> {
        if !PRECOMP_IMAGE_ENABLED || data.len() < MIN_IMAGE_SIZE {
            return None;
        }
        if data.starts_with(PNG_MAGIC) {
            return Some(Categorization {
                codec_id: CODEC_PRECOMP_DEFLATE,
                codec_params: Vec::new(),
                category: "image/png",
            });
        }
        if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            return Some(Categorization {
                codec_id: CODEC_PRECOMP_JPEG,
                codec_params: Vec::new(),
                category: "image/jpeg",
            });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_png_and_jpeg_only() {
        let mut png = vec![0u8; 2048];
        png[..8].copy_from_slice(PNG_MAGIC);
        let cat = RawImageCategorizer
            .categorize(Path::new("a.png"), &png)
            .expect("png claimed");
        assert_eq!(cat.codec_id, CODEC_PRECOMP_DEFLATE);
        assert_eq!(cat.category, "image/png");

        let mut jpg = vec![0u8; 2048];
        jpg[..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        let cat = RawImageCategorizer
            .categorize(Path::new("a.jpg"), &jpg)
            .expect("jpeg claimed");
        assert_eq!(cat.codec_id, CODEC_PRECOMP_JPEG);

        assert!(RawImageCategorizer
            .categorize(Path::new("a.bin"), &vec![0u8; 2048])
            .is_none());
        // Tiny inputs are not claimed.
        assert!(RawImageCategorizer
            .categorize(Path::new("tiny.png"), &png[..64])
            .is_none());
    }
}
