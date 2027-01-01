//! ZPAQ codec (id 0x0B): context-mixing archiver.
//!
//! Wraps `omnizip-zpaq` 0.11. Phase 2: multi-model context mixing
//! (4 prediction models + adaptive mixer). Validated ratios: 0.57%
//! on repetitive text (4.5 MB), 47.86% on Rust source (511 KB).
//!
//! Clean-room implementation from Matt Mahoney's public-domain
//! ZPAQ specification. No GPL code in the source tree.

use crate::codec::check_expected_len;
use crate::codec::Codec;
use crate::codec::CODEC_ZPAQ;
use crate::error::CoreError;

pub struct ZpaqCodec;

impl Codec for ZpaqCodec {
    fn id(&self) -> u8 {
        CODEC_ZPAQ
    }
    fn name(&self) -> &'static str {
        "zpaq"
    }

    fn min_compress_size(&self) -> usize {
        4096
    }

    fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
        Ok(omnizip::zpaq::compress(plaintext))
    }

    fn decompress(&self, compressed: &[u8], expected_len: u32) -> Result<Vec<u8>, CoreError> {
        let out = omnizip::zpaq::decompress(compressed).map_err(|e| CoreError::Corrupt {
            reason: format!("zpaq decompress: {e}"),
        })?;
        check_expected_len("zpaq", out, expected_len)
    }
}
