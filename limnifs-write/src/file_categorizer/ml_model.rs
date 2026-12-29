//! ML model-container categorizer — routes model weight files
//! (`safetensors`, PyTorch zip, HDF5 checkpoints) to the `ml-xform`
//! canonicalization codec (`0x35`, #560).
//!
//! Detection is content-based (no extension requirement): the
//! `safetensors` JSON header, the ZIP central directory with a stored
//! `data.pkl` entry, or the HDF5 magic plus a supported superblock
//! version. Files under 4 KiB are not claimed (the transform pays for
//! itself on real checkpoints, not on tiny blobs), and files larger
//! than the profile's whole-file limit fall through to normal chunking
//! (the transformed representation is a whole-container drop).

use std::path::Path;

use super::{Categorization, FileCategorizer};
use limnifs_core::codec::{transform_ml, CODEC_ML_XFORM};

/// Minimum size for the whole-file model transform.
const MIN_ML_SIZE: usize = 4 * 1024;

pub struct MlModelCategorizer;

impl FileCategorizer for MlModelCategorizer {
    fn name(&self) -> &'static str {
        "ml-model"
    }

    fn categories(&self) -> &'static [&'static str] {
        &["ml-model/container"]
    }

    fn categorize(&self, _path: &Path, data: &[u8]) -> Option<Categorization> {
        if data.len() < MIN_ML_SIZE {
            return None;
        }
        transform_ml::recognize(data)?;
        Some(Categorization {
            codec_id: CODEC_ML_XFORM,
            codec_params: Vec::new(),
            category: "ml-model/container",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn small_files_are_not_claimed() {
        let cat = MlModelCategorizer;
        let data = vec![0u8; 1024];
        assert!(cat
            .categorize(&PathBuf::from("/tmp/model.safetensors"), &data)
            .is_none());
    }

    #[test]
    fn non_container_bytes_are_not_claimed() {
        let cat = MlModelCategorizer;
        let data = vec![0x41u8; 64 * 1024];
        assert!(cat
            .categorize(&PathBuf::from("/tmp/data.bin"), &data)
            .is_none());
    }

    #[test]
    fn synthetic_safetensors_is_claimed() {
        // Build a minimal safetensors file (> 4 KiB) inline.
        let payload = vec![7u8; 8192];
        let header =
            format!("{{\"w\":{{\"dtype\":\"F32\",\"shape\":[2048],\"data_offsets\":[0,8192]}}}}");
        let mut data = Vec::new();
        data.extend_from_slice(&(header.len() as u64).to_le_bytes());
        data.extend_from_slice(header.as_bytes());
        data.extend_from_slice(&payload);
        let cat = MlModelCategorizer;
        let c = cat
            .categorize(&PathBuf::from("/tmp/model.safetensors"), &data)
            .expect("claimed");
        assert_eq!(c.codec_id, CODEC_ML_XFORM);
        assert_eq!(c.category, "ml-model/container");
    }
}
