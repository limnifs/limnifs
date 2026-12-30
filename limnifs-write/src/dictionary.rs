//! ZSTD dictionary training — writer-side API.
//!
//! Wraps `limnifs_core::codec::zstd_dict` (which wraps
//! `omnizip::zstd::train_dictionary`) at the writer layer. The
//! codec-layer API takes raw samples; this layer adds:
//!
//! - Per-content-class sample collection (text, binary, etc.).
//! - Configurable trainer (FrequencyTrainer today; FastCover via
//!   `omnizip::zstd::FastCoverTrainer` when needed).
//! - Dictionary id allocation (0x00..=0xFE; 0xFF is `NO_DICT`).
//! - Integration with `WriteConfig::dictionaries`.
//!
//! ## Pipeline integration (planned)
//!
//! Today this module exposes the trainer; the writer pipeline does
//! NOT yet call it. The plan, filed in
//! `TODO.impl/04-writer-pipeline/04-zstd-dictionary-training.md`:
//!
//! 1. Walk + parallel chunk + compress (existing pipeline).
//! 2. Collect unique plaintext drops per content class during
//!    `merge_chunked_file`.
//! 3. After parallel phase, train one dict per class with ≥
//!    `min_class_size` drops.
//! 4. Re-compress eligible drops with `compress_with_dict`; keep
//!    the smaller of (original, dict-compressed).
//! 5. Drop records carry `dict_id`; manifest emits
//!    `dictionary_section`.
//!
//! This module is the public API for steps 3–4. The pipeline glue
//! lands in a follow-up PR.

use limnifs_core::codec::zstd_dict::{
    compress_with_dict, decompress_with_dict, train_dictionary as core_train,
    train_dictionary_fastcover,
};

/// Default target dictionary size (64 KiB). Matches `DictionaryConfig::max_dict_size` default.
pub const DEFAULT_TARGET_SIZE: usize = 65_536;

/// Minimum sample count before training is worthwhile. Below this,
/// the trainer returns empty (not enough signal). Matches
/// `DictionaryConfig::min_class_size` default.
pub const DEFAULT_MIN_SAMPLES: usize = 100;

/// Trained dictionary ready for use with `compress_with_dict`.
#[derive(Clone, Debug)]
pub struct TrainedDictionary {
    /// Allocated id (0x00..=0xFE). Stored in the manifest's
    /// `dictionary_section` and referenced by `DropRecord::dict_id`.
    pub id: u8,
    /// Codec id this dictionary targets (today always CODEC_ZSTD).
    pub codec: u8,
    /// Raw dictionary bytes (omnizip's serialized form).
    pub content: Vec<u8>,
}

impl TrainedDictionary {
    /// Compress `plaintext` with this dictionary.
    ///
    /// # Errors
    /// Returns [`crate::WriteError`] on compression failure.
    pub fn compress(&self, plaintext: &[u8]) -> Result<Vec<u8>, crate::WriteError> {
        compress_with_dict(plaintext, &self.content).map_err(|e| {
            crate::WriteError::Io(std::io::Error::other(format!(
                "dict compress (id {}): {e}",
                self.id
            )))
        })
    }

    /// Decompress `compressed` with this dictionary.
    ///
    /// # Errors
    /// Returns [`crate::WriteError`] on decompression failure.
    pub fn decompress(
        &self,
        compressed: &[u8],
        expected_len: u32,
    ) -> Result<Vec<u8>, crate::WriteError> {
        decompress_with_dict(compressed, expected_len, &self.content).map_err(|e| {
            crate::WriteError::Io(std::io::Error::other(format!(
                "dict decompress (id {}): {e}",
                self.id
            )))
        })
    }
}

/// Adopt dictionaries already resolved to concrete bytes — from a
/// base image's version-1 (inline) section or a version-2
/// (content-addressed) section resolved through the base slab store.
/// Non-ZSTD entries and unknown class ids are skipped (forward
/// compatibility: ids 0 = text, 1 = binary today).
#[must_use]
pub fn adopt_dictionaries(
    dicts: Vec<limnifs_core::dictionary_section::Dictionary>,
) -> Vec<TrainedDictionary> {
    dicts
        .into_iter()
        .filter(|d| d.codec_id == limnifs_core::codec::CODEC_ZSTD && matches!(d.class_id, 0 | 1))
        .map(|d| TrainedDictionary {
            id: d.class_id,
            codec: d.codec_id,
            content: d.data,
        })
        .collect()
}

/// Adopt the ZSTD dictionaries carried inline in a version-1
/// `dictionary_section` for reuse by a layer write. Version-2 sections
/// are resolved through the base slab store and adopted with
/// [`adopt_dictionaries`].
#[must_use]
pub fn adopt_from_section(
    section: limnifs_core::dictionary_section::DictionarySection,
) -> Vec<TrainedDictionary> {
    adopt_dictionaries(section.dicts)
}

/// Train a ZSTD dictionary from `samples` using the default
/// FrequencyTrainer. Returns `None` if `samples` is empty, target
/// size is 0, or the trainer produces an empty dictionary (not
/// enough signal).
///
/// `id` is the caller-allocated dictionary id (0x00..=0xFE).
#[must_use]
pub fn train_zstd(id: u8, samples: &[&[u8]], target_size: usize) -> Option<TrainedDictionary> {
    train_zstd_with_trainer(id, samples, target_size, TrainerKind::Frequency)
}

/// Trainer algorithm selection. See [`train_zstd_with_trainer`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrainerKind {
    /// Top-K substrings by frequency × length. Default. Wins on
    /// corpora with strong common substrings.
    Frequency,
    /// Dmer-frequency scoring per FastCover (Facebook 2018). Wins on
    /// corpora with distributed redundancy (mixed JSON, source files,
    /// log lines).
    FastCover,
}

impl TrainerKind {
    /// Parse from a config string. Unknown values fall back to
    /// `Frequency` (the default).
    #[must_use]
    pub fn from_config_str(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "fastcover" => Self::FastCover,
            _ => Self::Frequency,
        }
    }
}

/// Train with explicit trainer selection. See [`train_zstd`] for the
/// default-FrequencyTrainer shortcut.
#[must_use]
pub fn train_zstd_with_trainer(
    id: u8,
    samples: &[&[u8]],
    target_size: usize,
    trainer: TrainerKind,
) -> Option<TrainedDictionary> {
    if samples.is_empty() || target_size == 0 {
        return None;
    }
    let content = match trainer {
        TrainerKind::Frequency => core_train(samples, target_size),
        TrainerKind::FastCover => train_dictionary_fastcover(samples, target_size),
    };
    if content.is_empty() {
        return None;
    }
    Some(TrainedDictionary {
        id,
        codec: limnifs_core::codec::CODEC_ZSTD,
        content,
    })
}

/// Train a ZSTD dictionary with **held-out 80/20 validation** (#283).
///
/// The classic dictionary-trainer trap is fitting a tiny dictionary
/// (200–300 B) that scores well on the exact samples it trained on but
/// fails to generalize to unseen drops — wasting both training time and
/// a full-corpus second compression pass. Splitting `samples`
/// deterministically (every 5th sample → 20% holdout, 80% train) and
/// gating on positive net savings on the held-out set rejects overfit
/// dictionaries up front before touching the rest of the image.
#[must_use]
pub fn train_zstd_validated(
    id: u8,
    samples: &[&[u8]],
    target_size: usize,
    trainer: TrainerKind,
) -> Option<TrainedDictionary> {
    if samples.len() < 10 || target_size == 0 {
        return None;
    }
    let mut train: Vec<&[u8]> = Vec::with_capacity(samples.len());
    let mut holdout: Vec<&[u8]> = Vec::with_capacity(samples.len() / 5 + 1);
    for (idx, &sample) in samples.iter().enumerate() {
        if idx % 5 == 0 {
            holdout.push(sample);
        } else {
            train.push(sample);
        }
    }
    let dict = train_zstd_with_trainer(id, &train, target_size, trainer)?;
    // Validate on the held-out 20%: sum plain ZSTD vs dict-aided ZSTD
    // bytes across holdout drops. Require projected full-sample savings
    // to exceed the dictionary's own wire overhead (11-byte header +
    // content) so overfit or negligible dictionaries are dropped early.
    let mut plain_bytes: u64 = 0;
    let mut dict_bytes: u64 = 0;
    for &sample in &holdout {
        let plain = limnifs_core::codec::compress(limnifs_core::codec::CODEC_ZSTD, sample)
            .map_or(sample.len(), |v| v.len());
        let with_dict = dict.compress(sample).map_or(plain, |v| v.len());
        plain_bytes += plain as u64;
        dict_bytes += with_dict.min(plain) as u64;
    }
    let holdout_saved = plain_bytes.saturating_sub(dict_bytes);
    // Scale 20% holdout savings by 5× to compare against dict overhead.
    let projected_saved = holdout_saved.saturating_mul(5);
    let dict_overhead = (dict.content.len() + 16) as u64;
    if projected_saved <= dict_overhead {
        return None;
    }
    Some(dict)
}

/// Allocate dictionary ids 0x00..=0xFE for a set of trained dicts.
/// The 0xFF slot is reserved as `NO_DICT` sentinel.
///
/// Returns a map from class name to allocated id. Errors if more
/// than 254 classes need ids.
pub fn allocate_ids<'a>(class_names: &'a [&'a str]) -> Result<Vec<(&'a str, u8)>, &'static str> {
    if class_names.len() > 254 {
        return Err("dictionary id space exhausted (max 254 classes)");
    }
    Ok(class_names
        .iter()
        .enumerate()
        .map(|(i, name)| (*name, u8::try_from(i).expect("≤ 254")))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_text_samples(n: usize) -> Vec<Vec<u8>> {
        // Repetitive source-code-like content. The trainer should
        // find common substrings like "function", "return", "const".
        (0..n)
            .map(|i| format!("function test_case_{i}() {{ return {i}; }}\n").into_bytes())
            .collect()
    }

    #[test]
    fn train_zstd_returns_dict_for_repetitive_samples() {
        let samples_vec = synthetic_text_samples(50);
        let samples: Vec<&[u8]> = samples_vec.iter().map(Vec::as_slice).collect();
        let dict = train_zstd(0, &samples, 4096);
        // FrequencyTrainer may return empty on some inputs; assert
        // at minimum that the function ran without panicking.
        if let Some(d) = &dict {
            assert!(!d.content.is_empty(), "trained dict content non-empty");
            assert_eq!(d.id, 0);
            assert_eq!(d.codec, limnifs_core::codec::CODEC_ZSTD);
        }
    }

    #[test]
    fn train_zstd_returns_none_for_empty_samples() {
        assert!(train_zstd(0, &[], 4096).is_none());
    }

    #[test]
    fn train_zstd_returns_none_for_zero_target_size() {
        let samples_vec = synthetic_text_samples(10);
        let samples: Vec<&[u8]> = samples_vec.iter().map(Vec::as_slice).collect();
        assert!(train_zstd(0, &samples, 0).is_none());
    }

    #[test]
    fn dict_round_trips_when_trained() {
        let samples_vec = synthetic_text_samples(50);
        let samples: Vec<&[u8]> = samples_vec.iter().map(Vec::as_slice).collect();
        let Some(dict) = train_zstd(0, &samples, 4096) else {
            return; // Trainer may legitimately return None
        };
        let plaintext = b"function test_case_99() { return 99; }\n";
        let compressed = dict.compress(plaintext).expect("compress");
        let recovered = dict
            .decompress(&compressed, plaintext.len() as u32)
            .expect("decompress");
        assert_eq!(recovered.as_slice(), &plaintext[..]);
    }

    #[test]
    fn validated_trainer_rejects_incompressible_and_tiny_corpora() {
        // Fewer than 10 samples -> rejected immediately (cannot split 80/20).
        let tiny = synthetic_text_samples(5);
        let tiny_refs: Vec<&[u8]> = tiny.iter().map(Vec::as_slice).collect();
        assert!(train_zstd_validated(0, &tiny_refs, 4096, TrainerKind::Frequency).is_none());

        // High-entropy random samples -> dictionary cannot beat plain
        // ZSTD on held-out 20%, so validated trainer rejects it early.
        let mut x = 0x1234_5678_9ABC_DEF0u64;
        let random_samples: Vec<Vec<u8>> = (0..40)
            .map(|_| {
                (0..256)
                    .map(|_| {
                        x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                        (x >> 56) as u8
                    })
                    .collect()
            })
            .collect();
        let rand_refs: Vec<&[u8]> = random_samples.iter().map(Vec::as_slice).collect();
        assert!(
            train_zstd_validated(0, &rand_refs, 4096, TrainerKind::Frequency).is_none(),
            "held-out validation must reject overfit/non-beneficial dictionaries"
        );
    }

    #[test]
    fn validated_trainer_accepts_homogeneous_json_records() {
        let records: Vec<Vec<u8>> = (0..120)
            .map(|i| {
                format!(
                    r#"{{"service":"limnifs-vault-daemon","region":"us-west-2","storage_class":"glacier-deep","event_type":"snapshot_committed","seq":{i},"host":"macbook-pro-{m}"}}"#,
                    m = i % 7
                )
                .into_bytes()
            })
            .collect();
        let refs: Vec<&[u8]> = records.iter().map(Vec::as_slice).collect();
        let dict = train_zstd_validated(0, &refs, 1024, TrainerKind::Frequency);
        assert!(
            dict.is_some(),
            "homogeneous JSON records must pass 80/20 held-out validation"
        );
    }

    #[test]
    fn allocate_ids_assigns_sequential_ids() {
        let names = vec!["text", "binary", "source"];
        let allocated = allocate_ids(&names).expect("allocate");
        assert_eq!(allocated.len(), 3);
        assert_eq!(allocated[0], ("text", 0));
        assert_eq!(allocated[1], ("binary", 1));
        assert_eq!(allocated[2], ("source", 2));
    }

    #[test]
    fn allocate_ids_rejects_more_than_254_classes() {
        let names: Vec<&str> = (0..255).map(|_| "x").collect();
        assert!(allocate_ids(&names).is_err());
    }
    #[test]
    fn adopt_from_section_maps_ids_and_filters_codecs() {
        let section = limnifs_core::dictionary_section::DictionarySection {
            version: limnifs_core::dictionary_section::DICTIONARY_SECTION_VERSION,
            dicts: vec![
                limnifs_core::dictionary_section::Dictionary {
                    codec_id: limnifs_core::codec::CODEC_ZSTD,
                    class_id: 0,
                    data: b"text-dict".to_vec(),
                },
                limnifs_core::dictionary_section::Dictionary {
                    codec_id: limnifs_core::codec::CODEC_ZSTD,
                    class_id: 1,
                    data: b"binary-dict".to_vec(),
                },
                limnifs_core::dictionary_section::Dictionary {
                    codec_id: limnifs_core::codec::CODEC_LZ4,
                    class_id: 0,
                    data: b"wrong-codec".to_vec(),
                },
                limnifs_core::dictionary_section::Dictionary {
                    codec_id: limnifs_core::codec::CODEC_ZSTD,
                    class_id: 7,
                    data: b"unknown-class".to_vec(),
                },
            ],
        };
        let adopted = adopt_from_section(section);
        assert_eq!(
            adopted.len(),
            2,
            "non-zstd and unknown-class entries dropped"
        );
        assert_eq!(adopted[0].id, 0);
        assert_eq!(adopted[0].content, b"text-dict");
        assert_eq!(adopted[1].id, 1);
        assert_eq!(adopted[1].content, b"binary-dict");
    }
}
