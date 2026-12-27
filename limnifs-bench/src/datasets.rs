//! Dataset catalog — all public, all GHA-reproducible.
//!
//! Categories span: source code, AI models, binaries, synthetic stress tests.

#![forbid(unsafe_code)]
#![warn(clippy::pedantic)]

use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Source,
    AiModel,
    Binary,
    Synthetic,
    /// Classic compression benchmark corpora (Silesia, enwik9).
    Corpus,
}

#[derive(Clone, Debug)]
pub struct Dataset {
    pub name: &'static str,
    pub category: Category,
    pub url: Option<&'static str>,
    /// SHA-256 of the downloaded artifact (the archive when the URL is
    /// an archive, the payload otherwise). Checked after every download;
    /// a mismatch deletes the file and fails the ensure.
    pub sha256: Option<&'static str>,
    pub approx_size_mb: usize,
    pub description: &'static str,
}

pub const DATASETS: &[Dataset] = &[
    // --- Source code ---
    Dataset {
        name: "php",
        category: Category::Source,
        url: Some("https://www.php.net/distributions/php-8.3.0.tar.gz"),
        sha256: None,
        approx_size_mb: 70,
        description: "PHP 8.3.0 source tree (DwarFS's primary benchmark dataset)",
    },
    Dataset {
        name: "python",
        category: Category::Source,
        url: Some("https://www.python.org/ftp/python/3.12.0/Python-3.12.0.tgz"),
        sha256: None,
        approx_size_mb: 95,
        description: "Python 3.12.0 CPython source tree",
    },
    Dataset {
        name: "linux",
        category: Category::Source,
        url: Some("https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.6.tar.xz"),
        sha256: None,
        approx_size_mb: 1300,
        description: "Linux 6.6 kernel source tree (stress test)",
    },
    // --- Classic compression benchmark corpora ---
    Dataset {
        name: "silesia",
        category: Category::Corpus,
        url: Some("https://mattmahoney.net/dc/silesia.zip"),
        sha256: Some("7d1dd71bfecda66a0ca30d863ed031809f67ecf12717a60fe72c1cc39e28434e"),
        approx_size_mb: 202,
        description: "Silesia compression corpus — 12 files, 211,938,580 B (text, binary, \
                      x-ray, XML); the classic compressor benchmark (mattmahoney.net)",
    },
    Dataset {
        name: "enwik9",
        category: Category::Corpus,
        url: Some("https://mattmahoney.net/dc/enwik9.zip"),
        sha256: Some("99cdb5ac84392252d3f0912ccedd195bc95bd80cbef3b0cdf2eee4ad9a3b7a51"),
        approx_size_mb: 954,
        description: "English Wikipedia 1 GB XML corpus (enwik9, exactly 1,000,000,000 B, \
                      single file — one drop/chunk stream, no directory tree)",
    },
    // --- AI models ---
    Dataset {
        name: "gpt2",
        category: Category::AiModel,
        url: Some("https://huggingface.co/openai-community/gpt2/resolve/main/model.safetensors"),
        sha256: None,
        approx_size_mb: 548,
        description: "GPT-2 117M model weights (safetensors format)",
    },
    Dataset {
        name: "whisper-tiny",
        category: Category::AiModel,
        url: Some("https://huggingface.co/openai/whisper-tiny/resolve/main/model.safetensors"),
        sha256: None,
        approx_size_mb: 151,
        description: "OpenAI Whisper-tiny speech recognition model weights",
    },
    Dataset {
        name: "resnet50",
        category: Category::AiModel,
        url: Some("https://huggingface.co/Xenova/resnet-50/resolve/main/onnx/model.onnx"),
        sha256: None,
        approx_size_mb: 102,
        description: "ResNet-50 image classification model (ONNX format)",
    },
    // --- Synthetic ---
    Dataset {
        name: "zeros",
        category: Category::Synthetic,
        url: None,
        sha256: None,
        approx_size_mb: 100,
        description: "100 MB of all-zero bytes (maximum compressibility)",
    },
    Dataset {
        name: "random",
        category: Category::Synthetic,
        url: None,
        sha256: None,
        approx_size_mb: 100,
        description: "100 MB of random bytes (zero compressibility — store test)",
    },
    Dataset {
        name: "tiny-files",
        category: Category::Synthetic,
        url: None,
        sha256: None,
        approx_size_mb: 50,
        description: "50,000 tiny 1 KB files (inode/metadata stress)",
    },
    Dataset {
        name: "repetitive",
        category: Category::Synthetic,
        url: None,
        sha256: None,
        approx_size_mb: 100,
        description: "100 MB of repetitive text (pattern compression stress)",
    },
    // --- CSV / structured text (FSST baseline) ---
    Dataset {
        name: "taxi-csv",
        category: Category::Source,
        url: Some("https://huggingface.co/datasets/koorukuroo/yellow_tripdata/resolve/main/yellow_tripdata_2025-01.csv"),
        sha256: None,
        approx_size_mb: 360,
        description: "NYC Taxi & Limousine Commission yellow trip data, 2025-01 (CSV, repetitive \
                      column headers + structured numeric data — FSST preprocessor baseline)",
    },
    Dataset {
        name: "csv-synthetic",
        category: Category::Synthetic,
        url: None,
        sha256: None,
        approx_size_mb: 50,
        description: "50 MB synthetic CSV with repeated column values (FSST target workload)",
    },
    // --- FITS / scientific images (Rice++ baseline) ---
    Dataset {
        name: "fits-synthetic",
        category: Category::Synthetic,
        url: None,
        sha256: None,
        approx_size_mb: 50,
        description: "50 MB synthetic FITS-like 16-bit pixel data with smooth gradients \
                      (Rice++ target workload)",
    },
    // --- PCM audio (FLAC baseline) ---
    Dataset {
        name: "wav-synthetic",
        category: Category::Synthetic,
        url: None,
        sha256: None,
        approx_size_mb: 50,
        description: "50 MB synthetic 16-bit PCM WAV with sine-wave audio (FLAC target workload)",
    },
];

/// Find a dataset by name.
pub fn find(name: &str) -> Option<&'static Dataset> {
    DATASETS.iter().find(|d| d.name == name)
}

/// Ensure a dataset is available on disk. Downloads or generates as needed.
/// Returns the path to the dataset directory.
pub fn ensure(dataset: &Dataset, cache_dir: &Path) -> std::io::Result<PathBuf> {
    let ds_dir = cache_dir.join(dataset.name);

    // Check if already prepared
    if ds_dir.exists() && ds_dir.read_dir()?.next().is_some() {
        return Ok(ds_dir);
    }

    std::fs::create_dir_all(&ds_dir)?;

    match dataset.category {
        Category::Source | Category::Corpus => {
            let url = dataset.url.unwrap();
            println!("  Downloading {} from {url}…", dataset.name);
            if let Some(kind) = archive_kind(url) {
                let archive = cache_dir.join(format!("{}.{}", dataset.name, kind.extension()));
                download(url, &archive, dataset.sha256)?;
                println!("  Extracting…");
                extract_archive(kind, &archive, &ds_dir)?;
                let _ = std::fs::remove_file(&archive);
            } else {
                let filename = url.rsplit('/').next().unwrap_or("data");
                download(url, &ds_dir.join(filename), dataset.sha256)?;
            }
        }
        Category::AiModel => {
            let url = dataset.url.unwrap();
            println!("  Downloading {} from {url}…", dataset.name);
            let filename = url.rsplit('/').next().unwrap_or("model");
            let dest = ds_dir.join(filename);
            download(url, &dest, dataset.sha256)?;
        }
        Category::Binary => {
            // Use this workspace's release build
            let release = Path::new("../target/release");
            if release.exists() {
                copy_dir(release, &ds_dir)?;
            }
        }
        Category::Synthetic => {
            println!("  Generating {}…", dataset.name);
            generate_synthetic(dataset.name, &ds_dir)?;
        }
    }

    Ok(ds_dir)
}

/// Archive URL kinds the prepare path can extract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ArchiveKind {
    Tar,
    Zip,
}

impl ArchiveKind {
    /// Archive filename suffix (the cache path uses `{name}.{suffix}`).
    fn extension(self) -> &'static str {
        match self {
            ArchiveKind::Tar => "tar",
            ArchiveKind::Zip => "zip",
        }
    }
}

/// Archive URLs are extracted into the dataset directory; anything
/// else is a single data file stored under its own name.
fn archive_kind(url: &str) -> Option<ArchiveKind> {
    let lower = url.to_ascii_lowercase();
    if lower.ends_with(".zip") {
        return Some(ArchiveKind::Zip);
    }
    [".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
        .then_some(ArchiveKind::Tar)
}

fn download(url: &str, dest: &Path, expected_sha256: Option<&str>) -> std::io::Result<()> {
    // `-f`: an HTTP error must fail the download, never be cached as
    // the dataset body.
    let status = Command::new("curl")
        .args(["-fL", "-o"])
        .arg(dest)
        .arg(url)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!("curl failed for {url}")));
    }
    if let Some(expected) = expected_sha256 {
        verify_sha256(dest, expected)?;
    }
    Ok(())
}

/// Verify a downloaded file against its pinned SHA-256. On mismatch the
/// unverified body is deleted and an error returned: never leave a bad
/// body in the cache where the next `ensure` would treat it as prepared.
fn verify_sha256(path: &Path, expected: &str) -> std::io::Result<()> {
    let actual = sha256_file(path)?;
    if !actual.eq_ignore_ascii_case(expected) {
        let _ = std::fs::remove_file(path);
        return Err(std::io::Error::other(format!(
            "sha256 mismatch for {}: expected {expected}, got {actual}",
            path.display()
        )));
    }
    Ok(())
}

/// SHA-256 of a file as lowercase hex (pinned dataset verification).
pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn extract_archive(kind: ArchiveKind, archive: &Path, dest: &Path) -> std::io::Result<()> {
    match kind {
        ArchiveKind::Tar => extract_tarball(archive, dest),
        ArchiveKind::Zip => extract_zip(archive, dest),
    }
}

fn extract_tarball(tarball: &Path, dest: &Path) -> std::io::Result<()> {
    let status = Command::new("tar")
        .args(["-xf"])
        .arg(tarball)
        .args(["-C"])
        .arg(dest)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other("tar extraction failed"));
    }
    Ok(())
}

/// Extract a zip archive with the system `unzip` (the bench harness is
/// already a subprocess driver: curl, tar, mksquashfs, xz).
fn extract_zip(zip: &Path, dest: &Path) -> std::io::Result<()> {
    let status = Command::new("unzip")
        .args(["-q", "-o"])
        .arg(zip)
        .args(["-d"])
        .arg(dest)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other("unzip extraction failed"));
    }
    Ok(())
}

fn copy_dir(src: &Path, dest: &Path) -> std::io::Result<()> {
    let status = Command::new("cp")
        .args(["-R"])
        .arg(src)
        .arg(dest)
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other("cp failed"));
    }
    Ok(())
}

fn generate_synthetic(name: &str, dir: &Path) -> std::io::Result<()> {
    match name {
        "zeros" => {
            std::fs::write(dir.join("zeros.bin"), vec![0u8; 100 * 1024 * 1024])?;
        }
        "random" => {
            use std::io::Write;
            let mut f = std::fs::File::create(dir.join("random.bin"))?;
            let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
            let mut buf = [0u8; 4096];
            for _ in 0..25_600 {
                // xorshift64* — fast, statistically decent, no std dep
                for chunk in buf.chunks_mut(8) {
                    state ^= state >> 12;
                    state ^= state << 25;
                    state ^= state >> 27;
                    let out = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
                    chunk.copy_from_slice(&out.to_le_bytes()[..chunk.len()]);
                }
                f.write_all(&buf)?;
            }
        }
        "tiny-files" => {
            std::fs::create_dir_all(dir.join("files"))?;
            let content = b"tiny file content\n";
            for i in 0..50_000 {
                std::fs::write(dir.join("files").join(format!("{i}.txt")), content)?;
            }
        }
        "repetitive" => {
            let text = "The quick brown fox jumps over the lazy dog. ".repeat(2381); // ~100 KB
            let mut content = String::with_capacity(100 * 1024 * 1024);
            for _ in 0..1000 {
                content.push_str(&text);
            }
            std::fs::write(dir.join("repetitive.txt"), content)?;
        }
        "csv-synthetic" => {
            // Structured CSV with strong column redundancy — the
            // workload FSST is designed for. Five columns of
            // repeated category labels + numeric values.
            use std::io::Write;
            let mut f = std::fs::File::create(dir.join("data.csv"))?;
            writeln!(f, "id,region,product,quantity,price")?;
            let regions = ["north", "south", "east", "west", "central"];
            let products = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta"];
            // ~50 MB target. Each row is ~70 bytes; need ~750k rows.
            for i in 0..750_000u64 {
                let region = regions[(i as usize) % regions.len()];
                let product = products[(i as usize) % products.len()];
                let qty = (i % 1000) + 1;
                let price = ((i as f64) * 0.07).fract() * 100.0;
                writeln!(f, "{i},{region},{product},{qty},{price:.2}")?;
            }
        }
        "fits-synthetic" => {
            // Synthetic astronomical-image-like data: 16-bit pixels
            // with smooth local gradients + sparse high-noise regions.
            // 50 MB = 25 M pixels × 2 bytes each. Stored as a raw
            // .bin (the categorizer detects by .fits extension OR by
            // the file_categorizer when wired with content sniffing).
            use std::io::Write;
            let mut f = std::fs::File::create(dir.join("image.fits"))?;
            // Minimal FITS header (2880 bytes).
            let mut header = vec![b' '; 2880];
            let copy = |buf: &mut [u8], off: usize, rec: &str| {
                let bytes = rec.as_bytes();
                let n = bytes.len().min(80);
                buf[off..off + n].copy_from_slice(&bytes[..n]);
            };
            copy(&mut header, 0, "SIMPLE  = T");
            copy(&mut header, 80, "BITPIX  = 16");
            copy(&mut header, 160, "NAXIS   = 2");
            copy(&mut header, 240, "NAXIS1  = 5000");
            copy(&mut header, 320, "NAXIS2  = 5000");
            copy(&mut header, 400, "END");
            f.write_all(&header)?;
            // 25 M pixels of smooth-gradient 16-bit data.
            let mut state: u64 = 0x1234_5678_9ABC_DEF0;
            let mut buf = vec![0u8; 1 << 16]; // 64 KiB write buffer
            let total_pixels = 25_000_000usize;
            let mut written = 0usize;
            let mut idx = 0u64;
            while written < total_pixels * 2 {
                let chunk_pixels = (buf.len() / 2).min(total_pixels - written / 2);
                for i in 0..chunk_pixels {
                    // Smooth gradient: pixel = base + small variation.
                    let base = ((idx + i as u64) / 8) & 0xFFFF;
                    let noise = (state >> 56) & 0x0F; // small jitter
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let pixel = (base ^ noise) & 0xFFFF;
                    let off = i * 2;
                    buf[off] = (pixel >> 8) as u8;
                    buf[off + 1] = pixel as u8;
                }
                let n = chunk_pixels * 2;
                f.write_all(&buf[..n])?;
                written += n;
                idx += chunk_pixels as u64;
            }
        }
        "wav-synthetic" => {
            // Clean PCM audio: 50 MB WAV at 44.1 kHz, 16-bit mono.
            // Pure 440 Hz sine wave — highly predictable, which is
            // exactly what FLAC's LPC predictor is designed for.
            use std::io::Write;
            let sample_rate = 44_100u32;
            let channels = 1u8;
            let bits = 16u8;
            let total_samples = 25_000_000usize / (channels as usize * bits as usize / 8);
            let data_size = total_samples * 2;
            let mut f = std::fs::File::create(dir.join("audio.wav"))?;
            // RIFF/WAVE header.
            f.write_all(b"RIFF")?;
            f.write_all(&(36 + data_size as u32).to_le_bytes())?;
            f.write_all(b"WAVE")?;
            f.write_all(b"fmt ")?;
            f.write_all(&16u32.to_le_bytes())?;
            f.write_all(&1u16.to_le_bytes())?; // PCM
            f.write_all(&[channels, 0])?;
            f.write_all(&sample_rate.to_le_bytes())?;
            f.write_all(&(sample_rate * u32::from(channels) * u32::from(bits) / 8).to_le_bytes())?;
            f.write_all(&[(channels * bits / 8), 0])?;
            f.write_all(&[bits, 0])?;
            f.write_all(b"data")?;
            f.write_all(&(data_size as u32).to_le_bytes())?;
            // Clean 440 Hz sine at 0.8 amplitude. LPC predictor should
            // model this near-perfectly (residuals near zero).
            let mut buf = vec![0u8; 1 << 16];
            let mut written = 0usize;
            let mut idx = 0u64;
            while written < data_size {
                let chunk_samples = (buf.len() / 2).min(total_samples - written / 2);
                for i in 0..chunk_samples {
                    let t = (idx + i as u64) as f64 / f64::from(sample_rate);
                    let val = (t * 2.0 * std::f64::consts::PI * 440.0).sin() * 0.8 * 26000.0;
                    let sample = val as i16;
                    let off = i * 2;
                    buf[off] = (sample & 0xFF) as u8;
                    buf[off + 1] = ((sample >> 8) & 0xFF) as u8;
                }
                let n = chunk_samples * 2;
                f.write_all(&buf[..n])?;
                written += n;
                idx += chunk_samples as u64;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Measure the total size of all regular files under a directory.
///
/// Symlinks are not followed and not counted: neither the writer nor an
/// archiver stores a link's target bytes, so following them inflated the
/// linux corpus's denominator by 39,679,909 B (51 links) and made every
/// linux ratio in the scorecard 0.29 pp optimistic (#556).
pub fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                total += dir_size(&p);
            } else {
                total += meta.len();
            }
        }
    }
    total
}

/// Count files under a directory.
pub fn file_count(path: &Path) -> usize {
    let mut count = 0;
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                count += file_count(&p);
            } else {
                count += 1;
            }
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "limnifs-bench-datasets-{tag}-{}",
            std::process::id()
        ))
    }

    /// #556: a symlink to a file or a directory is a link, not data —
    /// `dir_size` must not follow it (the linux corpus's 51 links added
    /// 39.7 MB to its denominator).
    #[cfg(unix)]
    #[test]
    fn dir_size_does_not_follow_symlinks() {
        let root = temp_path("dir-size-symlink");
        let _ = std::fs::remove_dir_all(&root);
        let sub = root.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir sub");
        std::fs::write(root.join("file.bin"), vec![7u8; 4096]).expect("write");
        std::fs::write(sub.join("inner.bin"), vec![7u8; 1024]).expect("write inner");
        std::os::unix::fs::symlink(root.join("file.bin"), root.join("link-file"))
            .expect("symlink file");
        std::os::unix::fs::symlink(&sub, root.join("link-dir")).expect("symlink dir");
        assert_eq!(
            dir_size(&root),
            4096 + 1024,
            "links and their targets are not corpus data"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn sha256_file_matches_abc_vector() {
        let path = temp_path("sha256-abc");
        std::fs::write(&path, b"abc").expect("write vector");
        let digest = sha256_file(&path).expect("hash");
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn verify_sha256_rejects_and_deletes_mismatch() {
        let path = temp_path("sha256-bad");
        std::fs::write(&path, b"abc").expect("write vector");
        let err = verify_sha256(&path, &"0".repeat(64)).expect_err("mismatch must fail");
        assert!(err.to_string().contains("sha256 mismatch"));
        assert!(!path.exists(), "unverified body must be deleted");
    }

    #[test]
    fn verify_sha256_accepts_match_case_insensitively() {
        let path = temp_path("sha256-good");
        std::fs::write(&path, b"abc").expect("write vector");
        verify_sha256(
            &path,
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
        )
        .expect("matching digest must pass");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn classic_corpora_are_registered_and_pinned() {
        let silesia = find("silesia").expect("silesia entry");
        assert_eq!(silesia.category, Category::Corpus);
        assert_eq!(silesia.sha256.map(str::len), Some(64));
        assert_eq!(archive_kind(silesia.url.unwrap()), Some(ArchiveKind::Zip));

        let enwik9 = find("enwik9").expect("enwik9 entry");
        assert_eq!(enwik9.category, Category::Corpus);
        assert_eq!(enwik9.sha256.map(str::len), Some(64));
        assert_eq!(archive_kind(enwik9.url.unwrap()), Some(ArchiveKind::Zip));
    }

    #[test]
    fn archive_kind_detects_tar_and_zip() {
        assert_eq!(archive_kind("https://x/y.tar.gz"), Some(ArchiveKind::Tar));
        assert_eq!(archive_kind("https://x/y.tgz"), Some(ArchiveKind::Tar));
        assert_eq!(archive_kind("https://x/y.tar.xz"), Some(ArchiveKind::Tar));
        assert_eq!(archive_kind("https://x/y.zip"), Some(ArchiveKind::Zip));
        assert_eq!(archive_kind("https://x/y.csv"), None);
    }
}
