//! Extract-path performance canaries for the scorecard gap rows.
//!
//! The `run` scorecard measures extract against `unsquashfs` on the
//! real corpora; those timings are informational. This gate pins the
//! extraction fast paths that closed the gap — one synthetic fixture
//! per content shape — with hard floors on both wall-clock and CPU
//! throughput (a regression in the zero-copy STORE slice path, the
//! shared decoded-drop cache, the frame-parallel seekable decode, or
//! the typed-transform decoders shows up here).
//!
//! Fixtures (built at the chunk-path fast-tier config — the `balanced`
//! profile with solid grouping off, the 40% tournament short-circuit
//! and ZSTD quality 2 — so the fixture shapes below stay fixed when
//! profile defaults are tuned; #637 moved `balanced` to 8 MiB solid
//! groups, which would turn the `mixed-model` and `lz4-chunks`
//! fixtures into solid-group images and stop gating the per-chunk read
//! fast paths):
//!
//! | fixture        | shape                                    | scorecard row       |
//! |----------------|------------------------------------------|---------------------|
//! | `store-random` | one large incompressible file (STORE)    | gpt2 / random       |
//! | `shared-zeros` | one file deduplicated to one drop        | zeros / repetitive  |
//! | `mixed-model`  | one file, STORE + zstd chunks interleaved| resnet50            |
//! | `csv-xform`    | integer-column CSV (`csv-xform` drops)   | taxi-csv / csv-syn  |
//! | `fits-xform`   | 16-bit FITS sample array (`num-xform`)   | fits-synthetic      |
//! | `wav-seekable` | PCM WAV (whole-file drop, LMSK frames)   | wav-synthetic       |
//! | `lz4-chunks`   | one file, ~64 KiB binary LZ4 slices      | whisper-tiny        |
//! | `small-files`  | ~1,000 x 8 KiB files in 20 directories   | python              |
//!
//! Gates (exit nonzero): every fixture must extract at or above its
//! wall and CPU throughput floor. Total runtime budget: < 90 s.

use std::path::{Path, PathBuf};
use std::time::Instant;

use limnifs_write::{write_directory_with_config, WriteConfig};

use crate::resource::ResourceSnapshot;

/// One extract canary fixture and its throughput floors (MB/s).
struct Canary {
    name: &'static str,
    /// Minimum wall-clock throughput (input MB per elapsed second).
    wall_floor_mbps: f64,
    /// Minimum CPU throughput (input MB per user+sys second — stable
    /// across loaded CI hosts).
    cpu_floor_mbps: f64,
    /// Fixture size in bytes.
    size: usize,
}

const MIB: usize = 1024 * 1024;

const CANARIES: &[Canary] = &[
    Canary {
        name: "store-random",
        wall_floor_mbps: 80.0,
        cpu_floor_mbps: 400.0,
        size: 24 * MIB,
    },
    Canary {
        name: "shared-zeros",
        wall_floor_mbps: 150.0,
        cpu_floor_mbps: 600.0,
        size: 24 * MIB,
    },
    Canary {
        name: "mixed-model",
        wall_floor_mbps: 80.0,
        cpu_floor_mbps: 250.0,
        size: 16 * MIB,
    },
    Canary {
        name: "csv-xform",
        wall_floor_mbps: 120.0,
        cpu_floor_mbps: 150.0,
        size: 6 * MIB,
    },
    Canary {
        name: "fits-xform",
        wall_floor_mbps: 35.0,
        cpu_floor_mbps: 90.0,
        size: 6 * MIB,
    },
    Canary {
        name: "wav-seekable",
        wall_floor_mbps: 100.0,
        cpu_floor_mbps: 200.0,
        size: 6 * MIB,
    },
    Canary {
        name: "lz4-chunks",
        wall_floor_mbps: 150.0,
        cpu_floor_mbps: 400.0,
        size: 8 * MIB,
    },
    // Many-small-file tree (python corpus shape): gates the per-file
    // path — directory-grouped openat, create-with-mode identity stamp
    // and single-slice direct writes.
    Canary {
        name: "small-files",
        wall_floor_mbps: 15.0,
        cpu_floor_mbps: 15.0,
        size: 8 * MIB,
    },
];

fn xorshift(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Write the fixture's source tree under `src` and return the file
/// name inside it.
fn write_fixture(canary: &Canary, src: &Path) {
    std::fs::create_dir_all(src).expect("mkdir fixture src");
    match canary.name {
        "store-random" => {
            std::fs::write(src.join("random.bin"), xorshift(canary.size, 0x9E37_79B9))
                .expect("write random");
        }
        "shared-zeros" => {
            std::fs::write(src.join("zeros.bin"), vec![0u8; canary.size]).expect("write zeros");
        }
        "mixed-model" => {
            // Alternate incompressible and compressible 256 KiB blocks
            // so both the STORE path and the zstd path carry bytes.
            let mut data = Vec::with_capacity(canary.size);
            let mut block = 0u64;
            while data.len() < canary.size {
                if block % 2 == 0 {
                    data.extend_from_slice(&xorshift(256 * 1024, 0xABCD_0000 + block));
                } else {
                    let text = b"the quick brown fox jumps over the lazy dog\n";
                    let start = data.len();
                    while data.len() - start < 256 * 1024 {
                        data.extend_from_slice(text);
                    }
                }
                block += 1;
            }
            data.truncate(canary.size);
            std::fs::write(src.join("model.bin"), &data).expect("write mixed");
        }
        "csv-xform" => {
            // Integer-column CSV with repeated labels, like the taxi
            // and csv-synthetic corpora.
            let mut csv = String::with_capacity(canary.size + 128);
            csv.push_str("id,region,quantity,price_cents\n");
            let regions = ["north", "south", "east", "west", "central"];
            let mut i = 0u64;
            while csv.len() < canary.size {
                csv.push_str(&format!(
                    "{i},{},{},{}\n",
                    regions[(i as usize) % regions.len()],
                    (i % 1000) + 1,
                    i * 7 % 10_000
                ));
                i += 1;
            }
            std::fs::write(src.join("data.csv"), csv).expect("write csv");
        }
        "fits-xform" => {
            // 16-bit big-endian FITS-shaped sample array: 2880-byte
            // header + pseudo-random 16-bit pixels.
            let mut data = vec![b' '; 2880];
            let mut put = |off: usize, rec: &str| {
                let b = rec.as_bytes();
                data[off..off + b.len()].copy_from_slice(b);
            };
            put(0, "SIMPLE  =                    T");
            put(80, "BITPIX  =                   16");
            put(160, "NAXIS   =                    2");
            put(240, "NAXIS1  =                  1000");
            put(320, "NAXIS2  =                  2000");
            put(400, "END");
            let pixels = 1000 * 2000;
            let noise = xorshift(pixels, 0x1234_5678);
            for (i, &n) in noise.iter().enumerate() {
                let v = (((i as u64) / 8) ^ u64::from(n & 0x0F)) as u16;
                data.push((v >> 8) as u8);
                data.push(v as u8);
            }
            std::fs::write(src.join("image.fits"), &data).expect("write fits");
        }
        "wav-seekable" => {
            // PCM WAV at 44.1 kHz, 16-bit mono, 440 Hz sine.
            let data_bytes = canary.size - 44;
            let samples = data_bytes / 2;
            let mut wav = Vec::with_capacity(canary.size);
            wav.extend_from_slice(b"RIFF");
            wav.extend_from_slice(&((36 + data_bytes) as u32).to_le_bytes());
            wav.extend_from_slice(b"WAVEfmt ");
            wav.extend_from_slice(&16u32.to_le_bytes());
            wav.extend_from_slice(&1u16.to_le_bytes()); // PCM
            wav.extend_from_slice(&[1u8, 0]); // mono
            wav.extend_from_slice(&44_100u32.to_le_bytes());
            wav.extend_from_slice(&(44_100u32 * 2).to_le_bytes());
            wav.extend_from_slice(&[2u8, 0]);
            wav.extend_from_slice(&[16u8, 0]);
            wav.extend_from_slice(b"data");
            wav.extend_from_slice(&(data_bytes as u32).to_le_bytes());
            for s in 0..samples {
                let t = s as f64 / 44_100.0;
                let v = ((t * 2.0 * std::f64::consts::PI * 440.0).sin() * 0.8 * 26_000.0) as i16;
                wav.extend_from_slice(&v.to_le_bytes());
            }
            std::fs::write(src.join("audio.wav"), &wav).expect("write wav");
        }
        "lz4-chunks" => {
            // Model-weights-shaped binary: 32-byte records, mostly
            // noisy float-like bytes with every tenth record drawn
            // from a 64-entry dictionary — classifies Binary, routes
            // to LZ4 via the fixture profile's binary codec, and
            // FastCDC-cuts into many slices of one file (the
            // whisper-tiny extract shape).
            let mut state = 0x5151_7A7A_3F80u64;
            let mut next = move || {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state
            };
            let mut dict = Vec::with_capacity(64 * 32);
            for _ in 0..64 {
                for _ in 0..4 {
                    dict.extend_from_slice(&next().to_le_bytes());
                }
            }
            let mut data = Vec::with_capacity(canary.size);
            let mut recs = 0u64;
            while data.len() < canary.size {
                if recs % 10 == 9 {
                    let off = (next() & 63) as usize * 32;
                    data.extend_from_slice(&dict[off..off + 32]);
                } else {
                    for k in 0..4u64 {
                        let w = next().to_le_bytes();
                        data.extend_from_slice(&[
                            w[0],
                            w[1],
                            (w[2] & 0x0F) | 0x30,
                            0x3E | (((recs + k) & 1) as u8),
                        ]);
                    }
                }
                recs += 1;
            }
            data.truncate(canary.size);
            std::fs::write(src.join("weights.bin"), &data).expect("write lz4 chunks");
        }
        "small-files" => {
            // ~1,000 x 8 KiB text files in 20 directories (above the
            // 4 KiB inline threshold so each file takes a slice path).
            let dirs = 20usize;
            let per_dir = 50usize;
            for d in 0..dirs {
                let sub = src.join(format!("dir{d:02}"));
                std::fs::create_dir_all(&sub).expect("mkdir small-files sub");
                for f in 0..per_dir {
                    let i = d * per_dir + f;
                    let mut body = String::with_capacity(8192);
                    let mut line = 0usize;
                    while body.len() < 8192 {
                        body.push_str(&format!(
                            "file {i:04} line {line:03} payload payload payload payload\n"
                        ));
                        line += 1;
                    }
                    body.truncate(8192);
                    std::fs::write(sub.join(format!("f{i:04}.txt")), body.as_bytes())
                        .expect("write small file");
                }
            }
        }
        other => panic!("unknown canary {other}"),
    }
}

fn dir_bytes(dir: &Path) -> usize {
    let mut total = 0usize;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_bytes(&p);
            } else if let Ok(m) = e.metadata() {
                total += m.len() as usize;
            }
        }
    }
    total
}

fn build_image(src: &Path, work: &Path) -> PathBuf {
    let mut config: WriteConfig =
        limnifs_write::profile::select("balanced").expect("balanced profile");
    // Pin the fixture shape to the per-chunk fast-tier encoder: the
    // canaries gate the read fast paths (STORE + zstd interleaved
    // chunks, ~64 KiB LZ4 binary slices), not whatever profile tuning
    // currently selects. #637 moved `balanced` to 8 MiB solid groups.
    config.solid_group_bytes = 0;
    config.tournament.short_circuit_threshold = 400;
    config.codec_tunables.zstd.quality = 2;
    let art = write_directory_with_config(src, &config).expect("pack fixture");
    let dir = work.join("img");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir img");
    for slab in &art.slabs {
        let name = limnifs_core::locator::local_sidecar_name(&slab.locator).expect("slab name");
        std::fs::write(dir.join(name), &slab.bytes).expect("slab");
    }
    if let Some(side) = &art.metadata_sidecar {
        let name = limnifs_core::locator::local_sidecar_name(&side.locator).expect("sidecar name");
        std::fs::write(dir.join(name), &side.bytes).expect("sidecar");
    }
    let manifest = dir.join("image.lim");
    std::fs::write(&manifest, &art.bytes).expect("manifest");
    manifest
}

/// Locate the `limni` binary: `LIMNI_BIN`, else the sibling of this
/// bench executable (cargo puts `limni` next to `limnifs-bench`).
fn limni_binary() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("LIMNI_BIN") {
        let path = PathBuf::from(p);
        if path.exists() {
            return Some(path);
        }
    }
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("limni")))?;
    sibling.exists().then_some(sibling)
}

pub struct Reading {
    pub wall_mbps: f64,
    pub cpu_mbps: f64,
}

fn measure_extract(bin: &Path, image: &Path, dest: &Path, input_bytes: usize) -> Option<Reading> {
    let _ = std::fs::remove_dir_all(dest);
    std::fs::create_dir_all(dest).expect("mkdir dest");
    let before = ResourceSnapshot::children();
    let start = Instant::now();
    let status = std::process::Command::new(bin)
        .args(["extract"])
        .arg(image)
        .arg(dest)
        .status();
    let elapsed = start.elapsed().as_secs_f64();
    let after = ResourceSnapshot::children();
    match status {
        Ok(s) if s.success() => {
            let cpu =
                (after.user_secs - before.user_secs) + (after.system_secs - before.system_secs);
            let mb = input_bytes as f64 / 1_048_576.0;
            Some(Reading {
                wall_mbps: mb / elapsed.max(f64::EPSILON),
                cpu_mbps: mb / cpu.max(f64::EPSILON),
            })
        }
        _ => None,
    }
}

/// Run every extract canary; returns `(readings, all_passed)`.
///
/// # Panics
///
/// Panics when a fixture cannot be built or the `limni` binary is
/// missing — a broken canary must fail loudly, not pass silently.
pub fn run(root: &PathBuf) -> (Vec<(String, Reading)>, bool) {
    let bin = limni_binary().unwrap_or_else(|| {
        panic!(
            "extractperf: limni binary not found next to {} (build `cargo build --release -p limni` or set LIMNI_BIN)",
            std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_default()
        )
    });
    let mut readings = Vec::new();
    let mut all_passed = true;
    for canary in CANARIES {
        let work = root.join(canary.name);
        let _ = std::fs::remove_dir_all(&work);
        let src = work.join("src");
        write_fixture(canary, &src);
        let input_bytes = dir_bytes(&src);
        let manifest = build_image(&src, &work);
        let dest = work.join("out");
        let Some(reading) = measure_extract(&bin, &manifest, &dest, input_bytes) else {
            println!("extractperf: {:<14} FAILED to extract", canary.name);
            all_passed = false;
            continue;
        };
        let pass = reading.wall_mbps >= canary.wall_floor_mbps
            && reading.cpu_mbps >= canary.cpu_floor_mbps;
        all_passed &= pass;
        println!(
            "extractperf: {:<14} {:8.0} MB/s wall (gate ≥ {:.0}), {:8.0} MB/s CPU (gate ≥ {:.0}) {}",
            canary.name,
            reading.wall_mbps,
            canary.wall_floor_mbps,
            reading.cpu_mbps,
            canary.cpu_floor_mbps,
            if pass { "ok" } else { "GATE FAILED" }
        );
        readings.push((canary.name.to_string(), reading));
        let _ = std::fs::remove_dir_all(&work);
    }
    (readings, all_passed)
}
