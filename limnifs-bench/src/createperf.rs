//! Create-path performance canary with hard gates.
//!
//! The read path has readperf (windowed ≥ 200 MB/s, extract ≥
//! 100 MB/s); until now nothing gated the create path, whose shipped
//! wins (create-path mmap borrow, parallel Phase-1 hashing, parallel
//! dictionary re-compression) would regress silently — the v0.3.3
//! materialization bug (a full memcpy per mapped file) is the exact
//! class this canary exists to catch.
//!
//! Workload: fixed synthetic tree — 6 compressible text-like files +
//! 2 incompressible random files, 8 MiB each (64 MiB total), LZ4
//! config, default dictionary training. Measures
//! `write_directory_with_config` wall-clock throughput.
//!
//! Gate (exit nonzero below): create ≥ 50 MB/s. Conservative on
//! purpose — it must catch order-of-magnitude regressions, not
//! runner-to-runner jitter. Total runtime budget: < 30 s.
//!
//! Second workload (issue #385): a many-small-files tree — 100
//! directories × 50 files of 1 KiB each (all at or below the 4 KiB
//! inline threshold), packed with the `balanced` profile. This
//! exposes per-file create cost (stats, inline reads, inline hashing,
//! metadata encode/compress) rather than per-byte compression
//! throughput; its gate catches regressions in the small-file batch
//! path.

use std::path::PathBuf;
use std::time::Instant;

use limnifs_write::{write_directory_with_config, WriteConfig};

use crate::resource::ResourceSnapshot;

/// Gate: create (pack) throughput floor.
pub const CREATE_GATE_MBPS: f64 = 50.0;

/// Many-small-files fixture: 100 directories × 50 files of 1 KiB
/// (5,000 files, 5 MiB — enough per-file work to dominate, small
/// enough to keep the canary inside its runtime budget).
pub const MANY_SMALL_DIRS: usize = 100;
pub const MANY_SMALL_PER_DIR: usize = 50;
pub const MANY_SMALL_FILE_BYTES: usize = 1024;
/// Gate: many-small-files create throughput floor (MB/s over input
/// bytes, measured against process CPU time — user+system — rather
/// than wall time so a loaded shared host does not fail the gate;
/// the wall-clock median is printed alongside for reference).
/// Conservative: it must catch regressions in the per-file
/// small-file path (survey/prefetch, inline hashing, metadata), not
/// runner-to-runner jitter.
pub const MANY_SMALL_GATE_MBPS: f64 = 2.0;

/// Per-file synthetic content size.
const FILE_BYTES: usize = 8 * 1024 * 1024;
/// Compressible (text-like) files.
const TEXT_FILES: usize = 6;
/// Incompressible (random) files.
const RANDOM_FILES: usize = 2;

fn xorshift(bytes: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(bytes);
    while out.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(bytes);
    out
}

/// Text-like fixture: compressible, deterministic, varied enough that
/// FastCDC cuts several boundaries per file.
fn text_like(bytes: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes);
    let mut line = seed;
    while out.len() < bytes {
        line = line
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let s = format!("limnifs createperf line {line:020} seed {seed:04x}\n");
        out.extend_from_slice(s.as_bytes());
    }
    out.truncate(bytes);
    out
}

/// Run the canary; returns create throughput in MB/s.
///
/// # Panics
///
/// Panics on fixture or packer failure — the canary must fail loudly,
/// not return a zero throughput that quietly passes the gate.
pub fn run(root: &PathBuf) -> f64 {
    let src = root.join("createperf-src");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).expect("mkdir src");
    for i in 0..TEXT_FILES {
        let data = text_like(FILE_BYTES, 0xA000 + u64::try_from(i).unwrap_or(0) * 131);
        std::fs::write(src.join(format!("text{i}.txt")), &data).expect("write fixture");
    }
    for i in 0..RANDOM_FILES {
        let data = xorshift(FILE_BYTES, 0xB000 + u64::try_from(i).unwrap_or(0) * 911);
        std::fs::write(src.join(format!("rand{i}.bin")), &data).expect("write fixture");
    }
    let total_bytes = (FILE_BYTES * (TEXT_FILES + RANDOM_FILES)) as u64;

    let mut config = WriteConfig::default_v0_1();
    // LZ4 matches readperf's fixture policy: keeps the canary inside
    // the CI time budget without changing the create-path stages
    // being measured (chunk → hash → tournament → dict → assemble).
    config.defaults.text_codec = "lz4".into();
    config.defaults.binary_codec = "lz4".into();

    // One unmeasured warm-up pack to populate the page cache; the
    // measured passes read warm, matching how readperf measures.
    let _ = write_directory_with_config(&src, &config).expect("warm-up pack");

    // Three measured packs, median judged: a single reading from a
    // shared host carries no confidence interval — this week produced
    // three separate forensic sessions over "regression or co-tenant?"
    // that a spread line would have settled at a glance.
    let mut mbps_samples = [0.0f64; 3];
    for slot in &mut mbps_samples {
        let start = Instant::now();
        let _ = write_directory_with_config(&src, &config).expect("pack fixture");
        let secs = start.elapsed().as_secs_f64();
        *slot = total_bytes as f64 / (1024.0 * 1024.0) / secs.max(f64::EPSILON);
    }
    mbps_samples.sort_by(|a, b| a.total_cmp(b));
    let (min, median, max) = (mbps_samples[0], mbps_samples[1], mbps_samples[2]);
    let spread = if median > 0.0 {
        (max - min) / median
    } else {
        0.0
    };

    let art = write_directory_with_config(&src, &config).expect("pack fixture");
    let slab_bytes: u64 = art.slabs.iter().map(|s| s.bytes.len() as u64).sum();
    let noise_note = if spread > 0.25 {
        " [noisy host — CI canary is the arbiter]"
    } else {
        ""
    };
    println!(
        "createperf: pack {median:.0} MB/s ({min:.0}…{max:.0}, spread {:.0}%) \
         (gate ≥ {CREATE_GATE_MBPS:.0}){noise_note}, 64 MiB tree → {slab_bytes} slab bytes",
        spread * 100.0
    );
    let _ = std::fs::remove_dir_all(&src);
    median
}

/// Run the many-small-files canary; returns create throughput in
/// MB/s over input bytes, measured against process CPU time.
///
/// # Panics
///
/// Panics on fixture or packer failure — the canary must fail loudly,
/// not return a zero throughput that quietly passes the gate.
pub fn run_many_small(root: &PathBuf) -> f64 {
    let src = root.join("createperf-many-small");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).expect("mkdir many-small src");
    let mut files = 0usize;
    for d in 0..MANY_SMALL_DIRS {
        let dir = src.join(format!("d{d:03}"));
        std::fs::create_dir_all(&dir).expect("mkdir many-small dir");
        for f in 0..MANY_SMALL_PER_DIR {
            let i = d * MANY_SMALL_PER_DIR + f;
            let data = text_like(MANY_SMALL_FILE_BYTES, 0xC000 + i as u64 * 131);
            std::fs::write(dir.join(format!("f{f:04}.txt")), &data).expect("write fixture");
            files += 1;
        }
    }
    let total_bytes = (files * MANY_SMALL_FILE_BYTES) as u64;

    // Target profile: `balanced` is what the 100k-file acceptance and
    // the scorecard exercise (inline metadata through ZSTD, no solid
    // groups).
    let config = limnifs_write::profile::balanced();

    // Warm-up pack to populate the page cache, then three measured
    // packs judged by median (see `run`). Both wall time and process
    // CPU time are sampled: the gate reads the CPU-time throughput so
    // a loaded shared host (wall inflated, CPU roughly stable) does
    // not produce a false gate failure.
    let _ = write_directory_with_config(&src, &config).expect("warm-up pack");
    let mib = total_bytes as f64 / (1024.0 * 1024.0);
    let mut wall_samples = [0.0f64; 3];
    let mut cpu_samples = [0.0f64; 3];
    let mut last_art = None;
    for (wall_slot, cpu_slot) in wall_samples.iter_mut().zip(cpu_samples.iter_mut()) {
        let before = ResourceSnapshot::now();
        let start = Instant::now();
        let art = write_directory_with_config(&src, &config).expect("pack many-small fixture");
        let secs = start.elapsed().as_secs_f64();
        let after = ResourceSnapshot::now();
        let cpu_secs = ((after.user_secs + after.system_secs)
            - (before.user_secs + before.system_secs))
            .max(f64::EPSILON);
        *wall_slot = mib / secs.max(f64::EPSILON);
        *cpu_slot = mib / cpu_secs;
        last_art = Some(art);
    }
    wall_samples.sort_by(|a, b| a.total_cmp(b));
    cpu_samples.sort_by(|a, b| a.total_cmp(b));
    let wall_median = wall_samples[1];
    let cpu_median = cpu_samples[1];
    let spread = if cpu_median > 0.0 {
        (cpu_samples[2] - cpu_samples[0]) / cpu_median
    } else {
        0.0
    };

    let art = last_art.expect("measured pack produced an artifact");
    let slab_bytes: u64 = art.slabs.iter().map(|s| s.bytes.len() as u64).sum();
    let sidecar_bytes: u64 = art
        .metadata_sidecar
        .as_ref()
        .map_or(0, |s| s.bytes.len() as u64);
    let noise_note = if spread > 0.25 {
        " [noisy host — CI canary is the arbiter]"
    } else {
        ""
    };
    println!(
        "createperf: many-small-files pack {wall_median:.1} MB/s wall, {cpu_median:.1} MB/s CPU \
         ({:.1}…{:.1}, spread {:.0}%) (gate ≥ {MANY_SMALL_GATE_MBPS:.1} CPU MB/s){noise_note}, \
         {files} files × {MANY_SMALL_FILE_BYTES} B → {} inodes, {slab_bytes} slab bytes, \
         {sidecar_bytes} metadata sidecar bytes",
        cpu_samples[0],
        cpu_samples[2],
        spread * 100.0,
        art.inode_count
    );
    let _ = std::fs::remove_dir_all(&src);
    cpu_median
}

// ---------------------------------------------------------------------------
// #663: ratio-tier create-cost budget and balanced create floor.
// ---------------------------------------------------------------------------

/// `balanced` moderate-file fixture: 8 files × 2 MiB of text-like
/// content (16 MiB). Unlike the many-small-files canary (all inline),
/// this exercises `balanced`'s 8 MiB solid-group ZSTD-6 path.
pub const BALANCED_FILES: usize = 8;
/// Per-file bytes of the balanced fixture.
pub const BALANCED_FILE_BYTES: usize = 2 * 1024 * 1024;
/// Gate: `balanced` create throughput floor, CPU MB/s (median of 3).
/// Measured on the reference host: ~30–45 MB/s CPU depending on the
/// fixture mix; the floor catches a lost fast path or an accidental
/// second encode, not runner jitter.
pub const BALANCED_GATE_MBPS: f64 = 15.0;

/// `max-ratio` weight fixture: one file of synthetic float32-like
/// weights. 16 MiB keeps the CI run short (one group, ~25 s CPU on a
/// 2-core runner for both passes) while keeping the 2 MiB probe sample
/// a small fraction of the group, so the measured probe saving is not
/// diluted by the probe itself.
pub const MAX_RATIO_WEIGHT_BYTES: usize = 16 * 1024 * 1024;
/// Gate: `max-ratio` CPU budget in seconds per MiB on the weight
/// fixture, probe on. Measured on the reference host: ≈0.6 s/MiB
/// (probe on) against ≈0.9 s/MiB (full tournament) for the 16 MiB
/// fixture. Generous enough for a slower CI runner (~3×), tight enough
/// to catch a lost probe or an extra full xz pass.
pub const MAX_RATIO_GATE_SECS_PER_MIB: f64 = 2.0;
/// Gate: probe-on CPU must be at most this fraction of probe-off CPU
/// on the same fixture and host. Host-speed independent: the probe
/// skips the raw xz pass, so a working probe lands near 0.65–0.75 and
/// the unprobed tournament is 1.0.
pub const MAX_RATIO_PROBE_SAVING: f64 = 0.85;

/// Result of the `max-ratio` weight-fixture budget run.
#[derive(Clone, Copy, Debug, Default)]
pub struct MaxRatioBudgetResult {
    /// MiB of fixture input.
    pub mib: f64,
    /// CPU seconds of the probe-on write.
    pub probe_on_secs: f64,
    /// CPU seconds of the unprobed (`LIMNIFS_TOURNAMENT_PROBE=0`) write.
    pub probe_off_secs: f64,
    /// Whether both writes produced byte-identical manifest + slabs +
    /// metadata sidecar.
    pub bytes_identical: bool,
}

impl MaxRatioBudgetResult {
    /// CPU seconds per MiB with the probe on.
    #[must_use]
    pub fn probe_on_secs_per_mib(&self) -> f64 {
        if self.mib > 0.0 {
            self.probe_on_secs / self.mib
        } else {
            f64::INFINITY
        }
    }

    /// The probe-on CPU as a fraction of the unprobed CPU.
    #[must_use]
    pub fn probe_saving_fraction(&self) -> f64 {
        if self.probe_off_secs > 0.0 {
            self.probe_on_secs / self.probe_off_secs
        } else {
            f64::INFINITY
        }
    }

    /// Whether the budget, saving and determinism gates all pass.
    #[must_use]
    pub fn passes(&self) -> bool {
        self.probe_on_secs_per_mib() <= MAX_RATIO_GATE_SECS_PER_MIB
            && self.probe_saving_fraction() <= MAX_RATIO_PROBE_SAVING
            && self.bytes_identical
    }
}

/// Float32-like weight payload: random sign, a narrow exponent band
/// around 2^-9..2^-2 and a random 23-bit mantissa — the distribution
/// `shuffle+xz` wins on (gpt2-like: raw xz ≈93.4%, shuffled ≈86.0% on
/// the 16 MiB fixture) and where the 0.4 wave paid a raw xz pass and a
/// shuffled xz pass on every group.
fn weight_like(bytes: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(bytes + 4);
    while out.len() < bytes {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let sign = ((state >> 63) as u32) & 1;
        let exp = 118 + (((state >> 55) as u32) & 0x07);
        let mant = ((state >> 32) as u32) & 0x007F_FFFF;
        let bits = (sign << 31) | (exp << 23) | mant;
        out.extend_from_slice(&bits.to_le_bytes());
    }
    out.truncate(bytes);
    out
}

/// Run one write with resource accounting; returns `(artifact, cpu_secs)`.
fn timed_write(src: &PathBuf, config: &WriteConfig) -> (limnifs_write::WriteArtifact, f64) {
    let before = ResourceSnapshot::now();
    let art = write_directory_with_config(src, config).expect("pack fixture");
    let after = ResourceSnapshot::now();
    let cpu = ((after.user_secs + after.system_secs) - (before.user_secs + before.system_secs))
        .max(f64::EPSILON);
    (art, cpu)
}

/// Every byte the writer emits, in a stable order (manifest, slabs in
/// order, metadata sidecar) — the determinism comparison for the
/// max-ratio probe gate.
fn artifact_digest(art: &limnifs_write::WriteArtifact) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![("manifest".to_string(), art.bytes.clone())];
    for slab in &art.slabs {
        out.push((slab.locator.clone(), slab.bytes.clone()));
    }
    if let Some(side) = &art.metadata_sidecar {
        out.push((side.locator.clone(), side.bytes.clone()));
    }
    out
}

/// Run the `balanced` moderate-file create floor; returns CPU MB/s
/// (median of three measured packs over input bytes).
///
/// # Panics
///
/// Panics on fixture or packer failure — the canary must fail loudly.
pub fn run_balanced(root: &PathBuf) -> f64 {
    let src = root.join("createperf-balanced");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).expect("mkdir balanced src");
    for i in 0..BALANCED_FILES {
        let data = text_like(
            BALANCED_FILE_BYTES,
            0xD000 + u64::try_from(i).unwrap_or(0) * 131,
        );
        std::fs::write(src.join(format!("text{i}.txt")), &data).expect("write fixture");
    }
    let total_bytes = (BALANCED_FILES * BALANCED_FILE_BYTES) as u64;
    let config = limnifs_write::profile::balanced();
    // Warm-up pack to populate the page cache, then three measured
    // packs judged by median CPU throughput.
    let _ = write_directory_with_config(&src, &config).expect("warm-up pack");
    let mib = total_bytes as f64 / (1024.0 * 1024.0);
    let mut wall_samples = [0.0f64; 3];
    let mut cpu_samples = [0.0f64; 3];
    for (wall_slot, cpu_slot) in wall_samples.iter_mut().zip(cpu_samples.iter_mut()) {
        let before = ResourceSnapshot::now();
        let start = Instant::now();
        let _ = write_directory_with_config(&src, &config).expect("pack balanced fixture");
        let secs = start.elapsed().as_secs_f64();
        let after = ResourceSnapshot::now();
        let cpu_secs = ((after.user_secs + after.system_secs)
            - (before.user_secs + before.system_secs))
            .max(f64::EPSILON);
        *wall_slot = mib / secs.max(f64::EPSILON);
        *cpu_slot = mib / cpu_secs;
    }
    wall_samples.sort_by(|a, b| a.total_cmp(b));
    cpu_samples.sort_by(|a, b| a.total_cmp(b));
    let wall_median = wall_samples[1];
    let cpu_median = cpu_samples[1];
    let spread = if cpu_median > 0.0 {
        (cpu_samples[2] - cpu_samples[0]) / cpu_median
    } else {
        0.0
    };
    println!(
        "createperf: balanced {cpu_median:.1} MB/s CPU ({:.1}…{:.1}, spread {:.0}%), \
         {wall_median:.1} MB/s wall (gate ≥ {BALANCED_GATE_MBPS:.1} CPU MB/s), \
         {BALANCED_FILES} files × {BALANCED_FILE_BYTES} B",
        cpu_samples[0],
        cpu_samples[2],
        spread * 100.0
    );
    let _ = std::fs::remove_dir_all(&src);
    cpu_median
}

/// Run the `max-ratio` weight-fixture CPU budget: probe on vs probe off
/// on the same host, asserting byte-identical output.
///
/// # Panics
///
/// Panics on fixture or packer failure — the canary must fail loudly.
pub fn run_max_ratio_budget(root: &PathBuf) -> MaxRatioBudgetResult {
    let src = root.join("createperf-max-ratio");
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(&src).expect("mkdir max-ratio src");
    std::fs::write(
        src.join("weights.bin"),
        weight_like(MAX_RATIO_WEIGHT_BYTES, 0xE000),
    )
    .expect("write weights fixture");
    let config = limnifs_write::profile::max_ratio();
    let mib = MAX_RATIO_WEIGHT_BYTES as f64 / (1024.0 * 1024.0);

    // Preserve any caller-set value and restore it afterwards.
    let previous = std::env::var_os("LIMNIFS_TOURNAMENT_PROBE");
    std::env::set_var("LIMNIFS_TOURNAMENT_PROBE", "0");
    let (off_art, off_secs) = timed_write(&src, &config);
    match previous {
        Some(v) => std::env::set_var("LIMNIFS_TOURNAMENT_PROBE", v),
        None => std::env::remove_var("LIMNIFS_TOURNAMENT_PROBE"),
    }
    let (on_art, on_secs) = timed_write(&src, &config);
    let bytes_identical = artifact_digest(&off_art) == artifact_digest(&on_art);
    let _ = std::fs::remove_dir_all(&src);

    let result = MaxRatioBudgetResult {
        mib,
        probe_on_secs: on_secs,
        probe_off_secs: off_secs,
        bytes_identical,
    };
    println!(
        "createperf: max-ratio weight fixture {mib:.0} MiB — probe on {:.2} s CPU ({:.2} s/MiB, \
         budget ≤ {MAX_RATIO_GATE_SECS_PER_MIB:.1} s/MiB), probe off {:.2} s CPU, \
         ratio {:.2} (gate ≤ {MAX_RATIO_PROBE_SAVING:.2}), bytes identical: {}",
        result.probe_on_secs,
        result.probe_on_secs_per_mib(),
        result.probe_off_secs,
        result.probe_saving_fraction(),
        bytes_identical
    );
    result
}
