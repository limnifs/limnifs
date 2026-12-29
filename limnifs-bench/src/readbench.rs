//! Read-path dimension benchmark: sequential read + random 8 KiB
//! window latency on an existing image file.
//!
//! The scorecard measures archive ratio / create / extract; this
//! measures the two read dimensions users care about on top of those:
//!
//! - **sequential read** — `read_to_end` of one file through
//!   `ImageReader` (a fresh reader, default caches), MB/s.
//! - **random 8 KiB read** — `read_at` at uniformly random offsets:
//!   cold (every drop/frame cache bypassed) and warm (default caches
//!   after one sequential warm-up pass), reported as µs per window
//!   and effective MB/s.
//!
//! Also reports the seekable frames decoded during the cold pass, so
//! the bounded-decode claim (`readcompare`) can be read per image.
//!
//! Informational: single host, warm page cache, load-dependent wall
//! timings. Fixtures/numbers live in `docs/read-performance.md`.

use std::io::Read;
use std::path::PathBuf;
use std::time::Instant;

use crate::resource::ResourceSnapshot;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::seekable;

fn cpu_secs() -> f64 {
    let s = ResourceSnapshot::now();
    s.user_secs + s.system_secs
}

/// Cold-cache reader config: every drop and frame bypasses, so each
/// window pays its real decode cost.
fn cold_config() -> ReadConfig {
    ReadConfig {
        cache_entries: 1,
        cache_bytes: 1,
        parallel_decode: false,
        frame_cache_bytes: 1,
        remote_prefetch_frames: 0,
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    /// `.lim` manifest path (slab sidecars sit next to it).
    pub image: PathBuf,
    /// File path inside the image (leading `/` optional).
    pub file: String,
    /// Window size in bytes (default 8192).
    pub window: usize,
    /// Cold random windows (default 64).
    pub windows: usize,
    /// Warm random windows (default 256).
    pub warm_windows: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            image: PathBuf::new(),
            file: String::new(),
            window: 8 * 1024,
            windows: 64,
            warm_windows: 256,
        }
    }
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Run the measurement; returns `(seq_mbps, cold_us, cold_mbps, cold_frames, warm_us, warm_mbps)`.
///
/// # Panics
///
/// Panics on reader failure — a benchmark that silently reports
/// zeroes is worse than one that crashes.
pub fn run(opts: &Options) -> (f64, f64, f64, u64, f64, f64) {
    let reader = ImageReader::open(&opts.image, ReadConfig::default()).expect("open image");
    let file = reader.file(&opts.file).expect("file resolves");
    let size = file.size();
    assert!(
        size as usize > opts.window,
        "file is too small for a {}-byte window",
        opts.window
    );
    drop(file);
    drop(reader);

    // (1) Sequential read.
    let reader = ImageReader::open(&opts.image, ReadConfig::default()).expect("open image");
    let mut file = reader.file(&opts.file).expect("file resolves");
    let mut sink = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    let cpu0 = cpu_secs();
    let start = Instant::now();
    file.read_to_end(&mut sink).expect("sequential read");
    let seq_secs = start.elapsed().as_secs_f64();
    let seq_cpu = cpu_secs() - cpu0;
    assert_eq!(sink.len() as u64, size, "short sequential read");
    let seq_mbps = size as f64 / (1024.0 * 1024.0) / seq_secs.max(f64::EPSILON);
    drop(file);
    drop(reader);

    // (2) Cold random windows: caches bypassed.
    let reader = ImageReader::open(&opts.image, cold_config()).expect("open image");
    let file = reader.file(&opts.file).expect("file resolves");
    let mut buf = vec![0u8; opts.window];
    let mut state = 0x5EED_1234_ABCD_9876u64;
    let before = seekable::frames_decoded();
    let cpu0 = cpu_secs();
    let start = Instant::now();
    let mut moved = 0usize;
    for _ in 0..opts.windows {
        let off = xorshift(&mut state) % (size - opts.window as u64);
        let n = file.read_at(off, &mut buf).expect("cold window read");
        moved += n;
    }
    let cold_secs = start.elapsed().as_secs_f64();
    let cold_cpu = cpu_secs() - cpu0;
    let cold_frames = seekable::frames_decoded() - before;
    let cold_us = cold_secs * 1e6 / opts.windows as f64;
    let cold_cpu_us = cold_cpu * 1e6 / opts.windows as f64;
    let cold_mbps = moved as f64 / (1024.0 * 1024.0) / cold_secs.max(f64::EPSILON);
    drop(file);
    drop(reader);

    // (3) Warm random windows: default caches after a sequential pass.
    let reader = ImageReader::open(&opts.image, ReadConfig::default()).expect("open image");
    let mut file = reader.file(&opts.file).expect("file resolves");
    let mut warm_sink = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    file.read_to_end(&mut warm_sink).expect("warm-up pass");
    drop(file);
    let file = reader.file(&opts.file).expect("file resolves");
    let mut state = 0xC0FF_EE00_1234_5678u64;
    let cpu0 = cpu_secs();
    let start = Instant::now();
    let mut moved = 0usize;
    for _ in 0..opts.warm_windows {
        let off = xorshift(&mut state) % (size - opts.window as u64);
        let n = file.read_at(off, &mut buf).expect("warm window read");
        moved += n;
    }
    let warm_secs = start.elapsed().as_secs_f64();
    let warm_cpu = cpu_secs() - cpu0;
    let warm_us = warm_secs * 1e6 / opts.warm_windows as f64;
    let warm_cpu_us = warm_cpu * 1e6 / opts.warm_windows as f64;
    let warm_mbps = moved as f64 / (1024.0 * 1024.0) / warm_secs.max(f64::EPSILON);

    println!(
        "readbench: {} ({} B) — seq read {:.0} MB/s (cpu {:.2} s); random {} KiB cold {:.0} µs wall / {:.0} µs cpu ({:.1} MB/s, {} frames); warm {:.0} µs wall / {:.0} µs cpu ({:.0} MB/s)",
        opts.file,
        size,
        seq_mbps,
        seq_cpu,
        opts.window / 1024,
        cold_us,
        cold_cpu_us,
        cold_mbps,
        cold_frames,
        warm_us,
        warm_cpu_us,
        warm_mbps
    );

    (
        seq_mbps,
        cold_us,
        cold_mbps,
        cold_frames,
        warm_us,
        warm_mbps,
    )
}
