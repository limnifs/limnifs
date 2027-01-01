//! limnifs-bench — State-of-the-art Rust benchmark suite for `LimniFS`.
//!
//! Usage:
//!   limnifs-bench download --all
//!   limnifs-bench download --datasets php,gpt2
//!   limnifs-bench run --quick
//!   limnifs-bench run --all
//!   limnifs-bench run --category ai-model
//!   limnifs-bench run --datasets php,python

// Benchmark binary uses libc::getrusage to measure CPU+RSS.
// Allow unsafe in the resource module.
#![allow(unsafe_code)]
#![allow(warnings)]

mod bcj_bench;
mod createperf;
mod datasets;
mod extractperf;
mod framewrite;
#[cfg(feature = "key-wrap-pq")]
mod keywrap_bench;
mod metrics;
mod mldedup;
mod readbench;
mod readcompare;
mod readperf;
mod realworkloads;
#[cfg(feature = "remote")]
mod remote;
mod report;
mod resource;
mod runners;
mod spikes;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "limnifs-bench",
    about = "State-of-the-art benchmark suite for LimniFS"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read-path performance canaries with hard gates (exit nonzero
    /// below thresholds). Fixed synthetic workload, < 60 s.
    Readperf,
    /// Extract-path canaries for the scorecard gap rows (hard gates on wall
    /// and CPU throughput). Fixed synthetic fixtures, < 90 s.
    Extractperf,
    /// Create-path performance canary with a hard throughput gate
    /// (exit nonzero below threshold). Fixed synthetic workload,
    /// < 30 s.
    Createperf,
    /// Monolithic vs seekable A/B on the 19.5 MiB #192 fixture
    /// (informational; gates live in readperf).
    Readcompare,
    /// Read-path dimension benchmark on an existing image: sequential
    /// read + random window latency (cold and warm), informational.
    Readbench {
        /// Path to the `.lim` image manifest.
        image: PathBuf,
        /// File path inside the image (e.g. /model.safetensors).
        #[arg(long)]
        file: String,
        /// Window size in bytes for the random-read phase.
        #[arg(long, default_value_t = 8192)]
        window: usize,
        /// Cold random windows (caches bypassed).
        #[arg(long, default_value_t = 64)]
        windows: usize,
        /// Warm random windows (default caches after a sequential warm-up).
        #[arg(long, default_value_t = 256)]
        warm_windows: usize,
    },
    /// Write an image under a profile with the seekable frame-size
    /// knobs (#477) and report image bytes — pair with `readbench`
    /// on the output to measure the frame-size trade.
    Framewrite {
        /// Source tree to pack.
        source: PathBuf,
        /// Output image path (sidecars land next to it).
        #[arg(long)]
        out: PathBuf,
        /// Built-in profile name.
        #[arg(long, default_value = "max-ratio")]
        profile: String,
        /// Uncompressed frame size in bytes (unset = 256 KiB).
        #[arg(long)]
        frame_bytes: Option<u32>,
        /// Emit solid-group drops as seekable containers.
        #[arg(long)]
        solid_groups: bool,
        /// Override `solid_group_bytes` (e.g. 67108864 for 64 MiB groups).
        #[arg(long)]
        solid_group_bytes: Option<u32>,
        /// Override the xz dictionary size in MiB.
        #[arg(long)]
        xz_dict_mb: Option<u32>,
        /// Shared corpus dictionary blob (#564): file whose bytes
        /// seed every text-class solid group's warm-start candidate.
        #[arg(long)]
        corpus_dictionary: Option<PathBuf>,
    },
    /// BCJ vs plain-LZ4 over real ELF64 x86-64 binaries
    /// (informational; `--dir` defaults to /usr/bin).
    Bcj {
        /// Directory of ELF executables to pack.
        #[arg(long, default_value = "/usr/bin")]
        dir: PathBuf,
    },
    /// fmt2 research spikes (#322): VectorCDC (RAM), absolute-offset
    /// LZ, OpenZL-style transform graphs, neural cold-text baseline.
    /// Informational; every spike round-trips before reporting.
    Spikes,
    Download {
        #[arg(long)]
        all: bool,
        #[arg(long, value_delimiter = ',')]
        datasets: Option<Vec<String>>,
    },
    /// Real-workload benchmark (#466): layered/versioned workloads
    /// (OCI image layers, package mirror, ML model distribution) from
    /// real data prepared by `benchmarks/real_workloads.py`.
    Realworkloads {
        /// Directory prepared by `benchmarks/real_workloads.py`
        /// (holds workloads.json plus per-version content trees).
        #[arg(long)]
        data: PathBuf,
        /// Work directory for generated images/vaults/tarballs
        /// (default: <data>/work).
        #[arg(long)]
        work: Option<PathBuf>,
        /// Output directory for real-workloads.json + .md
        /// (default: <work>/out).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Comma-separated categories: oci,packages,models (default: all).
        #[arg(long, value_delimiter = ',')]
        category: Option<Vec<String>>,
        /// Extract-timing iterations (median reported).
        #[arg(long, default_value = "3")]
        extract_iters: usize,
        /// Compression profile.
        #[arg(long, default_value = "balanced")]
        profile: String,
    },
    Run {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        quick: bool,
        #[arg(long)]
        category: Option<String>,
        #[arg(long, value_delimiter = ',')]
        datasets: Option<Vec<String>>,
        #[arg(long, default_value = "3")]
        iterations: usize,
        /// Comma-separated list of LimniFS profile names to exercise
        /// (e.g., `balanced,max-write,max-ratio`). Each profile runs
        /// its own create/verify/extract pass; external formats run
        /// once per dataset.
        #[arg(long, value_delimiter = ',')]
        profile: Option<Vec<String>>,
    },
    /// ML tensor-level dedup/delta benchmark (#656): fine-tune and
    /// GGUF-quantization families, vault + layered bytes vs the CDC
    /// baseline, restore/deep verification, random-access decode unit.
    Mldedup {
        /// Directory prepared with `finetune/`, `quant/` (and optional
        /// `whisper/`) subdirectories.
        #[arg(long)]
        data: PathBuf,
        /// Work directory (default: <data>/work).
        #[arg(long)]
        work: Option<PathBuf>,
        /// Output directory for ml-dedup.json (default: <work>/out).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Comma-separated corpora to run: finetune,quant,whisper.
        #[arg(long, value_delimiter = ',')]
        corpus: Option<Vec<String>>,
        /// Compression profile.
        #[arg(long, default_value = "max-ratio")]
        profile: String,
        /// Restore iterations (unused; kept for symmetry).
        #[arg(long, default_value = "1")]
        extract_iters: usize,
    },
    /// Wrap/unwrap timing for the v1 X25519 and v2 hybrid X25519 +
    /// ML-KEM-768 recipient key wraps (#570). Informational; requires
    /// the `key-wrap-pq` feature.
    Keywrap {
        /// Measured operations per row.
        #[arg(long, default_value_t = 500)]
        iters: usize,
    },
    /// Cold-start remote-read benchmark (#660): local loopback
    /// HTTP/1.1 and HTTP/2 range servers in front of the same
    /// manifest-only synthetic image; sequential vs parallel prefetch
    /// over HTTP/1.1 keep-alive connections vs HTTP/2 multiplexed
    /// streams (bytes-on-first-read, time-to-first-file). Requires the
    /// `remote` feature.
    Remote {
        /// Directory for the synthetic fixture and exported manifest
        /// (default: <workspace cache>/remote-bench).
        #[arg(long)]
        work_dir: Option<PathBuf>,
        /// Size of the synthetic file in KiB.
        #[arg(long, default_value_t = 3072)]
        size_kib: usize,
        /// Fresh-reader iterations per configuration (median reported).
        #[arg(long, default_value_t = 5)]
        iterations: usize,
        /// Per-response server delay in ms (models a WAN round trip).
        #[arg(long, default_value_t = 0)]
        latency_ms: u64,
        /// Print the report as JSON (structured stats).
        #[arg(long)]
        json: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let workspace = find_workspace();
    let paths = runners::WorkspacePaths::new(&workspace);

    match cli.command {
        Command::Bcj { dir } => {
            let scratch = paths.cache_dir.join("bcj-bench");
            std::fs::create_dir_all(&scratch).expect("create scratch");
            match bcj_bench::run(&dir, &scratch) {
                Some((plain, bcj, files)) => {
                    let pct = if plain > 0 {
                        (plain as f64 - bcj as f64) / plain as f64 * 100.0
                    } else {
                        0.0
                    };
                    println!(
                        "bcj-bench: {files} ELF64 files — plain {plain} B, bcj {bcj} B → {pct:.1}% smaller with BCJ"
                    );
                }
                None => eprintln!("bcj-bench: nothing to measure"),
            }
        }
        Command::Remote {
            work_dir,
            size_kib,
            iterations,
            latency_ms,
            json,
        } => {
            #[cfg(feature = "remote")]
            {
                let work_dir = work_dir.unwrap_or_else(|| paths.cache_dir.join("remote-bench"));
                let opts = remote::Options {
                    work_dir,
                    size_kib,
                    iterations,
                    latency_ms,
                    json,
                };
                if let Err(e) = remote::run(&opts) {
                    eprintln!("remote: FAILED: {e}");
                    std::process::exit(1);
                }
            }
            #[cfg(not(feature = "remote"))]
            {
                let _ = (work_dir, size_kib, iterations, latency_ms, json);
                eprintln!(
                    "remote bench requires the `remote` feature: \
                     cargo run --release -p limnifs-bench --features remote -- remote"
                );
                std::process::exit(1);
            }
        }
        Command::Keywrap { iters } => {
            #[cfg(feature = "key-wrap-pq")]
            keywrap_bench::run(iters);
            #[cfg(not(feature = "key-wrap-pq"))]
            {
                let _ = iters;
                eprintln!(
                    "keywrap bench requires the `key-wrap-pq` feature: \
                     cargo run --release -p limnifs-bench --features key-wrap-pq -- keywrap"
                );
                std::process::exit(1);
            }
        }
        Command::Spikes => {
            spikes::run_spike_vectorcdc();
            spikes::run_spike_abslz();
            spikes::run_spike_xform();
            spikes::run_spike_neural_baseline();
        }
        Command::Realworkloads {
            data,
            work,
            out,
            category,
            extract_iters,
            profile,
        } => {
            let work_dir = work.unwrap_or_else(|| data.join("work"));
            let out_dir = out.unwrap_or_else(|| work_dir.join("out"));
            let opts = realworkloads::Options {
                data_dir: data,
                work_dir,
                out_dir,
                category,
                extract_iters: extract_iters.max(1),
                profile,
            };
            match realworkloads::run(&opts) {
                Ok(_) => println!("\nreal-workloads: wrote {}", opts.out_dir.display()),
                Err(e) => {
                    eprintln!("real-workloads: FAILED: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::Mldedup {
            data,
            work,
            out,
            corpus,
            profile,
            extract_iters,
        } => {
            let work_dir = work.unwrap_or_else(|| data.join("work"));
            let opts = mldedup::Options {
                data,
                work: work_dir,
                out,
                profile,
                corpus,
                extract_iters: extract_iters.max(1),
            };
            match mldedup::run(&opts) {
                Ok(()) => {}
                Err(e) => {
                    eprintln!("mldedup: FAILED: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::Readbench {
            image,
            file,
            window,
            windows,
            warm_windows,
        } => {
            let opts = readbench::Options {
                image,
                file,
                window,
                windows,
                warm_windows,
            };
            readbench::run(&opts);
        }
        Command::Framewrite {
            source,
            out,
            profile,
            frame_bytes,
            solid_groups,
            solid_group_bytes,
            xz_dict_mb,
            corpus_dictionary,
        } => {
            let opts = framewrite::Options {
                source,
                out,
                profile,
                frame_bytes,
                solid_groups,
                solid_group_bytes,
                xz_dict_mb,
                corpus_dictionary,
            };
            if let Err(e) = framewrite::run(&opts) {
                eprintln!("framewrite: FAILED: {e}");
                std::process::exit(1);
            }
        }
        Command::Readcompare => {
            let scratch = paths.cache_dir.join("readcompare");
            std::fs::create_dir_all(&scratch).expect("create scratch");
            readcompare::run(&scratch);
        }
        Command::Readperf => {
            let scratch = paths.cache_dir.join("readperf");
            std::fs::create_dir_all(&scratch).expect("create scratch");
            let (extract, windowed) = readperf::run(&scratch);
            let ok =
                windowed >= readperf::WINDOWED_GATE_MBPS && extract >= readperf::EXTRACT_GATE_MBPS;
            if !ok {
                eprintln!("readperf: GATE FAILURE");
                std::process::exit(1);
            }
        }
        Command::Extractperf => {
            let scratch = paths.work_dir.join("extractperf");
            std::fs::create_dir_all(&scratch).expect("create scratch");
            let (_, ok) = extractperf::run(&scratch);
            if !ok {
                eprintln!("extractperf: GATE FAILURE");
                std::process::exit(1);
            }
        }
        Command::Createperf => {
            let scratch = paths.cache_dir.join("createperf");
            std::fs::create_dir_all(&scratch).expect("create scratch");
            let mbps = createperf::run(&scratch);
            let small_mbps = createperf::run_many_small(&scratch);
            let balanced_mbps = createperf::run_balanced(&scratch);
            let max_ratio = createperf::run_max_ratio_budget(&scratch);
            let large_ok = mbps >= createperf::CREATE_GATE_MBPS;
            let small_ok = small_mbps >= createperf::MANY_SMALL_GATE_MBPS;
            let balanced_ok = balanced_mbps >= createperf::BALANCED_GATE_MBPS;
            let max_ratio_ok = max_ratio.passes();
            if !large_ok || !small_ok || !balanced_ok || !max_ratio_ok {
                eprintln!("createperf: GATE FAILURE");
                std::process::exit(1);
            }
        }
        Command::Download { all, datasets } => {
            let names: Vec<String> = if all {
                datasets::DATASETS
                    .iter()
                    .map(|d| d.name.to_string())
                    .collect()
            } else if let Some(ds) = datasets {
                ds
            } else {
                eprintln!("Specify --all or --datasets <names>");
                std::process::exit(1);
            };

            std::fs::create_dir_all(&paths.cache_dir).expect("create cache dir");
            for name in &names {
                if let Some(ds) = datasets::find(name) {
                    let cat = category_str(ds.category);
                    println!(
                        "[{cat}] {} (~{} MB) — {}",
                        ds.name, ds.approx_size_mb, ds.description
                    );
                    match datasets::ensure(ds, &paths.cache_dir) {
                        Ok(path) => println!("  Ready at {}", path.display()),
                        Err(e) => eprintln!("  Failed: {e}"),
                    }
                } else {
                    eprintln!("  Unknown dataset: {name}");
                }
            }
        }
        Command::Run {
            all,
            quick,
            category,
            datasets: ds_names,
            iterations,
            profile,
        } => {
            run_benchmarks(
                &workspace, &paths, all, quick, category, ds_names, iterations, profile,
            );
        }
    }
}

fn run_benchmarks(
    workspace: &std::path::Path,
    paths: &runners::WorkspacePaths,
    all: bool,
    quick: bool,
    category: Option<String>,
    ds_names: Option<Vec<String>>,
    iterations: usize,
    profiles: Option<Vec<String>>,
) {
    let iters = if quick { 1 } else { iterations };

    let selected: Vec<&datasets::Dataset> = if quick {
        datasets::DATASETS
            .iter()
            .filter(|d| d.category == datasets::Category::Synthetic)
            .collect()
    } else if all {
        datasets::DATASETS.iter().collect()
    } else if let Some(cat) = &category {
        let cat = match cat.as_str() {
            "source" => datasets::Category::Source,
            "ai-model" => datasets::Category::AiModel,
            "binary" => datasets::Category::Binary,
            "synthetic" => datasets::Category::Synthetic,
            "corpus" => datasets::Category::Corpus,
            other => {
                eprintln!("Unknown category: {other}");
                std::process::exit(1);
            }
        };
        datasets::DATASETS
            .iter()
            .filter(|d| d.category == cat)
            .collect()
    } else if let Some(names) = ds_names {
        names.iter().filter_map(|n| datasets::find(n)).collect()
    } else {
        eprintln!("Specify --all, --quick, --category, or --datasets");
        std::process::exit(1);
    };

    if selected.is_empty() {
        eprintln!("No datasets selected. Use 'limnifs-bench download --all' first.");
        std::process::exit(1);
    }

    std::fs::create_dir_all(&paths.cache_dir).expect("create cache dir");
    std::fs::create_dir_all(&paths.work_dir).expect("create work dir");

    let mut all_summaries: Vec<metrics::BenchmarkSummary> = Vec::new();
    let sep = "=".repeat(70);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let output_dir = workspace.join("benchmarks").join("results");
    std::fs::create_dir_all(&output_dir).expect("create results dir");
    // Rewrites the same pair of files; called after every dataset so a
    // stalled or killed run keeps everything measured so far.
    let write_report = |results: &[metrics::BenchmarkSummary]| {
        let report = report::FullReport {
            date: format!("epoch:{now}"),
            platform: format!("{} {}", std::env::consts::OS, std::env::consts::ARCH),
            iterations: iters,
            results: results.to_vec(),
        };
        let json_path = output_dir.join(format!("bench_{now}.json"));
        let md_path = output_dir.join(format!("bench_{now}.md"));
        std::fs::write(&json_path, report.to_json()).expect("write json");
        std::fs::write(&md_path, report.to_markdown()).expect("write md");
        (json_path, md_path)
    };

    for ds in &selected {
        println!("\n{sep}");
        let cat = category_str(ds.category);
        println!("[{cat}] {} — {}", ds.name, ds.description);
        println!("{sep}");

        let source = match datasets::ensure(ds, &paths.cache_dir) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("  Failed to prepare: {e}");
                continue;
            }
        };

        let source_dir = find_source_dir(&source);
        let input_size = datasets::dir_size(&source_dir);
        let file_count = datasets::file_count(&source_dir);
        println!(
            "  Input: {:.1} MB, {} files",
            input_size as f64 / 1_048_576.0,
            file_count
        );

        let ds_work = paths.work_dir.join(ds.name);
        std::fs::create_dir_all(&ds_work).expect("create work dir");

        // Resolve LimniFS profiles to exercise. Default = ["balanced"].
        let profile_names: Vec<String> = match &profiles {
            Some(p) if !p.is_empty() => p.clone(),
            _ => vec!["balanced".to_string()],
        };

        let primary_profile = profile_names[0].clone();

        // LimniFS create + verify + extract, once per requested profile.
        for profile_name in &profile_names {
            println!("\n  --- profile: {profile_name} ---");
            print!("  [limnifs:{profile_name}] create… ");
            let results = runners::limnifs_create(&source_dir, &ds_work, iters, profile_name);
            if let Some(s) =
                metrics::BenchmarkSummary::from_results(ds.name, ds.category, &results, input_size)
            {
                println!(
                    "{:.3}s, {:.1} MB, {:.1}%",
                    s.median_seconds, s.output_size_mb, s.ratio_percent
                );
                all_summaries.push(s);
            } else {
                println!("FAILED");
            }

            let limni_image = ds_work.join(format!("limnifs-{profile_name}.lim"));
            if limni_image.exists() {
                print!("  [limnifs:{profile_name}] verify… ");
                let results = runners::limnifs_verify(&limni_image, iters, profile_name);
                if let Some(s) = metrics::BenchmarkSummary::from_results(
                    ds.name,
                    ds.category,
                    &results,
                    input_size,
                ) {
                    println!("{:.3}s", s.median_seconds);
                    all_summaries.push(s);
                }

                print!("  [limnifs:{profile_name}] extract… ");
                let results = runners::limnifs_extract(
                    &limni_image,
                    &ds_work,
                    iters,
                    input_size,
                    profile_name,
                );
                if let Some(s) = metrics::BenchmarkSummary::from_results(
                    ds.name,
                    ds.category,
                    &results,
                    input_size,
                ) {
                    println!("{:.3}s ({:.0} MB/s)", s.median_seconds, s.throughput_mbps);
                    all_summaries.push(s);
                }
            }
        }

        // External formats — one create/extract pass per table row.
        for fmt in runners::EXTERNAL_FORMATS {
            if !runners::external_available(fmt) {
                println!("  [{}] not installed — skipping", fmt.tag);
                continue;
            }
            print!("  [{}] create… ", fmt.tag);
            let results = runners::external_create(fmt, &source_dir, &ds_work, iters);
            if let Some(s) =
                metrics::BenchmarkSummary::from_results(ds.name, ds.category, &results, input_size)
            {
                println!("{:.3}s, {:.1} MB", s.median_seconds, s.output_size_mb);
                all_summaries.push(s);

                print!("  [{}] extract… ", fmt.tag);
                let results = runners::external_extract(fmt, &ds_work, iters, input_size);
                if let Some(s) = metrics::BenchmarkSummary::from_results(
                    ds.name,
                    ds.category,
                    &results,
                    input_size,
                ) {
                    println!("{:.3}s", s.median_seconds);
                    all_summaries.push(s);
                }
            } else {
                println!("FAILED");
            }
        }

        // Single-file operations: extract_one, locate_one, read_random.
        // Pick a target file from the source tree (first file > 1 KiB).
        if let Some(target) = pick_target_file(&source_dir) {
            let target_rel = target
                .strip_prefix(&source_dir)
                .unwrap_or(&target)
                .to_string_lossy()
                .into_owned();
            let target_str = format!("/{}", target_rel.trim_start_matches('/'));
            let file_size = std::fs::metadata(&target).map(|m| m.len()).unwrap_or(0);

            // Build per-format image path map.
            let mut images: std::collections::HashMap<&str, std::path::PathBuf> =
                std::collections::HashMap::new();
            let limnifs_img = ds_work.join(format!("limnifs-{primary_profile}.lim"));
            for fmt in runners::EXTERNAL_FORMATS {
                let img = ds_work.join(fmt.image_name);
                if img.exists() {
                    images.insert(fmt.tag, img);
                }
            }

            let formats_present: Vec<&str> = images.keys().copied().collect();
            if !formats_present.is_empty() {
                print!("  [all] extract_one ({target_str})… ");
                let results =
                    runners::extract_one(&images, &target_str, &ds_work, iters, &formats_present);
                let limnifs_med = results
                    .iter()
                    .filter(|r| r.success && r.format == "limnifs")
                    .map(|r| r.elapsed_secs)
                    .collect::<Vec<_>>();
                if let Some(m) = median_of(&limnifs_med) {
                    println!("{:.3} ms (limnifs median)", m * 1000.0);
                } else {
                    println!("(see report)");
                }
                for r in &results {
                    if r.success {
                        let summary = metrics::BenchmarkSummary::from_results(
                            ds.name,
                            ds.category,
                            std::slice::from_ref(r),
                            0,
                        );
                        if let Some(s) = summary {
                            all_summaries.push(s);
                        }
                    }
                }
            }

            // locate_one: only formats with a stat-like CLI (tar).
            let mut locate_formats: Vec<&str> = Vec::new();
            if images.contains_key("limnifs") {
                locate_formats.push("limnifs");
            }
            for fmt in runners::EXTERNAL_FORMATS {
                if matches!(fmt.family, runners::ExternalFamily::Tar { .. })
                    && images.contains_key(fmt.tag)
                {
                    locate_formats.push(fmt.tag);
                }
            }
            if !locate_formats.is_empty() {
                print!("  [limnifs,tar] locate_one ({target_str})… ");
                let results = runners::locate_one(&images, &target_str, iters, &locate_formats);
                let limnifs_med = results
                    .iter()
                    .filter(|r| r.success && r.format == "limnifs")
                    .map(|r| r.elapsed_secs)
                    .collect::<Vec<_>>();
                if let Some(m) = median_of(&limnifs_med) {
                    println!("{:.3} ms (limnifs median)", m * 1000.0);
                } else {
                    println!("(see report)");
                }
                for r in &results {
                    if r.success {
                        let summary = metrics::BenchmarkSummary::from_results(
                            ds.name,
                            ds.category,
                            std::slice::from_ref(r),
                            0,
                        );
                        if let Some(s) = summary {
                            all_summaries.push(s);
                        }
                    }
                }
            }

            // read_random: limnifs only (needs offset+length API).
            // 100 reads of 4 KiB = 400 KiB total. Reasonable per-call
            // latency measurement without taking minutes.
            if images.contains_key("limnifs") {
                print!("  [limnifs] read_random (100 × 4 KiB)… ");
                let results =
                    runners::read_random(&limnifs_img, &target_str, file_size, 4096, 100, iters);
                let med = results
                    .iter()
                    .filter(|r| r.success)
                    .map(|r| r.elapsed_secs)
                    .collect::<Vec<_>>();
                if let Some(m) = median_of(&med) {
                    let per_call_ms = m * 1000.0 / 100.0;
                    println!("{per_call_ms:.3} ms/call ({m:.3}s total)");
                } else {
                    println!("FAILED");
                }
                if let Some(s) = metrics::BenchmarkSummary::from_results(
                    ds.name,
                    ds.category,
                    &results,
                    4096 * 100,
                ) {
                    all_summaries.push(s);
                }
            }
        } else {
            println!("  [single-file ops] no target file ≥ 1 KiB found — skipping");
        }

        write_report(&all_summaries);
    }

    let (json_path, md_path) = write_report(&all_summaries);

    println!("\n{sep}");
    println!("BENCHMARK COMPLETE");
    println!("  JSON: {}", json_path.display());
    println!("  Markdown: {}", md_path.display());
    println!("{sep}");
}

fn category_str(cat: datasets::Category) -> &'static str {
    match cat {
        datasets::Category::Source => "source",
        datasets::Category::AiModel => "ai-model",
        datasets::Category::Binary => "binary",
        datasets::Category::Synthetic => "synthetic",
        datasets::Category::Corpus => "corpus",
    }
}

fn find_workspace() -> PathBuf {
    let mut dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    loop {
        if dir.join("Cargo.toml").exists() {
            return dir;
        }
        if !dir.pop() {
            return PathBuf::from(".");
        }
    }
}

fn find_source_dir(base: &std::path::Path) -> std::path::PathBuf {
    if let Ok(entries) = std::fs::read_dir(base) {
        let dirs: Vec<_> = entries.flatten().filter(|e| e.path().is_dir()).collect();
        if dirs.len() == 1 {
            return dirs[0].path();
        }
    }
    base.to_path_buf()
}

fn which(tool: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(tool).is_file()))
}

/// Median of a list of f64. Empty → None.
fn median_of(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted: Vec<f64> = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = sorted.len() / 2;
    Some(if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[mid]
    })
}

/// Pick a benchmark target file from a directory tree.
/// Prefers files > 1 KiB and < 10 MiB so random-read benchmarks
/// have meaningful offsets to choose from.
fn pick_target_file(base: &std::path::Path) -> Option<std::path::PathBuf> {
    fn walk(base: &std::path::Path) -> Option<std::path::PathBuf> {
        for entry in std::fs::read_dir(base).ok()?.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if let Some(found) = walk(&p) {
                    return Some(found);
                }
            } else if let Ok(meta) = entry.metadata() {
                let size = meta.len();
                if (1024..=10 * 1024 * 1024).contains(&size) {
                    return Some(p);
                }
            }
        }
        None
    }
    walk(base)
}
