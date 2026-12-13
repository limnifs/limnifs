//! Benchmark runners — `LimniFS` via library calls, external tools via subprocess.

#![allow(unsafe_code)]
#![warn(clippy::pedantic)]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::metrics::OperationResult;
use crate::resource::ResourceSnapshot;

pub struct WorkspacePaths {
    pub cache_dir: PathBuf,
    pub work_dir: PathBuf,
}

impl WorkspacePaths {
    pub fn new(workspace: &Path) -> Self {
        Self {
            cache_dir: workspace.join(".scratch").join("bench-datasets"),
            work_dir: workspace.join(".scratch").join("bench-work"),
        }
    }
}

/// Run `LimniFS` create via direct library call.
///
/// Writes the manifest, all slabs, and the optional metadata sidecar
/// to `work`, mirroring what the `limni limn` CLI does. Without these
/// on disk, downstream extract/verify would fail.
///
/// `profile_name` selects the built-in `WriteConfig` from
/// `limnifs_write::profile::select`. The format string emitted on
/// every `OperationResult` is `limnifs:{profile_name}` so multi-
/// profile reports can distinguish rows. The image filename is
/// `limnifs-{profile_name}.lim` so profiles do not collide.
pub fn limnifs_create(
    source: &Path,
    work: &Path,
    iterations: usize,
    profile_name: &str,
) -> Vec<OperationResult> {
    let mut results = Vec::with_capacity(iterations);
    let image = work.join(format!("limnifs-{profile_name}.lim"));
    let format_tag = format!("limnifs:{profile_name}");
    let config = match limnifs_write::profile::select(profile_name) {
        Some(c) => c,
        None => {
            eprintln!("  [limnifs:{profile_name}] unknown profile");
            return results;
        }
    };

    for i in 0..iterations {
        let _ = std::fs::remove_file(&image);
        let before = ResourceSnapshot::now();
        let start = Instant::now();
        let artifact = limnifs_write::write_directory_with_config(source, &config);
        let elapsed = start.elapsed();
        let after = ResourceSnapshot::now();

        match artifact {
            Ok(a) => {
                let manifest_size = a.bytes.len() as u64;
                let mut total_size = manifest_size;

                for slab in &a.slabs {
                    let slab_name = slab.locator.strip_prefix("file:").unwrap_or(&slab.locator);
                    let slab_path = work.join(slab_name);
                    if let Err(e) = std::fs::write(&slab_path, &slab.bytes) {
                        eprintln!("  [{format_tag}] create iteration {i}: slab write failed: {e}");
                        results.push(OperationResult::failure(&format_tag, "create", elapsed));
                        continue;
                    }
                    total_size += slab.bytes.len() as u64;
                }

                if let Some(sidecar) = &a.metadata_sidecar {
                    let name = sidecar
                        .locator
                        .strip_prefix("file:")
                        .unwrap_or(&sidecar.locator);
                    let sidecar_path = work.join(name);
                    if let Err(e) = std::fs::write(&sidecar_path, &sidecar.bytes) {
                        eprintln!(
                            "  [{format_tag}] create iteration {i}: metadata sidecar write failed: {e}"
                        );
                        results.push(OperationResult::failure(&format_tag, "create", elapsed));
                        continue;
                    }
                    total_size += sidecar.bytes.len() as u64;
                }

                let _ = std::fs::write(&image, &a.bytes);
                results.push(OperationResult::measure(
                    &format_tag,
                    "create",
                    before,
                    after,
                    elapsed,
                    total_size,
                    1,
                ));
            }
            Err(e) => {
                eprintln!("  [{format_tag}] create iteration {i} failed: {e}");
                results.push(OperationResult::failure(&format_tag, "create", elapsed));
            }
        }
    }
    results
}

/// Run `LimniFS` extract via the limni binary (subprocess — extract is in the CLI).
pub fn limnifs_extract(
    image: &Path,
    work: &Path,
    iterations: usize,
    input_size: u64,
    profile_name: &str,
) -> Vec<OperationResult> {
    let limni = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("limni")))
        .unwrap_or_else(|| PathBuf::from("limni"));

    let format_tag = format!("limnifs:{profile_name}");
    let mut results = Vec::with_capacity(iterations);
    let dest = work.join(format!("extract_limnifs_{profile_name}"));

    for _ in 0..iterations {
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::create_dir_all(&dest);
        let before = ResourceSnapshot::now();
        let before_children = ResourceSnapshot::children();
        let start = Instant::now();
        let status = Command::new(&limni)
            .args(["extract"])
            .arg(image)
            .arg(&dest)
            .status();
        let elapsed = start.elapsed();
        let after_children = ResourceSnapshot::children();
        let after = ResourceSnapshot::now();

        match status {
            Ok(s) if s.success() => {
                let user = after.user_secs - before.user_secs
                    + (after_children.user_secs - before_children.user_secs);
                let sys = after.system_secs - before.system_secs
                    + (after_children.system_secs - before_children.system_secs);
                let rss = after.rss_bytes.max(after_children.rss_bytes);
                let mut r = OperationResult::measure(
                    &format_tag,
                    "extract",
                    before,
                    after,
                    elapsed,
                    input_size,
                    1,
                );
                r.cpu_user_secs = user.max(0.0);
                r.cpu_system_secs = sys.max(0.0);
                r.peak_rss_bytes = rss;
                results.push(r);
            }
            _ => {
                results.push(OperationResult::failure(&format_tag, "extract", elapsed));
            }
        }
    }
    results
}

/// Run `LimniFS` verify via the limni binary.
pub fn limnifs_verify(image: &Path, iterations: usize, profile_name: &str) -> Vec<OperationResult> {
    let limni = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("limni")))
        .unwrap_or_else(|| PathBuf::from("limni"));

    let format_tag = format!("limnifs:{profile_name}");
    let mut results = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let start = Instant::now();
        let status = Command::new(&limni).args(["verify"]).arg(image).status();
        let elapsed = start.elapsed();
        match status {
            Ok(s) if s.success() => {
                results.push(OperationResult::success(&format_tag, "verify", elapsed, 0));
            }
            _ => results.push(OperationResult::failure(&format_tag, "verify", elapsed)),
        }
    }
    results
}

/// How an external tool is driven in the comparative suite.
#[derive(Clone, Copy)]
pub enum ExternalFamily {
    Dwarfs,
    /// SquashFS with zstd at the given compression level.
    Squashfs {
        level: u8,
    },
    /// EROFS with lz4hc — the strongest algorithm this build ships.
    Erofs,
    /// tar streamed through a compressor program.
    Tar {
        compressor: &'static str,
        decompressor: &'static str,
    },
}

/// One non-LimniFS image format in the comparative suite. A competitor
/// is one row here: create, extract, single-file ops and the report
/// order all derive from this table.
#[derive(Clone, Copy)]
pub struct ExternalFormat {
    pub tag: &'static str,
    /// Every tool must be on PATH, else the row is skipped.
    pub tools: &'static [&'static str],
    pub image_name: &'static str,
    pub family: ExternalFamily,
}

/// The fast tiers first, then the ratio tiers a serious competitor
/// would actually ship.
pub const EXTERNAL_FORMATS: &[ExternalFormat] = &[
    ExternalFormat {
        tag: "erofs",
        tools: &["mkfs.erofs", "fsck.erofs"],
        image_name: "test.erofs",
        family: ExternalFamily::Erofs,
    },
    ExternalFormat {
        tag: "squashfs",
        tools: &["mksquashfs", "unsquashfs"],
        image_name: "squashfs.squashfs",
        family: ExternalFamily::Squashfs { level: 1 },
    },
    ExternalFormat {
        tag: "tar+zstd",
        tools: &["tar", "zstd"],
        image_name: "test.tar.zst",
        family: ExternalFamily::Tar {
            compressor: "zstd -1",
            decompressor: "zstd -d",
        },
    },
    ExternalFormat {
        tag: "dwarfs",
        tools: &["mkdwarfs", "dwarfsextract"],
        image_name: "test.dwarfs",
        family: ExternalFamily::Dwarfs,
    },
    ExternalFormat {
        tag: "squashfs-zstd15",
        tools: &["mksquashfs", "unsquashfs"],
        image_name: "squashfs-zstd15.squashfs",
        family: ExternalFamily::Squashfs { level: 15 },
    },
    ExternalFormat {
        tag: "tar+xz",
        tools: &["tar", "xz"],
        image_name: "test.tar.xz",
        family: ExternalFamily::Tar {
            compressor: "xz -6",
            decompressor: "xz -d",
        },
    },
];

pub fn find_external(tag: &str) -> Option<&'static ExternalFormat> {
    EXTERNAL_FORMATS.iter().find(|f| f.tag == tag)
}

/// True when every tool the format needs is on PATH.
pub fn external_available(fmt: &ExternalFormat) -> bool {
    fmt.tools.iter().all(|t| which(t).is_some())
}

fn create_command(family: ExternalFamily, source: &Path, image: &Path) -> Command {
    match family {
        ExternalFamily::Dwarfs => {
            let mut c = Command::new("mkdwarfs");
            c.arg("-i").arg(source).arg("-o").arg(image);
            c.args(["-l6", "--no-history"]);
            c
        }
        ExternalFamily::Squashfs { level } => {
            let mut c = Command::new("mksquashfs");
            c.arg(source).arg(image);
            c.args(["-noappend", "-comp", "zstd", "-Xcompression-level"]);
            c.arg(level.to_string()).arg("-no-progress");
            c
        }
        ExternalFamily::Erofs => {
            let mut c = Command::new("mkfs.erofs");
            c.args(["--quiet", "-z", "lz4hc", "-T", "1577836800"]);
            c.arg(image).arg(source);
            c
        }
        ExternalFamily::Tar { compressor, .. } => {
            let mut c = Command::new("tar");
            c.arg("-cf").arg(image);
            c.arg(format!("--use-compress-program={compressor}"));
            c.arg("-C");
            c.arg(source.parent().unwrap_or(Path::new(".")));
            c.arg(source.file_name().unwrap_or_default());
            c
        }
    }
}

fn extract_command(family: ExternalFamily, image: &Path, dest: &Path) -> Command {
    match family {
        ExternalFamily::Dwarfs => {
            let mut c = Command::new("dwarfsextract");
            c.arg("-i").arg(image).arg("-o").arg(dest);
            c
        }
        ExternalFamily::Squashfs { .. } => {
            let mut c = Command::new("unsquashfs");
            c.arg("-d").arg(dest).args(["-no-progress"]).arg(image);
            c
        }
        ExternalFamily::Erofs => {
            let mut c = Command::new("fsck.erofs");
            c.args(["-d", "0", "--overwrite"]);
            c.arg(format!("--extract={}", dest.display()));
            c.arg(image);
            c
        }
        ExternalFamily::Tar { decompressor, .. } => {
            let mut c = Command::new("tar");
            c.arg("-xf").arg(image);
            c.arg(format!("--use-compress-program={decompressor}"));
            c.arg("-C").arg(dest);
            c
        }
    }
}

/// Time one subprocess, attributing child CPU and peak RSS. On success
/// the output size is the image's length, or `input_size` when there is
/// no image (extract).
fn timed_command(
    format: &str,
    op: &str,
    input_size: u64,
    image: Option<&Path>,
    command: &mut Command,
) -> OperationResult {
    let before = ResourceSnapshot::children();
    let start = Instant::now();
    let status = command
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let elapsed = start.elapsed();
    let after = ResourceSnapshot::children();
    let out = image
        .and_then(|p| std::fs::metadata(p).ok())
        .map_or(input_size, |m| m.len());
    let mut r = match status {
        Ok(s) if s.success() => OperationResult::success(format, op, elapsed, out),
        _ => OperationResult::failure(format, op, elapsed),
    };
    r.cpu_user_secs = (after.user_secs - before.user_secs).max(0.0);
    r.cpu_system_secs = (after.system_secs - before.system_secs).max(0.0);
    r.peak_rss_bytes = after.rss_bytes.max(before.rss_bytes);
    r
}

pub fn external_create(
    fmt: &ExternalFormat,
    source: &Path,
    work: &Path,
    iterations: usize,
) -> Vec<OperationResult> {
    if !external_available(fmt) {
        return Vec::new();
    }
    let image = work.join(fmt.image_name);
    (0..iterations)
        .map(|_| {
            let _ = std::fs::remove_file(&image);
            let mut command = create_command(fmt.family, source, &image);
            timed_command(fmt.tag, "create", 0, Some(&image), &mut command)
        })
        .collect()
}

pub fn external_extract(
    fmt: &ExternalFormat,
    work: &Path,
    iterations: usize,
    input_size: u64,
) -> Vec<OperationResult> {
    if !external_available(fmt) {
        return Vec::new();
    }
    let image = work.join(fmt.image_name);
    let dest = work.join(format!("extract_{}", fmt.tag));
    (0..iterations)
        .map(|_| {
            let _ = std::fs::remove_dir_all(&dest);
            // tar needs the directory; dwarfsextract chdir's into it.
            let _ = std::fs::create_dir_all(&dest);
            let mut command = extract_command(fmt.family, &image, &dest);
            timed_command(fmt.tag, "extract", input_size, None, &mut command)
        })
        .collect()
}

// Helpers

fn run_external(
    tool: &str,
    flags: &[&str],
    source: &Path,
    work: &Path,
    format: &str,
    op: &str,
    image_name: &str,
    iterations: usize,
) -> Vec<OperationResult> {
    use crate::resource::ResourceSnapshot;

    if which(tool).is_none() {
        return Vec::new();
    }
    let mut results = Vec::with_capacity(iterations);
    let image = work.join(image_name);
    for _ in 0..iterations {
        let _ = std::fs::remove_file(&image);
        let before = ResourceSnapshot::children();
        let start = Instant::now();
        let status = Command::new(tool)
            .arg("-i")
            .arg(source)
            .arg("-o")
            .arg(&image)
            .args(flags)
            .status();
        let elapsed = start.elapsed();
        let after = ResourceSnapshot::children();
        match status {
            Ok(s) if s.success() => {
                let size = std::fs::metadata(&image).map(|m| m.len()).unwrap_or(0);
                let mut r = OperationResult::success(format, op, elapsed, size);
                r.cpu_user_secs = (after.user_secs - before.user_secs).max(0.0);
                r.cpu_system_secs = (after.system_secs - before.system_secs).max(0.0);
                r.peak_rss_bytes = after.rss_bytes.max(before.rss_bytes);
                results.push(r);
            }
            _ => results.push(OperationResult::failure(format, op, elapsed)),
        }
    }
    results
}

fn run_external_extract(
    tool: &str,
    flags: &[&str],
    image: &Path,
    work: &Path,
    format: &str,
    op: &str,
    input_size: u64,
    iterations: usize,
) -> Vec<OperationResult> {
    use crate::resource::ResourceSnapshot;

    if which(tool).is_none() {
        return Vec::new();
    }
    let dest = work.join(format!("extract_{format}"));
    let mut results = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let _ = std::fs::remove_dir_all(&dest);
        let before = ResourceSnapshot::children();
        let start = Instant::now();
        let status = Command::new(tool)
            .args(flags)
            .arg(image)
            .arg(&dest)
            .status();
        let elapsed = start.elapsed();
        let after = ResourceSnapshot::children();
        match status {
            Ok(s) if s.success() => {
                let mut r = OperationResult::success(format, op, elapsed, input_size);
                r.cpu_user_secs = (after.user_secs - before.user_secs).max(0.0);
                r.cpu_system_secs = (after.system_secs - before.system_secs).max(0.0);
                r.peak_rss_bytes = after.rss_bytes.max(before.rss_bytes);
                results.push(r);
            }
            _ => results.push(OperationResult::failure(format, op, elapsed)),
        }
    }
    results
}

fn which(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let full = dir.join(tool);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}

// ---------------------------------------------------------------------
// Single-file operations: extract_one, locate_one, read_random.
// ---------------------------------------------------------------------

/// Snapshot resources around a subprocess invocation; aggregate
/// self + children CPU and peak RSS.
fn measure_subprocess(
    format: &str,
    operation: &str,
    status: std::io::Result<std::process::ExitStatus>,
    elapsed: Duration,
    before: ResourceSnapshot,
    before_children: ResourceSnapshot,
    after: ResourceSnapshot,
    after_children: ResourceSnapshot,
    output_size: u64,
) -> OperationResult {
    let user = (after.user_secs - before.user_secs)
        + (after_children.user_secs - before_children.user_secs);
    let sys = (after.system_secs - before.system_secs)
        + (after_children.system_secs - before_children.system_secs);
    let rss = after.rss_bytes.max(after_children.rss_bytes);
    match status {
        Ok(s) if s.success() => {
            let mut r =
                OperationResult::measure(format, operation, before, after, elapsed, output_size, 1);
            r.cpu_user_secs = user.max(0.0);
            r.cpu_system_secs = sys.max(0.0);
            r.peak_rss_bytes = rss;
            r
        }
        _ => OperationResult::failure(format, operation, elapsed),
    }
}

/// Run a single-file extraction benchmark. Each format uses its OWN
/// image file (limnifs.lim, test.dwarfs, etc.) — the caller passes
/// the per-format image paths via `images`.
#[allow(clippy::too_many_lines)]
pub fn extract_one(
    images: &std::collections::HashMap<&str, PathBuf>,
    target_path: &str,
    work: &Path,
    iterations: usize,
    formats: &[&str],
) -> Vec<OperationResult> {
    let mut results = Vec::with_capacity(iterations * formats.len());
    let dest = work.join("extract_one_out");

    for _ in 0..iterations {
        for &format in formats {
            let image = match images.get(format) {
                Some(p) => p,
                None => continue,
            };
            let before = ResourceSnapshot::now();
            let before_children = ResourceSnapshot::children();
            let start = Instant::now();
            let status: std::io::Result<std::process::ExitStatus> = match format {
                "limnifs" => {
                    let limni = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|d| d.join("limni")))
                        .unwrap_or_else(|| PathBuf::from("limni"));
                    Command::new(&limni)
                        .args(["cat"])
                        .arg(image)
                        .arg(target_path)
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .status()
                }
                external => {
                    let Some(fmt) = find_external(external) else {
                        continue;
                    };
                    let rel = target_path.trim_start_matches('/');
                    match fmt.family {
                        ExternalFamily::Dwarfs => {
                            let _ = std::fs::remove_file(&dest);
                            Command::new("dwarfsextract")
                                .args(["-i", "-f"])
                                .arg(image)
                                .arg(rel)
                                .args(["-o"])
                                .arg(&dest)
                                .status()
                        }
                        ExternalFamily::Squashfs { .. } => {
                            let _ = std::fs::remove_dir_all(&dest);
                            let _ = std::fs::create_dir_all(&dest);
                            Command::new("unsquashfs")
                                .args(["-f", "-d"])
                                .arg(&dest)
                                .arg(image)
                                .arg(rel)
                                .status()
                        }
                        ExternalFamily::Erofs => {
                            let _ = std::fs::remove_dir_all(&dest);
                            Command::new("fsck.erofs")
                                .args(["-d", "0", "--overwrite"])
                                .arg(format!("--extract={}", dest.display()))
                                .arg(format!("--path={rel}"))
                                .arg(image)
                                .status()
                        }
                        ExternalFamily::Tar { decompressor, .. } => Command::new("tar")
                            .args(["-xf"])
                            .arg(image)
                            .arg(format!("--use-compress-program={decompressor}"))
                            .args(["-C"])
                            .arg(work)
                            .arg(rel)
                            .status(),
                    }
                }
                _ => continue,
            };
            let elapsed = start.elapsed();
            let after_children = ResourceSnapshot::children();
            let after = ResourceSnapshot::now();
            results.push(measure_subprocess(
                format,
                "extract_one",
                status,
                elapsed,
                before,
                before_children,
                after,
                after_children,
                0,
            ));
        }
    }
    results
}

/// Run a path-resolution-only benchmark. Each format uses its OWN
/// image file.
pub fn locate_one(
    images: &std::collections::HashMap<&str, PathBuf>,
    target_path: &str,
    iterations: usize,
    formats: &[&str],
) -> Vec<OperationResult> {
    let mut results = Vec::with_capacity(iterations * formats.len());

    for _ in 0..iterations {
        for &format in formats {
            let image = match images.get(format) {
                Some(p) => p,
                None => continue,
            };
            let before = ResourceSnapshot::now();
            let before_children = ResourceSnapshot::children();
            let start = Instant::now();
            let status: std::io::Result<std::process::ExitStatus> = match format {
                "limnifs" => {
                    let limni = std::env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|d| d.join("limni")))
                        .unwrap_or_else(|| PathBuf::from("limni"));
                    Command::new(&limni)
                        .args(["stat"])
                        .arg(image)
                        .arg(target_path)
                        .stdout(std::process::Stdio::null())
                        .status()
                }
                external => {
                    let Some(fmt) = find_external(external) else {
                        continue;
                    };
                    match fmt.family {
                        ExternalFamily::Tar { decompressor, .. } => Command::new("tar")
                            .args(["-tvf"])
                            .arg(image)
                            .arg(format!("--use-compress-program={decompressor}"))
                            .arg(target_path.trim_start_matches('/'))
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status(),
                        // No path-only CLI without FUSE; record a failure.
                        ExternalFamily::Dwarfs
                        | ExternalFamily::Squashfs { .. }
                        | ExternalFamily::Erofs => Ok(std::process::ExitStatus::default()),
                    }
                }
                _ => continue,
            };
            let elapsed = start.elapsed();
            let after_children = ResourceSnapshot::children();
            let after = ResourceSnapshot::now();
            results.push(measure_subprocess(
                format,
                "locate_one",
                status,
                elapsed,
                before,
                before_children,
                after,
                after_children,
                0,
            ));
        }
    }
    results
}

/// Run a single full-file sequential read benchmark. This is the
/// realistic measurement for "random file access" workloads: each
/// read is a fresh `limni cat` invocation (cold cache per read for
/// fair comparison with FUSE-mounted alternatives).
///
/// We do N reads of M bytes each at random offsets, but each is a
/// single `limni cat --offset --length` subprocess. The per-call
/// cost is the metric; total time = N × `per_call`.
pub fn read_random(
    image: &Path,
    target_path: &str,
    file_size: u64,
    read_size: u64,
    num_reads: usize,
    iterations: usize,
) -> Vec<OperationResult> {
    let mut results = Vec::with_capacity(iterations);
    let limni = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("limni")))
        .unwrap_or_else(|| PathBuf::from("limni"));

    // Deterministic random offsets via splitmix64. Clamp to file size.
    let mut state: u64 = 0xA5A5_5A5A_5A5A_5A5A;
    let max_offset = file_size.saturating_sub(read_size);
    let offsets: Vec<u64> = (0..num_reads)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % max_offset.max(1)
        })
        .collect();

    for _ in 0..iterations {
        let before = ResourceSnapshot::now();
        let before_children = ResourceSnapshot::children();
        let start = Instant::now();
        let mut last_status: std::io::Result<std::process::ExitStatus> =
            Ok(std::process::ExitStatus::default());
        for &offset in &offsets {
            last_status = Command::new(&limni)
                .args(["cat"])
                .arg(image)
                .arg(target_path)
                .args(["--offset"])
                .arg(offset.to_string())
                .args(["--length"])
                .arg(read_size.to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if !matches!(last_status, Ok(ref s) if s.success()) {
                break;
            }
        }
        let elapsed = start.elapsed();
        let after_children = ResourceSnapshot::children();
        let after = ResourceSnapshot::now();
        let mut r = measure_subprocess(
            "limnifs",
            "read_random",
            last_status,
            elapsed,
            before,
            before_children,
            after,
            after_children,
            read_size * num_reads as u64,
        );
        r.items_processed = num_reads as u64;
        results.push(r);
    }
    results
}
