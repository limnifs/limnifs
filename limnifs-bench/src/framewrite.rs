//! Write an image under a profile with the seekable knobs (#477).
//!
//! `framewrite` reports image bytes; `readbench` on the output reports
//! the random-read cost — together they measure the frame-size trade:
//! a larger frame keeps more cross-frame context (ratio) and makes a
//! cold random read decode one whole frame.

use std::path::{Path, PathBuf};

pub struct Options {
    /// Source tree to pack.
    pub source: PathBuf,
    /// Output image path; sidecars land next to it.
    pub out: PathBuf,
    /// Built-in profile name (`limnifs_write::profile::select`).
    pub profile: String,
    /// `defaults.seekable_frame_bytes` (None = the 256 KiB default).
    pub frame_bytes: Option<u32>,
    /// `defaults.seekable_solid_groups`.
    pub solid_groups: bool,
    /// Override `solid_group_bytes` (None = the profile's value).
    pub solid_group_bytes: Option<u32>,
    /// Override the xz dictionary size in MiB (None = the profile's value).
    pub xz_dict_mb: Option<u32>,
    /// Override `defaults.solid_group_ordering` (#565): `traversal` or
    /// `similarity`.
    pub solid_ordering: Option<String>,
}

/// Write the image and return its total bytes (manifest + slab
/// sidecars + metadata sidecar).
///
/// # Errors
///
/// Unknown profile, unknown ordering, I/O failure, or a writer error.
pub fn run(opts: &Options) -> Result<u64, String> {
    let mut cfg = limnifs_write::profile::select(&opts.profile)
        .ok_or_else(|| format!("unknown profile {}", opts.profile))?;
    // Flags override the profile; unset flags keep the profile's own
    // knobs (e.g. max-ratio-seekable sets both).
    if let Some(frame_bytes) = opts.frame_bytes {
        cfg.defaults.seekable_frame_bytes = Some(frame_bytes);
    }
    if opts.solid_groups {
        cfg.defaults.seekable_solid_groups = true;
    }
    if let Some(solid_group_bytes) = opts.solid_group_bytes {
        cfg.solid_group_bytes = solid_group_bytes;
    }
    if let Some(xz_dict_mb) = opts.xz_dict_mb {
        cfg.codec_tunables.xz.dict_size_mb = xz_dict_mb;
    }
    if let Some(ordering) = &opts.solid_ordering {
        cfg.defaults.solid_group_ordering = match ordering.as_str() {
            "traversal" => limnifs_write::config::SolidGroupOrdering::Traversal,
            "similarity" => limnifs_write::config::SolidGroupOrdering::Similarity,
            other => return Err(format!("unknown solid ordering {other}")),
        };
    }

    let started = std::time::Instant::now();
    let before = crate::resource::ResourceSnapshot::now();
    let artifact = limnifs_write::write_directory_with_config(&opts.source, &cfg)
        .map_err(|e| format!("{e:?}"))?;
    let after = crate::resource::ResourceSnapshot::now();

    if let Some(parent) = opts.out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&opts.out, &artifact.bytes).map_err(|e| e.to_string())?;
    let mut total = artifact.bytes.len() as u64;
    for slab in &artifact.slabs {
        write_sidecar(&opts.out, &slab.locator, &slab.bytes)?;
        total += slab.bytes.len() as u64;
    }
    if let Some(side) = &artifact.metadata_sidecar {
        write_sidecar(&opts.out, &side.locator, &side.bytes)?;
        total += side.bytes.len() as u64;
    }

    let policy = cfg.defaults.seekable_policy();
    println!(
        "framewrite: {} profile={} frame_bytes={} solid_groups={} seekable_drops={} v2={} ordering={:?} -> image {total} B, {} drops, wall {:.1}s cpu {:.2}s -> {}",
        opts.source.display(),
        opts.profile,
        policy.frame_bytes,
        policy.solid_groups,
        policy.drops,
        policy.v2,
        cfg.defaults.solid_group_ordering,
        artifact.drop_count,
        started.elapsed().as_secs_f64(),
        (after.user_secs + after.system_secs) - (before.user_secs + before.system_secs),
        opts.out.display()
    );
    Ok(total)
}

fn write_sidecar(image: &Path, locator: &str, bytes: &[u8]) -> Result<(), String> {
    let name = limnifs_core::locator::local_sidecar_name(locator)
        .map_err(|e| format!("sidecar for locator {locator}: {e}"))?;
    let path = image.parent().unwrap_or(Path::new(".")).join(name);
    std::fs::write(&path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}
