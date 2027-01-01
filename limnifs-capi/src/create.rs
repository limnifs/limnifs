//! Directory-to-image creation behind `limnifs_create_from_directory`.
//!
//! Uses the same writer pipeline and artifact layout as `limni limn`:
//! the manifest is written to the caller's path and every slab (plus an
//! external metadata sidecar or EC parity sidecar when the configuration
//! produced one) is written next to it under the flat file name its
//! `file:` locator names.

use std::path::Path;

use limnifs_write::{WriteArtifact, WriteConfig};

use crate::error::FfiError;

/// Pack `src_dir` into an image at `out_manifest_path` using `profile`
/// (or the default v0.1 configuration for NULL/empty). Returns the
/// image's `ManifestRoot` text.
pub fn create_from_directory(
    src_dir: &str,
    out_manifest_path: &str,
    profile: Option<&str>,
) -> Result<String, FfiError> {
    let config = match profile {
        None | Some("") => WriteConfig::default_v0_1(),
        Some(name) => WriteConfig::from_profile(name).ok_or_else(|| {
            FfiError::config(format!(
                "unknown profile {name:?}: pass a built-in profile name such as \"balanced\" or \"max-speed\", or NULL for the default configuration"
            ))
        })?,
    };
    let artifact = limnifs_write::write_directory_with_config(Path::new(src_dir), &config)
        .map_err(FfiError::from)?;
    write_artifact(&artifact, Path::new(out_manifest_path))?;
    Ok(artifact.merkle_root.to_string())
}

fn write_artifact(artifact: &WriteArtifact, output: &Path) -> Result<(), FfiError> {
    std::fs::write(output, &artifact.bytes)
        .map_err(|e| FfiError::io(format!("write {}: {e}", output.display())))?;
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    for slab in &artifact.slabs {
        let name = sidecar_name(&slab.locator)?;
        write_sidecar(parent, name, &slab.bytes)?;
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        write_sidecar(parent, name, &sidecar.bytes)?;
    }
    for parity in &artifact.ec_parity {
        let name = sidecar_name(&parity.locator)?;
        write_sidecar(parent, name, &parity.bytes)?;
    }
    Ok(())
}

fn sidecar_name(locator: &str) -> Result<&str, FfiError> {
    limnifs_core::locator::local_sidecar_name(locator).map_err(FfiError::from)
}

fn write_sidecar(parent: &Path, name: &str, bytes: &[u8]) -> Result<(), FfiError> {
    let path = parent.join(name);
    std::fs::write(&path, bytes).map_err(|e| FfiError::io(format!("write {}: {e}", path.display())))
}
