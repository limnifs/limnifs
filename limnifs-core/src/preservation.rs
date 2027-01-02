//! Digital-preservation package interop: OCFL 1.1 and BagIt 1.0 (#693).
//!
//! Pure-std filesystem helpers that wrap an already-extracted image tree
//! into an OCFL 1.1 object or a BagIt 1.0 bag and validate/verify either
//! format on import. No new dependencies, no network, no clock.
//!
//! ## OCFL 1.1
//!
//! The exported object follows the OCFL 1.1 object layout:
//!
//! ```text
//! <object_root>/
//!   0=ocfl_object_1.1            (text: "ocfl_object_1.1\n")
//!   inventory.json               (SHA-256 content addressing, head v1)
//!   inventory.json.sha256        ("<hex>  inventory.json\n")
//!   v1/inventory.json            (identical to the root inventory)
//!   v1/inventory.json.sha256
//!   v1/content/<logical paths>   (the image tree)
//!   logs/limnifs-blake3.txt      (LimniFS extension: BLAKE3 per logical path)
//! ```
//!
//! `inventory.json` uses the OCFL-mandated `sha256` digest algorithm
//! (OCFL 1.1 permits only `sha256`/`sha512` for content addressing) and
//! the exact required keys `id`, `type`, `digestAlgorithm`, `head`,
//! `manifest`, and `versions`. BLAKE3 digests are kept in the optional
//! OCFL `logs` directory (`logs/limnifs-blake3.txt`, validated on
//! import when present) because OCFL 1.1's fixity vocabulary does not
//! include BLAKE3.
//!
//! ## BagIt 1.0
//!
//! ```text
//! <bag_root>/
//!   bagit.txt
//!   bag-info.txt                 (Bagging-Date, Payload-Oxum, ...)
//!   manifest-sha256.txt          ("<sha256>  data/<path>")
//!   tagmanifest-sha256.txt       (sha256 of the three tag files above)
//!   data/<logical paths>
//! ```
//!
//! Paths in manifests are relative, `/`-separated; `%`, CR, and LF are
//! percent-encoded in manifest file names and decoded/validated on
//! import. Verification rejects missing/extra payload files, digest
//! mismatches, malformed tag files, path traversal, duplicate manifest
//! entries, and (when present) a bad `Payload-Oxum`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use blake3::Hasher as Blake3Hasher;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

use crate::error::CoreError;

/// OCFL object conformance declaration file name.
pub const OCFL_DECLARATION_FILE: &str = "0=ocfl_object_1.1";
/// OCFL object conformance declaration text (without newline).
pub const OCFL_DECLARATION: &str = "ocfl_object_1.1";
/// OCFL 1.1 inventory `type` URI.
pub const OCFL_INVENTORY_TYPE: &str = "https://ocfl.io/1.1/spec/#inventory";
/// LimniFS BLAKE3 fixity log inside the optional OCFL `logs` directory.
pub const OCFL_BLAKE3_LOG: &str = "logs/limnifs-blake3.txt";

/// Summary returned by [`write_ocfl_metadata`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OcflSummary {
    pub id: String,
    pub created: String,
    pub file_count: u64,
    pub byte_count: u64,
    pub inventory_sha256: String,
}

/// Validated OCFL object head state, returned by [`read_ocfl_object`].
#[derive(Clone, Debug)]
pub struct OcflHead {
    pub id: String,
    pub digest_algorithm: String,
    pub head: String,
    /// Logical path -> content file on disk.
    pub state: BTreeMap<String, PathBuf>,
    pub content_root: PathBuf,
    /// True when every logical path maps to `<content_root>/<logical>`.
    pub identity_mapped: bool,
    pub file_count: u64,
    pub byte_count: u64,
}

/// Summary returned by [`write_bagit_metadata`] and [`read_bagit`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BagitSummary {
    pub file_count: u64,
    pub byte_count: u64,
    pub payload_oxum: String,
    pub bagging_date: String,
}

fn corrupt(reason: impl Into<String>) -> CoreError {
    CoreError::Corrupt {
        reason: reason.into(),
    }
}

fn io_err(path: &Path, source: std::io::Error) -> CoreError {
    CoreError::Corrupt {
        reason: format!("{}: {source}", path.display()),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX[(byte >> 4) as usize]));
        out.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    out
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn read_file(path: &Path) -> Result<Vec<u8>, CoreError> {
    std::fs::read(path).map_err(|e| io_err(path, e))
}

fn hash_stream<D: Digest>(path: &Path) -> Result<String, CoreError> {
    let mut file = File::open(path).map_err(|e| io_err(path, e))?;
    let mut hasher = D::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| io_err(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn blake3_file_bytes(path: &Path) -> Result<String, CoreError> {
    let mut file = File::open(path).map_err(|e| io_err(path, e))?;
    let mut hasher = Blake3Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| io_err(path, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(hasher.finalize().as_bytes()))
}

/// Lowercase hex SHA-256 of a file, streamed.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on I/O failure.
pub fn sha256_file(path: &Path) -> Result<String, CoreError> {
    hash_stream::<Sha256>(path)
}

/// Lowercase hex SHA-512 of a file, streamed.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on I/O failure.
pub fn sha512_file(path: &Path) -> Result<String, CoreError> {
    hash_stream::<Sha512>(path)
}

/// Lowercase hex BLAKE3 of a file, streamed.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on I/O failure.
pub fn blake3_file(path: &Path) -> Result<String, CoreError> {
    blake3_file_bytes(path)
}

fn hash_for_algorithm(path: &Path, algorithm: &str) -> Result<String, CoreError> {
    match algorithm {
        "sha256" => sha256_file(path),
        "sha512" => sha512_file(path),
        other => Err(CoreError::UnsupportedFeature {
            feature: format!("OCFL digestAlgorithm {other:?}"),
        }),
    }
}

/// Validate a relative `/`-separated path from a manifest/state: no
/// absolute prefix, no `.`/`..`/empty components, no backslash, no
/// control characters.
fn validate_manifest_path(path: &str, what: &str) -> Result<(), CoreError> {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') || path.contains('\\') {
        return Err(corrupt(format!("{what}: invalid path {path:?}")));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(corrupt(format!(
            "{what}: control character in path {path:?}"
        )));
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(corrupt(format!("{what}: unsafe path {path:?}")));
        }
    }
    Ok(())
}

/// Collect regular files under `root` as `(slash-relative path, disk
/// path)`, sorted by relative path. Directories are recursed;
/// symlinks/special files are skipped (documented limit).
fn collect_files(root: &Path) -> Result<Vec<(String, PathBuf)>, CoreError> {
    let mut out = Vec::new();
    collect_files_inner(root, "", &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_files_inner(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), CoreError> {
    let entries = std::fs::read_dir(dir).map_err(|e| io_err(dir, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| corrupt(format!("non-UTF-8 file name under {}", dir.display())))?;
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let file_type = entry.file_type().map_err(|e| io_err(&entry.path(), e))?;
        if file_type.is_dir() {
            collect_files_inner(&entry.path(), &rel, out)?;
        } else if file_type.is_file() {
            validate_manifest_path(&rel, "payload")?;
            out.push((rel, entry.path()));
        }
    }
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    }
    std::fs::write(path, bytes).map_err(|e| io_err(path, e))
}

// ---------------------------------------------------------------------------
// OCFL 1.1
// ---------------------------------------------------------------------------

/// Write OCFL 1.1 metadata for an already-populated `<object_root>/v1/content`
/// tree.
///
/// Writes `0=ocfl_object_1.1`, the root and `v1/` `inventory.json` +
/// `inventory.json.sha256` sidecars, and `logs/limnifs-blake3.txt`.
///
/// # Errors
///
/// [`CoreError::Corrupt`] if the content tree cannot be read or
/// written, or contains non-UTF-8 / unsafe relative paths.
pub fn write_ocfl_metadata(
    object_root: &Path,
    id: &str,
    created: &str,
    message: Option<&str>,
) -> Result<OcflSummary, CoreError> {
    if id.trim().is_empty() {
        return Err(corrupt("OCFL object id must not be empty"));
    }
    let content_root = object_root.join("v1").join("content");
    if !content_root.is_dir() {
        return Err(corrupt(format!(
            "OCFL content directory missing: {}",
            content_root.display()
        )));
    }
    let files = collect_files(&content_root)?;
    let mut manifest: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut state: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut blake3_log = String::new();
    let mut byte_count = 0u64;
    for (rel, disk_path) in &files {
        let meta = std::fs::metadata(disk_path).map_err(|e| io_err(disk_path, e))?;
        byte_count = byte_count.saturating_add(meta.len());
        let sha256 = sha256_file(disk_path)?;
        let b3 = blake3_file(disk_path)?;
        let content_path = format!("v1/content/{rel}");
        manifest
            .entry(sha256.clone())
            .or_default()
            .push(content_path);
        state.entry(sha256).or_default().push(rel.clone());
        blake3_log.push_str(&format!("{b3}  {rel}\n"));
    }
    for paths in manifest.values_mut() {
        paths.sort();
        paths.dedup();
    }
    for paths in state.values_mut() {
        paths.sort();
        paths.dedup();
    }
    let mut version = serde_json::Map::new();
    version.insert("created".to_owned(), Value::String(created.to_owned()));
    if let Some(message) = message.filter(|m| !m.is_empty()) {
        version.insert("message".to_owned(), Value::String(message.to_owned()));
    }
    version.insert("state".to_owned(), json!(state));
    let inventory = json!({
        "id": id,
        "type": OCFL_INVENTORY_TYPE,
        "digestAlgorithm": "sha256",
        "head": "v1",
        "manifest": manifest,
        "versions": { "v1": Value::Object(version) }
    });
    let mut inventory_bytes = serde_json::to_vec_pretty(&inventory)
        .map_err(|e| corrupt(format!("OCFL inventory: {e}")))?;
    inventory_bytes.push(b'\n');
    let inventory_sha256 = hex_lower(&Sha256::digest(&inventory_bytes));
    let sidecar = format!("{inventory_sha256}  inventory.json\n");

    write_new(
        &object_root.join(OCFL_DECLARATION_FILE),
        format!("{OCFL_DECLARATION}\n").as_bytes(),
    )?;
    write_new(&object_root.join("inventory.json"), &inventory_bytes)?;
    write_new(
        &object_root.join("inventory.json.sha256"),
        sidecar.as_bytes(),
    )?;
    let v1 = object_root.join("v1");
    std::fs::create_dir_all(&v1).map_err(|e| io_err(&v1, e))?;
    write_new(&v1.join("inventory.json"), &inventory_bytes)?;
    write_new(&v1.join("inventory.json.sha256"), sidecar.as_bytes())?;
    write_new(
        &object_root.join("logs").join("limnifs-blake3.txt"),
        blake3_log.as_bytes(),
    )?;
    Ok(OcflSummary {
        id: id.to_owned(),
        created: created.to_owned(),
        file_count: u64::try_from(files.len()).unwrap_or(u64::MAX),
        byte_count,
        inventory_sha256,
    })
}

fn parse_inventory_sidecar(
    root: &Path,
    algorithm: &str,
    inventory_bytes: &[u8],
) -> Result<(), CoreError> {
    let sidecar_path = root.join(format!("inventory.json.{algorithm}"));
    let text = std::fs::read_to_string(&sidecar_path).map_err(|e| io_err(&sidecar_path, e))?;
    let mut parts = text.split_whitespace();
    let recorded = parts.next().ok_or_else(|| {
        corrupt(format!(
            "OCFL inventory sidecar is empty: {}",
            sidecar_path.display()
        ))
    })?;
    let name = parts.next().ok_or_else(|| {
        corrupt(format!(
            "OCFL inventory sidecar lacks file name: {}",
            sidecar_path.display()
        ))
    })?;
    if name != "inventory.json" || parts.next().is_some() {
        return Err(corrupt(format!(
            "OCFL inventory sidecar must be '<digest>  inventory.json': {}",
            sidecar_path.display()
        )));
    }
    let actual = match algorithm {
        "sha256" => hex_lower(&Sha256::digest(inventory_bytes)),
        "sha512" => hex_lower(&Sha512::digest(inventory_bytes)),
        other => {
            return Err(CoreError::UnsupportedFeature {
                feature: format!("OCFL digestAlgorithm {other:?}"),
            })
        }
    };
    if !recorded.eq_ignore_ascii_case(&actual) {
        return Err(corrupt(format!(
            "OCFL inventory digest mismatch: recorded {recorded}, computed {actual}"
        )));
    }
    Ok(())
}

/// Read and validate an OCFL 1.1 object, verifying its declaration,
/// inventory digest sidecars, head version state, manifest content
/// digests, path safety, and optional BLAKE3 fixity log.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on any structural or digest failure;
/// [`CoreError::UnsupportedFeature`] for a non-1.1 declaration or an
/// unsupported digest algorithm.
pub fn read_ocfl_object(object_root: &Path) -> Result<OcflHead, CoreError> {
    let declaration_path = object_root.join(OCFL_DECLARATION_FILE);
    let declaration =
        std::fs::read_to_string(&declaration_path).map_err(|e| io_err(&declaration_path, e))?;
    if declaration.trim_end() != OCFL_DECLARATION {
        return Err(CoreError::UnsupportedFeature {
            feature: format!(
                "OCFL declaration {:?} (expected {OCFL_DECLARATION})",
                declaration.trim()
            ),
        });
    }
    // Root must not contain unknown files/directories: allow only the
    // conformance declaration, inventories/sidecars, version dirs,
    // logs, and extensions.
    for entry in std::fs::read_dir(object_root).map_err(|e| io_err(object_root, e))? {
        let entry = entry.map_err(|e| io_err(object_root, e))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| corrupt("OCFL object root contains a non-UTF-8 entry"))?;
        let allowed = name == OCFL_DECLARATION_FILE
            || matches!(name.as_str(), "inventory.json" | "logs" | "extensions")
            || name.starts_with("inventory.json.")
            || (name.starts_with('v')
                && name[1..].chars().all(|c| c.is_ascii_digit())
                && name.len() > 1);
        if !allowed {
            return Err(corrupt(format!(
                "unexpected entry in OCFL object root: {name:?}"
            )));
        }
    }
    let inventory_path = object_root.join("inventory.json");
    let inventory_bytes = read_file(&inventory_path)?;
    let inventory: Value = serde_json::from_slice(&inventory_bytes)
        .map_err(|e| corrupt(format!("OCFL inventory JSON: {e}")))?;
    let obj = inventory
        .as_object()
        .ok_or_else(|| corrupt("OCFL inventory is not a JSON object"))?;
    const ALLOWED_KEYS: &[&str] = &[
        "id",
        "type",
        "digestAlgorithm",
        "head",
        "manifest",
        "versions",
        "contentDirectory",
        "fixity",
    ];
    for key in obj.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(corrupt(format!("OCFL inventory has unknown key {key:?}")));
        }
    }
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| corrupt("OCFL inventory lacks a non-empty id"))?
        .to_owned();
    let inv_type = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| corrupt("OCFL inventory lacks type"))?;
    if inv_type != OCFL_INVENTORY_TYPE {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("OCFL inventory type {inv_type:?}"),
        });
    }
    let algorithm = obj
        .get("digestAlgorithm")
        .and_then(Value::as_str)
        .ok_or_else(|| corrupt("OCFL inventory lacks digestAlgorithm"))?
        .to_owned();
    if !matches!(algorithm.as_str(), "sha256" | "sha512") {
        return Err(CoreError::UnsupportedFeature {
            feature: format!("OCFL digestAlgorithm {algorithm:?}"),
        });
    }
    let head = obj
        .get("head")
        .and_then(Value::as_str)
        .filter(|s| s.starts_with('v') && s.len() > 1 && s[1..].chars().all(|c| c.is_ascii_digit()))
        .ok_or_else(|| corrupt("OCFL inventory lacks a valid head version"))?
        .to_owned();
    parse_inventory_sidecar(object_root, &algorithm, &inventory_bytes)?;
    let version_dir = object_root.join(&head);
    if !version_dir.is_dir() {
        return Err(corrupt(format!(
            "OCFL head version directory missing: {head}"
        )));
    }
    // Version inventory (when present) must match the root inventory
    // and carry its own valid digest sidecar.
    let version_inventory = version_dir.join("inventory.json");
    if version_inventory.exists() {
        let version_bytes = read_file(&version_inventory)?;
        if version_bytes != inventory_bytes {
            return Err(corrupt(
                "OCFL version inventory.json differs from the root inventory.json",
            ));
        }
        parse_inventory_sidecar(&version_dir, &algorithm, &version_bytes)?;
    }

    let manifest_obj = obj
        .get("manifest")
        .and_then(Value::as_object)
        .ok_or_else(|| corrupt("OCFL inventory lacks manifest"))?;
    let mut manifest_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut content_files: BTreeMap<String, PathBuf> = BTreeMap::new();
    for (digest, paths_value) in manifest_obj {
        if !is_hex(digest) {
            return Err(corrupt(format!(
                "OCFL manifest digest is not hex: {digest:?}"
            )));
        }
        let expected_len = match algorithm.as_str() {
            "sha256" => 64,
            "sha512" => 128,
            _ => 0,
        };
        if digest.len() != expected_len {
            return Err(corrupt(format!(
                "OCFL manifest digest length {} does not match {algorithm}",
                digest.len()
            )));
        }
        let paths = paths_value
            .as_array()
            .ok_or_else(|| corrupt(format!("OCFL manifest entry {digest} is not an array")))?;
        if paths.is_empty() {
            return Err(corrupt(format!("OCFL manifest entry {digest} is empty")));
        }
        let mut resolved = Vec::new();
        for path_value in paths {
            let content_path = path_value.as_str().ok_or_else(|| {
                corrupt(format!(
                    "OCFL manifest entry {digest} has a non-string path"
                ))
            })?;
            validate_manifest_path(content_path, "OCFL manifest")?;
            let disk_path = object_root.join(content_path);
            let meta = std::fs::symlink_metadata(&disk_path).map_err(|e| io_err(&disk_path, e))?;
            if !meta.file_type().is_file() {
                return Err(corrupt(format!(
                    "OCFL content path is not a regular file: {content_path}"
                )));
            }
            let actual = hash_for_algorithm(&disk_path, &algorithm)?;
            if !actual.eq_ignore_ascii_case(digest) {
                return Err(corrupt(format!(
                    "OCFL content digest mismatch for {content_path}: manifest {digest}, computed {actual}"
                )));
            }
            content_files.insert(content_path.to_owned(), disk_path);
            resolved.push(content_path.to_owned());
        }
        resolved.sort();
        manifest_paths.insert(digest.to_ascii_lowercase(), resolved);
    }

    let versions = obj
        .get("versions")
        .and_then(Value::as_object)
        .ok_or_else(|| corrupt("OCFL inventory lacks versions"))?;
    for key in versions.keys() {
        if !(key.starts_with('v') && key.len() > 1 && key[1..].chars().all(|c| c.is_ascii_digit()))
        {
            return Err(corrupt(format!("invalid OCFL version key {key:?}")));
        }
    }
    let head_version = versions
        .get(&head)
        .and_then(Value::as_object)
        .ok_or_else(|| corrupt(format!("OCFL versions lacks head {head}")))?;
    let created = head_version
        .get("created")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| corrupt("OCFL head version lacks created"))?;
    if !created.contains('T')
        || !created.ends_with('Z') && !created.contains('+') && !created.contains('-')
    {
        return Err(corrupt(format!(
            "OCFL created is not RFC 3339: {created:?}"
        )));
    }
    let state_obj = head_version
        .get("state")
        .and_then(Value::as_object)
        .ok_or_else(|| corrupt("OCFL head version lacks state"))?;
    let content_relative = object_root.join(&head).join("content");
    let mut state: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut logical_paths: Vec<String> = Vec::new();
    for (digest, logical_values) in state_obj {
        let key = digest.to_ascii_lowercase();
        let Some(content_paths) = manifest_paths.get(&key) else {
            return Err(corrupt(format!(
                "OCFL state digest {digest} is not present in manifest"
            )));
        };
        let content_path = content_paths
            .first()
            .ok_or_else(|| corrupt(format!("OCFL manifest has no path for {digest}")))?;
        let disk_path = content_files
            .get(content_path)
            .cloned()
            .ok_or_else(|| corrupt(format!("OCFL content path missing: {content_path}")))?;
        let logical_values = logical_values
            .as_array()
            .ok_or_else(|| corrupt(format!("OCFL state entry {digest} is not an array")))?;
        if logical_values.is_empty() {
            return Err(corrupt(format!("OCFL state entry {digest} is empty")));
        }
        for logical in logical_values {
            let logical = logical
                .as_str()
                .ok_or_else(|| corrupt(format!("OCFL state entry {digest} has non-string path")))?;
            validate_manifest_path(logical, "OCFL state")?;
            if state
                .insert(logical.to_owned(), disk_path.clone())
                .is_some()
            {
                return Err(corrupt(format!("duplicate OCFL logical path {logical:?}")));
            }
            logical_paths.push(logical.to_owned());
        }
    }
    // Logical paths must not conflict: no file path is a prefix of another.
    logical_paths.sort();
    for pair in logical_paths.windows(2) {
        if pair[1].starts_with(&format!("{}/", pair[0])) {
            return Err(corrupt(format!(
                "OCFL logical path conflict: {:?} is a prefix of {:?}",
                pair[0], pair[1]
            )));
        }
    }
    let identity_mapped = state
        .iter()
        .all(|(logical, disk)| disk == &content_relative.join(logical));
    let mut byte_count = 0u64;
    for disk in state.values() {
        let meta = std::fs::metadata(disk).map_err(|e| io_err(disk, e))?;
        byte_count = byte_count.saturating_add(meta.len());
    }

    // Optional LimniFS BLAKE3 fixity log.
    let blake3_log = object_root.join("logs").join("limnifs-blake3.txt");
    if blake3_log.exists() {
        let text = std::fs::read_to_string(&blake3_log).map_err(|e| io_err(&blake3_log, e))?;
        let mut logged: BTreeSet<String> = BTreeSet::new();
        for line in text.lines() {
            let mut parts = line.splitn(2, "  ");
            let digest = parts
                .next()
                .ok_or_else(|| corrupt("malformed BLAKE3 fixity log line"))?;
            let logical = parts
                .next()
                .ok_or_else(|| corrupt("malformed BLAKE3 fixity log line"))?;
            if !is_hex(digest) || digest.len() != 64 {
                return Err(corrupt(format!(
                    "invalid BLAKE3 digest in fixity log: {digest:?}"
                )));
            }
            let disk = state.get(logical).ok_or_else(|| {
                corrupt(format!("BLAKE3 log names unknown logical path {logical:?}"))
            })?;
            let actual = blake3_file(disk)?;
            if !actual.eq_ignore_ascii_case(digest) {
                return Err(corrupt(format!(
                    "BLAKE3 fixity mismatch for {logical}: log {digest}, computed {actual}"
                )));
            }
            if !logged.insert(logical.to_owned()) {
                return Err(corrupt(format!(
                    "duplicate BLAKE3 fixity entry for {logical:?}"
                )));
            }
        }
        for logical in state.keys() {
            if !logged.contains(logical) {
                return Err(corrupt(format!(
                    "BLAKE3 fixity log is missing logical path {logical:?}"
                )));
            }
        }
    }
    Ok(OcflHead {
        id,
        digest_algorithm: algorithm,
        head,
        file_count: u64::try_from(state.len()).unwrap_or(u64::MAX),
        state,
        content_root: content_relative,
        identity_mapped,
        byte_count,
    })
}

/// Materialize an OCFL head state into `dest` (creating directories),
/// copying file bytes, permissions, and modification times where the
/// platform supports them.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on filesystem errors.
pub fn materialize_ocfl(head: &OcflHead, dest: &Path) -> Result<(), CoreError> {
    std::fs::create_dir_all(dest).map_err(|e| io_err(dest, e))?;
    for (logical, source) in &head.state {
        let target = dest.join(logical);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
        }
        let source_meta = std::fs::metadata(source).map_err(|e| io_err(source, e))?;
        std::fs::copy(source, &target).map_err(|e| io_err(&target, e))?;
        if let Ok(modified) = source_meta.modified() {
            if let Ok(file) = OpenOptions::new().write(true).open(&target) {
                let times = std::fs::FileTimes::new().set_modified(modified);
                let _ = file.set_times(times);
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// BagIt 1.0
// ---------------------------------------------------------------------------

fn bagit_escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            other => out.push(other),
        }
    }
    out
}

fn bagit_unescape(path: &str) -> Result<String, CoreError> {
    let bytes = path.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = path
                .get(i + 1..i + 3)
                .ok_or_else(|| corrupt(format!("truncated percent escape in {path:?}")))?;
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| corrupt(format!("invalid percent escape in {path:?}")))?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| corrupt(format!("non-UTF-8 percent escape in {path:?}")))
}

fn parse_manifest_lines(text: &str, what: &str) -> Result<Vec<(String, String)>, CoreError> {
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((digest, rest)) = line.split_once(char::is_whitespace) else {
            return Err(corrupt(format!("{what}: malformed manifest line {line:?}")));
        };
        let path = rest.trim_start();
        if !is_hex(digest) || digest.len() != 64 || path.is_empty() {
            return Err(corrupt(format!("{what}: malformed manifest line {line:?}")));
        }
        if !seen.insert(path.to_owned()) {
            return Err(corrupt(format!("{what}: duplicate manifest path {path:?}")));
        }
        entries.push((digest.to_ascii_lowercase(), path.to_owned()));
    }
    Ok(entries)
}

/// Write BagIt 1.0 tag files for an already-populated `<bag_root>/data`
/// tree: `bagit.txt`, `bag-info.txt`, `manifest-sha256.txt`, and
/// `tagmanifest-sha256.txt`.
///
/// # Errors
///
/// [`CoreError::Corrupt`] if the data tree cannot be read or the tag
/// files cannot be written.
pub fn write_bagit_metadata(
    bag_root: &Path,
    bagging_date: &str,
) -> Result<BagitSummary, CoreError> {
    let data_root = bag_root.join("data");
    if !data_root.is_dir() {
        return Err(corrupt(format!(
            "BagIt payload directory missing: {}",
            data_root.display()
        )));
    }
    let files = collect_files(&data_root)?;
    let mut manifest = String::new();
    let mut byte_count = 0u64;
    for (rel, disk_path) in &files {
        let meta = std::fs::metadata(disk_path).map_err(|e| io_err(disk_path, e))?;
        byte_count = byte_count.saturating_add(meta.len());
        let digest = sha256_file(disk_path)?;
        let encoded = bagit_escape(&format!("data/{rel}"));
        manifest.push_str(&format!("{digest}  {encoded}\n"));
    }
    let file_count = u64::try_from(files.len()).unwrap_or(u64::MAX);
    let payload_oxum = format!("{byte_count}.{file_count}");
    let bagit_txt = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n".to_owned();
    let bag_info = format!(
        "Bag-Size: {byte_count} bytes\nBagging-Date: {bagging_date}\nPayload-Oxum: {payload_oxum}\nSource-Organization: LimniFS\n"
    );
    write_new(&bag_root.join("bagit.txt"), bagit_txt.as_bytes())?;
    write_new(&bag_root.join("bag-info.txt"), bag_info.as_bytes())?;
    write_new(&bag_root.join("manifest-sha256.txt"), manifest.as_bytes())?;
    let mut tag_manifest = String::new();
    for tag in ["bag-info.txt", "bagit.txt", "manifest-sha256.txt"] {
        let digest = sha256_file(&bag_root.join(tag))?;
        tag_manifest.push_str(&format!("{digest}  {tag}\n"));
    }
    write_new(
        &bag_root.join("tagmanifest-sha256.txt"),
        tag_manifest.as_bytes(),
    )?;
    Ok(BagitSummary {
        file_count,
        byte_count,
        payload_oxum,
        bagging_date: bagging_date.to_owned(),
    })
}

/// Validate a BagIt 1.0 bag: tag files, `manifest-sha256.txt` digests
/// and complete payload coverage, optional `tagmanifest-sha256.txt`
/// verification, and `Payload-Oxum` consistency.
///
/// # Errors
///
/// [`CoreError::Corrupt`] on any structural or digest failure.
pub fn read_bagit(bag_root: &Path) -> Result<BagitSummary, CoreError> {
    let bagit_path = bag_root.join("bagit.txt");
    let bagit = std::fs::read_to_string(&bagit_path).map_err(|e| io_err(&bagit_path, e))?;
    let mut version = None;
    let mut encoding = None;
    for line in bagit.lines() {
        if let Some((key, value)) = line.split_once(':') {
            match key.trim() {
                "BagIt-Version" => version = Some(value.trim().to_owned()),
                "Tag-File-Character-Encoding" => encoding = Some(value.trim().to_owned()),
                _ => {}
            }
        }
    }
    if version.as_deref() != Some("1.0") {
        return Err(corrupt(format!(
            "BagIt-Version must be 1.0, got {version:?}"
        )));
    }
    if encoding
        .as_deref()
        .is_none_or(|value| !value.eq_ignore_ascii_case("utf-8"))
    {
        return Err(corrupt(format!(
            "Tag-File-Character-Encoding must be UTF-8, got {encoding:?}"
        )));
    }
    let manifest_path = bag_root.join("manifest-sha256.txt");
    let manifest_text =
        std::fs::read_to_string(&manifest_path).map_err(|e| io_err(&manifest_path, e))?;
    let entries = parse_manifest_lines(&manifest_text, "BagIt manifest-sha256.txt")?;
    let data_root = bag_root.join("data");
    if !data_root.is_dir() {
        return Err(corrupt("BagIt payload directory data/ is missing"));
    }
    let mut listed: BTreeSet<String> = BTreeSet::new();
    let mut byte_count = 0u64;
    for (digest, raw_path) in &entries {
        let Some(rest) = raw_path.strip_prefix("data/") else {
            return Err(corrupt(format!(
                "BagIt manifest path must start with data/: {raw_path:?}"
            )));
        };
        let rel = bagit_unescape(rest)?;
        validate_manifest_path(&rel, "BagIt manifest")?;
        if !listed.insert(rel.clone()) {
            return Err(corrupt(format!("duplicate BagIt payload path {rel:?}")));
        }
        let disk_path = data_root.join(&rel);
        let meta = std::fs::symlink_metadata(&disk_path).map_err(|e| io_err(&disk_path, e))?;
        if !meta.file_type().is_file() {
            return Err(corrupt(format!(
                "BagIt payload path is not a regular file: {rel}"
            )));
        }
        byte_count = byte_count.saturating_add(meta.len());
        let actual = sha256_file(&disk_path)?;
        if !actual.eq_ignore_ascii_case(digest) {
            return Err(corrupt(format!(
                "BagIt payload digest mismatch for {rel}: manifest {digest}, computed {actual}"
            )));
        }
    }
    let actual_files = collect_files(&data_root)?;
    for (rel, _) in &actual_files {
        if !listed.contains(rel) {
            return Err(corrupt(format!(
                "BagIt payload file is not listed in manifest-sha256.txt: {rel}"
            )));
        }
    }
    let file_count = u64::try_from(actual_files.len()).unwrap_or(u64::MAX);
    // Optional tag manifest: verify every listed tag file.
    let tag_manifest_path = bag_root.join("tagmanifest-sha256.txt");
    if tag_manifest_path.exists() {
        let text = std::fs::read_to_string(&tag_manifest_path)
            .map_err(|e| io_err(&tag_manifest_path, e))?;
        let tags = parse_manifest_lines(&text, "BagIt tagmanifest-sha256.txt")?;
        for (digest, raw_path) in &tags {
            validate_manifest_path(raw_path, "BagIt tag manifest")?;
            if raw_path.starts_with("data/") {
                return Err(corrupt(format!(
                    "BagIt tag manifest must not list payload path {raw_path:?}"
                )));
            }
            let disk_path = bag_root.join(raw_path);
            let actual = sha256_file(&disk_path)?;
            if !actual.eq_ignore_ascii_case(digest) {
                return Err(corrupt(format!(
                    "BagIt tag digest mismatch for {raw_path}: manifest {digest}, computed {actual}"
                )));
            }
        }
    }
    // Parse bag-info.txt; validate Payload-Oxum when present.
    let mut bagging_date = String::new();
    let mut payload_oxum = format!("{byte_count}.{file_count}");
    let info_path = bag_root.join("bag-info.txt");
    if info_path.exists() {
        let info = std::fs::read_to_string(&info_path).map_err(|e| io_err(&info_path, e))?;
        for line in info.lines() {
            if let Some((key, value)) = line.split_once(':') {
                let value = value.trim();
                match key.trim() {
                    "Bagging-Date" => bagging_date = value.to_owned(),
                    "Payload-Oxum" => {
                        let expected = format!("{byte_count}.{file_count}");
                        if value != expected {
                            return Err(corrupt(format!(
                                "BagIt Payload-Oxum mismatch: declared {value}, computed {expected}"
                            )));
                        }
                        payload_oxum = value.to_owned();
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(BagitSummary {
        file_count,
        byte_count,
        payload_oxum,
        bagging_date,
    })
}

/// Best-effort check that `path` exists and is a directory (helper for
/// CLI callers).
///
/// # Errors
///
/// [`CoreError::Corrupt`] if `path` is not a directory.
pub fn require_directory(path: &Path) -> Result<(), CoreError> {
    if path.is_dir() {
        Ok(())
    } else {
        Err(corrupt(format!("not a directory: {}", path.display())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> tempfile::TempDir {
        tempfile::tempdir().expect("tempdir")
    }

    fn write(root: &Path, rel: &str, bytes: &[u8]) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(path, bytes).expect("write");
    }

    #[test]
    fn ocfl_export_layout_and_validation() {
        let dir = temp();
        let root = dir.path().join("obj");
        let content = root.join("v1").join("content");
        write(&content, "hello.txt", b"hello preservation\n");
        write(&content, "sub/data.bin", b"\x00\x01\x02\x03");
        let summary = write_ocfl_metadata(
            &root,
            "urn:limnifs:test",
            "2027-01-02T00:00:00Z",
            Some("initial"),
        )
        .expect("write ocfl");
        assert_eq!(summary.file_count, 2);
        assert_eq!(summary.byte_count, 19 + 4);
        let declaration = std::fs::read_to_string(root.join(OCFL_DECLARATION_FILE)).unwrap();
        assert_eq!(declaration, "ocfl_object_1.1\n");
        let inventory: Value =
            serde_json::from_slice(&std::fs::read(root.join("inventory.json")).unwrap()).unwrap();
        assert_eq!(inventory["id"], "urn:limnifs:test");
        assert_eq!(inventory["type"], OCFL_INVENTORY_TYPE);
        assert_eq!(inventory["digestAlgorithm"], "sha256");
        assert_eq!(inventory["head"], "v1");
        assert_eq!(
            inventory["versions"]["v1"]["created"],
            "2027-01-02T00:00:00Z"
        );
        assert_eq!(inventory["versions"]["v1"]["message"], "initial");
        let sha = sha256_file(&root.join("inventory.json")).unwrap();
        assert!(std::fs::read_to_string(root.join("inventory.json.sha256"))
            .unwrap()
            .starts_with(&format!("{sha}  inventory.json")));
        assert_eq!(
            std::fs::read(root.join("inventory.json")).unwrap(),
            std::fs::read(root.join("v1/inventory.json")).unwrap()
        );
        let log = std::fs::read_to_string(root.join(OCFL_BLAKE3_LOG)).unwrap();
        assert!(log.contains("  hello.txt\n"));
        assert!(log.contains("  sub/data.bin\n"));

        let head = read_ocfl_object(&root).expect("read ocfl");
        assert_eq!(head.id, "urn:limnifs:test");
        assert_eq!(head.head, "v1");
        assert!(head.identity_mapped);
        assert_eq!(head.file_count, 2);
        assert_eq!(head.byte_count, 23);
        assert_eq!(
            std::fs::read(head.state.get("sub/data.bin").unwrap()).unwrap(),
            b"\x00\x01\x02\x03"
        );

        // Tampered content fails digest verification.
        write(&content, "hello.txt", b"tampered\n");
        assert!(read_ocfl_object(&root).is_err());
    }

    #[test]
    fn ocfl_rejects_bad_declaration_sidecar_and_extra_root_entry() {
        let dir = temp();
        let root = dir.path().join("obj");
        let content = root.join("v1").join("content");
        write(&content, "a.txt", b"a");
        write_ocfl_metadata(&root, "urn:x", "2027-01-02T00:00:00Z", None).unwrap();

        // Wrong declaration version.
        std::fs::write(root.join(OCFL_DECLARATION_FILE), "ocfl_object_9.9\n").unwrap();
        assert!(read_ocfl_object(&root).is_err());
        std::fs::write(root.join(OCFL_DECLARATION_FILE), "ocfl_object_1.1\n").unwrap();

        // Bad inventory sidecar.
        std::fs::write(root.join("inventory.json.sha256"), "00  inventory.json\n").unwrap();
        assert!(read_ocfl_object(&root).is_err());
        // Restore.
        let inv = std::fs::read(root.join("inventory.json")).unwrap();
        let sha = hex_lower(&Sha256::digest(&inv));
        std::fs::write(
            root.join("inventory.json.sha256"),
            format!("{sha}  inventory.json\n"),
        )
        .unwrap();

        // Extra root file violates OCFL 1.1 root layout.
        std::fs::write(root.join("stray.txt"), b"x").unwrap();
        assert!(read_ocfl_object(&root).is_err());
    }

    #[test]
    fn ocfl_rejects_unknown_inventory_key_and_path_traversal() {
        let dir = temp();
        let root = dir.path().join("obj");
        let content = root.join("v1").join("content");
        write(&content, "a.txt", b"a");
        write_ocfl_metadata(&root, "urn:x", "2027-01-02T00:00:00Z", None).unwrap();
        let inv_path = root.join("inventory.json");
        let mut inv: Value = serde_json::from_slice(&std::fs::read(&inv_path).unwrap()).unwrap();
        inv.as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(1));
        let bytes = serde_json::to_vec_pretty(&inv).unwrap();
        std::fs::write(&inv_path, &bytes).unwrap();
        let sha = hex_lower(&Sha256::digest(&bytes));
        std::fs::write(
            root.join("inventory.json.sha256"),
            format!("{sha}  inventory.json\n"),
        )
        .unwrap();
        assert!(read_ocfl_object(&root).is_err());
    }

    #[test]
    fn ocfl_materializes_non_identity_state() {
        let dir = temp();
        let root = dir.path().join("obj");
        let content = root.join("v1").join("content");
        // Content path differs from logical path (dedup-style rename).
        write(&content, "blob-0", b"payload");
        let sha = sha256_file(&content.join("blob-0")).unwrap();
        let inventory = json!({
            "id": "urn:test",
            "type": OCFL_INVENTORY_TYPE,
            "digestAlgorithm": "sha256",
            "head": "v1",
            "manifest": { sha.clone(): ["v1/content/blob-0"] },
            "versions": {"v1": {"created": "2027-01-02T00:00:00Z", "state": {sha: ["dir/file.txt"]}}}
        });
        let mut bytes = serde_json::to_vec_pretty(&inventory).unwrap();
        bytes.push(b'\n');
        std::fs::write(root.join(OCFL_DECLARATION_FILE), "ocfl_object_1.1\n").unwrap();
        std::fs::write(root.join("inventory.json"), &bytes).unwrap();
        let inv_sha = hex_lower(&Sha256::digest(&bytes));
        std::fs::write(
            root.join("inventory.json.sha256"),
            format!("{inv_sha}  inventory.json\n"),
        )
        .unwrap();
        // Version inventory not required when absent.
        let head = read_ocfl_object(&root).expect("read");
        assert!(!head.identity_mapped);
        let dest = dir.path().join("stage");
        materialize_ocfl(&head, &dest).expect("materialize");
        assert_eq!(
            std::fs::read(dest.join("dir/file.txt")).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn bagit_export_layout_and_validation() {
        let dir = temp();
        let root = dir.path().join("bag");
        let data = root.join("data");
        write(&data, "hello.txt", b"hello bagit\n");
        write(&data, "sub dir/data.bin", b"0123456789");
        let summary = write_bagit_metadata(&root, "2027-01-02").expect("write bagit");
        assert_eq!(summary.file_count, 2);
        assert_eq!(summary.byte_count, 12 + 10);
        assert_eq!(summary.payload_oxum, "22.2");
        assert_eq!(
            std::fs::read_to_string(root.join("bagit.txt")).unwrap(),
            "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"
        );
        let manifest = std::fs::read_to_string(root.join("manifest-sha256.txt")).unwrap();
        assert!(manifest.contains(&format!(
            "{}  data/hello.txt",
            sha256_file(&data.join("hello.txt")).unwrap()
        )));
        assert!(manifest.contains("data/sub dir/data.bin"));
        let tagmanifest = std::fs::read_to_string(root.join("tagmanifest-sha256.txt")).unwrap();
        assert!(tagmanifest.contains("  bagit.txt\n"));
        assert!(tagmanifest.contains("  bag-info.txt\n"));
        assert!(tagmanifest.contains("  manifest-sha256.txt\n"));
        let info = std::fs::read_to_string(root.join("bag-info.txt")).unwrap();
        assert!(info.contains("Payload-Oxum: 22.2"));
        assert!(info.contains("Bagging-Date: 2027-01-02"));
        let read = read_bagit(&root).expect("read bagit");
        assert_eq!(read, summary);
    }

    #[test]
    fn bagit_rejects_tamper_extra_missing_and_bad_tag() {
        let dir = temp();
        let root = dir.path().join("bag");
        let data = root.join("data");
        write(&data, "a.txt", b"aaa");
        write_bagit_metadata(&root, "2027-01-02").unwrap();

        // Tampered payload.
        write(&data, "a.txt", b"bbb");
        assert!(read_bagit(&root).is_err());
        write(&data, "a.txt", b"aaa");
        assert!(read_bagit(&root).is_ok());

        // Unlisted payload file.
        write(&data, "b.txt", b"bbb");
        assert!(read_bagit(&root).is_err());
        std::fs::remove_file(data.join("b.txt")).unwrap();

        // Tampered tag file covered by tagmanifest.
        let info_path = root.join("bag-info.txt");
        let original = std::fs::read(&info_path).unwrap();
        std::fs::write(&info_path, b"Bagging-Date: 2027-01-02\n").unwrap();
        assert!(read_bagit(&root).is_err());
        std::fs::write(&info_path, original).unwrap();
        assert!(read_bagit(&root).is_ok());

        // Payload-Oxum mismatch.
        let info = std::fs::read_to_string(&info_path).unwrap();
        let bad = info.replace("Payload-Oxum: 3.1", "Payload-Oxum: 4.1");
        std::fs::write(&info_path, bad).unwrap();
        // Tag manifest now also mismatches; update it to isolate oxum.
        let tags = format!(
            "{}  bag-info.txt\n{}  bagit.txt\n{}  manifest-sha256.txt\n",
            sha256_file(&info_path).unwrap(),
            sha256_file(&root.join("bagit.txt")).unwrap(),
            sha256_file(&root.join("manifest-sha256.txt")).unwrap()
        );
        std::fs::write(root.join("tagmanifest-sha256.txt"), tags).unwrap();
        assert!(read_bagit(&root).is_err());
    }

    #[test]
    fn bagit_escapes_special_names_and_validates_paths() {
        // A file name containing '%' round-trips through the manifest.
        let dir = temp();
        let root = dir.path().join("bag");
        let data = root.join("data");
        write(&data, "100%done.txt", b"x");
        write_bagit_metadata(&root, "2027-01-02").unwrap();
        let manifest = std::fs::read_to_string(root.join("manifest-sha256.txt")).unwrap();
        assert!(manifest.contains("data/100%25done.txt"));
        assert!(read_bagit(&root).is_ok());

        // Traversal in manifest is rejected.
        let bad = manifest.replace("data/100%25done.txt", "data/../escape.txt");
        std::fs::write(root.join("manifest-sha256.txt"), bad).unwrap();
        assert!(read_bagit(&root).is_err());
    }

    #[test]
    fn file_hash_helpers_match_known_vectors() {
        let dir = temp();
        let path = dir.path().join("empty");
        std::fs::write(&path, b"").unwrap();
        assert_eq!(
            sha256_file(&path).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha512_file(&path).unwrap(),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            blake3_file(&path).unwrap(),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }
}
