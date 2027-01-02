//! Software bill of materials (SBOM) generation (#696).
//!
//! Builds deterministic CycloneDX 1.5 and SPDX 2.3 JSON documents for a
//! `.lim` image from its file inventory and recognised package
//! manifests. Pure in-memory over an [`crate::read::ImageReader`]; no
//! network, no clock (the timestamp is supplied by the caller and
//! defaults to the Unix epoch), no new dependencies.
//!
//! ## Inventory
//!
//! [`SbomInventory::from_reader`] walks the live tree in path order,
//! streams every regular file once to compute its SHA-256 and BLAKE3
//! digests, and parses these package manifests when present:
//!
//! | File name | Ecosystem | Parsed entries |
//! |---|---|---|
//! | `package.json` | `npm` | `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies` |
//! | `Cargo.lock` | `cargo` | `[[package]]` `name` + `version` |
//! | `requirements.txt` | `pypi` | `name==version` lines |
//! | `go.mod` | `golang` | `require` directives (single and block form) |
//!
//! Unrecognised trees still produce a valid document: the image root
//! component plus one `file` component per regular file (CycloneDX),
//! or the image package, files, and `DESCRIBES`/`CONTAINS`/`DEPENDS_ON`
//! relationships (SPDX).
//!
//! Symlinks and special files are not listed as files (their targets
//! are not content); directories are implicit in file paths. File
//! contents are streamed in 64 KiB chunks, with package-manifest files
//! captured up to a 2 MiB parse cap (larger manifests still appear in
//! the file inventory, just without parsed packages).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::CoreError;
use crate::inode::{S_IFMT, S_IFREG};
use crate::query;
use crate::read::ImageReader;

/// in-toto `predicateType` for a CycloneDX BOM.
pub const PREDICATE_TYPE_CYCLONEDX_V1_5: &str = "https://cyclonedx.org/bom";

/// in-toto `predicateType` for an SPDX document.
pub const PREDICATE_TYPE_SPDX_2_3: &str = "https://spdx.dev/Document";

/// Largest package-manifest file captured for parsing (bytes).
pub const MAX_PACKAGE_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

/// Stable tool version recorded in SBOM metadata.
const TOOL_NAME: &str = "limni";
const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// One regular file in the SBOM file inventory.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct SbomFile {
    /// Path relative to the image root, `/`-separated, without a
    /// leading slash.
    pub path: String,
    /// Logical file size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 of the plaintext.
    pub sha256: String,
    /// Lowercase hex BLAKE3 of the plaintext.
    pub blake3: String,
}

/// One detected package dependency.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct SbomPackage {
    /// Package name as written in the manifest (normalised for pypi).
    pub name: String,
    /// Version or version constraint from the manifest, when present.
    pub version: Option<String>,
    /// Ecosystem (`npm`, `cargo`, `pypi`, `golang`).
    pub ecosystem: String,
    /// Package URL (`pkg:<ecosystem>/<name>@<version>`).
    pub purl: String,
    /// Path of the manifest file the package was read from.
    pub source: String,
}

/// File inventory plus detected packages for one image.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SbomInventory {
    pub files: Vec<SbomFile>,
    pub packages: Vec<SbomPackage>,
}

impl SbomInventory {
    /// Walk `reader`'s live tree and build the inventory and package
    /// list (`files` and `packages` sorted deterministically).
    ///
    /// # Errors
    ///
    /// Propagates [`CoreError`] from the live-tree walk or file reads.
    pub fn from_reader(reader: &ImageReader) -> Result<Self, CoreError> {
        let map = query::path_map(reader.metadata_blob(), reader.root_inode_number())?;
        let mut files = Vec::new();
        let mut packages: BTreeSet<SbomPackage> = BTreeSet::new();
        for (path, entry) in &map {
            if path.as_os_str().is_empty() || entry.mode & S_IFMT != S_IFREG {
                continue;
            }
            let relative = path_to_slash(path);
            let mut file = reader.file(&relative)?;
            let mut sha = Sha256::new();
            let mut b3 = blake3::Hasher::new();
            let capture = is_package_manifest(&relative).then(Vec::new);
            let mut capture = capture;
            let mut total = 0u64;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = file.read(&mut buf).map_err(|e| CoreError::Corrupt {
                    reason: format!("SBOM inventory: read {relative}: {e}"),
                })?;
                if n == 0 {
                    break;
                }
                sha.update(&buf[..n]);
                b3.update(&buf[..n]);
                total = total.saturating_add(n as u64);
                if let Some(bytes) = capture.as_mut() {
                    let remaining = MAX_PACKAGE_MANIFEST_BYTES.saturating_sub(bytes.len());
                    if n <= remaining {
                        bytes.extend_from_slice(&buf[..n]);
                    } else {
                        // Over the parse cap: keep the file in the
                        // inventory, skip package parsing.
                        capture = None;
                    }
                }
            }
            let file_entry = SbomFile {
                path: relative.clone(),
                size: total,
                sha256: hex_lower(&sha.finalize()),
                blake3: hex_lower(b3.finalize().as_bytes()),
            };
            if let Some(bytes) = capture {
                detect_packages(&relative, &bytes, &mut packages);
            }
            files.push(file_entry);
        }
        files.sort();
        Ok(Self {
            files,
            packages: packages.into_iter().collect(),
        })
    }

    /// Build an SPDX/CycloneDX input from this inventory.
    #[must_use]
    pub fn into_input(
        self,
        image_name: impl Into<String>,
        manifest_root_hex: impl Into<String>,
        manifest_sha256: impl Into<String>,
        created: impl Into<String>,
    ) -> SbomInput {
        SbomInput {
            image_name: image_name.into(),
            manifest_root: manifest_root_hex.into(),
            manifest_sha256: manifest_sha256.into(),
            created: created.into(),
            files: self.files,
            packages: self.packages,
        }
    }
}

/// Inputs for one SBOM document. All fields are deterministic; the
/// caller controls `created`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SbomInput {
    /// Image file name (default document name).
    pub image_name: String,
    /// Image `ManifestRoot` as 64 lowercase hex characters.
    pub manifest_root: String,
    /// Lowercase hex SHA-256 of the `.lim` manifest bytes.
    pub manifest_sha256: String,
    /// RFC 3339 UTC timestamp, e.g. `1970-01-01T00:00:00Z`.
    pub created: String,
    pub files: Vec<SbomFile>,
    pub packages: Vec<SbomPackage>,
}

impl SbomInput {
    /// Build a document with deterministic sorting applied.
    #[must_use]
    pub fn normalized(&self) -> Self {
        let mut files = self.files.clone();
        files.sort();
        let mut packages = self.packages.clone();
        packages.sort();
        packages.dedup();
        Self {
            image_name: self.image_name.clone(),
            manifest_root: self.manifest_root.to_ascii_lowercase(),
            manifest_sha256: self.manifest_sha256.to_ascii_lowercase(),
            created: self.created.clone(),
            files,
            packages,
        }
    }
}

/// Format Unix seconds as an RFC 3339 UTC timestamp
/// (`YYYY-MM-DDTHH:MM:SSZ`), deterministic and without a date library.
#[must_use]
pub fn rfc3339_from_unix(seconds: u64) -> String {
    let days = seconds / 86_400;
    let secs_of_day = seconds % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    // Civil-from-days algorithm (Howard Hinnant), valid for all u64
    // seconds within the proleptic Gregorian calendar.
    let z = i64::try_from(days).unwrap_or(i64::MAX) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Build a deterministic CycloneDX 1.5 JSON document.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] only if JSON serialization fails.
pub fn cyclonedx_json(input: &SbomInput) -> Result<String, CoreError> {
    let input = input.normalized();
    let root_ref = format!("limnifs-image:{}", input.manifest_root);
    let serial = deterministic_uuid(&input);
    let mut components: Vec<Value> = Vec::new();
    for file in &input.files {
        components.push(json!({
            "type": "file",
            "bom-ref": format!("file:{}", file.path),
            "name": file.path,
            "hashes": [
                { "alg": "SHA-256", "content": file.sha256 },
                { "alg": "BLAKE3", "content": file.blake3 }
            ],
            "properties": [
                { "name": "limnifs:size", "value": file.size.to_string() }
            ]
        }));
    }
    for package in &input.packages {
        let mut component = json!({
            "type": "library",
            "bom-ref": package.purl,
            "name": package.name,
            "purl": package.purl,
            "properties": [
                { "name": "limnifs:ecosystem", "value": package.ecosystem },
                { "name": "limnifs:source", "value": package.source }
            ]
        });
        if let Some(version) = &package.version {
            component["version"] = Value::String(version.clone());
        }
        components.push(component);
    }
    let depends_on: Vec<String> = input
        .packages
        .iter()
        .map(|package| package.purl.clone())
        .collect();
    let document = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": input.created,
            "tools": [
                { "vendor": "LimniFS", "name": TOOL_NAME, "version": TOOL_VERSION }
            ],
            "component": {
                "type": "application",
                "bom-ref": root_ref,
                "name": input.image_name,
                "hashes": [
                    { "alg": "SHA-256", "content": input.manifest_sha256 },
                    { "alg": "BLAKE3", "content": input.manifest_root }
                ],
                "properties": [
                    { "name": "limnifs:manifestRoot", "value": input.manifest_root }
                ]
            }
        },
        "components": components,
        "dependencies": [
            { "ref": root_ref, "dependsOn": depends_on }
        ]
    });
    serde_json::to_string_pretty(&document).map_err(|e| CoreError::Corrupt {
        reason: format!("CycloneDX JSON serialization failed: {e}"),
    })
}

/// Build a deterministic SPDX 2.3 JSON document.
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] only if JSON serialization fails.
pub fn spdx_json(input: &SbomInput) -> Result<String, CoreError> {
    let input = input.normalized();
    let image_id = "SPDXRef-Package-Image".to_owned();
    let mut packages: Vec<Value> = Vec::new();
    packages.push(json!({
        "SPDXID": image_id,
        "name": input.image_name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": true,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "checksums": [
            { "algorithm": "SHA256", "checksumValue": input.manifest_sha256 },
            { "algorithm": "BLAKE3", "checksumValue": input.manifest_root }
        ],
        "comment": format!("LimniFS .lim manifest; ManifestRoot {}", input.manifest_root)
    }));
    let mut relationships: Vec<Value> = Vec::new();
    relationships.push(json!({
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relationshipType": "DESCRIBES",
        "relatedSpdxElement": image_id
    }));
    let mut files: Vec<Value> = Vec::new();
    for (index, file) in input.files.iter().enumerate() {
        let file_id = format!("SPDXRef-File-{index}");
        files.push(json!({
            "SPDXID": file_id,
            "fileName": format!("./{}", file.path),
            "checksums": [
                { "algorithm": "SHA256", "checksumValue": file.sha256 },
                { "algorithm": "BLAKE3", "checksumValue": file.blake3 }
            ],
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "fileTypes": ["OTHER"],
            "comment": format!("{} bytes", file.size)
        }));
        relationships.push(json!({
            "spdxElementId": image_id,
            "relationshipType": "CONTAINS",
            "relatedSpdxElement": file_id
        }));
    }
    let mut seen_purls: BTreeSet<String> = BTreeSet::new();
    let mut package_index = 0usize;
    for package in &input.packages {
        if !seen_purls.insert(package.purl.clone()) {
            continue;
        }
        let package_id = format!("SPDXRef-Package-{package_index}");
        package_index += 1;
        packages.push(json!({
            "SPDXID": package_id,
            "name": package.name,
            "versionInfo": package.version.clone().unwrap_or_else(|| "NOASSERTION".to_owned()),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": false,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": package.purl
                }
            ],
            "comment": format!("Detected in ./{} ({})", package.source, package.ecosystem)
        }));
        relationships.push(json!({
            "spdxElementId": image_id,
            "relationshipType": "DEPENDS_ON",
            "relatedSpdxElement": package_id
        }));
    }
    let document = json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": input.image_name,
        "documentNamespace": format!("https://limnifs.org/spdx/{}", input.manifest_root),
        "creationInfo": {
            "created": input.created,
            "creators": [format!("Tool: {TOOL_NAME}-{TOOL_VERSION}")]
        },
        "packages": packages,
        "files": files,
        "relationships": relationships
    });
    serde_json::to_string_pretty(&document).map_err(|e| CoreError::Corrupt {
        reason: format!("SPDX JSON serialization failed: {e}"),
    })
}

/// Determine the in-toto `predicateType` for a supplied SBOM JSON
/// document (CycloneDX 1.5 or SPDX 2.3).
///
/// # Errors
///
/// Returns [`CoreError::Corrupt`] when the JSON is malformed or not a
/// recognised CycloneDX 1.5 / SPDX 2.3 document.
pub fn predicate_type_for_sbom_json(json_text: &str) -> Result<&'static str, CoreError> {
    let value: Value = serde_json::from_str(json_text).map_err(|e| CoreError::Corrupt {
        reason: format!("supplied SBOM is not valid JSON: {e}"),
    })?;
    if value.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        if value.get("specVersion").and_then(Value::as_str) == Some("1.5") {
            return Ok(PREDICATE_TYPE_CYCLONEDX_V1_5);
        }
        return Err(CoreError::Corrupt {
            reason: format!(
                "supplied CycloneDX SBOM must be specVersion 1.5 (found {:?})",
                value.get("specVersion").and_then(Value::as_str)
            ),
        });
    }
    if value.get("spdxVersion").and_then(Value::as_str) == Some("SPDX-2.3") {
        return Ok(PREDICATE_TYPE_SPDX_2_3);
    }
    Err(CoreError::Corrupt {
        reason: "supplied SBOM is neither CycloneDX 1.5 nor SPDX 2.3 JSON".into(),
    })
}

/// Parse package manifests embedded in `bytes` (named `path`) and add
/// their packages to `out`.
fn detect_packages(path: &str, bytes: &[u8], out: &mut BTreeSet<SbomPackage>) {
    let Some(name) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
        return;
    };
    match name {
        "package.json" => detect_package_json(path, bytes, out),
        "Cargo.lock" => detect_cargo_lock(path, bytes, out),
        "requirements.txt" => detect_requirements(path, bytes, out),
        "go.mod" => detect_go_mod(path, bytes, out),
        _ => {}
    }
}

fn is_package_manifest(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            matches!(
                n,
                "package.json" | "Cargo.lock" | "requirements.txt" | "go.mod"
            )
        })
}

fn detect_package_json(path: &str, bytes: &[u8], out: &mut BTreeSet<SbomPackage>) {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return;
    };
    for key in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        let Some(deps) = value.get(key).and_then(Value::as_object) else {
            continue;
        };
        for (name, version) in deps {
            let version = version.as_str().map(str::trim).filter(|v| !v.is_empty());
            out.insert(make_package("npm", name, version, path));
        }
    }
}

fn detect_cargo_lock(path: &str, bytes: &[u8], out: &mut BTreeSet<SbomPackage>) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut flush = |name: &mut Option<String>, version: &mut Option<String>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            out.insert(make_package("cargo", &n, Some(&v), path));
        }
        *name = None;
        *version = None;
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            flush(&mut name, &mut version);
            continue;
        }
        if let Some((key, value)) = trimmed.split_once('=') {
            let key = key.trim();
            let value = value.trim().trim_matches('"');
            if key == "name" {
                name = Some(value.to_owned());
            } else if key == "version" {
                version = Some(value.to_owned());
            }
        }
    }
    flush(&mut name, &mut version);
}

fn detect_requirements(path: &str, bytes: &[u8], out: &mut BTreeSet<SbomPackage>) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('-') {
            continue;
        }
        let Some((raw_name, raw_version)) = line.split_once("==") else {
            continue;
        };
        let name = raw_name.split('[').next().unwrap_or(raw_name).trim();
        let version = raw_version.split(';').next().unwrap_or(raw_version).trim();
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let normalized = name.to_ascii_lowercase();
        out.insert(make_package("pypi", &normalized, Some(version), path));
    }
}

fn detect_go_mod(path: &str, bytes: &[u8], out: &mut BTreeSet<SbomPackage>) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    let mut in_block = false;
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if in_block {
            if line == ")" {
                in_block = false;
                continue;
            }
            add_go_require(line, path, out);
            continue;
        }
        if let Some(rest) = line.strip_prefix("require") {
            let rest = rest.trim();
            if rest == "(" {
                in_block = true;
            } else {
                add_go_require(rest, path, out);
            }
        }
    }
}

fn add_go_require(line: &str, path: &str, out: &mut BTreeSet<SbomPackage>) {
    let mut parts = line.split_whitespace();
    let (Some(module), Some(version)) = (parts.next(), parts.next()) else {
        return;
    };
    if !version.starts_with('v') {
        return;
    }
    out.insert(make_package("golang", module, Some(version), path));
}

fn make_package(ecosystem: &str, name: &str, version: Option<&str>, source: &str) -> SbomPackage {
    let encoded_name = match ecosystem {
        "npm" => name
            .split('/')
            .map(purl_encode)
            .collect::<Vec<_>>()
            .join("/"),
        "golang" => name
            .split('/')
            .map(purl_encode)
            .collect::<Vec<_>>()
            .join("/"),
        _ => purl_encode(name),
    };
    let mut purl = format!("pkg:{ecosystem}/{encoded_name}");
    if let Some(version) = version {
        purl.push('@');
        purl.push_str(&purl_encode(version));
    }
    SbomPackage {
        name: name.to_owned(),
        version: version.map(str::to_owned),
        ecosystem: ecosystem.to_owned(),
        purl,
        source: source.to_owned(),
    }
}

fn purl_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn path_to_slash(path: &Path) -> String {
    path.components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn deterministic_uuid(input: &SbomInput) -> String {
    let mut seed = Vec::with_capacity(64);
    seed.extend_from_slice(b"limnifs/sbom/cyclonedx/v1");
    seed.extend_from_slice(input.manifest_root.as_bytes());
    seed.extend_from_slice(input.manifest_sha256.as_bytes());
    let digest = crate::merkle::hash_section(&seed);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "urn:uuid:{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Deterministic hashes used in tests and callers: return
/// `(sha256_hex, blake3_hex)` for `bytes`.
#[must_use]
pub fn file_hashes(bytes: &[u8]) -> (String, String) {
    let sha = Sha256::digest(bytes);
    (hex_lower(&sha), hex_lower(blake3::hash(bytes).as_bytes()))
}

/// Trimmed helper for callers that need the same ecosystem list the
/// detector understands.
#[must_use]
pub fn supported_manifest_names() -> &'static [&'static str] {
    &["package.json", "Cargo.lock", "requirements.txt", "go.mod"]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input(files: Vec<SbomFile>, packages: Vec<SbomPackage>) -> SbomInput {
        SbomInput {
            image_name: "image.lim".into(),
            manifest_root: "11".repeat(32),
            manifest_sha256: "22".repeat(32),
            created: "1970-01-01T00:00:00Z".into(),
            files,
            packages,
        }
    }

    #[test]
    fn rfc3339_formats_epoch_and_leap_day() {
        assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(rfc3339_from_unix(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(rfc3339_from_unix(86_399), "1970-01-01T23:59:59Z");
    }

    #[test]
    fn detects_package_manifests() {
        let mut out = BTreeSet::new();
        detect_packages(
            "app/package.json",
            br#"{
              "dependencies": {"left-pad": "^1.3.0", "@scope/pkg": "2.0.0"},
              "devDependencies": {"vitest": "1.2.3"}
            }"#,
            &mut out,
        );
        detect_packages(
            "Cargo.lock",
            b"[[package]]\nname = \"serde\"\nversion = \"1.0.230\"\n\n[[package]]\nname = \"blake3\"\nversion = \"1.8.9\"\n",
            &mut out,
        );
        detect_packages(
            "requirements.txt",
            b"requests==2.32.3\nflask[async]==3.0.0 # comment\n-r other.txt\n",
            &mut out,
        );
        detect_packages(
            "go.mod",
            b"module example.com/x\n\nrequire github.com/pkg/errors v0.9.1\nrequire (\n  golang.org/x/sys v0.20.0 // indirect\n)\n",
            &mut out,
        );
        let names: Vec<&str> = out
            .iter()
            .map(|p| p.purl.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(
            names,
            vec![
                "pkg:cargo/blake3@1.8.9",
                "pkg:cargo/serde@1.0.230",
                "pkg:golang/github.com/pkg/errors@v0.9.1",
                "pkg:golang/golang.org/x/sys@v0.20.0",
                "pkg:npm/%40scope/pkg@2.0.0",
                "pkg:npm/left-pad@%5E1.3.0",
                "pkg:npm/vitest@1.2.3",
                "pkg:pypi/flask@3.0.0",
                "pkg:pypi/requests@2.32.3",
            ]
        );
    }

    #[test]
    fn invalid_manifests_are_ignored() {
        let mut out = BTreeSet::new();
        detect_packages("package.json", b"not json", &mut out);
        detect_packages("Cargo.lock", b"\xff\xfe", &mut out);
        detect_packages("requirements.txt", b"no version pin\n", &mut out);
        detect_packages("go.mod", b"require bad\n", &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn cyclonedx_document_is_valid_json_and_deterministic() {
        let (sha, b3) = file_hashes(b"hello world\n");
        let input = sample_input(
            vec![SbomFile {
                path: "hello.txt".into(),
                size: 12,
                sha256: sha,
                blake3: b3,
            }],
            vec![make_package(
                "npm",
                "left-pad",
                Some("1.3.0"),
                "package.json",
            )],
        );
        let a = cyclonedx_json(&input).expect("cyclonedx");
        let b = cyclonedx_json(&input).expect("cyclonedx again");
        assert_eq!(a, b);
        let value: Value = serde_json::from_str(&a).expect("valid JSON");
        assert_eq!(value["bomFormat"], "CycloneDX");
        assert_eq!(value["specVersion"], "1.5");
        let serial = value["serialNumber"].as_str().expect("serial");
        assert!(serial.starts_with("urn:uuid:"));
        assert_eq!(serial.len(), 9 + 36);
        assert_eq!(value["metadata"]["timestamp"], "1970-01-01T00:00:00Z");
        assert_eq!(value["metadata"]["tools"][0]["name"], "limni");
        assert_eq!(
            value["metadata"]["component"]["properties"][0]["value"],
            "11".repeat(32)
        );
        let components = value["components"].as_array().expect("components");
        assert_eq!(components.len(), 2);
        let file_component = components
            .iter()
            .find(|c| c["type"] == "file")
            .expect("file component");
        assert_eq!(file_component["name"], "hello.txt");
        let hashes = file_component["hashes"].as_array().expect("hashes");
        assert!(hashes.iter().any(|h| h["alg"] == "SHA-256"));
        assert!(hashes.iter().any(|h| h["alg"] == "BLAKE3"));
        let library = components
            .iter()
            .find(|c| c["type"] == "library")
            .expect("library");
        assert_eq!(library["purl"], "pkg:npm/left-pad@1.3.0");
        assert_eq!(
            value["dependencies"][0]["dependsOn"][0],
            "pkg:npm/left-pad@1.3.0"
        );
    }

    #[test]
    fn cyclonedx_empty_inventory_is_minimal_valid() {
        let value: Value =
            serde_json::from_str(&cyclonedx_json(&sample_input(Vec::new(), Vec::new())).unwrap())
                .unwrap();
        assert_eq!(value["components"], json!([]));
        assert_eq!(value["metadata"]["component"]["type"], "application");
        let serial = value["serialNumber"].as_str().unwrap();
        // UUID version/variant bits: 4 at position 14, 8/9/a/b at 19.
        assert_eq!(&serial[9 + 14..9 + 15], "4");
        assert!(matches!(&serial[9 + 19..9 + 20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn spdx_document_is_valid_json_and_deterministic() {
        let (sha, b3) = file_hashes(b"hello world\n");
        let input = sample_input(
            vec![SbomFile {
                path: "sub/hello.txt".into(),
                size: 12,
                sha256: sha,
                blake3: b3,
            }],
            vec![make_package(
                "pypi",
                "requests",
                Some("2.32.3"),
                "requirements.txt",
            )],
        );
        let a = spdx_json(&input).expect("spdx");
        assert_eq!(a, spdx_json(&input).unwrap());
        let value: Value = serde_json::from_str(&a).unwrap();
        assert_eq!(value["spdxVersion"], "SPDX-2.3");
        assert_eq!(value["dataLicense"], "CC0-1.0");
        assert_eq!(value["SPDXID"], "SPDXRef-DOCUMENT");
        assert_eq!(
            value["creationInfo"]["creators"][0],
            format!("Tool: limni-{}", env!("CARGO_PKG_VERSION"))
        );
        assert_eq!(
            value["documentNamespace"],
            format!("https://limnifs.org/spdx/{}", "11".repeat(32))
        );
        let files = value["files"].as_array().unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0]["fileName"], "./sub/hello.txt");
        assert_eq!(files[0]["SPDXID"], "SPDXRef-File-0");
        let packages = value["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages[0]["SPDXID"], "SPDXRef-Package-Image");
        assert_eq!(
            packages[1]["externalRefs"][0]["referenceLocator"],
            "pkg:pypi/requests@2.32.3"
        );
        let relationships = value["relationships"].as_array().unwrap();
        assert!(relationships
            .iter()
            .any(|r| r["relationshipType"] == "DESCRIBES"));
        assert!(relationships
            .iter()
            .any(|r| r["relationshipType"] == "CONTAINS"));
        assert!(relationships
            .iter()
            .any(|r| r["relationshipType"] == "DEPENDS_ON"));
        // Unique SPDXIDs.
        let ids: BTreeSet<&str> = files
            .iter()
            .chain(packages.iter())
            .filter_map(|v| v["SPDXID"].as_str())
            .collect();
        assert_eq!(ids.len(), 3);
    }

    #[test]
    fn spdx_empty_inventory_has_image_package() {
        let value: Value =
            serde_json::from_str(&spdx_json(&sample_input(Vec::new(), Vec::new())).unwrap())
                .unwrap();
        assert_eq!(value["files"], json!([]));
        assert_eq!(value["packages"].as_array().unwrap().len(), 1);
        assert_eq!(value["relationships"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn predicate_types_are_detected_and_unknown_rejected() {
        let cdx = cyclonedx_json(&sample_input(Vec::new(), Vec::new())).unwrap();
        assert_eq!(
            predicate_type_for_sbom_json(&cdx).unwrap(),
            PREDICATE_TYPE_CYCLONEDX_V1_5
        );
        let spdx = spdx_json(&sample_input(Vec::new(), Vec::new())).unwrap();
        assert_eq!(
            predicate_type_for_sbom_json(&spdx).unwrap(),
            PREDICATE_TYPE_SPDX_2_3
        );
        assert!(predicate_type_for_sbom_json("{}").is_err());
        assert!(
            predicate_type_for_sbom_json(r#"{"bomFormat":"CycloneDX","specVersion":"1.4"}"#)
                .is_err()
        );
    }

    #[test]
    fn supported_manifest_names_are_sorted() {
        let names = supported_manifest_names();
        assert_eq!(
            names,
            &["package.json", "Cargo.lock", "requirements.txt", "go.mod"]
        );
    }
}
