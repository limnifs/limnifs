//! WebAssembly bindings for reading, verifying, and operating on
//! `LimniFS` (`.lim`) images in browsers and JavaScript runtimes
//! (`@limnifs/limni-wasm`, #267, #494).
//!
//! Pure Rust, zero C dependencies, zero filesystem calls: opens a
//! manifest plus in-memory slab buffers via
//! [`limnifs_core::read::ImageReader::from_memory`], verifies Merkle
//! roots via [`limnifs_core::verify::manifest_root`], lists entries via
//! [`limnifs_core::query::path_map`], and serves full-file or bounded
//! ranged reads (seekable LMSK v1/v2 frames).
//!
//! Two surfaces share that reader:
//!
//! - [`WasmImage`] — an opened image handle (`openSingle`/`openPacked`,
//!   `listJson`, `statJson`, `readFile`, `readRange`).
//! - Programmable ops ([`ops`], re-exported to JS as `list`, `cat`,
//!   `verify`, `stats`, `diff`) — deterministic one-shot functions
//!   over `(manifest bytes, packed slab bundle)`: list paths + sizes,
//!   read a file, verify the manifest root and every drop hash,
//!   summarize drops/slabs/codecs, and diff two images.
//! - The in-memory creator ([`create`], re-exported to JS as
//!   [`ImageBuilder`] → [`CreatedImage`], #616) — deterministic packing
//!   of `(path, bytes)` entries into the same `(manifest, packed slab
//!   bundle)` shape every reader and op accepts. No filesystem, no
//!   threads, no clock at runtime on wasm.

use std::path::Path;

use limnifs_core::query;
use limnifs_core::read::{ImageReader, ReadConfig};
use limnifs_core::verify;
use serde::Serialize;
use wasm_bindgen::prelude::*;

pub mod create;
pub mod ops;

/// JSON-serialized directory entry returned by [`WasmImage::list_json`]
/// and [`WasmImage::stat_json`].
#[derive(Clone, Debug, Serialize)]
pub struct WasmEntry {
    pub path: String,
    pub inode: u64,
    pub mode: u32,
    pub size: u64,
    pub mtime_ns: u64,
    pub kind: &'static str,
}

/// An in-memory `.lim` image reader exposed to JavaScript via
/// `wasm-bindgen`.
#[wasm_bindgen]
pub struct WasmImage {
    reader: ImageReader,
    merkle_root: String,
}

impl WasmImage {
    /// Native / Rust entry point opening an image from in-memory
    /// manifest bytes and ordinal-ordered slab buffers.
    ///
    /// # Errors
    ///
    /// Returns a human-readable error string on invalid manifest or
    /// slab bytes.
    pub fn from_slices(manifest: &[u8], slabs: Vec<Vec<u8>>) -> Result<Self, String> {
        let report = verify::manifest_root(manifest).map_err(|e| e.to_string())?;
        let reader = ImageReader::from_memory(manifest, slabs, ReadConfig::default())
            .map_err(|e| e.to_string())?;
        Ok(Self {
            reader,
            merkle_root: report.root.to_string(),
        })
    }

    /// Unpack a length-prefixed slab bundle:
    /// `[u32 LE count]([u32 LE len][bytes])*`.
    ///
    /// # Errors
    ///
    /// Returns an error string on truncated input or excessive counts.
    pub fn unpack_slabs(packed: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        ops::unpack_slabs(packed)
    }

    /// List every live path in the image.
    ///
    /// # Errors
    ///
    /// Returns an error string on corrupt metadata.
    pub fn entries(&self) -> Result<Vec<WasmEntry>, String> {
        let map = query::path_map(self.reader.metadata_blob(), self.reader.root_inode_number())
            .map_err(|e| e.to_string())?;
        Ok(map
            .into_iter()
            .map(|(path, e)| WasmEntry {
                path: ops::normalize_path(&path),
                inode: e.inode_number,
                mode: e.mode,
                size: e.size,
                mtime_ns: e.mtime_ns,
                kind: ops::entry_kind(e.mode),
            })
            .collect())
    }

    /// Read the full plaintext of a regular file at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error string if the path is missing, non-regular, or
    /// corrupt.
    pub fn read_file_bytes(&self, path: &str) -> Result<Vec<u8>, String> {
        ops::read_file_bytes(&self.reader, path)
    }

    /// Read up to `len` bytes starting at `offset` from a regular file.
    ///
    /// # Errors
    ///
    /// Returns an error string if the path is missing, non-regular, or
    /// corrupt.
    pub fn read_range_bytes(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, String> {
        let file = self.reader.file(path).map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; len];
        let n = file.read_at(offset, &mut buf).map_err(|e| e.to_string())?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Stat one path in the image.
    ///
    /// # Errors
    ///
    /// Returns an error string if the path does not exist.
    pub fn stat_entry(&self, path: &str) -> Result<WasmEntry, String> {
        let trimmed = path.trim_start_matches('/').trim_end_matches('/');
        let map = query::path_map(self.reader.metadata_blob(), self.reader.root_inode_number())
            .map_err(|e| e.to_string())?;
        let e = map
            .get(Path::new(trimmed))
            .ok_or_else(|| format!("path not found: {path}"))?;
        Ok(WasmEntry {
            path: ops::normalize_path(Path::new(trimmed)),
            inode: e.inode_number,
            mode: e.mode,
            size: e.size,
            mtime_ns: e.mtime_ns,
            kind: ops::entry_kind(e.mode),
        })
    }
}

#[wasm_bindgen]
impl WasmImage {
    /// Open an image with zero or one slab buffer (pass an empty slice
    /// for inline-only images).
    ///
    /// # Errors
    ///
    /// Returns a JS string error on malformed manifest or slab bytes.
    #[wasm_bindgen(js_name = openSingle)]
    pub fn open_single(manifest: &[u8], slab: &[u8]) -> Result<Self, JsValue> {
        let slabs = if slab.is_empty() {
            Vec::new()
        } else {
            vec![slab.to_vec()]
        };
        Self::from_slices(manifest, slabs).map_err(|e| JsValue::from_str(&e))
    }

    /// Open a multi-slab image from a length-prefixed slab bundle:
    /// `[u32 LE count]([u32 LE len][slab_bytes])*`.
    ///
    /// # Errors
    ///
    /// Returns a JS string error on malformed bundle, manifest, or slabs.
    #[wasm_bindgen(js_name = openPacked)]
    pub fn open_packed(manifest: &[u8], packed_slabs: &[u8]) -> Result<Self, JsValue> {
        let slabs = Self::unpack_slabs(packed_slabs).map_err(|e| JsValue::from_str(&e))?;
        Self::from_slices(manifest, slabs).map_err(|e| JsValue::from_str(&e))
    }

    /// Computed `ManifestRoot` (`b3:...`).
    #[wasm_bindgen(getter, js_name = merkleRoot)]
    pub fn merkle_root(&self) -> String {
        self.merkle_root.clone()
    }

    /// JSON array of all live paths and their stat attributes.
    ///
    /// # Errors
    ///
    /// Returns a JS string error if the metadata blob is corrupt.
    #[wasm_bindgen(js_name = listJson)]
    pub fn list_json(&self) -> Result<String, JsValue> {
        let entries = self.entries().map_err(|e| JsValue::from_str(&e))?;
        serde_json::to_string(&entries).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// JSON stat record for a single path.
    ///
    /// # Errors
    ///
    /// Returns a JS string error if the path does not exist or metadata is corrupt.
    #[wasm_bindgen(js_name = statJson)]
    pub fn stat_json(&self, path: &str) -> Result<String, JsValue> {
        let entry = self.stat_entry(path).map_err(|e| JsValue::from_str(&e))?;
        serde_json::to_string(&entry).map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Read a regular file's full plaintext bytes.
    ///
    /// # Errors
    ///
    /// Returns a JS string error if the path is missing, non-regular, or corrupt.
    #[wasm_bindgen(js_name = readFile)]
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, JsValue> {
        self.read_file_bytes(path)
            .map_err(|e| JsValue::from_str(&e))
    }

    /// Read a byte range `[offset, offset + len)` from a regular file
    /// (decodes only covering frames for seekable drops).
    ///
    /// # Errors
    ///
    /// Returns a JS string error if the path is missing, non-regular, or corrupt.
    #[wasm_bindgen(js_name = readRange)]
    pub fn read_range(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, JsValue> {
        self.read_range_bytes(path, offset, len)
            .map_err(|e| JsValue::from_str(&e))
    }
}

/// Verify a `.lim` manifest standalone and return its `ManifestRoot`
/// (`b3:...`) without loading any slab bytes.
///
/// # Errors
///
/// Returns a JS string error if the manifest is malformed.
#[wasm_bindgen(js_name = verifyManifest)]
pub fn verify_manifest(manifest: &[u8]) -> Result<String, JsValue> {
    let report = verify::manifest_root(manifest).map_err(|e| JsValue::from_str(&e.to_string()))?;
    Ok(report.root.to_string())
}

/// `slabNames(manifest)` — JSON array of local slab sidecar file names
/// parsed from the manifest's slab index (`file:` locators), in slab
/// ordinal order. Used by the JS SDK's `open(url)` to fetch the sidecars
/// next to a manifest URL.
///
/// # Errors
///
/// Returns a JS string error if the manifest is malformed or a slab
/// index entry has no local flat-file locator.
#[wasm_bindgen(js_name = slabNames)]
pub fn slab_names(manifest: &[u8]) -> Result<String, JsValue> {
    use limnifs_core::{
        parse_feature_flags_section, parse_manifest_header, parse_metadata_reference,
        parse_slab_index, ManifestCursor,
    };
    let err = |message: String| JsValue::from_str(&message);
    let mut cursor = ManifestCursor::new(manifest);
    parse_manifest_header(&mut cursor).map_err(|e| err(e.to_string()))?;
    parse_feature_flags_section(&mut cursor).map_err(|e| err(e.to_string()))?;
    parse_metadata_reference(&mut cursor).map_err(|e| err(e.to_string()))?;
    let slab_index = parse_slab_index(&mut cursor).map_err(|e| err(e.to_string()))?;
    let mut names = Vec::with_capacity(slab_index.entries.len());
    for entry in &slab_index.entries {
        let mut found = None;
        for locator in &entry.locators {
            if let Ok(name) = limnifs_core::locator::local_sidecar_name(&locator.uri) {
                found = Some(name.to_owned());
                break;
            }
        }
        let name = found.ok_or_else(|| {
            err(format!(
                "slab {} has no local file locator",
                entry.slab_id.ordinal
            ))
        })?;
        names.push(name);
    }
    serde_json::to_string(&names).map_err(|e| err(format!("slab names JSON: {e}")))
}

/// `list(image)` — every live path with its logical size, as a JSON
/// array `[{"path","size","kind"}]` sorted by path (the root
/// directory is omitted).
///
/// `manifest` is the `.lim` manifest bytes and `packedSlabs` the
/// length-prefixed slab bundle (`openPacked` format).
///
/// # Errors
///
/// Returns a JS string error on malformed manifest/slab bytes.
#[wasm_bindgen(js_name = list)]
pub fn op_list(manifest: &[u8], packed_slabs: &[u8]) -> Result<String, JsValue> {
    ops::list(manifest, packed_slabs).map_err(|e| JsValue::from_str(&e))
}

/// `cat(image, path)` — a regular file's full plaintext bytes.
///
/// # Errors
///
/// Returns a JS string error if the path is missing, non-regular, or
/// corrupt, or the manifest/slab bytes are malformed.
#[wasm_bindgen(js_name = cat)]
pub fn op_cat(manifest: &[u8], packed_slabs: &[u8], path: &str) -> Result<Vec<u8>, JsValue> {
    ops::cat(manifest, packed_slabs, path).map_err(|e| JsValue::from_str(&e))
}

/// `verify(image)` — recompute the manifest Merkle root and deep-verify
/// every drop, as a JSON object (`ok`, `error`, `merkle_root`,
/// `extra_bytes`, `slabs`, `drops_verified`, `drops_failed`,
/// `missing_drops`, `plaintext_bytes`). Parse failures come back as
/// `ok: false` with an `error` string.
///
/// # Errors
///
/// Returns a JS string error only if the result cannot be serialized.
#[wasm_bindgen(js_name = verify)]
pub fn op_verify(manifest: &[u8], packed_slabs: &[u8]) -> Result<String, JsValue> {
    ops::verify(manifest, packed_slabs).map_err(|e| JsValue::from_str(&e))
}

/// `stats(image)` — drops/slabs/codecs summary plus tree byte
/// accounting, as a JSON object.
///
/// # Errors
///
/// Returns a JS string error on malformed manifest/slab bytes.
#[wasm_bindgen(js_name = stats)]
pub fn op_stats(manifest: &[u8], packed_slabs: &[u8]) -> Result<String, JsValue> {
    ops::stats(manifest, packed_slabs).map_err(|e| JsValue::from_str(&e))
}

/// `diff(imageA, imageB)` — added/removed/changed paths between two
/// images, as JSON `{"added":[],"removed":[],"changed":[]}` (flat,
/// sorted; `changed` compares content and mode, not timestamps).
///
/// # Errors
///
/// Returns a JS string error on malformed manifest/slab bytes.
#[wasm_bindgen(js_name = diff)]
pub fn op_diff(
    manifest_a: &[u8],
    packed_slabs_a: &[u8],
    manifest_b: &[u8],
    packed_slabs_b: &[u8],
) -> Result<String, JsValue> {
    ops::diff(manifest_a, packed_slabs_a, manifest_b, packed_slabs_b)
        .map_err(|e| JsValue::from_str(&e))
}

/// Builder for a deterministic in-memory `.lim` image (#616).
///
/// Queue entries with `addFile` / `addDir`, then `finish` to pack them
/// into a [`CreatedImage`]. Entries are sorted by path before packing,
/// so the call order never affects the output bytes. The resulting
/// `manifest` and `packedSlabs` feed `openPacked`, `list`, `cat`,
/// `verify`, `stats`, and `diff` directly.
#[wasm_bindgen]
pub struct ImageBuilder {
    inner: create::Builder,
}

#[wasm_bindgen]
impl ImageBuilder {
    /// Start a builder. `profile` is optional: `"max-speed"` (the
    /// default) or `"balanced"`; see `createProfiles()`.
    ///
    /// # Errors
    ///
    /// Returns a JS string error on an unknown profile name.
    #[wasm_bindgen(constructor)]
    pub fn new(profile: Option<String>) -> Result<Self, JsValue> {
        let inner = create::Builder::new(profile).map_err(|e| JsValue::from_str(&e))?;
        Ok(Self { inner })
    }

    /// Queue a regular file at `path`. `mode` (permission bits) and
    /// `mtimeNs` (nanoseconds, a `BigInt` in JS) are optional; omitted
    /// values use the fixed defaults (`0o644`, `0`).
    ///
    /// # Errors
    ///
    /// Returns a JS string error on an invalid or duplicate path.
    #[wasm_bindgen(js_name = addFile)]
    pub fn add_file(
        &mut self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        mtime_ns: Option<u64>,
    ) -> Result<(), JsValue> {
        self.inner
            .add_file(path, data, mode, mtime_ns)
            .map_err(|e| JsValue::from_str(&e))
    }

    /// Queue a directory at `path` (materializes empty directories or
    /// sets the mode/mtime of a parent directory).
    ///
    /// # Errors
    ///
    /// Returns a JS string error on an invalid path.
    #[wasm_bindgen(js_name = addDir)]
    pub fn add_dir(
        &mut self,
        path: &str,
        mode: Option<u32>,
        mtime_ns: Option<u64>,
    ) -> Result<(), JsValue> {
        self.inner
            .add_dir(path, mode, mtime_ns)
            .map_err(|e| JsValue::from_str(&e))
    }

    /// Pack the queued entries into an image and consume the builder.
    ///
    /// # Errors
    ///
    /// Returns a JS string error on an invalid or conflicting path, a
    /// duplicate file path, or metadata above the inline ceiling.
    #[wasm_bindgen(js_name = finish)]
    pub fn finish(self) -> Result<CreatedImage, JsValue> {
        let created = self.inner.finish().map_err(|e| JsValue::from_str(&e))?;
        Ok(CreatedImage::from(created))
    }
}

/// Result of `ImageBuilder.finish()`: the `.lim` manifest bytes, the
/// packed slab bundle (`openPacked` format), and the `ManifestRoot`.
#[wasm_bindgen]
pub struct CreatedImage {
    manifest: Vec<u8>,
    packed_slabs: Vec<u8>,
    merkle_root: String,
}

impl From<create::CreatedImage> for CreatedImage {
    fn from(created: create::CreatedImage) -> Self {
        Self {
            manifest: created.manifest,
            packed_slabs: created.packed_slabs,
            merkle_root: created.merkle_root,
        }
    }
}

#[wasm_bindgen]
impl CreatedImage {
    /// The `.lim` manifest bytes (a fresh `Uint8Array` copy on each
    /// access — bind it to a variable before reuse).
    #[must_use]
    #[wasm_bindgen(getter)]
    pub fn manifest(&self) -> Vec<u8> {
        self.manifest.clone()
    }

    /// The length-prefixed slab bundle (`openPacked` format), a fresh
    /// `Uint8Array` copy on each access.
    #[must_use]
    #[wasm_bindgen(getter, js_name = packedSlabs)]
    pub fn packed_slabs(&self) -> Vec<u8> {
        self.packed_slabs.clone()
    }

    /// The created image's `ManifestRoot` (`b3:...`).
    #[must_use]
    #[wasm_bindgen(getter, js_name = merkleRoot)]
    pub fn merkle_root(&self) -> String {
        self.merkle_root.clone()
    }
}

/// `createProfiles()` — the built-in creator profiles as a JSON array
/// of names (`["max-speed","balanced"]`).
///
/// # Panics
///
/// Panics only if serializing the static profile list fails (it cannot).
#[must_use]
#[wasm_bindgen(js_name = createProfiles)]
pub fn create_profiles() -> String {
    serde_json::to_string(&create::PROFILES).expect("profile list serializes")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack_slabs(slabs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(
            &u32::try_from(slabs.len())
                .expect("slab count fits u32")
                .to_le_bytes(),
        );
        for s in slabs {
            out.extend_from_slice(
                &u32::try_from(s.len())
                    .expect("slab length fits u32")
                    .to_le_bytes(),
            );
            out.extend_from_slice(s);
        }
        out
    }

    #[test]
    fn wasm_image_opens_lists_stats_and_reads_ranges_in_memory() {
        let dir = std::env::temp_dir().join(format!("limnifs-wasm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).expect("mkdir");
        let big: Vec<u8> = (0..120_000usize)
            .map(|i| u8::try_from((i * 19 + 5) % 251).expect("mod 251 fits u8"))
            .collect();
        std::fs::write(dir.join("hello.txt"), b"hello from wasm").expect("write small");
        std::fs::write(dir.join("sub/big.bin"), &big).expect("write big");

        let artifact = limnifs_write::write_directory(&dir).expect("pack");
        let slabs: Vec<Vec<u8>> = artifact.slabs.iter().map(|s| s.bytes.clone()).collect();
        let packed = pack_slabs(&slabs);
        let names: Vec<String> =
            serde_json::from_str(&slab_names(&artifact.bytes).expect("slab names"))
                .expect("names JSON");
        let expected_names: Vec<String> = artifact
            .slabs
            .iter()
            .map(|slab| {
                limnifs_core::locator::local_sidecar_name(&slab.locator)
                    .expect("flat slab locator")
                    .to_owned()
            })
            .collect();
        assert_eq!(names, expected_names, "slabNames matches slab order");
        let unpacked = WasmImage::unpack_slabs(&packed).expect("unpack");
        assert_eq!(unpacked.len(), slabs.len());

        let img = WasmImage::from_slices(&artifact.bytes, unpacked).expect("open");
        assert_eq!(img.merkle_root(), artifact.merkle_root.to_string());

        let entries = img.entries().expect("list");
        assert!(entries
            .iter()
            .any(|e| e.path == "hello.txt" && e.kind == "file"));
        assert!(entries
            .iter()
            .any(|e| e.path == "sub/big.bin" && e.size == 120_000));

        let st = img.stat_entry("/sub/big.bin").expect("stat");
        assert_eq!(st.size, 120_000);
        assert_eq!(st.kind, "file");

        assert_eq!(
            img.read_file_bytes("hello.txt").expect("read small"),
            b"hello from wasm"
        );
        assert_eq!(img.read_file_bytes("sub/big.bin").expect("read big"), big);
        assert_eq!(
            img.read_range_bytes("sub/big.bin", 50_000, 4096)
                .expect("range"),
            big[50_000..54_096]
        );
    }
}
