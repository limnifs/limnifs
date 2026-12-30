//! Deterministic in-memory `.lim` image creator (#616).
//!
//! Builds an image from `(path, bytes)` entries with
//! [`limnifs_write::stream::StreamWriter`] — the writer seam that
//! chunks off readers and never touches the filesystem — and returns
//! the manifest bytes plus the packed slab bundle in the exact shape
//! [`crate::ops`] and [`crate::WasmImage::open_packed`] accept.
//!
//! ## Determinism
//!
//! - Entries are processed in canonical order (directories sorted by
//!   path, then files sorted by path), so the caller's list order never
//!   changes the output bytes.
//! - The default mtime is the fixed epoch [`DEFAULT_MTIME_NS`] (`0`).
//!   No host clock, randomness, or environment variable is consulted.
//! - Both creator profiles pin the metadata codec to LZ4 and carry no
//!   dictionary training or categorizer rules, so identical entries
//!   produce byte-identical manifest and slab bytes on every target,
//!   native and `wasm32-unknown-unknown` alike.
//!
//! ## wasm safety
//!
//! Only the sequential, clock-free, thread-free parts of the writer
//! pipeline run here: [`StreamWriter::add_file`] chunks through the
//! scalar `FastCDC` roll (`Chunker::chunk_reader`), the profiles emit
//! only STORE / LZ4 / ZSTD chunk codecs (no Brotli encoder — it reads
//! `Instant::now`, which panics on `wasm32-unknown-unknown` — no XZ,
//! no categorizer transforms, no dictionary training), and ZSTD never
//! sees an input at its multi-threaded `compress_mt` threshold (chunks
//! are bounded by the profile's `max_chunk_size`, and the metadata
//! codec is pinned to LZ4). rayon's `par_iter` calls inside `assemble`
//! take rayon-core's single-thread fallback on wasm (no workers are
//! spawned), and the assemble timers compile out to `None` on wasm32.

use limnifs_write::config::profile;
use limnifs_write::stream::{EntryMeta, StreamWriter};
use limnifs_write::WriteConfig;

/// Fixed default modification time for created entries: 0 ns since
/// the Unix epoch (SOURCE_DATE_EPOCH-style reproducibility).
pub const DEFAULT_MTIME_NS: u64 = 0;

/// Default permission bits for regular files (`rw-r--r--`).
pub const DEFAULT_FILE_MODE: u32 = 0o644;

/// Default permission bits for directories (`rwxr-xr-x`).
pub const DEFAULT_DIR_MODE: u32 = 0o755;

/// Fast-tier profile: LZ4 chunks and metadata, no dictionaries.
pub const PROFILE_MAX_SPEED: &str = "max-speed";

/// Fast-tier ratio profile: ZSTD text / LZ4 binary chunks, LZ4
/// metadata, no categorizers.
pub const PROFILE_BALANCED: &str = "balanced";

/// Default creator profile (the fastest built-in profile).
pub const DEFAULT_PROFILE: &str = PROFILE_MAX_SPEED;

/// Built-in creator profiles, in the order [`profiles`] returns them.
pub const PROFILES: [&str; 2] = [PROFILE_MAX_SPEED, PROFILE_BALANCED];

/// Built-in creator profile names.
#[must_use]
pub fn profiles() -> [&'static str; 2] {
    PROFILES
}

/// One regular-file entry for [`create`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    /// Image-relative `/`-separated path.
    pub path: String,
    /// File contents.
    pub data: Vec<u8>,
    /// Permission bits (low 12 bits; `None` → [`DEFAULT_FILE_MODE`]).
    pub mode: Option<u32>,
    /// Modification time in nanoseconds; `None` → [`DEFAULT_MTIME_NS`].
    pub mtime_ns: Option<u64>,
}

/// One directory entry for [`create`]: materializes an empty directory
/// or sets the identity of a directory that would otherwise be an
/// implicit parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Image-relative `/`-separated path.
    pub path: String,
    /// Permission bits (low 12 bits; `None` → [`DEFAULT_DIR_MODE`]).
    pub mode: Option<u32>,
    /// Modification time in nanoseconds; `None` → [`DEFAULT_MTIME_NS`].
    pub mtime_ns: Option<u64>,
}

/// Options for [`create`] and [`Builder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateOptions {
    /// Built-in profile name (see [`PROFILES`]).
    pub profile: String,
}

impl Default for CreateOptions {
    fn default() -> Self {
        Self {
            profile: DEFAULT_PROFILE.to_owned(),
        }
    }
}

/// A created image: the `.lim` manifest bytes, the packed slab bundle
/// (`[u32 LE count]([u32 LE len][slab bytes])*`, the `openPacked`
/// shape), and the manifest's `ManifestRoot`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedImage {
    pub manifest: Vec<u8>,
    pub packed_slabs: Vec<u8>,
    pub merkle_root: String,
}

/// Resolve a creator profile name to a deterministic, wasm-safe
/// [`WriteConfig`].
fn config_for(profile_name: &str) -> Result<WriteConfig, String> {
    let mut config = match profile_name {
        PROFILE_MAX_SPEED => profile::max_speed(),
        PROFILE_BALANCED => {
            // The `balanced` preset enables every file categorizer
            // (FLAC, CSV, ...); those transforms and their codecs are
            // not wasm-safe. Content classification still routes
            // chunks to ZSTD (text) or LZ4 (binary).
            let mut cfg = profile::balanced();
            cfg.categorizers.clear();
            // #637: the native `balanced` profile folds chunk drops
            // into 8 MiB solid-window groups at ZSTD quality 6 with
            // the tournament short-circuit off; the wasm creator keeps
            // the chunk path (no host-sized group buffers in the wasm
            // linear memory — docs/wasm-ops.md documents "no solid
            // groups run") and the fast-tier chunk encoder.
            cfg.solid_group_bytes = 0;
            cfg.codec_tunables.zstd.quality = 2;
            cfg.tournament.short_circuit_threshold = 400;
            cfg
        }
        other => {
            return Err(format!(
                "unknown create profile {other:?}: supported profiles are {}",
                PROFILES.join(", ")
            ));
        }
    };
    // Pin the metadata codec to LZ4. ZSTD's >= 4 MiB encoder spawns
    // threads (`compress_mt`), which `wasm32-unknown-unknown` cannot
    // do, and Brotli's encoder reads `Instant::now` (panics on wasm32).
    // LZ4 is clock-free, thread-free, and byte-identical on every
    // target.
    config.defaults.metadata_codec = "lz4".into();
    Ok(config)
}

/// Validate an image-relative entry path: the same rules
/// [`StreamWriter`] enforces (non-empty, `/`-separated components,
/// none empty, `.` or `..`, no leading or trailing `/`, no `\` or
/// NUL). Checked here as well so the builder fails at `addFile` /
/// `addDir` with a clear message.
fn validate_entry_path(path: &str) -> Result<(), String> {
    let bad = |why: &str| Err(format!("invalid entry path {path:?}: {why}"));
    if path.is_empty() {
        return bad("path is empty");
    }
    if path.starts_with('/') || path.ends_with('/') {
        return bad("must be relative with no leading or trailing '/'");
    }
    if path.contains(['\\', '\0']) {
        return bad("must not contain a backslash or NUL");
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return bad("components must not be empty, '.' or '..'");
        }
    }
    Ok(())
}

/// Build a `.lim` image from `files` and `dirs`.
///
/// Entries are written in canonical order — directories sorted by
/// path, then files sorted by path — so the input list order never
/// affects the output. Nested file paths materialize their parent
/// directories implicitly (mtime [`DEFAULT_MTIME_NS`], mode
/// [`DEFAULT_DIR_MODE`]); pass a [`DirEntry`] to materialize an empty
/// directory or set a directory's identity.
///
/// # Errors
///
/// Returns an error string on an unknown profile, an invalid or
/// conflicting path, a duplicate file path, or when the image
/// metadata would exceed the inline ceiling (the wasm reader accepts
/// inline metadata only).
pub fn create(
    files: &[FileEntry],
    dirs: &[DirEntry],
    options: &CreateOptions,
) -> Result<CreatedImage, String> {
    let config = config_for(&options.profile)?;
    let mut writer = StreamWriter::new(&config).map_err(|e| e.to_string())?;

    let mut sorted_dirs: Vec<&DirEntry> = dirs.iter().collect();
    sorted_dirs.sort_by(|a, b| a.path.cmp(&b.path));
    for dir in sorted_dirs {
        validate_entry_path(&dir.path)?;
        writer
            .add_dir(
                &dir.path,
                EntryMeta::new(
                    dir.mtime_ns.unwrap_or(DEFAULT_MTIME_NS),
                    dir.mode.unwrap_or(DEFAULT_DIR_MODE),
                ),
            )
            .map_err(|e| e.to_string())?;
    }

    let mut sorted_files: Vec<&FileEntry> = files.iter().collect();
    sorted_files.sort_by(|a, b| a.path.cmp(&b.path));
    for file in sorted_files {
        validate_entry_path(&file.path)?;
        let meta = EntryMeta::new(
            file.mtime_ns.unwrap_or(DEFAULT_MTIME_NS),
            file.mode.unwrap_or(DEFAULT_FILE_MODE),
        );
        let mut reader = file.data.as_slice();
        writer
            .add_file(&file.path, meta, &[], &mut reader)
            .map_err(|e| e.to_string())?;
    }

    let artifact = writer.finish().map_err(|e| e.to_string())?;
    if artifact.metadata_sidecar.is_some() {
        return Err(
            "image metadata exceeds the inline ceiling (about 1 MiB compressed): too many \
             files or too much inline content for an inline-metadata image; the wasm reader \
             accepts inline metadata only"
                .to_string(),
        );
    }
    let slab_slices: Vec<&[u8]> = artifact
        .slabs
        .iter()
        .map(|slab| slab.bytes.as_slice())
        .collect();
    Ok(CreatedImage {
        manifest: artifact.bytes,
        packed_slabs: crate::ops::pack_slab_slices(&slab_slices),
        merkle_root: artifact.merkle_root.to_string(),
    })
}

/// Incremental builder behind the JS `ImageBuilder` class: queue
/// entries, then [`Builder::finish`] once to pack them.
#[derive(Clone, Debug)]
pub struct Builder {
    profile: String,
    files: Vec<FileEntry>,
    dirs: Vec<DirEntry>,
}

impl Builder {
    /// Start a builder for `profile`; `None` selects
    /// [`DEFAULT_PROFILE`].
    ///
    /// # Errors
    ///
    /// Returns an error string on an unknown profile name.
    pub fn new(profile: Option<String>) -> Result<Self, String> {
        let profile = profile.unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
        // Validate eagerly so a bad profile fails at construction.
        let _ = config_for(&profile)?;
        Ok(Self {
            profile,
            files: Vec::new(),
            dirs: Vec::new(),
        })
    }

    /// Queue a regular file. `mode` is permission bits (`None` →
    /// [`DEFAULT_FILE_MODE`]) and `mtime_ns` is nanoseconds (`None` →
    /// [`DEFAULT_MTIME_NS`]).
    ///
    /// # Errors
    ///
    /// Returns an error string on an invalid path or a duplicate file
    /// path.
    pub fn add_file(
        &mut self,
        path: &str,
        data: &[u8],
        mode: Option<u32>,
        mtime_ns: Option<u64>,
    ) -> Result<(), String> {
        validate_entry_path(path)?;
        if self.files.iter().any(|f| f.path == path) {
            return Err(format!("duplicate file path: {path:?}"));
        }
        self.files.push(FileEntry {
            path: path.to_owned(),
            data: data.to_vec(),
            mode,
            mtime_ns,
        });
        Ok(())
    }

    /// Queue a directory.
    ///
    /// # Errors
    ///
    /// Returns an error string on an invalid path.
    pub fn add_dir(
        &mut self,
        path: &str,
        mode: Option<u32>,
        mtime_ns: Option<u64>,
    ) -> Result<(), String> {
        validate_entry_path(path)?;
        self.dirs.push(DirEntry {
            path: path.to_owned(),
            mode,
            mtime_ns,
        });
        Ok(())
    }

    /// Pack the queued entries into an image.
    ///
    /// # Errors
    ///
    /// Same as [`create`].
    pub fn finish(self) -> Result<CreatedImage, String> {
        let options = CreateOptions {
            profile: self.profile,
        };
        create(&self.files, &self.dirs, &options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use limnifs_core::{
        parse_feature_flags_section, parse_manifest_header, parse_metadata_blob,
        parse_metadata_reference, ManifestCursor,
    };

    use crate::WasmImage;

    fn pseudo_random_bytes(seed: u64, count: usize) -> Vec<u8> {
        let mut state = seed;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            out.push(u8::try_from(state >> 56).expect("fits u8"));
        }
        out
    }

    fn file(path: &str, data: &[u8]) -> FileEntry {
        FileEntry {
            path: path.to_owned(),
            data: data.to_vec(),
            mode: None,
            mtime_ns: None,
        }
    }

    fn dir(path: &str) -> DirEntry {
        DirEntry {
            path: path.to_owned(),
            mode: None,
            mtime_ns: None,
        }
    }

    fn parse_json(s: &str) -> serde_json::Value {
        serde_json::from_str(s).expect("valid json")
    }

    const HELLO: &[u8] = b"hello from the wasm creator\n";
    const NOTES: &[u8] = b"nested notes\n";

    fn basic_file_set() -> (Vec<FileEntry>, Vec<DirEntry>, Vec<u8>) {
        let big = pseudo_random_bytes(0x00C0_FFEE, 300_000);
        let files = vec![
            file("hello.txt", HELLO),
            file("empty.txt", b""),
            file("nested/notes.txt", NOTES),
            file("nested/deep/big.bin", &big),
        ];
        let dirs = vec![dir("empty-dir")];
        (files, dirs, big)
    }

    #[test]
    fn create_round_trips_through_ops_and_reader() {
        let (files, dirs, big) = basic_file_set();
        let created = create(&files, &dirs, &CreateOptions::default()).expect("create");

        // list: sorted paths, kinds, sizes (root omitted).
        let listed =
            parse_json(&crate::ops::list(&created.manifest, &created.packed_slabs).expect("list"));
        let entries = listed.as_array().expect("array");
        let paths: Vec<&str> = entries
            .iter()
            .map(|e| e["path"].as_str().expect("path"))
            .collect();
        assert_eq!(
            paths,
            [
                "empty-dir",
                "empty.txt",
                "hello.txt",
                "nested",
                "nested/deep",
                "nested/deep/big.bin",
                "nested/notes.txt",
            ]
        );
        assert_eq!(entries[0]["kind"], "dir");
        assert_eq!(entries[1]["kind"], "file");
        assert_eq!(entries[1]["size"], 0);
        assert_eq!(entries[2]["size"], HELLO.len());
        assert_eq!(entries[3]["kind"], "dir");
        assert_eq!(entries[4]["kind"], "dir");
        assert_eq!(
            entries[5]["size"].as_u64().expect("size"),
            u64::try_from(big.len()).expect("fits u64")
        );
        assert_eq!(entries[6]["kind"], "file");

        // cat: byte-exact, including nested, multi-chunk, and empty.
        let cat = |path: &str| {
            crate::ops::cat(&created.manifest, &created.packed_slabs, path).expect("cat")
        };
        assert_eq!(cat("hello.txt"), HELLO);
        assert_eq!(cat("/hello.txt"), HELLO);
        assert_eq!(cat("empty.txt").len(), 0);
        assert_eq!(cat("nested/notes.txt"), NOTES);
        assert_eq!(cat("nested/deep/big.bin"), big);

        // verify: clean, recomputed root matches, every drop hashes.
        let verified = parse_json(
            &crate::ops::verify(&created.manifest, &created.packed_slabs).expect("verify"),
        );
        assert_eq!(verified["ok"], true, "verify: {verified}");
        assert_eq!(
            verified["merkle_root"].as_str().expect("root"),
            created.merkle_root
        );
        assert_eq!(verified["error"], serde_json::Value::Null);
        assert_eq!(verified["extra_bytes"], 0);
        assert!(
            verified["slabs"].as_u64().expect("slabs") >= 1,
            "big file is slab-backed"
        );
        assert!(
            verified["drops_verified"].as_u64().expect("drops") > 1,
            "the 300 KB file spans multiple chunks"
        );
        assert_eq!(
            verified["drops_failed"].as_array().expect("failed").len(),
            0
        );
        assert_eq!(
            verified["missing_drops"].as_array().expect("missing").len(),
            0
        );
        assert_eq!(
            verified["plaintext_bytes"].as_u64().expect("plaintext"),
            u64::try_from(big.len()).expect("fits u64")
        );

        // stats: tree accounting matches the entry set.
        let st = parse_json(
            &crate::ops::stats(&created.manifest, &created.packed_slabs).expect("stats"),
        );
        assert_eq!(
            st["merkle_root"].as_str().expect("root"),
            created.merkle_root
        );
        assert_eq!(st["regular_files"], 4);
        // root + empty-dir + nested + nested/deep
        assert_eq!(st["directories"], 4);
        assert_eq!(st["symlinks"], 0);
        assert_eq!(st["unresolved_drops"], 0);
        assert_eq!(st["inline_files"], 3);
        let logical = HELLO.len() + NOTES.len() + big.len();
        assert_eq!(
            st["logical_bytes"].as_u64().expect("logical"),
            u64::try_from(logical).expect("fits u64")
        );

        // The reader path accepts the created bytes directly.
        let slabs = WasmImage::unpack_slabs(&created.packed_slabs).expect("unpack");
        let img = WasmImage::from_slices(&created.manifest, slabs).expect("open");
        assert_eq!(img.merkle_root(), created.merkle_root);
        assert_eq!(
            img.read_file_bytes("nested/deep/big.bin").expect("read"),
            big
        );
        let stat = img.stat_entry("/nested/notes.txt").expect("stat");
        assert_eq!(stat.size, u64::try_from(NOTES.len()).expect("fits u64"));
        assert_eq!(stat.mtime_ns, DEFAULT_MTIME_NS);
        assert_eq!(stat.mode & 0o7777, DEFAULT_FILE_MODE);
        assert_eq!(stat.kind, "file");
    }

    #[test]
    fn create_is_deterministic_and_order_independent() {
        let (files, dirs, _big) = basic_file_set();
        let a = create(&files, &dirs, &CreateOptions::default()).expect("create a");
        let b = create(&files, &dirs, &CreateOptions::default()).expect("create b");
        assert_eq!(a, b, "repeated creates are byte-identical");

        // Reversing the input order changes nothing: entries are sorted.
        let mut reversed_files = files.clone();
        reversed_files.reverse();
        let mut reversed_dirs = dirs.clone();
        reversed_dirs.reverse();
        let c =
            create(&reversed_files, &reversed_dirs, &CreateOptions::default()).expect("create c");
        assert_eq!(a.manifest, c.manifest);
        assert_eq!(a.packed_slabs, c.packed_slabs);
        assert_eq!(a.merkle_root, c.merkle_root);

        // The builder produces the same bytes as the one-shot function.
        let mut builder = Builder::new(None).expect("builder");
        for f in &files {
            builder
                .add_file(&f.path, &f.data, f.mode, f.mtime_ns)
                .expect("add file");
        }
        for d in &dirs {
            builder
                .add_dir(&d.path, d.mode, d.mtime_ns)
                .expect("add dir");
        }
        let built = builder.finish().expect("finish");
        assert_eq!(a, built);

        // The balanced profile round-trips too and stays deterministic.
        let opts = CreateOptions {
            profile: PROFILE_BALANCED.to_owned(),
        };
        let b1 = create(&files, &dirs, &opts).expect("balanced a");
        let b2 = create(&files, &dirs, &opts).expect("balanced b");
        assert_eq!(b1, b2, "balanced profile is deterministic");
        let verified =
            parse_json(&crate::ops::verify(&b1.manifest, &b1.packed_slabs).expect("verify"));
        assert_eq!(verified["ok"], true, "balanced verify: {verified}");
        assert_eq!(
            crate::ops::cat(&b1.manifest, &b1.packed_slabs, "nested/deep/big.bin")
                .expect("balanced cat"),
            files
                .iter()
                .find(|f| f.path == "nested/deep/big.bin")
                .expect("big entry")
                .data
        );
    }

    #[test]
    fn create_empty_set_is_a_root_only_image() {
        let created = create(&[], &[], &CreateOptions::default()).expect("empty create");
        assert_eq!(created.packed_slabs, [0, 0, 0, 0], "zero-slab bundle");
        let listed =
            parse_json(&crate::ops::list(&created.manifest, &created.packed_slabs).expect("list"));
        assert_eq!(listed, serde_json::json!([]));

        let verified = parse_json(
            &crate::ops::verify(&created.manifest, &created.packed_slabs).expect("verify"),
        );
        assert_eq!(verified["ok"], true, "verify: {verified}");
        assert_eq!(verified["slabs"], 0);
        assert_eq!(verified["drops_verified"], 0);

        let st = parse_json(
            &crate::ops::stats(&created.manifest, &created.packed_slabs).expect("stats"),
        );
        assert_eq!(st["regular_files"], 0);
        assert_eq!(st["directories"], 1);
        assert_eq!(st["logical_bytes"], 0);
        assert_eq!(st["slabs"], 0);

        assert!(crate::ops::cat(&created.manifest, &created.packed_slabs, "missing").is_err());

        let slabs = WasmImage::unpack_slabs(&created.packed_slabs).expect("unpack");
        assert_eq!(slabs.len(), 0);
        let img = WasmImage::from_slices(&created.manifest, slabs).expect("open empty");
        assert_eq!(img.merkle_root(), created.merkle_root);
    }

    #[test]
    fn create_honors_mode_and_mtime_and_defaults() {
        let files = vec![
            FileEntry {
                path: "exec.sh".into(),
                data: b"#!/bin/sh\n".to_vec(),
                mode: Some(0o755),
                mtime_ns: Some(42),
            },
            file("plain.txt", b"plain"),
        ];
        let dirs = vec![DirEntry {
            path: "private".into(),
            mode: Some(0o700),
            mtime_ns: Some(7),
        }];
        let created = create(&files, &dirs, &CreateOptions::default()).expect("create");
        let slabs = WasmImage::unpack_slabs(&created.packed_slabs).expect("unpack");
        let img = WasmImage::from_slices(&created.manifest, slabs).expect("open");

        let exec = img.stat_entry("exec.sh").expect("exec stat");
        assert_eq!(exec.mode & 0o7777, 0o755);
        assert_eq!(exec.mtime_ns, 42);
        let plain = img.stat_entry("plain.txt").expect("plain stat");
        assert_eq!(plain.mode & 0o7777, DEFAULT_FILE_MODE);
        assert_eq!(plain.mtime_ns, DEFAULT_MTIME_NS);
        let private = img.stat_entry("private").expect("dir stat");
        assert_eq!(private.mode & 0o7777, 0o700);
        assert_eq!(private.mtime_ns, 7);
        assert_eq!(private.kind, "dir");

        // Implicit parents and the root keep the fixed defaults.
        let entries = img.entries().expect("entries");
        for entry in entries {
            if entry.path.is_empty() {
                assert_eq!(entry.kind, "dir");
                assert_eq!(entry.mtime_ns, DEFAULT_MTIME_NS);
                assert_eq!(entry.mode & 0o7777, DEFAULT_DIR_MODE);
            }
        }

        // Implicit parent created by a nested file path.
        let created = create(
            &[file("implicit/child.txt", b"x")],
            &[],
            &CreateOptions::default(),
        )
        .expect("create implicit");
        let slabs = WasmImage::unpack_slabs(&created.packed_slabs).expect("unpack");
        let img = WasmImage::from_slices(&created.manifest, slabs).expect("open implicit");
        let parent = img.stat_entry("implicit").expect("implicit parent");
        assert_eq!(parent.kind, "dir");
        assert_eq!(parent.mtime_ns, DEFAULT_MTIME_NS);
        assert_eq!(parent.mode & 0o7777, DEFAULT_DIR_MODE);

        // The metadata blob carries the fixed default mtime too.
        let mut cursor = ManifestCursor::new(&created.manifest);
        parse_manifest_header(&mut cursor).expect("header");
        parse_feature_flags_section(&mut cursor).expect("flags");
        let meta_ref = parse_metadata_reference(&mut cursor).expect("meta");
        let inline = meta_ref.inline_metadata.as_ref().expect("inline");
        let mut blob_cursor = ManifestCursor::new(inline);
        let blob = parse_metadata_blob(&mut blob_cursor).expect("blob");
        assert!(blob.inodes.iter().all(|i| i.mtime_ns == DEFAULT_MTIME_NS));
    }

    #[test]
    fn create_rejects_bad_inputs() {
        // Unknown profile.
        let bad = CreateOptions {
            profile: "max-ratio".to_owned(),
        };
        let err = create(&[], &[], &bad).expect_err("unknown profile");
        assert!(err.contains("unknown create profile"), "{err}");
        assert!(err.contains(PROFILE_MAX_SPEED), "{err}");
        assert!(Builder::new(Some("nope".to_owned())).is_err());

        // Profiles list.
        assert_eq!(profiles(), [PROFILE_MAX_SPEED, PROFILE_BALANCED]);

        // Bad paths (builder fails eagerly; create fails at pack time).
        let mut builder = Builder::new(None).expect("builder");
        for path in [
            "",
            "/abs",
            "trailing/",
            "a/../b",
            "a//b",
            "a\\b",
            "a\0b",
            "./a",
        ] {
            assert!(
                builder.add_file(path, b"x", None, None).is_err(),
                "path {path:?} must be rejected"
            );
            assert!(
                builder.add_dir(path, None, None).is_err(),
                "dir {path:?} must be rejected"
            );
        }
        let bad_files = vec![file("/abs", b"x")];
        assert!(create(&bad_files, &[], &CreateOptions::default()).is_err());

        // Duplicate file paths.
        let mut builder = Builder::new(None).expect("builder");
        builder
            .add_file("a.txt", b"one", None, None)
            .expect("first");
        let err = builder
            .add_file("a.txt", b"two", None, None)
            .expect_err("duplicate");
        assert!(err.contains("duplicate file path"), "{err}");
        let dup = vec![file("a.txt", b"one"), file("a.txt", b"two")];
        assert!(create(&dup, &[], &CreateOptions::default()).is_err());

        // File/directory conflicts.
        let direct = vec![file("x.txt", b"x")];
        assert!(create(&direct, &[dir("x.txt")], &CreateOptions::default()).is_err());
        let conflict = vec![file("a", b"x"), file("a/b", b"y")];
        assert!(create(&conflict, &[], &CreateOptions::default()).is_err());

        // Metadata over the inline ceiling: 260 x 4 KiB of incompressible
        // inline data (~1.06 MiB) externalizes the metadata sidecar, which
        // the wasm image shape cannot carry — the creator must say so.
        let mut bulky = Vec::new();
        for i in 0..260u32 {
            bulky.push(file(
                &format!("f{i:04}.bin"),
                &pseudo_random_bytes(u64::from(i) + 1, 4096),
            ));
        }
        let err = create(&bulky, &[], &CreateOptions::default()).expect_err("metadata ceiling");
        assert!(err.contains("inline ceiling"), "{err}");
    }
}
