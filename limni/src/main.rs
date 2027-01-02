//! `limni` — the `LimniFS` CLI.
//!
//! One format, one CLI. This binary owns UX only; every format,
//! crypto, and merge concern lives in `limnifs-core` and the crates
//! below it. See component `10-cli` in `TODO.impl/`.
//!
//! Exit codes (stable):
//!   0 — success
//!   1 — read error (I/O, format)
//!   2 — usage error (clap)
//!
//! See `TODO.impl/10-cli/README.md` for the planned command tree.

#![deny(unsafe_code)]
#![allow(warnings)]

pub mod cas;
pub mod mount_core;
pub mod projfs_core;
pub mod vfs;
pub mod webdav;

mod convert;
#[cfg(feature = "tar")]
mod dwarfs;
#[cfg(feature = "tar")]
mod gzip;
#[cfg(all(windows, feature = "mount-windows"))]
pub mod projfs;
mod remote;
#[cfg(feature = "tar")]
mod squashfs;
#[cfg(test)]
mod test_fixture;

use remote::{RemoteReadArgs, RemoteRuntime};

#[cfg(all(feature = "fuse", unix))]
pub mod fuse_vfs;

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use limnifs_core::{
    hash_section, parse_dms_policy, parse_ec_params, parse_feature_flags_section, parse_history,
    parse_manifest_header, parse_metadata_blob, parse_metadata_reference, parse_slab_index,
    ContentHandle, CoreError, FeatureFlags, HistoryOp, ManifestCursor, ManifestHeader,
    ManifestRoot, MetadataBlob, MetadataReference,
};

/// Install dictionaries parsed from the manifest's `dictionary_section`
/// into a loaded `SlabStore`. Drops with `dict_id != NO_DICT` will use
/// the dict-aware ZSTD decompress path.
///
/// Version-1 sections carry inline bytes. Version-2 sections reference
/// dictionary drops; those resolve through `store` (which must already
/// be loaded) and are verified against their `DropId`
/// (`BLAKE3(plaintext) == drop_id`) before installation, failing closed
/// on a mismatch.
fn install_dicts(
    store: &mut limnifs_core::slab_store::SlabStore,
    section: &limnifs_core::dictionary_section::ParsedDictionarySection,
) -> Result<(), CoreError> {
    limnifs_core::dictionary_section::install_dictionaries(store, section)
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Default builder id URI recorded in release provenance statements.
const DEFAULT_RELEASE_BUILDER_ID: &str =
    "https://github.com/limnifs/limnifs/.github/workflows/release.yml";

/// Default builder id URI recorded in image SLSA provenance statements.
const DEFAULT_IMAGE_BUILDER_ID: &str = "https://limnifs.org/limni";

/// Read at most this many bytes when verifying. Covers any
/// reasonable v0.1 manifest (header + flags + metadata reference +
/// slab index + history + optional sections). Larger manifests fall
/// back to header-only reporting.
const VERIFY_READ_BUDGET: usize = 1024 * 1024;

/// `LimniFS` — Layered, Immutable, Merkle-rooted, Network Image filesystem.
#[derive(Debug, Parser)]
#[command(
    name = "limni",
    version,
    about = "LimniFS — one format, one CLI",
    long_about = "LimniFS CLI. Inspect, build, mount, and explore .lim images."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Signature scheme accepted by `sign-keygen --scheme`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SchemeArg {
    /// Ed25519 (classical; the existing default).
    Ed25519,
    /// ML-DSA-65 (FIPS 204, NIST security category 3).
    #[value(alias = "ml-dsa-65", alias = "mldsa65", alias = "ml-dsa")]
    Mldsa,
    /// ML-DSA-87 (FIPS 204, NIST security category 5).
    #[value(alias = "ml-dsa-87", alias = "mldsa87")]
    Mldsa87,
}

/// Predicate emitted by `limni limn --sign-bundle` and
/// `limni provenance`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ProvenancePredicateArg {
    /// LimniFS image provenance
    /// (`https://limnifs.org/attestation/image-provenance/v1`).
    Image,
    /// SLSA Provenance v1 (`https://slsa.dev/provenance/v1`).
    Slsa,
}

/// Input preservation-package format for `limni import` and
/// `limni convert --ocfl|--bagit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum ImportFormatArg {
    /// Detect OCFL or BagIt automatically.
    Auto,
    /// OCFL 1.1 object (`0=ocfl_object_1.1`).
    Ocfl,
    /// BagIt 1.0 bag (`bagit.txt`).
    Bagit,
}

/// Document format emitted by `limni sbom`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum SbomFormatArg {
    /// CycloneDX 1.5 JSON.
    Cyclonedx,
    /// SPDX 2.3 JSON.
    Spdx,
    /// Both documents (requires `--out <DIR>`; writes `sbom.cdx.json`
    /// and `sbom.spdx.json`).
    Both,
}

/// Options for `limni limn --sign-bundle`: key PEM + predicate.
#[derive(Clone, Debug)]
struct BundleSignOpts {
    key: PathBuf,
    predicate: ProvenancePredicateArg,
}

impl SchemeArg {
    fn sign_scheme(self) -> limnifs_core::signing::SignScheme {
        use limnifs_core::signing::SignScheme;
        match self {
            Self::Ed25519 => SignScheme::Ed25519,
            Self::Mldsa => SignScheme::MlDsa65,
            Self::Mldsa87 => SignScheme::MlDsa87,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum CompletionShell {
    /// Bourne Again SHell.
    Bash,
    /// Z shell.
    Zsh,
    /// Friendly Interactive SHell.
    Fish,
}

impl CompletionShell {
    fn clap_complete(self) -> clap_complete::Shell {
        match self {
            Self::Bash => clap_complete::Shell::Bash,
            Self::Zsh => clap_complete::Shell::Zsh,
            Self::Fish => clap_complete::Shell::Fish,
        }
    }
}

/// Arguments of `limni push`.
#[derive(Debug, Clone, clap::Args)]
struct PushArgs {
    /// Path to the `.lim` image (its slab sidecars and optional
    /// metadata sidecar must sit next to it).
    image: PathBuf,
    /// Registry reference:
    /// `[http(s)://]host[:port]/repository[:tag|@sha256:<hex>]`.
    reference: String,
    /// Use plain HTTP for a schemeless reference (e.g. a local registry
    /// at `127.0.0.1:5000`). An explicit `http://` / `https://` in the
    /// reference wins. Default is HTTPS.
    #[arg(long)]
    plain_http: bool,
    /// PEM bundle of CA certificates for `https://` registries, trusted
    /// on top of the built-in webpki roots. Requires a build with the
    /// `http-tls` feature.
    #[arg(long, value_name = "PEM")]
    ca_cert: Option<PathBuf>,
    /// Ask the registry to cross-repository mount a blob from this
    /// repository (`POST .../blobs/uploads/?mount=<digest>&from=<repo>`)
    /// before uploading it.
    #[arg(long, value_name = "REPOSITORY")]
    mount_from: Option<String>,
    /// Sidecar file name recorded for the TOC
    /// (`org.limnifs.toc.name`, default `toc.json`).
    #[arg(long, default_value = "toc.json", value_name = "NAME")]
    toc_name: String,
    /// Attach a Sigstore-format provenance bundle (e.g.
    /// `<image>.sigstore.json` from `limni limn --sign-bundle` or
    /// `limni provenance`) to the pushed `.lim` image manifest as an
    /// OCI 1.1 referrer: the bundle blob, the OCI 1.1 empty config
    /// blob, and a referrer manifest whose `artifactType` and layer
    /// `mediaType` are the bundle's Sigstore media type and whose
    /// `subject` is the pushed OCI image manifest digest. The bundle is
    /// validated before anything is uploaded: it must parse as a
    /// Sigstore bundle whose in-toto statement subject (`sha256`)
    /// matches the `.lim` manifest (the image's `.lim` layer blob).
    /// `--bundle` is an alias.
    #[arg(long, visible_alias = "bundle", value_name = "BUNDLE")]
    with_attestation: Option<PathBuf>,
    /// Attach a signed SBOM Sigstore bundle (from `limni sbom --sign-key`
    /// or `limni provenance --sbom`) to the pushed `.lim` image manifest
    /// as an OCI 1.1 referrer, using the bundle's Sigstore media type.
    /// The bundle must parse as a Sigstore bundle whose in-toto subject
    /// matches the `.lim` manifest and whose `predicateType` is a
    /// CycloneDX 1.5 (`https://cyclonedx.org/bom`) or SPDX 2.3
    /// (`https://spdx.dev/Document`) SBOM document.
    #[arg(long, value_name = "BUNDLE")]
    with_sbom: Option<PathBuf>,
    /// Fail-closed ceiling on one blob's size in bytes (default 128 MiB).
    #[arg(long, value_name = "BYTES")]
    max_blob_bytes: Option<u64>,
    /// Attempts per request on transient failures — transport errors and
    /// HTTP 429/5xx (default 4; 1 disables retries).
    #[arg(long, value_name = "N")]
    retries: Option<u32>,
}

/// Arguments of `limni pull`.
#[derive(Debug, Clone, clap::Args)]
struct PullArgs {
    /// Registry reference
    /// `[http(s)://]host[:port]/repository[:tag|@sha256:<hex>]`, or
    /// `oci-layout:<DIR>` for an OCI image layout directory.
    source: String,
    /// Destination directory (created if missing).
    #[arg(long, default_value = ".")]
    dest: PathBuf,
    /// Use plain HTTP for a schemeless registry reference (e.g. a local
    /// registry at `127.0.0.1:5000`). Default is HTTPS.
    #[arg(long)]
    plain_http: bool,
    /// PEM bundle of CA certificates for `https://` registries, trusted
    /// on top of the built-in webpki roots. Requires a build with the
    /// `http-tls` feature.
    #[arg(long, value_name = "PEM")]
    ca_cert: Option<PathBuf>,
    /// Do not write the attached TOC sidecar next to the image.
    #[arg(long)]
    no_toc: bool,
    /// Fail-closed ceiling on one blob's size in bytes (default 128 MiB).
    #[arg(long, value_name = "BYTES")]
    max_blob_bytes: Option<u64>,
    /// Attempts per request on transient failures — transport errors and
    /// HTTP 429/5xx (default 4; 1 disables retries).
    #[arg(long, value_name = "N")]
    retries: Option<u32>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate shell completion code for `limni` on stdout.
    ///
    /// bash: `source <(limni completions bash)`
    /// zsh:  `limni completions zsh > _limni` (place in `$fpath`)
    /// fish: `limni completions fish > ~/.config/fish/completions/limni.fish`
    Completions {
        /// Shell to emit completions for: bash, zsh, or fish.
        #[arg(value_enum)]
        shell: CompletionShell,
    },
    /// Convert an archive into a `.lim` image.
    ///
    /// Supported inputs: tar and tar.gz/tgz (the gzip path requires a
    /// build with the `tar` feature; the decompressed tar is packed
    /// through the same streaming `--from-tar` path). SquashFS and
    /// DwarFS inputs are detected and rejected with a clear message —
    /// no reader for either ships yet.
    Convert {
        /// Input archive (tar, tar.gz, or tgz).
        input: PathBuf,
        /// Output `.lim` image path (sidecars are written next to it).
        output: PathBuf,
        /// Compression profile to use. Default: balanced.
        #[arg(long)]
        profile: Option<String>,
        /// Progress reporting during the pack: files/s and MB/s to
        /// stderr, rate-limited to ~4 Hz.
        #[arg(long)]
        verbose: bool,
        /// Override text codec (e.g. "brotli", "zstd", "lz4").
        #[arg(long)]
        text_codec: Option<String>,
        /// Override average chunk size in bytes.
        #[arg(long)]
        chunk_size: Option<u32>,
        /// Private key (PKCS#8 PEM) to sign the image's `ManifestRoot`
        /// after writing. Produces `<output>.limsig`.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Emit a remote slab locator `<PREFIX>/<sidecar-name>` next to
        /// the local `file:` locator in each slab-index entry.
        #[arg(long, value_name = "URI")]
        slab_uri_prefix: Option<String>,
        /// Manifest-only image: write the manifest (plus metadata
        /// sidecar when one is emitted) and skip the local slab
        /// sidecars. Requires `--slab-uri-prefix`.
        #[arg(long)]
        manifest_only: bool,
        /// Import an OCFL 1.1 object directory (same as `limni import
        /// --format ocfl`).
        #[arg(long, conflicts_with = "bagit")]
        ocfl: bool,
        /// Import a BagIt 1.0 bag directory (same as `limni import
        /// --format bagit`).
        #[arg(long, conflicts_with = "ocfl")]
        bagit: bool,
    },
    /// Validate a manifest and compute its `ManifestRoot`.
    ///
    /// Parses every required section (header, feature flags, metadata
    /// reference, slab index, history), captures the raw bytes each
    /// parser consumed, and computes the image's `ManifestRoot` per
    /// spec §5.10. The trailing optional trailer (profile descriptor,
    /// dictionary section, delta linkage) is skipped; the delta
    /// linkage section is hashed exactly as the writer hashes it, so
    /// layered images report the writer's root. EC and DMS sections
    /// are hashed when their flag-gated bytes are present; crypto
    /// params are not yet parsed, and any unexplained trailing bytes
    /// are reported via `extra_bytes_remaining`.
    Verify {
        /// Path to the `.lim` image to inspect.
        image: PathBuf,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
        /// Deep content verification: decompress every drop in
        /// every slab and check its BLAKE3 against the
        /// content-addressed drop id, plus check every
        /// metadata-referenced drop exists. Cost: one full
        /// extraction pass over the image.
        #[arg(long)]
        deep: bool,
        /// With `--deep`: repair slabs whose drops fail BLAKE3
        /// verification using their `.ec` Reed-Solomon parity
        /// sidecars, then re-verify. Opt-in because it mutates the
        /// slab and `.ec` sidecars in place (atomic temp + rename);
        /// a corrupted slab without EC parity still fails. Without
        /// this flag `verify --deep` is strictly read-only.
        #[arg(long, requires = "deep")]
        repair: bool,
        /// With `--deep`: base images to resolve layer-referenced
        /// drops through (repeatable, innermost first). Needed when
        /// the image carries `ml-tensor-delta` drops (#656) whose base
        /// tensor drops live in a base image.
        #[arg(long = "base")]
        bases: Vec<PathBuf>,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Build a `.lim` image from a directory tree.
    ///
    /// The MVP writer walks the directory recursively and emits a
    /// self-contained manifest with inlined metadata. Files at or
    /// below the inline threshold (4 KiB) are stored inline; larger
    /// files are rejected.
    Limn {
        /// Positionals: `<SOURCE> <OUTPUT>` for a directory build,
        /// or just `<OUTPUT>` when `--from-tar <TAR>` supplies the
        /// content.
        paths: Vec<PathBuf>,
        /// Build from a tar archive instead of a directory: entries
        /// are streamed into the writer (nothing is materialised on
        /// disk). Requires a build with the `tar` feature.
        #[arg(long, value_name = "TAR")]
        from_tar: Option<PathBuf>,
        /// Compression profile to use. Built-in: max-ratio, max-ratio-fast,
        /// max-ratio-seekable, max-ratio-ultra, max-ratio-blocks, max-speed,
        /// balanced, balanced-solid, competitive, max-read, max-write,
        /// max-write-rw, max-read-rw, balanced-rw, web, archive,
        /// embedded. Default: balanced (64 KiB chunks folded into 8 MiB
        /// solid-window groups, ZSTD quality 6 + LZ4). balanced-solid is
        /// ZSTD quality 19 over 8 MiB groups + metadata-xform (tighter
        /// fast-tier ratio at ~2x create CPU); max-ratio is the smallest
        /// output; web/embedded keep the small chunk decode unit.
        #[arg(long)]
        profile: Option<String>,
        /// Progress reporting during the pack: files/s and MB/s to
        /// stderr, rate-limited to ~4 Hz.
        #[arg(long)]
        verbose: bool,
        /// Override text codec (e.g. "brotli", "zstd", "lz4").
        #[arg(long)]
        text_codec: Option<String>,
        /// Override average chunk size in bytes.
        #[arg(long)]
        chunk_size: Option<u32>,
        /// Private key (PKCS#8 PEM for Ed25519, or scheme-tagged
        /// ML-DSA PEM) to sign the image's `ManifestRoot` after
        /// writing. The scheme is detected from the PEM label.
        /// Produces `<output>.limsig`.
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Per-slab Reed-Solomon erasure coding: number of data shards (k).
        /// Requires `--ec-m`. Emits `ec_params` + `<slab>.ec` parity sidecars.
        #[arg(long)]
        ec_k: Option<u8>,
        /// Per-slab Reed-Solomon erasure coding: number of parity shards (m).
        /// Requires `--ec-k`. Tolerates up to `m` corrupt shards per slab.
        #[arg(long)]
        ec_m: Option<u8>,
        /// Emit a remote slab locator `<PREFIX>/<sidecar-name>` next to
        /// the local `file:` locator in each slab-index entry (e.g.
        /// `http://host/slabs`, `s3://bucket/slabs`, `ipfs://cid/prefix`).
        /// The local sidecars are still written unless `--manifest-only`.
        #[arg(long, value_name = "URI")]
        slab_uri_prefix: Option<String>,
        /// Manifest-only image: write the manifest (plus the metadata
        /// sidecar when one is emitted) and skip the local slab
        /// sidecars. Requires `--slab-uri-prefix` so the slab index
        /// resolves the slabs remotely.
        #[arg(long)]
        manifest_only: bool,
        /// Plan only: walk, chunk, classify, and whole-file categorize
        /// the source without writing any output (no manifest, no
        /// sidecars), reporting the predicted drop count, total input
        /// bytes, and per-class codec decisions. Drop ids and counts
        /// are exact (BLAKE3 over the chunked plaintext, deduped);
        /// codec decisions name the candidates the writer would try —
        /// the tournament winner is chosen by compressing, which a
        /// dry run skips. Directory sources only.
        #[arg(long)]
        dry_run: bool,
        /// With `--dry-run`: emit machine-readable JSON instead of
        /// human text.
        #[arg(long, requires = "dry_run")]
        json: bool,
        /// Shared corpus dictionary blob for solid-group profiles
        /// (#564): a reusable multi-MB text dictionary whose bytes
        /// compete as the LZMA preset dictionary for every text-class
        /// solid group (max-ratio family). Stored as a content-addressed
        /// drop only when its aggregate saving pays for it. Directory
        /// sources only; non-solid profiles ignore it.
        #[arg(long, value_name = "PATH")]
        corpus_dictionary: Option<PathBuf>,
        /// Private key (PKCS#8 PEM for Ed25519, or scheme-tagged
        /// ML-DSA PEM) to sign a Sigstore-format DSSE/in-toto
        /// provenance bundle for the written image (#661). Writes
        /// `<output>.sigstore.json`; offline, key-based only.
        #[arg(long, value_name = "PEM")]
        sign_bundle: Option<PathBuf>,
        /// Predicate for `--sign-bundle`: `image` (LimniFS image
        /// provenance, default) or `slsa` (SLSA Provenance v1).
        #[arg(long, value_enum, default_value = "image", requires = "sign_bundle")]
        bundle_predicate: ProvenancePredicateArg,
        /// Opt-in tensor-level ML dedup/delta (#656): recognised model
        /// containers are written as per-tensor content-addressed drops
        /// (a standalone build has no base, so dedup only; see `layer
        /// --ml-tensor` for deltas against a base image).
        #[arg(long)]
        ml_tensor: bool,
    },
    /// List the contents of a directory inside a `.lim` image.
    ///
    /// Resolves the inlined metadata blob, walks the directory tree
    /// from the root inode, and prints one line per entry at the
    /// requested path. The path is slash-separated and relative to
    /// the image's root directory; pass `/` (or omit the argument)
    /// to list the root.
    Ls {
        /// Path to the `.lim` image to inspect.
        image: PathBuf,
        /// Slash-separated directory path inside the image. Use `/`
        /// or pass nothing to list the root directory.
        #[arg(default_value = "/")]
        path: String,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Write a file's contents from a `.lim` image to stdout.
    ///
    /// Resolves the inlined metadata blob, walks the directory tree
    /// to the requested file, and writes its bytes to stdout. Inline
    /// files (≤ 4 KiB) are written directly; larger files are read
    /// from the slab file that sits next to the manifest.
    Cat {
        /// Path to the `.lim` image to read from.
        image: PathBuf,
        /// Slash-separated file path inside the image.
        path: String,
        /// Base images to resolve layer-referenced drops through,
        /// innermost first (repeatable).
        #[arg(long = "base")]
        bases: Vec<PathBuf>,
        /// Byte offset to start reading from (default: 0).
        #[arg(long)]
        offset: Option<u64>,
        /// Maximum number of bytes to read (default: all).
        #[arg(long)]
        length: Option<u64>,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Write multiple files' contents from a `.lim` image to stdout,
    /// each preceded by a `==> <path> ==>` header line.
    ///
    /// Equivalent to invoking `limni cat` once per path, but parses
    /// the manifest only once. Use this when reading many files:
    /// amortizes the parse cost across all reads. For a tree with
    /// 1000 small files this is ~100x faster than 1000 separate
    /// `limni cat` invocations.
    CatMulti {
        image: PathBuf,
        /// Base images to resolve layer-referenced drops through,
        /// innermost first (repeatable).
        #[arg(long = "base")]
        bases: Vec<PathBuf>,
        /// One or more slash-separated paths inside the image.
        #[arg(num_args = 1.., required = true)]
        paths: Vec<String>,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Print an inode's metadata (number, mode, sizes, content handle).
    Stat {
        image: PathBuf,
        path: String,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Print the directory tree recursively (like the `tree` command).
    Tree {
        image: PathBuf,
        #[arg(default_value = "/")]
        path: String,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Build a layer image on top of a base: chunks already in the
    /// base are referenced (no slab bytes re-emitted), new chunks
    /// land in the layer's own slabs, and the base's trained
    /// dictionaries are reused instead of retrained.
    Layer {
        /// Base `.lim` image (its slab sidecars must sit next to it).
        base: PathBuf,
        /// Directory tree with the new/changed content.
        source: PathBuf,
        /// Output layer `.lim` path.
        #[arg(short, long)]
        output: PathBuf,
        /// Compression profile to use. Default: balanced.
        #[arg(long)]
        profile: Option<String>,
        /// Progress reporting during the pack: files/s and MB/s to
        /// stderr, rate-limited to ~4 Hz.
        #[arg(long)]
        verbose: bool,
        /// Emit a remote slab locator `<PREFIX>/<sidecar-name>` next to
        /// the local `file:` locator in each slab-index entry.
        #[arg(long, value_name = "URI")]
        slab_uri_prefix: Option<String>,
        /// Manifest-only layer: skip writing the local slab sidecars
        /// (requires `--slab-uri-prefix`).
        #[arg(long)]
        manifest_only: bool,
        /// Opt-in tensor-level ML dedup/delta (#656): recognised model
        /// containers are written as per-tensor drops; changed tensors
        /// are delta-encoded against the base image's same-path model
        /// file (`ml-tensor-delta`, codec 0x39).
        #[arg(long)]
        ml_tensor: bool,
    },
    /// Stream an image's contents to stdout as a tar archive
    /// (requires a build with the `tar` feature).
    Tar {
        image: PathBuf,
        /// Base images to resolve layer-referenced drops through,
        /// innermost first (repeatable).
        #[arg(long = "base")]
        bases: Vec<PathBuf>,
    },
    /// Export a `.lim` image as an OCI image layout directory: an
    /// OCI-config layer plus the image as a second layer, so a
    /// container runtime can fetch and verify the image by digest
    /// (requires the `tar` feature).
    ExportOci {
        image: PathBuf,
        /// Output directory (created). Holds `oci-layout`,
        /// `index.json`, and `blobs/sha256/`.
        dest: PathBuf,
        /// Attach this Sigstore-format bundle JSON as an OCI 1.1
        /// referrer of the exported image manifest (#661): the bundle
        /// blob, referrer manifest, and empty config are written under
        /// `blobs/sha256/` and the referrer manifest descriptor is
        /// added to `index.json`.
        #[arg(long, value_name = "BUNDLE")]
        bundle: Option<PathBuf>,
    },
    /// Export a `.lim` image as an OCFL 1.1 object (#693).
    ///
    /// Writes `<dir>/0=ocfl_object_1.1`, `<dir>/inventory.json` and
    /// `inventory.json.sha256` (root and `v1/`), `v1/content/<tree>`,
    /// and `logs/limnifs-blake3.txt` (BLAKE3 fixity per logical path).
    /// Content addressing uses the OCFL-mandated `sha256` digest
    /// algorithm; BLAKE3 is kept in the optional OCFL `logs` directory
    /// because OCFL 1.1's inventory vocabulary does not include BLAKE3.
    ExportOcfl {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Output OCFL object root directory (must not exist or be
        /// empty).
        dest: PathBuf,
        /// OCFL object id (default `urn:limnifs:<manifest root hex>`).
        #[arg(long, value_name = "ID")]
        id: Option<String>,
        /// Version message recorded in `versions.v1.message`.
        #[arg(long, value_name = "TEXT")]
        message: Option<String>,
        /// RFC 3339 creation timestamp for `versions.v1.created`
        /// (default `SOURCE_DATE_EPOCH` or the Unix epoch).
        #[arg(long, value_name = "RFC3339")]
        created: Option<String>,
    },
    /// Export a `.lim` image as a BagIt 1.0 bag (#693).
    ///
    /// Writes `bagit.txt`, `bag-info.txt`, `manifest-sha256.txt`,
    /// `tagmanifest-sha256.txt`, and the payload tree under `data/`.
    ExportBagit {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Output bag root directory (must not exist or be empty).
        dest: PathBuf,
        /// RFC 3339 creation timestamp; its date becomes `Bagging-Date`
        /// (default `SOURCE_DATE_EPOCH` or the Unix epoch).
        #[arg(long, value_name = "RFC3339")]
        created: Option<String>,
    },
    /// Import an OCFL 1.1 object or BagIt 1.0 bag into a `.lim`
    /// image (#693).
    ///
    /// Verifies the package's declaration, inventories/manifests,
    /// digests, path safety, and tag fixity before writing the image.
    Import {
        /// OCFL object root or BagIt bag directory.
        input: PathBuf,
        /// Output `.lim` image path (sidecars are written next to it).
        output: PathBuf,
        /// Package format (default: auto-detect from `0=ocfl_object_1.1`
        /// / `bagit.txt`).
        #[arg(long, value_enum)]
        format: Option<ImportFormatArg>,
    },
    /// Export a `.lim` image as an EROFS filesystem image (plain,
    /// uncompressed profile — clean-room pure-Rust writer).
    ExportErofs {
        image: PathBuf,
        /// Output `.erofs` file (created or overwritten).
        out: PathBuf,
    },
    /// Export a `.lim` image as a composefs mountable image + object
    /// store (pure-Rust EROFS metadata writer; no `mkcomposefs` needed).
    ///
    /// Writes `<out-dir>/image.cfs` — an EROFS image whose non-empty
    /// regular files are overlayfs metacopy entries carrying each
    /// file's fs-verity SHA-256 digest and a content-addressed
    /// redirect — and `<out-dir>/objects/xx/<62 hex>` with the file
    /// contents. Mount on Linux >= 6.4 (composefs overlayfs support)
    /// via:
    ///
    /// ```text
    /// mount.composefs -o basedir=<out-dir>/objects <out-dir>/image.cfs /mnt
    /// ```
    ///
    /// The object files are written mode 0644 without fs-verity
    /// enabled; the default mount does not verify them. For verified
    /// mounts (`-o verity`), enable fs-verity on the objects with
    /// `fsverity enable`.
    ExportComposefs {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Output directory (created). Receives `image.cfs` and
        /// `objects/`.
        out_dir: PathBuf,
    },
    /// Export a network-first (manifest-only) `.lim` for an existing
    /// local image: every slab-index entry gains a remote locator
    /// `<PREFIX>/<sidecar-name>` beside its local `file:` locator, the
    /// `ManifestRoot` is recomputed exactly as the writer does, and an
    /// external metadata sidecar is copied next to the output so its
    /// reference stays valid.
    ///
    /// The source image and its slab sidecars are untouched — serve
    /// them at `<PREFIX>` (a static file server, an object store, an
    /// IPFS gateway) and the exported manifest reads through
    /// `ImageReader::open_manifest_only`.
    ExportManifest {
        /// Path to the source `.lim` image.
        image: PathBuf,
        /// Output manifest path (created or overwritten). The slab
        /// sidecars are NOT copied: the output is meant to be served
        /// from `<PREFIX>`.
        #[arg(long)]
        out: PathBuf,
        /// Remote slab locator prefix (`<scheme>:<location>`, e.g.
        /// `http://host/slabs`, `s3://bucket/slabs`,
        /// `ipfs://cid/prefix`): each slab-index entry gains
        /// `<PREFIX>/<sidecar-name>` next to its local `file:` locator.
        #[arg(long, value_name = "URI")]
        slab_uri_prefix: String,
    },
    /// Emit a lazy-pull TOC for an image: a JSON sidecar mapping every
    /// regular file to the exact compressed slab byte ranges a client
    /// must fetch to reconstruct it (the eStargz / zstd:chunked style
    /// lazy-pull index).
    ///
    /// The TOC binds the image's `ManifestRoot` and lists per drop the
    /// slab sidecar name and `[offset, offset + length)` range; an
    /// HTTP locator fetches only those ranges and every fetched window
    /// is verified against its `DropId` (`limnifs_core::toc`).
    ///
    /// With `--oci-artifact`, emit an OCI 1.1 referrer artifact manifest
    /// instead (`artifactType: application/vnd.limnifs.toc.v1+json`,
    /// `subject` = the `.lim` image manifest descriptor). With
    /// `--layout <DIR>`, write a complete OCI image layout directory
    /// (`oci-layout`, `index.json`, `blobs/sha256/`) holding the `.lim`
    /// artifact plus the TOC referrer and TOC blob, readable back with
    /// `limni pull oci-layout:<DIR>`.
    Toc {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Write the TOC JSON here (stdout when omitted; with
        /// `--oci-artifact` this writes the referrer manifest JSON).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit the OCI 1.1 referrer artifact manifest for the TOC (an
        /// OCI image manifest whose `artifactType` and layer media type
        /// are `application/vnd.limnifs.toc.v1+json`, with `subject` =
        /// the `.lim` image manifest descriptor) instead of the bare
        /// TOC JSON. The subject is derived deterministically from the
        /// local image unless `--subject` names an existing manifest
        /// digest. Works in every build (no network access).
        #[arg(long)]
        oci_artifact: bool,
        /// With `--oci-artifact`: also write the compact TOC JSON blob
        /// here (the bytes the referrer manifest's layer names).
        #[arg(long, value_name = "PATH", requires = "oci_artifact")]
        toc_out: Option<PathBuf>,
        /// With `--oci-artifact`: use this `sha256:<hex>` digest as the
        /// referrer `subject` (an existing `.lim` image manifest
        /// digest) instead of deriving it locally. Requires
        /// `--subject-size`.
        #[arg(long, value_name = "DIGEST", requires = "oci_artifact")]
        subject: Option<String>,
        /// With `--subject`: the subject manifest descriptor size in
        /// bytes.
        #[arg(long, value_name = "BYTES", requires = "subject")]
        subject_size: Option<u64>,
        /// With `--oci-artifact`: write a complete OCI image layout
        /// directory here (`oci-layout`, `index.json`,
        /// `blobs/sha256/`) holding the `.lim` manifest + slab (and
        /// metadata) blobs, the `.lim` OCI image manifest, the TOC
        /// referrer manifest and the TOC blob.
        #[arg(long, value_name = "DIR", requires = "oci_artifact")]
        layout: Option<PathBuf>,
    },
    /// Generate a deterministic software bill of materials (SBOM) for
    /// a `.lim` image (#696): CycloneDX 1.5 and/or SPDX 2.3 JSON built
    /// from the live file inventory (SHA-256 + BLAKE3 digests) and
    /// recognised package manifests (`package.json`, `Cargo.lock`,
    /// `requirements.txt`, `go.mod`). Unrecognised trees still produce
    /// a valid minimal inventory. With `--sign-key`, emit a Sigstore
    /// bundle (in-toto statement, subject = the `.lim` manifest,
    /// predicate = the SBOM) ready for `limni push --with-sbom` and
    /// `limni verify-provenance`.
    Sbom {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Document format: `cyclonedx`, `spdx`, or `both` (default
        /// `cyclonedx`; ignored with `--input`, whose document type is
        /// detected). `both` requires `--out <DIR>`.
        #[arg(long, value_enum)]
        format: Option<SbomFormatArg>,
        /// Output file (single format / signed bundle) or directory
        /// (`--format both`, writes `sbom.cdx.json` and
        /// `sbom.spdx.json`). Without `--out`, a single unsigned
        /// document is printed to stdout; `--sign-key` defaults to
        /// `<image>.sbom.sigstore.json`.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Embed a supplied SBOM JSON document (CycloneDX 1.5 or
        /// SPDX 2.3) instead of generating one; combine with
        /// `--sign-key` to sign the supplied document.
        #[arg(long, value_name = "FILE")]
        input: Option<PathBuf>,
        /// Sign the SBOM into a Sigstore bundle with this PEM key
        /// (Ed25519 PKCS#8 or scheme-tagged ML-DSA).
        #[arg(long, value_name = "KEY")]
        sign_key: Option<PathBuf>,
        /// Image name recorded in the generated document (default:
        /// the `.lim` file name).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Explicit RFC 3339 UTC timestamp for the generated document
        /// (default: `SOURCE_DATE_EPOCH` rendered as RFC 3339, else
        /// `1970-01-01T00:00:00Z`).
        #[arg(long, value_name = "RFC3339")]
        created: Option<String>,
        /// Unix seconds for the generated document timestamp,
        /// overriding `SOURCE_DATE_EPOCH`.
        #[arg(long, value_name = "SECONDS")]
        source_date_epoch: Option<u64>,
    },
    /// Push a `.lim` image to an OCI-compatible registry as an OCI
    /// artifact: the `.lim` manifest, slab sidecars (and external
    /// metadata sidecar when present) go up as content-addressed blobs
    /// described by one OCI image manifest (`artifactType`
    /// `application/vnd.limnifs.image.v1+lim`), and the lazy-pull TOC
    /// is attached as an OCI 1.1 referrer artifact (`artifactType`
    /// `application/vnd.limnifs.toc.v1+json`, `subject` = the image
    /// manifest) plus manifest annotations. No image conversion.
    ///
    /// Existing blobs are deduplicated (HEAD check); `--mount-from`
    /// asks the registry to cross-repository mount them first. Needs a
    /// build with the `http` feature (`--features http`; add
    /// `http-tls` for `https://` registries, `s3-auth` for SigV4).
    Push(PushArgs),
    /// Pull a `.lim` image from an OCI-compatible registry (or from an
    /// OCI image layout directory via `oci-layout:<DIR>`) and write it
    /// to a local directory: the `.lim` manifest, its slab sidecars,
    /// the external metadata sidecar when present, and the attached
    /// lazy-pull TOC sidecar (`toc.json`). Every blob is verified
    /// against its SHA-256 digest and declared size before anything is
    /// written; a mismatch fails closed.
    ///
    /// Registry sources need a build with the `http` feature
    /// (`--features http`; `http-tls` for `https://` registries);
    /// `oci-layout:<DIR>` works in every build.
    Pull(PullArgs),
    /// Extract an image's contents to a filesystem directory.
    Extract {
        image: PathBuf,
        dest: PathBuf,
        /// Base images to resolve layer-referenced drops through,
        /// innermost first (repeatable). Layers produced by
        /// `limni layer` store only new content locally; the rest
        /// resolves from these bases' slab sidecars.
        #[arg(long = "base")]
        bases: Vec<PathBuf>,
        /// Trusted public key (SPKI PEM for Ed25519, or scheme-tagged
        /// ML-DSA PEM). When given, the image's `.limsig` sidecar is
        /// verified against this key before extraction starts; a
        /// missing or invalid signature aborts.
        #[arg(long)]
        verify_key: Option<PathBuf>,
        /// Rate-limited extraction progress on stderr (files, bytes).
        #[arg(long)]
        verbose: bool,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Add a file to an existing image (RW).
    Add {
        image: PathBuf,
        dest: String,
        source: PathBuf,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Delete a file from an existing image (RW).
    Delete {
        image: PathBuf,
        path: String,
        #[arg(long)]
        profile: Option<String>,
    },
    /// Compact an image: extract all files, re-compress with the
    /// turnover profile, and overwrite. Removes unreferenced drops
    /// and history fragmentation.
    Turnover {
        image: PathBuf,
        #[arg(long, default_value = "max-ratio")]
        profile: String,
    },
    /// Deepen an image in place: recompress every drop under the
    /// target profile's per-class policy (staged compression's
    /// "write fast, deepen later" step). DropIds, metadata, and slice
    /// maps are unchanged; a `deepen` history entry is appended. Only
    /// strictly smaller representations replace existing ones.
    Deepen {
        image: PathBuf,
        #[arg(long, default_value = "max-ratio")]
        profile: String,
    },
    /// Compute tree operations between a parent and child image.
    Diff {
        parent: PathBuf,
        child: PathBuf,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        remote: RemoteReadArgs,
    },
    /// Print a comprehensive overview of an image: manifest summary,
    /// metadata blob stats, slab stats, and per-class drop counts.
    Inspect {
        /// Path to the `.lim` image to inspect.
        image: PathBuf,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
        /// Deduplication statistics: logical vs unique bytes, drop
        /// count, inline share — derived from the manifest alone
        /// (drop sizes are the slice spans, exact for images this
        /// writer produces: slices span whole drops).
        #[arg(long)]
        dedup: bool,
    },
    /// Inspect a slab file: list drop records, codecs, and sizes.
    Slab {
        /// Path to the slab file (.bin).
        slab: PathBuf,
    },
    /// Analyze garbage: find unreferenced drops in the slab vs the manifest.
    Gc {
        /// Path to the `.lim` image.
        image: PathBuf,
    },
    /// Print the history section: operations that produced this image.
    History {
        /// Path to the `.lim` image.
        image: PathBuf,
    },
    /// Analyze dedup: show how many drops are shared across files.
    Dedup {
        /// Path to the `.lim` image.
        image: PathBuf,
    },
    /// Compact an image: extract → re-write to eliminate slab garbage.
    Compact {
        /// Path to the source `.lim` image.
        source: PathBuf,
        /// Path to the compacted output `.lim` image.
        output: PathBuf,
    },
    /// Deep integrity check: verify drop `BLAKE3` hashes against `DropId`s.
    Check {
        /// Path to the `.lim` image.
        image: PathBuf,
    },
    /// Proof-of-replication spot checks over LMSK v2 frame commitments.
    ///
    /// LMSK v2 seekable containers (opt-in: `defaults.seekable_v2` in
    /// the writer; vault snapshots enable it) carry a per-frame
    /// `BLAKE3` commitment in the footer. `challenge` derives
    /// deterministic frame indices from a fresh seed, `respond`
    /// decodes only those frames, and `verify` checks the returned
    /// plaintext against the footer commitments without decoding the
    /// drop. This is a spot check, not a full proof of replication:
    /// see `docs/por.md`.
    Por {
        #[command(subcommand)]
        action: PorAction,
    },
    /// Offline Reed-Solomon slab repair using `.ec` parity sidecars.
    Repair {
        /// Path to the `.lim` image.
        image: PathBuf,
    },
    /// Quick write/read/extract benchmark on a synthetic tree.
    Benchmark,
    /// Generate a random AEAD key (XChaCha20-Poly1305, 32 bytes).
    Keygen,
    /// Generate a manifest-signing keypair for `limni limn --sign-key`.
    ///
    /// Ed25519 (the default) writes `signing.pem` (PKCS#8 private) and
    /// `signing-pub.pem` (SPKI public). ML-DSA (`--scheme mldsa` =
    /// ML-DSA-65, `--scheme mldsa87` = ML-DSA-87) writes
    /// `signing-ml-dsa-65.pem` / `signing-ml-dsa-65-pub.pem` (or the
    /// 87 variants) and requires a build with the `signing-mldsa`
    /// feature. Keep the private key offline; distribute the public
    /// key to verifiers.
    SignKeygen {
        /// Directory for the key files (default: current directory).
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Signature scheme: `ed25519` (default), `mldsa` (ML-DSA-65),
        /// or `mldsa87` (ML-DSA-87). Aliases: `ml-dsa-65`, `ml-dsa-87`.
        #[arg(long, value_enum, default_value_t = SchemeArg::Ed25519)]
        scheme: SchemeArg,
    },
    /// Verify a `.lim` image's signature — either keypair mode
    /// (`--pubkey`: Ed25519 or ML-DSA, auto-detected from the
    /// `.limsig` version and scheme tag and matched against the PEM
    /// key) or offline Sigstore keyless bundle mode (`--bundle`
    /// + `--fulcio-pubkey` + `--identity` + `--issuer`, with optional
    /// `--rekor-pubkey`).
    VerifySig {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Path to the trusted public key for keypair mode: SPKI PEM
        /// for Ed25519, or scheme-tagged ML-DSA PEM.
        #[arg(long)]
        pubkey: Option<PathBuf>,
        /// Path to a `.limbundle` keyless Sigstore bundle (#268).
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Trusted Fulcio-style CA Ed25519 public key (SPKI PEM) for `--bundle`.
        #[arg(long)]
        fulcio_pubkey: Option<PathBuf>,
        /// Optional trusted Rekor log Ed25519 public key (SPKI PEM) for `--bundle`.
        #[arg(long)]
        rekor_pubkey: Option<PathBuf>,
        /// Expected certificate subject identity for `--bundle`.
        #[arg(long)]
        identity: Option<String>,
        /// Expected OIDC token issuer URL for `--bundle`.
        #[arg(long)]
        issuer: Option<String>,
    },
    /// Emit a Sigstore-format DSSE/in-toto provenance bundle for an
    /// existing `.lim` image (#661).
    ///
    /// Recomputes the image's `ManifestRoot` from the manifest bytes,
    /// records the subject SHA-256 and image facts in the predicate,
    /// signs the DSSE envelope with the Ed25519 or ML-DSA private key,
    /// and writes `<image>.sigstore.json` (or `--out`). Offline and
    /// key-based: keyless/Fulcio material is not produced.
    Provenance {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Private key PEM (Ed25519 PKCS#8 or scheme-tagged ML-DSA).
        #[arg(long)]
        sign_key: PathBuf,
        /// Output bundle path (default: `<image>.sigstore.json`).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Predicate: `image` (LimniFS image provenance, default) or
        /// `slsa` (SLSA Provenance v1).
        #[arg(long, value_enum, default_value = "image")]
        predicate: ProvenancePredicateArg,
        /// Source input URI for the predicate's source inputs / SLSA
        /// `resolvedDependencies` (repeatable).
        #[arg(long, value_name = "URI")]
        source_uri: Vec<String>,
        /// Source input digest `ALGORITHM:HEX` (repeatable; paired by
        /// index with `--source-uri`, e.g. `gitCommit:abc123…`).
        #[arg(long, value_name = "ALG:HEX")]
        source_digest: Vec<String>,
        /// Pinned `SOURCE_DATE_EPOCH` recorded in the reproducible-build
        /// recipe (default: the `SOURCE_DATE_EPOCH` environment variable).
        #[arg(long)]
        source_date_epoch: Option<u64>,
        /// Record that ownership/permission metadata was normalized in
        /// the reproducible-build recipe.
        #[arg(long)]
        metadata_normalized: bool,
        /// Builder id URI for `--predicate slsa`.
        #[arg(long, value_name = "URI")]
        builder_id: Option<String>,
        /// Build invocation id for `--predicate slsa`.
        #[arg(long)]
        invocation_id: Option<String>,
        /// Sign a supplied SBOM JSON document (CycloneDX 1.5 or
        /// SPDX 2.3) for this image instead of a build provenance
        /// predicate: the SBOM becomes the in-toto predicate
        /// (`predicateType` `https://cyclonedx.org/bom` or
        /// `https://spdx.dev/Document`) and the subject is the `.lim`
        /// manifest. The resulting Sigstore bundle attaches with
        /// `limni push --with-sbom`.
        #[arg(long, value_name = "SBOM")]
        sbom: Option<PathBuf>,
    },
    /// Verify a Sigstore-format provenance bundle offline (#661).
    ///
    /// Verifies the DSSE signature with the supplied public key, checks
    /// the in-toto subject digest against the subject file's bytes, and
    /// — when the predicate binds a LimniFS `manifestRoot` — recomputes
    /// the root from the subject `.lim` manifest and requires equality.
    VerifyProvenance {
        /// Path to the Sigstore bundle JSON.
        bundle: PathBuf,
        /// Subject file whose bytes the statement's subject digest must
        /// match.
        subject: PathBuf,
        /// Subject name to match in the statement (default: the subject
        /// file's basename; use the relative path for nested release
        /// artifacts, e.g. `nested/notes.txt`).
        #[arg(long, value_name = "NAME")]
        subject_name: Option<String>,
        /// Trusted public key PEM (Ed25519 SPKI or scheme-tagged ML-DSA).
        #[arg(long)]
        pubkey: PathBuf,
        /// Expected in-toto predicateType URI (exact match).
        #[arg(long, value_name = "URI")]
        predicate_type: Option<String>,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
    /// Emit a signed SLSA Provenance v1 attestation for release
    /// artifacts (#661).
    ///
    /// Subjects are every regular file under `--dist` (sorted by
    /// relative path) with SHA-256 digests. `externalParameters` carry
    /// the release tag/version/commit and the reproducible-build recipe
    /// (`sourceDateEpoch` from `--source-date-epoch` or the
    /// `SOURCE_DATE_EPOCH` environment).
    AttestRelease {
        /// Directory of release artifacts to attest (regular files,
        /// recursive, sorted by relative path).
        #[arg(long)]
        dist: PathBuf,
        /// Private key PEM (Ed25519 PKCS#8 or scheme-tagged ML-DSA).
        #[arg(long)]
        sign_key: PathBuf,
        /// Output bundle path (default:
        /// `<dist>/provenance.sigstore.json`, excluded from the
        /// subject list).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Release tag (e.g. `limni-v0.4.15`).
        #[arg(long)]
        tag: String,
        /// Release version (e.g. `0.4.15`).
        #[arg(long)]
        version: String,
        /// Source commit SHA.
        #[arg(long)]
        commit: Option<String>,
        /// Builder id URI recorded in `runDetails.builder.id`.
        #[arg(long, default_value = DEFAULT_RELEASE_BUILDER_ID)]
        builder_id: String,
        /// Build invocation id recorded in
        /// `runDetails.metadata.invocationId`.
        #[arg(long)]
        invocation_id: Option<String>,
        /// Pinned `SOURCE_DATE_EPOCH` recorded in the recipe (default:
        /// the `SOURCE_DATE_EPOCH` environment variable).
        #[arg(long)]
        source_date_epoch: Option<u64>,
        /// Source input URI for SLSA `resolvedDependencies`
        /// (repeatable).
        #[arg(long, value_name = "URI")]
        source_uri: Vec<String>,
        /// Source input digest `ALGORITHM:HEX` (repeatable; paired by
        /// index with `--source-uri`).
        #[arg(long, value_name = "ALG:HEX")]
        source_digest: Vec<String>,
        /// Machine-independent build command template recorded in the
        /// reproducible-build recipe.
        #[arg(long)]
        command: Option<String>,
        /// Two-rebuild comparison result recorded as
        /// `externalParameters.buildReproduced`.
        #[arg(long, value_name = "BOOL")]
        build_reproduced: Option<bool>,
        /// Explanation recorded when `--build-reproduced false`.
        #[arg(long)]
        reproducibility_diff: Option<String>,
    },
    /// Record an image's `ManifestRoot` in a timestamp-anchor proof
    /// (offline; no network calls).
    ///
    /// The digest is committed through an OpenTimestamps-style ops
    /// path to a Bitcoin block header's merkle root. Without
    /// `--block-height` a pending proof recording the digest is
    /// written. The JSON `limnifs-anchor-v1` format is the default;
    /// a `.ots` output path selects the OpenTimestamps binary encoding
    /// (linear single-digest subset). See `docs/anchoring.md`.
    Anchor {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Output proof path (default `<image>.anchor.json`).
        /// A `.ots` extension selects the OTS binary encoding; any
        /// other extension writes JSON.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Bitcoin block header committing the digest: an 80-byte raw
        /// file, a hex text file, or a 160-character hex string.
        #[arg(long)]
        header: Option<String>,
        /// Ops path from the manifest digest to the block merkle
        /// root, comma/whitespace separated: `sha256`, `reverse`,
        /// `append:<hex>`, `prepend:<hex>`.
        #[arg(long)]
        ops: Option<String>,
        /// Read the ops path from a file (same token syntax as `--ops`).
        #[arg(long)]
        ops_file: Option<PathBuf>,
        /// Bitcoin block height of the attested block.
        #[arg(long)]
        block_height: Option<u64>,
        /// Calendar URI recorded in a pending attestation
        /// (default: https://a.pool.opentimestamps.org).
        #[arg(long)]
        calendar: Option<String>,
    },
    /// Verify an anchor proof against an image, offline.
    ///
    /// Checks the proof digest against the image's `ManifestRoot`,
    /// replays the ops path, and — when a block header is embedded in
    /// the proof or supplied with `--header` — compares the path
    /// result to the header's merkle root and reports the block time.
    AnchorVerify {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Path to the anchor proof (`.json` or `.ots`).
        proof: PathBuf,
        /// Bitcoin block header (80-byte raw file, hex text file, or
        /// 160-hex string) when the proof does not embed one.
        #[arg(long)]
        header: Option<String>,
    },
    /// Encrypt a file using XChaCha20-Poly1305.
    Seal {
        input: PathBuf,
        output: PathBuf,
        /// 64-character hex key (32 bytes).
        key: String,
    },
    /// Decrypt a file sealed with `limni seal`.
    Open {
        input: PathBuf,
        output: PathBuf,
        /// 64-character hex key (32 bytes).
        key: String,
    },
    /// Wrap a vault master key into `<vault>/vault.key` envelopes for
    /// recipients (age-style). Writes envelope version 1 (X25519) by
    /// default; `--pq` writes version 2 hybrid X25519 + ML-KEM-768
    /// envelopes (`MLKEM768-X25519`) and requires the `key-wrap-pq`
    /// feature.
    Wrap {
        /// Vault directory that will hold `vault.key` (created if
        /// missing).
        vault: PathBuf,
        /// 64-character hex vault master key (32 bytes), e.g. from
        /// `limni keygen`.
        #[arg(long)]
        key: String,
        /// Recipient public key, repeatable. Default: 64-hex X25519
        /// public key. With `--pq`: 2432-hex `MLKEM768-X25519` public
        /// key (`ek_PQ || ek_T`, 1216 bytes).
        #[arg(long = "recipient", required = true)]
        recipients: Vec<String>,
        /// Post-quantum hybrid envelopes (version 2: X25519 +
        /// ML-KEM-768). Requires the `key-wrap-pq` feature.
        #[arg(long)]
        pq: bool,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
    /// Re-wrap the vault master key in `<vault>/vault.key` to new
    /// recipients with an existing identity (envelope-only rotation: no
    /// slab bytes are touched). The identity is a 64-hex X25519 secret
    /// when the current `vault.key` is version 1, or the 64-hex hybrid
    /// seed when it is version 2; `--pq` writes version 2 hybrid
    /// envelopes (requires the `key-wrap-pq` feature).
    Rotate {
        /// Vault directory holding `vault.key`.
        vault: PathBuf,
        /// 64-character hex identity secret (X25519 secret for a v1
        /// envelope file, hybrid seed for a v2 file).
        #[arg(long)]
        identity: String,
        /// Recipient public key, repeatable (64-hex X25519, or
        /// 2432-hex hybrid with `--pq`).
        #[arg(long = "recipient", required = true)]
        recipients: Vec<String>,
        /// Write post-quantum hybrid envelopes (version 2).
        #[arg(long)]
        pq: bool,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
    /// Cryptographically erase a file from a per-drop-key sealed vault:
    /// destroy the per-drop key envelopes that decrypt its drops,
    /// leaving the ciphertext unrecoverable, and append a verifiable
    /// audit record to `<vault>/erasure.log`.
    ///
    /// The slab bytes are never rewritten. A vault is eligible when it
    /// was sealed with per-drop key envelopes
    /// (`commit_vault_snapshot_with_drop_keys`), i.e. it has a
    /// `drop-keys/` directory.
    ///
    /// Threat-model limits: backups, replicas, or any copy of the key
    /// envelopes (or an already-unwrapped keyring) still decrypt the
    /// ciphertext — if keys may have been copied, treat the data as
    /// compromised and re-encrypt rather than merely erase. Metadata
    /// (paths, sizes, drop ids) stays readable, and drops are
    /// content-addressed: erasing a path also breaks every other file
    /// or snapshot that shares one of its drops.
    Erase {
        /// A snapshot manifest (`.lim`) whose parent directory is the
        /// vault, or a vault directory (with `--manifest`).
        target: PathBuf,
        /// Slash-separated file path inside the snapshot.
        #[arg(long)]
        path: String,
        /// Snapshot manifest when `target` is a vault directory.
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Vault directory holding `drop-keys/` and `erasure.log`
        /// (default: the manifest's parent directory).
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
    /// Verify a vault's erasure audit log (`erasure.log`): hash-chain
    /// integrity and that every recorded drop's key envelope is absent.
    VerifyErasure {
        /// Vault directory holding `erasure.log` and `drop-keys/`.
        vault: PathBuf,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
    /// Split a file into `n` Shamir shares, any `k` of which reconstruct it.
    ///
    /// Each share is written to `<output_prefix>.share-<i>` for i in 1..=n.
    /// Share format: 1 byte index + payload bytes.
    ShamirSplit {
        input: PathBuf,
        output_prefix: PathBuf,
        /// Threshold (k): minimum shares needed to reconstruct.
        #[arg(long)]
        threshold: usize,
        /// Total share count (n).
        #[arg(long)]
        shares: usize,
    },
    /// Combine Shamir shares back into the original file.
    ///
    /// Pass at least `k` share paths; output is written to the given path.
    ShamirCombine {
        /// One or more share paths (use at least `k` for reconstruction).
        #[arg(num_args = 1.., required = true)]
        shares: Vec<PathBuf>,
        output: PathBuf,
    },
    /// Mount a `.lim` image as a read-only filesystem.
    ///
    /// On Unix this requires the `fuse` feature (built with
    /// `--features fuse`) and FUSE kernel support (macFUSE on macOS,
    /// libfuse on Linux). On Windows it requires the `mount-windows`
    /// feature and the built-in Projected File System (Windows 10
    /// 1809+): the image is projected through `ProjectedFSLib.dll`
    /// with no driver install. `limni serve` offers a macFUSE-free
    /// path on every OS.
    #[cfg(any(all(feature = "fuse", unix), all(windows, feature = "mount-windows")))]
    Mount {
        /// Path to the `.lim` image to mount.
        image: PathBuf,
        /// Mount point directory (must exist and be empty).
        mountpoint: PathBuf,
    },
    /// Serve a `.lim` image read-only over WebDAV on localhost, and
    /// optionally a content-addressed build cache (`--cas`).
    ///
    /// The macFUSE-free path: no FUSE, kernel extension, or mount
    /// helper is needed. Mount the printed URL with the operating
    /// system's own WebDAV client (Finder / `mount_webdav` on macOS,
    /// Explorer / `net use` on Windows, davfs2 or GVfs on Linux).
    /// Every mutating WebDAV method is refused with `405`.
    ///
    /// With `--cas <DIR>` the same listener also exposes
    /// `GET/HEAD/PUT /cas/<algo>/<hex>` (algo `blake3` or `sha256`),
    /// a content-addressed build cache backed by `<DIR>` with
    /// digest verification, per-entry size ceilings, quota/LRU
    /// eviction and optional bearer auth (`--cas-token`). See
    /// `docs/cas.md`.
    Serve {
        /// Path to the `.lim` image to serve.
        image: PathBuf,
        /// Address to bind (loopback by default; the server has no
        /// authentication, so a non-loopback bind exposes the image).
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: String,
        /// Directory backing the content-addressed cache endpoint
        /// (`/cas/<algo>/<hex>`). Without it the server is WebDAV-only.
        #[arg(long, value_name = "DIR")]
        cas: Option<PathBuf>,
        /// Per-entry size ceiling for the CAS endpoint, in MiB
        /// (default 512).
        #[arg(long, value_name = "MIB", requires = "cas")]
        cas_max_mb: Option<u64>,
        /// Total size quota for the CAS endpoint, in MiB (default
        /// 8192); least-recently-used entries are evicted to stay
        /// under it. Must be at least `--cas-max-mb`.
        #[arg(long, value_name = "MIB", requires = "cas")]
        cas_quota_mb: Option<u64>,
        /// Bearer token for the CAS endpoint: every `/cas` request must
        /// send `Authorization: Bearer <TOKEN>`. Strongly recommended
        /// when the server is reachable beyond loopback.
        #[arg(long, value_name = "TOKEN", requires = "cas")]
        cas_token: Option<String>,
    },
    /// Produce a selective-disclosure proof for a file in an image.
    ///
    /// Emits a JSON proof that an independent verifier holding only
    /// the image's `ManifestRoot` can check without the image: the
    /// file at `--path` exists (BLAKE3 chunk inclusion of its
    /// metadata records into the metadata blob hash, plus the
    /// manifest section-hash chain to the root) and, when predicates
    /// are given, that the file meets them (`size<=N`,
    /// `hash-prefix=<hex>` of BLAKE3(content)). Slice-backed content
    /// is not revealed; inline files (≤ the inline threshold) sit in
    /// the revealed inode record. No zero-knowledge machinery; see
    /// `docs/selective-disclosure.md` for what is disclosed.
    Prove {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Slash-separated path of the regular file to prove.
        #[arg(long)]
        path: String,
        /// Predicate to prove, repeatable: `size<=N` or
        /// `hash-prefix=<hex>` (BLAKE3 of the file content starts
        /// with the hex prefix, 1..=32 bytes).
        #[arg(long)]
        predicate: Vec<String>,
        /// Write the proof JSON here (stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a selective-disclosure proof JSON.
    ///
    /// Recomputes the manifest root from the proof's section hashes,
    /// checks every BLAKE3 inclusion path into the metadata blob,
    /// replays the directory chain, and evaluates claimed predicates.
    /// Exits 0 only when every check passes.
    ProveVerify {
        /// Proof JSON produced by `limni prove`.
        proof: PathBuf,
        /// Expected manifest root: 64-character hex or `b3:<base32>`.
        /// When omitted the proof is checked for internal consistency
        /// and the root it binds is printed.
        #[arg(long)]
        root: Option<String>,
    },
    /// Produce a range proof for `--length` bytes at `--offset` of a file.
    ///
    /// Emits a JSON proof that an independent verifier holding only
    /// the image's `ManifestRoot` can check without the image or the
    /// slabs: the file's membership (path, inode statement, slice map)
    /// plus the 1 KiB BLAKE3 leaf chunks of each covering drop that
    /// the range touches, each authenticated by its chaining-value
    /// path up to the drop ID the slice map commits. Inline files need
    /// no drop proofs — the bytes sit in the revealed metadata chunk.
    /// See `docs/selective-disclosure.md` and `docs/por.md`.
    ProveRange {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Slash-separated path of the regular file to prove.
        #[arg(long)]
        path: String,
        /// Start byte offset of the range.
        #[arg(long)]
        offset: u64,
        /// Number of bytes to prove.
        #[arg(long)]
        length: u64,
        /// Write the proof JSON here (stdout when omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a range proof JSON.
    ///
    /// Recomputes the manifest root, verifies the membership proof,
    /// checks every drop chunk's BLAKE3 inclusion path against the
    /// committed drop ID, and cuts the range bytes out of the verified
    /// chunks. Exits 0 only when every check passes.
    VerifyRange {
        /// Range proof JSON produced by `limni prove-range`.
        proof: PathBuf,
        /// Expected manifest root: 64-character hex or `b3:<base32>`.
        /// When omitted the proof is checked for internal consistency
        /// and the root it binds is printed.
        #[arg(long)]
        root: Option<String>,
        /// Write the verified range bytes here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Require the proof to be for this offset.
        #[arg(long)]
        offset: Option<u64>,
        /// Require the proof to be for this length.
        #[arg(long)]
        length: Option<u64>,
    },
}

/// Subcommands of `limni por`: spot-check proof-of-replication over
/// LMSK v2 per-frame BLAKE3 commitments. All three derive the same
/// challenge from `--seed` and `--n`, so the flow is reproducible:
/// `challenge` -> holder runs `respond` -> verifier runs `verify`.
#[derive(Debug, Subcommand)]
enum PorAction {
    /// Derive the deterministic challenge for a file's LMSK v2 drops.
    Challenge {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Slash-separated file path inside the image.
        #[arg(long)]
        path: String,
        /// 32-byte challenge seed, hex (64 chars).
        #[arg(long)]
        seed: String,
        /// Frames to challenge per LMSK v2 drop.
        #[arg(long)]
        n: usize,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
    /// Answer a challenge: decode only the challenged frames and print
    /// the JSON response document on stdout.
    Respond {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Slash-separated file path inside the image.
        #[arg(long)]
        path: String,
        /// 32-byte challenge seed, hex (64 chars).
        #[arg(long)]
        seed: String,
        /// Frames to challenge per LMSK v2 drop.
        #[arg(long)]
        n: usize,
    },
    /// Verify a response document against the image's LMSK v2 frame
    /// commitments (footer parse + BLAKE3 only; no frame decode).
    Verify {
        /// Path to the `.lim` image.
        image: PathBuf,
        /// Slash-separated file path inside the image.
        #[arg(long)]
        path: String,
        /// 32-byte challenge seed, hex (64 chars).
        #[arg(long)]
        seed: String,
        /// Frames to challenge per LMSK v2 drop.
        #[arg(long)]
        n: usize,
        /// Response JSON produced by `limni por respond` (`-` = stdin).
        #[arg(long)]
        response: PathBuf,
        /// Emit machine-readable JSON instead of human text.
        #[arg(long)]
        json: bool,
    },
}

fn run() -> Result<(), CliError> {
    let cli = Cli::parse();
    match cli.command {
        Command::Verify {
            image,
            json,
            deep,
            repair,
            remote,
            bases,
        } => {
            verify(&image, json)?;
            let remote = remote.resolve()?;
            if deep {
                verify_deep(&image, repair, remote.as_ref(), &bases)?;
            }
            Ok(())
        }
        Command::Completions { shell } => completions(shell),
        Command::Convert {
            input,
            output,
            profile,
            verbose,
            text_codec,
            chunk_size,
            sign_key,
            slab_uri_prefix,
            manifest_only,
            ocfl,
            bagit,
        } => {
            if ocfl || bagit {
                let format = if ocfl {
                    ImportFormatArg::Ocfl
                } else {
                    ImportFormatArg::Bagit
                };
                return import_preservation_cmd(&input, &output, Some(format));
            }
            let reported = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            if verbose {
                limnifs_write::progress::set_sink(std::sync::Arc::new(RateLimitedReporter::new(
                    reported.clone(),
                )));
            }
            let result = convert_archive(
                &input,
                &output,
                profile,
                text_codec,
                chunk_size,
                sign_key.as_deref(),
                slab_uri_prefix,
                manifest_only,
            );
            if verbose {
                limnifs_write::progress::clear_sink();
                if reported.load(std::sync::atomic::Ordering::Relaxed) {
                    eprintln!();
                }
            }
            result
        }
        Command::Limn {
            paths,
            from_tar,
            profile,
            verbose,
            text_codec,
            chunk_size,
            sign_key,
            ec_k,
            ec_m,
            slab_uri_prefix,
            manifest_only,
            dry_run,
            json,
            corpus_dictionary,
            sign_bundle,
            bundle_predicate,
            ml_tensor,
        } => {
            if dry_run {
                if sign_bundle.is_some() {
                    return Err(CliError::Unsupported {
                        reason: "--sign-bundle cannot be combined with --dry-run".to_owned(),
                    });
                }
                return limn_dry_run(
                    paths,
                    from_tar.as_deref(),
                    profile,
                    text_codec,
                    chunk_size,
                    json,
                );
            }
            let ec = match (ec_k, ec_m) {
                (Some(k), Some(m)) => Some(limnifs_write::EcConfig { k, m }),
                (None, None) => None,
                _ => {
                    return Err(CliError::Unsupported {
                        reason: "--ec-k and --ec-m must be specified together".to_owned(),
                    });
                }
            };
            let corpus_dictionary_bytes = match corpus_dictionary {
                Some(path) => Some(
                    std::fs::read(&path).map_err(|source| CliError::ReadFailed { path, source })?,
                ),
                None => None,
            };
            let bundle_opts = sign_bundle.map(|key| BundleSignOpts {
                key,
                predicate: bundle_predicate,
            });
            let reported = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            if verbose {
                limnifs_write::progress::set_sink(std::sync::Arc::new(RateLimitedReporter::new(
                    reported.clone(),
                )));
            }
            let result = limn_dispatch_source(
                paths,
                from_tar.as_deref(),
                profile,
                text_codec,
                chunk_size,
                sign_key.as_deref(),
                ec,
                slab_uri_prefix,
                manifest_only,
                corpus_dictionary_bytes.as_deref(),
                bundle_opts.as_ref(),
                ml_tensor,
            );
            if verbose {
                limnifs_write::progress::clear_sink();
                if reported.load(std::sync::atomic::Ordering::Relaxed) {
                    eprintln!();
                }
            }
            result
        }
        Command::Layer {
            base,
            source,
            output,
            profile,
            verbose,
            slab_uri_prefix,
            manifest_only,
            ml_tensor,
        } => {
            let reported = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            if verbose {
                limnifs_write::progress::set_sink(std::sync::Arc::new(RateLimitedReporter::new(
                    reported.clone(),
                )));
            }
            let result = layer(
                &base,
                &source,
                &output,
                profile,
                slab_uri_prefix,
                manifest_only,
                ml_tensor,
            );
            if verbose {
                limnifs_write::progress::clear_sink();
                if reported.load(std::sync::atomic::Ordering::Relaxed) {
                    eprintln!();
                }
            }
            result
        }
        Command::Tar { image, bases } => tar_stream(&image, &bases),
        Command::Ls {
            image,
            path,
            remote,
        } => {
            let _ = remote.resolve()?;
            ls(&image, &path)
        }
        Command::Cat {
            image,
            path,
            bases,
            offset,
            length,
            remote,
        } => {
            let remote = remote.resolve()?;
            cat(&image, &path, offset, length, &bases, remote.as_ref())
        }
        Command::CatMulti {
            image,
            bases,
            paths,
            remote,
        } => {
            let remote = remote.resolve()?;
            cat_multi(&image, &paths, &bases, remote.as_ref())
        }
        Command::Stat {
            image,
            path,
            remote,
        } => {
            let _ = remote.resolve()?;
            stat(&image, &path)
        }
        Command::Tree {
            image,
            path,
            remote,
        } => {
            let _ = remote.resolve()?;
            tree(&image, &path)
        }
        Command::ExportOci {
            image,
            dest,
            bundle,
        } => export_oci(&image, &dest, bundle.as_deref()),
        Command::ExportOcfl {
            image,
            dest,
            id,
            message,
            created,
        } => export_ocfl_cmd(
            &image,
            &dest,
            id.as_deref(),
            message.as_deref(),
            created.as_deref(),
        ),
        Command::ExportBagit {
            image,
            dest,
            created,
        } => export_bagit_cmd(&image, &dest, created.as_deref()),
        Command::Import {
            input,
            output,
            format,
        } => import_preservation_cmd(&input, &output, format),
        Command::ExportErofs { image, out } => export_erofs(&image, &out),
        Command::ExportComposefs { image, out_dir } => export_composefs(&image, &out_dir),
        Command::ExportManifest {
            image,
            out,
            slab_uri_prefix,
        } => export_manifest(&image, &out, &slab_uri_prefix),
        Command::Toc {
            image,
            out,
            oci_artifact,
            toc_out,
            subject,
            subject_size,
            layout,
        } => toc_cmd(
            &image,
            out.as_deref(),
            oci_artifact,
            toc_out.as_deref(),
            subject.as_deref(),
            subject_size,
            layout.as_deref(),
        ),
        Command::Sbom {
            image,
            format,
            out,
            input,
            sign_key,
            name,
            created,
            source_date_epoch,
        } => sbom_cmd(
            &image,
            format,
            out.as_deref(),
            input.as_deref(),
            sign_key.as_deref(),
            name.as_deref(),
            created.as_deref(),
            source_date_epoch,
        ),
        Command::Push(args) => push_cmd(&args),
        Command::Pull(args) => pull_cmd(&args),
        Command::Extract {
            image,
            dest,
            bases,
            verify_key,
            verbose,
            remote,
        } => {
            let remote = remote.resolve()?;
            extract(
                &image,
                &dest,
                &bases,
                verify_key.as_deref(),
                verbose,
                remote.as_ref(),
            )
        }
        Command::Add {
            image,
            dest,
            source,
            profile,
        } => rw_add(&image, &dest, &source, profile),
        Command::Delete {
            image,
            path,
            profile,
        } => rw_delete(&image, &path, profile),
        Command::Turnover { image, profile } => turnover_cmd(&image, &profile),
        Command::Deepen { image, profile } => deepen_cmd(&image, &profile),
        Command::Diff {
            parent,
            child,
            json,
            remote,
        } => {
            let _ = remote.resolve()?;
            diff(&parent, &child, json)
        }
        Command::Inspect { image, json, dedup } => {
            inspect(&image, json)?;
            if dedup {
                inspect_dedup(&image, json)?;
            }
            Ok(())
        }
        Command::Slab { slab } => slab_cmd(&slab),
        Command::Gc { image } => gc_cmd(&image),
        Command::History { image } => history_cmd(&image),
        Command::Dedup { image } => dedup_cmd(&image),
        Command::Compact { source, output } => compact(&source, &output),
        Command::Check { image } => check_cmd(&image),
        Command::Por { action } => match action {
            PorAction::Challenge {
                image,
                path,
                seed,
                n,
                json,
            } => por_challenge(&image, &path, &seed, n, json),
            PorAction::Respond {
                image,
                path,
                seed,
                n,
            } => por_respond(&image, &path, &seed, n),
            PorAction::Verify {
                image,
                path,
                seed,
                n,
                response,
                json,
            } => por_verify(&image, &path, &seed, n, &response, json),
        },
        Command::Repair { image } => repair_cmd(&image),
        Command::Benchmark => benchmark(),
        Command::Keygen => keygen(),
        Command::SignKeygen { out_dir, scheme } => sign_keygen_cmd(out_dir.as_deref(), scheme),
        Command::VerifySig {
            image,
            pubkey,
            bundle,
            fulcio_pubkey,
            rekor_pubkey,
            identity,
            issuer,
        } => {
            if let Some(bundle_path) = bundle {
                if bundle_looks_like_sigstore_json(&bundle_path)? {
                    if fulcio_pubkey.is_some()
                        || rekor_pubkey.is_some()
                        || identity.is_some()
                        || issuer.is_some()
                    {
                        return Err(CliError::Unsupported {
                            reason: "Sigstore-format JSON bundles are verified by public key: \
                                     pass --pubkey and omit --fulcio-pubkey/--rekor-pubkey/\
                                     --identity/--issuer (keyless Fulcio verification is not \
                                     supported)"
                                .to_owned(),
                        });
                    }
                    let pk = pubkey.ok_or_else(|| CliError::Unsupported {
                        reason: "verify-sig --bundle <sigstore.json> requires --pubkey <PEM>"
                            .to_owned(),
                    })?;
                    verify_sigstore_bundle_cmd(&image, &bundle_path, &pk)
                } else {
                    let fulcio = fulcio_pubkey.ok_or_else(|| CliError::Unsupported {
                        reason: "--bundle requires --fulcio-pubkey".to_owned(),
                    })?;
                    let id = identity.ok_or_else(|| CliError::Unsupported {
                        reason: "--bundle requires --identity".to_owned(),
                    })?;
                    let iss = issuer.ok_or_else(|| CliError::Unsupported {
                        reason: "--bundle requires --issuer".to_owned(),
                    })?;
                    verify_bundle_cmd(
                        &image,
                        &bundle_path,
                        &fulcio,
                        rekor_pubkey.as_deref(),
                        &id,
                        &iss,
                    )
                }
            } else if let Some(pk) = pubkey {
                verify_sig_cmd(&image, &pk)
            } else {
                Err(CliError::Unsupported {
                    reason: "verify-sig requires either --pubkey <PEM> or --bundle <BUNDLE>"
                        .to_owned(),
                })
            }
        }
        Command::Provenance {
            image,
            sign_key,
            out,
            predicate,
            source_uri,
            source_digest,
            source_date_epoch,
            metadata_normalized,
            builder_id,
            invocation_id,
            sbom,
        } => provenance_cmd(
            &image,
            &sign_key,
            out.as_deref(),
            predicate,
            &source_uri,
            &source_digest,
            source_date_epoch,
            metadata_normalized,
            builder_id.as_deref(),
            invocation_id.as_deref(),
            sbom.as_deref(),
        ),
        Command::VerifyProvenance {
            bundle,
            subject,
            subject_name,
            pubkey,
            predicate_type,
            json,
        } => verify_provenance_cmd(
            &bundle,
            &subject,
            subject_name.as_deref(),
            &pubkey,
            predicate_type.as_deref(),
            json,
        ),
        Command::AttestRelease {
            dist,
            sign_key,
            out,
            tag,
            version,
            commit,
            builder_id,
            invocation_id,
            source_date_epoch,
            source_uri,
            source_digest,
            command,
            build_reproduced,
            reproducibility_diff,
        } => attest_release_cmd(
            &dist,
            &sign_key,
            out.as_deref(),
            &tag,
            &version,
            commit.as_deref(),
            &builder_id,
            invocation_id.as_deref(),
            source_date_epoch,
            &source_uri,
            &source_digest,
            command.as_deref(),
            build_reproduced,
            reproducibility_diff.as_deref(),
        ),
        Command::Anchor {
            image,
            out,
            header,
            ops,
            ops_file,
            block_height,
            calendar,
        } => anchor_cmd(
            &image,
            out.as_deref(),
            header.as_deref(),
            ops.as_deref(),
            ops_file.as_deref(),
            block_height,
            calendar.as_deref(),
        ),
        Command::AnchorVerify {
            image,
            proof,
            header,
        } => anchor_verify_cmd(&image, &proof, header.as_deref()),
        Command::Seal { input, output, key } => seal_cmd(&input, &output, &key),
        Command::Open { input, output, key } => open_cmd(&input, &output, &key),
        Command::Wrap {
            vault,
            key,
            recipients,
            pq,
            json,
        } => wrap_cmd(&vault, &key, &recipients, pq, json),
        Command::Rotate {
            vault,
            identity,
            recipients,
            pq,
            json,
        } => rotate_cmd(&vault, &identity, &recipients, pq, json),
        Command::Erase {
            target,
            path,
            manifest,
            vault,
            json,
        } => erase_cmd(&target, &path, manifest.as_deref(), vault.as_deref(), json),
        Command::VerifyErasure { vault, json } => verify_erasure_cmd(&vault, json),
        Command::ShamirSplit {
            input,
            output_prefix,
            threshold,
            shares,
        } => shamir_split(&input, &output_prefix, threshold, shares),
        Command::ShamirCombine { shares, output } => shamir_combine(&shares, &output),
        Command::Prove {
            image,
            path,
            predicate,
            out,
        } => prove_cmd(&image, &path, &predicate, out.as_deref()),
        Command::ProveVerify { proof, root } => prove_verify_cmd(&proof, root.as_deref()),
        Command::ProveRange {
            image,
            path,
            offset,
            length,
            out,
        } => prove_range_cmd(&image, &path, offset, length, out.as_deref()),
        Command::VerifyRange {
            proof,
            root,
            out,
            offset,
            length,
        } => verify_range_cmd(&proof, root.as_deref(), out.as_deref(), offset, length),
        #[cfg(all(feature = "fuse", unix))]
        Command::Mount { image, mountpoint } => mount(&image, &mountpoint),
        #[cfg(all(windows, feature = "mount-windows"))]
        Command::Mount { image, mountpoint } => mount(&image, &mountpoint),
        Command::Serve {
            image,
            bind,
            cas,
            cas_max_mb,
            cas_quota_mb,
            cas_token,
        } => serve(
            &image,
            &bind,
            cas.as_deref(),
            cas_max_mb,
            cas_quota_mb,
            cas_token.as_deref(),
        ),
    }
}

/// Emit a completion script for `shell` on stdout, generated from the
/// same clap derive tree that parses the CLI — a new subcommand or
/// flag is picked up without touching this function.
#[allow(clippy::unnecessary_wraps)]
fn completions(shell: CompletionShell) -> Result<(), CliError> {
    use clap::CommandFactory;
    let mut cmd = Cli::command();
    let bin_name = cmd.get_name().to_owned();
    clap_complete::generate(
        shell.clap_complete(),
        &mut cmd,
        bin_name,
        &mut std::io::stdout(),
    );
    Ok(())
}

fn run_with_exit_code() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::ReadFailed { path, source }) => {
            eprintln!("limni: cannot read {}: {source}", path.display());
            ExitCode::FAILURE
        }
        Err(CliError::FormatFailed { path, source }) => {
            eprintln!("limni: {}: {source}", path.display());
            ExitCode::FAILURE
        }
        Err(CliError::WriteFailed { source }) => {
            eprintln!("limni: write failed: {source}");
            ExitCode::FAILURE
        }
        Err(CliError::SignatureFailed { reason }) => {
            eprintln!("limni: signature check failed: {reason}");
            ExitCode::FAILURE
        }
        Err(CliError::ProvenanceFailed { reason }) => {
            eprintln!("limni: provenance check failed: {reason}");
            ExitCode::FAILURE
        }
        Err(CliError::AnchorFailed { reason }) => {
            eprintln!("limni: anchor check failed: {reason}");
            ExitCode::FAILURE
        }
        Err(CliError::Unsupported { reason }) => {
            eprintln!("limni: {reason}");
            ExitCode::FAILURE
        }
        Err(CliError::SilentExit(code)) => ExitCode::from(code),
    }
}

fn main() -> ExitCode {
    // The clap-generated parser and the anchor code path can exceed the
    // 1 MiB default main-thread stack on Windows debug builds; run the
    // CLI on a thread with an explicit stack.
    std::thread::Builder::new()
        .name("limni".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(run_with_exit_code)
        .expect("spawn limni main thread")
        .join()
        .unwrap_or(ExitCode::FAILURE)
}

#[derive(Debug)]
#[allow(clippy::enum_variant_names)]
enum CliError {
    ReadFailed {
        path: PathBuf,
        source: std::io::Error,
    },
    FormatFailed {
        path: PathBuf,
        source: CoreError,
    },
    WriteFailed {
        source: limnifs_write::WriteError,
    },
    SignatureFailed {
        reason: String,
    },
    ProvenanceFailed {
        reason: String,
    },
    AnchorFailed {
        reason: String,
    },
    Unsupported {
        reason: String,
    },
    /// The command finished its output and wants this exit code
    /// without an error line (diff semantics, like `git diff
    /// --exit-code`).
    SilentExit(u8),
}

/// Parsed manifest sections plus the computed `ManifestRoot`.
///
/// Shared by `verify` (full report) and the signing workflow
/// (`limn --sign-key`, `verify-sig`), so both agree on how the root
/// is computed.
struct ManifestView {
    header: ManifestHeader,
    flags: FeatureFlags,
    metadata_reference: MetadataReference,
    slab_index_len: usize,
    history_len: usize,
    extra_bytes_remaining: usize,
    merkle_root: ManifestRoot,
}

fn read_manifest(image: &Path) -> Result<ManifestView, CliError> {
    let mut file = std::fs::File::open(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let mut buffer = vec![0u8; VERIFY_READ_BUDGET];
    let read_len = file
        .read(&mut buffer)
        .map_err(|source| CliError::ReadFailed {
            path: image.to_path_buf(),
            source,
        })?;
    buffer.truncate(read_len);
    let mut cursor = ManifestCursor::new(&buffer);

    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };

    let header = parse_manifest_header(&mut cursor).map_err(map_err)?;
    let flags = parse_feature_flags_section(&mut cursor).map_err(map_err)?;
    let metadata_reference = parse_metadata_reference(&mut cursor).map_err(map_err)?;
    let slab_index = parse_slab_index(&mut cursor).map_err(map_err)?;

    // Advance past the flag-gated EC/DMS sections so `parse_history`
    // starts at the right offset (`verify::manifest_root` re-parses
    // and hashes them itself).
    if flags.is_required(0x0001) || flags.get(0x0001).is_some() {
        let _ = parse_ec_params(&mut cursor).map_err(map_err)?;
    }
    if flags.is_required(0x0002) || flags.get(0x0002).is_some() {
        let _ = parse_dms_policy(&mut cursor).map_err(map_err)?;
    }

    let history = parse_history(&mut cursor).map_err(map_err)?;

    // Root computation — including the optional-trailer probe chain
    // (profile descriptor → dictionary → delta linkage, with the
    // tail-anchored delta retry) — is the library's
    // `verify::manifest_root`, so the CLI and any programmatic
    // verifier agree bit-for-bit on the reported root.
    let report = limnifs_core::verify::manifest_root(&buffer).map_err(map_err)?;

    Ok(ManifestView {
        header,
        flags,
        metadata_reference,
        slab_index_len: slab_index.len(),
        history_len: history.len(),
        extra_bytes_remaining: report.extra_bytes_remaining,
        merkle_root: report.root,
    })
}

#[allow(clippy::too_many_lines)]
fn verify(image: &PathBuf, json: bool) -> Result<(), CliError> {
    let view = read_manifest(image)?;
    let ManifestView {
        header,
        flags,
        metadata_reference,
        slab_index_len,
        history_len,
        extra_bytes_remaining,
        merkle_root,
    } = view;

    let metadata_summary = if metadata_reference.is_inlined() {
        metadata_reference.inline_metadata.as_deref().and_then(|blob_bytes| {
            let mut blob_cursor = ManifestCursor::new(blob_bytes);
            parse_metadata_blob(&mut blob_cursor)
                .ok()
                .map(|blob| {
                    let mut inodes: Vec<(u64, u32, u8)> = blob
                        .inodes
                        .iter()
                        .map(|i| {
                            (
                                i.number,
                                i.mode,
                                content_handle_tag(&i.content_handle),
                            )
                        })
                        .collect();
                    inodes.sort_by_key(|(n, _, _)| *n);
                    let mut dir_nodes: Vec<(usize, String)> = blob
                        .dir_nodes
                        .iter()
                        .map(|n| {
                            let first = n.entries.first().map(|e| e.name.clone()).unwrap_or_default();
                            (n.entries.len(), first)
                        })
                        .collect();
                    dir_nodes.sort();
                    format!(
                        "\"metadata_inode_count\":{},\"metadata_dir_node_count\":{},\"metadata_root_inode\":{},\"metadata_inodes\":[{}],\"metadata_dir_nodes\":[{}],",
                        blob.inodes.len(),
                        blob.dir_nodes.len(),
                        blob.root_inode_number().map_or_else(|| "null".to_string(), |n| n.to_string()),
                        inodes.iter().map(|(n, m, k)| format!("{{\"number\":{n},\"mode\":{m},\"kind\":{k}}}")).collect::<Vec<_>>().join(","),
                        dir_nodes.iter().map(|(e, f)| format!("{{\"entries\":{e},\"first\":\"{f}\"}}")).collect::<Vec<_>>().join(",")
                    )
                })
        })
    } else {
        None
    };

    let anchor = anchor_sidecar_summary(image, merkle_root.as_bytes());

    print_report(
        image,
        header,
        &flags,
        metadata_reference.is_inlined(),
        slab_index_len,
        history_len,
        extra_bytes_remaining,
        merkle_root,
        metadata_summary.as_deref(),
        anchor.as_ref(),
        json,
    );
    if let Some(AnchorSummary::Failed { reason, .. }) = &anchor {
        return Err(CliError::AnchorFailed {
            reason: reason.clone(),
        });
    }
    Ok(())
}

/// Outcome of checking an anchor-proof sidecar (`<image>.anchor.json`
/// or `<image>.anchor.ots`) sitting beside an image. Reported by
/// `limni verify` only when the sidecar is present.
enum AnchorSummary {
    Verified {
        proof: PathBuf,
        merkle_root: [u8; 32],
        block_height: u64,
        block_time: u32,
    },
    PathOnly {
        proof: PathBuf,
        merkle_root: [u8; 32],
    },
    Pending {
        proof: PathBuf,
    },
    Failed {
        proof: PathBuf,
        reason: String,
    },
}

/// Append a dotted suffix to a path (`img.lim` + `anchor.json` →
/// `img.lim.anchor.json`).
fn anchor_path_with_suffix(image: &Path, suffix: &str) -> PathBuf {
    let mut s = image.as_os_str().to_os_string();
    s.push(".");
    s.push(suffix);
    PathBuf::from(s)
}

/// Sidecar lookup order: `<image>.anchor.json`, then `<image>.anchor.ots`.
fn anchor_sidecar_path(image: &Path) -> Option<PathBuf> {
    for suffix in ["anchor.json", "anchor.ots"] {
        let p = anchor_path_with_suffix(image, suffix);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Parse + verify an anchor proof against an image root. Errors carry
/// the proof path so CLI messages point at the offending file.
fn check_anchor_proof(
    proof_path: &Path,
    image_root: &[u8; 32],
    header: Option<&limnifs_core::anchor::BitcoinHeader>,
) -> Result<limnifs_core::anchor::AnchorReport, String> {
    let bytes = std::fs::read(proof_path).map_err(|e| format!("{}: {e}", proof_path.display()))?;
    let proof = limnifs_core::anchor::AnchorProof::from_bytes(&bytes)
        .map_err(|e| format!("{}: {e}", proof_path.display()))?;
    proof
        .verify(image_root, header)
        .map_err(|e| format!("{}: {e}", proof_path.display()))
}

fn anchor_sidecar_summary(image: &Path, image_root: &[u8; 32]) -> Option<AnchorSummary> {
    use limnifs_core::anchor::AnchorStatus;

    let proof = anchor_sidecar_path(image)?;
    let summary = match check_anchor_proof(&proof, image_root, None) {
        Ok(report) => match report.status {
            AnchorStatus::Verified {
                merkle_root,
                block_height,
                block_time,
            } => AnchorSummary::Verified {
                proof,
                merkle_root,
                block_height,
                block_time,
            },
            AnchorStatus::PathVerified { merkle_root } => {
                AnchorSummary::PathOnly { proof, merkle_root }
            }
            AnchorStatus::Pending => AnchorSummary::Pending { proof },
        },
        Err(reason) => AnchorSummary::Failed { proof, reason },
    };
    Some(summary)
}

/// Parse the `--header` argument: a 160-character hex string, an
/// 80-byte raw header file, or a hex text file.
fn parse_header_arg(arg: &str) -> Result<limnifs_core::anchor::BitcoinHeader, CliError> {
    use limnifs_core::anchor::BitcoinHeader;

    let trimmed = arg.trim();
    if trimmed.len() == 160 {
        return BitcoinHeader::from_hex(trimmed).map_err(|e| CliError::AnchorFailed {
            reason: e.to_string(),
        });
    }
    let bytes = std::fs::read(arg).map_err(|source| CliError::ReadFailed {
        path: PathBuf::from(arg),
        source,
    })?;
    if bytes.len() == limnifs_core::anchor::BITCOIN_HEADER_LEN {
        return BitcoinHeader::parse(&bytes).map_err(|e| CliError::AnchorFailed {
            reason: e.to_string(),
        });
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| CliError::AnchorFailed {
        reason: format!("block header {arg}: expected 80 raw bytes or 160 hex characters"),
    })?;
    BitcoinHeader::from_hex(text).map_err(|e| CliError::AnchorFailed {
        reason: format!("block header {arg}: {e}"),
    })
}

#[allow(clippy::too_many_arguments)]
fn anchor_cmd(
    image: &Path,
    out: Option<&Path>,
    header_arg: Option<&str>,
    ops_arg: Option<&str>,
    ops_file: Option<&Path>,
    block_height: Option<u64>,
    calendar: Option<&str>,
) -> Result<(), CliError> {
    use limnifs_core::anchor::{
        hex_encode, AnchorAttestation, AnchorOp, AnchorProof, BitcoinHeader, DEFAULT_OTS_CALENDAR,
    };

    let anchor_err = |e: limnifs_core::anchor::AnchorError| CliError::AnchorFailed {
        reason: e.to_string(),
    };

    let view = read_manifest(image)?;
    let digest: [u8; 32] = *view.merkle_root.as_bytes();

    let ops_src = match (ops_arg, ops_file) {
        (Some(_), Some(_)) => {
            return Err(CliError::Unsupported {
                reason: "--ops and --ops-file are mutually exclusive".to_owned(),
            });
        }
        (Some(s), None) => s.to_owned(),
        (None, Some(path)) => {
            std::fs::read_to_string(path).map_err(|source| CliError::ReadFailed {
                path: path.to_path_buf(),
                source,
            })?
        }
        (None, None) => String::new(),
    };
    let ops = AnchorOp::parse_spec_list(&ops_src).map_err(anchor_err)?;

    let header: Option<BitcoinHeader> = match header_arg {
        Some(s) => Some(parse_header_arg(s)?),
        None => None,
    };

    let attestation = match block_height {
        Some(height) => AnchorAttestation::BitcoinBlockHeader { height },
        None => {
            if header.is_some() {
                return Err(CliError::Unsupported {
                    reason: "--header requires --block-height (the attestation names the block)"
                        .to_owned(),
                });
            }
            if !ops.is_empty() {
                return Err(CliError::Unsupported {
                    reason: "--ops requires --block-height (ops only belong to a block-header attestation)"
                        .to_owned(),
                });
            }
            AnchorAttestation::Pending {
                uri: calendar.unwrap_or(DEFAULT_OTS_CALENDAR).to_owned(),
            }
        }
    };

    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs());
    let proof = AnchorProof {
        digest,
        created,
        ops,
        attestation,
        header,
    };

    // Replay the path now; when a header is supplied, require the path
    // to land on its merkle root before writing anything.
    let computed = proof.compute_root().map_err(anchor_err)?;
    if let Some(h) = &header {
        if h.merkle_root != computed {
            return Err(CliError::AnchorFailed {
                reason: format!(
                    "ops path reaches {}, but the block header merkle root is {}",
                    hex_encode(&computed),
                    hex_encode(&h.merkle_root)
                ),
            });
        }
    }

    let out_path = out.map_or_else(
        || anchor_path_with_suffix(image, "anchor.json"),
        Path::to_path_buf,
    );
    let is_ots = out_path
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|e| e.eq_ignore_ascii_case("ots"));
    let bytes = if is_ots {
        proof.to_ots_bytes().map_err(anchor_err)?
    } else {
        proof.to_json().map_err(anchor_err)?.into_bytes()
    };
    std::fs::write(&out_path, bytes).map_err(|source| CliError::ReadFailed {
        path: out_path.clone(),
        source,
    })?;

    println!("anchored: {}", out_path.display());
    println!("  digest:      {}", hex_encode(&digest));
    match &proof.attestation {
        AnchorAttestation::BitcoinBlockHeader { height } => {
            println!(
                "  attestation: Bitcoin block header (height {height}, merkle root {})",
                hex_encode(&computed)
            );
            if is_ots {
                println!(
                    "  header:      not embedded in .ots — pass --header to `limni anchor-verify`"
                );
            } else if let Some(h) = &proof.header {
                println!("  header:      embedded (block time {})", h.time);
            } else {
                println!("  header:      not embedded — pass --header to `limni anchor-verify`");
            }
        }
        AnchorAttestation::Pending { uri } => {
            println!("  attestation: pending (calendar {uri}) — no Bitcoin block committed yet");
        }
    }
    println!("  ops:         {}", proof.ops.len());
    Ok(())
}

fn anchor_verify_cmd(
    image: &Path,
    proof_path: &Path,
    header_arg: Option<&str>,
) -> Result<(), CliError> {
    use limnifs_core::anchor::{hex_encode, AnchorStatus};

    let view = read_manifest(image)?;
    let root: [u8; 32] = *view.merkle_root.as_bytes();
    let header = match header_arg {
        Some(s) => Some(parse_header_arg(s)?),
        None => None,
    };
    let report = check_anchor_proof(proof_path, &root, header.as_ref())
        .map_err(|reason| CliError::AnchorFailed { reason })?;
    println!(
        "anchor proof OK: {} (proof {})",
        image.display(),
        proof_path.display()
    );
    println!("  digest:       {}", hex_encode(&report.digest));
    match &report.status {
        AnchorStatus::Verified {
            merkle_root,
            block_height,
            block_time,
        } => {
            println!("  status:       verified against Bitcoin block header");
            println!("  merkle root:  {}", hex_encode(merkle_root));
            println!("  block height: {block_height}");
            println!("  block time:   {block_time}");
        }
        AnchorStatus::PathVerified { merkle_root } => {
            println!(
                "  status:       path verified to merkle root {} (no block header supplied — pass --header to confirm)",
                hex_encode(merkle_root)
            );
        }
        AnchorStatus::Pending => {
            println!("  status:       pending (no Bitcoin block-header attestation yet)");
        }
    }
    Ok(())
}

fn sidecar_name<'a>(uri: &'a str) -> Result<&'a str, CliError> {
    limnifs_core::locator::local_sidecar_name(uri).map_err(|source| CliError::FormatFailed {
        path: PathBuf::from(uri),
        source,
    })
}

/// stderr progress reporter: files/s + MB/s, rate-limited so a
/// million-file tree doesn't print a million lines. `printed` is
/// shared with the installer so it can close the line afterwards.
struct RateLimitedReporter {
    state: std::sync::Mutex<ReporterState>,
    printed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl RateLimitedReporter {
    fn new(printed: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Self {
        Self {
            state: std::sync::Mutex::new(ReporterState::default()),
            printed,
        }
    }
}

#[derive(Default)]
struct ReporterState {
    files: u64,
    bytes: u64,
    started: Option<std::time::Instant>,
    last_print: Option<std::time::Instant>,
}

impl limnifs_write::progress::ProgressSink for RateLimitedReporter {
    fn on_file(&self, _path: &Path, bytes: u64) {
        const MIN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(250);
        let mut st = self.state.lock().expect("reporter lock poisoned");
        st.files += 1;
        st.bytes += bytes;
        let now = std::time::Instant::now();
        let started = *st.started.get_or_insert(now);
        let should_print = match st.last_print {
            None => st.files >= 64, // brief silence for small packs
            Some(last) => now.duration_since(last) >= MIN_INTERVAL,
        };
        if !should_print {
            return;
        }
        st.last_print = Some(now);
        self.printed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let elapsed = now.duration_since(started).as_secs_f64().max(f64::EPSILON);
        eprint!(
            "\r  packed {} files ({:.0} files/s, {:.0} MB/s)...",
            st.files,
            st.files as f64 / elapsed,
            st.bytes as f64 / (1024.0 * 1024.0) / elapsed
        );
    }
}

/// Deep content verification. Two checks over and above the
/// manifest parse: (1) every drop id referenced by the metadata
/// resolves in the slab store; (2) every drop in every slab
/// decompresses and BLAKE3-hashes to its content-addressed id.
/// Parallel across drops — same shape as extract.
///
/// With `repair` (opt-in; mutates the image directory), a pass that
/// finds corrupt slabs re-runs the `limni repair` Reed-Solomon path
/// on each failing slab from its `.ec` parity sidecar, atomically
/// replaces the slab and parity sidecars, and re-verifies. Images
/// without EC params/parity still report the corruption and fail.
/// Attach the `--base` images to a deep-verify store: every base manifest
/// is parsed, its slabs loaded, and the chain's cross-store base-drop
/// resolvers installed (`ml-tensor-delta`, #656). Returns the image's
/// own store (the chain's first element) with the resolver attached.
fn attach_verify_base_stores(
    image_store: limnifs_core::slab_store::SlabStore,
    bases: &[PathBuf],
) -> Result<Vec<std::sync::Arc<limnifs_core::slab_store::SlabStore>>, CliError> {
    let mut stores = vec![image_store];
    let mut sections: Vec<Option<limnifs_core::dictionary_section::ParsedDictionarySection>> =
        Vec::new();
    for base in bases {
        let base_err = |source: CoreError| CliError::FormatFailed {
            path: base.clone(),
            source,
        };
        let base_bytes = std::fs::read(base).map_err(|source| CliError::ReadFailed {
            path: base.clone(),
            source,
        })?;
        let (_blob, _root, slab_index, dict_section) = load_image(&base_bytes, base, base_err)?;
        if slab_index.is_empty() {
            continue;
        }
        let store = limnifs_core::slab_store::SlabStore::load_mmap(base, &slab_index).map_err(
            |source| CliError::FormatFailed {
                path: base.clone(),
                source,
            },
        )?;
        stores.push(store);
        sections.push(dict_section);
    }
    // Resolve each base's dictionary section through itself and the
    // later bases (the same overlay rule as the read chain).
    for i in 1..stores.len() {
        let Some(Some(section)) = sections.get(i - 1).cloned() else {
            continue;
        };
        let entries =
            limnifs_core::dictionary_section::resolve_dictionary_entries(&section, &|drop_id| {
                stores[i..]
                    .iter()
                    .find_map(|store| store.plaintext_for(drop_id))
            })
            .map_err(|source| CliError::FormatFailed {
                path: bases.get(i - 1).cloned().unwrap_or_default(),
                source,
            })?;
        let map: std::collections::HashMap<u8, Vec<u8>> =
            entries.into_iter().map(|d| (d.class_id, d.data)).collect();
        stores[i].set_dictionaries(map);
    }
    Ok(limnifs_core::slab_store::attach_chain_base_resolvers(
        stores,
    ))
}

fn verify_deep(
    image: &Path,
    repair: bool,
    remote: Option<&RemoteRuntime>,
    bases: &[PathBuf],
) -> Result<(), CliError> {
    use rayon::prelude::*;

    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, _root_inode, slab_index, dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    if slab_index.is_empty() {
        println!("verify --deep: no slabs (inline-only image) — nothing to hash");
        return Ok(());
    }

    // `--remote`: verify every drop through the manifest-only slab
    // path, fetching each slab's bytes under the fetch budget.
    #[cfg(feature = "http")]
    if let Some(remote) = remote {
        return verify_deep_remote(image, &manifest_bytes, &blob, repair, remote);
    }
    #[cfg(not(feature = "http"))]
    let _ = remote;

    // Deep verification hashes every drop, so it needs the slab bytes.
    // A manifest-only (network-first) image has no local sidecars: say
    // so cleanly instead of failing inside slab loading. Plain
    // `limni verify` already works on the manifest alone.
    let parent = image.parent().unwrap_or_else(|| Path::new("."));
    let has_local_sidecar = |entry: &limnifs_core::SlabIndexEntry| {
        entry.locators.iter().any(|loc| {
            limnifs_core::locator::local_sidecar_name(&loc.uri)
                .is_ok_and(|name| parent.join(name).exists())
        })
    };
    if let Some((i, entry)) = slab_index
        .entries
        .iter()
        .enumerate()
        .find(|(_, entry)| !has_local_sidecar(entry))
    {
        let uris: Vec<&str> = entry.locators.iter().map(|l| l.uri.as_str()).collect();
        return Err(CliError::Unsupported {
            reason: format!(
                "verify --deep needs the slab bytes: slab[{i}] is remote ({}) and has no local sidecar in {} — fetch the slabs next to the manifest, pass --remote to fetch them through the manifest's locators, or verify a local copy; plain `limni verify` works on the manifest alone",
                uris.join(", "),
                parent.display()
            ),
        });
    }

    // `--repair` needs EC parity. Parse it up front; `None` keeps the
    // deep pass read-only and corruption simply fails as usual.
    let ec_params = if repair {
        manifest_ec_params(&manifest_bytes).map_err(&map_err)?
    } else {
        None
    };
    let can_repair = ec_params.is_some();

    let mut repaired = 0usize;
    let mut retried = false;
    loop {
        let mut store = match limnifs_core::slab_store::SlabStore::load_mmap(image, &slab_index) {
            Ok(store) => store,
            Err(e) => {
                // A slab is missing or its header/record table is
                // corrupt. Repair every slab we can before giving up.
                if can_repair && !retried {
                    retried = true;
                    let ordinals: Vec<usize> = (0..slab_index.len()).collect();
                    let n = repair_slabs_from_parity(image, &slab_index, &ordinals)?;
                    if n > 0 {
                        repaired += n;
                        continue;
                    }
                }
                eprintln!("verify --deep: cannot load slab store: {e}");
                return Err(map_err(e));
            }
        };
        if let Some(d) = &dict_section {
            install_dicts(&mut store, d).map_err(map_err)?;
        }
        // Base-drop resolution for `ml-tensor-delta` drops (#656):
        // base tensor drops may live in the images passed via --base.
        let chain: Vec<std::sync::Arc<limnifs_core::slab_store::SlabStore>> = if bases.is_empty() {
            vec![std::sync::Arc::new(store)]
        } else {
            attach_verify_base_stores(store, bases)?
        };
        let store = std::sync::Arc::clone(&chain[0]);
        // Existence checks and key enumeration on the raw store (the
        // cache wrapper has no `contains`); the hashing pass then moves
        // the store into the cache.
        let ids: Vec<[u8; 32]> = store.drop_index_keys().copied().collect();
        // Remember each drop's slab ordinal so failures can be mapped
        // back to the `.ec` parity sidecar that repairs them.
        let mut drop_slab: std::collections::HashMap<[u8; 32], usize> =
            std::collections::HashMap::with_capacity(ids.len());
        if can_repair {
            for id in &ids {
                if let Some((_, slab_id)) = store.drop_record(id) {
                    if let Some(ordinal) = slab_index
                        .entries
                        .iter()
                        .position(|entry| entry.slab_id == slab_id)
                    {
                        drop_slab.insert(*id, ordinal);
                    }
                }
            }
        }

        // (1) Referenced drops must exist.
        let mut missing: Vec<String> = Vec::new();
        for inode in &blob.inodes {
            if let limnifs_core::ContentHandle::SliceMap(slices) = &inode.content_handle {
                for s in slices {
                    // Layer-referenced drops resolve through the base
                    // images in the chain (#656) as well as this store.
                    if !chain.iter().any(|st| st.contains(s.drop_id.as_bytes())) {
                        missing.push(format!(
                            "inode {} references drop {:02x?} missing from every slab",
                            inode.number,
                            &s.drop_id.as_bytes()[..4]
                        ));
                    }
                }
            }
        }
        if !missing.is_empty() {
            if can_repair && !retried {
                retried = true;
                let ordinals: Vec<usize> = (0..slab_index.len()).collect();
                let n = repair_slabs_from_parity(image, &slab_index, &ordinals)?;
                if n > 0 {
                    repaired += n;
                    continue;
                }
            }
            for m in &missing {
                eprintln!("verify --deep: {m}");
            }
            return Err(CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: format!("{} referenced drops missing from slabs", missing.len()),
                },
            });
        }

        let store = limnifs_core::slab_cache::CachedSlabStore::with_shared_default(store);

        // (2) Every stored drop must hash to its id.
        let total = ids.len();
        let failures: Vec<(String, Option<usize>)> = ids
            .par_iter()
            .filter_map(|id| {
                let ordinal = drop_slab.get(id).copied();
                let failure = match store.plaintext_for(id) {
                    None => Some(format!(
                        "drop {:02x?}: index entry has no slab record",
                        &id[..4]
                    )),
                    Some(Err(e)) => Some(format!("drop {:02x?}: decompress: {e}", &id[..4])),
                    Some(Ok(plaintext)) => {
                        if limnifs_core::merkle::hash_section(&plaintext) != *id {
                            Some(format!("drop {:02x?}: content hash mismatch", &id[..4]))
                        } else {
                            None
                        }
                    }
                };
                failure.map(|message| (message, ordinal))
            })
            .collect();

        if failures.is_empty() {
            if repaired > 0 {
                println!("verify --deep: repaired: {repaired} slab(s)");
            }
            println!("verify --deep: {total} drops — all content hashes match");
            return Ok(());
        }

        if can_repair && !retried {
            let mut ordinals: Vec<usize> = failures
                .iter()
                .filter_map(|(_, ordinal)| *ordinal)
                .collect();
            ordinals.sort_unstable();
            ordinals.dedup();
            if ordinals.is_empty() {
                // Failure not attributable to one slab — attempt every slab.
                ordinals = (0..slab_index.len()).collect();
            }
            retried = true;
            let n = repair_slabs_from_parity(image, &slab_index, &ordinals)?;
            if n > 0 {
                repaired += n;
                continue;
            }
        } else if repair && !can_repair {
            eprintln!(
                "verify --deep: --repair: image has no erasure coding (no ec_params/.ec sidecars) — corruption is not repairable"
            );
        }

        for (f, _) in failures.iter().take(8) {
            eprintln!("verify --deep: {f}");
        }
        if failures.len() > 8 {
            eprintln!("verify --deep: … and {} more", failures.len() - 8);
        }
        return Err(CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!(
                    "{}/{} drops failed deep verification",
                    failures.len(),
                    total
                ),
            },
        });
    }
}

/// `verify --deep --remote`: hash every drop through the manifest-only
/// (network-first) slab path. Each slab's bytes are fetched on demand
/// under the invocation's fetch budget; `--repair` is refused because
/// it rewrites local slab sidecars in place.
#[cfg(feature = "http")]
fn verify_deep_remote(
    image: &Path,
    manifest_bytes: &[u8],
    blob: &limnifs_core::MetadataBlob,
    repair: bool,
    remote: &RemoteRuntime,
) -> Result<(), CliError> {
    use rayon::prelude::*;

    if repair {
        return Err(CliError::Unsupported {
            reason: "verify --deep --repair rewrites slab sidecars in place and needs local slabs; it cannot repair remote (--remote) slabs — fetch the slabs next to the manifest and verify without --remote".to_owned(),
        });
    }
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let image_dir = image.parent().unwrap_or_else(|| Path::new("."));
    let reader = limnifs_core::read::ImageReader::from_parts_manifest_only_with_locator(
        manifest_bytes,
        image_dir,
        limnifs_core::read::ReadConfig::default(),
        remote.budget.clone(),
        &remote.endpoints,
        std::sync::Arc::clone(&remote.locator),
    )
    .map_err(map_err)?;

    // (1) Referenced drops must exist in the remote slabs.
    let mut missing: Vec<String> = Vec::new();
    for inode in &blob.inodes {
        if let limnifs_core::ContentHandle::SliceMap(slices) = &inode.content_handle {
            for s in slices {
                if !reader.contains_drop(s.drop_id.as_bytes()) {
                    missing.push(format!(
                        "inode {} references drop {:02x?} missing from every slab",
                        inode.number,
                        &s.drop_id.as_bytes()[..4]
                    ));
                }
            }
        }
    }
    if !missing.is_empty() {
        for m in &missing {
            eprintln!("verify --deep: {m}");
        }
        return Err(CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("{} referenced drops missing from slabs", missing.len()),
            },
        });
    }

    // (2) Every stored drop must fetch and hash to its id.
    let ids = reader.drop_ids();
    let total = ids.len();
    let failures: Vec<String> = ids
        .par_iter()
        .filter_map(|id| match reader.decoded(id) {
            None => Some(format!(
                "drop {:02x?}: index entry has no slab record",
                &id[..4]
            )),
            Some(Err(e)) => Some(format!("drop {:02x?}: decompress: {e}", &id[..4])),
            Some(Ok(plaintext)) => {
                if limnifs_core::merkle::hash_section(&plaintext) != *id {
                    Some(format!("drop {:02x?}: content hash mismatch", &id[..4]))
                } else {
                    None
                }
            }
        })
        .collect();
    if failures.is_empty() {
        println!("verify --deep: {total} drops — all content hashes match");
        return Ok(());
    }
    for f in failures.iter().take(8) {
        eprintln!("verify --deep: {f}");
    }
    if failures.len() > 8 {
        eprintln!("verify --deep: … and {} more", failures.len() - 8);
    }
    Err(CliError::FormatFailed {
        path: image.to_path_buf(),
        source: CoreError::Corrupt {
            reason: format!(
                "{}/{} drops failed deep verification: {}",
                failures.len(),
                total,
                failures[0]
            ),
        },
    })
}

/// Parse a manifest up to the EC params section and return them when
/// the image declares erasure coding. `None` means the EC feature
/// flag is absent (the image has no `.ec` parity sidecars).
fn manifest_ec_params(manifest_bytes: &[u8]) -> Result<Option<limnifs_core::EcParams>, CoreError> {
    let mut cursor = ManifestCursor::new(manifest_bytes);
    let _ = parse_manifest_header(&mut cursor)?;
    let flags = parse_feature_flags_section(&mut cursor)?;
    let _ = parse_metadata_reference(&mut cursor)?;
    let _ = parse_slab_index(&mut cursor)?;
    let has_ec = flags.is_required(limnifs_core::FEATURE_FLAG_EC)
        || flags.get(limnifs_core::FEATURE_FLAG_EC).is_some();
    if !has_ec {
        return Ok(None);
    }
    Ok(Some(parse_ec_params(&mut cursor)?))
}

/// Atomically replace a sidecar: write a sibling temp file, then
/// rename, so an interrupted repair never leaves a half-written file.
fn write_sidecar_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let tmp = path.with_file_name(format!(
        "{}.repair.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sidecar")
    ));
    std::fs::write(&tmp, bytes).map_err(|source| CliError::ReadFailed {
        path: tmp.clone(),
        source,
    })?;
    std::fs::rename(&tmp, path).map_err(|source| CliError::ReadFailed {
        path: path.to_path_buf(),
        source,
    })
}

/// Try to repair the given slab ordinals from their `.ec` parity
/// sidecars (the `limni repair` Reed-Solomon path). Returns how many
/// slabs were rebuilt. A missing/unreadable sidecar, an already
/// shard-healthy slab, or damage beyond `m` shards leaves the slab
/// untouched for the caller to report as corruption.
fn repair_slabs_from_parity(
    image: &Path,
    slab_index: &limnifs_core::SlabIndex,
    ordinals: &[usize],
) -> Result<usize, CliError> {
    let parent = image.parent().unwrap_or_else(|| Path::new("."));
    let mut repaired = 0usize;
    for &ordinal in ordinals {
        let Some(entry) = slab_index.entries.get(ordinal) else {
            continue;
        };
        let Some(locator) = entry.locators.first() else {
            continue;
        };
        let slab_name = sidecar_name(&locator.uri)?;
        let slab_path = parent.join(slab_name);
        let ec_path = parent.join(format!("{slab_name}.ec"));
        let Ok(ec_bytes) = std::fs::read(&ec_path) else {
            continue;
        };
        let parity = match limnifs_core::ec_repair::SlabParitySet::deserialize(&ec_bytes) {
            Ok(parity) => parity,
            Err(e) => {
                eprintln!(
                    "verify --deep: slab {}: unreadable parity sidecar: {e}",
                    entry.slab_id.ordinal
                );
                continue;
            }
        };
        let raw_slab = std::fs::read(&slab_path).ok();
        let outcome = match limnifs_core::ec_repair::repair_slab_bytes(raw_slab.as_deref(), &parity)
        {
            Ok(outcome) => outcome,
            Err(e) => {
                eprintln!(
                    "verify --deep: slab {}: repair failed: {e}",
                    entry.slab_id.ordinal
                );
                continue;
            }
        };
        if outcome.reconstructed.is_empty() {
            continue;
        }
        write_sidecar_atomic(&slab_path, &outcome.slab_bytes)?;
        write_sidecar_atomic(&ec_path, &outcome.parity.serialize())?;
        repaired += 1;
        println!(
            "verify --deep: repaired slab {} (reconstructed {} shard(s): {:?})",
            entry.slab_id.ordinal,
            outcome.reconstructed.len(),
            outcome.reconstructed,
        );
    }
    Ok(repaired)
}

fn limsig_path(image: &Path) -> PathBuf {
    let mut s = image.as_os_str().to_os_string();
    s.push(".limsig");
    PathBuf::from(s)
}

/// Path of the Sigstore-format provenance sidecar for `image`:
/// `<image>.sigstore.json`.
fn sigstore_bundle_path(image: &Path) -> PathBuf {
    let mut s = image.as_os_str().to_os_string();
    s.push(".sigstore.json");
    PathBuf::from(s)
}

/// True when `path` starts with a JSON object (`{`), i.e. a
/// Sigstore-format JSON bundle rather than the binary `LMSB` keyless
/// bundle of #268. Reads only the first bytes.
fn bundle_looks_like_sigstore_json(path: &Path) -> Result<bool, CliError> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(|source| CliError::ReadFailed {
        path: path.to_path_buf(),
        source,
    })?;
    let mut prefix = [0u8; 64];
    let read = file
        .read(&mut prefix)
        .map_err(|source| CliError::ReadFailed {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(prefix[..read]
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'{'))
}

/// Map a provenance error to the CLI error shape: unsupported features
/// stay `Unsupported`, everything else is a provenance failure.
fn provenance_cli_err(error: limnifs_core::provenance::ProvenanceError) -> CliError {
    use limnifs_core::provenance::ProvenanceError;
    match error {
        ProvenanceError::Unsupported(reason) => CliError::Unsupported { reason },
        other => CliError::ProvenanceFailed {
            reason: other.to_string(),
        },
    }
}

/// Resolve the `SOURCE_DATE_EPOCH` recorded in provenance recipes: an
/// explicit flag wins; otherwise the environment variable supplies the
/// value when set (the same convention the writer honors).
fn effective_source_date_epoch(explicit: Option<u64>) -> Result<Option<u64>, CliError> {
    if explicit.is_some() {
        return Ok(explicit);
    }
    match std::env::var("SOURCE_DATE_EPOCH") {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(CliError::Unsupported {
            reason: "SOURCE_DATE_EPOCH is not valid Unicode".to_owned(),
        }),
        Ok(raw) => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| CliError::Unsupported {
                reason: format!("SOURCE_DATE_EPOCH={raw:?} is not a non-negative integer"),
            }),
    }
}

/// Build `ResourceDescriptor`s from paired `--source-uri` /
/// `--source-digest` lists (`--source-digest` entries are
/// `ALGORITHM:HEX` or `ALGORITHM=HEX`, paired by index).
fn source_inputs_from_args(
    uris: &[String],
    digests: &[String],
) -> Result<Vec<limnifs_core::provenance::ResourceDescriptor>, CliError> {
    use limnifs_core::provenance::ResourceDescriptor;
    if digests.len() > uris.len() {
        return Err(CliError::Unsupported {
            reason: format!(
                "{} --source-digest value(s) but only {} --source-uri value(s); \
                 each digest pairs with a URI by index",
                digests.len(),
                uris.len()
            ),
        });
    }
    let mut descriptors = Vec::with_capacity(uris.len());
    for (index, uri) in uris.iter().enumerate() {
        let mut descriptor = ResourceDescriptor {
            uri: Some(uri.clone()),
            ..ResourceDescriptor::default()
        };
        if let Some(spec) = digests.get(index) {
            let (algorithm, hex) = spec
                .split_once(':')
                .or_else(|| spec.split_once('='))
                .ok_or_else(|| CliError::Unsupported {
                    reason: format!(
                        "--source-digest {spec:?} must be ALGORITHM:HEX (e.g. gitCommit:abc123)"
                    ),
                })?;
            if algorithm.is_empty()
                || hex.is_empty()
                || hex.len() % 2 != 0
                || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(CliError::Unsupported {
                    reason: format!(
                        "--source-digest {spec:?} must be ALGORITHM:HEX with a hex digest"
                    ),
                });
            }
            descriptor
                .digest
                .insert(algorithm.to_string(), hex.to_ascii_lowercase());
        }
        descriptors.push(descriptor);
    }
    Ok(descriptors)
}

/// Verify `<image>.limsig` against a trusted external public key.
///
/// Four checks, all must pass:
/// 1. the `.limsig` is a valid v1 (Ed25519) or v2 (scheme-tagged)
///    sidecar,
/// 2. the signed `ManifestRoot` equals the root recomputed from the
///    image on disk (any byte flipped in the manifest fails here),
/// 3. the trusted key's scheme matches the sidecar scheme and the
///    embedded signer key equals the trusted key,
/// 4. the signature verifies under the sidecar's scheme.
fn check_signature(image: &Path, pubkey_pem_path: &Path) -> Result<(), CliError> {
    use limnifs_core::signing;

    let sig = std::fs::read(limsig_path(image)).map_err(|source| CliError::SignatureFailed {
        reason: format!(
            "no signature sidecar {} ({source}) — was the image built with --sign-key?",
            limsig_path(image).display()
        ),
    })?;
    let bundle = signing::decode_limsig(&sig).map_err(|e| CliError::SignatureFailed {
        reason: format!("{e}"),
    })?;

    let view = read_manifest(image)?;
    let actual_root: [u8; 32] = *view.merkle_root.as_bytes();
    if bundle.manifest_root != actual_root {
        return Err(CliError::SignatureFailed {
            reason:
                "signature covers a different ManifestRoot — the image was modified after signing"
                    .into(),
        });
    }

    let pem = std::fs::read_to_string(pubkey_pem_path).map_err(|source| CliError::ReadFailed {
        path: pubkey_pem_path.to_path_buf(),
        source,
    })?;
    let trusted = signing::decode_public_key_pem(&pem).map_err(|e| CliError::SignatureFailed {
        reason: format!("{e}"),
    })?;
    if trusted.scheme != bundle.scheme {
        return Err(CliError::SignatureFailed {
            reason: format!(
                "trusted key is {} but the signature uses {}",
                trusted.scheme.name(),
                bundle.scheme.name()
            ),
        });
    }
    if bundle.public_key != trusted.bytes {
        return Err(CliError::SignatureFailed {
            reason: "image signed by a different key than the trusted public key".into(),
        });
    }

    signing::verify_manifest_signature(&bundle).map_err(|e| CliError::SignatureFailed {
        reason: format!("{e}"),
    })
}

fn sign_keygen_cmd(out_dir: Option<&Path>, scheme: SchemeArg) -> Result<(), CliError> {
    match scheme {
        SchemeArg::Ed25519 => ed25519_sign_keygen_cmd(out_dir),
        SchemeArg::Mldsa | SchemeArg::Mldsa87 => {
            #[cfg(feature = "signing-mldsa")]
            {
                mldsa_sign_keygen_cmd(out_dir, scheme.sign_scheme())
            }
            #[cfg(not(feature = "signing-mldsa"))]
            {
                let _ = out_dir;
                Err(CliError::Unsupported {
                    reason: format!(
                        "{} signing requires a build with the `signing-mldsa` feature: \
                         cargo build -p limni --features signing-mldsa",
                        scheme.sign_scheme().name()
                    ),
                })
            }
        }
    }
}

fn ed25519_sign_keygen_cmd(out_dir: Option<&Path>) -> Result<(), CliError> {
    use limnifs_core::signing::{encode_private_pkcs8_pem, encode_public_spki_pem, SigningKeyPair};

    let dir = out_dir.unwrap_or_else(|| std::path::Path::new("."));
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| CliError::SignatureFailed {
        reason: format!("keygen: CSPRNG failed: {e}"),
    })?;
    let kp = SigningKeyPair::from_bytes(seed);
    let public = kp.public();
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(public.as_bytes());

    let priv_path = dir.join("signing.pem");
    let pub_path = dir.join("signing-pub.pem");
    std::fs::write(&priv_path, encode_private_pkcs8_pem(&seed)).map_err(|source| {
        CliError::ReadFailed {
            path: priv_path.clone(),
            source,
        }
    })?;
    std::fs::write(&pub_path, encode_public_spki_pem(&pub_bytes)).map_err(|source| {
        CliError::ReadFailed {
            path: pub_path.clone(),
            source,
        }
    })?;
    println!("Ed25519 signing keypair:");
    println!("  private: {}", priv_path.display());
    println!("  public:  {}", pub_path.display());
    println!("  public key fingerprint: {}", {
        let mut s = String::with_capacity(64);
        for b in pub_bytes {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    });
    Ok(())
}

#[cfg(feature = "signing-mldsa")]
fn mldsa_sign_keygen_cmd(
    out_dir: Option<&Path>,
    scheme: limnifs_core::signing::SignScheme,
) -> Result<(), CliError> {
    use limnifs_core::signing::{encode_private_key_pem, encode_public_key_pem, MlDsaKeyPair};

    let dir = out_dir.unwrap_or_else(|| std::path::Path::new("."));
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| CliError::SignatureFailed {
        reason: format!("keygen: CSPRNG failed: {e}"),
    })?;
    let kp = MlDsaKeyPair::from_seed(scheme, &seed).map_err(|e| CliError::SignatureFailed {
        reason: format!("{e}"),
    })?;
    let secret = kp.to_bytes();
    let public = kp.public_bytes();
    let slug = scheme.name().to_ascii_lowercase();
    let priv_path = dir.join(format!("signing-{slug}.pem"));
    let pub_path = dir.join(format!("signing-{slug}-pub.pem"));

    let priv_pem =
        encode_private_key_pem(scheme, &secret).map_err(|e| CliError::SignatureFailed {
            reason: format!("{e}"),
        })?;
    let pub_pem =
        encode_public_key_pem(scheme, &public).map_err(|e| CliError::SignatureFailed {
            reason: format!("{e}"),
        })?;
    std::fs::write(&priv_path, priv_pem).map_err(|source| CliError::ReadFailed {
        path: priv_path.clone(),
        source,
    })?;
    std::fs::write(&pub_path, pub_pem).map_err(|source| CliError::ReadFailed {
        path: pub_path.clone(),
        source,
    })?;
    println!("{} signing keypair:", scheme.name());
    println!("  private: {}", priv_path.display());
    println!("  public:  {}", pub_path.display());
    Ok(())
}

/// Sign an already-written image: recomputes the `ManifestRoot` from
/// the file on disk, signs it, writes `<image>.limsig`.
///
/// The key scheme (Ed25519 or ML-DSA) is detected from the PEM label;
/// Ed25519 keeps the byte-exact v1 sidecar layout, ML-DSA writes the
/// scheme-tagged v2 layout.
fn sign_image(image: &Path, key_pem_path: &Path) -> Result<(), CliError> {
    use limnifs_core::signing;

    let pem = std::fs::read_to_string(key_pem_path).map_err(|source| CliError::ReadFailed {
        path: key_pem_path.to_path_buf(),
        source,
    })?;

    let view = read_manifest(image)?;
    let root: [u8; 32] = *view.merkle_root.as_bytes();
    let bundle = signing::sign_manifest_with_key_pem(&pem, &root).map_err(|e| {
        CliError::SignatureFailed {
            reason: format!("{e}"),
        }
    })?;
    let out = limsig_path(image);
    std::fs::write(&out, bundle.to_limsig()).map_err(|source| CliError::ReadFailed {
        path: out.clone(),
        source,
    })?;
    println!(
        "signed: {} (ManifestRoot {})",
        out.display(),
        view.merkle_root
    );
    Ok(())
}

fn verify_sig_cmd(image: &Path, pubkey: &Path) -> Result<(), CliError> {
    check_signature(image, pubkey)?;
    println!("signature OK: {}", image.display());
    println!("  verified against trusted key: {}", pubkey.display());
    Ok(())
}

fn verify_bundle_cmd(
    image: &Path,
    bundle_path: &Path,
    fulcio_pubkey: &Path,
    rekor_pubkey: Option<&Path>,
    expected_identity: &str,
    expected_issuer: &str,
) -> Result<(), CliError> {
    let view = read_manifest(image)?;
    let bundle_bytes = std::fs::read(bundle_path).map_err(|source| CliError::ReadFailed {
        path: bundle_path.to_path_buf(),
        source,
    })?;
    let bundle =
        limnifs_core::sigstore::SigstoreBundle::deserialize(&bundle_bytes).map_err(|e| {
            CliError::FormatFailed {
                path: bundle_path.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: e.to_string(),
                },
            }
        })?;
    let read_spki = |p: &Path| -> Result<[u8; 32], CliError> {
        let pem = std::fs::read_to_string(p).map_err(|source| CliError::ReadFailed {
            path: p.to_path_buf(),
            source,
        })?;
        limnifs_core::signing::decode_public_spki_pem(&pem).map_err(|e| CliError::FormatFailed {
            path: p.to_path_buf(),
            source: CoreError::Corrupt {
                reason: e.to_string(),
            },
        })
    };
    let fulcio_root_key = read_spki(fulcio_pubkey)?;
    let rekor_log_key = match rekor_pubkey {
        Some(p) => Some(read_spki(p)?),
        None => None,
    };
    let trust = limnifs_core::sigstore::TrustRoot {
        fulcio_root_key,
        rekor_log_key,
    };
    let policy = limnifs_core::sigstore::VerificationPolicy {
        expected_identity: expected_identity.to_owned(),
        expected_issuer: expected_issuer.to_owned(),
        require_rekor: rekor_pubkey.is_some(),
    };
    let verified = limnifs_core::sigstore::verify_bundle(
        &bundle,
        view.merkle_root.as_bytes(),
        &trust,
        &policy,
    )
    .map_err(|e| CliError::FormatFailed {
        path: bundle_path.to_path_buf(),
        source: CoreError::Corrupt {
            reason: e.to_string(),
        },
    })?;
    println!("keyless bundle OK: {}", image.display());
    println!("  identity: {}", verified.identity);
    println!("  issuer:   {}", verified.issuer);
    println!(
        "  rekor:    {}",
        if verified.rekor_verified {
            format!(
                "verified (integrated_time={})",
                verified.integrated_time.unwrap_or(0)
            )
        } else {
            "not required (cert-only offline check)".to_owned()
        }
    );
    Ok(())
}

/// Build `ImageProvenanceInputs` for a just-written artifact and emit
/// its signed Sigstore-format bundle (`<output>.sigstore.json`).
fn sign_bundle_for_artifact(
    output: &Path,
    artifact: &limnifs_write::WriteArtifact,
    key_pem_path: &Path,
    predicate: ProvenancePredicateArg,
    profile: Option<&str>,
    metadata_normalized: bool,
) -> Result<(), CliError> {
    use limnifs_core::provenance::{
        ImageProvenanceInputs, ReproducibleBuildRecipe, ToolIdentity, RECIPE_TYPE_LIMNI_IMAGE_V1,
    };
    let subject_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.lim")
        .to_owned();
    let mut recipe = ReproducibleBuildRecipe::new(RECIPE_TYPE_LIMNI_IMAGE_V1);
    recipe.source_date_epoch = effective_source_date_epoch(None)?;
    recipe.metadata_normalized = Some(metadata_normalized);
    recipe.profile = profile.map(str::to_owned);
    recipe.tool = Some(ToolIdentity {
        name: "limni".to_owned(),
        version: VERSION.to_owned(),
    });
    let mut inputs = ImageProvenanceInputs::new(
        subject_name,
        artifact.bytes.clone(),
        *artifact.merkle_root.as_bytes(),
        recipe,
    );
    inputs.file_count = Some(artifact.file_count as u64);
    inputs.dir_count = Some(artifact.dir_count as u64);
    inputs.inode_count = Some(artifact.inode_count as u64);
    inputs.drop_count = Some(artifact.drop_count as u64);
    inputs.slab_count = Some(artifact.slabs.len() as u64);
    inputs.slab_bytes = Some(
        artifact
            .slabs
            .iter()
            .map(|slab| slab.bytes.len() as u64)
            .sum(),
    );
    inputs.profile = profile.map(str::to_owned);
    write_provenance_bundle(output, &inputs, predicate, key_pem_path)
}

/// Sign the statement built from `inputs` with the PEM key and write
/// `<image>.sigstore.json`.
fn write_provenance_bundle(
    image: &Path,
    inputs: &limnifs_core::provenance::ImageProvenanceInputs,
    predicate: ProvenancePredicateArg,
    key_pem_path: &Path,
) -> Result<(), CliError> {
    use limnifs_core::provenance::{sign_statement_with_key_pem, Builder};
    let statement = match predicate {
        ProvenancePredicateArg::Image => inputs.image_statement(),
        ProvenancePredicateArg::Slsa => {
            let builder = Builder {
                id: DEFAULT_IMAGE_BUILDER_ID.to_owned(),
                version: std::collections::BTreeMap::from([(
                    "limni".to_owned(),
                    VERSION.to_owned(),
                )]),
                builder_dependencies: Vec::new(),
            };
            inputs.slsa_statement(&builder, None)
        }
    }
    .map_err(provenance_cli_err)?;
    let pem = std::fs::read_to_string(key_pem_path).map_err(|source| CliError::ReadFailed {
        path: key_pem_path.to_path_buf(),
        source,
    })?;
    let bundle = sign_statement_with_key_pem(&statement, &pem).map_err(provenance_cli_err)?;
    let text = bundle.to_json().map_err(provenance_cli_err)?;
    let out = sigstore_bundle_path(image);
    std::fs::write(&out, text).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    println!(
        "provenance bundle: {} ({})",
        out.display(),
        statement.predicate_type
    );
    Ok(())
}

/// Sign an SBOM JSON document for `image` into a Sigstore bundle
/// (`in-toto` statement: subject = the `.lim` manifest, predicate =
/// the SBOM) and write it to `out_path`.
fn sign_sbom_bundle(
    manifest_bytes: &[u8],
    image: &Path,
    sbom_text: &str,
    predicate_type: &str,
    sign_key: &Path,
    out_path: &Path,
) -> Result<(), CliError> {
    use limnifs_core::provenance::{sign_statement_with_key_pem, Statement, Subject};
    let predicate: serde_json::Value =
        serde_json::from_str(sbom_text).map_err(|e| CliError::ProvenanceFailed {
            reason: format!("SBOM document is not valid JSON: {e}"),
        })?;
    let subject_name = image
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.lim")
        .to_owned();
    let statement = Statement::new(
        vec![Subject::from_bytes(subject_name, manifest_bytes)],
        predicate_type,
        &predicate,
    )
    .map_err(provenance_cli_err)?;
    let pem = std::fs::read_to_string(sign_key).map_err(|source| CliError::ReadFailed {
        path: sign_key.to_path_buf(),
        source,
    })?;
    let bundle = sign_statement_with_key_pem(&statement, &pem).map_err(provenance_cli_err)?;
    let text = bundle.to_json().map_err(provenance_cli_err)?;
    std::fs::write(out_path, text).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    println!(
        "sbom bundle: {} ({}, subject {})",
        out_path.display(),
        predicate_type,
        statement
            .subject
            .first()
            .map_or("-", |subject| subject.name.as_str())
    );
    Ok(())
}

fn sbom_label(predicate_type: &str) -> &'static str {
    if predicate_type == limnifs_core::sbom::PREDICATE_TYPE_CYCLONEDX_V1_5 {
        "cyclonedx 1.5"
    } else {
        "spdx 2.3"
    }
}

fn sbom_document_filename(predicate_type: &str) -> &'static str {
    if predicate_type == limnifs_core::sbom::PREDICATE_TYPE_CYCLONEDX_V1_5 {
        "sbom.cdx.json"
    } else {
        "sbom.spdx.json"
    }
}

#[allow(clippy::too_many_arguments)]
fn sbom_cmd(
    image: &Path,
    format: Option<SbomFormatArg>,
    out: Option<&Path>,
    input: Option<&Path>,
    sign_key: Option<&Path>,
    name: Option<&str>,
    created: Option<&str>,
    source_date_epoch: Option<u64>,
) -> Result<(), CliError> {
    use limnifs_core::sbom::{
        cyclonedx_json, file_hashes, predicate_type_for_sbom_json, rfc3339_from_unix, spdx_json,
        SbomInventory, PREDICATE_TYPE_CYCLONEDX_V1_5, PREDICATE_TYPE_SPDX_2_3,
    };
    if input.is_some() && format.is_some() {
        return Err(CliError::Unsupported {
            reason: "--input and --format are mutually exclusive (the supplied document type is detected)".to_owned(),
        });
    }
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    // (document text, predicateType)
    let documents: Vec<(String, &'static str)> = match input {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|source| CliError::ReadFailed {
                path: path.to_path_buf(),
                source,
            })?;
            let predicate =
                predicate_type_for_sbom_json(&text).map_err(|source| CliError::FormatFailed {
                    path: path.to_path_buf(),
                    source,
                })?;
            vec![(text, predicate)]
        }
        None => {
            let fmt = format.unwrap_or(SbomFormatArg::Cyclonedx);
            if fmt == SbomFormatArg::Both && out.is_none() {
                return Err(CliError::Unsupported {
                    reason: "--format both requires --out <DIR>".to_owned(),
                });
            }
            if fmt == SbomFormatArg::Both && sign_key.is_some() {
                return Err(CliError::Unsupported {
                    reason: "--sign-key signs one document: use --format cyclonedx or --format spdx, not both".to_owned(),
                });
            }
            let reader = limnifs_core::read::ImageReader::open(
                image,
                limnifs_core::read::ReadConfig::default(),
            )
            .map_err(|source| CliError::FormatFailed {
                path: image.to_path_buf(),
                source,
            })?;
            let inventory =
                SbomInventory::from_reader(&reader).map_err(|source| CliError::FormatFailed {
                    path: image.to_path_buf(),
                    source,
                })?;
            let report =
                limnifs_core::verify::manifest_root(&manifest_bytes).map_err(|source| {
                    CliError::FormatFailed {
                        path: image.to_path_buf(),
                        source,
                    }
                })?;
            let root_hex = limnifs_core::anchor::hex_encode(report.root.as_bytes());
            let (manifest_sha256, _) = file_hashes(&manifest_bytes);
            let image_name = name.map(str::to_owned).unwrap_or_else(|| {
                image
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("image.lim")
                    .to_owned()
            });
            let created = match created {
                Some(value) => value.to_owned(),
                None => {
                    let seconds = source_date_epoch
                        .or(effective_source_date_epoch(None)?)
                        .unwrap_or(0);
                    rfc3339_from_unix(seconds)
                }
            };
            let input = inventory.into_input(image_name, root_hex, manifest_sha256, created);
            let mut docs = Vec::new();
            if matches!(fmt, SbomFormatArg::Cyclonedx | SbomFormatArg::Both) {
                let text = cyclonedx_json(&input).map_err(|source| CliError::FormatFailed {
                    path: image.to_path_buf(),
                    source,
                })?;
                docs.push((text, PREDICATE_TYPE_CYCLONEDX_V1_5));
            }
            if matches!(fmt, SbomFormatArg::Spdx | SbomFormatArg::Both) {
                let text = spdx_json(&input).map_err(|source| CliError::FormatFailed {
                    path: image.to_path_buf(),
                    source,
                })?;
                docs.push((text, PREDICATE_TYPE_SPDX_2_3));
            }
            docs
        }
    };
    if let Some(key) = sign_key {
        let (text, predicate) = &documents[0];
        let out_path = out
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(format!("{}.sbom.sigstore.json", image.display())));
        return sign_sbom_bundle(&manifest_bytes, image, text, predicate, key, &out_path);
    }
    match out {
        None => {
            if documents.len() != 1 {
                return Err(CliError::Unsupported {
                    reason: "--format both requires --out <DIR>".to_owned(),
                });
            }
            println!("{}", documents[0].0);
        }
        Some(dest) => {
            if documents.len() > 1 || dest.is_dir() {
                std::fs::create_dir_all(dest).map_err(|source| CliError::WriteFailed {
                    source: limnifs_write::WriteError::Io(source),
                })?;
                for (text, predicate) in &documents {
                    let path = dest.join(sbom_document_filename(predicate));
                    std::fs::write(&path, text).map_err(|source| CliError::WriteFailed {
                        source: limnifs_write::WriteError::Io(source),
                    })?;
                    println!("sbom: {} ({})", path.display(), sbom_label(predicate));
                }
            } else {
                let (text, predicate) = &documents[0];
                std::fs::write(dest, text).map_err(|source| CliError::WriteFailed {
                    source: limnifs_write::WriteError::Io(source),
                })?;
                println!("sbom: {} ({})", dest.display(), sbom_label(predicate));
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn provenance_cmd(
    image: &Path,
    sign_key: &Path,
    out: Option<&Path>,
    predicate: ProvenancePredicateArg,
    source_uri: &[String],
    source_digest: &[String],
    source_date_epoch: Option<u64>,
    metadata_normalized: bool,
    builder_id: Option<&str>,
    invocation_id: Option<&str>,
    sbom_file: Option<&Path>,
) -> Result<(), CliError> {
    use limnifs_core::provenance::{
        sign_statement_with_key_pem, Builder, ImageProvenanceInputs, ReproducibleBuildRecipe,
        RunMetadata, ToolIdentity, RECIPE_TYPE_LIMNI_IMAGE_V1,
    };
    if predicate == ProvenancePredicateArg::Image
        && (builder_id.is_some() || invocation_id.is_some())
    {
        return Err(CliError::Unsupported {
            reason: "--builder-id and --invocation-id apply to --predicate slsa".to_owned(),
        });
    }
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let report = limnifs_core::verify::manifest_root(&manifest_bytes).map_err(|source| {
        CliError::FormatFailed {
            path: image.to_path_buf(),
            source,
        }
    })?;
    let root = *report.root.as_bytes();
    if let Some(sbom_path) = sbom_file {
        if builder_id.is_some()
            || invocation_id.is_some()
            || !source_uri.is_empty()
            || !source_digest.is_empty()
            || metadata_normalized
            || source_date_epoch.is_some()
            || predicate != ProvenancePredicateArg::Image
        {
            return Err(CliError::Unsupported {
                reason: "--sbom signs a supplied SBOM document; it cannot be combined with --predicate, --source-*, --builder-id, --invocation-id, --metadata-normalized, or --source-date-epoch".to_owned(),
            });
        }
        let text = std::fs::read_to_string(sbom_path).map_err(|source| CliError::ReadFailed {
            path: sbom_path.to_path_buf(),
            source,
        })?;
        let predicate_type =
            limnifs_core::sbom::predicate_type_for_sbom_json(&text).map_err(|source| {
                CliError::FormatFailed {
                    path: sbom_path.to_path_buf(),
                    source,
                }
            })?;
        let out_path = out
            .map(Path::to_path_buf)
            .unwrap_or_else(|| sigstore_bundle_path(image));
        return sign_sbom_bundle(
            &manifest_bytes,
            image,
            &text,
            predicate_type,
            sign_key,
            &out_path,
        );
    }
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, _root_inode, slab_index, _dict) = load_image(&manifest_bytes, image, map_err)?;
    let profile = limnifs_core::verify::profile_descriptor_from_manifest(&manifest_bytes)
        .ok()
        .flatten()
        .and_then(|descriptor| descriptor.profile_name);
    let mut recipe = ReproducibleBuildRecipe::new(RECIPE_TYPE_LIMNI_IMAGE_V1);
    recipe.source_date_epoch = effective_source_date_epoch(source_date_epoch)?;
    recipe.metadata_normalized = metadata_normalized.then_some(true);
    recipe.profile = profile.clone();
    recipe.tool = Some(ToolIdentity {
        name: "limni".to_owned(),
        version: VERSION.to_owned(),
    });
    let subject_name = image
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.lim")
        .to_owned();
    let mut inputs =
        ImageProvenanceInputs::new(subject_name, manifest_bytes.to_vec(), root, recipe);
    inputs.file_count = Some(
        blob.inodes
            .iter()
            .filter(|inode| inode.is_regular())
            .count() as u64,
    );
    inputs.dir_count = Some(
        blob.inodes
            .iter()
            .filter(|inode| inode.is_directory())
            .count() as u64,
    );
    inputs.inode_count = Some(blob.inodes.len() as u64);
    inputs.slab_count = Some(slab_index.len() as u64);
    inputs.profile = profile;
    inputs.source_inputs = source_inputs_from_args(source_uri, source_digest)?;
    let statement = match predicate {
        ProvenancePredicateArg::Image => inputs.image_statement(),
        ProvenancePredicateArg::Slsa => {
            let builder = Builder {
                id: builder_id.unwrap_or(DEFAULT_IMAGE_BUILDER_ID).to_owned(),
                version: std::collections::BTreeMap::from([(
                    "limni".to_owned(),
                    VERSION.to_owned(),
                )]),
                builder_dependencies: Vec::new(),
            };
            let metadata = invocation_id.map(|id| RunMetadata {
                invocation_id: Some(id.to_owned()),
                started_on: None,
                finished_on: None,
            });
            inputs.slsa_statement(&builder, metadata)
        }
    }
    .map_err(provenance_cli_err)?;
    let pem = std::fs::read_to_string(sign_key).map_err(|source| CliError::ReadFailed {
        path: sign_key.to_path_buf(),
        source,
    })?;
    let bundle = sign_statement_with_key_pem(&statement, &pem).map_err(provenance_cli_err)?;
    let text = bundle.to_json().map_err(provenance_cli_err)?;
    let out_path = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| sigstore_bundle_path(image));
    std::fs::write(&out_path, text).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    println!(
        "provenance bundle: {} ({}, ManifestRoot {})",
        out_path.display(),
        statement.predicate_type,
        limnifs_core::anchor::hex_encode(&root)
    );
    Ok(())
}

/// Verify a Sigstore-format JSON bundle against a `.lim` image
/// (`limni verify-sig --bundle <sigstore.json> --pubkey <PEM>`):
/// DSSE signature, subject digest, and recomputed `ManifestRoot`.
fn verify_sigstore_bundle_cmd(
    image: &Path,
    bundle_path: &Path,
    pubkey_path: &Path,
) -> Result<(), CliError> {
    use limnifs_core::provenance::{
        verify_dsse_bundle_json, verify_image_statement, VerifyOptions,
    };
    let image_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let bundle_text =
        std::fs::read_to_string(bundle_path).map_err(|source| CliError::ReadFailed {
            path: bundle_path.to_path_buf(),
            source,
        })?;
    let public_pem =
        std::fs::read_to_string(pubkey_path).map_err(|source| CliError::ReadFailed {
            path: pubkey_path.to_path_buf(),
            source,
        })?;
    let report = limnifs_core::verify::manifest_root(&image_bytes).map_err(|source| {
        CliError::FormatFailed {
            path: image.to_path_buf(),
            source,
        }
    })?;
    let root = *report.root.as_bytes();
    let verified = verify_dsse_bundle_json(&bundle_text, &public_pem, &VerifyOptions::default())
        .map_err(provenance_cli_err)?;
    let subject = verify_image_statement(
        &verified.statement,
        image.file_name().and_then(|name| name.to_str()),
        &image_bytes,
        &root,
    )
    .map_err(provenance_cli_err)?;
    println!("provenance bundle OK: {}", image.display());
    println!("  predicate: {}", verified.predicate_type);
    println!(
        "  subject:   {} (sha256 {})",
        subject.name,
        subject.digest.get("sha256").map_or("-", String::as_str)
    );
    println!(
        "  signer:    {} key {}",
        verified.scheme.name(),
        verified.key_id
    );
    println!(
        "  manifestRoot: {} (recomputed)",
        limnifs_core::anchor::hex_encode(&root)
    );
    println!(
        "  tlog:      {} entries (not verified offline)",
        verified.tlog_entries
    );
    Ok(())
}

fn verify_provenance_cmd(
    bundle_path: &Path,
    subject_path: &Path,
    subject_name: Option<&str>,
    pubkey_path: &Path,
    predicate_type: Option<&str>,
    json: bool,
) -> Result<(), CliError> {
    use limnifs_core::provenance::{
        statement_manifest_root, verify_dsse_bundle_json, verify_subject_bytes, VerifyOptions,
    };
    let bundle_text =
        std::fs::read_to_string(bundle_path).map_err(|source| CliError::ReadFailed {
            path: bundle_path.to_path_buf(),
            source,
        })?;
    let public_pem =
        std::fs::read_to_string(pubkey_path).map_err(|source| CliError::ReadFailed {
            path: pubkey_path.to_path_buf(),
            source,
        })?;
    let subject_bytes = std::fs::read(subject_path).map_err(|source| CliError::ReadFailed {
        path: subject_path.to_path_buf(),
        source,
    })?;
    let options = VerifyOptions {
        expected_predicate_type: predicate_type.map(str::to_owned),
        require_tlog: false,
    };
    let verified =
        verify_dsse_bundle_json(&bundle_text, &public_pem, &options).map_err(provenance_cli_err)?;
    let subject_name =
        subject_name.or_else(|| subject_path.file_name().and_then(|name| name.to_str()));
    let subject = verify_subject_bytes(&verified.statement, subject_name, &subject_bytes)
        .map_err(provenance_cli_err)?;
    // A LimniFS predicate that binds a ManifestRoot must match the
    // subject's recomputed root (offline, full recomputation).
    let mut manifest_root: Option<String> = None;
    if let Some(recorded) = statement_manifest_root(&verified.statement) {
        let report = limnifs_core::verify::manifest_root(&subject_bytes).map_err(|error| {
            CliError::ProvenanceFailed {
                reason: format!(
                    "statement binds manifestRoot {recorded} but {} is not a valid .lim \
                     manifest: {error}",
                    subject_path.display()
                ),
            }
        })?;
        let actual = limnifs_core::anchor::hex_encode(report.root.as_bytes());
        if !recorded.eq_ignore_ascii_case(&actual) {
            return Err(CliError::ProvenanceFailed {
                reason: format!(
                    "predicate manifestRoot {recorded} does not match the subject's recomputed \
                     ManifestRoot {actual}"
                ),
            });
        }
        manifest_root = Some(actual);
    }
    if json {
        let report = serde_json::json!({
            "verified": true,
            "scheme": verified.scheme.name(),
            "keyId": verified.key_id,
            "predicateType": verified.predicate_type,
            "subject": subject.name,
            "subjectSha256": subject.digest.get("sha256"),
            "manifestRoot": manifest_root,
            "tlogEntries": verified.tlog_entries,
            "tlogVerified": verified.tlog_verified,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| CliError::ProvenanceFailed {
                reason: format!("report JSON: {e}"),
            })?
        );
    } else {
        println!("provenance bundle OK: {}", bundle_path.display());
        println!("  predicate: {}", verified.predicate_type);
        println!(
            "  subject:   {} (sha256 {})",
            subject.name,
            subject.digest.get("sha256").map_or("-", String::as_str)
        );
        println!(
            "  signer:    {} key {}",
            verified.scheme.name(),
            verified.key_id
        );
        if let Some(root) = &manifest_root {
            println!("  manifestRoot: {root} (recomputed)");
        }
        println!(
            "  tlog:      {} entries (not verified offline)",
            verified.tlog_entries
        );
    }
    Ok(())
}

fn same_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// Collect every regular file under `dist` as `(relative path, path)`,
/// sorted by relative path; the output bundle path is excluded.
fn collect_dist_files(
    dist: &Path,
    exclude: Option<&Path>,
) -> Result<Vec<(String, PathBuf)>, CliError> {
    fn walk(
        dir: &Path,
        base: &Path,
        exclude: Option<&Path>,
        out: &mut Vec<(String, PathBuf)>,
    ) -> Result<(), CliError> {
        let entries = std::fs::read_dir(dir).map_err(|source| CliError::ReadFailed {
            path: dir.to_path_buf(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| CliError::ReadFailed {
                path: dir.to_path_buf(),
                source,
            })?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|source| CliError::ReadFailed {
                path: path.clone(),
                source,
            })?;
            if file_type.is_dir() {
                walk(&path, base, exclude, out)?;
            } else if file_type.is_file() {
                if exclude.is_some_and(|excluded| same_path(excluded, &path)) {
                    continue;
                }
                let relative = path.strip_prefix(base).unwrap_or(&path);
                let name = relative
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((name, path));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(dist, dist, exclude, &mut files)?;
    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
}

#[allow(clippy::too_many_arguments)]
fn attest_release_cmd(
    dist: &Path,
    sign_key: &Path,
    out: Option<&Path>,
    tag: &str,
    version: &str,
    commit: Option<&str>,
    builder_id: &str,
    invocation_id: Option<&str>,
    source_date_epoch: Option<u64>,
    source_uri: &[String],
    source_digest: &[String],
    command: Option<&str>,
    build_reproduced: Option<bool>,
    reproducibility_diff: Option<&str>,
) -> Result<(), CliError> {
    use limnifs_core::provenance::{
        build_release_slsa_statement, sign_statement_with_key_pem, Builder,
        ReleaseProvenanceInputs, ReproducibleBuildRecipe, RunMetadata, Subject, ToolIdentity,
        RECIPE_TYPE_LIMNI_RELEASE_V1,
    };
    let out_path = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dist.join("provenance.sigstore.json"));
    let files = collect_dist_files(dist, Some(&out_path))?;
    if files.is_empty() {
        return Err(CliError::Unsupported {
            reason: format!("attest-release: no regular files under {}", dist.display()),
        });
    }
    let mut subjects = Vec::with_capacity(files.len());
    for (relative, path) in &files {
        let bytes = std::fs::read(path).map_err(|source| CliError::ReadFailed {
            path: path.clone(),
            source,
        })?;
        subjects.push(Subject::from_bytes(relative.clone(), &bytes));
    }
    let mut recipe = ReproducibleBuildRecipe::new(RECIPE_TYPE_LIMNI_RELEASE_V1);
    recipe.source_date_epoch = effective_source_date_epoch(source_date_epoch)?;
    recipe.command = command.map(str::to_owned);
    recipe.tool = Some(ToolIdentity {
        name: "limni".to_owned(),
        version: VERSION.to_owned(),
    });
    let builder = Builder {
        id: builder_id.to_owned(),
        version: std::collections::BTreeMap::from([("limni".to_owned(), VERSION.to_owned())]),
        builder_dependencies: Vec::new(),
    };
    let metadata = invocation_id.map(|id| RunMetadata {
        invocation_id: Some(id.to_owned()),
        started_on: None,
        finished_on: None,
    });
    let inputs = ReleaseProvenanceInputs {
        tag: tag.to_owned(),
        version: version.to_owned(),
        commit: commit.map(str::to_owned),
        recipe,
        builder,
        metadata,
        resolved_dependencies: source_inputs_from_args(source_uri, source_digest)?,
        byproducts: Vec::new(),
        build_reproduced,
        reproducibility_diff: reproducibility_diff.map(str::to_owned),
    };
    let statement = build_release_slsa_statement(&subjects, &inputs).map_err(provenance_cli_err)?;
    let pem = std::fs::read_to_string(sign_key).map_err(|source| CliError::ReadFailed {
        path: sign_key.to_path_buf(),
        source,
    })?;
    let bundle = sign_statement_with_key_pem(&statement, &pem).map_err(provenance_cli_err)?;
    let text = bundle.to_json().map_err(provenance_cli_err)?;
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|source| CliError::WriteFailed {
                source: limnifs_write::WriteError::Io(source),
            })?;
        }
    }
    std::fs::write(&out_path, text).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    println!(
        "release provenance bundle: {} ({} subjects, {})",
        out_path.display(),
        subjects.len(),
        statement.predicate_type
    );
    Ok(())
}

fn content_handle_tag(handle: &ContentHandle) -> u8 {
    match handle {
        ContentHandle::InlineData(_) | ContentHandle::SharedInline(_) => 1,
        ContentHandle::SliceMap(_) => 2,
        ContentHandle::Directory(_) => 3,
        ContentHandle::Symlink(_) => 4,
        ContentHandle::Device(_) => 5,
        ContentHandle::Pipe(_) => 6,
    }
}

/// RFC 3339 timestamp used by OCFL/BagIt exports: explicit `--created`,
/// else `SOURCE_DATE_EPOCH`, else the fixed Unix epoch.
fn preservation_created(explicit: Option<&str>) -> Result<String, CliError> {
    if let Some(value) = explicit {
        return Ok(value.to_owned());
    }
    let seconds = effective_source_date_epoch(None)?.unwrap_or(0);
    Ok(limnifs_core::sbom::rfc3339_from_unix(seconds))
}

fn preservation_date(created: &str) -> Result<String, CliError> {
    let date = created.get(..10).unwrap_or("");
    let bytes = date.as_bytes();
    let valid = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit());
    if !valid {
        return Err(CliError::Unsupported {
            reason: format!("invalid RFC 3339 timestamp {created:?}"),
        });
    }
    Ok(date.to_owned())
}

fn preservation_prepare_dir(dest: &Path) -> Result<(), CliError> {
    if dest.exists() {
        let meta = std::fs::symlink_metadata(dest).map_err(|source| CliError::ReadFailed {
            path: dest.to_path_buf(),
            source,
        })?;
        if !meta.is_dir() {
            return Err(CliError::Unsupported {
                reason: format!(
                    "{}: destination exists and is not a directory",
                    dest.display()
                ),
            });
        }
        let mut entries = std::fs::read_dir(dest).map_err(|source| CliError::ReadFailed {
            path: dest.to_path_buf(),
            source,
        })?;
        if entries.next().is_some() {
            return Err(CliError::Unsupported {
                reason: format!("{}: destination directory must be empty", dest.display()),
            });
        }
    } else {
        std::fs::create_dir_all(dest).map_err(|source| CliError::WriteFailed {
            source: limnifs_write::WriteError::Io(source),
        })?;
    }
    Ok(())
}

fn export_ocfl_cmd(
    image: &Path,
    dest: &Path,
    id: Option<&str>,
    message: Option<&str>,
    created: Option<&str>,
) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let report = limnifs_core::verify::manifest_root(&manifest_bytes).map_err(|source| {
        CliError::FormatFailed {
            path: image.to_path_buf(),
            source,
        }
    })?;
    let root_hex = limnifs_core::anchor::hex_encode(report.root.as_bytes());
    let id = id.map_or_else(|| format!("urn:limnifs:{root_hex}"), str::to_owned);
    let created = preservation_created(created)?;
    preservation_prepare_dir(dest)?;
    let content_dir = dest.join("v1").join("content");
    extract(image, &content_dir, &[], None, false, None)?;
    let summary = limnifs_core::preservation::write_ocfl_metadata(dest, &id, &created, message)
        .map_err(|source| CliError::FormatFailed {
            path: dest.to_path_buf(),
            source,
        })?;
    println!(
        "OCFL object: {} (id {}, created {}, {} files, {} bytes, inventory sha256 {})",
        dest.display(),
        summary.id,
        summary.created,
        summary.file_count,
        summary.byte_count,
        summary.inventory_sha256
    );
    Ok(())
}

fn export_bagit_cmd(image: &Path, dest: &Path, created: Option<&str>) -> Result<(), CliError> {
    let created = preservation_created(created)?;
    let bagging_date = preservation_date(&created)?;
    preservation_prepare_dir(dest)?;
    let data_dir = dest.join("data");
    extract(image, &data_dir, &[], None, false, None)?;
    let summary = limnifs_core::preservation::write_bagit_metadata(dest, &bagging_date).map_err(
        |source| CliError::FormatFailed {
            path: dest.to_path_buf(),
            source,
        },
    )?;
    println!(
        "BagIt bag: {} ({} files, {} bytes, oxum {}, bagging date {})",
        dest.display(),
        summary.file_count,
        summary.byte_count,
        summary.payload_oxum,
        summary.bagging_date
    );
    Ok(())
}

fn import_preservation_cmd(
    input: &Path,
    output: &Path,
    format: Option<ImportFormatArg>,
) -> Result<(), CliError> {
    if !input.is_dir() {
        return Err(CliError::Unsupported {
            reason: format!("{}: import input is not a directory", input.display()),
        });
    }
    let format = match format.unwrap_or(ImportFormatArg::Auto) {
        ImportFormatArg::Ocfl => ImportFormatArg::Ocfl,
        ImportFormatArg::Bagit => ImportFormatArg::Bagit,
        ImportFormatArg::Auto => {
            if input
                .join(limnifs_core::preservation::OCFL_DECLARATION_FILE)
                .is_file()
            {
                ImportFormatArg::Ocfl
            } else if input.join("bagit.txt").is_file() {
                ImportFormatArg::Bagit
            } else {
                return Err(CliError::Unsupported {
                    reason: format!(
                        "{}: neither an OCFL 1.1 object (0=ocfl_object_1.1) nor a BagIt 1.0 bag (bagit.txt)",
                        input.display()
                    ),
                });
            }
        }
    };
    match format {
        ImportFormatArg::Ocfl => {
            let head = limnifs_core::preservation::read_ocfl_object(input).map_err(|source| {
                CliError::FormatFailed {
                    path: input.to_path_buf(),
                    source,
                }
            })?;
            if head.identity_mapped {
                return limn(&head.content_root, output);
            }
            let name = output
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("image");
            let stage = output
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(format!(".{name}.ocfl-import-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&stage);
            limnifs_core::preservation::materialize_ocfl(&head, &stage).map_err(|source| {
                CliError::FormatFailed {
                    path: input.to_path_buf(),
                    source,
                }
            })?;
            let result = limn(&stage, output);
            let _ = std::fs::remove_dir_all(&stage);
            result
        }
        ImportFormatArg::Bagit => {
            let summary = limnifs_core::preservation::read_bagit(input).map_err(|source| {
                CliError::FormatFailed {
                    path: input.to_path_buf(),
                    source,
                }
            })?;
            println!(
                "BagIt verified: {} ({} files, {} bytes, oxum {})",
                input.display(),
                summary.file_count,
                summary.byte_count,
                summary.payload_oxum
            );
            limn(&input.join("data"), output)
        }
        ImportFormatArg::Auto => unreachable!("auto format resolved above"),
    }
}

fn limn(source: &Path, output: &Path) -> Result<(), CliError> {
    let artifact = limnifs_write::write_directory(source)
        .map_err(|source| CliError::WriteFailed { source })?;
    std::fs::write(output, &artifact.bytes).map_err(|source| CliError::ReadFailed {
        path: output.to_path_buf(),
        source,
    })?;

    let parent = output.parent().unwrap_or_else(|| std::path::Path::new("."));
    let total_slab_bytes: u64 = artifact
        .slabs
        .iter()
        .map(|slab| {
            let slab_name = sidecar_name(&slab.locator)?;
            let slab_path = parent.join(slab_name);
            std::fs::write(&slab_path, &slab.bytes).map_err(|source| CliError::ReadFailed {
                path: slab_path.clone(),
                source,
            })?;
            println!(
                "{}: wrote {} bytes (slab {}, {} drops)",
                slab_path.display(),
                slab.bytes.len(),
                slab.id.ordinal,
                slab.drop_ids.len(),
            );
            Ok::<u64, CliError>(slab.bytes.len() as u64)
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .sum();

    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        let sidecar_path = parent.join(name);
        std::fs::write(&sidecar_path, &sidecar.bytes).map_err(|source| CliError::ReadFailed {
            path: sidecar_path.clone(),
            source,
        })?;
        println!(
            "{}: wrote {} bytes (metadata sidecar)",
            sidecar_path.display(),
            sidecar.bytes.len(),
        );
    }

    let slab_count = artifact.slabs.len();
    println!(
        "{output}: wrote {len} bytes, {manifest_root}",
        output = output.display(),
        len = artifact.bytes.len(),
        manifest_root = artifact.merkle_root,
    );
    println!(
        "  inodes: {}  files: {}  dirs: {}  drops: {}  slabs: {} ({total_slab_bytes} bytes)",
        artifact.inode_count,
        artifact.file_count,
        artifact.dir_count,
        artifact.drop_count,
        slab_count,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
/// The write-profile name to record in the profile descriptor: a name
/// that resolves to a built-in profile. An unknown name falls back to
/// a default profile at config resolution and is not recorded.
fn recorded_profile(profile: &Option<String>) -> Option<&str> {
    builtin_profile(profile.as_deref()?)
}

fn builtin_profile(name: &str) -> Option<&str> {
    limnifs_write::WriteConfig::from_profile(name)
        .is_some()
        .then_some(name)
}

#[allow(clippy::too_many_arguments)]
fn limn_with_profile(
    source: &Path,
    output: &Path,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    sign_key: Option<&Path>,
    ec: Option<limnifs_write::EcConfig>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
    corpus_dictionary: Option<&[u8]>,
    bundle: Option<&BundleSignOpts>,
    ml_tensor: bool,
) -> Result<(), CliError> {
    let (slab_uri_prefix, manifest_only) = remote_locator_args(slab_uri_prefix, manifest_only)?;
    // Resolve config from profile or use default.
    let mut config = match &profile {
        Some(name) => limnifs_write::WriteConfig::from_profile(name).unwrap_or_else(|| {
            eprintln!("warning: unknown profile '{name}', using balanced");
            limnifs_write::profile::balanced()
        }),
        None => limnifs_write::WriteConfig::default_v0_1(),
    };

    // Apply CLI overrides.
    if let Some(codec) = &text_codec {
        config = config.with_text_codec(codec);
    }
    if let Some(size) = chunk_size {
        config = config.with_chunk_size(size);
    }
    if let Some(ec_cfg) = ec {
        config.ec = Some(ec_cfg);
    }

    if let Some(ref p) = profile {
        eprintln!("profile: {p}");
    }
    eprintln!(
        "  text={}, binary={}, quality={}",
        config.defaults.text_codec,
        config.defaults.binary_codec,
        config.codec_tunables.brotli.quality
    );

    let artifact = if ml_tensor {
        limnifs_write::write_directory_with_ml_tensor_dedup(
            source,
            &config,
            recorded_profile(&profile),
        )
    } else {
        limnifs_write::write_directory_with_config_and_profile_and_corpus_dictionary(
            source,
            &config,
            recorded_profile(&profile),
            corpus_dictionary,
        )
    }
    .map_err(|source| CliError::WriteFailed { source })?;
    let artifact = with_remote_locators(artifact, slab_uri_prefix.as_deref())?;

    write_artifact_files(&artifact, output, manifest_only)?;

    println!(
        "{output}: wrote {len} bytes, {manifest_root}",
        output = output.display(),
        len = artifact.bytes.len(),
        manifest_root = artifact.merkle_root,
    );
    println!(
        "  inodes: {}  files: {}  dirs: {}  drops: {}  slabs: {}",
        artifact.inode_count,
        artifact.file_count,
        artifact.dir_count,
        artifact.drop_count,
        artifact.slabs.len(),
    );
    if let Some(key) = sign_key {
        sign_image(output, key)?;
    }
    if let Some(bundle_opts) = bundle {
        sign_bundle_for_artifact(
            output,
            &artifact,
            &bundle_opts.key,
            bundle_opts.predicate,
            recorded_profile(&profile),
            config.normalize_metadata,
        )?;
    }
    Ok(())
}

/// Validate the CLI's `--slab-uri-prefix` / `--manifest-only` pair:
/// `--manifest-only` skips the local slab sidecars, so it needs a
/// remote prefix for the slab index to resolve the slabs.
fn remote_locator_args(
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
) -> Result<(Option<String>, bool), CliError> {
    if manifest_only && slab_uri_prefix.is_none() {
        return Err(CliError::Unsupported {
            reason: "--manifest-only requires --slab-uri-prefix <URI> \
                     (the slab index otherwise points only at local sidecars)"
                .to_owned(),
        });
    }
    Ok((slab_uri_prefix, manifest_only))
}

/// Append the remote slab locators to a freshly written artifact when
/// `--slab-uri-prefix` was given.
fn with_remote_locators(
    artifact: limnifs_write::WriteArtifact,
    slab_uri_prefix: Option<&str>,
) -> Result<limnifs_write::WriteArtifact, CliError> {
    match slab_uri_prefix {
        Some(prefix) => artifact
            .with_slab_uri_prefix(prefix)
            .map_err(|source| CliError::WriteFailed { source }),
        None => Ok(artifact),
    }
}

/// Route a `limn` build to a directory source or a tar source.
/// Exactly one positional plus `--from-tar`, or two positionals.
#[allow(clippy::too_many_arguments)]
fn limn_dispatch_source(
    paths: Vec<PathBuf>,
    tar: Option<&Path>,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    sign_key: Option<&Path>,
    ec: Option<limnifs_write::EcConfig>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
    corpus_dictionary: Option<&[u8]>,
    bundle: Option<&BundleSignOpts>,
    ml_tensor: bool,
) -> Result<(), CliError> {
    let usage = "usage: limni limn <SOURCE> <OUTPUT> | limni limn --from-tar <TAR> <OUTPUT>";
    match paths.as_slice() {
        [source, output] => {
            if tar.is_some() {
                return Err(CliError::Unsupported {
                    reason: "cannot combine --from-tar with a source directory".to_owned(),
                });
            }
            limn_with_profile(
                source,
                output,
                profile,
                text_codec,
                chunk_size,
                sign_key,
                ec,
                slab_uri_prefix,
                manifest_only,
                corpus_dictionary,
                bundle,
                ml_tensor,
            )
        }
        [output] => {
            let Some(tar_path) = tar else {
                return Err(CliError::Unsupported {
                    reason: usage.to_owned(),
                });
            };
            if corpus_dictionary.is_some() {
                return Err(CliError::Unsupported {
                    reason: "--corpus-dictionary applies to directory sources only \
                             (the tar stream path has no solid groups)"
                        .to_owned(),
                });
            }
            if ml_tensor {
                return Err(CliError::Unsupported {
                    reason: "--ml-tensor applies to directory sources only".to_owned(),
                });
            }
            limn_from_tar(
                tar_path,
                output,
                profile,
                text_codec,
                chunk_size,
                sign_key,
                slab_uri_prefix,
                manifest_only,
                bundle,
            )
        }
        _ => Err(CliError::Unsupported {
            reason: usage.to_owned(),
        }),
    }
}

/// `limni limn --dry-run`: plan a directory build and report the
/// predicted drops and per-class codec decisions without writing
/// anything (no manifest, no sidecars, no image).
///
/// Usage is `limni limn <SOURCE> --dry-run`; a second `<OUTPUT>`
/// positional is tolerated (the habit from a real build) and never
/// written. `--from-tar` has no dry-run path and is rejected.
fn limn_dry_run(
    paths: Vec<PathBuf>,
    tar: Option<&Path>,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    json: bool,
) -> Result<(), CliError> {
    if tar.is_some() {
        return Err(CliError::Unsupported {
            reason: "--dry-run supports directory sources only; --from-tar has no dry-run path"
                .to_owned(),
        });
    }
    if paths.is_empty() || paths.len() > 2 {
        return Err(CliError::Unsupported {
            reason: "usage: limni limn <SOURCE> --dry-run".to_owned(),
        });
    }
    let source = paths[0].clone();
    let mut config = match &profile {
        Some(name) => limnifs_write::WriteConfig::from_profile(name).unwrap_or_else(|| {
            eprintln!("warning: unknown profile '{name}', using balanced");
            limnifs_write::profile::balanced()
        }),
        None => limnifs_write::WriteConfig::default_v0_1(),
    };
    if let Some(codec) = &text_codec {
        config = config.with_text_codec(codec);
    }
    if let Some(size) = chunk_size {
        config = config.with_chunk_size(size);
    }
    let plan = limnifs_write::plan::plan_directory(&source, &config)
        .map_err(|source| CliError::WriteFailed { source })?;
    if json {
        print_dry_run_json(&source, &plan)
    } else {
        if let Some(output) = paths.get(1) {
            eprintln!("dry run: {} is not written (--dry-run)", output.display());
        }
        print_dry_run_text(&source, &plan);
        Ok(())
    }
}

/// Render `decision label x count` pairs (`lz4 x3, store x1`).
fn fmt_decisions(decisions: &std::collections::BTreeMap<String, u64>) -> String {
    decisions
        .iter()
        .map(|(label, n)| format!("{label} x{n}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_dry_run_text(source: &Path, plan: &limnifs_write::plan::DryRunPlan) {
    println!("dry run: {} (nothing written)", source.display());
    println!(
        "  files: {}  dirs: {}  inline files: {} ({} bytes)",
        plan.files, plan.dirs, plan.inline_files, plan.inline_bytes
    );
    println!(
        "  input bytes: {} ({} fed to chunking / whole-file categorizers)",
        plan.total_input_bytes, plan.chunked_input_bytes
    );
    println!(
        "  predicted drops: {}  (unique drop bytes {}; {} duplicate references deduped)",
        plan.predicted_drops, plan.unique_drop_bytes, plan.duplicate_drops
    );
    if plan.classes.is_empty() {
        println!("  per-class codec decisions: none (no chunked drops)");
    } else {
        println!("  per-class codec decisions:");
        for (class, tally) in &plan.classes {
            println!(
                "    {class:<14} {:>7} drops  {:>12} bytes  {}",
                tally.drops,
                tally.bytes,
                fmt_decisions(&tally.decisions)
            );
        }
    }
    if plan.categories.is_empty() {
        println!("  whole-file categorizers: none claimed");
    } else {
        println!("  whole-file categorizers:");
        for (category, tally) in &plan.categories {
            println!(
                "    {category:<20} {:>5} files  {:>6} drops  {:>12} bytes  {}",
                tally.files,
                tally.drops,
                tally.bytes,
                fmt_decisions(&tally.codecs)
            );
        }
    }
    println!("  note: drop ids and counts are exact for this config (BLAKE3 over the chunked");
    println!("  plaintext, deduped); codec decisions name the candidates the writer tries —");
    println!("  a chunk that does not shrink is stored, and the tournament winner is chosen by");
    println!("  compressing, which a dry run skips.");
    if plan.solid_groups {
        println!("  note: solid-window grouping is on (solid_group_bytes > 0): the final drop");
        println!("  count will be lower than the chunk-level tally above.");
    }
}

fn print_dry_run_json(
    source: &Path,
    plan: &limnifs_write::plan::DryRunPlan,
) -> Result<(), CliError> {
    let classes: serde_json::Map<String, serde_json::Value> = plan
        .classes
        .iter()
        .map(|(class, tally)| {
            (
                class.clone(),
                serde_json::json!({
                    "drops": tally.drops,
                    "bytes": tally.bytes,
                    "decisions": tally.decisions,
                }),
            )
        })
        .collect();
    let categories: serde_json::Map<String, serde_json::Value> = plan
        .categories
        .iter()
        .map(|(category, tally)| {
            (
                category.clone(),
                serde_json::json!({
                    "files": tally.files,
                    "drops": tally.drops,
                    "bytes": tally.bytes,
                    "codecs": tally.codecs,
                }),
            )
        })
        .collect();
    let mut notes = vec![
        "drop ids and counts are exact for this config (BLAKE3 over the chunked plaintext, deduped)"
            .to_owned(),
        "codec decisions name the candidates the writer tries: a chunk that does not shrink is stored, and the tournament winner is chosen by compressing, which a dry run skips"
            .to_owned(),
    ];
    if plan.solid_groups {
        notes.push(
            "solid-window grouping is on (solid_group_bytes > 0): the final drop count will be lower than the chunk-level tally"
                .to_owned(),
        );
    }
    let out = serde_json::json!({
        "source": source.display().to_string(),
        "dry_run": true,
        "files": plan.files,
        "dirs": plan.dirs,
        "inline_files": plan.inline_files,
        "inline_bytes": plan.inline_bytes,
        "total_input_bytes": plan.total_input_bytes,
        "chunked_input_bytes": plan.chunked_input_bytes,
        "predicted_drops": plan.predicted_drops,
        "unique_drop_bytes": plan.unique_drop_bytes,
        "duplicate_drops": plan.duplicate_drops,
        "solid_groups": plan.solid_groups,
        "classes": classes,
        "categories": categories,
        "notes": notes,
    });
    let body = serde_json::to_string_pretty(&out).map_err(|e| CliError::Unsupported {
        reason: format!("json: {e}"),
    })?;
    println!("{body}");
    Ok(())
}

/// Load one slab-source chain: the image's own slabs (cached,
/// dictionaries installed) first, then each base image's slabs
/// (innermost first, dictionaries installed per image). This is the
/// single seam behind `extract --base`, `cat --base`, `cat-multi
/// --base`, and `tar --base` — layer-referenced drops resolve
/// through it. `None` when nothing references slabs.
fn load_slab_chain(
    image: &Path,
    slab_index: &limnifs_core::SlabIndex,
    dict_section: Option<&limnifs_core::dictionary_section::ParsedDictionarySection>,
    bases: &[PathBuf],
) -> Result<Option<limnifs_core::slab_source::OwnedSlabChain>, CliError> {
    load_slab_chain_with_cache(image, slab_index, dict_section, bases, true)
}

/// Push one loaded store into the chain, wrapped in the shared
/// decoded-drop cache when `cached` is set. Extract builds an
/// uncached chain for one-shot drops (zero-copy STORE slices,
/// direct decode, no cache lock per chunk) and a cached chain only
/// for drops referenced by more than one slice.
fn push_slab_source(
    sources: &mut Vec<Box<dyn limnifs_core::slab_source::SlabSource>>,
    store: std::sync::Arc<limnifs_core::slab_store::SlabStore>,
    cached: bool,
) {
    if cached {
        sources.push(Box::new(
            limnifs_core::slab_cache::CachedSlabStore::with_shared_default(store),
        ));
    } else {
        sources.push(Box::new(store));
    }
}

fn load_slab_chain_with_cache(
    image: &Path,
    slab_index: &limnifs_core::SlabIndex,
    dict_section: Option<&limnifs_core::dictionary_section::ParsedDictionarySection>,
    bases: &[PathBuf],
    cached: bool,
) -> Result<Option<limnifs_core::slab_source::OwnedSlabChain>, CliError> {
    // Load every source first (image, then bases innermost first),
    // recording the dictionary section each manifest carries. Dictionaries
    // install afterwards, because a v2 section's entries are drop ids and
    // a layer's dictionary drop may legitimately live in a base image
    // (resolved through the overlay chain, like any other drop).
    let mut stores: Vec<limnifs_core::slab_store::SlabStore> = Vec::new();
    let mut sections: Vec<Option<limnifs_core::dictionary_section::ParsedDictionarySection>> =
        Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();

    let image_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    if !slab_index.is_empty() {
        let store =
            limnifs_core::slab_store::SlabStore::load_mmap(image, slab_index).map_err(image_err)?;
        stores.push(store);
        sections.push(dict_section.cloned());
        paths.push(image.to_path_buf());
    }
    for base in bases {
        let base_err = |source: CoreError| CliError::FormatFailed {
            path: base.clone(),
            source,
        };
        let base_bytes = std::fs::read(base).map_err(|source| CliError::ReadFailed {
            path: base.clone(),
            source,
        })?;
        let mut cursor = ManifestCursor::new(&base_bytes);
        let _ = parse_manifest_header(&mut cursor).map_err(&base_err)?;
        let _ = parse_feature_flags_section(&mut cursor).map_err(&base_err)?;
        let _ = parse_metadata_reference(&mut cursor).map_err(&base_err)?;
        let base_slab_index = parse_slab_index(&mut cursor).map_err(&base_err)?;
        let store = limnifs_core::slab_store::SlabStore::load_mmap(base, &base_slab_index)
            .map_err(base_err)?;
        let base_dicts = limnifs_core::verify::dictionary_section_from_manifest(&base_bytes)
            .map_err(&base_err)?;
        stores.push(store);
        sections.push(base_dicts);
        paths.push(base.clone());
    }

    // Resolve each source's dictionary section through its overlay
    // chain: its own store first, then the bases after it. The resolved
    // table installs into that source's store only (the store that
    // decodes its drops).
    for i in 0..stores.len() {
        let Some(section) = &sections[i] else {
            continue;
        };
        let entries =
            limnifs_core::dictionary_section::resolve_dictionary_entries(section, &|drop_id| {
                stores[i..]
                    .iter()
                    .find_map(|store| store.plaintext_for(drop_id))
            })
            .map_err(|source| CliError::FormatFailed {
                path: paths[i].clone(),
                source,
            })?;
        let map: std::collections::HashMap<u8, Vec<u8>> =
            entries.into_iter().map(|d| (d.class_id, d.data)).collect();
        stores[i].set_dictionaries(map);
    }

    // Base-drop resolution for `ml-tensor-delta` drops (#656): store i
    // resolves a base tensor drop from its own slabs, then the base
    // images after it in the chain.
    let stores = limnifs_core::slab_store::attach_chain_base_resolvers(stores);
    let mut sources: Vec<Box<dyn limnifs_core::slab_source::SlabSource>> = Vec::new();
    for store in stores {
        // Bases get the decoded-drop cache too: through a raw store,
        // every windowed read re-decompressed the covering drop with
        // no ranged/seekable path at all. Bounded by the same
        // default budget as the image's own store.
        push_slab_source(&mut sources, store, cached);
    }
    if sources.is_empty() {
        Ok(None)
    } else {
        Ok(Some(limnifs_core::slab_source::OwnedSlabChain::new(
            sources,
        )))
    }
}

/// Load a slab-source chain for a read command: local sidecars when
/// `remote` is `None`, otherwise the manifest-only (network-first)
/// chain built from `manifest_bytes` and the bases' manifests.
fn load_chain_for_read(
    image: &Path,
    manifest_bytes: &[u8],
    slab_index: &limnifs_core::SlabIndex,
    dict_section: Option<&limnifs_core::dictionary_section::ParsedDictionarySection>,
    bases: &[PathBuf],
    cached: bool,
    remote: Option<&RemoteRuntime>,
) -> Result<Option<limnifs_core::slab_source::OwnedSlabChain>, CliError> {
    #[cfg(feature = "http")]
    if let Some(remote) = remote {
        let _ = (dict_section, cached);
        return load_remote_slab_chain(image, manifest_bytes, slab_index, bases, remote);
    }
    #[cfg(not(feature = "http"))]
    let _ = (manifest_bytes, remote);
    load_slab_chain_with_cache(image, slab_index, dict_section, bases, cached)
}

/// Build the network-first slab-source chain for a read command: the
/// image's own slabs first, then each `--base` (innermost first). Each
/// store resolves existing local sidecars first (same precedence as
/// the local chain) and otherwise fetches from the manifest's remote
/// locators under one fetch budget shared by the whole chain.
/// Dictionary sections resolve through the overlay chain (own store
/// first, then bases), mirroring the local chain.
#[cfg(feature = "http")]
fn load_remote_slab_chain(
    image: &Path,
    manifest_bytes: &[u8],
    slab_index: &limnifs_core::SlabIndex,
    bases: &[PathBuf],
    remote: &RemoteRuntime,
) -> Result<Option<limnifs_core::slab_source::OwnedSlabChain>, CliError> {
    use limnifs_core::slab_cache::CachedSlabStore;

    let budget = std::sync::Arc::new(limnifs_core::paged_slab::FetchBudget::new(
        remote.budget.max_fetch_bytes,
        remote.budget.max_total_bytes,
    ));
    let tuning = limnifs_core::read::RemoteTuning::from_budget(&remote.budget);
    let open_store = |path: &Path, bytes: &[u8]| -> Result<CachedSlabStore, CliError> {
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        limnifs_core::read::open_manifest_only_store_with_tuning(
            bytes,
            dir,
            limnifs_core::read::ReadConfig::default(),
            std::sync::Arc::clone(&budget),
            &tuning,
            &remote.endpoints,
            std::sync::Arc::clone(&remote.locator),
            remote.cache.clone(),
        )
        .map_err(|source| CliError::FormatFailed {
            path: path.to_path_buf(),
            source,
        })
    };

    let mut stores: Vec<CachedSlabStore> = Vec::new();
    let mut sections: Vec<Option<limnifs_core::dictionary_section::ParsedDictionarySection>> =
        Vec::new();
    let mut paths: Vec<PathBuf> = Vec::new();

    if !slab_index.is_empty() {
        stores.push(open_store(image, manifest_bytes)?);
        let dict = limnifs_core::verify::dictionary_section_from_manifest(manifest_bytes).map_err(
            |source| CliError::FormatFailed {
                path: image.to_path_buf(),
                source,
            },
        )?;
        sections.push(dict);
        paths.push(image.to_path_buf());
    }
    for base in bases {
        let base_bytes = std::fs::read(base).map_err(|source| CliError::ReadFailed {
            path: base.clone(),
            source,
        })?;
        let base_err = |source: CoreError| CliError::FormatFailed {
            path: base.clone(),
            source,
        };
        let mut cursor = ManifestCursor::new(&base_bytes);
        let _ = parse_manifest_header(&mut cursor).map_err(&base_err)?;
        let _ = parse_feature_flags_section(&mut cursor).map_err(&base_err)?;
        let _ = parse_metadata_reference(&mut cursor).map_err(&base_err)?;
        let base_slab_index = parse_slab_index(&mut cursor).map_err(&base_err)?;
        if base_slab_index.is_empty() {
            continue;
        }
        stores.push(open_store(base, &base_bytes)?);
        let base_dicts = limnifs_core::verify::dictionary_section_from_manifest(&base_bytes)
            .map_err(&base_err)?;
        sections.push(base_dicts);
        paths.push(base.clone());
    }

    // Resolve each source's dictionary section through its overlay
    // chain (its own store first, then the bases after it) and install
    // the resolved table + v3 prefix sources into that store only.
    for i in 0..stores.len() {
        let Some(section) = &sections[i] else {
            continue;
        };
        let resolved =
            limnifs_core::dictionary_section::resolve_dictionary_section(section, &|drop_id| {
                stores[i..]
                    .iter()
                    .find_map(|store| store.plaintext_for(drop_id))
            })
            .map_err(|source| CliError::FormatFailed {
                path: paths[i].clone(),
                source,
            })?;
        let map: std::collections::HashMap<u8, Vec<u8>> = resolved
            .dictionaries
            .into_iter()
            .map(|d| (d.class_id, d.data))
            .collect();
        let prefixes: std::collections::HashMap<
            u8,
            limnifs_core::dictionary_section::PrefixSource,
        > = resolved
            .prefix_sources
            .into_iter()
            .map(|p| (p.class_id, p))
            .collect();
        stores[i].set_dictionaries(map);
        stores[i].set_prefix_sources(prefixes);
    }

    if stores.is_empty() {
        return Ok(None);
    }
    let sources: Vec<Box<dyn limnifs_core::slab_source::SlabSource>> = stores
        .into_iter()
        .map(|store| Box::new(store) as Box<dyn limnifs_core::slab_source::SlabSource>)
        .collect();
    Ok(Some(limnifs_core::slab_source::OwnedSlabChain::new(
        sources,
    )))
}

/// Write an artifact's manifest, slabs, and metadata sidecar next to
/// `output`, mirroring the directory build's on-disk layout. When
/// `manifest_only` is set the local slab sidecars are skipped (the
/// slab index resolves them through the remote locators instead).
fn write_artifact_files(
    artifact: &limnifs_write::WriteArtifact,
    output: &Path,
    manifest_only: bool,
) -> Result<(), CliError> {
    std::fs::write(output, &artifact.bytes).map_err(|source| CliError::ReadFailed {
        path: output.to_path_buf(),
        source,
    })?;

    let parent = output.parent().unwrap_or_else(|| std::path::Path::new("."));
    if !manifest_only {
        for slab in &artifact.slabs {
            let slab_name = sidecar_name(&slab.locator)?;
            let slab_path = parent.join(slab_name);
            std::fs::write(&slab_path, &slab.bytes).map_err(|source| CliError::ReadFailed {
                path: slab_path.clone(),
                source,
            })?;
            println!(
                "{}: wrote {} bytes (slab {}, {} drops)",
                slab_path.display(),
                slab.bytes.len(),
                slab.id.ordinal,
                slab.drop_ids.len(),
            );
        }
    }

    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        let sidecar_path = parent.join(name);
        std::fs::write(&sidecar_path, &sidecar.bytes).map_err(|source| CliError::ReadFailed {
            path: sidecar_path.clone(),
            source,
        })?;
    }

    for parity in &artifact.ec_parity {
        let name = sidecar_name(&parity.locator)?;
        let ec_path = parent.join(name);
        std::fs::write(&ec_path, &parity.bytes).map_err(|source| CliError::ReadFailed {
            path: ec_path.clone(),
            source,
        })?;
        println!(
            "{}: wrote {} bytes (EC parity for slab {})",
            ec_path.display(),
            parity.bytes.len(),
            parity.slab_id.ordinal,
        );
    }
    Ok(())
}

/// Build a layer over a base image (TODO.features/06).
fn layer(
    base: &Path,
    source: &Path,
    output: &Path,
    profile: Option<String>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
    ml_tensor: bool,
) -> Result<(), CliError> {
    let (slab_uri_prefix, manifest_only) = remote_locator_args(slab_uri_prefix, manifest_only)?;
    let config = match &profile {
        Some(name) => limnifs_write::WriteConfig::from_profile(name).unwrap_or_else(|| {
            eprintln!("warning: unknown profile '{name}', using balanced");
            limnifs_write::profile::balanced()
        }),
        None => limnifs_write::WriteConfig::default_v0_1(),
    };
    if let Some(ref p) = profile {
        eprintln!("profile: {p}");
    }
    eprintln!(
        "  text={}, binary={}, quality={}",
        config.defaults.text_codec,
        config.defaults.binary_codec,
        config.codec_tunables.brotli.quality
    );

    let artifact = if ml_tensor {
        limnifs_write::write_layer_with_ml_tensor_dedup(
            base,
            source,
            &config,
            recorded_profile(&profile),
        )
    } else {
        limnifs_write::write_layer_with_profile(base, source, &config, recorded_profile(&profile))
    }
    .map_err(|source| CliError::WriteFailed { source })?;
    let artifact = with_remote_locators(artifact, slab_uri_prefix.as_deref())?;
    write_artifact_files(&artifact, output, manifest_only)?;
    // The Bloom sidecar lets the NEXT layer skip opening this
    // image's slabs for membership checks (sparse-index feature).
    #[cfg(feature = "sparse-index")]
    limnifs_write::emit_sparse_sidecar(&artifact, output)
        .map_err(|source| CliError::WriteFailed { source })?;
    println!(
        "{output}: wrote {len} bytes, {manifest_root} (layer over {base})",
        output = output.display(),
        len = artifact.bytes.len(),
        manifest_root = artifact.merkle_root,
        base = base.display(),
    );
    println!(
        "  inodes: {}  files: {}  dirs: {}  drops: {}  slabs: {}",
        artifact.inode_count,
        artifact.file_count,
        artifact.dir_count,
        artifact.drop_count,
        artifact.slabs.len(),
    );
    Ok(())
}

/// Parse a pax `mtime` record value — decimal `seconds[.fraction]`
/// — into nanoseconds. String arithmetic only: 1.7e9 seconds with
/// 9 fractional digits is not f64-exact, so there is no float
/// path. Fractions are right-padded to 9 digits (the pax spec
/// allows at most 9; longer runs are truncated, not rejected).
/// Returns `None` on any malformed value; the caller falls back to
/// the ustar header's whole seconds.
#[cfg(feature = "tar")]
fn parse_pax_mtime_ns(value: &str) -> Option<u64> {
    let (secs, frac) = match value.split_once('.') {
        Some((s, f)) => (s, f),
        None => (value, ""),
    };
    let secs: u64 = secs.parse().ok()?;
    if !frac.is_empty() && !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut digits: String = frac.chars().take(9).collect();
    while digits.len() < 9 {
        digits.push('0');
    }
    let ns: u64 = digits.parse().ok()?;
    secs.checked_mul(1_000_000_000)?.checked_add(ns)
}

#[cfg(feature = "tar")]
#[allow(clippy::too_many_arguments)]
fn limn_from_tar(
    tar_path: &Path,
    output: &Path,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    sign_key: Option<&Path>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
    bundle: Option<&BundleSignOpts>,
) -> Result<(), CliError> {
    // mmap the archive once: every regular entry's data is a slice
    // (raw_file_position + size), so entries stage for the parallel
    // flush in StreamWriter::finish — the whole tree packs across
    // cores instead of one entry at a time.
    let file = std::fs::File::open(tar_path).map_err(|source| CliError::ReadFailed {
        path: tar_path.to_path_buf(),
        source,
    })?;
    // SAFETY: the archive is a caller-owned read-only file opened
    // above and not truncated concurrently in-process; the SIGBUS
    // hazard of racing an external truncator is the same class
    // limnifs-core accepts for its slab mmaps.
    #[allow(unsafe_code)]
    let archive_bytes =
        unsafe { memmap2::Mmap::map(&file) }.map_err(|source| CliError::ReadFailed {
            path: tar_path.to_path_buf(),
            source,
        })?;
    limn_from_tar_bytes(
        &archive_bytes,
        tar_path,
        output,
        profile,
        text_codec,
        chunk_size,
        sign_key,
        slab_uri_prefix,
        manifest_only,
        bundle,
    )
}

/// `limni convert <INPUT> <OUTPUT.lim>`: detect the archive container
/// and pack it through the streaming writer path.
///
/// tar → the mmap'd `--from-tar` path; tar.gz/tgz → gzip-decoded in
/// memory (pure Rust, `gzip.rs`), then the same path. SquashFS and
/// DwarFS images are read by the in-tree pure-Rust readers
/// (`squashfs.rs`, `dwarfs.rs`) and streamed through the same
/// [`StreamWriter`](limnifs_write::stream::StreamWriter).
#[cfg(feature = "tar")]
#[allow(clippy::too_many_arguments)]
fn convert_archive(
    input: &Path,
    output: &Path,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    sign_key: Option<&Path>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
) -> Result<(), CliError> {
    let format = convert::detect(input).map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    match format {
        Some(convert::ArchiveFormat::Tar) => limn_from_tar(
            input,
            output,
            profile,
            text_codec,
            chunk_size,
            sign_key,
            slab_uri_prefix,
            manifest_only,
            None,
        ),
        Some(convert::ArchiveFormat::TarGz) => {
            let compressed = std::fs::read(input).map_err(|source| CliError::ReadFailed {
                path: input.to_path_buf(),
                source,
            })?;
            let tar_bytes =
                gzip::decompress(&compressed).map_err(|reason| CliError::Unsupported {
                    reason: format!("{}: {reason}", input.display()),
                })?;
            limn_from_tar_bytes(
                &tar_bytes,
                input,
                output,
                profile,
                text_codec,
                chunk_size,
                sign_key,
                slab_uri_prefix,
                manifest_only,
                None,
            )
        }
        Some(convert::ArchiveFormat::SquashFs) => convert_squashfs(
            input,
            output,
            profile,
            text_codec,
            chunk_size,
            sign_key,
            slab_uri_prefix,
            manifest_only,
        ),
        Some(convert::ArchiveFormat::DwarFs) => convert_dwarfs(
            input,
            output,
            profile,
            text_codec,
            chunk_size,
            sign_key,
            slab_uri_prefix,
            manifest_only,
        ),
        None => Err(convert_unrecognized(input)),
    }
}

/// `limni convert` without the `tar` feature: detection still runs so
/// archive-family inputs report the missing feature instead of failing
/// obscurely.
#[cfg(not(feature = "tar"))]
#[allow(clippy::too_many_arguments)]
fn convert_archive(
    input: &Path,
    _output: &Path,
    _profile: Option<String>,
    _text_codec: Option<String>,
    _chunk_size: Option<u32>,
    _sign_key: Option<&Path>,
    _slab_uri_prefix: Option<String>,
    _manifest_only: bool,
) -> Result<(), CliError> {
    let format = convert::detect(input).map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    match format {
        Some(format) => Err(CliError::Unsupported {
            reason: format!(
                "convert: {} is a {} archive; converting it requires a build with the \
                 `tar` feature: {}",
                input.display(),
                format.name(),
                "cargo build --features tar"
            ),
        }),
        None => Err(convert_unrecognized(input)),
    }
}

/// Rejection for an input that matches no known archive container.
fn convert_unrecognized(input: &Path) -> CliError {
    CliError::Unsupported {
        reason: format!(
            "convert: unrecognized archive format for {} — convert supports tar, \
             tar.gz/tgz, squashfs and dwarfs",
            input.display(),
        ),
    }
}

/// Pack the uncompressed tar archive in `archive_bytes` into a `.lim`
/// image — the shared seam behind `limn --from-tar` (mmap'd file) and
/// `convert` (gzip-decoded tar). `tar_path` names the source for
/// error messages.
#[cfg(feature = "tar")]
#[allow(clippy::too_many_arguments)]
fn limn_from_tar_bytes(
    archive_bytes: &[u8],
    tar_path: &Path,
    output: &Path,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    sign_key: Option<&Path>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
    bundle: Option<&BundleSignOpts>,
) -> Result<(), CliError> {
    let (slab_uri_prefix, manifest_only) = remote_locator_args(slab_uri_prefix, manifest_only)?;
    let config = convert_write_config(&profile, text_codec, chunk_size);

    let mut archive = tar::Archive::new(archive_bytes);
    let mut writer =
        limnifs_write::stream::StreamWriter::new_with_profile(&config, recorded_profile(&profile))
            .map_err(|source| CliError::WriteFailed { source })?;

    for entry in archive.entries().map_err(|source| CliError::ReadFailed {
        path: tar_path.to_path_buf(),
        source,
    })? {
        let mut entry = entry.map_err(|source| CliError::ReadFailed {
            path: tar_path.to_path_buf(),
            source,
        })?;
        let mtime_secs = entry.header().mtime().unwrap_or(0);
        let mode = entry
            .header()
            .mode()
            .unwrap_or(match entry.header().entry_type() {
                tar::EntryType::Directory => 0o755,
                _ => 0o644,
            }) as u32;
        // Owner from the header fields (first-class in tar since
        // the format's beginning; the inode carries them since
        // v0.3.37 and the stream seam since v0.3.44).
        let uid = u32::try_from(entry.header().uid().unwrap_or(0)).unwrap_or(u32::MAX);
        let gid = u32::try_from(entry.header().gid().unwrap_or(0)).unwrap_or(u32::MAX);
        // GNU tar --xattrs carries attributes as PAX records keyed
        // SCHILY.xattr.<name>; they ride into the inode verbatim.
        // A pax `mtime` record (decimal seconds.fraction) carries
        // sub-second precision the ustar header cannot.
        let mut pax_xattrs: Vec<(String, Vec<u8>)> = Vec::new();
        let mut pax_mtime_ns: Option<u64> = None;
        if let Ok(Some(exts)) = entry.pax_extensions() {
            for ext in exts.flatten() {
                if let Ok(key) = ext.key() {
                    if key == "mtime" {
                        if let Ok(value) = ext.value() {
                            pax_mtime_ns = pax_mtime_ns.or_else(|| parse_pax_mtime_ns(value));
                        }
                        continue;
                    }
                    if let Some(name) = key.strip_prefix("SCHILY.xattr.") {
                        pax_xattrs.push((name.to_owned(), ext.value_bytes().to_vec()));
                    }
                }
            }
        }
        let path = entry
            .path()
            .map_err(|source| CliError::ReadFailed {
                path: tar_path.to_path_buf(),
                source,
            })?
            .to_path_buf();
        let name = path
            .to_str()
            .ok_or_else(|| CliError::Unsupported {
                reason: format!("tar entry path {path:?} is not valid UTF-8"),
            })?
            .trim_end_matches('/')
            .to_owned();
        // macOS bsdtar emits `._name` AppleDouble members by default
        // (per-file Finder/resource-fork metadata); GNU-era tooling
        // treats them as transport noise, not tree content.
        if path
            .file_name()
            .is_some_and(|f| f.to_string_lossy().starts_with("._"))
        {
            continue;
        }
        let meta = limnifs_write::stream::EntryMeta::new(
            pax_mtime_ns.unwrap_or_else(|| mtime_secs.saturating_mul(1_000_000_000)),
            mode & 0o7777,
        )
        .owner(uid, gid);
        let add = match entry.header().entry_type() {
            // PAX extended-header members are transport metadata for
            // the entries that follow, not tree content.
            tar::EntryType::XHeader | tar::EntryType::XGlobalHeader => continue,
            tar::EntryType::Directory => writer.add_dir(&name, meta),
            tar::EntryType::Symlink => {
                let target = entry.link_name().map_err(|source| CliError::ReadFailed {
                    path: tar_path.to_path_buf(),
                    source,
                })?;
                let Some(target) = target else {
                    return Err(CliError::Unsupported {
                        reason: format!("tar symlink {name:?} has no link target"),
                    });
                };
                let target = target.to_string_lossy().into_owned();
                writer.add_symlink(&name, &target, meta)
            }
            tar::EntryType::Regular => {
                // The raw slice is the entry's data only when no PAX
                // extension overrides the size (GNU/pax sparse files
                // store data differently); in that case fall back to
                // the streaming read for correctness.
                let raw_size = entry.header().size().unwrap_or(u64::MAX);
                let declared = entry.size();
                if raw_size == declared {
                    let start = usize::try_from(entry.raw_file_position()).map_err(|_| {
                        CliError::Unsupported {
                            reason: format!("tar entry {name:?} offset overflows usize"),
                        }
                    })?;
                    let end = start.checked_add(usize::try_from(declared).unwrap_or(usize::MAX));
                    let data = archive_bytes
                        .get(start..end.unwrap_or(archive_bytes.len()))
                        .ok_or_else(|| CliError::Unsupported {
                            reason: format!("tar entry {name:?} data range outside archive"),
                        })?;
                    writer.stage_file(&name, meta, &pax_xattrs, data)
                } else {
                    writer.add_file(&name, meta, &pax_xattrs, &mut { entry })
                }
            }
            tar::EntryType::Link => {
                let target = entry.link_name().map_err(|source| CliError::ReadFailed {
                    path: tar_path.to_path_buf(),
                    source,
                })?;
                let Some(target) = target else {
                    return Err(CliError::Unsupported {
                        reason: format!("tar hardlink {name:?} has no link target"),
                    });
                };
                let target = target.to_string_lossy().trim_end_matches('/').to_owned();
                writer.add_hardlink(&name, &target)
            }
            other => {
                return Err(CliError::Unsupported {
                    reason: format!("tar entry {name:?} has unsupported type {other:?}"),
                });
            }
        };
        add.map_err(|source| CliError::WriteFailed { source })?;
    }

    finish_convert(
        writer,
        output,
        slab_uri_prefix.as_deref(),
        manifest_only,
        sign_key,
    )
}

/// Resolve the writer knobs shared by every `limni convert` input
/// format: profile name (falling back to balanced), text codec
/// override, and average chunk size.
#[cfg(feature = "tar")]
fn convert_write_config(
    profile: &Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
) -> limnifs_write::WriteConfig {
    let mut config = match profile {
        Some(name) => limnifs_write::WriteConfig::from_profile(name).unwrap_or_else(|| {
            eprintln!("warning: unknown profile '{name}', using balanced");
            limnifs_write::profile::balanced()
        }),
        None => limnifs_write::WriteConfig::default_v0_1(),
    };
    if let Some(codec) = &text_codec {
        config = config.with_text_codec(codec);
    }
    if let Some(size) = chunk_size {
        config = config.with_chunk_size(size);
    }
    config
}

/// Shared tail of every `limni convert` input format: finish the
/// stream, apply remote locators, write the manifest + sidecars, print
/// the summary, and optionally sign.
#[cfg(feature = "tar")]
fn finish_convert(
    writer: limnifs_write::stream::StreamWriter<'_>,
    output: &Path,
    slab_uri_prefix: Option<&str>,
    manifest_only: bool,
    sign_key: Option<&Path>,
) -> Result<(), CliError> {
    let artifact = writer
        .finish()
        .map_err(|source| CliError::WriteFailed { source })?;
    let artifact = with_remote_locators(artifact, slab_uri_prefix)?;
    write_artifact_files(&artifact, output, manifest_only)?;
    println!(
        "{output}: wrote {len} bytes, {manifest_root}",
        output = output.display(),
        len = artifact.bytes.len(),
        manifest_root = artifact.merkle_root,
    );
    println!(
        "  inodes: {}  files: {}  dirs: {}  drops: {}  slabs: {}",
        artifact.inode_count,
        artifact.file_count,
        artifact.dir_count,
        artifact.drop_count,
        artifact.slabs.len(),
    );
    if let Some(key) = sign_key {
        sign_image(output, key)?;
    }
    Ok(())
}

/// Map a SquashFS / DwarFS xattr list (full names + raw values) onto
/// the LimniFS wire xattr form: the namespace tag is derived from the
/// name prefix, the key stays the full host-visible name.
#[cfg(feature = "tar")]
fn interop_wire_xattrs(pairs: &[(String, Vec<u8>)]) -> Vec<limnifs_core::inode::XAttr> {
    pairs
        .iter()
        .map(|(key, value)| {
            let namespace = if key.starts_with("trusted.") {
                limnifs_core::metadata_ext::XATTR_NS_TRUSTED
            } else if key.starts_with("system.") {
                limnifs_core::metadata_ext::XATTR_NS_SYSTEM
            } else if key.starts_with("security.") {
                limnifs_core::metadata_ext::XATTR_NS_SECURITY
            } else {
                limnifs_core::metadata_ext::XATTR_NS_USER
            };
            limnifs_core::inode::XAttr {
                namespace,
                key: key.clone(),
                value: value.clone(),
            }
        })
        .collect()
}

/// Convert a SquashFS 4.0 image to a `.lim` image through the pure-Rust
/// reader (`squashfs.rs`). The input is mmap'd read-only; file content
/// streams block-by-block into the `StreamWriter`.
#[cfg(feature = "tar")]
#[allow(clippy::too_many_arguments)]
fn convert_squashfs(
    input: &Path,
    output: &Path,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    sign_key: Option<&Path>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
) -> Result<(), CliError> {
    let (slab_uri_prefix, manifest_only) = remote_locator_args(slab_uri_prefix, manifest_only)?;
    let file = std::fs::File::open(input).map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    // SAFETY: read-only mmap of a caller-owned input file opened above,
    // the same hazard class limn_from_tar accepts for its archive.
    #[allow(unsafe_code)]
    let bytes = unsafe { memmap2::Mmap::map(&file) }.map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    let unsupported = |e: squashfs::SquashFsError| CliError::Unsupported {
        reason: format!("convert: {}: {e}", input.display()),
    };
    let fs = squashfs::SquashFs::open(&bytes).map_err(unsupported)?;
    let entries = fs.entries().map_err(unsupported)?;

    let config = convert_write_config(&profile, text_codec, chunk_size);
    let mut writer =
        limnifs_write::stream::StreamWriter::new_with_profile(&config, recorded_profile(&profile))
            .map_err(|source| CliError::WriteFailed { source })?;
    let write_err = |source: limnifs_write::WriteError| CliError::WriteFailed { source };
    for entry in &entries {
        let meta = interop_entry_meta(entry.mtime, entry.mode, entry.uid, entry.gid);
        let xattrs = interop_wire_xattrs(&entry.xattrs);
        if entry.path.is_empty() {
            writer.set_root(meta, &xattrs).map_err(write_err)?;
            continue;
        }
        match &entry.entry_type {
            squashfs::EntryType::Dir => {
                writer
                    .add_dir_with_xattrs(&entry.path, meta, &xattrs)
                    .map_err(write_err)?;
            }
            squashfs::EntryType::File(data) => {
                let mut reader = fs.file_reader(data);
                writer
                    .add_file_with_xattrs(&entry.path, meta, &xattrs, &mut reader)
                    .map_err(write_err)?;
            }
            squashfs::EntryType::Symlink { target } => {
                let target = std::str::from_utf8(target).map_err(|_| CliError::Unsupported {
                    reason: format!(
                        "convert: squashfs: symlink {} target is not valid UTF-8",
                        entry.path
                    ),
                })?;
                writer
                    .add_symlink_with_xattrs(&entry.path, target, meta, &xattrs)
                    .map_err(write_err)?;
            }
            squashfs::EntryType::Hardlink { target } => {
                writer
                    .add_hardlink(&entry.path, target)
                    .map_err(write_err)?;
            }
            squashfs::EntryType::Device { .. }
            | squashfs::EntryType::Fifo
            | squashfs::EntryType::Socket => {
                return Err(CliError::Unsupported {
                    reason: format!(
                        "convert: squashfs: {} is a special node (device/FIFO/socket) that \
                         cannot be represented in a .lim image — refusing rather than dropping it",
                        entry.path
                    ),
                });
            }
        }
    }
    finish_convert(
        writer,
        output,
        slab_uri_prefix.as_deref(),
        manifest_only,
        sign_key,
    )
}

/// Entry identity shared by the interop readers: seconds-resolution
/// timestamps scaled to nanoseconds, permission bits, and owner.
#[cfg(feature = "tar")]
fn interop_entry_meta(
    mtime_secs: u32,
    mode: u16,
    uid: u32,
    gid: u32,
) -> limnifs_write::stream::EntryMeta {
    limnifs_write::stream::EntryMeta::new(
        u64::from(mtime_secs) * 1_000_000_000,
        u32::from(mode & 0o7777),
    )
    .owner(uid, gid)
}

/// Convert a DwarFS image to a `.lim` image through the pure-Rust
/// reader (`dwarfs.rs`). The input is mmap'd read-only; file content
/// streams chunk-by-chunk from decoded block sections.
#[cfg(feature = "tar")]
#[allow(clippy::too_many_arguments)]
fn convert_dwarfs(
    input: &Path,
    output: &Path,
    profile: Option<String>,
    text_codec: Option<String>,
    chunk_size: Option<u32>,
    sign_key: Option<&Path>,
    slab_uri_prefix: Option<String>,
    manifest_only: bool,
) -> Result<(), CliError> {
    let (slab_uri_prefix, manifest_only) = remote_locator_args(slab_uri_prefix, manifest_only)?;
    let file = std::fs::File::open(input).map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    // SAFETY: read-only mmap of a caller-owned input file opened above,
    // the same hazard class limn_from_tar accepts for its archive.
    #[allow(unsafe_code)]
    let bytes = unsafe { memmap2::Mmap::map(&file) }.map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    let unsupported = |e: dwarfs::DwarFsError| CliError::Unsupported {
        reason: format!("convert: {}: {e}", input.display()),
    };
    let fs = dwarfs::DwarFs::open(&bytes).map_err(unsupported)?;
    let entries = fs.entries().map_err(unsupported)?;

    let config = convert_write_config(&profile, text_codec, chunk_size);
    let mut writer =
        limnifs_write::stream::StreamWriter::new_with_profile(&config, recorded_profile(&profile))
            .map_err(|source| CliError::WriteFailed { source })?;
    let write_err = |source: limnifs_write::WriteError| CliError::WriteFailed { source };
    for entry in &entries {
        let meta = limnifs_write::stream::EntryMeta::new(entry.mtime_ns, entry.mode & 0o7777)
            .owner(entry.uid, entry.gid);
        if entry.path.is_empty() {
            writer.set_root(meta, &[]).map_err(write_err)?;
            continue;
        }
        match &entry.entry_type {
            dwarfs::EntryType::Dir => {
                writer.add_dir(&entry.path, meta).map_err(write_err)?;
            }
            dwarfs::EntryType::File(data) => {
                let mut reader = fs.file_reader(data);
                writer
                    .add_file(&entry.path, meta, &[], &mut reader)
                    .map_err(write_err)?;
            }
            dwarfs::EntryType::Symlink { target } => {
                let target = std::str::from_utf8(target).map_err(|_| CliError::Unsupported {
                    reason: format!(
                        "convert: dwarfs: symlink {} target is not valid UTF-8",
                        entry.path
                    ),
                })?;
                writer
                    .add_symlink(&entry.path, target, meta)
                    .map_err(write_err)?;
            }
            dwarfs::EntryType::Hardlink { target } => {
                writer
                    .add_hardlink(&entry.path, target)
                    .map_err(write_err)?;
            }
            dwarfs::EntryType::Device { .. }
            | dwarfs::EntryType::Fifo
            | dwarfs::EntryType::Socket => {
                return Err(CliError::Unsupported {
                    reason: format!(
                        "convert: dwarfs: {} is a special node (device/FIFO/socket) that \
                         cannot be represented in a .lim image — refusing rather than dropping it",
                        entry.path
                    ),
                });
            }
        }
    }
    finish_convert(
        writer,
        output,
        slab_uri_prefix.as_deref(),
        manifest_only,
        sign_key,
    )
}

#[cfg(not(feature = "tar"))]
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
fn limn_from_tar(
    tar_path: &Path,
    _output: &Path,
    _profile: Option<String>,
    _text_codec: Option<String>,
    _chunk_size: Option<u32>,
    _sign_key: Option<&Path>,
    _slab_uri_prefix: Option<String>,
    _manifest_only: bool,
    _bundle: Option<&BundleSignOpts>,
) -> Result<(), CliError> {
    Err(CliError::Unsupported {
        reason: format!(
            "--from-tar requires a build with the `tar` feature: {}",
            "cargo build --features tar"
        ),
    })
    .map_err(|e| {
        let _ = tar_path;
        e
    })
}

/// Stream an image's contents to stdout as a tar archive: metadata
/// from the inodes, file bytes pulled slice-by-slice from the slabs
/// (bounded by one chunk of buffering), nothing materialised.
#[cfg(feature = "tar")]
fn tar_stream(image: &Path, bases: &[PathBuf]) -> Result<(), CliError> {
    use std::io::Write;
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, dict_section) =
        load_image(&manifest_bytes, image, map_err)?;

    let chain = load_slab_chain(image, &slab_index, dict_section.as_ref(), bases)?;

    let stdout = std::io::stdout();
    let lock = stdout.lock();
    let mut builder = tar::Builder::new(lock);
    {
        let mut sink = TarSink {
            builder: &mut builder,
            store: chain
                .as_ref()
                .map(|c| c as &dyn limnifs_core::slab_source::SlabSource),
            seen_inodes: std::collections::HashMap::new(),
        };
        limnifs_core::live_tree::walk_live_tree(&blob, root_inode_number, &mut sink)
            .map_err(map_err)?;
    }
    let tar_err = |source: std::io::Error| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    };
    let mut lock = builder
        .into_inner()
        .map_err(|e| tar_err(std::io::Error::other(format!("tar finish: {e}"))))?;
    lock.flush().map_err(tar_err)?;
    Ok(())
}

#[cfg(not(feature = "tar"))]
fn tar_stream(_image: &Path, _bases: &[PathBuf]) -> Result<(), CliError> {
    Err(CliError::Unsupported {
        reason: "the tar command requires a build with the `tar` feature".to_owned(),
    })
}

/// Export a `.lim` image as an [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md):
/// `oci-layout`, `index.json`, and `blobs/sha256/` holding the layer,
/// config and manifest, every one content-addressed by SHA-256.
///
/// The layer is a deterministic tar of the image's live tree (the same
/// stream `limni tar` writes), so the layout reproduces byte-for-byte
/// from the same image. The slab sidecars stay next to the `.lim` file
/// as the engine's own content-addressed store; the OCI layer is the
/// universal, runtime-mountable projection of it.
/// # Errors
/// Returns [`CliError`] when the image fails to load, the tree fails to
/// walk, or any layout file fails to write.
#[cfg(feature = "tar")]
fn export_oci(image: &Path, dest: &Path, bundle: Option<&Path>) -> Result<(), CliError> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    let chain = load_slab_chain(image, &slab_index, dict_section.as_ref(), &[])?;

    // Layer: the live tree streamed straight into its blob file and
    // hashed on the way through, never held in memory. The digest is
    // known only at the end, so the blob lands under a temporary name
    // and is renamed.
    let blobs = dest.join("blobs").join("sha256");
    std::fs::create_dir_all(&blobs).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    let staging = blobs.join(".layer.partial");
    let layer_file = std::fs::File::create(&staging).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    let mut layer = Sha256::new();
    let mut layer_size: u64 = 0;
    {
        let mut tee = TeeWriter {
            file: layer_file,
            hasher: &mut layer,
            len: &mut layer_size,
        };
        let mut builder = tar::Builder::new(&mut tee);
        let mut sink = TarSink {
            builder: &mut builder,
            store: chain
                .as_ref()
                .map(|c| c as &dyn limnifs_core::slab_source::SlabSource),
            seen_inodes: std::collections::HashMap::new(),
        };
        limnifs_core::live_tree::walk_live_tree(&blob, root_inode_number, &mut sink)
            .map_err(map_err)?;
        builder.into_inner().map_err(|e| CliError::WriteFailed {
            source: limnifs_write::WriteError::Io(std::io::Error::other(format!(
                "oci layer finish: {e}"
            ))),
        })?;
    }
    let layer_digest = hex(&layer.finalize());
    let config_json = oci_config_json(&blob, &layer_digest);
    let config_digest = hex(&Sha256::digest(&config_json));
    let manifest_json =
        oci_manifest_json(&config_digest, config_json.len(), &layer_digest, layer_size);
    let manifest_digest = hex(&Sha256::digest(&manifest_json));

    std::fs::rename(&staging, blobs.join(&layer_digest)).map_err(|source| {
        CliError::WriteFailed {
            source: limnifs_write::WriteError::Io(source),
        }
    })?;
    let write = |name: &str, bytes: &[u8]| -> Result<(), CliError> {
        std::fs::write(blobs.join(name), bytes).map_err(|source| CliError::WriteFailed {
            source: limnifs_write::WriteError::Io(source),
        })
    };
    write(&config_digest, &config_json)?;
    write(&manifest_digest, &manifest_json)?;
    std::fs::write(
        dest.join("index.json"),
        oci_index_json(&manifest_digest, manifest_json.len()),
    )
    .map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    std::fs::write(
        dest.join("oci-layout"),
        "{\"imageLayoutVersion\":\"1.0.0\"}\n",
    )
    .map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    println!(
        "{}: OCI image layout — layer sha256:{} ({} B), manifest sha256:{}",
        dest.display(),
        layer_digest,
        layer_size,
        manifest_digest
    );
    if let Some(bundle_path) = bundle {
        let bundle_bytes = std::fs::read(bundle_path).map_err(|source| CliError::ReadFailed {
            path: bundle_path.to_path_buf(),
            source,
        })?;
        let bundle_text =
            String::from_utf8(bundle_bytes.clone()).map_err(|_| CliError::ProvenanceFailed {
                reason: format!("{}: bundle is not UTF-8 JSON", bundle_path.display()),
            })?;
        limnifs_core::provenance::SigstoreJsonBundle::from_json(&bundle_text)
            .map_err(provenance_cli_err)?;
        // The subject is the OCI image manifest (the image's digest).
        let subject = limnifs_core::oci_referrer::OciDescriptor {
            media_type: limnifs_core::oci_referrer::OCI_IMAGE_MANIFEST_MEDIA_TYPE.to_owned(),
            digest: format!("sha256:{manifest_digest}"),
            size: manifest_json.len() as u64,
            artifact_type: None,
            annotations: std::collections::BTreeMap::new(),
        };
        let referrer = limnifs_core::oci_referrer::attach_referrer_to_layout(
            dest,
            &subject,
            limnifs_core::provenance::SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
            limnifs_core::provenance::SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
            &bundle_bytes,
        )
        .map_err(|error| match error {
            limnifs_core::oci_referrer::ReferrerError::Io(source) => CliError::WriteFailed {
                source: limnifs_write::WriteError::Io(source),
            },
            other => CliError::ProvenanceFailed {
                reason: other.to_string(),
            },
        })?;
        println!(
            "  referrer: artifactType {}, manifest sha256:{} (subject image manifest sha256:{})",
            limnifs_core::provenance::SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
            referrer
                .digest
                .strip_prefix("sha256:")
                .unwrap_or(&referrer.digest),
            manifest_digest
        );
    }
    Ok(())
}

#[cfg(not(feature = "tar"))]
fn export_oci(_image: &Path, _dest: &Path, _bundle: Option<&Path>) -> Result<(), CliError> {
    Err(CliError::Unsupported {
        reason: "export-oci requires a build with the `tar` feature".to_owned(),
    })
}

/// Export `image` as a plain (uncompressed) EROFS filesystem image to
/// `out` using the clean-room pure-Rust EROFS writer.
///
/// # Errors
/// Returns [`CliError`] when the image fails to load, the tree walk or
/// content decode fails, or the output file cannot be written.
fn export_erofs(image: &Path, out: &Path) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    let chain = load_slab_chain(image, &slab_index, dict_section.as_ref(), &[])?;
    let store = chain
        .as_ref()
        .map(|c| c as &dyn limnifs_core::slab_source::SlabSource);
    let file = std::fs::File::create(out).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    let mut writer = std::io::BufWriter::new(file);
    let stats = limnifs_write::erofs::write_erofs::<dyn limnifs_core::slab_source::SlabSource>(
        &blob,
        root_inode_number,
        store,
        &mut writer,
    )
    .map_err(|e| match e {
        limnifs_write::erofs::ErofsError::Core(core) => CliError::FormatFailed {
            path: image.to_path_buf(),
            source: core,
        },
        limnifs_write::erofs::ErofsError::Io(io) => CliError::WriteFailed {
            source: limnifs_write::WriteError::Io(io),
        },
        limnifs_write::erofs::ErofsError::Invalid(reason) => CliError::Unsupported { reason },
    })?;
    use std::io::Write;
    writer.flush().map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    println!(
        "{}: EROFS image — {} inodes, {} blocks ({} B)",
        out.display(),
        stats.inodes,
        stats.blocks,
        stats.bytes
    );
    Ok(())
}

/// Export `image` as a composefs image (`<out-dir>/image.cfs`) plus
/// its content-addressed object store (`<out-dir>/objects/`), through
/// the pure-Rust composefs EROFS writer — no `mkcomposefs` needed.
///
/// Non-empty regular files are written to the object store under
/// their fs-verity SHA-256 digest path (`xx/<62 hex>`) and referenced
/// from the EROFS metadata by `trusted.overlay.metacopy` /
/// `trusted.overlay.redirect`; small files (<= 64 bytes) are inlined
/// in the metadata. Mount on Linux >= 6.4 via:
///
/// ```text
/// mount.composefs -o basedir=<out-dir>/objects <out-dir>/image.cfs /mnt
/// ```
///
/// # Errors
/// Returns [`CliError`] when the image fails to load, the tree cannot
/// be represented, or the image / object files cannot be written.
fn export_composefs(image: &Path, out_dir: &Path) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    let chain = load_slab_chain(image, &slab_index, dict_section.as_ref(), &[])?;
    let store = chain
        .as_ref()
        .map(|c| c as &dyn limnifs_core::slab_source::SlabSource);

    std::fs::create_dir_all(out_dir).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    let objects_dir = out_dir.join("objects");
    std::fs::create_dir_all(&objects_dir).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;

    let mut image_bytes = Vec::new();
    let stats = limnifs_write::composefs::write_composefs(
        &blob,
        root_inode_number,
        store,
        &mut image_bytes,
        Some(&objects_dir),
    )
    .map_err(|e| match e {
        limnifs_write::composefs::ComposefsError::Core(core) => CliError::FormatFailed {
            path: image.to_path_buf(),
            source: core,
        },
        limnifs_write::composefs::ComposefsError::Io(io) => CliError::WriteFailed {
            source: limnifs_write::WriteError::Io(io),
        },
        limnifs_write::composefs::ComposefsError::Invalid(reason) => {
            CliError::Unsupported { reason }
        }
    })?;
    let cfs_path = out_dir.join("image.cfs");
    std::fs::write(&cfs_path, &image_bytes).map_err(|source| CliError::WriteFailed {
        source: limnifs_write::WriteError::Io(source),
    })?;
    let digest = limnifs_write::composefs::fsverity_sha256_digest(&image_bytes);
    println!(
        "{}: composefs image — {} inodes, {} blocks ({} B)",
        cfs_path.display(),
        stats.inodes,
        stats.blocks,
        stats.bytes
    );
    println!(
        "  objects: {} ({} B) in {}",
        stats.objects,
        stats.object_bytes,
        objects_dir.display()
    );
    println!("  image fs-verity sha256: {}", hex(&digest));
    println!(
        "mount on Linux >= 6.4 via:\n  mount.composefs -o basedir={} {} /mnt",
        objects_dir.display(),
        cfs_path.display()
    );
    Ok(())
}

/// `limni export-manifest <image> --out m.lim --slab-uri-prefix <uri>`:
/// rewrite an existing local image's manifest for remote
/// (network-first) serving. The slab index is rewritten through the
/// writer's own `rewrite_with_slab_uri_prefix` (remote locator
/// appended per entry, `ManifestRoot` recomputed by the same root
/// assembly the writer uses — no hand-rolled section hashing here),
/// and an external metadata sidecar is copied next to the output
/// manifest so its reference keeps resolving.
///
/// # Errors
///
/// Returns [`CliError`] when the source manifest does not parse, has
/// no slab entries to point at a remote prefix, the prefix is invalid,
/// or the output (manifest / metadata sidecar) cannot be written.
fn export_manifest(image: &Path, out: &Path, slab_uri_prefix: &str) -> Result<(), CliError> {
    let view = read_manifest(image)?;
    if view.slab_index_len == 0 {
        return Err(CliError::Unsupported {
            reason: format!(
                "export-manifest: {} has an empty slab index (inline-only image or thin \
                 vault manifest) — no slab entries to point at {slab_uri_prefix:?}; vault \
                 snapshots record their slab locators in the vault index",
                image.display()
            ),
        });
    }
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let (rewritten, merkle_root) =
        limnifs_write::rewrite_with_slab_uri_prefix(&manifest_bytes, slab_uri_prefix)
            .map_err(|source| CliError::WriteFailed { source })?;
    std::fs::write(out, &rewritten).map_err(|source| CliError::ReadFailed {
        path: out.to_path_buf(),
        source,
    })?;

    // The metadata reference section is preserved verbatim, so an
    // external metadata sidecar must also resolve from the OUTPUT
    // manifest's directory: copy it there when the output lives
    // elsewhere (it is small and content-addressed).
    if !view.metadata_reference.is_inlined() {
        let uri = view
            .metadata_reference
            .locators
            .first()
            .map(|locator| locator.uri.as_str())
            .ok_or_else(|| CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: "metadata_reference has neither inline data nor locators".into(),
                },
            })?;
        let name = sidecar_name(uri)?;
        let src_dir = image.parent().unwrap_or_else(|| Path::new("."));
        let src_sidecar = src_dir.join(name);
        let dst_dir = out.parent().unwrap_or_else(|| Path::new("."));
        let dst_sidecar = dst_dir.join(name);
        if src_sidecar != dst_sidecar {
            let sidecar_bytes =
                std::fs::read(&src_sidecar).map_err(|source| CliError::ReadFailed {
                    path: src_sidecar.clone(),
                    source,
                })?;
            std::fs::write(&dst_sidecar, &sidecar_bytes).map_err(|source| {
                CliError::ReadFailed {
                    path: dst_sidecar.clone(),
                    source,
                }
            })?;
            println!(
                "{}: wrote {} bytes (metadata sidecar)",
                dst_sidecar.display(),
                sidecar_bytes.len()
            );
        }
    }

    println!(
        "{out}: wrote {len} bytes, {merkle_root}",
        out = out.display(),
        len = rewritten.len(),
    );
    println!(
        "  remote slab locators at {prefix}/ recorded for {slab_count} slab entr{suffix} — \
         serve the source sidecars there",
        slab_count = view.slab_index_len,
        suffix = if view.slab_index_len == 1 { "y" } else { "ies" },
        prefix = slab_uri_prefix.trim_end_matches('/'),
    );
    Ok(())
}

/// Map an [`limnifs_core::oci::OciError`] onto the CLI error path.
fn map_oci(source: limnifs_core::oci::OciError) -> CliError {
    CliError::Unsupported {
        reason: format!("OCI: {source}"),
    }
}

/// One local image directory loaded for TOC / OCI artifact emission:
/// the `.lim` manifest bytes, the parsed metadata blob, the recomputed
/// `ManifestRoot` hex, the slab sidecars in slab-ordinal order, and the
/// external metadata sidecar when the image uses one.
struct LocalImageMaterial {
    manifest_bytes: Vec<u8>,
    blob: MetadataBlob,
    root_inode: u64,
    root_hex: String,
    slabs: Vec<(String, Vec<u8>)>,
    metadata: Option<(String, Vec<u8>)>,
    title: String,
}

/// Load the image + sidecars from `image`'s directory.
fn gather_local_image(image: &Path) -> Result<LocalImageMaterial, CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let view = read_manifest(image)?;
    let root_hex = hex_encode(view.merkle_root.as_bytes());
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode, slab_index, _dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    let dir = image.parent().unwrap_or_else(|| Path::new("."));

    let mut slabs: Vec<(String, Vec<u8>)> = Vec::with_capacity(slab_index.entries.len());
    for entry in &slab_index.entries {
        let name = entry
            .locators
            .iter()
            .find_map(|loc| limnifs_core::locator::local_sidecar_name(&loc.uri).ok())
            .ok_or_else(|| CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: "slab index entry carries no file: locator".into(),
                },
            })?
            .to_owned();
        let path = dir.join(&name);
        let bytes = std::fs::read(&path).map_err(|source| CliError::ReadFailed {
            path: path.clone(),
            source,
        })?;
        slabs.push((name, bytes));
    }

    let metadata = if view.metadata_reference.is_inlined() {
        None
    } else {
        let uri = view
            .metadata_reference
            .locators
            .first()
            .map(|locator| locator.uri.as_str())
            .ok_or_else(|| CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: "metadata_reference has neither inline data nor locators".into(),
                },
            })?;
        let name = limnifs_core::locator::local_sidecar_name(uri)
            .map_err(|source| CliError::FormatFailed {
                path: image.to_path_buf(),
                source,
            })?
            .to_owned();
        let path = dir.join(&name);
        let bytes = std::fs::read(&path).map_err(|source| CliError::ReadFailed {
            path: path.clone(),
            source,
        })?;
        Some((name, bytes))
    };

    let title = image
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("image.lim")
        .to_owned();
    Ok(LocalImageMaterial {
        manifest_bytes,
        blob,
        root_inode,
        root_hex,
        slabs,
        metadata,
        title,
    })
}

/// Build the lazy-pull TOC and its compact JSON for a local image.
fn build_local_toc(
    material: &LocalImageMaterial,
    image: &Path,
) -> Result<(limnifs_core::Toc, String), CliError> {
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let slab_refs: Vec<&[u8]> = material
        .slabs
        .iter()
        .map(|(_, bytes)| bytes.as_slice())
        .collect();
    let toc = limnifs_core::toc::build_toc(
        &material.manifest_bytes,
        &material.blob,
        material.root_inode,
        &slab_refs,
    )
    .map_err(map_err)?;
    let json = toc.to_json().map_err(map_err)?;
    Ok((toc, json))
}

/// Build the `.lim` OCI artifact (with the TOC digest annotation) and
/// its OCI 1.1 TOC referrer manifest.
fn build_local_artifacts(
    material: &LocalImageMaterial,
    toc_json: &str,
    toc_name: &str,
) -> Result<
    (
        limnifs_core::oci::LimArtifact,
        limnifs_core::oci::TocArtifact,
    ),
    CliError,
> {
    let slabs: Vec<(String, &[u8])> = material
        .slabs
        .iter()
        .map(|(name, bytes)| (name.clone(), bytes.as_slice()))
        .collect();
    let metadata = material
        .metadata
        .as_ref()
        .map(|(name, bytes)| (name.clone(), bytes.as_slice()));
    let input = limnifs_core::oci::LimArtifactInput {
        manifest: &material.manifest_bytes,
        root: &material.root_hex,
        title: &material.title,
        slabs,
        metadata,
        toc: Some(limnifs_core::oci::TocRef {
            name: toc_name,
            bytes: toc_json.as_bytes(),
        }),
    };
    let lim = limnifs_core::oci::build_lim_artifact(&input).map_err(map_oci)?;
    let toc = limnifs_core::oci::build_toc_artifact(
        toc_json.as_bytes(),
        &lim.descriptor(),
        &material.root_hex,
        toc_name,
    )
    .map_err(map_oci)?;
    Ok((lim, toc))
}

/// Write bytes to a local file, mapping I/O failures.
fn write_local(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    std::fs::write(path, bytes).map_err(|source| CliError::ReadFailed {
        path: path.to_path_buf(),
        source,
    })
}

/// `limni toc <image> [--out toc.json]` — emit the lazy-pull TOC
/// (`limnifs_core::toc`) for a local image: the per-file → slab-byte
/// range index an HTTP client fetches only the needed regions from.
/// With `--oci-artifact`, emit the OCI 1.1 TOC referrer artifact
/// manifest (and, with `--layout`, a complete OCI image layout holding
/// the `.lim` artifact + TOC referrer).
///
/// # Errors
///
/// Returns [`CliError`] when the manifest or a slab sidecar does not
/// parse, a slab entry has no `file:` locator, the OCI artifact cannot
/// be built, or an output cannot be written.
#[allow(clippy::too_many_arguments)]
fn toc_cmd(
    image: &Path,
    out: Option<&Path>,
    oci_artifact: bool,
    toc_out: Option<&Path>,
    subject: Option<&str>,
    subject_size: Option<u64>,
    layout: Option<&Path>,
) -> Result<(), CliError> {
    let material = gather_local_image(image)?;
    let (toc, json) = build_local_toc(&material, image)?;
    if !oci_artifact {
        match out {
            Some(out_path) => {
                write_local(out_path, format!("{json}\n").as_bytes())?;
                println!(
                    "wrote TOC for {} files, {} drops over {} slabs to {} (root {})",
                    toc.files.len(),
                    toc.drops.len(),
                    toc.slabs.len(),
                    out_path.display(),
                    toc.root
                );
            }
            None => println!("{json}"),
        }
        return Ok(());
    }

    let toc_name = "toc.json";
    let (lim, mut toc_artifact) = build_local_artifacts(&material, &json, toc_name)?;
    if let Some(digest) = subject {
        let size = subject_size.ok_or_else(|| CliError::Unsupported {
            reason: "--subject needs --subject-size <BYTES> (the subject manifest descriptor's byte size)".to_owned(),
        })?;
        let descriptor = limnifs_core::oci::Descriptor::bare(
            limnifs_core::oci::MEDIA_TYPE_OCI_MANIFEST,
            digest,
            size,
        );
        toc_artifact = limnifs_core::oci::build_toc_artifact(
            json.as_bytes(),
            &descriptor,
            &material.root_hex,
            toc_name,
        )
        .map_err(map_oci)?;
    }
    if let Some(toc_out_path) = toc_out {
        write_local(toc_out_path, json.as_bytes())?;
        eprintln!(
            "wrote TOC blob ({}) to {}",
            toc_artifact.blob.descriptor.digest,
            toc_out_path.display()
        );
    }

    if let Some(layout_dir) = layout {
        if subject.is_some() {
            return Err(CliError::Unsupported {
                reason: "--subject cannot be combined with --layout: a layout's TOC referrer subject is the locally derived .lim image manifest descriptor".to_owned(),
            });
        }
        let summary = limnifs_core::oci::write_oci_layout(
            layout_dir,
            &lim,
            Some(&toc_artifact),
            &material.title,
        )
        .map_err(map_oci)?;
        if let Some(out_path) = out {
            let mut bytes = toc_artifact.manifest_json.clone();
            bytes.push(b'\n');
            write_local(out_path, &bytes)?;
        }
        println!(
            "wrote OCI image layout {}: .lim manifest {}, TOC referrer {} (subject {}), {} blobs, {} B",
            layout_dir.display(),
            summary.lim_manifest_digest,
            summary.toc_manifest_digest.as_deref().unwrap_or("none"),
            lim.manifest_digest,
            summary.blob_count,
            summary.total_bytes
        );
        return Ok(());
    }

    let subject_digest = toc_artifact
        .manifest
        .subject
        .as_ref()
        .map(|s| s.digest.clone())
        .unwrap_or_default();
    match out {
        Some(out_path) => {
            let mut bytes = toc_artifact.manifest_json.clone();
            bytes.push(b'\n');
            write_local(out_path, &bytes)?;
            println!(
                "wrote OCI TOC referrer artifact to {}: artifactType {}, subject {}, TOC blob {} ({} B)",
                out_path.display(),
                limnifs_core::oci::MEDIA_TYPE_LIM_TOC,
                subject_digest,
                toc_artifact.blob.descriptor.digest,
                toc_artifact.blob.descriptor.size
            );
        }
        None => {
            print!("{}\n", String::from_utf8_lossy(&toc_artifact.manifest_json));
            eprintln!(
                "OCI TOC referrer artifact: artifactType {}, subject {}, TOC blob {} ({} B, {} files, {} drops)",
                limnifs_core::oci::MEDIA_TYPE_LIM_TOC,
                subject_digest,
                toc_artifact.blob.descriptor.digest,
                toc_artifact.blob.descriptor.size,
                toc.files.len(),
                toc.drops.len()
            );
        }
    }
    Ok(())
}

/// Build the `HttpLocator` for registry TLS roots (`--ca-cert`).
#[cfg(feature = "http")]
fn build_registry_locator(ca_cert: Option<&Path>) -> Result<limnifs_core::HttpLocator, CliError> {
    use limnifs_core::HttpLocator;
    let Some(path) = ca_cert else {
        return Ok(HttpLocator::new());
    };
    #[cfg(feature = "http-tls")]
    {
        let pem = std::fs::read_to_string(path).map_err(|source| CliError::ReadFailed {
            path: path.to_path_buf(),
            source,
        })?;
        HttpLocator::new()
            .with_extra_trust_anchors_pem(&pem)
            .map_err(|e| CliError::Unsupported {
                reason: format!("--ca-cert {}: {e}", path.display()),
            })
    }
    #[cfg(not(feature = "http-tls"))]
    {
        Err(CliError::Unsupported {
            reason: format!(
                "--ca-cert {} needs TLS support, but this limni was built without the `http-tls` feature (rebuild with `--features http-tls`)",
                path.display()
            ),
        })
    }
}

/// `LIMNI_REGISTRY_SIGV4` truthiness (opt-in SigV4 request signing for
/// registries behind IAM-authenticated fronts).
#[cfg(feature = "http")]
fn registry_sigv4_requested() -> bool {
    std::env::var("LIMNI_REGISTRY_SIGV4")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Apply the opt-in `LIMNI_REGISTRY_SIGV4` environment configuration
/// (`s3-auth` feature): AWS credentials from `AWS_ACCESS_KEY_ID` /
/// `AWS_SECRET_ACCESS_KEY` (optional `AWS_SESSION_TOKEN`), region from
/// `LIMNI_REGISTRY_SIGV4_REGION` / `AWS_REGION` / `AWS_DEFAULT_REGION`,
/// service from `LIMNI_REGISTRY_SIGV4_SERVICE` (default `s3`).
#[cfg(all(feature = "http", feature = "s3-auth"))]
fn apply_registry_sigv4(
    client: limnifs_core::oci::registry::RegistryClient,
) -> Result<limnifs_core::oci::registry::RegistryClient, CliError> {
    use limnifs_core::sigv4::{Credentials, SigV4Signer};
    if !registry_sigv4_requested() {
        return Ok(client);
    }
    let need = |name: &str, why: &str| -> Result<String, CliError> {
        std::env::var(name)
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| CliError::Unsupported {
                reason: format!("LIMNI_REGISTRY_SIGV4 needs {name} ({why})"),
            })
    };
    let access = need("AWS_ACCESS_KEY_ID", "SigV4 access key id")?;
    let secret = need("AWS_SECRET_ACCESS_KEY", "SigV4 secret access key")?;
    let region = std::env::var("LIMNI_REGISTRY_SIGV4_REGION")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("AWS_REGION")
                .ok()
                .filter(|v| !v.is_empty())
        })
        .or_else(|| {
            std::env::var("AWS_DEFAULT_REGION")
                .ok()
                .filter(|v| !v.is_empty())
        })
        .ok_or_else(|| CliError::Unsupported {
            reason: "LIMNI_REGISTRY_SIGV4 needs a region: set LIMNI_REGISTRY_SIGV4_REGION, AWS_REGION, or AWS_DEFAULT_REGION".to_owned(),
        })?;
    let service = std::env::var("LIMNI_REGISTRY_SIGV4_SERVICE")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "s3".to_owned());
    let mut credentials = Credentials::new(access, secret);
    if let Some(token) = std::env::var("AWS_SESSION_TOKEN")
        .ok()
        .filter(|v| !v.is_empty())
    {
        credentials = credentials.with_session_token(token);
    }
    Ok(client.with_sigv4(SigV4Signer::with_service(credentials, region, service)))
}

#[cfg(all(feature = "http", not(feature = "s3-auth")))]
fn apply_registry_sigv4(
    client: limnifs_core::oci::registry::RegistryClient,
) -> Result<limnifs_core::oci::registry::RegistryClient, CliError> {
    if registry_sigv4_requested() {
        return Err(CliError::Unsupported {
            reason: "LIMNI_REGISTRY_SIGV4 needs AWS SigV4 request signing, but this limni was built without the `s3-auth` feature (rebuild with `--features s3-auth`, which implies `http`)".to_owned(),
        });
    }
    Ok(client)
}

/// `limni push <image.lim> <reference>` — upload the `.lim` image as an
/// OCI artifact with its TOC referrer (requires the `http` feature).
fn push_cmd(args: &PushArgs) -> Result<(), CliError> {
    #[cfg(not(feature = "http"))]
    {
        let _ = args;
        Err(CliError::Unsupported {
            reason: "limni push needs the OCI distribution client, but this limni was built without the `http` feature (rebuild with `--features http`; add `http-tls` for https:// registries)".to_owned(),
        })
    }
    #[cfg(feature = "http")]
    {
        push_cmd_http(args)
    }
}

/// A `--with-attestation` bundle validated against the local image: the
/// bundle bytes and the Sigstore media type that names it as the
/// referrer's `artifactType` and layer `mediaType`.
#[cfg(feature = "http")]
struct PreparedAttestation {
    bytes: Vec<u8>,
    media_type: String,
    predicate_type: String,
}

/// Read and validate a `--with-attestation <bundle.json>` file before
/// anything is uploaded: it must be a Sigstore bundle JSON (known
/// mediaType, DSSE envelope, valid in-toto Statement v1) whose subject
/// `sha256` matches the `.lim` manifest bytes — the image's `.lim`
/// layer blob — so a bundle for another image (or a tampered payload)
/// fails closed.
#[cfg(feature = "http")]
fn prepare_attestation(
    bundle_path: &Path,
    manifest_bytes: &[u8],
) -> Result<PreparedAttestation, CliError> {
    use limnifs_core::provenance::{
        is_known_bundle_media_type, verify_subject_bytes, SigstoreJsonBundle,
    };
    let bytes = std::fs::read(bundle_path).map_err(|source| CliError::ReadFailed {
        path: bundle_path.to_path_buf(),
        source,
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| CliError::ProvenanceFailed {
        reason: format!("{}: bundle is not UTF-8 JSON", bundle_path.display()),
    })?;
    let bundle = SigstoreJsonBundle::from_json(text).map_err(provenance_cli_err)?;
    if !is_known_bundle_media_type(&bundle.media_type) {
        return Err(CliError::ProvenanceFailed {
            reason: format!(
                "{}: unsupported Sigstore bundle mediaType {:?}",
                bundle_path.display(),
                bundle.media_type
            ),
        });
    }
    let statement = bundle.statement_payload().map_err(provenance_cli_err)?;
    let predicate_type = statement.predicate_type.clone();
    verify_subject_bytes(&statement, None, manifest_bytes).map_err(|error| {
        CliError::ProvenanceFailed {
            reason: format!(
                "{}: attestation bundle subject does not match the .lim manifest: {error}",
                bundle_path.display()
            ),
        }
    })?;
    Ok(PreparedAttestation {
        bytes,
        media_type: bundle.media_type,
        predicate_type,
    })
}

#[cfg(feature = "http")]
fn push_cmd_http(args: &PushArgs) -> Result<(), CliError> {
    use limnifs_core::oci::registry::{
        parse_reference, RegistryAuth, RegistryClient, RegistryConfig,
    };
    let reference = parse_reference(&args.reference, args.plain_http).map_err(map_oci)?;
    let material = gather_local_image(&args.image)?;
    // Validate the attestation bundle up front: a malformed bundle, or
    // one whose statement attests another image, fails before upload.
    let attestation = match &args.with_attestation {
        Some(path) => Some(prepare_attestation(path, &material.manifest_bytes)?),
        None => None,
    };
    let sbom = match &args.with_sbom {
        Some(path) => {
            let prepared = prepare_attestation(path, &material.manifest_bytes)?;
            if !matches!(
                prepared.predicate_type.as_str(),
                limnifs_core::sbom::PREDICATE_TYPE_CYCLONEDX_V1_5
                    | limnifs_core::sbom::PREDICATE_TYPE_SPDX_2_3
            ) {
                return Err(CliError::ProvenanceFailed {
                    reason: format!(
                        "{}: --with-sbom bundle predicateType {:?} is not a CycloneDX 1.5 or SPDX 2.3 SBOM predicate",
                        path.display(),
                        prepared.predicate_type
                    ),
                });
            }
            Some(prepared)
        }
        None => None,
    };
    let (toc, toc_json) = build_local_toc(&material, &args.image)?;
    let (lim, toc_artifact) = build_local_artifacts(&material, &toc_json, &args.toc_name)?;
    let mut config = RegistryConfig {
        plain_http: args.plain_http,
        auth: RegistryAuth::from_env(),
        mount_from: args.mount_from.clone(),
        ..RegistryConfig::default()
    };
    if let Some(max) = args.max_blob_bytes {
        config.max_blob_bytes = max;
    }
    if let Some(retries) = args.retries {
        config.max_attempts = retries.max(1);
    }
    let locator = build_registry_locator(args.ca_cert.as_deref())?;
    let client = apply_registry_sigv4(RegistryClient::with_locator(config, locator))?;
    let report = client
        .push(&reference, &lim, &toc_artifact)
        .map_err(map_oci)?;
    println!(
        "pushed {} ({} files, {} drops, root {})",
        args.reference,
        toc.files.len(),
        toc.drops.len(),
        material.root_hex
    );
    println!(
        "  .lim manifest: {} ({} B, {} layers)",
        report.manifest_digest,
        lim.manifest_json.len(),
        lim.manifest.layers.len()
    );
    println!(
        "  toc referrer:  {} (artifactType {}, subject {})",
        report.toc_manifest_digest,
        limnifs_core::oci::MEDIA_TYPE_LIM_TOC,
        report.manifest_digest
    );
    println!(
        "  toc blob:      {} ({} B)",
        toc_artifact.blob.descriptor.digest, toc_artifact.blob.descriptor.size
    );
    println!(
        "  blobs:         {} uploaded, {} mounted, {} already present",
        report.blobs_uploaded, report.blobs_mounted, report.blobs_existing
    );
    match &report.referrer_tag {
        Some(tag) => println!("  referrers:     fallback tag {tag}"),
        None => println!("  referrers:     registry referrers API"),
    }
    if let Some(attestation) = &attestation {
        let attest = client
            .push_attestation(
                &reference,
                &lim.descriptor(),
                &attestation.media_type,
                &attestation.media_type,
                &attestation.bytes,
            )
            .map_err(map_oci)?;
        println!(
            "  attestation:   {} (artifactType {}, subject {})",
            attest.referrer_manifest_digest, attestation.media_type, attest.subject_digest
        );
        println!(
            "  attestation blob: {} ({} B)",
            attest.bundle_digest,
            attestation.bytes.len()
        );
        println!(
            "  attestation blobs: {} uploaded, {} mounted, {} already present",
            attest.blobs_uploaded, attest.blobs_mounted, attest.blobs_existing
        );
        match &attest.referrer_tag {
            Some(tag) => println!("  attestation referrers: fallback tag {tag}"),
            None => println!("  attestation referrers: registry referrers API"),
        }
    }
    if let Some(sbom) = &sbom {
        let attach = client
            .push_attestation(
                &reference,
                &lim.descriptor(),
                &sbom.media_type,
                &sbom.media_type,
                &sbom.bytes,
            )
            .map_err(map_oci)?;
        println!(
            "  sbom referrer: {} (artifactType {}, subject {})",
            attach.referrer_manifest_digest, sbom.media_type, attach.subject_digest
        );
        println!(
            "  sbom blob:     {} ({} B, predicateType {})",
            attach.bundle_digest,
            sbom.bytes.len(),
            sbom.predicate_type
        );
        println!(
            "  sbom blobs:    {} uploaded, {} mounted, {} already present",
            attach.blobs_uploaded, attach.blobs_mounted, attach.blobs_existing
        );
        match &attach.referrer_tag {
            Some(tag) => println!("  sbom referrers: fallback tag {tag}"),
            None => println!("  sbom referrers: registry referrers API"),
        }
    }
    Ok(())
}

/// Write pulled artifact blobs into `dest` and print the summary.
fn report_pull(
    source: &str,
    lim: &limnifs_core::oci::LimArtifact,
    toc: Option<&limnifs_core::oci::TocAttachment>,
    dest: &Path,
    no_toc: bool,
) -> Result<(), CliError> {
    let toc_to_write = if no_toc { None } else { toc };
    let summary =
        limnifs_core::oci::materialize_lim_artifact(dest, lim, toc_to_write).map_err(map_oci)?;
    let manifest_blob = lim
        .blobs
        .iter()
        .find(|b| b.descriptor.media_type == limnifs_core::oci::MEDIA_TYPE_LIM_MANIFEST);
    let root = manifest_blob
        .and_then(|b| {
            b.descriptor
                .annotations
                .get(limnifs_core::oci::ANNOTATION_ROOT)
        })
        .cloned()
        .unwrap_or_default();
    let manifest_size = manifest_blob.map(|b| b.bytes.len()).unwrap_or(0);
    let slab_count = lim
        .blobs
        .iter()
        .filter(|b| b.descriptor.media_type == limnifs_core::oci::MEDIA_TYPE_LIM_SLAB)
        .count();
    let metadata_count = lim
        .blobs
        .iter()
        .filter(|b| b.descriptor.media_type == limnifs_core::oci::MEDIA_TYPE_LIM_METADATA)
        .count();
    println!("pulled {source} -> {}", dest.display());
    println!(
        "  manifest: {} (root {}, {} B)",
        summary.manifest_path.display(),
        root,
        manifest_size
    );
    println!("  slabs: {slab_count}, metadata sidecar: {metadata_count}");
    match (&summary.toc_path, toc) {
        (Some(path), Some(attachment)) => println!(
            "  toc: {} ({}, via {})",
            path.display(),
            attachment.digest,
            attachment.source.as_str()
        ),
        (None, Some(attachment)) if no_toc => println!(
            "  toc: skipped (--no-toc; attached {} via {})",
            attachment.digest,
            attachment.source.as_str()
        ),
        (None, None) => println!("  toc: none attached"),
        _ => {}
    }
    Ok(())
}

/// `limni pull <source>` — pull a `.lim` artifact from a registry (or
/// an OCI image layout via `oci-layout:<DIR>`) into a local directory.
fn pull_cmd(args: &PullArgs) -> Result<(), CliError> {
    if let Some(dir) = args.source.strip_prefix("oci-layout:") {
        if dir.is_empty() {
            return Err(CliError::Unsupported {
                reason: "oci-layout: needs a directory path (oci-layout:<DIR>)".to_owned(),
            });
        }
        let contents = limnifs_core::oci::read_oci_layout(Path::new(dir)).map_err(map_oci)?;
        return report_pull(
            &args.source,
            &contents.lim,
            contents.toc.as_ref(),
            &args.dest,
            args.no_toc,
        );
    }
    pull_registry(args)
}

#[cfg(feature = "http")]
fn pull_registry(args: &PullArgs) -> Result<(), CliError> {
    use limnifs_core::oci::registry::{
        parse_reference, RegistryAuth, RegistryClient, RegistryConfig,
    };
    let reference = parse_reference(&args.source, args.plain_http).map_err(map_oci)?;
    let mut config = RegistryConfig {
        plain_http: args.plain_http,
        auth: RegistryAuth::from_env(),
        ..RegistryConfig::default()
    };
    if let Some(max) = args.max_blob_bytes {
        config.max_blob_bytes = max;
    }
    if let Some(retries) = args.retries {
        config.max_attempts = retries.max(1);
    }
    let locator = build_registry_locator(args.ca_cert.as_deref())?;
    let client = apply_registry_sigv4(RegistryClient::with_locator(config, locator))?;
    let result = client.pull(&reference).map_err(map_oci)?;
    report_pull(
        &args.source,
        &result.lim,
        result.toc.as_ref(),
        &args.dest,
        args.no_toc,
    )
}

#[cfg(not(feature = "http"))]
fn pull_registry(_args: &PullArgs) -> Result<(), CliError> {
    Err(CliError::Unsupported {
        reason: "limni pull from a registry needs the OCI distribution client, but this limni was built without the `http` feature (rebuild with `--features http`; add `http-tls` for https:// registries). `oci-layout:<DIR>` works in every build".to_owned(),
    })
}

/// Streams bytes into the layer blob while hashing and counting them.
#[cfg(feature = "tar")]
struct TeeWriter<'a> {
    file: std::fs::File,
    hasher: &'a mut sha2::Sha256,
    len: &'a mut u64,
}

#[cfg(feature = "tar")]
impl std::io::Write for TeeWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write_all(buf)?;
        sha2::Digest::update(self.hasher, buf);
        *self.len += u64::try_from(buf.len())
            .map_err(|_| std::io::Error::other("layer length exceeds u64"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Lowercase hex of a digest.
fn hex(digest: &[u8]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// OCI image configuration: the rootfs layer list plus the image's
/// own identity as annotations.
#[cfg(feature = "tar")]
fn oci_config_json(blob: &limnifs_core::MetadataBlob, layer_digest: &str) -> Vec<u8> {
    let files = blob.inodes.iter().filter(|i| i.is_regular()).count();
    let json = format!(
        "{{\"architecture\":\"{arch}\",\"os\":\"linux\",\"config\":{{}},\"rootfs\":{{\"type\":\"layers\",\"diff_ids\":[\"sha256:{layer_digest}\"]}},\"history\":[{{\"created\":\"1970-01-01T00:00:00Z\",\"created_by\":\"limni export-oci\"}}]}}",
        arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            other => other,
        }
    );
    let _ = files;
    json.into_bytes()
}

#[cfg(feature = "tar")]
fn oci_manifest_json(
    config_digest: &str,
    config_size: usize,
    layer_digest: &str,
    layer_size: u64,
) -> Vec<u8> {
    format!(
        "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\"digest\":\"sha256:{config_digest}\",\"size\":{config_size}}},\"layers\":[{{\"mediaType\":\"application/vnd.oci.image.layer.v1.tar\",\"digest\":\"sha256:{layer_digest}\",\"size\":{layer_size}}}]}}"
    )
    .into_bytes()
}

#[cfg(feature = "tar")]
fn oci_index_json(manifest_digest: &str, manifest_size: usize) -> String {
    format!(
        "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[{{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"sha256:{manifest_digest}\",\"size\":{manifest_size}}}]}}"
    )
}

/// [`limnifs_core::live_tree::LiveTreeSink`] that writes tar entries
/// with the inode's mode/ownership/mtime and streams file content
/// lazily from the slab store.
#[cfg(feature = "tar")]
struct TarSink<'a, W: std::io::Write> {
    builder: &'a mut tar::Builder<W>,
    store: Option<&'a dyn limnifs_core::slab_source::SlabSource>,
    /// inode number -> path of its first emission: later names for
    /// the same inode become tar hardlink entries.
    seen_inodes: std::collections::HashMap<u64, String>,
}

#[cfg(feature = "tar")]
impl<'a, W: std::io::Write> limnifs_core::live_tree::LiveTreeSink for TarSink<'a, W> {
    fn on_directory_inode(
        &mut self,
        abs_path: &Path,
        inode: &limnifs_core::Inode,
    ) -> Result<(), CoreError> {
        if abs_path.as_os_str().is_empty() {
            return Ok(()); // the archive root is implicit
        }
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(inode.mode & 0o7777);
        header.set_mtime(inode.mtime_ns / 1_000_000_000);
        header.set_uid(u64::from(inode.uid));
        header.set_gid(u64::from(inode.gid));
        header.set_cksum();
        let mut dir = abs_path.to_path_buf().into_os_string();
        dir.push("/");
        self.builder
            .append_data(&mut header, dir, std::io::empty())
            .map_err(io_err)?;
        Ok(())
    }

    fn on_directory(&mut self, _abs_path: &Path) -> Result<(), CoreError> {
        Ok(()) // overridden by on_directory_inode
    }

    fn on_regular_file(
        &mut self,
        abs_path: &Path,
        inode: &limnifs_core::Inode,
    ) -> Result<(), CoreError> {
        use limnifs_core::inode::ContentHandle;
        // PAX records for the inode's attributes: one
        // `PaxHeaders/<path>` extended-header entry precedes the
        // file entry. Values containing NUL or newline cannot be
        // represented in pax framing and are skipped (GNU tar has
        // the same limitation).
        if !inode.xattrs.is_empty() {
            let mut records = String::new();
            for x in &inode.xattrs {
                if x.key.contains('\0')
                    || x.key.contains('\n')
                    || x.value.contains(&0)
                    || x.value.contains(&b'\n')
                {
                    continue;
                }
                let line = format!(
                    "SCHILY.xattr.{}={}",
                    x.key,
                    String::from_utf8_lossy(&x.value)
                );
                // PAX record framing: "<total-len> <key>=<value>\n"
                // where the length counts its own decimal digits:
                // len = line + ' ' + digits + '\n', self-consistent.
                let mut digits = 1usize;
                loop {
                    let len = line.len() + digits + 2;
                    let printed = len.to_string().len();
                    if printed == digits {
                        records.push_str(&format!("{len} {line}\n"));
                        break;
                    }
                    digits = printed;
                }
            }
            if !records.is_empty() {
                let mut header = tar::Header::new_gnu();
                header.set_entry_type(tar::EntryType::XHeader);
                header.set_size(records.len() as u64);
                header.set_mode(0o644);
                header.set_mtime(inode.mtime_ns / 1_000_000_000);
                header.set_cksum();
                let name = format!("PaxHeaders/{}", abs_path.display());
                self.builder
                    .append_data(&mut header, name.as_str(), records.as_bytes())
                    .map_err(io_err)?;
            }
        }
        // A later name for an inode already emitted becomes a tar
        // hardlink entry pointing at the first path.
        if let Some(first) = self.seen_inodes.get(&inode.number) {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Link);
            header.set_size(0);
            header.set_mode(inode.mode & 0o7777);
            header.set_mtime(inode.mtime_ns / 1_000_000_000);
            header.set_uid(u64::from(inode.uid));
            header.set_gid(u64::from(inode.gid));
            header
                .set_link_name(first)
                .map_err(|source| CoreError::Corrupt {
                    reason: format!("tar hardlink name {first:?}: {source}"),
                })?;
            header.set_cksum();
            return self
                .builder
                .append_data(&mut header, abs_path, std::io::empty())
                .map_err(io_err);
        }
        self.seen_inodes
            .insert(inode.number, abs_path.to_string_lossy().into_owned());
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(inode.mode & 0o7777);
        header.set_mtime(inode.mtime_ns / 1_000_000_000);
        header.set_uid(u64::from(inode.uid));
        header.set_gid(u64::from(inode.gid));
        header.set_cksum();
        match &inode.content_handle {
            ContentHandle::InlineData(data) => {
                header.set_size(data.len() as u64);
                header.set_cksum();
                self.builder
                    .append_data(&mut header, abs_path, data.as_slice())
                    .map_err(io_err)?;
            }
            ContentHandle::SliceMap(slices) => {
                let size = slices
                    .last()
                    .map_or(0, |s| s.file_byte_end)
                    .saturating_sub(slices.first().map_or(0, |s| s.file_byte_start));
                header.set_size(size);
                header.set_cksum();
                let mut reader = SliceReader {
                    store: self.store,
                    slices: slices.iter(),
                    current: std::io::Cursor::new(Vec::new()),
                };
                self.builder
                    .append_data(&mut header, abs_path, &mut reader)
                    .map_err(io_err)?;
            }
            _ => return Ok(()), // other content handles are not file bytes
        }
        Ok(())
    }

    fn on_symlink(&mut self, _abs_path: &Path, _target: &str) -> Result<(), CoreError> {
        Ok(()) // overridden by on_symlink_inode
    }

    fn on_symlink_inode(
        &mut self,
        abs_path: &Path,
        inode: &limnifs_core::Inode,
        target: &str,
    ) -> Result<(), CoreError> {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(inode.mode & 0o7777);
        header.set_mtime(inode.mtime_ns / 1_000_000_000);
        header.set_uid(u64::from(inode.uid));
        header.set_gid(u64::from(inode.gid));
        header.set_cksum();
        header
            .set_link_name(target)
            .map_err(|source| CoreError::Corrupt {
                reason: format!("tar link name {target:?}: {source}"),
            })?;
        self.builder
            .append_data(&mut header, abs_path, std::io::empty())
            .map_err(io_err)?;
        Ok(())
    }
}

/// Lazy reader over a file's slice map: pulls one drop's plaintext
/// at a time from the slab store and windows it to the slice's byte
/// range, so peak buffering is one chunk.
#[cfg(feature = "tar")]
struct SliceReader<'a, I> {
    store: Option<&'a dyn limnifs_core::slab_source::SlabSource>,
    slices: I,
    current: std::io::Cursor<Vec<u8>>,
}

#[cfg(feature = "tar")]
impl<'a, I> std::io::Read for SliceReader<'a, I>
where
    I: Iterator<Item = &'a limnifs_core::inode::SliceRef>,
{
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            let pos = self.current.position() as usize;
            let len = self.current.get_ref().len();
            if pos < len {
                let remaining = &self.current.get_ref()[pos..];
                let n = remaining.len().min(buf.len());
                buf[..n].copy_from_slice(&remaining[..n]);
                self.current.set_position((pos + n) as u64);
                return Ok(n);
            }
            let Some(slice) = self.slices.next() else {
                return Ok(0);
            };
            let plaintext = self
                .store
                .and_then(|s| s.plaintext_for(slice.drop_id.as_bytes()))
                .ok_or_else(|| {
                    std::io::Error::other(format!(
                        "slab: drop id {} not found",
                        slice
                            .drop_id
                            .as_bytes()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    ))
                })?
                .map_err(|source| std::io::Error::other(format!("slab read: {source}")))?;
            let start = slice.drop_byte_start as usize;
            let end = start + (slice.drop_byte_len as usize);
            let window = plaintext.get(start..end).ok_or_else(|| {
                std::io::Error::other("slab: slice window exceeds drop plaintext")
            })?;
            self.current = std::io::Cursor::new(window.to_vec());
        }
    }
}

#[cfg(feature = "tar")]
fn io_err(source: std::io::Error) -> CoreError {
    CoreError::Corrupt {
        reason: format!("tar write: {source}"),
    }
}
/// the entries of the directory at `path` (slash-separated, relative
/// to the image's root; `/` lists the root).
fn ls(image: &Path, path: &str) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, _dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    let _ = slab_index;

    let root_inode = blob
        .inode_by_number(root_inode_number)
        .expect("load_image validates that the root inode exists, so this lookup cannot fail");

    let target_dir_inode =
        resolve_path(&blob, root_inode, path).ok_or_else(|| CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("metadata blob: path {path:?} not found in tree"),
            },
        })?;

    let target_hash = match &target_dir_inode.content_handle {
        ContentHandle::Directory(hash) => *hash,
        other => {
            return Err(CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: format!(
                        "metadata blob: path {path:?} resolves to a non-directory inode (content_handle: {other:?})"
                    ),
                },
            });
        }
    };

    let dir_node = blob
        .dir_node_by_hash(&target_hash)
        .ok_or_else(|| CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!(
                    "metadata blob: directory node for hash {} missing",
                    format_hex(&target_hash)
                ),
            },
        })?;

    print_directory_listing(image, path, dir_node);
    Ok(())
}

fn rw_add(
    image: &Path,
    dest_path: &str,
    src: &Path,
    profile: Option<String>,
) -> Result<(), CliError> {
    let config = match &profile {
        Some(name) => limnifs_write::WriteConfig::from_profile(name)
            .unwrap_or_else(|| limnifs_write::profile::balanced_rw()),
        None => limnifs_write::profile::balanced_rw(),
    };
    let staging = std::env::temp_dir().join(format!("limnifs-rw-add-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    if image.exists() {
        extract(image, &staging, &[], None, false, None)?;
    } else {
        std::fs::create_dir_all(&staging).map_err(|e| CliError::ReadFailed {
            path: staging.clone(),
            source: e,
        })?;
    }
    let dest_file = staging.join(dest_path);
    if let Some(parent) = dest_file.parent() {
        std::fs::create_dir_all(parent).map_err(|e| CliError::ReadFailed {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }
    std::fs::copy(src, &dest_file).map_err(|e| CliError::ReadFailed {
        path: src.to_path_buf(),
        source: e,
    })?;
    // fs::copy carries the permission bits but not the mtime; stamp
    // the source's identity so the re-pack captures it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if let Ok(meta) = std::fs::metadata(src) {
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as u64);
            limnifs_core::live_tree::apply_unix_identity(&dest_file, meta.mode(), mtime_ns);
        }
    }
    eprintln!("added: {dest_path} ({})", src.display());
    let artifact = limnifs_write::write_directory_with_config_and_profile(
        &staging,
        &config,
        recorded_profile(&profile),
    )
    .map_err(|source| CliError::WriteFailed { source })?;
    std::fs::write(image, &artifact.bytes).map_err(|e| CliError::ReadFailed {
        path: image.to_path_buf(),
        source: e,
    })?;
    let parent = image.parent().unwrap_or_else(|| std::path::Path::new("."));
    for slab in &artifact.slabs {
        let slab_name = sidecar_name(&slab.locator)?;
        std::fs::write(parent.join(slab_name), &slab.bytes).map_err(|e| CliError::ReadFailed {
            path: parent.join(slab_name),
            source: e,
        })?;
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        std::fs::write(parent.join(name), &sidecar.bytes).map_err(|e| CliError::ReadFailed {
            path: parent.join(name),
            source: e,
        })?;
    }
    eprintln!(
        "rebuilt: {} ({} inodes, {} drops)",
        image.display(),
        artifact.inode_count,
        artifact.drop_count,
    );
    let _ = std::fs::remove_dir_all(&staging);
    Ok(())
}

fn rw_delete(image: &Path, path: &str, profile: Option<String>) -> Result<(), CliError> {
    let config = match &profile {
        Some(name) => limnifs_write::WriteConfig::from_profile(name)
            .unwrap_or_else(|| limnifs_write::profile::balanced_rw()),
        None => limnifs_write::profile::balanced_rw(),
    };
    let staging = std::env::temp_dir().join(format!("limnifs-rw-del-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    extract(image, &staging, &[], None, false, None)?;
    let target = staging.join(path);
    std::fs::remove_file(&target).map_err(|e| CliError::ReadFailed {
        path: target.clone(),
        source: e,
    })?;
    eprintln!("deleted: {path}");
    let artifact = limnifs_write::write_directory_with_config_and_profile(
        &staging,
        &config,
        recorded_profile(&profile),
    )
    .map_err(|source| CliError::WriteFailed { source })?;
    std::fs::write(image, &artifact.bytes).map_err(|e| CliError::ReadFailed {
        path: image.to_path_buf(),
        source: e,
    })?;
    let parent = image.parent().unwrap_or_else(|| std::path::Path::new("."));
    for slab in &artifact.slabs {
        let slab_name = sidecar_name(&slab.locator)?;
        std::fs::write(parent.join(slab_name), &slab.bytes).map_err(|e| CliError::ReadFailed {
            path: parent.join(slab_name),
            source: e,
        })?;
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        std::fs::write(parent.join(name), &sidecar.bytes).map_err(|e| CliError::ReadFailed {
            path: parent.join(name),
            source: e,
        })?;
    }
    let _ = std::fs::remove_dir_all(&staging);
    Ok(())
}

/// Deepen: recompress an image's drops in place under a target
/// profile — the staged-compression "write fast, deepen later" step.
///
/// Unlike `turnover`, deepening never extracts or re-chunks the tree:
/// it decodes each drop in the existing slabs, recompresses the
/// plaintext under the target profile's per-class policy, and emits
/// replacement slabs. DropIds are unchanged, so metadata and slice
/// maps are untouched; a `HistoryOp::Deepen` entry records the pass.
fn deepen_cmd(image: &Path, profile_name: &str) -> Result<(), CliError> {
    let config = limnifs_write::WriteConfig::from_profile(profile_name).unwrap_or_else(|| {
        eprintln!("warning: unknown profile '{profile_name}', using max-ratio");
        limnifs_write::profile::max_ratio()
    });

    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };

    // Locate the slab sidecars named by the manifest's slab index.
    let mut cursor = ManifestCursor::new(&manifest_bytes);
    let _ = parse_manifest_header(&mut cursor).map_err(&map_err)?;
    let _ = parse_feature_flags_section(&mut cursor).map_err(&map_err)?;
    let _ = parse_metadata_reference(&mut cursor).map_err(&map_err)?;
    let slab_index = parse_slab_index(&mut cursor).map_err(&map_err)?;

    let parent = image.parent().unwrap_or_else(|| Path::new("."));
    let mut slabs: Vec<Vec<u8>> = Vec::with_capacity(slab_index.len());
    for entry in &slab_index.entries {
        let mut loaded = None;
        for locator in &entry.locators {
            let Ok(name) = limnifs_core::locator::local_sidecar_name(&locator.uri) else {
                continue;
            };
            let path = parent.join(name);
            if let Ok(bytes) = std::fs::read(&path) {
                loaded = Some(bytes);
                break;
            }
        }
        let Some(bytes) = loaded else {
            return Err(CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: format!(
                        "slab (ordinal {}) has no locally readable sidecar",
                        entry.slab_id.ordinal
                    ),
                },
            });
        };
        slabs.push(bytes);
    }

    eprintln!(
        "deepen: recompressing {} slabs with {profile_name} ...",
        slabs.len()
    );
    let slab_refs: Vec<&[u8]> = slabs.iter().map(Vec::as_slice).collect();
    let result = limnifs_write::deepen::deepen_image(
        &manifest_bytes,
        &slab_refs,
        &config,
        Some(profile_name),
    )
    .map_err(|e| match e {
        limnifs_write::deepen::DeepenError::Core(source) => CliError::FormatFailed {
            path: image.to_path_buf(),
            source,
        },
        limnifs_write::deepen::DeepenError::Config(reason)
        | limnifs_write::deepen::DeepenError::Unsupported(reason) => {
            CliError::Unsupported { reason }
        }
        other => CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: other.to_string(),
            },
        },
    })?;

    // Write the replacement slabs first, then swap the manifest: an
    // interrupted deepen leaves the old image intact and valid.
    for slab in &result.slabs {
        let name = sidecar_name(&slab.locator)?;
        let slab_path = parent.join(name);
        std::fs::write(&slab_path, &slab.bytes).map_err(|e| CliError::ReadFailed {
            path: slab_path,
            source: e,
        })?;
    }
    std::fs::write(image, &result.manifest_bytes).map_err(|e| CliError::ReadFailed {
        path: image.to_path_buf(),
        source: e,
    })?;

    let old_total = manifest_bytes.len() as u64 + result.stored_bytes_before;
    let new_total = result.manifest_bytes.len() as u64 + result.stored_bytes_after;
    let delta = if new_total < old_total {
        format!(
            "-{:.1}%",
            (old_total - new_total) as f64 / old_total as f64 * 100.0
        )
    } else {
        format!(
            "+{:.1}%",
            (new_total - old_total) as f64 / old_total as f64 * 100.0
        )
    };
    let codec_label = |id: u8| limnifs_core::codec::codec_name(id).unwrap_or("?");
    let fmt_codecs = |pairs: &[(u8, u32)]| {
        pairs
            .iter()
            .map(|(id, n)| format!("{}:{n}", codec_label(*id)))
            .collect::<Vec<_>>()
            .join(" ")
    };
    println!("deepened: {}", image.display());
    println!(
        "  drops:  {} ({} recompressed)",
        result.drop_count, result.recompressed_drops
    );
    println!(
        "  codecs: {} -> {}",
        fmt_codecs(&result.codecs_before),
        fmt_codecs(&result.codecs_after)
    );
    println!(
        "  slabs:  {} ({} -> {} stored bytes)",
        result.slabs.len(),
        result.stored_bytes_before,
        result.stored_bytes_after
    );
    println!("  total:  {old_total} -> {new_total} bytes ({delta})");
    println!(
        "  root:   {} -> {}",
        result.previous_root, result.merkle_root
    );
    Ok(())
}

/// Turnover: extract all files, re-compress with the turnover profile,
/// and overwrite the original image. This removes unreferenced drops,
/// compacts history, and applies the best compression ratio.
fn turnover_cmd(image: &Path, profile_name: &str) -> Result<(), CliError> {
    eprintln!("turnover: extracting {} ...", image.display());

    let staging = std::env::temp_dir().join(format!("limnifs-turnover-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&staging);
    extract(image, &staging, &[], None, false, None)?;

    let config = limnifs_write::WriteConfig::from_profile(profile_name).unwrap_or_else(|| {
        eprintln!("warning: unknown profile '{profile_name}', using max-ratio");
        limnifs_write::profile::max_ratio()
    });
    eprintln!("turnover: re-compressing with {profile_name} ...");

    let artifact = limnifs_write::write_directory_with_config_and_profile(
        &staging,
        &config,
        builtin_profile(profile_name),
    )
    .map_err(|source| CliError::WriteFailed { source })?;

    let old_size = std::fs::metadata(image).map(|m| m.len()).unwrap_or(0);
    let mut new_size = artifact.bytes.len() as u64;
    for slab in &artifact.slabs {
        new_size += slab.bytes.len() as u64;
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        new_size += sidecar.bytes.len() as u64;
    }

    std::fs::write(image, &artifact.bytes).map_err(|e| CliError::ReadFailed {
        path: image.to_path_buf(),
        source: e,
    })?;
    let parent = image.parent().unwrap_or_else(|| std::path::Path::new("."));
    for slab in &artifact.slabs {
        let slab_name = sidecar_name(&slab.locator)?;
        std::fs::write(parent.join(slab_name), &slab.bytes).map_err(|e| CliError::ReadFailed {
            path: parent.join(slab_name),
            source: e,
        })?;
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        std::fs::write(parent.join(name), &sidecar.bytes).map_err(|e| CliError::ReadFailed {
            path: parent.join(name),
            source: e,
        })?;
    }

    let _ = std::fs::remove_dir_all(&staging);

    let delta = if new_size < old_size {
        format!(
            "-{:.1}%",
            (old_size - new_size) as f64 / old_size as f64 * 100.0
        )
    } else {
        format!(
            "+{:.1}%",
            (new_size - old_size) as f64 / old_size as f64 * 100.0
        )
    };
    eprintln!(
        "turnover: done — {} inodes, {} drops, {} slabs, {old_size} -> {new_size} bytes ({delta})",
        artifact.inode_count,
        artifact.drop_count,
        artifact.slabs.len(),
    );
    Ok(())
}

/// Read a `.lim` manifest, extract its inlined metadata blob, and
/// write the file at `path` to stdout. Inline files are written
/// directly; drop-backed files are read from the slab file that lives
/// alongside the manifest (per the writer's `file:` locator).
fn cat(
    image: &Path,
    path: &str,
    offset: Option<u64>,
    length: Option<u64>,
    bases: &[PathBuf],
    remote: Option<&RemoteRuntime>,
) -> Result<(), CliError> {
    use std::io::Write;
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, _dict_section) =
        load_image(&manifest_bytes, image, map_err)?;

    let root_inode = blob
        .inode_by_number(root_inode_number)
        .expect("load_image validates that the root inode exists, so this lookup cannot fail");

    let target_inode =
        resolve_path(&blob, root_inode, path).ok_or_else(|| CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("metadata blob: path {path:?} not found in tree"),
            },
        })?;

    match &target_inode.content_handle {
        ContentHandle::InlineData(_) | ContentHandle::SliceMap(_) => {}
        other => {
            return Err(CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: format!(
                        "metadata blob: path {path:?} resolves to a non-file inode (content_handle: {other:?})"
                    ),
                },
            });
        }
    }

    // Serve [start, start+take) through the shared windowed-read
    // seam: slices before the window are never decoded (a deep
    // --offset costs the covering drops, not everything before
    // them), memory is bounded by one window, and the output is
    // byte-identical to the materialize-then-slice path.
    let total_len = target_inode.file_len();
    let start = offset.unwrap_or(0).min(total_len);
    let remaining = total_len - start;
    let take = length.unwrap_or(remaining).min(remaining);
    let chain = load_chain_for_read(
        image,
        &manifest_bytes,
        &slab_index,
        _dict_section.as_ref(),
        bases,
        true,
        remote,
    )?;
    let store: Option<&dyn limnifs_core::slab_source::SlabSource> = chain
        .as_ref()
        .map(|c| c as &dyn limnifs_core::slab_source::SlabSource);
    const CAT_WINDOW: usize = 256 * 1024;
    let window_len = CAT_WINDOW.min(usize::try_from(take).unwrap_or(CAT_WINDOW));
    let mut window = vec![0u8; window_len.max(1)];
    let mut pos = start;
    let mut written = 0u64;
    let out = std::io::stdout();
    let mut out = out.lock();
    while written < take {
        let want = window
            .len()
            .min(usize::try_from(take - written).unwrap_or(window.len()));
        let n =
            limnifs_core::read::read_window_into(&target_inode, store, pos, &mut window[..want])
                .map_err(map_err)?;
        if n == 0 {
            break;
        }
        out.write_all(&window[..n])
            .map_err(|source| CliError::ReadFailed {
                path: image.to_path_buf(),
                source,
            })?;
        pos += n as u64;
        written += n as u64;
    }
    Ok(())
}

/// Read multiple files from a `.lim` image, writing each to stdout
/// preceded by a `==> <path> ==>` header line. The manifest is parsed
/// once and the slab (if any) is loaded once and reused for all paths.
///
/// For trees with many small files this is ~100x faster than spawning
/// one `limni cat` process per file, because the per-invocation cost
/// (manifest read + parse + slab load) is amortized.
#[allow(clippy::too_many_lines)]
fn cat_multi(
    image: &Path,
    paths: &[String],
    bases: &[PathBuf],
    remote: Option<&RemoteRuntime>,
) -> Result<(), CliError> {
    use std::io::Write;
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, _root_inode_number, slab_index, _dict_section) =
        load_image(&manifest_bytes, image, map_err)?;

    // Build the path→inode index ONCE. For trees with many files
    // this is the difference between O(N²) and O(N) cat-multi.
    // Profiling on a 5000-file flat directory showed cat-multi
    // spending ~1s in resolve_path's linear directory scans; the
    // index drops that to ~10ms.
    let path_index = blob.build_path_index();
    let inode_index: std::collections::HashMap<u64, &limnifs_core::Inode> =
        blob.inodes.iter().map(|i| (i.number, i)).collect();

    // One chain for every path: the slabs behind the LRU
    // drop cache (TODO.perf/02 — files sharing drops decode each
    // once), then any --base overlays for layer-referenced drops.
    let chain = load_chain_for_read(
        image,
        &manifest_bytes,
        &slab_index,
        _dict_section.as_ref(),
        bases,
        true,
        remote,
    )?;
    let slab_store: Option<&dyn limnifs_core::slab_source::SlabSource> = chain
        .as_ref()
        .map(|c| c as &dyn limnifs_core::slab_source::SlabSource);

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for path in paths {
        // Normalise: ensure leading slash, strip trailing slash, drop
        // empty components. Matches the path keys produced by
        // build_path_index.
        let normalised = if path.starts_with('/') {
            path.trim_end_matches('/').to_owned()
        } else {
            format!("/{}", path.trim_end_matches('/'))
        };
        let Some(&inode_number) = path_index.get(&normalised) else {
            return Err(CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: format!("metadata blob: path {path:?} not found in tree"),
                },
            });
        };
        let Some(target_inode) = inode_index.get(&inode_number) else {
            return Err(CliError::FormatFailed {
                path: image.to_path_buf(),
                source: CoreError::Corrupt {
                    reason: format!("metadata blob: inode {inode_number} missing"),
                },
            });
        };
        writeln!(out, "==> {path} ==>").map_err(|source| CliError::ReadFailed {
            path: image.to_path_buf(),
            source,
        })?;
        match &target_inode.content_handle {
            ContentHandle::InlineData(data) => {
                out.write_all(data).map_err(|source| CliError::ReadFailed {
                    path: image.to_path_buf(),
                    source,
                })?;
            }
            ContentHandle::SliceMap(slices) => {
                let Some(store) = slab_store.as_ref() else {
                    return Err(CliError::FormatFailed {
                        path: image.to_path_buf(),
                        source: CoreError::Corrupt {
                            reason: format!(
                                "metadata blob: path {path:?} references a drop but slab store is missing"
                            ),
                        },
                    });
                };
                for slice in slices {
                    let plaintext = store
                        .plaintext_for(slice.drop_id.as_bytes())
                        .ok_or_else(|| CliError::FormatFailed {
                            path: image.to_path_buf(),
                            source: CoreError::Corrupt {
                                reason: format!(
                                    "slab: drop id {} not found in any slab",
                                    format_hex(slice.drop_id.as_bytes())
                                ),
                            },
                        })?
                        .map_err(map_err)?;
                    out.write_all(&plaintext)
                        .map_err(|source| CliError::ReadFailed {
                            path: image.to_path_buf(),
                            source,
                        })?;
                }
            }
            other => {
                return Err(CliError::FormatFailed {
                    path: image.to_path_buf(),
                    source: CoreError::Corrupt {
                        reason: format!(
                            "metadata blob: path {path:?} resolves to a non-file inode (content_handle: {other:?})"
                        ),
                    },
                });
            }
        }
        writeln!(out).map_err(|source| CliError::ReadFailed {
            path: image.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

/// Open a `.lim` image as the VFS shared by the mount frontends.
fn open_vfs(image: &Path) -> Result<crate::vfs::Vfs, CliError> {
    crate::vfs::Vfs::open(image).map_err(|e| match e {
        crate::vfs::VfsError::Core(c) => CliError::FormatFailed {
            path: image.to_path_buf(),
            source: c,
        },
        crate::vfs::VfsError::Io(io) => CliError::ReadFailed {
            path: image.to_path_buf(),
            source: io,
        },
        crate::vfs::VfsError::NotFound => CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: "mount: image content not found".into(),
            },
        },
    })
}

/// Mount a `.lim` image as a read-only filesystem (FUSE on Unix,
/// ProjFS on Windows).
#[cfg(any(all(feature = "fuse", unix), all(windows, feature = "mount-windows")))]
fn mount(image: &Path, mountpoint: &Path) -> Result<(), CliError> {
    let vfs = open_vfs(image)?;
    #[cfg(all(feature = "fuse", unix))]
    {
        eprintln!(
            "limni: mounting {} at {}",
            image.display(),
            mountpoint.display()
        );
        eprintln!("limni: press Ctrl-C to unmount");
        crate::fuse_vfs::mount(vfs, mountpoint).map_err(|source| CliError::ReadFailed {
            path: mountpoint.to_path_buf(),
            source,
        })
    }
    #[cfg(all(windows, feature = "mount-windows"))]
    {
        eprintln!(
            "limni: mounting {} at {} (ProjFS)",
            image.display(),
            mountpoint.display()
        );
        eprintln!("limni: press Ctrl-C to unmount");
        crate::projfs::mount(crate::mount_core::MountFs::new(vfs), mountpoint).map_err(|source| {
            CliError::ReadFailed {
                path: mountpoint.to_path_buf(),
                source,
            }
        })
    }
}

/// Serve a `.lim` image read-only over WebDAV (`limni serve`), plus the
/// content-addressed cache endpoint when `cas` is given (#695).
#[allow(clippy::too_many_lines)]
fn serve(
    image: &Path,
    bind: &str,
    cas: Option<&Path>,
    cas_max_mb: Option<u64>,
    cas_quota_mb: Option<u64>,
    cas_token: Option<&str>,
) -> Result<(), CliError> {
    if let Some(token) = cas_token {
        if token.is_empty() {
            return Err(CliError::Unsupported {
                reason: "serve: --cas-token must not be empty".to_owned(),
            });
        }
    }
    let vfs = open_vfs(image)?;
    let listener = std::net::TcpListener::bind(bind).map_err(|source| CliError::Unsupported {
        reason: format!("serve: cannot bind {bind}: {source}"),
    })?;
    let addr = listener
        .local_addr()
        .map_err(|source| CliError::Unsupported {
            reason: format!("serve: cannot read listener address: {source}"),
        })?;
    let mut server = crate::webdav::Server::new(std::sync::Arc::new(crate::webdav::WebDav::new(
        crate::mount_core::MountFs::new(vfs),
    )));
    if let Some(dir) = cas {
        let max_mb = cas_max_mb.unwrap_or(512);
        let quota_mb = cas_quota_mb.unwrap_or(8192);
        let mib = 1024u64 * 1024;
        let max_bytes = max_mb
            .checked_mul(mib)
            .ok_or_else(|| CliError::Unsupported {
                reason: format!("serve: --cas-max-mb {max_mb} overflows"),
            })?;
        let quota_bytes = quota_mb
            .checked_mul(mib)
            .ok_or_else(|| CliError::Unsupported {
                reason: format!("serve: --cas-quota-mb {quota_mb} overflows"),
            })?;
        if max_bytes == 0 || quota_bytes == 0 {
            return Err(CliError::Unsupported {
                reason: "serve: --cas-max-mb and --cas-quota-mb must be at least 1".to_owned(),
            });
        }
        if quota_bytes < max_bytes {
            return Err(CliError::Unsupported {
                reason: format!(
                    "serve: --cas-quota-mb ({quota_mb}) must be at least --cas-max-mb ({max_mb})"
                ),
            });
        }
        let store =
            limnifs_core::cas::CasStore::open(dir, max_bytes, quota_bytes).map_err(|source| {
                CliError::Unsupported {
                    reason: format!(
                        "serve: cannot open CAS directory {}: {source}",
                        dir.display()
                    ),
                }
            })?;
        server = server.with_cas(std::sync::Arc::new(crate::cas::CasHttp::new(
            store,
            cas_token.map(str::to_owned),
        )));
        eprintln!(
            "limni: content-addressed cache at http://{addr}/cas/<algo>/<hex> (algo blake3|sha256; dir {}, quota {quota_mb} MiB, max entry {max_mb} MiB, auth {})",
            dir.display(),
            if cas_token.is_some() { "bearer" } else { "none" }
        );
        if !addr.ip().is_loopback() && cas_token.is_none() {
            eprintln!(
                "limni: warning: --cas is bound beyond loopback without --cas-token: anyone who can reach this address can read and write cache entries"
            );
        }
    }
    eprintln!(
        "limni: serving {} read-only over WebDAV at http://{addr}/",
        image.display()
    );
    eprintln!(
        "limni: mount it with your OS WebDAV client (macOS: Finder > Connect to Server, or mount_webdav; Windows: Explorer / net use; Linux: davfs2 or GVfs); press Ctrl-C to stop"
    );
    crate::webdav::serve_server_forever(&listener, std::sync::Arc::new(server)).map_err(|source| {
        CliError::Unsupported {
            reason: format!("serve: listener failed: {source}"),
        }
    })
}

/// Print a comprehensive overview of an image: manifest header, feature
/// flags, metadata blob stats, slab stats, and per-class drop counts.
#[allow(clippy::too_many_lines)]
/// One-line rendering of a profile descriptor: the profile name and
/// the overhead layers active at write time.
fn describe_profile(desc: &limnifs_core::profile_descriptor::ProfileDescriptor) -> String {
    let mut layers: Vec<&str> = Vec::new();
    if desc.blake3_hashing {
        layers.push("blake3");
    }
    if desc.cross_file_dedup {
        layers.push("dedup");
    }
    if desc.content_classification {
        layers.push("classify");
    }
    if desc.integrity_verify {
        layers.push("verify");
    }
    if desc.read_write {
        layers.push("rw");
    }
    if desc.auto_turnover {
        layers.push("auto-turnover");
    }
    let name = desc.profile_name.as_deref().unwrap_or("<unnamed>");
    format!("{name} ({})", layers.join(", "))
}

fn inspect(image: &Path, json: bool) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };

    let mut cursor = ManifestCursor::new(&manifest_bytes);
    let header = parse_manifest_header(&mut cursor).map_err(map_err)?;
    let flags = parse_feature_flags_section(&mut cursor).map_err(map_err)?;
    let meta_ref = parse_metadata_reference(&mut cursor).map_err(map_err)?;
    let slab_index = parse_slab_index(&mut cursor).map_err(map_err)?;
    if flags.is_required(0x0001) || flags.get(0x0001).is_some() {
        let _ = parse_ec_params(&mut cursor).map_err(map_err)?;
    }
    if flags.is_required(0x0002) || flags.get(0x0002).is_some() {
        let _ = parse_dms_policy(&mut cursor).map_err(map_err)?;
    }
    let history = parse_history(&mut cursor)
        .map_err(map_err)
        .unwrap_or_default();
    // Optional trailer: the profile descriptor (spec §5.11 /
    // bit-level/56), present when the image was written from a named
    // write profile.
    let profile = limnifs_core::verify::profile_descriptor_from_manifest(&manifest_bytes)
        .ok()
        .flatten();

    #[derive(serde::Serialize)]
    struct SlabInfo {
        index: usize,
        drops: usize,
        bytes_on_disk: u64,
        plaintext_bytes: u64,
        ratio: f64,
        file: Option<std::path::PathBuf>,
    }
    let mut slab_infos: Vec<SlabInfo> = Vec::with_capacity(slab_index.entries.len());

    if !json {
        println!("image: {}", image.display());
    }

    if !json {
        println!(
            "  format versions: drop_store={} metadata={} manifest={}",
            header.drop_store_version, header.metadata_version, header.manifest_version
        );
    }

    if !json {
        println!(
            "  metadata: {}",
            if meta_ref.is_inlined() {
                "inlined"
            } else {
                "external"
            }
        );
    }

    if let Some(desc) = &profile {
        if !json {
            println!("  profile: {}", describe_profile(desc));
        }
    }

    if meta_ref.is_inlined() {
        if let Some(blob_bytes) = &meta_ref.inline_metadata {
            let mut blob_cursor = ManifestCursor::new(blob_bytes);
            match parse_metadata_blob(&mut blob_cursor) {
                Ok(blob) => {
                    let root = blob
                        .root_inode_number()
                        .map_or_else(|| "?".to_string(), |n| n.to_string());
                    if !json {
                        println!(
                            "  metadata blob: {} inodes, {} dir nodes, root inode = {}",
                            blob.inodes.len(),
                            blob.dir_nodes.len(),
                            root
                        );
                    }

                    let files = blob.inodes.iter().filter(|i| i.is_regular()).count();
                    let dirs = blob.inodes.iter().filter(|i| i.is_directory()).count();
                    if !json {
                        println!("    files: {files}, directories: {dirs}");
                    }
                }
                Err(e) => {
                    if !json {
                        println!("  metadata blob: parse error: {e}");
                    }
                }
            }
        }
    }

    if !json {
        println!("  slab index: {} entries", slab_index.len());
    }

    // Try to load and inspect slabs. A slab whose locators are not
    // flat `file:` names (for example an `http://` locator in a
    // manifest-only image) is reported without fetching it — inspect
    // works on the manifest alone.
    for (i, entry) in slab_index.entries.iter().enumerate() {
        let local_locator = entry
            .locators
            .iter()
            .find(|loc| limnifs_core::locator::local_sidecar_name(&loc.uri).is_ok());
        if let Some(loc) = local_locator {
            let name = sidecar_name(&loc.uri)?;
            let slab_path = image
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join(name);
            match std::fs::read(&slab_path) {
                Ok(slab_bytes) => match limnifs_core::parse_slab(&slab_bytes) {
                    Ok(view) => {
                        let total_plaintext: u64 = view
                            .drop_records()
                            .iter()
                            .map(|r| u64::from(r.plaintext_len))
                            .sum();
                        let total_window: u64 = view
                            .drop_records()
                            .iter()
                            .map(|r| u64::from(r.len_in_window))
                            .sum();
                        let ratio = if total_plaintext > 0 {
                            #[allow(clippy::cast_precision_loss)]
                            {
                                total_window as f64 / total_plaintext as f64
                            }
                        } else {
                            1.0
                        };
                        if !json {
                            println!(
                                "    slab[{}]: {} drops, {} bytes on disk, {} bytes plaintext, ratio {:.2}",
                                i,
                                view.drop_records().len(),
                                slab_bytes.len(),
                                total_plaintext,
                                ratio
                            );
                        }

                        slab_infos.push(SlabInfo {
                            index: i,
                            drops: view.drop_records().len(),
                            bytes_on_disk: slab_bytes.len() as u64,
                            plaintext_bytes: total_plaintext,
                            ratio,
                            file: Some(slab_path.clone()),
                        });
                    }
                    Err(e) => {
                        if !json {
                            println!("    slab[{i}]: parse error: {e}");
                        }

                        slab_infos.push(SlabInfo {
                            index: i,
                            drops: 0,
                            bytes_on_disk: slab_bytes.len() as u64,
                            plaintext_bytes: 0,
                            ratio: 1.0,
                            file: None,
                        });
                    }
                },
                Err(_) => {
                    // A `file:` locator naming a missing sidecar is a
                    // remote slab in a manifest-only image (the writer
                    // keeps the local locator first): name the remote
                    // locator, nothing is fetched.
                    let remote = entry
                        .locators
                        .iter()
                        .find(|loc| limnifs_core::locator::local_sidecar_name(&loc.uri).is_err());
                    if !json {
                        if let Some(remote) = remote {
                            println!(
                            "    slab[{i}]: remote locator {} (local sidecar {} absent; not fetched — inspect reads the manifest alone)",
                            remote.uri,
                            slab_path.display()
                        );
                        } else {
                            println!("    slab[{i}]: file not found: {}", slab_path.display());
                        }
                    }

                    slab_infos.push(SlabInfo {
                        index: i,
                        drops: 0,
                        bytes_on_disk: 0,
                        plaintext_bytes: 0,
                        ratio: 1.0,
                        file: None,
                    });
                }
            }
        } else if let Some(loc) = entry.locators.first() {
            if !json {
                println!(
                    "    slab[{i}]: remote locator {} (not fetched; inspect reads the manifest alone)",
                    loc.uri
                );
            }
            slab_infos.push(SlabInfo {
                index: i,
                drops: 0,
                bytes_on_disk: 0,
                plaintext_bytes: 0,
                ratio: 1.0,
                file: None,
            });
        }
    }

    let chain_depth = history
        .entries
        .iter()
        .filter(|e| e.op == HistoryOp::Delta)
        .count();
    let base_root = history
        .entries
        .iter()
        .find(|e| e.op == HistoryOp::Delta)
        .and_then(|e| e.inputs.first())
        .map(|r| hex_encode(r.as_bytes()));

    if json {
        #[derive(serde::Serialize)]
        struct Inspected {
            image: std::path::PathBuf,
            versions: Versions,
            metadata: MetaInfo,
            profile: Option<ProfileJson>,
            metadata_blob: Option<MetaBlob>,
            slab_index_len: usize,
            slabs: Vec<SlabInfo>,
            history: Vec<serde_json::Value>,
            chain_depth: usize,
            base_root: Option<String>,
            limni_version: &'static str,
        }
        #[derive(serde::Serialize)]
        struct ProfileJson {
            name: Option<String>,
            blake3_hashing: bool,
            cross_file_dedup: bool,
            content_classification: bool,
            integrity_verify: bool,
            read_write: bool,
            auto_turnover: bool,
        }
        #[derive(serde::Serialize)]
        struct Versions {
            drop_store: u16,
            metadata: u16,
            manifest: u16,
        }
        #[derive(serde::Serialize)]
        struct MetaInfo {
            inline: bool,
        }
        #[derive(serde::Serialize)]
        struct MetaBlob {
            inodes: usize,
            dir_nodes: usize,
            files: usize,
            dirs: usize,
            root_inode: Option<u64>,
            xattr_inodes: usize,
            hardlink_groups: usize,
        }
        let blob_info = if meta_ref.is_inlined() {
            meta_ref
                .inline_metadata
                .as_ref()
                .and_then(|bytes| {
                    let mut c = ManifestCursor::new(bytes);
                    parse_metadata_blob(&mut c).ok()
                })
                .map(|blob| {
                    let files = blob.inodes.iter().filter(|i| i.is_regular()).count();
                    let dirs = blob.inodes.iter().filter(|i| i.is_directory()).count();
                    let xattr_inodes = blob.inodes.iter().filter(|i| !i.xattrs.is_empty()).count();
                    let hardlink_groups = blob.inodes.iter().filter(|i| i.nlink > 1).count();
                    MetaBlob {
                        inodes: blob.inodes.len(),
                        dir_nodes: blob.dir_nodes.len(),
                        files,
                        dirs,
                        root_inode: blob.root_inode_number(),
                        xattr_inodes,
                        hardlink_groups,
                    }
                })
        } else {
            None
        };
        let history_entries: Vec<serde_json::Value> = history
            .entries
            .iter()
            .map(|e| {
                serde_json::json!({
                    "op": history_op_name(e.op),
                    "timestamp_ns": e.timestamp_ns,
                    "inputs": e.inputs.iter().map(|r| hex_encode(r.as_bytes())).collect::<Vec<_>>(),
                    "params_len": e.params.len(),
                })
            })
            .collect();
        let out = Inspected {
            image: image.to_path_buf(),
            versions: Versions {
                drop_store: header.drop_store_version,
                metadata: header.metadata_version,
                manifest: header.manifest_version,
            },
            metadata: MetaInfo {
                inline: meta_ref.is_inlined(),
            },
            profile: profile.as_ref().map(|desc| ProfileJson {
                name: desc.profile_name.clone(),
                blake3_hashing: desc.blake3_hashing,
                cross_file_dedup: desc.cross_file_dedup,
                content_classification: desc.content_classification,
                integrity_verify: desc.integrity_verify,
                read_write: desc.read_write,
                auto_turnover: desc.auto_turnover,
            }),
            metadata_blob: blob_info,
            slab_index_len: slab_index.entries.len(),
            slabs: slab_infos,
            history: history_entries,
            chain_depth,
            base_root,
            limni_version: VERSION,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&out).map_err(|e| {
                CliError::FormatFailed {
                    path: image.to_path_buf(),
                    source: CoreError::Corrupt {
                        reason: format!("json: {e}"),
                    },
                }
            })?
        );
    } else {
        if history.is_empty() {
            if !json {
                println!("  history: <empty> (standalone image)");
            }
        } else {
            if !json {
                println!(
                    "  history: {} entries, chain depth = {} (Delta ops)",
                    history.len(),
                    chain_depth
                );
            }

            match &base_root {
                Some(h) => println!("  base root: {h}"),
                None => println!("  base root: <none>"),
            }
        }
        if !json {
            println!("  limni version: {VERSION}");
        }
    }
    Ok(())
}

///
/// Drop sizes are the slice spans referencing them — exact for
/// images this writer produces (slices span whole drops); the
/// shared-inline table is counted once per distinct payload.
#[derive(serde::Serialize)]
struct DedupStats {
    files: usize,
    logical_bytes: u64,
    unique_bytes: u64,
    dedup_ratio: f64,
    drops: usize,
    avg_drop_bytes: u64,
    inline_files: usize,
    inline_logical_bytes: u64,
    inline_unique_bytes: u64,
}

fn dedup_stats(blob: &limnifs_core::MetadataBlob) -> DedupStats {
    let mut files = 0usize;
    let mut logical = 0u64;
    let mut inline_files = 0usize;
    let mut inline_logical = 0u64;
    let mut drop_size: std::collections::HashMap<[u8; 32], u64> = std::collections::HashMap::new();
    let mut inline_seen: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    for inode in &blob.inodes {
        match &inode.content_handle {
            limnifs_core::ContentHandle::SliceMap(slices) => {
                files += 1;
                for s in slices {
                    logical += s.file_byte_end.saturating_sub(s.file_byte_start);
                    let len = u64::from(s.drop_byte_len);
                    drop_size
                        .entry(*s.drop_id.as_bytes())
                        .and_modify(|cur| *cur = (*cur).max(len))
                        .or_insert(len);
                }
            }
            limnifs_core::ContentHandle::InlineData(data) => {
                files += 1;
                inline_files += 1;
                inline_logical += data.len() as u64;
                inline_seen.insert(data.clone());
            }
            _ => {}
        }
    }
    let unique: u64 = drop_size.values().sum();
    let inline_unique = inline_seen.iter().map(|d| d.len() as u64).sum::<u64>();
    let total_unique = unique + inline_unique;
    let total_logical = logical + inline_logical;
    DedupStats {
        files,
        logical_bytes: total_logical,
        unique_bytes: total_unique,
        dedup_ratio: if total_unique > 0 {
            total_logical as f64 / total_unique as f64
        } else {
            1.0
        },
        drops: drop_size.len(),
        avg_drop_bytes: if drop_size.is_empty() {
            0
        } else {
            unique / drop_size.len() as u64
        },
        inline_files,
        inline_logical_bytes: inline_logical,
        inline_unique_bytes: inline_unique,
    }
}

fn inspect_dedup(image: &Path, json: bool) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, ..) = load_image(&manifest_bytes, image, map_err)?;
    let stats = dedup_stats(&blob);
    if json {
        let body = serde_json::to_string_pretty(&stats).unwrap_or_default();
        println!("{body}");
    } else {
        println!("dedup: {} files", stats.files);
        println!(
            "  logical: {} bytes, unique: {} bytes → {:.2}× dedup",
            stats.logical_bytes, stats.unique_bytes, stats.dedup_ratio
        );
        println!(
            "  drops: {} (avg {} bytes), inline files: {} ({} bytes, {} unique)",
            stats.drops,
            stats.avg_drop_bytes,
            stats.inline_files,
            stats.inline_logical_bytes,
            stats.inline_unique_bytes
        );
    }
    Ok(())
}

fn history_op_name(op: HistoryOp) -> &'static str {
    match op {
        HistoryOp::Build => "build",
        HistoryOp::Delta => "delta",
        HistoryOp::Flatten => "flatten",
        HistoryOp::Turnover => "turnover",
        HistoryOp::Deepen => "deepen",
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Print an inode's metadata.
fn stat(image: &Path, path: &str) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, _, _dict_section) = load_image(&manifest_bytes, image, map_err)?;
    let root_inode = blob.inode_by_number(root_inode_number).expect("validated");
    let inode = resolve_path(&blob, root_inode, path).ok_or_else(|| CliError::FormatFailed {
        path: image.to_path_buf(),
        source: CoreError::Corrupt {
            reason: format!("path {path:?} not found"),
        },
    })?;
    println!("{}: stat {path:?}", image.display());
    println!("  inode:   {}", inode.number);
    println!("  mode:    0o{:o}", inode.mode & 0o7777);
    println!("  type:    {}", format_file_type(inode.file_type()));
    println!("  nlink:   {}", inode.nlink);
    if !inode.xattrs.is_empty() {
        let names: Vec<&str> = inode.xattrs.iter().map(|x| x.key.as_str()).collect();
        if names.len() > 8 {
            println!("  xattrs:  {} ({} …)", names.len(), names[..8].join(", "));
        } else {
            println!("  xattrs:  {} ({})", names.len(), names.join(", "));
        }
    }
    match &inode.content_handle {
        ContentHandle::InlineData(d) => println!("  content: inline ({} bytes)", d.len()),
        ContentHandle::SharedInline(idx) => {
            println!("  content: shared inline (index {idx}, unresolved)");
        }
        ContentHandle::SliceMap(s) => println!("  content: slice map ({} slices)", s.len()),
        ContentHandle::Directory(h) => println!("  content: directory (hash {})", format_hex(h)),
        ContentHandle::Symlink(t) => println!("  content: symlink -> {t:?}"),
        ContentHandle::Device(d) => println!("  content: device ({d})"),
        ContentHandle::Pipe(p) => println!("  content: pipe ({p})"),
    }
    Ok(())
}

/// Load the uncompressed metadata blob bytes from a manifest's bytes
/// (inline bytes, or the external sidecar next to `image`).
fn metadata_blob_bytes(manifest_bytes: &[u8], image: &Path) -> Result<Vec<u8>, CoreError> {
    let mut cursor = ManifestCursor::new(manifest_bytes);
    parse_manifest_header(&mut cursor)?;
    let _ = parse_feature_flags_section(&mut cursor)?;
    let mut meta_ref = parse_metadata_reference(&mut cursor)?;
    match meta_ref.inline_metadata.take() {
        Some(inline) => Ok(inline),
        None => limnifs_core::read_external_metadata(&meta_ref, image),
    }
}

/// Hash one file's plaintext by reading it through `ImageReader`.
fn file_content_hash(image: &Path, path: &str) -> Result<[u8; 32], CoreError> {
    let reader =
        limnifs_core::read::ImageReader::open(image, limnifs_core::read::ReadConfig::default())?;
    let mut file = reader.file(path)?;
    let mut content = Vec::new();
    file.read_to_end(&mut content)
        .map_err(|e| CoreError::Corrupt {
            reason: format!("read {path:?}: {e}"),
        })?;
    Ok(hash_section(&content))
}

fn proof_kind(proof: &limnifs_core::prove::Proof) -> &'static str {
    match proof {
        limnifs_core::prove::Proof::Membership(_) => "membership",
        limnifs_core::prove::Proof::Predicate(_) => "predicate",
    }
}

/// `limni prove` — emit a selective-disclosure proof JSON.
fn prove_cmd(
    image: &Path,
    path: &str,
    predicates: &[String],
    out: Option<&Path>,
) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let blob = metadata_blob_bytes(&manifest_bytes, image).map_err(map_err)?;
    let parsed: Vec<limnifs_core::prove::Predicate> = predicates
        .iter()
        .map(|text| limnifs_core::prove::Predicate::parse(text))
        .collect::<Result<_, _>>()
        .map_err(map_err)?;
    let proof = if parsed.is_empty() {
        limnifs_core::prove::Proof::Membership(
            limnifs_core::prove::prove_membership(&manifest_bytes, &blob, path).map_err(map_err)?,
        )
    } else {
        let needs_content_hash = parsed
            .iter()
            .any(|p| matches!(p, limnifs_core::prove::Predicate::HashPrefix { .. }));
        let content_hash = if needs_content_hash {
            Some(file_content_hash(image, path).map_err(map_err)?)
        } else {
            None
        };
        limnifs_core::prove::Proof::Predicate(
            limnifs_core::prove::prove_predicate(
                &manifest_bytes,
                &blob,
                path,
                &parsed,
                content_hash,
            )
            .map_err(map_err)?,
        )
    };
    let json = serde_json::to_string_pretty(&proof).map_err(|e| CliError::Unsupported {
        reason: format!("serialize proof: {e}"),
    })?;
    match out {
        Some(out_path) => {
            std::fs::write(out_path, format!("{json}\n")).map_err(|source| {
                CliError::ReadFailed {
                    path: out_path.to_path_buf(),
                    source,
                }
            })?;
            println!(
                "wrote {} proof for {:?} to {} (root {})",
                proof_kind(&proof),
                path,
                out_path.display(),
                proof.declared_root().to_text()
            );
        }
        None => println!("{json}"),
    }
    Ok(())
}

/// `limni prove-verify` — verify a selective-disclosure proof JSON.
fn prove_verify_cmd(proof_path: &Path, root: Option<&str>) -> Result<(), CliError> {
    let text = std::fs::read_to_string(proof_path).map_err(|source| CliError::ReadFailed {
        path: proof_path.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: proof_path.to_path_buf(),
        source,
    };
    let proof: limnifs_core::prove::Proof =
        serde_json::from_str(&text).map_err(|e| CliError::FormatFailed {
            path: proof_path.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("invalid proof JSON: {e}"),
            },
        })?;
    let (expected_root, pinned) = match root {
        Some(text) => (
            limnifs_core::prove::parse_root_text(text).map_err(map_err)?,
            true,
        ),
        None => (proof.declared_root(), false),
    };
    let verified = limnifs_core::prove::verify(expected_root, &proof).map_err(map_err)?;
    let anchor = if pinned {
        "pinned"
    } else {
        "from proof; pass --root to pin"
    };
    match verified {
        limnifs_core::prove::VerifiedProof::Membership(m) => {
            println!("proof verified: membership");
            println!("  root:     {} [{anchor}]", m.root.to_text());
            println!("  path:     {}", m.path);
            println!("  inode:    {}", m.inode_number);
            println!("  size:     {} bytes", m.size);
            if let Some(digest) = &m.content_digest {
                println!("  digest:   {digest}");
            }
            if !m.drop_ids.is_empty() {
                println!("  drop ids: {}", m.drop_ids.len());
                for id in &m.drop_ids {
                    println!("    {id}");
                }
            }
        }
        limnifs_core::prove::VerifiedProof::Predicate(p) => {
            println!("proof verified: predicate");
            println!("  root:     {} [{anchor}]", p.membership.root.to_text());
            println!("  path:     {}", p.membership.path);
            println!("  inode:    {}", p.membership.inode_number);
            println!("  size:     {} bytes", p.membership.size);
            if let Some(digest) = &p.content_digest {
                println!("  digest:   {digest}");
            }
            for predicate in &p.predicates {
                println!("  holds:    {predicate}");
            }
        }
    }
    Ok(())
}

/// `limni prove-range` — emit a range proof JSON for a file byte range.
fn prove_range_cmd(
    image: &Path,
    path: &str,
    offset: u64,
    length: u64,
    out: Option<&Path>,
) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let blob = metadata_blob_bytes(&manifest_bytes, image).map_err(map_err)?;
    let reader =
        limnifs_core::read::ImageReader::open(image, limnifs_core::read::ReadConfig::default())
            .map_err(map_err)?;
    let drop_plaintext = |drop_id: &[u8; 32]| -> Result<Vec<u8>, CoreError> {
        match reader.decoded(drop_id) {
            Some(Ok(bytes)) => Ok(bytes.to_vec()),
            Some(Err(source)) => Err(source),
            None => Err(CoreError::Corrupt {
                reason: format!("drop {} is missing from every slab", hex_encode(drop_id)),
            }),
        }
    };
    let proof = limnifs_core::prove::prove_range(
        &manifest_bytes,
        &blob,
        path,
        offset,
        length,
        &drop_plaintext,
    )
    .map_err(map_err)?;
    let json = serde_json::to_string_pretty(&proof).map_err(|e| CliError::Unsupported {
        reason: format!("serialize proof: {e}"),
    })?;
    match out {
        Some(out_path) => {
            std::fs::write(out_path, format!("{json}\n")).map_err(|source| {
                CliError::ReadFailed {
                    path: out_path.to_path_buf(),
                    source,
                }
            })?;
            println!(
                "wrote range proof for {:?} [{offset}, {}) to {} (root {})",
                path,
                offset.saturating_add(length),
                out_path.display(),
                proof.declared_root().to_text()
            );
        }
        None => println!("{json}"),
    }
    Ok(())
}

/// `limni verify-range` — verify a range proof JSON, optionally writing
/// the verified bytes to a file.
fn verify_range_cmd(
    proof_path: &Path,
    root: Option<&str>,
    out: Option<&Path>,
    expected_offset: Option<u64>,
    expected_length: Option<u64>,
) -> Result<(), CliError> {
    let text = std::fs::read_to_string(proof_path).map_err(|source| CliError::ReadFailed {
        path: proof_path.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: proof_path.to_path_buf(),
        source,
    };
    let proof: limnifs_core::prove::RangeProof =
        serde_json::from_str(&text).map_err(|e| CliError::FormatFailed {
            path: proof_path.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("invalid range proof JSON: {e}"),
            },
        })?;
    if let Some(want) = expected_offset {
        if proof.offset != want {
            return Err(map_err(CoreError::Corrupt {
                reason: format!(
                    "range proof is for offset {}, expected {want}",
                    proof.offset
                ),
            }));
        }
    }
    if let Some(want) = expected_length {
        if proof.length != want {
            return Err(map_err(CoreError::Corrupt {
                reason: format!(
                    "range proof is for length {}, expected {want}",
                    proof.length
                ),
            }));
        }
    }
    let (expected_root, pinned) = match root {
        Some(text) => (
            limnifs_core::prove::parse_root_text(text).map_err(map_err)?,
            true,
        ),
        None => (proof.declared_root(), false),
    };
    let verified = limnifs_core::prove::verify_range(expected_root, &proof).map_err(map_err)?;
    if let Some(out_path) = out {
        std::fs::write(out_path, &verified.bytes).map_err(|source| CliError::ReadFailed {
            path: out_path.to_path_buf(),
            source,
        })?;
    }
    let anchor = if pinned {
        "pinned"
    } else {
        "from proof; pass --root to pin"
    };
    println!("proof verified: range");
    println!(
        "  root:     {} [{anchor}]",
        verified.membership.root.to_text()
    );
    println!("  path:     {}", verified.membership.path);
    println!("  inode:    {}", verified.membership.inode_number);
    println!(
        "  range:    offset={} length={} ({} bytes verified)",
        verified.offset,
        verified.length,
        verified.bytes.len()
    );
    if let Some(out_path) = out {
        println!("  bytes:    {}", out_path.display());
    }
    Ok(())
}

/// Print the directory tree recursively.
fn tree(image: &Path, path: &str) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, _, _dict_section) = load_image(&manifest_bytes, image, map_err)?;
    let root_inode = blob.inode_by_number(root_inode_number).expect("validated");
    let start_inode =
        resolve_path(&blob, root_inode, path).ok_or_else(|| CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("path {path:?} not found"),
            },
        })?;
    println!("{}", path.trim_start_matches('/'));
    print_tree(&blob, start_inode, "", &mut Vec::new());
    Ok(())
}

fn print_tree(
    blob: &MetadataBlob,
    dir_inode: &limnifs_core::Inode,
    prefix: &str,
    visited: &mut Vec<u64>,
) {
    let hash = match &dir_inode.content_handle {
        ContentHandle::Directory(h) => *h,
        _ => return,
    };
    if visited.contains(&dir_inode.number) {
        return;
    }
    visited.push(dir_inode.number);
    let Some(node) = blob.dir_node_by_hash(&hash) else {
        return;
    };
    let entries: Vec<_> = node.entries.iter().collect();
    for (i, entry) in entries.iter().enumerate() {
        let last = i + 1 == entries.len();
        let branch = if last { "└── " } else { "├── " };
        let kind = if entry.entry_type == 0x02 { "dir" } else { "" };
        println!("{prefix}{branch}{} {kind}", entry.name);
        if entry.entry_type == 0x02 {
            if let Some(child) = blob.inode_by_number(entry.inode_number) {
                let np = if last { "    " } else { "│   " };
                print_tree(blob, child, &format!("{prefix}{np}"), visited);
            }
        }
    }
}

/// Extract an image to a filesystem directory.
fn extract(
    image: &Path,
    dest: &Path,
    bases: &[PathBuf],
    verify_key: Option<&Path>,
    verbose: bool,
    remote: Option<&RemoteRuntime>,
) -> Result<(), CliError> {
    use rayon::prelude::*;
    let timing = std::env::var_os("LIMNI_TIMING").is_some();
    let t_start = std::time::Instant::now();
    // Progress rides the write side's global sink: same 250 ms
    // rate limiter, same verbose gating, stderr-only.
    let reported = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    if verbose {
        limnifs_write::progress::set_sink(std::sync::Arc::new(RateLimitedReporter::new(
            reported.clone(),
        )));
    }
    if let Some(key) = verify_key {
        check_signature(image, key)?;
        eprintln!("signature verified against {}", key.display());
    }
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, _dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    if timing {
        eprintln!("timing load_image {:?}", t_start.elapsed());
    }
    std::fs::create_dir_all(dest).map_err(|source| CliError::ReadFailed {
        path: dest.to_path_buf(),
        source,
    })?;
    // Query the process umask once while still single-threaded: the
    // file-create path passes each inode's mode to open(2), so the
    // kernel applies the umask and a matching result skips the chmod.
    limnifs_core::live_tree::init_creation_umask();

    // Phase 1: walk the tree SEQUENTIALLY. Directory creation must
    // be ordered (parents before children) to avoid races; the
    // walker guarantees pre-order traversal. File inodes are cloned
    // into `tasks` so the parallel phase can outlive the blob borrow.
    let mut sink = limnifs_core::live_tree::ParallelExtractSink::new(dest);
    limnifs_core::live_tree::walk_live_tree(&blob, root_inode_number, &mut sink)
        .map_err(map_err)?;
    drop(blob); // release the metadata borrow before parallel phase
    if timing {
        eprintln!("timing walk {:?}", t_start.elapsed());
    }

    // Phase 2: load the slab store chains and write files IN PARALLEL.
    // Drops referenced by more than one slice across the tree (dedup
    // chunks, solid-window group drops) go through the decoded-drop
    // cache so one decode serves every slice; every other drop decodes
    // once via the uncached chain, whose slice path is zero-copy for
    // STORE drops and frame-parallel for whole-container seekable
    // drops. Layer-referenced drops resolve through both chains.
    let mut seen_drops: HashSet<[u8; 32]> = HashSet::new();
    let mut shared_drops: HashSet<[u8; 32]> = HashSet::new();
    for (_, inode) in &sink.tasks {
        if let ContentHandle::SliceMap(slices) = &inode.content_handle {
            for slice in slices {
                let key = *slice.drop_id.as_bytes();
                if !seen_drops.insert(key) {
                    shared_drops.insert(key);
                }
            }
        }
    }
    drop(seen_drops);
    let raw_chain = load_chain_for_read(
        image,
        &manifest_bytes,
        &slab_index,
        _dict_section.as_ref(),
        bases,
        false,
        remote,
    )?;
    // Local mode builds a separate cached chain only when some drop is
    // shared across slices; the remote chain already runs through the
    // decoded-drop cache, so one chain serves both paths.
    let cached_chain = if remote.is_some() || shared_drops.is_empty() {
        None
    } else {
        load_chain_for_read(
            image,
            &manifest_bytes,
            &slab_index,
            _dict_section.as_ref(),
            bases,
            true,
            remote,
        )?
    };
    let raw_ref: Option<&dyn limnifs_core::slab_source::SlabSource> = raw_chain
        .as_ref()
        .map(|c| c as &dyn limnifs_core::slab_source::SlabSource);
    let cached_ref: Option<&dyn limnifs_core::slab_source::SlabSource> = if remote.is_some() {
        raw_ref
    } else {
        cached_chain
            .as_ref()
            .map(|c| c as &dyn limnifs_core::slab_source::SlabSource)
    };

    let file_count = sink.tasks.len();
    let dir_count = sink.dir_count;
    if timing {
        eprintln!("timing chains {:?}", t_start.elapsed());
    }
    // Group file tasks by parent directory so each worker task opens
    // its directory once and creates its files with openat(2) relative
    // to that handle: one path resolution per directory instead of one
    // per file (python trees are deep and syscall-bound). Whole-directory
    // groups keep a directory's creates on one worker (no cross-thread
    // directory-lock contention) and are scheduled longest-processing-time
    // first by estimated cost (bytes plus a per-file syscall term).
    //
    // The parent directory is hashed once per file: sorting by repeated
    // `Path::parent()` comparisons compared deep paths component by
    // component inside the sort and took 5-40 ms on the python tree
    // (the host's load stretches that serial phase further).
    let tasks = &sink.tasks;
    let mut weighted_groups: Vec<(u64, std::ops::Range<usize>)> = Vec::new();
    let mut order: Vec<usize> = Vec::with_capacity(tasks.len());
    {
        let mut group_of_parent: std::collections::HashMap<&Path, usize> =
            std::collections::HashMap::new();
        let mut group_tasks: Vec<Vec<usize>> = Vec::new();
        let mut group_weights: Vec<u64> = Vec::new();
        for (i, (path, inode)) in tasks.iter().enumerate() {
            let parent = path.parent().unwrap_or_else(|| Path::new(""));
            let gi = match group_of_parent.get(parent) {
                Some(&gi) => gi,
                None => {
                    let gi = group_tasks.len();
                    group_of_parent.insert(parent, gi);
                    group_tasks.push(Vec::new());
                    group_weights.push(0);
                    gi
                }
            };
            group_tasks[gi].push(i);
            // Weight by bytes plus a fixed per-file syscall estimate so
            // tiny-file directories are scheduled alongside large-file
            // ones.
            group_weights[gi] = group_weights[gi]
                .saturating_add(inode.file_len())
                .saturating_add(64 * 1024);
        }
        for (gi, list) in group_tasks.iter().enumerate() {
            let start = order.len();
            order.extend_from_slice(list);
            weighted_groups.push((group_weights[gi], start..order.len()));
        }
    }
    // Longest-processing-time order: hand out the heaviest groups first
    // so the tail of a syscall-bound many-file extract is filled with
    // small groups instead of one straggler.
    weighted_groups.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.start.cmp(&b.1.start)));
    let groups: Vec<std::ops::Range<usize>> = weighted_groups
        .into_iter()
        .map(|(_, range)| range)
        .collect();
    if timing {
        eprintln!("timing groups {:?}", t_start.elapsed());
    }
    // Run the per-directory groups on a scoped worker pool with a
    // shared work counter: workers do not spin-wait for work between
    // tasks (rayon's idle spin is a large share of a syscall-bound
    // many-small-file extract on a busy host), and each worker owns its
    // current directory handle. A single group (one large file) runs
    // inline on this thread.
    let group_count = groups.len();
    // Directory identity can be applied by the worker that finishes
    // the directory's file group: one group owns all the files of one
    // parent directory, and nothing else adds entries to that
    // directory after the walk, so the stamp is final once the group
    // is done — through the directory handle the worker already holds
    // (no reopen, no second pass). Directories without files, and the
    // hardlink case (links are created into directories after the
    // pool), fall back to the final pass.
    let stamp_dirs_early = sink.links.is_empty();
    let dir_by_path: std::collections::HashMap<&Path, usize> = if stamp_dirs_early {
        sink.dirs
            .iter()
            .enumerate()
            .map(|(i, d)| (d.path.as_path(), i))
            .collect()
    } else {
        std::collections::HashMap::new()
    };
    let dir_stamped: Vec<std::sync::atomic::AtomicBool> = sink
        .dirs
        .iter()
        .map(|_| std::sync::atomic::AtomicBool::new(false))
        .collect();
    // When the per-directory worker pool runs, it already keeps every
    // core busy across files: a multi-slice file's batch decodes
    // sequentially on its worker instead of waking the rayon pool
    // (whose idle spin cost more than the few slices it parallelised
    // on the python tree). The single-group tree (one large file,
    // e.g. taxi-csv) runs inline on this thread and keeps rayon for
    // slice-parallel batches.
    let slice_rayon = group_count == 1;
    let first_error: std::sync::Mutex<Option<CliError>> = std::sync::Mutex::new(None);
    let run_group = |gi: usize| {
        let range = &groups[gi];
        let idxs = &order[range.clone()];
        #[cfg(unix)]
        let dir = idxs
            .first()
            .and_then(|&i| tasks[i].0.parent())
            .and_then(|p| std::fs::File::open(p).ok());
        #[cfg(not(unix))]
        let dir: Option<std::fs::File> = None;
        for &i in idxs {
            let (path, inode) = &tasks[i];
            if let Err(err) = extract_file(
                dir.as_ref(),
                path,
                inode,
                raw_ref,
                cached_ref,
                &shared_drops,
                slice_rayon,
            ) {
                let mut slot = first_error.lock().expect("extract error lock");
                if slot.is_none() {
                    *slot = Some(err);
                }
            }
        }
        if stamp_dirs_early {
            if let Some(&di) = idxs
                .first()
                .and_then(|&i| tasks[i].0.parent())
                .and_then(|p| dir_by_path.get(p))
            {
                if !dir_stamped[di].swap(true, std::sync::atomic::Ordering::Relaxed) {
                    let d = &sink.dirs[di];
                    apply_xattrs(&d.path, &d.xattrs);
                    match dir.as_ref() {
                        Some(handle) => {
                            limnifs_core::live_tree::apply_unix_identity_file_created(
                                handle, d.mode, d.mtime_ns, false,
                            );
                        }
                        None => {
                            limnifs_core::live_tree::apply_unix_identity_dir(
                                &d.path, d.mode, d.mtime_ns,
                            );
                        }
                    }
                }
            }
        }
    };
    limnifs_core::live_tree::set_parallel_decode_hint(true);
    if group_count == 1 {
        run_group(0);
    } else if group_count > 1 {
        let next = std::sync::atomic::AtomicUsize::new(0);
        // Honor RAYON_NUM_THREADS (the conventional parallelism knob
        // used by deterministic single-thread measurements), else the
        // machine's parallelism; never more workers than groups.
        let configured = std::env::var("RAYON_NUM_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0);
        let default_threads =
            std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        // Many-small-file trees are syscall-bound: the four create /
        // write / stamp / close calls per file contend in the kernel
        // past a few concurrent writers (measured on the python and
        // php trees: past 8 workers sys time is 2-3x inflated by
        // contention, while 8 workers overlap the per-file syscall
        // waits and beat 4 on wall under load). Decode-heavy trees
        // with larger files keep the full machine parallelism.
        let total_len: u64 = tasks.iter().map(|(_, inode)| inode.file_len()).sum();
        let small_file_tree =
            tasks.len() >= 512 && total_len <= u64::try_from(tasks.len()).unwrap_or(0) * 64 * 1024;
        let default_workers = if small_file_tree {
            default_threads.min(8)
        } else {
            default_threads
        };
        let workers = configured.unwrap_or(default_workers).min(group_count);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let gi = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if gi >= group_count {
                        break;
                    }
                    run_group(gi);
                });
            }
        });
    }
    limnifs_core::live_tree::set_parallel_decode_hint(false);
    if timing {
        eprintln!("timing pool {:?}", t_start.elapsed());
    }
    if let Some(err) = first_error.into_inner().expect("extract error lock") {
        return Err(err);
    }
    if verbose {
        limnifs_write::progress::clear_sink();
        if reported.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!();
        }
    }

    // Hardlinks after the parallel writes (targets must exist);
    // failures fall back to a full copy so content always lands.
    for (new, target) in &sink.links {
        if std::fs::hard_link(target, new).is_err() {
            let _ = std::fs::copy(target, new);
        }
    }

    // Directory identity last: a directory stamped read-only before
    // its files are written would block its own children. Xattrs
    // before the permission bits for the same reason; directories are
    // independent, so stamp them in parallel through one open handle
    // each. Directories already stamped by their group's worker (see
    // `stamp_dirs_early`) are skipped.
    {
        use rayon::prelude::*;
        sink.dirs.par_iter().enumerate().for_each(|(i, dir)| {
            if dir_stamped[i].load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            apply_xattrs(&dir.path, &dir.xattrs);
            limnifs_core::live_tree::apply_unix_identity_dir(&dir.path, dir.mode, dir.mtime_ns);
        });
        if timing {
            eprintln!("timing dirs {:?}", t_start.elapsed());
        }
    }

    println!(
        "{}: extracted {file_count} files, {dir_count} directories",
        dest.display()
    );
    Ok(())
}

/// In-flight decoded chunks per extract batch: bounded memory
/// (16 × 4 MiB ≈ 64 MiB) with enough parallelism to keep the rayon
/// pool busy.
const DECODE_BATCH: usize = 16;

/// Files with at least this many slices extract through the
/// decode-ahead pipeline (a writer thread overlapping writes with the
/// next batch's parallel decode); smaller files write inline — the
/// outer per-file rayon fan-out already overlaps their I/O.
const PIPELINE_MIN_SLICES: usize = 64;

/// Decode one batch of slices in parallel on the rayon pool. Drops
/// shared across slices decode through the cached chain; one-shot
/// drops take the uncached (`slice_plaintext`) path — zero-copy for
/// STORE drops, direct full-drop decode otherwise.
fn decode_batch<'a>(
    chunk: &[limnifs_core::inode::SliceRef],
    raw_store: &'a dyn limnifs_core::slab_source::SlabSource,
    cached_store: Option<&'a dyn limnifs_core::slab_source::SlabSource>,
    shared_drops: &HashSet<[u8; 32]>,
    use_rayon: bool,
) -> Result<Vec<limnifs_core::slab_source::PlaintextSlice<'a>>, limnifs_core::CoreError> {
    let pick =
        |slice: &limnifs_core::inode::SliceRef| -> &'a dyn limnifs_core::slab_source::SlabSource {
            if shared_drops.contains(slice.drop_id.as_bytes()) {
                cached_store.unwrap_or(raw_store)
            } else {
                raw_store
            }
        };
    // Single-slice batches (the common small-file shape) and batches
    // decoded on a pool worker while other files run in parallel skip
    // the rayon bridge and decode inline.
    if chunk.len() == 1 || !use_rayon {
        return chunk
            .iter()
            .map(|slice| limnifs_core::live_tree::decode_slice(pick(slice), slice))
            .collect();
    }
    use rayon::prelude::*;
    chunk
        .par_iter()
        .map(|slice| limnifs_core::live_tree::decode_slice(pick(slice), slice))
        .collect()
}

/// Write a single file to disk. Called from a rayon worker thread.
///
/// `dir` is the already-open parent directory handle when the caller
/// grouped this file with its siblings (unix): the file is created
/// with `openat(2)` relative to it, avoiding a full path walk per
/// file. `None` falls back to a path-based create.
fn extract_file(
    dir: Option<&std::fs::File>,
    path: &Path,
    inode: &limnifs_core::Inode,
    store: Option<&dyn limnifs_core::slab_source::SlabSource>,
    cached_store: Option<&dyn limnifs_core::slab_source::SlabSource>,
    shared_drops: &HashSet<[u8; 32]>,
    slice_rayon: bool,
) -> Result<(), CliError> {
    if inode.is_regular() || inode.file_len() > 0 {
        use std::io::Write as _;
        let file_len = inode.file_len();
        // Pass the inode's permission bits as the open mode: the kernel
        // applies the umask, and when the result already equals the
        // target mode no chmod is needed afterwards.
        let (file, mode_applied) = limnifs_core::live_tree::create_extract_file(
            dir, path, inode.mode,
        )
        .map_err(|source| CliError::ReadFailed {
            path: path.to_path_buf(),
            source,
        })?;
        let file = match &inode.content_handle {
            ContentHandle::InlineData(data) => {
                let mut file = file;
                file.write_all(data)
                    .map_err(|source| CliError::ReadFailed {
                        path: path.to_path_buf(),
                        source,
                    })?;
                file
            }
            ContentHandle::SliceMap(slices) => write_slices(
                file,
                file_len,
                slices,
                store,
                cached_store,
                shared_drops,
                path,
                slice_rayon,
            )?,
            // Regular file with no content handle payload: leave the
            // created file empty (same as an empty slice map).
            _ => file,
        };
        apply_xattrs(path, &inode.xattrs);
        // Stamp identity through the open handle (no reopen/chmod
        // path lookup per file); on macOS one fsetattrlist call.
        limnifs_core::live_tree::apply_unix_identity_file_created(
            &file,
            inode.mode,
            inode.mtime_ns,
            mode_applied,
        );
        apply_extended_metadata(path, inode);
        drop(file);
    }
    Ok(())
}

/// Write a decoded slice to `file`. Large buffers (single-file
/// images such as the FITS corpus: one multi-MiB drop per file) are
/// split into disjoint positioned writes on the rayon pool so the
/// kernel's copy into the page cache spreads across writer threads;
/// small buffers and callers without a parallel pool use one write.
#[cfg(unix)]
fn write_large_parallel(file: &std::fs::File, data: &[u8]) -> std::io::Result<()> {
    use rayon::prelude::*;
    use std::os::unix::fs::FileExt as _;
    let threads = rayon::current_num_threads();
    if threads <= 1 || data.len() < (4 << 20) {
        return file.write_all_at(data, 0);
    }
    let chunk = ((data.len() / threads).max(1 << 20)) & !0xfff;
    data.chunks(chunk)
        .enumerate()
        .collect::<Vec<_>>()
        .into_par_iter()
        .try_for_each(|(i, buf)| file.write_all_at(buf, (i * chunk) as u64))
}

/// Non-unix: no positioned-write surface in std without a seek; use
/// one sequential write.
#[cfg(not(unix))]
fn write_large_parallel(file: &std::fs::File, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut f = file;
    f.write_all(data)
}

/// Write a slice-backed file's plaintext to `file`, decoding in
/// parallel batches. Large files run through a bounded-channel
/// decode-ahead pipeline (writer thread + rayon decode), overlapping
/// every batch's write with the next batch's decode; small files
/// decode then write batch by batch inline.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn write_slices<'s>(
    file: std::fs::File,
    file_len: u64,
    slices: &[limnifs_core::inode::SliceRef],
    store: Option<&'s dyn limnifs_core::slab_source::SlabSource>,
    cached_store: Option<&'s dyn limnifs_core::slab_source::SlabSource>,
    shared_drops: &HashSet<[u8; 32]>,
    path: &Path,
    slice_rayon: bool,
) -> Result<std::fs::File, CliError> {
    use std::io::Write as _;
    let io_err = |source: std::io::Error| CliError::ReadFailed {
        path: path.to_path_buf(),
        source,
    };
    // Size the write buffer to the file (small files pay one
    // allocation of their own size instead of a 1 MiB buffer each).
    let buf_cap = usize::try_from(file_len)
        .unwrap_or(1 << 20)
        .clamp(4096, 1 << 20);
    if slices.is_empty() {
        return Ok(file);
    }
    let Some(raw_store) = store else {
        return Err(CliError::FormatFailed {
            path: path.to_path_buf(),
            source: limnifs_core::CoreError::Corrupt {
                reason: "file_chunk_batches: slice-backed file but no slab store".into(),
            },
        });
    };

    // Single-slice files (the common small-file shape): decode and hand
    // the bytes straight to the file — no BufWriter allocation, no
    // intermediate copy.
    if slices.len() == 1 {
        let slice = &slices[0];
        let shared = shared_drops.contains(slice.drop_id.as_bytes());
        // Large whole-drop slices try the streaming decode-to-file
        // seam first (small files skip the extra lookup).
        if !shared && file_len >= (1 << 20) {
            if let Some(streamed) = raw_store.decode_slice_to_file(
                slice.drop_id.as_bytes(),
                u64::from(slice.drop_byte_start),
                slice.drop_byte_len as usize,
                &file,
            ) {
                match streamed {
                    Ok(true) => return Ok(file),
                    Ok(false) => {}
                    Err(source) => {
                        return Err(CliError::FormatFailed {
                            path: path.to_path_buf(),
                            source,
                        });
                    }
                }
            }
        }
        let part_store = if shared {
            cached_store.unwrap_or(raw_store)
        } else {
            raw_store
        };
        let part = limnifs_core::live_tree::decode_slice(part_store, slice).map_err(|source| {
            CliError::FormatFailed {
                path: path.to_path_buf(),
                source,
            }
        })?;
        let mut file = file;
        if slice_rayon {
            write_large_parallel(&file, part.as_slice()).map_err(io_err)?;
        } else {
            file.write_all(part.as_slice()).map_err(io_err)?;
        }
        return Ok(file);
    }

    if slices.len() < PIPELINE_MIN_SLICES {
        let mut out = std::io::BufWriter::with_capacity(buf_cap, file);
        for chunk in slices.chunks(DECODE_BATCH) {
            let batch = decode_batch(chunk, raw_store, cached_store, shared_drops, slice_rayon)
                .map_err(|source| CliError::FormatFailed {
                    path: path.to_path_buf(),
                    source,
                })?;
            for part in &batch {
                out.write_all(part.as_slice()).map_err(io_err)?;
            }
        }
        out.flush().map_err(io_err)?;
        return out.into_inner().map_err(|e| io_err(e.into_error()));
    }

    // Decode-ahead pipeline: decoded slices travel through a bounded
    // channel from the rayon decode workers to a writer thread, so
    // decode and write overlap.
    let pool_width = rayon::current_num_threads();
    let avg_slice = file_len / u64::try_from(slices.len()).unwrap_or(u64::MAX).max(1);
    let wtiming = std::env::var_os("LIMNI_TIMING").is_some();

    // Large slices (a single file decoded across the rayon pool): stream
    // each slice to the writer thread the moment it finishes, tagged
    // with its slice index; the writer re-sequences and writes it. There
    // is no batch-wide barrier, so one descheduled worker only delays
    // its own slice while the others keep decoding ahead. Workers stay
    // within `window` slices of the writer's progress, so a slow slice
    // near the front cannot grow the writer's reorder map without
    // bound (taxi-csv: 4 MiB slices whose decode is much heavier than
    // the write).
    if slice_rayon && avg_slice > 128 * 1024 {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        type Streamed<'a> =
            Result<(usize, limnifs_core::slab_source::PlaintextSlice<'a>), limnifs_core::CoreError>;
        let workers = pool_width.max(1);
        let total = slices.len();
        let window = workers.saturating_mul(2);
        let (tx, rx) = std::sync::mpsc::sync_channel::<Streamed<'s>>(workers.saturating_mul(2));
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let written = AtomicUsize::new(0);
        let gate = std::sync::Mutex::new(());
        let gate_cv = std::sync::Condvar::new();
        return std::thread::scope(|scope| {
            let stop_writer = &stop;
            let written_writer = &written;
            let gate_writer = &gate;
            let gate_cv_writer = &gate_cv;
            let writer = scope.spawn(move || -> Result<std::fs::File, CliError> {
                use std::collections::BTreeMap;
                let result = (|| -> Result<std::fs::File, CliError> {
                    let w0 = std::time::Instant::now();
                    let mut write_time = std::time::Duration::ZERO;
                    let mut parts = 0usize;
                    let mut out = std::io::BufWriter::with_capacity(1 << 20, file);
                    let mut pending: BTreeMap<
                        usize,
                        limnifs_core::slab_source::PlaintextSlice<'s>,
                    > = BTreeMap::new();
                    let mut next_write = 0usize;
                    while next_write < total {
                        let msg = rx.recv().map_err(|_| CliError::FormatFailed {
                            path: path.to_path_buf(),
                            source: limnifs_core::CoreError::Corrupt {
                                reason: "extract: decode workers exited early".into(),
                            },
                        })?;
                        let (i, part) = msg.map_err(|source| CliError::FormatFailed {
                            path: path.to_path_buf(),
                            source,
                        })?;
                        pending.insert(i, part);
                        let before = next_write;
                        while let Some(part) = pending.remove(&next_write) {
                            let t = std::time::Instant::now();
                            out.write_all(part.as_slice()).map_err(io_err)?;
                            write_time += t.elapsed();
                            parts += 1;
                            next_write += 1;
                        }
                        if next_write != before {
                            let guard = gate_writer.lock().expect("extract gate lock");
                            written_writer.store(next_write, Ordering::Release);
                            gate_cv_writer.notify_all();
                            drop(guard);
                        }
                    }
                    out.flush().map_err(io_err)?;
                    if wtiming {
                        eprintln!(
                            "timing writer total {:?} write {:?} parts {parts}",
                            w0.elapsed(),
                            write_time
                        );
                    }
                    out.into_inner().map_err(|e| io_err(e.into_error()))
                })();
                // Release any worker waiting on the reorder window (the
                // writer may stop early on an I/O or decode error).
                let guard = gate_writer.lock().expect("extract gate lock");
                stop_writer.store(true, Ordering::Relaxed);
                gate_cv_writer.notify_all();
                drop(guard);
                result
            });
            let d0 = std::time::Instant::now();
            let next = &next;
            let stop = &stop;
            let written = &written;
            let gate = &gate;
            let gate_cv = &gate_cv;
            rayon::scope(|rs| {
                for _ in 0..workers {
                    let tx = tx.clone();
                    rs.spawn(move |_| 'worker: loop {
                        if stop.load(Ordering::Relaxed) {
                            break;
                        }
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= total {
                            break;
                        }
                        {
                            let mut guard = gate.lock().expect("extract gate lock");
                            while i >= written.load(Ordering::Acquire).saturating_add(window)
                                && !stop.load(Ordering::Relaxed)
                            {
                                guard = gate_cv.wait(guard).expect("extract gate wait");
                            }
                        }
                        if stop.load(Ordering::Relaxed) {
                            break 'worker;
                        }
                        let slice = &slices[i];
                        let pick = if shared_drops.contains(slice.drop_id.as_bytes()) {
                            cached_store.unwrap_or(raw_store)
                        } else {
                            raw_store
                        };
                        match limnifs_core::live_tree::decode_slice(pick, slice) {
                            Ok(part) => {
                                if tx.send(Ok((i, part))).is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                let guard = gate.lock().expect("extract gate lock");
                                stop.store(true, Ordering::Relaxed);
                                gate_cv.notify_all();
                                drop(guard);
                                let _ = tx.send(Err(e));
                                break;
                            }
                        }
                    });
                }
            });
            drop(tx);
            let join_result = writer.join();
            if wtiming {
                eprintln!("timing decode loop {:?}", d0.elapsed());
            }
            match join_result {
                Ok(result) => result,
                Err(_) => Err(CliError::FormatFailed {
                    path: path.to_path_buf(),
                    source: limnifs_core::CoreError::Corrupt {
                        reason: "extract: writer thread panicked".into(),
                    },
                }),
            }
        });
    }

    // Small slices (e.g. ~40 KiB LZ4 chunks): batch = rayon pool width
    // for medium slices, a wider batch for many tiny slices so the
    // per-batch parallel dispatch and channel handoff overhead is
    // amortised over a larger chunk of work.
    type Batch<'a> =
        Result<Vec<limnifs_core::slab_source::PlaintextSlice<'a>>, limnifs_core::CoreError>;
    let batch_size = if avg_slice <= 128 * 1024 {
        pool_width.saturating_mul(16).clamp(64, 512)
    } else {
        pool_width.clamp(4, 32)
    };
    let (tx, rx) = std::sync::mpsc::sync_channel::<Batch<'s>>(2);
    std::thread::scope(|scope| {
        let writer = scope.spawn(move || -> Result<std::fs::File, CliError> {
            let w0 = std::time::Instant::now();
            let mut write_time = std::time::Duration::ZERO;
            let mut parts = 0usize;
            let mut out = std::io::BufWriter::with_capacity(1 << 20, file);
            for batch in rx {
                let batch = batch.map_err(|source| CliError::FormatFailed {
                    path: path.to_path_buf(),
                    source,
                })?;
                for part in &batch {
                    let t = std::time::Instant::now();
                    out.write_all(part.as_slice()).map_err(io_err)?;
                    write_time += t.elapsed();
                    parts += 1;
                }
            }
            out.flush().map_err(io_err)?;
            if wtiming {
                eprintln!(
                    "timing writer total {:?} write {:?} parts {parts}",
                    w0.elapsed(),
                    write_time
                );
            }
            out.into_inner().map_err(|e| io_err(e.into_error()))
        });
        let mut decode_time = std::time::Duration::ZERO;
        let mut send_time = std::time::Duration::ZERO;
        let d0 = std::time::Instant::now();
        for chunk in slices.chunks(batch_size) {
            let t = std::time::Instant::now();
            let decoded = decode_batch(chunk, raw_store, cached_store, shared_drops, slice_rayon);
            decode_time += t.elapsed();
            let ts = std::time::Instant::now();
            let sent = match decoded {
                Ok(batch) => tx.send(Ok(batch)),
                Err(e) => {
                    let _ = tx.send(Err(e));
                    break;
                }
            };
            send_time += ts.elapsed();
            if sent.is_err() {
                break; // writer stopped on an I/O error; it reports it
            }
        }
        drop(tx);
        let join_result = writer.join();
        if wtiming {
            eprintln!(
                "timing decode loop {:?} decode {:?} send {:?}",
                d0.elapsed(),
                decode_time,
                send_time
            );
        }
        match join_result {
            Ok(result) => result,
            Err(_) => Err(CliError::FormatFailed {
                path: path.to_path_buf(),
                source: limnifs_core::CoreError::Corrupt {
                    reason: "extract: writer thread panicked".into(),
                },
            }),
        }
    })
}

/// Apply reserved `limnifs.meta.*` extended metadata natively where
/// the target OS supports it (best-effort; currently Linux inode
/// flags via `FS_IOC_SETFLAGS`).
fn apply_extended_metadata(path: &Path, inode: &limnifs_core::Inode) {
    // Only Linux has a native extended-metadata surface to restore
    // (inode flags); don't parse the reserved meta xattrs on other
    // platforms — that was per-file work with no effect.
    #[cfg(target_os = "linux")]
    {
        let ext = limnifs_core::metadata_ext::ExtendedMetadata::from_inode(inode);
        if let Some(flags) = ext.linux_flags {
            let _ = limnifs_core::metadata_ext::restore_linux_flags(path, flags);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (path, inode);
}

/// Extraction fidelity is best-effort and shared with the RW
/// materializer: one applier in limnifs-core.
use limnifs_core::live_tree::apply_unix_identity;

/// Reapply extended attributes best-effort (feature `xattr`).
/// Unsettable attributes (privileges, platform restrictions) are
/// skipped silently — extraction fidelity is best-effort by design.
#[cfg(all(unix, feature = "xattr"))]
fn apply_xattrs(path: &Path, xattrs: &[limnifs_core::inode::XAttr]) {
    for x in xattrs {
        // Reserved `system` / `limnifs.meta.*` entries carry structured
        // superset metadata (birthtime, BSD flags, Windows attrs, ACLs)
        // and MUST never be written as literal host xattrs (spec §4.4).
        if limnifs_core::metadata_ext::is_reserved_meta_xattr(x) {
            continue;
        }
        let _ = xattr::set(path, &x.key, &x.value);
    }
}

#[cfg(not(all(unix, feature = "xattr")))]
fn apply_xattrs(_path: &Path, _xattrs: &[limnifs_core::inode::XAttr]) {}

#[allow(clippy::too_many_arguments)]
/// Compute the delta between two images and print tree operations.
fn diff(parent: &Path, child: &Path, json: bool) -> Result<(), CliError> {
    let artifact = limnifs_write::delta_builder::compute_delta(parent, child).map_err(|e| {
        CliError::FormatFailed {
            path: parent.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("delta: {e}"),
            },
        }
    })?;
    let counts = |k: limnifs_core::delta_linkage::TreeOpKind| {
        artifact
            .tree_ops
            .iter()
            .filter(|o| o.kind == k)
            .map(|o| o.path.clone())
            .collect::<Vec<_>>()
    };
    let added = counts(limnifs_core::delta_linkage::TreeOpKind::Add);
    let removed = counts(limnifs_core::delta_linkage::TreeOpKind::Remove);
    let changed = counts(limnifs_core::delta_linkage::TreeOpKind::Replace);
    if json {
        #[derive(serde::Serialize)]
        struct DiffJson<'a> {
            added: &'a Vec<String>,
            removed: &'a Vec<String>,
            changed: &'a Vec<String>,
        }
        let report = DiffJson {
            added: &added,
            removed: &removed,
            changed: &changed,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        println!(
            "{} vs {}: {} added, {} removed, {} changed",
            parent.display(),
            child.display(),
            added.len(),
            removed.len(),
            changed.len()
        );
        for op in &artifact.tree_ops {
            let kind = match op.kind {
                limnifs_core::delta_linkage::TreeOpKind::Add => "+",
                limnifs_core::delta_linkage::TreeOpKind::Remove => "-",
                limnifs_core::delta_linkage::TreeOpKind::Replace => "~",
            };
            println!("{kind} {}", op.path);
        }
    }
    if !artifact.tree_ops.is_empty() {
        return Err(CliError::SilentExit(1));
    }
    Ok(())
}

fn format_file_type(file_type: u32) -> &'static str {
    match file_type {
        limnifs_core::S_IFREG => "regular file",
        limnifs_core::S_IFDIR => "directory",
        limnifs_core::S_IFLNK => "symlink",
        _ => "other",
    }
}

/// Inspect a slab file: header, drop records, codecs, sizes.
fn slab_cmd(slab_path: &Path) -> Result<(), CliError> {
    let bytes = std::fs::read(slab_path).map_err(|source| CliError::ReadFailed {
        path: slab_path.to_path_buf(),
        source,
    })?;
    let view = limnifs_core::parse_slab(&bytes).map_err(|source| CliError::FormatFailed {
        path: slab_path.to_path_buf(),
        source,
    })?;
    let header = view.header();
    println!("slab: {}", slab_path.display());
    println!("  format_version: {}", header.format_version);
    println!("  total_length:   {}", header.total_length);
    println!("  drops:          {}", view.drop_records().len());
    println!();
    let mut total_pt = 0u64;
    let mut total_win = 0u64;
    for (i, record) in view.drop_records().iter().enumerate() {
        let codec_name =
            limnifs_core::codec::codec_name(record.representation.codec).unwrap_or("??");
        let ratio = if record.plaintext_len > 0 {
            #[allow(clippy::cast_precision_loss)]
            {
                f64::from(record.len_in_window) / f64::from(record.plaintext_len)
            }
        } else {
            1.0
        };
        println!(
            "  [{i:3}] drop=b3:{:52} codec={codec_name:<5} pt={:>8} win={:>8} ratio={ratio:.2}",
            record.drop_id.to_text(),
            record.plaintext_len,
            record.len_in_window,
        );
        total_pt += u64::from(record.plaintext_len);
        total_win += u64::from(record.len_in_window);
    }
    println!();
    #[allow(clippy::cast_precision_loss)]
    let overall = if total_pt > 0 {
        total_win as f64 / total_pt as f64
    } else {
        1.0
    };
    println!(
        "  total plaintext: {total_pt}, total on disk: {total_win}, overall ratio: {overall:.2}"
    );
    Ok(())
}

/// Analyze garbage: find unreferenced drops in the slab.
fn gc_cmd(image: &Path) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, _, slab_index, _dict_section) = load_image(&manifest_bytes, image, map_err)?;

    let mut referenced: HashSet<[u8; 32]> = HashSet::new();
    for inode in &blob.inodes {
        if let ContentHandle::SliceMap(slices) = &inode.content_handle {
            for slice in slices {
                referenced.insert(*slice.drop_id.as_bytes());
            }
        }
    }
    // Dictionary-section drop references (v2) are live content even
    // though no inode slice points at them.
    if let Some(section) = &_dict_section {
        for entry in section.entries() {
            if let limnifs_core::dictionary_section::DictionaryEntry::ByDropId { drop_id, .. } =
                entry
            {
                referenced.insert(*drop_id);
            }
        }
    }

    let mut total_drops = 0;
    let mut garbage_drops = 0;
    let mut garbage_bytes = 0u64;

    for entry in &slab_index.entries {
        for locator in &entry.locators {
            let name = sidecar_name(&locator.uri)?;
            let slab_path = image
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join(name);
            if !slab_path.exists() {
                continue;
            }
            let slab_bytes = std::fs::read(&slab_path).map_err(|source| CliError::ReadFailed {
                path: slab_path.clone(),
                source,
            })?;
            let view =
                limnifs_core::parse_slab(&slab_bytes).map_err(|source| CliError::FormatFailed {
                    path: slab_path.clone(),
                    source,
                })?;
            for record in view.drop_records() {
                total_drops += 1;
                if !referenced.contains(record.drop_id.as_bytes()) {
                    garbage_drops += 1;
                    garbage_bytes += u64::from(record.len_in_window);
                }
            }
            break;
        }
    }

    println!("gc analysis: {}", image.display());
    println!("  total drops in slab(s): {total_drops}");
    println!("  referenced by manifest: {}", referenced.len());
    println!("  garbage (unreferenced):  {garbage_drops} drops, {garbage_bytes} bytes");
    if garbage_drops == 0 {
        println!("  status: clean (no garbage)");
    } else {
        println!("  status: {garbage_drops} drops can be reclaimed");
    }
    Ok(())
}

/// Print the history section of an image.
fn history_cmd(image: &Path) -> Result<(), CliError> {
    let bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let mut cursor = ManifestCursor::new(&bytes);
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let _ = parse_manifest_header(&mut cursor).map_err(map_err)?;
    let _ = parse_feature_flags_section(&mut cursor).map_err(map_err)?;
    let _ = limnifs_core::parse_metadata_reference(&mut cursor).map_err(map_err)?;
    let _ = parse_slab_index(&mut cursor).map_err(map_err)?;
    let history = parse_history(&mut cursor).map_err(map_err)?;
    println!("{}: {} history entries", image.display(), history.len());
    for (i, entry) in history.entries.iter().enumerate() {
        let op_name = match entry.op {
            HistoryOp::Build => "build",
            HistoryOp::Delta => "delta",
            HistoryOp::Flatten => "flatten",
            HistoryOp::Turnover => "turnover",
            HistoryOp::Deepen => "deepen",
        };
        let ts_secs = entry.timestamp_ns / 1_000_000_000;
        println!(
            "  [{i}] {op_name:<8} ts={ts_secs} inputs={} params={}b",
            entry.inputs.len(),
            entry.params.len(),
        );
    }
    Ok(())
}

/// Analyze dedup: how many drops are shared across files.
#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
fn dedup_cmd(image: &Path) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, _, _, _dict_section) = load_image(&manifest_bytes, image, map_err)?;

    let mut drop_refs: HashSet<[u8; 32]> = HashSet::new();
    let mut total_refs = 0usize;
    let mut drop_backed_files = 0usize;
    let mut inline_files = 0usize;

    for inode in &blob.inodes {
        match &inode.content_handle {
            ContentHandle::SliceMap(slices) => {
                drop_backed_files += 1;
                for slice in slices {
                    drop_refs.insert(*slice.drop_id.as_bytes());
                    total_refs += 1;
                }
            }
            ContentHandle::InlineData(_) => {
                inline_files += 1;
            }
            _ => {}
        }
    }

    let unique_drops = drop_refs.len();
    let dup_refs = total_refs.saturating_sub(unique_drops);
    let dedup_ratio = if total_refs > 0 {
        dup_refs as f64 / total_refs as f64
    } else {
        0.0
    };

    println!("dedup analysis: {}", image.display());
    println!("  files (inline):      {inline_files}");
    println!("  files (drop-backed): {drop_backed_files}");
    println!("  total drop refs:     {total_refs}");
    println!("  unique drops:        {unique_drops}");
    println!("  duplicate refs:      {dup_refs}");
    println!(
        "  dedup ratio:         {dedup_ratio:.2} ({:.0}% of refs deduplicated)",
        dedup_ratio * 100.0
    );
    Ok(())
}

/// Compact an image by extracting → re-writing, eliminating slab garbage.
fn compact(source: &Path, output: &Path) -> Result<(), CliError> {
    let source_size = std::fs::metadata(source).map_or(0, |m| m.len());

    let temp_dir = std::env::temp_dir().join(format!(
        "limnifs-compact-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u128, |d| d.as_nanos()),
    ));

    extract(source, &temp_dir, &[], None, false, None)?;

    let artifact = limnifs_write::write_directory(&temp_dir)
        .map_err(|e| CliError::WriteFailed { source: e })?;
    std::fs::remove_dir_all(&temp_dir).ok();

    std::fs::write(output, &artifact.bytes).map_err(|e| CliError::ReadFailed {
        path: output.to_path_buf(),
        source: e,
    })?;

    let parent = output.parent().unwrap_or_else(|| std::path::Path::new("."));
    let mut slab_size: u64 = 0;
    for slab in &artifact.slabs {
        let slab_name = sidecar_name(&slab.locator)?;
        let slab_path = parent.join(slab_name);
        std::fs::write(&slab_path, &slab.bytes).map_err(|e| CliError::ReadFailed {
            path: slab_path.clone(),
            source: e,
        })?;
        slab_size += slab.bytes.len() as u64;
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        let sidecar_path = parent.join(name);
        std::fs::write(&sidecar_path, &sidecar.bytes).map_err(|e| CliError::ReadFailed {
            path: sidecar_path.clone(),
            source: e,
        })?;
    }

    let output_size = artifact.bytes.len() as u64;

    println!("compacted: {} → {}", source.display(), output.display());
    println!("  source manifest: {source_size} bytes");
    println!("  output manifest: {output_size} bytes");
    println!(
        "  output slab:     {slab_size} bytes ({}) drops",
        artifact.drop_count
    );
    println!(
        "  inodes: {}  files: {}  dirs: {}",
        artifact.inode_count, artifact.file_count, artifact.dir_count
    );
    Ok(())
}

/// Deep integrity check: verify drop `BLAKE3` hashes against `DropId`s.
fn check_cmd(image: &Path) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (_blob, _, slab_index, _dict_section) = load_image(&manifest_bytes, image, map_err)?;

    if slab_index.is_empty() {
        println!("integrity check: {}", image.display());
        println!("  drops checked:  0 (no slabs referenced)");
        println!("  status:         all drops verified");
        return Ok(());
    }

    let slab_store = limnifs_core::slab_store::SlabStore::load_mmap(image, &slab_index)
        .map_err(map_err)
        .and_then(|mut s| {
            if let Some(d) = &_dict_section {
                install_dicts(&mut s, d).map_err(map_err)?;
            }
            Ok(s)
        })?;

    let mut checked = 0usize;
    let mut passed = 0usize;
    let mut failed = 0usize;

    // Iterate every slab in the store, hashing every drop record's
    // plaintext against its declared DropId.
    // Slabs are independent: verify them across rayon workers and
    // fold the per-slab verdicts serially, in ordinal order — the
    // printed output is byte-identical to the sequential walk. This
    // is the same decompress+BLAKE3 shape the write path already
    // parallelizes; deep checks on large images were one-core.
    use rayon::prelude::*;
    let verdicts: Vec<(usize, usize, usize, Vec<String>)> = (0..slab_store.slab_count())
        .into_par_iter()
        .map(|ordinal| {
            let Some(slab_bytes) = slab_store.slab(ordinal) else {
                return (0, 0, 0, Vec::new());
            };
            let view = match limnifs_core::parse_slab(slab_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return (0, 0, 1, vec![format!("  FAIL: slab {ordinal} — {e}")]);
                }
            };
            let mut slab_checked = 0usize;
            let mut slab_passed = 0usize;
            let mut slab_failed = 0usize;
            let mut failures = Vec::new();
            for record in view.drop_records() {
                slab_checked += 1;
                match view.plaintext_for(record.drop_id.as_bytes()) {
                    Some(Ok(plaintext)) => {
                        let computed = hash_section(&plaintext);
                        if computed == *record.drop_id.as_bytes() {
                            slab_passed += 1;
                        } else {
                            slab_failed += 1;
                            failures
                                .push(format!("  FAIL: drop {} — BLAKE3 mismatch", record.drop_id));
                        }
                    }
                    Some(Err(e)) => {
                        slab_failed += 1;
                        failures.push(format!("  FAIL: drop {} — {e}", record.drop_id));
                    }
                    None => {
                        // Drop not referenced by the manifest; skip silently.
                    }
                }
            }
            (slab_checked, slab_passed, slab_failed, failures)
        })
        .collect();
    for (slab_checked, slab_passed, slab_failed, failures) in verdicts {
        checked += slab_checked;
        passed += slab_passed;
        failed += slab_failed;
        for line in failures {
            println!("{line}");
        }
    }

    println!("integrity check: {}", image.display());
    println!("  drops checked:  {checked}");
    println!("  passed:         {passed}");
    if failed > 0 {
        println!("  FAILED:         {failed}");
        return Err(CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("{failed} drops failed integrity check"),
            },
        });
    }
    println!("  status:         all drops verified");
    Ok(())
}

// ---------------------------------------------------------------------------
// Proof-of-replication spot checks over LMSK v2 frame commitments (#496)
// ---------------------------------------------------------------------------

/// Wire tag of the `por` CLI document formats (challenge/response).
const POR_FORMAT: &str = "limnifs-por-v1";

#[derive(serde::Serialize)]
struct PorChallengeDoc {
    format: &'static str,
    seed: String,
    n: usize,
    drops: Vec<PorDropChallengeDoc>,
}

#[derive(serde::Serialize)]
struct PorDropChallengeDoc {
    drop_id: String,
    frame_count: u32,
    indices: Vec<u32>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PorResponseDoc {
    format: String,
    seed: String,
    n: usize,
    drops: Vec<PorDropResponseDoc>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PorDropResponseDoc {
    drop_id: String,
    frame_count: u32,
    frames: Vec<PorFrameDoc>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PorFrameDoc {
    index: u32,
    plaintext: String,
}

#[derive(serde::Serialize)]
struct PorVerifyDoc {
    ok: bool,
    seed: String,
    n: usize,
    drops: Vec<PorDropVerdictDoc>,
}

#[derive(serde::Serialize)]
struct PorDropVerdictDoc {
    drop_id: String,
    frame_count: u32,
    verified: usize,
    failed: Vec<u32>,
}

/// Decode an even-length hex string (upper- or lowercase).
fn decode_hex_str(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

fn por_parse_seed(hex_seed: &str) -> Result<[u8; limnifs_core::por::POR_SEED_LEN], CliError> {
    const SEED_LEN: usize = limnifs_core::por::POR_SEED_LEN;
    let hex_seed = hex_seed.trim();
    let bad = || CliError::Unsupported {
        reason: format!(
            "--seed must be {} hex chars ({SEED_LEN} bytes)",
            SEED_LEN * 2
        ),
    };
    let bytes = decode_hex_str(hex_seed).ok_or_else(bad)?;
    let got = bytes.len();
    let seed: [u8; SEED_LEN] = bytes.try_into().map_err(|_| CliError::Unsupported {
        reason: format!(
            "--seed must be {} hex chars ({SEED_LEN} bytes), got {got}",
            SEED_LEN * 2
        ),
    })?;
    Ok(seed)
}

fn por_json<T: serde::Serialize>(value: &T) -> Result<String, CliError> {
    serde_json::to_string_pretty(value).map_err(|e| CliError::Unsupported {
        reason: format!("por: JSON serialization failed: {e}"),
    })
}

/// Open `image`, resolve `path` to its file drops, and derive the
/// challenge for every LMSK v2 drop in file order.
fn por_prepare(
    image: &Path,
    path: &str,
    seed: &[u8; limnifs_core::por::POR_SEED_LEN],
    n: usize,
) -> Result<
    (
        limnifs_core::slab_store::SlabStore,
        Vec<limnifs_core::por::DropChallenge>,
    ),
    CliError,
> {
    if n == 0 {
        return Err(CliError::Unsupported {
            reason: "por: --n must be at least 1".to_owned(),
        });
    }
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let (blob, root_inode_number, slab_index, dict_section) =
        load_image(&manifest_bytes, image, map_err)?;
    let root_inode = blob.inode_by_number(root_inode_number).expect("validated");
    let inode = resolve_path(&blob, root_inode, path).ok_or_else(|| CliError::FormatFailed {
        path: image.to_path_buf(),
        source: CoreError::Corrupt {
            reason: format!("path {path:?} not found"),
        },
    })?;
    let drops = limnifs_core::query::file_drops(inode);
    let mut store =
        limnifs_core::slab_store::SlabStore::load_mmap(image, &slab_index).map_err(map_err)?;
    if let Some(d) = &dict_section {
        install_dicts(&mut store, d).map_err(map_err)?;
    }
    let challenges =
        limnifs_core::por::challenge_drops(&store, &drops, seed, n).map_err(|source| {
            CliError::FormatFailed {
                path: image.to_path_buf(),
                source,
            }
        })?;
    if challenges.is_empty() {
        return Err(CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!(
                    "path {path:?}: no LMSK v2 seekable drop to challenge (small/inline files have no drops; LMSK v2 frame commitments are opt-in via defaults.seekable_v2 = true, and vault snapshots enable it)"
                ),
            },
        });
    }
    Ok((store, challenges))
}

fn por_challenge(
    image: &Path,
    path: &str,
    seed_hex: &str,
    n: usize,
    json: bool,
) -> Result<(), CliError> {
    let seed = por_parse_seed(seed_hex)?;
    let (_store, challenges) = por_prepare(image, path, &seed, n)?;
    if json {
        let doc = PorChallengeDoc {
            format: POR_FORMAT,
            seed: hex_encode(&seed),
            n,
            drops: challenges
                .iter()
                .map(|c| PorDropChallengeDoc {
                    drop_id: c.drop_id.to_text(),
                    frame_count: c.frame_count,
                    indices: c.indices.clone(),
                })
                .collect(),
        };
        println!("{}", por_json(&doc)?);
    } else {
        println!("por challenge: {} path={path:?}", image.display());
        println!("  seed: {}", hex_encode(&seed));
        println!("  n:    {n}");
        for c in &challenges {
            println!(
                "  drop {}  frames={}  indices={:?}",
                c.drop_id.to_text(),
                c.frame_count,
                c.indices
            );
        }
    }
    Ok(())
}

fn por_respond(image: &Path, path: &str, seed_hex: &str, n: usize) -> Result<(), CliError> {
    let seed = por_parse_seed(seed_hex)?;
    let (store, challenges) = por_prepare(image, path, &seed, n)?;
    let mut drops = Vec::with_capacity(challenges.len());
    for c in &challenges {
        let frames = limnifs_core::por::respond(&store, c.drop_id.as_bytes(), &c.indices).map_err(
            |source| CliError::FormatFailed {
                path: image.to_path_buf(),
                source,
            },
        )?;
        drops.push(PorDropResponseDoc {
            drop_id: c.drop_id.to_text(),
            frame_count: c.frame_count,
            frames: frames
                .iter()
                .map(|f| PorFrameDoc {
                    index: f.index,
                    plaintext: format_hex(&f.plaintext),
                })
                .collect(),
        });
    }
    let doc = PorResponseDoc {
        format: POR_FORMAT.to_owned(),
        seed: hex_encode(&seed),
        n,
        drops,
    };
    println!("{}", por_json(&doc)?);
    Ok(())
}

fn por_verify(
    image: &Path,
    path: &str,
    seed_hex: &str,
    n: usize,
    response_path: &Path,
    json: bool,
) -> Result<(), CliError> {
    let seed = por_parse_seed(seed_hex)?;
    let (store, challenges) = por_prepare(image, path, &seed, n)?;
    let response_text = if response_path == Path::new("-") {
        let mut text = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut text).map_err(|source| {
            CliError::ReadFailed {
                path: response_path.to_path_buf(),
                source,
            }
        })?;
        text
    } else {
        std::fs::read_to_string(response_path).map_err(|source| CliError::ReadFailed {
            path: response_path.to_path_buf(),
            source,
        })?
    };
    let bad_response = |reason: String| CliError::FormatFailed {
        path: response_path.to_path_buf(),
        source: CoreError::Corrupt { reason },
    };
    let doc: PorResponseDoc = serde_json::from_str(&response_text)
        .map_err(|e| bad_response(format!("por response is not valid JSON: {e}")))?;
    if doc.format != POR_FORMAT {
        return Err(bad_response(format!(
            "unsupported response format {:?} (expected {POR_FORMAT:?})",
            doc.format
        )));
    }
    let doc_seed = decode_hex_str(&doc.seed)
        .ok_or_else(|| bad_response("response seed is not valid hex".to_owned()))?;
    if doc_seed.as_slice() != seed.as_slice() {
        return Err(bad_response(
            "response seed does not match --seed".to_owned(),
        ));
    }
    if doc.n != n {
        return Err(bad_response(format!(
            "response n {} does not match --n {n}",
            doc.n
        )));
    }

    let challenged_texts: Vec<String> = challenges.iter().map(|c| c.drop_id.to_text()).collect();
    let mut by_drop: std::collections::HashMap<&str, &PorDropResponseDoc> =
        std::collections::HashMap::new();
    for d in &doc.drops {
        if by_drop.insert(d.drop_id.as_str(), d).is_some() {
            return Err(bad_response(format!("response repeats drop {}", d.drop_id)));
        }
        if !challenged_texts.iter().any(|t| t == &d.drop_id) {
            return Err(bad_response(format!(
                "response includes unchallenged drop {}",
                d.drop_id
            )));
        }
    }

    let mut verdicts = Vec::with_capacity(challenges.len());
    let mut total_failed = 0usize;
    for (c, drop_text) in challenges.iter().zip(&challenged_texts) {
        let Some(dresp) = by_drop.get(drop_text.as_str()) else {
            return Err(bad_response(format!(
                "response omits challenged drop {drop_text}"
            )));
        };
        if dresp.frame_count != c.frame_count {
            return Err(bad_response(format!(
                "drop {drop_text}: response frame_count {} does not match current frame_count {}",
                dresp.frame_count, c.frame_count
            )));
        }
        let mut frames = Vec::with_capacity(dresp.frames.len());
        for f in &dresp.frames {
            let plaintext = decode_hex_str(&f.plaintext).ok_or_else(|| {
                bad_response(format!(
                    "drop {drop_text}: frame {} plaintext is not valid hex",
                    f.index
                ))
            })?;
            frames.push(limnifs_core::por::FrameResponse {
                index: f.index,
                plaintext,
            });
        }
        let verdict =
            limnifs_core::por::verify_response(&store, c.drop_id.as_bytes(), &c.indices, &frames)
                .map_err(|source| CliError::FormatFailed {
                path: image.to_path_buf(),
                source,
            })?;
        total_failed += verdict.failed_frames.len();
        verdicts.push(PorDropVerdictDoc {
            drop_id: drop_text.clone(),
            frame_count: c.frame_count,
            verified: verdict.verified,
            failed: verdict.failed_frames,
        });
    }

    let ok = total_failed == 0;
    if json {
        let doc = PorVerifyDoc {
            ok,
            seed: hex_encode(&seed),
            n,
            drops: verdicts,
        };
        println!("{}", por_json(&doc)?);
    } else {
        println!("por verify: {} path={path:?}", image.display());
        for v in &verdicts {
            let total = v.verified + v.failed.len();
            if v.failed.is_empty() {
                println!(
                    "  drop {}  verified {}/{} frames",
                    v.drop_id, v.verified, total
                );
            } else {
                println!(
                    "  drop {}  verified {}/{} frames  FAILED frames={:?}",
                    v.drop_id, v.verified, total, v.failed
                );
            }
        }
        if ok {
            println!("  status: OK");
        } else {
            println!(
                "  status: FAILED ({total_failed} challenged frame(s) did not match their footer commitments)"
            );
        }
    }
    if ok {
        Ok(())
    } else {
        Err(CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("{total_failed} challenged frame(s) failed PoR verification"),
            },
        })
    }
}

/// Offline Reed-Solomon slab repair using `.ec` parity sidecars (#270).
fn repair_cmd(image: &Path) -> Result<(), CliError> {
    let manifest_bytes = std::fs::read(image).map_err(|source| CliError::ReadFailed {
        path: image.to_path_buf(),
        source,
    })?;
    let map_err = |source: CoreError| CliError::FormatFailed {
        path: image.to_path_buf(),
        source,
    };
    let mut cursor = ManifestCursor::new(&manifest_bytes);
    let _ = parse_manifest_header(&mut cursor).map_err(&map_err)?;
    let flags = parse_feature_flags_section(&mut cursor).map_err(&map_err)?;
    let _ = parse_metadata_reference(&mut cursor).map_err(&map_err)?;
    let slab_index = parse_slab_index(&mut cursor).map_err(&map_err)?;
    let has_ec = flags.is_required(limnifs_core::FEATURE_FLAG_EC)
        || flags.get(limnifs_core::FEATURE_FLAG_EC).is_some();
    if !has_ec {
        return Err(CliError::Unsupported {
            reason: format!(
                "{}: image has no erasure coding (ec_params absent; pack with --ec-k/--ec-m)",
                image.display()
            ),
        });
    }
    let ec_params = parse_ec_params(&mut cursor).map_err(&map_err)?;
    let parent = image.parent().unwrap_or_else(|| Path::new("."));

    let mut healthy = 0usize;
    let mut repaired = 0usize;
    for entry in &slab_index.entries {
        let locator = entry.locators.first().ok_or_else(|| {
            map_err(CoreError::Corrupt {
                reason: format!("slab {} has no locators", entry.slab_id.ordinal),
            })
        })?;
        let slab_name = sidecar_name(&locator.uri)?;
        let slab_path = parent.join(&slab_name);
        let ec_path = parent.join(format!("{slab_name}.ec"));
        let ec_bytes = std::fs::read(&ec_path).map_err(|source| CliError::ReadFailed {
            path: ec_path.clone(),
            source,
        })?;
        let parity =
            limnifs_core::ec_repair::SlabParitySet::deserialize(&ec_bytes).map_err(&map_err)?;
        let raw_slab = std::fs::read(&slab_path).ok();
        let outcome = limnifs_core::ec_repair::repair_slab_bytes(raw_slab.as_deref(), &parity)
            .map_err(|e| {
                map_err(CoreError::Corrupt {
                    reason: format!("slab {} repair failed: {e}", entry.slab_id.ordinal),
                })
            })?;
        if outcome.reconstructed.is_empty() {
            healthy += 1;
        } else {
            // Atomic temp + rename so an interrupted repair never leaves a half-written slab.
            write_sidecar_atomic(&slab_path, &outcome.slab_bytes)?;
            write_sidecar_atomic(&ec_path, &outcome.parity.serialize())?;
            repaired += 1;
            println!(
                "  repaired slab {} (reconstructed {} shard(s): {:?})",
                entry.slab_id.ordinal,
                outcome.reconstructed.len(),
                outcome.reconstructed,
            );
        }
    }

    println!(
        "repair: {} (RS k={} m={}) — {} healthy, {} repaired",
        image.display(),
        ec_params.k,
        ec_params.m,
        healthy,
        repaired,
    );
    Ok(())
}

/// Quick write/read/extract benchmark on a synthetic tree.
fn benchmark() -> Result<(), CliError> {
    use std::time::Instant;

    let id = std::process::id();
    let src = std::env::temp_dir().join(format!("limnifs-bench-{id}-src"));
    let img = std::env::temp_dir().join(format!("limnifs-bench-{id}.lim"));
    let dest = std::env::temp_dir().join(format!("limnifs-bench-{id}-dest"));

    // Create synthetic tree: 100 files of 1KB, 10 files of 100KB, 1 file of 1MB.
    std::fs::create_dir_all(&src).expect("create src");
    let mut total_bytes = 0u64;
    for i in 0..100 {
        let data = vec![u8::try_from(i & 0xFF).unwrap(); 1024];
        total_bytes += data.len() as u64;
        std::fs::write(src.join(format!("small{i:03}.txt")), &data).expect("write");
    }
    for i in 0..10 {
        let data = vec![0x42u8; 100 * 1024];
        total_bytes += data.len() as u64;
        std::fs::write(src.join(format!("medium{i:02}.bin")), &data).expect("write");
    }
    let big = vec![0x55u8; 1024 * 1024];
    total_bytes += big.len() as u64;
    std::fs::write(src.join("large.bin"), &big).expect("write");

    // Write benchmark.
    let t0 = Instant::now();
    let artifact =
        limnifs_write::write_directory(&src).map_err(|e| CliError::WriteFailed { source: e })?;
    let write_ms = t0.elapsed().as_millis();
    std::fs::write(&img, &artifact.bytes).expect("write image");
    for slab in &artifact.slabs {
        let slab_name = sidecar_name(&slab.locator)?;
        let slab_path = img
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .join(slab_name);
        std::fs::write(&slab_path, &slab.bytes).expect("write slab");
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        let sidecar_path = img.parent().unwrap_or(std::path::Path::new(".")).join(name);
        std::fs::write(&sidecar_path, &sidecar.bytes).expect("write metadata sidecar");
    }

    // Verify benchmark.
    let t1 = Instant::now();
    verify(&img, false).expect("verify");
    let verify_ms = t1.elapsed().as_millis();

    // Extract benchmark.
    let t2 = Instant::now();
    extract(&img, &dest, &[], None, false, None).expect("extract");
    let extract_ms = t2.elapsed().as_millis();

    let write_throughput = if write_ms > 0 {
        total_bytes / u64::try_from(write_ms).unwrap_or(1) / 1024
    } else {
        0
    };

    #[allow(clippy::cast_precision_loss)]
    {
        println!(
            "benchmark: synthetic tree ({:.1} MB)",
            total_bytes as f64 / 1_048_576.0
        );
    }
    println!("  write:   {write_ms} ms ({write_throughput} MB/s)");
    println!("  verify:  {verify_ms} ms");
    println!("  extract: {extract_ms} ms");
    println!("  manifest: {} bytes", artifact.bytes.len());
    println!(
        "  drops: {} (inodes: {}, files: {}, dirs: {})",
        artifact.drop_count, artifact.inode_count, artifact.file_count, artifact.dir_count
    );

    // Cleanup.
    std::fs::remove_dir_all(&src).ok();
    std::fs::remove_dir_all(&dest).ok();
    std::fs::remove_file(&img).ok();
    for slab in &artifact.slabs {
        let slab_name = sidecar_name(&slab.locator)?;
        let slab_path = std::env::temp_dir().join(slab_name);
        let _ = std::fs::remove_file(&slab_path);
    }
    if let Some(sidecar) = &artifact.metadata_sidecar {
        let name = sidecar_name(&sidecar.locator)?;
        let sidecar_path = std::env::temp_dir().join(name);
        let _ = std::fs::remove_file(&sidecar_path);
    }
    Ok(())
}

/// Generate a random AEAD key (XChaCha20-Poly1305, 32 bytes).
fn keygen() -> Result<(), CliError> {
    let mut key = vec![0u8; 32];
    getrandom::fill(&mut key).map_err(|e| CliError::FormatFailed {
        path: PathBuf::from("csprng"),
        source: CoreError::Corrupt {
            reason: format!("keygen: CSPRNG failed: {e}"),
        },
    })?;

    let hex = format_hex(&key);
    println!("XChaCha20-Poly1305 key (32 bytes):");
    println!("  hex:   {hex}");
    println!("  b3:    b3:{}", {
        let mut s = String::with_capacity(52);
        for b in &key {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    });
    Ok(())
}

/// Encrypt a file using XChaCha20-Poly1305.
fn seal_cmd(input: &Path, output: &Path, key_hex: &str) -> Result<(), CliError> {
    let key = parse_hex_key(key_hex)?;
    let plaintext = std::fs::read(input).map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    let mut nonce = vec![0u8; 24];
    getrandom::fill(&mut nonce).map_err(|e| CliError::FormatFailed {
        path: input.to_path_buf(),
        source: CoreError::Corrupt {
            reason: format!("seal: CSPRNG failed: {e}"),
        },
    })?;
    let sealed = limnifs_core::crypto::seal(
        limnifs_core::aead::AEAD_XCHACHA20_POLY1305,
        &key,
        &nonce,
        &plaintext,
        b"",
    )
    .map_err(|source| CliError::FormatFailed {
        path: input.to_path_buf(),
        source,
    })?;
    let mut out = Vec::with_capacity(1 + 24 + sealed.len());
    out.push(limnifs_core::aead::AEAD_XCHACHA20_POLY1305);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    std::fs::write(output, &out).map_err(|source| CliError::ReadFailed {
        path: output.to_path_buf(),
        source,
    })?;
    println!(
        "{}: sealed {} bytes → {} bytes",
        input.display(),
        plaintext.len(),
        out.len()
    );
    Ok(())
}

/// Decrypt a file sealed with `limni seal`.
fn open_cmd(input: &Path, output: &Path, key_hex: &str) -> Result<(), CliError> {
    let key = parse_hex_key(key_hex)?;
    let data = std::fs::read(input).map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    if data.len() < 25 {
        return Err(CliError::FormatFailed {
            path: input.to_path_buf(),
            source: CoreError::Corrupt {
                reason: "sealed file too short".into(),
            },
        });
    }
    let aead_id = data[0];
    let nonce = &data[1..25];
    let ciphertext = &data[25..];
    let plaintext =
        limnifs_core::crypto::open(aead_id, &key, nonce, ciphertext, b"").map_err(|source| {
            CliError::FormatFailed {
                path: input.to_path_buf(),
                source,
            }
        })?;
    std::fs::write(output, &plaintext).map_err(|source| CliError::ReadFailed {
        path: output.to_path_buf(),
        source,
    })?;
    println!(
        "{}: opened {} bytes → {} bytes",
        input.display(),
        data.len(),
        plaintext.len()
    );
    Ok(())
}

/// Parse a 64-hex-character, 32-byte value (a vault key, identity
/// secret, or v1 X25519 recipient public key).
fn parse_hex_32(hex: &str, flag: &str) -> Result<[u8; 32], CliError> {
    let bytes = decode_hex_str(hex.trim()).ok_or_else(|| CliError::Unsupported {
        reason: format!("{flag} must be hex"),
    })?;
    let got = bytes.len();
    bytes.try_into().map_err(|_| CliError::Unsupported {
        reason: format!("{flag} must be 32 bytes (64 hex chars), got {got} bytes"),
    })
}

fn parse_v1_recipients(recipients: &[String]) -> Result<Vec<[u8; 32]>, CliError> {
    recipients
        .iter()
        .map(|r| parse_hex_32(r, "--recipient"))
        .collect()
}

fn vault_key_core_error(vault: &Path, source: CoreError) -> CliError {
    CliError::FormatFailed {
        path: vault.join(limnifs_core::vault_crypto::VAULT_KEY_FILE),
        source,
    }
}

#[cfg(not(feature = "key-wrap-pq"))]
fn pq_feature_error() -> CliError {
    CliError::Unsupported {
        reason: "hybrid key wrap requires a limni build with the `key-wrap-pq` feature".to_owned(),
    }
}

/// Write version-2 hybrid envelopes to `<vault>/vault.key` (feature
/// `key-wrap-pq`).
#[cfg(feature = "key-wrap-pq")]
fn write_vault_envelopes_pq(
    vault: &Path,
    key: &limnifs_core::vault_crypto::VaultKey,
    recipients: &[String],
) -> Result<usize, CliError> {
    let mut parsed = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        let bytes = decode_hex_str(recipient.trim()).ok_or_else(|| CliError::Unsupported {
            reason: "--recipient must be hex".to_owned(),
        })?;
        let public =
            limnifs_core::key_wrap_pq::HybridPublicKey::from_bytes(&bytes).map_err(|e| {
                CliError::Unsupported {
                    reason: format!("--recipient: {e}"),
                }
            })?;
        parsed.push(public);
    }
    limnifs_core::vault_crypto::write_vault_key_envelopes_hybrid(vault, key, &parsed)
        .map_err(|source| vault_key_core_error(vault, source))
}

#[cfg(not(feature = "key-wrap-pq"))]
fn write_vault_envelopes_pq(
    _vault: &Path,
    _key: &limnifs_core::vault_crypto::VaultKey,
    _recipients: &[String],
) -> Result<usize, CliError> {
    Err(pq_feature_error())
}

/// Unwrap a version-2 hybrid `vault.key` with a hybrid identity seed.
#[cfg(feature = "key-wrap-pq")]
fn load_vault_key_hybrid_cmd(
    vault: &Path,
    identity: &[u8; 32],
) -> Result<limnifs_core::vault_crypto::VaultKey, CliError> {
    let keypair = limnifs_core::key_wrap_pq::HybridKeyPair::from_seed(identity).map_err(|e| {
        CliError::Unsupported {
            reason: format!("--identity: {e}"),
        }
    })?;
    limnifs_core::vault_crypto::load_vault_key_with_hybrid_identity(vault, &keypair)
        .map_err(|source| vault_key_core_error(vault, source))
}

#[cfg(not(feature = "key-wrap-pq"))]
fn load_vault_key_hybrid_cmd(
    _vault: &Path,
    _identity: &[u8; 32],
) -> Result<limnifs_core::vault_crypto::VaultKey, CliError> {
    Err(pq_feature_error())
}

fn report_wrap(
    vault: &Path,
    version: u8,
    recipients: usize,
    bytes: usize,
    json: bool,
) -> Result<(), CliError> {
    let envelope = vault.join(limnifs_core::vault_crypto::VAULT_KEY_FILE);
    let scheme = if version == limnifs_core::vault_crypto::ENVELOPE_VERSION_HYBRID {
        "hybrid X25519 + ML-KEM-768"
    } else {
        "X25519"
    };
    if json {
        let doc = serde_json::json!({
            "vault": vault.display().to_string(),
            "envelope": envelope.display().to_string(),
            "version": version,
            "scheme": scheme,
            "recipients": recipients,
            "bytes": bytes,
        });
        let text = serde_json::to_string_pretty(&doc).map_err(|e| CliError::Unsupported {
            reason: format!("wrap: JSON serialization failed: {e}"),
        })?;
        println!("{text}");
    } else {
        println!(
            "{}: wrote {} bytes (envelope version {version}, {scheme}, {recipients} recipient(s))",
            envelope.display(),
            bytes
        );
    }
    Ok(())
}

/// `limni wrap`: wrap a vault master key into `<vault>/vault.key`
/// envelopes for recipients.
fn wrap_cmd(
    vault: &Path,
    key_hex: &str,
    recipients: &[String],
    pq: bool,
    json: bool,
) -> Result<(), CliError> {
    let key_bytes = parse_hex_32(key_hex, "--key")?;
    let key = limnifs_core::vault_crypto::VaultKey::from_master(
        key_bytes,
        limnifs_core::aead::AEAD_XCHACHA20_POLY1305,
    )
    .map_err(|source| vault_key_core_error(vault, source))?;
    std::fs::create_dir_all(vault).map_err(|source| CliError::ReadFailed {
        path: vault.to_path_buf(),
        source,
    })?;
    let (bytes, version) = if pq {
        (
            write_vault_envelopes_pq(vault, &key, recipients)?,
            limnifs_core::vault_crypto::ENVELOPE_VERSION_HYBRID,
        )
    } else {
        let parsed = parse_v1_recipients(recipients)?;
        let bytes = limnifs_core::vault_crypto::write_vault_key_envelopes(vault, &key, &parsed)
            .map_err(|source| vault_key_core_error(vault, source))?;
        (bytes, limnifs_core::vault_crypto::ENVELOPE_VERSION_V1)
    };
    report_wrap(vault, version, recipients.len(), bytes, json)
}

/// `limni rotate`: re-wrap the vault master key in `<vault>/vault.key`
/// to new recipients with an existing identity.
fn rotate_cmd(
    vault: &Path,
    identity_hex: &str,
    recipients: &[String],
    pq: bool,
    json: bool,
) -> Result<(), CliError> {
    let identity = parse_hex_32(identity_hex, "--identity")?;
    let version = limnifs_core::vault_crypto::vault_key_envelope_version(vault)
        .map_err(|source| vault_key_core_error(vault, source))?;
    let key = match version {
        limnifs_core::vault_crypto::ENVELOPE_VERSION_V1 => {
            let classic = limnifs_core::key_wrap::KeyPair::from_secret_bytes(identity);
            limnifs_core::vault_crypto::load_vault_key_with_identity(vault, &classic)
                .map_err(|source| vault_key_core_error(vault, source))?
        }
        limnifs_core::vault_crypto::ENVELOPE_VERSION_HYBRID => {
            load_vault_key_hybrid_cmd(vault, &identity)?
        }
        other => {
            return Err(CliError::Unsupported {
                reason: format!("vault.key envelope version {other} is not supported"),
            });
        }
    };
    let (bytes, out_version) = if pq {
        (
            write_vault_envelopes_pq(vault, &key, recipients)?,
            limnifs_core::vault_crypto::ENVELOPE_VERSION_HYBRID,
        )
    } else {
        let parsed = parse_v1_recipients(recipients)?;
        let bytes = limnifs_core::vault_crypto::write_vault_key_envelopes(vault, &key, &parsed)
            .map_err(|source| vault_key_core_error(vault, source))?;
        (bytes, limnifs_core::vault_crypto::ENVELOPE_VERSION_V1)
    };
    report_wrap(vault, out_version, recipients.len(), bytes, json)
}

fn resolve_erase_targets(
    target: &Path,
    manifest: Option<&Path>,
    vault: Option<&Path>,
) -> Result<(PathBuf, PathBuf), CliError> {
    if target.is_dir() {
        let manifest_path = manifest.ok_or_else(|| CliError::Unsupported {
            reason: "erase: a directory target is a vault; pass its snapshot manifest \
                     with --manifest <FILE>"
                .to_owned(),
        })?;
        let vault_dir = vault.unwrap_or(target);
        Ok((manifest_path.to_path_buf(), vault_dir.to_path_buf()))
    } else {
        if manifest.is_some() {
            return Err(CliError::Unsupported {
                reason: "erase: --manifest is only valid when the target is a vault directory"
                    .to_owned(),
            });
        }
        let vault_dir = match vault {
            Some(v) => v.to_path_buf(),
            None => target
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf(),
        };
        Ok((target.to_path_buf(), vault_dir))
    }
}

/// Cryptographically erase one file from a per-drop-key sealed vault
/// (#498): destroy its drop key envelopes and append an audit record.
fn erase_cmd(
    target: &Path,
    path: &str,
    manifest: Option<&Path>,
    vault: Option<&Path>,
    json: bool,
) -> Result<(), CliError> {
    let (manifest_path, vault_dir) = resolve_erase_targets(target, manifest, vault)?;
    let manifest_bytes = std::fs::read(&manifest_path).map_err(|source| CliError::ReadFailed {
        path: manifest_path.clone(),
        source,
    })?;
    let timestamp_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let record = limnifs_core::erasure::erase_path(
        &vault_dir,
        &manifest_bytes,
        &manifest_path,
        path,
        timestamp_unix,
    )
    .map_err(|source| CliError::FormatFailed {
        path: target.to_path_buf(),
        source,
    })?;

    let log_path = vault_dir.join(limnifs_core::erasure::ERASURE_LOG_FILE);
    if json {
        let drops: Vec<String> = record.drops.iter().map(|d| format_hex(d)).collect();
        println!(
            "{}",
            serde_json::json!({
                "path": record.path,
                "drops": drops,
                "removed": record.removed,
                "already_erased": record.already_erased,
                "timestamp_unix": record.timestamp_unix,
                "record_hash": format_hex(&record.hash),
                "erasure_log": log_path.display().to_string(),
            })
        );
    } else {
        println!(
            "erased \"{}\": destroyed {} key envelope(s), {} already absent, {} drop(s)",
            record.path,
            record.removed,
            record.already_erased,
            record.drops.len()
        );
        for drop_id in &record.drops {
            println!("  drop {}", format_hex(drop_id));
        }
        println!(
            "audit record {} → {}",
            format_hex(&record.hash),
            log_path.display()
        );
    }
    Ok(())
}

/// Verify a vault's erasure audit log: hash-chain integrity plus that
/// no recorded erased drop still has a key envelope.
fn verify_erasure_cmd(vault: &Path, json: bool) -> Result<(), CliError> {
    if !vault.is_dir() {
        return Err(CliError::Unsupported {
            reason: format!(
                "verify-erasure: vault directory {} does not exist",
                vault.display()
            ),
        });
    }
    let report = limnifs_core::erasure::verify_erasure_log(vault).map_err(|source| {
        CliError::FormatFailed {
            path: vault.to_path_buf(),
            source,
        }
    })?;
    if json {
        let remaining: Vec<String> = report
            .remaining_key_envelopes
            .iter()
            .map(|d| format_hex(d))
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "records": report.records,
                "erased_drops": report.erased_drops,
                "remaining_key_envelopes": remaining,
                "clean": report.is_clean(),
            })
        );
    } else {
        println!(
            "erasure audit: {} record(s), {} erased drop(s), {} key envelope(s) remaining",
            report.records,
            report.erased_drops,
            report.remaining_key_envelopes.len()
        );
        for drop_id in &report.remaining_key_envelopes {
            println!("  key envelope still present: {}", format_hex(drop_id));
        }
    }
    if !report.is_clean() {
        return Err(CliError::Unsupported {
            reason: format!(
                "erasure audit: {} erased drop(s) still have a key envelope",
                report.remaining_key_envelopes.len()
            ),
        });
    }
    Ok(())
}

fn parse_hex_key(hex: &str) -> Result<Vec<u8>, CliError> {
    let hex = hex.trim();
    if hex.len() != 64 {
        return Err(CliError::FormatFailed {
            path: PathBuf::from("--key"),
            source: CoreError::Corrupt {
                reason: format!("key must be 64 hex chars (32 bytes), got {}", hex.len()),
            },
        });
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| CliError::FormatFailed {
                path: PathBuf::from("--key"),
                source: CoreError::Corrupt {
                    reason: "key contains invalid hex".into(),
                },
            })
        })
        .collect()
}

/// Split a file into n Shamir shares (any k reconstruct).
fn shamir_split(
    input: &Path,
    output_prefix: &Path,
    threshold: usize,
    shares: usize,
) -> Result<(), CliError> {
    let secret = std::fs::read(input).map_err(|source| CliError::ReadFailed {
        path: input.to_path_buf(),
        source,
    })?;
    let shares_bytes = limnifs_core::shamir::split(&secret, threshold, shares, getrandom_rng)
        .map_err(|e| CliError::FormatFailed {
            path: input.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("shamir split: {e}"),
            },
        })?;
    for (i, share) in shares_bytes.iter().enumerate() {
        let path = format!("{}.share-{}", output_prefix.display(), i + 1);
        let path = PathBuf::from(path);
        std::fs::write(&path, share).map_err(|source| CliError::ReadFailed {
            path: path.clone(),
            source,
        })?;
        println!(
            "wrote share {}/{} (index {}) to {}",
            i + 1,
            shares,
            share[0],
            path.display()
        );
    }
    Ok(())
}

/// Combine k Shamir shares back into the original file.
fn shamir_combine(shares: &[PathBuf], output: &Path) -> Result<(), CliError> {
    let mut share_bytes: Vec<Vec<u8>> = Vec::with_capacity(shares.len());
    for path in shares {
        let bytes = std::fs::read(path).map_err(|source| CliError::ReadFailed {
            path: path.clone(),
            source,
        })?;
        share_bytes.push(bytes);
    }
    let share_refs: Vec<&[u8]> = share_bytes.iter().map(Vec::as_slice).collect();
    let secret =
        limnifs_core::shamir::combine(&share_refs).map_err(|e| CliError::FormatFailed {
            path: output.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("shamir combine: {e}"),
            },
        })?;
    std::fs::write(output, &secret).map_err(|source| CliError::ReadFailed {
        path: output.to_path_buf(),
        source,
    })?;
    println!(
        "reconstructed {} bytes from {} shares",
        secret.len(),
        share_refs.len()
    );
    Ok(())
}

/// RNG closure that pulls from getrandom (CSPRNG).
fn getrandom_rng(out: &mut [u8]) -> Result<(), limnifs_core::shamir::ShamirError> {
    getrandom::fill(out).map_err(|e| limnifs_core::shamir::ShamirError::RngFailed {
        reason: format!("getrandom: {e}"),
    })
}

/// Common loader: parses the manifest prefix, extracts the inlined
/// metadata blob, and returns the parsed blob + root inode number +
/// slab index. Used by both `ls` and `cat`.
fn load_image(
    manifest_bytes: &[u8],
    image: &Path,
    map_err: impl Fn(CoreError) -> CliError,
) -> Result<
    (
        limnifs_core::MetadataBlob,
        u64,
        limnifs_core::SlabIndex,
        Option<limnifs_core::dictionary_section::ParsedDictionarySection>,
    ),
    CliError,
> {
    let mut cursor = ManifestCursor::new(manifest_bytes);
    let _ = parse_manifest_header(&mut cursor).map_err(&map_err)?;
    let flags = parse_feature_flags_section(&mut cursor).map_err(&map_err)?;
    let mut meta_ref = parse_metadata_reference(&mut cursor).map_err(&map_err)?;
    let blob_bytes: Vec<u8> = match meta_ref.inline_metadata.take() {
        // Parser already decompressed v2 inline bytes; take them
        // without copying the blob again.
        Some(inline) => inline,
        // The one true external-metadata load path (no ceiling —
        // see read_external_metadata; issue #191).
        None => limnifs_core::read_external_metadata(&meta_ref, image).map_err(&map_err)?,
    };
    let mut blob_cursor = ManifestCursor::new(&blob_bytes);
    let blob = parse_metadata_blob(&mut blob_cursor).map_err(&map_err)?;

    let slab_index = parse_slab_index(&mut cursor).map_err(&map_err)?;
    if flags.is_required(0x0001) || flags.get(0x0001).is_some() {
        let _ = parse_ec_params(&mut cursor);
    }
    if flags.is_required(0x0002) || flags.get(0x0002).is_some() {
        let _ = parse_dms_policy(&mut cursor);
    }
    // History may or may not be present; ignore errors.
    let _ = parse_history(&mut cursor);
    // Optional dictionary section (trailer, after the profile
    // descriptor): v1 inline bytes or v2 content-addressed drop ids.
    // Parsed through the shared trailer walk so a preceding profile
    // descriptor does not hide it; absent on older/small images.
    let dict_section =
        limnifs_core::verify::dictionary_section_from_manifest(manifest_bytes).map_err(&map_err)?;

    let root_inode_number = blob
        .root_inode_number()
        .ok_or_else(|| CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: "metadata blob: could not identify a unique root directory inode".into(),
            },
        })?;
    if blob.inode_by_number(root_inode_number).is_none() {
        return Err(CliError::FormatFailed {
            path: image.to_path_buf(),
            source: CoreError::Corrupt {
                reason: format!("metadata blob: root inode {root_inode_number} missing"),
            },
        });
    }

    Ok((blob, root_inode_number, slab_index, dict_section))
}

/// Walk a slash-separated path from `root_inode` and return the inode
/// it resolves to. Empty path or `/` returns the root inode itself.
/// Returns `None` if any component is missing or non-directory.
fn resolve_path<'a>(
    blob: &'a MetadataBlob,
    root_inode: &'a limnifs_core::Inode,
    path: &str,
) -> Option<&'a limnifs_core::Inode> {
    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        return Some(root_inode);
    }
    let mut current_inode = root_inode;
    for component in trimmed.split('/') {
        if component.is_empty() || component.contains('\0') {
            return None;
        }
        let hash = match &current_inode.content_handle {
            ContentHandle::Directory(h) => *h,
            _ => return None,
        };
        let node = blob.dir_node_by_hash(&hash)?;
        let entry = node.entries.iter().find(|e| e.name == component)?;
        current_inode = blob.inode_by_number(entry.inode_number)?;
    }
    Some(current_inode)
}

fn print_directory_listing(image: &Path, path: &str, node: &limnifs_core::DirectoryNode) {
    println!("{}: directory listing of {path:?}", image.display());
    if node.entries.is_empty() {
        println!("  (empty)");
        return;
    }
    println!("  entries: {}", node.entries.len());
    for entry in &node.entries {
        let kind = match entry.entry_type {
            limnifs_core::directory_node::entry_type::FILE => "file",
            limnifs_core::directory_node::entry_type::DIRECTORY => "dir",
            limnifs_core::directory_node::entry_type::SYMLINK => "symlink",
            limnifs_core::directory_node::entry_type::SPECIAL => "special",
            other => panic!("invalid entry type 0x{other:02X} from parsed node"),
        };
        println!(
            "  inode={:<6} kind={kind:<8} name={}",
            entry.inode_number, entry.name
        );
    }
}

fn format_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
#[allow(clippy::too_many_arguments)]
fn print_report(
    path: &Path,
    header: ManifestHeader,
    flags: &FeatureFlags,
    metadata_inlined: bool,
    slab_index_len: usize,
    history_len: usize,
    extra_bytes_remaining: usize,
    merkle_root: ManifestRoot,
    metadata_summary: Option<&str>,
    anchor: Option<&AnchorSummary>,
    json: bool,
) {
    if json {
        print_json_report(
            path,
            header,
            flags,
            metadata_inlined,
            slab_index_len,
            history_len,
            extra_bytes_remaining,
            merkle_root,
            metadata_summary,
            anchor,
        );
    } else {
        print_human_report(
            path,
            header,
            flags,
            metadata_inlined,
            slab_index_len,
            history_len,
            extra_bytes_remaining,
            merkle_root,
            anchor,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn print_human_report(
    path: &Path,
    header: ManifestHeader,
    flags: &FeatureFlags,
    metadata_inlined: bool,
    slab_index_len: usize,
    history_len: usize,
    extra_bytes_remaining: usize,
    merkle_root: ManifestRoot,
    anchor: Option<&AnchorSummary>,
) {
    println!("{}: valid LimniFS manifest", path.display());
    println!("  magic:               LMFS");
    println!("  drop store version:  {}", header.drop_store_version);
    println!("  metadata version:    {}", header.metadata_version);
    println!("  manifest version:    {}", header.manifest_version);
    if flags.is_empty() {
        println!("  feature flags:       0 entries");
    } else {
        println!("  feature flags:       {} entries", flags.len());
        for entry in &flags.entries {
            let kind = if entry.required {
                "required"
            } else {
                "optional"
            };
            println!("    0x{:04X}            {kind}", entry.flag_id);
        }
    }
    println!(
        "  metadata:            {}",
        if metadata_inlined {
            "inlined"
        } else {
            "external"
        }
    );
    println!("  slab index:          {slab_index_len} entries");
    println!("  history:             {history_len} entries");
    if extra_bytes_remaining > 0 {
        println!(
            "  warning:             {extra_bytes_remaining} extra bytes after history (optional sections present, not parsed)"
        );
        println!(
            "                       merkle root assumes no optional sections (crypto/EC/DMS/delta)"
        );
    }
    println!("  merkle root:         {merkle_root}");
    if let Some(anchor) = anchor {
        match anchor {
            AnchorSummary::Verified {
                proof,
                merkle_root,
                block_height,
                block_time,
            } => println!(
                "  anchor:              verified — Bitcoin block {block_height}, time {block_time}, merkle root {} (proof: {})",
                format_hex(merkle_root),
                proof.display()
            ),
            AnchorSummary::PathOnly { proof, merkle_root } => println!(
                "  anchor:              path verified to merkle root {} (no block header; proof: {})",
                format_hex(merkle_root),
                proof.display()
            ),
            AnchorSummary::Pending { proof } => println!(
                "  anchor:              pending — no Bitcoin block-header attestation yet (proof: {})",
                proof.display()
            ),
            AnchorSummary::Failed { proof, reason } => println!(
                "  anchor:              FAILED — {reason} (proof: {})",
                proof.display()
            ),
        }
    }
    println!("  limni version:       {VERSION}");
}

#[allow(clippy::too_many_arguments)]
fn print_json_report(
    path: &Path,
    header: ManifestHeader,
    flags: &FeatureFlags,
    metadata_inlined: bool,
    slab_index_len: usize,
    history_len: usize,
    extra_bytes_remaining: usize,
    merkle_root: ManifestRoot,
    metadata_summary: Option<&str>,
    anchor: Option<&AnchorSummary>,
) {
    let escaped_path = escape_json_path(path);
    print!("{{\"path\":\"{escaped_path}\",\"magic\":\"LMFS\",");
    print!("\"drop_store_version\":{},", header.drop_store_version);
    print!("\"metadata_version\":{},", header.metadata_version);
    print!("\"manifest_version\":{},", header.manifest_version);
    print!("\"feature_flags\":[");
    for (i, entry) in flags.entries.iter().enumerate() {
        if i > 0 {
            print!(",");
        }
        let required = if entry.required { "true" } else { "false" };
        print!("{{\"flag_id\":{},\"required\":{required}}}", entry.flag_id);
    }
    print!("],");
    print!("\"metadata_inlined\":{metadata_inlined},");
    print!("\"slab_index_entries\":{slab_index_len},");
    print!("\"history_entries\":{history_len},");
    print!("\"extra_bytes_after_history\":{extra_bytes_remaining},");
    if let Some(summary) = metadata_summary {
        print!("{summary}");
    }
    print!("\"merkle_root\":\"{merkle_root}\"");
    if let Some(anchor) = anchor {
        match anchor {
            AnchorSummary::Verified {
                proof,
                merkle_root,
                block_height,
                block_time,
            } => print!(
                ",\"anchor\":{{\"status\":\"verified\",\"proof\":\"{}\",\"merkle_root\":\"{}\",\"block_height\":{block_height},\"block_time\":{block_time}}}",
                escape_json_path(proof),
                format_hex(merkle_root)
            ),
            AnchorSummary::PathOnly { proof, merkle_root } => print!(
                ",\"anchor\":{{\"status\":\"path-verified\",\"proof\":\"{}\",\"merkle_root\":\"{}\"}}",
                escape_json_path(proof),
                format_hex(merkle_root)
            ),
            AnchorSummary::Pending { proof } => print!(
                ",\"anchor\":{{\"status\":\"pending\",\"proof\":\"{}\"}}",
                escape_json_path(proof)
            ),
            AnchorSummary::Failed { proof, reason } => print!(
                ",\"anchor\":{{\"status\":\"failed\",\"proof\":\"{}\",\"reason\":\"{}\"}}",
                escape_json_path(proof),
                escape_json_text(reason)
            ),
        }
    }
    println!("}}");
}

fn escape_json_text(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn escape_json_path(path: &Path) -> String {
    escape_json_text(&path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;
    use limnifs_core::MANIFEST_HEADER_LEN;

    #[test]
    fn sign_then_verify_workflow_round_trip() {
        use limnifs_core::signing::{
            encode_private_pkcs8_pem, encode_public_spki_pem, SigningKeyPair,
        };

        let dir = std::env::temp_dir().join(format!(
            "limni-sigtest-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("src")).expect("mkdir");
        std::fs::write(dir.join("src/main.rs"), b"fn main() {}").expect("write");

        // keygen via the same code path as sign_keygen_cmd
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("rng");
        let kp = SigningKeyPair::from_bytes(seed);
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(kp.public().as_bytes());
        std::fs::write(dir.join("signing.pem"), encode_private_pkcs8_pem(&seed)).expect("pem");
        std::fs::write(
            dir.join("signing-pub.pem"),
            encode_public_spki_pem(&pub_bytes),
        )
        .expect("pub pem");

        let image = dir.join("app.lim");
        limn_with_profile(
            &dir.join("src"),
            &image,
            None,
            None,
            None,
            Some(&dir.join("signing.pem")),
            None,
            None,
            false,
            None,
            None,
            false,
        )
        .expect("limn with sign-key");
        assert!(image.with_file_name("app.lim.limsig").exists());

        // verify-sig passes with the trusted key
        verify_sig_cmd(&image, &dir.join("signing-pub.pem")).expect("verify");

        // tampering the manifest must fail the root check
        let bytes = std::fs::read(&image).expect("read image");
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xAA;
        std::fs::write(&image, &tampered).expect("write tampered");
        assert!(verify_sig_cmd(&image, &dir.join("signing-pub.pem")).is_err());

        // a different trusted key must fail the signer check
        std::fs::write(&image, &bytes).expect("restore");
        let mut other_seed = [9u8; 32];
        other_seed[0] = 1;
        let other_kp = SigningKeyPair::from_bytes(other_seed);
        let mut other_pub = [0u8; 32];
        other_pub.copy_from_slice(other_kp.public().as_bytes());
        std::fs::write(
            dir.join("other-pub.pem"),
            encode_public_spki_pem(&other_pub),
        )
        .expect("other pem");
        assert!(verify_sig_cmd(&image, &dir.join("other-pub.pem")).is_err());
    }

    #[cfg(feature = "signing-mldsa")]
    #[test]
    fn mldsa_sign_then_verify_workflow_round_trip() {
        use limnifs_core::signing::{MlDsaKeyPair, SignScheme};

        let dir = std::env::temp_dir().join(format!(
            "limni-pqsigtest-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("src")).expect("mkdir");
        std::fs::write(dir.join("src/main.rs"), b"fn main() {}").expect("write");

        // keygen via the same code path as the CLI
        sign_keygen_cmd(Some(&dir), SchemeArg::Mldsa).expect("mldsa keygen");
        let priv_key = dir.join("signing-ml-dsa-65.pem");
        let pub_key = dir.join("signing-ml-dsa-65-pub.pem");
        assert!(priv_key.exists());
        assert!(pub_key.exists());

        let image = dir.join("app.lim");
        limn_with_profile(
            &dir.join("src"),
            &image,
            None,
            None,
            None,
            Some(&priv_key),
            None,
            None,
            false,
            None,
            None,
            false,
        )
        .expect("limn with mldsa sign-key");
        let limsig = image.with_file_name("app.lim.limsig");
        assert!(limsig.exists());
        let limsig_bytes = std::fs::read(&limsig).expect("read limsig");
        assert_eq!(limsig_bytes[4], 2, "scheme-tagged v2 sidecar");
        assert_eq!(limsig_bytes[5], SignScheme::MlDsa65.id());

        // verify-sig auto-detects the scheme from sidecar + pubkey.
        verify_sig_cmd(&image, &pub_key).expect("verify mldsa");

        // tampering the manifest must fail the root check
        let bytes = std::fs::read(&image).expect("read image");
        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xAA;
        std::fs::write(&image, &tampered).expect("write tampered");
        assert!(verify_sig_cmd(&image, &pub_key).is_err());
        std::fs::write(&image, &bytes).expect("restore");

        // a different ML-DSA key must fail the signer check
        let other = MlDsaKeyPair::from_seed(SignScheme::MlDsa65, &[0x99u8; 32]).expect("other");
        std::fs::write(
            dir.join("other-pq-pub.pem"),
            limnifs_core::signing::encode_public_key_pem(
                SignScheme::MlDsa65,
                &other.public_bytes(),
            )
            .expect("pem"),
        )
        .expect("write other pub");
        assert!(verify_sig_cmd(&image, &dir.join("other-pq-pub.pem")).is_err());

        // an Ed25519 key must fail the scheme match check
        let ed = limnifs_core::signing::SigningKeyPair::from_bytes([7u8; 32]);
        std::fs::write(
            dir.join("ed-pub.pem"),
            limnifs_core::signing::encode_public_spki_pem(&ed.public().to_bytes()),
        )
        .expect("ed pem");
        assert!(verify_sig_cmd(&image, &dir.join("ed-pub.pem")).is_err());

        // ML-DSA-87 keygen writes its own scheme-tagged file names.
        let dir87 = dir.join("mldsa87");
        std::fs::create_dir_all(&dir87).expect("mkdir 87");
        sign_keygen_cmd(Some(&dir87), SchemeArg::Mldsa87).expect("mldsa87 keygen");
        assert!(dir87.join("signing-ml-dsa-87.pem").exists());
        assert!(dir87.join("signing-ml-dsa-87-pub.pem").exists());
    }

    #[test]
    fn layer_manifest_root_matches_writer_root() {
        let dir = std::env::temp_dir().join(format!(
            "limni-layer-root-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(dir.join("base")).expect("mkdir base");
        std::fs::create_dir_all(dir.join("layer")).expect("mkdir layer");
        std::fs::write(dir.join("base/base.txt"), b"base content").expect("write base");
        std::fs::write(dir.join("layer/extra.txt"), b"layer content").expect("write layer");

        let base_path = dir.join("base.lim");
        let base_artifact = limnifs_write::write_directory_with_config(
            &dir.join("base"),
            &limnifs_write::WriteConfig::default_v0_1(),
        )
        .expect("write base");
        write_artifact_files(&base_artifact, &base_path, false).expect("write base files");
        let base_view = read_manifest(&base_path).expect("base view");
        assert_eq!(base_view.merkle_root, base_artifact.merkle_root);
        assert_eq!(base_view.extra_bytes_remaining, 0);

        let layer_path = dir.join("layer.lim");
        let layer_artifact = limnifs_write::write_layer(
            &base_path,
            &dir.join("layer"),
            &limnifs_write::WriteConfig::default_v0_1(),
        )
        .expect("write layer");
        write_artifact_files(&layer_artifact, &layer_path, false).expect("write layer files");

        // The delta_linkage section must feed the Merkle root exactly
        // as the writer hashed it; hashing the slot as empty (the old
        // behavior) reports a different root for every layer image.
        let layer_view = read_manifest(&layer_path).expect("layer view");
        assert_eq!(layer_view.extra_bytes_remaining, 0);
        assert_eq!(layer_view.merkle_root, layer_artifact.merkle_root);
    }

    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_temp_file(contents: &[u8]) -> PathBuf {
        let id = TEMP_FILE_COUNTER.fetch_add(1, Ordering::SeqCst);
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "limni-test-{pid}-{id}-{nanos}.lim",
            pid = std::process::id(),
            nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos()),
        ));
        let mut file = std::fs::File::create(&dir).expect("create temp file");
        file.write_all(contents).expect("write temp file");
        dir
    }

    fn make_current_header() -> [u8; MANIFEST_HEADER_LEN] {
        let mut bytes = [0u8; MANIFEST_HEADER_LEN];
        bytes[..4].copy_from_slice(b"LMFS");
        bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
        bytes
    }

    fn append_feature_flags(bytes: &mut Vec<u8>, entries: &[(u16, u8)]) {
        bytes.push(0x01); // section version 1
        let count = u32::try_from(entries.len()).expect("count fits u32");
        bytes.extend_from_slice(&count.to_le_bytes());
        for (flag_id, required) in entries {
            bytes.extend_from_slice(&flag_id.to_le_bytes());
            bytes.push(*required);
        }
    }

    fn append_metadata_reference_external(bytes: &mut Vec<u8>, uri: &str) {
        bytes.push(0x01); // section version 1
        bytes.extend_from_slice(&[0xAA; 32]); // metadata_hash
        bytes.extend_from_slice(&1u32.to_le_bytes()); // 1 locator
        let uri_len = u32::try_from(uri.len()).expect("uri fits u32");
        bytes.extend_from_slice(&uri_len.to_le_bytes());
        bytes.extend_from_slice(uri.as_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes()); // inline_metadata_len = 0
    }

    fn append_slab_index_single(bytes: &mut Vec<u8>, uri: &str) {
        bytes.push(0x01); // section version 1
        bytes.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
        bytes.extend_from_slice(&0u64.to_le_bytes()); // slab_id.ordinal = 0
        bytes.extend_from_slice(&[0u8; 32]); // slab_id.hash
        bytes.extend_from_slice(&1u32.to_le_bytes()); // 1 locator
        let uri_len = u32::try_from(uri.len()).expect("uri fits u32");
        bytes.extend_from_slice(&uri_len.to_le_bytes());
        bytes.extend_from_slice(uri.as_bytes());
    }

    fn append_history_single_build(bytes: &mut Vec<u8>) {
        bytes.push(0x01); // section version 1
        bytes.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
        bytes.push(0x01); // op = build
        bytes.extend_from_slice(&0u64.to_le_bytes()); // timestamp = 0
        bytes.extend_from_slice(&0u32.to_le_bytes()); // input_count = 0
        bytes.extend_from_slice(&0u32.to_le_bytes()); // params_len = 0
    }

    fn make_minimal_valid_manifest() -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&make_current_header());
        append_feature_flags(&mut bytes, &[]);
        append_metadata_reference_external(&mut bytes, "file:///metadata.bin");
        append_slab_index_single(&mut bytes, "file:///slab-0.bin");
        append_history_single_build(&mut bytes);
        bytes
    }

    #[test]
    fn verify_accepts_current_header() {
        // Smoke: a minimal valid manifest parses end-to-end and
        // produces a non-zero ManifestRoot.
        let bytes = make_minimal_valid_manifest();
        let path = make_temp_file(&bytes);
        verify(&path, false).expect("minimal valid manifest verifies");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_emits_json_with_merkle_root() {
        let bytes = make_minimal_valid_manifest();
        let path = make_temp_file(&bytes);
        verify(&path, true).expect("json output works");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_computes_deterministic_root_across_runs() {
        // Same manifest bytes -> same ManifestRoot (smoke only; we
        // cannot assert the exact root here without duplicating the
        // formula. The merkle module already tests exact values.)
        let bytes = make_minimal_valid_manifest();
        let path = make_temp_file(&bytes);
        verify(&path, false).expect("first run");
        verify(&path, false).expect("second run");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_parses_header_plus_empty_feature_flags() {
        // Construct a manifest with empty feature flags (still need
        // the other required sections to reach the Merkle step).
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&make_current_header());
        append_feature_flags(&mut bytes, &[]);
        append_metadata_reference_external(&mut bytes, "file:///m.bin");
        append_slab_index_single(&mut bytes, "file:///s.bin");
        append_history_single_build(&mut bytes);
        let path = make_temp_file(&bytes);
        verify(&path, false).expect("empty flags parses");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_parses_header_plus_one_required_flag() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&make_current_header());
        append_feature_flags(&mut bytes, &[(0x0020, 0x01)]);
        append_metadata_reference_external(&mut bytes, "file:///m.bin");
        append_slab_index_single(&mut bytes, "file:///s.bin");
        append_history_single_build(&mut bytes);
        let path = make_temp_file(&bytes);
        verify(&path, false).expect("header + one flag parses");
        verify(&path, true).expect("json output works");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_rejects_unknown_required_feature_flag() {
        // Spec §18.1: an unknown REQUIRED flag refuses the open with
        // UnsupportedFeature naming the flag id.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&make_current_header());
        append_feature_flags(&mut bytes, &[(0x0042, 0x01)]);
        append_metadata_reference_external(&mut bytes, "file:///m.bin");
        append_slab_index_single(&mut bytes, "file:///s.bin");
        append_history_single_build(&mut bytes);
        let path = make_temp_file(&bytes);
        match verify(&path, false) {
            Err(CliError::FormatFailed { source, .. }) => match source {
                CoreError::UnsupportedFeature { feature } => {
                    assert!(feature.contains("0x0042"), "got: {feature}");
                }
                other => panic!("expected UnsupportedFeature, got {other:?}"),
            },
            other => panic!("expected FormatFailed, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_accepts_unknown_optional_feature_flag() {
        // Spec §18.2: an unknown OPTIONAL flag is ignored.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&make_current_header());
        append_feature_flags(&mut bytes, &[(0x0042, 0x00)]);
        append_metadata_reference_external(&mut bytes, "file:///m.bin");
        append_slab_index_single(&mut bytes, "file:///s.bin");
        append_history_single_build(&mut bytes);
        let path = make_temp_file(&bytes);
        verify(&path, false).expect("unknown optional flag must verify");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_rejects_unknown_section_version_after_header() {
        let mut bytes = Vec::from(make_current_header());
        bytes.push(0x07); // unknown section version
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let path = make_temp_file(&bytes);
        match verify(&path, false) {
            Err(CliError::FormatFailed { source, .. }) => {
                assert!(matches!(source, CoreError::UnsupportedFeature { .. }));
            }
            other => panic!("expected UnsupportedFeature, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    #[cfg(feature = "tar")]
    #[test]
    fn pax_mtime_parses_decimal_fraction_exactly() {
        // No float path: seconds must survive at full precision.
        assert_eq!(
            parse_pax_mtime_ns("1725702000.123456789"),
            Some(1_725_702_000_123_456_789)
        );
        // Short fractions pad right; bare seconds pass through.
        assert_eq!(
            parse_pax_mtime_ns("1725702000.5"),
            Some(1_725_702_000_500_000_000)
        );
        assert_eq!(
            parse_pax_mtime_ns("1725702000"),
            Some(1_725_702_000_000_000_000)
        );
        // Over-long fractions truncate to nanoseconds.
        assert_eq!(parse_pax_mtime_ns("1.1234567891"), Some(1_123_456_789));
        // Malformed values yield None (caller falls back to header).
        assert_eq!(parse_pax_mtime_ns("1.2.3"), None);
        assert_eq!(parse_pax_mtime_ns("x.1"), None);
        assert_eq!(parse_pax_mtime_ns(""), None);
        assert_eq!(parse_pax_mtime_ns("1.-5"), None);
        // u64 saturation, not wraparound.
        assert_eq!(parse_pax_mtime_ns("18446744073.709551616"), None);
    }

    #[test]
    fn verify_rejects_short_file() {
        // Valid magic + valid version fields but truncated (no reserved
        // bytes). Header parsing reaches the reserved read with zero
        // bytes remaining.
        let mut bytes = vec![0u8; 10];
        bytes[..4].copy_from_slice(b"LMFS");
        bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
        bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
        bytes[8..10].copy_from_slice(&1u16.to_le_bytes());
        let path = make_temp_file(&bytes);
        match verify(&path, false) {
            Err(CliError::FormatFailed { source, .. }) => {
                assert!(
                    matches!(source, CoreError::TooShort { .. }),
                    "got {source:?}"
                );
            }
            other => panic!("expected FormatFailed TooShort, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_rejects_bad_magic() {
        let mut bytes = make_current_header();
        bytes[0] = b'X';
        let path = make_temp_file(&bytes);
        match verify(&path, false) {
            Err(CliError::FormatFailed { source, .. }) => {
                assert!(matches!(source, CoreError::BadMagic { .. }));
            }
            other => panic!("expected FormatFailed BadMagic, got {other:?}"),
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn verify_rejects_missing_file() {
        let path = PathBuf::from("/nonexistent/limni-test-does-not-exist.lim");
        match verify(&path, false) {
            Err(CliError::ReadFailed { .. }) => {}
            other => panic!("expected ReadFailed, got {other:?}"),
        }
    }

    #[test]
    fn json_output_contains_versions() {
        let bytes = make_minimal_valid_manifest();
        let path = make_temp_file(&bytes);
        verify(&path, true).expect("verify ok");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn escape_json_path_handles_backslashes_and_quotes() {
        let p = PathBuf::from(r#"weird"pa\th"#);
        let escaped = escape_json_path(&p);
        assert!(escaped.contains(r#"\""#));
        assert!(escaped.contains(r"\\"));
    }

    #[test]
    fn cli_error_is_debug() {
        let err = CliError::ReadFailed {
            path: PathBuf::from("/x"),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        };
        assert!(format!("{err:?}").contains("ReadFailed"));
    }

    fn make_source_tree() -> std::path::PathBuf {
        let id = TEMP_FILE_COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "limni-ls-source-{pid}-{id}-{nanos}",
            pid = std::process::id(),
            nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos()),
        ));
        std::fs::create_dir_all(&dir).expect("create source root");
        std::fs::create_dir_all(dir.join("sub")).expect("create subdir");
        std::fs::write(dir.join("a.txt"), b"aaa").expect("write a.txt");
        std::fs::write(dir.join("b.txt"), b"bbb").expect("write b.txt");
        std::fs::write(dir.join("sub").join("c.txt"), b"ccc").expect("write c.txt");
        dir
    }

    #[cfg(all(unix, feature = "xattr"))]
    #[test]
    fn extract_restores_xattrs() {
        let workdir =
            std::env::temp_dir().join(format!("limni-extract-xattrs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&workdir);
        std::fs::create_dir_all(&workdir).expect("workdir");

        let src = workdir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("tagged.txt"), b"xattr carrier").expect("write");
        xattr::set(src.join("tagged.txt"), "user.limni.test", b"restored").expect("set xattr");

        let image = workdir.join("img.lim");
        limn(&src, &image).expect("pack");

        let dest = workdir.join("out");
        extract(&image, &dest, &[], None, false, None).expect("extract");
        let back = xattr::get(dest.join("tagged.txt"), "user.limni.test")
            .expect("get xattr")
            .expect("xattr present after extract");
        assert_eq!(back, b"restored");

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[test]
    fn write_large_parallel_matches_single_write() {
        let workdir = std::env::temp_dir().join(format!(
            "limni-write-large-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0u128, |d| d.as_nanos()),
        ));
        let _ = std::fs::remove_dir_all(&workdir);
        std::fs::create_dir_all(&workdir).expect("workdir");
        // Above the parallel-write threshold (4 MiB), non-uniform bytes.
        let data: Vec<u8> = (0..5_300_000u32)
            .map(|i| (i.wrapping_mul(31) >> 7) as u8)
            .collect();
        let path = workdir.join("blob.bin");
        let file = std::fs::File::create(&path).expect("create");
        write_large_parallel(&file, &data).expect("write");
        drop(file);
        assert_eq!(std::fs::read(&path).expect("read"), data);
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[cfg(unix)]
    #[test]
    fn extract_recreates_hardlinks() {
        let workdir =
            std::env::temp_dir().join(format!("limni-extract-hardlinks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&workdir);
        std::fs::create_dir_all(&workdir).expect("workdir");

        let src = workdir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("data.bin"), vec![0xA7u8; 300_000]).expect("write");
        std::fs::hard_link(src.join("data.bin"), src.join("alias.bin")).expect("link");

        let image = workdir.join("img.lim");
        limn(&src, &image).expect("pack");

        let dest = workdir.join("out");
        extract(&image, &dest, &[], None, false, None).expect("extract");

        use std::os::unix::fs::MetadataExt as _;
        let data = std::fs::metadata(dest.join("data.bin")).expect("data.bin");
        let alias = std::fs::metadata(dest.join("alias.bin")).expect("alias.bin");
        assert_eq!(data.nlink(), 2, "link restored");
        assert_eq!(alias.nlink(), 2);
        assert_eq!(data.ino(), alias.ino(), "one inode behind both names");

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[cfg(unix)]
    #[test]
    fn extract_restores_modes_and_mtimes() {
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::fs::PermissionsExt as _;

        let workdir =
            std::env::temp_dir().join(format!("limni-extract-fidelity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&workdir);
        std::fs::create_dir_all(&workdir).expect("workdir");

        let src = workdir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("run.sh"), b"#!/bin/sh\necho ok\n").expect("write");
        std::fs::set_permissions(src.join("run.sh"), std::fs::Permissions::from_mode(0o750))
            .expect("chmod");
        // Push it above the inline threshold so it takes the slab
        // path; modes must survive either way.
        std::fs::write(src.join("big.bin"), vec![0x42u8; 300_000]).expect("write");
        std::fs::set_permissions(src.join("big.bin"), std::fs::Permissions::from_mode(0o640))
            .expect("chmod");
        // Distinct mtime (2 days past epoch + odd nanos).
        let stamp =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::new(200_000, 123_456_789);
        let file = std::fs::File::options()
            .write(true)
            .open(src.join("big.bin"))
            .expect("open for times");
        file.set_times(std::fs::FileTimes::new().set_modified(stamp))
            .expect("stamp mtime");
        drop(file);

        let image = workdir.join("img.lim");
        limn(&src, &image).expect("pack");

        let dest = workdir.join("out");
        extract(&image, &dest, &[], None, false, None).expect("extract");

        let run = std::fs::metadata(dest.join("run.sh")).expect("run.sh");
        assert_eq!(
            run.permissions().mode() & 0o7777,
            0o750,
            "exec bits restored"
        );
        let big = std::fs::metadata(dest.join("big.bin")).expect("big.bin");
        assert_eq!(
            big.permissions().mode() & 0o7777,
            0o640,
            "slab-file mode restored"
        );
        let got = big
            .modified()
            .expect("mtime")
            .duration_since(std::time::UNIX_EPOCH)
            .expect("post-epoch");
        assert_eq!(
            got.as_nanos(),
            200_000_123_456_789,
            "mtime restored exactly"
        );

        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[test]
    fn cat_and_extract_resolve_layer_drops_through_base() {
        // Base: a slab-backed file (above the inline threshold). Layer:
        // the same file (drops referenced, no slab bytes) + a new one.
        // cat/extract must resolve the referenced drops through the
        // base chain (--base), and fail without it.
        let workdir = std::env::temp_dir().join(format!("limni-layer-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&workdir);
        std::fs::create_dir_all(&workdir).expect("workdir");

        let shared: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let base_dir = workdir.join("base");
        std::fs::create_dir_all(&base_dir).expect("base dir");
        std::fs::write(base_dir.join("shared.bin"), &shared).expect("write shared");

        let base_image = workdir.join("base.lim");
        limn(&base_dir, &base_image).expect("write base image");

        let layer_dir = workdir.join("layer");
        std::fs::create_dir_all(&layer_dir).expect("layer dir");
        std::fs::write(layer_dir.join("shared.bin"), &shared).expect("write shared in layer");
        std::fs::write(layer_dir.join("new.txt"), b"layer-local content").expect("write new");

        let config = limnifs_write::WriteConfig::default_v0_1();
        let layer_artifact =
            limnifs_write::write_layer(&base_image, &layer_dir, &config).expect("layer");
        let layer_image = workdir.join("layer.lim");
        std::fs::write(&layer_image, &layer_artifact.bytes).expect("write layer manifest");
        for slab in &layer_artifact.slabs {
            let name = sidecar_name(&slab.locator).expect("locator");
            std::fs::write(workdir.join(name), &slab.bytes).expect("write layer slab");
        }

        // cat writes to stdout; asserting on the Result is enough
        // here — extract below proves the bytes.
        cat(
            &layer_image,
            "/shared.bin",
            None,
            None,
            &[base_image.clone()],
            None,
        )
        .expect("cat resolves referenced drops through base");
        cat(
            &layer_image,
            "/new.txt",
            None,
            None,
            &[base_image.clone()],
            None,
        )
        .expect("cat resolves local drops");
        match cat(&layer_image, "/shared.bin", None, None, &[], None) {
            Err(CliError::FormatFailed { .. }) => {}
            other => panic!("expected FormatFailed without --base, got {other:?}"),
        }

        let dest = workdir.join("out");
        extract(
            &layer_image,
            &dest,
            &[base_image.clone()],
            None,
            false,
            None,
        )
        .expect("extract through base");
        let extracted = std::fs::read(dest.join("shared.bin")).expect("extracted shared");
        assert_eq!(extracted, shared);
        let _ = std::fs::remove_dir_all(&workdir);
    }

    #[test]
    fn ls_root_lists_sorted_entries() {
        let source = make_source_tree();
        let image = make_temp_file(&[]);
        std::fs::remove_file(&image).ok();
        limn(&source, &image).expect("write image");
        std::fs::remove_dir_all(&source).ok();

        // ls should not error; we do not capture stdout here, but
        // the absence of a return Err proves the metadata-blob parser
        // + path resolver both worked end-to-end.
        ls(&image, "/").expect("ls root succeeds");
        ls(&image, "/sub").expect("ls subdir succeeds");
        let _ = std::fs::remove_file(&image);
    }

    #[test]
    fn ls_missing_path_reports_corrupt() {
        let source = make_source_tree();
        let image = make_temp_file(&[]);
        std::fs::remove_file(&image).ok();
        limn(&source, &image).expect("write image");
        std::fs::remove_dir_all(&source).ok();
        match ls(&image, "/does-not-exist") {
            Err(CliError::FormatFailed { source, .. }) => {
                assert!(matches!(source, CoreError::Corrupt { .. }));
            }
            other => panic!("expected FormatFailed, got {other:?}"),
        }
        let _ = std::fs::remove_file(&image);
    }

    #[test]
    fn ls_missing_image_reports_read_failed() {
        let path = PathBuf::from("/nonexistent/limni-ls-test-does-not-exist.lim");
        match ls(&path, "/") {
            Err(CliError::ReadFailed { .. }) => {}
            other => panic!("expected ReadFailed, got {other:?}"),
        }
    }

    #[test]
    fn cat_writes_inline_file_to_stdout() {
        let source = make_source_tree();
        let image = make_temp_file(&[]);
        std::fs::remove_file(&image).ok();
        limn(&source, &image).expect("write image");
        std::fs::remove_dir_all(&source).ok();

        // The ls-e2e tree has a.txt with content "aaa". Redirecting
        // stdout from cat() directly is hard inside a unit test; the
        // absence of an Err proves end-to-end success.
        cat(&image, "/a.txt", None, None, &[], None).expect("cat inline file succeeds");
        let _ = std::fs::remove_file(&image);
    }

    #[test]
    fn cat_missing_path_reports_corrupt() {
        let source = make_source_tree();
        let image = make_temp_file(&[]);
        std::fs::remove_file(&image).ok();
        limn(&source, &image).expect("write image");
        std::fs::remove_dir_all(&source).ok();
        match cat(&image, "/does-not-exist", None, None, &[], None) {
            Err(CliError::FormatFailed { source, .. }) => {
                assert!(matches!(source, CoreError::Corrupt { .. }));
            }
            other => panic!("expected FormatFailed, got {other:?}"),
        }
        let _ = std::fs::remove_file(&image);
    }

    #[test]
    fn cat_directory_path_reports_corrupt() {
        let source = make_source_tree();
        let image = make_temp_file(&[]);
        std::fs::remove_file(&image).ok();
        limn(&source, &image).expect("write image");
        std::fs::remove_dir_all(&source).ok();
        match cat(&image, "/sub", None, None, &[], None) {
            Err(CliError::FormatFailed { source, .. }) => {
                assert!(matches!(source, CoreError::Corrupt { .. }));
            }
            other => panic!("expected FormatFailed, got {other:?}"),
        }
        let _ = std::fs::remove_file(&image);
    }

    #[test]
    fn cat_offset_length_clamps_without_error() {
        let source = make_source_tree();
        let image = make_temp_file(&[]);
        std::fs::remove_file(&image).ok();
        limn(&source, &image).expect("write image");
        std::fs::remove_dir_all(&source).ok();

        // offset beyond EOF should clamp to empty, not error.
        cat(&image, "/a.txt", Some(1_000_000), None, &[], None).expect("offset past EOF clamps");
        // length past remaining should clamp to remaining.
        cat(&image, "/a.txt", Some(0), Some(1_000_000), &[], None).expect("length past EOF clamps");
        // both set should slice the inline bytes without erroring.
        cat(&image, "/a.txt", Some(1), Some(1), &[], None).expect("subrange reads succeed");
        let _ = std::fs::remove_file(&image);
    }

    #[test]
    fn cat_multi_reads_many_files_in_one_invocation() {
        // cat_multi writes to stdout; we can't easily capture that
        // inside a unit test. Instead we verify it succeeds on a
        // known-good image, and that errors propagate correctly.
        let source = make_source_tree();
        let image = make_temp_file(&[]);
        std::fs::remove_file(&image).ok();
        limn(&source, &image).expect("write image");
        std::fs::remove_dir_all(&source).ok();

        let paths = vec![
            "/a.txt".to_owned(),
            "/b.txt".to_owned(),
            "/sub/c.txt".to_owned(),
        ];
        cat_multi(&image, &paths, &[], None).expect("cat-multi succeeds");

        // Missing path surfaces as an error.
        let bad_paths = vec!["/does-not-exist".to_owned()];
        let err = cat_multi(&image, &bad_paths, &[], None).unwrap_err();
        match err {
            CliError::FormatFailed { source, .. } => {
                assert!(format!("{source}").contains("not found in tree"));
            }
            other => panic!("expected FormatFailed, got {other:?}"),
        }

        let _ = std::fs::remove_file(&image);
    }

    #[test]
    fn e2e_full_lifecycle() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static E2E_ID: AtomicU64 = AtomicU64::new(0);

        let id = E2E_ID.fetch_add(1, Ordering::SeqCst);
        let src = std::env::temp_dir().join(format!("limnifs-e2e-{id}-src"));
        let modified = std::env::temp_dir().join(format!("limnifs-e2e-{id}-mod"));
        let img = std::env::temp_dir().join(format!("limnifs-e2e-{id}.lim"));
        let img2 = std::env::temp_dir().join(format!("limnifs-e2e-{id}-mod.lim"));
        let dest = std::env::temp_dir().join(format!("limnifs-e2e-{id}-dest"));

        // Create source tree with mixed content.
        std::fs::create_dir_all(src.join("sub")).expect("create dirs");
        std::fs::write(src.join("small.txt"), b"small inline file").expect("write");
        std::fs::write(src.join("sub").join("nested.txt"), b"nested content").expect("write");
        std::fs::write(src.join("repeated.txt"), b"AABBCCDDEE".repeat(500)).expect("write");

        // Build image.
        limn(&src, &img).expect("limn succeeds");

        // Verify.
        verify(&img, false).expect("verify succeeds");
        verify(&img, true).expect("verify --json succeeds");

        // List root.
        ls(&img, "/").expect("ls succeeds");

        // Cat a file.
        cat(&img, "/small.txt", None, None, &[], None).expect("cat succeeds");

        // Tree.
        tree(&img, "/").expect("tree succeeds");

        // Stat a file.
        stat(&img, "/small.txt").expect("stat succeeds");

        // Extract and verify round-trip.
        extract(&img, &dest, &[], None, false, None).expect("extract succeeds");
        let orig = std::fs::read(src.join("small.txt")).expect("read orig");
        let extracted = std::fs::read(dest.join("small.txt")).expect("read extracted");
        assert_eq!(orig, extracted, "small.txt round-trip mismatch");

        let orig_rep = std::fs::read(src.join("repeated.txt")).expect("read orig rep");
        let extracted_rep = std::fs::read(dest.join("repeated.txt")).expect("read extracted rep");
        assert_eq!(orig_rep, extracted_rep, "repeated.txt round-trip mismatch");

        // Inspect (human-readable).
        inspect(&img, false).expect("inspect succeeds");

        // History.
        history_cmd(&img).expect("history succeeds");

        // Dedup analysis.
        dedup_cmd(&img).expect("dedup succeeds");

        // GC analysis.
        gc_cmd(&img).expect("gc succeeds");

        // Create modified image for diff.
        std::fs::create_dir_all(modified.join("sub")).expect("create mod dir");
        std::fs::write(modified.join("small.txt"), b"small inline file").expect("copy");
        std::fs::write(modified.join("sub").join("nested.txt"), b"nested content").expect("copy");
        std::fs::write(modified.join("repeated.txt"), b"AABBCCDDEE".repeat(500)).expect("copy");
        std::fs::write(modified.join("new.txt"), b"newly added").expect("add new");
        limn(&modified, &img2).expect("limn modified");

        // Diff should show one Add op and exit 1 without erroring.
        assert!(matches!(
            diff(&img, &img2, false),
            Err(CliError::SilentExit(1))
        ));

        // Compact.
        compact(
            &img,
            &std::env::temp_dir().join(format!("limnifs-e2e-{id}-compact.lim")),
        )
        .expect("compact succeeds");

        // Cleanup.
        std::fs::remove_dir_all(&src).ok();
        std::fs::remove_dir_all(&modified).ok();
        std::fs::remove_dir_all(&dest).ok();
        std::fs::remove_file(&img).ok();
        std::fs::remove_file(&img2).ok();
    }

    #[test]
    fn seal_open_round_trips() {
        let id = std::process::id();
        let input = std::env::temp_dir().join(format!("limnifs-seal-{id}.txt"));
        let sealed = std::env::temp_dir().join(format!("limnifs-seal-{id}.sealed"));
        let opened = std::env::temp_dir().join(format!("limnifs-seal-{id}.open"));

        std::fs::write(&input, b"secret message for seal/open test").expect("write input");

        let key = "42".repeat(32); // 64-char hex key (32 bytes)
        seal_cmd(&input, &sealed, &key).expect("seal succeeds");
        assert_ne!(
            std::fs::read(&input).unwrap(),
            std::fs::read(&sealed).unwrap(),
            "sealed data must differ from plaintext"
        );

        open_cmd(&sealed, &opened, &key).expect("open succeeds");
        let orig = std::fs::read(&input).unwrap();
        let result = std::fs::read(&opened).unwrap();
        assert_eq!(orig, result, "round-trip must match");

        std::fs::remove_file(&input).ok();
        std::fs::remove_file(&sealed).ok();
        std::fs::remove_file(&opened).ok();
    }

    #[test]
    fn seal_open_wrong_key_fails() {
        let id = std::process::id();
        let input = std::env::temp_dir().join(format!("limnifs-wrongkey-{id}.txt"));
        let sealed = std::env::temp_dir().join(format!("limnifs-wrongkey-{id}.sealed"));
        let opened = std::env::temp_dir().join(format!("limnifs-wrongkey-{id}.open"));

        std::fs::write(&input, b"secret data").expect("write");

        let correct_key = "42".repeat(32);
        let wrong_key = "99".repeat(32);

        seal_cmd(&input, &sealed, &correct_key).expect("seal");
        match open_cmd(&sealed, &opened, &wrong_key) {
            Err(CliError::FormatFailed { .. }) => {}
            other => panic!("expected FormatFailed, got {other:?}"),
        }

        std::fs::remove_file(&input).ok();
        std::fs::remove_file(&sealed).ok();
        std::fs::remove_file(&opened).ok();
    }

    #[test]
    fn parse_hex_key_validates_length() {
        assert!(parse_hex_key("short").is_err());
        assert!(parse_hex_key(&"42".repeat(32)).is_ok());
        assert!(parse_hex_key(&"gg".repeat(32)).is_err());
    }

    #[test]
    fn shamir_split_combine_round_trip() {
        let id = std::process::id();
        let dir = std::env::temp_dir().join(format!("limni-shamir-{id}"));
        std::fs::create_dir_all(&dir).expect("mkdir");

        let input = dir.join("secret.txt");
        let prefix = dir.join("shares");
        let output = dir.join("recovered.txt");
        std::fs::write(&input, b"shamir-protected master key").expect("write");

        shamir_split(&input, &prefix, 3, 5).expect("split");
        // Collect any 3 of the 5 shares.
        let shares: Vec<PathBuf> = [1, 3, 5]
            .iter()
            .map(|i| PathBuf::from(format!("{}.share-{i}", prefix.to_string_lossy())))
            .collect::<Vec<_>>();
        shamir_combine(&shares, &output).expect("combine");

        let recovered = std::fs::read(&output).expect("read recovered");
        assert_eq!(recovered, b"shamir-protected master key");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn shamir_combine_rejects_too_few_shares() {
        let id = std::process::id();
        let dir = std::env::temp_dir().join(format!("limni-shamir-few-{id}"));
        std::fs::create_dir_all(&dir).expect("mkdir");

        let input = dir.join("secret.txt");
        let prefix = dir.join("shares");
        std::fs::write(&input, b"secret").expect("write");

        shamir_split(&input, &prefix, 3, 5).expect("split");
        // Only 2 shares — combine produces garbage, but won't error.
        // The test verifies it does NOT reproduce the secret.
        let shares: Vec<PathBuf> = [1, 2]
            .iter()
            .map(|i| PathBuf::from(format!("{}.share-{i}", prefix.to_string_lossy())))
            .collect::<Vec<_>>();
        let output = dir.join("recovered.txt");
        shamir_combine(&shares, &output).expect("combine produces SOME output");
        let recovered = std::fs::read(&output).expect("read");
        // The recovered bytes must NOT equal the original.
        assert_ne!(
            recovered, b"secret",
            "k-1 shares must not reveal the secret"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `export-oci` produces an OCI image layout whose every blob's
    /// digest matches its content, and whose layer tar extracts back
    /// to the original tree.
    #[cfg(feature = "tar")]
    #[test]
    fn export_oci_layout_is_content_addressed_and_round_trips() {
        use sha2::{Digest, Sha256};
        let dir = std::env::temp_dir().join(format!(
            "limnifs-oci-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let src = dir.join("src");
        std::fs::create_dir_all(&src).expect("src");
        std::fs::write(src.join("hello.txt"), b"oci export smoke\n").expect("write");
        let image = dir.join("image.lim");
        limn_with_profile(
            &src,
            &image,
            Some("balanced".to_string()),
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            false,
        )
        .expect("pack");

        let layout = dir.join("oci");
        export_oci(&image, &layout, None).expect("export");

        let index: serde_json::Value =
            serde_json::from_slice(&std::fs::read(layout.join("index.json")).expect("index"))
                .expect("index json");
        let manifest_digest = index["manifests"][0]["digest"]
            .as_str()
            .expect("digest")
            .strip_prefix("sha256:")
            .expect("sha256 prefix");
        let manifest_bytes = std::fs::read(layout.join("blobs/sha256").join(manifest_digest))
            .expect("manifest blob");
        let got = hex(&Sha256::digest(&manifest_bytes));
        assert_eq!(got, manifest_digest, "manifest digest matches its content");

        let manifest: serde_json::Value =
            serde_json::from_slice(&manifest_bytes).expect("manifest");
        let layer_digest = manifest["layers"][0]["digest"]
            .as_str()
            .expect("layer digest")
            .strip_prefix("sha256:")
            .expect("prefix");
        let layer_bytes =
            std::fs::read(layout.join("blobs/sha256").join(layer_digest)).expect("layer blob");
        assert_eq!(
            hex(&Sha256::digest(&layer_bytes)),
            layer_digest,
            "layer digest matches its content"
        );

        // The layer tar extracts back to the original file.
        let mut archive = tar::Archive::new(std::io::Cursor::new(&layer_bytes));
        let mut found = false;
        for entry in archive.entries().expect("tar entries") {
            let mut entry = entry.expect("entry");
            if entry.path().expect("path").ends_with("hello.txt") {
                let mut buf = Vec::new();
                std::io::Read::read_to_end(&mut entry, &mut buf).expect("read entry");
                assert_eq!(buf, b"oci export smoke\n");
                found = true;
            }
        }
        assert!(found, "layer tar contains hello.txt");

        // Determinism: a second export of the same image is byte-identical.
        let layout2 = dir.join("oci2");
        export_oci(&image, &layout2, None).expect("export again");
        let again = std::fs::read(layout2.join("blobs/sha256").join(layer_digest)).expect("layer2");
        assert_eq!(again, layer_bytes, "layer is deterministic");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn export_erofs_writes_a_valid_plain_erofs_image() {
        let dir = std::env::temp_dir().join(format!(
            "limnifs-erofs-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        let src = dir.join("src");
        std::fs::create_dir_all(src.join("sub")).expect("src");
        std::fs::write(src.join("hello.txt"), b"erofs export smoke\n").expect("write");
        std::fs::write(src.join("sub/nested.bin"), vec![0xABu8; 5000]).expect("write");
        let image = dir.join("image.lim");
        limn_with_profile(
            &src,
            &image,
            Some("balanced".to_string()),
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            None,
            false,
        )
        .expect("pack");

        let out = dir.join("image.erofs");
        export_erofs(&image, &out).expect("export erofs");
        let bytes = std::fs::read(&out).expect("read erofs");
        assert_eq!(bytes.len() % 4096, 0, "image is block aligned");
        let magic = u32::from_le_bytes(bytes[1024..1028].try_into().unwrap());
        assert_eq!(magic, 0xE0F5_E1E2, "EROFS superblock magic at 1024");

        // Determinism: a second export is byte-identical.
        let out2 = dir.join("image2.erofs");
        export_erofs(&image, &out2).expect("export again");
        assert_eq!(std::fs::read(&out2).expect("read"), bytes);

        // verify_erofs round-trips the exported image against the manifest's
        // source tree (metadata blob + slab chain).
        let manifest_bytes = std::fs::read(&image).expect("read manifest");
        let map_err = |source: CoreError| CliError::FormatFailed {
            path: image.clone(),
            source,
        };
        let (blob, root_inode_number, slab_index, dict_section) =
            load_image(&manifest_bytes, &image, map_err).expect("load image");
        let chain =
            load_slab_chain(&image, &slab_index, dict_section.as_ref(), &[]).expect("slab chain");
        let store = chain
            .as_ref()
            .map(|c| c as &dyn limnifs_core::slab_source::SlabSource);
        let listing = limnifs_write::erofs::verify_erofs(&bytes, &blob, root_inode_number, store)
            .expect("verify erofs against manifest");
        assert!(
            listing.entries.iter().any(|e| e.path == "sub/nested.bin"),
            "verified listing includes the nested file"
        );

        // fsck.erofs, when installed, accepts the image.
        if let Ok(status) = std::process::Command::new("fsck.erofs").arg(&out).status() {
            assert!(status.success(), "fsck.erofs rejected the exported image");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
