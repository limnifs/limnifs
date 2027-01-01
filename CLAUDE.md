# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository layout

The git checkout is `~/src/limnifs/limnifs`. The parent directory also holds the sibling
format spec (`spec/`), the Python reference reader (`limnifs-py/`), the website, and
local scratch data. Run all Cargo commands from the repo root.

LimniFS is a content-addressed, compressed, immutable filesystem image format: one `.lim`
manifest plus content-named slab sidecars. Drop identity is `BLAKE3(plaintext)`; codec,
encryption, and erasure coding are representations, never identity.

The workspace uses a shared version and a stable toolchain with MSRV **1.85** (enforced in
CI). `Cargo.toml` pins internal crates to the workspace version; do not hand-edit it —
releases are automated (see Releases).

## Commands

### Build

```sh
cargo build --release                                # default feature set
cargo build --release -p limni --features tar,sparse-index,xattr,mount-windows   # matches shipped binaries
```

Release binaries ship with `tar`, `sparse-index`, `xattr`, and `mount-windows` enabled
(`mount-windows` is the Windows ProjFS mount backend and an inert empty feature on Unix,
so the same command covers every target); default builds stay minimal.

### Test

```sh
cargo test --workspace
cargo test --workspace --all-features               # Unix with FUSE dev files; fuse is Unix-only
cargo test -p limnifs-core <test_name>              # single unit test
cargo test -p limnifs-write --test metadata_inline_threshold
cargo test -p limni --test inspect_json
```

- Differential harness (needs `limni-py` on `PATH`; otherwise those tests skip):
  `LIMNIFS_RUN_DIFFERENTIAL=1 cargo test -p limnifs-conformance`
- FLAC corpus test is `#[ignore]`d and needs a corpus plus the `flac` CLI:
  `cargo test -p limnifs-conformance --test flac_corpus_differential -- --ignored`
- E2E smoke is covered by `.github/workflows/e2e-tests.yml`
  (limn → verify → verify --deep → inspect → ls → cat → extract → stat).

### Lint and docs

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo clippy --workspace --all-targets --all-features   # Unix; needs FUSE to build fuser
cargo deny check                                        # deny.toml enforces the license boundary
cargo doc --workspace --no-deps --all-features
```

On Windows, use the default feature set plus the CI feature list instead of
`--all-features` (see `.github/workflows/ci.yml`), because `fuse` cannot build there.

### Performance gates

```sh
cargo run --release -p limnifs-bench -- readperf      # windowed >= 200 MB/s, extract >= 100 MB/s
cargo run --release -p limnifs-bench -- createperf    # create >= 50 MB/s
cargo run --release -p limnifs-bench -- readcompare   # informational monolithic-vs-seekable A/B
cargo run --release -p limnifs-bench -- bcj --dir /usr/bin
cargo run --release -p limnifs-bench -- run --quick   # comparative suite
python3 benchmarks/run_benchmarks.py --quick          # older cross-format Python suite
```

`readperf`/`createperf` are hard gates on every PR and release; a failure blocks publish.

### Fuzz

```sh
cd fuzz
cargo +nightly fuzz run manifest_header
```

Targets (18): `manifest_header`, `feature_flags`, `metadata_reference`, `slab_index`,
`history`, `metadata_blob`, `slab_header`, `drop_record`, `locator_entry`, `manifest_root`,
`locator_entries`, `profile_descriptor`, `slab_decode`, `lmsk_frames`, `ocb3_decrypt`,
`key_wrap_envelope`, `remote_read`, `codec_decode` (the 0.4 codecs/transforms decode-only
harness, direct `Codec::decompress` calls with no catch_unwind). Nightly CI seeds each
corpus from the conformance vectors/fixtures (`dump_fuzz_seeds`, target-aware for
`codec_decode`/`slab_decode`/`lmsk_frames`/`metadata_blob`) plus the committed
`fuzz/seeds/<target>/` vectors and runs all 18 with `fuzz/dictionaries/magic.dict`; crashes
become permanent regression vectors before the fix merges (triage: SECURITY.md).

### CLI smoke test

```sh
cargo run --release -p limni -- limn SRC out.lim
cargo run --release -p limni -- verify out.lim --deep
cargo run --release -p limni -- ls out.lim /
cargo run --release -p limni -- extract out.lim DEST
```

Full CLI surface is defined in `limni/src/main.rs` (`verify`, `limn`, `layer`, `ls`, `cat`,
`cat-multi`, `stat`, `tree`, `tar`, `convert`, `completions`, `extract`, `add`, `delete`, `turnover`, `diff`,
`inspect`, `slab`, `gc`, `history`, `dedup`, `compact`, `check`, `sign-keygen`, `verify-sig`,
`anchor`, `anchor-verify`, `seal`, `open`, `shamir-split`, `shamir-combine`, `mount`, `serve`).
`seal`, `open`, `erase`, `verify-erasure`, `shamir-split`, `shamir-combine`, `mount`, `serve`).

## Architecture

### Crate graph

Dependency direction is strictly upward:

| Crate | Depends on | Owns |
|---|---|---|
| `limnifs-format` | nothing | Wire primitives: `DropId`, `SlabId`, `ManifestRoot`, `Tier`, `Representation`, magic constants |
| `limnifs-ocb3` | nothing | Pure-Rust AES-256 OCB3 AEAD |
| `limnifs-core` | format, ocb3 | Manifest section parsers, Merkle root, slab/drop readers, SIEVE caches, codec registry, locators, crypto, `ImageReader` |
| `limnifs-write` | format, core | FastCDC chunker, classifier/tournament, dictionaries, slab packing, manifest assembly, layer/RW/stream writing |
| `limni` | core, write | The CLI binary plus VFS/FUSE front ends |
| `limnifs-conformance` | format, core | Declarative test vectors, manifest builder, differential harness (`publish = false`) |
| `limnifs-bench` | core, write | Read/create perf harness and gates (`publish = false`) |

### Write path

`limni limn` → `limnifs_write::write_directory_with_config`
(`limnifs-write/src/lib.rs:670`). The writer walks the tree, chunks files with FastCDC
(`chunker.rs`), classifies content, runs the compression tournament, hashes plaintext with
BLAKE3, assembles the metadata blob and manifest sections (`assemble`, `lib.rs:2409`), and
packs drops into slabs (`pack_slabs`, `lib.rs:2820`). The CLI writes the manifest plus
sidecars named `slab-<ordinal>-<hash8>.bin`, `metadata-<hash8>.bin`, optional `.limsig`,
and optional `.sparse`.

### Read path

`limnifs_core::read::ImageReader::open` (`limnifs-core/src/read.rs:104`) eager-parses the
manifest, mmaps slab sidecars, and builds the drop cache. `reader.file(path)` returns a
`FileReader`; `read_at` (`read.rs:308`) walks only intersecting slices/drops. Drops over
1 MiB use seekable ~256 KiB frames (`seekable.rs`), so an 8 KiB window decodes one frame,
not the whole drop. Decoded drops and frames live in bounded SIEVE caches
(`slab_cache.rs`).

### Verify and extract

- `limni verify` → `read_manifest` (`limni/src/main.rs`) parses required sections,
  re-hashes their raw bytes, and computes the Merkle root. `--deep` (`main.rs`)
  decompresses every drop and re-checks its BLAKE3.
- `limni extract` → `extract` (`main.rs`) loads the image (`load_image`, `main.rs`),
  walks the live tree (`limnifs-core/src/live_tree.rs`), decodes files in parallel, and
  applies unix metadata and hardlinks last. Layers resolve referenced drops through
  `--base` and the overlay chain.

### Wire format essentials

- Manifest header: 16 bytes, magic `LMFS`, three little-endian u16 versions (currently all
  1). Parsers fail closed on unknown versions.
- Manifest order: header → feature flags → metadata reference → slab index → optional
  EC/DMS → history → optional trailer (profile descriptor, dictionary section, delta
  linkage) emitted by the writer.
- Merkle root: `BLAKE3("limnifs/v1" || ten 32-byte section hashes)`
  (`limnifs-core/src/merkle.rs`). The metadata slot is the hash of the **uncompressed**
  metadata blob, not the reference-section bytes.
- Slab: 56-byte `LIM1` header, then 50-byte drop records, then the solid window. Keep
  `DROP_RECORD_LEN` and the header length in lockstep across writer and reader.
- Drop identity is representation-independent: `b3:<base32-lower-no-pad>` over the
  plaintext.
- Seekable footer: magic `LMSK`, version 1.
- The normative spec lives in the sibling `spec/` repository; source comments cite
  spec sections. A format change needs a spec change and a version bump, not just code.

### Extension points

- **Codecs**: implement the `Codec` trait (`limnifs-core/src/codec/mod.rs:205`) and register
  it with `CodecRegistry::register` (`codec/mod.rs:286`). Adding a codec is one new file
  plus one registration; dispatch does not change. Codec ids are wire format — never
  renumber. `PerCodecTunables` is the typed knob path.
- **Classification**: `limnifs-write/src/classifier.rs` routes chunks; per-file
  categorization lives in `file_categorizer/` and supports user TOML rules that run before
  the built-in registry.
- **Locators/remote reads**: `limnifs-core/src/locator.rs`,
  `http_locator.rs`/`s3_locator.rs`/`ipfs_locator.rs`, `paged_slab.rs`. `PositionedReader`
  implementations must be deterministic and never return more bytes than requested.
- **Read tuning**: `ReadConfig` in `docs/read-api.md` (drop/frame cache budgets,
  parallel decode).

### Feature flags

`http` (HTTP/S3/IPFS locators), `http-tls` (`https://` locators via rustls +
aws-lc-rs + webpki-roots; opt-in because aws-lc-rs builds C/asm), `http2` (multiplexed HTTP/2 over h2c for `http://` locators via `h2` + `tokio`, `HttpLocator::with_http2(true)` / CLI `--http2`), `http2-tls` (ALPN `h2` over TLS via `tokio-rustls`; implies `http2` + `http-tls`), `fuse` (Unix read-only mount, `limni mount`), `mount-windows` (Windows read-only mount via the built-in ProjFS `ProjectedFSLib.dll`; no dependency; `limni mount`), `serve` (always compiled, std-only read-only WebDAV on localhost; macFUSE-free path), `tar` (tar streaming),
`sparse-index` (layer-build Bloom fast path), `xattr` (extended attributes), `key-wrap`
(HPKE X25519), `key-wrap-pq` (hybrid X25519 + ML-KEM-768 envelopes, version 2;
opt-in, pulls pure-Rust `fips203` + `sha3`), `signing` (Ed25519 manifests), `signing-mldsa` (ML-DSA-65/87 manifest
signing, FIPS 204; opt-in, pulls `fips204`). Defaults must stay air-gapped: no network or system FUSE requirement unless the feature is enabled.

## Conventions and gotchas

- **`unsafe` is denied** workspace-wide. Only audited OS-level operations (e.g. mmap) may
  use `#[allow(unsafe_code)]` with a SAFETY comment.
- **Pure Rust, no subprocesses in product paths.** Keep default builds free of C
  dependencies and external tools. The differential harness shelling out to `limni-py` is
  test-only.
- **License boundary**: `deny.toml` hard-fails GPL/AGPL/LGPL anywhere in the dependency
  tree. Do not add a dependency that violates the allowlist.
- **No-shims gate**: every `todo!()` and `#[ignore]` must carry a same-line
  `// TODO.<ledger>/...` annotation. CI rejects unannotated shims.
- **Determinism**: the writer must produce reproducible images. Honor `SOURCE_DATE_EPOCH`,
  keep parallel results re-sequenced, sort dictionary emission, and derive sidecar names
  from content. Determinism has dedicated tests (`reproducible_imaging.rs`,
  `phase1_determinism.rs`).
- **Reader/writer Merkle parity**: `read_manifest` parses the trailing optional trailer
  (profile descriptor, dictionary, delta linkage) and hashes the delta-linkage section
  exactly as the writer does, so layered images report the writer's root (#261). EC/DMS
  parity is closed (#521): every writer path that emits `ec_params`/`dms_policy` hashes
  them exactly as the reader does, and the paths that re-derive a root from an existing
  manifest (`write_layer`'s `delta_linkage.base_root`, flatten's composite root) go
  through the reader's `verify::manifest_root` instead of a local `SectionHashes`
  literal. Paths that never emit the sections keep the slots empty on both sides:
  flatten declares no feature flags (and refuses EC/DMS layers by name), compaction /
  turnover strips the EC flag because the rebuilt slab has no parity and carries
  `dms_policy` verbatim. The dictionary section has no Merkle slot by
  design: since #533 it is content-addressed (v2 entries name a normal
  drop by `DropId`, committed transitively through the slab index) —
  see `docs/dictionary-merkle-slot.md` and spec §5.13. Any path that
  rewrites a manifest must therefore carry the dictionary section AND
  its drop references together (#536): compaction keeps every record's
  `dict_id`, counts a v2 section's dictionary drops as referenced, and
  copies the section verbatim; vault reads resolve the section through
  `VaultSlabSource::for_manifest` (per snapshot — `dict_id` is
  image-scoped) and a vault prune counts a kept snapshot's dictionary
  drops as live (`add_snapshot_with_dictionaries`). `flatten` still
  carries no dictionary section: `dict_id` is image-scoped and flatten
  emits no trailer, so a dictionary-bearing layer is refused by name
  (`UnsupportedFeature`, #632) rather than flattened into an
  undecodable manifest; carrying v2 dictionaries forward is a
  follow-up. The profile descriptor (trailer head, no Merkle
  slot) is emitted only by the `*_with_profile` writer entry points
  (`write_directory_with_config_and_profile`, `write_layer_with_profile`,
  `StreamWriter::new_with_profile`), which `limni --profile` calls when
  the name resolves to a built-in profile (`WriteConfig` carries no
  name — a new pub field would break exhaustive literals); `name_len >
  64` is `Corrupt` (spec `bit-level/56`).
- **Inline metadata ceiling**: inline metadata is capped at 1 MiB; external metadata
  sidecars are loaded with no ceiling (issue #191). A config knob above the reader ceiling
  creates images a stock reader rejects.
- **Cross-platform cfg**: FUSE is Unix-only (not buildable on Windows), mmap advice is
  Unix-only, xattr is Unix-only. CI has a native Windows check;
  keep new code compiling there. Platform mounts share the
  `limni/src/mount_core.rs` adapter (tests run on every OS); the Windows ProjFS
  backend is `projfs_core` (pure Rust, cross-platform tests) + `projfs.rs`
  (`cfg(all(windows, feature = "mount-windows"))` FFI, compiled by the Windows
  feature check); `limni/src/webdav.rs` is std-only and tested everywhere
  (see `docs/platform-mounts.md`).
- **Local-only directories**: `.scratch/` and `TODO.*/` are gitignored. Use `.scratch/`
  inside the workspace for scratch files; never commit these directories.
- **Releases**: push to `main` runs release-plz, which publishes workspace crates to
  crates.io and creates per-crate tags. A `v*` or `limni-v*` tag drives the binary
  pipeline (license scan, SBOM, cross-target builds, checksums, GitHub Release).
  Perf gates block publish. Never hand-bump versions or publish locally; creating tags is
  the owner's decision.
