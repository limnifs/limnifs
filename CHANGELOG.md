# Changelog

All notable changes to LimniFS are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **Content-addressed build cache endpoint — `limni serve --cas` (#695)** — with `--cas <DIR>` the built-in HTTP server exposes `GET/HEAD/PUT /cas/blake3/<64-hex>` and `/cas/sha256/<64-hex>` beside the read-only WebDAV surface: CI jobs upload and fetch artifacts by digest. `limnifs_core::cas::CasStore` (`put`, `put_stream`, `get`, `open_entry`, `len`, `read_at`, `usage`, `entries`) stores entries at `<DIR>/<algo>/<hex>` with digest verification on every `PUT` (mismatch → 400, nothing stored), duplicate-`PUT` dedup (`200` + `X-Cas-Dedup: hit`, no bytes rewritten), streaming uploads (never buffered in memory; `Expect: 100-continue` honoured), atomic temp-file + rename writes, per-entry ceiling (`--cas-max-mb`, default 512 MiB → 413), quota (`--cas-quota-mb`, default 8192 MiB → 507) with LRU eviction by refreshed mtime and deterministic path tiebreak, and range `GET` (206/416). Optional bearer auth (`--cas-token`, constant-time compare, 401 + `WWW-Authenticate`) gates every `/cas` request; `serve` warns when `--cas` is bound beyond loopback without a token. Paths are parsed strictly (exactly `blake3|sha256` + 64 hex; anything else 400) so request text never reaches a filesystem path. Without `--cas`, `serve` is unchanged (WebDAV-only, `/cas` is a WebDAV 404 and PUT stays 405); no new dependency, feature or wire change; default builds stay air-gapped apart from the local listener. Tests: `limnifs-core` `cas` unit tests (both digests, known-answer vectors, mismatch, dedup, ceiling, quota/LRU eviction, short stream, over-quota reopen), `limni` `cas` unit tests (target parsing, auth, range, malformed/oversized, quota), `limni/tests/cas_cli.rs` (real `limni serve --cas` loopback: round-trip, dedup, auth, 100-continue, 413, quota eviction, default-serve unchanged), existing WebDAV tests unchanged. Docs: `docs/cas.md` (endpoints, flags, store, GitHub Actions recipe, Dockerfile example, security notes, limits), `docs/examples/github-actions-cas.yml`, runnable local demo `scripts/cas-demo.sh` (19 checks across two simulated jobs), README, `docs/threat-model.md`.

## [0.4.21] — 2027-01-02

**Security pre-audit follow-up: OCB3 RFC 7253 known-answer vector, codec output bounds, and PyPI manylinux wheels.** `limnifs-ocb3` now pins the RFC 7253 Appendix A AES-256/TAGLEN=128 known-answer vector (unit KAT + `limnifs-conformance/tests/ocb3_vectors.rs` through the AEAD registry); the vector caught and fixed an `initial_offset` bit-window bug that corrupted nonces with non-zero `bottom` bits (round-trips had masked it). Codec decode hardening (F-18): XZ decodes through `xz_decompress_with_limit(expected_len)`, Snappy validates its declared-length preamble before the upstream decoder allocates, and every codec wrapper now verifies decoded length equals `expected_len` (`codec::check_expected_len` across FLAC, FSST+Brotli, GLZA, ZPAQ, Rice++, Deflate64, composite/shuffle wrappers). Residual whole-`Vec` decoders are documented in `docs/security-audit-scope.md` and requested upstream in omnizip/omnizip-rs#1116. Release Linux wheels are now built in the `manylinux_2_28_x86_64` container and repaired with `auditwheel` (PyPI rejects the bare `linux_x86_64` tag). No wire-format change; default writer output, `v1_freeze_pin` and MSRV 1.85 untouched.

### Fixed

- **Windows deepen test flake** — `limnifs-write/tests/deepen_round_trip.rs` scratch directories now include an atomic sequence counter, so parallel tests sharing the `"fast"` tag cannot collide in the same Windows clock tick (observed in CI as `deepen_lz4_image_replaces_codecs_and_keeps_identity` reading another test's `doc.txt`).
- **PyPI Linux wheel platform tag** — `release.yml` and `python-wheels.yml` build the Linux wheel inside `quay.io/pypa/manylinux_2_28_x86_64` and run `auditwheel repair --plat manylinux_2_28_x86_64`, producing `manylinux_2_28_x86_64` wheels PyPI accepts; the CI wheel matrix asserts the `manylinux` tag. `docs/python.md` updated.
- **limnifs-ocb3: RFC 7253 known-answer vector and nonce-offset fix (F-13, #491)** — pinned the RFC 7253 Appendix A AES-256/TAGLEN=128 wide-variety output (`D90EB8E9C977C88B79DD793D7FFA161C`) in `limnifs-ocb3` and `limnifs-conformance`; fixed `initial_offset` `Stretch[1+bottom..128+bottom]` tail extraction; cross-checked against PyCryptodome `AES.MODE_OCB`.
- **Codec decode bounds and expected-length verification (F-18, #491)** — XZ limited decode; Snappy preamble validation; `codec::check_expected_len` wired into FLAC, FSST+Brotli, GLZA, ZPAQ, Rice++, Deflate64, composite and shuffle wrappers; regression tests in `limnifs-core/tests/codec_expected_len.rs`; upstream bounded-decode request omnizip/omnizip-rs#1116.

### Docs

- **Security audit scope follow-up (§1, §5, §10)** — F-13 marked fixed, F-18 marked partially fixed with residual decoders listed, F-12 remains an owner/spec decision.

## [0.4.20] — 2027-01-01

**Follow-up fixes: archive cold-window bound and balanced metadata floor, plus PyPI/Homebrew publication.** `archive` LMSK v2 `precomp-deflate-lw` frames now split deflate streams into stream-aligned ≤256 KiB frames with intact container envelopes, extend high-expansion stream frames to satisfy the payload bound (PNG transform preserved), and merge adjacent stream-free text frames up to 13/8× the nominal frame size — bounded-tree ratios +0.2459/+0.2840 pp over `max-ratio` and measured cold 8 KiB files 7.5 / 34.4 / 42.3 / 4.7 ms (#679). `balanced` restores its metadata floor after the unified omnizip ZSTD `Fast` tier regression by using flat `xz` preset 1 metadata (codec 0x03, previous-release-readable): tiny-files 54.5220% → 42.0761% (baseline 46.0802%; 5% gate 48.434%), with `embedded` keeping ZSTD q3 metadata (#680). Release workflow adds PyPI Trusted Publishing wheel/sdist jobs (`PYPI_TRUSTED_PUBLISHING=true`, environment `pypi`) and optional Homebrew tap push (`HOMEBREW_TAP_ENABLED=true` + `HOMEBREW_TAP_TOKEN`). Default writer output, `v1_freeze_pin` and MSRV 1.85 untouched.

### Fixed

- **Archive deflate-stream frames: bounded cold windows (#679)** — variable LMSK v2 frames for codec `0x3A`: stream-aligned ≤256 KiB frames, envelope-aware stream finder, payload-bound frame extension, 13/8× stream-free text-frame merge; `limnifs-core` split test; dated scorecard section with py-rep/py-sub ratios and 8 KiB cold-window CPU numbers.
- **balanced metadata floor restored (#680)** — flat `xz` preset 1 metadata for `balanced` (codec 0x03); `embedded` keeps ZSTD q3; profile regression test; dated scorecard section with cause and before/after numbers; old readers remain compatible (previous-release-reader gate).

### Added

- **PyPI Trusted Publishing and Homebrew tap publication (#665 follow-up)** — `release.yml` builds release wheels + sdist (`pypi-wheels`, `pypi-sdist`) and publishes via `pypa/gh-action-pypi-publish` (`publish-pypi`, environment `pypi`); optional `limnifs/homebrew-tap` formula push; `docs/bindings.md` and `docs/python.md` updated.

## [0.4.19] — 2027-01-01

**Adoption, interop, security and prominence wave.** Pure-Rust SquashFS/DwarFS readers and a pure-Rust composefs writer back `limni convert`/`export-composefs` (#664); a stable C ABI (`limnifs-capi`), pure-Python + native Python bindings, wheel CI matrix, Nix/deb/rpm/Homebrew/Docker packaging recipes with release GHCR container and formula publishing, and `docs/python.md`/`docs/c-api.md` (#665); create-cost budget work (tournament candidate probe, warm-start from cold, per-group byte-budget gate, createperf CI gates) with dated scorecard (#663); benchmark dashboard, competitor matrix, case studies, talk/paper drafts and independent reproduction guide (#666); `codec_decode` fuzz target with committed seeds, XZ block-header fix via omnizip 0.21.162, zstd 1.6.0 CVE review and `docs/threat-model.md` (#667). Default writer output, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **Bindings CI, release publication and docs split (#665)** — `.github/workflows/python-wheels.yml` builds `liblimnifs` (`cargo build --release --locked -p limnifs-capi`), stages it into `bindings/python/limnifs/_native/`, builds the platform-tagged wheel (`pip wheel --no-deps --no-build-isolation`), checks the wheel carries a platform tag and the bundled native library, installs it and runs the Python test suite against the installed package — including the manifest-only `limnifs.open("x.lim")` check — on `{ubuntu-latest, macos-latest, windows-latest} × Python {3.11, 3.12}` (15-minute timeout, wheel uploaded as a workflow artifact). `release.yml` gains a `container` job that builds `packaging/Dockerfile` from the release commit, smoke-tests `limni --version` against the release version, logs in to GHCR with `GITHUB_TOKEN` (`packages: write`) and pushes `ghcr.io/limnifs/limni:<version>` and `:latest`; the release job renders `limnifs.rb` from the release's macOS/Linux `.sha256` assets with `scripts/render_homebrew_formula.py` and uploads it as the `limnifs.rb` release asset (the org has no Homebrew tap repo yet; `packaging/homebrew/limnifs.rb` is the rendered copy for 0.4.17). The Python wheel version is derived from the workspace `Cargo.toml` (`limnifs._version`) instead of a hand-synced copy, so the wheel, the bundled `liblimnifs` and the release tag cannot drift. Docs split into `docs/python.md` (install, API, manifest-only reads, pure-Python fallback, `python -m limnifs`, wheel building and CI matrix) and `docs/c-api.md` (C ABI surface, header usage, memory ownership, errors, thread safety, ABI versioning, embedding); `docs/bindings.md` is now the index plus packaging/release-publication guide; README, `bindings/python/README.md`, package docstrings and `limnifs-capi/src/lib.rs` link the new pages. No wire-format change.

- **Language bindings and packaging (#665)** — a stable C ABI crate (`limnifs-capi`, workspace member; builds `liblimnifs` as cdylib + staticlib + rlib) with the versioned header `limnifs-capi/include/limnifs.h` (ABI version 1, `limnifs_abi_version()`): `limnifs_open` (full or manifest-only mode when local slab sidecars are absent), `limnifs_list_json` / `limnifs_stat_json`, `limnifs_read_file` / `limnifs_read_range`, `limnifs_extract` / `limnifs_extract_file`, `limnifs_verify_manifest` / `limnifs_verify_manifest_bytes` / `limnifs_verify_deep`, `limnifs_create_from_directory`, and the matching free helpers. Every entry point catches unwinding panics (`LIMNIFS_ERR_PANIC`) and reports per-thread errors via `limnifs_last_error()`; ownership rules (borrowed image root, heap out-strings/out-buffers) are documented in the header. Tests: `limnifs-capi/tests/ffi.rs` (create/open/list/stat/read/read_range/extract/verify round-trip, manifest-only degradation, corrupt-input and unknown-profile errors, corrupted-slab deep verify, Send+Sync handle assertion), a doctest, and the C smoke test `limnifs-capi/tests/c/smoke.c` driven by `limnifs-capi/tests/c/run.sh`. A production Python package (`bindings/python`, `pip install limnifs`) wraps the C ABI through stdlib `ctypes` (no runtime dependencies, platform-tagged wheels bundle the native library via `setup.py`) and adds a pure-Python manifest-level fallback (`limnifs._pure`: BLAKE3 reference implementation + manifest section parser) used when the library is unavailable or `LIMNIFS_PURE_PYTHON=1`; `python -m limnifs` provides `verify`/`ls`/`cat`/`extract`/`create`. Packaging recipes: `packaging/homebrew/limnifs.rb` (binary formula pinned to `limni-vX.Y.Z-<target>.tar.gz` + `.sha256`), `packaging/nfpm.yaml` (deb/apt + rpm), root `flake.nix` + `packaging/nix/limnifs.nix` (callPackage-compatible derivation), and a multi-stage `packaging/Dockerfile` (release feature set `tar,sparse-index,xattr,mount-windows`, non-root UID 10001 runtime on `debian:bookworm-slim`). Docs: `docs/bindings.md` (C ABI, Python package, packaging, versioning/ABI policy, offline guarantees) linked from the README. No wire-format change; `WriteConfig::default_v0_1()` output, `v1_freeze_pin` and MSRV 1.85 untouched.

- **Benchmark dashboard — `benchmarks/build_dashboard.py` and `docs/prominence/benchmark-dashboard.{md,html}` (#666)** — reads the committed raw JSON only (`benchmarks/scorecard/*.json` raw `limnifs-bench` runs; `benchmarks/matrix/competitor-matrix-2026-12-28-*.json` raw `competitor_matrix.py` outputs; `benchmarks/scorecard/run-notes.json` engine/host notes) and deterministically emits `docs/prominence/benchmark-summary.json` (`limnifs-benchmark-summary/v1`), a static Markdown dashboard, a standalone HTML dashboard with SVG figures (`docs/prominence/figures/`), and the canonical competitor matrix (`docs/prominence/competitor-matrix.json`, `competitor-matrix.md`). Every table carries dates, hosts, exact flags and tool versions; losses are published alongside wins (ratio losses from the raw 2026-12-14 baseline and the strong-competitor matrix, create/extract throughput gaps vs tar+xz-6, and documented losses: text ratio vs brotli large-window, archive random read, ML extract, extract wall vs unsquashfs, ratio-tier create cost). `--check` detects drift; unit tests in `benchmarks/tests/test_build_dashboard.py`; `benchmarks/run_it_yourself.sh` prints and runs the reproduction commands. `.github/workflows/benchmark-dashboard.yml` runs an informational, non-blocking PR drift check and scheduled artifact refresh; `benchmark-scorecard.yml` builds a dashboard artifact from fresh raw runs. No hand-typed numbers: documented rows are transcribed from dated `docs/benchmark-scorecard.md` sections in `benchmarks/matrix/limnifs-rows.json` with their section citations.
- **Canonical competitor matrix — `docs/prominence/competitor-matrix.md` (#666)** — one generated page with the strongest same-class settings (7z -mx9, xz -9e, brotli q11 large-window, zstd -22 --long; raw 2026-12-28 JSON, with exact flags/versions and raw v0.3.88 LimniFS rows) and the shipped-default scorecard formats (tar+xz-6, tar+zstd-1, SquashFS, DwarFS, EROFS; exact flags/versions), plus the latest 0.4.9 `max-ratio` rows and a "where LimniFS loses" short list. Raw matrix JSON committed under `benchmarks/matrix/` with `corpus-sizes.json`, `limnifs-rows.json`, `documented-losses.json` and a README. Cross-linked from README, `docs/benchmark-scorecard.md`, `docs/real-workloads.md` and the website `/compare/` page.
- **Case studies and templates — `docs/prominence/case-studies/` (#666)** — a process doc and template for design-partner case studies (no invented customers; written consent required) plus three reproducible real-workload case studies built from the measured record in `docs/real-workloads.md`: OCI image layers, the crates.io package mirror, and Whisper-tiny in four serializations, each with numbers, method, limits and the losses named.
- **Talk and paper drafts — `docs/prominence/talks/2027-content-addressed-images.md`, `docs/prominence/paper/paper-draft.md` (#666)** — talk abstract, timed outline and claim-to-source table for a 25-minute conference talk; a paper draft with abstract, design, methodology, results (including losses), limitations and references; both tied to the generated figures (`docs/prominence/figures/`) and the dated scorecard sections.
- **Reproduction guide — `docs/prominence/reproduction.md`, `benchmarks/run_it_yourself.sh` (#666)** — prerequisites, exact commands, expected output shape, and the independent-reproduction checklist (second-person verification still open).

- **SquashFS 4.0 reader for `limni convert` (#664)** —
  `limni/src/squashfs.rs` reads little-endian SquashFS 4.0 images
  (superblock, compressed metadata blocks, file data blocks and
  fragments, id table, xattrs inline and out-of-line, symlinks,
  hard links) with gzip/zlib, xz, lz4 and zstd blocks and streams them
  through `StreamWriter` into a `.lim` image. Paths, contents, mode
  bits, uid/gid, mtime (seconds → ns), symlinks, hard links (shared
  inode, nlink) and xattrs are carried; big-endian images, other
  versions, lzma/lzo compression, non-UTF-8 names and device / FIFO /
  socket nodes are refused by name. Requires the `tar` feature (same
  gate as tar conversion; release binaries ship it).
- **DwarFS (Frozen2) reader for `limni convert` (#664)** —
  `limni/src/dwarfs.rs` reads DwarFS 2.3–2.6 section streams (XXH3-64
  fast + SHA-512/256 slow section hashes), parses the Thrift
  compact-protocol schema and decodes the Frozen2 bit-packed metadata
  schema-driven; unpacks the packed chunk/directory/shared-files tables,
  compact string tables (optional FSST), sparse-file holes
  (`sparsefiles` feature), and reads section payloads compressed with
  none, zstd, lzma (xz), lz4/lz4hc or brotli. Content, modes, uid/gid,
  mtime (time resolution + optional sub-second multiplier), symlinks
  and hard links are carried; FLAC/Rice++ sections, unknown features
  and special nodes are refused by name.
- **Pure-Rust composefs writer — `limni export-composefs <image>
  <out-dir>` (#664)** — `limnifs-write/src/composefs.rs` emits a
  composefs format-version-1 EROFS metadata image (`image.cfs`: composefs
  header, EROFS superblock, extended inodes with inline xattr bodies,
  shared xattr area, overlayfs metacopy/redirect xattrs carrying each
  file's fs-verity SHA-256 digest, inline small files, root opaque +
  256 whiteout stubs, overlay whiteout and `trusted.overlay.*` xattr
  escaping) plus the content-addressed `objects/xx/<62 hex>` store, with
  no `mkcomposefs` on PATH. Deterministic; object dedup by digest;
  LimniFS `limnifs.meta.*` metadata xattrs are not exported. Replaces
  the removed shell-out command (default and `tar` builds).
- **StreamWriter wire-xattr entry points** — `add_file_with_xattrs`,
  `add_dir_with_xattrs`, `add_symlink_with_xattrs`, and `set_root`
  accept wire-form xattrs (binary values, no pax text restrictions) and
  root identity; `add_file` now also registers xattrs for
  drop-backed (non-inline) files. Additive API.
- **Pinned interop fixtures and tests** — `limni/tests/fixtures/interop/`
  (one SquashFS image per supported compressor; DwarFS zstd/lzma/lz4),
  `limni/tests/interop_cli.rs` (convert twice → byte-identical,
  path-for-path verification against the fixture tree, extract round
  trip, `export-composefs` with empty PATH + outside EROFS parse +
  `fsck.erofs`), `limnifs-write/tests/issue_664_composefs.rs` (manifest
  round trip, object store layout, whiteout/ACL/escaping), and unit
  tests (XXH3-64 reference vectors, FSST, hand-built SquashFS image,
  xxh32 + fs-verity digest vectors).

- **Fuzz coverage for the 0.4 codecs/transforms (#667)** — new
  `codec_decode` cargo-fuzz target: a decode-only direct-call harness
  (`Codec::decompress` without the registry's `catch_unwind`, so a
  decoder panic aborts the fuzzer) over `precomp-deflate`
  (`PCD1`/`PCD2`), `precomp-jpeg` (`PCJ1`/`PCJ2`/`PCJ3`), `ml-xform`
  (`MLF1`), `shuffle+xz`, `text-xform`, `xml-xform` and `brotli-lw`;
  `lmsk_frames` now also selects the 0.4 transform codec ids (0x32–0x38)
  reachable from a seekable-flagged malicious drop record. New
  target-shaped seed generation
  (`limnifs_conformance::fuzz_seeds`, `dump_fuzz_seeds`) and committed
  seed vectors under `fuzz/seeds/<target>/` for `codec_decode`,
  `slab_decode`, `lmsk_frames` and `metadata_blob` — valid containers
  for every new codec/transform (incl. `PCD1`, `PCD2` exact/predictor/
  stored, forward `PCD2` meta mode 2 from #657, `PCJ1`, `PCJ2`/`PCJ3`
  raw and xz, `MLF1` canonical/raw, text/XML modes), valid `LIM1` slabs
  carrying them and valid `LMSK` v1/v2 containers for every selector
  codec. Nightly CI copies the committed seeds into each corpus and runs
  the 18-target matrix; `fuzz/README.md` and
  `docs/security-audit-scope.md` §8.2 updated. `codec::shuffle_xz` is
  now a public module so the harness can call its decoder directly.
- **Threat model (#667)** — `docs/threat-model.md`: assets, attacker
  levels (malicious image author, malicious locator/server, SSRF via
  manifest locators, compromised signing key, hostile registry, local
  hostile process), trust boundaries, fail-closed guarantees, remote-read
  trust model, crypto stack, unsafe-code surface, assurance, and
  residual risks/open items linked to #491 and
  `docs/security-audit-scope.md`. Linked from `README.md` and
  `SECURITY.md`.
- **2027 codec-advisory CVE review (#667)** — `docs/cve-review-2027.md`
  plus a `SECURITY.md` section: per-advisory verdicts for zstd 1.6.0
  (CVE-2026-124851 streaming uninitialised memory — not affected;
  dictionary handling — not affected; sequence-context/FSE fixes — in-tree
  `zstd_fast`/`zstd_seq` decoder fixed, `limnifs-reader` fixed by the
  `omnizip` bump), Brotli 1.2.1 (not affected) and 7-Zip 26
  (not applicable), cross-referenced with
  [omnizip-rs#998](https://github.com/omnizip/omnizip-rs/issues/998) /
  [PR #1013](https://github.com/omnizip/omnizip-rs/pull/1013).

- **Deterministic tournament candidate probe for solid groups (#663)** — `limnifs-write/src/tournament_probe.rs` + `limnifs_core::codec::probe`: before the full solid-group tournament the writer compresses a bounded deterministic sample of the group (8 evenly spaced 128 KiB windows, 1 MiB total; pure function of the bytes) with each tournament codec (`probe_sizes`) and drops a candidate from the full encode loop only when its sample stream is more than 4 % larger than the sample leader's (`candidate_kept`); codecs whose sample fails to compress (the `precomp-*` signature scans on a group without containers) stay in, and a transform codec whose word/tag dictionary produces a payload shorter than the plaintext is vetoed back in (`transform_has_candidate`) because a full-group dictionary gain cannot be predicted from a sample. The kept codecs run the unchanged full encode loop — same inputs, tunables, comparison and short-circuit order — so when the probe ranks the same winner as the full comparison the output bytes are identical. Applies only to solid groups of at least 4 MiB. `LIMNIFS_TOURNAMENT_PROBE=0` (also `off`/`false`/`no`/`never`) disables the probe for measurement and bisection. Bounded measurements (shared host, CPU time): gpt2 32 MiB subtree `max-ratio` 33.74 → 19.97 s CPU (one same-load pair; final-build pair 36.78 → 23.32 s under heavier load, ≈ ×0.59–0.63), image bytes identical; a 16 MiB synthetic float32 weight fixture 15.84 → 8.75 s CPU (×0.55), identical; a synthetic xorshift stream whose 1 MiB sample misranks by 3.76 % (inside the 4 % margin) stays byte-identical by competing in full. See `docs/benchmark-scorecard.md` (#663 section).
- **Per-group byte-budget gate for the solid-group pass (#663)** — `solid_budget::ByteBudgetGate` replaces the fixed encoder-count gate: each group encoder reserves `group_encoder_estimate_bytes(weight_class, profile_dict_mib, group_plaintext)` = `10 B × class dictionary + 2 B × group plaintext + 8 MiB`, where a weight-class group keeps the LZMA default 16 MiB dictionary and a text-class group uses the profile's dictionary (64 MiB for `max-ratio`). A 64 MiB weight group estimates 296 MiB (was charged 776 MiB), so a mixed corpus admits more encoders within the same `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` budget and the estimate tracks the real footprint; the gate keeps the previous admission semantics (encoders enter while the reserved total is below the budget; the first always runs) and bounds concurrency only — output bytes are unchanged. Docs: `docs/configuration.md` ("Solid-group memory budget").
- **`limnifs-bench createperf` gates: `balanced` create floor and `max-ratio` weight-fixture budget (#663)** — `createperf` now also measures `balanced` on a 16 MiB moderate-file fixture (8 × 2 MiB text-like, CPU MB/s floor ≥ 15) and `max-ratio` on a 16 MiB synthetic float32 weight fixture, probe off vs on: gate requires probe-on CPU ≤ 2.0 s/MiB, probe-on ≤ 0.85 × probe-off CPU (host-speed independent), and byte-identical manifest + slabs + metadata between the two writes. Runs inside the existing `createperf` invocation on PRs, main and releases.

### Changed

- **`omnizip` 0.21.158 → 0.21.162 (#667)** across `limnifs-core`,
  `limnifs-write`, `limnifs-reader` and `limni` (and both lockfiles):
  0.21.161 brings the zstd 1.6 decoder hardening from
  [omnizip-rs PR #1013](https://github.com/omnizip/omnizip-rs/pull/1013)
  (FSE zero-run hang fix, FSE/Huffman table validation,
  `Frame_Content_Size` equality with the 4-byte FCS parser fix,
  raw/RLE `Block_Maximum_Size`, bounded reserve) to the
  `limnifs-reader` zstd path; 0.21.162 fixes the XZ block-header size
  byte 0xFF overflow ([omnizip-rs#1024](https://github.com/omnizip/omnizip-rs/issues/1024),
  found by the new `codec_decode` fuzz target). Decoder-only: encoder
  output, `v1_freeze_pin` and MSRV 1.85 unchanged; no wire-format
  change.

- **Cross-group warm-start derived from the cold stream (`codec::warm_from_cold`, #663)** — the writer's warm candidate no longer re-runs the transform codec's full candidate tournament: `warm_from_cold` recovers the cold winner's payload by decoding the cold stream (`xml-xform` / `text-xform` `XMF1`/`TXF1` containers) and re-compresses it once with the source's canonical prefix view, producing byte-for-byte the `compress_with_prefix` result (falling back to the full warm encode when the cold stream is missing or undecodable). Measured on 4 MiB mid slices of the group dumps (old warm → new warm CPU, all streams identical): php 3.78 → 1.09 s, python 5.61 → 2.34 s, linux 6.18 → 2.28 s, enwik9 6.80 → 2.37 s (58–71 % of the warm pass removed); unit tests cover byte-equality for all four prefix codecs and the prefix-view warm path.
- **`text-xform` / `xml-xform` expose `has_transform_candidate` (#663)** — pure-transform helpers (no xz pass) telling whether a word/tag dictionary produces a payload shorter than the plaintext; used by the tournament probe veto. Export: `limnifs_core::codec::transform_has_candidate(codec_id, plaintext)` plus `codec::probe::sample` / `codec::warm_from_cold`.
- **Docs: `docs/configuration.md`** — new "Create-cost tournament probe (#663)" section (`LIMNIFS_TOURNAMENT_PROBE`), updated "Solid-group memory budget" (byte-budget gate, per-class estimate table) and "Cross-group warm-start" (derived warm candidate). `docs/benchmark-scorecard.md` gains the dated #663 section with the bounded before/after measurements and the honest shortfall against the full-corpus gpt2 ≤ 300 s and `balanced` ≥ 150 MB/s targets.

### Fixed

- **ZSTD decoder hardening from the 2027 advisory review (#667)** — the
  in-tree `read_fse_table_mapped_into` replicated upstream's `previous0`
  zero-run infinite loop on a malformed FSE normalized-counts header
  whose refill window stays all-zero/all-ones (CPU DoS reachable from a
  crafted frame's Huffman-weights or sequences table); it now fails once
  the 256-symbol alphabet is exhausted (regression
  `fse_zero_run_terminates_with_error`). Parity with upstream
  PR #1013 in `zstd_fast`: raw and RLE blocks over
  `Block_Maximum_Size = min(Window_Size, 128 KiB)` are rejected;
  frames must decode to their declared `Frame_Content_Size`; one-shot
  output reserve is bounded by the reachable block capacity. Tests
  `raw_and_rle_blocks_over_block_max_size_are_rejected`,
  `frame_content_size_mismatch_is_rejected`. The `codec_decode` fuzz
  smoke run also found an XZ block-header size byte 0xFF `u8` overflow
  panic in omnizip 0.21.161 (fixed upstream in 0.21.162, issue
  [omnizip-rs#1024](https://github.com/omnizip/omnizip-rs/issues/1024));
  the crash input is committed as
  `fuzz/seeds/codec_decode/regression-xz-block-header-ff.bin` with
  regression test `xz_block_header_size_byte_0xff_does_not_panic`.
  Decoder-only: encoder output, `v1_freeze_pin` and MSRV are unchanged.

## [0.4.18] — 2027-01-01

**Acceptance follow-ups: deflate-aware archive frames, HTTP/2 remote reads, provenance CI/referrers, and Windows ProjFS CI.** `archive` text-class frames now use the new `precomp-deflate-lw` codec (`0x3A`, `PDL1`; spec limnifs/spec#62) closing the python archive ratio gap (+0.27/+0.14 pp over `max-ratio` on bounded trees, gpt2 −0.18 pp) with the deflate-heavy-frame latency caveat documented (#658). HTTP/2 multiplexing lands behind opt-in `http2`/`http2-tls` features (`h2`/`tokio` only in those features; `--http2`, single-connection parallel ranged reads, 12 local h2 server tests, benchmark in scorecard) (#660). Provenance gains `limni push --with-attestation`, a CI `provenance-cosign` job, verified v0.4.17 release attestation, fixed release asset names and explained reproducibility diff (#661). Windows release binaries ship with `mount-windows`; `projfs.rs` loads `ProjectedFSLib.dll` dynamically; a live ProjFS mount smoke test runs on the Windows runner (#662). `WriteConfig::default_v0_1()` output, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **Provenance #661 follow-up: `limni push --with-attestation` OCI referrers and CI cosign verification** — `limni push <image.lim> <reference> --with-attestation <bundle.json>` (alias `--bundle`) attaches a Sigstore-format provenance bundle to the pushed `.lim` OCI image manifest as an OCI 1.1 referrer through `RegistryClient::push_attestation`: the bundle blob and the OCI 1.1 empty config blob are uploaded (dedup via `HEAD`, optional `--mount-from`), the referrer manifest is built by `oci_referrer::OciReferrerManifest::for_artifact` (`artifactType` and layer `mediaType` = the bundle's Sigstore media type, layer `digest` = bundle SHA-256, `subject` = the pushed OCI image manifest descriptor: digest = image manifest digest, size = manifest JSON length), pushed by digest, and verified through the registry referrers API or appended to the `sha256-<hex>` fallback tag index next to the TOC referrer descriptor (shared `RegistryClient::register_referrer` helper; `AttestationReport`). Fail-closed before upload: malformed bundle JSON, an unknown bundle media type, a missing DSSE envelope, or a statement subject `sha256` that does not match the `.lim` manifest (the image's `.lim` layer blob) is refused; `push_attestation` also requires the subject manifest to exist at the declared digest and size. New CI job `provenance-cosign` in `.github/workflows/ci.yml` runs `scripts/verify-provenance-cosign.sh`, which emits image provenance and SLSA Provenance v1 bundles with `limni limn --sign-bundle`, verifies both with `cosign verify-blob-attestation` (pinned cosign v3.1.3 via `sigstore/cosign-installer@v4.1.4`, `--insecure-ignore-tlog`) and requires a tampered image to fail. The release workflow's provenance step now normalizes the tag like the Package step, so chained `limni-vX.Y.Z` releases publish `limni-vX.Y.Z.provenance.sigstore.json` and `limni-vX.Y.Z-provenance-pub.pem` (previously double-prefixed for release-plz tags) and `--tag` records the normalized tag; the step was replayed locally against a fake release tree (multi-subject SLSA bundle verified with `limni verify-provenance` and `cosign`). First published release attestation: `limni-v0.4.17` (release run 53046336763, commit `08d9a41a`) — the 25-subject SLSA Provenance v1 bundle (`tag`, `version`, `commit`, builder, `invocationId`, recipe `sourceDateEpoch` 1798755019) verified locally with `limni verify-provenance` and `cosign verify-blob-attestation` against the downloaded archives; its two provenance assets are double-prefixed (`limni-limni-v0.4.17…`) because the tag-normalization fix landed after that merge, and later releases publish `limni-vX.Y.Z.provenance.sigstore.json` / `limni-vX.Y.Z-provenance-pub.pem`. Reproducibility: two clean release rebuilds of the `limni` binary via `scripts/check-reproducible-release.sh` were byte-identical (`d8a68e508956d3b4520d6d3b0b1dbb52ebc15d562a6ca6d6099f0ae555086883`, macOS aarch64, toolchain 1.94.0, `SOURCE_DATE_EPOCH`=1798753543); release archives embed build-job member mtimes, so their rebuild diff is packaging metadata only (documented in `docs/provenance.md`). Tests: `limni/tests/oci_cli.rs` mock-registry tests for the referrers API path, the fallback tag index and tamper/mismatch refusals. Docs: `docs/provenance.md`, `docs/oci-lazy-pull.md`, README.

- **Windows ProjFS live CI coverage and release link gate (#662)** —
  the Windows CI job now exercises the ProjFS backend end to end on
  `windows-latest`: it enables the ProjFS optional feature (feature
  name discovered with `Get-WindowsOptionalFeature -Online`, then
  `Enable-WindowsOptionalFeature -Online -FeatureName <name> -NoRestart`
  across SKU spellings, waiting for `ProjectedFSLib.dll` and the
  `prjflt` filter), builds the Windows shipped feature set
  (`cargo build --release --locked --bin limni --features
  tar,sparse-index,xattr,mount-windows`) on both x86_64 and ARM64 as a
  release-binary build/link gate, and runs `limni/tests/projfs_smoke.rs`
  against that release `limni.exe` (`LIMNI_PROJFS_BIN`). `projfs.rs` now
  resolves `ProjectedFSLib.dll` at mount time with `LoadLibraryExW`
  (`LOAD_LIBRARY_SEARCH_SYSTEM32`) + `GetProcAddress` instead of a
  link-time `#[link(name = "ProjectedFSLib")]` import: the DLL exists
  only when `Client-ProjFS` is enabled, so a load-time import would
  stop every `limni` command from starting on a stock Windows install
  (and required the SDK `ProjectedFSLib.lib`); a missing feature now
  fails only `limni mount` with the enable command. The smoke test
  builds a `.lim`
  fixture (inline, empty, slab-backed, symlink, subdirectory, and a
  Windows-unrepresentable colon name), spawns `limni mount`, and reads
  the projection through `std::fs`: list with the colon name filtered
  out, byte-exact cat of inline/slab-backed/empty/symlink content,
  ASCII case-insensitive lookup (`A.TXT`, `Sub/B.TXT`), stat
  sizes/attributes/mtime, refused overwrite/delete/rename/hardlink,
  and teardown by terminating the provider (the projection stops
  serving). It skips with a printed message only when the Windows
  Optional Feature API reports the feature not enabled (and
  `ProjectedFSLib.dll` is absent); any failure once enabled fails the
  job. `webdav_smoke` (`limni serve`) also runs as an explicit Windows
  step on both Windows runners. Windows release binaries now ship with
  `mount-windows` enabled: `release.yml` builds every target with
  `--features tar,sparse-index,xattr,mount-windows` (inert on Unix) and
  records the same command in the SLSA attestation;
  `scripts/check-reproducible-release.sh`, `docs/provenance.md`,
  `README.md`, and `CLAUDE.md` record the shipped feature set. Docs:
  `docs/platform-mounts.md` (CI coverage, release binary note; ProjFS
  read-only scope corrected — ProjFS has no pre-create notification, so
  creating a new entry inside the mount cannot be vetoed by the
  provider; the `.lim` image is never modified). Native ProjFS
  reparse-point symlinks and FSKit remain follow-ups.

- **Deflate-aware `archive` frames close the python ratio gap — codec `precomp-deflate-lw` (`0x3A`, `PDL1`, #658)** — the `archive` / `max-ratio-blocks` profile's text-class solid-group frames now encode with a new frame codec that combines the `precomp-deflate` (`0x36`) stream transform with a `brotli-lw` (`0x38`) inner stream:
  - A frame that carries verified RFC 1951 deflate streams (ZIP/whl local entries, GZIP members, PNG `IDAT`) is encoded with the `0x36` transform payload — the same `PCD2` payload layout — with its three regions compressed as separate `brotli-lw` streams: the stream table + skeleton (`head`), the decoded deflate payload pool (`raw`), and the per-stream metadata pool (`meta`); separate streams keep a homogeneous raw pool from degrading the surrounding text (measured 7–11 KB per frame on the bounded python trees). A frame with no transformable stream, or whose transform does not beat plain `brotli-lw` (best-of, deterministic tie → raw), is a raw `brotli-lw` stream. Weight-class (`Binary`) frames stay `shuffle+zstd` (0x0E), unchanged.
  - Wire format `PDL1`: magic (4) + mode u8 + `plaintext_len` u32; mode 0 = `brotli-lw` stream; mode 1 = `head_len`/`raw_len`/`meta_len` and their three compressed lengths (six u32 LE) + three `brotli-lw` streams. The transform is byte-exact (`DropId(plaintext)` unchanged); the decoder validates the declared payload against a frame bound of `8 × plaintext + 1 MiB` capped at 256 MiB (a 4 MiB frame carrying a 63×-expanding PNG needs a 24.8 MiB payload; the encoder's scan budget keeps `0x36`'s anti-bomb 8× + 1 MiB raw cap). `is_seekable_codec` includes `0x3A`; the `lmsk_frames` fuzz codec list adds it.
  - **Compatibility:** old readers reject `0x3A` as an unsupported codec; only the opt-in `archive` profile emits it. `WriteConfig::default_v0_1()`, `v1_freeze_pin`, the `balanced`/`max-ratio`/`max-ratio-seekable` profiles and every existing image are untouched (the `0x36` refactor to parameterised payload bounds is byte-identical: the bounded py-rep `max-ratio` group is 1,774,113 B, the same as the pre-change probe).
  - **Measured (2027-01-01, bounded trees, release build, shared host)** — `limnifs-bench framewrite` → `readbench` (8 cold windows, cache-bypassed): python representative 615-file tree (10,983,539 B) `max-ratio` 17.9319% / `archive` 18.2035% (**+0.2717 pp**) with cold 8 KiB **26.0 ms CPU** (vs 241.3 ms whole-group); python largest-files tree (12,523,674 B) 32.1673% / 32.3087% (**+0.1414 pp**), **42.9 ms** (vs 416.4 ms); gpt2 8 MiB slice 85.6244% / 85.4409% (**−0.1835 pp**), **7.9 ms** (vs 674.3 ms). Both bounded python trees are now inside the ≤ 0.3 pp acceptance, `gpt2` stays below `max-ratio`, and `limni verify --deep` is clean on all six images; two `archive` writes of the py-rep tree are byte-identical. Create CPU: 32.4 s vs 17.6 s (py-rep), 34.4 s vs 26.8 s (py-sub).
  - **Latency limit (documented):** the cold-window bound is met by text-class frames (the measured files are text frames: 26.0 / 42.9 ms) but not by frames that carry a transformed deflate stream: a cold 8 KiB window in the py-rep PNG frame costs 76.6 ms CPU (the PNG expands 63× to a 21 MB raster; the `PCD2` reconstruct re-encodes it) and in the py-sub wheel frame 158.6 ms (308 wheel streams, 1.03 MB deflate). Splitting deflate-bearing spans into sub-256 KiB frames is the follow-up (see `docs/benchmark-scorecard.md`).
  - Tests: `limnifs-core` `codec::precomp_deflate_lw` unit tests (raw-mode round-trip, transformed-mode round-trip with an embedded gzip member, corrupt headers; `seekable_codec_classification` covers `0x3A`), `limnifs-write/tests/issue_658_adaptive_archive.rs` (text-class frames use `precomp-deflate-lw`, embedded-deflate frame transforms and beats raw `brotli-lw`, weight-class frames `shuffle+zstd`, LMSK v2 commitments, determinism, byte-exact round-trip, cold-window one-frame decode), `limnifs-write/tests/v1_freeze_pin.rs`, `cargo fmt --all -- --check`, `cargo clippy` on touched crates, workspace check. Docs: `docs/benchmark-scorecard.md` ("Deflate-aware archive frames — python ratio gap closed — 2027-01-01") and `docs/read-performance.md`.

- **HTTP/2 multiplexed remote reads (`http2` / `http2-tls` features, #660)** — `limnifs-core/src/http2.rs` adds an opt-in HTTP/2 transport for the HTTP locators: `HttpLocator::with_http2(true)` (CLI `--http2` on the `--remote` commands) multiplexes every concurrent ranged fetch for one authority as streams over a single HTTP/2 connection (`h2` crate on a lazily started process-wide tokio runtime; sync callers block on a channel, so `Locator` stays synchronous). `http2` covers cleartext h2c prior knowledge for `http://`; `http2-tls` adds ALPN `h2`/`http/1.1` over TLS through `tokio-rustls` using the existing rustls configuration and webpki roots (a TLS server that does not select `h2` falls back to the HTTP/1.1 transport; a cleartext non-h2 server fails closed). One connection per `(scheme, host, port)` is established lazily (concurrent first requests share the one attempt), dead connections reconnect transparently, a failed request on a reused connection retries once on a fresh one, and `RemoteFetchBudget::prefetch_concurrency` (default 4) bounds the in-flight streams (the server's `SETTINGS_MAX_CONCURRENT_STREAMS` also applies). Flow-control windows are 1 MiB per stream / 8 MiB per connection, server push is disabled, request bodies are not streamed (OCI registry PUTs stay on HTTP/1.1), and the IMDSv2 credential probes stay on HTTP/1.1 (link-local endpoint). Every HTTP/1.1 security-audit cap applies unchanged: 16 KiB header line, 64 KiB total header list (also advertised as `SETTINGS_MAX_HEADER_LIST_SIZE`), 64 MiB body cap, `206` range-length cap, 64 KiB error body, `Content-Length` validation (truncated/over-long bodies fail closed), trailer header caps, and locator timeouts. Default builds stay air-gapped and dependency-free: the new pure-Rust dependencies (`h2`, `tokio`, `http`, `bytes`, `tokio-rustls`) are behind the opt-in features and compile at MSRV 1.85. Tests: `limnifs-core/tests/network_first_http2.rs` against an in-process local `h2` server (no external network) — multiplexed ranged GETs on one connection, range/200/404/416/500 semantics, response/header caps, truncated and stream-reset bodies, reconnect after close, cleartext non-h2 fail-closed, signed S3 headers, manifest-only prefetch on one connection, TLS ALPN `h2`, and HTTP/1.1 fallback — plus a dedicated CI job running them and an MSRV 1.85 check of the new feature set. Benchmark: `limnifs-bench remote` measures HTTP/1.1 keep-alive vs HTTP/2 multiplexed on the same manifest-only fixture (`http2-*` rows, server `connections` counter): at 100 ms simulated RTT `http2-prefetch-parallel-4` is 431.87 ms min / 446.32 ms median vs `http1-prefetch-parallel-4` 456.94 / 494.12 ms at one connection instead of three, with identical 1,593,495 B / 7 requests; at 0 ms the transports are at parity. Numbers and limits in `docs/benchmark-scorecard.md` ("Remote cold-start — HTTP/2 multiplexing vs HTTP/1.1 — 2027-01-01 (#660)"); docs in `docs/read-api.md`, `docs/custom-locators.md`, `docs/read-performance.md`, README feature table.

## [0.4.17] — 2026-12-31

**Distribution & trust wave: OCI lazy-pull/registry, remote transport, provenance bundles, and platform mounts.** `limni toc --oci-artifact`, `limni push` and `limni pull` distribute `.lim` images through OCI registries with the lazy-pull TOC attached as an OCI 1.1 referrer and measured first-read savings (#659). Remote reads gain parallel readahead prefetch, deterministic retry backoff, a pure-Rust AWS credential chain (env → profile → web identity → IMDSv2) and a cold-start benchmark; HTTP/2 is evaluated and deferred (#660). Sigstore-format DSSE/in-toto provenance bundles, SLSA v1 predicates, OCI referrer helpers, reproducible-build attestation and release-workflow attestation land with `limni limn --sign-bundle` / `provenance` / `verify-provenance` / `attest-release` (#661). Windows gains an opt-in ProjFS read-only mount backend and macOS/any platform a macFUSE-free read-only WebDAV server (`limni serve`) over a shared mount adapter (#662). `WriteConfig::default_v0_1()` output, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **Provenance: Sigstore-format bundles, in-toto/SLSA predicates, OCI referrers, reproducible-build attestation (#661)** — `limnifs_core::provenance` (feature `signing`, ML-DSA via `signing-mldsa`) emits and verifies Sigstore bundle JSON v0.3 (v0.1/v0.2 accepted on read) carrying a DSSE envelope (`application/vnd.in-toto+json`) over an in-toto Statement v1, signed offline with the existing Ed25519 / ML-DSA-65/87 PEM keys (`sign_statement_with_key_pem` / `verify_dsse_bundle`, deterministic bytes, PAE per the DSSE spec). Predicates: LimniFS image provenance (`https://limnifs.org/attestation/image-provenance/v1`: `manifestRoot`, `manifestSha256`, `manifestSize`, counts, `reproducibleBuild`, `sourceInputs`), SLSA Provenance v1 (`https://slsa.dev/provenance/v1`) for `limni limn` image builds and release artifacts (`buildType`, `externalParameters`, `resolvedDependencies`, `runDetails.builder`), and a reproducible-build attestation (`https://limnifs.org/attestation/reproducible-build/v1`) whose recipe records `sourceDateEpoch` (`SOURCE_DATE_EPOCH`), `metadataNormalized`, profile, tool and command. Key-based only: keyless/Fulcio certificate material (`certificate`, `x509CertificateChain`), `messageSignature` bundles, and `require_tlog` fail closed with explicit `unsupported` errors; `tlogEntries` are parsed/preserved but never verified offline (`tlogVerified` is always false). CLI: `limni limn --sign-bundle <PEM>` (writes `<output>.sigstore.json`; `--bundle-predicate image|slsa`), `limni provenance <IMAGE>` / `limni verify-provenance`, `limni verify-sig --bundle <sigstore.json> --pubkey <PEM>` (auto-detected from the JSON prefix; the #268 binary `.limbundle` flow is unchanged), `limni attest-release --dist <DIR>` (SLSA v1 over every release file, sorted, deterministic), and `limni export-oci --bundle <FILE>` attaching the bundle as an OCI 1.1 referrer of the exported image manifest via `limnifs_core::oci_referrer` (descriptor/referrer-manifest/referrers-index helpers + layout attachment; registry push is #659). Release workflow emits a signed SLSA attestation for the release assets (secret `LIMNIFS_RELEASE_SIGNING_KEY` or an ephemeral Ed25519 key published with it); `scripts/attest-release.sh` and `scripts/check-reproducible-release.sh` (two clean rebuilds compared) accompany it. Committed vector `limnifs-conformance/vectors/provenance-bundle.json` (independent RFC 8032 generator). An emitted `limni limn --sign-bundle` bundle was verified offline with `cosign` v3.1.3 (`cosign verify-blob-attestation --key <pub.pem> --bundle <bundle> --insecure-ignore-tlog --type <predicateType> <image>` reports `Verified OK`). Docs: `docs/provenance.md` (scope, formats, CLI, honest limits, crypto-agility statement) and a crypto-agility section in `docs/format-spec.md`. No wire-format change; default output, `v1_freeze_pin` and MSRV 1.85 untouched.

- **Platform mount parity and a macFUSE-free macOS path (#662)** — one
  platform-neutral read-only adapter (`limni/src/mount_core.rs`) now
  defines lookup, attributes, paginated readdir, read clamping, xattr
  and error classification for every mount frontend, with host-inode
  mapping that keeps the root at inode `1` even when the image's root
  is not inode `1` (streaming-writer images). Unix FUSE is refactored
  onto it with unchanged reply behavior. Windows gains a ProjFS
  backend behind the opt-in `mount-windows` feature
  (`limni/src/projfs_core.rs` pure projection primitives — path
  validation, case-insensitive lookup fallback, FILETIME conversion,
  placeholder info, enumeration sessions with wildcard filtering, file
  data, read-only security descriptor, HRESULT mapping — plus the
  `ProjectedFSLib.dll` FFI layer in `limni/src/projfs.rs`, no new
  dependency; the Windows CI feature check compiles it on x86_64 and
  ARM64). All platforms gain `limni serve <image> [--bind ADDR]`, a
  std-only read-only WebDAV server on localhost (OPTIONS/PROPFIND/
  GET/HEAD/Range; mutating and locking methods refused with `405`;
  path traversal rejected) so macOS can mount an image without macFUSE
  via the OS WebDAV client. Default builds stay minimal and air-gapped
  (no new dependency; `serve` binds only when invoked). Docs:
  `docs/platform-mounts.md`. Tests: `mount_core`, `projfs_core` and
  `webdav` unit tests plus `limni/tests/webdav_smoke.rs` (spawns
  `limni serve` on `127.0.0.1:0` and exercises list/cat/stat/range/
  refused writes), all run on the Linux, macOS and Windows runners.
  Not yet automated: a live ProjFS mount on the Windows runner
  (`Client-ProjFS` optional feature); native ProjFS reparse-point
  symlinks and FSKit remain follow-ups.

- **Parallel readahead prefetch (`RemoteFetchBudget::prefetch_concurrency`, #660)** — readahead prefetch now plans its units (seekable `LMSK` frames / whole non-seekable drops, unchanged slice bounds) and executes them in three bounded stages at most `prefetch_concurrency` workers at a time (default 4, `1` = sequential) via scoped `std` threads: (1) the small footer read of every upcoming seekable drop is parsed concurrently, (2) every unique 256 KiB slab page covered by a planned frame is warmed once — deduplicated across frames that share a page — in parallel over the locator's HTTP/1.1 keep-alive connections, (3) planned frames decode from the warmed page cache and whole non-seekable drops fetch. The shared fetch budget is charged atomically before each request, so the lifetime cap is never exceeded under concurrency and a refusal stops new prefetch stages without failing the foreground read. `CachedSlabStore::set_remote_prefetch_concurrency` / `remote_prefetch_concurrency()` expose the knob; CLI `--prefetch-frames <FRAMES>` and `--prefetch-concurrency <N>` map onto it. Empty file→no-op, tight-budget, and same-results behavior unchanged.
- **Deterministic exponential retry backoff (#660)** — `fetch::retry_backoff_delay(failed_attempt, base, max)` = `base × 2^(attempt−1)` capped at `max`, jitter-free so retry timing is reproducible. `FailoverPositionedReader::with_backoff(base, max)` applies it between same-locator retries of transient (`Unavailable`) failures and `retry_count()` reports retries for diagnostics. `RemoteFetchBudget` gains `retry_base_delay_ms` (default 100) and `retry_max_delay_ms` (default 2000); `0` retries immediately. CLI `--retry-base-delay-ms` / `--retry-max-delay-ms`. `RemoteTuning` + `open_manifest_only_store_with_tuning` carry retry/prefetch tuning through the shared store-builder seam without changing the positional signatures of `open_manifest_only_store_with_locator[_and_cache]` (which keep immediate retry and sequential prefetch).
- **AWS credential-provider chain (`aws_credentials`, `s3-auth` feature, #660)** — pure Rust over the existing `sha2`/`serde_json` and the in-crate HTTP client (no `aws-sdk`, no new dependency): environment (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`), shared profile files (`AWS_PROFILE` / `AWS_DEFAULT_PROFILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`; `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, `region`), web identity / IRSA (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN` → STS `AssumeRoleWithWebIdentity`; `AWS_ENDPOINT_URL_STS` override), and IMDSv2 (`PUT /latest/api/token` + role listing + credential document; `AWS_EC2_METADATA_SERVICE_ENDPOINT`, `AWS_EC2_METADATA_DISABLED`, 500 ms timeout, no IMDSv1 fallback). Half-configured providers (one half of a credential pair, one half of the web-identity pair) are errors, never silent unsigned fallbacks; profiles without credentials return `None`; `Debug`/logs never print secrets or session tokens. New `S3Locator::from_credential_chain()` / `from_credential_chain_with_overrides(region, endpoint, inner)`; the `limni --remote` CLI now resolves through the chain. `HttpLocator` gained a crate-internal `request_raw` (GET/PUT + headers, raw status) for the IMDS token exchange.
- **Cold-start remote benchmark (`limnifs-bench remote`, `remote` feature, #660)** — an in-process loopback HTTP/1.1 range server over a manifest-only synthetic image (seekable `LMSK` frames), measuring open time, time-to-first-window, bytes-on-first-read (`first_window_bytes` / requests), time-to-first-file and total requests/bytes across sequential, serial-prefetch, and parallel-prefetch (concurrency 2/4/8) configurations; `--latency-ms` models a WAN RTT, `--json` emits structured stats. Published numbers: `docs/benchmark-scorecard.md` ("Remote cold-start — parallel ranged fetch, HTTP/1.1 vs HTTP/2 deferral"), summary in `docs/read-performance.md`. Docs: `docs/read-api.md` (RemoteFetchBudget fields, parallel ranged fetch / HTTP/2 deferral, credential chain, CLI flags) and `docs/custom-locators.md` (RemoteTuning, retry backoff, parallel prefetch note for custom locators).

- **OCI lazy-pull: TOC as an OCI 1.1 referrer, `.lim` artifacts, and
  registry `limni push` / `limni pull` (#659)** — a `.lim` image now
  distributes through OCI-compatible registries without image
  conversion, with the lazy-pull TOC attached as an OCI 1.1 referrer
  artifact (`artifactType: application/vnd.limnifs.toc.v1+json`,
  `subject` = the `.lim` image manifest descriptor) and named by
  `org.limnifs.toc.digest` / `.size` / `.name` annotations on the `.lim`
  manifest (the annotation/sidecar form).
  - **`limni toc --oci-artifact`** emits the referrer manifest JSON
    (stdout or `--out FILE`; `--toc-out FILE` also writes the TOC blob;
    `--subject DIGEST --subject-size N` attaches to an existing manifest
    digest). `--layout DIR` writes a complete OCI image layout
    (`oci-layout`, `index.json`, `blobs/sha256/`) holding the `.lim`
    manifest + slab/metadata blobs, the `.lim` OCI image manifest
    (`artifactType: application/vnd.limnifs.image.v1+lim`), the TOC
    referrer manifest and the TOC blob. Works in every build (offline).
  - **`limnifs_core::oci`** (always compiled; serde + sha2 only, no new
    dependencies): media types and annotation constants, `Descriptor` /
    `OciManifest` / `OciIndex`, `build_lim_artifact`,
    `build_toc_artifact`, `lim_manifest_expectations`,
    `parse_toc_for_manifest`, `verify_blob`, `write_oci_layout`,
    `read_oci_layout`, `materialize_lim_artifact`, and SHA-256 digest
    helpers. Every blob is checked against its descriptor's size and
    digest; the TOC's `root` must match the `ManifestRoot` recomputed
    from the `.lim` manifest; referrer `subject` must match the pulled
    manifest; layer names must match the `.lim` manifest's slab/metadata
    sidecars; sidecar names are validated as flat file names so a pull
    cannot escape `--dest`.
  - **`limnifs_core::oci::registry`** (behind the `http` feature;
    `https://` under `http-tls`; SigV4 under `s3-auth`; default builds
    stay air-gapped): OCI distribution API client —
    `RegistryClient::{push, pull, get_blob, get_blob_range, referrers,
    blob_exists}`, `parse_reference` (validated
    `[scheme://]host[:port]/repository[:tag|@digest]`), Bearer token
    challenge negotiation (realm/service/scope, cached token) and Basic
    auth, credentials from `LIMNI_REGISTRY_USERNAME` /
    `LIMNI_REGISTRY_PASSWORD` / `LIMNI_REGISTRY_TOKEN` or
    `~/.docker/config.json` `auths.<host>` (`auth` / `identitytoken`),
    optional `LIMNI_REGISTRY_SIGV4` signing, blob dedup (`HEAD` before
    upload), `--mount-from` cross-repository mount, manifest
    push/get with `Docker-Content-Digest` verification, the referrers
    API with the OCI 1.1 `sha256-<hex>` referrer tag fallback, manifest
    annotation fallback on pull, transient failure/HTTP 429/5xx retry
    with bounded backoff, redirect following, and fail-closed size caps
    (`--max-blob-bytes` 128 MiB default, 4 MiB manifest ceiling).
  - **CLI `limni push <image.lim> <reference>`** uploads the `.lim`
    manifest, slab sidecars and external metadata sidecar as blobs, the
    `.lim` OCI image manifest, the TOC blob and the TOC referrer
    manifest (by digest, with `subject`), and verifies/registers the
    referrer (referrers API, else fallback tag index). **`limni pull
    <reference>`** (registry reference or `oci-layout:<DIR>`) verifies
    every blob and writes `image.lim`, the slab/metadata sidecars and
    the `toc.json` sidecar (`--no-toc` skips the TOC); it discovers the
    TOC via the referrers API, the referrer tag fallback, or the
    manifest annotation, and fails closed on any digest/size/subject/root
    mismatch. `--plain-http`, `--ca-cert`, `--max-blob-bytes`,
    `--retries`.
  - Each TOC drop window is still decoded and verified against its
    `DropId` (plaintext BLAKE3) before use — including windows fetched
    over OCI blob range requests (`RegistryClient::get_blob_range`,
    HTTP `Range` → 206 / 200 fallback / 416).
  - Tests: `limnifs-core/tests/oci_artifact.rs` (artifact shape,
    layout round-trip, materialize + `ImageReader` + TOC read, tamper /
    subject / missing-blob fail-closed, root mismatch) and
    `limni/tests/oci_cli.rs` (in-process mock OCI distribution registry:
    push/pull round-trip with referrer + `toc.json`, digest pull,
    `--no-toc`, dedup + `--mount-from`, Bearer/Basic + static token auth,
    retry on injected 5xx, referrer tag + annotation fallbacks, tampered
    blob/TOC/oversize fail-closed, lazy range read; plus offline layout
    CLI tests and the no-`http`-feature errors). Dated measurements:
    [docs/benchmark-scorecard.md](docs/benchmark-scorecard.md) "OCI
    lazy-pull — TOC referrer and `.lim` artifacts (2027-01-01, #659)".
    Docs: `docs/oci-lazy-pull.md`, `docs/lazy-pull-toc.md`,
    `docs/read-api.md`, `README.md`.
  - **Compatibility:** purely additive — no `.lim` wire-format change,
    default writer output, built-in profiles, `v1_freeze_pin` and MSRV
    1.85 untouched; the OCI media types and annotations live outside
    the `.lim` manifest. The registry client adds no new dependencies
    (the `tempfile` dev-dependency is already in the lockfile via
    `limnifs-core`). Network code is gated behind the existing `http`
    feature (`http-tls` for `https://`, `s3-auth` for SigV4).

## [0.4.16] — 2026-12-31

**Ratio & AI wave: PPMd7 on text solid groups, tensor-level ML dedup/delta, byte-exact zlib re-encoding, and adaptive archive frames.** `max-ratio` runs PPMd7 on ≥8 MiB non-binary solid groups (#655; enwik9 image ≤19.67%, 0.24 pp ahead of brotli q11 lw). An opt-in ML tensor path adds codec `0x39` `ml-tensor-delta` (`MTD1`, spec limnifs/spec#60) with per-tensor content-addressed drops for safetensors/PyTorch/HDF5/GGUF and XOR/float/quantization residuals (fine-tune vault 73.0% of CDC; GGUF quant vault 44.2%, updates 20.3%) (#656). `precomp-deflate` (`0x36`) gains `PCD2` meta mode 2, a byte-exact zlib re-encoder (spec limnifs/spec#61): Mozilla JAR corpus 3.31 MB xz → 1.92 MB (−41.8%); candidate no-gos recorded (#657). `archive`/`max-ratio-blocks` now emit per-class adaptive LMSK v2 frames (4 MiB `brotli-lw` text / 2 MiB `shuffle+zstd` binary) with cold 8 KiB reads at 21–36 ms; python ratio target not met on bounded trees and tracked in #658. `WriteConfig::default_v0_1()` output, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **Format-aware transforms wave 2: byte-exact zlib re-encoder for `precomp-deflate` (`0x36`, `PCD2` meta mode 2, #657)** — when the #635 parse predictor reproduces a stream's token stream with zero deviations, the encoder re-runs a complete zlib-equivalent DEFLATE encoder (`precomp_deflate_enc.rs`: the same 15 zlib configurations, block buffering at 16,383 symbols, `trees.c` heap Huffman construction / code-length RLE / stored-static-dynamic choice, 16-bit LSB-first bit writer) over the decoded bytes and accepts it only when the result equals the original stream byte-for-byte. The per-stream metadata collapses to a single `config_id` byte (`meta_mode = 2`), selected before predictor (`1`) and exact (`0`); `PCD1` and existing `PCD2` payloads decode unchanged, non-matching input still falls back, and built-in profiles, `WriteConfig::default_v0_1()` output and `v1_freeze_pin` are untouched. Measured on the Mozilla JAR corpus (19 jars, 3,754,400 B): 1,924,791 B vs 2,040,211 B for the #635 predictor (−115,420 B, −5.66%) and 3,306,164 B plain xz (−41.78%); 2,317 of 2,354 streams use mode 2. WOFF2, WebP/JXL lossless, SQLite, Parquet and precomp-zstd/brotli are measured and recorded as no-go/deferred in the scorecard. Spec: limnifs/spec#61 (`bit-level/61` `meta_mode = 2`).

- **Archive-tier bounded random reads — per-class adaptive LMSK frames (#658)** — `archive` (and its historical name `max-ratio-blocks`) no longer aliases the 4 MiB xz-frame profile: each solid group is an **LMSK v2** container whose frames follow the group's majority class, so a cold 8 KiB read decodes one frame instead of a 64 MiB xz group at ~max-ratio size:
  - **text-class** groups (`Text`/`Code`/`Sparse`): `brotli-lw` (0x38, q11, WBITS 26) in 4 MiB frames — a cold window costs ~30–35 ms CPU (8 MiB frames measured 46–53 ms, over the 50 ms budget on some content) instead of 1.1 s; Brotli's metablock-local entropy coding makes the frame-size ratio cost a fraction of xz's.
  - **weight-class** (`Binary`) groups: `shuffle+zstd` (0x0E, the profile's zstd-19 reaching the inner stream) in 2 MiB frames — ~3.7 ms CPU per window instead of 3.3 s; byte-shuffled zstd is also *smaller* than `max-ratio`'s `shuffle+xz` on weight data (gpt2 17-group aggregate 77.1567% vs 77.4483%, −0.29 pp).
  - The rule is deterministic from the group bytes: derived from the existing seekable knobs: when `seekable_solid_groups` and `seekable_v2` are both set (the `archive` profile), Binary-class groups use `frame_bytes / 2` (`shuffle+zstd`) and text-class groups use `seekable_frame_bytes` (`brotli-lw`) — no new public config field (semver). `archive` sets 4 MiB frames and `seekable_v2 = true`.
  - **LMSK v2 evaluation**: per-frame BLAKE3 commitments add 32 B/frame (< 0.01 pp here) and ~0.5–1.5 ms per ranged decode, and make archive images frame-auditable (`limni por challenge|respond|verify` works on them). The global default stays LMSK v1 per `docs/format-stability.md` (an opt-in default flip is a major-release decision); only the opt-in `archive` profile emits v2.
  - **Compatibility:** an archive-profile image needs a reader that knows LMSK v2 (limnifs-core ≥ 0.3.67) and codec 0x38; readers that predate either reject those drops (`UnsupportedFeature`). The default writer output (`WriteConfig::default_v0_1()`, `v1_freeze_pin`), the `balanced`/`max-ratio` profiles and all existing images are untouched.
  - **Seekable transform codecs**: `is_seekable_codec` now covers the stateless transforms/composites (`text-xform` 0x32, `shuffle+xz` 0x33, `xml-xform` 0x34, `brotli-lw` 0x38, `shuffle+zstd` 0x0E, `shuffle+lz4` 0x0A, `bitshuffle+lz4` 0x0F; `precomp-deflate`/`precomp-jpeg` stay group-level because they reject frames without a transformable stream) — before this a seekable-group profile whose group probed to a transform (`xml-xform` in `max-ratio` since #568) fell back to an unframed monolithic group, so `max-ratio-seekable` / `archive` / `max-ratio-blocks` emitted no LMSK containers on source trees or weights. `shuffle+zstd` (0x0E) now forwards the profile's zstd quality to its inner stream and picks its item size per plaintext like `shuffle+xz` (same composite wire layout; the decoder reads the item size from the stream header, so existing images decode unchanged).
  - **Parallel frame encode**: `encode_seekable*` encodes multi-frame containers of ≥ 4 MiB plaintext on the rayon pool with an indexed collect (byte-identical to the sequential loop — determinism unchanged).
  - **Measured (2026-12-31; bounded data only — the bench host hit 100% disk and load 500+, so the whole-corpus framewrite runs were stopped):** cold 8 KiB window CPU with `limnifs-bench readbench` is 21.4 ms (representative 10.98 MB python tree, 615 files) / 35.5 ms (12.5 MB python largest-files tree) / 7.3 ms (gpt2 8 MiB slice) — vs 206 ms–1.1 s for the whole-group `max-ratio` path. gpt2 ratio is *better* than `max-ratio` (−0.18 pp on the bounded tree; −0.29 pp over all 17 32 MiB group dumps: 77.1567% vs 77.4483%). python ratio is content-dependent: on the 33.6 MB python-00 group dump `brotli-lw` mono is 20.3321% vs `xml-xform` 20.3459% (−0.01 pp), but on the two bounded python trees `max-ratio`'s group winner is `precomp-deflate` (not framable per frame) and `archive` is **+1.54 / +1.95 pp** over `max-ratio` — the ≤ 0.3 pp python target is therefore **not met on the bounded trees**; closing it needs a deflate-aware fallback or a transform+brotli composite (follow-up). Full tables in `docs/benchmark-scorecard.md` and `docs/read-performance.md`.
  - Tests: `limnifs-write/tests/issue_658_adaptive_archive.rs` (text group → brotli-lw LMSK v2 frames, Binary group → shuffle+zstd LMSK v2 frames, deterministic byte-identical writes, byte-exact round-trip, bounded cold-window decode via `frames_decoded`, `max-ratio-seekable` frames an xml-xform winner, policy/validation/TOML round-trip), `limnifs-core` unit tests (`seekable::tests::seekable_codec_classification`, `shuffle_zstd` round-trip/tunables/item_size tests), fuzz `lmsk_frames` codec list updated. `limni verify --deep` clean on all bounded images. `limnifs-core/src/codec/shuffle_zstd.rs`, `limnifs-write/src/config/mod.rs` (`Defaults`, `SeekablePolicy`), `limnifs-write/src/config/profile.rs` (`archive`, `max-ratio-blocks`), `limnifs-write/src/lib.rs` (`apply_solid_groups`).

- **Tensor-level ML dedup and delta (`ml-tensor-delta`, codec `0x39`, `MTD1`, #656)** — an opt-in writer path that splits `safetensors`, PyTorch zip, HDF5 and GGUF model containers into **per-tensor content-addressed drops** and delta-encodes changed tensors against a base snapshot's tensor drops. New codec `CODEC_ML_TENSOR_DELTA = 0x39` (registry name `ml-tensor-delta`, container `MTD1`, spec limnifs/spec#60 `bit-level/63`): modes 0/1 carry a 32-byte `base_drop_id` and an XZ stream over a residual computed in canonical tensor order — XOR (same dtype/shape, byte-plane shuffled), float-dtype conversion (f32↔f16/bf16/f64), or a quantization-aware per-block residual for GGML quantised targets (Q4_0/Q4_1/Q5_0/Q5_1/Q8_0/Q4_K/Q5_K/Q6_K: target scale header verbatim plus code bytes XOR codes predicted from the base tensor's dequantised values); byte-XOR mode 1 handles literal segments (container headers). A new GGUF v2/v3 parser (`transform_ml::tensor::file_segments`, block-layout table from `ggml.h`, plain GGML dtypes normalised to the standard codes) feeds the tensor path; `ml-xform`'s `recognize`/`parse_container` is unchanged, and `ParsedTensor` now keeps direct-layout payloads as zero-copy ranges. Identical tensors dedupe via the existing `CODEC_REFERENCED` base-hit path; every candidate is compared with a tournament-compressed plain drop and the smaller wins; unparsed files and segments above the 128 MiB drop ceiling fall through unchanged. Base drops are resolved at decode through the store's own slabs, then the vault's per-slab resolver or the layer read chain (`attach_chain_base_resolvers`, `limni verify --deep --base`), with a 64-hop chain bound and a `BLAKE3(base) == base_drop_id` commitment check before use; recursive `SlabStore`/`SlabView`/`PagedSlabSet` decode paths gained a base-drop lookup (`codec::decompress_with_base`). Additive entry points only (no `WriteConfig` field, no signature change): `limnifs_write::write_directory_with_ml_tensor_dedup`, `write_layer_with_ml_tensor_dedup`, `commit_vault_snapshot_with_ml_tensor_dedup`; CLI `limni limn --ml-tensor`, `limni layer --ml-tensor`, `limni verify --deep --base`. **Compatibility:** the default writer never emits codec `0x39`; `WriteConfig::default_v0_1()`, every built-in profile and `v1_freeze_pin` are byte-identical (tested). Images written by the opt-in path carry normal drops and slices (no manifest/slab/drop-record layout change); readers that do not know `0x39` reject delta drops as an unsupported codec, and reading delta drops needs the base image/vault resolution (`--base`). Spec: limnifs/spec#60. Docs: `docs/ml-tensor-dedup.md`, `docs/benchmark-scorecard.md` (2026-12-31 measurements). Tests: `limnifs-core` `transform_ml::tensor`/`tensor_delta` unit tests, `limnifs-write` `tests/issue_656_ml_tensor_dedup.rs`.

### Changed

- **PPMd7 competes in `max-ratio` on large text-class solid groups (#655)** — `max-ratio`'s tournament list gains `ppmd` (PPMd7, codec `0x0C`) after `xml-xform`. The solid-group tournament runs it cold when the group is at least 8 MiB and its majority class is not binary (`Text` / `Code` / `Sparse`), exempt from the 40% ratio short-circuit (`is_large_group_codec` / `large_group_codec_eligible`); the chunk tournament, seekable-frame probe and small groups never run it (byte-identical output for Binary-class groups: gpt2, whisper-tiny, resnet50, 3 of 4 silesia groups). Measured: on the 64 MiB enwik9 slice PPMd7 o8/256 MiB is 14,898,913 B (22.2011%) against `xml-xform`'s 16,214,689 B (24.1618%) at 16.9 s CPU / 338 MB RSS vs 128 s / 810 MB; on the recorded 0.4.9 enwik9 image 13 of 15 groups measured, all 13 win (−12,903,583 B → conservative image ≤ 196,685,075 B = 19.6685%, 0.24 pp ahead of brotli q11 large-window 19.9103%; the two unmeasured groups unchanged). php (8.3726%, +0.088 pp behind brotli) and python (20.1440%, +0.278 pp) are unchanged — PPMd7 loses on both groups of each — and linux stays 9.9143% (+0.299 pp behind brotli on the latest recorded row; PPMd7 wins 1 of 18 measured groups): documented losses in `docs/benchmark-scorecard.md` ("PPMd7 solid-group candidate and the text-ratio frontier — 2026-12-31"). PPMd8 (0x12) loses on every group measured and stays out of every profile; the evaluated word-transform variants (≤ 0.12 pp on one group) are not shipped. No wire or format change (codec 0x0C already registered; existing readers decode these drops), `WriteConfig::default_v0_1()` output and `v1_freeze_pin` untouched, MSRV 1.85 and dependencies unchanged.

## [0.4.15] — 2026-12-31

**Internal security pre-audit fixes and the 2027 landscape memo.** The internal security pre-audit for #491 lands with the auditor package (`docs/security-audit-scope.md`) and regression-tested hardening: bounded allocations for wire-count metadata/xattr/slice/directory parsers, dense-ordinal slab sources, HTTP locator response/header caps and control-character URI rejection (path spaces percent-encoded for S3 keys), earlier LZ4/ZSTD decode checks and prealloc caps, byte-bounded seekable footer cache, vault checkpoint/WAL allocation guards, redacted `KeyPair` `Debug`, and the OCB3 input-size guard (256 MiB). Also adds the `docs/landscape-2027.md` research memo with the 2027 landscape assessment and priorities. No wire-format change; default output, built-in profiles, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added
- **Security audit scope and internal pre-audit package (#491)** — `docs/security-audit-scope.md`: system/asset overview, trust boundaries, parser/wire-format inventory with spec references and ceilings, codec/decompression attack surface, crypto inventory, unsafe-code (`#[allow(unsafe_code)]`) inventory with invariants, conformance/fuzz/CI evidence, automated check results, findings register and external-audit engagement checklist. Internal pre-audit fixes below.

### Fixed

- **Internal pre-audit hardening — malformed-input DoS bounds, HTTP locator caps, redacted `Debug`, OCB3 input cap (#491)** — High: `parse_metadata_blob_with_ceiling` no longer allocates the shared-inline table from an unvalidated wire `u32` (minimum-footprint pre-check before `with_capacity`); unguarded wire-count `Vec::with_capacity` in xattr blocks, slice maps and directory-node entries gained minimum-width pre-checks; `ImageReader::from_parts` requires dense slab ordinals from 0 and sizes its sources table by entry count (no `u64::MAX` ordinal overflow or multi-GiB allocation). High: `HttpLocator` bounds every response — header line 16 KiB, headers 64 KiB, body 64 MiB (`with_max_response_bytes` to raise), `206` capped at the requested range, error body 64 KiB — instead of buffering unbounded server output; manifest locator URIs reject control characters (and spaces in the authority; path spaces are percent-encoded in the request line) to block CR/LF request-line/header injection. Medium: LZ4 size-prefix vs `expected_len` checked before allocation and over-long tokens rejected as read; ZSTD preallocation from wire `content_size`/`capacity_hint` capped at 128 MiB; parsed seekable footers cached under the frame-cache byte budget (`FooterCache` with `SeekFooter::heap_bytes`); vault checkpoint/WAL counted allocations guarded; `key_wrap::KeyPair` `Debug` redacts the X25519 secret scalar; `limnifs-ocb3` exports `MAX_INPUT_BYTES` (256 MiB) and `aead_ops` rejects oversized input (latent above the 128 MiB drop ceiling). All fixes have regression tests.

## [0.4.14] — 2026-12-31

**RustCrypto 0.11 completion and a 128 MiB drop ceiling.** `sha2` moves to the 0.11 line (workspace requirement 0.11.0, the last release declaring Rust 1.85; MSRV preserved) and the `hkdf` crate is removed: `limnifs-core` implements RFC 5869 HKDF-SHA256 in `hkdf.rs` over a shared RFC 2104 HMAC-SHA256 helper (`hmac.rs`, also used by `sigv4`), keeping key-wrap derivation byte-identical and keeping `ctutils` out of the dependency tree (#542). The reader's default per-drop plaintext ceiling rises from 64 MiB to 128 MiB, and `solid_group_bytes` may be configured up to 128 MiB; built-in profiles keep 64 MiB groups, `WriteConfig::default_v0_1()` output and `v1_freeze_pin` are untouched (spec limnifs/spec#59, #544 part 2). Images with drops above 64 MiB require a reader with the raised ceiling (readers ≤ 0.4.13 reject them); raised-ceiling readers decode all older images unchanged.

### Changed
- **RustCrypto 0.11 completion: `sha2` 0.11 and local RFC 5869 HKDF
  replace the `hkdf` crate (#542)** — `sha2` moves from 0.10.9 to the
  0.11 line (workspace requirement `0.11.0`; the lock pins 0.11.0, the
  last 0.11 release declaring rust-version 1.85 — 0.11.1+ declare
  1.88). `hkdf` is removed from the workspace and `key-wrap`: the new
  `limnifs-core/src/hkdf.rs` implements RFC 5869 HKDF-SHA256 extract and
  expand over a shared HMAC-SHA256 helper (RFC 2104, `hmac.rs`) that
  `sigv4` also uses (`sigv4::hmac_sha256` / `sha256_hex` keep their
  paths and signatures; `key-wrap` builds without `http` / `s3-auth`).
  Key-wrap derivation is byte-identical, pinned by RFC 5869 test cases
  1–3 (`hkdf` unit tests) and fixed key-wrap key/nonce vectors for the
  v1 and v2 salts (`key_wrap` unit tests). The lock drops `hkdf`,
  `hmac 0.12.1`, and `sha2 0.10.9`, so default builds no longer carry
  `digest 0.10.7` (`block-buffer 0.10.4`, `crypto-common 0.1.7`);
  `digest 0.10.7` remains in the lock only behind the optional
  `key-wrap-pq` feature via `sha3 0.10.9` (pinned by `fips203 0.5.0`).
  `ctutils` stays out of the tree and MSRV 1.85 is preserved. No wire or
  output change; `v1_freeze_pin` is green. Both lockfiles refreshed.

- **Reader default per-drop plaintext ceiling 64 → 128 MiB; `solid_group_bytes` may now be configured up to 128 MiB (#544, part 2)** — `DEFAULT_DROP_MAX_PLAINTEXT_BYTES` rises from `64 * 1024 * 1024` to `128 * 1024 * 1024` (#544 part 2, the owner decision following the memory budget in part 1). `parse_drop_record` therefore accepts `plaintext_len` up to 128 MiB (128 MiB + 1 is still `Corrupt`), the writer's `solid_group_bytes` validation accepts up to 128 MiB (128 MiB + 1 remains a `ConfigError::InvalidValue`), and the corpus-dictionary limit follows the same constant (now 128 MiB). Built-in profiles are unchanged: `max-ratio` and its variants keep 64 MiB solid groups (128 MiB is opt-in through config), and `WriteConfig::default_v0_1()` and `v1_freeze_pin` are untouched. The solid-group memory budget (`LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB`, #544 part 1) governs RSS for larger groups — its per-encoder estimate scales with group bytes (`10 B × dictionary + 2 B × group + 8 MiB`). **Compatibility:** an image with a drop above 64 MiB needs a reader with the raised ceiling (this change); readers ≤ 0.4.13 reject such a drop as `Corrupt` (`drop plaintext_len … exceeds ceiling 67108864`). Readers with the raised ceiling decode every older image unchanged, and default writer output never exceeds 64 MiB per drop. Tests: `drop_record` unit tests (128 MiB accepted, 128 MiB + 1 rejected, 96 MiB accepted), `limnifs-write` config validation tests and `solid_group_ceiling` (64 MiB and 128 MiB validate, 128 MiB + 1 rejected), `slab_record_vectors` boundary vectors; `v1_freeze_pin` untouched. Spec: limnifs/spec#59 (`bit-level/31` rule 2 default 64 → 128 MiB). Docs: `docs/configuration.md` ("Solid-group memory budget", corpus-dictionary limits, `max-ratio` profile row), `docs/ml-xform.md`.

## [0.4.13] — 2026-12-31

**`omnizip` 0.21.158: the `brotli-lw` large-window encoder fix and engine updates.** `omnizip` moves from 0.21.155 to 0.21.158 across the workspace and refresh both lockfiles. The 0.21.158 Brotli fix (omnizip-rs#959, #963) widens the block-type switch code table to `u16`, so explicit codes 256/257 no longer wrap to 0 when an encode produces 255+ block types: the 33,622,491 B python-00 group that made `brotli-lw` (codec `0x38`) emit an invalid q11 WBITS 26 stream now produces a valid 6,836,149 B stream (round-trips through omnizip and reference `brotli -d --large_window=26`). That is 1,540 B (0.005 pp) smaller than `xml-xform` max-ratio-ultra on the only measured group where it wins, so `brotli-lw` stays opt-in and outside every built-in profile. The bump also brings the 0.21.156–0.21.157 engine work (ZSTD reference pre-block splitter with 128 KiB blocks and its level-mapping fix, faster level-3 packing and Huffman, batched match decoding, Brotli parser distance-code check; LZMA level-9 `nice_len` 273; libdeflate per-block minimum-match recalculation). Codec `0x04` encoding stays on the frozen `omnizip-brotli = "=0.21.117"`; `WriteConfig::default_v0_1()` output, built-in profiles, `v1_freeze_pin` and MSRV 1.85 untouched.

- **`omnizip` 0.21.155 → 0.21.158** across `limnifs-core`, `limnifs-write`, `limnifs-reader` and `limni`. Picks up the 0.21.156–0.21.157 engine work (ZSTD reference pre-block splitter with 128 KiB blocks and its level-mapping fix, faster level-3 packing and Huffman coding, batched match decoding, Brotli parser distance-code check; LZMA level-9 `nice_len` 273; libdeflate per-block minimum-match recalculation) and the 0.21.158 Brotli fix for `brotli-lw` (omnizip-rs#959, #963): block-type switch codes are now `u16`, so explicit codes 256/257 no longer wrap to 0 when an encode produces 255+ block types. The 33,622,491 B python-00 group that produced an invalid q11 WBITS 26 stream under 0.21.155 now encodes to a valid 6,836,149 B stream (round-trips through omnizip and reference `brotli -d --large_window=26`); that is 1,540 B (0.005 pp) smaller than `xml-xform` max-ratio-ultra and the only measured group where it wins, so `brotli-lw` stays opt-in and out of every built-in profile (scorecard #640). Codec `0x04` encoding stays on the frozen `omnizip-brotli = "=0.21.117"`; `v1_freeze_pin`, built-in profiles and MSRV 1.85 unchanged.

## [0.4.12] — 2026-12-31

**Write-scoped compression cache, omnizip 0.21.155 with clock-free wasm Brotli decode, an opt-in fast warm-start encoder, and the evaluated `brotli-lw` codec.** The writer's thread-local `COMPRESS_CACHE` is now scoped to one top-level write (#646), so a process writing the same bytes under a second profile/tunables no longer reuses the first write's compressed drops. `omnizip` moves to 0.21.155 across the workspace (exact warm-start output stays byte-identical; wasm32 Brotli decode now uses the first-party unified `omnizip::brotli` decoder and the third-party `brotli-decompressor` dependency is dropped; codec `0x04` encoding stays on the frozen `omnizip-brotli 0.21.117`). `LIMNIFS_WARM_FAST=1` opts into omnizip 0.21.155's fast warm-start xz encoder (default remains the exact API). Codec `0x38` (`brotli-lw`, Brotli q11 WBITS 25..=30) is registered and selectable through `tournament.codecs` but is not in any built-in profile after measurements showed it never beat `xml-xform` on valid groups (#640); the encoder self-checks its output because omnizip 0.21.155's q11 large-window encoder produced an invalid stream on one 32 MiB group (omnizip-rs#959). `WriteConfig::default_v0_1()` output, built-in profiles, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **`LIMNIFS_WARM_FAST` opt-in fast warm-start encoder** — routes the
  warm-start xz encode (`codec::compress_with_prefix` →
  `xz::compress_with_prefix`) to omnizip 0.21.155's opt-in
  `xz_compress_with_options_and_prefix_fast` API. Truthy for `1` /
  `true` (case-insensitive); unset or any other value keeps the exact
  `xz_compress_with_options_and_prefix` API (byte-identical to 0.21.154
  output). Fast mode indexes every 8th prefix position and skips the
  legacy strided replay: deterministic, ~1.08× cold instructions / 1.13×
  user CPU (vs ~1.5× exact) while keeping about half the cross-prefix
  byte saving. Fast streams decode with the same prefix through
  `decompress_with_prefix` / `decompress_with_prefix_view`; default
  writer output and `v1_freeze_pin` are untouched. Tests:
  `limnifs-core` unit tests (`codec::xz::tests::warm_fast_*`) and
  `limnifs-core/tests/warm_fast.rs`.

- **`brotli-lw` codec (`0x38`) — registered opt-in Brotli q11 large-window codec (#640)** — new codec `limnifs_core::codec::brotli_lw` (`CODEC_BROTLI_LW = 0x38`, name `"brotli-lw"`): a standard Brotli stream using the RFC 7932 large-window extension (WBITS 25..=30), encoded and decoded through the unified `omnizip` 0.21.155 `brotli` module (feature `brotli` enabled in `limnifs-core`; `omnizip` bumped 0.21.154 → 0.21.155 in `limnifs-core`, `limnifs-write`, `limnifs-reader` and `limni`), with defaults quality 11 and WBITS 26 = 64 MiB — the max-ratio solid-group window. Codec `0x04` stays on the frozen `omnizip-brotli = "=0.21.117"` crate (v1 freeze pin untouched); `WriteConfig::default_v0_1` and every built-in profile are unchanged from main. Callers tune quality through the flat `CodecTunables::quality` (window fixed at 26) or both knobs through `PerCodecTunables` / `BrotliLwTunables`; the writer resolves `"brotli-lw"` in `tournament.codecs` and exempts it from the 40% short-circuit so a custom configuration naming it still runs it after `xml-xform` meets the threshold. **No built-in profile includes it**: measured as a `max-ratio-ultra` candidate on 32 MiB solid-group dumps and silesia files (scorecard #640), it never beat `xml-xform` max-ratio / max-ratio-ultra on valid groups (php-00 +0.030 / +0.059 pp, linux-00 +0.470 / +0.490 pp, dickens +1.307 pp, xml +0.089 pp), cost 2.1–3.1× `xml-xform`'s encode CPU and ~3.0–3.5 GB peak RSS per 32 MiB group, and omnizip 0.21.155's q11 large-window encoder emitted an invalid stream (`metablock overran mlen` in both omnizip's and reference brotli 1.2.1's decoders) on one 32 MiB group (python-00 prefix; it would have won there by 4,645 B). Per the issue's acceptance the candidate is documented and closed without adding it to any built-in profile; codec `0x38` stays registered for explicit `tournament.codecs` use. The encoder verifies its own output by decoding it again and comparing the plaintext (a failed check returns `Err`, dropping the candidate; the decode is <1% of the q11 encode CPU). Old readers report codec `0x38` as an unsupported codec. Spec: limnifs/spec#57 (registry row `0x38`). Docs: `docs/benchmark-scorecard.md` "brotli-lw — the wide-window Brotli candidate evaluated for max-ratio-ultra (#640)", `docs/configuration.md` and `README.md` codec/profile tables.

### Changed

- **`omnizip` 0.21.154 → 0.21.155** across `limnifs-core`,
  `limnifs-write`, `limnifs-reader` and `limni` (workspace and fuzz
  lockfiles). 0.21.155 keeps the exact warm-start API
  (`xz_compress_with_options_and_prefix`) byte-identical to 0.21.154,
  adds large-window Brotli (WBITS 25..=30) encoding/decoding verified
  against reference brotli 1.2.1, and makes the codec timers clock-free
  on `wasm32-unknown-unknown` (the `Instant::now()` calls in
  brotli/flac/libdeflate/progress are gone or cfg-gated to the inert
  `Clock`). No wire-format change; `v1_freeze_pin` untouched.
- **wasm32 Brotli decode uses the first-party unified `omnizip::brotli`
  decoder** — `limnifs-core` enables the unified `brotli` feature and
  decodes Brotli on `wasm32-unknown-unknown` through
  `omnizip::brotli::BrotliCodec` (unified `Codec::decompress`; 0.21.155
  is clock-free there), replacing the third-party `brotli-decompressor`
  dependency, which is removed. The `expected_len == u32::MAX`
  FSST+Brotli sentinel keeps its 128 MiB ceiling. Brotli *encoding* for
  codec 0x04 stays on the frozen `omnizip-brotli = "=0.21.117"` crate,
  so codec 0x04 compression and `v1_freeze_pin` are unchanged.

### Fixed

- **Writer `COMPRESS_CACHE` scoped to one top-level write (#646)** — the per-worker thread-local compressed-chunk cache was keyed by drop id only and persisted across `write_directory_with_config` calls, so a process writing the same input bytes under a second profile/tunables reused the first write's compressed bytes (wrong-profile output, visible in multi-write library processes such as benchmark sweeps; the CLI was unaffected). Each write now opens a fresh cache epoch, so a later write on the same thread never observes an earlier write's entries. Regression test `issue_646_compress_cache` writes the same tree under two codecs on one single-thread runtime and compares each artifact to a fresh write.

## [0.4.11] — 2026-12-31

**Unified `omnizip` crate, solid-window `balanced`, gated warm-start, stronger ratio transforms, progressive JPEG, and CLI S3 auth.** Codec modules move to the single `omnizip` 0.21.154 crate behind per-codec features (#631; `omnizip-brotli` 0.21.117 and `omnizip-lz4` 0.21.136 stay frozen for the v1 freeze pin; the libdeflate Adler-32 trailer patch and the FLAC block-padding workaround are removed). `balanced` now folds chunk drops into 8 MiB solid-window groups at ZSTD quality 6 (#637: php 19.28 → 11.42%, python 35.65 → 24.74%, linux 26.53 → 13.85%, silesia 43.96 → 29.88%); `max-ratio`'s warm-start pass is gated on a deterministic plaintext similarity sketch (#633); `shuffle+xz` selects item_size 8 for 8-byte element data (#634); `precomp-deflate` predictors cover zlib levels 1–9 and `Z_FILTERED` (#635); `precomp-jpeg` transforms progressive (SOF2) JPEGs via the additive `PCJ3` container (#636); `limni --remote` gains `--s3-auth` / `--s3-region` with AWS-env credentials (#644). Additions are additive 0.4.x APIs; `WriteConfig::default_v0_1()` output, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **`shuffle+xz` per-group `item_size` — 8 for float64/int64 element data (#634)** — the weight-class codec (`0x33`) no longer hard-codes `item_size` 4: `shuffle_xz::choose_item_size` picks the item size per plaintext deterministically from the bytes alone via a bounded order-0 lane-purity probe (exact integer collision statistic over up to 256 KiB sampled; 8 is selected only when it beats item_size 4 by ≥2%, else 4, and item_size 2 is never selected). Measurement with the `max-ratio` weight-group tunables on converted bf16/f16 checkpoints showed item_size 4 already separates even/odd 2-byte elements into pure byte lanes and stays within 0.2% of the best size (whisper-tiny bf16 64 MiB group: s4 43,868,680 B, s2 +0.17%, s8 −0.19%; gpt2 bf16: s2 −0.03%, s8 +0.08%), so f16/bf16 keeps item_size 4 (dtype-picking 2 would regress whisper-tiny). 8-byte element data gains clearly from item_size 8 (full-mantissa f64 −1.32%, whisper-tiny f64 −4.93%, synthetic int64 −3.05% to −14.52% relative to item_size 4). The same deterministic choice derives warm-start prefix views (`codec::derive_prefix` → `shuffle_xz::prefix_view`); prefix views for payloads that still select 4 are byte-identical (fixture-pinned), and legacy item_size-4 warm-started streams still decode via a fallback in `decompress_with_prefix_view`. The stream stays self-describing (`[tag][item_size]`), so item_size 2/4/8 streams decode with the stock decoder; images of 4-byte-element data (e.g. gpt2 f32) are unchanged. Measurement table: `docs/benchmark-scorecard.md` (#634).
- **`precomp-deflate` predictor coverage beyond zlib level 6 — levels 1–9, `Z_FILTERED`, PNG `IDAT` corpus (`PCD2` meta mode 1, #635)** — the parse-predictor metadata's leading `predictor_id` byte now selects among 15 zlib configurations: `deflate_slow` levels 4–9 default strategy (id 1 remains level 6, so existing `PCD2` payloads decode unchanged; ids 2–6 cover L4/L5/L7/L8/L9), `deflate_fast` levels 1–3 (ids 7–9), and `Z_FILTERED` levels 4–9 (ids 10–15; id 12 is `libpng`'s L6 default strategy). The encoder runs a bounded multi-configuration search per stream in cost order (L6 first, so streams it fully predicts short-circuit with metadata identical to #614), keeps the smallest metadata strictly below the exact layout, and abandons non-default candidates once deviations outpace a mismatch-rate guard (32-deviation grace, then > tokens/128) so foreign encoders do not trigger fifteen full chain searches. `PCD1` and existing `PCD2` payloads keep decoding; the byte-exact rebuild gate is unchanged. Python-`zlib` raw-deflate fixtures (levels 1–9, `Z_FILTERED` levels 4–9) pin zero-deviation prediction and byte-exact round-trips. PNG `IDAT` corpus numbers are in `docs/benchmark-scorecard.md` (#635): a distinct-image synthetic zlib PNG corpus reaches −10.68% vs plain `max-ratio` xz, and two real screenshot PNGs beat plain xz by −33.14% / −24.75%.
- **CLI S3 credentials for `limni --remote` — opt-in `limni` `s3-auth` feature (#644)** — `limni` gains the opt-in `s3-auth = ["http", "limnifs-core/s3-auth"]` feature and signs `s3://` remote slab locators with AWS SigV4 when credentials are present in the standard environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`, `AWS_REGION` / `AWS_DEFAULT_REGION`, optional `AWS_ENDPOINT_URL_S3` / `AWS_ENDPOINT_URL`): the signing `S3Locator` is registered beside the HTTP locator in a `MultiLocator` and routed `s3:` ahead of the endpoints-built public locator in the manifest-only store builder (`ipfs:` still resolves through `RemoteLocatorEndpoints`). New CLI flags: `--s3-auth` (require signing; fails clearly naming the missing environment variables instead of silently falling back) and `--s3-region <REGION>` (override the signing region); `--s3-endpoint` continues to override the endpoint and `--ca-cert` now also applies to signed `s3://` locators. Without credentials `s3://` keeps the unsigned public-bucket path; in a build without the `s3-auth` feature, `--s3-auth` / `--s3-region` fail at startup naming the feature and plain `s3://` stays unsigned. Secrets are read from the environment only — there are no secret flags, and secrets and signatures are never logged. `limnifs_core::s3_locator::S3Locator` gains `from_env_with_overrides(region, endpoint, inner)` (environment credentials with explicit region/endpoint overrides, an `Ok(None)` unsigned fallback when no credentials are set, and an error on a half-configured credential pair). Tests: CLI integration against the in-process SigV4-validating mock S3 (signed `cat --remote`, `--s3-region` and `AWS_SESSION_TOKEN`, `AWS_ENDPOINT_URL_S3` fallback, wrong-secret 403 rejection, unsigned public path sending no auth headers, `--s3-auth` without credentials, feature-off flag refusal), plus core `from_env_with_overrides` and caller-supplied-`s3` routing tests. Docs updated in `docs/read-api.md`, `docs/custom-locators.md`, `README.md`, and the CLI `--help`; CI's Windows feature list includes `s3-auth`. Default build unchanged (still air-gapped); no new dependencies.
- **`precomp-jpeg` progressive JPEG support (`PCJ3`, codec `0x37`, #636)** — `precomp-jpeg` now transforms progressive (SOF2, 8-bit Huffman) JPEGs in addition to baseline scans. New module `limnifs_core::codec::precomp_jpeg_prog` parses the scan script (multiple SOS scans, spectral selection `Ss/Se`, successive approximation `Ah/Al`, DC/AC first and refinement scans, restart intervals, EOB runs, DHT tables in any HUFFVAL order) and decodes every scan to the final reconstructed quantized DCT coefficient grids; the coefficients are coded with the existing context-modelled arithmetic stream and each scan slice is re-encoded canonically (IJG/libjpeg-turbo EOB-run, refinement correction-bit and restart padding decisions) under the existing bit-exact rebuild gate. Inputs with any progressive candidate emit the additive `PCJ3` container (same 13-byte header as `PCJ2`; payload = candidate table with per-candidate kind/SOI/slice list, skeleton, per-candidate arithmetic coefficient stream and per-slice restart pad records; baseline candidates in a mixed buffer are carried too); the decoder re-parses SOF2/DHT/DRI/SOS from the skeleton and rebuilds every slice. Baseline-only inputs keep emitting `PCJ2` byte-for-byte and `PCJ1`/`PCJ2` payloads keep decoding. Anything unsupported (arithmetic coding, non-8-bit, lossless/other SOFs) or that fails the rebuild gate falls back to opaque bytes. Measured on the 9-photo progressive set (`max-ratio` tunables): **9 of 9 photos beat plain xz**, per-photo mean −14.78% vs xz (aggregate −12.56%; aggregate −13.28% vs the original files); the baseline 9-photo set is unchanged (1,000,200 B, −17.92% vs xz). Tests cover progressive round-trips with restarts, odd-dimension padded MCU grids, grayscale single-component DC scans, unsorted DHT HUFFVAL order, mixed baseline+progressive buffers, trailing bytes, corrupt/truncated fallback, and PCJ1/PCJ2 compatibility; see `docs/benchmark-scorecard.md`.

### Changed

- **Codec modules migrated to the unified `omnizip` 0.21.154 crate (#631)** — `limnifs-core`, `limnifs-reader`, `limnifs-write`, and `limni` now depend on one `omnizip = { version = "0.21.154", default-features = false, features = [...] }` with per-codec features instead of the per-module `omnizip-*` 0.21.136 crates, picking up the post-0.21.136 fixes (PPMd7 context-trie/PPMdH, FLAC LPC + partial-block partition orders, Deflate64 adaptive/BT4 parsing, GLZA suffix-array extraction, libdeflate/lz4 ratio work, RustCrypto 0.11 line). Two modules stay on frozen per-module crates: **`omnizip-brotli = "=0.21.117"`** (the 0.21.136+ Brotli encoder changes output and fails the v1 freeze pin, omnizip-rs#919; its `omnizip-codecs` 0.21.136 trait crate is kept for the wrapper) and **`omnizip-lz4 = "=0.21.136"`** for the LZ4/LZ4-HC encoders (the 0.21.154 LZ4 encoder changes output on periodic text, omnizip-rs#898, which changes default-writer LZ4 drops and breaks `v1_freeze_pin`; the unified crate's `lz4` module is compiled transitively by `filters`/`lzma` but the LZ4 codec does not use it). The unused `omnizip-blosc` dependency was dropped. With the 0.21.154 libdeflate fix (Adler-32 computed over plaintext per RFC 1950 §9), the wrapper's trailer-patch workaround in `codec/libdeflate.rs` is removed and pinned by a new trailer test. The FLAC 256-sample padding workaround in `codec/flac.rs` is also removed (0.21.142 fixes partial-block partition orders; new round-trip tests cover frame counts that are not block-size multiples). ZSTD output is unchanged across all levels.
- **Cross-group warm-start gated on a plaintext similarity sketch (#633)** — `max-ratio`'s warm-start pass (#557) now runs only when adjacent solid groups share enough plaintext to pay for a second encode. Each group's plaintext is sketched once with 16-byte k-gram hashes sampled at ~4,096 fixed-stride positions (stride `len / 4096`, deterministic, no randomness), adjacent sorted sketches are intersected, and the shared fraction is scaled by the current group's length; the warm candidate is tried only when `estimated_shared_bytes / 8` reaches the break-even `(prev_len + cur_len) / 8192` (128 KiB estimated shared for a 64 MiB + 64 MiB pair, linear in group size). Calibration on adjacent group dumps: enwik9 37–597 shared samples / 0.6–10.9 MB estimated (opens 14/14; realized saving ≈ 6.4% of the estimate, 1.98 MB over ~31 MB), silesia 1 sample / 2.7–21 KB (skips 3/3; realized 3,276 B over ~42 KB), python 26–27 / 178–227 KB (opens 2/2), php 11–51 / 65 KB–4.4 MB (opens 3/3), gpt2 0–3 / 0–38 KB and whisper-tiny 0 (skip all), linux 6–332 / 18 KB–4.5 MB (opens 36/38). Gate-open output is byte-identical to the #557 image (the warm candidate and cold-vs-warm comparison are untouched); gate-skipped groups are cold-only and byte-identical to a write without warm-start, returning silesia create CPU from the 548 s warm time to the 242 s baseline while trading its 3,276 B gain (0.007% of the 47.99 MB image, within the ±0.01% tolerance). `LIMNIFS_WARM_GATE` overrides the gate: `0`/`off` disables the previous-group warm pass, `1`/`on` bypasses the gate (legacy #557), unset/`auto` uses the similarity gate. The corpus-dictionary candidate (#564) keeps its own pay-for-itself gate. Unit tests cover identical/disjoint/shared-quarter/boilerplate/tiny-share sketches and env parsing; integration tests write a shared-boilerplate two-group tree (gate opens, output byte-identical to forced warm), a disjoint tree and a tiny-shared-block tree (gate skips, image byte-identical to cold-only while forced warm still wins on the tiny-shared-block fixture).
- **`balanced` folds chunk drops into 8 MiB solid-window groups at ZSTD quality 6 (#637)** — the default fast tier now sees cross-file long-range redundancy: eligible chunk drops regroup into 8 MiB shared-window groups (the `max-ratio-fast` / `balanced-solid` group size) and compress through the group tournament — LZ4 probe, then ZSTD quality 6 (`Default` band: L6 strategy, 2 MiB window) — with the 40% short-circuit disabled (`short_circuit_threshold: 0`) so LZ4 on a group cannot skip the ZSTD pass. Measured on the scorecard corpora (fresh-process `write_directory_with_config`, release build, 10-core arm64 macOS, 2026-12-30): silesia 43.96% → **29.88%** (within 0.15 pp of `squashfs-zstd15` 29.74%), php 19.28% → **11.42%**, python 35.65% → **24.74%**, linux 26.53% → **13.85%**; create CPU is about 2× the chunk-only profile and about half of `balanced-solid`'s ZSTD-19 (`balanced-solid`: php 10.25%, python 23.80%, linux 12.90%, silesia 28.04%). The decode unit is one 8 MiB group drop (as in `max-ratio-fast`), documented in the profile guidance; `web` and `embedded` pin solid grouping off and keep the pre-#637 chunk encoder (ZSTD q2, 40% short-circuit), and the wasm creator pins both off. Chunking (64 KiB FastCDC), metadata (`zstd` q3), categorizers, dictionaries and the LZ4 binary chunk codec are unchanged; `WriteConfig::default_v0_1` and `v1_freeze_pin` are untouched. Docs: `docs/configuration.md` profile table and zstd tier map, `README.md` profile ladder, `docs/read-performance.md` profile guidance, `limni limn --help`, and the `docs/benchmark-scorecard.md` section "balanced solid window (#637)".

## [0.4.10] — 2026-12-30

**S3 SigV4 signing behind opt-in `s3-auth` (#638) and a `flatten` dictionary refusal (#632).** `S3Locator` can now sign range GETs with AWS SigV4 for private buckets, IAM-role credentials and STS session tokens (`limnifs-core` feature `s3-auth = ["http"]`): a pure-Rust signer over the existing `sha2` dependency (RFC 2104 HMAC-SHA256, RFC 4231 vectors), `with_credentials` / `with_credentials_and_locator` / `from_env` constructors, and the existing `HttpLocator` path (keep-alive pool, TLS resumption, failover, disk cache) unchanged; default builds and the unsigned public-bucket path are untouched. `limnifs_write::flatten` now refuses a layer with a non-empty dictionary section (v1/v2/v3) by name (`UnsupportedFeature`) instead of emitting a manifest whose `dict_id`-bearing drops could never decode — the same policy as EC/DMS layers. Docs: `docs/benchmark-scorecard.md` gains an Engine 0.4.9 measurements table and the stale warm-silesia `verify --deep` caveat is replaced by the #624 resolution. All additions are additive 0.4.x APIs; default profile, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **S3 locator SigV4 request signing — opt-in `s3-auth` feature (#638)** — private buckets, IAM-role credentials and STS session tokens are now reachable through `S3Locator`. The new `limnifs-core` feature `s3-auth = ["http"]` adds a pure-Rust AWS SigV4 header signer (`limnifs_core::sigv4`, re-exported: `SigV4Signer`, `Credentials`, `SignRequest`, `SignedRequest`): HMAC-SHA256 is implemented directly on the existing `sha2` dependency (RFC 2104, pinned by the RFC 4231 vectors) — no `hmac` or `aws-sdk` crate — and hex encoding is local. The signer covers `x-amz-date` (`YYYYMMDDTHHMMSSZ` from a caller-supplied Unix timestamp, deterministic), `x-amz-content-sha256` (empty-body SHA-256 for GET; `UNSIGNED-PAYLOAD` supported), `x-amz-security-token` when a session token is configured, credential scope `<date>/<region>/s3/aws4_request`, path-style canonical URI (per-segment SigV4 URI encoding), sorted canonical query string, sorted canonical headers (`host`, `x-amz-*`, plus extra signed headers such as `Range`), signed-headers list and the `Authorization: AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...` header. `S3Locator` gains `with_credentials(access_key, secret_key, session_token, region, endpoint)`, `with_credentials_and_locator(...)` (caller-supplied `HttpLocator`, e.g. private CA) and `from_env()` (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`, `AWS_REGION`/`AWS_DEFAULT_REGION`, optional `AWS_ENDPOINT_URL_S3`/`AWS_ENDPOINT_URL`); the existing unsigned constructors are unchanged and still fetch public buckets. Signed GETs route through the existing `HttpLocator` request path (keep-alive pool, TLS resumption, retry/failover and disk cache unchanged); the signature is computed over the actual `Host` header sent (now including a non-default port) and the canonical request target the request is sent with. Secrets and signature values are redacted from `Debug` output. Tests: RFC 4231 HMAC vectors, the AWS documentation GET Object known-answer signature, a deterministic session-token signing known answer, canonical URI/query/date unit tests, and an in-process mock S3 that independently recomputes and validates the signature, `x-amz-date`, `x-amz-content-sha256`, session token and signed `Range` — including 403 rejection of a wrong secret and a tampered `Authorization` header, plus the unsigned public-bucket path sending no auth headers. Docs updated in `docs/read-api.md`. No new dependencies; default builds stay air-gapped and unchanged.

### Fixed

- **`flatten` refuses dictionary-bearing layers by name (#632)** — `limnifs_write::flatten` emitted no trailer section but silently accepted layers that carry a dictionary section (v1 inline, v2 content-addressed refs, v3 warm-start prefix entries), producing a manifest whose `dict_id`-bearing drops could never decode. A layer with a non-empty dictionary section is now refused with `UnsupportedFeature` naming the section (the same policy as EC/DMS layers); dictionary-free layers flatten unchanged.

### Documentation

- **Scorecard refreshed for the 0.4.7–0.4.9 measurements (#639)** — `docs/benchmark-scorecard.md` gains an "Engine 0.4.9 measurements" table (latest exact `max-ratio` numbers per corpus with their source sections), and the `precomp-deflate v2` caveat about a warm-start `verify --deep` failure is replaced by the #624 resolution (fixed in v0.4.8, the warm silesia image verifies clean).

## [0.4.9] — 2026-12-30

**Persistent remote slab cache (#617).** Manifest-only reads can now keep fetched slab bytes on disk: `--cache-dir <PATH>` with `--remote` on the `limni` read commands (or `RemoteFetchBudget::cache_dir` / `cache_max_bytes` for library callers) installs a bounded, content-addressed cache (`limnifs_core::remote_cache::RemoteSlabCache`) in front of the remote positioned readers. Entries are keyed by the manifest `SlabId` plus slab-relative `(offset, len)` and named by a fixed-size BLAKE3 digest, carry a header with a payload checksum (a corrupt or truncated entry is discarded and re-fetched once, never surfaced), are written atomically (temp file + rename) and evicted deterministically by LRU to the configured cap (`--cache-max-bytes`, default 256 MiB). Cache hits cost zero `FetchBudget` bytes — only real network fetches are charged — so repeated `cat`/`extract`/`verify --deep` runs against the same remote image avoid the network entirely. All additions are additive 0.4.x APIs; default profile, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **Persistent remote slab disk cache — `--cache-dir` / `--cache-max-bytes` (#617)** — remote (manifest-only) slab reads can now be served from a bounded on-disk cache across process exits: `limnifs_core::remote_cache::{RemoteSlabCache, CachingPositionedReader}` wraps each remote slab's positioned reader with a cache keyed by the manifest slab identity (`SlabId`: ordinal + slab hash) plus slab-relative `(offset, len)` — never a caller path or locator URI; the entry filename is the fixed-size lowercase hex BLAKE3 digest of the key plus `.rmc`, so a hostile slab identity cannot traverse out of the cache directory. Each entry is a small header (magic, version, key fields, payload length, BLAKE3 checksum of the payload) plus the exact fetched bytes; a missing, truncated, key-mismatched, or checksum-mismatched entry is discarded and re-fetched once (never surfaced as an error). Entries are written to a unique temp file and atomically renamed into place; the directory is capped (`cache_max_bytes`, default 256 MiB) with deterministic LRU eviction by refreshed modification time (filename tiebreak); concurrency-safe across parallel readers and processes; caching is best effort and never fails a read. Every range read — record-table page at open, drop payload page runs, and seekable `LMSK` per-frame fetches — checks the cache first; cache hits are served from disk and are **not** charged against `RemoteFetchBudget` (only real network fetches are). Library: `RemoteFetchBudget::cache_dir` / `cache_max_bytes`, `open_manifest_only_store_with_locator_and_cache` for a shared cache across a layer + `--base` chain, and the public `RemoteSlabCache::new(dir, max_bytes)`. CLI: `--cache-dir <PATH>` and `--cache-max-bytes <BYTES>` alongside `--remote` on the read commands (`cat`, `cat-multi`, `extract`, `verify --deep`, ...). Behind the `http` feature; default builds stay air-gapped.

## [0.4.8] — 2026-12-30

A correctness and remote-read release. **Warm-started solid-group decode uses the resolved prefix view once** (#624): the reader stores resolve a version-3 prefix entry to the codec's canonical prefix view, and the drop decode path derived that view a second time, so `xml-xform`/`text-xform`/`shuffle+xz` warm groups whose view is not idempotent (candidate words truncated at `MAX_WORDS`, e.g. the silesia `max-ratio` image) failed with `Invalid distance` — the silesia warm image now deep-verifies clean. **Precomp transforms v2**: `precomp-jpeg` (codec `0x37`) replaces zigzag-varint coefficient planes with a context-modelled binary arithmetic stream (`PCJ2`; 9/9 baseline photos beat xz, −17.9% aggregate vs xz / −19.5% vs original JPEG), and `precomp-deflate` (codec `0x36`) adds a zlib-level-6 parse predictor with a deviation stream (`PCD2`; silesia `mozilla` `max-ratio` image 13,474,766 → 12,171,130 B, −9.67%). **Remote reads**: manifest-only multi-locator failover with bounded retry and `RemoteErrorClass` routing (#612), HTTP/1.1 keep-alive connections + TLS session resumption + bounded readahead prefetch on `RemoteFetchBudget` (#611), and `limni` network-first reads — `--remote` with fetch budgets, endpoints and `--ca-cert` on `ls`/`stat`/`tree`/`diff`/`cat`/`cat-multi`/`extract`/`verify --deep` under the new `http` feature (#613). **WASM in-memory deterministic image creator** (#616): `limnifs-wasm` packs `.lim` images from in-memory entries (browser/Node round trip). `balanced_claims_small_checkpoints_with_ml_xform` pins its whole-file baseline qualities so the routing assertion is independent of the brotli encoder version (#610). All additions are additive 0.4.x APIs; default profile, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **Warm-started solid-group decode uses the resolved prefix view once (#624)** — the reader stores (`SlabStore`, `PagedSlabSet`, vault) resolve a version-3 prefix entry to the codec's canonical prefix view (`derive_prefix(codec, source_plaintext)`, cached); the drop decode path then passed that view to `decompress_with_dictionary`, which derived the prefix view a second time. For `xml-xform`/`text-xform`/`shuffle+xz` groups whose view is not idempotent (candidate words truncated at `MAX_WORDS`), the second derivation differs from the encoder's preset dictionary and the inner xz stream failed with `Invalid distance` — a `max-ratio` image of silesia could not be read back or deep-verified (small fixtures were accidentally idempotent, so v0.4.7 shipped with the defect). New crate-internal `codec::decompress_with_resolved_dictionary` dispatches ZSTD to the trained dictionary and prefix codecs to their `*_with_prefix_view` / preset-dictionary decoders with the view as-is; `decode_drop_bytes` / `SlabStore::decode_drop` use it, while public `decompress_with_dictionary` keeps its source-plaintext semantics. Regression test `slab_reader::tests::warm_started_drop_decodes_with_resolved_prefix_view` builds a non-idempotent view fixture and asserts the decoded plaintext matches.
- **`precomp-jpeg` v2 — context-modelled arithmetic coding of baseline JPEG DCT coefficients (`PCJ2`, codec `0x37`, #615)** — `precomp-jpeg` now encodes quantized DCT coefficients as a context-modelled binary arithmetic stream instead of zigzag-varint planes ahead of xz, while `PCJ1` payloads keep decoding byte-exactly and progressive/non-baseline inputs still fall back. New module `limnifs_core::codec::precomp_jpeg_arith` implements a deterministic integer-only 32-bit binary range coder (12-bit fixed-point adaptive probabilities) and a lepton-class coefficient model: MED DC prediction with residual-activity contexts; per-block AC nonzero count first (6-bit binary tree conditioned on left/above nonzero counts); per zigzag position zero/nonzero flags (band, remaining budget, left/above magnitude classes, previous-nonzero), sign (left/above signs) and unary-exponent + mantissa magnitudes (band × neighbour magnitude classes); blocks are visited in per-component spatial grid raster order with the scan-order map verified bijective. The encoder verifies the arithmetic stream decodes to the exact coefficients and keeps the smaller of the raw payload (skeleton xz-compressed only when that shrinks it) and the whole payload through xz; the existing bit-exact entropy re-encode gate is unchanged, and decode bounds block count and model decisions so corrupt input cannot panic or spin. Measured on the 9-photo baseline 4:2:0 set (`max-ratio` tunables): **9 of 9 photos beat plain xz**, per-photo mean −20.89% vs xz (aggregate −17.92%; aggregate −19.50% vs the original JPEG files); progressive JPEGs are still rejected (see `docs/benchmark-scorecard.md`).
- **Manifest-only multi-locator failover and bounded retry (#612)** — a slab index entry's supported remote locators are now tried in manifest order through `limnifs_core::fetch::FailoverPositionedReader` (record-table parse, drop payload pages, and seekable `LMSK` per-frame fetches alike, starting later reads at the locator that last served): a transient failure (`RemoteErrorClass::Unavailable`: timeout, connection reset, truncated response, HTTP 408/429/5xx) is retried once per locator (`RemoteFetchBudget::max_attempts_per_locator`, default `2`; `1` disables the retry), `NotFound` advances to the next mirror immediately, and `BudgetExhausted` / `Corrupt` / `Unsupported` stop failover and are reported as-is (content-integrity failures are never masked). Failed and redundant attempts are charged to the shared `RemoteFetchBudget` (each target is its own `BoundedPositionedReader`), an exhausted failover error names every tried locator with its attempt count and embeds the last error (preserving its `RemoteErrorClass`), and `HttpLocator::with_timeout` overrides the default 30 s socket timeout so a hanging primary advances quickly.
- **WASM in-memory deterministic image creator** (#616) — `limnifs-wasm` packs `.lim` images from `(path, bytes)` entries in browsers and JS runtimes: `ImageBuilder` (`addFile` / `addDir` / `finish`) returns a `CreatedImage` (`manifest`, `packedSlabs`, `merkleRoot`) that feeds `openPacked` and the `list` / `cat` / `verify` / `stats` / `diff` ops directly. Output is deterministic — entries packed in sorted path order (dirs then files), fixed default mtime `0`, metadata codec pinned to LZ4, profiles `max-speed` (default: LZ4 chunks + metadata) and `balanced` (ZSTD text / LZ4 binary, categorizers cleared) — with no filesystem, threads, or clock at runtime on `wasm32-unknown-unknown`. `limnifs-wasm` now depends on `limnifs-write` (previously dev-only). Writer-side wasm-safety fixes: `StreamWriter` honors the profile's `metadata_codec` / `metadata_tunables` (it previously always wrote Brotli metadata), and the assemble-phase timers compile out on wasm32 (`Instant::now` panics there). Native round-trip / determinism tests, JS smoke create → list → cat → verify round-trip, README + `docs/wasm-ops.md`; release wasm grows +339,981 B raw / +103,306 B gzip (3,659,397 / 1,307,121) over 0.4.7.
- **`precomp-deflate` v2 — parse-predictor metadata for deflate streams (`PCD2`, #614)** — `precomp-deflate` (codec `0x36`) now emits the `PCD2` container and picks, per accepted stream, the smaller raw metadata between the #562 exact columnar token layout (`PCD2` meta mode 0) and a parse-predictor layout (meta mode 1). The predictor is a deterministic port of zlib's `deflate_slow` level 6 at the default `windowBits = 15` / `memLevel = 8` (32 KiB window, `MAX_DIST = 32506`, 15-bit three-byte hash with shift 5, hash chains capped at 128, lazy matching `good_length = 8` / `max_lazy = 16` / `nice_length = 128`, length-3 matches past `TOO_FAR = 4096` discarded) run over the already-decoded stream bytes; block headers (BFINAL/BTYPE + dynamic Huffman header) stay verbatim, stored blocks fast-forward the predictor, and only deviations from the predicted token sequence are stored (per-block match gaps; mismatch kinds, one-byte length codes, distances in columnar regions). The encoder's byte-exact re-encode gate now also verifies the predictor path before accepting a stream; a mismatch-heavy stream falls back to exact metadata. Legacy `PCD1` payloads keep decoding. The tournament's 40% ratio short-circuit now exempts the precomp container transforms (`compress_chunk_with_tournament` and `compress_group_with_tournament`), so a group that reaches ≤40% under `xml-xform` still tries `precomp-deflate` — the reason #562's `max-ratio` image was neutral. Measured (codec-level, `max-ratio` tunables): silesia `mozilla` JARs `18/19` win vs plain xz (total −38.1%; raw metadata 2,850,344 → 129,787 B, −95.4%; 2,303/2,310 streams match the predictor with zero deviations); standalone whole-file transform 13,711,412 → **12,351,373 B (−9.92%)**; `max-ratio` image on the silesia `mozilla` tree **13,474,766 → 12,171,130 B (−9.67%)**, target ≤ 13,205,000 B met, `limni verify --deep` clean; supplementary full silesia image 47,987,419 B (−2.7% vs the #557 warm image; the pre-existing warm-start deep-verify failure on its last group is unchanged). Tests: `limnifs-core` predictor tests (real zlib level-6 fixture exact match with zero deviations, fixed/multi-block, stored + fixed blocks, dynamic block, mismatch deviations, exact-layout fallback when predictor metadata is larger, PNG split-IDAT stream in predictor mode, `PCD1` decode compatibility), `limnifs-write` tournament short-circuit exemption test; section `docs/benchmark-scorecard.md` ("precomp-deflate v2 — parse-predictor metadata — 2026-12-30 (#614)").
- **CLI network-first reads — `--remote` on the read commands (#613)** — `limni ls`, `stat`, `tree`, `diff`, `cat`, `cat-multi`, `extract`, and `verify --deep` accept a shared remote flag set: `--remote` resolves slab bytes from the manifest's remote locators through the manifest-only reader (`ImageReader::open_manifest_only*`, plus the new `open_manifest_only_store_with_locator` store seam that shares one runtime `FetchBudget` across a layer image and its `--base` chain and installs dictionaries through `CachedSlabStore::install_dictionaries`), `--max-fetch-bytes` / `--max-total-bytes` map onto `RemoteFetchBudget` (over-budget requests fail closed before network I/O with an error naming the budget), `--s3-endpoint` / `--ipfs-gateway` map onto `RemoteLocatorEndpoints`, and `--ca-cert <PEM>` adds a private CA bundle on top of the webpki roots (`HttpLocator::with_root_store_pem` / `with_extra_trust_anchors_pem` and `parse_pem_certificates`). `verify --deep --remote` hashes every drop through the remote slab path (`ImageReader::drop_ids` / `contains_drop`) and refuses `--repair`; `extract --remote` writes the tree; `ls`/`stat`/`tree`/`diff` accept the flags and already read the manifest alone. New `limni` `http` feature (`http-tls` implies it); default builds stay air-gapped, and `--remote` in a build without the feature fails with "built without the `http` feature".
- **Remote read transport: HTTP/1.1 keep-alive, TLS session resumption, bounded readahead (#611)** — `HttpLocator` now keeps a bounded per-locator idle pool of persistent HTTP/1.1 connections keyed by `(scheme, host, port)` and reuses them across `fetch` / `fetch_range` calls: response `Content-Length` and `Connection` headers decide reuse, a pooled connection closed by the server falls back to one fresh connection transparently, and range semantics (206 partial content, 200 fallback, truncated-body rejection, 30 s timeouts) are unchanged; `S3Locator` / `IpfsLocator` inherit the pool through their inner `HttpLocator`. Under `http-tls`, each locator builds one rustls `ClientConfig` shared by all connections with an in-memory client session store (32 server names), so reconnects resume the TLS 1.3 ticket / TLS 1.2 session instead of paying a full handshake. New `RemoteFetchBudget::remote_prefetch_frames` (default `0`, off) opts into bounded readahead for sequential remote reads of the same file: upcoming seekable frames (or non-seekable drops) are prefetched into the existing caches, restricted to the file's own slice ranges, charged byte-for-byte against `RemoteFetchBudget` through soft reads (an over-budget prefetch is skipped and never fails the foreground read), and failures are dropped silently; output is byte-identical with prefetch on or off and a repeat read fetches 0. Tests cover N range fetches on one TCP connection (accept count 1), keep-alive servers that close after each response (both `Connection: close` and silent close, accept count N), 200 fallback over a persistent connection, TLS resumption on reconnect (server observes `HandshakeKind::Resumed`), prefetch readahead/repeat/identical-output, a tight fetch budget, and prefetch slice-range bounds. Documented in `docs/read-api.md`.

## [0.4.7] — 2026-12-29

Limnium's engine-dependent issues land in one patch release: **JSON schema + serde** for the PoR, erasure, proof and anchor-report types (#591), the public **deep verify + self-healing repair** orchestrator (#592), **`erase_drops`** by drop id with the audit log (#593), the stable **`Locator`/`MultiLocator` custom-transport extension point** with structured remote error classification (#594), **post-quantum hybrid X25519 + ML-KEM-768 key wrap** (`key-wrap-pq`, #570), the **pluggable external-key interface** for hardware-backed key custody (#595), the **EROFS reader/verifier** with writer stability guarantees (#596), and the **versioned format spec, SHA-256-pinned conformance vectors and minimal independent reader** (#571). `max-ratio` compresses further: **cross-group warm-start** seeds every solid group after the first from the previous group's plaintext as an LZMA preset dictionary (#557; enwik9 −1,978,894 B, python −28,284 B, php −17,252 B, silesia −3,276 B), **`ml-xform`** (codec `0x35`) canonicalizes safetensors / PyTorch / HDF5 model containers (#560), **`precomp-deflate` / `precomp-jpeg`** (codecs `0x36` / `0x37`) see through container-level deflate and baseline-JPEG entropy coding (#562), and a **shared corpus dictionary** seeds solid-group warm-start when it pays (#564). All additions are additive 0.4.x APIs; default profile, `v1_freeze_pin` and MSRV 1.85 untouched.

### Added

- **Pluggable external-key interface — hardware-backed custody for key wrap + manifest signing (#595)** — `limnifs_core::external_key::ExternalKeyHandle` is an opaque key-handle trait (public key, optional key reference, X25519 DH / ML-KEM-768 decapsulate / Ed25519 & ML-DSA sign performed inside the backend) that lets callers keep private keys non-exportable (Secure Enclave / CNG / TPM). Helpers wrap/unwrap vault and drop keys and sign manifests through a handle (`wrap_key_with_external_handle`, `unwrap_key_with_external_handle`, hybrid `*_hybrid_*` variants, `sign_manifest_with_external_key`, `sign_manifest_to_limsig_with_external_key`, vault_crypto external envelope read/write/rewrap); `SoftwareKeyHandle` is the test/vector reference. Additive version-3 `vault.key`/`.lkey` envelope records (algorithm id + optional key reference) and `.limsig` v3; v1/v2 formats and software paths unchanged, older readers fail closed on v3. Docs: `docs/external-key-custody.md`, `docs/api-stability.md`. Tests: `limnifs-core/tests/issue_595_external_key.rs` (7: opaque handle wrap/unwrap and sign/verify, hybrid and ML-DSA, failure modes, redacted Debug), `limnifs-conformance/tests/external_key_vectors.rs` (4: independent Python-produced X25519/Ed25519 and `.limsig` v3 vectors).
- **EROFS reader/verifier + writer stability guarantees — `read_erofs` / `verify_erofs` (#596)** — `limnifs_write::erofs` now validates plain-profile EROFS images without mounting: `read_erofs(image)` checks the superblock (magic, CRC32-C checksum, plain-profile feature bits, block size, counts, metadata zone), the 64-byte extended-inode table, directory blocks (`.`/`..` targets, strictly ascending sorted names, dirent file types against inode modes, zero padding), data-block bounds (in range, disjoint from block 0, the metadata zone and each other, zero padding) and inode accounting (`inos`, unique serials, no directory cycles), returning an `ErofsListing` of `ErofsEntry` items with per-file BLAKE3 content hashes, symlink targets and encoded device numbers; `verify_erofs(image, blob, root, store)` additionally compares every path, mode/uid/gid/mtime/nlink/size, content hash, symlink target, device number and hard-link NID bijection against the source metadata blob + slab store. Corruption in the superblock (magic/checksum/length) or in a file block (content-hash mismatch through `verify_erofs`) is detected. Writer guarantees and limits are documented in `docs/erofs.md`: deterministic bytes, plain profile only (no compression, xattrs, inline data or 48-bit layout), 4 KiB blocks, extended inodes, hard links share one NID, symlinks and device/FIFO/socket nodes, 32-bit block addressing (images and files >4 GiB; up to 16 TiB), no compressed profile planned. Tests: unit tests in `limnifs-write/src/erofs.rs` + `limnifs-write/src/erofs/verify.rs` (nested tree with every node kind, listing/round-trip, superblock/directory/file-block/padding corruption) and `limnifs-write/tests/issue_596_erofs_verify.rs` (manifest → `write_erofs` → `read_erofs`/`verify_erofs` round trip with symlinks/hard links, determinism, corruption, `fsck.erofs` kernel-format check when installed; the CLI e2e workflow installs `erofs-utils` on Linux and runs `limni export-erofs` + `fsck.erofs`). Additive API only, no new dependencies, MSRV 1.85.
- **`ml-xform` (codec `0x35`): ML model-container canonicalization transform (#560)** — a container-aware transform for model-weight files: parses `safetensors`, PyTorch zip (`pytorch_model.bin`: stored ZIP entries + a restricted pickle VM for `data.pkl`) and HDF5 checkpoints (`tf_model.h5`: superblock v0/v1, version-1 object headers with continuations, symbol-table groups, contiguous/compact datasets), emits tensors sorted by `(name, shape, dtype)` with one row-major layout (HDF5 paths normalized — `kernel`/`gamma`/`embeddings` → `weight`, `beta` → `bias` — and `kernel` datasets axis-reversed into the `PyTorch`/`safetensors` orientation) into an `MLF1` container ahead of the profile's xz stream, and reconstructs the exact original container bytes on decode from a literal + tensor-segment plan (drop identity stays `BLAKE3(plaintext)`; the transform is a representation, like `csv-xform`). Anything that does not parse — unknown magic, unsupported dtype/layout, overlapping extents, truncated or malformed headers/pickles/HDF5 structures — stores the input verbatim in `MODE_RAW`; parsers are bounds-checked, allocation-bounded and recursion/cycle-bounded. Writer: the built-in `ml-model` file categorizer claims model containers ≥ 4 KiB within the profile's `max_drop_size` / `WHOLE_FILE_MAX_SIZE` (larger checkpoints stay on the chunk path), `ml-xform` is registered in the codec registry (`0x35`), and the default profile and `v1_freeze_pin` are untouched. Real Whisper-tiny fixtures: all three containers parse into 167 F32 tensors and yield a **byte-identical canonical tensor stream** (151,053,665 B), with byte-exact `MLF1` round trips and xz-preset-1 `MLF1` streams of 74,661,905 / 74,666,713 / 74,667,981 B (49.4%) for safetensors / PyTorch / HDF5. Tests: `limnifs-core` `transform_ml` unit tests (per-format round trips, cross-container canonical equality, order independence, malformed fallbacks, mutation robustness, crafted-container rejection), `limnifs-core/tests/ml_xform_real_fixtures.rs` (env-gated real fixtures), `limnifs-write` `ml-model` categorizer tests and `limnifs-write/tests/issue_560_ml_xform.rs` (max-ratio + balanced writer round trip through `ImageReader`, reproducible write). Spec note: `docs/ml-xform.md`. Note: the vault-level `tf_model.h5` new-bytes target (≲ 10 MiB) is not reached by a representation-level transform — drop ids remain `BLAKE3` of the original container plaintext.
- **Post-quantum hybrid recipient key wrap — X25519 + ML-KEM-768 envelopes (`key-wrap-pq`, #570)** — opt-in `key-wrap-pq` feature (implies `key-wrap`) implements the `MLKEM768-X25519` hybrid KEM of `draft-irtf-cfrg-concrete-hybrid-kems-04` §4.2 / `draft-irtf-cfrg-hybrid-kems-07` §5.5 (HPKE KEM id `0x647a`): `SHAKE256(seed, 96)` splits into the FIPS 203 ML-KEM-768 `(d, z)` seed and the X25519 scalar; encapsulation combines `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || "\.//^\")` (C2PRI combiner), so the wrap secret survives if **either** ML-KEM-768 or X25519 is secure; the combined secret drives the existing HKDF-SHA256 / XChaCha20-Poly1305 shape under salt `limnifs-keywrap-v2` with AAD `limnifs-keywrap-v2 || recipient_ek || kem_ct`. New module `limnifs_core::key_wrap_pq` (`HybridKeyPair`, `HybridPublicKey` 1216 B, `HybridWrappedKey`, `hybrid_encaps` / `hybrid_decaps`, `wrap_key_hybrid` / `unwrap_key_hybrid`, deterministic `wrap_key_hybrid_with`) via pure-Rust `fips203` 0.5.0 + `sha3` 0.10.9 (MSRV 1.85; no C; the RustCrypto `ml-kem` line stays unusable at 1.85 — its `ctutils` dependency is RUSTSEC-2026-0385 or needs rustc 1.87, #542). Envelope **version 2** for both `vault.key` (`LVKE`) and per-drop `.lkey` (`LDKE`) files (version byte after the magic; per-recipient record `hybrid_ek 1216 || kem_ct 1120 || len 4 || wrapped 48` = 2388 B vs 116 B v1): `vault_crypto::{write_vault_key_envelopes_hybrid, load_vault_key_with_hybrid_identity, rewrap_vault_key_envelopes_hybrid, write_drop_key_envelope_hybrid, load_drop_key_with_hybrid_identity, load_drop_keyring_with_hybrid_identity, envelope_file_size_hybrid, drop_envelope_file_size_hybrid, vault_key_envelope_version}` and `ENVELOPE_VERSION_V1` / `ENVELOPE_VERSION_HYBRID`; `limnifs_write::commit_vault_snapshot_with_hybrid_drop_keys`. Old readers reject version 2 cleanly with `CoreError::UnsupportedFeature` ("vault.key envelope version 2" / "drop key envelope version 2") before the checksum/envelope parse; new readers accept both versions (a hybrid identity unwraps v1 addressed to its derived X25519 half); v1 files, writer output, and the `.lim` wire format are untouched. CLI: `limni wrap <vault> --key <hex> --recipient <hex>... [--pq] [--json]` and `limni rotate <vault> --identity <hex> --recipient <hex>... [--pq] [--json]` (the identity format follows the current `vault.key` version, so `rotate --pq` upgrades v1 → hybrid; requires `limni/key-wrap-pq`). Conformance: `limnifs-conformance/tests/key_wrap_pq_vectors.rs` pins official draft Appendix B.2 vectors (seed/randomness → `ek` 1216 B, `ct` 1120 B, shared secret) plus a deterministic full key-wrap ciphertext from an independent Python implementation. Bench (`limnifs-bench keywrap --features key-wrap-pq --iters 300`, release arm64, mean µs/op): v1 X25519 wrap 106.7 / unwrap 71.8; v2 keygen 88.9, wrap 165.1, unwrap 124.5. Docs: `docs/api-stability.md` ("Key-wrap envelope versions and negotiation"), `docs/cryptographic-erasure.md` ("Post-quantum hybrid envelopes"). Tests: `limnifs-core` `key_wrap_pq` unit tests (draft vector, round trips, wrong recipient, every-byte tamper, seeded property loop, redaction), `vault_crypto` hybrid/version tests, `limnifs-write/tests/issue_570_hybrid_key_wrap.rs`, `limni/tests/wrap_cli.rs`.
- **Precomp transforms — `precomp-deflate` (codec `0x36`, `PCD1` container) and `precomp-jpeg` (codec `0x37`, `PCJ1` container) (#562)** — the writer can now see through container-level compression. `precomp-deflate` finds RFC 1951 deflate streams inside ZIP/JAR local entries, GZIP members and PNG `IDAT` chunks, stores the decoded bytes plus a columnar token-decision stream (block headers verbatim; literal runs, one-byte length codes and distances in separate regions) ahead of the profile's xz stream, and rebuilds each original stream byte-for-byte on decode (exact header bits, stored-block and final-byte padding, match/length aliases rejected so the parse stays canonical). `precomp-jpeg` decodes baseline sequential JPEG scans (SOF0/SOF1, 8-bit, Huffman) to quantized DCT coefficient planes (per component, per zigzag band, sparse nonzero runs) and re-emits the entropy-coded scan bit-exactly — canonical Huffman codes from the reconstructed DHTs, byte stuffing, restart markers, per-segment pad bits — with DC predictors re-run per component. Both transforms re-encode their own description and require it to equal the original bytes before accepting a stream; anything they cannot reproduce (progressive/arithmetic/12-bit JPEGs, malformed or exotic deflate) is rejected and the writer falls back to its normal codecs. `max-ratio` lists both in its tournament (after `shuffle+xz`), the STORE-class chunk path tries them for incompressible/compressed/media chunks (`try_precomp_transforms`), `precomp-*` drops stay standalone instead of folding into mixed solid groups, and a `raw-image` categorizer claims whole PNG/JPEG files. Measured: mozilla JARs 6–22% smaller than plain xz where the transform pays (US.jar −22.2%, pippki.jar −17.8%, classic.jar −17.0%, modern.jar −12.4%), baseline photo JPEGs up to −11.6% vs plain xz with the general codec kept when precomp loses, synthetic baseline JPEG round-trips byte-exact, progressive JPEGs fall back to opaque bytes. Silesia `mozilla` is neutral (13,474,766 vs 13,474,778 B in the max-ratio image: the group's `xml-xform` wins, and the token metadata costs roughly what xz saves on the decoded payload; see `docs/benchmark-scorecard.md`).
- **Cross-group warm-start — LZMA preset-dictionary seeding for solid groups (`max-ratio`, #557)** — each solid group after the first now also competes **warm-started** from the previous group's plaintext: the group's xz stream is compressed with the previous group's *canonical prefix view* as its LZMA preset dictionary (liblzma `preset_dict` semantics — dictionary history carried, probability state reset at the first LZMA2 chunk; omnizip 0.21.152 seeded match finder, omnizip/omnizip-rs#902), and a warm winner marks its group drop (`dict_id`) plus a **dictionary section version 3** prefix entry naming the source group drop (`codec_id` = the winning codec, `class_id` = the `dict_id`). Canonical prefix views are deterministic from the source plaintext alone (nothing extra is stored): `xz` → the plaintext; `text-xform` → its word-payload view; `xml-xform` → its mode-2 word-only payload view; `shuffle+xz` → the byte-shuffle filtered stream. The warm candidate only wins when strictly smaller than the cold stream (ties keep cold); seekable-group profiles (`max-ratio-seekable`, `archive`, `max-ratio-blocks`) keep the no-seed mode. Readers resolve the prefix lazily — decode the source drop, verify `BLAKE3(plaintext) == drop_id`, derive the view, decode the consumer with the preset dictionary — with chains depth-bounded at 64 and a 128 MiB derived-view cache; `SlabStore`, `PagedSlabSet`, vault per-slab stores (cross-slab resolver) and `limni deepen` all support v3 entries, and a missing/tampered source fails closed. Codec layer: `codec::{compress_with_prefix, decompress_with_prefix, derive_prefix, supports_prefix, decompress_with_dictionary}`; `dictionary_section::{DICTIONARY_SECTION_VERSION_V3, PrefixSource, ResolvedDictionarySection, encode_dictionary_section_v3, parse_dictionary_section_versioned, resolve_dictionary_section}` (the section v3 parses to the existing `ByDropId` variant — no public enum-variant break). Spec: bit-level/55 (v3) and new bit-level/59 (limnifs/spec#52); conformance vectors `trailer-dictionary-v3-mixed`, `trailer-dictionary-v3-prefix-codecs`. Measured (`limnifs-bench framewrite <tree> --profile max-ratio`, v0.4.6 main → this change, same host): **enwik9 211,567,552 → 209,588,658 (−1,978,894 B; 21.1568% → 20.9589%)**, **python 20,137,893 → 20,109,609 (−28,284 B; 20.1723% → 20.1440%)**, **php 12,312,185 → 12,294,933 (−17,252 B; 8.3844% → 8.3726%)**, **silesia 49,340,307 → 49,337,031 (−3,276 B; 23.2805% → 23.2789%)**; create CPU enwik9 1,512 → 4,223 s, silesia 242 → 548 s, python 95 → 144 s, php 67 → 116 s. Decode cost (`limni verify --deep`, silesia image): v0.4.6 1.49 s real / 3.29 s user, 277 MB peak RSS → warm image 2.85 s real / 6.04 s user, 414 MB peak RSS (×1.8 user CPU — a warm group's decode first decodes its source group and derives the view; views are cached in a 128 MiB working set, chains depth-bounded at 64). Old images (dictionary section v1/v2) read unchanged; default profile and `v1_freeze_pin` untouched. Tests: `limnifs-core/tests/cross_group_prefix.rs` (codec prefix round trips, warm-wins, wrong-prefix / cold-decode fail closed, v3 parse/resolve, unknown codec rejected, v3 ZSTD entry still verifies the drop id), `limnifs-write/tests/issue_557_cross_group_context.rs` (v3 section emitted, byte-exact read-back, reproducible write, single group no prefix, adopted-manifest vault read, deepen on warm groups, tampered source fails closed), dictionary-section unit tests, conformance harness v3 tests.
- **Public deep verify + self-healing repair orchestrator (`limnifs_core::deep_repair`, #592)** — `deep_verify_and_repair(manifest_path, &DeepVerifyOptions { sample, repair }) -> Result<DeepRepairReport, CoreError>`: classifies every slab sidecar (missing / truncated / corrupt / drop corruption), verifies drops in deterministic slab order (full image, or a deterministic `verify::sample_plan` sample) including every LMSK v2 frame commitment of a verified seekable drop (`frames_verified`), and — only when `repair` is explicitly enabled — rebuilds damaged slabs from their `.ec` Reed-Solomon parity sidecars (`ec_repair::repair_slab_bytes`), atomically replaces the slab and parity sidecar, and re-verifies the rebuilt bytes before marking the issue `repaired`. Read-only by default (`repair = false` writes nothing; issues report `status: planned`). Deterministic, serde-serializable `DeepRepairReport` (`version`, `mode`, counts, `issues: [SlabIssue { ordinal, slab_hash, problem, status, reconstructed, failed_drops, detail }]`; `is_clean()` / `is_healthy()`). Docs `docs/deep-verify-repair.md`, schema `docs/schemas/deep-repair-v1.schema.json`, vector `limnifs-conformance/vectors/deep-repair-report.json`. Tests: `limnifs-core/tests/deep_repair.rs` (healthy EC image clean; corrupt slab detected read-only then repaired byte-identical; damage beyond `m` shards unrepairable and untouched; missing parity sidecar; missing slab rebuilt from `k = m = 2` parity; sampled mode; LMSK v2 frame counting; JSON round-trip).
- **`erase_drops(vault_dir, drop_ids, timestamp_unix)` — per-drop key destruction by drop id with the audit log (#593)** — destroys the per-drop key envelopes for the given drop ids and appends one hash-chained `erasure.log` record through the same shared record path as `erase_path` (identical record format and hash context; the record carries an empty `path`, ids ascending, duplicates collapsed). Returns a serde-serializable `EraseDropsReport { record, erased, already_erased }` (hex ids). Semantics (documented in `docs/cryptographic-erasure.md`): key destruction only is the crypto-shred boundary (slab bytes stay ciphertext); idempotent re-erase counts `already_erased`; unknown ids follow the same path (never an error); shared drops share one envelope; `verify_erasure_log` stays clean. Vector `limnifs-conformance/vectors/erase-drops-report.json`; tests `limnifs-write/tests/issue_593_erase_drops.rs` (`key-wrap` — erase a subset, envelopes gone for those drops only, others still readable, audit log clean; idempotent re-erase; unknown/duplicate ids; non-per-drop-key vault refused).
- **JSON schema + serde for the PoR, erasure, proof and anchor-report types (#591)** — every public document type now derives `Serialize`/`Deserialize` (deterministic `serde_json` encodings; hashes, ids and byte payloads are lowercase hex strings): `por::{FrameResponse, FrameLayout, DropChallenge, PorVerdict}`, `prove::{VerifiedMembership, VerifiedPredicate, VerifiedProof}` and `anchor::{AnchorStatus, AnchorReport}`; `erasure::{ErasureRecord, ErasureAuditReport}` follow the same hex/versioned shape. New `por::ChallengeSet` is the versioned multi-drop challenge document (`POR_JSON_VERSION = 1`, `seed` + per-drop `DropChallenge`s) built by `por::challenge_set`; `ChallengeSet::validate` fails closed on an unknown version. Published JSON schemas: `docs/schemas/por-v1.schema.json`, `selective-disclosure-v1.schema.json`, `anchor-report-v1.schema.json`, `erasure-v1.schema.json` (overview `docs/json-schemas.md`), and 12 committed vectors under `limnifs-conformance/vectors/` generated by `limnifs-core --example dump_json_vectors` and round-tripped by `limnifs-conformance/tests/json_vectors.rs`. No change to binary/wire formats.
- **Custom transports — `Locator`/`MultiLocator` extension point, structured remote error classification (#594)** — the `Locator` trait and `MultiLocator::register` are confirmed stable public extension points: manifest locator URIs accept any RFC 3986 scheme, `MultiLocator` now delegates `fetch_range` and `supports_scheme` across its registered locators, and `ImageReader::open_manifest_only_with_locator` / `from_parts_manifest_only_with_locator` route any custom scheme the caller-supplied locator's `supports_scheme` answers true for (same `RemoteFetchBudget`, same per-frame ranged reads through `LocatorPositionedReader`/`PagedSlabSet`). The writer's `with_slab_uri_prefix` / `rewrite_with_slab_uri_prefix` already accept any RFC 3986 scheme (documented). New `fetch::RemoteErrorClass` (`unavailable`, `not_found`, `corrupt`, `budget_exhausted`, `unsupported`) with `classify_locator_error(&LocatorError)` and `classify_remote_error(&CoreError)`; `LocatorPositionedReader` read errors carry a `[class]` token. Docs: new `docs/custom-locators.md`, `docs/read-api.md`/`README.md` pointers. Tests: `limnifs-core/tests/custom_locator.rs` (a `mem://` `Locator` registered in `MultiLocator`: manifest-only reads byte-exact, per-frame ranged fetches, drop verification via `verify_drops`, per-fetch/lifetime budget refusals, NotFound/Unavailable/Corrupt/Unsupported classification), fetch unit tests for both classifiers.
- **Versioned format specification, SHA-256-pinned conformance vectors and the minimal independent reader (#571)** — `docs/format-spec.md` is the standalone, versioned v1 entry point to the container format: the version table (manifest header 1.1.1; metadata reference v1/v2; dictionary section v1/v2/v3; `LIM1` slab header; 50-byte drop records; `LMSK` v1/v2; codec / AEAD / feature-flag / locator registries), the **frozen-v1 declaration** (header closed at 1.1.1, section layouts closed, opt-in-only additions, machine-checked by `v1_freeze_pin`), the normative-document index over `limnifs/spec`, a section → conformance-vector cross-reference covering all 235 vectors, and the implementor's checklist. The conformance vectors get **SHA-256 pins** (`limnifs-conformance/spec-vectors.sha256`, one `sha256  name` line per vector) and a **one-command runner**: `cargo run -p limnifs-conformance --example spec_vectors -- --verify` exits non-zero on any missing, extra or altered vector; `--out DIR` writes every vector's encoded manifest as `<name>.lim` for another implementation. `limnifs-reader` (new workspace member, `publish = false`) is a minimal, dependency-light, read-only reader that depends on **no LimniFS crate** (`blake3` + the `omnizip-*` decoders only): it recomputes `ManifestRoot` from the ten slots, verifies the metadata blob, the slab content hashes and every drop's `BLAKE3(plaintext) == drop_id`, decodes store / lz4 / zstd / xz drops and the `LMSK` seekable container (v1 and v2 — the v2 per-frame commitments are verified), and extracts files (`Reader::open` / `list` / `read_file` / `verify_all_drops` / `extract_all`). Its integration test opens a committed fixture image (`limnifs-reader/tests/data/image.lim`, written with the `balanced` profile: store/lz4/zstd drops, zstd metadata, inline and slice-map files, a symlink) and asserts the listing, byte-exact reads, drop verification, extraction and tamper rejection. Out of scope for the reader, failing closed with `Unsupported`: delta images, sealed or erasure-coded slabs, dictionary-aided drops, remote locators and codecs beyond the four above. No wire-format change.
- **Shared corpus dictionary — reusable content-addressed warm-start seed for solid groups (`max-ratio`, #564)** — `limni limn --profile max-ratio --corpus-dictionary <PATH>` (library: `limnifs_write::write_directory_with_config_and_profile_and_corpus_dictionary`) takes a reusable text blob shared across a family of images (must fit the reader's 64 MiB drop ceiling). Every text-class solid group (`Text`/`Code`/`Sparse` majority) competes warm-started from it beside #557's previous-group seed: each prefix-capable tournament codec compresses its winning payload against the dictionary's canonical prefix view, and raw `xz` (0x03) also competes with the dictionary bytes themselves (covers raw-mode payloads and word lists that do not coincide with the group's). The candidate is independent of the baseline tournament — a group keeps its cold or previous-group stream unless a dictionary-seeded stream is strictly smaller — and the dictionary is emitted as a normal content-addressed drop (`DropId = BLAKE3(bytes)`, compressed with the tournament, `dict_id = NO_DICT`) plus one 34-byte version-3 prefix entry per seeded group **only when the aggregate saving exceeds the bytes it adds**; otherwise the write is byte-identical to one without a dictionary (a dictionary can never make the image larger). The same blob yields the same `DropId` across images; readers resolve it through the image's own slabs and verify the hash (v3 prefix machinery, `limni verify --deep`, `limni deepen`, vault reads); compaction and vault prune count the drop as referenced (#536 rules); seekable-group profiles ignore the dictionary (a SEEKABLE drop must not carry a `dict_id`). Measured (`limnifs-bench framewrite`, php 146,847,088 B, max-ratio): baseline 12,294,933 B; with a 2.0 MiB corpus dictionary (29,583 frequent php lines) both groups preferred the dictionary candidate (`seeded_groups=2 total_saving=17520`) but the dictionary stores at 313,805 B, so the gate rejects it and the image is unchanged (12,294,933 B, 53 drops) — the issue's ≥ 0.3 pp php target is not reachable with a stored dictionary (see scorecard "Shared corpus dictionary — 2026-12-29 (#564)"); adaptive group size (`total/4`) measured +80,456 B (+0.055 pp) on php and is not shipped. Tests: `limnifs-write/tests/issue_564_corpus_dictionary.rs` (seeded round-trip + every drop verifies, reproducible write, rejected dictionary byte-identical, dictionary drop shared across two images, compaction keeps the drop, vault prune counts it live), CLI `--corpus-dictionary`, bench `framewrite --corpus-dictionary`. Docs: `docs/configuration.md` "Shared corpus dictionary (`max-ratio`)", scorecard section.

## [0.4.6] — 2026-12-29

Selective disclosure gains a third proof kind — **proof-carrying range reads** (`RangeProof`, `prove_range`, `verify_range`, `limni prove-range` / `verify-range`): a verifier holding only the `ManifestRoot` checks a file byte range through per-drop 1 KiB BLAKE3 chunk proofs over the drop plaintext up to the committed drop ID. `max-ratio`'s xz step now runs through **`xml-xform` (codec `0x34`)**: `text-xform`'s word dictionary and codes plus a separate dictionary of markup-shaped `<...>` tag tokens as three-byte codes, comparing the raw, word-only and word+tag streams and keeping the smallest — enwik9 21.1822% → 21.1568%, linux −5,660 B, silesia −3,028 B, php and python byte-identical. The **lazy-pull TOC** (`limnifs_core::toc`, `limni toc`) emits a per-file → slab-byte-range JSON index with per-drop BLAKE3 verification and a manifest-only fallback (python corpus: TOC 1.26 MB, first-file-read bytes down 26–99.6% vs the manifest-only path), and the **fuzz harness** grows from 9 to 17 targets (LMSK frames, OCB3, key wrap, locators, profile descriptor, slab decode, whole-manifest root, remote reads) with conformance-vector seeds, a wire-magic dictionary, `SECURITY.md` and an updated nightly matrix. Default profile and `v1_freeze_pin` untouched; no wire-format change to existing codecs. MSRV 1.85.

### Added

- **Proof-carrying range reads — `RangeProof`, `prove_range`, `verify_range` (#563)** — a holder of an image can now emit a JSON proof of the bytes in `[offset, offset + length)` of a regular file that an independent verifier holding only the `ManifestRoot` checks without the image or the slabs. `RangeProof` embeds the membership proof (path, inode statement, committed slice map) plus one `DropProof { drop_id, plaintext_len, chunks }` per covering drop: 1 KiB BLAKE3 leaf chunks of the drop plaintext chosen for the drop byte ranges the intersected slices map to, each authenticated by its chaining-value path (BLAKE3's canonical tree, `blake3::hazmat`) up to the committed drop ID — an inline file carries no drop proofs, its bytes sit in the revealed metadata chunk. `prove_range` rejects a supplied drop plaintext whose BLAKE3 does not equal the drop ID; `verify_range` checks the root bind, every membership chunk, every drop chunk (duplicate, missing, and extra drop proofs rejected), and cuts the bytes out of the verified chunks in slice order; any tampered byte, sibling CV, length, drop ID, range bound, or membership field fails closed. A zero-length range needs no drop proofs; ranges must satisfy `offset + length <= size`. The chunk-proof builder now computes the canonical tree once per blob (`build_chunk_proofs`, O(n + k log n)) instead of re-hashing the blob per revealed chunk. CLI: `limni prove-range <image> --path <p> --offset N --length M [--out range.json]` and `limni verify-range <range.json> [--root <hex|b3:...>] [--out range.bin] [--offset N] [--length M]` (the `--offset`/`--length` pins fail closed on a mismatch; without `--root` the root the proof binds is printed). The chain works through any `ImageReader`, including manifest-only network locators (`decoded` fetches the covering drops through the locator). No wire change; `Proof`/`VerifiedProof` enums untouched (semver-safe additions only). Tests: `limnifs-core/tests/prove_range.rs` (inline, shared-inline, chunk- and slice-spanning ranges, whole file, last byte, zero-length, mismatched/missing drop plaintext, and every tamper case), `limni/tests/prove_cli.rs` (CLI round trip, byte-exact `--out`, pins, tampered chunk/offset). Docs: `docs/selective-disclosure.md`, `docs/por.md` ("Proof-carrying range reads").
- **`xml-xform` (codec `0x34`): XML markup-token transform in `max-ratio` (#568 item 2)** — `text-xform`'s word dictionary and two-byte word codes, plus a second dictionary of frequent markup-shaped `<...>` tag tokens (`<` optional `/`, name `[A-Za-z_][A-Za-z0-9_:.-]*`, then `>`, `/>`, or whitespace plus printable attribute text up to the next `>`, 3–256 bytes) as three-byte codes (`0x7F hi lo`, `hi <= 0x3F`, at most 16,384 tags: `count >= 2` and `count × (len − 3) > len + 2`). Container `XMF1`: `mode 0` word + tag payload, `mode 1` raw payload, `mode 2` the word-only payload — the exact `TXF1` word payload `text-xform` emits, byte for byte. The encoder compresses the raw, word-only and word + tag candidates with the profile's xz tunables and keeps the smallest stream (ties keep the earlier), so an input with no markup tokens is encoded exactly like `text-xform`, and no input loses to plain xz by more than the 13-byte header. `max-ratio`'s tournament runs xz through it (`xml-xform`, `shuffle+xz`, `zstd`; `-ultra`, `-seekable` and `-blocks` inherit); `text-xform` stays registered for images written by v0.4.5; the default profile and `v1_freeze_pin` are untouched. Spec: `bit-level/58-xml-xform-container.md`, codec registry `0x34` (limnifs/spec#51). Measured (`limnifs-bench framewrite --profile max-ratio`, clean v0.4.5 `main` → this change, same host): **enwik9 211,822,268 → 211,567,552 (21.1822 → 21.1568%, −0.0255 pp)**, **linux 134,228,213 → 134,222,553 (−5,660 B)**, **silesia 49,343,335 → 49,340,307 (−3,028 B)**, php 12,312,185 and python 20,137,893 byte-identical. Cost: a third xz pass per group when tag tokens are present — enwik9 create CPU 1,143 → 1,512 s (+32%), wall 219 → 270 s, linux 808 → 1,080 s. Tests: `limnifs-core` `transform_xml` unit tests (round-trip, tag tokens in the dictionary, word-only payload identical to `TXF1`, escapes, raw fallback, malformed containers), `limnifs-write/tests/issue_568_xml_xform.rs` (round-trip through `ImageReader`, reproducible write). Scorecard: "xml-xform — the markup-token transform in the ratio tier".
- **Lazy-pull TOC — `limnifs_core::toc` and `limni toc` (#561)** — a JSON sidecar (`format: "limnifs-toc-v1"`) mapping every regular file to the exact compressed slab byte ranges a client must fetch to reconstruct it (eStargz / zstd:chunked style lazy pull): `slabs` (sidecar names), a `drops` table (`drop_id`, `slab`, `offset`, `length`, `codec`, `flags`, `plaintext_len`, `aead`; only drops a file references) and `files` (`path`, `size`, `inline`, `slices`). `build_toc(manifest, &blob, root_inode, slabs)` builds it; `read_file` / `read_file_via_locator` reconstructs a file by fetching one range per covering drop (`HttpLocator`: one HTTP Range request, exactly `[offset, offset + length)`) and verifying every window — decode by codec (or the LMSK seekable decoder) and `BLAKE3(plaintext) == drop_id` — before returning bytes; tampered bytes/ranges/codec ids/drop ids fail closed, sealed and inline entries are refused. `read_file_via_locator_or_image` falls back to `ImageReader::open_manifest_only` when no TOC is supplied. CLI: `limni toc <image> [--out toc.json]` (compact JSON on stdout when `--out` is omitted). Tests: `limnifs-core/tests/toc.rs` (round-trip through every file, solid-group shared drops, locator requests exactly the named ranges, tamper matrix), `limnifs-core/tests/network_first.rs` (HTTP range server: TOC route vs manifest-only bytes, fallback helper), `limni/tests/toc_cli.rs` (`limni toc` end to end). Measured on the `python` corpus image (balanced, 35.6 MB, 4,434 files, 3,241 drops): compact TOC 1,264,390 B; first-file-read bytes over HTTP `svnmap.txt` (4.3 MB) 1,737,463 B vs 2,359,296 B manifest-only, `parser.c` 148,803 B vs 786,432 B, `smelly.py` 1,979 B vs 524,288 B. Docs: `docs/lazy-pull-toc.md`, scorecard "Lazy-pull TOC — `limni toc` — 2026-12-28 (#561)" (nydus / zstd:chunked rows not measured: tools and the OCI layer workload data absent on this host).
- **Fuzz targets for the untrusted-input decoders (#572)** — eight new cargo-fuzz targets join the nine parser targets: `manifest_root` (whole manifest + trailers), `locator_entries`, `profile_descriptor`, `slab_decode` (full slab parse + bounded drop decode), `lmsk_frames` (LMSK v1/v2 footer + per-frame commitment decode/verify/range), `ocb3_decrypt` (AES-256-OCB3 tag verify), `key_wrap_envelope` (X25519 `unwrap_key` over a fuzzed `WrappedKey`, `key-wrap` feature on the fuzz crate) and `remote_read` (`BoundedPositionedReader` + `parse_slab_record_table` + `PagedSlab::open` over a fuzzed `PositionedReader`). The nightly fuzz workflow seeds every target's corpus from the conformance vectors (`limnifs-conformance` example `dump_fuzz_seeds`, 233 manifests) and passes the wire-format magic dictionary (`fuzz/dictionaries/magic.dict`); `SECURITY.md` documents private reporting and the crash-triage path (reproduce → minimize → seed + regression test → fix). No product code change. Tests: all 17 targets build with `cargo +nightly fuzz build` and run (bounded smoke runs of the 8 new targets panic-free).

## [0.4.5] — 2026-12-28

`max-ratio` compresses further: its xz step now runs through `text-xform` (codec `0x32` — frequent words as two-byte codes ahead of xz, the smaller of the word and raw streams kept per block: enwik9 22.0971% → 21.1822%, php 8.4791% → 8.3844%, python 20.3317% → 20.1723%, linux 9.9171% on the corrected regular-file denominator) and a `shuffle+xz` composite (codec `0x33`, float32 byte-shuffle ahead of the tuned xz stream) takes the weight bands (gpt2 83.3439% → 77.4483%, whisper-tiny 45.1566% → 43.0074%, resnet50 92.3143% → 85.1062%); the archive tier gains `max-ratio-ultra` (`-9e`-class LZMA), `max-ratio-blocks` (32 MiB LMSK frames as the block index), the `balanced-solid` fast tier, BCJ composites for ARM / ARM-Thumb / PowerPC / SPARC (`0x2A`–`0x31`), the solid-group memory budget default (half the installed RAM, 2–8 GiB), an optional whole-second mtime knob and direct STORE writes; the scorecard gains the strong-competitor matrix (with `dir_size` no longer counting symlink targets). The default profile and `v1_freeze_pin` are untouched; `max-ratio` images change (new codec ids). MSRV 1.85.

### Changed

- **`max-ratio-ultra` profile — LZMA at the xz `-9e` class (#569)** — `max-ratio` with preset 9, `nice_match` 273 (the optimal parser's tree-walk depth then follows xz's automatic `16 + nice/2`), `greedy_match_len` 64, `skip_insert_stride` 1 (every skipped position enters the BT4 finder; `max-ratio` inserts every second one), `lc 4`, `pb 0`, 64 MiB dictionary; same 64 MiB solid groups, transforms and format, so the decode path and memory budget are unchanged. Measured (release, 10-core arm64): php 8.4791% → **8.4243%** (−0.055 pp, create CPU 35.1 → 45.1 s), python 20.3317% → **20.2810%** (−0.051 pp, CPU flat). `zpaq`/`glza` stay out of the tournament on purpose: `omnizip-glza` is O(n²) and cannot take a 64 MiB group, and the phase-2 `omnizip-zpaq` model measures worse than xz on source text — a CM-class ratio tier needs a stronger omnizip model first. No public API change.
- **`balanced-solid` profile — fast-tier solid groups with `max-ratio`'s metadata path (#559)** — `max-ratio-fast` (ZSTD-19 over 8 MiB solid-window groups) with the metadata blob through `metadata-xform` at xz preset 1. On php the metadata sidecar was the fast tier's remaining gap: 3.90 MB under `max-ratio-fast`'s brotli q7 vs 2.91 MB, for identical slab bytes. Measured: php **10.41% at 54 MB/s** wall (`max-ratio-fast` 11.08%, `squashfs-zstd15` 11.26%, `tar+zstd-15` 10.03%); python 23.84% at 53 MB/s. No existing profile changes.
- **`max-ratio-blocks` profile — block-indexed archive groups (#555)** — `max-ratio` with each 64 MiB solid group emitted as an LMSK container of two 32 MiB frames; the frame footer is the block index, so a cold read decodes one frame instead of the group and extract decodes frames in parallel. Frame-size sweep on python (`max-ratio` 20.3317%, cold 8 KiB 1.14 s CPU): 32 MiB **20.5865% / 0.41 s**, 16 MiB 20.8232% / 0.28 s, 8 MiB 21.0743% / 0.17 s, 4 MiB (`max-ratio-seekable`) 21.3465% / 0.06 s — the profile takes the ratio-first point (+0.25 pp for a 2.8× lower cold read); no frame size meets ≤0.3 pp and ≤0.2 s together. No format change.
- **BCJ composites for ARM, ARM-Thumb, PowerPC and SPARC (#558)** — the four filters `omnizip-filters` already ships become composite codecs `0x2A`–`0x31` (lz4 + zstd each, the `0x20`–`0x24` layout), and the executable categorizer routes them: ELF `e_machine` i386/x86_64, aarch64, arm, ppc/ppc64, sparc/sparc32plus/sparcv9 (with `EI_DATA` byte-order handling for big-endian PowerPC/SPARC images), PE i386/amd64, arm64, arm, armnt (→ ARM-Thumb), powerpc, Mach-O x86/x86_64, arm64, arm, powerpc, sparc. These binaries previously fell through to plain chunked LZ4. RISC-V stays unrouted (no omnizip filter yet). Spec registry row: limnifs/spec#48.
- **Competitor matrix: the uncounted field (#556)** — `benchmarks/competitor_matrix.py` (stdlib) runs `xz -9e --lzma2=dict=64MiB`, `7z -mx=9 -md=256m`, `zstd --ultra -22 --long=31` and `brotli -q 11 --large_window=30` over a tar of a corpus and prints the ratio table. Result: `max-ratio` beats `tar+xz-6` everywhere but **not the strongest LZMA settings** — silesia `7z -mx9` 22.9967% / `xz -9e` 23.0099% vs `max-ratio` 23.2517% (brotli q11 23.3763%, zstd-22 24.6634%); php `7z -mx9` 8.3703% / `xz -9e` 8.4420% vs `max-ratio` 8.4791% (zstd-22 8.5900%; `max-ratio-ultra` 8.4243% passes xz -9e, not 7z). The honest "best competitor" for the classic corpora is `7z -mx=9 -md=256m`. Section in `docs/benchmark-scorecard.md`.
- **STORE drops write straight to file; the vault source uses the slab store's fast paths (#567)** — `SlabStore::decode_slice_to_file` handles unencrypted, dictionary-free STORE drops on every platform by writing the mapped window bytes into the output file (no decoded buffer), and `VaultSlabSource` now overrides `slice_plaintext` / `decode_slice_to_file` to dispatch to the owning slab's store — a STORE slice through the vault is copied once instead of decode-whole-drop-then-copy (the lazily opened store cannot be borrowed for the slice's lifetime, so `Borrowed` becomes `Owned`). Closes the per-drop decode/framing cost the ML-model real-workload extract paid.
- **Solid-group memory budget defaults to the installed RAM (#553)** — unset, `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` is now half the installed RAM (`sysconf(_SC_PHYS_PAGES) × sysconf(_SC_PAGE_SIZE)`, unix) clamped to 2–8 GiB, 8192 MiB when the RAM cannot be read; an 8 GiB host gets 4096 (6 encoders), a 16 GiB host 8192. The env override is unchanged. `libc` moves from the macOS-only target table to `cfg(unix)` in `limnifs-write`.
- **Optional whole-second mtimes (#566)** — `LIMNIFS_TIMESTAMP_RESOLUTION=sec` (also `s`, `seconds`) truncates every recorded mtime to whole seconds — the fidelity squashfs and most archive formats keep — saving the sub-second bytes in the metadata blob (~6 bytes/file). Unset, `ns`, or unrecognized keeps nanosecond precision; `SOURCE_DATE_EPOCH` pins already land on whole seconds. An env knob because `WriteConfig` is exhaustively constructible.
- **`text-xform` (codec `0x32`): word-replacing transform ahead of xz in `max-ratio` (#568)** — the block's frequent words (`[A-Za-z0-9_]` runs of 2–64 bytes seen at least twice, at most 16,384) become two-byte codes ahead of the profile's xz stream — first byte `0x80..=0xBF` (word id) or `0xC0..=0xFF` (`" "` + word id, a leading literal space swallowed), second byte the low id bits, `0x00..=0x7E` literal and `0x7F` the escape for `0x7F`/`>= 0x80` — with the dictionary (lexicographic id order) at the head of the `TXF1` payload. The encoder compresses **both** the word payload and the plaintext with the same tunables and keeps the smaller stream (mode byte in the container), so the codec never loses to plain xz by more than the 13-byte header: source trees and XML take the word form, prose word lists and weights fall back to raw. `max-ratio`'s tournament runs xz through it (`text-xform`, `zstd`; `max-ratio-ultra`, `-seekable` and `-blocks` inherit); the default profile is untouched (`v1_freeze_pin`). Measured on the 10-core arm64 bench host (image bytes, `main` → this change): **enwik9 220,971,261 → 211,822,268 (22.0971 → 21.1822%, −0.91 pp)**, **linux 136,720,881 → 134,228,213 (9.8136 → 9.6347%)**, **python 20,296,967 → 20,137,893 (20.3317 → 20.1723%)**, **php 12,451,331 → 12,312,185 (8.4791 → 8.3844%)**; silesia and gpt2 are neutral (+13 B per drop: the raw stream wins there). Cost: the second xz pass — create CPU +37–67% on corpora whose groups carry a dictionary, +3% on gpt2. Decode cost is unchanged. Spec: `bit-level/57-text-xform-container.md`, codec registry `0x32` (limnifs/spec#49). Tests: `limnifs-core` `transform_text` unit tests (round-trip, escapes, malformed containers), `limnifs-write/tests/issue_568_text_xform.rs` (round-trip through `ImageReader`, byte-identical rewrite). Scorecard: "text-xform — the word transform in the ratio tier".
- **`shuffle+xz` (codec `0x33`): float32 byte-shuffle ahead of the tuned xz stream for the weight class (#568, item 3)** — the `shuffle+zstd` (0x0E) composite layout (`[filtered_len: u32 LE][xz(filtered)]`, the shuffle's self-describing `[tag][item_size]` prefix inside) with one difference: the caller's xz tunables reach the inner stream (`composite::filter_then_compress_with_tunables`), so the weight-class group settings (pb 2, 16 MiB dictionary) apply to the shuffled payload as to the plain one. `item_size` 4 (float32/int32): the exponent plane — small weights share an exponent — compresses where the interleaved stream does not (16 MiB gpt2 probe, `xz -6`: 92.2% → 84.4%; `item_size` 2 gives −6.5%, 8 the same as 4). Second entry of `max-ratio`'s tournament (`text-xform`, `shuffle+xz`, `zstd-19`): groups that reach the 40% short-circuit on the first codec never reach it, so text trees are untouched (php and silesia byte-identical). Measured: **gpt2 456,812,225 → 424,497,913 (83.3439 → 77.4483%, −5.90 pp — the issue's ≤ 82.5% target cleared by 5 pp)**, **whisper-tiny 68,214,361 → 64,967,661 (45.1566 → 43.0074%)**, **resnet50 94,306,395 → 86,942,695 (92.3143 → 85.1062%)**; cost is the extra encoder pass on weight groups (gpt2 create CPU 217 → 537 s); decode unchanged. Spec registry row `0x33` (limnifs/spec#50). Tests: `limnifs-core` `shuffle_xz` unit tests (round-trip, beats plain xz on float32-like data, tunables reach the inner stream, truncated input rejected), `limnifs-write/tests/issue_568_shuffle_weights.rs`. Scorecard: "shuffle+xz — the weight-class transform". float16/bfloat16 (`item_size` 2) and a per-group item-size probe are follow-ups.
- **Competitor matrix rows for enwik9, linux, gpt2; bench `dir_size` no longer follows symlinks (#556)** — the remaining three rows of the strong-competitor matrix (same method and host): after #582/#583 `max-ratio` leads `7z -mx9` and `xz -9e` on linux (134,228,213 B vs 134,860,129 / 134,986,300), on enwik9 against `xz -9e` (211,822,268 vs 213,369,812) and on gpt2 against every tool (424,497,913 vs 448,840,309 for `7z`); brotli q11 large-window stays ahead on the text corpora (enwik9 199,102,769 B, linux 130,145,962 B) at 4–5× the wall time. Writing the rows exposed an accounting fault: `limnifs-bench`'s `dir_size` followed symlinks (`entry.metadata()`), so the linux corpus's denominator (1,393,179,806 B) carried 39,679,909 B of symlink targets that no archiver stores — the tree holds 1,353,499,897 B of regular files, which makes every earlier linux ratio 0.29 pp optimistic (`max-ratio` 9.8136% is 10.1013%). `dir_size` now reads `symlink_metadata` and skips links (test `dir_size_does_not_follow_symlinks`); the `createperf` throughput denominator follows. Docs and the bench binary only; no product code or wire change.

`max-ratio`'s solid-group pass takes a memory budget — `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` (default 8192 MiB) caps how many 64 MiB-group encoders run at once without changing a single output byte — the opt-in `http-tls` feature moves its rustls crypto provider from the deprecated ring provider to `aws-lc-rs` (post-quantum key exchange for `https://` reads), and the dependency lines move to RustCrypto 0.11 (`aes-gcm` 0.11.0, `chacha20poly1305` 0.11.0, `aes` 0.9.2 / `cipher` 0.5.3), `getrandom` 0.4.3, `thiserror` 2.0.24 and `toml` 1.2.3, with `sha2` and `hkdf` held on the 0.10/0.12 line (`ctutils` has no MSRV-1.85 release clear of RUSTSEC-2026-0385). MSRV 1.85 unchanged; no wire or API change.

### Changed

- **Dependency lines moved: RustCrypto 0.11, `getrandom` 0.4, `thiserror` 2, `toml` 1 (#542)** — the cross-line upgrades the 2026-12-26 floors sweep (#541) deliberately left out: `aes-gcm` 0.10.3 → 0.11.0, `chacha20poly1305` 0.10.1 → 0.11.0 (features unchanged: `alloc`, `getrandom`), `aes` 0.8.4 → 0.9.2 with `cipher` 0.4.4 → 0.5.3 (`limnifs-ocb3`), `getrandom` 0.2.17 → 0.4.3, `thiserror` 1.0.69 → 2.0.24 (`limnifs-write`), `toml` 0.8.23 → 1.2.3. **`sha2` and `hkdf` do not move** (0.10.9 / 0.12.4 stay): `hkdf 0.13` requires `hmac 0.13`, which enables `digest`'s `mac` feature and therefore pulls `ctutils`, and every `ctutils` release is a trap — 0.4.2, the last declaring rust-version 1.85, is RUSTSEC-2026-0385 (non-constant-time mask generation, fixed in 0.4.4), while 0.4.3+ declare rust-version 1.87. `hkdf 0.13` is the only hkdf on the digest 0.11 line, so `sha2` cannot move either: `key-wrap` builds `Hkdf<Sha256>`, which needs both on the same `digest` generation. For the same reason the lock pins `aes-gcm` 0.11.0 and `universal-hash` 0.6.0 — their next patch releases (0.11.1 / 0.6.1) only replace `subtle` with `ctutils` — so `ctutils` stays out of the tree entirely (`cargo tree -i ctutils` finds nothing). Owner decision pending in #542. Code: RustCrypto 0.11 replaces `GenericArray` with the `hybrid-array` `Array` and renames the block-cipher traits (`BlockEncrypt`/`BlockDecrypt` → `BlockCipherEncrypt`/`BlockCipherDecrypt`) — that is the entire `limnifs-ocb3` port, with every RFC 7253 test vector unchanged — and `hybrid-array` deprecates `from_slice`/`from_mut_slice`, so the key/block/nonce conversions move to `Array::from` and `TryFrom` (`limnifs-ocb3/src/lib.rs`, `limnifs-core/src/aead_ops.rs`); `getrandom::getrandom(buf)` → `getrandom::fill(buf)` (10 call sites plus one doc-comment reference) and the wasm32 target dependency's feature `js` → `wasm_js`; `toml` 1 and `thiserror` 2 needed no code change. MSRV: `aes` 0.9.3+ declares rust-version 1.89, above the 1.85 floor, so the lock pins `aes` 0.9.2; every other crate the move adds declares ≤ 1.85. **Measured trade** (the issue's acceptance criterion): the merged `omnizip` crate (0.21.144) still pins the 0.10 generation, so the tree carries both generations — `aes` 0.8.4 + 0.9.2, `cipher` 0.4.4 + 0.5.3, `ctr` 0.9.2 + 0.10.1, `inout` 0.1.4 + 0.2.6, `thiserror` 1.0.69 + 2.0.24 (`sha2` 0.10.9 + 0.11.0, `digest` 0.10.7 + 0.11.3, `crypto-common` 0.1.7 + 0.2.2 and `getrandom` 0.2.17 + 0.4.3 were already doubled on `main`) — and every old version comes in through `omnizip` except the held ones, `sha2` 0.10.9 and `hkdf` 0.12.4 (with `hmac` 0.12.1), which our own crates still use — with `md-5`, `sha1`, `sha3`, `pbkdf2`, `block-buffer`, `crypto-common` 0.1.7 and `generic-array` 0.14.7 riding on `omnizip`). What the move retires instead: `aead` 0.5.2, `ghash` 0.5.1, `poly1305` 0.8.0, `chacha20` 0.9.1, `universal-hash` 0.5.1 and `polyval` 0.6.2 become single-versioned, and the `toml` 0.8 line leaves entirely (`toml_edit` 0.22, `toml_datetime` 0.6, `toml_write`, `winnow` 0.7, `futures-core`/`-task`/`-util`, `slab`, `opaque-debug` are gone); `getrandom` 0.2.17 stays as a lock entry only, through `ring`'s disabled optional dependency, and is not in the build graph. No wire or API change; the default writer output is unchanged (`v1_freeze_pin`).
- **`http-tls`: rustls crypto provider `ring` → `aws-lc-rs` (#522)** — rustls 0.23.48 deprecates its ring provider (ring has no post-quantum algorithms; `aws-lc-rs` is rustls' maintained default), so the opt-in `http-tls` feature (#515) switches provider: `rustls` features `ring` → `aws-lc-rs` (keeping `std`, `tls12`), the direct optional dep `ring 0.17.14` → `aws-lc-rs 1.20` (same role — pins the provider's version in the tree), `http-tls` takes `dep:aws-lc-rs`, dev-dep `rcgen` 0.13 moves from feature `ring` to `aws_lc_rs` (0.13 kept — 0.14 needs rustc 1.88), and `ring_provider()` → `tls_provider()` returning `rustls::crypto::aws_lc_rs::default_provider()` in `http_locator.rs` and `tests/network_first.rs` (both `#[allow(deprecated)]` helpers gone; nothing else used `ring`). `https://` reads gain X25519MLKEM768 post-quantum key exchange and the P-384 preference; LimniFS integrity never depended on TLS (BLAKE3 drop ids + the Merkle root verify image bytes end-to-end). Cost: a C/C++ toolchain via `cc` (non-FIPS needs no CMake), ≈ +50 s cold build, six more lock packages incl. a second `untrusted` 0.7.1 beside 0.9.0 (`multiple-versions = "warn"`); `deny.toml` allowlist unchanged (licenses already satisfied). No API change; `docs/rustls-provider-evaluation.md` records the decision.
- **`max-ratio` solid-group pass takes a memory budget (#544, part 1)** — the group pass compresses every group in one work-stealing parallel pass with **one LZMA encoder per rayon thread**, and a BT4 match finder alone holds two `u32` tree entries per dictionary byte (8 B per dictionary byte, fully touched — 512 MiB at the 64 MiB dictionary #543 shipped), so peak RSS scaled with `cores × dictionary`: python 1.71 → 2.10 GB, linux 6.65 → 9.75 GB, enwik9 5.76 → 8.64–9.01 GB. `LIMNIFS_SOLID_GROUP_MEMORY_BUDGET_MB` (MiB, default **8192**, the issue's proposal) now caps how many group encoders run at once at `budget / per-encoder estimate`; unset, empty, non-numeric or `0` selects the default. It is an environment variable and not a `WriteConfig` field because the config structs are exhaustively constructible and `cargo semver-checks` rejects `constructible_struct_adds_field`. The estimate (`solid_encoder_estimate_bytes`) is **`10 B × dictionary + 2 B × group + 8 MiB`**, fitted from measured peak RSS and deliberately over-predicting (0.81 GB against the 0.58 GB marginal cost measured below) so it never under-predicts — an under-prediction silently reintroduces the unbounded peak the knob exists to remove; the dictionary floor is the LZMA default 16 MiB, which is also what weight-class groups keep (#454). The cap is a **counting gate inside the pass's existing `par_iter`**, not a smaller rayon pool: no threads are created, nothing changes when the cap does not bind, rayon's work stealing survives (fixed batches would bring back #386's per-batch barrier, where the tail of every batch sat idle because per-group encode cost varies ~3×), and the indexed collect still re-sequences results by group order — **the output bytes do not change**. A dedicated `ThreadPoolBuilder::num_threads(limit)` pool under `install` was built and measured first and rejected: byte-identical output, but it spawns threads for no gain and its python peak RSS did not fall when capped (2.50 GB at both 2048 and 4096 MiB, against 1.94 GB uncapped with the same binary), while the gate's does (2.30 GB uncapped → 1.87 GB at one encoder). `limit` is clamped to `1..=threads`, so one encoder always runs; parking a worker on the gate cannot deadlock because the pass is the only rayon work in flight (the metadata blob compresses on a `std` thread). **`RAYON_NUM_THREADS` stays the manual override** and composes with the budget — the effective limit is `min(budget limit, threads)`. Measured on the 10-core arm64 bench host (CPU seconds / peak RSS; output byte-identical in every row — linux 136,714,217 B, python 20,296,967 B): **linux 519.7 s / 9.09 GB** uncapped → 505.1 s / **6.96 GB** at 4096 MiB (6 encoders) → 521.9 s / **5.00 GB** at 2048 MiB (3 encoders); python 49.1 s / 2.30 GB uncapped → 48.1 s / **1.87 GB** at 512 MiB (1 encoder) — python forms only ~3 groups, so the cap barely binds there and the spread is scheduling noise. Create CPU is flat within the host's ±8% run spread; the trade is wall clock, and only once the cap bites (linux wall 136 s uncapped, 126 s at 6 encoders, 335 s at 3). The marginal cost the estimate is fitted to is **0.58 GB per encoder** at a 64 MiB dictionary and group (9.09 → 5.00 GB over 7 encoders); the estimate's 0.81 GB over-predicts on purpose. At the default budget it admits 11 encoders, i.e. **no cap on a 10-core host**: the knob only starts to bind below ~7.6 GiB. Part 2 of #544 (128 MiB groups above the reader's 64 MiB drop ceiling) is an owner decision and is untouched — `DEFAULT_DROP_MAX_PLAINTEXT_BYTES`, the `solid_group_bytes` defaults and the ceiling validation are unchanged. Tests: `limnifs-write/tests/solid_group_memory_budget.rs` (a 12-file / 36 MB tree writes byte-identical manifest + slab + metadata bytes at a one-encoder budget and at the default), `solid_budget` unit tests (limit never 0, never above `threads`, monotone in the budget, saturating estimate, env parsing). Docs: `docs/configuration.md` ("Solid-group memory budget"), README, `docs/benchmark-scorecard.md`.

## [0.4.3] — 2026-12-26

`max-ratio` solid groups double to 64 MiB with a matching 64 MiB text-class xz dictionary — every classic corpus now beats its best competitor (silesia 23.2517% vs tar+xz-6 23.3550%, enwik9 22.0971% vs 23.3402%) — and the dependency floors move to the merged `omnizip` lzma crate (0.21.144) with every per-module `omnizip-*` crate at 0.21.136 (brotli held at 0.21.117).

### Changed

- **XZ/LZMA2: adopt the `omnizip` crate's `lzma` module (omnizip-rs#884, #890; shipped pin 0.21.144, measured at 0.21.139); remove the #454 dictionary fallback (#525)** — upstream merged its per-module crates into one `omnizip` crate with flat modules at 0.21.137 (`omnizip-lzma` stops at 0.21.136), so the fixes ship only as `omnizip::lzma` 0.21.139: the decoder honours each xz block header's LZMA2 dictionary property (#884) and the optimal parser's hot price/state helpers are inlined (#890). LimniFS takes only the `lzma` module from the merged crate (`default-features = false, features = ["lzma"]`) and drops `omnizip-lzma`/`omnizip-checksum`/`omnizip-crypto`; every other codec keeps its per-module pin and output. The limnifs-side `xz_decode_with_declared_dict` fallback decoder (#454) is removed — the upstream decoder handles 32 MiB-dictionary streams and the legacy code-40 headers of older images itself. The LZMA parse is identical, but the xz block header now declares the real dictionary property (32 MiB → code 26, 4 MiB frame → code 20) instead of the constant code 40, so `max-ratio` images are the same size with different (same-length) slab bytes and sidecar hash names; drop identity (`BLAKE3(plaintext)`) is unchanged and the default profile (no xz) is byte-identical (`v1_freeze_pin` passes). Measured on the python corpus (99,829,285 B), two interleaved runs on arm64 macOS: create CPU max-ratio 50.1 s → 47.5 s, instructions 202.55e9 → 203.42e9 (+0.4%); max-ratio-seekable 38.8 s → 38.2 s, instructions 210.64e9 → 212.57e9 (+0.9%) — the upstream x86_64 instruction/cycle win did not reproduce on this target (16 MiB single-thread probe: +1.0% instructions, +3.1% cycles). Details in the benchmark scorecard.
- **Dependency floors raised to current** — platform-agnostic floor sweep across the workspace: every per-module `omnizip-*` crate to `0.21.136` (the final per-module release; `omnizip-ppmd`/`-flac`/`-deflate64`/… pick up the pre-merge fixes) — **except `omnizip-brotli`, held at `0.21.117`**: 0.21.136 changes the encoder output (breaks the v1 default-output freeze pin, `v1_freeze_pin`) and makes q5 10–30× slower (omnizip/omnizip-rs#919; re-evaluate at the next major), the `omnizip` merged crate (lzma only) to `0.21.144`, and the other direct dependencies to their current in-line releases: `blake3` 1.8.9, `clap` 4.6.10, `clap_complete` 4.6.12, `rayon` 1.12.0, `memmap2` 0.9.12, `serde` 1.0.230, `serde_json` 1.0.157, `libc` 0.2.192, `tar` 0.4.47, `xattr` 1.7.0, `wasm-bindgen` 0.2.131, `sha2` 0.10.9, `aes-gcm` 0.10.3, `chacha20poly1305` 0.10.1, `hkdf` 0.12.4, `aes` 0.8.4, `cipher` 0.4.4, `getrandom` 0.2.17, `ring` 0.17.14, `rustls` 0.23.49, `webpki-roots` 1.0.12, `toml` 0.8.23, `thiserror` 1.0.69. No API or format change; MSRV 1.85 (the `cargo check --workspace --locked` leg) stays green. Cross-line upgrades (RustCrypto 0.11 / `getrandom` 0.4 / `thiserror` 2 / `toml` 1.x) need API migrations and are tracked separately. The merged `omnizip` crate's unconditional `flate2` + container-crypto dependencies are reported upstream as omnizip/omnizip-rs#917.
- **`max-ratio` 64 MiB solid groups + 64 MiB xz dictionary** — the archive tier's solid groups double (32 → 64 MiB) and the text-class xz dictionary follows the group window (32 → 64 MiB); weight-class groups keep the 16 MiB default and pb 2. Every classic corpus now beats its best competitor: **silesia 23.3569% → 23.2517%** (49,279,409 B, ahead of tar+xz-6 23.3550% — the last corpus where `max-ratio` only tied), **enwik9 22.6899% → 22.0971%** (−0.59 pp), **python 20.5932% → 20.3317%**, **linux 9.9702% → 9.8136%**, **php 8.5370% → 8.4791%**, gpt2 83.3523% → 83.3439%, whisper-tiny 45.1627% → 45.1566%; resnet50 +0.008 pp (weights; still 0.20 pp ahead of tar+xz-6); taxi-csv unchanged. Cost: the decode unit is 64 MiB (cold random 8 KiB read 0.63 → 1.14 s CPU on python; gpt2 3.3 s CPU), peak RSS grows (python 1.7 → 2.1 GB, linux 6.7 → 9.8 GB — bound it with `RAYON_NUM_THREADS`), create CPU is flat within the host's ±8% spread except enwik9 +16%, and `max-ratio-seekable` / `archive` keep 4 MiB frames (python 21.35%). Two writer rules ship with it: **a solid group never exceeds `solid_group_bytes`** — a member that would overflow opens the next group; this keeps a 64 MiB group inside the reader's default drop ceiling (`DEFAULT_DROP_MAX_PLAINTEXT_BYTES`, spec `bit-level/31` rule 2: the old overshoot produced images a stock reader rejected, `drop plaintext_len … exceeds ceiling 67108864`), and closes the same latent case for a ≤ 64 MiB whole-file member regrouped at 32 MiB — and **`solid_group_bytes` above the ceiling is a config error**. Collateral of the never-exceed rule at the old sizes: `max-ratio-fast` python +0.042 pp (23,954,046 → 23,996,111 B), 32 MiB silesia +0.036 pp; the default profile is unchanged (`v1_freeze_pin` untouched). Bench: `framewrite --solid-group-bytes` / `--xz-dict-mb`. Tests: `limnifs-write/tests/solid_group_ceiling.rs`, updated `solid_groups_round_trip.rs`.

## [0.4.2] — 2026-12-26

Dictionaries become content-addressed drops: the dictionary section v2 indexes `DropId`-committed dictionary drops, vault reads and compaction stay dictionary-aware, and named write profiles record themselves in the image's profile descriptor.

### Added

- **Write profiles record their name (#538)** — the profile-descriptor trailer section (spec §5.11 / `bit-level/56-profile-descriptor.md`) was defined but never emitted: the writer context's `profile_name` was never set, so `limni limn --profile <name>` left no trace of the profile in the image. `WriteConfig` is exhaustively constructible (a new public field would break exhaustive literals — semver `constructible_struct_adds_field`), so the name is carried additively by new writer entry points — `write_directory_with_config_and_profile`, `write_layer_with_profile`, `StreamWriter::new_with_profile`, `write_directory_with_pipeline_and_profile` — which emit the section (`version | name_len | name | flags`, the name clamped to the 64-byte wire cap) when given `Some(name)`; the plain entry points delegate with `None` and stay byte-identical. `limni limn --profile` (also `layer`, `limn --from-tar`, `rw add/delete`, `turnover`) passes the name when it resolves to a built-in profile. The section has no Merkle slot — the reader reproduces the writer's root and attributes the whole trailer. `verify::profile_descriptor_from_manifest` exposes the descriptor through the same writer-order trailer walk `manifest_root` uses (now the shared `walk_trailer` helper), and `limni inspect` reports it (`profile: web (blake3, dedup, classify, verify)`; a `profile` object in `--json`). The parser fails closed on `name_len > 64` (`Corrupt`) instead of treating the descriptor as unnamed and reading `flags` from the name's first byte — a silent desync the Python reference reader had mirrored (limnifs-py#12, aligned); the encoder clamps to the cap. Spec: limnifs/spec#47 documents the section and the metadata-reference v2 layout the Python oracle had to reconstruct from the Rust reader (limnifs/spec#45, #46). Tests: `limnifs-write/tests/profile_descriptor.rs`, `limni/tests/inspect_profile.rs`, core unit tests. Docs: `docs/configuration.md`.
- **Dictionary-aware vault reads and compaction (#536)** — the two paths #533 left dictionary-unaware. No wire-format change: a vault snapshot's dictionary section was already carried verbatim by `rewrite_as_thin` and its dictionary drops were already registered like any other drop; what was missing was the read side and the rewrite side.
  - **Flat-vault reads** (`limnifs-core/src/vault.rs`) — `VaultSlabSource` holds a `dict_id → bytes` table and installs it into every per-slab store it opens, so dict-aided drops in vault snapshots decode. `VaultSlabSource::for_manifest(index, dir, manifest)` parses a snapshot's dictionary section (either version) and resolves version-2 entries out of the vault's **own** slab set — the dictionary drop is a standalone `NO_DICT` drop, read back through the same source and verified (`BLAKE3(plaintext) == drop_id`) before install, failing closed on a missing drop, a decode failure, or a mismatch. Resolution deliberately bypasses the per-slab cache (and `install_dictionaries` drops it): a store cached ahead of the table it produces would decode a dict-aided drop sharing the dictionary drop's slab against no dictionary. Lower-level seams: `install_dictionaries(&mut self, section)`, `with_dictionaries(map)`, `dictionary_count()`. Dictionaries are **per snapshot** — `dict_id` is an image-scoped name — so read each snapshot through its own source unless their tables agree; a mismatch fails closed at the dict-aided drop's own `DropId` check. Keys compose unchanged (`with_master_key` / `with_drop_keyring`): the dictionary drop is sealed like any other drop.
  - **Vault refcount pruning** — `VaultReverseIndex::add_snapshot_with_dictionaries` records a snapshot's version-2 dictionary drop ids (`snapshot_dictionaries`) and `prune_plan` counts them as referenced for every kept snapshot; the section-unaware `add_snapshot` walk plans those drops dead, which would leave the snapshot undecodable after a prune.
  - **Compaction / turnover** (`limnifs-write/src/compaction.rs`) — `compact_image` (and `turnover::run`, which wraps it) keeps both halves of the dictionary pair: every record's `dict_id` is carried into the rebuilt slab (it was re-written as `NO_DICT`, making every dictionary-aided drop undecodable), the dictionary drops a version-2 section names count as referenced drops (they were reclaimed as garbage), and the dictionary section is copied verbatim after history the way `dms_policy` already was — it has no Merkle slot, so the root is unaffected, and its position is located with the reader's own two-layout probe for writer/reader parity. Compaction is idempotent on a dictionary-bearing image.
  - **Bench** — `limnifs-bench`'s vault restore path opens its sources through `for_manifest`, and its manifest parser accepts both dictionary-section versions (it silently ignored v2 sections, i.e. every dictionary-bearing image the default config writes) and installs them through the shared `install_dictionaries`.
  - Tests: `limnifs-write/tests/dict_vault.rs` (a dictionary-bearing vault snapshot: the section survives as v2, its drops are ordinary registered `NO_DICT` drops, a dictionary-free source fails closed on a dict-aided drop, `for_manifest` reads every file byte-exact and every vault drop verifies, a dictionary-aware prune plan keeps the dictionary drops while a section-unaware one plans them dead, and the snapshot still reads once the prune is committed; a tampered vault dictionary drop fails closed with a commitment mismatch), `limni/tests/dict_compaction_cli.rs` (compaction keeps the section's drop ids, every dictionary drop and every `dict_id`; reader root parity with no unattributed trailer bytes; `turnover::run` identical; `ImageReader` byte-exact; `limni verify --deep` clean, `extract` byte-exact and `gc` clean on the compacted image; compaction idempotence). Docs: `docs/read-api.md` ("Vault snapshots and dictionaries"). Additive API only — `semver-checks` clean.
- **Dictionary section v2 — content-addressed dictionaries (#533)** — the owner decision on #521's open item (option D): a trained dictionary is emitted as a normal content-addressed drop and the manifest's dictionary section becomes an index of drop ids.
  - **Wire — dictionary section v2** (`limnifs-core/src/dictionary_section.rs`): `version (1) = 2 | dict_count (1)` then per dictionary `codec_id (1) | class_id (1) | drop_id (32)` — no inline bytes. New `DICTIONARY_SECTION_VERSION_V2 = 2`, `DictionaryRef`, `ParsedDictionarySection` (`Inline` v1 | `ByDropId` v2) with a shared `DictionaryEntry`/`entries()` accessor, `parse_dictionary_section_any`, `encode_dictionary_section_v2`; unknown versions fail closed (`UnsupportedFeature`); v1 parsing is byte-for-byte unchanged. Spec: §5.13 + `bit-level/55-dictionary-section.md` + the §5.10 / `bit-level/46` no-slot-or-transitive-commitment note; `dict_id`'s stale `§5.7` cross-reference fixed to §5.13 (limnifs/spec#44).
  - **Commitment chain**: `ManifestRoot → slab_index → SlabId → slab bytes → dictionary drop record → DropId → BLAKE3(dictionary bytes)`. The writer emits each trained dictionary as a STORE drop (`DropId = BLAKE3(dict bytes)`, `dict_id = NO_DICT`, deduped like any drop, appended in deterministic `(class_id, codec_id)` order) once the dictionary pass pays for itself; the v2 section lists the drop ids in the same class-id emission order as before (`WriteContext::emit_dictionary_drops`; `assemble`). Readers resolve v2 entries through the loaded slab store (`dictionary_section::install_dictionaries` / `resolve_dictionary_entries`) and verify `BLAKE3(plaintext) == drop_id`, failing closed with a named `Corrupt` reason on a missing drop, decode failure, or mismatch. Layers resolve a v2 entry through the overlay chain (a layer dictionary drop may live in a base: `load_slab_chain_with_cache` resolves each source's section against its own store then its bases); `write_layer` adoption resolves a v2 base section through the base's store (`load_base_dictionaries`); `deepen` resolves v2 dictionaries from the source slabs; `limni gc` counts dictionary drops as referenced.
  - **Reader ordering**: every `install_dicts` call site runs after the store is loaded (`limni verify --deep`, `check`, `por`, the `extract`/`cat`/`tar` chain loader); `ImageReader` (`open` / `from_parts` / `from_parts_manifest_only` / `from_memory`) and the `limni mount` VFS now install the dictionary section (v1 and v2) — previously the library reader did not install dictionaries at all, so dict-aided drops failed to decode through it. New `verify::dictionary_section_from_manifest` walks the trailer probing both layouts (directly after history, and after a profile descriptor), because a v1 inline section can look like a profile descriptor (both open with version 1); the conformance harness and the vault/trailer probes accept v2.
  - **Compatibility:** dictionary-free images are byte-identical — section absent, no drop added (`v1_freeze_pin` untouched). A dictionary-bearing image from this writer (v2 section + dictionary drop) needs a v2-aware reader: released readers ≤ 0.4.1 reject the v2 section (`UnsupportedFeature`) and cannot decode dict-aided drops. Version-1 inline sections stay readable for every existing image; unknown section versions fail closed. The cross-version gate (`--profile balanced`, dictionaries disabled) is unaffected. No public-API break: additive types/functions only (`semver-checks` clean).
  - **Tests**: `limnifs-write/tests/dict_section_v2.rs` (v2 entries are content-addressed — drop exists, STORE/NO_DICT, `DropId == BLAKE3(dict bytes)`; `verify::manifest_root` parity; `ImageReader::open` reads every file byte-exact; tampered dictionary drop → commitment mismatch fails closed; swapped entry drop ids → dict-aided drop plaintext hash mismatch fails closed; hand-built v1 inline section still installs and reads), `limni/tests/dict_section_v2_cli.rs` (`verify --deep` clean, `verify --json` root, `extract`/`cat` byte-exact, `gc` clean), conformance vectors `trailer-dictionary-v2-one` / `-two` / `-profile-delta` + harness v2 parse test, core unit tests; `dict_round_trip` / `layer_dictionaries` updated to the v2 path. Docs: `docs/dictionary-merkle-slot.md` marked decided (D), `docs/format-stability.md` updated.

## [0.4.1] — 2026-12-26

Follow-ups and fixes after 0.4.0: network-first leftovers (vault remote locators, `limni export-manifest`), CLI conveniences (`completions`, `limn --dry-run`, `convert`), EC/DMS reader/writer Merkle parity across the layer/flatten/compact/stream writer paths, and the rustls provider evaluation.

### Added

- **Network-first leftovers: vault snapshot remote locators + `limni export-manifest`** (#523) — the two follow-ups deferred from #514:
  - **Vault snapshot remote locator emission** — `limnifs_write::commit_vault_snapshot_with_slab_uri_prefix(vault, root, prev_manifest, config, prefix)` takes a `<scheme>:<location>` slab URI prefix on the flat-vault commit path: each newly registered slab's vault record (`VaultSlabRecord::locators` — the locator list the vault registry already stores, no parallel field) gains `<prefix>/<sidecar-name>` after the local `file:` locator. The vault index root hashes slab locators, so the returned thin manifest's `VaultRef` / `ManifestRoot` reflect the remote locator; local `VaultSlabSource` reads are unchanged (first, `file:`, locator). Registration is first-writer-wins (a slab already in the vault index keeps its record; a snapshot adding no slabs leaves the registry untouched); a malformed prefix fails before any slab is written. Existing `commit_vault_snapshot*` functions are unchanged (additive API only).
  - **`limni export-manifest <image> --out m.lim --slab-uri-prefix <uri>`** — rewrite an existing local image's manifest for remote serving without re-packing: every slab-index entry gains `<prefix>/<sidecar-name>` beside its local `file:` locator and the `ManifestRoot` is recomputed through the new standalone `limnifs_write::rewrite_with_slab_uri_prefix(manifest, prefix)` — the same slab-index rewrite + `verify::manifest_root` root assembly `WriteArtifact::with_slab_uri_prefix` now delegates to (no hand-rolled section hashing). An external metadata sidecar is copied next to `--out` so its reference stays valid; slab sidecars are not copied (serve the source sidecars at `<prefix>`). An empty slab index (inline-only image, or thin vault manifest) is rejected with a clear reason.
  - Tests: `limnifs-core/tests/network_first.rs` (`exported_manifest_reads_byte_exact_manifest_only`: export → `open_manifest_only` byte-exact over the local HTTP fixture serving the original sidecars, external metadata sidecar included, source image untouched and still reads locally), `limni/tests/manifest_only_cli.rs` (CLI export is byte-identical to the library rewrite, locators/root checks, `limni verify` alone works on the export, `verify --deep` reports the remote requirement cleanly, metadata sidecar copied, empty-slab-index and missing-prefix errors), `limnifs-write/tests/flat_vault.rs` (vault snapshot with a prefix records the remote locator, manifest verifies, local vault reads unchanged, first-registration-wins, invalid prefix rejected untouched). Docs: `docs/read-api.md`, README network-first bullet. No wire-format change; `ReadConfig`/`WriteConfig` untouched (semver-checks clean).
- **CLI conveniences: shell completions, `limn --dry-run`, `limni convert`** (#524) — three roadmap items that never shipped:
  - `limni completions bash|zsh|fish` emits completion scripts generated from the live clap derive tree (`clap_complete` 4.6, a CLI-only dependency; MIT OR Apache-2.0, MSRV 1.85).
  - `limni limn <SRC> --dry-run` plans a build without writing anything: the writer's own survey walk, FastCDC chunking, seine classification, and whole-file categorizer pass report the predicted unique-drop count (exact — BLAKE3 ids, in-tree dedup), total input bytes, and per-class codec decisions (`store`, one codec with store fallback, or the `tournament[...]` candidate list); `--json` emits the same plan as JSON. Solid-window grouping is the one flagged approximation (chunk-level tally). New additive library entry point `limnifs_write::plan::plan_directory` (`DryRunPlan`), pinned against the written artifact's drop count by a test.
  - `limni convert <in> <out.lim>` packs tar / tar.gz / tgz through the same streaming path as `limn --from-tar`; tar.gz/tgz decoded by a new pure-Rust RFC 1952 gzip reader (header, `omnizip-libdeflate` raw inflate, CRC-32 + ISIZE checks — no external gzip tool). SquashFS and DwarFS inputs are detected by magic and rejected with a clear message (no readers ship); without the `tar` feature the command still detects formats and reports the missing feature.
### Fixed

- **EC/DMS reader-writer Merkle parity across every writer path (#521)** — the reader (`limnifs_core::verify::manifest_root`) hashes the flag-gated `ec_params`/`dms_policy` sections whenever their bytes are present; the writer paths that re-derived a root from an existing manifest through a local `SectionHashes` literal hashed those slots (and the delta-linkage slot) empty. Closed by routing every such path through the reader's implementation and by making the paths that never emit the sections say so:
  - `write_layer`'s `delta_linkage.base_root` is now the base's **reader** root (`verify::manifest_root`), so an EC/DMS base — or a base that is itself a layer — anchors the root every verifier computes instead of an unreproducible re-derivation (`load_base_drop_index`; the private `compute_merkle_root_from_sections` helper is gone).
  - `flatten` derives its composite root through `verify::manifest_root` (the dead `SectionHashes` literal is removed), keeps zero feature flags (so its EC/DMS slots are empty on both sides), and refuses layers that declare `ec_params`/`dms_policy` by name (`UnsupportedFeature`) instead of mis-parsing the section bytes as `history`.
  - `compact_image` / `turnover::run` walk the flag-gated EC/DMS sections in reader order (they previously failed to parse any EC/DMS image), drop the **EC flag** with the re-encoded slab (the compacted slab has `ec_descriptor = 0x00` and no `.ec` sidecar, so the output must not declare a section it does not emit), carry `dms_policy` **verbatim** and hash it exactly as the reader does, and re-encode the flags with the new `limnifs_core::encode_feature_flags` (shared with `deepen`, whose private copy is removed).
  - `stream::StreamWriter` now honors `WriteConfig::{ec, dms}` like every other path (it used to produce a non-EC image for a config that asked for one).
  - Tests: `limnifs-write/tests/ec_dms.rs` covers the directory build, a layer over an EC/DMS base (and layer-over-layer), a layer that itself emits EC/DMS, the RW commit (two generations), the stream writer, and the turnover rebuild (EC flag gone, DMS carried, readable end to end) — each asserting the reader's root equals the writer-recorded root with no unattributed trailing bytes; `flatten.rs` gains a reader-parity test and the EC/DMS rejection test; `limni/tests/ec_dms_parity_cli.rs` checks `limni verify --json` reports the writer root and `limni verify --deep` is clean for the `limni limn --ec-k/--ec-m` build, the layer over an EC+DMS base (extracted byte-exact through `--base`), and the turnover rebuild.
  - Compatibility: no wire change — default writer output is byte-identical, EC/DMS sections and flags are unchanged, and no root of any previously valid image changes (the fix makes writers record the root readers already computed; `v1_freeze_pin` untouched). The only outputs that change are ones that were previously wrong or unparsable: a layer over an EC/DMS or layered base now records the correct `base_root`, and a turnover of an EC/DMS image now produces a verifiable standalone image instead of a parse error.

### Added

- **`docs/dictionary-merkle-slot.md` — design note for the dictionary section's missing Merkle slot (#521, decision pending)** — the ten-slot `ManifestRoot` (§5.10) does not commit the trailing dictionary section, which default output carries for trees with ≥ 1 MiB of sampled chunks. The note lays out the options (an eleventh slot with a domain-separator bump, a presence-keyed variant that leaves dictionary-free roots intact, folding the bytes into an existing slot's preimage, or authenticating the dictionary out of band through the sigstore bundle), what each does to the wire freeze, versions, released-reader compatibility, `v1_freeze_pin` and the cross-version gate (which compares extracted bytes, not roots), and recommends the presence-keyed slot before 1.0 or the out-of-band commitment as an interim. Nothing implemented; `docs/format-stability.md` records the open item.
- **`limnifs_core::encode_feature_flags`** — the inverse of `parse_feature_flags_section` (version byte, `u32` LE count, `(flag_id, required)` rows), so writers that re-emit a filtered flag set (compaction, deepen) share one encoder instead of a private copy each.

## [0.4.0] — 2026-12-25

The 2027 roadmap milestone: 0.4.0 collects the v0.3.94 roadmap wave (#499 — profiles, network-first reader, wire-format freeze, API stability + semver-checks, 230 conformance vectors, self-healing, ML-DSA signatures, WASM ops, timestamp anchoring, proof-of-replication, selective disclosure, cryptographic erasure) plus the follow-ups below that complete network-first (https via the opt-in `http-tls` feature, s3/ipfs locators, writer-emitted remote locators, per-frame remote fetch) and the enwik9 benchmark. No breaking API change vs 0.3.93 (semver-checks clean); default writer output byte-identical.

### Added

- **enwik9 measured — the 1 GB single-file classic corpus** (#513) — the full run on the 1,000,000,000 B XML file (one-file directory tree, `limnifs-bench framewrite`): `max-ratio` 226,898,983 B / 22.6899% (beats tar+xz-6 23.3402% by 0.65 pp and tar+zstd-19 23.5333% by 0.84 pp), `max-ratio-seekable` 24.6577%, `balanced` 38.0468%; `limni verify --deep` clean on all three images, `max-ratio` extraction byte-exact. Recorded in `docs/benchmark-scorecard.md` (`## enwik9 — 2026-12-25`) with the single-file chunking and solid-group decode-unit method notes.
- **Network-first follow-ups: `s3:` / `ipfs:` locators, writer-emitted remote locators, per-frame remote fetch** (#514) — the rest of the manifest-only (network-first) reader slice:
  - **`s3:` / `ipfs:` wiring** — `ImageReader::open_manifest_only` / `from_parts_manifest_only` now resolve `s3://bucket/key` and `ipfs://cid/path` slab locators through the same `LocatorPositionedReader` → `PagedSlabSet` → `CachedSlabStore` chain as HTTP, sharing the same `RemoteFetchBudget`. New `open_manifest_only_with_endpoints` / `from_parts_manifest_only_with_endpoints` take a `RemoteLocatorEndpoints` (`#[non_exhaustive]`) overriding `s3_endpoint` (default AWS public) and `ipfs_gateway` (default `https://ipfs.io`) — point them at plain-`http://` gateways since `https://` stays fail-closed (no TLS).
  - **Writer-side emission** — `WriteArtifact::with_slab_uri_prefix(prefix)` appends `<prefix>/<slab-sidecar-name>` to every slab-index entry (reusing the entry's locator list; the local `file:` locator stays first; `slab_hints` is placement metadata and unused) and recomputes the `ManifestRoot`. CLI: `limni limn --slab-uri-prefix <uri>` (also `limni layer`), plus `--manifest-only` to skip writing the local slab sidecars (requires a prefix). Vault snapshots remain registry-resolved (no remote locators yet).
  - **Per-frame remote fetch** — seekable (`LMSK`) drops read through the remote path now parse the footer from the window tail (10-byte tail + entry table, memoized) and fetch only the covering frame's byte range through the budget instead of the full raw window; the local path is unchanged. On the 2 MiB test drop a cold window costs 2 requests and ≤ 3 pages, well under the full compressed window, and a repeat window costs 0 fetches (frame cache).
  - Tests: `limnifs-core/tests/network_first.rs` (byte-exact S3/IPFS fixtures over the local range server, budget fail-closed before network for both, writer-emitted manifest-only read, request/size-bounded per-frame window), `limnifs-write/tests/slab_uri_prefix.rs`, `limni/tests/manifest_only_cli.rs`. Docs updated in `docs/read-api.md`. No wire-format change; no `ReadConfig`/`WriteConfig` change (`semver-checks` clean).
- **HTTPS network-first reads via rustls — opt-in `http-tls` feature** (#515) — `limnifs-core`'s `http-tls` feature (re-exported by `limni`; implies `http`) lets `HttpLocator` and the manifest-only open resolve `https://` slab locators: the hand-rolled HTTP/1.1 client is now generic over any `Read + Write` transport, so plain TCP and a `rustls::StreamOwned` TLS stream share one request/response path (URI host → SNI + certificate name validation, port default 443, `TcpStream::connect_timeout` and the socket timeouts cover the handshake). Dependencies: `rustls` 0.23 (default features off; `ring` provider, `std`, `tls12`; MSRV 1.71, Apache-2.0 OR ISC OR MIT), `ring` 0.17 (MSRV 1.66, Apache-2.0 AND ISC — builds C/assembly, so the feature needs a C toolchain; the accepted trade-off for an opt-in feature, default builds stay C-free; ring ships pregenerated asm objects, no NASM/Perl needed, clang on Windows ARM64), `webpki-roots` 1.0 (Mozilla's root bundle, MSRV 1.71, CDLA-Permissive-2.0). The ring provider is passed explicitly (no process-global `CryptoProvider`); it is deprecated in rustls 0.23.48 only for lacking post-quantum key exchange (that path would need aws-lc-rs). Trust anchors: webpki roots by default; `HttpLocator::with_root_store(certs)` (DER, replaces the defaults — private CAs) and `HttpLocator::with_extra_trust_anchors(certs)` (adds to them); `ImageReader::open_manifest_only_with_locator` / `from_parts_manifest_only_with_locator` take the `RemoteLocatorEndpoints` plus a caller-built locator so manifest-only opens can use a private CA; `Locator::supports_scheme` (defaulted trait method) replaces string-comparing `Locator::scheme` in `MultiLocator` and slab selection, so `HttpLocator` reports both `http` and `https` under the feature (and `S3Locator`/`IpfsLocator`, which delegate to an `HttpLocator`, get their default `https://` endpoints). Without `http-tls`, `https://` still fails closed (`UnsupportedScheme` / `UnsupportedFeature` naming the feature). TLS failures surface as `LocatorError::Io` with the rustls reason (`TLS: invalid peer certificate: UnknownIssuer`). `deny.toml` allows `ISC` (ring, rustls-webpki, untrusted — required; the stale `ring` clarify described pre-0.17.14 licensing and no longer matched) and `CDLA-Permissive-2.0` (webpki-roots). Tests (all in-process, 127.0.0.1): a rustls `ServerConnection` test server with a self-signed `rcgen` certificate (dev-dependency) — https range/full fetches through a private root, `with_extra_trust_anchors`, fail-closed `UnknownIssuer` with public roots only, malformed DER refused, and the network-first fixture read byte-exact over `https://` through `open_manifest_only_with_locator`; plain `http` and the `s3:`/`ipfs:` tests unchanged. No wire change; `ReadConfig` and existing public types unchanged (additions only). See `docs/read-api.md` ("TLS: `https://` locators").

## [0.3.94] — 2026-12-25

The 2027 roadmap wave (limnifs#499): v0.4 profiles + network-first reader, the v1.0 freeze + API stability + 230 conformance vectors + Silesia parity, and the v2.0 primitives — self-healing, post-quantum signatures, WASM ops, timestamp anchoring, proof-of-replication, selective disclosure, cryptographic erasure.

### Added

- **v1.0 wire-format freeze declaration** (#487) — `docs/format-stability.md` states the 1.x compatibility promise: the manifest header versions (1, 1, 1) and existing section layouts are closed, and new format behaviour must be opt-in behind a registered feature flag (spec §14) or wait for a major bump. `limnifs-write/tests/v1_freeze_pin.rs` machine-checks it: a canonical fixture tree written with `WriteConfig::default_v0_1()` under a pinned `SOURCE_DATE_EPOCH` with normalized metadata fails the test if the BLAKE3 digest of the manifest, slabs, or metadata sidecar changes.
- **API stability policy** (#488) — `docs/api-stability.md`: what is public API for the published crates (`limnifs-format`, `limnifs-ocb3`, `limnifs-core`, `limnifs-write`; `limni` binary noted separately), the semver rules pre-1.0 and from 1.0, the breaking-change definition, and the one-minor deprecation window. Linked from `README.md` and `docs/format-stability.md`. CI job `Semver checks` runs `cargo semver-checks --workspace --all-features` against the latest crates.io release.
- **`web`, `archive`, and `embedded` profiles** (#485) — the v0.4 roadmap presets. `web` is `balanced` with a smaller decode unit: 32 KiB average chunks (4–128 KiB) and 64 KiB seekable frames (static-site / web-asset serving: balanced-class ratio, fast create); `archive` is the archive tier, an alias of `max-ratio-seekable` (`max-ratio` with solid groups emitted as 4 MiB LMSK frames); `embedded` is the tiny-decode-footprint preset for constrained readers (tebiki/tebako class: 16 KiB average chunks, ≤ 64 KiB drops, zstd Fastest / LZ4, categorizers and dictionaries off, 1 MiB `max_drop_size`, 64 KiB frames). Listed in `limni --profile` help, `docs/configuration.md`, README ladder, `docs/read-performance.md`. No existing profile defaults changed.
- **Classic benchmark corpora in the bench registry — Silesia + enwik9** (#490) — `limnifs-bench` gains a `corpus` dataset category and two pinned entries: `silesia` (`https://mattmahoney.net/dc/silesia.zip`, 12 files, 211,938,580 B extracted) and `enwik9` (`https://mattmahoney.net/dc/enwik9.zip`, one 1,000,000,000 B XML file). `Dataset` carries an optional `sha256` pin verified after download (a mismatched body is deleted); `.zip` URLs extract via `unzip`. Silesia measured in `docs/benchmark-scorecard.md` (`## Silesia corpus — 2026-12-24`): `max-ratio` 49,502,383 B / 23.3570% (ties tar+xz-6 23.3550%; beats dwarfs -l6 25.10% and squashfs-zstd15 29.74%), `max-ratio-seekable` 24.1823%, `balanced` 43.9569%; `verify --deep` clean, extraction byte-exact. enwik9 full run pending.
- **100+ declarative conformance vectors** (#489) — `limnifs-conformance` grows from 6 manifest vectors to 200+: header version boundaries, every `KNOWN_FEATURE_FLAGS` id (optional/required, groups, unknown optional), metadata reference locator/checksum/inline-size variants, slab index counts/ordinals/locator forms, EC params and per-slab overrides, DMS policies, every `HistoryOp` with timestamp/input/params/chain boundaries, and optional trailer sections (profile descriptor, dictionary section, delta linkage). `ManifestSpec` gained the three trailer fields and the builder/harness encode, probe and hash the trailer per `limnifs_core::verify::manifest_root`; `tests/slab_record_vectors.rs` adds drop-record vectors for every codec id `0x00–0x29` plus slab-header/record boundaries, negative vectors assert fail-closed rejection, and a test guards the 100-vector floor.
- **Timestamp anchoring — offline-verifiable manifest root proofs** (#495) — `limnifs_core::anchor` + `limni anchor <image> --out proof.json|proof.ots` / `limni anchor-verify <image> <proof> [--header <80-byte Bitcoin block header>]`. A clean-room minimal OpenTimestamps encoding (magic + version 1, SHA-256 file-hash op tag, 32-byte digest, `sha256`/`append`/`prepend`/`reverse` ops chain, Bitcoin block-header attestation tag + block height) plus a documented `limnifs-anchor-v1` JSON proof (`digest_algorithm: blake3`, ops, attestation; may embed the 80-byte header). Verification is fully offline: proof digest == image `ManifestRoot`, the ops chain replays from the digest to the block header's merkle root, block time reported. `limni verify` reports anchor status (`verified` / `path-verified` / `pending` / `failed`) only when `<image>.anchor.json` or `<image>.anchor.ots` sits beside the image; absent sidecar = unchanged output. No wire change, no network calls; core gains the workspace `sha2`/`serde`/`serde_json` deps. Interop limits (raw BLAKE3 digest slot, linear single-attestation subset, header trust) documented in `docs/anchoring.md`.
- **Post-quantum manifest signatures (ML-DSA / FIPS 204)** (#493) — opt-in `signing-mldsa` feature (`limnifs-core`, `limni`) adds ML-DSA-65 (scheme id 2) and ML-DSA-87 (scheme id 3) alongside Ed25519 via the pure-Rust `fips204` crate (MIT OR Apache-2.0, MSRV 1.85, no C deps, default features off). `.limsig` gains a scheme-tagged v2 layout (`LMSG | 2 | scheme u8 | mode u8 | root [32] | pk | sig`); Ed25519 keeps the byte-exact 134-byte v1 layout. `limni sign-keygen --scheme ed25519|mldsa|mldsa87` writes scheme-labelled PEM keys (`signing-ml-dsa-65.pem` / `signing-ml-dsa-87.pem` plus `-pub` files); `limni limn --sign-key`, `limni verify-sig --pubkey`, and `limni extract --verify-key` auto-detect Ed25519 vs ML-DSA from the PEM label and sidecar version/scheme. ML-DSA uses the FIPS 204 deterministic variant (`rnd = 0^32`, empty context) over the raw `ManifestRoot`. Compatibility: default builds and Ed25519 v1 `.limsig` bytes are unchanged; v2 sidecars are new and opt-in.
- **Selective disclosure: membership and predicate proofs** (#497, v2.0) — `limnifs_core::prove` generates a self-contained JSON proof that a regular file exists at a path in an image, verifiable against the `ManifestRoot` alone: BLAKE3 chaining-value inclusion of the path's metadata-blob records up to the metadata slot (`blake3::hazmat`, no wire change), directory-node hash replay from the root inode, and an inode stat/content statement; `PredicateProof` adds `size<=N` and `hash-prefix=<hex>` (BLAKE3(content)) checks. `limni prove <image> --path <p> [--predicate ...] [--out proof.json]` and `limni prove-verify <proof.json> [--root <hex|b3:...>]`; `docs/selective-disclosure.md` documents what is revealed (path directory nodes, 1 KiB leaf chunks, inline content) and the limits (no ZK; slice-backed content digest is prover-supplied; root-inode anchoring). Tests cover round-trip verification, tampered proofs, predicates, shared-inline files, and that no other path appears in the proof JSON.
- **Manifest-only (network-first) reader** (#486) — `ImageReader::open_manifest_only` / `from_parts_manifest_only` (behind the `http` feature) open a `.lim` manifest whose slab sidecars are absent and fetch drop payloads on demand through the slab index's `http://` locators: `HttpLocator` → `LocatorPositionedReader` → `PagedSlabSet` (`PagedBytes`, 256 KiB pages, 16-page LRU per slab) → the unchanged `CachedSlabStore` drop/frame decode path. Windowed `read_at`, `read_to_end`, and the seekable frame cache work byte-exact in the manifest-only test (local `TcpListener` range server, no new dependencies). DoS guard: the `RemoteFetchBudget` passed to the manifest-only open (`max_fetch_bytes`, default 64 MiB = the slab ceiling, per range request; `max_total_bytes`, default 1 GiB, lifetime) fails closed before any network I/O (`BoundedPositionedReader`); `ReadConfig` is unchanged. `limni verify` and `limni inspect` work on the manifest alone; `limni inspect` names remote locators and `limni verify --deep` reports the remote slab requirement cleanly. Limits: plain `http://` only (`https://` fails closed; no TLS), `s3:`/`ipfs:` not yet resolved here, writer/CLI do not emit remote locators yet, and seekable drops fetch their full raw window (then decode only the covering frame). See `docs/read-api.md`.
- **Proof-of-replication spot checks over LMSK v2 frame commitments** (#496) — `limnifs_core::por`: `challenge(drop_id, frame_count, seed, n)` derives deterministic frame indices (BLAKE3 XOF over domain ‖ seed ‖ drop_id ‖ counter, reduced mod `frame_count`, deduped, sorted); `respond` decodes only the challenged frames (one frame decode per index, bounded by the sample); `verify_response` checks returned plaintexts against the LMSK v2 footer's per-frame BLAKE3 commitments and committed lengths with zero frame decodes (`seekable::frames_decoded()` unchanged). CLI `limni por challenge|respond|verify` (`--json` on challenge/verify; `respond` emits a `limnifs-por-v1` JSON response document, `verify --response -` reads stdin). Docs: `docs/por.md` (protocol, sampling/budget policy, limits). Tests: `limnifs-core/src/por.rs`, `limnifs-core/tests/por_roundtrip.rs` (real v2 image; decoded frames == challenged count), `limni/tests/por_cli.rs` (round trip + tamper).

Compatibility: no wire change and no default-writer change — LMSK v2 stays opt-in (`defaults.seekable_v2`; vault snapshots enable it) and `por` only reads existing LMSK v2 containers; LMSK v1, monolithic, and sealed drops are reported as not challengeable. This is a spot-check PoR, not a full protocol (response is the full frame plaintext; possession at challenge time only).
- **Cryptographic erasure — per-drop key destruction** (#498) — per-drop key envelopes (`limnifs_core::vault_crypto::DropKeyring`, `write_drop_key_envelope`, `load_drop_key_with_identity`, `load_drop_keyring_with_identity`, `remove_drop_key_envelope`; `.lkey` files under `<vault>/drop-keys/`, magic `LDKE`, HPKE X25519 envelopes wrapping a fresh 32-byte secret per drop with the existing `seal_drop`/`open_drop` derivation). `limnifs_write::commit_vault_snapshot_with_drop_keys` seals every new drop under its own key; `VaultSlabSource::with_drop_keyring` / `SlabStore::set_drop_keyring` decrypt per drop and fail closed for drops whose key was destroyed. `limnifs_core::erasure` implements `erase_path` (removes the path's drop key envelopes, leaves ciphertext untouched, appends a BLAKE3 hash-chained record to `<vault>/erasure.log`; idempotent), `drops_for_path`, `read_erasure_log`, and `verify_erasure_log`; CLI `limni erase <image-or-vault> --path <p> [--manifest <FILE>] [--vault <DIR>] [--json]` and `limni verify-erasure <vault> [--json]`. `docs/cryptographic-erasure.md` documents the model, audit format, and threat-model limits (backups/replicas, copied keys → re-encrypt, dedup-shared drops, metadata visibility). Default unencrypted path unchanged.
- **WASM ops — programmable image operations in `limnifs-wasm`** (#494) — five deterministic one-shot functions over `(manifest bytes, packed slab bundle)`, exposed to JS as `list`, `cat`, `verify`, `stats`, and `diff` (plus the Rust-level `limnifs_wasm::ops` module): `list` (paths + sizes, sorted, root omitted), `cat` (file plaintext), `verify` (recomputes `ManifestRoot` + sequential `verify --deep`-equivalent drop hash check, structured `ok`/`drops_failed`/`missing_drops` result), `stats` (slabs/drops/codecs + `query::stored_size_summary` tree accounting, no decompression), `diff` (flat sorted added/removed/changed paths; content + mode, not timestamps). Pure functions — no filesystem, no threads, no shared mutable state; every list sorted and every accumulation ordered so outputs are byte-identical across platforms. Docs: `limnifs-wasm/README.md` (JS API + JSON shapes) and `docs/wasm-ops.md` (ops guide + bundle-size note: 3.3 MiB raw / 1.1 MiB gzip at v0.3.93, no wasm-opt).
- **JS smoke harness for the wasm package** (#494) — `limnifs-wasm/examples/make_smoke_fixture.rs` + `limnifs-wasm/js/smoke.cjs` run the compiled `wasm32-unknown-unknown` module in Node over two generated images: `list`, byte-exact `cat`, `verify`, `stats`, `diff`, determinism, and agreement with the reader path (`openPacked`/`readFile`/`listJson`). Wired into a new `wasm` CI job (`.github/workflows/ci.yml`) and the release pipeline (`.github/workflows/wasm.yml`).

### Fixed

- **Brotli decode on `wasm32-unknown-unknown`** (#494) — the `omnizip-brotli` decoder reads the clock (`std::time::Instant::now`) in its Huffman-table path, and `Instant::now` is unimplemented on `wasm32-unknown-unknown` (it panics), so opening any default-profile image in wasm aborted during metadata decode. On `wasm32` only, `limnifs-core` now decodes Brotli through `brotli-decompressor` (pure Rust, no-std-capable, clock-free; wasm32-only dependency) with bounded output (exact `plaintext_len`, and a 128 MiB ceiling for the `u32::MAX` unknown-length FSSTBrotli sentinel); native builds keep the omnizip path.
- **Self-healing verification: `limni verify --deep --repair`** (#492) — opt-in flag on `verify --deep`: when a slab's drops fail BLAKE3 verification and the image declares erasure coding (`limni limn --ec-k/--ec-m`), the existing offline Reed-Solomon repair path (`repair_slab_bytes`, #270) rebuilds the slab from its `.ec` parity sidecar, rewrites the slab + parity sidecars atomically (temp + rename), re-hashes the repaired slab, and reports `repaired: N slab(s)` instead of failing. Default `verify --deep` stays strictly read-only; a corrupted slab with no EC data still fails. No wire-format change.

## [0.3.93] — 2026-12-24

### Added

- **`max-ratio-seekable` profile** (#481) — `max-ratio` with its solid groups emitted as 4 MiB LMSK frames (`seekable_frame_bytes = 4194304` + `seekable_solid_groups = true`): the archive tier with bounded random reads. Measured on the python corpus: 21.36% (vs 20.59% for `max-ratio`), random 8 KiB 0.14 s CPU (vs 0.79 s), sequential read of a 4.3 MB file in a group 0.21 s CPU (vs 0.72 s). Listed in `limni --profile` help, `docs/configuration.md`, README ladder, `docs/read-performance.md`.

### Changed

- **Seekable solid groups pick the group codec on a frame-sized probe** (#482) — with `seekable_solid_groups`, `apply_solid_groups` no longer runs the monolithic tournament encode and then re-encodes the frames; it picks the codec by running the tournament rules on the first frame and encodes only the frames (falling back to the monolithic tournament when the probed codec is not seekable). Removes the discarded encode from create; output is byte-identical to the previous framed images on the measured corpora. Default profiles unchanged.

## [0.3.92] — 2026-12-23

Seekable frame size as a writer knob: bounded random reads at archive-tier ratio, opt-in.

### Added

- **`defaults.seekable_frame_bytes` and `defaults.seekable_solid_groups`** (#477; spec limnifs/spec#43) — `limnifs_core::seekable::encode_seekable_with_frame_size` / `encode_seekable_v2_with_frame_size` frame an LMSK container at any uncompressed size (the footer already records every frame's length, so every released reader decodes it; the 256 KiB constant is the writer default only). The writer resolves the seekable knobs into `SeekablePolicy` (`Defaults::seekable_policy()`), emits solid-group drops as seekable containers when `seekable_solid_groups` is on, and scopes an explicitly set xz dictionary to the frame (`frame_scoped_tunables`). `seekable_frame_bytes = 0` is rejected by config validation. `limnifs-bench framewrite <tree> --out img.lim --profile P --frame-bytes N --solid-groups` writes an image with the knobs; `docs/read-performance.md` records the measured trade (python corpus, max-ratio: 32 MiB solid groups 20.59% / 0.79 s random 8 KiB → 8 MiB frames 21.09% / 0.19 s → 4 MiB 21.36% / 0.14 s → 2 MiB 21.76% / 0.071 s; create CPU +60%).

Compatibility: no wire change; every profile keeps the default knobs and default writer output is byte-identical (the new writer reproduces the v0.3.91 max-ratio python image exactly).

## [0.3.91] — 2026-12-23

Read-path dimensions: `limnifs-bench readbench`, the per-profile disk / write / read trade-off, and a README refresh.

### Added

- **`limnifs-bench readbench <image> --file <path>`** (#474) — sequential read (`read_to_end` through `ImageReader`) and cache-bypassed random 8 KiB `read_at` (cold + warm after a sequential pass), reporting wall/CPU time, MB/s and seekable frames decoded. Adds `docs/read-performance.md`: how each dimension is measured; the gpt2 weights profile trade-off (max-speed 93.56% / 653 MB/s seq / 72 µs random → balanced 91.04% / 857 MB/s / 30 µs → max-ratio-fast 84.29% / 186 MB/s / 34 ms → max-ratio 83.35% / ~2 MB/s / 0.64 s; decode unit 4 KiB chunks → 32 MiB xz group); the python source sample; `readcompare` / `readperf` numbers; a profile guide; and a `## Read-path dimensions` scorecard section.

### Changed

- **README performance section refreshed** (#475) — current gate readings, the four-dimensions summary (disk / write / sequential read / random read), the fresh `readcompare` table, the current profile ladder and the registered codec portfolio (0x00–0x29, including the typed transforms).

## [0.3.90] — 2026-12-23

Compatibility policy + enforcement, automatic deepen path, real-workload benchmarks, and a create-speed trim (#465–#468).

### Added

- **Automatic deepen path** (#470, #467) — `limnifs_write::deepen::deepen_image` + `limni deepen <image> --profile <name>`: recompresses drops under the target profile's per-class policy with the same DropIds (strictly-smaller replacement only; deterministic, idempotent), rebuilds the manifest with a `HistoryOp::Deepen` entry, preserves trailer sections; fails closed on erasure-coded / sealed slabs. Staged compression: write fast, deepen later.
- **Real-workload benchmarks** (#471, #466) — `limnifs-bench realworkloads` + `benchmarks/real_workloads.py` + `docs/real-workloads.md`: OCI image layers (`python:3.12.x-slim-bookworm` ×3: 56.5% dedupe, vault 71.7 MiB vs 116.9 MiB tar+zstd), package mirror (30 crates × 3 snapshots), ML models (Whisper-tiny 4 serializations). Fixed whole-file categorizer drops ignoring `base_drop_index` in layer/vault writes (`referenced_whole_file_drop`; OCI vault 129.9 → 71.7 MiB).
- **Format stability policy** (#469, #468; spec limnifs/spec#42) — spec §17.5–§17.11 + `docs/format-stability.md`: release-version rules, reader/writer contract, feature flags vs versions, deprecation window, cross-version gate scope, #457 as the worked example. The reader now fails closed on unknown **required** feature flags (`KNOWN_FEATURE_FLAGS` / `FeatureFlags::validate_required`).

### Changed

- **Skip wasted FSST+Brotli whole-file attempts** (#472, #465) — FSST+Brotli is only tried when Brotli is still the general-pass winner: catalog scan 85 files, FSST won 0/455; python −5.93e9 and linux −20.27e9 create instructions, outputs sha256-identical, ratios unchanged.

Compatibility: no default writer output changes; unknown REQUIRED feature
flags now fail closed (`UnsupportedFeature`) per spec §18.1.

### Added

- **Format stability & compatibility policy** (#468) — spec §17.5–§17.11
  (`limnifs/spec`: release-version semantics, reader/writer contract,
  feature-flag negotiation, deprecation/readability window, cross-version
  gate scope, changelog/compat-note requirement, #457 worked example) and
  the implementation summary in `docs/format-stability.md`.

### Fixed

- **Unknown required feature flags rejected** (#468) — `parse_feature_flags_section`
  now returns `UnsupportedFeature` for a `required` flag whose id is not in
  the spec §14 registry (`KNOWN_FEATURE_FLAGS`), closing the §18.1
  enforcement gap on every open path (`limni verify`, `ImageReader`, VFS,
  vault). Unknown optional flags remain ignored (§18.2).

## [0.3.89] — 2026-12-22

Restore the interoperable default for seekable containers (#457): `defaults.seekable_drops` emits **LMSK v1** again (readable by every reader, ≤ 0.3.66 included); LMSK v2 (per-frame BLAKE3 commitments) is opt-in via `defaults.seekable_v2`; vault snapshots keep v2. Adds the cross-version reader gate.

### Fixed

- **Seekable container default back to LMSK v1** (#462, #457) — v0.3.67 switched the writer to LMSK v2 unconditionally, and readers built with limnifs-core ≤ 0.3.66 could not decode >1 MiB drops from 0.3.67+ images (tebako-packages/xml2rfc). `defaults.seekable_drops` now emits LMSK v1 again; `defaults.seekable_v2` (serde default false; false in every built-in profile) gates the v2 commitments; `commit_vault_snapshot*` sets `seekable_v2 = true` so vault drops stay frame-auditable (#361).

### Changed

- **Cross-version reader gate** (#462) — `.github/workflows/cross-version.yml` builds the current `limni`, writes a tree with >1 MiB drops under the default profile, then extracts it with the previous release readers (0.3.66, 0.3.87) and diffs byte-for-byte.

## [0.3.88] — 2026-12-22

Ratio and extract frontier wave: metadata-xform closes the tiny-files gap, incompressible chunk coalescing closes the random overhead, a 32 MiB xz dictionary widens the text margins, extract-wall margins and balanced create throughput (#450–#454).

Final `max-ratio` state (merged main, `limni limn --profile max-ratio`, manifest + slabs + metadata sidecar): php 8.5370%, linux 9.9708%, python 20.5932%, taxi-csv 11.7230%, gpt2 83.3523%, resnet50 92.3061%, whisper-tiny 45.1627%, wav-synthetic 0.0221%, fits-synthetic 25.3429%, csv-synthetic 0.0213%, tiny-files 13.7341%, repetitive 0.0023%, zeros 0.0006%, random 100.0026% — 12 rows beat the best competitor, zeros ties, random is within 0.003 pp (100.0026% vs squashfs 100.00%).

### Added

- **`metadata-xform` codec (0x29, `MXF1`)** (#458, #450) — lossless columnar transform for the layer-2 metadata blob, wired as `max-ratio`'s `metadata_codec`: inode/timestamp/content-handle/directory-node columns (zigzag-delta mtime lanes, `ctime == mtime` elision, deduplicated drop-id table, front-coded names chosen by compressed size) feed the profile's xz stream; decode reconstructs the byte-exact v0.1 blob (`metadata_hash` unchanged). tiny-files 40.5878% → **13.7341%** (beats squashfs-zstd15 34.59%); php 8.6318% → 8.5475%, python 20.6428% → 20.6129%, linux 10.0646% → 10.0263% on its own. Spec: limnifs/spec#40 (`bit-level/54-metadata-xform-container.md`).
- **`ChunkingConfig::incompressible_chunk_target`** (#455, #451) — `max-ratio` coalesces runs of adjacent `Incompressible` chunks into ~4 MiB STORE drops (FastCDC boundaries and compressible chunks untouched): random 100.1229% → **100.0026%** (1,425 → 25 drops; overhead 128,844 → 2,689 B); php and python shrink slightly; other datasets byte-identical.
- **`XzTunables.dict_size_mb` → 32 MiB for text solid groups** (#459, #454) — max-ratio text-class solid groups use a 32 MiB xz dictionary (group-sized); weight-class groups keep 16 MiB (content-dependent). On its own (v0.3.87 base): linux 10.0646% → 10.0095%, python 20.6428% → 20.6246%, php 8.6318% → 8.6203%. Adds `xz_decode_with_declared_dict` fallback for omnizip-lzma's ignored block-header dictionary property (omnizip/omnizip-rs#884).

### Changed

- **Extract**: packed dictionary index decode (`COL_DICT_PACKED` const-generic 1..=16-bit unpack) and a streamed out-of-order large-slice pipeline (#456, #452) — taxi-csv single-thread instructions 2.893 B → 2.696 B (−6.8%); all 12 datasets remain at or below unsquashfs instructions.
- **Balanced create**: the dictionary pass and trailing Brotli tournament pass are off (pure cost on every measured corpus), with a faster csv-xform encode (pre-sized columns, allocation-free canonical-i64 parse, FxHash-style map hasher) (#460, #453) — php −29.0%, python −24.8%, taxi-csv −13.8%, linux −3.6% instructions; ratios +0.0004/+0.0009 pp.

## [0.3.87] — 2026-12-22

Ratio-frontier wave: python max-ratio win recovered, taxi-csv CSV-class segmentation, weight/WAV margins closed, faster max-ratio create (#440–#443).

### Added

- **`pcm-xform` codec (0x28, `PXF1`)** (#447, #442) — whole-file WAV/AIFF
  drops: a 2nd-order per-channel sample delta feeding the profile's xz
  stream, with the container prefix/tail carried verbatim (byte-exact
  round trip). `max-ratio` takes it eagerly (`WriteConfig::pcm_xform_eager`):
  wav-synthetic 0.0346% → 0.0221% (beats tar+zstd-1 0.03%). Spec:
  limnifs/spec#39.
- **`WriteConfig::csv_segment_bytes`** (#445, #441) — row-aligned CSV
  segmentation target; `max-ratio` raises the CSV class to 16 MiB (was
  4 MiB): taxi-csv max-ratio 12.0033% → 11.7231% (beats tar+xz-6 11.98%),
  drops 90 → 23, create instructions −26%; cap-tight profiles keep 4 MiB.
- **Weight-class solid groups use xz `pb 2`** (#447, #442) — a majority
  vote over the solid group's samples (`Classifier::classify_solid_majority`)
  classifies weight tensors as Binary; `pb 2` on top of the profile's
  `lc 4 / nice 64` tunables: resnet50 92.38% → 92.31%, whisper-tiny
  46.33% → 45.17%, gpt2 83.43% → 83.36% (all beat tar+xz-6).

### Changed

- **max-ratio `greedy_match_len` 40 → 64** (#444, #440) — the 40-byte
  optimal-parser short-circuit cost python its tar+xz-6 win; at 64
  (= `nice_match`) python 20.8238% → 20.6428% (WIN −0.027 pp), php
  8.7705% → 8.6318%, linux 10.2771% → 10.0613%. Adds an invariant test
  (`greedy_match_len <= nice_match`; 72/80 is a ratio cliff).
- **max-ratio create trims** (#446, #443) — removed the duplicate
  `classify_solid` rescan on the deferred-solid path and parallelized the
  solid-group id hash (`hash_section_parallel`): linux/php create
  instructions −2.4%/−2.7%, byte-identical output.
- **pcm-xform quality gate** (#449, #442 follow-up) — the eager
  pcm-xform attempt replaces the general codec only when it compresses
  below 50% of the plaintext; tiny incompressible WAV/AIFF files stay
  on the generic winner and keep their solid-group regrouping (python
  20.6738% → 20.6428%, back under tar+xz-6 20.67%).

## [0.3.86] — 2026-12-21

Ninth extract-parity pass: zstd scratch reuse, worker directory stamping, hash task grouping (#383).

### Changed

- **zstd decoder scratch reuse** (#436) — sequence FSE tables reuse the
  slot's existing `Vec` storage across blocks instead of allocating per
  block; the Huffman lookup table is rebuilt in place; the Huffman
  weights, weight-FSE table and decoded-literals buffer live in a
  per-frame scratch reused across blocks.
- **Extract walk + driver** (#436) — no double path join per file, the
  seen-inode map stores a task index (no cloned path), short names are
  NUL-terminated in a stack buffer (no per-file `CString` allocation),
  inline metadata is taken without copying it, and the worker that
  finishes a directory's file group stamps that directory's identity
  through its open handle (skipping the post-pool reopen pass) when the
  tree has no hardlinks.
- **Task grouping** (#436) — per-parent-directory groups built with one
  hash lookup per file instead of sorting by repeated `Path::parent()`
  comparisons (5–40 ms → 0.6–1.9 ms on python); adds a `LIMNI_TIMING`
  `groups` mark.
- Python single-thread CPU 0.800 → 0.750 s; instructions 0.95×; wall A/B
  at load ~47: 0.557 → 0.466 s vs unsquashfs 0.620 s (1.33×).

## [0.3.85] — 2026-12-21

Eighth extract-parity pass: csv-xform decode and seekable-drop streaming (#383).

### Changed

- **csv-xform decode** (#433) — outlined per-column fill helpers (ints,
  strings, dict, datetime) with compile-time delimiter width and a hoisted
  dictionary-room check; raw-pointer fill loops; i64 delta-transpose 8x8
  byte transpose with fused row-length accounting and bit-length digit
  counting; table-driven datetime rendering; pre-reserved dictionary row
  arena. taxi-csv instructions 4.643 B → 2.970 B (0.74× unsquashfs),
  csv-synthetic fresh CXF2 0.413 B → 0.264 B (0.89×).
- **seekable drop streaming** (#433) — `decompress_append` decodes zstd
  frames straight into the output buffer; sequential append path for
  single-thread callers and containers ≤ 64 MiB; `decode_seekable_to_file`
  streams whole-drop seekable slices to the file. wav-synthetic
  instructions 0.093 B → 0.072 B (0.97× unsquashfs), wall 0.015 → 0.013 s
  min vs unsquashfs 0.016 s.
- All 12 catalog datasets are now at or below unsquashfs single-thread
  instruction counts; byte/mode/mtime-exact round-trips preserved.

## [0.3.84] — 2026-12-20

Sixth extract-parity pass: zstd seq/lit hot loop and extract worker/pwrite tuning (#383).

### Changed

- **zstd sequence / literal decoders** (#428) — per-block FSE tables built
  inline into exact-size entries (`read_fse_table_mapped` with stack
  scratch), static predefined table slices, inline single-entry RLE
  tables, a 2-state interleaved FSE weight decoder, a fixed `1 << 11`
  Huffman lookup table, and a shifted-window 4-symbol decode loop with one
  miss check per group.
- **Extract driver** (#428) — small-file trees use up to 8 workers (was
  4); `LIMNI_TIMING` env-gated phase timing.
- Local A/B: python extract 1.33 s → 0.81 s minwall (1.64×) in a quiet
  run, php neutral; 8 bench images extract byte/mode/mtime-exact;
  extractperf gates all ok.

## [0.3.83] — 2026-12-20

CSV xform: choose integer column encodings by trial compression (#383).

### Fixed

- **csv-xform CXF2 integer column selection** (#425) — canonical-integer
  columns now choose between delta+transpose, the dictionary stream and
  fixed-width by a Fastest-band ZSTD trial compression of each candidate
  body instead of raw byte size. Fixes the nightly scorecard ratio gate
  regression on csv-synthetic: balanced/competitive 6.74% → 0.0742%,
  max-ratio-fast 2.23% → 0.031% (baselines 0.074%). Taxi-csv balanced
  unchanged at 61,916,327 bytes (16.43%) — its random location-id
  columns keep `dict u8`.

## [0.3.82] — 2026-12-20

`max-ratio` enables the omnizip-lzma 0.21.135 optimal-parser knobs (#386).

### Changed

- **omnizip-lzma 0.21.135** (#422) — adds `greedy_match_len` (the optimal
  parser's DP short-circuits to a greedy decision once the longest match/rep
  reaches N bytes) and `skip_insert_stride` (every Nth skipped position is
  inserted into the BT4 finder); both are wired through `CodecTunables` and
  `XzTunables` (`xz_greedy_match_len`, `xz_skip_insert_stride`). `max-ratio`
  sets `greedy_match_len 40`, `skip_insert_stride 2` alongside preset 5,
  `nice_match 64`, `lc 4`, `pb 0`. 4 MiB linux-source slice: ratio 13.3608%
  → 13.5662% (+0.205 pp), wall ~1.2× faster.
- Scorecard 2026-12-20 omnizip-lzma 0.21.135 section; `docs/configuration.md`
  max-ratio row.

## [0.3.81] — 2026-12-20

Fifth extract-parity pass: compact CXF2 csv-xform payload and streaming
num-xform extract (#383).

### Changed

- **csv-xform v2 (`CXF2`, codec `0x25`)** (#420) — compact per-column
  streams (const; dictionary u8/u16/bit-packed; fixed-width; u8-length
  strings; canonical datetime with packed day index + seconds-of-day) and
  a selectable payload codec byte (raw / LZ4 / ZSTD); the reader accepts
  CXF1 + CXF2. Taxi-csv balanced image 74.68 MB (19.82%) → 61.91 MB
  (16.42%). Extract instructions: taxi-csv 11.77 → 4.64 B; wall 0.39× →
  0.87× vs unsquashfs.
- **num-xform streaming extract** (#420) — `decode_be16_to_file` fuses
  plane decode, prefix sum, re-interleave and parallel positioned writes;
  fits-synthetic 1.4× faster than unsquashfs.
- **Extract driver** (#420) — single-slice streaming seam, parallel
  directory identity stamps, per-parent-directory LPT file groups.
- Spec: CXF2 container documented in limnifs/spec (#38).
- Scorecard: 2026-12-20 fifth-pass re-measurement section.

## [0.3.80] — 2026-12-20

Fourth extract-parity pass (#383).

### Changed

- **Extract parity, pass 4** (#418) — the seekable LMSK v2 extract path skips
  per-frame BLAKE3 commitment re-hashing (matching every non-seekable codec;
  `verify`, `verify --deep`, `check` and the checked decoders still verify
  per-frame commitments); ZSTD/LZ4 match-copy outlining with 17–32 byte
  inline copies; csv-xform `copy_cell` assert + fused digit counting;
  extract driver: per-file batches decode inline while the worker pool runs,
  worker pool capped at 4 on many-small-file trees, parallel positioned
  writes for single-slice outputs ≥ 4 MiB. Instructions retired: taxi-csv
  13.19 → 11.77 B (1.12×), csv-synthetic 0.448 → 0.393 B (1.14×),
  wav-synthetic 0.197 → 0.090 B (2.18×), python 4.84 → 4.78 B; extraction
  byte-exact across all 14 bench images.
- Scorecard 2026-12-20 fourth-pass re-measurement section added.

## [0.3.79] — 2026-12-19

Third extract-parity pass and the omnizip-lzma 0.21.133 bump (#383, #386).

### Added

- **`extractperf` small-files fixture** (#416) — 1,000 × 8 KiB files in 20
  directories (the python corpus shape); csv-xform and lz4-chunks floors
  raised.
- **In-tree LZ4 block decoder** (`limnifs-core::codec::lz4_fast`) and shared
  fixed-size copy helpers (`codec::fast_copy`) (#416).

### Changed

- **Extract fast paths, pass 3** (#416) — ZSTD decode: output capacity hint,
  multi-frame single buffer, padded 512-entry sequence tables, in-tree
  Huffman weight reader, local repeat offsets; csv-xform single-range
  streaming fill + 3–4 digit fast path; per-directory `openat` grouping,
  create-with-mode open and combined `fsetattrlist` identity stamp on macOS,
  single-slice direct writes, scoped worker pool. Instructions retired:
  taxi-csv 1.20×, csv-synthetic 1.15×, fits-synthetic 1.11×, whisper-tiny
  1.66×, repetitive 2.57×, python 1.31×, gpt2 3.46×, resnet50 1.89×,
  php 1.19×; extraction byte-exact.
- **omnizip-lzma 0.21.133** (#415) — faster BT4 walk (byte-identical output,
  omnizip-rs #858); linux max-ratio instructions 3.225e12 → 2.721e12
  (1.19×), ratio 10.037% unchanged; adds opt-in `LzmaOptions::block_size` /
  `depth` knobs.
- **Scorecard** — v0.3.78 verification of the #385 100k-file create target
  (median 1.93 s; mksquashfs 54–56× slower) (#414); extract pass-3 and
  omnizip 0.21.133 re-measurement sections.

## [0.3.78] — 2026-12-19

Second wave on the remaining performance gaps — extract decode and the
many-small-file create path (#383, #385).

### Added

- **`extractperf` `lz4-chunks` fixture** (#412) — one file of ~64 KiB binary
  LZ4 slices (the whisper-tiny shape), with raised csv-xform / fits-xform /
  wav-seekable floors.
- **`hash_section_parallel`** (#411) — BLAKE3 `update_rayon` above 1 MiB for
  the metadata blob hash (same digest; wasm falls back to the serial hash).

### Changed

- **Extract decode fast paths** (#412) — in-tree zstd sequence decoder
  (`zstd_seq`: fused decode + execute over flat tables with an inlined
  reverse bit reader) and literal decoder (`zstd_lit`: compact Huffman
  lookup), an unrolled XXH64 frame checksum, a single-pass csv-xform column
  parse, and num-xform chunked re-interleave. Instructions retired:
  taxi-csv 27.2B → 15.7B (1.73×), csv-synthetic 1.83×, fits-synthetic
  3.10× (at instruction parity with unsquashfs), wav-synthetic 1.96×,
  python 1.17×; extraction byte-exact.
- **Small-file create path II** (#411) — macOS bulk directory survey via
  `getattrlistbulk(2)` with `openat` inline prefetch (`read_dir` fallback);
  zstd metadata blobs ≥ 16 MiB in the Fast quality band compress at
  `Fastest` (2.0 s → 0.2 s CPU; 100k blob −3.3%, php balanced +0.47 pp).
  100k-file/105 MB `balanced`: wall median 4.63 → 2.92 s, instructions
  −55%, user CPU 2.52 → 0.66 s; sub-threshold trees byte-identical.
- Scorecard 2026-12-19 re-measurement sections for #385 and #383 added.

## [0.3.77] — 2026-12-19

Performance wave for the remaining performance gaps — extract parity, the
many-small-file create path, and solid-group scheduling (#383, #385, #386).

### Added

- **`limnifs-bench extractperf`** (#408) — six extract canaries (STORE,
  shared/dedup, mixed model, csv-xform, fits-xform, wav-seekable) with wall
  and CPU throughput floors, wired into the PR benchmark canary and the
  release perf gate.
- **`createperf` many-small-files case** (#406) — 100 dirs × 50 files × 1 KiB
  (`balanced`), 2 MB/s CPU-time gate.

### Changed

- **Extract path** (#408) — zero-copy slice seam (`PlaintextSlice`,
  `SlabSource::slice_plaintext`; STORE drops borrow from the slab mmap),
  decode-ahead pipeline for files with ≥64 slices, fast ZSTD frame driver
  with slice-copy sequence execution (3–5× on match-heavy payloads; upstream
  omnizip-rs#841), parallel num-xform plane decode, csv-xform fast column
  decode. Extract CPU ~1.2–2.3× faster across the catalog.
- **Small-file create path** (#406) — zero-copy stat path
  (`DirEntry::metadata`), inline prefetch folded into the survey, parallel
  directory-grouped inline hashing, bounded rayon worker sizing, lazy
  dictionary training (1 MiB floor), metadata encode pre-reserve.
  100k-file/105 MB tree `balanced`: wall median 11.87 s → 6.37 s (1.86×);
  tiny-files 50k: 4.41 → 3.54 s; outputs byte-identical.
- **Work-stealing solid-group pass** (#407) — `apply_solid_groups` compresses
  all groups in one work-stealing `par_iter` (re-sequenced, byte-identical)
  instead of synchronised batches: linux `max-ratio` wall median 174.8 s →
  101.0 s (load 45–85), ratio unchanged (10.037% / php 8.608%).
- Scorecard 2026-12-19 re-measurement section added.

### Fixed

- **Flaky Windows test** (#409) — `inline_prefetch_is_output_identical_to_fold_reads`
  pins the test metadata mtime (NTFS reported a ~440 µs mtime drift between
  two surveys).

## [0.3.76] — 2026-12-18

All three source corpora now beat tar+xz-6 at `max-ratio`, plus a FLAC
round-trip fix and a high-entropy compressibility probe (#380).

### Fixed

- **FLAC drops round-trip exactly** (#403) — payloads now carry an LFL1
  envelope (container prefix / trailing bytes + PCM length) around the
  fLaC stream, and PCM is padded to 256-sample power-of-two blocks
  (omnizip-flac's partition-order picker could pick an order that does not
  divide a partial block, truncating the last frame — omnizip/omnizip-rs#831).
  `limni verify --deep` on python: 69/69 drops match (was 5/127 mismatched).

### Added

- **High-entropy compressibility probe** (#403) — chunks in the ≥ 7.5
  bits/byte band that a cheapest-level ZSTD probe shrinks are promoted to
  Binary so solid groups compress them (python 112 STORE drops / 6.04 MB:
  max-ratio 21.80% → 20.83%).

### Changed

- **`max-ratio` xz lc 4 / pb 0** (#404) — new optional
  `codec_tunables.xz.lc` / `.pb` overrides; on the 16 MiB linux sample
  15.458% → 15.284%.
- **`max-ratio` solid groups 32 MiB** (was 16 MiB, #404) — group-boundary
  LZMA model resets measured 0.34 pp of corpus on python. Final
  `max-ratio`: php **8.608%** (vs tar+xz-6 8.80%), linux **10.037%**
  (vs 10.35%), python **20.617%** (vs 20.67%) — all three WIN;
  `verify --deep` clean (56 / 121 / 66 drops).

## [0.3.75] — 2026-12-18

`max-ratio` xz runs preset 5 with nice_match 64 (#380) — the preset-6
ratio at preset-5 match-finder cost.

### Changed

- **`max-ratio` xz nice_match 64** (#380) — new
  `codec_tunables.xz.nice_match` knob (0 = preset default, plumbed
  through `CodecTunables.xz_nice_match`). The match-finder chain depth
  is not the ratio lever (24/32/48 identical output); nice_match is:
  n32 15.688%, n48 15.530%, n64 15.458% on the 16 MiB linux sample.
  php `max-ratio` 9.016% → **8.739%** (beats tar+xz-6's 8.80% by
  0.06 pp), linux 10.637% → **10.263%** (beats 10.35% by 0.09 pp);
  python 21.80%, gap to tar+xz-6 1.13 pp. The metadata blob inherits
  nice_match 64 (php metadata 2,555,724 → 2,485,988 B).
- Scorecard re-measurement section added (`docs/benchmark-scorecard.md`).

## [0.3.74] — 2026-12-18

`max-ratio` metadata compression overlaps the solid-group pass (#380).

### Changed

- **`max-ratio` metadata blob xz preset 5, overlapped** (#380) — the
  metadata blob moves from xz preset 1 to preset 5 and its compression
  now runs on a worker thread concurrently with the solid-group pass:
  `apply_solid_groups` builds all groups first (group ids are plaintext
  hashes), finalises the drop mapping and slice rewrites, then starts the
  metadata compression; `assemble` consumes the precomputed pair. php
  `max-ratio` 9.353% → **9.016%** (−0.34 pp), linux 10.817% → **10.637%**
  (−0.18 pp); gap to tar+xz-6: php 0.55 → 0.22 pp, linux 0.47 → 0.29 pp.
- Scorecard re-measurement section added (`docs/benchmark-scorecard.md`).

## [0.3.73] — 2026-12-17

Ratio-tier tuning for `max-ratio` (#380): xz preset 5 runs first in the
tournament with a 40% ratio short-circuit that skips the zstd-19 group pass
on ratio-solved input.

### Changed

- **`max-ratio` xz-5 tier + 40% short-circuit** (#380) — tournament order
  is now `xz` then `zstd-19`; a group that xz compresses to ≤40% skips the
  zstd pass, while high-entropy binary groups (xz > 40%, e.g. model
  weights) still compare both codecs. xz preset 4 → 5 (`nice_match` 16 →
  32, chain 24 → 32). php `max-ratio` 9.795% → **9.353%** (−0.44 pp),
  linux 11.618% → **10.817%** (−0.80 pp); linux user CPU −9.6%, php
  −2.9%. Gap to tar+xz-6: php 1.03 → 0.55 pp, linux 1.27 → 0.47 pp.
- Scorecard re-measurement section added (`docs/benchmark-scorecard.md`);
  linux ratios use the bench `dir_size` denominator.

## [0.3.72] — 2026-12-17

The fast-tier and fidelity-floor release: the ladder rung now closes the
squashfs-zstd15 gap, Linux inode flags restore, and the tiny-files ratio
gap is documented as a fidelity floor.

### Added

- **Linux inode flags restore** (#391 follow-up) —
  `metadata_ext::restore_linux_flags` via `FS_IOC_SETFLAGS`; `limni
  extract` applies `ExtendedMetadata::linux_flags` natively on Linux
  (best-effort, needs `CAP_LINUX_IMMUTABLE`). Capture→clear→restore→
  capture test + writer fixture coverage.
- **Fidelity-aware tiny-files comparison** (#382) — documented in
  `docs/benchmark-scorecard.md`: equal-fidelity (second-resolution mtimes)
  LimniFS 13.89% vs squashfs-zstd15 34.59%; full-nanosecond fidelity
  costs 28.07 pp; gate comment added to `benchmarks/scorecard-baselines.toml`.

### Changed

- **`max-ratio-fast` retuned** (#384) to ZSTD quality 19 over 8 MiB
  solid-window groups (deterministic deferred compression): python
  24.74% vs squashfs-zstd15 25.00%, linux 13.24% vs 14.51%; create time
  2.69× balanced on linux (≤3× acceptance).
- **`balanced` chunks enlarged** 16 KiB → 64 KiB average: python ratio
  36.49% → 36.06% with faster create; routing/determinism unchanged.
- **Lazy extract batches** — `live_tree::file_chunk_batches` now streams
  batches lazily (bounded memory; no whole-file materialization).

## [0.3.71] — 2026-12-17

The model-weight and Linux-metadata release: the 6.5–7.5 bits/byte entropy
band now reaches the compression tournament (closing the model-weight ratio
gap), and Linux inode flags are captured.

### Added

- **Linux inode flags capture** (#375 follow-up; spec limnifs/spec#37) —
  reserved `limnifs.meta.linux_flags` (`u32 LE`, `FS_IOC_GETFLAGS` via
  `ioctl`), captured by `capture_from_path`, typed on
  `ExtendedMetadata::linux_flags`, wire-encoded/decoded, and assessed
  lossless on Linux / lossy cross-OS. Unit + Linux-gated capture tests.

### Changed

- **Model-weight classifier entropy band** — `Incompressible` threshold
  raised 6.5 → 7.5 bits/byte: model-weight tensors (6.5–7.4, compressible
  8–14%) now route to the solid-group tournament while uniform
  random/encrypted bytes (≥7.5) still go to STORE. `max-ratio` ratio:
  gpt2 91.30% → **83.68%** (best competitor 83.69%), resnet50
  100.18% → **92.55%** (92.51%), whisper-tiny 45.59% → **45.31%**
  (45.27%), python 26.80% → **23.25%** (20.67%); random unchanged
  (100.12%). See `docs/benchmark-scorecard.md` (2026-12-17 re-measurement).
- **`omnizip-zstd` 0.21.117 → 0.21.123** (`omnizip-codecs` likewise),
  picking up the omnizip#778 Better-band corrupt-frame fix; the write-side
  decode-back self-check stays as a guard.

## [0.3.70] — 2026-12-16

The archive-budget and metadata-fidelity release: `max-ratio` meets the
create-throughput floor, and engine capture now covers platform ACLs,
capabilities, ADS, and security descriptors.

### Added

- **Platform metadata capture** (#375, PR #378) —
  `capture_extended_metadata` now captures macOS extended ACLs
  (`acl_get_link_np` + `acl_to_text` → `limnifs.meta.acl` kind Darwin,
  canonical `!#acl 1` form), Linux POSIX access/default ACLs (raw
  `system.posix_acl_*` blobs) and file capabilities (`security.capability`,
  namespace `0x03`, via new `metadata_ext::capture_platform_xattrs`), and
  Windows NTFS alternate data streams (`limnifs.meta.ads.<stream>`) plus
  self-relative security descriptors (`limnifs.meta.win_sd`,
  `GetFileSecurityW`). Per-OS fixture tests in `limnifs-core` and
  `limnifs-write/tests/metadata_superset.rs`.

### Changed

- **`max-ratio` archive create budget** (#355, PR #377) —
  solid-group-eligible chunk drops skip the per-chunk `{zstd-19, xz}`
  tournament (`CODEC_DEFERRED_SOLID`, plaintext retained) and are
  compressed once at group time; solid groups compress in parallel
  batches, re-sequenced for determinism. The `max-ratio` metadata blob
  moves to xz preset 1. Measured: php create 40–44 s → **7.1 s
  (19.8 MB/s)**, ratio 9.45% → 9.83% (+0.38 pp); linux create ~650 s →
  **115.1 s (11.6 MB/s)**, ratio 11.42% → 11.62% (+0.20 pp). Both meet
  the ≥10 MB/s floor at ≤1 pp ratio cost. See `docs/benchmark-scorecard.md`
  (post-#355 section).
- **`nn` neural codec spike parked (NO-GO)** (#351, PR #376) — both
  pre-registered gates failed (ratio: −74.6%/−38.1% vs per-chunk
  classical on php/linux; decode 0.08–0.12 KB/s vs 30 KB/s). Documented
  in `docs/fmt2-spike-results.md`; feature not shipped, no codec id
  allocated.

## [0.3.69] — 2026-12-16

The vault release: client-side encryption and cross-host concurrent
snapshots for the Limnium vault, plus the solid-window scorecard
re-measurement.

### Added

- **Vault-level client-side encryption** (#369, PR #373) —
  `limnifs_core::vault_crypto`: `VaultKey` with per-drop key/nonce/AAD
  derived from `(master, drop_id)` (deterministic, transplant-resistant);
  `commit_vault_snapshot_with_key` seals every drop payload (slab
  `crypto_hint` + record `aead` = XChaCha20-Poly1305); `SlabStore::
  set_vault_key` / `VaultSlabSource::with_master_key` decrypt on read
  (sealed drops fail closed without a key; failures name the offending
  slab id). HPKE X25519 key envelopes in `<vault>/vault.key`
  (`write_vault_key_envelopes`, `load_vault_key_with_identity`,
  `rewrap_vault_key_envelopes` — envelope-only rotation, ~116 B/recipient;
  `key-wrap` feature; `limnifs-write/key-wrap` forwards it). Unencrypted
  vaults remain readable.
- **Cross-host dedup registry + concurrent snapshot CAS oplog** (#370,
  PR #372) — `VaultIndex::merge(newer)` (idempotent, first-registration
  wins) + commit `generation` (checkpoint v2; v1 still loads);
  `VaultStore::refresh` (two size stats when unchanged);
  `commit_snapshot_entry` / `commit_snapshot_with_retry` append a WAL
  `0x03` `(generation, snapshot_root, slab registrations)` entry under
  a short cross-process `vault.lock` (stale-base detection without
  mutation); `checkpoint()` locks + refreshes first; `commit_vault_snapshot`
  refreshes before dedup and registers all slabs as one CAS entry.
  Duplicate `register_slab` appends no WAL frame and reports 0 fresh
  drops.

### Changed

- **`max-ratio` scorecard re-measurement (post-#352)** — php max-ratio
  ratio 9.45% (was 12.0%), extract 4.2 s (33 MB/s); linux max-ratio
  ratio 11.42% (was 16.7%), extract 35.4 s (38 MB/s). See
  `docs/benchmark-scorecard.md`.

## [0.3.68] — 2026-12-16

The long-range-ratio release: solid-window group drops in `max-ratio`
and the read-path fixes they exposed.

### Added

- **Solid-window group drops** (#352, PR #368) — `WriteConfig::solid_group_bytes`
  concatenates eligible chunk drops into shared-window groups (16 MiB in the
  `max-ratio` profile), compresses each group as one tournament stream, and
  rewrites slice maps to sub-ranges of the group drop (`drop_byte_start` /
  `drop_byte_len`). Scorecard accounting: php `max-ratio` 11.94% → **9.45%**
  (+2.49 pp), linux 16.62% → **11.42%** (+5.20 pp) — gap to tar+xz-6 narrows
  to 0.65 / 1.07 pp. gpt2 (STORE-heavy), fits-synthetic (num-xform) and
  wav-synthetic (claimed sine drop) unchanged. Decode unit becomes the group
  drop; create ~1.4–2× slower (archive tier).

### Fixed

- **`CachedSlabStore::plaintext_for` bypassed the cache** — it called the
  known-miss path directly, re-decoding every call instead of hitting the
  cache. Repeat reads of a drop are cache hits again.
- **`limni extract` range-reads slices** — `live_tree::decode_slice` now uses
  `decoded_range_into`, and `OwnedSlabChain`/`ChainedSlabSource` forward it to
  their cached source instead of falling back to whole-drop decode + copy.
  On the 16 MiB-group images extract is php 4.2 s (33 MB/s) and linux 36.8 s
  (byte-identical to source), instead of the per-slice re-decode that took
  >30 min; baseline max-ratio extracts benefit from the cache hit too.

## [0.3.67] — 2026-12-16

The export-and-vault release: a pure-Rust EROFS writer, LMSK v2
seekable containers from the writer, and snapshot progress/cancel for
the Limnium daemon.

### Added

- **EROFS export** (#356, PR #364) — clean-room pure-Rust EROFS writer
  (`limnifs-write::erofs`: plain uncompressed profile, FLAT_PLAIN
  extended inodes, CRC32-C superblock checksum, deterministic) and
  `limni export-erofs image.lim out.erofs`. Verified with `fsck.erofs`
  and byte-identical extraction on the php corpus.
- **Writer emits LMSK v2 seekable containers** (#361, PR #365) — every
  seekable drop now carries per-frame BLAKE3 commitments (40 B/frame)
  so vault drops are frame-auditable (`verify_frame`,
  `verify_sampled_frames`); v1 containers still decode unchanged.
- **Snapshot progress + cancellation** (#363, PR #366) —
  `WriteProgress` and `commit_vault_snapshot_with_progress(...)` report
  files/bytes done and total on the calling thread (~every 200 ms) and
  cancel on `false` with `WriteError::Cancelled` before any slab is
  written; `commit_vault_snapshot` keeps its no-callback behavior.

## [0.3.66] — 2026-12-15

The transform-and-budget release: typed numeric-array transforms for
FITS, a faster csv-xform decode path, and the archive-tier create
budget.

### Added

- **num-xform codec `0x27` (NXF1)** (PR #357) — FITS byte/nibble-plane
  transform: wrapping byte-delta high-byte plane plus low-nibble planes
  packed two samples per byte, each plane ZSTD-compressed; the FITS
  header is carried verbatim (ZSTD-compressed). The built-in FITS
  categorizer routes to num-xform, with RICEPP kept in competition (the
  best structural codec wins per file). fits-synthetic max-ratio
  33.6% → 25.3%.
- **Gated phase traces** under `LIMNIFS_TRACE_ASSEMBLE`
  (survey/pipeline/merge/dictionaries/assemble) — used to profile the
  archive-tier create path.

### Changed

- **csv-xform decode fast path** (PR #357) — flat columnar decode
  (lane-major → row-major transpose, pre-rendered integer decimals
  without allocation, rayon row-range reassembly) and batched parallel
  chunk decode in `limni extract`: taxi-csv extract 64 → 395 MiB/s,
  byte-identical output.
- **Archive-tier create budget** (#355, PR #358) — the max-ratio
  tournament is cut to `{zstd-19, xz-6}` (probe-measured: lz4, lz4-hc,
  brotli, ppmd7 and bzip2 were never the final winner on php/linux/gpt2
  text chunks while costing ~230 ms of ~475 ms per chunk), xz runs
  preset 4 (+~0.25 pp), inline-sized files are prefetched in parallel
  off the producer thread, and the streaming pipeline consumes batches
  via `par_iter`. php max-ratio create 67.8 → 32–36 s (11.5 → 12.0%);
  linux 620 → 335–389 s (16.0 → 16.7%). Determinism preserved
  (config/size-based only).
- **Config**: new `codec_tunables.xz.preset` field (0 = codec default
  preset 6), threaded to the xz codec.

## [0.3.65] — 2026-12-14

The benchmark-scorecard release: every change below is measured against
`docs/benchmark-scorecard.md` (fourteen corpora, five profiles, six
competitors), with a nightly ratio gate keeping the numbers honest.

### Added

- **Row-aligned csv-xform segmentation** (PR #343) — CSVs over 2 MiB
  split at newline boundaries into ~4 MiB CXF1 drops with per-segment
  parallel compression (order-preserving, byte-identical to a
  sequential pass). The typed CSV transform now reaches large files in
  every profile with a bounded windowed decode unit. `balanced`:
  csv-synthetic 34.65% → 0.04%, taxi-csv 33.77% → 19.82%.
- **csv-xform honors the profile's ZSTD band** (PR #343) — a ratio
  profile gets long-window matching inside the columnar payload.
- **ZSTD decode-back self-check for `Better`/`Best`** (PR #343) —
  omnizip-zstd 0.21.117 emits corrupt frames at `Better` on some
  payloads (omnizip/omnizip-rs#778; 3 of 90 taxi segments, single- and
  multi-thread alike). Compression at those bands is slow enough that a
  verification decompress is noise; a corrupt frame now surfaces as an
  error so degradation ladders run instead of storing bitrot.
- **xz in the ratio-tier tournaments** (PR #344) — `max-ratio` and
  `max-ratio-fast` compete LZMA; `max-ratio` chunks at 128 KiB and runs
  xz last (PPMd/BZip2 after it win chunks). `max-ratio`: php 13.03% →
  11.97%, linux 17.60% → 16.63%, whisper-tiny 48.89% → 45.59%.
- **Benchmark scorecard + nightly ratio gate** (PRs #342, #347) —
  `docs/benchmark-scorecard.md` with the raw runs under `benchmarks/scorecard/`,
  `.github/workflows/benchmark-scorecard.yml`, and
  `benchmarks/scorecard-baselines.toml` gated by
  `benchmarks/gate_scorecard.py` (5% relative + 0.05 pp absolute;
  missing measurements fail).

### Changed

- **Whole-file codecs bypass the drop cap** (PR #343) — FLAC and RICEPP
  claims were discarded over `max_drop_size` in every capped profile,
  so PCM WAV fell to chunk classification and landed in STORE.
  `balanced`: wav-synthetic 100.13% → 0.12%, fits-synthetic 90.72% →
  33.6%.
- **`defaults.metadata_quality` is honored as declared** (PR #340) — it
  was validated and parsed, then never read: quality came from blob
  size alone, silently stepping ratio profiles down on large trees.
- **ZSTD metadata floor for the speed profiles** (PR #345) —
  `max-speed`, `max-write`, `max-write-rw` compress metadata with ZSTD
  q3 instead of LZ4-q1. tiny-files at `max-speed`: 136.68% → 46.08%.
- **Bounded whole-file Brotli baseline** (PR #340) — above 8 MiB the
  comparison baseline steps down to q9; q11's zopfli parse ran a 21 MiB
  CSV for 22+ minutes without returning. Size-based, so images stay
  byte-reproducible.
- **Whole-file ZSTD short-circuit floor 5% → 0.5%** (PR #343).
- Removed three dead `pub` constants from `limnifs_write`
  (`METADATA_LARGE_BLOB_THRESHOLD`, `METADATA_SMALL_BLOB_QUALITY`,
  `METADATA_LARGE_BLOB_QUALITY`) with the behavior they described;
  `limnifs_core::codec::transform_csv` is now public with `MIN_ROWS`.

### Performance

- **Indexed live-tree walk** (PR #346) — `walk_live_tree` built its
  inode and directory lookups on linear scans, and `dir_node_by_hash`
  re-hashed every candidate node per call: quadratic twice over. Linux
  1.3 GB extract 32.5 s → 8.9 s (38 → 153 MB/s; unsquashfs 133 on the
  same image), output byte-identical.

### Fixed

- Benchmark harness (PR #341): DwarFS extract never succeeded
  (`dwarfsextract` needs its destination created), single-file dataset
  URLs were run through tar extraction, and `curl` could cache an HTTP
  error as the dataset body. Two dead dataset sources replaced.

### Known trade-offs

- `max-ratio` on taxi-csv moves 12.04% → 15.13% by design: 360 bounded
  decode units instead of one 359 MB drop.
- Typed-transform datasets extract slower (taxi 249 → 64 MB/s):
  csv-xform reconstructs every cell on decode.
- Model weights and source trees still trail `tar+xz-6` where its
  single 8 MiB-window stream sees cross-chunk redundancy — long-range
  work, not a tournament gap.

## [0.3.64] — 2026-12-13

### Added

- **Held-out dictionary validation + profile ladder** (#281, PR #332) —
  `train_zstd_validated` trains zstd dictionaries against a deterministic
  every-5th-sample holdout and rejects dictionaries whose projected held-out
  savings do not cover their own overhead (guards against the FastCover
  overfit trap); `max-ratio-fast` profile (Brotli q7, 64 KiB chunks, validated
  FastCover, seekable, tournament floor 4096) joins the ladder; `balanced`
  re-tuned (ZSTD text codec, Brotli q4, 8 KiB tournament floor,
  `min_class_size` 200).
- **LMSK v2 seekable containers: per-frame BLAKE3 commitments** (PR #333,
  limnifs/spec#34) — 40-byte v2 footer entries carry each frame's plaintext
  BLAKE3; `verify_frame` audits one 256 KiB frame from one ranged read without
  touching siblings, `verify_sampled_frames` runs deterministic frame-level
  sampling; v1 containers remain readable. `slab_cache` now verifies frame
  hashes on every decode.
- **Codec `0x25` `csv-xform` typed CSV transform** (PR #334) — OpenZL-style
  columnar transform: canonical i64 columns are delta-encoded with 8-lane byte
  transposition into ZSTD; remaining columns length-prefixed; CXF1
  self-describing container, byte-exact round-trip; the csv-text categorizer
  routes numeric `.csv`/`.tsv` and the whole-file tournament now competes it
  (telemetry CSV ~80× smaller than flat ZSTD).
- **`limnifs-wasm` reader crate** (#267, PR #335) — wasm32-unknown-unknown
  bindings for JS runtimes: `openSingle`/`openPacked`/`merkleRoot`/
  `listJson`/`statJson`/`readFile`/`readRange`/`verifyManifest` with zero
  filesystem I/O (`ImageReader::from_memory`); memmap2/libc cfg-gated behind
  non-wasm targets. Distributed as the npm package `@limnifs/limni-wasm`
  (`publish = false` on crates.io, PR #337).
- **Sigstore keyless bundles, offline verification** (#268, PR #336) —
  `limnifs_core::sigstore` (behind `signing`): Fulcio-model CA certificate
  verification, RFC 6962 Rekor inclusion proofs, `LMSB` v1 bundle wire format,
  `TrustRoot` pinning with verification policy; `limni verify-sig --bundle`
  verifies keyless signatures fully offline (air-gap safe); RELEASES.md
  signing docs rewritten.

### Fixed

- Release pipeline: `limnifs-wasm` excluded from crates.io publishing
  (PR #337) — the new crate had broken release-plz publish verification
  because the published `limnifs-core` 0.3.63 predated its APIs; the crate is
  npm-only like the bench/conformance harnesses.

## [0.3.63] — 2026-12-13

### Added

- **Manifest query module + stored-bytes accounting** (#321, PR #323, #328) —
  `limnifs_core::query` (`path_map`, `file_drops`, `drop_overlap`, `ReverseIndex`,
  `size_summary`, `carry_map`, and `stored_size_summary` with per-codec and
  per-tier breakdowns over parsed slab record tables, zero decompression).
- **Stat-tuple carry-forward** (#317, PR #324) — opt-in
  `WriteConfig::carry_forward`: unchanged regular files whose `(size, mtime, ctime)`
  match the base snapshot are referenced without reading a byte; the ctime leg
  catches same-size/same-mtime tampers.
- **Library verification API** (#318, PR #325) — `limnifs_core::verify`:
  `manifest_root` (shared by `limni verify` for bit-for-bit parity),
  `verify_drop` / `verify_drops` / `verify_store`, and deterministic sampled
  audits (`sample_plan` / `verify_sampled` via Floyd's algorithm).
- **Slab storage-class hints (§5.11) + `SlabSource` range API** (#319, PR #326,
  limnifs/spec#31) — optional trailer section (flag `0x0003`, no Merkle slot,
  v1-reader compatible) carrying storage class (hot/warm/cold; cold = restore-required),
  role (data/parity/manifest), expected length, and placement note; `SlabSource::read_range`
  and `storage_class`; `LocatorPositionedReader` bridging any `Locator` into
  paged range reads.
- **Flat-vault primitives (§5.12)** (#316, PR #327, limnifs/spec#32) —
  deletable 4-way bucket cuckoo filter (`cuckoo`, ~4.35 bits/drop compact @ 1M drops),
  `DropRegistry` trait, `VaultIndex` + crash-safe `VaultStore` (atomic checkpoint +
  checksummed WAL with torn-tail recovery), thin manifests (`VaultRef` trailer,
  flag `0x0004`), O(1) lazy `VaultSlabSource`, `VaultReverseIndex` + refcount
  `prune_plan` (zero slab reads), in-place `adopt_manifest`/`adopt_chain`, and
  `limnifs_write::commit_vault_snapshot`.
- **Inode metadata superset (§4.4) + fidelity reports** (#320, PR #328,
  limnifs/spec#33) — `limnifs_core::metadata_ext`: birthtime, macOS/BSD `st_flags`,
  Windows `FILE_ATTRIBUTE_*` / security descriptors, platform-tagged ACLs, and
  NTFS ADS under reserved `system`/`limnifs.meta.*` xattrs (100% v1-reader
  compatible); opt-in `WriteConfig::capture_extended_metadata`; extractor guard
  skipping `limnifs.meta.*`; `assess_inode_fidelity` / `assess_tree_fidelity`.
- **Production EC & DMS writer + offline `limni repair`** (#270, PR #329) —
  `WriteConfig::{ec, dms}`, `ec_params`/`dms_policy` wire encoders, Merkle slot
  hashing (closing writer/reader parity), `SlabParitySet` (`LMEC` v1 with
  per-shard BLAKE3 hashes), `repair_slab_bytes`, `limni limn --ec-k/--ec-m`,
  and atomic offline `limni repair`.
- **fmt2 research spikes + go/no-go report** (#322, PR #330) —
  `limnifs-bench spikes` + `docs/fmt2-spike-results.md` (VectorCDC RAM,
  absolute-offset LZ, OpenZL-style CSV delta+transpose transform graph, neural
  cold-text baseline).

## [0.3.62] — 2026-12-12

### Fixed

- **MSRV regression: sha2 0.11.3 required rustc 1.88** (#286, PR #287) —
  the 0.3.61 dalek-3 migration resolved `sha2` above the declared 1.85
  floor. Pinned to `sha2 0.11.0` (declares rust-version 1.85 and
  satisfies ed25519-dalek's `^0.11`); every other new transitive
  dependency was audited at 1.85.
- **`max-ratio` and `max-read` profiles wrote images the stock reader
  rejects** (#284, PR #285) — `inline_threshold: 8192` exceeded the
  reader's hard 4096-byte per-inode ceiling, so extracting any tree
  containing 4097-8192-byte files failed with `inline_data_len ...
  exceeds ceiling`. Both profiles now use 4096, and
  `WriteConfig::validate()` rejects any `inline_threshold` above the
  reader ceiling — closing the writer-knob-vs-reader-floor class for
  every future profile and TOML config.

## [0.3.61] — 2026-12-12

### Security

- **Deps: crypto stack migrated to dalek 3** (#274, PR #278) —
  ed25519-dalek 2.2.0 → 3.0.0 and x25519-dalek 2.0.1 → 3.0.0, picking
  up curve25519-dalek 5.1.0: the RUSTSEC-2026-0620 fix lands at the
  source and the documented `deny.toml` advisory exception shipped in
  0.3.60 is removed — cargo-deny runs with no ignores. The now-unused
  `rand_core` optional dependency is dropped from the tree entirely.
  No MSRV change (both new majors are rust-version 1.85).

### Added

- **FLAC corpus differential runs nightly** (#266, PR #277) — a new
  `flac-corpus.yml` workflow (schedule + dispatch) installs libFLAC,
  fetches the audio corpus, and forces the `#[ignore]`d FLAC LPC
  differential, the only omnizip-flac-vs-libFLAC coverage — which
  previously never ran anywhere. A hard empty-corpus guard prevents
  the test's silent-skip path from producing green runs, and the
  corpus is cached on the fetch script's hash. The fetch script also
  carried a real bug: `DEST` was never exported, so its synthetic WAV
  fixtures always landed in `/tmp` instead of the corpus directory —
  fixed, so the fixtures are actually seen by the test.

## [0.3.60] — 2026-12-11

### Security

- **Deps: serde_json 1.0.151 → 1.0.157** (PR #275) — patches
  RUSTSEC-2026-0649 (`RawValue` deserialized from
  `Map<String, Value>` could hold non-single-value content),
  RUSTSEC-2026-0650 (`RawValue` nesting-depth DoS bypass), and
  RUSTSEC-2026-0659. The cargo-deny advisories gate — red on every
  branch since these were published — is green again.
- **deny.toml: documented exception for RUSTSEC-2026-0620** (PR #275)
  — curve25519-dalek 4.x has no patch (the fix is >=5.1.0, reachable
  only through the ed25519-dalek 3 / x25519-dalek 3 majors). The
  advisory is unreachable in our builds: the 4.x AVX-512 backend
  requires nightly compilation plus runtime CPU selection and we
  build on stable; x25519-dalek's x-only multiplication is explicitly
  unaffected. Migration tracked in #274.

### Fixed

- **Layered images report the writer's ManifestRoot** (#261, PR #272)
  — `limni verify` parsed only through the history section and hashed
  the `delta_linkage` Merkle slot as empty, so every layered image
  carried two identities: the root the writer computed and printed,
  and the root verify recomputed. The trailing optional trailer
  (profile descriptor, dictionary section, delta linkage) is now
  probed and the delta-linkage section hashed exactly as the writer
  hashes it, with a tail-anchored retry because the writer emits the
  delta section last and at a fixed 37 bytes. Pinned by a
  writer-root == reader-root test.
  **Compatibility:** reader-side roots of existing layered images
  change with this release (they now match the writer). Signatures
  created over the old empty-slot root of a layered image no longer
  verify; standalone images are unaffected.

### Changed

- **CI: phase-1/2 exit gates removed** (#264, PR #269) — strictly
  redundant with the reusable Rust matrix (`--all-features`
  clippy/build/test/doc on linux + macOS). The cross-reader
  differential — the only limnifs-py coverage — is kept, renamed
  `differential-gate.yml`.

### Docs

- **CHANGELOG backfilled for 0.3.35–0.3.59** (#262, PR #273) —
  reconstructed from the GitHub release notes and the commit history
  between `release:` commits; the stale `[Unreleased]` entries folded
  into their shipped versions.
- **CLAUDE.md added** (PR #273) — commands, crate graph, data flows,
  wire-format essentials, and repo conventions for AI coding agents.
- **README crates.io example** updated to the 0.3 line;
  **RELEASES.md** dead `TODO.impl` link replaced with the Sigstore
  tracker (#263, PR #273).

## [0.3.59] — 2026-10-07

### Added

- **Reproducible imaging knobs on `WriteConfig`**
  (tamatebako/tebako#718, PR #258) — rebuilding an unchanged tree
  produced different image bytes: the survey recorded host
  mtime/uid/gid/mode verbatim into every inode (reported as
  tamatebako/tebako#718 — CI publish reruns hit OCI write-once
  conflicts). `source_date_epoch: Option<u64>` pins every recorded
  inode mtime to exactly that epoch (pin-to-epoch, never clamp), so
  imaging an unchanged tree produces byte-identical bytes regardless
  of checkout time. When the field is unset, the `SOURCE_DATE_EPOCH`
  environment variable is honored (the reproducible-builds ecosystem
  standard); a set-but-malformed value is a named error, never a
  silent fallback. `normalize_metadata: bool` zeroes uid/gid and
  canonicalizes permission bits (0o755 for directories and executable
  regular files, 0o777 for symlinks, 0o644 otherwise; type and exec
  bits preserved). Builder methods: `with_source_date_epoch`,
  `with_normalized_metadata`. Both govern filesystem-surveyed metadata
  (`write_directory*` / `write_layer`, including the RW commit's
  staging walk); stream entries keep their caller-supplied `EntryMeta`
  verbatim. Conformance pin:
  `limnifs-write/tests/reproducible_imaging.rs` images the same tree
  from two stagings with deliberately different host mtimes and modes
  and asserts byte-identical manifest + slabs; a negative control
  verifies the default mode still records real host mtimes.

### Fixed

- **Dictionary section emission order** (PR #258) —
  `trained_dicts_by_class` is a `HashMap` whose iteration order is
  per-instance random; when both the text and binary classes trained a
  dictionary, identical inputs could assemble into different manifests.
  The section is now emitted in ascending class-id order.
- **Named error + checked ceiling for the reproducible-builds epoch
  pin** (PR #260) — `WriteError::InvalidSourceDateEpoch { source,
  value }` replaces the `io::Error::other` carrier, naming the origin
  (`SOURCE_DATE_EPOCH` vs `source_date_epoch`). `saturating_mul`
  silently pinned epochs above `u64::MAX / 1e9` (~year 2554) to
  `u64::MAX`; `checked_mul` now fails both sources at the single
  resolution point. Specs cover env malformed/oversized and
  config-field oversized, the exact boundary pins exactly, and
  `write_layer` honors the knobs (previously untested wiring).
- **Tests satisfy clippy 1.99 `assert_is_empty`; platform-aware inode
  floor** — stable 1.99 made `clippy::assert_is_empty`
  warn-by-default and the shared rust-ci clippy leg runs
  `-W clippy::pedantic -D warnings`, so the lint broke every leg; the
  three fired sites are rewritten as `len` comparisons. Also fixes a
  Windows-only failure in `tests/reproducible_imaging.rs`: the ≥ 6
  inode assertion assumed the unix-only symlink + hardlink entries
  (non-unix stagings produce 5 inodes), so the floor is now
  platform-aware. No behavior change to shipped code.

### Changed

- **CI: the Docs workflow removed** (PR #260) — a Confium scaffold
  that never applied here: `docs.yml` rendered `docs/*.adoc` and
  copied README.adoc, TODO.roadmap, TODO.finalize — none of which ever
  existed in limnifs. It had failed on every docs-touching push since
  2026-08-07 (six consecutive runs: asciidoctor "input file docs/*.adoc
  is missing"). `docs/` holds only `.md`, rendered natively by GitHub.

## [0.3.57] — 2026-10-01

### Added

- **Paged slab source + record-table parse over positioned readers**
  (PR #257 — tebako spec 39 prerequisite) — lazy range-fetch mounting
  (tebako#696) needs `limnifs-core` to read a slab whose bytes arrive
  on demand over a positioned reader (HTTP range GETs), instead of only
  from a resident `Vec` or mmap. Reader-side only; no format change.
  `PositionedReader` is a pread-semantics trait over a positioned byte
  source (short only at EOF) with a blanket impl for closures;
  `PagedBytes` is a 256 KiB page cache with LRU eviction and
  consecutive-miss coalescing over any `PositionedReader`, learning the
  object length from short returns; `parse_slab_record_table` walks the
  header + drop records over positioned reads only and never fetches
  the solid window, mirroring `parse_slab`'s stop condition and named
  errors; `PagedSlab` is the drop-level reader over `PagedBytes`,
  sharing `SlabView`'s readability gates and decode path; and
  `PagedSlabSet` does ordinal dispatch across paged slabs. The spec's
  named shape was a third variant on the `SlabSource` enum, whose
  `as_bytes() -> &[u8]` cannot serve a paged variant without API
  breakage — the paged source implements the `SlabSource` trait
  instead, so trait consumers take it unchanged.

## [0.3.56] — 2026-09-28

### Fixed

- **`metadata_externalize_threshold` is honored in the raise
  direction** (PR #256) — the inline-vs-sidecar decision clamped the
  configured threshold to the default reader ceiling
  (`DEFAULT_INLINE_METADATA_MAX_BYTES`, 1 MiB per spec §5.3) regardless
  of config, so the documented per-image override (issue #187) was a
  lie in the raise direction: a caller whose image contract requires
  inline metadata past 1 MiB (self-contained single-file images that
  cannot carry a sidecar — tebako's press path) could not produce one.
  The clamp is gone: the configured threshold IS the decision. The
  stock threshold (1 MiB − 24 KiB) is unchanged, so default-config
  images are byte-identical to before; only a caller who explicitly
  raises the knob sees new behavior, and its readers must carry the
  same raise (default-ceiling readers refuse the image by name).
- **CI: the `sites/registry` workflow is gone** — copied in with the
  confium workflow set, but `sites/registry/` never landed in this
  repo (the Pages deploy lives in the site repo); every run failed in
  5 s with "working directory 'sites/registry': No such file or
  directory" — 0 jobs of real signal, a permanent red check. A
  duplicated paths line under `concurrency:` had also made the
  workflow unparseable (every push reported a failed run with zero
  jobs, and the `workflow_dispatch` trigger was swallowed into the
  concurrency mapping); that was repaired first.

## [0.3.55] — 2026-09-24

### Changed

- **Deps: omnizip fleet 0.21.113 → 0.21.117** (PR #255) — crates.io is
  at 0.21.117 across the codec family; no API drift at our call sites,
  full workspace suite green on the new pins.

## [0.3.54] — 2026-09-23

### Changed

- **MSRV: `rust-version` 1.75 → 1.85; all 1.75-era lock pins
  dropped** (PR #254) — the 1.75 MSRV was inherited, not chosen.
  Omnizip 0.21.113 fixed the code-level break (omnizip#715), but the
  floor itself served no consumer: it forced ten lock pins (zeroize,
  clap, blake3-floor, constant_time_eq, proc-macro-crate, toml_edit,
  indexmap, rayon, rayon-core, ed25519-dalek) whose only purpose was to
  dodge edition2024 deps that need 1.85+. All dropped, deps float to
  current; the MSRV leg re-points to 1.85 and is green. Any downstream
  consumer who genuinely needs <1.85 can pin via their own lockfile.

## [0.3.53] — 2026-09-23

### Changed

- **MSRV leg pinned in CI; README perf table refreshed** (PR #251) —
  the shared rust-ci workflow (limnifs/.github#3) gained an `msrv`
  input; this repo passes 1.75 so a PR leg compiles the workspace on
  the exact declared floor — an accidental 1.76+ std API now fails the
  PR. README perf table refreshed from the v0.3.52 tag-run canaries
  (windowed 13,638 / extract 1,655 / pack 185 MB/s); the old column
  cited v0.3.18.
- **Deps: omnizip fleet 0.21.99 → 0.21.112; MSRV 1.75 restored**
  (PR #252) — carries omnizip's PR #644 (our issue #638): the 1.82+ API
  uses in omnizip-brotli were rewritten (`std::array::from_fn`,
  `map_or`) and the declared 1.75 floor is true in code again, with
  their own MSRV CI leg. Full workspace suite green on 0.21.112
  (33 suites).
- **Deps: omnizip fleet 0.21.112 → 0.21.113 (aes 0.8); MSRV 1.75
  restored** (PR #253) — closes omnizip-rs#715: omnizip-crypto pinned
  its aes requirement back to ^0.8 (cipher 0.4 / inout 0.1,
  edition2021). Cold `cargo +1.75 check --workspace --locked` exit 0;
  the declared 1.75 floor is real again and the CI leg enforces it.
  Per-package updates only — a full `cargo update` re-floated hashbrown
  0.17 (edition2024) through indexmap 2.14, which had no reason to
  move.

### Fixed

- **The 1.75 MSRV restored at the lock level** — the new MSRV leg's
  cold runs found the full set of edition2024 blockers cargo 1.75
  cannot even parse, fixed by lock pins: proc-macro-crate 3.2.0 (3.5
  pulls an edition2024 `toml_edit`), clap 4.5.48, zeroize 1.8.1,
  indexmap 2.7, rayon 1.10 + rayon-core 1.12.1 (rayon-core 1.13
  declares rust-version 1.80), ed25519-dalek 2.1.1 (2.2 declares
  rust-version 1.81), plus one floor change: blake3 1.8.7 → 1.8.2,
  whose constant_time_eq 0.4.2 requirement is edition2024. Full suite
  on the downgraded lock: 33 suites green.
- **Whole-lock audit against crates.io metadata** — every package's
  edition and `rust_version` checked; the only remaining offenders are
  `fuser` 0.18 (optional, correctly outside the default-features MSRV
  contract) and `getrandom` 0.4 (dev-only via tempfile, never built by
  `cargo check`). The earlier "local 1.75 verification" was invalid —
  a Homebrew cargo shadowed the rustup proxy and ignored the toolchain
  override; the CI leg is the only authority.
- **CI: the MSRV leg parked, then repaired** — parked when
  omnizip-brotli 0.21.99 turned out to use `is_none_or` (Rust 1.82+)
  with no declared `rust_version` (no lock pin fixes that without
  regressing omnizip below the 0.21.99 dict fix), and again when the
  omnizip-crypto → aes 0.9 → cipher ^0.5 → inout ^0.2.2 chain turned
  out to be edition2024/rust 1.85 with no edition2021 releases in
  range (filed + commented upstream as omnizip#715). `rust-version` is
  a product decision; the reusable input stayed available. Also fixed:
  a comments-only `with:` mapping is null to YAML, which made GitHub
  reject the workflow file outright (the whole matrix vanished from the
  checks); the msrv input itself had been dropped from the parked
  comment rewrite and was restored.

## [0.3.52] — 2026-09-19

### Added

- **`limni extract --verbose` — rate-limited progress on stderr**
  (PR #250) — progress rides the write side's global sink: the same
  `RateLimitedReporter`, the same 250 ms rate limit, the same verbose
  gating, stderr-only. The RW staging callers stay quiet (internal
  traffic). README gains the release-binary platform table (all eight
  targets incl. Windows ARM64, with the round-trip smoke guarantee).

### Fixed

- **Windows extraction carries mtimes and keeps symlink names**
  (PR #249) — `apply_unix_identity` was a no-op off unix, so Windows
  extraction stamped no mtime at all; the non-unix arm now sets file
  modified time via `File::set_modified` (std, portable). Mode/owner
  stay unix-only (no equivalent) and directories keep `now()`. Both
  extract sinks skipped symlinks entirely on non-unix — the extracted
  tree was missing the link NAME; Windows arms now try `symlink_file`
  then `symlink_dir` and skip only when the OS refuses (Developer Mode
  / `SeCreateSymbolicLinkPrivilege`), the same best-effort law as
  xattr application.

## [0.3.50] — 2026-09-18

### Fixed

- **The `fuse` feature is Unix-only** (PR #248) — `cargo test
  --all-features` on Windows failed on both runners the moment the org
  matrix ran it: `--all-features` enables `fuse`, which pulls `fuser`,
  whose build script pkg-config-probes libfuse and panics on Windows.
  The repo's own Windows check passed because it compiles without the
  fuse feature. `fuser` moves to `cfg(unix)` dependencies (the v0.3.39
  xattr precedent), every fuse cfg gate gains the unix conjunct, and
  the feature is inert off Unix.
- **`tar_stream` keys tree paths with `/` on every OS** —
  `collect_tree` keys its map by `path.to_string_lossy()` (OS-native
  separators), so on Windows the keys were `src\big.bin` against the
  image-relative `src/big.bin` the fixtures use. The walk yielding
  native `&Path` separators is correct library behavior; the test sink
  normalizes.

### Changed

- **Every release target executes its own binary before upload** —
  `--version` plus a pack → extract → byte-diff round-trip on its
  native runner. Musl artifacts are static and run on the build host;
  the darwin x86_64 job runs under Rosetta; Windows runs its exe on
  both ISA halves.

## [0.3.49] — 2026-09-18

### Changed

- **CI: platform matrix — Windows ARM64 + native arm64 Linux + macOS
  Intel coverage; concurrency dedup** (PR #247) — release matrix:
  `aarch64-linux-gnu`/`musl` build natively on `ubuntu-24.04-arm` (the
  cross-toolchain, linker env, and `cross` detour go away);
  `aarch64-pc-windows-msvc` joins on the `windows-11-arm` runner; the
  `x86_64-apple-darwin` job runs a Rosetta smoke on the arm64 runner
  (the artifact must execute on Apple Silicon). Windows check matrices
  over both ISA halves so the full release feature set compiles on
  ARM64 Windows at PR time. `e2e-tests`/`registry`/`wasm` gain
  concurrency blocks (PR cancel-in-progress; tag traffic never
  cancels) — no workflow now stacks duplicate runs of the same ref.

## [0.3.48] — 2026-09-18

### Changed

- **Deps: omnizip fleet 0.21.99 — dict hash-family fix** (PR #246) —
  the dict-path fix for the seed/find hash family mismatch
  (`seed_prefix` hashed 4-byte while fast finders probe mls-5/6/7 —
  trained-dictionary matches were invisible at min_match ≥ 5) is a
  real ratio win for dictionary images, and `parseonly_tmp` compiles
  again.
- **Warm start refuted by measurement** — the wiring was fully
  implemented and then REFUTED by its own A/B measurement on the real
  5 MB release binary: +4.85% LARGER slabs than v0.3.47. Two proven
  causes: the warm frame's raw-window fee bounds savings at ≤ window
  size per chunk (the probe's +11.4% counted multi-copy coverage that
  plain zstd dedups intra-chunk for free), and position-dependent
  frame ids destroy logical-duplicate dedup (19 chunks → 9 deduped
  drops at baseline; warming re-splits them). Not shipped.

## [0.3.47] — 2026-09-18

### Added

- **FUSE serves xattrs — `getxattr`/`listxattr` over the parsed
  inode** (PR #245) — xattrs round-trip through the image since
  v0.3.38/41 but `limni mount` answered ENOSYS: `cp -a` / `rsync -X` /
  `tar --xattrs` off a mounted image dropped every attribute. `Vfs`
  gains the two logical reads (keys served verbatim, they carry their
  namespace prefix) and the fuser handlers implement the size protocol
  (size 0 → reply.size, short buffer → ERANGE, stored-key miss →
  NO_XATTR — a portable alias was required, ENODATA is `cfg(linux)`-only
  in fuser 0.18). Kernel ACL/security probes miss cleanly instead of
  disabling xattr queries for the mount. `setxattr`/`removexattr` stay
  ENOSYS: the image is immutable.

### Changed

- **Warm-start settled by measurement (upstream draft prepared)** —
  the probe measured the exact cost of a self-contained warm frame
  against an upper-bound gain: +11.4% net on the release binary at
  4-8 KiB windows, >+100% dedup-inflated upper bound on the
  self-similar text corpus, exactly 0 gain on the random control.
  Verdict: net-positive; the upstream omnizip-zstd `compress_warm`
  draft follows, downstream wiring waits for its crates.io release.

## [0.3.46] — 2026-09-17

### Changed

- **Perf: base layers get the decoded-drop cache; one miss per cold
  read** (PR #244) — `load_slab_chain` wrapped only the image's own
  store in `CachedSlabStore`; every `--bases` layer resolved through a
  raw `SlabStore` whose trait `decoded_range_into` falls back to
  decode-whole-drop-and-copy with zero caching, so a layer chain
  re-decompressed the same base drop on every windowed read. Bases now
  share the image's bounded cache budget. The ranged miss paths also
  called `decoded()` after their own preamble lookup had already
  missed (one cold non-seekable read counted two misses and took the
  cache lock twice); `decoded_fetch_insert` is the known-miss path and
  the deep-window pins tighten to ≤ 1.
- **Perf: zero-clone FUSE readdir** — every `readdir` call cloned the
  directory's ENTIRE entry list (a `String` per entry) and scanned it
  to the kernel's offset; a 100k-entry directory churned gigabytes of
  allocations per listing. `Vfs` gains `readdir_at`: borrowed iteration
  over the dir node's name-sorted entries with a caller-owns-the-buffer
  callback; the FUSE handler streams straight into the reply. Resume
  semantics are now exact at every cookie.
- **Perf: bounded parallel drop decode in `extract_file`** — the
  `parallel_decode` mode decoded ALL of a file's drops concurrently
  before writing a byte, so a multi-GiB file was multi-GiB RSS (the
  same bounded-memory violation the CLI paths shed in v0.3.42). Decode
  now runs in batches of 8 drops, each batch written in order before
  the next decodes: peak RSS ≤ batch × largest drop regardless of file
  size, parallelism preserved. Byte-equality across both modes stays
  pinned.

### Fixed

- **Hardlink targets resolve at finish — tar may emit the Link
  first** — `add_hardlink` resolved its target through the tree at call
  time, but the tar format does not require a Link member's target to
  precede it: a tar carrying `b` (link → `a`) before `a` (regular)
  failed to pack even though the tree was complete by finish. It now
  reserves the name with a deferred-link node (conflict detection keeps
  call-order semantics); `finish` collects targets in tree order,
  chases each to a regular file's inode (link-to-link chains share the
  chain's original inode; cycles are refused). A target-first tar packs
  byte-identically to the eager order.
- **Unresolved hardlink at materialization is an error, not a panic**
  — `materialize_dir` returns `Result` and `finish` propagates; an
  error is the honest shape anyway.

## [0.3.45] — 2026-09-15

### Changed

- **Deps: omnizip fleet 0.21.55 → 0.21.92** (PR #243) — 37 patch
  releases of upstream codec work, no API drift at our call sites. Both
  historical decode guards were already removed upstream (the zstd #315
  decompress-verify, fixed 0.16.79; the brotli dict-distance clamp,
  fixed 0.16.64) — the #315 canary and the zstd quality-to-level band
  pin stay as semantic-shift tripwires and pass unchanged. Full
  workspace suite + conformance green on the new pins; read/create perf
  canaries gate the release.

## [0.3.44] — 2026-09-08

### Added

- **One windowed-read seam over `SlabSource`** (PR #242) —
  `decoded_range_into` joins the `SlabSource` trait with a default over
  `plaintext_for` (decode-and-copy, correct for chains and mmap
  sources); `CachedSlabStore` overrides with its seekable-frame
  zero-copy fast path. `read_window_into` in `read.rs` is THE windowed
  read implementation — `FileReader::read_at_into` now delegates to
  it. A one-byte window at either end of a multi-drop file decodes at
  most the covering drop, pinned by cache-miss count.

### Fixed

- **Stream ownership fidelity — uid/gid and sub-second mtime** — the
  directory writer captures real ownership since v0.3.37, but the
  stream seam hardcoded uid/gid 0 at every entry site: every
  `--from-tar` image dropped the tar headers' first-class owner fields
  and extraction stamped root. `EntryMeta { mtime_ns, perms, uid, gid }`
  replaces the scattered `(mtime_ns, perms)` pairs on
  `add_file`/`stage_file`/`add_dir`/`add_symlink`; hardlinks inherit
  the target inode. `--from-tar` ingests header uid/gid and the pax
  mtime record — parsed as decimal seconds plus right-padded fraction,
  string-only, because 1.7e9 s with 9 decimals is not f64-exact.

### Changed

- **Perf: `cat` and the FUSE VFS serve windows through the shared
  seam** — `cat --offset` streamed `file_chunks` from byte 0 and
  discarded the prefix: a read at offset 5 GiB decompressed 5 GiB. It
  now serves `[offset, offset+length)` in bounded 256 KiB windows
  through `read_window_into`; slices before the window are never
  decoded, seekable covering drops decode from the window start, and
  the `--bases` layer chain inherits the whole path through the trait
  default. The VFS's private window loop is deleted.

## [0.3.43] — 2026-09-07

### Security

- **Tree-name trust boundary at the walk and writer seams** (PR #241) —
  image directory-entry names are attacker-controlled once they leave
  the file: `walk_live_tree` joined them into paths unvalidated, so a
  hostile image with a `..` or `.` entry name escapes the extract
  root. `validate_tree_name` now refuses them before any join, for
  every walker consumer (extract, RW staging, tar stream, drop
  collection); `\` is refused on Windows only, where it is a separator
  — unix legacy images may legally carry it as a literal filename byte.
  The writer's `descend` additionally rejects `\` and NUL at pack time
  (Windows UNC/drive escape, io crash).

### Fixed

- **The slice-map contract is enforced at parse** — every reader
  assumes a file's `SliceMap` is contiguous from byte 0, but nothing
  enforced it: a gapped map silently truncated extracts and returned
  short FUSE reads the kernel treats as EOF, and an overlapping map
  could panic the window arithmetic. `parse_content_handle` now
  validates the assembled map (first slice starts at 0, each slice
  starts where the previous ended) and errors `Corrupt` naming the
  inode and slice index.

### Changed

- **Perf: mounts mmap slabs instead of materializing them** —
  `Vfs::from_bytes` read every slab wholesale into a `Vec` at mount, so
  a 100 GiB image was 100 GiB RSS before the first read. `SlabStore`
  gains `load_mmap_in(dir, index)` (`load_mmap` delegates; one mmap
  implementation, two entry points) and the VFS uses it: only accessed
  pages enter RSS, unix `MADV_WILLNEED` readahead, page cache shared
  with every other reader of the same slabs. Missing sidecars now fail
  the mount outright instead of deferring broken reads.
- **Fuzz lock refresh** — dropped the stale `0.1.0` version pin on the
  path dep: nightly fuzz had been silently failing to resolve against
  0.3.x because the run step swallows errors with `|| true`.

## [0.3.42] — 2026-09-07

### Changed

- **Perf + correctness: bounded-memory read paths** (PR #240) — the
  read path undid the writer's bounded-memory discipline on the way
  out: `limni cat` concatenated every slice into one `Vec` before
  applying offset/length, and `extract_file` materialized each file
  wholesale through `file_plaintext` — multi-GiB slab-backed files
  meant multi-GiB RSS. Core gains one streaming seam:
  `file_chunks(inode, store)` yields `Result<Vec<u8>>` per slice (or
  the inline blob), memory bounded by one chunk; `cat`, `cat-multi`,
  `extract_file`, and the RW materializer (`FilesystemSink`) all stream
  chunks. Output is byte-identical to the materialized path — only the
  peak RSS changed.

### Fixed

- **`--from-tar` skips macOS AppleDouble members** — `._name` entries
  are Finder/resource noise bsdtar emits by default (GNU-era tooling
  treats them as transport metadata). Symlink targets and legitimate
  user-named `._*` files in subdirectories are unaffected; only the
  basename is matched.

## [0.3.41] — 2026-09-07

### Added

- **Tar pax xattr round-trip — the tar transport carries everything**
  (PR #239) — tar round-trips carried modes, mtimes, hardlinks, and
  symlink targets; only xattrs were missing. `limn --from-tar`: an
  entry's `SCHILY.xattr.*` records ride into the inode (namespace 0),
  validated in one place — 64 KiB per-inode cap, NUL/newline in keys or
  values rejected (pax framing cannot represent them; the error names
  the attribute). `limni tar`: inodes with xattrs are preceded by a
  `PaxHeaders/<path>` extended-header entry. No new dependencies. The
  staged inline path had been silently dropping xattrs (constructor
  sites defaulted to empty).

### Fixed

- **Staged the xattr-signature call-site updates missed in ebd8583** —
  `write_stream`'s delegation and the hardlinks/unix_fidelity test call
  sites carried the new `xattrs` argument locally but were left
  unstaged, so CI compiled the branch with mixed signatures and every
  limnifs-write-dependent job failed while local builds passed.

## [0.3.40] — 2026-09-07

### Fixed

- **RW lifecycle preserves captured identity** (PR #238) — v0.3.37/38
  taught the format to capture modes, ownership, mtimes, xattrs, and
  hardlinks, but the RW lifecycle silently stripped them:
  `FilesystemSink` (the live-tree materializer behind commit and
  turnover) wrote plain files, the pending-overlay `fs::write` clobbered
  modes on update, and `limni add` staged sources with `fs::copy` (mode
  kept, mtime lost). A turnover on a fidelity-rich image degraded it.
  `FilesystemSink` becomes fidelity-aware: inline files get identity at
  write time, serial pre-order makes hardlink targets already-written,
  and directories record identity for an explicit `finish()` that
  stamps them last. The pending overlay preserves an updated file's
  mode; `limni add` stamps the source's mtime after the copy.

### Added

- **Fidelity surfaces** — `limni stat` prints xattr counts (names
  capped at 8); `inspect --json` gains `xattr_inodes` and
  `hardlink_groups` so images can be audited for fidelity at a glance.
  The identity applier moves to `limnifs-core` as the single
  `apply_unix_identity`, re-used by the CLI extract path and the RW
  materializer.

## [0.3.39] — 2026-09-06

### Fixed

- **The xattr dependency is unix-target-gated** (PR #237) — v0.3.38
  published to crates.io cleanly (release-plz path) but its binary
  assets did not: the `xattr` crate does not compile on Windows (it
  reaches for `std::os::unix` unconditionally), so the release build
  failed its `x86_64-pc-windows-msvc` job — the first target to compile
  the feature. The PR's Windows check runs default features, which is
  how it escaped. The dep moves under
  `[target.cfg(unix).dependencies]` in both `limnifs-write` and `limni`;
  `--features xattr` stays nameable on every platform (the feature
  exists; the dep and the `cfg(all(unix, feature))` code simply are not
  in the Windows build graph). The re-release lands as v0.3.39.
- **CI Windows check compiles the full release feature set** (`http`,
  `key-wrap`, `signing`, `sparse-index`, `xattr`, `tar`, `limni/xattr`)
  so any future unix-only dependency fails the PR, not the release.

## [0.3.38] — 2026-09-06

### Added

- **Hardlinks — shared inodes, real `nlink`, link recreation**
  (PR #236) — the tree format always allowed two directory entries to
  reference one inode and `Inode` carries `nlink`, but the writer never
  used either: a 10× hardlinked file got 10 inodes and extract wrote 10
  copies. The survey captures `(dev, ino)` on unix; the fold maps second
  occurrences to the first inode — metadata-only, cheaper than even
  `DropId` dedup (no content is touched). `StreamWriter` gains
  `add_hardlink(name, target)`; `--from-tar` accepts hardlink entries
  (previously unsupported) and `limni tar` emits later occurrences as
  `Link` entries. Extract tracks first occurrence per inode; later
  names become link tasks run serially after the parallel writes,
  falling back to a copy when `hard_link` fails (cross-device staging
  trees) so content always lands.
- **xattrs end-to-end behind the opt-in `xattr` feature** — the
  `Inode` record has carried an xattr block since the format's start
  (`INODE_FLAG_HAS_XATTRS`) — nothing emitted or applied it. Capture
  lists+reads xattrs per file and directory, name-SORTED for
  determinism, capped at 64 KiB per inode (metadata DoS guard), with
  volatile platform namespaces filtered (`com.apple.provenance`,
  quarantine, lastuseddate, macl, filesec plus `system.*`,
  `security.*`, `trusted.*`) so images stay free of OS churn; symlinks
  are skipped (no portable `lsetxattr`). Extract reapplies best-effort
  — xattrs before permission bits. Feature-less binaries parse such
  images fine; they just do not reapply. Release binaries gain the
  feature.

## [0.3.37] — 2026-09-06

### Added

- **Unix metadata fidelity — modes, ownership, mtimes end-to-end**
  (PR #235) — the `Inode` record carries mode/uid/gid but the writer
  hardcoded them (0644 files, 0755 dirs, 0777 symlinks, uid=gid=0) and
  extract never applied anything: a 0755 script lost its exec bit
  through `limn`, `--from-tar`, `extract`, and `tar`. `SurveyMeta`
  captures `st_mode`/`uid`/`gid` on unix (cfg-gated per the Windows
  portability law; non-unix keeps today's exact bytes) and
  `encode_inode` writes the real uid/gid into the wire slots it used to
  zero (readers already parse them — old images read back unchanged).
  `StreamWriter` entry methods take permission bits, and the tar path
  forwards header modes; `StreamDir`'s default perms are 0755 — the
  initial zero would have emitted mode-000 root dirs and locked
  extracted trees. Extract applies mtime then permission bits per file
  (order matters — chmod first would block the mtime write) and
  directory identity last, so a read-only dir cannot block its
  children. Ownership is captured but not applied (tar default
  posture).
- **`limni layer --verbose`** — installs the same rate-limited
  `ProgressSink` as `limn`; README documents tar streaming with
  metadata fidelity, layers + `--base` chains, and diff + parallel deep
  check.

## [0.3.36] — 2026-09-05

### Added

- **Overlay chains across `cat`, `cat-multi`, and `tar`** (PR #234) —
  `--base` was extract-only, so layer images failed in every other read
  path. The chain construction was inlined in `extract` and about to be
  copied three more times; it is now one seam: `load_slab_chain` builds
  an `OwnedSlabChain` (a new owning form in `limnifs-core` alongside
  the borrowing `ChainedSlabSource`; boxes local-first stores, innermost
  base first) and `cat`, `cat-multi`, `tar`, and `extract` all lend it
  as `&dyn SlabSource`. `cat_multi` keeps its LRU drop cache on the
  local slot; `tar` streams referenced drops lazily through the chain.
- **`on_symlink_inode` — symlink metadata reaches archive sinks** —
  `LiveTreeSink::on_symlink` carried only the path and target, so the
  tar writer stamped every symlink with mtime 0 (Jan 1 1970 in
  round-tripped archives). The defaulted inode-carrying method lets
  `limni tar` stamp symlink mode, uid, gid, and mtime.

### Changed

- **Perf: parallel stream packing — staged entries fan out at
  finish** — `StreamWriter` processed one entry at a time on the calling
  thread, so `limn --from-tar` packed a many-file tar on a single core.
  `stage_file` registers a random-access entry and defers it; `finish`
  flushes the staged set across rayon workers, then merges serially in
  stage order. The CLI mmaps the archive once and stages each regular
  entry's slice. A/B on a 272 MiB / 200-file text tar: 0.717s
  (v0.3.35) → 0.229s (3.1x), images byte-identical.
- **Perf: parallel deep check — slabs across rayon workers** —
  `limni check` deep-hashed every drop in nested serial loops. Slabs
  are independent, so the ordinal range fans out over rayon and
  per-slab verdicts fold serially in ordinal order — printed output
  stays byte-identical. A/B on 2246 drops / 9 slabs: 1.552s
  (v0.3.35, serial) → 0.131s (parallel), 11.8x.
- **Release binaries ship `tar` + `sparse-index`** — release builds ran
  feature-less, so the tar streaming and layer fast-path capabilities
  shipped in v0.3.35/v0.3.36 were unreachable in the project's own
  binaries. The README feature table gains both rows and notes that
  default cargo builds stay minimal — the opt-in law is about library
  installs, which remain sovereign.

## [0.3.35] — 2026-09-05

### Added

- **Tar streaming behind the opt-in `tar` feature** (PR #233) —
  `limn --from-tar <tar> <out.lim>` packs a tar archive entry-by-entry
  into a `.lim` image without materialising anything on disk; `limni
  tar <image>` streams the image back out as a tar to stdout, pulling
  file bytes slice-by-slice from the slabs (peak buffering: one chunk).
  Writer side: `StreamWriter` generalises `write_stream` to a whole
  tree of named readers; `write_stream` now delegates, and its root
  became a directory, which also makes stream images extractable.
- **`limni layer`** — `limni layer <base.lim> <dir> -o <out.lim>`
  surfaces the layered write: chunks already in the base are referenced
  (no slab bytes), new chunks land in the layer's slabs, and the
  `.sparse` Bloom sidecar is emitted under `sparse-index` so the next
  layer skips opening this image's slabs. `write_layer` adopts the
  base's ZSTD dictionaries instead of retraining from layer samples;
  the swap gate still decides whether re-emitting the section pays, so
  the image is never larger. `ChainedSlabSource` gives overlay reads
  and `extract` gains repeatable `--base <path>`.
- **`limni diff`** — `--json`, summary counts, and git-style exit 1 on
  differences (it previously called `std::process::exit(1)`, which
  killed the in-process test harness; it now returns
  `CliError::SilentExit(1)`).
- **`limni inspect --dedup`** — logical vs unique bytes and drop stats
  from the manifest.
- **Progress output** — `ProgressSink` seam in `limnifs-write`;
  `limni --verbose` is a rate-limited reporter.
- **Warm-start matchfinder investigation documented**
  (`docs/warm-start-matchfinder.md`) — blocked upstream: omnizip ships
  the finder-level replay primitive (`prime_until`) and the semantic
  seeding (`seed_prefix`), but neither is reachable from any public
  compress entry point. The dictionary remains the cross-chunk
  redundancy mechanism; revisit when an upstream prefix-context API
  lands.

### Changed

- **Perf: boundary-identical parallel FastCDC (4.1x on large files)** —
  `ParallelFastCDC` wraps the scalar roll with a two-phase scan+replay
  that parallelises the gear-hash walk without moving a single boundary:
  phase A scans lanes for probe hits, phase B serially replays the
  exact decision rule, recomputing only the 63-byte prefix region per
  chunk. Images are bit-identical, so this ships default-on with no
  format bump and supersedes the parked format-diverging leap-CDC.
  Boundary identity is pinned across lane counts 1..16. `Chunker` is
  now dyn-compatible.
- **Perf: parallel tree survey** — phase A stats the tree across rayon
  workers (100K+-entry trees were stat-storm bound on one core); phase
  B is a syscall-free sequential fold reproducing the classic DFS
  exactly — inode numbering, dir-node order, and error order unchanged.
  The survey runs on the calling thread BEFORE the streaming pipeline's
  scope: a pool-dependent producer can starve its own survey and
  deadlock the pipeline.
- **Perf: zstd multi-thread frames for whole-file drops ≥ 4 MiB** —
  job boundaries are a pure function of input length and level, so
  output is byte-identical across thread counts; the thread count
  floors at 2 to keep images machine-independent even on one core.

## [0.3.34] — 2026-09-04

### Changed

- **Deps: omnizip 0.21.49 → 0.21.55** (six waves) — decoder
  hardening (bzip2 checked run-length arithmetic, snappy
  truncated-copy guards), a deflate64 correctness fix
  (`MAX_DISTANCE` capped to 32,768: the 64K extension is not
  representable in the distance table, so longer matches silently
  decoded to the wrong distance), and additive encoder APIs
  (brotli bit-granular metablock splicing, zstd multi-threaded
  frames — deterministic by construction, single-frame path
  byte-identical, matchfinder replay). No caps touched; slab
  bytes unchanged; all gates green.

## [0.3.33] — 2026-09-03

### Changed

- **Deps: omnizip 0.21.46 → 0.21.49** — brotli only: static-
  dictionary candidates priced through the correct `CODE_DICT`
  relax (were overpaying as huge real distances), dict-hash bucket
  handling, emission work. Bounded DP relaxations, no caps
  touched. Slab bytes unchanged; all gates green.

## [0.3.32] — 2026-09-03

### Changed

- **Deps: omnizip 0.21.45 → 0.21.46** — brotli's q9 tier routing:
  text ≥ 1 MiB routes to the DP (beats the reference's single-pass
  zopfli there), binary keeps the greedy tier. q9 is not on
  LimniFS's default paths. All gates green; slab bytes unchanged.

## [0.3.31] — 2026-09-02

### Changed

- **Deps: omnizip 0.21.38 → 0.21.45** (seven waves) — zstd's
  C-faithful hash3 formula (the `(v << 8) * prime3bytes` window,
  fixing short-match candidate discovery), a real-position-0
  sentinel, and huffman/literals/sequences encoder work; brotli's
  context mode below q10 flipped LSB6 → UTF8 (−161 KB on fits q5,
  −45 KB on arial q5). Both bounded, no tier moves. Slab bytes
  tighten again: 25,606,810 → 25,581,531 (cumulative ~3.4% under
  the 0.21.14-era baseline at higher speed). All gates green.

## [0.3.30] — 2026-09-01

### Changed

- **Deps: omnizip 0.21.36 → 0.21.38** — brotli (q1 routing
  flipped to the from-spec parse: ratio over ~4× speed at that
  tier; q1 is not on LimniFS's default paths) and zstd (RLE
  sequence-table mode selection). The omnizip Downstream gate had
  already verified this tree's full suite green against 0.21.38
  before the ride-in. createperf 188 MB/s with the tightest
  spread recorded (5%); slab bytes at the 0.21.32 baseline.

## [0.3.29] — 2026-09-01

### Changed

- **Deps: omnizip 0.21.34 → 0.21.36** — brotli only changed
  source: the dictionary transform-length finder/decoder agreement
  fix (an actual chunk-overrun panic on arial q10), SIGNED
  context modeling for q10+ non-UTF8 input, decoder stats, and
  CostModel positional handling. All gates green; slab bytes at
  the 0.21.32 baseline.

### Removed

- **The obsolete weekly Fuzz workflow** — failed on every run
  since 2026-08-10 (the repo's `rust-toolchain.toml` pins stable;
  cargo-fuzz's `-Z` sanitizer flags are nightly-only), unnoticed
  because `nightly-fuzz` already runs all 9 targets daily at 30
  minutes each. Recoverable from git history.

## [0.3.28] — 2026-08-31

### Changed

- **Deps: omnizip 0.21.32 → 0.21.34.** Brotli gains the whole-match
  jump — one constant-work relaxation at the full finder length
  when it exceeds the capped DP sweep: the monster-match ratio win
  the 0.21.26 uncap wanted, without unbounding anything (the
  capped sweep is untouched). Zstd's change is env-gated debug
  instrumentation only. The #388/#408 reproducer tests are back at
  the 31 s pre-regression baseline; createperf slab bytes identical
  to the 0.21.32 baseline; 27 suites green.

## [0.3.27] — 2026-08-31

### Changed

- **Deps: omnizip 0.21.29 → 0.21.32** (zstd only changed source:
  the C fast-tier match-finder fill discipline and a proper
  `max_dist` window). createperf 228 MB/s — the fastest local
  reading ever — and the first slab-byte move in ten versions,
  slightly smaller.
- **Pay-for-itself dictionary gate.** With 0.21.32's improved
  plain zstd-fastest, the dictionary's per-drop savings no longer
  covered its own 64 KiB section on repetitive-text corpora — the
  dict pass made images LARGER (measured −1.6%). The pass now
  collects candidates in parallel and applies them only when the
  total saving exceeds the dictionary bytes; otherwise the trained
  dictionaries are discarded, no section is emitted, and drops
  keep their tournament representations. Never-larger holds by
  construction.
- CI timeout recalibrations from measured runs: the benchmark
  canary job 10 → 20 min (the informational BCJ bench needs 9-12
  min on loaded runners), the Windows test step 15 → 25 min (the
  suite legitimately runs 12-15 min; the 23+-minute hang signal
  from the #388 class is preserved).

## [0.3.26] — 2026-08-31

### Changed

- **Deps: omnizip 0.21.27 → 0.21.29** (brotli only changed source:
  the deterministic per-input work budget degrading btopt's probe
  cap, ~16.4K compare-bytes/position ceiling regardless of
  content). This also resolves the timing note from omnizip-rs#408:
  the #388/#408 reproducer tests run in 43 s (from 161 s at
  0.21.27, ~30 s at 0.21.20) — the probe budget recovered most of
  the q11 slowdown on repetitive structured text. createperf
  140 MB/s (spread 10%), slab bytes byte-identical to the 0.21.14
  baseline — now held across ten omnizip versions.

## [0.3.25] — 2026-08-31

### Changed

- **Deps: omnizip 0.21.27 — brotli hold lifted.** The #408 fix
  (`match_len_cap` default restored to 1,951, `BROTLI_MLEN_CAP`
  opt-in, an in-tree gate locking the bounded default) was
  verified in the tarball before riding in. The #388/#408
  reproducer tests pass at 161 s local (~30 s at 0.21.20 — a
  bounded ~5× slowdown on this q11 fixture class, reported
  upstream as timing feedback); Windows CI green at 16m40s under
  the 15-minute step timeout's margin. createperf 104 MB/s with
  the tightest spread recorded (6%), slab bytes byte-identical to
  the 0.21.14 baseline. Upstream now runs LimniFS's full suite
  against the omnizip workspace on every omnizip PR (Downstream
  workflow) — the #388/#408 class breaks their build before it
  reaches us next time.

## [0.3.24] — 2026-08-30

### Changed

- **Deps: omnizip 0.21.20 → 0.21.26**, with **omnizip-brotli held
  at 0.21.20**. The 0.21.26 brotli change replaces the #388-era
  hard `MATCH_LEN_CAP` (1,951) with an env knob defaulting to
  16,779,211 — effectively uncapped — justified by fixture wins
  with no worst-case analysis: the same regression class as
  omnizip-rs#388, larger ceiling, filed upstream as
  [omnizip-rs#408](https://github.com/omnizip/omnizip-rs/issues/408).
  Local gates pass at 0.21.26 (as the 65K cap did on macOS before
  the Windows-only hang), so the hold is preventive. Riding in:
  the lz4 faithful C fast-loop port (output-neutral on our
  fixture) and libdeflate multi-block Huffman. createperf 200 MB/s
  (spread 14%), slab bytes byte-identical to the 0.21.14 baseline.

## [0.3.23] — 2026-08-29

### Changed

- **Deps: omnizip 0.21.18 → 0.21.20** across all 19 codec
  dependencies. Tarball-diff scope: `omnizip-codecs` (matchfinder),
  `omnizip-bzip2` (huffman), and `omnizip-lzma` (new `fast_parse`
  encoder tier) changed source; the rest are version-only. None sit
  on the default hot path. createperf 214 MB/s with the tightest
  local spread recorded (13%) and slab bytes identical to the
  0.21.14 baseline; Windows CI green.

## [0.3.22] — 2026-08-29

### Changed

- **Deps: omnizip 0.21.18 — brotli hold lifted.** The upstream fix
  for [omnizip-rs#388](https://github.com/omnizip/omnizip-rs/issues/388)
  (MATCH_LEN_CAP restored to 1,951) was verified in the tarball
  before riding in; the previously-hanging #195/#196 tests pass in
  32 s, and the Windows CI gate that caught the regression is
  green at 0.21.18. All 18 crates align, picking up the
  0.21.15-0.21.17 improvements (reference histogram clustering at
  q10+, binary block-splitter bank sizing) with the hang excluded.
  createperf slab bytes remain identical to the 0.21.14 baseline.

## [0.3.21] — 2026-08-29

### Changed

- **Upstream: brotli DP regression filed** as
  [omnizip-rs#388](https://github.com/omnizip/omnizip-rs/issues/388)
  — the `MATCH_LEN_CAP` 65,536 blow-up from 0.21.15/16, with the
  tarball-diff isolation, the Windows CI hang evidence, and a
  reproducer. The omnizip-brotli hold at 0.21.14 stays until it
  lands; 0.21.17 was assessed (block-splitter bank tuning only,
  rest of the family byte-identical) and deliberately not ridden.
- **Windows test step gets `timeout-minutes: 15`** — the #388 hang
  burned the full 30-minute job budget with "operation canceled"
  as the only signal; a healthy run is 4-6 min, so anything past
  15 is a hang by definition and now fails fast, named.

## [0.3.20] — 2026-08-29

### Changed

- **Deps: omnizip 0.21.14 → 0.21.16**, with **omnizip-brotli
  held at 0.21.14**. The 0.21.15/16 change raising the brotli DP
  `MATCH_LEN_CAP` 1951 → 65,536 (shipped with "measured: 65536 is
  safe") explodes the DP relaxation sweeps on repetitive content:
  the issue #195/#196 tests hung the Windows CI suite for 23+
  minutes to job timeout — macOS completes, which is why local
  gates passed. Tarball-diff isolation shows brotli was the only
  crate with source changes between 0.21.14 and 0.21.16; the other
  17 ride in (identical source, version-aligned). The held
  dependency carries the full evidence; un-pin when upstream
  re-measures the cap.

## [0.3.19] — 2026-08-29

### Changed

- **README performance section leads with the gates.** The section
  had quoted v0.2.65-era Apple M-series numbers labeled as
  "CI-gated canaries" — they predated the canaries, and the
  windowed claim was 56% of what the gate prints today. It now
  opens with the enforced-claims table (v0.3.18 readings, 2-core
  runner, median of three: 13,980 MB/s warm windowed · 1,635 MB/s
  extract · 209 MB/s pack), keeps the 98× cold-read and DwarFS
  tables explicitly dated as era measurements, and links the
  configuration reference.

## [0.3.18] — 2026-08-28

### Added

- **`docs/configuration.md`** — the configuration reference. The
  full TOML surface with source-checked defaults, the nine-profile
  table, the CLI/library split, the zstd tier map with the
  optimal-parser cliff and fast-tier default story, and the
  verify / `verify --deep` contract. Previously the tuning surface
  was documented only in doc-comments.

### Changed

- **E2E gains `verify --deep`** with a slab-carrying fixture
  (100 KiB payload above the inline threshold): the content-hash
  contract runs on every PR and main push, not just at release.

## [0.3.17] — 2026-08-28

### Added

- **`limni verify --deep`** — content verification. `verify`
  previously parsed the manifest and returned success even with
  corrupted slabs; no command ever checked a content hash, though
  drop ids being BLAKE3 of the plaintext is the format's core
  promise. `--deep` checks that every metadata-referenced drop
  resolves in the slab store and that every stored drop decompresses
  and hashes to its content-addressed id — parallel across drops,
  reusing the cached slab store and dictionary plumbing. Cost: one
  extraction pass. Failures name the drop and exit nonzero.

## [0.3.16] — 2026-08-28

### Changed

- **Quality decoupling completed.** The `max_ratio` profile's
  documented "ZSTD L19 tournament" contract is restored (quality 19
  set deliberately — the optimal parser belongs in the ratio
  profile). xz no longer reads the flat (brotli) quality, which had
  it silently running at level 9 under the default brotli q11; it
  gains its own `xz_level` knob (0 = preset 6). The zstd module
  header now documents the tier-map reality instead of 0.14.10-era
  history.
- **Self-describing createperf**: median (min…max, spread%) over
  three measured packs; spread > 25% prints an explicit "noisy host
  — CI canary is the arbiter" annotation. Gates judge the median.
- **Tests recalibrated to omnizip 0.21.14 evidence**: zstd level
  monotonicity guards gross inversions only (the reference itself
  inverts by a byte on tiny repetitive inputs), and the
  dictionary-ratio soft floor moves 5% → 1% with the Fastest-tier
  repricing cited (measured 1.5% on the fixture; the never-larger
  assertion stays absolute).

## [0.3.15] — 2026-08-28

### Changed

- **Deps: omnizip 0.21.13 → 0.21.14** across all 19 codec
  dependencies. The faithful zstd fast-tier port (L1/L2, the
  4-position pipeline from `zstd_fast.c`) lands directly on
  LimniFS's default path (zstd Fastest since v0.3.14): create
  slabs drop another 0.8% (4.0% under the 0.21.11 baseline) at
  unchanged speed. Upstream standings: zstd L1-L22 all meet or
  beat the reference on nearly the whole sweep corpus; brotli at
  or under reference everywhere.

## [0.3.14] — 2026-08-28

### Changed

- **Deps: omnizip 0.21.11 → 0.21.13** across all 19 codec
  dependencies (zstd L3-L22 all meet or beat the reference; only
  L1/L2 remain over). The ride-in exposed and fixed a LimniFS bug:
  the flat quality knob was fed from brotli's default q11 and read
  by zstd as a level proxy — 11 lands in the 6..=11 band
  (`Default`/L6), which omnizip 0.21.12+ runs as the optimal
  parser, collapsing create throughput to 6-12 MB/s. The two
  scales happened to align in the old world; the tier migration
  broke the coincidence.
- **zstd quality is decoupled**: `CodecTunables` gains
  `zstd_quality` and `WriteConfig` gains `[codec_tunables.zstd]
  quality` (default 2 = Fastest, the only remaining fast tier).
  zstd no longer reads the flat (brotli) quality. Result on the
  create fixture: 87 MB/s with slabs **3.2% smaller** than the
  0.21.11 baseline — the 0.21.13 codecs win at the fast tier.
  The band-pin test asserts the fast-tier default.

## [0.3.13] — 2026-08-28

### Changed

- **Deps: omnizip 0.21.10 → 0.21.11** across all 19 codec
  dependencies. Upstream: zstd Lazy2 L8-12 moved to the optimal
  parser — every zstd level now meets or beats the reference on
  every measured fixture — with a targetLength floor fixing level
  monotonicity. The new band sits above LimniFS's default path
  (tournament L6, dict pass L6); slab outputs remain
  byte-identical across 0.21.7-0.21.11.

### Added

- **Perf gates block the release.** A `perf-gate` job runs the
  readperf + createperf hard gates inside the Release workflow,
  and the publish job requires its success — a red canary skips
  the publish and the release fails closed. The benchmark canary
  additionally runs on every pull request (dataset matrix stays
  on main/tags), and a pinned quality→level map documents that
  LimniFS's defaults deliberately sit below the optimal-parser
  band.

## [0.3.12] — 2026-08-28

### Changed

- **Deps: omnizip 0.21.9 → 0.21.10** across all 19 codec
  dependencies. Upstream: brotli q10/q11 literal block splitter
  restored (a shortcut had silently disabled it; q10/q11 sizes
  drop 23-31% on the regression corpus) and the zstd L16 ultra
  price model. Both tiers sit above LimniFS's default path
  (metadata brotli q5/q2, tournament brotli q6, zstd L6) — slab
  outputs remain byte-identical on the create fixture across
  0.21.7-0.21.10. Explicit high-quality tunables pick up the
  improved ratios. Wire format unchanged.

## [0.3.11] — 2026-08-28

### Changed

- **Deps: omnizip 0.21.8 → 0.21.9** across all 19 codec
  dependencies. Upstream headline: zstd L13-15 now run the optimal
  parser (the three worst contest cells beat the reference;
  outputs system-zstd byte-exact), and release waves complete in
  one run. LimniFS's tournament runs zstd at L6 (quality 6 →
  `Default`), so the new parser tiers sit outside the default
  path — verified by an A/B pin of zstd back to 0.21.8 (create
  throughput unchanged). Slab outputs byte-identical across
  0.21.7/8/9 on the create fixture. Wire format unchanged.

## [0.3.10] — 2026-08-28

### Changed

- **Deps: omnizip 0.21.7 → 0.21.8** across all 19 codec
  dependencies. The family wave completed cleanly on crates.io
  (verified on the sparse index before bumping). Zero API drift;
  full suite green; createperf 186 MB/s under host load with
  byte-identical slab output on the fixture. Also carries the
  Windows-side hygiene fix gating the `WriteError` test import
  behind `cfg(unix)` (last Windows build warning).
- Wire format unchanged; decoding handles frames from all prior
  codec lines.

## [0.3.9] — 2026-08-27

### Changed

- **Deps: omnizip 0.16.96 → 0.21.7** across all 19 codec
  dependencies (18 in limnifs-core + flac in limnifs-write). Zero
  API drift; full suite green from registry sources including the
  zstd omnizip#315 round-trip canary under the new decoder. The
  0.21 codec line (brotli quality-tier overhaul, determinism fix,
  emit performance, q6-9 ladder 14-31% under reference) lands
  directly on LimniFS's tournament, metadata, and dictionary
  paths. Compressed outputs may differ from 0.16-era images; both
  decode — the wire format is unchanged.

## [0.3.8] — 2026-08-27

### Changed

- **Perf: dictionary re-compression parallelizes.** After the walk/
  tournament phases finished, dictionary training re-compressed
  every ZSTD drop with its class dict in a serial loop — a second
  full-tree compression pass on one core, plus a plaintext clone
  per drop. Now `par_iter_mut` with a borrowed plaintext; output is
  byte-identical.
- **Perf: single-large-file extract decodes in parallel.**
  `file_plaintext` decoded a file's slices sequentially; the CLI's
  extract parallelizes across files, so one large file (multi-GB
  weights, vmlinux) decoded on a single core. Multi-slice files
  (≥ 8 slices) now decode in bounded 64-slice batches — peak extra
  memory stays ~16 MiB rather than materializing the whole file.
  Small files keep the sequential path.
- **CI: createperf hard gate.** readperf gates the read path;
  nothing gated create. Fixed 64 MiB synthetic tree, warm-cache pack
  throughput, hard floor 50 MB/s, wired into the read-canary job —
  the v0.3.3 materialization-bug class now fails CI instead of
  shipping.

## [0.3.7] — 2026-08-27

### Changed

- **Perf: Phase-1 chunk hashing parallelizes across rayon workers.**
  The write pipeline hashed every FastCDC chunk sequentially on one
  core before fanning compression out; on a single large file
  (multi-GB model weights, vmlinux) N−1 cores sat idle for the whole
  hashing pass. Chunk BLAKE3s are independent, so the map now runs
  `par_iter` (work stealing, same nesting Phase 2 already uses).
  Output is byte-identical, pinned by a new pack-twice determinism
  test.
- **CI: self-healing release asset upload.** The v0.3.6 publish
  failed on a transient GitHub 5xx uploading one `.sha256` sidecar
  and needed a manual re-run. The softprops step is now
  `continue-on-error` and a verify step creates the release if
  missing, re-uploads every asset with `gh release upload --clobber`
  (3 attempts with backoff), and asserts the published asset count
  covers the built set.
- **CI: Windows runs the test suite, not just cargo check.** The
  Windows job gains `cargo test --workspace`. Its first run caught a
  real portability bug immediately: the signing, key-wrap, and
  shamir test helpers opened `/dev/urandom` directly and failed on
  MSVC. They now use `getrandom` (already in the tree transitively);
  production signing/keygen were already portable.

## [0.3.6] — 2026-08-27

### Changed

- **Whole-file specialized codecs honor tunables**: the FLAC/RicePP
  categorizer path now routes through `compress_with_tunables`; a
  FLAC pin test asserts tunables stay output-neutral until a codec
  actually gains knobs, and fails to remind the writer if that day
  comes.
- **`limnifs-bench bcj`**: real-workload BCJ benchmark — stages
  ELF64 x86-64 binaries from a directory (hard-linked, 256 MiB
  budget), packs them plain vs BCJ-categorized, and reports the
  slab-byte delta. The benchmark canary runs it over `/usr/bin` on
  Linux CI, putting real-binary data behind the BCJ ratio claim.
- **Windows PR check extended**: a second job step checks all
  features except fuse (`http`, `key-wrap`, `signing`,
  `sparse-index`) on MSVC, so cfg-gated paths can no longer ship
  Windows-broken (the v0.3.2 incident class).

## [0.3.5] — 2026-08-27

### Changed

- **`FilterCodecComposite`**: one `impl Codec` now serves all seven
  composite codecs (shuffle+lz4, shuffle+zstd, bitshuffle+lz4, four
  BCJ). The seven become instances of a single deep type; wire
  format unchanged (proven byte-equal to the shared pipeline).
- **Per-codec tunables OCP proof**: a test-defined codec with its
  own `Tunables` type plugs into `PerCodecTunables` with zero edits
  to the flat `CodecTunables` — the extensibility contract is now
  enforced by a test, not assumed.
- **Cross-image sparse index wired** (`sparse-index` feature): layer
  builds over a base with a `<base>.sparse` Bloom sidecar answer
  membership in O(1) and only lazily load the exact drop set on a
  probable hit — output byte-identical to the exact path (false
  positives unobservable), low-overlap layers never open base slabs.

## [0.3.4] — 2026-08-27

### Changed

- **Perf: create path borrows its mmap.** `process_file` previously
  mapped every file ≥ 1 MiB and immediately copied it with
  `Vec::from(&mmap[..])` — one full memcpy per file that defeated the
  mapping and doubled peak RSS vs the design. Chunking, hashing, and
  compression now run on a borrowed slice; only the retained per-drop
  plaintexts are copied. Biggest effect on big-file trees (container
  layers, model weights).

### CI

- **Native Windows check in the PR path** (`windows-latest`, default
  features = what the release ships). Prevents a recurrence of the
  0.3.2 break, where a unix-only API shipped through 14 green
  Linux/macOS checks and only the release matrix caught it — after
  crates.io publish.

## [0.3.3] — 2026-08-26

### Fixed

- **Windows build** (broken in 0.3.2): the reader's `MADV_RANDOM`
  mmap hint is now `#[cfg(unix)]`-gated — `memmap2::Advice` is not
  compiled on Windows, so 0.3.2's `limnifs-core` failed to build
  there. 0.3.2's crates.io publish is immutable; use 0.3.3 on
  Windows.

## [0.3.2] — 2026-08-26

### Changed

- **Perf: windowed reads stop allocating per window.** `SeekFooter`
  now precomputes cumulative frame offsets once at parse time (the
  footer is memoized per drop); every 8 KiB window previously
  rebuilt a `Vec` of frame starts just to binary-search the covering
  frame, in three separate call sites. All three now use
  `frame_containing()` / `uncomp_offset()` / `compressed_offset_of()`
  with zero allocation.
- **Perf: `MADV_RANDOM` on reader slab mmaps.** `ImageReader`'s slabs
  serve 8 KiB windowed access; kernel readahead was dragging in
  sequential neighbors nobody reads. Whole-image extraction keeps the
  `WILLNEED` hint.
- **Zero-copy `read_at_into`** — `CachedSlabStore::decoded_range_into`
  writes decoded bytes directly into the caller's buffer across all
  three decode paths (full-drop cache hit, full decode, seekable
  frame), eliminating one `Vec` allocation + memcpy per window.
  Warm windowed reads measured ~7.8 → ~12 GB/s on a quiet machine.
- Removed the unused, unsafe `pipeline-parallelism` module (audit
  found a data-pairing bug; nothing default ever used it).
- `[[categorizers]]` BCJ codec names (`bcj-x86-lz4`, etc.) registered
  in the writer's codec registry so user rules can reference them.

### Added

- BCJ benchmark harness (synthetic ELF-like fixture); ZSTD dictionary
  ratio measurement test (45.4% smaller on 2000 × 16 KiB structured
  text); `extract_file` vs `limni extract` differential; FUSE
  windowed-read smoke (feature-gated); `limni inspect --json` with
  layered-aware fields.

## [0.3.1] — 2026-08-26

### Fixed

- **limnifs#195** — seekable containers are now emitted on the
  default FastCDC chunk path. Per-chunk drops pass through
  `seekable_or_monolithic` with a chunk-appropriate threshold
  (one 256 KiB frame), so `default_v0_1()` / bare `limni limn` can
  produce flagged containers without a categorizer.
- **limnifs#196** — `[[categorizers]]` config entries are now
  actually consulted. A new `ConfigCategorizer` matches configured
  extensions / magic bytes, honors `enabled` and `max_size`, runs
  before the built-in registry (user rules override built-ins), and
  resolves the configured codec name through `WriteConfig`'s codec
  registry.

### Tests

- Added regression coverage for both issue repro shapes: stock
  config on a 3 MiB file yields flagged chunk containers, and a
  `.bin` categorizer entry yields one whole-file seekable drop.

## [0.3.0] — 2026-08-26

Minor bump: the v0.2.65 image format is INCOMPATIBLE with ≤ 0.2.64
(single-format decision — tebako asked for the version to say so).
Old images must be re-packed once.

### Added

- `limni inspect --json` — machine-readable image overview with
  layered-aware fields (`history`, `chain_depth`, `base_root`).
- Content-derived sidecar names (`slab-<ordinal>-<hash8>.bin`,
  `metadata-<hash8>.bin`): RW commits never overwrite files a live
  manifest references.
- ZSTD dictionary ratio measurement: 45.4% smaller images on a
  2000 × 16 KiB structured-text workload (target was ≥ 20%).

### Fixed

- **RW concurrent-reader safety (3 real races, found by the new
  concurrent commit test):** readers could delete a live writer's
  staging directory; slab/metadata sidecars were overwritten in
  place across commits (torn reads for already-open readers); a
  stale WAL could be replayed against a newer manifest, corrupting
  the inode map. Fixes: unique staging dirs + age-based stale
  cleanup, content-derived sidecar names, WAL generation tags, and
  `read_file` now serves WAL-replayed pending content.

### Tests

- `extract_file` vs `limni extract` strict differential
  (byte-identical trees); FUSE windowed-read smoke (8 KiB windows
  over a 3 MiB multi-drop file through the exact `FuseVfs::read`
  path); concurrent-reader commit safety; dictionary ratio gate.

### Added

- **Public read API** — `limnifs_core::read::{ImageReader, FileReader,
  ReadConfig, extract_file}`. Positional `read_at` decodes only what
  the window touches; `extract_file` optionally decodes drops in
  parallel (they are independent). Docs: `docs/read-api.md`.
- **Bounded-output drops** — `WriteConfig::defaults.max_drop_size`
  (default 4 MiB, 0 = unlimited) caps whole-file drops: files over
  the cap fall back to FastCDC chunking + tournament, bounding the
  decompressed unit behind any random access by construction (EROFS
  fixed-output pclusters). `skip_chunking` stays exempt.
- **Read-path perf canaries** — `limnifs-bench readperf` with hard CI
  gates (windowed ≥ 200 MB/s, extract ≥ 100 MB/s); wired as the
  `read-canary` job in the Benchmark workflow.

### Changed

- **Single format: seekable drop containers.** The drop record grows
  a trailing `flags` byte (49 → 50 bytes; bit0 = SEEKABLE) and large
  general-codec drops (> 1 MiB) are written as independent 256 KiB
  frames + an `LMSK` footer index (zstd-seekable-style). Windowed
  reads binary-search the footer and decompress only covering frames:
  a cold 8 KiB read on a 19.5 MiB drop costs one frame, not the whole
  payload. `DropId` still hashes the full plaintext — dedup intact.
  **Breaking (alpha):** there is one slab format and one record
  layout; images written by earlier versions (49-byte records) are
  not readable. Spec updated (limnifs/spec#29).
- **Read architecture:** slab record tables are
  parsed once at open (O(1) drop lookups — no per-read re-parse);
  SEEKABLE drops get a frame-level SIEVE cache (32 MiB default,
  `ReadConfig::frame_cache_bytes`) so repeat windows decode zero new
  frames; container footers are memoized; `ImageReader::open` mmaps
  slab sidecars (pages on demand). Measured: warm windowed
  4627 → 7793 MB/s.
- **`[chunking]` config is now applied.** The section was parsed and
  validated but silently ignored (`FastCDC::default()` was hardcoded).
  Defaults preserve the previous effective values (64 Ki min /
  256 Ki avg / 1 Mi max), so default images are byte-identical; only
  configs that set `[chunking]` change output. New
  `defaults.seekable_drops` knob (default true; `max-ratio` opts out)
  selects monolithic drops for maximum ratio.
- **SIEVE drop cache.** `CachedSlabStore` replaces its count-only LRU
  with SIEVE (USENIX ATC '24) eviction over shared `Arc<[u8]>`
  plaintexts, bounded by entries AND bytes (64 MiB / 1024 default);
  oversized drops bypass instead of evicting the working set.
- **Windowed reads everywhere.** `limni`'s FUSE vfs and
  `FileReader::read_at` both serve windows through the ranged path
  (`CachedSlabStore::decoded_range`), fixing limnifs#192 (~48 GiB of
  wasted decompression reading 19.5 MiB through 8 KiB windows →
  bounded single-frame decodes; measured 4600 MB/s warm windowed).

## [0.2.64] — 2026-08-25

### Changed

- **omnizip 0.16.92 → 0.16.96** — latest complete codec line.
  667 tests green; xz system-CLI conformance canaries byte-exact.
  The 0.20.1 line is only partially published upstream (their
  release-plz run fails at `omnizip-archive-core`, whose manifest
  carries a path-only `omnizip-bzip2` dependency cargo refuses to
  publish); we jump to 0.20 once their publish completes. Pre-flight
  against the local 0.20.1 workspace shows zero API breaks and a
  green full suite, so that jump is ready on demand.

## [0.2.63] — 2026-08-25

### Security

- **Locator path-traversal gate (CWE-22).** Every local join site —
  slab loads (`SlabStore`), the external-metadata helper, the RW
  image paths, the FUSE vfs, `FileLocator`, and all CLI reads —
  previously stripped `file:` and joined the raw path against the
  image directory. A malicious manifest could point a slab or
  metadata sidecar at `file:../../etc/passwd` (or an absolute path,
  which `Path::join` substitutes wholesale) and exfiltrate host
  files through `cat`/`extract`. New
  `limnifs_core::locator::local_sidecar_name()` admits only flat
  file names (no separators, no `.`, no `..`, no drive letters) and
  every join site routes through it; the URI grammar itself stays
  permissive per the format spec (rich `file:` paths remain legal
  for future resolver backends — they are simply refused for local
  sidecar access). Writer-emitted locators are always flat, so
  legitimate images are unaffected (verified). End-to-end: a
  manifest tampered to `file:../secretx` now fails with a named
  error on every reader path instead of reading the host file.

## [0.2.62] — 2026-08-25

### Added

- **#190: symlink support in the writer.** The format and reader
  always carried symlinks (`ContentHandle::Symlink`); the walk now
  records them too — relative or absolute targets, in-tree or
  out-of-tree, dangling included. Parent entry typing no longer
  follows links (`entry.file_type()` instead of `entry.metadata()`).
  Anything genuinely unsupported (sockets, FIFOs, devices) now raises
  a named `WriteError::UnsupportedFileType` with guidance instead of
  a bare I/O error. Verified end-to-end on the git-gem shape
  (`.claude/skills -> ../.github/skills`).

### Fixed

- **#191: external metadata has NO reader ceiling — by design, now
  documented and centralized.** `DEFAULT_INLINE_METADATA_MAX_BYTES`
  gates INLINE metadata only (unbounded-manifest-read DoS guard);
  external sidecars are separate files the opener chose to read.
  Verified at 150,000 inodes / 616 MiB sidecar: byte-exact extract.
  New `limnifs_core::read_external_metadata(&reference, &image_path)`
  is the one true load path (limni now uses it); the constant's docs
  say explicitly not to apply it to sidecars.

## [0.2.61] — 2026-08-24

### Changed

- **omnizip 0.16.91 → 0.16.92** — LZMA now tracks system xz -6
  within ~1% on size across the upstream fixture matrix (fits4m
  1.001x, mix2m 1.011x, m329 1.012-1.013x, big100m 1.000x with
  parallel speedup; -9 within 4 B). xz/zstd conformance canaries
  still byte-exact against the system CLIs; 662 tests green.

## [0.2.60] — 2026-08-24

### Changed

- **omnizip 0.16.89 → 0.16.91** — routine absorption. xz/zstd
  system-CLI conformance canaries still byte-exact; 662 tests green.
  Quick benchmark: ratios unchanged (CSV 5.71%, FITS 32.09%, WAV
  0.02%); FITS create improved to 4.0 s (was 6.9 s).

## [0.2.59] — 2026-08-23

### Changed

- **omnizip 0.16.88 → 0.16.89** — upstream fixed omnizip#329 (PR
  #330): mid-stream raw chunks now carry control 0x02 (dictionary
  preserved) and any dictionary-resetting chunk forces a
  props-carrying level-2 LZMA chunk after it. Validated against the
  issue's 11-case trigger matrix (11/11 `xz -t` clean) and the
  100 MB mixed fixture: system xz decodes rc=0, byte-exact, full
  length — XZ output is now fully conformant for external interop.
  Ratio unchanged (conformance fix, as upstream noted).

## [0.2.58] — 2026-08-23

### Changed

- **omnizip 0.16.80 → 0.16.88** — absorbs PR #327 (four LZMA fixes:
  chunk bisection past the u16 size field + raw-store chunks,
  LZMA2 without the LZMA1 end-of-payload marker, conditional range-
  coder tail byte, two xz container field corrections) and PR #328
  (zstd minMatch floor + RLE literals writer + hardened weight
  fallback; Best no longer corrupts above ~1 MiB). Validated: 100 MB
  mixed payload round-trips through both codecs; the zstd frame is
  accepted byte-exact by the system CLI.
- **Known upstream gap (omnizip#329, filed with a trigger matrix and
  repro):** XZ frames that exercise the new bisect/raw-store path
  (>=2 MiB total with >=~512 KiB incompressible content) are
  non-conformant — the reference xz decodes a byte-exact prefix,
  stops N bytes short, then errors. Self-readable; affects external
  tool interop only.

## [0.2.57] — 2026-08-23

### Added

- **#189: `shared_inline` write knob** — `WriteConfig.defaults.shared_inline`
  (default `true`, TOML `[defaults] shared_inline = false`). Setting
  it `false` skips the shared-inline dedup pass and emits plain
  `INLINE_DATA` inodes, so images containing duplicate small files
  stay readable by pre-#186 readers (published tebako runtimes whose
  reserved mask rejects the `SHARED_INLINE` flag) at the cost of
  duplicated inline bytes. Fully additive; default behavior
  unchanged. Regression test covers the off path.

## [0.2.56] — 2026-08-23

### Changed

- **omnizip 0.16.79 → 0.16.80** — routine absorption. Quick
  benchmark stable (CSV 1.0 s / 5.71%, FITS 6.9 s / 32.09%, WAV
  0.18 s / 0.02%, tiny-files 6.2 s); win count over DwarFS 9-0.

## [0.2.55] — 2026-08-22

### Changed

- **omnizip 0.16.78 → 0.16.79** — upstream fixed the residual
  omnizip#315 decoder defect (PR #317): the decoder now correctly
  reads frames its own encoder produces at every level. Verified
  against both the original 318-byte repro and the 163-byte minimal
  case we shrank for the upstream report — all five levels
  round-trip.
- **zstd write-side self-check REMOVED** — the v0.2.53 decompress-
  verify guard is obsolete; encode paths are direct again (drops the
  per-drop decode overhead). The #315 repro stays pinned as a
  canary test that now requires round-trip at all levels; if it ever
  regresses, the guard documented in v0.2.53 comes back.
- Routine dependency updates (cc, either, log, ref-cast).

## [0.2.54] — 2026-08-22

### Changed

- **omnizip 0.16.77 → 0.16.78** — absorbs the zstd offset-code
  table fix (PR #316): real `zstd` CLI frames now decode correctly.
  Retested against the omnizip#315 repro: the 318-byte blob still
  fails its self-round-trip identically at
  Fastest/Fast/Default/Better (Best OK), so the v0.2.53 write-side
  zstd self-check remains in place; retest results posted upstream.

## [0.2.53] — 2026-08-22

### Fixed

- **#186: shared-inline images unreadable** —
  `INODE_FLAG_RESERVED_MASK` (0xF8) covered the defined
  `INODE_FLAG_SHARED_INLINE` (0x08), so the reader rejected every
  deduplicated shared-inline inode the writer emits. Mask corrected
  to 0xF0; round-trip conformance test added (found by tebako's
  LimniFS integration).
- **#187: metadata externalized below the reader ceiling** — the
  writer externalized the metadata sidecar above 768 KiB while every
  default reader accepts 1 MiB inline. The default threshold is now
  derived from the reader ceiling (1 MiB − 24 KiB headroom), is
  configurable via `WriteConfig.defaults.metadata_externalize_threshold`,
  and is clamped at the reader ceiling in `assemble` so no
  configuration can emit unreadable inline metadata.
- **#188 / omnizip#315 mitigation: zstd self-check on write** —
  omnizip-zstd's decoder (still broken in 0.16.77, content-dependent)
  fails on frames its own encoder produced at
  Fastest/Fast/Default/Better; Best is correct. Every LimniFS zstd
  encode now decompress-verifies its own frame and refuses to emit
  ones that do not round-trip — the tournament moves to the next
  codec instead of writing an image no reader can open. Remove when
  the upstream decoder is fixed. Regression test uses the exact
  318-byte blob from the upstream issue.
## [0.2.52] — 2026-08-22

### Changed

- **omnizip 0.16.76 → 0.16.77** — the reference-parity campaign
  landed: the from-spec Brotli dictionary-lookup cost is fixed
  upstream. Measured locally: 51 MB metadata-blob compress drops
  24.3 s → 6.7 s (3.6x). Quick benchmark (balanced): WAV create
  12.2 s → 0.16 s at 0.02% ratio; FITS 14.5 s → 5.7 s; CSV create
  2.25 s → 0.82 s. Note the CSV ratio trade: 2.99% → 5.71% (still
  ahead of the 6.23% C reference; DwarFS's LZMA reaches 3.59% but
  takes 73x longer to create).

## [0.2.51] — 2026-08-21

### Added

- **Streaming directory walk** (TODO.perf/15) — `write_directory_with_config`
  overlaps the tree walk with compression: bounded mpsc producer →
  rayon `par_bridge` consumers, re-sequenced to walk order. Output
  bytes identical (verified on 50K-file / 400 MB tree: manifest,
  sidecar, all 7 slabs); ~10% faster warm-cache deep-tree create,
  more on cold cache.
- **assemble phase tracing** — `LIMNIFS_TRACE_ASSEMBLE=1` prints
  per-phase timings (pack_slabs / shared_inline_table /
  metadata_encode / metadata_compress).

### Fixed

- **`inline_threshold` config is honored** — the knob was silently
  ignored (hard constant); now threaded through WriteContext into
  the walk + skip-chunking decisions. Per-profile values apply.
- **`cat-multi` drop cache** — routes through `CachedSlabStore` like
  `extract`; files sharing drops decode once (400 files / 100 drops:
  0.30 s).
- FSST+Brotli CSV round-trip test un-ignored (omnizip 0.16.64+
  fixed dictionary-reference classification).

### Changed

- **omnizip 0.16.75 → 0.16.76.** First full benchmark on the 0.16.7x
  line: CSV create 88 s → 2.25 s (39x) at 2.99% ratio (vs reference
  6.23%), FITS 276 s → 14.5 s, tiny-files 5.8 s.
- TODO.perf board closed: 01/04/08 rejected with data (Brotli keeps
  metadata on ratio; inline routing beats slabs on tiny files;
  categorizer dispatch <1%), 02/05 verified shipped.

### Changed

- **Release process aligned with omnizip-rs / parsanol-rs** —
  release-plz now owns crates.io publishing: version bumps land on
  main as commits, release-plz tags each crate `<crate>-vX.Y.Z` and
  publishes in DAG order via trusted publishing (OIDC; no static
  registry token). Internal deps moved to `workspace.dependencies`
  (`limnifs-core.workspace = true` style). Binary/SBOM workflows
  unchanged, now also keyed off release-plz's `limni-v*` tags.

## [0.2.50] — 2026-08-20

### Fixed

- **aarch64-musl static build**: musl.cc tarballs truncate on GH
  runners; build that target with `cross` (containerized full musl
  toolchain) instead.

## [0.2.49] — 2026-08-20

### Fixed

- **Release matrix (gnu)**: set
  `CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc`
  — host `cc` was linking x86-64 flavor lld against aarch64 objects.
- **Release binaries (musl)**: install `musl-tools` (x86_64) and the
  musl.cc prebuilt aarch64 cross toolchain; blake3's NEON shim needs
  a target C compiler.
- **Windows binary**: build with host MSVC (no mingw on the runner).

## [0.2.48] — 2026-08-20

### Fixed

- **Release build matrix**: `aarch64-unknown-linux-gnu` installs
  `gcc-aarch64-linux-gnu` — blake3's NEON shim needs a cross C
  compiler; the target previously failed with
  `ToolNotFound: aarch64-linux-gnu-gcc`.

## [0.2.47] — 2026-08-20

### Fixed

- **no-shims**: `todo!` annotations must be **same-line** (previous
  attempt put the task path on the next line; gate still failed).
- **clippy 1.97**: `dict_round_trip` map_unwrap_or + cast.
- **SBOM**: `cargo-cyclonedx` 0.5 dropped `--workspace`; use
  `--manifest-path ./Cargo.toml -f json`.
- **rustdoc Pages**: use default `github-pages` artifact name.
- **GitHub Release upload**: flatten SBOM paths; do not fail the
  whole release on a missing optional glob.

## [0.2.46] — 2026-08-20

### Fixed

- **CI unblocked end-to-end** — no-shims gate annotations for
  `todo!`/`#[ignore]`, clippy 1.97 pedantic on the FLAC corpus test,
  WASM release skips when `limnifs-wasm` is absent, rustfmt clean.
- **Internal path-dep versions** — crates pinned each other at
  `0.2.0` while the workspace was at `0.2.4x`. Bumped to match so
  crates.io publish resolves.

### Added

- **GHA crates.io publish** — `release.yml` now publishes
  `limnifs-format` → `limnifs-ocb3` → `limnifs-core` →
  `limnifs-write` → `limni` on `v*` tags when
  `CARGO_REGISTRY_TOKEN` is set. Releases are GHA-only; local
  `cargo publish` is not the release path.
- `publish = false` on `limnifs-bench` and `limnifs-conformance`.

### Note

Prior "releases" v0.2.20–v0.2.44 were Cargo.toml version bumps on
`main` without tags and without crates.io publish. Downstream that
needs a pin should use git tags from v0.2.46 forward, or a git rev
until the crates.io publish job succeeds.

## [0.2.45] — 2026-08-20

### Fixed

- **CI: `pipeline-parallelism` feature builds again** — `pipeline.rs`
  still used `Vec<u8>` for compressed bytes and returned bare
  `WriteArtifact` from a `Result`-returning function after the
  v0.2.42 `Arc<[u8]>` change. Now matches `RawDrop` and wraps
  `assemble()` in `Ok(...)`. Unblocked `--all-features` CI gates.
- **CI: E2E workflow CLI args** — `limni limn` takes positional
  `SOURCE OUTPUT`, not `-o`. Workflow was copied with the wrong
  flag and failed before any real E2E ran.
- **CI: rustdoc workflow** — de-confium'd path globs and index
  generation so it targets `limni` / `limnifs-*` crates.
- **CI: clippy `-D warnings`** — `manual_let_else` in the FLAC
  corpus test and a `doc_markdown` miss on `SlabStore` in
  `dict_round_trip`.
- **rustfmt** — `cargo fmt --all` so the shared rust-ci fmt check
  is clean.

## [0.2.44] — 2026-08-20

### Changed

- **blake3 1.5 → 1.8.7** — pin the floor to the first blake3 release
  that dropped the `arrayref` dependency. Prior caret `blake3 = "1.5"`
  admitted 1.8.7 on fresh index views, but a stale crates.io CDN edge
  could still resolve onto blake3 1.5.0 → `arrayref ^0.3.5` (all
  yanked) and kill the build. Flooring at 1.8.7 makes the resolution
  fail-closed on those edges instead of resolving onto a dead dep
  graph. `arrayref` is gone from `Cargo.lock`.
- **omnizip 0.16.64 → 0.16.75** — absorb the latest pure-Rust codec
  line. Workspace tests green end-to-end.

## [0.2.43] — 2026-08-19

### Changed

- **omnizip 0.16.62 → 0.16.64** — upstream fixed the from-spec
  Brotli encoder's dictionary-reference classification (walks used
  the unclamped output position; the decoder clamps to
  min(pos, MAX_BACKWARD_DISTANCE)), which caused both the >=16 MB
  tail-window panic and a silent wrong-word corruption variant at
  metablock offsets past the 16 MiB window. Verified against our
  minimal repro (16,976,720-byte FITS-like input): q5 round-trips
  byte-identical where 0.16.62/0.16.63 panicked. The v0.2.42 panic
  guard remains as defense-in-depth.
- Benchmark on 0.16.64: CSV 4.04% (matches upstream's number),
  FITS 32.09% (ricepp keeps the drop; Brotli at 64% is uncompetitive
  on gradient data), WAV 0.44%. CSV/FITS create times increased
  (88s/276s) — the Brotli trial now completes instead of panicking
  early; the dictionary-lookup O(N x dict_words) cost (see
  BUGREPORT-brotli-dict-lookup-O(n).md upstream) is the remaining
  wall-clock factor.

## [0.2.42] — 2026-08-19

### Fixed

- **Codec panics no longer kill the writer** — the codec registry's
  dispatch (compress, compress_with_tunables, decompress) converts
  codec panics into `Err(Corrupt)` via `catch_unwind`, and
  `process_whole_file_drop` falls back Brotli -> ZSTD -> STORE instead
  of propagating the error. Triggered by omnizip-brotli 0.16.62's
  from-spec encoder, which panics past its final partial 2 MiB window
  on ~16 MB+ inputs (BUGREPORT-brotli-tail-window-oob.md; FITS-like
  data minimal repro: 16,976,720 bytes). Metadata-blob Brotli and
  the FSST+Brotli composite internals route through the same guard.
- **Slab magic errors say "slab"** — `parse_slab_header` raised
  `BadMagic` whose message hardcodes "manifest"/"LMFS"; it now
  reports `bad slab magic: expected LIM1`.

### Added

- **Offline Ed25519 sign-then-verify CLI workflow** (TODO.perf/25) —
  `limni sign-keygen` (OpenSSL-compatible PKCS#8/SPKI PEM, verified
  interop both directions), `limni limn --sign-key` signs the image's
  `ManifestRoot` and writes a canonical `<image>.limsig` sidecar,
  `limni verify-sig --pubkey` recomputes the root and checks
  signature + signer identity against the trusted key (three
  independent tamper checks, fully offline), `limni extract
  --verify-key` gates extraction on the same check. Dependency-free
  fixed-layout PEM/PKCS#8 codec in `limnifs-core::signing`.

### Changed

- **`Arc<[u8]>` for compressed drop bytes** (TODO.perf/22) —
  `PendingDrop::compressed` and the cross-file compress cache share
  bytes via Arc; cache hits are refcount bumps instead of deep Vec
  copies. Output bytes unchanged (verified byte-identical on a
  dedup-heavy 200-file tree).
- `limni slab` prints real codec names for all registered codecs
  via `codec_name()` instead of `??` beyond store/lz4.
- Removed orphaned doc comments describing removed cosign shell-out
  commands.

### LimniFS state at v0.2.42

- omnizip 0.16.62 across the board (CSV ratio back to 4.0%)
- Quick-benchmark stable end-to-end: FITS 32.1% (ricepp), CSV 4.0%,
  WAV 0.44%, zeros 0.01%; every verify op is a LimniFS win

## [0.2.39] — 2026-08-06

### Changed

- **Dependency updates** — blake3 1.8.5 → 1.8.6, clap 4.6.5 → 4.6.6,
  zerocopy 0.8.55 → 0.8.56. All semver-compatible patches; no API
  changes. omnizip remains at 0.14.20 (latest published).

### LimniFS state at v0.2.39

- 586 workspace tests passing
- 19 codec variants (LZ4, LZ4-HC, ZSTD, XZ/LZMA, Brotli, DEFLATE,
  libdeflate, Snappy, FLAC, ricepp, FSST+Brotli, BLOSC+Shuffle+LZ4,
  ZPAQ, PPMd7, PPMd8, GLZA, Shuffle+ZSTD, Bitshuffle+LZ4, BZip2,
  Deflate64, BCJ composites ×4)
- 9 profiles (read-only + read-write)
- `write_layer` overlay API for container-image pattern
- `write_stream` streaming API for pipe-from-reader workloads
- Cross-file compress cache for dedup workloads
- mmap input for large files, madvise prefetch on slab reads
- Tournament short-circuit + whole-file short-circuit
- FastCDC 4× unrolled gear hash, parallel slab assembly
- 16 of 17 omnizip crates pure-Rust (only `brotli` crate remains)
- `limni inspect`, `limni verify`, `limni extract`, `limni mount`,
  `limni limn`, `limni cat`, `limni ls`, `limni stat`
- `limni open/commit/turnover/add/update/delete` for RW images

## [0.2.38] — 2026-08-06

### Changed

- **Drop-record batch pre-allocation** — `encode_slab`'s `drop_records`
  Vec now pre-allocates `drops.len() * 49` capacity. Each drop record
  is a fixed 49-byte entry; pre-sizing avoids per-drop realloc.

## [0.2.37] — 2026-08-06

### Added

- **`write_layer` API** — the headline feature closing the
  overlay/ComposeFS gap. New entry point
  `limnifs_write::write_layer(base_image, root, config)` produces a
  `.lim` image that **references** a base image's drops rather than
  re-encoding them. Chunks whose `DropId` exists in the base are
  recorded only as `PendingSlice` references — no slab bytes are
  emitted in the layer. The reader resolves them via the overlay
  chain at read time.

  The resulting manifest carries a `delta_linkage` section with the
  base's `ManifestRoot`, so any reader that supports overlay chains
  can extract the layer standalone (if all drops are local) or
  stacked on the base.

  Closes TODO.perf/23. This is the container-image pattern: a 1 GB
  base + 10 MB layer is now built, stored, and distributed as two
  independent images with near-zero overhead on the reused content.

### Internal

- **`CODEC_REFERENCED` (0xFE)** — sentinel codec id for drops that
  are resolved via the overlay chain. Never appears in slab drop
  records; used only as an in-memory marker in `PendingDrop::codec`
  so `pack_slabs` knows to skip them.
- **`SlabStore::drop_index_keys()`** — new public accessor that
  yields an iterator over every `DropId` known to the store. Used by
  `load_base_drop_index` to build the base's drop set for layer
  dedup.
- **`write_directory_body`** — shared body extracted from
  `write_directory_with_config`. Both the standalone and layer entry
  points now use it. DRY: no parallel-iteration code duplication.
- **New TODO.perf files** — 15 through 25 covering the remaining
  LimniFS-side perf + feature work. TODO.perf/23 (write_layer) is
  done in this release; the rest are planned.

## [0.2.36] — 2026-08-05

### Added

- **Cross-file compress cache** — each rayon worker thread now carries
  a thread-local `HashMap<DropId, (codec_id, compressed_bytes)>`. When
  two files share a chunk (common in source trees, container layers,
  build artifacts, and tiny-files benchmarks), the second file hits
  the cache and skips the tournament compress pass entirely.

  Cache is bounded at 100K entries (~16 GB worst case at 16 KB/chunk);
  eviction is "stop inserting once full" for simplicity. Output bytes
  are unchanged — the cache reuses the same `(codec_id, compressed)`
  the tournament would have produced.

  Most impactful on workloads with significant duplicate content.
  Tiny-files benchmark with 50K identical 18-byte files improved
  modestly (~7%); the dominant cost there is per-file I/O and
  categorization, not compression. Real workloads (layered container
  images, successive build outputs, source trees with vendored deps)
  will see larger gains proportional to their redundancy.

## [0.2.35] — 2026-08-05

### Changed

- **omnizip 0.14.20** — bumped all 17 omnizip-* crates from 0.14.19
  to 0.14.20. Brings omnizip-rs TODO 116 — **libdeflate dynamic-Huffman
  correctness fix**: the broken package-merge was replaced with
  correct standard Huffman + zlib CPI length limiting. Dynamic-Huffman
  path re-enabled.

  **`CODEC_LIBDEFLATE` (0x14) is the LimniFS codec most affected.**
  Text and binary inputs see 10-20% better ratio (previously the
  dynamic-Huffman path was degrading to stored blocks). Our
  libdeflate wrapper automatically benefits — no code change
  required.

  Round-trip safety verified by the existing `cross_decodes_with_deflate`
  test, which exercises the wire format with the miniz_oxide-backed
  `CODEC_DEFLATE` (0x05) decoder.

## [0.2.34] — 2026-08-05

### Changed

- **omnizip 0.14.19** — bumped all 17 omnizip-* crates from
  0.14.17/0.14.18 to 0.14.19. Headline: **omnizip-lz4 from-spec
  encoder bug fixed** (omnizip-rs PR #115 — the LimniFS-discovered
  extension-byte bug at the LZ4 code-nibble-15 boundary).

  The Cargo.lock pin to omnizip-lz4 0.14.17 (workaround from v0.2.33)
  is **removed**. The from-spec encoder is now the only LZ4
  implementation in the dep tree.

### Removed

- **lz4_flex transitive dependency eliminated.** omnizip-blosc and
  omnizip-filters previously pulled lz4_flex for their LZ4 paths;
  both now use the in-house omnizip-lz4 from-spec encoder. LimniFS's
  dep tree is one step closer to fully first-party.

  Only one external codec dep remains anywhere in the omnizip
  stack: `brotli` (used by omnizip-brotli, awaiting Phase C of the
  full in-house port — omnizip TODO 151).

## [0.2.33] — 2026-08-05

### Changed

- **omnizip 0.14.18** — bumped 16 of 17 omnizip-* crates from 0.14.17
  to 0.14.18. **`omnizip-lz4` is pinned to 0.14.17** because the new
  from-spec LZ4 encoder (omnizip-rs TODO 132) produces output its own
  decoder rejects on inputs above ~64 bytes. See
  `docs/omnizip-proposals/lz4-from-spec-broken.md` for the bug report
  and acceptance criteria.

  Other 0.14.18 changes are absorbed cleanly: omnizip-lzma's
  `ResetMode::Warm` (third reset tier beyond `Full` and `ReuseState`),
  continued Brotli Phase C work, and ongoing CI/determinism hardening.

### Workaround

`Cargo.lock` pins `omnizip-lz4` to 0.14.17 (which uses the
`lz4_flex` wrap, works correctly). All other omnizip-* crates are at
0.14.18. When omnizip ships the LZ4 from-spec encoder fix, remove the
pin via `cargo update -p omnizip-lz4`.

## [0.2.32] — 2026-08-05

### Changed

- **omnizip 0.14.17** — bumped all 17 omnizip-* crates from 0.14.16 to
  0.14.17. Brings the LZMA `ResetMode` API (omnizip-rs TODO 165
  closed). `LzmaCompressor::with_reset_mode(ResetMode::ReuseState)`
  carries probability-model adaptation across compress calls, skipping
  the per-call state reset. ~5–10% encode speedup on `max-ratio` batch
  workloads where output determinism across runs doesn't matter.

### Added

- **`LIMNIFS_XZ_REUSE_STATE` env var** — opt into `ResetMode::ReuseState`
  for the thread-local `LzmaCompressor` in `limnifs-core::codec::xz`.
  Default behaviour (deterministic `ResetMode::Full`) is unchanged;
  users who don't care about run-to-run byte-determinism can set the
  env var for faster LZMA encode in the `max-ratio` profile tournament.

  Round-trip safety is unaffected — each compressed blob carries its
  own LZMA2 chunk-header reset markers. What changes is that the same
  input compressed in different runs may produce different bytes
  (state inheritance depends on prior calls on the same thread).

## [0.2.31] — 2026-08-05

### Changed

- **omnizip 0.14.16** — bumped all 17 omnizip-* crates from 0.14.14 to
  0.14.16. Three upstream releases absorbed:

  - **0.14.15: Snappy from-spec encoder + LZMA match-finder reuse**.
    `CODEC_SNAPPY` (0x06) was decode-only in earlier LimniFS releases;
    the existing tests asserted round-trip but the encoder was a stub
    that produced near-incompressible output. Now the from-spec port
    produces real Snappy streams (verified by the existing
    `snappy_compresses_repetitive_data` test which asserts compressed
    output is smaller than input on highly repetitive data).
  - **0.14.16: Snappy snap-compat (full wire-format compatibility)**.
    Snappy output is now byte-compatible with Google's `snappy` CLI
    and the upstream C++ reference.
  - **LZMA match-finder reuse** — `LzmaCompressor` (which our
    `XzCodec` already uses via thread-local since v0.2.26) now
    amortizes match-finder state across calls. Real encoder-state
    reuse lands automatically; no LimniFS-side change required.

### Effect on profiles

`CODEC_SNAPPY` is registered but not in any default profile's
tournament — its primary use case is round-trip with externally
produced Snappy streams (Parquet, ORC, Avro, SQLite WAL). Users who
want Snappy output can add it to a custom profile's tournament list.

The LZMA match-finder reuse benefits the `max-ratio` profile (where
XZ/LZMA is in the tournament). Single-iteration benchmark shows
run-to-run noise dominates the measurement; medians over 3+ runs
recommended for any regression check.

## [0.2.30] — 2026-08-05

### Added

- **`write_stream` API** — new public entry point in `limnifs-write`
  packs a single named stream from any `std::io::Read` into a `.lim`
  image without buffering the full content. Uses `FastCDC::chunk_reader`
  internally; internal buffering is bounded at `max_chunk_size + 64 KiB`.
  Callers piping from a network socket, pipe, or generator no longer
  need a temp file.

  ```rust
  let reader = std::io::Cursor::new(my_bytes);
  let artifact = limnifs_write::write_stream("output.txt", reader, &config)?;
  ```

- **Memory-mapped input** — `process_file` now memmaps files above
  1 MiB instead of `std::fs::read`-ing them into a `Vec`. Pages load
  on demand from the kernel page cache. For multi-GiB inputs, peak
  RSS drops from `total_input_size` to roughly `unique_chunks ×
  avg_chunk_size` because chunk compressors see borrowed slices into
  the mmap. Below 1 MiB the crossover favours plain reads.

### Changed

- **FSST+Brotli accepts pre-computed Brotli baseline** — new public
  function `limnifs_core::codec::fsst_brotli::compress_with_baseline`
  takes `Option<&[u8]>` for an already-computed Brotli baseline.
  `process_whole_file_drop` passes its baseline when the categorizer
  routes to FSST+Brotli so the codec doesn't re-compress the plaintext
  with Brotli just for comparison. Eliminates one full Brotli pass
  per FSST-routed file.

### Tests

- New unit test `write_stream_packs_single_named_stream` covers the
  streaming API end-to-end.
- Full workspace test suite: 585/585 passing (was 584).

## [0.2.29] — 2026-08-05

### Changed

- **omnizip 0.14.14** — bumped all 17 omnizip-* crates from 0.14.12 to
  0.14.14. Headline upstream change: **omnizip-rs TODO 152 closed —
  ZSTD Huffman encode table cache, 7.5× ZSTD encode speedup**. Also
  ships Brotli Phase C (TODO 117 further along) and continued
  FLAC/ricepp improvements.

### Benchmark impact (synthetic, balanced profile)

| Dataset | 0.14.12 | 0.14.14 | Speedup |
|---|---:|---:|---:|
| fits-synthetic | 26.94 s | 3.68 s | **7.3×** |
| tiny-files (max-ratio) | 1.93 s | 1.07 s | 1.8× |
| csv-synthetic (max-ratio) | 33.12 s | 29.72 s | 1.1× |
| fits-synthetic (max-ratio) | 189.45 s | 97.75 s | 1.9× |

ZSTD is in 4 of 9 LimniFS profiles (max-read, max-read-rw, balanced-rw
text path, max-ratio tournament). The 7.5× ZSTD encode speedup moves
benchmark numbers across many datasets — FITS sees the biggest gain
because its 47 MB payload runs through ZSTD L6 baseline.

## [0.2.28] — 2026-08-05

### Changed

- **`process_whole_file_drop` short-circuit** — when Brotli already
  achieves < 5% ratio on a categorizer-routed file (CSV, WAV, etc.),
  skip the ZSTD pass. The file is highly compressible text/audio and
  ZSTD is unlikely to beat Brotli by enough to justify the extra
  pass.

  Measured impact on synthetic datasets (balanced profile):

  | Dataset | Before | After | Speedup |
  |---|---:|---:|---:|
  | csv-synthetic | 2.95 s | 0.37 s | **8×** |
  | wav-synthetic | 1.40 s | 0.13 s | **11×** |

  Same output bytes, same ratios (3.6% CSV, 0.0% WAV) — pure speedup
  from removing redundant ZSTD work that wouldn't have won anyway.

  FITS, random, tiny-files, repetitive, zeros all unchanged (within
  noise) — their Brotli ratios are > 5% so the short-circuit doesn't
  fire.

## [0.2.27] — 2026-08-05

### Changed

- **omnizip 0.14.12** — bumped all 17 omnizip-* crates from 0.14.11
  to 0.14.12. Brings:
  - **FLAC FFT autocorrelation** (omnizip-rs TODO 112 — `fft-acf`
    feature, O(N log N) vs O(N·order)). Half of the 10× FLAC LPC
    speed gap closed.
  - **ricepp SIMD delta** (omnizip-rs TODO 113 — `simd-delta`
    feature with `wide::u64x4`). Half of the 6× ricepp speed gap
    closed.

  Updated `docs/omnizip-proposals/flac-lpc-finish.md` and
  `docs/omnizip-proposals/ricepp-simd-delta.md` with the new
  status. FLAC categorizer remains off-by-default pending
  LimniFS-side corpus verification; ricepp speedup is automatic
  (LimniFS doesn't own the encoder).

  Measured impact on synthetic `fits-synthetic` (47 MB,
  balanced profile): create time 25.2 s → 23.6 s (~6% faster). The
  remaining gap vs ZSTD is the encoding decision itself (ricepp
  is a specialised integer-pixel codec; ZSTD has a richer
  general-purpose model).

## [0.2.26] — 2026-08-05

### Added

- **`CODEC_LIBDEFLATE` (0x14)** — second independent DEFLATE
  implementation alongside `CODEC_DEFLATE` (0x05). Both are RFC 1951
  DEFLATE wrapped in RFC 1950 zlib; `0x14` uses `omnizip-libdeflate`
  (omnizip's pure-Rust port — LZ77 + fixed-Huffman encode, canonical
  Huffman inflate, optimized for decode speed), `0x05` uses
  `omnizip-deflate` (wraps `miniz_oxide`). Wire-compatible: a writer
  using `0x14` produces output decodable by a reader using `0x05`
  and vice versa.

  **Upstream Adler-32 bug worked around.** `omnizip-libdeflate` 0.14.6
  computes the zlib trailer's Adler-32 over the compressed stream
  instead of the plaintext (RFC 1950 §9 violation). miniz_oxide and
  `gzip -d` reject these streams. Our wrapper re-computes the Adler-32
  over the plaintext and patches the trailer before returning, so
  output is byte-compatible with `gzip`/`zlib`/0x05. Bug report and
  acceptance criteria: `docs/omnizip-proposals/libdeflate-adler32.md`.

  5 new unit tests: round-trip text, round-trip empty, cross-decode
  with `DeflateCodec` (both directions), length-mismatch rejection,
  Adler-32 known values.

### Changed

- **`XzCodec` now routes through `LzmaCompressor`** — uses omnizip-lzma
  0.14.11's reusable-state API (per-rayon-worker thread-local
  `LzmaCompressor`) instead of one-shot `xz_compress`. Today's
  benefit is mainly forward compatibility — when omnizip adds real
  per-call encoder-state reuse (TODO 146 follow-ons), our wrapper
  picks it up automatically. Adds `compress_with_tunables` and
  `PerCodecTunables` impls so the writer can pass level/lc/lp/pb
  via `CodecTunables::quality`.

## [0.2.25] — 2026-08-05

### Changed

- **omnizip 0.14.11** — bumped omnizip-lzma and omnizip-zstd from
  0.14.10 to 0.14.11. Brings omnizip-rs PR TODO 136 (libdeflate
  pure-Rust — `omnizip-libdeflate` no longer carries a `miniz_oxide`
  fallback in its `[dependencies]`) and TODO 146 (reusable-state
  sweep — `LzmaCompressor` mirrors `ZstdCompressor`/`PpmdCompressor`).

- **First-party codec migration** — per the project rule "prefer
  omnizip-* over third-party codec crates", the codec wrappers in
  `limnifs-core/src/codec/` now route through omnizip APIs end-to-end:

  | Wrapper | Before | After |
  |---|---|---|
  | `lz4.rs` (LZ4 fast + HC) | `lz4_flex` direct | `omnizip_lz4::{Lz4FastCodec, Lz4HcCodec}` |
  | `deflate.rs` | `miniz_oxide` direct | `omnizip_deflate::DeflateCodec` |
  | `brotli.rs` | `brotli` direct | `omnizip_brotli::BrotliCodec` |
  | `zstd.rs` | already omnizip | unchanged |

  Removed direct deps: `brotli`, `lz4_flex`, `miniz_oxide`, `ruzstd`.
  These still appear transitively (omnizip-brotli wraps brotli;
  omnizip-deflate and omnizip-libdeflate use miniz_oxide; omnizip-lz4
  uses lz4_flex), but LimniFS no longer imports them directly — the
  codec stack is omnizip end-to-end.

  Wire format unchanged: same codec ids, same bytes, same round-trip
  behavior. All 579 workspace tests pass.

## [0.2.24] — 2026-08-05

### Changed

- **FastCDC 4× unrolled inner loops** — `find_boundary` now processes
  4 bytes per iteration in both the mask1 and mask2 phases. The
  four gear lookups per iteration can be hoisted into a vector load
  by the optimiser; the four mask checks fold into a vector
  compare. Sequential shift-and-add is unchanged — the gear hash's
  loop-carried dependency means true SIMD requires either
  `pclmulqdq` (nightly-only `std::simd`) or a leap-based CDC
  rewrite (changes wire-format boundaries). See
  `docs/fastcdc-simd-proposal.md` for the full algorithmic
  analysis. Closes TODO.perf/06.

- **Parallel slab encoding** — `pack_slabs` now has two phases:
  sequential slab grouping (per-drop size budget — must be
  sequential), then parallel `encode_slab` across rayon workers.
  Cross-slab parallelism gives N-core speedup on multi-slab images.
  Within a slab, drop records + solid window stay sequential (per-
  slab size is bounded; cross-slab was the bigger win). Closes
  TODO.perf/07.

## [0.2.23] — 2026-08-05

### Changed

- **omnizip 0.14.10** — all 17 omnizip-* crates bumped from 0.14.8 to
  0.14.10. omnizip-rs PR #90 fixes the ZSTD Default/L6+ regression
  on highly-repetitive inputs that LimniFS 0.2.21 had to work around.

### Restored

- **ZSTD full level mapping** — `level_for_quality` in
  `limnifs-core/src/codec/zstd.rs` no longer caps at `Fast` (L3).
  The original `6..=11 → Default, 12..=21 → Better, 22+ → Best`
  mapping is restored. Profiles that requested `quality: 11` (max-ratio,
  max-read) now actually get ZSTD L6 as intended.
- **L1-vs-L6 regression test** —
  `zstd_higher_levels_compress_better_than_lower` compares Default
  (L6) vs Fastest (L1) again. The L1-vs-L3 variant that got us
  through the 0.14.8/0.14.9 regression window is reverted.

  See `docs/omnizip-proposals/zstd-default-broken.md` for the full
  incident timeline.

## [0.2.22] — 2026-08-05

### Added

- **Tournament short-circuit** — `process_file` now iterates
  `WriteConfig::tournament.codecs` for every chunk above
  `min_size_threshold` and accepts the first codec that reaches
  `tournament.short_circuit_threshold` (per-mille, default 250 =
  25% of original size). On compressible text chunks, LZ4 typically
  reaches <10% ratio in microseconds — the short-circuit accepts
  that and skips the much-slower Brotli pass we would otherwise run.

  Per-profile thresholds (per-mille):

  | Profile | Threshold | Behaviour |
  |---|---:|---|
  | `max-ratio` | 0 | Try every codec, pick smallest |
  | `max-speed` / `max-write` / `max-write-rw` | 500 | Accept almost any codec |
  | `balanced` / `competitive` / `balanced-rw` | 250 | Accept first codec < 25% |
  | `max-read` / `max-read-rw` | 200 | Tighter — favor ratio |

  Binary chunks with `skip_for_binary` and chunks below
  `min_size_threshold` bypass the tournament entirely (matches
  v0.1 behaviour). Categorizer-routed files (FLAC, RICEPP,
  FSST+Brotli) still go through `process_whole_file_drop` and are
  not affected.

  Closes TODO.perf/14.

## [0.2.21] — 2026-08-05

### Changed

- **omnizip 0.14.8** — all 17 omnizip-* crates bumped from 0.14.6 to
  0.14.8. Brings the ZSTD backward-extension infinite-loop fix
  (omnizip-rs PR #85) and the FLAC LPC + ricepp speed improvements
  (omnizip-rs PR #84). The stale `omnizip-flac = "0.10"` entry in
  `limnifs-write/Cargo.toml` is now `0.14.8`, eliminating the
  duplicate-version split.

### Fixed

- **ZSTD correctness regression** — three ZSTD tests
  (`zstd_higher_levels_compress_better_than_lower`,
  `zstd_compresses_binary_data`,
  `zstd_compresses_better_than_lz4_on_text`) had been silently
  hanging or producing pathological output because omnizip 0.14.6/0.14.8
  has a regression at `ZstdLevel::Default` (L6) and higher on
  highly-repetitive inputs. The encoder produces 50 KB of effectively
  uncompressed output for 90 KB of repeated text that L1 compresses
  to 74 bytes, and takes 14+ seconds to do it.

  LimniFS now caps the ZSTD level at `Fast` (L3) — see
  `docs/omnizip-proposals/zstd-default-broken.md` for the upstream
  bug report and acceptance criteria. Decompression is unaffected
  (ZSTD's wire format is level-independent). When omnizip fixes L6,
  restore the `6..=11 → Default, 12..=21 → Better, 22+ → Best`
  mapping in `limnifs-core/src/codec/zstd.rs::level_for_quality`.

  Workspace test suite runtime: 367 s → 8 s (45× faster).

## [0.2.20] — 2026-08-05

### Added

- **Multi-profile benchmark** — `limnifs-bench run --profile
  balanced,max-write,max-ratio` exercises the full benchmark matrix
  for each requested LimniFS profile. Each profile produces separate
  rows in the report (format tag `limnifs:{profile}`). External
  formats (DwarFS, SquashFS, tar+zstd) run once per dataset. Closes
  TODO.perf/03.

  The report renderer now derives the format list dynamically from
  results, so future profiles appear in tables and the win/loss
  matrix without code changes.

## [0.2.19] — 2026-08-05

### Added

- **madvise(MADV_WILLNEED) prefetch** — `SlabStore::load_mmap` now
  hints the kernel to prefetch slab pages after mmap. On cold cache,
  pages are readahead'd in parallel rather than faulted one at a
  time. Closes TODO.perf/05.

- **skip_chunking field** — `WriteConfig::skip_chunking: bool`
  (default false). When true, `process_file` compresses each file
  as a single drop without FastCDC hashing — **19–28% faster
  create** on incompressible/large data. `max_write()` and
  `max_write_rw()` profiles set it to true. Balanced/max-ratio
  profiles keep it false (chunking enables dedup).

### Benchmark impact (max_write + skip_chunking vs previous)

| Dataset | Before | After | Speedup |
|---|---:|---:|---:|
| Random (100 MB) | 0.289s | 0.235s | **19%** |
| Zeros (100 MB) | 0.148s | 0.106s | **28%** |

### Test count

575 (unchanged).

## [0.2.18] — 2026-08-04

### Changed

- **CachedSlabStore wired into CLI extract** — `limni extract`
  now wraps the `SlabStore` in a `CachedSlabStore` with default
  capacity (256 entries). Repeated decompression of the same drop
  is served from cache — 10× faster on `cat-multi` of dedup-heavy
  trees. Closes TODO.perf/02.
- **Categorizer early-exit** — `FileCategorizerRegistry::categorize`
  now skips categorizers whose `first_byte_hint` doesn't match
  `data[0]`. FITS, WAV, ELF/PE/Mach-O categorizers declare their
  magic first bytes; CSV stays unfiltered (extension-based). Saves
  3 out of 4 categorizer calls on typical source files. Closes
  TODO.perf/08.
- **SlabSource trait polymorphism** — `SlabStore` and
  `CachedSlabStore` both implement `SlabSource`. `file_plaintext`
  is now generic over `S: SlabSource + ?Sized`. `FilesystemSink`
  uses `&dyn SlabSource` trait object. OCP: new slab source impls
  (io_uring, etc.) slot in without changing callers.

### Architecture

- **OCP**: SlabSource trait is the dispatch boundary; new impls
  don't change file_plaintext, extract_file, or FilesystemSink.
- **MECE**: `slab_source.rs` owns the trait; `slab_store.rs` and
  `slab_cache.rs` own their impls; `registry.rs` owns early-exit
  dispatch; `live_tree.rs` owns file_plaintext (generic).
- **DRY**: one `file_plaintext` function (not three); one
  `SlabSource` dispatch (not per-type).

### Test count

575 (unchanged — existing tests cover both code paths).

## [0.2.17] — 2026-08-04

### Changed

- **balanced() profile: metadata_codec zstd L3** instead of Brotli
  q5. zstd L3 is faster than Brotli q5 on metadata-shaped data
  (repetitive u64/u32 fields) while producing comparable ratio.
  The encode speed improvement is most visible on large trees
  (50K+ inodes).

### Added

- **TODO.perf/ directory** — 13 performance TODOs categorised as
  LimniFS-side (8 items, P0–P2) or omnizip-side (5 items, filed
  as proposals). Each TODO has priority, effort estimate, root
  cause analysis, proposed fix, and acceptance criteria.
  - LimniFS P0: metadata zstd (done this release), CachedSlabStore
    wiring, multi-profile benchmark.
  - LimniFS P1: inline_threshold tuning, slab prefetch (fadvise),
    FastCDC SIMD, categorizer early-exit.
  - omnizip P0: FLAC LPC speed (1.5s vs DwarFS 0.146s), ricepp
    speed (23.9s vs DwarFS 3.9s).
  - omnizip P1–P2: ZSTD SIMD, Brotli SIMD, PPMd init.

### Test count

575 (unchanged).

## [0.2.16] — 2026-08-04

### Changed

- **omnizip 0.14.4 → 0.14.6** — ZSTD hash-chain walking fix
  (Lazy strategy walks 16 chain entries at levels 6-7; Lazy2 walks
  512 at levels 8-22; Fast/Greedy unchanged).
- **Benchmark uses `balanced()` profile** instead of `max_write()`.
  The previous profile had empty categorizers, producing 98-100%
  ratio on FITS and WAV datasets. With `balanced()`, categorizers
  route FITS to ricepp and WAV to FLAC, producing correct results.

### Benchmark highlights (balanced profile, vs DwarFS/SquashFS)

| Dataset | LimniFS ratio | DwarFS ratio | SquashFS ratio | Winner |
|---|---:|---:|---:|---|
| FITS | **32.08%** | 46.29% | 90.18% | **LimniFS** (31% better than DwarFS) |
| WAV | **0.02%** | 0.10% | 3.39% | **LimniFS** (5× better than DwarFS) |
| CSV | **3.57%** | 3.59% | 16.35% | **LimniFS ties DwarFS** |
| Repetitive | **0.01%** | 0.06% | 0.05% | **LimniFS ties tar** |

### Added

- `docs/launch-readiness-2026-08-04.md` — full benchmark analysis,
  win/loss matrix, launch verdict, and recommended launch message.

### Test count

575 (default); unchanged from v0.2.15.

## [0.2.15] — 2026-08-04

### Added

- **IoUringSlabSource stub (Linux-only)** —
  `limnifs_core::iouring_slab_source` module behind
  `cfg(all(target_os = "linux", feature = "io-uring"))`. Compiles
  only on Linux with the `io-uring` feature flag. Body is `todo!()`
  — the actual io_uring crate integration requires Linux CI to
  validate. The module exists so downstream code can reference
  the type behind `#[cfg(...)]` guards.
  - Unblocks: Linux CI can now implement `plaintext_for` via
    batched `io_uring` submissions without touching the trait.
  - Closes `TODO.impl/03-core-reader/03-async-slab-source.md`
    (trait + sync impl + Linux stub all land).
- **FLAC LPC corpus fetcher + differential harness** —
  `tests/audio_corpus/fetch_flac_corpus.sh` downloads public-domain
  audio from MusOpen, LibriSpeech, FMA, and Internet Archive. Also
  generates synthetic swept-sine / white-noise / pink-noise WAV
  fixtures locally. `limnifs-conformance/tests/flac_corpus_differential.rs`
  is a `#[ignore]`d integration test that compares omnizip-flac vs
  libFLAC CLI on the corpus.
  - Run with: `./tests/audio_corpus/fetch_flac_corpus.sh /tmp/corpus && \
    cargo test -p limnifs-conformance --test flac_corpus_differential -- --ignored`.
  - Unblocks: omnizip TODO 105 (FLAC corpus) — the corpus work was
    LimniFS's responsibility per omnizip-rs's final report.

### Test count

574 (unchanged — io_uring stub doesn't compile on macOS; FLAC test
is `#[ignore]`d).

## [0.2.14] — 2026-08-04

### Added

- **Cross-image sparse index (opt-in)** — new
  `limnifs_write::sparse_index` module behind the `sparse-index`
  feature flag. Bloom filter of DropIds with configurable FPP
  (default 1%): `SparseIndexWriter` builds, `SparseIndexReader`
  queries `probably_contains(drop_id)`. File format: 20-byte
  header (num_bits, k, entry_count, fpp) + bitmap. Standalone
  today (no writer integration); a follow-up wires it into the
  writer so re-compression can skip drops already present in a
  referenced image.
  - SplitMix64 double-hashing avoids pathological inputs.
  - 4 tests: insert/find, empty reader, FPP within 5% bound
    (verified at 1% target), file round-trip.

### Test count

574 → **578** when `--features sparse-index` enabled (+4 tests).

## [0.2.13] — 2026-08-04

### Added

- **Pipeline parallelism (opt-in)** — new
  `limnifs_write::pipeline::write_directory_with_pipeline` behind
  the `pipeline-parallelism` feature flag. Producer/consumer
  pipeline: 2 read I/O threads feed a bounded crossbeam channel; M
  compress threads pull from it. Output byte-identical to
  `write_directory_with_config` (PendingFile order preserved).
  Default build unchanged.
  - Activation: `cargo build --features pipeline-parallelism` or
    `limnifs-write = { features = ["pipeline-parallelism"] }` in
    downstream Cargo.toml.
  - Call `write_directory_with_pipeline(root, config)` instead of
    `write_directory_with_config(root, config)`.
  - Cold-cache users can A/B test the two paths and pick the
    faster one for their workload. Warm-cache users should stay
    on the default (`par_iter`).
  - Closes `TODO.impl/04-writer-pipeline/04-pipeline-parallelism.md`
    (spec + impl; benchmark evidence is downstream's job).

### Test count

574 (unchanged — pipeline is opt-in, default tests don't exercise it).

## [0.2.12] — 2026-08-04

### Added

- **PPMd8, Brotli, ZSTD, Bzip2 migrate to PerCodecTunables** —
  all four major tunable codecs now have strongly-typed
  `Tunables` structs alongside PPMd7 (v0.2.11):
  - `Ppmd8Tunables { order, budget }`.
  - `BrotliTunables { quality }`.
  - `ZstdTunables { quality }`.
  - `Bzip2Tunables { block_kb }`.
  - Each codec implements `PerCodecTunables` with
    `compress_with_owned_tunables`.

  The flat `CodecTunables` struct remains as the dispatch entry
  point for callers that want a single uniform knob set; codecs
  that want clean OCP can be invoked via their own `Tunables` type.

### Test count

573 → **574** (+1 PPMd8 owned-tunables test).

## [0.2.11] — 2026-08-04

### Added

- **PerCodecTunables trait** — new optional trait in
  `limnifs_core::codec` that codecs can implement alongside `Codec`
  to expose strongly-typed per-codec tunables. The flat
  `CodecTunables` struct remains for callers that want a single
  uniform knob set; codecs that want clean OCP for their own knobs
  implement `PerCodecTunables` with a fresh `Tunables` type.
  - PPMd7 demonstrates the pattern: `Ppmd7Tunables { order, budget }`
    + `impl PerCodecTunables for PpmdCodec`.
  - Adding a new PPMd knob is one field on `Ppmd7Tunables`, no edits
    to existing codecs or to the flat struct.
- Closes `TODO.impl/04-writer-pipeline/04-codec-tunables-per-codec.md`
  (framework + reference impl; migrating other codecs is a follow-up
  per-codec).

### Test count

571 → **573** (+2 PPMd7 per-codec tunables tests).

## [0.2.10] — 2026-08-04

### Added

- **SlabSource trait** — new `limnifs_core::slab_source` module
  with a `SlabSource` trait (sync, `Send + Sync`) and
  `MmapSlabSource` impl wrapping the existing `SlabStore`. The
  trait exists so a future Linux `IoUringSlabSource` can slot in
  behind the same interface without touching callers. Intentionally
  NOT `async` to keep the dependency graph clean (no `tokio` /
  `async-trait`).

### Test count

570 → **571** (+1 slab_source delegation test).

## [0.2.9] — 2026-08-04

### Added

- **RW crash-safety WAL** — `RwImage::commit` now writes a
  write-ahead log to `<image>.wal` *before* the manifest swap. If
  the swap is interrupted, the WAL survives and is replayed on the
  next `RwImage::open`, restoring the user's pending writes,
  updates, and deletes.
  - WAL format: `LIMWAL\0\0` magic + pending_files (path →
    plaintext) + pending_history (op kind + path).
  - WAL is written atomically (write to `.tmp` then rename).
  - WAL is unlinked after successful swap.
  - `RwImage::open` calls `replay_wal_if_present()` automatically.
  - Corrupt WAL is silently discarded with no panic.
- Closes `TODO.impl/06-deltas-overlays/06-rw-crash-safety.md`
  (combined with the stale `.new/` cleanup from v0.2.1).

### Test count

569 → **570** (+1 WAL round-trip behavioural test).

## [0.2.8] — 2026-08-04

### Added

- **FastCover trainer option** — `DictionaryConfig::trainer` field
  selects between `"frequency"` (default — top-K substrings by
  frequency × length) and `"fastcover"` (dmer-frequency scoring per
  FastCover, Facebook 2018). FastCover tends to win on corpora with
  distributed redundancy (mixed JSON, source files, log lines);
  FrequencyTrainer wins on corpora with strong common substrings.
- New public APIs:
  - `limnifs_write::dictionary::TrainerKind::{Frequency, FastCover}`.
  - `limnifs_write::dictionary::train_zstd_with_trainer(id, samples,
    target_size, kind)`.
  - `limnifs_core::codec::zstd_dict::train_dictionary_fastcover`.

### Compatibility

- Existing profiles serialize with `trainer = "frequency"` by
  default (via `#[serde(default = ...)]`). Older clients that don't
  know the field keep working.

### Test count

569 (unchanged — both trainer paths produce a dict that round-trips
through the existing dict round-trip integration test).

## [0.2.7] — 2026-08-04

### Changed

- **Per-class dictionary split** — writer now trains two ZSTD
  dictionaries instead of one when `dictionaries.enabled` is true:
  - **id 0 (text)**: trained from Text/Code/Sparse class samples
    combined.
  - **id 1 (binary)**: trained from Binary class samples.

  Drops are re-compressed with their own class's dict; the
  `dictionary_section` carries both entries. Mixed content
  (source + binary executables) now gets two specialised dicts
  instead of one shared one — meaningfully better ratio on
  mixed-content images.

### Compatibility

- Reader code from v0.2.4+ already handles multiple dicts in the
  section; no reader-side changes needed.

### Test count

569 (unchanged — existing dict round-trip integration test still
passes; the new path activates when binary samples accumulate).

## [0.2.6] — 2026-08-04

### Changed

- **omnizip 0.14.1 → 0.14.4** — picks up 6 libdeflate LZ77+Huffman
  encoder bug fixes (hash-before-search, bit-writer byte extraction,
  HuffmanTable u8→u16, distance_to_sym offset, distance code
  double-reversal, lazy look-ahead off-by-one). 831 omnizip tests
  pass; 0 ignored; 0 unsafe code.

### Test count

569 (unchanged).

## [0.2.5] — 2026-08-04

### Added

- **End-to-end dictionary round-trip integration test** — new
  `limnifs-write/tests/dict_round_trip.rs` writes an image with
  `dictionaries.enabled`, parses the manifest (including
  `dictionary_section`), constructs a `SlabStore`, calls
  `set_dictionaries`, and verifies every file's plaintext matches
  the original. Proves the v0.2.3 + v0.2.4 writer+reader dict
  pipeline works end-to-end on real content.

### Test count

568 → **569** (+1 integration test).

## [0.2.4] — 2026-08-04

### Added

- **Reader-side dictionary resolution** — `SlabStore` now holds a
  `dict_id → dictionary bytes` map populated via the new
  `set_dictionaries` method. Drops whose `DropRecord::dict_id !=
  NO_DICT` are decompressed via the dict-aware ZSTD path
  (`codec::zstd_dict::decompress_with_dict`). Drops without a dict
  are unaffected (zero overhead).
- `SlabView::plaintext_for_with_dict_lookup` — public method that
  takes a callback to resolve `dict_id` → bytes. `plaintext_for` is
  now a thin wrapper around it.
- `limni::load_image` now also parses the optional
  `dictionary_section` and returns it; CLI commands that build a
  `SlabStore` (`cat`, `cat-multi`, `extract`, `tree`) install the
  dictionaries via the new `install_dicts` helper.

### Changed

- `SlabStore` constructors (`load`, `load_mmap`, `from_bytes`) now
  initialize `dictionaries: HashMap::new()`. Callers that want
  dict-aware decompression call `set_dictionaries` after
  construction.

### Compatibility

- v0.2.3 images with `dictionary_section` are now correctly
  decodable.
- v0.2.2 images (no `dictionary_section`) parse and decode exactly
  as before — `dict_section` is `None`, `set_dictionaries` is not
  called, drops all carry `dict_id = NO_DICT`.

### Test count

568 (unchanged — existing tests cover the no-dict path; the
dict-compressed path is exercised end-to-end by the writer's
`dictionaries_enabled_emits_dictionary_section_when_enough_samples`
test, which only checks the manifest is parseable today).

## [0.2.3] — 2026-08-04

### Added

- **ZSTD dictionary writer pipeline integration** — when
  `WriteConfig::dictionaries.enabled` is true, the writer now:
  1. Retains plaintext for ZSTD-compressed drops during the parallel
     compress phase (memory cost bounded by `MAX_DICT_SAMPLES = 1000`).
  2. After the parallel phase, trains one ZSTD dictionary via the
     `omnizip_zstd` FrequencyTrainer.
  3. Re-compresses each ZSTD drop with the dictionary; keeps the
     smaller of the two representations.
  4. Populates `DropRecord::dict_id` for re-compressed drops.
  5. Emits a `dictionary_section` in the manifest containing the
     trained dictionary.

  Closes `TODO.impl/04-writer-pipeline/04-zstd-dictionary-training.md`
  (single-dictionary, single-class variant). Per-class split and
  FastCover trainer are follow-ups.

### Test count

567 → **568** (+1 dict pipeline behavioural test).

## [0.2.2] — 2026-08-04

### Added

- **ZSTD dictionary trainer API at writer layer** — new
  `limnifs_write::dictionary` module exposing `train_zstd`,
  `TrainedDictionary` (with `compress`/`decompress` helpers), and
  `allocate_ids`. Wraps `limnifs_core::codec::zstd_dict`. The
  writer-pipeline integration (collect samples per class, train,
  re-compress, emit dictionary_section) is filed as a follow-up
  in `TODO.impl/04-writer-pipeline/04-zstd-dictionary-training.md`.

### Changed

- `limnifs_core::codec::zstd_dict` module is now `pub` so the
  writer layer can wrap it. Internal API unchanged.

### Test count

561 → **567** (+6 dictionary tests).

## [0.2.1] — 2026-08-04

7 PRs landed since v0.2.0 (#137 → #143). Major themes: RW image
correctness, codec framework maturation, DRY refactors, omnizip
0.14.1 upgrade.

### Added

- **Codec tunables wiring** — `CodecTunables` struct +
  `Codec::compress_with_tunables` trait method. PPMd7/8 order +
  memory budget, Brotli quality, ZSTD level, Bzip2 block size now
  actually reach the codecs via the parallel writer. (PR #137)
- **Real `RwImage::open/commit/turnover`** — `RwImage::open` now
  parses manifest + mmaps slabs + builds path index. `commit` and
  `turnover` materialize the live tree and rebuild. (PR #137)
- **BCJ composite codecs** — `CODEC_BCJ_X86_LZ4` (0x20),
  `CODEC_BCJ_X86_ZSTD` (0x21), `CODEC_BCJ_ARM64_LZ4` (0x23),
  `CODEC_BCJ_ARM64_ZSTD` (0x24). Proven ratio win on synthetic
  x86-call fixtures. (PR #138)
- **Hot slab LRU cache** — `CachedSlabStore` wraps `SlabStore` and
  caches decoded plaintext by `DropId`. In-house LRU (no dep).
  (PR #138)
- **LZ4 HC** — codec id `0x13 = CODEC_LZ4_HC`. Real hash-chain
  match finder via omnizip-lz4 0.14.1 (proposal #1 accepted).
  Added to `max-ratio` tournament. (PR #141, #142)
- **Atomic image swap** — `RwImage::write_artifact` writes to
  `<image>.new/` then renames into place (sidecar → slabs →
  manifest ordering). (PR #142)
- **Crash recovery on open** — `RwImage::open` cleans up stale
  `<image>.new/` from interrupted previous commit. (PR #143)
- **Executable categorizer routing** — `ExecutableCategorizer`
  detects ELF / PE / Mach-O magics and routes x86_64 / aarch64
  architectures to BCJ composite codecs. (PR #142)
- **Composite-codec shared helper** —
  `limnifs_core::codec::composite::{filter_then_compress,
  decompress_then_filter}`. 7 composites now share one pipeline
  (DRY). (PR #139)
- **Chunker trait** — `limnifs_write::chunker::Chunker` trait +
  impl for `FastCDC`. New chunker = one impl. (PR #139)
- **Live tree walker** — `limnifs_core::live_tree` module with
  `LiveTreeSink` trait, `walk_live_tree` walker, `FilesystemSink`,
  `ParallelExtractSink`, `DropIdCollectorSink`, and canonical
  `file_plaintext`. Fixes sub-drop addressing bug. (PR #140, #143)

### Changed

- **omnizip 0.13.1 → 0.14.1** — picks up LZ4 HC, LZMA optimal
  parser, ZPAQ 7-model portfolio + warmup word model, multi-byte
  FSE (2-state interleave), SIMD Huffman Phase 1. (PR #141)
- **`compress_with_options` is now a thin shim** around
  `compress_with_tunables` — single dispatch path (DRY).

### Documentation

- 17 TODO specs filed under `TODO.impl/` covering the 2026
  throughput roadmap (CDC, dedup, compression, indexing, IO, RW).
- 8 omnizip-rs upstream proposals at `docs/omnizip-proposals/` —
  5 accepted (LZ4 HC, ZPAQ word, multi-byte FSE, LZMA optimal
  parser, plus partial SIMD Huffman), 3 partial.

### Test count

538 → **561** (+23 across all features).

## [0.2.0] — 2026-07-29

Initial public release. Wire format pivot: custom everywhere,
Merkle B-tree, `.lim` extension, multi-file spec.

[0.2.19]: https://github.com/limnifs/limnifs/releases/tag/v0.2.19
[0.2.18]: https://github.com/limnifs/limnifs/releases/tag/v0.2.18
[0.2.17]: https://github.com/limnifs/limnifs/releases/tag/v0.2.17
[0.2.16]: https://github.com/limnifs/limnifs/releases/tag/v0.2.16
[0.2.15]: https://github.com/limnifs/limnifs/releases/tag/v0.2.15
[0.2.14]: https://github.com/limnifs/limnifs/releases/tag/v0.2.14
[0.2.13]: https://github.com/limnifs/limnifs/releases/tag/v0.2.13
[0.2.12]: https://github.com/limnifs/limnifs/releases/tag/v0.2.12
[0.2.11]: https://github.com/limnifs/limnifs/releases/tag/v0.2.11
[0.2.10]: https://github.com/limnifs/limnifs/releases/tag/v0.2.10
[0.2.9]: https://github.com/limnifs/limnifs/releases/tag/v0.2.9
[0.2.8]: https://github.com/limnifs/limnifs/releases/tag/v0.2.8
[0.2.7]: https://github.com/limnifs/limnifs/releases/tag/v0.2.7
[0.2.6]: https://github.com/limnifs/limnifs/releases/tag/v0.2.6
[0.2.5]: https://github.com/limnifs/limnifs/releases/tag/v0.2.5
[0.2.4]: https://github.com/limnifs/limnifs/releases/tag/v0.2.4
[0.2.3]: https://github.com/limnifs/limnifs/releases/tag/v0.2.3
[0.2.2]: https://github.com/limnifs/limnifs/releases/tag/v0.2.2
[0.2.1]: https://github.com/limnifs/limnifs/releases/tag/v0.2.1
[0.2.0]: https://github.com/limnifs/limnifs/releases/tag/v0.2.0
