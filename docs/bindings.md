# Bindings and packaging

LimniFS ships three ways to consume images: the Rust crates and `limni`
CLI, a stable **C ABI** (`liblimnifs`, crate `limnifs-capi`) with a
versioned header, and a **Python package** (`pip install limnifs`) built
on that C ABI. This page is the index for the binding guides, the
packaging recipes (Homebrew, deb/rpm, Nix, container), what the release
workflow publishes, and what works offline.

Everything here is pure Rust at the core: default builds make no network
calls, spawn no subprocesses, and carry no C dependencies. The C ABI and
Python package add no runtime dependencies either — the Python package
is stdlib-only (`ctypes`).

## Binding guides

| Page | Covers |
|---|---|
| [`docs/c-api.md`](c-api.md) | The C ABI: building and linking `liblimnifs`, functions and status codes, JSON shapes, manifest-only mode, memory ownership, panic safety, thread safety, ABI versioning, embedding |
| [`docs/python.md`](python.md) | The Python package: `pip install limnifs`, API usage, manifest-only reads, pure-Python fallback, `python -m limnifs`, wheel building and the CI wheel matrix |

Source locations: [`limnifs-capi/`](../limnifs-capi) (C ABI crate +
[`include/limnifs.h`](../limnifs-capi/include/limnifs.h)) and
[`bindings/python/`](../bindings/python) (Python package).

## Packaging

Release artifacts are published on GitHub Releases under the
`limni-vX.Y.Z` tag (also produced by the release workflow):

- Unix: `limni-vX.Y.Z-<target>.tar.gz` + `.tar.gz.sha256`
- Windows: `limni-vX.Y.Z-<target>.zip` + `.zip.sha256`

Targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`,
`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`,
`x86_64-apple-darwin`, `aarch64-apple-darwin`,
`x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`.
Release binaries are built with `--features tar,sparse-index,xattr`
(`mount-windows` is a no-op off Windows).

### Homebrew

`packaging/homebrew/limnifs.rb` is a binary formula pinned to the
`limni-vX.Y.Z` release tarballs and their SHA-256 checksums (macOS
arm64/Intel, Linux arm64/Intel):

```bash
brew install --formula ./packaging/homebrew/limnifs.rb
```

Each release renders the formula from the release's own `.sha256`
assets with `scripts/render_homebrew_formula.py` and attaches it to the
GitHub Release as the `limnifs.rb` asset (the release workflow does
this; see below). Install from the tap (`limnifs/homebrew-tap`, formula
0.4.19 initially and updated by the release workflow when
`HOMEBREW_TAP_ENABLED=true` + `HOMEBREW_TAP_TOKEN` are configured):

```bash
brew tap limnifs/tap
brew install limnifs
```

or install the release asset directly:

```bash
curl -LO https://github.com/limnifs/limnifs/releases/download/limni-v0.4.19/limnifs.rb
brew install --formula ./limnifs.rb
```

The checked-in `packaging/homebrew/limnifs.rb` is the copy for the most recent release
and can be verified against its checksums:

```bash
scripts/render_homebrew_formula.py --version 0.4.17 \
  --checksums-dir <dir-with-sha256-files> --check packaging/homebrew/limnifs.rb
```

### Debian / apt and RPM

`packaging/nfpm.yaml` is an [nfpm](https://nfpm.goreleaser.com/) config
that builds both `.deb` and `.rpm` from an unpacked release tarball:

```bash
mkdir -p stage dist
tar xzf limni-v0.4.17-x86_64-unknown-linux-gnu.tar.gz -C stage --strip-components=1
VERSION=0.4.17 ARCH=amd64 STAGE="$PWD/stage" \
  nfpm package --config packaging/nfpm.yaml --packager deb --target dist/
VERSION=0.4.17 ARCH=amd64 STAGE="$PWD/stage" \
  nfpm package --config packaging/nfpm.yaml --packager rpm --target dist/
sudo apt install ./dist/limni_0.4.17_amd64.deb
```

`ARCH` is the Go spelling (`amd64`, `arm64`); nfpm maps it to the
package-native architecture. Installs `/usr/bin/limni` and
`/usr/share/doc/limni/README.md`.

### Nix

The repository root has a `flake.nix` exposing `packages.<system>.limni`
(`default`), `apps.<system>.default`, and a `devShells.<system>.default`
for `x86_64-linux`, `aarch64-linux`, `x86_64-darwin`,
`aarch64-darwin`. The derivation itself is
`packaging/nix/limnifs.nix`, callPackage-compatible for nixpkgs:

```nix
pkgs.callPackage ./packaging/nix/limnifs.nix { }
```

```bash
nix build .#limni        # ./result/bin/limni
nix run . -- --help
# From a clone, generate and commit flake.lock:
nix flake lock
# Evaluating the remote flake without a committed lock:
nix run --no-write-lock-file github:limnifs/limnifs -- --help
```

The derivation builds only the `limni` binary with the release feature
set (`tar,sparse-index,xattr,mount-windows`) and skips the workspace
test suite (`doCheck = false`; CI runs it). The flake has a
`nixpkgs` input and does not ship a committed `flake.lock`.

### Container image

`packaging/Dockerfile` is a multi-stage build: it compiles the release
`limni` binary (`--locked --bin limni --features
tar,sparse-index,xattr,mount-windows`) on `rust:<version>-bookworm`, then
copies it into `debian:bookworm-slim` and runs as non-root UID/GID 10001
with `/data` as the working directory. BuildKit reads
`packaging/Dockerfile.dockerignore` automatically. The release workflow
publishes the image to GHCR as `ghcr.io/limnifs/limni:<version>` and
`:latest` (see below); build it locally with:

```bash
docker build -f packaging/Dockerfile -t ghcr.io/limnifs/limni:0.4.17 .
docker run --rm ghcr.io/limnifs/limni:0.4.17 --version
docker run --rm -v "$PWD:/data" ghcr.io/limnifs/limni:0.4.17 \
  limn /data/src /data/image.lim
```

### Other distribution channels

The release tarballs remain directly downloadable (with `.sha256`
checksums), and `cargo install limni` builds the CLI from source. Rust
API docs are built by the `rustdoc` workflow; `limnifs-capi` is built
from the workspace and has no crates.io release (`publish = false`).

## Release workflow publication

The release binary pipeline in `.github/workflows/release.yml` (tag push
`v*` / `limni-v*`, or chained after a release-plz tag on `main`) runs
these publication jobs alongside the GitHub Release upload:

- **Container image (`container` job).** Builds `packaging/Dockerfile`
  from the release commit on `ubuntu-latest`, smoke-tests
  `limni --version` in the built image (the reported version must match
  the release tag), logs in to `ghcr.io` with `GITHUB_TOKEN`
  (`packages: write`) and pushes `ghcr.io/limnifs/limni:<version>` and
  `ghcr.io/limnifs/limni:latest`. The job requires the perf gate and the
  binary builds to succeed.
- **Homebrew formula (`release` job).** After the release assets are
  uploaded, `scripts/render_homebrew_formula.py` renders `limnifs.rb`
  from the release's four macOS/Linux `.sha256` checksums and the job
  uploads it to the release as the `limnifs.rb` asset (verified present
  on the release afterwards).

The Python wheel matrix runs on PR/push CI
(`.github/workflows/python-wheels.yml`, see
[`docs/python.md`](python.md#wheel-build-matrix-in-ci)) and uploads
wheels as workflow artifacts. The release workflow also builds the
release wheels + sdist and has a `publish-pypi` job using PyPI Trusted
Publishing (OIDC, `pypa/gh-action-pypi-publish`). It is gated on the
repository variable `PYPI_TRUSTED_PUBLISHING=true` and the environment
`pypi`; the PyPI pending trusted publisher must be configured by the
owner with: PyPI project `limnifs`, owner `limnifs`, repository
`limnifs`, workflow `release.yml`, environment `pypi`. Once configured,
`pip install limnifs` installs the wheel from PyPI.

## Versioning and ABI policy

- `limnifs-capi` and the Python package share the workspace version
  (derived from the root `Cargo.toml`); `limnifs_version()` reports it
  at runtime.
- `LIMNIFS_ABI_VERSION` starts at `1`; incompatible changes bump it,
  additive changes (new functions, new status codes) keep it.
- The C ABI is additive-only within an ABI major version. See
  [`docs/c-api.md`](c-api.md#versioning-and-abi-policy) for the full
  policy.

## Offline and air-gapped operation

- **Pure Rust, no subprocesses.** The core, writer, CLI and C ABI spawn
  no processes and have no C dependencies in the default feature set.
- **Default builds make no network calls.** Network-first reads
  (`http://`, `https://`, `s3://`, `ipfs://` slab locators) live behind
  the opt-in `http` / `http-tls` / `s3-auth` features of `limnifs-core`
  and `limni`. The C ABI crate enables none of them; the Python package
  wraps that default build.
- **Verification is offline.** `limnifs_verify_manifest`,
  `limnifs_verify_manifest_bytes`, `limnifs_verify_deep` and Python
  `verify()` / `verify(manifest_bytes)` work on local files and memory
  with no network access; the pure-Python fallback likewise needs only
  stdlib.
- **Packaging downloads nothing at runtime.** Homebrew/nfpm/Nix/container
  recipes are standard local builds from the release artifacts; the
  Python package has no runtime dependencies and its wheel bundles the
  native library. `pip install` itself fetches the wheel from PyPI, and
  `cargo build` fetches crates on a cold cargo cache; build offline with
  `cargo build --locked --offline` once dependencies are vendored/cached.

## Related

- [`README.md`](../README.md) — project overview and CLI quick start
- [`docs/c-api.md`](c-api.md) — C ABI guide
- [`docs/python.md`](python.md) — Python package guide
- [`limnifs-capi/include/limnifs.h`](../limnifs-capi/include/limnifs.h) — the C header
- [`bindings/python/README.md`](../bindings/python/README.md) — Python package README
- [`docs/read-api.md`](read-api.md) — Rust reader configuration and cache tuning
- [`docs/api-stability.md`](api-stability.md) — Rust API stability policy
