# Bindings and packaging

LimniFS ships three ways to consume images: the Rust crates and `limni`
CLI, a stable **C ABI** (`liblimnifs`, crate `limnifs-capi`) with a
versioned header, and a **Python package** (`pip install limnifs`) built
on that C ABI. This page covers the C ABI, the Python package, the
packaging recipes (Homebrew, deb/rpm, Nix, container), the versioning
policy, and what works offline.

Everything here is pure Rust at the core: default builds make no network
calls, spawn no subprocesses, and carry no C dependencies. The C ABI and
Python package add no runtime dependencies either — the Python package
is stdlib-only (`ctypes`).

## C ABI (`limnifs-capi`)

`limnifs-capi` builds `liblimnifs` as a shared library (`liblimnifs.so` on
Linux, `liblimnifs.dylib` on macOS, `limnifs.dll` on Windows), a static
library (`liblimnifs.a`), and an `rlib`, plus the versioned header
[`limnifs-capi/include/limnifs.h`](../limnifs-capi/include/limnifs.h).
The crate is workspace-internal (`publish = false`) and distributed as
the library artifacts and Python wheels.

```bash
cargo build --release -p limnifs-capi
# target/release/liblimnifs.{so,dylib}  target/release/liblimnifs.a
```

### Header and linking

```c
#include "limnifs.h"

limnifs_image *img = NULL;
limnifs_status st = limnifs_open("image.lim", &img);
if (st != LIMNIFS_OK) {
    fprintf(stderr, "open: %s\n", limnifs_last_error());
    return 1;
}
char *list = NULL;
if (limnifs_list_json(img, &list) == LIMNIFS_OK) {
    puts(list);
    limnifs_string_free(list);
}
limnifs_image_free(img);
```

Compile and link:

```bash
cc -std=c11 -I limnifs-capi/include example.c \
   -L target/release -llimnifs -Wl,-rpath,"$PWD/target/release"
```

The shipped smoke test exercises the full round-trip through the header
(create → verify manifest → open → list/stat → read/read_range → extract
→ extract_file → deep verify → error path → free):

```bash
limnifs-capi/tests/c/run.sh          # debug library
limnifs-capi/tests/c/run.sh release  # release library
```

### Surface

| Function | Purpose |
|---|---|
| `limnifs_version()` | Library version string (borrowed, static) |
| `limnifs_abi_version()` | ABI version compiled into the library |
| `limnifs_last_error()` | Last error on the calling thread (borrowed) |
| `limnifs_open(path, &out_image)` | Open an image (full or manifest-only) |
| `limnifs_image_free(image)` | Release a handle (NULL is a no-op) |
| `limnifs_image_merkle_root(image)` | Recomputed `ManifestRoot` (`b3:...`), borrowed |
| `limnifs_image_is_manifest_only(image)` | `1` manifest-only, `0` full, `-1` NULL |
| `limnifs_list_json(image, &out_json)` | JSON array of all live paths, sorted |
| `limnifs_stat_json(image, path, &out_json)` | JSON object for one path |
| `limnifs_read_file(image, path, &out_data, &out_len)` | Full plaintext bytes |
| `limnifs_read_range(image, path, offset, length, &out_data, &out_len)` | Bounded byte range |
| `limnifs_extract(image, dest_dir)` | Extract the whole live tree |
| `limnifs_extract_file(image, path, dest_path)` | Extract one regular file |
| `limnifs_verify_manifest(path, &out_root)` | Recompute a manifest file's root |
| `limnifs_verify_manifest_bytes(buf, len, &out_root)` | Same, over memory |
| `limnifs_verify_deep(image, &out_report_json)` | Decode + hash every stored drop; JSON report |
| `limnifs_create_from_directory(src_dir, out_path, profile, &out_root)` | Pack a directory into a new image |
| `limnifs_string_free(s)` | Free an out-string |
| `limnifs_buffer_free(data, len)` | Free an out-buffer (pass the returned `len`) |

Status codes (`limnifs_status`): `LIMNIFS_OK` (0),
`LIMNIFS_ERR_INVALID_ARGUMENT` (1), `LIMNIFS_ERR_IO` (2),
`LIMNIFS_ERR_CORRUPT` (3), `LIMNIFS_ERR_NOT_FOUND` (4),
`LIMNIFS_ERR_UNSUPPORTED` (5), `LIMNIFS_ERR_CONFIG` (6),
`LIMNIFS_ERR_PANIC` (7), `LIMNIFS_ERR_ALLOC` (8). New codes may be added
without an ABI bump.

`limnifs_list_json` / `limnifs_stat_json` entries have the shape:

```json
{"path":"sub/big.bin","inode":3,"mode":33188,"size":48000,"mtime_ns":0,"kind":"file"}
```

`kind` is one of `"file"`, `"dir"`, `"symlink"`, `"other"`; paths use
forward slashes and the root directory is omitted from `list_json`.
`limnifs_verify_deep` returns:

```json
{"ok":true,"merkle_root":"b3:...","slabs":2,"drops_verified":42,
 "drops_failed":[],"missing_drops":[],"plaintext_bytes":12345}
```

`drops_failed` entries are `"b3:<id>: <reason>"`; both lists are sorted.

### Manifest-only images

`limnifs_open` parses the manifest and its metadata (inline or external
sidecar), recomputes the Merkle root, and checks whether every slab
sidecar declared by the manifest is present next to it. If at least one
declared local slab is missing, the handle opens in **manifest-only
mode** (`limnifs_image_is_manifest_only` returns 1): `list`, `stat` and
manifest verification work; `read_file`, `read_range`, `extract`,
`extract_file` and `verify_deep` return `LIMNIFS_ERR_UNSUPPORTED`. This
is the mode used to inspect a manifest without its slabs (including the
network-first / lazy-pull workflow).

### Memory ownership

- `limnifs_image *` handles come from `limnifs_open` and are released
  with `limnifs_image_free` (NULL is a no-op).
- `limnifs_image_merkle_root` returns a pointer borrowed from the handle,
  valid until `limnifs_image_free`.
- Strings returned through `char **out` are heap-allocated UTF-8 and are
  freed with `limnifs_string_free`.
- Byte buffers returned through `uint8_t **out_data, size_t *out_len`
  are freed with `limnifs_buffer_free(data, len)` using the returned
  `len`. A zero-length result may carry a NULL data pointer.
- `limnifs_version()` and `limnifs_last_error()` return library-owned
  pointers and must not be freed. The last-error slot is per-thread and
  valid until the next `limnifs_*` call on that thread.
- Input strings are NUL-terminated UTF-8 (paths are UTF-8); input buffers
  are borrowed for the duration of the call only.
- Every fallible function resets its out parameters to NULL / 0 before
  doing work, so they are safe to inspect after a failure.

### Errors and panic safety

No Rust panic crosses the FFI boundary: every entry point runs inside
`catch_unwind`, and a caught panic is reported as `LIMNIFS_ERR_PANIC`
with the message in `limnifs_last_error()`. Errors are returned as a
`limnifs_status`; the human-readable message is available from
`limnifs_last_error()` on the calling thread.

### Thread safety

An open `limnifs_image` handle may be used concurrently from multiple
threads for read-only calls (`list`, `stat`, `read`, `extract`). Do not
race `limnifs_image_free()` or any call on the same handle with other
calls on that handle (freeing while another call is in flight is a
use-after-free, as in any C API). The last-error slot is per-thread.

### Versioning and ABI policy

- `LIMNIFS_ABI_VERSION` (header + `limnifs_abi_version()` at runtime)
  starts at `1`. Incompatible changes bump it; backwards-compatible
  additions (new functions, new status codes) leave it unchanged.
- `LIMNIFS_HEADER_VERSION` is the version of the header file itself; a
  caller should check `limnifs_abi_version() == LIMNIFS_ABI_VERSION`
  before calling anything else and refuse mismatches.
- The library's `limnifs_version()` reports the workspace release version
  (e.g. `0.4.17`), and `limnifs-capi` is versioned in lockstep with the
  workspace (shared `version.workspace = true`).
- The C ABI is additive-only within an ABI major version: function
  signatures, enum values and ownership rules never change without an
  ABI bump. Existing function semantics are frozen; new capabilities
  arrive as new functions or new status codes.

## Python package (`limnifs`)

The production Python package lives at `bindings/python/` and is separate
from the spec sufficiency oracle (`limnifs-py`). It is stdlib-only — a
thin `ctypes` wrapper over the C ABI, with a pure-Python manifest-level
fallback when `liblimnifs` is unavailable.

### Install

```bash
pip install limnifs
```

Platform wheels bundle `liblimnifs` under `limnifs/_native/`. Build a
wheel from a checkout (after building the C ABI library):

```bash
cargo build --release -p limnifs-capi
cp target/release/liblimnifs.dylib bindings/python/limnifs/_native/   # .so on Linux, limnifs.dll on Windows
python3 -m pip wheel --no-deps -w dist/ bindings/python
```

The wheel is tagged `py3-none-<platform>` (see `bindings/python/setup.py`)
so pip only installs a wheel whose bundled library matches the host.

Library discovery order at runtime (`limnifs._ffi`):

1. `LIMNIFS_LIBRARY` — explicit path to the shared library.
2. `limnifs/_native/` — the library bundled in a platform wheel.
3. `<repo>/target/{release,debug}/` — a local `cargo build -p limnifs-capi`
   from a source checkout.
4. the system loader via `ctypes.util.find_library("limnifs")`.

`LIMNIFS_PURE_PYTHON=1` skips native loading entirely and forces the
pure-Python manifest fallback.

### Quick start

```python
import limnifs

with limnifs.open("image.lim") as image:
    print(image.merkle_root)            # "b3:..."
    for entry in image.list():
        print(entry.kind, entry.size, entry.path)
    print(image.stat("src/hello.txt").size)
    data = image.read("src/hello.txt")
    window = image.read_range("src/big.bin", offset=1024, length=4096)
    report = image.verify(deep=True)
    image.extract("out/")

root = limnifs.create("src/", "out.lim", profile="balanced")
assert limnifs.verify_manifest("out.lim") == root
```

Module API:

- `limnifs.open(path)` → `Image` (context manager; `merkle_root`,
  `manifest_only`, `path`, `list()`, `stat()`, `read()`, `read_range()`,
  `extract()`, `extract_file()`, `verify(deep=False)`, `close()`).
- `limnifs.verify_manifest(path)` / `limnifs.verify_manifest_bytes(data)`
  → recomputed `ManifestRoot` (`b3:...`).
- `limnifs.create(src_dir, out_manifest_path, profile=None)` → root.
- `limnifs.native_available()` → whether `liblimnifs` is loadable.

`Entry` exposes `path`, `inode`, `mode`, `size`, `mtime_ns`, `kind`
(`file`/`dir`/`symlink`/`other`), and `is_file`/`is_dir`/`is_symlink`.

Errors derive from `limnifs.LimnifsError` and mirror the C ABI status
codes: `InvalidArgumentError`, `LimnifsIOError`, `CorruptError`,
`NotFoundError`, `UnsupportedError`, `ConfigError`, `PanicError`,
`AllocationError`, `NativeLibraryUnavailable`. `NotFoundError` is raised
by `stat()` and `extract_file()` for a path not in the image; `read()`
on a missing path surfaces the reader's `CorruptError` (matching the C
ABI).

### Manifest-only and pure-Python fallback

A manifest-only image (no local slab sidecars) opens normally: `list()`,
`stat()` and shallow `verify()` work, while content and extraction calls
raise `UnsupportedError`. Check `image.manifest_only`.

When `liblimnifs` cannot be loaded (or `LIMNIFS_PURE_PYTHON=1` is set),
`limnifs.open` returns a `limnifs._pure.PureImage` and
`limnifs.verify_manifest` / `verify_manifest_bytes` recompute the root
with a bundled pure-Python BLAKE3 + manifest parser (`limnifs._pure`,
stdlib only): `merkle_root`, `manifest_only` and `verify(deep=False)`
work; every other operation raises `NativeLibraryUnavailable`. The
fallback fails closed on unknown required feature flags and refuses
EC/DMS-sectioned manifests rather than guessing a root.

### Command line

```bash
python -m limnifs verify image.lim
python -m limnifs ls image.lim
python -m limnifs cat image.lim src/hello.txt > out.bin
python -m limnifs extract image.lim out/
python -m limnifs create src/ out.lim --profile max-speed
```

`python -m limnifs` (also installed as `limnifs-py`) is a convenience
front-end over the same bindings; the full-featured CLI remains `limni`.

### Tests

```bash
PYTHONPATH=bindings/python python3 -m pytest bindings/python/tests
```

The suite covers the native round-trip (create/open/list/stat/read/
read_range/extract/verify/CLI), the manifest-only path, error mapping,
JSON shapes, BLAKE3 reference vectors, pure/native root parity across
profiles and delta-linkage trailers, and a subprocess run with
`LIMNIFS_PURE_PYTHON=1`.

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

The recipes below are checked into the repository and run on the build
host today; automatic Homebrew formula updates and container publishing
from the release workflow, plus a CI matrix for the Python wheels, are
not wired yet.

### Homebrew

`packaging/homebrew/limnifs.rb` is a binary formula pinned to the
`limni-vX.Y.Z` release tarballs and their SHA-256 checksums (macOS
arm64/Intel, Linux arm64/Intel):

```bash
brew install --formula ./packaging/homebrew/limnifs.rb
```

Each release bumps `version` and the four `sha256` values in the formula
(the release workflow does not currently do this automatically).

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
`packaging/Dockerfile.dockerignore` automatically. The intended GHCR
image name is `ghcr.io/limnifs/limni:<version>` (and `:latest`):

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
- [`limnifs-capi/include/limnifs.h`](../limnifs-capi/include/limnifs.h) — the C header
- [`bindings/python/README.md`](../bindings/python/README.md) — Python package README
- [`docs/read-api.md`](read-api.md) — Rust reader configuration and cache tuning
- [`docs/api-stability.md`](api-stability.md) — Rust API stability policy
