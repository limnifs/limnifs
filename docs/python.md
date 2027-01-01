# Python bindings (`limnifs`)

The production Python package lives at `bindings/python/` and is
distinct from the spec sufficiency oracle ([`limnifs-py`](https://github.com/limnifs/limnifs-py)).
It is stdlib-only — a thin `ctypes` wrapper over the [C ABI](c-api.md),
with a pure-Python manifest-level fallback when `liblimnifs` is
unavailable. It has no runtime dependencies.

## Install

```bash
pip install limnifs
```

Platform wheels bundle `liblimnifs` (`limnifs/_native/`). The wheel is
tagged `py3-none-<platform>` (see `bindings/python/setup.py`) so pip only
installs a wheel whose bundled library matches the host; on
interpreters/platforms without a wheel the package still imports and
serves manifest-level verification through the pure-Python fallback.
Release Linux wheels are tagged `manylinux_2_28_x86_64`: they are built
inside the `quay.io/pypa/manylinux_2_28_x86_64` container and repaired
with `auditwheel` so PyPI accepts them (PyPI rejects the bare
`linux_x86_64` tag a host build produces).

### Build a wheel from a checkout

After building the C ABI library, copy it into `limnifs/_native/` and
build the wheel:

```bash
cargo build --release -p limnifs-capi
cp target/release/liblimnifs.dylib bindings/python/limnifs/_native/   # .so on Linux, limnifs.dll on Windows
python3 -m pip wheel --no-deps --no-build-isolation -w dist/ bindings/python
```

`--no-build-isolation` uses the setuptools/wheel already installed in
the environment (`python3 -m pip install "setuptools>=64" wheel`).
The wheel version is derived from the workspace `version` in
`Cargo.toml` (`limnifs._version`), so the wheel, the bundled
`liblimnifs` and the release tag stay in lockstep; `limnifs.__version__`
matches `limnifs_version()` from the bundled library.

### Library discovery order

`limnifs._ffi` locates `liblimnifs` in this order:

1. `LIMNIFS_LIBRARY` — explicit path to the shared library.
2. `limnifs/_native/` — the library bundled in a platform wheel.
3. `<repo>/target/{release,debug}/` — a local `cargo build -p limnifs-capi`
   from a source checkout.
4. the system loader via `ctypes.util.find_library("limnifs")`.

Set `LIMNIFS_LIBRARY` to use a locally built library without installing
a wheel:

```bash
cargo build --release -p limnifs-capi
export LIMNIFS_LIBRARY="$PWD/target/release/liblimnifs.dylib"   # .so on Linux
```

`LIMNIFS_PURE_PYTHON=1` skips native loading entirely and forces the
pure-Python manifest fallback.

## Quick start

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

### Manifest-only images

A manifest-only image (no local slab sidecars) opens normally by path:

```python
import limnifs

with limnifs.open("x.lim") as image:
    assert image.manifest_only
    for entry in image.list():
        print(entry.path)
    print(image.stat("hello.txt").size)
    print(image.verify())          # {"ok": True, "merkle_root": "b3:..."}
    image.read("hello.txt")        # raises limnifs.UnsupportedError
```

`list()`, `stat()` and shallow `verify()` work; content and extraction
calls (`read()`, `read_range()`, `extract()`, `extract_file()`,
`verify(deep=True)`) raise `UnsupportedError`, matching the
[C ABI](c-api.md#manifest-only-images). `limnifs.verify_manifest(path)`
and `limnifs.verify_manifest_bytes(data)` also work without slabs. Check
`image.manifest_only`.

### Module API

| Function | Purpose |
|---|---|
| `limnifs.open(path)` | Open an image; returns `Image` (context manager; full or manifest-only) |
| `limnifs.verify_manifest(path)` | Recompute a manifest's `ManifestRoot` (`b3:...`) |
| `limnifs.verify_manifest_bytes(data)` | Same, over an in-memory manifest |
| `limnifs.create(src_dir, out_manifest_path, profile=None)` | Pack a directory into a new image; returns the root |
| `limnifs.native_available()` | Whether `liblimnifs` could be loaded |

`Image`: `merkle_root`, `manifest_only`, `path`, `list()`, `stat(path)`,
`read(path)`, `read_range(path, offset=0, length=None)`,
`extract(dest_dir)`, `extract_file(path, dest_path)`,
`verify(deep=False)`, `close()`.

`Entry` exposes `path`, `inode`, `mode`, `size`, `mtime_ns`, `kind`
(`file`/`dir`/`symlink`/`other`), and `is_file`/`is_dir`/`is_symlink`.

Errors derive from `limnifs.LimnifsError` and mirror the C ABI status
codes: `InvalidArgumentError`, `LimnifsIOError`, `CorruptError`,
`NotFoundError`, `UnsupportedError`, `ConfigError`, `PanicError`,
`AllocationError`, `NativeLibraryUnavailable`. `NotFoundError` is raised
by `stat()` and `extract_file()` for a path not in the image; `read()`
on a missing path surfaces the reader's `CorruptError` (matching the C
ABI).

### Pure-Python fallback

When `liblimnifs` cannot be loaded (or `LIMNIFS_PURE_PYTHON=1` is set),
`limnifs.open` returns a `limnifs._pure.PureImage` and
`limnifs.verify_manifest` / `verify_manifest_bytes` recompute the root
with a bundled pure-Python BLAKE3 + manifest parser (`limnifs._pure`,
stdlib only): `merkle_root`, `manifest_only` and `verify(deep=False)`
work; every other operation raises `NativeLibraryUnavailable`. The
fallback fails closed on unknown required feature flags and refuses
EC/DMS-sectioned manifests rather than guessing a root. `limnifs.create`
always requires the native library and raises
`NativeLibraryUnavailable` without it.

### fsspec filesystem adapter (optional)

`limnifs.fsspec` exposes a `.lim` image as a read-only
`fsspec.AbstractFileSystem` (`lim` protocol, #690), so pandas, Polars,
DuckDB, PyArrow datasets and data loaders can list and range-read files
inside the image without extracting it. Install the optional extra
(`pip install "limnifs[fsspec]"`), then:

```python
import fsspec
import limnifs.fsspec  # registers the "lim" protocol

fs = fsspec.filesystem("lim", image="model.lim", block_size=1 << 20, cache_size=32)
fs.ls("/")
fs.cat_file("/config.json")
with fs.open("/weights.bin", "rb") as f:
    f.seek(1024)
    chunk = f.read(4096)
```

`LimniFSFileSystem(image, block_size=..., cache_size=...)` can also be
constructed directly; `ls` / `info` / `exists` / `isfile` / `isdir` /
`cat_file` (with `start`/`end` byte ranges) and seekable `open("rb")`
are supported. Reads go through `Image.read_range` with a bounded LRU
block cache, so repeated window reads reuse decoded blocks. The
adapter is read-only (`mkdir`, `rm`, write modes raise) and uses the
same native library discovery / manifest-only behaviour as the rest of
the package. Runnable examples live in `bindings/python/examples/`:
`fsspec_demo.py` (stdlib + fsspec), `fsspec_pyarrow.py` (Parquet dataset
scan) and `fsspec_torch.py` (PyTorch DataLoader over lazy reads).

## Command line

```bash
python -m limnifs verify image.lim
python -m limnifs ls image.lim
python -m limnifs cat image.lim src/hello.txt > out.bin
python -m limnifs extract image.lim out/
python -m limnifs create src/ out.lim --profile max-speed
```

`python -m limnifs` (also installed as the `limnifs-py` script) is a
convenience front-end over the same bindings; the full-featured CLI
remains the Rust `limni` binary.

## Tests

```bash
PYTHONPATH=bindings/python python3 -m pytest bindings/python/tests
# or stdlib-only:
PYTHONPATH=bindings/python python3 -m unittest discover -s bindings/python/tests -v
```

The suite covers the native round-trip (create/open/list/stat/read/
read_range/extract/verify/CLI), the manifest-only path (including
`limnifs.open("x.lim")` by relative path), error mapping, JSON shapes,
BLAKE3 reference vectors, pure/native root parity across profiles and
delta-linkage trailers, and a subprocess run with
`LIMNIFS_PURE_PYTHON=1`. If a locally installed pytest plugin interferes
with startup, set `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`.

## Wheel build matrix in CI

`.github/workflows/python-wheels.yml` runs on every push to `main` and
every pull request:

1. builds `liblimnifs` (`cargo build --release --locked -p limnifs-capi`);
   the Linux leg does this inside the `quay.io/pypa/manylinux_2_28_x86_64`
   container and repairs the wheel with `auditwheel --plat
   manylinux_2_28_x86_64`, so the published Linux wheel carries a
   `manylinux` tag rather than the PyPI-rejected `linux_x86_64`;
2. stages the library into `bindings/python/limnifs/_native/`;
3. builds the platform-tagged wheel with
   `python -m pip wheel --no-deps --no-build-isolation`;
4. checks the wheel carries a platform tag (not `none-any`; `manylinux` on
   Linux) and the bundled native library;
5. installs the wheel and runs the Python test suite against the
   installed package — including the manifest-only
   `limnifs.open("x.lim")` check;
6. uploads the wheel as a workflow artifact.

The matrix is `{ubuntu-latest, macos-latest, windows-latest} ×
Python {3.11, 3.12}` with a 15-minute per-job timeout. Non-Linux wheels
are host-tagged for the runner's OS/architecture. The release workflow
also builds release wheels + sdist and publishes them to PyPI through
Trusted Publishing (`publish-pypi` job, OIDC) once the owner configures
the pending trusted publisher (project `limnifs`, owner `limnifs`,
repository `limnifs`, workflow `release.yml`, environment `pypi`) and
sets the repository variable `PYPI_TRUSTED_PUBLISHING=true` (see
[`docs/bindings.md`](bindings.md#release-workflow-publication)).

## Offline operation

- **No runtime dependencies.** The package needs only the standard
  library; the native library is bundled in the wheel.
- **No network calls at runtime.** `liblimnifs` enables none of the
  network locator features; verification works on local files and memory.
- **Pure-Python verification needs only stdlib.** `LIMNIFS_PURE_PYTHON=1`
  runs without the native library.
- `pip install limnifs` itself fetches the wheel from PyPI; building from
  a checkout fetches crates on a cold cargo cache (use
  `cargo build --locked --offline` once dependencies are cached).

## Related

- [`bindings/python/README.md`](../bindings/python/README.md) — package README
- [`docs/c-api.md`](c-api.md) — the C ABI this package wraps
- [`docs/bindings.md`](bindings.md) — packaging recipes (Homebrew, deb/rpm, Nix, container) and the bindings index
- [`docs/read-api.md`](read-api.md) — Rust reader configuration and cache tuning
- [`docs/api-stability.md`](api-stability.md) — Rust API stability policy
