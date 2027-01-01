# limnifs (Python bindings)

Python bindings for [LimniFS](https://github.com/limnifs/limnifs) (`.lim`)
images: open, list, stat, read, extract, verify and create.

This is the production client package over the stable C ABI (`liblimnifs`,
the `limnifs-capi` crate). It is distinct from the standalone
[`limnifs-py`](https://github.com/limnifs/limnifs-py) reference reader,
which exists as a spec sufficiency oracle.

## Install

```bash
pip install limnifs
```

Platform wheels bundle `liblimnifs` (`limnifs/_native/`). The package is
stdlib-only — no runtime dependencies. On interpreters/platforms without a
bundled wheel the package still imports and serves manifest-level
verification through a pure-Python fallback (`limnifs._pure`); content and
metadata operations then raise `NativeLibraryUnavailable`.

To point at a locally built library instead:

```bash
cargo build --release -p limnifs-capi
export LIMNIFS_LIBRARY="$PWD/target/release/liblimnifs.dylib"   # .so on Linux
```

Set `LIMNIFS_PURE_PYTHON=1` to force the pure-Python manifest fallback.

## Quick start

```python
import limnifs

with limnifs.open("image.lim") as image:
    print(image.merkle_root)          # "b3:..."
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

Manifest-only images (slab sidecars not present next to the manifest) open
in manifest-only mode: `list()`, `stat()` and `verify()` work, while
`read()`, `read_range()`, `extract()` and deep verification raise
`UnsupportedError`. Check `image.manifest_only`.

## Module API

| Function | Purpose |
|---|---|
| `limnifs.open(path)` | Open an image; returns `Image` (context manager) |
| `limnifs.verify_manifest(path)` | Recompute a manifest's `ManifestRoot` (`b3:...`) |
| `limnifs.verify_manifest_bytes(data)` | Same, over an in-memory manifest |
| `limnifs.create(src_dir, out_manifest_path, profile=None)` | Pack a directory into a new image; returns the root |
| `limnifs.native_available()` | Whether `liblimnifs` could be loaded |

`Image`: `merkle_root`, `manifest_only`, `path`, `list()`, `stat(path)`,
`read(path)`, `read_range(path, offset=0, length=None)`,
`extract(dest_dir)`, `extract_file(path, dest_path)`,
`verify(deep=False)`, `close()`.

`Entry`: `path`, `inode`, `mode`, `size`, `mtime_ns`, `kind`
(`file`/`dir`/`symlink`/`other`), plus `is_file`, `is_dir`, `is_symlink`.

Errors derive from `limnifs.LimnifsError` and mirror the C ABI status codes:
`InvalidArgumentError`, `LimnifsIOError`, `CorruptError`, `NotFoundError`,
`UnsupportedError`, `ConfigError`, `PanicError`, `AllocationError`,
`NativeLibraryUnavailable`.

### fsspec adapter (optional)

With the optional `fsspec` extra (`pip install "limnifs[fsspec]"`), a
`.lim` image is exposed as a read-only fsspec filesystem for pandas,
Polars, DuckDB and PyArrow datasets:

```python
import fsspec
import limnifs.fsspec  # registers the "lim" protocol

fs = fsspec.filesystem("lim", image="image.lim")
fs.ls("/")
fs.cat_file("/src/hello.txt")
with fs.open("/src/big.bin", "rb") as f:
    f.seek(1024)
    print(f.read(4096))
```

## Command line

```bash
python -m limnifs verify image.lim
python -m limnifs ls image.lim
python -m limnifs cat image.lim path/inside/image.txt > out.bin
python -m limnifs extract image.lim out/
python -m limnifs create src/ out.lim --profile max-speed
```

The full-featured CLI remains the Rust `limni` binary.

## Tests

```bash
PYTHONPATH=bindings/python python3 -m pytest bindings/python/tests
```

See `docs/python.md` in the limnifs repository for the full Python guide,
`docs/c-api.md` for the C ABI, and `docs/bindings.md` for the packaging
recipes (Homebrew, deb/rpm, Nix, container) and release publication.

## License

Apache-2.0 OR MIT.
