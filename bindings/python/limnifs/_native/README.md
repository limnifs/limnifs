# Bundled native library directory

Platform wheels copy the compiled `limnifs-capi` shared library here before
running `pip wheel`:

- Linux: `liblimnifs.so`
- macOS: `liblimnifs.dylib`
- Windows: `limnifs.dll`

At runtime `limnifs._ffi` loads the library from this directory first
(unless `LIMNIFS_LIBRARY` overrides it). Source checkouts without a
built library fall back to `../target/{release,debug}/`, and if no
library is found the package still imports and serves manifest-level
verification through the pure-Python fallback (`limnifs._pure`).

See `docs/bindings.md` in the limnifs repository for the wheel build
instructions and the full binding guide.
