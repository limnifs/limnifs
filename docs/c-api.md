# C ABI (`limnifs-capi`)

LimniFS exposes a stable C ABI for non-Rust callers in the
`limnifs-capi` crate: `liblimnifs` plus the versioned header
[`limnifs-capi/include/limnifs.h`](../limnifs-capi/include/limnifs.h).
It is the native layer under the [Python package](python.md) and can be
used directly from C, C++, Go (cgo), or any language with a C FFI.

The crate is pure Rust at the core: default builds make no network
calls, spawn no subprocesses, and carry no C dependencies. It is
workspace-internal (`publish = false`) and distributed as the library
artifacts and Python wheels.

## Building `liblimnifs`

```bash
cargo build --release -p limnifs-capi
# target/release/liblimnifs.so      (Linux)
# target/release/liblimnifs.dylib   (macOS)
# target/release/limnifs.dll        (Windows, with its import library)
# target/release/liblimnifs.a       (static library, Unix)
```

`limnifs-capi` builds `liblimnifs` as a shared library (`cdylib`), a
static library (`staticlib`), and an `rlib`, and ships the header
`limnifs-capi/include/limnifs.h`.

## Header and linking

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

Compile and link against the shared library:

```bash
cc -std=c11 -I limnifs-capi/include example.c \
   -L target/release -llimnifs -Wl,-rpath,"$PWD/target/release"
```

Or link the static library (copy `liblimnifs.a` alongside the header):

```bash
cc -std=c11 -I limnifs-capi/include example.c \
   target/release/liblimnifs.a -lpthread -ldl -lm -o example
```

The header guards its declarations with `extern "C"` when included from
C++. On Windows, define `LIMNIFS_BUILD` only when building the library
itself; consumers see `dllimport` and link the emitted import library.
A caller can also load the shared library dynamically (`dlopen` /
`LoadLibrary`) and resolve the exported `limnifs_*` symbols by name.

The shipped smoke test exercises the full round-trip through the header
(create → verify manifest → open → list/stat → read/read_range → extract
→ extract_file → deep verify → error path → free):

```bash
limnifs-capi/tests/c/run.sh          # debug library
limnifs-capi/tests/c/run.sh release  # release library
```

## Surface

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
without an ABI bump; callers should treat unknown codes as a generic
failure and still read `limnifs_last_error()`.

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

`limnifs_create_from_directory` takes a built-in profile name
(`"balanced"`, `"max-speed"`, `"max-ratio"`, ...) or `NULL`/`""` for the
default v0.1 configuration; an unknown profile returns
`LIMNIFS_ERR_CONFIG` without writing the manifest. The manifest goes to
`out_manifest_path` and its slab (plus optional metadata/parity) sidecars
are written next to it under the names the manifest references.

## Manifest-only images

`limnifs_open` parses the manifest and its metadata (inline or external
sidecar), recomputes the Merkle root, and checks whether every slab
sidecar declared by the manifest is present next to it. If at least one
declared local slab is missing, the handle opens in **manifest-only
mode** (`limnifs_image_is_manifest_only` returns 1): `list`, `stat` and
manifest verification work; `read_file`, `read_range`, `extract`,
`extract_file` and `verify_deep` return `LIMNIFS_ERR_UNSUPPORTED`. This
is the mode used to inspect a manifest without its slabs (including the
network-first / lazy-pull workflow).

## Memory ownership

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

Never pass a pointer from `limnifs_version()`, `limnifs_last_error()` or
an image handle to `limnifs_string_free` / `limnifs_buffer_free`.

## Errors and panic safety

No Rust panic crosses the FFI boundary: every entry point runs inside
`catch_unwind`, and a caught panic is reported as `LIMNIFS_ERR_PANIC`
with the message in `limnifs_last_error()`. Errors are returned as a
`limnifs_status`; the human-readable message is available from
`limnifs_last_error()` on the calling thread. `limnifs_last_error()`
never returns NULL (empty string when no error is recorded).

## Thread safety

An open `limnifs_image` handle may be used concurrently from multiple
threads for read-only calls (`list`, `stat`, `read`, `extract`). Do not
race `limnifs_image_free()` or any call on the same handle with other
calls on that handle (freeing while another call is in flight is a
use-after-free, as in any C API). The last-error slot is per-thread.

## Versioning and ABI policy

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

## Embedding

- **Static linking**: link `liblimnifs.a` into a C/C++ executable; no
  runtime library path is needed.
- **Shared linking**: ship `liblimnifs.{so,dylib}` / `limnifs.dll` next
  to the executable and load it from the loader search path (or an rpath
  on Unix); check `limnifs_abi_version()` at startup.
- **Language bindings**: the [Python package](python.md) is a stdlib
  `ctypes` wrapper over this ABI and bundles the matching shared library
  in its platform wheels; any other binding can follow the same shape.
- **Offline**: the C ABI enables none of the network locator features of
  `limnifs-core`, so verification and reads on local images need no
  network access.

## Related

- [`limnifs-capi/include/limnifs.h`](../limnifs-capi/include/limnifs.h) — the C header (normative comments per function)
- [`limnifs-capi/src/lib.rs`](../limnifs-capi/src/lib.rs) — crate docs and the Rust-side doctest
- [`limnifs-capi/tests/c/smoke.c`](../limnifs-capi/tests/c/smoke.c) — header round-trip smoke test
- [`docs/python.md`](python.md) — Python bindings built on this ABI
- [`docs/bindings.md`](bindings.md) — packaging recipes, versioning and the bindings index
- [`docs/api-stability.md`](api-stability.md) — Rust API stability policy
