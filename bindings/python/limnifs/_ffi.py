"""ctypes loader and low-level wrapper for `liblimnifs` (the C ABI).

The C ABI is defined by ``limnifs-capi/include/limnifs.h`` and built from
the ``limnifs-capi`` crate. Library discovery order:

1. ``LIMNIFS_LIBRARY`` — explicit path to the shared library.
2. ``limnifs/_native/`` — the library bundled in a platform wheel.
3. ``<repo>/target/{release,debug}/`` — a local `cargo build -p limnifs-capi`
   from a source checkout.
4. the system loader via ``ctypes.util.find_library("limnifs")``.

Setting ``LIMNIFS_PURE_PYTHON=1`` skips native loading entirely so the
pure-Python manifest fallback is used.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
from pathlib import Path
from typing import Optional

from ._errors import (
    AllocationError,
    ConfigError,
    CorruptError,
    InvalidArgumentError,
    LimnifsError,
    LimnifsIOError,
    NativeLibraryUnavailable,
    NotFoundError,
    PanicError,
    UnsupportedError,
)

STATUS_OK = 0
STATUS_INVALID_ARGUMENT = 1
STATUS_IO = 2
STATUS_CORRUPT = 3
STATUS_NOT_FOUND = 4
STATUS_UNSUPPORTED = 5
STATUS_CONFIG = 6
STATUS_PANIC = 7
STATUS_ALLOC = 8

#: ABI version this package was written against (mirrors LIMNIFS_ABI_VERSION).
EXPECTED_ABI_VERSION = 1

_EXCEPTIONS = {
    STATUS_INVALID_ARGUMENT: InvalidArgumentError,
    STATUS_IO: LimnifsIOError,
    STATUS_CORRUPT: CorruptError,
    STATUS_NOT_FOUND: NotFoundError,
    STATUS_UNSUPPORTED: UnsupportedError,
    STATUS_CONFIG: ConfigError,
    STATUS_PANIC: PanicError,
    STATUS_ALLOC: AllocationError,
}


def _platform_libnames() -> list[str]:
    if sys.platform == "win32":
        return ["limnifs.dll"]
    if sys.platform == "darwin":
        return ["liblimnifs.dylib"]
    return ["liblimnifs.so"]


def _pure_python_forced() -> bool:
    value = os.environ.get("LIMNIFS_PURE_PYTHON", "").strip().lower()
    return value not in ("", "0", "false", "no")


def candidate_paths() -> list[Path]:
    """Library locations searched for ``liblimnifs`` (empty if disabled)."""
    if _pure_python_forced():
        return []
    explicit = os.environ.get("LIMNIFS_LIBRARY")
    if explicit:
        return [Path(explicit)]
    names = _platform_libnames()
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    native = here.parent / "_native"
    for name in names:
        candidates.append(native / name)
    # Source checkout: bindings/python/limnifs/_ffi.py -> repo root.
    if len(here.parents) >= 4:
        repo = here.parents[3]
        for profile in ("release", "debug"):
            for name in names:
                candidates.append(repo / "target" / profile / name)
    return candidates


def _load_cdll() -> ctypes.CDLL:
    if _pure_python_forced():
        raise NativeLibraryUnavailable(
            "native library disabled by LIMNIFS_PURE_PYTHON (pure-Python fallback)"
        )
    explicit = os.environ.get("LIMNIFS_LIBRARY")
    tried: list[str] = []
    for candidate in candidate_paths():
        tried.append(str(candidate))
        if candidate.is_file():
            try:
                return ctypes.CDLL(str(candidate))
            except OSError as exc:
                raise NativeLibraryUnavailable(
                    f"failed to load liblimnifs from {candidate}: {exc}"
                ) from exc
    if not explicit:
        found = ctypes.util.find_library("limnifs")
        if found:
            tried.append(found)
            try:
                return ctypes.CDLL(found)
            except OSError:
                pass
    raise NativeLibraryUnavailable(
        "liblimnifs not found (searched: "
        + (", ".join(tried) if tried else "nothing")
        + "); build it with `cargo build -p limnifs-capi` or set LIMNIFS_LIBRARY"
    )


def _encode(value: object, what: str) -> bytes:
    """Encode a path/string argument as a NUL-free UTF-8 C string."""
    raw = os.fspath(value)  # type: ignore[arg-type]
    data = raw if isinstance(raw, bytes) else str(raw).encode("utf-8")
    if b"\0" in data:
        raise InvalidArgumentError(f"{what} contains a NUL byte")
    return data


class NativeLibrary:
    """Bound `liblimnifs` function table with typed signatures."""

    def __init__(self, cdll: ctypes.CDLL) -> None:
        self._lib = cdll
        try:
            self._bind_symbols(cdll)
        except AttributeError as exc:
            raise NativeLibraryUnavailable(
                f"liblimnifs is missing an ABI symbol required by this package: {exc}"
            ) from exc

    def _bind_symbols(self, c: ctypes.CDLL) -> None:
        c.limnifs_version.argtypes = []
        c.limnifs_version.restype = ctypes.c_char_p
        c.limnifs_abi_version.argtypes = []
        c.limnifs_abi_version.restype = ctypes.c_uint32
        c.limnifs_last_error.argtypes = []
        c.limnifs_last_error.restype = ctypes.c_char_p

        c.limnifs_open.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
        c.limnifs_open.restype = ctypes.c_int32
        c.limnifs_image_free.argtypes = [ctypes.c_void_p]
        c.limnifs_image_free.restype = None
        c.limnifs_image_merkle_root.argtypes = [ctypes.c_void_p]
        c.limnifs_image_merkle_root.restype = ctypes.c_char_p
        c.limnifs_image_is_manifest_only.argtypes = [ctypes.c_void_p]
        c.limnifs_image_is_manifest_only.restype = ctypes.c_int32

        c.limnifs_list_json.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        c.limnifs_list_json.restype = ctypes.c_int32
        c.limnifs_stat_json.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        c.limnifs_stat_json.restype = ctypes.c_int32

        c.limnifs_read_file.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.limnifs_read_file.restype = ctypes.c_int32
        c.limnifs_read_range.argtypes = [
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_uint64,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        c.limnifs_read_range.restype = ctypes.c_int32

        c.limnifs_extract.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        c.limnifs_extract.restype = ctypes.c_int32
        c.limnifs_extract_file.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        c.limnifs_extract_file.restype = ctypes.c_int32

        c.limnifs_verify_manifest.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
        c.limnifs_verify_manifest.restype = ctypes.c_int32
        c.limnifs_verify_manifest_bytes.argtypes = [
            ctypes.c_char_p,
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        c.limnifs_verify_manifest_bytes.restype = ctypes.c_int32
        c.limnifs_verify_deep.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        c.limnifs_verify_deep.restype = ctypes.c_int32

        c.limnifs_create_from_directory.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        c.limnifs_create_from_directory.restype = ctypes.c_int32

        c.limnifs_string_free.argtypes = [ctypes.c_void_p]
        c.limnifs_string_free.restype = None
        c.limnifs_buffer_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        c.limnifs_buffer_free.restype = None

        abi = int(c.limnifs_abi_version())
        if abi != EXPECTED_ABI_VERSION:
            raise NativeLibraryUnavailable(
                f"liblimnifs reports ABI version {abi}, but this package expects "
                f"{EXPECTED_ABI_VERSION}; reinstall a matching limnifs build"
            )

    # -- diagnostics -----------------------------------------------------

    def version(self) -> str:
        raw = self._lib.limnifs_version()
        return raw.decode("utf-8") if raw else ""

    def abi_version(self) -> int:
        return int(self._lib.limnifs_abi_version())

    def last_error(self) -> str:
        raw = self._lib.limnifs_last_error()
        return raw.decode("utf-8", "replace") if raw else ""

    def _raise_for(self, status: int) -> None:
        if status == STATUS_OK:
            return
        message = self.last_error() or f"limnifs call failed with status {status}"
        exc = _EXCEPTIONS.get(status, LimnifsError)
        raise exc(message, status)

    def _take_string(self, pointer: int) -> str:
        try:
            return ctypes.string_at(pointer).decode("utf-8")
        finally:
            self._lib.limnifs_string_free(ctypes.c_void_p(pointer))

    def _out_string(self, call) -> str:
        out = ctypes.c_void_p()
        status = int(call(out))
        self._raise_for(status)
        if not out.value:
            raise LimnifsError("limnifs returned success without an output string")
        return self._take_string(int(out.value))

    # -- image handles ---------------------------------------------------

    def open(self, manifest_path: object) -> int:
        out = ctypes.c_void_p()
        status = int(
            self._lib.limnifs_open(_encode(manifest_path, "manifest_path"), ctypes.byref(out))
        )
        self._raise_for(status)
        if not out.value:
            raise LimnifsError("limnifs_open returned success without a handle")
        return int(out.value)

    def image_free(self, handle: int) -> None:
        self._lib.limnifs_image_free(ctypes.c_void_p(handle))

    def image_merkle_root(self, handle: int) -> str:
        raw = self._lib.limnifs_image_merkle_root(ctypes.c_void_p(handle))
        return raw.decode("utf-8") if raw else ""

    def image_is_manifest_only(self, handle: int) -> bool:
        return bool(self._lib.limnifs_image_is_manifest_only(ctypes.c_void_p(handle)))

    # -- metadata --------------------------------------------------------

    def list_json(self, handle: int) -> str:
        return self._out_string(
            lambda out: self._lib.limnifs_list_json(ctypes.c_void_p(handle), out)
        )

    def stat_json(self, handle: int, path: object) -> str:
        return self._out_string(
            lambda out: self._lib.limnifs_stat_json(
                ctypes.c_void_p(handle), _encode(path, "path"), out
            )
        )

    # -- content ---------------------------------------------------------

    def _read(self, call) -> bytes:
        data = ctypes.c_void_p()
        length = ctypes.c_size_t()
        status = int(call(ctypes.byref(data), ctypes.byref(length)))
        self._raise_for(status)
        n = int(length.value or 0)
        if n == 0:
            if data.value:
                self._lib.limnifs_buffer_free(data, length)
            return b""
        if not data.value:
            raise LimnifsError("limnifs returned success without an output buffer")
        try:
            return ctypes.string_at(int(data.value), n)
        finally:
            self._lib.limnifs_buffer_free(data, length)

    def read_file(self, handle: int, path: object) -> bytes:
        return self._read(
            lambda data, length: self._lib.limnifs_read_file(
                ctypes.c_void_p(handle), _encode(path, "path"), data, length
            )
        )

    def read_range(self, handle: int, path: object, offset: int, length: int) -> bytes:
        if offset < 0:
            raise InvalidArgumentError("offset must be non-negative")
        if length < 0:
            raise InvalidArgumentError("length must be non-negative")
        if offset > 0xFFFFFFFFFFFFFFFF:
            raise InvalidArgumentError("offset exceeds u64")
        return self._read(
            lambda data, out_len: self._lib.limnifs_read_range(
                ctypes.c_void_p(handle),
                _encode(path, "path"),
                offset,
                length,
                data,
                out_len,
            )
        )

    def extract(self, handle: int, dest_dir: object) -> None:
        status = int(
            self._lib.limnifs_extract(
                ctypes.c_void_p(handle), _encode(dest_dir, "dest_dir")
            )
        )
        self._raise_for(status)

    def extract_file(self, handle: int, path: object, dest_path: object) -> None:
        status = int(
            self._lib.limnifs_extract_file(
                ctypes.c_void_p(handle),
                _encode(path, "path"),
                _encode(dest_path, "dest_path"),
            )
        )
        self._raise_for(status)

    # -- verification ----------------------------------------------------

    def verify_manifest(self, manifest_path: object) -> str:
        return self._out_string(
            lambda out: self._lib.limnifs_verify_manifest(
                _encode(manifest_path, "manifest_path"), out
            )
        )

    def verify_manifest_bytes(self, manifest: bytes) -> str:
        if not isinstance(manifest, (bytes, bytearray, memoryview)):
            raise TypeError("manifest must be a bytes-like object")
        raw = bytes(manifest)
        return self._out_string(
            lambda out: self._lib.limnifs_verify_manifest_bytes(raw, len(raw), out)
        )

    def verify_deep(self, handle: int) -> str:
        return self._out_string(
            lambda out: self._lib.limnifs_verify_deep(ctypes.c_void_p(handle), out)
        )

    # -- creation --------------------------------------------------------

    def create_from_directory(
        self, src_dir: object, out_manifest_path: object, profile: Optional[str]
    ) -> str:
        profile_bytes = None if profile is None else _encode(profile, "profile")
        return self._out_string(
            lambda out: self._lib.limnifs_create_from_directory(
                _encode(src_dir, "src_dir"),
                _encode(out_manifest_path, "out_manifest_path"),
                profile_bytes,
                out,
            )
        )


_cached: Optional[NativeLibrary] = None


def native() -> NativeLibrary:
    """Load (once) and return the bound native library."""
    global _cached
    if _cached is None:
        _cached = NativeLibrary(_load_cdll())
    return _cached


def available() -> bool:
    """True when `liblimnifs` can be loaded."""
    try:
        native()
    except NativeLibraryUnavailable:
        return False
    return True
