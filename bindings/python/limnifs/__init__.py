"""Python bindings for LimniFS (`.lim`) images.

A thin, dependency-free Python wrapper around the stable C ABI in
``liblimnifs`` (the ``limnifs-capi`` crate). Open, list, stat, read,
extract, verify and create LimniFS images:

>>> import limnifs
>>> with limnifs.open("image.lim") as image:   # doctest: +SKIP
...     print(image.merkle_root)
...     for entry in image.list():
...         print(entry.kind, entry.size, entry.path)
...     data = image.read("path/inside/image.txt")

Module-level API:

- :func:`open` — open a ``.lim`` image (full or manifest-only).
- :func:`verify_manifest` / :func:`verify_manifest_bytes` — recompute
  a manifest's ``ManifestRoot`` without loading slabs.
- :func:`create` — pack a directory tree into a new image.
- :class:`Image`, :class:`Entry` — opened image handle and entry record.
- :func:`native_available` — whether ``liblimnifs`` could be loaded.

When the native library is unavailable the package falls back to a
pure-Python manifest-only handle for :func:`open` and
:func:`verify_manifest` (see ``limnifs._pure``); content and metadata
operations then raise :class:`NativeLibraryUnavailable`.

See ``docs/python.md`` in the limnifs repository for the full guide.
"""

from __future__ import annotations

from . import _ffi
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
from ._image import (
    Entry,
    Image,
    create,
    open,
    verify_manifest,
    verify_manifest_bytes,
)
from ._version import __version__


def native_available() -> bool:
    """True when ``liblimnifs`` is loadable (the full API is available)."""
    return _ffi.available()


__all__ = [
    "AllocationError",
    "ConfigError",
    "CorruptError",
    "Entry",
    "Image",
    "InvalidArgumentError",
    "LimnifsError",
    "LimnifsIOError",
    "NativeLibraryUnavailable",
    "NotFoundError",
    "PanicError",
    "UnsupportedError",
    "create",
    "native_available",
    "open",
    "verify_manifest",
    "verify_manifest_bytes",
    "__version__",
]
