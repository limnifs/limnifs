"""High-level image API over the LimniFS C ABI."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from . import _ffi
from ._errors import LimnifsError, LimnifsIOError, NativeLibraryUnavailable


@dataclass(frozen=True)
class Entry:
    """One live path in an image (matches the C ABI's list/stat JSON)."""

    path: str
    inode: int
    mode: int
    size: int
    mtime_ns: int
    kind: str

    @property
    def is_file(self) -> bool:
        return self.kind == "file"

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"

    @property
    def is_symlink(self) -> bool:
        return self.kind == "symlink"


class Image:
    """An opened LimniFS image.

    Use as a context manager or call :meth:`close` when done. The handle
    is released by `__del__` on garbage collection as a safety net.
    """

    def __init__(self, native: _ffi.NativeLibrary, handle: int, manifest_path: str) -> None:
        self._native = native
        self._handle: Optional[int] = handle
        self._path = manifest_path
        self._merkle_root = native.image_merkle_root(handle)
        self._manifest_only = native.image_is_manifest_only(handle)

    @property
    def path(self) -> str:
        """Manifest path the image was opened from."""
        return self._path

    @property
    def merkle_root(self) -> str:
        """Recomputed ``ManifestRoot`` (``b3:...``) of the image."""
        return self._merkle_root

    @property
    def manifest_only(self) -> bool:
        """True when opened without local slab sidecars (metadata-only)."""
        return self._manifest_only

    @property
    def closed(self) -> bool:
        return self._handle is None

    def _check(self) -> int:
        if self._handle is None:
            raise LimnifsError("image is closed")
        return self._handle

    def list(self) -> list[Entry]:
        """Every live path in the image, sorted by path (root omitted)."""
        data = json.loads(self._native.list_json(self._check()))
        return [Entry(**item) for item in data]

    def stat(self, path: str) -> Entry:
        """Stat one path (leading/trailing ``/`` accepted)."""
        return Entry(**json.loads(self._native.stat_json(self._check(), path)))

    def read(self, path: str) -> bytes:
        """Full plaintext bytes of a regular file."""
        return self._native.read_file(self._check(), path)

    def read_range(self, path: str, offset: int = 0, length: Optional[int] = None) -> bytes:
        """Read up to ``length`` bytes at ``offset`` (default: to EOF)."""
        handle = self._check()
        if length is None:
            size = self.stat(path).size
            if offset >= size:
                return b""
            length = size - offset
        return self._native.read_range(handle, path, offset, length)

    def extract(self, dest_dir: object) -> None:
        """Extract the whole live tree under ``dest_dir``."""
        self._native.extract(self._check(), os.fspath(dest_dir))  # type: ignore[arg-type]

    def extract_file(self, path: str, dest_path: object) -> None:
        """Extract one regular file to ``dest_path``."""
        self._native.extract_file(self._check(), path, os.fspath(dest_path))  # type: ignore[arg-type]

    def verify(self, deep: bool = False) -> dict[str, Any]:
        """Verify the image.

        With ``deep=False`` (default) the manifest's Merkle root is
        recomputed from disk and compared with the root computed at open:
        returns ``{"ok": bool, "merkle_root": "b3:..."}``.

        With ``deep=True`` every drop is decoded and hashed (and every
        slice-referenced drop checked for presence): returns the C ABI's
        deep-verification report (``ok``, ``merkle_root``, ``slabs``,
        ``drops_verified``, ``drops_failed``, ``missing_drops``,
        ``plaintext_bytes``). Deep verification needs the local slabs.
        """
        handle = self._check()
        if deep:
            return json.loads(self._native.verify_deep(handle))
        root = self._native.verify_manifest(self._path)
        return {"ok": root == self._merkle_root, "merkle_root": root}

    def close(self) -> None:
        """Release the underlying image handle (idempotent)."""
        if self._handle is not None:
            handle = self._handle
            self._handle = None
            self._native.image_free(handle)

    def __enter__(self) -> "Image":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def open(path: object) -> Image:
    """Open a ``.lim`` image.

    The manifest and metadata are parsed and the Merkle root recomputed.
    If every slab sidecar declared by the manifest is present next to
    it, the full reader opens and content operations work. If slab
    sidecars are absent (a manifest-only image), the image opens in
    manifest-only mode: :meth:`Image.list`, :meth:`Image.stat` and
    ``verify()`` work; content operations raise
    :class:`~limnifs.UnsupportedError`.

    When ``liblimnifs`` is unavailable this falls back to a pure-Python
    manifest-only handle (:class:`limnifs._pure.PureImage`); content and
    metadata operations on that handle raise
    :class:`~limnifs.NativeLibraryUnavailable`.
    """
    resolved = os.fsdecode(path)  # type: ignore[arg-type]
    try:
        native = _ffi.native()
    except NativeLibraryUnavailable:
        from . import _pure

        return _pure.open_fallback(resolved)  # type: ignore[return-value]
    handle = native.open(resolved)
    return Image(native, handle, resolved)


def verify_manifest(path: object) -> str:
    """Recompute a manifest file's ``ManifestRoot`` (``b3:...``).

    Works on manifest-only images (no slab access needed). Falls back to
    the pure-Python verifier when ``liblimnifs`` is unavailable.
    """
    resolved = os.fsdecode(path)  # type: ignore[arg-type]
    try:
        return _ffi.native().verify_manifest(resolved)
    except NativeLibraryUnavailable:
        from . import _pure

        try:
            manifest = Path(resolved).read_bytes()
        except OSError as exc:
            raise LimnifsIOError(f"read {resolved}: {exc}") from exc
        return _pure.manifest_root_bytes(manifest)


def verify_manifest_bytes(manifest: bytes) -> str:
    """Recompute an in-memory manifest's ``ManifestRoot`` (``b3:...``)."""
    try:
        return _ffi.native().verify_manifest_bytes(manifest)
    except NativeLibraryUnavailable:
        from . import _pure

        return _pure.manifest_root_bytes(manifest)


def create(src_dir: object, out_manifest_path: object, profile: Optional[str] = None) -> str:
    """Pack ``src_dir`` into a new image at ``out_manifest_path``.

    Slab (and optional metadata/parity) sidecars are written next to the
    manifest. ``profile`` is a built-in profile name (``"balanced"``,
    ``"max-speed"``, ``"max-ratio"``, ...) or ``None`` for the default
    v0.1 configuration. Returns the image's ``ManifestRoot``.

    Requires the native library (raises
    :class:`~limnifs.NativeLibraryUnavailable` when it is missing).
    """
    return _ffi.native().create_from_directory(
        os.fsdecode(src_dir),  # type: ignore[arg-type]
        os.fsdecode(out_manifest_path),  # type: ignore[arg-type]
        profile,
    )
