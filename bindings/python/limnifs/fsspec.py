"""fsspec filesystem adapter for LimniFS `.lim` images (#690).

Expose a read-only `.lim` image as an :class:`fsspec.AbstractFileSystem`
so pandas, Polars, DuckDB, PyArrow datasets and Python data loaders can
list and range-read files inside the image without extracting it.

Example::

    import fsspec
    import limnifs.fsspec  # registers the "lim" protocol

    fs = fsspec.filesystem("lim", image="model.lim")
    fs.ls("/")
    fs.cat_file("/config.json")
    with fs.open("/weights.bin", "rb") as f:
        f.seek(1024)
        chunk = f.read(4096)

Alternatively construct :class:`LimniFSFileSystem` directly:

    from limnifs.fsspec import LimniFSFileSystem

    fs = LimniFSFileSystem("model.lim", block_size=1 << 20, cache_size=32)

The adapter is read-only and needs ``fsspec`` installed (the optional
``limnifs[fsspec]`` extra). Without ``liblimnifs`` the underlying
:func:`limnifs.open` falls back to its manifest-only view, so listing
works but content reads raise :class:`limnifs.NativeLibraryUnavailable`.
"""

from __future__ import annotations

import io
import os
import threading
from collections import OrderedDict
from typing import Any, Optional

try:
    from fsspec.spec import AbstractFileSystem
except ImportError as exc:  # pragma: no cover - exercised only without fsspec
    raise ImportError(
        "limnifs.fsspec requires fsspec; install it with "
        "`pip install 'limnifs[fsspec]'` or `pip install fsspec`"
    ) from exc

from . import open as limnifs_open
from ._image import Entry, Image

DEFAULT_BLOCK_SIZE = 1024 * 1024
DEFAULT_CACHE_SIZE = 32


def _normalize_path(path: object) -> str:
    """Normalize an fsspec path to the image's relative form (no leading '/')."""
    text = os.fsdecode(path)  # type: ignore[arg-type]
    if text.startswith("lim://"):
        text = text[len("lim://") :]
    while text.startswith("/"):
        text = text[1:]
    while text.endswith("/") and text:
        text = text[:-1]
    parts = [part for part in text.split("/") if part and part != "."]
    if any(part == ".." for part in parts):
        raise ValueError(f"path escapes image root: {path!r}")
    return "/".join(parts)


def _display_path(rel: str) -> str:
    return "/" if not rel else f"/{rel}"


def _reopen(image: str, block_size: int, cache_size: int) -> "LimniFSFileSystem":
    """Pickle helper: rebuild a filesystem from its constructor arguments."""
    return LimniFSFileSystem(image, block_size=block_size, cache_size=cache_size)


class LimniFSFile(io.BufferedIOBase):
    """Read-only, seekable file object over one image path."""

    def __init__(self, fs: "LimniFSFileSystem", path: str, size: int) -> None:
        super().__init__()
        self._fs = fs
        self._path = path
        self._size = size
        self._pos = 0

    @property
    def size(self) -> int:
        return self._size

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def writable(self) -> bool:
        return False

    def _check_open(self) -> None:
        if self.closed:
            raise ValueError("I/O operation on closed file")

    def read(self, size: int = -1) -> bytes:
        self._check_open()
        if size is None or size < 0:
            size = max(0, self._size - self._pos)
        if size == 0 or self._pos >= self._size:
            return b""
        length = min(size, self._size - self._pos)
        data = self._fs._read_range(self._path, self._pos, length)
        self._pos += len(data)
        return data

    def read1(self, size: int = -1) -> bytes:
        return self.read(size)

    def readinto(self, buffer: Any) -> int:
        data = self.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        self._check_open()
        if whence == io.SEEK_SET:
            position = offset
        elif whence == io.SEEK_CUR:
            position = self._pos + offset
        elif whence == io.SEEK_END:
            position = self._size + offset
        else:
            raise ValueError(f"invalid whence: {whence}")
        if position < 0:
            raise ValueError(f"negative seek position: {position}")
        self._pos = position
        return position

    def tell(self) -> int:
        self._check_open()
        return self._pos


class LimniFSFileSystem(AbstractFileSystem):
    """Read-only fsspec filesystem backed by one `.lim` image."""

    protocol = "lim"
    root_marker = "/"

    def __init__(
        self,
        image: Optional[object] = None,
        block_size: int = DEFAULT_BLOCK_SIZE,
        cache_size: int = DEFAULT_CACHE_SIZE,
        **kwargs: Any,
    ) -> None:
        if image is None:
            raise ValueError(
                "LimniFSFileSystem requires the path to a .lim image "
                "(e.g. fsspec.filesystem('lim', image='image.lim'))"
            )
        super().__init__(**kwargs)
        self.image = os.path.abspath(os.fsdecode(image))  # type: ignore[arg-type]
        self.block_size = max(1, int(block_size))
        self.cache_size = max(0, int(cache_size))
        self._lock = threading.RLock()
        self._image: Optional[Image] = None
        self._entries: Optional[dict[str, Entry]] = None
        self._blocks: OrderedDict[tuple[str, int], bytes] = OrderedDict()

    # -- lifecycle -----------------------------------------------------

    @property
    def _open_image(self) -> Image:
        with self._lock:
            if self._image is None or getattr(self._image, "closed", False):
                self._image = limnifs_open(self.image)
                self._entries = None
            return self._image

    def _entries_map(self) -> dict[str, Entry]:
        with self._lock:
            image = self._open_image
            if self._entries is None:
                self._entries = {entry.path: entry for entry in image.list()}
            return self._entries

    def close(self) -> None:
        with self._lock:
            if self._image is not None:
                self._image.close()
                self._image = None
            self._entries = None
            self._blocks.clear()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __reduce__(self):
        return (_reopen, (self.image, self.block_size, self.cache_size))

    def invalidate_cache(self, path: Optional[str] = None) -> None:
        # Images are immutable; invalidate only when explicitly asked to
        # re-read the manifest/listings from disk.
        with self._lock:
            self._entries = None
            if path is None:
                self._blocks.clear()
            else:
                rel = _normalize_path(path)
                for key in [k for k in self._blocks if k[0] == rel]:
                    del self._blocks[key]

    # -- path helpers --------------------------------------------------

    @classmethod
    def _strip_protocol(cls, path: object) -> str:
        return _display_path(_normalize_path(path))

    def _entry(self, path: object) -> Optional[Entry]:
        rel = _normalize_path(path)
        if not rel:
            return None
        return self._entries_map().get(rel)

    def _is_dir(self, rel: str) -> bool:
        if not rel:
            return True
        entries = self._entries_map()
        entry = entries.get(rel)
        if entry is not None:
            return entry.is_dir
        prefix = rel + "/"
        return any(key.startswith(prefix) for key in entries)

    # -- fsspec listing / metadata ------------------------------------

    def info(self, path: object, **kwargs: Any) -> dict[str, Any]:
        rel = _normalize_path(path)
        with self._lock:
            entries = self._entries_map()
            if not rel:
                return {"name": "/", "size": 0, "type": "directory"}
            entry = entries.get(rel)
            if entry is None:
                if self._is_dir(rel):
                    return {"name": _display_path(rel), "size": 0, "type": "directory"}
                raise FileNotFoundError(f"path not found in image: {path}")
            is_dir = entry.is_dir
            record: dict[str, Any] = {
                "name": _display_path(rel),
                "size": 0 if is_dir else entry.size,
                "type": "directory" if is_dir else "file",
                "mtime": entry.mtime_ns,
                "mode": entry.mode,
                "inode": entry.inode,
                "kind": entry.kind,
            }
            return record

    def ls(self, path: object, detail: bool = True, **kwargs: Any) -> list[Any]:
        rel = _normalize_path(path)
        with self._lock:
            entries = self._entries_map()
            if rel and rel in entries and entries[rel].is_file:
                records = [self.info(rel)]
            else:
                if rel and not self._is_dir(rel):
                    raise FileNotFoundError(f"path not found in image: {path}")
                children: dict[str, Entry] = {}
                prefix = f"{rel}/" if rel else ""
                for key, entry in entries.items():
                    if not key.startswith(prefix):
                        continue
                    remainder = key[len(prefix) :]
                    if "/" in remainder:
                        child = prefix + remainder.split("/", 1)[0]
                        children.setdefault(child, Entry(child, 0, 0o755, 0, 0, "dir"))
                    else:
                        children[key] = entry
                records = [self.info(child) for child in sorted(children)]
        if detail:
            return records
        return [record["name"] for record in records]

    def exists(self, path: object, **kwargs: Any) -> bool:
        try:
            self.info(path)
            return True
        except FileNotFoundError:
            return False

    def isfile(self, path: object) -> bool:
        try:
            return self.info(path)["type"] == "file"
        except FileNotFoundError:
            return False

    def isdir(self, path: object) -> bool:
        try:
            return self.info(path)["type"] == "directory"
        except FileNotFoundError:
            return False

    # -- reading -------------------------------------------------------

    def _read_range(self, rel: str, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        with self._lock:
            image = self._open_image
            if self.cache_size == 0 or self.block_size <= 0:
                return image.read_range(rel, offset, length)
            end = offset + length
            first_block = offset // self.block_size
            last_block = (end - 1) // self.block_size
            chunks: list[bytes] = []
            for block in range(first_block, last_block + 1):
                key = (rel, block)
                cached = self._blocks.get(key)
                if cached is None:
                    start = block * self.block_size
                    cached = image.read_range(rel, start, self.block_size)
                    self._blocks[key] = cached
                    self._blocks.move_to_end(key)
                    while len(self._blocks) > self.cache_size:
                        self._blocks.popitem(last=False)
                else:
                    self._blocks.move_to_end(key)
                chunks.append(cached)
            data = b"".join(chunks)
            begin = offset - first_block * self.block_size
            return data[begin : begin + length]

    def cat_file(
        self, path: object, start: Optional[int] = None, end: Optional[int] = None, **kwargs: Any
    ) -> bytes:
        rel = _normalize_path(path)
        info = self.info(rel)
        if info["type"] != "file":
            raise IsADirectoryError(f"not a file: {path}")
        size = info["size"]
        offset = 0 if start is None else max(0, int(start))
        limit = size if end is None else max(offset, min(size, int(end)))
        if offset >= size or limit <= offset:
            return b""
        return self._read_range(rel, offset, limit - offset)

    def _open(
        self,
        path: object,
        mode: str = "rb",
        block_size: Optional[int] = None,
        autocommit: bool = True,
        cache_options: Optional[dict[str, Any]] = None,
        **kwargs: Any,
    ) -> LimniFSFile:
        if any(flag in mode for flag in ("w", "a", "x", "+")):
            raise ValueError("LimniFS images are immutable; only read modes are supported")
        rel = _normalize_path(path)
        info = self.info(rel)
        if info["type"] != "file":
            raise IsADirectoryError(f"not a file: {path}")
        return LimniFSFile(self, rel, info["size"])

    # -- read-only surface --------------------------------------------

    def _readonly(self, *args: Any, **kwargs: Any) -> None:
        raise NotImplementedError("LimniFS images are immutable (read-only)")

    mkdir = _readonly
    makedirs = _readonly
    rmdir = _readonly
    rm_file = _readonly
    rm = _readonly
    mv = _readonly
    cp_file = _readonly
    touch = _readonly
    pipe_file = _readonly
    put_file = _readonly


def _register() -> None:
    try:
        import fsspec  # type: ignore

        fsspec.register_implementation("lim", LimniFSFileSystem, clobber=True)
    except Exception:  # pragma: no cover - best-effort registration
        pass


_register()

__all__ = ["LimniFSFile", "LimniFSFileSystem"]
