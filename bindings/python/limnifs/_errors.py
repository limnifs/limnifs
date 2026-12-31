"""Exception hierarchy for the LimniFS Python bindings."""

from __future__ import annotations


class LimnifsError(Exception):
    """Base class for every error raised by the `limnifs` package."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


class InvalidArgumentError(LimnifsError, ValueError):
    """An argument was NULL, not valid UTF-8, or otherwise invalid (status 1)."""


class LimnifsIOError(LimnifsError, OSError):
    """A filesystem I/O operation failed (status 2)."""


class CorruptError(LimnifsError):
    """The image, manifest, metadata or a structure is malformed (status 3)."""


class NotFoundError(LimnifsError):
    """The requested path is not present in the image (status 4)."""


class UnsupportedError(LimnifsError):
    """The requested feature or operation is unavailable (status 5)."""


class ConfigError(LimnifsError):
    """Invalid configuration or profile name (status 6)."""


class PanicError(LimnifsError):
    """An internal panic was caught at the FFI boundary (status 7)."""


class AllocationError(LimnifsError):
    """Memory allocation failed or a size overflowed (status 8)."""


class NativeLibraryUnavailable(LimnifsError):
    """`liblimnifs` could not be located or loaded.

    When raised at the top level of `limnifs.open` / `limnifs.verify_manifest`,
    the pure-Python manifest-only fallback is used instead. It is raised
    directly by `limnifs.create` and by content operations on a fallback
    handle.
    """
