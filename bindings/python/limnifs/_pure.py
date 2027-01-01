"""Dependency-free pure-Python fallback for manifest-level operations.

When ``liblimnifs`` cannot be loaded (or ``LIMNIFS_PURE_PYTHON=1`` is
set), the package still works for manifest-level operations:

- :func:`manifest_root_bytes` recomputes a manifest's ``ManifestRoot``
  (``b3:...``) from its section bytes using a bundled pure-Python BLAKE3
  implementation (stdlib only, no third-party modules).
- :func:`open_fallback` returns a :class:`PureImage` exposing
  ``merkle_root`` and ``verify(deep=False)``; content and metadata
  operations raise :class:`NativeLibraryUnavailable` because they need
  the slab reader and codecs in the native library.

Supported manifests: required sections, the feature-flags section
(required unknown flags fail closed), the 37-byte (or trailing) delta
linkage section, and manifests without EC/DMS sections. Images with EC
(flag ``0x0001``) or DMS (flag ``0x0002``) sections raise
:class:`PureUnsupportedError` rather than guessing a root. Compressed
metadata is not decompressed (the Merkle root commits to the metadata
hash, not the inline bytes), so malformed compressed inline metadata
that the native parser would reject is not detected here.
"""

from __future__ import annotations

from pathlib import Path

from ._errors import CorruptError, LimnifsIOError, NativeLibraryUnavailable, UnsupportedError

MERKLE_DOMAIN_SEPARATOR = b"limnifs/v1"
_DELTA_FIXED_LEN = 1 + 32 + 4

_KNOWN_FEATURE_FLAGS = frozenset(
    {
        0x0001,  # EC
        0x0002,  # DMS
        0x0003,  # slab-hints
        0x0004,  # vault-ref
        0x0010,  # file: locator
        0x0011,  # http: locator
        0x0012,  # https: locator
        0x0013,  # s3: locator
        0x0014,  # ipfs: locator
        0x0020,  # zstd codec
        0x0021,  # lzma codec
        0x0022,  # brotli codec
        0x0100,  # solid-blocks-v2
        0x0101,  # rename-ops
        0x0102,  # dms-time-lock
    }
)


class PureFormatError(CorruptError):
    """The manifest is structurally malformed (pure-Python parser)."""


class PureUnsupportedError(UnsupportedError):
    """The manifest uses a feature the pure-Python fallback does not parse."""


# ---------------------------------------------------------------------------
# BLAKE3-256 (pure Python, reference construction)
# ---------------------------------------------------------------------------

_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1
_CHUNK_END = 2
_PARENT = 4
_ROOT = 8
_BLOCK_LEN = 64
_CHUNK_LEN = 1024
_MASK32 = 0xFFFFFFFF


def _rotr(value: int, bits: int) -> int:
    return ((value >> bits) | ((value << (32 - bits)) & _MASK32)) & _MASK32


def _g(state, a, b, c, d, mx, my):
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr(state[b] ^ state[c], 7)


def _round(state, m):
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(cv, block_words, counter, block_len, flags):
    state = list(cv) + list(_IV[:4]) + [
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len & _MASK32,
        flags & _MASK32,
    ]
    m = list(block_words)
    for round_index in range(7):
        _round(state, m)
        if round_index != 6:
            m = [m[i] for i in _MSG_PERMUTATION]
    return [(state[i] ^ state[i + 8]) & _MASK32 for i in range(8)]


def _words(block: bytes) -> list[int]:
    if len(block) < _BLOCK_LEN:
        block = block + b"\x00" * (_BLOCK_LEN - len(block))
    return [int.from_bytes(block[i : i + 4], "little") for i in range(0, _BLOCK_LEN, 4)]


def _chunk_output(chunk: bytes, counter: int):
    """Chaining value, final-block words/len, and flags for one chunk."""
    cv = list(_IV)
    blocks_compressed = 0
    pos = 0
    while len(chunk) - pos > _BLOCK_LEN:
        block = chunk[pos : pos + _BLOCK_LEN]
        start = _CHUNK_START if blocks_compressed == 0 else 0
        cv = _compress(cv, _words(block), counter, _BLOCK_LEN, start)
        blocks_compressed += 1
        pos += _BLOCK_LEN
    final = chunk[pos:]
    flags = _CHUNK_END | (_CHUNK_START if blocks_compressed == 0 else 0)
    return cv, _words(final), len(final), flags


def _chunk_cv(chunk: bytes, counter: int) -> list[int]:
    cv, words, block_len, flags = _chunk_output(chunk, counter)
    return _compress(cv, words, counter, block_len, flags)


def _chunk_root(chunk: bytes, counter: int) -> list[int]:
    cv, words, block_len, flags = _chunk_output(chunk, counter)
    return _compress(cv, words, counter, block_len, flags | _ROOT)


def _parent_cv(left: list[int], right: list[int]) -> list[int]:
    return _compress(_IV, left + right, 0, _BLOCK_LEN, _PARENT)


def _parent_root(left: list[int], right: list[int]) -> list[int]:
    return _compress(_IV, left + right, 0, _BLOCK_LEN, _PARENT | _ROOT)


def _subtree_cv(data: bytes, counter: int) -> list[int]:
    if len(data) <= _CHUNK_LEN:
        return _chunk_cv(data, counter)
    chunk_count = (len(data) + _CHUNK_LEN - 1) // _CHUNK_LEN
    left_chunks = 1 << ((chunk_count - 1).bit_length() - 1)
    left_len = left_chunks * _CHUNK_LEN
    left = _subtree_cv(data[:left_len], counter)
    right = _subtree_cv(data[left_len:], counter + left_chunks)
    return _parent_cv(left, right)


def blake3(data: bytes) -> bytes:
    """BLAKE3-256 digest of ``data`` as 32 bytes."""
    if len(data) <= _CHUNK_LEN:
        words = _chunk_root(data, 0)
    else:
        chunk_count = (len(data) + _CHUNK_LEN - 1) // _CHUNK_LEN
        left_chunks = 1 << ((chunk_count - 1).bit_length() - 1)
        left_len = left_chunks * _CHUNK_LEN
        left = _subtree_cv(data[:left_len], 0)
        right = _subtree_cv(data[left_len:], left_chunks)
        words = _parent_root(left, right)
    return b"".join(word.to_bytes(4, "little") for word in words)


_BASE32_LOWER = "abcdefghijklmnopqrstuvwxyz234567"


def _base32_lower_no_pad(data: bytes) -> str:
    out: list[str] = []
    buffer = 0
    bits = 0
    for byte in data:
        buffer = (buffer << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(_BASE32_LOWER[(buffer >> bits) & 0x1F])
    if bits:
        out.append(_BASE32_LOWER[(buffer << (5 - bits)) & 0x1F])
    return "".join(out)


# ---------------------------------------------------------------------------
# Manifest section parser (root-relevant sections)
# ---------------------------------------------------------------------------


class _Cursor:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.data = data
        self.pos = pos

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, size: int, what: str) -> bytes:
        if size < 0 or self.pos + size > len(self.data):
            raise PureFormatError(
                f"manifest truncated while reading {what}: need {size} bytes at "
                f"offset {self.pos}, have {self.remaining()}"
            )
        out = self.data[self.pos : self.pos + size]
        self.pos += size
        return out

    def u8(self, what: str) -> int:
        return self.take(1, what)[0]

    def u16(self, what: str) -> int:
        return int.from_bytes(self.take(2, what), "little")

    def u32(self, what: str) -> int:
        return int.from_bytes(self.take(4, what), "little")

    def u64(self, what: str) -> int:
        return int.from_bytes(self.take(8, what), "little")


def _parse_feature_flags(cursor: _Cursor) -> set[int]:
    version = cursor.u8("feature_flags version")
    if version != 1:
        raise PureUnsupportedError(
            f"feature_flags section version {version} (supported: 1)"
        )
    count = cursor.u32("feature_flags entry_count")
    if cursor.remaining() < count * 3:
        raise PureFormatError("manifest truncated while reading feature_flags entries")
    flags: set[int] = set()
    for index in range(count):
        flag_id = cursor.u16("feature_flags flag_id")
        required = cursor.u8("feature_flags required byte")
        if flag_id == 0:
            raise PureFormatError(
                f"feature_flags entry {index}: flag_id 0x0000 is reserved"
            )
        if required not in (0, 1):
            raise PureFormatError(
                f"feature_flags entry {index}: required byte must be 0x00 or 0x01"
            )
        if flag_id in flags:
            raise PureFormatError(
                f"feature_flags entry {index}: duplicate flag_id 0x{flag_id:04x}"
            )
        flags.add(flag_id)
        if required == 1 and flag_id not in _KNOWN_FEATURE_FLAGS:
            raise PureUnsupportedError(
                f"unknown required feature flag 0x{flag_id:04x}"
            )
    return flags


def _parse_locators(cursor: _Cursor, count: int, what: str) -> None:
    if cursor.remaining() < count * 8:
        raise PureFormatError(f"manifest truncated while reading {what} locators")
    for index in range(count):
        length = cursor.u32(f"{what} locator length")
        if length < 4 or length > 4096:
            raise PureFormatError(
                f"{what} locator {index}: length {length} out of range (4..=4096)"
            )
        raw = cursor.take(length, f"{what} locator uri")
        try:
            uri = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PureFormatError(
                f"{what} locator {index}: URI is not valid UTF-8"
            ) from exc
        scheme, separator, rest = uri.partition(":")
        if not separator or not scheme or not rest:
            raise PureFormatError(f"{what} locator {index}: invalid URI {uri!r}")


def _parse_metadata_reference(cursor: _Cursor) -> bytes:
    version = cursor.u8("metadata_reference version")
    if version not in (1, 2):
        raise PureUnsupportedError(
            f"metadata_reference section version {version} (supported: 1, 2)"
        )
    metadata_hash = cursor.take(32, "metadata_reference hash")
    if version == 2:
        cursor.u32("metadata_reference uncompressed_len")
        cursor.u8("metadata_reference codec")
    locator_count = cursor.u32("metadata_reference locator_count")
    _parse_locators(cursor, locator_count, "metadata_reference")
    inline_len = cursor.u32("metadata_reference inline length")
    if inline_len > 1024 * 1024:
        raise PureFormatError(
            f"metadata_reference inline metadata length {inline_len} exceeds ceiling 1048576"
        )
    cursor.take(inline_len, "metadata_reference inline metadata")
    if locator_count == 0 and inline_len == 0:
        raise PureFormatError(
            "metadata_reference has neither inline data nor locators"
        )
    return metadata_hash


def _parse_slab_index(cursor: _Cursor) -> None:
    version = cursor.u8("slab_index version")
    if version != 1:
        raise PureUnsupportedError(f"slab_index section version {version} (supported: 1)")
    count = cursor.u32("slab_index entry_count")
    if cursor.remaining() < count * 44:
        raise PureFormatError("manifest truncated while reading slab_index entries")
    seen: set[tuple[int, bytes]] = set()
    for index in range(count):
        ordinal = cursor.u64("slab_index ordinal")
        digest = cursor.take(32, "slab_index hash")
        slab_id = (ordinal, digest)
        if slab_id in seen:
            raise PureFormatError(f"slab_index entry {index}: duplicate slab_id")
        seen.add(slab_id)
        locator_count = cursor.u32("slab_index locator_count")
        if locator_count == 0:
            raise PureFormatError(f"slab_index entry {index}: zero locators")
        _parse_locators(cursor, locator_count, "slab_index")


def _parse_history(cursor: _Cursor) -> None:
    version = cursor.u8("history version")
    if version != 1:
        raise PureUnsupportedError(f"history section version {version} (supported: 1)")
    count = cursor.u32("history entry_count")
    if count == 0:
        raise PureFormatError(
            "history entry_count is 0 (every image must have at least the build entry)"
        )
    if cursor.remaining() < count * 17:
        raise PureFormatError("manifest truncated while reading history entries")
    for index in range(count):
        op = cursor.u8("history op")
        if op == 0xFF:
            raise PureUnsupportedError(
                f"history entry {index}: extended opcode 0xFF is not supported"
            )
        if op not in (1, 2, 3, 4, 5):
            raise PureUnsupportedError(
                f"history entry {index}: reserved op 0x{op:02x}"
            )
        cursor.u64("history timestamp")
        input_count = cursor.u32("history input_count")
        cursor.take(input_count * 32, "history inputs")
        params_len = cursor.u32("history params_len")
        cursor.take(params_len, "history params")


def _delta_consumes_to_end(data: bytes, start: int) -> bool:
    """True iff a valid delta-linkage section starts at `start` and ends
    exactly at the end of `data` (mirrors core's normalize parse)."""
    try:
        cursor = _Cursor(data, start)
        if cursor.u8("delta linkage version") != 1:
            return False
        cursor.take(32, "delta linkage base root")
        count = cursor.u32("delta linkage tree_op_count")
        if count > cursor.remaining() // 6:
            return False
        for _ in range(count):
            op = cursor.u8("delta tree op")
            if op not in (1, 2, 3):
                return False
            path_len = cursor.u32("delta tree op path length")
            if path_len == 0:
                return False
            raw_path = cursor.take(path_len, "delta tree op path")
            try:
                path = raw_path.decode("utf-8")
            except UnicodeDecodeError:
                return False
            if "\0" in path or "//" in path:
                return False
            if op in (1, 3):
                cursor.take(8, "delta tree op inode number")
        return cursor.pos == len(data)
    except PureFormatError:
        return False


def _manifest_root_digest(data: bytes) -> bytes:
    cursor = _Cursor(data)
    header_start = cursor.pos
    if cursor.take(4, "manifest magic") != b"LMFS":
        raise PureFormatError("bad manifest magic: expected LMFS")
    cursor.take(2, "drop_store_version")
    cursor.take(2, "metadata_version")
    cursor.take(2, "manifest_version")
    reserved = cursor.take(6, "manifest reserved")
    if any(reserved):
        raise PureFormatError("manifest header reserved bytes must be zero")
    header_end = cursor.pos

    flags_start = cursor.pos
    flags = _parse_feature_flags(cursor)
    flags_end = cursor.pos

    metadata_reference_start = cursor.pos
    metadata_hash = _parse_metadata_reference(cursor)
    metadata_reference_end = cursor.pos

    slab_index_start = cursor.pos
    _parse_slab_index(cursor)
    slab_index_end = cursor.pos

    # EC/DMS sections advance the cursor before history; the fallback
    # refuses them rather than guessing their section lengths/hashes.
    if 0x0001 in flags or 0x0002 in flags:
        raise PureUnsupportedError(
            "pure-Python fallback cannot compute the Merkle root of an image with "
            "EC (0x0001) or DMS (0x0002) sections; use the native liblimnifs library"
        )

    history_start = cursor.pos
    _parse_history(cursor)
    history_end = cursor.pos

    remaining = len(data) - history_end
    delta_start = None
    if remaining > 0 and _delta_consumes_to_end(data, history_end):
        delta_start = history_end
    elif remaining >= _DELTA_FIXED_LEN and _delta_consumes_to_end(
        data, len(data) - _DELTA_FIXED_LEN
    ):
        delta_start = len(data) - _DELTA_FIXED_LEN

    empty = blake3(b"")
    delta_hash = blake3(data[delta_start:]) if delta_start is not None else empty
    slots = [
        metadata_hash,
        blake3(data[header_start:header_end]),
        blake3(data[flags_start:flags_end]),
        blake3(data[metadata_reference_start:metadata_reference_end]),
        blake3(data[slab_index_start:slab_index_end]),
        empty,  # crypto_params
        empty,  # ec_params
        empty,  # dms_policy
        delta_hash,
        blake3(data[history_start:history_end]),
    ]
    return blake3(MERKLE_DOMAIN_SEPARATOR + b"".join(slots))


def manifest_root_bytes(manifest: bytes) -> str:
    """Recompute a manifest's ``ManifestRoot`` (``b3:...``) in pure Python.

    Raises :class:`PureFormatError` for malformed manifests and
    :class:`PureUnsupportedError` for features the fallback does not
    parse (EC/DMS sections, unknown required flags).
    """
    if not isinstance(manifest, (bytes, bytearray, memoryview)):
        raise TypeError("manifest must be a bytes-like object")
    digest = _manifest_root_digest(bytes(manifest))
    return "b3:" + _base32_lower_no_pad(digest)


# ---------------------------------------------------------------------------
# Fallback image handle
# ---------------------------------------------------------------------------


def _native_needed(operation: str) -> NativeLibraryUnavailable:
    return NativeLibraryUnavailable(
        f"{operation} requires the native liblimnifs library; the pure-Python "
        "fallback only supports manifest-level verification. Build the library "
        "with `cargo build -p limnifs-capi`, set LIMNIFS_LIBRARY to it, or "
        "install a platform wheel that bundles it"
    )


class PureImage:
    """Manifest-only handle used when ``liblimnifs`` is unavailable.

    ``merkle_root`` and ``verify(deep=False)`` work in pure Python;
    every content or metadata operation raises
    :class:`NativeLibraryUnavailable`.
    """

    def __init__(self, path: str) -> None:
        self._path = path
        self._merkle_root = manifest_root_bytes(self._read_manifest())

    def _read_manifest(self) -> bytes:
        try:
            return Path(self._path).read_bytes()
        except OSError as exc:
            raise LimnifsIOError(f"read {self._path}: {exc}") from exc

    @property
    def path(self) -> str:
        return self._path

    @property
    def merkle_root(self) -> str:
        return self._merkle_root

    @property
    def manifest_only(self) -> bool:
        return True

    def verify(self, deep: bool = False) -> dict:
        if deep:
            raise _native_needed("deep verification")
        root = manifest_root_bytes(self._read_manifest())
        return {"ok": root == self._merkle_root, "merkle_root": root}

    def close(self) -> None:
        """No resources to release."""

    def __enter__(self) -> PureImage:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def list(self):
        raise _native_needed("list")

    def stat(self, path: str):
        raise _native_needed("stat")

    def read(self, path: str) -> bytes:
        raise _native_needed("read")

    def read_range(self, path: str, offset: int = 0, length: int | None = None) -> bytes:
        raise _native_needed("read_range")

    def extract(self, dest_dir) -> None:
        raise _native_needed("extract")

    def extract_file(self, path: str, dest_path) -> None:
        raise _native_needed("extract_file")


def open_fallback(path: str) -> PureImage:
    """Open a manifest-only fallback handle for ``path``."""
    return PureImage(path)
