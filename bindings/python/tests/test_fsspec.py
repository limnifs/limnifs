"""Tests for the optional fsspec adapter (skipped without fsspec/liblimnifs)."""

from __future__ import annotations

import io
import os
import tempfile
import unittest
from pathlib import Path

import limnifs
from limnifs import _ffi

try:
    import fsspec
    from limnifs.fsspec import LimniFSFile, LimniFSFileSystem

    HAVE_FSSPEC = True
except ImportError:  # pragma: no cover - optional dependency
    HAVE_FSSPEC = False

HAVE_NATIVE = _ffi.available()
requires = unittest.skipUnless(
    HAVE_NATIVE and HAVE_FSSPEC, "needs liblimnifs and fsspec"
)

HELLO = b"hello limnifs\n"
BIG = bytes((i * 37 + 11) % 251 for i in range(48_000))


@requires
class FsspecTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="limnifs-fsspec-test-")
        self.tmp = Path(self._tmp.name)
        self.src = self.tmp / "src"
        (self.src / "sub").mkdir(parents=True)
        (self.src / "hello.txt").write_bytes(HELLO)
        (self.src / "empty.txt").write_bytes(b"")
        (self.src / "sub" / "big.bin").write_bytes(BIG)
        self.image = self.tmp / "data.lim"
        limnifs.create(self.src, self.image)
        self.fs = LimniFSFileSystem(str(self.image), block_size=1024, cache_size=4)

    def tearDown(self):
        self.fs.close()
        self._tmp.cleanup()

    def test_listing_and_info(self):
        root = self.fs.ls("/")
        names = {entry["name"] for entry in root}
        self.assertEqual(names, {"/empty.txt", "/hello.txt", "/sub"})
        self.assertEqual(self.fs.ls("/sub", detail=False), ["/sub/big.bin"])
        self.assertEqual(self.fs.ls("sub", detail=False), ["/sub/big.bin"])

        info = self.fs.info("/sub/big.bin")
        self.assertEqual(info["type"], "file")
        self.assertEqual(info["size"], len(BIG))
        self.assertTrue(self.fs.isfile("/sub/big.bin"))
        self.assertFalse(self.fs.isdir("/sub/big.bin"))
        self.assertTrue(self.fs.isdir("/sub"))
        self.assertTrue(self.fs.exists("/empty.txt"))
        self.assertFalse(self.fs.exists("/missing"))
        self.assertEqual(self.fs.info("/")["type"], "directory")

        with self.assertRaises(FileNotFoundError):
            self.fs.info("/missing")
        with self.assertRaises(FileNotFoundError):
            self.fs.ls("/missing")
        with self.assertRaises(ValueError):
            self.fs.info("/../outside")

    def test_cat_file_and_ranges(self):
        self.assertEqual(self.fs.cat_file("/hello.txt"), HELLO)
        self.assertEqual(self.fs.cat_file("/sub/big.bin", start=100, end=612), BIG[100:612])
        self.assertEqual(self.fs.cat_file("/sub/big.bin", start=100), BIG[100:])
        self.assertEqual(self.fs.cat_file("/empty.txt"), b"")
        self.assertEqual(self.fs.cat_file("/sub/big.bin", start=len(BIG) + 1), b"")
        self.assertEqual(self.fs.cat_file("/sub/big.bin", start=0, end=0), b"")
        with self.assertRaises(IsADirectoryError):
            self.fs.cat_file("/sub")

    def test_open_seek_read(self):
        with self.fs.open("/sub/big.bin", "rb") as handle:
            self.assertIsInstance(handle, LimniFSFile)
            self.assertEqual(handle.size, len(BIG))
            self.assertEqual(handle.read(5), BIG[:5])
            self.assertEqual(handle.tell(), 5)
            self.assertEqual(handle.seek(1000), 1000)
            self.assertEqual(handle.read(512), BIG[1000:1512])
            self.assertEqual(handle.seek(-10, io.SEEK_END), len(BIG) - 10)
            self.assertEqual(handle.read(), BIG[-10:])
            self.assertEqual(handle.read(1), b"")
            self.assertEqual(handle.seek(0), 0)
            self.assertEqual(handle.read(), BIG)

        with self.fs.open("/sub/big.bin", "rb") as handle:
            self.assertEqual(handle.readline(), BIG.split(b"\n", 1)[0] + b"\n")
            buffer = bytearray(64)
            handle.seek(0)
            count = handle.readinto(buffer)
            self.assertEqual(count, 64)
            self.assertEqual(bytes(buffer), BIG[:64])

        with self.assertRaises(ValueError):
            self.fs.open("/sub/big.bin", "wb")
        with self.assertRaises(IsADirectoryError):
            self.fs.open("/sub", "rb")

    def test_read_only_surface(self):
        with self.assertRaises(NotImplementedError):
            self.fs.mkdir("/new")
        with self.assertRaises(NotImplementedError):
            self.fs.rm("/hello.txt")

    def test_registered_protocol_and_pickle(self):
        self.assertIs(fsspec.filesystem("lim", image=str(self.image)).__class__, LimniFSFileSystem)
        clone = self.fs.__reduce__()
        rebuilt = clone[0](*clone[1])
        try:
            self.assertEqual(rebuilt.cat_file("/hello.txt"), HELLO)
        finally:
            rebuilt.close()

    def test_invalidate_cache_keeps_reading(self):
        self.assertEqual(self.fs.cat_file("/sub/big.bin", start=0, end=2048), BIG[:2048])
        self.fs.invalidate_cache()
        self.assertEqual(self.fs.cat_file("/sub/big.bin", start=0, end=2048), BIG[:2048])
        self.fs.invalidate_cache("/sub")
        self.assertEqual(self.fs.ls("/", detail=False), ["/empty.txt", "/hello.txt", "/sub"])


if __name__ == "__main__":
    unittest.main()
