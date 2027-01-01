"""End-to-end tests of the native ctypes bindings (skipped without liblimnifs)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

import limnifs
from limnifs import _ffi
from limnifs._errors import (
    ConfigError,
    CorruptError,
    InvalidArgumentError,
    LimnifsError,
    LimnifsIOError,
    NotFoundError,
    UnsupportedError,
)

HAVE_NATIVE = _ffi.available()
requires_native = unittest.skipUnless(HAVE_NATIVE, "liblimnifs is not available")

HELLO = b"hello limnifs\n"
BIG = bytes((i * 37 + 11) % 251 for i in range(48_000))


def make_source_tree(root: Path) -> None:
    (root / "sub").mkdir(parents=True)
    (root / "hello.txt").write_bytes(HELLO)
    (root / "empty.txt").write_bytes(b"")
    (root / "sub" / "big.bin").write_bytes(BIG)
    if os.name == "posix":
        os.symlink("hello.txt", root / "hello-link")


@requires_native
class ApiTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="limnifs-py-test-")
        self.tmp = Path(self._tmp.name)
        self.src = self.tmp / "src"
        make_source_tree(self.src)
        self.image = self.tmp / "truth.lim"
        self.root = limnifs.create(self.src, self.image)

    def tearDown(self):
        self._tmp.cleanup()

    def test_version_and_native(self):
        self.assertTrue(limnifs.native_available())
        self.assertTrue(limnifs.__version__.startswith("0.4."))
        self.assertEqual(_ffi.native().version(), limnifs.__version__)
        self.assertEqual(_ffi.native().abi_version(), 1)

    def test_create_verify_open_roundtrip(self):
        self.assertTrue(self.root.startswith("b3:"))
        self.assertTrue(self.image.is_file())
        # at least one sidecar next to the manifest
        self.assertGreaterEqual(len(list(self.tmp.iterdir())), 3)

        self.assertEqual(limnifs.verify_manifest(self.image), self.root)
        self.assertEqual(limnifs.verify_manifest_bytes(self.image.read_bytes()), self.root)

        with limnifs.open(self.image) as image:
            self.assertEqual(image.merkle_root, self.root)
            self.assertFalse(image.manifest_only)
            self.assertEqual(image.path, str(self.image))

            entries = image.list()
            paths = [e.path for e in entries]
            self.assertEqual(paths, sorted(paths))
            self.assertNotIn("", paths)
            for expected in ("hello.txt", "empty.txt", "sub", "sub/big.bin"):
                self.assertIn(expected, paths)

            big_entry = next(e for e in entries if e.path == "sub/big.bin")
            self.assertEqual(big_entry.size, len(BIG))
            self.assertTrue(big_entry.is_file)
            self.assertEqual(big_entry.kind, "file")
            sub_entry = next(e for e in entries if e.path == "sub")
            self.assertTrue(sub_entry.is_dir)
            if os.name == "posix":
                link = next(e for e in entries if e.path == "hello-link")
                self.assertTrue(link.is_symlink)

            self.assertEqual(image.stat("hello.txt").size, len(HELLO))
            self.assertEqual(image.stat("/sub/big.bin").path, "sub/big.bin")
            self.assertEqual(image.stat("sub").kind, "dir")

            self.assertEqual(image.read("hello.txt"), HELLO)
            self.assertEqual(image.read("sub/big.bin"), BIG)
            self.assertEqual(image.read("empty.txt"), b"")

            self.assertEqual(image.read_range("sub/big.bin", 1000, 512), BIG[1000:1512])
            self.assertEqual(image.read_range("sub/big.bin", 1000), BIG[1000:])
            self.assertEqual(image.read_range("sub/big.bin", len(BIG) + 10), b"")
            self.assertEqual(image.read_range("sub/big.bin", len(BIG) - 10, 64), BIG[-10:])
            self.assertEqual(image.read_range("sub/big.bin", 0, 0), b"")

            self.assertEqual(image.verify(), {"ok": True, "merkle_root": self.root})
            report = image.verify(deep=True)
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["merkle_root"], self.root)
            self.assertGreaterEqual(report["drops_verified"], 1)
            self.assertEqual(report["drops_failed"], [])
            self.assertEqual(report["missing_drops"], [])
            self.assertEqual(report["plaintext_bytes"], len(BIG))

            dest = self.tmp / "out"
            image.extract(dest)
            self.assertEqual((dest / "hello.txt").read_bytes(), HELLO)
            self.assertEqual((dest / "empty.txt").read_bytes(), b"")
            self.assertEqual((dest / "sub" / "big.bin").read_bytes(), BIG)
            if os.name == "posix":
                self.assertTrue((dest / "hello-link").is_symlink())
                self.assertEqual(os.readlink(dest / "hello-link"), "hello.txt")

            one = self.tmp / "one" / "nested" / "big.bin"
            image.extract_file("sub/big.bin", one)
            self.assertEqual(one.read_bytes(), BIG)

            image.close()
            self.assertTrue(image.closed)
            with self.assertRaises(LimnifsError):
                image.list()
            image.close()  # idempotent

    def test_manifest_only_mode(self):
        only = self.tmp / "only"
        only.mkdir()
        manifest = only / "x.lim"
        shutil.copyfile(self.image, manifest)

        with limnifs.open(manifest) as image:
            self.assertTrue(image.manifest_only)
            self.assertEqual(image.merkle_root, self.root)
            entries = image.list()
            self.assertTrue(any(e.path == "sub/big.bin" and e.size == len(BIG) for e in entries))
            self.assertEqual(image.stat("hello.txt").size, len(HELLO))
            self.assertEqual(image.verify(), {"ok": True, "merkle_root": self.root})
            with self.assertRaises(UnsupportedError):
                image.read("hello.txt")
            with self.assertRaises(UnsupportedError):
                image.read_range("hello.txt", 0, 4)
            with self.assertRaises(UnsupportedError):
                image.extract(self.tmp / "out")
            with self.assertRaises(UnsupportedError):
                image.extract_file("hello.txt", self.tmp / "out.txt")
            with self.assertRaises(UnsupportedError):
                image.verify(deep=True)
        self.assertEqual(limnifs.verify_manifest(manifest), self.root)

    def test_manifest_only_relative_x_lim(self):
        # Acceptance (#665): `limnifs.open("x.lim")` reads a manifest-only
        # image by its relative name from the working directory.
        only = self.tmp / "only-rel"
        only.mkdir()
        shutil.copyfile(self.image, only / "x.lim")
        cwd = os.getcwd()
        os.chdir(only)
        try:
            with limnifs.open("x.lim") as image:
                self.assertTrue(image.manifest_only)
                self.assertEqual(image.merkle_root, self.root)
                paths = [e.path for e in image.list()]
                self.assertIn("hello.txt", paths)
                self.assertIn("sub/big.bin", paths)
                self.assertEqual(image.stat("hello.txt").size, len(HELLO))
                self.assertEqual(image.verify(), {"ok": True, "merkle_root": self.root})
                with self.assertRaises(UnsupportedError):
                    image.read("hello.txt")
            self.assertEqual(limnifs.verify_manifest("x.lim"), self.root)
        finally:
            os.chdir(cwd)

    def test_errors(self):
        with self.assertRaises(LimnifsIOError):
            limnifs.open(self.tmp / "missing.lim")
        with self.assertRaises(LimnifsIOError):
            limnifs.open(self.tmp)  # a directory, not a manifest
        with self.assertRaises(CorruptError):
            limnifs.verify_manifest_bytes(b"not a manifest")
        with self.assertRaises(CorruptError):
            limnifs.verify_manifest_bytes(b"")
        with self.assertRaises(ConfigError):
            limnifs.create(self.src, self.tmp / "x.lim", "no-such-profile")
        self.assertFalse((self.tmp / "x.lim").exists())
        with self.assertRaises(InvalidArgumentError):
            limnifs.create(self.src, str(self.tmp / "bad\0name.lim"))
        with self.assertRaises(TypeError):
            limnifs.verify_manifest_bytes("a string")
        with limnifs.open(self.image) as image:
            with self.assertRaises(NotFoundError):
                image.stat("nope.txt")
            with self.assertRaises(CorruptError):
                image.read("nope.txt")
            with self.assertRaises(CorruptError):
                image.extract_file("sub", self.tmp / "out")
            with self.assertRaises(InvalidArgumentError):
                image.read_range("hello.txt", -1, 1)
            with self.assertRaises(InvalidArgumentError):
                image.read_range("hello.txt", 0, -1)

    def test_profile_create(self):
        out = self.tmp / "fast.lim"
        root = limnifs.create(self.src, out, "max-speed")
        self.assertTrue(root.startswith("b3:"))
        with limnifs.open(out) as image:
            report = image.verify(deep=True)
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["merkle_root"], root)

    def test_module_cli(self):
        from limnifs.__main__ import main

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["verify", str(self.image)]), 0)
        self.assertEqual(buf.getvalue().strip(), self.root)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["ls", str(self.image)]), 0)
        self.assertIn("hello.txt", buf.getvalue())

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            self.assertEqual(main(["verify", str(self.tmp / "missing.lim")]), 1)
        self.assertEqual(out_buf.getvalue(), "")
        self.assertIn("error:", err_buf.getvalue())

    def test_verify_reports_changed_manifest(self):
        with limnifs.open(self.image) as image:
            self.assertTrue(image.verify()["ok"])
            # Corrupt the manifest after open: shallow verify recomputes
            # from disk and must either disagree or fail as corrupt.
            image_bytes = bytearray(self.image.read_bytes())
            image_bytes[-1] ^= 0xFF
            self.image.write_bytes(image_bytes)
            try:
                result = image.verify()
            except CorruptError:
                return
            self.assertFalse(result["ok"])

    def test_json_shapes(self):
        with limnifs.open(self.image) as image:
            raw = _ffi.native().list_json(image._check())
            entries = json.loads(raw)
            self.assertIsInstance(entries, list)
            for item in entries:
                self.assertEqual(
                    set(item), {"path", "inode", "mode", "size", "mtime_ns", "kind"}
                )
            raw = _ffi.native().stat_json(image._check(), "hello.txt")
            self.assertEqual(
                set(json.loads(raw)),
                {"path", "inode", "mode", "size", "mtime_ns", "kind"},
            )


if __name__ == "__main__":
    unittest.main()
