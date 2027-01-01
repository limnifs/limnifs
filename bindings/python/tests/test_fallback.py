"""Pure-Python fallback tests: BLAKE3/parser parity with the native library."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import limnifs
from limnifs import _ffi, _pure
from limnifs._errors import CorruptError, NativeLibraryUnavailable

HAVE_NATIVE = _ffi.available()
requires_native = unittest.skipUnless(HAVE_NATIVE, "liblimnifs is not available")


def make_source_tree(root: Path) -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "a.txt").write_bytes(b"alpha\n")
    (root / "sub").mkdir(exist_ok=True)
    (root / "sub" / "big.bin").write_bytes(bytes((i * 13 + 7) % 251 for i in range(20_000)))


class PureFormatTest(unittest.TestCase):
    def test_rejects_junk(self):
        for junk in (b"", b"not a manifest", b"LMFS" + b"\x00" * 12):
            with self.assertRaises(CorruptError):
                _pure.manifest_root_bytes(junk)

    def test_rejects_non_bytes(self):
        with self.assertRaises(TypeError):
            _pure.manifest_root_bytes("text")  # type: ignore[arg-type]

    def test_truncated_manifest_is_rejected(self):
        # A valid header followed by nothing must fail as corrupt rather
        # than crash or produce a root.
        header = b"LMFS" + (1).to_bytes(2, "little") * 3 + b"\x00" * 6
        with self.assertRaises(CorruptError):
            _pure.manifest_root_bytes(header)
        with self.assertRaises(CorruptError):
            _pure.manifest_root_bytes(header + b"\x01")


@requires_native
class PureParityTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="limnifs-py-pure-")
        self.tmp = Path(self._tmp.name)
        self.src = self.tmp / "src"
        make_source_tree(self.src)

    def tearDown(self):
        self._tmp.cleanup()

    def _check_parity(self, image_path: Path, root: str):
        manifest = image_path.read_bytes()
        self.assertEqual(_pure.manifest_root_bytes(manifest), root)
        # pure root works on a manifest-only copy too
        only = self.tmp / "only"
        only.mkdir(exist_ok=True)
        copy = only / "x.lim"
        copy.write_bytes(manifest)
        self.assertEqual(_pure.manifest_root_bytes(copy.read_bytes()), root)
        with limnifs._pure.open_fallback(str(copy)) as image:
            self.assertEqual(image.merkle_root, root)
            self.assertTrue(image.manifest_only)
            self.assertEqual(image.verify(), {"ok": True, "merkle_root": root})
            with self.assertRaises(NativeLibraryUnavailable):
                image.list()

    def test_root_parity_across_profiles(self):
        for profile in (None, "max-speed", "balanced"):
            with self.subTest(profile=profile):
                out = self.tmp / f"img-{profile or 'default'}.lim"
                root = limnifs.create(self.src, out, profile)
                self.assertTrue(root.startswith("b3:"))
                self.assertEqual(_pure.manifest_root_bytes(out.read_bytes()), root)
                self._check_parity(out, root)

    def test_root_parity_with_delta_linkage_trailer(self):
        out = self.tmp / "img.lim"
        root = limnifs.create(self.src, out)
        manifest = out.read_bytes()
        delta = b"\x01" + bytes(32) + (0).to_bytes(4, "little")  # 37-byte delta linkage
        extended = manifest + delta
        extended_path = self.tmp / "layer.lim"
        extended_path.write_bytes(extended)
        native_root = limnifs.verify_manifest_bytes(extended)
        pure_root = _pure.manifest_root_bytes(extended)
        self.assertEqual(pure_root, native_root)
        self.assertNotEqual(native_root, root)

    def test_forced_pure_python_subprocess(self):
        image = self.tmp / "img.lim"
        root = limnifs.create(self.src, image)
        source_root = Path(__file__).resolve().parents[1]
        env = dict(os.environ)
        env["LIMNIFS_PURE_PYTHON"] = "1"
        env.pop("LIMNIFS_LIBRARY", None)
        env["PYTHONPATH"] = str(source_root) + os.pathsep + env.get("PYTHONPATH", "")
        script = r"""
import sys
import limnifs
from limnifs._errors import NativeLibraryUnavailable
from limnifs._pure import PureImage

image_path, expected_root, src_dir, out_path = sys.argv[1:5]
assert not limnifs.native_available(), "native library should be disabled"
img = limnifs.open(image_path)
assert isinstance(img, PureImage), type(img)
assert img.manifest_only is True
assert img.merkle_root == expected_root
assert img.verify() == {"ok": True, "merkle_root": expected_root}
assert limnifs.verify_manifest(image_path) == expected_root
with open(image_path, "rb") as fh:
    assert limnifs.verify_manifest_bytes(fh.read()) == expected_root
for op in (lambda: img.list(), lambda: img.stat("a.txt"), lambda: img.read("a.txt"),
           lambda: img.read_range("a.txt", 0, 1), lambda: img.extract(sys.argv[4] + ".d"),
           lambda: img.extract_file("a.txt", sys.argv[4] + ".f"),
           lambda: img.verify(deep=True)):
    try:
        op()
    except NativeLibraryUnavailable:
        pass
    else:
        raise SystemExit("operation unexpectedly succeeded")
try:
    limnifs.create(src_dir, out_path)
except NativeLibraryUnavailable:
    pass
else:
    raise SystemExit("create unexpectedly succeeded")
with img:
    pass
print("pure-ok")
"""
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                script,
                str(image),
                root,
                str(self.src),
                str(self.tmp / "out.lim"),
            ],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("pure-ok", proc.stdout)
        self.assertFalse((self.tmp / "out.lim").exists())

    def test_pure_verify_manifest_matches_native_bytes(self):
        image = self.tmp / "img.lim"
        root = limnifs.create(self.src, image)
        data = image.read_bytes()
        self.assertEqual(_pure.manifest_root_bytes(data), root)
        self.assertEqual(_pure.manifest_root_bytes(bytearray(data)), root)
        self.assertEqual(_pure.manifest_root_bytes(memoryview(data)), root)


if __name__ == "__main__":
    unittest.main()
