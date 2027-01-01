"""BLAKE3 reference vectors for the pure-Python fallback."""

from __future__ import annotations

import unittest

from limnifs._pure import _base32_lower_no_pad, blake3

# BLAKE3-256 of bytes(i % 251 for i in range(length)), generated with
# the official Rust/Python blake3 implementations.
VECTORS = [
    (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"),
    (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"),
    (2, "7b7015bb92cf0b318037702a6cdd81dee41224f734684c2c122cd6359cb1ee63"),
    (3, "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f"),
    (63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"),
    (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"),
    (65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"),
    (1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"),
    (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"),
    (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"),
    (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"),
    (2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"),
    (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"),
    (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969"),
    (10000, "5f81f9e4ab67627b6b036d5d4e3bc40d9d3daa6fcc2b6dd07ab2bbf0a877da54"),
]


class Blake3Test(unittest.TestCase):
    def test_reference_vectors(self):
        for length, expected in VECTORS:
            data = bytes(i % 251 for i in range(length))
            self.assertEqual(blake3(data).hex(), expected, f"length {length}")

    def test_standard_abc_vector(self):
        self.assertEqual(
            blake3(b"abc").hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85",
        )

    def test_base32_lower_no_pad(self):
        self.assertEqual(_base32_lower_no_pad(b""), "")
        self.assertEqual(_base32_lower_no_pad(b"f"), "my")
        self.assertEqual(_base32_lower_no_pad(b"fo"), "mzxq")
        self.assertEqual(_base32_lower_no_pad(b"foo"), "mzxw6")
        # 32 bytes -> 52 base32 characters (no padding)
        self.assertEqual(len(_base32_lower_no_pad(bytes(32))), 52)


if __name__ == "__main__":
    unittest.main()
