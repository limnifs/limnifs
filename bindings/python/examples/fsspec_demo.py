"""List and range-read files inside a .lim image with the fsspec adapter.

Usage: python fsspec_demo.py image.lim [/some/file]
"""

from __future__ import annotations

import sys

import fsspec
import limnifs.fsspec  # noqa: F401  (registers the "lim" protocol)


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    fs = fsspec.filesystem("lim", image=sys.argv[1])
    for entry in fs.ls("/", detail=False):
        print(entry)
    if len(sys.argv) > 2:
        path = sys.argv[2]
        with fs.open(path, "rb") as handle:
            handle.seek(0)
            print(path, "first bytes:", handle.read(64))
    fs.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
