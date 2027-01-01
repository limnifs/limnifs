"""Scan a Parquet dataset stored inside a .lim image with PyArrow + fsspec.

Requires `pip install pyarrow fsspec`. Usage:
    python fsspec_pyarrow.py image.lim /warehouse/events
"""

from __future__ import annotations

import sys

import fsspec
import pyarrow.dataset as ds
import pyarrow.fs as pafs

import limnifs.fsspec  # noqa: F401


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip())
        return 2
    image, path = sys.argv[1], sys.argv[2]
    fsspec_fs = fsspec.filesystem("lim", image=image)
    arrow_fs = pafs.PyFileSystem(pafs.FSSpecHandler(fsspec_fs))
    dataset = ds.dataset(path, filesystem=arrow_fs, format="parquet")
    print("rows:", dataset.count_rows())
    print(dataset.head(5).to_pydict())
    fsspec_fs.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
