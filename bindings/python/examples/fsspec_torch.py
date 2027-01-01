"""Stream samples from files in a .lim image with PyTorch lazy range reads.

Requires `pip install torch`. Usage:
    python fsspec_torch.py image.lim /train/
"""

from __future__ import annotations

import sys

import limnifs


class LimniFileDataset:
    """Minimal map-style reader over selected files, reading lazily per item."""

    def __init__(self, image_path: str, prefix: str = "/") -> None:
        self._image = limnifs.open(image_path)
        self._paths = [
            entry.path
            for entry in self._image.list()
            if entry.is_file and entry.path.startswith(prefix.lstrip("/"))
        ]

    def __len__(self) -> int:
        return len(self._paths)

    def __getitem__(self, index: int) -> bytes:
        return self._image.read(self._paths[index])

    def close(self) -> None:
        self._image.close()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip())
        return 2
    from torch.utils.data import DataLoader

    dataset = LimniFileDataset(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "/")
    if not len(dataset):
        print("no files match")
        dataset.close()
        return 1
    loader = DataLoader(dataset, batch_size=4)
    batch = next(iter(loader))
    print("batch shape:", batch.shape)
    dataset.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
