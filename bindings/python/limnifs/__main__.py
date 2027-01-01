"""Minimal command-line interface: ``python -m limnifs <command> ...``.

Convenience over the same bindings: ``verify``, ``ls``, ``cat``,
``extract``, ``create``. The full-featured CLI remains the Rust
``limni`` binary.
"""

from __future__ import annotations

import argparse
import sys

from . import create, open as open_image, verify_manifest
from ._errors import LimnifsError


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="limnifs-py",
        description="Python bindings for LimniFS (.lim) images",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="recompute a manifest's Merkle root")
    p_verify.add_argument("image")

    p_create = sub.add_parser("create", help="create an image from a directory")
    p_create.add_argument("src")
    p_create.add_argument("out")
    p_create.add_argument("--profile", default=None)

    p_ls = sub.add_parser("ls", help="list entries in an image")
    p_ls.add_argument("image")

    p_cat = sub.add_parser("cat", help="write a file's contents to stdout")
    p_cat.add_argument("image")
    p_cat.add_argument("path")

    p_extract = sub.add_parser("extract", help="extract an image into a directory")
    p_extract.add_argument("image")
    p_extract.add_argument("dest")

    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            print(verify_manifest(args.image))
            return 0
        if args.command == "create":
            print(create(args.src, args.out, args.profile))
            return 0
        if args.command == "ls":
            with open_image(args.image) as image:
                for entry in image.list():
                    print(f"{entry.kind}\t{entry.size}\t{entry.path}")
            return 0
        if args.command == "cat":
            with open_image(args.image) as image:
                sys.stdout.buffer.write(image.read(args.path))
            return 0
        if args.command == "extract":
            with open_image(args.image) as image:
                image.extract(args.dest)
            return 0
    except LimnifsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
