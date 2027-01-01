#!/usr/bin/env python3
"""Render the Homebrew formula for a LimniFS release.

The release workflow runs this after the binary assets are uploaded: it
reads the four macOS/Linux `.sha256` checksum files from the release
artifacts and emits `limnifs.rb` pinned to the matching GitHub Release
URLs, which is then attached to the release as the `limnifs.rb` asset.

Usage:
  scripts/render_homebrew_formula.py --version 0.4.17 \
      --checksums-dir release/flat --output release/homebrew/limnifs.rb

  # Verify the checked-in formula matches a set of checksums:
  scripts/render_homebrew_formula.py --version 0.4.17 \
      --checksums-dir release/flat --check packaging/homebrew/limnifs.rb

`--checksums-dir` must contain `limni-v<version>-<target>.tar.gz.sha256`
files (as published on the release) for the four supported Homebrew
targets: aarch64/x86_64 macOS and aarch64/x86_64 Linux (glibc).
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# (platform block, architecture block, Rust target triple)
TARGETS = [
    ("macos", "arm", "aarch64-apple-darwin"),
    ("macos", "intel", "x86_64-apple-darwin"),
    ("linux", "arm", "aarch64-unknown-linux-gnu"),
    ("linux", "intel", "x86_64-unknown-linux-gnu"),
]

_VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_TEMPLATE = """\
class Limnifs < Formula
  desc "Content-addressed, compressed, immutable filesystem image format"
  homepage "https://limnifs.org"
  version "{version}"
  license any_of: ["Apache-2.0", "MIT"]

  # Prebuilt release binaries: limni-vX.Y.Z-<target>.tar.gz with a matching
  # .sha256 published on the GitHub release for the limni-vX.Y.Z tag.
  # Rendered by scripts/render_homebrew_formula.py from the release
  # checksums; the copy attached to the release is `limnifs.rb`.
  on_macos do
    on_arm do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{{version}}/limni-v#{{version}}-aarch64-apple-darwin.tar.gz"
      sha256 "{sha_aarch64_apple_darwin}"
    end
    on_intel do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{{version}}/limni-v#{{version}}-x86_64-apple-darwin.tar.gz"
      sha256 "{sha_x86_64_apple_darwin}"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{{version}}/limni-v#{{version}}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "{sha_aarch64_unknown_linux_gnu}"
    end
    on_intel do
      url "https://github.com/limnifs/limnifs/releases/download/limni-v#{{version}}/limni-v#{{version}}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "{sha_x86_64_unknown_linux_gnu}"
    end
  end

  def install
    bin.install "limni"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/limni --version")
  end
end
"""


def _read_sha256(checksums_dir: Path, version: str, target: str) -> str:
    path = checksums_dir / f"limni-v{version}-{target}.tar.gz.sha256"
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"error: cannot read checksum file {path}: {exc}") from exc
    fields = raw.split()
    if not fields or not _SHA256_RE.match(fields[0]):
        raise SystemExit(f"error: {path} does not start with a SHA-256 hex digest")
    if len(fields) > 1:
        expected_name = f"limni-v{version}-{target}.tar.gz"
        if fields[1].lstrip("*") != expected_name:
            raise SystemExit(
                f"error: {path} names {fields[1]!r}, expected {expected_name!r}"
            )
    return fields[0].lower()


def render(version: str, checksums_dir: Path) -> str:
    if not _VERSION_RE.match(version):
        raise SystemExit(f"error: invalid release version {version!r}")
    values = {"version": version}
    for _platform, _arch, target in TARGETS:
        key = "sha_" + target.replace("-", "_")
        values[key] = _read_sha256(checksums_dir, version, target)
    return _TEMPLATE.format(**values)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True, help="release version (X.Y.Z)")
    parser.add_argument(
        "--checksums-dir",
        required=True,
        type=Path,
        help="directory with the release's limni-v<version>-<target>.tar.gz.sha256 files",
    )
    parser.add_argument("--output", type=Path, help="write the rendered formula here")
    parser.add_argument(
        "--check",
        type=Path,
        metavar="FILE",
        help="compare the rendered formula with FILE and fail on any difference",
    )
    args = parser.parse_args(argv)
    if (args.output is None) == (args.check is None):
        parser.error("pass exactly one of --output or --check")

    rendered = render(args.version, args.checksums_dir)

    if args.check is not None:
        try:
            current = args.check.read_text(encoding="utf-8")
        except OSError as exc:
            raise SystemExit(f"error: cannot read {args.check}: {exc}") from exc
        if current != rendered:
            print(
                f"{args.check} does not match the rendered formula for "
                f"v{args.version}",
                file=sys.stderr,
            )
            return 1
        print(f"{args.check} matches the rendered formula for v{args.version}")
        return 0

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(rendered, encoding="utf-8")
    print(f"wrote {args.output} (limni v{args.version})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
