#!/usr/bin/env python3
"""Competitor matrix: reference archivers at their strongest same-class
settings against the LimniFS `max-ratio` row.

Each tool compresses a tar stream of a corpus directory (the same input
shape as the scorecard's `tar+xz-6` baseline); the script counts the
compressed bytes without storing them and reports the ratio against the
corpus's plaintext bytes.

Usage:
  python3 benchmarks/competitor_matrix.py CORPUS_DIR [CORPUS_DIR ...] \
      [--tools xz-9e,7z-mx9,zstd-22-long,brotli-q11-lw,zpaq-m5] [--json out.json]

Python stdlib only; the tools are invoked from PATH and a missing one is
reported as `n/a`.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

# name -> (compress command reading the tar stream on stdin, version argv,
#           "stdout" = writes the archive to stdout, "file" = needs `{out}`)
TOOLS: dict[str, tuple[list[str], list[str], str]] = {
    "xz-9e": (["xz", "-9e", "--lzma2=dict=64MiB", "-T1", "-c"], ["xz", "--version"], "stdout"),
    "7z-mx9": (["7z", "a", "-t7z", "-mx=9", "-md=256m", "-si", "{out}"], ["7z", "i"], "file"),
    "zstd-22-long": (["zstd", "--ultra", "-22", "--long=31", "-q", "-c"], ["zstd", "--version"], "stdout"),
    "brotli-q11-lw": (["brotli", "-q", "11", "--large_window=30", "-c"], ["brotli", "--version"], "stdout"),
    "zpaq-m5": (["zpaq", "-m5", "c"], ["zpaq", "h"], "stdout"),
}


def plaintext_bytes(root: Path) -> int:
    if root.is_file():
        return root.lstat().st_size
    total = 0
    for dirpath, _, files in os.walk(root):
        for name in files:
            p = Path(dirpath) / name
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
    return total


def tool_version(version_argv: list[str]) -> str:
    """First dotted version number on the tool's banner line."""
    try:
        out = subprocess.run(version_argv, capture_output=True, text=True, timeout=60)
        match = re.search(r"\d+(?:\.\d+)+", out.stdout or out.stderr or "")
        return match.group(0) if match else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def compress_stream(corpus: Path, argv: list[str], mode: str) -> tuple[int, float]:
    """tar the corpus into the tool; return (compressed bytes, wall seconds)."""
    import tempfile

    corpus = corpus.resolve()
    out_path = None
    if mode == "file":
        out_dir = tempfile.mkdtemp(prefix="competitor-matrix-")
        # 7-Zip appends the format extension when the name lacks one.
        out_path = os.path.join(out_dir, "archive.7z")
    argv = [a.replace("{out}", out_path) if out_path else a for a in argv]
    cmd = (
        f"tar cf - -C {shlex_quote(str(corpus.parent))} {shlex_quote(corpus.name)}"
        f" | {' '.join(shlex_quote(a) for a in argv)}"
    )
    started = time.monotonic()
    proc = subprocess.Popen(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert proc.stdout is not None
    total = 0
    while True:
        chunk = proc.stdout.read(1 << 20)
        if not chunk:
            break
        total += len(chunk)
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"pipeline exited {rc}: {cmd}")
    if out_path:
        total = os.path.getsize(out_path)
        os.remove(out_path)
        os.rmdir(os.path.dirname(out_path))
    return total, time.monotonic() - started


def shlex_quote(s: str) -> str:
    import shlex

    return shlex.quote(s)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("corpora", nargs="+", type=Path, help="corpus directories (or single files)")
    ap.add_argument("--tools", default=",".join(TOOLS), help="comma-separated tool keys")
    ap.add_argument("--json", type=Path, help="also write the raw results as JSON")
    args = ap.parse_args()

    keys = [k.strip() for k in args.tools.split(",") if k.strip()]
    rows: list[dict] = []
    versions = {}
    for key in keys:
        if key not in TOOLS:
            print(f"unknown tool {key}; known: {', '.join(TOOLS)}", file=sys.stderr)
            return 2
        argv, vargv, _mode = TOOLS[key]
        exe = shutil.which(argv[0])
        versions[key] = tool_version(vargv) if exe else "not installed"

    for corpus in args.corpora:
        plain = plaintext_bytes(corpus)
        for key in keys:
            argv, _, mode = TOOLS[key]
            if not shutil.which(argv[0]):
                rows.append({"corpus": corpus.name, "tool": key, "bytes": None, "wall": None, "plain": plain})
                continue
            try:
                n, wall = compress_stream(corpus, argv, mode)
            except RuntimeError as e:
                print(f"{corpus.name} {key}: FAILED: {e}", file=sys.stderr)
                rows.append({"corpus": corpus.name, "tool": key, "bytes": None, "wall": None, "plain": plain})
                continue
            rows.append({"corpus": corpus.name, "tool": key, "bytes": n, "wall": round(wall, 1), "plain": plain})
            pct = f"{100.0 * n / plain:8.4f}%" if plain else "      n/a"
            print(f"{corpus.name:12s} {key:16s} {n:>12,} B  {pct}  {wall:7.1f} s", file=sys.stderr)

    print(f"<!-- {platform.platform()}; {platform.machine()} -->")
    print("| tool | flags | version |")
    print("|---|---|---|")
    for key in keys:
        flags = " ".join(a if "{out}" not in a else "<archive>" for a in TOOLS[key][0])
        print(f"| {key} | `{flags}` | {versions[key]} |")
    print()
    print("| corpus | plaintext B | tool | compressed B | ratio | wall |")
    print("|---|---:|---|---:|---:|---:|")
    for r in rows:
        ratio = "n/a" if r["bytes"] is None or not r["plain"] else f"{100.0 * r['bytes'] / r['plain']:.4f}%"
        size = "n/a" if r["bytes"] is None else f"{r['bytes']:,}"
        plain = f"{r['plain']:,}" if r["plain"] else "n/a"
        wall = "n/a" if r["wall"] is None else f"{r['wall']} s"
        print(f"| {r['corpus']} | {plain} | {r['tool']} | {size} | {ratio} | {wall} |")

    if args.json:
        tools = {k: {"argv": TOOLS[k][0], "mode": TOOLS[k][2], "version": versions[k]} for k in keys}
        args.json.write_text(
            json.dumps(
                {"platform": platform.platform(), "tools": tools, "rows": rows}, indent=2
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
