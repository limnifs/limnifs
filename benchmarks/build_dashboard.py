#!/usr/bin/env python3
"""Build the public benchmark dashboard and the canonical competitor matrix.

Reads the committed raw JSON only:

  benchmarks/scorecard/*.json   raw limnifs-bench runs (create a run, then
                                `limnifs-bench run --all --iterations 1
                                --profile max-speed,balanced,max-ratio-fast,
                                max-ratio,competitive`)
  benchmarks/matrix/*.json      raw competitor_matrix.py outputs
  benchmarks/matrix/corpus-sizes.json, limnifs-rows.json,
  documented-losses.json        sourced data transcribed from dated
                                sections of docs/benchmark-scorecard.md
  benchmarks/scorecard/run-notes.json
                                engine/host/source notes for the raw runs

and writes, deterministically:

  docs/prominence/benchmark-summary.json   machine-readable summary
  docs/prominence/competitor-matrix.json   canonical matrix data
  docs/prominence/benchmark-dashboard.md   static Markdown dashboard
  docs/prominence/benchmark-dashboard.html standalone HTML dashboard
  docs/prominence/competitor-matrix.md     the canonical matrix page
  docs/prominence/figures/*.svg            reproducible figures

No number is typed into this script: every value is computed from the JSON
inputs or copied with a source citation from a dated doc section.

Usage:
  python3 benchmarks/build_dashboard.py            # write the artifacts
  python3 benchmarks/build_dashboard.py --check    # exit 1 on drift
  python3 benchmarks/build_dashboard.py \\
      --scorecard-dir benchmarks/scorecard \\
      --scorecard-dir benchmarks/results --out-dir dashboard-out

Python stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from competitor_matrix import TOOLS as MATRIX_TOOLS  # noqa: E402

SCHEMA_SUMMARY = "limnifs-benchmark-summary/v1"
SCHEMA_MATRIX = "limnifs-competitor-matrix/v1"

HARNESS = {
    "bench_repo": "https://github.com/limnifs/limnifs/tree/main/limnifs-bench",
    "scorecard_doc": "https://github.com/limnifs/limnifs/blob/main/docs/benchmark-scorecard.md",
    "real_workloads_doc": "https://github.com/limnifs/limnifs/blob/main/docs/real-workloads.md",
    "matrix_doc": "https://github.com/limnifs/limnifs/blob/main/docs/prominence/competitor-matrix.md",
    "dashboard_doc": "https://github.com/limnifs/limnifs/blob/main/docs/prominence/benchmark-dashboard.md",
    "competitor_matrix_script": "https://github.com/limnifs/limnifs/blob/main/benchmarks/competitor_matrix.py",
    "run_it_yourself": "https://github.com/limnifs/limnifs/blob/main/benchmarks/run_it_yourself.sh",
    "reproduction_doc": "https://github.com/limnifs/limnifs/blob/main/docs/prominence/reproduction.md",
    "build_script": "https://github.com/limnifs/limnifs/blob/main/benchmarks/build_dashboard.py",
    "scorecard_ci": "https://github.com/limnifs/limnifs/blob/main/.github/workflows/benchmark-scorecard.yml",
    "dashboard_ci": "https://github.com/limnifs/limnifs/blob/main/.github/workflows/benchmark-dashboard.yml",
}

BENCH_RUN_COMMAND = (
    "limnifs-bench run --all --iterations 1 "
    "--profile max-speed,balanced,max-ratio-fast,max-ratio,competitive"
)

# The LimniFS profiles and the competitor formats the scorecard harness runs,
# with the exact command flags from limnifs-bench/src/runners.rs
# (EXTERNAL_FORMATS / create_command / extract_command) and docs/configuration.md.
# Versions are those recorded in docs/benchmark-scorecard.md §Method for the
# 2026-12-14 run; "not recorded" is stated where the doc does not give one.
FORMATS: dict[str, dict[str, str]] = {
    "limnifs:max-speed": {
        "label": "LimniFS max-speed",
        "family": "limnifs",
        "profile": "max-speed",
        "flags": "limni limn --profile max-speed",
        "source": "docs/configuration.md profile ladder",
    },
    "limnifs:balanced": {
        "label": "LimniFS balanced",
        "family": "limnifs",
        "profile": "balanced",
        "flags": "limni limn --profile balanced",
        "source": "docs/configuration.md profile ladder",
    },
    "limnifs:max-ratio-fast": {
        "label": "LimniFS max-ratio-fast",
        "family": "limnifs",
        "profile": "max-ratio-fast",
        "flags": "limni limn --profile max-ratio-fast",
        "source": "docs/configuration.md profile ladder",
    },
    "limnifs:max-ratio": {
        "label": "LimniFS max-ratio",
        "family": "limnifs",
        "profile": "max-ratio",
        "flags": "limni limn --profile max-ratio",
        "source": "docs/configuration.md profile ladder",
    },
    "limnifs:max-ratio-seekable": {
        "label": "LimniFS max-ratio-seekable",
        "family": "limnifs",
        "profile": "max-ratio-seekable",
        "flags": "limni limn --profile max-ratio-seekable",
        "source": "docs/configuration.md profile ladder",
    },
    "limnifs:competitive": {
        "label": "LimniFS competitive",
        "family": "limnifs",
        "profile": "competitive",
        "flags": "limni limn --profile competitive",
        "source": "docs/configuration.md profile ladder",
    },
    "erofs": {
        "label": "EROFS (lz4hc)",
        "family": "competitor",
        "flags": "mkfs.erofs --quiet -z lz4hc -T 1577836800 <image> <source>",
        "extract_flags": "fsck.erofs -d 0 --overwrite --extract=<dest> <image>",
        "version": "erofs-utils 1.9.4",
        "source": "limnifs-bench/src/runners.rs EXTERNAL_FORMATS (Erofs); version: docs/benchmark-scorecard.md §Method",
    },
    "squashfs": {
        "label": "SquashFS (zstd-1)",
        "family": "competitor",
        "flags": "mksquashfs <source> <image> -noappend -comp zstd -Xcompression-level 1 -no-progress",
        "extract_flags": "unsquashfs -d <dest> -no-progress <image>",
        "version": "squashfs-tools (version not recorded for the 2026-12-14 run; 4.7.5 in the 2026-12-22 re-check)",
        "source": "limnifs-bench/src/runners.rs EXTERNAL_FORMATS (Squashfs level 1); version: docs/benchmark-scorecard.md §Method",
    },
    "tar+zstd": {
        "label": "tar + zstd -1",
        "family": "competitor",
        "flags": "tar -cf <image> --use-compress-program='zstd -1' -C <parent> <name>",
        "extract_flags": "tar -xf <image> --use-compress-program='zstd -d' -C <dest>",
        "version": "zstd 1.6.0",
        "source": "limnifs-bench/src/runners.rs EXTERNAL_FORMATS (Tar zstd -1); version: docs/benchmark-scorecard.md §Method",
    },
    "dwarfs": {
        "label": "DwarFS -l6",
        "family": "competitor",
        "flags": "mkdwarfs -i <source> -o <image> -l6 --no-history",
        "extract_flags": "dwarfsextract -i <image> -o <dest>",
        "version": "DwarFS (version not recorded)",
        "source": "limnifs-bench/src/runners.rs EXTERNAL_FORMATS (Dwarfs); version: docs/benchmark-scorecard.md §Method",
    },
    "squashfs-zstd15": {
        "label": "SquashFS (zstd-15)",
        "family": "competitor",
        "flags": "mksquashfs <source> <image> -noappend -comp zstd -Xcompression-level 15 -no-progress",
        "extract_flags": "unsquashfs -d <dest> -no-progress <image>",
        "version": "squashfs-tools (version not recorded for the 2026-12-14 run; 4.7.5 in the 2026-12-22 re-check)",
        "source": "limnifs-bench/src/runners.rs EXTERNAL_FORMATS (Squashfs level 15); version: docs/benchmark-scorecard.md §Method",
    },
    "tar+xz": {
        "label": "tar + xz -6",
        "family": "competitor",
        "flags": "tar -cf <image> --use-compress-program='xz -6' -C <parent> <name>",
        "extract_flags": "tar -xf <image> --use-compress-program='xz -d' -C <dest>",
        "version": "xz 5.8.4",
        "source": "limnifs-bench/src/runners.rs EXTERNAL_FORMATS (Tar xz -6); version: docs/benchmark-scorecard.md §Method",
    },
}

MATRIX_TOOL_ORDER = ["xz-9e", "7z-mx9", "zstd-22-long", "brotli-q11-lw", "zpaq-m5"]


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_hex(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def parse_epoch(date_value: str) -> int:
    """Raw runs record `date` as `epoch:<unix-seconds>`."""
    m = re.match(r"^epoch:(\d+)$", date_value or "")
    if not m:
        raise ValueError(f"unexpected raw-run date value: {date_value!r}")
    return int(m.group(1))


def epoch_to_iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def first_version(text: str) -> str:
    m = re.search(r"\d+(?:\.\d+)+", text or "")
    return m.group(0) if m else "unknown"


def fmt_pct(value: float, digits: int = 4) -> str:
    return f"{value:.{digits}f}%"


def fmt_pp(value: float) -> str:
    return f"{value:+.4f} pp"


def fmt_bytes(value: int | None) -> str:
    return "n/a" if value is None else f"{value:,}"


def fmt_num(value: float | None, digits: int = 1, suffix: str = "") -> str:
    if value is None:
        return "n/a"
    return f"{value:.{digits}f}{suffix}"


def md_escape(text: str) -> str:
    return text.replace("|", "\\|")


def html_escape(text: str) -> str:
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def rel_repo_link(from_dir: str, repo_rel: str) -> str:
    """Relative link from an output directory to a repo-relative path."""
    depth = len(Path(from_dir).parts)
    return "../" * depth + repo_rel


def result_of(gap_pp: float) -> str:
    """Lower ratio is better: gap = LimniFS - competitor."""
    if gap_pp < 0:
        return "win"
    if gap_pp == 0:
        return "tie"
    return "loss"


# ---------------------------------------------------------------------------
# Raw scorecard runs
# ---------------------------------------------------------------------------


def load_runs(scorecard_dirs: list[Path], repo_root: Path, notes: dict[str, Any]) -> list[dict[str, Any]]:
    runs: list[dict[str, Any]] = []
    seen: set[str] = set()
    for directory in scorecard_dirs:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.json")):
            data = load_json(path)
            if not isinstance(data, dict) or "results" not in data or "date" not in data:
                continue
            try:
                epoch = parse_epoch(data["date"])
            except ValueError:
                continue
            run_id = path.stem
            if run_id in seen:
                # later --scorecard-dir wins: suffix the id so both runs stay visible
                run_id = f"{path.parent.name}/{path.stem}"
            seen.add(run_id)
            results = data["results"]
            note = notes.get(path.stem, {})
            try:
                rel = str(path.resolve().relative_to(repo_root.resolve()))
            except ValueError:
                rel = str(path)
            runs.append(
                {
                    "id": run_id,
                    "file": rel,
                    "sha256": sha256_hex(path),
                    "epoch": epoch,
                    "date_utc": epoch_to_iso(epoch),
                    "date_label": path.stem.split("-macos")[0],
                    "platform": data.get("platform", "unknown"),
                    "iterations": data.get("iterations", 1),
                    "results_count": len(results),
                    "datasets": sorted({r["dataset"] for r in results}),
                    "formats": sorted({r["format"] for r in results}),
                    "operations": sorted({r["operation"] for r in results}),
                    "engine": note.get("engine"),
                    "host_note": note.get("host_note"),
                    "note_source": note.get("source"),
                    "results": results,
                }
            )
    runs.sort(key=lambda r: (r["epoch"], r["id"]))
    return runs


def rows_by_cell(runs: list[dict[str, Any]]) -> dict[tuple[str, str, str], dict[str, Any]]:
    """Latest raw row per (dataset, format, operation), across runs."""
    cells: dict[tuple[str, str, str], dict[str, Any]] = {}
    for run in runs:  # runs are epoch-ascending; later wins
        for row in run["results"]:
            key = (row["dataset"], row["format"], row["operation"])
            cells[key] = {
                "row": row,
                "run": run["id"],
                "date_utc": run["date_utc"],
                "platform": run["platform"],
                "iterations": run["iterations"],
            }
    return cells


def summarize_datasets(
    runs: list[dict[str, Any]],
    cells: dict[tuple[str, str, str], dict[str, Any]],
    datasets: list[str] | None = None,
) -> list[dict[str, Any]]:
    if datasets is None:
        datasets = sorted({key[0] for key in cells})
    out: list[dict[str, Any]] = []
    for dataset in datasets:
        fmt_rows: dict[str, dict[str, Any]] = {}
        for (ds, fmt, op), cell in cells.items():
            if ds != dataset:
                continue
            entry = fmt_rows.setdefault(fmt, {})
            entry[op] = cell
        if not fmt_rows:
            continue
        create_entries = {f: ops["create"] for f, ops in fmt_rows.items() if "create" in ops}
        if not create_entries:
            continue
        limnifs = {f: c for f, c in create_entries.items() if f.startswith("limnifs:")}
        competitors = {f: c for f, c in create_entries.items() if not f.startswith("limnifs:")}
        if not limnifs or not competitors:
            continue

        def best(entries: dict[str, dict[str, Any]]) -> dict[str, Any]:
            fmt, cell = min(entries.items(), key=lambda kv: kv[1]["row"]["ratio_percent"])
            return {"format": fmt, **ratio_fields(cell)}

        best_limnifs = best(limnifs)
        best_comp = best(competitors)
        gap = best_limnifs["ratio_percent"] - best_comp["ratio_percent"]
        sample = next(iter(create_entries.values()))["row"]
        row_out = {
            "dataset": dataset,
            "category": sample.get("category"),
            "input_mb": sample.get("input_size_mb"),
            "best_limnifs": best_limnifs,
            "best_competitor": best_comp,
            "ratio_gap_pp": round(gap, 4),
            "ratio_result": result_of(gap),
            "cells": {
                f: {
                    op: ratio_fields(cell)
                    for op, cell in ops.items()
                }
                for f, ops in fmt_rows.items()
            },
        }
        # Create/extract throughput: max-ratio vs the tar+xz -6 archive baseline
        # (same cells, same run where the run covers both).
        for op, key in (("create", "create_vs_tar_xz"), ("extract", "extract_vs_tar_xz")):
            lm = fmt_rows.get("limnifs:max-ratio", {}).get(op)
            tx = fmt_rows.get("tar+xz", {}).get(op)
            if lm and tx:
                lmb = lm["row"]["throughput_mbps"]
                txb = tx["row"]["throughput_mbps"]
                row_out[key] = {
                    "limnifs_format": "limnifs:max-ratio",
                    "limnifs_mbps": round(lmb, 2),
                    "tar_xz_mbps": round(txb, 2),
                    "factor": round(txb / lmb, 3) if lmb else None,
                    "result": "loss" if lmb < txb else "win",
                    "limnifs_run": lm["run"],
                    "tar_xz_run": tx["run"],
                }
            # Fastest competitor on the same operation
            fastest = None
            for f, ops in fmt_rows.items():
                if f.startswith("limnifs:") or op not in ops:
                    continue
                mbps = ops[op]["row"]["throughput_mbps"]
                if fastest is None or mbps > fastest["mbps"]:
                    fastest = {"format": f, "mbps": round(mbps, 2), "run": ops[op]["run"]}
            if fastest:
                row_out[f"fastest_competitor_{op}"] = fastest
        out.append(row_out)
    out.sort(key=lambda r: r["dataset"])
    return out


def ratio_fields(cell: dict[str, Any]) -> dict[str, Any]:
    row = cell["row"]
    return {
        "ratio_percent": round(row["ratio_percent"], 4),
        "bytes": int(round(row["output_size_mb"] * 1024 * 1024)) if row.get("output_size_mb") else None,
        "create_mbps": round(row["throughput_mbps"], 2) if row.get("operation") == "create" else None,
        "median_seconds": round(row["median_seconds"], 4),
        "run": cell["run"],
        "date_utc": cell["date_utc"],
        "platform": cell["platform"],
        "iterations": cell["iterations"],
    }


def raw_baseline_summary(runs: list[dict[str, Any]]) -> dict[str, Any]:
    """The run with the most results (the full scorecard matrix), same-day rows."""
    if not runs:
        return {}
    full = max(runs, key=lambda r: (r["results_count"], r["epoch"]))
    cells = rows_by_cell([full])
    return {
        "run": full["id"],
        "file": full["file"],
        "date_utc": full["date_utc"],
        "platform": full["platform"],
        "engine": full["engine"],
        "host_note": full["host_note"],
        "iterations": full["iterations"],
        "results_count": full["results_count"],
        "datasets": summarize_datasets([full], cells),
    }


def raw_losses(datasets: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    ratio_losses = []
    create_losses = []
    extract_losses = []
    for ds in datasets:
        if ds["ratio_result"] == "loss":
            ratio_losses.append(
                {
                    "dataset": ds["dataset"],
                    "limnifs_format": ds["best_limnifs"]["format"],
                    "limnifs_ratio_percent": ds["best_limnifs"]["ratio_percent"],
                    "competitor_format": ds["best_competitor"]["format"],
                    "competitor_ratio_percent": ds["best_competitor"]["ratio_percent"],
                    "gap_pp": ds["ratio_gap_pp"],
                    "run": ds["best_limnifs"]["run"],
                }
            )
        cv = ds.get("create_vs_tar_xz")
        if cv and cv["result"] == "loss":
            create_losses.append(
                {
                    "dataset": ds["dataset"],
                    "limnifs_format": cv["limnifs_format"],
                    "limnifs_mbps": cv["limnifs_mbps"],
                    "tar_xz_mbps": cv["tar_xz_mbps"],
                    "factor_slower": cv["factor"],
                }
            )
        ev = ds.get("extract_vs_tar_xz")
        if ev and ev["result"] == "loss":
            extract_losses.append(
                {
                    "dataset": ds["dataset"],
                    "limnifs_format": ev["limnifs_format"],
                    "limnifs_mbps": ev["limnifs_mbps"],
                    "tar_xz_mbps": ev["tar_xz_mbps"],
                    "factor_slower": ev["factor"],
                }
            )
    return {"ratio": ratio_losses, "create": create_losses, "extract": extract_losses}


# ---------------------------------------------------------------------------
# Competitor matrix (raw competitor_matrix.py JSON + sourced LimniFS rows)
# ---------------------------------------------------------------------------


def load_matrix(matrix_dir: Path, repo_root: Path) -> dict[str, Any]:
    raw_files = sorted(matrix_dir.glob("competitor-matrix-*.json"))
    if not raw_files:
        raise SystemExit(f"no competitor-matrix-*.json under {matrix_dir}")
    corpus_sizes = load_json(matrix_dir / "corpus-sizes.json")["corpora"]
    limnifs_rows = load_json(matrix_dir / "limnifs-rows.json")
    documented_losses = load_json(matrix_dir / "documented-losses.json")["losses"]

    platforms: set[str] = set()
    raw_versions: dict[str, str] = {}
    tool_argv: dict[str, list[str]] = {}
    tool_versions: dict[str, str] = {}
    rows: dict[str, dict[str, dict[str, Any]]] = {}
    inputs: list[dict[str, Any]] = []

    for path in raw_files:
        data = load_json(path)
        try:
            rel = str(path.resolve().relative_to(repo_root.resolve()))
        except ValueError:
            rel = str(path)
        inputs.append(
            {
                "file": rel,
                "sha256": sha256_hex(path),
                "platform": data.get("platform"),
                "rows": len(data.get("rows", [])),
                "corpora": sorted({r["corpus"] for r in data.get("rows", [])}),
                "tools": sorted({r["tool"] for r in data.get("rows", [])}),
            }
        )
        platforms.add(data.get("platform", "unknown"))
        versions = data.get("versions") or {}
        for tool, banner in versions.items():
            raw_versions[tool] = banner
            if banner == "not installed":
                tool_versions.setdefault(tool, "not installed")
            else:
                tool_versions.setdefault(tool, first_version(banner))
        for tool, meta in (data.get("tools") or {}).items():
            tool_argv[tool] = meta.get("argv", [])
            tool_versions[tool] = meta.get("version", tool_versions.get(tool, "unknown"))
        for row in data.get("rows", []):
            entry = rows.setdefault(row["corpus"], {})[row["tool"]] = dict(row)

    tools: list[dict[str, Any]] = []
    for tool in MATRIX_TOOL_ORDER:
        argv = tool_argv.get(tool) or list(MATRIX_TOOLS[tool][0])
        flags = " ".join(a.replace("{out}", "<archive>") for a in argv)
        mode = MATRIX_TOOLS[tool][2]
        tools.append(
            {
                "id": tool,
                "flags": flags,
                "mode": "stdin" if mode == "stdout" else "file",
                "argv": argv,
                "version": tool_versions.get(tool, "unknown"),
                "raw_version": raw_versions.get(tool),
                "installed": tool_versions.get(tool) != "not installed",
                "source": "benchmarks/competitor_matrix.py TOOLS; versions parsed from the raw run JSON",
            }
        )

    # LimniFS rows grouped per corpus/profile/series
    def indexed(rows_list: list[dict[str, Any]], key: str = "corpus") -> dict[tuple[str, str], dict[str, Any]]:
        out: dict[tuple[str, str], dict[str, Any]] = {}
        for r in rows_list:
            out[(r[key], r["profile"])] = r
        return out

    at_date = indexed(limnifs_rows["strong_matrix_at_date"])
    latest = indexed(limnifs_rows["latest_0_4_9"])

    corpora: list[dict[str, Any]] = []
    losses: list[dict[str, Any]] = []
    wins: list[dict[str, Any]] = []
    for corpus in sorted(rows):
        plain = corpus_sizes.get(corpus, {}).get("plaintext_bytes")
        if not plain:
            # fall back to the raw row's plain value where present
            samples = [r for r in rows[corpus].values() if r.get("plain")]
            plain = samples[0]["plain"] if samples else None
        if not plain:
            raise SystemExit(f"no plaintext size for corpus {corpus!r}")
        comp: dict[str, dict[str, Any]] = {}
        best_tool = None
        for tool in MATRIX_TOOL_ORDER:
            raw = rows[corpus].get(tool)
            if raw is None:
                continue
            if raw.get("bytes") is None:
                comp[tool] = {"bytes": None, "ratio_percent": None, "wall_seconds": None, "installed": False}
                continue
            entry = {
                "bytes": raw["bytes"],
                "ratio_percent": round(100.0 * raw["bytes"] / plain, 4),
                "wall_seconds": raw.get("wall"),
                "installed": True,
            }
            comp[tool] = entry
            if best_tool is None or entry["ratio_percent"] < comp[best_tool]["ratio_percent"]:
                best_tool = tool
        assert best_tool is not None
        best = {"tool": best_tool, **comp[best_tool]}

        limnifs_entry: dict[str, Any] = {}
        matrix_cell = at_date.get((corpus, "max-ratio"))
        ultra_cell = at_date.get((corpus, "max-ratio-ultra"))
        latest_cell = latest.get((corpus, "max-ratio"))
        if matrix_cell:
            limnifs_entry["matrix_date"] = {
                "profile": "max-ratio",
                "bytes": matrix_cell.get("bytes"),
                "ratio_percent": matrix_cell["ratio_percent"],
                "date": matrix_cell["date"],
                "section": matrix_cell["section"],
            }
        if ultra_cell:
            limnifs_entry["matrix_date_ultra"] = {
                "profile": "max-ratio-ultra",
                "bytes": ultra_cell.get("bytes"),
                "ratio_percent": ultra_cell["ratio_percent"],
                "date": ultra_cell["date"],
                "section": ultra_cell["section"],
            }
        if latest_cell:
            limnifs_entry["latest"] = {
                "profile": "max-ratio",
                "bytes": latest_cell.get("bytes"),
                "ratio_percent": latest_cell["ratio_percent"],
                "date": latest_cell["date"],
                "section": latest_cell["section"],
                "table": latest_cell.get("table"),
                "create_cpu_seconds": latest_cell.get("create_cpu_seconds"),
            }

        verdicts: dict[str, Any] = {}
        for series, cell in (("matrix_date", limnifs_entry.get("matrix_date")), ("latest", limnifs_entry.get("latest"))):
            if not cell:
                continue
            gap = cell["ratio_percent"] - best["ratio_percent"]
            gap_bytes = (cell["bytes"] - best["bytes"]) if cell.get("bytes") is not None else None
            if gap_bytes is not None and plain:
                gap = 100.0 * gap_bytes / plain
            verdict = {
                "result": result_of(gap),
                "gap_pp": round(gap, 4),
                "gap_bytes": gap_bytes,
                "best_tool": best["tool"],
                "best_ratio_percent": best["ratio_percent"],
            }
            verdicts[series] = verdict
            item = {
                "series": series,
                "corpus": corpus,
                "result": verdict["result"],
                "gap_pp": verdict["gap_pp"],
                "gap_bytes": gap_bytes,
                "limnifs_ratio_percent": cell["ratio_percent"],
                "best_tool": best["tool"],
                "best_ratio_percent": best["ratio_percent"],
                "date": cell["date"],
                "section": cell["section"],
            }
            (losses if verdict["result"] == "loss" else wins).append(item)

        corpora.append(
            {
                "corpus": corpus,
                "plaintext_bytes": plain,
                "competitors": comp,
                "best_competitor": best,
                "limnifs": limnifs_entry,
                "verdicts": verdicts,
            }
        )

    # Shipped-default documented snapshot + documented corpus rows
    snapshot = []
    for row in limnifs_rows["snapshot_v0_3_88"]:
        gap = row["limnifs_ratio_percent"] - row["best_competitor_ratio_percent"]
        verdict_doc = row.get("verdict", "")
        if verdict_doc.lower() == "tie":
            result = "tie"
        elif "within" in verdict_doc.lower():
            result = "parity"
        else:
            result = result_of(gap)
        snapshot.append(
            {
                **row,
                "gap_pp": round(gap, 4),
                "result": result,
            }
        )

    corpus_rows = []
    for row in limnifs_rows["documented_corpus_rows"]:
        best_comp = row["best_competitor"]
        gap = row["ratio_percent"] - best_comp["ratio_percent"]
        plain = corpus_sizes.get(row["corpus"], {}).get("plaintext_bytes")
        if row.get("bytes") is not None and best_comp.get("bytes") is not None and plain:
            gap = 100.0 * (row["bytes"] - best_comp["bytes"]) / plain
        corpus_rows.append({**row, "gap_pp": round(gap, 4), "result": result_of(gap)})

    return {
        "schema": SCHEMA_MATRIX,
        "generated_by": "benchmarks/build_dashboard.py",
        "note": (
            "Canonical competitor matrix data. Competitor rows come from the raw "
            "competitor_matrix.py JSON (2026-12-28) and the raw limnifs-bench runs "
            "(benchmarks/scorecard/); LimniFS rows transcribed from dated sections of "
            "docs/benchmark-scorecard.md carry their section and date. Regenerate with "
            "`python3 benchmarks/build_dashboard.py`; do not edit by hand."
        ),
        "harness": HARNESS,
        "inputs": inputs,
        "strong_matrix": {
            "date": "2026-12-28",
            "platform": ", ".join(sorted(platforms)),
            "method": (
                "benchmarks/competitor_matrix.py pipes `tar cf - <corpus>` into each tool at its "
                "strongest same-class settings, counts the compressed bytes without storing them, "
                "and reports the ratio against the corpus's plaintext bytes."
            ),
            "tools": tools,
            "corpora": corpora,
            "losses": losses,
            "wins": wins,
        },
        "shipped_defaults": {
            "formats": [
                {"id": f, **FORMATS[f]} for f in FORMATS if FORMATS[f]["family"] == "competitor"
            ],
            "documented_snapshot": {
                "date": "2026-12-22",
                "section": "Current snapshot — v0.3.88 final merged state (2026-12-22)",
                "rows": snapshot,
            },
            "documented_corpus_rows": corpus_rows,
        },
        "documented_losses": documented_losses,
    }


# ---------------------------------------------------------------------------
# Summary JSON
# ---------------------------------------------------------------------------


def build_summary(
    runs: list[dict[str, Any]],
    repo_root: Path,
    matrix: dict[str, Any],
    limnifs_rows: dict[str, Any],
    documented_losses: list[dict[str, Any]],
    extra_inputs: list[str],
) -> dict[str, Any]:
    cells = rows_by_cell(runs)
    latest_raw_datasets = summarize_datasets(runs, cells)
    baseline = raw_baseline_summary(runs)
    summary = {
        "schema": SCHEMA_SUMMARY,
        "generated_by": "benchmarks/build_dashboard.py",
        "note": (
            "Machine-readable benchmark summary. Raw runs are read from "
            "benchmarks/scorecard/*.json; documented rows are transcribed from dated "
            "sections of docs/benchmark-scorecard.md with their source section. "
            "Regenerate with `python3 benchmarks/build_dashboard.py`; do not edit by hand."
        ),
        "harness": HARNESS,
        "bench_command": BENCH_RUN_COMMAND,
        "field_notes": {
            "bytes": "derived from the raw output_size_mb (MiB) float and rounded; ratio_percent is the recorded value",
            "timings": "single-host and informational; ratios and byte counts are the exact record",
            "documented": "rows transcribed from dated docs/benchmark-scorecard.md sections; each carries section and date",
        },
        "inputs": [
            {"file": r["file"], "sha256": r["sha256"], "date_utc": r["date_utc"]}
            for r in runs
        ]
        + matrix["inputs"],
        "formats": FORMATS,
        "runs": [
            {k: r[k] for k in (
                "id", "file", "sha256", "epoch", "date_utc", "date_label", "platform",
                "iterations", "results_count", "datasets", "formats", "operations",
                "engine", "host_note", "note_source",
            )}
            for r in runs
        ],
        "raw_baseline": baseline,
        "latest_raw": {
            "note": "Latest raw measurement per (dataset, format, operation) cell across the committed raw runs; cells can come from different runs/dates and record their source run.",
            "datasets": latest_raw_datasets,
        },
        "documented": {
            "latest_0_4_9": limnifs_rows["latest_0_4_9"],
            "snapshot_v0_3_88": limnifs_rows["snapshot_v0_3_88"],
            "corpus_rows": limnifs_rows["documented_corpus_rows"],
            "strong_matrix_at_date": limnifs_rows["strong_matrix_at_date"],
        },
        "losses": {
            "ratio_raw_baseline": raw_losses(baseline["datasets"])["ratio"] if baseline else [],
            "create_raw_baseline": raw_losses(baseline["datasets"])["create"] if baseline else [],
            "extract_raw_baseline": raw_losses(baseline["datasets"])["extract"] if baseline else [],
            "ratio_latest_raw": raw_losses(latest_raw_datasets)["ratio"],
            "strong_matrix": matrix["strong_matrix"]["losses"],
            "documented": documented_losses,
        },
    }
    if extra_inputs:
        summary["inputs"].extend({"file": p} for p in extra_inputs)
    return summary


# ---------------------------------------------------------------------------
# Figures (pure SVG, deterministic)
# ---------------------------------------------------------------------------

PALETTE = {
    "limnifs": "#2f6f8f",
    "competitor": "#8a8f98",
    "loss": "#b3423b",
    "win": "#3f7d5c",
    "text": "#1f2933",
    "muted": "#5b6770",
    "grid": "#d9dde2",
    "bg": "#ffffff",
}


def svg_header(width: int, height: int) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img">\n'
        f'<rect width="{width}" height="{height}" fill="{PALETTE["bg"]}"/>\n'
    )


def svg_text(x: float, y: float, text: str, size: int = 12, anchor: str = "start",
             fill: str | None = None, weight: str = "normal") -> str:
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family="system-ui, -apple-system, Segoe UI, sans-serif" '
        f'font-size="{size}" text-anchor="{anchor}" fill="{fill or PALETTE["text"]}" '
        f'font-weight="{weight}">{html_escape(text)}</text>\n'
    )


def svg_rect(x: float, y: float, w: float, h: float, fill: str) -> str:
    return f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(w, 0):.1f}" height="{h:.1f}" fill="{fill}"/>\n'


def figure_ratio_gap(datasets: list[dict[str, Any]]) -> str:
    """Grouped bars: best LimniFS ratio vs best competitor ratio per dataset."""
    rows = [d for d in datasets if d.get("best_limnifs") and d.get("best_competitor")]
    width = 900
    row_h = 30
    top = 64
    left = 150
    right = 110
    height = top + row_h * len(rows) + 40
    max_val = max(max(d["best_limnifs"]["ratio_percent"], d["best_competitor"]["ratio_percent"]) for d in rows)
    scale_max = max(100.0, max_val * 1.15)
    plot_w = width - left - right
    parts = [svg_header(width, height)]
    parts.append(svg_text(20, 24, "Best LimniFS profile vs best competitor — compression ratio % (lower is better)", 15, weight="600"))
    parts.append(svg_text(20, 42, "Latest raw per-dataset cells across the committed scorecard JSON runs; each bar's value carries its source run in the dashboard.", 11, fill=PALETTE["muted"]))
    legend_y = 54
    parts.append(svg_rect(left, legend_y, 12, 10, PALETTE["limnifs"]))
    parts.append(svg_text(left + 18, legend_y + 9, "LimniFS", 11))
    parts.append(svg_rect(left + 90, legend_y, 12, 10, PALETTE["competitor"]))
    parts.append(svg_text(left + 108, legend_y + 9, "best competitor", 11))
    for i, d in enumerate(rows):
        y = top + i * row_h
        lf = d["best_limnifs"]
        cp = d["best_competitor"]
        parts.append(svg_text(left - 10, y + 15, d["dataset"], 12, anchor="end"))
        w1 = plot_w * lf["ratio_percent"] / scale_max
        w2 = plot_w * cp["ratio_percent"] / scale_max
        parts.append(svg_rect(left, y + 2, w1, 10, PALETTE["limnifs"]))
        parts.append(svg_rect(left, y + 14, w2, 10, PALETTE["competitor"]))
        parts.append(svg_text(left + w1 + 4, y + 11, f"{lf['ratio_percent']:.2f}", 10, fill=PALETTE["limnifs"]))
        parts.append(svg_text(left + w2 + 4, y + 23, f"{cp['ratio_percent']:.2f}", 10, fill=PALETTE["muted"]))
    # baseline axis
    for frac in (0.0, 0.25, 0.5, 0.75, 1.0):
        x = left + plot_w * frac
        parts.append(f'<line x1="{x:.1f}" y1="{top - 4}" x2="{x:.1f}" y2="{top + row_h * len(rows)}" stroke="{PALETTE["grid"]}" stroke-width="1"/>\n')
        parts.append(svg_text(x, top + row_h * len(rows) + 16, f"{scale_max * frac:.0f}%", 10, anchor="middle", fill=PALETTE["muted"]))
    parts.append("</svg>\n")
    return "".join(parts)


def figure_strong_matrix(corpora: list[dict[str, Any]]) -> str:
    """Diverging bars: LimniFS ratio gap to the best same-class tool (>0 = loss)."""
    width = 900
    row_h = 54
    top = 74
    left = 120
    right = 160
    height = top + row_h * len(corpora) + 46
    vals = []
    for c in corpora:
        for key in ("matrix_date", "latest"):
            v = c["verdicts"].get(key)
            if v:
                vals.append(v["gap_pp"])
    lo = min([-5.0] + [min(v, 0) for v in vals]) * 1.1
    hi = max([2.0] + [max(v, 0) for v in vals]) * 1.25
    plot_w = width - left - right
    zero_x = left + plot_w * (-lo) / (hi - lo)

    def x_of(v: float) -> float:
        return left + plot_w * (v - lo) / (hi - lo)

    parts = [svg_header(width, height)]
    parts.append(svg_text(20, 24, "Strong-competitor matrix — gap to the best same-class tool (pp, lower is better)", 15, weight="600"))
    parts.append(svg_text(20, 42, "LimniFS max-ratio minus the best of 7z -mx9 / xz -9e / brotli q11 lw / zstd -22 --long; > 0 means LimniFS loses.", 11, fill=PALETTE["muted"]))
    parts.append(svg_rect(left, 54, 12, 10, PALETTE["loss"]))
    parts.append(svg_text(left + 18, 63, "loss (LimniFS larger)", 11))
    parts.append(svg_rect(left + 170, 54, 12, 10, PALETTE["win"]))
    parts.append(svg_text(left + 188, 63, "win (LimniFS smaller)", 11))
    parts.append(svg_text(left + 340, 63, "top bar: at matrix date 2026-12-28 · bottom bar: latest max-ratio (engine 0.4.9)", 11))
    parts.append(f'<line x1="{zero_x:.1f}" y1="{top - 8}" x2="{zero_x:.1f}" y2="{top + row_h * len(corpora)}" stroke="{PALETTE["text"]}" stroke-width="1"/>\n')
    for i, c in enumerate(corpora):
        y = top + i * row_h
        parts.append(svg_text(left - 10, y + 22, c["corpus"], 12, anchor="end"))
        for j, (key, label) in enumerate((("matrix_date", "matrix"), ("latest", "latest"))):
            v = c["verdicts"].get(key)
            if not v:
                continue
            bar_y = y + 3 + j * 20
            x0 = zero_x
            x1 = x_of(v["gap_pp"])
            bar_x = min(x0, x1)
            bar_w = abs(x1 - x0)
            color = PALETTE["loss"] if v["gap_pp"] > 0 else PALETTE["win"]
            parts.append(svg_rect(bar_x, bar_y, bar_w, 15, color))
            label_x = (x1 + 4) if v["gap_pp"] >= 0 else (x1 - 4)
            anchor = "start" if v["gap_pp"] >= 0 else "end"
            txt = f"{label} {v['gap_pp']:+.3f} pp vs {v['best_tool']}"
            parts.append(svg_text(label_x, bar_y + 11, txt, 10, anchor=anchor,
                                  fill=PALETTE["loss"] if v["gap_pp"] > 0 else PALETTE["win"]))
    for tick in (-4, -2, 0, 2):
        if lo <= tick <= hi:
            x = x_of(tick)
            parts.append(svg_text(x, top + row_h * len(corpora) + 16, f"{tick:+d}", 10, anchor="middle", fill=PALETTE["muted"]))
    parts.append("</svg>\n")
    return "".join(parts)


def figure_create_ratio(datasets: list[dict[str, Any]]) -> str:
    """log2 bars: tar+xz create MB/s ÷ LimniFS max-ratio create MB/s (>1 = LimniFS slower)."""
    rows = [d for d in datasets if d.get("create_vs_tar_xz")]
    width = 900
    row_h = 28
    top = 64
    left = 150
    right = 110
    height = top + row_h * len(rows) + 42
    import math

    def lg(v: float) -> float:
        return math.log2(max(v, 1e-6))

    lo, hi = -8.0, 4.0
    plot_w = width - left - right
    zero_x = left + plot_w * (0 - lo) / (hi - lo)

    def x_of(lv: float) -> float:
        lv = max(lo, min(hi, lv))
        return left + plot_w * (lv - lo) / (hi - lo)

    parts = [svg_header(width, height)]
    parts.append(svg_text(20, 24, "Create throughput vs tar + xz -6 — ratio (tar+xz MB/s ÷ LimniFS max-ratio MB/s; > 1 = LimniFS slower)", 15, weight="600"))
    parts.append(svg_text(20, 42, "Latest raw per-dataset cells (log2 scale). A bar to the right of 1 means the LimniFS max-ratio create is slower than tar+xz -6.", 11, fill=PALETTE["muted"]))
    parts.append(f'<line x1="{zero_x:.1f}" y1="{top - 8}" x2="{zero_x:.1f}" y2="{top + row_h * len(rows)}" stroke="{PALETTE["text"]}" stroke-width="1"/>\n')
    parts.append(svg_text(zero_x, top + row_h * len(rows) + 16, "1× (parity)", 10, anchor="middle", fill=PALETTE["muted"]))
    for i, d in enumerate(rows):
        y = top + i * row_h
        cv = d["create_vs_tar_xz"]
        factor = cv["factor"] or 1.0
        lv = lg(factor)
        parts.append(svg_text(left - 10, y + 15, d["dataset"], 12, anchor="end"))
        x0, x1 = zero_x, x_of(lv)
        color = PALETTE["loss"] if factor > 1 else PALETTE["win"]
        parts.append(svg_rect(min(x0, x1), y + 3, abs(x1 - x0), 14, color))
        anchor = "start" if lv >= 0 else "end"
        lx = x1 + 4 if lv >= 0 else x1 - 4
        parts.append(svg_text(lx, y + 14, f"{factor:.2f}×  ({cv['limnifs_mbps']:.1f} vs {cv['tar_xz_mbps']:.1f} MB/s)", 10, anchor=anchor, fill=color))
    for tick in (-8, -6, -4, -2, 0, 2, 4):
        x = x_of(tick)
        parts.append(svg_text(x, top + row_h * len(rows) + 30, f"{2 ** tick:g}×", 10, anchor="middle", fill=PALETTE["muted"]))
    parts.append("</svg>\n")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Markdown rendering
# ---------------------------------------------------------------------------


def render_dashboard_md(summary: dict[str, Any], matrix: dict[str, Any], out_dir: str) -> str:
    lines: list[str] = []
    add = lines.append
    runs = summary["runs"]
    baseline = summary["raw_baseline"]
    latest_raw = summary["latest_raw"]["datasets"]
    documented = summary["documented"]
    losses = summary["losses"]

    latest_date = max([r["date_utc"][:10] for r in runs] + [r["date"] for r in documented["latest_0_4_9"]])
    add("# Benchmark dashboard — measured, not asserted")
    add("")
    add(f"**Latest measured date in this record:** {latest_date}.  ")
    add("**Generated by:** `benchmarks/build_dashboard.py` from the committed raw JSON; do not edit by hand.  ")
    add(f"**Harness:** [`limnifs-bench`]({HARNESS['bench_repo']}) · "
        f"[`benchmarks/competitor_matrix.py`]({HARNESS['competitor_matrix_script']}) · "
        f"[run it yourself]({HARNESS['run_it_yourself']}) · "
        f"[reproduction guide]({HARNESS['reproduction_doc']})  ")
    add(f"**Canonical competitor matrix:** [competitor-matrix.md](competitor-matrix.md) · "
        f"[full methodology](../benchmark-scorecard.md) · "
        f"[real workloads](../real-workloads.md)")
    add("")
    add("Every table here is rendered from JSON: raw `limnifs-bench` runs under "
        "[`benchmarks/scorecard/`](../../benchmarks/scorecard/) and raw "
        "`competitor_matrix.py` outputs under [`benchmarks/matrix/`](../../benchmarks/matrix/). "
        "Documented rows are copied from dated [scorecard](../benchmark-scorecard.md) sections with the "
        "section name and date attached. Timings are single-host, informational; byte counts and ratios are exact.")
    add("")
    add("![Best LimniFS profile vs best competitor ratio](figures/ratio-gap.svg)")
    add("")
    add("## Latest documented max-ratio — engine 0.4.9")
    add("")
    add("The raw scorecard JSON runs below predate the 0.4.x transform wave. These are the latest exact "
        "`max-ratio` rows recorded in the dated sections of [docs/benchmark-scorecard.md](../benchmark-scorecard.md) "
        "(the `Engine 0.4.9 measurements — latest per corpus (2026-12-30)` table; each row cites its section, "
        "and the rows are not one same-day re-run).")
    add("")
    add("| Corpus | Image bytes | Ratio | Date | Source section |")
    add("|---|---:|---:|---|---|")
    for r in documented["latest_0_4_9"]:
        add(f"| {r['corpus']} | {fmt_bytes(r.get('bytes'))} | {fmt_pct(r['ratio_percent'])} | {r['date']} | "
            f"{md_escape(r['section'])} |")
    add("")
    add("## Raw JSON runs")
    add("")
    add("| Run | Date (UTC) | Platform | Iterations | Rows | Datasets | Engine |")
    add("|---|---|---|---:|---:|---:|---|")
    for r in sorted(runs, key=lambda x: x["epoch"], reverse=True):
        add(f"| [`{r['id']}`](../../{r['file']}) | {r['date_utc']} | {r['platform']} | {r['iterations']} | "
            f"{r['results_count']} | {len(r['datasets'])} | {md_escape(r['engine'] or 'not recorded')} |")
    add("")
    add("## Latest raw per dataset — best LimniFS profile vs best competitor")
    add("")
    add("Latest raw measurement per `(dataset, format, operation)` cell across the committed runs "
        "(cells can come from different runs/dates; the source run is in "
        "[benchmark-summary.json](benchmark-summary.json)). Ratio is `%` of input, lower is better.")
    add("")
    add("| Dataset | Input MB | Best LimniFS | Ratio | Best competitor | Ratio | Δ LimniFS − competitor | Result |")
    add("|---|---:|---|---:|---|---:|---:|---|")
    for d in latest_raw:
        lf, cp = d["best_limnifs"], d["best_competitor"]
        add(f"| {d['dataset']} | {fmt_num(d.get('input_mb'), 1)} | {lf['format']} | {fmt_pct(lf['ratio_percent'])} | "
            f"{cp['format']} | {fmt_pct(cp['ratio_percent'])} | {fmt_pp(d['ratio_gap_pp'])} | "
            f"{'LOSS' if d['ratio_result'] == 'loss' else 'WIN'} |")
    add("")
    add("The same-day full baseline run is "
        f"[`{baseline['run']}`](../../{baseline['file']}) ({baseline['date_utc']}, {baseline['platform']}"
        + (f", {baseline['engine']}" if baseline.get("engine") else "")
        + f"); it measured {len(baseline['datasets'])} datasets across the full profile and competitor set.")
    add("")
    add("![Strong-competitor matrix gap](figures/strong-matrix-2026-12-28.svg)")
    add("")
    add("## Losses — published, not hidden")
    add("")
    add("### Ratio — strong-competitor matrix (`brotli q11 lw`, `7z -mx9`, `xz -9e`, `zstd -22 long`)")
    add("")
    add("The canonical matrix page has the full table with flags and dates: "
        "[competitor-matrix.md](competitor-matrix.md). Current losses at the latest recorded `max-ratio`:")
    add("")
    add("| Corpus | LimniFS max-ratio | Best tool | Best ratio | Gap | Date | Source |")
    add("|---|---:|---|---:|---:|---|---|")
    strong_latest_losses = [x for x in losses["strong_matrix"] if x["series"] == "latest"]
    for x in strong_latest_losses:
        add(f"| {x['corpus']} | {fmt_pct(x['limnifs_ratio_percent'])} | {x['best_tool']} | "
            f"{fmt_pct(x['best_ratio_percent'])} | {fmt_pp(x['gap_pp'])} | {x['date']} | {md_escape(x['section'])} |")
    add("")
    add("At the 2026-12-28 matrix date the same corpora were also behind: "
        + "; ".join(
            f"{x['corpus']} {fmt_pp(x['gap_pp'])} vs {x['best_tool']}"
            for x in losses["strong_matrix"] if x["series"] == "matrix_date"
        )
        + ".")
    add("")
    add("### Ratio — raw scorecard baseline (2026-12-14 evening run)")
    add("")
    if losses["ratio_raw_baseline"]:
        add(f"{len(losses['ratio_raw_baseline'])} datasets in the full raw baseline where the best LimniFS profile "
            "lost to the best competitor (this run predates the 0.4.x transform wave):")
        add("")
        add("| Dataset | LimniFS | Ratio | Competitor | Ratio | Gap |")
        add("|---|---|---:|---|---:|---:|")
        for x in losses["ratio_raw_baseline"]:
            add(f"| {x['dataset']} | {x['limnifs_format']} | {fmt_pct(x['limnifs_ratio_percent'])} | "
                f"{x['competitor_format']} | {fmt_pct(x['competitor_ratio_percent'])} | {fmt_pp(x['gap_pp'])} |")
    else:
        add("No ratio losses in the raw baseline.")
    add("")
    add("### Create throughput — `max-ratio` vs `tar + xz -6` (raw cells)")
    add("")
    if losses["create_raw_baseline"]:
        add("| Dataset | LimniFS max-ratio | tar+xz -6 | Slower by |")
        add("|---|---:|---:|---:|")
        for x in losses["create_raw_baseline"]:
            add(f"| {x['dataset']} | {fmt_num(x['limnifs_mbps'], 1, ' MB/s')} | "
                f"{fmt_num(x['tar_xz_mbps'], 1, ' MB/s')} | {x['factor_slower']}× |")
    else:
        add("No create-throughput losses against tar+xz in the raw cells.")
    add("")
    add("![Create throughput ratio vs tar+xz](figures/create-throughput.svg)")
    add("")
    add("### Extract throughput — `max-ratio` vs `tar + xz -6` (raw cells)")
    add("")
    if losses["extract_raw_baseline"]:
        add("| Dataset | LimniFS max-ratio | tar+xz -6 | Slower by |")
        add("|---|---:|---:|---:|")
        for x in losses["extract_raw_baseline"]:
            add(f"| {x['dataset']} | {fmt_num(x['limnifs_mbps'], 1, ' MB/s')} | "
                f"{fmt_num(x['tar_xz_mbps'], 1, ' MB/s')} | {x['factor_slower']}× |")
    else:
        add("No extract-throughput losses against tar+xz in the raw cells.")
    add("")
    add("### Documented losses (dated record)")
    add("")
    for item in losses["documented"]:
        add(f"- **{item['area']}** — {item['summary']} {item['details']} "
            f"*({item['date']}; {md_escape(item['source'])})*")
    add("")
    add("## Formats, flags and versions")
    add("")
    add("Scorecard formats (`limnifs-bench/src/runners.rs`; versions from the scorecard Method table):")
    add("")
    add("| Format | Version | Exact flags | Extract flags |")
    add("|---|---|---|---|")
    for fid, meta in summary["formats"].items():
        add(f"| `{fid}` — {meta['label']} | {md_escape(meta.get('version', 'n/a'))} | "
            f"`{md_escape(meta['flags'])}` | "
            f"{'`' + md_escape(meta['extract_flags']) + '`' if meta.get('extract_flags') else 'n/a'} |")
    add("")
    add("Strong-competitor matrix tools (`benchmarks/competitor_matrix.py`, raw JSON 2026-12-28):")
    add("")
    add("| Tool | Version | Exact flags |")
    add("|---|---|---|")
    for t in matrix["strong_matrix"]["tools"]:
        add(f"| `{t['id']}` | {md_escape(t['version'])} | `{md_escape(t['flags'])}` |")
    add("")
    add("## Run it yourself")
    add("")
    add("```sh")
    add("# full reproduction guide: docs/prominence/reproduction.md")
    add("bash benchmarks/run_it_yourself.sh --dry-run   # print every command")
    add("bash benchmarks/run_it_yourself.sh             # build, run, rebuild this dashboard")
    add("")
    add("# or the two commands that regenerate these files from the committed JSON")
    add("python3 benchmarks/build_dashboard.py")
    add("python3 benchmarks/build_dashboard.py --check")
    add("```")
    add("")
    add("The raw benchmark command behind the scorecard runs (release build of `limnifs-bench`):")
    add("")
    add("```sh")
    add(BENCH_RUN_COMMAND)
    add("```")
    add("")
    return "\n".join(lines) + "\n"


def render_matrix_md(matrix: dict[str, Any]) -> str:
    lines: list[str] = []
    add = lines.append
    sm = matrix["strong_matrix"]
    sd = matrix["shipped_defaults"]
    add("# Competitor matrix — the published head-to-heads")
    add("")
    add("**This is the canonical competitor matrix.** It is generated by `benchmarks/build_dashboard.py` "
        "from the raw JSON under [`benchmarks/matrix/`](../../benchmarks/matrix/) and "
        "[`benchmarks/scorecard/`](../../benchmarks/scorecard/); do not edit by hand. "
        "Every LimniFS row transcribed from a dated scorecard section carries its section and date.")
    add("")
    add(f"**Harness:** [`benchmarks/competitor_matrix.py`]({HARNESS['competitor_matrix_script']}) · "
        f"[`limnifs-bench`]({HARNESS['bench_repo']}) · "
        f"[run it yourself]({HARNESS['run_it_yourself']}) · "
        f"[dashboard](benchmark-dashboard.md) · "
        f"[methodology](../benchmark-scorecard.md)")
    add("")
    add("Losses are shown alongside wins: a matrix that only shows wins is not credible.")
    add("")
    add("## 1. Strongest same-class settings — raw run 2026-12-28 (#556)")
    add("")
    add(f"| | |")
    add(f"|---|---|")
    add(f"| Date | {sm['date']} |")
    add(f"| Platform | {md_escape(sm['platform'])} |")
    add(f"| Method | {md_escape(sm['method'])} |")
    add(f"| Raw inputs | "
        + ", ".join(f"[`{i['file'].split('/')[-1]}`](../../{i['file']})" for i in matrix["inputs"])
        + " |")
    add("")
    add("### Tools, versions and exact flags")
    add("")
    add("| Tool | Version | Exact flags |")
    add("|---|---|---|")
    for t in sm["tools"]:
        add(f"| `{t['id']}` | {md_escape(t['version'])} | `{md_escape(t['flags'])}` |")
    add("")
    add("### Compression ratio (%, lower is better)")
    add("")
    add("Competitor columns are the 2026-12-28 raw measurements against the corpus plaintext bytes. "
        "`max-ratio` (matrix date) is the LimniFS row recorded in the same matrix section; "
        "`max-ratio` (latest 0.4.9) is the latest dated scorecard row (`Engine 0.4.9 measurements — latest per corpus (2026-12-30)`); "
        "the two LimniFS columns are different dates and engines, not a same-day re-run.")
    add("")
    header = ("| Corpus (plaintext B) | max-ratio (matrix date) | max-ratio-ultra (matrix date) | "
              "max-ratio (latest 0.4.9) | 7z -mx9 | xz -9e | brotli q11 lw | zstd -22 long | "
              "Best competitor | Verdict at matrix date | Verdict latest |")
    add(header)
    add("|---|---:|---:|---:|---:|---:|---:|---:|---|---|---|")
    for c in sm["corpora"]:
        comp = c["competitors"]
        md_cell = c["limnifs"].get("matrix_date")
        ultra = c["limnifs"].get("matrix_date_ultra")
        latest = c["limnifs"].get("latest")
        best = c["best_competitor"]

        def cell(tool: str) -> str:
            e = comp.get(tool)
            if not e:
                return "n/a"
            if not e.get("installed", True):
                return "n/a (not installed)"
            return fmt_pct(e["ratio_percent"])

        def verdict(key: str) -> str:
            v = c["verdicts"].get(key)
            if not v:
                return "n/a"
            label = "LOSS" if v["result"] == "loss" else ("WIN" if v["result"] == "win" else "TIE")
            return f"{label} {fmt_pp(v['gap_pp'])} vs {v['best_tool']}"

        add(
            f"| {c['corpus']} ({fmt_bytes(c['plaintext_bytes'])}) | "
            f"{fmt_pct(md_cell['ratio_percent']) if md_cell else 'n/a'} | "
            f"{fmt_pct(ultra['ratio_percent']) if ultra else 'n/a'} | "
            f"{fmt_pct(latest['ratio_percent']) if latest else 'n/a'} | "
            f"{cell('7z-mx9')} | {cell('xz-9e')} | {cell('brotli-q11-lw')} | {cell('zstd-22-long')} | "
            f"{fmt_pct(best['ratio_percent'])} ({best['tool']}) | "
            f"{verdict('matrix_date')} | {verdict('latest')} |"
        )
    add("")
    add("Exact bytes per cell, wall time per tool and every verdict are in "
        "[competitor-matrix.json](competitor-matrix.json); the tool wall times are the raw JSON `wall` values "
        "(single-shot on a shared host, informational).")
    add("")
    add("### Losses in the strong matrix")
    add("")
    add("| Corpus | Series | LimniFS max-ratio | Best tool | Best ratio | Gap | Gap bytes | Date |")
    add("|---|---|---:|---|---:|---:|---:|---|")
    for x in sorted(sm["losses"], key=lambda x: (x["corpus"], x["series"])):
        series = "matrix date" if x["series"] == "matrix_date" else "latest 0.4.9"
        add(f"| {x['corpus']} | {series} | {fmt_pct(x['limnifs_ratio_percent'])} | {x['best_tool']} | "
            f"{fmt_pct(x['best_ratio_percent'])} | {fmt_pp(x['gap_pp'])} | "
            f"{fmt_bytes(x.get('gap_bytes'))} | {x['date']} |")
    add("")
    add("### Wins in the strong matrix (latest 0.4.9)")
    add("")
    add("| Corpus | LimniFS max-ratio | Best tool | Best ratio | Gap | Date |")
    add("|---|---:|---|---:|---:|---|")
    for x in sorted(sm["wins"], key=lambda x: x["corpus"]):
        if x["series"] != "latest":
            continue
        add(f"| {x['corpus']} | {fmt_pct(x['limnifs_ratio_percent'])} | {x['best_tool']} | "
            f"{fmt_pct(x['best_ratio_percent'])} | {fmt_pp(x['gap_pp'])} | {x['date']} |")
    add("")
    add("### Create cost (not a ratio column)")
    add("")
    add("Competitor wall seconds from the raw matrix JSON; LimniFS `max-ratio` create CPU seconds from the "
        "dated scorecard section that recorded the latest row (the `create_cpu_seconds` / `create_cpu_source` "
        "fields in `benchmarks/matrix/limnifs-rows.json`). Wall and CPU are different quantities; both are "
        "single-host and informational.")
    add("")
    add("| Corpus | 7z -mx9 wall s | xz -9e wall s | zstd -22 long wall s | brotli q11 lw wall s | LimniFS max-ratio create CPU s |")
    add("|---|---:|---:|---:|---:|---:|")
    for c in sm["corpora"]:
        comp = c["competitors"]
        latest = c["limnifs"].get("latest") or {}
        def wall(tool: str) -> str:
            e = comp.get(tool)
            if not e or not e.get("installed", True) or e.get("wall_seconds") is None:
                return "n/a"
            return fmt_num(e["wall_seconds"], 1)
        add(f"| {c['corpus']} | {wall('7z-mx9')} | {wall('xz-9e')} | {wall('zstd-22-long')} | "
            f"{wall('brotli-q11-lw')} | {fmt_num(latest.get('create_cpu_seconds'), 0)} |")
    add("")
    add("## 2. Shipped-default scorecard competitors")
    add("")
    add("Formats the scorecard runs by default (`limnifs-bench/src/runners.rs`), with exact flags and the "
        "versions recorded in `docs/benchmark-scorecard.md` §Method. Raw same-day comparison and the "
        "documented snapshot use the scorecard datasets.")
    add("")
    add("### Formats, flags and versions")
    add("")
    add("| Format | Version | Exact flags |")
    add("|---|---|---|")
    for f in sd["formats"]:
        add(f"| `{f['id']}` — {f['label']} | {md_escape(f['version'])} | `{md_escape(f['flags'])}` |")
    add("")
    add("### Documented snapshot vs best shipped-default competitor (v0.3.88, 2026-12-22)")
    add("")
    add("From the scorecard's `Current snapshot — v0.3.88 final merged state (2026-12-22)` table. "
        "`Verdict` is recomputed from the two ratio columns (a positive gap is a loss); the doc's own "
        "label is kept in the `doc verdict` column.")
    add("")
    add("| Dataset | max-ratio (v0.3.88) | Best competitor | Tool | Gap | Verdict | Doc verdict |")
    add("|---|---:|---:|---|---:|---|---|")
    for r in sd["documented_snapshot"]["rows"]:
        add(f"| {r['dataset']} | {fmt_pct(r['limnifs_ratio_percent'])} | "
            f"{fmt_pct(r['best_competitor_ratio_percent'], 2)} | {r['best_competitor_tool']} | "
            f"{fmt_pp(r['gap_pp'])} | {r['result'].upper()} | {md_escape(r['verdict'])} |")
    add("")
    add("### Documented silesia and enwik9 rows (shipped-default baselines)")
    add("")
    add("| Corpus | max-ratio | Best competitor | Tool | Gap | Date | Source section |")
    add("|---|---:|---:|---|---:|---|---|")
    for r in sd["documented_corpus_rows"]:
        add(f"| {r['corpus']} | {fmt_pct(r['ratio_percent'])} | "
            f"{fmt_pct(r['best_competitor']['ratio_percent'])} | {r['best_competitor']['tool']} | "
            f"{fmt_pp(r['gap_pp'])} | {r['date']} | {md_escape(r['section'])} |")
    add("")
    add("### Latest max-ratio (0.4.9) vs the shipped-default competitor bests")
    add("")
    add("Latest `max-ratio` rows from the 0.4.9 table above against the best shipped-default competitor "
        "recorded for the same corpus (snapshot rows for the 14 scorecard datasets; the silesia and enwik9 "
        "sections for those two corpora). Where no documented competitor row exists for a corpus, the row is omitted.")
    add("")
    add("| Corpus | max-ratio (latest) | Date | Best shipped-default competitor | Ratio | Gap | Verdict |")
    add("|---|---:|---|---|---:|---:|---|")
    snap_by_ds = {r["dataset"]: r for r in sd["documented_snapshot"]["rows"]}
    corpus_by_ds = {r["corpus"]: r for r in sd["documented_corpus_rows"]}
    for row in matrix["_summary_latest"]:
        corpus = row["corpus"]
        if corpus in snap_by_ds:
            comp = snap_by_ds[corpus]
            tool = comp["best_competitor_tool"]
            comp_ratio = comp["best_competitor_ratio_percent"]
        elif corpus in corpus_by_ds:
            comp = corpus_by_ds[corpus]["best_competitor"]
            tool = comp["tool"]
            comp_ratio = comp["ratio_percent"]
        else:
            continue
        gap = row["ratio_percent"] - comp_ratio
        comp_digits = 4 if corpus in corpus_by_ds else 2
        add(f"| {corpus} | {fmt_pct(row['ratio_percent'])} | {row['date']} | {tool} | "
            f"{fmt_pct(comp_ratio, comp_digits)} | {fmt_pp(gap)} | {result_of(gap).upper()} |")
    add("")
    add("## 3. Where LimniFS loses — the short list")
    add("")
    add("Generated from the data above:")
    add("")
    latest_losses = [x for x in sm["losses"] if x["series"] == "latest"]
    by_tool: dict[str, list[dict[str, Any]]] = {}
    for x in sorted(latest_losses, key=lambda x: -x["gap_pp"]):
        by_tool.setdefault(x["best_tool"], []).append(x)
    for tool, items in by_tool.items():
        desc = "; ".join(
            f"{x['corpus']} {fmt_pp(x['gap_pp'])} ({fmt_pct(x['limnifs_ratio_percent'])} vs {fmt_pct(x['best_ratio_percent'])})"
            for x in items
        )
        add(f"- **Ratio vs `{tool}` (latest 0.4.9)**: {desc}.")
    mat_losses = [x for x in sm["losses"] if x["series"] == "matrix_date"]
    if mat_losses:
        add("- **Ratio at the 2026-12-28 matrix date**: " + "; ".join(
            f"{x['corpus']} {fmt_pp(x['gap_pp'])} vs {x['best_tool']}"
            for x in sorted(mat_losses, key=lambda x: x["corpus"])) + ".")
    raw_ratio_losses = matrix["_summary_losses"]["ratio_raw_baseline"]
    add(f"- **Raw baseline (2026-12-14 evening run)**: {len(raw_ratio_losses)} datasets where the best LimniFS "
        "profile lost to the best competitor; the run predates the 0.4.x transform wave and is kept here as "
        "the dated raw record.")
    add("")
    add("## Documented losses (dated record)")
    add("")
    for item in matrix["documented_losses"]:
        add(f"- **{item['area']}** — {item['summary']} {item['details']} "
            f"*({item['date']}; {md_escape(item['source'])})*")
    add("")
    add("## Regenerate")
    add("")
    add("```sh")
    add("python3 benchmarks/build_dashboard.py          # rewrites this page and competitor-matrix.json")
    add("python3 benchmarks/build_dashboard.py --check # drift check (CI)")
    add("```")
    add("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# HTML dashboard (standalone, self-contained)
# ---------------------------------------------------------------------------

HTML_CSS = """
:root { color-scheme: light dark; --bg: #fbfbf9; --panel: #ffffff; --text: #1f2933; --muted: #5b6770; --line: #d9dde2; --accent: #2f6f8f; --loss: #b3423b; --win: #3f7d5c; }
@media (prefers-color-scheme: dark) { :root { --bg: #14181c; --panel: #1b2126; --text: #e6e9ec; --muted: #9aa5ae; --line: #303941; --accent: #7db4d0; --loss: #e08a84; --win: #87c6a1; } }
* { box-sizing: border-box; }
body { margin: 0; padding: 28px 20px 60px; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 1040px; margin: 0 auto; }
h1 { font-size: 1.8rem; margin: 0 0 8px; letter-spacing: -0.02em; }
h2 { font-size: 1.25rem; margin: 36px 0 8px; }
h3 { font-size: 1.02rem; margin: 24px 0 6px; }
p.meta { color: var(--muted); margin: 4px 0; font-size: 0.92rem; }
a { color: var(--accent); }
.card { background: var(--panel); border: 1px solid var(--line); border-radius: 10px; padding: 14px 16px; overflow-x: auto; margin: 12px 0; }
table { border-collapse: collapse; width: 100%; font-size: 0.86rem; }
th, td { border-bottom: 1px solid var(--line); padding: 5px 8px; text-align: left; vertical-align: top; }
th { font-weight: 600; white-space: nowrap; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
code { font-size: 0.82rem; background: color-mix(in srgb, var(--line) 45%, transparent); padding: 1px 4px; border-radius: 4px; word-break: break-word; }
.loss { color: var(--loss); font-weight: 600; }
.win { color: var(--win); font-weight: 600; }
.figure { margin: 14px 0; overflow-x: auto; }
.figure svg { max-width: 100%; height: auto; border: 1px solid var(--line); border-radius: 10px; background: #ffffff; }
ul.losses li { margin: 6px 0; }
details { margin: 8px 0; }
summary { cursor: pointer; color: var(--accent); }
"""


def render_dashboard_html(summary: dict[str, Any], matrix: dict[str, Any], figures: dict[str, str]) -> str:
    e = html_escape

    def table(headers: list[str], rows: list[list[str]], numeric: set[int] | None = None) -> str:
        numeric = numeric or set()
        out = ["<div class=\"card\"><table><thead><tr>"]
        for i, h in enumerate(headers):
            cls = ' class="num"' if i in numeric else ""
            out.append(f"<th{cls}>{e(h)}</th>")
        out.append("</tr></thead><tbody>")
        for row in rows:
            out.append("<tr>")
            for i, cell in enumerate(row):
                cls = ' class="num"' if i in numeric else ""
                out.append(f"<td{cls}>{cell}</td>")
            out.append("</tr>")
        out.append("</tbody></table></div>")
        return "".join(out)

    latest_raw = summary["latest_raw"]["datasets"]
    documented = summary["documented"]
    losses = summary["losses"]
    runs = summary["runs"]
    latest_date = max([r["date_utc"][:10] for r in runs] + [r["date"] for r in documented["latest_0_4_9"]])

    parts: list[str] = []
    parts.append("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
    parts.append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
    parts.append("<title>LimniFS benchmark dashboard</title>\n")
    parts.append(f"<style>{HTML_CSS}</style>\n</head>\n<body><main>\n")
    parts.append("<h1>LimniFS benchmark dashboard</h1>\n")
    parts.append(f"<p class=\"meta\">Latest measured date in this record: <strong>{e(latest_date)}</strong>. "
                 "Generated by <code>benchmarks/build_dashboard.py</code> from committed raw JSON — no hand-edited numbers.</p>\n")
    parts.append(
        f"<p class=\"meta\">Harness: <a href=\"{HARNESS['bench_repo']}\">limnifs-bench</a> · "
        f"<a href=\"{HARNESS['competitor_matrix_script']}\">competitor_matrix.py</a> · "
        f"<a href=\"{HARNESS['run_it_yourself']}\">run_it_yourself.sh</a> · "
        f"<a href=\"{HARNESS['reproduction_doc']}\">reproduction guide</a> · "
        f"<a href=\"{HARNESS['dashboard_doc']}\">dashboard Markdown</a> · "
        f"<a href=\"{HARNESS['matrix_doc']}\">competitor matrix</a> · "
        f"<a href=\"{HARNESS['scorecard_doc']}\">full scorecard</a></p>\n"
    )
    parts.append("<div class=\"figure\">" + figures["ratio-gap.svg"] + "</div>\n")

    parts.append("<h2>Latest documented max-ratio — engine 0.4.9</h2>\n")
    parts.append("<p class=\"meta\">Latest exact <code>max-ratio</code> rows from dated scorecard sections "
                 "(each row cites its section; not one same-day re-run). The raw JSON runs below predate the 0.4.x transform wave.</p>\n")
    parts.append(table(
        ["Corpus", "Image bytes", "Ratio", "Date", "Source section"],
        [[e(r["corpus"]), f"<span class=\"num\">{fmt_bytes(r.get('bytes'))}</span>", e(fmt_pct(r["ratio_percent"])),
          e(r["date"]), e(r["section"])] for r in documented["latest_0_4_9"]],
        {1, 2},
    ))

    parts.append("<h2>Latest raw per dataset — best LimniFS profile vs best competitor</h2>\n")
    parts.append("<p class=\"meta\">Latest raw measurement per (dataset, format, operation) cell across the committed runs; "
                 "source run per cell is in <code>benchmark-summary.json</code>.</p>\n")
    rows_html = []
    for d in latest_raw:
        lf, cp = d["best_limnifs"], d["best_competitor"]
        cls = "loss" if d["ratio_result"] == "loss" else "win"
        rows_html.append([
            e(d["dataset"]), fmt_num(d.get("input_mb"), 1), e(lf["format"]), e(fmt_pct(lf["ratio_percent"])),
            e(cp["format"]), e(fmt_pct(cp["ratio_percent"])), e(fmt_pp(d["ratio_gap_pp"])),
            f'<span class="{cls}">{d["ratio_result"].upper()}</span>',
        ])
    parts.append(table(
        ["Dataset", "Input MB", "Best LimniFS", "Ratio", "Best competitor", "Ratio", "Δ pp", "Result"],
        rows_html, {1, 3, 5, 6},
    ))

    parts.append("<h2>Losses — published, not hidden</h2>\n")
    parts.append("<div class=\"figure\">" + figures["strong-matrix-2026-12-28.svg"] + "</div>\n")
    parts.append("<h3>Ratio — strong-competitor matrix (latest 0.4.9)</h3>\n")
    sm_losses = [x for x in losses["strong_matrix"] if x["series"] == "latest"]
    rows_html = []
    for x in sm_losses:
        rows_html.append([
            e(x["corpus"]), e(fmt_pct(x["limnifs_ratio_percent"])), e(x["best_tool"]),
            e(fmt_pct(x["best_ratio_percent"])), f'<span class="loss">{e(fmt_pp(x["gap_pp"]))}</span>',
            e(x["date"]), e(x["section"]),
        ])
    parts.append(table(["Corpus", "LimniFS", "Best tool", "Best ratio", "Gap", "Date", "Source"], rows_html, {1, 3, 4}))

    parts.append("<h3>Ratio — raw scorecard baseline (2026-12-14 evening run)</h3>\n")
    if losses["ratio_raw_baseline"]:
        rows_html = [
            [e(x["dataset"]), e(x["limnifs_format"]), e(fmt_pct(x["limnifs_ratio_percent"])),
             e(x["competitor_format"]), e(fmt_pct(x["competitor_ratio_percent"])),
             f'<span class="loss">{e(fmt_pp(x["gap_pp"]))}</span>']
            for x in losses["ratio_raw_baseline"]
        ]
        parts.append(table(["Dataset", "LimniFS format", "Ratio", "Competitor", "Ratio", "Gap"], rows_html, {2, 4, 5}))
    else:
        parts.append("<p>No ratio losses in the raw baseline.</p>\n")

    parts.append("<h3>Create throughput — max-ratio vs tar+xz -6 (raw cells)</h3>\n")
    parts.append("<div class=\"figure\">" + figures["create-throughput.svg"] + "</div>\n")
    if losses["create_raw_baseline"]:
        rows_html = [
            [e(x["dataset"]), e(fmt_num(x["limnifs_mbps"], 1, " MB/s")), e(fmt_num(x["tar_xz_mbps"], 1, " MB/s")),
             f'<span class="loss">{x["factor_slower"]}×</span>']
            for x in losses["create_raw_baseline"]
        ]
        parts.append(table(["Dataset", "LimniFS max-ratio", "tar+xz -6", "Slower by"], rows_html, {1, 2, 3}))

    parts.append("<h3>Extract throughput — max-ratio vs tar+xz -6 (raw cells)</h3>\n")
    if losses["extract_raw_baseline"]:
        rows_html = [
            [e(x["dataset"]), e(fmt_num(x["limnifs_mbps"], 1, " MB/s")), e(fmt_num(x["tar_xz_mbps"], 1, " MB/s")),
             f'<span class="loss">{x["factor_slower"]}×</span>']
            for x in losses["extract_raw_baseline"]
        ]
        parts.append(table(["Dataset", "LimniFS max-ratio", "tar+xz -6", "Slower by"], rows_html, {1, 2, 3}))

    parts.append("<h3>Documented losses (dated record)</h3>\n<ul class=\"losses\">\n")
    for item in losses["documented"]:
        parts.append(f"<li><strong>{e(item['area'])}</strong> — {e(item['summary'])} {e(item['details'])} "
                     f"<em>({e(item['date'])}; {e(item['source'])})</em></li>\n")
    parts.append("</ul>\n")

    parts.append("<h2>Raw JSON runs</h2>\n")
    parts.append(table(
        ["Run", "Date (UTC)", "Platform", "Iterations", "Rows", "Datasets", "Engine"],
        [[e(r["id"]), e(r["date_utc"]), e(r["platform"]), str(r["iterations"]), str(r["results_count"]),
          str(len(r["datasets"])), e(r["engine"] or "not recorded")]
         for r in sorted(runs, key=lambda x: x["epoch"], reverse=True)],
        {3, 4, 5},
    ))

    parts.append("<h2>Formats, flags and versions</h2>\n")
    rows_html = []
    for fid, meta in summary["formats"].items():
        rows_html.append([
            f"<code>{e(fid)}</code> — {e(meta['label'])}", e(meta.get("version", "n/a")),
            f"<code>{e(meta['flags'])}</code>",
            f"<code>{e(meta['extract_flags'])}</code>" if meta.get("extract_flags") else "n/a",
        ])
    parts.append(table(["Format", "Version", "Exact flags", "Extract flags"], rows_html))
    rows_html = []
    for t in matrix["strong_matrix"]["tools"]:
        rows_html.append([f"<code>{e(t['id'])}</code>", e(t["version"]), f"<code>{e(t['flags'])}</code>"])
    parts.append(table(["Strong-matrix tool", "Version", "Exact flags"], rows_html))

    parts.append("<h2>Run it yourself</h2>\n<div class=\"card\"><pre><code>")
    parts.append(e("bash benchmarks/run_it_yourself.sh --dry-run   # print every command\n"))
    parts.append(e("bash benchmarks/run_it_yourself.sh             # build, run, rebuild this dashboard\n"))
    parts.append(e("python3 benchmarks/build_dashboard.py          # regenerate from committed JSON\n"))
    parts.append(e("python3 benchmarks/build_dashboard.py --check  # drift check\n\n"))
    parts.append(e(BENCH_RUN_COMMAND))
    parts.append("</code></pre></div>\n")
    parts.append("</main></body></html>\n")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def compute_outputs(
    repo_root: Path,
    scorecard_dirs: list[Path],
    matrix_dir: Path,
    out_dir_rel: str,
) -> dict[str, str]:
    """Return {relative output path: file contents}."""
    notes = load_json(repo_root / "benchmarks" / "scorecard" / "run-notes.json")["runs"]
    runs = load_runs(scorecard_dirs, repo_root, notes)
    if not runs:
        raise SystemExit("no raw scorecard runs found")
    matrix = load_matrix(matrix_dir, repo_root)
    limnifs_rows = load_json(matrix_dir / "limnifs-rows.json")
    documented_losses = load_json(matrix_dir / "documented-losses.json")["losses"]
    summary = build_summary(runs, repo_root, matrix, limnifs_rows, documented_losses, [])

    # The matrix page needs summary-side lists; keep them out of the canonical JSON file.
    matrix_view = dict(matrix)
    matrix_view["_summary_latest"] = limnifs_rows["latest_0_4_9"]
    matrix_view["_summary_losses"] = summary["losses"]

    figures = {
        "ratio-gap.svg": figure_ratio_gap(summary["latest_raw"]["datasets"]),
        "strong-matrix-2026-12-28.svg": figure_strong_matrix(matrix["strong_matrix"]["corpora"]),
        "create-throughput.svg": figure_create_ratio(summary["latest_raw"]["datasets"]),
    }

    outputs: dict[str, str] = {}
    outputs["benchmark-summary.json"] = json.dumps(summary, indent=2) + "\n"
    outputs["competitor-matrix.json"] = json.dumps(matrix, indent=2) + "\n"
    outputs["benchmark-dashboard.md"] = render_dashboard_md(summary, matrix, out_dir_rel)
    outputs["competitor-matrix.md"] = render_matrix_md(matrix_view)
    outputs["benchmark-dashboard.html"] = render_dashboard_html(summary, matrix, figures)
    for name, svg in figures.items():
        outputs[f"figures/{name}"] = svg
    return outputs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    ap.add_argument("--scorecard-dir", action="append", type=Path,
                    help="raw scorecard JSON directory (repeatable; default benchmarks/scorecard)")
    ap.add_argument("--matrix-dir", type=Path, default=None,
                    help="competitor matrix JSON directory (default <repo>/benchmarks/matrix)")
    ap.add_argument("--out-dir", type=Path, default=None,
                    help="output directory (default <repo>/docs/prominence)")
    ap.add_argument("--check", action="store_true",
                    help="do not write; exit 1 if the committed outputs differ from a fresh build")
    args = ap.parse_args(argv)

    repo_root = args.repo_root.resolve()
    scorecard_dirs = [d if d.is_absolute() else (repo_root / d) for d in (args.scorecard_dir or [repo_root / "benchmarks" / "scorecard"])]
    matrix_dir = args.matrix_dir or (repo_root / "benchmarks" / "matrix")
    if not matrix_dir.is_absolute():
        matrix_dir = repo_root / matrix_dir
    out_dir = args.out_dir or (repo_root / "docs" / "prominence")
    if not out_dir.is_absolute():
        out_dir = repo_root / out_dir

    try:
        out_dir_rel = str(out_dir.resolve().relative_to(repo_root.resolve()))
    except ValueError:
        out_dir_rel = out_dir.name

    outputs = compute_outputs(repo_root, scorecard_dirs, matrix_dir, out_dir_rel)

    if args.check:
        drift = []
        for rel, content in outputs.items():
            path = out_dir / rel
            if not path.exists():
                drift.append(f"missing: {path}")
            elif path.read_text(encoding="utf-8") != content:
                drift.append(f"differs: {path}")
        if drift:
            print("benchmark dashboard is out of date — run `python3 benchmarks/build_dashboard.py`:", file=sys.stderr)
            for line in drift:
                print(f"  {line}", file=sys.stderr)
            return 1
        print(f"benchmark dashboard is up to date ({len(outputs)} files)")
        return 0

    for rel, content in outputs.items():
        path = out_dir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        print(f"wrote {path.relative_to(repo_root)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
