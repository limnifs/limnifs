#!/usr/bin/env python3
"""Fail when a LimniFS compression ratio regresses against its baseline.

Usage: gate_scorecard.py <results.json> [baselines.toml]

Baselines are LimniFS ratios (%) recorded by a scorecard run. A measured
ratio fails when it exceeds its baseline by more than `tolerance_percent`
relative; a baseline entry missing from the results fails too (an
unmeasured dataset can never pass silently). Improvements pass and are
reported so the baselines can be tightened.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

FAILED = 1
OK = 0

# Absolute slack in percentage points, added to the relative tolerance.
EPSILON_PP = 0.05

_FLOAT = re.compile(r"^([A-Za-z0-9_-]+)\s*=\s*([0-9.]+)\s*$")


def load_baselines(text: str) -> dict:
    """Parse the baselines file.

    Fast path: stdlib tomllib (Python >= 3.11). Fallback: a minimal
    parser for the file's generated shape — comments, `[table]`
    headers, and float assignments. The file is written by the
    scorecard tooling, not by users, so this stays deliberately
    narrow.
    """
    try:
        import tomllib
    except ModuleNotFoundError:
        pass
    else:
        return tomllib.loads(text)
    doc: dict = {}
    table: dict = doc
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            parts = line[1:-1].split(".")
            table = doc
            for part in parts:
                table = table.setdefault(part, {})
            continue
        m = _FLOAT.match(line)
        if m:
            table[m.group(1)] = float(m.group(2))
            continue
        raise ValueError(f"unsupported baselines line: {line}")
    return doc


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return FAILED
    results_path = Path(argv[1])
    baselines_path = Path(argv[2]) if len(argv) > 2 else Path("benchmarks/scorecard-baselines.toml")

    baselines = load_baselines(baselines_path.read_text(encoding="utf-8"))
    tolerance = float(baselines["tolerance_percent"]) / 100.0
    results = json.loads(results_path.read_text(encoding="utf-8"))["results"]
    measured = {
        (r["dataset"], r["format"].split(":", 1)[1]): float(r["ratio_percent"])
        for r in results
        if r["operation"] == "create" and r["format"].startswith("limnifs:")
    }

    regressions: list[str] = []
    improvements: list[str] = []
    for dataset, profiles in sorted(baselines["datasets"].items()):
        for profile, baseline in sorted(profiles.items()):
            key = (dataset, profile)
            if key not in measured:
                regressions.append(f"{dataset}/{profile}: no measurement in {results_path.name}")
                continue
            value = measured[key]
            # Absolute epsilon on top of the relative tolerance: at
            # 0.01% baselines, rounding noise would otherwise read as
            # a +10% regression.
            if value > baseline * (1.0 + tolerance) + EPSILON_PP:
                regressions.append(
                    f"{dataset}/{profile}: {value:.2f}% vs baseline {baseline:.2f}% "
                    f"(+{(value / baseline - 1.0) * 100.0:.1f}% > {tolerance * 100.0:.0f}%)"
                )
            elif value < baseline * (1.0 - tolerance) - EPSILON_PP:
                improvements.append(
                    f"{dataset}/{profile}: {value:.2f}% vs baseline {baseline:.2f}% — tighten the baseline"
                )

    for line in improvements:
        print(f"IMPROVED  {line}")
    if regressions:
        for line in regressions:
            print(f"REGRESSED {line}")
        print(f"\n{len(regressions)} ratio regression(s) against {baselines_path}.")
        return FAILED
    print(f"\nOK: no ratio regressions against {baselines_path} ({len(measured)} measurements).")
    return OK


if __name__ == "__main__":
    sys.exit(main(sys.argv))
