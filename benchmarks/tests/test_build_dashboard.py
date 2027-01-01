"""Tests for benchmarks/build_dashboard.py (stdlib unittest only).

Run from the repo root:
  python3 -m unittest discover -s benchmarks/tests -p "test_*.py"
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "benchmarks"))

import build_dashboard as bd  # noqa: E402

PLAINTEXT = {
    "php": 146847088,
    "python": 99829285,
    "enwik9": 1000000000,
    "silesia": 211938580,
    "gpt2": 548105171,
    "linux": 1353499897,
    "whisper-tiny": 151061672,
    "resnet50": 102157946,
}

BANNED = re.compile(r"\bSOTA\b|state[\s-]+of[\s-]+the[\s-]+art", re.IGNORECASE)


class DashboardTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.summary = json.loads((REPO / "docs/prominence/benchmark-summary.json").read_text())
        cls.matrix = json.loads((REPO / "docs/prominence/competitor-matrix.json").read_text())

    def test_checked_in_outputs_are_current(self) -> None:
        proc = subprocess.run(
            [sys.executable, "benchmarks/build_dashboard.py", "--check"],
            cwd=REPO, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_build_is_deterministic(self) -> None:
        scorecard = [REPO / "benchmarks" / "scorecard"]
        a = bd.compute_outputs(REPO, scorecard, REPO / "benchmarks/matrix", "docs/prominence")
        b = bd.compute_outputs(REPO, scorecard, REPO / "benchmarks/matrix", "docs/prominence")
        self.assertEqual(a, b)
        for rel, content in a.items():
            self.assertEqual(
                (REPO / "docs/prominence" / rel).read_text(), content,
                f"committed {rel} differs from a fresh build",
            )

    def test_summary_schema_and_provenance(self) -> None:
        s = self.summary
        self.assertEqual(s["schema"], "limnifs-benchmark-summary/v1")
        self.assertGreaterEqual(len(s["runs"]), 6)
        for run in s["runs"]:
            path = REPO / run["file"]
            self.assertTrue(path.exists(), run["file"])
            self.assertEqual(run["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
            self.assertRegex(run["date_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        # every raw format the runs mention has exact flags recorded
        seen = {f for r in s["runs"] for f in r["formats"]}
        for fmt in seen:
            self.assertIn(fmt, s["formats"])
            self.assertTrue(s["formats"][fmt]["flags"])
        # inputs include the raw matrix files and carry hashes
        self.assertTrue(any("benchmarks/matrix/" in i["file"] for i in s["inputs"]))
        for i in s["inputs"]:
            if "sha256" in i and (REPO / i["file"]).exists():
                self.assertEqual(i["sha256"], hashlib.sha256((REPO / i["file"]).read_bytes()).hexdigest())

    def test_documented_rows_are_byte_consistent(self) -> None:
        self.assertEqual(len(self.summary["documented"]["latest_0_4_9"]), 8)
        for row in self.summary["documented"]["latest_0_4_9"]:
            plain = PLAINTEXT[row["corpus"]]
            computed = 100.0 * row["bytes"] / plain
            self.assertAlmostEqual(computed, row["ratio_percent"], delta=0.0001,
                                   msg=f"{row['corpus']} ratio vs bytes")
            self.assertTrue(row["section"])
            self.assertRegex(row["date"], r"^\d{4}-\d{2}-\d{2}$")
        self.assertEqual(len(self.summary["documented"]["snapshot_v0_3_88"]), 14)

    def test_losses_are_published(self) -> None:
        losses = self.summary["losses"]
        self.assertTrue(losses["documented"])
        self.assertTrue(losses["strong_matrix"])
        self.assertTrue(losses["ratio_raw_baseline"])
        for item in losses["documented"]:
            self.assertTrue(item["source"])
            self.assertTrue(item["date"])
        strong = [x for x in losses["strong_matrix"] if x["series"] == "latest"]
        corpora = {x["corpus"] for x in strong}
        # brotli large-window leads max-ratio on the text corpora at 0.4.9
        self.assertEqual(corpora, {"enwik9", "linux", "php", "python"})
        for x in strong:
            self.assertEqual(x["best_tool"], "brotli-q11-lw")
            self.assertGreater(x["gap_pp"], 0)
            self.assertGreater(x["gap_bytes"], 0)

    def test_matrix_strong_corpora(self) -> None:
        sm = self.matrix["strong_matrix"]
        self.assertEqual(sm["date"], "2026-12-28")
        self.assertEqual(len(sm["corpora"]), 6)
        tools = {t["id"]: t for t in sm["tools"]}
        self.assertFalse(tools["zpaq-m5"]["installed"])
        self.assertEqual(tools["7z-mx9"]["version"], "17.05")
        self.assertEqual(tools["brotli-q11-lw"]["version"], "1.2.1")
        self.assertIn("--large_window=30", tools["brotli-q11-lw"]["flags"])
        by_corpus = {c["corpus"]: c for c in sm["corpora"]}
        # gpt2 is the latest win; silesia wins on latest after #614
        self.assertEqual(by_corpus["gpt2"]["verdicts"]["latest"]["result"], "win")
        self.assertEqual(by_corpus["silesia"]["verdicts"]["latest"]["result"], "win")
        self.assertEqual(by_corpus["silesia"]["verdicts"]["matrix_date"]["result"], "loss")
        # competitor ratios come from raw bytes / plaintext
        brotli = by_corpus["enwik9"]["competitors"]["brotli-q11-lw"]
        self.assertEqual(brotli["bytes"], 199102769)
        self.assertAlmostEqual(brotli["ratio_percent"], 19.9103, places=4)

    def test_figures_and_banned_wording(self) -> None:
        out = REPO / "docs/prominence"
        for name in ("ratio-gap.svg", "strong-matrix-2026-12-28.svg", "create-throughput.svg"):
            text = (out / "figures" / name).read_text()
            self.assertTrue(text.startswith("<svg"))
            self.assertIn("</svg>", text)
            self.assertIsNone(BANNED.search(text), name)
        for path in sorted(out.rglob("*")):
            if path.is_file() and path.suffix in {".md", ".html", ".json", ".svg"}:
                self.assertIsNone(BANNED.search(path.read_text()), str(path.relative_to(out)))

    def test_run_it_yourself_dry_run(self) -> None:
        proc = subprocess.run(
            ["bash", "benchmarks/run_it_yourself.sh", "--dry-run"],
            cwd=REPO, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("limnifs-bench", proc.stdout)
        self.assertIn("competitor_matrix.py", proc.stdout)
        self.assertIn("build_dashboard.py --check", proc.stdout)

    def test_cli_help(self) -> None:
        proc = subprocess.run(
            [sys.executable, "benchmarks/build_dashboard.py", "--help"],
            cwd=REPO, capture_output=True, text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--check", proc.stdout)


if __name__ == "__main__":
    unittest.main()
