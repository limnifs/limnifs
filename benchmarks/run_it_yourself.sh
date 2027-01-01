#!/usr/bin/env bash
# Re-run the LimniFS benchmark scorecard on this machine and rebuild the
# public dashboard from the fresh raw JSON.
#
#   bash benchmarks/run_it_yourself.sh --dry-run   # print every command
#   bash benchmarks/run_it_yourself.sh             # build, run, rebuild
#
# Environment:
#   LIMNIFS_DATASETS_ARGS   arguments passed to `limnifs-bench run`
#                           (default: --all)
#   LIMNIFS_MATRIX_CORPORA  corpus directories for competitor_matrix.py
#                           (default: .scratch/bench-datasets/php .scratch/bench-datasets/python)
#   LIMNIFS_OUT             output directory for the rebuilt dashboard
#                           (default: .scratch/dashboard-out)
#
# Full guide, expected outputs and the independent-reproduction checklist:
# docs/prominence/reproduction.md
set -euo pipefail

MODE="run"
if [[ "${1:-}" == "--dry-run" ]]; then
  MODE="dry-run"
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

DATASETS_ARGS="${LIMNIFS_DATASETS_ARGS:---all}"
MATRIX_CORPORA="${LIMNIFS_MATRIX_CORPORA:-.scratch/bench-datasets/php .scratch/bench-datasets/python}"
OUT_DIR="${LIMNIFS_OUT:-.scratch/dashboard-out}"
PROFILES="max-speed,balanced,max-ratio-fast,max-ratio,competitive"

run() {
  echo "+ $*"
  if [[ "$MODE" == "run" ]]; then
    "$@"
  fi
}

echo "# LimniFS run-it-yourself ($MODE)"
echo "# repo: $REPO_ROOT"
echo

echo "## 1. Build the bench harness and the CLI (release)"
run cargo build --release -p limnifs-bench -p limni --features limni/tar,limni/sparse-index,limni/xattr
echo

echo "## 2. Competitor tools (missing tools are skipped or reported as n/a)"
echo "# scorecard formats: mksquashfs/unsquashfs, mkfs.erofs/fsck.erofs, mkdwarfs/dwarfsextract, tar+xz, tar+zstd"
echo "# strong matrix:     xz, 7z, zstd, brotli (zpaq optional)"
echo

echo "## 3. Run the raw scorecard"
# shellcheck disable=SC2086
run cargo run --release -p limnifs-bench -- run $DATASETS_ARGS --iterations 1 --profile "$PROFILES"
echo

echo "## 4. Strong-competitor matrix on the same corpora"
# shellcheck disable=SC2086
run python3 benchmarks/competitor_matrix.py $MATRIX_CORPORA --json ".scratch/matrix-fresh/competitor-matrix-$(date +%Y-%m-%d).json"
echo "# To roll the fresh matrix into a rebuilt dashboard, copy that file under"
echo "# benchmarks/matrix/ and re-run step 5."
echo

echo "## 5. Rebuild the dashboard from the committed runs + the fresh raw results"
run python3 benchmarks/build_dashboard.py \
  --scorecard-dir benchmarks/scorecard \
  --scorecard-dir benchmarks/results \
  --out-dir "$OUT_DIR"
echo

echo "## 6. Verify the committed dashboard is still reproducible from committed inputs"
run python3 benchmarks/build_dashboard.py --check
echo

echo "Done. Fresh dashboard: $OUT_DIR/benchmark-dashboard.md and $OUT_DIR/benchmark-dashboard.html"
echo "Compare with the committed page: docs/prominence/benchmark-dashboard.md"
