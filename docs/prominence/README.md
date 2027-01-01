# Prominence proof artifacts (#666)

The 2027 landscape memo ([docs/landscape-2027.md](../landscape-2027.md) §6, W12) says prominence is a proof
problem: publish the numbers, publish the losses, and make every claim reproducible. This directory holds the
proof artifacts. Every number is generated or cited from a dated source in this repository — no customer names,
no invented benchmarks, no unmeasured competitor claims.

| Artifact | What it is | Where |
|---|---|---|
| Benchmark dashboard | Generated from the committed raw `limnifs-bench` runs: best LimniFS profile vs best competitor per dataset, documented engine 0.4.9 rows, create/extract gaps, documented losses, exact flags and versions. Markdown + a standalone HTML page with SVG figures. | [benchmark-dashboard.md](benchmark-dashboard.md) · [benchmark-dashboard.html](benchmark-dashboard.html) · [benchmark-summary.json](benchmark-summary.json) |
| Competitor matrix | The canonical head-to-head: strongest same-class settings (7z -mx9, xz -9e, brotli q11 large-window, zstd -22 --long) and the shipped-default scorecard formats (tar+xz-6, tar+zstd-1, SquashFS, DwarFS, EROFS), with exact flags, versions, dates and the losses named. | [competitor-matrix.md](competitor-matrix.md) · [competitor-matrix.json](competitor-matrix.json) |
| Reproduction guide | How to re-run the harness on your own machine, what to expect, and the independent-reproduction checklist. | [reproduction.md](reproduction.md) |
| Case studies | A process doc and template for design-partner case studies (no invented customers), plus three reproducible real-workload case studies built from the measured record. | [case-studies/README.md](case-studies/README.md) |
| Talk | Abstract, timed outline, claim-to-source table and figure list for a 25–30 minute conference talk. | [talks/2027-content-addressed-images.md](talks/2027-content-addressed-images.md) |
| Paper | Draft: abstract, section outline, evidence table, limitations and references. | [paper/paper-draft.md](paper/paper-draft.md) |
| Figures | Reproducible SVGs generated from the JSON by `benchmarks/build_dashboard.py`. | [figures/](figures/) · `benchmarks/build_dashboard.py` |
| Raw inputs | Committed raw scorecard runs (`benchmarks/scorecard/`), raw competitor-matrix JSON and its sourced LimniFS rows (`benchmarks/matrix/`). | [../../benchmarks/matrix/README.md](../../benchmarks/matrix/README.md) |

## Regenerate

```sh
python3 benchmarks/build_dashboard.py            # rewrites the JSON, Markdown, HTML and SVG figures
python3 benchmarks/build_dashboard.py --check    # drift check (CI)
python3 -m unittest discover -s benchmarks/tests -p "test_*.py"
```

CI: `.github/workflows/benchmark-dashboard.yml` runs the unit tests and the drift check on PRs and on a
schedule (informational, non-blocking) and uploads the rendered dashboard as an artifact;
`.github/workflows/benchmark-scorecard.yml` keeps doing the heavy measurement on its nightly/weekly schedule
and archives the raw JSON.

## What is *not* in this directory

- **Design-partner case studies with named adopters.** None are invented. The template and process are ready;
  site issue `limnifs/limnifs.github.io#67` stays open until a real adopter can be named with written consent.
- **Lazy-pull head-to-heads** (zstd:chunked, eStargz, Nydus, SOCI) and **model-distribution vs HF Xet-style CDC**:
  not measured here; the scorecard's TOC section records the LimniFS-side bytes-on-first-file-read and leaves
  the competitor rows for a host that carries them (see [docs/benchmark-scorecard.md](../benchmark-scorecard.md)
  §Lazy-pull TOC — `limni toc` — 2026-12-28 (#561)).
- **A second-person independent reproduction.** The instructions and checklist are in
  [reproduction.md](reproduction.md); a second person/machine has not yet run them, so that part of the
  acceptance is still open.
