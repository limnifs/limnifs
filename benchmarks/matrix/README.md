# Competitor matrix data

Inputs to the canonical competitor matrix ([docs/prominence/competitor-matrix.md](../../docs/prominence/competitor-matrix.md))
and to the generated dashboard ([docs/prominence/benchmark-dashboard.md](../../docs/prominence/benchmark-dashboard.md)).
All files are JSON; `benchmarks/build_dashboard.py` reads them and regenerates the pages
(do not edit the generated pages by hand).

| File | What it is | Provenance |
|---|---|---|
| `competitor-matrix-2026-12-28-silesia-php-python.json` | Raw `competitor_matrix.py --json` output: platform, tool version banners, rows for silesia / php / python | The 2026-12-28 #556 run that produced the scorecard §Competitor matrix table (the raw run file was not committed before; it is committed here verbatim). Its `plain` field is `0` for php/python — `corpus-sizes.json` supplies the measured sizes. |
| `competitor-matrix-2026-12-28-enwik9-linux-gpt2.json` | Raw `competitor_matrix.py --json` output: platform, tools (`argv` + parsed version), rows for enwik9 / linux / gpt2 | The 2026-12-28 #556 second run (scorecard §Competitor matrix — enwik9, linux, gpt2 rows). |
| `corpus-sizes.json` | Plaintext byte denominator per corpus, with its source | Raw run `plain` values; the php/python sizes from the dated scorecard table; linux is the corrected regular-file denominator (symlink targets excluded). |
| `limnifs-rows.json` | LimniFS rows transcribed from dated sections of `docs/benchmark-scorecard.md`: strong-matrix rows at the matrix date, latest 0.4.9 rows, the v0.3.88 snapshot, silesia/enwik9 documented rows | Each row carries `date` and `section`; no new measurements are recorded here. |
| `documented-losses.json` | Documented losses (fast-tier ratio, archive random read, ML extract, extract wall vs unsquashfs, ratio-tier create cost) | Each entry carries `date` and `source` section. |

## Adding a run

1. Run `python3 benchmarks/competitor_matrix.py <corpus-dir> ... --json benchmarks/matrix/competitor-matrix-<YYYY-MM-DD>.json`.
   (If the corpus is new, add its plaintext byte count to `corpus-sizes.json` with a source.)
2. Add the matching LimniFS rows to `limnifs-rows.json` under `strong_matrix_at_date` /
   `latest_0_4_9`, with the section and date they were recorded in.
3. `python3 benchmarks/build_dashboard.py` and commit the regenerated `docs/prominence/` files.

## Regenerate

```sh
python3 benchmarks/build_dashboard.py          # rewrites competitor-matrix.md/.json and the dashboard
python3 benchmarks/build_dashboard.py --check  # exits 1 on drift
```
