# Case studies — process, template and reproducible workloads

This directory has two kinds of case study, kept separate on purpose:

1. **Reproducible real-workload case studies** — built from the repository's own measured
   record on public, pinned data (container image layers, a package mirror, ML model
   serializations). No customer is implied, named or needed. These are ready now.
2. **Design-partner case studies** — a named adopter's story with their numbers and their
   written consent. **None exist yet; none are invented.** The template and the process below
   are ready for when a real adopter can be named.

## Rules (no exceptions)

- **No invented customers.** No placeholder company names, no "a major bank", no anonymous
  "design partner" with numbers that cannot be traced. If there is no named, consenting
  adopter, there is no design-partner case study.
- **No invented numbers.** Every number cites a dated source in this repository (a section of
  `docs/benchmark-scorecard.md` or `docs/real-workloads.md`, or a committed raw JSON run) or
  the adopter's own published run, linked.
- **Publish the losses too.** Every case study has a "Limits hit / where LimniFS loses"
  section. A case study with no losses is not finished.
- **Date and method travel with the number.** Engine version, host, host load, profile,
  iteration count, accounting rule, and the exact command.
- **Consent is recorded, not assumed.** Design-partner studies record who approved the text,
  when, and in what form. Withdrawal is honored on request (the page is revised/removed).
- **No unmeasured superlatives.** Say what was measured and what it beat.

## Published reproducible case studies

| Case study | Workload | Main measured result | Source |
|---|---|---|---|
| [oci-image-layers.md](oci-image-layers.md) | `python:3.12.{0,1,2}-slim-bookworm` linux/amd64, 368.97 MiB over 3 releases | 3-version vault 71.70 MiB = 19.43% of logical input; 38.7% less than 3 tar+zstd snapshots; 47.2% less than the published OCI layer blobs | `docs/real-workloads.md` §1 |
| [package-mirror.md](package-mirror.md) | 30 crates.io crates, 3 mirror snapshots, 77.51 MiB | vault 12.25 MiB = 15.81% of logical input; updates 3.15 / 1.48 MiB vs 9.19 / 3.83 MiB of changed files | `docs/real-workloads.md` §2 |
| [ml-model-distribution.md](ml-model-distribution.md) | Whisper-tiny in 4 serializations, 576.46 MiB | vault 216.22 MiB = 37.51% of logical input; 61.09% plaintext dedupe; adds 7.90 MiB for `pytorch_model.bin` vs 84.1 MiB fresh | `docs/real-workloads.md` §3 |

All three use engine `limni` 0.3.89, the `balanced` profile, a shared Apple M1 Max host
(macOS 14.1.1, load average 85.96 at run start), and the tar baseline `bsdtar | zstd -3`.
Byte counts are exact; extract timings are single-host medians and informational. They are
**reproducible workload case studies, not customer endorsements**.

## Producing a design-partner case study

1. **Intake.** The adopter agrees in writing to be named and to a draft review. Capture:
   adopter name, contact, what they run, the workload, the numbers they can share, the date
   and method of their measurement.
2. **Measure.** Prefer the repository harness (`benchmarks/run_it_yourself.sh`,
   `benchmarks/real_workloads.py`) on pinned public data; if the adopter shares their own
   run, record their command, engine version, host and accounting rule.
3. **Draft.** Copy [TEMPLATE.md](TEMPLATE.md). Every number gets a source link. Fill the
   "Limits hit / where LimniFS loses" section before the wins.
4. **Review.** Facts checked against the dated record; the adopter approves the exact text.
5. **Consent record.** Name, role, date, approval medium (email thread, issue link), and the
   exact approved version.
6. **Publish.** Add `docs/prominence/case-studies/<slug>.md`, add it to the table above, and
   rebuild the dashboard if any raw numbers change. Site pages stay customer-free until the
   site's own case-study issue (`limnifs/limnifs.github.io#67`) is actioned.
7. **Refresh.** Each case study carries a measured date. When the engine moves, either
   re-measure and update the date or label the numbers as historical.

## Template

See [TEMPLATE.md](TEMPLATE.md) for the section list and the claims checklist.
