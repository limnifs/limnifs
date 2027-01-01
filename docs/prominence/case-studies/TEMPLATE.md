# Case study: <adopter or workload name>

<!--
Copy this file to docs/prominence/case-studies/<slug>.md.

Two modes:
  * Reproducible workload — no customer: use the title "Reproducible workload: <name>",
    delete the "Adopter" fields, and keep every number sourced from the repository record.
  * Design-partner case study — named adopter: requires written consent on record.
-->

| | |
|---|---|
| Type | Reproducible workload / Design-partner case study (pick one) |
| Adopter (design-partner only) | <name> — only with written consent; otherwise "n/a — reproducible workload" |
| Published | <YYYY-MM-DD> |
| Measured | <YYYY-MM-DD> (and the source section / run file) |
| Consent record (design-partner only) | Who approved, what exact text, date, link |

## Context

What the adopter (or the reproducible workload) does, and the problem that made a
content-addressed image format worth measuring. One or two paragraphs.

## Workload

Public, pinned inputs: names, versions, URLs, SHA-256 digests, sizes, file counts, number
of versions. If the workload is private, say so explicitly and publish only what the adopter
approved.

## What was measured

- Engine: `limni <version>` @ `<commit>` / profile(s)
- Host: machine, OS, CPU cores, load average at run start
- Accounting: what counts toward the stored bytes (manifest + slabs + metadata sidecar;
  archive file size; OCI blob size)
- Iterations: N; which numbers are exact (bytes/ratio) and which are informational (timings)
- Exact commands

```sh
# the commands actually run
```

## Results

| Metric | LimniFS | Baseline | Delta |
|---|---:|---:|---:|
| ... | ... | ... | ... |

Every row links to its source (dated scorecard section, raw JSON file, or the adopter's
published run). State the baseline exactly (tool, version, flags).

## Where LimniFS loses / limits hit

Required. What was slower, larger, harder to adopt, or not supported. Include the measured
loss with the same care as the wins (e.g. "a path-based tar diff layer was smaller than the
vault update bytes: 7.94 MiB vs 10.58 MiB").

## Reproduction

How another person reproduces this on their own machine:

```sh
bash benchmarks/run_it_yourself.sh --dry-run
# or the workload-specific slice
```

## Claims checklist (tick before merge)

- [ ] Every number has a dated source in this repository or the adopter's published run.
- [ ] Exact flags and tool versions are stated for every competitor row.
- [ ] The losses/limits section is filled in.
- [ ] Engine version, host, host load, profile, iterations and accounting are stated.
- [ ] No invented customer, logo, quote or metric.
- [ ] For a design-partner study: the adopter approved the exact published text and the
      consent record is filled above.
- [ ] No unmeasured superlatives; claims are the measured facts.
- [ ] Dates are present; historical numbers are labelled when the engine has moved.
