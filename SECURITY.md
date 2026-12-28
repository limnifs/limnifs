# Security policy

LimniFS parses attacker-controlled input: image manifests and slabs, a
malicious share, a MitM'd HTTP range response, a tampered locator. Every
wire parser, checksum, AEAD, key-wrap and remote read path is attack
surface.

## Reporting a vulnerability

Report suspected vulnerabilities privately through **GitHub Security
Advisories** (the repository's Security tab → "Report a vulnerability").
Do not open a public issue for a suspected vulnerability. Include a
minimal reproducer (image bytes or fuzz input), the affected version or
commit, and the observed failure (panic, allocation blow-up, verification
bypass).

## Fuzz crash triage

The nightly fuzz workflow (`.github/workflows/nightly-fuzz.yml`) runs
every cargo-fuzz target in [`fuzz/`](fuzz/README.md) for a bounded window;
crash inputs (`crash-*`, `oom-*`) are uploaded as per-target artifacts.

1. Download the artifact and reproduce locally:
   `cd fuzz && cargo +nightly fuzz run <target> artifacts/<target>/<crash-file>`.
2. Minimize it (`cargo +nightly fuzz tmin <target> <crash-file>`).
3. Add the minimized input under `fuzz/seeds/` and a regression
   `#[test]` that fails before the fix and passes after it.
4. Fix the root cause (never silence the panic); the fix merges only
   with the seed passing in CI.
5. If the crash is a security issue (forgery, verification bypass,
   allocation blow-up, a panic reachable from a remote response), keep
   the details private per the reporting section above until a release
   with the fix is published; a crash that is not a security issue is
   fixed and seeded like any other bug.

## Supported versions

Security fixes land on `main` and ship in the next release; only the
latest published 0.x line receives fixes.
