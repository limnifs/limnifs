# Security policy

LimniFS parses attacker-controlled input: image manifests and slabs, a
malicious share, a MitM'd HTTP range response, a tampered locator. Every
wire parser, checksum, AEAD, key-wrap and remote read path is attack
surface.

## Threat model

[`docs/threat-model.md`](docs/threat-model.md) defines the assets,
attacker levels (malicious image author, malicious locator/server,
malicious manifest SSRF, compromised signing key, hostile registry, local
hostile process), trust boundaries, fail-closed guarantees, the
remote-read trust model, the cryptographic stack, the unsafe-code
surface, and the residual risks/open items. The auditor package and
internal pre-audit findings register live in
[`docs/security-audit-scope.md`](docs/security-audit-scope.md); the
separate third-party audit is tracked in
[#491](https://github.com/limnifs/limnifs/issues/491).

## Dependency CVE review (2027)

Codec decoders are pure-Rust ports from `omnizip`; the 2027 review of the
zstd 1.6.0 security release (CVE-2026-124851 uninitialised memory in
streaming decompression 1.5.1–1.5.7, dictionary and sequence-context
fixes), Brotli 1.2.1 and 7-Zip 26 advisories is recorded in
[`docs/cve-review-2027.md`](docs/cve-review-2027.md). Verdict summary:

- **CVE-2026-124851** — not affected: no streaming/flush zstd decode path;
  all decoders are safe Rust (`#![forbid(unsafe_code)]` upstream) and
  one-shot.
- **Dictionary handling OOB** — not affected: `Dictionary_ID` frames are
  rejected unless a raw prefix dictionary is supplied; no preset-entropy-
  table parsing.
- **Sequence-context / malformed-table fixes** — the in-tree ZSTD decoder
  (`limnifs-core` `zstd_fast`/`zstd_seq`) replicated the upstream FSE
  zero-run infinite loop on malformed tables (CPU DoS, not memory safety).
  Fixed in-tree with a regression test, together with raw/RLE
  `Block_Maximum_Size`, `Frame_Content_Size` equality and reserve-bound
  parity checks. `limnifs-reader`'s direct `omnizip::zstd::decompress`
  call gets the same upstream fixes from the **omnizip 0.21.161** bump,
  which includes [omnizip-rs PR #1013](https://github.com/omnizip/omnizip-rs/pull/1013)
  (upstream [omnizip-rs#998](https://github.com/omnizip/omnizip-rs/issues/998)
  is closed).
- **Brotli 1.2.1** — not affected (pure-Rust `omnizip` Brotli decoders,
  no Go port; upstream review found no affected path).
- **7-Zip 26.0x** — not applicable: LimniFS ships no 7-Zip archive parser.
- **Fuzz-found XZ block-header overflow** — the new `codec_decode` fuzz
  target found a `u8` overflow panic in omnizip 0.21.161's XZ block
  header parser on a block-header-size byte of 0xFF
  ([omnizip-rs#1024](https://github.com/omnizip/omnizip-rs/issues/1024),
  fixed in 0.21.162; regression seed
  `fuzz/seeds/codec_decode/regression-xz-block-header-ff.bin` and unit
  test `xz_block_header_size_byte_0xff_does_not_panic`).

## Reporting a vulnerability

Report suspected vulnerabilities privately through **GitHub Security
Advisories** (the repository's Security tab → "Report a vulnerability").
Do not open a public issue for a suspected vulnerability. Include a
minimal reproducer (image bytes or fuzz input), the affected version or
commit, and the observed failure (panic, allocation blow-up, verification
bypass).

## Fuzz crash triage

The nightly fuzz workflow (`.github/workflows/nightly-fuzz.yml`) runs
every cargo-fuzz target in [`fuzz/`](fuzz/README.md) (18 targets,
including the `codec_decode` direct-call harness for the 0.4
codecs/transforms) for a bounded window after seeding from conformance
vectors/fixtures and the committed `fuzz/seeds/<target>/` vectors; crash
inputs (`crash-*`, `oom-*`) are uploaded as per-target artifacts.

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
