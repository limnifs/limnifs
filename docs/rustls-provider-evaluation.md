# rustls crypto provider evaluation for `http-tls` (#522)

> **Decision (2026-12-27): Option A — move to `aws-lc-rs`** (section
> below). The evaluation is kept as the record of the alternatives.
> Evaluation spike, 2026-12-25, branch `impl-522` (from `main` @ `c87e99b`,
> v0.4.0). All measurements are from one loaded macOS arm64 host (Apple
> clang 15.0.0, cmake 4.4.4 present, load average 65–90 during the timing
> runs, `-j 4`); treat times as indicative, not benchmarks.

## Decision (2026-12-27) — Option A, `aws-lc-rs`

The owner chose the switch (#522). Shipped in `limnifs-core`'s
`http-tls` feature exactly as prototyped above:

- `rustls` features `ring` → `aws-lc-rs` (keeping `std`, `tls12`);
- the direct optional dependency `ring 0.17.14` → `aws-lc-rs 1.20` —
  it plays the same role it did for ring: pinning the provider's
  version in this tree instead of letting it float with rustls'
  requirement (one `aws-lc-rs` in the tree);
- the `http-tls` feature takes `dep:aws-lc-rs`;
- the `rcgen` dev-dependency moves from feature `ring` to `aws_lc_rs`
  (staying on 0.13: 0.14 declares rust-version 1.88, above the 1.85
  floor);
- `ring_provider()` → `tls_provider()`, returning
  `rustls::crypto::aws_lc_rs::default_provider()`, in
  `limnifs-core/src/http_locator.rs` and `limnifs-core/tests/network_first.rs`.
  Both `#[allow(deprecated)]` attributes are gone; nothing else in the
  tree used `ring`.

Reasons:

- rustls 0.23.48 deprecates its ring provider because *ring* has no
  post-quantum algorithms; `aws-lc-rs` is rustls' maintained default
  provider.
- `https://` reads gain X25519MLKEM768 post-quantum key exchange
  (first in the provider's default `DEFAULT_KX_GROUPS`), plus the
  P-384 preference the ring provider lacked.
- Nothing in LimniFS *depends* on TLS for integrity: image bytes
  verify end-to-end through BLAKE3 drop ids and the manifest Merkle
  root, so the provider only carries transport confidentiality. A
  wrong choice here is a confidentiality trade, never a data-integrity
  one.

Costs (measured above): a C/C++ toolchain through `cc` (non-FIPS
builds do not invoke CMake), ≈+50 s on a cold build (`aws-lc-sys`'s
build script alone: 39 s, 391 C/asm objects), and six more lock
packages including a second `untrusted` (0.7.1 beside 0.9.0 —
`multiple-versions = "warn"` in `deny.toml`). `deny.toml`'s allowlist
is unchanged: the licenses were already satisfiable.

Six-OS CI matrix (`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`,
`macos-15-intel`, `windows-latest`, `windows-11-arm`, all
`--all-features`): **green on all six** (PR #549) — `aws-lc-sys 0.48.0`
builds and `cargo build/test` pass everywhere, including Windows x86_64
and Windows ARM64, the two legs the evaluation could not check locally.
The same run is green on the native `Windows check` jobs (both ISAs,
with `http-tls` in the feature list), the `MSRV (1.85)` leg,
`License scan (cargo-deny)`, `Semver checks`, `WASM check + JS smoke`,
`Read-path canary` and both CLI E2E legs. The remaining proof Option A
asked for is therefore on record.

## Current state before the decision (2026-12-25)

- `limnifs-core`'s `http-tls` feature (#515) pins **rustls 0.23.49** with
  the `ring` provider, `ring 0.17.14` as a direct optional dependency
  (pins the provider version), `webpki-roots 1.0.12` for the trust store,
  and `rcgen 0.13.2` (`ring` feature) as a dev-dependency for the
  in-process TLS test servers.
- The provider is named explicitly via
  `ClientConfig::builder_with_provider(ring_provider())` in
  `limnifs-core/src/http_locator.rs` (one `#[allow(deprecated)]` helper)
  and the same helper in `limnifs-core/tests/network_first.rs`; no
  process-global `CryptoProvider` is installed.
- `deny.toml` allows MIT, Apache-2.0, BSD-2/3-Clause, Unicode-3.0, CC0-1.0,
  ISC (added for ring, #515), CDLA-Permissive-2.0 (for webpki-roots).

## What upstream says (quoted)

- rustls 0.23.49, `src/crypto/ring/mod.rs:32`:
  `#[deprecated(since = "0.23.48", note = "no support for post-quantum algorithms")]`
  on `rustls::crypto::ring::default_provider()`.
- rustls v/0.23.48 release notes (2026-12-03): "**Deprecation**:
  `rustls::crypto::ring::default_provider()` is now deprecated, because
  *ring* does not support post-quantum algorithms."
- rustls v/0.23.49 release notes (2026-12-11) also deprecate the
  implicit-provider constructors (`ClientConfig::builder()`,
  `ServerConfig::builder()`, …) — the code already uses
  `builder_with_provider`, so it is unaffected.
- rustls 0.24 (only `0.24.0-dev.4` exists today; `rust-version = "1.85"`)
  splits the providers into first-party crates: `rustls-ring`
  (`0.24.0-dev.3`) and `rustls-aws-lc-rs` (`0.24.0-dev.4`). Its README:
  "The Rustls project currently maintains two cryptography providers" —
  `rustls-ring` "is easier to build on a variety of platforms, but has a
  more limited feature set (for example, it does not support post-quantum
  algorithms)"; and "From 0.24, users must explicitly provide a crypto
  provider when constructing `ClientConfig` or `ServerConfig` instances."
  **Ring is being moved, not removed: no removal date appears in the
  0.23.x or 0.24-dev notes.** The deprecation signals "no PQ", not
  "going away".

## Option A — `aws-lc-rs` (rustls default)

Switched locally (throwaway, reverted): `rustls` features `ring` →
`aws-lc-rs`; direct optional dep `ring` → `aws-lc-rs = "1.18"`; `http-tls`
feature `dep:ring` → `dep:aws-lc-rs`; dev-dep `rcgen` feature `ring` →
`aws_lc_rs`; `ring_provider()` → `rustls::crypto::aws_lc_rs::default_provider()`
(drop `#[allow(deprecated)]`) in `http_locator.rs` and `network_first.rs`.
API change is one function body; nothing else in the code changed.

Verified on this host (macOS aarch64, rustc 1.94.0):

| Check | Result |
|---|---|
| `cargo test -p limnifs-core --features http-tls --lib --test network_first -j 4` | **pass**: 627 lib + 14 integration tests, incl. the 6 `http_locator::tests::tls::` and 3 HTTPS `network_first` tests |
| Build time (same command) | **1m 46s** vs **53.7 s** on ring (baseline in a fresh target dir) |
| `aws-lc-sys 0.48.0` build script | **39.2 s**, **391** C/asm objects (22 MB), `cc` builder — **cmake not invoked** (non-FIPS; `cmake 0.1.58` is still compiled as a build-dep). Ring: build script 2.8 s + crate 3.9 s |
| `rustup run 1.85.0 cargo check -p limnifs-core --features http-tls` | **pass** (1m 18s). Declared MSRV: `aws-lc-rs 1.20.0` = 1.71.0, `aws-lc-sys 0.48.0` = 1.71.0, `rustls 0.23.49` = 1.71 |
| `cargo deny check licenses` (0.20.2, current `deny.toml`, all-features graph) | **licenses ok** — no allowlist change needed |
| Lock additions | 6 packages: `aws-lc-rs 1.20.0`, `aws-lc-sys 0.48.0`, `untrusted 0.7.1` (a second `untrusted` beside 0.9.0; `multiple-versions = "warn"`), build-deps `cmake 0.1.58`, `dunce 1.0.5`, `jobserver 0.1.36` |

Build requirements / licensing:

- Non-FIPS builds need a **C/C++ compiler** (same class of requirement as
  ring) — CMake, bindgen and Go are not required by the README; the
  `cc`-based builder was selected here. Windows x86-64 needs NASM unless
  prebuilt objects are used — rustls' `aws_lc_rs` feature enables
  `aws-lc-rs/prebuilt-nasm`, covering that case. `aws-lc-sys` ships
  pre-generated bindings for every CI target (x86_64/aarch64 ×
  linux-gnu, darwin, windows-msvc) and for the musl release targets.
- Licenses: `aws-lc-rs`: `ISC AND (Apache-2.0 OR ISC)`; `aws-lc-sys`:
  `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND
  (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)`. All
  satisfiable by the current allowlist (`MIT-0` appears only in an `OR`
  branch). The vendored AWS-LC `LICENSE` carries BoringSSL/OpenSSL
  ancestry, but the crate's declared license expression has no `OpenSSL`
  token.
- CI coverage: the shared `rust-ci.yml` matrix is six OSes
  (`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`, `macos-15-intel`,
  `windows-latest`, `windows-11-arm`) running
  `clippy/build/test --all-features` — `--all-features` enables `http-tls`,
  so `aws-lc-sys` would have to build on all six. **Not verified locally**
  (no Windows/musl runners here): that matrix run is the remaining proof.
  The MSRV CI leg runs `cargo check --workspace --locked` with *default*
  features (so it does not compile `http-tls`); the 1.85 check above covers
  that gap. The release binary matrix does not enable `http-tls`
  (`--features tar,sparse-index,xattr`).

## Option B — `rustls-rustcrypto` (pure Rust)

- crates.io: latest **`0.1.0-pre.0`** (2026-11-09), **no stable release
  ever** (`0.0.2-alpha` 2024-04-24, older yanked; `max_stable_version` =
  none). License `MIT OR Apache-2.0`. **`rust-version = "1.87"`, edition
  2024** → above the workspace MSRV floor of 1.85 (raising the floor is an
  owner decision, not a fix).
- README banner: "⚠️USE THIS AT YOUR OWN RISK! DO NOT USE THIS IN
  PRODUCTION⚠️" — incomplete support ("only few selected TLS suites") and
  no formal verification or FIPS.
- API: `rustls_rustcrypto::provider()` returns a rustls-0.23
  `CryptoProvider`, so the API change is the same one-liner as Option A.
- Capabilities: KX groups `X25519`, `P-256`, `P-384` only (**no PQ** — so
  it does not address the reason ring was deprecated); signature algorithms
  ECDSA P-256/P-384, Ed25519, RSA PKCS#1/PSS; 9 cipher suites (README).
- Dependency impact: pulls the next RustCrypto generation — `aes-gcm 0.11`,
  `chacha20poly1305 0.11`, `sha2 0.11`, `hmac 0.13`, `rsa 0.10`,
  `p256`/`p384 0.14`, `ed25519-dalek 3`, `getrandom 0.4`, `paste` —
  duplicating the workspace's `aes-gcm 0.10` / `chacha20poly1305 0.10` /
  `sha2 0.10` majors (and adding RSA, which ring did not carry).
- Other third-party pure-Rust providers exist (`rustls-pure 0.15.6`,
  `rustls-pq-rustcrypto 0.1.14`, …); not evaluated here.

**Verdict: not usable today** (pre-release only, MSRV 1.87, "not for
production", no PQ).

## Option C — stay on `ring`

- No 0.23.x release removes the ring provider; the one code cost is the
  existing `#[allow(deprecated)]` helper in `http_locator.rs` and its
  twin in `network_first.rs`. When 0.24 stabilises the code moves to the
  first-party `rustls-ring` crate (same provider, same build footprint),
  or to `rustls-aws-lc-rs` if PQ key exchange is wanted.
- What is lost by staying: post-quantum key exchange (X25519MLKEM768),
  i.e. on-path confidentiality of the transport only — LimniFS verifies
  image bytes end-to-end (BLAKE3 drop ids + Merkle root), so integrity
  does not depend on the TLS provider. The switch also buys P-384
  preference and a maintained default (rustls' recommended provider).

## Recommendation (owner's call)

> Superseded on 2026-12-27: the owner chose (a) — see the decision
> section at the top. Kept for the reasoning it records.

1. **Do not switch to `rustls-rustcrypto`** — not viable on MSRV 1.85 and
   not production-ready by its own README, and it lacks PQ anyway.
2. **Short term: stay on `ring`** for the 0.23.x line. It is deprecated
   but first-party, has no removal date, and is the cheaper build.
3. **Before 1.0, pick one of two forward paths** (each needs one CI run on
   the six-OS matrix before merge):
   - **(a) Switch to `aws-lc-rs` now** — verified viable on macOS aarch64
     (builds CMake-free with a C compiler, tests green, MSRV 1.85 green,
     `cargo deny` green); costs ≈ +50 s of build time and one extra
     `untrusted` duplicate; gains PQ key exchange and the rustls default.
     Needs the CI matrix (Windows NASM/prebuilt, Windows ARM64) to confirm.
   - **(b) Wait for rustls 0.24 stable, then move to the `rustls-ring`
     provider crate** — keeps footprint and first-party maintenance; the
     builder API is already the explicit-provider form 0.24 requires.
   Choose (a) if PQ key exchange on `https://` reads is wanted; otherwise
   (b) is the lower-churn path.

## Reproduce

```sh
# Option A is now the shipped config (limnifs-core/Cargo.toml): rustls
# features ["aws-lc-rs","std","tls12"], optional dep aws-lc-rs = "1.20",
# feature http-tls uses dep:aws-lc-rs, rcgen feature "aws_lc_rs",
# http_locator.rs + tests/network_first.rs: rustls::crypto::aws_lc_rs::default_provider()
rustup run 1.94.0 cargo test -p limnifs-core --features http-tls --lib --test network_first --timings -j 4
rustup run 1.85.0 cargo check -p limnifs-core --features http-tls
cargo deny check licenses
```
