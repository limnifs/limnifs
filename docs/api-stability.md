# API stability policy

LimniFS publishes five crates on crates.io:

| Crate | Scope |
|---|---|
| `limnifs-format` | Wire-format primitives (`DropId`, `SlabId`, `ManifestRoot`, header constants) |
| `limnifs-ocb3` | Pure-Rust AES-256 OCB3 AEAD |
| `limnifs-core` | Manifest parser, reader, codec registry, crypto, locators, `ImageReader` |
| `limnifs-write` | Writer pipeline (chunker, classifier, slab packing, deepening) |
| `limni` | The `limni` CLI binary |

This page is the semantic-versioning contract for their Rust API. The
wire-format contract — which releases may change bytes on disk, the
readability window, and the v1.0 freeze — is separate:
[docs/format-stability.md](format-stability.md).

## What is public API

Public API is every `pub` item reachable from the crate root of a
published **library** crate (`limnifs-format`, `limnifs-ocb3`,
`limnifs-core`, `limnifs-write`) through public modules and `pub use`
re-exports, for the default feature set and for each documented feature
when that feature is enabled. The canonical rendering of the surface is
the RustDoc build (`cargo doc --workspace --no-deps --all-features`).

Feature-gated public items are public API under their feature:
`limnifs-core`'s `http`, `key-wrap`, and `signing`; `limnifs-write`'s
`sparse-index`, `xattr`, and `key-wrap`. The semver check runs with
`--all-features`, so every gated signature is covered.

Not public API (no compatibility guarantee):

- **Non-published crates.** `limnifs-conformance` (test vectors and
  differential harness), `limnifs-bench` (perf harness), and
  `limnifs-wasm` (WebAssembly bindings distributed as an npm package)
  are `publish = false` and may change at any time.
- **Hidden and private items.** `#[doc(hidden)]` items, private
  modules, `pub(crate)` items, and anything not reachable from a crate
  root.
- **The CLI binary surface.** `limni` has no library target, so
  `cargo semver-checks` skips it; its subcommands, flags, human-readable
  and JSON output, and exit codes are not SemVer-enforced. They follow
  the same deprecation window by policy and changes are called out in
  `CHANGELOG.md`. Wire bytes written by the CLI are governed by
  [format-stability.md](format-stability.md).
- **Internals that leak through a type.** Dependency choices, `Debug`
  formatting, performance, memory use, and iteration order of
  unordered collections are not API.
- **Feature-gated internals.** Items reachable only through private
  or `#[doc(hidden)]` modules do not become API because a feature is
  enabled.

## Semver rules

Releases follow [Semantic Versioning 2.0](https://semver.org/). Every
published workspace crate shares one version number.

- **Pre-1.0 (`0.y.z`).** Per Cargo's SemVer convention, only the
  leftmost non-zero component is contract-bearing: `0.y → 0.(y+1)` may
  break the API and `0.y.z → 0.y.(z+1)` must stay compatible. Under the
  project's default patch-bump cadence, a breaking API change therefore
  requires an explicit `0.(y+1)` bump; the semver check fails a patch
  that breaks.
- **From 1.0.** Standard SemVer: major (`X.0.0`) for breaking changes,
  minor (`X.Y.0`) for backwards-compatible additions and deprecations,
  patch (`X.Y.Z`) for backwards-compatible fixes. The wire format is
  additionally frozen for the whole 1.x series — see
  [format-stability.md](format-stability.md).
- **Baseline.** A change is judged against the latest release published
  on crates.io; the CI job compares the working tree to that release.

### What counts as a breaking change

- removing or renaming a public item, module, or re-export;
- changing a public function or method signature: parameter list,
  return type, generics, trait bounds, `unsafe` / `async` / `const`,
  or error type;
- removing or renaming a public field, or adding a field or variant to
  a type that is not `#[non_exhaustive]`;
- adding `#[non_exhaustive]` to an existing public type;
- adding a required method, associated type, or associated constant to
  a public trait, or changing its supertraits;
- removing or weakening a trait implementation (for example losing
  `Send`, `Sync`, or `Clone`);
- renaming or removing a feature, or changing the default feature set;
- changing documented behaviour, defaults, or error conditions callers
  rely on (the semver tool checks API shape; behaviour is reviewed
  under the same rule);
- raising the declared MSRV (`rust-version`): announced in
  `CHANGELOG.md` and released in at least a minor (`0.(y+1)` or
  `X.Y.0`) version, never a patch.

Not breaking: adding public items, modules, methods, trait impls, or
`#[non_exhaustive]` variants/fields; adding an opt-in feature; adding a
deprecation attribute; documentation, internal refactors, and
performance changes; wire-format changes that stay inside the v1 policy
(default writer bytes unchanged, new behaviour opt-in).

## Deprecation window

- Removing a public item requires first marking it `#[deprecated(since =
  "...", note = "...")]` with the replacement named in the note, in a
  minor release.
- A deprecated item keeps working for at least **one minor release**
  after the release that deprecated it, and may be removed only in the
  next major release. Concretely: deprecated in `1.2.0` → must still
  work in `1.3.x` → may be removed in `2.0.0`. Pre-1.0 the `0.y → 0.(y+1)`
  bump plays the role of major: deprecated in `0.4.0` → removal no
  earlier than `0.5.0`.
- Wire-format deprecation follows its own readability window
  ([format-stability.md](format-stability.md), spec §17.4): registry
  rows are never deleted, and IDs and field offsets are never reused.

## Enforcement

The `Semver checks` job in `.github/workflows/ci.yml` runs on every PR
and push to main:

```sh
cargo semver-checks --workspace --all-features
```

It compares the workspace against the latest release on crates.io,
skips `publish = false` crates and crates without a library target
(`limni`), and fails on a breaking change that the version bump cannot
absorb. To resolve a failure: keep the API compatible (additive change),
mark the old item `#[deprecated]` for a future major, or land the
breaking change together with the version bump it requires (a
`0.(y+1)` minor pre-1.0, a major from 1.0 on).

The same check run locally:

```sh
cargo install --locked cargo-semver-checks
cargo semver-checks --workspace --all-features
```

It needs network access to crates.io for the baseline; pass
`--baseline-root <dir>` or `--baseline-version <X.Y.Z>` to pin the
comparison.
