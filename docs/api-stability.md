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
`limnifs-core`'s `http`, `key-wrap`, `key-wrap-pq`, and `signing`;
`limnifs-write`'s `sparse-index`, `xattr`, `key-wrap`, and
`key-wrap-pq`. The semver check runs with `--all-features`, so every
gated signature is covered.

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

## Key-wrap envelope versions and negotiation (#570)

Vault key envelopes live in the vault directory — `<vault>/vault.key`
(magic `LVKE`, the master-key envelopes) and the per-drop
`<vault>/drop-keys/.../<hex>.lkey` files (magic `LDKE`) — not inside
`.lim` images, so the manifest wire format and `v1_freeze_pin` are
untouched. Both files carry a version byte immediately after the magic:

| Version | Feature | Key wrap construction | Per-recipient record |
|---|---|---|---|
| 1 | `key-wrap` | X25519 ECDH, HKDF-SHA256 salt `limnifs-keywrap-v1`, XChaCha20-Poly1305 | `pubkey(32) \|\| ephemeral(32) \|\| len(4) \|\| wrapped(48)` = 116 B |
| 2 | `key-wrap-pq` | `MLKEM768-X25519` hybrid KEM, HKDF-SHA256 salt `limnifs-keywrap-v2`, XChaCha20-Poly1305 | `hybrid_ek(1216) \|\| kem_ct(1120) \|\| len(4) \|\| wrapped(48)` = 2388 B |

### Hybrid KEM: `MLKEM768-X25519`

Version 2 wraps with the concrete hybrid KEM `MLKEM768-X25519` of
`draft-irtf-cfrg-concrete-hybrid-kems-04` §4.2 (the CG framework of
`draft-irtf-cfrg-hybrid-kems-07` §5.5, identical to X-Wing), the same
construction `draft-ietf-hpke-pq-05` registers for HPKE as KEM id
`0x647a`. Components: ML-KEM-768 (FIPS 203, via the pure-Rust
`fips203` crate — `#![deny(unsafe_code)]`, MSRV 1.85, MIT OR
Apache-2.0, no C dependencies) and X25519; PRG SHAKE256, KDF SHA3-256,
label `\.//^\` (`5C 2E 2F 2F 5E 5C`).

- **Key derivation** from a 32-byte seed `s`:
  `seed_full = SHAKE256(s, 96)`; `seed_PQ = seed_full[0..64]` (the
  FIPS 203 `(d, z)` passed to `ML-KEM.KeyGen_internal`) and
  `seed_T = seed_full[64..96]` (X25519 scalar). Encapsulation key
  `ek = ek_PQ || ek_T` (1216 bytes); decapsulation key `dk = s`.
  A hybrid keypair never reuses key material with a v1 X25519 keypair.
- **Encapsulation** with 64-byte randomness `m || sk_E`:
  `(ss_PQ, ct_PQ) = ML-KEM-768.Encaps(ek_PQ)`;
  `ct_T = X25519(sk_E, 9)`; `ss_T = X25519(sk_E, ek_T)`;
  `ct = ct_PQ || ct_T` (1120 bytes);
  `ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || label)` — the
  framework's `C2PRICombiner`, binding both shared secrets and the
  classical transcript. The result stays secret if **either** ML-KEM-768
  or X25519 is secure (the ML-KEM side relies on the C2PRI property,
  as in X-Wing). Decapsulation mirrors it:
  `ss_PQ = ML-KEM-768.Decaps(dk_PQ, ct_PQ)`,
  `ss_T = X25519(dk_T, ct_T)`, same combiner.
- **Key wrap**: `prk = HKDF-Extract("limnifs-keywrap-v2", ss)`;
  `aead_key = HKDF-Expand(prk, "key", 32)`;
  `aead_nonce = HKDF-Expand(prk, "nonce", 24)`;
  `wrapped = XChaCha20-Poly1305.seal(aead_key, aead_nonce, key,
  aad = "limnifs-keywrap-v2" || recipient_ek(1216) || kem_ct(1120))`.
  The AEAD associated data binds the full recipient key and KEM
  ciphertext on top of the combiner.
- **Conformance vectors**:
  `limnifs-conformance/tests/key_wrap_pq_vectors.rs` (feature
  `key-wrap-pq`) pins official Appendix B.2 vectors (seed → `ek`,
  ciphertext, shared secret) plus a deterministic full key-wrap
  ciphertext from an independent implementation.

### Version negotiation

- Readers switch on the envelope version byte and fail closed on
  unknown versions with `CoreError::UnsupportedFeature` naming the
  version (`vault.key envelope version N` / `drop key envelope version
  N`). The check runs before checksum or envelope parsing.
- **Version 1 files stay readable by every reader**, old and new: the
  v1 layout and writer output are unchanged.
- **A reader built without `key-wrap-pq` rejects a version-2 file with
  a clean version error** (`UnsupportedFeature`, "vault.key envelope
  version 2"), never a silent failure. With `key-wrap-pq` enabled,
  `load_vault_key_with_hybrid_identity` and
  `load_drop_keyring_with_hybrid_identity` (plus the single-drop
  `load_drop_key_with_hybrid_identity`) accept **both** versions — a
  version-1 envelope addressed to the hybrid identity's X25519 half
  unwraps through the classical DH. The classic `load_*_with_identity`
  entry points remain version-1-only and return the same version-2
  `UnsupportedFeature` for a hybrid file.
- A file is uniform: version 1 holds X25519 recipients only, version 2
  holds hybrid recipients only.
- `limni wrap` / `limni rotate` write version 1 by default and version
  2 with `--pq` (requires the `key-wrap-pq` feature). `rotate` picks
  the unwrapping identity format from the file's existing version — a
  64-hex X25519 secret for a v1 file, the 64-hex hybrid seed for a v2
  file — so a v1 vault is upgraded to hybrid envelopes by one
  `limni rotate --pq --recipient <hybrid-key>`.
- All additions are additive under the pre-1.0 policy: new
  `key-wrap-pq` features on `limnifs-core`, `limnifs-write`, and
  `limni`; new `pub` items in `limnifs_core::key_wrap_pq` and
  `limnifs_core::vault_crypto`; no existing signature, type, or the
  default feature set changes.

## External-key interface (#595)

`limnifs_core::external_key` is a stable public extension point
within 0.4.x (additive changes only). Callers that keep private keys
non-exportable in platform key stores (Secure Enclave, CNG, TPM)
implement the opaque `ExternalKeyHandle` trait — `algorithm()`,
`public_key()`, optional `key_reference()`, and the per-operation
outputs `x25519_diffie_hellman`, `ml_kem768_decapsulate`, and
`sign_message` — and drive key wrap (`wrap_key_with_external_handle`,
`unwrap_key_with_external_handle`, the hybrid `key-wrap-pq` variants,
and the `vault_crypto` envelope helpers) and manifest signing
(`sign_manifest_with_external_key`,
`sign_manifest_to_limsig_with_external_key`) without raw secret bytes in
the engine. `SoftwareKeyHandle` is the in-memory test/vector reference
implementation (not hardware custody). Wire metadata is additive:
version-3 `vault.key`/`.lkey` envelope records carry an algorithm id
and optional key reference, and `.limsig` version 3 adds the key
reference after the v2 layout — v1/v2 formats and readers are
unchanged, and readers that predate version 3 fail closed on the
version. No new dependencies and no default-build change. Semantics and
custody/rotation guidance: [external-key-custody.md](external-key-custody.md).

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
