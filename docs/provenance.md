# Provenance bundles, SLSA predicates, and OCI referrers (#661)

LimniFS emits and verifies **Sigstore-format** provenance bundles that
wrap **in-toto statements** in a **DSSE envelope**, signed with the
existing `limni` Ed25519 / ML-DSA keys. Everything runs **offline** with
no network calls, no new dependencies, and no subprocesses.

## Scope — what is implemented and what is not

| Capability | Status |
|---|---|
| Sigstore bundle JSON v0.3 (`application/vnd.dev.sigstore.bundle.v0.3+json`), v0.1/v0.2 accepted on read | Implemented (`limnifs_core::provenance`) |
| DSSE envelope (`application/vnd.in-toto+json`) with PAE signing over Ed25519 and ML-DSA-65/87 | Implemented |
| Key-based verification against a local public key PEM (`verificationMaterial.publicKey.hint`) | Implemented |
| in-toto Statement v1 predicates: LimniFS image provenance, SLSA Provenance v1 (image + release), reproducible-build attestation | Implemented |
| `SOURCE_DATE_EPOCH` / reproducible-build recipe fields (`sourceDateEpoch`, `metadataNormalized`, profile, tool, build command) | Implemented |
| OCI 1.1 referrer manifest + descriptors + layout attachment (`limni export-oci --bundle`) | Implemented (offline layout) |
| Registry attach as an OCI 1.1 referrer of the pushed image manifest (`limni push --with-attestation <bundle.json>`, alias `--bundle`) | Implemented (with #659's registry client; referrers API + `sha256-<hex>` fallback tag) |
| Transparency-log fields (`tlogEntries`, `logId`, `kindVersion`, `integratedTime`, `inclusionPromise`, `inclusionProof`) parsed and preserved | Parsed only — **never verified offline**; `tlogVerified` is always `false` |
| Keyless / Fulcio OIDC certificate bundles (`certificate`, `x509CertificateChain`) | **Not implemented** — rejected with an explicit `unsupported` error |
| Online Rekor inclusion / checkpoint verification | **Not implemented** — `--require-tlog` policies fail closed |
| Sigstore `messageSignature` (detached blob) bundles | **Not supported** — rejected with an explicit `unsupported` error |

The separate offline keyless *model* of #268 (binary `.limbundle`,
`KeylessCertificate` + `RekorInclusionProof`, `limnifs_core::sigstore`)
is unchanged; `limni verify-sig --bundle` still accepts `LMSB` bundles
with `--fulcio-pubkey`/`--identity`/`--issuer` exactly as before.

## Bundle format

A bundle is a Sigstore bundle JSON document:

```json
{
  "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
  "verificationMaterial": {
    "publicKey": { "hint": "Ed25519:1325b850…" }
  },
  "dsseEnvelope": {
    "payload": "<base64 in-toto Statement JSON>",
    "payloadType": "application/vnd.in-toto+json",
    "signatures": [
      { "sig": "<base64 signature over PAE>" }
    ]
  }
}
```

- **DSSE PAE**:
  `DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>`
  (the DSSE v1 pre-authentication encoding).
- **Signing**: the PAE bytes are signed with the existing key format —
  Ed25519 (PKCS#8 `PRIVATE KEY` PEM for Ed25519, 64-byte signature) or
  ML-DSA-65/87 (scheme-tagged PEM, deterministic FIPS 204 `rnd = 0^32`).
  Both are byte-deterministic for a given statement and key.
- **Payload**: a compact in-toto Statement v1 (`serde_json`,
  `BTreeMap`-sorted maps, fixed field order, optional fields omitted,
  no wall-clock time or host paths) — identical inputs produce
  identical bundle bytes.
- **Key id / hint**: `publicKey.hint` is
  `<Scheme>:<sha256 hex of the raw public key>`, e.g. `Ed25519:1325b850…`
  or `ML-DSA-65:…`. The DSSE signature `keyid` is left **empty** on
  emit: `cosign verify-blob-attestation --key` / sigstore-go filter
  signatures by `keyid` and skip a non-empty value that does not match
  their key id, so an empty `keyid` is what makes the bundle verify
  with independent Sigstore verifiers. On our side an empty `keyid` is
  a candidate, a non-empty `keyid` must equal the verifying key's id
  (a tampered `keyid` fails closed), and `publicKey.hint` is advisory
  (never trusted for authentication — the verifier always uses the
  public key supplied out of band via `--pubkey`).
- **Verification material**: key-based bundles carry only
  `publicKey.hint`; the verifier supplies the key PEM. Bundles with
  `certificate` or `x509CertificateChain` are rejected as unsupported
  keyless material.
- **Independent verifier**: a bundle produced by `limni limn
  --sign-bundle` was checked offline with `cosign` v3.1.3:

  ```sh
  cosign verify-blob-attestation \
    --key signing-pub.pem \
    --bundle out.lim.sigstore.json \
    --insecure-ignore-tlog \
    --type https://limnifs.org/attestation/image-provenance/v1 \
    out.lim
  # Verified OK
  ```

  (`--insecure-ignore-tlog` because the bundle carries no Rekor entry —
  see the scope table.)

- **CI independent verifier**: the `provenance-cosign` job in
  `.github/workflows/ci.yml` runs on every PR and push.
  `scripts/verify-provenance-cosign.sh` emits an image provenance
  bundle and a SLSA Provenance v1 bundle with `limni limn
  --sign-bundle`, verifies both with `cosign verify-blob-attestation`
  (key-based, `--insecure-ignore-tlog`), and checks that a tampered
  image fails the same verification (negative control — the check is
  not vacuous). cosign is pinned to `v3.1.3` via
  `sigstore/cosign-installer@v4.1.4`.

The committed round-trip vector is
[`limnifs-conformance/vectors/provenance-bundle.json`](../limnifs-conformance/vectors/provenance-bundle.json),
generated by an independent RFC 8032 Ed25519 implementation from seed
`[0x22; 32]`; `limni/tests/provenance_cli.rs` round-trips it and checks
the exact bytes.

## Predicates

### LimniFS image provenance v1

`predicateType`: `https://limnifs.org/attestation/image-provenance/v1`

The in-toto subject is the `.lim` manifest file with a `sha256` digest.
The predicate carries what was signed:

| Field | Meaning |
|---|---|
| `manifestRoot` | The image's `ManifestRoot` (BLAKE3, 64-char hex) |
| `manifestSha256` | SHA-256 of the manifest file bytes (equals the subject `sha256`) |
| `manifestSize` | Manifest file size in bytes |
| `fileCount`, `dirCount`, `inodeCount`, `dropCount`, `slabCount`, `slabBytes` | Writer statistics (present when known) |
| `profile` | Writer profile recorded in the profile descriptor, when any |
| `reproducibleBuild` | Recipe object (below) |
| `sourceInputs` | `ResourceDescriptor` list from `--source-uri` / `--source-digest` |

The content-addressed slabs are transitively covered by the
`ManifestRoot`; verifying the bundle recomputes the root from the
manifest bytes and requires equality.

### SLSA Provenance v1

`predicateType`: `https://slsa.dev/provenance/v1`

Image builds use `buildType`
`https://limnifs.org/build/limni-limn/v1`:

- `buildDefinition.externalParameters` = the image provenance object
  above (so `manifestRoot` lives at
  `buildDefinition.externalParameters.manifestRoot`);
- `buildDefinition.resolvedDependencies` = the source inputs;
- `runDetails.builder.id` (default `https://limnifs.org/limni`),
  optional `runDetails.metadata.invocationId`.

Release builds (`limni attest-release`) use `buildType`
`https://limnifs.org/build/limni-release/v1`:

- subjects: every regular file under `--dist`, sorted by relative path,
  each with a `sha256` digest (the output bundle itself is excluded);
- `buildDefinition.externalParameters`:
  `{ tag, version, commit, recipe, buildReproduced?, reproducibilityDiff? }`;
- `buildDefinition.resolvedDependencies` from `--source-uri` /
  `--source-digest`;
- `runDetails.builder.id` (default the release workflow URI) and
  optional `invocationId`.

### Reproducible-build recipe and attestation

`ReproducibleBuildRecipe` fields (deterministic; optional ones omitted):

| Field | Meaning |
|---|---|
| `type` | Recipe type URI (`https://limnifs.org/build/recipe/limni-limn/v1` or `…/limni-release/v1`) |
| `sourceDateEpoch` | Pinned `SOURCE_DATE_EPOCH` (Unix seconds) — the timestamp pin the writer honors (`WriteConfig::source_date_epoch` or the `SOURCE_DATE_EPOCH` env var) |
| `metadataNormalized` | Whether uid/gid and permission bits were normalized (`WriteConfig::normalize_metadata`) |
| `profile` | Writer profile name |
| `command` | Machine-independent command template (no host paths) |
| `tool` | `{ name, version }` of the producing tool |
| `environment` | Extra recipe knobs (sorted map) |

`predicateType` `https://limnifs.org/attestation/reproducible-build/v1`
carries `{ recipe, reproduced, rebuilds[], diffExplanation? }`;
`rebuilds` entries compare two builds of one artifact
(`firstBuild`, `secondBuild` digest sets, `identical`), and `reproduced`
is true only when at least one comparison exists and all are identical.
`limnifs_core::provenance::compare_rebuilds` builds the comparison from
two byte slices. In SLSA release predicates the same signal is recorded
as `externalParameters.buildReproduced` (mirroring the SLSA
`buildReproduced` convention), with `reproducibilityDiff` explaining a
`false`.

## CLI

### Emit a bundle with the build

```sh
limni limn SRC out.lim --sign-bundle signing.pem
# writes out.lim.sigstore.json (image provenance predicate)

limni limn SRC out.lim --sign-bundle signing.pem --bundle-predicate slsa
# SLSA Provenance v1 predicate (builder https://limnifs.org/limni)
```

The key is the same PEM `--sign-key` accepts (Ed25519 PKCS#8, or
scheme-tagged ML-DSA with a build that has `signing-mldsa`).
`SOURCE_DATE_EPOCH` in the environment is recorded in the recipe. The
output is deterministic for a fixed image and key.

### Emit a bundle for an existing image

```sh
limni provenance out.lim --sign-key signing.pem \
  [--out out.lim.sigstore.json] [--predicate image|slsa] \
  [--source-date-epoch 1700000000] [--metadata-normalized] \
  [--source-uri git+https://github.com/limnifs/limnifs \
   --source-digest gitCommit:0123…] \
  [--builder-id https://example.test/builder --invocation-id inv-1]
```

`limni provenance` recomputes the `ManifestRoot` from the manifest
bytes, reads the metadata blob for file/dir/inode counts and the
profile descriptor, and signs the statement. `--builder-id` /
`--invocation-id` require `--predicate slsa`.

### Verify

```sh
# Image bundle: signature + subject digest + recomputed ManifestRoot
limni verify-sig out.lim --bundle out.lim.sigstore.json --pubkey signing-pub.pem

# Any subject (image or release artifact)
limni verify-provenance out.lim.sigstore.json out.lim --pubkey signing-pub.pem \
  [--subject-name nested/notes.txt] [--predicate-type <URI>] [--json]
```

`limni verify-sig --bundle` auto-detects the format by its first byte:
a JSON object (`{`) is a Sigstore-format bundle (requires `--pubkey`;
keyless flags are rejected), while `LMSB` is the #268 binary keyless
bundle (requires `--fulcio-pubkey --identity --issuer`).

`limni verify-provenance` verifies the DSSE PAE signature with the
supplied key, checks the statement's `sha256` subject digest against
the subject file, and — when the predicate carries a `manifestRoot`
(image provenance or image SLSA) — re-parses the subject as a `.lim`
manifest, recomputes its `ManifestRoot`, and requires equality. A
multi-subject statement matches by subject name (`--subject-name`
overrides the default basename). `--json` prints a machine-readable
summary (`verified`, `scheme`, `keyId`, `predicateType`, `subject`,
`subjectSha256`, `manifestRoot`, `tlogEntries`, `tlogVerified`).

### Release attestation

```sh
limni attest-release --dist dist --sign-key release.pem \
  --tag limni-v0.4.15 --version 0.4.15 --commit "$GITHUB_SHA" \
  [--out dist/provenance.sigstore.json] \
  [--builder-id <URI>] [--invocation-id "$GITHUB_RUN_ID"] \
  [--source-date-epoch "$(git log -1 --format=%ct)"] \
  [--command "cargo build --release --locked --target <TARGET> --bin limni --features tar,sparse-index,xattr,mount-windows"] \
  [--source-uri git+https://github.com/limnifs/limnifs \
   --source-digest "gitCommit:$GITHUB_SHA"] \
  [--build-reproduced true|false] [--reproducibility-diff "…"]
```

### OCI 1.1 referrers

Offline layout export:

```sh
limni export-oci out.lim oci-layout --bundle out.lim.sigstore.json
```

writes the Sigstore bundle as an OCI 1.1 **referrer** of the exported
image manifest:

- `blobs/sha256/<bundle digest>` — the bundle JSON;
- `blobs/sha256/44136fa3…` — the empty config `{}`
  (`application/vnd.oci.empty.v1+json`);
- `blobs/sha256/<referrer digest>` — an OCI image manifest with
  `artifactType` (and layer `mediaType`)
  `application/vnd.dev.sigstore.bundle.v0.3+json`, the bundle as its
  single layer, and `subject` = the image manifest descriptor
  (`digest` = the image's OCI manifest digest, `size` = manifest size);
- `index.json` — the referrer manifest descriptor appended to
  `manifests` (idempotent).

Registry attach (needs a build with `http`):

```sh
limni push out.lim registry.example.com/team/app:v1 \
  --with-attestation out.lim.sigstore.json
# `--bundle` is an alias of `--with-attestation`
```

After the image and its TOC referrer are pushed, `limni push` attaches
the bundle to the **pushed `.lim` OCI image manifest** as an OCI 1.1
referrer (`RegistryClient::push_attestation`):

- the bundle blob is uploaded (dedup via `HEAD`, optional
  `--mount-from`) together with the OCI 1.1 empty config blob `{}` when
  missing;
- the referrer manifest is built by
  `limnifs_core::oci_referrer::OciReferrerManifest::for_artifact`:
  `artifactType` and the single layer's `mediaType` are the bundle's
  Sigstore media type (e.g.
  `application/vnd.dev.sigstore.bundle.v0.3+json`), the layer `digest`
  is the bundle SHA-256, `subject` is the pushed OCI image manifest
  descriptor (`digest` = the image manifest digest, `size` = its JSON
  length), and the config is the empty descriptor;
- the referrer manifest is pushed by digest (`PUT .../manifests/sha256:<hex>`),
  then registration is verified through the `referrers` API
  (`GET /v2/<name>/referrers/<image manifest digest>`), or appended to
  the `sha256-<hex>` fallback tag index when the registry has no
  referrers API (next to the TOC referrer descriptor written by the
  image push).

Fail-closed validation happens **before** anything is uploaded:

- the bundle file must parse as Sigstore bundle JSON with a known
  bundle media type (v0.1/v0.2/v0.3), a DSSE envelope carrying an
  in-toto Statement v1;
- the statement's subject `sha256` must equal the SHA-256 of the
  `.lim` manifest file being pushed — the image's `.lim` layer blob
  (`layers[0]`/`MEDIA_TYPE_LIM_MANIFEST`) — so a bundle for another
  image, or a tampered statement payload, is refused;
- `push_attestation` verifies that the subject manifest descriptor is
  an OCI image manifest that already exists in the repository at the
  declared digest and size;
- on the registry side the referrer manifest and blob are bound by
  digest: tampering with the stored bundle changes its SHA-256 and no
  longer matches the referrer manifest's layer digest.

The pure helpers live in `limnifs_core::oci_referrer`
(`OciDescriptor`, `OciReferrerManifest`, `OciReferrersIndex`,
`attach_referrer_to_layout`), independent of #659's registry client;
the registry method lives in `limnifs_core::oci::registry`
(`AttestationReport`). The mock-registry CLI tests in
`limni/tests/oci_cli.rs` cover the referrers API path, the fallback
tag index (merged with the TOC descriptor), and the tamper/subject
mismatch refusals.

## Release pipeline integration

The release workflow (`.github/workflows/release.yml`, `release` job)
emits a signed SLSA Provenance v1 attestation for the release
artifacts and publishes it next to the archives:

1. **Stage** the release assets into `release/flat/` (archives,
   checksums, CycloneDX SBOMs).
2. **Extract** the shipped `limni` binary from the
   `x86_64-unknown-linux-gnu` archive (no extra Rust build in the
   release job).
3. **Sign**: if the repository secret `LIMNIFS_RELEASE_SIGNING_KEY`
   holds an Ed25519 (or ML-DSA-65/87) PEM it is used; otherwise the
   step generates an ephemeral Ed25519 key with `limni sign-keygen` and
   publishes its public key as
   `limni-vX.Y.Z-provenance-pub.pem` alongside the attestation. The
   tag is normalized to the `limni-vX.Y.Z` form (the same rule as the
   Package step: release-plz tags already carry the prefix, plain `v*`
   tags get it added), so the provenance assets match the archive
   names.
4. **Attest**:

   ```sh
   limni attest-release --dist release/flat \
     --sign-key <key.pem> \
     --out "release/provenance/${tag}.provenance.sigstore.json" \
     --tag "$release_tag" --version "$version" --commit "$GITHUB_SHA" \
     --builder-id "https://github.com/${GITHUB_REPOSITORY}/.github/workflows/release.yml" \
     --invocation-id "$GITHUB_RUN_ID" \
     --source-date-epoch "$(git log -1 --format=%ct)" \
     --source-uri "git+https://github.com/${GITHUB_REPOSITORY}" \
     --source-digest "gitCommit:${GITHUB_SHA}" \
     --command "cargo build --release --locked --target <TARGET> --bin limni --features tar,sparse-index,xattr,mount-windows"
   ```

   (`tag` = the normalized `limni-vX.Y.Z` used for the asset names;
   `release_tag` is the actual release tag — `limni-vX.Y.Z` for
   release-plz tags, `vX.Y.Z` for plain `v*` tags. The output file is
   `limni-vX.Y.Z.provenance.sigstore.json`.)
5. **Publish** the `.sigstore.json` (and the ephemeral public key, if
   generated) with the release assets:
   `limni-vX.Y.Z.provenance.sigstore.json` and (ephemeral key only)
   `limni-vX.Y.Z-provenance-pub.pem`.

Verify offline:

```sh
limni verify-provenance limni-vX.Y.Z.provenance.sigstore.json \
  limni-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
  --pubkey limni-vX.Y.Z-provenance-pub.pem
```

The step logic (staging `release/flat`, extracting the shipped `limni`,
ephemeral `sign-keygen`, `attest-release`, and verification of a
multi-subject release bundle with both `limni verify-provenance` and
`cosign verify-blob-attestation --type https://slsa.dev/provenance/v1`)
was replayed locally against a fake release tree; the resulting assets
are named `limni-vX.Y.Z.provenance.sigstore.json` and
`limni-vX.Y.Z-provenance-pub.pem` (the tag normalization above fixes
the chained-release path, where `needs.context.outputs.tag` already
carries the `limni-` prefix).

### Published release attestation: v0.4.17

The first release carrying the attestation is `limni-v0.4.17` (release
run 53046336763, merge commit
`08d9a41a1660c8177b7dd2df6a0c3c76fa2dc584`). The release job's
provenance step succeeded and published an SLSA Provenance v1 bundle
with an ephemeral Ed25519 public key. Because the workflow at that
commit predates the tag-normalization fix above, the two provenance
assets carry a double prefix:
`limni-limni-v0.4.17.provenance.sigstore.json` and
`limni-limni-v0.4.17-provenance-pub.pem`; later releases use
`limni-vX.Y.Z.provenance.sigstore.json` and
`limni-vX.Y.Z-provenance-pub.pem`.

The published bundle has 25 subjects (the 8 target archives, their
`.sha256` sidecars, and the 9 CycloneDX SBOMs), `predicateType`
`https://slsa.dev/provenance/v1`, `buildType`
`https://limnifs.org/build/limni-release/v1`, `tag` `limni-v0.4.17`,
`version` `0.4.17`, `commit`
`08d9a41a1660c8177b7dd2df6a0c3c76fa2dc584`, builder
`https://github.com/limnifs/limnifs/.github/workflows/release.yml`,
`invocationId` `53046336763`, recipe `sourceDateEpoch` 1798755019,
tool `limni 0.4.17`, command `cargo build --release --locked --target
<TARGET> --bin limni --features tar,sparse-index,xattr`, and
`resolvedDependencies` `git+https://github.com/limnifs/limnifs`
(`gitCommit:08d9a41a…`). It carries no `buildReproduced` (the release
workflow does not run the two-rebuild comparison; see the
reproducible-build notes).

Verified locally against the downloaded release assets:

- `limni verify-provenance <bundle> limni-v0.4.17-x86_64-unknown-linux-gnu.tar.gz
  --pubkey <pub> --predicate-type https://slsa.dev/provenance/v1` → OK;
  same for `limni-v0.4.17-aarch64-apple-darwin.tar.gz` → OK;
- `cosign verify-blob-attestation --key <pub> --bundle <bundle>
  --insecure-ignore-tlog --type https://slsa.dev/provenance/v1 <archive>`
  → `Verified OK` for both archives.

### Reproducible-build notes

- Image rebuilds are byte-identical under a pinned `SOURCE_DATE_EPOCH`:
  the writer pins every inode mtime to the epoch, canonicalizes
  metadata with `normalize_metadata`, and the provenance statement
  embeds the recipe (`sourceDateEpoch`, `metadataNormalized`, profile).
  `limnifs-write/tests/reproducible_imaging.rs` and
  `v1_freeze_pin.rs` pin this.
- `scripts/check-reproducible-release.sh` rebuilds the release binary
  twice from clean target directories
  (`cargo build --release --locked --bin limni --features
  tar,sparse-index,xattr`) with the same `SOURCE_DATE_EPOCH` and
  `--remap-path-prefix=<checkout>=/limnifs`, then compares the SHA-256
  digests. Measured on 2027-01-01 (macOS aarch64, Darwin 23.1.0,
  toolchain 1.94.0 per `rust-toolchain.toml`, `SOURCE_DATE_EPOCH` =
  the HEAD commit time 1798753543): build A = build B =
  `d8a68e508956d3b4520d6d3b0b1dbb52ebc15d562a6ca6d6099f0ae555086883` —
  the two independent `limni` release binaries are byte-identical.
  The compiled `limni` binary from the same toolchain/target is the
  reproducible artifact; a mismatch is reported with both SHA-256
  digests so the difference can be explained or the attestation's
  `buildReproduced` set to `false` with `--reproducibility-diff`.
- **Release archives (`.tar.gz` / `.zip`) are packaging outputs, not
  byte-identical across independent rebuilds — explained diff.** GNU
  tar and zip record member mtimes from the build job: the archived
  `limni` binary carries its link time as its mtime, and the packaging
  shell creates the staging directory at build time, so two
  independently packaged archives of the same source differ in the
  tar/zip header mtime fields (and therefore in archive SHA-256 and in
  the `.sha256` sidecar). Their member contents — the `limni` binary
  verified byte-identical above, `README.md`, `LICENSE-*` — are
  identical. Making archives themselves reproducible would need a
  `--mtime`/`SOURCE_DATE_EPOCH` normalization in the Package step and
  is not done today; the release attestation therefore attests the
  published archive digests (the bytes actually distributed), and
  `scripts/check-reproducible-release.sh` compares the compiled
  binaries.
- `limni attest-release --build-reproduced true --reproducibility-diff`
  records the two-rebuild result in the SLSA predicate
  (`externalParameters.buildReproduced`).

## Crypto agility

The provenance layer is algorithm-agnostic at the envelope level (DSSE
does not bind a signature algorithm) and reuses the manifest-signing
schemes:

- **Now**: Ed25519 (classical, 128-bit security) and ML-DSA-65/87
  (FIPS 204, NIST categories 3/5, deterministic `rnd = 0^32`); ML-DSA
  is available behind the opt-in `signing-mldsa` feature and uses the
  same PEM/key-id scheme as `.limsig` v2/v3. NIST IR 8547 deprecates
  RSA-2048/ECC-256 after 2030 and disallows them after 2035; CNSA 2.0
  requires new national-security-system acquisitions to support
  approved PQ algorithms from 2027-01-01 and exclusive use for
  software/firmware signing by 2030.
- **Watch list**: SLH-DSA (FIPS 205, hash-based, stateless — not
  implemented) and FN-DSA (FIPS 206, draft, lattice-based — not
  implemented). Signing scheme ids are wire format: new schemes get new
  ids and PEM labels; existing ids are never renumbered.
- **Hybrid strategy**: for long-lived images and releases, sign with
  ML-DSA alongside Ed25519 (dual signatures: either a `.limsig` per
  scheme plus a bundle, or a DSSE envelope carrying two signatures with
  distinct key ids) and require both verifications during migration;
  do not pin long-lived artifacts to a single classical signature
  beyond the NIST IR 8547 deprecation window.
