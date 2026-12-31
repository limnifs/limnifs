# Releases

LimniFS releases are tag-driven. Push a `v*` tag to `main` and the
[release workflow](../.github/workflows/release.yml) runs end-to-end.

## Pipeline

1. **License scan** (`cargo-deny`): hard-fails on any GPL/AGPL/LGPL
   license anywhere in the dependency tree. Configuration lives in
   [`deny.toml`](../deny.toml). The license scan also runs on every
   PR via [ci.yml](../.github/workflows/ci.yml) so the boundary is
   enforced continuously, not only at release time.
2. **SBOM** (`cargo-cyclonedx`): one CycloneDX JSON per workspace
   crate, uploaded as a build artifact and attached to the GitHub
   Release.
3. **Reproducible build** (matrix):
   - `x86_64-unknown-linux-gnu`
   - `aarch64-unknown-linux-gnu`
   - `x86_64-apple-darwin`
   - `aarch64-apple-darwin`
4. **Checksums**: SHA256 per archive, published alongside the binary.
5. **GitHub Release**: archive + checksum + SBOM attached; release
   notes generated from commits since the last tag.

## Signing

LimniFS ships Ed25519 keypair signatures (`limni limn --sign-key` /
`limni verify-sig --pubkey`) and, behind the opt-in `signing-mldsa`
feature, post-quantum ML-DSA-65 / ML-DSA-87 signatures (FIPS 204;
`limni sign-keygen --scheme mldsa|mldsa87`, same `--sign-key` /
`verify-sig` flow, scheme-tagged `.limsig` v2). It also ships
offline-verifiable keyless Sigstore bundles (`limnifs_core::sigstore`,
`limni verify-sig --bundle` with Fulcio-style CA certificates and
RFC 6962 Rekor Merkle inclusion proofs; air-gapped safe).

## Provenance attestation

The release job of the workflow emits a signed SLSA Provenance v1
attestation (Sigstore-format DSSE bundle, #661) over the release
artifacts: `limni-<tag>.provenance.sigstore.json`, built by
`limni attest-release` from the shipped `limni` binary. It is signed
with the repository secret `LIMNIFS_RELEASE_SIGNING_KEY` (an Ed25519 or
ML-DSA PEM) when configured; otherwise the workflow generates an
ephemeral Ed25519 key and publishes its public key as
`limni-<tag>-provenance-pub.pem` next to the attestation. Verify
offline:

```sh
limni verify-provenance limni-vX.Y.Z.provenance.sigstore.json \
  limni-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
  --pubkey limni-vX.Y.Z-provenance-pub.pem
```

`scripts/check-reproducible-release.sh` rebuilds the `limni` binary
twice from clean target directories with the same `SOURCE_DATE_EPOCH`
and compares SHA-256 digests; record the result with `--build-reproduced`
and `--reproducibility-diff` when it differs. Details and honest scope
limits: [docs/provenance.md](../docs/provenance.md).

## Cut a release

```sh
git checkout main
git pull
git tag -a v0.1.0 -m "v0.1.0: initial release"
git push origin v0.1.0
```

The workflow takes ~10 minutes. The GitHub Release page shows up at
<https://github.com/limnifs/limnifs/releases>.
