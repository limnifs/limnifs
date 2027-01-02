# SBOM generation and signed SBOM referrers (#696)

`limni sbom` produces deterministic software bills of materials for a
`.lim` image in **CycloneDX 1.5** and **SPDX 2.3** JSON. Every regular
file in the live tree is streamed once for its SHA-256 and BLAKE3
digests, and recognised package manifests are parsed for dependency
components. The SBOM is bound to the image's `.lim` manifest and can
be signed into a Sigstore bundle, verified offline with
`limni verify-provenance`, and attached to a pushed OCI artifact as an
OCI 1.1 referrer with `limni push --with-sbom`.

No wire-format change: SBOMs are external documents over the existing
manifest, metadata, and slab bytes; default writer output and
`v1_freeze_pin` are untouched. No new dependencies and no clock: the
timestamp comes from `--created`, `--source-date-epoch` /
`SOURCE_DATE_EPOCH`, or the fixed Unix epoch (`1970-01-01T00:00:00Z`).

## Generate

```sh
# CycloneDX 1.5 to stdout (default format)
limni sbom image.lim --format cyclonedx

# SPDX 2.3 to a file
limni sbom image.lim --format spdx --out image.spdx.json

# Both formats into a directory: sbom.cdx.json + sbom.spdx.json
limni sbom image.lim --format both --out ./sbom/

# Deterministic timestamp from the build time
SOURCE_DATE_EPOCH=1700000000 limni sbom image.lim --out image.cdx.json

# Explicit timestamp and document name
limni sbom image.lim --format spdx --created 2027-01-02T00:00:00Z \
  --name webapp.lim --out webapp.spdx.json
```

Without `--out`, a single unsigned document prints to stdout (`--format
both` requires `--out <DIR>`). With `--out` pointing at an existing
directory, a single format writes `sbom.cdx.json` or `sbom.spdx.json`
inside it.

### File inventory

Every regular file appears with its path relative to the image root,
logical size, lowercase hex SHA-256, and lowercase hex BLAKE3 (the
plaintext digest underlying every `DropId`):

- CycloneDX `components` entry: `"type": "file"`, `bom-ref`
  `file:<path>`, `hashes` (`SHA-256`, `BLAKE3`), and a
  `limnifs:size` property.
- SPDX `files` entry: `SPDXID` `SPDXRef-File-<n>`, `fileName`
  `./<path>`, checksums `SHA256` and `BLAKE3`, and a `CONTAINS`
  relationship from the image package.

Symlinks and special files are not listed as files; directories are
implicit in file paths.

### Recognised package manifests

| File name | Ecosystem | Parsed entries |
|---|---|---|
| `package.json` | `npm` | `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies` |
| `Cargo.lock` | `cargo` | `[[package]]` `name` + `version` |
| `requirements.txt` | `pypi` | `name==version` lines |
| `go.mod` | `golang` | `require` directives (single and block form) |

Each entry becomes a CycloneDX `library` component / SPDX package with
a package URL (`pkg:npm/...`, `pkg:cargo/...`, `pkg:pypi/...`,
`pkg:golang/...`), version, ecosystem, and source manifest path.
Manifest files nested anywhere in the tree are detected by base name.
Manifests larger than 2 MiB still appear in the file inventory but are
not parsed for packages. Trees with no recognised manifests still
produce a valid minimal document: the image root component + file
components (CycloneDX), or the image package + files + relationships
(SPDX).

## Document shape

CycloneDX 1.5 (`bomFormat: CycloneDX`, `specVersion: 1.5`):

- `serialNumber`: `urn:uuid:...` derived deterministically from the
  image `ManifestRoot` and manifest SHA-256 (RFC 4122 version 4 /
  variant bits set).
- `metadata.timestamp`: chosen deterministic timestamp; `metadata.tools`
  records `limni-<version>`; `metadata.component` is the image
  (`application`) with `SHA-256` and `BLAKE3` hashes and a
  `limnifs:manifestRoot` property.
- `components`: sorted file and library components.
- `dependencies`: the image component `dependsOn` every detected
  package `bom-ref`.

SPDX 2.3 (`spdxVersion: SPDX-2.3`, `dataLicense: CC0-1.0`):

- `SPDXID: SPDXRef-DOCUMENT`, `documentNamespace` derived from the
  `ManifestRoot`, `creationInfo` with `Tool: limni-<version>` and the
  deterministic timestamp.
- `packages`: the image package (`SPDXRef-Package-Image`, files
  analyzed, manifest checksums) plus one package per unique detected
  purl (`SPDXRef-Package-<n>`, `externalRefs` purl, no license claim).
- `files`: sorted regular files with `SHA256` and `BLAKE3` checksums.
- `relationships`: `DOCUMENT DESCRIBES` image package, image package
  `CONTAINS` each file, image package `DEPENDS_ON` each detected
  package.

All lists are sorted and JSON keys are emitted in deterministic order;
repeated runs on the same image and timestamp are byte-identical. The
tests validate required fields, enum values, unique `SPDXID`s,
referenced relationship targets, hash presence, and determinism.

## Embed a supplied SBOM

`--input <FILE>` embeds an externally produced CycloneDX 1.5 or SPDX
2.3 document instead of generating one. The document type is detected:

```sh
limni sbom image.lim --input tool-sbom.cdx.json --out copy.cdx.json
limni sbom image.lim --input tool-sbom.spdx.json --sign-key key.pem \
  --out sbom.sigstore.json
```

`--input` and `--format` are mutually exclusive; malformed JSON or a
document that is neither CycloneDX 1.5 nor SPDX 2.3 fails closed.

## Sign, verify, and attach as an OCI referrer

`limni sbom --sign-key <KEY.pem>` (or `limni provenance <IMAGE>
--sign-key <KEY.pem> --sbom <SBOM.json>`) signs the SBOM as a Sigstore
bundle: the in-toto statement subject is the `.lim` manifest bytes and
the predicate is the SBOM document, with predicate type
`https://cyclonedx.org/bom` or `https://spdx.dev/Document`. Keys are
Ed25519 or scheme-tagged ML-DSA PEM, offline; no Fulcio/Rekor.

```sh
limni sbom image.lim --format cyclonedx --sign-key signing.pem \
  --out image.lim.sbom.sigstore.json
# default output without --out: <image>.sbom.sigstore.json

limni verify-provenance image.lim.sbom.sigstore.json image.lim \
  --pubkey signing-pub.pem --predicate-type https://cyclonedx.org/bom --json
```

`limni push` accepts `--with-sbom <signed-bundle.json>`: it validates
the bundle before upload (Sigstore media type, DSSE/in-toto statement,
subject `sha256` = the `.lim` manifest, predicate type = CycloneDX 1.5
or SPDX 2.3), then attaches it as an OCI 1.1 referrer of the pushed
image manifest using the bundle's Sigstore media type and the empty
OCI config blob:

```sh
limni push image.lim registry.example.com/team/app:v1 \
  --with-sbom image.lim.sbom.sigstore.json
```

A provenance bundle (image or SLSA predicate) or a bundle for another
image is rejected before any upload. `--with-attestation` and
`--with-sbom` may be combined to attach both referrers.

## Limits

- **Inventory scope.** Only regular files are listed; symlinks, device
  nodes, and special files are skipped. File contents are read in a
  single streaming pass; no per-file size cap for hashing.
- **Package detection is manifest-based**, not a lockfile-complete
  resolver: only the four manifests above; no transitive resolution,
  license scanning, or vulnerability lookup. Version strings are kept
  as written (npm ranges are percent-encoded in the purl, e.g.
  `pkg:npm/left-pad@%5E1.3.0`).
- **UUID namespace.** The CycloneDX `serialNumber` is a
  deterministic UUID derived from image identity (not random), so the
  same image and timestamp produce identical bytes.
- **Signing binds the `.lim` manifest**, not a separate SBOM file: the
  subject digest is the manifest's SHA-256 and `verify-provenance`
  checks it against the image file; the SBOM predicate itself is
  covered by the DSSE signature.
- **Not a full schema validator.** Tests check required fields,
  structural invariants, and determinism offline; they do not run the
  official CycloneDX/SPDX JSON Schema validators (which are not
  vendored).
