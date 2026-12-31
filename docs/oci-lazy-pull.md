# OCI lazy-pull: TOC referrer, `.lim` artifacts, and registry push/pull (#659)

LimniFS images travel through OCI registries as **OCI artifacts** — the
`.lim` manifest and its slab sidecars as content-addressed blobs, with
the lazy-pull [TOC](lazy-pull-toc.md) attached as an **OCI 1.1
referrer** (`artifactType: application/vnd.limnifs.toc.v1+json`,
`subject` = the `.lim` image manifest). No OCI image conversion, no tar
layer, no image config: a registry stores and serves the exact bytes a
`.lim` reader already knows how to verify.

Three CLI entry points plus a library module (`limnifs_core::oci`):

| Command | What it does |
|---|---|
| `limni toc <image> --oci-artifact` | Emit the OCI 1.1 referrer artifact manifest for the TOC (stdout or `--out FILE`); `--layout DIR` writes a complete OCI image layout instead. Works in every build (no network). |
| `limni push <image.lim> <reference>` | Upload the `.lim` manifest, slab sidecars and external metadata sidecar as blobs, push the `.lim` OCI image manifest and the TOC referrer, and verify/register the referrer. With `--with-attestation <bundle.json>` (alias `--bundle`) a Sigstore provenance bundle is attached to the pushed image manifest as an OCI 1.1 referrer. Requires the `http` feature. |
| `limni pull <reference>` | Pull a `.lim` artifact (registry reference or `oci-layout:<DIR>`) into a local directory, verifying every blob's SHA-256 digest and size, and write the attached TOC sidecar (`toc.json`). Registry sources require the `http` feature. |

## Media types and annotations

| Constant | Value | Used for |
|---|---|---|
| `MEDIA_TYPE_LIM_MANIFEST` | `application/vnd.limnifs.image.v1+lim` | The `.lim` manifest blob (layer 0) **and** the `.lim` image manifest's `artifactType`. |
| `MEDIA_TYPE_LIM_SLAB` | `application/vnd.limnifs.slab.v1+bin` | Each slab sidecar blob. |
| `MEDIA_TYPE_LIM_METADATA` | `application/vnd.limnifs.metadata.v1+bin` | The external metadata sidecar blob, when the image uses one. |
| `MEDIA_TYPE_LIM_TOC` | `application/vnd.limnifs.toc.v1+json` | The TOC JSON blob **and** the TOC referrer manifest's `artifactType`. |
| `MEDIA_TYPE_OCI_MANIFEST` | `application/vnd.oci.image.manifest.v1+json` | Both manifests. |
| `MEDIA_TYPE_OCI_INDEX` | `application/vnd.oci.image.index.v1+json` | Referrers lists and the fallback index. |
| `MEDIA_TYPE_OCI_EMPTY_CONFIG` | `application/vnd.oci.empty.v1+json` | The artifact `config`: the OCI 1.1 empty descriptor `{}` (`sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`, 2 bytes). |

| Annotation | On | Meaning |
|---|---|---|
| `org.limnifs.root` | `.lim` image manifest, `.lim` manifest layer, TOC referrer manifest, TOC layer | The image's `ManifestRoot` (64 lowercase hex). Checked against the recomputed root on pull / layout read. |
| `org.limnifs.format` | `.lim` image manifest | `limnifs-v1`. |
| `org.limnifs.toc.digest` | `.lim` image manifest | `sha256:` digest of the attached TOC blob (the annotation/sidecar form). |
| `org.limnifs.toc.size` | `.lim` image manifest | Byte size of the TOC blob. |
| `org.limnifs.toc.name` | `.lim` image manifest, TOC referrer manifest | Sidecar file name written on pull (default `toc.json`). |
| `org.limnifs.slab.name` | slab layer | The slab sidecar file name (`slab-0-<hash>.bin`). |
| `org.limnifs.metadata.name` | metadata layer | The external metadata sidecar file name. |
| `org.opencontainers.image.title` | any blob layer | File name (`image.lim`, slab name, `toc.json`). |
| `org.opencontainers.image.ref.name` | `index.json` descriptor | The local reference name of the `.lim` manifest in a layout. |

## Artifact shape

`.lim` image manifest (`artifactType: application/vnd.limnifs.image.v1+lim`):

```json
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "artifactType": "application/vnd.limnifs.image.v1+lim",
  "config": { "mediaType": "application/vnd.oci.empty.v1+json",
              "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
              "size": 2 },
  "layers": [
    { "mediaType": "application/vnd.limnifs.image.v1+lim",
      "digest": "sha256:<lim manifest>", "size": 929132,
      "annotations": { "org.opencontainers.image.title": "image.lim",
                       "org.limnifs.root": "<64 hex>" } },
    { "mediaType": "application/vnd.limnifs.slab.v1+bin",
      "digest": "sha256:<slab 0>", "size": 34710406,
      "annotations": { "org.limnifs.slab.name": "slab-0-<hash>.bin",
                       "org.opencontainers.image.title": "slab-0-<hash>.bin" } }
  ],
  "annotations": {
    "org.limnifs.root": "<64 hex>",
    "org.limnifs.format": "limnifs-v1",
    "org.limnifs.toc.digest": "sha256:<toc blob>",
    "org.limnifs.toc.size": "1264390",
    "org.limnifs.toc.name": "toc.json"
  }
}
```

TOC referrer manifest (`artifactType: application/vnd.limnifs.toc.v1+json`,
`subject` = the `.lim` image manifest descriptor):

```json
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "artifactType": "application/vnd.limnifs.toc.v1+json",
  "config": { "mediaType": "application/vnd.oci.empty.v1+json",
              "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
              "size": 2 },
  "layers": [
    { "mediaType": "application/vnd.limnifs.toc.v1+json",
      "digest": "sha256:<toc blob>", "size": 1264390,
      "annotations": { "org.opencontainers.image.title": "toc.json",
                       "org.limnifs.root": "<64 hex>" } }
  ],
  "subject": { "mediaType": "application/vnd.oci.image.manifest.v1+json",
               "digest": "sha256:<.lim image manifest>", "size": 1203 },
  "annotations": { "org.limnifs.root": "<64 hex>",
                   "org.limnifs.toc.name": "toc.json" }
}
```

The TOC blob is reachable two ways and both carry the same digest:

1. **OCI 1.1 referrer** — the referrer manifest is pushed by digest with
   `subject` set; `GET /v2/<name>/referrers/<manifest-digest>` lists it.
   Registries without the referrers API get the OCI 1.1 fallback tag
   schema: an image index pushed at tag `sha256-<hex of the subject
   digest>` whose `manifests` list carries the referrer descriptor
   (with `artifactType`).
2. **Annotation / sidecar** — `org.limnifs.toc.digest` + `.size` +
   `.name` on the `.lim` manifest point at the TOC blob directly. A
   puller without referrers support fetches the blob by digest, and
   `limni pull` writes it next to the image as `toc.json`.

## CLI

### `limni toc --oci-artifact`

```sh
# OCI 1.1 referrer manifest JSON on stdout (summary on stderr):
limni toc image.lim --oci-artifact

# Referrer manifest to a file plus the TOC blob it names:
limni toc image.lim --oci-artifact --out toc-artifact.json --toc-out toc.json

# Complete OCI image layout (.lim artifact + TOC referrer), readable
# back with `limni pull oci-layout:<dir>`:
limni toc image.lim --oci-artifact --layout layout-dir/

# Attach a TOC to an existing manifest digest (already pushed image):
limni toc image.lim --oci-artifact --subject sha256:<digest> --subject-size 1234 \
  --out toc-artifact.json
```

Without `--subject`, the referrer `subject` is the descriptor of the
`.lim` OCI image manifest derived deterministically from the local image
— exactly the manifest `limni push` uploads, so the referrer digest
matches the pushed manifest. `--layout` cannot be combined with
`--subject` (a layout's subject is the locally derived manifest).

### `limni push`

```sh
limni push image.lim registry.example.com/team/app:v1
limni push image.lim 127.0.0.1:5000/limnifs/test:v1 --plain-http
limni push image.lim registry.example.com/team/app:v1 --mount-from library/base

# Attach a Sigstore provenance bundle as an OCI 1.1 referrer of the
# pushed image manifest (`--bundle` is an alias):
limni limn src image.lim --sign-bundle signing.pem   # writes image.lim.sigstore.json
limni push image.lim registry.example.com/team/app:v1 \
  --with-attestation image.lim.sigstore.json
```

The reference grammar is `[http(s)://]host[:port]/repository[:tag|@sha256:<hex>]`
(default tag `latest`, default scheme `https`, `--plain-http` for a
schemeless reference to a local registry). `--ca-cert <PEM>` adds a
private CA on top of the webpki roots (needs `http-tls`).

Push order: blobs (per blob: `HEAD` dedup → optional cross-repository
mount `POST .../blobs/uploads/?mount=<digest>&from=<repo>` → `POST`
upload + `PUT <location>?digest=<digest>`), the TOC referrer manifest
(by digest), the `.lim` image manifest at the reference, then referrer
registration (referrers API check; fallback tag index when absent).

With `--with-attestation <bundle.json>` the bundle is validated first
(a Sigstore bundle JSON with a known media type whose in-toto statement
subject `sha256` matches the `.lim` manifest — the image's `.lim` layer
blob; a malformed bundle, a bundle for another image, or a tampered
statement payload fails before anything is uploaded). After the image
push, the bundle blob and the OCI 1.1 empty config blob are uploaded,
an OCI 1.1 referrer manifest is pushed by digest —
`artifactType`/layer `mediaType` = the bundle's Sigstore media type,
`subject` = the pushed OCI image manifest descriptor (`digest` = image
manifest digest, `size` = manifest JSON length), layer `digest` =
bundle SHA-256 — and registration is verified through the referrers
API or appended to the same `sha256-<hex>` fallback tag index as the
TOC referrer descriptor. See
[provenance.md](provenance.md#oci-11-referrers).

### `limni pull`

```sh
limni pull registry.example.com/team/app:v1 --dest ./image
limni pull 127.0.0.1:5000/limnifs/test:v1 --dest ./image --plain-http
limni pull registry.example.com/team/app@sha256:<digest> --dest ./image
limni pull oci-layout:layout-dir/ --dest ./image
```

Pull discovers the TOC through the referrers API, then the `sha256-<hex>`
referrer tag, then the manifest annotation. Every blob is verified
against its descriptor's size and SHA-256 digest before anything is
written; a mismatch fails closed and nothing is materialized. The TOC
must parse and bind the same `ManifestRoot` as the `.lim` manifest
(`toc.root` is checked against the recomputed root). `--no-toc` skips
writing the TOC sidecar.

### Authentication

- **Bearer token challenge** (`WWW-Authenticate: Bearer realm=...,
  service=..., scope=...`): the realm is queried with `service` and
  `scope`; Basic credentials feed the token endpoint when present; the
  returned `token` / `access_token` is cached and sent as
  `Authorization: Bearer …` for the rest of the invocation.
- **Basic challenge**: `Authorization: Basic base64(user:pass)`.
- **Credentials** (never accepted on the command line, never printed):
  - `LIMNI_REGISTRY_USERNAME` + `LIMNI_REGISTRY_PASSWORD`
  - `LIMNI_REGISTRY_TOKEN` (static bearer token; no token-endpoint call)
  - `~/.docker/config.json` (`$DOCKER_CONFIG/config.json`) `auths.<host>`
    entry: `auth` (base64 `user:password`) or `identitytoken`.
- **AWS SigV4** (opt-in, `s3-auth` feature): set `LIMNI_REGISTRY_SIGV4=1`
  with `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (optional
  `AWS_SESSION_TOKEN`) and a region (`LIMNI_REGISTRY_SIGV4_REGION`,
  `AWS_REGION`, or `AWS_DEFAULT_REGION`); `LIMNI_REGISTRY_SIGV4_SERVICE`
  overrides the default service `s3`. Every request is signed with
  `AWS4-HMAC-SHA256` (canonical request target per SigV4 rules);
  cross-origin redirects (presigned targets) are followed without
  re-signing. Without the `s3-auth` feature `LIMNI_REGISTRY_SIGV4` is
  refused at startup with the feature name.

### Retry

Transport errors and HTTP 429/5xx are retried up to `--retries`
(default 4 attempts) with a bounded exponential backoff (20 ms doubling,
capped at 500 ms). Redirects (`Location`) are followed up to four hops.

## Fail-closed rules

- **Digest + size verification everywhere.** Blobs pulled from a
  registry or read from a layout are checked against the descriptor's
  `digest` (SHA-256) and `size` before use. A `Docker-Content-Digest`
  response header that disagrees with the body fails closed; a manifest
  requested by digest must hash to that digest. Registry uploads and
  layout writes also verify the bytes against the descriptor they build.
- **Subject binding.** A TOC referrer manifest must have `subject` equal
  to the pulled `.lim` manifest digest, `artifactType` and TOC layer
  media type `application/vnd.limnifs.toc.v1+json`, exactly one TOC
  layer, and an index descriptor size matching the fetched manifest.
  A referrer whose subject is another manifest fails closed.
- **Root binding.** `parse_toc_for_manifest` requires the TOC's `root`
  to equal the `ManifestRoot` recomputed from the `.lim` manifest; the
  `.lim` manifest's `org.limnifs.root` annotation must agree with the
  recomputed root too.
- **Window verification.** Every TOC drop window a reader fetches is
  decoded and `BLAKE3(plaintext)` must equal the drop's `DropId` before
  any byte is returned — the same check as `limnifs_core::toc::read_file`
  and `read_file_via_locator`. A tampered slab byte, range, codec id, or
  drop id fails closed.
- **Names are flat.** Sidecar/title names from an untrusted artifact are
  validated as flat file names (no `/`, `\`, `..`, NUL, or control
  characters) before anything is written, so a pull can never escape
  `--dest`.
- **Layer consistency.** The artifact's layer names must match the
  `.lim` manifest's slab sidecars (and external metadata sidecar, when
  present) exactly; unknown layer media types, duplicate names, a
  missing sidecar, or an unexpected metadata layer are refused.
- **Size caps.** Descriptor-declared blob sizes above `--max-blob-bytes`
  (default 128 MiB) fail before network I/O; response bodies are bounded
  by the same cap; manifests and indexes by 4 MiB; issuer/error bodies
  by the shared HTTP limits (64 KiB header block, 64 KiB error body).
- **Config descriptor.** Only the OCI empty config descriptor is
  accepted on a `.lim` artifact manifest.

## Lazy reads over OCI

The TOC remains the lazy-pull index: a client calls
`RegistryClient::pull_toc` (OCI manifest + `.lim` manifest + TOC blob, no
slab blobs), then for the file it wants fetches only the covering drop
windows from the slab blob. Over a registry,
`RegistryClient::get_blob_range` issues
`GET /v2/<name>/blobs/<digest>` with `Range: bytes=<offset>-<end>`:

- `206 Partial Content`: returned bytes must not exceed the requested
  length;
- `200 OK` (registry ignoring `Range`): sliced in memory under the blob
  size cap;
- `416 Range Not Satisfiable`: empty (offset past EOF).

Every returned window is verified by the TOC reader against its
`DropId` (plaintext BLAKE3) before use, so a registry that serves range
bytes cannot forge content. Registries are not required to support
`Range` on blob `GET`; when one does not, the full blob is fetched and
sliced locally (still verified). `limni pull` is the eager path: it
downloads every blob, verifies it, and writes the image + TOC sidecar.

## Compatibility and conversion

- **No OCI image conversion.** A `.lim` artifact is not a container
  rootfs layer; it has no image config and is not a tar. `.lim` keeps
  its own media type so a LimniFS reader can verify every `DropId`
  structurally.
- **zstd:chunked / eStargz.** Those formats wrap *tar* layers. `.lim`
  does not emit them: the conversion path is the existing OCI tar
  projection (`limni export-oci image.lim <layout>` → plain
  `application/vnd.oci.image.layer.v1.tar` layer, or `limni tar`) handed
  to the zstd:chunked tooling (e.g. containers/image's zstd:chunked
  compression used by Buildah/Podman) or an eStargz converter
  (`stargzify` / `ctr-remote optimize`). Those converters require
  tar-split/TOC metadata and re-write the layer; the `.lim` artifact
  path avoids that conversion and is the recommended distribution
  format for LimniFS-native readers.
- **Kubernetes Image Volumes (KEP-4639) / ModelPack.** A consumer that
  can pull an OCI artifact read-only (manifest + blobs by digest) can
  consume a `.lim` artifact directly: select the manifest whose
  `artifactType` is `application/vnd.limnifs.image.v1+lim`, fetch its
  layers by media type (`.lim` manifest, slab blobs, metadata blob),
  write each blob under its `org.opencontainers.image.title` name into
  the volume, and mount the `.lim` manifest read-only (a LimniFS FUSE
  mount or `limni extract`). The optional TOC referrer
  (`application/vnd.limnifs.toc.v1+json`) lets such a consumer fetch a
  single file's covering drop ranges instead of the whole artifact.
  LimniFS does not require a container image config, so no
  Kubernetes-specific image-config fields are emitted.

## Library API (`limnifs_core::oci`)

Offline (always compiled, no network, no new dependencies — serde +
sha2):

| Item | Purpose |
|---|---|
| `build_lim_artifact(&LimArtifactInput)` | Build the OCI image manifest + layer blobs for a `.lim` image (deterministic manifest JSON/digest; annotations for root and TOC digest). |
| `build_toc_artifact(toc_json, subject, root, name)` | Build the OCI 1.1 referrer manifest (`artifactType` = TOC media type, `subject` = the `.lim` manifest descriptor). |
| `lim_manifest_expectations(manifest)` | Recompute the root and name the slab / external metadata sidecars the artifact must carry. |
| `parse_toc_for_manifest(toc_json, manifest)` | Parse a TOC and verify its `root` binds the manifest. |
| `verify_blob(bytes, digest, size)` | SHA-256 + size check against a descriptor. |
| `write_oci_layout(dir, &lim, Option<&TocArtifact>, ref_name)` | Write `oci-layout`, `index.json`, `blobs/sha256/` (verified). |
| `read_oci_layout(dir) -> LayoutContents` | Read back a `.lim` layout with its TOC (referrer → annotation); every blob verified. |
| `materialize_lim_artifact(dest, &lim, Option<&TocAttachment>)` | Write the `.lim` manifest, slabs, metadata and TOC sidecar (flat-name validation). |

Network (`http` feature; `https://` under `http-tls`; SigV4 under `s3-auth`):

| Item | Purpose |
|---|---|
| `registry::parse_reference(input, plain_http)` | Parse `[scheme://]host[:port]/repository[:tag|@digest]` (validated before network I/O). |
| `registry::RegistryClient::{new, with_locator, with_sigv4}` | Build a client (default webpki roots, private CA via `with_locator`, optional SigV4 signer). |
| `RegistryClient::{push, pull}` | Push/pull a `.lim` artifact + TOC referrer (`PushReport`, `PullResult`). |
| `RegistryClient::push_attestation` | Attach an attestation bundle (e.g. a Sigstore provenance bundle) as an OCI 1.1 referrer of an already-pushed image manifest: bundle blob + empty config blob + referrer manifest by digest, referrers API check with `sha256-<hex>` fallback tag index (`AttestationReport`). |
| `RegistryClient::pull_toc` | Lazy header pull (`LazyArtifact`): verified OCI image manifest + `.lim` manifest expectations + layer descriptors + TOC attachment, **no slab blobs** downloaded. |
| `RegistryClient::{blob_exists, get_blob, get_blob_range, referrers}` | Individual distribution operations. |
| `registry::{RegistryConfig, RegistryAuth}` | Size caps, retry attempts/backoff, mount source, credentials. |

## Feature gating

`limnifs_core::oci` (artifacts, referrer, layout) compiles in every
build and performs no I/O beyond reading/writing local layout files
when called. The registry client (`limnifs_core::oci::registry`) is
behind the `http` feature; `https://` registries additionally need
`http-tls` (rustls + aws-lc-rs + webpki-roots); SigV4 signing needs
`s3-auth`. Default builds stay air-gapped: `limni push` and a registry
`limni pull` in a build without `http` fail with a message naming the
feature; `limni pull oci-layout:<DIR>` and `limni toc --oci-artifact
--layout` work without it.

## Limits

- **One image.** The TOC indexes one image's own slabs; `limni push` on
  a layered image (drops referenced from a base) fails at TOC build time
  (see [lazy-pull-toc.md](lazy-pull-toc.md#limits)).
- **Blobs are buffered in memory.** Push/pull read one blob at a time
  under the `--max-blob-bytes` cap (128 MiB default); there is no
  streaming upload or resumable chunked upload.
- **Referrers discovery** uses the referrers API, then the `sha256-<hex>`
  fallback tag, then the manifest annotation. On push, the fallback tag
  index is written whenever the referrers API does not list the TOC
  referrer; an attestation attached with `--with-attestation` is
  appended to the same fallback tag index (the index keeps every
  referrer descriptor of the subject manifest).
- **Registry blob `Range` support is optional.** A lazy reader falls
  back to fetching the full blob (bounded by the blob cap) when a
  registry answers `200` instead of `206`.
- **The TOC is advisory to the root.** Every window is verified against
  its `DropId`, and the TOC's `root` is checked against the manifest
  root on pull/layout read; the TOC itself is not signed (like an
  eStargz TOC annotation).
