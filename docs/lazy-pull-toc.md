# Lazy-pull TOC

`limnifs_core::toc` and `limni toc` emit a **lazy-pull table of
contents**: a small JSON sidecar that names, for every slice-backed
regular file, exactly which compressed slab byte ranges a client must
fetch to reconstruct it — the index an OCI snapshotter (eStargz,
zstd:chunked) would use to pull a container layer file by file (#561).

The manifest-only reader (`ImageReader::open_manifest_only`, see
[read-api.md](read-api.md)) already reads a manifest-only image over
HTTP range requests, but it fetches the slab header and drop-record
table pages when opening, then page-rounded drop windows. A TOC adds a
direct `path → (slab sidecar, offset, length)` index: the client
fetches only the covering drop windows — no record tables, no page
rounding — and can skip the metadata blob entirely.

## What the TOC binds

The TOC is a JSON object (`format: "limnifs-toc-v1"`):

| Field | Meaning |
|---|---|
| `format` | `limnifs-toc-v1`. |
| `root` | The image's `ManifestRoot` (64-char hex) — a client that knows the root checks it. |
| `slabs` | Slab sidecar names in slab-ordinal order (`{ "name": "slab-0-…bin" }`); a client fetches `<slab-uri-prefix>/<name>` or `<slab-uri-prefix><name>` when the prefix ends with `/` or `:`. |
| `drops` | Drop table: `{ drop_id (b3:<base32>), slab (index into slabs), offset (absolute byte offset of the stored window in the slab file), length, codec, flags, plaintext_len, aead }`. Only drops referenced by at least one file are listed. |
| `files` | Regular files in tree-walk order: `{ path (canonical, leading /), size, inline (true for files stored in the metadata blob — no slab ranges), slices: [{ file_byte_start, file_byte_end, drop (index into drops), drop_byte_start, drop_byte_len }] }`. |

Every fetched drop window is **verified before use**: it is decoded by
its codec (or the seekable LMSK decoder when `flags` carries
`DROP_FLAG_SEEKABLE`) and `BLAKE3(plaintext)` must equal the drop's
`DropId` — the same content identity the manifest commits. A tampered
slab byte, range, codec id, or drop id fails closed. Sealed (`aead !=
0`) drops are refused: the TOC reader has no key.

## CLI

```console
$ limni toc image.lim --out toc.json
wrote TOC for 4434 files, 3241 drops over 1 slabs to toc.json (root 4788…)

$ limni toc image.lim            # JSON on stdout
```

The TOC is compact JSON (single line). Inline files are listed with
`inline: true` and no slices — the TOC reader refuses them; read those
through the image reader (their content lives in the metadata blob).

## Library API (`limnifs_core::toc`)

| Item | Purpose |
|---|---|
| `build_toc(manifest, &blob, root_inode, slabs) -> Toc` | Build the TOC from the manifest bytes, the parsed metadata blob, the root inode, and the slab sidecar bytes in slab-ordinal order. Layer images with slice references to base-image drops are refused (a TOC indexes one image). |
| `Toc::file(path)` / `Toc::to_json()` / `Toc::from_json(&str)` | Lookup and (de)serialize. |
| `read_file(&toc, path, fetch)` | Reconstruct a file; `fetch(&Toc, &TocDrop)` returns one drop's stored window (`drop.length` bytes). Each referenced drop is fetched once per call; every window is decoded and verified against its `DropId` before any byte is returned. |
| `read_file_via_locator(&toc, path, &locator, slab_uri_prefix)` | The same over any `Locator` (`HttpLocator` sends one HTTP Range request per covering drop: exactly `[offset, offset + length)`). |
| `read_file_via_locator_or_image(Some(&toc), …)` / `(None, …)` | With a TOC: the TOC path. **Without a TOC: fallback** — `ImageReader::open_manifest_only` reads the same file through the manifest-only path (record tables + paged drop windows). |

```rust
use limnifs_core::toc::{read_file_via_locator, Toc};
use limnifs_core::http_locator::HttpLocator;

let toc = Toc::from_json(&std::fs::read_to_string("toc.json")?)?;
let locator = HttpLocator::new();
let bytes = read_file_via_locator(&toc, "/usr/bin/python3.12", &locator,
                                  "http://host:8080/slabs")?;
```

## OCI artifact and registry distribution (#659)

The TOC is also published as an **OCI 1.1 referrer artifact** alongside
the `.lim` image:

```console
$ limni toc image.lim --oci-artifact --out toc-artifact.json --toc-out toc.json
$ limni toc image.lim --oci-artifact --layout layout-dir/
$ limni push image.lim registry.example.com/team/app:v1
$ limni pull registry.example.com/team/app:v1 --dest ./image   # writes toc.json
```

- `limni toc --oci-artifact` emits an OCI image manifest with
  `artifactType: application/vnd.limnifs.toc.v1+json` and `subject` =
  the `.lim` image manifest descriptor; `--layout DIR` writes a complete
  OCI image layout holding the `.lim` artifact (manifest + slab blobs)
  and the TOC referrer.
- `limni push` / `limni pull` speak the OCI distribution API (bearer /
  basic auth, blob dedup + cross-repo mount, referrers API with the
  `sha256-<hex>` tag fallback, retry) for the `.lim` media types — no
  OCI image conversion. Every pulled blob is verified against its
  SHA-256 digest and size before use; the TOC's `root` is checked
  against the `.lim` `ManifestRoot`.
- The TOC blob is also named by `org.limnifs.toc.digest` / `.size` /
  `.name` annotations on the `.lim` manifest (the annotation/sidecar
  form), so a reader without referrers support fetches it by digest and
  `limni pull` writes it next to the image as `toc.json`.
- Lazy reads over a registry use `RegistryClient::get_blob_range` (HTTP
  `Range` on `GET /v2/<name>/blobs/<digest>`) for the covering drop
  windows; every fetched window is decoded and verified against its
  `DropId`, so a registry serving range bytes cannot forge content.

Full media types, annotations, fail-closed rules, auth, compatibility
and limits: [docs/oci-lazy-pull.md](oci-lazy-pull.md).

## Measurements

See the scorecard ("Lazy-pull TOC — `limni toc` — 2026-12-28 (#561)"):
on a `balanced` image of the 100 MB `python` corpus (manifest
929,132 B + slab 34,710,406 B, 4,434 files, 3,241 drops, 1 slab), the
compact TOC is 1,264,390 B (3.5% of the image); first-file-read bytes
over HTTP are 1,737,463 B (39 requests) for a 4.3 MB file vs
2,359,296 B through the manifest-only path, and 1,979 B (1 request)
vs 524,288 B for a 5 KB file.

The OCI artifact route is measured in the scorecard section "OCI
lazy-pull — TOC referrer and `.lim` artifacts (2027-01-01, #659)": on
a same-corpus `balanced` image built with the current engine (24.58 MB
image, TOC blob 768,773 B, OCI artifact total 25,355,571 B, +3.14%
overhead), OCI lazy first-read is 6,346,633 B for the 4.3 MB file and
2,861,788 B for a 1.4 MB / a 5 KB file vs 25,355,864 B eager
(marginal after the TOC + manifest blobs are cached: 4,752,926 /
1,268,081 B).

## Limits

- **One image.** TOC ranges index the image's own slabs; layered
  images (drops referenced from a base) are refused at build time.
- **Whole-drop granularity within a solid group.** A file whose slices
  sit in a shared solid-group drop fetches that group's stored window —
  the same decode unit the normal reader uses.
- **No index compression.** The TOC is plain compact JSON; for the
  `python` image it is somewhat larger than the compressed manifest
  (1.26 MB vs 0.93 MB). A client that already holds the manifest pays
  nothing extra; a client with only the root fetches the TOC instead.
- **The TOC is advisory to the root.** A client that knows the
  `ManifestRoot` checks `toc.root` against it; every drop is then
  verified against its `DropId`, but the TOC itself is not Merkle-signed
  (like an eStargz TOC annotation).
- **No encryption/dictionaries.** Sealed drops, dictionary-encoded
  drops and warm-start prefix drops (dictionary section v3) are out of
  scope for the TOC reader.
- **One image in OCI too.** A layered image (drops referenced from a
  base) cannot build a TOC, so `limni push` refuses it at TOC build
  time; the OCI artifact carries one standalone `.lim` image.
