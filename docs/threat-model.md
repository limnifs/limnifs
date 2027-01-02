# LimniFS threat model

**Status:** first version, 2027-01-01 (#667, W13). Covers LimniFS 0.4.15
(`origin/main` at `90337b2`, workspace crates in this repository). This is
an engineering document, not an external audit: the third-party audit is
tracked separately in
[#491](https://github.com/limnifs/limnifs/issues/491) and its auditor
package is [`docs/security-audit-scope.md`](security-audit-scope.md).
Companion documents: [`SECURITY.md`](../SECURITY.md) (reporting and fuzz
triage), [`docs/cve-review-2027.md`](cve-review-2027.md) (2027 codec
advisory review), [`docs/landscape-2027.md`](landscape-2027.md) §3.6 /
§5 W13.

## 1. System model

LimniFS is a content-addressed, compressed, immutable filesystem image
format: one `.lim` manifest plus content-named slab sidecars (and optional
metadata sidecars, `.limsig` signatures, `.lkey` key envelopes, vault
directories). Drop identity is `BLAKE3(plaintext)`; codec, encryption and
erasure coding are representations, never identity. The `ManifestRoot` is
`BLAKE3("limnifs/v1" || ten 32-byte section hashes)`.

Two roles touch untrusted bytes:

- **Reader path** (`limnifs-core::read::ImageReader`, `limni` CLI,
  `limnifs-reader`, `limnifs-wasm`, vault reads): parses manifests,
  metadata blobs, slabs, seekable containers and codec streams; may fetch
  slab byte ranges over locators (`http(s)://`, `s3://`, `ipfs://`,
  `file:`, custom `PositionedReader`).
- **Writer path** (`limnifs-write`, `limni limn`, layer/RW/stream writers):
  reads a local source tree or an imported tar/EROFS tree. The source tree
  is trusted user input; the writer still parses image-like data (e.g.
  layered bases, dictionary sections, precomp inputs) through the same
  codec and manifest parsers.

Full data-flow and parser inventory: [`docs/security-audit-scope.md`](security-audit-scope.md)
§2–§5.

## 2. Assets

| Asset | Why it matters | Primary controls |
|---|---|---|
| **Drop plaintext integrity** | Content addressing: a drop must decode to bytes whose `BLAKE3` is its `DropId`. Silent substitution or corruption breaks the core promise. | DropId = BLAKE3(plaintext); `verify` / `verify --deep` / `check` / vault scrub re-hash; LMSK v2 per-frame BLAKE3 commitments on checked paths; fail-closed decode. Ordinary reads do **not** re-hash (F-14, accepted). |
| **Manifest authenticity / root** | The `ManifestRoot` binds all sections (header, flags, metadata reference, slab index, EC, DMS, history, delta linkage) and one signature can cover the whole image. | `verify::manifest_root` recomputation; `.limsig` (Ed25519 / ML-DSA-65/87) auto-detects scheme and fails closed on mismatch; embedded signer key means the **caller** supplies the trust policy (key pinning). |
| **Confidentiality of sealed/vault data** | Vault drops, `.lkey` envelopes, encrypted payloads and key-wrap envelopes protect data at rest / in transit across recipients. | XChaCha20-Poly1305 AEAD (default wired path); AES-256-GCM / OCB3 in `aead_ops`; key wrap v1 X25519+HKDF and v2 hybrid ML-KEM-768+X25519; AEAD tags fail closed. |
| **Secret material** | Master keys, per-drop secrets, signing keys, hybrid KEM secrets. | `Debug` redaction; `ExternalKeyHandle` for platform stores; process-memory only (no `zeroize`/`mlock`, see §8). |
| **Reader availability (CPU / memory / disk)** | A crafted image, slab, metadata blob, seekable container or codec stream must not panic, loop forever, allocate unboundedly, or exhaust disk during extract. | Bounded parsers (checked cursor, pre-allocation foot-checks, ceilings), codec panic containment (`codec_call`), zstd/FSE hardening, HTTP response caps, `RemoteFetchBudget`; 18 fuzz targets + 235 conformance vectors. |
| **Host filesystem during extract** | Extract must not write outside the destination or follow attacker-controlled symlinks; metadata restore must not elevate. | `live_tree::validate_tree_name` (one component, no `.`/`..`/separators/NUL), no symlink path components in the tree construction, `openat` with `O_CLOEXEC`; symlink/`O_NOFOLLOW` caveat recorded F-15. |
| **Locator/network trust boundary** | A manifest can direct the reader at arbitrary hosts (SSRF surface) and a malicious server controls returned bytes. | Manifest-only mode is opt-in; `file:` flat-name-only; HTTP response caps; URI control-character rejection; budgets; `http-tls` opt-in with rustls/aws-lc-rs/webpki-roots. No host allowlist (inherent). |
| **Supply chain / build** | A compromised dependency or release artifact compromises every image. | Pure Rust by default (no C toolchain), `cargo deny` license boundary, MSRV gate, release SBOM/license scan, reproducible writer, 2027 codec-advisory review. |

## 3. Attacker levels

"Attacker level" = the capabilities assumed for the attacker in this
document. Levels are additive: every higher level also has the lower ones.

| Level | Attacker | Controls | Capabilities / goals |
|---|---|---|---|
| **A1** | **Malicious image author** (or anyone who can hand the user a `.lim` + slabs) | Full control of manifest bytes, metadata blob, slab headers/records, drop windows, seekable containers, dictionary section v2/v3, codec/transform streams (including 0.4 precomp/ML/text/XML/shuffle transforms and brotli-lw), optional EC/signature sidecars. | Crash the reader (panic), hang it (CPU DoS), OOM it (allocation blow-up), burst disk via decompression ratio, escape the extract directory, forge an unsigned image (only if verification is skipped/not used), trick verification into accepting wrong bytes. |
| **A2** | **Malicious locator / network attacker** | Controls what an `http://`, `s3://`, `ipfs://` or custom locator returns for a requested slab range; may redirect, send oversized headers/bodies, wrong lengths, chunked/EIO streams, and can observe request URLs. | The A1 goals plus resource exhaustion through responses, request smuggling (CR/LF in manifest URIs — rejected), metadata disclosure via request URL/host, or serving inconsistent bytes across range reads. `https://` requires the opt-in `http-tls` feature; plain `http://` is integrity-unprotected (content addressing is the check). |
| **A3** | **Malicious manifest/locator (SSRF)** | Chooses locator URIs in a manifest that a reader opens in manifest-only or remote mode. | Reach internal hosts/ports via `http://`/`s3://`/`ipfs://`/custom locators (SSRF is inherent; budgeted but not host-allowlisted); `file:` cannot escape the image directory. |
| **A4** | **Compromised signing key** | Holds a valid Ed25519 or ML-DSA private key whose public key the victim trusts over the image. | Sign arbitrary `ManifestRoot`s that verify as authentic under the trusted key. Mitigation is key custody (`ExternalKeyHandle`, platform keystores) and key-trust policy; `.limsig` embeds the public key, so **signature validity alone is not identity** — callers must pin keys (`verify-sig --pubkey`, `--verify-key`). No revocation/rotation mechanism in-band. |
| **A5** | **Hostile registry / distribution channel** | Controls OCI registry / artifact store / download mirror serving an image or layer; may tag-switch, withhold, or serve wrong bytes. | The A1/A2 goals plus supply-chain substitution. Controls: digest addressed blobs, explicit `verify`/`verify-sig` and `--verify-key` before extract, content-addressed layers; provenance (Sigstore/in-toto/OCI referrers) is the separate W7 item (#661) and not yet completed. |
| **A6** | **Local hostile process / environment** | Can modify files concurrently, inspect process memory, race extract. | SIGBUS via external truncation of mmap'd slabs (documented, F-15); read process memory / keys (no `mlock`/zeroize); race extraction (mitigated by validated names and `openat`; `O_NOFOLLOW` caveat F-15). |

## 4. Trust boundaries and attacker-controlled inputs

| Boundary | Untrusted input | Trusted-side code | Notes |
|---|---|---|---|
| Image file bytes | `.lim` manifest, metadata blob, slab sidecars, EC shards | `limnifs-core/src/{header,feature_flags,metadata_reference,metadata,slab,drop_record,slab_reader,slab_index,ec_params,dms_policy,history,delta_linkage,profile_descriptor,dictionary_section,slab_hints,vault}.rs`, `verify.rs` | Every section parser is fail-closed; wire lengths are pre-checked against remaining bytes before allocation. |
| Codec / transform streams | Drop window bytes (compressed with any registered codec id, 44 ids), LMSK frames, metadata-reference v2 payload | `limnifs-core/src/codec/*` (44 codecs/transforms incl. precomp-deflate `PCD1`/`PCD2`, precomp-jpeg `PCJ1`/`PCJ2`/`PCJ3`, ml-xform `MLF1`, shuffle+xz, text/xform, brotli-lw), `seekable.rs` | Registry dispatch fails closed on unknown codec ids; `codec_call` converts a decoder panic into `Corrupt`; `expected_len` must match exactly. |
| Remote HTTP responses | Range response bytes/headers | `http_locator.rs`, `fetch.rs`, `paged_slab.rs`, `remote_cache.rs` | Bounded headers/body/chunk sizes, `206` body ≤ requested range, `RemoteFetchBudget` (per-request 64 MiB, lifetime 1 GiB default). |
| HTTP server requests (`limni serve`) | Request line/headers/body, `/cas` paths, bearer tokens | `limni/src/webdav.rs`, `limni/src/cas.rs`, `limnifs-core/src/cas.rs` | WebDAV read-only (405 on mutations); `/cas/<algo>/<64-hex>` parsed strictly (no traversal, no percent-decoding); PUT digest verified before rename; per-entry ceiling + quota; bounded header/body drains; optional bearer token; loopback default; one connection per request with 20 s timeouts. |
| Locator URIs | Manifest-supplied URIs | `locator.rs`, `http_locator.rs`, `s3_locator.rs`, `ipfs_locator.rs`, custom locator trait | RFC 3986 scheme grammar; control bytes/authority space rejected; `file:` flat-name join only (CWE-22 gate). Host allowlisting is caller policy (not built in). |
| Encrypted blobs / envelopes | Sealed drops, `.lkey`, `.limsig`, metadata v3 external-key formats | `vault_crypto.rs`, `key_wrap.rs`, `key_wrap_pq.rs`, `signing.rs`, `external_key.rs`, `aead_ops.rs` | Magic/version/length/UTF-8 validated before use; AEAD tags and signature schemes fail closed; wrong key length/scheme → error. |
| Local vault state | `<vault>/` checkpoint + WAL | `vault.rs` | Treated as untrusted bytes; counted allocations have minimum-width guards. |
| Dictionary / warm-start prefix sections | Manifest trailer entries, `dict_id` in drop records | `dictionary_section.rs`, codec `zstd_dict`, `decompress_with_prefix` | ≤ 255 entries, dictionary ≤ 1 MiB each, prefix view cache ≤ 128 MiB, chain depth ≤ 64; seekable drops cannot combine with a dictionary. |
| CLI arguments / config / extract names | paths, TOML config, manifest tree names | `limni/src/*.rs`, `categorization_policy.rs`, `live_tree.rs` | Tree names constrained to one filesystem component; local config is the caller's trust domain. |
| Unsafe boundaries | mmap, libc metadata syscalls | listed in audit-scope §7 | Workspace `unsafe_code = "deny"`; each `#[allow(unsafe_code)]` has a SAFETY argument. |

## 5. Fail-closed guarantees

Verified by inspection, conformance negative vectors and the fuzz corpus
(audit-scope §4–§5, §8):

- **Unknown or inconsistent wire data is rejected, never guessed.** Unknown
  versions (header/slab/LMSK/metadata), unknown required feature flags,
  reserved/duplicate flag ids, non-zero reserved bytes, unsorted/duplicate
  directory names, unknown file/entry types, unknown codec/AEAD/EC ids,
  malformed locator schemes → `UnsupportedFeature` / `Corrupt`.
- **Length prefixes are checked before allocation.** `ManifestCursor`
  checked-add + bounds check; count × minimum-width pre-checks before
  `Vec::with_capacity` in metadata/xattr/slice/dir-node/locator/history/
  slab-index parsers (F-01, F-02, F-09 fixed in the internal pre-audit);
  decoder preallocations capped at `MAX_DECOMPRESS_PREALLOC_BYTES`
  (128 MiB).
- **Wire ceilings.** Slab ≤ 64 MiB default, drop plaintext ≤ 128 MiB
  default, inline metadata ≤ 1 MiB on-wire, locator URI ≤ 4 KiB,
  dictionary ≤ 1 MiB / 255 entries, LMSK frame count/lengths must sum to
  the container, EC k/m ≤ 255 and k+m ≤ 256; envelope and `.limsig`
  parsers validate magic, version, lengths and UTF-8 before use
  (including the v3 external-key metadata formats).
- **Decoder outcome must match the record.** Codec decompression must
  produce exactly the drop record's `plaintext_len`; seekable container
  `total_uncomp` must equal it; a truncated or trailing-byte stream is
  `Corrupt`.
- **Crypto fails closed.** AEAD tag mismatch or wrong key/nonce length →
  error, never partial plaintext; key-wrap envelope versions/magics/KEM
  lengths validated; signature scheme/key/root mismatch → verification
  failure; OCB3 input-size guard (`MAX_INPUT_BYTES`).
- **Panics are contained at the codec registry** (`codec_call` catch_unwind
  → `Corrupt`), and the direct-call fuzz harness (`codec_decode`) asserts
  decoders do not panic in the first place — a panic is a fuzz failure that
  must be fixed at the root cause.
- **Path safety on extract**: entry names must be one filesystem component
  (no separators, `.`/`..`, NUL); hardlinks and unix metadata applied last.
- **Signatures are explicit.** `verify`, `verify --deep`, `check`,
  `verify-sig` and vault scrub verify identity; `cat`/`extract`/`mount`
  trust decoding unless the caller supplies `--verify-key` (F-14).

## 6. Remote-read trust model

- **Off by default.** Default builds are air-gapped: `http` (HTTP/S3/IPFS
  locators) and `http-tls` (rustls + aws-lc-rs + webpki-roots for
  `https://`) are opt-in features. `file:` reads stay inside the image
  directory (flat sidecar names only).
- **Manifest-controlled destinations.** A manifest chooses locator URIs;
  a reader in manifest-only/remote mode will contact them. This SSRF
  surface is inherent to network-first images: there is no built-in host
  allowlist; callers must run untrusted images with a policy locator or in
  local-only mode.
- **Remote bytes are untrusted.** Server responses are bounded: header
  lines 16 KiB, header block 64 KiB, body 64 MiB (`MAX_RESPONSE_BODY_BYTES`,
  raisable via `with_max_response_bytes`), `206` body ≤ requested range,
  error bodies 64 KiB, chunk sizes and EOF accumulation limited, chunked/
  Content-Length parse failures are errors. `RemoteFetchBudget` bounds what
  is requested and charged (per-request 64 MiB, lifetime 1 GiB default).
  Locator URIs with control characters are rejected; path spaces are
  percent-encoded.
- **Integrity check placement.** Remote reads decode container structure
  and codecs; they do **not** re-hash every drop by default. Integrity is
  established by `verify --deep` (re-hashes all drop plaintexts against
  `DropId`), `verify-sig --pubkey` (root signature), and v2 LMSK per-frame
  BLAKE3 commitments on checked paths. `https://` provides transport
  confidentiality/authenticity only when `http-tls` is enabled; plain
  `http://` is a transport the attacker can read and alter, so remote
  bytes must be verified before they are trusted.
- **Paged/remote slab contract.** `PositionedReader` implementations are
  deterministic and never return more bytes than requested (bounded
  wrapper `BoundedPositionedReader`); `PagedSlab` parses the record table
  with checked sums. `remote_read` fuzz target covers this path.
- **Caching.** Decoded drops/frames and parsed seekable footers live in
  bounded SIEVE caches (frame-cache byte budget default 32 MiB, footer
  cache byte-bounded since F-08).

### Local serving surfaces (`limni serve`, `--cas`)

`limni serve` is a local HTTP server, not a network client: it adds no
egress and no dependency, and default builds stay air-gapped apart from
the listener. Two surfaces share the listener:

- **WebDAV (read-only).** Unauthenticated, loopback (`127.0.0.1:8080`)
  by default; binding another address exposes the image to anyone who
  can reach it. Every mutating method is refused (405). Path targets
  are percent-decoded into validated single components with `..`
  rejected (`webdav.rs`).
- **Content-addressed cache endpoint (`--cas <DIR>`).** Accepts `PUT`
  on `/cas/<algo>/<64-hex>` (`blake3` or `sha256`), `GET`/`HEAD` (with
  single-range `GET`) and `OPTIONS`. Controls:
  - the only filesystem names derived from a request are `<algo>`
    (`blake3`/`sha256` literal match) and the 64-hex digest (`[0-9a-f]`
    only); every other `/cas` target is 400 — no traversal, no
    percent-decoding, no caller text reaches the path;
  - a `PUT` hashes the uploaded body and rejects `digest(body) != key`
    (400) before the entry becomes visible; entries are written to a
    per-process temp file and renamed atomically; readers never see a
    partial entry;
  - `Content-Length` is required (411) and bounded by `--cas-max-mb`
    (413) before the body is read; a refused body is drained up to
    16 MiB then the connection closes; the total store is bounded by
    `--cas-quota-mb` with LRU eviction; uploads stream to disk (never
    buffered in memory);
  - an optional bearer token (`--cas-token`) is required on every
    `/cas` request (401 + `WWW-Authenticate`), compared in constant
    time; without a token the endpoint is open to anyone who can reach
    the listener, and `serve` prints a warning when bound beyond
    loopback without one;
  - the server speaks plain HTTP; for remote access front it with a
    TLS-terminating proxy (`http-tls` is the client-side read feature,
    not a server feature). The token is passed as a CLI argument
    (visible in the process list) — run under a restricted supervisor;
  - clients must verify downloaded bytes against the digest they asked
    for (content addressing is the end-to-end integrity check; the
    server's PUT-side verification keeps an honest store consistent).

## 7. Cryptographic stack

All primitives are pure Rust; the optional `http-tls` feature is the only
build that pulls C/asm (aws-lc-rs). Full inventory: audit-scope §6.

| Purpose | Primitive | Implementation |
|---|---|---|
| AEAD (wired default) | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) | `chacha20poly1305` 0.11 |
| AEAD registry | XChaCha20-Poly1305, AES-256-GCM, AES-256-OCB3 | `aead_ops.rs`, `aes-gcm` 0.11, `limnifs-ocb3` (`aes` 0.9 / `cipher` 0.5) |
| Key wrap v1 | X25519 + HKDF-SHA256 (local RFC 5869) + XChaCha20-Poly1305 | `x25519-dalek`, `hkdf.rs`/`hmac.rs` over `sha2` 0.11 |
| Key wrap v2 (hybrid) | ML-KEM-768 + X25519 + SHA3-256 combiner + HKDF + XChaCha20-Poly1305 | `fips203` 0.5, `sha3` 0.10, `x25519-dalek` |
| Manifest signing | Ed25519; ML-DSA-65 / ML-DSA-87 (FIPS 204) | `ed25519-dalek` 3.0; `fips204` 0.5.2 |
| Secret sharing | Shamir over GF(2^8) | in-tree `shamir.rs`, `gf256.rs` |
| Erasure coding | Reed-Solomon over GF(2^8) | in-tree `reed_solomon.rs`, `erasure.rs` |
| Identity / hashing | BLAKE3 (256-bit) | `blake3` 1.8.9 |
| TLS (opt-in) | TLS 1.3/1.2 | rustls 0.23.49 + aws-lc-rs 1.20 + webpki-roots 1.0.12 |
| CSPRNG | OS CSPRNG | `getrandom` 0.4.3 |

Notes and limits:

- **Signing keys are not pinned by the format.** `.limsig` embeds the
  signer public key (and ML-DSA scheme id); validation is
  `verify-sig --pubkey` / `extract --verify-key` against a caller-supplied
  key. Ed25519 signs the 32-byte `ManifestRoot` (not the whole manifest);
  the root commits to all sections via the Merkle construction. ML-DSA
  uses the deterministic FIPS 204 variant (`rnd = 0^32`, empty context).
- **Nonce discipline.** Vault drop sealing derives a unique
  `(key, nonce)` per `(master, drop_id)`; key wrap uses a fresh ephemeral
  key per wrap and distinct HKDF salts for v1/v2; `aead_ops`/`crypto`
  callers pass explicit nonces (reusing a nonce under the same key with a
  different plaintext is the caller's responsibility).
- **Secret hygiene residual**: no `zeroize`/`mlock`/`mprotect` in the
  dependency tree; master keys and decoded plaintext are not zeroized on
  drop; Shamir/GF(2^8) arithmetic is not constant-time; OCB3 tag compare
  is constant-time. Prefer `ExternalKeyHandle` for long-lived keys.
- **OCB3** is not on a product data path (public crate + `aead_ops` only);
  its known-answer-vector gap is F-13.
- `limnifs-ocb3` and `aead_ops` enforce the 256 MiB OCB3 input ceiling
  (F-11).

## 8. Unsafe-code surface

Workspace lints set `unsafe_code = "deny"` and member crates opt in;
`limnifs-ocb3`/`limnifs-core`/`limnifs-conformance` are
`#![forbid(unsafe_code)]`. The complete site-by-site inventory with SAFETY
arguments and invariants to check is
[`docs/security-audit-scope.md`](security-audit-scope.md) §7. In summary:

- read-only mmap of slabs/sources and `madvise` (SIGBUS hazard if the file
  is externally truncated — F-15);
- `libc` metadata syscalls (`openat`, `fgetattrlist`, `lgetxattr`,
  `ioctl`, ACL/ADS capture/restore), `umask` swap before worker threads;
- the **`transform_csv` (`0x25`) raw-pointer fast paths** — the largest
  unsafe surface, reachable from an untrusted drop window; their safety
  rests on the row-layout pre-pass in the same module (positions and row
  lengths summed from validated cell lengths, chunk allocated to that
  exact length), and on `room`/monotonic dictionary metadata;
- test-only and bench-only sites (not product paths).

## 9. Assurance: conformance, fuzzing, CI

- **Conformance**: 235 declarative manifest vectors (SHA-256 pinned) plus
  drop-record/slab/LMSK v2/crypto/JSON schemas and negative fail-closed
  vectors; independent minimal reader `limnifs-reader`; differential
  harness against the Python reference (`limnifs-py`).
- **Fuzzing** ([`fuzz/README.md`](../fuzz/README.md)): 18 cargo-fuzz targets
  — 17 from #572 covering manifest/slab parsers, LMSK frames, OCB3, key
  wrap, locators and remote paged reads, plus `codec_decode` (#667), a
  decode-only direct-call harness for the 0.4 codecs/transforms
  (precomp-deflate `PCD1`/`PCD2` modes incl. forward mode-2, precomp-jpeg
  `PCJ1`/`PCJ2`/`PCJ3` raw/xz, ml-xform `MLF1`, shuffle+xz, text-xform,
  xml-xform, brotli-lw) with no catch_unwind so a decoder panic is a fuzz
  failure. Valid seeds for these targets (and target-shaped `slab_decode`,
  `lmsk_frames`, `metadata_blob` corpora) are committed under
  `fuzz/seeds/` and regenerated by
  `limnifs-conformance --example dump_fuzz_seeds`; `lmsk_frames` now also
  covers the 0.4 transform codec ids (a seekable-flagged malicious record
  may name any codec id). Nightly CI runs all targets.
- **CI gates**: cargo-deny license scan, MSRV 1.85 matrix, fmt/clippy/
  tests/release-config build, semver checks, Windows native x86_64+arm64,
  WASM native + wasm32, no-shims gate, E2E smoke, perf gates, differential
  and cross-version gates.
- **2027 dependency review**: [`docs/cve-review-2027.md`](cve-review-2027.md)
  (zstd 1.6 / CVE-2026-124851, Brotli 1.2.1, 7-Zip 26; in-tree zstd FSE
  hang fixed; `omnizip` bumped to 0.21.162 for the upstream zstd
  hardening and the fuzz-found XZ block-header overflow).

## 10. Residual risks and open items

| Item | Status | Reference |
|---|---|---|
| Metadata-reference v2 inline `uncompressed_len` unbounded (≤ 4 GiB) — a small compressed blob can demand multi-GiB decode | Open — owner/spec decision | audit-scope F-12 |
| Codec expansion bounds: decoders allocate from stream content before the final `expected_len` check | Open — audit follow-up | audit-scope F-18 |
| Ordinary read paths do not re-hash drops or verify the manifest root (by design; explicit verify operations exist) | Accepted / document | audit-scope F-14 |
| mmap-backed slabs assume no concurrent truncation (SIGBUS); extract uses `openat` without `O_NOFOLLOW` relying on validated component names | Accepted — auditor to review | audit-scope F-15 |
| External metadata sidecars have no size ceiling (issue #191) | Accepted — caller's bound | audit-scope F-16 |
| `vault_id` uses time/pid/counter (identifier only, no key derivation) | Accepted | audit-scope F-17 |
| OCB3 has no independent RFC 7253 KAT vectors (not on a product data path) | Open — before 1.0 | audit-scope F-13 |
| Secrets in process memory: no zeroize/mlock; Shamir not constant-time | Accepted residual | audit-scope §6 |
| Compromised signing key / unpinned `.limsig` trust: format embeds signer key; caller must pin keys or use `--verify-key`; no in-band revocation | Accepted residual + caller policy | §3 A4 |
| Hostile registry / distribution channel: provenance (Sigstore/in-toto/OCI referrers) not yet shipped | Separate W7 item | #661 |
| Manifest-controlled locator URIs can reach arbitrary hosts (SSRF inherent to network-first images; no host allowlist) | Accepted residual — caller policy | §6 |
| Third-party external audit of the whole surface | Not yet engaged — owner process item | [#491](https://github.com/limnifs/limnifs/issues/491), audit-scope §11 |

## 11. Review and maintenance

This threat model is updated when a new parser, codec, transform,
cryptographic primitive, network transport or trust boundary lands, and
whenever an open finding in §10 is closed. Fuzz crash triage follows
[`SECURITY.md`](../SECURITY.md); a crash that is a security issue stays
private until a release with the fix is published. Dependency advisory
reviews are recorded in [`docs/cve-review-2027.md`](cve-review-2027.md)
and referenced from `SECURITY.md`.
