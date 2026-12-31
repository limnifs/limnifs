# The 2027 landscape — file distribution, compression, and where LimniFS stands

**Status:** research memo, 2026-12-31. Written against the v0.4.14 tree
(`origin/main` @ `af210169`).

**Purpose:** establish what leading practice looks like in the 2026–2027
period across the ecosystems LimniFS competes in, state LimniFS's
defensible differentiators with measured numbers, identify the remaining
work to lead that frontier, and lay out a prominence plan.

**Reading the claims.** Repo numbers are **measured** (they cite the
dated section of `docs/benchmark-scorecard.md` or `docs/real-workloads.md`).
External numbers are **reported** and carry the date and link of their
source. Forward-looking statements are marked **(projection)**. Nothing
here is a commitment; the issues linked in §5 own the work.

**Limitations.** This memo was assembled from public web sources and the
repository's own dated measurements; no external toolchain (nydus,
zstd:chunked, SOCI, eStargz, DwarFS 0.16, ZXC) was installed locally to
re-measure, so the competitor claims below are the sources' own reported
numbers. Several 2026 sources are secondary (vendor blogs, summaries);
they are cited with that status where known. Search did not surface fresh
2026 material for `casync`/`desync`; that row is omitted rather than
guessed. All "we lead / we trail" statements are against the strongest
same-class settings documented in the scorecard, not against a
re-run today.

---

## 1. The short version

1. **The 2027 frontier is content-addressed, lazy, verifiable
   distribution.** The OCI ecosystem (SOCI, Nydus, zstd:chunked,
   eStargz, composefs + bootc), the AI-model ecosystem (Hugging Face
   Xet, ModelPack, Kubernetes image volumes), and the backup ecosystem
   (restic/Borg/Kopia) have all independently converged on the same
   shape: content-defined chunks, a small index, ranged reads, and
   cryptographic identity. LimniFS shipped that shape as a *format*
   before any one of them combined it.
2. **LimniFS's defensible differentiators are** (a) representation-
   independent content identity with a Merkle-rooted, signed manifest,
   (b) a format-aware compression pipeline whose typed transforms beat
   general-purpose tools on the data classes it targets, (c) the only
   single format that combines content-addressed layers/vaults,
   bounded random reads, remote locators, and verifiable integrity, and
   (d) a pure-Rust, air-gappable trust stack (post-quantum signatures
   and key wrap, erasure coding, proof-of-replication, selective
   disclosure, cryptographic erasure) with a frozen v1 format and
   conformance vectors. Measured evidence is in §4.
3. **The five largest remaining gaps are:**
   - **Text ratio** — large-window context-mixing Brotli still leads
     the text corpora by 0.09–1.05 pp and 7z/xz sit within a few
     tenths on the rest (measured 2026-12-28/29).
   - **AI model data** — LimniFS canonicalizes model containers
     (`ml-xform`) but does not yet do tensor-level dedup/delta for
     fine-tunes and quantization families, where Xet/ZipLLM/mlcodec
     report 30–58% savings.
   - **OCI lazy-pull and registry distribution** — there is no
     registry push/pull, no OCI-attached TOC/referrer, and no measured
     head-to-head against zstd:chunked / eStargz / Nydus / SOCI.
   - **Bounded random reads at archive ratio** — 64 MiB solid groups
     cost 0.64–3.3 s CPU for one cold 8 KiB read; the seekable variants
     recover it at +0.25 to +1.0 pp ratio.
   - **Supply-chain integration** — signatures are a raw `.limsig`
     sidecar, not Sigstore bundles / in-toto / SLSA / OCI referrers,
     and release binaries have no reproducible-build attestation.
   - Close behind: Windows/macOS mount parity, migration readers
     (SquashFS/DwarFS), create-cost of the ratio tier, and the public
     proof artifacts (benchmark dashboard, case studies, bindings).
4. **Prominence is a proof problem, not a messaging problem.** The
   fastest path to industry recognition is a public, reproducible,
   CI-refreshed benchmark dashboard (with every competitor's exact
   flags), interop results against the OCI lazy-pull family, a frozen
   spec with independent readers, and design-partner case studies in
   the four markets where the format already wins (packaging, CI
   artifacts, model distribution, archival). See §6–§7.

---

## 2. What "leading" means in 2027

The seven dimensions a 2027 buyer or platform engineer actually
evaluates, and who sets the bar:

| Dimension | Question | 2026–2027 bar-setter | LimniFS today |
|---|---|---|---|
| Ratio at a speed tier | How small, at usable create/read cost? | brotli q11 large-window (text); 7z/xz -9e; OpenZL for typed data; HF Xet for dedup | Wins or ties on most corpora; trails brotli-lw on text (§4.3) |
| Random access | Cost of one small read | seekable zstd, SOCI/eStargz TTFR studies; K8s image-volume cold starts | Seekable frames + TOC; archive tier trades ratio (§4.3) |
| Dedup granularity | How much shared data is stored once | CDC at ~64 KiB (Xet), chunked OCI layers, restic/Kopia | CDC ~64 KiB + solid groups + vault/layers; no tensor-level ML dedup (§4.3) |
| Verifiability | Can a third party prove bytes? | content addressing + transparency (Sigstore, in-toto, SLSA) | BLAKE3 identity, Merkle root, PQ signatures, EC, PoR, anchoring (§4) |
| Ecosystem integration | Does it plug into the registry / runtime / CI I use? | OCI 1.1 artifacts + referrers, zstd:chunked, composefs, ModelPack | OCI layout export, EROFS writer, composefs (via external tool); no registry client (§4.3) |
| Developer experience | Install, docs, bindings, errors | Go/Rust/Python CLIs with predictable flags | Rust-first CLI, WASM, Python reference reader; no production bindings (§4.3) |
| Longevity | Will this read in 10–20 years? | reproducible builds, versioned specs, append-only formats | v1 frozen, 235 conformance vectors, independent readers, `SOURCE_DATE_EPOCH` determinism |

---

## 3. The 2026–2027 landscape

### 3.1 Compressed read-only filesystem images

- **DwarFS** reached v0.16.0 on 2026-12-12. Its changes track the
  frontier LimniFS already occupies and add two things to watch:
  **experimental ZXC compression** (v1.0.0 landed November 2026),
  **BLAKE3 as the default and only dedup digest**, ARM64/RISC-V LZMA
  filters, a segmenter about 2× faster (peaking near 3 GiB/s), a new
  disk writer up to 50% faster on many small files, `--reproducible`
  with `SOURCE_DATE_EPOCH`, image-size alignment, and a minor format
  version bump (0.16 images need readers ≥ 0.14). v0.15.0 (March
  2026) added hollow images, a binary-file categorizer, ZSTD
  long-distance matching, and parallel extraction writers. DwarFS
  remains the strongest rival on compression ratio of *source trees*
  when LZMA is paired with its categorical filters; it remains
  positional-identity (no content addressing), GPL-heavy in its C++
  toolchain, and has no remote/locator story.
  Sources: [DwarFS releases](https://github.com/mhx/dwarfs/releases),
  [CHANGES.md](https://github.com/mhx/dwarfs/blob/main/CHANGES.md).
- **SquashFS** is still the default read-only root filesystem in many
  embedded systems and has no content addressing, dedupe, nanosecond
  timestamps, ACLs, or direct I/O; its strengths are metadata
  compression and BCJ filters.
  Source: [EROFS vs SquashFS (2026)](https://proteanos.com/doc/erofs-vs-squashfs-2026/),
  [kernel EROFS comparison](https://erofs.docs.kernel.org/en/latest/features.html).
- **EROFS** is the performance-oriented kernel read-only filesystem:
  fixed-size compressed clusters, fragments, extent dedupe, file-backed
  mounts, multi-device, POSIX ACLs, direct I/O, FSDAX; **metadata
  compression landed in Linux 6.17**. It is the substrate for
  **composefs**, whose image is EROFS *metadata only* with file data in
  a content-addressed store referenced by fs-verity digest — the
  closest kernel-side analogue of LimniFS's metadata/drop split — and
  for **bootc/ostree** image-mode OS distributions. A 2025 LPC talk
  named S3 remote-storage passthrough for AI infrastructure as future
  work; composefs-rs reached ~0.10 with `composefs-oci`,
  `composefs-http`, `composefs-fuse`; composefs OCI sealing is under
  active discussion.
  Sources: [EROFS docs](https://erofs.docs.kernel.org/en/latest/features.html),
  [LPC 2025 EROFS and containers](https://lpc.events/event/19/contributions/2238/),
  [composefs](https://github.com/composefs/composefs),
  [composefs-rs PR #224](https://github.com/composefs/composefs-rs/pull/224).
- **OSTree / bootc** continue moving toward OCI + composefs; zstd:chunked
  partial pulls and composefs "unified storage" are the direction
  (`bootc` PR #2205, DevConf.CZ 2026). OSTree is content-addressed but
  is an OS-update object store, not a filesystem image format.
  Sources: [bootc PR #2205](https://github.com/bootc-dev/bootc/pull/2205),
  [DevConf.CZ 2026 talk](https://pretalx.devconf.info/devconf-cz-2026/talk/WNQEYL/).

### 3.2 OCI lazy-pull and image distribution

Five lazy-pull formats matter, and the 2026 literature has moved from
"does lazy pull help?" to "which failure mode does it have?":

- **SOCI (AWS Seekable OCI)** — no image conversion; a separate zTOC
  index stored as an OCI 1.1 referrer, so digests and signatures are
  preserved. Reported 1.3 GB Python service pull 20 s → ~2.8 s (7.4×)
  in the "Seekable OCI" paper (arXiv 2607.06868), and ~55% completion
  reduction on a 30 GB TensorRT image in a 2026 practitioner report.
- **eStargz** — gzip layers with an embedded/external TOC; conversion
  required; the 2026 Kubernetes study reports it defers fetch
  aggressively (Ready at 12–17 s, then ~102–105 s on first full read —
  slower than a 72.4 s eager pull) while SOCI front-loads.
- **Nydus** — RAFS chunk-level dedup, bootstrap + blob layers, FUSE or
  EROFS+fscache; a CNCF-HCM-2026 registry benchmark reports 350 s →
  210 s (vLLM 8.3 GB) and 113 s → 17.9 s (PyTorch 3.6 GB).
- **zstd:chunked** — zstd skippable-frame TOC on the existing
  `tar+zstd` media type; partial pulls in containers/storage require
  tar-split metadata and `enable_partial_images` is off by default;
  BuildKit support was still in open PRs (#6528 Feb 2026, #7390 Nov
  2026) at year end. Bootc/Fedora are converging on it.
- **OverlayBD** — block-device layers plus a metadata DB, conversion
  required.

Three findings shape the 2027 bar:

1. **The cold-start cost is now measured properly.** "The Lazy Pod That
   Lies" (arXiv 2608.19412) finds cold time-to-first-response is
   size-independent (16.9–17.6 s vs 24.5–573 s eager for 2–140 GB), but
   "front-loaded vs deferred" is the real axis, and residual lazy-mount
   overhead is ~3.5×.
2. **Node-level lazy caches are unbounded.** "Why Kubernetes Cannot
   Contain a Full Lazy-Pulling Cache" (arXiv 2611.11739) reports
   stargz-snapshotter/SOCI/Nydus caches are effectively unbounded on
   disk; one bounded-cache design reads 150.3 GB with zero errors at
   +18.5% cost. (LimniFS's `--cache-max-bytes` LRU remote cache is
   already on the right side of this finding.)
3. **Partial pulls break digest identity.** zstd:chunked and eStargz
   can produce a different on-disk representation than a full pull
   unless tar-split/verity is enforced; LimniFS's per-drop
   `DropId = BLAKE3(plaintext)` check makes verification structural
   rather than an add-on.

Sources: [nerdctl lazy-pulling docs](https://deepwiki.com/containerd/nerdctl/7.3-lazy-pulling-and-snapshotters),
[Seekable OCI (arXiv 2607.06868)](https://ar5iv.labs.arxiv.org/html/2607.06868),
[Lazy Pod (arXiv 2608.19412)](https://arxiv.org/html/2608.19412v1),
[bounded lazy-pull cache (arXiv 2611.11739)](https://browse-export.arxiv.org/pdf/2611.11739),
[Tensorfuse Fastpull](https://tensorfuse.io/docs/blogs/snapshotter_graphs),
[CNCF-HCM-2026 benchmark](https://github.com/cloud-guru/CNCF-HCM-2026),
[buildkit #6528](https://github.com/moby/buildkit/pull/6528),
[buildkit #7390](https://github.com/moby/buildkit/pull/7390),
[Konflux ADR 0070](https://konflux-ci.dev/architecture/ADR/0070-dual-compression-for-container-builds/).

### 3.3 Content-addressed backup and dedup

The open-source backup field consolidated on three tools — restic,
Borg, Kopia — all content-addressed with chunk-level dedup, and all
sharing the same shape (CDC chunker, pack files, index, snapshot
manifest). A 2026 benchmark on 250 GB / ~850k files to S3 reports
initial backup 1h12 (restic) / 52m (Borg) / 48m (Kopia), repository
sizes 178 / 164 / 173 GB, incremental (1% change) 4m30 / 1m45 / 2m10,
and peak RAM 2.1 / 1.4 / 1.8 GB. The architectural difference that
matters at 10 TB+ is index layout: restic's monolithic chunk index
against Kopia's many small (~100 KB) index files.

Chunking research in 2026 keeps moving:

- **RecMaxCDC / RepMaxCDC** (buildbarn, Aug 2026) produce chunks
  strictly within `[n, 2n)` while reporting *better* dedup than FastCDC
  and easier parallelisation.
- **"Benchmarking CDC Algorithms for Data Deduplication"** (arXiv
  2610.13704, ICDE 2027) separates base algorithms from thresholds and
  caching, and finds a long-standing AE parameterisation error.
- **VectorCDC** (ACM TOS 2026) vectorises hashless CDC: 8.35–26.2×
  over earlier vector forms, 15.3–207.2× over unaccelerated.
- A 2025 IACR ePrint (2025/558) shows parameter-extraction attacks on
  CDC boundaries for restic, Borg and Tarsnap — a reminder that
  plaintext content addressing is a dedup oracle unless the boundary
  function or the store is keyed.

LimniFS's differentiators versus this field: a *filesystem* (tree,
metadata, POSIX attributes, random access, mount) on the same drop
store, not an opaque blob repository; `limni deepen` staged compression;
per-slab Reed-Solomon repair; and a flat vault with O(1) snapshot
lookup. Its weakness versus them: no built-in backup scheduler/retention
product (that is the separate Limnium project) and no keyed dedup mode.

Sources: [restic vs Borg vs Kopia 2026](https://dargslan.com/blog/restic-vs-borg-vs-kopia-linux-backup-comparison-2026),
[Kopia index architecture](https://www.bigiron.cc/guides/kopia-as-the-fourth-option-when-restic-borg-arent-quite-right),
[RecMaxCDC/RepMaxCDC](https://zenodo.org/records/24543474),
[CDC benchmarking (arXiv 2610.13704)](https://browse-export.arxiv.org/abs/2610.13704),
[VectorCDC (ACM TOS)](https://dl.acm.org/doi/full/10.1145/3797270).

### 3.4 Compression: codecs and format-aware frameworks

- **zstd 1.6.0 (November 2026)** is the first release since 1.5.7; it
  is a security fix (CVE-2026-124851, uninitialized memory in 1.5.1–
  1.5.7), disables legacy-format decoding by default, adds AArch64
  SVE2 and RISC-V RVV paths, and is described as nearing its
  optimisation plateau — Meta's attention has moved to **OpenZL**.
  **Action item:** verify our pure-Rust `omnizip` zstd decoder is not
  affected by the 1.6.0 fixes and record the result.
- **OpenZL** (BSD, announced Oct 2025; arXiv 2605.09928 May 2026;
  v0.2 May 2026 with SDDL2 and a native LZ codec; v0.3 Sep 2026) is a
  format-aware compression *framework*: describe a data layout as a
  graph of transforms/codecs and one universal decoder reads the
  output. Reported claims (secondary): embeddings −30%, PyTorch
  checkpoints −17%, logs −18%, and >2× faster decompression than zstd
  on Silesia. The compressed format and API are explicitly unstable.
  This validates LimniFS's typed-transform direction; it is also a
  competitive threat on *data classes we do not yet cover*.
- **Brotli 1.2.1 (2026-10-21)**; the large-window extension (up to
  1 GiB, not RFC 7932) remains the strongest text ratio baseline —
  measured in our own competitor matrix at 8.2849% php, 19.8659%
  python, 19.9103% enwik9, 9.6155% linux.
- **7-Zip 26.0x** (26.00 Feb 2026 … 26.06 Nov 2026) added RISC-V
  filters, huge-page speeds, and shipped multiple CVE fixes
  (CVE-2026-14266, CVE-2026-58052, …) — the CVE cadence is a reason to
  value the pure-Rust codec boundary.
- **ZXC 1.0/1.1** (Nov/Dec 2026) — a new asymmetric LZ77+entropy
  codec optimised for fast decode, with a seekable block format,
  pre-trained dictionaries and BSD-3 C reference; DwarFS 0.16
  integrated it experimentally. Its decoder-parity claims are worth a
  benchmark on our read-heavy profile.
- **JPEG XL** lossless (and browser ubiquity forecast for early 2027 in
  an ANS industry report — **projection**) remains the missing
  image-recompression lever; LimniFS today stores JPEG/PNG opaque
  except for `precomp-jpeg` (baseline + progressive) and
  `precomp-deflate` (PNG IDAT).
- The 2024 research queue (ZPAQ, PPMd, GLZA, BLOSC2, JPEG XL, WebP
  lossless, BCJ extras) is now mostly *registered* in the codec
  registry (0x0B–0x14, 0x38); none is in a built-in ratio profile
  because measured runs showed they lose to xz/`xml-xform` on our
  groups or cannot take a 64 MiB group (`glza` O(n²)).

Sources: [zstd 1.6.0 release](https://github.com/meta/zstd/releases/tag/v1.6.0),
[Phoronix zstd 1.6](https://www.phoronix.com/news/Zstandard-Zstd-1.6),
[OpenZL 0.2](https://www.phoronix.com/news/OpenZL-0.2-Released),
[OpenZL paper (arXiv 2605.09928)](https://arxiv.org/html/2605.09928),
[Brotli release](https://en.wikipedia.org/wiki/Brotli),
[7-Zip history](https://7-zip.org/history.txt),
[ZXC whitepaper](https://libzxc.org/docs/whitepaper/),
[storage-compression economics (ANS report, 2026)](https://zenodo.org/records/23231938).

### 3.5 AI model distribution and content-addressed storage

This is the largest data-growth category and the one where the 2026
academic and industrial results align most clearly with LimniFS's
design:

- **Hugging Face Xet** (content-defined chunking ~64 KiB, aggregated
  into 64 MB content-addressed "xorbs", global dedup via 0.1% key
  chunks) reports **30–85% dedup on fine-tuned model checkpoints**
  (gpt2 safetensors 1.2 GB → 645 MB, 53%; 29 GGUF quantizations of
  gemma-2-9b-it 191 GB → ~97 GB). In Dec 2026 HF added **Container
  Repos** on Xet (layers stored uncompressed so only changed chunks
  upload): PyTorch nightly 14.2 GB → 5.3 GB (−62%), vLLM 9.8 → 6.2 GB
  (−36%). JFrog Artifactory added native Xet support.
- **ZipLLM** (NSDI'26, arXiv 2505.06252): across 1,700 repos / ~20 TB
  of safetensors, fine-tuned models dominate storage; 1.18 M of 5.6 M
  files are exact duplicates (~1 PB). Their pipeline is file dedup →
  **tensor-level dedup via safetensors/GGUF headers** → **BitX XOR
  delta** between base and fine-tune, reporting ~58% reduction on a
  large portion of the corpus.
- **mlcodec** (median 39% of size on 20 Qwen2.5-1.5B fine-tunes;
  14.6% across 11 GGUF repos vs Xet 81.3%), **reminis** (tensor-per-row
  SQLite, delta packs 0.4–12%), **ziptensors** (8–33% smaller, ~1 MiB
  random access, BLAKE3, delta blobs).
- **Distribution substrate**: CNCF **ModelPack** OCI model spec (weights
  as OCI layers, guidance to ship weights uncompressed), CNAI
  annotations, Harbor 2.14 model-artifact registry, Docker Model Runner
  (GGUF/safetensors as OCI artifacts), Kubernetes **Image Volumes**
  (KEP-4639: alpha 1.31 → beta 1.33 → default 1.35 → stable 1.36),
  Dragonfly P2P `hf://` (130 GB model on 200 nodes: origin traffic
  26 TB → 130 GB), MatrixHub (CNCF sandbox, Dec 2026).
- **Cold-start studies** (arXiv 2607.16596): node-cached OCI model
  delivery makes a warm replica size-independent (11.7 s vs 40.7 min
  object-storage re-download, 208×); the first cold pull can cost up to
  2× a plain download because of containerd's write-then-unpack double
  pass; streaming SHA-256 verification adds <0.1% overhead while
  post-download verification adds up to 53%.

LimniFS already has the primitives the field is converging on —
content-addressed drops, layers, a vault, a manifest-only remote read
path — but on model data it currently does **container canonicalization**
(`ml-xform`, #560) and byte-class transforms (`shuffle+xz`), not
tensor-level dedup or delta encoding.

Sources: [HF Xet dedup docs](https://huggingface.co/docs/hub/en/xet/deduplication),
[HF "From Chunks to Blocks"](https://huggingface.co/blog/from-chunks-to-blocks),
[HF Container Repos (InfoQ, Dec 2026)](https://www.infoq.com/news/2026/12/huggingface-container-repos/),
[JFrog Xet support](https://jfrog.com/blog/native-xet-support-in-jfrog-artifactory/),
[ZipLLM (arXiv 2505.06252)](https://arxiv.org/html/2505.06252v1),
[mlcodec](https://pypi.org/project/mlcodec/),
[ziptensors](https://github.com/Vasyanator/ziptensors),
[ModelPack spec](https://github.com/modelpack/model-spec),
[K8s image volumes study (arXiv 2607.16596)](https://arxiv.org/html/2607.16596v1),
[Dragonfly P2P](https://www.cncf.io/blog/2026/04/06/peer-to-peer-acceleration-for-ai-model-distribution-with-dragonfly/).

### 3.6 Integrity, provenance, and post-quantum

- **Sigstore** is moving to post-quantum only as fast as the Go
  ecosystem allows: ML-DSA is in sigstore-go's keypair interface and
  bundles, but the public-good instance waits on Go 1.25/1.26 support;
  PQ will imply breaking client changes. DSSE (used by SLSA/in-toto)
  is algorithm-agnostic, so ML-DSA/SLH-DSA fit without a schema change.
- **NIST IR 8547** was reported finalised 2026-10-27 (RSA-2048/ECC-256
  deprecated after 2030, disallowed after 2035); FIPS 203/204/205 are
  production-eligible; FN-DSA (FIPS 206) is still draft (expected late
  2026/early 2027 — **projection**). **CNSA 2.0** requires support in
  all new NSS acquisitions from **2027-01-01**, exclusive use for
  software/firmware signing by 2030, and for browsers/servers/OS by
  2033; SLH-DSA is not part of CNSA 2.0.
- **Reproducible builds** became policy: Debian 14 is reported to make
  reproducibility mandatory; the `SOURCE_DATE_EPOCH` spec is under
  revision (feedback due 2026-12-01); a 2026 study (arXiv 2602.17678)
  found 78.7% of buildable Dockerfiles still non-reproducible and
  argues reproducibility belongs in SLSA `slsa.buildReproduced`
  attestations rather than as a build property.
- **OCI 1.1** (`subject`, `artifactType`, Referrers API) remains the
  current baseline; no 1.2 release surfaced in 2026. Registries are
  becoming "proof graphs" (signatures, SBOMs, attestations attached via
  referrers), and garbage-collection of untagged referrers is the open
  operational issue.

LimniFS is ahead of this field on *cryptographic primitives* (ML-DSA-65/
87 manifest signing, hybrid X25519+ML-KEM-768 key wrap, XChaCha20-
Poly1305/OCB3, Shamir) and behind on *ecosystem formats* (no Sigstore
bundle, no in-toto/SLSA predicate, no OCI referrer linking, no
reproducible-build attestation for release binaries).

Sources: [Sigstore PQC](https://blog.sigstore.dev/post-quantum-2025/),
[PQC supply chain guide](https://www.encryptionconsulting.com/pqc-software-supply-chain-signatures-attestations-sboms/),
[NIST PQC timeline summary](https://www.reversinglabs.com/glossary/post-quantum-cryptography),
[CNSA 2.0 summary](https://shattered.io/ml-kem-ml-dsa-slh-dsa-compared-2026/),
[Reproducible Builds Sep 2026](https://reproducible-builds.org/de/reports/2026-09/),
[Docker reproducibility study](https://arxiv.org/html/2602.17678v1),
[Konflux ADR 69](https://konflux-ci.dev/architecture/ADR/0069-reproducible-container-builds/),
[OCI 1.1 spec](https://specs.opencontainers.org/distribution-spec/?v=v1.1.0).

### 3.7 Erasure coding, archive economics, and storage

- 2026 research applies erasure coding where data is hottest: GhostServe
  (arXiv 2605.00831) erasure-codes the KV cache of distributed LLM
  serving with an 8:2 data:parity ratio, reporting −75% host-memory
  overhead and −73% checkpoint latency; ECCheck (2025) does the same
  for DNN training checkpoints. These are application-level uses; the
  codec family (Reed–Solomon, LRC, regenerating codes) is stable.
  LimniFS's per-slab systematic Vandermonde RS + offline repair is
  already at the level of this literature.
- Archive economics: an IRDS 2026 summary puts tape at 7.74 PB/ft²,
  40+ TB HDDs shipping in 2026 with 50+ TB sampling, supply tight into
  2027; a Library of Congress 2026 talk reports storage demand growing
  ~25%/yr against 5–10% areal-density growth and ~80% of data being
  low-activity, with "dynamic archive" tiering; a 2027 industry
  forecast (projection) puts QLC at its mass-substitution inflection.
  The implication for LimniFS: the archive/cold tier is a large,
  growing, cost-driven market where ratio, repair, and proof matter —
  and where create speed is less critical than ratio and durability.

Sources: [GhostServe (arXiv 2605.00831)](https://arxiv.org/html/2605.00831),
[IRDS 2026 mass storage roadmap](https://irds.ieee.org/images/files/pdf/2026/2026IRDS_MDS.pdf),
[AI redesigning storage architectures (LoC 2026)](https://digitalpreservation.gov/meetings/DSA2026/0105_Moore_LOC%20FM%202026.pdf),
[CCID 2027 storage trends summary](https://www.163.com/dy/article/LELQ174705118SRU.html).

### 3.8 WASM, edge, and platform

- WASI 0.3 moved `wasi:filesystem` async (2026-09-28 per the Zena
  design notes): every descriptor method returns a future, file
  contents are `stream<u8>`. wasmCloud 2.10 ships Wasmtime 48 and is
  expanding `wasi:blobstore` toward S3/Azure/GCP via a multiplexed
  `object_store` implementation; the community is explicit that
  WASI Blobstore stays an object store, not a mountable filesystem.
  LimniFS's `limnifs-wasm` (deterministic in-memory ops + creator,
  clock-free) is a compatible, differentiated position — a filesystem
  *format* and operations in WASM rather than an object-store API.
- No 2026 material surfaced on FUSE-for-Windows; the practical gap is
  that LimniFS ships Windows release binaries but no mount on Windows,
  and macOS mount needs macFUSE. `limni mount` is Unix-only.

Sources: [wasmCloud community Sept 2026](https://wasmcloud.website.cncfstack.com/community/2026-09-23-community-meeting/),
[WASI filesystem docs](https://wasmcloud.com/docs/wash/developer-guide/language-support/rust/filesystem/).

---

## 4. LimniFS's position

### 4.1 What the measured numbers say (v0.4.14 tree)

**Ratio — `max-ratio` latest per corpus (scorecard, 0.4.9-era rows):**

| Corpus | max-ratio | Strong context (2026-12-28 matrix) |
|---|---:|---|
| php | 8.3726% | brotli q11 lw 8.2849% · 7z -mx9 8.3703% · xz -9e 8.4420% |
| python | 20.1440% | brotli q11 lw 19.8659% · 7z 19.9454% · xz -9e 20.0252% |
| enwik9 | 20.9589% | brotli q11 lw 19.9103% · 7z 21.0644% · xz -9e 21.3370% |
| linux | 9.9167% | brotli q11 lw 9.6155% · 7z 9.9638% · xz -9e 9.9731% |
| silesia | 22.6421% | 7z 22.9967% · xz -9e 23.0099% · brotli 23.3763% |
| gpt2 | 77.4483% | 7z 81.8894% · xz -9e 82.4094% · brotli 83.3959% |
| whisper-tiny | 43.0074% | (before shuffle+xz: 7z 45.27%) |
| resnet50 | 85.1062% | (before shuffle+xz: 7z 92.51%) |

Synthetic classes are the largest measured margins: `csv-synthetic`
0.02% vs tar+xz-6 2.43%, `fits-synthetic` 25.34% vs 29.47%,
`wav-synthetic` 0.02% vs 0.03%, `tiny-files` 13.73% vs 34.59%
(squashfs-zstd15), `repetitive` 0.00% vs 0.01%, `zeros` tie,
`random` within 0.003 pp of 100%.

**Speed (gated in CI, 2026-12-31):** warm 8 KiB random windows
**7988 MB/s** (floor 200), sequential extract **2543 MB/s** (floor
100), create **328 MB/s** (floor 50).

**Read path:** first 8 KiB window 0.35 ms vs 46.7 ms monolithic;
seekable extract 766 vs 340 MB/s; 1.03 frames decoded per window.
`max-ratio-seekable` on python: 21.35% vs 20.33% at 0.14 s vs 1.14 s
per cold random window.

**Lazy pull:** `limni toc` route fetches 1.74 MB / 148 KB / 1.98 KB on
first read of three files vs 2.36 MB / 786 KB / 524 KB manifest-only
(−26% / −81% / −99.6%); TOC is 3.5% of the image.

**Layered / versioned workloads (`docs/real-workloads.md`, `balanced`):**

| Workload | Result |
|---|---|
| OCI layers (python:3.12.0–2 slim) | vault total **71.70 MiB** vs 135.76 MiB published OCI blobs (−47.2%), 116.90 MiB tar+zstd (−38.7%), 153.31 MiB standalone `.lim` (−53.2%); updates 10.58 / 10.01 MiB vs 45.39 / 45.40 MiB re-pull (4.3× / 4.5×); extract 0.74–0.91 s vs 2.60–2.87 s |
| Package mirror (30 crates, 3 snapshots) | vault total **12.25 MiB** = 15.81% of logical input; plaintext dedupe 52.19%; updates 3.15 / 1.48 MiB |
| ML model serialisations (whisper-tiny, 4 formats) | vault new 137.88 → 7.90 → 63.93 → 6.50 MiB; 3 of 4 serialisations share 94–96% of plaintext |

**Trust & platform:** v1 wire format frozen with a pin test; **235**
SHA-256-pinned conformance vectors; independent minimal reader
(`limnifs-reader`) and Python reference reader; 17 fuzz targets;
Ed25519 + ML-DSA-65/87 signing; hybrid X25519+ML-KEM-768 key wrap;
XChaCha20-Poly1305/OCB3; per-slab Reed–Solomon with offline repair;
LMSK v2 per-frame BLAKE3 commitments (PoR spot checks);
selective disclosure; cryptographic erasure with audit log;
OpenTimestamps-shaped anchoring; deterministic writer with
`SOURCE_DATE_EPOCH`; 8-target release binaries including Windows
x86_64/ARM64; pure-Rust default build with zero network/C deps.

### 4.2 Five defensible differentiators

1. **Representation-independent content identity.** `DropId =
   BLAKE3(plaintext)`; codec, encryption and erasure coding are
   representations, not identity. Dedup survives recompression and
   re-encryption; the manifest Merkle root commits to every section
   and the whole image has one signed identity. No other filesystem
   image format does this: SquashFS, EROFS, DwarFS and tar are
   positional; Git/OSTree/Xet are content-addressed but are not
   filesystem image formats. This is the single property that cannot
   be copied without changing the format.
2. **Format-aware compression that measurably beats general tools on
   typed data.** The tournament plus typed transforms (`csv-xform`,
   `num-xform`, `pcm-xform`, `metadata-xform`, `text-xform`,
   `xml-xform`, `shuffle+xz`, `ml-xform`, `precomp-deflate`,
   `precomp-jpeg`) produce results no general tool reaches: CSV ~60×
   smaller than tar+xz-6, FITS and WAV wins, weights −6 to −11 pp vs
   7z/xz (`gpt2` 77.45% vs 81.89%), Silesia ahead of 7z. The
   "compression adapts to content class" claim is backed by a
   reproducible competitor matrix, not asserted.
3. **One format, the whole stack: content-addressed layers + vaults +
   bounded random reads + remote locators + verifiable integrity.**
   Measured: a three-version OCI-style tree stored in 71.7 MiB where
   three published OCI layer sets are 135.8 MiB and three tar snapshots
   116.9 MiB; 4.3–4.5× smaller updates; seekable 256 KiB frames; a
   lazy-pull TOC; manifest-only reads over HTTP/S3/IPFS with fetch
   budgets and a bounded disk cache. Each competitor has one slice of
   this; none has the whole chain.
4. **Air-gappable, post-quantum trust stack.** Default build: no
   network, no C dependencies (`#![forbid(unsafe_code)]`), with
   feature-gated network/crypto/FUSE. ML-DSA-65/87 manifest signing
   (FIPS 204) and hybrid X25519+ML-KEM-768 key wrap (FIPS 203) already
   ship — ahead of Sigstore's public-good instance. On top: EC repair,
   PoR spot checks, selective disclosure, cryptographic erasure,
   Shamir escrow, anchoring.
5. **Longevity engineering.** A versioned normative spec, frozen v1
   with a pin test and a readability window, 235 SHA-pinned
   conformance vectors with a one-command runner, a minimal independent
   reader with no `limnifs-core` dependency, a Python reference reader
   written from the spec, documented cross-version compatibility, and
   a deterministic writer. This is a trust-and-procurement asset ("read
   this archive in 20 years") that no compressed-image competitor
   offers.

Supporting advantages: OCP codec registry (new codec = one file +
register), typed determinism, WASM ops and creator, eight-platform
release binaries, OCI/EROFS/composefs export, tar streaming.

### 4.3 Where LimniFS does not lead (measured, not guessed)

| # | Gap | Evidence |
|---|---|---|
| G1 | **Text ratio vs context-mixing large-window** | brotli q11 lw leads enwik9 by 1.05 pp, linux 0.30 pp, python 0.28 pp, php 0.09 pp (after warm-start/text transforms); the gap is the context-modelling coder and a >64 MiB window, which per-group codecs cannot recover (#640) |
| G2 | **AI model data: tensor-level dedup/delta** | `ml-xform` canonicalises containers; the 2026 field (Xet 30–85%, ZipLLM ~58%, mlcodec 39%, ziptensors 8–33%) deduplicates and delta-encodes tensors across fine-tunes/quantizations |
| G3 | **OCI lazy-pull + registry distribution** | No `limni push`/`pull`, no OCI-attached TOC/referrer, no head-to-head vs zstd:chunked/eStargz/Nydus/SOCI (#561 left those rows unmeasured); export-oci is a plain tar layer |
| G4 | **Bounded random reads at archive ratio** | max-ratio cold 8 KiB = 0.64–3.3 s CPU; `max-ratio-seekable` +1.0 pp on python; `max-ratio-blocks` +0.25 pp; default `max-ratio` has no seekable containers |
| G5 | **Supply-chain / provenance integration** | raw `.limsig` sidecar; no Sigstore bundle, no in-toto/SLSA predicate, no OCI referrer, no reproducible-build attestation for release binaries; ML-DSA present but no SLH-DSA/agility statement |
| G6 | **Remote transport maturity** | HTTP/1.1 hand-rolled, keep-alive/TLS resumption/failover/cache exist; no HTTP/2 multiplexing, parallel/pipelined range fetch, prefetch policy, cloud credential providers (IRSA/IMDSv2), or published cold-start benchmark |
| G7 | **Windows / macOS mount parity** | Windows binaries ship with no mount; macOS mount needs macFUSE; no WinFsp/ProjFS/FSKit path |
| G8 | **Migration and interop readers** | `limni convert` accepts tar/tar.gz only; SquashFS and DwarFS inputs are rejected; `limnifs-frozen2` is an empty stub; composefs export shells out to external `mkcomposefs` |
| G9 | **Create cost of the ratio tier** | gpt2 create CPU 217 → 537 s after `shuffle+xz` (three encodes/group); max-ratio remains a 3–31 MB/s archive tier; balanced lost its old chunk-only cheapness when it gained 8 MiB solid groups |
| G10 | **Format-aware transforms, wave 2** | no WOFF2, WebP/JXL-lossless, SQLite, Parquet, precomp-zstd/brotli; byte-exact zlib re-encoder still open (#614 notes); PNG corpus did not beat the general codec |
| G11 | **Bindings and packaging** | Rust CLI + WASM; Python is a reference reader, not a production package; no C ABI; no Homebrew/apt/nix/Docker distribution |
| G12 | **Public proof artifacts** | benchmark results live in a markdown scorecard; no CI-refreshed dashboard; no independent benchmark suite; no case studies, talks, or papers |

---

## 5. Gap analysis and proposed workstreams

Ranked by expected impact on "leading the 2027 frontier". Each
workstream is filed as a GitHub issue (numbers in the tracking table
below; the issues carry the acceptance criteria).

### Rank 1 — Compression frontier (the measurable ratio lead)

- **W1. Text-ratio frontier.** Close the 0.09–1.05 pp gap to brotli
  q11 large-window on text corpora. The 2026 evidence says the lever is
  a context-modelling coder (or an equivalent text model) plus a
  window larger than one solid group — not a wider per-group Brotli
  window (#640 measured that). Candidate path: evaluate a PPM/CM-class
  coder inside the ratio tournament, and/or a cross-group model that
  carries probability state; measure against `competitor_matrix.py`.
- **W2. AI model data: tensor-aware dedup and delta.** Extend
  `ml-xform` from canonicalisation to tensor-level identity: per-tensor
  or per-layer content-addressed drops + XOR delta against a base
  model, GGUF/safetensors/ONNX/PyTorch-zip/HDF5 support, measured
  against the Xet-like CDC baseline on a fine-tune family and a
  quantization family.
- **W3. Format-aware transforms, wave 2.** WOFF2 (Brotli-inside),
  WebP/JXL lossless, SQLite pages, Parquet column chunks, precomp for
  zstd/brotli streams, byte-exact zlib re-encoder. Ship only what wins
  on a measured corpus; document the losses.
- **W4. Random access at archive ratio.** Close the seekable/block
  penalty: block-indexed xz groups (#555) as the archive default, LMSK
  v2 commitments on by default, adaptive frame sizing, partial decode.
  Target: ≤ 0.3 pp over `max-ratio` at ≤ 50 ms CPU for a cold 8 KiB
  window.
- **W9. Create cost and memory budgets after the 0.4 transform wave.**
  Bring `max-ratio` create CPU back down (tournament ordering,
  parallel group encode, warm-start gating refinements, upstream xz
  improvements) and tighten the balanced/max-ratio resource budgets.

### Rank 2 — Distribution and ecosystem (the 2027 market surface)

- **W5. OCI-native lazy pull and registry distribution.** `limni
  push`/`pull` over OCI distribution (auth, blob mount, referrers);
  emit the TOC as an OCI artifact/referrer; head-to-head measured
  table vs zstd:chunked, eStargz, Nydus and SOCI on the existing OCI
  layer workload (bytes-on-first-file-read, total size, cold start);
  ModelPack / Kubernetes image-volume compatibility.
- **W6. Remote-first transport hardening and cold-start benchmark.**
  HTTP/2 multiplexing, parallel ranged fetch and prefetch, retry +
  backoff, conditional requests, STS/IRSA/IMDSv2 credentials; publish
  a cold-start benchmark against the lazy-pull family (time to first
  file, bytes-on-first-read, cache bounds).
- **W7. Provenance and supply-chain integration.** Sigstore-compatible
  bundles (DSSE + in-toto predicate, keyless optional, Rekor proof
  optional), OCI referrer attachment, SLSA provenance predicates,
  reproducible-build attestation for release binaries, a written
  crypto-agility statement (ML-DSA now, SLH-DSA/FN-DSA watch).
- **W8. Platform parity.** Read-only mount on Windows (WinFsp or
  ProjFS) and a macFUSE-free macOS path (FSKit or a built-in
  NFS/WebDAV server); keep the Windows release binaries first-class.
- **W10. Migration and interop.** Pure-Rust SquashFS and DwarFS
  readers for `limni convert` (revive `limnifs-frozen2` or read from
  the published format), and a pure-Rust composefs writer replacing
  the external `mkcomposefs` shell-out.

### Rank 3 — Adoption, proof, and prominence

- **W11. Language bindings and packaging.** Production Python package
  (`pip install limnifs` over a C ABI or PyO3), a stable C ABI header,
  Homebrew/apt/nix/Docker distribution, a published CLI reference and
  rustdoc API docs.
- **W12. Public proof artifacts: reproducible benchmark dashboard,
  competitor matrix, case studies, talks/papers.** CI-refreshed
  results JSON + web dashboard; the competitor matrix published with
  exact flags and versions; "run it yourself" instructions; 2–3 design
  partner case studies (packaging, CI artifacts, model distribution,
  archival); one talk and one paper submission.
- **W13. Security hardening for the 0.4 surface.** Fuzz coverage for
  the new codecs/transforms (`precomp-*`, `ml-xform`, `shuffle*`,
  `text/xml-xform`, dictionary section v3), a `zstd 1.6.0` CVE review
  of our pure-Rust decoder, and a threat-model document. (Separate
  from the third-party audit #491.)

### Suggested order

1. W1, W2, W4 (ratio + random access — keeps the core claim true)
2. W5, W6, W7 (distribution + trust — opens the 2027 market)
3. W3, W9, W10 (compression breadth, create cost, migration)
4. W8, W11, W12, W13 (parity, adoption, proof, hardening)

### Tracking table (filed 2026-12-31)

| ID | Issue | Title |
|---|---|---|
| W1 | [#655](https://github.com/limnifs/limnifs/issues/655) | ratio: close the text-corpus gap to large-window context-mixing |
| W2 | [#656](https://github.com/limnifs/limnifs/issues/656) | ml: tensor-level dedup and delta for model weights |
| W3 | [#657](https://github.com/limnifs/limnifs/issues/657) | transforms: format-aware wave 2 (WOFF2, WebP/JXL, SQLite, Parquet, precomp) |
| W4 | [#658](https://github.com/limnifs/limnifs/issues/658) | read: bounded random access at archive ratio |
| W5 | [#659](https://github.com/limnifs/limnifs/issues/659) | oci: lazy-pull TOC as OCI artifact/referrer + registry push/pull |
| W6 | [#660](https://github.com/limnifs/limnifs/issues/660) | remote: HTTP/2, parallel fetch/prefetch, credentials, cold-start benchmark |
| W7 | [#661](https://github.com/limnifs/limnifs/issues/661) | provenance: Sigstore bundles, in-toto/SLSA, OCI referrers, reproducible releases |
| W8 | [#662](https://github.com/limnifs/limnifs/issues/662) | platform: Windows mount (WinFsp/ProjFS) and macFUSE-free macOS path |
| W9 | [#663](https://github.com/limnifs/limnifs/issues/663) | perf: create-cost and memory budgets after the 0.4 wave |
| W10 | [#664](https://github.com/limnifs/limnifs/issues/664) | interop: SquashFS/DwarFS readers for convert, pure-Rust composefs writer |
| W11 | [#665](https://github.com/limnifs/limnifs/issues/665) | adoption: production language bindings and packaging |
| W12 | [#666](https://github.com/limnifs/limnifs/issues/666) | prominence: CI-refreshed benchmark dashboard, competitor matrix, case studies |
| W13 | [#667](https://github.com/limnifs/limnifs/issues/667) | security: fuzz coverage for the 0.4 codecs/transforms, zstd 1.6 CVE review, threat model |

Open owner/process items being closed separately and not duplicated here:
#499 (roadmap umbrella), #491 (third-party audit), #527 (tebako downstream).

---

## 6. Prominence plan — how LimniFS becomes a recognised leader

Positioning: **"the filesystem image format for content-addressed,
verifiable distribution and archival."** One sentence, four proof
points: content identity that survives recompression; format-aware
compression that measurably beats general tools on typed data; one
format covering layers, vaults, random reads, and remote locators;
a pure-Rust, post-quantum, frozen-v1 stack with conformance vectors.

### 6.1 Proof artifacts (highest leverage)

1. **A public CI-refreshed benchmark dashboard.** Take the existing
   nightly `benchmark-scorecard.yml` and publish raw JSON (per corpus,
   per profile, per competitor with tool version and flags) to the
   site; add the competitor matrix (`benchmarks/competitor_matrix.py`)
   and the real-workloads results (`docs/real-workloads.md`). Add a
   "run it yourself" script. Publish the *losses* too — a matrix that
   only shows wins is not credible, and the 2026-12-28 matrix already
   names them.
2. **Interop results, not claims.** Measure LimniFS's TOC/lazy pull
   head-to-head against zstd:chunked, eStargz, Nydus and SOCI on the
   same OCI layer workload and a 7B-class model artifact (bytes on
   first file read, time to first response, total size, cache bounds).
3. **Conformance as a public asset.** Publish the 235-vector
   conformance runner and the `limnifs-reader` as a "verify this
   independently" page; invite third-party readers (the Python
   reference reader is the first). A format with independent readers
   is a standard; a format with one implementation is a tool.
4. **A `limni verify --deep` badge** for artifacts (verify-this-image
   URL/snippet) — small, concrete, shareable.

### 6.2 Ecosystem integrations (where the users already are)

- **OCI / containers**: registry push/pull + referrer-attached TOC and
  signatures (W5, W7); composefs/bootc export; Kubernetes image volume.
- **AI models**: ModelPack/OCI model artifact export; a
  Hugging-Face-style model registry path with tensor dedup/delta (W2);
  a measured cold-start story for model serving.
- **Packaging**: tebako (#527) as the reference packaging adopter;
  npm/cargo/gem/pip mirror case (the real-workloads package-mirror
  numbers are the argument).
- **Backup / archival**: Limnium as the reference product; archive
  tier (`max-ratio-seekable`, EC repair, anchoring, cryptographic
  erasure) as the compliance story.
- **Build/CI**: `limni limn --from-tar` in CI jobs; reproducible image
  roots with `SOURCE_DATE_EPOCH`; a GitHub Action.

### 6.3 Community, standards, and voice

- Keep the spec repository as the normative source; publish the
  versioning and deprecation policy prominently (it already exists:
  `docs/format-stability.md`).
- One conference talk at a relevant venue (FOSDEM / KubeCon / Rust
  conference) and one paper (arXiv) on the format: content-addressed
  representation independence + format-aware transforms + seekable
  solid groups. The 2026 literature (lazy-pull studies, ZipLLM, CDC
  benchmarks) gives it a citation frame.
- Design-partner programme: 3–5 named integrations
  (packaging/tebako, a CI operator, an ML infra team, an archive/
  compliance user), each with a short public case study carrying
  numbers.
- Keep releases visible: a per-release digest is already the practice;
  surface the performance/ratio deltas in the changelog headline.

### 6.4 What not to do

- Do not claim "faster than X" without the dated flag set; the
  competitor matrix shows where we trail (text, brotli-lw) and publishes
  it.
- Do not market crypto/supply-chain features without the integration
  tests (Sigstore bundle verification, reproducible builds).
- Do not chase every codec — the registry already has the 2024 wave
  registered and unselected; ship only measured wins.

---

## 7. Website IA implications (for the website workstream)

The site already has a strong spec and a performance page; the
2026-08-01 gap analysis (`docs/website-gap-analysis.md`) is partly
done (homepage, demo, WASM ops, performance, longevity). The audience
the 2027 landscape points at is broader than the current nav
(`Format · Spec · Performance · Scenarios · Adapters · Demo · WASM ops ·
Blog · About`):

1. **Audience-first entry points.** Add a "Who it's for" axis:
   packaging-tool authors, CI/platform engineers, ML infra, archive/
   compliance, embedded/edge, Rust library consumers. Each gets a
   short landing page with the one measured number that matters.
2. **Use-case pages aligned to the 2027 market:** model distribution
   (tensor dedup/delta), OCI lazy pull / container images, CI
   artifacts, package mirrors, archival & compliance, IPFS/decentralised.
   The current Scenarios page has five of these; it should add the
   model-distribution scenario and refresh the numbers.
3. **A top-level Compare page** with the feature matrix and the
   benchmark table (tar, SquashFS, EROFS, DwarFS, OCI lazy-pull
   formats, restic/Kopia, HF Xet) and a "when to choose LimniFS"
   decision tree. `spec/comparison.mdx` exists; make it a first-class
   top-level page fed by the dashboard JSON.
4. **Proof section**: performance dashboard, real-workloads results,
   conformance vectors, independent readers, security model, audit
   status.
5. **Trust section**: crypto stack (PQ, EC, PoR, erasure, anchoring),
   provenance/supply-chain (once W7 lands), threat model, reproducible
   builds.
6. **Documentation routes**: quick start, CLI reference, API docs
   (rustdoc), configuration, cookbook, migration (tar/OCI/SquashFS/
   DwarFS), FAQ.
7. **Accuracy audit of copy.** The Scenarios page currently shows
   commands that do not exist in `limni` (`limni push … --sign fulcio`,
   `limni delta`, `limni mount --overlay`, `limni export-composefs`
   semantics) — every command shown on the site should be exercised by
   a site test or removed. (Owner for the site: the website workstream;
   listed here as an IA implication.)

---

## 8. Sources and date-stamps

Repo sources (measured, in-tree):

- `docs/benchmark-scorecard.md` — 2026-12-14 baseline; 2026-12-28
  competitor matrix; 2026-12-29/30 transform and solid-group sections;
  2026-12-31 `brotli-lw` section.
- `docs/real-workloads.md` — OCI layers / package mirror / ML model
  distribution.
- `docs/read-performance.md`, `docs/lazy-pull-toc.md`,
  `docs/dwarfs-multicodec-investigation.md`, `docs/erofs.md`,
  `docs/compression-algorithm-research.md`,
  `docs/vision-and-roadmap.md`, `docs/website-gap-analysis.md`.
- `CHANGELOG.md` v0.4.0–v0.4.14 (2026-12-25 → 2026-12-31).

External sources (reported; see inline links in §3):

- DwarFS releases / CHANGES (mhx/dwarfs; v0.15.0 2026-03, v0.16.0
  2026-12-12).
- EROFS docs and LPC 2025 talk; composefs / composefs-rs; bootc PR
  #2205; DevConf.CZ 2026.
- Lazy-pull: nerdctl docs; arXiv 2607.06868; 2608.19412; 2611.11739;
  Tensorfuse Fastpull; CNCF-HCM-2026; buildkit #6528/#7390; Konflux
  ADR 0070.
- Backup: restic/Borg/Kopia 2026 comparisons; RecMaxCDC (Zenodo
  2026-08-07); arXiv 2610.13704; VectorCDC (ACM TOS 2026).
- Compression: zstd 1.6.0 (Nov 2026); OpenZL 0.2/0.3; arXiv 2605.09928;
  Brotli 1.2.1; 7-Zip history 26.00–26.06; ZXC whitepaper.
- AI/CAS: HF Xet docs and blog; HF Container Repos (InfoQ 2026-12);
  JFrog Xet; ZipLLM (arXiv 2505.06252, NSDI'26); mlcodec; ziptensors;
  ModelPack; K8s image volumes (arXiv 2607.16596); Dragonfly; MatrixHub.
- Supply chain: Sigstore PQC blog; Encryption Consulting PQC guide;
  NIST PQC tracker; CNSA 2.0 summary; Reproducible Builds Sep 2026;
  arXiv 2602.17678; Konflux ADR 69; OCI distribution spec v1.1.0.
- Erasure/storage: GhostServe (arXiv 2605.00831); IRDS 2026 MDS;
  LoC 2026 storage talk.
- WASM: wasmCloud Sept 2026 community call; wasi:filesystem docs.

## 9. Open questions / to verify

- Whether DwarFS 0.16's experimental ZXC beats our typed transforms on
  any measured class (it is new and its format is unstable).
- Whether the zstd 1.6.0 security fixes (CVE-2026-124851 and the
  dictionary/sequence-context fixes) affect our pure-Rust decoder;
  needs a source-level review.
- Whether nydus/zstd:chunked/SOCI can be installed in CI for a
  reproducible head-to-head; otherwise the comparison stays a reported-
  numbers table.
- Real-world cost of tensor-level delta (W2) on quantized GGUF families
  — the 2026 sources report on safetensors fine-tunes; GGUF
  quantization families need their own measurement.
- Whether a standards-body engagement (OCI artifact type registration,
  CNCF sandbox) is in scope for the prominence plan.
