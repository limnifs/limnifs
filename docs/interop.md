# Migration and interop: SquashFS, DwarFS, composefs

Pure-Rust bridges between LimniFS and the read-only image formats of the
2027 OS/container ecosystem, all additive and free of external tools:

| Direction | Entry point | Code |
|---|---|---|
| SquashFS 4.0 → `.lim` | `limni convert foo.squashfs out.lim` | `limni/src/squashfs.rs` |
| DwarFS (Frozen2) → `.lim` | `limni convert foo.dwarfs out.lim` | `limni/src/dwarfs.rs` |
| `.lim` → composefs image + object store | `limni export-composefs image.lim out-dir` | `limnifs-write/src/composefs.rs` |
| `.lim` ↔ OCFL 1.1 object | `limni export-ocfl image.lim dir` / `limni import dir out.lim` | `limnifs-core/src/preservation.rs` |
| `.lim` ↔ BagIt 1.0 bag | `limni export-bagit image.lim dir` / `limni import dir out.lim` | `limnifs-core/src/preservation.rs` |

`limni convert` requires a build with the `tar` feature (the release
binaries ship it — the same feature gate as tar/tar.gz conversion);
`limni export-composefs` is in every build.

## `limni convert` on SquashFS

The reader implements the little-endian SquashFS 4.0 format written by
`mksquashfs` (squashfs-tools): the 96-byte superblock, compressed
metadata blocks (inode, directory, fragment, id and xattr tables,
8 KiB uncompressed each), file data blocks and fragments, directory
entries, symlinks, hard links, devices / FIFOs / sockets, and extended
attributes (inline and out-of-line values).

- **Block compressors:** gzip/zlib, xz, lz4, zstd.
- **Refused with a named error:** big-endian images (`sqsh`), SquashFS
  versions other than 4.0, `lzma` and `lzo` compression, non-UTF-8
  entry names or symlink targets.
- **Refused rather than dropped:** device, FIFO and socket nodes cannot
  be represented in a `.lim` image through the streaming writer; the
  conversion fails naming the path. Convert such a tree with
  `limni limn` on an extracted directory instead.

Fidelity carried into the `.lim` inode:

| Field | Source | LimniFS |
|---|---|---|
| Path / tree | directory table | exact, sorted children |
| Content | data blocks + fragments | byte-exact (`verify --deep` checks BLAKE3) |
| Mode | inode mode (incl. setuid/setgid/sticky) | `mode & 0o7777` |
| Owner | id table (`no_ids` entries) | uid / gid |
| mtime | inode `mtime` (seconds) | `mtime_ns = secs × 10^9` (SquashFS has no sub-second stamps; ctime = mtime, as for tar conversion) |
| Symlinks | inode target bytes | symlink target (UTF-8 required) |
| Hard links | shared inode reference | one inode, nlink preserved |
| xattrs | xattr table (`user.*`, `trusted.*`, `security.*`) | wire xattrs, binary values preserved, namespace derived from prefix |

xattrs on directories, symlinks and files are all carried (the stream
writer gained wire-xattr entry points for this). SquashFS stores no
atime/ctime, ACLs are not interpreted beyond their stored xattr bytes,
and the reader does not consult the directory index (`i_count`).

## `limni convert` on DwarFS

The reader targets the DwarFS v2.3–2.6 on-disk format written by
`mkdwarfs` (DwarFS 0.5–0.16) with its default Frozen2 ("legacy-thrift")
metadata:

- the section stream (64-byte headers: magic, version, SHA-512/256 slow
  hash, XXH3-64 fast hash, number, type, compression, payload length)
  with `BLOCK`, `METADATA_V2_SCHEMA`, `METADATA_V2`, `HISTORY` and
  `SECTION_INDEX` sections;
- the Thrift compact-protocol schema (`file_version = 1`) and a
  schema-driven Frozen2 bit-stream decoder for the metadata. Unknown
  fields added by newer writers are skipped by layout, not misread;
- packed tables: delta-compressed chunk table, directory `first_entry`,
  shared-files table (content-duplicate inodes map through
  `shared_files_table`); compact string tables (`compact_names`,
  `compact_symlinks`) with optional FSST symbol coding;
- sparse files (`sparsefiles` feature: `hole_block_index` +
  `large_hole_size`), reading holes as zeros;
- free-standing chunks: files are reconstructed chunk-by-chunk from
  decompressed block sections (cached per block).

- **Section compression:** none, zstd, lzma (xz container), lz4 /
  lz4hc (u32 uncompressed-size prefix + raw block), brotli (varint
  uncompressed-size prefix + stream).
- **Refused with a named error:** FLAC and Rice++ sections, DwarFS
  versions outside 2.3–2.6, metadata features other than `sparsefiles`,
  non-UTF-8 entry names or symlink targets, malformed checksums.
- **Not read:** the FlatBuffers / modern-Thrift metadata encodings that
  DwarFS 0.17 adds as an opt-in `--metadata-format` (the default
  `mkdwarfs` metadata is Frozen2).
- **Refused rather than dropped:** device, FIFO and socket nodes
  (stream-writer limitation, same as SquashFS).

Fidelity carried into the `.lim` inode: content byte-exact; mode (type +
`0o7777`); uid/gid; mtime at the image's resolution (`time_resolution_sec`
and optional sub-second multiplier, converted to nanoseconds); symlinks;
hard links (entries naming the same inode share one LimniFS inode, nlink
from `nlink_minus_one`); DwarFS has no xattrs.

Both readers run the fast XXH3-64 section checksum on every section they
read and the SHA-512/256 slow hash on the metadata sections.

## `limni export-composefs`: pure-Rust composefs writer

```bash
limni export-composefs image.lim out-dir
# writes out-dir/image.cfs and out-dir/objects/xx/<62 hex>
mount.composefs -o basedir=out-dir/objects out-dir/image.cfs /mnt
```

No `mkcomposefs` (or any external binary) is invoked: the EROFS metadata
image and the object store are emitted directly from the LimniFS tree
(`limnifs_write::composefs::write_composefs`).

**Image format** — composefs "epoch 1" (`composefs_version = 1`),
matching what `mkcomposefs` writes:

- bytes 0..32: composefs header (`magic = 0xd078629a`, `version = 1`,
  `flags` bit 0 = HAS_ACL when a POSIX ACL xattr is present,
  `composefs_version = 1`); zero padding to the EROFS superblock at
  offset 1024;
- EROFS superblock: 4 KiB blocks, `meta_blkaddr = 0` (metadata starts at
  offset 1152), `feature_compat = MTIME | XATTR_FILTER`, CRC not used,
  `feature_incompat = 0`;
- 64-byte extended inodes on 32-byte slots, each with its inline xattr
  body (shared xattr references then unshared entries, EROFS prefix
  indexes, xxh32 name-filter); shared xattrs live in one area after the
  inode table referenced from `xattr_blkaddr`;
- directories are full-block `FLAT_PLAIN` EROFS directory blocks with
  sorted entries including `.` and `..`; symlinks are `FLAT_PLAIN`
  target blocks;
- regular files **≤ 64 bytes** are inlined after the inode
  (`FLAT_INLINE`, tail never crossing a block boundary); larger files are
  **external**: a `CHUNK_BASED` inode whose chunk index array is all
  `EROFS_NULL_ADDR` (holes — the data comes from the object store) plus
  two overlay xattrs:
  - `trusted.overlay.metacopy` = `[0, 36, 0, 1] || fs-verity SHA-256
    digest (32 bytes)` (version, size 36, flags 0, hash algorithm
    SHA-256);
  - `trusted.overlay.redirect` = `/<xx>/<62 hex>` — the object's
    content-addressed path;
- the root directory carries `trusted.overlay.opaque = "y"` and the 256
  two-hex-digit whiteout stub entries `00`..`ff` (char devices 0/0,
  mode 0644, root's uid/gid/mtime, `security.selinux` copied when
  present) exactly as `mkcomposefs` adds them;
- existing xattrs named `trusted.overlay.*` are escaped to
  `trusted.overlay.overlay.*`; a character device 0/0 in the source tree
  is converted to a regular file carrying `trusted.overlay.overlay.whiteout`
  + `user.overlay.whiteout` and its parent gets the `whiteouts` / `opaque`
  escape markers (composefs v1 whiteout escaping);
- LimniFS's reserved `limnifs.meta.*` metadata xattrs are not exported
  as host xattrs.

**Object store** — each external regular file is written once per
distinct content to `objects/<hex[0..2]>/<hex[2..64]>`, where the hex
digest is the file's **fs-verity SHA-256 digest**: the SHA-256 of the
256-byte fs-verity descriptor (version 1, SHA-256, 4096-byte blocks,
salt 0, data size, Merkle root; empty file root = 0) — the same digest
`mkcomposefs --digest-store` names objects after and the kernel checks
under `-o verity`. Objects are written mode 0644; they are **not**
fs-verity-enabled by the writer (that needs a privileged ioctl). The
default mount does not verify them; for a verified mount run
`fsverity enable` on each object file and mount with `-o verity`.

**Determinism.** The same source image always produces byte-identical
`image.cfs` and object files: node order is the live-tree walk order,
children sort by name bytes, xattrs by full key, shared xattrs by
(name, value), the build time is the minimum inode mtime, and padding is
all zeros.

**Limits.** Composefs images are metadata-only (the `.lim` slab sidecars
are needed to produce the objects); `export-composefs` decodes each
external file to compute its digest and object, so memory is bounded by
the largest single file + metadata. The image is validated by
`fsck.erofs` (erofs-utils) in the tests when the tool is installed.

## Tests and fixtures

Pinned real images live in `limni/tests/fixtures/interop/` (provenance
and regeneration in the README there): one SquashFS image per supported
compressor (gzip, zstd, lz4, xz) and DwarFS images compressed with zstd,
lzma and lz4. `limni/tests/interop_cli.rs` converts each fixture twice
(byte-identical output), verifies the `.lim` against the fixture source
tree path-for-path (content bytes, mode, uid/gid, mtime, nlink, symlink
targets, hard links, xattrs for SquashFS), extracts it and compares the
extracted tree, and exercises `export-composefs` end to end with an
empty `PATH`, parsing the emitted EROFS image from the outside (header,
superblock, inodes, xattrs incl. shared entries, directories, inline
data, object digests and dedup) plus `fsck.erofs`.

Unit tests in the reader modules cover the XXH3-64 reference vectors,
the FSST decoder, a hand-built SquashFS image, malformed-input
rejection, and the composefs xxh32 / fs-verity / xattr-encoding
primitives. `limnifs-write/tests/issue_664_composefs.rs` covers the
writer from a manifest-built tree and a synthetic tree with whiteout
escaping, overlay xattr escaping and the ACL header flag.
