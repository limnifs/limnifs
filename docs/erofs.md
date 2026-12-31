# EROFS export and verification

`limnifs_write::erofs` contains a clean-room, pure-Rust EROFS writer for the
plain (uncompressed) profile and a reader/verifier that validates an image
without mounting it. `limni export-erofs <image> <out.erofs>` writes the image
from a `.lim` manifest; Limnium-style restore flows use the same writer for
read-only Linux filesystem payloads.

The composefs writer (`limnifs_write::composefs`, `limni export-composefs`)
is the EROFS sibling for kernel-verified OS images: the same EROFS core plus
xattr bodies, overlayfs metacopy/redirect xattrs carrying fs-verity digests,
and a content-addressed object store. It is documented separately in
[interop.md](interop.md).

## API

| Item | Purpose |
|---|---|
| `write_erofs(blob, root_inode_number, store, out) -> Result<ErofsStats, ErofsError>` | Write a plain-profile EROFS image from a metadata blob + slab store |
| `read_erofs(image: &[u8]) -> Result<ErofsListing, ErofsError>` | Parse and structurally validate an image without mounting; returns the entry listing plus per-file BLAKE3 content hashes |
| `verify_erofs(image, blob, root_inode_number, store) -> Result<ErofsListing, ErofsError>` | `read_erofs` plus a full comparison against the source tree the image was written from |
| `ErofsListing`, `ErofsEntry`, `ErofsFileType` | Listing returned by both readers (`ErofsEntry` carries path, NID, type, mode, uid/gid, mtime, nlink, size, content hash, symlink target, device number) |
| `ErofsStats`, `ErofsError` | Writer summary and error (`Core` = source walk/decode, `Io` = output write, `Invalid` = malformed image or source mismatch) |

`read_erofs` takes the image as a byte slice, so the whole image is in memory
for the call; `write_erofs` streams to any `std::io::Write`.

```rust
use limnifs_write::erofs::{verify_erofs, write_erofs, read_erofs};

let mut image = Vec::new();
let stats = write_erofs(&blob, root_inode_number, Some(&store), &mut image)?;

// Structural validation + listing with BLAKE3 content hashes.
let listing = read_erofs(&image)?;
for entry in &listing.entries {
    // entry.path, entry.file_type, entry.content_hash, ...
}

// Full check against the source tree (throws on any mismatch).
let verified = verify_erofs(&image, &blob, root_inode_number, Some(&store))?;
assert_eq!(verified, listing);
```

## On-disk profile (stable within 0.4.x)

`write_erofs` is SemVer-stable within 0.4.x: its signature and the bytes it
emits for a given metadata blob + store do not change. The profile is:

- **Blocks.** 4 KiB (`blkszbits = 12`). Block 0 is the superblock block (the
  128-byte superblock sits at offset 1024; bytes 0..1024 stay zero). The
  metadata zone starts at `meta_blkaddr = 1`. Data blocks follow the metadata
  zone in node order.
- **Superblock.** Magic `0xE0F5E1E2`, CRC32-C checksum over block 0 from the
  byte after the checksum field to the block end (kernel seed `0x5045B54A`),
  `feature_compat = SB_CHKSUM | MTIME`, `root_nid` (u16; root is NID 2),
  `inos`, `blocks`, `meta_blkaddr = 1`, `feature_incompat = 0`,
  `xattr_blkaddr = 0`, `is_compressed = 0`.
- **Inodes.** 64-byte extended inodes, extended version bit set, data layout
  `FLAT_PLAIN`. NIDs are 32-byte slot indices:
  `inode_offset = meta_blkaddr * 4096 + 32 * nid`. `i_u` is the first data
  block (or the encoded device number for device nodes).
- **Directories.** 12-byte `erofs_dirent` records (`nid`, `nameoff`,
  `file_type`, reserved 0) followed by names in each 4096-byte block. Entries
  are sorted lexicographically by name bytes and include `.` (self) and `..`
  (parent; the root's parent is the root). Directory blocks are zero-padded.
- **Files and symlinks.** Content lives in consecutive blocks from `i_u`,
  zero-padded to the block boundary. Symlink targets are the inode data.
  Zero-sized inodes have `i_u = 0`.
- **Devices, FIFOs, sockets.** Character/block devices carry the Linux
  `new_encode_dev` encoded number in `i_u`; FIFOs and sockets have zero size
  and `i_u = 0`.

### Mapping from LimniFS metadata

- One EROFS inode per distinct inode number reachable from the root in the
  live tree. Hard-linked paths share one NID (one EROFS inode, `nlink`
  preserved).
- `mode & 0xFFFF`, `uid`, `gid`, `mtime` (seconds + nanoseconds) and
  `nlink.max(1)` are carried over.
- Regular files (inline or slice-backed) and symlink targets are decoded
  through the slab store and written flat.
- Directory children are sorted by name bytes; metadata entry types map to
  the EROFS `file_type` byte.

### Determinism

The same metadata blob + store always produces byte-identical output: fixed
epoch 0 and zero UUID/volume name, node order = live-tree walk order, NID
assignment `2 * (i + 1)` in that order, sorted directory entries, and zero
padding in every block tail.

## What the verifier checks

`read_erofs` (structural validation, no source needed):

- block 0 head bytes `0..1024` are zero; magic matches; `feature_compat`
  declares `SB_CHKSUM`; the stored CRC32-C equals the computed checksum;
- `blkszbits = 12`, `sb_extslots = 0`, `xattr_blkaddr = 0`,
  `feature_incompat = 0`, `is_compressed = 0`, `dirblkbits = 0`;
- image length is exactly `blocks × 4096`; `blocks >= 2`;
  `1 <= inos <= u32::MAX`; `meta_blkaddr >= 1` and the metadata zone
  (`64 × (inos + 1)` bytes from `meta_blkaddr`) fits the image;
- every inode lies inside the metadata zone and does not cross a block
  boundary; extended `i_format`, `FLAT_PLAIN` layout, zero `xattr_icount`,
  zero reserved fields, known file type, `mtime_nsec < 1_000_000_000`,
  `nlink >= 1`, inode serial (`i_ino`) in `1..=inos` and unique;
- every directory block: valid entry-array bound, strictly increasing
  `nameoff`s, names NUL-terminated by zero padding, zero trailing padding,
  UTF-8 names without NUL or `/`, globally strictly ascending names, exactly
  one `.` (pointing to the directory itself) and one `..` (pointing to the
  parent), and every dirent `file_type` byte matching the target inode mode;
- every data range: in bounds, disjoint from block 0, the metadata zone and
  every other inode's data blocks, with zero padding after the payload;
- directory cycles and duplicate directory links are rejected; the tree
  reaches exactly the `inos` distinct inodes the superblock declares.

`verify_erofs` additionally checks the image against the source tree:

- the path set equals the source tree (missing and unexpected entries are
  named in the error);
- per entry: file type, mode, uid, gid, mtime (seconds + nanoseconds), nlink,
  size (files and symlinks; directory sizes are layout-derived and not
  compared), BLAKE3 content hash, symlink target, device number;
- hard links: paths sharing a source inode number share one NID, and
  distinct source inodes never share a NID.

EROFS has no per-file content checksum of its own, so a byte flip inside a
file data block leaves a structurally valid image with a different
`content_hash`; only `verify_erofs` (against the source) or an external
content hash comparison detects it. Superblock, directory, padding and
layout corruption is detected by `read_erofs` alone.

## Guarantees and limits

- **Plain profile only.** No compression (`feature_incompat` compression
  bits, `is_compressed`), no xattrs (source inode xattrs are dropped; the
  verifier rejects images with `xattr_blkaddr != 0` or `xattr_icount != 0`),
  no inline (`FLAT_INLINE`) data, no chunk-based layout, no multi-device
  images, no 48-bit superblock layout (`feature_incompat` must be 0).
- **No compressed profile is planned.** 0.4.x ships plain images only; the
  verifier rejects compressed images. A compressed profile would be an
  additive, separately versioned feature if ever needed.
- **Block size / inode format.** Only 4 KiB blocks and 64-byte extended
  inodes are written and accepted (compact 32-byte inodes and other block
  sizes are rejected as unsupported).
- **Images > 4 GiB.** Block addressing is 32-bit (`blocks` and `i_u` are
  u32) over 4 KiB blocks: the format supports up to `2^32 × 4096` = 16 TiB,
  and file sizes are 64-bit byte counts, so images and files larger than
  4 GiB are supported without any 32-bit byte-offset overflow. Images that
  would need the 48-bit superblock layout are out of scope.
- **Hard links.** Shared NID, `nlink` preserved; both writer and verifier
  treat hard-linked files/devices/symlinks correctly.
- **Symlinks.** Stored as flat data blocks holding the target; targets are
  UTF-8 (the metadata blob stores them as Rust strings).
- **Device nodes.** Character and block devices export `new_encode_dev` in
  `i_u`; FIFOs and sockets are zero-size nodes.
- **xattrs.** Not exported; not part of this profile.
- **Static images.** Images are self-contained (not incremental/layered) and
  have no LimniFS layer semantics.
- **Single root, no directory hard links.** Directory cycles and a second
  link to a directory are rejected by the verifier.
- **Directory names.** UTF-8, at most one name per component, no NUL or `/`.

## Kernel conformance and tests

- `fsck.erofs` (erofs-utils) accepts images written by `write_erofs`; the
  tests run it when it is installed on `PATH` and skip otherwise. The CLI
  e2e workflow (`.github/workflows/e2e-tests.yml`) installs `erofs-utils`
  on its Linux runner, runs `limni export-erofs`, and validates the output
  with `fsck.erofs`.
- `limnifs-write` unit tests (`src/erofs.rs`, `src/erofs/verify.rs`) cover a
  nested tree with every node kind (hard link, multi-block file, symlink,
  directory, char/block device, FIFO, socket), listing contents, the
  round-trip, and superblock/directory/file-block/padding corruption.
- `limnifs-write/tests/issue_596_erofs_verify.rs` writes an EROFS image from
  a manifest produced by `write_directory_with_config` (nested directories,
  symlinks to a file and a directory, a hard link, an empty file, a
  multi-block file), then runs `read_erofs` / `verify_erofs`, checks
  determinism, superblock and file-block corruption detection, and
  `fsck.erofs` when available.

## Semver

The reader/verifier API (`read_erofs`, `verify_erofs`, `ErofsListing`,
`ErofsEntry`, `ErofsFileType`) is additive to `limnifs_write::erofs`; the
existing `write_erofs`, `ErofsStats` and `ErofsError` signatures are
unchanged. See [api-stability.md](api-stability.md).
