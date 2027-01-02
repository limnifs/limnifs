# OCFL and BagIt preservation interop (#693)

`limni export-ocfl` and `limni export-bagit` wrap a `.lim` image's
file tree in the two packages used by libraries, archives, and
institutional repositories: an **OCFL 1.1** object and a **BagIt 1.0**
bag. `limni import` (or `limni convert --ocfl|--bagit`) verifies the
package's declaration, inventories/manifests, digests, path safety, and
tag fixity, then writes a `.lim` image whose file contents are
byte-exact.

No wire-format change, no new dependencies, and no network access:
both formats are plain directories with text/JSON metadata generated
and verified with `std` + `sha2` + BLAKE3 in `limnifs-core::preservation`.

## Commands

```sh
# OCFL 1.1 object (destination must be absent or empty)
limni export-ocfl image.lim ./obj \
  --created 2027-01-02T03:04:05Z --message "initial export"

# BagIt 1.0 bag
limni export-bagit image.lim ./bag --created 2027-01-02T03:04:05Z

# Import (auto-detects 0=ocfl_object_1.1 vs bagit.txt)
limni import ./obj restored.lim
limni import ./bag restored.lim --format bagit

# Equivalent convert spellings
limni convert --ocfl ./obj restored.lim
limni convert --bagit ./bag restored.lim

# Standalone validator (Python stdlib; checked in the test suite)
python3 scripts/validate-ocfl-bagit.py ocfl  ./obj
python3 scripts/validate-ocfl-bagit.py bagit ./bag
```

`--created` sets the OCFL `versions.v1.created` timestamp and the
BagIt `Bagging-Date` date; without it the timestamp is
`SOURCE_DATE_EPOCH` rendered as RFC 3339, or the fixed Unix epoch
(`1970-01-01T00:00:00Z`) for deterministic output. The OCFL object id
defaults to `urn:limnifs:<ManifestRoot hex>`; pass `--id` to override.

## OCFL 1.1 layout

```text
<dest>/
  0=ocfl_object_1.1            # text: "ocfl_object_1.1\n"
  inventory.json               # digestAlgorithm sha256, head v1
  inventory.json.sha256        # "<sha256>  inventory.json\n"
  v1/inventory.json            # identical to the root inventory
  v1/inventory.json.sha256
  v1/content/<logical paths>   # extracted image tree
  logs/limnifs-blake3.txt      # LimniFS extension: "<blake3>  <logical path>"
```

The inventory contains exactly the OCFL 1.1 keys `id`, `type`
(`https://ocfl.io/1.1/spec/#inventory`), `digestAlgorithm` (`sha256`),
`head` (`v1`), `manifest` (content digest → `v1/content/...` paths),
and `versions` (`v1` → `created`, optional `message`, `state` mapping
digest → logical paths). Identical file contents share one manifest
digest; content and state path arrays are sorted. The root and `v1/`
inventory sidecars carry the SHA-256 of the exact inventory bytes.

**Digest algorithms.** OCFL 1.1 permits only `sha256` or `sha512` for
inventory content addressing, so exports use `sha256` and the root/v1
inventory sidecar is `inventory.json.sha256`. BLAKE3 is not in OCFL's
inventory fixity vocabulary; instead the exporter writes
`logs/limnifs-blake3.txt` (the optional OCFL `logs` directory is
permitted for local/extension records) with one `<blake3 hex>  <logical
path>` line per file, and the importer verifies it when present.
Import also accepts external single-version objects using `sha256` or
`sha512`; logical states whose content paths differ from
`v1/content/<logical>` are materialized into a temporary sibling
directory before packing.

The importer validates the declaration, allowed root entries, inventory
keys (unknown keys rejected), inventory digest sidecars, head version
directory and version inventory equality, every manifest content path's
digest, state digest references, logical path uniqueness and
non-conflict, and the optional BLAKE3 log. Paths with `..`, leading
`/`, backslashes, control characters, or empty segments are rejected.

## BagIt 1.0 layout

```text
<dest>/
  bagit.txt                   # BagIt-Version: 1.0 + UTF-8
  bag-info.txt                # Bag-Size, Bagging-Date, Payload-Oxum, Source-Organization
  manifest-sha256.txt         # "<sha256>  data/<path>" per payload file, sorted
  tagmanifest-sha256.txt      # sha256 of bag-info.txt, bagit.txt, manifest-sha256.txt
  data/<logical paths>        # extracted image tree
```

Manifest paths are relative, `/`-separated; `%`, CR, and LF in payload
names are percent-encoded (and decoded/validated on import). Import
verifies `bagit.txt` (`BagIt-Version: 1.0`,
`Tag-File-Character-Encoding: UTF-8`), every `manifest-sha256.txt`
digest and payload path, that no payload file is missing from or
unlisted by the manifest, every `tagmanifest-sha256.txt` entry (when
present), and `Payload-Oxum` consistency (when present). Paths outside
`data/`, traversal, duplicates, symlinks, and special files fail
closed.

## Validation script

`scripts/validate-ocfl-bagit.py` is a standalone Python-stdlib
validator (`validate-ocfl-bagit.py <ocfl|bagit> <dir>`) used by the CLI
round-trip tests; it
checks OCFL 1.1 layout, declaration, inventory keys, root/v1 inventory
sidecars, manifest content digests, state logical paths/conflicts,
BLAKE3-log shape/coverage, and BagIt tag files, payload digest coverage,
tag manifests, and `Payload-Oxum`. Python stdlib has no BLAKE3, so the
Rust importer is what checks the actual BLAKE3 digest values.

## Metadata and round-trip limits

- **Contents are byte-exact.** `.lim → OCFL → .lim` and
  `.lim → BagIt → .lim` round-trips preserve regular file contents and
  paths; `.lim` images verify `--deep` after import.
- **File metadata.** Export extracts the image tree into
  `v1/content/` / `data/` with `limni extract`, which preserves POSIX
  modes, timestamps, and (where supported) ownership. For identity-mapped
  OCFL objects (and BagIt bags) import packs directly from that tree, so
  those filesystem attributes survive the round trip. For an OCFL object
  whose logical paths are remapped, materialization copies bytes,
  permissions, and mtimes; ownership and xattrs are not restored.
- **Symlinks and special files are skipped** by both package formats
  (only regular files are manifested); image trees containing them
  export the regular files only.
- **OCFL single-version import.** Exports are v1; import validates the
  head version state of an object (multi-version objects import their
  head state). OCFL `fixity` blocks are ignored; `logs` and `extensions`
  directories are allowed at the root.
- **UTF-8 paths only.** Non-UTF-8 file names fail export with a clear
  error.
- **Destination safety.** Export requires an absent or empty
  destination directory and refuses non-directories or non-empty paths.
  Import never writes the output image unless validation succeeds.
- **No preservation-specific metadata section.** OCFL/BagIt do not
  store LimniFS-specific metadata (xattrs, hardlink identity) beyond
  what the extracted directory carries; see `docs/interop.md` for the
  format's own metadata mapping.
