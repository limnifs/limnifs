# Selective disclosure: membership and predicate proofs

`limnifs-core::prove` lets a holder of a LimniFS image produce a compact JSON
proof that an independent verifier holding **only the image's `ManifestRoot`**
can check — without the image, the slabs, or the rest of the tree. Two proof
kinds share one membership core:

- **Membership** — the regular file at `path` exists in the image with the
  stated stat fields, size, and content commitment (inline digest or slice
  drop IDs).
- **Predicate** — that file additionally satisfies simple predicates:
  `size<=N` and/or `BLAKE3(content)` starts with a hex prefix.

There is **no zero-knowledge machinery** and no wire-format change.

## CLI

```sh
# Membership proof for a file (JSON on stdout, or --out proof.json)
limni prove image.lim --path /etc/hello.txt --out proof.json

# Membership + predicates
limni prove image.lim --path /var/lib/app.db \
    --predicate 'size<=1048576' \
    --predicate 'hash-prefix=deadbeef' --out proof.json

# Verify against a manifest root (64-char hex or b3:<base32>)
limni prove-verify proof.json --root 6f1c...

# Verify internal consistency and print the root the proof binds
limni prove-verify proof.json
```

`prove-verify` exits `0` only when every check passes; any tampered chunk,
directory entry, inode field, section hash, predicate, or root mismatch exits
non-zero.

## Proof shape

A membership proof (`proof_type: "membership"`) carries:

| Field | Meaning |
|---|---|
| `version` | Proof schema version (`1`). |
| `root` | The manifest root the proof binds to (64-char hex). |
| `section_hashes` | The ten 32-byte manifest section hashes (`metadata`, `format_header`, `feature_flags`, `metadata_reference`, `slab_index`, `crypto_params`, `ec_params`, `dms_policy`, `delta_linkage`, `history`). |
| `path` | Canonical absolute path of the proved file. |
| `root_inode` | Root directory inode number that anchors the path. |
| `inode` | Stat statement (`number`, `mode`, `uid`, `gid`, `mtime_ns`, `ctime_ns`, `nlink`, `size`) and content statement: `inline { size, digest }` or `slices [{ file_byte_start, file_byte_end, drop_id, drop_byte_start, drop_byte_len }]`. |
| `witness` | Byte spans of the metadata-blob records needed to replay the path: `root_inode_span`, `steps [{ name, parent_inode, child_inode, dir_node_span, child_inode_span }]`, and (for shared-inline files) `shared_inline { table_offset, entry_count, entry_spans }`. |
| `metadata_blob_len` | Length of the uncompressed metadata blob. |
| `chunks` | Revealed 1 KiB BLAKE3 leaf chunks of the metadata blob: `offset`, `length`, `data` (hex), and `siblings` (bottom-up chaining values). |

A predicate proof (`proof_type: "predicate"`) wraps a membership proof plus
`predicates` (`[{ "kind": "size_le", "max": N }]` or
`[{ "kind": "hash_prefix", "prefix": "<hex>" }]`) and an optional
`content_hash` (the digest the `hash-prefix` predicates were checked against).

## How verification works

1. **Root.** Recompute `BLAKE3("limnifs/v1" || ten section hashes)` from
   `section_hashes`; require it equals both `root` and the expected root.
2. **Blob inclusion.** For each revealed chunk, verify its BLAKE3 chaining
   value path (leaf CV from `offset` + `data`, merged with `siblings` in the
   canonical tree shape for `metadata_blob_len`, final root merge) against the
   `metadata` slot = `BLAKE3(metadata_blob)`. Leaf chaining values bind the
   chunk's absolute offset; sibling CVs commit to everything else in the blob.
3. **Path replay.** Parse the root inode from its revealed record; for each
   step, parse the directory node, check `dir_node_hash(entries)` equals the
   parent inode's `ContentHandle::Directory` hash, look up `name`, check the
   entry references `child_inode`, and parse the child inode from its record.
   The concatenated step names must equal `path`, and the target must be a
   regular file.
4. **Statement check.** Recompute the inode stat fields, size, inline digest
   (from committed bytes) or slice statement (including drop IDs), and require
   exact equality with `inode`.
5. **Predicates.** `size<=N` compares the committed size. `hash-prefix`
   compares the digest: for inline files it is recomputed from committed
   bytes; for slice-backed files it is the prover-supplied `content_hash`.

## Privacy: what a proof reveals

Selective disclosure here means *not shipping the rest of the image*. The
proof is not zero-knowledge; it reveals:

- the claimed path and its inode record;
- **inline content** of the claimed file (≤ the inline threshold, because the
  record sits inside a revealed metadata chunk);
- every directory node along the path — v0.1 directory nodes are a single
  leaf, so these list **all sibling entry names** in the ancestor directories;
- the 1 KiB BLAKE3 leaf chunks covering those records. Records are packed into
  the metadata blob, so records adjacent in the same chunk (≤ 1 KiB per
  revealed chunk) are disclosed too;
- the ten section hashes (public image-identity commitments).

Everything else in the metadata blob contributes only 32-byte sibling
chaining values. Slice-backed file contents are never revealed — only the
per-drop BLAKE3 IDs and slice ranges.

## Limits

- **No zero knowledge.** Predicates are evaluated on values the verifier can
  see; there is no private-predicate circuit. A future ZK circuit would be a
  separate, feature-gated addition.
- **Root anchor.** The manifest does not commit a root-inode pointer (readers
  infer the unique unreferenced directory inode). A verifier holding only the
  root cannot prove that uniqueness, so the path is anchored at the proof's
  `root_inode`; `limni prove` uses the image's reader-derived root. Full
  root-uniqueness is not proven.
- **Slice-backed content digest.** The manifest commits per-drop IDs
  (`BLAKE3(plaintext)` per drop), not a whole-file `BLAKE3(content)`.
  `size<=N` is sound from the committed inode record; `hash-prefix` on a
  slice-backed file checks the prover-supplied `content_hash` (for inline
  files the digest is recomputed and any claimed value must match).
- **Blob length.** `metadata_blob_len` fixes the BLAKE3 tree shape and the
  final chunk length; a chunk inclusion proof authenticates leaf bytes and
  offsets, not the total length of unrevealed sibling subtrees.
- **Small images.** If the metadata blob fits in one 1 KiB chunk, the single
  leaf chunk is the whole blob; the proof then reveals the entire metadata
  blob. This is inherent to a flat-blob commitment with no wire change.
- **Hash prefix width.** Prefixes are byte-aligned (`1..=32` bytes, even-length
  hex).

## Compatibility

No wire-format change: proofs are an offline artifact over the existing
manifest sections and metadata blob. `limnifs-core` gains a `serde`
dependency for the proof schema (already in the workspace dependency graph).
