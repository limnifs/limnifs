# Interop test fixtures (#664)

Pinned real images for `limni convert` (SquashFS / DwarFS pure-Rust readers)
and `limni export-composefs` tests (`limni/tests/interop_cli.rs`).

## Source tree

All images were built from one source directory (mtimes fixed to
`1_700_000_000` seconds, owned by uid 502 / gid 20 on the authoring
host — the tests assert those values):

```
README.txt        "LimniFS interop fixture: pure-Rust SquashFS and DwarFS readers, composefs writer.\n" * 4
copy.txt          same bytes as README.txt (distinct inode: content dedup)
tiny.txt          "tiny\n"
empty.txt         (empty)
data.bin          9000 deterministic pseudo-random bytes (incompressible; multi-block)
sub/note.txt      "nested note that compresses well. " * 20
sub/deep/leaf.txt "leaf content\n"
empty_dir/        (empty directory)
link -> README.txt
dirlink -> sub
hard.txt           hard link to README.txt
xattrs (SquashFS only): README.txt user.test=hello, sub user.dir=dirval
```

## Images

| File | Made with |
|---|---|
| `squashfs-{gzip,zstd,lz4,xz}.squashfs` | `mksquashfs src out -comp <comp> -b 4096 -noappend -xattrs` (squashfs-tools 4.7.5) |
| `dwarfs-{zstd,lzma,lz4}.dwarfs` | `mkdwarfs -i src -o out -f --compression=<zstd:level=3\|lzma:level=3\|lz4>` (DwarFS 0.15.6) |

Regenerate on macOS/Linux with those two tools after changing the source
tree; keep the fixed mtimes/owner (or update the constants at the top of
`limni/tests/interop_cli.rs`).
