# Platform mount paths

LimniFS ships `limni` for Linux, macOS, and Windows. Read-only browsing
of a `.lim` image is available on every target through two additive,
opt-in frontends that share one platform-neutral adapter
(`limni/src/mount_core.rs`):

| Path | Command | Feature | Needs |
|---|---|---|---|
| Unix FUSE | `limni mount <image> <dir>` | `fuse` | libfuse (Linux) / macFUSE (macOS) |
| Windows ProjFS | `limni mount <image> <dir>` | `mount-windows` | Windows 10 1809+ / Server 2019+ (built in, no driver) |
| WebDAV (all OSes) | `limni serve <image> [--bind ADDR]` | none (std only) | an OS WebDAV client |

The default `cargo build` gains no dependency and stays air-gapped:
`fuse` and `mount-windows` are opt-in features, and `limni serve`
binds a loopback socket only when the user runs it.

## Shared adapter: `mount_core`

`limni/src/mount_core.rs` is the single definition of the read-only
VFS-to-OS contract: inode mapping (root = host inode `1`), attribute
normalization, paginated `readdir`, `read` clamping, `xattr` and error
classification (`MountError`: not found, not a directory, is a
directory, invalid input, name too long, no xattr, I/O). Every frontend
(FUSE, ProjFS, WebDAV) calls it, so parity is structural rather than
per-backend reimplementation, and its tests run on every host.

For images whose root inode is not `1` (the streaming writer allocates
file inodes before directory inodes), `MountFs` builds a collision-free
bijection: the root stays host inode `1` and any non-root inode that
occupied number `1` moves to a synthetic id above the image's highest
inode number.

## Unix FUSE (`fuse` feature)

```sh
cargo build --release -p limni --features fuse
limni mount image.lim /mnt/limnifs
```

Read-only; `create`/`write`/`unlink` answer `ENOSYS`. Serves modes,
nlink, mtime, xattrs (stored keys verbatim), directory pagination, and
windowed reads through the shared adapter. Identical behavior to the
pre-#662 FUSE frontend.

## Windows ProjFS (`mount-windows` feature)

```powershell
cargo build --release -p limni --features mount-windows
limni mount image.lim C:\mnt\limnifs
```

Windows release binaries from the GitHub Release are built with
`mount-windows` enabled, so the shipped `limni.exe` provides
`limni mount` once the OS feature is enabled and the mount point is an
existing empty directory.

The Windows backend uses the built-in **Projected File System**
(`ProjectedFSLib.dll`), not a kernel driver and not a third-party
dependency:

- `limni/src/projfs.rs` (`cfg(all(windows, feature = "mount-windows"))`)
  loads the handful of `ProjectedFSLib` entry points at mount time with
  `LoadLibraryExW` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) + `GetProcAddress`
  — no link-time import and no Windows SDK import library — declares
  the `#[repr(C)]` structures from the Windows 10 RS5 SDK header
  `projectedfslib.h`, and installs seven callback trampolines. Loading
  at runtime keeps `limni` starting normally on a stock Windows install
  where `ProjectedFSLib.dll` is absent (it is only present when
  `Client-ProjFS` is enabled); `limni mount` then fails with the enable
  command instead. Every `unsafe` block has a SAFETY comment; the
  crate's `unsafe_code` deny is overridden only on those audited items.
- `limni/src/projfs_core.rs` (pure Rust, compiled and tested on every
  host including the Windows CI runner) implements the projection
  semantics: Windows path parsing (`\dir\file`, rejecting `.`/`..`,
  NUL, control characters, `<>:"/\|?*`, trailing dots/spaces, reserved
  DOS device names), ASCII case-insensitive lookup fallback, Windows
  `FILETIME` conversion, placeholder metadata, directory enumeration
  sessions with `PrjFileNameMatch`-style `*`/`?` filtering and
  retry-without-loss paging, file data reads, a minimal read-only
  security descriptor (owner/group `SYSTEM`, one `Everyone`
  `FILE_GENERIC_READ` ACE), and HRESULT mapping.

Requirements: Windows 10 version 1809+ or Windows Server 2019+.
ProjFS is an optional OS component and is not enabled by default;
enable it once with
`Enable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart`
(feature names differ by SKU — list candidates with
`Get-WindowsOptionalFeature -Online`; a reboot is needed if the cmdlet
reports `RestartNeeded`). The mount point must be an existing empty
directory. The process stays in the foreground — `Ctrl-C` exits and
ProjFS inactivates the instance.

Read-only enforcement: existing projected entries are placeholders
marked `FILE_ATTRIBUTE_READONLY`, and the instance registers the four
pre-operation notifications ProjFS exposes (`PRE_DELETE`,
`PRE_RENAME`, `PRE_SET_HARDLINK`, `FILE_PRE_CONVERT_TO_FULL`); the
notification callback denies each with `ERROR_ACCESS_DENIED`, so
overwriting, deleting, renaming, or hard-linking a projected file
fails. **Creation is the documented ProjFS limit:** ProjFS has no
pre-create notification (`PRJ_NOTIFY_NEW_FILE_CREATED` is delivered
after the create completes and cannot veto it), so a new file or
directory created directly inside the mount cannot be refused by the
provider and lands in the host directory as an ordinary local entry.
The `.lim` image and its slab sidecars are never modified: the
projection is read-only with respect to the image.

### What is preserved on Windows

- Directory structure and names representable on Windows. Names
  Windows cannot name (`<>:"/\|?*`, control characters, trailing dot
  or space, reserved device names such as `CON`/`NUL`/`COM1`) are
  omitted from the projected directory listing and cannot be looked up.
- Regular file content, byte-exact, random access by offset (windowed
  reads, per-file sizes from placeholder info).
- The read-only attribute on files and the directory attribute on
  directories.
- Timestamps: the image's `mtime` is exposed as creation, access,
  write and change time (LimniFS carries no separate atime/ctime).
- Symlinks project as read-only regular files whose content is the
  link target. Native reparse-point projection
  (`PrjWritePlaceholderInfo2` + `PRJ_EXT_INFO_TYPE_SYMLINK`) is a
  follow-up.

### What is not preserved on Windows

- POSIX permission bits beyond the read-only attribute.
- Ownership (`uid`/`gid`).
- Extended attributes, including NTFS alternate data streams and
  security descriptors (#375); the projected security descriptor is
  the constant read-only one above, not any captured Windows SD.
- Hard-link identity (`nlink` is not surfaced; each name is its own
  placeholder).
- Unicode case folding: lookup falls back to ASCII case-insensitive
  matching only.

## macFUSE-free path: `limni serve` (WebDAV)

```sh
limni serve image.lim                      # http://127.0.0.1:8080/
limni serve image.lim --bind 127.0.0.1:9000
```

`limni/src/webdav.rs` is a small read-only WebDAV server built on
`std::net` alone — no dependency, no FUSE, no kernel extension, no
mount helper. It is not a mount syscall: the user's operating-system
WebDAV client connects to the loopback URL, which is why no subprocess
or helper is invoked from `limni` at all.

| Method | Result |
|---|---|
| `OPTIONS` | `200`, `DAV: 1`, `MS-Author-Via: DAV`, `Allow: OPTIONS, GET, HEAD, PROPFIND` |
| `PROPFIND` | `207 Multi-Status` XML (`Depth: 0` or `1`; deeper requests are capped at depth 1) |
| `GET` / `HEAD` | file bytes with `Content-Type`, `Content-Length`, `Last-Modified` (IMF-fixdate), `ETag`, `Accept-Ranges: bytes`; single `Range` → `206`/`416`; directories render an HTML index |
| everything else (`PUT`, `DELETE`, `MKCOL`, `MOVE`, `COPY`, `PROPPATCH`, `LOCK`, `UNLOCK`, …) | `405 Method Not Allowed` with `Allow` |

Paths are percent-decoded and validated per component; `..`, `%2F`,
NUL and non-UTF-8 names are rejected with `400`, so request paths
cannot escape the image.

Mounting with the OS client (the user runs these, never `limni`):

- **macOS:** Finder → Go → Connect to Server → `http://127.0.0.1:8080/`,
  or `mount_webdav http://127.0.0.1:8080/ /mnt/limnifs` (requires admin
  for the mount helper, like any OS mount).
- **Windows:** Explorer → Map network drive (WebDAV) with the printed
  URL, or `net use` (WebClient service enabled).
- **Linux:** `mount -t davfs http://127.0.0.1:8080/ /mnt` (davfs2) or
  GVfs.

Security: there is no authentication. The default bind is loopback;
`--bind 0.0.0.0:8080` exposes the image read-only to anyone who can
reach the port.

## Why not FSKit or NFS on macOS?

- **FSKit** (macOS 15.4+) is Apple's user-space filesystem framework,
  but a filesystem is an app extension: a signed bundle built with
  Xcode/Swift, installed and enabled in System Settings. It is not a
  userspace mount API a standalone Rust CLI can call; a future
  signed-extension target could wrap the same VFS, but it is not part
  of `limni serve`/`limni mount`.
- **NFSv3/NFSv4 server** was evaluated and not chosen: a real OS mount
  needs privileged ports (`111` rpcbind and `2049`) or an explicit
  port map, and mounting from `limni mount` would mean spawning the OS
  mount helper — forbidden by the repository's no-subprocess rule.
  A pure-Rust NFS server would still only expose a URL for the user to
  mount, which WebDAV does with a smaller, std-only implementation and
  first-class OS clients on all three platforms.
- **`limni mount` without FUSE on macOS:** there is no public
  userspace kernel-mount API for a plain CLI binary, so the supported
  macFUSE-free path is `limni serve` + the OS WebDAV client. Building
  with `--features fuse` keeps using macFUSE as before.

## CI coverage

- `cargo test --workspace` (Linux, macOS, and both Windows runners)
  runs the `mount_core`, `projfs_core`, and `webdav` unit tests and
  `limni/tests/webdav_smoke.rs`, which spawns `limni serve` on
  `127.0.0.1:0` and performs list/cat/stat/range/refused-write checks
  over TCP. The Windows job also runs `webdav_smoke` as an explicit
  named step on both `windows-latest` and `windows-11-arm`.
- The Windows "all features except fuse" check compiles
  `limni/mount-windows`, so the `ProjectedFSLib` FFI layer is built on
  both Windows CI architectures (x86_64 and ARM64).
- **Live ProjFS mount (windows-latest):** the Windows job enables the
  ProjFS optional feature (the feature is discovered with
  `Get-WindowsOptionalFeature -Online` because the SKU spelling
  differs, then enabled with
  `Enable-WindowsOptionalFeature -Online -FeatureName <name> -NoRestart`),
  waits for `ProjectedFSLib.dll` and the `prjflt` filter, and runs
  `limni/tests/projfs_smoke.rs` against the release `limni.exe` built
  with the shipped feature set (`LIMNI_PROJFS_BIN`). The test builds a
  `.lim` fixture (inline, empty, slab-backed, symlink, subdirectory,
  and a Windows-unrepresentable colon name), spawns
  `limni mount <image> <dir>`, and reads the projection through
  `std::fs`: root/subdirectory listings with the colon name filtered
  out, byte-exact reads of inline, slab-backed, empty and symlink
  content, ASCII case-insensitive lookup (`A.TXT`, `Sub/B.TXT`), stat
  sizes/attributes/mtime, refused overwrite/delete/rename/hardlink,
  and clean teardown (terminating the provider stops the projection).
  It skips with a printed message **only** when the Windows Optional
  Feature API reports the ProjFS feature not enabled (and
  `ProjectedFSLib.dll` is absent); any failure once the feature is
  enabled fails the job. xattrs are not part of the Windows projection
  (see above), so there is no xattr assertion on this runner.
- **Release binary build gate:** the Windows job builds
  `cargo build --release --locked --bin limni --features tar,sparse-index,xattr,mount-windows`
  on both Windows architectures, so the release binary's link step runs
  on windows-latest and windows-11-arm before a tag drives the release.
  `mount-windows` adds no link-time dependency (`projfs.rs` resolves
  `ProjectedFSLib.dll` at mount time; only `kernel32` is linked), so no
  Windows SDK import library is required to build and `limni` starts on
  hosts where the optional feature is off. The live smoke test above is
  the runtime proof on windows-latest. `release.yml` builds every target
  with the same feature set (`mount-windows` is an inert empty feature
  off Windows), so the Windows release binary ships `limni mount` and
  the release attestation's `--command` records that exact command.
