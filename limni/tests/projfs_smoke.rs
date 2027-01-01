//! Live end-to-end smoke for the Windows `ProjFS` mount backend
//! (`mount-windows` feature): builds a small `.lim` fixture, spawns
//! the real `limni mount` binary, reads the projection through the
//! Win32 filesystem API (`std::fs`), and terminates the mount.
//!
//! Runs only on Windows with `mount-windows` enabled (the Unix CI
//! matrices compile this file to an empty crate). The Windows runner
//! needs the Projected File System optional feature (`Client-ProjFS`,
//! or the Server-SKU spelling): `Get-WindowsOptionalFeature -Online`
//! below is the feature-availability probe. A host that does not have
//! the feature enabled reports a skip with the enable command and
//! returns; once the feature is enabled, any mount or read failure is
//! a test failure.
//!
//! By default the test spawns the test-profile binary Cargo builds for
//! integration tests. Set `LIMNI_PROJFS_BIN` to exercise another
//! build (the Windows CI job points it at the release binary built
//! with the shipped feature set `tar,sparse-index,xattr,mount-windows`).

#![cfg(all(windows, feature = "mount-windows"))]

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::os::windows::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, UNIX_EPOCH};

use limnifs_write::stream::{EntryMeta, StreamWriter};
use limnifs_write::WriteConfig;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// `FILE_ATTRIBUTE_READONLY`.
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
/// `FILE_ATTRIBUTE_DIRECTORY`.
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;

/// Inline file content.
const A_TEXT: &[u8] = b"hello projfs\n";
/// Nested file content.
const B_TEXT: &[u8] = b"world";
/// File deliberately left unhydrated until after the provider exits
/// (see `unmount`).
const COLD_TEXT: &[u8] = b"cold: hydrated only after unmount\n";
/// Symlink target: `ProjFS` projects a symlink as a read-only regular
/// file whose content is the target path.
const LINK_TARGET: &str = "a.txt";
/// A name Windows cannot represent; the projection must omit it.
const COLON_NAME: &str = "bad:name.txt";
/// Slab-backed file length (multi-drop, like the shared mount fixture).
const BIG_LEN: usize = 1_500_000;
/// Timestamp stamped on every fixture inode (2023-11-14T22:13:20Z).
const MTIME_NS: u64 = 1_700_000_000_000_000_000;

const READY_TIMEOUT: Duration = Duration::from_secs(30);
const UNMOUNT_TIMEOUT: Duration = Duration::from_secs(15);

fn xorshift(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn big_bytes() -> Vec<u8> {
    xorshift(BIG_LEN, 0x5EED_5EED_5EED_5EED)
}

/// The `limni` binary under test: `LIMNI_PROJFS_BIN` when set, else the
/// test-profile binary Cargo builds for integration tests.
fn limni_binary() -> PathBuf {
    match std::env::var_os("LIMNI_PROJFS_BIN") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(env!("CARGO_BIN_EXE_limni")),
    }
}

struct Fixture {
    root: PathBuf,
    image: PathBuf,
    mountpoint: PathBuf,
    big: Vec<u8>,
}

impl Fixture {
    fn build() -> Self {
        let id = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("limni-projfs-smoke-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let image_dir = root.join("image");
        let mountpoint = root.join("mnt");
        fs::create_dir_all(&image_dir).expect("create image dir");
        fs::create_dir_all(&mountpoint).expect("create mountpoint");

        let big = big_bytes();
        let config = WriteConfig::default_v0_1();
        let artifact = {
            let mut writer = StreamWriter::new(&config).expect("stream writer");
            writer
                .stage_file(
                    "a.txt",
                    EntryMeta::new(MTIME_NS, 0o644),
                    &[
                        ("user.comment".to_owned(), b"hello xattr".to_vec()),
                        ("user.other".to_owned(), b"second".to_vec()),
                    ],
                    A_TEXT,
                )
                .expect("stage a.txt");
            writer
                .stage_file("empty.txt", EntryMeta::new(MTIME_NS, 0o644), &[], b"")
                .expect("stage empty.txt");
            writer
                .stage_file(COLON_NAME, EntryMeta::new(MTIME_NS, 0o644), &[], b"colon")
                .expect("stage bad:name.txt");
            writer
                .stage_file("sub/b.txt", EntryMeta::new(MTIME_NS, 0o644), &[], B_TEXT)
                .expect("stage sub/b.txt");
            writer
                .add_dir("emptydir", EntryMeta::new(MTIME_NS, 0o755))
                .expect("add emptydir");
            writer
                .stage_file("big.bin", EntryMeta::new(MTIME_NS, 0o644), &[], &big)
                .expect("stage big.bin");
            writer
                .stage_file("cold.txt", EntryMeta::new(MTIME_NS, 0o644), &[], COLD_TEXT)
                .expect("stage cold.txt");
            writer
                .add_symlink("link", LINK_TARGET, EntryMeta::new(MTIME_NS, 0o777))
                .expect("add link");
            writer.finish().expect("finish fixture")
        };
        assert!(
            artifact.drop_count > 1,
            "fixture big.bin must be multi-drop and slab-backed"
        );
        assert!(
            artifact.metadata_sidecar.is_none(),
            "fixture metadata must be inlined for Vfs::open"
        );

        let image = image_dir.join("image.lim");
        fs::write(&image, &artifact.bytes).expect("write manifest");
        for slab in &artifact.slabs {
            let name = limnifs_core::locator::local_sidecar_name(&slab.locator)
                .expect("flat slab locator");
            fs::write(image_dir.join(name), &slab.bytes).expect("write slab");
        }
        if let Some(side) = &artifact.metadata_sidecar {
            let name = limnifs_core::locator::local_sidecar_name(&side.locator)
                .expect("flat metadata locator");
            fs::write(image_dir.join(name), &side.bytes).expect("write metadata sidecar");
        }
        Self {
            root,
            image,
            mountpoint,
            big,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // The directory was marked as a ProjFS virtualization root, so
        // removal may be refused after the provider exits; the temp
        // directory is ephemeral in CI and failure to clean it up is
        // not a test failure.
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// A running `limni mount` child plus its fixture. `Drop` terminates
/// the provider so a panicking assertion never leaves a mount behind.
struct LiveMount {
    child: Child,
    fixture: Fixture,
}

impl LiveMount {
    fn spawn() -> Self {
        let fixture = Fixture::build();
        let binary = limni_binary();
        let child = Command::new(&binary)
            .arg("mount")
            .arg(&fixture.image)
            .arg(&fixture.mountpoint)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("spawn {} mount: {error}", binary.display()));
        Self { child, fixture }
    }

    fn wait_ready(&mut self) {
        let probe = self.fixture.mountpoint.join("a.txt");
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            if let Ok(Some(status)) = self.child.try_wait() {
                panic!(
                    "limni mount exited before the projection became ready ({status}); stderr: {}",
                    self.drain_stderr()
                );
            }
            if fs::metadata(&probe).is_ok_and(|meta| meta.is_file()) {
                return;
            }
            if Instant::now() >= deadline {
                let stderr = self.drain_stderr_after_kill();
                panic!(
                    "timed out after {READY_TIMEOUT:?} waiting for the ProjFS projection at \
                     {}; stderr: {stderr}",
                    self.fixture.mountpoint.display()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn drain_stderr(&mut self) -> String {
        let Some(mut stderr) = self.child.stderr.take() else {
            return String::new();
        };
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text.trim().to_owned()
    }

    fn drain_stderr_after_kill(&mut self) -> String {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.drain_stderr()
    }

    /// Unmount by terminating the provider process: a `ProjFS`
    /// virtualization instance is inactivated when its provider
    /// process exits (the same lifecycle as a foreground FUSE mount).
    fn unmount(mut self) {
        self.stop_provider();
        // Once the provider is gone, hydrating a placeholder that was
        // never read before the exit must fail (the ProjFS kernel may
        // still serve already-hydrated files from its cache, so probe
        // `cold.txt`, which the test deliberately never reads until
        // here). The provider's abrupt termination leaves the instance
        // inactive; a read that needs the provider returns an error.
        let probe = self.fixture.mountpoint.join("cold.txt");
        let deadline = Instant::now() + UNMOUNT_TIMEOUT;
        loop {
            if let Err(_error) = fs::read(&probe) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "projection at {} still hydrated an unread placeholder \
                 {UNMOUNT_TIMEOUT:?} after the provider exited",
                self.fixture.mountpoint.display()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop_provider(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

impl Drop for LiveMount {
    fn drop(&mut self) {
        self.stop_provider();
    }
}

/// Result of querying the Windows Optional Feature API for `ProjFS`.
#[derive(Debug)]
enum ProjFsFeature {
    /// The feature is installed and enabled.
    Enabled,
    /// The feature exists on this SKU but is not enabled.
    NotEnabled { name: String, state: String },
    /// No `ProjFS` optional feature was listed, or the API could not be
    /// queried (for example from a non-elevated shell).
    Unavailable(String),
}

/// Query the Windows Optional Feature API (`Get-WindowsOptionalFeature`,
/// the `PowerShell` surface over `DISM`) for the `ProjFS` feature. Feature
/// naming varies by SKU (`Client-ProjFS` on Windows 10/11; the Server
/// SKUs have used other spellings), so every candidate is tried and
/// the first Enabled match wins.
fn projfs_feature() -> ProjFsFeature {
    const CANDIDATES: [&str; 3] = ["Client-ProjFS", "Projected-FS", "Projected-FileSystem"];
    let mut listed_disabled: Option<(String, String)> = None;
    let mut last_error = String::new();
    for name in CANDIDATES {
        let script = format!(
            "$feature = Get-WindowsOptionalFeature -Online -FeatureName '{name}' -ErrorAction Stop \
             | Select-Object -First 1; if ($null -ne $feature) {{ Write-Output $feature.State }}"
        );
        let output = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        match output {
            Ok(out) if out.status.success() => {
                let state = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if state.is_empty() {
                    continue;
                }
                if state.eq_ignore_ascii_case("Enabled") {
                    return ProjFsFeature::Enabled;
                }
                listed_disabled = Some((name.to_owned(), state));
            }
            Ok(out) => {
                last_error = String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .replace(['\r', '\n'], " ");
            }
            Err(error) => last_error = error.to_string(),
        }
    }
    if let Some((name, state)) = listed_disabled {
        return ProjFsFeature::NotEnabled { name, state };
    }
    if last_error.is_empty() {
        last_error.push_str("the optional-feature API listed no ProjFS feature");
    }
    ProjFsFeature::Unavailable(last_error)
}

fn projectedfs_lib_path() -> PathBuf {
    let system_root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(system_root)
        .join("System32")
        .join("ProjectedFSLib.dll")
}

#[test]
#[allow(clippy::too_many_lines)]
fn projfs_mount_read_only_round_trip() {
    match projfs_feature() {
        ProjFsFeature::Enabled => {}
        ProjFsFeature::NotEnabled { name, state } => {
            eprintln!(
                "SKIP: Windows optional feature {name} is {state}; enable ProjFS with \
                 `Enable-WindowsOptionalFeature -Online -FeatureName {name} -NoRestart` and \
                 rerun to exercise the live mount"
            );
            return;
        }
        ProjFsFeature::Unavailable(reason) => {
            if !projectedfs_lib_path().is_file() {
                eprintln!(
                    "SKIP: Windows Projected File System is not available on this host \
                     (optional-feature query: {reason}; {} missing)",
                    projectedfs_lib_path().display()
                );
                return;
            }
            eprintln!(
                "note: optional-feature query unavailable ({reason}); {} is present, so the \
                 live mount is attempted",
                projectedfs_lib_path().display()
            );
        }
    }

    let mut mount = LiveMount::spawn();
    mount.wait_ready();
    let mnt = mount.fixture.mountpoint.clone();

    // list: root children, with the Windows-unrepresentable colon name
    // (staged in the image) filtered out of the projection.
    let names: BTreeSet<String> = fs::read_dir(&mnt)
        .expect("list root")
        .map(|entry| {
            entry
                .expect("root dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    let expected: BTreeSet<String> = [
        "a.txt",
        "big.bin",
        "cold.txt",
        "emptydir",
        "empty.txt",
        "link",
        "sub",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(names, expected, "projected root listing");
    assert!(!names.contains(COLON_NAME));

    let sub_names: Vec<String> = fs::read_dir(mnt.join("sub"))
        .expect("list sub")
        .map(|entry| {
            entry
                .expect("sub dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(sub_names, vec!["b.txt".to_owned()]);
    assert!(fs::read_dir(mnt.join("emptydir"))
        .expect("list emptydir")
        .next()
        .is_none());

    // cat: inline, nested, empty, slab-backed, symlink target, and
    // ASCII case-insensitive lookup on a case-sensitive image tree.
    assert_eq!(fs::read(mnt.join("a.txt")).expect("cat a.txt"), A_TEXT);
    assert_eq!(
        fs::read(mnt.join("sub").join("b.txt")).expect("cat sub/b.txt"),
        B_TEXT
    );
    assert_eq!(fs::read(mnt.join("empty.txt")).expect("cat empty.txt"), b"");
    assert_eq!(
        fs::read(mnt.join("big.bin")).expect("cat big.bin"),
        mount.fixture.big
    );
    assert_eq!(
        fs::read(mnt.join("link")).expect("cat link"),
        LINK_TARGET.as_bytes()
    );
    assert_eq!(fs::read(mnt.join("A.TXT")).expect("cat A.TXT"), A_TEXT);
    assert_eq!(
        fs::read(mnt.join("Sub").join("B.TXT")).expect("cat Sub/B.TXT"),
        B_TEXT
    );
    // A Windows-unrepresentable name cannot be looked up (Windows
    // treats the colon as an alternate-data-stream separator, so the
    // lookup fails rather than reaching a projected file).
    assert!(fs::metadata(mnt.join(COLON_NAME)).is_err());

    // stat: sizes, kinds, attributes, and mtime.
    let a = fs::metadata(mnt.join("a.txt")).expect("stat a.txt");
    assert!(a.is_file());
    assert_eq!(a.len(), A_TEXT.len() as u64);
    assert_ne!(a.file_attributes() & FILE_ATTRIBUTE_READONLY, 0);
    assert_eq!(a.file_attributes() & FILE_ATTRIBUTE_DIRECTORY, 0);
    assert_eq!(
        a.modified()
            .expect("a.txt mtime")
            .duration_since(UNIX_EPOCH)
            .expect("mtime after unix epoch")
            .as_secs(),
        MTIME_NS / 1_000_000_000
    );

    let big = fs::metadata(mnt.join("big.bin")).expect("stat big.bin");
    assert!(big.is_file());
    assert_eq!(big.len(), mount.fixture.big.len() as u64);
    assert_ne!(big.file_attributes() & FILE_ATTRIBUTE_READONLY, 0);

    let sub = fs::metadata(mnt.join("sub")).expect("stat sub");
    assert!(sub.is_dir());
    assert_ne!(sub.file_attributes() & FILE_ATTRIBUTE_DIRECTORY, 0);

    let root = fs::metadata(&mnt).expect("stat root");
    assert!(root.is_dir());
    assert_ne!(root.file_attributes() & FILE_ATTRIBUTE_DIRECTORY, 0);

    let link = fs::metadata(mnt.join("link")).expect("stat link");
    assert!(
        link.is_file(),
        "symlinks project as regular files on Windows"
    );
    assert_eq!(link.len(), LINK_TARGET.len() as u64);
    assert_ne!(link.file_attributes() & FILE_ATTRIBUTE_READONLY, 0);

    let empty = fs::metadata(mnt.join("empty.txt")).expect("stat empty.txt");
    assert_eq!(empty.len(), 0);

    // xattr: the ProjFS projection does not surface POSIX extended
    // attributes (docs/platform-mounts.md, "What is not preserved on
    // Windows"), so there is no xattr read to assert here; the shared
    // adapter's xattr behavior is covered by the mount_core unit tests
    // that also run on the Windows runner.

    // Read-only enforcement: existing placeholders are read-only and
    // the provider denies the pre-operation notifications it registers
    // (overwrite via FILE_PRE_CONVERT_TO_FULL, delete, rename, hardlink).
    assert!(
        fs::OpenOptions::new()
            .write(true)
            .open(mnt.join("a.txt"))
            .is_err(),
        "opening a projected file for write must fail"
    );
    assert!(
        fs::write(mnt.join("a.txt"), b"mutated").is_err(),
        "overwriting a projected file must fail"
    );
    assert!(
        fs::remove_file(mnt.join("a.txt")).is_err(),
        "deleting a projected file must fail"
    );
    assert!(
        fs::rename(mnt.join("a.txt"), mnt.join("moved.txt")).is_err(),
        "renaming a projected file must fail"
    );
    assert!(
        fs::hard_link(mnt.join("a.txt"), mnt.join("hard.txt")).is_err(),
        "hard-linking a projected file must fail"
    );
    // Nothing was modified: the file still reads back unchanged.
    assert_eq!(
        fs::read(mnt.join("a.txt")).expect("cat a.txt after refused mutations"),
        A_TEXT
    );
    // ProjFS has no pre-creation notification (see
    // docs/platform-mounts.md), so creating a brand-new file inside
    // the mount is not assertable as refused; the `.lim` image and its
    // slab sidecars are never modified either way.

    mount.unmount();
}
