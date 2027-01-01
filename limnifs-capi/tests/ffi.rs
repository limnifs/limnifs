//! End-to-end tests over the public C ABI surface (called from Rust).
//!
//! Each test drives the same `extern "C"` entry points a C or Python
//! caller uses: create from a directory, verify the manifest root, open,
//! list/stat, read full and ranged bytes, extract, deep-verify, and the
//! manifest-only (no local slabs) degradation path.

#![allow(unsafe_code)] // Tests exercise the raw C ABI pointers directly.
#![allow(clippy::borrow_as_ptr)] // `&mut out` slots are passed to the C ABI.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

use limnifs::{
    limnifs_abi_version, limnifs_buffer_free, limnifs_create_from_directory, limnifs_extract,
    limnifs_extract_file, limnifs_image_free, limnifs_image_is_manifest_only,
    limnifs_image_merkle_root, limnifs_last_error, limnifs_list_json, limnifs_open,
    limnifs_read_file, limnifs_read_range, limnifs_stat_json, limnifs_string_free,
    limnifs_verify_deep, limnifs_verify_manifest, limnifs_verify_manifest_bytes, limnifs_version,
    LimnifsImage, LIMNIFS_ABI_VERSION,
};
use serde_json::Value;

#[test]
fn handle_is_send_and_sync() {
    // The header promises concurrent read-only use of one handle.
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<LimnifsImage>();
}

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(name: &str) -> Self {
        let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "limnifs-capi-test-{}-{name}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn cstr(s: &str) -> CString {
    CString::new(s).expect("string without NUL")
}

fn last_error() -> String {
    // SAFETY: limnifs_last_error returns a valid NUL-terminated borrowed string.
    unsafe { CStr::from_ptr(limnifs_last_error()) }
        .to_string_lossy()
        .into_owned()
}

fn take_string(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected a non-NULL out string");
    // SAFETY: pointer came from an ABI out-string; copy then free it.
    let text = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("out string is UTF-8")
        .to_owned();
    // SAFETY: ptr came from an ABI out-string and is not freed elsewhere.
    unsafe { limnifs_string_free(ptr) };
    text
}

fn take_buffer(data: *mut u8, len: usize) -> Vec<u8> {
    if len == 0 {
        // SAFETY: NULL/0 (or a zero-length buffer from the ABI) is a no-op.
        unsafe { limnifs_buffer_free(data, len) };
        return Vec::new();
    }
    assert!(!data.is_null(), "non-zero length requires a buffer");
    // SAFETY: data/len came from an ABI buffer out-parameter.
    let bytes = unsafe { std::slice::from_raw_parts(data, len) }.to_vec();
    // SAFETY: data/len came from an ABI buffer out-parameter.
    unsafe { limnifs_buffer_free(data, len) };
    bytes
}

fn create_image(src: &Path, out: &Path, profile: Option<&str>) -> String {
    let src_c = cstr(src.to_str().expect("utf8 src"));
    let out_c = cstr(out.to_str().expect("utf8 out"));
    let profile_c = profile.map(cstr);
    let profile_ptr = profile_c.as_ref().map_or(ptr::null(), |c| c.as_ptr());
    let mut root: *mut c_char = ptr::null_mut();
    // SAFETY: valid C strings and a writable out slot.
    let status = unsafe {
        limnifs_create_from_directory(src_c.as_ptr(), out_c.as_ptr(), profile_ptr, &mut root)
    };
    assert_eq!(status, 0, "create failed: {}", last_error());
    take_string(root)
}

fn open_image(path: &Path) -> *mut LimnifsImage {
    let path_c = cstr(path.to_str().expect("utf8 path"));
    let mut image: *mut LimnifsImage = ptr::null_mut();
    // SAFETY: valid C string and a writable out slot.
    let status = unsafe { limnifs_open(path_c.as_ptr(), &mut image) };
    assert_eq!(status, 0, "open failed: {}", last_error());
    assert!(!image.is_null());
    image
}

fn borrowed_root(image: *mut LimnifsImage) -> String {
    // SAFETY: image is a live handle from limnifs_open.
    let root = unsafe { limnifs_image_merkle_root(image) };
    assert!(!root.is_null());
    // SAFETY: borrowed pointer stays valid while the handle is alive.
    unsafe { CStr::from_ptr(root) }
        .to_str()
        .expect("UTF-8 root")
        .to_owned()
}

/// Populate `root` with small inline files, a slice-backed big file, and
/// (on unix) a symlink. Returns the big file's bytes.
fn make_source_tree(root: &Path) -> Vec<u8> {
    std::fs::create_dir_all(root.join("sub")).expect("mkdir sub");
    std::fs::write(root.join("hello.txt"), b"hello limnifs\n").expect("write hello");
    std::fs::write(root.join("empty.txt"), b"").expect("write empty");
    let big: Vec<u8> = (0..48_000usize)
        .map(|i| u8::try_from((i * 37 + 11) % 251).expect("mod 251 fits u8"))
        .collect();
    std::fs::write(root.join("sub/big.bin"), &big).expect("write big");
    #[cfg(unix)]
    std::os::unix::fs::symlink("hello.txt", root.join("hello-link")).expect("symlink");
    big
}

#[test]
fn version_abi_and_null_arguments() {
    // SAFETY: limnifs_version returns a static NUL-terminated string.
    let version = unsafe { CStr::from_ptr(limnifs_version()) }
        .to_str()
        .expect("UTF-8 version");
    assert_eq!(version, env!("CARGO_PKG_VERSION"));
    assert_eq!(limnifs_abi_version(), LIMNIFS_ABI_VERSION);
    assert_eq!(LIMNIFS_ABI_VERSION, 1);

    // NULL out_image is rejected before any work.
    let status = unsafe { limnifs_open(ptr::null(), ptr::null_mut()) };
    assert_eq!(status, 1);
    assert!(!last_error().is_empty(), "last error must be set");

    // NULL path with a valid out slot leaves the slot NULL.
    let mut image: *mut LimnifsImage = ptr::null_mut();
    let status = unsafe { limnifs_open(ptr::null(), &mut image) };
    assert_eq!(status, 1);
    assert!(image.is_null());
    assert!(!last_error().is_empty(), "last error must be set");

    // NULL image / NULL out slots.
    let mut out: *mut c_char = ptr::null_mut();
    assert_eq!(unsafe { limnifs_list_json(ptr::null(), &mut out) }, 1);
    assert!(out.is_null());
    assert_eq!(
        unsafe { limnifs_list_json(ptr::null(), ptr::null_mut()) },
        1
    );
    let mut data: *mut u8 = ptr::null_mut();
    let mut len: usize = 0;
    assert_eq!(
        unsafe { limnifs_read_file(ptr::null(), ptr::null(), &mut data, &mut len) },
        1
    );
    assert_eq!(
        unsafe { limnifs_verify_manifest_bytes(ptr::null(), 0, ptr::null_mut()) },
        1
    );
    let mut root: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_verify_manifest_bytes(ptr::null(), 4, &mut root) },
        1
    );
    assert!(root.is_null());

    // NULL-handle queries.
    assert!(unsafe { limnifs_image_merkle_root(ptr::null()) }.is_null());
    assert_eq!(unsafe { limnifs_image_is_manifest_only(ptr::null()) }, -1);

    // Freeing NULL is a no-op.
    unsafe {
        limnifs_image_free(ptr::null_mut());
        limnifs_string_free(ptr::null_mut());
        limnifs_buffer_free(ptr::null_mut(), 0);
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn create_open_list_stat_read_extract_verify_roundtrip() {
    let dir = TestDir::new("roundtrip");
    let src = dir.path().join("src");
    let big = make_source_tree(&src);

    let image_path = dir.path().join("truth.lim");
    let root = create_image(&src, &image_path, None);
    assert!(root.starts_with("b3:"));
    assert!(image_path.is_file());

    // The writer materializes at least one sidecar next to the manifest.
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(names.iter().any(|n| n == "truth.lim"));
    assert!(
        names.len() >= 2,
        "expected a sidecar next to the manifest: {names:?}"
    );

    // verify_manifest by path and by bytes.
    let path_c = cstr(image_path.to_str().expect("utf8"));
    let mut root_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_verify_manifest(path_c.as_ptr(), &mut root_ptr) },
        0,
        "verify_manifest failed: {}",
        last_error()
    );
    assert_eq!(take_string(root_ptr), root);

    let manifest_bytes = std::fs::read(&image_path).expect("read manifest");
    let mut root_ptr = ptr::null_mut();
    assert_eq!(
        unsafe {
            limnifs_verify_manifest_bytes(
                manifest_bytes.as_ptr(),
                manifest_bytes.len(),
                &mut root_ptr,
            )
        },
        0
    );
    assert_eq!(take_string(root_ptr), root);

    let image = open_image(&image_path);
    assert_eq!(unsafe { limnifs_image_is_manifest_only(image) }, 0);
    assert_eq!(borrowed_root(image), root);

    // list: JSON array, sorted, root omitted.
    let mut list_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_list_json(image, &mut list_ptr) },
        0,
        "list failed: {}",
        last_error()
    );
    let list: Value = serde_json::from_str(&take_string(list_ptr)).expect("list JSON");
    let entries = list.as_array().expect("array");
    let paths: Vec<&str> = entries
        .iter()
        .map(|e| e["path"].as_str().expect("path string"))
        .collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    assert_eq!(paths, sorted);
    assert!(!paths.contains(&""));
    for expected in ["hello.txt", "empty.txt", "sub", "sub/big.bin"] {
        assert!(paths.contains(&expected), "missing {expected} in {paths:?}");
    }
    #[cfg(unix)]
    assert!(paths.contains(&"hello-link"));
    let big_entry = entries
        .iter()
        .find(|e| e["path"] == "sub/big.bin")
        .expect("big entry");
    assert_eq!(big_entry["size"], big.len() as u64);
    assert_eq!(big_entry["kind"], "file");
    let sub_entry = entries
        .iter()
        .find(|e| e["path"] == "sub")
        .expect("sub entry");
    assert_eq!(sub_entry["kind"], "dir");

    // stat.
    let hello = cstr("hello.txt");
    let mut stat_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_stat_json(image, hello.as_ptr(), &mut stat_ptr) },
        0
    );
    let stat: Value = serde_json::from_str(&take_string(stat_ptr)).expect("stat JSON");
    assert_eq!(stat["path"], "hello.txt");
    assert_eq!(stat["size"], b"hello limnifs\n".len() as u64);
    assert_eq!(stat["kind"], "file");

    let slash_path = cstr("/sub/big.bin");
    let mut stat_ptr = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_stat_json(image, slash_path.as_ptr(), &mut stat_ptr) },
        0
    );
    let stat: Value = serde_json::from_str(&take_string(stat_ptr)).expect("stat JSON");
    assert_eq!(stat["path"], "sub/big.bin");
    assert_eq!(stat["size"], big.len() as u64);

    let missing = cstr("nope.txt");
    let mut stat_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_stat_json(image, missing.as_ptr(), &mut stat_ptr) },
        4
    );
    assert!(stat_ptr.is_null());
    assert!(last_error().contains("nope.txt"));

    // read_file.
    let mut data: *mut u8 = ptr::null_mut();
    let mut len: usize = 0;
    assert_eq!(
        unsafe { limnifs_read_file(image, hello.as_ptr(), &mut data, &mut len) },
        0,
        "read_file failed: {}",
        last_error()
    );
    assert_eq!(take_buffer(data, len), b"hello limnifs\n");

    let big_c = cstr("sub/big.bin");
    assert_eq!(
        unsafe { limnifs_read_file(image, big_c.as_ptr(), &mut data, &mut len) },
        0
    );
    assert_eq!(take_buffer(data, len), big);

    // Empty file: success, NULL buffer, 0 length.
    let empty = cstr("empty.txt");
    data = std::ptr::NonNull::<u8>::dangling().as_ptr();
    len = 99;
    assert_eq!(
        unsafe { limnifs_read_file(image, empty.as_ptr(), &mut data, &mut len) },
        0
    );
    assert!(data.is_null());
    assert_eq!(len, 0);

    // Missing path: CORRUPT status (3), outputs reset.
    assert_eq!(
        unsafe { limnifs_read_file(image, missing.as_ptr(), &mut data, &mut len) },
        3
    );
    assert!(data.is_null());
    assert_eq!(len, 0);

    // read_range: interior, past-EOF, crossing EOF, zero length.
    let mut rdata: *mut u8 = ptr::null_mut();
    let mut rlen: usize = 0;
    assert_eq!(
        unsafe { limnifs_read_range(image, big_c.as_ptr(), 1000, 512, &mut rdata, &mut rlen) },
        0,
        "read_range failed: {}",
        last_error()
    );
    assert_eq!(take_buffer(rdata, rlen), big[1000..1512]);

    rdata = std::ptr::NonNull::<u8>::dangling().as_ptr();
    rlen = 99;
    assert_eq!(
        unsafe {
            limnifs_read_range(
                image,
                big_c.as_ptr(),
                big.len() as u64 + 10,
                64,
                &mut rdata,
                &mut rlen,
            )
        },
        0
    );
    assert!(rdata.is_null());
    assert_eq!(rlen, 0);

    assert_eq!(
        unsafe {
            limnifs_read_range(
                image,
                big_c.as_ptr(),
                big.len() as u64 - 10,
                64,
                &mut rdata,
                &mut rlen,
            )
        },
        0
    );
    assert_eq!(take_buffer(rdata, rlen), big[big.len() - 10..]);

    assert_eq!(
        unsafe { limnifs_read_range(image, big_c.as_ptr(), 0, 0, &mut rdata, &mut rlen) },
        0
    );
    assert!(rdata.is_null());
    assert_eq!(rlen, 0);

    // extract the whole tree.
    let dest = dir.path().join("out");
    let dest_c = cstr(dest.to_str().expect("utf8"));
    assert_eq!(
        unsafe { limnifs_extract(image, dest_c.as_ptr()) },
        0,
        "extract failed: {}",
        last_error()
    );
    assert_eq!(
        std::fs::read(dest.join("hello.txt")).expect("hello extracted"),
        b"hello limnifs\n"
    );
    assert_eq!(
        std::fs::read(dest.join("empty.txt")).expect("empty extracted"),
        b""
    );
    assert_eq!(
        std::fs::read(dest.join("sub/big.bin")).expect("big extracted"),
        big
    );
    assert!(dest.join("sub").is_dir());
    #[cfg(unix)]
    {
        let meta = std::fs::symlink_metadata(dest.join("hello-link")).expect("symlink meta");
        assert!(meta.file_type().is_symlink());
        assert_eq!(
            std::fs::read_link(dest.join("hello-link"))
                .expect("readlink")
                .to_string_lossy(),
            "hello.txt"
        );
    }

    // extract one file (parent directories created).
    let one = dir.path().join("out-one/nested/big.bin");
    let one_c = cstr(one.to_str().expect("utf8"));
    assert_eq!(
        unsafe { limnifs_extract_file(image, big_c.as_ptr(), one_c.as_ptr()) },
        0,
        "extract_file failed: {}",
        last_error()
    );
    assert_eq!(std::fs::read(&one).expect("extracted one"), big);

    // deep verify.
    let mut report_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_verify_deep(image, &mut report_ptr) },
        0,
        "verify_deep failed: {}",
        last_error()
    );
    let report: Value = serde_json::from_str(&take_string(report_ptr)).expect("report JSON");
    assert_eq!(report["ok"].as_bool(), Some(true), "report: {report}");
    assert_eq!(report["merkle_root"], root.as_str());
    assert!(report["drops_verified"].as_u64().expect("u64") >= 1);
    assert_eq!(report["drops_failed"].as_array().expect("array").len(), 0);
    assert_eq!(report["missing_drops"].as_array().expect("array").len(), 0);
    assert_eq!(report["plaintext_bytes"].as_u64(), Some(big.len() as u64));

    // SAFETY: image is a live handle from limnifs_open, freed once.
    unsafe { limnifs_image_free(image) };
}

#[test]
fn manifest_only_image_opens_and_lists_without_slabs() {
    let dir = TestDir::new("manifest-only");
    let src = dir.path().join("src");
    let big = make_source_tree(&src);
    let full = dir.path().join("full.lim");
    let root = create_image(&src, &full, None);

    // Copy only the manifest into an otherwise empty directory.
    let only = dir.path().join("only");
    std::fs::create_dir_all(&only).expect("mkdir only");
    let manifest = only.join("x.lim");
    std::fs::copy(&full, &manifest).expect("copy manifest");
    assert_eq!(
        std::fs::read_dir(&only).expect("read only").count(),
        1,
        "manifest-only directory must hold just the manifest"
    );

    let image = open_image(&manifest);
    assert_eq!(unsafe { limnifs_image_is_manifest_only(image) }, 1);
    assert_eq!(borrowed_root(image), root);

    // Metadata queries work from the manifest alone.
    let mut list_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(unsafe { limnifs_list_json(image, &mut list_ptr) }, 0);
    let list: Value = serde_json::from_str(&take_string(list_ptr)).expect("list JSON");
    assert!(list
        .as_array()
        .expect("array")
        .iter()
        .any(|e| e["path"] == "sub/big.bin" && e["size"] == big.len() as u64));

    let hello = cstr("hello.txt");
    let mut stat_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_stat_json(image, hello.as_ptr(), &mut stat_ptr) },
        0
    );
    let stat: Value = serde_json::from_str(&take_string(stat_ptr)).expect("stat JSON");
    assert_eq!(stat["size"], b"hello limnifs\n".len() as u64);

    // Content operations refuse with UNSUPPORTED (5).
    let mut data: *mut u8 = ptr::null_mut();
    let mut len: usize = 0;
    assert_eq!(
        unsafe { limnifs_read_file(image, hello.as_ptr(), &mut data, &mut len) },
        5
    );
    assert!(data.is_null());
    assert_eq!(len, 0);
    assert!(last_error().contains("manifest-only"));

    assert_eq!(
        unsafe { limnifs_read_range(image, hello.as_ptr(), 0, 4, &mut data, &mut len) },
        5
    );
    let dest = cstr(dir.path().join("out").to_str().expect("utf8"));
    assert_eq!(unsafe { limnifs_extract(image, dest.as_ptr()) }, 5);
    let dest_file = cstr(dir.path().join("out.txt").to_str().expect("utf8"));
    assert_eq!(
        unsafe { limnifs_extract_file(image, hello.as_ptr(), dest_file.as_ptr()) },
        5
    );
    let mut report_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(unsafe { limnifs_verify_deep(image, &mut report_ptr) }, 5);
    assert!(report_ptr.is_null());

    // Manifest verification still works on the manifest-only copy.
    let manifest_c = cstr(manifest.to_str().expect("utf8"));
    let mut root_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_verify_manifest(manifest_c.as_ptr(), &mut root_ptr) },
        0,
        "verify_manifest failed: {}",
        last_error()
    );
    assert_eq!(take_string(root_ptr), root);

    // SAFETY: image is a live handle from limnifs_open, freed once.
    unsafe { limnifs_image_free(image) };
}

#[test]
fn rejects_corrupt_input_and_unknown_profile() {
    let dir = TestDir::new("errors");

    // Nonexistent image -> IO (2), out slot stays NULL.
    let missing_path = dir.path().join("missing.lim");
    let missing_c = cstr(missing_path.to_str().expect("utf8"));
    let mut image: *mut LimnifsImage = ptr::null_mut();
    let status = unsafe { limnifs_open(missing_c.as_ptr(), &mut image) };
    assert_eq!(status, 2);
    assert!(image.is_null());
    assert!(!last_error().is_empty(), "last error must be set");

    // Junk manifest bytes -> CORRUPT (3).
    let junk = b"not a limnifs manifest";
    let mut root_ptr: *mut c_char = ptr::null_mut();
    let status = unsafe { limnifs_verify_manifest_bytes(junk.as_ptr(), junk.len(), &mut root_ptr) };
    assert_eq!(status, 3);
    assert!(root_ptr.is_null());
    assert!(!last_error().is_empty(), "last error must be set");

    // Junk manifest on disk -> open fails CORRUPT (3).
    let bad_path = dir.path().join("bad.lim");
    std::fs::write(&bad_path, junk).expect("write junk");
    let bad_c = cstr(bad_path.to_str().expect("utf8"));
    let status = unsafe { limnifs_open(bad_c.as_ptr(), &mut image) };
    assert_eq!(status, 3);
    assert!(image.is_null());

    // Unknown profile -> CONFIG (6), nothing written.
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).expect("mkdir src");
    std::fs::write(src.join("a.txt"), b"a").expect("write a");
    let out = dir.path().join("out.lim");
    let src_c = cstr(src.to_str().expect("utf8"));
    let out_c = cstr(out.to_str().expect("utf8"));
    let bad_profile = cstr("does-not-exist");
    let mut root_ptr: *mut c_char = ptr::null_mut();
    let status = unsafe {
        limnifs_create_from_directory(
            src_c.as_ptr(),
            out_c.as_ptr(),
            bad_profile.as_ptr(),
            &mut root_ptr,
        )
    };
    assert_eq!(status, 6);
    assert!(root_ptr.is_null());
    assert!(!last_error().is_empty(), "last error must be set");
    assert!(!out.exists());

    // A named profile works and round-trips through deep verification.
    let root = create_image(&src, &out, Some("max-speed"));
    assert!(root.starts_with("b3:"));
    let image = open_image(&out);
    let mut report_ptr: *mut c_char = ptr::null_mut();
    assert_eq!(
        unsafe { limnifs_verify_deep(image, &mut report_ptr) },
        0,
        "verify_deep failed: {}",
        last_error()
    );
    let report: Value = serde_json::from_str(&take_string(report_ptr)).expect("report JSON");
    assert_eq!(report["ok"].as_bool(), Some(true), "report: {report}");
    assert_eq!(report["merkle_root"], root.as_str());
    // SAFETY: image is a live handle from limnifs_open, freed once.
    unsafe { limnifs_image_free(image) };
}

#[test]
fn deep_verify_reports_a_corrupted_slab() {
    let dir = TestDir::new("corrupt-slab");
    let src = dir.path().join("src");
    let big = make_source_tree(&src);
    let full = dir.path().join("full.lim");
    let root = create_image(&src, &full, None);

    // Copy manifest + sidecars into a separate directory.
    let copy_dir = dir.path().join("copy");
    std::fs::create_dir_all(&copy_dir).expect("mkdir copy");
    let mut slab_path: Option<PathBuf> = None;
    for entry in std::fs::read_dir(dir.path()).expect("read dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if path.is_file() {
            let target = copy_dir.join(&name);
            std::fs::copy(&path, &target).expect("copy");
            if std::path::Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lim"))
            {
                // manifest copied
            } else if slab_path.is_none() && name.starts_with("slab-") {
                slab_path = Some(target);
            }
        }
    }
    let slab_path = slab_path.expect("a slab sidecar must exist for a slice-backed file");
    // Flip the last byte: the solid-window payload the drops decode from.
    let mut slab = std::fs::read(&slab_path).expect("read slab");
    let last = slab.last_mut().expect("slab non-empty");
    *last ^= 0xFF;
    std::fs::write(&slab_path, &slab).expect("write corrupt slab");

    let manifest = copy_dir.join("full.lim");
    let manifest_c = cstr(manifest.to_str().expect("utf8"));
    let mut image: *mut LimnifsImage = ptr::null_mut();
    let open_status = unsafe { limnifs_open(manifest_c.as_ptr(), &mut image) };
    if open_status != 0 {
        // Corrupting the payload may already fail eager slab parsing; that
        // is still a correct rejection.
        assert!(image.is_null());
        assert!(!last_error().is_empty(), "last error must be set");
        return;
    }
    assert_eq!(borrowed_root(image), root);
    let mut report_ptr: *mut c_char = ptr::null_mut();
    let status = unsafe { limnifs_verify_deep(image, &mut report_ptr) };
    assert_eq!(status, 0, "verify_deep failed: {}", last_error());
    let report: Value = serde_json::from_str(&take_string(report_ptr)).expect("report JSON");
    assert_eq!(report["ok"].as_bool(), Some(false), "report: {report}");
    assert!(
        !report["drops_failed"].as_array().expect("array").is_empty()
            || !report["missing_drops"]
                .as_array()
                .expect("array")
                .is_empty(),
        "expected a failure with the corrupted slab: {report}"
    );
    assert_eq!(report["merkle_root"], root.as_str());
    assert!(report["plaintext_bytes"].as_u64().expect("u64") < big.len() as u64);
    // SAFETY: image is a live handle from limnifs_open, freed once.
    unsafe { limnifs_image_free(image) };
}
