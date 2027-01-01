//! `extern "C"` entry points and raw-pointer marshalling.
//!
//! Every function validates its arguments, sets output parameters to a
//! safe default before doing work, and runs inside [`run_ffi`]'s panic
//! boundary. The full ABI contract and memory-ownership rules are
//! documented in `include/limnifs.h`.

use std::ffi::{c_char, CStr, CString};
use std::ptr;
use std::slice;

use crate::create;
use crate::error::{immediate_error, last_error_ptr, run_ffi, FfiError, LimnifsStatus};
use crate::image::{self, LimnifsImage};

/// ABI version compiled into the library (mirrors `LIMNIFS_ABI_VERSION`).
pub const LIMNIFS_ABI_VERSION: u32 = 1;

/// Storage for `limnifs_version()`: the crate version, NUL-terminated.
static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

/// `limnifs_version()` — static version string, borrowed (never free).
#[no_mangle]
pub extern "C" fn limnifs_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// `limnifs_abi_version()` — ABI version compiled into this library.
#[no_mangle]
pub extern "C" fn limnifs_abi_version() -> u32 {
    LIMNIFS_ABI_VERSION
}

/// Empty C string returned if the thread-local error slot is unavailable
/// (during thread teardown) — `limnifs_last_error()` never panics.
static EMPTY_CSTR: &[u8] = b"\0";

/// `limnifs_last_error()` — current thread's error message (never NULL,
/// borrowed until the next `limnifs_*` call on this thread).
#[no_mangle]
pub extern "C" fn limnifs_last_error() -> *const c_char {
    std::panic::catch_unwind(last_error_ptr)
        .unwrap_or_else(|_| EMPTY_CSTR.as_ptr().cast::<c_char>())
}

/// SAFETY: `ptr` must be NULL or point to a valid NUL-terminated string.
unsafe fn required_str<'a>(ptr: *const c_char, what: &str) -> Result<&'a str, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::invalid_argument(format!(
            "{what} must not be NULL"
        )));
    }
    // SAFETY: caller guarantees a valid NUL-terminated string.
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    std::str::from_utf8(bytes)
        .map_err(|_| FfiError::invalid_argument(format!("{what} is not valid UTF-8")))
}

/// SAFETY: `ptr` must be NULL or point to a valid NUL-terminated string.
unsafe fn optional_str<'a>(ptr: *const c_char, what: &str) -> Result<Option<&'a str>, FfiError> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: caller guarantees a valid NUL-terminated string.
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    std::str::from_utf8(bytes)
        .map(Some)
        .map_err(|_| FfiError::invalid_argument(format!("{what} is not valid UTF-8")))
}

/// SAFETY: `ptr` must be NULL or a live handle obtained from `limnifs_open`.
unsafe fn required_image<'a>(ptr: *const LimnifsImage) -> Result<&'a LimnifsImage, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::invalid_argument("image must not be NULL"));
    }
    // SAFETY: caller guarantees `ptr` is a live handle from limnifs_open.
    Ok(unsafe { &*ptr })
}

/// SAFETY: `out` must be non-null, writable, and hold a `char *` slot.
unsafe fn write_out_string(out: *mut *mut c_char, value: String) -> Result<(), FfiError> {
    let text = CString::new(value)
        .map_err(|_| FfiError::corrupt("output string contained an interior NUL byte"))?;
    // SAFETY: caller guarantees `out` is non-null and writable.
    unsafe { *out = text.into_raw() };
    Ok(())
}

/// SAFETY: both out parameters must be non-null, writable, and hold the
/// slots for a `uint8_t *` and a `size_t`. Empty input leaves the slots
/// untouched (callers reset them to NULL/0 before doing work).
unsafe fn write_out_buffer(out_data: *mut *mut u8, out_len: *mut usize, bytes: Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let raw = Box::into_raw(boxed).cast::<u8>();
    // SAFETY: caller guarantees both out parameters are valid out slots.
    unsafe {
        *out_data = raw;
        *out_len = len;
    }
}

/// `limnifs_open` — open an image from its `.lim` manifest path.
///
/// # Safety
///
/// `manifest_path` must be NULL or a valid NUL-terminated string, and
/// `out_image` must be NULL or a valid writable out-pointer.
#[no_mangle]
pub unsafe extern "C" fn limnifs_open(
    manifest_path: *const c_char,
    out_image: *mut *mut LimnifsImage,
) -> LimnifsStatus {
    if out_image.is_null() {
        return immediate_error(&FfiError::invalid_argument("out_image must not be NULL"));
    }
    // SAFETY: out_image was checked non-null and is a writable out slot.
    unsafe { *out_image = ptr::null_mut() };
    run_ffi(|| {
        // SAFETY: manifest_path is NULL or a valid C string per the ABI contract.
        let path = unsafe { required_str(manifest_path, "manifest_path") }?;
        let opened = image::open_image(path)?;
        let raw = Box::into_raw(Box::new(opened));
        // SAFETY: out_image was checked non-null above.
        unsafe { *out_image = raw };
        Ok(())
    })
}

/// `limnifs_image_free` — release an image handle (NULL is a no-op).
///
/// # Safety
///
/// `image` must be NULL or a live handle returned by [`limnifs_open`]
/// that has not been freed.
#[no_mangle]
pub unsafe extern "C" fn limnifs_image_free(image: *mut LimnifsImage) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !image.is_null() {
            // SAFETY: `image` came from Box::into_raw in limnifs_open and
            // has not been freed yet.
            unsafe { drop(Box::from_raw(image)) };
        }
    }));
}

/// `limnifs_image_merkle_root` — borrowed recomputed `ManifestRoot` string.
///
/// # Safety
///
/// `image` must be NULL or a live handle returned by [`limnifs_open`].
#[no_mangle]
pub unsafe extern "C" fn limnifs_image_merkle_root(image: *const LimnifsImage) -> *const c_char {
    if image.is_null() {
        return ptr::null();
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: non-null handle from limnifs_open; shared read only.
        image::merkle_root_ptr(unsafe { &*image })
    }));
    result.unwrap_or(ptr::null())
}

/// `limnifs_image_is_manifest_only` — 1 manifest-only, 0 full, -1 NULL.
///
/// # Safety
///
/// `image` must be NULL or a live handle returned by [`limnifs_open`].
#[no_mangle]
pub unsafe extern "C" fn limnifs_image_is_manifest_only(image: *const LimnifsImage) -> i32 {
    if image.is_null() {
        return -1;
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: non-null handle from limnifs_open; shared read only.
        i32::from(image::is_manifest_only(unsafe { &*image }))
    }));
    result.unwrap_or(-1)
}

/// `limnifs_list_json` — JSON array of all live paths (root omitted).
///
/// # Safety
///
/// `image` must be NULL or a live handle; `out_json` must be NULL
/// or a valid writable `char *` slot.
#[no_mangle]
pub unsafe extern "C" fn limnifs_list_json(
    image: *const LimnifsImage,
    out_json: *mut *mut c_char,
) -> LimnifsStatus {
    if out_json.is_null() {
        return immediate_error(&FfiError::invalid_argument("out_json must not be NULL"));
    }
    // SAFETY: out_json was checked non-null and is a writable out slot.
    unsafe { *out_json = ptr::null_mut() };
    run_ffi(|| {
        // SAFETY: image is NULL or a live handle per the ABI contract.
        let image = unsafe { required_image(image) }?;
        let json = image.list_json()?;
        // SAFETY: out_json was checked non-null above.
        unsafe { write_out_string(out_json, json) }
    })
}

/// `limnifs_stat_json` — JSON object for one path.
///
/// # Safety
///
/// `image` must be NULL or a live handle; `path` must be NULL or a
/// valid NUL-terminated string; `out_json` must be NULL or a valid
/// writable `char *` slot.
#[no_mangle]
pub unsafe extern "C" fn limnifs_stat_json(
    image: *const LimnifsImage,
    path: *const c_char,
    out_json: *mut *mut c_char,
) -> LimnifsStatus {
    if out_json.is_null() {
        return immediate_error(&FfiError::invalid_argument("out_json must not be NULL"));
    }
    // SAFETY: out_json was checked non-null and is a writable out slot.
    unsafe { *out_json = ptr::null_mut() };
    run_ffi(|| {
        // SAFETY: image is NULL or a live handle per the ABI contract.
        let image = unsafe { required_image(image) }?;
        // SAFETY: path is NULL or a valid C string per the ABI contract.
        let path = unsafe { required_str(path, "path") }?;
        let json = image.stat_json(path)?;
        // SAFETY: out_json was checked non-null above.
        unsafe { write_out_string(out_json, json) }
    })
}

/// `limnifs_read_file` — full plaintext of a regular file.
///
/// # Safety
///
/// `image` must be NULL or a live handle; `path` must be NULL or a
/// valid NUL-terminated string; `out_data` / `out_len` must be NULL or
/// valid writable out-slots.
#[no_mangle]
pub unsafe extern "C" fn limnifs_read_file(
    image: *const LimnifsImage,
    path: *const c_char,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> LimnifsStatus {
    if out_data.is_null() || out_len.is_null() {
        return immediate_error(&FfiError::invalid_argument(
            "out_data and out_len must not be NULL",
        ));
    }
    // SAFETY: both out slots were checked non-null.
    unsafe {
        *out_data = ptr::null_mut();
        *out_len = 0;
    }
    run_ffi(|| {
        // SAFETY: image is NULL or a live handle per the ABI contract.
        let image = unsafe { required_image(image) }?;
        // SAFETY: path is NULL or a valid C string per the ABI contract.
        let path = unsafe { required_str(path, "path") }?;
        let bytes = image.read_file(path)?;
        // SAFETY: both out slots were checked non-null above.
        unsafe { write_out_buffer(out_data, out_len, bytes) };
        Ok(())
    })
}

/// `limnifs_read_range` — bounded byte range of a regular file.
///
/// # Safety
///
/// `image` must be NULL or a live handle; `path` must be NULL or a
/// valid NUL-terminated string; `out_data` / `out_len` must be NULL or
/// valid writable out-slots.
#[no_mangle]
pub unsafe extern "C" fn limnifs_read_range(
    image: *const LimnifsImage,
    path: *const c_char,
    offset: u64,
    length: usize,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> LimnifsStatus {
    if out_data.is_null() || out_len.is_null() {
        return immediate_error(&FfiError::invalid_argument(
            "out_data and out_len must not be NULL",
        ));
    }
    // SAFETY: both out slots were checked non-null.
    unsafe {
        *out_data = ptr::null_mut();
        *out_len = 0;
    }
    run_ffi(|| {
        // SAFETY: image is NULL or a live handle per the ABI contract.
        let image = unsafe { required_image(image) }?;
        // SAFETY: path is NULL or a valid C string per the ABI contract.
        let path = unsafe { required_str(path, "path") }?;
        let bytes = image.read_range(path, offset, length)?;
        // SAFETY: both out slots were checked non-null above.
        unsafe { write_out_buffer(out_data, out_len, bytes) };
        Ok(())
    })
}

/// `limnifs_extract` — extract the whole live tree under `dest_dir`.
///
/// # Safety
///
/// `image` must be NULL or a live handle; `dest_dir` must be NULL or a
/// valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn limnifs_extract(
    image: *const LimnifsImage,
    dest_dir: *const c_char,
) -> LimnifsStatus {
    run_ffi(|| {
        // SAFETY: image is NULL or a live handle per the ABI contract.
        let image = unsafe { required_image(image) }?;
        // SAFETY: dest_dir is NULL or a valid C string per the ABI contract.
        let dest = unsafe { required_str(dest_dir, "dest_dir") }?;
        image.extract_to(std::path::Path::new(dest))
    })
}

/// `limnifs_extract_file` — extract one regular file to `dest_path`.
///
/// # Safety
///
/// `image` must be NULL or a live handle; `path` and `dest_path` must be
/// NULL or valid NUL-terminated strings.
#[no_mangle]
pub unsafe extern "C" fn limnifs_extract_file(
    image: *const LimnifsImage,
    path: *const c_char,
    dest_path: *const c_char,
) -> LimnifsStatus {
    run_ffi(|| {
        // SAFETY: image is NULL or a live handle per the ABI contract.
        let image = unsafe { required_image(image) }?;
        // SAFETY: path is NULL or a valid C string per the ABI contract.
        let path = unsafe { required_str(path, "path") }?;
        // SAFETY: dest_path is NULL or a valid C string per the ABI contract.
        let dest = unsafe { required_str(dest_path, "dest_path") }?;
        image.extract_file_to(path, std::path::Path::new(dest))
    })
}

/// `limnifs_verify_manifest` — recompute a manifest file's Merkle root.
///
/// # Safety
///
/// `manifest_path` must be NULL or a valid NUL-terminated string;
/// `out_root` must be NULL or a valid writable `char *` slot.
#[no_mangle]
pub unsafe extern "C" fn limnifs_verify_manifest(
    manifest_path: *const c_char,
    out_root: *mut *mut c_char,
) -> LimnifsStatus {
    if out_root.is_null() {
        return immediate_error(&FfiError::invalid_argument("out_root must not be NULL"));
    }
    // SAFETY: out_root was checked non-null and is a writable out slot.
    unsafe { *out_root = ptr::null_mut() };
    run_ffi(|| {
        // SAFETY: manifest_path is NULL or a valid C string per the ABI contract.
        let path = unsafe { required_str(manifest_path, "manifest_path") }?;
        let bytes = std::fs::read(path).map_err(|e| FfiError::io(format!("read {path}: {e}")))?;
        let report = limnifs_core::verify::manifest_root(&bytes).map_err(FfiError::from)?;
        // SAFETY: out_root was checked non-null above.
        unsafe { write_out_string(out_root, report.root.to_string()) }
    })
}

/// `limnifs_verify_manifest_bytes` — recompute an in-memory manifest's root.
///
/// # Safety
///
/// `out_root` must be NULL or a valid writable `char *` slot; when
/// `len > 0`, `manifest` must point to `len` readable bytes (or be NULL
/// only when `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn limnifs_verify_manifest_bytes(
    manifest: *const u8,
    len: usize,
    out_root: *mut *mut c_char,
) -> LimnifsStatus {
    if out_root.is_null() {
        return immediate_error(&FfiError::invalid_argument("out_root must not be NULL"));
    }
    // SAFETY: out_root was checked non-null and is a writable out slot.
    unsafe { *out_root = ptr::null_mut() };
    run_ffi(|| {
        let bytes: &[u8] = if manifest.is_null() {
            if len != 0 {
                return Err(FfiError::invalid_argument(
                    "manifest must not be NULL when len > 0",
                ));
            }
            &[]
        } else {
            // SAFETY: caller guarantees `manifest` points to `len` readable bytes.
            unsafe { slice::from_raw_parts(manifest, len) }
        };
        let report = limnifs_core::verify::manifest_root(bytes).map_err(FfiError::from)?;
        // SAFETY: out_root was checked non-null above.
        unsafe { write_out_string(out_root, report.root.to_string()) }
    })
}

/// `limnifs_verify_deep` — deep verification report as JSON.
///
/// # Safety
///
/// `image` must be NULL or a live handle; `out_report_json` must be
/// NULL or a valid writable `char *` slot.
#[no_mangle]
pub unsafe extern "C" fn limnifs_verify_deep(
    image: *const LimnifsImage,
    out_report_json: *mut *mut c_char,
) -> LimnifsStatus {
    if out_report_json.is_null() {
        return immediate_error(&FfiError::invalid_argument(
            "out_report_json must not be NULL",
        ));
    }
    // SAFETY: out_report_json was checked non-null and is a writable out slot.
    unsafe { *out_report_json = ptr::null_mut() };
    run_ffi(|| {
        // SAFETY: image is NULL or a live handle per the ABI contract.
        let image = unsafe { required_image(image) }?;
        let report = image.verify_deep_json()?;
        // SAFETY: out_report_json was checked non-null above.
        unsafe { write_out_string(out_report_json, report) }
    })
}

/// `limnifs_create_from_directory` — pack a directory tree into an image.
///
/// # Safety
///
/// `src_dir`, `out_manifest_path` and `profile` must be NULL or valid
/// NUL-terminated strings; `out_root` must be NULL or a valid writable
/// `char *` slot.
#[no_mangle]
pub unsafe extern "C" fn limnifs_create_from_directory(
    src_dir: *const c_char,
    out_manifest_path: *const c_char,
    profile: *const c_char,
    out_root: *mut *mut c_char,
) -> LimnifsStatus {
    if out_root.is_null() {
        return immediate_error(&FfiError::invalid_argument("out_root must not be NULL"));
    }
    // SAFETY: out_root was checked non-null and is a writable out slot.
    unsafe { *out_root = ptr::null_mut() };
    run_ffi(|| {
        // SAFETY: all three string arguments are NULL or valid C strings.
        let src = unsafe { required_str(src_dir, "src_dir") }?;
        // SAFETY: out_manifest_path is NULL or a valid C string.
        let out = unsafe { required_str(out_manifest_path, "out_manifest_path") }?;
        // SAFETY: profile is NULL or a valid C string.
        let profile = unsafe { optional_str(profile, "profile") }?;
        let root = create::create_from_directory(src, out, profile)?;
        // SAFETY: out_root was checked non-null above.
        unsafe { write_out_string(out_root, root) }
    })
}

/// `limnifs_string_free` — free a string returned through an out parameter.
///
/// # Safety
///
/// `s` must be NULL or a pointer returned through a `char **out`
/// parameter that has not been freed.
#[no_mangle]
pub unsafe extern "C" fn limnifs_string_free(s: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !s.is_null() {
            // SAFETY: `s` came from CString::into_raw in write_out_string
            // and has not been freed yet.
            unsafe { drop(CString::from_raw(s)) };
        }
    }));
}

/// `limnifs_buffer_free` — free a buffer returned through out parameters.
///
/// # Safety
///
/// `data`/`len` must be NULL/0 or a buffer returned through
/// `uint8_t **out_data, size_t *out_len` with its returned length, not
/// yet freed.
#[no_mangle]
pub unsafe extern "C" fn limnifs_buffer_free(data: *mut u8, len: usize) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !data.is_null() && len > 0 {
            // SAFETY: `data`/`len` came from Box<[u8]>::into_raw in
            // write_out_buffer (exact length) and has not been freed yet.
            unsafe {
                let slice = ptr::slice_from_raw_parts_mut(data, len);
                drop(Box::from_raw(slice));
            }
        }
    }));
}
