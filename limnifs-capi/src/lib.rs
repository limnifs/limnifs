//! Stable C ABI for LimniFS (`.lim`) images.
//!
//! This crate builds `liblimnifs` (`cdylib` + `staticlib` + `rlib`) and
//! the versioned C header [`include/limnifs.h`](../include/limnifs.h).
//! It exposes the reader, verifier and creator to non-Rust callers:
//!
//! - open an image (full or manifest-only) — [`limnifs_open`]
//! - list / stat — [`limnifs_list_json`], [`limnifs_stat_json`]
//! - read full files or byte ranges — [`limnifs_read_file`],
//!   [`limnifs_read_range`]
//! - extract the tree or one file — [`limnifs_extract`],
//!   [`limnifs_extract_file`]
//! - verify a manifest's Merkle root — [`limnifs_verify_manifest`],
//!   [`limnifs_verify_manifest_bytes`]; deep-verify every drop —
//!   [`limnifs_verify_deep`]
//! - create an image from a directory — [`limnifs_create_from_directory`]
//!
//! # ABI contract
//!
//! - The ABI is versioned by [`LIMNIFS_ABI_VERSION`] (`LIMNIFS_ABI_VERSION`
//!   in the header); [`limnifs_abi_version`] returns it at runtime.
//!   Incompatible changes bump it; backwards-compatible additions do not.
//! - Memory ownership is documented in the header: out-strings are freed
//!   with [`limnifs_string_free`], out-buffers with
//!   [`limnifs_buffer_free`], image handles with [`limnifs_image_free`],
//!   and `limnifs_version` / `limnifs_last_error` /
//!   `limnifs_image_merkle_root` return borrowed pointers.
//! - No panic crosses the boundary: every entry point runs inside
//!   `catch_unwind` and reports a caught panic as
//!   `LIMNIFS_ERR_PANIC` with a message in `limnifs_last_error()`.
//! - Errors return a `limnifs_status` code; the message is available
//!   from `limnifs_last_error()` on the calling thread.
//!
//! # Unsafety boundary
//!
//! The workspace denies `unsafe_code`; this crate is the one audited FFI
//! boundary where it is allowed crate-wide. Every raw-pointer read/write
//! is guarded by a null check and a `SAFETY:` comment stating the
//! caller's contract from `include/limnifs.h`. All logic lives in safe
//! Rust modules ([`image`], [`create`], [`error`]); `ffi.rs` only
//! marshals pointers into and out of those safe types.
//!
//! See `docs/c-api.md` for usage, building and the C smoke test.
//!
//! # Examples
//!
//! ```
//! use std::ffi::{CStr, CString};
//! use limnifs::{
//!     limnifs_create_from_directory, limnifs_image_free, limnifs_image_merkle_root,
//!     limnifs_open, limnifs_string_free, LimnifsImage,
//! };
//!
//! let out = std::env::temp_dir().join(format!("limnifs-capi-doc-{}", std::process::id()));
//! let _ = std::fs::remove_dir_all(&out);
//! std::fs::create_dir_all(out.join("src")).unwrap();
//! std::fs::write(out.join("src/hello.txt"), b"hello").unwrap();
//! let image_path = out.join("img.lim");
//! let image_c = CString::new(image_path.to_string_lossy().into_owned()).unwrap();
//! let src = CString::new(out.join("src").to_string_lossy().into_owned()).unwrap();
//!
//! let mut root: *mut std::os::raw::c_char = std::ptr::null_mut();
//! // SAFETY: arguments are valid C strings / out-pointer per the header contract.
//! let status = unsafe {
//!     limnifs_create_from_directory(
//!         src.as_ptr(),
//!         image_c.as_ptr(),
//!         std::ptr::null(),
//!         &mut root,
//!     )
//! };
//! assert_eq!(status, 0);
//! // SAFETY: root is a valid string returned by the ABI.
//! let root_text = unsafe { CStr::from_ptr(root) }.to_str().unwrap().to_owned();
//! // SAFETY: root came from limnifs_create_from_directory and is freed once.
//! unsafe { limnifs_string_free(root) };
//! assert!(root_text.starts_with("b3:"));
//!
//! let mut image: *mut LimnifsImage = std::ptr::null_mut();
//! // SAFETY: image_c is a valid C string and &mut image is a valid out slot.
//! let status = unsafe { limnifs_open(image_c.as_ptr(), &mut image) };
//! assert_eq!(status, 0);
//! // SAFETY: image is a live handle returned by limnifs_open.
//! let opened_root = unsafe { CStr::from_ptr(limnifs_image_merkle_root(image)) };
//! assert_eq!(opened_root.to_str().unwrap(), root_text);
//! // SAFETY: image is a live handle returned by limnifs_open.
//! unsafe { limnifs_image_free(image) };
//! let _ = std::fs::remove_dir_all(&out);
//! ```

#![allow(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::must_use_candidate
)]
#![allow(unsafe_code)] // The audited FFI boundary of this crate; see the module docs above.
#![allow(clippy::doc_markdown)] // "LimniFS" is a product name, not a Rust item.

pub mod create;
pub mod error;
pub mod ffi;
pub mod image;

pub use ffi::{
    limnifs_abi_version, limnifs_buffer_free, limnifs_create_from_directory, limnifs_extract,
    limnifs_extract_file, limnifs_image_free, limnifs_image_is_manifest_only,
    limnifs_image_merkle_root, limnifs_last_error, limnifs_list_json, limnifs_open,
    limnifs_read_file, limnifs_read_range, limnifs_stat_json, limnifs_string_free,
    limnifs_verify_deep, limnifs_verify_manifest, limnifs_verify_manifest_bytes, limnifs_version,
    LIMNIFS_ABI_VERSION,
};
pub use image::LimnifsImage;
