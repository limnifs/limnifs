//! Status codes, the per-thread last-error slot, and the panic boundary.
//!
//! Every `extern "C"` entry point funnels through [`run_ffi`], which
//! catches unwinding panics (a panic must never cross the FFI boundary)
//! and records the failure message in a thread-local slot readable via
//! `limnifs_last_error()`. The status values mirror
//! `include/limnifs.h`'s `limnifs_status` enum.

use std::any::Any;
use std::cell::RefCell;
use std::ffi::CString;
use std::os::raw::c_char;

use limnifs_core::CoreError;
use limnifs_write::WriteError;

/// C status code type (`limnifs_status` in the header).
pub type LimnifsStatus = i32;

pub const LIMNIFS_OK: LimnifsStatus = 0;
pub const LIMNIFS_ERR_INVALID_ARGUMENT: LimnifsStatus = 1;
pub const LIMNIFS_ERR_IO: LimnifsStatus = 2;
pub const LIMNIFS_ERR_CORRUPT: LimnifsStatus = 3;
pub const LIMNIFS_ERR_NOT_FOUND: LimnifsStatus = 4;
pub const LIMNIFS_ERR_UNSUPPORTED: LimnifsStatus = 5;
pub const LIMNIFS_ERR_CONFIG: LimnifsStatus = 6;
pub const LIMNIFS_ERR_PANIC: LimnifsStatus = 7;
pub const LIMNIFS_ERR_ALLOC: LimnifsStatus = 8;

/// One FFI failure: a status code plus the message reported through
/// `limnifs_last_error()`.
#[derive(Debug)]
pub struct FfiError {
    pub status: LimnifsStatus,
    pub message: String,
}

impl FfiError {
    pub fn new(status: LimnifsStatus, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self::new(LIMNIFS_ERR_INVALID_ARGUMENT, message)
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::new(LIMNIFS_ERR_IO, message)
    }

    pub fn corrupt(message: impl Into<String>) -> Self {
        Self::new(LIMNIFS_ERR_CORRUPT, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(LIMNIFS_ERR_NOT_FOUND, message)
    }

    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(LIMNIFS_ERR_UNSUPPORTED, message)
    }

    pub fn config(message: impl Into<String>) -> Self {
        Self::new(LIMNIFS_ERR_CONFIG, message)
    }

    pub fn alloc(message: impl Into<String>) -> Self {
        Self::new(LIMNIFS_ERR_ALLOC, message)
    }
}

impl From<CoreError> for FfiError {
    fn from(err: CoreError) -> Self {
        let status = match err {
            CoreError::UnsupportedFeature { .. } => LIMNIFS_ERR_UNSUPPORTED,
            CoreError::TooShort { .. } | CoreError::BadMagic { .. } | CoreError::Corrupt { .. } => {
                LIMNIFS_ERR_CORRUPT
            }
        };
        Self::new(status, err.to_string())
    }
}

impl From<WriteError> for FfiError {
    fn from(err: WriteError) -> Self {
        let status = match err {
            WriteError::Io(_) | WriteError::Cancelled => LIMNIFS_ERR_IO,
            WriteError::UnsupportedFileType { .. } => LIMNIFS_ERR_UNSUPPORTED,
            WriteError::InvalidSourceDateEpoch { .. } => LIMNIFS_ERR_CONFIG,
        };
        Self::new(status, err.to_string())
    }
}

impl From<std::io::Error> for FfiError {
    fn from(err: std::io::Error) -> Self {
        Self::new(LIMNIFS_ERR_IO, err.to_string())
    }
}

// The last-error slot is per-thread: an FFI caller on thread A never
// sees thread B's error. A CString keeps the pointer stable until the
// next write on the same thread.
thread_local! {
    static LAST_ERROR: RefCell<CString> =
        RefCell::new(CString::new("").expect("empty CString is valid"));
}

/// Replace the current thread's error message (interior NULs are
/// replaced so the C string is always well-formed and NUL-terminated).
pub fn set_last_error(message: &str) {
    let sanitized: String = message
        .chars()
        .map(|c| if c == '\0' { ' ' } else { c })
        .collect();
    let text = CString::new(sanitized).unwrap_or_else(|_| CString::new("").expect("valid"));
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = text;
    });
}

/// Borrowed pointer to the current thread's error message. Valid until
/// the next `set_last_error` on this thread; never NULL.
pub fn last_error_ptr() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// Clear the current thread's error message.
pub fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new("").expect("empty CString is valid");
    });
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

/// Run one FFI operation with the panic boundary and error-slot
/// bookkeeping: clears the slot, catches unwind panics, and stores the
/// message of whichever failure occurs.
pub fn run_ffi<F: FnOnce() -> Result<(), FfiError>>(f: F) -> LimnifsStatus {
    clear_last_error();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(Ok(())) => LIMNIFS_OK,
        Ok(Err(err)) => {
            set_last_error(&err.message);
            err.status
        }
        Err(payload) => {
            set_last_error(&format!(
                "internal panic: {}",
                panic_message(payload.as_ref())
            ));
            LIMNIFS_ERR_PANIC
        }
    }
}

/// Report an error detected before the closure boundary (for example a
/// NULL `out_*` pointer) without unwinding.
pub fn immediate_error(err: &FfiError) -> LimnifsStatus {
    set_last_error(&err.message);
    err.status
}
