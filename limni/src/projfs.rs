//! Windows ProjFS mount backend (`mount-windows` feature).
//!
//! Wires the pure-Rust projection in [`crate::projfs_core`] to the
//! Windows Projected File System (`ProjectedFSLib.dll`, an OS
//! component of Windows 10 1809+ and Windows Server 2019+). No driver
//! or SDK ships with limni and no crate is pulled in: the declarations
//! below mirror the Windows SDK `projectedfslib.h` (Windows 10 RS5)
//! struct layouts and calling conventions.
//!
//! The FFI surface is deliberately small and audited: seven
//! `ProjectedFSLib` entry points, a handful of `#[repr(C)]`
//! structures, and callback trampolines that forward to
//! `projfs_core` (which is unit-tested on every platform). Every
//! `unsafe` block carries a SAFETY comment naming the ProjFS contract
//! it relies on.
//!
//! `ProjectedFSLib.dll` is loaded at runtime with `LoadLibraryExW`
//! (`LOAD_LIBRARY_SEARCH_SYSTEM32`) and `GetProcAddress`, not imported
//! at link time. The DLL is only present in System32 when the
//! `Client-ProjFS` optional Windows feature is enabled; a link-time
//! import would stop every `limni` command from starting on a stock
//! Windows install (`STATUS_DLL_NOT_FOUND` before `main`), and it
//! would make the build depend on the Windows SDK import library
//! `ProjectedFSLib.lib`. Loading at mount time keeps `limni` runnable
//! everywhere and turns a missing feature into an actionable error.
//!
//! ## Read-only enforcement
//!
//! Placeholder files are marked `FILE_ATTRIBUTE_READONLY`, and the
//! instance registers the four pre-operation notifications ProjFS
//! exposes for mutations (`PRE_DELETE`, `PRE_RENAME`,
//! `PRE_SET_HARDLINK`, `FILE_PRE_CONVERT_TO_FULL`); the notification
//! callback denies each with `E_ACCESSDENIED`, so existing placeholders
//! cannot be overwritten, deleted, renamed, or hard-linked.
//!
//! Creation is the documented ProjFS limit: ProjFS has no pre-create
//! notification (`PRJ_NOTIFY_NEW_FILE_CREATED` is delivered after the
//! create completes and cannot veto it), so a new file or directory
//! created directly inside the mount cannot be refused by the
//! provider; it lands in the host directory without touching the
//! `.lim` image. `cancel_command_callback` is a no-op because no
//! callback pends an operation (`ERROR_IO_PENDING` is never returned).
//!
//! ## Symlinks
//!
//! Symlinks project as regular files whose content is the link target
//! (`projfs_core::PlaceholderInfo` normalizes their size). Native
//! reparse-point projection (`PrjWritePlaceholderInfo2` with
//! `PRJ_EXT_INFO_TYPE_SYMLINK`) is a follow-up.

#![cfg(all(windows, feature = "mount-windows"))]

use std::collections::HashMap;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use crate::mount_core::MountFs;
use crate::projfs_core::{
    EnumerationSession, PlaceholderInfo, Projection, ProjectionError, HR_ACCESS_DENIED,
    HR_INVALID_PARAMETER,
};

/// `S_OK`.
const S_OK: i32 = 0;
/// `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)` — returned by
/// `PrjFillDirEntryBuffer` when the entry does not fit in the
/// callback's buffer.
const HR_INSUFFICIENT_BUFFER: i32 = 0x8007_007Au32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_IO_DEVICE)` (used when ProjFS cannot
/// allocate an aligned buffer).
const HR_IO_DEVICE: i32 = crate::projfs_core::HR_IO_DEVICE;

// `PRJ_CALLBACK_DATA_FLAGS`.
const PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN: u32 = 0x0000_0001;
const PRJ_CB_DATA_FLAG_ENUM_RETURN_SINGLE_ENTRY: u32 = 0x0000_0002;

// Pre-operation notifications we register and always deny
// (`PRJ_NOTIFICATION_*` values share the `PRJ_NOTIFY_TYPES` masks).
const PRJ_NOTIFY_PRE_DELETE: u32 = 0x0000_0010;
const PRJ_NOTIFY_PRE_RENAME: u32 = 0x0000_0020;
const PRJ_NOTIFY_PRE_SET_HARDLINK: u32 = 0x0000_0040;
const PRJ_NOTIFY_FILE_PRE_CONVERT_TO_FULL: u32 = 0x0000_1000;

const PRJ_NOTIFICATION_PRE_DELETE: i32 = 0x0000_0010;
const PRJ_NOTIFICATION_PRE_RENAME: i32 = 0x0000_0020;
const PRJ_NOTIFICATION_PRE_SET_HARDLINK: i32 = 0x0000_0040;
const PRJ_NOTIFICATION_FILE_PRE_CONVERT_TO_FULL: i32 = 0x0000_1000;

type PrjNamespaceVirtualizationContext = *mut c_void;
type PrjDirEntryBufferHandle = *mut c_void;

/// Windows `GUID` (`guiddef.h`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `PRJ_FILE_BASIC_INFO` (`projectedfslib.h`). `BOOLEAN` is one byte
/// followed by seven bytes of padding before `INT64 FileSize`.
#[repr(C)]
struct PrjFileBasicInfo {
    is_directory: u8,
    file_size: i64,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    file_attributes: u32,
}

/// `PRJ_PLACEHOLDER_VERSION_INFO`.
#[repr(C)]
struct PrjPlaceholderVersionInfo {
    provider_id: [u8; 128],
    content_id: [u8; 128],
}

/// `PRJ_PLACEHOLDER_INFO`. The header's nested anonymous structs are
/// flat `UINT32` pairs with the same layout.
#[repr(C)]
struct PrjPlaceholderInfo {
    file_basic_info: PrjFileBasicInfo,
    ea_buffer_size: u32,
    offset_to_first_ea: u32,
    security_buffer_size: u32,
    offset_to_security_descriptor: u32,
    streams_info_buffer_size: u32,
    offset_to_first_stream_info: u32,
    version_info: PrjPlaceholderVersionInfo,
    variable_data: [u8; 1],
}

/// `PRJ_NOTIFICATION_MAPPING`.
#[repr(C)]
struct PrjNotificationMapping {
    notification_bit_mask: u32,
    notification_root: *const u16,
}

/// `PRJ_STARTVIRTUALIZING_OPTIONS`.
#[repr(C)]
struct PrjStartVirtualizingOptions {
    flags: u32,
    pool_thread_count: u32,
    concurrent_thread_count: u32,
    notification_mappings: *const PrjNotificationMapping,
    notification_mappings_count: u32,
}

/// `PRJ_CALLBACK_DATA` (read-only view of the fields we consume).
#[repr(C)]
struct PrjCallbackData {
    size: u32,
    flags: u32,
    namespace_virtualization_context: PrjNamespaceVirtualizationContext,
    command_id: i32,
    file_id: Guid,
    data_stream_id: Guid,
    file_path_name: *const u16,
    version_info: *mut PrjPlaceholderVersionInfo,
    triggering_process_id: u32,
    triggering_process_image_file_name: *const u16,
    instance_context: *mut c_void,
}

/// `PRJ_CALLBACKS`. Optional callbacks we do not implement
/// (`query_file_name`, `cancel_command`) are `None`: ProjFS falls
/// back to directory enumeration for name queries, and no callback
/// pends an operation so there is nothing to cancel.
#[repr(C)]
struct PrjCallbacks {
    start_directory_enumeration_callback:
        Option<unsafe extern "system" fn(*const PrjCallbackData, *const Guid) -> i32>,
    end_directory_enumeration_callback:
        Option<unsafe extern "system" fn(*const PrjCallbackData, *const Guid) -> i32>,
    get_directory_enumeration_callback: Option<
        unsafe extern "system" fn(
            *const PrjCallbackData,
            *const Guid,
            *const u16,
            PrjDirEntryBufferHandle,
        ) -> i32,
    >,
    get_placeholder_info_callback: Option<unsafe extern "system" fn(*const PrjCallbackData) -> i32>,
    get_file_data_callback:
        Option<unsafe extern "system" fn(*const PrjCallbackData, u64, u32) -> i32>,
    query_file_name_callback: Option<unsafe extern "system" fn(*const PrjCallbackData) -> i32>,
    notification_callback: Option<
        unsafe extern "system" fn(*const PrjCallbackData, u8, i32, *const u16, *mut c_void) -> i32,
    >,
    cancel_command_callback: Option<unsafe extern "system" fn(*const PrjCallbackData)>,
}

// `kernel32.dll` is present in every Windows process. These functions
// load `ProjectedFSLib.dll` at runtime instead of importing it: the
// DLL is only present in System32 when the `Client-ProjFS` optional
// Windows feature is enabled, and a link-time import would stop every
// `limni` command from starting on a stock Windows install
// (`STATUS_DLL_NOT_FOUND` before `main`). No Windows SDK import
// library is needed to build `limni`.
#[allow(unsafe_code)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(file_name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, proc_name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
}

/// `LOAD_LIBRARY_SEARCH_SYSTEM32`: resolve `ProjectedFSLib.dll` from
/// System32 only, never from the current directory or `PATH`.
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

type StartVirtualizingFn = unsafe extern "system" fn(
    virtualization_root_path: *const u16,
    callbacks: *const PrjCallbacks,
    instance_context: *const c_void,
    options: *const PrjStartVirtualizingOptions,
    namespace_virtualization_context: *mut PrjNamespaceVirtualizationContext,
) -> i32;
type MarkDirectoryAsPlaceholderFn = unsafe extern "system" fn(
    root_path_name: *const u16,
    target_path_name: *const u16,
    version_info: *const PrjPlaceholderVersionInfo,
    virtualization_instance_id: *const Guid,
) -> i32;
type WritePlaceholderInfoFn = unsafe extern "system" fn(
    namespace_virtualization_context: PrjNamespaceVirtualizationContext,
    destination_file_name: *const u16,
    placeholder_info: *const PrjPlaceholderInfo,
    placeholder_info_size: u32,
) -> i32;
type WriteFileDataFn = unsafe extern "system" fn(
    namespace_virtualization_context: PrjNamespaceVirtualizationContext,
    data_stream_id: *const Guid,
    buffer: *mut c_void,
    byte_offset: u64,
    length: u32,
) -> i32;
type AllocateAlignedBufferFn = unsafe extern "system" fn(
    namespace_virtualization_context: PrjNamespaceVirtualizationContext,
    size: usize,
) -> *mut c_void;
type FreeAlignedBufferFn = unsafe extern "system" fn(buffer: *mut c_void);
type FillDirEntryBufferFn = unsafe extern "system" fn(
    file_name: *const u16,
    file_basic_info: *mut PrjFileBasicInfo,
    dir_entry_buffer_handle: PrjDirEntryBufferHandle,
) -> i32;

/// The seven `ProjectedFSLib.dll` entry points, resolved once at mount
/// time with `LoadLibraryExW` + `GetProcAddress`.
struct ProjFsApi {
    start_virtualizing: StartVirtualizingFn,
    mark_directory_as_placeholder: MarkDirectoryAsPlaceholderFn,
    write_placeholder_info: WritePlaceholderInfoFn,
    write_file_data: WriteFileDataFn,
    allocate_aligned_buffer: AllocateAlignedBufferFn,
    free_aligned_buffer: FreeAlignedBufferFn,
    fill_dir_entry_buffer: FillDirEntryBufferFn,
}

/// Resolve one `ProjectedFSLib.dll` export to its typed function
/// pointer, or `None` when the DLL does not export the symbol.
///
/// # Safety
///
/// `module` must be a valid `HMODULE` returned by `LoadLibraryExW`,
/// and `name` must be a NUL-terminated symbol name. `T` must be the
/// `unsafe extern "system" fn` type declared for that entry point.
#[allow(unsafe_code)]
unsafe fn resolve_proc<T: Copy>(module: *mut c_void, name: &[u8]) -> Option<T> {
    // SAFETY: the caller guarantees `module` is a valid HMODULE and
    // `name` is a NUL-terminated symbol name.
    let symbol = unsafe { GetProcAddress(module, name.as_ptr()) };
    if symbol.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees T is the matching `extern "system"`
    // function-pointer type for this entry point; the pointer size is
    // that of a function pointer and the null result was rejected.
    Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&symbol) })
}

impl ProjFsApi {
    /// Load `ProjectedFSLib.dll` from System32 and resolve every entry
    /// point. Fails with the enable instructions when the optional
    /// `Client-ProjFS` feature is not enabled (the DLL is absent).
    #[allow(unsafe_code)]
    fn load() -> std::io::Result<Self> {
        let library_name = wide_null("ProjectedFSLib.dll");
        // SAFETY: `library_name` is NUL-terminated and the search flag
        // restricts resolution to System32.
        let module = unsafe {
            LoadLibraryExW(
                library_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module.is_null() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "ProjectedFSLib.dll is not available: the Windows Projected File System \
                 optional feature is not enabled. Enable it with \
                 `Enable-WindowsOptionalFeature -Online -FeatureName Client-ProjFS -NoRestart` \
                 (a reboot may be required) and retry",
            ));
        }
        macro_rules! resolve {
            ($name:literal, $ty:ty) => {
                match unsafe { resolve_proc::<$ty>(module, concat!($name, "\0").as_bytes()) } {
                    Some(function) => function,
                    None => {
                        // SAFETY: `module` is the handle from the
                        // successful LoadLibraryExW above.
                        unsafe { FreeLibrary(module) };
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            concat!(
                                "ProjectedFSLib.dll does not export ",
                                $name,
                                " (unsupported ProjFS version)"
                            ),
                        ));
                    }
                }
            };
        }
        Ok(Self {
            start_virtualizing: resolve!("PrjStartVirtualizing", StartVirtualizingFn),
            mark_directory_as_placeholder: resolve!(
                "PrjMarkDirectoryAsPlaceholder",
                MarkDirectoryAsPlaceholderFn
            ),
            write_placeholder_info: resolve!("PrjWritePlaceholderInfo", WritePlaceholderInfoFn),
            write_file_data: resolve!("PrjWriteFileData", WriteFileDataFn),
            allocate_aligned_buffer: resolve!("PrjAllocateAlignedBuffer", AllocateAlignedBufferFn),
            free_aligned_buffer: resolve!("PrjFreeAlignedBuffer", FreeAlignedBufferFn),
            fill_dir_entry_buffer: resolve!("PrjFillDirEntryBuffer", FillDirEntryBufferFn),
        })
    }
}

/// Per-instance provider state handed to ProjFS as `InstanceContext`
/// and kept alive for the lifetime of the mount.
struct Provider {
    api: ProjFsApi,
    projection: Projection,
    enumerations: Mutex<HashMap<Guid, EnumerationSession>>,
}

impl Provider {
    fn enumeration_map(&self) -> std::sync::MutexGuard<'_, HashMap<Guid, EnumerationSession>> {
        self.enumerations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Mount `mount` read-only at `mountpoint` via ProjFS. Blocks until
/// the process exits (the projection stops when the provider process
/// exits, same lifecycle as a foreground FUSE mount).
///
/// # Errors
///
/// Returns an `io::Error` when `mountpoint` does not exist, when
/// ProjFS is unavailable on the host (`ProjectedFSLib.dll` missing or
/// the optional feature disabled), or when marking/starting the
/// virtualization instance fails.
#[allow(unsafe_code)]
pub fn mount(mount: MountFs, mountpoint: &Path) -> std::io::Result<()> {
    if !mountpoint.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "mountpoint {} must be an existing directory",
                mountpoint.display()
            ),
        ));
    }
    // Load `ProjectedFSLib.dll` now rather than at process start; see
    // the module docs.
    let api = ProjFsApi::load()?;
    // The provider lives for the rest of the process: ProjFS hands the
    // `InstanceContext` pointer back on its pool threads until exit.
    let provider: &'static Provider = Box::leak(Box::new(Provider {
        api,
        projection: Projection::new(mount),
        enumerations: Mutex::new(HashMap::new()),
    }));

    let root_wide = wide_null_os(mountpoint);
    let instance_id = new_guid()?;
    let version_info = PrjPlaceholderVersionInfo {
        provider_id: [0u8; 128],
        content_id: [0u8; 128],
    };

    // SAFETY: `root_wide` is NUL-terminated, `version_info` and
    // `instance_id` are live for the call; targetPathName is optional
    // and passed as null. `mark_directory_as_placeholder` was resolved
    // from ProjectedFSLib.dll at the top of this function.
    let hr = unsafe {
        (provider.api.mark_directory_as_placeholder)(
            root_wide.as_ptr(),
            std::ptr::null(),
            &version_info,
            &instance_id,
        )
    };
    if hr < 0 {
        return Err(hr_to_io(hr));
    }

    // Notification root: the empty string is the virtualization root.
    let root_mapping: [u16; 1] = [0];
    let mappings = [PrjNotificationMapping {
        notification_bit_mask: PRJ_NOTIFY_PRE_DELETE
            | PRJ_NOTIFY_PRE_RENAME
            | PRJ_NOTIFY_PRE_SET_HARDLINK
            | PRJ_NOTIFY_FILE_PRE_CONVERT_TO_FULL,
        notification_root: root_mapping.as_ptr(),
    }];
    let options = PrjStartVirtualizingOptions {
        flags: 0,
        pool_thread_count: 0,
        concurrent_thread_count: 0,
        notification_mappings: mappings.as_ptr(),
        notification_mappings_count: u32::try_from(mappings.len()).unwrap_or(1),
    };
    let callbacks = PrjCallbacks {
        start_directory_enumeration_callback: Some(cb_start_directory_enumeration),
        end_directory_enumeration_callback: Some(cb_end_directory_enumeration),
        get_directory_enumeration_callback: Some(cb_get_directory_enumeration),
        get_placeholder_info_callback: Some(cb_get_placeholder_info),
        get_file_data_callback: Some(cb_get_file_data),
        query_file_name_callback: None,
        notification_callback: Some(cb_notification),
        cancel_command_callback: Some(cb_cancel_command),
    };
    let mut context: PrjNamespaceVirtualizationContext = std::ptr::null_mut();
    let provider_ptr: *const Provider = provider;

    // SAFETY: the callbacks table, options, mapping root string, root
    // path and instance context all outlive `PrjStartVirtualizing`;
    // `provider` is a boxed, heap-pinned allocation kept alive for the
    // rest of the process. ProjFS stores the context pointer and hands
    // it back in every callback.
    let hr = unsafe {
        (provider.api.start_virtualizing)(
            root_wide.as_ptr(),
            &callbacks,
            provider_ptr.cast::<c_void>(),
            &options,
            &mut context,
        )
    };
    if hr < 0 {
        return Err(hr_to_io(hr));
    }

    // ProjFS delivers callbacks on its own pool threads; the CLI's
    // foreground lifetime is what keeps the projection mounted, and
    // the instance is inactivated when this process exits.
    let _ = context;
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Convert a ProjFS HRESULT into an `io::Error`, recovering the
/// Win32 error code (`ERROR_*`) when the HRESULT is
/// `HRESULT_FROM_WIN32`-encoded so `Display` prints the OS message.
fn hr_to_io(hr: i32) -> std::io::Error {
    let bits = hr as u32;
    if bits & 0xFFFF_0000 == 0x8007_0000 {
        std::io::Error::from_raw_os_error((bits & 0xFFFF) as i32)
    } else {
        std::io::Error::other(format!("ProjFS HRESULT 0x{bits:08X}"))
    }
}

fn new_guid() -> std::io::Result<Guid> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|error| std::io::Error::other(format!("rng: {error}")))?;
    Ok(Guid {
        data1: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        data2: u16::from_le_bytes([bytes[4], bytes[5]]),
        data3: u16::from_le_bytes([bytes[6], bytes[7]]),
        data4: [
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ],
    })
}

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn wide_null_os(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Decode a ProjFS `PCWSTR` (NUL-terminated, valid only during the
/// callback) into a `String`.
///
/// # Safety
///
/// `ptr` must be null or point to a NUL-terminated UTF-16 string
/// readable for the duration of the call.
#[allow(unsafe_code)]
unsafe fn wide_path(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: the loop only reads within the NUL-terminated string
    // guaranteed by the caller; the terminator bounds the scan.
    unsafe {
        while *ptr.add(len) != 0 {
            len += 1;
        }
    }
    // SAFETY: `len` code units ending before the NUL are readable.
    let units = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf16_lossy(units))
}

fn basic_info_ffi(info: &PlaceholderInfo) -> PrjFileBasicInfo {
    PrjFileBasicInfo {
        is_directory: u8::from(info.is_directory),
        file_size: i64::try_from(info.file_size).unwrap_or(i64::MAX),
        creation_time: info.creation_time,
        last_access_time: info.last_access_time,
        last_write_time: info.last_write_time,
        change_time: info.change_time,
        file_attributes: info.file_attributes,
    }
}

fn placeholder_info_ffi(info: &PlaceholderInfo) -> PrjPlaceholderInfo {
    PrjPlaceholderInfo {
        file_basic_info: basic_info_ffi(info),
        ea_buffer_size: 0,
        offset_to_first_ea: 0,
        security_buffer_size: 0,
        offset_to_security_descriptor: 0,
        streams_info_buffer_size: 0,
        offset_to_first_stream_info: 0,
        version_info: PrjPlaceholderVersionInfo {
            provider_id: [0u8; 128],
            content_id: [0u8; 128],
        },
        variable_data: [0],
    }
}

// ---------------------------------------------------------------------
// ProjFS callback trampolines. Each extracts the Provider pointer and
// the callback path, delegates the decision to `projfs_core`, and
// translates the result back into ProjFS calls / HRESULTs.
// ---------------------------------------------------------------------

#[allow(unsafe_code)]
unsafe extern "system" fn cb_start_directory_enumeration(
    callback_data: *const PrjCallbackData,
    enumeration_id: *const Guid,
) -> i32 {
    // SAFETY: ProjFS passes non-null callback_data and enumeration_id
    // valid for the duration of the callback (projectedfslib.h).
    let (Some(callback), Some(enum_id)) = (unsafe { callback_data.as_ref() }, unsafe {
        enumeration_id.as_ref()
    }) else {
        return HR_INVALID_PARAMETER;
    };
    // SAFETY: `instance_context` is the boxed Provider pointer from
    // `mount`, alive for the lifetime of the virtualization instance.
    let provider = unsafe { &*callback.instance_context.cast::<Provider>() };
    // SAFETY: FilePathName is a valid PCWSTR during the callback.
    let Some(path) = (unsafe { wide_path(callback.file_path_name) }) else {
        return HR_INVALID_PARAMETER;
    };
    match provider.projection.directory_entries(&path) {
        Ok(entries) => {
            provider
                .enumeration_map()
                .insert(*enum_id, EnumerationSession::new(entries));
            S_OK
        }
        Err(error) => error.hresult(),
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn cb_end_directory_enumeration(
    callback_data: *const PrjCallbackData,
    enumeration_id: *const Guid,
) -> i32 {
    // SAFETY: pointers are valid for the callback per ProjFS contract.
    let (Some(callback), Some(enum_id)) = (unsafe { callback_data.as_ref() }, unsafe {
        enumeration_id.as_ref()
    }) else {
        return HR_INVALID_PARAMETER;
    };
    // SAFETY: instance_context is the boxed Provider pointer.
    let provider = unsafe { &*callback.instance_context.cast::<Provider>() };
    provider.enumeration_map().remove(enum_id);
    S_OK
}

#[allow(unsafe_code)]
unsafe extern "system" fn cb_get_directory_enumeration(
    callback_data: *const PrjCallbackData,
    enumeration_id: *const Guid,
    search_expression: *const u16,
    dir_entry_buffer_handle: PrjDirEntryBufferHandle,
) -> i32 {
    // SAFETY: pointers are valid for the callback per ProjFS contract.
    let (Some(callback), Some(enum_id)) = (unsafe { callback_data.as_ref() }, unsafe {
        enumeration_id.as_ref()
    }) else {
        return HR_INVALID_PARAMETER;
    };
    // SAFETY: instance_context is the boxed Provider pointer.
    let provider = unsafe { &*callback.instance_context.cast::<Provider>() };
    // SAFETY: FilePathName / searchExpression are valid PCWSTRs during
    // the callback (searchExpression is optional and may be null).
    let (Some(path), search) = (unsafe { wide_path(callback.file_path_name) }, unsafe {
        wide_path(search_expression)
    }) else {
        return HR_INVALID_PARAMETER;
    };
    let restart = callback.flags & PRJ_CB_DATA_FLAG_ENUM_RESTART_SCAN != 0;
    let single = callback.flags & PRJ_CB_DATA_FLAG_ENUM_RETURN_SINGLE_ENTRY != 0;

    let mut map = provider.enumeration_map();
    if !map.contains_key(enum_id) {
        let entries = match provider.projection.directory_entries(&path) {
            Ok(entries) => entries,
            Err(error) => return error.hresult(),
        };
        map.insert(*enum_id, EnumerationSession::new(entries));
    }
    let Some(session) = map.get_mut(enum_id) else {
        return HR_INVALID_PARAMETER;
    };
    session.begin(search.as_deref(), restart);

    let mut delivered = 0usize;
    while let Some(entry) = session.next_entry() {
        if single && delivered > 0 {
            break;
        }
        let name = wide_null(&entry.name);
        let mut basic = basic_info_ffi(&entry.info);
        // SAFETY: `name` is NUL-terminated, `basic` is a valid
        // PRJ_FILE_BASIC_INFO, and the buffer handle comes from ProjFS.
        let hr = unsafe {
            (provider.api.fill_dir_entry_buffer)(name.as_ptr(), &mut basic, dir_entry_buffer_handle)
        };
        if hr < 0 {
            if hr == HR_INSUFFICIENT_BUFFER {
                // Buffer full; the uncommitted entry is offered again on
                // the next callback, so report success.
                break;
            }
            return hr;
        }
        session.commit();
        delivered += 1;
        if single {
            break;
        }
    }
    S_OK
}

#[allow(unsafe_code)]
unsafe extern "system" fn cb_get_placeholder_info(callback_data: *const PrjCallbackData) -> i32 {
    // SAFETY: callback_data is valid for the callback.
    let Some(callback) = (unsafe { callback_data.as_ref() }) else {
        return HR_INVALID_PARAMETER;
    };
    // SAFETY: instance_context is the boxed Provider pointer.
    let provider = unsafe { &*callback.instance_context.cast::<Provider>() };
    // SAFETY: FilePathName is a valid PCWSTR during the callback.
    let Some(path) = (unsafe { wide_path(callback.file_path_name) }) else {
        return HR_INVALID_PARAMETER;
    };
    let info = match provider.projection.placeholder_info(&path) {
        Ok(info) => info,
        Err(error) => return error.hresult(),
    };
    let ffi = placeholder_info_ffi(&info);
    let size = u32::try_from(std::mem::size_of::<PrjPlaceholderInfo>()).unwrap_or(u32::MAX);
    // SAFETY: the context, destination path and placeholder struct are
    // all valid for the call; `size` matches the struct we built.
    unsafe {
        (provider.api.write_placeholder_info)(
            callback.namespace_virtualization_context,
            callback.file_path_name,
            &ffi,
            size,
        )
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn cb_get_file_data(
    callback_data: *const PrjCallbackData,
    byte_offset: u64,
    length: u32,
) -> i32 {
    // SAFETY: callback_data is valid for the callback.
    let Some(callback) = (unsafe { callback_data.as_ref() }) else {
        return HR_INVALID_PARAMETER;
    };
    // SAFETY: instance_context is the boxed Provider pointer.
    let provider = unsafe { &*callback.instance_context.cast::<Provider>() };
    // SAFETY: FilePathName is a valid PCWSTR during the callback.
    let Some(path) = (unsafe { wide_path(callback.file_path_name) }) else {
        return HR_INVALID_PARAMETER;
    };
    let data = match provider.projection.file_data(&path, byte_offset, length) {
        Ok(data) => data,
        Err(ProjectionError::IsDirectory) => return HR_ACCESS_DENIED,
        Err(error) => return error.hresult(),
    };
    if length == 0 {
        return S_OK;
    }
    let context = callback.namespace_virtualization_context;
    // ProjFS requires the provider to return `length` bytes; a range
    // that reaches past EOF is zero-padded (the placeholder size keeps
    // those bytes invisible to readers).
    let total = usize::try_from(length).unwrap_or(usize::MAX);
    // SAFETY: PrjAllocateAlignedBuffer returns an allocation aligned to
    // the instance's write alignment, or null on failure.
    let buffer = unsafe { (provider.api.allocate_aligned_buffer)(context, total) };
    if buffer.is_null() {
        return HR_IO_DEVICE;
    }
    let copy_len = data.len().min(total);
    // SAFETY: `buffer` is valid for `total` bytes; `data[..copy_len]`
    // is readable; the ranges do not overlap (distinct allocations).
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), buffer.cast::<u8>(), copy_len);
        if copy_len < total {
            std::ptr::write_bytes(buffer.cast::<u8>().add(copy_len), 0, total - copy_len);
        }
    }
    // SAFETY: context, the callback's data stream id and the aligned
    // buffer are valid for the call; `length` is the byte count the
    // provider was asked for.
    let hr = unsafe {
        (provider.api.write_file_data)(
            context,
            std::ptr::addr_of!(callback.data_stream_id),
            buffer,
            byte_offset,
            length,
        )
    };
    // SAFETY: `buffer` came from PrjAllocateAlignedBuffer above.
    unsafe { (provider.api.free_aligned_buffer)(buffer) };
    hr
}

#[allow(unsafe_code)]
unsafe extern "system" fn cb_notification(
    _callback_data: *const PrjCallbackData,
    _is_directory: u8,
    notification: i32,
    _destination_file_name: *const u16,
    _operation_parameters: *mut c_void,
) -> i32 {
    match notification {
        PRJ_NOTIFICATION_PRE_DELETE
        | PRJ_NOTIFICATION_PRE_RENAME
        | PRJ_NOTIFICATION_PRE_SET_HARDLINK
        | PRJ_NOTIFICATION_FILE_PRE_CONVERT_TO_FULL => ProjectionError::mutation_denied_hresult(),
        _ => S_OK,
    }
}

#[allow(unsafe_code)]
unsafe extern "system" fn cb_cancel_command(_callback_data: *const PrjCallbackData) {
    // No callback pends an operation, so there is nothing to cancel.
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Layouts must match the Windows SDK `projectedfslib.h` on 64-bit
    /// Windows targets (the two shipped Windows architectures).
    #[test]
    fn ffi_struct_layouts_match_the_sdk_header() {
        assert_eq!(std::mem::size_of::<PrjFileBasicInfo>(), 56);
        assert_eq!(std::mem::size_of::<PrjPlaceholderVersionInfo>(), 256);
        assert_eq!(std::mem::size_of::<PrjPlaceholderInfo>(), 344);
        assert_eq!(std::mem::size_of::<PrjNotificationMapping>(), 16);
        assert_eq!(std::mem::size_of::<PrjStartVirtualizingOptions>(), 32);
        assert_eq!(std::mem::size_of::<PrjCallbackData>(), 96);
    }

    #[test]
    fn hresult_conversion_preserves_win32_codes() {
        let error = hr_to_io(HR_ACCESS_DENIED);
        assert_eq!(error.raw_os_error(), Some(5));
        let error = hr_to_io(ProjectionError::NotFound.hresult());
        assert_eq!(error.raw_os_error(), Some(2));
        let error = hr_to_io(0x8000_4005u32 as i32);
        assert!(error.to_string().contains("80004005"));
    }

    #[test]
    fn basic_info_translates_placeholder_fields() {
        let info = PlaceholderInfo {
            is_directory: false,
            file_size: 5,
            creation_time: 7,
            last_access_time: 7,
            last_write_time: 7,
            change_time: 7,
            file_attributes: crate::projfs_core::FILE_ATTRIBUTE_READONLY,
        };
        let ffi = basic_info_ffi(&info);
        assert_eq!(ffi.is_directory, 0);
        assert_eq!(ffi.file_size, 5);
        assert_eq!(ffi.last_write_time, 7);
        assert_eq!(ffi.file_attributes, 1);
        let dir = PlaceholderInfo {
            is_directory: true,
            ..info
        };
        assert_eq!(basic_info_ffi(&dir).is_directory, 1);
        let placeholder = placeholder_info_ffi(&info);
        assert_eq!(placeholder.ea_buffer_size, 0);
        assert_eq!(placeholder.offset_to_security_descriptor, 0);
        assert_eq!(placeholder.version_info.provider_id, [0u8; 128]);
    }

    #[test]
    fn wide_null_is_nul_terminated() {
        let wide = wide_null("a.txt");
        assert_eq!(wide, vec![0x61, 0x2E, 0x74, 0x78, 0x74, 0]);
        assert_eq!(wide_null(""), vec![0]);
    }
}
