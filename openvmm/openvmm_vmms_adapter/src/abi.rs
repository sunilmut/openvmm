// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Versioned C ABI exported by `openvmm_vmms_adapter.dll`.
//!
//! Layout and calling conventions in this module must stay binary-compatible
//! with `onecore/vm/vmms/openvmm/OpenVmmVmmsAbi.h` in `os.2020`.

// UNSAFETY: Exports `#[unsafe(no_mangle)] extern "system"` FFI entry points and
// dereferences caller-supplied C pointers after explicit null/size validation.
#![expect(unsafe_code)]

use crate::config::DEFAULT_MEMORY_MB;
use crate::config::DEFAULT_PROCESSOR_COUNT;
use crate::config::WorkerConfig;
use crate::win32;
use crate::worker::OpenVmmWorker;
use crate::worker::VmState;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt as _;
use std::path::PathBuf;
use std::ptr;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::HRESULT;

/// Version of the `OpenVmmVmmsApiV1` ABI contract.
pub const OPENVMM_VMMS_ABI_VERSION: u32 = 1;

/// Maximum UTF-16 code units scanned when reading a caller-supplied string.
const MAX_WIDE_STRING_CHARS: usize = 32_768;

/// Opaque handle representing a Rust [`OpenVmmWorker`] instance across FFI.
#[repr(C)]
pub struct OpenVmmVmmsWorker {
    _private: [u8; 0],
}

/// VM state values returned across the C ABI.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmVmmsVmState {
    /// VM has not yet been created or has been torn down.
    Uninitialized = 0,
    /// VM is paused.
    Paused = 1,
    /// VM is running.
    Running = 2,
    /// VM is halted.
    Halted = 3,
}

impl From<VmState> for OpenVmmVmmsVmState {
    fn from(state: VmState) -> Self {
        match state {
            VmState::Uninitialized => Self::Uninitialized,
            VmState::Paused => Self::Paused,
            VmState::Running => Self::Running,
            VmState::Halted => Self::Halted,
        }
    }
}

/// Parameters passed to [`OpenVmmVmmsApiV1::create_worker`].
#[repr(C)]
pub struct OpenVmmVmmsCreateParams {
    /// Must equal `size_of::<OpenVmmVmmsCreateParams>() as u32`.
    pub struct_size: u32,
    /// Required UTF-16 NUL-terminated VM GUID string (without braces).
    pub vm_id: *const u16,
    /// Required UTF-16 NUL-terminated path to `openvmm.exe`.
    pub openvmm_path: *const u16,
    /// Required UTF-16 NUL-terminated path to UEFI firmware (`MSVM.fd`).
    pub firmware_path: *const u16,
    /// Optional UTF-16 NUL-terminated path to primary SCSI disk (`.vhd`/`.vhdx`).
    pub disk_path: *const u16,
    /// Optional UTF-16 NUL-terminated COM1 named pipe path (`\\.\pipe\...`).
    pub com1_pipe_path: *const u16,
    /// Required UTF-16 NUL-terminated directory for sockets and logs.
    pub log_directory: *const u16,
    /// Guest RAM in MiB (`0` uses adapter default).
    pub memory_mb: u64,
    /// Guest virtual processor count (`0` uses adapter default).
    pub processor_count: u32,
    /// Non-zero to enable UEFI Secure Boot enforcement.
    pub secure_boot_enabled: u8,
    /// Reserved padding bytes; must be zero.
    pub reserved: [u8; 3],
}

/// Function table returned by [`OpenVmmVmmsGetApi`] for ABI version 1.
#[repr(C)]
pub struct OpenVmmVmmsApiV1 {
    /// Must equal `size_of::<OpenVmmVmmsApiV1>() as u32`.
    pub struct_size: u32,
    /// Populated with [`OPENVMM_VMMS_ABI_VERSION`].
    pub abi_version: u32,
    /// Spawns `openvmm.exe`, connects via TTRPC, and creates the VM paused.
    pub create_worker: unsafe extern "system" fn(
        params: *const OpenVmmVmmsCreateParams,
        worker: *mut *mut OpenVmmVmmsWorker,
    ) -> HRESULT,
    /// Destroys a worker previously returned by `create_worker`.
    pub destroy_worker: unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker),
    /// Duplicates the worker's OS process handle into the calling process.
    pub duplicate_process_handle: unsafe extern "system" fn(
        worker: *const OpenVmmVmmsWorker,
        process_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Returns the OS process identifier of the worker's `openvmm.exe` child.
    pub get_process_id: unsafe extern "system" fn(
        worker: *const OpenVmmVmmsWorker,
        process_id: *mut u32,
    ) -> HRESULT,
    /// Transitions the initialized VM to the running state (`ResumeVM`).
    pub start: unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker) -> HRESULT,
    /// Pauses the running VM (`PauseVM`).
    pub pause: unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker) -> HRESULT,
    /// Resumes the paused VM (`ResumeVM`).
    pub resume: unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker) -> HRESULT,
    /// Requests cooperative shutdown (or forces power-off when `force != 0`).
    pub shutdown: unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker, force: u8) -> HRESULT,
    /// Tears down the guest VM (`TeardownVM`) while leaving `openvmm.exe` alive
    /// until `destroy_worker` sends `Quit` and waits for process exit.
    pub power_off: unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker) -> HRESULT,
    /// Queries the live VM state (`PropertiesVM`).
    pub query_state: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        state: *mut OpenVmmVmmsVmState,
    ) -> HRESULT,
    /// Copies the worker's most recent UTF-16 error message into `buffer`.
    /// Returns the number of UTF-16 code units written (excluding NUL).
    pub get_last_error_message: unsafe extern "system" fn(
        worker: *const OpenVmmVmmsWorker,
        buffer: *mut u16,
        buffer_chars: u32,
    ) -> u32,
}

/// Primary DLL entry point returning the versioned [`OpenVmmVmmsApiV1`] table.
///
/// # Safety
///
/// `api` must be a valid, writable pointer to an [`OpenVmmVmmsApiV1`] struct
/// with `api.struct_size >= size_of::<OpenVmmVmmsApiV1>() as u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn OpenVmmVmmsGetApi(
    requested_abi_version: u32,
    api: *mut OpenVmmVmmsApiV1,
) -> HRESULT {
    if api.is_null() {
        return win32::HR_POINTER;
    }
    if requested_abi_version != OPENVMM_VMMS_ABI_VERSION {
        return win32::HR_NOINTERFACE;
    }

    // SAFETY: `api` was checked for null above and the caller guarantees it
    // points to a valid `OpenVmmVmmsApiV1`.
    let out = unsafe { &mut *api };
    let expected_size = size_of::<OpenVmmVmmsApiV1>() as u32;
    if out.struct_size < expected_size {
        return win32::HR_INVALIDARG;
    }

    *out = OpenVmmVmmsApiV1 {
        struct_size: expected_size,
        abi_version: OPENVMM_VMMS_ABI_VERSION,
        create_worker: abi_create_worker,
        destroy_worker: abi_destroy_worker,
        duplicate_process_handle: abi_duplicate_process_handle,
        get_process_id: abi_get_process_id,
        start: abi_start,
        pause: abi_pause,
        resume: abi_resume,
        shutdown: abi_shutdown,
        power_off: abi_power_off,
        query_state: abi_query_state,
        get_last_error_message: abi_get_last_error_message,
    };
    win32::HR_OK
}

/// # Safety
///
/// `params` must point to a valid [`OpenVmmVmmsCreateParams`] whose non-null
/// string pointers are NUL-terminated UTF-16, and `worker` must be writable.
unsafe extern "system" fn abi_create_worker(
    params: *const OpenVmmVmmsCreateParams,
    worker: *mut *mut OpenVmmVmmsWorker,
) -> HRESULT {
    if worker.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is non-null per the check above.
    unsafe {
        *worker = ptr::null_mut();
    }
    if params.is_null() {
        return win32::HR_POINTER;
    }

    // SAFETY: `params` is non-null and validated via `struct_size`.
    let params = unsafe { &*params };
    if params.struct_size < size_of::<OpenVmmVmmsCreateParams>() as u32 {
        return win32::HR_INVALIDARG;
    }

    // SAFETY: Caller guarantees `params.vm_id` is null or NUL-terminated UTF-16.
    let Some(vm_id) = (unsafe { read_wide_string(params.vm_id) }) else {
        return win32::HR_INVALIDARG;
    };
    // SAFETY: Caller guarantees `params.openvmm_path` is null or NUL-terminated UTF-16.
    let Some(openvmm_path) = (unsafe { read_wide_path(params.openvmm_path) }) else {
        return win32::HR_INVALIDARG;
    };
    // SAFETY: Caller guarantees `params.firmware_path` is null or NUL-terminated UTF-16.
    let Some(firmware_path) = (unsafe { read_wide_path(params.firmware_path) }) else {
        return win32::HR_INVALIDARG;
    };
    // SAFETY: Caller guarantees `params.log_directory` is null or NUL-terminated UTF-16.
    let Some(log_directory) = (unsafe { read_wide_path(params.log_directory) }) else {
        return win32::HR_INVALIDARG;
    };

    // SAFETY: Caller guarantees `params.disk_path` is null or NUL-terminated UTF-16.
    let disk_path = unsafe { read_wide_path(params.disk_path) };
    // SAFETY: Caller guarantees `params.com1_pipe_path` is null or NUL-terminated UTF-16.
    let com1_pipe_path = unsafe { read_wide_path(params.com1_pipe_path) };

    let config = WorkerConfig {
        vm_id,
        openvmm_path,
        firmware_path,
        disk_path,
        com1_pipe_path,
        log_directory,
        memory_mb: if params.memory_mb == 0 {
            DEFAULT_MEMORY_MB
        } else {
            params.memory_mb
        },
        processor_count: if params.processor_count == 0 {
            DEFAULT_PROCESSOR_COUNT
        } else {
            params.processor_count
        },
        secure_boot_enabled: params.secure_boot_enabled != 0,
    };

    match OpenVmmWorker::create(config) {
        Ok(instance) => {
            let boxed = Box::new(instance);
            // SAFETY: `worker` is valid and ownership transfers to the caller,
            // who releases it via `destroy_worker`.
            unsafe {
                *worker = Box::into_raw(boxed).cast::<OpenVmmVmmsWorker>();
            }
            win32::HR_OK
        }
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be null or a pointer previously returned by `abi_create_worker`
/// that has not yet been destroyed and is no longer referenced by other threads.
unsafe extern "system" fn abi_destroy_worker(worker: *mut OpenVmmVmmsWorker) {
    if worker.is_null() {
        return;
    }
    // SAFETY: `worker` was returned by `abi_create_worker` via `Box::into_raw`
    // and is destroyed at most once.
    unsafe {
        drop(Box::from_raw(worker.cast::<OpenVmmWorker>()));
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `process_handle` must be a valid writable pointer.
unsafe extern "system" fn abi_duplicate_process_handle(
    worker: *const OpenVmmVmmsWorker,
    process_handle: *mut HANDLE,
) -> HRESULT {
    if worker.is_null() || process_handle.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `process_handle` is non-null.
    unsafe {
        *process_handle = ptr::null_mut();
    }
    // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
    let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
    match worker.duplicate_process_handle() {
        Ok(handle) => {
            // SAFETY: `process_handle` is valid for writes.
            unsafe {
                *process_handle = handle;
            }
            win32::HR_OK
        }
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `process_id` must be a valid writable pointer.
unsafe extern "system" fn abi_get_process_id(
    worker: *const OpenVmmVmmsWorker,
    process_id: *mut u32,
) -> HRESULT {
    if worker.is_null() || process_id.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker` and `process_id` is writable.
    unsafe {
        *process_id = (*worker.cast::<OpenVmmWorker>()).process_id();
    }
    win32::HR_OK
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_start(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    if worker.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
    let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
    match worker.start() {
        Ok(()) => win32::HR_OK,
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_pause(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    if worker.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
    let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
    match worker.pause() {
        Ok(()) => win32::HR_OK,
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_resume(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    if worker.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
    let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
    match worker.resume() {
        Ok(()) => win32::HR_OK,
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_shutdown(worker: *mut OpenVmmVmmsWorker, force: u8) -> HRESULT {
    if worker.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
    let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
    match worker.shutdown(force != 0) {
        Ok(()) => win32::HR_OK,
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_power_off(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    if worker.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
    let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
    match worker.power_off() {
        Ok(()) => win32::HR_OK,
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and `state`
/// must be a valid writable pointer.
unsafe extern "system" fn abi_query_state(
    worker: *mut OpenVmmVmmsWorker,
    state: *mut OpenVmmVmmsVmState,
) -> HRESULT {
    if worker.is_null() || state.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker`.
    let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
    match worker.query_state() {
        Ok(vm_state) => {
            // SAFETY: `state` is non-null and writable.
            unsafe {
                *state = OpenVmmVmmsVmState::from(vm_state);
            }
            win32::HR_OK
        }
        Err(err) => win32::hr_from_error(&err),
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`, and if
/// `buffer` is non-null it must be writable for `buffer_chars` UTF-16 units.
unsafe extern "system" fn abi_get_last_error_message(
    worker: *const OpenVmmVmmsWorker,
    buffer: *mut u16,
    buffer_chars: u32,
) -> u32 {
    if worker.is_null() || buffer.is_null() || buffer_chars == 0 {
        return 0;
    }
    // SAFETY: `worker` is a live `OpenVmmWorker`.
    let msg = unsafe { (*worker.cast::<OpenVmmWorker>()).last_error() };
    let encoded: Vec<u16> = msg.encode_utf16().collect();
    let copy_len = encoded.len().min((buffer_chars - 1) as usize);

    // SAFETY: `buffer` has space for at least `buffer_chars` `u16` elements
    // (`copy_len + 1 <= buffer_chars`).
    unsafe {
        ptr::copy_nonoverlapping(encoded.as_ptr(), buffer, copy_len);
        *buffer.add(copy_len) = 0;
    }
    copy_len as u32
}

/// Reads a bounded NUL-terminated UTF-16 string into an `OsString`.
///
/// Returns `None` if `ptr` is null, empty, or exceeds [`MAX_WIDE_STRING_CHARS`].
///
/// # Safety
///
/// If non-null, `ptr` must point to a valid NUL-terminated UTF-16 string that
/// remains readable for the duration of the call.
unsafe fn read_wide_os_string(ptr: *const u16) -> Option<OsString> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < MAX_WIDE_STRING_CHARS {
        // SAFETY: Caller guarantees `ptr` points to a NUL-terminated UTF-16 string.
        let unit = unsafe { *ptr.add(len) };
        if unit == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 || len == MAX_WIDE_STRING_CHARS {
        return None;
    }
    // SAFETY: `ptr` has `len` valid non-NUL UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(OsString::from_wide(slice))
}

/// # Safety
///
/// Same preconditions as [`read_wide_os_string`].
unsafe fn read_wide_string(ptr: *const u16) -> Option<String> {
    // SAFETY: Forwarded to `read_wide_os_string` under the same contract.
    unsafe { read_wide_os_string(ptr) }.and_then(|s| s.into_string().ok())
}

/// # Safety
///
/// Same preconditions as [`read_wide_os_string`].
unsafe fn read_wide_path(ptr: *const u16) -> Option<PathBuf> {
    // SAFETY: Forwarded to `read_wide_os_string` under the same contract.
    unsafe { read_wide_os_string(ptr) }.map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    #[test]
    fn get_api_validates_version_and_struct_size() {
        // SAFETY: Passing null explicitly to verify E_POINTER validation.
        let null_hr = unsafe { OpenVmmVmmsGetApi(OPENVMM_VMMS_ABI_VERSION, ptr::null_mut()) };
        assert_eq!(null_hr, win32::HR_POINTER);

        let mut api = MaybeUninit::<OpenVmmVmmsApiV1>::zeroed();
        // SAFETY: Writing `struct_size` on a stack-allocated `OpenVmmVmmsApiV1`.
        unsafe {
            (*api.as_mut_ptr()).struct_size = 4;
            assert_eq!(
                OpenVmmVmmsGetApi(OPENVMM_VMMS_ABI_VERSION, api.as_mut_ptr()),
                win32::HR_INVALIDARG
            );

            (*api.as_mut_ptr()).struct_size = size_of::<OpenVmmVmmsApiV1>() as u32;
            assert_eq!(
                OpenVmmVmmsGetApi(99, api.as_mut_ptr()),
                win32::HR_NOINTERFACE
            );

            assert_eq!(
                OpenVmmVmmsGetApi(OPENVMM_VMMS_ABI_VERSION, api.as_mut_ptr()),
                win32::HR_OK
            );
            let initialized = api.assume_init();
            assert_eq!(initialized.abi_version, OPENVMM_VMMS_ABI_VERSION);
            assert_eq!(
                initialized.struct_size,
                size_of::<OpenVmmVmmsApiV1>() as u32
            );
        }
    }
}
