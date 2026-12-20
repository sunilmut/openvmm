// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Versioned C ABI exported by `openvmm_vmms_adapter.dll`.
//!
//! Layout and calling conventions in this module must stay binary-compatible
//! with `include/openvmm_vmms_abi.h` (and `OpenVmmVmmsAbi.h` in `os.2020`).

// UNSAFETY: Exports `#[unsafe(no_mangle)] extern "system"` FFI entry points and
// dereferences caller-supplied C pointers after explicit null/size validation.
#![expect(unsafe_code)]

use crate::config::DEFAULT_MEMORY_MB;
use crate::config::DEFAULT_PROCESSOR_COUNT;
use crate::config::WorkerConfig;
use crate::win32;
use crate::worker::OpenVmmWorker;
use crate::worker::VmState;
use std::any::Any;
use std::cell::RefCell;
use std::ffi::OsString;
use std::ffi::c_void;
use std::os::windows::ffi::OsStringExt as _;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::HRESULT;

/// Version of the `OpenVmmVmmsApiV1` ABI contract.
pub const OPENVMM_VMMS_ABI_VERSION: u32 = 1;

/// Maximum UTF-16 code units scanned when reading a caller-supplied string.
const MAX_WIDE_STRING_CHARS: usize = 32_768;

thread_local! {
    /// Stores the most recent calling-thread error for operations that fail
    /// before an [`OpenVmmWorker`] handle exists (such as `create_worker`) or
    /// when a panic is intercepted at the FFI boundary.
    static LAST_THREAD_ERROR: RefCell<String> = const { RefCell::new(String::new()) };
}

fn set_last_thread_error(msg: impl Into<String>) {
    let msg = msg.into();
    LAST_THREAD_ERROR.with(|slot| *slot.borrow_mut() = msg);
}

fn clear_last_thread_error() {
    LAST_THREAD_ERROR.with(|slot| slot.borrow_mut().clear());
}

fn get_last_thread_error() -> String {
    LAST_THREAD_ERROR.with(|slot| slot.borrow().clone())
}

fn panic_payload_to_string(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        format!("internal adapter panic: {s}")
    } else if let Some(s) = payload.downcast_ref::<String>() {
        format!("internal adapter panic: {s}")
    } else {
        "internal adapter panic".to_owned()
    }
}

fn ffi_try_hr<F>(f: F) -> HRESULT
where
    F: FnOnce() -> HRESULT,
{
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(hr) => hr,
        Err(payload) => {
            let msg = panic_payload_to_string(payload);
            tracing::error!(target: "openvmm_vmms_adapter", "{msg}");
            set_last_thread_error(msg);
            win32::HR_UNEXPECTED
        }
    }
}

fn ffi_try_void<F>(f: F)
where
    F: FnOnce(),
{
    if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(f)) {
        let msg = panic_payload_to_string(payload);
        tracing::error!(target: "openvmm_vmms_adapter", "{msg}");
        set_last_thread_error(msg);
    }
}

fn ffi_try_u32<F>(f: F) -> u32
where
    F: FnOnce() -> u32,
{
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(v) => v,
        Err(payload) => {
            let msg = panic_payload_to_string(payload);
            tracing::error!(target: "openvmm_vmms_adapter", "{msg}");
            set_last_thread_error(msg);
            0
        }
    }
}

/// Opaque handle representing a Rust `OpenVmmWorker` instance across FFI.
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

/// Guest power operation invoked via [`OpenVmmVmmsApiV1::guest_shutdown`].
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmVmmsGuestPowerOp {
    /// Cooperative guest power-off via Hyper-V Shutdown IC.
    PowerOff = 1,
    /// Cooperative guest reboot via Hyper-V Shutdown IC.
    Reboot = 2,
    /// Cooperative guest hibernate via Hyper-V Shutdown IC.
    Hibernate = 3,
}

/// Synthetic VMBus NIC attached to a Hyper-V VMSwitch DirectIO port.
#[repr(C)]
pub struct OpenVmmVmmsNicConfig {
    /// Must equal `size_of::<OpenVmmVmmsNicConfig>() as u32`.
    pub struct_size: u32,
    /// Required UTF-16 NUL-terminated VMBus channel instance GUID string.
    pub nic_id: *const u16,
    /// Required UTF-16 NUL-terminated MAC address (`12-34-56-78-9A-BC`).
    pub mac_address: *const u16,
    /// Required UTF-16 NUL-terminated Hyper-V VMSwitch GUID string.
    pub switch_id: *const u16,
    /// Required UTF-16 NUL-terminated VMSwitch DIO port GUID string.
    pub port_id: *const u16,
}

const MAX_NIC_COUNT: u32 = 64;

/// Optional callback invoked when the guest halts on its own (e.g., guest ACPI
/// power-off or Hyper-V IC shutdown) outside an adapter-initiated teardown.
///
/// Runs on the adapter's internal async runtime thread; implementations must
/// be thread-safe, non-blocking, and must not synchronously invoke adapter
/// functions (including `destroy_worker`) from inside the callback.
pub type OpenVmmVmmsOnGuestHaltFn =
    unsafe extern "system" fn(context: *mut c_void, new_state: OpenVmmVmmsVmState);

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
    /// COM1 named-pipe connection mode (`0` = Auto, `1` = ServerOnly,
    /// `2` = ClientOnly).
    pub com1_pipe_mode: u8,
    /// UEFI Secure Boot initial variable template (`0` = None,
    /// `1` = MicrosoftWindows, `2` = MicrosoftUefiCertificateAuthority).
    pub secure_boot_template: u8,
    /// Reserved padding byte; must be zero.
    pub reserved: [u8; 1],
    /// Optional Windows access token (e.g., Hyper-V's per-VM
    /// `NT VIRTUAL MACHINE\<VM-GUID>` `WpToken`) used to launch `openvmm.exe`
    /// via `CreateProcessAsUserW`. When null, inherits the caller's token.
    pub worker_process_token: HANDLE,
    /// Optional callback invoked when `WaitVM` observes a guest-initiated halt.
    /// Guaranteed never to run after `destroy_worker` returns.
    pub on_guest_halt: Option<OpenVmmVmmsOnGuestHaltFn>,
    /// Opaque caller context pointer passed to `on_guest_halt`.
    pub on_guest_halt_context: *mut c_void,
    /// Optional pointer to `nic_count` [`OpenVmmVmmsNicConfig`] entries.
    pub nics: *const OpenVmmVmmsNicConfig,
    /// Number of entries in `nics` (must be `0` when `nics` is null).
    pub nic_count: u32,
    /// Reserved; must be zero.
    pub nic_reserved: u32,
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
    /// Invokes the Hyper-V Shutdown Integration Component (`MECHANISM_HYPERV_IC`)
    /// for cooperative guest power-off, reboot, or hibernate without tearing down
    /// the worker. `operation` is an [`OpenVmmVmmsGuestPowerOp`] discriminant
    /// passed as raw `u32` to avoid UB on out-of-range values across FFI.
    pub guest_shutdown: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        operation: u32,
        force: u8,
    ) -> HRESULT,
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
    ffi_try_hr(|| {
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
            guest_shutdown: abi_guest_shutdown,
        };
        win32::HR_OK
    })
}

/// # Safety
///
/// `params` must point to a valid [`OpenVmmVmmsCreateParams`] whose non-null
/// string pointers are NUL-terminated UTF-16, and `worker` must be writable.
unsafe extern "system" fn abi_create_worker(
    params: *const OpenVmmVmmsCreateParams,
    worker: *mut *mut OpenVmmVmmsWorker,
) -> HRESULT {
    ffi_try_hr(|| {
        clear_last_thread_error();
        if worker.is_null() {
            set_last_thread_error("worker out-parameter must not be null");
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is non-null per the check above.
        unsafe {
            *worker = ptr::null_mut();
        }
        if params.is_null() {
            set_last_thread_error("params must not be null");
            return win32::HR_POINTER;
        }

        // SAFETY: `params` is non-null and validated via exact `struct_size`.
        let params = unsafe { &*params };
        if params.struct_size != size_of::<OpenVmmVmmsCreateParams>() as u32 {
            set_last_thread_error("params.struct_size does not match OpenVmmVmmsCreateParams");
            return win32::HR_INVALIDARG;
        }
        if params.reserved != [0; 1] || params.nic_reserved != 0 {
            set_last_thread_error("params.reserved bytes must be zero");
            return win32::HR_INVALIDARG;
        }
        let com1_pipe_mode = match params.com1_pipe_mode {
            0 => crate::config::SerialPipeMode::Auto,
            1 => crate::config::SerialPipeMode::ServerOnly,
            2 => crate::config::SerialPipeMode::ClientOnly,
            _ => {
                set_last_thread_error(
                    "params.com1_pipe_mode must be 0 (Auto), 1 (ServerOnly), or 2 (ClientOnly)",
                );
                return win32::HR_INVALIDARG;
            }
        };
        let secure_boot_template = match params.secure_boot_template {
            0 => crate::config::SecureBootTemplate::None,
            1 => crate::config::SecureBootTemplate::MicrosoftWindows,
            2 => crate::config::SecureBootTemplate::MicrosoftUefiCertificateAuthority,
            _ => {
                set_last_thread_error(
                    "params.secure_boot_template must be 0 (None), 1 (MicrosoftWindows), or 2 (MicrosoftUefiCA)",
                );
                return win32::HR_INVALIDARG;
            }
        };
        if params.nic_count > MAX_NIC_COUNT || (params.nic_count > 0 && params.nics.is_null()) {
            set_last_thread_error("params.nics/nic_count invalid");
            return win32::HR_INVALIDARG;
        }
        let mut nics = Vec::with_capacity(params.nic_count as usize);
        for idx in 0..(params.nic_count as usize) {
            // SAFETY: Caller guarantees `params.nics` points to `params.nic_count`
            // valid `OpenVmmVmmsNicConfig` elements.
            let raw_nic = unsafe { &*params.nics.add(idx) };
            if raw_nic.struct_size != size_of::<OpenVmmVmmsNicConfig>() as u32 {
                set_last_thread_error(format!(
                    "nics[{idx}].struct_size does not match OpenVmmVmmsNicConfig"
                ));
                return win32::HR_INVALIDARG;
            }
            // SAFETY: Caller guarantees each non-null string pointer is NUL-terminated UTF-16.
            let Ok(nic_id_str) = (unsafe { read_required_wide_string(raw_nic.nic_id) }) else {
                set_last_thread_error(format!("nics[{idx}].nic_id is missing or invalid UTF-16"));
                return win32::HR_INVALIDARG;
            };
            let nic_id = match crate::config::parse_non_zero_guid(&nic_id_str) {
                Ok(g) => g,
                Err(err) => {
                    set_last_thread_error(format!("nics[{idx}].nic_id: {err:#}"));
                    return win32::HR_INVALIDARG;
                }
            };
            // SAFETY: Same contract as above.
            let Ok(mac_raw) = (unsafe { read_required_wide_string(raw_nic.mac_address) }) else {
                set_last_thread_error(format!(
                    "nics[{idx}].mac_address is missing or invalid UTF-16"
                ));
                return win32::HR_INVALIDARG;
            };
            let mac_address = match crate::config::normalize_mac_address(&mac_raw) {
                Ok(m) => m,
                Err(err) => {
                    set_last_thread_error(format!("nics[{idx}].mac_address: {err:#}"));
                    return win32::HR_INVALIDARG;
                }
            };
            // SAFETY: Same contract as above.
            let Ok(switch_id_str) = (unsafe { read_required_wide_string(raw_nic.switch_id) })
            else {
                set_last_thread_error(format!(
                    "nics[{idx}].switch_id is missing or invalid UTF-16"
                ));
                return win32::HR_INVALIDARG;
            };
            let switch_id = match crate::config::parse_non_zero_guid(&switch_id_str) {
                Ok(g) => g,
                Err(err) => {
                    set_last_thread_error(format!("nics[{idx}].switch_id: {err:#}"));
                    return win32::HR_INVALIDARG;
                }
            };
            // SAFETY: Same contract as above.
            let Ok(port_id_str) = (unsafe { read_required_wide_string(raw_nic.port_id) }) else {
                set_last_thread_error(format!("nics[{idx}].port_id is missing or invalid UTF-16"));
                return win32::HR_INVALIDARG;
            };
            let port_id = match crate::config::parse_non_zero_guid(&port_id_str) {
                Ok(g) => g,
                Err(err) => {
                    set_last_thread_error(format!("nics[{idx}].port_id: {err:#}"));
                    return win32::HR_INVALIDARG;
                }
            };
            nics.push(crate::config::NicConfig {
                nic_id,
                mac_address,
                switch_id,
                port_id,
            });
        }

        // SAFETY: Caller guarantees `params.vm_id` is null or NUL-terminated UTF-16.
        let Ok(vm_id) = (unsafe { read_required_wide_string(params.vm_id) }) else {
            set_last_thread_error("params.vm_id is missing or invalid UTF-16");
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `params.openvmm_path` is null or NUL-terminated UTF-16.
        let Ok(openvmm_path) = (unsafe { read_required_wide_path(params.openvmm_path) }) else {
            set_last_thread_error("params.openvmm_path is missing or invalid");
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `params.firmware_path` is null or NUL-terminated UTF-16.
        let Ok(firmware_path) = (unsafe { read_required_wide_path(params.firmware_path) }) else {
            set_last_thread_error("params.firmware_path is missing or invalid");
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `params.log_directory` is null or NUL-terminated UTF-16.
        let Ok(log_directory) = (unsafe { read_required_wide_path(params.log_directory) }) else {
            set_last_thread_error("params.log_directory is missing or invalid");
            return win32::HR_INVALIDARG;
        };

        // SAFETY: Caller guarantees `params.disk_path` is null or NUL-terminated UTF-16.
        let Ok(disk_path) = (unsafe { read_optional_wide_path(params.disk_path) }) else {
            set_last_thread_error("params.disk_path exceeds maximum length");
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `params.com1_pipe_path` is null or NUL-terminated UTF-16.
        let Ok(com1_pipe_path) = (unsafe { read_optional_wide_path(params.com1_pipe_path) }) else {
            set_last_thread_error("params.com1_pipe_path exceeds maximum length");
            return win32::HR_INVALIDARG;
        };

        let worker_process_token = if params.worker_process_token.is_null() {
            None
        } else {
            // SAFETY: Caller guarantees `params.worker_process_token` is null
            // or a valid live Windows access token handle for the duration of
            // `create_worker`. We duplicate it immediately into an owned handle.
            match unsafe { win32::duplicate_raw_handle_owned(params.worker_process_token) } {
                Ok(tok) => Some(tok),
                Err(err) => {
                    set_last_thread_error(format!(
                        "failed to duplicate worker_process_token: {err}"
                    ));
                    return win32::hr_from_win32(err.raw_os_error().unwrap_or(87) as u32);
                }
            }
        };

        let on_guest_halt = params.on_guest_halt.map(|cb| {
            let ctx_addr = params.on_guest_halt_context as usize;
            Arc::new(move |state: VmState| {
                ffi_try_void(|| {
                    // SAFETY: Caller guarantees `on_guest_halt` is thread-safe
                    // and `ctx_addr` remains valid until `destroy_worker`
                    // returns (which cancels and joins `wait_vm_task` first).
                    unsafe {
                        cb(ctx_addr as *mut c_void, OpenVmmVmmsVmState::from(state));
                    }
                });
            }) as crate::config::GuestHaltCallback
        });

        let config = WorkerConfig {
            vm_id,
            openvmm_path,
            firmware_path,
            disk_path,
            com1_pipe_path,
            com1_pipe_mode,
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
            secure_boot_template,
            nics,
            worker_process_token,
            on_guest_halt,
        };

        if let Err(err) = config.validate() {
            set_last_thread_error(format!("{err:#}"));
            return win32::HR_INVALIDARG;
        }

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
            Err(err) => {
                set_last_thread_error(format!("{err:#}"));
                win32::hr_from_error(&err)
            }
        }
    })
}

/// # Safety
///
/// `worker` must be null or a pointer previously returned by `abi_create_worker`
/// that has not yet been destroyed and is no longer referenced by other threads.
unsafe extern "system" fn abi_destroy_worker(worker: *mut OpenVmmVmmsWorker) {
    ffi_try_void(|| {
        if worker.is_null() {
            return;
        }
        // SAFETY: `worker` was returned by `abi_create_worker` via `Box::into_raw`
        // and is destroyed at most once.
        unsafe {
            drop(Box::from_raw(worker.cast::<OpenVmmWorker>()));
        }
    });
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `process_handle` must be a valid writable pointer.
unsafe extern "system" fn abi_duplicate_process_handle(
    worker: *const OpenVmmVmmsWorker,
    process_handle: *mut HANDLE,
) -> HRESULT {
    ffi_try_hr(|| {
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
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `process_id` must be a valid writable pointer.
unsafe extern "system" fn abi_get_process_id(
    worker: *const OpenVmmVmmsWorker,
    process_id: *mut u32,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || process_id.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker` and `process_id` is writable.
        unsafe {
            *process_id = (*worker.cast::<OpenVmmWorker>()).process_id();
        }
        win32::HR_OK
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_start(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.start() {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_pause(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.pause() {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_resume(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.resume() {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_shutdown(worker: *mut OpenVmmVmmsWorker, force: u8) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.shutdown(force != 0) {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_guest_shutdown(
    worker: *mut OpenVmmVmmsWorker,
    operation: u32,
    force: u8,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        let Ok(op) = crate::config::GuestPowerOp::try_from(operation) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.guest_shutdown(op, force != 0) {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_power_off(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.power_off() {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and `state`
/// must be a valid writable pointer.
unsafe extern "system" fn abi_query_state(
    worker: *mut OpenVmmVmmsWorker,
    state: *mut OpenVmmVmmsVmState,
) -> HRESULT {
    ffi_try_hr(|| {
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
    })
}

/// # Safety
///
/// `worker` must be null (to read the calling thread's last creation/FFI error)
/// or a live handle returned by `abi_create_worker`. If `buffer` is non-null
/// and `buffer_chars > 0`, `buffer` must be writable for `buffer_chars` UTF-16
/// code units.
unsafe extern "system" fn abi_get_last_error_message(
    worker: *const OpenVmmVmmsWorker,
    buffer: *mut u16,
    buffer_chars: u32,
) -> u32 {
    ffi_try_u32(|| {
        let msg = if worker.is_null() {
            get_last_thread_error()
        } else {
            // SAFETY: `worker` is a live `OpenVmmWorker`.
            unsafe { (*worker.cast::<OpenVmmWorker>()).last_error() }
        };
        let encoded: Vec<u16> = msg.encode_utf16().collect();
        if buffer.is_null() || buffer_chars == 0 {
            return encoded.len().min(u32::MAX as usize) as u32;
        }

        let mut copy_len = encoded.len().min((buffer_chars - 1) as usize);
        // Never leave a dangling UTF-16 high surrogate at the truncation boundary.
        if copy_len > 0
            && copy_len < encoded.len()
            && (0xD800..=0xDBFF).contains(&encoded[copy_len - 1])
        {
            copy_len -= 1;
        }

        // SAFETY: `buffer` has space for at least `buffer_chars` `u16` elements
        // (`copy_len + 1 <= buffer_chars`).
        unsafe {
            ptr::copy_nonoverlapping(encoded.as_ptr(), buffer, copy_len);
            *buffer.add(copy_len) = 0;
        }
        copy_len as u32
    })
}

/// Reads a bounded optional NUL-terminated UTF-16 string into an `OsString`.
///
/// Returns `Ok(None)` when `ptr` is null or empty (`""`), and
/// `Err(HR_INVALIDARG)` if no NUL terminator is found within
/// [`MAX_WIDE_STRING_CHARS`].
///
/// # Safety
///
/// If non-null, `ptr` must point to a valid NUL-terminated UTF-16 string that
/// remains readable for the duration of the call.
unsafe fn read_optional_wide_os_string(ptr: *const u16) -> Result<Option<OsString>, HRESULT> {
    if ptr.is_null() {
        return Ok(None);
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
    if len == MAX_WIDE_STRING_CHARS {
        return Err(win32::HR_INVALIDARG);
    }
    if len == 0 {
        return Ok(None);
    }
    // SAFETY: `ptr` has `len` valid non-NUL UTF-16 code units.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    Ok(Some(OsString::from_wide(slice)))
}

/// # Safety
///
/// Same preconditions as [`read_optional_wide_os_string`].
unsafe fn read_required_wide_string(ptr: *const u16) -> Result<String, HRESULT> {
    // SAFETY: Forwarded to `read_optional_wide_os_string` under the same contract.
    match unsafe { read_optional_wide_os_string(ptr) }? {
        Some(s) => s.into_string().map_err(|_| win32::HR_INVALIDARG),
        None => Err(win32::HR_INVALIDARG),
    }
}

/// # Safety
///
/// Same preconditions as [`read_optional_wide_os_string`].
unsafe fn read_required_wide_path(ptr: *const u16) -> Result<PathBuf, HRESULT> {
    // SAFETY: Forwarded to `read_optional_wide_os_string` under the same contract.
    match unsafe { read_optional_wide_os_string(ptr) }? {
        Some(s) => Ok(PathBuf::from(s)),
        None => Err(win32::HR_INVALIDARG),
    }
}

/// # Safety
///
/// Same preconditions as [`read_optional_wide_os_string`].
unsafe fn read_optional_wide_path(ptr: *const u16) -> Result<Option<PathBuf>, HRESULT> {
    // SAFETY: Forwarded to `read_optional_wide_os_string` under the same contract.
    Ok(unsafe { read_optional_wide_os_string(ptr) }?.map(PathBuf::from))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::test_support::MockServerHarness;
    use std::ffi::OsStr;
    use std::mem::MaybeUninit;
    use std::mem::offset_of;

    fn wide(s: &str) -> Vec<u16> {
        win32::encode_wide_nul(OsStr::new(s))
    }

    #[test]
    fn abi_layout_matches_c_header_contract() {
        // Verify ABI binary layout invariants against `include/openvmm_vmms_abi.h`
        // for 64-bit Windows (x64 & arm64).
        assert_eq!(size_of::<OpenVmmVmmsVmState>(), 4);
        assert_eq!(align_of::<OpenVmmVmmsVmState>(), 4);
        assert_eq!(size_of::<OpenVmmVmmsGuestPowerOp>(), 4);
        assert_eq!(align_of::<OpenVmmVmmsGuestPowerOp>(), 4);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<OpenVmmVmmsNicConfig>(), 40);
            assert_eq!(align_of::<OpenVmmVmmsNicConfig>(), 8);
            assert_eq!(offset_of!(OpenVmmVmmsNicConfig, struct_size), 0);
            assert_eq!(offset_of!(OpenVmmVmmsNicConfig, nic_id), 8);
            assert_eq!(offset_of!(OpenVmmVmmsNicConfig, mac_address), 16);
            assert_eq!(offset_of!(OpenVmmVmmsNicConfig, switch_id), 24);
            assert_eq!(offset_of!(OpenVmmVmmsNicConfig, port_id), 32);

            assert_eq!(size_of::<OpenVmmVmmsCreateParams>(), 112);
            assert_eq!(align_of::<OpenVmmVmmsCreateParams>(), 8);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, struct_size), 0);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, vm_id), 8);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, openvmm_path), 16);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, firmware_path), 24);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, disk_path), 32);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, com1_pipe_path), 40);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, log_directory), 48);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, memory_mb), 56);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, processor_count), 64);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, secure_boot_enabled), 68);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, com1_pipe_mode), 69);
            assert_eq!(
                offset_of!(OpenVmmVmmsCreateParams, secure_boot_template),
                70
            );
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, reserved), 71);
            assert_eq!(
                offset_of!(OpenVmmVmmsCreateParams, worker_process_token),
                72
            );
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, on_guest_halt), 80);
            assert_eq!(
                offset_of!(OpenVmmVmmsCreateParams, on_guest_halt_context),
                88
            );
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, nics), 96);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, nic_count), 104);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, nic_reserved), 108);

            assert_eq!(size_of::<OpenVmmVmmsApiV1>(), 104);
            assert_eq!(align_of::<OpenVmmVmmsApiV1>(), 8);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, struct_size), 0);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, abi_version), 4);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, create_worker), 8);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, destroy_worker), 16);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, duplicate_process_handle), 24);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, get_process_id), 32);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, start), 40);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, pause), 48);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, resume), 56);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, shutdown), 64);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, power_off), 72);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, query_state), 80);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, get_last_error_message), 88);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, guest_shutdown), 96);
        }
    }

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

    #[test]
    fn abi_create_worker_validates_inputs_and_records_thread_error() {
        let mut out_worker: *mut OpenVmmVmmsWorker = ptr::null_mut();

        // SAFETY: Deliberately passing invalid/null parameters to verify FFI guards.
        unsafe {
            assert_eq!(
                abi_create_worker(ptr::null(), ptr::null_mut()),
                win32::HR_POINTER
            );
            assert_eq!(
                abi_create_worker(ptr::null(), &mut out_worker),
                win32::HR_POINTER
            );
            assert!(out_worker.is_null());

            let vm_id = wide("921FBD7E-0437-4136-A386-B25AC2F562FF");
            let openvmm = wide(r"C:\test\openvmm.exe");
            let fw = wide(r"C:\test\MSVM.fd");
            let log_dir = wide(r"C:\test\logs");

            // Non-zero reserved byte must be rejected.
            let bad_reserved = OpenVmmVmmsCreateParams {
                struct_size: size_of::<OpenVmmVmmsCreateParams>() as u32,
                vm_id: vm_id.as_ptr(),
                openvmm_path: openvmm.as_ptr(),
                firmware_path: fw.as_ptr(),
                disk_path: ptr::null(),
                com1_pipe_path: ptr::null(),
                log_directory: log_dir.as_ptr(),
                memory_mb: 1024,
                processor_count: 2,
                secure_boot_enabled: 0,
                com1_pipe_mode: 0,
                secure_boot_template: 0,
                reserved: [1],
                worker_process_token: ptr::null_mut(),
                on_guest_halt: None,
                on_guest_halt_context: ptr::null_mut(),
                nics: ptr::null(),
                nic_count: 0,
                nic_reserved: 0,
            };
            assert_eq!(
                abi_create_worker(&bad_reserved, &mut out_worker),
                win32::HR_INVALIDARG
            );
            let needed = abi_get_last_error_message(ptr::null(), ptr::null_mut(), 0);
            assert!(needed > 0);
            let mut buf = vec![0u16; (needed + 1) as usize];
            let written =
                abi_get_last_error_message(ptr::null(), buf.as_mut_ptr(), buf.len() as u32);
            assert_eq!(written, needed);
            let msg = String::from_utf16_lossy(&buf[..written as usize]);
            assert!(msg.contains("reserved"));

            // Out-of-range com1_pipe_mode must be rejected.
            let bad_mode = OpenVmmVmmsCreateParams {
                com1_pipe_mode: 3,
                reserved: [0],
                ..bad_reserved
            };
            assert_eq!(
                abi_create_worker(&bad_mode, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Out-of-range secure_boot_template must be rejected.
            let bad_sb = OpenVmmVmmsCreateParams {
                secure_boot_template: 3,
                reserved: [0],
                ..bad_reserved
            };
            assert_eq!(
                abi_create_worker(&bad_sb, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Non-zero nic_count with null nics pointer must be rejected.
            let bad_nics = OpenVmmVmmsCreateParams {
                nic_count: 1,
                reserved: [0],
                ..bad_reserved
            };
            assert_eq!(
                abi_create_worker(&bad_nics, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Path-traversal vm_id must be rejected.
            let bad_id = wide(r"..\escape");
            let bad_id_params = OpenVmmVmmsCreateParams {
                vm_id: bad_id.as_ptr(),
                reserved: [0],
                ..bad_reserved
            };
            assert_eq!(
                abi_create_worker(&bad_id_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Non-pipe com1_pipe_path must be rejected.
            let bad_pipe = wide(r"C:\Windows\win.ini");
            let bad_pipe_params = OpenVmmVmmsCreateParams {
                com1_pipe_path: bad_pipe.as_ptr(),
                reserved: [0],
                ..bad_reserved
            };
            assert_eq!(
                abi_create_worker(&bad_pipe_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Oversized optional disk_path must fail with E_INVALIDARG instead
            // of being silently dropped to None.
            let mut oversized = vec![b'a' as u16; MAX_WIDE_STRING_CHARS + 16];
            oversized.push(0);
            let oversized_params = OpenVmmVmmsCreateParams {
                disk_path: oversized.as_ptr(),
                reserved: [0],
                ..bad_reserved
            };
            assert_eq!(
                abi_create_worker(&oversized_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Larger-than-v1 struct_size must be rejected cleanly.
            let oversized_struct = OpenVmmVmmsCreateParams {
                struct_size: (size_of::<OpenVmmVmmsCreateParams>() as u32) + 8,
                reserved: [0],
                ..bad_reserved
            };
            assert_eq!(
                abi_create_worker(&oversized_struct, &mut out_worker),
                win32::HR_INVALIDARG
            );
        }
    }

    #[test]
    fn abi_null_worker_and_out_param_guards() {
        let mut handle: HANDLE = ptr::null_mut();
        let mut pid: u32 = 0;
        let mut state = OpenVmmVmmsVmState::Uninitialized;

        // SAFETY: Explicitly testing null-pointer validation across every ABI fn.
        unsafe {
            abi_destroy_worker(ptr::null_mut());
            assert_eq!(
                abi_duplicate_process_handle(ptr::null(), &mut handle),
                win32::HR_POINTER
            );
            assert_eq!(abi_get_process_id(ptr::null(), &mut pid), win32::HR_POINTER);
            assert_eq!(abi_start(ptr::null_mut()), win32::HR_POINTER);
            assert_eq!(abi_pause(ptr::null_mut()), win32::HR_POINTER);
            assert_eq!(abi_resume(ptr::null_mut()), win32::HR_POINTER);
            assert_eq!(abi_shutdown(ptr::null_mut(), 0), win32::HR_POINTER);
            assert_eq!(
                abi_guest_shutdown(ptr::null_mut(), OpenVmmVmmsGuestPowerOp::PowerOff as u32, 0),
                win32::HR_POINTER
            );
            assert_eq!(abi_power_off(ptr::null_mut()), win32::HR_POINTER);
            assert_eq!(
                abi_query_state(ptr::null_mut(), &mut state),
                win32::HR_POINTER
            );
        }
    }

    #[test]
    fn abi_get_last_error_message_sizing_and_surrogate_safe_truncation() {
        let mut harness = MockServerHarness::start(999, true);
        let worker = harness.worker.take().expect("worker");
        // "ab🦀c" encodes to 5 UTF-16 code units: ['a', 'b', high, low, 'c'].
        worker.set_last_error_for_test("ab🦀c");
        let raw = Box::into_raw(Box::new(worker)).cast::<OpenVmmVmmsWorker>();

        // SAFETY: `raw` is a live `OpenVmmWorker` boxed above and freed via `abi_destroy_worker`.
        unsafe {
            // Query required length without writing.
            assert_eq!(abi_get_last_error_message(raw, ptr::null_mut(), 0), 5);

            // Buffer of 4 code units leaves 3 chars + NUL, which would split the
            // surrogate pair at index 2; truncation must back off to 2 ("ab").
            let mut small = [0xFFFFu16; 4];
            let written = abi_get_last_error_message(raw, small.as_mut_ptr(), small.len() as u32);
            assert_eq!(written, 2);
            assert_eq!(small[2], 0);
            assert_eq!(
                String::from_utf16(&small[..written as usize]).unwrap(),
                "ab"
            );

            // Full buffer fits entire string cleanly.
            let mut full = [0u16; 6];
            let written = abi_get_last_error_message(raw, full.as_mut_ptr(), full.len() as u32);
            assert_eq!(written, 5);
            assert_eq!(full[5], 0);
            assert_eq!(
                String::from_utf16(&full[..written as usize]).unwrap(),
                "ab🦀c"
            );

            abi_destroy_worker(raw);
        }
        harness.shutdown_server();
    }

    #[test]
    fn ffi_try_catches_panics_and_returns_e_unexpected() {
        clear_last_thread_error();
        let hr = ffi_try_hr(|| {
            panic!("boom across ffi");
        });
        assert_eq!(hr, win32::HR_UNEXPECTED);
        assert!(get_last_thread_error().contains("boom across ffi"));
    }

    #[test]
    fn abi_full_lifecycle_roundtrip_against_mock_server() {
        let mut harness = MockServerHarness::start(7777, true);
        let worker = harness.worker.take().expect("worker");
        let raw = Box::into_raw(Box::new(worker)).cast::<OpenVmmVmmsWorker>();

        // SAFETY: `raw` is a live `OpenVmmWorker` boxed above and released via `abi_destroy_worker`.
        unsafe {
            let mut pid = 0;
            assert_eq!(abi_get_process_id(raw, &mut pid), win32::HR_OK);
            assert_eq!(pid, 7777);

            assert_eq!(abi_start(raw), win32::HR_OK);
            let mut state = OpenVmmVmmsVmState::Uninitialized;
            assert_eq!(abi_query_state(raw, &mut state), win32::HR_OK);
            assert_eq!(state, OpenVmmVmmsVmState::Running);

            assert_eq!(abi_pause(raw), win32::HR_OK);
            assert_eq!(abi_query_state(raw, &mut state), win32::HR_OK);
            assert_eq!(state, OpenVmmVmmsVmState::Paused);

            assert_eq!(abi_resume(raw), win32::HR_OK);
            // Out-of-range GuestPowerOp values must return E_INVALIDARG cleanly without UB.
            assert_eq!(abi_guest_shutdown(raw, 0, 0), win32::HR_INVALIDARG);
            assert_eq!(abi_guest_shutdown(raw, 99, 1), win32::HR_INVALIDARG);
            assert_eq!(
                abi_guest_shutdown(raw, OpenVmmVmmsGuestPowerOp::Reboot as u32, 1),
                win32::HR_OK
            );
            assert_eq!(abi_shutdown(raw, 0), win32::HR_OK);
            assert_eq!(abi_power_off(raw), win32::HR_OK);

            abi_destroy_worker(raw);
        }
        harness.shutdown_server();
    }
}
