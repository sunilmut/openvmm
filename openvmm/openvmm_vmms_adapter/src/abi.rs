// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Versioned C ABI exported by `openvmm_vmms_adapter.dll`.
//!
//! Layout and calling conventions in this module must stay binary-compatible
//! with `include/openvmm_vmms_abi.h` (and `OpenVmmVmmsAbi.h` in `os.2020`).

// UNSAFETY: Exports `#[unsafe(no_mangle)] extern "system"` FFI entry points and
// dereferences caller-supplied C pointers after explicit null/size validation.
#![expect(unsafe_code)]

use crate::config::HostLaunchParams;
use crate::config::KvpPool;
use crate::config::WorkerConfig;
use crate::hcs_schema::MAX_HCS_JSON_BYTES;
use crate::win32;
use crate::worker::FormattedKvpIpInfo;
use crate::worker::HeartbeatAppState;
use crate::worker::HeartbeatStatus;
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
    /// Guest-halt callback only: the guest rebooted and the VM was reset in
    /// place and is running again. Never returned by `queryState`.
    GuestReset = 4,
}

impl From<VmState> for OpenVmmVmmsVmState {
    fn from(state: VmState) -> Self {
        match state {
            VmState::Uninitialized => Self::Uninitialized,
            VmState::Paused => Self::Paused,
            VmState::Running => Self::Running,
            VmState::Halted => Self::Halted,
            VmState::GuestReset => Self::GuestReset,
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

/// Operational status reported by the Hyper-V Heartbeat IC.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmVmmsHeartbeatStatus {
    /// VMBus channel is disconnected or not yet negotiated.
    Disconnected = 0,
    /// Negotiated, awaiting initial guest heartbeat reply.
    NoContact = 1,
    /// Guest is actively responding to heartbeats.
    Ok = 2,
    /// Guest stopped responding after previously succeeding.
    LostCommunication = 3,
}

impl From<HeartbeatStatus> for OpenVmmVmmsHeartbeatStatus {
    fn from(s: HeartbeatStatus) -> Self {
        match s {
            HeartbeatStatus::Disconnected => Self::Disconnected,
            HeartbeatStatus::NoContact => Self::NoContact,
            HeartbeatStatus::Ok => Self::Ok,
            HeartbeatStatus::LostCommunication => Self::LostCommunication,
        }
    }
}

/// Guest application health state reported by Heartbeat IC v3.1+.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmVmmsHeartbeatAppState {
    /// Application health unknown or protocol < v3.1.
    Unknown = 0,
    /// Guest applications healthy.
    Healthy = 1,
    /// Guest reported critical application health failure.
    Critical = 2,
}

impl From<HeartbeatAppState> for OpenVmmVmmsHeartbeatAppState {
    fn from(s: HeartbeatAppState) -> Self {
        match s {
            HeartbeatAppState::Unknown => Self::Unknown,
            HeartbeatAppState::Healthy => Self::Healthy,
            HeartbeatAppState::Critical => Self::Critical,
        }
    }
}

/// Fixed-size inline UTF-16 guest IP configuration structure matching
/// `OpenVmmVmmsKvpIpInfo` in `include/openvmm_vmms_abi.h`.
#[repr(C)]
pub struct OpenVmmVmmsKvpIpInfo {
    /// Must equal `size_of::<OpenVmmVmmsKvpIpInfo>() as u32`.
    pub struct_size: u32,
    /// Address family bitmap (`0=None, 1=IPv4, 2=IPv6, 3=IPv4v6`).
    pub address_family: u8,
    /// Non-zero when DHCP is enabled.
    pub dhcp_enabled: u8,
    /// Number of valid entries in `origins` (`0..=128`).
    pub origin_count: u16,
    /// Flattened IPv4 + IPv6 address origins (`0=Unknown, 1=Other, 2=Static`).
    pub origins: [u16; 128],
    /// Semicolon-delimited NUL-terminated UTF-16 IP addresses.
    pub ip_addresses: [u16; 1024],
    /// Semicolon-delimited NUL-terminated UTF-16 subnets / prefix lengths.
    pub subnets: [u16; 1024],
    /// Semicolon-delimited NUL-terminated UTF-16 default gateways.
    pub gateways: [u16; 512],
    /// Semicolon-delimited NUL-terminated UTF-16 DNS servers.
    pub dns_servers: [u16; 1024],
}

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
    /// Required UTF-16 NUL-terminated directory for sockets and logs.
    pub log_directory: *const u16,
    /// Required UTF-8 Windows HCS `Schema::ComputeSystem` JSON buffer.
    pub vm_config_json: *const u8,
    /// Byte length of `vm_config_json` (must be `1..=MAX_HCS_JSON_BYTES`).
    pub vm_config_json_bytes: u32,
    /// COM1 named-pipe connection mode (`0` = Auto, `1` = ServerOnly,
    /// `2` = ClientOnly).
    pub com1_pipe_mode: u8,
    /// Reserved padding bytes; must be zero.
    pub reserved: [u8; 3],
    /// Optional Windows access token (e.g., Hyper-V's per-VM
    /// `NT VIRTUAL MACHINE\<VM-GUID>` `WpToken`) used to launch `openvmm.exe`
    /// via `CreateProcessAsUserW`. When null, inherits the caller's token.
    pub worker_process_token: HANDLE,
    /// Optional callback invoked when `WaitVM` observes a guest-initiated halt.
    /// Guaranteed never to run after `destroy_worker` returns.
    pub on_guest_halt: Option<OpenVmmVmmsOnGuestHaltFn>,
    /// Opaque caller context pointer passed to `on_guest_halt`.
    pub on_guest_halt_context: *mut c_void,
    /// Optional UTF-16 NUL-terminated directory containing a saved OpenVMM
    /// snapshot (`manifest.json`, `state.bin`, `memory.bin`). When non-null,
    /// `create_worker` restores the VM paused via `RestoreVM`.
    pub restore_directory: *const u16,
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
    /// Performs an in-place hard reset (`ResetVM`) of the VM.
    pub reset: unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker) -> HRESULT,
    /// Captures guest memory and device state to `destination_directory`
    /// (`SaveVM`) and tears down the VM so the snapshot is persisted cleanly.
    pub save: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        destination_directory: *const u16,
    ) -> HRESULT,
    /// Queries the live Hyper-V Heartbeat Integration Component status.
    pub get_heartbeat_status: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        status: *mut OpenVmmVmmsHeartbeatStatus,
        app_state: *mut OpenVmmVmmsHeartbeatAppState,
    ) -> HRESULT,
    /// Queries whether the guest Hyper-V KVP Integration Component is connected.
    pub get_kvp_status:
        unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker, connected: *mut u8) -> HRESULT,
    /// Enumerates a single guest KVP entry at `(pool, index)`.
    pub kvp_enumerate: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        pool: u32,
        index: u32,
        key_buffer: *mut u16,
        key_buffer_chars: u32,
        value_buffer: *mut u16,
        value_buffer_chars: u32,
    ) -> HRESULT,
    /// Sets a string key/value pair in a guest KVP pool.
    pub kvp_set: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        pool: u32,
        key: *const u16,
        value: *const u16,
    ) -> HRESULT,
    /// Deletes a key from a guest KVP pool.
    pub kvp_delete: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        pool: u32,
        key: *const u16,
    ) -> HRESULT,
    /// Queries guest network adapter IP configuration via KVP IC v5.
    pub kvp_get_ip_info: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        mac_address: *const u16,
        out_info: *mut OpenVmmVmmsKvpIpInfo,
    ) -> HRESULT,
    /// Configures guest network adapter IP settings via KVP IC v5.
    pub kvp_set_ip_info: unsafe extern "system" fn(
        worker: *mut OpenVmmVmmsWorker,
        adapter_id: *const u16,
        info: *const OpenVmmVmmsKvpIpInfo,
    ) -> HRESULT,
    /// Queries whether the guest Hyper-V Shutdown Integration Component is
    /// connected (channel open and version negotiated).
    pub get_shutdown_ic_status:
        unsafe extern "system" fn(worker: *mut OpenVmmVmmsWorker, connected: *mut u8) -> HRESULT,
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
            reset: abi_reset,
            save: abi_save,
            get_heartbeat_status: abi_get_heartbeat_status,
            get_kvp_status: abi_get_kvp_status,
            kvp_enumerate: abi_kvp_enumerate,
            kvp_set: abi_kvp_set,
            kvp_delete: abi_kvp_delete,
            kvp_get_ip_info: abi_kvp_get_ip_info,
            kvp_set_ip_info: abi_kvp_set_ip_info,
            get_shutdown_ic_status: abi_get_shutdown_ic_status,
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
        if params.reserved != [0; 3] {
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
        if params.vm_config_json.is_null()
            || params.vm_config_json_bytes == 0
            || (params.vm_config_json_bytes as usize) > MAX_HCS_JSON_BYTES
        {
            set_last_thread_error(
                "params.vm_config_json must be non-null with byte length in 1..=4MiB",
            );
            return win32::HR_INVALIDARG;
        }
        // SAFETY: Caller guarantees `params.vm_config_json` points to
        // `params.vm_config_json_bytes` readable UTF-8 bytes for this call.
        let vm_config_json = unsafe {
            std::slice::from_raw_parts(params.vm_config_json, params.vm_config_json_bytes as usize)
        };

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

        // SAFETY: Caller guarantees `params.restore_directory` is null or NUL-terminated UTF-16.
        let Ok(restore_from_dir) =
            (unsafe { read_optional_wide_os_string(params.restore_directory) })
                .map(|opt| opt.map(PathBuf::from))
        else {
            set_last_thread_error("params.restore_directory is invalid UTF-16");
            return win32::HR_INVALIDARG;
        };

        let host = HostLaunchParams {
            vm_id,
            openvmm_path,
            firmware_path,
            log_directory,
            com1_pipe_mode,
            worker_process_token,
            on_guest_halt,
            restore_from_dir,
        };

        let config = match WorkerConfig::from_hcs_json(host, vm_config_json) {
            Ok(cfg) => cfg,
            Err(err) => {
                set_last_thread_error(format!("{err:#}"));
                return win32::HR_INVALIDARG;
            }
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
unsafe extern "system" fn abi_reset(worker: *mut OpenVmmVmmsWorker) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.reset() {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `destination_directory` must be a NUL-terminated UTF-16 path string.
unsafe extern "system" fn abi_save(
    worker: *mut OpenVmmVmmsWorker,
    destination_directory: *const u16,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || destination_directory.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: Caller guarantees `destination_directory` is NUL-terminated UTF-16.
        let Ok(dest) = (unsafe { read_required_wide_path(destination_directory) }) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: `worker` is a live `OpenVmmWorker` created by `abi_create_worker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.save(dest) {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`; `status` and
/// `app_state` must be valid writable pointers.
unsafe extern "system" fn abi_get_heartbeat_status(
    worker: *mut OpenVmmVmmsWorker,
    status: *mut OpenVmmVmmsHeartbeatStatus,
    app_state: *mut OpenVmmVmmsHeartbeatAppState,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || status.is_null() || app_state.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.get_heartbeat_status() {
            Ok(info) => {
                // SAFETY: `status` and `app_state` are non-null and writable.
                unsafe {
                    *status = OpenVmmVmmsHeartbeatStatus::from(info.status);
                    *app_state = OpenVmmVmmsHeartbeatAppState::from(info.app_state);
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
/// `connected` must be a valid writable pointer.
unsafe extern "system" fn abi_get_kvp_status(
    worker: *mut OpenVmmVmmsWorker,
    connected: *mut u8,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || connected.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.get_kvp_status() {
            Ok(is_connected) => {
                // SAFETY: `connected` is non-null and writable.
                unsafe {
                    *connected = u8::from(is_connected);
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
/// `connected` must be a valid writable pointer.
unsafe extern "system" fn abi_get_shutdown_ic_status(
    worker: *mut OpenVmmVmmsWorker,
    connected: *mut u8,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || connected.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.get_shutdown_ic_status() {
            Ok(is_connected) => {
                // SAFETY: `connected` is non-null and writable.
                unsafe {
                    *connected = u8::from(is_connected);
                }
                win32::HR_OK
            }
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be live; `key_buffer` and `value_buffer` must be writable for
/// `key_buffer_chars` and `value_buffer_chars` UTF-16 code units respectively.
unsafe extern "system" fn abi_kvp_enumerate(
    worker: *mut OpenVmmVmmsWorker,
    pool: u32,
    index: u32,
    key_buffer: *mut u16,
    key_buffer_chars: u32,
    value_buffer: *mut u16,
    value_buffer_chars: u32,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || key_buffer.is_null() || value_buffer.is_null() {
            return win32::HR_POINTER;
        }
        if key_buffer_chars == 0 || value_buffer_chars == 0 {
            return win32::HR_INVALIDARG;
        }
        let Ok(pool) = KvpPool::try_from(pool) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.kvp_enumerate(pool, index) {
            Ok(Some((key, value))) => {
                // SAFETY: Caller guarantees both output buffers are writable for their lengths.
                let key_slice = unsafe {
                    std::slice::from_raw_parts_mut(key_buffer, key_buffer_chars as usize)
                };
                // SAFETY: Caller guarantees `value_buffer` is writable for `value_buffer_chars`.
                let val_slice = unsafe {
                    std::slice::from_raw_parts_mut(value_buffer, value_buffer_chars as usize)
                };
                if !write_utf16_nul(key_slice, &key) || !write_utf16_nul(val_slice, &value) {
                    return win32::hr_from_win32(122); // ERROR_INSUFFICIENT_BUFFER
                }
                win32::HR_OK
            }
            Ok(None) => win32::hr_from_win32(259), // ERROR_NO_MORE_ITEMS
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be live; `key` and `value` must be NUL-terminated UTF-16 strings.
unsafe extern "system" fn abi_kvp_set(
    worker: *mut OpenVmmVmmsWorker,
    pool: u32,
    key: *const u16,
    value: *const u16,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || key.is_null() || value.is_null() {
            return win32::HR_POINTER;
        }
        let Ok(pool) = KvpPool::try_from(pool) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `key` and `value` are NUL-terminated UTF-16.
        let Ok(key) = (unsafe { read_required_wide_string(key) }) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `value` is a NUL-terminated UTF-16 string.
        let value = unsafe { read_optional_wide_os_string(value) };
        let Ok(value) = value.and_then(|opt| match opt {
            Some(s) => s.into_string().map_err(|_| win32::HR_INVALIDARG),
            None => Ok(String::new()),
        }) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.kvp_set(pool, key, value) {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be live; `key` must be a NUL-terminated UTF-16 string.
unsafe extern "system" fn abi_kvp_delete(
    worker: *mut OpenVmmVmmsWorker,
    pool: u32,
    key: *const u16,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || key.is_null() {
            return win32::HR_POINTER;
        }
        let Ok(pool) = KvpPool::try_from(pool) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `key` is NUL-terminated UTF-16.
        let Ok(key) = (unsafe { read_required_wide_string(key) }) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.kvp_delete(pool, key) {
            Ok(()) => win32::HR_OK,
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be live, `mac_address` must be NUL-terminated UTF-16, and
/// `out_info` must point to a writable [`OpenVmmVmmsKvpIpInfo`] with valid
/// `struct_size`.
unsafe extern "system" fn abi_kvp_get_ip_info(
    worker: *mut OpenVmmVmmsWorker,
    mac_address: *const u16,
    out_info: *mut OpenVmmVmmsKvpIpInfo,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || mac_address.is_null() || out_info.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `out_info` is non-null; validate `struct_size` before writing.
        let out = unsafe { &mut *out_info };
        let expected_size = size_of::<OpenVmmVmmsKvpIpInfo>() as u32;
        if out.struct_size != expected_size {
            return win32::HR_INVALIDARG;
        }
        // SAFETY: Caller guarantees `mac_address` is NUL-terminated UTF-16.
        let Ok(mac) = (unsafe { read_required_wide_string(mac_address) }) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.kvp_get_ip_info(mac) {
            Ok(info) => {
                out.address_family = info.address_family;
                out.dhcp_enabled = u8::from(info.dhcp_enabled);
                let count = info.origins.len().min(out.origins.len());
                out.origin_count = count as u16;
                out.origins.fill(0);
                out.origins[..count].copy_from_slice(&info.origins[..count]);
                if !write_utf16_nul(&mut out.ip_addresses, &info.ip_addresses)
                    || !write_utf16_nul(&mut out.subnets, &info.subnets)
                    || !write_utf16_nul(&mut out.gateways, &info.gateways)
                    || !write_utf16_nul(&mut out.dns_servers, &info.dns_servers)
                {
                    return win32::hr_from_win32(122); // ERROR_INSUFFICIENT_BUFFER
                }
                win32::HR_OK
            }
            Err(err) => win32::hr_from_error(&err),
        }
    })
}

/// # Safety
///
/// `worker` must be live, `adapter_id` must be NUL-terminated UTF-16, and
/// `info` must point to a readable [`OpenVmmVmmsKvpIpInfo`] with valid
/// `struct_size`.
unsafe extern "system" fn abi_kvp_set_ip_info(
    worker: *mut OpenVmmVmmsWorker,
    adapter_id: *const u16,
    info: *const OpenVmmVmmsKvpIpInfo,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() || adapter_id.is_null() || info.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `info` is non-null; validate `struct_size`.
        let info = unsafe { &*info };
        if info.struct_size != size_of::<OpenVmmVmmsKvpIpInfo>() as u32 {
            return win32::HR_INVALIDARG;
        }
        // SAFETY: Caller guarantees `adapter_id` is NUL-terminated UTF-16.
        let Ok(adapter_id) = (unsafe { read_required_wide_string(adapter_id) }) else {
            return win32::HR_INVALIDARG;
        };
        let Ok(ip_addresses) = read_fixed_wide_string(&info.ip_addresses) else {
            return win32::HR_INVALIDARG;
        };
        let Ok(subnets) = read_fixed_wide_string(&info.subnets) else {
            return win32::HR_INVALIDARG;
        };
        let Ok(gateways) = read_fixed_wide_string(&info.gateways) else {
            return win32::HR_INVALIDARG;
        };
        let Ok(dns_servers) = read_fixed_wide_string(&info.dns_servers) else {
            return win32::HR_INVALIDARG;
        };
        let formatted = FormattedKvpIpInfo {
            address_family: info.address_family,
            dhcp_enabled: info.dhcp_enabled != 0,
            origins: Vec::new(),
            ip_addresses,
            subnets,
            gateways,
            dns_servers,
        };
        // SAFETY: `worker` is a live `OpenVmmWorker`.
        let worker = unsafe { &*worker.cast::<OpenVmmWorker>() };
        match worker.kvp_set_ip_info(adapter_id, formatted) {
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

/// Encodes `s` into `dest` as a NUL-terminated UTF-16 string. Returns `false`
/// if `dest` is too small to fit the string plus its NUL terminator.
fn write_utf16_nul(dest: &mut [u16], s: &str) -> bool {
    let encoded: Vec<u16> = s.encode_utf16().collect();
    if encoded.len() + 1 > dest.len() {
        return false;
    }
    dest[..encoded.len()].copy_from_slice(&encoded);
    dest[encoded.len()] = 0;
    true
}

/// Reads a NUL-terminated UTF-16 string from a fixed-size inline array.
fn read_fixed_wide_string(buf: &[u16]) -> Result<String, HRESULT> {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..len]).map_err(|_| win32::HR_INVALIDARG)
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
            assert_eq!(size_of::<OpenVmmVmmsCreateParams>(), 88);
            assert_eq!(align_of::<OpenVmmVmmsCreateParams>(), 8);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, struct_size), 0);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, vm_id), 8);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, openvmm_path), 16);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, firmware_path), 24);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, log_directory), 32);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, vm_config_json), 40);
            assert_eq!(
                offset_of!(OpenVmmVmmsCreateParams, vm_config_json_bytes),
                48
            );
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, com1_pipe_mode), 52);
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, reserved), 53);
            assert_eq!(
                offset_of!(OpenVmmVmmsCreateParams, worker_process_token),
                56
            );
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, on_guest_halt), 64);
            assert_eq!(
                offset_of!(OpenVmmVmmsCreateParams, on_guest_halt_context),
                72
            );
            assert_eq!(offset_of!(OpenVmmVmmsCreateParams, restore_directory), 80);

            assert_eq!(size_of::<OpenVmmVmmsApiV1>(), 184);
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
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, reset), 104);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, save), 112);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, get_heartbeat_status), 120);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, get_kvp_status), 128);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, kvp_enumerate), 136);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, kvp_set), 144);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, kvp_delete), 152);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, kvp_get_ip_info), 160);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, kvp_set_ip_info), 168);
            assert_eq!(offset_of!(OpenVmmVmmsApiV1, get_shutdown_ic_status), 176);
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
            let valid_json =
                br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"ComputeTopology":{"Memory":{"SizeInMB":1024},"Processor":{"Count":2}}}}"#;

            let base_params = OpenVmmVmmsCreateParams {
                struct_size: size_of::<OpenVmmVmmsCreateParams>() as u32,
                vm_id: vm_id.as_ptr(),
                openvmm_path: openvmm.as_ptr(),
                firmware_path: fw.as_ptr(),
                log_directory: log_dir.as_ptr(),
                vm_config_json: valid_json.as_ptr(),
                vm_config_json_bytes: valid_json.len() as u32,
                com1_pipe_mode: 0,
                reserved: [0; 3],
                worker_process_token: ptr::null_mut(),
                on_guest_halt: None,
                on_guest_halt_context: ptr::null_mut(),
                restore_directory: ptr::null(),
            };

            // Non-zero reserved byte must be rejected.
            let bad_reserved = OpenVmmVmmsCreateParams {
                reserved: [1, 0, 0],
                ..base_params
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
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_mode, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Null or empty vm_config_json must be rejected.
            let null_json = OpenVmmVmmsCreateParams {
                vm_config_json: ptr::null(),
                vm_config_json_bytes: 0,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&null_json, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Malformed JSON must fail with E_INVALIDARG and record a thread error.
            let bad_json = b"{not valid json";
            let bad_json_params = OpenVmmVmmsCreateParams {
                vm_config_json: bad_json.as_ptr(),
                vm_config_json_bytes: bad_json.len() as u32,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_json_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Oversized vm_config_json_bytes must be rejected before dereferencing.
            let huge_json = OpenVmmVmmsCreateParams {
                vm_config_json_bytes: (MAX_HCS_JSON_BYTES as u32) + 1,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&huge_json, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Path-traversal vm_id must be rejected.
            let bad_id = wide(r"..\escape");
            let bad_id_params = OpenVmmVmmsCreateParams {
                vm_id: bad_id.as_ptr(),
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_id_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Non-pipe com1_pipe_path inside HCS JSON must be rejected.
            let bad_pipe_json = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"Devices":{"ComPorts":{"0":{"NamedPipe":"C:\\Windows\\win.ini"}}}}}"#;
            let bad_pipe_params = OpenVmmVmmsCreateParams {
                vm_config_json: bad_pipe_json.as_ptr(),
                vm_config_json_bytes: bad_pipe_json.len() as u32,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_pipe_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Larger-than-v1 struct_size must be rejected cleanly.
            let oversized_struct = OpenVmmVmmsCreateParams {
                struct_size: (size_of::<OpenVmmVmmsCreateParams>() as u32) + 8,
                ..base_params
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
