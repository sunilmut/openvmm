// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Versioned C ABI exported by `openvmm_hyperv_adapter.dll`.
//!
//! Layout and calling conventions in this module must stay binary-compatible
//! with `include/openvmm_hyperv_abi.h` (and `OpenVmmHyperVAbi.h` in `os.2020`).

// UNSAFETY: Exports `#[unsafe(no_mangle)] extern "system"` FFI entry points and
// dereferences caller-supplied C pointers after explicit null/size validation.
#![expect(unsafe_code)]

use crate::config::GuestPowerOp;
use crate::config::HostLaunchParams;
use crate::config::KvpPool;
use crate::config::WorkerConfig;
use crate::hcs_schema::MAX_HCS_JSON_BYTES;
use crate::runtime;
use crate::runtime::QuiesceError;
use crate::runtime::spawn_detached;
use crate::win32;
use crate::worker::FormattedKvpIpInfo;
use crate::worker::HeartbeatAppState;
use crate::worker::HeartbeatStatus;
use crate::worker::IcStatus;
use crate::worker::OpError;
use crate::worker::OpenVmmWorker;
use crate::worker::VmState;
use crate::worker::WorkerEvent;
use crate::worker::WorkerEventCallback;
use crate::worker::WorkerEventKind;
use crate::worker::WorkerOp;
use futures::StreamExt as _;
use std::any::Any;
use std::cell::RefCell;
use std::ffi::OsString;
use std::ffi::c_void;
use std::future::Future;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::FromRawHandle as _;
use std::os::windows::io::OwnedHandle;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::Win32::Foundation::ERROR_BUSY;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::RPC_E_WRONG_THREAD;
use windows_sys::core::HRESULT;

/// Version of the `OpenVmmHyperVApiV1` ABI contract.
pub const OPENVMM_HYPERV_ABI_VERSION: u32 = 1;

/// Maximum UTF-16 code units scanned when reading a caller-supplied string.
const MAX_WIDE_STRING_CHARS: usize = 32_768;

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_MORE_ITEMS: u32 = 259;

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
            tracing::error!(target: "openvmm_hyperv_adapter", "{msg}");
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
        tracing::error!(target: "openvmm_hyperv_adapter", "{msg}");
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
            tracing::error!(target: "openvmm_hyperv_adapter", "{msg}");
            set_last_thread_error(msg);
            0
        }
    }
}

/// Opaque handle representing a Rust `OpenVmmWorker` instance across FFI.
#[repr(C)]
pub struct OpenVmmHyperVWorker {
    _private: [u8; 0],
}

/// VM state values returned across the C ABI.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmHyperVVmState {
    /// VM has not yet been created or has been torn down.
    Uninitialized = 0,
    /// VM is paused.
    Paused = 1,
    /// VM is running.
    Running = 2,
    /// VM is halted.
    Halted = 3,
}

impl From<VmState> for OpenVmmHyperVVmState {
    fn from(state: VmState) -> Self {
        match state {
            VmState::Uninitialized => Self::Uninitialized,
            VmState::Paused => Self::Paused,
            VmState::Running => Self::Running,
            VmState::Halted => Self::Halted,
        }
    }
}

/// Guest power operation invoked via [`OpenVmmHyperVApiV1::guest_shutdown`].
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmHyperVGuestPowerOp {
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
pub enum OpenVmmHyperVHeartbeatStatus {
    /// VMBus channel is disconnected or not yet negotiated.
    Disconnected = 0,
    /// Negotiated, awaiting initial guest heartbeat reply.
    NoContact = 1,
    /// Guest is actively responding to heartbeats.
    Ok = 2,
    /// Guest stopped responding after previously succeeding.
    LostCommunication = 3,
}

impl From<HeartbeatStatus> for OpenVmmHyperVHeartbeatStatus {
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
pub enum OpenVmmHyperVHeartbeatAppState {
    /// Application health unknown or protocol < v3.1.
    Unknown = 0,
    /// Guest applications healthy.
    Healthy = 1,
    /// Guest reported critical application health failure.
    Critical = 2,
}

impl From<HeartbeatAppState> for OpenVmmHyperVHeartbeatAppState {
    fn from(s: HeartbeatAppState) -> Self {
        match s {
            HeartbeatAppState::Unknown => Self::Unknown,
            HeartbeatAppState::Healthy => Self::Healthy,
            HeartbeatAppState::Critical => Self::Critical,
        }
    }
}

/// Fixed-size inline UTF-16 guest IP configuration structure matching
/// `OpenVmmHyperVKvpIpInfo` in `include/openvmm_hyperv_abi.h`.
#[repr(C)]
pub struct OpenVmmHyperVKvpIpInfo {
    /// Must equal `size_of::<OpenVmmHyperVKvpIpInfo>() as u32`.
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

/// Kind of an unsolicited worker event.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmHyperVEventKind {
    /// The guest halted on its own, outside a host-requested stop.
    GuestHalted = 1,
    /// The `openvmm.exe` worker process exited.
    WorkerExited = 2,
    /// The guest rebooted; the VM was reset in place and keeps running.
    GuestReset = 3,
}

/// Unsolicited worker event passed to [`OpenVmmHyperVOnEventFn`].
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct OpenVmmHyperVEvent {
    /// `size_of::<OpenVmmHyperVEvent>() as u32`.
    pub struct_size: u32,
    /// An [`OpenVmmHyperVEventKind`] discriminant.
    pub kind: u32,
    /// Position in the worker's ordering of completions and events.
    pub sequence: u64,
    /// Process exit code for `WorkerExited` when `has_exit_code != 0`.
    pub exit_code: u32,
    /// Non-zero when `exit_code` is valid.
    pub has_exit_code: u8,
    /// Reserved; zero.
    pub reserved: [u8; 3],
}

/// Callback for unsolicited worker events (guest halt, worker exit).
///
/// Runs on the adapter's runtime thread. `event` is valid only for the
/// duration of the call. Implementations must be thread-safe and
/// non-blocking, and must not call `quiesce` or unload the adapter. Never runs
/// after the worker's `destroy_worker` completion has been invoked.
pub type OpenVmmHyperVOnEventFn =
    unsafe extern "system" fn(context: *mut c_void, event: *const OpenVmmHyperVEvent);

/// Completion callback for an accepted asynchronous operation. Invoked exactly
/// once per accepted call.
///
/// `sequence` orders the completion against other completions and events of
/// the same worker (zero on failure). `error_message` is null on success, or a
/// NUL-terminated UTF-16 message valid only for the duration of the call. The
/// same threading rules as [`OpenVmmHyperVOnEventFn`] apply.
pub type OpenVmmHyperVOnCompleteFn = unsafe extern "system" fn(
    context: *mut c_void,
    operation_id: u64,
    result: HRESULT,
    sequence: u64,
    error_message: *const u16,
);

/// Completion callback for [`OpenVmmHyperVApiV1::query_state`]. Invoked exactly
/// once per accepted call; `state` is valid only when `result` succeeds.
pub type OpenVmmHyperVOnStateFn = unsafe extern "system" fn(
    context: *mut c_void,
    result: HRESULT,
    state: OpenVmmHyperVVmState,
    error_message: *const u16,
);

/// Completion callback for asynchronous calls that return only a result.
/// Invoked exactly once per accepted call; `error_message` follows the
/// [`OpenVmmHyperVOnCompleteFn`] rules.
pub type OpenVmmHyperVOnResultFn =
    unsafe extern "system" fn(context: *mut c_void, result: HRESULT, error_message: *const u16);

/// Completion callback for [`OpenVmmHyperVApiV1::kvp_enumerate`]. Invoked
/// exactly once per accepted call. `key` and `value` are NUL-terminated UTF-16
/// strings valid only for the duration of the call, and non-null only when
/// `result` succeeds. Past the last entry, `result` is
/// `HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS)`.
pub type OpenVmmHyperVOnKvpItemFn = unsafe extern "system" fn(
    context: *mut c_void,
    result: HRESULT,
    key: *const u16,
    value: *const u16,
    error_message: *const u16,
);

/// Completion callback for [`OpenVmmHyperVApiV1::kvp_get_ip_info`]. Invoked
/// exactly once per accepted call. `info` is valid only for the duration of
/// the call, and non-null only when `result` succeeds.
pub type OpenVmmHyperVOnKvpIpInfoFn = unsafe extern "system" fn(
    context: *mut c_void,
    result: HRESULT,
    info: *const OpenVmmHyperVKvpIpInfo,
    error_message: *const u16,
);

/// Parameters passed to [`OpenVmmHyperVApiV1::create_worker`].
#[repr(C)]
pub struct OpenVmmHyperVCreateParams {
    /// Must equal `size_of::<OpenVmmHyperVCreateParams>() as u32`.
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
    /// Optional callback for unsolicited worker events.
    pub on_event: Option<OpenVmmHyperVOnEventFn>,
    /// Opaque caller context pointer passed to `on_event`.
    pub on_event_context: *mut c_void,
    /// Optional UTF-16 NUL-terminated directory containing a saved OpenVMM
    /// snapshot (`manifest.json`, `state.bin`, `memory.bin`). When non-null,
    /// `initialize` restores the VM paused via `RestoreVM` instead of creating
    /// it.
    pub restore_directory: *const u16,
}

/// Function table returned by [`OpenVmmHyperVGetApi`] for ABI version 1.
///
/// Asynchronous functions follow one contract: a call that fails returns an
/// error and never invokes its callback; a call that succeeds invokes its
/// callback exactly once, on the adapter's runtime thread, possibly before the
/// call returns to the caller.
#[repr(C)]
pub struct OpenVmmHyperVApiV1 {
    /// Must equal `size_of::<OpenVmmHyperVApiV1>() as u32`.
    pub struct_size: u32,
    /// Populated with [`OPENVMM_HYPERV_ABI_VERSION`].
    pub abi_version: u32,
    /// Spawns `openvmm.exe` and returns the worker handle. Does not wait for
    /// the VM; call `initialize` next.
    pub create_worker: unsafe extern "system" fn(
        params: *const OpenVmmHyperVCreateParams,
        worker: *mut *mut OpenVmmHyperVWorker,
    ) -> HRESULT,
    /// Connects to `openvmm.exe` and creates the VM paused (async).
    pub initialize: OpenVmmHyperVOpFn,
    /// Destroys the worker (async). The handle is invalid once the call
    /// returns. The completion runs after every other callback for this
    /// worker, and no callback for it runs afterwards.
    pub destroy_worker: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Duplicates the worker's OS process handle into the calling process.
    pub duplicate_process_handle: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        process_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Duplicates the worker's job object handle into the calling process.
    /// The job kills `openvmm.exe` when its last handle closes.
    pub duplicate_job_handle: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        job_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Returns the OS process identifier of the worker's `openvmm.exe` child.
    pub get_process_id: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        process_id: *mut u32,
    ) -> HRESULT,
    /// Transitions the initialized VM to the running state (async).
    pub start: OpenVmmHyperVOpFn,
    /// Pauses the running VM (async).
    pub pause: OpenVmmHyperVOpFn,
    /// Resumes the paused VM (async).
    pub resume: OpenVmmHyperVOpFn,
    /// Requests ACPI shutdown and waits for the guest to halt, or tears the VM
    /// down when `force != 0` (async).
    pub shutdown: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        force: u8,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
        operation_id: *mut u64,
    ) -> HRESULT,
    /// Invokes the Hyper-V Shutdown Integration Component for guest power-off,
    /// reboot, or hibernate without tearing down the worker (async).
    /// `operation` is an [`OpenVmmHyperVGuestPowerOp`] discriminant.
    pub guest_shutdown: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        operation: u32,
        force: u8,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
        operation_id: *mut u64,
    ) -> HRESULT,
    /// Tears down the guest VM while leaving `openvmm.exe` alive until
    /// `destroy_worker` (async).
    pub power_off: OpenVmmHyperVOpFn,
    /// Aborts a queued or in-flight operation; its completion reports
    /// `E_ABORT`. A cancel for a completed operation has no effect. Abort only
    /// means the adapter stopped waiting; a command already sent to
    /// `openvmm.exe` may still take effect.
    pub cancel:
        unsafe extern "system" fn(worker: *mut OpenVmmHyperVWorker, operation_id: u64) -> HRESULT,
    /// Queries the live VM state (async diagnostic; not ordered with state
    /// operations).
    pub query_state: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        on_state: Option<OpenVmmHyperVOnStateFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Copies the worker's most recent UTF-16 error message into `buffer`.
    /// Returns the number of UTF-16 code units written (excluding NUL).
    pub get_last_error_message: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        buffer: *mut u16,
        buffer_chars: u32,
    ) -> u32,
    /// Joins the adapter's runtime threads once no worker or callback is
    /// outstanding. Returns `S_OK` when the DLL may be unloaded,
    /// `HRESULT_FROM_WIN32(ERROR_BUSY)` while work is outstanding, and
    /// `RPC_E_WRONG_THREAD` when called from an adapter callback.
    pub quiesce: unsafe extern "system" fn() -> HRESULT,
    /// Reserved for a future worker detach operation; null.
    pub reserved_detach: *const c_void,
    /// Reserved for a future worker attach operation; null.
    pub reserved_attach: *const c_void,
    /// Reserved for a future settings modify operation; null.
    pub reserved_modify: *const c_void,
    /// Hard-resets the VM in place (async).
    pub reset: OpenVmmHyperVOpFn,
    /// Saves guest memory and device state into `destination_directory`, then
    /// tears the VM down (async). The snapshot replaces any existing
    /// directory only once fully written.
    pub save: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        destination_directory: *const u16,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
        operation_id: *mut u64,
    ) -> HRESULT,
    /// Returns the last Heartbeat IC status reported by the VM (sync; no
    /// RPC). Before the first report, reads as disconnected. Fails with
    /// `HRESULT_FROM_WIN32(ERROR_INVALID_STATE)` when the VM is not running.
    pub get_heartbeat_status: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        status: *mut OpenVmmHyperVHeartbeatStatus,
        app_state: *mut OpenVmmHyperVHeartbeatAppState,
    ) -> HRESULT,
    /// Returns whether the KVP IC is connected (sync; same rules as
    /// `get_heartbeat_status`).
    pub get_kvp_status: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        connected: *mut u8,
    ) -> HRESULT,
    /// Returns whether the Shutdown IC is connected (sync; same rules as
    /// `get_heartbeat_status`).
    pub get_shutdown_ic_status: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        connected: *mut u8,
    ) -> HRESULT,
    /// Reads the guest KVP entry at `(pool, index)` (async; not ordered with
    /// state operations).
    pub kvp_enumerate: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        pool: u32,
        index: u32,
        on_item: Option<OpenVmmHyperVOnKvpItemFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Sets a string key/value pair in a guest KVP pool (async).
    pub kvp_set: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        pool: u32,
        key: *const u16,
        value: *const u16,
        on_result: Option<OpenVmmHyperVOnResultFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Deletes a key from a guest KVP pool (async).
    pub kvp_delete: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        pool: u32,
        key: *const u16,
        on_result: Option<OpenVmmHyperVOnResultFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Reads a guest network adapter's IP configuration via KVP IC v5
    /// (async).
    pub kvp_get_ip_info: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        mac_address: *const u16,
        on_info: Option<OpenVmmHyperVOnKvpIpInfoFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Configures a guest network adapter's IP settings via KVP IC v5
    /// (async). `info` is read before the call returns.
    pub kvp_set_ip_info: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        adapter_id: *const u16,
        info: *const OpenVmmHyperVKvpIpInfo,
        on_result: Option<OpenVmmHyperVOnResultFn>,
        context: *mut c_void,
    ) -> HRESULT,
}

/// Signature shared by asynchronous operations without extra arguments.
pub type OpenVmmHyperVOpFn = unsafe extern "system" fn(
    worker: *mut OpenVmmHyperVWorker,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT;

/// Primary DLL entry point returning the versioned [`OpenVmmHyperVApiV1`] table.
///
/// # Safety
///
/// `api` must be a valid, writable pointer to an [`OpenVmmHyperVApiV1`] struct
/// with `api.struct_size >= size_of::<OpenVmmHyperVApiV1>() as u32`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn OpenVmmHyperVGetApi(
    requested_abi_version: u32,
    api: *mut OpenVmmHyperVApiV1,
) -> HRESULT {
    ffi_try_hr(|| {
        if api.is_null() {
            return win32::HR_POINTER;
        }
        if requested_abi_version != OPENVMM_HYPERV_ABI_VERSION {
            return win32::HR_NOINTERFACE;
        }

        // SAFETY: `api` was checked for null above and the caller guarantees it
        // points to a valid `OpenVmmHyperVApiV1`.
        let out = unsafe { &mut *api };
        let expected_size = size_of::<OpenVmmHyperVApiV1>() as u32;
        if out.struct_size < expected_size {
            return win32::HR_INVALIDARG;
        }

        *out = OpenVmmHyperVApiV1 {
            struct_size: expected_size,
            abi_version: OPENVMM_HYPERV_ABI_VERSION,
            create_worker: abi_create_worker,
            initialize: abi_initialize,
            destroy_worker: abi_destroy_worker,
            duplicate_process_handle: abi_duplicate_process_handle,
            duplicate_job_handle: abi_duplicate_job_handle,
            get_process_id: abi_get_process_id,
            start: abi_start,
            pause: abi_pause,
            resume: abi_resume,
            shutdown: abi_shutdown,
            guest_shutdown: abi_guest_shutdown,
            power_off: abi_power_off,
            cancel: abi_cancel,
            query_state: abi_query_state,
            get_last_error_message: abi_get_last_error_message,
            quiesce: abi_quiesce,
            reserved_detach: ptr::null(),
            reserved_attach: ptr::null(),
            reserved_modify: ptr::null(),
            reset: abi_reset,
            save: abi_save,
            get_heartbeat_status: abi_get_heartbeat_status,
            get_kvp_status: abi_get_kvp_status,
            get_shutdown_ic_status: abi_get_shutdown_ic_status,
            kvp_enumerate: abi_kvp_enumerate,
            kvp_set: abi_kvp_set,
            kvp_delete: abi_kvp_delete,
            kvp_get_ip_info: abi_kvp_get_ip_info,
            kvp_set_ip_info: abi_kvp_set_ip_info,
        };
        win32::HR_OK
    })
}

/// # Safety
///
/// `params` must point to a valid [`OpenVmmHyperVCreateParams`] whose non-null
/// string pointers are NUL-terminated UTF-16, and `worker` must be writable.
unsafe extern "system" fn abi_create_worker(
    params: *const OpenVmmHyperVCreateParams,
    worker: *mut *mut OpenVmmHyperVWorker,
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
        if params.struct_size != size_of::<OpenVmmHyperVCreateParams>() as u32 {
            set_last_thread_error("params.struct_size does not match OpenVmmHyperVCreateParams");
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

        // SAFETY: Caller guarantees `params.restore_directory` is null or
        // NUL-terminated UTF-16.
        let Ok(restore_from_dir) =
            (unsafe { read_optional_wide_os_string(params.restore_directory) })
        else {
            set_last_thread_error("params.restore_directory is invalid UTF-16");
            return win32::HR_INVALIDARG;
        };
        let restore_from_dir = restore_from_dir.map(PathBuf::from);

        let on_event = params
            .on_event
            .map(|cb| c_event_forwarder(cb, params.on_event_context));

        let host = HostLaunchParams {
            vm_id,
            openvmm_path,
            firmware_path,
            log_directory,
            com1_pipe_mode,
            worker_process_token,
            on_event,
            restore_from_dir,
        };

        let config = match WorkerConfig::from_hcs_json(host, vm_config_json) {
            Ok(cfg) => cfg,
            Err(err) => {
                set_last_thread_error(format!("{err:#}"));
                return win32::HR_INVALIDARG;
            }
        };

        match OpenVmmWorker::spawn(config) {
            Ok(instance) => {
                let boxed = Box::new(AbiWorker::new(instance));
                // SAFETY: `worker` is valid and ownership transfers to the caller,
                // who releases it via `destroy_worker`.
                unsafe {
                    *worker = Box::into_raw(boxed).cast::<OpenVmmHyperVWorker>();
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

/// Adapts a C event callback to a [`WorkerEventCallback`].
fn c_event_forwarder(
    callback: OpenVmmHyperVOnEventFn,
    context: *mut c_void,
) -> WorkerEventCallback {
    let context = context as usize;
    Arc::new(move |event: WorkerEvent| {
        let (kind, exit_code) = match event.kind {
            WorkerEventKind::GuestHalted => (OpenVmmHyperVEventKind::GuestHalted, None),
            WorkerEventKind::GuestReset => (OpenVmmHyperVEventKind::GuestReset, None),
            WorkerEventKind::WorkerExited { exit_code } => {
                (OpenVmmHyperVEventKind::WorkerExited, exit_code)
            }
        };
        let c_event = OpenVmmHyperVEvent {
            struct_size: size_of::<OpenVmmHyperVEvent>() as u32,
            kind: kind as u32,
            sequence: event.sequence,
            exit_code: exit_code.unwrap_or(0),
            has_exit_code: exit_code.is_some().into(),
            reserved: [0; 3],
        };
        ffi_try_void(|| {
            // SAFETY: The caller of `create_worker` guarantees that `on_event`
            // is thread-safe and that `context` remains valid until the
            // `destroy_worker` completion, which runs after the event task
            // finishes.
            unsafe { callback(context as *mut c_void, &c_event) }
        });
    })
}

/// Worker state behind an [`OpenVmmHyperVWorker`] handle.
struct AbiWorker {
    worker: OpenVmmWorker,
    /// Each callback-forwarding task holds a clone; `destroy_worker` waits for
    /// all of them so its completion is the worker's last callback.
    forwarders: mesh::Sender<()>,
    forwarders_done: mesh::Receiver<()>,
}

impl AbiWorker {
    fn new(worker: OpenVmmWorker) -> Self {
        let (forwarders, forwarders_done) = mesh::channel();
        Self {
            worker,
            forwarders,
            forwarders_done,
        }
    }
}

/// Owns the C completion for one accepted operation. Dropping it without
/// completing (for example if its task never runs) reports `E_ABORT`, so the
/// callback runs exactly once.
struct CCompletion {
    callback: OpenVmmHyperVOnCompleteFn,
    context: usize,
    operation_id: u64,
    pending: bool,
}

impl CCompletion {
    fn new(callback: OpenVmmHyperVOnCompleteFn, context: *mut c_void, operation_id: u64) -> Self {
        Self {
            callback,
            context: context as usize,
            operation_id,
            pending: true,
        }
    }

    fn complete(mut self, result: Result<u64, OpError>) {
        self.pending = false;
        self.invoke(result);
    }

    fn invoke(&self, result: Result<u64, OpError>) {
        let (hr, sequence, message) = match result {
            Ok(sequence) => (win32::HR_OK, sequence, None),
            Err(err) => (err.hr, 0, Some(to_wide_nul(&err.message))),
        };
        ffi_try_void(|| {
            // SAFETY: The caller of the accepting function guarantees that
            // `callback` is thread-safe and that `context` stays valid until
            // the callback runs.
            unsafe {
                (self.callback)(
                    self.context as *mut c_void,
                    self.operation_id,
                    hr,
                    sequence,
                    message.as_ref().map_or(ptr::null(), |m| m.as_ptr()),
                );
            }
        });
    }
}

impl Drop for CCompletion {
    fn drop(&mut self) {
        if self.pending {
            self.pending = false;
            self.invoke(Err(OpError {
                hr: E_ABORT,
                message: "operation abandoned before completion".to_owned(),
            }));
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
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
/// `worker` must be null or a live handle returned by `abi_create_worker`.
unsafe fn worker_ref<'a>(worker: *const OpenVmmHyperVWorker) -> Option<&'a AbiWorker> {
    // SAFETY: Guaranteed by the caller.
    unsafe { worker.cast::<AbiWorker>().as_ref() }
}

/// Submits `op` and forwards its result to `on_complete`.
///
/// # Safety
///
/// `worker` must be null or a live handle, and `operation_id` must be null or
/// writable.
unsafe fn submit_op(
    worker: *mut OpenVmmHyperVWorker,
    op: WorkerOp,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let Some(abi) = (unsafe { worker_ref(worker) }) else {
        return win32::HR_POINTER;
    };
    let Some(callback) = on_complete else {
        return win32::HR_POINTER;
    };
    if operation_id.is_null() {
        return win32::HR_POINTER;
    }
    let (id, pending) = abi.worker.submit(op);
    // SAFETY: `operation_id` is non-null and writable. It is written before
    // the forwarding task exists, so before the callback can run.
    unsafe {
        *operation_id = id;
    }
    let completion = CCompletion::new(callback, context, id);
    let guard = abi.forwarders.clone();
    spawn_detached(format!("openvmm-op-{id}"), async move {
        completion.complete(pending.await.map(|c| c.sequence));
        drop(guard);
    });
    win32::HR_OK
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`, and
/// `operation_id` must be writable.
unsafe extern "system" fn abi_initialize(
    worker: *mut OpenVmmHyperVWorker,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
    // SAFETY: Forwarded under the same contract.
    ffi_try_hr(|| unsafe {
        submit_op(
            worker,
            WorkerOp::Initialize,
            on_complete,
            context,
            operation_id,
        )
    })
}

/// # Safety
///
/// `worker` must be null or a pointer previously returned by `abi_create_worker`
/// that has not yet been destroyed and is no longer used by other threads.
unsafe extern "system" fn abi_destroy_worker(
    worker: *mut OpenVmmHyperVWorker,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
) -> HRESULT {
    ffi_try_hr(|| {
        if worker.is_null() {
            return win32::HR_POINTER;
        }
        let Some(callback) = on_complete else {
            return win32::HR_POINTER;
        };
        // SAFETY: `worker` was returned by `abi_create_worker` via `Box::into_raw`
        // and is destroyed at most once.
        let abi = unsafe { Box::from_raw(worker.cast::<AbiWorker>()) };
        let AbiWorker {
            worker,
            forwarders,
            mut forwarders_done,
        } = *abi;
        let destroyed = worker.destroy();
        drop(forwarders);
        let completion = CCompletion::new(callback, context, 0);
        spawn_detached("openvmm-destroy", async move {
            destroyed.await;
            // The actor has completed every operation, so each forwarding
            // task finishes and drops its sender.
            while forwarders_done.next().await.is_some() {}
            completion.complete(Ok(0));
        });
        win32::HR_OK
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `process_handle` must be a valid writable pointer.
unsafe extern "system" fn abi_duplicate_process_handle(
    worker: *const OpenVmmHyperVWorker,
    process_handle: *mut HANDLE,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        // SAFETY: Guaranteed by the caller.
        unsafe { write_handle(process_handle, abi.worker.duplicate_process_handle()) }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `job_handle` must be a valid writable pointer.
unsafe extern "system" fn abi_duplicate_job_handle(
    worker: *const OpenVmmHyperVWorker,
    job_handle: *mut HANDLE,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        // SAFETY: Guaranteed by the caller.
        unsafe { write_handle(job_handle, abi.worker.duplicate_job_handle()) }
    })
}

/// # Safety
///
/// `out` must be null or writable.
unsafe fn write_handle(out: *mut HANDLE, handle: anyhow::Result<HANDLE>) -> HRESULT {
    if out.is_null() {
        if let Ok(handle) = handle {
            // SAFETY: `handle` was just duplicated and is owned here.
            drop(unsafe { OwnedHandle::from_raw_handle(handle) });
        }
        return win32::HR_POINTER;
    }
    match handle {
        Ok(handle) => {
            // SAFETY: `out` is non-null and writable.
            unsafe { *out = handle };
            win32::HR_OK
        }
        Err(err) => {
            // SAFETY: `out` is non-null and writable.
            unsafe { *out = ptr::null_mut() };
            win32::hr_from_error(&err)
        }
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker` and
/// `process_id` must be a valid writable pointer.
unsafe extern "system" fn abi_get_process_id(
    worker: *const OpenVmmHyperVWorker,
    process_id: *mut u32,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        if process_id.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `process_id` is non-null and writable.
        unsafe {
            *process_id = abi.worker.process_id();
        }
        win32::HR_OK
    })
}

macro_rules! simple_op {
    ($name:ident, $op:expr) => {
        /// # Safety
        ///
        /// `worker` must be a live handle returned by `abi_create_worker`, and
        /// `operation_id` must be writable.
        unsafe extern "system" fn $name(
            worker: *mut OpenVmmHyperVWorker,
            on_complete: Option<OpenVmmHyperVOnCompleteFn>,
            context: *mut c_void,
            operation_id: *mut u64,
        ) -> HRESULT {
            // SAFETY: Forwarded under the same contract.
            ffi_try_hr(|| unsafe { submit_op(worker, $op, on_complete, context, operation_id) })
        }
    };
}

simple_op!(abi_start, WorkerOp::Start);
simple_op!(abi_pause, WorkerOp::Pause);
simple_op!(abi_resume, WorkerOp::Resume);
simple_op!(abi_power_off, WorkerOp::PowerOff);
simple_op!(abi_reset, WorkerOp::Reset);

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`,
/// `destination_directory` must be NUL-terminated UTF-16, and `operation_id`
/// must be writable.
unsafe extern "system" fn abi_save(
    worker: *mut OpenVmmHyperVWorker,
    destination_directory: *const u16,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
    ffi_try_hr(|| {
        if destination_directory.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: Caller guarantees `destination_directory` is NUL-terminated UTF-16.
        let Ok(destination_dir) = (unsafe { read_required_wide_path(destination_directory) })
        else {
            return win32::HR_INVALIDARG;
        };
        let op = WorkerOp::Save { destination_dir };
        // SAFETY: Forwarded under the same contract.
        unsafe { submit_op(worker, op, on_complete, context, operation_id) }
    })
}

/// Error half of a callback result: the `HRESULT` and a NUL-terminated UTF-16
/// message.
type CallbackError = (HRESULT, Vec<u16>);

/// Runs `fut` on the adapter runtime and hands its result to `deliver`, which
/// invokes the caller's C callback. The forwarder guard makes
/// `destroy_worker` wait for the callback.
fn spawn_callback<T, F, D>(abi: &AbiWorker, name: &'static str, fut: F, deliver: D)
where
    T: Send + 'static,
    F: Future<Output = anyhow::Result<T>> + Send + 'static,
    D: FnOnce(Result<T, CallbackError>) + Send + 'static,
{
    let guard = abi.forwarders.clone();
    spawn_detached(name, async move {
        let res = fut
            .await
            .map_err(|err| (win32::hr_from_error(&err), to_wide_nul(&format!("{err:#}"))));
        ffi_try_void(|| deliver(res));
        drop(guard);
    });
}

/// Reports a result-only completion to an [`OpenVmmHyperVOnResultFn`].
fn deliver_result(
    callback: OpenVmmHyperVOnResultFn,
    context: usize,
) -> impl FnOnce(Result<(), CallbackError>) + Send + 'static {
    move |res| {
        let (hr, message) = match &res {
            Ok(()) => (win32::HR_OK, ptr::null()),
            Err((hr, message)) => (*hr, message.as_ptr()),
        };
        // SAFETY: The caller of the accepting function guarantees that
        // `callback` is thread-safe and `context` stays valid until the
        // callback runs.
        unsafe { callback(context as *mut c_void, hr, message) }
    }
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe fn read_ic_status(worker: *const OpenVmmHyperVWorker) -> Result<IcStatus, HRESULT> {
    // SAFETY: Guaranteed by the caller.
    let Some(abi) = (unsafe { worker_ref(worker) }) else {
        return Err(win32::HR_POINTER);
    };
    abi.worker
        .ic_status()
        .map_err(|_| win32::hr_from_win32(ERROR_INVALID_STATE))
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`, and the
/// out-parameters must be writable.
unsafe extern "system" fn abi_get_heartbeat_status(
    worker: *const OpenVmmHyperVWorker,
    status: *mut OpenVmmHyperVHeartbeatStatus,
    app_state: *mut OpenVmmHyperVHeartbeatAppState,
) -> HRESULT {
    ffi_try_hr(|| {
        if status.is_null() || app_state.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: Guaranteed by the caller.
        match unsafe { read_ic_status(worker) } {
            Ok(ic) => {
                // SAFETY: Both pointers are non-null and writable.
                unsafe {
                    *status = ic.heartbeat.status.into();
                    *app_state = ic.heartbeat.app_state.into();
                }
                win32::HR_OK
            }
            Err(hr) => hr,
        }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`, and
/// `connected` must be writable.
unsafe fn write_ic_connected(
    worker: *const OpenVmmHyperVWorker,
    connected: *mut u8,
    select: fn(&IcStatus) -> bool,
) -> HRESULT {
    if connected.is_null() {
        return win32::HR_POINTER;
    }
    // SAFETY: Guaranteed by the caller.
    match unsafe { read_ic_status(worker) } {
        Ok(ic) => {
            // SAFETY: `connected` is non-null and writable.
            unsafe { *connected = select(&ic).into() };
            win32::HR_OK
        }
        Err(hr) => hr,
    }
}

/// # Safety
///
/// See [`write_ic_connected`].
unsafe extern "system" fn abi_get_kvp_status(
    worker: *const OpenVmmHyperVWorker,
    connected: *mut u8,
) -> HRESULT {
    // SAFETY: Forwarded under the same contract.
    ffi_try_hr(|| unsafe { write_ic_connected(worker, connected, |ic| ic.kvp_connected) })
}

/// # Safety
///
/// See [`write_ic_connected`].
unsafe extern "system" fn abi_get_shutdown_ic_status(
    worker: *const OpenVmmHyperVWorker,
    connected: *mut u8,
) -> HRESULT {
    // SAFETY: Forwarded under the same contract.
    ffi_try_hr(|| unsafe { write_ic_connected(worker, connected, |ic| ic.shutdown_connected) })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_kvp_enumerate(
    worker: *mut OpenVmmHyperVWorker,
    pool: u32,
    index: u32,
    on_item: Option<OpenVmmHyperVOnKvpItemFn>,
    context: *mut c_void,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        let Some(callback) = on_item else {
            return win32::HR_POINTER;
        };
        let Ok(pool) = KvpPool::try_from(pool) else {
            return win32::HR_INVALIDARG;
        };
        let context = context as usize;
        let fut = abi.worker.kvp_enumerate(pool, index);
        spawn_callback(abi, "openvmm-kvp-enumerate", fut, move |res| {
            let res = res.and_then(|item| {
                item.map(|(key, value)| (to_wide_nul(&key), to_wide_nul(&value)))
                    .ok_or_else(|| {
                        (
                            win32::hr_from_win32(ERROR_NO_MORE_ITEMS),
                            to_wide_nul("no more KVP items"),
                        )
                    })
            });
            let (hr, key, value, message) = match &res {
                Ok((key, value)) => (win32::HR_OK, key.as_ptr(), value.as_ptr(), ptr::null()),
                Err((hr, message)) => (*hr, ptr::null(), ptr::null(), message.as_ptr()),
            };
            // SAFETY: The caller of `kvp_enumerate` guarantees that
            // `callback` is thread-safe and `context` stays valid until the
            // callback runs.
            unsafe { callback(context as *mut c_void, hr, key, value, message) }
        });
        win32::HR_OK
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`; `key` and
/// `value` must be NUL-terminated UTF-16.
unsafe extern "system" fn abi_kvp_set(
    worker: *mut OpenVmmHyperVWorker,
    pool: u32,
    key: *const u16,
    value: *const u16,
    on_result: Option<OpenVmmHyperVOnResultFn>,
    context: *mut c_void,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        let Some(callback) = on_result else {
            return win32::HR_POINTER;
        };
        if key.is_null() || value.is_null() {
            return win32::HR_POINTER;
        }
        let Ok(pool) = KvpPool::try_from(pool) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `key` is NUL-terminated UTF-16.
        let Ok(key) = (unsafe { read_required_wide_string(key) }) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `value` is NUL-terminated UTF-16.
        let Ok(value) = (unsafe { read_optional_wide_os_string(value) }).and_then(|v| {
            v.unwrap_or_default()
                .into_string()
                .map_err(|_| win32::HR_INVALIDARG)
        }) else {
            return win32::HR_INVALIDARG;
        };
        let fut = abi.worker.kvp_set(pool, key, value);
        spawn_callback(
            abi,
            "openvmm-kvp-set",
            fut,
            deliver_result(callback, context as usize),
        );
        win32::HR_OK
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`; `key` must
/// be NUL-terminated UTF-16.
unsafe extern "system" fn abi_kvp_delete(
    worker: *mut OpenVmmHyperVWorker,
    pool: u32,
    key: *const u16,
    on_result: Option<OpenVmmHyperVOnResultFn>,
    context: *mut c_void,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        let Some(callback) = on_result else {
            return win32::HR_POINTER;
        };
        if key.is_null() {
            return win32::HR_POINTER;
        }
        let Ok(pool) = KvpPool::try_from(pool) else {
            return win32::HR_INVALIDARG;
        };
        // SAFETY: Caller guarantees `key` is NUL-terminated UTF-16.
        let Ok(key) = (unsafe { read_required_wide_string(key) }) else {
            return win32::HR_INVALIDARG;
        };
        let fut = abi.worker.kvp_delete(pool, key);
        spawn_callback(
            abi,
            "openvmm-kvp-delete",
            fut,
            deliver_result(callback, context as usize),
        );
        win32::HR_OK
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`;
/// `mac_address` must be NUL-terminated UTF-16.
unsafe extern "system" fn abi_kvp_get_ip_info(
    worker: *mut OpenVmmHyperVWorker,
    mac_address: *const u16,
    on_info: Option<OpenVmmHyperVOnKvpIpInfoFn>,
    context: *mut c_void,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        let Some(callback) = on_info else {
            return win32::HR_POINTER;
        };
        if mac_address.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: Caller guarantees `mac_address` is NUL-terminated UTF-16.
        let Ok(mac) = (unsafe { read_required_wide_string(mac_address) }) else {
            return win32::HR_INVALIDARG;
        };
        let context = context as usize;
        let fut = abi.worker.kvp_get_ip_info(mac);
        spawn_callback(abi, "openvmm-kvp-get-ip-info", fut, move |res| {
            let res = res.and_then(|info| {
                kvp_ip_info_to_c(&info).ok_or_else(|| {
                    (
                        win32::hr_from_win32(ERROR_INSUFFICIENT_BUFFER),
                        to_wide_nul("guest IP configuration does not fit OpenVmmHyperVKvpIpInfo"),
                    )
                })
            });
            let (hr, info, message) = match &res {
                Ok(info) => (
                    win32::HR_OK,
                    ptr::from_ref::<OpenVmmHyperVKvpIpInfo>(info),
                    ptr::null(),
                ),
                Err((hr, message)) => (*hr, ptr::null(), message.as_ptr()),
            };
            // SAFETY: The caller of `kvp_get_ip_info` guarantees that
            // `callback` is thread-safe and `context` stays valid until the
            // callback runs.
            unsafe { callback(context as *mut c_void, hr, info, message) }
        });
        win32::HR_OK
    })
}

/// Converts guest IP configuration to its C layout; `None` if a string does
/// not fit its inline array.
fn kvp_ip_info_to_c(info: &FormattedKvpIpInfo) -> Option<Box<OpenVmmHyperVKvpIpInfo>> {
    let mut out = Box::new(OpenVmmHyperVKvpIpInfo {
        struct_size: size_of::<OpenVmmHyperVKvpIpInfo>() as u32,
        address_family: info.address_family,
        dhcp_enabled: info.dhcp_enabled.into(),
        origin_count: 0,
        origins: [0; 128],
        ip_addresses: [0; 1024],
        subnets: [0; 1024],
        gateways: [0; 512],
        dns_servers: [0; 1024],
    });
    let count = info.origins.len().min(out.origins.len());
    out.origin_count = count as u16;
    out.origins[..count].copy_from_slice(&info.origins[..count]);
    (write_utf16_nul(&mut out.ip_addresses, &info.ip_addresses)
        && write_utf16_nul(&mut out.subnets, &info.subnets)
        && write_utf16_nul(&mut out.gateways, &info.gateways)
        && write_utf16_nul(&mut out.dns_servers, &info.dns_servers))
    .then_some(out)
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`;
/// `adapter_id` must be NUL-terminated UTF-16 and `info` readable.
unsafe extern "system" fn abi_kvp_set_ip_info(
    worker: *mut OpenVmmHyperVWorker,
    adapter_id: *const u16,
    info: *const OpenVmmHyperVKvpIpInfo,
    on_result: Option<OpenVmmHyperVOnResultFn>,
    context: *mut c_void,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        let Some(callback) = on_result else {
            return win32::HR_POINTER;
        };
        if adapter_id.is_null() || info.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `info` is non-null and readable per the caller.
        let info = unsafe { &*info };
        if info.struct_size != size_of::<OpenVmmHyperVKvpIpInfo>() as u32 {
            return win32::HR_INVALIDARG;
        }
        // SAFETY: Caller guarantees `adapter_id` is NUL-terminated UTF-16.
        let Ok(adapter_id) = (unsafe { read_required_wide_string(adapter_id) }) else {
            return win32::HR_INVALIDARG;
        };
        let (Ok(ip_addresses), Ok(subnets), Ok(gateways), Ok(dns_servers)) = (
            read_fixed_wide_string(&info.ip_addresses),
            read_fixed_wide_string(&info.subnets),
            read_fixed_wide_string(&info.gateways),
            read_fixed_wide_string(&info.dns_servers),
        ) else {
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
        let fut = abi.worker.kvp_set_ip_info(adapter_id, formatted);
        spawn_callback(
            abi,
            "openvmm-kvp-set-ip-info",
            fut,
            deliver_result(callback, context as usize),
        );
        win32::HR_OK
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`, and
/// `operation_id` must be writable.
unsafe extern "system" fn abi_shutdown(
    worker: *mut OpenVmmHyperVWorker,
    force: u8,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
    let op = WorkerOp::Shutdown { force: force != 0 };
    // SAFETY: Forwarded under the same contract.
    ffi_try_hr(|| unsafe { submit_op(worker, op, on_complete, context, operation_id) })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`, and
/// `operation_id` must be writable.
unsafe extern "system" fn abi_guest_shutdown(
    worker: *mut OpenVmmHyperVWorker,
    operation: u32,
    force: u8,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
    ffi_try_hr(|| {
        let Ok(operation) = GuestPowerOp::try_from(operation) else {
            return win32::HR_INVALIDARG;
        };
        let op = WorkerOp::GuestShutdown {
            operation,
            force: force != 0,
        };
        // SAFETY: Forwarded under the same contract.
        unsafe { submit_op(worker, op, on_complete, context, operation_id) }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_cancel(
    worker: *mut OpenVmmHyperVWorker,
    operation_id: u64,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        abi.worker.cancel(operation_id);
        win32::HR_OK
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_query_state(
    worker: *mut OpenVmmHyperVWorker,
    on_state: Option<OpenVmmHyperVOnStateFn>,
    context: *mut c_void,
) -> HRESULT {
    ffi_try_hr(|| {
        // SAFETY: Guaranteed by the caller.
        let Some(abi) = (unsafe { worker_ref(worker) }) else {
            return win32::HR_POINTER;
        };
        let Some(callback) = on_state else {
            return win32::HR_POINTER;
        };
        let query = abi.worker.query_state();
        let context = context as usize;
        let guard = abi.forwarders.clone();
        spawn_detached("openvmm-query-state", async move {
            let (hr, state, message) = match query.await {
                Ok(state) => (win32::HR_OK, OpenVmmHyperVVmState::from(state), None),
                Err(err) => (
                    win32::hr_from_error(&err),
                    OpenVmmHyperVVmState::Uninitialized,
                    Some(to_wide_nul(&format!("{err:#}"))),
                ),
            };
            ffi_try_void(|| {
                // SAFETY: The caller of `query_state` guarantees that
                // `callback` is thread-safe and `context` stays valid until
                // the callback runs.
                unsafe {
                    callback(
                        context as *mut c_void,
                        hr,
                        state,
                        message.as_ref().map_or(ptr::null(), |m| m.as_ptr()),
                    );
                }
            });
            drop(guard);
        });
        win32::HR_OK
    })
}

/// # Safety
///
/// Always safe to call; `unsafe` only to match the function table type.
unsafe extern "system" fn abi_quiesce() -> HRESULT {
    ffi_try_hr(|| match runtime::quiesce() {
        Ok(()) => win32::HR_OK,
        Err(QuiesceError::Busy) => win32::hr_from_win32(ERROR_BUSY),
        Err(QuiesceError::OnRuntimeThread) => RPC_E_WRONG_THREAD,
    })
}

/// # Safety
///
/// `worker` must be null (to read the calling thread's last creation/FFI error)
/// or a live handle returned by `abi_create_worker`. If `buffer` is non-null
/// and `buffer_chars > 0`, `buffer` must be writable for `buffer_chars` UTF-16
/// code units.
unsafe extern "system" fn abi_get_last_error_message(
    worker: *const OpenVmmHyperVWorker,
    buffer: *mut u16,
    buffer_chars: u32,
) -> u32 {
    ffi_try_u32(|| {
        let msg = if worker.is_null() {
            get_last_thread_error()
        } else {
            // SAFETY: `worker` is a live handle returned by `abi_create_worker`.
            unsafe { (*worker.cast::<AbiWorker>()).worker.last_error() }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::test_support::MockServerHarness;
    use std::ffi::OsStr;
    use std::mem::MaybeUninit;
    use std::mem::offset_of;
    use std::sync::mpsc;
    use std::time::Duration;

    fn wide(s: &str) -> Vec<u16> {
        win32::encode_wide_nul(OsStr::new(s))
    }

    #[test]
    fn abi_layout_matches_c_header_contract() {
        // Verify ABI binary layout invariants against `include/openvmm_hyperv_abi.h`
        // for 64-bit Windows (x64 & arm64).
        assert_eq!(size_of::<OpenVmmHyperVVmState>(), 4);
        assert_eq!(align_of::<OpenVmmHyperVVmState>(), 4);
        assert_eq!(size_of::<OpenVmmHyperVGuestPowerOp>(), 4);
        assert_eq!(align_of::<OpenVmmHyperVGuestPowerOp>(), 4);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<OpenVmmHyperVCreateParams>(), 88);
            assert_eq!(align_of::<OpenVmmHyperVCreateParams>(), 8);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, struct_size), 0);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, vm_id), 8);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, openvmm_path), 16);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, firmware_path), 24);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, log_directory), 32);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, vm_config_json), 40);
            assert_eq!(
                offset_of!(OpenVmmHyperVCreateParams, vm_config_json_bytes),
                48
            );
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, com1_pipe_mode), 52);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, reserved), 53);
            assert_eq!(
                offset_of!(OpenVmmHyperVCreateParams, worker_process_token),
                56
            );
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, on_event), 64);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, on_event_context), 72);
            assert_eq!(offset_of!(OpenVmmHyperVCreateParams, restore_directory), 80);

            assert_eq!(size_of::<OpenVmmHyperVApiV1>(), 240);
            assert_eq!(align_of::<OpenVmmHyperVApiV1>(), 8);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, struct_size), 0);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, abi_version), 4);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, create_worker), 8);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, initialize), 16);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, destroy_worker), 24);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, duplicate_process_handle), 32);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, duplicate_job_handle), 40);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, get_process_id), 48);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, start), 56);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, pause), 64);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, resume), 72);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, shutdown), 80);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, guest_shutdown), 88);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, power_off), 96);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, cancel), 104);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, query_state), 112);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, get_last_error_message), 120);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, quiesce), 128);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, reserved_detach), 136);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, reserved_attach), 144);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, reserved_modify), 152);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, reset), 160);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, save), 168);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, get_heartbeat_status), 176);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, get_kvp_status), 184);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, get_shutdown_ic_status), 192);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, kvp_enumerate), 200);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, kvp_set), 208);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, kvp_delete), 216);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, kvp_get_ip_info), 224);
            assert_eq!(offset_of!(OpenVmmHyperVApiV1, kvp_set_ip_info), 232);
        }

        assert_eq!(size_of::<OpenVmmHyperVHeartbeatStatus>(), 4);
        assert_eq!(size_of::<OpenVmmHyperVHeartbeatAppState>(), 4);
        assert_eq!(size_of::<OpenVmmHyperVKvpIpInfo>(), 7432);
        assert_eq!(align_of::<OpenVmmHyperVKvpIpInfo>(), 4);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, address_family), 4);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, dhcp_enabled), 5);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, origin_count), 6);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, origins), 8);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, ip_addresses), 264);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, subnets), 2312);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, gateways), 4360);
        assert_eq!(offset_of!(OpenVmmHyperVKvpIpInfo, dns_servers), 5384);

        assert_eq!(size_of::<OpenVmmHyperVEvent>(), 24);
        assert_eq!(align_of::<OpenVmmHyperVEvent>(), 8);
        assert_eq!(offset_of!(OpenVmmHyperVEvent, struct_size), 0);
        assert_eq!(offset_of!(OpenVmmHyperVEvent, kind), 4);
        assert_eq!(offset_of!(OpenVmmHyperVEvent, sequence), 8);
        assert_eq!(offset_of!(OpenVmmHyperVEvent, exit_code), 16);
        assert_eq!(offset_of!(OpenVmmHyperVEvent, has_exit_code), 20);
        assert_eq!(offset_of!(OpenVmmHyperVEvent, reserved), 21);
    }

    #[test]
    fn get_api_validates_version_and_struct_size() {
        // SAFETY: Passing null explicitly to verify E_POINTER validation.
        let null_hr = unsafe { OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, ptr::null_mut()) };
        assert_eq!(null_hr, win32::HR_POINTER);

        let mut api = MaybeUninit::<OpenVmmHyperVApiV1>::zeroed();
        // SAFETY: Writing `struct_size` on a stack-allocated `OpenVmmHyperVApiV1`.
        unsafe {
            (*api.as_mut_ptr()).struct_size = 4;
            assert_eq!(
                OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, api.as_mut_ptr()),
                win32::HR_INVALIDARG
            );

            (*api.as_mut_ptr()).struct_size = size_of::<OpenVmmHyperVApiV1>() as u32;
            assert_eq!(
                OpenVmmHyperVGetApi(99, api.as_mut_ptr()),
                win32::HR_NOINTERFACE
            );

            assert_eq!(
                OpenVmmHyperVGetApi(OPENVMM_HYPERV_ABI_VERSION, api.as_mut_ptr()),
                win32::HR_OK
            );
            let initialized = api.assume_init();
            assert_eq!(initialized.abi_version, OPENVMM_HYPERV_ABI_VERSION);
            assert!(initialized.reserved_detach.is_null());
            assert!(initialized.reserved_attach.is_null());
            assert!(initialized.reserved_modify.is_null());
            assert_eq!(
                initialized.struct_size,
                size_of::<OpenVmmHyperVApiV1>() as u32
            );
        }
    }

    #[test]
    fn abi_create_worker_validates_inputs_and_records_thread_error() {
        let mut out_worker: *mut OpenVmmHyperVWorker = ptr::null_mut();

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

            let base_params = OpenVmmHyperVCreateParams {
                struct_size: size_of::<OpenVmmHyperVCreateParams>() as u32,
                vm_id: vm_id.as_ptr(),
                openvmm_path: openvmm.as_ptr(),
                firmware_path: fw.as_ptr(),
                log_directory: log_dir.as_ptr(),
                vm_config_json: valid_json.as_ptr(),
                vm_config_json_bytes: valid_json.len() as u32,
                com1_pipe_mode: 0,
                reserved: [0; 3],
                worker_process_token: ptr::null_mut(),
                on_event: None,
                on_event_context: ptr::null_mut(),
                restore_directory: ptr::null(),
            };

            // Non-zero reserved byte must be rejected.
            let bad_reserved = OpenVmmHyperVCreateParams {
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
            let bad_mode = OpenVmmHyperVCreateParams {
                com1_pipe_mode: 3,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_mode, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Null or empty vm_config_json must be rejected.
            let null_json = OpenVmmHyperVCreateParams {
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
            let bad_json_params = OpenVmmHyperVCreateParams {
                vm_config_json: bad_json.as_ptr(),
                vm_config_json_bytes: bad_json.len() as u32,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_json_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Oversized vm_config_json_bytes must be rejected before dereferencing.
            let huge_json = OpenVmmHyperVCreateParams {
                vm_config_json_bytes: (MAX_HCS_JSON_BYTES as u32) + 1,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&huge_json, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Path-traversal vm_id must be rejected.
            let bad_id = wide(r"..\escape");
            let bad_id_params = OpenVmmHyperVCreateParams {
                vm_id: bad_id.as_ptr(),
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_id_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Non-pipe com1_pipe_path inside HCS JSON must be rejected.
            let bad_pipe_json = br#"{"SchemaVersion":{"Major":2,"Minor":5},"VirtualMachine":{"Devices":{"ComPorts":{"0":{"NamedPipe":"C:\\Windows\\win.ini"}}}}}"#;
            let bad_pipe_params = OpenVmmHyperVCreateParams {
                vm_config_json: bad_pipe_json.as_ptr(),
                vm_config_json_bytes: bad_pipe_json.len() as u32,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&bad_pipe_params, &mut out_worker),
                win32::HR_INVALIDARG
            );

            // Larger-than-v1 struct_size must be rejected cleanly.
            let oversized_struct = OpenVmmHyperVCreateParams {
                struct_size: (size_of::<OpenVmmHyperVCreateParams>() as u32) + 8,
                ..base_params
            };
            assert_eq!(
                abi_create_worker(&oversized_struct, &mut out_worker),
                win32::HR_INVALIDARG
            );
        }
    }

    /// One completion reported through the C callback.
    #[derive(Debug)]
    struct Done {
        id: u64,
        hr: HRESULT,
        sequence: u64,
        message: Option<String>,
    }

    /// Collects C callbacks; its address is the callback context.
    struct Calls {
        done_tx: mpsc::Sender<Done>,
        done_rx: mpsc::Receiver<Done>,
        state_tx: mpsc::Sender<(HRESULT, OpenVmmHyperVVmState)>,
        state_rx: mpsc::Receiver<(HRESULT, OpenVmmHyperVVmState)>,
        event_tx: mpsc::Sender<OpenVmmHyperVEvent>,
        event_rx: mpsc::Receiver<OpenVmmHyperVEvent>,
    }

    const WAIT: Duration = Duration::from_secs(30);

    impl Calls {
        fn new() -> Self {
            let (done_tx, done_rx) = mpsc::channel();
            let (state_tx, state_rx) = mpsc::channel();
            let (event_tx, event_rx) = mpsc::channel();
            Self {
                done_tx,
                done_rx,
                state_tx,
                state_rx,
                event_tx,
                event_rx,
            }
        }

        fn ctx(&self) -> *mut c_void {
            ptr::from_ref(self).cast_mut().cast()
        }

        fn done(&self) -> Done {
            self.done_rx.recv_timeout(WAIT).expect("completion")
        }

        /// Runs an accepted operation and waits for its completion.
        fn run(
            &self,
            f: impl FnOnce(Option<OpenVmmHyperVOnCompleteFn>, *mut c_void, *mut u64) -> HRESULT,
        ) -> Done {
            let mut id = 0;
            assert_eq!(f(Some(record_done), self.ctx(), &mut id), win32::HR_OK);
            let done = self.done();
            assert_eq!(done.id, id);
            done
        }

        fn state(&self, worker: *mut OpenVmmHyperVWorker) -> OpenVmmHyperVVmState {
            // SAFETY: `worker` is live and `self` outlives the callback.
            let hr = unsafe { abi_query_state(worker, Some(record_state), self.ctx()) };
            assert_eq!(hr, win32::HR_OK);
            let (hr, state) = self.state_rx.recv_timeout(WAIT).expect("state");
            assert_eq!(hr, win32::HR_OK);
            state
        }

        /// Destroys `worker` and waits for its final callback.
        fn destroy(&self, worker: *mut OpenVmmHyperVWorker) {
            // SAFETY: `worker` is live and not used afterwards.
            let hr = unsafe { abi_destroy_worker(worker, Some(record_done), self.ctx()) };
            assert_eq!(hr, win32::HR_OK);
            let done = self.done();
            assert_eq!((done.id, done.hr, done.sequence), (0, win32::HR_OK, 0));
        }

        fn assert_idle(&self) {
            assert!(self.done_rx.try_recv().is_err());
            assert!(self.state_rx.try_recv().is_err());
            assert!(self.event_rx.try_recv().is_err());
        }
    }

    /// # Safety
    ///
    /// `ctx` must point to a live [`Calls`].
    unsafe extern "system" fn record_done(
        ctx: *mut c_void,
        id: u64,
        hr: HRESULT,
        sequence: u64,
        message: *const u16,
    ) {
        // SAFETY: Tests pass a live `Calls` as the context, and `message` is
        // null or NUL-terminated for the duration of the call.
        let (calls, message) = unsafe {
            (
                &*ctx.cast::<Calls>(),
                (!message.is_null()).then(|| read_required_wide_string(message).expect("utf16")),
            )
        };
        let _ = calls.done_tx.send(Done {
            id,
            hr,
            sequence,
            message,
        });
    }

    /// # Safety
    ///
    /// `ctx` must point to a live [`Calls`].
    unsafe extern "system" fn record_state(
        ctx: *mut c_void,
        hr: HRESULT,
        state: OpenVmmHyperVVmState,
        _message: *const u16,
    ) {
        // SAFETY: Tests pass a live `Calls` as the context.
        let calls = unsafe { &*ctx.cast::<Calls>() };
        let _ = calls.state_tx.send((hr, state));
    }

    /// # Safety
    ///
    /// `ctx` must point to a live [`Calls`].
    unsafe extern "system" fn record_event(ctx: *mut c_void, event: *const OpenVmmHyperVEvent) {
        // SAFETY: Tests pass a live `Calls` as the context, and `event` is
        // valid for the duration of the call.
        let (calls, event) = unsafe { (&*ctx.cast::<Calls>(), *event) };
        let _ = calls.event_tx.send(event);
    }

    fn into_raw(harness: &mut MockServerHarness) -> *mut OpenVmmHyperVWorker {
        let worker = harness.worker.take().expect("worker");
        Box::into_raw(Box::new(AbiWorker::new(worker))).cast()
    }

    #[test]
    fn abi_null_worker_and_callback_guards() {
        let mut handle: HANDLE = ptr::null_mut();
        let mut pid: u32 = 0;
        let mut id = 0;
        let calls = Calls::new();
        let cb = Some(record_done as OpenVmmHyperVOnCompleteFn);
        let ctx = calls.ctx();
        let null = ptr::null_mut();

        // SAFETY: Explicitly testing null-pointer validation across every ABI fn.
        unsafe {
            assert_eq!(abi_destroy_worker(null, cb, ctx), win32::HR_POINTER);
            assert_eq!(
                abi_duplicate_process_handle(null, &mut handle),
                win32::HR_POINTER
            );
            assert_eq!(
                abi_duplicate_job_handle(null, &mut handle),
                win32::HR_POINTER
            );
            assert_eq!(abi_get_process_id(null, &mut pid), win32::HR_POINTER);
            assert_eq!(abi_initialize(null, cb, ctx, &mut id), win32::HR_POINTER);
            assert_eq!(abi_start(null, cb, ctx, &mut id), win32::HR_POINTER);
            assert_eq!(abi_pause(null, cb, ctx, &mut id), win32::HR_POINTER);
            assert_eq!(abi_resume(null, cb, ctx, &mut id), win32::HR_POINTER);
            assert_eq!(abi_shutdown(null, 0, cb, ctx, &mut id), win32::HR_POINTER);
            assert_eq!(
                abi_guest_shutdown(
                    null,
                    OpenVmmHyperVGuestPowerOp::PowerOff as u32,
                    0,
                    cb,
                    ctx,
                    &mut id
                ),
                win32::HR_POINTER
            );
            assert_eq!(abi_power_off(null, cb, ctx, &mut id), win32::HR_POINTER);
            assert_eq!(abi_cancel(null, 1), win32::HR_POINTER);
            assert_eq!(
                abi_query_state(null, Some(record_state), ctx),
                win32::HR_POINTER
            );
        }
        calls.assert_idle();
    }

    #[test]
    fn abi_get_last_error_message_sizing_and_surrogate_safe_truncation() {
        let mut harness = MockServerHarness::start(999, true);
        harness.worker().set_last_error_for_test("ab🦀c");
        let raw = into_raw(&mut harness);
        let calls = Calls::new();

        // SAFETY: `raw` is a live worker handle until `calls.destroy`.
        unsafe {
            // "ab🦀c" encodes to 5 UTF-16 code units: ['a', 'b', high, low, 'c'].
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
        }
        calls.destroy(raw);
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
        let raw = into_raw(&mut harness);
        let calls = Calls::new();
        let ctx = calls.ctx();
        let mut sequences = Vec::new();

        // SAFETY: `raw` is a live worker handle until `calls.destroy`, and
        // `calls` outlives every callback.
        unsafe {
            let mut pid = 0;
            assert_eq!(abi_get_process_id(raw, &mut pid), win32::HR_OK);
            assert_eq!(pid, 7777);

            // The mock worker has no job object.
            let mut job: HANDLE = ptr::null_mut();
            assert!(abi_duplicate_job_handle(raw, &mut job) < 0);
            assert!(job.is_null());

            // Synchronous rejects never invoke the callback.
            let mut id = 0;
            assert_eq!(abi_start(raw, None, ctx, &mut id), win32::HR_POINTER);
            assert_eq!(
                abi_start(raw, Some(record_done), ctx, ptr::null_mut()),
                win32::HR_POINTER
            );
            assert_eq!(abi_query_state(raw, None, ctx), win32::HR_POINTER);
            for bad in [0, 99] {
                assert_eq!(
                    abi_guest_shutdown(raw, bad, 0, Some(record_done), ctx, &mut id),
                    win32::HR_INVALIDARG
                );
            }
            calls.assert_idle();

            for (op, state) in [
                (
                    abi_start as OpenVmmHyperVOpFn,
                    OpenVmmHyperVVmState::Running,
                ),
                (abi_pause, OpenVmmHyperVVmState::Paused),
                (abi_resume, OpenVmmHyperVVmState::Running),
            ] {
                let done = calls.run(|cb, ctx, id| op(raw, cb, ctx, id));
                assert_eq!(done.hr, win32::HR_OK);
                assert!(done.message.is_none());
                sequences.push(done.sequence);
                assert_eq!(calls.state(raw), state);
            }

            let done = calls.run(|cb, ctx, id| {
                abi_guest_shutdown(
                    raw,
                    OpenVmmHyperVGuestPowerOp::Reboot as u32,
                    1,
                    cb,
                    ctx,
                    id,
                )
            });
            assert_eq!(done.hr, win32::HR_OK);
            sequences.push(done.sequence);

            let done = calls.run(|cb, ctx, id| abi_shutdown(raw, 0, cb, ctx, id));
            assert_eq!(done.hr, win32::HR_OK);
            sequences.push(done.sequence);

            for _ in 0..2 {
                let done = calls.run(|cb, ctx, id| abi_power_off(raw, cb, ctx, id));
                assert_eq!(done.hr, win32::HR_OK);
                sequences.push(done.sequence);
            }

            // Failures carry a message and no sequence.
            let done = calls.run(|cb, ctx, id| abi_start(raw, cb, ctx, id));
            assert_eq!(done.hr, win32::hr_from_win32(ERROR_INVALID_STATE));
            assert_eq!(done.sequence, 0);
            assert!(done.message.expect("message").contains("torn down"));

            // Cancelling an unknown or completed operation is a no-op.
            assert_eq!(abi_cancel(raw, u64::MAX), win32::HR_OK);
        }
        assert!(sequences.windows(2).all(|w| w[0] < w[1]), "{sequences:?}");

        calls.destroy(raw);
        calls.assert_idle();
        harness.shutdown_server();
    }

    #[test]
    fn abi_cancel_reports_e_abort_and_destroy_completes_last() {
        // The guest accepts ACPI shutdown but never halts.
        let mut harness = MockServerHarness::start_with_options(4545, true, false, None);
        let raw = into_raw(&mut harness);
        let calls = Calls::new();
        let ctx = calls.ctx();

        // SAFETY: `raw` is a live worker handle until `calls.destroy`, and
        // `calls` outlives every callback.
        unsafe {
            let done = calls.run(|cb, ctx, id| abi_start(raw, cb, ctx, id));
            assert_eq!(done.hr, win32::HR_OK);

            let mut shutdown_id = 0;
            let mut pause_id = 0;
            assert_eq!(
                abi_shutdown(raw, 0, Some(record_done), ctx, &mut shutdown_id),
                win32::HR_OK
            );
            assert_eq!(
                abi_pause(raw, Some(record_done), ctx, &mut pause_id),
                win32::HR_OK
            );
            assert!(pause_id > shutdown_id);
            assert_eq!(abi_cancel(raw, shutdown_id), win32::HR_OK);
            let done = calls.done();
            assert_eq!((done.id, done.hr), (shutdown_id, E_ABORT));
            assert!(done.message.is_some());

            // The queued pause is still outstanding when destroy starts; it is
            // aborted and its completion precedes destroy's.
            assert_eq!(
                abi_destroy_worker(raw, Some(record_done), ctx),
                win32::HR_OK
            );
            let pause = calls.done();
            assert_eq!(pause.id, pause_id);
            let destroyed = calls.done();
            assert_eq!((destroyed.id, destroyed.hr), (0, win32::HR_OK));
        }
        calls.assert_idle();
        harness.shutdown_server();
    }

    #[test]
    fn abi_guest_halt_is_forwarded_as_c_event() {
        let calls = Calls::new();
        let on_event = c_event_forwarder(record_event, calls.ctx());
        let mut harness = MockServerHarness::start_with_options(4646, true, true, Some(on_event));
        harness.trigger_guest_halt();
        let event = calls.event_rx.recv_timeout(WAIT).expect("event");
        assert_eq!(event.struct_size, size_of::<OpenVmmHyperVEvent>() as u32);
        assert_eq!(event.kind, OpenVmmHyperVEventKind::GuestHalted as u32);
        assert_ne!(event.sequence, 0);
        assert_eq!(event.has_exit_code, 0);

        let raw = into_raw(&mut harness);
        calls.destroy(raw);
        harness.shutdown_server();
    }

    #[test]
    fn dropped_completion_reports_e_abort_once() {
        let calls = Calls::new();
        drop(CCompletion::new(record_done, calls.ctx(), 42));
        let done = calls.done();
        assert_eq!((done.id, done.hr, done.sequence), (42, E_ABORT, 0));
        CCompletion::new(record_done, calls.ctx(), 43).complete(Ok(7));
        let done = calls.done();
        assert_eq!((done.id, done.hr, done.sequence), (43, win32::HR_OK, 7));
        calls.assert_idle();
    }
}
