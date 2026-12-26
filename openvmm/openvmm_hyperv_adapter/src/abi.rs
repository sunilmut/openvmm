// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Versioned C ABI exported by `openvmm_hyperv_adapter.dll`.
//!
//! Layout and calling conventions in this module must stay binary-compatible
//! with `include/openvmm_hyperv_abi.h`.

// UNSAFETY: Exports `#[unsafe(no_mangle)] extern "system"` FFI entry points and
// dereferences caller-supplied C pointers after explicit null/size validation.
#![expect(unsafe_code)]

use crate::config::ConfigError;
use crate::config::GuestPowerOp;
use crate::config::HostLaunchParams;
use crate::config::KvpPool;
use crate::config::SerialPipeMode;
use crate::config::WorkerConfig;
use crate::context::Adapter;
use crate::error::ErrorChain;
use crate::hcs_schema::MAX_HCS_JSON_BYTES;
use crate::magic;
use crate::magic::HandleKind;
use crate::magic::HandleMagic;
use crate::runtime;
use crate::runtime::CloseError;
use crate::trace;
use crate::trace::HostProvider;
use crate::trace::VmTrace;
use crate::win32;
use crate::worker::FormattedKvpIpInfo;
use crate::worker::HandleError;
use crate::worker::HeartbeatAppState;
use crate::worker::HeartbeatStatus;
use crate::worker::IcStatus;
use crate::worker::LaunchError;
use crate::worker::OpError;
use crate::worker::OpenVmmWorker;
use crate::worker::VmState;
use crate::worker::WorkerEvent;
use crate::worker::WorkerEventCallback;
use crate::worker::WorkerEventKind;
use crate::worker::WorkerOp;
use futures::StreamExt as _;
use guid::Guid;
use std::ffi::OsString;
use std::ffi::c_char;
use std::ffi::c_void;
use std::future::Future;
use std::io;
use std::marker::PhantomData;
use std::mem::ManuallyDrop;
use std::os::windows::ffi::OsStringExt as _;
use std::os::windows::io::OwnedHandle;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use thiserror::Error;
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

/// Runs `f` and returns `E_UNEXPECTED` if it panics. The panic goes to `trace`.
/// A function without a context has no provider to report it to.
fn ffi_try_hr<F>(trace: Option<&VmTrace>, f: F) -> HRESULT
where
    F: FnOnce() -> HRESULT,
{
    match std::panic::catch_unwind(AssertUnwindSafe(f)) {
        Ok(hr) => hr,
        Err(payload) => {
            if let Some(trace) = trace {
                trace.error(runtime::panic_payload_to_string(payload));
            }
            win32::HR_UNEXPECTED
        }
    }
}

fn ffi_try_void<F>(trace: &VmTrace, f: F)
where
    F: FnOnce(),
{
    if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(f)) {
        trace.error(runtime::panic_payload_to_string(payload));
    }
}

/// Runs `f` with the worker, or returns `E_POINTER` if the handle is null. A
/// panic in `f` goes to the worker's trace.
fn ffi_try_worker(abi: Option<&AbiWorker>, f: impl FnOnce(&AbiWorker) -> HRESULT) -> HRESULT {
    let Some(abi) = abi else {
        return win32::HR_POINTER;
    };
    ffi_try_hr(Some(abi.worker.trace().as_ref()), || f(abi))
}

/// Opaque handle to an adapter context, returned by
/// [`OpenVmmHyperVApiV1::create_context`].
///
/// A context registers the host's ETW provider and tracks the runtime threads
/// of the workers created from it. The adapter has no other state, so the host
/// may unload the DLL once every context is closed.
#[repr(C)]
pub struct OpenVmmHyperVContext {
    _private: [u8; 0],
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

/// Guest power operation invoked via
/// [`OpenVmmHyperVWorkerApiV1::guest_shutdown`].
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
/// Runs on the worker's IOCP thread. `event` is valid only for the
/// duration of the call. Implementations must be thread-safe and
/// non-blocking, and must not call `close_context` or unload the adapter.
/// Never runs after the worker's `worker.destroy` completion has been invoked.
pub type OpenVmmHyperVOnEventFn =
    unsafe extern "system" fn(context: *mut c_void, event: *const OpenVmmHyperVEvent);

/// Completion callback for an accepted asynchronous operation. Invoked exactly
/// once per accepted call.
///
/// `sequence` orders the completion against other completions and events of
/// the same worker (zero on failure and for `worker.destroy`). The same
/// threading rules as [`OpenVmmHyperVOnEventFn`] apply.
pub type OpenVmmHyperVOnCompleteFn = unsafe extern "system" fn(
    context: *mut c_void,
    operation_id: u64,
    result: HRESULT,
    sequence: u64,
);

/// Completion callback for [`OpenVmmHyperVWorkerApiV1::query_state`]. Invoked
/// exactly once per accepted call; `state` is valid only when `result`
/// succeeds.
pub type OpenVmmHyperVOnStateFn =
    unsafe extern "system" fn(context: *mut c_void, result: HRESULT, state: OpenVmmHyperVVmState);

/// Completion callback for asynchronous calls that return only a result.
/// Invoked exactly once per accepted call.
pub type OpenVmmHyperVOnResultFn = unsafe extern "system" fn(context: *mut c_void, result: HRESULT);

/// Completion callback for [`OpenVmmHyperVWorkerApiV1::kvp_enumerate`].
/// Invoked exactly once per accepted call. `key` and `value` are
/// NUL-terminated UTF-16 strings valid only for the duration of the call, and
/// non-null only when `result` succeeds. Past the last entry, `result` is
/// `HRESULT_FROM_WIN32(ERROR_NO_MORE_ITEMS)`.
pub type OpenVmmHyperVOnKvpItemFn = unsafe extern "system" fn(
    context: *mut c_void,
    result: HRESULT,
    key: *const u16,
    value: *const u16,
);

/// Completion callback for [`OpenVmmHyperVWorkerApiV1::kvp_get_ip_info`].
/// Invoked exactly once per accepted call. `info` is valid only for the
/// duration of the call, and non-null only when `result` succeeds.
pub type OpenVmmHyperVOnKvpIpInfoFn = unsafe extern "system" fn(
    context: *mut c_void,
    result: HRESULT,
    info: *const OpenVmmHyperVKvpIpInfo,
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
/// callback exactly once, on the worker's IOCP thread, possibly before the
/// call returns to the caller.
///
/// Return values and callbacks carry only an `HRESULT`. The adapter writes the
/// reason for each failure to the host's ETW provider.
#[repr(C)]
pub struct OpenVmmHyperVApiV1 {
    /// Set by the caller to the size of its table, at least
    /// `size_of::<OpenVmmHyperVApiV1>() as u32`. The adapter fills the V1
    /// table and sets this field to the V1 size.
    pub struct_size: u32,
    /// Populated with [`OPENVMM_HYPERV_ABI_VERSION`].
    pub abi_version: u32,
    /// Creates an adapter context that writes to the host's ETW provider in
    /// `host_params`. The host creates workers from the context and closes it
    /// with `close_context` before it unloads the DLL. Contexts are
    /// independent and may use different providers. On failure, writes null
    /// to `*context` when `context` is non-null.
    pub create_context: unsafe extern "system" fn(
        host_params: *const OpenVmmHyperVHostParams,
        context: *mut *mut OpenVmmHyperVContext,
    ) -> HRESULT,
    /// Joins the context's runtime threads and frees the context. Returns
    /// `S_OK` when the context is freed, `HRESULT_FROM_WIN32(ERROR_BUSY)`
    /// while a worker or callback of the context is outstanding, and
    /// `RPC_E_WRONG_THREAD` when called from an adapter callback. Any failure
    /// leaves the context valid, so the host can retry. While this function
    /// runs, and after it returns `S_OK`, the host must not pass the context
    /// to any function.
    pub close_context: unsafe extern "system" fn(context: *mut OpenVmmHyperVContext) -> HRESULT,
    /// Spawns `openvmm.exe` and returns the worker handle. Does not wait for
    /// the VM; call `worker.initialize` next.
    pub create_worker: unsafe extern "system" fn(
        context: *mut OpenVmmHyperVContext,
        params: *const OpenVmmHyperVCreateParams,
        worker: *mut *mut OpenVmmHyperVWorker,
    ) -> HRESULT,
    /// Functions that act on one worker.
    pub worker: OpenVmmHyperVWorkerApiV1,
}

/// Functions in [`OpenVmmHyperVApiV1::worker`]. Each acts on one worker
/// returned by [`OpenVmmHyperVApiV1::create_worker`].
#[repr(C)]
pub struct OpenVmmHyperVWorkerApiV1 {
    /// Connects to `openvmm.exe` and creates the VM paused (async).
    pub initialize: OpenVmmHyperVOpFn,
    /// Destroys the worker (async). The handle is invalid once the call
    /// returns. The completion (operation ID 0, sequence 0) runs after every
    /// other callback for this worker, and no callback for it runs afterwards.
    pub destroy: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Duplicates the worker's OS process handle into the calling process.
    /// The caller owns the new handle and closes it with `CloseHandle`.
    pub duplicate_process_handle: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        process_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Duplicates the worker's job object handle into the calling process.
    /// The caller owns the new handle and closes it with `CloseHandle`. The
    /// job kills `openvmm.exe` when its last handle closes.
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
    /// `operation` is an [`OpenVmmHyperVGuestPowerOp`] discriminant. Completes
    /// once the guest IC acknowledges the request, or with
    /// `HRESULT_FROM_WIN32(ERROR_NOT_READY)` when the guest cannot accept it
    /// yet, for example before its Shutdown IC connects.
    pub guest_shutdown: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        operation: u32,
        force: u8,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
        operation_id: *mut u64,
    ) -> HRESULT,
    /// Tears down the guest VM while leaving `openvmm.exe` alive until
    /// `destroy` (async).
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

/// Host information passed to [`OpenVmmHyperVApiV1::create_context`].
///
/// The adapter writes the context's TraceLogging events to the host's ETW
/// provider.
#[repr(C)]
pub struct OpenVmmHyperVHostParams {
    /// Must equal `size_of::<OpenVmmHyperVHostParams>() as u32`.
    pub struct_size: u32,
    /// Required nonzero GUID of the host's ETW provider.
    pub trace_provider_id: Guid,
    /// Reserved; must be zero.
    pub reserved: u32,
    /// Required UTF-8 NUL-terminated name of the host's ETW provider, at most
    /// 32,767 bytes long without the NUL.
    pub trace_provider_name: *const c_char,
    /// Keyword set on every adapter event.
    pub trace_keyword: u64,
}

/// Primary DLL entry point returning the versioned [`OpenVmmHyperVApiV1`] table.
///
/// The host finds this export with `GetProcAddress` and calls it before any
/// other adapter function. The call has no side effects other than writing
/// `api`; the host then calls `create_context`.
///
/// # Safety
///
/// `api` must point to properly aligned writable storage for an
/// [`OpenVmmHyperVApiV1`]. Its `struct_size` field must be initialized and
/// readable; the remaining fields may be uninitialized.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn OpenVmmHyperVGetApi(
    requested_abi_version: u32,
    api: *mut OpenVmmHyperVApiV1,
) -> HRESULT {
    ffi_try_hr(None, || {
        if api.is_null() {
            return win32::HR_POINTER;
        }
        if requested_abi_version != OPENVMM_HYPERV_ABI_VERSION {
            return win32::HR_NOINTERFACE;
        }

        // The size check also rejects a host built for a signature that
        // passed `OpenVmmHyperVHostParams` here; that structure is smaller.
        // SAFETY: The caller guarantees that `api` is aligned and that its
        // `struct_size` field is initialized and readable.
        let struct_size = unsafe { ptr::addr_of!((*api).struct_size).read() };
        let expected_size = size_of::<OpenVmmHyperVApiV1>() as u32;
        if struct_size < expected_size {
            return win32::HR_INVALIDARG;
        }

        let table = api_v1_table(expected_size);
        // SAFETY: The caller guarantees writable storage for the full ABI
        // table, and the size check above confirms it is large enough.
        unsafe {
            api.write(table);
        }
        win32::HR_OK
    })
}

fn api_v1_table(struct_size: u32) -> OpenVmmHyperVApiV1 {
    OpenVmmHyperVApiV1 {
        struct_size,
        abi_version: OPENVMM_HYPERV_ABI_VERSION,
        create_context: abi_create_context,
        close_context: abi_close_context,
        create_worker: abi_create_worker,
        worker: OpenVmmHyperVWorkerApiV1 {
            initialize: abi_initialize,
            destroy: abi_destroy_worker,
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
        },
    }
}

/// # Safety
///
/// `host_params` must be null or point to a properly aligned, readable
/// [`OpenVmmHyperVHostParams`] whose `trace_provider_name` is null or points
/// to a NUL-terminated string. `context` must be null or writable.
unsafe extern "system" fn abi_create_context(
    host_params: *const OpenVmmHyperVHostParams,
    context: *mut *mut OpenVmmHyperVContext,
) -> HRESULT {
    ffi_try_hr(None, || {
        if context.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: `context` is non-null and the caller guarantees that it is
        // writable.
        unsafe {
            *context = ptr::null_mut();
        }
        if host_params.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: The caller guarantees that `host_params` is aligned and
        // readable.
        let host = match unsafe { read_host_params(host_params) } {
            Ok(host) => host,
            Err(hr) => return hr,
        };
        let adapter = Adapter::new(&host);
        // SAFETY: As above. The host owns the reference until
        // `close_context` frees it.
        unsafe {
            *context = Arc::into_raw(adapter).cast_mut().cast();
        }
        win32::HR_OK
    })
}

/// # Safety
///
/// `context` must be null or a live context returned by `create_context` that
/// no other thread passes to an adapter function during this call.
unsafe extern "system" fn abi_close_context(context: *mut OpenVmmHyperVContext) -> HRESULT {
    ffi_try_hr(None, || {
        if context.is_null() {
            return win32::HR_POINTER;
        }
        // SAFETY: The caller guarantees that `context` is a live context.
        unsafe { magic::check(context.cast_const().cast(), HandleKind::Context) };
        // SAFETY: The pointer came from `Arc::into_raw` in
        // `abi_create_context`, and the host still owns that reference. The
        // `ManuallyDrop` keeps the reference unless the close succeeds.
        let adapter = ManuallyDrop::new(unsafe { Arc::from_raw(context.cast::<Adapter>()) });
        match runtime::join_stopped(&adapter) {
            Ok(()) => {}
            Err(CloseError::Busy) => return win32::hr_from_win32(ERROR_BUSY),
            Err(CloseError::OnRuntimeThread) => return RPC_E_WRONG_THREAD,
        }
        // `try_unwrap` frees the allocation that the handle points to when it
        // moves the adapter out, so the magic must die first.
        adapter.magic.kill();
        // The threads have stopped, so only the host should still hold a
        // reference. Keep the context if another reference exists.
        match Arc::try_unwrap(ManuallyDrop::into_inner(adapter)) {
            Ok(adapter) => {
                drop(adapter);
                win32::HR_OK
            }
            Err(adapter) => {
                adapter.magic.revive(HandleKind::Context);
                // Give the host's reference back.
                let _ = Arc::into_raw(adapter);
                win32::hr_from_win32(ERROR_BUSY)
            }
        }
    })
}

/// Clones the host's reference to `context`.
///
/// # Safety
///
/// `context` must be null or a live context returned by `create_context`.
unsafe fn clone_context(context: *mut OpenVmmHyperVContext) -> Option<Arc<Adapter>> {
    if context.is_null() {
        return None;
    }
    let context = context.cast_const().cast::<Adapter>();
    // SAFETY: Guaranteed by the caller.
    unsafe { magic::check(context.cast(), HandleKind::Context) };
    // SAFETY: The pointer came from `Arc::into_raw`, and the host's reference
    // keeps it alive for this call. The new reference is owned by the result.
    unsafe {
        Arc::increment_strong_count(context);
        Some(Arc::from_raw(context))
    }
}

/// # Safety
///
/// `context` must be null or a live context returned by `create_context`.
/// `params` must point to a valid [`OpenVmmHyperVCreateParams`] whose non-null
/// string pointers are NUL-terminated UTF-16, and `worker` must be writable.
unsafe extern "system" fn abi_create_worker(
    context: *mut OpenVmmHyperVContext,
    params: *const OpenVmmHyperVCreateParams,
    worker: *mut *mut OpenVmmHyperVWorker,
) -> HRESULT {
    // SAFETY: Forwarded under the same contract.
    let Some(adapter) = (unsafe { clone_context(context) }) else {
        if !worker.is_null() {
            // SAFETY: `worker` is non-null and the caller guarantees that it
            // is writable.
            unsafe {
                *worker = ptr::null_mut();
            }
        }
        return win32::HR_POINTER;
    };
    let trace = adapter.trace();
    ffi_try_hr(Some(&trace), || {
        // SAFETY: Forwarded under the same contract.
        match unsafe { create_worker(&adapter, params, worker) } {
            Ok(()) => win32::HR_OK,
            Err(err) => err.trace(&trace),
        }
    })
}

/// Why `create_worker` failed.
#[derive(Debug, Error)]
enum CreateErrorKind {
    #[error("worker out-parameter must not be null")]
    NullWorker,
    #[error("params must not be null")]
    NullParams,
    #[error("{0}")]
    InvalidParams(&'static str),
    #[error("failed to duplicate worker_process_token")]
    DuplicateToken(#[source] io::Error),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Launch(#[from] LaunchError),
}

impl CreateErrorKind {
    fn hr(&self) -> HRESULT {
        match self {
            Self::NullWorker | Self::NullParams => win32::HR_POINTER,
            Self::InvalidParams(_) | Self::Config(_) => win32::HR_INVALIDARG,
            Self::DuplicateToken(err) => {
                win32::hr_from_win32(err.raw_os_error().unwrap_or(87) as u32)
            }
            Self::Launch(err) => err.hr(),
        }
    }
}

/// A `create_worker` failure. No worker exists to report it, so
/// [`abi_create_worker`] traces it before returning its `HRESULT`.
struct CreateError {
    kind: CreateErrorKind,
    /// The VM's trace, once the configuration has a validated VM ID.
    trace: Option<Arc<VmTrace>>,
}

impl From<CreateErrorKind> for CreateError {
    fn from(kind: CreateErrorKind) -> Self {
        Self { kind, trace: None }
    }
}

impl CreateError {
    fn hr(&self) -> HRESULT {
        self.kind.hr()
    }

    /// Writes the failure to the host's ETW provider and returns its
    /// `HRESULT`. Without a VM trace, the event goes to `fallback`, whose
    /// `VmId` is empty.
    fn trace(self, fallback: &VmTrace) -> HRESULT {
        let hr = self.hr();
        let message = format!(
            "createWorker failed with HRESULT {:#010x}: {}",
            hr as u32,
            ErrorChain(&self.kind)
        );
        match self.trace {
            Some(trace) => trace.error(message),
            None => fallback.error(message),
        }
        hr
    }
}

/// # Safety
///
/// Same contract as [`abi_create_worker`].
unsafe fn create_worker(
    adapter: &Arc<Adapter>,
    params: *const OpenVmmHyperVCreateParams,
    worker: *mut *mut OpenVmmHyperVWorker,
) -> Result<(), CreateError> {
    if worker.is_null() {
        return Err(CreateErrorKind::NullWorker.into());
    }
    // SAFETY: `worker` is non-null per the check above.
    unsafe {
        *worker = ptr::null_mut();
    }
    // SAFETY: The FFI caller guarantees that the parameter struct and all
    // referenced input buffers remain readable for this call.
    let params = unsafe { validate_create_params(params) }?;
    let config = build_worker_config(adapter, params)?;

    // SAFETY: `worker` was checked for null and cleared above.
    unsafe { launch_abi_worker(config, worker) }
}

struct ValidatedCreateParams<'a> {
    params: &'a OpenVmmHyperVCreateParams,
    com1_pipe_mode: SerialPipeMode,
    vm_config_json: &'a [u8],
}

/// # Safety
///
/// `params` and every input buffer it references must be readable for the
/// duration of the call.
unsafe fn validate_create_params<'a>(
    params: *const OpenVmmHyperVCreateParams,
) -> Result<ValidatedCreateParams<'a>, CreateErrorKind> {
    if params.is_null() {
        return Err(CreateErrorKind::NullParams);
    }

    // SAFETY: The caller guarantees that `params` points to a readable struct.
    let params = unsafe { &*params };
    if params.struct_size != size_of::<OpenVmmHyperVCreateParams>() as u32 {
        return Err(CreateErrorKind::InvalidParams(
            "params.struct_size does not match OpenVmmHyperVCreateParams",
        ));
    }
    if params.reserved != [0; 3] {
        return Err(CreateErrorKind::InvalidParams(
            "params.reserved bytes must be zero",
        ));
    }

    let com1_pipe_mode = parse_serial_pipe_mode(params.com1_pipe_mode)?;
    // SAFETY: Covered by this function's caller contract.
    let vm_config_json = unsafe { read_vm_config_json(params) }?;
    Ok(ValidatedCreateParams {
        params,
        com1_pipe_mode,
        vm_config_json,
    })
}

fn parse_serial_pipe_mode(value: u8) -> Result<SerialPipeMode, CreateErrorKind> {
    match value {
        0 => Ok(SerialPipeMode::Auto),
        1 => Ok(SerialPipeMode::ServerOnly),
        2 => Ok(SerialPipeMode::ClientOnly),
        _ => Err(CreateErrorKind::InvalidParams(
            "params.com1_pipe_mode must be 0 (Auto), 1 (ServerOnly), or 2 (ClientOnly)",
        )),
    }
}

/// # Safety
///
/// `params.vm_config_json` must point to `vm_config_json_bytes` readable bytes.
unsafe fn read_vm_config_json(
    params: &OpenVmmHyperVCreateParams,
) -> Result<&[u8], CreateErrorKind> {
    if params.vm_config_json.is_null()
        || params.vm_config_json_bytes == 0
        || (params.vm_config_json_bytes as usize) > MAX_HCS_JSON_BYTES
    {
        return Err(CreateErrorKind::InvalidParams(
            "params.vm_config_json must be non-null with byte length in 1..=4MiB",
        ));
    }

    // SAFETY: Covered by this function's caller contract.
    Ok(unsafe {
        std::slice::from_raw_parts(params.vm_config_json, params.vm_config_json_bytes as usize)
    })
}

struct CreateWorkerPaths {
    vm_id: String,
    openvmm_path: PathBuf,
    firmware_path: PathBuf,
    log_directory: PathBuf,
}

/// # Safety
///
/// Each path and VM ID pointer must refer to a readable NUL-terminated UTF-16
/// string for the duration of the call.
unsafe fn read_create_worker_paths(
    params: &OpenVmmHyperVCreateParams,
) -> Result<CreateWorkerPaths, CreateErrorKind> {
    let invalid = CreateErrorKind::InvalidParams;
    // SAFETY: The ABI caller guarantees that each input string is readable.
    let Ok(vm_id) = (unsafe { read_required_wide_string(params.vm_id) }) else {
        return Err(invalid("params.vm_id is missing or invalid UTF-16"));
    };
    // SAFETY: The ABI caller guarantees that each input string is readable.
    let Ok(openvmm_path) = (unsafe { read_required_wide_path(params.openvmm_path) }) else {
        return Err(invalid("params.openvmm_path is missing or invalid"));
    };
    // SAFETY: The ABI caller guarantees that each input string is readable.
    let Ok(firmware_path) = (unsafe { read_required_wide_path(params.firmware_path) }) else {
        return Err(invalid("params.firmware_path is missing or invalid"));
    };
    // SAFETY: The ABI caller guarantees that each input string is readable.
    let Ok(log_directory) = (unsafe { read_required_wide_path(params.log_directory) }) else {
        return Err(invalid("params.log_directory is missing or invalid"));
    };

    Ok(CreateWorkerPaths {
        vm_id,
        openvmm_path,
        firmware_path,
        log_directory,
    })
}

/// # Safety
///
/// `handle` must be null or a valid live access-token handle.
unsafe fn duplicate_worker_token(handle: HANDLE) -> Result<Option<OwnedHandle>, CreateErrorKind> {
    if handle.is_null() {
        return Ok(None);
    }

    // SAFETY: The ABI caller guarantees a live access-token handle; this
    // duplicates it before the caller can close it.
    unsafe { win32::duplicate_raw_handle_owned(handle) }
        .map(Some)
        .map_err(CreateErrorKind::DuplicateToken)
}

fn build_worker_config(
    adapter: &Arc<Adapter>,
    params: ValidatedCreateParams<'_>,
) -> Result<WorkerConfig, CreateErrorKind> {
    // SAFETY: All pointer validity requirements come from the C ABI contract.
    let paths = unsafe { read_create_worker_paths(params.params) }?;
    // SAFETY: The ABI caller guarantees that this is a live access-token handle.
    let worker_process_token =
        unsafe { duplicate_worker_token(params.params.worker_process_token) }?;
    // SAFETY: The ABI caller guarantees that an optional restore path is a
    // NUL-terminated UTF-16 string that remains readable for this call.
    let restore_from_dir = unsafe {
        read_optional_wide_os_string(params.params.restore_directory)
            .map(|path| path.map(PathBuf::from))
    }
    .map_err(|_| CreateErrorKind::InvalidParams("params.restore_directory is invalid"))?;
    let on_event = params.params.on_event.map(|callback| {
        let trace = Arc::new(VmTrace::new(Arc::clone(adapter), paths.vm_id.clone()));
        c_event_forwarder(trace, callback, params.params.on_event_context)
    });
    let host = HostLaunchParams {
        vm_id: paths.vm_id,
        openvmm_path: paths.openvmm_path,
        firmware_path: paths.firmware_path,
        log_directory: paths.log_directory,
        com1_pipe_mode: params.com1_pipe_mode,
        worker_process_token,
        on_event,
        restore_from_dir,
    };

    Ok(WorkerConfig::from_hcs_json(
        adapter,
        host,
        params.vm_config_json,
    )?)
}

/// # Safety
///
/// `worker` must point to writable storage for an ABI worker pointer.
unsafe fn launch_abi_worker(
    config: WorkerConfig,
    worker: *mut *mut OpenVmmHyperVWorker,
) -> Result<(), CreateError> {
    let trace = config.trace.clone();
    let instance = OpenVmmWorker::spawn(config).map_err(|err| CreateError {
        kind: err.into(),
        trace: Some(trace),
    })?;
    let boxed = Box::new(AbiWorker::new(instance));
    // SAFETY: The caller checked `worker` and transfers ownership to the ABI
    // caller, who releases it through `worker.destroy`.
    unsafe {
        worker.write(Box::into_raw(boxed).cast::<OpenVmmHyperVWorker>());
    }
    Ok(())
}

/// Adapts a C event callback to a [`WorkerEventCallback`]. A panic in the
/// callback goes to `trace`.
fn c_event_forwarder(
    trace: Arc<VmTrace>,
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
        ffi_try_void(&trace, || {
            // SAFETY: The caller of `create_worker` guarantees that `on_event`
            // is thread-safe and that `context` remains valid until the
            // `worker.destroy` completion, which runs after the event task
            // finishes.
            unsafe { callback(context as *mut c_void, &c_event) }
        });
    })
}

/// Worker state behind an [`OpenVmmHyperVWorker`] handle.
///
/// `#[repr(C)]` keeps `magic` at offset 0 of the handle.
#[repr(C)]
struct AbiWorker {
    /// Checked by [`worker_ref`] on each host call that takes the handle.
    magic: HandleMagic,
    worker: OpenVmmWorker,
    /// Each callback-forwarding task holds a clone; `worker.destroy` waits for
    /// all of them so its completion is the worker's last callback.
    forwarders: mesh::Sender<()>,
    forwarders_done: mesh::Receiver<()>,
}

impl AbiWorker {
    fn new(worker: OpenVmmWorker) -> Self {
        let (forwarders, forwarders_done) = mesh::channel();
        Self {
            magic: HandleMagic::new(HandleKind::Worker),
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
    trace: Arc<VmTrace>,
    callback: OpenVmmHyperVOnCompleteFn,
    context: usize,
    operation_id: u64,
    pending: bool,
}

impl CCompletion {
    fn new(
        trace: Arc<VmTrace>,
        callback: OpenVmmHyperVOnCompleteFn,
        context: *mut c_void,
        operation_id: u64,
    ) -> Self {
        Self {
            trace,
            callback,
            context: context as usize,
            operation_id,
            pending: true,
        }
    }

    fn complete(mut self, result: Result<u64, OpError>) {
        let (hr, sequence) = match result {
            Ok(sequence) => (win32::HR_OK, sequence),
            // The worker traced the failure.
            Err(err) => (err.hr(), 0),
        };
        self.pending = false;
        self.invoke(hr, sequence);
    }

    fn invoke(&self, hr: HRESULT, sequence: u64) {
        ffi_try_void(&self.trace, || {
            // SAFETY: The caller of the accepting function guarantees that
            // `callback` is thread-safe and that `context` stays valid until
            // the callback runs.
            unsafe {
                (self.callback)(self.context as *mut c_void, self.operation_id, hr, sequence);
            }
        });
    }
}

impl Drop for CCompletion {
    fn drop(&mut self) {
        if self.pending {
            self.pending = false;
            self.trace.error(format_args!(
                "operation {} abandoned before completion",
                self.operation_id
            ));
            self.invoke(E_ABORT, 0);
        }
    }
}

/// Owns a host callback that receives a result. The callback runs exactly
/// once: with the result, with `E_UNEXPECTED` if `deliver` panics, or with
/// `E_ABORT` if this is dropped first.
///
/// `deliver` must invoke the C callback as its last step and must not panic
/// for an `Err` input. A panic in `deliver` then means that the callback did
/// not run.
struct HostCallback<T, D: Fn(Result<T, HRESULT>)> {
    trace: Arc<VmTrace>,
    deliver: D,
    pending: bool,
    _result: PhantomData<fn(T)>,
}

impl<T, D: Fn(Result<T, HRESULT>)> HostCallback<T, D> {
    fn new(trace: Arc<VmTrace>, deliver: D) -> Self {
        Self {
            trace,
            deliver,
            pending: true,
            _result: PhantomData,
        }
    }

    fn complete(mut self, result: Result<T, HRESULT>) {
        self.pending = false;
        if let Err(payload) = std::panic::catch_unwind(AssertUnwindSafe(|| (self.deliver)(result)))
        {
            self.trace.error(runtime::panic_payload_to_string(payload));
            self.fail(win32::HR_UNEXPECTED);
        }
    }

    fn fail(&self, hr: HRESULT) {
        ffi_try_void(&self.trace, || (self.deliver)(Err(hr)));
    }
}

impl<T, D: Fn(Result<T, HRESULT>)> Drop for HostCallback<T, D> {
    fn drop(&mut self) {
        if self.pending {
            self.pending = false;
            self.trace
                .error("host callback abandoned before completion");
            self.fail(E_ABORT);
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

/// Returns the worker behind a handle, or `None` if it is null. Fails fast if
/// the handle is not a live worker.
///
/// # Safety
///
/// `worker` must be null or a live handle returned by `abi_create_worker`.
unsafe fn worker_ref<'a>(worker: *const OpenVmmHyperVWorker) -> Option<&'a AbiWorker> {
    if worker.is_null() {
        return None;
    }
    // SAFETY: Guaranteed by the caller.
    unsafe { magic::check(worker.cast(), HandleKind::Worker) };
    // SAFETY: Guaranteed by the caller.
    unsafe { worker.cast::<AbiWorker>().as_ref() }
}

/// Submits `op` and forwards its result to `on_complete`.
///
/// # Safety
///
/// `operation_id` must be null or writable.
unsafe fn submit_op(
    abi: &AbiWorker,
    op: WorkerOp,
    on_complete: Option<OpenVmmHyperVOnCompleteFn>,
    context: *mut c_void,
    operation_id: *mut u64,
) -> HRESULT {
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
    let trace = Arc::clone(abi.worker.trace());
    let completion = CCompletion::new(Arc::clone(&trace), callback, context, id);
    let guard = abi.forwarders.clone();
    runtime::spawn_contained(
        abi.worker.driver(),
        trace,
        format!("openvmm-op-{id}"),
        async move {
            completion.complete(pending.await.map(|c| c.sequence));
            drop(guard);
        },
    )
    .detach();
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        // SAFETY: Forwarded under the same contract.
        unsafe {
            submit_op(
                abi,
                WorkerOp::Initialize,
                on_complete,
                context,
                operation_id,
            )
        }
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
    // SAFETY: Guaranteed by the caller.
    let Some(abi) = (unsafe { worker_ref(worker) }) else {
        return win32::HR_POINTER;
    };
    // Clone the trace first. The closure frees the worker.
    let trace = Arc::clone(abi.worker.trace());
    ffi_try_hr(Some(trace.as_ref()), || {
        let Some(callback) = on_complete else {
            return win32::HR_POINTER;
        };
        abi.magic.kill();
        // SAFETY: `worker` was returned by `abi_create_worker` via `Box::into_raw`
        // and is destroyed at most once.
        let abi = unsafe { Box::from_raw(worker.cast::<AbiWorker>()) };
        let AbiWorker {
            magic: _,
            worker,
            forwarders,
            mut forwarders_done,
        } = *abi;
        let driver = worker.driver().clone();
        let destroyed = worker.destroy();
        drop(forwarders);
        let completion = CCompletion::new(Arc::clone(&trace), callback, context, 0);
        runtime::spawn_contained(&driver, Arc::clone(&trace), "openvmm-destroy", async move {
            destroyed.await;
            // The actor has completed every operation, so each forwarding
            // task finishes and drops its sender.
            while forwarders_done.next().await.is_some() {}
            completion.complete(Ok(0));
        })
        .detach();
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        // SAFETY: Guaranteed by the caller.
        unsafe { write_handle(process_handle, || abi.worker.duplicate_process_handle()) }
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        // SAFETY: Guaranteed by the caller.
        unsafe { write_handle(job_handle, || abi.worker.duplicate_job_handle()) }
    })
}

/// Writes the handle from `duplicate` to `out`. Checks `out` first, so a null
/// pointer duplicates nothing.
///
/// # Safety
///
/// `out` must be null or writable.
unsafe fn write_handle(
    out: *mut HANDLE,
    duplicate: impl FnOnce() -> Result<HANDLE, HandleError>,
) -> HRESULT {
    if out.is_null() {
        return win32::HR_POINTER;
    }
    match duplicate() {
        Ok(handle) => {
            // SAFETY: `out` is non-null and writable.
            unsafe { *out = handle };
            win32::HR_OK
        }
        Err(err) => {
            // SAFETY: `out` is non-null and writable.
            unsafe { *out = ptr::null_mut() };
            err.hr()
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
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
            // SAFETY: Guaranteed by the caller.
            let abi = unsafe { worker_ref(worker) };
            ffi_try_worker(abi, |abi| {
                // SAFETY: Forwarded under the same contract.
                unsafe { submit_op(abi, $op, on_complete, context, operation_id) }
            })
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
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
        unsafe { submit_op(abi, op, on_complete, context, operation_id) }
    })
}

/// Runs `fut` on the worker's IOCP thread and hands its result to `deliver`, which
/// invokes the caller's C callback. A panic in `fut` reports `E_UNEXPECTED`.
/// The forwarder guard makes `worker.destroy` wait for the callback.
fn spawn_callback<T, E, F, D>(abi: &AbiWorker, name: &'static str, fut: F, deliver: D)
where
    T: Send + 'static,
    E: std::error::Error + Send + 'static,
    F: Future<Output = Result<T, E>> + Send + 'static,
    D: Fn(Result<T, HRESULT>) + Send + 'static,
{
    let trace = Arc::clone(abi.worker.trace());
    // Created before the spawn, so that a task that never runs reports
    // `E_ABORT`.
    let callback = HostCallback::new(Arc::clone(&trace), deliver);
    let guard = abi.forwarders.clone();
    runtime::spawn_contained(abi.worker.driver(), Arc::clone(&trace), name, async move {
        let res = match runtime::contain_panic(&trace, name, fut).await {
            // The worker traced the failure.
            Some(res) => res.map_err(|err| win32::hr_from_error(&err)),
            None => Err(win32::HR_UNEXPECTED),
        };
        callback.complete(res);
        drop(guard);
    })
    .detach();
}

/// Reports a result-only completion to an [`OpenVmmHyperVOnResultFn`].
fn deliver_result(
    callback: OpenVmmHyperVOnResultFn,
    context: usize,
) -> impl Fn(Result<(), HRESULT>) + Send + 'static {
    move |res| {
        let hr = res.err().unwrap_or(win32::HR_OK);
        // SAFETY: The caller of the accepting function guarantees that
        // `callback` is thread-safe and `context` stays valid until the
        // callback runs.
        unsafe { callback(context as *mut c_void, hr) }
    }
}

fn read_ic_status(abi: &AbiWorker) -> Result<IcStatus, HRESULT> {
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        if status.is_null() || app_state.is_null() {
            return win32::HR_POINTER;
        }
        match read_ic_status(abi) {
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
/// `connected` must be null or writable.
unsafe fn write_ic_connected(
    abi: &AbiWorker,
    connected: *mut u8,
    select: fn(&IcStatus) -> bool,
) -> HRESULT {
    if connected.is_null() {
        return win32::HR_POINTER;
    }
    match read_ic_status(abi) {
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
/// `worker` must be a live handle returned by `abi_create_worker`, and
/// `connected` must be writable.
unsafe extern "system" fn abi_get_kvp_status(
    worker: *const OpenVmmHyperVWorker,
    connected: *mut u8,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        // SAFETY: Forwarded under the same contract.
        unsafe { write_ic_connected(abi, connected, |ic| ic.kvp_connected) }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`, and
/// `connected` must be writable.
unsafe extern "system" fn abi_get_shutdown_ic_status(
    worker: *const OpenVmmHyperVWorker,
    connected: *mut u8,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        // SAFETY: Forwarded under the same contract.
        unsafe { write_ic_connected(abi, connected, |ic| ic.shutdown_connected) }
    })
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        let Some(callback) = on_item else {
            return win32::HR_POINTER;
        };
        let Ok(pool) = KvpPool::try_from(pool) else {
            return win32::HR_INVALIDARG;
        };
        let context = context as usize;
        let fut = abi.worker.kvp_enumerate(pool, index);
        spawn_callback(abi, "openvmm-kvp-enumerate", fut, move |res| {
            // Past the last entry is the normal end of an enumeration, not a
            // failure, so it is not traced.
            let res = res.and_then(|item| {
                item.map(|(key, value)| (to_wide_nul(&key), to_wide_nul(&value)))
                    .ok_or(win32::hr_from_win32(ERROR_NO_MORE_ITEMS))
            });
            let (hr, key, value) = match &res {
                Ok((key, value)) => (win32::HR_OK, key.as_ptr(), value.as_ptr()),
                Err(hr) => (*hr, ptr::null(), ptr::null()),
            };
            // SAFETY: The caller of `kvp_enumerate` guarantees that
            // `callback` is thread-safe and `context` stays valid until the
            // callback runs.
            unsafe { callback(context as *mut c_void, hr, key, value) }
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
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
        let trace = Arc::clone(abi.worker.trace());
        let fut = abi.worker.kvp_get_ip_info(mac);
        spawn_callback(abi, "openvmm-kvp-get-ip-info", fut, move |res| {
            let res = res.and_then(|info| {
                kvp_ip_info_to_c(&info).ok_or_else(|| {
                    trace.error("guest IP configuration does not fit OpenVmmHyperVKvpIpInfo");
                    win32::hr_from_win32(ERROR_INSUFFICIENT_BUFFER)
                })
            });
            let (hr, info) = match &res {
                Ok(info) => (win32::HR_OK, ptr::from_ref::<OpenVmmHyperVKvpIpInfo>(info)),
                Err(hr) => (*hr, ptr::null()),
            };
            // SAFETY: The caller of `kvp_get_ip_info` guarantees that
            // `callback` is thread-safe and `context` stays valid until the
            // callback runs.
            unsafe { callback(context as *mut c_void, hr, info) }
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        // SAFETY: Forwarded under the same contract.
        unsafe { submit_op(abi, op, on_complete, context, operation_id) }
    })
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        let Ok(operation) = GuestPowerOp::try_from(operation) else {
            return win32::HR_INVALIDARG;
        };
        let op = WorkerOp::GuestShutdown {
            operation,
            force: force != 0,
        };
        // SAFETY: Forwarded under the same contract.
        unsafe { submit_op(abi, op, on_complete, context, operation_id) }
    })
}

/// # Safety
///
/// `worker` must be a live handle returned by `abi_create_worker`.
unsafe extern "system" fn abi_cancel(
    worker: *mut OpenVmmHyperVWorker,
    operation_id: u64,
) -> HRESULT {
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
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
    // SAFETY: Guaranteed by the caller.
    let abi = unsafe { worker_ref(worker) };
    ffi_try_worker(abi, |abi| {
        let Some(callback) = on_state else {
            return win32::HR_POINTER;
        };
        spawn_query_state_forwarder(abi, callback, context as usize);
        win32::HR_OK
    })
}

fn spawn_query_state_forwarder(abi: &AbiWorker, callback: OpenVmmHyperVOnStateFn, context: usize) {
    let query = abi.worker.query_state();
    spawn_callback(abi, "openvmm-query-state", query, move |res| {
        let (hr, state) = match res {
            Ok(state) => (win32::HR_OK, OpenVmmHyperVVmState::from(state)),
            Err(hr) => (hr, OpenVmmHyperVVmState::Uninitialized),
        };
        // SAFETY: The caller of `query_state` guarantees that `callback` is
        // thread-safe and `context` stays valid until the callback.
        unsafe { callback(context as *mut c_void, hr, state) }
    });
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

/// Reads and validates [`OpenVmmHyperVHostParams`].
///
/// # Safety
///
/// `params` must be aligned, and its `struct_size` field must be readable. If
/// `struct_size` is correct, the whole structure must be readable, and
/// `trace_provider_name` must be null or point to a NUL-terminated string.
unsafe fn read_host_params(
    params: *const OpenVmmHyperVHostParams,
) -> Result<HostProvider, HRESULT> {
    // SAFETY: The caller guarantees that `struct_size` is aligned and
    // readable.
    let struct_size = unsafe { ptr::addr_of!((*params).struct_size).read() };
    if struct_size != size_of::<OpenVmmHyperVHostParams>() as u32 {
        return Err(win32::HR_INVALIDARG);
    }
    // SAFETY: The size check passed, so the caller guarantees that the whole
    // structure is readable.
    let params = unsafe { &*params };
    if params.reserved != 0 || params.trace_provider_id == Guid::ZERO {
        return Err(win32::HR_INVALIDARG);
    }
    // SAFETY: The caller guarantees that `trace_provider_name` is null or
    // points to a NUL-terminated string.
    let name = unsafe { read_provider_name(params.trace_provider_name) }?;
    Ok(HostProvider {
        id: params.trace_provider_id,
        name,
        keyword: params.trace_keyword,
    })
}

/// Reads a nonempty UTF-8 provider name of at most
/// [`trace::MAX_PROVIDER_NAME_BYTES`] bytes.
///
/// # Safety
///
/// If non-null, `ptr` must point to a NUL-terminated string.
unsafe fn read_provider_name(ptr: *const c_char) -> Result<String, HRESULT> {
    if ptr.is_null() {
        return Err(win32::HR_INVALIDARG);
    }
    let ptr = ptr.cast::<u8>();
    let mut len = 0;
    // Scan at most one byte past the longest valid name.
    while len <= trace::MAX_PROVIDER_NAME_BYTES {
        // SAFETY: The caller guarantees a NUL terminator, and the scan stops
        // at the first one.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    if len == 0 || len > trace::MAX_PROVIDER_NAME_BYTES {
        return Err(win32::HR_INVALIDARG);
    }
    // SAFETY: `ptr` has `len` readable bytes before the NUL.
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| win32::HR_INVALIDARG)
}

#[cfg(test)]
mod tests;
