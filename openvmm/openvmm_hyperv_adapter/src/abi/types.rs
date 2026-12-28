// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! `#[repr(C)]` types of the C ABI. Each one mirrors a declaration in
//! `include/openvmm_hyperv_abi.h`.

use crate::config::GuestPowerOp;
use crate::config::SerialPipeMode;
use crate::win32;
use crate::worker::FormattedKvpIpInfo;
use crate::worker::HeartbeatAppState;
use crate::worker::HeartbeatStatus;
use crate::worker::VmState;
use guid::Guid;
use std::ffi::c_char;
use std::ffi::c_void;
use thiserror::Error;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::HRESULT;

/// Version of the `OpenVmmHyperVApiV1` ABI contract.
pub const OPENVMM_HYPERV_ABI_VERSION_1: u32 = 1;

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

/// Opaque handle to a worker, returned by
/// [`OpenVmmHyperVApiV1::create_worker`] and released by
/// [`OpenVmmHyperVWorkerApiV1::destroy`].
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

/// Defines a `#[repr(u32)]` enum that the host passes in, with a
/// `TryFrom<u32>` that accepts exactly the listed values. Listing each variant
/// once keeps the enum and its conversion in sync.
macro_rules! abi_input_enum {
    (
        $(#[$meta:meta])*
        pub enum $name:ident {
            $(
                $(#[$variant_meta:meta])*
                $variant:ident = $value:literal,
            )*
        }
    ) => {
        $(#[$meta])*
        #[repr(u32)]
        #[derive(Debug, Copy, Clone, Eq, PartialEq)]
        pub enum $name {
            $(
                $(#[$variant_meta])*
                $variant = $value,
            )*
        }

        impl TryFrom<u32> for $name {
            type Error = InvalidEnumValue;

            fn try_from(value: u32) -> Result<Self, Self::Error> {
                match value {
                    $($value => Ok(Self::$variant),)*
                    _ => Err(InvalidEnumValue {
                        name: stringify!($name),
                        value,
                    }),
                }
            }
        }
    };
}

abi_input_enum! {
    /// Named-pipe connection mode for COM1 and COM2, stored in
    /// [`OpenVmmHyperVCreateParams::com1_pipe_mode`].
    pub enum OpenVmmHyperVSerialPipeMode {
        /// Match Hyper-V: connect as a named-pipe client when the pipe already
        /// exists, otherwise create the pipe server.
        Auto = 0,
        /// Always create the named pipe as a server (`FILE_CREATE`).
        ServerOnly = 1,
        /// Always connect as a client to an already-created named pipe server.
        ClientOnly = 2,
    }
}

impl From<OpenVmmHyperVSerialPipeMode> for SerialPipeMode {
    fn from(mode: OpenVmmHyperVSerialPipeMode) -> Self {
        match mode {
            OpenVmmHyperVSerialPipeMode::Auto => Self::Auto,
            OpenVmmHyperVSerialPipeMode::ServerOnly => Self::ServerOnly,
            OpenVmmHyperVSerialPipeMode::ClientOnly => Self::ClientOnly,
        }
    }
}

abi_input_enum! {
    /// Guest power operation invoked via
    /// [`OpenVmmHyperVWorkerApiV1::guest_shutdown`].
    pub enum OpenVmmHyperVGuestPowerOp {
        /// Cooperative guest power-off via Hyper-V Shutdown IC.
        PowerOff = 1,
        /// Cooperative guest reboot via Hyper-V Shutdown IC.
        Reboot = 2,
        /// Cooperative guest hibernate via Hyper-V Shutdown IC.
        Hibernate = 3,
    }
}

impl From<OpenVmmHyperVGuestPowerOp> for GuestPowerOp {
    fn from(op: OpenVmmHyperVGuestPowerOp) -> Self {
        match op {
            OpenVmmHyperVGuestPowerOp::PowerOff => Self::PowerOff,
            OpenVmmHyperVGuestPowerOp::Reboot => Self::Reboot,
            OpenVmmHyperVGuestPowerOp::Hibernate => Self::Hibernate,
        }
    }
}

/// A value that is not one of the values a C ABI enum defines.
#[derive(Debug, Error)]
#[error("invalid {name} value {value}")]
pub struct InvalidEnumValue {
    name: &'static str,
    value: u32,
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

impl OpenVmmHyperVKvpIpInfo {
    /// Converts guest IP configuration to its C layout; `None` if a string
    /// does not fit its inline array.
    pub(super) fn from_formatted(info: &FormattedKvpIpInfo) -> Option<Box<Self>> {
        let mut out = Box::new(Self {
            struct_size: size_of::<Self>() as u32,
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

    /// Converts the host's settings to guest IP configuration. Fails with
    /// `E_INVALIDARG` if `struct_size` is wrong or a string is not valid
    /// UTF-16. The origins are not sent to the guest.
    pub(super) fn to_formatted(&self) -> Result<FormattedKvpIpInfo, HRESULT> {
        if self.struct_size != size_of::<Self>() as u32 {
            return Err(win32::HR_INVALIDARG);
        }
        Ok(FormattedKvpIpInfo {
            address_family: self.address_family,
            dhcp_enabled: self.dhcp_enabled != 0,
            origins: Vec::new(),
            ip_addresses: read_fixed_wide_string(&self.ip_addresses)?,
            subnets: read_fixed_wide_string(&self.subnets)?,
            gateways: read_fixed_wide_string(&self.gateways)?,
            dns_servers: read_fixed_wide_string(&self.dns_servers)?,
        })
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

/// Kind of an unsolicited worker event.
#[repr(u32)]
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum OpenVmmHyperVEventKind {
    /// The guest halted on its own, or during a host-requested stop that failed.
    GuestHalted = 1,
    /// The `openvmm.exe` worker process exited. The adapter terminates it with
    /// exit code 1067 (`ERROR_PROCESS_ABORTED`) when its VM fails.
    WorkerExited = 2,
    /// The guest rebooted; the VM was reset in place and keeps running.
    GuestReset = 3,
}

/// Unsolicited worker event passed to [`OpenVmmHyperVOnEventFn`].
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct OpenVmmHyperVEvent {
    /// Set by the adapter to `size_of::<OpenVmmHyperVEvent>()`.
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
/// Runs on the worker's IOCP thread, and can run concurrently for different
/// workers. `event` is valid only for the duration of the call.
/// Implementations must be thread-safe and non-blocking, and must not call
/// `close_context` or unload the adapter. Never runs after the worker's
/// `worker.destroy` completion has been invoked.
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

/// Signature shared by asynchronous operations without extra arguments. On
/// success, writes the operation ID (usable with
/// [`OpenVmmHyperVWorkerApiV1::cancel`]) before the completion can run.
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

/// Parameters passed to [`OpenVmmHyperVApiV1::create_worker`].
#[repr(C)]
pub struct OpenVmmHyperVCreateParams {
    /// Must equal `size_of::<OpenVmmHyperVCreateParams>() as u32`.
    pub struct_size: u32,
    /// Required UTF-16 NUL-terminated VM GUID string (without braces).
    pub vm_id: *const u16,
    /// Required UTF-16 NUL-terminated path to `openvmm.exe`. The image must be
    /// signed by Microsoft (see the README); otherwise `create_worker` fails
    /// with the WinTrust `HRESULT`, such as `TRUST_E_NOSIGNATURE`.
    pub openvmm_path: *const u16,
    /// Required UTF-16 NUL-terminated absolute path to UEFI firmware (`MSVM.fd`).
    pub firmware_path: *const u16,
    /// Required UTF-16 NUL-terminated directory for logs and sockets. It must
    /// not contain a comma. Each worker's TTRPC socket is created under
    /// `run\<nonce>` in this directory, and the full socket path must fit the
    /// Win32 `AF_UNIX` limit of 107 bytes.
    pub log_directory: *const u16,
    /// Required UTF-8 Windows HCS `Schema::ComputeSystem` JSON buffer.
    pub vm_config_json: *const u8,
    /// Byte length of `vm_config_json` (must be `1..=MAX_HCS_JSON_BYTES`).
    pub vm_config_json_bytes: u32,
    /// Named-pipe connection mode for COM1 and COM2, an
    /// [`OpenVmmHyperVSerialPipeMode`] discriminant. The name predates COM2
    /// support.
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

/// Function table returned by
/// [`OpenVmmHyperVGetApi`](super::OpenVmmHyperVGetApi) for ABI version 1.
///
/// Asynchronous functions follow one contract: a call that fails returns an
/// error and never invokes its callback; a call that succeeds invokes its
/// callback exactly once, on the worker's IOCP thread, possibly before the
/// call returns to the caller. Operations on a worker run in submission order;
/// callbacks for different operations may be invoked in any order, so order
/// them by `sequence`. The callback and, where present, `operation_id` are
/// required; a null one fails the call with `E_POINTER`.
///
/// Return values and callbacks carry only an `HRESULT`. The adapter writes the
/// reason for each failure to the host's ETW provider.
#[repr(C)]
pub struct OpenVmmHyperVApiV1 {
    /// Set by the caller to the size of its table, at least
    /// `size_of::<OpenVmmHyperVApiV1>() as u32`. The adapter fills the V1
    /// table and sets this field to the V1 size.
    pub struct_size: u32,
    /// Populated with [`OPENVMM_HYPERV_ABI_VERSION_1`].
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
    /// Frees the context once all of its workers are destroyed and all of
    /// its runtime threads have exited. `wait_handle` must be non-null; it
    /// receives null unless this returns `E_PENDING`. Returns:
    ///
    /// - `S_OK` when the context is freed.
    /// - `E_PENDING` while a runtime thread is still exiting.
    ///   `*wait_handle` then holds a handle, with only `SYNCHRONIZE` access,
    ///   that is signaled once that thread has exited. The host waits on it,
    ///   closes it, and calls again.
    /// - `HRESULT_FROM_WIN32(ERROR_BUSY)` while a worker of the context has
    ///   not finished `worker.destroy`, or something else still holds the
    ///   context.
    /// - `RPC_E_WRONG_THREAD` when called from an adapter callback.
    ///
    /// Any failure leaves the context valid. While this function runs, and
    /// after it returns `S_OK`, the host must not pass the context to any
    /// function.
    pub close_context: unsafe extern "system" fn(
        context: *mut OpenVmmHyperVContext,
        wait_handle: *mut HANDLE,
    ) -> HRESULT,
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
    /// Destroys the worker (async). On success the handle is invalid once the
    /// call returns; on failure it stays valid. The completion (operation ID
    /// 0, sequence 0) runs after every other callback for this worker, and no
    /// callback for it runs afterwards.
    pub destroy: unsafe extern "system" fn(
        worker: *mut OpenVmmHyperVWorker,
        on_complete: Option<OpenVmmHyperVOnCompleteFn>,
        context: *mut c_void,
    ) -> HRESULT,
    /// Duplicates the worker's OS process handle into the calling process.
    /// The caller owns the new handle and closes it with `CloseHandle`. On
    /// failure, sets the output handle to null unless the output pointer is
    /// null.
    pub duplicate_process_handle: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        process_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Duplicates the worker's job object handle into the calling process.
    /// The caller owns the new handle and closes it with `CloseHandle`. The
    /// job kills `openvmm.exe` when its last handle closes. On failure, sets
    /// the output handle to null unless the output pointer is null.
    pub duplicate_job_handle: unsafe extern "system" fn(
        worker: *const OpenVmmHyperVWorker,
        job_handle: *mut HANDLE,
    ) -> HRESULT,
    /// Writes the OS process identifier of the worker's `openvmm.exe` child.
    /// Fails with `E_POINTER` when `process_id` is null.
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
    /// `force != 0` sets the IC's force flag, whose meaning is up to the
    /// guest; unlike `shutdown`, it never tears the VM down. Completes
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
    /// `E_ABORT`. A cancel for a completed or unknown operation has no effect.
    /// Abort only means the adapter stopped waiting; a command already sent to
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

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    // Values of `OpenVmmHyperVGuestPowerOp` and `OpenVmmHyperVSerialPipeMode`
    // in `openvmm_hyperv_abi.h`.
    const HEADER_POWER_OFF: u32 = 1;
    const HEADER_REBOOT: u32 = 2;
    const HEADER_HIBERNATE: u32 = 3;
    const HEADER_PIPE_AUTO: u32 = 0;
    const HEADER_PIPE_SERVER_ONLY: u32 = 1;
    const HEADER_PIPE_CLIENT_ONLY: u32 = 2;

    // Test: Conversion of each header value, and of the values just outside
    // the defined range.
    // Expected: Header values map to the matching config value; others fail.
    #[test]
    fn abi_enums_convert_only_the_header_values() {
        for (value, expected) in [
            (HEADER_POWER_OFF, GuestPowerOp::PowerOff),
            (HEADER_REBOOT, GuestPowerOp::Reboot),
            (HEADER_HIBERNATE, GuestPowerOp::Hibernate),
        ] {
            let op = OpenVmmHyperVGuestPowerOp::try_from(value).unwrap();
            assert_eq!(GuestPowerOp::from(op), expected);
        }
        for value in [HEADER_POWER_OFF - 1, HEADER_HIBERNATE + 1] {
            assert!(OpenVmmHyperVGuestPowerOp::try_from(value).is_err());
        }

        for (value, expected) in [
            (HEADER_PIPE_AUTO, SerialPipeMode::Auto),
            (HEADER_PIPE_SERVER_ONLY, SerialPipeMode::ServerOnly),
            (HEADER_PIPE_CLIENT_ONLY, SerialPipeMode::ClientOnly),
        ] {
            let mode = OpenVmmHyperVSerialPipeMode::try_from(value).unwrap();
            assert_eq!(SerialPipeMode::from(mode), expected);
        }
        let err = OpenVmmHyperVSerialPipeMode::try_from(HEADER_PIPE_CLIENT_ONLY + 1).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "invalid OpenVmmHyperVSerialPipeMode value {}",
                HEADER_PIPE_CLIENT_ONLY + 1
            )
        );
    }
}
