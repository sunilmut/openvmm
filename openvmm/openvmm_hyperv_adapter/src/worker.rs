// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Core OpenVMM worker lifecycle manager (safe, async Rust).
//!
//! Spawns a dedicated out-of-process `openvmm.exe --rpc` instance per VM and
//! drives its lifecycle operations on that VM's `pal_async::DefaultPool`:
//!
//! - Per-VM async actor task (`WorkerActor`) owns all VM state and runs
//!   TTRPC state operations (`openvmm_ttrpc_vmservice`) strictly in submission
//!   order, one at a time. Each operation has an ID, a timeout, and can be
//!   cancelled; completions and unsolicited events share one sequence counter.
//!   State queries use a separate connection so they never queue behind a
//!   long-running state operation.
//! - Async COM2 capture uses `pal_async::pipe::PolledPipe` and `PolledTimer`
//!   without an extra thread; `openvmm.exe` stderr goes straight to an
//!   inherited log file handle.
//! - Async child exit waiting uses `pal_async::wait::PolledWait<Process>`
//!   and `PolledTimer` with zero sleep-polling loops.
//! - Integration component status (heartbeat, KVP, shutdown) is pushed by
//!   `openvmm.exe` through the `WaitIcStatusChange` long-poll into a cache,
//!   so status getters never issue an RPC. KVP data operations run on the
//!   query connection and are not ordered with state operations.
//! - Teardown is explicit: [`OpenVmmWorker::destroy`] stops the actor, tears
//!   down the VM, and waits for every per-VM task, after which no callback
//!   can fire. The pool exits when its last driver and task are dropped.

use crate::config::ConfigError;
use crate::config::GuestPowerOp;
use crate::config::KvpPool;
use crate::config::SerialPipeMode;
use crate::config::WorkerConfig;
use crate::error::ErrorChain;
use crate::runtime::drain_com2_pipe_async;
use crate::runtime::spawn_contained;
use crate::runtime::start_vm_driver;
use crate::trace::VmTrace;
use crate::win32;
use futures::StreamExt as _;
use futures::future::Either;
use guid::Guid;
use mesh::MeshPayload;
use mesh::rpc::PendingRpc;
use mesh::rpc::Rpc;
use mesh::rpc::RpcSend as _;
use mesh_rpc::Client;
use mesh_rpc::client::ClientBuilder;
use mesh_rpc::client::UnixDialier;
use openvmm_ttrpc_vmservice as vmservice;
use pal::windows::Process;
use pal::windows::job::Job;
use pal_async::DefaultDriver;
use pal_async::task::Task;
use pal_async::timer::PolledTimer;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::windows::io::AsHandle as _;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::ready;
use std::time::Duration;
use thiserror::Error;
use windows_sys::Win32::Foundation::E_ABORT;
use windows_sys::Win32::Foundation::ERROR_INVALID_STATE;
use windows_sys::Win32::Foundation::ERROR_NOT_READY;
use windows_sys::Win32::Foundation::ERROR_PROCESS_ABORTED;
use windows_sys::Win32::Foundation::ERROR_TIMEOUT;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::core::HRESULT;

const RPC_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const RPC_RETRY_INTERVAL: Duration = Duration::from_millis(50);
const RPC_CALL_TIMEOUT: Duration = Duration::from_secs(60);
const SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const WORKER_EXIT_WAIT: Duration = Duration::from_secs(5);
/// Extra time added to each operation's RPC budget before the actor gives up.
const OP_TIMEOUT_SLACK: Duration = Duration::from_secs(5);
// Win32 `SOCKADDR_UN.sun_path` is 108 bytes including the trailing NUL.
const MAX_AF_UNIX_PATH_BYTES: usize = 107;
/// Sparse file in the runtime directory that backs guest RAM, so `SaveVM`
/// can hard-link it into a snapshot on the same volume.
const RAM_BACKING_FILE: &str = "ram.bin";

static LAUNCH_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Why [`OpenVmmWorker::spawn`] could not start a worker.
#[derive(Debug, Error)]
pub enum LaunchError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("CSPRNG failed generating IPC nonce")]
    Nonce(#[source] getrandom::Error),
    #[error("log_directory must not be a reparse point")]
    LogDirectoryReparsePoint(#[source] io::Error),
    #[error("failed to create log directory '{}'", .path.display())]
    CreateLogDirectory {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to apply protected DACL to log directory '{}'", .path.display())]
    LogDirectoryDacl {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read SID from worker_process_token")]
    WorkerTokenSid(#[source] io::Error),
    #[error("run root must not be a reparse point")]
    RunRootReparsePoint(#[source] io::Error),
    #[error("failed to create runtime root directory '{}'", .path.display())]
    CreateRunRoot {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to create protected runtime directory '{}'", .path.display())]
    CreateRuntimeDirectory {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("socket path is not valid UTF-8")]
    SocketPathNotUtf8,
    #[error(
        "AF_UNIX socket path length ({0}) exceeds Win32 SUN_LEN limit ({max}); use a shorter log_directory",
        max = MAX_AF_UNIX_PATH_BYTES
    )]
    SocketPathTooLong(usize),
    #[error("worker log file must not be a reparse point")]
    LogFileReparsePoint(#[source] io::Error),
    #[error("failed to start VM IOCP thread")]
    StartDriver(#[source] io::Error),
    #[error("failed to create worker stderr log '{}'", .path.display())]
    CreateStderrLog {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to launch '{}'", .path.display())]
    Spawn {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("DuplicateHandle failed for newly spawned worker process")]
    DuplicateProcess(#[source] io::Error),
    #[error("failed to register async process wait for openvmm.exe")]
    ProcessWait(#[source] io::Error),
    #[error("DuplicateHandle failed for worker job")]
    DuplicateJob(#[source] io::Error),
    #[error("failed to create VMSwitch DIO port switch={switch} port={port} for nic[{index}]")]
    SwitchPort {
        switch: Guid,
        port: Guid,
        index: usize,
        #[source]
        source: io::Error,
    },
    #[error("failed to probe COM1 named pipe '{}'", .path.display())]
    Com1Probe {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to build COM1 pipe SDDL")]
    Com1PipeSddl(#[source] io::Error),
    #[error("failed to build COM2 pipe SDDL")]
    Com2PipeSddl(#[source] io::Error),
    #[error("restore directory must not be a reparse point")]
    RestoreDirReparsePoint(#[source] io::Error),
}

impl LaunchError {
    /// Returns the HRESULT reported to the host.
    pub fn hr(&self) -> HRESULT {
        win32::hr_from_error(self)
    }
}

fn resolve_com1_connect(
    mode: SerialPipeMode,
    com1_pipe_path: Option<&Path>,
) -> Result<bool, LaunchError> {
    let Some(path) = com1_pipe_path else {
        return Ok(false);
    };
    match mode {
        SerialPipeMode::ServerOnly => Ok(false),
        SerialPipeMode::ClientOnly => Ok(true),
        // TODO: confirm that the existing pipe server is trusted before
        // choosing client mode. A busy or access-denied probe shows only that
        // some process owns the name; an untrusted local process could have
        // claimed it first.
        SerialPipeMode::Auto => {
            win32::named_pipe_exists(path).map_err(|source| LaunchError::Com1Probe {
                path: path.to_owned(),
                source,
            })
        }
    }
}

fn generate_nonce_hex() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)?;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// High-level VM lifecycle state mirrored from `vmservice::VmState`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum VmState {
    /// VM has not yet been created or has been torn down.
    Uninitialized,
    /// VM is created/paused and not executing vCPUs.
    Paused,
    /// VM vCPUs are actively executing.
    Running,
    /// VM halted (guest power-off, crash, or watchdog).
    Halted,
}

impl From<vmservice::VmState> for VmState {
    fn from(state: vmservice::VmState) -> Self {
        match state {
            vmservice::VmState::Uninitialized => Self::Uninitialized,
            vmservice::VmState::Paused => Self::Paused,
            vmservice::VmState::Running => Self::Running,
            vmservice::VmState::Halted => Self::Halted,
        }
    }
}

/// Operational status reported by the Hyper-V Heartbeat IC.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum HeartbeatStatus {
    #[default]
    Disconnected,
    NoContact,
    Ok,
    LostCommunication,
}

/// Guest application health state reported by Heartbeat IC v3.1+.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub enum HeartbeatAppState {
    #[default]
    Unknown,
    Healthy,
    Critical,
}

/// Combined Heartbeat IC status snapshot.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub struct HeartbeatInfo {
    pub status: HeartbeatStatus,
    pub app_state: HeartbeatAppState,
}

/// Integration component status as last reported by `openvmm.exe`.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Default)]
pub struct IcStatus {
    pub heartbeat: HeartbeatInfo,
    pub kvp_connected: bool,
    pub shutdown_connected: bool,
}

#[derive(Default)]
struct IcStatusCacheInner {
    snapshot: Option<IcStatus>,
    closed: bool,
}

/// Integration component status fed by the actor's `WaitIcStatusChange`
/// long-poll so getters answer without an RPC. Closed for good once the VM
/// is torn down.
#[derive(Default)]
struct IcStatusCache {
    inner: Mutex<IcStatusCacheInner>,
}

impl IcStatusCache {
    /// Returns the cached status, `IcStatus::default()` (everything
    /// disconnected) before the first report, or `None` once closed.
    fn get(&self) -> Option<IcStatus> {
        let inner = self.inner.lock();
        (!inner.closed).then(|| inner.snapshot.unwrap_or_default())
    }

    fn store(&self, snapshot: IcStatus) {
        let mut inner = self.inner.lock();
        if !inner.closed {
            inner.snapshot = Some(snapshot);
        }
    }

    fn close(&self) {
        let mut inner = self.inner.lock();
        inner.closed = true;
        inner.snapshot = None;
    }
}

fn heartbeat_from_proto(resp: &vmservice::GetHeartbeatStatusResponse) -> HeartbeatInfo {
    use vmservice::get_heartbeat_status_response::ApplicationState as ProtoApp;
    use vmservice::get_heartbeat_status_response::Status as ProtoStatus;

    let status = match ProtoStatus::from_i32(resp.status) {
        Some(ProtoStatus::NoContact) => HeartbeatStatus::NoContact,
        Some(ProtoStatus::Ok) => HeartbeatStatus::Ok,
        Some(ProtoStatus::LostCommunication) => HeartbeatStatus::LostCommunication,
        _ => HeartbeatStatus::Disconnected,
    };
    let app_state = match ProtoApp::from_i32(resp.application_state) {
        Some(ProtoApp::Healthy) => HeartbeatAppState::Healthy,
        Some(ProtoApp::Critical) => HeartbeatAppState::Critical,
        _ => HeartbeatAppState::Unknown,
    };
    HeartbeatInfo { status, app_state }
}

/// Formatted guest KVP IP information matching Hyper-V `IKvpExchangePriv`.
#[derive(Debug, Clone, Eq, PartialEq, Default)]
pub struct FormattedKvpIpInfo {
    pub address_family: u8,
    pub dhcp_enabled: bool,
    pub origins: Vec<u16>,
    pub ip_addresses: String,
    pub subnets: String,
    pub gateways: String,
    pub dns_servers: String,
}

/// Adapter-assigned identifier of an accepted state operation.
pub type OpId = u64;

/// State-changing operation executed in order by the per-VM actor.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum WorkerOp {
    /// Connects to `openvmm.exe` and creates the configured VM in a paused state.
    Initialize,
    /// Starts (or resumes from the initial paused state) the VM via `ResumeVM`.
    Start,
    /// Pauses the running VM via `PauseVM`.
    Pause,
    /// Resumes the paused VM via `ResumeVM`.
    Resume,
    /// Requests cooperative ACPI shutdown, waits for the guest to halt, then
    /// tears down the VM. Tears down immediately when `force` is `true`.
    ///
    /// When `force` is `false`, rejection or timeout fails the operation
    /// without tearing down so the caller can decide whether to escalate.
    Shutdown {
        /// Skip the cooperative ACPI request and tear down immediately.
        force: bool,
    },
    /// Invokes the Hyper-V Shutdown Integration Component for a cooperative
    /// guest power-off, reboot, or hibernate without tearing down the worker.
    GuestShutdown {
        /// Guest power operation to request.
        operation: GuestPowerOp,
        /// Whether the guest should force the operation.
        force: bool,
    },
    /// Tears down the VM via `TeardownVM`; `openvmm.exe` stays alive until
    /// the worker is destroyed.
    PowerOff,
    /// Hard-resets the VM in place via `ResetVM`.
    Reset,
    /// Saves guest memory and device state to `destination_dir` via `SaveVM`,
    /// then tears down the VM and commits the snapshot.
    Save {
        /// Final snapshot directory; replaced if it already exists.
        destination_dir: PathBuf,
    },
}

impl WorkerOp {
    fn name(&self) -> &'static str {
        match self {
            Self::Initialize => "Initialize",
            Self::Start => "Start",
            Self::Pause => "Pause",
            Self::Resume => "Resume",
            Self::Shutdown { force: false } => "Shutdown",
            Self::Shutdown { force: true } => "Shutdown(force)",
            Self::GuestShutdown { .. } => "GuestShutdown",
            Self::PowerOff => "PowerOff",
            Self::Reset => "Reset",
            Self::Save { .. } => "Save",
        }
    }

    /// Upper bound for the whole operation, including every RPC it issues.
    fn timeout(&self) -> Duration {
        match self {
            Self::Initialize => RPC_CONNECT_TIMEOUT + RPC_CALL_TIMEOUT,
            Self::Shutdown { force: false } => SHUTDOWN_WAIT_TIMEOUT + 2 * RPC_CALL_TIMEOUT,
            Self::Save { .. } => 2 * RPC_CALL_TIMEOUT + OP_TIMEOUT_SLACK,
            _ => RPC_CALL_TIMEOUT + OP_TIMEOUT_SLACK,
        }
    }

    /// Operations after which a guest halt is expected and not reported.
    fn stops_vm(&self) -> bool {
        matches!(
            self,
            Self::Shutdown { .. } | Self::PowerOff | Self::Save { .. }
        )
    }
}

/// Unsolicited worker event kinds.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum WorkerEventKind {
    /// The guest halted on its own, outside a host-requested stop.
    GuestHalted,
    /// The guest rebooted and OpenVMM reset the VM in place; it is running
    /// again. Only reported when the VM is not configured to stop on reset.
    GuestReset,
    /// `openvmm.exe` exited while the worker was still in use.
    WorkerExited {
        /// Process exit code, if it could be read.
        exit_code: Option<u32>,
    },
}

/// Unsolicited worker event, ordered with operation completions by
/// `sequence`.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct WorkerEvent {
    /// Actor-assigned sequence number shared with [`OpCompletion::sequence`].
    pub sequence: u64,
    /// What happened.
    pub kind: WorkerEventKind,
}

/// Successful completion of an accepted operation.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct OpCompletion {
    /// Actor-assigned sequence number shared with [`WorkerEvent::sequence`].
    /// A host state cache must not let an older value overwrite a newer one.
    pub sequence: u64,
}

/// Host callback for unsolicited worker events. Invoked from a forwarding
/// task on the worker's IOCP thread, never from the actor itself.
pub type WorkerEventCallback = Arc<dyn Fn(WorkerEvent) + Send + Sync>;

/// Ordered state-operation requests to the per-VM actor.
enum WorkerRpc {
    Op(Rpc<(OpId, WorkerOp), Result<u64, OpError>>),
}

/// Requests that bypass the operation queue.
enum WorkerControl {
    /// Aborts the matching operation if it is in flight or still queued.
    Cancel(OpId),
    /// Aborts outstanding operations and tears down the worker. Completes
    /// after teardown; no events are produced afterwards.
    Destroy(Rpc<(), ()>),
}

/// Failure of an accepted operation. [`OpError::hr`] gives the HRESULT
/// reported to the host.
#[derive(Debug, Error)]
pub enum OpError {
    /// The operation was cancelled, or the worker stopped it.
    #[error("operation {op_id} ({op}) aborted: {reason}")]
    Aborted {
        op_id: OpId,
        op: &'static str,
        reason: AbortReason,
    },
    /// The actor ended without completing the operation.
    #[error("operation {op_id}: OpenVMM worker actor ended before completing the operation")]
    ActorEnded { op_id: OpId },
    /// The worker's state does not allow the operation.
    #[error("operation {op_id} ({op}) rejected")]
    Rejected {
        op_id: OpId,
        op: &'static str,
        #[source]
        source: OpRejected,
    },
    /// The operation ran and failed.
    #[error("operation {op_id} ({op}) failed")]
    Failed {
        op_id: OpId,
        op: &'static str,
        #[source]
        source: OpFailure,
    },
}

impl OpError {
    /// Returns the HRESULT reported to the host.
    pub fn hr(&self) -> HRESULT {
        match self {
            Self::Aborted { reason, .. } => reason.hr(),
            Self::ActorEnded { .. } => E_ABORT,
            Self::Rejected { source, .. } => source.hr(),
            Self::Failed { source, .. } => source.hr(),
        }
    }
}

/// Why the actor stopped an operation before it finished.
#[derive(Debug, Copy, Clone)]
pub enum AbortReason {
    Cancelled,
    Destroyed,
    ProcessExited(ExitCode),
}

impl AbortReason {
    fn hr(&self) -> HRESULT {
        match self {
            Self::Cancelled | Self::Destroyed => E_ABORT,
            Self::ProcessExited(_) => win32::hr_from_win32(ERROR_PROCESS_ABORTED),
        }
    }
}

impl fmt::Display for AbortReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("cancelled"),
            Self::Destroyed => f.write_str("worker is being destroyed"),
            Self::ProcessExited(code) => write!(f, "openvmm.exe exited (exit code: {code})"),
        }
    }
}

/// `openvmm.exe` exit code, if it could be read.
#[derive(Debug, Copy, Clone)]
pub struct ExitCode(pub Option<u32>);

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(code) => write!(f, "0x{code:x} ({code})"),
            None => f.write_str("unknown"),
        }
    }
}

/// Why the actor rejected an operation without running it.
#[derive(Debug, Error)]
pub enum OpRejected {
    #[error("openvmm.exe worker process has exited")]
    ProcessExited,
    #[error("VM has not been initialized")]
    NotInitialized,
    #[error("VM is already initialized")]
    AlreadyInitialized,
    #[error("VM has already been torn down")]
    TornDown,
    #[error("guest halt watcher is not running")]
    NoHaltWatcher,
}

impl OpRejected {
    fn hr(&self) -> HRESULT {
        match self {
            Self::ProcessExited => win32::hr_from_win32(ERROR_PROCESS_ABORTED),
            _ => win32::hr_from_win32(ERROR_INVALID_STATE),
        }
    }
}

/// Why a running operation failed.
#[derive(Debug, Error)]
pub enum OpFailure {
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("Hyper-V IC ShutdownVM({operation:?}) failed: {status:?}")]
    GuestShutdown {
        operation: GuestPowerOp,
        status: mesh_rpc::service::Status,
    },
    #[error("guest halt watcher ended during ACPI shutdown")]
    HaltWatcherEnded,
    #[error("guest did not halt within ACPI shutdown timeout")]
    HaltTimedOut,
    #[error("timed out after {}s", .0.as_secs())]
    TimedOut(Duration),
    #[error(transparent)]
    Save(#[from] SaveError),
}

impl OpFailure {
    fn hr(&self) -> HRESULT {
        match self {
            Self::TimedOut(_) => win32::hr_from_win32(ERROR_TIMEOUT),
            // `openvmm.exe` returns FailedPrecondition when the guest cannot
            // take the request, for example before its Shutdown IC connects.
            // The Hyper-V worker reports this case as E_NOTREADY, so the host
            // may retry later.
            Self::GuestShutdown { status, .. }
                if status.code == mesh_rpc::service::Code::FailedPrecondition as i32 =>
            {
                win32::hr_from_win32(ERROR_NOT_READY)
            }
            _ => win32::hr_from_error(self),
        }
    }
}

/// A `vmservice` call that `openvmm.exe` failed or did not answer.
#[derive(Debug, Error)]
#[error("{rpc} failed: {status:?}")]
pub struct RpcError {
    rpc: &'static str,
    status: mesh_rpc::service::Status,
}

impl RpcError {
    fn new(rpc: &'static str, status: mesh_rpc::service::Status) -> Self {
        Self { rpc, status }
    }
}

/// Why a VM state query failed.
#[derive(Debug, Error)]
pub enum QueryError {
    #[error("openvmm.exe worker process has exited")]
    ProcessExited,
    #[error("failed to read openvmm.exe exit status")]
    ExitStatus(#[source] io::Error),
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("PropertiesVM returned unknown VM state: {0}")]
    UnknownState(i32),
}

/// Why a worker handle could not be duplicated.
#[derive(Debug, Error)]
pub enum HandleError {
    #[error("worker {0} handle is not available")]
    Unavailable(&'static str),
    #[error("DuplicateHandle failed for worker {what}")]
    Duplicate {
        what: &'static str,
        #[source]
        source: io::Error,
    },
}

impl HandleError {
    /// Returns the HRESULT reported to the host.
    pub fn hr(&self) -> HRESULT {
        win32::hr_from_error(self)
    }
}

/// Integration component status is unavailable because the VM is not running.
#[derive(Debug, Error)]
#[error("integration component status rejected: VM is not running")]
pub struct IcStatusUnavailable;

/// Why a guest KVP request failed.
#[derive(Debug, Error)]
pub enum KvpError {
    #[error("{0} rejected: VM is not running")]
    NotRunning(&'static str),
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("EnumerateKvp returned found=true without item")]
    MissingItem,
    #[error("GetKvpIpInfo returned empty info payload")]
    MissingIpInfo,
    #[error(transparent)]
    IpInfo(#[from] KvpIpInfoError),
}

/// Why a formatted KVP IP configuration could not be parsed.
#[derive(Debug, Error)]
pub enum KvpIpInfoError {
    #[error("invalid IPv6 prefix '{prefix}'")]
    Ipv6Prefix {
        prefix: String,
        #[source]
        source: std::num::ParseIntError,
    },
    #[error("invalid IP address '{0}'")]
    Address(String),
}

/// Why `Save` could not stage or commit the snapshot.
#[derive(Debug, Error)]
pub enum SaveError {
    #[error("save destination must not be a reparse point")]
    DestinationReparsePoint(#[source] io::Error),
    #[error("save destination must have a parent directory")]
    NoParent,
    #[error("save destination parent must not be a reparse point")]
    ParentReparsePoint(#[source] io::Error),
    #[error("failed to create save parent directory '{}'", .path.display())]
    CreateParent {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("CSPRNG failed generating save staging nonce")]
    Nonce(#[source] getrandom::Error),
    #[error("failed to create protected save staging directory '{}'", .path.display())]
    CreateStaging {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("save staging path is not valid UTF-8")]
    StagingPathNotUtf8,
    #[error("failed to remove prior snapshot directory '{}'", .path.display())]
    RemovePrior {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to move snapshot '{}' into '{}'", .from.display(), .to.display())]
    Commit {
        from: PathBuf,
        to: PathBuf,
        #[source]
        source: io::Error,
    },
}

/// Result of an accepted operation; resolves when the actor completes it.
#[must_use]
pub struct PendingOp {
    op_id: OpId,
    rpc: PendingRpc<Result<u64, OpError>>,
    trace: Arc<VmTrace>,
}

impl Future for PendingOp {
    type Output = Result<OpCompletion, OpError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let res = ready!(Pin::new(&mut this.rpc).poll(cx));
        Poll::Ready(match res {
            Ok(Ok(sequence)) => Ok(OpCompletion { sequence }),
            Ok(Err(err)) => Err(err),
            Err(_) => {
                // The actor did not complete this operation, so it did not
                // trace the failure.
                let err = OpError::ActorEnded { op_id: this.op_id };
                this.trace.error(ErrorChain(&err));
                Err(err)
            }
        })
    }
}

/// Manages a single out-of-process `openvmm.exe` worker via an async actor task
/// on its own `pal_async::DefaultPool`.
pub struct OpenVmmWorker {
    process_id: u32,
    process_handle: Option<Arc<OwnedHandle>>,
    job_handle: Option<OwnedHandle>,
    trace: Arc<VmTrace>,
    // Assigning the operation ID and sending under one lock keeps IDs
    // monotonic in queue order, which lets the actor discard late cancels.
    submit: Mutex<OpSubmitter>,
    control_tx: mesh::Sender<WorkerControl>,
    query: Arc<QueryClient>,
    ic_cache: Arc<IcStatusCache>,
    actor_task: Option<Task<()>>,
    event_task: Option<Task<()>>,
    driver: DefaultDriver,
}

#[derive(Default)]
struct WorkerActorStatus {
    process_exited: bool,
    vm_created: bool,
    /// Set once VM creation is attempted because an aborted RPC may succeed remotely.
    needs_teardown: bool,
    halted: bool,
    /// Suppresses a guest-halt event during or after a host-requested stop.
    expected_stop: bool,
    last_dequeued: OpId,
    next_sequence: u64,
    control_open: bool,
}

impl WorkerActorStatus {
    fn new(vm_created: bool) -> Self {
        Self {
            vm_created,
            needs_teardown: vm_created,
            expected_stop: false,
            next_sequence: 1,
            control_open: true,
            ..Self::default()
        }
    }
}

struct OpSubmitter {
    last_op_id: OpId,
    tx: mesh::Sender<WorkerRpc>,
}

/// RAII cleanup guard for a per-VM `run\<nonce>` directory (and its `rpc.sock`)
/// ensuring no runtime directories leak if any initialization step fails before
/// ownership moves into the worker actor.
struct RuntimeDirGuard {
    runtime_dir: Option<PathBuf>,
    socket_path: PathBuf,
}

impl RuntimeDirGuard {
    fn new(runtime_dir: PathBuf, socket_path: PathBuf) -> Self {
        Self {
            runtime_dir: Some(runtime_dir),
            socket_path,
        }
    }

    fn disarm(mut self) -> (PathBuf, PathBuf) {
        let dir = self.runtime_dir.take().expect("RuntimeDirGuard disarmed");
        (dir, self.socket_path.clone())
    }
}

impl Drop for RuntimeDirGuard {
    fn drop(&mut self) {
        if let Some(dir) = self.runtime_dir.take() {
            let _ = std::fs::remove_file(&self.socket_path);
            let _ = std::fs::remove_file(dir.join(RAM_BACKING_FILE));
            let _ = std::fs::remove_dir(&dir);
        }
    }
}

/// RAII fallback guard that terminates a newly launched child process, closes
/// its Job Object, releases kernel VMSwitch DIO switch ports (always AFTER the
/// child exits), and removes its per-VM runtime directory if initialization
/// fails or its future is cancelled before ownership moves into the actor task.
struct ChildInitGuard {
    process_wait: Option<PolledWait<Process>>,
    job_handle: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    dir_guard: Option<RuntimeDirGuard>,
}

impl ChildInitGuard {
    fn disarm(
        mut self,
    ) -> (
        Option<PolledWait<Process>>,
        Option<Job>,
        Vec<vmswitch::kernel::SwitchPort>,
        PathBuf,
        PathBuf,
    ) {
        let (runtime_dir, socket_path) = self
            .dir_guard
            .take()
            .expect("ChildInitGuard dir_guard missing")
            .disarm();
        (
            self.process_wait.take(),
            self.job_handle.take(),
            std::mem::take(&mut self.switch_ports),
            runtime_dir,
            socket_path,
        )
    }
}

impl Drop for ChildInitGuard {
    fn drop(&mut self) {
        if let Some(wait) = self.process_wait.take() {
            let _ = wait.get().kill(1);
            drop(wait);
            self.job_handle.take();
            // Release kernel VMSwitch DIO ports only after terminating child/job.
            self.switch_ports.clear();
            self.dir_guard.take();
        }
    }
}

struct WorkerLaunchPaths {
    vm_sid: Option<String>,
    log_suffix: String,
    com2_log_path: PathBuf,
    com2_pipe_path: String,
    runtime_dir: PathBuf,
    socket_path: PathBuf,
    worker_log_path: PathBuf,
    dir_guard: RuntimeDirGuard,
}

struct WorkerLogPaths {
    log_suffix: String,
    com2_log_path: PathBuf,
    worker_log_path: PathBuf,
}

struct SpawnedWorker {
    process_id: u32,
    process_handle: OwnedHandle,
    job_handle: Job,
    process_wait: PolledWait<Process>,
    driver: DefaultDriver,
}

struct ActorStart {
    process_id: u32,
    process_handle: OwnedHandle,
    job_handle: Option<OwnedHandle>,
    driver: DefaultDriver,
    init: ActorInit,
    log_suffix: String,
}

struct ActorBuildResources {
    driver: DefaultDriver,
    event_tx: Option<mesh::Sender<WorkerEvent>>,
    vm_alive: Arc<AtomicBool>,
    ic_cache: Arc<IcStatusCache>,
    req_rx: mesh::Receiver<WorkerRpc>,
    control_rx: mesh::Receiver<WorkerControl>,
}

struct ActorComponents {
    trace: Arc<VmTrace>,
    req_tx: mesh::Sender<WorkerRpc>,
    control_tx: mesh::Sender<WorkerControl>,
    query: Arc<QueryClient>,
    ic_cache: Arc<IcStatusCache>,
    actor_task: Task<()>,
    event_task: Option<Task<()>>,
}

fn prepare_log_directory(config: &WorkerConfig) -> Result<Option<String>, LaunchError> {
    win32::reject_reparse_point(&config.log_directory)
        .map_err(LaunchError::LogDirectoryReparsePoint)?;
    std::fs::create_dir_all(&config.log_directory).map_err(|source| {
        LaunchError::CreateLogDirectory {
            path: config.log_directory.clone(),
            source,
        }
    })?;

    // TODO: apply the protected DACL even without a worker token. Until then
    // the directory keeps the ACL inherited from its parent, so the
    // check-then-use guard in `win32::reject_reparse_point` is not protected.
    if config.worker_process_token.is_none() {
        return Ok(None);
    }

    win32::set_protected_directory_dacl(&config.log_directory, None).map_err(|source| {
        LaunchError::LogDirectoryDacl {
            path: config.log_directory.clone(),
            source,
        }
    })?;
    config
        .worker_process_token
        .as_ref()
        .map(|token| win32::get_token_user_sid_string(token.as_handle()))
        .transpose()
        .map_err(LaunchError::WorkerTokenSid)
}

fn ensure_runtime_root(log_directory: &Path) -> Result<PathBuf, LaunchError> {
    let run_root = log_directory.join("run");
    win32::reject_reparse_point(&run_root).map_err(LaunchError::RunRootReparsePoint)?;
    std::fs::create_dir_all(&run_root).map_err(|source| LaunchError::CreateRunRoot {
        path: run_root.clone(),
        source,
    })?;
    Ok(run_root)
}

fn create_runtime_dir_guard(
    runtime_dir: &Path,
    socket_path: &Path,
    vm_sid: Option<&str>,
) -> Result<RuntimeDirGuard, LaunchError> {
    win32::create_protected_directory(runtime_dir, vm_sid).map_err(|source| {
        LaunchError::CreateRuntimeDirectory {
            path: runtime_dir.to_owned(),
            source,
        }
    })?;
    Ok(RuntimeDirGuard::new(
        runtime_dir.to_owned(),
        socket_path.to_owned(),
    ))
}

fn validate_socket_path(socket_path: &Path) -> Result<(), LaunchError> {
    let socket_path_len = socket_path
        .to_str()
        .ok_or(LaunchError::SocketPathNotUtf8)?
        .len();
    if socket_path_len > MAX_AF_UNIX_PATH_BYTES {
        return Err(LaunchError::SocketPathTooLong(socket_path_len));
    }
    Ok(())
}

fn generate_com2_pipe_path() -> Result<String, LaunchError> {
    let nonce = generate_nonce_hex().map_err(LaunchError::Nonce)?;
    Ok(format!(r"\\.\pipe\openvmm-hyperv-{nonce}-com2"))
}

fn build_log_paths(config: &WorkerConfig, sequence: u64) -> WorkerLogPaths {
    let log_suffix = format!("{}-{sequence}", config.trace.vm_id);
    WorkerLogPaths {
        com2_log_path: config
            .log_directory
            .join(format!("com2-{}.log", config.trace.vm_id)),
        worker_log_path: config
            .log_directory
            .join(format!("openvmm-{log_suffix}.log")),
        log_suffix,
    }
}

fn build_launch_paths(
    config: &WorkerConfig,
    vm_sid: Option<String>,
) -> Result<WorkerLaunchPaths, LaunchError> {
    let sequence = LAUNCH_SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
    let run_nonce = generate_nonce_hex().map_err(LaunchError::Nonce)?;
    let logs = build_log_paths(config, sequence);
    let com2_pipe_path = generate_com2_pipe_path()?;
    let run_root = ensure_runtime_root(&config.log_directory)?;
    let runtime_dir = run_root.join(run_nonce);
    let socket_path = runtime_dir.join("rpc.sock");
    validate_socket_path(&socket_path)?;
    let dir_guard = create_runtime_dir_guard(&runtime_dir, &socket_path, vm_sid.as_deref())?;

    for path in [&logs.com2_log_path, &logs.worker_log_path] {
        win32::reject_reparse_point(path).map_err(LaunchError::LogFileReparsePoint)?;
    }

    Ok(WorkerLaunchPaths {
        vm_sid,
        log_suffix: logs.log_suffix,
        com2_log_path: logs.com2_log_path,
        com2_pipe_path,
        runtime_dir,
        socket_path,
        worker_log_path: logs.worker_log_path,
        dir_guard,
    })
}

fn log_nic_launch_details(config: &WorkerConfig) {
    for (index, nic) in config.nics.iter().enumerate() {
        config.trace.info(format_args!(
            "  Nic[{index}]=id:{} mac:{} switch:{} port:{}",
            nic.nic_id, nic.mac_address, nic.switch_id, nic.port_id
        ));
    }
}

fn log_launch_identity(config: &WorkerConfig, paths: &WorkerLaunchPaths) {
    let trace = &config.trace;
    trace.info("CreateWorker: starting OpenVMM worker");
    trace.info(format_args!(
        "  OpenVmmPath={}",
        config.openvmm_path.display()
    ));
    trace.info(format_args!(
        "  FirmwarePath={}",
        config.firmware_path.display()
    ));
    if let Some(sid) = &paths.vm_sid {
        trace.info(format_args!("  WorkerTokenSid={sid}"));
    }
    if let Some(com1) = &config.com1_pipe_path {
        trace.info(format_args!("  Com1PipePath={}", com1.display()));
    }
}

fn log_disk_details(config: &WorkerConfig) {
    for disk in &config.scsi_disks {
        config.trace.info(format_args!(
            "  ScsiDisk[{}:{}]={} (read_only={})",
            disk.controller,
            disk.lun,
            disk.host_path.display(),
            disk.read_only
        ));
    }
}

fn log_launch_resources(config: &WorkerConfig) {
    config.trace.info(format_args!(
            "  MemoryMB={} VCPUs={} SecureBoot={} Template={:?} StopOnReset={} DiskCount={} NicCount={}",
            config.memory_mb,
            config.processor_count,
            config.secure_boot_enabled,
            config.secure_boot_template,
            config.stop_on_reset,
            config.scsi_disks.len(),
            config.nics.len()
        ),
    );
    log_disk_details(config);
    log_nic_launch_details(config);
}

fn log_launch_summary(config: &WorkerConfig, paths: &WorkerLaunchPaths) {
    log_launch_identity(config, paths);
    log_launch_resources(config);
    config
        .trace
        .info(format_args!("  SocketPath={}", paths.socket_path.display()));
}

fn launch_worker_child(
    config: &WorkerConfig,
    paths: &WorkerLaunchPaths,
) -> Result<win32::SpawnedProcess, LaunchError> {
    let rpc_arg = format!("path={},transport=ttrpc", paths.socket_path.display());
    let stderr_log = win32::create_worker_stderr_log(&paths.worker_log_path).map_err(|source| {
        LaunchError::CreateStderrLog {
            path: paths.worker_log_path.clone(),
            source,
        }
    })?;
    let spawned = win32::spawn_worker_process(
        &config.openvmm_path,
        &[OsStr::new("--rpc"), OsStr::new(&rpc_arg)],
        &paths.runtime_dir,
        config
            .worker_process_token
            .as_ref()
            .map(|token| token.as_handle()),
        stderr_log.as_handle(),
    )
    .map_err(|source| LaunchError::Spawn {
        path: config.openvmm_path.clone(),
        source,
    })?;
    drop(stderr_log);
    Ok(spawned)
}

fn launch_worker_process(
    config: &WorkerConfig,
    paths: &WorkerLaunchPaths,
) -> Result<SpawnedWorker, LaunchError> {
    let driver = start_vm_driver(Arc::clone(&config.trace)).map_err(LaunchError::StartDriver)?;
    let spawned = launch_worker_child(config, paths)?;
    let process_id = spawned.process_id;
    let process_handle = win32::duplicate_handle_owned(spawned.process_handle.as_handle())
        .map_err(LaunchError::DuplicateProcess)?;
    config
        .trace
        .info(format_args!("Launched openvmm.exe PID={process_id}"));
    let process_wait = PolledWait::new(&driver, Process::from(spawned.process_handle))
        .map_err(LaunchError::ProcessWait)?;
    Ok(SpawnedWorker {
        process_id,
        process_handle,
        job_handle: spawned.job_handle,
        process_wait,
        driver,
    })
}

fn create_switch_ports(
    config: &WorkerConfig,
    init_guard: &mut ChildInitGuard,
) -> Result<(), LaunchError> {
    for (index, nic) in config.nics.iter().enumerate() {
        let port = vmswitch::kernel::SwitchPort::new(&vmswitch::kernel::SwitchPortId {
            switch: nic.switch_id,
            port: nic.port_id,
        })
        .map_err(|source| LaunchError::SwitchPort {
            switch: nic.switch_id,
            port: nic.port_id,
            index,
            source,
        })?;
        config.trace.info(format_args!(
            "  Created VMSwitch DIO port for nic[{index}]: switch={} port={}",
            nic.switch_id, nic.port_id
        ));
        init_guard.switch_ports.push(port);
    }
    Ok(())
}

fn build_vm_create_request(
    config: &WorkerConfig,
    paths: &WorkerLaunchPaths,
) -> Result<CreateRequest, LaunchError> {
    let com1_connect =
        resolve_com1_connect(config.com1_pipe_mode, config.com1_pipe_path.as_deref())?;
    if config.com1_pipe_path.is_some() {
        config.trace.info(format_args!(
            "  Com1PipeMode={:?} -> {}",
            config.com1_pipe_mode,
            if com1_connect { "client" } else { "server" }
        ));
    }
    let com1_sddl = if !com1_connect {
        config
            .com1_pipe_path
            .as_ref()
            .map(|_| win32::build_com1_pipe_sddl(paths.vm_sid.as_deref()))
            .transpose()
            .map_err(LaunchError::Com1PipeSddl)?
    } else {
        None
    };
    let com2_sddl =
        win32::build_com2_pipe_sddl(paths.vm_sid.as_deref()).map_err(LaunchError::Com2PipeSddl)?;
    if let Some(restore_dir) = &config.restore_from_dir {
        win32::reject_reparse_point(restore_dir).map_err(LaunchError::RestoreDirReparsePoint)?;
        config
            .trace
            .info(format_args!("  RestoreDirectory={}", restore_dir.display()));
        Ok(CreateRequest::Restore(config.to_restore_vm_request(
            restore_dir,
            &paths.com2_pipe_path,
            Some(&com2_sddl),
            com1_connect,
            com1_sddl.as_deref(),
        )?))
    } else {
        Ok(CreateRequest::Create(config.to_create_vm_request(
            &paths.com2_pipe_path,
            Some(&com2_sddl),
            com1_connect,
            com1_sddl.as_deref(),
            Some(&paths.runtime_dir.join(RAM_BACKING_FILE)),
        )?))
    }
}

fn build_actor_start(
    config: &WorkerConfig,
    paths: WorkerLaunchPaths,
    spawned: SpawnedWorker,
) -> Result<ActorStart, LaunchError> {
    let create_req = build_vm_create_request(config, &paths)?;
    let mut init_guard = ChildInitGuard {
        process_wait: Some(spawned.process_wait),
        job_handle: Some(spawned.job_handle),
        switch_ports: Vec::with_capacity(config.nics.len()),
        dir_guard: Some(paths.dir_guard),
    };
    // The host can hold the job independently of the adapter to keep the
    // worker contained, so fail the launch if the job cannot be duplicated.
    let host_job_handle = init_guard
        .job_handle
        .as_ref()
        .map(|job| win32::duplicate_handle_owned(job.as_handle()))
        .transpose()
        .map_err(LaunchError::DuplicateJob)?;
    create_switch_ports(config, &mut init_guard)?;
    let (process_wait, job_handle, switch_ports, runtime_dir, socket_path) = init_guard.disarm();

    Ok(ActorStart {
        process_id: spawned.process_id,
        process_handle: spawned.process_handle,
        job_handle: host_job_handle,
        init: ActorInit {
            client: build_rpc_client(&spawned.driver, &socket_path),
            process_wait,
            job: job_handle,
            switch_ports,
            create_req: Some(create_req),
            com2: Some(Com2Capture {
                pipe_path: paths.com2_pipe_path,
                log_path: paths.com2_log_path,
            }),
            trace: config.trace.clone(),
            socket_path,
            runtime_dir: Some(runtime_dir),
            vm_sid: paths.vm_sid,
            watch_guest_reset: !config.stop_on_reset,
        },
        driver: spawned.driver,
        log_suffix: paths.log_suffix,
    })
}

fn create_event_forwarder(
    driver: &DefaultDriver,
    trace: &Arc<VmTrace>,
    callback: Option<WorkerEventCallback>,
    name_suffix: &str,
) -> (Option<mesh::Sender<WorkerEvent>>, Option<Task<()>>) {
    match callback {
        Some(callback) => {
            let (tx, mut rx) = mesh::channel::<WorkerEvent>();
            let task = spawn_contained(
                driver,
                Arc::clone(trace),
                format!("openvmm-events-{name_suffix}"),
                async move {
                    while let Some(event) = rx.next().await {
                        callback(event);
                    }
                },
            );
            (Some(tx), Some(task))
        }
        None => (None, None),
    }
}

fn create_query_client(
    driver: &DefaultDriver,
    init: &ActorInit,
    vm_alive: Arc<AtomicBool>,
) -> Arc<QueryClient> {
    Arc::new(QueryClient {
        client: build_rpc_client(driver, &init.socket_path),
        vm_alive,
        driver: driver.clone(),
        trace: init.trace.clone(),
    })
}

fn build_worker_actor(
    init: ActorInit,
    name_suffix: &str,
    resources: ActorBuildResources,
) -> WorkerActor {
    let status = WorkerActorStatus::new(init.create_req.is_none());
    WorkerActor {
        driver: resources.driver,
        client: Arc::new(init.client),
        process_wait: init.process_wait,
        job: init.job,
        switch_ports: init.switch_ports,
        create_req: init.create_req,
        status,
        vm_alive: resources.vm_alive,
        vm_sid: init.vm_sid,
        watch_guest_reset: init.watch_guest_reset,
        guest_reset: None,
        guest_resets_seen: 0,
        ic_status: None,
        ic_generation: 0,
        ic_cache: resources.ic_cache,
        save_torn_down: None,
        abandoned_staging: Arc::default(),
        com2: init.com2,
        com2_task: None,
        wait_vm: None,
        halt_waiters: Vec::new(),
        in_flight: None,
        cancelled: BTreeSet::new(),
        event_tx: resources.event_tx,
        trace: init.trace,
        socket_path: init.socket_path,
        runtime_dir: init.runtime_dir,
        req_rx: resources.req_rx,
        control_rx: resources.control_rx,
        name_suffix: name_suffix.to_owned(),
    }
}

fn build_openvmm_worker(
    process_id: u32,
    process_handle: Option<OwnedHandle>,
    job_handle: Option<OwnedHandle>,
    trace: Arc<VmTrace>,
    req_tx: mesh::Sender<WorkerRpc>,
    control_tx: mesh::Sender<WorkerControl>,
    query: Arc<QueryClient>,
    ic_cache: Arc<IcStatusCache>,
    actor_task: Task<()>,
    event_task: Option<Task<()>>,
    driver: DefaultDriver,
) -> OpenVmmWorker {
    OpenVmmWorker {
        process_id,
        process_handle: process_handle.map(Arc::new),
        job_handle,
        trace,
        submit: Mutex::new(OpSubmitter {
            last_op_id: 0,
            tx: req_tx,
        }),
        control_tx,
        query,
        ic_cache,
        actor_task: Some(actor_task),
        event_task,
        driver,
    }
}

fn create_actor_components(
    driver: &DefaultDriver,
    init: ActorInit,
    on_event: Option<WorkerEventCallback>,
    name_suffix: &str,
) -> ActorComponents {
    let trace = init.trace.clone();
    let vm_alive = Arc::new(AtomicBool::new(init.create_req.is_none()));
    let ic_cache = Arc::new(IcStatusCache::default());
    let query = create_query_client(driver, &init, Arc::clone(&vm_alive));
    let (req_tx, req_rx) = mesh::channel();
    let (control_tx, control_rx) = mesh::channel();
    let (event_tx, event_task) = create_event_forwarder(driver, &trace, on_event, name_suffix);
    let actor = build_worker_actor(
        init,
        name_suffix,
        ActorBuildResources {
            driver: driver.clone(),
            event_tx,
            vm_alive,
            ic_cache: Arc::clone(&ic_cache),
            req_rx,
            control_rx,
        },
    );
    let actor_task = spawn_contained(
        driver,
        Arc::clone(&trace),
        format!("openvmm-worker-{name_suffix}"),
        actor.run(),
    );

    ActorComponents {
        trace,
        req_tx,
        control_tx,
        query,
        ic_cache,
        actor_task,
        event_task,
    }
}

impl OpenVmmWorker {
    /// Launches `openvmm.exe --rpc` and starts the per-VM actor without
    /// waiting for the worker to come up.
    ///
    /// Process launch, Job Object setup, and VMSwitch port creation are
    /// synchronous kernel calls, so the host gets the process handle
    /// immediately. Submit [`WorkerOp::Initialize`] to connect over `AF_UNIX`
    /// TTRPC and create the VM.
    pub fn spawn(config: WorkerConfig) -> Result<Self, LaunchError> {
        config.validate()?;
        let vm_sid = prepare_log_directory(&config)?;
        let paths = build_launch_paths(&config, vm_sid)?;
        log_launch_summary(&config, &paths);
        let spawned = launch_worker_process(&config, &paths)?;
        let start = build_actor_start(&config, paths, spawned)?;
        Ok(Self::start_actor(
            start.process_id,
            Some(start.process_handle),
            start.job_handle,
            start.driver,
            start.init,
            config.on_event,
            &start.log_suffix,
        ))
    }

    fn start_actor(
        process_id: u32,
        process_handle: Option<OwnedHandle>,
        job_handle: Option<OwnedHandle>,
        driver: DefaultDriver,
        init: ActorInit,
        on_event: Option<WorkerEventCallback>,
        name_suffix: &str,
    ) -> Self {
        let components = create_actor_components(&driver, init, on_event, name_suffix);
        build_openvmm_worker(
            process_id,
            process_handle,
            job_handle,
            components.trace,
            components.req_tx,
            components.control_tx,
            components.query,
            components.ic_cache,
            components.actor_task,
            components.event_task,
            driver,
        )
    }

    pub(crate) fn driver(&self) -> &DefaultDriver {
        &self.driver
    }

    /// Returns the VM's trace, for failures that the adapter detects outside
    /// the worker.
    pub(crate) fn trace(&self) -> &Arc<VmTrace> {
        &self.trace
    }

    #[cfg(test)]
    pub(crate) fn from_test_connection(
        process_id: u32,
        client: Client,
        driver: DefaultDriver,
        socket_path: PathBuf,
        on_event: Option<WorkerEventCallback>,
    ) -> Self {
        Self::start_actor(
            process_id,
            None,
            None,
            driver,
            ActorInit {
                client,
                process_wait: None,
                job: None,
                switch_ports: Vec::new(),
                create_req: None,
                com2: None,
                trace: Arc::new(VmTrace::new("test".into())),
                socket_path,
                runtime_dir: None,
                vm_sid: None,
                watch_guest_reset: true,
            },
            on_event,
            "test",
        )
    }

    /// Returns the OS process identifier of the child `openvmm.exe` worker.
    pub fn process_id(&self) -> u32 {
        self.process_id
    }

    /// Duplicates the child `openvmm.exe` process handle into the current
    /// process without involving the actor.
    pub fn duplicate_process_handle(&self) -> Result<HANDLE, HandleError> {
        self.duplicate_handle(self.process_handle.as_deref(), "process")
    }

    /// Duplicates the worker's job object handle into the current process.
    pub fn duplicate_job_handle(&self) -> Result<HANDLE, HandleError> {
        self.duplicate_handle(self.job_handle.as_ref(), "job")
    }

    fn duplicate_handle(
        &self,
        handle: Option<&OwnedHandle>,
        what: &'static str,
    ) -> Result<HANDLE, HandleError> {
        let res = handle
            .ok_or(HandleError::Unavailable(what))
            .and_then(|handle| {
                win32::duplicate_handle_raw(handle.as_handle())
                    .map_err(|source| HandleError::Duplicate { what, source })
            });
        if let Err(err) = &res {
            self.trace.error(ErrorChain(err));
        }
        res
    }

    /// Queues `op` behind any earlier operations and returns its ID and a
    /// future for its result. The operation runs whether or not the future
    /// is polled.
    pub fn submit(&self, op: WorkerOp) -> (OpId, PendingOp) {
        let mut submit = self.submit.lock();
        submit.last_op_id += 1;
        let op_id = submit.last_op_id;
        let rpc = submit.tx.call(WorkerRpc::Op, (op_id, op));
        let pending = PendingOp {
            op_id,
            rpc,
            trace: self.trace.clone(),
        };
        (op_id, pending)
    }

    /// Submits `op` and waits for it to complete.
    #[cfg(test)]
    pub async fn run(&self, op: WorkerOp) -> Result<OpCompletion, OpError> {
        self.submit(op).1.await
    }

    /// Aborts operation `op_id` if it is still queued or in flight. A cancel
    /// for an operation that already completed has no effect.
    ///
    /// An aborted operation fails with a cancellation error. Abort only means
    /// the adapter stopped waiting; a command already sent to `openvmm.exe`
    /// may still take effect.
    pub fn cancel(&self, op_id: OpId) {
        self.control_tx.send(WorkerControl::Cancel(op_id));
    }

    /// Aborts outstanding operations, tears down the VM, and stops
    /// `openvmm.exe`. When the returned future completes, the worker has
    /// released every resource and will invoke no further event callbacks.
    pub fn destroy(mut self) -> impl Future<Output = ()> + Send + 'static {
        let destroyed = self.control_tx.call(WorkerControl::Destroy, ());
        let actor_task = self.actor_task.take();
        let event_task = self.event_task.take();
        async move {
            let _ = destroyed.await;
            if let Some(task) = actor_task {
                task.await;
            }
            // The actor dropped the event sender on exit, so the forwarding
            // task finishes after delivering any events already queued.
            if let Some(task) = event_task {
                task.await;
            }
        }
    }

    /// Queries the current VM state via `PropertiesVM` on a connection that
    /// never queues behind state operations.
    pub fn query_state(
        &self,
    ) -> impl Future<Output = Result<VmState, QueryError>> + Send + 'static {
        let query = Arc::clone(&self.query);
        let process = self.process_handle.clone();
        async move {
            let res = query.handle_query_state(process.as_deref()).await;
            query.record_error(res)
        }
    }

    /// Returns the last integration component status reported by
    /// `openvmm.exe` without issuing an RPC. Before the first report every
    /// component reads as disconnected. Fails once the VM is torn down.
    pub fn ic_status(&self) -> Result<IcStatus, IcStatusUnavailable> {
        let res = self.ic_cache.get().ok_or(IcStatusUnavailable);
        self.query.record_error(res)
    }

    /// Reads the guest KVP entry at `(pool, index)`; `None` past the last
    /// entry.
    pub fn kvp_enumerate(
        &self,
        pool: KvpPool,
        index: u32,
    ) -> impl Future<Output = Result<Option<(String, String)>, KvpError>> + Send + 'static {
        let query = Arc::clone(&self.query);
        async move {
            let res = query.handle_kvp_enumerate(pool, index).await;
            query.record_error(res)
        }
    }

    /// Sets a string key/value pair in a guest KVP pool.
    pub fn kvp_set(
        &self,
        pool: KvpPool,
        key: String,
        value: String,
    ) -> impl Future<Output = Result<(), KvpError>> + Send + 'static {
        let query = Arc::clone(&self.query);
        async move {
            let res = query.handle_kvp_set(pool, key, value).await;
            query.record_error(res)
        }
    }

    /// Deletes a key from a guest KVP pool.
    pub fn kvp_delete(
        &self,
        pool: KvpPool,
        key: String,
    ) -> impl Future<Output = Result<(), KvpError>> + Send + 'static {
        let query = Arc::clone(&self.query);
        async move {
            let res = query.handle_kvp_delete(pool, key).await;
            query.record_error(res)
        }
    }

    /// Reads a guest network adapter's IP configuration via KVP IC v5.
    pub fn kvp_get_ip_info(
        &self,
        mac_address: String,
    ) -> impl Future<Output = Result<FormattedKvpIpInfo, KvpError>> + Send + 'static {
        let query = Arc::clone(&self.query);
        async move {
            let res = query.handle_kvp_get_ip_info(mac_address).await;
            query.record_error(res)
        }
    }

    /// Configures a guest network adapter's IP settings via KVP IC v5.
    pub fn kvp_set_ip_info(
        &self,
        adapter_id: String,
        info: FormattedKvpIpInfo,
    ) -> impl Future<Output = Result<(), KvpError>> + Send + 'static {
        let query = Arc::clone(&self.query);
        async move {
            let res = query.handle_kvp_set_ip_info(adapter_id, info).await;
            query.record_error(res)
        }
    }
}

impl Drop for OpenVmmWorker {
    fn drop(&mut self) {
        // Fallback when `destroy` was not used: closing the request and
        // control channels makes the actor tear down on its own.
        if let Some(task) = self.actor_task.take() {
            task.detach();
        }
        if let Some(task) = self.event_task.take() {
            task.detach();
        }
    }
}

struct Com2Capture {
    pipe_path: String,
    log_path: PathBuf,
}

struct ActorInit {
    client: Client,
    process_wait: Option<PolledWait<Process>>,
    job: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    /// `None` when the VM already exists (test connections).
    create_req: Option<CreateRequest>,
    com2: Option<Com2Capture>,
    trace: Arc<VmTrace>,
    socket_path: PathBuf,
    runtime_dir: Option<PathBuf>,
    vm_sid: Option<String>,
    /// Report in-place guest resets as [`WorkerEventKind::GuestReset`].
    watch_guest_reset: bool,
}

/// How `Initialize` brings up the VM.
enum CreateRequest {
    Create(vmservice::CreateVmRequest),
    /// Restore paused from a saved snapshot.
    Restore(vmservice::RestoreVmRequest),
}

type OpFuture = Pin<Box<dyn Future<Output = Result<(), OpFailure>> + Send>>;

struct InFlight {
    op_id: OpId,
    op: WorkerOp,
    rpc: Rpc<(), Result<u64, OpError>>,
    fut: OpFuture,
}

enum Wake {
    Control(Option<WorkerControl>),
    ProcessExited,
    WaitVm(Result<(), mesh_rpc::service::Status>),
    GuestReset(Result<vmservice::WaitGuestResetResponse, mesh_rpc::service::Status>),
    IcStatus(Result<vmservice::WaitIcStatusChangeResponse, mesh_rpc::service::Status>),
    OpDone(Result<(), OpFailure>),
    Request(Option<WorkerRpc>),
}

/// Per-VM actor. Runs at most one state operation at a time, in submission
/// order, while it keeps handling cancellation, guest halt, and process exit.
struct WorkerActor {
    driver: DefaultDriver,
    client: Arc<Client>,
    process_wait: Option<PolledWait<Process>>,
    job: Option<Job>,
    switch_ports: Vec<vmswitch::kernel::SwitchPort>,
    create_req: Option<CreateRequest>,
    status: WorkerActorStatus,
    vm_alive: Arc<AtomicBool>,
    vm_sid: Option<String>,
    watch_guest_reset: bool,
    com2: Option<Com2Capture>,
    com2_task: Option<Task<()>>,
    /// Outstanding `WaitVM` call; resolves when the guest halts.
    wait_vm: Option<mesh_rpc::client::Call<()>>,
    halt_waiters: Vec<mesh::OneshotSender<()>>,
    /// Outstanding `WaitGuestReset` long-poll.
    guest_reset: Option<mesh_rpc::client::Call<vmservice::WaitGuestResetResponse>>,
    guest_resets_seen: u64,
    /// Outstanding `WaitIcStatusChange` long-poll feeding `ic_cache`.
    ic_status: Option<mesh_rpc::client::Call<vmservice::WaitIcStatusChangeResponse>>,
    ic_generation: u64,
    ic_cache: Arc<IcStatusCache>,
    /// Set when SaveVM has torn down the VM, even if snapshot commit fails.
    save_torn_down: Option<Arc<AtomicBool>>,
    /// Staging directories of failed or abandoned saves, removed again once
    /// `openvmm.exe` has exited.
    abandoned_staging: Arc<Mutex<Vec<PathBuf>>>,
    in_flight: Option<InFlight>,
    /// Cancel requests for operations that are still queued.
    cancelled: BTreeSet<OpId>,
    event_tx: Option<mesh::Sender<WorkerEvent>>,
    trace: Arc<VmTrace>,
    socket_path: PathBuf,
    runtime_dir: Option<PathBuf>,
    req_rx: mesh::Receiver<WorkerRpc>,
    control_rx: mesh::Receiver<WorkerControl>,
    name_suffix: String,
}

impl WorkerActor {
    async fn run(mut self) {
        if self.status.vm_created {
            self.on_vm_created();
        }
        let destroy = loop {
            match std::future::poll_fn(|cx| self.poll_wake(cx)).await {
                Wake::Control(Some(WorkerControl::Cancel(op_id))) => self.cancel(op_id),
                Wake::Control(Some(WorkerControl::Destroy(rpc))) => break Some(rpc),
                Wake::Control(None) => self.status.control_open = false,
                Wake::ProcessExited => self.on_process_exited(),
                Wake::WaitVm(res) => self.on_wait_vm(res),
                Wake::GuestReset(res) => self.on_guest_reset(res),
                Wake::IcStatus(res) => self.on_ic_status(res),
                Wake::OpDone(res) => self.finish_op(res),
                Wake::Request(Some(WorkerRpc::Op(rpc))) => self.begin_op(rpc),
                // The handle was dropped without `destroy`.
                Wake::Request(None) => break None,
            }
        };

        self.trace.info("Destroy: tearing down worker");
        self.abort_in_flight(AbortReason::Destroyed);
        while let Ok(WorkerRpc::Op(rpc)) = self.req_rx.try_recv() {
            let ((op_id, op), rpc) = rpc.split();
            self.fail_op(
                rpc,
                OpError::Aborted {
                    op_id,
                    op: op.name(),
                    reason: AbortReason::Destroyed,
                },
            );
        }
        self.event_tx = None;
        self.cleanup().await;
        if let Some(rpc) = destroy {
            rpc.complete(());
        }
    }

    fn poll_wake(&mut self, cx: &mut Context<'_>) -> Poll<Wake> {
        if self.status.control_open {
            if let Poll::Ready(msg) = self.control_rx.poll_next_unpin(cx) {
                return Poll::Ready(Wake::Control(msg));
            }
        }
        if !self.status.process_exited {
            if let Some(wait) = &mut self.process_wait {
                if wait.poll_wait(cx).is_ready() {
                    return Poll::Ready(Wake::ProcessExited);
                }
            }
        }
        if let Some(call) = &mut self.wait_vm {
            if let Poll::Ready(res) = Pin::new(call).poll(cx) {
                self.wait_vm = None;
                return Poll::Ready(Wake::WaitVm(res));
            }
        }
        if let Some(call) = &mut self.guest_reset {
            if let Poll::Ready(res) = Pin::new(call).poll(cx) {
                self.guest_reset = None;
                return Poll::Ready(Wake::GuestReset(res));
            }
        }
        if let Some(call) = &mut self.ic_status {
            if let Poll::Ready(res) = Pin::new(call).poll(cx) {
                self.ic_status = None;
                return Poll::Ready(Wake::IcStatus(res));
            }
        }
        if let Some(in_flight) = &mut self.in_flight {
            if let Poll::Ready(res) = in_flight.fut.as_mut().poll(cx) {
                return Poll::Ready(Wake::OpDone(res));
            }
        } else if let Poll::Ready(req) = self.req_rx.poll_next_unpin(cx) {
            return Poll::Ready(Wake::Request(req));
        }
        Poll::Pending
    }

    fn next_sequence(&mut self) -> u64 {
        let sequence = self.status.next_sequence;
        self.status.next_sequence += 1;
        sequence
    }

    fn emit(&mut self, kind: WorkerEventKind) {
        let sequence = self.next_sequence();
        self.trace.info(format_args!("Event #{sequence}: {kind:?}"));
        if let Some(tx) = &self.event_tx {
            tx.send(WorkerEvent { sequence, kind });
        }
    }

    /// Traces `err` and completes the operation with it.
    fn fail_op(&self, rpc: Rpc<(), Result<u64, OpError>>, err: OpError) {
        self.trace.error(ErrorChain(&err));
        rpc.complete(Err(err));
    }

    fn take_cancelled(&mut self, op_id: OpId) -> bool {
        let was_cancelled = self.cancelled.remove(&op_id);
        // IDs arrive in increasing order, so older entries can never match.
        self.cancelled = self.cancelled.split_off(&op_id);
        was_cancelled
    }

    fn begin_op(&mut self, rpc: Rpc<(OpId, WorkerOp), Result<u64, OpError>>) {
        let ((op_id, op), rpc) = rpc.split();
        self.status.last_dequeued = op_id;
        if self.take_cancelled(op_id) {
            self.fail_op(
                rpc,
                OpError::Aborted {
                    op_id,
                    op: op.name(),
                    reason: AbortReason::Cancelled,
                },
            );
            return;
        }
        self.trace
            .info(format_args!("Op {op_id}: {} begin", op.name()));
        match self.build_op(&op) {
            Ok(fut) => {
                let fut = with_op_timeout(&self.driver, op.timeout(), fut);
                self.in_flight = Some(InFlight {
                    op_id,
                    op,
                    rpc,
                    fut,
                });
            }
            Err(source) => self.fail_op(
                rpc,
                OpError::Rejected {
                    op_id,
                    op: op.name(),
                    source,
                },
            ),
        }
    }

    fn reject_unless_created(&self) -> Result<(), OpRejected> {
        if self.status.process_exited {
            return Err(OpRejected::ProcessExited);
        }
        if !self.status.vm_created {
            if self.create_req.is_some() {
                return Err(OpRejected::NotInitialized);
            }
            return Err(OpRejected::TornDown);
        }
        Ok(())
    }

    fn build_op(&mut self, op: &WorkerOp) -> Result<OpFuture, OpRejected> {
        let client = Arc::clone(&self.client);
        Ok(match op {
            WorkerOp::Initialize => self.build_initialize_op(client)?,
            WorkerOp::Start | WorkerOp::Resume => self.build_resume_op(client)?,
            WorkerOp::Pause => self.build_pause_op(client)?,
            WorkerOp::GuestShutdown { operation, force } => {
                self.build_guest_shutdown_op(client, *operation, *force)?
            }
            WorkerOp::Reset => {
                self.reject_unless_created()?;
                Box::pin(call_empty(client, vmservice::Vm::ResetVm, "ResetVM"))
            }
            WorkerOp::Shutdown { force: false } => self.build_graceful_shutdown_op(client)?,
            WorkerOp::Shutdown { force: true } | WorkerOp::PowerOff => {
                self.build_forced_shutdown_op(client)
            }
            WorkerOp::Save { destination_dir } => {
                self.reject_unless_created()?;
                // Saving tears the VM down, so the resulting halt is expected.
                self.status.expected_stop = true;
                let torn_down = Arc::new(AtomicBool::new(false));
                self.save_torn_down = Some(Arc::clone(&torn_down));
                Box::pin(save_vm(
                    client,
                    destination_dir.clone(),
                    self.vm_sid.clone(),
                    self.trace.clone(),
                    torn_down,
                    Arc::clone(&self.abandoned_staging),
                ))
            }
        })
    }

    fn build_initialize_op(&mut self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        if self.status.process_exited {
            return Err(OpRejected::ProcessExited);
        }
        let req = self
            .create_req
            .take()
            .ok_or(OpRejected::AlreadyInitialized)?;
        self.status.needs_teardown = true;
        Ok(Box::pin(initialize_vm(client, req, self.trace.clone())))
    }

    fn build_resume_op(&self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        self.reject_unless_created()?;
        Ok(Box::pin(call_empty(
            client,
            vmservice::Vm::ResumeVm,
            "ResumeVM",
        )))
    }

    fn build_pause_op(&self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        self.reject_unless_created()?;
        Ok(Box::pin(call_empty(
            client,
            vmservice::Vm::PauseVm,
            "PauseVM",
        )))
    }

    fn build_guest_shutdown_op(
        &self,
        client: Arc<Client>,
        operation: GuestPowerOp,
        force: bool,
    ) -> Result<OpFuture, OpRejected> {
        self.reject_unless_created()?;
        Ok(Box::pin(guest_shutdown(client, operation, force)))
    }

    fn build_graceful_shutdown_op(&mut self, client: Arc<Client>) -> Result<OpFuture, OpRejected> {
        self.reject_unless_created()?;
        let halted = self.register_halt_waiter()?;
        self.status.expected_stop = true;
        Ok(Box::pin(graceful_shutdown(
            client,
            self.driver.clone(),
            halted,
            self.trace.clone(),
        )))
    }

    fn build_forced_shutdown_op(&mut self, client: Arc<Client>) -> OpFuture {
        self.status.expected_stop = true;
        if !self.status.needs_teardown || self.status.process_exited {
            // Already torn down (or nothing left to tear down): stopping is idempotent.
            Box::pin(async { Ok(()) })
        } else {
            let trace = self.trace.clone();
            Box::pin(async move {
                teardown_vm(&client, &trace).await;
                Ok(())
            })
        }
    }

    fn register_halt_waiter(&mut self) -> Result<mesh::OneshotReceiver<()>, OpRejected> {
        let (tx, rx) = mesh::oneshot();
        if self.status.halted {
            tx.send(());
        } else if self.wait_vm.is_some() {
            self.halt_waiters.push(tx);
        } else {
            return Err(OpRejected::NoHaltWatcher);
        }
        Ok(rx)
    }

    fn finish_op(&mut self, res: Result<(), OpFailure>) {
        let InFlight { op_id, op, rpc, .. } = self.in_flight.take().expect("op in flight");
        match res {
            Ok(()) => self.complete_op_success(op_id, op, rpc),
            Err(err) => self.complete_op_failure(op_id, op, rpc, err),
        }
    }

    fn complete_op_success(
        &mut self,
        op_id: OpId,
        op: WorkerOp,
        rpc: Rpc<(), Result<u64, OpError>>,
    ) {
        match op {
            WorkerOp::Initialize => {
                self.status.vm_created = true;
                self.on_vm_created();
            }
            WorkerOp::Shutdown { .. } | WorkerOp::PowerOff | WorkerOp::Save { .. } => {
                self.on_vm_torn_down()
            }
            _ => {}
        }
        let sequence = self.next_sequence();
        self.trace.info(format_args!(
            "Op {op_id}: {} completed (#{sequence})",
            op.name()
        ));
        rpc.complete(Ok(sequence));
    }

    fn complete_op_failure(
        &mut self,
        op_id: OpId,
        op: WorkerOp,
        rpc: Rpc<(), Result<u64, OpError>>,
        source: OpFailure,
    ) {
        self.on_op_failed(&op);
        self.fail_op(
            rpc,
            OpError::Failed {
                op_id,
                op: op.name(),
                source,
            },
        );
    }

    fn on_op_failed(&mut self, op: &WorkerOp) {
        match op {
            WorkerOp::Shutdown { force: false } => {
                self.status.expected_stop = false;
            }
            WorkerOp::Save { .. } => {
                let torn_down = self
                    .save_torn_down
                    .take()
                    .is_some_and(|flag| flag.load(Ordering::Acquire));
                if torn_down {
                    self.on_vm_torn_down();
                } else {
                    self.status.expected_stop = false;
                }
            }
            _ => {}
        }
    }

    fn cancel(&mut self, op_id: OpId) {
        if self.in_flight.as_ref().is_some_and(|f| f.op_id == op_id) {
            self.abort_in_flight(AbortReason::Cancelled);
        } else if op_id > self.status.last_dequeued {
            self.cancelled.insert(op_id);
        }
    }

    fn abort_in_flight(&mut self, reason: AbortReason) {
        if let Some(InFlight {
            op_id,
            op,
            rpc,
            fut,
        }) = self.in_flight.take()
        {
            drop(fut);
            self.on_op_failed(&op);
            self.fail_op(
                rpc,
                OpError::Aborted {
                    op_id,
                    op: op.name(),
                    reason,
                },
            );
        }
    }

    fn on_vm_created(&mut self) {
        self.vm_alive.store(true, Ordering::Release);
        self.wait_vm = Some(self.client.call().start(vmservice::Vm::WaitVm, ()));
        if self.watch_guest_reset {
            self.arm_guest_reset();
        }
        self.arm_ic_status();
        if let Some(com2) = self.com2.take() {
            self.com2_task = Some(spawn_contained(
                &self.driver,
                self.trace.clone(),
                format!("openvmm-com2-{}", self.name_suffix),
                drain_com2_pipe_async(
                    self.driver.clone(),
                    self.trace.clone(),
                    com2.pipe_path,
                    com2.log_path,
                ),
            ));
        }
    }

    /// Marks the VM as gone and drops everything that only makes sense while
    /// it exists.
    fn on_vm_torn_down(&mut self) {
        self.status.vm_created = false;
        self.status.needs_teardown = false;
        self.vm_alive.store(false, Ordering::Release);
        self.ic_cache.close();
        self.wait_vm = None;
        self.guest_reset = None;
        self.ic_status = None;
        self.halt_waiters.clear();
        // Release kernel VMSwitch DIO ports once the VM has torn down and
        // disconnected its NIC endpoints.
        self.switch_ports.clear();
    }

    fn arm_guest_reset(&mut self) {
        self.guest_reset = Some(self.client.call().start(
            vmservice::Vm::WaitGuestReset,
            vmservice::WaitGuestResetRequest {
                seen_count: self.guest_resets_seen,
            },
        ));
    }

    fn arm_ic_status(&mut self) {
        self.ic_status = Some(self.client.call().start(
            vmservice::Vm::WaitIcStatusChange,
            vmservice::WaitIcStatusChangeRequest {
                seen_generation: self.ic_generation,
            },
        ));
    }

    fn on_guest_reset(
        &mut self,
        res: Result<vmservice::WaitGuestResetResponse, mesh_rpc::service::Status>,
    ) {
        match res {
            Ok(resp) => {
                if resp.reset_count > self.guest_resets_seen {
                    self.guest_resets_seen = resp.reset_count;
                    self.trace
                        .info(format_args!("Guest reset (count={})", resp.reset_count));
                    self.emit(WorkerEventKind::GuestReset);
                }
                if self.status.vm_created {
                    self.arm_guest_reset();
                }
            }
            Err(status) => {
                if self.status.vm_created && !self.status.process_exited {
                    self.trace
                        .warn(format_args!("WaitGuestReset terminated: {status:?}"));
                }
            }
        }
    }

    fn on_ic_status(
        &mut self,
        res: Result<vmservice::WaitIcStatusChangeResponse, mesh_rpc::service::Status>,
    ) {
        match res {
            Ok(resp) => {
                self.ic_generation = resp.generation;
                self.ic_cache.store(IcStatus {
                    heartbeat: resp
                        .heartbeat
                        .as_ref()
                        .map(heartbeat_from_proto)
                        .unwrap_or_default(),
                    kvp_connected: resp.kvp_connected,
                    shutdown_connected: resp.shutdown_connected,
                });
                if self.status.vm_created {
                    self.arm_ic_status();
                }
            }
            Err(status) => {
                // Without the long-poll the cache would go stale, so stop
                // serving it rather than report old values.
                self.ic_cache.close();
                if self.status.vm_created && !self.status.process_exited {
                    self.trace
                        .warn(format_args!("WaitIcStatusChange terminated: {status:?}"));
                }
            }
        }
    }

    fn on_wait_vm(&mut self, res: Result<(), mesh_rpc::service::Status>) {
        match res {
            Ok(()) => {
                self.status.halted = true;
                for waiter in self.halt_waiters.drain(..) {
                    waiter.send(());
                }
                let stopping = self.status.expected_stop
                    || self.in_flight.as_ref().is_some_and(|f| f.op.stops_vm());
                if stopping {
                    self.trace.info("Guest halted during host-requested stop");
                } else {
                    self.trace.info("Guest halted (WaitVM completed)");
                    self.emit(WorkerEventKind::GuestHalted);
                }
            }
            Err(status) => {
                // Dropping the waiters fails any graceful shutdown waiting on
                // the halt.
                self.halt_waiters.clear();
                if self.status.vm_created && !self.status.process_exited {
                    self.trace
                        .warn(format_args!("WaitVM terminated unexpectedly: {status:?}"));
                }
            }
        }
    }

    fn on_process_exited(&mut self) {
        self.status.process_exited = true;
        let exit_code = ExitCode(
            self.process_wait
                .as_ref()
                .and_then(|w| win32::try_get_exit_code(w.get().as_handle()).ok().flatten()),
        );
        self.trace
            .info(format_args!("openvmm.exe exited (exit code: {exit_code})"));
        self.status.vm_created = false;
        self.status.needs_teardown = false;
        self.vm_alive.store(false, Ordering::Release);
        self.ic_cache.close();
        self.wait_vm = None;
        self.guest_reset = None;
        self.ic_status = None;
        self.halt_waiters.clear();
        self.abort_in_flight(AbortReason::ProcessExited(exit_code));
        self.emit(WorkerEventKind::WorkerExited {
            exit_code: exit_code.0,
        });
    }

    fn child_is_alive(&self) -> bool {
        !self.status.process_exited
            && self
                .process_wait
                .as_ref()
                .is_none_or(|w| matches!(win32::try_get_exit_code(w.get().as_handle()), Ok(None)))
    }

    async fn request_child_shutdown(&mut self) {
        if self.status.needs_teardown {
            let call = self
                .client
                .call()
                .timeout(Some(WORKER_EXIT_WAIT))
                .start(vmservice::Vm::TeardownVm, ());
            let _ = call_with_timeout(&self.driver, call, WORKER_EXIT_WAIT).await;
            self.status.needs_teardown = false;
            self.status.vm_created = false;
        }
        let quit_timeout = Duration::from_secs(2);
        let call = self
            .client
            .call()
            .timeout(Some(quit_timeout))
            .start(vmservice::Vm::Quit, ());
        let _ = call_with_timeout(&self.driver, call, quit_timeout).await;
    }

    async fn cleanup(mut self) {
        self.wait_vm = None;
        self.guest_reset = None;
        self.ic_status = None;
        self.vm_alive.store(false, Ordering::Release);
        self.ic_cache.close();
        let child_alive = self.child_is_alive();
        if child_alive {
            self.request_child_shutdown().await;
        }
        let process_wait = self.process_wait.take();
        let driver = self.driver.clone();
        // Every operation future (the only other owner) has been dropped.
        if let Ok(client) = Arc::try_unwrap(self.client) {
            client.shutdown().await;
        }
        if let Some(wait) = process_wait {
            if child_alive {
                wait_or_kill_process_async(&driver, wait, WORKER_EXIT_WAIT, &self.trace).await;
            }
        }
        self.job.take();
        // Release kernel switch ports only after `openvmm.exe` has exited.
        self.switch_ports.clear();
        // Nothing can recreate an abandoned save staging directory now.
        for path in self.abandoned_staging.lock().drain(..) {
            let _ = std::fs::remove_dir_all(path);
        }

        if let Some(com2_task) = self.com2_task.take() {
            com2_task.cancel().await;
        }

        let _ = std::fs::remove_file(&self.socket_path);
        if let Some(runtime_dir) = self.runtime_dir.take() {
            let _ = std::fs::remove_file(runtime_dir.join(RAM_BACKING_FILE));
            let _ = std::fs::remove_dir(&runtime_dir);
        }
        self.trace.info("Destroy: worker torn down");
    }
}

fn with_op_timeout(driver: &DefaultDriver, timeout: Duration, fut: OpFuture) -> OpFuture {
    let mut timer = PolledTimer::new(driver);
    Box::pin(async move {
        let fut = std::pin::pin!(fut);
        let sleep = std::pin::pin!(timer.sleep(timeout));
        match futures::future::select(fut, sleep).await {
            Either::Left((res, _)) => res,
            Either::Right(_) => Err(OpFailure::TimedOut(timeout)),
        }
    })
}

/// Waits at most `timeout` for `call`.
///
/// `mesh_rpc` enforces a call timeout only until the connection is up. After
/// that it sends the deadline to `openvmm.exe` and waits for the reply, so a
/// hung `openvmm.exe` blocks the call forever. Calls outside an operation,
/// which [`with_op_timeout`] does not bound, use this function.
async fn call_with_timeout<T: 'static + Send>(
    driver: &DefaultDriver,
    call: mesh_rpc::client::Call<T>,
    timeout: Duration,
) -> Result<T, mesh_rpc::service::Status> {
    let mut timer = PolledTimer::new(driver);
    let call = std::pin::pin!(call);
    let sleep = std::pin::pin!(timer.sleep(timeout));
    match futures::future::select(call, sleep).await {
        Either::Left((res, _)) => res,
        Either::Right(_) => Err(mesh_rpc::service::Status {
            code: mesh_rpc::service::Code::DeadlineExceeded as i32,
            message: format!("no reply within {timeout:?}"),
            details: Vec::new(),
        }),
    }
}

async fn call_empty<F>(client: Arc<Client>, rpc_fn: F, name: &'static str) -> Result<(), OpFailure>
where
    F: FnOnce((), mesh::OneshotSender<Result<(), mesh_rpc::service::Status>>) -> vmservice::Vm,
{
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(rpc_fn, ())
        .await
        .map_err(|status| RpcError::new(name, status).into())
}

async fn initialize_vm(
    client: Arc<Client>,
    create_req: CreateRequest,
    trace: Arc<VmTrace>,
) -> Result<(), OpFailure> {
    let caps = client
        .call()
        .timeout(Some(RPC_CONNECT_TIMEOUT))
        .wait_ready(true)
        .start(vmservice::Vm::CapabilitiesVm, ())
        .await
        .map_err(|status| RpcError::new("CapabilitiesVM", status))?;
    trace.info(format_args!(
        "CapabilitiesVM succeeded, supported_guest_os={:?}",
        caps.supported_guest_os
    ));
    match create_req {
        CreateRequest::Create(req) => {
            client
                .call()
                .timeout(Some(RPC_CALL_TIMEOUT))
                .start(vmservice::Vm::CreateVm, req)
                .await
                .map_err(|status| RpcError::new("CreateVM", status))?;
            trace.info("CreateVM succeeded; VM is initialized and ready for Start");
        }
        CreateRequest::Restore(req) => {
            let resp = client
                .call()
                .timeout(Some(RPC_CALL_TIMEOUT))
                .start(vmservice::Vm::RestoreVm, req)
                .await
                .map_err(|status| RpcError::new("RestoreVM", status))?;
            trace.info(format_args!(
                "RestoreVM succeeded (snapshot_id={}); VM is paused and ready for Start",
                resp.snapshot_id
            ));
        }
    }
    Ok(())
}

/// Saves the VM into `destination_dir`, then tears it down.
///
/// The snapshot is written into a protected staging directory next to the
/// destination and only renamed into place after the VM is torn down, which
/// releases any mapping of a previous `memory.bin` there (re-saving a restored
/// VM). `torn_down` is set once teardown has been issued.
async fn save_vm(
    client: Arc<Client>,
    destination_dir: PathBuf,
    vm_sid: Option<String>,
    trace: Arc<VmTrace>,
    torn_down: Arc<AtomicBool>,
    abandoned: Arc<Mutex<Vec<PathBuf>>>,
) -> Result<(), OpFailure> {
    win32::reject_reparse_point(&destination_dir).map_err(SaveError::DestinationReparsePoint)?;
    let parent = destination_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or(SaveError::NoParent)?;
    win32::reject_reparse_point(parent).map_err(SaveError::ParentReparsePoint)?;
    std::fs::create_dir_all(parent).map_err(|source| SaveError::CreateParent {
        path: parent.to_owned(),
        source,
    })?;

    let nonce = generate_nonce_hex().map_err(SaveError::Nonce)?;
    let staging_parent = parent.join(format!(".save-staging-{nonce}"));
    win32::create_protected_directory(&staging_parent, vm_sid.as_deref()).map_err(|source| {
        SaveError::CreateStaging {
            path: staging_parent.clone(),
            source,
        }
    })?;
    let staging = SaveStaging {
        path: staging_parent.clone(),
        abandoned,
        committed: false,
    };

    let staging_snap = staging_parent.join("snap");
    let res = async {
        let staging_snap_str = staging_snap
            .to_str()
            .ok_or(SaveError::StagingPathNotUtf8)?
            .to_owned();
        trace.info(format_args!(
            "Save -> SaveVM(staging='{}', final='{}')",
            staging_snap.display(),
            destination_dir.display()
        ));
        let resp = client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(
                vmservice::Vm::SaveVm,
                vmservice::SaveVmRequest {
                    destination_dir: staging_snap_str,
                },
            )
            .await
            .map_err(|status| RpcError::new("SaveVM", status))?;
        trace.info(format_args!(
            "SaveVM succeeded (snapshot_id={}); tearing down VM and committing snapshot",
            resp.snapshot_id
        ));

        teardown_vm(&client, &trace).await;
        torn_down.store(true, Ordering::Release);

        if destination_dir.exists() {
            std::fs::remove_dir_all(&destination_dir).map_err(|source| SaveError::RemovePrior {
                path: destination_dir.clone(),
                source,
            })?;
        }
        std::fs::rename(&staging_snap, &destination_dir).map_err(|source| SaveError::Commit {
            from: staging_snap.clone(),
            to: destination_dir.clone(),
            source,
        })?;
        Ok::<(), OpFailure>(())
    }
    .await;

    if res.is_ok() {
        staging.commit();
        trace.info(format_args!(
            "Save committed cleanly to '{}'",
            destination_dir.display()
        ));
    }
    res
}

/// Removes a save staging directory unless the snapshot was committed,
/// including when the save future is dropped by cancellation, timeout, or
/// destroy. A SaveVM still running in `openvmm.exe` can recreate the directory
/// after that, so its path is also recorded in `abandoned` for a final sweep
/// once the process has exited.
struct SaveStaging {
    path: PathBuf,
    abandoned: Arc<Mutex<Vec<PathBuf>>>,
    committed: bool,
}

impl SaveStaging {
    /// Removes the staging directory, which is empty once the snapshot has
    /// been renamed into place.
    fn commit(mut self) {
        self.committed = true;
        let _ = std::fs::remove_dir(&self.path);
    }
}

impl Drop for SaveStaging {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_dir_all(&self.path);
            self.abandoned.lock().push(std::mem::take(&mut self.path));
        }
    }
}

async fn guest_shutdown(
    client: Arc<Client>,
    operation: GuestPowerOp,
    force: bool,
) -> Result<(), OpFailure> {
    let proto_op = match operation {
        GuestPowerOp::PowerOff => vmservice::shutdown_vm_request::Operation::PowerOff,
        GuestPowerOp::Reboot => vmservice::shutdown_vm_request::Operation::Reboot,
        GuestPowerOp::Hibernate => vmservice::shutdown_vm_request::Operation::Hibernate,
    };
    let req = vmservice::ShutdownVmRequest {
        mechanism: vmservice::shutdown_vm_request::Mechanism::HypervIc as i32,
        force,
        operation: proto_op as i32,
    };
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::ShutdownVm, req)
        .await
        .map_err(|status| OpFailure::GuestShutdown { operation, status })
}

async fn graceful_shutdown(
    client: Arc<Client>,
    driver: DefaultDriver,
    halted: mesh::OneshotReceiver<()>,
    trace: Arc<VmTrace>,
) -> Result<(), OpFailure> {
    let halted = match poll_halt(halted).await {
        HaltPoll::Halted => {
            teardown_vm(&client, &trace).await;
            return Ok(());
        }
        HaltPoll::WatcherEnded => return Err(OpFailure::HaltWatcherEnded),
        HaltPoll::Pending(halted) => halted,
    };

    if let Err(status) = request_acpi_shutdown(&client).await {
        if status.code == mesh_rpc::service::Code::FailedPrecondition as i32 {
            match poll_halt(halted).await {
                HaltPoll::Halted => {
                    teardown_vm(&client, &trace).await;
                    return Ok(());
                }
                HaltPoll::WatcherEnded => return Err(OpFailure::HaltWatcherEnded),
                HaltPoll::Pending(_) => {}
            }
        }
        return Err(RpcError::new("ACPI ShutdownVM", status).into());
    }

    wait_for_guest_halt(&driver, halted).await?;
    teardown_vm(&client, &trace).await;
    Ok(())
}

enum HaltPoll {
    Halted,
    WatcherEnded,
    Pending(mesh::OneshotReceiver<()>),
}

async fn poll_halt(halted: mesh::OneshotReceiver<()>) -> HaltPoll {
    match futures::future::select(halted, std::future::ready(())).await {
        Either::Left((Ok(()), _)) => HaltPoll::Halted,
        Either::Left((Err(_), _)) => HaltPoll::WatcherEnded,
        Either::Right(((), halted)) => HaltPoll::Pending(halted),
    }
}

async fn request_acpi_shutdown(client: &Client) -> Result<(), mesh_rpc::service::Status> {
    let req = vmservice::ShutdownVmRequest {
        mechanism: vmservice::shutdown_vm_request::Mechanism::Acpi as i32,
        force: false,
        operation: vmservice::shutdown_vm_request::Operation::PowerOff as i32,
    };
    client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::ShutdownVm, req)
        .await
}

async fn wait_for_guest_halt(
    driver: &DefaultDriver,
    halted: mesh::OneshotReceiver<()>,
) -> Result<(), OpFailure> {
    let mut timer = PolledTimer::new(driver);
    let halted = std::pin::pin!(halted);
    let sleep = std::pin::pin!(timer.sleep(SHUTDOWN_WAIT_TIMEOUT));
    match futures::future::select(halted, sleep).await {
        Either::Left((Ok(()), _)) => {}
        Either::Left((Err(_), _)) => return Err(OpFailure::HaltWatcherEnded),
        Either::Right(_) => return Err(OpFailure::HaltTimedOut),
    }
    Ok(())
}

/// Tears down the VM. A failure is logged and otherwise ignored so stopping
/// stays idempotent.
async fn teardown_vm(client: &Client, trace: &VmTrace) {
    // TODO: decide whether a TeardownVM failure should fail the stop
    // operation. Logging it lets the stop report success even when the VM was
    // not torn down.
    trace.info("TeardownVM");
    let res = client
        .call()
        .timeout(Some(RPC_CALL_TIMEOUT))
        .start(vmservice::Vm::TeardownVm, ())
        .await;
    if let Err(status) = res {
        trace.warn(format_args!(
            "TeardownVM returned {status:?}; proceeding with shutdown"
        ));
    }
}

/// Connection used for queries (VM state, KVP) that must not queue behind
/// long-running state operations on the worker actor, matching vmwp, which
/// serves these on threads separate from its ordered state dispatcher.
struct QueryClient {
    client: Client,
    vm_alive: Arc<AtomicBool>,
    driver: DefaultDriver,
    trace: Arc<VmTrace>,
}

impl QueryClient {
    fn ensure_vm_created(&self, op_name: &'static str) -> Result<(), KvpError> {
        if !self.vm_alive.load(Ordering::Acquire) {
            return Err(KvpError::NotRunning(op_name));
        }
        Ok(())
    }

    /// Calls `rpc` and waits at most [`RPC_CALL_TIMEOUT`] for the reply.
    async fn call<F, T, U>(&self, rpc: F, input: T) -> Result<U, mesh_rpc::service::Status>
    where
        F: FnOnce(T, mesh::OneshotSender<Result<U, mesh_rpc::service::Status>>) -> vmservice::Vm,
        U: 'static + MeshPayload + Send,
    {
        let call = self
            .client
            .call()
            .timeout(Some(RPC_CALL_TIMEOUT))
            .start(rpc, input);
        call_with_timeout(&self.driver, call, RPC_CALL_TIMEOUT).await
    }

    /// Traces a failed query and returns `res` unchanged.
    fn record_error<T, E: std::error::Error + 'static>(&self, res: Result<T, E>) -> Result<T, E> {
        if let Err(err) = &res {
            self.trace.error(ErrorChain(err));
        }
        res
    }

    async fn handle_query_state(
        &self,
        process: Option<&OwnedHandle>,
    ) -> Result<VmState, QueryError> {
        if let Some(process) = process {
            if win32::try_get_exit_code(process.as_handle())
                .map_err(QueryError::ExitStatus)?
                .is_some()
            {
                return Err(QueryError::ProcessExited);
            }
        }
        let props = self
            .call(
                vmservice::Vm::PropertiesVm,
                vmservice::PropertiesVmRequest { types: Vec::new() },
            )
            .await
            .map_err(|status| RpcError::new("PropertiesVM", status))?;
        vm_state_from_rpc_value(props.state)
    }

    async fn handle_kvp_enumerate(
        &self,
        pool: KvpPool,
        index: u32,
    ) -> Result<Option<(String, String)>, KvpError> {
        self.ensure_vm_created("EnumerateKvp")?;
        let resp = self
            .call(
                vmservice::Vm::EnumerateKvp,
                vmservice::EnumerateKvpRequest {
                    pool: vmservice::KvpPool::from(pool) as i32,
                    index,
                },
            )
            .await
            .map_err(|status| RpcError::new("EnumerateKvp", status))?;
        if !resp.found {
            return Ok(None);
        }
        let item = resp.item.ok_or(KvpError::MissingItem)?;
        let val = match item.value {
            Some(vmservice::kvp_item::Value::StringValue(s)) => s,
            Some(vmservice::kvp_item::Value::U32Value(v)) => v.to_string(),
            Some(vmservice::kvp_item::Value::U64Value(v)) => v.to_string(),
            None => String::new(),
        };
        Ok(Some((item.key, val)))
    }

    async fn handle_kvp_set(
        &self,
        pool: KvpPool,
        key: String,
        value: String,
    ) -> Result<(), KvpError> {
        self.ensure_vm_created("SetKvp")?;
        self.call(
            vmservice::Vm::SetKvp,
            vmservice::SetKvpRequest {
                pool: vmservice::KvpPool::from(pool) as i32,
                item: Some(vmservice::KvpItem {
                    key,
                    value: Some(vmservice::kvp_item::Value::StringValue(value)),
                }),
            },
        )
        .await
        .map_err(|status| RpcError::new("SetKvp", status).into())
    }

    async fn handle_kvp_delete(&self, pool: KvpPool, key: String) -> Result<(), KvpError> {
        self.ensure_vm_created("DeleteKvp")?;
        self.call(
            vmservice::Vm::DeleteKvp,
            vmservice::DeleteKvpRequest {
                pool: vmservice::KvpPool::from(pool) as i32,
                key,
            },
        )
        .await
        .map_err(|status| RpcError::new("DeleteKvp", status).into())
    }

    async fn handle_kvp_get_ip_info(
        &self,
        mac_address: String,
    ) -> Result<FormattedKvpIpInfo, KvpError> {
        self.ensure_vm_created("GetKvpIpInfo")?;
        let resp = self
            .call(
                vmservice::Vm::GetKvpIpInfo,
                vmservice::GetKvpIpInfoRequest {
                    adapter_id: mac_address,
                },
            )
            .await
            .map_err(|status| RpcError::new("GetKvpIpInfo", status))?;
        let info = resp.info.ok_or(KvpError::MissingIpInfo)?;
        Ok(format_kvp_ip_info(info))
    }

    async fn handle_kvp_set_ip_info(
        &self,
        adapter_id: String,
        info: FormattedKvpIpInfo,
    ) -> Result<(), KvpError> {
        self.ensure_vm_created("SetKvpIpInfo")?;
        let proto_info = parse_formatted_kvp_ip_info(&info)?;
        self.call(
            vmservice::Vm::SetKvpIpInfo,
            vmservice::SetKvpIpInfoRequest {
                adapter_id,
                info: Some(proto_info),
            },
        )
        .await
        .map_err(|status| RpcError::new("SetKvpIpInfo", status).into())
    }
}

fn format_kvp_ip_info(info: vmservice::KvpIpInfo) -> FormattedKvpIpInfo {
    let mut address_family = 0u8;
    if info.ipv4_enabled {
        address_family |= 0x01;
    }
    if info.ipv6_enabled {
        address_family |= 0x02;
    }

    let origin_to_u16 = |raw: i32| -> u16 {
        match vmservice::KvpAddressOrigin::from_i32(raw) {
            Some(vmservice::KvpAddressOrigin::Other) => 1,
            Some(vmservice::KvpAddressOrigin::Static) => 2,
            _ => 0,
        }
    };

    let mut ips = Vec::with_capacity(info.ipv4_addresses.len() + info.ipv6_addresses.len());
    let mut subnets = Vec::with_capacity(info.ipv4_addresses.len() + info.ipv6_addresses.len());
    let mut origins = Vec::with_capacity(info.ipv4_addresses.len() + info.ipv6_addresses.len());

    for a in info.ipv4_addresses {
        ips.push(a.address);
        subnets.push(a.subnet);
        origins.push(origin_to_u16(a.origin));
    }
    for a in info.ipv6_addresses {
        ips.push(a.address);
        subnets.push(a.prefix_length.to_string());
        origins.push(origin_to_u16(a.origin));
    }

    let mut gateways = info.ipv4_gateways;
    gateways.extend(info.ipv6_gateways);

    let mut dns_servers = info.ipv4_dns_servers;
    dns_servers.extend(info.ipv6_dns_servers);

    FormattedKvpIpInfo {
        address_family,
        dhcp_enabled: info.dhcp_enabled,
        origins,
        ip_addresses: ips.join(";"),
        subnets: subnets.join(";"),
        gateways: gateways.join(";"),
        dns_servers: dns_servers.join(";"),
    }
}

fn parse_formatted_kvp_ip_info(
    info: &FormattedKvpIpInfo,
) -> Result<vmservice::KvpIpInfo, KvpIpInfoError> {
    let mut ipv4_addresses = Vec::new();
    let mut ipv6_addresses = Vec::new();
    let ips: Vec<&str> = info
        .ip_addresses
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let subs: Vec<&str> = info
        .subnets
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    for (idx, ip_str) in ips.iter().enumerate() {
        let sub_str = subs.get(idx).copied().unwrap_or("");
        if let Ok(v4) = ip_str.parse::<std::net::Ipv4Addr>() {
            ipv4_addresses.push(vmservice::KvpIpv4AddressInfo {
                address: v4.to_string(),
                subnet: sub_str.to_owned(),
                origin: vmservice::KvpAddressOrigin::Unknown as i32,
            });
        } else if let Ok(v6) = ip_str.parse::<std::net::Ipv6Addr>() {
            let prefix_length: u32 = sub_str.trim_start_matches('/').parse().map_err(|source| {
                KvpIpInfoError::Ipv6Prefix {
                    prefix: sub_str.to_owned(),
                    source,
                }
            })?;
            ipv6_addresses.push(vmservice::KvpIpv6AddressInfo {
                address: v6.to_string(),
                prefix_length,
                origin: vmservice::KvpAddressOrigin::Unknown as i32,
            });
        } else {
            return Err(KvpIpInfoError::Address((*ip_str).to_owned()));
        }
    }

    let split_v4_v6 = |list: &str| -> Result<(Vec<String>, Vec<String>), KvpIpInfoError> {
        let mut v4s = Vec::new();
        let mut v6s = Vec::new();
        for item in list.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            if item.parse::<std::net::Ipv4Addr>().is_ok() {
                v4s.push(item.to_owned());
            } else if item.parse::<std::net::Ipv6Addr>().is_ok() {
                v6s.push(item.to_owned());
            } else {
                return Err(KvpIpInfoError::Address(item.to_owned()));
            }
        }
        Ok((v4s, v6s))
    };

    let (ipv4_gateways, ipv6_gateways) = split_v4_v6(&info.gateways)?;
    let (ipv4_dns_servers, ipv6_dns_servers) = split_v4_v6(&info.dns_servers)?;

    Ok(vmservice::KvpIpInfo {
        ipv4_enabled: (info.address_family & 0x01) != 0,
        ipv6_enabled: (info.address_family & 0x02) != 0,
        dhcp_enabled: info.dhcp_enabled,
        ipv4_addresses,
        ipv6_addresses,
        ipv4_gateways,
        ipv6_gateways,
        ipv4_dns_servers,
        ipv6_dns_servers,
    })
}

fn vm_state_from_rpc_value(value: i32) -> Result<VmState, QueryError> {
    let proto_state = vmservice::VmState::from_i32(value).ok_or(QueryError::UnknownState(value))?;
    Ok(VmState::from(proto_state))
}

fn build_rpc_client(driver: &DefaultDriver, socket_path: &Path) -> Client {
    ClientBuilder::new()
        .retry_timeout(RPC_RETRY_INTERVAL)
        .build(driver, UnixDialier::new(driver.clone(), socket_path))
}

async fn wait_or_kill_process_async(
    driver: &DefaultDriver,
    mut process_wait: PolledWait<Process>,
    timeout: Duration,
    trace: &VmTrace,
) {
    let mut timer = PolledTimer::new(driver);
    let timed_out = {
        let wait_fut = std::pin::pin!(process_wait.wait());
        let timeout_fut = std::pin::pin!(timer.sleep(timeout));
        matches!(
            futures::future::select(wait_fut, timeout_fut).await,
            Either::Right(_)
        )
    };
    if timed_out {
        trace.warn("openvmm.exe did not exit within timeout; killing");

        // TODO: log a `Process::kill` failure and bound the wait below.
        // If termination fails, this wait has no timeout and can block the
        // actor indefinitely.
        let _ = process_wait.get().kill(1);
        let _ = process_wait.wait().await;
    }
}

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(test)]
mod tests;
